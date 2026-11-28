"""Provider webhook credential lifecycle and binding tests.

Offline. No database, no network, no decryption.

Three properties matter most here:

1. A pending version never verifies, and a revoked version never
   verifies, with no grace.
2. A retired version verifies only inside a bounded window.
3. The AEAD binding is sensitive to every identity field, so a
   ciphertext cannot be moved between tenants, provider accounts,
   endpoints or versions.
"""

import itertools
import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.credentials.provider_credential_policy import (
    AAD_SEPARATOR,
    CREDENTIAL_STATUSES,
    DEFAULT_GRACE_SECONDS,
    ENDPOINT_STATUSES,
    ENDPOINT_TOKEN_CHARS,
    MAX_GRACE_SECONDS,
    MAX_VERSION,
    MIN_GRACE_SECONDS,
    PROVISIONING_WORKFLOWS,
    SIGNING_SECRET_BYTES,
    SUPPORTED_PROVIDER_CODES,
    VERIFYING_STATUSES,
    CredentialInvariantViolation,
    CredentialVersionSnapshot,
    EndpointSnapshot,
    EndpointUnavailable,
    NoVerifyingCredential,
    ProviderCredentialPolicyError,
    RotationRejected,
    endpoint_token_digest,
    generate_endpoint_token,
    generate_signing_secret,
    is_provider_account_ref,
    plan_activation,
    plan_rotation,
    plan_verification_candidates,
    provider_credential_aad,
)
from app.payments.webhook_contracts import SANDBOX_PROVIDER_CODE


NOW = datetime(2026, 11, 23, 12, 0, tzinfo=timezone.utc)

ORG = uuid.UUID("11111111-1111-1111-1111-111111111111")
ENDPOINT = uuid.UUID("22222222-2222-2222-2222-222222222222")

ACCOUNT = "acct_sandbox_001"


def endpoint(**overrides):
    values = {
        "id": ENDPOINT,
        "organization_id": ORG,
        "provider_code": SANDBOX_PROVIDER_CODE,
        "provider_account_ref": ACCOUNT,
        "endpoint_token_sha256": "a" * 64,
        "status": "active",
        "created_at": NOW - timedelta(days=30),
        "disabled_at": None,
    }
    values.update(overrides)
    return EndpointSnapshot(**values)


def version(**overrides):
    values = {
        "id": uuid.uuid4(),
        "organization_id": ORG,
        "endpoint_id": ENDPOINT,
        "version": 1,
        "status": "active",
        "key_id": "primary",
        "created_at": NOW - timedelta(days=10),
        "activated_at": NOW - timedelta(days=10),
        "retired_at": None,
        "revoked_at": None,
        "verification_grace_until": None,
    }
    values.update(overrides)
    return CredentialVersionSnapshot(**values)


def pending(**overrides):
    base = {
        "version": 2,
        "status": "pending",
        "activated_at": None,
        "retired_at": None,
        "revoked_at": None,
        "verification_grace_until": None,
    }
    base.update(overrides)
    return version(**base)


def retired(grace_until, **overrides):
    """A retired version whose window ends at grace_until.

    The lifecycle times are derived from the window so that every
    fixture satisfies the snapshot invariants. What the tests vary
    is the window boundary, not the coherence of the row.
    """

    retired_at = grace_until - timedelta(hours=3)
    activated_at = retired_at - timedelta(days=1)

    base = {
        "status": "retired",
        "created_at": activated_at,
        "activated_at": activated_at,
        "retired_at": retired_at,
        "revoked_at": None,
        "verification_grace_until": grace_until,
    }
    base.update(overrides)
    return version(**base)


# --- A. Vocabulary -----------------------------------------------


def test_only_the_sandbox_simulator_is_supported():
    assert SUPPORTED_PROVIDER_CODES == frozenset(
        {SANDBOX_PROVIDER_CODE}
    )
    assert SANDBOX_PROVIDER_CODE == "sandbox_sim"


def test_statuses_match_the_database_check():
    from app.core.model_base import Base
    import app.models  # noqa: F401

    table = Base.metadata.tables[
        "payflow.provider_webhook_credentials"
    ]

    check = next(
        constraint
        for constraint in table.constraints
        if getattr(constraint, "name", "")
        == "ck_provider_webhook_credentials_status_valid"
    )

    text = str(check.sqltext)

    for status in CREDENTIAL_STATUSES:
        assert f"'{status}'" in text

    assert CREDENTIAL_STATUSES == frozenset(
        {"pending", "active", "retired", "revoked"}
    )
    assert VERIFYING_STATUSES == frozenset(
        {"active", "retired"}
    )
    assert ENDPOINT_STATUSES == frozenset(
        {"active", "disabled"}
    )


def test_provisioning_workflows_match_the_database_check():
    from app.core.model_base import Base
    import app.models  # noqa: F401

    table = Base.metadata.tables[
        "payflow.provider_webhook_credentials"
    ]

    check = next(
        constraint
        for constraint in table.constraints
        if getattr(constraint, "name", "")
        == "ck_provider_webhook_credentials_provisioned_by_valid"
    )

    text = str(check.sqltext)

    for workflow in PROVISIONING_WORKFLOWS:
        assert f"'{workflow}'" in text


def test_no_provisioning_workflow_names_a_user_or_a_role():
    """provisioned_by is audit metadata, never an identity claim."""
    for workflow in PROVISIONING_WORKFLOWS:
        lowered = workflow.lower()

        for forbidden in (
            "user",
            "merchant",
            "owner",
            "admin",
            "member",
            "role",
            "trusted",
        ):
            assert forbidden not in lowered, workflow


# --- B. Token and secret generation ------------------------------


def test_endpoint_tokens_are_unguessable_and_unique():
    tokens = {generate_endpoint_token() for _ in range(50)}

    assert len(tokens) == 50

    for token in tokens:
        assert len(token) == ENDPOINT_TOKEN_CHARS
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)


def test_endpoint_token_digest_is_hex_sha256():
    import hashlib

    token = generate_endpoint_token()

    digest = endpoint_token_digest(token)

    assert digest == hashlib.sha256(
        token.encode("ascii")
    ).hexdigest()
    assert re.fullmatch(r"[0-9a-f]{64}", digest)


def test_endpoint_token_digest_is_not_reversible_to_the_token():
    token = generate_endpoint_token()

    digest = endpoint_token_digest(token)

    assert token not in digest


@pytest.mark.parametrize(
    "candidate",
    ["", None, 42, "short", "x" * 44, "!" * 43, "A" * 42],
)
def test_endpoint_token_digest_rejects_malformed_tokens(candidate):
    with pytest.raises(ProviderCredentialPolicyError):
        endpoint_token_digest(candidate)


def test_signing_secrets_are_raw_bytes_of_full_length():
    secret = generate_signing_secret()

    assert type(secret) is bytes
    assert len(secret) == SIGNING_SECRET_BYTES

    # Long enough for the verifier's minimum.
    assert len(secret) >= 32

    assert len({generate_signing_secret() for _ in range(20)}) == 20


@pytest.mark.parametrize(
    "candidate",
    [
        "acct_1",
        "A",
        "a" * 128,
        "acct.one:two-three",
    ],
)
def test_account_references_accept_valid_shapes(candidate):
    assert is_provider_account_ref(candidate)


@pytest.mark.parametrize(
    "candidate",
    [
        "",
        None,
        42,
        "a" * 129,
        "_leading",
        "has space",
        "has\x1fseparator",
        "has\nnewline",
    ],
)
def test_account_references_reject_invalid_shapes(candidate):
    assert not is_provider_account_ref(candidate)


def test_account_reference_cannot_contain_the_aad_separator():
    """The separator must be impossible inside any bound field."""
    assert not is_provider_account_ref(
        "acct" + AAD_SEPARATOR.decode("latin-1") + "evil"
    )


# --- C. The AEAD binding -----------------------------------------


def aad(**overrides):
    values = {
        "organization_id": ORG,
        "provider_code": SANDBOX_PROVIDER_CODE,
        "provider_account_ref": ACCOUNT,
        "endpoint_id": ENDPOINT,
        "credential_id": uuid.UUID(int=7),
        "version": 1,
    }
    values.update(overrides)
    return provider_credential_aad(**values)


def test_aad_is_deterministic():
    assert aad() == aad()


def test_aad_is_sensitive_to_every_field():
    baseline = aad()

    variations = [
        aad(organization_id=uuid.UUID(int=99)),
        aad(provider_account_ref="acct_other"),
        aad(endpoint_id=uuid.UUID(int=98)),
        aad(credential_id=uuid.UUID(int=97)),
        aad(version=2),
    ]

    for variant in variations:
        assert variant != baseline

    assert len(set(variations)) == len(variations)


def test_aad_is_unambiguous_across_a_field_matrix():
    """No two distinct identities may produce the same AAD."""
    organizations = [uuid.UUID(int=1), uuid.UUID(int=2)]
    accounts = ["a", "ab", "a.b"]
    endpoints = [uuid.UUID(int=3), uuid.UUID(int=4)]
    credentials = [uuid.UUID(int=5), uuid.UUID(int=6)]
    versions = [1, 2, 11]

    produced = [
        aad(
            organization_id=organization,
            provider_account_ref=account,
            endpoint_id=endpoint_id,
            credential_id=credential_id,
            version=number,
        )
        for organization, account, endpoint_id, credential_id, number
        in itertools.product(
            organizations,
            accounts,
            endpoints,
            credentials,
            versions,
        )
    ]

    assert len(set(produced)) == len(produced)


def test_aad_carries_a_domain_prefix_and_terminator():
    value = aad()

    assert value.startswith(
        b"payflow.provider_webhook_credential.v1"
    )
    assert value.endswith(AAD_SEPARATOR)


def test_aad_does_not_contain_the_signing_secret():
    """The AAD is stored as a digest; it must carry no secret."""
    value = aad()

    assert b"secret" not in value.lower()


@pytest.mark.parametrize(
    "overrides",
    [
        {"organization_id": uuid.UUID(int=0)},
        {"organization_id": "not-a-uuid"},
        {"endpoint_id": uuid.UUID(int=0)},
        {"credential_id": uuid.UUID(int=0)},
        {"provider_code": "stripe"},
        {"provider_code": "sandbox"},
        {"provider_account_ref": ""},
        {"provider_account_ref": "has space"},
        {"version": 0},
        {"version": -1},
        {"version": MAX_VERSION + 1},
        {"version": True},
        {"version": "1"},
        {"version": 1.0},
    ],
)
def test_aad_rejects_invalid_identities(overrides):
    with pytest.raises(ValueError):
        aad(**overrides)


def test_aad_rejects_the_legacy_creator_provider_code():
    """The attempt creator's 'sandbox' is not a verified identity."""
    from app.services.payment_attempts import (
        SANDBOX_PROVIDER_CODE as CREATOR_CODE,
    )

    assert CREATOR_CODE == "sandbox"
    assert CREATOR_CODE not in SUPPORTED_PROVIDER_CODES

    with pytest.raises(ValueError):
        aad(provider_code=CREATOR_CODE)


# --- D. Endpoint snapshot invariants -----------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"id": uuid.UUID(int=0)},
        {"organization_id": uuid.UUID(int=0)},
        {"provider_code": "sandbox"},
        {"provider_code": "stripe"},
        {"provider_account_ref": ""},
        {"provider_account_ref": "has space"},
        {"endpoint_token_sha256": "A" * 64},
        {"endpoint_token_sha256": "a" * 63},
        {"endpoint_token_sha256": ""},
        {"status": "paused"},
        {"created_at": datetime(2026, 11, 23)},
        {"status": "disabled", "disabled_at": None},
        {"status": "active", "disabled_at": NOW},
    ],
)
def test_endpoint_snapshot_rejects_invalid_rows(overrides):
    with pytest.raises((CredentialInvariantViolation, ValueError)):
        endpoint(**overrides)


def test_a_disabled_endpoint_snapshot_is_representable():
    built = endpoint(status="disabled", disabled_at=NOW)

    assert built.status == "disabled"


# --- E. Credential version invariants ----------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"id": uuid.UUID(int=0)},
        {"organization_id": uuid.UUID(int=0)},
        {"endpoint_id": uuid.UUID(int=0)},
        {"version": 0},
        {"version": MAX_VERSION + 1},
        {"version": True},
        {"status": "expired"},
        {"key_id": ""},
        {"key_id": None},
        {"created_at": datetime(2026, 11, 23)},
    ],
)
def test_version_snapshot_rejects_invalid_rows(overrides):
    with pytest.raises((CredentialInvariantViolation, ValueError)):
        version(**overrides)


def test_a_pending_version_may_not_carry_lifecycle_times():
    for overrides in (
        {"activated_at": NOW},
        {"retired_at": NOW},
        {"revoked_at": NOW},
        {"verification_grace_until": NOW},
    ):
        with pytest.raises(CredentialInvariantViolation):
            pending(**overrides)


def test_an_active_version_requires_an_activation_time():
    with pytest.raises(CredentialInvariantViolation):
        version(status="active", activated_at=None)


def test_an_active_version_may_not_be_retired_or_revoked():
    with pytest.raises(CredentialInvariantViolation):
        version(status="active", retired_at=NOW)

    with pytest.raises(CredentialInvariantViolation):
        version(status="active", revoked_at=NOW)


def test_a_retired_version_requires_a_grace_window():
    with pytest.raises(CredentialInvariantViolation):
        version(
            status="retired",
            activated_at=NOW - timedelta(days=5),
            retired_at=NOW,
            verification_grace_until=None,
        )


def test_a_grace_window_must_follow_retirement():
    with pytest.raises(CredentialInvariantViolation):
        version(
            status="retired",
            activated_at=NOW - timedelta(days=5),
            retired_at=NOW,
            verification_grace_until=NOW,
        )


def test_a_revoked_version_requires_a_revocation_time():
    with pytest.raises(CredentialInvariantViolation):
        version(status="revoked", revoked_at=None)


def test_activation_may_not_precede_creation():
    with pytest.raises(CredentialInvariantViolation):
        version(
            created_at=NOW,
            activated_at=NOW - timedelta(seconds=1),
        )


def test_retirement_may_not_precede_activation():
    with pytest.raises(CredentialInvariantViolation):
        version(
            status="retired",
            created_at=NOW - timedelta(days=10),
            activated_at=NOW,
            retired_at=NOW - timedelta(days=1),
            verification_grace_until=NOW + timedelta(days=1),
        )


# --- F. Which versions may verify --------------------------------


def test_an_active_version_verifies():
    active = version()

    candidates = plan_verification_candidates(
        endpoint(),
        [active],
        now=NOW,
    )

    assert len(candidates) == 1
    assert candidates[0].credential_id == active.id
    assert candidates[0].status == "active"


def test_a_pending_version_never_verifies():
    """An unconfirmed secret must not widen the accepted set."""
    with pytest.raises(NoVerifyingCredential):
        plan_verification_candidates(
            endpoint(),
            [pending()],
            now=NOW,
        )


def test_a_revoked_version_never_verifies():
    with pytest.raises(NoVerifyingCredential):
        plan_verification_candidates(
            endpoint(),
            [
                version(
                    status="revoked",
                    activated_at=NOW - timedelta(days=5),
                    revoked_at=NOW - timedelta(minutes=1),
                )
            ],
            now=NOW,
        )


def test_a_revoked_version_gets_no_grace_window():
    """Revocation is for compromise, so it is immediate."""
    revoked = version(
        status="revoked",
        activated_at=NOW - timedelta(days=5),
        revoked_at=NOW - timedelta(seconds=1),
        verification_grace_until=NOW + timedelta(days=1),
    )

    with pytest.raises(NoVerifyingCredential):
        plan_verification_candidates(
            endpoint(),
            [revoked],
            now=NOW,
        )


def test_a_retired_version_verifies_inside_its_grace_window():
    active = version(version=2)
    old = retired(
        NOW + timedelta(hours=1),
        version=1,
    )

    candidates = plan_verification_candidates(
        endpoint(),
        [old, active],
        now=NOW,
    )

    assert len(candidates) == 2

    # Active is tried first.
    assert candidates[0].credential_id == active.id
    assert candidates[1].credential_id == old.id


def test_a_retired_version_stops_verifying_after_its_window():
    active = version(version=2)
    old = retired(
        NOW - timedelta(seconds=1),
        version=1,
    )

    candidates = plan_verification_candidates(
        endpoint(),
        [old, active],
        now=NOW,
    )

    assert len(candidates) == 1
    assert candidates[0].credential_id == active.id


def test_the_grace_boundary_is_exclusive():
    old = retired(NOW, version=1)

    with pytest.raises(NoVerifyingCredential):
        plan_verification_candidates(
            endpoint(),
            [old],
            now=NOW,
        )


def test_retired_versions_are_ordered_newest_first():
    active = version(version=5)

    older = [
        retired(NOW + timedelta(hours=1), version=number)
        for number in (2, 4, 3)
    ]

    candidates = plan_verification_candidates(
        endpoint(),
        older + [active],
        now=NOW,
    )

    assert [candidate.version for candidate in candidates] == [
        5,
        4,
        3,
        2,
    ]


def test_a_disabled_endpoint_verifies_nothing():
    with pytest.raises(EndpointUnavailable):
        plan_verification_candidates(
            endpoint(status="disabled", disabled_at=NOW),
            [version()],
            now=NOW,
        )


def test_no_versions_at_all_verifies_nothing():
    with pytest.raises(NoVerifyingCredential):
        plan_verification_candidates(
            endpoint(),
            [],
            now=NOW,
        )


def test_a_version_from_another_endpoint_is_a_corruption_signal():
    foreign = version(endpoint_id=uuid.UUID(int=55))

    with pytest.raises(CredentialInvariantViolation):
        plan_verification_candidates(
            endpoint(),
            [foreign],
            now=NOW,
        )


def test_a_version_from_another_tenant_is_a_corruption_signal():
    foreign = version(organization_id=uuid.UUID(int=56))

    with pytest.raises(CredentialInvariantViolation):
        plan_verification_candidates(
            endpoint(),
            [foreign],
            now=NOW,
        )


def test_two_active_versions_is_a_corruption_signal():
    with pytest.raises(CredentialInvariantViolation):
        plan_verification_candidates(
            endpoint(),
            [version(version=1), version(version=2)],
            now=NOW,
        )


def test_two_pending_versions_is_a_corruption_signal():
    with pytest.raises(CredentialInvariantViolation):
        plan_verification_candidates(
            endpoint(),
            [pending(version=2), pending(version=3)],
            now=NOW,
        )


def test_duplicate_version_numbers_is_a_corruption_signal():
    with pytest.raises(CredentialInvariantViolation):
        plan_verification_candidates(
            endpoint(),
            [
                version(version=1),
                retired(NOW + timedelta(hours=1), version=1),
            ],
            now=NOW,
        )


def test_candidate_planning_requires_an_aware_now():
    with pytest.raises(ValueError):
        plan_verification_candidates(
            endpoint(),
            [version()],
            now=datetime(2026, 11, 23, 12, 0),
        )


def test_candidate_planning_rejects_foreign_objects():
    with pytest.raises(ValueError):
        plan_verification_candidates(
            endpoint(),
            [object()],
            now=NOW,
        )

    with pytest.raises(ValueError):
        plan_verification_candidates(
            object(),
            [version()],
            now=NOW,
        )


# --- G. Rotation -------------------------------------------------


def test_rotation_from_nothing_starts_at_version_one():
    plan = plan_rotation(endpoint(), [])

    assert plan.next_version == 1
    assert plan.current_active_credential_id is None
    assert plan.endpoint_id == ENDPOINT


def test_rotation_increments_past_the_highest_version():
    active = version(version=3)
    old = retired(NOW - timedelta(days=1), version=2)

    plan = plan_rotation(endpoint(), [old, active])

    assert plan.next_version == 4
    assert plan.current_active_credential_id == active.id


def test_rotation_refuses_while_a_pending_version_exists():
    """Two unconfirmed secrets makes the provider's state unknown."""
    with pytest.raises(RotationRejected):
        plan_rotation(
            endpoint(),
            [version(version=1), pending(version=2)],
        )


def test_rotation_refuses_on_a_disabled_endpoint():
    with pytest.raises(RotationRejected):
        plan_rotation(
            endpoint(status="disabled", disabled_at=NOW),
            [],
        )


def test_rotation_refuses_at_the_version_ceiling():
    with pytest.raises(RotationRejected):
        plan_rotation(
            endpoint(),
            [version(version=MAX_VERSION)],
        )


# --- H. Activation -----------------------------------------------


def test_activation_promotes_pending_and_retires_the_active():
    active = version(version=1)
    candidate = pending(version=2)

    plan = plan_activation(
        endpoint(),
        [active, candidate],
        pending_credential_id=candidate.id,
        now=NOW,
    )

    assert plan.activate_credential_id == candidate.id
    assert plan.retire_credential_id == active.id
    assert plan.activated_at == NOW
    assert plan.verification_grace_until == NOW + timedelta(
        seconds=DEFAULT_GRACE_SECONDS
    )


def test_a_first_activation_retires_nothing():
    candidate = pending(version=1)

    plan = plan_activation(
        endpoint(),
        [candidate],
        pending_credential_id=candidate.id,
        now=NOW,
    )

    assert plan.retire_credential_id is None

    # With nothing retired there is no window to grant.
    assert plan.verification_grace_until is None


def test_activation_honours_a_custom_grace_window():
    active = version(version=1)
    candidate = pending(version=2)

    plan = plan_activation(
        endpoint(),
        [active, candidate],
        pending_credential_id=candidate.id,
        now=NOW,
        grace_seconds=MIN_GRACE_SECONDS,
    )

    assert plan.verification_grace_until == NOW + timedelta(
        seconds=MIN_GRACE_SECONDS
    )


@pytest.mark.parametrize(
    "grace",
    [
        0,
        -1,
        MIN_GRACE_SECONDS - 1,
        MAX_GRACE_SECONDS + 1,
        True,
        1.5,
        "3600",
        None,
    ],
)
def test_activation_bounds_the_grace_window(grace):
    """An unbounded window keeps a rotated-out secret valid."""
    active = version(version=1)
    candidate = pending(version=2)

    with pytest.raises(RotationRejected):
        plan_activation(
            endpoint(),
            [active, candidate],
            pending_credential_id=candidate.id,
            now=NOW,
            grace_seconds=grace,
        )


def test_activation_requires_a_pending_version():
    active = version(version=1)

    with pytest.raises(RotationRejected):
        plan_activation(
            endpoint(),
            [active],
            pending_credential_id=active.id,
            now=NOW,
        )


def test_activation_rejects_an_unknown_credential():
    candidate = pending(version=2)

    with pytest.raises(RotationRejected):
        plan_activation(
            endpoint(),
            [candidate],
            pending_credential_id=uuid.uuid4(),
            now=NOW,
        )


def test_activation_refuses_to_promote_an_older_version():
    """A downgrade would reinstate a secret already rotated past."""
    active = version(version=5)
    stale = pending(version=2)

    with pytest.raises(RotationRejected):
        plan_activation(
            endpoint(),
            [active, stale],
            pending_credential_id=stale.id,
            now=NOW,
        )


def test_activation_refuses_on_a_disabled_endpoint():
    candidate = pending(version=1)

    with pytest.raises(RotationRejected):
        plan_activation(
            endpoint(status="disabled", disabled_at=NOW),
            [candidate],
            pending_credential_id=candidate.id,
            now=NOW,
        )


def test_activation_requires_an_aware_now():
    candidate = pending(version=1)

    with pytest.raises(ValueError):
        plan_activation(
            endpoint(),
            [candidate],
            pending_credential_id=candidate.id,
            now=datetime(2026, 11, 23, 12, 0),
        )


def test_a_full_rotation_cycle_is_consistent():
    """Rotate, activate, then confirm both versions verify."""
    active = version(version=1)

    rotation = plan_rotation(endpoint(), [active])

    candidate = pending(version=rotation.next_version)

    activation = plan_activation(
        endpoint(),
        [active, candidate],
        pending_credential_id=candidate.id,
        now=NOW,
    )

    # Apply the plan to build the post-transition state.
    promoted = version(
        id=candidate.id,
        version=candidate.version,
        status="active",
        created_at=candidate.created_at,
        activated_at=activation.activated_at,
    )

    demoted = version(
        id=active.id,
        version=active.version,
        status="retired",
        activated_at=active.activated_at,
        retired_at=activation.activated_at,
        verification_grace_until=(
            activation.verification_grace_until
        ),
    )

    candidates = plan_verification_candidates(
        endpoint(),
        [demoted, promoted],
        now=NOW + timedelta(minutes=5),
    )

    assert [candidate.version for candidate in candidates] == [
        2,
        1,
    ]

    # After the window, only the new version verifies.
    later = plan_verification_candidates(
        endpoint(),
        [demoted, promoted],
        now=activation.verification_grace_until
        + timedelta(seconds=1),
    )

    assert [candidate.version for candidate in later] == [2]
