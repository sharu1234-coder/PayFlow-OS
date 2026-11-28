"""Merchant API credential scope and usability policy tests.

Offline. No database, no network.

The central property here is that an API key can never hold more
authority than the human who created it, and can never hold the
permissions that would make key theft self-escalating.
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.credentials.api_key_format import generate_api_key
from app.credentials.api_key_policy import (
    API_FORBIDDEN_SCOPES,
    API_GRANTABLE_SCOPES,
    CREDENTIAL_STATUSES,
    MAX_CREDENTIAL_LIFETIME_DAYS,
    MAX_SCOPES_PER_CREDENTIAL,
    MIN_CREDENTIAL_LIFETIME_DAYS,
    REJECTION_REASONS,
    ApiCredentialSnapshot,
    ApiKeyRejected,
    MerchantApiPrincipal,
    ScopeGrantRejected,
    authorize_api_key,
    plan_expiry,
    plan_scope_grant,
)
from app.services.organization_rbac import (
    ALL_PERMISSIONS,
    ROLE_PERMISSIONS,
    permissions_for_role,
)


NOW = datetime(2026, 11, 23, 12, 0, tzinfo=timezone.utc)

LOCATOR = "pf_sk_sbx_" + "0" * 16


def snapshot(**overrides):
    values = {
        "organization_id": uuid.uuid4(),
        "key_identifier": LOCATOR,
        "environment": "sandbox",
        "status": "active",
        "scopes": frozenset({"payments.read"}),
        "created_at": NOW - timedelta(days=1),
        "expires_at": NOW + timedelta(days=30),
        "revoked_at": None,
    }
    values.update(overrides)
    return ApiCredentialSnapshot(**values)


# --- A. The scope vocabulary is a deliberate partition -----------


def test_grantable_and_forbidden_partition_the_rbac_vocabulary():
    """Adding an RBAC permission must not silently widen keys.

    If a new permission is added to ALL_PERMISSIONS without a
    decision about API keys, this test fails and forces the
    decision to be made explicitly.
    """

    assert not (API_GRANTABLE_SCOPES & API_FORBIDDEN_SCOPES)
    assert (
        API_GRANTABLE_SCOPES | API_FORBIDDEN_SCOPES
    ) == ALL_PERMISSIONS


def test_credential_management_is_never_grantable():
    """A key that can mint keys makes theft self-escalating."""
    assert "credentials.manage" in API_FORBIDDEN_SCOPES
    assert "credentials.manage" not in API_GRANTABLE_SCOPES


def test_membership_and_billing_control_are_never_grantable():
    for permission in (
        "members.manage",
        "members.read",
        "organizations.manage",
        "billing.manage",
    ):
        assert permission in API_FORBIDDEN_SCOPES
        assert permission not in API_GRANTABLE_SCOPES


def test_no_reference_assignment_scope_exists():
    """The disabled trusted-writer permission must not appear."""
    for vocabulary in (
        API_GRANTABLE_SCOPES,
        API_FORBIDDEN_SCOPES,
        ALL_PERMISSIONS,
    ):
        assert "payments.assign_reference" not in vocabulary

    for permissions in ROLE_PERMISSIONS.values():
        assert "payments.assign_reference" not in permissions


def test_grantable_scopes_are_a_strict_subset_of_rbac():
    assert API_GRANTABLE_SCOPES < ALL_PERMISSIONS


# --- B. A grant cannot exceed the granter ------------------------


def test_owner_can_grant_every_grantable_scope():
    granted = plan_scope_grant(
        API_GRANTABLE_SCOPES,
        permissions_for_role("owner"),
    )

    assert granted == API_GRANTABLE_SCOPES


def test_a_viewer_cannot_grant_payment_creation():
    """A viewer holds payments.read but not payments.create."""
    viewer = permissions_for_role("viewer")

    assert "payments.read" in viewer
    assert "payments.create" not in viewer

    assert plan_scope_grant({"payments.read"}, viewer) == frozenset(
        {"payments.read"}
    )

    with pytest.raises(ScopeGrantRejected):
        plan_scope_grant({"payments.create"}, viewer)


def test_a_developer_cannot_grant_refunds():
    developer = permissions_for_role("developer")

    assert "refunds.request" not in developer

    with pytest.raises(ScopeGrantRejected):
        plan_scope_grant({"refunds.request"}, developer)


def test_an_unknown_role_can_grant_nothing():
    for scope in API_GRANTABLE_SCOPES:
        with pytest.raises(ScopeGrantRejected):
            plan_scope_grant(
                {scope},
                permissions_for_role("not-a-role"),
            )


def test_forbidden_scopes_are_rejected_even_for_an_owner():
    owner = permissions_for_role("owner")

    for scope in API_FORBIDDEN_SCOPES:
        assert scope in owner, scope

        with pytest.raises(ScopeGrantRejected):
            plan_scope_grant({scope}, owner)


def test_a_forbidden_scope_poisons_the_whole_request():
    """A partial grant would silently give less than asked."""
    with pytest.raises(ScopeGrantRejected):
        plan_scope_grant(
            {"payments.read", "credentials.manage"},
            permissions_for_role("owner"),
        )


@pytest.mark.parametrize(
    "requested",
    [
        set(),
        frozenset(),
        [],
        {"nonsense"},
        {"payments.read", "nonsense"},
        {"PAYMENTS.READ"},
        {1},
        "payments.read",
        b"payments.read",
        None,
        42,
    ],
)
def test_scope_grant_rejects_invalid_requests(requested):
    with pytest.raises(ScopeGrantRejected):
        plan_scope_grant(
            requested,
            permissions_for_role("owner"),
        )


@pytest.mark.parametrize(
    "granter",
    ["payments.read", b"x", None, 42],
)
def test_scope_grant_rejects_invalid_granter_permissions(granter):
    with pytest.raises(ScopeGrantRejected):
        plan_scope_grant({"payments.read"}, granter)


def test_scope_grant_bounds_the_scope_count():
    oversized = {
        f"scope-{index}"
        for index in range(MAX_SCOPES_PER_CREDENTIAL + 1)
    }

    with pytest.raises(ScopeGrantRejected):
        plan_scope_grant(oversized, ALL_PERMISSIONS)


def test_scope_grant_returns_an_immutable_set():
    granted = plan_scope_grant(
        {"payments.read"},
        permissions_for_role("owner"),
    )

    assert isinstance(granted, frozenset)


# --- C. Expiry is bounded ----------------------------------------


def test_expiry_follows_creation():
    expires = plan_expiry(NOW, 30)

    assert expires == NOW + timedelta(days=30)
    assert expires > NOW


@pytest.mark.parametrize(
    "lifetime",
    [
        0,
        -1,
        MIN_CREDENTIAL_LIFETIME_DAYS - 1,
        MAX_CREDENTIAL_LIFETIME_DAYS + 1,
        10_000,
        True,
        1.5,
        "30",
        None,
    ],
)
def test_expiry_rejects_out_of_range_lifetimes(lifetime):
    with pytest.raises(ScopeGrantRejected):
        plan_expiry(NOW, lifetime)


def test_expiry_accepts_the_boundaries():
    assert plan_expiry(NOW, MIN_CREDENTIAL_LIFETIME_DAYS)
    assert plan_expiry(NOW, MAX_CREDENTIAL_LIFETIME_DAYS)


def test_expiry_requires_an_aware_creation_time():
    with pytest.raises(ValueError):
        plan_expiry(datetime(2026, 11, 23, 12, 0), 30)


# --- D. Snapshot invariants mirror the database ------------------


def test_a_valid_snapshot_normalizes_its_scopes():
    built = snapshot(scopes=["payments.read", "payments.read"])

    assert built.scopes == frozenset({"payments.read"})
    assert isinstance(built.scopes, frozenset)


@pytest.mark.parametrize(
    "overrides",
    [
        {"organization_id": uuid.UUID(int=0)},
        {"organization_id": "not-a-uuid"},
        {"key_identifier": "nonsense"},
        {"key_identifier": ""},
        {"environment": "production"},
        {"status": "suspended"},
        {"scopes": frozenset()},
        {"scopes": frozenset({"credentials.manage"})},
        {"scopes": frozenset({"unknown.scope"})},
        {"scopes": "payments.read"},
        {"created_at": datetime(2026, 11, 23, 12, 0)},
        {"expires_at": datetime(2026, 11, 23, 12, 0)},
        {"expires_at": NOW - timedelta(days=30)},
    ],
)
def test_snapshot_rejects_rows_violating_an_invariant(overrides):
    with pytest.raises(ValueError):
        snapshot(**overrides)


def test_snapshot_rejects_too_many_scopes():
    with pytest.raises(ValueError):
        snapshot(
            scopes=frozenset(
                f"scope-{index}"
                for index in range(MAX_SCOPES_PER_CREDENTIAL + 1)
            )
        )


def test_snapshot_requires_status_and_revocation_to_agree():
    # Revoked without a timestamp.
    with pytest.raises(ValueError):
        snapshot(status="revoked", revoked_at=None)

    # Active with a timestamp.
    with pytest.raises(ValueError):
        snapshot(status="active", revoked_at=NOW)

    # Both directions satisfied.
    assert snapshot(status="revoked", revoked_at=NOW)


def test_snapshot_rejects_an_environment_locator_mismatch():
    """A mislabelled credential is sandbox/live confusion."""
    with pytest.raises(ValueError):
        snapshot(
            environment="live",
            key_identifier="pf_sk_sbx_" + "0" * 16,
        )

    with pytest.raises(ValueError):
        snapshot(
            environment="sandbox",
            key_identifier="pf_sk_live_" + "0" * 16,
        )


def test_snapshot_accepts_a_consistent_live_row():
    built = snapshot(
        environment="live",
        key_identifier="pf_sk_live_" + "0" * 16,
    )

    assert built.environment == "live"


def test_statuses_match_the_database_check():
    from app.core.model_base import Base
    import app.models  # noqa: F401

    table = Base.metadata.tables[
        "payflow.merchant_api_credentials"
    ]

    status_check = next(
        constraint
        for constraint in table.constraints
        if getattr(constraint, "name", "")
        == "ck_merchant_api_credentials_status_valid"
    )

    text = str(status_check.sqltext)

    for status in CREDENTIAL_STATUSES:
        assert f"'{status}'" in text

    assert CREDENTIAL_STATUSES == frozenset(
        {"active", "revoked"}
    )


# --- E. Usability decisions --------------------------------------


def test_an_active_in_date_credential_authorizes():
    built = snapshot(scopes=frozenset({"payments.read"}))

    principal = authorize_api_key(
        built,
        required_scope="payments.read",
        now=NOW,
        expected_environment="sandbox",
    )

    assert isinstance(principal, MerchantApiPrincipal)
    assert principal.organization_id == built.organization_id
    assert principal.key_identifier == LOCATOR
    assert principal.environment == "sandbox"
    assert principal.granted_scopes == frozenset(
        {"payments.read"}
    )


def test_a_revoked_credential_is_rejected():
    built = snapshot(status="revoked", revoked_at=NOW)

    with pytest.raises(ApiKeyRejected) as caught:
        authorize_api_key(
            built,
            required_scope="payments.read",
            now=NOW,
            expected_environment="sandbox",
        )

    assert caught.value.reason == "not_active"


def test_an_expired_credential_is_rejected():
    built = snapshot(
        created_at=NOW - timedelta(days=100),
        expires_at=NOW - timedelta(seconds=1),
    )

    with pytest.raises(ApiKeyRejected) as caught:
        authorize_api_key(
            built,
            required_scope="payments.read",
            now=NOW,
            expected_environment="sandbox",
        )

    assert caught.value.reason == "expired"


def test_expiry_is_exclusive_at_the_boundary():
    """A credential expiring exactly now must not authorize."""
    built = snapshot(
        created_at=NOW - timedelta(days=1),
        expires_at=NOW,
    )

    with pytest.raises(ApiKeyRejected):
        authorize_api_key(
            built,
            required_scope="payments.read",
            now=NOW,
            expected_environment="sandbox",
        )


def test_an_environment_mismatch_is_rejected():
    built = snapshot(
        environment="live",
        key_identifier="pf_sk_live_" + "0" * 16,
    )

    with pytest.raises(ApiKeyRejected) as caught:
        authorize_api_key(
            built,
            required_scope="payments.read",
            now=NOW,
            expected_environment="sandbox",
        )

    assert caught.value.reason == "environment_mismatch"


def test_an_insufficient_scope_is_rejected():
    built = snapshot(scopes=frozenset({"payments.read"}))

    with pytest.raises(ApiKeyRejected) as caught:
        authorize_api_key(
            built,
            required_scope="payments.create",
            now=NOW,
            expected_environment="sandbox",
        )

    assert caught.value.reason == "scope_insufficient"


def test_holding_one_scope_does_not_imply_another():
    built = snapshot(
        scopes=frozenset({"payments.read", "reports.read"})
    )

    for required in ("payments.create", "refunds.request"):
        with pytest.raises(ApiKeyRejected):
            authorize_api_key(
                built,
                required_scope=required,
                now=NOW,
                expected_environment="sandbox",
            )


def test_requiring_an_ungrantable_scope_is_a_programming_error():
    """It must not be reported as a mere authorization failure."""
    built = snapshot()

    for scope in API_FORBIDDEN_SCOPES | {"nonsense"}:
        with pytest.raises(ValueError):
            authorize_api_key(
                built,
                required_scope=scope,
                now=NOW,
                expected_environment="sandbox",
            )


def test_authorization_rejects_invalid_arguments():
    built = snapshot()

    with pytest.raises(ValueError):
        authorize_api_key(
            built,
            required_scope="payments.read",
            now=datetime(2026, 11, 23, 12, 0),
            expected_environment="sandbox",
        )

    with pytest.raises(ValueError):
        authorize_api_key(
            built,
            required_scope="payments.read",
            now=NOW,
            expected_environment="production",
        )

    for candidate in (None, "snapshot", 42, object()):
        with pytest.raises(ValueError):
            authorize_api_key(
                candidate,
                required_scope="payments.read",
                now=NOW,
                expected_environment="sandbox",
            )


def test_rejection_reasons_are_from_the_sanitized_set():
    with pytest.raises(ValueError):
        ApiKeyRejected("some_new_reason")

    for reason in REJECTION_REASONS:
        assert ApiKeyRejected(reason).reason == reason


def test_rejection_message_does_not_disclose_the_reason():
    """The caller gets an opaque failure; the code is for logs."""
    for reason in REJECTION_REASONS:
        error = ApiKeyRejected(reason)

        assert str(error) == "API credential rejected"
        assert reason not in str(error)


# --- F. A merchant principal is not a provider principal ---------


def test_a_merchant_principal_carries_no_provider_evidence():
    principal = authorize_api_key(
        snapshot(),
        required_scope="payments.read",
        now=NOW,
        expected_environment="sandbox",
    )

    fields = set(
        MerchantApiPrincipal.__dataclass_fields__
    )

    assert fields == {
        "organization_id",
        "key_identifier",
        "environment",
        "granted_scopes",
    }

    for forbidden in (
        "provider_code",
        "provider_account_ref",
        "signature",
        "signing_secret",
        "trusted",
        "is_trusted",
        "provider_evidence",
        "credential_id",
        "endpoint_id",
    ):
        assert forbidden not in fields
        assert not hasattr(principal, forbidden)


def test_a_merchant_principal_does_not_satisfy_the_writer_boundary():
    """The disabled reference writer must stay disabled.

    A merchant principal is the strongest caller identity the
    application can build today. Feeding it to the boundary must
    still fail closed.
    """

    from app.payments.reference_assignment_policy import (
        SANDBOX_REFERENCE_PROVIDER,
        ReferenceIdentity,
    )
    from app.services.reference_assignment_boundary import (
        ReferenceAssignmentUnavailable,
        assign_sandbox_payment_reference,
    )

    principal = authorize_api_key(
        snapshot(scopes=frozenset({"payments.create"})),
        required_scope="payments.create",
        now=NOW,
        expected_environment="sandbox",
    )

    with pytest.raises(ReferenceAssignmentUnavailable):
        assign_sandbox_payment_reference(
            None,
            organization_id=principal.organization_id,
            attempt_id=uuid.uuid4(),
            target=ReferenceIdentity(
                organization_id=principal.organization_id,
                provider_code=SANDBOX_REFERENCE_PROVIDER,
                provider_payment_id="sim_pay_" + "0" * 32,
            ),
        )


def test_a_real_generated_key_builds_a_valid_snapshot():
    """End to end from minted material to an authorized principal."""
    material = generate_api_key("sandbox")

    built = snapshot(
        key_identifier=material.key_identifier,
        scopes=frozenset({"payments.create"}),
    )

    principal = authorize_api_key(
        built,
        required_scope="payments.create",
        now=NOW,
        expected_environment="sandbox",
    )

    assert principal.key_identifier == material.key_identifier
