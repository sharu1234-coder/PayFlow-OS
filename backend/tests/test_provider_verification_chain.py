"""The provider authentication chain, end to end, offline.

Real AES-256-GCM sealing and real HMAC-SHA256 signatures. No
database, no network, no HTTP route.

This exercises the part of the chain that decides trust: given an
endpoint row and its credential versions, which signature is
accepted and which is not. The database-bound steps are excluded
deliberately, and the privilege that would make them reachable is
not granted by the credential migration.
"""

import hashlib
import hmac
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.core.key_management import (
    EncryptionKeyring,
    KeyManagementUnavailable,
    SealedSecret,
)
from app.credentials.provider_credential_policy import (
    CredentialInvariantViolation,
    CredentialVersionSnapshot,
    EndpointSnapshot,
    provider_credential_aad,
)
from app.payments.webhook_contracts import (
    MAX_EVENT_AGE_SECONDS,
    MAX_FUTURE_SKEW_SECONDS,
    SANDBOX_PROVIDER_CODE,
)
from app.services.provider_webhook_credentials import (
    ResolvedEndpoint,
    open_signing_secret,
)
from app.services.provider_webhook_verification import (
    MAX_VERIFICATION_ATTEMPTS,
    AuthenticatedProviderEvidence,
    ProviderAuthenticationError,
    authenticate_provider_event,
)


NOW_EPOCH = 1795000000
NOW = datetime.fromtimestamp(NOW_EPOCH, tz=timezone.utc)

ORG = uuid.UUID("11111111-1111-1111-1111-111111111111")
ENDPOINT_ID = uuid.UUID("22222222-2222-2222-2222-222222222222")

ACCOUNT = "acct_sandbox_001"

OBJECT_ID = "sim_pay_" + "a" * 32


def material(seed: int) -> bytes:
    return bytes([(seed + index) % 255 + 1 for index in range(32)])


def keyring(extra: bool = False) -> EncryptionKeyring:
    keys = {"primary": material(1)}

    if extra:
        keys["secondary"] = material(90)

    return EncryptionKeyring(keys, "primary")


def endpoint_snapshot(**overrides) -> EndpointSnapshot:
    values = {
        "id": ENDPOINT_ID,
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


def version_snapshot(**overrides) -> CredentialVersionSnapshot:
    values = {
        "id": uuid.uuid4(),
        "organization_id": ORG,
        "endpoint_id": ENDPOINT_ID,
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


def seal_for(
    version: CredentialVersionSnapshot,
    secret: bytes,
    ring: EncryptionKeyring,
    endpoint: EndpointSnapshot,
) -> SealedSecret:
    aad = provider_credential_aad(
        organization_id=endpoint.organization_id,
        provider_code=endpoint.provider_code,
        provider_account_ref=endpoint.provider_account_ref,
        endpoint_id=endpoint.id,
        credential_id=version.id,
        version=version.version,
    )

    return ring.seal(plaintext=secret, aad=aad, key_id=version.key_id)


def resolved(
    versions,
    secrets,
    ring: EncryptionKeyring,
    endpoint: EndpointSnapshot | None = None,
) -> ResolvedEndpoint:
    """Build a ResolvedEndpoint with genuinely sealed secrets."""

    target = endpoint if endpoint is not None else endpoint_snapshot()

    sealed = {
        version.id: seal_for(version, secrets[version.id], ring, target)
        for version in versions
    }

    return ResolvedEndpoint(
        endpoint=target,
        versions=tuple(versions),
        sealed=sealed,
    )


def event_body(
    *,
    organization_id=ORG,
    event_id="evt_001",
    event_type="payment.succeeded",
    provider_object_id=OBJECT_ID,
    occurred_at=None,
    provider_code=SANDBOX_PROVIDER_CODE,
) -> bytes:
    payload = {
        "event_id": event_id,
        "organization_id": str(organization_id),
        "provider_code": provider_code,
        "event_type": event_type,
        "provider_object_id": provider_object_id,
        "occurred_at": (
            NOW_EPOCH if occurred_at is None else occurred_at
        ),
    }

    return json.dumps(payload).encode("utf-8")


def sign(secret: bytes, raw_body: bytes, timestamp: str) -> str:
    digest = hmac.new(
        secret,
        b"v1." + timestamp.encode("ascii") + b"." + raw_body,
        hashlib.sha256,
    ).hexdigest()

    return f"v1={digest}"


def single_active(ring, secret=None):
    """One active version with a sealed secret. Returns both."""
    secret = secret if secret is not None else material(50)
    version = version_snapshot()

    return (
        resolved([version], {version.id: secret}, ring),
        version,
        secret,
    )


# --- A. The happy path -------------------------------------------


def test_a_correctly_signed_event_authenticates():
    ring = keyring()
    bundle, version, secret = single_active(ring)

    body = event_body()
    timestamp = str(NOW_EPOCH)

    evidence = authenticate_provider_event(
        bundle,
        keyring=ring,
        timestamp=timestamp,
        signature=sign(secret, body, timestamp),
        raw_body=body,
        now=NOW_EPOCH,
    )

    assert isinstance(evidence, AuthenticatedProviderEvidence)
    assert evidence.organization_id == ORG
    assert evidence.endpoint_id == ENDPOINT_ID
    assert evidence.provider_account_ref == ACCOUNT
    assert evidence.credential_id == version.id
    assert evidence.credential_version == 1
    assert evidence.credential_status == "active"

    assert evidence.event.event_id == "evt_001"
    assert evidence.event.provider_code == SANDBOX_PROVIDER_CODE
    assert evidence.event.payload_sha256 == hashlib.sha256(
        body
    ).hexdigest()


def test_evidence_exposes_the_replay_identity():
    """Uniqueness is the inbox's job; evidence only names it."""
    ring = keyring()
    bundle, _, secret = single_active(ring)

    body = event_body()
    timestamp = str(NOW_EPOCH)

    evidence = authenticate_provider_event(
        bundle,
        keyring=ring,
        timestamp=timestamp,
        signature=sign(secret, body, timestamp),
        raw_body=body,
        now=NOW_EPOCH,
    )

    assert evidence.deduplication_identity == (
        ORG,
        SANDBOX_PROVIDER_CODE,
        "evt_001",
    )


def test_evidence_carries_no_secret_material():
    ring = keyring()
    bundle, _, secret = single_active(ring)

    body = event_body()
    timestamp = str(NOW_EPOCH)

    evidence = authenticate_provider_event(
        bundle,
        keyring=ring,
        timestamp=timestamp,
        signature=sign(secret, body, timestamp),
        raw_body=body,
        now=NOW_EPOCH,
    )

    fields = set(
        AuthenticatedProviderEvidence.__dataclass_fields__
    )

    for forbidden in (
        "signing_secret",
        "secret",
        "ciphertext",
        "nonce",
        "key_id",
        "sealed",
    ):
        assert forbidden not in fields

    rendered = repr(evidence).encode("utf-8", errors="replace")
    assert secret not in rendered
    assert secret.hex().encode() not in rendered


def test_evidence_is_not_authority_over_payment_state():
    """A verified event is a claim, not a ledger entry."""
    fields = set(
        AuthenticatedProviderEvidence.__dataclass_fields__
    )

    for forbidden in (
        "authorized",
        "settled",
        "may_assign_reference",
        "trusted",
        "is_trusted",
        "payment_state",
        "amount_minor_units",
    ):
        assert forbidden not in fields


# --- B. Signature failures ---------------------------------------


def test_a_signature_from_an_unknown_secret_is_rejected():
    ring = keyring()
    bundle, _, _ = single_active(ring)

    body = event_body()
    timestamp = str(NOW_EPOCH)

    with pytest.raises(ProviderAuthenticationError) as caught:
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(material(222), body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )

    assert caught.value.reason == "verification_failed"


def test_a_tampered_body_is_rejected():
    ring = keyring()
    bundle, _, secret = single_active(ring)

    body = event_body()
    timestamp = str(NOW_EPOCH)
    signature = sign(secret, body, timestamp)

    tampered = body.replace(b"payment.succeeded", b"payment.failed")

    assert tampered != body

    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=signature,
            raw_body=tampered,
            now=NOW_EPOCH,
        )


def test_a_signature_bound_to_another_timestamp_is_rejected():
    """The timestamp is inside the signed message."""
    ring = keyring()
    bundle, _, secret = single_active(ring)

    body = event_body()

    signature = sign(secret, body, str(NOW_EPOCH - 10))

    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=str(NOW_EPOCH),
            signature=signature,
            raw_body=body,
            now=NOW_EPOCH,
        )


def test_a_stale_timestamp_is_rejected():
    ring = keyring()
    bundle, _, secret = single_active(ring)

    body = event_body()
    stale = str(NOW_EPOCH - MAX_EVENT_AGE_SECONDS - 1)

    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=stale,
            signature=sign(secret, body, stale),
            raw_body=body,
            now=NOW_EPOCH,
        )


def test_a_future_timestamp_beyond_skew_is_rejected():
    ring = keyring()
    bundle, _, secret = single_active(ring)

    body = event_body()
    ahead = str(NOW_EPOCH + MAX_FUTURE_SKEW_SECONDS + 1)

    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=ahead,
            signature=sign(secret, body, ahead),
            raw_body=body,
            now=NOW_EPOCH,
        )


@pytest.mark.parametrize(
    "signature",
    [
        "",
        "v1=",
        "deadbeef",
        "v2=" + "0" * 64,
        "v1=" + "0" * 63,
        "v1=" + "0" * 65,
        "v1=" + "G" * 64,
        None,
    ],
)
def test_a_malformed_signature_header_is_rejected(signature):
    ring = keyring()
    bundle, _, _ = single_active(ring)

    body = event_body()

    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=str(NOW_EPOCH),
            signature=signature,
            raw_body=body,
            now=NOW_EPOCH,
        )


def test_an_event_for_another_tenant_is_rejected():
    """The envelope must match the endpoint's own organization.

    The signature is valid, so this is specifically the check that
    stops a tenant from replaying its own authentic event against
    another tenant's endpoint.
    """

    ring = keyring()
    bundle, _, secret = single_active(ring)

    body = event_body(organization_id=uuid.uuid4())
    timestamp = str(NOW_EPOCH)

    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(secret, body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )


def test_duplicate_json_keys_are_rejected():
    ring = keyring()
    bundle, _, secret = single_active(ring)

    body = (
        b'{"event_id": "evt_001", "event_id": "evt_002", '
        b'"organization_id": "' + str(ORG).encode() + b'", '
        b'"provider_code": "sandbox_sim", '
        b'"event_type": "payment.succeeded", '
        b'"provider_object_id": "' + OBJECT_ID.encode() + b'", '
        b'"occurred_at": ' + str(NOW_EPOCH).encode() + b"}"
    )

    timestamp = str(NOW_EPOCH)

    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(secret, body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )


def test_the_legacy_creator_provider_code_is_rejected():
    """'sandbox' is the creator's label, not a verified identity."""
    ring = keyring()
    bundle, _, secret = single_active(ring)

    body = event_body(provider_code="sandbox")
    timestamp = str(NOW_EPOCH)

    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(secret, body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )


# --- C. Lifecycle gates the signature check ----------------------


def test_a_pending_version_cannot_authenticate():
    """Even a perfectly valid signature must not be accepted."""
    ring = keyring()
    secret = material(50)

    version = version_snapshot(
        status="pending",
        activated_at=None,
    )

    bundle = resolved([version], {version.id: secret}, ring)

    body = event_body()
    timestamp = str(NOW_EPOCH)

    with pytest.raises(ProviderAuthenticationError) as caught:
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(secret, body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )

    assert caught.value.reason == "no_verifying_credential"


def test_a_revoked_version_cannot_authenticate():
    ring = keyring()
    secret = material(50)

    version = version_snapshot(
        status="revoked",
        revoked_at=NOW - timedelta(minutes=5),
    )

    bundle = resolved([version], {version.id: secret}, ring)

    body = event_body()
    timestamp = str(NOW_EPOCH)

    with pytest.raises(ProviderAuthenticationError) as caught:
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(secret, body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )

    assert caught.value.reason == "no_verifying_credential"


def test_a_retired_version_authenticates_inside_its_window():
    """Events signed before a cutover must still be accepted."""
    ring = keyring()

    old_secret = material(50)
    new_secret = material(80)

    old = version_snapshot(
        version=1,
        status="retired",
        activated_at=NOW - timedelta(days=5),
        retired_at=NOW - timedelta(minutes=10),
        verification_grace_until=NOW + timedelta(hours=1),
    )

    new = version_snapshot(version=2)

    bundle = resolved(
        [old, new],
        {old.id: old_secret, new.id: new_secret},
        ring,
    )

    body = event_body()
    timestamp = str(NOW_EPOCH)

    evidence = authenticate_provider_event(
        bundle,
        keyring=ring,
        timestamp=timestamp,
        signature=sign(old_secret, body, timestamp),
        raw_body=body,
        now=NOW_EPOCH,
    )

    assert evidence.credential_id == old.id
    assert evidence.credential_status == "retired"
    assert evidence.credential_version == 1

    # The new secret works too, and is preferred.
    newer = authenticate_provider_event(
        bundle,
        keyring=ring,
        timestamp=timestamp,
        signature=sign(new_secret, body, timestamp),
        raw_body=body,
        now=NOW_EPOCH,
    )

    assert newer.credential_id == new.id
    assert newer.credential_status == "active"


def test_a_retired_version_stops_authenticating_after_its_window():
    ring = keyring()

    old_secret = material(50)
    new_secret = material(80)

    old = version_snapshot(
        version=1,
        status="retired",
        activated_at=NOW - timedelta(days=5),
        retired_at=NOW - timedelta(hours=2),
        verification_grace_until=NOW - timedelta(seconds=1),
    )

    new = version_snapshot(version=2)

    bundle = resolved(
        [old, new],
        {old.id: old_secret, new.id: new_secret},
        ring,
    )

    body = event_body()
    timestamp = str(NOW_EPOCH)

    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(old_secret, body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )

    # The active version is unaffected.
    assert authenticate_provider_event(
        bundle,
        keyring=ring,
        timestamp=timestamp,
        signature=sign(new_secret, body, timestamp),
        raw_body=body,
        now=NOW_EPOCH,
    )


def test_a_disabled_endpoint_authenticates_nothing():
    ring = keyring()
    secret = material(50)

    version = version_snapshot()

    bundle = resolved(
        [version],
        {version.id: secret},
        ring,
        endpoint=endpoint_snapshot(
            status="disabled",
            disabled_at=NOW,
        ),
    )

    body = event_body()
    timestamp = str(NOW_EPOCH)

    with pytest.raises(ProviderAuthenticationError) as caught:
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(secret, body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )

    assert caught.value.reason == "endpoint_unavailable"


# --- D. The AEAD binding stops ciphertext relocation -------------

def test_a_ciphertext_moved_to_another_tenant_cannot_be_opened():
    """The core protection against database write access.

    An attacker who can write rows cannot point a known-good
    sealed secret at a tenant they control, because the AAD is
    rebuilt from the endpoint row and will no longer match.
    """

    ring = keyring()
    secret = material(50)

    version = version_snapshot()

    legitimate = endpoint_snapshot()

    sealed = seal_for(version, secret, ring, legitimate)

    attacker_org = uuid.uuid4()

    attacker_endpoint = endpoint_snapshot(
        id=uuid.uuid4(),
        organization_id=attacker_org,
    )

    moved_version = version_snapshot(
        id=version.id,
        organization_id=attacker_org,
        endpoint_id=attacker_endpoint.id,
    )

    relocated = ResolvedEndpoint(
        endpoint=attacker_endpoint,
        versions=(moved_version,),
        sealed={version.id: sealed},
    )

    body = event_body(organization_id=attacker_org)
    timestamp = str(NOW_EPOCH)

    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            relocated,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(secret, body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )


@pytest.mark.parametrize(
    "field",
    ["organization_id", "endpoint_id", "version", "credential_id"],
)
def test_opening_fails_when_any_bound_field_differs(field):
    ring = keyring()
    secret = material(50)

    version = version_snapshot()
    base = endpoint_snapshot()

    sealed = seal_for(version, secret, ring, base)

    if field == "organization_id":
        target = endpoint_snapshot(organization_id=uuid.uuid4())
        credential_id = version.id
        number = version.version
    elif field == "endpoint_id":
        target = endpoint_snapshot(id=uuid.uuid4())
        credential_id = version.id
        number = version.version
    elif field == "version":
        target = base
        credential_id = version.id
        number = version.version + 1
    else:
        target = base
        credential_id = uuid.uuid4()
        number = version.version

    bundle = ResolvedEndpoint(
        endpoint=target,
        versions=(version,),
        sealed={credential_id: sealed},
    )

    from app.core.key_management import SecretDecryptionError

    with pytest.raises(SecretDecryptionError):
        open_signing_secret(
            bundle,
            credential_id=credential_id,
            version=number,
            keyring=ring,
        )


def test_opening_the_correct_binding_succeeds():
    ring = keyring()
    secret = material(50)

    version = version_snapshot()
    base = endpoint_snapshot()

    bundle = resolved([version], {version.id: secret}, ring, base)

    assert (
        open_signing_secret(
            bundle,
            credential_id=version.id,
            version=version.version,
            keyring=ring,
        )
        == secret
    )


def test_a_version_sealed_under_an_unloaded_key_is_skipped():
    """A rotated-away key must not break the active version."""
    full = keyring(extra=True)

    old_secret = material(50)
    new_secret = material(80)

    old = version_snapshot(
        version=1,
        status="retired",
        key_id="secondary",
        activated_at=NOW - timedelta(days=5),
        retired_at=NOW - timedelta(minutes=10),
        verification_grace_until=NOW + timedelta(hours=1),
    )

    new = version_snapshot(version=2, key_id="primary")

    endpoint = endpoint_snapshot()

    sealed = {
        old.id: seal_for(old, old_secret, full, endpoint),
        new.id: seal_for(new, new_secret, full, endpoint),
    }

    bundle = ResolvedEndpoint(
        endpoint=endpoint,
        versions=(old, new),
        sealed=sealed,
    )

    # A keyring that no longer holds the secondary key.
    reduced = EncryptionKeyring({"primary": material(1)}, "primary")

    body = event_body()
    timestamp = str(NOW_EPOCH)

    evidence = authenticate_provider_event(
        bundle,
        keyring=reduced,
        timestamp=timestamp,
        signature=sign(new_secret, body, timestamp),
        raw_body=body,
        now=NOW_EPOCH,
    )

    assert evidence.credential_id == new.id

    # The version whose key is gone simply cannot authenticate.
    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            bundle,
            keyring=reduced,
            timestamp=timestamp,
            signature=sign(old_secret, body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )


def test_a_missing_sealed_secret_is_a_corruption_signal():
    ring = keyring()

    version = version_snapshot()

    bundle = ResolvedEndpoint(
        endpoint=endpoint_snapshot(),
        versions=(version,),
        sealed={},
    )

    with pytest.raises(CredentialInvariantViolation):
        open_signing_secret(
            bundle,
            credential_id=version.id,
            version=version.version,
            keyring=ring,
        )


# --- E. Work is bounded ------------------------------------------


class CountingKeyring(EncryptionKeyring):
    """A keyring that records how many opens were attempted."""

    __slots__ = ("opens",)

    def __init__(self, keys, active_key_id):
        super().__init__(keys, active_key_id)
        self.opens = 0

    def open_secret(self, sealed, *, aad):
        self.opens += 1
        return super().open_secret(sealed, aad=aad)


def test_verification_attempts_are_bounded():
    """A crafted request must not force unbounded HMAC work."""
    ring = CountingKeyring({"primary": material(1)}, "primary")

    endpoint = endpoint_snapshot()

    active = version_snapshot(version=10)

    older = [
        version_snapshot(
            version=number,
            status="retired",
            activated_at=NOW - timedelta(days=5),
            retired_at=NOW - timedelta(minutes=10),
            verification_grace_until=NOW + timedelta(hours=1),
        )
        for number in range(1, 8)
    ]

    versions = older + [active]

    secrets = {
        version.id: material(100 + index)
        for index, version in enumerate(versions)
    }

    bundle = resolved(versions, secrets, ring, endpoint)

    assert len(bundle.versions) == 8

    body = event_body()
    timestamp = str(NOW_EPOCH)

    ring.opens = 0

    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(material(250), body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )

    assert ring.opens == MAX_VERIFICATION_ATTEMPTS
    assert MAX_VERIFICATION_ATTEMPTS == 3


def test_an_oversized_body_is_rejected():
    ring = keyring()
    bundle, _, secret = single_active(ring)

    body = b"x" * (16 * 1024 + 1)
    timestamp = str(NOW_EPOCH)

    with pytest.raises(ProviderAuthenticationError):
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(secret, body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )


# --- F. Error discipline -----------------------------------------


def test_every_authentication_failure_reports_one_message():
    """Stage information must not leak to an unauthenticated caller."""
    ring = keyring()
    secret = material(50)

    body = event_body()
    timestamp = str(NOW_EPOCH)

    scenarios = []

    # Pending only.
    version = version_snapshot(status="pending", activated_at=None)
    scenarios.append(
        (
            resolved([version], {version.id: secret}, ring),
            sign(secret, body, timestamp),
        )
    )

    # Disabled endpoint.
    active = version_snapshot()
    scenarios.append(
        (
            resolved(
                [active],
                {active.id: secret},
                ring,
                endpoint_snapshot(
                    status="disabled",
                    disabled_at=NOW,
                ),
            ),
            sign(secret, body, timestamp),
        )
    )

    # Bad signature.
    good = version_snapshot()
    scenarios.append(
        (
            resolved([good], {good.id: secret}, ring),
            sign(material(222), body, timestamp),
        )
    )

    messages = set()
    reasons = set()

    for bundle, signature in scenarios:
        with pytest.raises(ProviderAuthenticationError) as caught:
            authenticate_provider_event(
                bundle,
                keyring=ring,
                timestamp=timestamp,
                signature=signature,
                raw_body=body,
                now=NOW_EPOCH,
            )

        messages.add(str(caught.value))
        reasons.add(caught.value.reason)

    assert messages == {"Provider authentication failed"}

    # The sanitized reason is distinct for logs, and is not in
    # the message a caller could see.
    assert len(reasons) == 3

    for reason in reasons:
        assert reason not in "Provider authentication failed"


def test_a_corrupt_row_is_not_hidden_behind_an_auth_failure():
    """A schema contradiction must surface, not become a 401."""
    ring = keyring()
    secret = material(50)

    foreign = version_snapshot(organization_id=uuid.uuid4())

    bundle = ResolvedEndpoint(
        endpoint=endpoint_snapshot(),
        versions=(foreign,),
        sealed={
            foreign.id: seal_for(
                foreign,
                secret,
                ring,
                endpoint_snapshot(),
            )
        },
    )

    body = event_body()
    timestamp = str(NOW_EPOCH)

    with pytest.raises(CredentialInvariantViolation):
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(secret, body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )


def test_authentication_rejects_invalid_arguments():
    ring = keyring()
    bundle, _, secret = single_active(ring)

    body = event_body()
    timestamp = str(NOW_EPOCH)
    signature = sign(secret, body, timestamp)

    for candidate in (None, "resolved", 42, object()):
        with pytest.raises(ValueError):
            authenticate_provider_event(
                candidate,
                keyring=ring,
                timestamp=timestamp,
                signature=signature,
                raw_body=body,
                now=NOW_EPOCH,
            )

    for candidate in (None, "keyring", 42, object()):
        with pytest.raises(KeyManagementUnavailable):
            authenticate_provider_event(
                bundle,
                keyring=candidate,
                timestamp=timestamp,
                signature=signature,
                raw_body=body,
                now=NOW_EPOCH,
            )

    for candidate in (0, -1, True, 1.5, "1795000000", None):
        with pytest.raises(ValueError):
            authenticate_provider_event(
                bundle,
                keyring=ring,
                timestamp=timestamp,
                signature=signature,
                raw_body=body,
                now=candidate,
            )


def test_no_error_message_contains_secret_material():
    ring = keyring()
    bundle, _, secret = single_active(ring)

    body = event_body()
    timestamp = str(NOW_EPOCH)

    with pytest.raises(ProviderAuthenticationError) as caught:
        authenticate_provider_event(
            bundle,
            keyring=ring,
            timestamp=timestamp,
            signature=sign(material(222), body, timestamp),
            raw_body=body,
            now=NOW_EPOCH,
        )

    rendered = repr(caught.value) + str(caught.value)

    assert secret.hex() not in rendered
    assert "signing" not in rendered.lower()
