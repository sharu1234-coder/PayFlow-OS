"""The complete provider authentication chain.

This module composes the five steps that together turn an
anonymous HTTP request into authenticated provider evidence. No
single step is sufficient and none may substitute for another:

1. Endpoint selection.  The URL carries an unguessable token.
   Its digest selects one endpoint row, which supplies the
   organization and provider account from SERVER state. This is
   what makes the tenant identity a trusted routing input rather
   than an attacker-chosen field.

2. Credential selection.  The lifecycle policy names which
   credential versions may verify right now. Pending and revoked
   versions never verify; a retired version verifies only inside
   its bounded grace window.

3. Secret opening.  The sealed secret is decrypted with the AEAD
   additional authenticated data rebuilt from the endpoint row. A
   ciphertext moved to another tenant, provider account, endpoint
   or version cannot be opened.

4. Signature verification.  HMAC-SHA256 over the raw request
   bytes, checked before the body is parsed, with a bounded
   timestamp acceptance window.

5. Replay protection.  A durable, unique-constrained insert into
   the verified event inbox. Steps 1 to 4 prove authenticity;
   only step 5 proves this delivery is not a replay of an event
   already accepted. A valid signature on a replayed body is
   still a valid signature.

What this chain does NOT establish:

    It does not establish authority to mutate payment state. It
    does not satisfy the trusted reference-assignment boundary,
    which remains disabled. Authenticated evidence that a provider
    said something is not permission to act on it; acting on it
    requires the payment state machine and the reference ownership
    boundary, neither of which is enabled.

Deployment status: an HTTP route exists at
app.api.provider_webhooks, mounted only when provider webhook
ingestion is explicitly enabled. Reaching step 3 still requires a
database privilege that this repository's migrations deliberately
do not grant to the runtime role, so with only the repository's
own migrations applied the chain stops at secret opening and the
route answers every delivery as unauthenticated.
"""

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.core.key_management import (
    EncryptionKeyring,
    KeyManagementUnavailable,
    SecretDecryptionError,
)
from app.credentials.provider_credential_policy import (
    CredentialInvariantViolation,
    NoVerifyingCredential,
    EndpointUnavailable,
    ProviderCredentialPolicyError,
    plan_verification_candidates,
)
from app.payments.webhook_contracts import (
    VerifiedSandboxEvent,
    WebhookVerificationError,
    verify_sandbox_webhook,
)
from app.services.provider_webhook_credentials import (
    ProviderEndpointNotFound,
    ResolvedEndpoint,
    open_signing_secret,
    resolve_endpoint_by_token,
)
from app.services.webhook_audit import (
    record_webhook_delivery,
)
from app.services.webhook_inbox import (
    WebhookInboxResult,
    receive_sandbox_webhook,
)


# A rotation exposes at most one active and one retired version
# inside a grace window. Bounding the attempts stops a crafted
# request from forcing an unbounded number of HMAC computations
# and decryptions, which would otherwise be a cheap amplification
# lever against the server.
MAX_VERIFICATION_ATTEMPTS = 3


class ProviderAuthenticationError(Exception):
    """The request did not present authentic provider evidence.

    One exception type with one message. Unknown endpoint token,
    disabled endpoint, no verifying credential version, undecryptable
    secret, bad signature and stale timestamp are all reported
    identically, because distinguishing them tells an unauthenticated
    caller which stage it reached.

    The sanitized `reason` attribute is for server-side logs and
    metrics only and must never be returned to a caller.
    """

    __slots__ = ("reason",)

    def __init__(self, reason: str) -> None:
        super().__init__("Provider authentication failed")
        self.reason = reason


@dataclass(frozen=True, slots=True)
class AuthenticatedProviderEvidence:
    """Proof that a provider account signed one specific body.

    This object is evidence of ORIGIN, bound to the exact bytes
    that were signed. It is not authority. In particular:

    - It does not prove the payment succeeded. The event type is
      the provider's claim about state, and a claim is not a
      ledger entry.
    - It does not prove this delivery is unique. Uniqueness is
      established by the durable inbox insert, not here.
    - It does not authorize assigning a provider reference to a
      payment attempt. That boundary stays closed.
    """

    event: VerifiedSandboxEvent
    organization_id: uuid.UUID
    endpoint_id: uuid.UUID
    provider_account_ref: str
    credential_id: uuid.UUID
    credential_version: int
    credential_status: str

    @property
    def deduplication_identity(self):
        """The identity the durable replay guard must enforce."""
        return self.event.deduplication_identity


def authenticate_provider_event(
    resolved: ResolvedEndpoint,
    *,
    keyring: EncryptionKeyring | None = None,
    timestamp: str,
    signature: str,
    raw_body: bytes,
    now: int,
    opener=None,
    data_keys=None,
) -> AuthenticatedProviderEvidence:
    """Steps 2 to 4: decide which credential signed this body.

    Takes already-resolved snapshots rather than a database
    session, so the trust decision can be exercised in full
    without a database and without any privilege.

    Returns evidence naming the credential version that verified.
    Raises a single sanitized error otherwise.
    """

    if not isinstance(resolved, ResolvedEndpoint):
        raise ValueError("Resolved endpoint required")

    # At most one legacy decryption capability. The verifier
    # process supplies `opener`, a SecretOpener with no sealing
    # method; the operator and offline-test paths supply a
    # keyring.
    #
    # Since Phase 7G.14 either may be absent, because
    # `data_keys` opens envelope-sealed versions and a deployment
    # past the dual-read window holds no legacy keys at all. What
    # must never happen is both legacy forms at once, which would
    # leave it ambiguous which key a credential was opened with.
    if keyring is not None and opener is not None:
        raise KeyManagementUnavailable(
            "At most one of keyring or opener is permitted"
        )

    if keyring is None and opener is None and data_keys is None:
        raise KeyManagementUnavailable(
            "A decryption capability is required"
        )

    if keyring is not None and not isinstance(
        keyring,
        EncryptionKeyring,
    ):
        raise KeyManagementUnavailable(
            "An encryption keyring is required"
        )

    if type(now) is not int or isinstance(now, bool) or now <= 0:
        raise ValueError("Invalid trusted current timestamp")

    endpoint = resolved.endpoint

    try:
        candidates = plan_verification_candidates(
            endpoint,
            resolved.versions,
            now=_as_datetime(now),
        )
    except EndpointUnavailable:
        raise ProviderAuthenticationError(
            "endpoint_unavailable"
        ) from None
    except NoVerifyingCredential:
        raise ProviderAuthenticationError(
            "no_verifying_credential"
        ) from None
    except CredentialInvariantViolation:
        # A stored row contradicts a schema invariant. This is a
        # corruption signal and must not be hidden behind a 401,
        # so it propagates rather than being sanitized.
        raise
    except ProviderCredentialPolicyError:
        raise ProviderAuthenticationError(
            "policy_rejected"
        ) from None

    attempted = 0

    for candidate in candidates:
        if attempted >= MAX_VERIFICATION_ATTEMPTS:
            break

        attempted += 1

        try:
            secret = open_signing_secret(
                resolved,
                credential_id=candidate.credential_id,
                version=candidate.version,
                keyring=keyring,
                opener=opener,
                data_keys=data_keys,
            )
        except (
            SecretDecryptionError,
            KeyManagementUnavailable,
        ):
            # This version cannot be opened by the capabilities
            # this process holds. Try the next; do not reveal
            # which failed.
            #
            # `KmsUnavailable` is deliberately NOT caught here.
            # Under a KMS outage no version opens, so walking the
            # candidate list would convert an outage into
            # "no credential verified" -- a 401 to the provider,
            # which tells it to stop retrying, and a silent
            # authentication failure for an operator to misread.
            # It propagates, and the route answers 503.
            continue

        try:
            event = verify_sandbox_webhook(
                expected_organization_id=endpoint.organization_id,
                signing_secret=secret,
                timestamp=timestamp,
                signature=signature,
                raw_body=raw_body,
                now=now,
            )
        except WebhookVerificationError:
            continue

        return AuthenticatedProviderEvidence(
            event=event,
            organization_id=endpoint.organization_id,
            endpoint_id=endpoint.id,
            provider_account_ref=endpoint.provider_account_ref,
            credential_id=candidate.credential_id,
            credential_version=candidate.version,
            credential_status=candidate.status,
        )

    raise ProviderAuthenticationError("verification_failed")


def ingest_provider_webhook(
    db: Session,
    *,
    endpoint_token: str,
    keyring: EncryptionKeyring | None = None,
    opener=None,
    data_keys=None,
    timestamp: str,
    signature: str,
    raw_body: bytes,
    now: int,
    credential_db: Session | None = None,
    settings=None,
) -> tuple[AuthenticatedProviderEvidence, WebhookInboxResult]:
    """The whole chain, steps 1 to 5.

    The durable insert is delegated to the existing inbox service
    rather than reimplemented here. That service already performs
    verification and the unique-constrained insert atomically, and
    its conflict handling has its own tests. Handing it the
    verified secret means one audited writer owns the replay guard
    instead of two.

    The cost is that the signature is checked twice: once here to
    learn WHICH credential version verifies, and once inside the
    inbox for the atomic insert. That is a few microseconds of
    HMAC over a bounded body, and it buys a single write path.

    `credential_db` reads the credential tables; `db` performs the
    inbox insert. They are separate parameters because they are
    expected to be separate database roles: resolving a sealed
    secret needs a privilege that the role performing the insert
    must not hold. Passing one session for both is supported and
    is what the offline and operator tests do, but a deployment
    passes a read-only verifier session for `credential_db`.

    Splitting the sessions means the resolve and the insert are
    separate transactions. That is sound here because resolution
    is a pure read used only to choose a key, and the replay guard
    is the inbox's unique constraint rather than anything read
    during resolution. A credential revoked between the two
    statements can still complete one in-flight delivery; it
    verifies nothing afterwards.

    The caller owns the insert transaction. Nothing here commits.
    """

    if credential_db is None:
        credential_db = db

    try:
        resolved = resolve_endpoint_by_token(
            credential_db,
            endpoint_token=endpoint_token,
        )
    except ProviderEndpointNotFound:
        raise ProviderAuthenticationError(
            "unknown_endpoint"
        ) from None
    except ProviderCredentialPolicyError:
        raise ProviderAuthenticationError(
            "malformed_endpoint_token"
        ) from None

    evidence = authenticate_provider_event(
        resolved,
        keyring=keyring,
        opener=opener,
        data_keys=data_keys,
        timestamp=timestamp,
        signature=signature,
        raw_body=raw_body,
        now=now,
    )

    secret = open_signing_secret(
        resolved,
        credential_id=evidence.credential_id,
        version=evidence.credential_version,
        keyring=keyring,
        opener=opener,
        data_keys=data_keys,
    )

    result = receive_sandbox_webhook(
        db,
        expected_organization_id=evidence.organization_id,
        signing_secret=secret,
        timestamp=timestamp,
        signature=signature,
        raw_body=raw_body,
        now=now,
        settings=settings,
    )

    # Step 6, added in Phase 7G.12. The audit row goes in the same
    # session and therefore the same transaction as the inbox row,
    # so the delivery and the record of it commit together or not
    # at all. It is written here rather than in the HTTP route for
    # two reasons: this is the only point at which both the
    # authenticated evidence and the durable inbox identity exist,
    # and the route commits afterwards, so a row written there
    # would be outside the delivery's transaction.
    #
    # Mandatory, not best-effort: no try/except. A delivery whose
    # audit write fails must not be reported as accepted, which is
    # why the route's `except SQLAlchemyError` answers 503 rather
    # than 202.
    record_webhook_delivery(
        db,
        evidence=evidence,
        result=result,
    )

    return evidence, result


def _as_datetime(epoch_seconds: int) -> datetime:
    return datetime.fromtimestamp(
        epoch_seconds,
        tz=timezone.utc,
    )
