"""Provider webhook credential provisioning and resolution.

These functions handle the provider-held signing secret. They are
operator functions, not runtime functions.

Why there is no actor parameter anywhere in this module:

    A merchant user must have no ability to read, write, rotate or
    select a provider credential. The strongest way to guarantee
    that is for the interface to be incapable of expressing a user
    at all. There is no actor_user_id, no role, no organization
    membership check and no RBAC permission, because there is no
    user in this trust domain. Adding one later would be a design
    change requiring its own review, not a parameter default.

Why these functions are unreachable from the running application:

    The migration grants payflow_runtime no privilege of any kind
    on payflow.provider_webhook_credentials. Every statement below
    therefore fails with insufficient_privilege under the runtime
    role. Provisioning is performed by an operator session using
    the migration role, out of band. Enabling runtime access
    requires a separate, separately reviewed migration that grants
    SELECT on specific columns and nothing more.

    That is the gate. It is a database privilege rather than an
    application flag, because an application flag can be flipped
    by any code path and a privilege cannot.

The caller owns the transaction. Nothing here commits.
"""

import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.envelope import (
    ENVELOPE_VERSION,
    LEGACY_ENVELOPE_VERSION,
    EnvelopeSealed,
    legacy_aad,
    open_envelope,
    seal_envelope,
    wrapped_key_from_row,
)
from app.core.key_management import (
    EncryptionKeyring,
    KeyManagementUnavailable,
    SealedSecret,
    SecretDecryptionError,
)
from app.core.key_ports import Plaintext
from app.core.kms_ports import KmsUnavailable
from app.core import metrics
from app.credentials.provider_credential_policy import (
    PROVISIONING_WORKFLOWS,
    SUPPORTED_PROVIDER_CODES,
    CredentialInvariantViolation,
    CredentialVersionSnapshot,
    EndpointSnapshot,
    RotationRejected,
    endpoint_token_digest,
    generate_endpoint_token,
    generate_signing_secret,
    is_provider_account_ref,
    plan_activation,
    plan_rotation,
    provider_credential_wrap_context,
)
from app.models.credentials import (
    ProviderWebhookCredential,
    ProviderWebhookEndpoint,
)


# The exact column lists these statements emit.
ENDPOINT_INSERT_COLUMNS = (
    "id",
    "organization_id",
    "provider_code",
    "provider_account_ref",
    "endpoint_token_sha256",
    "status",
    "created_at",
)

# The legacy direct scheme's insert. Retained because the
# checked-in golden vector and the dual-read tests both need a
# path that produces a version 1 row, and because a deployment
# mid-migration still holds them.
CREDENTIAL_INSERT_COLUMNS = (
    "id",
    "organization_id",
    "endpoint_id",
    "version",
    "status",
    "key_id",
    "nonce",
    "ciphertext",
    "aad_sha256",
    "provisioned_by",
    "created_at",
)

# The envelope scheme's insert. `key_id` is absent, not NULL by
# omission: the shape CHECK requires it to be NULL for an
# envelope row, and naming it here would invite someone to fill
# it with the KEK identifier, which is the confusion the separate
# columns exist to prevent.
ENVELOPE_CREDENTIAL_INSERT_COLUMNS = (
    "id",
    "organization_id",
    "endpoint_id",
    "version",
    "status",
    "envelope_version",
    "kek_provider",
    "kek_key_id",
    "kek_key_version",
    "dek_wrap_algorithm",
    "wrapped_dek",
    "nonce",
    "ciphertext",
    "aad_sha256",
    "provisioned_by",
    "created_at",
)

# The columns a re-seal rewrites, and the only columns it may
# rewrite. Asserted by the re-seal path against the statement it
# emits, so a future edit that also touches `status` or
# `organization_id` fails rather than quietly changing what a
# credential is.
RESEAL_UPDATE_COLUMNS = (
    "envelope_version",
    "key_id",
    "kek_provider",
    "kek_key_id",
    "kek_key_version",
    "dek_wrap_algorithm",
    "wrapped_dek",
    "nonce",
    "ciphertext",
)


class ProviderCredentialServiceError(Exception):
    """Base error; the caller is responsible for rollback."""


class ProviderEndpointNotFound(ProviderCredentialServiceError):
    """No such endpoint."""


class ProviderProvisioningRejected(ProviderCredentialServiceError):
    """The provisioning request is not permitted as described."""


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class ProvisionedEndpoint:
    """A new endpoint and its one-time selector token.

    The token appears here and in nothing else that persists. It
    is delivered to the provider out of band. Only its digest is
    stored, so the database cannot be read to recover a working
    webhook URL.
    """

    endpoint_id: uuid.UUID
    organization_id: uuid.UUID
    provider_code: str
    provider_account_ref: str
    endpoint_token: str

    def __repr__(self) -> str:
        return (
            "ProvisionedEndpoint("
            f"endpoint_id={self.endpoint_id!r}, "
            "endpoint_token=<redacted, shown once>"
            ")"
        )


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class ProvisionedCredential:
    """A new sealed credential version and its one-time secret.

    The plaintext signing secret is returned as raw bytes so it is
    never incidentally formatted into a log line by an f-string.
    The caller delivers it to the provider and must not retain it.
    """

    credential_id: uuid.UUID
    endpoint_id: uuid.UUID
    organization_id: uuid.UUID
    version: int
    key_id: str
    signing_secret: bytes

    def __repr__(self) -> str:
        return (
            "ProvisionedCredential("
            f"credential_id={self.credential_id!r}, "
            f"version={self.version!r}, "
            "signing_secret=<redacted, shown once>"
            ")"
        )


@dataclass(frozen=True, slots=True)
class ResolvedEndpoint:
    """An endpoint and every credential version it holds.

    Carries snapshots and sealed secrets separately: the lifecycle
    policy decides which versions may verify, and only then does
    the verifier ask for the matching sealed secret. The policy
    never sees ciphertext and the verifier never sees a version
    the policy did not name.
    """

    endpoint: EndpointSnapshot
    versions: tuple[CredentialVersionSnapshot, ...]
    sealed: dict

    def sealed_for(
        self,
        credential_id: uuid.UUID,
    ) -> SealedSecret | EnvelopeSealed:
        """The stored secret for one version, in either scheme.

        The return type is a union rather than a common base
        class on purpose. The two schemes need different
        capabilities to open -- a configured keyring for one, a
        live KMS call for the other -- so the caller must branch,
        and a shared base class would let it forget to.
        """

        secret = self.sealed.get(credential_id)

        if secret is None:
            raise CredentialInvariantViolation(
                "Named credential has no sealed secret"
            )

        return secret


def _validate_uuid(value, label: str) -> None:
    if not isinstance(value, uuid.UUID) or value.int == 0:
        raise ValueError(f"Valid {label} UUID required")


def _transaction_now(db: Session) -> datetime:
    moment = db.scalar(select(func.now()))

    if (
        not isinstance(moment, datetime)
        or moment.tzinfo is None
    ):
        raise ProviderCredentialServiceError(
            "Database time is unavailable"
        )

    return moment


def _endpoint_snapshot(row) -> EndpointSnapshot:
    return EndpointSnapshot(
        id=row.id,
        organization_id=row.organization_id,
        provider_code=row.provider_code,
        provider_account_ref=row.provider_account_ref,
        endpoint_token_sha256=row.endpoint_token_sha256,
        status=row.status,
        created_at=row.created_at,
        disabled_at=row.disabled_at,
    )


class _WrappedRow:
    """A `WrappedKeyView` over four columns of one credential row.

    A tiny adapter rather than letting `app.core.envelope` import
    the ORM: the cryptographic layer stays unaware of
    persistence, and the names it reads are fixed here, in the
    one place that knows which column holds what.
    """

    __slots__ = (
        "kek_provider",
        "kek_key_id",
        "kek_key_version",
        "algorithm",
        "blob",
    )

    def __init__(self, row) -> None:
        self.kek_provider = row.kek_provider
        self.kek_key_id = row.kek_key_id
        self.kek_key_version = row.kek_key_version
        self.algorithm = row.dek_wrap_algorithm
        self.blob = row.wrapped_dek


def _stored_secret(row) -> SealedSecret | EnvelopeSealed:
    """Build the stored secret for one row, in its own scheme.

    Dispatches on the stored marker rather than on which columns
    happen to be populated. A row whose marker and columns
    disagree cannot exist -- the shape CHECK forbids it -- and if
    one ever did, this refuses it as a corruption signal instead
    of guessing.
    """

    if row.envelope_version == LEGACY_ENVELOPE_VERSION:
        return SealedSecret(
            key_id=row.key_id,
            nonce=bytes(row.nonce),
            ciphertext=bytes(row.ciphertext),
            aad_sha256=row.aad_sha256,
        )

    if row.envelope_version != ENVELOPE_VERSION:
        raise CredentialInvariantViolation(
            "Credential row names an unknown sealing scheme"
        )

    if row.wrapped_dek is None or row.kek_provider is None:
        raise CredentialInvariantViolation(
            "Envelope-sealed credential has no wrapped data key"
        )

    return EnvelopeSealed(
        nonce=bytes(row.nonce),
        ciphertext=bytes(row.ciphertext),
        aad_sha256=row.aad_sha256,
        wrapped=wrapped_key_from_row(_WrappedRow(row)),
    )


def provision_endpoint(
    db: Session,
    *,
    organization_id: uuid.UUID,
    provider_code: str,
    provider_account_ref: str,
) -> ProvisionedEndpoint:
    """Create a provider webhook endpoint for one provider account."""

    _validate_uuid(organization_id, "organization")

    if provider_code not in SUPPORTED_PROVIDER_CODES:
        raise ProviderProvisioningRejected(
            "Unsupported provider code"
        )

    if not is_provider_account_ref(provider_account_ref):
        raise ProviderProvisioningRejected(
            "Invalid provider account reference"
        )

    token = generate_endpoint_token()
    endpoint_id = uuid.uuid4()
    created_at = _transaction_now(db)

    try:
        db.execute(
            insert(ProviderWebhookEndpoint).values(
                id=endpoint_id,
                organization_id=organization_id,
                provider_code=provider_code,
                provider_account_ref=provider_account_ref,
                endpoint_token_sha256=endpoint_token_digest(token),
                status="active",
                created_at=created_at,
            )
        )
        db.flush()

    except IntegrityError:
        raise ProviderProvisioningRejected(
            "Endpoint already exists for this provider account"
        ) from None

    return ProvisionedEndpoint(
        endpoint_id=endpoint_id,
        organization_id=organization_id,
        provider_code=provider_code,
        provider_account_ref=provider_account_ref,
        endpoint_token=token,
    )


def provision_credential_version(
    db: Session,
    *,
    organization_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    keyring: EncryptionKeyring | None = None,
    data_keys=None,
    provisioned_by: str,
) -> ProvisionedCredential:
    """Seal a new signing secret as a pending version.

    The new version verifies nothing until it is activated. That
    ordering is the point: a secret the provider has not confirmed
    must not widen the set of keys able to authenticate an event.

    Exactly one key capability, never both:

    `data_keys` is a `DataKeySource` and produces an
    envelope-sealed version. This is the path a deployment should
    use: the secret is encrypted under a data key that exists
    only in wrapped form, so a database backup contains nothing
    that opens it.

    `keyring` is an `EncryptionKeyring` and produces a legacy
    directly sealed version. Retained for the dual-read window
    and for the checked-in compatibility vector, not because it
    is a supported choice for a new credential: a backup plus a
    configuration snapshot recovers anything sealed this way.

    The two are mutually exclusive rather than one falling back
    to the other. A fallback is exactly what gets reached for
    when the KMS is unavailable, and sealing a brand-new secret
    under a configured key because the KMS was briefly down
    would reintroduce the gap this phase closes -- silently, in
    a row nobody would think to look at again.
    """

    _validate_uuid(organization_id, "organization")
    _validate_uuid(endpoint_id, "endpoint")

    if (keyring is None) == (data_keys is None):
        raise KeyManagementUnavailable(
            "Exactly one of keyring or data_keys is required"
        )

    if keyring is not None and not isinstance(
        keyring,
        EncryptionKeyring,
    ):
        raise KeyManagementUnavailable(
            "An encryption keyring is required"
        )

    if provisioned_by not in PROVISIONING_WORKFLOWS:
        raise ProviderProvisioningRejected(
            "Unrecognized provisioning workflow"
        )

    resolved = _load_endpoint_by_id(
        db,
        organization_id=organization_id,
        endpoint_id=endpoint_id,
    )

    try:
        plan = plan_rotation(resolved.endpoint, resolved.versions)
    except RotationRejected as error:
        raise ProviderProvisioningRejected(str(error)) from None

    credential_id = uuid.uuid4()

    context = provider_credential_wrap_context(
        organization_id=organization_id,
        provider_code=resolved.endpoint.provider_code,
        provider_account_ref=(
            resolved.endpoint.provider_account_ref
        ),
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=plan.next_version,
    )

    secret = generate_signing_secret()

    created_at = _transaction_now(db)

    if data_keys is not None:
        sealed = seal_envelope(
            data_keys,
            plaintext=Plaintext(secret),
            context=context,
        )

        values = _envelope_values(
            credential_id=credential_id,
            organization_id=organization_id,
            endpoint_id=endpoint_id,
            version=plan.next_version,
            sealed=sealed,
            provisioned_by=provisioned_by,
            created_at=created_at,
        )

        recorded_key_id = str(sealed.wrapped.kek_ref)

    else:
        legacy = keyring.seal(
            plaintext=secret,
            aad=context.canonical_bytes(),
        )

        metrics.PROVIDER_CREDENTIAL_SEALS.increment(
            outcome="ok",
            scheme="legacy",
        )

        values = {
            "id": credential_id,
            "organization_id": organization_id,
            "endpoint_id": endpoint_id,
            "version": plan.next_version,
            "status": "pending",
            "envelope_version": LEGACY_ENVELOPE_VERSION,
            "key_id": legacy.key_id,
            "nonce": legacy.nonce,
            "ciphertext": legacy.ciphertext,
            "aad_sha256": legacy.aad_sha256,
            "provisioned_by": provisioned_by,
            "created_at": created_at,
        }

        recorded_key_id = legacy.key_id

    try:
        db.execute(
            insert(ProviderWebhookCredential).values(**values)
        )
        db.flush()

    except IntegrityError:
        raise ProviderProvisioningRejected(
            "A pending credential version already exists"
        ) from None

    return ProvisionedCredential(
        credential_id=credential_id,
        endpoint_id=endpoint_id,
        organization_id=organization_id,
        version=plan.next_version,
        key_id=recorded_key_id,
        signing_secret=secret,
    )


def _envelope_values(
    *,
    credential_id: uuid.UUID,
    organization_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    version: int,
    sealed: EnvelopeSealed,
    provisioned_by: str,
    created_at: datetime,
) -> dict:
    """The column values for one envelope-sealed version.

    Built here and checked against
    `ENVELOPE_CREDENTIAL_INSERT_COLUMNS`, so the declared column
    list and the statement that is actually emitted cannot drift
    apart -- the same arrangement the audit trail uses, for the
    same reason.
    """

    values = {
        "id": credential_id,
        "organization_id": organization_id,
        "endpoint_id": endpoint_id,
        "version": version,
        "status": "pending",
        "envelope_version": ENVELOPE_VERSION,
        "kek_provider": sealed.wrapped.kek_ref.provider,
        "kek_key_id": sealed.wrapped.kek_ref.key_id,
        "kek_key_version": sealed.wrapped.kek_ref.key_version,
        "dek_wrap_algorithm": sealed.wrapped.algorithm,
        "wrapped_dek": sealed.wrapped.blob,
        "nonce": sealed.nonce,
        "ciphertext": sealed.ciphertext,
        "aad_sha256": sealed.aad_sha256,
        "provisioned_by": provisioned_by,
        "created_at": created_at,
    }

    if tuple(values) != ENVELOPE_CREDENTIAL_INSERT_COLUMNS:
        raise ProviderCredentialServiceError(
            "Envelope insert columns do not match the declared "
            "column list"
        )

    return values


def activate_credential_version(
    db: Session,
    *,
    organization_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    credential_id: uuid.UUID,
    grace_seconds: int | None = None,
) -> None:
    """Promote a confirmed pending version and retire the old one.

    Called only after the provider has confirmed it holds the new
    secret. The previous version keeps verifying for a bounded
    grace window so that events signed before the cutover are
    still accepted.
    """

    _validate_uuid(organization_id, "organization")
    _validate_uuid(endpoint_id, "endpoint")
    _validate_uuid(credential_id, "credential")

    resolved = _load_endpoint_by_id(
        db,
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        for_update=True,
    )

    moment = _transaction_now(db)

    kwargs = {
        "pending_credential_id": credential_id,
        "now": moment,
    }

    if grace_seconds is not None:
        kwargs["grace_seconds"] = grace_seconds

    try:
        plan = plan_activation(
            resolved.endpoint,
            resolved.versions,
            **kwargs,
        )
    except RotationRejected as error:
        raise ProviderProvisioningRejected(str(error)) from None

    if plan.retire_credential_id is not None:
        retired = db.execute(
            update(ProviderWebhookCredential)
            .where(
                ProviderWebhookCredential.organization_id
                == organization_id,
                ProviderWebhookCredential.id
                == plan.retire_credential_id,
                ProviderWebhookCredential.status == "active",
            )
            .values(
                status="retired",
                retired_at=plan.activated_at,
                verification_grace_until=(
                    plan.verification_grace_until
                ),
            )
        )

        if retired.rowcount != 1:
            raise ProviderProvisioningRejected(
                "Active credential changed during activation"
            )

    promoted = db.execute(
        update(ProviderWebhookCredential)
        .where(
            ProviderWebhookCredential.organization_id
            == organization_id,
            ProviderWebhookCredential.id
            == plan.activate_credential_id,
            ProviderWebhookCredential.status == "pending",
        )
        .values(
            status="active",
            activated_at=plan.activated_at,
        )
    )

    if promoted.rowcount != 1:
        raise ProviderProvisioningRejected(
            "Pending credential changed during activation"
        )

    db.flush()


def revoke_credential_version(
    db: Session,
    *,
    organization_id: uuid.UUID,
    credential_id: uuid.UUID,
) -> None:
    """Revoke one version immediately, with no grace window.

    Revocation is for a compromised secret, so there is no grace:
    a window would keep a known-bad key verifying for exactly as
    long as the window lasts.
    """

    _validate_uuid(organization_id, "organization")
    _validate_uuid(credential_id, "credential")

    moment = _transaction_now(db)

    result = db.execute(
        update(ProviderWebhookCredential)
        .where(
            ProviderWebhookCredential.organization_id
            == organization_id,
            ProviderWebhookCredential.id == credential_id,
            ProviderWebhookCredential.status.in_(
                ("pending", "active", "retired")
            ),
        )
        .values(
            status="revoked",
            revoked_at=moment,
            retired_at=None,
            verification_grace_until=None,
        )
    )

    if result.rowcount != 1:
        raise ProviderProvisioningRejected(
            "Credential version was not revoked"
        )

    db.flush()


def _load_endpoint_by_id(
    db: Session,
    *,
    organization_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    for_update: bool = False,
) -> ResolvedEndpoint:
    statement = select(ProviderWebhookEndpoint).where(
        ProviderWebhookEndpoint.organization_id
        == organization_id,
        ProviderWebhookEndpoint.id == endpoint_id,
    )

    if for_update:
        # Lifecycle transitions read the version set and then
        # write it. The endpoint row is the serialization point,
        # so two concurrent activations cannot both believe they
        # saw the same active version.
        statement = statement.with_for_update(
            of=ProviderWebhookEndpoint
        )

    row = db.scalar(statement)

    if row is None:
        raise ProviderEndpointNotFound("Endpoint was not found")

    return _resolve_versions(db, _endpoint_snapshot(row))


def resolve_endpoint_by_token(
    db: Session,
    *,
    endpoint_token: str,
) -> ResolvedEndpoint:
    """Find an endpoint and its credential versions by selector.

    The lookup is by digest, so a database read never yields a
    working webhook URL. The organization identity returned here
    comes from the server's own row, which is what makes it a
    trusted routing input for signature verification rather than
    an attacker-chosen value.
    """

    digest = endpoint_token_digest(endpoint_token)

    row = db.scalar(
        select(ProviderWebhookEndpoint).where(
            ProviderWebhookEndpoint.endpoint_token_sha256
            == digest
        )
    )

    if row is None:
        raise ProviderEndpointNotFound("Endpoint was not found")

    return _resolve_versions(db, _endpoint_snapshot(row))


def _resolve_versions(
    db: Session,
    endpoint: EndpointSnapshot,
) -> ResolvedEndpoint:
    rows = db.execute(
        select(
            ProviderWebhookCredential.id,
            ProviderWebhookCredential.organization_id,
            ProviderWebhookCredential.endpoint_id,
            ProviderWebhookCredential.version,
            ProviderWebhookCredential.status,
            ProviderWebhookCredential.envelope_version,
            ProviderWebhookCredential.key_id,
            ProviderWebhookCredential.kek_provider,
            ProviderWebhookCredential.kek_key_id,
            ProviderWebhookCredential.kek_key_version,
            ProviderWebhookCredential.dek_wrap_algorithm,
            ProviderWebhookCredential.wrapped_dek,
            ProviderWebhookCredential.nonce,
            ProviderWebhookCredential.ciphertext,
            ProviderWebhookCredential.aad_sha256,
            ProviderWebhookCredential.created_at,
            ProviderWebhookCredential.activated_at,
            ProviderWebhookCredential.retired_at,
            ProviderWebhookCredential.revoked_at,
            ProviderWebhookCredential.verification_grace_until,
        )
        .where(
            ProviderWebhookCredential.organization_id
            == endpoint.organization_id,
            ProviderWebhookCredential.endpoint_id == endpoint.id,
        )
        .order_by(ProviderWebhookCredential.version)
    ).all()

    versions = []
    sealed = {}

    for row in rows:
        versions.append(
            CredentialVersionSnapshot(
                id=row.id,
                organization_id=row.organization_id,
                endpoint_id=row.endpoint_id,
                version=row.version,
                status=row.status,
                key_id=row.key_id,
                envelope_version=row.envelope_version,
                kek_key_id=row.kek_key_id,
                created_at=row.created_at,
                activated_at=row.activated_at,
                retired_at=row.retired_at,
                revoked_at=row.revoked_at,
                verification_grace_until=(
                    row.verification_grace_until
                ),
            )
        )

        sealed[row.id] = _stored_secret(row)

    return ResolvedEndpoint(
        endpoint=endpoint,
        versions=tuple(versions),
        sealed=sealed,
    )


def open_signing_secret(
    resolved: ResolvedEndpoint,
    *,
    credential_id: uuid.UUID,
    version: int,
    keyring: EncryptionKeyring | None = None,
    opener=None,
    data_keys=None,
) -> bytes:
    """Decrypt one named version's signing secret, either scheme.

    The authenticated metadata is rebuilt from the endpoint row
    rather than read back from the stored ``aad_sha256`` column.
    That is the whole point of the binding: if the ciphertext
    were moved to another tenant, provider account, endpoint or
    version, the rebuilt metadata would differ and the open would
    fail. Trusting the stored digest instead would reduce the
    binding to a self-attestation.

    Which capability is required depends on how the row was
    sealed, and the row says so rather than the caller guessing:

    ``envelope_version = 2`` needs ``data_keys``, a
    ``DataKeyOpener``. The wrapped data key is unwrapped by the
    KMS -- a live call in a hosted deployment -- and the secret is
    then decrypted under it. Both layers verify the same
    metadata, so a row moved to another tenant fails at the outer
    layer before the inner one is reached.

    ``envelope_version = 1`` needs ``keyring`` or ``opener``,
    exactly one. ``opener`` is the capability form the verifier
    process holds, which has no ``seal`` method and so cannot
    mint a credential whose secret the verifier chose; ``keyring``
    is the operator and test path.

    A deployment in the dual-read window passes all three and
    each row consumes what it needs. A deployment past the window
    passes ``data_keys`` only, and a legacy row then raises
    ``KeyManagementUnavailable`` -- correctly, because that
    credential genuinely cannot be opened any more and must be
    rotated rather than guessed at.

    Three failure kinds, kept distinct because the caller must
    treat them differently:

    ``KmsUnavailable``   the KMS could not answer. Nothing is
                         known about the row. The caller must
                         refuse, not try the next candidate.
    ``SecretDecryptionError``
                         the bytes do not verify. Wrong key,
                         tampered ciphertext or misbound
                         metadata, deliberately indistinguishable.
    ``KeyManagementUnavailable``
                         this deployment holds no capability for
                         that row's scheme at all.
    """

    if not isinstance(resolved, ResolvedEndpoint):
        raise ValueError("Resolved endpoint required")

    if keyring is not None and not isinstance(
        keyring,
        EncryptionKeyring,
    ):
        raise KeyManagementUnavailable(
            "An encryption keyring is required"
        )

    context = provider_credential_wrap_context(
        organization_id=resolved.endpoint.organization_id,
        provider_code=resolved.endpoint.provider_code,
        provider_account_ref=(
            resolved.endpoint.provider_account_ref
        ),
        endpoint_id=resolved.endpoint.id,
        credential_id=credential_id,
        version=version,
    )

    sealed = resolved.sealed_for(credential_id)

    if isinstance(sealed, EnvelopeSealed):
        if data_keys is None:
            metrics.PROVIDER_CREDENTIAL_OPENS.increment(
                outcome="unopenable",
                scheme="envelope",
            )

            raise KeyManagementUnavailable(
                "An envelope-sealed credential requires a data "
                "key opener"
            )

        return bytes(
            open_envelope(data_keys, sealed, context=context)
        )

    # The legacy direct scheme. Exactly one capability, so a
    # caller cannot hand over both and leave it ambiguous which
    # key the row was actually opened with.
    if (keyring is None) == (opener is None):
        metrics.PROVIDER_CREDENTIAL_OPENS.increment(
            outcome="unopenable",
            scheme="legacy",
        )

        raise KeyManagementUnavailable(
            "Exactly one of keyring or opener is required"
        )

    try:
        if opener is not None:
            secret = bytes(
                opener.open(sealed, aad=legacy_aad(context))
            )

        else:
            secret = keyring.open_secret(
                sealed,
                aad=legacy_aad(context).value,
            )

    except SecretDecryptionError:
        metrics.PROVIDER_CREDENTIAL_OPENS.increment(
            outcome="refused",
            scheme="legacy",
        )

        raise

    metrics.PROVIDER_CREDENTIAL_OPENS.increment(
        outcome="ok",
        scheme="legacy",
    )

    return secret


def reseal_credential_version(
    db: Session,
    *,
    organization_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    credential_id: uuid.UUID,
    keyring: EncryptionKeyring,
    data_keys,
    data_key_opener,
) -> bool:
    """Move one legacy credential version to envelope encryption.

    An operator action, run under the migration role. The
    merchant identity holds no privilege on this table and the
    verifier holds ``SELECT`` only, so neither can reach this
    statement even by calling this function.

    Returns True when the row was re-sealed and False when it was
    already envelope-sealed, so the whole set can be swept
    repeatedly without special-casing a partially migrated
    database.

    THREE capabilities, and the count is the point. `keyring`
    opens the row as it stands, `data_keys` mints the data key
    that replaces it, and `data_key_opener` proves the result
    opens before anything is committed. The last one is a
    separate parameter rather than something derived from
    `data_keys`, because a `DataKeySource` cannot unwrap -- that
    absence IS the capability split, and reaching through it with
    an adapter would only work for a backend whose two halves
    happen to share a key ring.

    The consequence is a custody fact rather than an
    inconvenience, and it is recorded in this phase's report: a
    re-seal operator needs both `GenerateDataKey` and `Decrypt`
    on the key-encryption key, where ADR 0002 gives the verifier
    `Decrypt` only and the provisioning path `Encrypt` only. A
    deployment that wants no identity holding both must re-seal
    in two passes with two identities, or accept a third,
    short-lived migration identity that holds both and exists
    only for the window.

    Three properties make this safe to run against live
    credentials, and each is enforced rather than asserted in a
    comment.

    **The signing secret does not change.** The row keeps its
    identity, its version, its status and its lifecycle
    timestamps. Only the nine columns in
    ``RESEAL_UPDATE_COLUMNS`` are written. A provider that holds
    this secret keeps verifying with it.

    **The binding does not change.** The same six values are
    bound, so ``aad_sha256`` is unchanged -- and that is checked,
    not assumed. A changed digest would mean the re-sealed row is
    bound to something else, which is a different credential
    wearing the same row.

    **The new form is proven to open before anything is
    committed.** After the update the row is re-read and opened
    through the envelope path, and the recovered bytes are
    compared with the original. A mismatch raises, so the
    caller's transaction rolls back and the legacy ciphertext is
    still there. The old bytes are overwritten only in a
    transaction that has already demonstrated the new bytes work.

    The caller owns the transaction. Nothing here commits, which
    is what makes that last property hold.
    """

    _validate_uuid(organization_id, "organization")
    _validate_uuid(endpoint_id, "endpoint")
    _validate_uuid(credential_id, "credential")

    if not isinstance(keyring, EncryptionKeyring):
        raise KeyManagementUnavailable(
            "The legacy keyring is required to re-seal"
        )

    if data_keys is None:
        raise KmsUnavailable("A data key source is required")

    if data_key_opener is None:
        raise KmsUnavailable(
            "An unwrap capability is required to verify a "
            "re-seal before committing it"
        )

    resolved = _load_endpoint_by_id(
        db,
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        for_update=True,
    )

    snapshot = None

    for candidate in resolved.versions:
        if candidate.id == credential_id:
            snapshot = candidate
            break

    if snapshot is None:
        raise ProviderProvisioningRejected(
            "Credential version was not found on this endpoint"
        )

    if snapshot.envelope_version == ENVELOPE_VERSION:
        return False

    stored = resolved.sealed_for(credential_id)

    if not isinstance(stored, SealedSecret):
        raise CredentialInvariantViolation(
            "Credential marked legacy is not directly sealed"
        )

    context = provider_credential_wrap_context(
        organization_id=organization_id,
        provider_code=resolved.endpoint.provider_code,
        provider_account_ref=(
            resolved.endpoint.provider_account_ref
        ),
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=snapshot.version,
    )

    # Opened with the legacy keyring, under the metadata rebuilt
    # from the row. If this fails the row was already unopenable
    # and a re-seal would have turned an unopenable credential
    # into an unopenable credential with no history.
    secret = keyring.open_secret(
        stored,
        aad=legacy_aad(context).value,
    )

    sealed = seal_envelope(
        data_keys,
        plaintext=Plaintext(secret),
        context=context,
    )

    if sealed.aad_sha256 != stored.aad_sha256:
        raise ProviderCredentialServiceError(
            "Re-sealing changed the credential binding"
        )

    values = {
        "envelope_version": ENVELOPE_VERSION,
        "key_id": None,
        "kek_provider": sealed.wrapped.kek_ref.provider,
        "kek_key_id": sealed.wrapped.kek_ref.key_id,
        "kek_key_version": sealed.wrapped.kek_ref.key_version,
        "dek_wrap_algorithm": sealed.wrapped.algorithm,
        "wrapped_dek": sealed.wrapped.blob,
        "nonce": sealed.nonce,
        "ciphertext": sealed.ciphertext,
    }

    if tuple(values) != RESEAL_UPDATE_COLUMNS:
        raise ProviderCredentialServiceError(
            "Re-seal columns do not match the declared list"
        )

    result = db.execute(
        update(ProviderWebhookCredential)
        .where(
            ProviderWebhookCredential.organization_id
            == organization_id,
            ProviderWebhookCredential.id == credential_id,
            ProviderWebhookCredential.envelope_version
            == LEGACY_ENVELOPE_VERSION,
        )
        .values(**values)
    )

    if result.rowcount != 1:
        # Another session re-sealed or revoked this row between
        # the locked read and here. Refused rather than retried:
        # whatever it did, this transaction's view is stale.
        raise ProviderProvisioningRejected(
            "Credential version changed during re-seal"
        )

    db.flush()

    _verify_reseal(
        db,
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=snapshot.version,
        expected=secret,
        data_key_opener=data_key_opener,
    )

    return True


def _verify_reseal(
    db: Session,
    *,
    organization_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    credential_id: uuid.UUID,
    version: int,
    expected: bytes,
    data_key_opener,
) -> None:
    """Prove the re-sealed row opens, before the caller commits.

    Re-read from the database rather than from the object just
    built, so that what is verified is what was actually stored.
    A CHECK constraint, a type coercion or a truncated column
    would otherwise be discovered by a provider months later, as
    an authentication failure on a credential nobody had touched.

    This is what makes an in-place re-seal safe: the legacy bytes
    are overwritten only inside a transaction that has already
    demonstrated the new bytes recover the same secret. If this
    raises, the caller rolls back and the row is untouched.
    """

    reloaded = _load_endpoint_by_id(
        db,
        organization_id=organization_id,
        endpoint_id=endpoint_id,
    )

    stored = reloaded.sealed_for(credential_id)

    if not isinstance(stored, EnvelopeSealed):
        raise ProviderCredentialServiceError(
            "Re-sealed row did not persist as envelope-sealed"
        )

    context = provider_credential_wrap_context(
        organization_id=organization_id,
        provider_code=reloaded.endpoint.provider_code,
        provider_account_ref=(
            reloaded.endpoint.provider_account_ref
        ),
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=version,
    )

    recovered = bytes(
        open_envelope(
            data_key_opener,
            stored,
            context=context,
        )
    )

    if not secrets.compare_digest(recovered, expected):
        raise ProviderCredentialServiceError(
            "Re-sealed credential does not open to the original "
            "secret"
        )

