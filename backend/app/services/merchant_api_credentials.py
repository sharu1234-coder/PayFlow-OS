"""Merchant API credential management.

Persistence and authorization for merchant-held API keys. The
caller owns the transaction: nothing here commits or rolls back.

Every operation requires the credentials.manage permission in the
target organization, checked against active membership in an
active organization by the existing RBAC service. There is no
caller-supplied role, flag or principal anywhere in this module's
interface.

Writes use explicit Core statements with pinned column lists
rather than ORM object mutation. That is deliberate: column-level
INSERT and UPDATE privileges can only be relied upon if the
emitted column list is known exactly, and an ORM flush includes
whichever attributes happen to be present in an instance's state.
A test compiles these statements and asserts their column lists
match the privileges the migration grants.

This module never returns a stored secret digest to a caller, and
the plaintext key is returned exactly once, by issue_credential,
in an object whose repr is redacted.

Every operation that changes what authority exists -- issue,
rotate, revoke -- writes a `payment_audit_events` row inside the
caller's transaction, with no try/except. Issuing a key delegates
a subset of a human's authority to a machine for up to a year, so
a key whose issuance was not recorded must not exist. The row
carries the credential id, the public key identifier and the
granted scopes; it never carries the secret or its digest.
"""

import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.credentials.api_key_format import (
    ApiKeyFormatError,
    GeneratedApiKey,
    generate_api_key,
)
from app.credentials.api_key_policy import (
    DEFAULT_CREDENTIAL_LIFETIME_DAYS,
    ScopeGrantRejected,
    plan_expiry,
    plan_scope_grant,
)
from app.models import payment_audit as audit_vocabulary
from app.models.credentials import (
    MerchantApiCredential,
    MerchantApiCredentialScope,
)
from app.services import payment_audit
from app.services.organization_rbac import (
    OrganizationUnavailable,
    PermissionDenied,
    permissions_for_role,
    require_organization_permission,
)


MANAGE_PERMISSION = "credentials.manage"

ISSUED_ENVIRONMENT = "sandbox"

MAX_ACTIVE_CREDENTIALS_PER_ORGANIZATION = 25

# The exact column list the issuing INSERT emits. The migration
# grants INSERT on precisely these columns and no others.
CREDENTIAL_INSERT_COLUMNS = (
    "id",
    "organization_id",
    "key_identifier",
    "secret_sha256",
    "environment",
    "label",
    "status",
    "created_by_user_id",
    "created_at",
    "expires_at",
    "rotates_credential_id",
)

# The exact column list the revoking UPDATE emits.
REVOKE_UPDATE_COLUMNS = (
    "status",
    "revoked_at",
    "revoked_by_user_id",
)


class CredentialServiceError(Exception):
    """Base error; the caller is responsible for rollback."""


class CredentialAccessDenied(CredentialServiceError):
    """The actor may not manage credentials in this organization."""


class CredentialRequestRejected(CredentialServiceError):
    """The requested credential cannot be issued as described."""


class CredentialNotFound(CredentialServiceError):
    """No such credential inside the authorized tenant."""


class CredentialLimitReached(CredentialServiceError):
    """The organization holds too many active credentials."""


class CredentialsDisabled(CredentialServiceError):
    """Merchant API credentials are not enabled in this build."""


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class IssuedCredential:
    """A newly issued credential, including its one-time secret.

    The secret is present here and nowhere else. It is never
    stored, never logged and cannot be retrieved again. repr is
    redacted so that including this object in a log line or a
    traceback does not disclose the key.
    """

    id: uuid.UUID
    organization_id: uuid.UUID
    key_identifier: str
    environment: str
    scopes: frozenset[str]
    created_at: datetime
    expires_at: datetime
    secret: str
    rotates_credential_id: uuid.UUID | None = None

    def __repr__(self) -> str:
        return (
            "IssuedCredential("
            f"id={self.id!r}, "
            f"key_identifier={self.key_identifier!r}, "
            "secret=<redacted, shown once>"
            ")"
        )


@dataclass(frozen=True, slots=True)
class CredentialSummary:
    """A credential as safely shown to an authorized merchant user.

    Deliberately carries no secret digest. A digest is still
    authentication material and has no business reaching a
    dashboard response.
    """

    id: uuid.UUID
    key_identifier: str
    environment: str
    label: str | None
    status: str
    scopes: frozenset[str]
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    last_used_at: datetime | None
    usage_count: int
    rotates_credential_id: uuid.UUID | None


def _validate_uuid(value, label: str) -> None:
    if not isinstance(value, uuid.UUID) or value.int == 0:
        raise ValueError(f"Valid {label} UUID required")


def _require_enabled() -> None:
    if not get_settings().merchant_api_credentials_enabled:
        raise CredentialsDisabled(
            "Merchant API credentials are not enabled"
        )


def _authorize(
    db: Session,
    actor_user_id: uuid.UUID,
    organization_id: uuid.UUID,
) -> str:
    """Return the actor's role after proving manage permission."""

    try:
        return require_organization_permission(
            db,
            actor_user_id,
            organization_id,
            MANAGE_PERMISSION,
        )
    except (OrganizationUnavailable, PermissionDenied):
        # Do not distinguish "no such organization" from
        # "insufficient permission": the difference is a tenant
        # existence oracle.
        raise CredentialAccessDenied(
            "Credential management is not permitted"
        ) from None


def _validate_label(label):
    if label is None:
        return None

    if type(label) is not str:
        raise CredentialRequestRejected("Invalid credential label")

    trimmed = label.strip()

    if not trimmed or len(trimmed) > 64:
        raise CredentialRequestRejected("Invalid credential label")

    return trimmed


def _load_scopes(
    db: Session,
    credential_ids,
) -> dict[uuid.UUID, frozenset[str]]:
    ids = list(credential_ids)

    if not ids:
        return {}

    rows = db.execute(
        select(
            MerchantApiCredentialScope.credential_id,
            MerchantApiCredentialScope.scope,
        ).where(
            MerchantApiCredentialScope.credential_id.in_(ids)
        )
    ).all()

    collected: dict[uuid.UUID, set[str]] = {
        credential_id: set() for credential_id in ids
    }

    for credential_id, scope in rows:
        collected[credential_id].add(scope)

    return {
        credential_id: frozenset(scopes)
        for credential_id, scopes in collected.items()
    }


def _count_active(
    db: Session,
    organization_id: uuid.UUID,
) -> int:
    return db.scalar(
        select(func.count())
        .select_from(MerchantApiCredential)
        .where(
            MerchantApiCredential.organization_id
            == organization_id,
            MerchantApiCredential.status == "active",
        )
    )


def _transaction_now(db: Session) -> datetime:
    """Read the database transaction timestamp.

    Credential lifetimes are derived from one clock, the database's,
    so that an application host with a skewed clock cannot issue a
    credential that outlives its intended window.
    """

    moment = db.scalar(select(func.now()))

    if (
        not isinstance(moment, datetime)
        or moment.tzinfo is None
    ):
        raise CredentialServiceError(
            "Database time is unavailable"
        )

    return moment


def _record_credential_event(
    db: Session,
    *,
    organization_id: uuid.UUID,
    actor_user_id: uuid.UUID,
    event_type: str,
    credential_id: uuid.UUID,
    key_identifier: str,
    metadata: dict,
) -> None:
    """Write the audit row for one credential operation.

    Mandatory and unguarded: see the module docstring. The
    subject is the organization rather than the credential,
    because `SUBJECT_TYPES` has no credential member and adding
    one would mean another CHECK migration for no gain -- the
    credential is named in the metadata either way, and the
    dashboard filters on that.
    """

    payment_audit.record_event(
        db,
        organization_id=organization_id,
        event_type=event_type,
        subject_type=audit_vocabulary.SUBJECT_ORGANIZATION,
        subject_id=organization_id,
        actor_type=audit_vocabulary.ACTOR_MERCHANT_USER,
        actor_id=str(actor_user_id),
        outcome=audit_vocabulary.OUTCOME_SUCCEEDED,
        event_metadata={
            "credential_id": str(credential_id),
            "key_identifier": key_identifier,
            **metadata,
        },
    )


def issue_credential(
    db: Session,
    *,
    actor_user_id: uuid.UUID,
    organization_id: uuid.UUID,
    requested_scopes,
    label: str | None = None,
    lifetime_days: int = DEFAULT_CREDENTIAL_LIFETIME_DAYS,
    rotates_credential_id: uuid.UUID | None = None,
) -> IssuedCredential:
    """Mint one credential inside the caller's transaction.

    The returned secret is the only copy that will ever exist.
    """

    _validate_uuid(actor_user_id, "actor")
    _validate_uuid(organization_id, "organization")

    _require_enabled()

    role = _authorize(db, actor_user_id, organization_id)

    clean_label = _validate_label(label)

    try:
        granted = plan_scope_grant(
            requested_scopes,
            permissions_for_role(role),
        )
    except ScopeGrantRejected as error:
        raise CredentialRequestRejected(str(error)) from None

    if rotates_credential_id is not None:
        _validate_uuid(rotates_credential_id, "credential")

        # The composite foreign key would also catch this, but a
        # clear error beats an integrity error, and the lookup is
        # tenant-scoped so it cannot confirm another tenant's row.
        predecessor = db.scalar(
            select(MerchantApiCredential.id).where(
                MerchantApiCredential.organization_id
                == organization_id,
                MerchantApiCredential.id
                == rotates_credential_id,
            )
        )

        if predecessor is None:
            raise CredentialNotFound(
                "Credential to rotate was not found"
            )

    if (
        _count_active(db, organization_id)
        >= MAX_ACTIVE_CREDENTIALS_PER_ORGANIZATION
    ):
        raise CredentialLimitReached(
            "Too many active credentials; revoke one first"
        )

    created_at = _transaction_now(db)

    try:
        expires_at = plan_expiry(created_at, lifetime_days)
    except ScopeGrantRejected as error:
        raise CredentialRequestRejected(str(error)) from None

    try:
        material: GeneratedApiKey = generate_api_key(
            ISSUED_ENVIRONMENT
        )
    except ApiKeyFormatError as error:
        raise CredentialRequestRejected(str(error)) from None

    credential_id = uuid.uuid4()

    statement = insert(MerchantApiCredential).values(
        id=credential_id,
        organization_id=organization_id,
        key_identifier=material.key_identifier,
        secret_sha256=material.secret_sha256,
        environment=material.environment,
        label=clean_label,
        status="active",
        created_by_user_id=actor_user_id,
        created_at=created_at,
        expires_at=expires_at,
        rotates_credential_id=rotates_credential_id,
    )

    try:
        db.execute(statement)

        db.execute(
            insert(MerchantApiCredentialScope),
            [
                {
                    "credential_id": credential_id,
                    "scope": scope,
                }
                for scope in sorted(granted)
            ],
        )

        db.flush()

    except IntegrityError:
        # A locator collision is a 2^-64 event and a scope
        # violation means the policy and the schema disagree.
        # Neither is a client error worth describing.
        raise CredentialServiceError(
            "Credential could not be issued"
        ) from None

    _record_credential_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        event_type=(
            audit_vocabulary.CREDENTIAL_ROTATED
            if rotates_credential_id is not None
            else audit_vocabulary.CREDENTIAL_ISSUED
        ),
        credential_id=credential_id,
        key_identifier=material.key_identifier,
        metadata={
            "environment": material.environment,
            "scopes": sorted(granted),
            "expires_at": expires_at.isoformat(),
            "role": role,
            "rotates_credential_id": (
                str(rotates_credential_id)
                if rotates_credential_id is not None
                else None
            ),
        },
    )

    return IssuedCredential(
        id=credential_id,
        organization_id=organization_id,
        key_identifier=material.key_identifier,
        environment=material.environment,
        scopes=granted,
        created_at=created_at,
        expires_at=expires_at,
        secret=material.secret,
        rotates_credential_id=rotates_credential_id,
    )


def list_credentials(
    db: Session,
    *,
    actor_user_id: uuid.UUID,
    organization_id: uuid.UUID,
) -> tuple[CredentialSummary, ...]:
    """List one tenant's credentials without any secret material."""

    _validate_uuid(actor_user_id, "actor")
    _validate_uuid(organization_id, "organization")

    _require_enabled()
    _authorize(db, actor_user_id, organization_id)

    rows = db.scalars(
        select(MerchantApiCredential)
        .where(
            MerchantApiCredential.organization_id
            == organization_id
        )
        .order_by(MerchantApiCredential.created_at.desc())
    ).all()

    scopes = _load_scopes(db, [row.id for row in rows])

    return tuple(
        CredentialSummary(
            id=row.id,
            key_identifier=row.key_identifier,
            environment=row.environment,
            label=row.label,
            status=row.status,
            scopes=scopes.get(row.id, frozenset()),
            created_at=row.created_at,
            expires_at=row.expires_at,
            revoked_at=row.revoked_at,
            last_used_at=row.last_used_at,
            usage_count=row.usage_count,
            rotates_credential_id=row.rotates_credential_id,
        )
        for row in rows
    )


def revoke_credential(
    db: Session,
    *,
    actor_user_id: uuid.UUID,
    organization_id: uuid.UUID,
    credential_id: uuid.UUID,
) -> None:
    """Revoke one credential inside the caller's transaction.

    Revocation is idempotent in effect but not silent: revoking an
    already-revoked credential raises, so a dashboard cannot report
    success for an operation that changed nothing.
    """

    _validate_uuid(actor_user_id, "actor")
    _validate_uuid(organization_id, "organization")
    _validate_uuid(credential_id, "credential")

    _require_enabled()
    _authorize(db, actor_user_id, organization_id)

    revoked_at = _transaction_now(db)

    key_identifier = db.scalar(
        select(MerchantApiCredential.key_identifier).where(
            MerchantApiCredential.organization_id
            == organization_id,
            MerchantApiCredential.id == credential_id,
            MerchantApiCredential.status == "active",
        )
    )

    result = db.execute(
        update(MerchantApiCredential)
        .where(
            MerchantApiCredential.organization_id
            == organization_id,
            MerchantApiCredential.id == credential_id,
            MerchantApiCredential.status == "active",
        )
        .values(
            status="revoked",
            revoked_at=revoked_at,
            revoked_by_user_id=actor_user_id,
        )
    )

    if result.rowcount != 1 or key_identifier is None:
        # Either it does not exist in this tenant or it was
        # already revoked. The two are not distinguished.
        raise CredentialNotFound("Credential was not revoked")

    _record_credential_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        event_type=audit_vocabulary.CREDENTIAL_REVOKED,
        credential_id=credential_id,
        key_identifier=key_identifier,
        metadata={"revoked_at": revoked_at.isoformat()},
    )

    db.flush()


def rotate_credential(
    db: Session,
    *,
    actor_user_id: uuid.UUID,
    organization_id: uuid.UUID,
    credential_id: uuid.UUID,
    label: str | None = None,
    lifetime_days: int = DEFAULT_CREDENTIAL_LIFETIME_DAYS,
) -> IssuedCredential:
    """Issue a replacement carrying the same scopes.

    The predecessor stays active. Cutover is the merchant's to
    make: revoking the old key here would break every running
    integration at the moment of rotation. The caller is expected
    to prompt for revocation once traffic has moved, and
    rotates_credential_id records the lineage so a dashboard can.

    A credential's scope set is immutable, so a rotation that needs
    different scopes is an ordinary issue_credential call instead.
    """

    _validate_uuid(actor_user_id, "actor")
    _validate_uuid(organization_id, "organization")
    _validate_uuid(credential_id, "credential")

    _require_enabled()
    _authorize(db, actor_user_id, organization_id)

    existing = db.scalar(
        select(MerchantApiCredential).where(
            MerchantApiCredential.organization_id
            == organization_id,
            MerchantApiCredential.id == credential_id,
        )
    )

    if existing is None:
        raise CredentialNotFound("Credential was not found")

    if existing.status != "active":
        raise CredentialRequestRejected(
            "Only an active credential can be rotated"
        )

    scopes = _load_scopes(db, [credential_id]).get(
        credential_id,
        frozenset(),
    )

    if not scopes:
        raise CredentialServiceError(
            "Credential holds no scopes to carry forward"
        )

    return issue_credential(
        db,
        actor_user_id=actor_user_id,
        organization_id=organization_id,
        requested_scopes=scopes,
        label=label if label is not None else existing.label,
        lifetime_days=lifetime_days,
        rotates_credential_id=credential_id,
    )
