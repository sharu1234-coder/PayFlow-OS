"""Merchant API credential scope and usability policy.

Pure decision logic over snapshots. No database access, no
authorization lookups and no configuration reads.

The scope vocabulary here is deliberately NARROWER than the human
RBAC permission set. Two permissions a human owner holds are never
grantable to a key:

- credentials.manage, because a key that can mint credentials
  makes key theft self-escalating and unbounded.
- members.manage / members.read / organizations.manage /
  billing.manage, because a stolen integration key must not be
  able to rewrite who has access to the tenant or move money
  between billing destinations.

The forbidden set is written out explicitly rather than derived,
so that adding a new RBAC permission cannot silently widen what a
key may hold. A test asserts the two sets partition the RBAC
vocabulary exactly.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import UUID

from app.credentials.api_key_format import (
    ENVIRONMENT_TOKENS,
    is_key_identifier,
)


# Scopes a merchant may place on an API credential.
API_GRANTABLE_SCOPES = frozenset({
    "organizations.read",
    "payments.read",
    "payments.create",
    "refunds.request",
    "reports.read",
})

# RBAC permissions that must never appear on an API credential.
API_FORBIDDEN_SCOPES = frozenset({
    "organizations.manage",
    "members.read",
    "members.manage",
    "credentials.manage",
    "billing.manage",
})

CREDENTIAL_STATUSES = frozenset({"active", "revoked"})

MAX_SCOPES_PER_CREDENTIAL = 16

MIN_CREDENTIAL_LIFETIME_DAYS = 1
MAX_CREDENTIAL_LIFETIME_DAYS = 365
DEFAULT_CREDENTIAL_LIFETIME_DAYS = 90

# Sanitized rejection codes. These are for server-side logs and
# metrics. A rejected request is answered with an opaque 401
# whatever the code, so a caller cannot probe the difference
# between "no such key", "expired" and "insufficient scope".
REJECTION_REASONS = frozenset({
    "not_active",
    "revoked",
    "expired",
    "environment_mismatch",
    "scope_insufficient",
})


class ApiKeyRejected(Exception):
    """A presented credential may not be used for this operation."""

    __slots__ = ("reason",)

    def __init__(self, reason: str) -> None:
        if reason not in REJECTION_REASONS:
            raise ValueError("Unrecognized rejection reason")

        super().__init__("API credential rejected")
        self.reason = reason


class ScopeGrantRejected(Exception):
    """A requested scope set may not be granted."""


def _require_aware(value: datetime, label: str) -> None:
    if not isinstance(value, datetime):
        raise ValueError(f"Valid {label} datetime required")

    if (
        value.tzinfo is None
        or value.tzinfo.utcoffset(value) is None
    ):
        raise ValueError(f"{label} must be timezone aware")


@dataclass(frozen=True, slots=True)
class ApiCredentialSnapshot:
    """A merchant credential row as read inside a transaction.

    The invariants checked here mirror the database CHECK
    constraints. If a snapshot cannot be constructed, the row
    violates an invariant the database was supposed to enforce,
    and that is a corruption signal rather than a usage error.
    """

    organization_id: UUID
    key_identifier: str
    environment: str
    status: str
    scopes: frozenset[str]
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.organization_id, UUID)
            or self.organization_id.int == 0
        ):
            raise ValueError("Valid organization UUID required")

        if not is_key_identifier(self.key_identifier):
            raise ValueError("Invalid credential key identifier")

        if self.environment not in ENVIRONMENT_TOKENS:
            raise ValueError("Unrecognized credential environment")

        # The locator encodes its own environment. A row whose
        # environment column disagrees with its locator is a
        # mislabelled credential, which is exactly the class of
        # silent sandbox/live confusion that must never pass.
        expected_token = ENVIRONMENT_TOKENS[self.environment]

        if not self.key_identifier.startswith(
            f"pf_sk_{expected_token}_"
        ):
            raise ValueError(
                "Credential environment disagrees with locator"
            )

        if self.status not in CREDENTIAL_STATUSES:
            raise ValueError("Unrecognized credential status")

        scopes = self.scopes

        if isinstance(scopes, (str, bytes)) or not isinstance(
            scopes, (frozenset, set, tuple, list)
        ):
            raise ValueError("Credential scopes must be a set")

        normalized = frozenset(scopes)

        if not normalized:
            raise ValueError("Credential requires at least one scope")

        if len(normalized) > MAX_SCOPES_PER_CREDENTIAL:
            raise ValueError("Too many credential scopes")

        unknown = normalized - API_GRANTABLE_SCOPES

        if unknown:
            raise ValueError("Credential holds an ungrantable scope")

        object.__setattr__(self, "scopes", normalized)

        _require_aware(self.created_at, "created_at")
        _require_aware(self.expires_at, "expires_at")

        if self.expires_at <= self.created_at:
            raise ValueError("Credential expiry must follow creation")

        if self.revoked_at is not None:
            _require_aware(self.revoked_at, "revoked_at")

        # Status and timestamp must agree, in both directions.
        if (self.status == "revoked") != (
            self.revoked_at is not None
        ):
            raise ValueError(
                "Credential status and revocation disagree"
            )


@dataclass(frozen=True, slots=True)
class MerchantApiPrincipal:
    """An authenticated merchant server identity.

    This is a MERCHANT principal. It proves that the holder of an
    organization's API credential made the request.

    It is NOT a trusted provider principal, it is NOT authenticated
    provider evidence, and it never satisfies the trusted
    reference-assignment boundary. Those require a provider-held
    credential and a verified provider signature, which this object
    does not and cannot carry.
    """

    organization_id: UUID
    key_identifier: str
    environment: str
    granted_scopes: frozenset[str] = field(default=frozenset())


def plan_expiry(
    created_at: datetime,
    lifetime_days: int = DEFAULT_CREDENTIAL_LIFETIME_DAYS,
) -> datetime:
    """Compute a bounded expiry for a new credential."""

    _require_aware(created_at, "created_at")

    if (
        type(lifetime_days) is not int
        or isinstance(lifetime_days, bool)
        or not MIN_CREDENTIAL_LIFETIME_DAYS
        <= lifetime_days
        <= MAX_CREDENTIAL_LIFETIME_DAYS
    ):
        raise ScopeGrantRejected(
            "Credential lifetime is out of range"
        )

    return created_at + timedelta(days=lifetime_days)


def plan_scope_grant(
    requested_scopes,
    granter_permissions,
) -> frozenset[str]:
    """Cap a requested scope set by what the granter may delegate.

    A user cannot create a credential more powerful than the user.
    The cap is applied at creation; the stored scope set is then
    authoritative for the credential's lifetime, because an
    integration must not lose authority when an unrelated staff
    member's role changes.
    """

    if isinstance(requested_scopes, (str, bytes)):
        raise ScopeGrantRejected("Invalid requested scopes")

    try:
        requested = frozenset(requested_scopes)
    except TypeError:
        raise ScopeGrantRejected(
            "Invalid requested scopes"
        ) from None

    if isinstance(granter_permissions, (str, bytes)):
        raise ScopeGrantRejected("Invalid granter permissions")

    try:
        granter = frozenset(granter_permissions)
    except TypeError:
        raise ScopeGrantRejected(
            "Invalid granter permissions"
        ) from None

    if not requested:
        raise ScopeGrantRejected(
            "At least one scope is required"
        )

    if len(requested) > MAX_SCOPES_PER_CREDENTIAL:
        raise ScopeGrantRejected("Too many requested scopes")

    if not all(type(scope) is str for scope in requested):
        raise ScopeGrantRejected("Invalid requested scopes")

    forbidden = requested & API_FORBIDDEN_SCOPES

    if forbidden:
        raise ScopeGrantRejected(
            "Scope is not grantable to an API credential"
        )

    unknown = requested - API_GRANTABLE_SCOPES

    if unknown:
        raise ScopeGrantRejected("Unrecognized scope requested")

    escalation = requested - granter
    if escalation:
        raise ScopeGrantRejected(
            "Requested scope exceeds granter authority"
        )

    return requested


def authorize_api_key(
    snapshot: ApiCredentialSnapshot,
    *,
    required_scope: str,
    now: datetime,
    expected_environment: str,
) -> MerchantApiPrincipal:
    """Decide whether a credential may perform one operation.

    The caller has already proven the presented key matched this
    row's stored digest. This function decides nothing about
    authenticity and everything about usability.
    """

    if not isinstance(snapshot, ApiCredentialSnapshot):
        raise ValueError("Credential snapshot required")

    if required_scope not in API_GRANTABLE_SCOPES:
        # A caller asking for an ungrantable scope is a programming
        # error, not a credential problem. It must never be
        # reported as a mere authorization failure.
        raise ValueError("Unrecognized required scope")

    if expected_environment not in ENVIRONMENT_TOKENS:
        raise ValueError("Unrecognized expected environment")

    _require_aware(now, "now")

    if snapshot.status != "active":
        raise ApiKeyRejected("not_active")

    if snapshot.revoked_at is not None:
        raise ApiKeyRejected("revoked")

    if snapshot.expires_at <= now:
        raise ApiKeyRejected("expired")

    if snapshot.environment != expected_environment:
        raise ApiKeyRejected("environment_mismatch")

    if required_scope not in snapshot.scopes:
        raise ApiKeyRejected("scope_insufficient")

    return MerchantApiPrincipal(
        organization_id=snapshot.organization_id,
        key_identifier=snapshot.key_identifier,
        environment=snapshot.environment,
        granted_scopes=snapshot.scopes,
    )
