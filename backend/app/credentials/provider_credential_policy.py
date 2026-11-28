"""Provider webhook credential lifecycle and binding policy.

Pure decision logic over snapshots. No database access, no
decryption, no configuration reads and no network calls.

A provider webhook credential is held BY THE PROVIDER. Its only
purpose is to let the server decide that an inbound event was
signed by the provider account it claims. It is never a merchant
credential, never reachable from merchant RBAC, and never
authority to mutate payment state.

Three identities must agree before any signature is even checked:

1. the endpoint selector in the request URL,
2. the provider account the endpoint is bound to,
3. the organization the endpoint belongs to.

The selector is an unguessable token rather than a tenant
identifier, so inbound URLs cannot be enumerated and an
organization's internal UUID is never published to a provider.

Rotation model, and the reason for it:

    pending -> active -> retired -> (end of grace)
    any state -> revoked

A new version is provisioned as `pending` and delivered to the
provider. It verifies nothing while pending, because accepting a
secret the provider has not confirmed would widen the set of keys
that can authenticate an event for no benefit. When the provider
confirms, activation promotes the pending version and retires the
previous one with a bounded grace window. During that window both
versions verify, which is what makes rotation safe for events
already in flight. After the window only the active version
verifies. `revoked` never verifies, with no grace.
"""

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from app.core.kms_ports import WrapContext
from app.payments.webhook_contracts import SANDBOX_PROVIDER_CODE


# Only the synthetic sandbox provider has a documented signature
# format in this repository. A real gateway requires its own
# verifier, its own account-reference format and its own review.
SUPPORTED_PROVIDER_CODES = frozenset({SANDBOX_PROVIDER_CODE})

ENDPOINT_STATUSES = frozenset({"active", "disabled"})

CREDENTIAL_STATUSES = frozenset({
    "pending",
    "active",
    "retired",
    "revoked",
})

VERIFYING_STATUSES = frozenset({"active", "retired"})

# Sealing schemes. 1 is the legacy direct scheme and 2 is
# envelope encryption. Restated here rather than imported from
# `app.core.envelope` so that this module stays free of the
# cryptographic layer: it decides lifecycle, and the numbers are
# part of the row vocabulary it reasons about. A test asserts the
# two definitions agree.
LEGACY_SCHEME_VERSION = 1
ENVELOPE_SCHEME_VERSION = 2

SCHEME_VERSIONS = frozenset({
    LEGACY_SCHEME_VERSION,
    ENVELOPE_SCHEME_VERSION,
})

# Identities permitted in the provisioned_by column. These name
# server-side operational workflows. None of them is an
# authorization input: the column records WHO provisioned a
# credential for audit, and is never read to decide anything.
PROVISIONING_WORKFLOWS = frozenset({
    "operator_cli",
    "lab_fixture",
})

ENDPOINT_TOKEN_BYTES = 32
ENDPOINT_TOKEN_CHARS = 43

SIGNING_SECRET_BYTES = 32

MIN_GRACE_SECONDS = 60
MAX_GRACE_SECONDS = 7 * 24 * 3600
DEFAULT_GRACE_SECONDS = 24 * 3600

MAX_VERSION = 10_000

AAD_DOMAIN = b"payflow.provider_webhook_credential.v1"

# A unit separator cannot occur in any field validated below, so
# the additional authenticated data is unambiguous: no combination
# of field values can produce the same byte string as a different
# combination.
AAD_SEPARATOR = b"\x1f"

_ACCOUNT_REF_PATTERN = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z",
    flags=re.ASCII,
)

_ENDPOINT_TOKEN_PATTERN = re.compile(
    r"[A-Za-z0-9_-]{43}\Z",
    flags=re.ASCII,
)

_HEX_DIGEST_PATTERN = re.compile(
    r"[0-9a-f]{64}\Z",
    flags=re.ASCII,
)


class ProviderCredentialPolicyError(Exception):
    """Sanitized provider credential policy failure."""


class EndpointUnavailable(ProviderCredentialPolicyError):
    """The endpoint cannot accept events."""


class NoVerifyingCredential(ProviderCredentialPolicyError):
    """No credential version may verify a signature right now."""


class RotationRejected(ProviderCredentialPolicyError):
    """The requested rotation step is not permitted."""


class CredentialInvariantViolation(ProviderCredentialPolicyError):
    """A stored row contradicts an invariant the database enforces.

    This is a corruption signal. It must never be reported to a
    caller as an ordinary verification failure, because doing so
    would hide a database problem behind a 401.
    """


def _require_aware(value: datetime, label: str) -> None:
    if not isinstance(value, datetime):
        raise ValueError(f"Valid {label} datetime required")

    if (
        value.tzinfo is None
        or value.tzinfo.utcoffset(value) is None
    ):
        raise ValueError(f"{label} must be timezone aware")


def _require_uuid(value, label: str) -> None:
    if not isinstance(value, UUID) or value.int == 0:
        raise ValueError(f"Valid {label} UUID required")


def is_provider_account_ref(value) -> bool:
    return (
        type(value) is str
        and _ACCOUNT_REF_PATTERN.fullmatch(value) is not None
    )


def generate_endpoint_token() -> str:
    """Mint an unguessable endpoint selector.

    The plaintext token appears in the webhook URL given to the
    provider. Only its digest is stored, so the database cannot be
    read to recover a working URL.
    """

    return (
        base64.urlsafe_b64encode(
            secrets.token_bytes(ENDPOINT_TOKEN_BYTES)
        )
        .decode("ascii")
        .rstrip("=")
    )


def endpoint_token_digest(token: str) -> str:
    """SHA-256 hex digest of an endpoint selector token.

    The token is 256 bits of CSPRNG output, so a plain digest is
    sufficient; there is no dictionary to search. The lookup must
    be by digest so that a database read never yields a usable URL.
    """

    if (
        type(token) is not str
        or _ENDPOINT_TOKEN_PATTERN.fullmatch(token) is None
    ):
        raise ProviderCredentialPolicyError(
            "Invalid endpoint token"
        )

    return hashlib.sha256(token.encode("ascii")).hexdigest()


def generate_signing_secret() -> bytes:
    """Mint a provider signing secret.

    Returned as raw bytes so it is never incidentally formatted
    into a log line or an f-string. The caller seals it
    immediately and must not retain it.
    """

    return secrets.token_bytes(SIGNING_SECRET_BYTES)


def provider_credential_aad(
    *,
    organization_id: UUID,
    provider_code: str,
    provider_account_ref: str,
    endpoint_id: UUID,
    credential_id: UUID,
    version: int,
) -> bytes:
    """Canonical additional authenticated data for a sealed secret.

    Binding the ciphertext to all six values means a ciphertext
    copied into another tenant's row, another provider account,
    another endpoint or another version number cannot be opened.
    An attacker with database write access therefore cannot
    redirect a known-good secret to a tenant they control.
    """

    _require_uuid(organization_id, "organization")
    _require_uuid(endpoint_id, "endpoint")
    _require_uuid(credential_id, "credential")

    if provider_code not in SUPPORTED_PROVIDER_CODES:
        raise ValueError("Unsupported provider code")

    if not is_provider_account_ref(provider_account_ref):
        raise ValueError("Invalid provider account reference")

    if (
        type(version) is not int
        or isinstance(version, bool)
        or not 0 < version <= MAX_VERSION
    ):
        raise ValueError("Invalid credential version")

    parts = (
        AAD_DOMAIN,
        str(organization_id).encode("ascii"),
        provider_code.encode("ascii"),
        provider_account_ref.encode("ascii"),
        str(endpoint_id).encode("ascii"),
        str(credential_id).encode("ascii"),
        str(version).encode("ascii"),
    )

    return AAD_SEPARATOR.join(parts) + AAD_SEPARATOR


# The AWS KMS EncryptionContext names for the six bound values,
# in the order the canonical byte rendering uses. Names appear
# only in the mapping form: adding them to the bytes would change
# every existing ciphertext, which is exactly what this phase
# must not do.
WRAP_CONTEXT_NAMES = (
    "organization_id",
    "provider_code",
    "provider_account_ref",
    "endpoint_id",
    "credential_id",
    "version",
)


def provider_credential_wrap_context(
    *,
    organization_id: UUID,
    provider_code: str,
    provider_account_ref: str,
    endpoint_id: UUID,
    credential_id: UUID,
    version: int,
) -> WrapContext:
    """The authenticated metadata for one credential, both forms.

    The single place a `WrapContext` is built. Centralised
    because `WrapContext.canonical_bytes` is order-sensitive: a
    context assembled from a row in a different order renders
    different bytes and will not open the ciphertext. That is
    correct behaviour for a *different* binding and a bug for the
    same one, so the order is fixed here rather than at each call
    site.

    `canonical_bytes()` of the returned context is byte-identical
    to `provider_credential_aad` over the same values, so the
    envelope scheme's inner layer binds exactly what the legacy
    direct scheme bound and a re-seal changes key management
    without changing the binding. The equality is asserted by a
    test rather than trusted here.
    """

    # Validated by the same function, so there is one definition
    # of what these six values may be. Its return value is also
    # the thing the context must agree with.
    canonical = provider_credential_aad(
        organization_id=organization_id,
        provider_code=provider_code,
        provider_account_ref=provider_account_ref,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=version,
    )

    context = WrapContext(
        pairs=tuple(
            zip(
                WRAP_CONTEXT_NAMES,
                (
                    str(organization_id),
                    provider_code,
                    provider_account_ref,
                    str(endpoint_id),
                    str(credential_id),
                    str(version),
                ),
                strict=True,
            )
        ),
        domain=AAD_DOMAIN,
    )

    if context.canonical_bytes() != canonical:
        # Unreachable while the two renderings agree. Checked at
        # runtime anyway: a divergence here would seal a
        # credential nothing can open, and discovering that from
        # a failed webhook months later is the worst available
        # way to find out.
        raise ValueError(
            "Wrap context does not match the canonical binding"
        )

    return context


@dataclass(frozen=True, slots=True)
class EndpointSnapshot:
    """A provider webhook endpoint row read inside a transaction."""

    id: UUID
    organization_id: UUID
    provider_code: str
    provider_account_ref: str
    endpoint_token_sha256: str
    status: str
    created_at: datetime
    disabled_at: datetime | None = None

    def __post_init__(self) -> None:
        _require_uuid(self.id, "endpoint")
        _require_uuid(self.organization_id, "organization")

        if self.provider_code not in SUPPORTED_PROVIDER_CODES:
            raise CredentialInvariantViolation(
                "Unsupported provider code"
            )

        if not is_provider_account_ref(self.provider_account_ref):
            raise CredentialInvariantViolation(
                "Invalid provider account reference"
            )

        if (
            type(self.endpoint_token_sha256) is not str
            or _HEX_DIGEST_PATTERN.fullmatch(
                self.endpoint_token_sha256
            )
            is None
        ):
            raise CredentialInvariantViolation(
                "Invalid endpoint token digest"
            )

        if self.status not in ENDPOINT_STATUSES:
            raise CredentialInvariantViolation(
                "Unrecognized endpoint status"
            )

        _require_aware(self.created_at, "created_at")

        if self.disabled_at is not None:
            _require_aware(self.disabled_at, "disabled_at")

        if (self.status == "disabled") != (
            self.disabled_at is not None
        ):
            raise CredentialInvariantViolation(
                "Endpoint status and disabled_at disagree"
            )


@dataclass(frozen=True, slots=True)
class CredentialVersionSnapshot:
    """One sealed credential version read inside a transaction.

    This snapshot carries no secret and no ciphertext. It carries
    only what the lifecycle decision needs. Ciphertext is read by
    the service layer, and only after this policy has named the
    version as a verification candidate.
    """

    id: UUID
    organization_id: UUID
    endpoint_id: UUID
    version: int
    status: str
    key_id: str | None
    created_at: datetime
    activated_at: datetime | None = None
    retired_at: datetime | None = None
    revoked_at: datetime | None = None
    verification_grace_until: datetime | None = None

    # Which sealing scheme stored this version. Defaulted to the
    # legacy scheme so that every existing construction of this
    # snapshot keeps meaning what it meant, and so that a caller
    # that forgets to read the column gets the conservative
    # answer rather than the permissive one.
    envelope_version: int = LEGACY_SCHEME_VERSION

    # The key-encryption key reference, for envelope rows only.
    # Carried here -- the one key-related value this snapshot
    # holds beyond `key_id` -- because the lifecycle layer is
    # where "can this deployment still open this version?" has
    # to be answerable without reading ciphertext.
    kek_key_id: str | None = None

    def __post_init__(self) -> None:
        _require_uuid(self.id, "credential")
        _require_uuid(self.organization_id, "organization")
        _require_uuid(self.endpoint_id, "endpoint")

        if (
            type(self.version) is not int
            or isinstance(self.version, bool)
            or not 0 < self.version <= MAX_VERSION
        ):
            raise CredentialInvariantViolation(
                "Invalid credential version"
            )

        if self.status not in CREDENTIAL_STATUSES:
            raise CredentialInvariantViolation(
                "Unrecognized credential status"
            )

        if self.envelope_version not in SCHEME_VERSIONS:
            raise CredentialInvariantViolation(
                "Unrecognized credential sealing scheme"
            )

        # Mirrors the database shape CHECK. A row that names both
        # a configured key and a key-encryption key, or neither,
        # is a half-migrated row, and whichever reader looked
        # first would decide what it meant.
        if self.envelope_version == LEGACY_SCHEME_VERSION:
            if type(self.key_id) is not str or not self.key_id:
                raise CredentialInvariantViolation(
                    "Missing encryption key identifier"
                )

            if self.kek_key_id is not None:
                raise CredentialInvariantViolation(
                    "A directly sealed credential names a "
                    "key-encryption key"
                )

        else:
            if self.key_id is not None:
                raise CredentialInvariantViolation(
                    "An envelope-sealed credential names a "
                    "direct encryption key"
                )

            if (
                type(self.kek_key_id) is not str
                or not self.kek_key_id
            ):
                raise CredentialInvariantViolation(
                    "Missing key-encryption key identifier"
                )

        _require_aware(self.created_at, "created_at")

        for label, value in (
            ("activated_at", self.activated_at),
            ("retired_at", self.retired_at),
            ("revoked_at", self.revoked_at),
            (
                "verification_grace_until",
                self.verification_grace_until,
            ),
        ):
            if value is not None:
                _require_aware(value, label)

        # Status and timestamps must agree. These mirror the
        # database CHECK constraints exactly.
        if self.status == "pending":
            if (
                self.activated_at is not None
                or self.retired_at is not None
                or self.revoked_at is not None
                or self.verification_grace_until is not None
            ):
                raise CredentialInvariantViolation(
                    "Pending credential carries lifecycle times"
                )

        elif self.status == "active":
            if self.activated_at is None:
                raise CredentialInvariantViolation(
                    "Active credential has no activation time"
                )

            if (
                self.retired_at is not None
                or self.revoked_at is not None
            ):
                raise CredentialInvariantViolation(
                    "Active credential is also retired or revoked"
                )

        elif self.status == "retired":
            if (
                self.activated_at is None
                or self.retired_at is None
                or self.verification_grace_until is None
            ):
                raise CredentialInvariantViolation(
                    "Retired credential is missing lifecycle times"
                )

            if self.revoked_at is not None:
                raise CredentialInvariantViolation(
                    "Retired credential is also revoked"
                )

            if self.verification_grace_until <= self.retired_at:
                raise CredentialInvariantViolation(
                    "Grace window must follow retirement"
                )

        else:
            if self.revoked_at is None:
                raise CredentialInvariantViolation(
                    "Revoked credential has no revocation time"
                )

        if (
            self.activated_at is not None
            and self.activated_at < self.created_at
        ):
            raise CredentialInvariantViolation(
                "Activation precedes creation"
            )

        if (
            self.retired_at is not None
            and self.activated_at is not None
            and self.retired_at < self.activated_at
        ):
            raise CredentialInvariantViolation(
                "Retirement precedes activation"
            )


@dataclass(frozen=True, slots=True)
class VerificationCandidate:
    """A credential version that may verify a signature now."""

    credential_id: UUID
    version: int
    key_id: str
    status: str


def _check_membership(
    endpoint: EndpointSnapshot,
    versions,
) -> tuple[CredentialVersionSnapshot, ...]:
    if not isinstance(endpoint, EndpointSnapshot):
        raise ValueError("Endpoint snapshot required")

    ordered = tuple(versions)

    for version in ordered:
        if not isinstance(version, CredentialVersionSnapshot):
            raise ValueError(
                "Credential version snapshots required"
            )

        if version.endpoint_id != endpoint.id:
            raise CredentialInvariantViolation(
                "Credential belongs to another endpoint"
            )

        if version.organization_id != endpoint.organization_id:
            raise CredentialInvariantViolation(
                "Credential belongs to another organization"
            )

    numbers = [version.version for version in ordered]

    if len(set(numbers)) != len(numbers):
        raise CredentialInvariantViolation(
            "Duplicate credential version numbers"
        )

    actives = [
        version
        for version in ordered
        if version.status == "active"
    ]

    if len(actives) > 1:
        raise CredentialInvariantViolation(
            "More than one active credential version"
        )

    pendings = [
        version
        for version in ordered
        if version.status == "pending"
    ]

    if len(pendings) > 1:
        raise CredentialInvariantViolation(
            "More than one pending credential version"
        )

    return ordered


def plan_verification_candidates(
    endpoint: EndpointSnapshot,
    versions,
    *,
    now: datetime,
) -> tuple[VerificationCandidate, ...]:
    """Name every version permitted to verify a signature now.

    Ordered active first, then retired versions still inside their
    grace window, newest first. The caller tries each in order and
    must stop at the first that verifies.
    """

    ordered = _check_membership(endpoint, versions)

    _require_aware(now, "now")

    if endpoint.status != "active":
        raise EndpointUnavailable("Endpoint is not active")

    candidates: list[CredentialVersionSnapshot] = []

    for version in ordered:
        if version.status == "active":
            candidates.append(version)

        elif version.status == "retired":
            if version.verification_grace_until > now:
                candidates.append(version)

        # pending and revoked never verify.

    if not candidates:
        raise NoVerifyingCredential(
            "No credential version may verify this event"
        )

    candidates.sort(
        key=lambda version: (
            0 if version.status == "active" else 1,
            -version.version,
        )
    )

    return tuple(
        VerificationCandidate(
            credential_id=version.id,
            version=version.version,
            key_id=version.key_id,
            status=version.status,
        )
        for version in candidates
    )


@dataclass(frozen=True, slots=True)
class RotationPlan:
    """The next version number a rotation should provision."""

    endpoint_id: UUID
    next_version: int
    current_active_credential_id: UUID | None


def plan_rotation(
    endpoint: EndpointSnapshot,
    versions,
) -> RotationPlan:
    """Decide the next version number for a new sealed secret.

    Refuses while a pending version already exists: two unconfirmed
    secrets at once makes it ambiguous which one the provider holds,
    and an operator resolving that ambiguity by guessing is how a
    rotation turns into an outage.
    """

    ordered = _check_membership(endpoint, versions)

    if endpoint.status != "active":
        raise RotationRejected("Endpoint is not active")

    if any(version.status == "pending" for version in ordered):
        raise RotationRejected(
            "A pending credential version already exists"
        )

    highest = max(
        (version.version for version in ordered),
        default=0,
    )

    if highest >= MAX_VERSION:
        raise RotationRejected("Version ceiling reached")

    active = next(
        (
            version
            for version in ordered
            if version.status == "active"
        ),
        None,
    )

    return RotationPlan(
        endpoint_id=endpoint.id,
        next_version=highest + 1,
        current_active_credential_id=(
            None if active is None else active.id
        ),
    )


@dataclass(frozen=True, slots=True)
class ActivationPlan:
    """The state transition that promotes a pending version."""

    activate_credential_id: UUID
    retire_credential_id: UUID | None
    activated_at: datetime
    verification_grace_until: datetime | None


def plan_activation(
    endpoint: EndpointSnapshot,
    versions,
    *,
    pending_credential_id: UUID,
    now: datetime,
    grace_seconds: int = DEFAULT_GRACE_SECONDS,
) -> ActivationPlan:
    """Promote a confirmed pending version and retire the old one.

    The retired version keeps verifying for a bounded grace window
    so that events the provider signed before the cutover are still
    accepted. The window is bounded because an unbounded one would
    leave a rotated-out secret valid forever, which defeats the
    purpose of rotating.
    """

    ordered = _check_membership(endpoint, versions)

    _require_aware(now, "now")
    _require_uuid(pending_credential_id, "credential")

    if endpoint.status != "active":
        raise RotationRejected("Endpoint is not active")

    if (
        type(grace_seconds) is not int
        or isinstance(grace_seconds, bool)
        or not MIN_GRACE_SECONDS
        <= grace_seconds
        <= MAX_GRACE_SECONDS
    ):
        raise RotationRejected("Grace window is out of range")

    pending = next(
        (
            version
            for version in ordered
            if version.id == pending_credential_id
        ),
        None,
    )

    if pending is None:
        raise RotationRejected(
            "Credential version does not belong to this endpoint"
        )

    if pending.status != "pending":
        raise RotationRejected(
            "Only a pending version may be activated"
        )

    active = next(
        (
            version
            for version in ordered
            if version.status == "active"
        ),
        None,
    )

    if active is not None and active.version > pending.version:
        raise RotationRejected(
            "Refusing to activate an older version"
        )

    return ActivationPlan(
        activate_credential_id=pending.id,
        retire_credential_id=(
            None if active is None else active.id
        ),
        activated_at=now,
        verification_grace_until=(
            None
            if active is None
            else now + timedelta(seconds=grace_seconds)
        ),
    )
