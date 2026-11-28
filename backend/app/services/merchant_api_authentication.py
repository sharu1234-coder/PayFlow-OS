"""Authenticate a presented merchant API key.

This is the merchant server-to-server authentication path. It
establishes a MERCHANT principal and nothing more.

What this module does NOT do, and must never be read as doing:

- It does not establish a trusted provider identity.
- It does not produce authenticated provider evidence.
- It does not satisfy the trusted reference-assignment boundary.

A merchant proving it holds its own API key tells the server who
is calling. It says nothing about what a payment provider did.
Those are different trust domains and a credential in one is not
evidence in the other.

The caller owns the transaction. Nothing here commits.
"""

import secrets
import uuid
from datetime import datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.credentials.api_key_format import (
    ApiKeyFormatError,
    api_key_digest,
    parse_api_key,
)
from app.credentials.api_key_policy import (
    ApiCredentialSnapshot,
    ApiKeyRejected,
    MerchantApiPrincipal,
    authorize_api_key,
)
from app.models.credentials import (
    MerchantApiCredential,
    MerchantApiCredentialScope,
)
from app.models.identity import Organization


EXPECTED_ENVIRONMENT = "sandbox"

# Usage recording is throttled so that authenticating a burst of
# requests does not serialize every one of them on a single row.
# The consequence is that usage_count counts recorded samples,
# not requests, and last_used_at has this resolution. Both are
# operational signals, never authorization inputs.
USAGE_RECORD_INTERVAL_SECONDS = 60

# A fixed decoy digest. When no credential row matches, the
# comparison still runs against this value so that a caller cannot
# learn whether a locator exists by timing the response.
_DECOY_DIGEST = (
    "0000000000000000000000000000000000000000"
    "000000000000000000000000"
)

# The exact column list the usage UPDATE emits.
USAGE_UPDATE_COLUMNS = ("last_used_at", "usage_count")


class ApiAuthenticationError(Exception):
    """Authentication failed.

    Deliberately one exception type with one message. Malformed
    key, unknown locator, wrong secret, revoked credential,
    expired credential, inactive organization and insufficient
    scope are all reported identically, because distinguishing
    them hands an attacker a probe.

    The sanitized `reason` attribute exists for server-side logs
    and metrics and must never be returned to a caller.
    """

    __slots__ = ("reason",)

    def __init__(self, reason: str) -> None:
        super().__init__("API authentication failed")
        self.reason = reason


def authenticate_merchant_api_key(
    db: Session,
    *,
    presented_key: str,
    required_scope: str,
    now: datetime | None = None,
) -> MerchantApiPrincipal:
    """Resolve a presented key to a merchant principal.

    Steps, in order, with no step able to substitute for another:

    1. Parse the key's shape and extract its locator.
    2. Find the credential row by locator, inside an active
       organization.
    3. Compare the presented key's digest to the stored digest in
       constant time.
    4. Apply the pure usability and scope policy.
    5. Record coarse usage metadata.

    Step 3 is what proves authenticity. Steps 1 and 2 prove
    nothing: a locator is public.
    """

    if not get_settings().merchant_api_credentials_enabled:
        raise ApiAuthenticationError("feature_disabled")

    if type(required_scope) is not str or not required_scope:
        raise ValueError("Required scope must be provided")

    try:
        parsed = parse_api_key(presented_key)
    except ApiKeyFormatError:
        raise ApiAuthenticationError("malformed") from None

    row = db.execute(
        select(
            MerchantApiCredential.id,
            MerchantApiCredential.organization_id,
            MerchantApiCredential.key_identifier,
            MerchantApiCredential.secret_sha256,
            MerchantApiCredential.environment,
            MerchantApiCredential.status,
            MerchantApiCredential.created_at,
            MerchantApiCredential.expires_at,
            MerchantApiCredential.revoked_at,
            MerchantApiCredential.last_used_at,
        )
        .join(
            Organization,
            Organization.id
            == MerchantApiCredential.organization_id,
        )
        .where(
            MerchantApiCredential.key_identifier
            == parsed.key_identifier,
            Organization.status == "active",
        )
    ).one_or_none()

    try:
        presented_digest = api_key_digest(presented_key)
    except ApiKeyFormatError:
        raise ApiAuthenticationError("malformed") from None

    if row is None:
        # Equalize the work done on the miss path.
        secrets.compare_digest(presented_digest, _DECOY_DIGEST)
        raise ApiAuthenticationError("unknown_locator")

    if not secrets.compare_digest(
        presented_digest,
        row.secret_sha256,
    ):
        raise ApiAuthenticationError("digest_mismatch")

    scopes = frozenset(
        db.scalars(
            select(MerchantApiCredentialScope.scope).where(
                MerchantApiCredentialScope.credential_id == row.id
            )
        ).all()
    )

    if not scopes:
        # A credential with no scopes cannot authorize anything.
        # This is a corrupt row, not a usable credential.
        raise ApiAuthenticationError("no_scopes")

    moment = now if now is not None else db.scalar(
        select(func.now())
    )

    if (
        not isinstance(moment, datetime)
        or moment.tzinfo is None
    ):
        raise ApiAuthenticationError("clock_unavailable")

    try:
        snapshot = ApiCredentialSnapshot(
            organization_id=row.organization_id,
            key_identifier=row.key_identifier,
            environment=row.environment,
            status=row.status,
            scopes=scopes,
            created_at=row.created_at,
            expires_at=row.expires_at,
            revoked_at=row.revoked_at,
        )
    except ValueError:
        # The row contradicts an invariant the schema enforces.
        raise ApiAuthenticationError("invariant_violation") from None

    try:
        principal = authorize_api_key(
            snapshot,
            required_scope=required_scope,
            now=moment,
            expected_environment=EXPECTED_ENVIRONMENT,
        )
    except ApiKeyRejected as rejection:
        raise ApiAuthenticationError(rejection.reason) from None

    _record_usage(
        db,
        credential_id=row.id,
        last_used_at=row.last_used_at,
        moment=moment,
    )

    return principal


def _record_usage(
    db: Session,
    *,
    credential_id: uuid.UUID,
    last_used_at: datetime | None,
    moment: datetime,
) -> None:
    """Record coarse usage without serializing on the row.

    The threshold lives in the UPDATE's WHERE clause rather than in
    a read-then-write sequence, so two concurrent authentications
    cannot both decide to write.

    This write joins the caller's transaction. If the caller rolls
    back, the usage sample is lost. That is the right trade: usage
    metadata must never be the reason a request's real work is
    committed.
    """

    threshold = moment - timedelta(
        seconds=USAGE_RECORD_INTERVAL_SECONDS
    )

    if last_used_at is not None and last_used_at >= threshold:
        return

    db.execute(
        update(MerchantApiCredential)
        .where(
            MerchantApiCredential.id == credential_id,
            (
                MerchantApiCredential.last_used_at.is_(None)
                | (
                    MerchantApiCredential.last_used_at
                    < threshold
                )
            ),
        )
        .values(
            last_used_at=moment,
            usage_count=MerchantApiCredential.usage_count + 1,
        )
    )
