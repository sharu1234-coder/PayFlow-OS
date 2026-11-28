"""Authenticate a merchant server by its API key.

Phase 7G.16, item 2. This is the dependency that makes
`merchant_api_authentication.py` reachable, closing Phase 7G.7's
gap **G20**: the service and its tests have been complete since
Phase 7G.3 and no API module imported them, so the only live
authentication in the product was the browser session.

The product owner's Phase 7G.16 brief asks for exactly this, which
is the human decision G20 was waiting on.

One answer for every failure
============================

Malformed header, wrong scheme, mis-shaped key, unknown locator,
wrong secret, revoked credential, expired credential, inactive
organization, wrong environment and insufficient scope all
produce the same ``401`` with the same body. The underlying
service already collapses them into one exception with one
message for the same reason: any difference a caller can observe
is a probe.

The sanitized reason reaches a metric label, never a response.

Where the tenant comes from
===========================

The credential row. There is **no organization identifier in any
path this dependency guards**, which is the strongest available
form of "tenant context comes from authenticated authorization":
not a comparison that could be written the wrong way round, but
an absence of anything to compare.

``authorize_principal`` still compares the principal's
organization against the one a service was asked about, so a
future route that did take an organization in its path would be
refused rather than trusted. A test asserts no route in
``app/api/merchant_api.py`` declares an ``organization_id``
parameter.

Scope enforcement
=================

``require_api_scope("payments.create")`` is applied per route.
The scope is checked inside the credential policy, against the
credential's stored scope rows, and a scope outside
``API_GRANTABLE_SCOPES`` raises rather than denying -- because a
route asking for an ungrantable scope is a programming error and
must not look like an ordinary authorization failure a caller
could retry past.

Timing
======

The service compares against a fixed decoy digest when no
credential row matches, so a caller presenting a real locator
with a wrong secret cannot learn from the response time whether
that locator exists. That property lives in the service; this
module must not add a short-circuit in front of it, and a test
asserts this module performs no database lookup of its own.
"""

from __future__ import annotations

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.core import metrics
from app.core.config import get_settings
from app.credentials.api_key_format import MAX_KEY_CHARS
from app.credentials.api_key_policy import (
    API_GRANTABLE_SCOPES,
    MerchantApiPrincipal,
)
from app.services.merchant_api_authentication import (
    ApiAuthenticationError,
    authenticate_merchant_api_key,
)


__all__ = [
    "AUTH_SCHEME",
    "api_key_from_header",
    "require_api_scope",
]


AUTH_SCHEME = "Bearer"

# The one body every refusal returns.
_REFUSAL = "Invalid API credential"

_REFUSAL_HEADERS = {
    "WWW-Authenticate": AUTH_SCHEME,
    "Cache-Control": "no-store",
}


def _refuse(reason: str) -> HTTPException:
    """One exception, one body, with the reason only in a metric."""

    metrics.API_AUTHENTICATIONS.increment(outcome=reason)

    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=_REFUSAL,
        headers=_REFUSAL_HEADERS,
    )


def api_key_from_header(request: Request) -> str:
    """Extract the presented key, or refuse.

    Strict about the scheme: ``Bearer`` with exactly one space,
    case-insensitive on the scheme name as RFC 7235 requires, and
    nothing else accepted. A key presented in a query string or a
    cookie is refused by never being looked for, because either
    would put it somewhere that gets logged or sent cross-site.
    """

    header = request.headers.get("authorization")

    if not header:
        raise _refuse("absent")

    # Bound before splitting: a megabyte-long header should not
    # be sliced up before being refused.
    if len(header) > MAX_KEY_CHARS + len(AUTH_SCHEME) + 2:
        raise _refuse("malformed")

    scheme, _, presented = header.partition(" ")

    if scheme.lower() != AUTH_SCHEME.lower() or not presented:
        raise _refuse("malformed")

    # A second space means a second token, which is not a thing
    # this scheme has.
    if " " in presented:
        raise _refuse("malformed")

    return presented


def require_api_scope(scope: str):
    """Build a dependency that authenticates and checks one scope.

    The scope is validated at import time, when the route is
    declared, rather than per request: a typo in a scope name
    should break the application's startup, not quietly deny every
    caller in production.
    """

    if scope not in API_GRANTABLE_SCOPES:
        raise ValueError(
            f"{scope!r} is not a grantable API scope"
        )

    def dependency(
        request: Request,
        db: Session = Depends(get_db),
    ) -> MerchantApiPrincipal:
        settings = get_settings()

        # The same two gates every other sandbox surface applies,
        # re-checked here so a router mounted by mistake still
        # refuses. 404 rather than 401: the API does not exist in
        # this build, which is not an authentication problem.
        if (
            settings.app_env != "development"
            or settings.merchant_api_credentials_enabled is not True
        ):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not found",
            )

        presented = api_key_from_header(request)

        try:
            principal = authenticate_merchant_api_key(
                db,
                presented_key=presented,
                required_scope=scope,
            )

        except ApiAuthenticationError as error:
            db.rollback()

            raise _refuse(error.reason) from None

        except SQLAlchemyError:
            db.rollback()

            metrics.DATABASE_FAILURES.increment(
                operation="api_authentication"
            )

            raise HTTPException(
                status_code=(
                    status.HTTP_503_SERVICE_UNAVAILABLE
                ),
                detail="Authentication is temporarily unavailable",
                headers={"Cache-Control": "no-store"},
            ) from None

        metrics.API_AUTHENTICATIONS.increment(outcome="ok")

        return principal

    return dependency
