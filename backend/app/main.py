from fastapi import FastAPI
from app.api.auth import router as auth_router
from app.api.auth_pages import router as auth_pages_router
from app.api.session import router as session_router
from app.api.organizations import router as organizations_router
from app.api.membership_management import router as membership_management_router
from app.api.membership_revocation import router as membership_revocation_router
from app.api.invitations import router as invitations_router
from app.api.health import router as health_router
from app.api.payment_orders import router as payment_orders_router
from app.api.payment_attempts_sandbox import router as sandbox_attempts_router
from app.api.payments import router as payments_router
from app.api.checkout import router as checkout_router
from app.api.dashboard import (
    DashboardAuthenticationRequired,
    dashboard_authentication_redirect,
    router as dashboard_router,
)
from app.api.invitation_pages import router as invitation_pages_router
from app.api.merchant_api import router as merchant_api_router
from app.api.merchant_credentials import (
    router as merchant_credentials_router,
)
from app.core import config as app_config


def create_app() -> FastAPI:
    api = FastAPI(
        title="PayFlow OS API",
        description="PayFlow payment infrastructure services",
        version="0.1.0",
    )

    # Liveness, readiness and diagnostics all live in
    # app/api/health.py since Phase 7G.11. The inline liveness
    # route that used to be declared here shadowed the router's,
    # so only one of the two could ever be reached.
    api.include_router(health_router)
    api.include_router(payment_orders_router)
    api.include_router(auth_router)

    # Phase 7G.26. The HTML screens in front of the four routes
    # just above: no screen existed for any of them, gated the
    # same way, independently, because that is how auth_router's
    # own routes already decided it.
    api.include_router(auth_pages_router)
    api.include_router(session_router)
    api.include_router(organizations_router)
    api.include_router(membership_management_router)
    api.include_router(membership_revocation_router)

    # Phase 7G.30. Issuance, listing and acceptance of
    # organization invitations -- a different capability from the
    # dashboard's own "is payments sandboxed" gate, exactly as
    # membership_management_router and membership_revocation_router
    # already are, so this router is unconditional too.
    api.include_router(invitations_router)

    settings = app_config.get_settings()
    if (
        settings.app_env == "development"
        and settings.sandbox_payment_attempts_enabled is True
    ):
        api.include_router(sandbox_attempts_router)

        # The provider-backed lifecycle of Phase 7G.15:
        # initiation, status and verified-event
        # synchronization. Behind the same two gates as the
        # provider-less sandbox router, and every handler
        # re-checks them, so a router mounted by mistake still
        # refuses.
        api.include_router(payments_router)

        # Phase 7G.16. The merchant product: a hosted checkout a
        # payer uses, and a dashboard a merchant uses.
        #
        # Behind the same two gates, and every handler in both
        # re-checks them.
        #
        # The checkout router is the only unauthenticated
        # surface in this process. It reads no cookie and calls
        # no session dependency: a payer's authority is the
        # unguessable token in the URL and nothing else, so a
        # merchant administrator who happens to be signed in
        # cannot have their session used by a checkout page.
        # Tests assert the absence.
        api.include_router(checkout_router)
        api.include_router(dashboard_router)

        # Phase 7G.28. `require_dashboard_user` raises this
        # instead of a bare 401 when a dashboard page has no
        # session, so a visitor is sent to sign in and back
        # rather than shown a JSON error body. Registered only
        # alongside the router that can ever raise it.
        api.add_exception_handler(
            DashboardAuthenticationRequired,
            dashboard_authentication_redirect,
        )

        # Phase 7G.30. The screen an invitation email's link
        # opens. Mounted here, not beside auth_pages_router: its
        # POST handler raises DashboardAuthenticationRequired
        # through require_dashboard_user when no session is
        # present, and that exception only has a registered
        # handler inside this block.
        api.include_router(invitation_pages_router)

    # Merchant API-key management and the server-to-server API.
    #
    # Gated on `merchant_api_credentials_enabled` rather than on
    # the sandbox payment flag, because they are a different
    # capability with a different decision behind them: Phase
    # 7G.7 recorded gap G20 and left "does this ship" to the
    # product owner, and the Phase 7G.16 brief answers it.
    #
    # Mounting is still conditional on development, and every
    # handler re-checks both conditions.
    if (
        settings.app_env == "development"
        and settings.merchant_api_credentials_enabled is True
    ):
        api.include_router(merchant_credentials_router)
        api.include_router(merchant_api_router)

    # Inbound provider webhooks are NOT mounted here.
    #
    # They run in their own process, app.verifier_main, which
    # holds the provider decryption key and the credential-read
    # database identity. This application holds neither, and
    # must not: it is the large attack surface, and a single
    # remote-code-execution flaw in any merchant route would
    # otherwise reach every tenant's provider signing secret.
    #
    # Importing the webhook router here would pull the opener
    # capability into this process even if the route were never
    # mounted, so the import is absent too. Tests assert both.

    return api


app = create_app()

from app.core.origin_guard import UnsafeOriginGuard
app.add_middleware(UnsafeOriginGuard)

# Added last, so CORS processes browser preflight requests
# before the existing origin guard.
from fastapi.middleware.cors import CORSMiddleware
from app.core.browser_cors import browser_cors_options

app.add_middleware(
    CORSMiddleware,
    **browser_cors_options(),
)

# Validate new audit payloads before ORM flush.
from app.services.audit_integrity import register_audit_guard
register_audit_guard()

# Prelaunch release gate: development remains available,
# nondevelopment APIs stay closed until release approval.
from app.core.release_gate import (
    PrelaunchReleaseGate,
    validate_deployment_configuration,
)
from app.core.config import get_settings as release_settings

validate_deployment_configuration(release_settings())
app.add_middleware(PrelaunchReleaseGate)

# Structured logging and request correlation (Phase 7G.11).
#
# Added last, so it is the outermost middleware and therefore
# runs first: every record produced while handling a request
# carries the same correlation identifier, including the records
# of a request the release gate refuses.
#
# An inbound X-Request-ID is caller-supplied and is accepted only
# in a strict shape; anything else is replaced with a generated
# identifier. See app/core/observability.py.
from app.core.observability import (
    CorrelationIdMiddleware,
    configure_logging,
)

configure_logging()
app.add_middleware(CorrelationIdMiddleware)
