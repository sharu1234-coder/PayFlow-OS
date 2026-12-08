"""The merchant dashboard routes.

Phase 7G.16, items 1, 6 and 8. Session-authenticated, CSRF-
protected on every mutation, and mounted only when the
development environment and the sandbox flag are both set.

    GET  /dashboard
    GET  /dashboard/{organization_id}/payments
    POST /dashboard/{organization_id}/payments
    GET  /dashboard/{organization_id}/payments/{order_id}
    POST /dashboard/{organization_id}/payments/{order_id}
         /attempts/{attempt_id}/refunds
    POST /dashboard/{organization_id}/payments/{order_id}
         /refunds/{refund_id}/synchronize
    GET  /dashboard/{organization_id}/refunds
    POST /dashboard/{organization_id}/payments/{order_id}/checkouts
    GET  /dashboard/{organization_id}/checkouts
    GET  /dashboard/{organization_id}/api-keys
    POST /dashboard/{organization_id}/api-keys
    POST /dashboard/{organization_id}/api-keys/{credential_id}/rotate
    POST /dashboard/{organization_id}/api-keys/{credential_id}/revoke
    GET  /dashboard/{organization_id}/webhooks
    GET  /dashboard/{organization_id}/activity
    GET  /dashboard/{organization_id}/team
    POST /dashboard/{organization_id}/team/invite
    POST /dashboard/{organization_id}/team/{member_id}/role
    GET  /dashboard/{organization_id}/team/{member_id}/revoke
    POST /dashboard/{organization_id}/team/{member_id}/revoke

The journey these make, in order
================================

Sign in, land on Payments, create an order, open it, create a
checkout link, open the link as the payer, pay, come back and see
the payment with its full provenance. Then create an API key and
run the curl line shown beside it to do the same thing from a
server. That is the whole product, and
``tests/test_checkout_flow_postgres.py`` walks it end to end
against real rows and real restricted roles.

CSRF on an HTML form
====================

The JSON API takes CSRF in the ``X-CSRF-Token`` header, which a
plain HTML form cannot set. So these forms carry the **same**
token in a hidden field, verified with the same
``valid_csrf_token`` against the same session cookie. One
mechanism, two carriers; no second secret and no second code
path.

A failed check re-renders the page with a message rather than
returning a bare 403. A merchant whose tab sat open over lunch
did nothing wrong, and a 403 page they cannot act on is a support
call.

Why these are POSTs that render, not POSTs that redirect
========================================================

Two of them must render: the checkout URL and the API key secret
appear exactly once, in the response of the request that created
them, and a redirect would either lose them or put them in a
``Location`` header and the browser's address bar.

The rest redirect, because a POST that renders leaves a page a
refresh would re-submit. The two that cannot redirect are
precisely the two where re-submission is harmless: creating a
second key or a second link is a deliberate act with a visible
result, not a silent double charge.
"""

from __future__ import annotations

import logging
import re
import secrets
import uuid
from urllib.parse import parse_qsl, urlencode

from fastapi import (
    APIRouter,
    Cookie,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.credentials.api_key_policy import API_GRANTABLE_SCOPES
from app.core import metrics
from app.core.config import get_settings
from app.core.origin_guard import safe_redirect_path
from app.models import (
    OrganizationInvitation,
    OrganizationMembership,
    User,
)
from app.models.identity import MerchantProfile, Organization
from app.models.payments import PaymentOrder
from app.payments.contracts import (
    MAX_MINOR_UNITS,
    CreatePaymentCommand,
    Money,
)
from app.payments.refund_policy import (
    RefundRefusal,
    RefundRefused,
    derive_refund_posture,
    refundable_balance,
)
from app.services.checkout_sessions import (
    CheckoutAccessDenied,
    CheckoutNotFound,
    CheckoutOrderUnavailable,
    CheckoutRejected,
    CheckoutServiceError,
    CheckoutSessionActive,
    CheckoutUnavailable,
    create_checkout_session,
    database_now,
    list_checkout_sessions,
)
from app.services.email_delivery import (
    InvitationEmailSender,
    get_invitation_sender,
)
from app.services.invitation_issuance import (
    ExistingOrganizationMember,
    ExistingPendingInvitation,
    InvalidInvitationEmail,
    InvalidInvitationRole,
    issue_organization_invitation,
)
from app.services.membership_management import (
    TeamMemberUnavailable,
    change_member_role,
)
from app.services.membership_revocation import (
    revoke_organization_member,
)
from app.services.merchant_api_credentials import (
    CredentialServiceError,
    issue_credential,
    list_credentials,
    revoke_credential,
    rotate_credential,
)
from app.services.merchant_overview import (
    WEBHOOK_ROTATION_PREREQUISITE,
    OverviewAccessDenied,
    OverviewUnavailable,
    list_orders,
    list_webhook_deliveries,
    list_webhook_endpoints,
)
from app.services.organization_access import (
    get_accessible_organization,
    list_accessible_organizations,
)
from app.services.organization_rbac import (
    OrganizationUnavailable,
    PermissionDenied,
    permissions_for_role,
)
from app.services.payment_audit import (
    PaymentAuditAccessDenied,
    list_events,
)
from app.services.payment_order_idempotency import (
    PaymentIdempotencyKeyConflict,
    PaymentIdempotencyStateUnavailable,
    create_payment_order_idempotent,
)
from app.services.payment_orders import (
    PaymentOrderAccessDenied,
    PaymentOrderReferenceConflict,
)
from app.services.payment_principals import (
    MerchantUserPrincipal,
    PrincipalDenied,
)
from app.services.payment_status import (
    PaymentStatusAccessDenied,
    PaymentStatusNotFound,
    PaymentStatusUnavailable,
    read_payment_order,
)
from app.services.refund_event_processing import (
    ProcessingConflict,
    ProcessingNotEnabled,
    RefundEventNotFound,
    synchronize_refund,
)
from app.services.refunds import (
    REFUND_PERMISSION,
    RefundConflict,
    RefundUnresolved,
    RefundsUnavailable,
    list_refunds,
    request_refund,
    settled_total,
)
from app.services.session_csrf import (
    csrf_token_for_session,
    valid_csrf_token,
)
from app.services.session_identity import get_authenticated_user
from app.services.surface_throttle import (
    RequestRateLimited,
    RequestThrottleUnavailable,
    enforce_checkout_create_limits,
    enforce_dashboard_refund_limits,
    enforce_order_create_limits,
    enforce_session_read_limits,
)
from app.web import dashboard_pages as pages
from app.web.layout import apply_security_headers


router = APIRouter(prefix="/dashboard", include_in_schema=False)


MAX_FORM_BYTES = 8192

FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"

# The identifier a dashboard-created order gets when the merchant
# did not supply one. Derived from the order reference so that
# double-submitting the form replays rather than creating twice.
_ORDER_KEY_PREFIX = "dash"


def _require_enabled() -> None:
    settings = get_settings()

    if (
        settings.app_env != "development"
        or settings.sandbox_payment_attempts_enabled is not True
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


def _html(markup, *, code: int = 200) -> HTMLResponse:
    response = HTMLResponse(content=str(markup), status_code=code)

    apply_security_headers(response)

    return response


def _guard_session_read(
    db: Session, *, organization_id: uuid.UUID, user: User
) -> None:
    """Admit one dashboard read, or raise.

    Phase 7G.25, gap G29's "dashboard read protection" item. One
    pair of buckets shared across every read route in this module
    -- see `enforce_session_read_limits`. Raises
    `RequestRateLimited` or `RequestThrottleUnavailable` exactly as
    that function does; every call site catches both alongside its
    own domain exceptions, in the same `try`.

    Call this after `_organization` has already proven the caller
    may act for this tenant, and before any read the caller would
    otherwise have paid for.
    """

    enforce_session_read_limits(
        db,
        organization_id=organization_id,
        actor_subject=str(user.id),
    )


def _throttled(limited: RequestRateLimited) -> Response:
    """The shared 429 page for a throttled dashboard read.

    Generic rather than page-specific: the point of refusing here
    is to avoid the read the page would otherwise have paid for, so
    there is no order, list or key to describe in the message.
    """

    response = _html(
        "<p>Too many requests just now. Wait a moment and try "
        "again.</p>",
        code=status.HTTP_429_TOO_MANY_REQUESTS,
    )

    response.headers["Retry-After"] = str(
        max(1, int(limited.retry_after_seconds))
    )

    return response


def _redirect(path: str) -> RedirectResponse:
    response = RedirectResponse(
        url=path,
        status_code=status.HTTP_303_SEE_OTHER,
    )

    apply_security_headers(response)

    return response


class DashboardAuthenticationRequired(Exception):
    """No session. Caught by `dashboard_authentication_redirect`,
    which `app.main` registers as its handler.

    Phase 7G.28. Every route below depended on
    `app.api.organizations.require_user`, which is also every
    JSON route under `/api/v1/...`'s dependency and must keep
    answering a missing session with a bare 401: an API caller has
    no browser to send anywhere. A FastAPI dependency can only
    signal failure by raising, and an `HTTPException` only ever
    renders as a JSON error body, so there is no way to make these
    *particular* routes redirect instead without either changing
    what every JSON route sends its own callers, or giving this
    router its own exception and its own handler. This is that
    exception.
    """

    def __init__(self, next_path: str) -> None:
        super().__init__("Authentication required")
        self.next_path = next_path


def _current_path(request: Request) -> str:
    path = request.url.path

    return f"{path}?{request.url.query}" if request.url.query else path


def require_dashboard_user(
    request: Request,
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> User:
    """`require_user`, for a browser rather than an API client.

    The same check, in the same order, against the same cookie --
    see `app.api.organizations.require_user`, which this
    deliberately does not import and call, so that a change to one
    is never mistaken for a change to the other. The only
    difference is what happens when there is no session: that
    function raises a 401 an API client can parse, and this one
    raises `DashboardAuthenticationRequired` naming the page the
    visitor was trying to reach, so they land back on it once they
    have signed in.
    """

    if get_settings().app_env != "development":
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Organization API is not enabled",
        )

    user = get_authenticated_user(db, session_token)

    if user is None:
        raise DashboardAuthenticationRequired(
            safe_redirect_path(_current_path(request))
        )

    return user


def dashboard_authentication_redirect(
    request: Request,
    exc: DashboardAuthenticationRequired,
) -> Response:
    """The handler `app.main` registers for the exception above."""

    return _redirect(
        "/login?" + urlencode({"next": exc.next_path})
    )


def _base(organization_id: uuid.UUID) -> str:
    return f"/dashboard/{organization_id}"


def _principal(user: User) -> MerchantUserPrincipal:
    """This browser session, as a principal.

    Every service this module calls takes one. The dashboard is
    the only surface that produces a `MerchantUserPrincipal`, and
    it produces it from an authenticated session rather than from
    anything in the request.
    """

    return MerchantUserPrincipal(user_id=user.id)


def _can_request_refunds(
    db: Session,
    user: User,
    organization_id: uuid.UUID,
) -> bool:
    """Whether this role carries ``refunds.request``, for display.

    Advisory only: it decides whether the order page offers the
    refund form, nothing more. ``request_refund`` re-authorizes
    independently, so a role revoked between this check and that
    submission is still refused there, not merely hidden here.
    """

    access = get_accessible_organization(
        db, user.id, organization_id
    )

    if access is None:
        return False

    role = access[1]
    role = role.value if hasattr(role, "value") else str(role)

    return REFUND_PERMISSION in permissions_for_role(role)


def _actor_role(
    db: Session,
    user: User,
    organization_id: uuid.UUID,
) -> str | None:
    """The caller's own role in this organization, or ``None``.

    Same resolution as `_can_request_refunds` above, generalized
    to any permission the team pages need to check rather than one
    fixed permission.
    """

    access = get_accessible_organization(
        db, user.id, organization_id
    )

    if access is None:
        return None

    role = access[1]

    return role.value if hasattr(role, "value") else str(role)


def _invitable_roles(actor_role: str) -> list[str]:
    """Roles this actor's role may offer on the invite form.

    Advisory only, mirroring
    ``invitation_issuance.issue_organization_invitation``'s own
    rule that an admin cannot issue an admin invitation: never
    "owner" -- there is no second grant of it -- and never "admin"
    for an admin actor.
    """

    if actor_role == "owner":
        return list(pages.TEAM_ROLES)

    if actor_role == "admin":
        return [
            role for role in pages.TEAM_ROLES if role != "admin"
        ]

    return []


def _team_row_roles(
    *,
    can_manage: bool,
    actor_role: str,
    actor_id: uuid.UUID,
    target_role: str,
    target_id: uuid.UUID,
) -> list[str]:
    """Roles a role-change control on this row may offer.

    An empty list means no control is shown for this member.
    Mirrors ``membership_management.change_member_role``'s own
    invariants: no control on an owner row, none on the actor's
    own row (self-escalation and self-demotion are both refused
    there), and an admin actor may neither touch nor become
    another admin.
    """

    if (
        not can_manage
        or target_id == actor_id
        or target_role == "owner"
    ):
        return []

    if actor_role == "admin" and target_role == "admin":
        return []

    options = [
        role for role in pages.TEAM_ROLES if role != "owner"
    ]

    if actor_role == "admin":
        options = [role for role in options if role != "admin"]

    return options


def _team_row_revocable(
    *,
    can_manage: bool,
    actor_role: str,
    actor_id: uuid.UUID,
    target_role: str,
    target_id: uuid.UUID,
) -> bool:
    """Whether a Revoke control is offered on this row.

    Mirrors ``membership_revocation.revoke_organization_member``'s
    own invariants: an owner can never be revoked here, nobody can
    revoke themselves, and an admin cannot revoke another admin.
    """

    if (
        not can_manage
        or target_id == actor_id
        or target_role == "owner"
    ):
        return False

    if actor_role == "admin" and target_role == "admin":
        return False

    return True


async def read_form(request: Request) -> dict[str, list[str]]:
    """Parse an urlencoded form with the standard library.

    The same reasoning as ``app/api/checkout.py``: FastAPI's
    ``Form`` needs ``python-multipart``, and these forms are a
    handful of short text fields. Bounded before decoding, and
    the field count is capped.

    Async so the body can be awaited while the endpoints stay
    ``def`` and keep running in the threadpool -- an ``async``
    endpoint doing blocking database work would stall the loop.
    """

    declared = request.headers.get("content-length")

    if declared is not None:
        try:
            if int(declared) > MAX_FORM_BYTES:
                return {}
        except ValueError:
            return {}

    media_type = (
        request.headers.get("content-type", "")
        .split(";")[0]
        .strip()
        .lower()
    )

    if media_type != FORM_CONTENT_TYPE:
        return {}

    body = await request.body()

    if len(body) > MAX_FORM_BYTES:
        return {}

    try:
        pairs = parse_qsl(
            body.decode("utf-8"),
            keep_blank_values=True,
            strict_parsing=False,
            max_num_fields=32,
        )
    except (UnicodeDecodeError, ValueError):
        return {}

    fields: dict[str, list[str]] = {}

    for name, value in pairs:
        # Each value bounded individually, so a single enormous
        # field cannot slip through a modest total.
        if len(value) > 1024:
            continue

        fields.setdefault(name, []).append(value)

    return fields


def _one(form: dict, name: str, default: str = "") -> str:
    values = form.get(name) or []

    return values[0].strip() if values else default


def _integer(form: dict, name: str, fallback: int) -> int:
    raw = _one(form, name)

    try:
        return int(raw)
    except (TypeError, ValueError):
        return fallback


def _csrf_ok(session_token: str | None, form: dict) -> bool:
    if not session_token:
        return False

    return valid_csrf_token(session_token, _one(form, "csrf_token"))


def _organization(
    db: Session,
    user: User,
    organization_id: uuid.UUID,
):
    """Resolve the organization, or refuse with a 404.

    Uses the same access query every payment service uses, so a
    membership revoked a second ago takes effect here, and an
    organization the actor cannot reach reads exactly like one
    that does not exist.
    """

    access = get_accessible_organization(
        db,
        user.id,
        organization_id,
    )

    if access is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )

    row = db.execute(
        select(
            Organization.name,
            MerchantProfile.business_name,
        )
        .join(
            MerchantProfile,
            MerchantProfile.organization_id == Organization.id,
            isouter=True,
        )
        .where(Organization.id == organization_id)
    ).one_or_none()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )

    return row.business_name or row.name


# ---------------------------------------------------------------
# Landing.
# ---------------------------------------------------------------


@router.get("", response_class=HTMLResponse)
@router.get("/", response_class=HTMLResponse)
def dashboard_root(
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
) -> Response:
    """Go straight to work, or ask which account.

    One organization means one answer, so it redirects rather
    than asking a question with one possible reply.
    """

    _require_enabled()

    try:
        records = list_accessible_organizations(db, user.id)

    finally:
        db.rollback()

    if len(records) == 1:
        return _redirect(
            f"{_base(records[0][0].id)}/payments"
        )

    return _html(
        pages.organization_picker_page(
            organizations=[
                {
                    "id": str(organization.id),
                    "name": organization.name,
                    "role": (
                        role.value
                        if hasattr(role, "value")
                        else str(role)
                    ),
                }
                for organization, role in records
            ]
        )
    )


# ---------------------------------------------------------------
# Payments.
# ---------------------------------------------------------------


@router.get(
    "/{organization_id}/payments",
    response_class=HTMLResponse,
)
def payments_view(
    organization_id: uuid.UUID,
    status_filter: str = Query(default="", alias="status"),
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """The orders table, with a filter and a create form.

    This handler takes **no** message parameter, deliberately.
    The first draft accepted `notice` and `notice_tone` from the
    query string and rendered them, which would have let a
    crafted dashboard link show a merchant any sentence an
    attacker chose, on the merchant's own origin, inside their
    own signed-in session. Escaping does not help with that: the
    danger is not markup, it is that the message appears to come
    from us.

    Notices are now only ever passed in Python, by the handler
    that produced the condition being reported. A value outside
    `ORDER_STATUSES` is ignored by `list_orders` rather than
    rejected, so a stale bookmark shows everything.
    """

    _require_enabled()

    try:
        name = _organization(db, user, organization_id)

        _guard_session_read(
            db, organization_id=organization_id, user=user
        )

        orders = list_orders(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
            status=status_filter or None,
        )

    except (OverviewAccessDenied, PaymentStatusAccessDenied):
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        ) from None

    except RequestRateLimited as limited:
        db.rollback()

        return _throttled(limited)

    except (
        RequestThrottleUnavailable,
        OverviewUnavailable,
        SQLAlchemyError,
    ):
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="dashboard"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    finally:
        db.rollback()

    return _html(
        pages.payments_page(
            organization_name=name,
            base=_base(organization_id),
            orders=[
                {
                    "id": str(order.id),
                    "reference": (
                        order.merchant_order_reference
                    ),
                    "amount_minor_units": (
                        order.amount_minor_units
                    ),
                    "currency": order.currency,
                    "derived_status": order.derived_status,
                    "payment_count": order.payment_count,
                    "created_at": order.created_at,
                    "pending_initiation_count": (
                        order.pending_initiation_count
                    ),
                    "pending_reconciliation_count": (
                        order.pending_reconciliation_count
                    ),
                }
                for order in orders
            ],
            active_filter=status_filter,
            csrf_token=(
                csrf_token_for_session(session_token)
                if session_token
                else ""
            ),
            # No notice on a plain read. A message here could
            # only have come from the query string, which is
            # exactly what this handler stopped accepting.
            notice="",
            notice_tone="",
        )
    )


@router.post(
    "/{organization_id}/payments",
    response_class=HTMLResponse,
)
def create_order_view(
    organization_id: uuid.UUID,
    form: dict = Depends(read_form),
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """Create one order from the form, then show the table again.

    The idempotency key is derived from the order reference, so
    re-submitting the form produces a replay rather than a second
    order -- which is the right outcome for a merchant who
    pressed the button twice.
    """

    _require_enabled()

    name = _organization(db, user, organization_id)

    if not _csrf_ok(session_token, form):
        db.rollback()

        return _again(
            organization_id,
            name,
            session_token,
            "That form had expired. Check the values and submit "
            "again.",
        )

    reference = _one(form, "merchant_order_reference")
    amount = _integer(form, "amount_minor_units", 0)
    currency = _one(form, "currency").upper()

    try:
        command_amount = Money(
            minor_units=amount,
            currency=currency,
        )

    except (TypeError, ValueError):
        db.rollback()

        return _again(
            organization_id,
            name,
            session_token,
            "Enter a whole number of minor units above zero and "
            "a three-letter currency code.",
        )

    if amount > MAX_MINOR_UNITS:
        db.rollback()

        return _again(
            organization_id,
            name,
            session_token,
            "That amount is larger than this platform accepts.",
        )

    # Derived from the tenant and the reference, so pressing
    # Create twice replays the first order instead of refusing on
    # the unique constraint -- which is what a merchant who
    # double-clicked meant.
    derived = uuid.uuid5(
        uuid.NAMESPACE_OID,
        f"{organization_id}:{reference}",
    )

    try:
        command = CreatePaymentCommand(
            organization_id=organization_id,
            order_reference=reference,
            amount=command_amount,
            idempotency_key=(
                f"{_ORDER_KEY_PREFIX}_{derived.hex}"
            ),
        )

    except (TypeError, ValueError):
        db.rollback()

        return _again(
            organization_id,
            name,
            session_token,
            "That order reference is not in an accepted shape. "
            "Use letters, digits and . _ : - only.",
        )

    # Phase 7G.25, gap G29. The same throttle
    # `create_order_api` enforces on the merchant API, keyed here
    # by this signed-in user instead of an API credential. Before
    # the idempotent replay lookup, so a replay consumes capacity
    # -- see `create_order_api`'s own comment for why. One shared
    # bucket per organization regardless of channel: order
    # creation is a cost problem, not a money-moving one, so a
    # merchant mixing dashboard and API traffic draws from one
    # ceiling rather than two.
    try:
        enforce_order_create_limits(
            db,
            organization_id=organization_id,
            actor_subject=str(user.id),
        )

    except RequestRateLimited as limited:
        db.rollback()

        response = _again(
            organization_id,
            name,
            session_token,
            "Too many orders created just now. Wait a moment "
            "and try again.",
        )

        response.headers["Retry-After"] = str(
            max(1, int(limited.retry_after_seconds))
        )

        return response

    except RequestThrottleUnavailable:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    try:
        result = create_payment_order_idempotent(
            db,
            actor_user_id=user.id,
            command=command,
        )

        db.commit()

    except PaymentOrderReferenceConflict:
        db.rollback()

        return _again(
            organization_id,
            name,
            session_token,
            "An order with that reference already exists in this "
            "account.",
        )

    except PaymentIdempotencyKeyConflict:
        db.rollback()

        return _again(
            organization_id,
            name,
            session_token,
            "An order with that reference already exists with a "
            "different amount. Use a new reference.",
        )

    except (
        PaymentOrderAccessDenied,
        PaymentIdempotencyStateUnavailable,
        SQLAlchemyError,
    ):
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="dashboard"
        )

        return _again(
            organization_id,
            name,
            session_token,
            "The order could not be created just now. Nothing "
            "was saved. Try again.",
        )

    except Exception:
        db.rollback()
        raise

    return _redirect(
        f"{_base(organization_id)}/payments/{result.order.id}"
    )


def _again(
    organization_id: uuid.UUID,
    name: str,
    session_token: str | None,
    message: str,
) -> HTMLResponse:
    """Re-render the payments page carrying a message.

    Deliberately renders an empty table rather than re-reading
    the orders: the session has just been rolled back, the
    message is what the merchant needs, and a second query on an
    error path is a second thing that can fail.
    """

    return _html(
        pages.payments_page(
            organization_name=name,
            base=_base(organization_id),
            orders=[],
            active_filter="",
            csrf_token=(
                csrf_token_for_session(session_token)
                if session_token
                else ""
            ),
            notice=message,
            notice_tone="refused",
        ),
        code=status.HTTP_422_UNPROCESSABLE_CONTENT,
    )


def _attempt_payload(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt,
    retry: dict | None = None,
) -> dict:
    """One payment attempt, plus what the refund policy says
    about it.

    The policy functions are pure and take only the two stored
    integers; calling them here, once, is cheaper and safer than
    asking the template to recompute them.

    ``retry`` carries the exact idempotency key a refund on
    *this* attempt just came back ``RefundUnresolved`` under, so
    the page can offer "check again" against the same reservation
    instead of a fresh nonce starting a new one. See
    ``create_refund_view``.
    """

    refundable = refundable_balance(
        captured_minor_units=attempt.amount.minor_units,
        refunded_minor_units=attempt.refunded_minor_units,
    )

    posture = derive_refund_posture(
        captured_minor_units=attempt.amount.minor_units,
        refunded_minor_units=attempt.refunded_minor_units,
    )

    return {
        "attempt_id": str(attempt.attempt_id),
        "attempt_number": attempt.attempt_number,
        "status": attempt.state.value,
        "provider_payment_id": attempt.provider_payment_id,
        "created_at": attempt.created_at,
        "transitions": [
            {
                "from_status": item.from_state.value,
                "to_status": item.to_state.value,
                "trigger": item.trigger,
                "reason": item.reason,
                "occurred_at": item.occurred_at,
            }
            for item in attempt.transitions
        ],
        "currency": attempt.amount.currency,
        "refunded_minor_units": attempt.refunded_minor_units,
        "refundable_minor_units": refundable,
        "settled_minor_units": settled_total(
            db,
            organization_id=organization_id,
            attempt_id=attempt.attempt_id,
        ),
        "posture": posture.value,
        # Held by a reservation this attempt's own refund rows
        # cannot show: a `requires_reconciliation` reservation
        # has no row in `payment_refunds` at all, because that
        # row is written in a phase such a reservation never
        # reaches. Phase 7G.23, gap G31's remaining half.
        "pending_reconciliation_count": (
            attempt.pending_reconciliation_count
        ),
        # One fresh value per render, carried in a hidden field so
        # a double-click/resubmit of *this* rendering of the form
        # replays the same refund, while reloading the page and
        # submitting again states a new one. See
        # `create_refund_view`.
        "refund_nonce": secrets.token_hex(16),
        "pending_retry": retry,
    }


def _order_response(
    db: Session,
    *,
    user: User,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
    name: str,
    session_token: str | None,
    notice: str = "",
    notice_tone: str = "",
    code: int = 200,
    pending_retry: dict | None = None,
) -> Response:
    """Build the order page, fresh from the database.

    The one place that assembles it, so a plain visit
    (``order_view``) and a refusal that must show the order again
    (every failure branch of ``create_refund_view`` and
    ``synchronize_refund_view``) agree on exactly what a merchant
    sees.

    ``pending_retry``, when given, names the one attempt whose
    refund just came back ``RefundUnresolved`` and the exact
    idempotency key it came back under, so that one attempt's
    payload can offer a "check again" action against the same
    reservation instead of a fresh nonce.
    """

    view = read_payment_order(
        db,
        actor_user_id=user.id,
        organization_id=organization_id,
        order_id=order_id,
    )

    sessions = list_checkout_sessions(
        db,
        principal=_principal(user),
        organization_id=organization_id,
        order_id=order_id,
    )

    refunds = list_refunds(
        db,
        organization_id=organization_id,
        order_id=order_id,
        limit=50,
    )

    return _html(
        pages.order_page(
            organization_name=name,
            base=_base(organization_id),
            order={
                "id": str(view.order_id),
                "reference": view.merchant_order_reference,
                "amount_minor_units": view.amount.minor_units,
                "currency": view.amount.currency,
                "status": view.status,
                "derived_status": view.derived_state.value,
                "created_at": view.created_at,
                "pending_initiation_count": (
                    view.pending_initiation_count
                ),
            },
            payments=[
                _attempt_payload(
                    db,
                    organization_id=organization_id,
                    attempt=attempt,
                    retry=(
                        pending_retry
                        if pending_retry is not None
                        and pending_retry["attempt_id"]
                        == attempt.attempt_id
                        else None
                    ),
                )
                for attempt in view.attempts
            ],
            sessions=[
                {
                    "status": item.status,
                    "expired": item.expired,
                    "created_at": item.created_at,
                    "expires_at": item.expires_at,
                    "created_via": item.created_via,
                }
                for item in sessions
            ],
            refunds=[
                {
                    "id": str(row["id"]),
                    "amount_minor_units": (
                        row["amount_minor_units"]
                    ),
                    "currency": row["currency"],
                    "status": row["status"],
                    "reason": row["reason"],
                    "created_at": row["created_at"],
                    "completed_at": row["completed_at"],
                }
                for row in refunds
            ],
            can_refund=_can_request_refunds(
                db, user, organization_id
            ),
            csrf_token=(
                csrf_token_for_session(session_token)
                if session_token
                else ""
            ),
            notice=notice,
            notice_tone=notice_tone,
        ),
        code=code,
    )


@router.get(
    "/{organization_id}/payments/{order_id}",
    response_class=HTMLResponse,
)
def order_view(
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """One order: its facts, its payments, their full history."""

    _require_enabled()

    try:
        name = _organization(db, user, organization_id)

        _guard_session_read(
            db, organization_id=organization_id, user=user
        )

        response = _order_response(
            db,
            user=user,
            organization_id=organization_id,
            order_id=order_id,
            name=name,
            session_token=session_token,
        )

    except (
        PaymentStatusAccessDenied,
        PaymentStatusNotFound,
        CheckoutAccessDenied,
        CheckoutNotFound,
    ):
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        ) from None

    except RequestRateLimited as limited:
        db.rollback()

        return _throttled(limited)

    except (
        RequestThrottleUnavailable,
        PaymentStatusUnavailable,
        CheckoutUnavailable,
        SQLAlchemyError,
    ):
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="dashboard"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    finally:
        db.rollback()

    return response


@router.post(
    "/{organization_id}/payments/{order_id}/checkouts",
    response_class=HTMLResponse,
)
def create_checkout_view(
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
    request: Request,
    form: dict = Depends(read_form),
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """Mint a checkout link and show it once.

    Renders rather than redirects: the URL contains the session
    token and is the only copy that will exist, so it must not go
    into a ``Location`` header or the address bar.
    """

    _require_enabled()

    name = _organization(db, user, organization_id)

    if not _csrf_ok(session_token, form):
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed",
        )

    lifetime = _integer(form, "lifetime_minutes", 30)
    return_url = _one(form, "return_url") or None

    # Phase 7G.19. Explicit intent to cancel a live checkout
    # link, read from a form control rather than inferred.
    #
    # An unchecked HTML checkbox submits NOTHING, so absence has
    # to mean false -- which is the safe direction and the reason
    # the control is a checkbox rather than a hidden field. A
    # merchant who does not tick it gets a refusal and their
    # payer's link keeps working.
    replace_active = _one(form, "replace_active_session") in (
        "on",
        "true",
        "1",
    )

    # Phase 7G.25, gap G29. The same throttle
    # `create_checkout_api` enforces on the merchant API, keyed
    # here by this signed-in user instead of an API credential --
    # one shared bucket per organization and per order regardless
    # of channel, the same reasoning `create_order_view`'s own
    # comment gives.
    try:
        enforce_checkout_create_limits(
            db,
            organization_id=organization_id,
            actor_subject=str(user.id),
            order_id=order_id,
        )

    except RequestRateLimited as limited:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many checkout links created just now",
            headers={
                "Retry-After": str(
                    max(1, int(limited.retry_after_seconds))
                )
            },
        ) from None

    except RequestThrottleUnavailable:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    # Read before creating, so the confirmation page can name the
    # order the way the merchant named it. Tenant-scoped, and a
    # miss falls through to the service's own refusal rather than
    # being reported differently here.
    reference = db.scalar(
        select(PaymentOrder.merchant_order_reference).where(
            PaymentOrder.organization_id == organization_id,
            PaymentOrder.id == order_id,
        )
    )

    try:
        issued = create_checkout_session(
            db,
            principal=_principal(user),
            organization_id=organization_id,
            order_id=order_id,
            lifetime_minutes=lifetime,
            return_url=return_url,
            replace_active_session=replace_active,
        )

        url = (
            str(request.base_url).rstrip("/")
            + f"/checkout/{issued.token}"
        )

        db.commit()

    except (CheckoutAccessDenied, CheckoutNotFound):
        db.rollback()

        metrics.CHECKOUT_SESSIONS.increment(
            path="dashboard",
            outcome="denied",
        )

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        ) from None

    except (CheckoutOrderUnavailable, CheckoutRejected) as error:
        db.rollback()

        metrics.CHECKOUT_SESSIONS.increment(
            path="dashboard",
            outcome=(
                "order_unavailable"
                if isinstance(error, CheckoutOrderUnavailable)
                else "rejected"
            ),
        )

        # The merchant's own input was refused, so name the
        # reason: these messages are written for this reader.
        return _html(
            pages.payments_page(
                organization_name=name,
                base=_base(organization_id),
                orders=[],
                active_filter="",
                csrf_token=(
                    csrf_token_for_session(session_token)
                    if session_token
                    else ""
                ),
                notice=str(error),
                notice_tone="refused",
            ),
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    except CheckoutSessionActive as active:
        # Phase 7G.19. The payer's link is untouched, and the
        # service has recorded the refusal in the audit trail, so
        # this path COMMITS that one row rather than discarding
        # it. Nothing else was written.
        db.commit()

        metrics.CHECKOUT_SESSIONS.increment(
            path="dashboard",
            outcome="order_unavailable",
        )

        return _again(
            organization_id,
            name,
            session_token,
            (
                "This order already has a checkout link that "
                "still works, valid until "
                f"{active.expires_at:%Y-%m-%d %H:%M} UTC. "
                "Tick “Replace the existing link” to "
                "cancel it and issue a new one."
            ),
        )

    except (
        CheckoutUnavailable,
        CheckoutServiceError,
        SQLAlchemyError,
    ):
        db.rollback()

        metrics.CHECKOUT_SESSIONS.increment(
            path="dashboard",
            outcome="error",
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    except Exception:
        db.rollback()
        raise

    metrics.CHECKOUT_SESSIONS.increment(
        path="dashboard",
        outcome="created",
    )

    return _html(
        pages.checkout_created_page(
            organization_name=name,
            base=_base(organization_id),
            order_reference=reference or str(order_id),
            order_id=str(order_id),
            checkout_url=url,
            expires_at=issued.expires_at,
            superseded=issued.superseded,
        )
    )


# ---------------------------------------------------------------
# Refunds. Phase 7G.22, closing gap G32.
# ---------------------------------------------------------------
#
# Both routes below call the exact service `merchant_api.py` calls
# for the same operation -- `request_refund`, `synchronize_refund`
# -- with a `MerchantUserPrincipal` in place of an API credential.
# Nothing about refund policy, rate limiting, idempotency or the
# audit trail is reimplemented: this is the dashboard's session
# standing in for a credential the service already knows how to
# authorize, exactly as every other dashboard route stands in for
# one.


# The policy's stable refusal codes, worded for the merchant who
# just submitted the form. Kept beside the route rather than in
# `app.web.dashboard_pages` because it is a mapping from the
# service's vocabulary, not a page's own words -- the same reason
# `merchant_api.py`'s `CODES` dict lives beside its routes.
_REFUSAL_MESSAGES = {
    RefundRefusal.ATTEMPT_NOT_REFUNDABLE: (
        "This payment cannot be refunded. Only a succeeded, not "
        "yet fully refunded payment can be."
    ),
    RefundRefusal.CURRENCY_MISMATCH: (
        "The refund currency must match the payment's own."
    ),
    RefundRefusal.AMOUNT_NOT_POSITIVE: (
        "Enter an amount greater than zero."
    ),
    RefundRefusal.AMOUNT_BELOW_MINIMUM: (
        "A refund must be at least 100 minor units, unless it "
        "is for the whole remaining balance."
    ),
    RefundRefusal.AMOUNT_EXCEEDS_REFUNDABLE: (
        "That is more than is still refundable on this payment."
    ),
    RefundRefusal.REFUND_LIMIT_REACHED: (
        "This payment has reached its limit on the number of "
        "refunds."
    ),
    RefundRefusal.REASON_NOT_RECOGNISED: (
        "Choose one of the listed reasons."
    ),
}

_CONFLICT_MESSAGES = {
    "idempotency_key_reused": (
        "That refund form had already been used for a different "
        "request. Reload the page and try again."
    ),
    "refund_in_progress": (
        "Another refund for this payment is still in flight. "
        "Wait for it to finish, then try again."
    ),
    "refund_requires_reconciliation": (
        "An earlier refund's outcome is still unknown and is "
        "holding this payment's balance. It must be resolved "
        "before another refund can be requested."
    ),
    "refund_balance_moved": (
        "Another refund changed this payment's refundable "
        "balance just now. Reload the page and try again."
    ),
}


@router.post(
    "/{organization_id}/payments/{order_id}/attempts"
    "/{attempt_id}/refunds",
    response_class=HTMLResponse,
)
def create_refund_view(
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
    attempt_id: uuid.UUID,
    form: dict = Depends(read_form),
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """Refund some or all of one captured payment.

    Redirects on success: unlike a checkout link or an API key
    secret, a refund receipt holds nothing that would be lost to
    a refresh, and the order page's own refund history is the
    confirmation. Every refusal instead re-renders that same page
    with a plain explanation, so a merchant never loses the order
    they were looking at.

    The idempotency key is derived from the request *and* a nonce
    the order page minted when it was rendered. A double-click or
    a browser retry resubmits the same nonce and safely replays;
    reloading the page and submitting again gets a new nonce and
    states a genuinely new refund, which two separate partial
    refunds for the same amount and reason are allowed to be.
    """

    _require_enabled()

    name = _organization(db, user, organization_id)

    if not _csrf_ok(session_token, form):
        db.rollback()

        return _order_response(
            db,
            user=user,
            organization_id=organization_id,
            order_id=order_id,
            name=name,
            session_token=session_token,
            notice=(
                "That form had expired. Check the values and "
                "submit again."
            ),
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    # No limiter call here, deliberately: `request_refund` below
    # already enforces `refund_org`/`refund_actor`/`refund_payment`
    # on every caller regardless of channel, keyed by exactly this
    # organization and this signed-in user's id for a dashboard
    # principal (`refunds._actor`). A second, dashboard-only pair
    # over the same two dimensions would not close any gap the
    # first does not already close -- Phase 7G.22 already recorded
    # this as a deliberate choice, not an oversight, and this phase
    # does not reopen it without evidence of one.

    amount = _integer(form, "amount_minor_units", 0)
    currency = _one(form, "currency").upper()
    reason = _one(form, "reason")

    # A "check again" submission (see the `RefundUnresolved`
    # branch below and `_refund_control` in dashboard_pages.py)
    # carries the exact key an earlier, still-unresolved request
    # used, so this resubmission retries that same reservation
    # instead of starting a new one. The ordinary refund form
    # carries no such field, and derives one from a nonce the
    # page minted fresh when it was rendered.
    retry_key = _one(form, "idempotency_key")

    if re.fullmatch(r"dashrf_[0-9a-f]{32}", retry_key):
        idempotency_key = retry_key
    else:
        nonce = _one(form, "refund_nonce")

        idempotency_key = "dashrf_" + uuid.uuid5(
            uuid.NAMESPACE_OID,
            f"{organization_id}:{attempt_id}:{amount}:"
            f"{currency}:{reason}:{nonce}",
        ).hex

    try:
        request_refund(
            db,
            principal=_principal(user),
            organization_id=organization_id,
            attempt_id=attempt_id,
            amount_minor_units=amount,
            currency=currency,
            reason=reason,
            idempotency_key=idempotency_key,
        )

    except PrincipalDenied:
        db.rollback()

        return _order_response(
            db,
            user=user,
            organization_id=organization_id,
            order_id=order_id,
            name=name,
            session_token=session_token,
            notice=(
                "Your role cannot request refunds. Ask an "
                "owner, admin or finance member of this account."
            ),
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    except RefundsUnavailable:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    except RefundUnresolved:
        db.rollback()

        return _order_response(
            db,
            user=user,
            organization_id=organization_id,
            order_id=order_id,
            name=name,
            session_token=session_token,
            notice=(
                "The provider did not confirm this refund yet. "
                "The amount stays held against this payment. "
                "Use “Check again” below once some time "
                "has passed, rather than starting a new refund."
            ),
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            pending_retry={
                "attempt_id": attempt_id,
                "amount_minor_units": amount,
                "currency": currency,
                "reason": reason,
                "idempotency_key": idempotency_key,
            },
        )

    except RefundRefused as refused:
        db.rollback()

        return _order_response(
            db,
            user=user,
            organization_id=organization_id,
            order_id=order_id,
            name=name,
            session_token=session_token,
            notice=_REFUSAL_MESSAGES.get(
                refused.refusal,
                "That refund could not be requested.",
            ),
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    except RefundConflict as conflict:
        db.rollback()

        return _order_response(
            db,
            user=user,
            organization_id=organization_id,
            order_id=order_id,
            name=name,
            session_token=session_token,
            notice=_CONFLICT_MESSAGES.get(
                conflict.code,
                "That refund could not be requested just now. "
                "Try again.",
            ),
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="dashboard"
        )

        return _order_response(
            db,
            user=user,
            organization_id=organization_id,
            order_id=order_id,
            name=name,
            session_token=session_token,
            notice=(
                "The refund could not be requested just now. "
                "Nothing was saved. Try again."
            ),
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    except Exception:
        db.rollback()
        raise

    return _redirect(
        f"{_base(organization_id)}/payments/{order_id}"
    )


@router.post(
    "/{organization_id}/payments/{order_id}/refunds"
    "/{refund_id}/synchronize",
    response_class=HTMLResponse,
)
def synchronize_refund_view(
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
    refund_id: uuid.UUID,
    form: dict = Depends(read_form),
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """Replay verified provider events for one refund.

    Always safe to repeat: it only applies evidence already
    verified and durably stored, under its own advisory lock, and
    never calls a provider itself. Redirects either way -- the
    order page's own refund row, re-read fresh, is the report.
    """

    _require_enabled()

    name = _organization(db, user, organization_id)

    if not _csrf_ok(session_token, form):
        db.rollback()

        return _order_response(
            db,
            user=user,
            organization_id=organization_id,
            order_id=order_id,
            name=name,
            session_token=session_token,
            notice=(
                "That form had expired. Check the values and "
                "submit again."
            ),
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    try:
        enforce_dashboard_refund_limits(
            db,
            organization_id=organization_id,
            actor_subject=str(user.id),
        )

    except RequestRateLimited as limited:
        db.rollback()

        response = _order_response(
            db,
            user=user,
            organization_id=organization_id,
            order_id=order_id,
            name=name,
            session_token=session_token,
            notice=(
                "Too many refund requests just now. Wait a "
                "moment and try again."
            ),
            notice_tone="refused",
            code=status.HTTP_429_TOO_MANY_REQUESTS,
        )

        response.headers["Retry-After"] = str(
            max(1, int(limited.retry_after_seconds))
        )

        return response

    except RequestThrottleUnavailable:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    try:
        synchronize_refund(
            db,
            organization_id=organization_id,
            refund_id=refund_id,
        )

        db.commit()

    except ProcessingNotEnabled:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    except RefundEventNotFound:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        ) from None

    except ProcessingConflict:
        db.rollback()

        return _order_response(
            db,
            user=user,
            organization_id=organization_id,
            order_id=order_id,
            name=name,
            session_token=session_token,
            notice=(
                "A verified provider event conflicts with this "
                "refund's recorded state. This needs a person to "
                "look at it before anything else is tried."
            ),
            notice_tone="refused",
            code=status.HTTP_409_CONFLICT,
        )

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="dashboard"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    except Exception:
        db.rollback()
        raise

    return _redirect(
        f"{_base(organization_id)}/payments/{order_id}"
    )


@router.get(
    "/{organization_id}/refunds",
    response_class=HTMLResponse,
)
def refunds_view(
    organization_id: uuid.UUID,
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
) -> Response:
    """Every refund in this account, newest first."""

    _require_enabled()

    try:
        name = _organization(db, user, organization_id)

        _guard_session_read(
            db, organization_id=organization_id, user=user
        )

        refunds = list_refunds(
            db,
            organization_id=organization_id,
            limit=100,
        )

    except RequestRateLimited as limited:
        db.rollback()

        return _throttled(limited)

    except (RequestThrottleUnavailable, SQLAlchemyError):
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="dashboard"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    finally:
        db.rollback()

    return _html(
        pages.refunds_page(
            organization_name=name,
            base=_base(organization_id),
            refunds=[
                {
                    "id": str(row["id"]),
                    "order_id": str(row["order_id"]),
                    "amount_minor_units": (
                        row["amount_minor_units"]
                    ),
                    "currency": row["currency"],
                    "status": row["status"],
                    "reason": row["reason"],
                    "created_at": row["created_at"],
                    "completed_at": row["completed_at"],
                }
                for row in refunds
            ],
        )
    )


@router.get(
    "/{organization_id}/checkouts",
    response_class=HTMLResponse,
)
def checkouts_view(
    organization_id: uuid.UUID,
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
) -> Response:
    _require_enabled()

    try:
        name = _organization(db, user, organization_id)

        _guard_session_read(
            db, organization_id=organization_id, user=user
        )

        sessions = list_checkout_sessions(
            db,
            principal=_principal(user),
            organization_id=organization_id,
        )

    except (CheckoutAccessDenied, CheckoutNotFound):
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        ) from None

    except RequestRateLimited as limited:
        db.rollback()

        return _throttled(limited)

    except (
        RequestThrottleUnavailable,
        CheckoutUnavailable,
        SQLAlchemyError,
    ):
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    finally:
        db.rollback()

    return _html(
        pages.checkouts_page(
            organization_name=name,
            base=_base(organization_id),
            sessions=[
                {
                    "order_id": str(item.order_id),
                    "status": item.status,
                    "expired": item.expired,
                    "created_at": item.created_at,
                    "expires_at": item.expires_at,
                    "created_via": item.created_via,
                }
                for item in sessions
            ],
        )
    )


# ---------------------------------------------------------------
# API keys.
# ---------------------------------------------------------------


def _credentials_enabled() -> bool:
    return (
        get_settings().merchant_api_credentials_enabled is True
    )


@router.get(
    "/{organization_id}/api-keys",
    response_class=HTMLResponse,
)
def api_keys_view(
    organization_id: uuid.UUID,
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """Keys, what each may do, and when each was last used.

    Takes no message parameter, for the reason given on
    `payments_view`.
    """

    _require_enabled()

    name = _organization(db, user, organization_id)

    try:
        _guard_session_read(
            db, organization_id=organization_id, user=user
        )

    except RequestRateLimited as limited:
        db.rollback()

        return _throttled(limited)

    except RequestThrottleUnavailable:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    records = ()

    if _credentials_enabled():
        try:
            records = list_credentials(
                db,
                actor_user_id=user.id,
                organization_id=organization_id,
            )

        except CredentialServiceError:
            db.rollback()

            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not found",
            ) from None

        except SQLAlchemyError:
            db.rollback()

            raise HTTPException(
                status_code=(
                    status.HTTP_503_SERVICE_UNAVAILABLE
                ),
                detail=(
                    "The dashboard is temporarily unavailable"
                ),
            ) from None

        finally:
            db.rollback()

    try:
        now = database_now(db)
    except Exception:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None
    finally:
        db.rollback()

    return _html(
        pages.api_keys_page(
            organization_name=name,
            base=_base(organization_id),
            credentials=[
                {
                    "id": str(record.id),
                    "key_identifier": record.key_identifier,
                    "label": record.label,
                    "status": record.status,
                    "scopes": sorted(record.scopes),
                    "last_used_at": record.last_used_at,
                    "usage_count": record.usage_count,
                    "expires_at": record.expires_at,
                    "expired": record.expires_at <= now,
                }
                for record in records
            ],
            grantable_scopes=sorted(API_GRANTABLE_SCOPES),
            csrf_token=(
                csrf_token_for_session(session_token)
                if session_token
                else ""
            ),
            notice=(
                ""
                if _credentials_enabled()
                else (
                    "API keys are turned off in this build. Set "
                    "MERCHANT_API_CREDENTIALS_ENABLED to use "
                    "them."
                )
            ),
        )
    )


def _issue_or_rotate(
    db: Session,
    *,
    user: User,
    organization_id: uuid.UUID,
    credential_id: uuid.UUID | None,
    form: dict,
):
    """The shared body of creating and rotating a key."""

    label = _one(form, "label") or None
    days = _integer(form, "lifetime_days", 90)

    if credential_id is None:
        scopes = [
            value
            for value in (form.get("scopes") or [])
            if value
        ]

        return issue_credential(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
            requested_scopes=scopes,
            label=label,
            lifetime_days=days,
        )

    return rotate_credential(
        db,
        actor_user_id=user.id,
        organization_id=organization_id,
        credential_id=credential_id,
        label=label,
        lifetime_days=days,
    )


def _key_mutation(
    db: Session,
    *,
    user: User,
    organization_id: uuid.UUID,
    credential_id: uuid.UUID | None,
    form: dict,
    session_token: str | None,
    name: str,
) -> Response:
    """Issue or rotate, then show the secret once."""

    if not _credentials_enabled():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )

    if not _csrf_ok(session_token, form):
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed",
        )

    try:
        record = _issue_or_rotate(
            db,
            user=user,
            organization_id=organization_id,
            credential_id=credential_id,
            form=form,
        )

        page = pages.issued_key_page(
            organization_name=name,
            base=_base(organization_id),
            key_identifier=record.key_identifier,
            secret=record.secret,
            scopes=record.scopes,
            expires_at=record.expires_at,
            rotated_from=(
                str(credential_id)
                if credential_id is not None
                else None
            ),
        )

        db.commit()

    except CredentialServiceError as error:
        db.rollback()

        return _html(
            pages.api_keys_page(
                organization_name=name,
                base=_base(organization_id),
                credentials=[],
                grantable_scopes=[],
                csrf_token=(
                    csrf_token_for_session(session_token)
                    if session_token
                    else ""
                ),
                notice=str(error),
                notice_tone="refused",
            ),
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    except SQLAlchemyError:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    except Exception:
        db.rollback()
        raise

    return _html(page)


@router.post(
    "/{organization_id}/api-keys",
    response_class=HTMLResponse,
)
def create_key_view(
    organization_id: uuid.UUID,
    form: dict = Depends(read_form),
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    _require_enabled()

    name = _organization(db, user, organization_id)

    return _key_mutation(
        db,
        user=user,
        organization_id=organization_id,
        credential_id=None,
        form=form,
        session_token=session_token,
        name=name,
    )


@router.post(
    "/{organization_id}/api-keys/{credential_id}/rotate",
    response_class=HTMLResponse,
)
def rotate_key_view(
    organization_id: uuid.UUID,
    credential_id: uuid.UUID,
    form: dict = Depends(read_form),
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    _require_enabled()

    name = _organization(db, user, organization_id)

    return _key_mutation(
        db,
        user=user,
        organization_id=organization_id,
        credential_id=credential_id,
        form=form,
        session_token=session_token,
        name=name,
    )


@router.post(
    "/{organization_id}/api-keys/{credential_id}/revoke",
    response_class=HTMLResponse,
)
def revoke_key_view(
    organization_id: uuid.UUID,
    credential_id: uuid.UUID,
    form: dict = Depends(read_form),
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """Withdraw a key, then return to the list.

    Redirects rather than rendering: there is no secret to show,
    and a refresh of a rendered revocation would try to revoke
    again and report a confusing failure.
    """

    _require_enabled()

    _organization(db, user, organization_id)

    if not _credentials_enabled():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )

    if not _csrf_ok(session_token, form):
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed",
        )

    try:
        revoke_credential(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
            credential_id=credential_id,
        )

        db.commit()

    except CredentialServiceError:
        db.rollback()

        # Either it is not in this tenant or it was already
        # revoked. Both leave the list correct, so the merchant
        # is sent back to it rather than shown an error for an
        # outcome they wanted anyway.
        return _redirect(
            f"{_base(organization_id)}/api-keys"
        )

    except SQLAlchemyError:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    except Exception:
        db.rollback()
        raise

    return _redirect(f"{_base(organization_id)}/api-keys")


# ---------------------------------------------------------------
# Webhooks and activity.
# ---------------------------------------------------------------


@router.get(
    "/{organization_id}/webhooks",
    response_class=HTMLResponse,
)
def webhooks_view(
    organization_id: uuid.UUID,
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
) -> Response:
    """Endpoints and verified deliveries, read-only.

    Rotation is not offered, and the page says why rather than
    leaving a gap. See
    ``merchant_overview.WEBHOOK_ROTATION_PREREQUISITE``.
    """

    _require_enabled()

    try:
        name = _organization(db, user, organization_id)

        _guard_session_read(
            db, organization_id=organization_id, user=user
        )

        endpoints = list_webhook_endpoints(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
        )

        deliveries = list_webhook_deliveries(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
        )

    except OverviewAccessDenied:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        ) from None

    except RequestRateLimited as limited:
        db.rollback()

        return _throttled(limited)

    except (RequestThrottleUnavailable, SQLAlchemyError):
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    finally:
        db.rollback()

    return _html(
        pages.webhooks_page(
            organization_name=name,
            base=_base(organization_id),
            endpoints=[
                {
                    "provider_code": row.provider_code,
                    "provider_account_ref": (
                        row.provider_account_ref
                    ),
                    "status": row.status,
                    "created_at": row.created_at,
                }
                for row in endpoints
            ],
            deliveries=[
                {
                    "event_type": row.event_type,
                    "provider_object_id": (
                        row.provider_object_id
                    ),
                    "status": row.status,
                    "received_at": row.received_at,
                    "processed_at": row.processed_at,
                }
                for row in deliveries
            ],
            rotation_prerequisite=(
                WEBHOOK_ROTATION_PREREQUISITE
            ),
        )
    )


@router.get(
    "/{organization_id}/activity",
    response_class=HTMLResponse,
)
def activity_view(
    organization_id: uuid.UUID,
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
) -> Response:
    """The audit trail, including key issuance and revocation."""

    _require_enabled()

    try:
        name = _organization(db, user, organization_id)

        _guard_session_read(
            db, organization_id=organization_id, user=user
        )

        events = list_events(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
            limit=50,
        )

    except PaymentAuditAccessDenied:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        ) from None

    except RequestRateLimited as limited:
        db.rollback()

        return _throttled(limited)

    except (RequestThrottleUnavailable, SQLAlchemyError):
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    finally:
        db.rollback()

    return _html(
        pages.activity_page(
            organization_name=name,
            base=_base(organization_id),
            events=[
                {
                    "occurred_at": row.occurred_at,
                    "event_type": row.event_type,
                    "actor_type": row.actor_type,
                    "outcome": row.outcome,
                }
                for row in events
            ],
        )
    )


# ---------------------------------------------------------------
# Team.
#
# Phase 7G.30. Every mutation below calls the exact service the
# JSON API under ``/api/v1/organizations`` already uses
# (``change_member_role``, ``revoke_organization_member``,
# ``issue_organization_invitation``) -- one authorization decision,
# reached from two front doors, never two decisions that could
# disagree. ``_team_row_roles``/``_team_row_revocable`` below are
# advisory, like `_can_request_refunds`: they decide what a control
# looks like, never whether an action succeeds. The services
# re-authorize every invariant independently.
# ---------------------------------------------------------------


def _render_team(
    db: Session,
    *,
    user: User,
    organization_id: uuid.UUID,
    name: str,
    session_token: str | None,
    notice: str = "",
    notice_tone: str = "",
    code: int = 200,
) -> Response:
    """Build the Team page, or refuse with a 403.

    Shared by the plain ``GET`` and every mutation's failure path,
    so a business-rule refusal is shown beside the same table a
    successful visit would have rendered -- not a blank one, the
    way `_again` above deliberately renders for payments. A pending
    invitation list is exactly what a "that invitation already
    exists" message needs beside it to make sense.
    """

    role = _actor_role(db, user, organization_id)

    # Team information is restricted to owners and admins, same as
    # `app.api.organizations.list_organization_members`.
    if role is None or "members.read" not in permissions_for_role(
        role
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions",
        )

    can_manage = "members.manage" in permissions_for_role(role)

    member_rows = db.execute(
        select(
            User.id,
            User.email,
            User.display_name,
            OrganizationMembership.role,
        )
        .join(
            OrganizationMembership,
            OrganizationMembership.user_id == User.id,
        )
        .where(
            OrganizationMembership.organization_id
            == organization_id,
            OrganizationMembership.status == "active",
        )
        .order_by(User.email)
    ).all()

    pending_rows = (
        db.execute(
            select(OrganizationInvitation)
            .where(
                OrganizationInvitation.organization_id
                == organization_id,
                OrganizationInvitation.accepted_at.is_(None),
                OrganizationInvitation.revoked_at.is_(None),
            )
            .order_by(OrganizationInvitation.created_at.desc())
        )
        .scalars()
        .all()
        if can_manage
        else ()
    )

    members = [
        {
            "user_id": str(row.id),
            "email": row.email,
            "display_name": row.display_name,
            "role": row.role,
            "is_self": row.id == user.id,
            "selectable_roles": _team_row_roles(
                can_manage=can_manage,
                actor_role=role,
                actor_id=user.id,
                target_role=row.role,
                target_id=row.id,
            ),
            "revocable": _team_row_revocable(
                can_manage=can_manage,
                actor_role=role,
                actor_id=user.id,
                target_role=row.role,
                target_id=row.id,
            ),
        }
        for row in member_rows
    ]

    return _html(
        pages.team_page(
            organization_name=name,
            base=_base(organization_id),
            can_manage=can_manage,
            members=members,
            pending_invitations=[
                {
                    "invitation_id": str(invitation.id),
                    "email": invitation.email,
                    "role": invitation.role,
                    "created_at": invitation.created_at,
                    "expires_at": invitation.expires_at,
                }
                for invitation in pending_rows
            ],
            invitable_roles=(
                _invitable_roles(role) if can_manage else []
            ),
            csrf_token=(
                csrf_token_for_session(session_token)
                if session_token
                else ""
            ),
            notice=notice,
            notice_tone=notice_tone,
        ),
        code=code,
    )


@router.get(
    "/{organization_id}/team",
    response_class=HTMLResponse,
)
def team_view(
    organization_id: uuid.UUID,
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """Who can act for this organization, and who has been asked
    to.
    """

    _require_enabled()

    name = _organization(db, user, organization_id)

    try:
        _guard_session_read(
            db, organization_id=organization_id, user=user
        )

    except RequestRateLimited as limited:
        db.rollback()

        return _throttled(limited)

    except RequestThrottleUnavailable:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    try:
        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
        )

    except SQLAlchemyError:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    finally:
        db.rollback()


@router.post(
    "/{organization_id}/team/invite",
    response_class=HTMLResponse,
)
def invite_member_view(
    organization_id: uuid.UUID,
    form: dict = Depends(read_form),
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    sender: InvitationEmailSender | None = Depends(
        get_invitation_sender
    ),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """Issue an invitation, then show the pending list again.

    Redirects on success, like every other creation in this
    module: the new row in the pending-invitations table is the
    confirmation. Every refusal instead re-renders the Team page
    with a plain explanation, the same contract `create_refund_view`
    gives a refund refusal.
    """

    _require_enabled()

    name = _organization(db, user, organization_id)

    if not _csrf_ok(session_token, form):
        db.rollback()

        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
            notice=(
                "That form had expired. Check the values and "
                "submit again."
            ),
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    email = _one(form, "email")
    role = _one(form, "role")

    try:
        issued = issue_organization_invitation(
            db,
            organization_id=organization_id,
            invited_by_user_id=user.id,
            email=email,
            role=role,
        )

        db.commit()

    except OrganizationUnavailable:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        ) from None

    except PermissionDenied:
        db.rollback()

        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
            notice=(
                "You don't have permission to invite that role."
            ),
            notice_tone="refused",
            code=status.HTTP_403_FORBIDDEN,
        )

    except (InvalidInvitationEmail, InvalidInvitationRole):
        db.rollback()

        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
            notice="Enter a valid email address and role.",
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    except ExistingOrganizationMember:
        db.rollback()

        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
            notice="That person is already a member.",
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    except ExistingPendingInvitation:
        db.rollback()

        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
            notice=(
                "An invitation is already pending for that "
                "email."
            ),
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    except SQLAlchemyError:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    except Exception:
        db.rollback()
        raise

    if sender is not None:
        try:
            sender.send_invitation(
                issued.email,
                issued.raw_token,
                organization_name=name,
                inviter_email=user.email,
                role=issued.role,
            )
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "Invitation email delivery failed: %s",
                type(exc).__name__,
            )

    return _redirect(f"{_base(organization_id)}/team")


@router.post(
    "/{organization_id}/team/{member_id}/role",
    response_class=HTMLResponse,
)
def change_team_role_view(
    organization_id: uuid.UUID,
    member_id: uuid.UUID,
    form: dict = Depends(read_form),
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    _require_enabled()

    name = _organization(db, user, organization_id)

    if not _csrf_ok(session_token, form):
        db.rollback()

        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
            notice=(
                "That form had expired. Check the values and "
                "submit again."
            ),
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    new_role = _one(form, "role")

    try:
        change_member_role(
            db,
            organization_id=organization_id,
            actor_user_id=user.id,
            target_user_id=member_id,
            new_role=new_role,
        )

        db.commit()

    except ValueError:
        db.rollback()

        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
            notice="Choose a valid role.",
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    except OrganizationUnavailable:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        ) from None

    except TeamMemberUnavailable:
        db.rollback()

        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
            notice="That member could not be found.",
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    except PermissionDenied:
        db.rollback()

        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
            notice="You don't have permission to do that.",
            notice_tone="refused",
            code=status.HTTP_403_FORBIDDEN,
        )

    except SQLAlchemyError:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    except Exception:
        db.rollback()
        raise

    return _redirect(f"{_base(organization_id)}/team")


@router.get(
    "/{organization_id}/team/{member_id}/revoke",
    response_class=HTMLResponse,
)
def confirm_revoke_team_member_view(
    organization_id: uuid.UUID,
    member_id: uuid.UUID,
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """Ask once, plainly, before anything is revoked.

    A ``GET`` that changes nothing: it renders a confirmation page
    naming exactly who would lose access, and only that page's own
    form -- a ``POST`` -- can actually do it.
    """

    _require_enabled()

    name = _organization(db, user, organization_id)
    role = _actor_role(db, user, organization_id)

    if role is None or "members.manage" not in permissions_for_role(
        role
    ):
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions",
        )

    try:
        target = db.execute(
            select(User.email, OrganizationMembership.role)
            .join(
                OrganizationMembership,
                OrganizationMembership.user_id == User.id,
            )
            .where(
                OrganizationMembership.organization_id
                == organization_id,
                OrganizationMembership.status == "active",
                User.id == member_id,
            )
        ).one_or_none()

    finally:
        db.rollback()

    if target is None or not _team_row_revocable(
        can_manage=True,
        actor_role=role,
        actor_id=user.id,
        target_role=target.role,
        target_id=member_id,
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )

    return _html(
        pages.confirm_revoke_page(
            organization_name=name,
            base=_base(organization_id),
            member_email=target.email,
            member_id=str(member_id),
            csrf_token=(
                csrf_token_for_session(session_token)
                if session_token
                else ""
            ),
        )
    )


@router.post(
    "/{organization_id}/team/{member_id}/revoke",
    response_class=HTMLResponse,
)
def revoke_team_member_view(
    organization_id: uuid.UUID,
    member_id: uuid.UUID,
    form: dict = Depends(read_form),
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """Withdraw a member's access, then return to the list.

    Redirects rather than rendering: there is nothing new to show,
    and the member's row vanishing from the table is the
    confirmation.
    """

    _require_enabled()

    name = _organization(db, user, organization_id)

    if not _csrf_ok(session_token, form):
        db.rollback()

        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
            notice=(
                "That form had expired. Check the values and "
                "submit again."
            ),
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    try:
        revoke_organization_member(
            db,
            organization_id=organization_id,
            actor_user_id=user.id,
            target_user_id=member_id,
        )

        db.commit()

    except OrganizationUnavailable:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        ) from None

    except TeamMemberUnavailable:
        db.rollback()

        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
            notice="That member could not be found.",
            notice_tone="refused",
            code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    except PermissionDenied:
        db.rollback()

        return _render_team(
            db,
            user=user,
            organization_id=organization_id,
            name=name,
            session_token=session_token,
            notice="You don't have permission to do that.",
            notice_tone="refused",
            code=status.HTTP_403_FORBIDDEN,
        )

    except SQLAlchemyError:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The dashboard is temporarily unavailable",
        ) from None

    except Exception:
        db.rollback()
        raise

    return _redirect(f"{_base(organization_id)}/team")
