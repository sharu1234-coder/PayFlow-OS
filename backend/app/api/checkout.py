"""The hosted checkout: the only unauthenticated payment surface.

Phase 7G.16, items 3, 4 and 5. Mounted only when the development
environment and the sandbox flag are both set, and every handler
re-checks that, because a router mounted by mistake must still
refuse.

    GET  /checkout/{token}            render the page
    POST /checkout/{token}/pay        initiate, server-side
    GET  /checkout/{token}/status     JSON, for the optional poll
    GET  /checkout/assets/payflow.css
    GET  /checkout/assets/payflow.js

What authenticates a payer
==========================

The token, and nothing else. These handlers **never read a
cookie**, never call ``require_user``, and never consult the
session store. That is a deliberate structural property, not an
omission:

A merchant administrator with a dashboard session may well open a
checkout link -- their own, or one another merchant sent them. If
these handlers consulted the session cookie that their browser
dutifully attaches, a checkout page could act with the authority
of whoever happened to be logged in. Not reading it means the
page acts with exactly the authority of the token in the URL,
which is the authority the design intends.

A test asserts no handler in this module declares a ``Cookie``
parameter or imports the session dependency.

Why the POST needs its own CSRF token
=====================================

The session CSRF dependency cannot help here: there is no session.
But the POST does change payment state, so a third-party page must
not be able to cause it.

So the form carries a token derived by HMAC from the checkout
session identifier under ``csrf_secret``, which is verified on
submission. An attacker who does not already hold the checkout
token cannot produce it, and an attacker who does hold the
checkout token does not need CSRF -- they can simply open the page.
The protection is therefore exactly as strong as it can be, which
is "a cross-origin form post cannot start a payment".

Why submitting twice cannot charge twice
========================================

The idempotency key is **derived from the checkout session**, by
``checkout_sessions.attempt_idempotency_key``, rather than
supplied. Every POST for one session carries the same key, so the
existing attempt-idempotency machinery answers the second one with
the first one's outcome. A double-click, a mid-request refresh, a
browser POST retry and a deliberately replayed form all produce
one attempt.

Error shaping
=============

Every refusal a payer can reach renders the same "this link no
longer works" page: expired, cancelled, superseded, already spent,
malformed, never existed. A payer cannot act on the difference,
and distinguishing them would let someone holding a list of
guesses learn which tokens once existed. The merchant sees the
real reason in their dashboard.

No handler returns an exception message, a database error, an
internal identifier or any part of a token.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid

from urllib.parse import parse_qsl

from fastapi import (
    APIRouter,
    HTTPException,
    Request,
    Response,
    status,
)
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from fastapi import Depends

from app.api.dependencies import get_db
from app.core import metrics
from app.core.config import get_settings
from app.models.identity import MerchantProfile, Organization
from app.payments.checkout_policy import is_checkout_token
from app.services.checkout_sessions import (
    CheckoutAccessDenied,
    CheckoutNotFound,
    CheckoutUnavailable,
    attempt_idempotency_key,
    complete_checkout_session,
    database_now,
    resolve_checkout_session,
)
from app.services.payment_initiation import (
    InitiationAccessDenied,
    InitiationConflict,
    InitiationNotEnabled,
    InitiationOrderNotFound,
    InitiationOutcome,
    InitiationRequiresReconciliation,
    InitiationStateUnavailable,
    InitiationUnavailable,
    initiate_provider_payment,
)
from app.services.payment_status import (
    PaymentStatusAccessDenied,
    PaymentStatusNotFound,
    PaymentStatusUnavailable,
    read_payment_order,
)
from app.web import checkout_pages
from app.web.design import STYLESHEET, stylesheet_etag
from app.web.layout import apply_security_headers
from app.web.script import SCRIPT, script_etag


router = APIRouter(prefix="/checkout", tags=["Hosted checkout"])


# States in which the outcome can still change, so the page keeps
# a "Check again" action and arms the optional poll.
LIVE_STATES = frozenset({"created", "processing"})

# What a payer is told when an initiation refused for a reason
# that is theirs to act on. Everything else renders the generic
# link-expired or unavailable page.
PAYER_MESSAGES = {
    "conflict": (
        "This order cannot take a payment right now. Ask the "
        "business for a new payment link."
    ),
    "unresolved": (
        "An earlier payment for this order has not finished "
        "confirming. Contact the business before trying again, "
        "so you are not charged twice."
    ),
}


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


def _expired() -> HTMLResponse:
    # 404: the resource this URL names is genuinely not there,
    # whatever the reason, and a payer who bookmarked a spent link
    # should not have it cached as valid.
    return _html(
        checkout_pages.expired_page(),
        code=status.HTTP_404_NOT_FOUND,
    )


def _unavailable() -> HTMLResponse:
    return _html(
        checkout_pages.unavailable_page(),
        code=status.HTTP_503_SERVICE_UNAVAILABLE,
    )


# ---------------------------------------------------------------
# The form token.
# ---------------------------------------------------------------


def checkout_form_token(session_id: uuid.UUID) -> str:
    """An HMAC over the checkout session, under the CSRF secret.

    Not a random value in a store: there is no session to store it
    in, and a payer must be able to reload the page and still
    submit the form they are looking at. Deriving it means the
    token is stable for the life of the checkout session and
    needs no state.

    It is scoped by a fixed label so that a value minted here can
    never be presented as a browser-session CSRF token or the
    reverse.
    """

    secret = (
        get_settings().csrf_secret.get_secret_value().encode("utf-8")
    )

    return hmac.new(
        secret,
        b"payflow.checkout.form.v1:" + str(session_id).encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


def _valid_form_token(session_id: uuid.UUID, presented) -> bool:
    if type(presented) is not str:
        return False

    return secrets.compare_digest(
        checkout_form_token(session_id),
        presented,
    )


# The whole form is one hex field. A generous ceiling that still
# makes an oversized body a refusal rather than an allocation.
MAX_FORM_BYTES = 4096

FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"


async def read_form_token(request: Request) -> str:
    """Read the one form field, without a multipart parser.

    FastAPI's ``Form`` requires ``python-multipart``, a parser for
    untrusted input, and this endpoint's entire body is a single
    64-character hex string in ``x-www-form-urlencoded``. The
    standard library parses that exactly, so the dependency is not
    worth adding on the one public, unauthenticated endpoint in
    the product.

    Bounded before anything is decoded: a declared length over
    ``MAX_FORM_BYTES`` is refused without reading the body, and
    the body read is truncated at the same ceiling in case the
    declared length lied.

    Async so it can await the body while the endpoint stays
    ``def`` and therefore keeps running in the threadpool -- an
    ``async`` endpoint doing blocking database work would stall
    the event loop for every other request.
    """

    declared = request.headers.get("content-length")

    if declared is not None:
        try:
            if int(declared) > MAX_FORM_BYTES:
                return ""
        except ValueError:
            return ""

    media_type = (
        request.headers.get("content-type", "")
        .split(";")[0]
        .strip()
        .lower()
    )

    if media_type != FORM_CONTENT_TYPE:
        return ""

    body = await request.body()

    if len(body) > MAX_FORM_BYTES:
        return ""

    try:
        fields = parse_qsl(
            body.decode("ascii"),
            keep_blank_values=True,
            strict_parsing=False,
            max_num_fields=8,
        )
    except (UnicodeDecodeError, ValueError):
        return ""

    for name, value in fields:
        if name == "csrf_token":
            # Length-bounded here too, so a long value never
            # reaches the constant-time comparison.
            return value if len(value) <= 128 else ""

    return ""


# ---------------------------------------------------------------
# Reading the payee and the order.
# ---------------------------------------------------------------


def _business_name(
    db: Session,
    organization_id: uuid.UUID,
) -> str:
    """Who the payer is paying, as the merchant registered it.

    The business name from the merchant profile, falling back to
    the organization name. Neither is under the tenant policy --
    both are in the excluded set -- so this read needs no context,
    and it is scoped by primary key rather than by a predicate
    that could be wrong.
    """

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
        raise CheckoutNotFound("Checkout session not found")

    return row.business_name or row.name


def _order_view(db: Session, resolved):
    """The order behind a checkout session.

    Read with the checkout principal, which is authority over this
    one order: the status service compares the order the principal
    names against the order asked for and refuses a mismatch. So
    the token cannot be used to read any other order in the
    tenant, which a tenant-wide read permission would have
    allowed.
    """

    return read_payment_order(
        db,
        principal=resolved.principal,
        organization_id=resolved.organization_id,
        order_id=resolved.order_id,
    )


def _latest_attempt(view):
    """The attempt a payer's outcome is read from.

    The highest attempt number, which is the one the current
    checkout produced. Attempts are returned newest-last by the
    status service, so this does not depend on ordering stability.
    """

    if not view.attempts:
        return None

    return max(view.attempts, key=lambda item: item.attempt_number)


def _render_resolved(
    db: Session,
    *,
    token: str,
    resolved,
    error: str | None = None,
) -> HTMLResponse:
    """Render whichever page this session's state calls for."""

    view = _order_view(db, resolved)
    business = _business_name(db, resolved.organization_id)

    attempt = _latest_attempt(view)

    # The payable page only while the session is open, the order
    # is open and no attempt exists. Anything else renders the
    # receipt, which is what a payer who has already paid, or who
    # arrived after someone else paid, needs to see.
    if (
        resolved.payable
        and attempt is None
        and view.status == "open"
    ):
        return _html(
            checkout_pages.checkout_page(
                business_name=business,
                order_reference=view.merchant_order_reference,
                amount_minor_units=view.amount.minor_units,
                currency=view.amount.currency,
                expires_at=resolved.expires_at,
                now=database_now(db),
                action_path=f"/checkout/{token}/pay",
                csrf_token=checkout_form_token(
                    resolved.session_id
                ),
                return_url=resolved.return_url,
                error=error,
            )
        )

    state = (
        attempt.state.value
        if attempt is not None
        else view.derived_state.value
    )

    return _html(
        checkout_pages.receipt_page(
            business_name=business,
            order_reference=view.merchant_order_reference,
            amount_minor_units=view.amount.minor_units,
            currency=view.amount.currency,
            state=state,
            provider_reference=(
                attempt.provider_payment_id
                if attempt is not None
                else None
            ),
            completed_at=None,
            status_path=f"/checkout/{token}",
            return_url=resolved.return_url,
            live=state in LIVE_STATES,
        )
    )


# ---------------------------------------------------------------
# Assets.
# ---------------------------------------------------------------


@router.get(
    "/assets/payflow.css",
    include_in_schema=False,
)
def stylesheet_asset(request: Request) -> Response:
    """The one stylesheet, content-addressed.

    Immutable for a build, so it may be cached hard -- which is
    the one response in this module that is not ``no-store``,
    because it contains no payment data and a payer on a slow
    connection should not refetch it on every page.
    """

    _require_enabled()

    etag = stylesheet_etag()

    if request.headers.get("if-none-match") == etag:
        return Response(
            status_code=status.HTTP_304_NOT_MODIFIED,
            headers={"ETag": etag},
        )

    return Response(
        content=STYLESHEET,
        media_type="text/css; charset=utf-8",
        headers={
            "ETag": etag,
            "Cache-Control": "public, max-age=3600",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get(
    "/assets/payflow.js",
    include_in_schema=False,
)
def script_asset(request: Request) -> Response:
    _require_enabled()

    etag = script_etag()

    if request.headers.get("if-none-match") == etag:
        return Response(
            status_code=status.HTTP_304_NOT_MODIFIED,
            headers={"ETag": etag},
        )

    return Response(
        content=SCRIPT,
        media_type="text/javascript; charset=utf-8",
        headers={
            "ETag": etag,
            "Cache-Control": "public, max-age=3600",
            "X-Content-Type-Options": "nosniff",
        },
    )


# ---------------------------------------------------------------
# The page.
# ---------------------------------------------------------------


@router.get(
    "/{token}",
    response_class=HTMLResponse,
    include_in_schema=False,
)
def checkout_page_route(
    token: str,
    db: Session = Depends(get_db),
) -> Response:
    """Render the checkout. Changes nothing.

    A GET on a payment surface must be safe, and this one is:
    ``resolve_checkout_session`` performs no write, so a crawler,
    a prefetcher or a link preview following a checkout URL cannot
    move a payment or expire a session.
    """

    _require_enabled()

    if not is_checkout_token(token):
        # Refused before any database work: an unbounded or
        # mis-shaped path segment is not worth a query.
        return _expired()

    try:
        resolved = resolve_checkout_session(db, token=token)

        return _render_resolved(db, token=token, resolved=resolved)

    except (CheckoutNotFound, CheckoutAccessDenied):
        return _expired()

    except CheckoutUnavailable:
        return _unavailable()

    except (
        PaymentStatusNotFound,
        PaymentStatusAccessDenied,
    ):
        return _expired()

    except PaymentStatusUnavailable:
        metrics.INTERNAL_ERRORS.increment(component="checkout")

        return _unavailable()

    except SQLAlchemyError:
        metrics.DATABASE_FAILURES.increment(operation="checkout")

        return _unavailable()

    finally:
        # A read holds no locks past the response, and an open
        # read transaction would keep a snapshot alive for the
        # life of the pool entry.
        db.rollback()


@router.get(
    "/{token}/status",
    include_in_schema=False,
)
def checkout_status_route(
    token: str,
    db: Session = Depends(get_db),
) -> Response:
    """The JSON the optional poll asks for.

    Deliberately tiny: whether the outcome has settled, and the
    state. No amount, no reference, no identifier. The page itself
    renders everything a payer reads, so this endpoint has no
    reason to carry payment detail -- and a response a script can
    reach is a response worth keeping dull.
    """

    _require_enabled()

    payload = {"settled": False, "state": "unknown"}
    code = status.HTTP_200_OK

    if not is_checkout_token(token):
        payload = {"settled": True, "state": "unavailable"}
        code = status.HTTP_404_NOT_FOUND
    else:
        try:
            resolved = resolve_checkout_session(db, token=token)
            view = _order_view(db, resolved)
            attempt = _latest_attempt(view)

            state = (
                attempt.state.value
                if attempt is not None
                else view.derived_state.value
            )

            payload = {
                "settled": state not in LIVE_STATES,
                "state": state,
            }

        except (
            CheckoutNotFound,
            CheckoutAccessDenied,
            PaymentStatusNotFound,
            PaymentStatusAccessDenied,
        ):
            # A spent session is settled: the page it belongs to
            # has moved on, so the poll should stop and reload.
            payload = {"settled": True, "state": "unavailable"}
            code = status.HTTP_404_NOT_FOUND

        except (CheckoutUnavailable, PaymentStatusUnavailable):
            code = status.HTTP_503_SERVICE_UNAVAILABLE

        except SQLAlchemyError:
            metrics.DATABASE_FAILURES.increment(
                operation="checkout"
            )

            code = status.HTTP_503_SERVICE_UNAVAILABLE

        finally:
            db.rollback()

    response = JSONResponse(content=payload, status_code=code)

    apply_security_headers(response)

    return response


# ---------------------------------------------------------------
# Paying.
# ---------------------------------------------------------------


@router.post(
    "/{token}/pay",
    response_class=HTMLResponse,
    include_in_schema=False,
)
def checkout_pay_route(
    token: str,
    csrf_token: str = Depends(read_form_token),
    db: Session = Depends(get_db),
) -> Response:
    """Initiate the payment, server-side, once.

    ``initiate_provider_payment`` owns its transaction boundaries
    -- it commits a reservation, calls the provider with no
    transaction open, and commits the outcome -- so this handler
    does not commit the initiation and rolls back on any
    exception.

    The authority for the initiation is the checkout principal:
    one tenant, one order, ``payments.create``. It is not a
    tenant-wide permission that happens to be used on one order,
    so a token for order A cannot initiate on order B even if a
    defect passed the wrong identifier.
    """

    _require_enabled()

    if not is_checkout_token(token):
        return _expired()

    try:
        resolved = resolve_checkout_session(db, token=token)

    except (CheckoutNotFound, CheckoutAccessDenied):
        db.rollback()

        return _expired()

    except CheckoutUnavailable:
        db.rollback()

        return _unavailable()

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(operation="checkout")

        return _unavailable()

    # A session that is no longer payable gets its receipt
    # back, not a refusal. A payer who pressed refresh after
    # paying -- which re-submits this form -- must not be told
    # their link is dead seconds after being charged.
    if not resolved.payable:
        db.rollback()

        metrics.CHECKOUT_PAYMENTS.increment(outcome="replayed")

        return _render_resolved(
            db,
            token=token,
            resolved=resolved,
        )

    if not _valid_form_token(resolved.session_id, csrf_token):
        # Rendered as the open page with a message rather than a
        # bare 403: the payer did nothing wrong, their form was
        # stale, and the right outcome is a page they can submit.
        db.rollback()

        metrics.CHECKOUT_PAYMENTS.increment(outcome="stale_form")

        return _render_resolved(
            db,
            token=token,
            resolved=resolved,
            error=(
                "That form had expired. Check the amount and "
                "press Pay again."
            ),
        )

    # The session must be clean before initiation: the service
    # refuses a session carrying unflushed work, because phase one
    # would commit it as a side effect.
    db.rollback()

    try:
        receipt = initiate_provider_payment(
            db,
            principal=resolved.principal,
            organization_id=resolved.organization_id,
            order_id=resolved.order_id,
            idempotency_key=attempt_idempotency_key(
                resolved.session_id
            ),
        )

    except (
        InitiationAccessDenied,
        InitiationOrderNotFound,
    ):
        db.rollback()

        metrics.CHECKOUT_PAYMENTS.increment(outcome="denied")

        return _expired()

    except InitiationRequiresReconciliation:
        db.rollback()

        metrics.CHECKOUT_PAYMENTS.increment(outcome="unresolved")

        return _render_resolved(
            db,
            token=token,
            resolved=resolved,
            error=PAYER_MESSAGES["unresolved"],
        )

    except InitiationConflict:
        db.rollback()

        metrics.CHECKOUT_PAYMENTS.increment(outcome="conflict")

        # The order may already be paid, in which case the
        # re-render shows the receipt rather than the message.
        return _render_resolved(
            db,
            token=token,
            resolved=resolved,
            error=PAYER_MESSAGES["conflict"],
        )

    except InitiationNotEnabled:
        db.rollback()

        return _unavailable()

    except (
        InitiationUnavailable,
        InitiationStateUnavailable,
    ):
        db.rollback()

        metrics.CHECKOUT_PAYMENTS.increment(outcome="unavailable")

        return _unavailable()

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(operation="checkout")

        return _unavailable()

    except Exception:
        db.rollback()
        raise

    # The initiation is committed. Closing the session is a
    # separate, retryable write: if it fails, the session stays
    # open, a second POST replays the same idempotency key and
    # produces no second payment, and the page still renders the
    # true state -- which is read from the order, never from the
    # session. So this is allowed to fail without failing the
    # payment.
    _close_session(
        db,
        organization_id=resolved.organization_id,
        session_id=resolved.session_id,
        attempt_id=receipt.attempt_id,
    )

    metrics.CHECKOUT_PAYMENTS.increment(
        outcome=_payment_outcome_label(receipt)
    )

    return _render_resolved(db, token=token, resolved=resolved)


def _payment_outcome_label(receipt) -> str:
    if receipt.outcome is InitiationOutcome.REPLAYED:
        return "replayed"

    if receipt.outcome is InitiationOutcome.DECLINED:
        return "declined"

    return "initiated"


def _close_session(
    db: Session,
    *,
    organization_id: uuid.UUID,
    session_id: uuid.UUID,
    attempt_id: uuid.UUID | None,
) -> None:
    """Record which attempt this session produced.

    Swallows its own failure deliberately, which is unusual in
    this codebase and is justified here: the payment is already
    committed, and the checkout session is a convenience record
    whose absence changes no payment fact. Raising would turn a
    successful payment into a 503 and invite the payer to try
    again.

    The order, not the session, is the authority for what
    happened; a session left open is re-rendered from the order
    and shows the true state.
    """

    if attempt_id is None:
        # A declined initiation that created no attempt. The
        # session stays open so the payer can be given a fresh
        # link, and the completion CHECK would refuse a closed
        # session with no attempt anyway.
        db.rollback()

        return

    try:
        complete_checkout_session(
            db,
            organization_id=organization_id,
            session_id=session_id,
            attempt_id=attempt_id,
        )

        db.commit()

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="checkout_close"
        )

    except Exception:
        db.rollback()
