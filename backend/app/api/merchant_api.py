"""The merchant server-to-server API.

Phase 7G.16, items 2, 5 and 9. Authenticated by API key, scoped
per route, and tenant-isolated by construction.

    POST /api/v1/merchant/payment-orders
    GET  /api/v1/merchant/payment-orders/{order_id}
    POST /api/v1/merchant/checkout-sessions
    GET  /api/v1/merchant/checkout-sessions/{session_id}
    GET  /api/v1/merchant/payments/{attempt_id}
    GET  /api/v1/merchant/account

There is no organization identifier in any of those paths
=========================================================

That is the design, not an abbreviation. The organization comes
from the credential row the presented key matched, so there is
nothing a caller can supply that selects a tenant and therefore
nothing to get wrong. A test asserts no handler here declares an
``organization_id`` parameter.

The integration a merchant actually writes
==========================================

    1. POST /payment-orders       with an Idempotency-Key
    2. POST /checkout-sessions    for that order
    3. redirect the payer to  checkout_url
    4. receive the webhook, or GET /payment-orders/{id}

Four calls, and step 3 is a redirect rather than a form the
merchant renders, which is the entire point of a hosted checkout:
the merchant never touches payment data.

``docs/MERCHANT_API_REFERENCE.md`` is the contract, with
copy-paste examples in ``examples/``.

What a request body may contain
===============================

An order's amount, currency and merchant reference -- those are
the merchant's own facts and the merchant is entitled to state
them. A checkout session's lifetime and return URL, both
validated and bounded.

What no request body may contain, on any route, ever: a payment
status, a provider payment reference, a provider code, an attempt
identifier, an organization identifier or a fee. Those are either
server-derived or provider-supplied, and a caller that could
state one could state a payment had succeeded. A test asserts the
request models declare none of them, and ``extra="forbid"`` means
sending one is a 422 rather than a silently ignored field.

Error shaping
=============

Each error carries a stable machine-readable ``code`` beside its
message, because an integrator needs to branch on something that
will not change when the prose improves.
``docs/MERCHANT_API_REFERENCE.md`` lists every code.

An unknown object and another tenant's object both return the same
404 with the same code. Nothing returns an exception message, a
database error or an internal identifier.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Request,
    Response,
    status,
)
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.api.merchant_auth import require_api_scope
from app.core import metrics
from app.core.config import get_settings
from app.credentials.api_key_policy import MerchantApiPrincipal
from typing import Literal

from app.payments.checkout_policy import (
    DEFAULT_LIFETIME_MINUTES,
    MAX_LIFETIME_MINUTES,
    MAX_RETURN_URL_CHARS,
    MIN_LIFETIME_MINUTES,
)
from app.models.payments import PaymentAttempt, PaymentOrder
from app.payments.refund_policy import (
    REFUND_REASON_VALUES,
    RefundRefused,
    derive_refund_posture,
    refundable_balance,
)
from app.services.surface_throttle import (
    RequestRateLimited,
    RequestThrottleUnavailable,
    enforce_checkout_create_limits,
    enforce_merchant_read_limits,
    enforce_order_create_limits,
    record_order_denial,
)
from app.services.refunds import (
    RefundConflict,
    RefundUnresolved,
    RefundsUnavailable,
    read_refund,
    request_refund,
)
from app.services.refund_event_processing import (
    EventDisposition as RefundEventDisposition,
    ProcessingConflict as RefundEventConflict,
    ProcessingNotEnabled as RefundEventProcessingNotEnabled,
    RefundEventNotFound,
    synchronize_refund,
)
from app.services.refund_throttle import RefundRateLimited
from app.payments.contracts import (
    MAX_MINOR_UNITS,
    CreatePaymentCommand,
    Money,
)
from app.services.checkout_sessions import (
    CheckoutAccessDenied,
    CheckoutIdempotencyConflict,
    CheckoutNotFound,
    CheckoutOrderUnavailable,
    CheckoutRejected,
    CheckoutServiceError,
    CheckoutSessionActive,
    CheckoutUnavailable,
    create_checkout_session,
    read_checkout_session,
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
from app.services.payment_status import (
    AttemptStatusView,
    OrderStatusView,
    PaymentStatusAccessDenied,
    PaymentStatusNotFound,
    PaymentStatusUnavailable,
    read_payment_attempt,
    read_payment_order,
)


router = APIRouter(
    prefix="/api/v1/merchant",
    tags=["Merchant API"],
)


# Stable, documented error codes. An integrator branches on these;
# the prose beside them may be improved at any time.
CODES = {
    "order_not_found": "No payment order with that identifier.",
    "checkout_not_found": (
        "No checkout session with that identifier."
    ),
    "payment_not_found": "No payment with that identifier.",
    "order_reference_taken": (
        "This merchant_order_reference is already used by "
        "another order."
    ),
    "idempotency_key_reused": (
        "This Idempotency-Key was used for a different request."
    ),
    "order_not_payable": (
        "This order cannot take a checkout session."
    ),
    "invalid_request": "The request was rejected.",
    "unavailable": "The service is temporarily unavailable.",
    # Refunds. Phase 7G.17.
    "refund_not_found": "No refund with that identifier.",
    "attempt_not_refundable": (
        "This payment cannot be refunded. Only a succeeded "
        "payment can be, and only while some of it remains "
        "unrefunded."
    ),
    "currency_mismatch": (
        "The refund currency must match the payment currency."
    ),
    "amount_not_positive": (
        "A refund amount must be greater than zero."
    ),
    "amount_below_minimum": (
        "A refund must be at least 100 minor units, unless it "
        "is for the whole remaining balance."
    ),
    "amount_exceeds_refundable": (
        "This refund would exceed the amount still refundable "
        "on this payment. See refundable_minor_units."
    ),
    "refund_limit_reached": (
        "This payment has reached the maximum number of "
        "refunds."
    ),
    "refund_in_progress": (
        "Another refund for this payment is still in flight. "
        "Retry with the same Idempotency-Key once it settles."
    ),
    "refund_balance_moved": (
        "Another refund changed this payment's refundable "
        "balance. Re-read the payment and try again."
    ),
    "refund_requires_reconciliation": (
        "This refund's outcome is unknown and the amount is "
        "held deliberately. Retrying with this key will not "
        "make it again; it will be reconciled."
    ),
    "refund_unresolved": (
        "The provider did not confirm this refund. It may or "
        "may not have been made; the balance is held and the "
        "refund will be reconciled. Do not retry with a new key."
    ),
    "reason_not_recognised": (
        "The refund reason is not one this platform accepts. "
        "Use one of the documented values."
    ),
    # Phase 7G.18, gap G29. One fixed message, carrying no
    # ceiling, no window and no count, and never naming which
    # bucket was hit: the limits are the shape of the control.
    # The wait is in the Retry-After header, which is the place
    # a client should read it from.
    #
    # Phase 7G.19 generalised the wording. It previously said
    # "Too many refund requests", which became wrong when order
    # creation and checkout creation started using the same code.
    # The code itself is unchanged, so an integrator branching on
    # `code` is unaffected; only the prose moved, which this
    # dictionary's own header says may happen at any time.
    "rate_limited": (
        "Too many requests. Retry after the interval in the "
        "Retry-After header."
    ),
    # Phase 7G.19. An active checkout session already exists on
    # this order and the caller did not ask to replace it.
    #
    # The message names the remedy because the remedy is safe to
    # name: it tells the caller how to do deliberately what it
    # must no longer do by accident.
    "checkout_session_active": (
        "This order already has an active checkout session. "
        "Resend with replace_active_session set to true to "
        "cancel it and issue a new link, or let it expire."
    ),
    # Phase 7G.20, gap G31. A verified provider event names a
    # state that contradicts this refund's own recorded state.
    "refund_event_conflict": (
        "A verified provider event conflicts with this refund's "
        "recorded state. No change was made; this needs a look "
        "rather than a retry."
    ),
}


def _fail(
    code: str,
    http_status: int,
    *,
    retry_after: int | None = None,
) -> HTTPException:
    headers = {"Cache-Control": "no-store"}

    if retry_after is not None:
        # MDN documents two forms for this header, an HTTP-date
        # and a non-negative delay in seconds. The integer form
        # is used, and never zero: MDN does not define what a
        # client should do with 0, and a caller that honours the
        # value must actually have capacity when it returns.
        headers["Retry-After"] = str(max(1, int(retry_after)))

    return HTTPException(
        status_code=http_status,
        detail={"code": code, "message": CODES[code]},
        headers=headers,
    )


def _guard_merchant_read(
    db: Session, principal: MerchantApiPrincipal
) -> None:
    """Tier-one guard shared by every unthrottled merchant-API read.

    One pair of buckets across all six routes it guards, so moving
    between them cannot multiply a caller's effective ceiling. See
    ``app/services/surface_throttle.py``.
    """

    try:
        enforce_merchant_read_limits(
            db,
            organization_id=principal.organization_id,
            actor_subject=principal.key_identifier,
        )

    except RequestRateLimited as limited:
        db.rollback()

        raise _fail(
            "rate_limited",
            status.HTTP_429_TOO_MANY_REQUESTS,
            retry_after=limited.retry_after_seconds,
        ) from None

    except RequestThrottleUnavailable:
        db.rollback()

        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None


def _record_order_denial(db, organization_id) -> None:
    """Count one refused order request, then commit it.

    Separate from the service's own transaction handling because
    the refusal path has already rolled back: the counter row
    must be written and committed on its own, or it would be
    discarded with the request it is meant to count.

    Swallows its own failure. The request is already being
    refused, and turning a counter write into a second, different
    failure would replace a precise refusal with a vague one.
    """

    try:
        record_order_denial(db, organization_id=organization_id)
        db.commit()
    except Exception:
        db.rollback()


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


def _checkout_url(request: Request, token: str) -> str:
    """The absolute URL a merchant redirects a payer to.

    Built from the request's own origin rather than a configured
    base, so a deployment behind a different host does not need a
    second place to keep its public name. The token is in the path
    because it is the authority; the response carrying it is
    ``no-store`` and the merchant is told, in the reference, that
    it is a secret shown once.
    """

    return str(request.base_url).rstrip("/") + f"/checkout/{token}"


# ---------------------------------------------------------------
# Request models. Note what is absent; see the module docstring.
# ---------------------------------------------------------------


class CreateOrderRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    merchant_order_reference: str = Field(
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
        description=(
            "Your own identifier for this order. Unique within "
            "your organization."
        ),
    )

    amount_minor_units: int = Field(
        strict=True,
        gt=0,
        le=MAX_MINOR_UNITS,
        description=(
            "The amount in the currency's smallest unit. "
            "249900 is INR 2,499.00."
        ),
    )

    currency: str = Field(
        min_length=3,
        max_length=3,
        pattern=r"^[A-Z]{3}$",
    )


class CreateCheckoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    # `strict=False` on this field only, and it is load-bearing.
    #
    # The model is `strict=True`, which is what stops
    # `"249900"` or `249900.0` being coerced into an amount. But
    # under strict validation a `UUID` field demands an actual
    # `uuid.UUID` instance, and JSON has no such thing -- so the
    # endpoint refused every real request with "Input should be
    # an instance of UUID" and was unusable by any HTTP client.
    #
    # Relaxing this one field accepts the canonical string form
    # and still parses it to a `UUID`: a malformed identifier is
    # refused, and every other field keeps full strictness. A
    # test in `tests/test_merchant_api.py` posts a JSON string
    # through the real model, because this defect is invisible to
    # any test that constructs the model in Python.
    order_id: uuid.UUID = Field(
        strict=False,
        description="The payment order this checkout is for.",
    )

    lifetime_minutes: int = Field(
        default=DEFAULT_LIFETIME_MINUTES,
        strict=True,
        ge=MIN_LIFETIME_MINUTES,
        le=MAX_LIFETIME_MINUTES,
    )

    return_url: str | None = Field(
        default=None,
        max_length=MAX_RETURN_URL_CHARS,
        description=(
            "Where the payer is offered a link back to after "
            "paying. HTTPS only. Rendered as a button the payer "
            "presses, never as an automatic redirect."
        ),
    )

    replace_active_session: bool = Field(
        default=False,
        strict=True,
        description=(
            "Whether to cancel an active checkout session on "
            "this order and issue a new link. Defaults to "
            "false, in which case an active session causes a "
            "409 checkout_session_active and the payer's "
            "existing link keeps working. Cancelling a live "
            "link is destructive to a payment in progress, so "
            "it has to be asked for."
        ),
    )


# ---------------------------------------------------------------
# Response models.
# ---------------------------------------------------------------


class OrderResponse(BaseModel):
    id: uuid.UUID
    merchant_order_reference: str
    amount_minor_units: int
    currency: str
    status: str
    created_at: str


class CreateOrderResponse(OrderResponse):
    replayed: bool


class TransitionResponse(BaseModel):
    from_status: str
    to_status: str
    trigger: str
    reason: str
    occurred_at: str


class PaymentResponse(BaseModel):
    id: uuid.UUID
    order_id: uuid.UUID
    attempt_number: int
    amount_minor_units: int
    currency: str
    provider_payment_id: str | None
    status: str
    created_at: str
    transitions: list[TransitionResponse]


class OrderDetailResponse(OrderResponse):
    derived_status: str
    payments: list[PaymentResponse]


class CheckoutResponse(BaseModel):
    """A created checkout session.

    ``checkout_url`` is present **only** on the response that
    created the session. It contains the session token, which is
    never stored in a retrievable form and never returned again;
    a test asserts the retrieval route's model has no such field.

    **Phase 7G.19.** It is therefore ``null`` on an idempotent
    replay, together with ``replayed: true``. That is not a
    degraded response, it is the only honest one: the token's one
    copy went to the request that created the session, and the
    alternative -- storing a working bearer token so it could be
    handed back -- is what this schema refuses to do.
    """

    id: uuid.UUID
    order_id: uuid.UUID
    status: str
    checkout_url: str | None
    expires_at: str
    created_at: str
    return_url: str | None
    #: True when this response describes a session an earlier
    #: request created, resolved through the Idempotency-Key.
    #: Nothing was written and no payer's link was invalidated.
    replayed: bool = False
    #: True when an active session was cancelled to make room
    #: for this one, which happens only when the caller asked.
    replaced_active_session: bool = False


class CheckoutDetailResponse(BaseModel):
    id: uuid.UUID
    order_id: uuid.UUID
    status: str
    expired: bool
    created_at: str
    expires_at: str
    completed_at: str | None
    payment_id: uuid.UUID | None
    created_via: str
    return_url: str | None


class RefundRequest(BaseModel):
    """The body of a refund request. Note what is absent.

    No `payment_id`: the payment is named in the PATH, because a
    refund is a subresource of the payment it reverses. That is
    better REST shape AND it keeps
    `test_no_merchant_api_request_model_accepts_a_financial_fact`
    true -- no request model in this module names a payment, an
    attempt, a provider reference or a status. A caller that
    could state a status could state success.

    `amount_minor_units` IS here, and that is not an exception:
    a refund amount is a new instruction, not a restatement of
    something the ledger already holds. `CreateOrderRequest`
    states an amount for the same reason.
    """

    model_config = ConfigDict(extra="forbid", strict=True)

    amount_minor_units: int = Field(
        gt=0,
        le=10_000_000_000,
        description=(
            "How much to refund, in the payment's own minor "
            "units. Must not exceed refundable_minor_units."
        ),
    )

    currency: str = Field(
        min_length=3,
        max_length=3,
        pattern=r"^[A-Z]{3}$",
        description=(
            "Must equal the payment's currency. Stated rather "
            "than inferred so a mismatch is an error instead of "
            "a silent conversion."
        ),
    )

    # A closed vocabulary, so pydantic refuses an unknown value
    # with 422 before any database work and before the provider
    # is called. It is NOT merely documentation: `payment_refunds`
    # holds CHECK (reason IN (...)), and until Phase 7G.17A that
    # CHECK was the only thing enforcing it -- reached in phase
    # three, after the reservation had committed and after the
    # provider had been asked to move money. The vocabulary is
    # spelled once, in policy, and unpacked here so the edge and
    # the ledger cannot drift apart.
    reason: Literal[*REFUND_REASON_VALUES] = Field(
        description=(
            "Why you are refunding. One of: "
            "requested_by_customer, duplicate, fraudulent, "
            "order_cancelled, service_not_delivered, other. "
            "Free text is refused."
        ),
    )


class RefundResponse(BaseModel):
    id: uuid.UUID
    payment_id: uuid.UUID
    order_id: uuid.UUID
    status: str = Field(
        description="pending, succeeded or failed."
    )
    amount_minor_units: int
    currency: str
    reason: str
    failure_code: str | None = Field(
        default=None,
        description="Set only when status is failed.",
    )
    provider_refund_id: str | None = Field(
        default=None,
        description=(
            "The provider's own reference, once it has one. "
            "Null on a refund the provider refused outright."
        ),
    )
    refunded_minor_units: int = Field(
        description=(
            "The payment's total refunded or in flight, after "
            "this refund."
        )
    )
    refundable_minor_units: int = Field(
        description="What is still refundable on this payment."
    )
    refund_posture: str = Field(
        description="none, partial or full."
    )
    created_at: datetime
    completed_at: datetime | None = None


class RefundSynchronizationResponse(BaseModel):
    id: uuid.UUID
    status: str = Field(
        description="pending, succeeded or failed, after applying "
        "any verified provider events naming this refund."
    )
    provider_refund_id: str | None
    events_applied: int = Field(
        description=(
            "How many verified events moved this refund's state. "
            "0 means nothing new had arrived, not that the call "
            "failed."
        )
    )


class AccountResponse(BaseModel):
    """Who the presented key belongs to.

    The first call an integrator makes, because it answers "is my
    key working and which account is it for" in one request
    without creating anything.
    """

    organization_id: uuid.UUID
    environment: str
    key_identifier: str
    granted_scopes: list[str]


# ---------------------------------------------------------------
# Serialization.
# ---------------------------------------------------------------


def _payment(view: AttemptStatusView) -> PaymentResponse:
    return PaymentResponse(
        id=view.attempt_id,
        order_id=view.order_id,
        attempt_number=view.attempt_number,
        amount_minor_units=view.amount.minor_units,
        currency=view.amount.currency,
        provider_payment_id=view.provider_payment_id,
        status=view.state.value,
        created_at=view.created_at.isoformat(),
        transitions=[
            TransitionResponse(
                from_status=item.from_state.value,
                to_status=item.to_state.value,
                trigger=item.trigger,
                reason=item.reason,
                occurred_at=item.occurred_at.isoformat(),
            )
            for item in view.transitions
        ],
    )


def _order_detail(view: OrderStatusView) -> OrderDetailResponse:
    return OrderDetailResponse(
        id=view.order_id,
        merchant_order_reference=view.merchant_order_reference,
        amount_minor_units=view.amount.minor_units,
        currency=view.amount.currency,
        status=view.status,
        derived_status=view.derived_state.value,
        created_at=view.created_at.isoformat(),
        payments=[_payment(item) for item in view.attempts],
    )


# ---------------------------------------------------------------
# Routes.
# ---------------------------------------------------------------


@router.get(
    "/account",
    response_model=AccountResponse,
    summary="Confirm which account a key belongs to",
)
def read_account_api(
    response: Response,
    principal: MerchantApiPrincipal = Depends(
        require_api_scope("organizations.read")
    ),
    db: Session = Depends(get_db),
) -> AccountResponse:
    """Echo the authenticated principal. Creates nothing.

    The session is committed rather than rolled back because
    authentication records a coarse usage sample, and a merchant
    looking at "last used" in their dashboard should see the
    effect of a successful call.
    """

    _no_store(response)

    _guard_merchant_read(db, principal)

    db.commit()

    return AccountResponse(
        organization_id=principal.organization_id,
        environment=principal.environment,
        key_identifier=principal.key_identifier,
        granted_scopes=sorted(principal.granted_scopes),
    )


@router.post(
    "/payment-orders",
    response_model=CreateOrderResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a payment order",
    responses={
        status.HTTP_200_OK: {
            "model": CreateOrderResponse,
            "description": "Idempotent replay of an earlier call",
        },
        status.HTTP_409_CONFLICT: {
            "description": "Reference or idempotency key conflict"
        },
    },
)
def create_order_api(
    payload: CreateOrderRequest,
    response: Response,
    idempotency_key: str = Header(
        ...,
        alias="Idempotency-Key",
        min_length=10,
        max_length=128,
        pattern=r"^[A-Za-z0-9_-]{10,128}$",
        description=(
            "Required. Retrying with the same key and the same "
            "body returns the original order instead of creating "
            "a second one."
        ),
    ),
    principal: MerchantApiPrincipal = Depends(
        require_api_scope("payments.create")
    ),
    db: Session = Depends(get_db),
) -> CreateOrderResponse:
    """Create one order, idempotently.

    The organization is the credential's own; there is no way to
    name another one.
    """

    _no_store(response)

    try:
        command = CreatePaymentCommand(
            organization_id=principal.organization_id,
            order_reference=payload.merchant_order_reference,
            amount=Money(
                minor_units=payload.amount_minor_units,
                currency=payload.currency,
            ),
            idempotency_key=idempotency_key,
        )

    except (TypeError, ValueError):
        # The request model already enforces every shape this
        # could reject, so reaching here means the two
        # validations disagree. Reported as a client error
        # rather than a 500, because the caller can still see
        # which field it was from the model's own constraints.
        raise _fail(
            "invalid_request",
            status.HTTP_422_UNPROCESSABLE_CONTENT,
        ) from None

    # Phase 7G.19, gap G29. Enforced here, which is AFTER
    # authentication and authorization -- `require_api_scope` has
    # already run as a dependency -- and BEFORE the idempotent
    # replay lookup inside the service.
    #
    # After authorization, because a limiter keyed on an
    # organization the caller has not proved it may act for would
    # itself be a tenant-isolation hole: a caller could burn a
    # known merchant's quota and deny them order creation.
    #
    # Before the replay lookup, so an idempotent replay consumes
    # capacity. A limiter after that lookup is trivially
    # bypassed: one valid key plus one completed order would buy
    # unlimited requests.
    #
    # `enforce_order_create_limits` COMMITS, so no tenant binding
    # survives it. That is safe here because
    # `create_payment_order_idempotent` binds the tenant itself.
    try:
        enforce_order_create_limits(
            db,
            organization_id=principal.organization_id,
            actor_subject=principal.key_identifier,
        )

    except RequestRateLimited as limited:
        db.rollback()

        raise _fail(
            "rate_limited",
            status.HTTP_429_TOO_MANY_REQUESTS,
            retry_after=limited.retry_after_seconds,
        ) from None

    except RequestThrottleUnavailable:
        db.rollback()

        # Fail closed. The limiter and the order table share one
        # PostgreSQL instance, so a limiter that cannot write is
        # a database that cannot take the order either: failing
        # open would buy nothing. See
        # app/services/surface_throttle.py.
        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    try:
        result = create_payment_order_idempotent(
            db,
            principal=principal,
            command=command,
        )

        # Read back the server-assigned creation time, in the
        # same transaction, so the create and read responses
        # carry the same fields. `CreatedPaymentOrder` does not
        # include it, and a response that omitted it on create
        # and included it on read would be a contract an
        # integrator has to special-case.
        created_at = db.scalar(
            select(PaymentOrder.created_at).where(
                PaymentOrder.organization_id
                == principal.organization_id,
                PaymentOrder.id == result.order.id,
            )
        )

        db.commit()

    except PaymentOrderAccessDenied:
        db.rollback()

        # The key authenticated and carries payments.create, so
        # reaching here means the organization is no longer
        # active. Reported as unavailable rather than as a
        # permission problem, which it is not.
        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except PaymentOrderReferenceConflict:
        db.rollback()

        # Counted against the probing bucket. A caller
        # discovering which merchant references are already taken
        # does so through this 409, and nothing else about the
        # response differs from a legitimate collision -- so the
        # bound is on the RATE of refusals rather than on what
        # they reveal.
        _record_order_denial(db, principal.organization_id)

        raise _fail(
            "order_reference_taken",
            status.HTTP_409_CONFLICT,
        ) from None

    except PaymentIdempotencyKeyConflict:
        db.rollback()

        raise _fail(
            "idempotency_key_reused",
            status.HTTP_409_CONFLICT,
        ) from None

    except PaymentIdempotencyStateUnavailable:
        db.rollback()

        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="payment_order"
        )

        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except Exception:
        db.rollback()
        raise

    if result.replayed:
        response.status_code = status.HTTP_200_OK

    return CreateOrderResponse(
        id=result.order.id,
        merchant_order_reference=(
            result.order.merchant_order_reference
        ),
        amount_minor_units=result.order.amount.minor_units,
        currency=result.order.amount.currency,
        status=result.order.status,
        created_at=(
            created_at.isoformat()
            if created_at is not None
            else ""
        ),
        replayed=result.replayed,
    )


@router.get(
    "/payment-orders/{order_id}",
    response_model=OrderDetailResponse,
    summary="Read an order with every payment made against it",
    responses={
        status.HTTP_404_NOT_FOUND: {
            "description": "No such order in this account"
        },
    },
)
def read_order_api(
    order_id: uuid.UUID,
    response: Response,
    principal: MerchantApiPrincipal = Depends(
        require_api_scope("payments.read")
    ),
    db: Session = Depends(get_db),
) -> OrderDetailResponse:
    """The authoritative answer to "was this order paid".

    Both the stored ``status`` and the ``derived_status``
    computed from the payments are returned. If they ever
    disagree, an integrator should be able to see that rather
    than have one silently preferred.
    """

    _no_store(response)

    _guard_merchant_read(db, principal)

    try:
        view = read_payment_order(
            db,
            principal=principal,
            organization_id=principal.organization_id,
            order_id=order_id,
        )

        db.commit()

    except (
        PaymentStatusAccessDenied,
        PaymentStatusNotFound,
    ):
        db.rollback()

        raise _fail(
            "order_not_found",
            status.HTTP_404_NOT_FOUND,
        ) from None

    except PaymentStatusUnavailable:
        db.rollback()

        metrics.INTERNAL_ERRORS.increment(
            component="payment_order"
        )

        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="payment_order"
        )

        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except Exception:
        db.rollback()
        raise

    return _order_detail(view)


@router.get(
    "/payments/{payment_id}",
    response_model=PaymentResponse,
    summary="Read one payment with its history",
    responses={
        status.HTTP_404_NOT_FOUND: {
            "description": "No such payment in this account"
        },
    },
)
def read_payment_api(
    payment_id: uuid.UUID,
    response: Response,
    principal: MerchantApiPrincipal = Depends(
        require_api_scope("payments.read")
    ),
    db: Session = Depends(get_db),
) -> PaymentResponse:
    """One payment attempt and every transition it has made.

    ``transitions`` carries ``trigger``, which says where each
    state change came from: ``provider_fetch`` for a synchronous
    provider answer, ``provider_event`` for a verified webhook.
    An integrator reconciling a dispute needs that provenance,
    not just the final state.
    """

    _no_store(response)

    _guard_merchant_read(db, principal)

    try:
        view = read_payment_attempt(
            db,
            principal=principal,
            organization_id=principal.organization_id,
            attempt_id=payment_id,
        )

        db.commit()

    except (
        PaymentStatusAccessDenied,
        PaymentStatusNotFound,
    ):
        db.rollback()

        raise _fail(
            "payment_not_found",
            status.HTTP_404_NOT_FOUND,
        ) from None

    except PaymentStatusUnavailable:
        db.rollback()

        metrics.INTERNAL_ERRORS.increment(
            component="payment_attempt"
        )

        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="payment_attempt"
        )

        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except Exception:
        db.rollback()
        raise

    return _payment(view)


@router.post(
    "/checkout-sessions",
    response_model=CheckoutResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a hosted checkout session",
    responses={
        status.HTTP_404_NOT_FOUND: {
            "description": "No such order in this account"
        },
        status.HTTP_409_CONFLICT: {
            "description": "The order cannot take a checkout"
        },
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "description": "The return URL was rejected"
        },
    },
)
def create_checkout_api(
    payload: CreateCheckoutRequest,
    request: Request,
    response: Response,
    idempotency_key: str | None = Header(
        default=None,
        alias="Idempotency-Key",
        min_length=10,
        max_length=128,
        pattern=r"^[A-Za-z0-9_-]{10,128}$",
        description=(
            "Optional. Retrying with the same key and the same "
            "body returns the original session instead of "
            "creating a second one. The replay carries no "
            "checkout_url: the token is shown once and only its "
            "digest is stored."
        ),
    ),
    principal: MerchantApiPrincipal = Depends(
        require_api_scope("payments.create")
    ),
    db: Session = Depends(get_db),
) -> CheckoutResponse:
    """Mint a checkout URL and return it exactly once.

    **Changed in Phase 7G.19.** An order that already has an
    ACTIVE session now causes ``409 checkout_session_active``
    unless ``replace_active_session`` is true. It previously
    cancelled that session silently, which meant one request
    could invalidate a checkout URL a payer was looking at.
    Replacement still does exactly what it did; it has to be
    asked for. An expired-but-open session is still cleared
    without asking, because that link had already stopped
    working.

    ``checkout_url`` contains the session token. It is returned
    here and never again, because only its SHA-256 is stored --
    which is also why an idempotent replay returns the session
    without a URL.
    """

    _no_store(response)

    # Phase 7G.19, gap G29. After authorization, before the
    # replay lookup and before any write. See
    # `create_order_api` for why that ordering, and
    # app/services/surface_throttle.py for the per-order ceiling,
    # which is the tightest in the system because this endpoint
    # is the one that can invalidate a payer's link.
    try:
        enforce_checkout_create_limits(
            db,
            organization_id=principal.organization_id,
            actor_subject=principal.key_identifier,
            order_id=payload.order_id,
        )

    except RequestRateLimited as limited:
        db.rollback()

        raise _fail(
            "rate_limited",
            status.HTTP_429_TOO_MANY_REQUESTS,
            retry_after=limited.retry_after_seconds,
        ) from None

    except RequestThrottleUnavailable:
        db.rollback()

        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    try:
        issued = create_checkout_session(
            db,
            principal=principal,
            organization_id=principal.organization_id,
            order_id=payload.order_id,
            lifetime_minutes=payload.lifetime_minutes,
            return_url=payload.return_url,
            replace_active_session=payload.replace_active_session,
            idempotency_key=idempotency_key,
        )

        # A replay carries no token, so there is no URL to build.
        # The response field is optional for exactly this case.
        url = (
            None
            if issued.token is None
            else _checkout_url(request, issued.token)
        )

        db.commit()

    except (CheckoutAccessDenied, CheckoutNotFound):
        db.rollback()

        metrics.CHECKOUT_SESSIONS.increment(
            path="api",
            outcome="denied",
        )

        raise _fail(
            "order_not_found",
            status.HTTP_404_NOT_FOUND,
        ) from None

    except CheckoutOrderUnavailable:
        db.rollback()

        metrics.CHECKOUT_SESSIONS.increment(
            path="api",
            outcome="order_unavailable",
        )

        raise _fail(
            "order_not_payable",
            status.HTTP_409_CONFLICT,
        ) from None

    except CheckoutSessionActive:
        # Phase 7G.19. The payer's existing link is UNTOUCHED.
        #
        # COMMITTED, not rolled back, and this is the one refusal
        # path in this module that commits. The service records
        # the denial in the audit trail and then raises, having
        # written nothing else -- no session, no supersede. A
        # rollback here would discard that audit row, and the
        # product owner required this intent to be auditable, so
        # the row is the deliverable. The commit therefore
        # persists exactly one audit event and no state change.
        db.commit()

        metrics.CHECKOUT_SESSIONS.increment(
            path="api",
            outcome="order_unavailable",
        )

        raise _fail(
            "checkout_session_active",
            status.HTTP_409_CONFLICT,
        ) from None

    except CheckoutIdempotencyConflict:
        db.rollback()

        metrics.CHECKOUT_SESSIONS.increment(
            path="api",
            outcome="denied",
        )

        raise _fail(
            "idempotency_key_reused",
            status.HTTP_409_CONFLICT,
        ) from None

    except CheckoutRejected as rejection:
        db.rollback()

        metrics.CHECKOUT_SESSIONS.increment(
            path="api",
            outcome="rejected",
        )

        # The one place a message from a service reaches a
        # caller, and it is safe: these are the merchant's own
        # inputs, so naming the problem helps them integrate and
        # tells an attacker nothing they did not send. The
        # messages are written in `checkout_policy` for exactly
        # this audience.
        raise HTTPException(
            status_code=(
                status.HTTP_422_UNPROCESSABLE_CONTENT
            ),
            detail={
                "code": "invalid_request",
                "message": str(rejection),
            },
            headers={"Cache-Control": "no-store"},
        ) from None

    except CheckoutUnavailable:
        db.rollback()

        metrics.CHECKOUT_SESSIONS.increment(
            path="api",
            outcome="unavailable",
        )

        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except (CheckoutServiceError, SQLAlchemyError):
        db.rollback()

        metrics.CHECKOUT_SESSIONS.increment(
            path="api",
            outcome="error",
        )

        metrics.DATABASE_FAILURES.increment(
            operation="checkout_session"
        )

        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except Exception:
        db.rollback()
        raise

    metrics.CHECKOUT_SESSIONS.increment(
        path="api",
        outcome="created",
    )

    if issued.replayed:
        # A replay created nothing, so 200 rather than 201. The
        # order-creation endpoint already uses this convention
        # for the same reason.
        response.status_code = status.HTTP_200_OK

    return CheckoutResponse(
        id=issued.id,
        order_id=issued.order_id,
        status=issued.status,
        checkout_url=url,
        expires_at=issued.expires_at.isoformat(),
        created_at=issued.created_at.isoformat(),
        return_url=issued.return_url,
        replayed=issued.replayed,
        replaced_active_session=issued.replaced_active,
    )


@router.get(
    "/checkout-sessions/{session_id}",
    response_model=CheckoutDetailResponse,
    summary="Read a checkout session",
    responses={
        status.HTTP_404_NOT_FOUND: {
            "description": "No such session in this account"
        },
    },
)
def read_checkout_api(
    session_id: uuid.UUID,
    response: Response,
    principal: MerchantApiPrincipal = Depends(
        require_api_scope("payments.read")
    ),
    db: Session = Depends(get_db),
) -> CheckoutDetailResponse:
    """A session's state, with no URL and no token.

    Deliberately asymmetric with creation: the token exists only
    in the creating response. A retrieval that returned it would
    make every read of this endpoint equivalent to holding the
    payment authority, and the stored digest cannot produce it
    anyway.
    """

    _no_store(response)

    _guard_merchant_read(db, principal)

    try:
        summary = read_checkout_session(
            db,
            principal=principal,
            organization_id=principal.organization_id,
            session_id=session_id,
        )

        db.commit()

    except (CheckoutAccessDenied, CheckoutNotFound):
        db.rollback()

        raise _fail(
            "checkout_not_found",
            status.HTTP_404_NOT_FOUND,
        ) from None

    except CheckoutUnavailable:
        db.rollback()

        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="checkout_session"
        )

        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except Exception:
        db.rollback()
        raise

    return CheckoutDetailResponse(
        id=summary.id,
        order_id=summary.order_id,
        status=summary.status,
        expired=summary.expired,
        created_at=summary.created_at.isoformat(),
        expires_at=summary.expires_at.isoformat(),
        completed_at=(
            summary.completed_at.isoformat()
            if summary.completed_at is not None
            else None
        ),
        payment_id=summary.attempt_id,
        created_via=summary.created_via,
        return_url=summary.return_url,
    )


def _refund_response(
    receipt,
    *,
    reason: str,
    created_at,
    completed_at,
) -> RefundResponse:
    return RefundResponse(
        id=receipt.refund_id,
        payment_id=receipt.attempt_id,
        order_id=receipt.order_id,
        status=receipt.status,
        amount_minor_units=receipt.amount_minor_units,
        currency=receipt.currency,
        reason=reason,
        failure_code=receipt.failure_code,
        provider_refund_id=receipt.provider_refund_id,
        refunded_minor_units=receipt.refunded_minor_units,
        refundable_minor_units=receipt.refundable_minor_units,
        refund_posture=receipt.posture.value,
        created_at=created_at,
        completed_at=completed_at,
    )


@router.post(
    "/payments/{payment_id}/refunds",
    response_model=RefundResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Refund part or all of a payment",
    responses={
        status.HTTP_200_OK: {
            "model": RefundResponse,
            "description": "Idempotent replay of an earlier call",
        },
        status.HTTP_409_CONFLICT: {
            "description": (
                "Not refundable, over the balance, a key reused "
                "for a different request, or another refund in "
                "flight"
            )
        },
        status.HTTP_429_TOO_MANY_REQUESTS: {
            "description": (
                "Too many refund requests. No balance was "
                "reserved and no provider was called. See the "
                "Retry-After header."
            )
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "description": (
                "Refunds are not enabled, the rate limiter "
                "could not decide, or the provider outcome is "
                "unknown and is being held"
            )
        },
    },
)
def create_refund_api(
    payment_id: uuid.UUID,
    payload: RefundRequest,
    response: Response,
    idempotency_key: str = Header(
        ...,
        alias="Idempotency-Key",
        min_length=10,
        max_length=128,
        pattern=r"^[A-Za-z0-9_-]{10,128}$",
        description=(
            "Required. Retrying with the same key and the same "
            "body returns the original refund instead of making "
            "a second one. A key reused with a DIFFERENT body is "
            "a conflict, not a replay."
        ),
    ),
    principal: MerchantApiPrincipal = Depends(
        require_api_scope("refunds.request")
    ),
    db: Session = Depends(get_db),
) -> RefundResponse:
    """Refund a captured payment, idempotently.

    The amount is stated by you and checked against the stored
    payment; the currency must match. The payment's refundable
    balance is reserved before the provider is asked, so two
    concurrent refunds cannot both spend the same money, and the
    reservation is released if the provider refuses.

    **On an unknown outcome this returns 503 and the balance
    stays held.** That is deliberate. The absence of a provider
    record is not proof that money did not move, so the refund is
    reconciled rather than retried. Do not resend with a new key:
    resending with the SAME key is safe and will return the
    original outcome once it is known.
    """

    _no_store(response)

    try:
        receipt = request_refund(
            db,
            principal=principal,
            organization_id=principal.organization_id,
            attempt_id=payment_id,
            amount_minor_units=payload.amount_minor_units,
            currency=payload.currency,
            reason=payload.reason,
            idempotency_key=idempotency_key,
        )

    except RefundRateLimited as limited:
        # Before the replay lookup, the reservation and the
        # provider call, so nothing was reserved and nothing was
        # asked of a provider. Which bucket was hit is in the
        # metric and the log, never in the response.
        raise _fail(
            "rate_limited",
            status.HTTP_429_TOO_MANY_REQUESTS,
            retry_after=limited.retry_after_seconds,
        ) from None

    except RefundsUnavailable:
        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except RefundUnresolved:
        raise _fail(
            "refund_unresolved",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except RefundRefused as refused:
        # The policy's own stable codes, published unchanged.
        raise _fail(
            refused.refusal.value,
            status.HTTP_409_CONFLICT,
        ) from None

    except RefundConflict as conflict:
        code = (
            conflict.code
            if conflict.code in CODES
            else "invalid_request"
        )

        raise _fail(
            code, status.HTTP_409_CONFLICT
        ) from None

    except SQLAlchemyError:
        db.rollback()
        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    if receipt.replayed:
        response.status_code = status.HTTP_200_OK

    # No read-back. `request_refund` commits, and `bind_tenant`
    # is scoped to the transaction, so a read here would run
    # with no tenant bound and row-level security would answer
    # nothing. The receipt carries everything this response
    # needs for that reason.
    return _refund_response(
        receipt,
        reason=payload.reason,
        created_at=receipt.created_at,
        completed_at=receipt.completed_at,
    )


@router.get(
    "/refunds/{refund_id}",
    response_model=RefundResponse,
    summary="Read one refund",
    responses={
        status.HTTP_404_NOT_FOUND: {
            "description": "No such refund in this account"
        },
    },
)
def read_refund_api(
    refund_id: uuid.UUID,
    response: Response,
    principal: MerchantApiPrincipal = Depends(
        require_api_scope("payments.read")
    ),
    db: Session = Depends(get_db),
) -> RefundResponse:
    """Read a refund this account made.

    A refund belonging to another account answers 404, not 403:
    a refusal must not confirm that an identifier exists.
    """

    _no_store(response)

    _guard_merchant_read(db, principal)

    # No `bind_tenant` here. A route binding a tenant context is
    # exactly what `test_only_the_approved_modules_bind_a_tenant
    # _context` exists to prevent: binding belongs to a service
    # that has established the tenant from server-side state, and
    # `read_refund` does it.
    row = read_refund(
        db,
        organization_id=principal.organization_id,
        refund_id=refund_id,
    )

    if row is None:
        raise _fail(
            "refund_not_found", status.HTTP_404_NOT_FOUND
        )

    captured = db.execute(
        select(PaymentAttempt.amount_minor_units,
               PaymentAttempt.refunded_minor_units).where(
            PaymentAttempt.organization_id
            == principal.organization_id,
            PaymentAttempt.id == row["attempt_id"],
        )
    ).one()

    return RefundResponse(
        id=row["id"],
        payment_id=row["attempt_id"],
        order_id=row["order_id"],
        status=row["status"],
        amount_minor_units=row["amount_minor_units"],
        currency=row["currency"],
        reason=row["reason"],
        failure_code=row["failure_code"],
        provider_refund_id=row["provider_refund_id"],
        refunded_minor_units=captured.refunded_minor_units,
        refundable_minor_units=refundable_balance(
            captured_minor_units=captured.amount_minor_units,
            refunded_minor_units=captured.refunded_minor_units,
        ),
        refund_posture=derive_refund_posture(
            captured_minor_units=captured.amount_minor_units,
            refunded_minor_units=captured.refunded_minor_units,
        ).value,
        created_at=row["created_at"],
        completed_at=row["completed_at"],
    )


@router.post(
    "/refunds/{refund_id}/synchronize",
    response_model=RefundSynchronizationResponse,
    summary="Apply verified refund events",
    responses={
        status.HTTP_404_NOT_FOUND: {
            "description": "No such refund in this account"
        },
        status.HTTP_409_CONFLICT: {
            "description": (
                "A verified provider event conflicts with the "
                "recorded refund state"
            )
        },
    },
)
def synchronize_refund_api(
    refund_id: uuid.UUID,
    response: Response,
    principal: MerchantApiPrincipal = Depends(
        require_api_scope("payments.read")
    ),
    db: Session = Depends(get_db),
) -> RefundSynchronizationResponse:
    """Apply verified provider events for one refund.

    The permission authorizes the request to look. The authority
    for every state change this performs is a durable, previously
    verified provider delivery -- the same contract
    `POST .../payment-attempts/{id}/synchronize` already
    publishes for payments.

    A refund belonging to another account answers 404, the same
    as `GET /refunds/{refund_id}`.
    """

    _no_store(response)

    _guard_merchant_read(db, principal)

    try:
        receipt = synchronize_refund(
            db,
            organization_id=principal.organization_id,
            refund_id=refund_id,
        )

        db.commit()

    except RefundEventProcessingNotEnabled:
        db.rollback()
        raise _fail(
            "unavailable",
            status.HTTP_503_SERVICE_UNAVAILABLE,
        ) from None

    except RefundEventNotFound:
        db.rollback()
        raise _fail(
            "refund_not_found", status.HTTP_404_NOT_FOUND
        ) from None

    except RefundEventConflict:
        db.rollback()
        raise _fail(
            "refund_event_conflict", status.HTTP_409_CONFLICT
        ) from None

    return RefundSynchronizationResponse(
        id=receipt.refund_id,
        status=receipt.status,
        provider_refund_id=receipt.provider_refund_id,
        events_applied=sum(
            1
            for item in receipt.events
            if item.disposition is RefundEventDisposition.APPLIED
        ),
    )
