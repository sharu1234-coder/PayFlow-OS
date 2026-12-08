"""Merchant-facing payment lifecycle API.

Phase 7G.15. Mounted only when the development environment and
the sandbox flag are both set, and every handler re-checks that
even so, because a router mounted by mistake must still refuse.

Four routes, one for each thing a merchant actually needs:

    POST   .../payment-orders/{order_id}/payments
           Initiate a payment against the tenant's provider.

    GET    .../payment-orders/{order_id}/payments
           The order with every attempt and its history.

    GET    .../payment-attempts/{attempt_id}
           One attempt with its history.

    POST   .../payment-attempts/{attempt_id}/synchronize
           Apply any verified provider events that name this
           attempt's reference.

What the request body may contain
---------------------------------

Nothing. There is no body on any of these routes, and that is
the point rather than an omission.

An amount, a currency, a provider code, a status or a provider
reference supplied by a caller would all be inputs to a
financial decision, and the rule this phase was given is that
none of them may be trusted. So the amount and currency come
from the stored order, the provider comes from the stored
provider account, the state comes from the provider or from a
verified event, and the reference comes from the provider
response. The only caller-supplied value anywhere here is the
``Idempotency-Key`` header, which names a request and decides
nothing.

A test asserts that no handler in this module declares a
Pydantic request body.

Why synchronize is a POST
-------------------------

It changes state, so it cannot be a GET: a read that moves a
payment would be reached by crawlers, prefetchers and retries.
It is idempotent all the same -- applying it twice does nothing
the second time -- so a caller may retry it freely.

Error shaping
-------------

An unknown order, an order in another tenant and an order the
actor may not read all return the same 404. Distinguishing them
would let a caller enumerate another tenant's identifiers by
comparing responses, which is the same reasoning the webhook
route applies to its single 401.

No handler returns an exception message, a database error or an
internal identifier. ``PaymentStatusUnavailable`` and its
siblings become a flat 503 or 500 with a fixed string.
"""

import uuid

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Response,
    status,
)
from pydantic import BaseModel
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.csrf_dependencies import require_authenticated_csrf
from app.api.dependencies import get_db
from app.api.organizations import (
    authorize_organization_action,
    require_user,
)
from app.core import metrics
from app.core.config import get_settings
from app.models import User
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
    AttemptStatusView,
    OrderStatusView,
    PaymentStatusAccessDenied,
    PaymentStatusNotFound,
    PaymentStatusUnavailable,
    read_payment_attempt,
    read_payment_order,
)
from app.services.provider_event_processing import (
    ProcessingAccessDenied,
    ProcessingAttemptNotFound,
    ProcessingConflict,
    ProcessingNotEnabled,
    ProcessingReceipt,
    synchronize_payment_attempt,
)
from app.services.surface_throttle import (
    RequestRateLimited,
    RequestThrottleUnavailable,
    enforce_session_payment_limits,
    enforce_session_read_limits,
    record_payment_decline,
)


router = APIRouter(
    prefix="/api/v1/organizations",
    tags=["Payments"],
)


class TransitionResponse(BaseModel):
    from_status: str
    to_status: str
    trigger: str
    reason: str
    occurred_at: str


class AttemptResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    order_id: uuid.UUID
    attempt_number: int
    amount_minor_units: int
    currency: str
    provider_code: str
    provider_payment_id: str | None
    status: str
    created_at: str
    transitions: list[TransitionResponse]


class OrderPaymentsResponse(BaseModel):
    order_id: uuid.UUID
    organization_id: uuid.UUID
    merchant_order_reference: str
    amount_minor_units: int
    currency: str
    status: str
    derived_status: str
    created_at: str
    attempts: list[AttemptResponse]


class InitiationResponse(BaseModel):
    """The result of one initiation.

    ``outcome`` is the field a caller should branch on.
    ``declined`` carries no attempt, because the provider
    refused and created nothing; it is not an error in this
    service, it is an answer from the provider.
    """

    outcome: str
    organization_id: uuid.UUID
    order_id: uuid.UUID
    provider_code: str
    attempt_id: uuid.UUID | None
    attempt_number: int | None
    provider_payment_id: str | None
    status: str | None
    order_status: str | None


class SynchronizationResponse(BaseModel):
    """What a refresh did.

    ``applied`` counts transitions this call performed, so a
    caller can tell "nothing had arrived yet" from "an event
    arrived and moved the payment".
    """

    organization_id: uuid.UUID
    attempt_id: uuid.UUID
    provider_payment_id: str | None
    status: str
    order_status: str | None
    events_considered: int
    applied: int
    changed: bool


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


def _require_development() -> None:
    """Refuse even if this router was mounted by mistake."""

    settings = get_settings()

    if (
        settings.app_env != "development"
        or settings.sandbox_payment_attempts_enabled is not True
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


def _require_identifier(*values: uuid.UUID) -> None:
    for value in values:
        if value.int == 0:
            raise HTTPException(
                status_code=(
                    status.HTTP_422_UNPROCESSABLE_CONTENT
                ),
                detail="Invalid payment identifier",
            )


def _record_payment_decline(
    db: Session, organization_id: uuid.UUID
) -> None:
    """Count one definite decline, then commit it.

    Phase 7G.25, card-testing resistance. Separate from the
    initiation's own transaction handling because that is already
    committed by the time this runs: the counter row must be
    written and committed on its own, the same reasoning
    `_record_order_denial` in `merchant_api.py` uses.

    Swallows its own failure. The payment outcome is already
    decided and already being returned to the caller.
    """

    try:
        record_payment_decline(db, organization_id=organization_id)
        db.commit()
    except Exception:
        db.rollback()


def _attempt_response(view: AttemptStatusView) -> AttemptResponse:
    return AttemptResponse(
        id=view.attempt_id,
        organization_id=view.organization_id,
        order_id=view.order_id,
        attempt_number=view.attempt_number,
        amount_minor_units=view.amount.minor_units,
        currency=view.amount.currency,
        provider_code=view.provider_code,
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


def _order_response(
    view: OrderStatusView,
) -> OrderPaymentsResponse:
    return OrderPaymentsResponse(
        order_id=view.order_id,
        organization_id=view.organization_id,
        merchant_order_reference=view.merchant_order_reference,
        amount_minor_units=view.amount.minor_units,
        currency=view.amount.currency,
        status=view.status,
        derived_status=view.derived_state.value,
        created_at=view.created_at.isoformat(),
        attempts=[
            _attempt_response(item) for item in view.attempts
        ],
    )


def _synchronization_response(
    receipt: ProcessingReceipt,
) -> SynchronizationResponse:
    return SynchronizationResponse(
        organization_id=receipt.organization_id,
        attempt_id=receipt.attempt_id,
        provider_payment_id=receipt.provider_payment_id,
        status=receipt.state.value,
        order_status=(
            receipt.order_state.value
            if receipt.order_state is not None
            else None
        ),
        events_considered=len(receipt.events),
        applied=sum(
            1
            for item in receipt.events
            if item.disposition.value == "applied"
        ),
        changed=receipt.changed,
    )


@router.post(
    "/{organization_id}/payment-orders/{order_id}/payments",
    response_model=InitiationResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        status.HTTP_200_OK: {
            "model": InitiationResponse,
            "description": "Original initiation replayed",
        },
        status.HTTP_402_PAYMENT_REQUIRED: {
            "description": "The provider declined the payment"
        },
        status.HTTP_404_NOT_FOUND: {
            "description": "Payment order not found"
        },
        status.HTTP_409_CONFLICT: {
            "description": "The order cannot accept a payment"
        },
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "description": "Initiation is unavailable"
        },
    },
)
def initiate_payment_api(
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
    response: Response,
    idempotency_key: str = Header(
        ...,
        alias="Idempotency-Key",
        min_length=10,
        max_length=128,
        pattern=r"^[A-Za-z0-9_-]{10,128}$",
    ),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
    csrf_verified: None = Depends(require_authenticated_csrf),
) -> InitiationResponse:
    """Initiate one payment against the tenant's provider.

    The service owns the transaction boundaries here, which is
    unusual and deliberate: it commits a reservation, calls the
    provider with no transaction open, and commits the outcome.
    So this handler does **not** commit, and rolls back on any
    exception to discard whatever phase was in flight.
    """

    _no_store(response)
    _require_development()
    _require_identifier(organization_id, order_id)

    # Phase 7G.25, gap G29. `initiate_provider_payment` proves
    # authorization itself, inside phase one, so there is no
    # separable pre-check exposed the way `create_payment_order_
    # api` has in `authorize_organization_action`. Checked here
    # anyway, with the SAME permission string
    # (`payment_initiation.INITIATE_PERMISSION`), reusing the
    # existing organization-RBAC check rather than a new one, so
    # the throttle below is never keyed on an organization this
    # caller has not already been shown to belong to -- the same
    # reasoning every other enforce call site in this system
    # follows. Folded into the same flat 404
    # `InitiationAccessDenied`/`InitiationOrderNotFound` already
    # produce below, so a caller cannot distinguish "no
    # permission" from "not found" by status code, preserving this
    # module's own documented error-shaping policy.
    try:
        authorize_organization_action(
            db,
            user.id,
            organization_id,
            "payments.create",
        )

    except HTTPException:
        db.rollback()

        metrics.PAYMENT_INITIATIONS.increment(outcome="denied")

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Payment order not found",
        ) from None

    try:
        enforce_session_payment_limits(
            db,
            organization_id=organization_id,
            actor_subject=str(user.id),
        )

    except RequestRateLimited as limited:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many payment initiations just now",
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
            detail="Payment initiation is unavailable",
        ) from None

    try:
        receipt = initiate_provider_payment(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
            order_id=order_id,
            idempotency_key=idempotency_key,
        )

    except (
        InitiationAccessDenied,
        InitiationOrderNotFound,
    ):
        db.rollback()

        metrics.PAYMENT_INITIATIONS.increment(outcome="denied")

        # One answer for "not yours" and "not there".
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Payment order not found",
        ) from None

    except InitiationConflict:
        db.rollback()

        metrics.PAYMENT_INITIATIONS.increment(outcome="conflict")

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Payment conflicts with this request",
        ) from None

    except InitiationRequiresReconciliation:
        db.rollback()

        # 409, not 503. A 503 invites a retry, and a retry is
        # the one thing that must not happen while a provider
        # outcome is unknown. The order stays blocked until an
        # operator resolves it.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "A provider outcome for this order is "
                "unresolved and needs operator review"
            ),
        ) from None

    except InitiationNotEnabled:
        db.rollback()

        metrics.PAYMENT_INITIATIONS.increment(
            outcome="not_enabled"
        )

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        ) from None

    except InitiationUnavailable:
        db.rollback()

        metrics.PAYMENT_INITIATIONS.increment(
            outcome="unavailable"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Payment initiation is unavailable",
        ) from None

    except InitiationStateUnavailable:
        db.rollback()

        metrics.PAYMENT_INITIATIONS.increment(outcome="error")
        metrics.INTERNAL_ERRORS.increment(
            component="payment_attempt"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Payment initiation is unavailable",
        ) from None

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="payment_attempt"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Payment storage is temporarily unavailable",
        ) from None

    except Exception:
        db.rollback()
        raise

    if receipt.outcome is InitiationOutcome.REPLAYED:
        response.status_code = status.HTTP_200_OK

    elif receipt.outcome is InitiationOutcome.DECLINED:
        response.status_code = status.HTTP_402_PAYMENT_REQUIRED

        _record_payment_decline(db, organization_id)

    return InitiationResponse(
        outcome=receipt.outcome.value,
        organization_id=receipt.organization_id,
        order_id=receipt.order_id,
        provider_code=receipt.provider_code,
        attempt_id=receipt.attempt_id,
        attempt_number=receipt.attempt_number,
        provider_payment_id=receipt.provider_payment_id,
        status=(
            receipt.state.value
            if receipt.state is not None
            else None
        ),
        order_status=(
            receipt.order_state.value
            if receipt.order_state is not None
            else None
        ),
    )


@router.post(
    "/{organization_id}/payment-attempts/"
    "{attempt_id}/synchronize",
    response_model=SynchronizationResponse,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "description": "Payment attempt not found"
        },
        status.HTTP_409_CONFLICT: {
            "description": "Verified events contradict state"
        },
    },
)
def synchronize_attempt_api(
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
    response: Response,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
    csrf_verified: None = Depends(require_authenticated_csrf),
) -> SynchronizationResponse:
    """Apply verified provider events for one attempt.

    The actor's permission authorizes the request to look. The
    authority for every transition this performs is a durable,
    previously verified provider delivery.
    """

    _no_store(response)
    _require_development()
    _require_identifier(organization_id, attempt_id)

    # Phase 7G.25, gap G29's "dashboard read protection" item.
    # `synchronize_payment_attempt` authorizes itself, inside its
    # own call, with no separable pre-check. Checked here with the
    # same permission (`provider_event_processing.
    # SYNCHRONIZE_PERMISSION`) so the shared read throttle below is
    # never keyed on an organization this caller has not already
    # been shown to belong to. Folded into this route's own flat
    # 404, the same reasoning `initiate_payment_api` uses.
    try:
        authorize_organization_action(
            db,
            user.id,
            organization_id,
            "payments.read",
        )

    except HTTPException:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Payment attempt not found",
        ) from None

    try:
        enforce_session_read_limits(
            db,
            organization_id=organization_id,
            actor_subject=str(user.id),
        )

    except RequestRateLimited as limited:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests just now",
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
            detail="Payment storage is temporarily unavailable",
        ) from None

    try:
        receipt = synchronize_payment_attempt(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
            attempt_id=attempt_id,
        )

        validated = _synchronization_response(receipt)

        db.commit()

    except (
        ProcessingAccessDenied,
        ProcessingAttemptNotFound,
    ):
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Payment attempt not found",
        ) from None

    except ProcessingConflict:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "A verified provider event conflicts with the "
                "recorded payment state"
            ),
        ) from None

    except ProcessingNotEnabled:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        ) from None

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="payment_transition"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Payment storage is temporarily unavailable",
        ) from None

    except Exception:
        db.rollback()
        raise

    return validated


@router.get(
    "/{organization_id}/payment-attempts/{attempt_id}",
    response_model=AttemptResponse,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "description": "Payment attempt not found"
        },
    },
)
def read_attempt_api(
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
    response: Response,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> AttemptResponse:
    """Read one attempt. No state change, no provider call."""

    _no_store(response)
    _require_development()
    _require_identifier(organization_id, attempt_id)

    # Phase 7G.25, gap G29's "dashboard read protection" item. See
    # `synchronize_attempt_api`'s own comment for why this pre-
    # check and the reasoning behind folding it into the same 404.
    try:
        authorize_organization_action(
            db,
            user.id,
            organization_id,
            "payments.read",
        )

        enforce_session_read_limits(
            db,
            organization_id=organization_id,
            actor_subject=str(user.id),
        )

        view = read_payment_attempt(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
            attempt_id=attempt_id,
        )

    except HTTPException:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Payment attempt not found",
        ) from None

    except (
        PaymentStatusAccessDenied,
        PaymentStatusNotFound,
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Payment attempt not found",
        ) from None

    except RequestRateLimited as limited:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests just now",
            headers={
                "Retry-After": str(
                    max(1, int(limited.retry_after_seconds))
                )
            },
        ) from None

    except (RequestThrottleUnavailable, PaymentStatusUnavailable):
        metrics.INTERNAL_ERRORS.increment(
            component="payment_attempt"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Payment status is temporarily unavailable",
        ) from None

    except SQLAlchemyError:
        metrics.DATABASE_FAILURES.increment(
            operation="payment_attempt"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Payment storage is temporarily unavailable",
        ) from None

    finally:
        # A read holds no locks past the response. The session
        # is per request, but an open read transaction would
        # keep a snapshot alive for the life of the pool entry.
        db.rollback()

    return _attempt_response(view)


@router.get(
    "/{organization_id}/payment-orders/{order_id}/payments",
    response_model=OrderPaymentsResponse,
    responses={
        status.HTTP_404_NOT_FOUND: {
            "description": "Payment order not found"
        },
    },
)
def read_order_payments_api(
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
    response: Response,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> OrderPaymentsResponse:
    """Read one order with every attempt and its history."""

    _no_store(response)
    _require_development()
    _require_identifier(organization_id, order_id)

    # Phase 7G.25, gap G29's "dashboard read protection" item. See
    # `synchronize_attempt_api`'s own comment for why this pre-
    # check and the reasoning behind folding it into the same 404.
    try:
        authorize_organization_action(
            db,
            user.id,
            organization_id,
            "payments.read",
        )

        enforce_session_read_limits(
            db,
            organization_id=organization_id,
            actor_subject=str(user.id),
        )

        view = read_payment_order(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
            order_id=order_id,
        )

    except HTTPException:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Payment order not found",
        ) from None

    except (
        PaymentStatusAccessDenied,
        PaymentStatusNotFound,
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Payment order not found",
        ) from None

    except RequestRateLimited as limited:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests just now",
            headers={
                "Retry-After": str(
                    max(1, int(limited.retry_after_seconds))
                )
            },
        ) from None

    except (RequestThrottleUnavailable, PaymentStatusUnavailable):
        metrics.INTERNAL_ERRORS.increment(
            component="payment_order"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Payment status is temporarily unavailable",
        ) from None

    except SQLAlchemyError:
        metrics.DATABASE_FAILURES.increment(
            operation="payment_order"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Payment storage is temporarily unavailable",
        ) from None

    finally:
        db.rollback()

    return _order_response(view)
