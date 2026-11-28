"""Tenant-authorized, provider-neutral payment-order creation.

This service performs validation and flushes one order into the caller's
SQLAlchemy transaction. The caller owns commit and rollback.

It does NOT process provider payments, reserve an idempotency key, expose
an API, or guarantee that a flushed record has been committed.
"""

import re
import uuid
from dataclasses import dataclass

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.payments import PaymentOrder
from app.payments.contracts import Money
from app.services.payment_principals import (
    MerchantUserPrincipal,
    PrincipalDenied,
    authorize_principal,
)
from app.core import metrics
from app.services import payment_audit
from app.models import payment_audit as audit_vocabulary


_REFERENCE_PATTERN = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z"
)

_ORDER_REFERENCE_CONSTRAINT = (
    "uq_payment_orders_tenant_reference"
)

class PaymentOrderError(Exception):
    """Base exception for safe, normalized order errors."""


class PaymentOrderAccessDenied(PaymentOrderError):
    """The actor is not authorized to create an order."""


class PaymentOrderReferenceConflict(PaymentOrderError):
    """A merchant order reference is already used in this tenant."""


@dataclass(frozen=True, slots=True)
class CreatePaymentOrderInput:
    organization_id: uuid.UUID
    merchant_order_reference: str
    amount: Money

    def __post_init__(self) -> None:
        if (
            not isinstance(self.organization_id, uuid.UUID)
            or self.organization_id.int == 0
        ):
            raise ValueError("Valid organization UUID required")

        if (
            not isinstance(self.merchant_order_reference, str)
            or _REFERENCE_PATTERN.fullmatch(
                self.merchant_order_reference
            ) is None
        ):
            raise ValueError("Invalid merchant order reference")

        if not isinstance(self.amount, Money):
            raise TypeError("Payment amount must be Money")


@dataclass(frozen=True, slots=True)
class CreatedPaymentOrder:
    id: uuid.UUID
    organization_id: uuid.UUID
    merchant_order_reference: str
    amount: Money
    status: str


def _valid_actor(actor_user_id: uuid.UUID) -> bool:
    return (
        isinstance(actor_user_id, uuid.UUID)
        and actor_user_id.int != 0
    )


def _is_order_reference_conflict(error: IntegrityError) -> bool:
    original = error.orig

    sqlstate = getattr(original, "sqlstate", None)

    if sqlstate is None:
        sqlstate = getattr(original, "pgcode", None)

    diagnostic = getattr(original, "diag", None)
    constraint = getattr(
        diagnostic,
        "constraint_name",
        None,
    )

    return (
        sqlstate == "23505"
        and constraint == _ORDER_REFERENCE_CONSTRAINT
    )


def _resolve_principal(actor_user_id, principal):
    """Exactly one of the two ways of naming who is asking."""

    if (principal is None) == (actor_user_id is None):
        raise ValueError(
            "Name the creator with actor_user_id or principal"
        )

    if principal is not None:
        return principal

    if not _valid_actor(actor_user_id):
        raise ValueError("Valid actor user UUID required")

    return MerchantUserPrincipal(user_id=actor_user_id)


def create_payment_order(
    db: Session,
    *,
    actor_user_id: uuid.UUID | None = None,
    principal=None,
    request: CreatePaymentOrderInput,
) -> CreatedPaymentOrder:
    """Validate, authorize, and flush an order without committing.

    Use inside a transaction owned by the caller, for example:

        with SessionLocal.begin() as db:
            result = create_payment_order(
                db,
                actor_user_id=authenticated_user_id,
                request=validated_request,
            )

    On any exception, the caller must roll back its transaction.
    In particular, an IntegrityError leaves the PostgreSQL transaction
    unusable until it is rolled back.

    No provider operation or durable idempotency reservation occurs.
    """
    if not isinstance(request, CreatePaymentOrderInput):
        raise TypeError("Expected CreatePaymentOrderInput")

    creator = _resolve_principal(actor_user_id, principal)

    # For a merchant user this is the same check as before: an
    # active membership in an active organization whose role
    # carries payments.create -- which is precisely how the
    # `_WRITER_ROLES` set this replaced was derived, so it is a
    # move rather than a loosening.
    #
    # For an API credential it is the credential's own
    # organization and its stored scopes; for a checkout session
    # it is that session's single order.
    try:
        actor = authorize_principal(
            db,
            principal=creator,
            organization_id=request.organization_id,
            permission="payments.create",
            order_id=None,
        )
    except PrincipalDenied:
        metrics.PAYMENT_ORDERS_CREATED.increment(
            outcome="denied"
        )

        raise PaymentOrderAccessDenied(
            "Payment-order creation is not permitted"
        ) from None

    # No pre-insert duplicate query: PostgreSQL's tenant-scoped
    # unique constraint is the concurrency authority.
    order = PaymentOrder(
        id=uuid.uuid4(),
        organization_id=request.organization_id,
        merchant_order_reference=request.merchant_order_reference,
        amount_minor_units=request.amount.minor_units,
        currency=request.amount.currency,
        status="open",
    )

    db.add(order)

    try:
        db.flush()
    except IntegrityError as error:
        if _is_order_reference_conflict(error):
            metrics.PAYMENT_ORDERS_CREATED.increment(
                outcome="reference_conflict"
            )

            raise PaymentOrderReferenceConflict(
                "Merchant order reference already exists"
            ) from None
        raise

    # Mandatory audit, inside the caller's transaction, so the
    # order and the record of who created it commit together or
    # not at all. No try/except: an order whose creation was not
    # recorded must not exist.
    payment_audit.record_event(
        db,
        organization_id=order.organization_id,
        event_type=audit_vocabulary.ORDER_CREATED,
        subject_type=audit_vocabulary.SUBJECT_PAYMENT_ORDER,
        subject_id=order.id,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        outcome=audit_vocabulary.OUTCOME_SUCCEEDED,
        event_metadata={
            "currency": order.currency,
            "amount_minor_units": order.amount_minor_units,
            "status": order.status,
            # A role for a human, a key identifier for a
            # credential. Named `actor` rather than `role`
            # because it is no longer always a role, and a field
            # whose meaning depends on a sibling field is a field
            # a reader will misread.
            "actor": actor.descriptor,
        },
    )

    metrics.PAYMENT_ORDERS_CREATED.increment(
        outcome="created"
    )

    return CreatedPaymentOrder(
        id=order.id,
        organization_id=order.organization_id,
        merchant_order_reference=order.merchant_order_reference,
        amount=Money(
            minor_units=order.amount_minor_units,
            currency=order.currency,
        ),
        status=order.status,
    )
