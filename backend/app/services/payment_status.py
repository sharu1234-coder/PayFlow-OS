"""Tenant-safe payment status retrieval.

Phase 7G.15, item 7.

A read-only service. It issues no UPDATE, writes no audit row,
starts no transition and contacts no provider: a status read
that could change state would be a state change wearing a
read's clothes, and callers retry reads freely.

Three properties make this safe rather than merely convenient.

**The tenant comes from authorization, not the path.** The
organization is the one ``authorize_principal`` confirmed for
this principal -- an active membership for a merchant user, the
credential's own organization for an API key. Every statement
then carries
``organization_id`` as a predicate *and* runs with the tenant
context bound, so the row-level-security policy on
``payment_orders``, ``payment_attempts`` and
``payment_attempt_transitions`` is a second, independent filter.
A missing predicate would be caught by the policy; a missing
policy would be caught by the predicate.

**An unknown order and a forbidden order read the same.** Both
raise ``PaymentStatusNotFound``, so a caller cannot map another
tenant's order identifiers by comparing responses. That is why
the API layer must not distinguish them either.

**Nothing internal is exposed.** The view carries the payment
facts a merchant needs -- amount, currency, status, provider
reference, attempt number, transition history -- and no row
identifier from the credential schema, no endpoint token, no
database detail and no exception text.
"""

from __future__ import annotations

import uuid

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.tenant_context import bind_tenant
from app.services.payment_principals import (
    MerchantUserPrincipal,
    PrincipalDenied,
    authorize_principal,
)
from app.models.payments import (
    PaymentAttempt,
    PaymentAttemptIdempotencyRecord,
    PaymentOrder,
)
from app.payments.contracts import Money, PaymentState
from app.payments.state_machine import OrderState, plan_order_state
from app.services.payment_transitions import transition_history


READ_PERMISSION = "payments.read"

#: A bound on one response. An order accumulates attempts only
#: through failure and retry, so a page of this size is
#: generous; the limit exists so one request cannot be made
#: arbitrarily expensive by stored data.
MAX_ATTEMPTS_PER_ORDER = 64

MAX_TRANSITIONS_PER_ATTEMPT = 32


class PaymentStatusError(Exception):
    """Base error."""


class PaymentStatusAccessDenied(PaymentStatusError):
    """The actor may not read this organization's payments."""


class PaymentStatusNotFound(PaymentStatusError):
    """No such order or attempt inside the authorized tenant."""


class PaymentStatusUnavailable(PaymentStatusError):
    """A stored row cannot be interpreted.

    Reported as a server fault rather than as an empty result,
    because a payment whose stored state this build cannot name
    is a thing someone must look at.
    """


@dataclass(frozen=True, slots=True)
class TransitionView:
    from_state: PaymentState
    to_state: PaymentState
    trigger: str
    reason: str
    occurred_at: datetime


@dataclass(frozen=True, slots=True)
class AttemptStatusView:
    attempt_id: uuid.UUID
    organization_id: uuid.UUID
    order_id: uuid.UUID
    attempt_number: int
    amount: Money
    provider_code: str
    provider_payment_id: str | None
    state: PaymentState
    created_at: datetime
    transitions: tuple[TransitionView, ...]
    #: The attempt's refunded-or-reserved total. Phase 7G.22.
    #: Carried here, rather than read separately by every caller
    #: that needs it, because it already lives on the same row
    #: this view is built from.
    refunded_minor_units: int
    #: How many of this attempt's refund reservations are stuck
    #: unresolved. Phase 7G.23, gap G31's remaining half.
    pending_reconciliation_count: int


@dataclass(frozen=True, slots=True)
class OrderStatusView:
    order_id: uuid.UUID
    organization_id: uuid.UUID
    merchant_order_reference: str
    amount: Money
    status: str
    derived_state: OrderState
    created_at: datetime
    attempts: tuple[AttemptStatusView, ...]
    #: How many of this order's payment-creation reservations are
    #: stuck awaiting the provider, with no attempt recorded for
    #: them at all. Phase 7G.24.
    #:
    #: ``initiate_provider_payment`` writes a `payment_attempts`
    #: row only once an outcome is known (phase three); a provider
    #: call whose outcome is unknown leaves the order's reservation
    #: at `requires_reconciliation` and creates no attempt. Without
    #: this count, that order is indistinguishable from one nobody
    #: has tried to pay -- `derived_state` is a pure function of
    #: `attempts`, and there are none.
    pending_initiation_count: int


def _validate_uuid(value, label: str) -> uuid.UUID:
    if not isinstance(value, uuid.UUID) or value.int == 0:
        raise ValueError(f"Valid {label} UUID required")

    return value


def _resolve_principal(actor_user_id, principal):
    """Exactly one of the two ways of naming who is asking.

    Passing both is a programming error rather than a request to
    prefer one: a route that has a principal and also forwards a
    user id has probably forgotten which it meant.
    """

    if (principal is None) == (actor_user_id is None):
        raise ValueError(
            "Name the reader with actor_user_id or principal"
        )

    if principal is not None:
        return principal

    _validate_uuid(actor_user_id, "actor")

    return MerchantUserPrincipal(user_id=actor_user_id)


def _authorize(
    db: Session,
    *,
    principal,
    organization_id: uuid.UUID,
    order_id: uuid.UUID | None = None,
) -> None:
    """Prove this principal may read this tenant's payments.

    A checkout session is authority over one order, so the order
    is forwarded when the caller has one. Omitting it would let a
    checkout token read every order in the tenant, which is the
    one widening this module must not permit.
    """

    try:
        authorize_principal(
            db,
            principal=principal,
            organization_id=organization_id,
            permission=READ_PERMISSION,
            order_id=order_id,
        )
    except PrincipalDenied:
        raise PaymentStatusAccessDenied(
            "Payment read is not permitted"
        ) from None


def _money(minor_units, currency) -> Money:
    try:
        return Money(minor_units=minor_units, currency=currency)
    except (TypeError, ValueError):
        raise PaymentStatusUnavailable(
            "Stored amount is not usable"
        ) from None


def _state(value) -> PaymentState:
    try:
        return PaymentState(value)
    except ValueError:
        raise PaymentStatusUnavailable(
            "Stored payment state is not recognised"
        ) from None


def _transitions(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
) -> tuple[TransitionView, ...]:
    rows = transition_history(
        db,
        organization_id=organization_id,
        attempt_id=attempt_id,
    )

    return tuple(
        TransitionView(
            from_state=_state(row.from_status),
            to_state=_state(row.to_status),
            trigger=row.trigger,
            reason=row.reason,
            occurred_at=row.occurred_at,
        )
        for row in rows[:MAX_TRANSITIONS_PER_ATTEMPT]
    )


def _attempt_view(
    db: Session,
    row,
    *,
    organization_id: uuid.UUID,
) -> AttemptStatusView:
    return AttemptStatusView(
        attempt_id=row.id,
        organization_id=row.organization_id,
        order_id=row.order_id,
        attempt_number=row.attempt_number,
        amount=_money(row.amount_minor_units, row.currency),
        provider_code=row.provider_code,
        provider_payment_id=row.provider_payment_id,
        state=_state(row.status),
        created_at=row.created_at,
        transitions=_transitions(
            db,
            organization_id=organization_id,
            attempt_id=row.id,
        ),
        refunded_minor_units=row.refunded_minor_units,
        pending_reconciliation_count=(
            row.pending_reconciliation_count
        ),
    )


_ATTEMPT_COLUMNS = (
    PaymentAttempt.id,
    PaymentAttempt.organization_id,
    PaymentAttempt.order_id,
    PaymentAttempt.attempt_number,
    PaymentAttempt.amount_minor_units,
    PaymentAttempt.currency,
    PaymentAttempt.provider_code,
    PaymentAttempt.provider_payment_id,
    PaymentAttempt.status,
    PaymentAttempt.created_at,
    PaymentAttempt.refunded_minor_units,
    PaymentAttempt.pending_reconciliation_count,
)


def read_payment_attempt(
    db: Session,
    *,
    actor_user_id: uuid.UUID | None = None,
    principal=None,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
) -> AttemptStatusView:
    """Read one attempt with its transition history.

    An attempt is not named by an order, so a checkout-session
    principal cannot authorize this read: the order comparison
    has nothing to compare and therefore denies. A payer reads
    status through ``read_checkout_status`` instead, which starts
    from the order the token names.
    """

    reader = _resolve_principal(actor_user_id, principal)

    _validate_uuid(organization_id, "organization")
    _validate_uuid(attempt_id, "attempt")

    _authorize(
        db,
        principal=reader,
        organization_id=organization_id,
    )

    bind_tenant(db, organization_id)

    row = db.execute(
        select(*_ATTEMPT_COLUMNS).where(
            PaymentAttempt.organization_id == organization_id,
            PaymentAttempt.id == attempt_id,
        )
    ).one_or_none()

    if row is None:
        raise PaymentStatusNotFound("Payment attempt not found")

    return _attempt_view(
        db,
        row,
        organization_id=organization_id,
    )


def read_payment_order(
    db: Session,
    *,
    actor_user_id: uuid.UUID | None = None,
    principal=None,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
) -> OrderStatusView:
    """Read one order with every attempt made against it.

    ``derived_state`` is computed from the attempts by the pure
    policy, alongside the order's stored ``status``. Both are
    reported rather than one being preferred: if they ever
    disagree, a merchant and an operator should both be able to
    see that, and silently showing the derived value would hide
    a real inconsistency in stored state.
    """

    reader = _resolve_principal(actor_user_id, principal)

    _validate_uuid(organization_id, "organization")
    _validate_uuid(order_id, "order")

    _authorize(
        db,
        principal=reader,
        organization_id=organization_id,
        order_id=order_id,
    )

    bind_tenant(db, organization_id)

    order = db.execute(
        select(
            PaymentOrder.id,
            PaymentOrder.organization_id,
            PaymentOrder.merchant_order_reference,
            PaymentOrder.amount_minor_units,
            PaymentOrder.currency,
            PaymentOrder.status,
            PaymentOrder.created_at,
        ).where(
            PaymentOrder.organization_id == organization_id,
            PaymentOrder.id == order_id,
        )
    ).one_or_none()

    if order is None:
        raise PaymentStatusNotFound("Payment order not found")

    rows = db.execute(
        select(*_ATTEMPT_COLUMNS)
        .where(
            PaymentAttempt.organization_id == organization_id,
            PaymentAttempt.order_id == order_id,
        )
        .order_by(PaymentAttempt.attempt_number)
        .limit(MAX_ATTEMPTS_PER_ORDER)
    ).fetchall()

    attempts = tuple(
        _attempt_view(db, row, organization_id=organization_id)
        for row in rows
    )

    # A reservation this order holds for `create_payment` that
    # reached `requires_reconciliation` and was never resolved.
    # The literal is restated rather than imported from
    # `payment_initiation`, the same way `refunds.py` restates
    # its own copy of the same string: this module reads, and
    # must not depend on, the service that writes.
    pending_initiation_count = db.execute(
        select(func.count())
        .select_from(PaymentAttemptIdempotencyRecord)
        .where(
            PaymentAttemptIdempotencyRecord.organization_id
            == organization_id,
            PaymentAttemptIdempotencyRecord.order_id == order_id,
            PaymentAttemptIdempotencyRecord.status
            == "requires_reconciliation",
        )
    ).scalar_one()

    return OrderStatusView(
        order_id=order.id,
        organization_id=order.organization_id,
        merchant_order_reference=order.merchant_order_reference,
        amount=_money(
            order.amount_minor_units,
            order.currency,
        ),
        status=order.status,
        derived_state=plan_order_state(
            [item.state for item in attempts]
        ),
        pending_initiation_count=pending_initiation_count,
        created_at=order.created_at,
        attempts=attempts,
    )
