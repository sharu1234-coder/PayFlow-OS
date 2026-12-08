"""Read-only lists for the merchant dashboard.

Phase 7G.16, items 6 and 8. Three listings the dashboard needs
and no other surface did: a tenant's orders, its webhook
endpoints, and the verified events its provider delivered.

The caller owns the transaction. Nothing here writes.

Row-level security, and what filters what
=========================================

``payment_orders`` **is** under the tenant policy, so
``list_orders`` binds the context and the policy is a second
filter beside the predicate.

``provider_webhook_endpoints`` and ``provider_event_inbox`` are
**not** -- both are in stage one's named ``EXCLUDED_TABLES``,
because the ingest path resolves an endpoint before any tenant is
known. So for those two the predicate is the only filter, and
every statement below carries ``organization_id`` unconditionally.
A test compiles each statement and asserts the predicate is
present, because here a missing one would be a cross-tenant read
with nothing behind it to catch the mistake.

What is deliberately not readable here
======================================

``provider_webhook_credentials``. The merchant runtime holds no
privilege of any kind on that table, so a statement selecting
from it would fail with ``insufficient_privilege`` rather than
leak -- but there is no such statement, and
``WEBHOOK_ROTATION_PREREQUISITE`` is this module's answer to the
question a reader will have.

``endpoint_token_sha256`` is not selected either, although the
runtime could read it. It is the digest of the URL secret a
provider posts to, and a dashboard has no use for it; the column
list below is explicit so adding it would be a visible edit.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.tenant_context import bind_tenant
from app.models.credentials import ProviderWebhookEndpoint
from app.models.payments import (
    PaymentAttempt,
    PaymentAttemptIdempotencyRecord,
    PaymentOrder,
)
from app.models.webhooks import VerifiedProviderEvent
from app.payments.contracts import PaymentState
from app.payments.state_machine import plan_order_state
from app.services.payment_principals import (
    MerchantUserPrincipal,
    PrincipalDenied,
    authorize_principal,
)


__all__ = [
    "MAX_DELIVERIES",
    "MAX_ORDERS",
    "ORDER_STATUSES",
    "WEBHOOK_ROTATION_PREREQUISITE",
    "OrderRow",
    "OverviewAccessDenied",
    "OverviewUnavailable",
    "WebhookDeliveryRow",
    "WebhookEndpointRow",
    "list_orders",
    "list_webhook_deliveries",
    "list_webhook_endpoints",
]


READ_PERMISSION = "payments.read"

MAX_ORDERS = 100
MAX_DELIVERIES = 50

# The vocabulary `payment_orders.status` admits. A filter outside
# it is dropped rather than passed through, so a crafted query
# string cannot produce an error page or an unindexed scan.
ORDER_STATUSES = frozenset({"open", "paid", "cancelled"})


# The answer to item 8 of the Phase 7G.16 brief, which asks for
# webhook secret rotation "if the existing model supports it".
#
# It does not, and this is the exact prerequisite rather than a
# vague deferral. Written here, beside the code that would have
# done it, so it is read by whoever next tries.
WEBHOOK_ROTATION_PREREQUISITE = (
    "Rotating a webhook signing secret is an operator procedure, "
    "not something this dashboard can do. Two things stand in "
    "the way, and both are deliberate: this application holds no "
    "database privilege of any kind on the table that stores "
    "provider signing secrets, and it cannot load the key those "
    "secrets are sealed under -- that key belongs to the separate "
    "webhook verifier process. Rotation would require granting "
    "this process the ability to read and write provider secrets, "
    "which is the one boundary the platform is built around. See "
    "docs/VERIFIER_OPERATIONS.md for the operator procedure."
)


@dataclass(frozen=True, slots=True)
class OrderRow:
    """One order as the payments table shows it."""

    id: uuid.UUID
    merchant_order_reference: str
    amount_minor_units: int
    currency: str
    status: str
    derived_status: str
    payment_count: int
    created_at: datetime
    #: How many of this order's payment-creation reservations are
    #: stuck awaiting the provider, with no attempt to show for
    #: them. Phase 7G.24. See `payment_status.OrderStatusView`'s
    #: own field of the same name for why this exists.
    pending_initiation_count: int
    #: How many of this order's refund reservations are stuck
    #: awaiting the provider, summed across its attempts. Phase
    #: 7G.24, reusing Phase 7G.23's per-attempt counter so an
    #: operator can see where the backlog is without opening every
    #: order in it.
    pending_reconciliation_count: int


@dataclass(frozen=True, slots=True)
class WebhookEndpointRow:
    """One provisioned endpoint, without its token or digest."""

    provider_code: str
    provider_account_ref: str
    status: str
    created_at: datetime
    disabled_at: datetime | None


@dataclass(frozen=True, slots=True)
class WebhookDeliveryRow:
    """One verified delivery, as a merchant may see it."""

    event_type: str
    provider_object_id: str
    status: str
    received_at: datetime
    processed_at: datetime | None


class OverviewAccessDenied(Exception):
    """This principal may not read this tenant's overview."""


class OverviewUnavailable(Exception):
    """A stored value contradicts an invariant the schema holds."""


def _derived_status(states) -> str:
    """The order state the pure policy derives from its attempts.

    ``plan_order_state`` takes ``PaymentState`` members, not the
    stored strings, and refuses anything else -- which is correct:
    a state this build does not know is a corruption signal, not
    a value to pass through. So the conversion is explicit and its
    failure is loud rather than rendered as a plausible status.
    """

    try:
        members = [PaymentState(state) for state in states]
    except ValueError:
        raise OverviewUnavailable(
            "Stored payment state is not recognised"
        ) from None

    return plan_order_state(members).value


def _validate_uuid(value, label: str) -> None:
    if not isinstance(value, uuid.UUID) or value.int == 0:
        raise ValueError(f"Valid {label} UUID required")


def _resolve_principal(actor_user_id, principal):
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
) -> None:
    try:
        authorize_principal(
            db,
            principal=principal,
            organization_id=organization_id,
            permission=READ_PERMISSION,
        )
    except PrincipalDenied:
        raise OverviewAccessDenied(
            "Overview access is not permitted"
        ) from None


def orders_statement(
    organization_id: uuid.UUID,
    *,
    status: str | None,
    limit: int,
):
    """The orders listing, as a compiled-testable statement.

    One statement with a correlated subquery for the payment
    count, rather than a query per row: a merchant with two
    hundred orders should cost two hundred rows, not two hundred
    round trips.
    """

    payment_count = (
        select(func.count())
        .select_from(PaymentAttempt)
        .where(
            PaymentAttempt.organization_id == organization_id,
            PaymentAttempt.order_id == PaymentOrder.id,
        )
        .correlate(PaymentOrder)
        .scalar_subquery()
    )

    # Phase 7G.24. Reuses Phase 7G.23's per-attempt counter,
    # summed across the order, so the backlog this order carries
    # is visible from the list rather than only after opening it.
    # `coalesce` because `SUM` over no rows is NULL, not zero, and
    # an order with no attempts has no backlog to report.
    pending_reconciliation_count = (
        select(
            func.coalesce(
                func.sum(PaymentAttempt.pending_reconciliation_count),
                0,
            )
        )
        .where(
            PaymentAttempt.organization_id == organization_id,
            PaymentAttempt.order_id == PaymentOrder.id,
        )
        .correlate(PaymentOrder)
        .scalar_subquery()
    )

    # A payment-creation reservation stuck at
    # `requires_reconciliation` with no attempt to show for it --
    # see `payment_status.OrderStatusView.pending_initiation_count`
    # for why this is read from the reservation table rather than
    # from `payment_attempts`.
    pending_initiation_count = (
        select(func.count())
        .select_from(PaymentAttemptIdempotencyRecord)
        .where(
            PaymentAttemptIdempotencyRecord.organization_id
            == organization_id,
            PaymentAttemptIdempotencyRecord.order_id
            == PaymentOrder.id,
            PaymentAttemptIdempotencyRecord.status
            == "requires_reconciliation",
        )
        .correlate(PaymentOrder)
        .scalar_subquery()
    )

    statement = (
        select(
            PaymentOrder.id,
            PaymentOrder.merchant_order_reference,
            PaymentOrder.amount_minor_units,
            PaymentOrder.currency,
            PaymentOrder.status,
            PaymentOrder.created_at,
            payment_count.label("payment_count"),
            pending_initiation_count.label(
                "pending_initiation_count"
            ),
            pending_reconciliation_count.label(
                "pending_reconciliation_count"
            ),
        )
        .where(PaymentOrder.organization_id == organization_id)
        .order_by(PaymentOrder.created_at.desc())
        .limit(limit)
    )

    if status is not None:
        statement = statement.where(
            PaymentOrder.status == status
        )

    return statement


def _attempt_states(
    db: Session,
    *,
    organization_id: uuid.UUID,
    order_ids,
) -> dict[uuid.UUID, list[str]]:
    """Every attempt state per order, in one statement.

    The derived order state is a pure function of its attempts'
    states, so the states are fetched together and the policy is
    applied in Python. Two statements for a page, whatever its
    length.
    """

    ids = list(order_ids)

    if not ids:
        return {}

    rows = db.execute(
        select(
            PaymentAttempt.order_id,
            PaymentAttempt.status,
        ).where(
            PaymentAttempt.organization_id == organization_id,
            PaymentAttempt.order_id.in_(ids),
        )
    ).all()

    collected: dict[uuid.UUID, list[str]] = {
        order_id: [] for order_id in ids
    }

    for order_id, state in rows:
        collected[order_id].append(state)

    return collected


def list_orders(
    db: Session,
    *,
    actor_user_id: uuid.UUID | None = None,
    principal=None,
    organization_id: uuid.UUID,
    status: str | None = None,
    limit: int = 50,
) -> tuple[OrderRow, ...]:
    """One tenant's orders, newest first, with a derived state.

    ``status`` outside ``ORDER_STATUSES`` is ignored rather than
    rejected: it arrives from a query string on a dashboard URL,
    and a stale bookmark should show everything rather than an
    error page.
    """

    _validate_uuid(organization_id, "organization")

    reader = _resolve_principal(actor_user_id, principal)

    _authorize(
        db,
        principal=reader,
        organization_id=organization_id,
    )

    bind_tenant(db, organization_id)

    clean_status = status if status in ORDER_STATUSES else None

    bounded = max(1, min(int(limit), MAX_ORDERS))

    rows = db.execute(
        orders_statement(
            organization_id,
            status=clean_status,
            limit=bounded,
        )
    ).all()

    states = _attempt_states(
        db,
        organization_id=organization_id,
        order_ids=[row.id for row in rows],
    )

    return tuple(
        OrderRow(
            id=row.id,
            merchant_order_reference=(
                row.merchant_order_reference
            ),
            amount_minor_units=row.amount_minor_units,
            currency=row.currency,
            status=row.status,
            derived_status=_derived_status(
                states.get(row.id, ())
            ),
            payment_count=row.payment_count,
            created_at=row.created_at,
            pending_initiation_count=(
                row.pending_initiation_count
            ),
            pending_reconciliation_count=(
                row.pending_reconciliation_count
            ),
        )
        for row in rows
    )


def endpoints_statement(organization_id: uuid.UUID):
    """Explicit column list: no token digest. See the docstring."""

    return (
        select(
            ProviderWebhookEndpoint.provider_code,
            ProviderWebhookEndpoint.provider_account_ref,
            ProviderWebhookEndpoint.status,
            ProviderWebhookEndpoint.created_at,
            ProviderWebhookEndpoint.disabled_at,
        )
        .where(
            ProviderWebhookEndpoint.organization_id
            == organization_id
        )
        .order_by(ProviderWebhookEndpoint.created_at.desc())
    )


def list_webhook_endpoints(
    db: Session,
    *,
    actor_user_id: uuid.UUID | None = None,
    principal=None,
    organization_id: uuid.UUID,
) -> tuple[WebhookEndpointRow, ...]:
    """Where this tenant's provider sends events.

    This table is not under the tenant policy, so the predicate
    in ``endpoints_statement`` is the only filter. It is always
    present and a test asserts it.
    """

    _validate_uuid(organization_id, "organization")

    reader = _resolve_principal(actor_user_id, principal)

    _authorize(
        db,
        principal=reader,
        organization_id=organization_id,
    )

    rows = db.execute(
        endpoints_statement(organization_id)
    ).all()

    return tuple(
        WebhookEndpointRow(
            provider_code=row.provider_code,
            provider_account_ref=row.provider_account_ref,
            status=row.status,
            created_at=row.created_at,
            disabled_at=row.disabled_at,
        )
        for row in rows
    )


def deliveries_statement(
    organization_id: uuid.UUID,
    *,
    limit: int,
):
    """The inbox listing.

    ``payload_sha256`` and ``signed_at`` are not selected: a
    merchant has no use for either, and the digest is the one
    column that could be correlated against a captured payload.
    """

    return (
        select(
            VerifiedProviderEvent.event_type,
            VerifiedProviderEvent.provider_object_id,
            VerifiedProviderEvent.status,
            VerifiedProviderEvent.received_at,
            VerifiedProviderEvent.processed_at,
        )
        .where(
            VerifiedProviderEvent.organization_id
            == organization_id
        )
        .order_by(VerifiedProviderEvent.received_at.desc())
        .limit(limit)
    )


def list_webhook_deliveries(
    db: Session,
    *,
    actor_user_id: uuid.UUID | None = None,
    principal=None,
    organization_id: uuid.UUID,
    limit: int = 25,
) -> tuple[WebhookDeliveryRow, ...]:
    """Verified provider deliveries for this tenant, newest first.

    Every row here was signature-checked by the webhook verifier
    before it was recorded. This listing reads that record; it
    does not re-verify anything, and a row's presence is not
    authorization for a transition -- only
    ``provider_event_processing`` decides that.
    """

    _validate_uuid(organization_id, "organization")

    reader = _resolve_principal(actor_user_id, principal)

    _authorize(
        db,
        principal=reader,
        organization_id=organization_id,
    )

    bounded = max(1, min(int(limit), MAX_DELIVERIES))

    rows = db.execute(
        deliveries_statement(organization_id, limit=bounded)
    ).all()

    return tuple(
        WebhookDeliveryRow(
            event_type=row.event_type,
            provider_object_id=row.provider_object_id,
            status=row.status,
            received_at=row.received_at,
            processed_at=row.processed_at,
        )
        for row in rows
    )
