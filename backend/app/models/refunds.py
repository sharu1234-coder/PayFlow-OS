"""PayFlow refund persistence model.

Schema definitions only. No refund processing, provider calls,
amount arithmetic or authorization. The arithmetic and the
lifecycle live in ``app/payments/refund_policy.py``; the writes
live in ``app/services/refunds.py``.

Its own module, like ``transitions`` and ``payment_audit``,
because a refund is a distinct object with a distinct lifecycle
rather than another shape of payment.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.model_base import Base


#: Why a merchant says they are refunding.
#:
#: A constrained vocabulary rather than free text. This value is
#: rendered on an audit page and could become a metric label, and
#: free text in either place is an injection surface and an
#: unbounded-cardinality hazard. Must equal the migration's
#: ``REFUND_REASONS``; a test asserts it.
REFUND_REASONS = (
    "requested_by_customer",
    "duplicate",
    "fraudulent",
    "order_cancelled",
    "service_not_delivered",
    "other",
)

#: How a refund was asked for. Mirrors
#: ``checkout_sessions.created_via``.
REQUESTED_VIA = ("dashboard", "api")

#: Must equal ``refund_policy.REFUND_STATUS_VALUES``.
REFUND_STATUSES = ("pending", "succeeded", "failed")


def _in_list(values) -> str:
    return ", ".join(f"'{value}'" for value in values)


class PaymentRefund(Base):
    """A requested refund against a captured payment attempt.

    One row per refund request, never edited except along the
    narrow path migration ``b4e8c2f71a05`` grants: ``status``,
    ``provider_refund_id``, ``completed_at`` and
    ``failure_code``. The amount, the attempt, the tenant, the
    idempotency key and the creation time are immutable once
    written -- enforced by column-level privileges and again by
    a trigger -- because a refund is financial evidence rather
    than mutable application state.

    A refund is **not** a payment moving backwards. It carries
    its own forward-only lifecycle, and the attempt it refunds
    keeps its own status unchanged.
    """

    __tablename__ = "payment_refunds"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    attempt_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    order_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    amount_minor_units: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
    )

    currency: Mapped[str] = mapped_column(
        String(3),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
    )

    provider_code: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )

    #: NULL until a provider accepts the refund and names it.
    #: Write-once thereafter, by trigger. Nullable for the same
    #: reason Hyperswitch's ``connector_refund_id`` is an
    #: ``Option``: the reference does not exist at request time.
    provider_refund_id: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
    )

    idempotency_key: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )

    reason: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )

    failure_code: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )

    requested_via: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
    )

    requested_by_user_id: Mapped[uuid.UUID | None] = (
        mapped_column(
            UUID(as_uuid=True),
            nullable=True,
        )
    )

    requested_by_key_identifier: Mapped[str | None] = (
        mapped_column(
            String(32),
            nullable=True,
        )
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "id",
            name="uq_payment_refunds_tenant_id",
        ),
        UniqueConstraint(
            "organization_id",
            "idempotency_key",
            name="uq_payment_refunds_tenant_idempotency_key",
        ),
        # Globally unique, not merely per tenant -- the property
        # uq_payment_reference_registry_global gives payment
        # references. Two tenants holding one provider refund
        # reference would make it ambiguous whose money moved.
        UniqueConstraint(
            "provider_code",
            "provider_refund_id",
            name="uq_payment_refunds_provider_refund_global",
        ),
        ForeignKeyConstraint(
            ["organization_id"],
            ["payflow.organizations.id"],
            name="fk_payment_refunds_organization",
            ondelete="RESTRICT",
        ),
        # Tenant-qualified, so a refund cannot name another
        # tenant's attempt regardless of any row-level policy.
        ForeignKeyConstraint(
            ["organization_id", "attempt_id"],
            [
                "payflow.payment_attempts.organization_id",
                "payflow.payment_attempts.id",
            ],
            name="fk_payment_refunds_tenant_attempt",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organization_id", "order_id"],
            [
                "payflow.payment_orders.organization_id",
                "payflow.payment_orders.id",
            ],
            name="fk_payment_refunds_tenant_order",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["requested_by_user_id"],
            ["payflow.users.id"],
            name="fk_payment_refunds_requested_by_user",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "amount_minor_units > 0",
            name="amount_positive",
        ),
        CheckConstraint(
            "currency ~ '^[A-Z]{3}$'",
            name="currency_format",
        ),
        CheckConstraint(
            f"status IN ({_in_list(REFUND_STATUSES)})",
            name="status_valid",
        ),
        CheckConstraint(
            f"reason IN ({_in_list(REFUND_REASONS)})",
            name="reason_valid",
        ),
        CheckConstraint(
            f"requested_via IN ({_in_list(REQUESTED_VIA)})",
            name="requested_via_valid",
        ),
        CheckConstraint(
            "provider_code ~ '^[a-z][a-z0-9_]{0,31}$'",
            name="provider_code_format",
        ),
        CheckConstraint(
            "idempotency_key ~ '^[A-Za-z0-9_-]{10,128}$'",
            name="idempotency_key_format",
        ),
        CheckConstraint(
            "provider_refund_id IS NULL OR "
            "provider_refund_id ~ '^sim_ref_[0-9a-f]{32}$'",
            name="provider_refund_id_format",
        ),
        # Settled exactly when it has a settlement time. One
        # equivalence rather than two implications, so neither
        # half can drift from the other.
        CheckConstraint(
            "(status = 'pending') = (completed_at IS NULL)",
            name="completion_matches_status",
        ),
        CheckConstraint(
            "completed_at IS NULL OR completed_at >= created_at",
            name="completed_not_before_created",
        ),
        # A refund may not claim success without naming the
        # provider reference that evidences it.
        CheckConstraint(
            "status <> 'succeeded' OR "
            "provider_refund_id IS NOT NULL",
            name="succeeded_requires_reference",
        ),
        CheckConstraint(
            "failure_code IS NULL OR status = 'failed'",
            name="failure_code_requires_failure",
        ),
        CheckConstraint(
            "failure_code IS NULL OR "
            "failure_code ~ '^[a-z][a-z0-9_]{0,31}$'",
            name="failure_code_format",
        ),
        CheckConstraint(
            "requested_by_key_identifier IS NULL"
            " OR requested_by_key_identifier ~"
            " '^pf_sk_(sbx|live)_[0-9a-f]{16}$'",
            name="key_identifier_format",
        ),
        # Exactly one requester, agreeing with the channel. An
        # unattributed financial mutation is not something this
        # table will hold.
        CheckConstraint(
            "(requested_via = 'dashboard' AND "
            "requested_by_user_id IS NOT NULL AND "
            "requested_by_key_identifier IS NULL) OR "
            "(requested_via = 'api' AND "
            "requested_by_user_id IS NULL AND "
            "requested_by_key_identifier IS NOT NULL)",
            name="requester_matches_channel",
        ),
        Index(
            "ix_payment_refunds_tenant_created",
            "organization_id",
            text("created_at DESC"),
        ),
        Index(
            "ix_payment_refunds_tenant_attempt",
            "organization_id",
            "attempt_id",
        ),
    )
