"""Immutable payment attempt transition history.

One row per state change, written once and never amended. The
database enforces the same transition matrix the policy in
``app/payments/state_machine.py`` decides with, generated from
the same definition so the two cannot drift apart.

Two constraints carry most of the weight.

``uq_payment_attempt_transitions_entry`` makes
``(organization_id, attempt_id, to_status)`` unique. An attempt
can only move forward, so it enters any given state at most
once; the constraint turns that property into a guarantee and
makes the history table its own replay guard. A duplicate
provider notification that somehow escapes the policy is
rejected by the database rather than recorded twice.

``ck_payment_attempt_transitions_forward`` enumerates the
eighteen ordered pairs a transition may record. A backward move
or a jump between two terminal states cannot be stored at all.

The runtime role is granted SELECT and column-level INSERT on
this table and no UPDATE, DELETE or TRUNCATE, so recorded
history is append-only in the same way audit events are.
"""

import uuid

from datetime import datetime

from sqlalchemy import (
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
from app.payments.contracts import PaymentState
from app.payments.state_machine import (
    TransitionTrigger,
    forward_pairs,
)


def _quoted(values):
    return ", ".join(f"'{value}'" for value in sorted(values))


_STATES = _quoted(state.value for state in PaymentState)
_TRIGGERS = _quoted(item.value for item in TransitionTrigger)

_REASONS = _quoted(
    (
        "provider_reported",
        "provider_declined",
        "merchant_requested",
        "attempt_expired",
        "reconciled",
    )
)

_FORWARD = ", ".join(
    f"('{earlier}', '{later}')"
    for earlier, later in forward_pairs()
)

MAX_EVIDENCE_CHARS = 128


class PaymentAttemptTransition(Base):
    """One recorded state change for one payment attempt."""

    __tablename__ = "payment_attempt_transitions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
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

    from_status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    to_status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    trigger: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )

    reason: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    evidence_id: Mapped[str | None] = mapped_column(
        String(MAX_EVIDENCE_CHARS),
        nullable=True,
    )

    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        # Tenant-qualified: an attempt in another organization is
        # unreferenceable, not merely incorrect.
        ForeignKeyConstraint(
            ("organization_id", "attempt_id"),
            (
                "payflow.payment_attempts.organization_id",
                "payflow.payment_attempts.id",
            ),
            name="fk_payment_attempt_transitions_attempt",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "organization_id",
            "attempt_id",
            "to_status",
            name="uq_payment_attempt_transitions_entry",
        ),
        CheckConstraint(
            f"from_status IN ({_STATES})",
            name="from_status_valid",
        ),
        CheckConstraint(
            f"to_status IN ({_STATES})",
            name="to_status_valid",
        ),
        CheckConstraint(
            "from_status <> to_status",
            name="status_changes",
        ),
        CheckConstraint(
            f"(from_status, to_status) IN ({_FORWARD})",
            name="forward",
        ),
        CheckConstraint(
            f"trigger IN ({_TRIGGERS})",
            name="trigger_valid",
        ),
        CheckConstraint(
            f"reason IN ({_REASONS})",
            name="reason_valid",
        ),
        CheckConstraint(
            "evidence_id IS NULL OR "
            "length(evidence_id) BETWEEN 1 AND "
            f"{MAX_EVIDENCE_CHARS}",
            name="evidence_id_valid",
        ),
        Index(
            "ix_payment_attempt_transitions_attempt_time",
            "organization_id",
            "attempt_id",
            "occurred_at",
        ),
        {"schema": "payflow"},
    )

    def __repr__(self) -> str:
        return (
            "PaymentAttemptTransition("
            f"attempt_id={self.attempt_id!r}, "
            f"from_status={self.from_status!r}, "
            f"to_status={self.to_status!r})"
        )
