"""The payment-domain audit trail.

Phase 7G.11. Closes Phase 7G.7 gap G14: audit coverage was
identity-only. Every writer of ``payflow.audit_events`` was an
identity path, so after an incident you could reconstruct who
logged in and not who created which order.

Why this is a second table and not more rows in ``audit_events``
-----------------------------------------------------------------

G14's own remediation note said to reuse the existing table.
That turned out not to be possible, for five measured reasons.
Four are schema facts and the fifth is decisive.

1. **Five required fields have no column.** ``correlation_id``,
   ``actor_type``, ``outcome``, ``related_order_id`` and a
   deduplication key are all absent, and Phase 7G.11 requires
   each of them.

2. **``organization_id`` is nullable there.** A tenant-scoped
   trail needs the tenant to be guaranteed present, not merely
   usually present.

3. **``actor_user_id`` is a foreign key to ``payflow.users``.**
   A provider or a system actor has no row in that table, so
   recording one is a foreign-key violation. The payment domain
   has non-human actors; the identity domain does not.

4. **``subject_id`` is ``varchar(100)`` and singular.** A
   transition event has both an attempt and an order identity,
   and both are UUIDs.

5. **The decisive one: ``audit_events`` is deliberately
   unreadable.** Migration ``d4f7b1e9c250`` grants
   ``payflow_runtime`` ``SELECT`` on ``id`` and ``created_at``
   only, and Phase 7G.9 proved PostgreSQL requires ``SELECT`` on
   every referenced column including one that appears only in
   ``WHERE``. A tenant-scoped read -- "show this organization its
   own payment history", and the requirement that tenant A cannot
   read tenant B's events -- is therefore **impossible** on that
   table without widening the grant that Phase 7G.10 was
   explicitly forbidden to widen.

So the two tables hold two different things and there is no
overlap between them:

    ``audit_events``          identity and session history.
                              Append-only, unreadable, unchanged.

    ``payment_audit_events``  payment and webhook history.
                              Append-only, tenant-scoped,
                              readable only through an
                              authorized service.

No event is written to both. The identity writers are untouched.

Append-only, and what that means here
--------------------------------------

``payflow_runtime`` receives ``INSERT`` on the columns it writes
and ``SELECT`` on the columns a tenant-scoped read names. It
receives no ``UPDATE``, ``DELETE``, ``TRUNCATE``, ``REFERENCES``
or ``TRIGGER``, so a recorded event cannot be altered or removed
by the application. ``id`` and ``occurred_at`` are server-side
only, so a caller cannot choose a primary key or backdate an
event out of a time range.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.model_base import Base


# ---------------------------------------------------------------
# The closed vocabularies
# ---------------------------------------------------------------
#
# Each is a database CHECK as well as a Python constant, so a
# code change that invents a value writes nothing rather than
# writing a row no reader understands.

# Payment order lifecycle.
ORDER_CREATED = "payment_order.created"
ORDER_REPLAYED = "payment_order.replayed"
ORDER_DENIED = "payment_order.denied"
ORDER_REFERENCE_CONFLICT = "payment_order.reference_conflict"

# Payment attempt lifecycle.
ATTEMPT_CREATED = "payment_attempt.created"
ATTEMPT_DENIED = "payment_attempt.denied"
ATTEMPT_CONFLICT = "payment_attempt.conflict"
ATTEMPT_CANCELLED = "payment_attempt.cancelled"

# Payment state transitions.
TRANSITION_APPLIED = "payment_transition.applied"
TRANSITION_DUPLICATE = "payment_transition.duplicate"
TRANSITION_DENIED = "payment_transition.denied"
TRANSITION_CONFLICT = "payment_transition.conflict"

# Provider webhook ingestion and processing.
WEBHOOK_ACCEPTED = "provider_webhook.accepted"
WEBHOOK_DUPLICATE = "provider_webhook.duplicate"
WEBHOOK_REJECTED = "provider_webhook.rejected"
WEBHOOK_PROCESSED = "provider_webhook.processed"

# Hosted checkout. Phase 7G.16.
CHECKOUT_SESSION_CREATED = "checkout_session.created"

#: Written when a payer spends a session. The actor is
#: `anonymous` with no identifier, because there is no
#: identity to record: what happened is that someone
#: holding a valid checkout token paid. Recording the
#: merchant who made the link, or the key that made
#: it, would be a convenient fiction in the one
#: artifact that settles disputes.
CHECKOUT_SESSION_COMPLETED = "checkout_session.completed"
CHECKOUT_SESSION_CANCELLED = "checkout_session.cancelled"

#: Phase 7G.19. Written when a request to create a checkout
#: session is REFUSED because an active session already exists
#: and the caller did not ask to replace it.
#:
#: A dedicated type rather than `checkout_session.created` with a
#: denied outcome, following the convention `attempt.denied` and
#: `refund.denied` already set: a denial is its own event, and an
#: operator reconstructing a disputed checkout should be able to
#: find every attempt to invalidate a payer's live link without
#: filtering a successful event type by its outcome column.
CHECKOUT_SESSION_DENIED = "checkout_session.denied"

# Merchant API credentials. Phase 7G.16.
#
# These three exist because issuing a key delegates a subset of a
# human's authority to a machine for up to a year, and revoking
# one withdraws it. After a suspected credential compromise, "who
# gave this key out and when was it taken away" is the first
# question, and before this phase the trail could not answer it:
# the credential service was complete and audited nothing.
CREDENTIAL_ISSUED = "credential.issued"
CREDENTIAL_ROTATED = "credential.rotated"
CREDENTIAL_REVOKED = "credential.revoked"

# Refunds: money leaving. `requested` is recorded before any
# provider is asked, so an abandoned or crashed refund still
# leaves evidence that it was attempted; `denied` records a
# refusal by policy, which is the one a merchant disputes.
REFUND_REQUESTED = "refund.requested"
REFUND_DENIED = "refund.denied"
REFUND_SUCCEEDED = "refund.succeeded"
REFUND_FAILED = "refund.failed"

# Authorization and other security decisions.
AUTHORIZATION_DENIED = "security.authorization_denied"

EVENT_TYPES = (
    ORDER_CREATED,
    ORDER_REPLAYED,
    ORDER_DENIED,
    ORDER_REFERENCE_CONFLICT,
    ATTEMPT_CREATED,
    ATTEMPT_DENIED,
    ATTEMPT_CONFLICT,
    ATTEMPT_CANCELLED,
    TRANSITION_APPLIED,
    TRANSITION_DUPLICATE,
    TRANSITION_DENIED,
    TRANSITION_CONFLICT,
    WEBHOOK_ACCEPTED,
    WEBHOOK_DUPLICATE,
    WEBHOOK_REJECTED,
    WEBHOOK_PROCESSED,
    CHECKOUT_SESSION_CREATED,
    CHECKOUT_SESSION_COMPLETED,
    CHECKOUT_SESSION_CANCELLED,
    CHECKOUT_SESSION_DENIED,
    CREDENTIAL_ISSUED,
    CREDENTIAL_ROTATED,
    CREDENTIAL_REVOKED,
    REFUND_REQUESTED,
    REFUND_DENIED,
    REFUND_SUCCEEDED,
    REFUND_FAILED,
    AUTHORIZATION_DENIED,
)

SUBJECT_PAYMENT_ORDER = "payment_order"
SUBJECT_PAYMENT_ATTEMPT = "payment_attempt"
SUBJECT_PAYMENT_REFUND = "payment_refund"
SUBJECT_PROVIDER_EVENT = "provider_event"
SUBJECT_ORGANIZATION = "organization"

SUBJECT_TYPES = (
    SUBJECT_PAYMENT_ORDER,
    SUBJECT_PAYMENT_ATTEMPT,
    SUBJECT_PAYMENT_REFUND,
    SUBJECT_PROVIDER_EVENT,
    SUBJECT_ORGANIZATION,
)

# An actor is not always a user. A provider delivers a webhook, a
# sweeper acts with no principal at all, and an unauthenticated
# caller is still an actor whose denial is worth recording. This
# is the dimension `audit_events.actor_user_id` cannot express,
# because it is a foreign key into `users`.
ACTOR_MERCHANT_USER = "merchant_user"
ACTOR_API_CREDENTIAL = "api_credential"
ACTOR_PROVIDER = "provider"
ACTOR_SYSTEM = "system"
ACTOR_ANONYMOUS = "anonymous"

ACTOR_TYPES = (
    ACTOR_MERCHANT_USER,
    ACTOR_API_CREDENTIAL,
    ACTOR_PROVIDER,
    ACTOR_SYSTEM,
    ACTOR_ANONYMOUS,
)

OUTCOME_SUCCEEDED = "succeeded"
OUTCOME_DENIED = "denied"
OUTCOME_DUPLICATE = "duplicate"
OUTCOME_CONFLICT = "conflict"
OUTCOME_FAILED = "failed"

OUTCOMES = (
    OUTCOME_SUCCEEDED,
    OUTCOME_DENIED,
    OUTCOME_DUPLICATE,
    OUTCOME_CONFLICT,
    OUTCOME_FAILED,
)

# The same shape app/core/observability.py accepts, so an
# identifier that reached a log line can be found here and an
# identifier that cannot be logged cannot be stored either.
CORRELATION_PATTERN = "^[A-Za-z0-9_-]{8,64}$"

# A safe actor identifier: a UUID in text form, a provider code,
# or a credential key identifier. Never an email address, never a
# raw client address. The pattern excludes `@` and `.`, so an
# address of either kind is refused by the database.
ACTOR_ID_PATTERN = "^[A-Za-z0-9_:-]{1,64}$"


class PaymentAuditEvent(Base):
    """One recorded payment-domain or webhook event."""

    __tablename__ = "payment_audit_events"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        server_default=text("gen_random_uuid()"),
    )

    # NOT NULL, unlike audit_events. Every event belongs to
    # exactly one tenant, which is what makes a scoped read
    # expressible at all.
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "payflow.organizations.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )

    event_type: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    subject_type: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )

    # The order, attempt or provider event this is about.
    subject_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        nullable=True,
    )

    # An attempt event also carries its order, so a reader can
    # assemble one order's whole history without a join against a
    # table it may not be able to read.
    related_order_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        nullable=True,
    )

    actor_type: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
    )

    # Safe identifier only, enforced by CHECK. A user id as text,
    # a provider code, a credential key identifier, or NULL.
    actor_id: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    outcome: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
    )

    # Joins this row to the structured log records of the same
    # request, in either process.
    correlation_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    # Set only where idempotency requires one event per delivery.
    # Unique per tenant, through a partial index, so a duplicate
    # webhook delivery cannot produce a second audit row.
    dedupe_key: Mapped[str | None] = mapped_column(
        String(160),
        nullable=True,
    )

    # Structured, privacy-safe metadata. Validated by the
    # existing audit payload guard before the insert is emitted,
    # so the same forbidden field names apply here as to
    # audit_events.
    event_metadata: Mapped[dict] = mapped_column(
        JSONB,
        nullable=False,
        server_default=text("'{}'::jsonb"),
    )

    # Server-side only. The runtime role cannot write it, so an
    # event cannot be backdated out of a reporting range.
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        CheckConstraint(
            "event_type IN ('" + "', '".join(EVENT_TYPES) + "')",
            name="event_type",
        ),
        CheckConstraint(
            "subject_type IN ('"
            + "', '".join(SUBJECT_TYPES)
            + "')",
            name="subject_type",
        ),
        CheckConstraint(
            "actor_type IN ('" + "', '".join(ACTOR_TYPES) + "')",
            name="actor_type",
        ),
        CheckConstraint(
            "outcome IN ('" + "', '".join(OUTCOMES) + "')",
            name="outcome",
        ),
        CheckConstraint(
            f"correlation_id ~ '{CORRELATION_PATTERN}'",
            name="correlation_id",
        ),
        # Refuses an email address or a dotted IP literal as an
        # actor identifier, at the database, regardless of what
        # a future call site passes.
        CheckConstraint(
            f"actor_id IS NULL OR actor_id ~ '{ACTOR_ID_PATTERN}'",
            name="actor_id",
        ),
        # One audit row per deduplicated delivery per tenant.
        # Partial, so the vast majority of events -- which have
        # no dedupe key -- are unconstrained and cost nothing.
        # This is what makes a duplicate webhook delivery unable
        # to produce a second audit row.
        Index(
            "uq_payment_audit_events_dedupe_key",
            "organization_id",
            "dedupe_key",
            unique=True,
            postgresql_where=text("dedupe_key IS NOT NULL"),
        ),
        # A tenant's own history, newest first.
        Index(
            "ix_payment_audit_events_tenant_time",
            "organization_id",
            text("occurred_at DESC"),
        ),
        # One subject's history within a tenant.
        Index(
            "ix_payment_audit_events_subject",
            "organization_id",
            "subject_type",
            "subject_id",
        ),
    )

    def __repr__(self) -> str:
        # No actor identifier and no metadata: this can reach a
        # log line, and neither belongs in one.
        return (
            "PaymentAuditEvent("
            f"event_type={self.event_type!r}, "
            f"outcome={self.outcome!r})"
        )
