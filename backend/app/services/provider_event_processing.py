"""Apply verified provider events to payment state.

Phase 7G.15.

This closes the last gap in the lifecycle. The webhook route has
been recording authenticated deliveries into
``payflow.provider_event_inbox`` since Phase 7G.6D, and that row
has never been read by anything that could act on it -- the
route's own docstring says so, and a test asserts the route
imports neither the transition service nor the reference
boundary. The evidence has been accumulating with no consumer.

This module is the consumer. It is a separate module from the
route on purpose: *recording* a delivery and *acting* on one are
different operations with different authority, and keeping them
in one file is how they come to share a code path.

Where the authority comes from
------------------------------

Not from the caller. A merchant asking us to refresh a payment
is asking us to **look**, and that is all their permission
buys. The authority for a transition is the inbox row, and that
row exists only because:

    the URL carried an unguessable endpoint selector that
    resolved to one tenant and provider account from server
    state, a stored credential version was permitted to verify,
    its secret opened under metadata rebuilt from the endpoint
    row, HMAC-SHA256 over the exact received bytes matched
    inside a bounded timestamp window, and the insert survived
    a unique constraint on the event identity.

``PROVIDER_PRINCIPAL_CHAIN.md`` sets out those five steps and
says the thing this module must not forget: *evidence is not
authorization*. So the evidence does not choose a transition. It
names a provider-reported state, and
``app/payments/state_machine.py`` decides whether that state is
reachable; a contradiction is refused rather than applied.

How an event finds its attempt
------------------------------

By the reference, and only by the reference. The inbox row
carries ``provider_object_id``; an attempt carries
``provider_payment_id``, which since Phase 7G.15 can only have
come from an authenticated provider response and can never be
changed. The match is therefore between two values the merchant
never supplied.

The lookup is tenant-qualified in the statement, because
``provider_event_inbox`` is deliberately **not** under the
row-level-security tenant policy -- the ingest identity writes
it without a tenant context. The predicate is the isolation, so
a live test asserts a cross-tenant event changes nothing.

Exactly-once, without mutating the inbox
----------------------------------------

The inbox row is never updated. No identity in this system holds
``UPDATE`` on it, which is a property worth keeping: the record
of what a provider delivered should not be editable by the thing
that reacts to it.

Replay protection comes from
``uq_payment_attempt_transitions_entry`` on
``(organization_id, attempt_id, to_status)``. An attempt enters
any state at most once, so re-running this is a no-op however
many times it happens, and the second writer of a race is told
it lost rather than being allowed to apply a decision planned
against state that has changed. Processing is therefore
idempotent by construction rather than by a flag.

What this module never does
---------------------------

It writes no provider reference: an event cannot give an
attempt a reference it does not already have, because a
reference is written once at creation. It never marks an inbox
row processed or quarantined. It starts no worker. It makes no
outbound call. It applies nothing for a refund event, because
this build has no refund state to move -- see the phase report
for the exact prerequisites.
"""

from __future__ import annotations

import hashlib
import uuid

from dataclasses import dataclass
from enum import Enum

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core import metrics
from app.core.config import get_settings
from app.core.tenant_context import bind_tenant
from app.models import payment_audit as audit_vocabulary
from app.models.payments import PaymentAttempt
from app.models.webhooks import VerifiedProviderEvent
from app.payments.contracts import PaymentState
from app.payments.provider_identity import (
    SANDBOX_PROVIDER_CODE,
    ProviderIdentityError,
    ProviderReferenceEvidence,
    ReferenceEvidenceSource,
)
from app.payments.state_machine import (
    IllegalTransition,
    OrderState,
    TenantMismatch,
    TransitionOutcome,
    TransitionTrigger,
)
from app.payments.webhook_contracts import SandboxEventType
from app.services import payment_audit
from app.services.organization_access import (
    get_accessible_organization,
)
from app.services.organization_rbac import permissions_for_role
from app.services.payment_transitions import (
    AttemptNotFound,
    ConcurrentTransition,
    TransitionAlreadyRecorded,
    TransitionNotEnabled,
    TransitionServiceError,
    apply_transition,
)


#: What a merchant needs to ask for a refresh. Read, not write:
#: the permission gates *asking us to look*, never the
#: transition. Refusing a read-capable member would delay the
#: same provider-authorized change rather than prevent it.
SYNCHRONIZE_PERMISSION = "payments.read"

#: The provider-reported state each payment event names. Refund
#: events are absent, not mapped to something approximate: this
#: build stores no refund state, and inventing one would be the
#: unsafe logic this phase was told not to invent.
EVENT_TARGET_STATES = {
    SandboxEventType.PAYMENT_PROCESSING: (
        PaymentState.PROCESSING
    ),
    SandboxEventType.PAYMENT_SUCCEEDED: PaymentState.SUCCEEDED,
    SandboxEventType.PAYMENT_FAILED: PaymentState.FAILED,
}

REFUND_EVENT_TYPES = frozenset(
    {
        SandboxEventType.REFUND_PENDING,
        SandboxEventType.REFUND_SUCCEEDED,
        SandboxEventType.REFUND_FAILED,
    }
)

#: A bound on how much work one synchronize call may do. An
#: attempt accumulates a handful of events in normal operation;
#: a much larger number means something is wrong, and an
#: unbounded loop driven by stored rows is a lever worth not
#: handing out.
MAX_EVENTS_PER_SYNCHRONIZE = 32


class ProviderEventProcessingError(Exception):
    """Base error. The caller owns rollback."""


class ProcessingNotEnabled(ProviderEventProcessingError):
    """Verified-event processing is switched off."""


class ProcessingAccessDenied(ProviderEventProcessingError):
    """The actor may not ask about this attempt."""


class ProcessingAttemptNotFound(ProviderEventProcessingError):
    """No such attempt inside the authorized tenant."""


class ProcessingConflict(ProviderEventProcessingError):
    """A verified event contradicts the stored state.

    Raised rather than swallowed. A provider that reports
    ``failed`` for a payment we recorded as ``succeeded`` is
    either a provider defect or corrupted local state, and
    dropping the message quietly would hide both.
    """


class EventDisposition(str, Enum):
    """What one verified event did."""

    APPLIED = "applied"
    DUPLICATE = "duplicate"
    STALE = "stale"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True, slots=True)
class VerifiedEventEvidence:
    """One durable, previously verified provider delivery.

    Built only by ``_read_events`` from a stored inbox row. It
    is the second and last place in ``app/`` that constructs
    ``ProviderReferenceEvidence``; a test walks the syntax tree
    of every module to assert there is no third.

    ``target_state`` is what the provider *says*. Whether the
    attempt may go there is not decided here.
    """

    record_id: uuid.UUID
    organization_id: uuid.UUID
    event_id: str
    event_type: SandboxEventType
    occurred_at: int
    reference: ProviderReferenceEvidence

    def __post_init__(self) -> None:
        if not isinstance(self.record_id, uuid.UUID):
            raise ProviderIdentityError(
                "Valid inbox record id required"
            )

        if not isinstance(self.event_type, SandboxEventType):
            raise ProviderIdentityError("Invalid event type")

        if not isinstance(
            self.reference,
            ProviderReferenceEvidence,
        ):
            raise ProviderIdentityError(
                "Verified callback evidence required"
            )

        if not self.reference.from_verified_callback:
            raise ProviderIdentityError(
                "Event evidence must name a verified callback"
            )

        if (
            self.reference.organization_id
            != self.organization_id
        ):
            raise ProviderIdentityError(
                "Event and reference name different tenants"
            )

    @property
    def provider_payment_id(self) -> str:
        return self.reference.provider_payment_id

    @property
    def target_state(self) -> PaymentState | None:
        """The state this event reports, or None for a refund."""

        return EVENT_TARGET_STATES.get(self.event_type)


@dataclass(frozen=True, slots=True)
class AppliedEvent:
    record_id: uuid.UUID
    event_type: SandboxEventType
    disposition: EventDisposition
    from_state: PaymentState | None
    to_state: PaymentState | None


@dataclass(frozen=True, slots=True)
class ProcessingReceipt:
    """What one synchronize call did, event by event."""

    organization_id: uuid.UUID
    attempt_id: uuid.UUID
    provider_payment_id: str | None
    state: PaymentState
    order_state: OrderState | None
    events: tuple[AppliedEvent, ...]

    @property
    def changed(self) -> bool:
        return any(
            item.disposition is EventDisposition.APPLIED
            for item in self.events
        )


def _validate_uuid(value, label: str) -> uuid.UUID:
    if not isinstance(value, uuid.UUID) or value.int == 0:
        raise ValueError(f"Valid {label} UUID required")

    return value


def _require_enabled() -> None:
    settings = get_settings()

    if (
        settings.app_env != "development"
        or settings.sandbox_payment_attempts_enabled is not True
        or getattr(
            settings,
            "payment_transitions_enabled",
            False,
        )
        is not True
    ):
        raise ProcessingNotEnabled(
            "Provider event processing is not available"
        )


def _authorize(
    db: Session,
    *,
    actor_user_id: uuid.UUID,
    organization_id: uuid.UUID,
) -> None:
    access = get_accessible_organization(
        db,
        actor_user_id,
        organization_id,
    )

    if access is None:
        raise ProcessingAccessDenied(
            "Payment synchronization is not permitted"
        )

    role = access[1]

    if isinstance(role, Enum):
        role = role.value

    if (
        not isinstance(role, str)
        or SYNCHRONIZE_PERMISSION
        not in permissions_for_role(role)
    ):
        raise ProcessingAccessDenied(
            "Payment synchronization is not permitted"
        )


def advisory_lock_key(
    organization_id: uuid.UUID,
    record_id: uuid.UUID,
) -> int:
    """A deterministic signed int64 for one inbox event.

    A distinct namespace from ``webhook_triage``'s key, so a
    triage inspection and an event application do not block each
    other on an identity they do not actually share. Collisions
    only reduce concurrency and never affect authorization.
    """

    material = (
        b"payflow.provider.event.apply.v1:"
        + organization_id.bytes
        + record_id.bytes
    )

    digest = hashlib.sha256(material).digest()

    return int.from_bytes(digest[:8], byteorder="big", signed=True)


def _read_attempt(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
):
    row = db.execute(
        select(
            PaymentAttempt.id,
            PaymentAttempt.organization_id,
            PaymentAttempt.order_id,
            PaymentAttempt.provider_code,
            PaymentAttempt.provider_payment_id,
            PaymentAttempt.status,
        ).where(
            PaymentAttempt.organization_id == organization_id,
            PaymentAttempt.id == attempt_id,
        )
    ).one_or_none()

    if row is None:
        raise ProcessingAttemptNotFound("Payment attempt not found")

    return row


def _read_events(
    db: Session,
    *,
    organization_id: uuid.UUID,
    provider_payment_id: str,
) -> tuple[VerifiedEventEvidence, ...]:
    """Read the verified deliveries naming one reference.

    Tenant-qualified in the statement. Ordered by the provider's
    own ``occurred_at`` and then by ``received_at``, so events
    are considered in the order the provider says they happened
    and ties resolve to arrival order rather than to whatever
    the planner returns.
    """

    rows = db.execute(
        select(
            VerifiedProviderEvent.id,
            VerifiedProviderEvent.organization_id,
            VerifiedProviderEvent.provider_code,
            VerifiedProviderEvent.event_id,
            VerifiedProviderEvent.event_type,
            VerifiedProviderEvent.provider_object_id,
            VerifiedProviderEvent.occurred_at,
        )
        .where(
            VerifiedProviderEvent.organization_id
            == organization_id,
            VerifiedProviderEvent.provider_code
            == SANDBOX_PROVIDER_CODE,
            VerifiedProviderEvent.provider_object_id
            == provider_payment_id,
        )
        .order_by(
            VerifiedProviderEvent.occurred_at,
            VerifiedProviderEvent.received_at,
        )
        .limit(MAX_EVENTS_PER_SYNCHRONIZE)
    ).fetchall()

    events = []

    for row in rows:
        try:
            event_type = SandboxEventType(row.event_type)
        except ValueError:
            # A stored event type this build does not define.
            # The CHECK constraint and the enum have drifted,
            # which is a schema problem; guessing a state from
            # an unknown event is not a recovery.
            raise ProcessingConflict(
                "Stored event type is not recognised"
            ) from None

        events.append(
            VerifiedEventEvidence(
                record_id=row.id,
                organization_id=row.organization_id,
                event_id=row.event_id,
                event_type=event_type,
                occurred_at=row.occurred_at,
                reference=ProviderReferenceEvidence(
                    source=(
                        ReferenceEvidenceSource.VERIFIED_CALLBACK
                    ),
                    organization_id=row.organization_id,
                    provider_code=row.provider_code,
                    provider_payment_id=row.provider_object_id,
                    correlation=str(row.id),
                ),
            )
        )

    return tuple(events)


def _apply_one(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
    order_id: uuid.UUID,
    event: VerifiedEventEvidence,
) -> tuple[AppliedEvent, OrderState | None]:
    """Apply one verified event, or record why it did nothing."""

    target = event.target_state

    if target is None:
        metrics.PROVIDER_EVENT_PROCESSING.increment(
            outcome="unsupported"
        )

        return (
            AppliedEvent(
                record_id=event.record_id,
                event_type=event.event_type,
                disposition=EventDisposition.UNSUPPORTED,
                from_state=None,
                to_state=None,
            ),
            None,
        )

    # The documented canonical lock order puts the inbox event
    # identity first for event-driven operations, ahead of the
    # order and attempt rows that `apply_transition` locks. Both
    # roles take it in the same order, so no cycle exists.
    db.execute(
        text("SELECT pg_advisory_xact_lock(:key)"),
        {
            "key": advisory_lock_key(
                organization_id,
                event.record_id,
            )
        },
    )

    try:
        receipt = apply_transition(
            db,
            organization_id=organization_id,
            attempt_id=attempt_id,
            to_state=target,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            evidence_id=str(event.record_id),
        )

    except TransitionNotEnabled:
        metrics.PROVIDER_EVENT_PROCESSING.increment(
            outcome="not_enabled"
        )
        raise ProcessingNotEnabled(
            "Provider event processing is not available"
        ) from None

    except AttemptNotFound:
        metrics.PROVIDER_EVENT_PROCESSING.increment(
            outcome="error"
        )
        raise ProcessingAttemptNotFound(
            "Payment attempt not found"
        ) from None

    except (ConcurrentTransition, TransitionAlreadyRecorded):
        # Another writer moved this attempt first. The decision
        # was planned against state the row no longer holds, so
        # the caller must re-read rather than retry.
        metrics.PROVIDER_EVENT_PROCESSING.increment(
            outcome="conflict"
        )
        raise ProcessingConflict(
            "Payment state changed while applying this event"
        ) from None

    except IllegalTransition:
        metrics.PROVIDER_EVENT_PROCESSING.increment(
            outcome="conflict"
        )
        raise ProcessingConflict(
            "Verified event contradicts the recorded payment "
            "state"
        ) from None

    except TenantMismatch:
        metrics.PROVIDER_EVENT_PROCESSING.increment(
            outcome="denied"
        )
        raise ProcessingAccessDenied(
            "Payment synchronization is not permitted"
        ) from None

    except TransitionServiceError:
        metrics.PROVIDER_EVENT_PROCESSING.increment(
            outcome="error"
        )
        raise

    disposition = {
        TransitionOutcome.APPLY: EventDisposition.APPLIED,
        TransitionOutcome.IGNORE_DUPLICATE: (
            EventDisposition.DUPLICATE
        ),
        TransitionOutcome.IGNORE_STALE: EventDisposition.STALE,
    }[receipt.outcome]

    metrics.PROVIDER_EVENT_PROCESSING.increment(
        outcome=disposition.value
    )

    if disposition is EventDisposition.APPLIED:
        payment_audit.record_event(
            db,
            organization_id=organization_id,
            event_type=audit_vocabulary.WEBHOOK_PROCESSED,
            subject_type=(
                audit_vocabulary.SUBJECT_PROVIDER_EVENT
            ),
            subject_id=event.record_id,
            # The order as well as the attempt, so one order's
            # whole history can be assembled from the trail
            # alone -- the same reason the attempt creator
            # records it.
            related_order_id=order_id,
            actor_type=audit_vocabulary.ACTOR_PROVIDER,
            outcome=audit_vocabulary.OUTCOME_SUCCEEDED,
            event_metadata={
                "provider_code": SANDBOX_PROVIDER_CODE,
                "event_type": event.event_type.value,
                "attempt_id": str(attempt_id),
                "from_status": receipt.from_state.value,
                "to_status": receipt.to_state.value,
            },
        )

    return (
        AppliedEvent(
            record_id=event.record_id,
            event_type=event.event_type,
            disposition=disposition,
            from_state=receipt.from_state,
            to_state=receipt.to_state,
        ),
        receipt.order_state,
    )


def apply_verified_events(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
) -> ProcessingReceipt:
    """Apply every verified event that names this attempt.

    No authorization is taken here: ``organization_id`` must
    already be trusted server state, exactly as
    ``apply_transition`` requires. The merchant-facing entry
    point is ``synchronize_payment_attempt``, which authorizes
    first and then calls this.

    Runs inside the caller's transaction and never commits, so
    one synchronize is one atomic unit: either every applicable
    event is recorded with its audit row or none is.
    """

    _require_enabled()
    _validate_uuid(organization_id, "organization")
    _validate_uuid(attempt_id, "attempt")

    bind_tenant(db, organization_id)

    attempt = _read_attempt(
        db,
        organization_id=organization_id,
        attempt_id=attempt_id,
    )

    try:
        state = PaymentState(attempt.status)
    except ValueError:
        raise ProcessingConflict(
            "Stored attempt state is not recognised"
        ) from None

    if attempt.provider_payment_id is None:
        # Nothing can be matched to this attempt. A
        # provider-less attempt never acquires a reference, and
        # an initiated one has had its reference since the row
        # existed, so this is a terminal description rather than
        # a wait.
        metrics.PROVIDER_EVENT_PROCESSING.increment(
            outcome="unmatched"
        )

        return ProcessingReceipt(
            organization_id=organization_id,
            attempt_id=attempt_id,
            provider_payment_id=None,
            state=state,
            order_state=None,
            events=(),
        )

    events = _read_events(
        db,
        organization_id=organization_id,
        provider_payment_id=attempt.provider_payment_id,
    )

    if not events:
        metrics.PROVIDER_EVENT_PROCESSING.increment(
            outcome="unmatched"
        )

    applied: list[AppliedEvent] = []
    order_state: OrderState | None = None

    for event in events:
        result, derived = _apply_one(
            db,
            organization_id=organization_id,
            attempt_id=attempt_id,
            order_id=attempt.order_id,
            event=event,
        )

        applied.append(result)

        if derived is not None:
            order_state = derived

    # Re-read rather than assuming: the loop above may have
    # moved the attempt several times, and the stored row is the
    # only thing that can be reported as its state.
    current = _read_attempt(
        db,
        organization_id=organization_id,
        attempt_id=attempt_id,
    )

    return ProcessingReceipt(
        organization_id=organization_id,
        attempt_id=attempt_id,
        provider_payment_id=current.provider_payment_id,
        state=PaymentState(current.status),
        order_state=order_state,
        events=tuple(applied),
    )


def synchronize_payment_attempt(
    db: Session,
    *,
    actor_user_id: uuid.UUID,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
) -> ProcessingReceipt:
    """Merchant-facing refresh of one attempt from its events.

    The actor's permission authorizes the *request to look*. It
    does not authorize any transition this performs: every
    transition is justified by a verified provider delivery, and
    an actor who could not ask would only be delaying the same
    change rather than preventing it.

    Runs inside the caller's transaction and does not commit.
    """

    _require_enabled()

    _validate_uuid(actor_user_id, "actor")
    _validate_uuid(organization_id, "organization")
    _validate_uuid(attempt_id, "attempt")

    _authorize(
        db,
        actor_user_id=actor_user_id,
        organization_id=organization_id,
    )

    return apply_verified_events(
        db,
        organization_id=organization_id,
        attempt_id=attempt_id,
    )
