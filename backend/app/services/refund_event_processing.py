"""Apply verified refund events into the refund settlement path.

Phase 7G.20, closing gap G31's wiring half. ``settle_refund``
(``app/services/refunds.py``, Phase 7G.17) is complete, tested,
and nothing in application code has ever called it. The payment
side of the analogous problem already has a working answer --
``apply_verified_events`` in ``app/services/provider_event_
processing.py`` (Phase 7G.15) -- but that module is payment-only:
its own docstring says plainly "It applies nothing for a refund
event, because this build has no refund state to move". That was
true when it was written, two phases before refund state existed,
and has not been revisited since. This module is the parallel,
equally narrow answer for refunds, not a change to that one.

Authorization is the HTTP layer's job here, not this module's.
The payment equivalent authorizes a dashboard *user* against an
organization (``get_accessible_organization``) because its route
sits behind a session. Every refund route sits behind an API
credential instead (``merchant_api.py``), which already names its
one organization directly -- there is no "accessible organization"
question left to ask once ``require_api_scope`` has answered it,
the same reason ``read_refund`` and ``request_refund`` take none
either.

Deliberately does not construct ``ProviderReferenceEvidence``
(``app/payments/provider_identity.py``). That class is payment
reference evidence specifically -- it carries a
``provider_payment_id`` and nothing refund-shaped -- and a test
walks the syntax tree of every module to assert it is built in
only the two places that already need it. A refund's evidence is
simpler: the verified inbox row and the refund row it names,
nothing else.

Same replay shape as the payment side otherwise: read durable,
previously verified inbox events naming one provider reference,
apply each in occurrence order, and let the refund state
machine's own forward-only ranking (``plan_refund_transition``)
decide duplicate, stale, applied or contradictory -- untouched.

Unlike the payment side, ``settle_refund`` takes no advisory lock
of its own. Read closely: it plans a transition from a plain
read, runs an UPDATE guarded by ``WHERE status = 'pending'``, then
unconditionally releases balance and writes an audit row from
that *plan* -- not from how many rows the UPDATE actually
touched. Two concurrent calls for the same refund could each plan
"apply" from the same pre-image and each run that tail. It has
been safe only because nothing outside a single-threaded test has
ever called it twice at once. This closes that the way
``_apply_one`` closes the equivalent gap on the payment side: a
transaction-scoped advisory lock, in its own namespace, taken
before every call -- here keyed by refund rather than by event,
because the race is two deliveries settling the same refund, not
necessarily the same delivery twice.
"""

import hashlib
import uuid

from dataclasses import dataclass
from enum import Enum

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core import metrics
from app.core.config import get_settings
from app.models import payment_audit as audit_vocab
from app.models.webhooks import VerifiedProviderEvent
from app.payments.contracts import RefundState
from app.payments.refund_policy import IllegalRefundTransition
from app.payments.webhook_contracts import (
    SANDBOX_PROVIDER_CODE,
    SandboxEventType,
)
from app.services import payment_audit
from app.services.refunds import (
    RefundConflict,
    read_refund,
    settle_refund,
)


REFUND_EVENT_TYPES = frozenset(
    {
        SandboxEventType.REFUND_PENDING,
        SandboxEventType.REFUND_SUCCEEDED,
        SandboxEventType.REFUND_FAILED,
    }
)

#: The provider-reported state each refund event names. Mirrors
#: ``webhook_processing_policy``'s own mapping in shape; not
#: imported from it because that module is pure policy with no
#: dependents allowed to call back into a mutating path, and
#: importing a private module-prefixed name across a file
#: boundary is not a dependency this module should take on.
REFUND_EVENT_TARGET_STATES = {
    SandboxEventType.REFUND_PENDING: RefundState.PENDING,
    SandboxEventType.REFUND_SUCCEEDED: RefundState.SUCCEEDED,
    SandboxEventType.REFUND_FAILED: RefundState.FAILED,
}

#: A bound on how much work one synchronize call may do, for the
#: same reason the payment side bounds it: a handful of events is
#: normal; a much larger number means something is wrong, and an
#: unbounded loop driven by stored rows is a lever worth not
#: handing out.
MAX_EVENTS_PER_SYNCHRONIZE = 32


class RefundEventProcessingError(Exception):
    """Base error. The caller owns rollback."""


class ProcessingNotEnabled(RefundEventProcessingError):
    """Refund event processing is switched off."""


class RefundEventNotFound(RefundEventProcessingError):
    """No such refund inside the authorized tenant."""


class ProcessingConflict(RefundEventProcessingError):
    """A verified event contradicts the stored refund state.

    Raised rather than swallowed, for the same reason the payment
    side raises it: a provider that reports ``failed`` for a
    refund we recorded as ``succeeded`` is either a provider
    defect or corrupted local state, and dropping the message
    quietly would hide both.
    """


class EventDisposition(str, Enum):
    """What one verified event did."""

    APPLIED = "applied"
    DUPLICATE = "duplicate"
    STALE = "stale"


_OUTCOME_TO_DISPOSITION = {
    "apply": EventDisposition.APPLIED,
    "ignore_duplicate": EventDisposition.DUPLICATE,
    "ignore_stale": EventDisposition.STALE,
}


@dataclass(frozen=True, slots=True)
class VerifiedRefundEvent:
    """One durable, previously verified refund delivery.

    Built only by ``_read_refund_events`` from a stored inbox
    row.
    """

    record_id: uuid.UUID
    organization_id: uuid.UUID
    event_id: str
    event_type: SandboxEventType
    provider_refund_id: str
    occurred_at: int

    def __post_init__(self) -> None:
        if not isinstance(self.record_id, uuid.UUID):
            raise ValueError("Valid inbox record id required")

        if not isinstance(self.organization_id, uuid.UUID):
            raise ValueError("Valid organization id required")

        if self.event_type not in REFUND_EVENT_TYPES:
            raise ValueError("Not a refund event type")

    @property
    def target_state(self) -> RefundState:
        return REFUND_EVENT_TARGET_STATES[self.event_type]


@dataclass(frozen=True, slots=True)
class AppliedRefundEvent:
    record_id: uuid.UUID
    event_type: SandboxEventType
    disposition: EventDisposition


@dataclass(frozen=True, slots=True)
class RefundSynchronizationReceipt:
    """What one synchronize call did, event by event."""

    organization_id: uuid.UUID
    refund_id: uuid.UUID
    provider_refund_id: str | None
    status: str
    events: tuple[AppliedRefundEvent, ...]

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
        or settings.sandbox_refunds_enabled is not True
    ):
        raise ProcessingNotEnabled(
            "Refund event processing is not available"
        )


def advisory_lock_key(
    organization_id: uuid.UUID,
    refund_id: uuid.UUID,
) -> int:
    """A deterministic signed int64 for one refund's settlement.

    Locked per refund, not per event: the race this closes is two
    deliveries settling the same refund concurrently, whether or
    not they share an event id. A distinct namespace from every
    other advisory lock key in this app (a fixed, unique byte
    prefix), so this lock never blocks on, or is blocked by, an
    identity it does not share.
    """

    material = (
        b"payflow.refund.event.apply.v1:"
        + organization_id.bytes
        + refund_id.bytes
    )

    digest = hashlib.sha256(material).digest()

    return int.from_bytes(digest[:8], byteorder="big", signed=True)


def _read_refund_events(
    db: Session,
    *,
    organization_id: uuid.UUID,
    provider_refund_id: str,
) -> tuple[VerifiedRefundEvent, ...]:
    """Read the verified deliveries naming one refund reference.

    Tenant-qualified in the statement, the same defence in depth
    ``provider_event_processing._read_events`` applies, even
    though ``provider_event_inbox`` is not itself under the
    tenant row-level-security policy: the ingest identity writes
    it without a tenant context, so the predicate here is the
    isolation.
    """

    rows = db.execute(
        select(
            VerifiedProviderEvent.id,
            VerifiedProviderEvent.organization_id,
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
            == provider_refund_id,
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
            # which is a schema problem; guessing a state from an
            # unknown event is not a recovery.
            raise ProcessingConflict(
                "Stored event type is not recognised"
            ) from None

        if event_type not in REFUND_EVENT_TYPES:
            # The inbox's own object_kind_match CHECK ties a
            # refund-shaped provider_object_id to a refund-shaped
            # event_type, so this cannot happen in a healthy
            # database -- refused rather than silently skipped,
            # for the same reason an unrecognised event type is
            # refused above rather than guessed at.
            raise ProcessingConflict(
                "Stored event type does not match a refund "
                "reference"
            )

        events.append(
            VerifiedRefundEvent(
                record_id=row.id,
                organization_id=row.organization_id,
                event_id=row.event_id,
                event_type=event_type,
                provider_refund_id=row.provider_object_id,
                occurred_at=row.occurred_at,
            )
        )

    return tuple(events)


def _apply_one(
    db: Session,
    *,
    organization_id: uuid.UUID,
    refund_id: uuid.UUID,
    order_id: uuid.UUID,
    event: VerifiedRefundEvent,
) -> AppliedRefundEvent:
    """Apply one verified event under its own advisory lock."""

    db.execute(
        text("SELECT pg_advisory_xact_lock(:key)"),
        {
            "key": advisory_lock_key(
                organization_id,
                refund_id,
            )
        },
    )

    try:
        outcome = settle_refund(
            db,
            organization_id=organization_id,
            refund_id=refund_id,
            reported=event.target_state,
        )

    except RefundConflict:
        # By construction this refund was found by exactly this
        # provider reference (see `synchronize_refund`), so
        # `settle_refund` cannot call it not-found or
        # referenceless. Caught anyway, for the same reason every
        # exception here is caught rather than left to propagate
        # as something unrelated.
        metrics.REFUND_EVENT_PROCESSING.increment(
            outcome="error"
        )
        raise ProcessingConflict(
            "Refund settlement conflict"
        ) from None

    except IllegalRefundTransition:
        metrics.REFUND_EVENT_PROCESSING.increment(
            outcome="conflict"
        )
        raise ProcessingConflict(
            "Verified event contradicts the recorded refund "
            "state"
        ) from None

    disposition = _OUTCOME_TO_DISPOSITION[outcome]

    metrics.REFUND_EVENT_PROCESSING.increment(
        outcome=disposition.value
    )

    if disposition is EventDisposition.APPLIED:
        payment_audit.record_event(
            db,
            organization_id=organization_id,
            event_type=audit_vocab.WEBHOOK_PROCESSED,
            subject_type=audit_vocab.SUBJECT_PROVIDER_EVENT,
            subject_id=event.record_id,
            related_order_id=order_id,
            actor_type=audit_vocab.ACTOR_PROVIDER,
            outcome=audit_vocab.OUTCOME_SUCCEEDED,
            event_metadata={
                "provider_code": SANDBOX_PROVIDER_CODE,
                "event_type": event.event_type.value,
                "refund_id": str(refund_id),
                "to_status": event.target_state.value,
            },
        )

    return AppliedRefundEvent(
        record_id=event.record_id,
        event_type=event.event_type,
        disposition=disposition,
    )


def synchronize_refund(
    db: Session,
    *,
    organization_id: uuid.UUID,
    refund_id: uuid.UUID,
) -> RefundSynchronizationReceipt:
    """Apply every verified event naming this refund's reference.

    ``organization_id`` must already be trusted server-side state
    -- an authenticated API credential's own organization, as
    every refund route already requires before reaching the
    service layer. This function takes no further authorization,
    the same way ``read_refund`` and ``request_refund`` take
    none: the HTTP layer's ``require_api_scope`` has already
    answered that question before this is called.

    Runs inside the caller's transaction and never commits, so
    one synchronize is one atomic unit: either every applicable
    event is recorded with its audit row, or none is.
    """

    _require_enabled()
    _validate_uuid(organization_id, "organization")
    _validate_uuid(refund_id, "refund")

    refund = read_refund(
        db,
        organization_id=organization_id,
        refund_id=refund_id,
    )

    if refund is None:
        raise RefundEventNotFound("Refund not found")

    if refund["provider_refund_id"] is None:
        # A refund's reference is written once, at INSERT
        # (refunds.py), never later -- so a missing one here is
        # not a wait for a reference that is about to arrive, it
        # is a refund no event could ever have named.
        metrics.REFUND_EVENT_PROCESSING.increment(
            outcome="unmatched"
        )

        return RefundSynchronizationReceipt(
            organization_id=organization_id,
            refund_id=refund_id,
            provider_refund_id=None,
            status=refund["status"],
            events=(),
        )

    events = _read_refund_events(
        db,
        organization_id=organization_id,
        provider_refund_id=refund["provider_refund_id"],
    )

    if not events:
        metrics.REFUND_EVENT_PROCESSING.increment(
            outcome="unmatched"
        )

    applied: list[AppliedRefundEvent] = []

    for event in events:
        applied.append(
            _apply_one(
                db,
                organization_id=organization_id,
                refund_id=refund_id,
                order_id=refund["order_id"],
                event=event,
            )
        )

    # Re-read rather than assuming: the loop above may have moved
    # the refund, and the stored row is the only thing that can
    # be reported as its state.
    current = read_refund(
        db,
        organization_id=organization_id,
        refund_id=refund_id,
    )

    return RefundSynchronizationReceipt(
        organization_id=organization_id,
        refund_id=refund_id,
        provider_refund_id=current["provider_refund_id"],
        status=current["status"],
        events=tuple(applied),
    )
