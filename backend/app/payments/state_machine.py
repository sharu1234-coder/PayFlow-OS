"""Pure payment lifecycle policy.

Phase 7G.5C.

This module decides what a payment attempt is allowed to do
next. It performs no database, network or filesystem access, it
makes no authorization lookups, and it never mutates anything.
It takes snapshots and returns decisions, which is the same
contract the rest of ``app/payments`` follows.

Three problems shape the design.

**Out-of-order delivery.** A provider may deliver a
``processing`` notification after a ``succeeded`` one. Treating
that as an error would make ordinary network behaviour look like
a fault, and applying it would move a settled payment backwards.
States are therefore ranked, and a notification that names a
rank below the current one is ignored as stale.

**Duplicate delivery.** The same notification may arrive twice.
Re-applying it must be a no-op rather than a second transition,
so a notification naming the current state is ignored as a
duplicate. The inbox's replay guard already de-duplicates by
event identity; this is the second line, for the case where two
distinct events carry the same state.

**Contradiction.** ``succeeded`` and ``failed`` share the
highest rank. A notification that would move an attempt from one
terminal state to a different one is not stale and not a
duplicate: it is a contradiction, and it is rejected loudly
rather than dropped, because silently discarding it would hide
either a provider defect or corrupted state.

Concurrency is not handled by a flag. A decision carries the
conditional update that must be used to apply it, so the write
only lands if the row still holds the state the decision was
planned against. Two concurrent writers cannot both win, and the
loser is told to re-plan rather than retry blindly.

Nothing here enables a payment write. The decisions this module
returns have no authority of their own; a caller still needs a
trusted principal and the database privileges to act, and
neither exists for provider-driven transitions today.
"""

from __future__ import annotations

import uuid

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType

from app.payments.contracts import PaymentState


class OrderState(str, Enum):
    """The three states a payment order may hold.

    Mirrors ``ck_payment_orders_status_valid``.
    """

    OPEN = "open"
    PAID = "paid"
    CANCELLED = "cancelled"


class TransitionTrigger(str, Enum):
    """What is asking for a transition.

    The trigger constrains the target, so a cancellation cannot
    arrive disguised as a provider notification and an expiry
    sweep cannot mark an attempt successful.
    """

    PROVIDER_EVENT = "provider_event"
    PROVIDER_FETCH = "provider_fetch"
    MERCHANT_CANCEL = "merchant_cancel"
    EXPIRY_SWEEP = "expiry_sweep"
    RECOVERY = "recovery"


class TransitionOutcome(str, Enum):
    """What the caller should do with a planned transition."""

    APPLY = "apply"
    IGNORE_DUPLICATE = "ignore_duplicate"
    IGNORE_STALE = "ignore_stale"


# Ranks express "forward only". Every terminal state shares the
# highest rank, which is what separates a stale notification
# from a contradictory one.
_PROGRESSION = MappingProxyType(
    {
        PaymentState.CREATED: 0,
        PaymentState.REQUIRES_ACTION: 1,
        PaymentState.PROCESSING: 2,
        PaymentState.AUTHORIZED: 3,
        PaymentState.SUCCEEDED: 4,
        PaymentState.FAILED: 4,
        PaymentState.CANCELLED: 4,
    }
)

TERMINAL_STATES = frozenset(
    {
        PaymentState.SUCCEEDED,
        PaymentState.FAILED,
        PaymentState.CANCELLED,
    }
)

LIVE_STATES = frozenset(
    {
        PaymentState.CREATED,
        PaymentState.REQUIRES_ACTION,
        PaymentState.PROCESSING,
        PaymentState.AUTHORIZED,
    }
)

#: The state every attempt starts in.
INITIAL_STATE = PaymentState.CREATED

#: A merchant cancellation may only ever reach this state.
CANCELLATION_TARGET = PaymentState.CANCELLED

#: An expiry sweep may only ever reach this state. There is no
#: distinct ``expired`` state, because the attempt status CHECK
#: constraint does not define one; the reason is preserved in the
#: transition record instead.
EXPIRY_TARGET = PaymentState.FAILED

#: Triggers that may only produce one specific target.
_RESTRICTED_TRIGGERS = MappingProxyType(
    {
        TransitionTrigger.MERCHANT_CANCEL: CANCELLATION_TARGET,
        TransitionTrigger.EXPIRY_SWEEP: EXPIRY_TARGET,
    }
)

MAX_REASON_CHARS = 64

_REASONS = frozenset(
    {
        "provider_reported",
        "provider_declined",
        "merchant_requested",
        "attempt_expired",
        "reconciled",
    }
)


class StateMachineError(Exception):
    """Base class; never raised directly."""

    __slots__ = ()


class IllegalTransition(StateMachineError):
    """The requested transition is not permitted.

    Raised for a contradiction between terminal states, for a
    transition out of a terminal state, and for a trigger used to
    reach a state it may not reach. These are refusals, not
    routine outcomes, so they are not expressible as an
    ``Ignore`` result.
    """

    __slots__ = ("from_state", "to_state", "trigger")

    def __init__(self, from_state, to_state, trigger):
        self.from_state = from_state
        self.to_state = to_state
        self.trigger = trigger

        super().__init__("Payment transition is not permitted")


class TenantMismatch(StateMachineError):
    """Inputs describe more than one organization."""

    __slots__ = ()


def _require_state(value, label):
    if not isinstance(value, PaymentState):
        raise TypeError(f"{label} must be a PaymentState")

    if value not in _PROGRESSION:
        raise ValueError(f"{label} is not a known payment state")

    return value


def _require_uuid(value, label):
    if not isinstance(value, uuid.UUID) or value.int == 0:
        raise ValueError(f"Valid {label} required")

    return value


def _require_aware(value, label):
    if not isinstance(value, datetime):
        raise TypeError(f"{label} must be a datetime")

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{label} must be timezone aware")

    return value


def forward_pairs() -> tuple[tuple[str, str], ...]:
    """Every ordered state pair a transition may record.

    Returned as raw status values so the database constraint and
    the policy are generated from one definition rather than
    maintained as two lists that can drift apart.
    """

    pairs = [
        (earlier.value, later.value)
        for earlier in PaymentState
        for later in PaymentState
        if _PROGRESSION[later] > _PROGRESSION[earlier]
    ]

    return tuple(sorted(pairs))


def is_terminal(state) -> bool:
    return _require_state(state, "state") in TERMINAL_STATES


def is_live(state) -> bool:
    return _require_state(state, "state") in LIVE_STATES


def rank(state) -> int:
    return _PROGRESSION[_require_state(state, "state")]


@dataclass(frozen=True, slots=True)
class ConditionalUpdate:
    """The compare-and-set a decision must be applied with.

    The caller must issue an update whose predicate includes both
    the attempt identity and ``expected_state``. If it reports no
    affected row, another writer changed the attempt first; the
    caller must re-read and re-plan rather than retry, because
    the decision was made against state that no longer holds.
    """

    attempt_id: uuid.UUID
    organization_id: uuid.UUID
    expected_state: PaymentState
    new_state: PaymentState

    def __post_init__(self) -> None:
        _require_uuid(self.attempt_id, "attempt id")
        _require_uuid(self.organization_id, "organization id")
        _require_state(self.expected_state, "expected state")
        _require_state(self.new_state, "new state")

        if self.expected_state == self.new_state:
            raise ValueError(
                "A conditional update must change the state"
            )


@dataclass(frozen=True, slots=True)
class AttemptSnapshot:
    """What is known about one attempt, as stored."""

    attempt_id: uuid.UUID
    organization_id: uuid.UUID
    order_id: uuid.UUID
    state: PaymentState

    def __post_init__(self) -> None:
        _require_uuid(self.attempt_id, "attempt id")
        _require_uuid(self.organization_id, "organization id")
        _require_uuid(self.order_id, "order id")
        _require_state(self.state, "state")


@dataclass(frozen=True, slots=True)
class TransitionDecision:
    """The planned outcome of one transition request."""

    outcome: TransitionOutcome
    from_state: PaymentState
    to_state: PaymentState
    trigger: TransitionTrigger
    reason: str
    update: ConditionalUpdate | None

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, TransitionOutcome):
            raise TypeError("Invalid transition outcome")

        if not isinstance(self.trigger, TransitionTrigger):
            raise TypeError("Invalid transition trigger")

        _require_state(self.from_state, "from state")
        _require_state(self.to_state, "to state")

        if self.reason not in _REASONS:
            raise ValueError("Unknown transition reason")

        applying = self.outcome is TransitionOutcome.APPLY

        if applying != (self.update is not None):
            raise ValueError(
                "Only an applied transition carries an update"
            )

        if applying and self.from_state == self.to_state:
            raise ValueError(
                "An applied transition must change the state"
            )

    @property
    def changes_state(self) -> bool:
        return self.outcome is TransitionOutcome.APPLY


@dataclass(frozen=True, slots=True)
class AttemptTransition:
    """One immutable row of transition history.

    Append-only by design: there is no field that would let a
    recorded transition be amended, and the persistence layer is
    expected to hold no UPDATE or DELETE privilege on the table
    that stores it, exactly as ``audit_events`` does not.
    """

    attempt_id: uuid.UUID
    organization_id: uuid.UUID
    from_state: PaymentState
    to_state: PaymentState
    trigger: TransitionTrigger
    reason: str
    occurred_at: datetime
    evidence_id: str | None = None

    def __post_init__(self) -> None:
        _require_uuid(self.attempt_id, "attempt id")
        _require_uuid(self.organization_id, "organization id")
        _require_state(self.from_state, "from state")
        _require_state(self.to_state, "to state")
        _require_aware(self.occurred_at, "occurred at")

        if not isinstance(self.trigger, TransitionTrigger):
            raise TypeError("Invalid transition trigger")

        if self.reason not in _REASONS:
            raise ValueError("Unknown transition reason")

        if self.from_state == self.to_state:
            raise ValueError(
                "History records a change, not a repetition"
            )

        if rank(self.to_state) < rank(self.from_state):
            raise ValueError(
                "History cannot record a backward transition"
            )

        if self.evidence_id is not None:
            if (
                not isinstance(self.evidence_id, str)
                or not 1 <= len(self.evidence_id) <= 128
            ):
                raise ValueError("Invalid evidence identifier")


def _reason_for(trigger, to_state) -> str:
    if trigger is TransitionTrigger.MERCHANT_CANCEL:
        return "merchant_requested"

    if trigger is TransitionTrigger.EXPIRY_SWEEP:
        return "attempt_expired"

    if trigger is TransitionTrigger.RECOVERY:
        return "reconciled"

    if to_state is PaymentState.FAILED:
        return "provider_declined"

    return "provider_reported"


def plan_attempt_transition(
    snapshot: AttemptSnapshot,
    *,
    to_state: PaymentState,
    trigger: TransitionTrigger,
    organization_id: uuid.UUID,
) -> TransitionDecision:
    """Decide what a transition request should do.

    ``organization_id`` is the tenant the caller was routed to by
    trusted server state. It must match the attempt, so a request
    cannot act across tenants even when every other field is
    well formed.
    """

    if not isinstance(snapshot, AttemptSnapshot):
        raise TypeError("A stored attempt snapshot is required")

    if not isinstance(trigger, TransitionTrigger):
        raise TypeError("Invalid transition trigger")

    _require_state(to_state, "target state")
    _require_uuid(organization_id, "organization id")

    if snapshot.organization_id != organization_id:
        raise TenantMismatch(
            "Attempt belongs to a different organization"
        )

    required = _RESTRICTED_TRIGGERS.get(trigger)

    if required is not None and to_state is not required:
        raise IllegalTransition(
            snapshot.state,
            to_state,
            trigger,
        )

    current = snapshot.state
    reason = _reason_for(trigger, to_state)

    def decided(outcome, update=None):
        return TransitionDecision(
            outcome=outcome,
            from_state=current,
            to_state=to_state,
            trigger=trigger,
            reason=reason,
            update=update,
        )

    # A duplicate notification is a no-op, whatever the trigger.
    if to_state == current:
        return decided(TransitionOutcome.IGNORE_DUPLICATE)

    # Nothing leaves a terminal state. A different terminal state
    # is a contradiction, not a late notification.
    if current in TERMINAL_STATES:
        if rank(to_state) < rank(current):
            return decided(TransitionOutcome.IGNORE_STALE)

        raise IllegalTransition(current, to_state, trigger)

    # A cancellation or expiry may only act on a live attempt,
    # which the terminal check above has already guaranteed.
    if rank(to_state) < rank(current):
        return decided(TransitionOutcome.IGNORE_STALE)

    return decided(
        TransitionOutcome.APPLY,
        ConditionalUpdate(
            attempt_id=snapshot.attempt_id,
            organization_id=snapshot.organization_id,
            expected_state=current,
            new_state=to_state,
        ),
    )


def record_transition(
    decision: TransitionDecision,
    snapshot: AttemptSnapshot,
    *,
    occurred_at: datetime,
    evidence_id: str | None = None,
) -> AttemptTransition:
    """Build the history row for an applied decision."""

    if not isinstance(decision, TransitionDecision):
        raise TypeError("A transition decision is required")

    if not decision.changes_state:
        raise ValueError(
            "Only an applied transition is recorded"
        )

    if snapshot.state != decision.from_state:
        raise ValueError(
            "Snapshot no longer matches the decision"
        )

    return AttemptTransition(
        attempt_id=snapshot.attempt_id,
        organization_id=snapshot.organization_id,
        from_state=decision.from_state,
        to_state=decision.to_state,
        trigger=decision.trigger,
        reason=decision.reason,
        occurred_at=_require_aware(occurred_at, "occurred at"),
        evidence_id=evidence_id,
    )


def plan_order_state(attempt_states) -> OrderState:
    """Derive an order's state from its attempts.

    An order is paid once any attempt succeeded. It stays open
    while any attempt is still live. Otherwise every attempt
    ended without success, and the order is cancelled.

    An empty attempt set leaves the order open, because an order
    with no attempt has not been resolved either way.
    """

    states = [
        _require_state(state, "attempt state")
        for state in attempt_states
    ]

    if any(state is PaymentState.SUCCEEDED for state in states):
        return OrderState.PAID

    if any(state in LIVE_STATES for state in states):
        return OrderState.OPEN

    if not states:
        return OrderState.OPEN

    return OrderState.CANCELLED


def may_open_new_attempt(attempt_states) -> bool:
    """Whether another attempt may be created.

    Refused once the order is paid, and refused while an attempt
    is still live, which is the invariant the partial unique
    index ``ux_payment_attempts_one_live_or_successful`` already
    enforces in the database. Keeping both means the rule is
    stated once in policy and guaranteed once in storage.
    """

    states = [
        _require_state(state, "attempt state")
        for state in attempt_states
    ]

    if any(state is PaymentState.SUCCEEDED for state in states):
        return False

    return not any(state in LIVE_STATES for state in states)


def utc_now() -> datetime:
    """The clock this module uses when a caller needs one."""

    return datetime.now(timezone.utc)
