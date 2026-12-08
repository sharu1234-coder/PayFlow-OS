"""Pure refund policy.

Phase 7G.17.

This module decides what a refund is allowed to be and what it
is allowed to do next. Like ``state_machine``, it performs no
database, network or filesystem access, it makes no authorization
lookups, and it never mutates anything. It takes integers and
snapshots and returns decisions.

Three things shape the design, and all three are reasons this is
a separate module rather than an extension of the payment state
machine.

**A refund is not a payment moving backwards.** The payment state
machine is forward-only by rank, and every state it knows is a
state of *one* attempt. A refund is a distinct object with its
own lifecycle, its own amount and its own provider reference. If
a refund were modelled as a reverse transition on an attempt,
then a partially refunded payment would have to be either
``succeeded`` or something else, and neither is true: it
succeeded, *and* some of it came back. Phase 7G.15 recorded this
as prerequisite 5 and it is honoured here by keeping the two
lifecycles disjoint. An attempt's status never changes because a
refund happened.

**The refundable balance must be a stored quantity, not a sum.**
Phase 7G.15 recorded this as prerequisite 4. Hyperswitch's
``diesel_models::refund::Refund`` -- read for this phase -- keeps
``total_amount`` (the payment) and ``refund_amount`` (this
refund) and has no aggregate column; the refunded total is summed
when needed. We deliberately diverge, because a sum computed at
read time cannot be constrained by the database: two concurrent
partial refunds can each read the same prior total, each find
room, and each be allowed, and the ledger ends up over-refunded
with no constraint violated. ``payment_attempts
.refunded_minor_units`` is therefore a stored column with a
``CHECK`` bounding it by ``amount_minor_units``, so an
over-refund is rejected by PostgreSQL even if every line of
Python above it is wrong. The arithmetic here plans the increment;
the database is what guarantees it.

**Refusals are codes, not sentences.** Everything this module
refuses, it refuses with a stable identifier from
``RefundRefusal``, because the HTTP layer publishes these to
merchants and a merchant integration cannot match on prose.

Nothing here authorizes anything. A caller still needs a trusted
principal, the database privileges, and -- for the provider call
-- a sandbox adapter and the release gate's permission.
"""

from __future__ import annotations

import re
import uuid

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType

from app.payments.contracts import PaymentState, RefundState


#: Provider refund references the sandbox adapter mints.
#:
#: Deliberately a different prefix from ``sim_pay_``, so a
#: payment reference can never be mistaken for a refund
#: reference or stored in the other's column. Phase 7G.15
#: recorded as prerequisite 3 that the payment reference
#: registry's CHECK admits ``^sim_pay_[0-9a-f]{32}$`` only and
#: so could not hold a refund reference. It still cannot, and is
#: not asked to: refunds carry their own write-once reference
#: column with its own uniqueness and its own trigger. See the
#: migration's docstring for why widening the registry was
#: rejected.
REFUND_REFERENCE_PATTERN = r"^sim_ref_[0-9a-f]{32}$"

_REFUND_REFERENCE = re.compile(REFUND_REFERENCE_PATTERN)

#: The smallest refund the platform will accept, in minor units.
#:
#: 100 minor units is ``1.00`` of any currency we support. The
#: floor is adapted from Razorpay's documented minimum of INR
#: 1.00 per refund. It exists for two reasons: a sub-unit refund
#: is almost always an integration bug, and without a floor the
#: number of refund rows a single payment can carry is bounded
#: only by its amount in minor units.
MIN_REFUND_MINOR_UNITS = 100

#: How many refunds one attempt may carry, successful or not.
#:
#: Defence in depth, not business policy. With the floor above, a
#: large payment could still support thousands of refund rows,
#: and there is no rate limiting on any merchant surface yet
#: (gap G29). This bounds the damage a compromised credential
#: with ``refunds.request`` can do to one payment's ledger. It is
#: deliberately far above any plausible legitimate use.
MAX_REFUNDS_PER_ATTEMPT = 32

#: The only attempt state a refund may be requested against.
#:
#: Not merely "terminal": a ``failed`` or ``cancelled`` attempt
#: never took money, and an ``authorized`` one has not captured
#: it. Razorpay's documentation makes the same distinction when
#: it refuses refunds on uncaptured payments.
REFUNDABLE_ATTEMPT_STATE = PaymentState.SUCCEEDED


class RefundPosture(str, Enum):
    """How much of a payment has come back.

    Derived for display from two stored integers. It is never
    itself stored, because a stored copy could disagree with the
    columns it summarises.
    """

    NONE = "none"
    PARTIAL = "partial"
    FULL = "full"


class RefundRefusal(str, Enum):
    """Why a refund was refused.

    Stable identifiers. These reach merchants through the HTTP
    layer, so renaming one is a breaking API change.
    """

    ATTEMPT_NOT_REFUNDABLE = "attempt_not_refundable"
    CURRENCY_MISMATCH = "currency_mismatch"
    AMOUNT_NOT_POSITIVE = "amount_not_positive"
    AMOUNT_BELOW_MINIMUM = "amount_below_minimum"
    AMOUNT_EXCEEDS_REFUNDABLE = "amount_exceeds_refundable"
    REFUND_LIMIT_REACHED = "refund_limit_reached"
    REASON_NOT_RECOGNISED = "reason_not_recognised"


class RefundOutcome(str, Enum):
    """What the caller should do with a planned transition."""

    APPLY = "apply"
    IGNORE_DUPLICATE = "ignore_duplicate"
    IGNORE_STALE = "ignore_stale"


# A refund's own lifecycle, forward-only by rank. Both terminal
# states share the highest rank, which is what separates a stale
# notification from a contradictory one -- the same device the
# payment state machine uses, applied to a different object.
_REFUND_PROGRESSION = MappingProxyType(
    {
        RefundState.PENDING: 0,
        RefundState.SUCCEEDED: 1,
        RefundState.FAILED: 1,
    }
)

REFUND_TERMINAL_STATES = frozenset(
    {
        RefundState.SUCCEEDED,
        RefundState.FAILED,
    }
)

#: The state every refund starts in.
#:
#: Never ``succeeded``. A refund is pending until a provider says
#: otherwise, exactly as Hyperswitch defaults its ``RefundStatus``
#: to ``Pending``.
INITIAL_REFUND_STATE = RefundState.PENDING

#: Refund statuses as the database CHECK spells them.
REFUND_STATUS_VALUES = tuple(
    state.value for state in _REFUND_PROGRESSION
)

#: Why a merchant says they are refunding. A CLOSED vocabulary.
#:
#: Closed for two reasons. The value is rendered on a page and
#: read back out of an audit trail, so free text would be both a
#: display and a retention problem; and ``payment_refunds`` holds
#: ``CHECK (reason IN (...))``, so a value outside this set is
#: unstorable.
#:
#: That second reason is why this tuple exists here, in pure
#: policy, rather than only in the model and the migration. Until
#: Phase 7G.17A nothing validated ``reason`` before the INSERT in
#: phase three -- which is *after* the reservation commits and
#: *after* the provider has been called. A free-text reason
#: therefore reserved balance, moved money at the provider, wrote
#: no ledger row, and answered 503. Validating here refuses the
#: request before any of that happens.
#:
#: Adapted from Stripe's documented Dashboard reason list and
#: Razorpay's ``notes``-free refund body. Stripe's own API
#: ``reason`` parameter is not documented on its refunds page, so
#: this vocabulary is PayFlow's, not a copy of one.
REFUND_REASON_VALUES = (
    "requested_by_customer",
    "duplicate",
    "fraudulent",
    "order_cancelled",
    "service_not_delivered",
    "other",
)


class RefundPolicyError(Exception):
    """Base class; never raised directly."""

    __slots__ = ()


class RefundRefused(RefundPolicyError):
    """A refund may not be created.

    Carries a :class:`RefundRefusal`, and for the amount cases
    the refundable balance, so the caller can tell a merchant
    what would have been allowed without recomputing it.
    """

    __slots__ = ("refusal", "refundable_minor_units")

    def __init__(self, refusal, refundable_minor_units=None):
        if not isinstance(refusal, RefundRefusal):
            raise TypeError("refusal must be a RefundRefusal")

        self.refusal = refusal
        self.refundable_minor_units = refundable_minor_units

        super().__init__(refusal.value)


class IllegalRefundTransition(RefundPolicyError):
    """The requested refund transition is not permitted.

    Raised for a contradiction between the two terminal states
    and for any transition out of a terminal state. A settled
    refund is settled; a provider that later claims otherwise is
    reporting a defect, and dropping that silently would hide it.
    """

    __slots__ = ("from_state", "to_state")

    def __init__(self, from_state, to_state):
        self.from_state = from_state
        self.to_state = to_state

        super().__init__("Refund transition is not permitted")


def is_refund_reference(value) -> bool:
    """Whether ``value`` is a well-formed provider refund ID."""

    return (
        isinstance(value, str)
        and _REFUND_REFERENCE.fullmatch(value) is not None
    )


def _require_refund_state(value, label):
    if not isinstance(value, RefundState):
        raise TypeError(f"{label} must be a RefundState")

    if value not in _REFUND_PROGRESSION:
        raise ValueError(f"{label} is not a known refund state")

    return value


def _require_minor_units(value, label):
    """Reject anything that is not a plain non-negative integer.

    ``bool`` is an ``int`` subclass and is refused explicitly:
    ``True`` would otherwise be a one-minor-unit amount.
    """

    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an int")

    if value < 0:
        raise ValueError(f"{label} must not be negative")

    return value


def refund_status_values() -> tuple[str, ...]:
    """The exact set the database CHECK must admit."""

    return REFUND_STATUS_VALUES


def refund_terminal(state) -> bool:
    """Whether a refund in ``state`` is settled."""

    return (
        _require_refund_state(state, "state")
        in REFUND_TERMINAL_STATES
    )


def refund_rank(state) -> int:
    """The forward-only rank of a refund state."""

    return _REFUND_PROGRESSION[
        _require_refund_state(state, "state")
    ]


def refundable_balance(
    *,
    captured_minor_units: int,
    refunded_minor_units: int,
) -> int:
    """What is left to refund, in minor units.

    Integer arithmetic only, and never negative: the database
    ``CHECK`` already forbids a refunded total above the captured
    amount, so a negative result here would mean the constraint
    had been bypassed. It is clamped rather than returned
    negative so that a caller cannot accidentally treat it as
    room to refund more.
    """

    captured = _require_minor_units(
        captured_minor_units, "captured_minor_units"
    )
    refunded = _require_minor_units(
        refunded_minor_units, "refunded_minor_units"
    )

    return max(captured - refunded, 0)


def derive_refund_posture(
    *,
    captured_minor_units: int,
    refunded_minor_units: int,
) -> RefundPosture:
    """How much of a captured payment has been refunded.

    ``FULL`` only when nothing is left. A payment refunded to the
    last minor unit is fully refunded; one minor unit short is
    partial, and saying "full" there would misreport the ledger.
    """

    remaining = refundable_balance(
        captured_minor_units=captured_minor_units,
        refunded_minor_units=refunded_minor_units,
    )

    if refunded_minor_units == 0:
        return RefundPosture.NONE

    if remaining == 0:
        return RefundPosture.FULL

    return RefundPosture.PARTIAL


@dataclass(frozen=True, slots=True)
class AttemptRefundSnapshot:
    """What the planner needs to know about a captured payment.

    A snapshot, not a model: this module never loads anything.
    """

    attempt_id: uuid.UUID
    organization_id: uuid.UUID
    state: PaymentState
    amount_minor_units: int
    currency: str
    refunded_minor_units: int
    refund_count: int

    def __post_init__(self) -> None:
        for name in ("attempt_id", "organization_id"):
            value = getattr(self, name)

            if not isinstance(value, uuid.UUID):
                raise TypeError(f"{name} must be a UUID")

        if not isinstance(self.state, PaymentState):
            raise TypeError("state must be a PaymentState")

        _require_minor_units(
            self.amount_minor_units, "amount_minor_units"
        )
        _require_minor_units(
            self.refunded_minor_units, "refunded_minor_units"
        )
        _require_minor_units(self.refund_count, "refund_count")

        if (
            not isinstance(self.currency, str)
            or re.fullmatch(r"[A-Z]{3}", self.currency) is None
        ):
            raise ValueError(
                "Currency must use a three-letter uppercase code"
            )


@dataclass(frozen=True, slots=True)
class RefundPlan:
    """An approved refund, and the arithmetic it implies.

    ``refunded_after`` is carried so the caller writes the value
    this module computed rather than recomputing it, and so the
    conditional UPDATE can assert the value it was planned
    against.
    """

    attempt_id: uuid.UUID
    organization_id: uuid.UUID
    amount_minor_units: int
    currency: str
    captured_minor_units: int
    refunded_before: int
    refunded_after: int
    initial_state: RefundState

    def __post_init__(self) -> None:
        if self.refunded_after != (
            self.refunded_before + self.amount_minor_units
        ):
            raise ValueError(
                "Refund plan arithmetic is inconsistent"
            )

        if self.refunded_after > self.captured_minor_units:
            raise ValueError(
                "Refund plan exceeds the captured amount"
            )

    @property
    def posture_after(self) -> RefundPosture:
        """What the ledger will read once this refund settles.

        Computed, never stored. The UI uses it to say "fully
        refunded" the moment the last minor unit comes back.
        """

        return derive_refund_posture(
            captured_minor_units=self.captured_minor_units,
            refunded_minor_units=self.refunded_after,
        )


def validate_refund_reason(reason) -> str:
    """Refuse a reason the ledger could not store.

    Separate from :func:`plan_refund` on purpose. ``plan_refund``
    answers "may this money move, and how much"; this answers
    "is this request well formed at all", which is a different
    question and has to be answerable without an attempt
    snapshot.

    Called by the service *before* the reservation is opened, so
    a refusal here costs nothing and moves nothing. The HTTP
    layer refuses the same value earlier still, at the request
    model, so an API caller gets 422 and never reaches here;
    this is the floor under every other caller, including the
    dashboard surface gap G32 will fill.

    ``bool`` and other non-strings are refused rather than
    coerced: ``str(True)`` is not a refund reason.
    """

    if type(reason) is not str:
        raise RefundRefused(RefundRefusal.REASON_NOT_RECOGNISED)

    if reason not in REFUND_REASON_VALUES:
        raise RefundRefused(RefundRefusal.REASON_NOT_RECOGNISED)

    return reason


def plan_refund(
    *,
    attempt: AttemptRefundSnapshot,
    amount_minor_units: int,
    currency: str,
) -> RefundPlan:
    """Decide whether a refund may be created, and for how much.

    Order matters. The attempt's state is checked before the
    amount, so a merchant refunding a failed payment is told that
    rather than being told about a balance that does not exist.
    Currency is checked before the amount because a mismatched
    currency makes the amount meaningless.

    Raises :class:`RefundRefused` with a stable code for every
    refusal. Returns a plan carrying the exact increment to
    apply.
    """

    if not isinstance(attempt, AttemptRefundSnapshot):
        raise TypeError(
            "attempt must be an AttemptRefundSnapshot"
        )

    _require_minor_units(
        amount_minor_units, "amount_minor_units"
    )

    if attempt.state is not REFUNDABLE_ATTEMPT_STATE:
        raise RefundRefused(
            RefundRefusal.ATTEMPT_NOT_REFUNDABLE
        )

    if currency != attempt.currency:
        raise RefundRefused(RefundRefusal.CURRENCY_MISMATCH)

    if attempt.refund_count >= MAX_REFUNDS_PER_ATTEMPT:
        raise RefundRefused(RefundRefusal.REFUND_LIMIT_REACHED)

    remaining = refundable_balance(
        captured_minor_units=attempt.amount_minor_units,
        refunded_minor_units=attempt.refunded_minor_units,
    )

    if amount_minor_units == 0:
        raise RefundRefused(
            RefundRefusal.AMOUNT_NOT_POSITIVE, remaining
        )

    # A refund for the whole remaining balance is always allowed
    # even when that balance is below the floor, because the
    # alternative is a payment that can never be fully refunded.
    if (
        amount_minor_units < MIN_REFUND_MINOR_UNITS
        and amount_minor_units != remaining
    ):
        raise RefundRefused(
            RefundRefusal.AMOUNT_BELOW_MINIMUM, remaining
        )

    if amount_minor_units > remaining:
        raise RefundRefused(
            RefundRefusal.AMOUNT_EXCEEDS_REFUNDABLE, remaining
        )

    return RefundPlan(
        attempt_id=attempt.attempt_id,
        organization_id=attempt.organization_id,
        amount_minor_units=amount_minor_units,
        currency=attempt.currency,
        captured_minor_units=attempt.amount_minor_units,
        refunded_before=attempt.refunded_minor_units,
        refunded_after=(
            attempt.refunded_minor_units + amount_minor_units
        ),
        initial_state=INITIAL_REFUND_STATE,
    )


@dataclass(frozen=True, slots=True)
class RefundDecision:
    """What to do with a reported refund state."""

    outcome: RefundOutcome
    from_state: RefundState
    to_state: RefundState

    @property
    def changes_state(self) -> bool:
        return self.outcome is RefundOutcome.APPLY


def plan_refund_transition(
    *,
    current: RefundState,
    reported: RefundState,
) -> RefundDecision:
    """Decide how a reported refund state should be applied.

    The three cases mirror the payment state machine, for the
    same reasons -- providers deliver late, twice, and
    occasionally contradict themselves:

    * a report naming the current state is a duplicate, ignored;
    * a report naming a lower rank is stale, ignored;
    * a report moving one terminal state to the other is a
      contradiction and raises.
    """

    from_state = _require_refund_state(current, "current")
    to_state = _require_refund_state(reported, "reported")

    if from_state is to_state:
        return RefundDecision(
            outcome=RefundOutcome.IGNORE_DUPLICATE,
            from_state=from_state,
            to_state=to_state,
        )

    if from_state in REFUND_TERMINAL_STATES:
        # Both terminal states share a rank, so this is a
        # contradiction rather than a stale report.
        raise IllegalRefundTransition(from_state, to_state)

    if refund_rank(to_state) < refund_rank(from_state):
        return RefundDecision(
            outcome=RefundOutcome.IGNORE_STALE,
            from_state=from_state,
            to_state=to_state,
        )

    return RefundDecision(
        outcome=RefundOutcome.APPLY,
        from_state=from_state,
        to_state=to_state,
    )


def utc_now() -> datetime:
    """Timezone-aware now, for callers without a database clock."""

    return datetime.now(timezone.utc)
