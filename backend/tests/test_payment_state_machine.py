"""Tests for the pure payment lifecycle policy.

No database, no network, no provider. Every transition pair is
covered exhaustively rather than by sampling, because the whole
point of a state machine is that the pairs it forbids are as
important as the ones it allows.
"""

import itertools
import uuid

from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone

import pytest

from app.payments.contracts import PaymentState
from app.payments.state_machine import (
    CANCELLATION_TARGET,
    EXPIRY_TARGET,
    INITIAL_STATE,
    LIVE_STATES,
    TERMINAL_STATES,
    AttemptSnapshot,
    AttemptTransition,
    ConditionalUpdate,
    IllegalTransition,
    OrderState,
    TenantMismatch,
    TransitionDecision,
    TransitionOutcome,
    TransitionTrigger,
    is_live,
    is_terminal,
    may_open_new_attempt,
    plan_attempt_transition,
    plan_order_state,
    rank,
    record_transition,
    utc_now,
)


NOW = datetime(2026, 11, 23, 12, 0, 0, tzinfo=timezone.utc)

ORG = uuid.uuid4()
OTHER_ORG = uuid.uuid4()

ALL_STATES = tuple(PaymentState)

PROVIDER_TRIGGERS = (
    TransitionTrigger.PROVIDER_EVENT,
    TransitionTrigger.PROVIDER_FETCH,
)


def snapshot(state, *, organization_id=ORG):
    return AttemptSnapshot(
        attempt_id=uuid.uuid4(),
        organization_id=organization_id,
        order_id=uuid.uuid4(),
        state=state,
    )


def plan(
    current,
    target,
    trigger=TransitionTrigger.PROVIDER_EVENT,
    organization_id=ORG,
):
    return plan_attempt_transition(
        snapshot(current, organization_id=ORG),
        to_state=target,
        trigger=trigger,
        organization_id=organization_id,
    )


# --- the state partition -------------------------------------


def test_every_state_is_live_or_terminal():
    assert LIVE_STATES | TERMINAL_STATES == set(ALL_STATES)
    assert not LIVE_STATES & TERMINAL_STATES


def test_the_partition_matches_the_database_check():
    # ck_payment_attempts_status_valid enumerates exactly these.
    assert {state.value for state in ALL_STATES} == {
        "created",
        "requires_action",
        "processing",
        "authorized",
        "succeeded",
        "failed",
        "cancelled",
    }


def test_an_attempt_starts_created():
    assert INITIAL_STATE is PaymentState.CREATED
    assert is_live(INITIAL_STATE)


@pytest.mark.parametrize("state", ALL_STATES)
def test_is_live_and_is_terminal_disagree(state):
    assert is_live(state) != is_terminal(state)


def test_the_terminal_states_share_the_highest_rank():
    ranks = {rank(state) for state in TERMINAL_STATES}

    assert len(ranks) == 1

    highest = ranks.pop()

    for state in LIVE_STATES:
        assert rank(state) < highest


def test_the_live_states_are_strictly_ordered():
    ordered = [
        PaymentState.CREATED,
        PaymentState.REQUIRES_ACTION,
        PaymentState.PROCESSING,
        PaymentState.AUTHORIZED,
    ]

    assert [rank(state) for state in ordered] == [0, 1, 2, 3]


# --- the full transition matrix ------------------------------


def classify(current, target):
    """What the matrix says about one ordered pair."""

    try:
        return plan(current, target).outcome
    except IllegalTransition:
        return "illegal"


@pytest.mark.parametrize(
    "current,target",
    list(itertools.product(ALL_STATES, ALL_STATES)),
)
def test_every_pair_has_a_defined_outcome(current, target):
    outcome = classify(current, target)

    assert outcome in (
        TransitionOutcome.APPLY,
        TransitionOutcome.IGNORE_DUPLICATE,
        TransitionOutcome.IGNORE_STALE,
        "illegal",
    )


@pytest.mark.parametrize("state", ALL_STATES)
def test_a_repeated_state_is_a_duplicate(state):
    assert (
        classify(state, state)
        is TransitionOutcome.IGNORE_DUPLICATE
    )


@pytest.mark.parametrize(
    "current,target",
    [
        (current, target)
        for current, target in itertools.product(
            ALL_STATES, ALL_STATES
        )
        if rank(target) > rank(current)
    ],
)
def test_forward_transitions_apply(current, target):
    assert classify(current, target) is TransitionOutcome.APPLY


@pytest.mark.parametrize(
    "current,target",
    [
        (current, target)
        for current, target in itertools.product(
            ALL_STATES, ALL_STATES
        )
        if rank(target) < rank(current)
    ],
)
def test_backward_transitions_are_ignored_as_stale(
    current,
    target,
):
    assert (
        classify(current, target)
        is TransitionOutcome.IGNORE_STALE
    )


@pytest.mark.parametrize(
    "current,target",
    [
        (current, target)
        for current, target in itertools.product(
            TERMINAL_STATES, TERMINAL_STATES
        )
        if current != target
    ],
)
def test_one_terminal_state_cannot_become_another(
    current,
    target,
):
    # Not stale and not duplicate: a contradiction, surfaced.
    assert classify(current, target) == "illegal"


@pytest.mark.parametrize("state", TERMINAL_STATES)
def test_nothing_moves_out_of_a_terminal_state(state):
    for target in ALL_STATES:
        outcome = classify(state, target)

        assert outcome is not TransitionOutcome.APPLY


def test_a_succeeded_attempt_cannot_fail():
    with pytest.raises(IllegalTransition):
        plan(PaymentState.SUCCEEDED, PaymentState.FAILED)


def test_a_failed_attempt_cannot_succeed():
    with pytest.raises(IllegalTransition):
        plan(PaymentState.FAILED, PaymentState.SUCCEEDED)


def test_a_cancelled_attempt_cannot_succeed():
    with pytest.raises(IllegalTransition):
        plan(PaymentState.CANCELLED, PaymentState.SUCCEEDED)


# --- out-of-order and duplicate delivery ---------------------


def test_a_late_processing_event_after_success_is_stale():
    decision = plan(
        PaymentState.SUCCEEDED,
        PaymentState.PROCESSING,
    )

    assert decision.outcome is TransitionOutcome.IGNORE_STALE
    assert decision.update is None
    assert not decision.changes_state


def test_a_replayed_success_event_is_a_duplicate():
    decision = plan(
        PaymentState.SUCCEEDED,
        PaymentState.SUCCEEDED,
    )

    assert (
        decision.outcome is TransitionOutcome.IGNORE_DUPLICATE
    )
    assert decision.update is None


def test_events_arriving_out_of_order_converge():
    """Order of delivery must not change the end state."""

    forward = [
        PaymentState.PROCESSING,
        PaymentState.AUTHORIZED,
        PaymentState.SUCCEEDED,
    ]

    for ordering in itertools.permutations(forward):
        state = PaymentState.CREATED

        for event in ordering:
            decision = plan_attempt_transition(
                snapshot(state),
                to_state=event,
                trigger=TransitionTrigger.PROVIDER_EVENT,
                organization_id=ORG,
            )

            if decision.changes_state:
                state = decision.to_state

        assert state is PaymentState.SUCCEEDED, ordering


def test_a_duplicated_stream_reaches_the_same_state():
    stream = [
        PaymentState.PROCESSING,
        PaymentState.PROCESSING,
        PaymentState.AUTHORIZED,
        PaymentState.PROCESSING,
        PaymentState.SUCCEEDED,
        PaymentState.SUCCEEDED,
    ]

    state = PaymentState.CREATED
    applied = 0

    for event in stream:
        decision = plan_attempt_transition(
            snapshot(state),
            to_state=event,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            organization_id=ORG,
        )

        if decision.changes_state:
            state = decision.to_state
            applied += 1

    assert state is PaymentState.SUCCEEDED
    assert applied == 3


# --- trigger restrictions ------------------------------------


@pytest.mark.parametrize(
    "target",
    [state for state in ALL_STATES if state is not CANCELLATION_TARGET],
)
def test_a_merchant_cancellation_reaches_only_cancelled(target):
    with pytest.raises(IllegalTransition):
        plan(
            PaymentState.CREATED,
            target,
            TransitionTrigger.MERCHANT_CANCEL,
        )


def test_a_merchant_may_cancel_a_live_attempt():
    for state in LIVE_STATES:
        decision = plan(
            state,
            PaymentState.CANCELLED,
            TransitionTrigger.MERCHANT_CANCEL,
        )

        assert decision.changes_state
        assert decision.reason == "merchant_requested"


@pytest.mark.parametrize("state", TERMINAL_STATES)
def test_a_merchant_cannot_cancel_a_finished_attempt(state):
    if state is PaymentState.CANCELLED:
        decision = plan(
            state,
            PaymentState.CANCELLED,
            TransitionTrigger.MERCHANT_CANCEL,
        )

        assert (
            decision.outcome
            is TransitionOutcome.IGNORE_DUPLICATE
        )
        return

    with pytest.raises(IllegalTransition):
        plan(
            state,
            PaymentState.CANCELLED,
            TransitionTrigger.MERCHANT_CANCEL,
        )


@pytest.mark.parametrize(
    "target",
    [state for state in ALL_STATES if state is not EXPIRY_TARGET],
)
def test_an_expiry_sweep_reaches_only_failed(target):
    with pytest.raises(IllegalTransition):
        plan(
            PaymentState.CREATED,
            target,
            TransitionTrigger.EXPIRY_SWEEP,
        )


def test_an_expiry_sweep_records_why():
    decision = plan(
        PaymentState.PROCESSING,
        PaymentState.FAILED,
        TransitionTrigger.EXPIRY_SWEEP,
    )

    assert decision.changes_state
    assert decision.reason == "attempt_expired"


def test_an_expiry_sweep_cannot_mark_an_attempt_successful():
    with pytest.raises(IllegalTransition):
        plan(
            PaymentState.AUTHORIZED,
            PaymentState.SUCCEEDED,
            TransitionTrigger.EXPIRY_SWEEP,
        )


@pytest.mark.parametrize("state", TERMINAL_STATES)
def test_an_expiry_sweep_leaves_finished_attempts_alone(state):
    if state is PaymentState.FAILED:
        decision = plan(
            state,
            PaymentState.FAILED,
            TransitionTrigger.EXPIRY_SWEEP,
        )

        assert (
            decision.outcome
            is TransitionOutcome.IGNORE_DUPLICATE
        )
        return

    with pytest.raises(IllegalTransition):
        plan(
            state,
            PaymentState.FAILED,
            TransitionTrigger.EXPIRY_SWEEP,
        )


@pytest.mark.parametrize("trigger", PROVIDER_TRIGGERS)
def test_a_provider_may_report_any_forward_state(trigger):
    for target in (
        PaymentState.REQUIRES_ACTION,
        PaymentState.PROCESSING,
        PaymentState.AUTHORIZED,
        PaymentState.SUCCEEDED,
        PaymentState.FAILED,
        PaymentState.CANCELLED,
    ):
        decision = plan(PaymentState.CREATED, target, trigger)

        assert decision.changes_state


def test_a_decline_is_distinguished_from_a_report():
    assert (
        plan(
            PaymentState.PROCESSING,
            PaymentState.FAILED,
        ).reason
        == "provider_declined"
    )

    assert (
        plan(
            PaymentState.PROCESSING,
            PaymentState.SUCCEEDED,
        ).reason
        == "provider_reported"
    )


def test_recovery_is_labelled_as_reconciliation():
    decision = plan(
        PaymentState.PROCESSING,
        PaymentState.SUCCEEDED,
        TransitionTrigger.RECOVERY,
    )

    assert decision.reason == "reconciled"


# --- tenant scoping ------------------------------------------


def test_a_transition_cannot_cross_a_tenant_boundary():
    with pytest.raises(TenantMismatch):
        plan_attempt_transition(
            snapshot(PaymentState.CREATED, organization_id=ORG),
            to_state=PaymentState.SUCCEEDED,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            organization_id=OTHER_ORG,
        )


def test_the_tenant_check_precedes_the_transition_check():
    # A cross-tenant request must be refused as such, not
    # reported as an illegal transition, so the two causes stay
    # distinguishable in logs.
    with pytest.raises(TenantMismatch):
        plan_attempt_transition(
            snapshot(
                PaymentState.SUCCEEDED,
                organization_id=ORG,
            ),
            to_state=PaymentState.FAILED,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            organization_id=OTHER_ORG,
        )


def test_the_conditional_update_carries_the_tenant():
    decision = plan(PaymentState.CREATED, PaymentState.PROCESSING)

    assert decision.update.organization_id == ORG


# --- concurrency ---------------------------------------------


def test_an_applied_decision_carries_a_compare_and_set():
    decision = plan(
        PaymentState.CREATED,
        PaymentState.PROCESSING,
    )

    assert decision.update is not None
    assert decision.update.expected_state is PaymentState.CREATED
    assert decision.update.new_state is PaymentState.PROCESSING


@pytest.mark.parametrize(
    "outcome_pair",
    [
        (PaymentState.SUCCEEDED, PaymentState.SUCCEEDED),
        (PaymentState.SUCCEEDED, PaymentState.PROCESSING),
    ],
)
def test_an_ignored_decision_carries_no_update(outcome_pair):
    current, target = outcome_pair

    assert plan(current, target).update is None


def test_a_conditional_update_must_change_the_state():
    with pytest.raises(ValueError):
        ConditionalUpdate(
            attempt_id=uuid.uuid4(),
            organization_id=ORG,
            expected_state=PaymentState.PROCESSING,
            new_state=PaymentState.PROCESSING,
        )


def test_two_concurrent_writers_cannot_both_apply():
    """The loser's predicate no longer matches.

    Both writers plan against ``processing``. Whichever updates
    first leaves the row in a state the other's predicate
    excludes, so the second update affects no row and the caller
    must re-plan.
    """

    stored = snapshot(PaymentState.PROCESSING)

    first = plan_attempt_transition(
        stored,
        to_state=PaymentState.SUCCEEDED,
        trigger=TransitionTrigger.PROVIDER_EVENT,
        organization_id=ORG,
    )

    second = plan_attempt_transition(
        stored,
        to_state=PaymentState.FAILED,
        trigger=TransitionTrigger.PROVIDER_EVENT,
        organization_id=ORG,
    )

    assert first.update.expected_state is PaymentState.PROCESSING
    assert second.update.expected_state is PaymentState.PROCESSING

    # After the first lands, the second's predicate is false.
    applied = AttemptSnapshot(
        attempt_id=stored.attempt_id,
        organization_id=stored.organization_id,
        order_id=stored.order_id,
        state=first.update.new_state,
    )

    assert applied.state != second.update.expected_state

    # Re-planning against the new state refuses the contradiction.
    with pytest.raises(IllegalTransition):
        plan_attempt_transition(
            applied,
            to_state=PaymentState.FAILED,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            organization_id=ORG,
        )


# --- immutable history ---------------------------------------


def test_a_recorded_transition_is_frozen():
    decision = plan(PaymentState.CREATED, PaymentState.SUCCEEDED)
    stored = snapshot(PaymentState.CREATED)

    record = record_transition(
        decision,
        stored,
        occurred_at=NOW,
    )

    with pytest.raises(FrozenInstanceError):
        record.to_state = PaymentState.FAILED


def test_history_is_only_written_for_applied_decisions():
    decision = plan(
        PaymentState.SUCCEEDED,
        PaymentState.PROCESSING,
    )

    with pytest.raises(ValueError):
        record_transition(
            decision,
            snapshot(PaymentState.SUCCEEDED),
            occurred_at=NOW,
        )


def test_history_refuses_a_stale_snapshot():
    decision = plan(PaymentState.CREATED, PaymentState.PROCESSING)

    with pytest.raises(ValueError):
        record_transition(
            decision,
            snapshot(PaymentState.AUTHORIZED),
            occurred_at=NOW,
        )


def test_history_cannot_record_a_repetition():
    with pytest.raises(ValueError):
        AttemptTransition(
            attempt_id=uuid.uuid4(),
            organization_id=ORG,
            from_state=PaymentState.PROCESSING,
            to_state=PaymentState.PROCESSING,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            reason="provider_reported",
            occurred_at=NOW,
        )


def test_history_cannot_record_a_backward_transition():
    with pytest.raises(ValueError):
        AttemptTransition(
            attempt_id=uuid.uuid4(),
            organization_id=ORG,
            from_state=PaymentState.SUCCEEDED,
            to_state=PaymentState.PROCESSING,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            reason="provider_reported",
            occurred_at=NOW,
        )


def test_history_requires_an_aware_timestamp():
    decision = plan(PaymentState.CREATED, PaymentState.PROCESSING)

    with pytest.raises(ValueError):
        record_transition(
            decision,
            snapshot(PaymentState.CREATED),
            occurred_at=datetime(2026, 11, 23, 12, 0, 0),
        )


def test_history_may_cite_authenticated_evidence():
    decision = plan(PaymentState.CREATED, PaymentState.SUCCEEDED)
    stored = snapshot(PaymentState.CREATED)

    record = record_transition(
        decision,
        stored,
        occurred_at=NOW,
        evidence_id="evt_123",
    )

    assert record.evidence_id == "evt_123"
    assert record.trigger is TransitionTrigger.PROVIDER_EVENT


@pytest.mark.parametrize("evidence", ["", "x" * 129, 7, b"x"])
def test_history_rejects_an_invalid_evidence_id(evidence):
    decision = plan(PaymentState.CREATED, PaymentState.SUCCEEDED)

    with pytest.raises(ValueError):
        record_transition(
            decision,
            snapshot(PaymentState.CREATED),
            occurred_at=NOW,
            evidence_id=evidence,
        )


def test_a_recorded_reason_must_be_known():
    with pytest.raises(ValueError):
        AttemptTransition(
            attempt_id=uuid.uuid4(),
            organization_id=ORG,
            from_state=PaymentState.CREATED,
            to_state=PaymentState.SUCCEEDED,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            reason="because",
            occurred_at=NOW,
        )


# --- order state derivation ----------------------------------


def test_an_order_with_no_attempts_is_open():
    assert plan_order_state([]) is OrderState.OPEN


@pytest.mark.parametrize("state", LIVE_STATES)
def test_an_order_with_a_live_attempt_is_open(state):
    assert plan_order_state([state]) is OrderState.OPEN


def test_an_order_with_a_successful_attempt_is_paid():
    assert (
        plan_order_state(
            [PaymentState.FAILED, PaymentState.SUCCEEDED]
        )
        is OrderState.PAID
    )


def test_success_outranks_a_live_attempt():
    assert (
        plan_order_state(
            [PaymentState.PROCESSING, PaymentState.SUCCEEDED]
        )
        is OrderState.PAID
    )


def test_an_order_whose_attempts_all_ended_is_cancelled():
    assert (
        plan_order_state(
            [PaymentState.FAILED, PaymentState.CANCELLED]
        )
        is OrderState.CANCELLED
    )


def test_the_derived_states_match_the_database_check():
    assert {state.value for state in OrderState} == {
        "open",
        "paid",
        "cancelled",
    }


# --- opening further attempts --------------------------------


def test_a_first_attempt_may_be_opened():
    assert may_open_new_attempt([]) is True


@pytest.mark.parametrize("state", LIVE_STATES)
def test_no_attempt_may_be_opened_beside_a_live_one(state):
    assert may_open_new_attempt([state]) is False


def test_no_attempt_may_be_opened_after_success():
    assert (
        may_open_new_attempt([PaymentState.SUCCEEDED]) is False
    )


@pytest.mark.parametrize(
    "state",
    [PaymentState.FAILED, PaymentState.CANCELLED],
)
def test_a_retry_may_follow_an_unsuccessful_attempt(state):
    assert may_open_new_attempt([state]) is True


def test_a_retry_may_follow_several_unsuccessful_attempts():
    assert (
        may_open_new_attempt(
            [
                PaymentState.FAILED,
                PaymentState.CANCELLED,
                PaymentState.FAILED,
            ]
        )
        is True
    )


# --- fail closed ---------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["succeeded", 4, None, True, PaymentState],
)
def test_a_state_must_be_a_payment_state(value):
    with pytest.raises((TypeError, ValueError)):
        plan(PaymentState.CREATED, value)


@pytest.mark.parametrize("value", ["provider_event", None, 1])
def test_a_trigger_must_be_a_transition_trigger(value):
    with pytest.raises(TypeError):
        plan_attempt_transition(
            snapshot(PaymentState.CREATED),
            to_state=PaymentState.PROCESSING,
            trigger=value,
            organization_id=ORG,
        )


def test_a_snapshot_is_required():
    with pytest.raises(TypeError):
        plan_attempt_transition(
            PaymentState.CREATED,
            to_state=PaymentState.PROCESSING,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            organization_id=ORG,
        )


@pytest.mark.parametrize(
    "value",
    [uuid.UUID(int=0), "not-a-uuid", None, 1],
)
def test_an_organization_must_be_a_real_uuid(value):
    with pytest.raises((ValueError, TypeError)):
        plan_attempt_transition(
            snapshot(PaymentState.CREATED),
            to_state=PaymentState.PROCESSING,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            organization_id=value,
        )


def test_a_snapshot_rejects_a_null_identifier():
    with pytest.raises(ValueError):
        AttemptSnapshot(
            attempt_id=uuid.UUID(int=0),
            organization_id=ORG,
            order_id=uuid.uuid4(),
            state=PaymentState.CREATED,
        )


@pytest.mark.parametrize("value", ["created", None, 3])
def test_order_derivation_rejects_a_non_state(value):
    with pytest.raises((TypeError, ValueError)):
        plan_order_state([value])


def test_a_decision_cannot_claim_an_update_it_lacks():
    with pytest.raises(ValueError):
        TransitionDecision(
            outcome=TransitionOutcome.APPLY,
            from_state=PaymentState.CREATED,
            to_state=PaymentState.PROCESSING,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            reason="provider_reported",
            update=None,
        )


def test_an_ignored_decision_cannot_carry_an_update():
    with pytest.raises(ValueError):
        TransitionDecision(
            outcome=TransitionOutcome.IGNORE_STALE,
            from_state=PaymentState.SUCCEEDED,
            to_state=PaymentState.PROCESSING,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            reason="provider_reported",
            update=ConditionalUpdate(
                attempt_id=uuid.uuid4(),
                organization_id=ORG,
                expected_state=PaymentState.SUCCEEDED,
                new_state=PaymentState.PROCESSING,
            ),
        )


# --- this module grants no authority -------------------------


def test_the_policy_performs_no_io():
    import app.payments.state_machine as module

    source = module.__file__

    with open(source, encoding="utf-8") as handle:
        body = handle.read()

    for forbidden in (
        "import psycopg",
        "sqlalchemy",
        "requests",
        "httpx",
        "open(",
        "Session",
        "execute(",
    ):
        assert forbidden not in body, forbidden


def test_a_decision_is_not_authority_over_payment_state():
    decision = plan(PaymentState.CREATED, PaymentState.SUCCEEDED)

    for forbidden in (
        "authorized",
        "trusted",
        "principal",
        "may_write",
        "privileged",
    ):
        assert not hasattr(decision, forbidden)


def test_the_clock_is_timezone_aware():
    moment = utc_now()

    assert moment.tzinfo is not None
    assert moment.utcoffset() == timedelta(0)
