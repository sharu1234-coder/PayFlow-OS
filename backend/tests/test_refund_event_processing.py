"""Offline proofs for the refund event processing module.

Phase 7G.20, gap G31. No clock, no database: everything here is
either a pure function or a validation rule.
"""

import uuid

import pytest

from app.payments.contracts import RefundState
from app.payments.refund_policy import RefundOutcome
from app.payments.webhook_contracts import SandboxEventType
from app.services import provider_event_processing
from app.services.refund_event_processing import (
    REFUND_EVENT_TARGET_STATES,
    REFUND_EVENT_TYPES,
    VerifiedRefundEvent,
    _OUTCOME_TO_DISPOSITION,
    EventDisposition,
    advisory_lock_key,
)


# ---------------------------------------------------------------
# The refund event vocabulary
# ---------------------------------------------------------------


def test_every_refund_event_type_names_a_sandbox_event():
    for event_type in REFUND_EVENT_TYPES:
        assert isinstance(event_type, SandboxEventType)
        assert event_type.value.startswith("refund.")


def test_refund_event_types_is_exactly_the_three_refund_events():
    assert REFUND_EVENT_TYPES == {
        SandboxEventType.REFUND_PENDING,
        SandboxEventType.REFUND_SUCCEEDED,
        SandboxEventType.REFUND_FAILED,
    }


def test_every_refund_event_type_has_a_target_state():
    assert set(REFUND_EVENT_TARGET_STATES) == REFUND_EVENT_TYPES

    for event_type, state in REFUND_EVENT_TARGET_STATES.items():
        assert isinstance(state, RefundState)


def test_target_states_match_the_event_names():
    # Not a tautology: this pins the exact pairing, so a future
    # edit that swaps PENDING and FAILED by mistake fails loudly.
    assert (
        REFUND_EVENT_TARGET_STATES[
            SandboxEventType.REFUND_PENDING
        ]
        is RefundState.PENDING
    )
    assert (
        REFUND_EVENT_TARGET_STATES[
            SandboxEventType.REFUND_SUCCEEDED
        ]
        is RefundState.SUCCEEDED
    )
    assert (
        REFUND_EVENT_TARGET_STATES[
            SandboxEventType.REFUND_FAILED
        ]
        is RefundState.FAILED
    )


def test_the_disposition_map_covers_every_refund_outcome():
    """A vocabulary pin.

    `settle_refund` returns `RefundOutcome(...).value` as a plain
    string. If a future phase renames or adds a `RefundOutcome`
    member, this must fail rather than let `_apply_one` raise a
    bare `KeyError` the first time it is actually exercised.
    """

    assert set(_OUTCOME_TO_DISPOSITION) == {
        member.value for member in RefundOutcome
    }

    assert _OUTCOME_TO_DISPOSITION["apply"] is (
        EventDisposition.APPLIED
    )
    assert _OUTCOME_TO_DISPOSITION["ignore_duplicate"] is (
        EventDisposition.DUPLICATE
    )
    assert _OUTCOME_TO_DISPOSITION["ignore_stale"] is (
        EventDisposition.STALE
    )


# ---------------------------------------------------------------
# VerifiedRefundEvent
# ---------------------------------------------------------------


def _event(**overrides):
    values = {
        "record_id": uuid.uuid4(),
        "organization_id": uuid.uuid4(),
        "event_id": "evt_1",
        "event_type": SandboxEventType.REFUND_SUCCEEDED,
        "provider_refund_id": "sim_ref_" + "a" * 32,
        "occurred_at": 1_700_000_000,
    }
    values.update(overrides)
    return VerifiedRefundEvent(**values)


def test_a_well_formed_refund_event_is_accepted():
    event = _event()
    assert event.target_state is RefundState.SUCCEEDED


@pytest.mark.parametrize(
    "event_type,expected",
    [
        (
            SandboxEventType.REFUND_PENDING,
            RefundState.PENDING,
        ),
        (
            SandboxEventType.REFUND_SUCCEEDED,
            RefundState.SUCCEEDED,
        ),
        (SandboxEventType.REFUND_FAILED, RefundState.FAILED),
    ],
)
def test_target_state_follows_the_event_type(
    event_type, expected
):
    assert _event(event_type=event_type).target_state is expected


def test_a_payment_event_type_is_rejected():
    with pytest.raises(ValueError):
        _event(event_type=SandboxEventType.PAYMENT_SUCCEEDED)


def test_a_non_uuid_record_id_is_rejected():
    with pytest.raises(ValueError):
        _event(record_id="not-a-uuid")


def test_a_non_uuid_organization_id_is_rejected():
    with pytest.raises(ValueError):
        _event(organization_id="not-a-uuid")


def test_the_event_is_frozen():
    event = _event()

    with pytest.raises(AttributeError):
        event.event_id = "evt_2"


# ---------------------------------------------------------------
# The advisory lock key
# ---------------------------------------------------------------


def test_the_lock_key_is_deterministic():
    org = uuid.uuid4()
    refund_id = uuid.uuid4()

    assert advisory_lock_key(
        org, refund_id
    ) == advisory_lock_key(org, refund_id)


def test_the_lock_key_depends_on_the_refund():
    org = uuid.uuid4()

    assert advisory_lock_key(
        org, uuid.uuid4()
    ) != advisory_lock_key(org, uuid.uuid4())


def test_the_lock_key_depends_on_the_organization():
    refund_id = uuid.uuid4()

    assert advisory_lock_key(
        uuid.uuid4(), refund_id
    ) != advisory_lock_key(uuid.uuid4(), refund_id)


def test_the_lock_key_fits_a_signed_bigint():
    key = advisory_lock_key(uuid.uuid4(), uuid.uuid4())

    assert -(2**63) <= key < 2**63


def test_the_lock_key_namespace_does_not_collide_with_payments():
    """The whole safety argument rests on this.

    If a refund's lock key ever equalled the payment side's lock
    key for some identifier pair, the two advisory locks would
    serialize against each other for no reason -- harmless, but
    it would mean the "distinct namespace" claim in this module's
    docstring is false. They are built from different fixed byte
    prefixes, so this should never collide; proven for a sample
    rather than asserted from the prefixes alone.
    """

    org = uuid.uuid4()
    identifier = uuid.uuid4()

    refund_key = advisory_lock_key(org, identifier)
    payment_key = provider_event_processing.advisory_lock_key(
        org, identifier
    )

    assert refund_key != payment_key
