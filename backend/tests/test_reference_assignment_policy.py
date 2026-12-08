"""Offline tests for the sandbox reference-assignment policy."""

import ast
from dataclasses import FrozenInstanceError
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from app.payments.reference_assignment_policy import (
    AssignmentAction,
    ReferenceAssignmentBlocked,
    ReferenceIdentity,
    RegistrySnapshot,
    RegistryState,
    plan_reference_assignment,
)


SOURCE = (
    Path(__file__).resolve().parents[1]
    / "app/payments/reference_assignment_policy.py"
)


def identity(organization=None, letter="a"):
    return ReferenceIdentity(
        organization_id=organization or uuid4(),
        provider_code="sandbox_sim",
        provider_payment_id="sim_pay_" + letter * 32,
    )


def snapshot(reference, state, owner=None):
    return RegistrySnapshot(
        identity=reference,
        state=state,
        owner_attempt_id=owner,
    )


def plan(
    target,
    owner,
    *,
    previous=None,
    target_snapshot=None,
    previous_snapshot=None,
    organization=None,
):
    return plan_reference_assignment(
        organization_id=organization or target.organization_id,
        attempt_id=owner,
        target=target,
        expected_previous=previous,
        target_snapshot=target_snapshot,
        previous_snapshot=previous_snapshot,
    )


def test_new_reference_claim_is_planned():
    reference = identity()
    owner = uuid4()

    result = plan(reference, owner)

    assert result.action is AssignmentAction.CLAIM
    assert result.owner_attempt_id == owner
    assert result.target == reference
    assert result.previous_to_retire is None
    assert result.lock_order == (reference,)


def test_unclaimed_reservation_can_be_claimed():
    reference = identity()

    result = plan(
        reference,
        uuid4(),
        target_snapshot=snapshot(
            reference, RegistryState.UNCLAIMED
        ),
    )

    assert result.action is AssignmentAction.CLAIM


def test_existing_same_owner_replay_is_noop():
    reference = identity()
    owner = uuid4()

    result = plan(
        reference,
        owner,
        previous=reference,
        target_snapshot=snapshot(
            reference, RegistryState.CLAIMED, owner
        ),
    )

    assert result.action is AssignmentAction.REPLAY
    assert result.previous_to_retire is None
    assert result.lock_order == (reference,)


@pytest.mark.parametrize(
    "state",
    [
        RegistryState.UNCLAIMED,
        RegistryState.RETIRED,
    ],
)
def test_replay_requires_active_claim(state):
    reference = identity()
    owner = uuid4()

    stored_owner = (
        None
        if state is RegistryState.UNCLAIMED
        else owner
    )

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            reference,
            owner,
            previous=reference,
            target_snapshot=snapshot(
                reference, state, stored_owner
            ),
        )


def test_replay_rejects_different_owner():
    reference = identity()

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            reference,
            uuid4(),
            previous=reference,
            target_snapshot=snapshot(
                reference, RegistryState.CLAIMED, uuid4()
            ),
        )


def test_replay_rejects_missing_registry_owner():
    reference = identity()

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            reference,
            uuid4(),
            previous=reference,
        )


def test_replay_rejects_duplicate_snapshot():
    reference = identity()
    owner = uuid4()

    claimed = snapshot(
        reference, RegistryState.CLAIMED, owner
    )

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            reference,
            owner,
            previous=reference,
            target_snapshot=claimed,
            previous_snapshot=claimed,
        )


@pytest.mark.parametrize(
    "state",
    [
        RegistryState.CLAIMED,
        RegistryState.RETIRED,
    ],
)
def test_new_claim_rejects_owned_or_retired_identity(state):
    reference = identity()

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            reference,
            uuid4(),
            target_snapshot=snapshot(
                reference, state, uuid4()
            ),
        )


def test_replacement_preserves_previous_identity():
    organization = uuid4()
    owner = uuid4()

    old = identity(organization, "b")
    new = identity(organization, "a")

    result = plan(
        new,
        owner,
        previous=old,
        previous_snapshot=snapshot(
            old, RegistryState.CLAIMED, owner
        ),
        target_snapshot=snapshot(
            new, RegistryState.UNCLAIMED
        ),
    )

    assert result.action is AssignmentAction.CLAIM
    assert result.previous_to_retire == old
    assert result.lock_order == (new, old)


def test_replacement_uses_deterministic_lock_order():
    organization = uuid4()
    owner = uuid4()

    old = identity(organization, "a")
    new = identity(organization, "b")

    result = plan(
        new,
        owner,
        previous=old,
        previous_snapshot=snapshot(
            old, RegistryState.CLAIMED, owner
        ),
    )

    assert result.lock_order == (old, new)


def test_replacement_rejects_old_owner_mismatch():
    organization = uuid4()
    old = identity(organization, "a")
    new = identity(organization, "b")

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            new,
            uuid4(),
            previous=old,
            previous_snapshot=snapshot(
                old, RegistryState.CLAIMED, uuid4()
            ),
        )


def test_replacement_rejects_missing_old_claim():
    organization = uuid4()
    old = identity(organization, "a")
    new = identity(organization, "b")

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            new, uuid4(), previous=old
        )


def test_replacement_rejects_unclaimed_old_reference():
    organization = uuid4()
    old = identity(organization, "a")
    new = identity(organization, "b")

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            new,
            uuid4(),
            previous=old,
            previous_snapshot=snapshot(
                old, RegistryState.UNCLAIMED
            ),
        )


def test_replacement_rejects_retired_old_reference():
    organization = uuid4()
    owner = uuid4()

    old = identity(organization, "a")
    new = identity(organization, "b")

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            new,
            owner,
            previous=old,
            previous_snapshot=snapshot(
                old, RegistryState.RETIRED, owner
            ),
        )


def test_unexpected_old_snapshot_rejected():
    reference = identity()

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            reference,
            uuid4(),
            previous_snapshot=snapshot(
                reference, RegistryState.UNCLAIMED
            ),
        )


def test_target_snapshot_identity_mismatch():
    organization = uuid4()
    target = identity(organization, "a")
    wrong = identity(organization, "b")

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            target,
            uuid4(),
            target_snapshot=snapshot(
                wrong, RegistryState.UNCLAIMED
            ),
        )


def test_previous_snapshot_identity_mismatch():
    organization = uuid4()
    owner = uuid4()

    old = identity(organization, "a")
    new = identity(organization, "b")
    wrong = identity(organization, "c")

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            new,
            owner,
            previous=old,
            previous_snapshot=snapshot(
                wrong, RegistryState.CLAIMED, owner
            ),
        )


def test_cross_tenant_target_rejected():
    reference = identity()

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            reference,
            uuid4(),
            organization=uuid4(),
        )


def test_cross_tenant_previous_rejected():
    old = identity()
    new = identity()

    with pytest.raises(ReferenceAssignmentBlocked):
        plan(
            new,
            uuid4(),
            previous=old,
        )


@pytest.mark.parametrize(
    "reference",
    [
        "",
        "sim_pay_" + "a" * 31,
        "sim_pay_" + "a" * 33,
        "sim_pay_" + "A" * 32,
        "sim_pay_" + "g" * 32,
        "sim_ref_" + "a" * 32,
        " sim_pay_" + "a" * 32,
        "sim_pay_" + "a" * 32 + " ",
        None,
    ],
)
def test_invalid_reference_rejected(reference):
    with pytest.raises(ValueError):
        ReferenceIdentity(
            organization_id=uuid4(),
            provider_code="sandbox_sim",
            provider_payment_id=reference,
        )


@pytest.mark.parametrize(
    "provider",
    ["sandbox", "other", "", None],
)
def test_provider_identity_mismatch_rejected(provider):
    with pytest.raises(ValueError):
        ReferenceIdentity(
            organization_id=uuid4(),
            provider_code=provider,
            provider_payment_id="sim_pay_" + "a" * 32,
        )


@pytest.mark.parametrize(
    "organization",
    [UUID(int=0), None, "not-a-uuid"],
)
def test_invalid_organization_rejected(organization):
    with pytest.raises(ValueError):
        ReferenceIdentity(
            organization_id=organization,
            provider_code="sandbox_sim",
            provider_payment_id="sim_pay_" + "a" * 32,
        )


@pytest.mark.parametrize(
    "attempt",
    [UUID(int=0), None, "not-an-attempt"],
)
def test_invalid_attempt_rejected(attempt):
    with pytest.raises(ValueError):
        plan(identity(), attempt)


@pytest.mark.parametrize(
    "state,owner",
    [
        (RegistryState.UNCLAIMED, uuid4()),
        (RegistryState.CLAIMED, None),
        (RegistryState.RETIRED, None),
        ("claimed", uuid4()),
    ],
)
def test_invalid_registry_snapshot_rejected(state, owner):
    with pytest.raises((ValueError, TypeError)):
        snapshot(identity(), state, owner)


def test_reference_identity_is_immutable():
    reference = identity()

    with pytest.raises(FrozenInstanceError):
        reference.provider_payment_id = "changed"


def test_reference_plan_is_immutable():
    result = plan(identity(), uuid4())

    with pytest.raises(FrozenInstanceError):
        result.action = AssignmentAction.REPLAY


def test_source_has_no_database_or_gateway_execution():
    source = SOURCE.read_text(encoding="utf-8")
    tree = ast.parse(source)

    modules = {
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
    }

    assert modules <= {
        "dataclasses",
        "enum",
        "uuid",
    }

    assert "create_engine(" not in source
    assert "db.execute(" not in source
    assert "db.commit(" not in source
    assert "requests." not in source
    assert "httpx." not in source

    assert "NOT authorization" in source
    assert "separate trusted application service" in source
