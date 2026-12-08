"""Pure sandbox payment-reference assignment policy.

This module plans decisions only. It cannot authenticate callers,
establish trusted provider provenance, reserve database rows,
lock payment records, grant SQL rights or commit a payment.

A separate trusted application service AND a database-enforced
transaction boundary are mandatory before applying any plan.

The caller must recheck the underlying database state after
acquiring the required locks. A policy plan is NOT authorization.

No gateway operations, payment state transitions, financial
writes, ledger actions, refunds or webhook dispositions.
"""

import re
from dataclasses import dataclass
from enum import Enum
from uuid import UUID


SANDBOX_REFERENCE_PROVIDER = "sandbox_sim"

_PAYMENT_REFERENCE = re.compile(
    r"sim_pay_[0-9a-f]{32}\Z",
    flags=re.ASCII,
)


class ReferenceAssignmentBlocked(Exception):
    """Reference assignment cannot be safely planned."""


class RegistryState(str, Enum):
    UNCLAIMED = "unclaimed"
    CLAIMED = "claimed"
    RETIRED = "retired"


class AssignmentAction(str, Enum):
    CLAIM = "claim"
    REPLAY = "replay"


def _valid_uuid(value):
    return type(value) is UUID and value.int != 0


@dataclass(frozen=True, slots=True)
class ReferenceIdentity:
    organization_id: UUID
    provider_code: str
    provider_payment_id: str

    def __post_init__(self):
        if not _valid_uuid(self.organization_id):
            raise ValueError("Valid organization UUID required")

        if self.provider_code != SANDBOX_REFERENCE_PROVIDER:
            raise ValueError("Unsupported sandbox provider identity")

        if (
            type(self.provider_payment_id) is not str
            or _PAYMENT_REFERENCE.fullmatch(
                self.provider_payment_id
            ) is None
        ):
            raise ValueError(
                "Invalid synthetic payment reference identity"
            )


@dataclass(frozen=True, slots=True)
class RegistrySnapshot:
    identity: ReferenceIdentity
    state: RegistryState
    owner_attempt_id: UUID | None

    def __post_init__(self):
        if type(self.identity) is not ReferenceIdentity:
            raise TypeError("Invalid registry identity")

        if type(self.state) is not RegistryState:
            raise TypeError("Invalid registry state")

        if self.state is RegistryState.UNCLAIMED:
            if self.owner_attempt_id is not None:
                raise ValueError(
                    "Unclaimed reference cannot have an owner"
                )

        elif not _valid_uuid(self.owner_attempt_id):
            raise ValueError(
                "Claimed or retired reference must retain owner"
            )


@dataclass(frozen=True, slots=True)
class ReferenceAssignmentPlan:
    """Untrusted decision artifact, NOT a database capability."""

    action: AssignmentAction
    owner_attempt_id: UUID
    target: ReferenceIdentity
    previous_to_retire: ReferenceIdentity | None
    lock_order: tuple[ReferenceIdentity, ...]


def _identity_sort_key(identity):
    return (
        identity.organization_id.int,
        identity.provider_code,
        identity.provider_payment_id,
    )


def plan_reference_assignment(
    *,
    organization_id: UUID,
    attempt_id: UUID,
    target: ReferenceIdentity,
    expected_previous: ReferenceIdentity | None,
    target_snapshot: RegistrySnapshot | None,
    previous_snapshot: RegistrySnapshot | None,
) -> ReferenceAssignmentPlan:
    """Plan exact-reference claim or same-owner replay.

    Does not authenticate the caller or prove that supplied
    snapshots match current PostgreSQL state.

    The authorized database writer must lock identities first,
    recheck the attempt/order and both registry snapshots,
    then apply all changes in one transaction.
    """

    if not _valid_uuid(organization_id):
        raise ValueError("Valid organization UUID required")

    if not _valid_uuid(attempt_id):
        raise ValueError("Valid attempt UUID required")

    if type(target) is not ReferenceIdentity:
        raise TypeError("Expected target ReferenceIdentity")

    if target.organization_id != organization_id:
        raise ReferenceAssignmentBlocked(
            "Reference tenant does not match attempt tenant"
        )

    if expected_previous is not None:
        if type(expected_previous) is not ReferenceIdentity:
            raise TypeError(
                "Expected previous ReferenceIdentity"
            )

        if expected_previous.organization_id != organization_id:
            raise ReferenceAssignmentBlocked(
                "Previous reference tenant mismatch"
            )

        if expected_previous.provider_code != target.provider_code:
            raise ReferenceAssignmentBlocked(
                "Provider identity changed"
            )

    if target_snapshot is not None:
        if type(target_snapshot) is not RegistrySnapshot:
            raise TypeError("Invalid target registry snapshot")

        if target_snapshot.identity != target:
            raise ReferenceAssignmentBlocked(
                "Target registry identity mismatch"
            )

    if previous_snapshot is not None:
        if type(previous_snapshot) is not RegistrySnapshot:
            raise TypeError(
                "Invalid previous registry snapshot"
            )

    # A replay is only allowed when the attempt already holds
    # this exact reference and the registry confirms its owner.
    if expected_previous == target:
        if previous_snapshot is not None:
            raise ReferenceAssignmentBlocked(
                "Conflicting duplicate registry snapshots"
            )

        if (
            target_snapshot is None
            or target_snapshot.state is not RegistryState.CLAIMED
            or target_snapshot.owner_attempt_id != attempt_id
        ):
            raise ReferenceAssignmentBlocked(
                "Existing reference ownership not confirmed"
            )

        return ReferenceAssignmentPlan(
            action=AssignmentAction.REPLAY,
            owner_attempt_id=attempt_id,
            target=target,
            previous_to_retire=None,
            lock_order=(target,),
        )

    # If the attempt already has another reference, its
    # ownership must be established before replacement.
    if expected_previous is None:
        if previous_snapshot is not None:
            raise ReferenceAssignmentBlocked(
                "Unexpected previous registry snapshot"
            )
    else:
        if (
            previous_snapshot is None
            or previous_snapshot.identity != expected_previous
            or previous_snapshot.state is not RegistryState.CLAIMED
            or previous_snapshot.owner_attempt_id != attempt_id
        ):
            raise ReferenceAssignmentBlocked(
                "Previous reference ownership not confirmed"
            )

    # An existing distinct claim or historical retired identity
    # cannot be taken over, even by the same attempt.
    if (
        target_snapshot is not None
        and target_snapshot.state is not RegistryState.UNCLAIMED
    ):
        raise ReferenceAssignmentBlocked(
            "Target reference is claimed or retired"
        )

    identities = [target]

    if expected_previous is not None:
        identities.append(expected_previous)

    identities.sort(key=_identity_sort_key)

    return ReferenceAssignmentPlan(
        action=AssignmentAction.CLAIM,
        owner_attempt_id=attempt_id,
        target=target,
        previous_to_retire=expected_previous,
        lock_order=tuple(identities),
    )
