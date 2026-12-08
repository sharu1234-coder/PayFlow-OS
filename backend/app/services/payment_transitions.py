"""Database-backed payment attempt transitions.

Phase 7G.5C.

The decision about what a transition may do lives in
``app/payments/state_machine.py`` and is pure. This module owns
the parts that touch a database: locking, the conditional write,
the append-only history row, and the derived order status. It
never commits; the caller owns the transaction, so one request
is one atomic unit.

**Lock ordering.** The parent order is locked before the
attempt, which is the discipline
``app/services/payment_attempts.py`` already follows. Two
writers taking the rows in the same order cannot deadlock.

**The conditional write.** The attempt's status is changed by an
UPDATE whose predicate includes the status the decision was
planned against. Holding the row lock already serialises
writers, so the predicate is a second, independent guarantee:
if it matches no row, another writer changed the attempt and the
caller is told to re-plan rather than retry blindly.

**Authorization.** A merchant cancellation is authorized through
the existing RBAC path, against the organization resolved from
server state. Every other trigger describes something no
authenticated caller exists for yet: a provider notification
needs a trusted provider principal, and an expiry sweep needs a
worker. Those paths are implemented but refused unless an
operator enables them, and enabling the setting grants no
principal and opens no route. The trusted writer boundary stays
closed.
"""

from __future__ import annotations

import uuid

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import insert, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.payments import PaymentAttempt, PaymentOrder
from app.models.transitions import PaymentAttemptTransition
from app.payments.contracts import PaymentState
from app.payments.state_machine import (
    AttemptSnapshot,
    OrderState,
    TransitionOutcome,
    TransitionTrigger,
    plan_attempt_transition,
    record_transition,
    utc_now,
)
from app.core import metrics
from app.services import payment_audit
from app.models import payment_audit as audit_vocabulary
from app.core.tenant_context import bind_tenant
from app.services.organization_rbac import (
    OrganizationUnavailable,
    PermissionDenied,
    require_organization_permission,
)


#: The permission a merchant needs to cancel an attempt. There is
#: no narrower permission in the vocabulary, and inventing one
#: here would put an authorization decision in the wrong layer.
CANCEL_PERMISSION = "payments.create"

#: Triggers a merchant may use, with their own authorization.
MERCHANT_TRIGGERS = frozenset({TransitionTrigger.MERCHANT_CANCEL})

#: Everything the application supplies to the history table. id
#: and occurred_at are server-generated and are not granted, so
#: history cannot be backdated or given a chosen identifier.
TRANSITION_INSERT_COLUMNS = (
    "organization_id",
    "attempt_id",
    "from_status",
    "to_status",
    "trigger",
    "reason",
    "evidence_id",
)

#: The only column this service changes on an attempt.
ATTEMPT_UPDATE_COLUMNS = ("status",)

#: The only column this service changes on an order.
ORDER_UPDATE_COLUMNS = ("status",)


class TransitionServiceError(Exception):
    """Base error; the caller is responsible for rollback."""


class TransitionNotEnabled(TransitionServiceError):
    """This trigger has no authenticated caller in this build."""


class TransitionAccessDenied(TransitionServiceError):
    """The actor may not transition this attempt."""


class AttemptNotFound(TransitionServiceError):
    """No such attempt in this organization."""


class ConcurrentTransition(TransitionServiceError):
    """Another writer changed the attempt first.

    The decision was planned against a status the row no longer
    holds. The caller must re-read and re-plan; retrying the
    same write would apply a decision based on stale state.
    """


class TransitionAlreadyRecorded(TransitionServiceError):
    """History already holds an entry into this state.

    The database refused a duplicate even though the policy did
    not classify it as one, which means two writers raced past
    the policy. Treated as a conflict, never as success.
    """


@dataclass(frozen=True, slots=True)
class TransitionReceipt:
    """What happened, for the caller and for the API layer."""

    attempt_id: uuid.UUID
    organization_id: uuid.UUID
    outcome: TransitionOutcome
    from_state: PaymentState
    to_state: PaymentState
    trigger: TransitionTrigger
    reason: str
    order_state: OrderState

    @property
    def changed(self) -> bool:
        return self.outcome is TransitionOutcome.APPLY


def _require_enabled(trigger: TransitionTrigger) -> None:
    if trigger in MERCHANT_TRIGGERS:
        return

    if not getattr(
        get_settings(),
        "payment_transitions_enabled",
        False,
    ):
        raise TransitionNotEnabled(
            "Payment transitions are not enabled for this trigger"
        )


def _authorize(
    db: Session,
    *,
    actor_user_id: uuid.UUID,
    organization_id: uuid.UUID,
) -> None:
    try:
        require_organization_permission(
            db,
            actor_user_id,
            organization_id,
            CANCEL_PERMISSION,
        )
    except (OrganizationUnavailable, PermissionDenied):
        # Collapsed deliberately: a caller must not learn whether
        # an organization exists from a permission failure.
        raise TransitionAccessDenied(
            "Transition is not permitted"
        ) from None


def _lock_order(
    db: Session,
    *,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
):
    return db.execute(
        select(PaymentOrder.id, PaymentOrder.status)
        .where(
            PaymentOrder.id == order_id,
            PaymentOrder.organization_id == organization_id,
        )
        .with_for_update()
    ).one_or_none()


def _read_attempt(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
    lock: bool,
):
    statement = select(
        PaymentAttempt.id,
        PaymentAttempt.organization_id,
        PaymentAttempt.order_id,
        PaymentAttempt.status,
    ).where(
        PaymentAttempt.id == attempt_id,
        PaymentAttempt.organization_id == organization_id,
    )

    if lock:
        statement = statement.with_for_update()

    return db.execute(statement).one_or_none()


def _order_state(
    db: Session,
    *,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
) -> OrderState:
    stored = [
        PaymentState(value)
        for value, in db.execute(
            select(PaymentAttempt.status).where(
                PaymentAttempt.order_id == order_id,
                PaymentAttempt.organization_id
                == organization_id,
            )
        ).fetchall()
    ]

    from app.payments.state_machine import plan_order_state

    return plan_order_state(stored)


def apply_transition(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
    to_state: PaymentState,
    trigger: TransitionTrigger,
    actor_user_id: uuid.UUID | None = None,
    evidence_id: str | None = None,
    occurred_at: datetime | None = None,
) -> TransitionReceipt:
    """Transition one attempt inside the caller's transaction.

    ``organization_id`` must come from trusted server state, not
    from a request body. Returns a receipt describing what
    happened; a duplicate or stale request is reported, not
    raised, because neither is a fault.
    """

    if not isinstance(trigger, TransitionTrigger):
        raise TypeError("Invalid transition trigger")

    _require_enabled(trigger)

    if trigger in MERCHANT_TRIGGERS:
        if actor_user_id is None:
            raise TransitionAccessDenied(
                "Transition is not permitted"
            )

        _authorize(
            db,
            actor_user_id=actor_user_id,
            organization_id=organization_id,
        )
    elif actor_user_id is not None:
        # A system trigger carrying a user identity would blur
        # the distinction the authorization rules rest on.
        raise TransitionAccessDenied(
            "Transition is not permitted"
        )

    # A merchant trigger has already bound the tenant context
    # through `_authorize`. A system trigger has no user to
    # authorize, so the context is bound from `organization_id`,
    # which this function's contract requires to be trusted
    # server state.
    #
    # For a system path the row-level security policy is
    # therefore a consistency gate rather than an authorization
    # gate: it cannot say whether the caller was entitled to this
    # tenant, but it does guarantee that every row this
    # transaction reads or writes belongs to the one tenant the
    # caller declared, so a system path cannot mix two tenants.
    bind_tenant(db, organization_id)

    located = _read_attempt(
        db,
        organization_id=organization_id,
        attempt_id=attempt_id,
        lock=False,
    )

    if located is None:
        raise AttemptNotFound("Payment attempt was not found")

    # Order first, then attempt: the same order every other
    # writer takes them in.
    if _lock_order(
        db,
        organization_id=organization_id,
        order_id=located.order_id,
    ) is None:
        raise AttemptNotFound("Payment attempt was not found")

    locked = _read_attempt(
        db,
        organization_id=organization_id,
        attempt_id=attempt_id,
        lock=True,
    )

    if locked is None:
        raise AttemptNotFound("Payment attempt was not found")

    snapshot = AttemptSnapshot(
        attempt_id=locked.id,
        organization_id=locked.organization_id,
        order_id=locked.order_id,
        state=PaymentState(locked.status),
    )

    decision = plan_attempt_transition(
        snapshot,
        to_state=to_state,
        trigger=trigger,
        organization_id=organization_id,
    )

    if not decision.changes_state:
        # A no-op transition is still a recorded decision. A
        # redelivered provider event or a repeated merchant
        # cancellation changes no state, and an investigator
        # needs to see that it was asked for.
        _record_transition_audit(
            db,
            snapshot=snapshot,
            decision=decision,
            trigger=trigger,
            actor_user_id=actor_user_id,
            event_type=audit_vocabulary.TRANSITION_DUPLICATE,
            outcome=audit_vocabulary.OUTCOME_DUPLICATE,
        )

        return TransitionReceipt(
            attempt_id=snapshot.attempt_id,
            organization_id=snapshot.organization_id,
            outcome=decision.outcome,
            from_state=decision.from_state,
            to_state=decision.to_state,
            trigger=trigger,
            reason=decision.reason,
            order_state=_order_state(
                db,
                organization_id=organization_id,
                order_id=snapshot.order_id,
            ),
        )

    conditional = decision.update

    result = db.execute(
        update(PaymentAttempt.__table__)
        .where(
            PaymentAttempt.id == conditional.attempt_id,
            PaymentAttempt.organization_id
            == conditional.organization_id,
            PaymentAttempt.status
            == conditional.expected_state.value,
        )
        .values(status=conditional.new_state.value)
    )

    if result.rowcount != 1:
        raise ConcurrentTransition(
            "Payment attempt changed before the transition "
            "could be applied"
        )

    # Built through the policy so the recorded row cannot
    # describe something the policy would not have allowed.
    history = record_transition(
        decision,
        snapshot,
        occurred_at=occurred_at or utc_now(),
        evidence_id=evidence_id,
    )

    values = {
        "organization_id": history.organization_id,
        "attempt_id": history.attempt_id,
        "from_status": history.from_state.value,
        "to_status": history.to_state.value,
        "trigger": history.trigger.value,
        "reason": history.reason,
        "evidence_id": history.evidence_id,
    }

    try:
        db.execute(
            insert(PaymentAttemptTransition.__table__).values(
                {
                    name: values[name]
                    for name in TRANSITION_INSERT_COLUMNS
                }
            )
        )
    except IntegrityError as error:
        if _is_duplicate_entry(error):
            raise TransitionAlreadyRecorded(
                "This state was already recorded for the attempt"
            ) from None

        raise

    order_state = _order_state(
        db,
        organization_id=organization_id,
        order_id=snapshot.order_id,
    )

    _sync_order(
        db,
        organization_id=organization_id,
        order_id=snapshot.order_id,
        order_state=order_state,
    )

    _record_transition_audit(
        db,
        snapshot=snapshot,
        decision=decision,
        trigger=trigger,
        actor_user_id=actor_user_id,
        event_type=audit_vocabulary.TRANSITION_APPLIED,
        outcome=audit_vocabulary.OUTCOME_SUCCEEDED,
        order_state=order_state,
    )

    return TransitionReceipt(
        attempt_id=snapshot.attempt_id,
        organization_id=snapshot.organization_id,
        outcome=decision.outcome,
        from_state=decision.from_state,
        to_state=decision.to_state,
        trigger=trigger,
        reason=decision.reason,
        order_state=order_state,
    )


# Triggers whose actor is the provider rather than a merchant
# principal or this system. Enumerated from TransitionTrigger
# rather than guessed at; a test asserts every member of that
# enum is classified here, so adding one is a deliberate edit.
PROVIDER_TRIGGERS = frozenset({
    TransitionTrigger.PROVIDER_EVENT,
    TransitionTrigger.PROVIDER_FETCH,
})

SYSTEM_TRIGGERS = frozenset({
    TransitionTrigger.EXPIRY_SWEEP,
    TransitionTrigger.RECOVERY,
})

MERCHANT_TRIGGERS = frozenset({
    TransitionTrigger.MERCHANT_CANCEL,
})


def _record_transition_audit(
    db: Session,
    *,
    snapshot,
    decision,
    trigger,
    actor_user_id,
    event_type: str,
    outcome: str,
    order_state=None,
) -> None:
    """Record one transition decision in the payment audit trail.

    Mandatory and transactional: this runs inside the caller's
    transaction alongside the state change and the immutable
    transition row, so all three commit together or not at all.

    The actor type follows the trigger rather than the presence
    of a user. A provider-driven or swept transition has no
    merchant principal, which is the distinction
    ``audit_events.actor_user_id`` cannot express because it is a
    foreign key into ``users``.
    """

    if actor_user_id is not None:
        actor_type = audit_vocabulary.ACTOR_MERCHANT_USER
        actor_id = str(actor_user_id)
    elif trigger in PROVIDER_TRIGGERS:
        actor_type = audit_vocabulary.ACTOR_PROVIDER
        actor_id = None
    else:
        actor_type = audit_vocabulary.ACTOR_SYSTEM
        actor_id = None

    metadata = {
        "trigger": trigger.value,
        "from_state": decision.from_state.value,
        "to_state": decision.to_state.value,
        "decision_outcome": decision.outcome.value,
        "reason": decision.reason,
        "changed_state": bool(decision.changes_state),
    }

    if order_state is not None:
        metadata["order_state"] = order_state.value

    # Two declared label dimensions, both closed sets, so a
    # trigger or outcome the code does not know folds into
    # `other` rather than opening a time series.
    metrics.PAYMENT_TRANSITIONS.increment(
        trigger=trigger.value,
        outcome=(
            "applied"
            if event_type == audit_vocabulary.TRANSITION_APPLIED
            else "duplicate"
        ),
    )

    payment_audit.record_event(
        db,
        organization_id=snapshot.organization_id,
        event_type=event_type,
        subject_type=audit_vocabulary.SUBJECT_PAYMENT_ATTEMPT,
        subject_id=snapshot.attempt_id,
        related_order_id=snapshot.order_id,
        actor_type=actor_type,
        actor_id=actor_id,
        outcome=outcome,
        event_metadata=metadata,
    )


def _sync_order(
    db: Session,
    *,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
    order_state: OrderState,
) -> None:
    """Move the order to its derived state, if it must move.

    Only ``paid`` is propagated. An order is not cancelled just
    because its attempts all ended, because a merchant may still
    retry; that decision belongs to the merchant, not to a state
    derivation.
    """

    if order_state is not OrderState.PAID:
        return

    db.execute(
        update(PaymentOrder.__table__)
        .where(
            PaymentOrder.id == order_id,
            PaymentOrder.organization_id == organization_id,
            PaymentOrder.status == OrderState.OPEN.value,
        )
        .values(status=OrderState.PAID.value)
    )


def _is_duplicate_entry(error: IntegrityError) -> bool:
    constraint = getattr(
        getattr(error.orig, "diag", None),
        "constraint_name",
        None,
    )

    return constraint == "uq_payment_attempt_transitions_entry"


def cancel_attempt(
    db: Session,
    *,
    actor_user_id: uuid.UUID,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
) -> TransitionReceipt:
    """Cancel a live attempt on a merchant's instruction."""

    return apply_transition(
        db,
        organization_id=organization_id,
        attempt_id=attempt_id,
        to_state=PaymentState.CANCELLED,
        trigger=TransitionTrigger.MERCHANT_CANCEL,
        actor_user_id=actor_user_id,
    )


def transition_history(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
) -> tuple[PaymentAttemptTransition, ...]:
    """Read one attempt's history, oldest first."""

    rows = db.execute(
        select(PaymentAttemptTransition)
        .where(
            PaymentAttemptTransition.organization_id
            == organization_id,
            PaymentAttemptTransition.attempt_id == attempt_id,
        )
        .order_by(
            PaymentAttemptTransition.occurred_at,
            PaymentAttemptTransition.to_status,
        )
    ).scalars()

    return tuple(rows)
