"""Provider-backed payment initiation.

Phase 7G.15.

This is the path that was missing. Until now the only way to
create a payment attempt was
``app/services/payment_attempts.py``, which performs **no**
provider call and therefore records ``provider_code =
'sandbox'`` and no reference.
``PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md`` section 3
refused to relabel it: an attempt that never contacted the
simulator may not claim the simulator's provenance, and the
remedy named there was "a provider-backed initiation path, not a
relabel or a mapping". This module is that path, and it emits
``sandbox_sim`` because it genuinely did call the adapter.

Both paths stay. A ``sandbox`` attempt is an accurate historical
record of an attempt that had no provider, and nothing
backfills one into the other.

The transaction shape, and why it is unusual
--------------------------------------------

Every other payment service here takes a session and lets the
caller own commit and rollback. This one commits, twice, and the
reason is the single most important decision in the module:

    **A database row lock is never held across a provider
    call.**

Holding the order lock through a gateway round trip would make
one slow provider response a denial of service against every
other writer for that order, which is the risk
``PRODUCTION_READINESS_ASSESSMENT.md`` records as G11. So the
work is split:

    1. reserve    one transaction, commits
    2. call       no transaction at all
    3. record     one transaction, commits

Step 2 cannot be rolled back, which is the whole problem with
payments. Everything below follows from that.

How a duplicate charge is prevented
-----------------------------------

Three mechanisms, in order of when they act.

**Before the call.** Step 1 commits a reservation row, and step
1 refuses to create one while *another* reservation for the same
order is still in progress. So at most one initiation for an
order can be between steps 1 and 3 at any moment, and a second
concurrent request is told so rather than calling the provider.
``payment_attempt_idempotency`` enforces the same rule for the
provider-less path, so neither can slip past the other.

**The call itself.** The command carries the idempotency key, so
a provider that implements idempotency returns the original
payment rather than making a second one. The simulator does
exactly that.

**After an ambiguous call.** A retry never calls
``create_payment`` again. It calls ``reconcile_payment``, which
is a read. If that finds the original result, step 3 records it.
If it finds nothing, the reservation is marked
``requires_reconciliation``, and that status **still blocks the
order** -- an initiation whose fate is unknown is a stronger
reason to refuse another one than one still in flight. The
reason is the sentence ``app/payments/sandbox_provider.py`` says
out loud: the absence of a record is not proof that money did
not move. Blocking one order until the provider answers, or
until an operator looks, is the cheap failure. Charging a card
twice is not.

Where the reference comes from
------------------------------

Only from ``ProviderReferenceEvidence`` carrying
``PROVIDER_RESPONSE``, which only
``app/payments/provider_resolution.py`` constructs, and only
from a result the adapter returned. Nothing a caller sends
reaches ``provider_payment_id``. The amount and currency come
from the stored order row for the same reason.

The write itself is **once, at INSERT**. The registry claim is
written first in the same transaction, the attempt row carries
the reference from the moment it exists, and no identity in this
system holds ``UPDATE (provider_payment_id)``. That is why
``app/services/reference_assignment_boundary.py`` stays
fail-closed: there is no longer any such thing as assigning a
reference to an existing attempt.

What this module never does
---------------------------

It takes no authorization from a request field. It never reads a
provider reference, amount, currency, status or provider code
from the caller. It starts no worker. It performs no refund --
see the phase report for the exact prerequisites that are
missing for one.
"""

from __future__ import annotations

import uuid

from dataclasses import dataclass
from enum import Enum

from sqlalchemy import insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import metrics
from app.core.config import get_settings
from app.core.tenant_context import bind_tenant, require_tenant
from app.services.payment_principals import (
    MerchantUserPrincipal,
    PrincipalDenied,
    authorize_principal,
)
from app.models import payment_audit as audit_vocabulary
from app.models.payments import (
    PaymentAttempt,
    PaymentAttemptIdempotencyRecord,
    PaymentOrder,
    PaymentReferenceRegistryEntry,
)
from app.payments.attempt_idempotency import (
    CreateAttemptIntent,
    fingerprint_create_attempt_intent,
)
from app.payments.attempt_policy import (
    AttemptCreationBlocked,
    AttemptSnapshot,
    plan_next_attempt_number,
)
from app.payments.contracts import (
    CreatePaymentCommand,
    Money,
    PaymentState,
    ProviderError,
)
from app.payments.provider_identity import (
    require_reference_evidence,
)
from app.payments.provider_recovery import (
    ProviderOperation,
    RecoveryAction,
    choose_provider_recovery,
)
from app.payments.provider_resolution import (
    AuthenticatedProvider,
    ProviderNotActivated,
    ProviderPaymentOutcome,
    ProviderResolutionError,
    resolve_payment_provider,
)
from app.payments.reference_assignment_policy import (
    AssignmentAction,
    ReferenceAssignmentBlocked,
    ReferenceIdentity,
    plan_reference_assignment,
)
from app.payments.state_machine import (
    OrderState,
    TransitionTrigger,
    may_open_new_attempt,
)
from app.services import payment_audit
from app.services.payment_transitions import (
    TransitionServiceError,
    apply_transition,
)


#: The provider code a provider-backed attempt records. It
#: differs from ``payment_attempts.SANDBOX_PROVIDER_CODE`` on
#: purpose, and no code maps between them.
INITIATION_PROVIDER_CODE = "sandbox_sim"

INITIATE_PERMISSION = "payments.create"

RESERVATION_KEY_CONSTRAINT = "uq_attempt_idem_tenant_key"

#: Exactly the columns this writer may name on an attempt. It is
#: a different list from the provider-less creator's, because
#: this one has a reference to record and that one does not. The
#: database grants exactly this list.
ATTEMPT_INSERT_COLUMNS = (
    "id",
    "organization_id",
    "order_id",
    "attempt_number",
    "amount_minor_units",
    "currency",
    "provider_code",
    "provider_payment_id",
    "status",
)

#: Exactly the columns this writer may name on a registry claim.
#: ``claimed_at`` is absent because the database owns it, so a
#: claim cannot be backdated.
REGISTRY_INSERT_COLUMNS = (
    "organization_id",
    "provider_code",
    "provider_payment_id",
    "state",
    "owner_attempt_id",
)

RESERVED = "reserved"
COMPLETED = "completed"
FAILED = "failed"
REQUIRES_RECONCILIATION = "requires_reconciliation"

#: The two reservation statuses that leave an order blocked.
#:
#: ``reserved`` means a provider call is in flight.
#: ``requires_reconciliation`` means one happened and nobody
#: knows what it did. The second is the stronger reason to
#: refuse another initiation, not a weaker one, so both block.
UNRESOLVED_STATUSES = (RESERVED, REQUIRES_RECONCILIATION)


class PaymentInitiationError(Exception):
    """Base error. Never raised directly."""


class InitiationNotEnabled(PaymentInitiationError):
    """Provider-backed initiation is switched off."""


class InitiationUnavailable(PaymentInitiationError):
    """No usable provider for this organization."""


class InitiationAccessDenied(PaymentInitiationError):
    """The actor may not initiate a payment here.

    Collapsed with "order not found" at the API boundary, so a
    caller cannot discover another tenant's orders by comparing
    responses.
    """


class InitiationOrderNotFound(PaymentInitiationError):
    """No such order inside the authorized tenant."""


class InitiationConflict(PaymentInitiationError):
    """This order cannot accept an initiation right now."""


class InitiationRequiresReconciliation(PaymentInitiationError):
    """The provider outcome is unknown.

    The order stays blocked until an operator resolves it. This
    is not an error the caller can clear by retrying, and
    retrying is specifically what must not happen.
    """


class InitiationStateUnavailable(PaymentInitiationError):
    """A stored reservation cannot be interpreted safely."""


class InitiationOutcome(str, Enum):
    CREATED = "created"
    REPLAYED = "replayed"
    DECLINED = "declined"


@dataclass(frozen=True, slots=True)
class InitiationReceipt:
    """What happened, for the caller and the API layer.

    ``outcome`` is ``declined`` whenever the payment did not
    happen, whether or not a provider object exists for it. A
    decline that created an object still carries ``attempt_id``
    and ``provider_payment_id``, because that object is real and
    the reference is how our record ties to the provider's.
    """

    outcome: InitiationOutcome
    organization_id: uuid.UUID
    order_id: uuid.UUID
    provider_code: str
    attempt_id: uuid.UUID | None
    attempt_number: int | None
    provider_payment_id: str | None
    state: PaymentState | None
    order_state: OrderState | None

    @property
    def created(self) -> bool:
        return self.outcome is InitiationOutcome.CREATED


@dataclass(frozen=True, slots=True)
class _OrderSnapshot:
    order_id: uuid.UUID
    organization_id: uuid.UUID
    status: str
    amount: Money


@dataclass(frozen=True, slots=True)
class _ProviderAnswer:
    """What phase two learned, and how definite it is.

    ``outcome`` is ``None`` when the provider has no record of
    the call. ``definite_refusal`` says whether that absence is
    meaningful: it is true only for the error kinds
    ``choose_provider_recovery`` classifies as definite
    rejections, where no money moved. For anything else, absence
    proves nothing and the order stays blocked.
    """

    outcome: ProviderPaymentOutcome | None
    definite_refusal: bool


@dataclass(frozen=True, slots=True)
class _Reservation:
    record_id: uuid.UUID
    order: _OrderSnapshot
    fingerprint: str
    resumed: bool


def _validate_uuid(value, label: str) -> uuid.UUID:
    if not isinstance(value, uuid.UUID) or value.int == 0:
        raise ValueError(f"Valid {label} UUID required")

    return value


def _require_enabled() -> None:
    settings = get_settings()

    if settings.app_env != "development":
        raise InitiationNotEnabled(
            "Payment initiation is not available"
        )

    if settings.sandbox_payment_attempts_enabled is not True:
        raise InitiationNotEnabled(
            "Payment initiation is not available"
        )

    # Initiation records the provider's own answer as a state
    # transition. Without the transition path it could create an
    # attempt and then be unable to say what the provider said,
    # which is worse than refusing: the attempt would sit at
    # `created` while the provider considered it settled.
    if (
        getattr(
            settings,
            "payment_transitions_enabled",
            False,
        )
        is not True
    ):
        raise InitiationNotEnabled(
            "Payment initiation is not available"
        )


def _resolve_principal(actor_user_id, principal):
    """Exactly one of the two ways of naming who is asking."""

    if (principal is None) == (actor_user_id is None):
        raise ValueError(
            "Name the initiator with actor_user_id or principal"
        )

    if principal is not None:
        return principal

    _validate_uuid(actor_user_id, "actor")

    return MerchantUserPrincipal(user_id=actor_user_id)


def _authorize(
    db: Session,
    *,
    principal,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
) -> None:
    """Prove this principal may initiate a payment on this order.

    Re-queried after the order lock as well, because a role can
    be revoked while this transaction waits for that lock, and a
    checkout session can be spent or expire in the same window.

    The order is always forwarded. For a merchant user and an API
    credential it is unused; for a checkout session it is the
    whole point, because such a principal is authority over one
    order rather than over the tenant.
    """

    try:
        authorize_principal(
            db,
            principal=principal,
            organization_id=organization_id,
            permission=INITIATE_PERMISSION,
            order_id=order_id,
        )
    except PrincipalDenied:
        raise InitiationAccessDenied(
            "Payment initiation is not permitted"
        ) from None


def _lock_order(
    db: Session,
    *,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
) -> _OrderSnapshot:
    row = db.execute(
        select(
            PaymentOrder.id,
            PaymentOrder.organization_id,
            PaymentOrder.status,
            PaymentOrder.amount_minor_units,
            PaymentOrder.currency,
        )
        .where(
            PaymentOrder.organization_id == organization_id,
            PaymentOrder.id == order_id,
        )
        .with_for_update()
    ).one_or_none()

    if row is None:
        raise InitiationOrderNotFound("Payment order not found")

    try:
        amount = Money(
            minor_units=row.amount_minor_units,
            currency=row.currency,
        )
    except (TypeError, ValueError):
        raise InitiationStateUnavailable(
            "Stored order amount is not usable"
        ) from None

    return _OrderSnapshot(
        order_id=row.id,
        organization_id=row.organization_id,
        status=row.status,
        amount=amount,
    )


def _attempt_states(
    db: Session,
    *,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
) -> list[AttemptSnapshot]:
    rows = db.execute(
        select(
            PaymentAttempt.attempt_number,
            PaymentAttempt.status,
        )
        .where(
            PaymentAttempt.organization_id == organization_id,
            PaymentAttempt.order_id == order_id,
        )
        .order_by(PaymentAttempt.attempt_number)
    ).fetchall()

    try:
        return [
            AttemptSnapshot(
                number=number,
                state=PaymentState(status),
            )
            for number, status in rows
        ]
    except (TypeError, ValueError):
        raise InitiationStateUnavailable(
            "Stored attempt state is not usable"
        ) from None


def initiation_in_progress(
    db: Session,
    *,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
    excluding_key: str | None = None,
) -> bool:
    """Whether an initiation for this order is mid-flight.

    A reservation at ``reserved`` means some request has
    committed its intent to call the provider and has not yet
    recorded an outcome. One at ``requires_reconciliation``
    means a call happened and its outcome is unknown. Creating a
    second attempt for the same order in either window is how
    one order ends up with two provider payments, so both
    creation paths ask this question while holding the order
    lock.

    The caller must already hold ``FOR UPDATE`` on the order.
    Without it this is a snapshot that can be stale by the time
    it is used.
    """

    _validate_uuid(organization_id, "organization")
    _validate_uuid(order_id, "order")

    statement = select(
        PaymentAttemptIdempotencyRecord.idempotency_key
    ).where(
        PaymentAttemptIdempotencyRecord.organization_id
        == organization_id,
        PaymentAttemptIdempotencyRecord.order_id == order_id,
        PaymentAttemptIdempotencyRecord.status.in_(
            UNRESOLVED_STATUSES
        ),
    )

    if excluding_key is not None:
        statement = statement.where(
            PaymentAttemptIdempotencyRecord.idempotency_key
            != excluding_key
        )

    return db.execute(statement.limit(1)).first() is not None


def _reservation_row(
    db: Session,
    *,
    organization_id: uuid.UUID,
    idempotency_key: str,
):
    return db.execute(
        select(
            PaymentAttemptIdempotencyRecord.id,
            PaymentAttemptIdempotencyRecord.order_id,
            PaymentAttemptIdempotencyRecord.request_fingerprint,
            PaymentAttemptIdempotencyRecord.status,
            PaymentAttemptIdempotencyRecord.attempt_number,
        ).where(
            PaymentAttemptIdempotencyRecord.organization_id
            == organization_id,
            PaymentAttemptIdempotencyRecord.idempotency_key
            == idempotency_key,
        )
    ).one_or_none()


def _replay(
    db: Session,
    *,
    order: _OrderSnapshot,
    attempt_number: int,
) -> InitiationReceipt:
    """Return the original attempt's current stored state.

    A replay re-reads the attempt rather than remembering what
    it looked like when the key was first used, so a caller
    retrying an initiation after a webhook arrived sees the
    newer state instead of a stale one.
    """

    row = db.execute(
        select(
            PaymentAttempt.id,
            PaymentAttempt.attempt_number,
            PaymentAttempt.provider_code,
            PaymentAttempt.provider_payment_id,
            PaymentAttempt.status,
            PaymentAttempt.amount_minor_units,
            PaymentAttempt.currency,
        ).where(
            PaymentAttempt.organization_id
            == order.organization_id,
            PaymentAttempt.order_id == order.order_id,
            PaymentAttempt.attempt_number == attempt_number,
        )
    ).one_or_none()

    if row is None:
        raise InitiationStateUnavailable(
            "Original attempt is not available"
        )

    if (
        row.provider_code != INITIATION_PROVIDER_CODE
        or row.amount_minor_units != order.amount.minor_units
        or row.currency != order.amount.currency
    ):
        raise InitiationStateUnavailable(
            "Original attempt mapping is invalid"
        )

    try:
        state = PaymentState(row.status)
    except ValueError:
        raise InitiationStateUnavailable(
            "Original attempt state is invalid"
        ) from None

    return InitiationReceipt(
        outcome=InitiationOutcome.REPLAYED,
        organization_id=order.organization_id,
        order_id=order.order_id,
        provider_code=row.provider_code,
        attempt_id=row.id,
        attempt_number=row.attempt_number,
        provider_payment_id=row.provider_payment_id,
        state=state,
        order_state=None,
    )


def _reserve(
    db: Session,
    *,
    principal,
    intent: CreateAttemptIntent,
) -> tuple[AuthenticatedProvider | None, object]:
    """Phase one. Claim the right to call the provider once.

    Returns the adapter to call and a reservation to act on, or
    ``(None, receipt)`` when the key has already been used to
    completion and there is nothing to call.

    The adapter is resolved **here**, inside the transaction,
    for two reasons. ``provider_accounts`` is under the tenant
    row-level-security policy, so a read before ``bind_tenant``
    would return nothing and look like a tenant with no
    provider. And resolving before the key is claimed means a
    suspended provider account refuses without spending the
    caller's idempotency key.
    """

    _authorize(
        db,
        principal=principal,
        organization_id=intent.organization_id,
        order_id=intent.order_id,
    )

    bind_tenant(db, intent.organization_id)

    order = _lock_order(
        db,
        organization_id=intent.organization_id,
        order_id=intent.order_id,
    )

    # Re-checked under the lock. A membership revoked while this
    # transaction waited must take effect, including for a
    # replay, which is the discipline
    # `payment_attempt_idempotency` already follows.
    _authorize(
        db,
        principal=principal,
        organization_id=intent.organization_id,
        order_id=intent.order_id,
    )

    # The claim below is the first statement that touches the
    # reservation table. An unbound tenant context must be
    # refused rather than absorbed, because a missing context
    # would make "no existing reservation" indistinguishable
    # from "no visible reservation".
    require_tenant(db)

    fingerprint = fingerprint_create_attempt_intent(intent)

    existing = _reservation_row(
        db,
        organization_id=intent.organization_id,
        idempotency_key=intent.idempotency_key,
    )

    if existing is not None:
        if (
            existing.order_id != intent.order_id
            or existing.request_fingerprint != fingerprint
        ):
            raise InitiationConflict(
                "Idempotency key conflicts with this request"
            )

        if existing.status == COMPLETED:
            if (
                type(existing.attempt_number) is not int
                or existing.attempt_number <= 0
            ):
                raise InitiationStateUnavailable(
                    "Completed reservation has no attempt"
                )

            # A replay needs no provider: it re-reads a
            # stored attempt. It therefore still works for a
            # tenant whose provider account was suspended after
            # the payment was made, which is the behaviour a
            # merchant reading its own history needs.
            return None, _replay(
                db,
                order=order,
                attempt_number=existing.attempt_number,
            )

        if existing.status == FAILED:
            # The provider refused and created nothing. The key
            # is spent; a new attempt needs a new key, which is
            # the rule `attempt_idempotency` already documents.
            raise InitiationConflict(
                "Idempotency key has already been used"
            )

        if existing.status not in UNRESOLVED_STATUSES:
            raise InitiationStateUnavailable(
                "Reservation status is not recognised"
            )

        # Resuming is reconcile-only. It can find the
        # original payment and record it; it cannot create a
        # second one. That makes retrying the same key the
        # recovery path for a provider that answered late,
        # instead of requiring an operator for the common case.
        return _resolve_or_refuse(
            db,
            organization_id=intent.organization_id,
        ), _Reservation(
            record_id=existing.id,
            order=order,
            fingerprint=fingerprint,
            resumed=True,
        )

    provider = _resolve_or_refuse(
        db,
        organization_id=intent.organization_id,
    )

    # A fresh key. Everything below decides whether this order
    # may accept another initiation at all.
    if initiation_in_progress(
        db,
        organization_id=intent.organization_id,
        order_id=intent.order_id,
        excluding_key=intent.idempotency_key,
    ):
        raise InitiationConflict(
            "Another initiation for this order is in progress"
        )

    states = _attempt_states(
        db,
        organization_id=intent.organization_id,
        order_id=intent.order_id,
    )

    if order.status != "open" or not may_open_new_attempt(
        [snapshot.state for snapshot in states]
    ):
        raise InitiationConflict(
            "Payment order cannot accept another payment"
        )

    claimed = db.execute(
        pg_insert(PaymentAttemptIdempotencyRecord)
        .values(
            id=uuid.uuid4(),
            organization_id=intent.organization_id,
            order_id=intent.order_id,
            idempotency_key=intent.idempotency_key,
            request_fingerprint=fingerprint,
            attempt_number=None,
            status=RESERVED,
        )
        .on_conflict_do_nothing(
            constraint=RESERVATION_KEY_CONSTRAINT
        )
        .returning(PaymentAttemptIdempotencyRecord.id)
    ).scalar_one_or_none()

    if claimed is None:
        # Another transaction claimed this exact key between the
        # read above and this insert. It owns the provider call.
        raise InitiationConflict(
            "Another initiation for this key is in progress"
        )

    return provider, _Reservation(
        record_id=claimed,
        order=order,
        fingerprint=fingerprint,
        resumed=False,
    )


def _resolve_or_refuse(
    db: Session,
    *,
    organization_id: uuid.UUID,
) -> AuthenticatedProvider:
    """Resolve the adapter, reporting one unavailability.

    Three distinct causes -- no account row, a suspended
    account, and sandbox initiation switched off -- collapse
    into one message, because telling a caller which of them
    applies to an organization describes server state the caller
    may not be entitled to see.
    """

    try:
        return resolve_payment_provider(
            db,
            organization_id=organization_id,
        )

    except ProviderNotActivated:
        raise InitiationUnavailable(
            "Payment initiation is not available"
        ) from None

    except ProviderResolutionError:
        raise InitiationUnavailable(
            "Payment initiation is not available"
        ) from None


def _settle_reservation(
    db: Session,
    *,
    organization_id: uuid.UUID,
    record_id: uuid.UUID,
    status: str,
    attempt_number: int | None = None,
) -> None:
    """Move a reservation to one of its three endings.

    The predicate names the statuses a settlement may come
    *from*, so a reservation that another writer has already
    completed is not quietly overwritten -- the row count says
    so instead. Both unresolved statuses are permitted, because
    a reconciliation that finally locates the original payment
    settles a reservation that had been marked unknown.
    """

    result = db.execute(
        update(PaymentAttemptIdempotencyRecord)
        .where(
            PaymentAttemptIdempotencyRecord.id == record_id,
            PaymentAttemptIdempotencyRecord.organization_id
            == organization_id,
            PaymentAttemptIdempotencyRecord.status.in_(
                UNRESOLVED_STATUSES
            ),
        )
        .values(status=status, attempt_number=attempt_number)
    )

    if result.rowcount != 1:
        raise InitiationStateUnavailable(
            "Reservation could not be settled"
        )


def _claim_reference(
    db: Session,
    *,
    evidence,
    attempt_id: uuid.UUID,
) -> ReferenceIdentity:
    """Write the ownership claim, before the attempt exists.

    The pure policy decides the shape of the claim and this
    function performs it. ``target_snapshot`` is read under the
    order lock immediately beforehand, so the plan is evaluated
    against state this transaction holds rather than against
    something observed earlier.
    """

    identity = ReferenceIdentity(
        organization_id=evidence.organization_id,
        provider_code=evidence.provider_code,
        provider_payment_id=evidence.provider_payment_id,
    )

    stored = db.execute(
        select(
            PaymentReferenceRegistryEntry.state,
            PaymentReferenceRegistryEntry.owner_attempt_id,
        ).where(
            PaymentReferenceRegistryEntry.organization_id
            == identity.organization_id,
            PaymentReferenceRegistryEntry.provider_code
            == identity.provider_code,
            PaymentReferenceRegistryEntry.provider_payment_id
            == identity.provider_payment_id,
        )
    ).one_or_none()

    if stored is not None:
        # Someone already owns this reference. Taking it over is
        # exactly the attack the registry exists to stop, so the
        # only safe answer is to refuse, even when the owner is
        # this tenant.
        raise InitiationConflict(
            "Provider reference is already claimed"
        )

    try:
        plan = plan_reference_assignment(
            organization_id=identity.organization_id,
            attempt_id=attempt_id,
            target=identity,
            expected_previous=None,
            target_snapshot=None,
            previous_snapshot=None,
        )
    except (ReferenceAssignmentBlocked, TypeError, ValueError):
        raise InitiationConflict(
            "Provider reference cannot be claimed"
        ) from None

    if plan.action is not AssignmentAction.CLAIM:
        raise InitiationConflict(
            "Provider reference cannot be claimed"
        )

    values = {
        "organization_id": identity.organization_id,
        "provider_code": identity.provider_code,
        "provider_payment_id": identity.provider_payment_id,
        "state": "claimed",
        "owner_attempt_id": plan.owner_attempt_id,
    }

    statement = insert(
        PaymentReferenceRegistryEntry.__table__
    ).values(
        {name: values[name] for name in REGISTRY_INSERT_COLUMNS}
    )

    db.execute(statement)

    return identity


def _insert_attempt(
    db: Session,
    *,
    attempt_id: uuid.UUID,
    order: _OrderSnapshot,
    attempt_number: int,
    provider_payment_id: str,
) -> None:
    """Insert the attempt with its reference already on it.

    An explicit Core INSERT over a pinned column list, for the
    reason ``payment_attempts.ATTEMPT_INSERT_COLUMNS`` records:
    an ORM flush names columns from mapper state, so the emitted
    SQL would not be a property of this list. Here the list is
    also exactly the column-level INSERT grant, so a column
    added to the table later is refused by the database until
    someone decides it should be insertable.

    The attempt starts at ``created``. The provider's answer is
    then recorded as a transition, so the history shows what the
    provider said rather than the attempt appearing to have been
    born settled.
    """

    values = {
        "id": attempt_id,
        "organization_id": order.organization_id,
        "order_id": order.order_id,
        "attempt_number": attempt_number,
        "amount_minor_units": order.amount.minor_units,
        "currency": order.amount.currency,
        "provider_code": INITIATION_PROVIDER_CODE,
        "provider_payment_id": provider_payment_id,
        "status": PaymentState.CREATED.value,
    }

    db.execute(
        insert(PaymentAttempt.__table__).values(
            {
                name: values[name]
                for name in ATTEMPT_INSERT_COLUMNS
            }
        )
    )


def _record(
    db: Session,
    *,
    intent: CreateAttemptIntent,
    reservation: _Reservation,
    outcome: ProviderPaymentOutcome,
) -> InitiationReceipt:
    """Phase three. Record an outcome that has already happened.

    Deliberately **not** re-authorized. The provider has already
    created a payment; refusing to write it down because a
    membership changed in the meantime would not protect anyone,
    it would lose the only local record of a real financial
    operation. Authorization gated the call, in phase one, which
    is where it belongs.
    """

    evidence = require_reference_evidence(
        outcome.evidence,
        organization_id=intent.organization_id,
        provider_code=INITIATION_PROVIDER_CODE,
    )

    if evidence.correlation != intent.idempotency_key:
        # The evidence was produced for a different request.
        raise InitiationStateUnavailable(
            "Provider evidence does not match this request"
        )

    bind_tenant(db, intent.organization_id)

    order = _lock_order(
        db,
        organization_id=intent.organization_id,
        order_id=intent.order_id,
    )

    stored = _reservation_row(
        db,
        organization_id=intent.organization_id,
        idempotency_key=intent.idempotency_key,
    )

    if (
        stored is None
        or stored.id != reservation.record_id
        or stored.status not in UNRESOLVED_STATUSES
        or stored.order_id != intent.order_id
        or stored.request_fingerprint != reservation.fingerprint
    ):
        raise InitiationStateUnavailable(
            "Reservation is no longer the one that was claimed"
        )

    states = _attempt_states(
        db,
        organization_id=intent.organization_id,
        order_id=intent.order_id,
    )

    try:
        attempt_number = plan_next_attempt_number(
            order_status=order.status,
            attempts=states,
        )
    except (AttemptCreationBlocked, TypeError, ValueError):
        # This should be unreachable: phase one holds the only
        # reservation for this order and both creation paths
        # refuse while one is open. If it happens anyway, the
        # provider payment is real and unrecorded, so it is an
        # operator matter and never a retry.
        raise InitiationRequiresReconciliation(
            "A provider payment exists for an order that can no "
            "longer accept an attempt"
        ) from None

    attempt_id = uuid.uuid4()

    # The claim is written before the attempt row, because the
    # ownership trigger on `payment_attempts` reads it during
    # that INSERT. The registry's foreign key points the other
    # way and is deferred to COMMIT, which is what lets both
    # orders hold at once.
    _claim_reference(
        db,
        evidence=evidence,
        attempt_id=attempt_id,
    )

    try:
        _insert_attempt(
            db,
            attempt_id=attempt_id,
            order=order,
            attempt_number=attempt_number,
            provider_payment_id=evidence.provider_payment_id,
        )
    except IntegrityError:
        raise InitiationRequiresReconciliation(
            "A provider payment exists that could not be "
            "recorded against this order"
        ) from None

    payment_audit.record_event(
        db,
        organization_id=intent.organization_id,
        event_type=audit_vocabulary.ATTEMPT_CREATED,
        subject_type=audit_vocabulary.SUBJECT_PAYMENT_ATTEMPT,
        subject_id=attempt_id,
        related_order_id=intent.order_id,
        actor_type=audit_vocabulary.ACTOR_PROVIDER,
        actor_id=outcome.binding.provider_account_ref,
        outcome=audit_vocabulary.OUTCOME_SUCCEEDED,
        event_metadata={
            "attempt_number": attempt_number,
            "provider_code": INITIATION_PROVIDER_CODE,
            "provider_payment_id": (
                evidence.provider_payment_id
            ),
            "evidence_source": evidence.source.value,
            "currency": order.amount.currency,
            "amount_minor_units": order.amount.minor_units,
            "status": PaymentState.CREATED.value,
        },
    )

    state = outcome.result.state
    order_state = None

    if state is not PaymentState.CREATED:
        try:
            receipt = apply_transition(
                db,
                organization_id=intent.organization_id,
                attempt_id=attempt_id,
                to_state=state,
                trigger=TransitionTrigger.PROVIDER_FETCH,
                evidence_id=evidence.provider_payment_id,
            )
        except TransitionServiceError:
            # The provider's answer could not be recorded. The
            # whole transaction rolls back, including the
            # attempt, so the reservation stays `reserved` and a
            # retry reconciles rather than re-creating.
            raise InitiationStateUnavailable(
                "Provider result could not be recorded"
            ) from None

        order_state = receipt.order_state

    _settle_reservation(
        db,
        organization_id=intent.organization_id,
        record_id=reservation.record_id,
        status=COMPLETED,
        attempt_number=attempt_number,
    )

    metrics.PAYMENT_ATTEMPTS_CREATED.increment(outcome="created")

    # A payment the provider refused is recorded, and reported
    # as a refusal. Calling it `created` would be accurate about
    # the row and misleading about the money.
    declined = state is PaymentState.FAILED

    return InitiationReceipt(
        outcome=(
            InitiationOutcome.DECLINED
            if declined
            else InitiationOutcome.CREATED
        ),
        organization_id=intent.organization_id,
        order_id=intent.order_id,
        provider_code=INITIATION_PROVIDER_CODE,
        attempt_id=attempt_id,
        attempt_number=attempt_number,
        provider_payment_id=evidence.provider_payment_id,
        state=state,
        order_state=order_state,
    )


def _call_provider(
    provider: AuthenticatedProvider,
    *,
    command: CreatePaymentCommand,
    resumed: bool,
) -> _ProviderAnswer:
    """Phase two. The only outbound call, outside any lock.

    A resumed reservation **never** calls ``create_payment``. It
    reconciles, because a reservation that survived means the
    previous attempt at this did not get to record an outcome,
    and that is precisely the ambiguous case.

    Returns ``None`` when the provider has no record of the
    call. ``None`` is not permission to create one.
    """

    if resumed:
        # A reconciliation that finds nothing is never a
        # refusal: the original call's fate is exactly what is
        # unknown.
        return _ProviderAnswer(
            outcome=provider.reconcile_payment(command),
            definite_refusal=False,
        )

    try:
        return _ProviderAnswer(
            outcome=provider.create_payment(command),
            definite_refusal=False,
        )

    except ProviderError as error:
        decision = choose_provider_recovery(
            ProviderOperation.CREATE_PAYMENT,
            error,
        )

        metrics.PAYMENT_ATTEMPTS_CREATED.increment(
            outcome="conflict"
            if decision.action is RecoveryAction.RECONCILE
            else "denied"
        )

        if decision.action is RecoveryAction.REJECT:
            # A definite refusal. The provider may still have
            # created an object before refusing - the simulator
            # does exactly that for a decline - so ask, and
            # record it if it exists.
            return _ProviderAnswer(
                outcome=provider.reconcile_payment(command),
                definite_refusal=True,
            )

        if decision.action is RecoveryAction.RECONCILE:
            # Ambiguous. If the provider has a record, use it.
            # If it does not, that is not evidence of anything.
            return _ProviderAnswer(
                outcome=provider.reconcile_payment(command),
                definite_refusal=False,
            )

        # STOP_AND_ALERT: an authentication failure or an
        # unparseable response. Nothing may be inferred, and
        # nothing may be retried.
        raise InitiationRequiresReconciliation(
            "Provider outcome is unknown"
        ) from None


def initiate_provider_payment(
    db: Session,
    *,
    actor_user_id: uuid.UUID | None = None,
    principal=None,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
    idempotency_key: str,
) -> InitiationReceipt:
    """Initiate one payment against the tenant's provider.

    **This function commits.** It owns three transaction
    boundaries because phase two must run with no transaction
    open; see the module docstring. The caller must therefore
    pass a session with no pending work of its own, and must
    still roll back on an exception, because an exception can
    arrive with phase one already committed.
    """

    _require_enabled()

    initiator = _resolve_principal(actor_user_id, principal)

    intent = CreateAttemptIntent(
        organization_id=organization_id,
        order_id=order_id,
        idempotency_key=idempotency_key,
    )

    if db.new or db.dirty or db.deleted:
        # A caller holding unflushed work would have it
        # committed by phase one as a side effect.
        raise InitiationStateUnavailable(
            "Payment initiation requires a clean session"
        )

    provider, reserved = _reserve(
        db,
        principal=initiator,
        intent=intent,
    )

    if isinstance(reserved, InitiationReceipt):
        # A completed key. Nothing to call and nothing to write.
        db.commit()

        metrics.PAYMENT_INITIATIONS.increment(
            outcome="replayed"
        )

        return reserved

    # Phase one is made durable here, which is what stops a
    # second request from calling the provider for this order.
    db.commit()

    command = CreatePaymentCommand(
        organization_id=intent.organization_id,
        order_reference=str(intent.order_id),
        amount=reserved.order.amount,
        idempotency_key=intent.idempotency_key,
    )

    try:
        answer = _call_provider(
            provider,
            command=command,
            resumed=reserved.resumed,
        )
    except InitiationRequiresReconciliation:
        _mark_unresolved(
            db,
            intent=intent,
            reservation=reserved,
        )
        raise

    if answer.outcome is None:
        if not answer.definite_refusal:
            # Either a reconciliation that found nothing, or a
            # failure whose kind says nothing about whether
            # money moved. The outcome stays unknown and the
            # order stays blocked until an operator resolves it.
            _mark_unresolved(
                db,
                intent=intent,
                reservation=reserved,
            )

            raise InitiationRequiresReconciliation(
                "Provider outcome is unknown"
            )

        # A definite refusal that created nothing. The key is
        # spent and the order is free again.
        _settle_in_new_transaction(
            db,
            intent=intent,
            reservation=reserved,
            status=FAILED,
        )

        metrics.PAYMENT_INITIATIONS.increment(
            outcome="declined"
        )

        return InitiationReceipt(
            outcome=InitiationOutcome.DECLINED,
            organization_id=intent.organization_id,
            order_id=intent.order_id,
            provider_code=INITIATION_PROVIDER_CODE,
            attempt_id=None,
            attempt_number=None,
            provider_payment_id=None,
            state=None,
            order_state=None,
        )

    receipt = _record(
        db,
        intent=intent,
        reservation=reserved,
        outcome=answer.outcome,
    )

    db.commit()

    metrics.PAYMENT_INITIATIONS.increment(
        outcome=receipt.outcome.value
    )

    return receipt


def _settle_in_new_transaction(
    db: Session,
    *,
    intent: CreateAttemptIntent,
    reservation: _Reservation,
    status: str,
) -> None:
    db.rollback()

    bind_tenant(db, intent.organization_id)

    _settle_reservation(
        db,
        organization_id=intent.organization_id,
        record_id=reservation.record_id,
        status=status,
    )

    payment_audit.record_event(
        db,
        organization_id=intent.organization_id,
        event_type=(
            audit_vocabulary.ATTEMPT_DENIED
            if status == FAILED
            else audit_vocabulary.ATTEMPT_CONFLICT
        ),
        subject_type=audit_vocabulary.SUBJECT_PAYMENT_ATTEMPT,
        related_order_id=intent.order_id,
        actor_type=audit_vocabulary.ACTOR_PROVIDER,
        outcome=(
            audit_vocabulary.OUTCOME_DENIED
            if status == FAILED
            else audit_vocabulary.OUTCOME_CONFLICT
        ),
        event_metadata={
            "provider_code": INITIATION_PROVIDER_CODE,
            "reservation_status": status,
        },
    )

    db.commit()


def _mark_unresolved(
    db: Session,
    *,
    intent: CreateAttemptIntent,
    reservation: _Reservation,
) -> None:
    """Record that an outcome is unknown, and keep the block.

    Written in its own transaction and committed, because the
    whole value of the marker is that it survives this request.
    A failure to write it is swallowed: the reservation then
    stays at ``reserved``, which blocks the order just as
    firmly, and raising here would replace a precise error with
    a less precise one.
    """

    metrics.PAYMENT_INITIATIONS.increment(
        outcome="unresolved"
    )

    try:
        _settle_in_new_transaction(
            db,
            intent=intent,
            reservation=reservation,
            status=REQUIRES_RECONCILIATION,
        )
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass

    metrics.INTERNAL_ERRORS.increment(
        component="payment_attempt"
    )
