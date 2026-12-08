"""Requesting and recording refunds.

Phase 7G.17. Money out.

This module is deliberately shaped like
``app/services/payment_initiation.py``, because a refund has the
same hard problem a payment has: an outbound call that cannot be
rolled back. Everything below follows from that, and where this
module differs from initiation the difference is called out.

The transaction shape
---------------------
**This function commits, twice.** A database row lock is never
held across a provider call, for the reason
``PRODUCTION_READINESS_ASSESSMENT.md`` records as G11: one slow
provider response would otherwise become a denial of service
against every other writer for that payment.

    1. reserve    one transaction, commits
    2. call       no transaction at all
    3. record     one transaction, commits

How a double refund is prevented
--------------------------------
Four mechanisms, in the order they act.

**The stored balance.** ``payment_attempts.refunded_minor_units``
is incremented in step 1, before any provider is asked, and
PostgreSQL holds ``refunded_minor_units <= amount_minor_units``.
So two concurrent requests cannot both find room for the same
money: the second one's conditional UPDATE matches no row and it
is told to re-plan. This is the mechanism that does not depend on
a single line of Python being correct.

**The reservation.** Step 1 commits a row in
``payment_idempotency_records`` with ``operation =
'create_refund'`` -- a value that CHECK has admitted since the
payment foundation migration, which is why no schema change was
needed for it. A second request carrying the same key while the
first is in flight is refused rather than calling the provider.

**The call itself.** The command carries the idempotency key, so
a provider implementing idempotency returns the original refund
instead of making a second one. The simulator does exactly that.

**After an ambiguous call.** A retry never calls
``create_refund`` again. It calls ``reconcile_refund``, which is
a read. If that finds the original result, step 3 records it. If
it finds nothing, the reservation is marked
``requires_reconciliation`` **and the reserved balance stays
held**, because the absence of a provider record is not proof
that money did not move. Holding one payment's refundable
balance until a provider answers is the cheap failure. Refunding
twice is not.

Where the reference comes from
------------------------------
Only from a ``RefundResult`` the adapter returned, and it is
written **once, at INSERT**. Nothing a caller sends reaches
``provider_refund_id``, no identity holds ``UPDATE`` on it, and a
trigger refuses a change even from the table's owner. This is the
same rule Phase 7G.15 established for payment references, which
is why the refund row is created *after* the provider call rather
than before it.

The amount and currency come from the stored attempt row, never
from the caller: a caller states how much to refund, and the
policy checks that number against the attempt, but the currency
and the captured total are read from the ledger.

What this module never does
---------------------------
It takes no authorization from a request field. The tenant is a
parameter rather than a field of the principal, because
``MerchantUserPrincipal`` deliberately carries none -- a user may
belong to several organizations -- but it is never *trusted*:
``authorize_principal`` compares it against an API credential's
own organization, or re-queries a user's membership, before
anything else happens. A caller naming a tenant it cannot act in
is denied. It never reads a provider reference,
status or provider code from the caller. It never changes an
attempt's status: a refunded payment still succeeded, and a
refund is not a payment moving backwards. It starts no worker.
It contacts no real provider: ``resolve_payment_provider``
yields a sandbox adapter and the release gate is what keeps it
that way.
"""

from __future__ import annotations

import hashlib
import logging
import uuid

from dataclasses import dataclass
from datetime import datetime

import sqlalchemy as sa

from sqlalchemy.orm import Session

from app.core import metrics
from app.core.config import get_settings
from app.core.observability import log_event
from app.core.tenant_context import bind_tenant
from app.models import payment_audit as audit_vocab
from app.payments.contracts import (
    CreateRefundCommand,
    Money,
    PaymentState,
    ProviderError,
    RefundState,
)
from app.payments.provider_recovery import (
    ProviderOperation,
    RecoveryAction,
    choose_provider_recovery,
)
from app.payments.provider_resolution import (
    ProviderNotActivated,
    resolve_payment_provider,
)
from app.payments.refund_policy import (
    AttemptRefundSnapshot,
    RefundPosture,
    RefundRefusal,
    RefundRefused,
    derive_refund_posture,
    plan_refund,
    plan_refund_transition,
    refundable_balance,
    validate_refund_reason,
)
from app.services import payment_audit
from app.services.refund_throttle import (
    RefundRateLimited,
    RefundThrottleUnavailable,
    enforce_refund_rate_limits,
    record_refund_denial,
)
from app.services.payment_principals import (
    MerchantUserPrincipal,
    authorize_principal,
)


logger = logging.getLogger("payflow.refunds")


SCHEMA = "payflow"
REFUNDS_TABLE = f"{SCHEMA}.payment_refunds"
ATTEMPTS_TABLE = f"{SCHEMA}.payment_attempts"
RESERVATIONS_TABLE = f"{SCHEMA}.payment_idempotency_records"

#: The reservation operation. Already admitted by
#: ``ck_payment_idempotency_records_operation_valid``.
RESERVATION_OPERATION = "create_refund"

#: The permission a refund requires. Already present in both the
#: RBAC vocabulary and ``API_GRANTABLE_SCOPES``, so an API
#: credential may hold it -- deliberately: a server-side
#: integration refunding its own orders is the ordinary case.
REFUND_PERMISSION = "refunds.request"

#: What a refund may be requested through.
DASHBOARD = "dashboard"
API = "api"
REQUEST_CHANNELS = (DASHBOARD, API)


class RefundError(Exception):
    """Base class; never raised directly."""

    __slots__ = ()


class RefundsUnavailable(RefundError):
    """Refunds are switched off."""

    __slots__ = ()


class RefundConflict(RefundError):
    """The request cannot proceed right now.

    Carries a stable ``code`` because the HTTP layer publishes
    it. Never carries a provider message.
    """

    __slots__ = ("code",)

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class RefundUnresolved(RefundError):
    """The provider's answer is unknown.

    The reserved balance stays held and an operator must look.
    Distinct from :class:`RefundConflict` because this one means
    money may already have moved.
    """

    __slots__ = ()


@dataclass(frozen=True, slots=True)
class RefundReceipt:
    """What the caller is told about one refund."""

    refund_id: uuid.UUID
    attempt_id: uuid.UUID
    order_id: uuid.UUID
    status: str
    amount_minor_units: int
    currency: str
    provider_refund_id: str | None
    failure_code: str | None
    #: The attempt's refunded-or-reserved total after this
    #: refund, and what remains refundable.
    refunded_minor_units: int
    refundable_minor_units: int
    posture: RefundPosture
    #: Carried on the receipt rather than left for the caller to
    #: read back. `bind_tenant` is scoped to the transaction, so
    #: a caller reading after this function commits reads with no
    #: tenant bound and row-level security correctly answers
    #: nothing. The HTTP layer hit exactly that.
    created_at: datetime
    completed_at: datetime | None
    #: True when this receipt describes a refund that already
    #: existed under the same idempotency key.
    replayed: bool


def _require_enabled() -> None:
    if get_settings().sandbox_refunds_enabled is not True:
        metrics.REFUNDS.increment(
            path=API, outcome="unavailable"
        )
        raise RefundsUnavailable("Refunds are not enabled")


def _validate_uuid(value, label: str) -> uuid.UUID:
    if not isinstance(value, uuid.UUID) or value.int == 0:
        raise ValueError(f"Valid {label} UUID required")

    return value


def _validate_channel(value: str) -> str:
    if value not in REQUEST_CHANNELS:
        raise ValueError("Unknown refund request channel")

    return value


def _fingerprint(
    *,
    attempt_id: uuid.UUID,
    amount_minor_units: int,
    currency: str,
    reason: str,
) -> str:
    """A stable digest of the request this key stands for.

    So that a key reused with *different* parameters is a
    conflict rather than a replay. That distinction is the whole
    point of a fingerprint: returning the first refund for a
    second, different request would silently refund the wrong
    amount.
    """

    payload = "|".join(
        (
            "payflow.refund.v1",
            attempt_id.hex,
            str(amount_minor_units),
            currency,
            reason,
        )
    ).encode("utf-8")

    return hashlib.sha256(payload).hexdigest()


def _actor(principal) -> tuple[str, str | None, str, dict]:
    """How this principal is recorded and attributed.

    Returns the audit actor type, the audit actor id, the request
    channel, and the column/value pair the refund row stores. The
    schema's ``requester_matches_channel`` CHECK requires exactly
    one of the two requester columns, agreeing with the channel,
    so this is the single place that mapping is decided.
    """

    if isinstance(principal, MerchantUserPrincipal):
        return (
            audit_vocab.ACTOR_MERCHANT_USER,
            str(principal.user_id),
            DASHBOARD,
            {"requested_by_user_id": principal.user_id},
        )

    key_identifier = getattr(
        principal, "key_identifier", None
    )

    if isinstance(key_identifier, str) and key_identifier:
        return (
            audit_vocab.ACTOR_API_CREDENTIAL,
            key_identifier,
            API,
            {"requested_by_key_identifier": key_identifier},
        )

    # Deliberately a TypeError, not a denial. An unrecognized
    # principal is a programming error, and treating it as a
    # refusal would let a new principal type silently reach a
    # money-moving path.
    raise TypeError(
        "Unsupported principal for a refund request"
    )


# ---------------------------------------------------------------
# Reads
# ---------------------------------------------------------------


_ATTEMPT_COLUMNS = (
    "id",
    "organization_id",
    "order_id",
    "amount_minor_units",
    "currency",
    "status",
    "provider_code",
    "provider_payment_id",
    "refunded_minor_units",
    "pending_reconciliation_count",
)


def _load_attempt(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
):
    """Read one attempt, tenant-qualified in the SQL itself.

    The tenant predicate is written here as well as being
    enforced by row-level security, so that a future change to
    either one leaves the other standing.
    """

    columns = ", ".join(_ATTEMPT_COLUMNS)

    return db.execute(
        sa.text(
            f"SELECT {columns} FROM {ATTEMPTS_TABLE} "
            "WHERE organization_id = :org AND id = :attempt"
        ),
        {"org": organization_id, "attempt": attempt_id},
    ).mappings().first()


def _refund_count(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
) -> int:
    return db.execute(
        sa.text(
            f"SELECT count(*) FROM {REFUNDS_TABLE} "
            "WHERE organization_id = :org "
            "AND attempt_id = :attempt"
        ),
        {"org": organization_id, "attempt": attempt_id},
    ).scalar_one()


_REFUND_COLUMNS = (
    "id",
    "organization_id",
    "attempt_id",
    "order_id",
    "amount_minor_units",
    "currency",
    "status",
    "provider_code",
    "provider_refund_id",
    "idempotency_key",
    "reason",
    "failure_code",
    "requested_via",
    "requested_by_user_id",
    "requested_by_key_identifier",
    "created_at",
    "completed_at",
)


def _load_refund_by_key(
    db: Session,
    *,
    organization_id: uuid.UUID,
    idempotency_key: str,
):
    columns = ", ".join(_REFUND_COLUMNS)

    return db.execute(
        sa.text(
            f"SELECT {columns} FROM {REFUNDS_TABLE} "
            "WHERE organization_id = :org "
            "AND idempotency_key = :key"
        ),
        {"org": organization_id, "key": idempotency_key},
    ).mappings().first()


def list_refunds(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID | None = None,
    order_id: uuid.UUID | None = None,
    limit: int = 50,
) -> list[dict]:
    """A tenant's refunds, newest first. No write, no provider."""

    _validate_uuid(organization_id, "organization")

    if not isinstance(limit, int) or isinstance(limit, bool):
        raise TypeError("limit must be an int")

    limit = max(1, min(limit, 200))

    columns = ", ".join(_REFUND_COLUMNS)
    clauses = ["organization_id = :org"]
    params: dict = {"org": organization_id, "limit": limit}

    if attempt_id is not None:
        clauses.append("attempt_id = :attempt")
        params["attempt"] = _validate_uuid(
            attempt_id, "attempt"
        )

    if order_id is not None:
        clauses.append("order_id = :order")
        params["order"] = _validate_uuid(order_id, "order")

    rows = db.execute(
        sa.text(
            f"SELECT {columns} FROM {REFUNDS_TABLE} "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at DESC, id "
            "LIMIT :limit"
        ),
        params,
    ).mappings().all()

    return [dict(row) for row in rows]


def read_refund(
    db: Session,
    *,
    organization_id: uuid.UUID,
    refund_id: uuid.UUID,
) -> dict | None:
    """One refund, or None. Tenant-qualified.

    Binds the tenant itself. A caller that had to remember to
    bind would eventually forget, and an HTTP route doing it is
    the thing `test_only_the_approved_modules_bind_a_tenant
    _context` refuses: binding belongs to a service that has
    established the tenant from server-side state.

    Re-binding inside an already-bound transaction is a plain
    `SET` and costs nothing.
    """

    _validate_uuid(organization_id, "organization")
    _validate_uuid(refund_id, "refund")

    bind_tenant(db, organization_id)

    columns = ", ".join(_REFUND_COLUMNS)

    row = db.execute(
        sa.text(
            f"SELECT {columns} FROM {REFUNDS_TABLE} "
            "WHERE organization_id = :org AND id = :refund"
        ),
        {"org": organization_id, "refund": refund_id},
    ).mappings().first()

    return None if row is None else dict(row)


def settled_total(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
) -> int:
    """How much has actually come back, in minor units.

    A read-time SUM over succeeded refunds, which is safe here
    precisely because nothing is constrained by it. The
    *reserved* total on the attempt row is what the balance check
    uses, and that one is a stored column with a CHECK.
    """

    return int(
        db.execute(
            sa.text(
                "SELECT coalesce(sum(amount_minor_units), 0) "
                f"FROM {REFUNDS_TABLE} "
                "WHERE organization_id = :org "
                "AND attempt_id = :attempt "
                "AND status = 'succeeded'"
            ),
            {"org": organization_id, "attempt": attempt_id},
        ).scalar_one()
    )


# ---------------------------------------------------------------
# Statements
# ---------------------------------------------------------------


def refund_insert_statement(values: dict):
    """The INSERT the service emits, as a compiled statement.

    Exposed so a test can assert its column list equals the
    migration's ``INSERT_COLUMNS`` -- which is how we know the
    grant and the statement agree.
    """

    table = sa.table(
        "payment_refunds",
        *(
            sa.column(name)
            for name in (
                "id",
                "organization_id",
                "attempt_id",
                "order_id",
                "amount_minor_units",
                "currency",
                "status",
                "provider_code",
                "provider_refund_id",
                "idempotency_key",
                "reason",
                "requested_via",
                "requested_by_user_id",
                "requested_by_key_identifier",
                "created_at",
                "completed_at",
                "failure_code",
            )
        ),
        schema=SCHEMA,
    )

    return table.insert().values(**values)


def _reserve_balance(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
    expected_before: int,
    new_total: int,
) -> bool:
    """Move the reserved total, but only from the planned value.

    A conditional UPDATE rather than a read-then-write. If
    another request moved the total between the plan and here,
    this matches no row and the caller re-plans instead of
    overwriting a concurrent reservation.
    """

    result = db.execute(
        sa.text(
            f"UPDATE {ATTEMPTS_TABLE} "
            "SET refunded_minor_units = :after "
            "WHERE organization_id = :org AND id = :attempt "
            "AND refunded_minor_units = :before"
        ),
        {
            "after": new_total,
            "org": organization_id,
            "attempt": attempt_id,
            "before": expected_before,
        },
    )

    return result.rowcount == 1


def _release_balance(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
    amount_minor_units: int,
) -> None:
    """Give back a reservation a failed refund was holding.

    Written as a decrement of the current value rather than a
    conditional reset, because by this point other refunds may
    legitimately have reserved more and resetting to a
    remembered number would discard their reservations.
    """

    db.execute(
        sa.text(
            f"UPDATE {ATTEMPTS_TABLE} "
            "SET refunded_minor_units = "
            "    refunded_minor_units - :amount "
            "WHERE organization_id = :org AND id = :attempt"
        ),
        {
            "amount": amount_minor_units,
            "org": organization_id,
            "attempt": attempt_id,
        },
    )


def _adjust_pending_reconciliation(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
    delta: int,
) -> None:
    """Track how many of an attempt's reservations are stuck.

    Phase 7G.23, gap G31's remaining half. A reservation that
    reaches ``requires_reconciliation`` carries no refund row --
    the INSERT is phase three, and a reservation at this status
    never reaches it -- so nothing in ``payment_refunds`` can ever
    say "this payment is holding money against an answer no one
    has gotten yet." This counter is that durable, explicit
    signal: incremented here, decremented only by
    :func:`_record_refund_outcome` resolving the same reservation
    a later call retries. It does not change what a request may
    do; it only makes an existing possibility visible and
    countable.
    """

    db.execute(
        sa.text(
            f"UPDATE {ATTEMPTS_TABLE} "
            "SET pending_reconciliation_count = "
            "    pending_reconciliation_count + :delta "
            "WHERE organization_id = :org AND id = :attempt"
        ),
        {
            "delta": delta,
            "org": organization_id,
            "attempt": attempt_id,
        },
    )


def _reservation(
    db: Session,
    *,
    organization_id: uuid.UUID,
    idempotency_key: str,
):
    return db.execute(
        sa.text(
            "SELECT id, status, request_fingerprint "
            f"FROM {RESERVATIONS_TABLE} "
            "WHERE organization_id = :org "
            "AND operation = :op AND idempotency_key = :key"
        ),
        {
            "org": organization_id,
            "op": RESERVATION_OPERATION,
            "key": idempotency_key,
        },
    ).mappings().first()


def _open_reservation(
    db: Session,
    *,
    organization_id: uuid.UUID,
    idempotency_key: str,
    fingerprint: str,
) -> uuid.UUID:
    reservation_id = uuid.uuid4()

    db.execute(
        sa.text(
            f"INSERT INTO {RESERVATIONS_TABLE} "
            "(id, organization_id, operation, idempotency_key, "
            " request_fingerprint, status) "
            "VALUES (:id, :org, :op, :key, :fp, 'reserved')"
        ),
        {
            "id": reservation_id,
            "org": organization_id,
            "op": RESERVATION_OPERATION,
            "key": idempotency_key,
            "fp": fingerprint,
        },
    )

    return reservation_id


def _settle_reservation(
    db: Session,
    *,
    reservation_id: uuid.UUID,
    status: str,
) -> None:
    db.execute(
        sa.text(
            f"UPDATE {RESERVATIONS_TABLE} SET status = :status "
            "WHERE id = :id"
        ),
        {"status": status, "id": reservation_id},
    )


# ---------------------------------------------------------------
# Audit
# ---------------------------------------------------------------


def _audit(
    db: Session,
    *,
    organization_id: uuid.UUID,
    event_type: str,
    outcome: str,
    actor_type: str,
    actor_id: str | None,
    refund_id: uuid.UUID | None,
    order_id: uuid.UUID | None,
    event_metadata: dict,
) -> None:
    """Record one refund event.

    The metadata deliberately carries no provider reference, no
    key identifier and no payer detail. It carries the amount,
    which is the one number a merchant disputing a refund needs,
    and the reason code, which is a closed vocabulary.
    """

    payment_audit.record_event(
        db,
        organization_id=organization_id,
        event_type=event_type,
        subject_type=audit_vocab.SUBJECT_PAYMENT_REFUND,
        subject_id=refund_id,
        related_order_id=order_id,
        actor_type=actor_type,
        actor_id=actor_id,
        outcome=outcome,
        event_metadata=event_metadata,
    )


# ---------------------------------------------------------------
# The entry point
# ---------------------------------------------------------------


def _receipt(row: dict, *, captured: int, reserved: int,
             replayed: bool) -> RefundReceipt:
    return RefundReceipt(
        refund_id=row["id"],
        attempt_id=row["attempt_id"],
        order_id=row["order_id"],
        status=row["status"],
        amount_minor_units=row["amount_minor_units"],
        currency=row["currency"],
        provider_refund_id=row["provider_refund_id"],
        failure_code=row["failure_code"],
        refunded_minor_units=reserved,
        refundable_minor_units=refundable_balance(
            captured_minor_units=captured,
            refunded_minor_units=reserved,
        ),
        posture=derive_refund_posture(
            captured_minor_units=captured,
            refunded_minor_units=reserved,
        ),
        created_at=row["created_at"],
        completed_at=row["completed_at"],
        replayed=replayed,
    )


def _record_refund_outcome(
    db: Session,
    *,
    organization_id: uuid.UUID,
    attempt: dict,
    reservation_id: uuid.UUID,
    idempotency_key: str,
    amount_minor_units: int,
    currency: str,
    reason: str,
    channel: str,
    actor_type: str,
    actor_id: str | None,
    requester: dict,
    outcome,
    pending_reconciliation_delta: int = 0,
) -> RefundReceipt:
    """Phase 3: record. Commits.

    Shared by a fresh request's first call and by a same-key
    retry of a reservation stuck at ``requires_reconciliation``.
    The two differ only in how ``outcome`` was obtained -- a fresh
    ``create_refund`` versus a retry's plain ``reconcile_refund``
    read -- and in whether resolving it also clears the stuck
    count a retry is closing out.

    ``outcome`` is ``None`` only for a definite refusal the
    provider gave no object for: a retry never calls this helper
    with ``outcome=None``, because an inconclusive retry raises
    :class:`RefundUnresolved` before it ever reaches here.
    """

    attempt_id = attempt["id"]
    refund_id = uuid.uuid4()

    if outcome is None:
        status = RefundState.FAILED.value
        provider_refund_id = None
        failure_code = "provider_declined"
    else:
        status = outcome.state.value
        provider_refund_id = outcome.provider_refund_id
        failure_code = (
            "provider_declined"
            if outcome.state is RefundState.FAILED
            else None
        )

    settled = status != RefundState.PENDING.value

    db.execute(
        refund_insert_statement(
            {
                "id": refund_id,
                "organization_id": organization_id,
                "attempt_id": attempt_id,
                "order_id": attempt["order_id"],
                "amount_minor_units": amount_minor_units,
                "currency": currency,
                "status": status,
                "provider_code": attempt["provider_code"],
                "provider_refund_id": provider_refund_id,
                "idempotency_key": idempotency_key,
                "reason": reason,
                "requested_via": channel,
                "requested_by_user_id": requester.get(
                    "requested_by_user_id"
                ),
                "requested_by_key_identifier": requester.get(
                    "requested_by_key_identifier"
                ),
                "created_at": sa.func.now(),
                # A settled refund arrives settled. See the
                # migration's INSERT_COLUMNS comment: the
                # completion CHECK is per statement.
                "completed_at": (
                    sa.func.now() if settled else None
                ),
                "failure_code": failure_code,
            }
        )
    )

    if status == RefundState.FAILED.value:
        _release_balance(
            db,
            organization_id=organization_id,
            attempt_id=attempt_id,
            amount_minor_units=amount_minor_units,
        )

    _settle_reservation(
        db,
        reservation_id=reservation_id,
        status="completed"
        if status != RefundState.FAILED.value
        else "failed",
    )

    if pending_reconciliation_delta:
        _adjust_pending_reconciliation(
            db,
            organization_id=organization_id,
            attempt_id=attempt_id,
            delta=pending_reconciliation_delta,
        )

    _audit(
        db,
        organization_id=organization_id,
        event_type=(
            audit_vocab.REFUND_FAILED
            if status == RefundState.FAILED.value
            else audit_vocab.REFUND_SUCCEEDED
        ),
        outcome=(
            "failed"
            if status == RefundState.FAILED.value
            else "succeeded"
        ),
        actor_type=actor_type,
        actor_id=actor_id,
        refund_id=refund_id,
        order_id=attempt["order_id"],
        event_metadata={
            "amount_minor_units": amount_minor_units,
            "currency": currency,
            "refund_status": status,
        },
    )

    # Read the receipt BEFORE committing. `bind_tenant` is
    # declared "for this transaction", so a commit ends the
    # tenant context and a read after it is a read with no tenant
    # bound -- which row-level security correctly answers with
    # nothing. Reading here is also one fewer round trip.
    row = read_refund(
        db,
        organization_id=organization_id,
        refund_id=refund_id,
    )

    reserved = _load_attempt(
        db,
        organization_id=organization_id,
        attempt_id=attempt_id,
    )["refunded_minor_units"]

    db.commit()

    metrics.REFUNDS.increment(path=channel, outcome=status)

    log_event(
        logger,
        "refund.recorded",
        refund_channel=channel,
        refund_status=status,
    )

    return _receipt(
        row,
        captured=attempt["amount_minor_units"],
        reserved=reserved,
        replayed=False,
    )


def request_refund(
    db: Session,
    *,
    principal,
    organization_id: uuid.UUID,
    attempt_id: uuid.UUID,
    amount_minor_units: int,
    currency: str,
    reason: str,
    idempotency_key: str,
) -> RefundReceipt:
    """Refund some or all of a captured payment.

    **This function commits.** See the module docstring for why,
    and for the four mechanisms that prevent a double refund. The
    caller must pass a session with no pending work and must
    still roll back on an exception, because an exception can
    arrive with the reservation already committed.
    """

    _require_enabled()

    attempt_id = _validate_uuid(attempt_id, "attempt")

    if (
        isinstance(amount_minor_units, bool)
        or not isinstance(amount_minor_units, int)
    ):
        raise TypeError("amount_minor_units must be an int")

    if type(currency) is not str or type(reason) is not str:
        raise TypeError("currency and reason must be strings")

    if type(idempotency_key) is not str:
        raise TypeError("idempotency_key must be a string")

    if db.new or db.dirty or db.deleted:
        # A caller holding unflushed work would have it
        # committed by phase one as a side effect.
        raise RefundConflict("dirty_session")

    organization_id = _validate_uuid(
        organization_id, "organization"
    )

    actor_type, actor_id, channel, requester = _actor(principal)

    # --------------------------------------------- authorize
    try:
        authorize_principal(
            db,
            principal=principal,
            organization_id=organization_id,
            permission=REFUND_PERMISSION,
        )
    except Exception:
        metrics.REFUNDS.increment(
            path=channel, outcome="denied"
        )
        raise

    bind_tenant(db, organization_id)

    # ------------------------------------------------ rate limit
    # Phase 7G.18, gap G29. Here, and not later, because
    # everything after this point either reserves balance or
    # asks a provider to move money. A throttled request reaches
    # neither.
    #
    # After `bind_tenant`, because the limiter's own rows are
    # under the tenant policy and its WITH CHECK requires a
    # bound tenant -- and because a limiter keyed on an
    # unverified organization would let a caller burn a known
    # merchant's quota.
    try:
        enforce_refund_rate_limits(
            db,
            organization_id=organization_id,
            actor_subject=actor_id,
            attempt_id=attempt_id,
        )

    except RefundRateLimited:
        metrics.REFUNDS.increment(
            path=channel, outcome="rate_limited"
        )
        raise

    except RefundThrottleUnavailable:
        metrics.REFUNDS.increment(
            path=channel, outcome="unavailable"
        )
        # Fail closed. An unmetered money-moving endpoint during
        # a database incident is worse than a refused refund.
        # Reported as the existing `unavailable` code so no new
        # failure shape reaches merchants.
        raise RefundsUnavailable(
            "Refunds are not available"
        ) from None

    # `enforce_refund_rate_limits` COMMITS, which ended the
    # transaction `bind_tenant` was scoped to. Re-bind, or every
    # read below runs with no tenant bound and row-level
    # security correctly answers nothing. Phase 3 re-binds after
    # its own commit for exactly the same reason.
    bind_tenant(db, organization_id)

    # Resolved here, not passed in. `read_provider_account` is
    # under the tenant policy and fails closed without a bound
    # tenant, so resolution has to happen after the bind -- which
    # is a binding order no caller should have to get right. The
    # adapter object is then used in phase two, outside any
    # transaction. `initiate_provider_payment` takes no provider
    # parameter for the same reason.
    try:
        provider = resolve_payment_provider(
            db,
            organization_id=organization_id,
        )
    except ProviderNotActivated:
        metrics.REFUNDS.increment(
            path=channel, outcome="unavailable"
        )
        # Deliberately the same exception a disabled feature
        # raises: whether this tenant has an activated provider
        # is not something a refusal should confirm.
        raise RefundsUnavailable(
            "Refunds are not available"
        ) from None

    fingerprint = _fingerprint(
        attempt_id=attempt_id,
        amount_minor_units=amount_minor_units,
        currency=currency,
        reason=reason,
    )

    # ------------------------------------------------ replay
    existing = _load_refund_by_key(
        db,
        organization_id=organization_id,
        idempotency_key=idempotency_key,
    )

    if existing is not None:
        attempt = _load_attempt(
            db,
            organization_id=organization_id,
            attempt_id=existing["attempt_id"],
        )

        if (
            existing["attempt_id"] != attempt_id
            or existing["amount_minor_units"]
            != amount_minor_units
            or existing["currency"] != currency
            or existing["reason"] != reason
        ):
            # Same key, different request. Returning the first
            # refund here would silently answer a question
            # nobody asked.
            metrics.REFUNDS.increment(
                path=channel, outcome="conflict"
            )
            raise RefundConflict("idempotency_key_reused")

        metrics.REFUNDS.increment(
            path=channel, outcome="replayed"
        )

        log_event(
            logger,
            "refund.replayed",
            refund_channel=channel,
            refund_status=existing["status"],
        )

        return _receipt(
            dict(existing),
            captured=attempt["amount_minor_units"],
            reserved=attempt["refunded_minor_units"],
            replayed=True,
        )

    # =========================================================
    # Phase 1: reserve. Commits.
    # =========================================================
    attempt = _load_attempt(
        db,
        organization_id=organization_id,
        attempt_id=attempt_id,
    )

    if attempt is None:
        # Indistinguishable from another tenant's attempt, on
        # purpose: a refusal must not confirm that an id exists.
        metrics.REFUNDS.increment(
            path=channel, outcome="refused"
        )
        # The policy's own vocabulary, so the HTTP layer has one
        # set of codes to publish, and so that "no such attempt"
        # and "that attempt is not refundable" are the same
        # answer -- a refusal must not confirm an id exists.
        raise RefundRefused(
            RefundRefusal.ATTEMPT_NOT_REFUNDABLE
        )

    held = _reservation(
        db,
        organization_id=organization_id,
        idempotency_key=idempotency_key,
    )

    if held is not None:
        if held["status"] != "requires_reconciliation":
            # A reservation mid-flight right now: an earlier
            # request holding this exact key has not yet reached
            # phase three at all. Refuse; it is not this
            # request's place to guess what it will record.
            metrics.REFUNDS.increment(
                path=channel, outcome="conflict"
            )
            raise RefundConflict("refund_in_progress")

        if held["request_fingerprint"] != fingerprint:
            # Same key, a different request. A retry's safety
            # rests entirely on the fingerprint matching: without
            # this, a caller could "retry" its way into resolving
            # someone else's stuck reservation with its own
            # amount and reason.
            metrics.REFUNDS.increment(
                path=channel, outcome="conflict"
            )
            raise RefundConflict("idempotency_key_reused")

        # Phase 7G.23, gap G31's remaining half. The module
        # docstring has said since Phase 7G.17 that a retry calls
        # `reconcile_refund`, never `create_refund`, again -- but
        # until this phase nothing ever reached that retry: a
        # second request carrying the same key was refused right
        # here, before it got the chance. A reservation that
        # reaches `requires_reconciliation` had no path back from
        # that point at all. This is that path, and the only one:
        # a read, never a second call that could move money twice.
        command = CreateRefundCommand(
            organization_id=organization_id,
            provider_payment_id=attempt["provider_payment_id"],
            amount=Money(
                minor_units=amount_minor_units,
                currency=currency,
            ),
            idempotency_key=idempotency_key,
        )

        try:
            retry_outcome = provider.reconcile_refund(command)
        except ProviderError:
            retry_outcome = None

        if retry_outcome is None:
            metrics.REFUNDS.increment(
                path=channel, outcome="unresolved"
            )
            log_event(
                logger,
                "refund.unresolved",
                refund_channel=channel,
            )
            raise RefundUnresolved(
                "The refund outcome is still unknown"
            )

        return _record_refund_outcome(
            db,
            organization_id=organization_id,
            attempt=attempt,
            reservation_id=held["id"],
            idempotency_key=idempotency_key,
            amount_minor_units=amount_minor_units,
            currency=currency,
            reason=reason,
            channel=channel,
            actor_type=actor_type,
            actor_id=actor_id,
            requester=requester,
            outcome=retry_outcome,
            pending_reconciliation_delta=-1,
        )

    snapshot = AttemptRefundSnapshot(
        attempt_id=attempt["id"],
        organization_id=attempt["organization_id"],
        state=PaymentState(attempt["status"]),
        amount_minor_units=attempt["amount_minor_units"],
        currency=attempt["currency"],
        refunded_minor_units=attempt["refunded_minor_units"],
        refund_count=_refund_count(
            db,
            organization_id=organization_id,
            attempt_id=attempt_id,
        ),
    )

    try:
        # The reason first: it is a request-shape problem, and
        # it is checked here rather than at the INSERT because
        # the INSERT happens in phase three -- after the
        # reservation has committed and after the provider has
        # been called. Before Phase 7G.17A a free-text reason
        # reserved balance, moved money at the provider, wrote
        # no ledger row, and surfaced as 503 `unavailable`.
        validate_refund_reason(reason)

        plan = plan_refund(
            attempt=snapshot,
            amount_minor_units=amount_minor_units,
            currency=currency,
        )
    except RefundRefused:
        metrics.REFUNDS.increment(
            path=channel, outcome="refused"
        )

        _audit(
            db,
            organization_id=organization_id,
            event_type=audit_vocab.REFUND_DENIED,
            outcome="denied",
            actor_type=actor_type,
            actor_id=actor_id,
            refund_id=None,
            order_id=attempt["order_id"],
            event_metadata={
                "requested_minor_units": amount_minor_units,
                "reason_code": reason,
            },
        )

        # Count the refusal against the probing bucket, in the
        # same transaction as the audit event so the two cannot
        # disagree. Phase 7G.18: a caller discovering which
        # payments exist by guessing produces refusals and
        # nothing else, which is a shape legitimate traffic does
        # not have.
        record_refund_denial(
            db, organization_id=organization_id
        )

        db.commit()
        raise

    reservation_id = _open_reservation(
        db,
        organization_id=organization_id,
        idempotency_key=idempotency_key,
        fingerprint=fingerprint,
    )

    if not _reserve_balance(
        db,
        organization_id=organization_id,
        attempt_id=attempt_id,
        expected_before=plan.refunded_before,
        new_total=plan.refunded_after,
    ):
        db.rollback()
        metrics.REFUNDS.increment(
            path=channel, outcome="conflict"
        )
        raise RefundConflict("refund_balance_moved")

    _audit(
        db,
        organization_id=organization_id,
        event_type=audit_vocab.REFUND_REQUESTED,
        outcome="succeeded",
        actor_type=actor_type,
        actor_id=actor_id,
        refund_id=None,
        order_id=attempt["order_id"],
        event_metadata={
            "amount_minor_units": plan.amount_minor_units,
            "currency": plan.currency,
            "reason_code": reason,
            "channel": channel,
        },
    )

    db.commit()

    # =========================================================
    # Phase 2: the call. No transaction.
    # =========================================================
    command = CreateRefundCommand(
        organization_id=organization_id,
        provider_payment_id=attempt["provider_payment_id"],
        amount=Money(
            minor_units=plan.amount_minor_units,
            currency=plan.currency,
        ),
        idempotency_key=idempotency_key,
    )

    outcome = None
    definite_refusal = False

    try:
        outcome = provider.create_refund(command)

    except ProviderError as error:
        decision = choose_provider_recovery(
            ProviderOperation.CREATE_REFUND,
            error,
        )

        if decision.action is RecoveryAction.REJECT:
            # A definite refusal -- but the simulator stores a
            # refund before refusing in some scenarios, so ask
            # rather than assume.
            definite_refusal = True
            outcome = provider.reconcile_refund(command)
        else:
            # Ambiguous. Read, never re-call.
            outcome = provider.reconcile_refund(command)

    # =========================================================
    # Phase 3: record. Commits.
    # =========================================================
    bind_tenant(db, organization_id)

    if outcome is None and not definite_refusal:
        # The provider's answer is unknown. Keep the reserved
        # balance and stop.
        _settle_reservation(
            db,
            reservation_id=reservation_id,
            status="requires_reconciliation",
        )
        _adjust_pending_reconciliation(
            db,
            organization_id=organization_id,
            attempt_id=attempt_id,
            delta=1,
        )
        db.commit()

        metrics.REFUNDS.increment(
            path=channel, outcome="unresolved"
        )

        log_event(
            logger,
            "refund.unresolved",
            refund_channel=channel,
        )

        raise RefundUnresolved(
            "The refund outcome is unknown"
        )

    return _record_refund_outcome(
        db,
        organization_id=organization_id,
        attempt=attempt,
        reservation_id=reservation_id,
        idempotency_key=idempotency_key,
        amount_minor_units=plan.amount_minor_units,
        currency=plan.currency,
        reason=reason,
        channel=channel,
        actor_type=actor_type,
        actor_id=actor_id,
        requester=requester,
        outcome=outcome,
    )


def settle_refund(
    db: Session,
    *,
    organization_id: uuid.UUID,
    refund_id: uuid.UUID,
    reported: RefundState,
) -> str:
    """Apply a later provider verdict to a pending refund.

    Does **not** commit; the caller owns the transaction, as
    every other payment service here does. This one is not
    initiation-shaped because it makes no provider call.

    Returns the outcome as the policy named it, so a caller can
    tell "applied" from "this was already settled".

    The reserved balance is released when a pending refund turns
    out to have failed, which is the other half of the
    reservation this module takes in phase one.
    """

    _validate_uuid(organization_id, "organization")
    _validate_uuid(refund_id, "refund")

    bind_tenant(db, organization_id)

    row = read_refund(
        db,
        organization_id=organization_id,
        refund_id=refund_id,
    )

    if row is None:
        raise RefundConflict("refund_not_found")

    decision = plan_refund_transition(
        current=RefundState(row["status"]),
        reported=reported,
    )

    if not decision.changes_state:
        return decision.outcome.value

    # A refund may not claim success without a reference, and
    # the reference is never writable, so a pending refund that
    # never received one cannot be settled as succeeded.
    if (
        decision.to_state is RefundState.SUCCEEDED
        and row["provider_refund_id"] is None
    ):
        raise RefundConflict("refund_has_no_reference")

    db.execute(
        sa.text(
            f"UPDATE {REFUNDS_TABLE} "
            "SET status = :status, completed_at = now(), "
            "    failure_code = :code "
            "WHERE organization_id = :org AND id = :id "
            "AND status = 'pending'"
        ),
        {
            "status": decision.to_state.value,
            "code": (
                "provider_declined"
                if decision.to_state is RefundState.FAILED
                else None
            ),
            "org": organization_id,
            "id": refund_id,
        },
    )

    if decision.to_state is RefundState.FAILED:
        _release_balance(
            db,
            organization_id=organization_id,
            attempt_id=row["attempt_id"],
            amount_minor_units=row["amount_minor_units"],
        )

    _audit(
        db,
        organization_id=organization_id,
        event_type=(
            audit_vocab.REFUND_FAILED
            if decision.to_state is RefundState.FAILED
            else audit_vocab.REFUND_SUCCEEDED
        ),
        outcome=(
            "failed"
            if decision.to_state is RefundState.FAILED
            else "succeeded"
        ),
        actor_type=audit_vocab.ACTOR_PROVIDER,
        actor_id=None,
        refund_id=refund_id,
        order_id=row["order_id"],
        event_metadata={
            "amount_minor_units": row["amount_minor_units"],
            "currency": row["currency"],
            "refund_status": decision.to_state.value,
        },
    )

    return decision.outcome.value
