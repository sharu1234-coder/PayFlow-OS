"""Recording and reading the payment audit trail.

Phase 7G.11.

Two properties are load-bearing and each is pinned by a test.

**A mandatory audit write is not best-effort.** ``record_event``
emits a plain ``INSERT`` with no exception handling, inside the
caller's transaction. If the write fails, the exception
propagates, the caller's transaction aborts, and the business
operation it was recording does not happen. That is the point:
an order whose creation was not recorded must not exist. Nothing
in this module swallows a database error.

**A read is authorized, not merely filtered.** ``list_events``
resolves the actor's access to the organization through the same
``get_accessible_organization`` query the payment services use,
and only then filters by that organization. A caller cannot pass
an organization identifier it has no membership in and receive
rows, and cannot pass one tenant's identifier while holding a
membership in another.

Row-level security is not in place (Phase 7G.7 gap **G10**), so
tenant isolation here is enforced by this service rather than by
the database. That is the same model the rest of the application
uses, and it is why the cross-tenant tests in
``tests/test_payment_audit_postgres.py`` exercise the service
rather than the table.

As with the other service modules, the caller owns the
transaction. Nothing here commits.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from sqlalchemy import insert, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core import metrics
from app.core.observability import current_correlation_id, log_event
from app.core.tenant_context import require_tenant
from app.models.payment_audit import (
    ACTOR_TYPES,
    EVENT_TYPES,
    OUTCOMES,
    SUBJECT_TYPES,
    PaymentAuditEvent,
)
from app.services.audit_integrity import (
    UnsafeAuditPayload,
    validate_audit_payload,
)
from app.services.organization_access import (
    get_accessible_organization,
)


__all__ = [
    "AuditEventRejected",
    "PaymentAuditAccessDenied",
    "READ_COLUMNS",
    "RecordedAuditEvent",
    "INGESTOR_INSERT_COLUMNS",
    "blind_insert_statement",
    "insert_statement",
    "list_events",
    "record_event",
    "record_blind_deduplicated_event",
    "record_deduplicated_event",
]


logger = logging.getLogger("payflow.payment_audit")

TABLE = PaymentAuditEvent.__table__

# Exactly the columns the migration grants SELECT on. Projecting
# a column tuple rather than the ORM entity is deliberate: an
# entity select reads every mapped column, which would include
# `dedupe_key`, and that column is withheld from the read grant.
READ_COLUMNS = (
    TABLE.c.id,
    TABLE.c.organization_id,
    TABLE.c.event_type,
    TABLE.c.subject_type,
    TABLE.c.subject_id,
    TABLE.c.related_order_id,
    TABLE.c.actor_type,
    TABLE.c.actor_id,
    TABLE.c.outcome,
    TABLE.c.correlation_id,
    TABLE.c.event_metadata,
    TABLE.c.occurred_at,
)

READ_COLUMN_NAMES = tuple(column.key for column in READ_COLUMNS)

# Exactly the columns a write-only caller names, and nothing
# else. PostgreSQL checks INSERT privilege per named column, so a
# statement that names a column it does not hold is refused with
# 42501 even when the value it supplies is NULL. That is why this
# path cannot reuse `_values`: that builder always names
# `related_order_id`, which a webhook event never has and which
# migration d9e2a73c48f1 therefore does not grant to the
# ingest identity.
INGESTOR_INSERT_COLUMNS = (
    "organization_id",
    "event_type",
    "subject_type",
    "subject_id",
    "actor_type",
    "actor_id",
    "outcome",
    "correlation_id",
    "dedupe_key",
    "event_metadata",
)

MAX_PAGE_SIZE = 200


class AuditEventRejected(ValueError):
    """The event is not one this trail accepts."""


class PaymentAuditAccessDenied(Exception):
    """The actor may not read this organization's trail."""


class RecordedAuditEvent:
    """What a write reports back to its caller."""

    __slots__ = ("written", "deduplicated")

    def __init__(self, *, written: bool, deduplicated: bool):
        self.written = written
        self.deduplicated = deduplicated

    def __repr__(self) -> str:
        return (
            "RecordedAuditEvent("
            f"written={self.written}, "
            f"deduplicated={self.deduplicated})"
        )


def _validate(
    *,
    event_type: str,
    subject_type: str,
    actor_type: str,
    outcome: str,
    event_metadata: Any,
) -> dict:
    """Refuse an event the trail's vocabulary does not define.

    Checked in Python as well as by the database CHECK
    constraints, so a defect is caught with a readable error
    instead of a constraint violation that aborts the caller's
    whole transaction.
    """

    if event_type not in EVENT_TYPES:
        raise AuditEventRejected(
            f"Unknown audit event type: {event_type!r}"
        )

    if subject_type not in SUBJECT_TYPES:
        raise AuditEventRejected(
            f"Unknown audit subject type: {subject_type!r}"
        )

    if actor_type not in ACTOR_TYPES:
        raise AuditEventRejected(
            f"Unknown audit actor type: {actor_type!r}"
        )

    if outcome not in OUTCOMES:
        raise AuditEventRejected(
            f"Unknown audit outcome: {outcome!r}"
        )

    payload = {} if event_metadata is None else event_metadata

    # The same guard that protects audit_events payloads, reused
    # rather than reimplemented, so the two trails cannot drift
    # on what counts as a sensitive field name.
    try:
        validate_audit_payload(payload)
    except UnsafeAuditPayload:
        raise

    return payload


def _values(
    *,
    organization_id: uuid.UUID,
    event_type: str,
    subject_type: str,
    subject_id: uuid.UUID | None,
    related_order_id: uuid.UUID | None,
    actor_type: str,
    actor_id: str | None,
    outcome: str,
    event_metadata: dict,
    dedupe_key: str | None,
) -> dict:
    return {
        "organization_id": organization_id,
        "event_type": event_type,
        "subject_type": subject_type,
        "subject_id": subject_id,
        "related_order_id": related_order_id,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "outcome": outcome,
        # Joins this row to the structured log records of the
        # same request. Bound by the correlation middleware, or
        # generated for a background operation.
        "correlation_id": current_correlation_id(),
        "dedupe_key": dedupe_key,
        "event_metadata": event_metadata,
    }


def insert_statement(values: dict):
    """A Core insert naming only the granted columns.

    ``.inline()`` suppresses SQLAlchemy's implicit ``RETURNING
    id``. It is not needed here, and the same construct was a
    real defect in Phase 7G.10 on a table whose ``id`` is not
    readable; keeping the two insert paths shaped the same way
    removes the question.
    """

    return insert(TABLE).values(**values).inline()


def record_event(
    db: Session,
    *,
    organization_id: uuid.UUID,
    event_type: str,
    subject_type: str,
    outcome: str,
    actor_type: str,
    actor_id: str | None = None,
    subject_id: uuid.UUID | None = None,
    related_order_id: uuid.UUID | None = None,
    event_metadata: dict | None = None,
) -> RecordedAuditEvent:
    """Record one event. Mandatory: a failure propagates.

    Runs inside the caller's transaction, so the event and the
    operation it describes commit together or not at all.
    """

    payload = _validate(
        event_type=event_type,
        subject_type=subject_type,
        actor_type=actor_type,
        outcome=outcome,
        event_metadata=event_metadata,
    )

    values = _values(
        organization_id=organization_id,
        event_type=event_type,
        subject_type=subject_type,
        subject_id=subject_id,
        related_order_id=related_order_id,
        actor_type=actor_type,
        actor_id=actor_id,
        outcome=outcome,
        event_metadata=payload,
        dedupe_key=None,
    )

    # No try/except. If this fails the caller's transaction must
    # abort, because an unrecorded payment operation must not
    # take effect.
    db.execute(insert_statement(values))

    metrics.AUDIT_RECORDS.increment(outcome="written")

    log_event(
        logger,
        "payment_audit.recorded",
        audit_event_type=event_type,
        audit_subject_type=subject_type,
        audit_outcome=outcome,
        audit_actor_type=actor_type,
    )

    return RecordedAuditEvent(written=True, deduplicated=False)


def record_deduplicated_event(
    db: Session,
    *,
    organization_id: uuid.UUID,
    event_type: str,
    subject_type: str,
    outcome: str,
    actor_type: str,
    dedupe_key: str,
    actor_id: str | None = None,
    subject_id: uuid.UUID | None = None,
    related_order_id: uuid.UUID | None = None,
    event_metadata: dict | None = None,
) -> RecordedAuditEvent:
    """Record one event at most once per tenant and dedupe key.

    For a redelivered provider webhook: the second delivery must
    not produce a second audit row. Uses the partial unique index
    and ``ON CONFLICT DO NOTHING``, which needs no lock and no
    prior read, so two concurrent deliveries still produce
    exactly one row.
    """

    if not dedupe_key:
        raise AuditEventRejected(
            "A deduplicated event requires a dedupe key"
        )

    payload = _validate(
        event_type=event_type,
        subject_type=subject_type,
        actor_type=actor_type,
        outcome=outcome,
        event_metadata=event_metadata,
    )

    values = _values(
        organization_id=organization_id,
        event_type=event_type,
        subject_type=subject_type,
        subject_id=subject_id,
        related_order_id=related_order_id,
        actor_type=actor_type,
        actor_id=actor_id,
        outcome=outcome,
        event_metadata=payload,
        dedupe_key=dedupe_key,
    )

    # Deliberately an UNTARGETED `ON CONFLICT DO NOTHING`.
    #
    # Naming the arbiter -- `ON CONFLICT (organization_id,
    # dedupe_key) WHERE dedupe_key IS NOT NULL` -- is the more
    # precise form and was the first implementation, but it
    # references `dedupe_key` in the statement and so requires
    # `SELECT` on that column. Measured: it is refused with
    # SQLSTATE 42501. Granting the read to satisfy it would
    # widen the matrix purely to express a conflict target, and
    # would let a raw query enumerate provider event
    # identifiers out of the audit trail.
    #
    # Untargeted costs nothing in precision here because the
    # table has exactly two unique indexes: this partial one and
    # the primary key, whose value is server-generated by
    # `gen_random_uuid()`. A test pins that set, so adding a
    # third unique index becomes a deliberate edit rather than a
    # silently absorbed conflict.
    statement = (
        pg_insert(TABLE)
        .values(**values)
        .on_conflict_do_nothing()
        .returning(TABLE.c.id)
    )

    inserted = db.execute(statement).scalar_one_or_none()
    written = inserted is not None

    metrics.AUDIT_RECORDS.increment(
        outcome="written" if written else "deduplicated"
    )

    log_event(
        logger,
        "payment_audit.recorded"
        if written
        else "payment_audit.deduplicated",
        audit_event_type=event_type,
        audit_subject_type=subject_type,
        audit_outcome=outcome,
        audit_actor_type=actor_type,
    )

    return RecordedAuditEvent(
        written=written,
        deduplicated=not written,
    )


def _ingestor_values(
    *,
    organization_id: uuid.UUID,
    event_type: str,
    subject_type: str,
    subject_id: uuid.UUID | None,
    actor_type: str,
    actor_id: str | None,
    outcome: str,
    event_metadata: dict,
    dedupe_key: str,
) -> dict:
    """Values naming exactly INGESTOR_INSERT_COLUMNS.

    Deliberately not `_values`. That builder names
    `related_order_id`, and naming a column this identity does not
    hold is refused with 42501 even when the supplied value is
    NULL.
    """

    values = {
        "organization_id": organization_id,
        "event_type": event_type,
        "subject_type": subject_type,
        "subject_id": subject_id,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "outcome": outcome,
        "correlation_id": current_correlation_id(),
        "dedupe_key": dedupe_key,
        "event_metadata": event_metadata,
    }

    # The grant and the statement are derived from one tuple, so
    # they cannot drift apart.
    assert tuple(values) == INGESTOR_INSERT_COLUMNS

    return values


def blind_insert_statement(values: dict):
    """A deduplicated insert that reads nothing back.

    ``.inline()`` is load-bearing. Without it SQLAlchemy appends
    ``RETURNING payflow.payment_audit_events.id``, and PostgreSQL
    requires ``SELECT`` on every column a statement references --
    including one that appears only in ``RETURNING``. The ingest
    identity holds no ``SELECT`` on this table at all, by design,
    so the un-inlined form is refused with 42501. Measured, not
    assumed: ``tests/test_payment_audit_webhook.py`` compiles both
    forms and asserts which one carries a ``RETURNING`` clause.

    The conflict target is left unnamed for the same reason
    ``record_deduplicated_event`` leaves it unnamed: naming
    ``(organization_id, dedupe_key)`` references ``dedupe_key``,
    which no writer here can read.
    """

    return (
        pg_insert(TABLE)
        .values(**values)
        .on_conflict_do_nothing()
        .inline()
    )


def record_blind_deduplicated_event(
    db: Session,
    *,
    organization_id: uuid.UUID,
    event_type: str,
    subject_type: str,
    outcome: str,
    actor_type: str,
    dedupe_key: str,
    actor_id: str | None = None,
    subject_id: uuid.UUID | None = None,
    event_metadata: dict | None = None,
) -> None:
    """Record one event at most once, without reading anything.

    For the webhook ingest identity, which holds ``INSERT`` on ten
    columns of this table and no ``SELECT`` on any of them. It
    therefore cannot use ``record_deduplicated_event``, whose
    ``RETURNING`` clause needs a read privilege this identity must
    not have: the whole point of the Phase 7G.6E boundary is that
    the process accepting unauthenticated traffic cannot read
    stored state back out.

    Mandatory, like ``record_event``: no exception handling, inside
    the caller's transaction, so a delivery whose audit write fails
    is not recorded as accepted either.

    **Returns nothing, deliberately.** Whether the row was new or
    was absorbed by the unique index is not observable from here,
    and this function does not guess:

    - A read-back would need the ``SELECT`` this identity must not
      hold, which is the entire reason this path exists.
    - ``CursorResult.rowcount`` is not an answer either.
      SQLAlchemy leaves it undefined for an ``INSERT`` and returns
      ``-1``; measured against this very statement on PostgreSQL
      18.4, while the driver's own cursor reports 1 and 0
      correctly. An earlier draft of this function branched on
      that value and would have reported every write identically
      and wrongly. ``tests/test_payment_audit_webhook.py`` pins
      the ``-1`` so a future SQLAlchemy change is a visible test
      failure rather than a quietly revived assumption.

    Nothing needs the distinction. The uniqueness that matters is
    enforced by the partial unique index, not by this return
    value, and a caller that wants to know whether a delivery was
    a replay already has that from the inbox result.
    """

    if not dedupe_key:
        raise AuditEventRejected(
            "A deduplicated event requires a dedupe key"
        )

    payload = _validate(
        event_type=event_type,
        subject_type=subject_type,
        actor_type=actor_type,
        outcome=outcome,
        event_metadata=event_metadata,
    )

    values = _ingestor_values(
        organization_id=organization_id,
        event_type=event_type,
        subject_type=subject_type,
        subject_id=subject_id,
        actor_type=actor_type,
        actor_id=actor_id,
        outcome=outcome,
        event_metadata=payload,
        dedupe_key=dedupe_key,
    )

    db.execute(blind_insert_statement(values))

    # Its own label rather than "written" or "deduplicated",
    # because this path cannot tell which happened and must not
    # imply that it can.
    metrics.AUDIT_RECORDS.increment(outcome="write_only")

    log_event(
        logger,
        "payment_audit.write_only_recorded",
        audit_event_type=event_type,
        audit_subject_type=subject_type,
        audit_outcome=outcome,
        audit_actor_type=actor_type,
    )


def list_events(
    db: Session,
    *,
    actor_user_id: uuid.UUID,
    organization_id: uuid.UUID,
    subject_type: str | None = None,
    subject_id: uuid.UUID | None = None,
    limit: int = 50,
):
    """One tenant's audit trail, for an authorized actor.

    Authorization first, filtering second. The organization is
    resolved through the same query the payment services use,
    which requires an active membership in an active
    organization, so passing another tenant's identifier yields
    nothing but a denial.
    """

    access = get_accessible_organization(
        db,
        actor_user_id,
        organization_id,
    )

    if access is None:
        # Deliberately the same exception whether the
        # organization does not exist, is suspended, or belongs
        # to someone else: the caller learns only that it has no
        # access.
        raise PaymentAuditAccessDenied(
            "Audit trail access is not permitted"
        )

    # Resolving access is also what binds the tenant context, so
    # this cannot fail today. It is asserted anyway, because the
    # failure it guards against is silent: under row-level
    # security an unbound read returns an empty trail rather than
    # an error, and an empty audit trail is a plausible-looking
    # answer. A refactor that separated authorization from
    # binding would be caught here instead of producing one.
    require_tenant(db)

    bounded = max(1, min(int(limit), MAX_PAGE_SIZE))

    statement = (
        select(*READ_COLUMNS)
        .where(TABLE.c.organization_id == organization_id)
        .order_by(TABLE.c.occurred_at.desc(), TABLE.c.id.desc())
        .limit(bounded)
    )

    if subject_type is not None:
        statement = statement.where(
            TABLE.c.subject_type == subject_type
        )

    if subject_id is not None:
        statement = statement.where(
            TABLE.c.subject_id == subject_id
        )

    return db.execute(statement).all()
