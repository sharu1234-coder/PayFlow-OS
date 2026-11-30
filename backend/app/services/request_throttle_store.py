"""The refund limiter's counter store.

Phase 7G.18.

Two properties of this module are privilege requirements, not
style choices, and both are pinned by tests. They are the same
two the login throttle store records, for the same reasons.

**The count must name no column.** ``payflow_runtime`` holds
``SELECT`` on ``organization_id``, ``scope``, ``subject`` and
``occurred_at``, and nothing on ``id``. ``count(*)`` names no
column and is permitted; ``count(id)`` would be refused. So this
module counts with a bare ``func.count()`` and never over a
column.

``min(occurred_at)`` is projected alongside it, and that is
allowed because ``occurred_at`` is granted. It is what makes a
truthful ``Retry-After`` possible: in a sliding window, capacity
returns when the oldest counted row ages out, so the limiter has
to know how old that row is.

**The append must be a Core INSERT with no RETURNING.** Both ORM
paths are refused, for different reasons: a client-side
``default=uuid4`` sends ``id`` in the column list and
``INSERT (id)`` is not granted, while a server default alone
makes SQLAlchemy add ``RETURNING id`` and ``SELECT (id)`` is not
granted. So ``db.add()`` cannot be used for this table.

The caller owns the transaction. Nothing here commits, and
nothing here takes the advisory lock: the limiter does both, so
the lock ordering stays visible at the call site.
"""

from __future__ import annotations

import uuid

from datetime import datetime

from sqlalchemy import func, insert, select
from sqlalchemy.orm import Session

from app.models.request_throttle import (
    SCOPES,
    RequestThrottleAttempt,
)
from app.payments.refund_rate_policy import MAX_SUBJECT_CHARS


__all__ = [
    "INSERT_COLUMNS",
    "SELECT_COLUMNS",
    "count_statement",
    "insert_statement",
    "observe_bucket",
    "record_attempt",
]


# The Core table, not the mapped class. Using the Table keeps the
# unit of work out of the picture entirely, so no flush can turn
# an append into an ORM insert with RETURNING.
TABLE = RequestThrottleAttempt.__table__

#: Exactly the columns the runtime role may write.
INSERT_COLUMNS = ("organization_id", "scope", "subject")

#: Exactly the columns the window query may name.
SELECT_COLUMNS = (
    "organization_id",
    "scope",
    "subject",
    "occurred_at",
)


def _validate(organization_id, scope, subject) -> None:
    if not isinstance(organization_id, uuid.UUID):
        raise TypeError("organization_id must be a UUID")

    # Validated against THIS table's tuple, not the union. A
    # tenant-less scope such as `checkout_source` is a legitimate
    # rate-limit scope and an illegitimate row here, because this
    # table's organization_id is NOT NULL and under the tenant
    # policy. The store is where that distinction is enforced.
    if scope not in SCOPES:
        raise ValueError(
            f"Scope {scope!r} is not a tenant-scoped throttle scope"
        )

    if type(subject) is not str or not subject:
        raise ValueError("subject must be a non-empty string")

    if len(subject) > MAX_SUBJECT_CHARS:
        raise ValueError("subject is too long")


def count_statement(
    *,
    organization_id: uuid.UUID,
    scope: str,
    subject: str,
    cutoff: datetime,
):
    """Render the window query.

    ``func.count()`` with no argument renders ``count(*)``, which
    names no column. This is required: the role holds no
    privilege on ``id``.

    The ``organization_id`` predicate is stated here as well as
    being added by the tenant policy. Not redundant: the policy
    is the security boundary and this is the index's leading
    column, so stating it is what makes the count an index scan
    rather than a filter over the tenant's whole history.
    """

    _validate(organization_id, scope, subject)

    return select(
        func.count(),
        func.min(TABLE.c.occurred_at),
    ).where(
        TABLE.c.organization_id == organization_id,
        TABLE.c.scope == scope,
        TABLE.c.subject == subject,
        TABLE.c.occurred_at >= cutoff,
    )


def insert_statement(
    *,
    organization_id: uuid.UUID,
    scope: str,
    subject: str,
):
    """Render the append.

    Core ``INSERT`` naming exactly the three granted columns.
    ``id`` and ``occurred_at`` are left to their server defaults,
    which is what stops a request being backdated out of its
    window.

    ``.inline()`` is load-bearing, not decoration. Without it
    SQLAlchemy appends ``RETURNING payflow.
    request_throttle_attempts.id`` to fetch the server-generated
    primary key, which this role has no ``SELECT`` privilege on,
    so every append is refused with SQLSTATE 42501 -- and because
    the limiter fails closed, every refund would then answer 503.

    This was not a hypothetical. The first version of this module
    omitted ``.inline()``, the limiter refused every request, and
    the 503 was indistinguishable from a real outage. The login
    throttle store carries the same call with the same note for
    the same reason; a design can record a trap and still fall
    into it.
    """

    _validate(organization_id, scope, subject)

    return (
        insert(TABLE)
        .values(
            organization_id=organization_id,
            scope=scope,
            subject=subject,
        )
        .inline()
    )


def observe_bucket(
    db: Session,
    *,
    organization_id: uuid.UUID,
    scope: str,
    subject: str,
    cutoff: datetime,
) -> tuple[int, datetime | None]:
    """Count the window and find its oldest row.

    Returns ``(count, oldest_occurred_at)``. The timestamp is
    ``None`` when the window is empty.
    """

    count, oldest = db.execute(
        count_statement(
            organization_id=organization_id,
            scope=scope,
            subject=subject,
            cutoff=cutoff,
        )
    ).one()

    return int(count), oldest


def record_attempt(
    db: Session,
    *,
    organization_id: uuid.UUID,
    scope: str,
    subject: str,
) -> None:
    """Append one counted request. Does not commit."""

    db.execute(
        insert_statement(
            organization_id=organization_id,
            scope=scope,
            subject=subject,
        )
    )
