"""The login limiters' counter store.

Phase 7G.10. Both limiters read and append here instead of
querying ``payflow.audit_events``, which is append-only and
unreadable by the runtime role and therefore refused every
throttle query with SQLSTATE 42501 (Phase 7G.9).

Two properties of this module are privilege requirements, not
style choices, and both are pinned by tests.

**The count must name no column.** ``payflow_runtime`` holds
``SELECT`` on ``scope``, ``fingerprint`` and ``occurred_at``, and
nothing on ``id``. ``count(*)`` names no column and is permitted;
``count(id)`` would be refused. So this module counts with a bare
``func.count()`` and never over a column.

**The append must be a Core INSERT with no RETURNING.** Both ORM
paths are refused, for different reasons:

    a client-side ``default=uuid4`` sends ``id`` in the column
    list, and ``INSERT (id)`` is not granted;

    a server default alone makes SQLAlchemy add ``RETURNING id``,
    and ``SELECT (id)`` is not granted.

So ``db.add()`` cannot be used for this table. Measured in the
Phase 7G.9 prototype, re-measured by the live privilege suite.

The caller owns the transaction. Nothing here commits, and
nothing here takes the advisory lock: the limiters do that, so
the lock ordering stays visible at the call site.
"""

from datetime import datetime

from sqlalchemy import func, insert, select
from sqlalchemy.orm import Session

from app.models.source_throttle import (
    IDENTIFIER_SCOPE,
    SCOPES,
    SOURCE_SCOPE,
    SourceThrottleAttempt,
)


__all__ = [
    "IDENTIFIER_SCOPE",
    "SOURCE_SCOPE",
    "count_statement",
    "insert_statement",
    "count_recent_attempts",
    "record_attempt",
]


# The Core table, not the mapped class. Using the Table keeps the
# unit of work out of the picture entirely, so no flush can turn
# an append into an ORM insert with RETURNING.
TABLE = SourceThrottleAttempt.__table__

# Exactly the columns the runtime role may write.
INSERT_COLUMNS = ("scope", "fingerprint")

# Exactly the columns the window count may name. `occurred_at` is
# compared, `scope` and `fingerprint` are matched; none is
# projected, but PostgreSQL requires SELECT on a predicate column
# just the same.
SELECT_COLUMNS = ("scope", "fingerprint", "occurred_at")

# The fingerprint CHECK admits exactly 32 lowercase hex
# characters. Matched here as well as in the database, so a bad
# subject is a ValueError in the caller's own stack rather than a
# constraint violation surfacing from inside a limiter on a
# payment path.
FINGERPRINT_CHARS = 32


def _validate(scope: str, fingerprint: str) -> None:
    """Refuse a scope or fingerprint this table cannot hold.

    Added in Phase 7G.19, when this table stopped being
    login-only. Validated against THIS table's tuple, not the
    union of every scope the system declares: a tenant-scoped
    scope such as `refund_org` is a legitimate rate-limit scope
    and an illegitimate row here, because a row in this table
    names no tenant. The store is where that distinction is
    enforced, which is what keeps the two tables from blurring
    into one.
    """

    if scope not in SCOPES:
        raise ValueError(
            f"Scope {scope!r} is not a tenant-less throttle scope"
        )

    if type(fingerprint) is not str:
        raise TypeError("fingerprint must be a string")

    if len(fingerprint) != FINGERPRINT_CHARS or any(
        character not in "0123456789abcdef"
        for character in fingerprint
    ):
        # The VALUE is never included in the message: it is a
        # keyed digest of a client address, and an exception
        # string can reach a log.
        raise ValueError(
            "fingerprint must be 32 lowercase hex characters"
        )


def count_statement(*, scope: str, fingerprint: str, cutoff: datetime):
    """Render the window count.

    ``func.count()`` with no argument renders ``count(*)``, which
    names no column. This is required: the role holds no
    privilege on ``id``.
    """

    return (
        select(func.count())
        .select_from(TABLE)
        .where(
            TABLE.c.scope == scope,
            TABLE.c.fingerprint == fingerprint,
            TABLE.c.occurred_at >= cutoff,
        )
    )


def insert_statement(*, scope: str, fingerprint: str):
    """Render the append.

    A Core insert naming only ``scope`` and ``fingerprint``.
    ``id`` and ``occurred_at`` are left to their server defaults,
    which is what makes a counter row un-backdatable by the
    caller.

    ``.inline()`` is load-bearing, not decoration. Without it
    SQLAlchemy appends ``RETURNING payflow.
    source_throttle_attempts.id`` to fetch the server-generated
    primary key, which this role has no ``SELECT`` privilege on,
    so every append would be refused with SQLSTATE 42501 — the
    same class of failure this whole phase exists to remove.
    ``.inline()`` suppresses that implicit returning, because the
    limiter never needs the generated id.
    """

    return (
        insert(TABLE)
        .values(
            scope=scope,
            fingerprint=fingerprint,
        )
        .inline()
    )


def count_recent_attempts(
    db: Session,
    *,
    scope: str,
    fingerprint: str,
    cutoff: datetime,
) -> int:
    """Count attempts in one bucket since ``cutoff``.

    The caller must already hold the bucket's advisory lock, or
    two concurrent requests could each observe a count below the
    threshold and both append.
    """

    _validate(scope, fingerprint)

    return db.scalar(
        count_statement(
            scope=scope,
            fingerprint=fingerprint,
            cutoff=cutoff,
        )
    )


def record_attempt(
    db: Session,
    *,
    scope: str,
    fingerprint: str,
) -> None:
    """Append one counted attempt to one bucket."""

    _validate(scope, fingerprint)

    db.execute(
        insert_statement(scope=scope, fingerprint=fingerprint)
    )
