"""Dedicated login throttle counter store.

Phase 7G.10. Closes the production-blocking defect measured in
Phase 7G.9.

Both login limiters counted rows in ``payflow.audit_events``,
filtering on ``action``, ``subject_type``, ``subject_id`` and
``created_at``. Migration ``d4f7b1e9c250`` deliberately grants
``payflow_runtime`` ``SELECT`` on ``id`` and ``created_at`` only,
making the audit log append-only and unreadable. PostgreSQL
requires ``SELECT`` on every column a query references, including
a column that appears only in ``WHERE``, so the throttle query
was refused with SQLSTATE 42501 on every login attempt and the
login endpoint returned HTTP 500 for every caller, correct
password included.

Phase 7G.9 measured that the read surface is irreducible: a
predicate-only reference needs the same grant as a projection, so
no rewriting of the query could avoid it. The remedy is therefore
to move the counter rows, not to widen the audit grant.

**This migration issues no statement against ``audit_events``.**
The reviewed grants from ``d4f7b1e9c250`` and ``c7e1054a9b20``
are untouched, and a test asserts that this file never names that
table outside of prose.

What the runtime role receives on the new table:

    SELECT (scope, fingerprint, occurred_at)
    INSERT (scope, fingerprint)

and nothing else. No ``UPDATE``, ``DELETE``, ``TRUNCATE``,
``REFERENCES`` or ``TRIGGER``, at table level or column level. So
the runtime role cannot prune attempts, cannot backdate a row out
of its window, cannot move a row between buckets and **cannot
reset a lockout**. ``id`` is granted nothing at all.

Retention is an operator action run with the migrator identity;
see ``RETENTION_STATEMENT``. Granting the runtime role ``DELETE``
would let an injection defect or a leaked runtime credential
clear its own bucket, which is the one privilege that would
defeat the limiter outright.

No role is created, altered or granted membership here. Role
provisioning stays with the operator and with
``scripts/ci_bootstrap_database.py``, so the migration chain
cannot mint an identity. No privilege-elevating function is
defined.

Revision ID: a6d1f94c73b2
Revises: b2d5c81f4a37
"""

import sqlalchemy as sa

from alembic import op
from sqlalchemy.dialects import postgresql


revision = "a6d1f94c73b2"
down_revision = "b2d5c81f4a37"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
TABLE = "login_throttle_attempts"
QUALIFIED = f"{SCHEMA}.{TABLE}"

RUNTIME_ROLE = "payflow_runtime"

BUCKET_INDEX = "ix_login_throttle_attempts_bucket"
RETENTION_INDEX = "ix_login_throttle_attempts_occurred_at"

# The window count names exactly these three columns.
SELECT_COLUMNS = ("scope", "fingerprint", "occurred_at")

# The append writes exactly these two. `occurred_at` is withheld
# so an attempt cannot be backdated; `id` is withheld so the
# caller cannot choose a primary key.
INSERT_COLUMNS = ("scope", "fingerprint")

ALL_COLUMNS = ("id", "scope", "fingerprint", "occurred_at")

WITHHELD_FROM_SELECT = tuple(
    column for column in ALL_COLUMNS if column not in SELECT_COLUMNS
)

WITHHELD_FROM_INSERT = tuple(
    column for column in ALL_COLUMNS if column not in INSERT_COLUMNS
)

# Privileges this migration must never grant to anyone.
FORBIDDEN_PRIVILEGES = (
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)

# Grantees this migration must never name.
FORBIDDEN_GRANTEES = (
    "PUBLIC",
    "payflow_webhook_verifier",
    "payflow_webhook_ingestor",
    "payflow_migrator",
)

REQUIRED_ROLE_ATTRIBUTES = (
    ("rolsuper", False),
    ("rolcreatedb", False),
    ("rolcreaterole", False),
    ("rolreplication", False),
    ("rolbypassrls", False),
    ("rolinherit", False),
    ("rolcanlogin", True),
)

SCOPES = ("login_identifier", "login_source")

FINGERPRINT_PATTERN = "^[0-9a-f]{32}$"

# Run by the operator with the migrator identity. Not granted to
# the runtime role, and deliberately not executed by this
# migration: retention is an operational schedule, not a
# schema change.
RETENTION_STATEMENT = (
    f"DELETE FROM {QUALIFIED} "
    "WHERE occurred_at < now() - interval '24 hours'"
)


class ThrottleStorePreconditionFailed(RuntimeError):
    """The operator-managed role is absent or not as expected."""


def _column_list(columns) -> str:
    return ", ".join(columns)


def check_preconditions(bind) -> None:
    """Refuse to grant unless the role is what we were told."""

    row = bind.execute(
        sa.text(
            "SELECT rolsuper, rolcreatedb, rolcreaterole, "
            "rolreplication, rolbypassrls, rolinherit, "
            "rolcanlogin "
            "FROM pg_roles WHERE rolname = :role"
        ),
        {"role": RUNTIME_ROLE},
    ).mappings().first()

    if row is None:
        raise ThrottleStorePreconditionFailed(
            f"Role {RUNTIME_ROLE} does not exist. It is "
            "operator-managed and must be created, with a "
            "securely generated password, before this migration "
            "runs. This migration does not create roles."
        )

    wrong = [
        (name, row[name], expected)
        for name, expected in REQUIRED_ROLE_ATTRIBUTES
        if row[name] is not expected
    ]

    if wrong:
        details = ", ".join(
            f"{name}={actual} (expected {expected})"
            for name, actual, expected in wrong
        )

        raise ThrottleStorePreconditionFailed(
            f"Role {RUNTIME_ROLE} has unexpected attributes: "
            f"{details}. Refusing to grant the login limiter's "
            "counter privileges to a role that is not the "
            "constrained account this migration was reviewed "
            "against."
        )

    # Memberships are checked transitively. A role that inherits
    # from, or can SET ROLE to, another role is not the isolated
    # account this grant was reviewed against.
    memberships = bind.execute(
        sa.text(
            """
            WITH RECURSIVE reachable AS (
                SELECT m.roleid, 1 AS depth
                FROM pg_auth_members m
                JOIN pg_roles r ON r.oid = m.member
                WHERE r.rolname = :role
              UNION ALL
                SELECT m.roleid, reachable.depth + 1
                FROM pg_auth_members m
                JOIN reachable ON m.member = reachable.roleid
                WHERE reachable.depth < 16
            )
            SELECT DISTINCT r.rolname
            FROM reachable
            JOIN pg_roles r ON r.oid = reachable.roleid
            ORDER BY r.rolname
            """
        ),
        {"role": RUNTIME_ROLE},
    ).scalars().all()

    if memberships:
        raise ThrottleStorePreconditionFailed(
            f"Role {RUNTIME_ROLE} is a member of "
            f"{sorted(memberships)}. Refusing to grant: a role "
            "membership is a privilege path this grant was not "
            "reviewed against."
        )

    # A role forced into read-only transactions could never use
    # the INSERT privilege, so the limiter would fail on the
    # first login rather than here.
    settings = bind.execute(
        sa.text(
            """
            SELECT unnest(s.setconfig)
            FROM pg_db_role_setting s
            JOIN pg_roles r ON r.oid = s.setrole
            WHERE r.rolname = :role
              AND (
                  s.setdatabase = 0
                  OR s.setdatabase = (
                      SELECT oid FROM pg_database
                      WHERE datname = current_database()
                  )
              )
            """
        ),
        {"role": RUNTIME_ROLE},
    ).scalars().all()

    read_only = [
        setting
        for setting in settings
        if setting.replace(" ", "").lower()
        in (
            "default_transaction_read_only=on",
            "default_transaction_read_only=true",
            "default_transaction_read_only=1",
        )
    ]

    if read_only:
        raise ThrottleStorePreconditionFailed(
            f"Role {RUNTIME_ROLE} is configured for read-only "
            "transactions, so it could never use the INSERT "
            "privilege this migration grants. Refusing rather "
            "than deferring the failure to the first login."
        )


def grant_statements() -> tuple[str, ...]:
    """Render the full statement list, in application order.

    Exposed so tests can assert the exact rendered SQL without
    executing it.
    """

    return (
        # Revoke before granting, so the result is the stated
        # matrix and not its union with whatever a database
        # happened to hold already.
        f"REVOKE ALL PRIVILEGES ON TABLE {QUALIFIED} "
        f"FROM PUBLIC, {RUNTIME_ROLE}",
        f"GRANT SELECT ({_column_list(SELECT_COLUMNS)}) "
        f"ON TABLE {QUALIFIED} TO {RUNTIME_ROLE}",
        f"GRANT INSERT ({_column_list(INSERT_COLUMNS)}) "
        f"ON TABLE {QUALIFIED} TO {RUNTIME_ROLE}",
    )


def revoke_statements() -> tuple[str, ...]:
    """Render the downgrade revocation.

    Before this migration the table did not exist, so the
    reversal is a plain revocation followed by dropping the
    object this migration created. Nothing is restored, because
    nothing was replaced.
    """

    return (
        f"REVOKE ALL PRIVILEGES ON TABLE {QUALIFIED} "
        f"FROM PUBLIC, {RUNTIME_ROLE}",
    )


def upgrade() -> None:
    bind = op.get_bind()

    # Gate before any DDL, so a database whose role does not
    # match the reviewed specification is left untouched rather
    # than left holding a table with no usable grant.
    check_preconditions(bind)

    op.create_table(
        TABLE,
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("scope", sa.String(length=32), nullable=False),
        sa.Column(
            "fingerprint", sa.String(length=32), nullable=False
        ),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{TABLE}")),
        sa.CheckConstraint(
            "scope IN ('" + "', '".join(SCOPES) + "')",
            name=op.f(f"ck_{TABLE}_scope"),
        ),
        sa.CheckConstraint(
            f"fingerprint ~ '{FINGERPRINT_PATTERN}'",
            name=op.f(f"ck_{TABLE}_fingerprint"),
        ),
        schema=SCHEMA,
    )

    # Serves the window count as an index-only scan over at most
    # `threshold` rows.
    op.execute(
        f"CREATE INDEX {BUCKET_INDEX} ON {QUALIFIED} "
        "(scope, fingerprint, occurred_at DESC)"
    )

    # Serves only the operator's retention delete; the bucket
    # index cannot, because `scope` leads it.
    op.create_index(
        RETENTION_INDEX,
        TABLE,
        ["occurred_at"],
        unique=False,
        schema=SCHEMA,
    )

    for statement in grant_statements():
        op.execute(statement)


def downgrade() -> None:
    """Remove only what this migration created.

    Unlike ``c7e1054a9b20``, whose downgrade refuses because
    reversing it would re-open audit history to the application,
    this table holds operational state and no forensic record, so
    dropping it destroys no evidence.

    Operational warning: a downgrade discards live counter rows,
    so every active lockout is cleared the moment it runs. It is
    a maintenance-window operation.
    """

    for statement in revoke_statements():
        op.execute(statement)

    op.drop_index(RETENTION_INDEX, table_name=TABLE, schema=SCHEMA)
    op.execute(f"DROP INDEX {SCHEMA}.{BUCKET_INDEX}")
    op.drop_table(TABLE, schema=SCHEMA)
