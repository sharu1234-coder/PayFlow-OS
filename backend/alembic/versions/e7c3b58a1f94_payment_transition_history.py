"""Create immutable payment attempt transition history.

Phase 7G.5C.

Adds two things.

``uq_payment_attempts_tenant_id`` makes
``(organization_id, id)`` unique on ``payment_attempts``. The
column pair is already unique because ``id`` is the primary key,
so this adds no new restriction on the data; what it adds is a
target a tenant-qualified foreign key can reference. Without it,
any child table can only point at ``id`` alone, which makes a
cross-tenant row representable. This constraint was one of the
prerequisites recorded as missing in
``PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md``.

``payment_attempt_transitions`` records one row per state
change. It is append-only: the runtime role receives SELECT and
column-level INSERT, and no UPDATE, DELETE or TRUNCATE, so a
recorded transition cannot be altered or removed by the
application. ``id`` and ``occurred_at`` are server-generated and
are deliberately absent from the INSERT grant, so history cannot
be backdated or given a chosen identifier.

Two constraints do the real work:

* ``uq_payment_attempt_transitions_entry`` makes
  ``(organization_id, attempt_id, to_status)`` unique. An
  attempt only moves forward, so it enters any state at most
  once; the constraint makes the history table its own replay
  guard, and a duplicate notification that escapes the policy
  layer is refused by the database.

* ``ck_payment_attempt_transitions_forward`` enumerates the
  eighteen ordered pairs a transition may record. A backward
  move, a repetition, and a jump from one terminal state to
  another are all unstorable. The list is a literal here rather
  than imported from application code, because a migration must
  stay a fixed snapshot; a test asserts it still equals what
  ``app.payments.state_machine.forward_pairs`` produces, so
  drift is caught without coupling.

This migration starts no worker, opens no route, and changes no
privilege on any pre-existing table. The zero-runtime-privilege
policy on ``provider_webhook_credentials`` is untouched.
"""

import sqlalchemy as sa

from alembic import op
from sqlalchemy.dialects import postgresql


revision = "e7c3b58a1f94"
down_revision = "d4f7b1e9c250"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
RUNTIME_ROLE = "payflow_runtime"

TABLE = "payment_attempt_transitions"
ATTEMPTS_TABLE = "payment_attempts"

TENANT_UNIQUE = "uq_payment_attempts_tenant_id"

STATES = (
    "authorized",
    "cancelled",
    "created",
    "failed",
    "processing",
    "requires_action",
    "succeeded",
)

TRIGGERS = (
    "expiry_sweep",
    "merchant_cancel",
    "provider_event",
    "provider_fetch",
    "recovery",
)

REASONS = (
    "attempt_expired",
    "merchant_requested",
    "provider_declined",
    "provider_reported",
    "reconciled",
)

# The eighteen ordered pairs a transition may record, as a fixed
# snapshot. A test asserts this equals forward_pairs().
FORWARD_PAIRS = (
    ("authorized", "cancelled"),
    ("authorized", "failed"),
    ("authorized", "succeeded"),
    ("created", "authorized"),
    ("created", "cancelled"),
    ("created", "failed"),
    ("created", "processing"),
    ("created", "requires_action"),
    ("created", "succeeded"),
    ("processing", "authorized"),
    ("processing", "cancelled"),
    ("processing", "failed"),
    ("processing", "succeeded"),
    ("requires_action", "authorized"),
    ("requires_action", "cancelled"),
    ("requires_action", "failed"),
    ("requires_action", "processing"),
    ("requires_action", "succeeded"),
)

MAX_EVIDENCE_CHARS = 128

# Everything the application supplies. id and occurred_at are
# server-generated and withheld on purpose.
TRANSITION_INSERT_COLUMNS = (
    "organization_id",
    "attempt_id",
    "from_status",
    "to_status",
    "trigger",
    "reason",
    "evidence_id",
)


def _quoted(values):
    return ", ".join(f"'{value}'" for value in values)


def _forward_sql():
    return ", ".join(
        f"('{earlier}', '{later}')"
        for earlier, later in FORWARD_PAIRS
    )


def grant_statements():
    """Render the privilege statements for the new table only."""

    columns = ", ".join(TRANSITION_INSERT_COLUMNS)

    return (
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"{SCHEMA}.{TABLE} FROM PUBLIC, {RUNTIME_ROLE}",
        f"GRANT SELECT ON TABLE {SCHEMA}.{TABLE} "
        f"TO {RUNTIME_ROLE}",
        f"GRANT INSERT ({columns}) ON TABLE "
        f"{SCHEMA}.{TABLE} TO {RUNTIME_ROLE}",
    )


def upgrade() -> None:
    op.create_unique_constraint(
        TENANT_UNIQUE,
        ATTEMPTS_TABLE,
        ["organization_id", "id"],
        schema=SCHEMA,
    )

    op.create_table(
        TABLE,
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "attempt_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column("from_status", sa.String(20), nullable=False),
        sa.Column("to_status", sa.String(20), nullable=False),
        sa.Column("trigger", sa.String(32), nullable=False),
        sa.Column("reason", sa.String(64), nullable=False),
        sa.Column(
            "evidence_id",
            sa.String(MAX_EVIDENCE_CHARS),
            nullable=True,
        ),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint(
            "id",
            name=f"pk_{TABLE}",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "attempt_id"],
            [
                f"{SCHEMA}.{ATTEMPTS_TABLE}.organization_id",
                f"{SCHEMA}.{ATTEMPTS_TABLE}.id",
            ],
            name=f"fk_{TABLE}_attempt",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organization_id",
            "attempt_id",
            "to_status",
            name=f"uq_{TABLE}_entry",
        ),
        sa.CheckConstraint(
            f"from_status IN ({_quoted(STATES)})",
            name="from_status_valid",
        ),
        sa.CheckConstraint(
            f"to_status IN ({_quoted(STATES)})",
            name="to_status_valid",
        ),
        sa.CheckConstraint(
            "from_status <> to_status",
            name="status_changes",
        ),
        sa.CheckConstraint(
            f"(from_status, to_status) IN ({_forward_sql()})",
            name="forward",
        ),
        sa.CheckConstraint(
            f"trigger IN ({_quoted(TRIGGERS)})",
            name="trigger_valid",
        ),
        sa.CheckConstraint(
            f"reason IN ({_quoted(REASONS)})",
            name="reason_valid",
        ),
        sa.CheckConstraint(
            "evidence_id IS NULL OR "
            "length(evidence_id) BETWEEN 1 AND "
            f"{MAX_EVIDENCE_CHARS}",
            name="evidence_id_valid",
        ),
        schema=SCHEMA,
    )

    op.create_index(
        f"ix_{TABLE}_attempt_time",
        TABLE,
        ["organization_id", "attempt_id", "occurred_at"],
        schema=SCHEMA,
    )

    for statement in grant_statements():
        op.execute(statement)


def downgrade() -> None:
    connection = op.get_bind()

    stored = connection.execute(
        sa.text(f"SELECT count(*) FROM {SCHEMA}.{TABLE}")
    ).scalar_one()

    if stored:
        raise RuntimeError(
            "Refusing to drop non-empty payment transition "
            f"history: {SCHEMA}.{TABLE} holds {stored} rows"
        )

    op.drop_index(
        f"ix_{TABLE}_attempt_time",
        table_name=TABLE,
        schema=SCHEMA,
    )

    op.drop_table(TABLE, schema=SCHEMA)

    op.drop_constraint(
        TENANT_UNIQUE,
        ATTEMPTS_TABLE,
        type_="unique",
        schema=SCHEMA,
    )
