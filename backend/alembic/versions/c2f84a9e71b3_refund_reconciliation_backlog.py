"""Count how many of an attempt's refunds are stuck unresolved.

Revision ID: c2f84a9e71b3
Revises: b4d7f29a63e8
Create Date: Phase 7G.23

Phase 7G.17's module docstring for ``app/services/refunds.py``
has said since it was written that a retry of a refund stuck at
``requires_reconciliation`` calls ``reconcile_refund`` -- a read,
never ``create_refund`` again. Until Phase 7G.23, nothing in the
application ever reached that retry: a second request carrying
the same idempotency key was refused the moment
``payment_idempotency_records`` showed a held row, before it got
the chance. A reservation that reached that status had, in
practice, no path back from it at all, and -- because the refund
ledger row a resolved request would create is written only in
phase three, which a ``requires_reconciliation`` reservation never
reaches -- no row in ``payment_refunds`` ever named it either. A
merchant could see ``refunded_minor_units`` (Phase 7G.17, "refunded
or reserved") sit above the sum of every refund the dashboard could
show them, with no stored fact anywhere that said why.

This migration adds the stored fact. ``payment_attempts
.pending_reconciliation_count`` is a plain counter: incremented
when a reservation reaches ``requires_reconciliation``, decremented
only when that same reservation is later resolved by the retry
path Phase 7G.23 adds. It does not change what a request may do --
a second, distinct refund on an attempt with a nonzero count is
still accepted or refused exactly as it was before this migration,
which is the Phase 7G.23 implementation report's own recorded
scope decision. It only makes an existing possibility countable,
the same way ``refunded_minor_units`` made a reservation's balance
effect visible without changing what reserved it.

A plain counter rather than a boolean, because more than one
reservation on the same attempt can independently reach
``requires_reconciliation`` -- that stacking is exactly the
behaviour ``PRODUCTION_READINESS_ASSESSMENT.md``'s G31 entry
already named. A boolean cleared by the first of several to
resolve would misreport the rest as settled.

``NOT NULL DEFAULT 0``, bounded below by zero by a ``CHECK``, for
the same reason ``refunded_minor_units`` is: a counter the database
cannot push negative is one no later bug can turn into a false
"nothing is stuck" reading.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op


revision = "c2f84a9e71b3"
down_revision = "b4d7f29a63e8"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
TABLE = "payment_attempts"
RUNTIME_ROLE = "payflow_runtime"

COLUMN = "pending_reconciliation_count"
CHECK_NAME = f"ck_{TABLE}_{COLUMN}_nonnegative"


def check_preconditions(bind) -> None:
    column = bind.execute(
        sa.text(
            """
            SELECT 1
            FROM information_schema.columns
            WHERE table_schema = :schema
              AND table_name = :table
              AND column_name = :column
            """
        ),
        {"schema": SCHEMA, "table": TABLE, "column": COLUMN},
    ).first()

    if column is not None:
        raise RuntimeError(f"{TABLE}.{COLUMN} already exists.")

    role = bind.execute(
        sa.text("SELECT 1 FROM pg_roles WHERE rolname = :role"),
        {"role": RUNTIME_ROLE},
    ).first()

    if role is None:
        raise RuntimeError(f"Role {RUNTIME_ROLE} is missing.")


def upgrade() -> None:
    bind = op.get_bind()

    check_preconditions(bind)

    op.add_column(
        TABLE,
        sa.Column(
            COLUMN,
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        schema=SCHEMA,
    )

    op.execute(
        f"ALTER TABLE {SCHEMA}.{TABLE} "
        f"ADD CONSTRAINT {CHECK_NAME} "
        f"CHECK ({COLUMN} >= 0)"
    )

    # The one additive grant this migration makes. Nothing else
    # about an attempt becomes writable, matching the precedent
    # b4e8c2f71a05 set for `refunded_minor_units`.
    op.execute(
        f"GRANT UPDATE ({COLUMN}) ON TABLE {SCHEMA}.{TABLE} "
        f"TO {RUNTIME_ROLE}"
    )


def downgrade() -> None:
    bind = op.get_bind()

    # A nonzero counter means at least one reservation is still
    # genuinely stuck -- money whose fate this column is the only
    # durable record of pending resolution. Dropping it there
    # would not free that money; it would only make it invisible
    # again, which is the exact defect this migration closes.
    stuck = bind.execute(
        sa.text(
            f"SELECT count(*) FROM {SCHEMA}.{TABLE} "
            f"WHERE {COLUMN} <> 0"
        )
    ).scalar_one()

    if stuck:
        raise RuntimeError(
            f"{stuck} attempt(s) carry a nonzero {COLUMN}. "
            "Refusing to drop the column while it is the only "
            "record that a refund reservation is still "
            "unresolved."
        )

    op.execute(
        f"REVOKE UPDATE ({COLUMN}) ON TABLE {SCHEMA}.{TABLE} "
        f"FROM {RUNTIME_ROLE}"
    )

    op.execute(
        f"ALTER TABLE {SCHEMA}.{TABLE} DROP CONSTRAINT {CHECK_NAME}"
    )

    op.drop_column(TABLE, COLUMN, schema=SCHEMA)
