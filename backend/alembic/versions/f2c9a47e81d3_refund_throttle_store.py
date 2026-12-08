"""Refund rate-limiter state.

Revision ID: f2c9a47e81d3
Revises: b4e8c2f71a05
Create Date: 2026-11-29

Phase 7G.18, closing gap G29 for the refund surface.

Creates ``payflow.refund_throttle_attempts``: one row per counted
refund request, read back as a sliding window. The design, and
why it is not a token bucket, is in
``app/payments/refund_rate_policy.py``; the short version is that
a durable token bucket must decrement a column and no application
role holds ``UPDATE`` on any throttle table in this system.

The table is modelled on ``login_throttle_attempts`` (migration
``a6d1f94c73b2``) with one structural addition: it carries
``organization_id`` and goes under the shared ``tenant_scope``
policy. A refund always has an authorized tenant before the
limiter runs, so the limiter's own state can be confined exactly
as the refunds are -- which means a rate-limit decision can
neither be made from, nor leak, another tenant's traffic.

**Privileges.** The runtime receives ``SELECT`` on four columns
and ``INSERT`` on three, and nothing else:

    SELECT (organization_id, scope, subject, occurred_at)
    INSERT (organization_id, scope, subject)

Every withholding is load-bearing:

``UPDATE`` -- withheld so a count cannot be edited downwards.
This is also why the algorithm is a sliding window: there is no
counter to decrement and no token to refund.

``DELETE`` and ``TRUNCATE`` -- withheld so the runtime cannot
clear a bucket it has just filled. A limiter a caller can reset
is not a limiter. Retention is the migrator's, and
``RETENTION_STATEMENT`` below is the statement an operator runs.

``occurred_at`` -- a server default, absent from
``INSERT_COLUMNS``, so a request cannot be backdated out of the
window it belongs to.

``id`` -- a server default that is **not** granted. This is
deliberate and it is what makes ORM ``db.add()`` unusable here: a
client-side ``default=uuid4`` would send ``id`` in the column
list and ``INSERT (id)`` is not granted, while a server default
alone makes SQLAlchemy add ``RETURNING id`` and ``SELECT (id)``
is not granted either. Both paths are refused by the database, so
``app/services/refund_throttle_store.py`` uses a Core ``INSERT``
with no ``RETURNING``. The same conclusion, for the same reasons,
as the login throttle store.

**No foreign keys, to anything.** The append is on the hot path
of a money-moving endpoint, and a reference to
``payment_attempts`` would make the limiter's insert contend with
the ledger's own row locks. The subject is an opaque string here
on purpose: this table constrains nothing and infers nothing
about the rows it names, and it needs no ``REFERENCES``
privilege anywhere.

**Downgrade** drops the table outright. It holds operational
counters, not financial records -- unlike ``payment_refunds``,
whose downgrade refuses while any refund exists. Losing a window
of rate-limit counters on a deliberate schema reversal re-opens
every bucket, which is the correct failure direction for a
reversal an operator asked for: it cannot lose money and it
cannot hide a refund.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op


revision = "f2c9a47e81d3"
down_revision = "b4e8c2f71a05"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
TABLE = "refund_throttle_attempts"
QUALIFIED = f"{SCHEMA}.{TABLE}"

RUNTIME_ROLE = "payflow_runtime"
MIGRATOR_ROLE = "payflow_migrator"

BUCKET_INDEX = "ix_refund_throttle_attempts_bucket"
RETENTION_INDEX = "ix_refund_throttle_attempts_occurred_at"

# Restated, not imported. Migrations must not depend on one
# another at import time, and a test asserts these three values
# are identical in every migration that names them.
POLICY = "tenant_scope"
TENANT_SETTING = "payflow.tenant_id"
TENANT_PREDICATE = (
    "organization_id = "
    f"NULLIF(current_setting('{TENANT_SETTING}', true), '')::uuid"
)

#: The tables this migration places under the tenant policy.
RLS_TABLES = (TABLE,)

#: Exactly the columns the window count may name. `occurred_at`
#: and `organization_id` are compared, `scope` and `subject` are
#: matched, and `min(occurred_at)` is projected for Retry-After.
#: None of the others is projected, but PostgreSQL requires
#: SELECT on a predicate column just the same.
SELECT_COLUMNS = (
    "organization_id",
    "scope",
    "subject",
    "occurred_at",
)

#: Exactly the columns the append writes.
INSERT_COLUMNS = ("organization_id", "scope", "subject")

ALL_COLUMNS = ("id",) + SELECT_COLUMNS

WITHHELD_FROM_SELECT = tuple(
    column for column in ALL_COLUMNS if column not in SELECT_COLUMNS
)

WITHHELD_FROM_INSERT = tuple(
    column for column in ALL_COLUMNS if column not in INSERT_COLUMNS
)

#: Privileges no application role may hold on this table. Asserted
#: by the CI privilege matrix, not only here.
FORBIDDEN_PRIVILEGES = (
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)

#: Identities that must hold nothing at all.
FORBIDDEN_GRANTEES = (
    "payflow_webhook_verifier",
    "payflow_webhook_ingestor",
)

#: The bucket namespaces the CHECK admits. Must equal
#: ``refund_rate_policy.SCOPES``; a test asserts it.
SCOPES = (
    "refund_actor",
    "refund_denied",
    "refund_org",
    "refund_payment",
)

#: Must equal ``models.refund_throttle.SUBJECT_PATTERN``.
SUBJECT_PATTERN = "^[a-z0-9_-]{1,128}$"

MAX_SUBJECT_CHARS = 128

#: What an operator runs to prune. Not executed by this
#: migration and not granted to the runtime: it is recorded here
#: so the retention story lives with the schema that needs it.
RETENTION_STATEMENT = (
    f"DELETE FROM {QUALIFIED} "
    "WHERE occurred_at < now() - interval '7 days'"
)


def check_name(suffix: str) -> str:
    """Render a CHECK name the way SQLAlchemy will.

    Only the ``ck`` naming convention interpolates the given
    name, so passing an already-prefixed name produces
    ``ck_t_ck_t_suffix`` -- and, past 63 characters, a truncated
    name with a hash on the end, which is unpredictable and
    therefore undroppable by a later migration. Phase 7G.17
    shipped that defect and the fix is kept here.
    """

    return f"ck_{TABLE}_{suffix}"


def table_checks() -> tuple[tuple[str, str], ...]:
    """Every CHECK on the table, bare suffix first."""

    quoted = ", ".join(f"'{scope}'" for scope in SCOPES)

    return (
        ("scope_valid", f"scope IN ({quoted})"),
        ("subject_format", f"subject ~ '{SUBJECT_PATTERN}'"),
    )


def check_preconditions(bind) -> None:
    """Refuse before any DDL if the database is not as reviewed.

    Gated before the table is created, so a database whose roles
    do not match the reviewed specification is left untouched
    rather than left holding a table with no usable grant.
    """

    for role in (RUNTIME_ROLE, MIGRATOR_ROLE):
        exists = bind.execute(
            sa.text(
                "SELECT 1 FROM pg_roles WHERE rolname = :role"
            ),
            {"role": role},
        ).scalar_one_or_none()

        if exists is None:
            raise RuntimeError(
                f"Role {role} is absent; refusing to create "
                f"{QUALIFIED} with no usable privilege matrix"
            )

    # A superuser or BYPASSRLS runtime would make the tenant
    # policy decorative. Checked here rather than deferred to the
    # first refund request.
    attributes = bind.execute(
        sa.text(
            "SELECT rolsuper, rolbypassrls FROM pg_roles "
            "WHERE rolname = :role"
        ),
        {"role": RUNTIME_ROLE},
    ).one()

    if attributes.rolsuper or attributes.rolbypassrls:
        raise RuntimeError(
            f"{RUNTIME_ROLE} holds SUPERUSER or BYPASSRLS; the "
            "tenant policy on the limiter would not apply"
        )

    present = bind.execute(
        sa.text("SELECT to_regclass(:name)"),
        {"name": QUALIFIED},
    ).scalar_one()

    if present is not None:
        raise RuntimeError(
            f"{QUALIFIED} already exists; refusing to redefine it"
        )


def policy_statements() -> tuple[str, ...]:
    return (
        f"ALTER TABLE {QUALIFIED} ENABLE ROW LEVEL SECURITY",
        # No TO clause, so the policy applies to PUBLIC: every
        # role that is not the owner, including one added later.
        f"CREATE POLICY {POLICY} ON {QUALIFIED} "
        f"FOR ALL USING ({TENANT_PREDICATE}) "
        f"WITH CHECK ({TENANT_PREDICATE})",
    )


def grant_statements() -> tuple[str, ...]:
    """The full statement list, in application order.

    Exposed so a test can assert the exact rendered SQL without
    executing it.
    """

    select_columns = ", ".join(SELECT_COLUMNS)
    insert_columns = ", ".join(INSERT_COLUMNS)

    grantees = ", ".join(("PUBLIC", RUNTIME_ROLE) + FORBIDDEN_GRANTEES)

    return (
        # Revoke before granting, so the result is the stated
        # matrix and not its union with whatever the database
        # happened to hold already.
        f"REVOKE ALL PRIVILEGES ON TABLE {QUALIFIED} "
        f"FROM {grantees}",
        f"GRANT SELECT ({select_columns}) "
        f"ON TABLE {QUALIFIED} TO {RUNTIME_ROLE}",
        f"GRANT INSERT ({insert_columns}) "
        f"ON TABLE {QUALIFIED} TO {RUNTIME_ROLE}",
    )


def revoke_statements() -> tuple[str, ...]:
    """The downgrade revocation.

    Before this migration the table did not exist, so the
    reversal is a plain revocation followed by dropping what this
    migration created. Nothing is restored, because nothing was
    replaced.
    """

    grantees = ", ".join(("PUBLIC", RUNTIME_ROLE) + FORBIDDEN_GRANTEES)

    return (
        f"REVOKE ALL PRIVILEGES ON TABLE {QUALIFIED} "
        f"FROM {grantees}",
    )


def upgrade() -> None:
    bind = op.get_bind()

    check_preconditions(bind)

    op.create_table(
        TABLE,
        sa.Column(
            "id",
            sa.dialects.postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "organization_id",
            sa.dialects.postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column("scope", sa.String(length=32), nullable=False),
        sa.Column(
            "subject",
            sa.String(length=MAX_SUBJECT_CHARS),
            nullable=False,
        ),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        schema=SCHEMA,
    )

    # Raw SQL for the CHECKs, with explicit names, so the
    # doubled-prefix and truncation defect Phase 7G.17 shipped
    # cannot recur here.
    for suffix, expression in table_checks():
        op.execute(
            f"ALTER TABLE {QUALIFIED} "
            f"ADD CONSTRAINT {check_name(suffix)} "
            f"CHECK ({expression})"
        )

    op.create_index(
        BUCKET_INDEX,
        TABLE,
        ["organization_id", "scope", "subject", sa.text("occurred_at DESC")],
        schema=SCHEMA,
    )

    op.create_index(
        RETENTION_INDEX,
        TABLE,
        ["occurred_at"],
        schema=SCHEMA,
    )

    for statement in policy_statements():
        op.execute(statement)

    for statement in grant_statements():
        op.execute(statement)


def downgrade() -> None:
    for statement in revoke_statements():
        op.execute(statement)

    op.execute(f"DROP POLICY IF EXISTS {POLICY} ON {QUALIFIED}")

    op.drop_index(RETENTION_INDEX, table_name=TABLE, schema=SCHEMA)
    op.drop_index(BUCKET_INDEX, table_name=TABLE, schema=SCHEMA)

    op.drop_table(TABLE, schema=SCHEMA)
