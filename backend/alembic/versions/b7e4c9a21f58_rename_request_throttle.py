"""Generalise the tenant-scoped throttle table.

Revision ID: b7e4c9a21f58
Revises: f2c9a47e81d3
Create Date: 2026-11-30

Phase 7G.19, extending gap G29's coverage beyond the refund
endpoint.

Renames ``payflow.refund_throttle_attempts`` to
``payflow.request_throttle_attempts`` and widens its ``scope``
CHECK so the same table can hold counters for payment-order
creation, checkout-session creation and the hosted checkout.

**Why rename rather than add a second table.** The table was
named for its first use. Four more surfaces are about to use it,
and a scope called ``order_create_org`` living in a table called
``refund_throttle_attempts`` would mislead every future reader
and make the privilege matrix read as though refunds own counters
they do not. What decides which table a counter belongs in is the
**tenant boundary**, not the surface: this table carries
``organization_id`` and is under the ``tenant_scope`` policy, so
it holds every counter whose subject has an authorized tenant.
Counters with no tenant live in ``source_throttle_attempts``
(migration ``c9f1d38e7b42``), and that split is the whole
architecture.

**Why ALTER TABLE RENAME and not create-copy-drop.** The brief
asked for an additive migration that preserves data, RLS, grants,
indexes and constraints. ``ALTER TABLE ... RENAME TO`` is the
operation that does that, and it was measured in the isolated lab
before this migration was written, inside a transaction that was
rolled back:

    rows before=1 after=1   seeded row found after rename
    oid unchanged: True
    owner preserved, rls True -> True
    policies ['tenant_scope'] -> ['tenant_scope']
    runtime column privileges preserved: True (7 entries)

Nothing is copied, so nothing can be lost in the copy, and the
relation keeps its OID -- which is why the privileges and the
policy survive: both are stored against the OID, not the name.

A create-copy-drop would be "additive" in the literal sense and
strictly worse: it would re-grant from scratch, re-create the
policy, and leave two tables briefly disagreeing about the same
counters.

**What RENAME does NOT do**, also measured: it renames nothing
else. Every constraint and index name stays as it was, so after
renaming the table alone the database would hold
``ck_refund_throttle_attempts_scope_valid`` on a table called
``request_throttle_attempts``. This migration therefore renames
all eight constraints and both secondary indexes explicitly. The
primary-key index follows its constraint.

**One pre-existing divergence is closed here.** The model
declared its CHECKs as ``ck_<table>_scope`` and ``ck_<table>_
subject`` while migration ``f2c9a47e81d3`` created them as
``..._scope_valid`` and ``..._subject_format``. Nothing asserted
the two agreed, so they did not. The new names follow the model,
so metadata and database now match.

**Downgrade** renames everything back and restores the narrow
four-scope CHECK. Rows carrying a scope the old CHECK would
refuse are deleted first, because the constraint cannot be
restored while they exist. They are operational counters, not
financial records: losing a window of them on a deliberate
reversal re-opens those buckets, which is the correct failure
direction for a reversal an operator asked for. It cannot lose
money and it cannot hide a refund. The refund scopes' rows are
untouched.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op


revision = "b7e4c9a21f58"
down_revision = "f2c9a47e81d3"
branch_labels = None
depends_on = None


SCHEMA = "payflow"

OLD_TABLE = "refund_throttle_attempts"
NEW_TABLE = "request_throttle_attempts"

OLD_QUALIFIED = f"{SCHEMA}.{OLD_TABLE}"
NEW_QUALIFIED = f"{SCHEMA}.{NEW_TABLE}"

RUNTIME_ROLE = "payflow_runtime"

POLICY = "tenant_scope"

#: The tables under the tenant policy after this migration. The
#: policy itself is not re-created here -- ``ALTER TABLE RENAME``
#: carries it over, which was measured -- but the list is
#: declared so the tenant-isolation tests can read the current
#: protected set from the migrations rather than from a copy.
RLS_TABLES = (NEW_TABLE,)

#: The name this table had before, so the protected set can
#: subtract it rather than reporting both. Migration
#: ``f2c9a47e81d3`` still declares the old name and is history:
#: it is not rewritten, so the rename is recorded here instead.
RENAMED_FROM = (OLD_TABLE,)

#: The scopes the widened CHECK admits, sorted. The sort is not
#: cosmetic: `app/services/*_throttle.py` takes advisory locks in
#: this order, and a fixed order across all callers is the whole
#: of the deadlock argument. Must equal
#: ``models.request_throttle.SCOPES``; a test asserts it.
NEW_SCOPES = (
    "checkout_create_actor",
    "checkout_create_order",
    "checkout_create_org",
    "checkout_request_session",
    "order_actor",
    "order_denied",
    "order_org",
    "refund_actor",
    "refund_denied",
    "refund_org",
    "refund_payment",
)

#: What migration f2c9a47e81d3 admitted. The downgrade target.
OLD_SCOPES = (
    "refund_actor",
    "refund_denied",
    "refund_org",
    "refund_payment",
)

SUBJECT_PATTERN = "^[a-z0-9_-]{1,128}$"

#: (old name, new name) for every constraint. The NOT NULL
#: constraints are named by PostgreSQL 18 and appear in
#: pg_constraint, so they are renamed too rather than left
#: pointing at a table that no longer exists under that name.
CONSTRAINT_RENAMES = (
    (
        f"ck_{OLD_TABLE}_scope_valid",
        f"ck_{NEW_TABLE}_scope",
    ),
    (
        f"ck_{OLD_TABLE}_subject_format",
        f"ck_{NEW_TABLE}_subject",
    ),
    (f"pk_{OLD_TABLE}", f"pk_{NEW_TABLE}"),
    (f"{OLD_TABLE}_id_not_null", f"{NEW_TABLE}_id_not_null"),
    (
        f"{OLD_TABLE}_organization_id_not_null",
        f"{NEW_TABLE}_organization_id_not_null",
    ),
    (f"{OLD_TABLE}_scope_not_null", f"{NEW_TABLE}_scope_not_null"),
    (
        f"{OLD_TABLE}_subject_not_null",
        f"{NEW_TABLE}_subject_not_null",
    ),
    (
        f"{OLD_TABLE}_occurred_at_not_null",
        f"{NEW_TABLE}_occurred_at_not_null",
    ),
)

INDEX_RENAMES = (
    (f"ix_{OLD_TABLE}_bucket", f"ix_{NEW_TABLE}_bucket"),
    (
        f"ix_{OLD_TABLE}_occurred_at",
        f"ix_{NEW_TABLE}_occurred_at",
    ),
)

#: Retention, restated for the new name. Not executed and not
#: granted to the runtime.
RETENTION_STATEMENT = (
    f"DELETE FROM {NEW_QUALIFIED} "
    "WHERE occurred_at < now() - interval '7 days'"
)


def scope_check(scopes) -> str:
    quoted = ", ".join(f"'{scope}'" for scope in scopes)
    return f"scope IN ({quoted})"


def _relation(bind, qualified):
    return bind.execute(
        sa.text("SELECT to_regclass(:name)"),
        {"name": qualified},
    ).scalar_one()


def _measure(bind, table):
    """The facts the rename must not change."""

    row = bind.execute(
        sa.text(
            "SELECT rel.oid, rel.relrowsecurity, "
            "rel.relowner::regrole::text AS owner "
            "FROM pg_class rel "
            "JOIN pg_namespace ns ON ns.oid = rel.relnamespace "
            "WHERE ns.nspname = :schema AND rel.relname = :table"
        ),
        {"schema": SCHEMA, "table": table},
    ).one()

    policies = [
        name
        for (name,) in bind.execute(
            sa.text(
                "SELECT policyname FROM pg_policies "
                "WHERE schemaname = :schema AND tablename = :table "
                "ORDER BY policyname"
            ),
            {"schema": SCHEMA, "table": table},
        )
    ]

    privileges = [
        tuple(entry)
        for entry in bind.execute(
            sa.text(
                "SELECT grantee, column_name, privilege_type "
                "FROM information_schema.column_privileges "
                "WHERE table_schema = :schema "
                "AND table_name = :table "
                "ORDER BY grantee, column_name, privilege_type"
            ),
            {"schema": SCHEMA, "table": table},
        )
    ]

    rows = bind.execute(
        sa.text(f"SELECT count(*) FROM {SCHEMA}.{table}")
    ).scalar_one()

    return {
        "oid": row.oid,
        "rls": row.relrowsecurity,
        "owner": row.owner,
        "policies": policies,
        "privileges": privileges,
        "rows": rows,
    }


def _assert_preserved(before, after) -> None:
    """Refuse the migration if the rename lost anything."""

    for key in ("oid", "rls", "owner", "policies", "rows"):
        if before[key] != after[key]:
            raise RuntimeError(
                f"Rename changed {key}: {before[key]!r} -> "
                f"{after[key]!r}; refusing to continue"
            )

    # Privileges are keyed on the table name in
    # information_schema, so compare the parts that must match.
    before_privileges = {
        (grantee, column, privilege)
        for grantee, column, privilege in before["privileges"]
    }
    after_privileges = {
        (grantee, column, privilege)
        for grantee, column, privilege in after["privileges"]
    }

    if before_privileges != after_privileges:
        lost = before_privileges - after_privileges
        gained = after_privileges - before_privileges
        raise RuntimeError(
            "Rename changed column privileges; "
            f"lost={sorted(lost)} gained={sorted(gained)}"
        )


def _rename(
    bind,
    *,
    old_table,
    new_table,
    constraint_renames,
    index_renames,
    check_name,
    check_scopes,
    purge_scopes,
) -> None:
    old_qualified = f"{SCHEMA}.{old_table}"
    new_qualified = f"{SCHEMA}.{new_table}"

    if _relation(bind, old_qualified) is None:
        raise RuntimeError(
            f"{old_qualified} is absent; refusing to rename it"
        )

    if _relation(bind, new_qualified) is not None:
        raise RuntimeError(
            f"{new_qualified} already exists; refusing to "
            "rename onto it"
        )

    if purge_scopes:
        # Only reachable on the downgrade: the narrow CHECK
        # cannot be restored while a row carries a scope it
        # refuses. Operational counters only; see the module
        # docstring.
        admitted = ", ".join(f"'{scope}'" for scope in purge_scopes)
        op.execute(
            f"DELETE FROM {old_qualified} "
            f"WHERE scope NOT IN ({admitted})"
        )

    before = _measure(bind, old_table)

    op.execute(f"ALTER TABLE {old_qualified} RENAME TO {new_table}")

    after = _measure(bind, new_table)

    _assert_preserved(before, after)

    for old_name, new_name in constraint_renames:
        op.execute(
            f"ALTER TABLE {new_qualified} "
            f"RENAME CONSTRAINT {old_name} TO {new_name}"
        )

    for old_name, new_name in index_renames:
        op.execute(
            f"ALTER INDEX {SCHEMA}.{old_name} "
            f"RENAME TO {new_name}"
        )

    # The scope CHECK has already been renamed by the loop above.
    # Its *expression* also has to change, which a rename cannot
    # do, so it is dropped and re-added under that same new name
    # in this one transaction -- the table is never observably
    # unconstrained, because DDL here is transactional.
    op.execute(
        f"ALTER TABLE {new_qualified} "
        f"DROP CONSTRAINT {check_name}"
    )
    op.execute(
        f"ALTER TABLE {new_qualified} "
        f"ADD CONSTRAINT {check_name} "
        f"CHECK ({scope_check(check_scopes)})"
    )


def upgrade() -> None:
    bind = op.get_bind()

    _rename(
        bind,
        old_table=OLD_TABLE,
        new_table=NEW_TABLE,
        constraint_renames=CONSTRAINT_RENAMES,
        index_renames=INDEX_RENAMES,
        check_name=f"ck_{NEW_TABLE}_scope",
        check_scopes=NEW_SCOPES,
        purge_scopes=None,
    )


def downgrade() -> None:
    bind = op.get_bind()

    _rename(
        bind,
        old_table=NEW_TABLE,
        new_table=OLD_TABLE,
        constraint_renames=tuple(
            (new, old) for old, new in CONSTRAINT_RENAMES
        ),
        index_renames=tuple(
            (new, old) for old, new in INDEX_RENAMES
        ),
        check_name=f"ck_{OLD_TABLE}_scope_valid",
        check_scopes=OLD_SCOPES,
        purge_scopes=OLD_SCOPES,
    )
