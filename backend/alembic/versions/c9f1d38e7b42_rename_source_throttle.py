"""Generalise the tenant-less throttle table.

Revision ID: c9f1d38e7b42
Revises: b7e4c9a21f58
Create Date: 2026-11-30

Phase 7G.19.

Renames ``payflow.login_throttle_attempts`` to
``payflow.source_throttle_attempts`` and widens its ``scope``
CHECK so the hosted checkout's pre-resolution counters can live
beside the login counters.

**Why a second table at all**, rather than putting these counters
in ``request_throttle_attempts``: that table carries
``organization_id NOT NULL`` and is under the ``tenant_scope``
policy, and a request carrying an unresolvable checkout token has
**no tenant**. There is no value to put in the column and no
tenant to bind for row-level security. Making the column nullable
would be the wrong fix: a NULL-tenant row cannot be confined by a
tenant policy, so it would put unscoped rows in a table whose
entire security argument is that every row is scoped.

So the split is by **tenant boundary**, not by surface. This
table holds counters whose subject has no authorized tenant, and
it has no RLS because there is nothing to confine it to.

**Why the subject is a keyed digest here and clear text there.**
This table's subjects are client addresses -- personal data a
counter table has no business holding in clear -- so the column is
``fingerprint`` and holds an HMAC prefix under the
``^[0-9a-f]{32}$`` CHECK. ``request_throttle_attempts`` stores
subjects in clear because organization ids, attempt ids and key
identifiers are already first-class columns elsewhere in this
schema. That CHECK is unchanged by this migration, and the new
checkout scopes use the same 32-hex shape, so no new secret is
introduced: the existing ``login_throttle_secret`` is reused
under a **different domain-separation string**, which is what
keeps a login fingerprint and a checkout fingerprint for the same
address from being correlated or cross-counted.

**The mechanics are the same as migration b7e4c9a21f58** and were
measured in the lab the same way: ``ALTER TABLE ... RENAME TO``
preserves the OID, the owner, the grants and the data, and
renames nothing else, so every constraint and index is renamed
explicitly here.

**Downgrade** reverses the renames and restores the two-scope
CHECK, deleting rows whose scope it would refuse. Those are
login- and checkout-throttle counters; losing a window of them on
a deliberate reversal re-opens those buckets, which is the
correct failure direction for a reversal an operator asked for.
The login scopes' rows are untouched.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op


revision = "c9f1d38e7b42"
down_revision = "b7e4c9a21f58"
branch_labels = None
depends_on = None


SCHEMA = "payflow"

OLD_TABLE = "login_throttle_attempts"
NEW_TABLE = "source_throttle_attempts"

RUNTIME_ROLE = "payflow_runtime"

#: Sorted, for the same lock-ordering reason as the tenant-scoped
#: table. Must equal ``models.source_throttle.SCOPES``.
NEW_SCOPES = (
    "checkout_source",
    "checkout_unresolved",
    "login_identifier",
    "login_source",
)

#: What migration a6d1f94c73b2 admitted. The downgrade target.
OLD_SCOPES = ("login_identifier", "login_source")

FINGERPRINT_PATTERN = "^[0-9a-f]{32}$"

#: Deliberately NOT under the tenant policy, and declared here so
#: the tenant-isolation classification test reads the decision
#: from the migration that made it rather than from a copy.
#:
#: A row in this table names no tenant: its subject is a keyed
#: digest of a client address presented by an unauthenticated
#: caller. There is nothing for a tenant predicate to confine it
#: to, and a NULL-tenant row under a tenant policy would be
#: invisible to every tenant including the one that wrote it.
EXCLUDED_TABLES = (NEW_TABLE,)

#: The name this table had before. Migration ``a6d1f94c73b2``
#: still declares the old name and is history: it is not
#: rewritten, so the rename is recorded here, and the
#: classification sets subtract it rather than reporting a table
#: that no longer exists.
RENAMED_FROM = (OLD_TABLE,)

CONSTRAINT_RENAMES = (
    (f"ck_{OLD_TABLE}_scope", f"ck_{NEW_TABLE}_scope"),
    (
        f"ck_{OLD_TABLE}_fingerprint",
        f"ck_{NEW_TABLE}_fingerprint",
    ),
    (f"pk_{OLD_TABLE}", f"pk_{NEW_TABLE}"),
    (f"{OLD_TABLE}_id_not_null", f"{NEW_TABLE}_id_not_null"),
    (f"{OLD_TABLE}_scope_not_null", f"{NEW_TABLE}_scope_not_null"),
    (
        f"{OLD_TABLE}_fingerprint_not_null",
        f"{NEW_TABLE}_fingerprint_not_null",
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

RETENTION_STATEMENT = (
    f"DELETE FROM {SCHEMA}.{NEW_TABLE} "
    "WHERE occurred_at < now() - interval '24 hours'"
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
        "privileges": privileges,
        "rows": rows,
    }


def _assert_preserved(before, after) -> None:
    for key in ("oid", "rls", "owner", "rows"):
        if before[key] != after[key]:
            raise RuntimeError(
                f"Rename changed {key}: {before[key]!r} -> "
                f"{after[key]!r}; refusing to continue"
            )

    before_privileges = {tuple(entry) for entry in before["privileges"]}
    after_privileges = {tuple(entry) for entry in after["privileges"]}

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
        check_name=f"ck_{OLD_TABLE}_scope",
        check_scopes=OLD_SCOPES,
        purge_scopes=OLD_SCOPES,
    )
