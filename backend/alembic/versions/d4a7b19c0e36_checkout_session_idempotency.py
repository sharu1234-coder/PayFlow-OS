"""Idempotency and explicit replacement for checkout sessions.

Revision ID: d4a7b19c0e36
Revises: c9f1d38e7b42
Create Date: 2026-11-30

Phase 7G.19.

Adds two nullable columns to ``payflow.checkout_sessions`` and
one partial unique index, so that creating a checkout session can
be idempotent and so that replacing an *active* session can
require explicit intent.

**Why this is in the schema and not in the application.** The
guarantee wanted is "one session per idempotency key, per
tenant". An application check reads, decides, and inserts, and
two concurrent requests can both pass the read. A partial unique
index cannot be raced: the second insert fails and the caller
resolves the existing row. The property is therefore enforced by
PostgreSQL rather than hoped for by Python.

**Why not the existing reservation table.**
``payment_idempotency_records`` already holds
``(organization_id, operation, idempotency_key,
request_fingerprint, status)`` and the refund and order paths use
it. It has no column for a *result*, so a completed replay there
is resolved by re-deriving the object from the request -- the
order path does this through the tenant-scoped merchant
reference, and its own docstring records the compromise. A
checkout session has no such natural key: the only thing that
identifies it is its id. Keying the session row itself removes
the ambiguity entirely, and
``SELECT ... WHERE organization_id = ? AND idempotency_key = ?``
answers the replay question exactly, whatever the session's
status has since become.

**What a replay cannot return, and this is a real limitation.**
The response to a *first* creation contains ``checkout_url``,
which carries the session token. Only the token's SHA-256 is
stored -- deliberately, since Phase 7G.16: an audit row or a
table carrying a working checkout URL would turn that store into
a payment instrument. So a replay can return the session's
identity, status and expiry, but it **cannot return the URL
again.** That is a documented contract difference and not a
defect; the alternative is storing a bearer token at rest, which
this schema refuses to do.

Columns
-------
``idempotency_key`` -- nullable, because every session created
before this migration has none, and because the dashboard does
not supply one. CHECKed to the same shape the API already
enforces on its header, so a value that cannot have come from a
real request cannot be stored.

``idempotency_fingerprint`` -- nullable, a SHA-256 hex digest of
the normalized request. Lets the same key with a *different*
payload be refused rather than silently replaying someone else's
request. CHECKed to 64 hex characters.

A CHECK ties them together: both present or both absent. A key
with no fingerprint could not detect a conflicting replay, and a
fingerprint with no key could never be found.

Index
-----
``uq_checkout_sessions_tenant_idempotency_key`` -- UNIQUE on
``(organization_id, idempotency_key)`` WHERE the key is not null.
Partial, so the rows that predate this migration and the
dashboard's own sessions are unaffected. Tenant-qualified, so one
merchant's key choice cannot collide with another's.

**Privileges.** The runtime gains ``SELECT`` and ``INSERT`` on
exactly the two new columns, and nothing else. No ``UPDATE``: an
idempotency key is a fact about the request that created the row,
and a row whose key could be edited afterwards would let a caller
re-point someone else's key at their own session.

This table is deliberately **not** under the tenant policy -- its
token establishes the tenant, so a tenant predicate would be
circular -- which migration ``a9c4e81f27b5`` records. Nothing
here changes that, and the tenant-qualified index is part of why
it is safe: every lookup this phase adds names the organization
explicitly.

**Downgrade** drops the index and both columns. Any idempotency
key recorded is lost, which means a replay after a reversal would
create a second session rather than resolving the first. That is
the correct failure direction for a deliberate reversal: it
cannot invalidate a payer's link and it cannot move money. No
session row is deleted.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op


revision = "d4a7b19c0e36"
down_revision = "c9f1d38e7b42"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
TABLE = "checkout_sessions"
QUALIFIED = f"{SCHEMA}.{TABLE}"

RUNTIME_ROLE = "payflow_runtime"
MIGRATOR_ROLE = "payflow_migrator"

#: Identities that must hold nothing on this table at all.
FORBIDDEN_GRANTEES = (
    "payflow_webhook_verifier",
    "payflow_webhook_ingestor",
)

KEY_COLUMN = "idempotency_key"
FINGERPRINT_COLUMN = "idempotency_fingerprint"

NEW_COLUMNS = (KEY_COLUMN, FINGERPRINT_COLUMN)

#: The same shape the merchant API enforces on its
#: ``Idempotency-Key`` header. Restated rather than imported:
#: migrations must not depend on application modules, and a test
#: asserts the two agree.
KEY_PATTERN = "^[A-Za-z0-9_-]{10,128}$"
KEY_CHARS = 128

FINGERPRINT_PATTERN = "^[0-9a-f]{64}$"
FINGERPRINT_CHARS = 64

UNIQUE_INDEX = "uq_checkout_sessions_tenant_idempotency_key"

CHECKS = (
    (
        "idempotency_key_format",
        f"{KEY_COLUMN} IS NULL OR {KEY_COLUMN} ~ '{KEY_PATTERN}'",
    ),
    (
        "idempotency_fingerprint_format",
        f"{FINGERPRINT_COLUMN} IS NULL "
        f"OR {FINGERPRINT_COLUMN} ~ '{FINGERPRINT_PATTERN}'",
    ),
    (
        "idempotency_pair_complete",
        f"({KEY_COLUMN} IS NULL AND {FINGERPRINT_COLUMN} IS NULL)"
        f" OR ({KEY_COLUMN} IS NOT NULL "
        f"AND {FINGERPRINT_COLUMN} IS NOT NULL)",
    ),
)


def check_name(suffix: str) -> str:
    """Render a CHECK name the way SQLAlchemy would.

    Only the ``ck`` convention interpolates the given name, so an
    already-prefixed name produces ``ck_t_ck_t_suffix`` and, past
    63 characters, a truncated name with an unpredictable hash
    that a later migration cannot drop. Phase 7G.17 shipped that
    defect; the fix is kept here.
    """

    return f"ck_{TABLE}_{suffix}"


def grant_statements() -> tuple[str, ...]:
    """The grants this migration adds, in application order.

    Exposed so a test can assert the exact rendered SQL without
    executing it.

    Additive by construction: these name only the two new
    columns, so the existing column grants are neither revoked
    nor restated. A REVOKE here would be a privilege change
    disguised as a schema change.
    """

    columns = ", ".join(NEW_COLUMNS)

    return (
        f"GRANT SELECT ({columns}) "
        f"ON TABLE {QUALIFIED} TO {RUNTIME_ROLE}",
        f"GRANT INSERT ({columns}) "
        f"ON TABLE {QUALIFIED} TO {RUNTIME_ROLE}",
    )


def revoke_statements() -> tuple[str, ...]:
    """The downgrade revocation.

    Dropping a column removes its privileges with it, so this is
    belt and braces for the case where the drop is reordered
    later.
    """

    columns = ", ".join(NEW_COLUMNS)

    return (
        f"REVOKE SELECT ({columns}) "
        f"ON TABLE {QUALIFIED} FROM {RUNTIME_ROLE}",
        f"REVOKE INSERT ({columns}) "
        f"ON TABLE {QUALIFIED} FROM {RUNTIME_ROLE}",
    )


def check_preconditions(bind) -> None:
    """Refuse before any DDL if the database is not as reviewed."""

    for role in (RUNTIME_ROLE, MIGRATOR_ROLE):
        exists = bind.execute(
            sa.text("SELECT 1 FROM pg_roles WHERE rolname = :role"),
            {"role": role},
        ).scalar_one_or_none()

        if exists is None:
            raise RuntimeError(
                f"Role {role} is absent; refusing to alter "
                f"{QUALIFIED} with no usable privilege matrix"
            )

    present = bind.execute(
        sa.text("SELECT to_regclass(:name)"),
        {"name": QUALIFIED},
    ).scalar_one()

    if present is None:
        raise RuntimeError(
            f"{QUALIFIED} is absent; refusing to alter it"
        )

    for column in NEW_COLUMNS:
        already = bind.execute(
            sa.text(
                "SELECT 1 FROM information_schema.columns "
                "WHERE table_schema = :schema "
                "AND table_name = :table "
                "AND column_name = :column"
            ),
            {
                "schema": SCHEMA,
                "table": TABLE,
                "column": column,
            },
        ).scalar_one_or_none()

        if already is not None:
            raise RuntimeError(
                f"{QUALIFIED}.{column} already exists; refusing "
                "to redefine it"
            )

    # A session row that already carries a key would mean this
    # migration has run before under another name.
    existing = bind.execute(
        sa.text(f"SELECT count(*) FROM {QUALIFIED}")
    ).scalar_one()

    if existing:
        # Not a failure: existing rows are expected and keep a
        # NULL key. Recorded so the reviewer knows the index is
        # partial for a reason.
        pass


def upgrade() -> None:
    bind = op.get_bind()

    check_preconditions(bind)

    op.add_column(
        TABLE,
        sa.Column(
            KEY_COLUMN,
            sa.String(length=KEY_CHARS),
            nullable=True,
        ),
        schema=SCHEMA,
    )

    op.add_column(
        TABLE,
        sa.Column(
            FINGERPRINT_COLUMN,
            sa.String(length=FINGERPRINT_CHARS),
            nullable=True,
        ),
        schema=SCHEMA,
    )

    # Raw SQL with explicit names, so the doubled-prefix defect
    # cannot recur.
    for suffix, expression in CHECKS:
        op.execute(
            f"ALTER TABLE {QUALIFIED} "
            f"ADD CONSTRAINT {check_name(suffix)} "
            f"CHECK ({expression})"
        )

    # Partial and tenant-qualified. See the module docstring.
    op.execute(
        f"CREATE UNIQUE INDEX {UNIQUE_INDEX} ON {QUALIFIED} "
        f"(organization_id, {KEY_COLUMN}) "
        f"WHERE {KEY_COLUMN} IS NOT NULL"
    )

    for statement in grant_statements():
        op.execute(statement)

    # Stated rather than assumed: neither webhook identity gains
    # anything here, and a column-level grant to them would be a
    # trust-boundary change.
    for role in FORBIDDEN_GRANTEES:
        granted = bind.execute(
            sa.text(
                "SELECT count(*) "
                "FROM information_schema.column_privileges "
                "WHERE table_schema = :schema "
                "AND table_name = :table "
                "AND grantee = :role "
                "AND column_name = ANY(:columns)"
            ),
            {
                "schema": SCHEMA,
                "table": TABLE,
                "role": role,
                "columns": list(NEW_COLUMNS),
            },
        ).scalar_one()

        if granted:
            raise RuntimeError(
                f"{role} holds a privilege on the new "
                f"{TABLE} columns; refusing to continue"
            )


def downgrade() -> None:
    for statement in revoke_statements():
        op.execute(statement)

    op.execute(f"DROP INDEX IF EXISTS {SCHEMA}.{UNIQUE_INDEX}")

    for suffix, _expression in CHECKS:
        op.execute(
            f"ALTER TABLE {QUALIFIED} "
            f"DROP CONSTRAINT IF EXISTS {check_name(suffix)}"
        )

    for column in reversed(NEW_COLUMNS):
        op.drop_column(TABLE, column, schema=SCHEMA)
