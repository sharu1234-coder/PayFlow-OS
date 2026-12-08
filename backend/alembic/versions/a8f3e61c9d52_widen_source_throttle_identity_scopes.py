"""Widen source_throttle_attempts' scope CHECK for identity endpoints.

Revision ID: a8f3e61c9d52
Revises: e6b2f04d8a17
Create Date: 2026-11-30

Phase 7G.21, gap G29.

Widens the ``scope`` CHECK on ``payflow.source_throttle_attempts``
by exactly three values: ``register_source``, ``verify_email_source``
and ``resend_verification_source``. Registration, email verification
and verification-resend have no tenant yet and no existing account
to key a second tier on, so each gets one tenant-less, per-address
bucket in the same table the hosted checkout's source tier already
uses -- no new table, no new store, no new lock code.

What this migration does NOT touch
-----------------------------------
No privilege, no role, no index, no other constraint and no row.
The runtime's grants on this table are unchanged: it could insert
and read before, and it still can, now for three more scope values.

Downgrade
---------
Deletes rows naming the three added scopes, then narrows the CHECK
back. This table is a prune-by-operator counter store, not
permanent audit evidence -- the identical precedent migration
``c9f1d38e7b42`` set for this exact table when it last widened this
exact CHECK, deleting the two checkout scopes' rows on its own
downgrade. ``payment_audit_events`` rows recording these requests
are untouched either way; nothing here can delete audit evidence.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op


revision = "a8f3e61c9d52"
down_revision = "e6b2f04d8a17"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
TABLE = "source_throttle_attempts"
QUALIFIED = f"{SCHEMA}.{TABLE}"

#: What migration c9f1d38e7b42 admitted. The downgrade target.
PREVIOUS_SCOPES = (
    "checkout_source",
    "checkout_unresolved",
    "login_identifier",
    "login_source",
)

#: The three values this migration adds.
ADDED_SCOPES = (
    "register_source",
    "verify_email_source",
    "resend_verification_source",
)

#: Every value the CHECK admits after this migration. Restated
#: rather than imported -- migrations must not depend on
#: application modules at import time -- and a test asserts this
#: tuple equals ``app.payments.rate_scopes.SOURCE_SCOPES``.
NEW_SCOPES = tuple(sorted(PREVIOUS_SCOPES + ADDED_SCOPES))


def _in_list(values) -> str:
    return ", ".join(f"'{value}'" for value in values)


def scope_check(values) -> str:
    return f"scope IN ({_in_list(values)})"


def _existing_constraint(bind) -> str | None:
    """The real name of the scope CHECK, measured.

    Measured rather than assumed, for the same reason
    ``e6b2f04d8a17`` measures its own target constraint: a name
    created under an earlier convention must not make this
    migration guess and fail halfway through dropping it.
    """

    return bind.execute(
        sa.text(
            "SELECT con.conname FROM pg_constraint con "
            "JOIN pg_class rel ON rel.oid = con.conrelid "
            "JOIN pg_namespace ns ON ns.oid = rel.relnamespace "
            "WHERE ns.nspname = :schema "
            "AND rel.relname = :table "
            "AND con.contype = 'c' "
            "AND pg_get_constraintdef(con.oid) LIKE '%scope%'"
        ),
        {"schema": SCHEMA, "table": TABLE},
    ).scalar_one_or_none()


def _replace_check(bind, values) -> None:
    name = _existing_constraint(bind)

    if name is None:
        raise RuntimeError(
            f"No scope CHECK found on {QUALIFIED}; refusing to "
            "guess which constraint to replace"
        )

    # One transaction, so the table is never observably without
    # its constraint: DDL here is transactional.
    op.execute(f"ALTER TABLE {QUALIFIED} DROP CONSTRAINT {name}")
    op.execute(
        f"ALTER TABLE {QUALIFIED} "
        f"ADD CONSTRAINT {name} "
        f"CHECK ({scope_check(values)})"
    )


def upgrade() -> None:
    bind = op.get_bind()

    present = bind.execute(
        sa.text("SELECT to_regclass(:name)"),
        {"name": QUALIFIED},
    ).scalar_one()

    if present is None:
        raise RuntimeError(
            f"{QUALIFIED} is absent; refusing to alter it"
        )

    _replace_check(bind, NEW_SCOPES)


def downgrade() -> None:
    bind = op.get_bind()

    op.execute(
        f"DELETE FROM {QUALIFIED} "
        f"WHERE scope IN ({_in_list(ADDED_SCOPES)})"
    )

    _replace_check(bind, PREVIOUS_SCOPES)
