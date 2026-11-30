"""Widen request_throttle_attempts' scope CHECK for merchant reads.

Revision ID: b4d7f29a63e8
Revises: a8f3e61c9d52
Create Date: 2026-11-30

Phase 7G.21, gap G29.

Widens the ``scope`` CHECK on ``payflow.request_throttle_attempts``
by exactly two values: ``merchant_read_org`` and
``merchant_read_actor``. These cover every merchant-API route left
with no limiter -- GET /account, GET /payment-orders/{id}, GET
/payments/{id}, GET /checkout-sessions/{id}, GET /refunds/{id} and
POST /refunds/{id}/synchronize -- as one shared pair rather than
one pair per route, because the threat is aggregate read cost
across the surface, not any one route in particular.

What this migration does NOT touch
-----------------------------------
No privilege, no role, no index, no other constraint and no row.
The runtime's grants on this table are unchanged.

Downgrade
---------
Deletes rows naming the two added scopes, then narrows the CHECK
back -- the same precedent the two migrations that previously
widened this exact CHECK (``f2c9a47e81d3``, ``b7e4c9a21f58``) set
for it: this table is a prune-by-operator counter store, not
permanent audit evidence. ``payment_audit_events`` rows are
untouched either way.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op


revision = "b4d7f29a63e8"
down_revision = "a8f3e61c9d52"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
TABLE = "request_throttle_attempts"
QUALIFIED = f"{SCHEMA}.{TABLE}"

#: What migration b7e4c9a21f58 admitted. The downgrade target.
PREVIOUS_SCOPES = (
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

#: The two values this migration adds.
ADDED_SCOPES = (
    "merchant_read_actor",
    "merchant_read_org",
)

#: Every value the CHECK admits after this migration. Restated
#: rather than imported -- migrations must not depend on
#: application modules at import time -- and a test asserts this
#: tuple equals ``app.payments.rate_scopes.TENANT_SCOPES``.
NEW_SCOPES = tuple(sorted(PREVIOUS_SCOPES + ADDED_SCOPES))


def _in_list(values) -> str:
    return ", ".join(f"'{value}'" for value in values)


def scope_check(values) -> str:
    return f"scope IN ({_in_list(values)})"


def _existing_constraint(bind) -> str | None:
    """The real name of the scope CHECK, measured."""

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
