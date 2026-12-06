"""Widen request_throttle_attempts' scope CHECK for session surfaces.

Revision ID: 1cf9e4df2da2
Revises: 3fa06a73e476
Create Date: 2026-12-07

Phase 7G.25, gap G29.

Widens the ``scope`` CHECK on ``payflow.request_throttle_attempts``
by exactly five values: ``session_read_org``, ``session_read_actor``,
``session_payment_org``, ``session_payment_actor`` and
``checkout_decline_org``.

The first two cover every GET the dashboard's HTML surface and the
two session-authenticated JSON routers (``app/api/payment_orders.py``
and ``app/api/payments.py``) expose through the same ``require_user``
dependency, as one shared pair -- the same reasoning
``merchant_read_org``/``merchant_read_actor`` (``b4d7f29a63e8``)
already used for the merchant API's own reads: the threat is
aggregate read cost across a surface, not any one route.

The next two cover ``payments.py``'s ``initiate_payment_api``, the
one way to call ``initiate_provider_payment`` outside the hosted
checkout with no limiter of its own.

The fifth, ``checkout_decline_org``, is a card-testing-resistance
signal: a tenant's recent *definite* provider declines
(``InitiationOutcome.DECLINED``), written by ``record_payment_
decline`` and measured (not counted) by both
``enforce_checkout_create_limits`` and the new ``enforce_session_
payment_limits``, so a decline cluster tightens new checkout-session
creation and new session-initiated payments for that tenant. See
``docs/security/PHASE_7G_25_RESEARCH_AND_PLAN.md`` for why this is a
bounded heuristic, not device fingerprinting or issuer-grade fraud
detection.

Before this migration, the dashboard's seven read routes, both
`payment_orders.py` routes, and all four `payments.py` routes were
session-authenticated and completely unthrottled -- gap G29's
"dashboard read protection" item, plus two previously undocumented
findings from this phase's audit (a session-authenticated order-
creation API older than the merchant API's own, and a session-
authenticated payment-initiation API with no limiter at all).

What this migration does NOT touch
-----------------------------------
No privilege, no role, no index, no other constraint and no row.
The runtime's grants on this table are unchanged.

Downgrade
---------
Deletes rows naming the five added scopes, then narrows the CHECK
back -- the same precedent every prior migration that widened this
exact CHECK set for it: this table is a prune-by-operator counter
store, not permanent audit evidence.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op


revision = "1cf9e4df2da2"
down_revision = "3fa06a73e476"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
TABLE = "request_throttle_attempts"
QUALIFIED = f"{SCHEMA}.{TABLE}"

#: What migration 3fa06a73e476 admitted. The downgrade target.
PREVIOUS_SCOPES = (
    "checkout_create_actor",
    "checkout_create_order",
    "checkout_create_org",
    "checkout_request_session",
    "dashboard_refund_actor",
    "dashboard_refund_org",
    "merchant_read_actor",
    "merchant_read_org",
    "order_actor",
    "order_denied",
    "order_org",
    "refund_actor",
    "refund_denied",
    "refund_org",
    "refund_payment",
)

#: The five values this migration adds.
ADDED_SCOPES = (
    "checkout_decline_org",
    "session_payment_actor",
    "session_payment_org",
    "session_read_actor",
    "session_read_org",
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
