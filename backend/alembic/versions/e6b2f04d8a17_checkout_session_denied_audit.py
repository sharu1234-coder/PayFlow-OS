"""Admit the checkout_session.denied audit event type.

Revision ID: e6b2f04d8a17
Revises: d4a7b19c0e36
Create Date: 2026-11-30

Phase 7G.19.

Widens the ``event_type`` CHECK on
``payflow.payment_audit_events`` by exactly one value:
``checkout_session.denied``.

**Why it is needed.** Phase 7G.19 made replacing an *active*
checkout session require explicit intent, and the product owner
required that intent be **auditable**. A refused attempt to
invalidate a payer's live checkout link is precisely the event an
operator investigating a disputed checkout needs to find, so the
refusal writes an audit row. The database refuses an event type
its CHECK does not admit, so the type has to be admitted here.

**Why a dedicated type and not an outcome.** The alternative was
``checkout_session.created`` carrying ``outcome='denied'``, which
needs no migration. It was rejected for consistency: this schema
already distinguishes ``attempt.denied`` from ``attempt.created``
and ``refund.denied`` from ``refund.requested``. An operator
should be able to select every attempt to cancel a live link by
event type, not by remembering to filter a success type on its
outcome column.

**What this migration does NOT touch.** No privilege, no role, no
policy, no index and no row. The ``audit_events`` privilege
boundary is unchanged: the runtime keeps INSERT and no UPDATE or
DELETE, which is what makes the trail append-only. Only the
CHECK expression changes, and only by adding one admitted value.

**Downgrade REFUSES while any such row exists**, and does not
delete them.

That is deliberate and it follows the precedent migration
``b4e8c2f71a05`` set for ``payment_refunds``. Narrowing the CHECK
would otherwise require either deleting audit rows -- which no
identity in this system is permitted to do, and which would
destroy the trail a dispute depends on -- or leaving the table in
violation of its own constraint. Refusing is the only honest
option: an operator who genuinely wants to reverse this must
decide what to do with the recorded denials first, and that is
not a decision a migration may make silently.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op


revision = "e6b2f04d8a17"
down_revision = "d4a7b19c0e36"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
TABLE = "payment_audit_events"
QUALIFIED = f"{SCHEMA}.{TABLE}"

CONSTRAINT = f"ck_{TABLE}_event_type_valid"

#: The one value this migration adds.
ADDED_EVENT_TYPE = "checkout_session.denied"

#: Every value the CHECK admits after this migration. Restated
#: rather than imported -- migrations must not depend on
#: application modules at import time -- and a test asserts this
#: tuple equals ``app.models.payment_audit.EVENT_TYPES``.
EVENT_TYPES = (
    "payment_order.created",
    "payment_order.replayed",
    "payment_order.denied",
    "payment_order.reference_conflict",
    "payment_attempt.created",
    "payment_attempt.denied",
    "payment_attempt.conflict",
    "payment_attempt.cancelled",
    "payment_transition.applied",
    "payment_transition.duplicate",
    "payment_transition.denied",
    "payment_transition.conflict",
    "provider_webhook.accepted",
    "provider_webhook.duplicate",
    "provider_webhook.rejected",
    "provider_webhook.processed",
    "checkout_session.created",
    "checkout_session.completed",
    "checkout_session.cancelled",
    ADDED_EVENT_TYPE,
    "credential.issued",
    "credential.rotated",
    "credential.revoked",
    "refund.requested",
    "refund.denied",
    "refund.succeeded",
    "refund.failed",
    "security.authorization_denied",
)

#: What the CHECK admitted before. The downgrade target.
PREVIOUS_EVENT_TYPES = tuple(
    value for value in EVENT_TYPES if value != ADDED_EVENT_TYPE
)


def _in_list(values) -> str:
    return ", ".join(f"'{value}'" for value in values)


def check_expression(values) -> str:
    return f"event_type IN ({_in_list(values)})"


def _existing_constraint(bind) -> str | None:
    """The real name of the event-type CHECK, measured.

    Measured rather than assumed, because a constraint created
    under an earlier naming convention would otherwise be dropped
    by a name that does not exist, and the migration would fail
    halfway.
    """

    return bind.execute(
        sa.text(
            "SELECT con.conname FROM pg_constraint con "
            "JOIN pg_class rel ON rel.oid = con.conrelid "
            "JOIN pg_namespace ns ON ns.oid = rel.relnamespace "
            "WHERE ns.nspname = :schema "
            "AND rel.relname = :table "
            "AND con.contype = 'c' "
            "AND pg_get_constraintdef(con.oid) LIKE '%event_type%'"
        ),
        {"schema": SCHEMA, "table": TABLE},
    ).scalar_one_or_none()


def _replace_check(bind, values) -> None:
    name = _existing_constraint(bind)

    if name is None:
        raise RuntimeError(
            f"No event_type CHECK found on {QUALIFIED}; refusing "
            "to guess which constraint to replace"
        )

    # One transaction, so the table is never observably without
    # its constraint: DDL here is transactional.
    op.execute(f"ALTER TABLE {QUALIFIED} DROP CONSTRAINT {name}")
    op.execute(
        f"ALTER TABLE {QUALIFIED} "
        f"ADD CONSTRAINT {name} "
        f"CHECK ({check_expression(values)})"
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

    _replace_check(bind, EVENT_TYPES)


def downgrade() -> None:
    bind = op.get_bind()

    recorded = bind.execute(
        sa.text(
            f"SELECT count(*) FROM {QUALIFIED} "
            "WHERE event_type = :event_type"
        ),
        {"event_type": ADDED_EVENT_TYPE},
    ).scalar_one()

    if recorded:
        raise RuntimeError(
            f"{recorded} audit row(s) record "
            f"{ADDED_EVENT_TYPE!r}. Narrowing the CHECK would "
            "require deleting audit records, which no identity "
            "in this system may do. Refusing. Decide what to do "
            "with the recorded denials first."
        )

    _replace_check(bind, PREVIOUS_EVENT_TYPES)
