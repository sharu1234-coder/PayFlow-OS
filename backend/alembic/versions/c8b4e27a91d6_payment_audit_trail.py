"""Payment-domain audit trail.

Phase 7G.11. Closes Phase 7G.7 gap G14.

**This migration issues no statement against
``payflow.audit_events``.** The identity audit boundary from
``c7e1054a9b20`` and ``d4f7b1e9c250`` is untouched, and a test
asserts that from this file's parsed source with prose and
comments stripped. ``app/models/payment_audit.py`` records the
five measured reasons the existing table could not carry these
events; the decisive one is that it is deliberately unreadable,
so a tenant-scoped read is impossible on it without widening the
grant Phase 7G.10 was forbidden to widen.

What the runtime role receives on the new table:

    SELECT  11 columns  (everything except dedupe_key)
    INSERT  11 columns  (everything except id and occurred_at)

and nothing else. No ``UPDATE``, ``DELETE``, ``TRUNCATE``,
``REFERENCES`` or ``TRIGGER``, at table level or column level.
So a recorded event cannot be altered or removed by the
application, cannot be backdated out of a reporting range, and
cannot be given a caller-chosen primary key.

``dedupe_key`` is writable but **not readable**. Writing it is
how a duplicate delivery is recognised; reading it is not needed
by any tenant-facing query, and withholding it means a merchant
cannot enumerate provider event identifiers through the audit
trail.

No role is created, altered or granted membership. Role
provisioning stays with the operator and with
``scripts/ci_bootstrap_database.py``. No privilege-elevating
function is defined. The webhook verifier and ingestor
identities receive nothing here; see the report for the
deliberate consequence.

Revision ID: c8b4e27a91d6
Revises: a6d1f94c73b2
"""

import sqlalchemy as sa

from alembic import op
from sqlalchemy.dialects import postgresql


revision = "c8b4e27a91d6"
down_revision = "a6d1f94c73b2"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
TABLE = "payment_audit_events"
QUALIFIED = f"{SCHEMA}.{TABLE}"

RUNTIME_ROLE = "payflow_runtime"

DEDUPE_INDEX = "uq_payment_audit_events_dedupe_key"
TENANT_TIME_INDEX = "ix_payment_audit_events_tenant_time"
SUBJECT_INDEX = "ix_payment_audit_events_subject"

ALL_COLUMNS = (
    "id",
    "organization_id",
    "event_type",
    "subject_type",
    "subject_id",
    "related_order_id",
    "actor_type",
    "actor_id",
    "outcome",
    "correlation_id",
    "dedupe_key",
    "event_metadata",
    "occurred_at",
)

# A tenant-scoped read names these. `organization_id` is included
# because it appears in WHERE, and Phase 7G.9 proved PostgreSQL
# requires SELECT on a predicate column just as on a projected
# one. `dedupe_key` is excluded: no tenant-facing query needs it.
SELECT_COLUMNS = (
    "id",
    "organization_id",
    "event_type",
    "subject_type",
    "subject_id",
    "related_order_id",
    "actor_type",
    "actor_id",
    "outcome",
    "correlation_id",
    "event_metadata",
    "occurred_at",
)

# Everything the service writes. `id` and `occurred_at` are
# withheld so the caller can neither choose a primary key nor
# backdate an event.
INSERT_COLUMNS = (
    "organization_id",
    "event_type",
    "subject_type",
    "subject_id",
    "related_order_id",
    "actor_type",
    "actor_id",
    "outcome",
    "correlation_id",
    "dedupe_key",
    "event_metadata",
)

WITHHELD_FROM_SELECT = tuple(
    column for column in ALL_COLUMNS if column not in SELECT_COLUMNS
)

WITHHELD_FROM_INSERT = tuple(
    column for column in ALL_COLUMNS if column not in INSERT_COLUMNS
)

FORBIDDEN_PRIVILEGES = (
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)

FORBIDDEN_GRANTEES = (
    "PUBLIC",
    "payflow_webhook_verifier",
    "payflow_webhook_ingestor",
    "payflow_migrator",
)

REQUIRED_ROLE_ATTRIBUTES = (
    ("rolsuper", False),
    ("rolcreatedb", False),
    ("rolcreaterole", False),
    ("rolreplication", False),
    ("rolbypassrls", False),
    ("rolinherit", False),
    ("rolcanlogin", True),
)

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
    "security.authorization_denied",
)

SUBJECT_TYPES = (
    "payment_order",
    "payment_attempt",
    "provider_event",
    "organization",
)

ACTOR_TYPES = (
    "merchant_user",
    "api_credential",
    "provider",
    "system",
    "anonymous",
)

OUTCOMES = (
    "succeeded",
    "denied",
    "duplicate",
    "conflict",
    "failed",
)

CORRELATION_PATTERN = "^[A-Za-z0-9_-]{8,64}$"
ACTOR_ID_PATTERN = "^[A-Za-z0-9_:-]{1,64}$"

# Run by the operator with the migrator identity, never by the
# runtime role, and deliberately not executed by this migration.
# Retention for a financial audit trail is a compliance decision,
# so the horizon is left to the operator rather than assumed
# here; the statement shows the shape only.
RETENTION_STATEMENT_TEMPLATE = (
    f"DELETE FROM {QUALIFIED} "
    "WHERE occurred_at < now() - interval '<operator horizon>'"
)


class PaymentAuditPreconditionFailed(RuntimeError):
    """The operator-managed role is absent or not as expected."""


def _column_list(columns) -> str:
    return ", ".join(columns)


def _in_list(values) -> str:
    return "'" + "', '".join(values) + "'"


def check_preconditions(bind) -> None:
    """Refuse to grant unless the role is what we were told."""

    row = bind.execute(
        sa.text(
            "SELECT rolsuper, rolcreatedb, rolcreaterole, "
            "rolreplication, rolbypassrls, rolinherit, "
            "rolcanlogin "
            "FROM pg_roles WHERE rolname = :role"
        ),
        {"role": RUNTIME_ROLE},
    ).mappings().first()

    if row is None:
        raise PaymentAuditPreconditionFailed(
            f"Role {RUNTIME_ROLE} does not exist. It is "
            "operator-managed and must be created, with a "
            "securely generated password, before this migration "
            "runs. This migration does not create roles."
        )

    wrong = [
        (name, row[name], expected)
        for name, expected in REQUIRED_ROLE_ATTRIBUTES
        if row[name] is not expected
    ]

    if wrong:
        details = ", ".join(
            f"{name}={actual} (expected {expected})"
            for name, actual, expected in wrong
        )

        raise PaymentAuditPreconditionFailed(
            f"Role {RUNTIME_ROLE} has unexpected attributes: "
            f"{details}. Refusing to grant audit-trail "
            "privileges to a role that is not the constrained "
            "account this migration was reviewed against."
        )

    memberships = bind.execute(
        sa.text(
            """
            WITH RECURSIVE reachable AS (
                SELECT m.roleid, 1 AS depth
                FROM pg_auth_members m
                JOIN pg_roles r ON r.oid = m.member
                WHERE r.rolname = :role
              UNION ALL
                SELECT m.roleid, reachable.depth + 1
                FROM pg_auth_members m
                JOIN reachable ON m.member = reachable.roleid
                WHERE reachable.depth < 16
            )
            SELECT DISTINCT r.rolname
            FROM reachable
            JOIN pg_roles r ON r.oid = reachable.roleid
            ORDER BY r.rolname
            """
        ),
        {"role": RUNTIME_ROLE},
    ).scalars().all()

    if memberships:
        raise PaymentAuditPreconditionFailed(
            f"Role {RUNTIME_ROLE} is a member of "
            f"{sorted(memberships)}. Refusing to grant: a role "
            "membership is a privilege path this grant was not "
            "reviewed against."
        )

    settings = bind.execute(
        sa.text(
            """
            SELECT unnest(s.setconfig)
            FROM pg_db_role_setting s
            JOIN pg_roles r ON r.oid = s.setrole
            WHERE r.rolname = :role
              AND (
                  s.setdatabase = 0
                  OR s.setdatabase = (
                      SELECT oid FROM pg_database
                      WHERE datname = current_database()
                  )
              )
            """
        ),
        {"role": RUNTIME_ROLE},
    ).scalars().all()

    read_only = [
        setting
        for setting in settings
        if setting.replace(" ", "").lower()
        in (
            "default_transaction_read_only=on",
            "default_transaction_read_only=true",
            "default_transaction_read_only=1",
        )
    ]

    if read_only:
        raise PaymentAuditPreconditionFailed(
            f"Role {RUNTIME_ROLE} is configured for read-only "
            "transactions, so it could never use the INSERT "
            "privilege this migration grants. Refusing rather "
            "than deferring the failure to the first payment."
        )


def grant_statements() -> tuple[str, ...]:
    """Render the full statement list, in application order.

    Exposed so tests can assert the exact rendered SQL without
    executing it.
    """

    return (
        f"REVOKE ALL PRIVILEGES ON TABLE {QUALIFIED} "
        f"FROM PUBLIC, {RUNTIME_ROLE}",
        f"GRANT SELECT ({_column_list(SELECT_COLUMNS)}) "
        f"ON TABLE {QUALIFIED} TO {RUNTIME_ROLE}",
        f"GRANT INSERT ({_column_list(INSERT_COLUMNS)}) "
        f"ON TABLE {QUALIFIED} TO {RUNTIME_ROLE}",
    )


def revoke_statements() -> tuple[str, ...]:
    """Render the downgrade revocation."""

    return (
        f"REVOKE ALL PRIVILEGES ON TABLE {QUALIFIED} "
        f"FROM PUBLIC, {RUNTIME_ROLE}",
    )


def upgrade() -> None:
    bind = op.get_bind()

    # Gate before any DDL, so a database whose role does not
    # match the reviewed specification is left untouched.
    check_preconditions(bind)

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
            "event_type", sa.String(length=64), nullable=False
        ),
        sa.Column(
            "subject_type", sa.String(length=32), nullable=False
        ),
        sa.Column(
            "subject_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
        ),
        sa.Column(
            "related_order_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
        ),
        sa.Column(
            "actor_type", sa.String(length=24), nullable=False
        ),
        sa.Column(
            "actor_id", sa.String(length=64), nullable=True
        ),
        sa.Column(
            "outcome", sa.String(length=24), nullable=False
        ),
        sa.Column(
            "correlation_id", sa.String(length=64), nullable=False
        ),
        sa.Column(
            "dedupe_key", sa.String(length=160), nullable=True
        ),
        sa.Column(
            "event_metadata",
            postgresql.JSONB(),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{TABLE}")),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            [f"{SCHEMA}.organizations.id"],
            name=op.f(f"fk_{TABLE}_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            f"event_type IN ({_in_list(EVENT_TYPES)})",
            name=op.f(f"ck_{TABLE}_event_type"),
        ),
        sa.CheckConstraint(
            f"subject_type IN ({_in_list(SUBJECT_TYPES)})",
            name=op.f(f"ck_{TABLE}_subject_type"),
        ),
        sa.CheckConstraint(
            f"actor_type IN ({_in_list(ACTOR_TYPES)})",
            name=op.f(f"ck_{TABLE}_actor_type"),
        ),
        sa.CheckConstraint(
            f"outcome IN ({_in_list(OUTCOMES)})",
            name=op.f(f"ck_{TABLE}_outcome"),
        ),
        sa.CheckConstraint(
            f"correlation_id ~ '{CORRELATION_PATTERN}'",
            name=op.f(f"ck_{TABLE}_correlation_id"),
        ),
        sa.CheckConstraint(
            f"actor_id IS NULL OR actor_id ~ '{ACTOR_ID_PATTERN}'",
            name=op.f(f"ck_{TABLE}_actor_id"),
        ),
        schema=SCHEMA,
    )

    # One audit row per deduplicated delivery per tenant.
    op.execute(
        f"CREATE UNIQUE INDEX {DEDUPE_INDEX} ON {QUALIFIED} "
        "(organization_id, dedupe_key) "
        "WHERE dedupe_key IS NOT NULL"
    )

    op.execute(
        f"CREATE INDEX {TENANT_TIME_INDEX} ON {QUALIFIED} "
        "(organization_id, occurred_at DESC)"
    )

    op.create_index(
        SUBJECT_INDEX,
        TABLE,
        ["organization_id", "subject_type", "subject_id"],
        unique=False,
        schema=SCHEMA,
    )

    for statement in grant_statements():
        op.execute(statement)


def downgrade() -> None:
    """Remove only what this migration created.

    Operational warning: this discards recorded payment audit
    history, which for a financial system is evidence. It is a
    maintenance-window operation and should be preceded by an
    export. The migration cannot enforce that, so it is stated
    here and in the runbook.
    """

    for statement in revoke_statements():
        op.execute(statement)

    op.drop_index(SUBJECT_INDEX, table_name=TABLE, schema=SCHEMA)
    op.execute(f"DROP INDEX {SCHEMA}.{TENANT_TIME_INDEX}")
    op.execute(f"DROP INDEX {SCHEMA}.{DEDUPE_INDEX}")
    op.drop_table(TABLE, schema=SCHEMA)
