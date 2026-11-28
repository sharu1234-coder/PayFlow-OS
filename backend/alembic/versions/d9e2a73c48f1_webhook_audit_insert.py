"""Let the webhook ingest identity write its own audit rows.

Revision ID: d9e2a73c48f1
Revises: c8b4e27a91d6

Privilege-only migration. It creates no table, no index, no
constraint, no function, no sequence and no role, and it alters no
column.

What this migration is for
--------------------------

Phase 7G.11 built the payment audit trail but left webhook
receipt and authentication out of it, because the verifier
process writes as ``payflow_webhook_ingestor`` and that identity
held privileges on exactly one table -- the reviewed Phase 7G.6E
boundary. Recording a delivery in the trail needs an ``INSERT``
on a second table, which was stopped and reported rather than
taken. Phase 7G.12 approves it, narrowly.

The end state on ``payflow.payment_audit_events``:

    payflow_migrator            owner                 (unchanged)
    payflow_runtime             12 col SELECT,
                                11 col INSERT         (unchanged)
    payflow_webhook_verifier    NOTHING               (unchanged)
    PUBLIC                      NOTHING               (unchanged)
    payflow_webhook_ingestor    10 col INSERT,
                                NO SELECT             (this one)

Why ten columns, and why no SELECT at all
-----------------------------------------

The ten are exactly what ``app/services/webhook_audit.py`` names,
which is ``payment_audit.INGESTOR_INSERT_COLUMNS``. A test
compares the two lists in both directions, so the grant and the
statement cannot drift apart.

``related_order_id`` is **not** granted. A webhook delivery has no
payment order -- linking a provider event to an order is a
separate, still-disabled boundary -- so the column is never
written here. PostgreSQL checks ``INSERT`` privilege per named
column, so a future statement that starts naming it is refused
rather than silently accepted, which is the behaviour this
omission is for.

``id`` and ``occurred_at`` are not granted, as for the runtime
role: both are server-side, so this identity cannot choose a
primary key or backdate a delivery out of a reporting range.

No ``SELECT`` on any column. The verifier process is the one that
accepts unauthenticated traffic, and it must not be able to read
stored state back out. This is not a formality -- it constrains
the code: the ordinary deduplicated write path carries a
``RETURNING id`` clause, PostgreSQL requires ``SELECT`` on every
column a statement references including one that appears only in
``RETURNING``, so that path is refused with 42501 for this
identity. ``record_blind_deduplicated_event`` exists because of
this grant's shape, and takes its new-versus-duplicate decision
from the affected row count instead.

Withholding ``SELECT`` on ``dedupe_key`` in particular means this
identity cannot enumerate which provider event identifiers are
already recorded, which is exactly the lookup an attacker with a
leaked endpoint token would want.

What this migration deliberately does NOT do
--------------------------------------------

- No table-wide privilege of any kind. Column lists only, so a
  column added to this table later is not granted by default.
- No ``SELECT``, ``UPDATE``, ``DELETE``, ``TRUNCATE``,
  ``REFERENCES`` or ``TRIGGER``. A recorded delivery cannot be
  read back, altered or erased by this identity.
- Nothing on any other table, no ``EXECUTE`` on any function and
  no sequence privilege. ``id`` comes from
  ``gen_random_uuid()``, a built-in, so no sequence is involved.
- No change to ``payflow.provider_event_inbox``. The Phase 7G.6E
  boundary stays exactly 8-column ``SELECT`` and 10-column
  ``INSERT``, and a precondition below refuses to run if it has
  already moved.
- No change to ``payflow.audit_events``. The identity trail's
  restricted append-only boundary is untouched, and this
  migration issues no statement naming that table.
- No grant to ``payflow_runtime``, ``payflow_migrator``,
  ``payflow_webhook_verifier`` or ``PUBLIC``. The ``REVOKE``
  below names the ingestor role only, so no other role's
  privileges are touched.
- No role creation and no password.

Preconditions
-------------

Three, all refusing rather than proceeding:

1. The operator-managed role exists with the expected
   attributes -- not a superuser, not inheriting, not
   ``BYPASSRLS`` -- and holds no role membership. A narrow column
   grant is only as narrow as the role receiving it.
2. The role is not configured for read-only transactions, which
   would move the failure from here to the first live delivery.
3. The inbox boundary this grant is reviewed alongside is still
   exactly 8 readable and 10 writable columns. If someone has
   already widened it, the premise of "narrowly scoped" no longer
   holds and this migration stops.

The checks run before any grant, so the transaction applies
either all of them or none.

Downgrade
---------

Revokes only what this migration granted, on this one table. It
does not drop the role and does not touch the inbox grants.
"""

from alembic import op


revision = "d9e2a73c48f1"
down_revision = "c8b4e27a91d6"
branch_labels = None
depends_on = None


SCHEMA = "payflow"

INGEST_ROLE = "payflow_webhook_ingestor"

AUDIT_TABLE = "payment_audit_events"

INBOX_TABLE = "provider_event_inbox"

# Exactly app.services.payment_audit.INGESTOR_INSERT_COLUMNS. Kept
# as a literal here so the migration can be read without importing
# application code, and compared against it by a test.
AUDIT_INSERT_COLUMNS = (
    "organization_id",
    "event_type",
    "subject_type",
    "subject_id",
    "actor_type",
    "actor_id",
    "outcome",
    "correlation_id",
    "dedupe_key",
    "event_metadata",
)

# Held back on purpose, each with a test behind it.
WITHHELD_INSERT_COLUMNS = (
    "id",
    "related_order_id",
    "occurred_at",
)

# This identity receives no read privilege whatsoever.
AUDIT_SELECT_COLUMNS = ()

# Privileges that must never appear in this migration's SQL.
FORBIDDEN_PRIVILEGES = (
    "SELECT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)

# Roles this migration must never grant anything to.
FORBIDDEN_GRANTEES = (
    "payflow_runtime",
    "payflow_migrator",
    "payflow_webhook_verifier",
    "PUBLIC",
)

# Tables this migration must never name.
FORBIDDEN_TABLES = (
    "audit_events",
    "provider_event_inbox",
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

# The Phase 7G.6E boundary, restated so this migration can refuse
# to proceed if it has already moved.
EXPECTED_INBOX_SELECT = 8
EXPECTED_INBOX_INSERT = 10


class WebhookAuditPreconditionFailed(RuntimeError):
    """The target role or the inbox boundary is not as reviewed."""


def _column_list(columns) -> str:
    return ", ".join(columns)


def _role_attributes(bind):
    from sqlalchemy import text

    return bind.execute(
        text(
            "SELECT rolsuper, rolcreatedb, rolcreaterole, "
            "rolreplication, rolbypassrls, rolinherit, "
            "rolcanlogin "
            "FROM pg_roles WHERE rolname = :role"
        ),
        {"role": INGEST_ROLE},
    ).mappings().first()


def _column_privilege_count(bind, *, table, privilege):
    """How many columns of one table the role holds a privilege on.

    Counted from ``information_schema`` rather than
    ``has_column_privilege`` over a hardcoded column list, so a
    column added to the table later is included in the count and a
    widened grant is detected rather than missed.
    """

    from sqlalchemy import text

    return bind.execute(
        text(
            """
            SELECT count(*)
            FROM information_schema.columns c
            WHERE c.table_schema = :schema
              AND c.table_name = :table
              AND has_column_privilege(
                      :role,
                      format('%I.%I', :schema, :table),
                      c.column_name,
                      :privilege
                  )
            """
        ),
        {
            "schema": SCHEMA,
            "table": table,
            "role": INGEST_ROLE,
            "privilege": privilege,
        },
    ).scalar_one()


def check_preconditions(bind) -> None:
    """Refuse to grant unless every premise still holds."""

    from sqlalchemy import text

    row = _role_attributes(bind)

    if row is None:
        raise WebhookAuditPreconditionFailed(
            f"Role {INGEST_ROLE} does not exist. It is "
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

        raise WebhookAuditPreconditionFailed(
            f"Role {INGEST_ROLE} has unexpected attributes: "
            f"{details}. Refusing to grant a write on the payment "
            "audit trail to a role that is not the constrained "
            "account this migration was reviewed against."
        )

    memberships = bind.execute(
        text(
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
        {"role": INGEST_ROLE},
    ).scalars().all()

    if memberships:
        raise WebhookAuditPreconditionFailed(
            f"Role {INGEST_ROLE} is a member of "
            f"{sorted(memberships)}. Refusing to grant: a role "
            "membership is a privilege path this grant was not "
            "reviewed against."
        )

    settings = bind.execute(
        text(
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
        {"role": INGEST_ROLE},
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
        raise WebhookAuditPreconditionFailed(
            f"Role {INGEST_ROLE} is configured for read-only "
            "transactions, so it could never use the INSERT "
            "privilege this migration grants. Refusing rather "
            "than deferring the failure to the first delivery."
        )

    # The third precondition: this grant is "narrowly scoped" only
    # relative to the boundary it is added to. If the inbox grant
    # has already been widened, that premise is gone.
    inbox_select = _column_privilege_count(
        bind,
        table=INBOX_TABLE,
        privilege="SELECT",
    )

    inbox_insert = _column_privilege_count(
        bind,
        table=INBOX_TABLE,
        privilege="INSERT",
    )

    if (inbox_select, inbox_insert) != (
        EXPECTED_INBOX_SELECT,
        EXPECTED_INBOX_INSERT,
    ):
        raise WebhookAuditPreconditionFailed(
            f"Role {INGEST_ROLE} holds SELECT on {inbox_select} "
            f"and INSERT on {inbox_insert} columns of "
            f"{SCHEMA}.{INBOX_TABLE}, but the reviewed Phase "
            f"7G.6E boundary is {EXPECTED_INBOX_SELECT} and "
            f"{EXPECTED_INBOX_INSERT}. Refusing to extend an "
            "identity whose existing boundary has already moved."
        )


def grant_statements() -> tuple[str, ...]:
    """The exact SQL this migration applies, in order.

    Returned as data so an offline test can assert the whole list
    without a database.
    """

    return (
        # Revoke first, so the end state does not depend on
        # whatever the role happened to hold before. Names the
        # ingestor role and this one table only.
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"{SCHEMA}.{AUDIT_TABLE} "
        f"FROM {INGEST_ROLE}",
        f"GRANT INSERT ({_column_list(AUDIT_INSERT_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{AUDIT_TABLE} "
        f"TO {INGEST_ROLE}",
    )


def revoke_statements() -> tuple[str, ...]:
    """The exact SQL the downgrade applies.

    The role is left in place: it is operator-managed and still
    holds the inbox grants, which this migration never created and
    must not discard.
    """

    return (
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"{SCHEMA}.{AUDIT_TABLE} "
        f"FROM {INGEST_ROLE}",
    )


def upgrade() -> None:
    check_preconditions(op.get_bind())

    for statement in grant_statements():
        op.execute(statement)


def downgrade() -> None:
    from sqlalchemy import text

    bind = op.get_bind()

    exists = bind.execute(
        text("SELECT 1 FROM pg_roles WHERE rolname = :role"),
        {"role": INGEST_ROLE},
    ).first()

    if exists is None:
        # Nothing to revoke from. Not an error: the operator may
        # have already removed the role.
        return

    for statement in revoke_statements():
        op.execute(statement)
