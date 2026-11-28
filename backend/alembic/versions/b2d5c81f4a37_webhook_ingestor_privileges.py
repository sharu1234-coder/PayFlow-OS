"""Grant the webhook ingestor role its narrow inbox write.

Revision ID: b2d5c81f4a37
Revises: f1a9d4e82c73

Privilege-only migration. It creates no table, no index, no
constraint, no function and no role.

What this migration is for
--------------------------

The webhook verifier process performs exactly one write: a
unique-constrained insert into payflow.provider_event_inbox
recording one authenticated delivery, plus the read-back that
insert needs to decide replay. Neither identity already in play
can supply it:

    payflow_webhook_verifier reads sealed provider secrets and is
    read-only by design. Granting it a write would mean the
    identity that can read a signing secret can also write, which
    is the opposite of the separation f1a9d4e82c73 established.

    payflow_runtime is the merchant application's identity. It
    reaches every user, session, organization and payment.
    Handing it to the verifier would undo the process split: a
    compromised verifier would then hold the merchant
    application's full database identity.

So the write gets its own principal. The end state on the inbox
table is:

    payflow_migrator            owner                 (unchanged)
    payflow_runtime             table SELECT, INSERT  (unchanged)
    payflow_webhook_verifier    NOTHING               (unchanged)
    PUBLIC                      NOTHING               (unchanged)
    payflow_webhook_ingestor    8 col SELECT,
                                10 col INSERT         (this one)

Why those exact columns
-----------------------

Derived from the statements app/services/webhook_inbox.py
actually emits, by compiling them - not from the model, which
declares twelve columns. tests/test_webhook_ingest_projection.py
captures both statements from a recording session and compares
them against these lists in both directions, so the grant and
the code cannot drift apart silently.

INSERT names ten columns. `id` is among them because the model
carries a Python-side default, so SQLAlchemy sends it rather
than letting the server default fill it; a grant derived from
"columns without defaults" would be wrong and the insert would
fail with insufficient_privilege at runtime.

SELECT needs eight: `id` for the RETURNING clause and the
receipt, three identity columns that appear in the WHERE clause,
and four that carry the business content the replay decision
compares. PostgreSQL requires SELECT privilege on every column a
query references, including columns appearing only in WHERE, so
moving the comparison into SQL would not narrow this.

What this migration deliberately does NOT do
--------------------------------------------

- No table-wide SELECT or INSERT. Column lists only, so a column
  added later is not granted by default and fails loudly.
- No SELECT on status or processed_at. The
  status_timestamp_match CHECK ties them together, so they encode
  one fact: whether the delivery has been handled. The identity
  that records a delivery has no business observing that, and is
  told neither half of it.
- No INSERT on processed_at or received_at. Combined with the
  CHECK, withholding processed_at bounds the only status this
  role can write to 'received': it cannot author a delivery that
  is already marked handled.
- No UPDATE, so a recorded delivery is immutable.
- No DELETE and no TRUNCATE, so delivery evidence cannot be
  erased.
- No REFERENCES and no TRIGGER.
- Nothing on any other table, no EXECUTE on any function and no
  sequence privilege. `id` is a client-generated UUID, so no
  sequence is involved.
- No grant to payflow_runtime, payflow_migrator,
  payflow_webhook_verifier or PUBLIC, and no change to any
  existing role's privileges. The REVOKE below names the
  ingestor role only.
- No role creation and no password. The role and its password
  are operator-managed, out of band, because a password must
  never enter the repository. CONNECT on the database and USAGE
  on the payflow schema are operator steps for the same reason:
  a deployment that applies migrations alone gets the grants but
  cannot connect or reach the schema, which fails closed.

Preconditions
-------------

The grants are refused unless the operator-managed role already
exists with the expected attributes and no role memberships. A
narrow column grant is only as narrow as the role receiving it;
a superuser or a role that inherits another role's privileges
would make it meaningless. The role is also refused if it is
configured for read-only transactions, because every insert
would then fail at delivery time rather than here.

The check runs first and raises, so the transaction applies
either all of the grants or none of them.

Downgrade
---------

Revokes only what this migration granted. It does not drop the
role, because the role is operator-managed and may hold
operator-granted CONNECT and USAGE that this migration never
created and must not silently discard.
"""

from alembic import op


revision = "b2d5c81f4a37"
down_revision = "f1a9d4e82c73"
branch_labels = None
depends_on = None


SCHEMA = "payflow"

INGEST_ROLE = "payflow_webhook_ingestor"

INBOX_TABLE = "provider_event_inbox"

# The read-back projection, column for column. Eight.
INBOX_SELECT_COLUMNS = (
    "id",
    "organization_id",
    "provider_code",
    "event_id",
    "event_type",
    "provider_object_id",
    "occurred_at",
    "payload_sha256",
)

# The insert's named columns. Ten: the eight above plus signed_at,
# which is recorded but never compared, and status, which is
# bounded to 'received' by the CHECK because processed_at is
# withheld.
INBOX_INSERT_COLUMNS = INBOX_SELECT_COLUMNS + (
    "signed_at",
    "status",
)

# Held back on purpose. Named here so each omission is a decision
# with a test behind it rather than an oversight.
WITHHELD_SELECT_COLUMNS = (
    "signed_at",
    "status",
    "received_at",
    "processed_at",
)

WITHHELD_INSERT_COLUMNS = ("received_at", "processed_at")

# Privileges that must never appear in this migration's SQL.
FORBIDDEN_PRIVILEGES = (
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

# Attribute columns checked before granting, with the only value
# each is allowed to have.
REQUIRED_ROLE_ATTRIBUTES = (
    ("rolsuper", False),
    ("rolcreatedb", False),
    ("rolcreaterole", False),
    ("rolreplication", False),
    ("rolbypassrls", False),
    ("rolinherit", False),
    ("rolcanlogin", True),
)


class IngestorRolePreconditionFailed(RuntimeError):
    """The operator-managed role is absent or not as expected."""


def _column_list(columns) -> str:
    return ", ".join(columns)


def check_preconditions(bind) -> None:
    """Refuse to grant unless the role is what we were told."""

    from sqlalchemy import text

    row = bind.execute(
        text(
            "SELECT rolsuper, rolcreatedb, rolcreaterole, "
            "rolreplication, rolbypassrls, rolinherit, "
            "rolcanlogin "
            "FROM pg_roles WHERE rolname = :role"
        ),
        {"role": INGEST_ROLE},
    ).mappings().first()

    if row is None:
        raise IngestorRolePreconditionFailed(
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

        raise IngestorRolePreconditionFailed(
            f"Role {INGEST_ROLE} has unexpected attributes: "
            f"{details}. Refusing to grant a write on the "
            "verified event inbox to a role that is not the "
            "constrained account this migration was reviewed "
            "against."
        )

    # Memberships are checked transitively. A role that inherits
    # from, or can SET ROLE to, another role is not the isolated
    # account this grant was reviewed against.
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
        raise IngestorRolePreconditionFailed(
            f"Role {INGEST_ROLE} is a member of "
            f"{sorted(memberships)}. Refusing to grant: a role "
            "membership is a privilege path this grant was not "
            "reviewed against."
        )

    # A role forced into read-only transactions can never use an
    # INSERT privilege. Granting one anyway would move the
    # failure from here to the first live delivery.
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
        raise IngestorRolePreconditionFailed(
            f"Role {INGEST_ROLE} is configured for read-only "
            "transactions, so it could never use the INSERT "
            "privilege this migration grants. Refusing rather "
            "than deferring the failure to the first delivery."
        )


def grant_statements() -> tuple[str, ...]:
    """The exact SQL this migration applies, in order.

    Returned as data so an offline test can assert the whole
    list without a database.
    """

    return (
        # Revoke first, so the end state does not depend on
        # whatever the role happened to hold before. This names
        # the ingestor role only, so no other role's privileges
        # are touched.
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"{SCHEMA}.{INBOX_TABLE} "
        f"FROM {INGEST_ROLE}",
        f"GRANT SELECT ({_column_list(INBOX_SELECT_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{INBOX_TABLE} "
        f"TO {INGEST_ROLE}",
        f"GRANT INSERT ({_column_list(INBOX_INSERT_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{INBOX_TABLE} "
        f"TO {INGEST_ROLE}",
    )


def revoke_statements() -> tuple[str, ...]:
    """The exact SQL the downgrade applies.

    The role itself is left in place: it is operator-managed, and
    dropping it would discard operator-granted CONNECT and USAGE
    that this migration never created.
    """

    return (
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"{SCHEMA}.{INBOX_TABLE} "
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
