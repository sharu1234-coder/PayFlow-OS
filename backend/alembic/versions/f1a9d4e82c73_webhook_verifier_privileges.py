"""Grant the webhook verifier role column-level SELECT.

Revision ID: f1a9d4e82c73
Revises: e7c3b58a1f94

Privilege-only migration. It creates no table, no index, no
constraint, no function and no role.

What this migration is for
--------------------------

Verifying a provider webhook signature needs the sealed signing
secret, which lives in payflow.provider_webhook_credentials. The
application's own role, payflow_runtime, holds no privilege of
any kind on that table and this migration does not change that:
payflow_runtime is the account behind every merchant-facing
route, every identity write and every payment write, so a flaw
anywhere on that surface must not be able to reach a signing
secret.

Instead the privilege goes to a separate, login-only role that
does nothing else. The end state is:

    payflow_runtime             NOTHING        (unchanged)
    payflow_migrator            owner          (unchanged)
    PUBLIC                      NOTHING        (unchanged)
    payflow_webhook_verifier    column SELECT  (this migration)

What this migration deliberately does NOT do
--------------------------------------------

- No table-wide SELECT. Column lists only, so a column added
  later is not granted by default.
- No INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES or TRIGGER,
  anywhere, to anyone.
- No access to provider_webhook_credentials.provisioned_by. The
  verifier does not need to know which workflow issued a
  credential, so it is not told.
- No grant to payflow_runtime, payflow_migrator or PUBLIC.
- No role creation and no password. The role and its password
  are operator-managed, out of band, because a password must
  never enter the repository. CONNECT on the database and USAGE
  on the payflow schema are operator steps for the same reason:
  a deployment that applies migrations alone gets the grants but
  cannot connect or reach the schema, which fails closed.

Preconditions
-------------

The grants are refused unless the operator-managed role already
exists with the expected attributes and no role memberships.
Granting column SELECT on sealed secrets to a role that turned
out to be a superuser, or that inherits another role's
privileges, would be meaningless. The check runs first and
raises, so the transaction applies either all of the grants or
none of them.

Downgrade
---------

Revokes only what this migration granted. It does not drop the
role, because the role is operator-managed and may hold
operator-granted CONNECT and USAGE that this migration never
created and must not silently discard.
"""

from alembic import op


revision = "f1a9d4e82c73"
down_revision = "e7c3b58a1f94"
branch_labels = None
depends_on = None


SCHEMA = "payflow"

VERIFIER_ROLE = "payflow_webhook_verifier"

CREDENTIAL_TABLE = "provider_webhook_credentials"
ENDPOINT_TABLE = "provider_webhook_endpoints"

# Every column app/services/provider_webhook_credentials.py names
# in the SELECT that resolves an endpoint by its selector token.
# The endpoint table holds no secret: only a digest of the token,
# from which no working URL can be recovered.
ENDPOINT_SELECT_COLUMNS = (
    "id",
    "organization_id",
    "provider_code",
    "provider_account_ref",
    "endpoint_token_sha256",
    "status",
    "created_at",
    "disabled_at",
)

# Every column _resolve_versions names, and no others. Derived
# from the statement the application actually emits rather than
# from the table definition, which is why provisioned_by is
# absent: nothing on the verification path reads it.
CREDENTIAL_SELECT_COLUMNS = (
    "id",
    "organization_id",
    "endpoint_id",
    "version",
    "status",
    "key_id",
    "nonce",
    "ciphertext",
    "aad_sha256",
    "created_at",
    "activated_at",
    "retired_at",
    "revoked_at",
    "verification_grace_until",
)

# Held back on purpose. Named here so the omission is a decision
# with a test behind it rather than an oversight.
WITHHELD_CREDENTIAL_COLUMNS = ("provisioned_by",)

# Privileges that must never appear in this migration's SQL.
FORBIDDEN_PRIVILEGES = (
    "INSERT",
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


class VerifierRolePreconditionFailed(RuntimeError):
    """The operator-managed role is absent or not as expected."""


def _column_list(columns) -> str:
    return ", ".join(columns)


def check_preconditions(bind) -> None:
    """Refuse to grant unless the role is what we were told.

    Checked against pg_roles rather than assumed. A grant of
    column SELECT on sealed secrets is only as strong as the
    role receiving it, so the role's attributes are part of this
    migration's security contract even though it does not set
    them.
    """

    from sqlalchemy import text

    row = bind.execute(
        text(
            "SELECT rolsuper, rolcreatedb, rolcreaterole, "
            "rolreplication, rolbypassrls, rolinherit, "
            "rolcanlogin "
            "FROM pg_roles WHERE rolname = :role"
        ),
        {"role": VERIFIER_ROLE},
    ).mappings().first()

    if row is None:
        raise VerifierRolePreconditionFailed(
            f"Role {VERIFIER_ROLE} does not exist. It is "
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

        raise VerifierRolePreconditionFailed(
            f"Role {VERIFIER_ROLE} has unexpected attributes: "
            f"{details}. Refusing to grant column SELECT on "
            "sealed provider secrets to a role that is not the "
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
        {"role": VERIFIER_ROLE},
    ).scalars().all()

    if memberships:
        raise VerifierRolePreconditionFailed(
            f"Role {VERIFIER_ROLE} is a member of "
            f"{sorted(memberships)}. Refusing to grant: a role "
            "membership is a privilege path this grant was not "
            "reviewed against."
        )


def grant_statements() -> tuple[str, ...]:
    """The exact SQL this migration applies, in order.

    Returned as data so an offline test can assert the whole
    list without a database.
    """

    statements = []

    for table, columns in (
        (ENDPOINT_TABLE, ENDPOINT_SELECT_COLUMNS),
        (CREDENTIAL_TABLE, CREDENTIAL_SELECT_COLUMNS),
    ):
        # Revoke first, so the end state does not depend on
        # whatever the role happened to hold before. This touches
        # the verifier role only.
        statements.append(
            "REVOKE ALL PRIVILEGES ON TABLE "
            f"{SCHEMA}.{table} "
            f"FROM {VERIFIER_ROLE}"
        )

        statements.append(
            f"GRANT SELECT ({_column_list(columns)}) "
            f"ON TABLE {SCHEMA}.{table} "
            f"TO {VERIFIER_ROLE}"
        )

    return tuple(statements)


def revoke_statements() -> tuple[str, ...]:
    """The exact SQL the downgrade applies.

    The role itself is left in place: it is operator-managed, and
    dropping it would discard operator-granted CONNECT and USAGE
    that this migration never created.
    """

    return tuple(
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"{SCHEMA}.{table} "
        f"FROM {VERIFIER_ROLE}"
        for table in (ENDPOINT_TABLE, CREDENTIAL_TABLE)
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
        {"role": VERIFIER_ROLE},
    ).first()

    if exists is None:
        # Nothing to revoke from. Not an error: the operator may
        # have already removed the role.
        return

    for statement in revoke_statements():
        op.execute(statement)
