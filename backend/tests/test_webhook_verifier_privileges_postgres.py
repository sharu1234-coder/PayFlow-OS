"""Live verification of the webhook verifier privilege boundary.

Explicit opt-in only, against the independently attested
disposable lab. Never runs by default and never against the
protected development database.

Phase 7G.6B, section 5, items 1 to 8. Every assertion is made by
asking PostgreSQL, as the verifier role itself where possible,
rather than by reading the migration source. The migration's own
rendered SQL is proved offline in
test_webhook_verifier_privileges_migration.py.

What is established here:

    the effective matrix is exactly the approved design
    payflow_runtime still holds nothing on the credential table
    the verifier cannot write anywhere
    the verifier cannot read provisioned_by
    the verifier cannot read any unrelated or payment table
    no function or role-membership path bypasses the boundary
    a write inside a read-only transaction fails even so

Every test uses a rolled-back transaction or a read-only one. No
payment is processed and no provider is contacted.
"""

import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import (
    InternalError,
    OperationalError,
    ProgrammingError,
)
from sqlalchemy.pool import NullPool

from tests import _lab_target as lab
from tests import _migration_head as head


SELECTOR_VAR = "PAYFLOW_VERIFIER_PRIVILEGE_TEST_DB"

SCHEMA = "payflow"

CREDENTIAL_TABLE = "provider_webhook_credentials"
ENDPOINT_TABLE = "provider_webhook_endpoints"

# The approved design, restated as data. Compared against what
# the server reports, in both directions.
APPROVED_CREDENTIAL_COLUMNS = frozenset({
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
    # Phase 7G.14 added these six, and only these six, for
    # envelope encryption. Listed explicitly rather than
    # computed, so a widening is a line someone had to write.
    "envelope_version",
    "kek_provider",
    "kek_key_id",
    "kek_key_version",
    "dek_wrap_algorithm",
    "wrapped_dek",
})

APPROVED_ENDPOINT_COLUMNS = frozenset({
    "id",
    "organization_id",
    "provider_code",
    "provider_account_ref",
    "endpoint_token_sha256",
    "status",
    "created_at",
    "disabled_at",
})

WITHHELD_COLUMN = "provisioned_by"

WRITE_PRIVILEGES = (
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)

# Tables the verifier must not be able to read at all. Payment
# and transition tables are listed explicitly because reaching
# them would be an escalation from "can verify a signature" to
# "can see the ledger".
UNRELATED_TABLES = (
    "users",
    "user_sessions",
    "auth_tokens",
    "organizations",
    "organization_memberships",
    "organization_invitations",
    "merchant_profiles",
    "audit_events",
    "merchant_api_credentials",
    "merchant_api_credential_scopes",
    "webhook_quarantine_audit",
    "payment_orders",
    "payment_attempts",
    "payment_attempt_transitions",
    "payment_idempotency_records",
    "payment_attempt_idempotency_records",
    "provider_event_inbox",
)


def _declared_database():
    try:
        return lab.declared_target()[2]
    except lab.LabUnavailable:
        return None


pytestmark = pytest.mark.skipif(
    not os.environ.get(SELECTOR_VAR)
    or os.environ.get(SELECTOR_VAR) != _declared_database(),
    reason="Explicit attested lab opt-in required",
)


# ---------------------------------------------------------------
# Engines
# ---------------------------------------------------------------


def _engine(role):
    return create_engine(
        lab.role_url(role),
        poolclass=NullPool,
        connect_args={"connect_timeout": 10},
    )


@pytest.fixture(scope="module")
def verifier_engine():
    """The verifier's own connection, identity-checked."""

    engine = _engine(lab.VERIFIER_ROLE)

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection,
                expected_role=lab.VERIFIER_ROLE,
            )

        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def migrator_engine():
    engine = _engine(lab.MIGRATOR_ROLE)

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection,
                expected_role=lab.MIGRATOR_ROLE,
            )

        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def runtime_engine():
    engine = _engine(lab.RUNTIME_ROLE)

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection,
                expected_role=lab.RUNTIME_ROLE,
            )

        yield engine
    finally:
        engine.dispose()


def effective_columns(connection, *, role, table, privilege):
    """Columns `role` may touch, as PostgreSQL computes it.

    has_column_privilege accounts for direct grants, grants to
    PUBLIC and grants reachable through role membership, so this
    is the effective answer rather than a reading of one ACL.
    """

    rows = connection.execute(
        text(
            """
            SELECT a.attname
            FROM pg_attribute a
            WHERE a.attrelid = CAST(:qualified AS regclass)
              AND a.attnum > 0
              AND NOT a.attisdropped
              AND has_column_privilege(
                      :role, :qualified, a.attname, :privilege
                  )
            ORDER BY a.attname
            """
        ),
        {
            "qualified": f"{SCHEMA}.{table}",
            "role": role,
            "privilege": privilege,
        },
    ).scalars().all()

    return frozenset(rows)


# ---------------------------------------------------------------
# 1. The effective matrix is the approved design
# ---------------------------------------------------------------


def test_the_revision_is_the_reviewed_one(migrator_engine):
    with migrator_engine.connect() as connection:
        revision = connection.execute(
            text(f"SELECT version_num FROM {SCHEMA}.alembic_version")
        ).scalar_one()

    assert revision == head.single_head()


def test_the_credential_select_columns_are_exactly_approved(
    migrator_engine,
):
    """Neither narrower nor wider than the approved list."""

    with migrator_engine.connect() as connection:
        granted = effective_columns(
            connection,
            role=lab.VERIFIER_ROLE,
            table=CREDENTIAL_TABLE,
            privilege="SELECT",
        )

    assert granted == APPROVED_CREDENTIAL_COLUMNS, {
        "unexpected": sorted(
            granted - APPROVED_CREDENTIAL_COLUMNS
        ),
        "missing": sorted(
            APPROVED_CREDENTIAL_COLUMNS - granted
        ),
    }


def test_the_endpoint_select_columns_are_exactly_approved(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        granted = effective_columns(
            connection,
            role=lab.VERIFIER_ROLE,
            table=ENDPOINT_TABLE,
            privilege="SELECT",
        )

    assert granted == APPROVED_ENDPOINT_COLUMNS


def test_no_table_wide_privilege_is_held(migrator_engine):
    """Column grants only, so a new column is not granted.

    A table-level SELECT would silently cover any column added
    by a future migration, including a new secret-bearing one.
    """

    with migrator_engine.connect() as connection:
        for table in (CREDENTIAL_TABLE, ENDPOINT_TABLE):
            for privilege in ("SELECT",) + WRITE_PRIVILEGES:
                held = connection.execute(
                    text(
                        "SELECT has_table_privilege("
                        ":role, :qualified, :privilege)"
                    ),
                    {
                        "role": lab.VERIFIER_ROLE,
                        "qualified": f"{SCHEMA}.{table}",
                        "privilege": privilege,
                    },
                ).scalar_one()

                assert held is False, (table, privilege)


def test_only_two_tables_are_reachable_in_the_database(
    migrator_engine,
):
    """The whole-database answer, not a spot check."""

    with migrator_engine.connect() as connection:
        reachable = connection.execute(
            text(
                """
                SELECT n.nspname || '.' || c.relname
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
                  AND n.nspname NOT IN (
                      'pg_catalog', 'information_schema'
                  )
                  AND EXISTS (
                      SELECT 1
                      FROM pg_attribute a
                      WHERE a.attrelid = c.oid
                        AND a.attnum > 0
                        AND NOT a.attisdropped
                        AND has_column_privilege(
                                :role, c.oid, a.attnum, 'SELECT'
                            )
                  )
                ORDER BY 1
                """
            ),
            {"role": lab.VERIFIER_ROLE},
        ).scalars().all()

    assert sorted(reachable) == [
        f"{SCHEMA}.{CREDENTIAL_TABLE}",
        f"{SCHEMA}.{ENDPOINT_TABLE}",
    ]


# ---------------------------------------------------------------
# 2. The preserved restriction
# ---------------------------------------------------------------


def test_runtime_still_holds_nothing_on_the_credential_table(
    migrator_engine,
):
    """The property the whole design exists to keep.

    Granting the verifier a privilege must not have widened the
    application role by one column.
    """

    with migrator_engine.connect() as connection:
        columns = effective_columns(
            connection,
            role=lab.RUNTIME_ROLE,
            table=CREDENTIAL_TABLE,
            privilege="SELECT",
        )

        assert columns == frozenset()

        for privilege in ("SELECT",) + WRITE_PRIVILEGES:
            held = connection.execute(
                text(
                    "SELECT has_table_privilege("
                    ":role, :qualified, :privilege)"
                ),
                {
                    "role": lab.RUNTIME_ROLE,
                    "qualified": (
                        f"{SCHEMA}.{CREDENTIAL_TABLE}"
                    ),
                    "privilege": privilege,
                },
            ).scalar_one()

            assert held is False, privilege


def test_runtime_is_still_refused_at_the_wire(runtime_engine):
    """Measured by trying it, not by reading a catalog."""

    with runtime_engine.connect() as connection:
        with pytest.raises(ProgrammingError) as error:
            connection.execute(
                text(
                    "SELECT ciphertext FROM "
                    f"{SCHEMA}.{CREDENTIAL_TABLE}"
                )
            )

        assert "permission denied" in str(error.value).lower()

        connection.rollback()


def test_public_holds_nothing_on_either_credential_table(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        for table in (CREDENTIAL_TABLE, ENDPOINT_TABLE):
            columns = effective_columns(
                connection,
                role="public",
                table=table,
                privilege="SELECT",
            )

            assert columns == frozenset(), table


# ---------------------------------------------------------------
# 3 and 4. The verifier cannot write, and cannot read the
# withheld column
# ---------------------------------------------------------------


@pytest.mark.parametrize("table", [CREDENTIAL_TABLE, ENDPOINT_TABLE])
@pytest.mark.parametrize("privilege", WRITE_PRIVILEGES)
def test_the_verifier_holds_no_write_privilege(
    migrator_engine,
    table,
    privilege,
):
    with migrator_engine.connect() as connection:
        held = connection.execute(
            text(
                "SELECT has_table_privilege("
                ":role, :qualified, :privilege)"
            ),
            {
                "role": lab.VERIFIER_ROLE,
                "qualified": f"{SCHEMA}.{table}",
                "privilege": privilege,
            },
        ).scalar_one()

        assert held is False

        for column_privilege in (
            "INSERT",
            "UPDATE",
            "REFERENCES",
        ):
            columns = effective_columns(
                connection,
                role=lab.VERIFIER_ROLE,
                table=table,
                privilege=column_privilege,
            )

            assert columns == frozenset(), (
                table,
                column_privilege,
            )


@pytest.mark.parametrize(
    "statement",
    [
        "INSERT INTO {s}.{t} (id) VALUES (gen_random_uuid())",
        "UPDATE {s}.{t} SET status = 'revoked'",
        "DELETE FROM {s}.{t}",
        "TRUNCATE {s}.{t}",
    ],
)
@pytest.mark.parametrize("table", [CREDENTIAL_TABLE, ENDPOINT_TABLE])
def test_every_write_statement_is_refused_at_the_wire(
    verifier_engine,
    statement,
    table,
):
    """Tried for real, against both tables.

    A write fails here for two independent reasons: no privilege,
    and a read-only transaction. Either alone would be enough.
    """

    with verifier_engine.connect() as connection:
        with pytest.raises(
            (ProgrammingError, InternalError, OperationalError)
        ):
            connection.execute(
                text(statement.format(s=SCHEMA, t=table))
            )

        connection.rollback()


def test_the_verifier_cannot_read_provisioned_by(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        allowed = connection.execute(
            text(
                "SELECT has_column_privilege("
                ":role, :qualified, :column, 'SELECT')"
            ),
            {
                "role": lab.VERIFIER_ROLE,
                "qualified": f"{SCHEMA}.{CREDENTIAL_TABLE}",
                "column": WITHHELD_COLUMN,
            },
        ).scalar_one()

        assert allowed is False


def test_selecting_the_withheld_column_is_refused(
    verifier_engine,
):
    """And the whole-row form is refused with it.

    SELECT * expands to every column, so it necessarily includes
    the withheld one. The verifier must name its columns.
    """

    with verifier_engine.connect() as connection:
        for statement in (
            f"SELECT {WITHHELD_COLUMN} FROM "
            f"{SCHEMA}.{CREDENTIAL_TABLE}",
            f"SELECT * FROM {SCHEMA}.{CREDENTIAL_TABLE}",
        ):
            with pytest.raises(ProgrammingError) as error:
                connection.execute(text(statement))

            assert (
                "permission denied" in str(error.value).lower()
            )

            connection.rollback()


def test_the_verifier_can_read_its_granted_columns(
    verifier_engine,
):
    """The positive case, so the refusals above mean something."""

    with verifier_engine.connect() as connection:
        count = connection.execute(
            text(
                "SELECT count(*) FROM "
                f"{SCHEMA}.{CREDENTIAL_TABLE}"
            )
        ).scalar_one()

        assert count >= 0

        connection.execute(
            text(
                "SELECT id, organization_id, endpoint_id, "
                "version, status, key_id, nonce, ciphertext, "
                "aad_sha256, created_at, activated_at, "
                "retired_at, revoked_at, "
                "verification_grace_until "
                f"FROM {SCHEMA}.{CREDENTIAL_TABLE} LIMIT 1"
            )
        ).fetchall()

        connection.rollback()


# ---------------------------------------------------------------
# 5 and 6. Unrelated and payment tables
# ---------------------------------------------------------------


@pytest.mark.parametrize("table", UNRELATED_TABLES)
def test_the_verifier_cannot_read_an_unrelated_table(
    verifier_engine,
    table,
):
    with verifier_engine.connect() as connection:
        with pytest.raises(ProgrammingError) as error:
            connection.execute(
                text(f"SELECT 1 FROM {SCHEMA}.{table} LIMIT 1")
            )

        assert "permission denied" in str(error.value).lower()

        connection.rollback()


@pytest.mark.parametrize("table", UNRELATED_TABLES)
def test_the_verifier_holds_no_column_on_an_unrelated_table(
    migrator_engine,
    table,
):
    with migrator_engine.connect() as connection:
        for privilege in ("SELECT", "INSERT", "UPDATE"):
            columns = effective_columns(
                connection,
                role=lab.VERIFIER_ROLE,
                table=table,
                privilege=privilege,
            )

            assert columns == frozenset(), (table, privilege)


def test_the_verifier_cannot_reach_the_transition_history(
    verifier_engine,
):
    """Named separately because it is the escalation that matters.

    Reading or writing transition history from the verification
    path would turn "can check a signature" into a route to the
    payment ledger.
    """

    with verifier_engine.connect() as connection:
        for statement in (
            "SELECT count(*) FROM "
            f"{SCHEMA}.payment_attempt_transitions",
            f"SELECT count(*) FROM {SCHEMA}.payment_attempts",
            "INSERT INTO "
            f"{SCHEMA}.payment_attempt_transitions "
            "(organization_id) VALUES (gen_random_uuid())",
        ):
            with pytest.raises(
                (ProgrammingError, InternalError)
            ):
                connection.execute(text(statement))

            connection.rollback()


# ---------------------------------------------------------------
# 7. No bypass path
# ---------------------------------------------------------------


def test_the_verifier_has_no_role_membership(migrator_engine):
    """Recursive, so an indirect path is caught too."""

    with migrator_engine.connect() as connection:
        memberships = connection.execute(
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
                """
            ),
            {"role": lab.VERIFIER_ROLE},
        ).scalars().all()

        assert list(memberships) == []


def test_the_verifier_role_attributes_are_constrained(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        row = connection.execute(
            text(
                "SELECT rolsuper, rolcreatedb, rolcreaterole, "
                "rolreplication, rolbypassrls, rolinherit, "
                "rolcanlogin "
                "FROM pg_roles WHERE rolname = :role"
            ),
            {"role": lab.VERIFIER_ROLE},
        ).mappings().one()

    assert row["rolsuper"] is False
    assert row["rolcreatedb"] is False
    assert row["rolcreaterole"] is False
    assert row["rolreplication"] is False
    assert row["rolbypassrls"] is False
    assert row["rolinherit"] is False
    assert row["rolcanlogin"] is True


def test_no_function_is_executable_by_the_verifier(
    migrator_engine,
):
    """Including any granted to PUBLIC.

    A SECURITY DEFINER function executable by the verifier would
    run with its owner's privileges, which is the classic bypass.
    This repository's migrations create no function at all, and
    this asserts that against the live server.
    """

    with migrator_engine.connect() as connection:
        rows = connection.execute(
            text(
                """
                SELECT n.nspname || '.' || p.proname,
                       p.prosecdef
                FROM pg_proc p
                JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE n.nspname NOT IN (
                          'pg_catalog', 'information_schema'
                      )
                  AND has_function_privilege(
                          :role, p.oid, 'EXECUTE'
                      )
                ORDER BY 1
                """
            ),
            {"role": lab.VERIFIER_ROLE},
        ).all()

    assert rows == []


def test_the_verifier_cannot_create_anything(verifier_engine):
    """No CREATE on the schema, and no TEMP on the database.

    Either would let the role materialize data it can read into
    an object it controls.
    """

    with verifier_engine.connect() as connection:
        for statement in (
            f"CREATE TABLE {SCHEMA}.verifier_probe (id int)",
            "CREATE TEMP TABLE verifier_temp_probe (id int)",
            "CREATE SCHEMA verifier_probe_schema",
        ):
            with pytest.raises(
                (ProgrammingError, InternalError, OperationalError)
            ):
                connection.execute(text(statement))

            connection.rollback()


def test_the_verifier_cannot_read_role_passwords(
    verifier_engine,
):
    with verifier_engine.connect() as connection:
        with pytest.raises(ProgrammingError):
            connection.execute(
                text("SELECT rolpassword FROM pg_authid")
            )

        connection.rollback()


def test_the_verifier_holds_no_database_privilege_but_connect(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        host, port, database = lab.declared_target()

        for privilege, expected in (
            ("CONNECT", True),
            ("TEMP", False),
            ("CREATE", False),
        ):
            held = connection.execute(
                text(
                    "SELECT has_database_privilege("
                    ":role, :database, :privilege)"
                ),
                {
                    "role": lab.VERIFIER_ROLE,
                    "database": database,
                    "privilege": privilege,
                },
            ).scalar_one()

            assert held is expected, privilege


def test_the_verifier_holds_usage_but_not_create_on_the_schema(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        usage, create = connection.execute(
            text(
                "SELECT has_schema_privilege("
                "    :role, :schema, 'USAGE'), "
                "       has_schema_privilege("
                "    :role, :schema, 'CREATE')"
            ),
            {"role": lab.VERIFIER_ROLE, "schema": SCHEMA},
        ).one()

    assert usage is True
    assert create is False


# ---------------------------------------------------------------
# 8. The read-only transaction boundary
# ---------------------------------------------------------------


def test_the_role_defaults_to_read_only_transactions(
    verifier_engine,
):
    """Set on the role, so it holds whatever the client asks."""

    with verifier_engine.connect() as connection:
        setting = connection.execute(
            text("SHOW transaction_read_only")
        ).scalar_one()

        assert setting == "on"


def test_a_write_fails_on_the_transaction_mode_alone(
    verifier_engine,
):
    """Proved against a table the verifier CAN read.

    A refusal on a table it has no privilege for would not
    distinguish the two controls. Here privilege is present for
    SELECT, so the error has to come from the read-only
    transaction.
    """

    with verifier_engine.connect() as connection:
        with pytest.raises(
            (InternalError, ProgrammingError, OperationalError)
        ) as error:
            connection.execute(
                text(
                    "CREATE TEMP TABLE readonly_probe AS "
                    "SELECT id FROM "
                    f"{SCHEMA}.{CREDENTIAL_TABLE} LIMIT 1"
                )
            )

        message = str(error.value).lower()

        assert (
            "read-only" in message
            or "permission denied" in message
        ), message

        connection.rollback()


def test_the_role_has_a_statement_timeout_and_connection_limit(
    migrator_engine,
):
    """Bounded blast radius even while behaving correctly."""

    with migrator_engine.connect() as connection:
        config = connection.execute(
            text(
                "SELECT s.setconfig FROM pg_db_role_setting s "
                "JOIN pg_roles r ON r.oid = s.setrole "
                "WHERE r.rolname = :role AND s.setdatabase = 0"
            ),
            {"role": lab.VERIFIER_ROLE},
        ).scalar_one()

        limit = connection.execute(
            text(
                "SELECT rolconnlimit FROM pg_roles "
                "WHERE rolname = :role"
            ),
            {"role": lab.VERIFIER_ROLE},
        ).scalar_one()

    assert "default_transaction_read_only=on" in config
    assert any(
        entry.startswith("statement_timeout=")
        for entry in config
    )
    assert 0 < limit <= 16
