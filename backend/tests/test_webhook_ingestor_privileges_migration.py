"""Offline proof of the webhook ingestor privilege migration.

No PostgreSQL. The migration is imported as a module and its
rendered SQL is asserted as data, so the exact statement list is
reviewable without a server.

What is established here:

    the granted SELECT columns are exactly the ones the service
    projects, and the granted INSERT columns exactly the ones it
    names - both cross-checked against the service module rather
    than hand-listed

    status and processed_at are withheld from SELECT together,
    and processed_at and received_at from INSERT

    no UPDATE, DELETE, TRUNCATE, REFERENCES or TRIGGER appears
    anywhere

    no grant reaches payflow_runtime, payflow_migrator,
    payflow_webhook_verifier or PUBLIC

    no table-wide SELECT or INSERT is granted

    the migration creates no role and sets no password

    the preconditions refuse a role that is not the reviewed one,
    including one configured read-only

    the downgrade revokes without dropping the role

The live matrix is verified separately in
test_webhook_ingest_privileges_postgres.py.
"""

import importlib.util
import pathlib

import pytest

from tests._source_inspection import code_without_prose

import app.services.webhook_inbox as inbox

from app.models.webhooks import VerifiedProviderEvent


MIGRATION_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "b2d5c81f4a37_webhook_ingestor_privileges.py"
)


def load_migration():
    spec = importlib.util.spec_from_file_location(
        "ingestor_privileges_migration",
        MIGRATION_PATH,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


migration = load_migration()

ALL_COLUMNS = {
    column.name for column in VerifiedProviderEvent.__table__.columns
}


# ---------------------------------------------------------------
# Chain position
# ---------------------------------------------------------------


def test_the_migration_follows_the_verifier_privileges():
    assert migration.revision == "b2d5c81f4a37"
    assert migration.down_revision == "f1a9d4e82c73"
    assert migration.branch_labels is None
    assert migration.depends_on is None


def test_the_chain_still_has_exactly_one_head():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    config = Config(
        str(
            pathlib.Path(__file__).resolve().parents[1]
            / "alembic.ini"
        )
    )

    config.set_main_option(
        "script_location",
        str(
            pathlib.Path(__file__).resolve().parents[1]
            / "alembic"
        ),
    )

    script = ScriptDirectory.from_config(config)

    # Exactly one head is the invariant. The specific
    # revision is not: pinning it meant editing a dozen
    # unrelated files on every migration. See
    # tests/_migration_head.py.
    assert len(list(script.get_heads())) == 1


# ---------------------------------------------------------------
# The statement list, exactly
# ---------------------------------------------------------------


EXPECTED_GRANTS = (
    "REVOKE ALL PRIVILEGES ON TABLE "
    "payflow.provider_event_inbox "
    "FROM payflow_webhook_ingestor",
    "GRANT SELECT (id, organization_id, provider_code, "
    "event_id, event_type, provider_object_id, occurred_at, "
    "payload_sha256) "
    "ON TABLE payflow.provider_event_inbox "
    "TO payflow_webhook_ingestor",
    "GRANT INSERT (id, organization_id, provider_code, "
    "event_id, event_type, provider_object_id, occurred_at, "
    "payload_sha256, signed_at, status) "
    "ON TABLE payflow.provider_event_inbox "
    "TO payflow_webhook_ingestor",
)


def test_the_rendered_grant_matrix_is_exactly_as_designed():
    assert migration.grant_statements() == EXPECTED_GRANTS


def test_exactly_three_statements_are_applied():
    assert len(migration.grant_statements()) == 3


def test_the_table_is_revoked_before_being_granted():
    """The end state must not depend on the prior state."""

    statements = migration.grant_statements()

    assert statements[0].startswith("REVOKE ALL")
    assert all(
        statement.startswith("GRANT")
        for statement in statements[1:]
    )


def test_the_revoke_names_only_the_ingestor_role():
    """So no existing role's privileges are touched."""

    for statement in (
        migration.grant_statements()
        + migration.revoke_statements()
    ):
        if not statement.startswith("REVOKE"):
            continue

        assert statement.endswith(
            "FROM payflow_webhook_ingestor"
        )


def test_the_downgrade_revokes_the_one_table():
    statements = migration.revoke_statements()

    assert len(statements) == 1
    assert statements[0] == (
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.provider_event_inbox "
        "FROM payflow_webhook_ingestor"
    )


# ---------------------------------------------------------------
# The column lists are derived from the service's own statements
# ---------------------------------------------------------------


def test_the_granted_select_columns_match_the_projection():
    """Neither narrower nor wider than the read-back."""

    granted = migration.INBOX_SELECT_COLUMNS
    projected = inbox.READ_BACK_COLUMN_NAMES

    assert granted == projected


def test_the_granted_insert_columns_match_the_insert():
    granted = set(migration.INBOX_INSERT_COLUMNS)
    named = set(inbox.INSERT_COLUMNS)

    assert granted == named, {
        "granted_not_named": sorted(granted - named),
        "named_not_granted": sorted(named - granted),
    }


def test_the_grant_is_eight_readable_and_ten_writable():
    assert len(migration.INBOX_SELECT_COLUMNS) == 8
    assert len(migration.INBOX_INSERT_COLUMNS) == 10
    assert len(ALL_COLUMNS) == 12


def test_the_withheld_select_columns_are_the_exact_complement():
    accounted = set(migration.INBOX_SELECT_COLUMNS) | set(
        migration.WITHHELD_SELECT_COLUMNS
    )

    assert accounted == ALL_COLUMNS


def test_the_withheld_insert_columns_are_the_exact_complement():
    accounted = set(migration.INBOX_INSERT_COLUMNS) | set(
        migration.WITHHELD_INSERT_COLUMNS
    )

    assert accounted == ALL_COLUMNS


def test_processing_state_is_withheld_from_reading_as_a_pair():
    """status and processed_at encode one fact, so both or none.

    `ck_provider_event_inbox_status_timestamp_match` ties them
    together. Granting SELECT on one while withholding the other
    would disclose half of the same fact for no benefit.
    """

    assert "status" in migration.WITHHELD_SELECT_COLUMNS
    assert "processed_at" in migration.WITHHELD_SELECT_COLUMNS

    select_grant = next(
        statement
        for statement in migration.grant_statements()
        if statement.startswith("GRANT SELECT")
    )

    assert "status" not in select_grant
    assert "processed_at" not in select_grant


def test_processed_at_is_never_writable():
    """Only a worker would set it, and no worker is enabled."""

    assert "processed_at" in migration.WITHHELD_INSERT_COLUMNS

    for statement in migration.grant_statements():
        if statement.startswith("GRANT INSERT"):
            assert "processed_at" not in statement


def test_id_is_granted_because_the_model_defaults_it():
    """A grant derived from the model alone would omit it.

    The column has a Python-side default, so SQLAlchemy names it
    in the insert; without the grant every delivery would fail
    with insufficient_privilege.
    """

    column = VerifiedProviderEvent.__table__.c.id

    assert column.default is not None
    assert "id" in migration.INBOX_INSERT_COLUMNS
    assert "id" in migration.INBOX_SELECT_COLUMNS


def test_every_granted_column_exists_on_the_table():
    for columns in (
        migration.INBOX_SELECT_COLUMNS,
        migration.INBOX_INSERT_COLUMNS,
    ):
        assert set(columns) <= ALL_COLUMNS, (
            set(columns) - ALL_COLUMNS
        )


def test_no_granted_column_list_repeats_a_column():
    for columns in (
        migration.INBOX_SELECT_COLUMNS,
        migration.INBOX_INSERT_COLUMNS,
    ):
        assert len(columns) == len(set(columns))


def test_everything_readable_is_also_writable():
    """A column read but never written would be dead state."""

    assert set(migration.INBOX_SELECT_COLUMNS) <= set(
        migration.INBOX_INSERT_COLUMNS
    )


# ---------------------------------------------------------------
# What must never appear
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "privilege",
    ["UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"],
)
def test_no_modifying_privilege_is_granted(privilege):
    for statement in (
        migration.grant_statements()
        + migration.revoke_statements()
    ):
        if statement.startswith("REVOKE ALL"):
            continue

        assert privilege not in statement, statement


def test_the_forbidden_privilege_list_is_complete():
    assert set(migration.FORBIDDEN_PRIVILEGES) == {
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
    }


@pytest.mark.parametrize(
    "grantee",
    [
        "payflow_runtime",
        "payflow_migrator",
        "payflow_webhook_verifier",
        "PUBLIC",
    ],
)
def test_no_statement_grants_to_a_forbidden_role(grantee):
    for statement in migration.grant_statements():
        if not statement.startswith("GRANT"):
            continue

        assert grantee not in statement, statement


def test_the_only_grantee_is_the_ingestor_role():
    for statement in migration.grant_statements():
        if statement.startswith("GRANT"):
            assert statement.endswith(
                "TO payflow_webhook_ingestor"
            )


def test_no_table_wide_privilege_is_granted():
    """Column lists only, so a new column is not granted."""

    for statement in migration.grant_statements():
        if not statement.startswith("GRANT"):
            continue

        assert (
            statement.startswith("GRANT SELECT (")
            or statement.startswith("GRANT INSERT (")
        )

        assert "GRANT SELECT ON" not in statement
        assert "GRANT INSERT ON" not in statement


def test_the_migration_creates_no_role_and_sets_no_password():
    """Role and password are operator-managed, out of band."""

    code = code_without_prose(MIGRATION_PATH)

    for forbidden in (
        "CREATE ROLE",
        "ALTER ROLE",
        "DROP ROLE",
        "SET ROLE",
        "SECURITY DEFINER",
        "set_config",
        "pg_read_server_files",
        "SUPERUSER",
    ):
        assert forbidden not in code, forbidden

    # The word appears only in the read-only precondition check,
    # never in a statement this migration executes.
    for statement in (
        migration.grant_statements()
        + migration.revoke_statements()
    ):
        assert "PASSWORD" not in statement.upper()


def test_the_migration_touches_only_the_inbox_table():
    for statement in (
        migration.grant_statements()
        + migration.revoke_statements()
    ):
        assert "payflow.provider_event_inbox" in statement

        for other in (
            "provider_webhook_credentials",
            "provider_webhook_endpoints",
            "payment_attempts",
            "payment_attempt_transitions",
            "users",
            "organizations",
            "webhook_quarantine_audit",
        ):
            assert other not in statement, statement


def test_the_migration_grants_no_schema_or_database_privilege():
    """CONNECT and USAGE stay operator steps, so this fails closed.

    A deployment that applies migrations alone gets the column
    grants but cannot connect or reach the schema.
    """

    code = code_without_prose(MIGRATION_PATH)

    for forbidden in (
        "GRANT CONNECT",
        "GRANT USAGE",
        "GRANT ALL",
        "ON DATABASE",
        "ON SCHEMA",
    ):
        assert forbidden not in code, forbidden


def test_the_migration_creates_no_schema_object():
    code = code_without_prose(MIGRATION_PATH)

    for forbidden in (
        "create_table",
        "add_column",
        "create_index",
        "drop_table",
        "drop_column",
        "alter_column",
        "CREATE FUNCTION",
    ):
        assert forbidden not in code, forbidden


# ---------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------


class FakeResult:
    def __init__(self, row=None, rows=None):
        self._row = row
        self._rows = rows or []

    def mappings(self):
        return self

    def first(self):
        return self._row

    def scalars(self):
        return self

    def all(self):
        return self._rows


class FakeBind:
    """Answers the three precondition queries from canned data."""

    def __init__(self, *, role_row, memberships, settings=()):
        self.role_row = role_row
        self.memberships = memberships
        self.settings = list(settings)
        self.queries = []

    def execute(self, statement, parameters=None):
        text = str(statement)

        self.queries.append(text)

        if "pg_auth_members" in text:
            return FakeResult(rows=self.memberships)

        if "pg_db_role_setting" in text:
            return FakeResult(rows=self.settings)

        return FakeResult(row=self.role_row)


GOOD_ROLE = {
    "rolsuper": False,
    "rolcreatedb": False,
    "rolcreaterole": False,
    "rolreplication": False,
    "rolbypassrls": False,
    "rolinherit": False,
    "rolcanlogin": True,
}


def test_the_preconditions_accept_the_reviewed_role():
    bind = FakeBind(
        role_row=dict(GOOD_ROLE),
        memberships=[],
        settings=[
            "statement_timeout=5s",
            "idle_in_transaction_session_timeout=15s",
        ],
    )

    migration.check_preconditions(bind)

    assert len(bind.queries) == 3


def test_a_missing_role_is_refused_with_a_clear_message():
    bind = FakeBind(role_row=None, memberships=[])

    with pytest.raises(
        migration.IngestorRolePreconditionFailed
    ) as error:
        migration.check_preconditions(bind)

    message = str(error.value)

    assert "does not exist" in message
    assert "operator-managed" in message
    assert "does not create roles" in message


@pytest.mark.parametrize(
    "attribute,value",
    [
        ("rolsuper", True),
        ("rolcreatedb", True),
        ("rolcreaterole", True),
        ("rolreplication", True),
        ("rolbypassrls", True),
        ("rolinherit", True),
        ("rolcanlogin", False),
    ],
)
def test_a_wrong_role_attribute_is_refused(attribute, value):
    row = dict(GOOD_ROLE)
    row[attribute] = value

    bind = FakeBind(role_row=row, memberships=[])

    with pytest.raises(
        migration.IngestorRolePreconditionFailed
    ) as error:
        migration.check_preconditions(bind)

    assert attribute in str(error.value)


def test_a_superuser_role_is_refused():
    """The decisive one: the narrow grant would be meaningless."""

    row = dict(GOOD_ROLE)
    row["rolsuper"] = True

    bind = FakeBind(role_row=row, memberships=[])

    with pytest.raises(
        migration.IngestorRolePreconditionFailed
    ) as error:
        migration.check_preconditions(bind)

    assert "rolsuper=True" in str(error.value)


def test_any_role_membership_is_refused():
    bind = FakeBind(
        role_row=dict(GOOD_ROLE),
        memberships=["payflow_runtime"],
    )

    with pytest.raises(
        migration.IngestorRolePreconditionFailed
    ) as error:
        migration.check_preconditions(bind)

    message = str(error.value)

    assert "payflow_runtime" in message
    assert "privilege path" in message


def test_the_membership_check_is_recursive():
    """An indirect membership is a privilege path too."""

    bind = FakeBind(role_row=dict(GOOD_ROLE), memberships=[])

    migration.check_preconditions(bind)

    membership_query = next(
        text for text in bind.queries if "pg_auth_members" in text
    )

    assert "RECURSIVE" in membership_query.upper()
    assert "depth" in membership_query


@pytest.mark.parametrize(
    "setting",
    [
        "default_transaction_read_only=on",
        "default_transaction_read_only=true",
        "default_transaction_read_only = on",
        "default_transaction_read_only=1",
        "default_transaction_read_only=ON",
    ],
)
def test_a_read_only_role_is_refused(setting):
    """An INSERT it could never use is a deferred failure.

    The verifier role is deliberately read-only. If the ingest
    role were configured the same way, every delivery would fail
    at insert time rather than here.
    """

    bind = FakeBind(
        role_row=dict(GOOD_ROLE),
        memberships=[],
        settings=["statement_timeout=5s", setting],
    )

    with pytest.raises(
        migration.IngestorRolePreconditionFailed
    ) as error:
        migration.check_preconditions(bind)

    message = str(error.value)

    assert "read-only" in message
    assert "first delivery" in message


def test_unrelated_role_settings_are_accepted():
    bind = FakeBind(
        role_row=dict(GOOD_ROLE),
        memberships=[],
        settings=[
            "statement_timeout=5s",
            "search_path=payflow",
            "default_transaction_read_only=off",
        ],
    )

    migration.check_preconditions(bind)


def test_the_read_only_check_covers_this_database_too():
    """A per-database setting is a setting as well."""

    bind = FakeBind(role_row=dict(GOOD_ROLE), memberships=[])

    migration.check_preconditions(bind)

    settings_query = next(
        text
        for text in bind.queries
        if "pg_db_role_setting" in text
    )

    assert "setdatabase = 0" in settings_query
    assert "current_database()" in settings_query


def test_the_required_attribute_list_is_complete():
    assert dict(migration.REQUIRED_ROLE_ATTRIBUTES) == GOOD_ROLE
