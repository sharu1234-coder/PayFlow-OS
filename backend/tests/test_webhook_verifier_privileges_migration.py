"""Offline proof of the webhook verifier privilege migration.

No PostgreSQL. The migration is imported as a module and its
rendered SQL is asserted as data, so the exact statement list is
reviewable without a server.

What is established here:

    the granted columns are exactly what the service SELECTs
    provisioned_by is withheld
    no write privilege appears anywhere
    no grant reaches payflow_runtime, payflow_migrator or PUBLIC
    no table-wide SELECT is granted
    the migration creates no role and sets no password
    the preconditions refuse a role that is not the reviewed one
    the downgrade revokes without dropping the role

The live matrix is verified separately in
test_webhook_verifier_privileges_postgres.py.
"""

import ast
import importlib.util
import pathlib

import pytest
from sqlalchemy import inspect

from tests._source_inspection import code_without_prose

from app.models.credentials import (
    ProviderWebhookCredential,
    ProviderWebhookEndpoint,
)
from app.services.provider_webhook_credentials import (
    ENDPOINT_INSERT_COLUMNS,
)


MIGRATION_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "f1a9d4e82c73_webhook_verifier_privileges.py"
)

SERVICE_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "app"
    / "services"
    / "provider_webhook_credentials.py"
)


def load_migration():
    spec = importlib.util.spec_from_file_location(
        "verifier_privileges_migration",
        MIGRATION_PATH,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


migration = load_migration()


# ---------------------------------------------------------------
# Chain position
# ---------------------------------------------------------------


def test_the_migration_follows_the_transition_history():
    assert migration.revision == "f1a9d4e82c73"
    assert migration.down_revision == "e7c3b58a1f94"
    assert migration.branch_labels is None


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
    "payflow.provider_webhook_endpoints "
    "FROM payflow_webhook_verifier",
    "GRANT SELECT (id, organization_id, provider_code, "
    "provider_account_ref, endpoint_token_sha256, status, "
    "created_at, disabled_at) "
    "ON TABLE payflow.provider_webhook_endpoints "
    "TO payflow_webhook_verifier",
    "REVOKE ALL PRIVILEGES ON TABLE "
    "payflow.provider_webhook_credentials "
    "FROM payflow_webhook_verifier",
    "GRANT SELECT (id, organization_id, endpoint_id, version, "
    "status, key_id, nonce, ciphertext, aad_sha256, created_at, "
    "activated_at, retired_at, revoked_at, "
    "verification_grace_until) "
    "ON TABLE payflow.provider_webhook_credentials "
    "TO payflow_webhook_verifier",
)


def test_the_rendered_grant_matrix_is_exactly_as_designed():
    assert migration.grant_statements() == EXPECTED_GRANTS


def test_exactly_four_statements_are_applied():
    assert len(migration.grant_statements()) == 4


def test_every_table_is_revoked_before_being_granted():
    """The end state must not depend on the prior state."""

    statements = migration.grant_statements()

    for table in (
        "provider_webhook_endpoints",
        "provider_webhook_credentials",
    ):
        indexes = [
            index
            for index, statement in enumerate(statements)
            if table in statement
        ]

        revoke, grant = indexes

        assert statements[revoke].startswith("REVOKE ALL")
        assert statements[grant].startswith("GRANT SELECT (")
        assert revoke < grant


def test_the_downgrade_revokes_both_tables():
    statements = migration.revoke_statements()

    assert len(statements) == 2

    for statement in statements:
        assert statement.startswith("REVOKE ALL PRIVILEGES")
        assert "payflow_webhook_verifier" in statement


# ---------------------------------------------------------------
# The column lists are derived from the service's own SELECT
# ---------------------------------------------------------------


def service_selected_credential_columns() -> set[str]:
    """Columns the resolver names, read out of its source.

    Parsed from the AST rather than hand-listed, so the test
    cannot drift from the statement the application emits.
    """

    tree = ast.parse(
        SERVICE_PATH.read_text(encoding="utf-8")
    )

    found: set[str] = set()

    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute):
            continue

        value = node.value

        if (
            isinstance(value, ast.Name)
            and value.id == "ProviderWebhookCredential"
        ):
            found.add(node.attr)

    # Attribute accesses that are not columns.
    return {
        name
        for name in found
        if name in {
            column.name
            for column in
            ProviderWebhookCredential.__table__.columns
        }
    }


def envelope_migration():
    """Phase 7G.14, which grants the six envelope columns.

    Loaded by path rather than imported, the same way this file
    already loads the migration under test: a migration is not an
    importable module and must not become one.
    """

    import importlib.util

    path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "a4e7c92f1b58_credential_envelope_encryption.py"
    )

    spec = importlib.util.spec_from_file_location(
        "envelope_migration_for_parity",
        path,
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def effective_credential_grant() -> set:
    """Every column the verifier may SELECT, across migrations.

    Two migrations grant on this table: f1a9d4e82c73 granted the
    fourteen legacy columns and a4e7c92f1b58 added the six
    envelope columns. PostgreSQL holds the union, so the union is
    what a parity test must compare -- checking one migration's
    tuple alone would pass while the live grant was wider.

    a4e7c92f1b58 asserts the fourteen as a precondition before it
    adds anything, so the two halves cannot drift apart silently
    either.
    """

    envelope = envelope_migration()

    assert set(envelope.EXISTING_VERIFIER_SELECT) == set(
        migration.CREDENTIAL_SELECT_COLUMNS
    ), (
        "a4e7c92f1b58 expects a different baseline grant than "
        "f1a9d4e82c73 defines"
    )

    return set(migration.CREDENTIAL_SELECT_COLUMNS) | set(
        envelope.ENVELOPE_COLUMNS
    )


def test_the_granted_credential_columns_match_the_service():
    """Neither narrower nor wider than the resolver's SELECT."""

    granted = effective_credential_grant()
    selected = service_selected_credential_columns()

    assert granted == selected, {
        "granted_not_selected": sorted(granted - selected),
        "selected_not_granted": sorted(selected - granted),
    }


def test_provisioned_by_is_withheld():
    """The verifier is not told which workflow issued a secret."""

    assert "provisioned_by" not in (
        migration.CREDENTIAL_SELECT_COLUMNS
    )
    assert migration.WITHHELD_CREDENTIAL_COLUMNS == (
        "provisioned_by",
    )

    for statement in migration.grant_statements():
        assert "provisioned_by" not in statement


def test_the_withheld_column_set_is_the_exact_complement():
    """Granted plus withheld must account for every column."""

    all_columns = {
        column.name
        for column in
        ProviderWebhookCredential.__table__.columns
    }

    accounted = effective_credential_grant() | set(
        migration.WITHHELD_CREDENTIAL_COLUMNS
    )

    assert accounted == all_columns


def test_the_granted_endpoint_columns_are_the_whole_row():
    """The resolver selects the endpoint entity, so all columns.

    The endpoint table holds no secret: the selector token is
    stored only as a digest, so a read cannot recover a working
    webhook URL.
    """

    granted = set(migration.ENDPOINT_SELECT_COLUMNS)

    actual = {
        column.name
        for column in ProviderWebhookEndpoint.__table__.columns
    }

    assert granted == actual


def test_every_granted_column_exists_on_its_table():
    for table, columns in (
        (
            ProviderWebhookEndpoint,
            migration.ENDPOINT_SELECT_COLUMNS,
        ),
        (
            ProviderWebhookCredential,
            migration.CREDENTIAL_SELECT_COLUMNS,
        ),
    ):
        actual = {
            column.name for column in table.__table__.columns
        }

        assert set(columns) <= actual, set(columns) - actual


def test_the_endpoint_grant_covers_what_provisioning_writes():
    """A column written but never readable would be dead state."""

    assert set(ENDPOINT_INSERT_COLUMNS) <= set(
        migration.ENDPOINT_SELECT_COLUMNS
    )


def test_the_granted_columns_are_sorted_within_no_duplicates():
    for columns in (
        migration.ENDPOINT_SELECT_COLUMNS,
        migration.CREDENTIAL_SELECT_COLUMNS,
    ):
        assert len(columns) == len(set(columns))


# ---------------------------------------------------------------
# What must never appear
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "privilege",
    [
        "INSERT",
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
    ],
)
def test_no_write_privilege_is_granted(privilege):
    for statement in (
        migration.grant_statements()
        + migration.revoke_statements()
    ):
        if statement.startswith("REVOKE ALL"):
            continue

        assert privilege not in statement, statement


def test_the_forbidden_privilege_list_is_complete():
    assert set(migration.FORBIDDEN_PRIVILEGES) == {
        "INSERT",
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
    }


@pytest.mark.parametrize(
    "grantee",
    ["payflow_runtime", "payflow_migrator", "PUBLIC"],
)
def test_no_statement_grants_to_a_forbidden_role(grantee):
    for statement in migration.grant_statements():
        if not statement.startswith("GRANT"):
            continue

        assert grantee not in statement, statement


def test_the_only_grantee_is_the_verifier_role():
    for statement in migration.grant_statements():
        if statement.startswith("GRANT"):
            assert statement.endswith(
                "TO payflow_webhook_verifier"
            )


def test_no_table_wide_select_is_granted():
    """A column list, so a new column is not granted by default."""

    for statement in migration.grant_statements():
        if not statement.startswith("GRANT"):
            continue

        assert statement.startswith("GRANT SELECT (")
        assert "GRANT SELECT ON" not in statement


def test_the_migration_creates_no_role_and_sets_no_password():
    """Role and password are operator-managed, out of band."""

    code = code_without_prose(MIGRATION_PATH)

    for forbidden in (
        "CREATE ROLE",
        "ALTER ROLE",
        "DROP ROLE",
        "PASSWORD",
        "SET ROLE",
        "SECURITY DEFINER",
        "set_config",
        "pg_read_server_files",
        "SUPERUSER",
    ):
        assert forbidden not in code, forbidden


def test_the_migration_touches_only_the_two_credential_tables():
    for statement in (
        migration.grant_statements()
        + migration.revoke_statements()
    ):
        tables = [
            table
            for table in (
                "provider_webhook_endpoints",
                "provider_webhook_credentials",
            )
            if table in statement
        ]

        assert len(tables) == 1, statement


def test_the_migration_grants_no_schema_or_database_privilege():
    """CONNECT and USAGE stay operator steps, so this fails closed.

    A deployment that applies migrations alone gets the column
    grants but cannot connect or reach the schema, so it cannot
    read a secret by accident.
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
    """Answers the two precondition queries from canned data."""

    def __init__(self, *, role_row, memberships):
        self.role_row = role_row
        self.memberships = memberships
        self.queries = []

    def execute(self, statement, parameters=None):
        text = str(statement)

        self.queries.append(text)

        if "pg_auth_members" in text:
            return FakeResult(rows=self.memberships)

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
    bind = FakeBind(role_row=dict(GOOD_ROLE), memberships=[])

    migration.check_preconditions(bind)

    assert len(bind.queries) == 2


def test_a_missing_role_is_refused_with_a_clear_message():
    bind = FakeBind(role_row=None, memberships=[])

    with pytest.raises(
        migration.VerifierRolePreconditionFailed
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
        migration.VerifierRolePreconditionFailed
    ) as error:
        migration.check_preconditions(bind)

    assert attribute in str(error.value)


def test_a_superuser_role_is_refused():
    """The decisive one: the grant would be meaningless."""

    row = dict(GOOD_ROLE)
    row["rolsuper"] = True

    bind = FakeBind(role_row=row, memberships=[])

    with pytest.raises(
        migration.VerifierRolePreconditionFailed
    ) as error:
        migration.check_preconditions(bind)

    assert "rolsuper=True" in str(error.value)


def test_any_role_membership_is_refused():
    bind = FakeBind(
        role_row=dict(GOOD_ROLE),
        memberships=["payflow_migrator"],
    )

    with pytest.raises(
        migration.VerifierRolePreconditionFailed
    ) as error:
        migration.check_preconditions(bind)

    message = str(error.value)

    assert "payflow_migrator" in message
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


def test_the_required_attribute_list_is_complete():
    assert dict(migration.REQUIRED_ROLE_ATTRIBUTES) == GOOD_ROLE


def test_upgrade_checks_preconditions_before_granting():
    """Order matters: no grant may precede the check."""

    code = code_without_prose(MIGRATION_PATH)

    body = code.split("def upgrade()")[1].split("def downgrade")[0]

    assert body.index("check_preconditions") < body.index(
        "grant_statements"
    )


def test_downgrade_does_not_drop_the_operator_role():
    code = code_without_prose(MIGRATION_PATH)

    body = code.split("def downgrade()")[1]

    assert "DROP ROLE" not in body
    assert "revoke_statements" in body
