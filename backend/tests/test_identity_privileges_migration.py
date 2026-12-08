"""Offline proof of the identity runtime privilege migration.

Never connects to PostgreSQL and never applies a migration. The
statements are rendered and inspected, and the granted columns
are cross-checked against the live SQLAlchemy metadata so a
typo cannot reach a database.

OBSERVED_* below is not a guess. Those column lists were
captured at the wire from the real ORM statements, executed
against PostgreSQL 18.4 in the isolated lab inside a transaction
that was rolled back. The compatibility tests assert that every
column the application actually writes is covered by a grant,
and that no grant exceeds what the application writes.
"""

import ast
import importlib.util

from pathlib import Path

import pytest

from alembic.config import Config
from alembic.script import ScriptDirectory

import app.models  # noqa: F401
from app.core.model_base import Base


MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "d4f7b1e9c250_identity_runtime_privileges.py"
)

REVISION = "d4f7b1e9c250"
PARENT = "c3a8f17d6b24"

RUNTIME_ROLE = "payflow_runtime"


# --- what the application was observed to emit ---------------

OBSERVED_INSERT_COLUMNS = {
    "users": {
        "display_name",
        "email",
        "email_verified_at",
        "password_hash",
    },
    "user_sessions": {
        "expires_at",
        "revoked_at",
        "token_hash",
        "user_id",
    },
    "organizations": {"name", "slug"},
    "organization_memberships": {
        "organization_id",
        "role",
        "status",
        "user_id",
    },
    "merchant_profiles": {
        "business_name",
        "onboarding_status",
        "organization_id",
    },
    "auth_tokens": {
        "consumed_at",
        "expires_at",
        "purpose",
        "token_hash",
        "user_id",
    },
    "organization_invitations": {
        "accepted_at",
        "accepted_user_id",
        "email",
        "expires_at",
        "invited_by_user_id",
        "organization_id",
        "revoked_at",
        "role",
        "token_hash",
    },
    "audit_events": {
        "action",
        "actor_user_id",
        "organization_id",
        "payload",
        "subject_id",
        "subject_type",
    },
}

OBSERVED_UPDATE_COLUMNS = {
    "users": {"email_verified_at"},
    "user_sessions": {"revoked_at"},
    "organization_memberships": {"role", "status"},
    "auth_tokens": {"consumed_at"},
    "organization_invitations": {
        "accepted_at",
        "accepted_user_id",
        "revoked_at",
    },
}

# Columns the ORM reads back through RETURNING, which needs
# SELECT rather than INSERT.
RETURNING_COLUMNS = {"created_at", "id"}


def load():
    spec = importlib.util.spec_from_file_location(
        "identity_privileges_migration_under_test",
        MIGRATION_PATH,
    )

    assert spec is not None
    assert spec.loader is not None

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def code_without_prose():
    """The migration's code with its docstrings removed.

    The module docstring explains which privileges are *not*
    granted, so a naive text scan would match its prose. These
    checks are about the code, so the prose is stripped first.
    """

    source = MIGRATION_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)

    for node in ast.walk(tree):
        if not isinstance(
            node,
            (
                ast.Module,
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
            ),
        ):
            continue

        body = node.body

        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            body[0].value.value = ""

    return ast.unparse(tree)


class Recorder:
    """Stands in for alembic's op, capturing executed SQL."""

    def __init__(self):
        self.statements = []

    def execute(self, statement):
        self.statements.append(str(statement))


def executed(direction="upgrade"):
    module = load()
    recorder = Recorder()
    module.op = recorder

    getattr(module, direction)()

    return recorder.statements


def entry_for(table):
    for item in load().IDENTITY_PRIVILEGES:
        if item.table == table:
            return item

    raise AssertionError(f"{table} is not in the matrix")


def granted(privilege, table, statements):
    """Return the columns granted for one privilege, or TABLE."""

    prefix = f"GRANT {privilege}"
    suffix = f"ON TABLE payflow.{table} TO {RUNTIME_ROLE}"

    for statement in statements:
        if not statement.startswith(prefix):
            continue

        if not statement.endswith(suffix):
            continue

        middle = statement[len(prefix): -len(suffix)].strip()

        if not middle:
            return "TABLE"

        return {
            name.strip()
            for name in middle.strip("()").split(",")
        }

    return None


# --- revision ancestry ---------------------------------------


def test_revision_and_parent():
    module = load()

    assert module.revision == REVISION
    assert module.down_revision == PARENT


def test_the_chain_has_exactly_one_head():
    """One head, and this revision is on the way to it.

    This migration is no longer the head itself, so the check is
    that the chain is linear and still contains it.
    """

    scripts = ScriptDirectory.from_config(Config("alembic.ini"))
    heads = scripts.get_heads()

    assert len(heads) == 1

    ancestry = {
        script.revision
        for script in scripts.iterate_revisions(heads[0], "base")
    }

    assert REVISION in ancestry


def test_the_credential_foundation_is_an_ancestor():
    scripts = ScriptDirectory.from_config(Config("alembic.ini"))

    ancestry = {
        script.revision
        for script in scripts.iterate_revisions(REVISION, "base")
    }

    assert PARENT in ancestry


def test_no_branch_is_introduced():
    scripts = ScriptDirectory.from_config(Config("alembic.ini"))

    children = [
        script.revision
        for script in scripts.walk_revisions()
        if script.down_revision == PARENT
    ]

    assert children == [REVISION]


# --- the rendered statements ---------------------------------


def test_upgrade_executes_exactly_the_rendered_list():
    module = load()

    assert executed("upgrade") == list(module.grant_statements())


def test_downgrade_executes_exactly_the_revocations():
    module = load()

    assert executed("downgrade") == list(
        module.revoke_statements()
    )


def test_the_statement_list_is_exactly_as_designed():
    assert executed("upgrade") == [
        "REVOKE ALL PRIVILEGES ON TABLE payflow.users "
        "FROM PUBLIC, payflow_runtime",
        "GRANT SELECT ON TABLE payflow.users "
        "TO payflow_runtime",
        "GRANT INSERT (display_name, email, email_verified_at, "
        "password_hash) ON TABLE payflow.users "
        "TO payflow_runtime",
        "GRANT UPDATE (email_verified_at) ON TABLE "
        "payflow.users TO payflow_runtime",
        "REVOKE ALL PRIVILEGES ON TABLE payflow.user_sessions "
        "FROM PUBLIC, payflow_runtime",
        "GRANT SELECT ON TABLE payflow.user_sessions "
        "TO payflow_runtime",
        "GRANT INSERT (expires_at, revoked_at, token_hash, "
        "user_id) ON TABLE payflow.user_sessions "
        "TO payflow_runtime",
        "GRANT UPDATE (revoked_at) ON TABLE "
        "payflow.user_sessions TO payflow_runtime",
        "REVOKE ALL PRIVILEGES ON TABLE payflow.organizations "
        "FROM PUBLIC, payflow_runtime",
        "GRANT SELECT ON TABLE payflow.organizations "
        "TO payflow_runtime",
        "GRANT INSERT (name, slug) ON TABLE "
        "payflow.organizations TO payflow_runtime",
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.organization_memberships "
        "FROM PUBLIC, payflow_runtime",
        "GRANT SELECT ON TABLE "
        "payflow.organization_memberships TO payflow_runtime",
        "GRANT INSERT (organization_id, role, status, user_id) "
        "ON TABLE payflow.organization_memberships "
        "TO payflow_runtime",
        "GRANT UPDATE (role, status) ON TABLE "
        "payflow.organization_memberships TO payflow_runtime",
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.merchant_profiles FROM PUBLIC, payflow_runtime",
        "GRANT SELECT ON TABLE payflow.merchant_profiles "
        "TO payflow_runtime",
        "GRANT INSERT (business_name, onboarding_status, "
        "organization_id) ON TABLE payflow.merchant_profiles "
        "TO payflow_runtime",
        "REVOKE ALL PRIVILEGES ON TABLE payflow.auth_tokens "
        "FROM PUBLIC, payflow_runtime",
        "GRANT SELECT ON TABLE payflow.auth_tokens "
        "TO payflow_runtime",
        "GRANT INSERT (consumed_at, expires_at, purpose, "
        "token_hash, user_id) ON TABLE payflow.auth_tokens "
        "TO payflow_runtime",
        "GRANT UPDATE (consumed_at) ON TABLE "
        "payflow.auth_tokens TO payflow_runtime",
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.organization_invitations "
        "FROM PUBLIC, payflow_runtime",
        "GRANT SELECT ON TABLE "
        "payflow.organization_invitations TO payflow_runtime",
        "GRANT INSERT (accepted_at, accepted_user_id, email, "
        "expires_at, invited_by_user_id, organization_id, "
        "revoked_at, role, token_hash) ON TABLE "
        "payflow.organization_invitations TO payflow_runtime",
        "GRANT UPDATE (accepted_at, accepted_user_id, "
        "revoked_at) ON TABLE "
        "payflow.organization_invitations TO payflow_runtime",
        "REVOKE ALL PRIVILEGES ON TABLE payflow.audit_events "
        "FROM PUBLIC, payflow_runtime",
        "GRANT SELECT (created_at, id) ON TABLE "
        "payflow.audit_events TO payflow_runtime",
        "GRANT INSERT (action, actor_user_id, organization_id, "
        "payload, subject_id, subject_type) ON TABLE "
        "payflow.audit_events TO payflow_runtime",
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.webhook_quarantine_audit "
        "FROM PUBLIC, payflow_runtime",
    ]


def test_every_table_is_revoked_before_it_is_granted():
    statements = executed("upgrade")

    for table in load().ALL_TABLES:
        revoke = (
            "REVOKE ALL PRIVILEGES ON TABLE "
            f"payflow.{table} FROM PUBLIC, {RUNTIME_ROLE}"
        )

        assert revoke in statements

        position = statements.index(revoke)

        for index, statement in enumerate(statements):
            if f"ON TABLE payflow.{table} TO" in statement:
                assert index > position, statement


def test_the_statement_count_is_bounded():
    # Nine tables, so a runaway loop would be obvious.
    assert len(executed("upgrade")) == 30


# --- forbidden privileges ------------------------------------


@pytest.mark.parametrize(
    "privilege",
    ["DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "ALL"],
)
def test_no_forbidden_privilege_is_granted(privilege):
    for statement in executed("upgrade"):
        assert not statement.startswith(f"GRANT {privilege}")


def test_the_migration_declares_the_forbidden_set():
    module = load()

    assert set(module.FORBIDDEN_PRIVILEGES) == {
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
    }


def test_nothing_is_granted_to_public():
    for statement in executed("upgrade"):
        if statement.startswith("GRANT"):
            assert statement.endswith(f"TO {RUNTIME_ROLE}")


def test_only_the_runtime_role_is_named():
    for statement in executed("upgrade"):
        assert "payflow_migrator" not in statement
        assert "postgres" not in statement


@pytest.mark.parametrize(
    "forbidden",
    [
        "CREATE ROLE",
        "ALTER ROLE",
        "DROP ROLE",
        "CREATE FUNCTION",
        "SECURITY DEFINER",
        "GRANT ALL",
        "WITH GRANT OPTION",
        "SET ROLE",
        "ALTER DEFAULT PRIVILEGES",
        "CREATE TABLE",
        "DROP TABLE",
        "ALTER TABLE",
        "DELETE FROM",
        "INSERT INTO",
        "UPDATE payflow",
    ],
)
def test_the_migration_code_contains_no_escalation(forbidden):
    assert forbidden not in code_without_prose()


# --- no expansion onto unrelated tables ----------------------


def test_only_the_nine_intended_tables_are_named():
    statements = executed("upgrade") + list(
        load().revoke_statements()
    )

    named = set()

    for statement in statements:
        for token in statement.split():
            if token.startswith("payflow."):
                named.add(token.split(".", 1)[1].rstrip(","))

    assert named == set(load().ALL_TABLES)
    assert len(named) == 9


@pytest.mark.parametrize(
    "table",
    [
        "provider_webhook_credentials",
        "provider_webhook_endpoints",
        "merchant_api_credentials",
        "merchant_api_credential_scopes",
        "payment_orders",
        "payment_attempts",
        "payment_idempotency_records",
        "payment_attempt_idempotency_records",
        "provider_event_inbox",
        "alembic_version",
    ],
)
def test_unrelated_tables_are_never_named(table):
    for statement in executed("upgrade"):
        assert f"payflow.{table}" not in statement

    for statement in load().revoke_statements():
        assert f"payflow.{table}" not in statement


def test_the_provider_credential_policy_is_untouched():
    module = load()

    assert module.UNTOUCHED_TABLES == (
        "provider_webhook_credentials",
    )

    # Named in prose and in UNTOUCHED_TABLES, never in a
    # statement this migration executes.
    for statement in executed("upgrade"):
        assert "provider_webhook_credentials" not in statement

    for statement in module.revoke_statements():
        assert "provider_webhook_credentials" not in statement


# --- the matrix matches the observed SQL ---------------------


def test_every_observed_insert_column_is_granted():
    statements = executed("upgrade")

    for table, columns in OBSERVED_INSERT_COLUMNS.items():
        assert granted("INSERT", table, statements) == columns


def test_every_observed_update_column_is_granted():
    statements = executed("upgrade")

    for table, columns in OBSERVED_UPDATE_COLUMNS.items():
        assert granted("UPDATE", table, statements) == columns


def test_no_table_is_granted_update_it_does_not_need():
    statements = executed("upgrade")

    for entry in load().IDENTITY_PRIVILEGES:
        if entry.table in OBSERVED_UPDATE_COLUMNS:
            continue

        assert granted("UPDATE", entry.table, statements) is None


def test_the_readable_tables_get_table_wide_select():
    statements = executed("upgrade")

    for table in (
        "users",
        "user_sessions",
        "organizations",
        "organization_memberships",
        "merchant_profiles",
        "auth_tokens",
        "organization_invitations",
    ):
        assert granted("SELECT", table, statements) == "TABLE"


def test_granted_columns_exist_on_the_real_tables():
    """A typo would be a runtime failure, not a test failure."""

    for entry in load().IDENTITY_PRIVILEGES:
        table = Base.metadata.tables[f"payflow.{entry.table}"]
        names = set(table.columns.keys())

        for columns in (entry.insert, entry.update):
            assert set(columns) <= names, entry.table

        if entry.select is not load().TABLE_WIDE:
            assert set(entry.select) <= names, entry.table


def test_no_insert_grant_covers_a_server_generated_column():
    """id and created_at come from the database, not the app."""

    for entry in load().IDENTITY_PRIVILEGES:
        assert not RETURNING_COLUMNS & set(entry.insert)


# --- audit immutability --------------------------------------


def test_audit_events_are_append_only():
    statements = executed("upgrade")

    assert granted("INSERT", "audit_events", statements)
    assert granted("UPDATE", "audit_events", statements) is None
    assert granted("DELETE", "audit_events", statements) is None


def test_audit_events_are_not_readable_by_the_application():
    statements = executed("upgrade")

    # Only what RETURNING needs, so stored audit history cannot
    # be read back through the runtime role.
    assert granted("SELECT", "audit_events", statements) == {
        "created_at",
        "id",
    }


def test_the_audit_payload_cannot_be_read_or_rewritten():
    statements = executed("upgrade")

    readable = granted("SELECT", "audit_events", statements)

    assert "payload" not in readable
    assert "action" not in readable
    assert "actor_user_id" not in readable


def test_the_quarantine_audit_receives_nothing():
    statements = executed("upgrade")

    for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
        assert (
            granted(
                privilege,
                "webhook_quarantine_audit",
                statements,
            )
            is None
        )

    assert (
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.webhook_quarantine_audit "
        f"FROM PUBLIC, {RUNTIME_ROLE}"
    ) in statements


# --- specific tenant and credential invariants ---------------


def test_a_membership_cannot_be_moved_between_tenants():
    entry = entry_for("organization_memberships")

    assert "organization_id" not in entry.update
    assert "user_id" not in entry.update


def test_a_password_or_email_cannot_be_rewritten():
    entry = entry_for("users")

    assert "password_hash" not in entry.update
    assert "email" not in entry.update
    assert "is_active" not in entry.update


def test_a_session_cannot_be_extended_or_transferred():
    entry = entry_for("user_sessions")

    assert entry.update == ("revoked_at",)


def test_a_consumed_token_cannot_be_revived_or_repurposed():
    entry = entry_for("auth_tokens")

    assert entry.update == ("consumed_at",)
    assert "purpose" not in entry.update
    assert "token_hash" not in entry.update


def test_an_invitation_cannot_be_escalated_after_issue():
    entry = entry_for("organization_invitations")

    assert "role" not in entry.update
    assert "email" not in entry.update
    assert "organization_id" not in entry.update
    assert "token_hash" not in entry.update


def test_an_organization_status_cannot_be_changed():
    entry = entry_for("organizations")

    assert entry.update == ()


# --- downgrade -----------------------------------------------


def test_downgrade_revokes_every_table():
    statements = list(load().revoke_statements())

    assert len(statements) == 9

    for table in load().ALL_TABLES:
        assert (
            "REVOKE ALL PRIVILEGES ON TABLE "
            f"payflow.{table} FROM PUBLIC, {RUNTIME_ROLE}"
        ) in statements


def test_downgrade_grants_nothing():
    for statement in load().revoke_statements():
        assert "GRANT" not in statement


def test_downgrade_drops_no_data():
    """Reversing a grant must not destroy anything.

    Checked against the rendered statements rather than the
    source, because FORBIDDEN_PRIVILEGES legitimately contains
    the word TRUNCATE as a privilege name to never grant.
    """

    for statement in executed("upgrade") + executed("downgrade"):
        for forbidden in (
            "DROP TABLE",
            "DROP SCHEMA",
            "TRUNCATE ",
            "DELETE FROM",
            "ALTER TABLE",
        ):
            assert forbidden not in statement
