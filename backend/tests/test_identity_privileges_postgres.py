"""Real-PostgreSQL verification of the identity privilege matrix.

Explicit opt-in only, against the attested disposable lab.

The offline tests in test_identity_privileges_migration.py pin
the SQL the migration renders. This file checks what a real
server actually granted once that SQL ran, and then exercises
the resulting privileges from the runtime role in both
directions: every operation the application performs must
succeed, and every operation it must never perform has to fail
with insufficient_privilege.

Every test runs inside a transaction that is rolled back, and a
closing test asserts the row counts are unchanged.

No payment is processed, no provider is contacted, and no
privilege is granted or revoked here.
"""

import hashlib
import os
import uuid

from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from alembic.config import Config
from alembic.script import ScriptDirectory

from psycopg import sql
from psycopg.errors import InsufficientPrivilege

from tests import _lab_target as lab
from tests.test_identity_privileges_migration import (
    load as load_migration,
)


SELECTOR_VAR = "PAYFLOW_IDENTITY_PRIVILEGE_TEST_DB"

SCHEMA = "payflow"

IDENTITY_TABLES = (
    "users",
    "user_sessions",
    "organizations",
    "organization_memberships",
    "merchant_profiles",
    "auth_tokens",
    "organization_invitations",
    "audit_events",
)

# Privileges no identity table may hold, at any level.
FORBIDDEN = ("DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")

# Tables this migration must not have touched, with the
# privileges they held before it ran.
UNRELATED_EXPECTATIONS = {
    "provider_webhook_credentials": set(),
    "provider_webhook_endpoints": {"SELECT"},
    "merchant_api_credentials": {"SELECT"},
    "merchant_api_credential_scopes": {"SELECT"},
    "payment_orders": {"SELECT", "INSERT"},
    # Phase 7G.15 converted this table's INSERT from
    # table-level to a nine-column list, so the table-level
    # privilege is gone. SELECT is unchanged.
    "payment_attempts": {"SELECT"},
    "payment_idempotency_records": {"SELECT", "INSERT"},
    "payment_attempt_idempotency_records": {"SELECT", "INSERT"},
    "provider_event_inbox": {"SELECT", "INSERT"},
    "webhook_quarantine_audit": set(),
    "alembic_version": set(),
}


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


def digest():
    return hashlib.sha256(uuid.uuid4().bytes).hexdigest()


def future(hours=12):
    return datetime.now(timezone.utc) + timedelta(hours=hours)


def _connect(role):
    url = lab.role_url(role)

    connection = psycopg.connect(
        host=url.host,
        port=url.port,
        dbname=url.database,
        user=url.username,
        password=url.password,
        connect_timeout=10,
        autocommit=False,
    )

    try:
        lab.verify_connected_server(
            connection,
            expected_role=role,
        )
    except BaseException:
        connection.close()
        raise

    return connection


@pytest.fixture
def migrator():
    connection = _connect(lab.MIGRATOR_ROLE)

    try:
        yield connection
    finally:
        connection.rollback()
        connection.close()


@pytest.fixture
def runtime():
    connection = _connect(lab.RUNTIME_ROLE)

    try:
        yield connection
    finally:
        connection.rollback()
        connection.close()


def table_privileges(connection, table):
    held = set()

    for privilege in (
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
    ):
        allowed, = connection.execute(
            "SELECT has_table_privilege(%s, %s, %s)",
            ("payflow_runtime", f"{SCHEMA}.{table}", privilege),
        ).fetchone()

        if allowed:
            held.add(privilege)

    return held


def column_privileges(connection, table, privilege):
    names = [
        name
        for name, in connection.execute(
            "SELECT column_name "
            "FROM information_schema.columns "
            "WHERE table_schema = %s AND table_name = %s",
            (SCHEMA, table),
        ).fetchall()
    ]

    allowed = set()

    for column in names:
        held, = connection.execute(
            "SELECT has_column_privilege(%s, %s, %s, %s)",
            (
                "payflow_runtime",
                f"{SCHEMA}.{table}",
                column,
                privilege,
            ),
        ).fetchone()

        if held:
            allowed.add(column)

    return allowed


def all_columns(connection, table):
    return {
        name
        for name, in connection.execute(
            "SELECT column_name "
            "FROM information_schema.columns "
            "WHERE table_schema = %s AND table_name = %s",
            (SCHEMA, table),
        ).fetchall()
    }


# --- the migration actually ran -------------------------------


def test_the_schema_includes_the_identity_grants(migrator):
    """The database is at or beyond the identity grants.

    Pinned by ancestry, so a later migration does not invalidate
    this file and the same checks run against a freshly built
    database as against an incrementally migrated one.
    """

    revision, = migrator.execute(
        f"SELECT version_num FROM {SCHEMA}.alembic_version"
    ).fetchone()

    scripts = ScriptDirectory.from_config(Config("alembic.ini"))

    ancestry = {
        script.revision
        for script in scripts.iterate_revisions(revision, "base")
    }

    assert "d4f7b1e9c250" in ancestry


def test_the_runtime_role_is_not_privileged(runtime):
    attributes = runtime.execute(
        "SELECT rolsuper, rolcreatedb, rolcreaterole, "
        "rolreplication, rolbypassrls "
        "FROM pg_catalog.pg_roles WHERE rolname = current_user"
    ).fetchone()

    assert attributes == (False, False, False, False, False)


# --- the observed matrix matches the design ------------------


def test_every_design_entry_matches_the_database(migrator):
    module = load_migration()

    for entry in module.IDENTITY_PRIVILEGES:
        table = entry.table

        insert = column_privileges(migrator, table, "INSERT")
        update = column_privileges(migrator, table, "UPDATE")

        assert insert == set(entry.insert), table
        assert update == set(entry.update), table

        held = table_privileges(migrator, table)

        if entry.select is module.TABLE_WIDE:
            assert "SELECT" in held, table
            assert column_privileges(
                migrator, table, "SELECT"
            ) == all_columns(migrator, table), table
        else:
            assert "SELECT" not in held, table
            assert column_privileges(
                migrator, table, "SELECT"
            ) == set(entry.select), table


@pytest.mark.parametrize("table", IDENTITY_TABLES)
def test_no_identity_table_holds_a_forbidden_privilege(
    migrator,
    table,
):
    held = table_privileges(migrator, table)

    assert held.isdisjoint(FORBIDDEN), (table, held)


def test_the_quarantine_audit_received_nothing(migrator):
    assert table_privileges(
        migrator,
        "webhook_quarantine_audit",
    ) == set()


def test_the_provider_credential_policy_survived(migrator):
    assert table_privileges(
        migrator,
        "provider_webhook_credentials",
    ) == set()


@pytest.mark.parametrize(
    "table,expected",
    sorted(UNRELATED_EXPECTATIONS.items()),
)
def test_no_unrelated_table_gained_privileges(
    migrator,
    table,
    expected,
):
    assert table_privileges(migrator, table) == expected, table


def test_no_update_privilege_leaked_onto_a_read_only_table(
    migrator,
):
    for table in ("organizations", "merchant_profiles"):
        assert column_privileges(
            migrator, table, "UPDATE"
        ) == set(), table


# --- positive behaviour: the application's own writes --------


@pytest.fixture
def seeded(runtime):
    """A full identity graph written by the runtime role.

    Every insert here is one the application performs, so this
    fixture passing is itself the positive half of the proof.
    """

    user = uuid.uuid4()
    organization = uuid.uuid4()

    runtime.execute(
        f"INSERT INTO {SCHEMA}.users "
        "(email, password_hash, display_name, email_verified_at) "
        "VALUES (%s, %s, %s, NULL) RETURNING id",
        (
            f"probe-{uuid.uuid4().hex[:12]}@example.invalid",
            "not-a-real-hash",
            "Probe",
        ),
    )

    user, = runtime.execute(
        f"SELECT id FROM {SCHEMA}.users "
        "ORDER BY created_at DESC LIMIT 1"
    ).fetchone()

    organization, = runtime.execute(
        f"INSERT INTO {SCHEMA}.organizations (name, slug) "
        "VALUES (%s, %s) RETURNING id",
        ("Probe Business", f"org-{uuid.uuid4().hex[:12]}"),
    ).fetchone()

    membership, = runtime.execute(
        f"INSERT INTO {SCHEMA}.organization_memberships "
        "(organization_id, user_id, role, status) "
        "VALUES (%s, %s, 'owner', 'invited') RETURNING id",
        (organization, user),
    ).fetchone()

    runtime.execute(
        f"INSERT INTO {SCHEMA}.merchant_profiles "
        "(organization_id, business_name, onboarding_status) "
        "VALUES (%s, %s, 'draft')",
        (organization, "Probe Business"),
    )

    token, = runtime.execute(
        f"INSERT INTO {SCHEMA}.auth_tokens "
        "(user_id, purpose, token_hash, expires_at, consumed_at) "
        "VALUES (%s, 'email_verification', %s, %s, NULL) "
        "RETURNING id",
        (user, digest(), future(24)),
    ).fetchone()

    session_row, = runtime.execute(
        f"INSERT INTO {SCHEMA}.user_sessions "
        "(user_id, token_hash, expires_at, revoked_at) "
        "VALUES (%s, %s, %s, NULL) RETURNING id",
        (user, digest(), future(12)),
    ).fetchone()

    invitation, = runtime.execute(
        f"INSERT INTO {SCHEMA}.organization_invitations "
        "(organization_id, invited_by_user_id, email, role, "
        "token_hash, expires_at, accepted_at, "
        "accepted_user_id, revoked_at) "
        "VALUES (%s, %s, %s, 'developer', %s, %s, "
        "NULL, NULL, NULL) RETURNING id",
        (
            organization,
            user,
            f"guest-{uuid.uuid4().hex[:10]}@example.invalid",
            digest(),
            future(24 * 7),
        ),
    ).fetchone()

    runtime.execute(
        f"INSERT INTO {SCHEMA}.audit_events "
        "(organization_id, actor_user_id, action, subject_type, "
        "subject_id, payload) "
        "VALUES (%s, %s, 'identity.probe', 'user', %s, %s)",
        (organization, user, str(user), "{}"),
    )

    return {
        "user": user,
        "organization": organization,
        "membership": membership,
        "token": token,
        "session": session_row,
        "invitation": invitation,
    }


def test_the_runtime_role_can_write_the_identity_graph(seeded):
    assert seeded["user"] is not None
    assert seeded["organization"] is not None


def test_a_user_can_be_marked_verified(runtime, seeded):
    runtime.execute(
        f"UPDATE {SCHEMA}.users SET email_verified_at = %s "
        "WHERE id = %s",
        (datetime.now(timezone.utc), seeded["user"]),
    )

    verified, = runtime.execute(
        f"SELECT email_verified_at FROM {SCHEMA}.users "
        "WHERE id = %s",
        (seeded["user"],),
    ).fetchone()

    assert verified is not None


def test_a_token_can_be_consumed(runtime, seeded):
    runtime.execute(
        f"UPDATE {SCHEMA}.auth_tokens SET consumed_at = %s "
        "WHERE id = %s",
        (datetime.now(timezone.utc), seeded["token"]),
    )


def test_a_session_can_be_revoked(runtime, seeded):
    runtime.execute(
        f"UPDATE {SCHEMA}.user_sessions SET revoked_at = %s "
        "WHERE id = %s",
        (datetime.now(timezone.utc), seeded["session"]),
    )


def test_a_membership_role_and_status_can_change(
    runtime,
    seeded,
):
    runtime.execute(
        f"UPDATE {SCHEMA}.organization_memberships "
        "SET status = 'active' WHERE id = %s",
        (seeded["membership"],),
    )

    runtime.execute(
        f"UPDATE {SCHEMA}.organization_memberships "
        "SET role = 'admin' WHERE id = %s",
        (seeded["membership"],),
    )


def test_an_invitation_can_be_accepted(runtime, seeded):
    runtime.execute(
        f"UPDATE {SCHEMA}.organization_invitations "
        "SET accepted_at = %s, accepted_user_id = %s "
        "WHERE id = %s",
        (
            datetime.now(timezone.utc),
            seeded["user"],
            seeded["invitation"],
        ),
    )


def test_an_invitation_can_be_revoked(runtime, seeded):
    runtime.execute(
        f"UPDATE {SCHEMA}.organization_invitations "
        "SET revoked_at = %s WHERE id = %s",
        (datetime.now(timezone.utc), seeded["invitation"]),
    )


def test_the_application_can_read_what_it_needs(
    runtime,
    seeded,
):
    for table in (
        "users",
        "user_sessions",
        "organizations",
        "organization_memberships",
        "merchant_profiles",
        "auth_tokens",
        "organization_invitations",
    ):
        count, = runtime.execute(
            sql.SQL("SELECT count(*) FROM {}.{}").format(
                sql.Identifier(SCHEMA),
                sql.Identifier(table),
            )
        ).fetchone()

        assert count >= 1, table


# --- negative behaviour: prohibited column writes ------------


@pytest.mark.parametrize(
    "table,column,value",
    [
        ("users", "password_hash", "rewritten"),
        ("users", "email", "attacker@example.invalid"),
        ("users", "is_active", False),
        ("users", "display_name", "renamed"),
        ("users", "created_at", "2020-01-01T00:00:00+00:00"),
        ("user_sessions", "token_hash", "0" * 64),
        ("user_sessions", "user_id", None),
        ("user_sessions", "expires_at", "2030-01-01T00:00:00+00:00"),
        ("organizations", "status", "suspended"),
        ("organizations", "name", "renamed"),
        ("organizations", "slug", "renamed-slug"),
        ("organization_memberships", "organization_id", None),
        ("organization_memberships", "user_id", None),
        ("merchant_profiles", "onboarding_status", "approved"),
        ("merchant_profiles", "business_name", "renamed"),
        ("auth_tokens", "purpose", "password_reset"),
        ("auth_tokens", "token_hash", "0" * 64),
        ("auth_tokens", "expires_at", "2030-01-01T00:00:00+00:00"),
        ("organization_invitations", "role", "admin"),
        ("organization_invitations", "email", "x@example.invalid"),
        ("organization_invitations", "token_hash", "0" * 64),
        ("organization_invitations", "organization_id", None),
        ("audit_events", "payload", "{}"),
        ("audit_events", "action", "rewritten"),
        ("audit_events", "organization_id", None),
    ],
)
def test_a_prohibited_column_write_is_refused(
    runtime,
    table,
    column,
    value,
):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(
            sql.SQL("UPDATE {}.{} SET {} = %s").format(
                sql.Identifier(SCHEMA),
                sql.Identifier(table),
                sql.Identifier(column),
            ),
            (value,),
        )


@pytest.mark.parametrize(
    "table,column",
    [
        ("users", "id"),
        ("users", "created_at"),
        ("users", "is_active"),
        ("organizations", "id"),
        ("organizations", "status"),
        ("organizations", "created_at"),
        ("audit_events", "id"),
        ("audit_events", "created_at"),
        ("auth_tokens", "created_at"),
        ("user_sessions", "created_at"),
    ],
)
def test_a_server_generated_column_cannot_be_inserted(
    runtime,
    table,
    column,
):
    allowed = column_privileges(runtime, table, "INSERT")

    assert column not in allowed, (table, column)


# --- negative behaviour: destruction -------------------------


@pytest.mark.parametrize("table", IDENTITY_TABLES)
def test_delete_is_refused(runtime, table):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(
            sql.SQL("DELETE FROM {}.{}").format(
                sql.Identifier(SCHEMA),
                sql.Identifier(table),
            )
        )


@pytest.mark.parametrize("table", IDENTITY_TABLES)
def test_truncate_is_refused(runtime, table):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(
            sql.SQL("TRUNCATE {}.{}").format(
                sql.Identifier(SCHEMA),
                sql.Identifier(table),
            )
        )


# --- negative behaviour: the audit trail ---------------------


def test_an_audit_event_cannot_be_altered(runtime):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(
            f"UPDATE {SCHEMA}.audit_events "
            "SET action = 'rewritten'"
        )


def test_an_audit_event_cannot_be_removed(runtime):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(f"DELETE FROM {SCHEMA}.audit_events")


@pytest.mark.parametrize(
    "column",
    [
        "payload",
        "action",
        "actor_user_id",
        "organization_id",
        "subject_type",
        "subject_id",
    ],
)
def test_audit_content_cannot_be_read(runtime, column):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(
            sql.SQL("SELECT {} FROM {}.audit_events").format(
                sql.Identifier(column),
                sql.Identifier(SCHEMA),
            )
        )


def test_the_whole_audit_row_cannot_be_read(runtime):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(
            f"SELECT * FROM {SCHEMA}.audit_events"
        )


def test_only_the_returning_columns_are_readable(runtime):
    # What the ORM reads back after an insert, and nothing else.
    count, = runtime.execute(
        f"SELECT count(id) FROM {SCHEMA}.audit_events"
    ).fetchone()

    assert count >= 0

    runtime.execute(
        f"SELECT id, created_at FROM {SCHEMA}.audit_events "
        "LIMIT 1"
    )


# --- negative behaviour: the credential boundary -------------


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT 1 FROM payflow.provider_webhook_credentials",
        "SELECT ciphertext FROM "
        "payflow.provider_webhook_credentials",
        "DELETE FROM payflow.provider_webhook_credentials",
        "UPDATE payflow.provider_webhook_credentials "
        "SET version = version",
    ],
)
def test_the_provider_credential_table_is_still_sealed(
    runtime,
    statement,
):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(statement)


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT 1 FROM payflow.webhook_quarantine_audit",
        "INSERT INTO payflow.webhook_quarantine_audit "
        "(organization_id) VALUES (NULL)",
    ],
)
def test_the_quarantine_audit_is_unreachable(runtime, statement):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(statement)


# --- negative behaviour: escalation --------------------------


def test_the_runtime_role_cannot_create_objects(runtime):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(
            f"CREATE TABLE {SCHEMA}.identity_escape (id int)"
        )


def test_the_runtime_role_cannot_grant_itself_privileges(
    runtime,
):
    with pytest.raises(psycopg.Error):
        runtime.execute(
            f"GRANT DELETE ON TABLE {SCHEMA}.audit_events "
            "TO payflow_runtime"
        )


def test_the_runtime_role_holds_no_role_membership(runtime):
    memberships = runtime.execute(
        "SELECT r.rolname FROM pg_catalog.pg_auth_members m "
        "JOIN pg_catalog.pg_roles r ON r.oid = m.roleid "
        "JOIN pg_catalog.pg_roles g ON g.oid = m.member "
        "WHERE g.rolname = current_user"
    ).fetchall()

    assert memberships == []


def test_no_definer_rights_function_exists(migrator):
    functions = migrator.execute(
        "SELECT p.proname FROM pg_catalog.pg_proc p "
        "JOIN pg_catalog.pg_namespace n "
        "ON n.oid = p.pronamespace "
        "WHERE n.nspname = %s AND p.prosecdef",
        (SCHEMA,),
    ).fetchall()

    assert functions == []


# --- integrity after the run ---------------------------------


def test_the_identity_tables_are_empty_again(migrator):
    """Every test above rolled back."""

    for table in IDENTITY_TABLES:
        count, = migrator.execute(
            sql.SQL("SELECT count(*) FROM {}.{}").format(
                sql.Identifier(SCHEMA),
                sql.Identifier(table),
            )
        ).fetchone()

        assert count == 0, table
