"""Real-PostgreSQL verification of the credential privilege matrix.

Explicit opt-in only, against the attested disposable lab. This
file is the first evidence that the credential foundation's
central security claim holds against a real server rather than
against unexecuted SQL:

  * the runtime role holds no privilege at all on the provider
    webhook credential table, so the provider verification chain
    is unreachable from the application's own database account;
  * the column-level INSERT and UPDATE grants on the merchant
    credential table accept exactly the columns the services
    name, and refuse every other column;
  * the schema's uniqueness, tenant-qualified foreign keys and
    CHECK constraints reject incoherent and cross-tenant rows.

Every test runs inside a transaction that is rolled back, and a
closing test asserts the credential tables are empty again.

No payment is processed, no provider is contacted, and no
privilege is granted or revoked here.
"""

import os
import uuid

from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from alembic.config import Config
from alembic.script import ScriptDirectory

from psycopg import sql
from psycopg.errors import (
    CheckViolation,
    ForeignKeyViolation,
    InsufficientPrivilege,
    UniqueViolation,
)

from app.credentials.api_key_format import generate_api_key
from app.credentials.provider_credential_policy import (
    SANDBOX_PROVIDER_CODE,
    endpoint_token_digest,
    generate_endpoint_token,
)
from app.services.merchant_api_authentication import (
    USAGE_UPDATE_COLUMNS,
)
from app.services.merchant_api_credentials import (
    CREDENTIAL_INSERT_COLUMNS,
    REVOKE_UPDATE_COLUMNS,
)
from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_CREDENTIAL_PRIVILEGE_TEST_DB"

SCHEMA = "payflow"

MERCHANT = "merchant_api_credentials"
SCOPES = "merchant_api_credential_scopes"
ENDPOINTS = "provider_webhook_endpoints"
PROVIDER = "provider_webhook_credentials"

CREDENTIAL_TABLES = (MERCHANT, SCOPES, ENDPOINTS, PROVIDER)

# Granted to payflow_runtime by the credential migration.
GRANTED_UPDATE_COLUMNS = tuple(
    dict.fromkeys(REVOKE_UPDATE_COLUMNS + USAGE_UPDATE_COLUMNS)
)

NOW = datetime(2026, 11, 23, 12, 0, 0, tzinfo=timezone.utc)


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


# --- connections --------------------------------------------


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


@pytest.fixture(scope="module")
def tenants():
    """Two committed organizations and one user.

    Committed, because the runtime role is a separate session and
    cannot see another session's uncommitted rows. Removed again
    in teardown.
    """

    connection = _connect(lab.MIGRATOR_ROLE)

    # _connect verifies the server with a query, which opens a
    # transaction. Ending it matters: psycopg turns a nested
    # transaction() into a savepoint, which would release
    # without committing, and close() would then discard the
    # seed. These commits are explicit for that reason.
    connection.rollback()

    organization_a = uuid.uuid4()
    organization_b = uuid.uuid4()
    user = uuid.uuid4()

    try:
        for identifier, slug in (
            (organization_a, "lab-tenant-a"),
            (organization_b, "lab-tenant-b"),
        ):
            connection.execute(
                f"INSERT INTO {SCHEMA}.organizations "
                "(id, name, slug, status, created_at) "
                "VALUES (%s, %s, %s, 'active', %s)",
                (identifier, slug, slug, NOW),
            )

        connection.execute(
            f"INSERT INTO {SCHEMA}.users "
            "(id, email, password_hash, is_active, created_at) "
            "VALUES (%s, %s, %s, true, %s)",
            (
                user,
                f"lab-{user.hex[:12]}@example.invalid",
                "not-a-real-hash",
                NOW,
            ),
        )

        connection.execute(
            f"INSERT INTO {SCHEMA}.organization_memberships "
            "(id, organization_id, user_id, role, status, "
            "created_at) VALUES (%s, %s, %s, 'owner', "
            "'active', %s)",
            (uuid.uuid4(), organization_a, user, NOW),
        )

        connection.commit()

        yield {
            "a": organization_a,
            "b": organization_b,
            "user": user,
        }
    finally:
        try:
            connection.rollback()

            for table, column, value in (
                (
                    "organization_memberships",
                    "organization_id",
                    organization_a,
                ),
                ("users", "id", user),
                ("organizations", "id", organization_a),
                ("organizations", "id", organization_b),
            ):
                connection.execute(
                    sql.SQL(
                        "DELETE FROM {}.{} WHERE {} = %s"
                    ).format(
                        sql.Identifier(SCHEMA),
                        sql.Identifier(table),
                        sql.Identifier(column),
                    ),
                    (value,),
                )

            connection.commit()
        finally:
            connection.close()


# --- row builders -------------------------------------------


def merchant_row(organization_id, user_id, **overrides):
    generated = generate_api_key("sandbox")

    row = {
        "id": uuid.uuid4(),
        "organization_id": organization_id,
        "key_identifier": generated.key_identifier,
        "secret_sha256": generated.secret_sha256,
        "environment": "sandbox",
        "label": "lab credential",
        "status": "active",
        "created_by_user_id": user_id,
        "created_at": NOW,
        "expires_at": NOW + timedelta(days=90),
        "rotates_credential_id": None,
    }

    row.update(overrides)

    return row


def insert_merchant(connection, row, columns=None):
    names = tuple(columns or CREDENTIAL_INSERT_COLUMNS)

    statement = sql.SQL(
        "INSERT INTO {}.{} ({}) VALUES ({})"
    ).format(
        sql.Identifier(SCHEMA),
        sql.Identifier(MERCHANT),
        sql.SQL(", ").join(sql.Identifier(n) for n in names),
        sql.SQL(", ").join(sql.Placeholder() for _ in names),
    )

    return connection.execute(
        statement,
        tuple(row[name] for name in names),
    )


def insert_endpoint(connection, organization_id, **overrides):
    row = {
        "id": uuid.uuid4(),
        "organization_id": organization_id,
        "provider_code": SANDBOX_PROVIDER_CODE,
        "provider_account_ref": f"acct-{uuid.uuid4().hex[:10]}",
        "endpoint_token_sha256": endpoint_token_digest(
            generate_endpoint_token()
        ),
        "status": "active",
        "created_at": NOW,
    }

    row.update(overrides)

    connection.execute(
        f"INSERT INTO {SCHEMA}.{ENDPOINTS} "
        "(id, organization_id, provider_code, "
        "provider_account_ref, endpoint_token_sha256, status, "
        "created_at) VALUES (%s, %s, %s, %s, %s, %s, %s)",
        (
            row["id"],
            row["organization_id"],
            row["provider_code"],
            row["provider_account_ref"],
            row["endpoint_token_sha256"],
            row["status"],
            row["created_at"],
        ),
    )

    return row


def provider_row(organization_id, endpoint_id, **overrides):
    row = {
        "id": uuid.uuid4(),
        "organization_id": organization_id,
        "endpoint_id": endpoint_id,
        "version": 1,
        "status": "pending",
        "key_id": "lab-key-1",
        "nonce": bytes(range(12)),
        "ciphertext": bytes(64),
        "aad_sha256": "a" * 64,
        "provisioned_by": "lab_fixture",
        "created_at": NOW,
        "activated_at": None,
        "retired_at": None,
        "revoked_at": None,
        "verification_grace_until": None,
    }

    row.update(overrides)

    return row


def insert_provider(connection, row):
    names = tuple(row)

    statement = sql.SQL(
        "INSERT INTO {}.{} ({}) VALUES ({})"
    ).format(
        sql.Identifier(SCHEMA),
        sql.Identifier(PROVIDER),
        sql.SQL(", ").join(sql.Identifier(n) for n in names),
        sql.SQL(", ").join(sql.Placeholder() for _ in names),
    )

    return connection.execute(
        statement,
        tuple(row[name] for name in names),
    )


# --- the attestation itself ---------------------------------


def test_the_lab_is_the_attested_server(runtime):
    lab.verify_connected_server(
        runtime,
        expected_role=lab.RUNTIME_ROLE,
    )


def test_the_schema_includes_the_credential_foundation(migrator):
    """The lab is at or beyond the credential foundation.

    Pinned by ancestry rather than by an exact revision, so
    adding a later migration does not invalidate this file.
    """

    revision, = migrator.execute(
        f"SELECT version_num FROM {SCHEMA}.alembic_version"
    ).fetchone()

    scripts = ScriptDirectory.from_config(Config("alembic.ini"))

    ancestry = {
        script.revision
        for script in scripts.iterate_revisions(revision, "base")
    }

    assert "c3a8f17d6b24" in ancestry


def test_every_credential_table_exists(migrator):
    present = {
        name
        for name, in migrator.execute(
            "SELECT tablename FROM pg_catalog.pg_tables "
            "WHERE schemaname = %s",
            (SCHEMA,),
        ).fetchall()
    }

    assert set(CREDENTIAL_TABLES) <= present


def test_the_runtime_role_is_not_privileged(runtime):
    attributes = runtime.execute(
        "SELECT rolsuper, rolcreatedb, rolcreaterole, "
        "rolreplication, rolbypassrls "
        "FROM pg_catalog.pg_roles WHERE rolname = current_user"
    ).fetchone()

    # Every denial below would be meaningless against a
    # superuser, which bypasses all table privileges.
    assert attributes == (False, False, False, False, False)


# --- the provider credential table is unreachable -----------


@pytest.mark.parametrize(
    "statement",
    [
        f"SELECT 1 FROM {SCHEMA}.{PROVIDER}",
        f"SELECT count(*) FROM {SCHEMA}.{PROVIDER}",
        f"SELECT ciphertext FROM {SCHEMA}.{PROVIDER} LIMIT 1",
        f"SELECT nonce, key_id FROM {SCHEMA}.{PROVIDER} LIMIT 1",
        f"DELETE FROM {SCHEMA}.{PROVIDER}",
        f"UPDATE {SCHEMA}.{PROVIDER} SET version = version",
        f"TRUNCATE {SCHEMA}.{PROVIDER}",
    ],
)
def test_runtime_cannot_touch_provider_credentials(
    runtime,
    statement,
):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(statement)


def test_runtime_cannot_insert_a_provider_credential(
    runtime,
    tenants,
):
    row = provider_row(tenants["a"], uuid.uuid4())

    with pytest.raises(InsufficientPrivilege):
        insert_provider(runtime, row)


def test_runtime_holds_no_privilege_of_any_kind(runtime):
    granted = [
        privilege
        for privilege in (
            "SELECT",
            "INSERT",
            "UPDATE",
            "DELETE",
            "TRUNCATE",
            "REFERENCES",
            "TRIGGER",
        )
        if runtime.execute(
            "SELECT has_table_privilege(current_user, %s, %s)",
            (f"{SCHEMA}.{PROVIDER}", privilege),
        ).fetchone()[0]
    ]

    assert granted == []


def test_runtime_cannot_read_any_provider_secret_column(runtime):
    for column in ("ciphertext", "nonce", "key_id", "aad_sha256"):
        allowed, = runtime.execute(
            "SELECT has_column_privilege(current_user, %s, %s, "
            "'SELECT')",
            (f"{SCHEMA}.{PROVIDER}", column),
        ).fetchone()

        assert allowed is False, column


def test_the_migrator_can_read_the_provider_table(
    migrator,
    tenants,
):
    # The denial is specific to the runtime role, not a broken
    # table: provisioning runs as a different account.
    count, = migrator.execute(
        f"SELECT count(*) FROM {SCHEMA}.{PROVIDER}"
    ).fetchone()

    assert count == 0


# --- the endpoint table is read-only for the runtime --------


def test_runtime_may_read_endpoints(runtime):
    count, = runtime.execute(
        f"SELECT count(*) FROM {SCHEMA}.{ENDPOINTS}"
    ).fetchone()

    assert count >= 0


def test_runtime_cannot_write_endpoints(runtime, tenants):
    with pytest.raises(InsufficientPrivilege):
        insert_endpoint(runtime, tenants["a"])


@pytest.mark.parametrize(
    "statement",
    [
        f"UPDATE {SCHEMA}.{ENDPOINTS} SET status = 'disabled'",
        f"DELETE FROM {SCHEMA}.{ENDPOINTS}",
        f"TRUNCATE {SCHEMA}.{ENDPOINTS}",
    ],
)
def test_runtime_cannot_modify_endpoints(runtime, statement):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(statement)


# --- merchant credential column-level grants ----------------


def test_the_service_insert_column_list_is_accepted(
    runtime,
    tenants,
):
    row = merchant_row(tenants["a"], tenants["user"])

    insert_merchant(runtime, row)

    stored, = runtime.execute(
        f"SELECT count(*) FROM {SCHEMA}.{MERCHANT} "
        "WHERE id = %s",
        (row["id"],),
    ).fetchone()

    assert stored == 1


@pytest.mark.parametrize(
    "column,value",
    [
        ("usage_count", 5),
        ("revoked_at", NOW),
        ("revoked_by_user_id", None),
        ("last_used_at", NOW),
    ],
)
def test_an_ungranted_insert_column_is_refused(
    runtime,
    tenants,
    column,
    value,
):
    row = merchant_row(tenants["a"], tenants["user"])
    row[column] = value

    with pytest.raises(InsufficientPrivilege):
        insert_merchant(
            runtime,
            row,
            columns=CREDENTIAL_INSERT_COLUMNS + (column,),
        )


def test_the_granted_update_columns_are_accepted(
    runtime,
    tenants,
):
    row = merchant_row(tenants["a"], tenants["user"])
    insert_merchant(runtime, row)

    # Usage metadata moves on its own.
    for column, value in (
        ("last_used_at", NOW),
        ("usage_count", 1),
    ):
        runtime.execute(
            sql.SQL("UPDATE {}.{} SET {} = %s WHERE id = %s").format(
                sql.Identifier(SCHEMA),
                sql.Identifier(MERCHANT),
                sql.Identifier(column),
            ),
            (value, row["id"]),
        )

    # The revocation triple has to move together, because the
    # status and the revocation timestamp are tied by a CHECK.
    # This is the exact shape of the revoke service's UPDATE.
    runtime.execute(
        f"UPDATE {SCHEMA}.{MERCHANT} SET status = %s, "
        "revoked_at = %s, revoked_by_user_id = %s WHERE id = %s",
        ("revoked", NOW, tenants["user"], row["id"]),
    )

    status, revoked_at, usage = runtime.execute(
        f"SELECT status, revoked_at, usage_count "
        f"FROM {SCHEMA}.{MERCHANT} WHERE id = %s",
        (row["id"],),
    ).fetchone()

    assert status == "revoked"
    assert revoked_at is not None
    assert usage == 1


def test_a_partial_revocation_is_refused(runtime, tenants):
    """Status and revocation timestamp cannot drift apart.

    The grant permits both columns, so this is the database
    keeping a revoked row coherent, not a privilege check.
    """

    row = merchant_row(tenants["a"], tenants["user"])
    insert_merchant(runtime, row)

    with pytest.raises(CheckViolation):
        runtime.execute(
            f"UPDATE {SCHEMA}.{MERCHANT} SET status = 'revoked' "
            "WHERE id = %s",
            (row["id"],),
        )


@pytest.mark.parametrize(
    "column,value",
    [
        ("key_identifier", "pf_sk_sbx_0123456789abcdef"),
        ("secret_sha256", "b" * 64),
        ("environment", "live"),
        ("expires_at", NOW),
        ("created_at", NOW),
        ("organization_id", None),
        ("label", "renamed"),
        ("created_by_user_id", None),
        ("rotates_credential_id", None),
        ("id", None),
    ],
)
def test_an_ungranted_update_column_is_refused(
    runtime,
    tenants,
    column,
    value,
):
    row = merchant_row(tenants["a"], tenants["user"])
    insert_merchant(runtime, row)

    with pytest.raises(InsufficientPrivilege):
        runtime.execute(
            sql.SQL("UPDATE {}.{} SET {} = %s WHERE id = %s").format(
                sql.Identifier(SCHEMA),
                sql.Identifier(MERCHANT),
                sql.Identifier(column),
            ),
            (value, row["id"]),
        )


def test_the_update_grant_is_exactly_as_designed(runtime):
    columns = {
        name
        for name, in runtime.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = %s AND table_name = %s",
            (SCHEMA, MERCHANT),
        ).fetchall()
    }

    granted = {
        name
        for name in columns
        if runtime.execute(
            "SELECT has_column_privilege(current_user, %s, %s, "
            "'UPDATE')",
            (f"{SCHEMA}.{MERCHANT}", name),
        ).fetchone()[0]
    }

    assert granted == set(GRANTED_UPDATE_COLUMNS)


def test_the_insert_grant_is_exactly_as_designed(runtime):
    columns = {
        name
        for name, in runtime.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = %s AND table_name = %s",
            (SCHEMA, MERCHANT),
        ).fetchall()
    }

    granted = {
        name
        for name in columns
        if runtime.execute(
            "SELECT has_column_privilege(current_user, %s, %s, "
            "'INSERT')",
            (f"{SCHEMA}.{MERCHANT}", name),
        ).fetchone()[0]
    }

    assert granted == set(CREDENTIAL_INSERT_COLUMNS)


@pytest.mark.parametrize(
    "statement",
    [
        f"DELETE FROM {SCHEMA}.{MERCHANT}",
        f"TRUNCATE {SCHEMA}.{MERCHANT}",
    ],
)
def test_a_merchant_credential_cannot_be_destroyed(
    runtime,
    statement,
):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(statement)


# --- scopes are insert-only ---------------------------------


def test_a_scope_can_be_granted_once(runtime, tenants):
    row = merchant_row(tenants["a"], tenants["user"])
    insert_merchant(runtime, row)

    runtime.execute(
        f"INSERT INTO {SCHEMA}.{SCOPES} (credential_id, scope) "
        "VALUES (%s, %s)",
        (row["id"], "payments.read"),
    )

    stored, = runtime.execute(
        f"SELECT count(*) FROM {SCHEMA}.{SCOPES} "
        "WHERE credential_id = %s",
        (row["id"],),
    ).fetchone()

    assert stored == 1


@pytest.mark.parametrize(
    "statement",
    [
        f"UPDATE {SCHEMA}.{SCOPES} SET scope = 'payments.create'",
        f"DELETE FROM {SCHEMA}.{SCOPES}",
        f"TRUNCATE {SCHEMA}.{SCOPES}",
    ],
)
def test_a_granted_scope_is_immutable(runtime, statement):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(statement)


@pytest.mark.parametrize(
    "scope",
    [
        "credentials.manage",
        "organizations.manage",
        "members.manage",
        "billing.manage",
        "payments.assign_reference",
        "",
        "PAYMENTS.READ",
    ],
)
def test_an_ungrantable_scope_is_refused(runtime, tenants, scope):
    row = merchant_row(tenants["a"], tenants["user"])
    insert_merchant(runtime, row)

    with pytest.raises(CheckViolation):
        runtime.execute(
            f"INSERT INTO {SCHEMA}.{SCOPES} "
            "(credential_id, scope) VALUES (%s, %s)",
            (row["id"], scope),
        )


def test_the_same_scope_cannot_be_granted_twice(runtime, tenants):
    row = merchant_row(tenants["a"], tenants["user"])
    insert_merchant(runtime, row)

    runtime.execute(
        f"INSERT INTO {SCHEMA}.{SCOPES} (credential_id, scope) "
        "VALUES (%s, %s)",
        (row["id"], "payments.read"),
    )

    with pytest.raises(UniqueViolation):
        runtime.execute(
            f"INSERT INTO {SCHEMA}.{SCOPES} "
            "(credential_id, scope) VALUES (%s, %s)",
            (row["id"], "payments.read"),
        )


# --- merchant credential constraints ------------------------


def test_a_key_identifier_is_unique(runtime, tenants):
    first = merchant_row(tenants["a"], tenants["user"])
    insert_merchant(runtime, first)

    second = merchant_row(
        tenants["b"],
        tenants["user"],
        key_identifier=first["key_identifier"],
    )

    with pytest.raises(UniqueViolation):
        insert_merchant(runtime, second)


@pytest.mark.parametrize(
    "overrides",
    [
        {"environment": "live"},
        {"status": "revoked"},
        {"status": "pending"},
        {"expires_at": NOW - timedelta(days=1)},
        {"key_identifier": "pf_sk_live_0123456789abcdef"},
        {"key_identifier": "not-a-key-identifier"},
        {"secret_sha256": "z" * 64},
        {"secret_sha256": "ab"},
        {"label": "   "},
        {"environment": "sandbox_sim"},
    ],
)
def test_an_incoherent_merchant_row_is_refused(
    runtime,
    tenants,
    overrides,
):
    row = merchant_row(tenants["a"], tenants["user"], **overrides)

    with pytest.raises(CheckViolation):
        insert_merchant(runtime, row)


def test_a_credential_cannot_rotate_itself(runtime, tenants):
    row = merchant_row(tenants["a"], tenants["user"])
    row["rotates_credential_id"] = row["id"]

    with pytest.raises(CheckViolation):
        insert_merchant(runtime, row)


def test_rotation_cannot_cross_a_tenant_boundary(
    runtime,
    tenants,
):
    parent = merchant_row(tenants["a"], tenants["user"])
    insert_merchant(runtime, parent)

    child = merchant_row(
        tenants["b"],
        tenants["user"],
        rotates_credential_id=parent["id"],
    )

    with pytest.raises(ForeignKeyViolation):
        insert_merchant(runtime, child)


def test_rotation_within_a_tenant_is_accepted(runtime, tenants):
    parent = merchant_row(tenants["a"], tenants["user"])
    insert_merchant(runtime, parent)

    child = merchant_row(
        tenants["a"],
        tenants["user"],
        rotates_credential_id=parent["id"],
    )

    insert_merchant(runtime, child)

    stored, = runtime.execute(
        f"SELECT rotates_credential_id FROM {SCHEMA}.{MERCHANT} "
        "WHERE id = %s",
        (child["id"],),
    ).fetchone()

    assert stored == parent["id"]


def test_an_unknown_organization_is_refused(runtime, tenants):
    row = merchant_row(uuid.uuid4(), tenants["user"])

    with pytest.raises(ForeignKeyViolation):
        insert_merchant(runtime, row)


# --- provider credential constraints (as the migrator) ------


def test_only_one_active_version_per_endpoint(migrator, tenants):
    endpoint = insert_endpoint(migrator, tenants["a"])

    insert_provider(
        migrator,
        provider_row(
            tenants["a"],
            endpoint["id"],
            version=1,
            status="active",
            activated_at=NOW,
        ),
    )

    with pytest.raises(UniqueViolation):
        insert_provider(
            migrator,
            provider_row(
                tenants["a"],
                endpoint["id"],
                version=2,
                status="active",
                activated_at=NOW,
            ),
        )


def test_only_one_pending_version_per_endpoint(migrator, tenants):
    endpoint = insert_endpoint(migrator, tenants["a"])

    insert_provider(
        migrator,
        provider_row(tenants["a"], endpoint["id"], version=1),
    )

    with pytest.raises(UniqueViolation):
        insert_provider(
            migrator,
            provider_row(tenants["a"], endpoint["id"], version=2),
        )


def test_one_active_and_one_pending_coexist(migrator, tenants):
    endpoint = insert_endpoint(migrator, tenants["a"])

    insert_provider(
        migrator,
        provider_row(
            tenants["a"],
            endpoint["id"],
            version=1,
            status="active",
            activated_at=NOW,
        ),
    )

    insert_provider(
        migrator,
        provider_row(tenants["a"], endpoint["id"], version=2),
    )

    count, = migrator.execute(
        f"SELECT count(*) FROM {SCHEMA}.{PROVIDER} "
        "WHERE endpoint_id = %s",
        (endpoint["id"],),
    ).fetchone()

    assert count == 2


def test_a_version_number_is_unique_per_endpoint(
    migrator,
    tenants,
):
    endpoint = insert_endpoint(migrator, tenants["a"])

    insert_provider(
        migrator,
        provider_row(
            tenants["a"],
            endpoint["id"],
            version=1,
            status="retired",
            created_at=NOW - timedelta(days=3),
            activated_at=NOW - timedelta(days=2),
            retired_at=NOW - timedelta(days=1),
            verification_grace_until=NOW,
        ),
    )

    with pytest.raises(UniqueViolation):
        insert_provider(
            migrator,
            provider_row(
                tenants["a"],
                endpoint["id"],
                version=1,
                status="revoked",
                revoked_at=NOW,
            ),
        )


def test_a_credential_cannot_name_another_tenants_endpoint(
    migrator,
    tenants,
):
    endpoint = insert_endpoint(migrator, tenants["a"])

    with pytest.raises(ForeignKeyViolation):
        insert_provider(
            migrator,
            provider_row(tenants["b"], endpoint["id"]),
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"nonce": bytes(11)},
        {"nonce": bytes(13)},
        {"nonce": b""},
        {"ciphertext": bytes(16)},
        {"ciphertext": bytes(529)},
        {"aad_sha256": "a" * 63},
        {"aad_sha256": "Z" * 64},
        {"provisioned_by": "merchant_user"},
        {"provisioned_by": "owner"},
        {"version": 0},
        {"version": -1},
        {"status": "enabled"},
        {"status": "active"},
        {"status": "revoked"},
        {"status": "retired"},
    ],
)
def test_an_incoherent_provider_row_is_refused(
    migrator,
    tenants,
    overrides,
):
    endpoint = insert_endpoint(migrator, tenants["a"])

    with pytest.raises(CheckViolation):
        insert_provider(
            migrator,
            provider_row(
                tenants["a"],
                endpoint["id"],
                **overrides,
            ),
        )


@pytest.mark.parametrize(
    "provider_code",
    ["sandbox", "razorpay", "stripe", "SANDBOX_SIM", ""],
)
def test_an_unsupported_provider_code_is_refused(
    migrator,
    tenants,
    provider_code,
):
    with pytest.raises(CheckViolation):
        insert_endpoint(
            migrator,
            tenants["a"],
            provider_code=provider_code,
        )


def test_one_endpoint_per_provider_account(migrator, tenants):
    first = insert_endpoint(migrator, tenants["a"])

    with pytest.raises(UniqueViolation):
        insert_endpoint(
            migrator,
            tenants["a"],
            provider_account_ref=first["provider_account_ref"],
        )


def test_an_endpoint_token_digest_is_unique(migrator, tenants):
    first = insert_endpoint(migrator, tenants["a"])

    with pytest.raises(UniqueViolation):
        insert_endpoint(
            migrator,
            tenants["b"],
            endpoint_token_sha256=first["endpoint_token_sha256"],
        )


# --- no elevated mechanism exists ---------------------------


def test_no_security_definer_function_exists(migrator):
    functions = migrator.execute(
        "SELECT p.proname FROM pg_catalog.pg_proc p "
        "JOIN pg_catalog.pg_namespace n "
        "ON n.oid = p.pronamespace "
        "WHERE n.nspname = %s AND p.prosecdef",
        (SCHEMA,),
    ).fetchall()

    assert functions == []


def test_the_runtime_role_has_no_role_memberships(runtime):
    memberships = runtime.execute(
        "SELECT r.rolname FROM pg_catalog.pg_auth_members m "
        "JOIN pg_catalog.pg_roles r ON r.oid = m.roleid "
        "JOIN pg_catalog.pg_roles g ON g.oid = m.member "
        "WHERE g.rolname = current_user"
    ).fetchall()

    assert memberships == []


def test_the_runtime_role_cannot_create_objects(runtime):
    with pytest.raises(InsufficientPrivilege):
        runtime.execute(
            f"CREATE TABLE {SCHEMA}.lab_escape (id integer)"
        )


def test_the_runtime_role_cannot_grant_itself_privileges(
    runtime,
):
    with pytest.raises(psycopg.Error):
        runtime.execute(
            f"GRANT SELECT ON TABLE {SCHEMA}.{PROVIDER} "
            "TO payflow_runtime"
        )


# --- integrity after the run --------------------------------


def test_the_credential_tables_are_empty_again(migrator):
    """Every test above rolled back, so nothing should remain."""

    for table in CREDENTIAL_TABLES:
        count, = migrator.execute(
            sql.SQL("SELECT count(*) FROM {}.{}").format(
                sql.Identifier(SCHEMA),
                sql.Identifier(table),
            )
        ).fetchone()

        assert count == 0, table
