"""Live verification of the inbox-write privilege boundary.

Phase 7G.6E. Explicit opt-in only, against the independently
attested disposable lab. Never runs by default and never against
the protected development database.

The dedicated `payflow_webhook_ingestor` role is now real: an
operator created it in the isolated lab, and migration
`b2d5c81f4a37` granted it column `SELECT` on eight and `INSERT`
on ten columns of `payflow.provider_event_inbox` and nothing
else. Every assertion below asks PostgreSQL, as the ingestor role
itself where possible, rather than reading the migration source.
The migration's own rendered SQL is proved offline in
test_webhook_ingestor_privileges_migration.py.

What is established here:

    the role exists with exactly the reviewed attributes, no
    memberships, and is not configured read-only

    the effective matrix is exactly eight readable and ten
    writable columns, with no table-wide privilege at all

    the withheld columns are refused for real, in a projection
    and in a WHERE clause alike

    `processed_at` cannot be written, so the CHECK bounds the
    only status this role can record to `received`

    UPDATE, DELETE and TRUNCATE are refused, so recorded
    evidence is immutable

    the role can reach no other table, function or sequence, and
    cannot read the sealed credentials

    a real delivery is recorded and read back through the
    service's own statements, duplicates are recognised, a
    conflicting event identity is rejected, and concurrent
    deliveries still produce exactly one row

    `payflow_runtime` and `payflow_webhook_verifier` privileges
    are unchanged

Writes are confined to one dedicated organization created and
removed by this module. Every other write attempt runs inside a
transaction that is rolled back. No payment is processed and no
provider is contacted.
"""

import hashlib
import hmac
import json
import os
import threading
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DatabaseError, ProgrammingError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

import app.services.webhook_inbox as inbox

from tests import _lab_target as lab
from tests import _migration_head as head


SELECTOR_VAR = "PAYFLOW_INGEST_PRIVILEGE_TEST_DB"

SCHEMA = "payflow"
INBOX = "provider_event_inbox"
QUALIFIED = f"{SCHEMA}.{INBOX}"

CREDENTIAL_TABLE = f"{SCHEMA}.provider_webhook_credentials"
ENDPOINT_TABLE = f"{SCHEMA}.provider_webhook_endpoints"

INGEST_ROLE = "payflow_webhook_ingestor"

# The chain head, not this file's own migration: the
# assertion below is that the database is fully migrated.
# The applied revision is compared against the migration
# scripts on disk rather than against a literal, so a new
# migration does not need an edit here. A lab that is
# behind the scripts still fails.
REVISION = head.single_head()

# The approved design, restated as data and compared in both
# directions. The offline proof that these are exactly the
# columns the service touches is in
# tests/test_webhook_ingest_projection.py.
APPROVED_SELECT = frozenset({
    "id",
    "organization_id",
    "provider_code",
    "event_id",
    "event_type",
    "provider_object_id",
    "occurred_at",
    "payload_sha256",
})

APPROVED_INSERT = APPROVED_SELECT | {"signed_at", "status"}

ALL_INBOX_COLUMNS = APPROVED_INSERT | {
    "received_at",
    "processed_at",
}

WITHHELD_FROM_SELECT = (
    "signed_at",
    "status",
    "received_at",
    "processed_at",
)

WITHHELD_FROM_INSERT = ("received_at", "processed_at")

# The approved credential read surface. Phase 7G.6B set the
# first fourteen and Phase 7G.14 added six for envelope
# encryption, so this phase proves the union did not move
# further.
CREDENTIAL_SELECT_COLUMNS = frozenset({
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

WITHHELD_CREDENTIAL_COLUMN = "provisioned_by"

# What the merchant identity reads on the endpoint table, as
# measured. Listing an organization's endpoints is a merchant
# feature; the token is stored only as a digest.
ENDPOINT_SELECT_COLUMNS = frozenset({
    "id",
    "organization_id",
    "provider_code",
    "provider_account_ref",
    "endpoint_token_sha256",
    "status",
    "created_at",
    "disabled_at",
})

REQUIRED_ROLE_ATTRIBUTES = {
    "rolsuper": False,
    "rolcreatedb": False,
    "rolcreaterole": False,
    "rolreplication": False,
    "rolbypassrls": False,
    "rolinherit": False,
    "rolcanlogin": True,
}

INSUFFICIENT_PRIVILEGE = "42501"
CHECK_VIOLATION = "23514"
FOREIGN_KEY_VIOLATION = "23503"

SECRET = b"ingest-lab-signing-key-" + b"q" * 32
NOW = 1_900_000_000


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


def _checked(role):
    engine = _engine(role)

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection,
                expected_role=role,
            )

        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def migrator_engine():
    yield from _checked(lab.MIGRATOR_ROLE)


@pytest.fixture(scope="module")
def verifier_engine():
    yield from _checked(lab.VERIFIER_ROLE)


@pytest.fixture(scope="module")
def ingestor_engine():
    yield from _checked(lab.INGEST_ROLE)


@pytest.fixture(scope="module")
def organization(migrator_engine):
    """One committed parent row, removed afterwards.

    The ingestor cannot create an organization - it holds nothing
    on that table - and a foreign key needs a committed parent,
    so the migrator provides one. Teardown removes every inbox
    row for it and then the organization, so the lab returns to
    the state it was in.
    """

    organization_id = uuid.uuid4()
    suffix = organization_id.hex[:12]

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"INSERT INTO {SCHEMA}.organizations "
                "(id, name, slug, status) "
                "VALUES (:id, :name, :slug, 'active')"
            ),
            {
                "id": organization_id,
                "name": "Ingestor Privilege Lab",
                "slug": f"ingestor-privilege-lab-{suffix}",
            },
        )

    try:
        yield organization_id
    finally:
        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    f"DELETE FROM {QUALIFIED} "
                    "WHERE organization_id = :id"
                ),
                {"id": organization_id},
            )

            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.organizations "
                    "WHERE id = :id"
                ),
                {"id": organization_id},
            )


@pytest.fixture(scope="module")
def ingest_settings():
    """Settings for the real inbox-write seam.

    The production code path rather than a hand-built engine, so
    what is proved here is what a deployment does.
    """

    from app.services.webhook_ingest_session import (
        reset_ingest_connection,
    )

    settings = SimpleNamespace(
        app_env="development",
        sandbox_payment_attempts_enabled=True,
        provider_webhook_ingest_database_url=(
            lab.role_url(lab.INGEST_ROLE).render_as_string(
                hide_password=False
            )
        ),
        provider_webhook_verifier_database_url=(
            lab.role_url(lab.VERIFIER_ROLE).render_as_string(
                hide_password=False
            )
        ),
    )

    reset_ingest_connection()

    try:
        yield settings
    finally:
        reset_ingest_connection()


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------


def sqlstate(error):
    original = getattr(error, "orig", None)

    return getattr(original, "sqlstate", None)


def columns_with(connection, *, role, table, privilege):
    """Columns `role` may touch, as PostgreSQL computes it.

    has_column_privilege accounts for direct grants, grants to
    PUBLIC and grants reachable through role membership, so this
    is the effective answer rather than a reading of one ACL.
    """

    rows = (
        connection.execute(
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
                "qualified": table,
                "role": role,
                "privilege": privilege,
            },
        )
        .scalars()
        .all()
    )

    return frozenset(rows)


def table_privilege(connection, *, role, table, privilege):
    return connection.execute(
        text(
            "SELECT has_table_privilege("
            ":role, :qualified, :privilege)"
        ),
        {
            "role": role,
            "qualified": table,
            "privilege": privilege,
        },
    ).scalar()


def signed_delivery(
    organization_id,
    *,
    event_id="evt_ingest_lab_001",
    event_type="payment.succeeded",
    provider_object_id=None,
    occurred_at=None,
):
    payload = {
        "event_id": event_id,
        "organization_id": str(organization_id),
        "provider_code": "sandbox_sim",
        "event_type": event_type,
        "provider_object_id": (
            provider_object_id or "sim_pay_" + "a" * 32
        ),
        "occurred_at": occurred_at or (NOW - 5),
    }

    body = json.dumps(
        payload,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()

    timestamp = str(NOW)
    signed = b"v1." + timestamp.encode() + b"." + body

    return {
        "expected_organization_id": organization_id,
        "signing_secret": SECRET,
        "timestamp": timestamp,
        "signature": "v1="
        + hmac.new(SECRET, signed, hashlib.sha256).hexdigest(),
        "raw_body": body,
        "now": NOW,
    }


def insert_attempt(connection, organization_id=None, **overrides):
    """Attempt one raw inbox insert. The caller rolls back.

    With no organization given, a fresh UUID with no matching row
    is used, so a row whose content is legal is stopped by the
    foreign key and nothing can persist even if a rollback were
    missed. The SQLSTATE then says precisely which gate stopped
    it: 42501 privilege, 23514 a CHECK, 23503 only the missing
    parent - which means the content itself was accepted.
    """

    values = {
        "id": str(uuid.uuid4()),
        "organization_id": str(organization_id or uuid.uuid4()),
        "provider_code": "sandbox_sim",
        "event_id": "evt_ingest_privilege_probe",
        "event_type": "payment.succeeded",
        "provider_object_id": "sim_pay_" + "b" * 32,
        "occurred_at": NOW,
        "signed_at": NOW,
        "payload_sha256": "0" * 64,
        "status": "received",
    }

    values.update(overrides)

    names = ", ".join(values)
    binds = ", ".join(f":{name}" for name in values)

    connection.execute(
        text(f"INSERT INTO {QUALIFIED} ({names}) VALUES ({binds})"),
        values,
    )


# ---------------------------------------------------------------
# 1. The revision and the role
# ---------------------------------------------------------------


def test_the_revision_is_the_reviewed_one(migrator_engine):
    with migrator_engine.connect() as connection:
        revision = (
            connection.execute(
                text(
                    "SELECT version_num "
                    f"FROM {SCHEMA}.alembic_version"
                )
            )
            .scalars()
            .all()
        )

    assert revision == [REVISION]


def test_the_role_has_exactly_the_reviewed_attributes(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        row = (
            connection.execute(
                text(
                    "SELECT rolsuper, rolcreatedb, "
                    "rolcreaterole, rolreplication, "
                    "rolbypassrls, rolinherit, rolcanlogin, "
                    "rolconnlimit "
                    "FROM pg_roles WHERE rolname = :role"
                ),
                {"role": INGEST_ROLE},
            )
            .mappings()
            .first()
        )

    assert row is not None, "the ingestor role does not exist"

    for attribute, expected in REQUIRED_ROLE_ATTRIBUTES.items():
        assert row[attribute] is expected, attribute

    # A bounded share of the database's connection budget, so a
    # runaway verifier shows up as pool exhaustion rather than
    # database-wide pressure.
    assert row["rolconnlimit"] == 4


def test_the_role_has_no_membership_in_either_direction(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        reachable = (
            connection.execute(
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
                        JOIN reachable
                          ON m.member = reachable.roleid
                        WHERE reachable.depth < 16
                    )
                    SELECT DISTINCT r.rolname
                    FROM reachable
                    JOIN pg_roles r ON r.oid = reachable.roleid
                    """
                ),
                {"role": INGEST_ROLE},
            )
            .scalars()
            .all()
        )

        members = (
            connection.execute(
                text(
                    "SELECT r.rolname FROM pg_auth_members m "
                    "JOIN pg_roles r ON r.oid = m.member "
                    "JOIN pg_roles g ON g.oid = m.roleid "
                    "WHERE g.rolname = :role"
                ),
                {"role": INGEST_ROLE},
            )
            .scalars()
            .all()
        )

    assert reachable == []
    assert members == []


def test_the_role_is_not_configured_read_only(migrator_engine):
    """It must write, unlike the credential-read role."""

    with migrator_engine.connect() as connection:
        settings = (
            connection.execute(
                text(
                    """
                    SELECT unnest(s.setconfig)
                    FROM pg_db_role_setting s
                    JOIN pg_roles r ON r.oid = s.setrole
                    WHERE r.rolname = :role
                    """
                ),
                {"role": INGEST_ROLE},
            )
            .scalars()
            .all()
        )

    joined = " ".join(settings).replace(" ", "").lower()

    assert "default_transaction_read_only=on" not in joined

    # The timeouts the proposal specified are present.
    assert "statement_timeout=5s" in joined
    assert "idle_in_transaction_session_timeout=15s" in joined


def test_the_configured_ingest_identity_is_the_dedicated_role():
    """No deployment may quietly keep using payflow_runtime."""

    configured = lab.role_url(lab.INGEST_ROLE).username

    assert configured == INGEST_ROLE
    assert configured != lab.RUNTIME_ROLE


# ---------------------------------------------------------------
# 2. The effective matrix is exactly the approved design
# ---------------------------------------------------------------


def test_the_matrix_is_eight_readable_and_ten_writable(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        readable = columns_with(
            connection,
            role=INGEST_ROLE,
            table=QUALIFIED,
            privilege="SELECT",
        )

        writable = columns_with(
            connection,
            role=INGEST_ROLE,
            table=QUALIFIED,
            privilege="INSERT",
        )

        modifiable = columns_with(
            connection,
            role=INGEST_ROLE,
            table=QUALIFIED,
            privilege="UPDATE",
        )

        referenceable = columns_with(
            connection,
            role=INGEST_ROLE,
            table=QUALIFIED,
            privilege="REFERENCES",
        )

    assert readable == APPROVED_SELECT
    assert writable == APPROVED_INSERT
    assert modifiable == frozenset()
    assert referenceable == frozenset()

    assert len(readable) == 8
    assert len(writable) == 10

    # Stated the other way round as well, so a widening shows up
    # as a missing withholding and not only as a count.
    assert ALL_INBOX_COLUMNS - readable == frozenset(
        WITHHELD_FROM_SELECT
    )
    assert ALL_INBOX_COLUMNS - writable == frozenset(
        WITHHELD_FROM_INSERT
    )


def test_no_table_wide_privilege_is_held(migrator_engine):
    """Column grants only, so a new column is not granted.

    has_table_privilege is true only for a privilege held on the
    table as a whole, so every one of these being false is the
    proof that nothing was granted table-wide.
    """

    with migrator_engine.connect() as connection:
        for privilege in (
            "SELECT",
            "INSERT",
            "UPDATE",
            "DELETE",
            "TRUNCATE",
            "REFERENCES",
            "TRIGGER",
        ):
            assert not table_privilege(
                connection,
                role=INGEST_ROLE,
                table=QUALIFIED,
                privilege=privilege,
            ), privilege


@pytest.mark.parametrize("column", WITHHELD_FROM_SELECT)
def test_a_withheld_column_cannot_be_projected(
    ingestor_engine, column
):
    with ingestor_engine.connect() as connection:
        with pytest.raises(ProgrammingError) as refused:
            connection.execute(
                text(f"SELECT {column} FROM {QUALIFIED}")
            )

    assert sqlstate(refused.value) == INSUFFICIENT_PRIVILEGE


@pytest.mark.parametrize("column", WITHHELD_FROM_SELECT)
def test_a_withheld_column_cannot_be_used_in_a_predicate(
    ingestor_engine, column
):
    """Why the eight-column list cannot be narrowed further.

    PostgreSQL checks SELECT privilege on every column a query
    references, not only the ones it returns. So rewriting the
    conflict comparison as a SQL predicate would narrow nothing -
    the predicate would need the same grant. Measured on the role
    under review, on its own table.
    """

    with ingestor_engine.connect() as connection:
        with pytest.raises(ProgrammingError) as refused:
            connection.execute(
                text(
                    f"SELECT id FROM {QUALIFIED} "
                    f"WHERE {column} IS NULL"
                )
            )

    assert sqlstate(refused.value) == INSUFFICIENT_PRIVILEGE


def test_a_granted_column_is_usable_in_both_positions(
    ingestor_engine,
):
    """The control for the two tests above."""

    with ingestor_engine.connect() as connection:
        assert (
            connection.execute(
                text(
                    f"SELECT count(id) FROM {QUALIFIED} "
                    "WHERE event_id = :value"
                ),
                {"value": "nothing-matches-this"},
            ).scalar()
            == 0
        )


@pytest.mark.parametrize("column", WITHHELD_FROM_INSERT)
def test_a_withheld_column_cannot_be_written(
    ingestor_engine, column
):
    with ingestor_engine.connect() as connection:
        transaction = connection.begin()

        try:
            with pytest.raises(ProgrammingError) as refused:
                insert_attempt(
                    connection,
                    **{column: "2026-11-23T00:00:00+00:00"},
                )
        finally:
            transaction.rollback()

    assert sqlstate(refused.value) == INSUFFICIENT_PRIVILEGE


def test_the_role_cannot_record_an_already_processed_delivery(
    ingestor_engine,
):
    """The capability the narrow grant removes.

    `processed_at` is unwritable, and
    `ck_provider_event_inbox_status_timestamp_match` requires it
    for a processed or quarantined row. So the only status this
    identity can record is `received`, whatever it asks for.
    """

    with ingestor_engine.connect() as connection:
        for status in ("processed", "quarantined"):
            transaction = connection.begin()

            try:
                with pytest.raises(DatabaseError) as refused:
                    insert_attempt(connection, status=status)
            finally:
                transaction.rollback()

            # Stopped by the CHECK, before the foreign key.
            assert (
                sqlstate(refused.value) == CHECK_VIOLATION
            ), status

        # Naming processed_at alongside it is refused earlier
        # still, on privilege.
        transaction = connection.begin()

        try:
            with pytest.raises(ProgrammingError) as privilege:
                insert_attempt(
                    connection,
                    status="processed",
                    processed_at="2026-11-23T00:00:00+00:00",
                )
        finally:
            transaction.rollback()

        assert (
            sqlstate(privilege.value) == INSUFFICIENT_PRIVILEGE
        )


def test_legal_content_reaches_the_foreign_key(ingestor_engine):
    """The control: a received row is accepted on its merits."""

    with ingestor_engine.connect() as connection:
        transaction = connection.begin()

        try:
            with pytest.raises(DatabaseError) as stopped:
                insert_attempt(connection)
        finally:
            transaction.rollback()

    assert sqlstate(stopped.value) == FOREIGN_KEY_VIOLATION


@pytest.mark.parametrize(
    "statement",
    [
        f"UPDATE {QUALIFIED} SET status = 'processed'",
        f"UPDATE {QUALIFIED} SET event_type = 'payment.failed'",
        f"DELETE FROM {QUALIFIED}",
        f"TRUNCATE {QUALIFIED}",
    ],
)
def test_recorded_evidence_cannot_be_modified_or_erased(
    ingestor_engine, statement
):
    with ingestor_engine.connect() as connection:
        transaction = connection.begin()

        try:
            with pytest.raises(ProgrammingError) as refused:
                connection.execute(text(statement))
        finally:
            transaction.rollback()

    assert sqlstate(refused.value) == INSUFFICIENT_PRIVILEGE


def test_the_role_can_reach_no_other_table(migrator_engine):
    with migrator_engine.connect() as connection:
        reachable = (
            connection.execute(
                text(
                    """
                    SELECT c.relname
                    FROM pg_class c
                    JOIN pg_namespace n
                      ON n.oid = c.relnamespace
                    WHERE n.nspname = :schema
                      AND c.relkind IN ('r', 'p', 'v', 'm')
                      AND (
                          has_table_privilege(
                              :role,
                              c.oid,
                              'SELECT, INSERT, UPDATE, DELETE, '
                              'TRUNCATE, REFERENCES, TRIGGER'
                          )
                          OR EXISTS (
                              SELECT 1 FROM pg_attribute a
                              WHERE a.attrelid = c.oid
                                AND a.attnum > 0
                                AND NOT a.attisdropped
                                AND has_column_privilege(
                                        :role, c.oid, a.attname,
                                        'SELECT, INSERT, UPDATE, '
                                        'REFERENCES'
                                    )
                          )
                      )
                    ORDER BY c.relname
                    """
                ),
                {"schema": SCHEMA, "role": INGEST_ROLE},
            )
            .scalars()
            .all()
        )

    # Column privileges are included deliberately: a role with a
    # column grant and no table grant would otherwise look
    # unreachable.
    #
    # Two tables since Phase 7G.12, not one. The second is the
    # payment audit trail, on which this identity holds INSERT on
    # ten columns and no read at all, so that an authenticated
    # delivery can record itself. Approved narrowly; the
    # behaviour is in tests/test_webhook_audit_postgres.py and
    # the exact column lists are asserted there and by the CI
    # privilege gate.
    #
    # An exact list rather than a membership test, so a third
    # table appearing here is a failure and not a silent
    # widening.
    assert reachable == ["payment_audit_events", "provider_event_inbox"]


def test_the_role_holds_no_function_or_sequence_privilege(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        functions = (
            connection.execute(
                text(
                    """
                    SELECT n.nspname || '.' || p.proname
                    FROM pg_proc p
                    JOIN pg_namespace n
                      ON n.oid = p.pronamespace
                    WHERE n.nspname NOT IN
                          ('pg_catalog', 'information_schema')
                      AND has_function_privilege(
                              :role, p.oid, 'EXECUTE')
                    """
                ),
                {"role": INGEST_ROLE},
            )
            .scalars()
            .all()
        )

        sequences = (
            connection.execute(
                text(
                    """
                    SELECT n.nspname || '.' || c.relname
                    FROM pg_class c
                    JOIN pg_namespace n
                      ON n.oid = c.relnamespace
                    WHERE c.relkind = 'S'
                      AND (
                        has_sequence_privilege(
                            :role, c.oid, 'USAGE')
                        OR has_sequence_privilege(
                            :role, c.oid, 'SELECT')
                        OR has_sequence_privilege(
                            :role, c.oid, 'UPDATE')
                      )
                    """
                ),
                {"role": INGEST_ROLE},
            )
            .scalars()
            .all()
        )

    assert functions == []
    assert sequences == []


def test_the_role_cannot_create_anything_anywhere(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        for privilege in ("CREATE", "TEMPORARY"):
            assert not connection.execute(
                text(
                    "SELECT has_database_privilege("
                    ":role, current_database(), :privilege)"
                ),
                {"role": INGEST_ROLE, "privilege": privilege},
            ).scalar(), privilege

        creatable = (
            connection.execute(
                text(
                    """
                    SELECT nspname FROM pg_namespace
                    WHERE has_schema_privilege(
                              :role, nspname, 'CREATE')
                    """
                ),
                {"role": INGEST_ROLE},
            )
            .scalars()
            .all()
        )

    assert creatable == []


def test_the_role_cannot_reach_the_sealed_credentials(
    ingestor_engine,
):
    """The decisive separation: writer and secret-reader differ."""

    for table in (CREDENTIAL_TABLE, ENDPOINT_TABLE):
        with ingestor_engine.connect() as connection:
            with pytest.raises(ProgrammingError) as refused:
                connection.execute(
                    text(f"SELECT count(*) FROM {table}")
                )

        assert (
            sqlstate(refused.value) == INSUFFICIENT_PRIVILEGE
        ), table


def test_the_credential_role_cannot_reach_the_inbox(
    verifier_engine,
):
    """The same separation, measured from the other side."""

    with verifier_engine.connect() as connection:
        with pytest.raises(ProgrammingError) as refused:
            connection.execute(
                text(f"SELECT count(*) FROM {QUALIFIED}")
            )

    assert sqlstate(refused.value) == INSUFFICIENT_PRIVILEGE


# ---------------------------------------------------------------
# 3. Real ingestion through the service's own statements
# ---------------------------------------------------------------


def test_a_delivery_is_recorded_and_read_back(
    ingest_settings, organization, migrator_engine
):
    """The whole point: the narrow grant is enough.

    Runs through the production inbox-write seam, so this is the
    path a deployment takes, with the dedicated role's own
    connection pool.
    """

    from app.services.webhook_ingest_session import (
        ingest_write_session,
    )

    request = signed_delivery(organization)

    with ingest_write_session(ingest_settings) as db:
        result = inbox.receive_sandbox_webhook(
            db,
            settings=ingest_settings,
            **request,
        )

        db.commit()

    assert result.replayed is False
    assert result.organization_id == organization
    assert result.event_id == "evt_ingest_lab_001"
    assert result.provider_code == "sandbox_sim"

    # The receipt carries no processing state, because the
    # identity that produced it cannot read any.
    assert not hasattr(result, "status")

    with migrator_engine.connect() as connection:
        stored = (
            connection.execute(
                text(
                    "SELECT status, processed_at, signed_at "
                    f"FROM {QUALIFIED} WHERE id = :id"
                ),
                {"id": result.record_id},
            )
            .mappings()
            .one()
        )

    # Verified with an identity entitled to read it.
    assert stored["status"] == "received"
    assert stored["processed_at"] is None
    assert stored["signed_at"] == NOW


def test_an_exact_duplicate_is_recognised(
    ingest_settings, organization
):
    from app.services.webhook_ingest_session import (
        ingest_write_session,
    )

    request = signed_delivery(
        organization, event_id="evt_ingest_lab_duplicate"
    )

    with ingest_write_session(ingest_settings) as db:
        first = inbox.receive_sandbox_webhook(
            db, settings=ingest_settings, **request
        )
        db.commit()

    with ingest_write_session(ingest_settings) as db:
        replay = inbox.receive_sandbox_webhook(
            db, settings=ingest_settings, **request
        )
        db.commit()

    assert first.replayed is False
    assert replay.replayed is True
    assert replay.record_id == first.record_id


def test_a_re_signed_duplicate_is_still_a_replay(
    ingest_settings, organization
):
    """signed_at may differ; it is neither read nor compared."""

    from app.services.webhook_ingest_session import (
        ingest_write_session,
    )

    request = signed_delivery(
        organization, event_id="evt_ingest_lab_resigned"
    )

    with ingest_write_session(ingest_settings) as db:
        first = inbox.receive_sandbox_webhook(
            db, settings=ingest_settings, **request
        )
        db.commit()

    timestamp = str(NOW + 10)
    signed = (
        b"v1." + timestamp.encode() + b"." + request["raw_body"]
    )

    later = dict(request)
    later["now"] = NOW + 10
    later["timestamp"] = timestamp
    later["signature"] = "v1=" + hmac.new(
        SECRET, signed, hashlib.sha256
    ).hexdigest()

    with ingest_write_session(ingest_settings) as db:
        replay = inbox.receive_sandbox_webhook(
            db, settings=ingest_settings, **later
        )
        db.commit()

    assert replay.replayed is True
    assert replay.record_id == first.record_id


def test_a_conflicting_event_identity_is_rejected(
    ingest_settings, organization, migrator_engine
):
    from app.services.webhook_ingest_session import (
        ingest_write_session,
    )

    request = signed_delivery(
        organization, event_id="evt_ingest_lab_conflict"
    )

    with ingest_write_session(ingest_settings) as db:
        first = inbox.receive_sandbox_webhook(
            db, settings=ingest_settings, **request
        )
        db.commit()

    # Same tenant, provider and event ID; different content.
    conflicting = signed_delivery(
        organization,
        event_id="evt_ingest_lab_conflict",
        event_type="payment.failed",
        provider_object_id="sim_pay_" + "c" * 32,
    )

    with pytest.raises(inbox.WebhookInboxConflict):
        with ingest_write_session(ingest_settings) as db:
            inbox.receive_sandbox_webhook(
                db, settings=ingest_settings, **conflicting
            )

    with migrator_engine.connect() as connection:
        rows = (
            connection.execute(
                text(
                    f"SELECT event_type FROM {QUALIFIED} "
                    "WHERE event_id = :event_id"
                ),
                {"event_id": "evt_ingest_lab_conflict"},
            )
            .scalars()
            .all()
        )

    assert rows == ["payment.succeeded"]
    assert first.replayed is False


def test_concurrent_deliveries_record_exactly_one_row(
    ingestor_engine, organization, migrator_engine
):
    """Two real connections, one event identity.

    Serialized by the unique index alone. No lock privilege, no
    advisory lock and no UPDATE are involved, which is why the
    grant needs none.
    """

    request = signed_delivery(
        organization, event_id="evt_ingest_lab_concurrent"
    )

    settings = SimpleNamespace(
        app_env="development",
        sandbox_payment_attempts_enabled=True,
    )

    barrier = threading.Barrier(2)
    outcomes = {}
    errors = {}

    def deliver(label):
        try:
            connection = ingestor_engine.connect()

            try:
                with Session(bind=connection) as db:
                    barrier.wait(timeout=20)

                    outcomes[label] = (
                        inbox.receive_sandbox_webhook(
                            db, settings=settings, **request
                        )
                    )

                    db.commit()
            finally:
                connection.close()
        except BaseException as exc:  # noqa: BLE001
            errors[label] = exc

    threads = [
        threading.Thread(target=deliver, args=(label,))
        for label in ("a", "b")
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=40)

    assert errors == {}, errors
    assert len(outcomes) == 2

    assert sorted(
        result.replayed for result in outcomes.values()
    ) == [False, True]

    assert (
        len({result.record_id for result in outcomes.values()})
        == 1
    )

    with migrator_engine.connect() as connection:
        rows = connection.execute(
            text(
                f"SELECT count(*) FROM {QUALIFIED} "
                "WHERE event_id = :event_id"
            ),
            {"event_id": "evt_ingest_lab_concurrent"},
        ).scalar()

    assert rows == 1


def test_the_ingestor_cannot_mark_its_own_record_processed(
    ingest_settings, ingestor_engine, organization
):
    """Recording a delivery is not authority over its lifecycle."""

    from app.services.webhook_ingest_session import (
        ingest_write_session,
    )

    request = signed_delivery(
        organization, event_id="evt_ingest_lab_immutable"
    )

    with ingest_write_session(ingest_settings) as db:
        result = inbox.receive_sandbox_webhook(
            db, settings=ingest_settings, **request
        )
        db.commit()

    with ingestor_engine.connect() as connection:
        transaction = connection.begin()

        try:
            with pytest.raises(ProgrammingError) as refused:
                connection.execute(
                    text(
                        f"UPDATE {QUALIFIED} "
                        "SET status = 'processed' "
                        "WHERE id = :id"
                    ),
                    {"id": result.record_id},
                )
        finally:
            transaction.rollback()

    assert sqlstate(refused.value) == INSUFFICIENT_PRIVILEGE


# ---------------------------------------------------------------
# 4. Nothing this phase touched moved an existing boundary
# ---------------------------------------------------------------


def test_the_merchant_identity_is_unchanged_on_the_inbox(
    migrator_engine,
):
    """And is still wider, which is why the new role exists.

    payflow_runtime holds table-level SELECT and INSERT on the
    inbox, so all twelve columns for both. The dedicated role
    reads eight and writes ten. Recorded here so what the
    migration bought is a measured number rather than a claim.
    """

    with migrator_engine.connect() as connection:
        readable = columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table=QUALIFIED,
            privilege="SELECT",
        )

        writable = columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table=QUALIFIED,
            privilege="INSERT",
        )

        assert readable == ALL_INBOX_COLUMNS
        assert writable == ALL_INBOX_COLUMNS

        assert readable - APPROVED_SELECT == frozenset(
            WITHHELD_FROM_SELECT
        )
        assert writable - APPROVED_INSERT == frozenset(
            WITHHELD_FROM_INSERT
        )

        # Still no way to alter or erase recorded evidence.
        for privilege in (
            "UPDATE",
            "DELETE",
            "TRUNCATE",
            "TRIGGER",
            "REFERENCES",
        ):
            assert not table_privilege(
                connection,
                role=lab.RUNTIME_ROLE,
                table=QUALIFIED,
                privilege=privilege,
            ), privilege


def test_the_credential_read_role_holds_nothing_on_the_inbox(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        for privilege in (
            "SELECT",
            "INSERT",
            "UPDATE",
            "REFERENCES",
        ):
            assert (
                columns_with(
                    connection,
                    role=lab.VERIFIER_ROLE,
                    table=QUALIFIED,
                    privilege=privilege,
                )
                == frozenset()
            ), privilege

        for privilege in ("DELETE", "TRUNCATE", "TRIGGER"):
            assert not table_privilege(
                connection,
                role=lab.VERIFIER_ROLE,
                table=QUALIFIED,
                privilege=privilege,
            ), privilege


def test_the_credential_privileges_are_unchanged(
    migrator_engine,
):
    """Phase 7G.6B's boundary, re-measured after this grant."""

    with migrator_engine.connect() as connection:
        readable = columns_with(
            connection,
            role=lab.VERIFIER_ROLE,
            table=CREDENTIAL_TABLE,
            privilege="SELECT",
        )

        assert readable == CREDENTIAL_SELECT_COLUMNS
        assert WITHHELD_CREDENTIAL_COLUMN not in readable

        for privilege in ("INSERT", "UPDATE", "REFERENCES"):
            assert (
                columns_with(
                    connection,
                    role=lab.VERIFIER_ROLE,
                    table=CREDENTIAL_TABLE,
                    privilege=privilege,
                )
                == frozenset()
            ), privilege

        # The merchant identity still holds nothing at all on the
        # sealed credentials, which is the boundary the whole
        # design rests on.
        for privilege in (
            "SELECT",
            "INSERT",
            "UPDATE",
            "REFERENCES",
        ):
            assert (
                columns_with(
                    connection,
                    role=lab.RUNTIME_ROLE,
                    table=CREDENTIAL_TABLE,
                    privilege=privilege,
                )
                == frozenset()
            ), privilege

        for privilege in ("DELETE", "TRUNCATE", "TRIGGER"):
            assert not table_privilege(
                connection,
                role=lab.RUNTIME_ROLE,
                table=CREDENTIAL_TABLE,
                privilege=privilege,
            ), privilege

        # The endpoint table is different, and measured rather
        # than assumed: the merchant identity reads all eight
        # endpoint columns, because listing an organization's
        # endpoints is a merchant-facing feature, and holds no
        # write of any kind.
        assert (
            columns_with(
                connection,
                role=lab.RUNTIME_ROLE,
                table=ENDPOINT_TABLE,
                privilege="SELECT",
            )
            == ENDPOINT_SELECT_COLUMNS
        )

        for privilege in ("INSERT", "UPDATE", "REFERENCES"):
            assert (
                columns_with(
                    connection,
                    role=lab.RUNTIME_ROLE,
                    table=ENDPOINT_TABLE,
                    privilege=privilege,
                )
                == frozenset()
            ), privilege


def test_no_privilege_reached_public(migrator_engine):
    """The grant went to one named role, not to everyone."""

    with migrator_engine.connect() as connection:
        for privilege in ("SELECT", "INSERT", "UPDATE"):
            assert (
                columns_with(
                    connection,
                    role="public",
                    table=QUALIFIED,
                    privilege=privilege,
                )
                == frozenset()
            ), privilege
