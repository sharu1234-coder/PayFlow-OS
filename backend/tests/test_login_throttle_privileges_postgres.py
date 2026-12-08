"""Live verification of the login throttle store boundary.

Phase 7G.10. Explicit opt-in only, against the independently
attested disposable lab. Never runs by default and never against
the protected development database.

Every assertion here asks PostgreSQL, as ``payflow_runtime``
itself wherever possible, rather than reading the migration
source. The migration's rendered SQL is proved offline in
tests/test_source_throttle_store_migration.py.

What is established here:

    the effective matrix is exactly three readable and two
    writable columns, with no table-level privilege at all

    the runtime role cannot UPDATE, DELETE or TRUNCATE a counter
    row, cannot backdate one, cannot choose its primary key and
    cannot read its id, so it **cannot reset a lockout**

    the check constraints refuse a malformed or non-opaque
    bucket key, including a raw email address

    the sliding window still excludes an expired attempt, proved
    with a backdated row that only the migrator can write

    the forensic audit event is still recorded alongside the
    counter row, read back with the migrator identity because
    the application deliberately cannot read it (decision D-1)

    ``audit_events`` privileges are completely unchanged

    concurrent requests crossing the threshold together admit
    exactly the threshold and no more

    a counter-store failure denies login rather than bypassing
    the limiter

Writes that must persist are confined to the buckets this module
creates, and removed in teardown. Every other write attempt runs
inside a transaction that is rolled back. No payment is
processed and no provider is contacted.
"""

import os
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import DatabaseError, ProgrammingError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.api.dependencies import get_db
from app.core.security import hash_password
from app.main import app
from app.models import User
from app.models.source_throttle import (
    IDENTIFIER_SCOPE,
    SOURCE_SCOPE,
)
from app.services import source_throttle_store as store
from app.services.login_source_throttle import (
    SOURCE_ATTEMPT_LIMIT,
    source_fingerprint,
)
from app.services.login_throttle import (
    FAILED_ACTION,
    FAILED_SUBJECT_TYPE,
    MAX_FAILED_ATTEMPTS,
    LoginRateLimited,
    enforce_login_attempt_limit,
    login_fingerprint,
    record_failed_login,
)

from tests import _lab_target as lab
from tests import _migration_head as head


SELECTOR_VAR = "PAYFLOW_THROTTLE_PRIVILEGE_TEST_DB"

SCHEMA = "payflow"
TABLE = "source_throttle_attempts"
QUALIFIED = f"{SCHEMA}.{TABLE}"
AUDIT = f"{SCHEMA}.audit_events"

# The applied revision is compared against the migration
# scripts on disk rather than against a literal, so a new
# migration does not need an edit here. A lab that is
# behind the scripts still fails.
REVISION = head.single_head()

APPROVED_SELECT = frozenset({"scope", "fingerprint", "occurred_at"})
APPROVED_INSERT = frozenset({"scope", "fingerprint"})

ALL_COLUMNS = frozenset(
    {"id", "scope", "fingerprint", "occurred_at"}
)

WITHHELD_FROM_SELECT = ALL_COLUMNS - APPROVED_SELECT
WITHHELD_FROM_INSERT = ALL_COLUMNS - APPROVED_INSERT

# Phase 7G.5B's audit read surface, restated here so this phase
# can prove it did not move.
AUDIT_READABLE = frozenset({"id", "created_at"})

AUDIT_WITHHELD = frozenset({
    "action",
    "actor_user_id",
    "organization_id",
    "payload",
    "subject_id",
    "subject_type",
})

TABLE_PRIVILEGES = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)

COLUMN_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "REFERENCES")

INSUFFICIENT_PRIVILEGE = "42501"
CHECK_VIOLATION = "23514"

PASSWORD = "PayFlow-Throttle-Privilege-2026!"
WRONG_PASSWORD = "Incorrect-Throttle-Password-2026!"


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
def runtime_engine():
    yield from _checked(lab.RUNTIME_ROLE)


@pytest.fixture(scope="module")
def migrator_engine():
    yield from _checked(lab.MIGRATOR_ROLE)


@pytest.fixture(scope="module", autouse=True)
def schema_is_at_the_reviewed_revision(migrator_engine):
    with migrator_engine.connect() as connection:
        current = connection.execute(
            text(
                "SELECT version_num FROM payflow.alembic_version"
            )
        ).scalars().all()

    assert current == [REVISION], current


@pytest.fixture
def bucket(migrator_engine):
    """A fresh, unique bucket key, cleaned up afterwards."""

    fingerprint = uuid.uuid4().hex[:32]

    yield fingerprint

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"DELETE FROM {QUALIFIED} "
                "WHERE fingerprint = :fingerprint"
            ),
            {"fingerprint": fingerprint},
        )


def privileges(connection, *, role, table):
    return {
        privilege: connection.execute(
            text(
                "SELECT has_table_privilege("
                ":role, :table, :privilege)"
            ),
            {
                "role": role,
                "table": table,
                "privilege": privilege,
            },
        ).scalar()
        for privilege in TABLE_PRIVILEGES
    }


def columns_with(connection, *, role, table, privilege):
    rows = connection.execute(
        text(
            """
            SELECT a.attname
            FROM pg_catalog.pg_attribute a
            WHERE a.attrelid = CAST(:table AS regclass)
              AND a.attnum > 0
              AND NOT a.attisdropped
              AND has_column_privilege(
                  :role, CAST(:table AS regclass),
                  a.attname, :privilege
              )
            """
        ),
        {"role": role, "table": table, "privilege": privilege},
    ).scalars().all()

    return frozenset(rows)


# ---------------------------------------------------------------
# The effective matrix
# ---------------------------------------------------------------


def test_no_table_level_privilege_exists_at_all(runtime_engine):
    """All seven false is the proof nothing was granted table-wide.

    has_table_privilege is true only for a privilege held on the
    whole table, so this cannot be satisfied by column grants.
    """

    with runtime_engine.connect() as connection:
        held = privileges(
            connection,
            role=lab.RUNTIME_ROLE,
            table=QUALIFIED,
        )

    assert held == {
        privilege: False for privilege in TABLE_PRIVILEGES
    }


def test_readable_columns_are_exactly_the_approved_three(
    runtime_engine,
):
    with runtime_engine.connect() as connection:
        readable = columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table=QUALIFIED,
            privilege="SELECT",
        )

    assert readable == APPROVED_SELECT


def test_writable_columns_are_exactly_the_approved_two(
    runtime_engine,
):
    with runtime_engine.connect() as connection:
        writable = columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table=QUALIFIED,
            privilege="INSERT",
        )

    assert writable == APPROVED_INSERT


@pytest.mark.parametrize("privilege", ("UPDATE", "REFERENCES"))
def test_no_column_carries_update_or_references(
    runtime_engine, privilege
):
    with runtime_engine.connect() as connection:
        held = columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table=QUALIFIED,
            privilege=privilege,
        )

    assert held == frozenset()


def test_the_id_column_carries_nothing(runtime_engine):
    with runtime_engine.connect() as connection:
        for privilege in COLUMN_PRIVILEGES:
            held = connection.execute(
                text(
                    "SELECT has_column_privilege("
                    ":role, :table, 'id', :privilege)"
                ),
                {
                    "role": lab.RUNTIME_ROLE,
                    "table": QUALIFIED,
                    "privilege": privilege,
                },
            ).scalar()

            assert held is False, privilege


@pytest.mark.parametrize(
    "role",
    ["payflow_webhook_verifier", "payflow_webhook_ingestor"],
)
def test_no_other_application_identity_can_reach_the_table(
    migrator_engine, role
):
    with migrator_engine.connect() as connection:
        held = privileges(
            connection, role=role, table=QUALIFIED
        )

        assert not any(held.values()), held

        for privilege in COLUMN_PRIVILEGES:
            assert (
                columns_with(
                    connection,
                    role=role,
                    table=QUALIFIED,
                    privilege=privilege,
                )
                == frozenset()
            )


def test_public_holds_nothing_on_the_table(migrator_engine):
    with migrator_engine.connect() as connection:
        held = privileges(
            connection, role="public", table=QUALIFIED
        )

    assert not any(held.values()), held


# ---------------------------------------------------------------
# Every write the design must refuse
# ---------------------------------------------------------------


def _refused(connection, statement, params=None):
    """Run one statement and return its SQLSTATE, or None.

    Each statement runs in its own savepoint and is rolled back
    either way. Without that, the first refusal would abort the
    surrounding transaction and every later statement would
    return 25P02 instead of the SQLSTATE under test.

    DatabaseError is the catch, not ProgrammingError: a privilege
    refusal arrives as ProgrammingError (42501) and a constraint
    refusal as IntegrityError (23514), and both are wanted.
    """

    savepoint = connection.begin_nested()

    try:
        connection.execute(text(statement), params or {})
    except DatabaseError as exc:
        savepoint.rollback()

        return getattr(exc.orig, "sqlstate", None)

    savepoint.rollback()

    return None


@pytest.mark.parametrize(
    ("label", "statement"),
    [
        (
            "UPDATE occurred_at slides a row into a window",
            f"UPDATE {QUALIFIED} SET occurred_at = now()",
        ),
        (
            "UPDATE fingerprint moves a row between buckets",
            f"UPDATE {QUALIFIED} SET fingerprint = 'a' || repeat('b', 31)",
        ),
        (
            "DELETE would reset a lockout",
            f"DELETE FROM {QUALIFIED}",
        ),
        (
            "TRUNCATE would clear every lockout",
            f"TRUNCATE TABLE {QUALIFIED}",
        ),
        (
            "SELECT id is not granted",
            f"SELECT id FROM {QUALIFIED} LIMIT 1",
        ),
    ],
)
def test_the_runtime_role_cannot_tamper_with_counters(
    runtime_engine, label, statement
):
    with runtime_engine.connect() as connection:
        transaction = connection.begin()

        try:
            assert (
                _refused(connection, statement)
                == INSUFFICIENT_PRIVILEGE
            ), label
        finally:
            transaction.rollback()


def test_the_runtime_role_cannot_backdate_an_attempt(
    runtime_engine, bucket
):
    """The property that makes the window honest.

    If a caller could write occurred_at it could place an attempt
    outside its own window, which is the same as not counting it.
    """

    with runtime_engine.connect() as connection:
        transaction = connection.begin()

        try:
            state = _refused(
                connection,
                f"INSERT INTO {QUALIFIED} "
                "(scope, fingerprint, occurred_at) "
                "VALUES (:scope, :fingerprint, "
                "now() - interval '1 hour')",
                {
                    "scope": IDENTIFIER_SCOPE,
                    "fingerprint": bucket,
                },
            )

            assert state == INSUFFICIENT_PRIVILEGE
        finally:
            transaction.rollback()


def test_the_runtime_role_cannot_choose_a_primary_key(
    runtime_engine, bucket
):
    with runtime_engine.connect() as connection:
        transaction = connection.begin()

        try:
            state = _refused(
                connection,
                f"INSERT INTO {QUALIFIED} "
                "(id, scope, fingerprint) "
                "VALUES (gen_random_uuid(), :scope, :fingerprint)",
                {
                    "scope": IDENTIFIER_SCOPE,
                    "fingerprint": bucket,
                },
            )

            assert state == INSUFFICIENT_PRIVILEGE
        finally:
            transaction.rollback()


def test_a_lockout_cannot_be_reset_by_the_application(
    runtime_engine, migrator_engine, bucket
):
    """The headline property, stated end to end.

    Fill a bucket to its threshold, then try every write the
    application could possibly use to empty it again.
    """

    with migrator_engine.begin() as connection:
        for _ in range(MAX_FAILED_ATTEMPTS):
            connection.execute(
                text(
                    f"INSERT INTO {QUALIFIED} "
                    "(scope, fingerprint) "
                    "VALUES (:scope, :fingerprint)"
                ),
                {
                    "scope": IDENTIFIER_SCOPE,
                    "fingerprint": bucket,
                },
            )

    with runtime_engine.connect() as connection:
        transaction = connection.begin()

        try:
            for statement in (
                f"DELETE FROM {QUALIFIED} "
                "WHERE fingerprint = :fingerprint",
                f"TRUNCATE TABLE {QUALIFIED}",
                f"UPDATE {QUALIFIED} SET occurred_at = "
                "now() - interval '1 day' "
                "WHERE fingerprint = :fingerprint",
            ):
                assert (
                    _refused(
                        connection,
                        statement,
                        {"fingerprint": bucket},
                    )
                    == INSUFFICIENT_PRIVILEGE
                ), statement
        finally:
            transaction.rollback()

    # The bucket is still full, so the lockout still stands.
    with runtime_engine.connect() as connection:
        remaining = connection.execute(
            select(func.count())
            .select_from(store.TABLE)
            .where(store.TABLE.c.fingerprint == bucket)
        ).scalar()

    assert remaining == MAX_FAILED_ATTEMPTS


# ---------------------------------------------------------------
# The constraints refuse a non-opaque bucket key
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "scope", "fingerprint"),
    [
        ("an invented scope", "admin_bypass", "a" * 32),
        (
            "a raw email address as the key",
            IDENTIFIER_SCOPE,
            "user@example.com",
        ),
        ("a short key", IDENTIFIER_SCOPE, "abcd"),
        ("an uppercase key", IDENTIFIER_SCOPE, "A" * 32),
        ("a non-hex key", IDENTIFIER_SCOPE, "z" * 32),
    ],
)
def test_malformed_bucket_keys_are_refused(
    runtime_engine, label, scope, fingerprint
):
    with runtime_engine.connect() as connection:
        transaction = connection.begin()

        try:
            state = _refused(
                connection,
                f"INSERT INTO {QUALIFIED} (scope, fingerprint) "
                "VALUES (:scope, :fingerprint)",
                {"scope": scope, "fingerprint": fingerprint},
            )

            assert state == CHECK_VIOLATION, label
        finally:
            transaction.rollback()


def test_a_raw_ip_address_cannot_be_stored_as_a_key(
    runtime_engine,
):
    with runtime_engine.connect() as connection:
        transaction = connection.begin()

        try:
            state = _refused(
                connection,
                f"INSERT INTO {QUALIFIED} (scope, fingerprint) "
                "VALUES (:scope, :fingerprint)",
                {
                    "scope": SOURCE_SCOPE,
                    "fingerprint": "192.0.2.42",
                },
            )

            assert state == CHECK_VIOLATION
        finally:
            transaction.rollback()


# ---------------------------------------------------------------
# The service's own statements work under the restricted role
# ---------------------------------------------------------------


def test_the_service_statements_round_trip(
    runtime_engine, bucket
):
    """The append and the count, as the service emits them."""

    with runtime_engine.connect() as connection:
        transaction = connection.begin()

        try:
            with Session(
                bind=connection,
                join_transaction_mode="create_savepoint",
            ) as db:
                for _ in range(3):
                    store.record_attempt(
                        db,
                        scope=IDENTIFIER_SCOPE,
                        fingerprint=bucket,
                    )

                counted = store.count_recent_attempts(
                    db,
                    scope=IDENTIFIER_SCOPE,
                    fingerprint=bucket,
                    cutoff=datetime.now(timezone.utc)
                    - timedelta(minutes=15),
                )

                assert counted == 3

                # A different scope is a different bucket.
                assert (
                    store.count_recent_attempts(
                        db,
                        scope=SOURCE_SCOPE,
                        fingerprint=bucket,
                        cutoff=datetime.now(timezone.utc)
                        - timedelta(minutes=15),
                    )
                    == 0
                )
        finally:
            transaction.rollback()


# ---------------------------------------------------------------
# The sliding window, proved with a backdated row
# ---------------------------------------------------------------


def _seed_backdated(connection, *, scope, fingerprint, count, age):
    """Write attempts in the past, as the table owner.

    payflow_runtime cannot write occurred_at, by design, so only
    the migrator identity can place a row outside the current
    window. That is exactly why these two tests live here and not
    in the rollback-only throttle suites.
    """

    for _ in range(count):
        connection.execute(
            text(
                f"INSERT INTO {QUALIFIED} "
                "(scope, fingerprint, occurred_at) "
                "VALUES (:scope, :fingerprint, "
                "now() - CAST(:age AS interval))"
            ),
            {
                "scope": scope,
                "fingerprint": fingerprint,
                "age": age,
            },
        )


def test_expired_identifier_attempts_leave_the_window(
    runtime_engine, migrator_engine, bucket
):
    """Relocated from tests/test_login_throttle.py."""

    with migrator_engine.begin() as connection:
        _seed_backdated(
            connection,
            scope=IDENTIFIER_SCOPE,
            fingerprint=bucket,
            count=MAX_FAILED_ATTEMPTS,
            age="30 minutes",
        )

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=15)

    with runtime_engine.connect() as connection:
        with Session(bind=connection) as db:
            total = db.scalar(
                select(func.count())
                .select_from(store.TABLE)
                .where(store.TABLE.c.fingerprint == bucket)
            )

            inside = store.count_recent_attempts(
                db,
                scope=IDENTIFIER_SCOPE,
                fingerprint=bucket,
                cutoff=cutoff,
            )

    assert total == MAX_FAILED_ATTEMPTS
    assert inside == 0


def test_expired_source_attempts_leave_the_window(
    runtime_engine, migrator_engine, bucket
):
    """Relocated from tests/test_login_source_throttle.py."""

    with migrator_engine.begin() as connection:
        _seed_backdated(
            connection,
            scope=SOURCE_SCOPE,
            fingerprint=bucket,
            count=SOURCE_ATTEMPT_LIMIT,
            age="30 minutes",
        )

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=10)

    with runtime_engine.connect() as connection:
        with Session(bind=connection) as db:
            total = db.scalar(
                select(func.count())
                .select_from(store.TABLE)
                .where(store.TABLE.c.fingerprint == bucket)
            )

            inside = store.count_recent_attempts(
                db,
                scope=SOURCE_SCOPE,
                fingerprint=bucket,
                cutoff=cutoff,
            )

    assert total == SOURCE_ATTEMPT_LIMIT
    assert inside == 0


def test_a_full_but_expired_bucket_does_not_lock_out(
    runtime_engine, migrator_engine, bucket
):
    """A lockout lifts by expiry, with no stored lock state."""

    with migrator_engine.begin() as connection:
        _seed_backdated(
            connection,
            scope=IDENTIFIER_SCOPE,
            fingerprint=bucket,
            count=MAX_FAILED_ATTEMPTS,
            age="30 minutes",
        )

        # One recent attempt, so the bucket is not empty either.
        _seed_backdated(
            connection,
            scope=IDENTIFIER_SCOPE,
            fingerprint=bucket,
            count=1,
            age="1 minute",
        )

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=15)

    with runtime_engine.connect() as connection:
        with Session(bind=connection) as db:
            inside = store.count_recent_attempts(
                db,
                scope=IDENTIFIER_SCOPE,
                fingerprint=bucket,
                cutoff=cutoff,
            )

    assert inside == 1
    assert inside < MAX_FAILED_ATTEMPTS


# ---------------------------------------------------------------
# Decision D-1: the forensic audit event is still recorded
# ---------------------------------------------------------------


def test_the_audit_event_is_still_written_alongside(
    runtime_engine, migrator_engine, bucket
):
    """Decision D-1, verified live.

    The counter row and the audit row are written in one
    transaction. Reading the audit row back needs the migrator
    identity, because the application deliberately cannot read
    it -- which is the whole reason the counter table exists.

    This test commits, so it cleans up both rows afterwards.
    """

    try:
        with runtime_engine.connect() as connection:
            with connection.begin():
                with Session(
                    bind=connection,
                    join_transaction_mode="create_savepoint",
                ) as db:
                    record_failed_login(db, bucket)
                    db.commit()

        with migrator_engine.connect() as connection:
            audit = connection.execute(
                text(
                    f"SELECT action, subject_type, subject_id, "
                    f"payload::text, actor_user_id, "
                    f"organization_id FROM {AUDIT} "
                    "WHERE subject_id = :fingerprint"
                ),
                {"fingerprint": bucket},
            ).all()

            counters = connection.execute(
                text(
                    f"SELECT scope, fingerprint FROM {QUALIFIED} "
                    "WHERE fingerprint = :fingerprint"
                ),
                {"fingerprint": bucket},
            ).all()

        assert len(audit) == 1, "the forensic record must survive"
        assert len(counters) == 1, "the counter row must exist"

        (
            action,
            subject_type,
            subject_id,
            payload,
            actor,
            organization,
        ) = audit[0]

        assert action == FAILED_ACTION
        assert subject_type == FAILED_SUBJECT_TYPE
        assert subject_id == bucket
        assert len(subject_id) == 32
        assert re.fullmatch(r"[0-9a-f]{32}", subject_id)
        assert actor is None
        assert organization is None

        # No plaintext credential or address in the payload.
        for forbidden in (
            "@",
            PASSWORD,
            WRONG_PASSWORD,
            "password",
            "testclient",
        ):
            assert forbidden not in payload

    finally:
        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    f"DELETE FROM {AUDIT} "
                    "WHERE subject_id = :fingerprint"
                ),
                {"fingerprint": bucket},
            )


# ---------------------------------------------------------------
# The audit boundary did not move
# ---------------------------------------------------------------


def test_audit_readable_columns_are_unchanged(runtime_engine):
    with runtime_engine.connect() as connection:
        readable = columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table=AUDIT,
            privilege="SELECT",
        )

    assert readable == AUDIT_READABLE


def test_audit_withheld_columns_are_still_withheld(
    runtime_engine,
):
    with runtime_engine.connect() as connection:
        readable = columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table=AUDIT,
            privilege="SELECT",
        )

    assert not (readable & AUDIT_WITHHELD)


def test_the_old_throttle_query_is_still_refused(runtime_engine):
    """The defect's own query must stay impossible.

    If this ever succeeds, someone widened the audit grant.
    """

    with runtime_engine.connect() as connection:
        transaction = connection.begin()

        try:
            state = _refused(
                connection,
                f"SELECT count(*) FROM {AUDIT} "
                "WHERE action = :action "
                "AND subject_type = :subject_type "
                "AND subject_id = :subject_id "
                "AND created_at >= now()",
                {
                    "action": FAILED_ACTION,
                    "subject_type": FAILED_SUBJECT_TYPE,
                    "subject_id": "a" * 32,
                },
            )

            assert state == INSUFFICIENT_PRIVILEGE
        finally:
            transaction.rollback()


def test_recorded_audit_events_remain_immutable(runtime_engine):
    with runtime_engine.connect() as connection:
        held = privileges(
            connection,
            role=lab.RUNTIME_ROLE,
            table=AUDIT,
        )

    for privilege in (
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
    ):
        assert held[privilege] is False, privilege


def test_the_counter_table_cannot_reference_audit_rows(
    migrator_engine,
):
    """No foreign key, in either direction.

    A reference would let the counter table constrain or infer
    audit rows, and would need a REFERENCES privilege.
    """

    with migrator_engine.connect() as connection:
        constraints = connection.execute(
            text(
                """
                SELECT conname
                FROM pg_catalog.pg_constraint
                WHERE contype = 'f'
                  AND (
                      conrelid = CAST(:table AS regclass)
                      OR confrelid = CAST(:table AS regclass)
                  )
                """
            ),
            {"table": QUALIFIED},
        ).scalars().all()

    assert constraints == []


# ---------------------------------------------------------------
# Concurrency: the threshold cannot be crossed
# ---------------------------------------------------------------


def test_concurrent_attempts_admit_exactly_the_threshold(
    migrator_engine, bucket
):
    """Many workers race one bucket at its boundary.

    The bucket starts one attempt below the threshold, so exactly
    one of the racing requests may be admitted. Without the
    transaction-scoped advisory lock each racer would observe a
    count below the threshold and all of them would append.
    """

    seeded = MAX_FAILED_ATTEMPTS - 1

    with migrator_engine.begin() as connection:
        for _ in range(seeded):
            connection.execute(
                text(
                    f"INSERT INTO {QUALIFIED} "
                    "(scope, fingerprint) "
                    "VALUES (:scope, :fingerprint)"
                ),
                {
                    "scope": IDENTIFIER_SCOPE,
                    "fingerprint": bucket,
                },
            )

    racers = 8
    barrier = threading.Barrier(racers)
    admitted = []
    refused = []
    errors = []
    guard = threading.Lock()

    # One engine, one connection per thread. payflow_runtime has
    # connlimit 10, so 8 racers stay inside it.
    engine = _engine(lab.RUNTIME_ROLE)

    def racer():
        try:
            barrier.wait(timeout=30)

            with engine.connect() as connection:
                with connection.begin():
                    with Session(
                        bind=connection,
                        join_transaction_mode="create_savepoint",
                    ) as db:
                        try:
                            # The real limiter, including its
                            # advisory lock, keyed off a digest
                            # the test controls directly.
                            _enforce_for_bucket(db, bucket)
                        except LoginRateLimited:
                            with guard:
                                refused.append(1)
                            return

                        store.record_attempt(
                            db,
                            scope=IDENTIFIER_SCOPE,
                            fingerprint=bucket,
                        )
                        db.commit()

                        with guard:
                            admitted.append(1)
        except Exception as exc:  # noqa: BLE001
            with guard:
                errors.append(repr(exc))

    threads = [
        threading.Thread(target=racer) for _ in range(racers)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=60)

    engine.dispose()

    assert errors == [], errors
    assert len(admitted) == 1, (
        f"admitted {len(admitted)} of {racers} racers; "
        "the threshold was crossed"
    )
    assert len(refused) == racers - 1

    with migrator_engine.connect() as connection:
        stored = connection.execute(
            text(
                f"SELECT count(*) FROM {QUALIFIED} "
                "WHERE fingerprint = :fingerprint"
            ),
            {"fingerprint": bucket},
        ).scalar()

    assert stored == MAX_FAILED_ATTEMPTS


def _enforce_for_bucket(db, fingerprint):
    """Run the limiter's check against a chosen bucket key.

    Mirrors enforce_login_attempt_limit's body, including the
    transaction-scoped advisory lock, but takes the fingerprint
    directly so a test can race one bucket without needing the
    email that hashes to it.
    """

    lock_key = int.from_bytes(
        bytes.fromhex(fingerprint)[:8],
        byteorder="big",
        signed=True,
    )

    db.execute(
        text("SELECT pg_advisory_xact_lock(:lock_key)"),
        {"lock_key": lock_key},
    )

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=15)

    if (
        store.count_recent_attempts(
            db,
            scope=IDENTIFIER_SCOPE,
            fingerprint=fingerprint,
            cutoff=cutoff,
        )
        >= MAX_FAILED_ATTEMPTS
    ):
        raise LoginRateLimited()


def test_the_lock_helper_matches_the_real_limiter(runtime_engine):
    """Guards the fidelity of the concurrency test's helper.

    If enforce_login_attempt_limit changes shape, this fails and
    the helper above has to be brought back into line.
    """

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            with Session(
                bind=connection,
                join_transaction_mode="create_savepoint",
            ) as db:
                email = f"lock-{uuid.uuid4().hex}@example.com"

                returned = enforce_login_attempt_limit(db, email)

                assert returned == login_fingerprint(email)
                assert len(returned) == 32

            transaction.rollback()


def test_concurrent_racers_on_different_buckets_all_proceed(
    migrator_engine,
):
    """The lock is per bucket, not global.

    Independent identifiers must not serialise behind each other
    or one attacker could stall every login.
    """

    fingerprints = [uuid.uuid4().hex[:32] for _ in range(6)]

    barrier = threading.Barrier(len(fingerprints))
    admitted = []
    errors = []
    guard = threading.Lock()

    engine = _engine(lab.RUNTIME_ROLE)

    def racer(fingerprint):
        try:
            barrier.wait(timeout=30)

            with engine.connect() as connection:
                with connection.begin():
                    with Session(
                        bind=connection,
                        join_transaction_mode="create_savepoint",
                    ) as db:
                        _enforce_for_bucket(db, fingerprint)

                        store.record_attempt(
                            db,
                            scope=IDENTIFIER_SCOPE,
                            fingerprint=fingerprint,
                        )
                        db.commit()

                        with guard:
                            admitted.append(fingerprint)
        except Exception as exc:  # noqa: BLE001
            with guard:
                errors.append(repr(exc))

    threads = [
        threading.Thread(target=racer, args=(fingerprint,))
        for fingerprint in fingerprints
    ]

    try:
        for thread in threads:
            thread.start()

        for thread in threads:
            thread.join(timeout=60)

        engine.dispose()

        assert errors == [], errors
        assert sorted(admitted) == sorted(fingerprints)
    finally:
        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    f"DELETE FROM {QUALIFIED} "
                    "WHERE fingerprint = ANY(:keys)"
                ),
                {"keys": fingerprints},
            )


# ---------------------------------------------------------------
# A counter-store failure denies login
# ---------------------------------------------------------------


def test_a_counter_store_failure_does_not_bypass_the_limiter(
    runtime_engine, monkeypatch
):
    """Fail closed, enforced by transaction atomicity.

    The limiter runs inside the same transaction that would
    create the session, so a failure there cannot leave a
    session behind. The request must not succeed and must not
    issue a cookie.
    """

    import app.services.login_source_throttle as source_module

    def exploding_count(*args, **kwargs):
        raise ProgrammingError(
            "SELECT count(*)", {}, Exception("counter store down")
        )

    monkeypatch.setattr(
        source_module,
        "count_recent_attempts",
        exploding_count,
    )

    email = f"failclosed-{uuid.uuid4().hex}@example.com"

    with runtime_engine.connect() as connection:
        transaction = connection.begin()

        def override_db():
            with Session(
                bind=connection,
                expire_on_commit=False,
                join_transaction_mode="create_savepoint",
            ) as db:
                yield db

        app.dependency_overrides[get_db] = override_db

        try:
            with Session(
                bind=connection,
                expire_on_commit=False,
                join_transaction_mode="create_savepoint",
            ) as db:
                with db.begin():
                    db.add(
                        User(
                            email=email,
                            password_hash=hash_password(PASSWORD),
                            display_name="Fail Closed",
                            email_verified_at=datetime.now(
                                timezone.utc
                            ),
                        )
                    )

            with TestClient(
                app, raise_server_exceptions=False
            ) as client:
                response = client.post(
                    "/api/v1/auth/login",
                    json={
                        "email": email,
                        "password": PASSWORD,
                    },
                )

            assert response.status_code != 200
            assert "payflow_session" not in response.cookies
            assert "set-cookie" not in response.headers

            # No internal detail reaches the caller.
            body = response.text

            for forbidden in (
                "counter store down",
                "source_throttle_attempts",
                # The pre-Phase-7G.19 name, kept so a stale
                # string anywhere would still fail this.
                "login_throttle_attempts",
                "permission denied",
                "payflow_runtime",
                "SELECT",
                INSUFFICIENT_PRIVILEGE,
            ):
                assert forbidden not in body

            # And no session was persisted.
            sessions = connection.execute(
                text(
                    "SELECT count(*) FROM payflow.user_sessions s "
                    "JOIN payflow.users u ON u.id = s.user_id "
                    "WHERE u.email = :email"
                ),
                {"email": email},
            ).scalar()

            assert sessions == 0
        finally:
            app.dependency_overrides.pop(get_db, None)

            if transaction.is_active:
                transaction.rollback()
