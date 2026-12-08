"""Wire-level capture of the attempt-creator INSERT statement.

DIAGNOSTIC SECURITY TEST ONLY - NOT PRODUCTION APPROVAL.

Phase 7G.4E.3C deliverable U. The offline contract tests pin the
SQLAlchemy mapper state and the compiled column list. This test
captures the statement psycopg actually sends, which is the only
evidence that can justify a column-level INSERT privilege change
in Phase C.

Safety design: the attempt is inserted with deliberately
nonexistent organization and order identifiers, so the composite
foreign key rejects it. The statement is captured by an engine
event BEFORE execution, so no row can ever exist, not even
inside the transaction. The transaction is additionally rolled
back and the original baseline is re-verified.

This test never commits, never creates a payment order, never
alters a privilege, never touches the quarantine worker and
never contacts a payment provider.

It is skipped unless the isolated-lab opt-in and a fresh
administrator attestation are both present. It must never run
against PostgreSQL 5432.

STATUS: WRITTEN, NEVER EXECUTED. No result from this file has
been reported as passing.
"""

import os
import uuid

import pytest

from sqlalchemy import create_engine, event, insert, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.models.payments import PaymentAttempt
from app.services.payment_attempts import (
    ATTEMPT_INSERT_COLUMNS,
    SANDBOX_PROVIDER_CODE,
)
from app.core.tenant_context import bind_tenant
from tests import _lab_target as lab


OPT_IN = "PAYFLOW_ORM_INSERT_SQL_TEST_DB"

FOREIGN_KEY_VIOLATION = "23503"


def _declared_database():
    try:
        return lab.declared_target()[2]
    except lab.LabUnavailable:
        return None


pytestmark = pytest.mark.skipif(
    not os.environ.get(OPT_IN)
    or os.environ.get(OPT_IN) != _declared_database(),
    reason="Explicit isolated ORM-SQL opt-in required",
)


def ensure(condition, message):
    if not condition:
        raise AssertionError(message)


def make_engine(url):
    return create_engine(
        url,
        poolclass=NullPool,
        connect_args={"connect_timeout": 5},
    )


def sqlstate_of(error):
    original = error.orig

    state = getattr(original, "sqlstate", None)

    if state is None:
        state = getattr(original, "pgcode", None)

    return state


def verify_no_other_clients(conn):
    count = conn.execute(
        text("""
            SELECT COUNT(*)
            FROM pg_catalog.pg_stat_activity
            WHERE datname = current_database()
              AND pid <> pg_backend_pid()
              AND backend_type = 'client backend'
        """)
    ).scalar_one()

    ensure(
        count == 0,
        "Other disposable database clients detected",
    )


def confirm_baseline(migrator_url):
    """Verify the attested lab holds, with exactly one client.

    This replaces the original drill-database baseline, which
    pinned an intermediate migration revision and staged the
    later migrations itself. That precondition cannot hold on a
    lab migrated to head.

    Every safety property of the original is kept and the server
    identity check is stronger: the address, port, major version
    and exact postmaster start time all have to match the
    administrator's attestation, so a restarted or substituted
    server is refused.
    """

    engine = make_engine(migrator_url)

    try:
        with engine.connect() as conn:
            lab.verify_connected_server(
                conn,
                expected_role=lab.MIGRATOR_ROLE,
            )

            verify_no_other_clients(conn)

            # No payment rows may exist in the lab, so a
            # rejected insert cannot be confused with a real one.
            for table in (
                "payment_attempts",
                "payment_orders",
            ):
                count = conn.exec_driver_sql(
                    f"SELECT COUNT(*) FROM payflow.{table}"
                ).scalar_one()

                ensure(
                    count == 0,
                    f"Lab database contains records: {table}",
                )
    finally:
        engine.dispose()


def capture_creator_insert(runtime_url):
    """Return the INSERT text the creator's ORM object emits."""
    engine = make_engine(runtime_url)
    captured = []

    @event.listens_for(engine, "before_cursor_execute")
    def record(
        conn,
        cursor,
        statement,
        parameters,
        context,
        executemany,
    ):
        captured.append(statement)

    try:
        with engine.connect() as conn:
            transaction = conn.begin()

            try:
                conn.exec_driver_sql(
                    "SET LOCAL statement_timeout = '8s'"
                )

                lab.verify_connected_server(
                    conn,
                    expected_role=lab.RUNTIME_ROLE,
                )

                # Exactly the construction used by
                # app/services/payment_attempts.py, with
                # identifiers that cannot satisfy the
                # composite tenant/order foreign key.
                #
                # Phase 7G.13 put the table under a policy, so
                # the context is bound to the same synthetic
                # tenant the row claims. Without it the policy
                # refuses the insert with 42501 and the
                # foreign-key rejection this test exists to
                # capture is never reached.
                synthetic_tenant = uuid.uuid4()

                bind_tenant(conn, synthetic_tenant)

                attempt = PaymentAttempt(
                    id=uuid.uuid4(),
                    organization_id=synthetic_tenant,
                    order_id=uuid.uuid4(),
                    attempt_number=1,
                    amount_minor_units=12500,
                    currency="INR",
                    provider_code=SANDBOX_PROVIDER_CODE,
                    provider_payment_id=None,
                    status="created",
                )

                with Session(
                    bind=conn,
                    expire_on_commit=False,
                    join_transaction_mode="create_savepoint",
                ) as session:
                    session.add(attempt)

                    with pytest.raises(IntegrityError) as caught:
                        session.flush()

                    ensure(
                        sqlstate_of(caught.value)
                        == FOREIGN_KEY_VIOLATION,
                        "Expected a foreign-key rejection, "
                        f"received {sqlstate_of(caught.value)}",
                    )

            finally:
                transaction.rollback()

    finally:
        event.remove(engine, "before_cursor_execute", record)
        engine.dispose()

    inserts = [
        statement
        for statement in captured
        if "INSERT INTO payflow.payment_attempts" in statement
    ]

    ensure(
        len(inserts) == 1,
        f"Expected one attempt INSERT, captured {len(inserts)}",
    )

    return inserts[0]


def test_an_orm_flush_always_names_provider_payment_id():
    """The finding that ruled out the original remedy.

    The plan was to withhold provider_payment_id from a
    column-level INSERT grant and drop the keyword from the ORM
    construction. This proves, at the wire, that dropping the
    keyword changes nothing: the column is a plain nullable
    mapped column with no default, so a flush names it either
    way, and the narrowed grant would have refused every insert.

    The creator therefore emits an explicit Core INSERT instead;
    the test below captures that statement.
    """
    runtime_url = lab.role_url(lab.RUNTIME_ROLE)
    migrator_url = lab.role_url(lab.MIGRATOR_ROLE)

    confirm_baseline(migrator_url)

    statement = capture_creator_insert(runtime_url)

    # The column list ends at the first closing parenthesis.
    column_list = statement[
        statement.index("(") + 1: statement.index(")")
    ]

    columns = {
        name.strip().strip('"')
        for name in column_list.split(",")
    }

    assert "provider_payment_id" in columns, columns
    assert "created_at" not in columns, columns

    for required in (
        "id",
        "organization_id",
        "order_id",
        "attempt_number",
        "amount_minor_units",
        "currency",
        "provider_code",
        "status",
    ):
        assert required in columns, required

    confirm_baseline(migrator_url)


def test_the_pinned_core_insert_omits_provider_payment_id():
    """The replacement remedy, captured at the wire.

    The creator builds an explicit Core INSERT over
    ATTEMPT_INSERT_COLUMNS. This confirms against real
    PostgreSQL that the statement psycopg sends names exactly
    those columns, so a column-level INSERT privilege that
    withholds provider_payment_id would accept it.
    """

    runtime_url = lab.role_url(lab.RUNTIME_ROLE)
    migrator_url = lab.role_url(lab.MIGRATOR_ROLE)

    confirm_baseline(migrator_url)

    engine = make_engine(runtime_url)
    captured = []

    @event.listens_for(engine, "before_cursor_execute")
    def record(
        conn,
        cursor,
        statement,
        parameters,
        context,
        executemany,
    ):
        captured.append(statement)

    # Identifiers that cannot satisfy the composite tenant and
    # order foreign key, so no row can ever exist.
    values = {
        "id": uuid.uuid4(),
        "organization_id": uuid.uuid4(),
        "order_id": uuid.uuid4(),
        "attempt_number": 1,
        "amount_minor_units": 12500,
        "currency": "INR",
        "provider_code": SANDBOX_PROVIDER_CODE,
        "status": "created",
    }

    try:
        with engine.connect() as conn:
            transaction = conn.begin()

            try:
                conn.exec_driver_sql(
                    "SET LOCAL statement_timeout = '8s'"
                )

                lab.verify_connected_server(
                    conn,
                    expected_role=lab.RUNTIME_ROLE,
                )

                # Phase 7G.13 put the table under a policy, so
                # the context is bound to the same synthetic
                # tenant the row claims. Without it the policy
                # refuses with 42501 and the foreign-key
                # rejection this test captures is never reached.
                bind_tenant(conn, values["organization_id"])

                statement = insert(
                    PaymentAttempt.__table__
                ).values(
                    {
                        name: values[name]
                        for name in ATTEMPT_INSERT_COLUMNS
                    }
                )

                with pytest.raises(IntegrityError) as caught:
                    conn.execute(statement)

                ensure(
                    sqlstate_of(caught.value)
                    == FOREIGN_KEY_VIOLATION,
                    "Expected a foreign-key rejection, "
                    f"received {sqlstate_of(caught.value)}",
                )

            finally:
                transaction.rollback()

    finally:
        event.remove(engine, "before_cursor_execute", record)
        engine.dispose()

    inserts = [
        statement
        for statement in captured
        if "INSERT INTO payflow.payment_attempts" in statement
    ]

    ensure(
        len(inserts) == 1,
        f"Expected one attempt INSERT, captured {len(inserts)}",
    )

    statement = inserts[0]

    column_list = statement[
        statement.index("(") + 1: statement.index(")")
    ]

    columns = {
        name.strip().strip('"')
        for name in column_list.split(",")
    }

    assert "provider_payment_id" not in columns, columns
    assert "created_at" not in columns, columns
    assert columns == set(ATTEMPT_INSERT_COLUMNS), columns

    confirm_baseline(migrator_url)
