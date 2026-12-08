"""Actual runtime-role ACL experiment on disposable PostgreSQL objects.

SECURITY TEST ONLY - NOT PRODUCTION APPROVAL.

Unlike the earlier single-transaction prototype, this test
commits temporary SHADOW schema objects so a separate
payflow_runtime connection can use them.

It subsequently removes the trial objects and checks the
original baseline. If interrupted or cleanup fails, manual
inspection of the isolated lab is mandatory before any retry.

Never modifies real payment_attempts, inbox data, application
roles, production tables, or the quarantine worker.

This test does NOT establish concurrent inspection safety,
late-reference reconciliation, or trusted job authorization.
"""

import importlib.util
import os
import uuid
from pathlib import Path

import pytest

from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool


TARGET = "payflow_payment_drill_20261117_020846_9fbac781"
OPT_IN = "PAYFLOW_REFERENCE_RUNTIME_TEST_DB"

pytestmark = pytest.mark.skipif(
    os.environ.get(OPT_IN) != TARGET
    or os.environ.get("PAYFLOW_ISOLATED_TEST_DB") != TARGET,
    reason="Explicit isolated runtime-boundary opt-in required",
)


def ensure(condition, message):
    if not condition:
        raise AssertionError(message)


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(
        name,
        path,
    )

    ensure(
        spec is not None and spec.loader is not None,
        "Required local dependency missing",
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def dependencies():
    tests = Path(__file__).resolve().parent

    harness = load_module(
        tests / "test_webhook_inbox_concurrency_postgres.py",
        "runtime_boundary_lab_harness",
    )

    poc = load_module(
        tests / "test_reference_ownership_poc_postgres.py",
        "runtime_boundary_shadow_schema_helpers",
    )

    return harness, poc


def make_engine(url):
    return create_engine(
        url,
        poolclass=NullPool,
        connect_args={"connect_timeout": 5},
    )


def expect_permission_denied(conn, statement, params=None):
    """Use a SAVEPOINT so an intentional SQL error is isolated."""

    try:
        with conn.begin_nested():
            conn.execute(
                text(statement),
                params or {},
            )

    except DBAPIError as error:
        original = error.orig

        state = getattr(original, "sqlstate", None)

        if state is None:
            state = getattr(original, "pgcode", None)

        ensure(
            state == "42501",
            "Expected PostgreSQL insufficient_privilege "
            f"42501, received {state}",
        )

        return

    raise AssertionError(
        "Security failure: unauthorized SQL operation succeeded"
    )


def install_trial_schema(migrator, harness, poc):
    """Commit only the specifically named disposable objects."""

    with migrator.begin() as conn:
        harness.verify_identity(
            conn,
            "payflow_migrator",
        )

        conn.exec_driver_sql(
            "SET LOCAL statement_timeout = '8s'"
        )

        conn.exec_driver_sql(
            "SET LOCAL lock_timeout = '3s'"
        )

        poc.create_shadow_schema(conn)

        # The existing POC helper restricts table-level
        # INSERT and column-level provider-reference UPDATE.
        # It operates ONLY on the two shadow tables.
        poc.demonstrate_privilege_boundary(conn)

        trigger_count = conn.execute(
            text("""
                SELECT COUNT(*)
                FROM pg_catalog.pg_trigger
                WHERE tgrelid =
                    'payflow._reference_poc_attempts'::regclass
                  AND tgname = 'reference_poc_enforce_trigger'
                  AND NOT tgisinternal
                  AND tgenabled = 'O'
            """)
        ).scalar_one()

        ensure(
            trigger_count == 1,
            "Expected enabled shadow-table trigger",
        )

    print("PASS: Disposable shadow schema committed")
    print("PASS: Restricted shadow-table grants committed")


def exercise_runtime_login(runtime, harness):
    """Verify actual SQL behavior as payflow_runtime."""

    organization_id = uuid.uuid4()
    attempt_id = uuid.uuid4()
    reference = "sim_pay_" + uuid.uuid4().hex

    with runtime.begin() as conn:
        harness.verify_identity(
            conn,
            "payflow_runtime",
        )

        conn.exec_driver_sql(
            "SET LOCAL statement_timeout = '5s'"
        )

        # This uses only the granted INSERT columns.
        # The reference column is omitted, so it defaults
        # to NULL without requiring reference INSERT rights.
        inserted = conn.execute(
            text("""
                INSERT INTO payflow._reference_poc_attempts (
                    id,
                    organization_id,
                    provider_code
                )
                VALUES (
                    :id,
                    :org,
                    'sandbox_sim'
                )
                RETURNING id, provider_payment_id
            """),
            {
                "id": attempt_id,
                "org": organization_id,
            },
        ).one()

        ensure(
            inserted.id == attempt_id
            and inserted.provider_payment_id is None,
            "Legitimate NULL-reference attempt failed",
        )

    print(
        "PASS: Actual runtime connection can create "
        "a NULL-reference attempt"
    )

    with runtime.begin() as conn:
        harness.verify_identity(
            conn,
            "payflow_runtime",
        )

        conn.exec_driver_sql(
            "SET LOCAL statement_timeout = '5s'"
        )

        # The current ORM creator explicitly supplies NULL.
        # With a column-restricted INSERT grant, even an
        # explicit NULL references the protected column.
        expect_permission_denied(
            conn,
            """
                INSERT INTO payflow._reference_poc_attempts (
                    id,
                    organization_id,
                    provider_code,
                    provider_payment_id
                )
                VALUES (
                    :id,
                    :org,
                    'sandbox_sim',
                    NULL
                )
            """,
            {
                "id": uuid.uuid4(),
                "org": organization_id,
            },
        )

        print(
            "PASS: Runtime explicit-NULL reference INSERT "
            "denied under trial ACL"
        )

        expect_permission_denied(
            conn,
            """
                INSERT INTO payflow._reference_poc_attempts (
                    id,
                    organization_id,
                    provider_code,
                    provider_payment_id
                )
                VALUES (
                    :id,
                    :org,
                    'sandbox_sim',
                    :reference
                )
            """,
            {
                "id": uuid.uuid4(),
                "org": organization_id,
                "reference": reference,
            },
        )

        print(
            "PASS: Runtime populated reference INSERT denied"
        )

        expect_permission_denied(
            conn,
            """
                UPDATE payflow._reference_poc_attempts
                SET provider_payment_id = :reference
                WHERE id = :id
                  AND organization_id = :org
            """,
            {
                "id": attempt_id,
                "org": organization_id,
                "reference": reference,
            },
        )

        print(
            "PASS: Runtime direct provider-reference "
            "UPDATE denied"
        )

        expect_permission_denied(
            conn,
            """
                INSERT INTO payflow._reference_poc_registry (
                    organization_id,
                    provider_code,
                    provider_payment_id,
                    owner_attempt_id,
                    claim_state
                )
                VALUES (
                    :org,
                    'sandbox_sim',
                    :reference,
                    :id,
                    'claimed'
                )
            """,
            {
                "org": organization_id,
                "reference": reference,
                "id": attempt_id,
            },
        )

        print(
            "PASS: Runtime direct registry mutation denied"
        )

        expect_permission_denied(
            conn,
            """
                ALTER TABLE payflow._reference_poc_attempts
                DISABLE TRIGGER reference_poc_enforce_trigger
            """,
        )

        print(
            "PASS: Runtime cannot disable shadow-table trigger"
        )

        current = conn.execute(
            text("""
                SELECT provider_payment_id
                FROM payflow._reference_poc_attempts
                WHERE id = :id
                  AND organization_id = :org
            """),
            {
                "id": attempt_id,
                "org": organization_id,
            },
        ).scalar_one()

        ensure(
            current is None,
            "Denied operations unexpectedly changed reference",
        )

    print(
        "PASS: All denied attempts left reference unchanged"
    )

    return organization_id, attempt_id, reference


def exercise_migrator_trigger(migrator, harness, organization, attempt, ref):
    """Confirm the reviewed prototype trigger still operates."""

    with migrator.begin() as conn:
        harness.verify_identity(
            conn,
            "payflow_migrator",
        )

        conn.execute(
            text("""
                UPDATE payflow._reference_poc_attempts
                SET provider_payment_id = :reference
                WHERE organization_id = :org
                  AND id = :id
            """),
            {
                "reference": ref,
                "org": organization,
                "id": attempt,
            },
        )

        state = conn.execute(
            text("""
                SELECT owner_attempt_id, claim_state
                FROM payflow._reference_poc_registry
                WHERE organization_id = :org
                  AND provider_code = 'sandbox_sim'
                  AND provider_payment_id = :reference
            """),
            {
                "org": organization,
                "reference": ref,
            },
        ).one()

        ensure(
            tuple(state) == (attempt, "claimed"),
            "Migrator reference operation did not create ownership",
        )

    print(
        "PASS: Migrator-side shadow trigger registered ownership"
    )

    print(
        "NOTE: This is not a production-authorized write interface"
    )


def remove_trial_schema(migrator, harness):
    """Drop only the exact shadow objects created by this test."""

    with migrator.begin() as conn:
        harness.verify_identity(
            conn,
            "payflow_migrator",
        )

        conn.exec_driver_sql(
            "SET LOCAL statement_timeout = '8s'"
        )

        conn.exec_driver_sql(
            "SET LOCAL lock_timeout = '3s'"
        )

        # The integration test uses NullPool and closes all
        # runtime connections before reaching cleanup.
        harness.verify_no_other_clients(conn)

        conn.exec_driver_sql("""
            DROP TABLE payflow._reference_poc_registry
        """)

        conn.exec_driver_sql("""
            DROP TABLE payflow._reference_poc_attempts
        """)

        conn.exec_driver_sql("""
            DROP FUNCTION payflow._reference_poc_enforce()
        """)

    print("PASS: Disposable registry table dropped")
    print("PASS: Disposable attempts table dropped")
    print("PASS: Disposable trigger function dropped")


def test_real_runtime_reference_boundary():
    harness, poc = dependencies()

    ensure(
        harness._isolated_lab_mode(),
        "Dedicated isolated lab required",
    )

    ensure(
        bool(os.environ.get(
            "PAYFLOW_LAB_ATTESTED_START_EPOCH"
        )),
        "Administrator startup attestation required",
    )

    runtime_url, migrator_url = harness.approved_urls()

    for url, role in (
        (runtime_url, "payflow_runtime"),
        (migrator_url, "payflow_migrator"),
    ):
        ensure(
            url.host == "127.0.0.1"
            and url.port == 55432
            and url.database == TARGET
            and url.username == role,
            "Unexpected database endpoint or role",
        )

    runtime = make_engine(runtime_url)
    migrator = make_engine(migrator_url)

    trial_committed = False

    try:
        poc.check_clean_baseline(
            migrator,
            harness,
        )

        print("PASS: Original PostgreSQL baseline clean")

        try:
            install_trial_schema(
                migrator,
                harness,
                poc,
            )

            trial_committed = True

            organization, attempt, reference = (
                exercise_runtime_login(
                    runtime,
                    harness,
                )
            )

            exercise_migrator_trigger(
                migrator,
                harness,
                organization,
                attempt,
                reference,
            )

        finally:
            if trial_committed:
                remove_trial_schema(
                    migrator,
                    harness,
                )

            # This check also runs after a failed experiment.
            # A failure here requires manual lab inspection.
            poc.check_clean_baseline(
                migrator,
                harness,
            )

            print(
                "PASS: Independent original baseline verification"
            )

        print(
            "PASS: Actual runtime permissions exercised"
        )

        print(
            "PASS: No experimental objects remain"
        )

        print(
            "PASS: No real financial tables modified"
        )

        print(
            "PASS: Quarantine worker remains disabled"
        )

        print(
            "RUNTIME BOUNDARY TEST PASSED; "
            "PRODUCTION DEPLOYMENT STILL NO-GO"
        )

    finally:
        runtime.dispose()
        migrator.dispose()
