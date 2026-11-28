"""Isolated PostgreSQL two-session reference contention experiment.

NOT PRODUCTION PAYMENT REFERENCE ENFORCEMENT.

Requires an independently attested PostgreSQL 18 lab and
explicit environment opt-ins.

A uniquely named SHADOW registry table is committed so two
independent migrator-role connections can contend on its rows.

After testing, that one disposable table is dropped and the
original database baseline is independently verified.

If interrupted, committed trial objects may remain and the
isolated database must be inspected before any retry.

This test does not implement provider verification, payment
mutations, real runtime grants, actor authorization, reference
replacement, deadlock recovery, or late-event reprocessing.

The quarantine worker must remain disabled.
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
OPT_IN = "PAYFLOW_REFERENCE_CONTENTION_TEST_DB"

TABLE = "payflow._reference_contention_poc"

pytestmark = pytest.mark.skipif(
    os.environ.get(OPT_IN) != TARGET
    or os.environ.get("PAYFLOW_ISOLATED_TEST_DB") != TARGET,
    reason="Isolated reference-contention opt-in required",
)


class ClaimConflict(Exception):
    """A distinct owner already controls the reference."""


def ensure(value, message):
    if not value:
        raise AssertionError(message)


def load_harness():
    path = (
        Path(__file__).resolve().parent
        / "test_webhook_inbox_concurrency_postgres.py"
    )

    spec = importlib.util.spec_from_file_location(
        "reference_contention_lab_harness",
        path,
    )

    ensure(
        spec is not None and spec.loader is not None,
        "Isolated PostgreSQL harness unavailable",
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_baseline(engine, harness):
    with engine.connect() as conn:
        with conn.begin():
            conn.exec_driver_sql(
                "SET TRANSACTION READ ONLY"
            )

            harness.verify_baseline(conn)
            harness.verify_no_other_clients(conn)

            existing = conn.execute(
                text("""
                    SELECT pg_catalog.to_regclass(:name)
                """),
                {"name": TABLE},
            ).scalar_one()

            ensure(
                existing is None,
                "Committed reference-contention shadow table exists",
            )


def install_shadow_table(engine, harness):
    with engine.begin() as conn:
        harness.verify_identity(
            conn, "payflow_migrator"
        )

        conn.exec_driver_sql(
            "SET LOCAL lock_timeout = '2s'"
        )

        conn.exec_driver_sql(
            "SET LOCAL statement_timeout = '8s'"
        )

        conn.exec_driver_sql("""
            CREATE TABLE payflow._reference_contention_poc (
                organization_id UUID NOT NULL,
                provider_code TEXT NOT NULL
                    CHECK (provider_code = 'sandbox_sim'),
                provider_payment_id TEXT NOT NULL
                    CHECK (
                        provider_payment_id ~
                            '^sim_pay_[0-9a-f]{32}$'
                    ),
                owner_attempt_id UUID NULL,
                claim_state TEXT NOT NULL
                    DEFAULT 'unclaimed',
                CONSTRAINT reference_contention_state_valid
                    CHECK (
                        (
                            claim_state = 'unclaimed'
                            AND owner_attempt_id IS NULL
                        )
                        OR
                        (
                            claim_state = 'claimed'
                            AND owner_attempt_id IS NOT NULL
                        )
                    ),
                PRIMARY KEY (
                    organization_id,
                    provider_code,
                    provider_payment_id
                )
            )
        """)

    print("PASS: Disposable contention registry created")


def remove_shadow_table(engine, harness):
    with engine.begin() as conn:
        harness.verify_identity(
            conn, "payflow_migrator"
        )

        conn.exec_driver_sql(
            "SET LOCAL lock_timeout = '2s'"
        )

        conn.exec_driver_sql(
            "SET LOCAL statement_timeout = '8s'"
        )

        harness.verify_no_other_clients(conn)

        conn.exec_driver_sql("""
            DROP TABLE payflow._reference_contention_poc
        """)

    print("PASS: Disposable contention registry dropped")


def verify_session(conn, harness):
    harness.verify_identity(
        conn, "payflow_migrator"
    )

    isolation = conn.execute(
        text(
            "SHOW transaction_isolation"
        )
    ).scalar_one()

    ensure(
        isolation == "read committed",
        "READ COMMITTED isolation required",
    )

    conn.exec_driver_sql(
        "SET LOCAL statement_timeout = '5s'"
    )

    conn.exec_driver_sql(
        "SET LOCAL lock_timeout = '400ms'"
    )


def reserve(conn, organization, reference):
    return conn.execute(
        text("""
            INSERT INTO payflow._reference_contention_poc (
                organization_id,
                provider_code,
                provider_payment_id,
                claim_state
            )
            VALUES (
                :org,
                'sandbox_sim',
                :reference,
                'unclaimed'
            )
            ON CONFLICT (
                organization_id,
                provider_code,
                provider_payment_id
            )
            DO NOTHING
            RETURNING provider_payment_id
        """),
        {
            "org": organization,
            "reference": reference,
        },
    ).scalar_one_or_none()


def locked_state(conn, organization, reference):
    result = conn.execute(
        text("""
            SELECT claim_state, owner_attempt_id
            FROM payflow._reference_contention_poc
            WHERE organization_id = :org
              AND provider_code = 'sandbox_sim'
              AND provider_payment_id = :reference
            FOR UPDATE
        """),
        {
            "org": organization,
            "reference": reference,
        },
    ).one_or_none()

    ensure(
        result is not None,
        "Reserved reference identity disappeared",
    )

    return tuple(result)


def claim(conn, organization, reference, owner):
    state, existing_owner = locked_state(
        conn, organization, reference
    )

    if state == "claimed":
        if existing_owner == owner:
            return False

        raise ClaimConflict(
            "Reference already claimed by another attempt"
        )

    ensure(
        state == "unclaimed" and existing_owner is None,
        "Unexpected registry state",
    )

    result = conn.execute(
        text("""
            UPDATE payflow._reference_contention_poc
            SET claim_state = 'claimed',
                owner_attempt_id = :owner
            WHERE organization_id = :org
              AND provider_code = 'sandbox_sim'
              AND provider_payment_id = :reference
              AND claim_state = 'unclaimed'
              AND owner_attempt_id IS NULL
        """),
        {
            "org": organization,
            "reference": reference,
            "owner": owner,
        },
    )

    ensure(
        result.rowcount == 1,
        "Reference ownership claim was not atomic",
    )

    return True


def expect_real_lock_timeout(conn, operation):
    """Observe PostgreSQL SQLSTATE 55P03, not a Python lock."""

    try:
        with conn.begin_nested():
            operation()

    except DBAPIError as error:
        state = getattr(
            error.orig, "sqlstate", None
        )

        if state is None:
            state = getattr(
                error.orig, "pgcode", None
            )

        ensure(
            state == "55P03",
            "Expected PostgreSQL lock-not-available "
            f"55P03, received {state}",
        )

        return

    raise AssertionError(
        "Expected a real PostgreSQL lock wait and timeout"
    )


def new_reference():
    return "sim_pay_" + uuid.uuid4().hex


def scenario_writer_commit(engine, harness):
    """Writer's uncommitted unique identity blocks inspector."""

    organization = uuid.uuid4()
    reference = new_reference()

    owner_a = uuid.uuid4()
    owner_b = uuid.uuid4()

    with engine.connect() as first, engine.connect() as second:
        first_tx = first.begin()
        second_tx = second.begin()

        try:
            verify_session(first, harness)
            verify_session(second, harness)

            ensure(
                reserve(first, organization, reference)
                == reference,
                "First writer failed to reserve identity",
            )

            ensure(
                claim(
                    first, organization, reference, owner_a
                ),
                "First writer did not claim identity",
            )

            expect_real_lock_timeout(
                second,
                lambda: reserve(
                    second, organization, reference
                ),
            )

            # Releasing the first writer permits the second
            # session to recheck the committed ownership.
            first_tx.commit()

            ensure(
                reserve(
                    second, organization, reference
                ) is None,
                "Competing session inserted duplicate identity",
            )

            ensure(
                locked_state(
                    second, organization, reference
                ) == ("claimed", owner_a),
                "Second session missed committed owner",
            )

            with pytest.raises(ClaimConflict):
                claim(
                    second, organization, reference, owner_b
                )

            second_tx.commit()

        finally:
            if first_tx.is_active:
                first_tx.rollback()

            if second_tx.is_active:
                second_tx.rollback()

    print(
        "PASS: Uncommitted unique identity blocks competing reservation"
    )

    print(
        "PASS: After commit, second session sees claimed owner"
    )

    print(
        "PASS: Distinct second owner rejected"
    )


def scenario_writer_rollback(engine, harness):
    """A rolled-back claim must not leave phantom ownership."""

    organization = uuid.uuid4()
    reference = new_reference()

    first_owner = uuid.uuid4()
    second_owner = uuid.uuid4()

    with engine.connect() as first, engine.connect() as second:
        first_tx = first.begin()
        second_tx = second.begin()

        try:
            verify_session(first, harness)
            verify_session(second, harness)

            ensure(
                reserve(first, organization, reference)
                == reference,
                "First reservation failed",
            )

            claim(
                first, organization, reference, first_owner
            )

            expect_real_lock_timeout(
                second,
                lambda: reserve(
                    second, organization, reference
                ),
            )

            first_tx.rollback()

            ensure(
                reserve(
                    second, organization, reference
                ) == reference,
                "Second reservation failed after rollback",
            )

            ensure(
                claim(
                    second, organization, reference, second_owner
                ),
                "Second ownership claim failed",
            )

            second_tx.commit()

        finally:
            if first_tx.is_active:
                first_tx.rollback()

            if second_tx.is_active:
                second_tx.rollback()

    with engine.begin() as conn:
        verify_session(conn, harness)

        ensure(
            locked_state(
                conn, organization, reference
            ) == ("claimed", second_owner),
            "Rolled-back owner leaked into committed state",
        )

    print(
        "PASS: Rollback releases competing reference reservation"
    )

    print(
        "PASS: No phantom ownership from rolled-back writer"
    )


def scenario_inspector_first(engine, harness):
    """Previously reserved row is locked before later claim."""

    organization = uuid.uuid4()
    reference = new_reference()
    owner = uuid.uuid4()

    with engine.begin() as conn:
        verify_session(conn, harness)

        ensure(
            reserve(conn, organization, reference)
            == reference,
            "Initial unclaimed reservation failed",
        )

    # Inspector's non-final unclaimed reservation has
    # committed; this is NOT a payment disposition.
    with engine.connect() as first, engine.connect() as second:
        first_tx = first.begin()
        second_tx = second.begin()

        try:
            verify_session(first, harness)
            verify_session(second, harness)

            ensure(
                locked_state(
                    first, organization, reference
                ) == ("unclaimed", None),
                "Inspector did not see pending reference",
            )

            expect_real_lock_timeout(
                second,
                lambda: locked_state(
                    second, organization, reference
                ),
            )

            first_tx.commit()

            ensure(
                claim(
                    second, organization, reference, owner
                ),
                "Later authorized-model claim failed",
            )

            second_tx.commit()

        finally:
            if first_tx.is_active:
                first_tx.rollback()

            if second_tx.is_active:
                second_tx.rollback()

    with engine.begin() as conn:
        verify_session(conn, harness)

        ensure(
            locked_state(
                conn, organization, reference
            ) == ("claimed", owner),
            "Later ownership claim not visible",
        )

    print(
        "PASS: Inspector row lock blocks competing owner claim"
    )

    print(
        "PASS: Later claim succeeds after inspector commits"
    )

    print(
        "NOTE: Actual event reconsideration is not implemented"
    )


def scenario_idempotence_and_tenants(engine, harness):
    reference = new_reference()

    organization_a = uuid.uuid4()
    organization_b = uuid.uuid4()

    owner_a = uuid.uuid4()
    owner_b = uuid.uuid4()

    with engine.begin() as conn:
        verify_session(conn, harness)

        ensure(
            reserve(
                conn, organization_a, reference
            ) == reference,
            "Tenant A reservation failed",
        )

        ensure(
            claim(
                conn, organization_a, reference, owner_a
            ),
            "Tenant A claim failed",
        )

        ensure(
            claim(
                conn, organization_a, reference, owner_a
            ) is False,
            "Same-owner replay should be idempotent",
        )

        ensure(
            reserve(
                conn, organization_b, reference
            ) == reference,
            "Tenant B reservation failed",
        )

        ensure(
            claim(
                conn, organization_b, reference, owner_b
            ),
            "Tenant B claim failed",
        )

        ensure(
            locked_state(
                conn, organization_a, reference
            ) == ("claimed", owner_a),
            "Tenant A ownership unexpectedly changed",
        )

        ensure(
            locked_state(
                conn, organization_b, reference
            ) == ("claimed", owner_b),
            "Tenant B ownership unexpectedly changed",
        )

    print(
        "PASS: Same-owner claim replay is idempotent"
    )

    print(
        "PASS: Tenant-qualified registry identities are distinct"
    )

    print(
        "NOTE: This does not test tenant actor authorization"
    )


def test_two_session_reference_contention():
    harness = load_harness()

    ensure(
        harness._isolated_lab_mode(),
        "Exact isolated lab selector required",
    )

    ensure(
        os.environ.get(OPT_IN) == TARGET,
        "Explicit contention-test opt-in required",
    )

    ensure(
        bool(os.environ.get(
            "PAYFLOW_LAB_ATTESTED_START_EPOCH"
        )),
        "Independent administrator attestation required",
    )

    runtime_url, migrator_url = (
        harness.approved_urls()
    )

    ensure(
        runtime_url.username == "payflow_runtime"
        and migrator_url.username == "payflow_migrator"
        and migrator_url.host == "127.0.0.1"
        and migrator_url.port == 55432
        and migrator_url.database == TARGET,
        "Unexpected PostgreSQL target",
    )

    engine = create_engine(
        migrator_url,
        poolclass=NullPool,
        connect_args={"connect_timeout": 5},
    )

    installed = False

    try:
        verify_baseline(engine, harness)

        print(
            "PASS: Original isolated database baseline verified"
        )

        try:
            install_shadow_table(engine, harness)
            installed = True

            scenario_writer_commit(engine, harness)
            scenario_writer_rollback(engine, harness)
            scenario_inspector_first(engine, harness)
            scenario_idempotence_and_tenants(
                engine, harness
            )

        finally:
            try:
                if installed:
                    remove_shadow_table(
                        engine, harness
                    )
            finally:
                # Fail closed on leftover objects or data,
                # including after an experiment exception.
                verify_baseline(engine, harness)

                print(
                    "PASS: Original lab baseline independently restored"
                )

        print(
            "PASS: Two independent PostgreSQL connections "
            "exercised real lock contention"
        )

        print(
            "PASS: Committed shadow table removed"
        )

        print(
            "PASS: No original financial records modified"
        )

        print(
            "CONCURRENCY POC PASSED; "
            "PRODUCTION ENFORCEMENT REMAINS NO-GO"
        )

    finally:
        engine.dispose()
