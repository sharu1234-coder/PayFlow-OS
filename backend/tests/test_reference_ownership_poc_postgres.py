"""Isolated PostgreSQL reference-ownership proof of concept.

SECURITY EXPERIMENT ONLY - NOT PRODUCTION ENFORCEMENT.

All experimental tables, privileges, triggers, function definitions
and synthetic rows exist inside one outer database transaction.

The outer transaction MUST be rolled back.

No existing PayFlow application table, migration, role, or function
is modified by this prototype.

Tests catalog-level runtime privilege projections and registry
enforcement using the migrator role. It does NOT prove real
runtime-session execution, concurrent safety, tenant authorization,
provider settlement, or late-reference reconciliation.

No quarantine worker is activated.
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
OPT_IN = "PAYFLOW_REFERENCE_POC_TEST_DB"

ATTEMPTS = "payflow._reference_poc_attempts"
REGISTRY = "payflow._reference_poc_registry"
FUNCTION = "payflow._reference_poc_enforce()"

pytestmark = pytest.mark.skipif(
    os.environ.get(OPT_IN) != TARGET
    or os.environ.get("PAYFLOW_ISOLATED_TEST_DB") != TARGET,
    reason="Explicit isolated ownership-POC opt-in required",
)


def ensure(condition, message):
    if not condition:
        raise AssertionError(message)


def load_harness():
    path = (
        Path(__file__).resolve().parent
        / "test_webhook_inbox_concurrency_postgres.py"
    )

    spec = importlib.util.spec_from_file_location(
        "ownership_poc_isolated_harness",
        path,
    )

    ensure(
        spec is not None and spec.loader is not None,
        "Required isolated harness missing",
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_clean_baseline(engine, harness):
    with engine.connect() as conn:
        with conn.begin():
            conn.exec_driver_sql(
                "SET TRANSACTION READ ONLY"
            )

            harness.verify_baseline(conn)
            harness.verify_no_other_clients(conn)

            for name in (ATTEMPTS, REGISTRY):
                found = conn.execute(
                    text(
                        "SELECT pg_catalog.to_regclass(:name)"
                    ),
                    {"name": name},
                ).scalar_one()

                ensure(
                    found is None,
                    "Unexpected prototype table exists",
                )

            function = conn.execute(
                text(
                    "SELECT pg_catalog.to_regprocedure(:name)"
                ),
                {"name": FUNCTION},
            ).scalar_one()

            ensure(
                function is None,
                "Unexpected prototype function exists",
            )


def create_shadow_schema(conn):
    # DDL is never committed. The tables are NOT the
    # application's actual payment_attempts table.

    conn.exec_driver_sql("""
        CREATE TABLE payflow._reference_poc_attempts (
            id UUID PRIMARY KEY,
            organization_id UUID NOT NULL,
            provider_code TEXT NOT NULL
                CHECK (provider_code = 'sandbox_sim'),
            provider_payment_id TEXT NULL
                CHECK (
                    provider_payment_id IS NULL
                    OR provider_payment_id ~
                        '^sim_pay_[0-9a-f]{32}$'
                ),
            UNIQUE (organization_id, id),
            UNIQUE (
                organization_id,
                provider_code,
                provider_payment_id
            )
        )
    """)

    conn.exec_driver_sql("""
        CREATE TABLE payflow._reference_poc_registry (
            organization_id UUID NOT NULL,
            provider_code TEXT NOT NULL,
            provider_payment_id TEXT NOT NULL,
            owner_attempt_id UUID NOT NULL,
            claim_state TEXT NOT NULL
                CHECK (
                    claim_state IN ('claimed', 'retired')
                ),
            PRIMARY KEY (
                organization_id,
                provider_code,
                provider_payment_id
            ),
            FOREIGN KEY (
                organization_id,
                owner_attempt_id
            )
            REFERENCES payflow._reference_poc_attempts (
                organization_id,
                id
            )
            ON DELETE RESTRICT
        )
    """)

    conn.exec_driver_sql("""
        CREATE FUNCTION payflow._reference_poc_enforce()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY INVOKER
        SET search_path = pg_catalog, pg_temp
        AS $poc$
        BEGIN
            IF TG_OP = 'UPDATE' THEN

                IF NEW.organization_id
                    IS DISTINCT FROM OLD.organization_id
                   OR NEW.provider_code
                    IS DISTINCT FROM OLD.provider_code
                   OR NEW.id IS DISTINCT FROM OLD.id
                THEN
                    RAISE EXCEPTION
                        'POC payment identity is immutable';
                END IF;

                IF NEW.provider_payment_id
                    IS NOT DISTINCT FROM OLD.provider_payment_id
                THEN
                    RETURN NULL;
                END IF;

                IF OLD.provider_payment_id IS NOT NULL THEN

                    UPDATE payflow._reference_poc_registry
                    SET claim_state = 'retired'
                    WHERE organization_id = OLD.organization_id
                      AND provider_code = OLD.provider_code
                      AND provider_payment_id =
                          OLD.provider_payment_id
                      AND owner_attempt_id = OLD.id
                      AND claim_state = 'claimed';

                    IF NOT FOUND THEN
                        RAISE EXCEPTION
                            'POC previous ownership inconsistent';
                    END IF;

                END IF;
            END IF;

            IF NEW.provider_payment_id IS NOT NULL THEN

                INSERT INTO payflow._reference_poc_registry (
                    organization_id,
                    provider_code,
                    provider_payment_id,
                    owner_attempt_id,
                    claim_state
                )
                VALUES (
                    NEW.organization_id,
                    NEW.provider_code,
                    NEW.provider_payment_id,
                    NEW.id,
                    'claimed'
                )
                ON CONFLICT DO NOTHING;

                IF NOT FOUND THEN
                    RAISE EXCEPTION
                        'POC reference already claimed or retired';
                END IF;

            END IF;

            RETURN NULL;
        END
        $poc$
    """)

    conn.exec_driver_sql("""
        CREATE TRIGGER reference_poc_enforce_trigger
        AFTER INSERT OR UPDATE
        ON payflow._reference_poc_attempts
        FOR EACH ROW
        EXECUTE FUNCTION payflow._reference_poc_enforce()
    """)


def has_column(conn, column, privilege):
    return conn.execute(
        text("""
            SELECT pg_catalog.has_column_privilege(
                'payflow_runtime',
                'payflow._reference_poc_attempts',
                :column,
                :privilege
            )
        """),
        {
            "column": column,
            "privilege": privilege,
        },
    ).scalar_one()


def has_table(conn, relation, privilege):
    return conn.execute(
        text("""
            SELECT pg_catalog.has_table_privilege(
                'payflow_runtime',
                :relation,
                :privilege
            )
        """),
        {
            "relation": relation,
            "privilege": privilege,
        },
    ).scalar_one()


def demonstrate_privilege_boundary(conn):
    # ALL grants and revocations target experimental tables
    # only. The outer transaction rolls them back.

    conn.exec_driver_sql("""
        REVOKE ALL PRIVILEGES
        ON TABLE
            payflow._reference_poc_attempts,
            payflow._reference_poc_registry
        FROM PUBLIC, payflow_runtime
    """)

    # Model the old broad grant and prove that it covers
    # the reference column.
    conn.exec_driver_sql("""
        GRANT SELECT, INSERT
        ON TABLE payflow._reference_poc_attempts
        TO payflow_runtime
    """)

    conn.exec_driver_sql("""
        GRANT UPDATE (provider_payment_id)
        ON TABLE payflow._reference_poc_attempts
        TO payflow_runtime
    """)

    ensure(
        has_column(
            conn, "provider_payment_id", "INSERT"
        ) is True,
        "Broad INSERT did not expose reference column",
    )

    ensure(
        has_column(
            conn, "provider_payment_id", "UPDATE"
        ) is True,
        "Expected reference UPDATE grant missing",
    )

    # Replace the trial grants with a restrictive,
    # column-specific privilege model.
    conn.exec_driver_sql("""
        REVOKE ALL PRIVILEGES
        ON TABLE payflow._reference_poc_attempts
        FROM payflow_runtime
    """)

    conn.exec_driver_sql("""
        GRANT SELECT
        ON TABLE payflow._reference_poc_attempts
        TO payflow_runtime
    """)

    conn.exec_driver_sql("""
        GRANT INSERT (
            id,
            organization_id,
            provider_code
        )
        ON TABLE payflow._reference_poc_attempts
        TO payflow_runtime
    """)

    ensure(
        has_column(conn, "id", "INSERT") is True,
        "Legitimate identifier INSERT grant missing",
    )

    ensure(
        has_column(
            conn, "provider_payment_id", "INSERT"
        ) is False,
        "Reference INSERT must be restricted",
    )

    ensure(
        has_column(
            conn, "provider_payment_id", "UPDATE"
        ) is False,
        "Reference UPDATE must be restricted",
    )

    ensure(
        has_table(conn, ATTEMPTS, "INSERT") is False,
        "Unexpected unrestricted table INSERT",
    )

    ensure(
        has_table(conn, REGISTRY, "INSERT") is False,
        "Runtime unexpectedly owns registry INSERT",
    )

    ensure(
        has_table(conn, ATTEMPTS, "TRIGGER") is False,
        "Runtime unexpectedly has TRIGGER privilege",
    )

    print(
        "PASS: Broad trial INSERT exposes reference column"
    )

    print(
        "PASS: Restricted trial ACL removes reference INSERT"
    )

    print(
        "PASS: Restricted trial ACL removes reference UPDATE"
    )

    print(
        "PASS: Runtime has no direct registry INSERT privilege"
    )

    print(
        "NOTE: Real runtime-session SQL is not tested here"
    )

    print(
        "NOTE: Existing explicit-NULL ORM insertion requires"
        " a compatible reviewed interface"
    )


def insert_attempt(conn, org, attempt, reference=None):
    conn.execute(
        text("""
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
        """),
        {
            "id": attempt,
            "org": org,
            "reference": reference,
        },
    )


def set_reference(conn, org, attempt, reference):
    changed = conn.execute(
        text("""
            UPDATE payflow._reference_poc_attempts
            SET provider_payment_id = :reference
            WHERE organization_id = :org
              AND id = :id
            RETURNING id
        """),
        {
            "org": org,
            "id": attempt,
            "reference": reference,
        },
    ).scalar_one()

    ensure(
        changed == attempt,
        "Unexpected synthetic attempt modified",
    )


def registry_state(conn, org, reference):
    return conn.execute(
        text("""
            SELECT claim_state, owner_attempt_id
            FROM payflow._reference_poc_registry
            WHERE organization_id = :org
              AND provider_code = 'sandbox_sim'
              AND provider_payment_id = :reference
        """),
        {
            "org": org,
            "reference": reference,
        },
    ).one_or_none()


def demonstrate_ownership(conn):
    org_a = uuid.uuid4()
    org_b = uuid.uuid4()

    attempt_a = uuid.uuid4()
    attempt_b = uuid.uuid4()
    attempt_c = uuid.uuid4()
    attempt_d = uuid.uuid4()

    ref_old = "sim_pay_" + uuid.uuid4().hex
    ref_insert = "sim_pay_" + uuid.uuid4().hex
    ref_before_replacement = "sim_pay_" + uuid.uuid4().hex
    ref_after_replacement = "sim_pay_" + uuid.uuid4().hex

    insert_attempt(conn, org_a, attempt_a)
    insert_attempt(conn, org_a, attempt_b)
    insert_attempt(conn, org_b, attempt_c)

    # A direct SQL UPDATE must participate in the
    # registry trigger, even without an advisory lock.
    set_reference(
        conn, org_a, attempt_a, ref_old
    )

    ensure(
        registry_state(conn, org_a, ref_old)
        == ("claimed", attempt_a),
        "Direct reference UPDATE did not create ownership",
    )

    # Clearing a reference retires its prior ownership.
    set_reference(conn, org_a, attempt_a, None)

    ensure(
        registry_state(conn, org_a, ref_old)
        == ("retired", attempt_a),
        "Reference retirement was not preserved",
    )

    # A different attempt must not reuse a retired
    # reference even though the original attempt is NULL.
    with pytest.raises(
        DBAPIError,
        match="reference already claimed or retired",
    ):
        with conn.begin_nested():
            set_reference(
                conn, org_a, attempt_b, ref_old
            )

    ensure(
        registry_state(conn, org_a, ref_old)
        == ("retired", attempt_a),
        "Rejected reuse changed prior ownership",
    )

    print(
        "PASS: Retired reference cannot be silently reused"
    )

    # Direct SQL INSERT with an already populated reference
    # must also register the ownership.
    insert_attempt(
        conn,
        org_a,
        attempt_d,
        ref_insert,
    )

    ensure(
        registry_state(conn, org_a, ref_insert)
        == ("claimed", attempt_d),
        "Direct reference INSERT bypassed registry",
    )

    print(
        "PASS: Direct reference INSERT invokes registry trigger"
    )

    # Reference replacement retires the old identity.
    set_reference(
        conn,
        org_a,
        attempt_b,
        ref_before_replacement,
    )

    set_reference(
        conn,
        org_a,
        attempt_b,
        ref_after_replacement,
    )

    ensure(
        registry_state(
            conn, org_a, ref_before_replacement
        ) == ("retired", attempt_b),
        "Replaced reference history not preserved",
    )

    ensure(
        registry_state(
            conn, org_a, ref_after_replacement
        ) == ("claimed", attempt_b),
        "Replacement reference ownership missing",
    )

    print(
        "PASS: Reference replacement preserves retirement"
    )

    # The same provider reference in another tenant
    # must remain a separate registry identity.
    set_reference(conn, org_b, attempt_c, ref_old)

    ensure(
        registry_state(conn, org_b, ref_old)
        == ("claimed", attempt_c),
        "Independent tenant identity was rejected",
    )

    ensure(
        registry_state(conn, org_a, ref_old)
        == ("retired", attempt_a),
        "Cross-tenant operation changed original ownership",
    )

    print(
        "PASS: Reference identities isolated by tenant"
    )


def test_transactional_reference_ownership_prototype():
    harness = load_harness()

    ensure(
        harness._isolated_lab_mode(),
        "Exact isolated lab opt-in required",
    )

    ensure(
        bool(os.environ.get(
            "PAYFLOW_LAB_ATTESTED_START_EPOCH"
        )),
        "Independent administrator attestation required",
    )

    runtime_url, migrator_url = harness.approved_urls()

    for url, username in (
        (runtime_url, "payflow_runtime"),
        (migrator_url, "payflow_migrator"),
    ):
        ensure(
            url.host == "127.0.0.1"
            and url.port == 55432
            and url.database == TARGET
            and url.username == username,
            "Unexpected PostgreSQL server or role",
        )

    migrator = create_engine(
        migrator_url,
        poolclass=NullPool,
        connect_args={"connect_timeout": 5},
    )

    try:
        check_clean_baseline(migrator, harness)

        print(
            "PASS: Original isolated PostgreSQL baseline"
        )

        try:
            with migrator.connect() as conn:
                transaction = conn.begin()

                try:
                    harness.verify_identity(
                        conn, "payflow_migrator"
                    )

                    conn.exec_driver_sql(
                        "SET LOCAL statement_timeout = '10s'"
                    )

                    allowed = conn.execute(
                        text("""
                            SELECT pg_catalog.has_schema_privilege(
                                current_user,
                                'payflow',
                                'CREATE'
                            )
                        """)
                    ).scalar_one()

                    ensure(
                        allowed is True,
                        "Migrator cannot create trial objects;"
                        " do not change permissions automatically",
                    )

                    create_shadow_schema(conn)

                    print(
                        "PASS: Transactional shadow registry"
                        " and trigger created"
                    )

                    demonstrate_privilege_boundary(conn)
                    demonstrate_ownership(conn)

                    print(
                        "PASS: Prototype registry and trigger scenarios"
                    )

                finally:
                    # Never commit trial schema, roles, grants,
                    # trigger, function or synthetic attempts.
                    transaction.rollback()

        finally:
            # Verify independently, even after a failed
            # experiment, that rollback restored baseline.
            check_clean_baseline(migrator, harness)

        print(
            "PASS: Independent post-rollback baseline"
        )

        print(
            "PASS: No prototype tables or functions remain"
        )

        print(
            "PASS: No persistent trial grants or triggers"
        )

        print(
            "PASS: Existing PayFlow tables unchanged"
        )

        print(
            "PASS: Quarantine worker not activated"
        )

        print(
            "REFERENCE OWNERSHIP POC VERIFIED;"
            " PRODUCTION ENFORCEMENT STILL NO-GO"
        )

    finally:
        migrator.dispose()
