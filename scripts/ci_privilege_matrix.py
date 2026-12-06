"""Measure and assert the three identities' privilege boundaries.

Phase 7G.8. Runs after migrations, in CI, against the disposable
CI database. Exits non-zero if any boundary differs from the
reviewed design, and writes the full measurement as a JSON
artifact so a run's privilege state is reviewable afterwards
rather than only asserted.

Everything is measured with `has_table_privilege`,
`has_column_privilege`, `has_schema_privilege` and
`has_database_privilege`, which account for direct grants, grants
to PUBLIC and grants reachable through role membership. Column
grants live in `pg_attribute.attacl`, so reading a table's
`relacl` would be misleading, and this script never does.

The expected column lists are imported from the migrations
themselves, not restated here. A migration and its verification
drifting apart is exactly the failure this is meant to catch, so
there is only one copy of the truth.

Usage:
    ci_privilege_matrix.py OUTPUT.json
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import sys

import psycopg


REPOSITORY = pathlib.Path(__file__).resolve().parents[1]
VERSIONS = REPOSITORY / "backend" / "alembic" / "versions"

PROTECTED_PORT = 5432

SCHEMA = "payflow"

MIGRATOR = "payflow_migrator"
RUNTIME = "payflow_runtime"
VERIFIER = "payflow_webhook_verifier"
INGESTOR = "payflow_webhook_ingestor"

CREDENTIALS = f"{SCHEMA}.provider_webhook_credentials"
ENDPOINTS = f"{SCHEMA}.provider_webhook_endpoints"
CHECKOUTS = f"{SCHEMA}.checkout_sessions"

REFUNDS = f"{SCHEMA}.payment_refunds"
# Phase 7G.18, gap G29. The refund rate limiter's counters.
REFUND_THROTTLE = f"{SCHEMA}.request_throttle_attempts"
INBOX = f"{SCHEMA}.provider_event_inbox"
ATTEMPTS = f"{SCHEMA}.payment_attempts"
AUDIT = f"{SCHEMA}.audit_events"
THROTTLE = f"{SCHEMA}.source_throttle_attempts"
AUDIT_TRAIL = f"{SCHEMA}.payment_audit_events"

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

# What the merchant identity may change on a payment attempt.
#
# Until Phase 7G.15 this was {"status", "provider_payment_id"},
# and it was pinned here as the open gap Phase 7G.7 recorded as
# G16: the database permitted the merchant identity to write and
# rewrite a provider reference even though the application path
# refused. Migration b8f3d41c7a29 revoked the reference column,
# so the detector is inverted -- a future edit that restored the
# write fails this gate rather than being mirrored by it.
# Phase 7G.17 added the second member. `refunded_minor_units`
# is the stored running total that makes over-refunding a
# constraint violation rather than a race; the runtime has to be
# able to move it. Still an EXACT set, so a third column fails
# here -- which is what happened when this grant first landed,
# and is the gate working.
# Phase 7G.23 added the third. `pending_reconciliation_count` is
# the durable count of this attempt's refund reservations stuck
# at `requires_reconciliation` -- incremented and decremented by
# the same service that already moves `refunded_minor_units`, so
# the runtime needs the same write access to it.
RUNTIME_ATTEMPT_UPDATE = frozenset({
    "status",
    "refunded_minor_units",
    "pending_reconciliation_count",
})

# Phase 7G.16. The exact columns the runtime may change on a
# checkout session. `expires_at` is deliberately absent: a
# session whose life could be extended would make its own
# expiry meaningless, and re-opening a closed window is not
# an application operation -- the merchant creates a new
# session, which is cheap and visibly a new object.
#: Phase 7G.17. How a refund resolved, and nothing else.
#:
#: `provider_refund_id` is deliberately absent. Phase 7G.15
#: established that no identity holds UPDATE on a provider
#: reference; a refund reference is held to the same rule, which
#: is why a refund row is written after the provider call with
#: the reference already in it.
#: Exactly the columns the refund limiter may read and append.
#:
#: Exact sets, not "at least": a limiter whose counters the
#: runtime could UPDATE would be a limiter the runtime could
#: edit down, and one it could DELETE would be a limiter a
#: caller could reset after filling it.
RUNTIME_REFUND_THROTTLE_SELECT = frozenset({
    "organization_id",
    "scope",
    "subject",
    "occurred_at",
})

RUNTIME_REFUND_THROTTLE_INSERT = frozenset({
    "organization_id",
    "scope",
    "subject",
})

RUNTIME_REFUND_UPDATE = frozenset({
    "status",
    "completed_at",
    "failure_code",
})

#: The seventeen columns `app/services/refunds.py` emits. All of
#: them: a refund the provider has already resolved must arrive
#: complete, because the completion CHECK is evaluated per
#: statement.
RUNTIME_REFUND_INSERT = frozenset({
    "id",
    "organization_id",
    "attempt_id",
    "order_id",
    "amount_minor_units",
    "currency",
    "status",
    "provider_code",
    "provider_refund_id",
    "idempotency_key",
    "reason",
    "requested_via",
    "requested_by_user_id",
    "requested_by_key_identifier",
    "created_at",
    "completed_at",
    "failure_code",
})

RUNTIME_CHECKOUT_UPDATE = frozenset({
    "status",
    "completed_at",
    "attempt_id",
})

RUNTIME_CHECKOUT_INSERT = frozenset({
    "id",
    "organization_id",
    "order_id",
    "session_token_sha256",
    "status",
    "created_at",
    "expires_at",
    "created_via",
    "created_by_user_id",
    "created_by_key_identifier",
    "return_url",
    # Phase 7G.19. Insertable so a creation can record the key
    # that made it; see RUNTIME_CHECKOUT_NO_UPDATE below for why
    # they are deliberately not updatable.
    "idempotency_key",
    "idempotency_fingerprint",
})

# Phase 7G.19. The two idempotency columns the runtime may write
# once and never change. A key that could be edited afterwards
# would let a caller re-point another request's key at their own
# session, which is the whole property the partial unique index
# exists to provide.
RUNTIME_CHECKOUT_IDEMPOTENCY = frozenset({
    "idempotency_key",
    "idempotency_fingerprint",
})

# Exactly the columns the merchant identity may name in an
# INSERT on payment_attempts. A table-level grant would make a
# column added later insertable by default; this list makes it a
# decision. Read from the migration so the two cannot drift.
REGISTRY = f"{SCHEMA}.payment_reference_registry"
ACCOUNTS = f"{SCHEMA}.provider_accounts"

failures: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    mark = "PASS" if ok else "FAIL"
    print(f"[{mark}] {label}{': ' + detail if detail else ''}")

    if not ok:
        failures.append(label)


def load_migration(filename: str):
    path = VERSIONS / filename

    spec = importlib.util.spec_from_file_location(
        f"ci_matrix_{path.stem}", path
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


verifier_migration = load_migration(
    "f1a9d4e82c73_webhook_verifier_privileges.py"
)

ingestor_migration = load_migration(
    "b2d5c81f4a37_webhook_ingestor_privileges.py"
)

throttle_migration = load_migration(
    "a6d1f94c73b2_login_throttle_store.py"
)

audit_trail_migration = load_migration(
    "c8b4e27a91d6_payment_audit_trail.py"
)

webhook_audit_migration = load_migration(
    "d9e2a73c48f1_webhook_audit_insert.py"
)

tenant_rls_migration = load_migration(
    "e5b31d7a90c4_tenant_row_level_security.py"
)

tenant_rls_stage_two = load_migration(
    "f2c7a419e8d3_tenant_rls_stage_two.py"
)

credential_envelope_migration = load_migration(
    "a4e7c92f1b58_credential_envelope_encryption.py"
)

reference_ownership_migration = load_migration(
    "b8f3d41c7a29_payment_reference_ownership.py"
)

# The protected set is the union of both rollout stages, read
# from the migrations rather than restated here, so a stage that
# narrowed its own list fails this gate instead of being
# mirrored by it.
PROTECTED_TABLES = tuple(
    sorted(
        set(tenant_rls_migration.RLS_TABLES)
        | set(tenant_rls_stage_two.RLS_TABLES)
        # Stage three: the ownership registry and the provider
        # activation table, both tenant-owned.
        | {
            reference_ownership_migration.REGISTRY_TABLE,
            reference_ownership_migration.ACCOUNTS_TABLE,
        }
    )
)

# Stage one deferred three tables and stage two covers exactly
# those three, so nothing is deferred any more. Computed, so that
# a future stage that deferred something again is reported rather
# than hidden.
DEFERRED_TABLES = tuple(
    sorted(
        set(tenant_rls_migration.DEFERRED_TABLES)
        - set(tenant_rls_stage_two.RLS_TABLES)
    )
)


def literal_tuple(relative_path: str, name: str) -> tuple:
    """Read one module-level tuple literal without importing it.

    This gate loads migration modules, which import only Alembic,
    but it must not import application service modules: those pull
    in the settings object, a database engine and the metrics
    registry, and a privilege gate that cannot run without
    application configuration is a gate that gets skipped. Parsing
    the literal keeps the cross-check without the dependency.
    """

    source = (REPOSITORY / relative_path).read_text(
        encoding="utf-8-sig"
    )

    tree = ast.parse(source)

    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue

        targets = [
            target.id
            for target in node.targets
            if isinstance(target, ast.Name)
        ]

        if name in targets:
            return tuple(ast.literal_eval(node.value))

    raise AssertionError(
        f"{name} is not a module-level literal in {relative_path}"
    )


SERVICE_INGESTOR_COLUMNS = literal_tuple(
    "backend/app/services/payment_audit.py",
    "INGESTOR_INSERT_COLUMNS",
)

# Phase 7G.5B's audit read surface. Restated here, independently
# of the migration module, so that widening the audit grant fails
# this gate even if the migration and its own tests were changed
# together. This is the boundary Phase 7G.10 was forbidden to
# touch while fixing the login outage.
AUDIT_READABLE = frozenset({"id", "created_at"})


def columns_with(conn, *, role, table, privilege):
    rows = conn.execute(
        """
        SELECT a.attname
        FROM pg_attribute a
        WHERE a.attrelid = CAST(%s AS regclass)
          AND a.attnum > 0
          AND NOT a.attisdropped
          AND has_column_privilege(%s, %s, a.attname, %s)
        ORDER BY a.attname
        """,
        (table, role, table, privilege),
    ).fetchall()

    return frozenset(row[0] for row in rows)


def table_privileges(conn, *, role, table):
    return {
        privilege: bool(
            conn.execute(
                "SELECT has_table_privilege(%s, %s, %s)",
                (role, table, privilege),
            ).fetchone()[0]
        )
        for privilege in TABLE_PRIVILEGES
    }


def reachable_tables(conn, role):
    """Every table the role can touch, by table OR column grant.

    A role holding only column privileges has no table privilege
    at all, so a table-privilege sweep alone would report it as
    reaching nothing. Both are checked.
    """

    rows = conn.execute(
        """
        SELECT c.relname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = %s
          AND c.relkind IN ('r', 'p', 'v', 'm')
          AND (
              has_table_privilege(
                  %s, c.oid,
                  'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, '
                  'REFERENCES, TRIGGER'
              )
              OR EXISTS (
                  SELECT 1 FROM pg_attribute a
                  WHERE a.attrelid = c.oid
                    AND a.attnum > 0
                    AND NOT a.attisdropped
                    AND has_column_privilege(
                        %s, c.oid, a.attname,
                        'SELECT, INSERT, UPDATE, REFERENCES'
                    )
              )
          )
        ORDER BY c.relname
        """,
        (SCHEMA, role, role),
    ).fetchall()

    return [row[0] for row in rows]


def snapshot(conn, role):
    tables = {}

    for name in reachable_tables(conn, role):
        qualified = f"{SCHEMA}.{name}"

        tables[name] = {
            "table_level": {
                privilege: held
                for privilege, held in table_privileges(
                    conn, role=role, table=qualified
                ).items()
                if held
            },
            "columns": {
                privilege: sorted(
                    columns_with(
                        conn,
                        role=role,
                        table=qualified,
                        privilege=privilege,
                    )
                )
                for privilege in COLUMN_PRIVILEGES
                if columns_with(
                    conn,
                    role=role,
                    table=qualified,
                    privilege=privilege,
                )
            },
        }

    functions = [
        row[0]
        for row in conn.execute(
            """
            SELECT n.nspname || '.' || p.proname
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname NOT IN
                  ('pg_catalog', 'information_schema')
              AND has_function_privilege(%s, p.oid, 'EXECUTE')
            ORDER BY 1
            """,
            (role,),
        ).fetchall()
    ]

    sequences = [
        row[0]
        for row in conn.execute(
            """
            SELECT n.nspname || '.' || c.relname
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind = 'S'
              AND (has_sequence_privilege(%s, c.oid, 'USAGE')
                OR has_sequence_privilege(%s, c.oid, 'SELECT')
                OR has_sequence_privilege(%s, c.oid, 'UPDATE'))
            ORDER BY 1
            """,
            (role, role, role),
        ).fetchall()
    ]

    return {
        "tables": tables,
        "functions": functions,
        "sequences": sequences,
        "database": {
            privilege: bool(
                conn.execute(
                    "SELECT has_database_privilege("
                    "%s, current_database(), %s)",
                    (role, privilege),
                ).fetchone()[0]
            )
            for privilege in ("CONNECT", "CREATE", "TEMPORARY")
        },
        "schema_payflow": {
            privilege: bool(
                conn.execute(
                    "SELECT has_schema_privilege(%s, %s, %s)",
                    (role, SCHEMA, privilege),
                ).fetchone()[0]
            )
            for privilege in ("USAGE", "CREATE")
        },
    }


def assert_verifier(conn, measured) -> None:
    # The effective grant, across both migrations that touch this
    # table. f1a9d4e82c73 granted the fourteen legacy columns and
    # a4e7c92f1b58 added the six envelope columns, so PostgreSQL
    # holds the union and the union is what must be compared.
    #
    # a4e7c92f1b58 asserts the fourteen as a precondition before
    # it grants anything, so the two halves cannot drift apart
    # without one of them refusing to apply. That assertion is
    # repeated here against the migration constants, because a
    # precondition only runs when a migration runs and this gate
    # runs on every deploy.
    check(
        "the envelope migration expects the legacy grant it "
        "extends",
        frozenset(
            credential_envelope_migration
            .EXISTING_VERIFIER_SELECT
        )
        == frozenset(
            verifier_migration.CREDENTIAL_SELECT_COLUMNS
        ),
    )

    credential_columns = frozenset(
        verifier_migration.CREDENTIAL_SELECT_COLUMNS
    ) | frozenset(
        credential_envelope_migration.ENVELOPE_COLUMNS
    )
    endpoint_columns = frozenset(
        verifier_migration.ENDPOINT_SELECT_COLUMNS
    )

    check(
        "verifier reads exactly the migration's credential "
        "columns",
        columns_with(
            conn,
            role=VERIFIER,
            table=CREDENTIALS,
            privilege="SELECT",
        )
        == credential_columns,
    )

    check(
        "verifier reads exactly the migration's endpoint columns",
        columns_with(
            conn,
            role=VERIFIER,
            table=ENDPOINTS,
            privilege="SELECT",
        )
        == endpoint_columns,
    )

    for withheld in verifier_migration.WITHHELD_CREDENTIAL_COLUMNS:
        check(
            f"verifier cannot read {withheld}",
            withheld
            not in columns_with(
                conn,
                role=VERIFIER,
                table=CREDENTIALS,
                privilege="SELECT",
            ),
        )

    for table in (CREDENTIALS, ENDPOINTS):
        for privilege in ("INSERT", "UPDATE", "REFERENCES"):
            check(
                f"verifier cannot {privilege.lower()} "
                f"{table.split('.')[-1]}",
                columns_with(
                    conn,
                    role=VERIFIER,
                    table=table,
                    privilege=privilege,
                )
                == frozenset(),
            )

    check(
        "verifier reaches exactly the two credential tables",
        set(measured[VERIFIER]["tables"]) == {
            "provider_webhook_credentials",
            "provider_webhook_endpoints",
        },
        str(sorted(measured[VERIFIER]["tables"])),
    )

    check(
        "verifier holds nothing on the inbox",
        columns_with(
            conn, role=VERIFIER, table=INBOX, privilege="SELECT"
        )
        == frozenset(),
    )


def assert_credential_envelope(conn, measured) -> None:
    """The envelope-encryption boundary. Phase 7G.14.

    Three claims, each measured against the live catalog rather
    than read from a migration:

    1. the six columns exist and the seven CHECK constraints
       that make a half-migrated row unstorable are present
    2. the merchant and ingest identities still hold NOTHING on
       the provider signing secret table -- the gate this table
       has always had, which a phase that adds columns to it
       could easily have widened
    3. no identity can both read and write a credential, because
       a verifier that could write could mint one
    """

    module = credential_envelope_migration

    present = {
        row[0]
        for row in conn.execute(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = %s AND table_name = %s
            """,
            (SCHEMA, module.TABLE),
        )
    }

    missing = sorted(set(module.ENVELOPE_COLUMNS) - present)

    check(
        "the six envelope columns exist",
        not missing,
        f"missing={missing}" if missing else "",
    )

    constraints = {
        row[0]
        for row in conn.execute(
            """
            SELECT c.conname
            FROM pg_constraint c
            JOIN pg_class t ON t.oid = c.conrelid
            JOIN pg_namespace n ON n.oid = t.relnamespace
            WHERE n.nspname = %s AND t.relname = %s
              AND c.contype = 'c'
            """,
            (SCHEMA, module.TABLE),
        )
    }

    absent_checks = [
        name
        for name in module.check_names()
        if f"ck_{module.TABLE}_{name}" not in constraints
    ]

    check(
        "every envelope CHECK constraint exists",
        not absent_checks,
        f"missing={absent_checks}" if absent_checks else "",
    )

    # The shape constraint specifically, because it is the one
    # that makes "which half of this row is authoritative?" an
    # unaskable question.
    check(
        "the envelope shape constraint exists",
        f"ck_{module.TABLE}_envelope_shape_complete"
        in constraints,
    )

    for role in (RUNTIME, INGESTOR):
        column_level = conn.execute(
            """
            SELECT count(*)
            FROM information_schema.column_privileges
            WHERE table_schema = %s AND table_name = %s
              AND grantee = %s
            """,
            (SCHEMA, module.TABLE, role),
        ).fetchone()[0]

        table_level = conn.execute(
            """
            SELECT count(*)
            FROM information_schema.table_privileges
            WHERE table_schema = %s AND table_name = %s
              AND grantee = %s
            """,
            (SCHEMA, module.TABLE, role),
        ).fetchone()[0]

        check(
            f"{role} holds nothing on the signing secret table",
            column_level == 0 and table_level == 0,
            f"column={column_level} table={table_level}",
        )

    writes = {
        (row[0], row[1])
        for row in conn.execute(
            """
            SELECT privilege_type, column_name
            FROM information_schema.column_privileges
            WHERE table_schema = %s AND table_name = %s
              AND grantee = %s
              AND privilege_type <> 'SELECT'
            """,
            (SCHEMA, module.TABLE, VERIFIER),
        )
    }

    check(
        "the verifier cannot write a credential",
        not writes,
        str(sorted(writes)) if writes else "",
    )

    # The one grant this migration makes, stated as a count so a
    # future widening is a number that changed.
    envelope_select = {
        row[0]
        for row in conn.execute(
            """
            SELECT column_name
            FROM information_schema.column_privileges
            WHERE table_schema = %s AND table_name = %s
              AND grantee = %s AND privilege_type = 'SELECT'
              AND column_name = ANY(%s)
            """,
            (
                SCHEMA,
                module.TABLE,
                VERIFIER,
                list(module.ENVELOPE_COLUMNS),
            ),
        )
    }

    check(
        "the verifier reads all six envelope columns and only "
        "those six were added",
        envelope_select == set(module.ENVELOPE_COLUMNS),
        f"{len(envelope_select)} of 6",
    )


def assert_ingestor(conn, measured) -> None:
    select_columns = frozenset(
        ingestor_migration.INBOX_SELECT_COLUMNS
    )
    insert_columns = frozenset(
        ingestor_migration.INBOX_INSERT_COLUMNS
    )

    check(
        "ingestor reads exactly the migration's eight columns",
        columns_with(
            conn, role=INGESTOR, table=INBOX, privilege="SELECT"
        )
        == select_columns
        and len(select_columns) == 8,
    )

    check(
        "ingestor writes exactly the migration's ten columns",
        columns_with(
            conn, role=INGESTOR, table=INBOX, privilege="INSERT"
        )
        == insert_columns
        and len(insert_columns) == 10,
    )

    for withheld in ingestor_migration.WITHHELD_SELECT_COLUMNS:
        check(
            f"ingestor cannot read {withheld}",
            withheld
            not in columns_with(
                conn,
                role=INGESTOR,
                table=INBOX,
                privilege="SELECT",
            ),
        )

    for withheld in ingestor_migration.WITHHELD_INSERT_COLUMNS:
        check(
            f"ingestor cannot write {withheld}",
            withheld
            not in columns_with(
                conn,
                role=INGESTOR,
                table=INBOX,
                privilege="INSERT",
            ),
        )

    check(
        "ingestor holds no table-level privilege at all",
        not any(
            table_privileges(
                conn, role=INGESTOR, table=INBOX
            ).values()
        ),
    )

    # Phase 7G.12 added the second table. The assertion is an
    # exact list rather than a membership test, so a third table
    # appearing here is a failure and not a silent widening.
    check(
        "ingestor reaches exactly the inbox and the payment "
        "audit trail, and nothing else",
        sorted(measured[INGESTOR]["tables"]) == [
            "payment_audit_events",
            "provider_event_inbox",
        ],
        str(sorted(measured[INGESTOR]["tables"])),
    )

    check(
        "the Phase 7G.6E inbox boundary did not move when the "
        "audit grant was added: still 8 readable, 10 writable",
        len(
            columns_with(
                conn,
                role=INGESTOR,
                table=INBOX,
                privilege="SELECT",
            )
        )
        == 8
        and len(
            columns_with(
                conn,
                role=INGESTOR,
                table=INBOX,
                privilege="INSERT",
            )
        )
        == 10,
    )

    check(
        "ingestor cannot reach the sealed credentials",
        columns_with(
            conn,
            role=INGESTOR,
            table=CREDENTIALS,
            privilege="SELECT",
        )
        == frozenset(),
    )


def assert_runtime(conn, measured) -> None:
    check(
        "runtime holds nothing on the sealed credentials",
        all(
            columns_with(
                conn,
                role=RUNTIME,
                table=CREDENTIALS,
                privilege=privilege,
            )
            == frozenset()
            for privilege in COLUMN_PRIVILEGES
        )
        and not any(
            table_privileges(
                conn, role=RUNTIME, table=CREDENTIALS
            ).values()
        ),
    )

    widened = {
        name: sorted(
            privilege
            for privilege, held in entry["table_level"].items()
            if privilege in ("DELETE", "TRUNCATE", "TRIGGER")
            and held
        )
        for name, entry in measured[RUNTIME]["tables"].items()
    }

    offenders = {
        name: held for name, held in widened.items() if held
    }

    check(
        "runtime holds no DELETE, TRUNCATE or TRIGGER anywhere",
        not offenders,
        str(offenders),
    )

    check(
        "runtime cannot modify recorded audit events",
        not any(
            table_privileges(
                conn,
                role=RUNTIME,
                table=f"{SCHEMA}.audit_events",
            )[privilege]
            for privilege in ("UPDATE", "DELETE", "TRUNCATE")
        ),
    )

    # The inverted detector. Phase 7G.7 G16 recorded that this
    # set contained provider_payment_id; it must not again.
    measured_update = columns_with(
        conn,
        role=RUNTIME,
        table=ATTEMPTS,
        privilege="UPDATE",
    )

    check(
        "runtime's payment_attempts UPDATE is exactly "
        "{status, refunded_minor_units, "
        "pending_reconciliation_count} (7G.7 G16 closed)",
        measured_update == RUNTIME_ATTEMPT_UPDATE,
        str(sorted(measured_update)),
    )

    check(
        "no identity can rewrite a provider reference",
        not any(
            "provider_payment_id"
            in columns_with(
                conn,
                role=role,
                table=ATTEMPTS,
                privilege="UPDATE",
            )
            for role in (RUNTIME, VERIFIER, INGESTOR)
        ),
    )

    check(
        "runtime cannot create anything",
        not measured[RUNTIME]["database"]["CREATE"]
        and not measured[RUNTIME]["database"]["TEMPORARY"]
        and not measured[RUNTIME]["schema_payflow"]["CREATE"],
    )


def assert_reference_ownership(conn, measured) -> None:
    """The boundary Phase 7G.15 moved into the database.

    Four design documents specified an application service that
    would assign a provider reference. What was built instead is
    narrower and stronger: a reference is written once, in the
    INSERT that creates the attempt, against an ownership claim
    the database checks, and no identity holds UPDATE on the
    column. These checks measure that, rather than the service
    that was not built.
    """

    module = reference_ownership_migration

    # 1. The runtime's INSERT list is exactly the one the writer
    #    names. A drift here is a 42501 at runtime rather than a
    #    test failure, so it is measured.
    insert_columns = columns_with(
        conn,
        role=RUNTIME,
        table=ATTEMPTS,
        privilege="INSERT",
    )

    check(
        "runtime may insert exactly the pinned attempt columns",
        insert_columns == frozenset(module.ATTEMPT_INSERT_COLUMNS),
        str(sorted(insert_columns)),
    )

    check(
        "payment_attempts carries no table-level INSERT",
        table_privileges(
            conn,
            role=RUNTIME,
            table=ATTEMPTS,
        )["INSERT"]
        is False,
    )

    # 2. The registry is claim-and-read only. No UPDATE means a
    #    claim is permanent; no DELETE means ownership evidence
    #    cannot be erased by the application.
    registry_table = table_privileges(
        conn,
        role=RUNTIME,
        table=REGISTRY,
    )

    # DELETE, TRUNCATE and TRIGGER cannot be column-scoped, so
    # has_table_privilege is the right question for exactly
    # those three. SELECT and INSERT are granted at column
    # level, so they are measured below with the column
    # function -- a table-level answer of False for those is
    # the expected shape, not a missing grant.
    check(
        "the registry grants the runtime no table-level "
        "destructive privilege",
        not registry_table["DELETE"]
        and not registry_table["TRUNCATE"]
        and not registry_table["TRIGGER"],
        "DELETE={DELETE} TRUNCATE={TRUNCATE} "
        "TRIGGER={TRIGGER}".format(**registry_table),
    )

    # Asserted positively as well, so a revoke that broke the
    # claim path would be reported here rather than discovered
    # as a runtime 42501.
    readable = columns_with(
        conn,
        role=RUNTIME,
        table=REGISTRY,
        privilege="SELECT",
    )

    check(
        "the registry is readable on exactly the claim columns",
        readable == frozenset(module.REGISTRY_SELECT_COLUMNS),
        str(sorted(readable)),
    )

    check(
        "the runtime cannot move a registry claim",
        columns_with(
            conn,
            role=RUNTIME,
            table=REGISTRY,
            privilege="UPDATE",
        )
        == frozenset(),
    )

    claim_columns = columns_with(
        conn,
        role=RUNTIME,
        table=REGISTRY,
        privilege="INSERT",
    )

    check(
        "a claim cannot be backdated",
        claim_columns == frozenset(module.REGISTRY_INSERT_COLUMNS)
        and "claimed_at" not in claim_columns,
        str(sorted(claim_columns)),
    )

    # 3. Provider activation is an operator decision.
    account_write = {
        privilege: columns_with(
            conn,
            role=RUNTIME,
            table=ACCOUNTS,
            privilege=privilege,
        )
        for privilege in ("INSERT", "UPDATE")
    }

    check(
        "a tenant cannot activate or suspend its own provider",
        all(
            value == frozenset()
            for value in account_write.values()
        ),
        str({k: sorted(v) for k, v in account_write.items()}),
    )

    check(
        "the runtime can read its provider activation",
        columns_with(
            conn,
            role=RUNTIME,
            table=ACCOUNTS,
            privilege="SELECT",
        )
        == frozenset(module.ACCOUNT_SELECT_COLUMNS),
    )

    # 4. The ownership trigger, as installed.
    trigger = conn.execute(
        """
        SELECT t.tgname, t.tgtype, p.proname, p.prosecdef,
               p.proconfig
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_proc p ON p.oid = t.tgfoid
        WHERE n.nspname = %s AND c.relname = %s
          AND NOT t.tgisinternal
        """,
        (SCHEMA, module.ATTEMPTS_TABLE),
    ).fetchall()

    # tgtype bits: 1 ROW, 2 BEFORE, 4 INSERT, 16 UPDATE.
    check(
        "one BEFORE INSERT OR UPDATE row trigger guards the "
        "reference",
        len(trigger) == 1
        and trigger[0][0] == module.TRIGGER_NAME
        and trigger[0][1] == 23,
        str(trigger),
    )

    check(
        "the ownership function is SECURITY INVOKER with a "
        "pinned search_path",
        len(trigger) == 1
        and trigger[0][3] is False
        and trigger[0][4] == ["search_path=pg_catalog"],
        str(trigger and trigger[0][3:]),
    )

    # 5. The deferred tenant-qualified foreign key. It has to be
    #    deferred, because the claim is written before the
    #    attempt the trigger checks it against.
    foreign_keys = conn.execute(
        """
        SELECT c.conname, c.condeferrable, c.condeferred
        FROM pg_constraint c
        JOIN pg_class t ON t.oid = c.conrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = %s AND t.relname = %s
          AND c.contype = 'f'
        """,
        (SCHEMA, module.REGISTRY_TABLE),
    ).fetchall()

    check(
        "the registry's tenant-qualified key is deferred",
        foreign_keys
        == [
            (
                f"fk_{module.REGISTRY_TABLE}_tenant_attempt",
                True,
                True,
            )
        ],
        str(foreign_keys),
    )

    # 6. The three uniqueness properties.
    uniques = sorted(
        name
        for name, in conn.execute(
            """
            SELECT c.conname
            FROM pg_constraint c
            JOIN pg_class t ON t.oid = c.conrelid
            JOIN pg_namespace n ON n.oid = t.relnamespace
            WHERE n.nspname = %s AND t.relname = %s
              AND c.contype IN ('u', 'p')
            """,
            (SCHEMA, module.REGISTRY_TABLE),
        ).fetchall()
    )

    check(
        "one row per reference, one owner per attempt, and no "
        "reference shared across tenants",
        uniques
        == [
            f"pk_{module.REGISTRY_TABLE}",
            f"uq_{module.REGISTRY_TABLE}_global",
            f"uq_{module.REGISTRY_TABLE}_owner",
        ],
        str(uniques),
    )

    # 7. The widened reservation vocabulary, which is what lets
    #    an unknown provider outcome be recorded rather than
    #    leaving a reservation that blocks an order forever with
    #    no explanation.
    status_check = conn.execute(
        """
        SELECT pg_get_constraintdef(c.oid)
        FROM pg_constraint c
        JOIN pg_class t ON t.oid = c.conrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = %s AND t.relname = %s
          AND c.conname = %s
        """,
        (
            SCHEMA,
            module.RESERVATIONS_TABLE,
            module.RESERVATION_STATUS_CHECK,
        ),
    ).fetchone()

    check(
        "a reservation can record a refusal and an unknown "
        "outcome",
        status_check is not None
        and all(
            f"'{value}'" in status_check[0]
            for value in module.RESERVATION_STATUSES
        ),
        str(status_check and status_check[0]),
    )

    # 8. Nothing here touched the credential boundary.
    check(
        "the credential tables are still unreachable from the "
        "runtime",
        all(
            columns_with(
                conn,
                role=RUNTIME,
                table=CREDENTIALS,
                privilege=privilege,
            )
            == frozenset()
            for privilege in COLUMN_PRIVILEGES
        ),
    )


def assert_audit_boundary(conn) -> None:
    """The boundary Phase 7G.10 was forbidden to widen.

    The login limiters used to count audit rows, which the
    runtime role cannot read, so every login returned HTTP 500.
    Phase 7G.10 moved the counter to its own table instead of
    granting the three withheld predicate columns. These checks
    exist so that the cheap fix cannot be applied later without
    failing the build.
    """

    readable = columns_with(
        conn, role=RUNTIME, table=AUDIT, privilege="SELECT"
    )

    check(
        "runtime's audit read surface is exactly {id, created_at}",
        readable == AUDIT_READABLE,
        str(sorted(readable)),
    )

    check(
        "the audit columns the old throttle query needed are "
        "still withheld",
        not (
            readable
            & {"action", "subject_type", "subject_id", "payload"}
        ),
        str(sorted(readable)),
    )

    check(
        "runtime holds no table-level privilege on audit_events",
        not any(
            table_privileges(
                conn, role=RUNTIME, table=AUDIT
            ).values()
        ),
    )

    for role in (VERIFIER, INGESTOR):
        check(
            f"{role} holds nothing on audit_events",
            not any(
                table_privileges(
                    conn, role=role, table=AUDIT
                ).values()
            )
            and all(
                columns_with(
                    conn,
                    role=role,
                    table=AUDIT,
                    privilege=privilege,
                )
                == frozenset()
                for privilege in COLUMN_PRIVILEGES
            ),
        )


def assert_throttle_store(conn) -> None:
    """The login limiters' counter table (Phase 7G.10).

    Column lists come from the migration module, so a migration
    that drifted from its verification is caught rather than
    mirrored.
    """

    check(
        "throttle store has no table-level privilege at all",
        not any(
            table_privileges(
                conn, role=RUNTIME, table=THROTTLE
            ).values()
        ),
        str(
            sorted(
                privilege
                for privilege, held in table_privileges(
                    conn, role=RUNTIME, table=THROTTLE
                ).items()
                if held
            )
        ),
    )

    readable = columns_with(
        conn, role=RUNTIME, table=THROTTLE, privilege="SELECT"
    )

    check(
        "throttle store SELECT is exactly the migration's list",
        readable == frozenset(throttle_migration.SELECT_COLUMNS),
        str(sorted(readable)),
    )

    writable = columns_with(
        conn, role=RUNTIME, table=THROTTLE, privilege="INSERT"
    )

    check(
        "throttle store INSERT is exactly the migration's list",
        writable == frozenset(throttle_migration.INSERT_COLUMNS),
        str(sorted(writable)),
    )

    for privilege in ("UPDATE", "REFERENCES"):
        check(
            f"throttle store grants no column {privilege}",
            columns_with(
                conn,
                role=RUNTIME,
                table=THROTTLE,
                privilege=privilege,
            )
            == frozenset(),
        )

    check(
        "runtime cannot reset a lockout: no DELETE, TRUNCATE or "
        "UPDATE on the throttle store",
        not any(
            table_privileges(conn, role=RUNTIME, table=THROTTLE)[
                privilege
            ]
            for privilege in ("DELETE", "TRUNCATE", "UPDATE")
        ),
    )

    check(
        "runtime cannot backdate an attempt: occurred_at is "
        "readable but not writable",
        "occurred_at" in readable
        and "occurred_at" not in writable,
    )

    check(
        "runtime holds nothing on the throttle store's id column",
        all(
            "id"
            not in columns_with(
                conn,
                role=RUNTIME,
                table=THROTTLE,
                privilege=privilege,
            )
            for privilege in COLUMN_PRIVILEGES
        ),
    )

    for role in (VERIFIER, INGESTOR):
        check(
            f"{role} holds nothing on the throttle store",
            not any(
                table_privileges(
                    conn, role=role, table=THROTTLE
                ).values()
            )
            and all(
                columns_with(
                    conn,
                    role=role,
                    table=THROTTLE,
                    privilege=privilege,
                )
                == frozenset()
                for privilege in COLUMN_PRIVILEGES
            ),
        )

    check(
        "the throttle store declares no foreign key",
        conn.execute(
            """
            SELECT count(*) FROM pg_constraint
            WHERE contype = 'f'
              AND (
                  conrelid = CAST(%s AS regclass)
                  OR confrelid = CAST(%s AS regclass)
              )
            """,
            (THROTTLE, THROTTLE),
        ).fetchone()[0]
        == 0,
    )


def assert_payment_audit_trail(conn) -> None:
    """The payment-domain audit trail (Phase 7G.11).

    Column lists come from the migration module, so a migration
    that drifted from its verification is caught rather than
    mirrored.
    """

    check(
        "audit trail has no table-level privilege at all",
        not any(
            table_privileges(
                conn, role=RUNTIME, table=AUDIT_TRAIL
            ).values()
        ),
        str(
            sorted(
                privilege
                for privilege, held in table_privileges(
                    conn, role=RUNTIME, table=AUDIT_TRAIL
                ).items()
                if held
            )
        ),
    )

    readable = columns_with(
        conn, role=RUNTIME, table=AUDIT_TRAIL, privilege="SELECT"
    )

    check(
        "audit trail SELECT is exactly the migration's list",
        readable
        == frozenset(audit_trail_migration.SELECT_COLUMNS),
        str(sorted(readable)),
    )

    writable = columns_with(
        conn, role=RUNTIME, table=AUDIT_TRAIL, privilege="INSERT"
    )

    check(
        "audit trail INSERT is exactly the migration's list",
        writable
        == frozenset(audit_trail_migration.INSERT_COLUMNS),
        str(sorted(writable)),
    )

    for privilege in ("UPDATE", "REFERENCES"):
        check(
            f"audit trail grants no column {privilege}",
            columns_with(
                conn,
                role=RUNTIME,
                table=AUDIT_TRAIL,
                privilege=privilege,
            )
            == frozenset(),
        )

    check(
        "recorded payment audit events are immutable: no "
        "UPDATE, DELETE or TRUNCATE",
        not any(
            table_privileges(
                conn, role=RUNTIME, table=AUDIT_TRAIL
            )[privilege]
            for privilege in ("UPDATE", "DELETE", "TRUNCATE")
        ),
    )

    check(
        "a payment audit event cannot be backdated: occurred_at "
        "is readable but not writable",
        "occurred_at" in readable
        and "occurred_at" not in writable,
    )

    check(
        "a caller cannot choose a payment audit primary key",
        "id" not in writable,
    )

    check(
        "the dedupe key is writable but not readable",
        "dedupe_key" in writable
        and "dedupe_key" not in readable,
    )

    check(
        "the tenant column is readable, as a scoped read needs",
        "organization_id" in readable,
    )

    check(
        f"{VERIFIER} holds nothing on the payment audit trail",
        not any(
            table_privileges(
                conn, role=VERIFIER, table=AUDIT_TRAIL
            ).values()
        )
        and all(
            columns_with(
                conn,
                role=VERIFIER,
                table=AUDIT_TRAIL,
                privilege=privilege,
            )
            == frozenset()
            for privilege in COLUMN_PRIVILEGES
        ),
    )

    assert_webhook_audit_boundary(conn)


def assert_webhook_audit_boundary(conn) -> None:
    """The ingest identity's write on the trail (Phase 7G.12).

    Approved narrowly: INSERT on ten columns, nothing else, on
    this one additional table. Every assertion below is an exact
    comparison, so a future accidental grant -- a wider column
    list, a table-level privilege, any read at all -- fails this
    gate rather than passing unnoticed.
    """

    granted = frozenset(
        webhook_audit_migration.AUDIT_INSERT_COLUMNS
    )

    writable = columns_with(
        conn,
        role=INGESTOR,
        table=AUDIT_TRAIL,
        privilege="INSERT",
    )

    check(
        "ingestor writes exactly the migration's ten audit "
        "columns",
        writable == granted and len(granted) == 10,
        str(sorted(writable)),
    )

    check(
        "the ingestor's audit columns are exactly the service's "
        "INGESTOR_INSERT_COLUMNS",
        granted == frozenset(SERVICE_INGESTOR_COLUMNS),
        str(sorted(granted)),
    )

    # The decisive negative control. No read at all is what makes
    # the write-only insert path necessary, and it is what stops
    # the process that accepts unauthenticated traffic from
    # reading stored state back out.
    readable = columns_with(
        conn,
        role=INGESTOR,
        table=AUDIT_TRAIL,
        privilege="SELECT",
    )

    check(
        "ingestor can read no column of the payment audit trail",
        readable == frozenset(),
        str(sorted(readable)),
    )

    for withheld in webhook_audit_migration.WITHHELD_INSERT_COLUMNS:
        check(
            f"ingestor cannot write {withheld} on the audit trail",
            withheld not in writable,
        )

    for privilege in ("UPDATE", "REFERENCES"):
        check(
            f"ingestor holds no column {privilege} on the audit "
            "trail",
            columns_with(
                conn,
                role=INGESTOR,
                table=AUDIT_TRAIL,
                privilege=privilege,
            )
            == frozenset(),
        )

    held = table_privileges(conn, role=INGESTOR, table=AUDIT_TRAIL)

    check(
        "ingestor holds no table-level privilege on the audit "
        "trail, so a column added later is not granted",
        not any(held.values()),
        str(sorted(name for name, value in held.items() if value)),
    )

    for privilege in ("UPDATE", "DELETE", "TRUNCATE"):
        check(
            f"ingestor cannot {privilege} a recorded audit event",
            not held[privilege],
        )

    check(
        "the identity audit trail stays out of reach of the "
        "ingestor",
        not any(
            table_privileges(
                conn, role=INGESTOR, table=AUDIT
            ).values()
        )
        and all(
            columns_with(
                conn,
                role=INGESTOR,
                table=AUDIT,
                privilege=privilege,
            )
            == frozenset()
            for privilege in COLUMN_PRIVILEGES
        ),
    )

    # An untargeted ON CONFLICT DO NOTHING absorbs any unique
    # violation, so the set of unique indexes is pinned.
    unique = {
        row[0]
        for row in conn.execute(
            """
            SELECT i.relname
            FROM pg_index x
            JOIN pg_class i ON i.oid = x.indexrelid
            WHERE x.indrelid = CAST(%s AS regclass)
              AND x.indisunique
            """,
            (AUDIT_TRAIL,),
        ).fetchall()
    }

    check(
        "the audit trail has exactly two unique indexes",
        unique
        == {
            "pk_payment_audit_events",
            "uq_payment_audit_events_dedupe_key",
        },
        str(sorted(unique)),
    )

    check(
        "the audit trail requires a tenant on every row",
        not conn.execute(
            """
            SELECT a.attnotnull
            FROM pg_attribute a
            WHERE a.attrelid = CAST(%s AS regclass)
              AND a.attname = 'organization_id'
            """,
            (AUDIT_TRAIL,),
        ).fetchone()[0]
        is False,
    )


def assert_tenant_row_level_security(conn) -> None:
    """Row-level security, as the migration declares it.

    Phase 7G.12 Workstream B. Three properties are easy to undo
    by accident and each would silently remove the second gate:
    disabling a policy, granting an application role BYPASSRLS,
    and giving one of them ownership of a protected table, which
    exempts it from its own policies.
    """

    protected = PROTECTED_TABLES

    rows = {
        name: (enabled, forced, owner)
        for name, enabled, forced, owner in conn.execute(
            """
            SELECT c.relname, c.relrowsecurity,
                   c.relforcerowsecurity,
                   pg_get_userbyid(c.relowner)
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = %s AND c.relkind = 'r'
            """,
            (SCHEMA,),
        ).fetchall()
    }

    policies = {}

    for table, name, command, using, with_check, roles in (
        conn.execute(
            """
            SELECT tablename, policyname, cmd, qual,
                   with_check, roles
            FROM pg_policies
            WHERE schemaname = %s
            """,
            (SCHEMA,),
        ).fetchall()
    ):
        policies.setdefault(table, []).append(
            (name, command, using, with_check, roles)
        )

    for table in protected:
        enabled, forced, owner = rows.get(
            table, (None, None, None)
        )

        check(
            f"{table} has row-level security enabled",
            enabled is True,
            str(enabled),
        )

        # Deliberately not forced: the owner is the operator
        # identity, and migrations and pruning are cross-tenant.
        check(
            f"{table} does not force row-level security on its "
            "owner",
            forced is False,
            str(forced),
        )

        check(
            f"{table} is owned by {MIGRATOR}",
            owner == MIGRATOR,
            str(owner),
        )

        entries = policies.get(table, [])

        check(
            f"{table} carries exactly one policy",
            len(entries) == 1,
            str([entry[0] for entry in entries]),
        )

        if len(entries) != 1:
            continue

        name, command, using, with_check, roles = entries[0]

        check(
            f"{table}'s policy is named "
            f"{tenant_rls_migration.POLICY}",
            name == tenant_rls_migration.POLICY,
            str(name),
        )

        check(
            f"{table}'s policy covers every command",
            command == "ALL",
            str(command),
        )

        # No role list, so it applies to PUBLIC and an identity
        # added later is confined rather than unrestricted.
        check(
            f"{table}'s policy applies to PUBLIC",
            roles == ["public"],
            str(roles),
        )

        check(
            f"{table}'s policy reads and writes by the same rule",
            using == with_check,
            f"using={using!r} check={with_check!r}",
        )

        check(
            f"{table}'s policy uses the declared tenant setting",
            using is not None
            and tenant_rls_migration.TENANT_SETTING in using,
            str(using),
        )

    # Stage two covers everything stage one deferred, so this
    # list is empty. The check is kept rather than deleted: if a
    # later stage defers something again, the gate reports its
    # state instead of quietly implying full coverage.
    check(
        "nothing is left deferred by the rollout",
        DEFERRED_TABLES == (),
        str(DEFERRED_TABLES),
    )

    for table in DEFERRED_TABLES:
        enabled = rows.get(table, (None,))[0]

        check(
            f"{table} is recorded as not yet protected",
            enabled is False,
            str(enabled),
        )

    # Every tenant-owned payment table is covered, plus the two
    # tables Phase 7G.15 added. Asserted as an exact set so a
    # table added later is a visible decision rather than an
    # omission nobody notices.
    check(
        "the protected set is the whole payment domain",
        protected
        == (
            "payment_attempt_idempotency_records",
            "payment_attempt_transitions",
            "payment_attempts",
            "payment_audit_events",
            "payment_idempotency_records",
            "payment_orders",
            "payment_reference_registry",
            "provider_accounts",
        ),
        str(protected),
    )

    # Row-level security does not constrain a foreign-key check,
    # so the tenant-qualified composite keys are what keep the
    # payment graph inside one tenant. Measured here because a
    # policy over a graph that could span tenants would give
    # false assurance.
    for (
        table,
        constraint,
        columns,
    ) in tenant_rls_stage_two.REQUIRED_COMPOSITE_KEYS:
        found = conn.execute(
            """
            SELECT array_agg(a.attname ORDER BY k.ordinality)
            FROM pg_constraint c
            JOIN pg_class t ON t.oid = c.conrelid
            JOIN pg_namespace n ON n.oid = t.relnamespace
            JOIN LATERAL unnest(c.conkey)
                 WITH ORDINALITY AS k(attnum, ordinality) ON TRUE
            JOIN pg_attribute a
                 ON a.attrelid = t.oid AND a.attnum = k.attnum
            WHERE n.nspname = %s AND t.relname = %s
              AND c.conname = %s AND c.contype = 'f'
            """,
            (SCHEMA, table, constraint),
        ).fetchone()

        check(
            f"{table} carries the tenant-qualified key "
            f"{constraint}",
            found is not None
            and tuple(found[0] or ()) == columns,
            str(found and found[0]),
        )

    for role in (RUNTIME, VERIFIER, INGESTOR):
        bypass, superuser = conn.execute(
            "SELECT rolbypassrls, rolsuper FROM pg_roles "
            "WHERE rolname = %s",
            (role,),
        ).fetchone()

        check(
            f"{role} cannot bypass row-level security",
            bypass is False and superuser is False,
            f"bypassrls={bypass} superuser={superuser}",
        )

        owned = conn.execute(
            """
            SELECT count(*)
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = %s
              AND c.relname = ANY(%s)
              AND pg_get_userbyid(c.relowner) = %s
            """,
            (SCHEMA, list(protected), role),
        ).fetchone()[0]

        check(
            f"{role} owns none of the protected tables",
            owned == 0,
            str(owned),
        )


def assert_refund_throttle(conn, measured) -> None:
    """The refund rate limiter's counters. Phase 7G.18, gap G29.

    Measured against the live catalog, not read from the
    migration, so a hand-applied grant in a deployment fails the
    build.

    The withholdings matter more here than the grants. A limiter
    is only a control while its counters cannot be edited by the
    identity it is limiting.
    """

    select_columns = columns_with(
        conn,
        role=RUNTIME,
        table=REFUND_THROTTLE,
        privilege="SELECT",
    )

    check(
        "runtime limiter SELECT is exactly the four counted "
        "columns",
        select_columns == RUNTIME_REFUND_THROTTLE_SELECT,
        str(sorted(select_columns)),
    )

    insert_columns = columns_with(
        conn,
        role=RUNTIME,
        table=REFUND_THROTTLE,
        privilege="INSERT",
    )

    check(
        "runtime limiter INSERT is exactly three columns",
        insert_columns == RUNTIME_REFUND_THROTTLE_INSERT,
        str(sorted(insert_columns)),
    )

    # The timestamp is readable and not writable, which is what
    # stops a request being backdated out of its window.
    check(
        "runtime cannot write the limiter timestamp",
        "occurred_at" not in insert_columns,
    )

    # The identifier is neither readable nor writable, which is
    # what makes ORM db.add() unusable for this table and forces
    # a Core INSERT with no RETURNING.
    for privilege in ("SELECT", "INSERT"):
        check(
            f"runtime holds no {privilege} on the limiter id",
            "id"
            not in columns_with(
                conn,
                role=RUNTIME,
                table=REFUND_THROTTLE,
                privilege=privilege,
            ),
        )

    # The inverted detector. A counter the runtime can lower, or
    # a row it can remove, is not a limit.
    for privilege in ("UPDATE", "DELETE", "TRUNCATE", "REFERENCES"):
        held = table_privileges(
            conn, role=RUNTIME, table=REFUND_THROTTLE
        )

        check(
            f"runtime holds no {privilege} on the limiter",
            not held.get(privilege, False),
            str(sorted(k for k, v in held.items() if v)),
        )

    # Column-level only, and only the privileges PostgreSQL
    # actually grants per column: SELECT, INSERT, UPDATE and
    # REFERENCES. DELETE and TRUNCATE are table-level, and
    # `has_column_privilege` rejects them with "unrecognized
    # privilege type" rather than returning false -- so asking
    # about them here crashes the gate instead of failing it.
    # They are covered by the table-level loop above.
    for privilege in ("UPDATE", "REFERENCES"):
        check(
            f"runtime holds no column-level {privilege} on the "
            "limiter",
            columns_with(
                conn,
                role=RUNTIME,
                table=REFUND_THROTTLE,
                privilege=privilege,
            )
            == frozenset(),
        )

    # Neither webhook identity has any business here.
    for role in (VERIFIER, INGESTOR):
        held = table_privileges(
            conn, role=role, table=REFUND_THROTTLE
        )

        check(
            f"{role} holds nothing on the refund limiter",
            not any(held.values()),
            str(sorted(k for k, v in held.items() if v)),
        )

    # Under the tenant policy, like the refunds it protects, so a
    # decision can neither be made from nor leak another
    # tenant's traffic.
    enabled = conn.execute(
        """
        SELECT cl.relrowsecurity
        FROM pg_class cl
        JOIN pg_namespace n ON n.oid = cl.relnamespace
        WHERE n.nspname = %s AND cl.relname = %s
        """,
        (SCHEMA, "request_throttle_attempts"),
    ).fetchone()

    check(
        "the refund limiter has row-level security enabled",
        bool(enabled) and enabled[0] is True,
        str(enabled),
    )

    policies = conn.execute(
        """
        SELECT policyname, roles::text
        FROM pg_policies
        WHERE schemaname = %s AND tablename = %s
        """,
        (SCHEMA, "request_throttle_attempts"),
    ).fetchall()

    check(
        "the refund limiter carries exactly one policy",
        len(policies) == 1,
        str(policies),
    )

    if policies:
        check(
            "the limiter policy is the shared tenant_scope",
            policies[0][0] == "tenant_scope",
            str(policies[0][0]),
        )

        # PostgreSQL 18 renders a policy with no TO clause as
        # {public}; older versions render {-}. Either means the
        # policy applies to every non-owner role, including one
        # added later.
        check(
            "the limiter policy binds PUBLIC, not a role list",
            policies[0][1] in ("{public}", "{-}"),
            str(policies[0][1]),
        )


def assert_payment_refunds(conn, measured) -> None:
    """The refund boundary. Money out. Phase 7G.17.

    Measured against the live catalog, not read from the
    migration, so a hand-applied grant in a deployment fails the
    build.
    """

    update_columns = columns_with(
        conn,
        role=RUNTIME,
        table=REFUNDS,
        privilege="UPDATE",
    )

    check(
        "runtime refund UPDATE is exactly status, completed_at "
        "and failure_code",
        update_columns == RUNTIME_REFUND_UPDATE,
        str(sorted(update_columns)),
    )

    # The inverted detector, and the most important line in this
    # function. A refund whose reference could be changed is a
    # refund that can be re-attributed to a different provider
    # record; one whose amount could be changed is not a ledger.
    for withheld in (
        "provider_refund_id",
        "amount_minor_units",
        "attempt_id",
        "order_id",
        "organization_id",
        "currency",
        "idempotency_key",
        "reason",
        "requested_via",
        "requested_by_user_id",
        "requested_by_key_identifier",
        "created_at",
        "provider_code",
    ):
        check(
            f"runtime cannot UPDATE refund {withheld}",
            withheld not in update_columns,
        )

    insert_columns = columns_with(
        conn,
        role=RUNTIME,
        table=REFUNDS,
        privilege="INSERT",
    )

    check(
        "runtime refund INSERT is exactly the seventeen columns "
        "the service emits",
        insert_columns == RUNTIME_REFUND_INSERT,
        str(sorted(insert_columns ^ RUNTIME_REFUND_INSERT)),
    )

    # The reference arrives by INSERT and by no other route.
    check(
        "the refund reference is insertable",
        "provider_refund_id" in insert_columns,
    )

    for privilege in (
        "DELETE",
        "TRUNCATE",
        "TRIGGER",
        "REFERENCES",
    ):
        check(
            f"runtime holds no {privilege} on payment_refunds",
            not table_privileges(
                conn,
                role=RUNTIME,
                table=REFUNDS,
            )[privilege],
        )

    for role in (VERIFIER, INGESTOR):
        held = {
            privilege
            for privilege, granted in table_privileges(
                conn,
                role=role,
                table=REFUNDS,
            ).items()
            if granted
        }

        check(
            f"{role} holds nothing on payment_refunds",
            not held,
            str(sorted(held)),
        )

    # Row-level security. Unlike checkout_sessions, refunds ARE
    # covered: the exclusion there was specific to a table whose
    # token establishes the tenant.
    enabled = conn.execute(
        """
        SELECT c.relrowsecurity
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = %s AND c.relname = %s
        """,
        (SCHEMA, "payment_refunds"),
    ).fetchone()

    check(
        "payment_refunds has row-level security enabled",
        enabled is not None and enabled[0] is True,
        str(enabled),
    )

    policies = conn.execute(
        """
        SELECT policyname, roles::text, qual, with_check
        FROM pg_policies
        WHERE schemaname = %s AND tablename = %s
        """,
        (SCHEMA, "payment_refunds"),
    ).fetchall()

    check(
        "payment_refunds carries exactly one policy",
        len(policies) == 1,
        str(policies),
    )

    if len(policies) == 1:
        name, roles, qual, with_check = policies[0]

        check(
            "the refund policy is the shared tenant_scope",
            name == "tenant_scope",
            str(name),
        )
        # A role list would mean an identity added later got
        # unrestricted access with no review.
        check(
            "the refund policy binds PUBLIC, not a role list",
            roles in ("{public}", "{-}"),
            str(roles),
        )
        check(
            "the refund policy reads payflow.tenant_id on both "
            "halves",
            "payflow.tenant_id" in (qual or "")
            and "payflow.tenant_id" in (with_check or ""),
            f"{qual} / {with_check}",
        )

    # The immutability trigger, and that nobody may call its
    # function directly.
    triggers = conn.execute(
        """
        SELECT t.tgname, p.proname
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_proc p ON p.oid = t.tgfoid
        WHERE n.nspname = %s AND c.relname = %s
          AND NOT t.tgisinternal
        """,
        (SCHEMA, "payment_refunds"),
    ).fetchall()

    check(
        "payment_refunds carries the immutability trigger",
        len(triggers) == 1
        and triggers[0][1] == "assert_refund_immutability",
        str(triggers),
    )

    acl_row = conn.execute(
        """
        SELECT p.proacl::text
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = %s AND p.proname = %s
        """,
        (SCHEMA, "assert_refund_immutability"),
    ).fetchone()

    acl = None if acl_row is None else acl_row[0]

    entries = (
        [] if acl is None else acl.strip("{}").split(",")
    )

    # A PUBLIC grant is an entry with an EMPTY grantee, so it
    # reads "=X/owner". Testing for "=X/" alone would match the
    # owner's own entry and always pass.
    check(
        "nobody but the owner may EXECUTE the refund trigger "
        "function",
        not any(
            entry.startswith("=")
            or entry.startswith(f"{RUNTIME}=")
            for entry in entries
        ),
        str(acl),
    )

    # The one additive grant on an existing table.
    attempt_update = columns_with(
        conn,
        role=RUNTIME,
        table=ATTEMPTS,
        privilege="UPDATE",
    )

    check(
        "runtime may move the attempt refunded total",
        "refunded_minor_units" in attempt_update,
        str(sorted(attempt_update)),
    )

    # And it widened nothing else.
    for withheld in (
        "amount_minor_units",
        "provider_payment_id",
        "organization_id",
        "order_id",
        "currency",
        "attempt_number",
        "created_at",
    ):
        check(
            f"runtime still cannot UPDATE attempt {withheld}",
            withheld not in attempt_update,
        )

    # The structural over-refund guard itself. Application logic
    # can be wrong; this cannot.
    guard_row = conn.execute(
        """
        SELECT pg_get_constraintdef(c.oid)
        FROM pg_constraint c
        JOIN pg_class t ON t.oid = c.conrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = %s
          AND t.relname = 'payment_attempts'
          AND c.conname = %s
        """,
        (
            SCHEMA,
            "ck_payment_attempts_refunded_within_amount",
        ),
    ).fetchone()

    guard = None if guard_row is None else guard_row[0]

    check(
        "the over-refund CHECK bounds the total by the captured "
        "amount",
        guard is not None
        and "refunded_minor_units <= amount_minor_units" in guard,
        str(guard),
    )

    # Fifteen CHECKs, named as declared. The first run of this
    # migration created all of them with a doubled prefix and
    # three truncated to an unpredictable hash; a count passed,
    # so this compares the shape of the names too.
    refund_checks = {
        row[0]
        for row in conn.execute(
            """
            SELECT c.conname
            FROM pg_constraint c
            JOIN pg_class t ON t.oid = c.conrelid
            JOIN pg_namespace n ON n.oid = t.relnamespace
            WHERE n.nspname = %s
              AND t.relname = 'payment_refunds'
              AND c.contype = 'c'
            """,
            (SCHEMA,),
        ).fetchall()
    }

    check(
        "payment_refunds carries fifteen CHECK constraints",
        len(refund_checks) == 15,
        str(len(refund_checks)),
    )

    check(
        "no refund CHECK name is doubled or hash-truncated",
        all(
            name.count("ck_payment_refunds") == 1
            and len(name) <= 63
            for name in refund_checks
        ),
        str(sorted(refund_checks)),
    )


def assert_checkout_sessions(conn, measured) -> None:
    """The hosted checkout boundary. Phase 7G.16.

    Measured against the live catalog, not read from the
    migration, so a hand-applied grant in a deployment fails the
    build.
    """

    update_columns = columns_with(
        conn,
        role=RUNTIME,
        table=CHECKOUTS,
        privilege="UPDATE",
    )

    check(
        "runtime checkout UPDATE is exactly status, "
        "completed_at and attempt_id",
        update_columns == RUNTIME_CHECKOUT_UPDATE,
        str(sorted(update_columns)),
    )

    # The inverted detector. A session whose expiry could be
    # moved is a session that never really expires.
    for withheld in (
        "expires_at",
        "created_at",
        "order_id",
        "organization_id",
        "session_token_sha256",
        "created_via",
        "created_by_user_id",
        "created_by_key_identifier",
        "return_url",
        # Phase 7G.19. See RUNTIME_CHECKOUT_IDEMPOTENCY.
        "idempotency_key",
        "idempotency_fingerprint",
    ):
        check(
            f"runtime cannot UPDATE checkout {withheld}",
            withheld not in update_columns,
        )

    # And the columns must actually be readable, or the replay
    # lookup fails closed on every request that carries a key.
    select_columns = columns_with(
        conn,
        role=RUNTIME,
        table=CHECKOUTS,
        privilege="SELECT",
    )

    check(
        "runtime can SELECT both checkout idempotency columns",
        RUNTIME_CHECKOUT_IDEMPOTENCY <= select_columns,
        str(sorted(RUNTIME_CHECKOUT_IDEMPOTENCY - select_columns)),
    )

    # The partial unique index is the guarantee itself, not an
    # optimisation: without it two concurrent requests carrying
    # the same key both pass the replay lookup and both insert.
    row = conn.execute(
        """
        SELECT indexdef
        FROM pg_indexes
        WHERE schemaname = %s
          AND indexname =
            'uq_checkout_sessions_tenant_idempotency_key'
        """,
        (SCHEMA,),
    ).fetchone()

    check(
        "the checkout idempotency index exists",
        row is not None,
    )

    if row is not None:
        index = row[0]

        check(
            "the checkout idempotency index is UNIQUE",
            "UNIQUE" in index,
            index,
        )
        check(
            "it is tenant-qualified, so one merchant's key "
            "cannot resolve to another's session",
            "organization_id" in index,
            index,
        )
        check(
            "it is PARTIAL, so rows without a key are "
            "unaffected",
            "idempotency_key IS NOT NULL" in index,
            index,
        )

    insert_columns = columns_with(
        conn,
        role=RUNTIME,
        table=CHECKOUTS,
        privilege="INSERT",
    )

    check(
        "runtime checkout INSERT is exactly the thirteen columns "
        "the service emits",
        insert_columns == RUNTIME_CHECKOUT_INSERT,
        str(
            sorted(
                insert_columns ^ RUNTIME_CHECKOUT_INSERT
            )
        ),
    )

    check(
        "runtime can INSERT both checkout idempotency columns",
        RUNTIME_CHECKOUT_IDEMPOTENCY <= insert_columns,
        str(sorted(RUNTIME_CHECKOUT_IDEMPOTENCY - insert_columns)),
    )

    for privilege in (
        "DELETE",
        "TRUNCATE",
        "TRIGGER",
        "REFERENCES",
    ):
        check(
            f"runtime holds no {privilege} on checkout_sessions",
            not table_privileges(
                conn,
                role=RUNTIME,
                table=CHECKOUTS,
            )[privilege],
        )

    # Neither webhook identity has any business here, and the
    # verifier holds the provider decryption key.
    for role in (VERIFIER, INGESTOR):
        held = {
            privilege
            for privilege, granted in table_privileges(
                conn,
                role=role,
                table=CHECKOUTS,
            ).items()
            if granted
        }

        check(
            f"{role} holds nothing on checkout_sessions",
            not held,
            str(sorted(held)),
        )

    # The deliberate row-level-security exclusion, and the two
    # properties that make it safe. See the migration docstring:
    # this is the table whose token ESTABLISHES the tenant, so a
    # policy would match no row and the hosted checkout could
    # never work.
    rls = conn.execute(
        """
        SELECT relrowsecurity, relforcerowsecurity
        FROM pg_class
        WHERE oid = %s::regclass
        """,
        (CHECKOUTS,),
    ).fetchone()

    check(
        "checkout_sessions is deliberately NOT under the tenant "
        "policy, like provider_webhook_endpoints",
        rls == (False, False),
        str(rls),
    )

    unique = conn.execute(
        """
        SELECT count(*)
        FROM pg_indexes
        WHERE schemaname = %s
          AND tablename = 'checkout_sessions'
          AND indexdef LIKE '%%UNIQUE%%'
          AND indexdef LIKE '%%session_token_sha256%%'
        """,
        (SCHEMA,),
    ).fetchone()[0]

    check(
        "the token digest is globally unique, so there is no "
        "tenant predicate that could be wrong",
        unique == 1,
        str(unique),
    )

    tenant_fk = conn.execute(
        """
        SELECT pg_get_constraintdef(oid)
        FROM pg_constraint
        WHERE conname = 'fk_checkout_sessions_tenant_order'
        """
    ).fetchone()

    check(
        "the order reference is tenant-qualified, so a session "
        "naming another tenant's order is unstorable",
        tenant_fk is not None
        and "organization_id, order_id" in tenant_fk[0],
        str(tenant_fk),
    )

    # At most one live URL per order.
    one_open = conn.execute(
        """
        SELECT indexdef
        FROM pg_indexes
        WHERE schemaname = %s
          AND indexname =
            'uq_checkout_sessions_one_open_per_order'
        """,
        (SCHEMA,),
    ).fetchone()

    check(
        "at most one open checkout session per order",
        one_open is not None
        and "UNIQUE" in one_open[0]
        and "'open'" in one_open[0],
        str(one_open),
    )


def assert_shared(conn, measured) -> None:
    check(
        "no payflow role has a membership in either direction",
        conn.execute(
            "SELECT count(*) FROM pg_auth_members m "
            "JOIN pg_roles r ON r.oid = m.member "
            "JOIN pg_roles g ON g.oid = m.roleid "
            "WHERE r.rolname LIKE 'payflow%' "
            "   OR g.rolname LIKE 'payflow%'"
        ).fetchone()[0]
        == 0,
    )

    public_tables = conn.execute(
        """
        SELECT coalesce(array_agg(c.relname), '{}')
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = %s
          AND c.relkind IN ('r', 'p', 'v', 'm')
          AND has_table_privilege(
              'public', c.oid,
              'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, '
              'REFERENCES, TRIGGER'
          )
        """,
        (SCHEMA,),
    ).fetchone()[0]

    check(
        "PUBLIC holds nothing on any table in the schema",
        list(public_tables) == [],
        str(list(public_tables)),
    )

    for role in (VERIFIER, INGESTOR):
        check(
            f"{role} holds no function or sequence privilege",
            measured[role]["functions"] == []
            and measured[role]["sequences"] == [],
        )

    check(
        "no application role may create in the payflow schema",
        not any(
            measured[role]["schema_payflow"]["CREATE"]
            for role in (RUNTIME, VERIFIER, INGESTOR)
        ),
    )


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: ci_privilege_matrix.py OUTPUT.json")
        return 2

    output = pathlib.Path(sys.argv[1])

    host = os.environ.get("PAYFLOW_CI_PGHOST", "").strip()
    port = os.environ.get("PAYFLOW_CI_PGPORT", "").strip()
    database = os.environ.get("PAYFLOW_CI_DATABASE", "").strip()
    superuser = os.environ.get(
        "PAYFLOW_CI_SUPERUSER", ""
    ).strip()

    if not port.isdigit() or int(port) == PROTECTED_PORT:
        print(
            "[FAIL] refusing to measure: the port is missing or "
            "is the protected port"
        )
        return 1

    if host != "127.0.0.1":
        print("[FAIL] refusing to measure a non-loopback host")
        return 1

    with psycopg.connect(
        host=host,
        port=int(port),
        dbname=database,
        user=superuser,
        password=os.environ.get("PGPASSWORD"),
        connect_timeout=15,
        autocommit=True,
    ) as conn:
        revision = conn.execute(
            f"SELECT version_num FROM {SCHEMA}.alembic_version"
        ).fetchall()

        measured = {
            role: snapshot(conn, role)
            for role in (RUNTIME, VERIFIER, INGESTOR, MIGRATOR)
        }

        print("--- verifier ---")
        assert_verifier(conn, measured)
        print("--- ingestor ---")
        assert_ingestor(conn, measured)
        print("--- runtime ---")
        assert_runtime(conn, measured)
        print("--- audit boundary ---")
        assert_audit_boundary(conn)
        print("--- throttle store ---")
        assert_throttle_store(conn)
        print("--- payment audit trail ---")
        assert_payment_audit_trail(conn)
        print("--- tenant row-level security ---")
        assert_tenant_row_level_security(conn)
        print("--- credential envelope encryption ---")
        assert_credential_envelope(conn, measured)
        assert_reference_ownership(conn, measured)
        print("--- hosted checkout ---")
        assert_checkout_sessions(conn, measured)
        print("--- refunds ---")
        assert_payment_refunds(conn, measured)
        print("--- refund rate limiter ---")
        assert_refund_throttle(conn, measured)

        print("--- shared ---")
        assert_shared(conn, measured)

        report = {
            "revision": [row[0] for row in revision],
            "roles": measured,
            "verdict": "PASS" if not failures else "FAIL",
            "failures": failures,
        }

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report, indent=1, sort_keys=True),
        encoding="utf-8",
    )

    print()
    print(f"measurement written to {output}")

    if failures:
        print(f"PRIVILEGE MATRIX FAILED: {failures}")
        return 1

    print("PRIVILEGE MATRIX PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
