"""Offline proof of the login throttle store's privilege design.

Phase 7G.10. No database. Everything here is asserted from the
migration's rendered SQL, the model metadata and the service's
compiled statements, so a drift between the design and the code
fails the build without a PostgreSQL instance in reach.

The live effective-privilege measurement is in
tests/test_login_throttle_privileges_postgres.py.
"""

import ast
import datetime as _datetime_module  # noqa: F401
import importlib.util
import inspect
import pathlib
import re
from datetime import datetime, timezone

import pytest
from sqlalchemy import func, insert, select
from sqlalchemy.dialects import postgresql

from tests._source_inspection import code_without_prose

from app.core.model_base import Base
from app.models.source_throttle import (
    FINGERPRINT_LENGTH,
    FINGERPRINT_PATTERN,
    IDENTIFIER_SCOPE,
    SCOPES,
    SOURCE_SCOPE,
    SourceThrottleAttempt,
)
from app.services import login_throttle, login_source_throttle
from app.services import source_throttle_store as store


# The table's CURRENT name, for metadata lookups. Renamed in
# Phase 7G.19 by migration c9f1d38e7b42.
QUALIFIED = "payflow.source_throttle_attempts"

# The name migration a6d1f94c73b2 created it under. This file
# asserts the text of THAT migration, which is history and must
# not be rewritten, so the two names are kept apart deliberately.
MIGRATION_QUALIFIED = "payflow.login_throttle_attempts"

# Any concrete instant; the statements never inline it.
CUTOFF = datetime(2026, 11, 24, 12, 0, tzinfo=timezone.utc)

AUDIT_TABLE = "audit_events"

VERSIONS = (
    pathlib.Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
)

MIGRATION_PATH = VERSIONS / "a6d1f94c73b2_login_throttle_store.py"

# Phase 7G.19 renamed the table and widened its scope CHECK. The
# migration above created it and is history; this one performed
# the rename and is the authority for the current names.
RENAME_MIGRATION_PATH = (
    VERSIONS / "c9f1d38e7b42_rename_source_throttle.py"
)

# Phase 7G.21 widened the scope CHECK again, for three pre-session
# identity endpoints. This is the authority for the current set.
WIDEN_MIGRATION_PATH = (
    VERSIONS / "a8f3e61c9d52_widen_source_throttle_identity_scopes.py"
)


def load_migration(path: pathlib.Path = MIGRATION_PATH):
    spec = importlib.util.spec_from_file_location(
        f"{path.stem}_under_test",
        path,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


migration = load_migration()
rename_migration = load_migration(RENAME_MIGRATION_PATH)
widen_migration = load_migration(WIDEN_MIGRATION_PATH)


def compiled(statement) -> str:
    return str(
        statement.compile(
            dialect=postgresql.dialect(),
            compile_kwargs={"literal_binds": False},
        )
    )


# ---------------------------------------------------------------
# Chain position
# ---------------------------------------------------------------


def test_revision_follows_the_reviewed_head():
    assert migration.revision == "a6d1f94c73b2"
    assert migration.down_revision == "b2d5c81f4a37"


def test_migration_declares_no_branch_or_dependency():
    assert migration.branch_labels is None
    assert migration.depends_on is None


# ---------------------------------------------------------------
# The audit boundary is untouched by construction
# ---------------------------------------------------------------


def _executable_source() -> str:
    """The migration's real code, with prose and comments gone.

    Scanning raw file text would be wrong in both directions:
    the docstring discusses audit_events at length, and a comment
    claiming a construct is absent would satisfy the check.
    """

    return code_without_prose(MIGRATION_PATH)


def test_no_statement_in_the_migration_names_the_audit_table():
    """The strongest available form of 'the boundary is intact'.

    The module docstring discusses audit_events at length,
    because that is the defect it closes. No executable line may
    mention it, so the migration cannot alter an audit grant even
    by accident.
    """

    assert AUDIT_TABLE not in _executable_source()


def test_rendered_sql_never_names_the_audit_table():
    for statement in (
        migration.grant_statements()
        + migration.revoke_statements()
        + (migration.RETENTION_STATEMENT,)
    ):
        assert AUDIT_TABLE not in statement


SQL_VERBS = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "GRANT",
    "REVOKE",
    "CREATE",
    "DROP",
    "ALTER",
    "TRUNCATE",
    "SET",
    "WITH",
)


def _sql_literals() -> list[str]:
    """Every string constant in the module that reads as SQL.

    Scanning the whole source is wrong: a raised exception's
    message says "This migration does not create roles", which
    contains the substring CREATE ROLE. Only strings that are
    actually statements are relevant.
    """

    tree = ast.parse(
        MIGRATION_PATH.read_text(encoding="utf-8")
    )

    found = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant):
            continue

        if not isinstance(node.value, str):
            continue

        stripped = node.value.strip().upper()

        if stripped.startswith(SQL_VERBS):
            found.append(node.value)

    return found


def test_the_module_contains_sql_to_inspect():
    assert _sql_literals()


def test_no_sql_in_the_migration_manages_a_role():
    for statement in _sql_literals() + list(
        migration.grant_statements()
        + migration.revoke_statements()
        + (migration.RETENTION_STATEMENT,)
    ):
        upper = " ".join(statement.upper().split())

        for forbidden in (
            "CREATE ROLE",
            "CREATE USER",
            "ALTER ROLE",
            "DROP ROLE",
            "SET ROLE",
            "SECURITY DEFINER",
            "GRANT PAYFLOW",
        ):
            assert forbidden not in upper, statement


# ---------------------------------------------------------------
# The exact rendered grants
# ---------------------------------------------------------------


def test_grants_are_exactly_three_statements_in_order():
    assert migration.grant_statements() == (
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.login_throttle_attempts "
        "FROM PUBLIC, payflow_runtime",
        "GRANT SELECT (scope, fingerprint, occurred_at) "
        "ON TABLE payflow.login_throttle_attempts "
        "TO payflow_runtime",
        "GRANT INSERT (scope, fingerprint) "
        "ON TABLE payflow.login_throttle_attempts "
        "TO payflow_runtime",
    )


def test_revoke_before_grant():
    statements = migration.grant_statements()

    assert statements[0].startswith("REVOKE ALL PRIVILEGES")
    assert all(
        statement.startswith("GRANT")
        for statement in statements[1:]
    )


@pytest.mark.parametrize("privilege", migration.FORBIDDEN_PRIVILEGES)
def test_no_forbidden_privilege_is_granted(privilege):
    for statement in migration.grant_statements():
        if statement.startswith("REVOKE"):
            continue

        assert privilege not in statement


def test_forbidden_privileges_cover_every_write_and_reference():
    assert set(migration.FORBIDDEN_PRIVILEGES) == {
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
    }


@pytest.mark.parametrize("grantee", migration.FORBIDDEN_GRANTEES)
def test_no_other_role_is_granted_anything(grantee):
    for statement in migration.grant_statements():
        if statement.startswith("REVOKE"):
            # The revoke names PUBLIC deliberately.
            continue

        assert grantee not in statement


def test_only_the_runtime_role_is_a_grantee():
    for statement in migration.grant_statements():
        if statement.startswith("GRANT"):
            assert statement.endswith("TO payflow_runtime")


def test_granted_columns_are_exactly_the_design():
    assert migration.SELECT_COLUMNS == (
        "scope",
        "fingerprint",
        "occurred_at",
    )
    assert migration.INSERT_COLUMNS == ("scope", "fingerprint")


def test_id_is_granted_nothing():
    assert "id" in migration.WITHHELD_FROM_SELECT
    assert "id" in migration.WITHHELD_FROM_INSERT


def test_occurred_at_is_readable_but_not_writable():
    assert "occurred_at" in migration.SELECT_COLUMNS
    assert "occurred_at" in migration.WITHHELD_FROM_INSERT


def test_withheld_sets_are_the_complement_of_the_granted_sets():
    for granted, withheld in (
        (migration.SELECT_COLUMNS, migration.WITHHELD_FROM_SELECT),
        (migration.INSERT_COLUMNS, migration.WITHHELD_FROM_INSERT),
    ):
        assert set(granted) | set(withheld) == set(
            migration.ALL_COLUMNS
        )
        assert not set(granted) & set(withheld)


# ---------------------------------------------------------------
# Retention belongs to the operator, never to the runtime role
# ---------------------------------------------------------------


def test_retention_statement_is_not_executed_by_the_migration():
    source = _executable_source()

    tree = ast.parse(source)

    executed = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
    }

    # op.execute is used for grants and the bucket index, so the
    # assertion is that RETENTION_STATEMENT is never an argument
    # to it rather than that execute is unused.
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "execute"
        ):
            for argument in node.args:
                assert not (
                    isinstance(argument, ast.Name)
                    and argument.id == "RETENTION_STATEMENT"
                )

    assert "execute" in executed


def test_retention_is_a_bounded_delete_on_the_new_table_only():
    statement = migration.RETENTION_STATEMENT

    assert statement.startswith(f"DELETE FROM {MIGRATION_QUALIFIED} ")
    assert "occurred_at <" in statement
    assert "interval" in statement
    # An unbounded delete would discard live lockouts.
    assert "WHERE" in statement


def test_runtime_is_never_granted_delete_for_pruning():
    for statement in migration.grant_statements():
        assert "DELETE" not in statement.replace(
            "REVOKE ALL PRIVILEGES", ""
        )


# ---------------------------------------------------------------
# Downgrade removes only what the migration created
# ---------------------------------------------------------------


def _function_code(function) -> str:
    """One function's executable code, prose and comments gone."""

    tree = ast.parse(inspect.getsource(function))

    return code_without_prose_from_tree(tree)


def code_without_prose_from_tree(tree) -> str:
    from tests._source_inspection import strip_docstrings

    return ast.unparse(strip_docstrings(tree))


def test_downgrade_revokes_then_drops_only_the_new_objects():
    source = _function_code(migration.downgrade)

    assert MIGRATION_QUALIFIED in migration.revoke_statements()[0]

    # The function references the module constants by name, so
    # the names are what appears in its code.
    assert "RETENTION_INDEX" in source
    assert "BUCKET_INDEX" in source
    assert "drop_table" in source

    revoke = source.index("revoke_statements")
    drop = source.index("drop_table")

    assert revoke < drop

    # Nothing else in the schema may be dropped. The only table
    # the function may name is the one it created, via TABLE.
    for other in (
        "audit_events",
        "users",
        "user_sessions",
        "organizations",
        "payment_orders",
        "provider_event_inbox",
        "provider_webhook_credentials",
    ):
        assert other not in source


def test_downgrade_is_not_refused():
    """Deliberately unlike c7e1054a9b20.

    That migration's downgrade raises, because reversing it would
    re-open audit history to the application. This table holds no
    forensic record, so its reversal is permitted.
    """

    source = _function_code(migration.downgrade)

    assert "raise" not in source


# ---------------------------------------------------------------
# Precondition gate
# ---------------------------------------------------------------


def test_required_role_attributes_match_the_operator_spec():
    assert migration.REQUIRED_ROLE_ATTRIBUTES == (
        ("rolsuper", False),
        ("rolcreatedb", False),
        ("rolcreaterole", False),
        ("rolreplication", False),
        ("rolbypassrls", False),
        ("rolinherit", False),
        ("rolcanlogin", True),
    )


def test_preconditions_are_checked_before_any_ddl():
    source = inspect.getsource(migration.upgrade)

    gate = source.index("check_preconditions")
    create = source.index("create_table")
    grant = source.index("grant_statements")

    assert gate < create < grant


def test_precondition_failure_is_its_own_exception_type():
    assert issubclass(
        migration.ThrottleStorePreconditionFailed,
        RuntimeError,
    )


def test_precondition_gate_checks_memberships_recursively():
    source = inspect.getsource(migration.check_preconditions)

    assert "RECURSIVE" in source
    assert "pg_auth_members" in source
    assert "pg_db_role_setting" in source


# ---------------------------------------------------------------
# Schema shape
# ---------------------------------------------------------------


def test_table_is_registered_in_the_payflow_schema():
    table = Base.metadata.tables[QUALIFIED]

    assert table.schema == "payflow"
    assert set(table.c.keys()) == set(migration.ALL_COLUMNS)


def test_table_declares_no_foreign_key():
    """No tenant, user or audit reference.

    A foreign key would both create a privilege requirement and
    let the counter table constrain rows in another table.
    """

    table = Base.metadata.tables[QUALIFIED]

    assert not table.foreign_keys


def test_fingerprint_is_a_bounded_opaque_digest():
    table = Base.metadata.tables[QUALIFIED]

    assert FINGERPRINT_LENGTH == 32
    assert table.c.fingerprint.type.length == FINGERPRINT_LENGTH
    assert table.c.fingerprint.nullable is False


def test_scope_namespace_is_closed_and_matches_the_migration():
    """The table's scopes are closed and match their migration.

    Phase 7G.19 changed the shape of this check, not its point.
    This table stopped being login-only: it now also holds the
    hosted checkout's pre-resolution counters, which have no
    tenant and so cannot live in the tenant-scoped table. Phase
    7G.21 widened it again for three pre-session identity
    endpoints with the same property.

    So the login scopes are a strict SUBSET of what the table
    admits, and the table's set is pinned against the migration
    that most recently widened it. Both historical migrations
    below still name exactly what they always named and are not
    rewritten.
    """

    assert SCOPES == (
        "checkout_source",
        "checkout_unresolved",
        "login_identifier",
        "login_source",
        "register_source",
        "resend_verification_source",
        "verify_email_source",
    )
    assert SCOPES == widen_migration.NEW_SCOPES

    # Phase 7G.19's own widening still names exactly what it did;
    # Phase 7G.21's delta over it is exactly the three it added.
    assert rename_migration.NEW_SCOPES == (
        "checkout_source",
        "checkout_unresolved",
        "login_identifier",
        "login_source",
    )
    assert set(SCOPES) - set(rename_migration.NEW_SCOPES) == {
        "register_source",
        "resend_verification_source",
        "verify_email_source",
    }
    assert rename_migration.NEW_SCOPES == widen_migration.PREVIOUS_SCOPES

    # Every login scope is still one the table admits.
    assert {IDENTIFIER_SCOPE, SOURCE_SCOPE} <= set(SCOPES)

    # And the migration that created the table still names only
    # the two it knew about.
    assert migration.SCOPES == ("login_identifier", "login_source")
    assert migration.SCOPES == rename_migration.OLD_SCOPES


def test_model_and_migration_agree_on_the_fingerprint_pattern():
    assert migration.FINGERPRINT_PATTERN == FINGERPRINT_PATTERN
    assert re.fullmatch(r"\^\[0-9a-f\]\{32\}\$", FINGERPRINT_PATTERN)


def test_occurred_at_and_id_have_server_defaults():
    """Both are server-supplied, which is what the grant assumes.

    The runtime role cannot write either column, so a row with no
    server default would be unwritable.
    """

    table = Base.metadata.tables[QUALIFIED]

    assert table.c.id.server_default is not None
    assert table.c.occurred_at.server_default is not None


def test_both_indexes_exist_with_the_reviewed_shape():
    """Both indexes survive, under the names the rename gave them.

    Checked against the renaming migration rather than the
    creating one, because `ALTER TABLE ... RENAME TO` renames no
    index -- which Phase 7G.19 measured before relying on it --
    so the new names come from migration c9f1d38e7b42's explicit
    ALTER INDEX statements.
    """

    table = Base.metadata.tables[QUALIFIED]
    names = {index.name for index in table.indexes}

    renamed = dict(rename_migration.INDEX_RENAMES)

    assert renamed[migration.BUCKET_INDEX] in names
    assert renamed[migration.RETENTION_INDEX] in names

    # And no index still carries the pre-rename name.
    assert migration.BUCKET_INDEX not in names
    assert migration.RETENTION_INDEX not in names


def test_model_repr_does_not_render_the_fingerprint():
    attempt = SourceThrottleAttempt(
        scope=IDENTIFIER_SCOPE,
        fingerprint="a" * 32,
    )

    assert "a" * 32 not in repr(attempt)


# ---------------------------------------------------------------
# The service's compiled statements
# ---------------------------------------------------------------


def test_count_names_no_column():
    """count(*) is permitted; count(id) would be refused.

    The runtime role holds no privilege on `id`, so naming any
    column in the aggregate would reintroduce a 42501.
    """

    sql = compiled(
        store.count_statement(
            scope=IDENTIFIER_SCOPE,
            fingerprint="a" * 32,
            cutoff=CUTOFF,
        )
    )

    assert "count(*)" in sql
    assert "source_throttle_attempts.id" not in sql


def test_count_references_only_granted_columns():
    sql = compiled(
        store.count_statement(
            scope=SOURCE_SCOPE,
            fingerprint="b" * 32,
            cutoff=CUTOFF,
        )
    )

    referenced = set(
        re.findall(r"source_throttle_attempts\.(\w+)", sql)
    )

    assert referenced == set(migration.SELECT_COLUMNS)


def test_insert_names_only_granted_columns_and_has_no_returning():
    sql = compiled(
        store.insert_statement(
            scope=IDENTIFIER_SCOPE,
            fingerprint="c" * 32,
        )
    )

    assert "RETURNING" not in sql.upper()
    assert "id" not in _inserted_columns(sql)
    assert _inserted_columns(sql) == set(migration.INSERT_COLUMNS)


def _inserted_columns(sql: str) -> set[str]:
    match = re.search(r"\(([^)]*)\)\s*VALUES", sql, re.IGNORECASE)

    assert match, sql

    return {
        name.strip()
        for name in match.group(1).split(",")
        if name.strip()
    }


def test_store_uses_core_insert_not_orm_add():
    """db.add() is refused by the privilege design.

    A client-side default sends `id`; a server default alone
    makes SQLAlchemy add RETURNING id. Both are refused, so the
    append must be a Core insert.
    """

    source = code_without_prose(
        pathlib.Path(inspect.getfile(store))
    )

    assert "db.add(" not in source
    assert "db.execute(" in source
    assert ".returning(" not in source


def test_store_targets_the_core_table_not_the_mapped_class():
    assert store.TABLE is SourceThrottleAttempt.__table__


def test_insert_suppresses_sqlalchemy_implicit_returning():
    """The regression this phase nearly shipped.

    A Core insert is not enough on its own: SQLAlchemy appends
    RETURNING id to fetch the server-generated primary key, which
    the runtime role cannot read. Only `.inline()` suppresses it.
    """

    table = SourceThrottleAttempt.__table__

    without = insert(table).values(
        scope=IDENTIFIER_SCOPE,
        fingerprint="f" * 32,
    )

    assert "RETURNING" in compiled(without).upper()

    assert (
        "RETURNING"
        not in compiled(
            store.insert_statement(
                scope=IDENTIFIER_SCOPE,
                fingerprint="f" * 32,
            )
        ).upper()
    )


def test_store_uses_inline_to_suppress_returning():
    source = code_without_prose(
        pathlib.Path(inspect.getfile(store))
    )

    assert ".inline()" in source


# ---------------------------------------------------------------
# Neither limiter reads the audit log any more
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "module",
    [login_throttle, login_source_throttle],
)
def test_limiter_no_longer_queries_the_audit_table(module):
    source = inspect.getsource(module)
    tree = ast.parse(source)

    # An AuditEvent attribute read inside a select() is what the
    # defect looked like. Appending one is still required by D-1,
    # so the assertion targets reads, not the name itself.
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        if not (
            isinstance(node.func, ast.Name)
            and node.func.id == "select"
        ):
            continue

        rendered = ast.unparse(node)

        assert "AuditEvent" not in rendered, rendered


@pytest.mark.parametrize(
    "module",
    [login_throttle, login_source_throttle],
)
def test_limiter_still_appends_the_forensic_audit_event(module):
    """Decision D-1.

    The counter row is what the limiter reads. The audit event is
    the only durable evidence of a failed login, so it stays.
    """

    source = inspect.getsource(module)

    assert "AuditEvent(" in source
    assert "db.add(" in source


@pytest.mark.parametrize(
    "module",
    [login_throttle, login_source_throttle],
)
def test_limiter_counts_through_the_store(module):
    source = inspect.getsource(module)

    assert "count_recent_attempts(" in source
    assert "record_attempt(" in source


@pytest.mark.parametrize(
    "module",
    [login_throttle, login_source_throttle],
)
def test_limiter_still_takes_the_advisory_lock_before_counting(
    module,
):
    enforce = (
        module.enforce_login_attempt_limit
        if hasattr(module, "enforce_login_attempt_limit")
        else module.enforce_login_source_limit
    )

    source = _function_code(enforce)

    lock = source.index("pg_advisory_xact_lock")
    count = source.index("count_recent_attempts")

    assert lock < count


# ---------------------------------------------------------------
# Thresholds and windows are unchanged
# ---------------------------------------------------------------


def test_identifier_threshold_and_window_are_unchanged():
    assert login_throttle.MAX_FAILED_ATTEMPTS == 5
    assert login_throttle.FAILURE_WINDOW.total_seconds() == 900


def test_source_threshold_and_window_are_unchanged():
    assert login_source_throttle.SOURCE_ATTEMPT_LIMIT == 30
    assert login_source_throttle.SOURCE_WINDOW.total_seconds() == 600


def test_each_limiter_uses_its_own_bucket_scope():
    assert login_throttle.THROTTLE_SCOPE == IDENTIFIER_SCOPE
    assert login_source_throttle.THROTTLE_SCOPE == SOURCE_SCOPE
    assert (
        login_throttle.THROTTLE_SCOPE
        != login_source_throttle.THROTTLE_SCOPE
    )


@pytest.mark.parametrize(
    "module",
    [login_throttle, login_source_throttle],
)
def test_cutoff_is_still_computed_application_side(module):
    """Decision D-3 was not authorized.

    Moving the cutoff into SQL as `now() - interval` would remove
    application/database clock skew, but it is a semantic change
    and was explicitly withheld, so the Python cutoff stays.
    """

    source = code_without_prose(
        pathlib.Path(inspect.getfile(module))
    )

    assert "datetime.now(timezone.utc)" in source
    assert "now() - interval" not in source


def test_window_cutoff_is_passed_as_a_bound_parameter():
    sql = compiled(
        store.count_statement(
            scope=IDENTIFIER_SCOPE,
            fingerprint="d" * 32,
            cutoff=CUTOFF,
        )
    )

    assert "occurred_at >= %(occurred_at_1)s" in sql


# ---------------------------------------------------------------
# Nothing here leaks a fingerprint or a credential
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "module",
    [login_throttle, login_source_throttle, store],
)
def test_no_logging_of_throttle_state(module):
    """No call emits throttle state anywhere.

    Asserted from the call graph rather than from text: the
    substring "print(" also appears inside `login_fingerprint(`
    and `source_fingerprint(`, so a text scan is wrong in both
    directions.
    """

    tree = ast.parse(
        pathlib.Path(inspect.getfile(module)).read_text(
            encoding="utf-8"
        )
    )

    emitted = set()

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        if isinstance(node.func, ast.Name):
            emitted.add(node.func.id)
        elif isinstance(node.func, ast.Attribute):
            emitted.add(node.func.attr)

    for forbidden in (
        "print",
        "info",
        "debug",
        "warning",
        "error",
        "exception",
    ):
        assert forbidden not in emitted


def test_store_exports_no_raw_identifier_helper():
    """The store never sees an email address or an IP.

    It is handed an opaque fingerprint, so a defect in it cannot
    put a raw identifier in the database.
    """

    source = inspect.getsource(store)

    for forbidden in ("email", "ip_address", "client_address"):
        assert forbidden not in source.lower().replace(
            "privacy", ""
        )


def test_select_and_insert_column_tuples_agree_with_the_migration():
    assert store.SELECT_COLUMNS == migration.SELECT_COLUMNS
    assert store.INSERT_COLUMNS == migration.INSERT_COLUMNS


# ---------------------------------------------------------------
# A guard against the obvious regression
# ---------------------------------------------------------------


def test_counting_over_a_column_would_have_been_caught():
    """Demonstrates the assertion in test_count_names_no_column.

    A count over `id` renders the column name, which is exactly
    the shape the privilege design refuses.
    """

    table = SourceThrottleAttempt.__table__

    bad = select(func.count(table.c.id)).select_from(table)

    assert "source_throttle_attempts.id" in compiled(bad)


def test_an_orm_style_insert_with_returning_would_be_caught():
    table = SourceThrottleAttempt.__table__

    bad = (
        insert(table)
        .values(scope=IDENTIFIER_SCOPE, fingerprint="e" * 32)
        .returning(table.c.id)
    )

    assert "RETURNING" in compiled(bad).upper()
