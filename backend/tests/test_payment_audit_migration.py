"""Offline proof of the payment audit trail's design.

Phase 7G.11. No database. Everything here is asserted from the
migration's rendered SQL, the model metadata and the service's
compiled statements.

The live effective-privilege, tenant-isolation and deduplication
measurements are in tests/test_payment_audit_postgres.py.
"""

import ast
import importlib.util
import inspect
import pathlib
import re

import pytest
from sqlalchemy.dialects import postgresql

from tests._source_inspection import code_without_prose

from app.core.model_base import Base
from app.models import payment_audit as vocabulary
from app.models.payment_audit import PaymentAuditEvent
from app.services import payment_audit
from app.services import payment_attempts, payment_orders
from app.services import payment_transitions


QUALIFIED = "payflow.payment_audit_events"

# The IDENTITY audit table. Matched with a negative lookbehind
# because `payment_audit_events` contains it as a substring, and
# a plain containment check would flag this phase's own table.
IDENTITY_AUDIT = re.compile(r"(?<!payment_)audit_events")

IDENTITY_AUDIT_MODEL = re.compile(r"(?<!Payment)AuditEvent")

MIGRATION_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "c8b4e27a91d6_payment_audit_trail.py"
)


def load_migration():
    spec = importlib.util.spec_from_file_location(
        "payment_audit_trail_migration",
        MIGRATION_PATH,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


migration = load_migration()


def compiled(statement) -> str:
    return str(
        statement.compile(dialect=postgresql.dialect())
    )


def _executable_source(path) -> str:
    return code_without_prose(path)


# ---------------------------------------------------------------
# Chain position
# ---------------------------------------------------------------


def test_revision_follows_the_throttle_store():
    assert migration.revision == "c8b4e27a91d6"
    assert migration.down_revision == "a6d1f94c73b2"
    assert migration.branch_labels is None
    assert migration.depends_on is None


def test_the_chain_still_has_exactly_one_head():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    config = Config(
        str(
            pathlib.Path(__file__).resolve().parents[1]
            / "alembic.ini"
        )
    )

    script = ScriptDirectory.from_config(config)

    # Exactly one head is the invariant. The specific
    # revision is not: pinning it meant editing a dozen
    # unrelated files on every migration. See
    # tests/_migration_head.py.
    assert len(list(script.get_heads())) == 1


# ---------------------------------------------------------------
# The identity audit boundary is untouched by construction
# ---------------------------------------------------------------


def test_no_statement_in_the_migration_names_the_audit_table():
    """The strongest available form of "the boundary is intact".

    The module docstring explains at length why audit_events
    could not carry these events. No executable line may mention
    it, so this migration cannot alter an audit grant even by
    accident.
    """

    source = _executable_source(MIGRATION_PATH)

    assert not IDENTITY_AUDIT.search(source), (
        "an executable line names the identity audit table"
    )

    # And the table it does name is this phase's own.
    assert "payment_audit_events" in source


def test_rendered_sql_never_names_the_audit_table():
    for statement in (
        migration.grant_statements() + migration.revoke_statements()
    ):
        assert not IDENTITY_AUDIT.search(statement), statement


def test_the_service_never_touches_the_identity_audit_table():
    source = _executable_source(
        pathlib.Path(inspect.getfile(payment_audit))
    )

    assert not IDENTITY_AUDIT.search(source)

    # PaymentAuditEvent and the service's own exception names
    # are fine; a bare AuditEvent would mean this service writes
    # to the identity trail as well.
    for match in IDENTITY_AUDIT_MODEL.finditer(source):
        start = match.start()
        preceding = source[max(0, start - 24):start]

        assert preceding.endswith(
            ("Payment", "'", '"', "Rejected")
        ) or "AuditEventRejected" in source[start:start + 20], (
            f"unexpected identity audit reference: "
            f"{source[max(0, start - 40):start + 40]!r}"
        )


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


def _sql_literals():
    tree = ast.parse(MIGRATION_PATH.read_text(encoding="utf-8"))

    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value.strip().upper().startswith(SQL_VERBS)
    ]


def test_no_sql_in_the_migration_manages_a_role():
    for statement in _sql_literals() + list(
        migration.grant_statements()
        + migration.revoke_statements()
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
    statements = migration.grant_statements()

    assert len(statements) == 3
    assert statements[0].startswith("REVOKE ALL PRIVILEGES")
    assert statements[1].startswith("GRANT SELECT (")
    assert statements[2].startswith("GRANT INSERT (")

    for statement in statements:
        assert QUALIFIED in statement


@pytest.mark.parametrize(
    "privilege", migration.FORBIDDEN_PRIVILEGES
)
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
            continue

        assert grantee not in statement


def test_only_the_runtime_role_is_a_grantee():
    for statement in migration.grant_statements():
        if statement.startswith("GRANT"):
            assert statement.endswith("TO payflow_runtime")


def test_id_and_occurred_at_are_not_insertable():
    """So a caller cannot choose a key or backdate an event."""

    assert "id" in migration.WITHHELD_FROM_INSERT
    assert "occurred_at" in migration.WITHHELD_FROM_INSERT


def test_dedupe_key_is_writable_but_not_readable():
    """Writing it recognises a duplicate; reading it is not needed.

    Withholding the read also means a merchant cannot enumerate
    provider event identifiers through the audit trail.
    """

    assert "dedupe_key" in migration.INSERT_COLUMNS
    assert "dedupe_key" in migration.WITHHELD_FROM_SELECT


def test_organization_id_is_readable_because_it_is_a_predicate():
    """Phase 7G.9's lesson, applied.

    PostgreSQL requires SELECT on a column that appears only in
    WHERE, so a tenant-scoped read needs it granted.
    """

    assert "organization_id" in migration.SELECT_COLUMNS


def test_withheld_sets_are_the_complement_of_the_granted_sets():
    for granted, withheld in (
        (migration.SELECT_COLUMNS, migration.WITHHELD_FROM_SELECT),
        (migration.INSERT_COLUMNS, migration.WITHHELD_FROM_INSERT),
    ):
        assert set(granted) | set(withheld) == set(
            migration.ALL_COLUMNS
        )
        assert not set(granted) & set(withheld)


def test_migration_column_lists_match_the_model():
    table = Base.metadata.tables[QUALIFIED]

    assert set(migration.ALL_COLUMNS) == set(table.c.keys())


def test_service_read_columns_match_the_select_grant():
    assert set(payment_audit.READ_COLUMN_NAMES) == set(
        migration.SELECT_COLUMNS
    )


# ---------------------------------------------------------------
# Downgrade
# ---------------------------------------------------------------


def _function_code(function) -> str:
    from tests._source_inspection import strip_docstrings

    return ast.unparse(
        strip_docstrings(ast.parse(inspect.getsource(function)))
    )


def test_downgrade_revokes_then_drops_only_the_new_objects():
    source = _function_code(migration.downgrade)

    revoke = source.index("revoke_statements")
    drop = source.index("drop_table")

    assert revoke < drop

    assert "DEDUPE_INDEX" in source
    assert "TENANT_TIME_INDEX" in source
    assert "SUBJECT_INDEX" in source

    for other in (
        "audit_events",
        "users",
        "organizations",
        "payment_orders",
        "payment_attempts",
        "provider_event_inbox",
        "login_throttle_attempts",
    ):
        assert other not in source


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


def test_precondition_gate_checks_memberships_recursively():
    source = inspect.getsource(migration.check_preconditions)

    assert "RECURSIVE" in source
    assert "pg_auth_members" in source
    assert "pg_db_role_setting" in source


# ---------------------------------------------------------------
# Schema shape
# ---------------------------------------------------------------


def test_organization_id_is_not_nullable():
    """Unlike audit_events, where it is.

    A tenant-scoped trail needs the tenant guaranteed present.
    """

    table = Base.metadata.tables[QUALIFIED]

    assert table.c.organization_id.nullable is False


def test_the_tenant_column_has_a_restricting_foreign_key():
    table = Base.metadata.tables[QUALIFIED]

    keys = list(table.c.organization_id.foreign_keys)

    assert len(keys) == 1
    assert keys[0].target_fullname == "payflow.organizations.id"
    assert keys[0].ondelete == "RESTRICT"


def test_id_and_occurred_at_are_server_generated():
    table = Base.metadata.tables[QUALIFIED]

    assert table.c.id.server_default is not None
    assert table.c.occurred_at.server_default is not None


def load_checkout_migration():
    """Phase 7G.16's widening of the event-type CHECK.

    The event vocabulary now has two authors: c8b4e27a91d6 wrote
    the original seventeen types, and c5d9b02e8a14 widened the
    constraint to twenty-two for hosted checkout and merchant
    credential events. The model must agree with whichever
    migration last rewrote the constraint, which is this one.
    """

    path = (
        MIGRATION_PATH.parent
        / "c5d9b02e8a14_checkout_sessions.py"
    )

    spec = importlib.util.spec_from_file_location(
        "checkout_sessions_migration",
        path,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


checkout_migration = load_checkout_migration()


def load_refund_migration():
    """Phase 7G.17's widening of both audit CHECKs.

    b4e8c2f71a05 is now the last migration to rewrite the
    event-type constraint, taking it from twenty-three to
    twenty-seven, and the first to rewrite the subject-type
    constraint at all, taking it from four to five. The model
    must agree with it.
    """

    path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "b4e8c2f71a05_payment_refunds.py"
    )

    spec = importlib.util.spec_from_file_location(
        "payment_refunds_migration",
        path,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


refund_migration = load_refund_migration()


def load_event_type_migration():
    """The migration that LAST rewrote the event-type CHECK.

    Phase 7G.19's e6b2f04d8a17, which widened it by exactly one
    value for `checkout_session.denied`. Loaded separately from
    the refund migration, which owned that CHECK before it, so
    the delta between the two can be pinned rather than assumed.
    """

    import importlib.util

    path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "e6b2f04d8a17_checkout_session_denied_audit.py"
    )

    spec = importlib.util.spec_from_file_location(
        "event_type_migration_under_test", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


event_type_migration = load_event_type_migration()


def test_every_vocabulary_is_closed_and_matches_the_migration():
    """The model agrees with the migration that owns each list.

    Event types come from the Phase 7G.16 migration, because it
    is the one that last wrote that CHECK. The other three lists
    are still owned by the original migration and are compared
    against it, so widening one of those without a migration
    would fail here.
    """

    # Phase 7G.19 moved the authorship of this one CHECK again.
    assert (
        vocabulary.EVENT_TYPES
        == event_type_migration.EVENT_TYPES
    )

    # And the delta against the previous author is pinned to
    # exactly one value, so a future widening cannot slip a
    # second event type in beside it unnoticed.
    assert (
        event_type_migration.PREVIOUS_EVENT_TYPES
        == refund_migration.EVENT_TYPES
    )
    assert (
        set(event_type_migration.EVENT_TYPES)
        - set(refund_migration.EVENT_TYPES)
        == {"checkout_session.denied"}
    )

    # Subject types acquired a second author in Phase 7G.17.
    assert (
        vocabulary.SUBJECT_TYPES
        == refund_migration.SUBJECT_TYPES
    )

    # These two still have exactly one author.
    assert vocabulary.ACTOR_TYPES == migration.ACTOR_TYPES
    assert vocabulary.OUTCOMES == migration.OUTCOMES


def test_the_widening_kept_every_original_event_type():
    """Phase 7G.16 added five types and removed none.

    An `IN` list is safe to widen and unsafe to narrow: a removed
    value makes every recorded row holding it violate the
    constraint. This asserts the original seventeen survived, and
    that the new list is exactly those plus five.
    """

    original = set(migration.EVENT_TYPES)
    widened = set(checkout_migration.EVENT_TYPES)

    assert len(original) == 17
    assert original <= widened
    assert len(widened - original) == 6

    assert widened - original == {
        "checkout_session.created",
        # Added mid-phase, once the live journey test showed that
        # a payer's action was recorded nowhere at all: the
        # attempt's facts are attributed to the provider, and no
        # row said an anonymous holder of a valid checkout token
        # had caused them.
        "checkout_session.completed",
        "checkout_session.cancelled",
        "credential.issued",
        "credential.rotated",
        "credential.revoked",
    }

    # And the migration's own restated copy of the prior list
    # matches what the prior migration actually wrote, so its
    # downgrade restores the real thing rather than a guess.
    assert (
        checkout_migration.LEGACY_EVENT_TYPES
        == migration.EVENT_TYPES
    )


def test_the_second_widening_kept_every_earlier_type():
    """Phase 7G.17 added four types and removed none.

    The same property the previous test asserts for the first
    widening, asserted for the second, so the chain
    17 -> 23 -> 27 has no gap in which a value could be dropped.
    """

    earlier = set(checkout_migration.EVENT_TYPES)
    widened = set(refund_migration.EVENT_TYPES)

    assert len(earlier) == 23
    assert earlier <= widened
    assert len(widened) == 27

    assert widened - earlier == {
        # Recorded before any provider is asked, so an
        # abandoned or crashed refund still leaves evidence
        # that it was attempted.
        "refund.requested",
        # A refusal by policy -- the one a merchant disputes.
        "refund.denied",
        "refund.succeeded",
        "refund.failed",
    }

    # Its restated copy of the prior list matches what the prior
    # migration actually wrote, so its downgrade restores the
    # real thing rather than a guess.
    assert (
        refund_migration.LEGACY_EVENT_TYPES
        == checkout_migration.EVENT_TYPES
    )

    assert (
        refund_migration.LEGACY_SUBJECT_TYPES
        == migration.SUBJECT_TYPES
    )


def test_the_refund_subject_type_exists():
    """A refund audit row names a refund, not its attempt.

    Phase 7G.17 is the first to widen the subject vocabulary.
    Recording a refund against `payment_attempt` would have
    avoided the migration, and would have made every refund
    event ambiguous about which refund it described.
    """

    assert vocabulary.SUBJECT_PAYMENT_REFUND == "payment_refund"
    assert (
        vocabulary.SUBJECT_PAYMENT_REFUND
        in vocabulary.SUBJECT_TYPES
    )
    assert len(vocabulary.SUBJECT_TYPES) == 5


def test_the_required_event_coverage_exists():
    """Every lifecycle Phase 7G.11 asked for has an event type."""

    types = set(vocabulary.EVENT_TYPES)

    for required in (
        # 1. payment order lifecycle
        "payment_order.created",
        "payment_order.replayed",
        "payment_order.denied",
        # 2. payment attempt lifecycle
        "payment_attempt.created",
        "payment_attempt.cancelled",
        # 3. payment state transitions
        "payment_transition.applied",
        "payment_transition.duplicate",
        "payment_transition.denied",
        # 4. webhook ingestion and processing
        "provider_webhook.accepted",
        "provider_webhook.duplicate",
        "provider_webhook.rejected",
        "provider_webhook.processed",
        # 5. authorization decisions
        "security.authorization_denied",
    ):
        assert required in types, required


def test_actor_types_include_non_human_actors():
    """The dimension audit_events cannot express.

    Its actor_user_id is a foreign key into users, so a provider
    or a sweeper cannot be recorded there at all.
    """

    assert vocabulary.ACTOR_PROVIDER in vocabulary.ACTOR_TYPES
    assert vocabulary.ACTOR_SYSTEM in vocabulary.ACTOR_TYPES
    assert vocabulary.ACTOR_ANONYMOUS in vocabulary.ACTOR_TYPES


def test_the_actor_id_pattern_refuses_an_email_or_address():
    pattern = re.compile(vocabulary.ACTOR_ID_PATTERN)

    assert pattern.fullmatch("a3f5c9e1-2b4d-4c6e-8a0b-1d2e3f4a5b6c")
    assert pattern.fullmatch("sandbox_sim")
    assert pattern.fullmatch("key_abc123")

    # An `@` or a `.` is outside the character class, so an
    # email address and a dotted IP literal are both refused by
    # the database CHECK.
    assert not pattern.fullmatch("merchant@example.com")
    assert not pattern.fullmatch("192.0.2.42")


def test_the_correlation_pattern_matches_the_logging_one():
    """So an identifier that was logged can be found here."""

    from app.core.observability import safe_correlation_id

    pattern = re.compile(vocabulary.CORRELATION_PATTERN)

    generated = safe_correlation_id(None)

    assert pattern.fullmatch(generated)
    assert pattern.fullmatch(safe_correlation_id("abc-123_XYZ"))


def test_the_dedupe_index_is_unique_and_partial():
    table = Base.metadata.tables[QUALIFIED]

    matching = [
        index
        for index in table.indexes
        if index.name == "uq_payment_audit_events_dedupe_key"
    ]

    assert len(matching) == 1

    index = matching[0]

    assert index.unique is True
    assert "postgresql_where" in index.dialect_kwargs


def test_the_expected_indexes_exist():
    table = Base.metadata.tables[QUALIFIED]
    names = {index.name for index in table.indexes}

    assert migration.DEDUPE_INDEX in names
    assert migration.TENANT_TIME_INDEX in names
    assert migration.SUBJECT_INDEX in names


def test_repr_renders_no_actor_or_metadata():
    """A model repr can reach a log line."""

    event = PaymentAuditEvent(
        event_type=vocabulary.ORDER_CREATED,
        outcome=vocabulary.OUTCOME_SUCCEEDED,
        actor_id="a3f5c9e1-2b4d-4c6e-8a0b-1d2e3f4a5b6c",
        event_metadata={"secret_note": "value"},
    )

    rendered = repr(event)

    assert "a3f5c9e1" not in rendered
    assert "secret_note" not in rendered


# ---------------------------------------------------------------
# The service's compiled statements
# ---------------------------------------------------------------


def test_the_insert_names_only_granted_columns():
    statement = payment_audit.insert_statement(
        {
            name: None
            for name in migration.INSERT_COLUMNS
        }
    )

    sql = compiled(statement)

    match = re.search(r"\(([^)]*)\)\s*VALUES", sql, re.IGNORECASE)

    assert match, sql

    named = {
        name.strip() for name in match.group(1).split(",")
    }

    assert named == set(migration.INSERT_COLUMNS)


def test_the_mandatory_insert_has_no_returning():
    """Same trap as Phase 7G.10.

    SQLAlchemy appends RETURNING id to fetch the server key.
    Here `id` happens to be readable, but keeping both insert
    paths shaped the same way removes the question.
    """

    sql = compiled(
        payment_audit.insert_statement(
            {name: None for name in migration.INSERT_COLUMNS}
        )
    )

    assert "RETURNING" not in sql.upper()


def test_the_read_projects_columns_not_the_entity():
    """An entity select reads every mapped column.

    That would include `dedupe_key`, which is withheld from the
    read grant, so the query would be refused with 42501.
    """

    source = _executable_source(
        pathlib.Path(inspect.getfile(payment_audit))
    )

    assert "select(*READ_COLUMNS)" in source
    assert "select(PaymentAuditEvent)" not in source


def test_the_read_columns_exclude_the_dedupe_key():
    assert "dedupe_key" not in payment_audit.READ_COLUMN_NAMES


def test_mandatory_record_has_no_exception_handling():
    """The property that makes the audit non-optional.

    If the write could be swallowed, a payment operation could
    succeed unrecorded. The function must let the error reach
    the caller so the caller's transaction aborts.
    """

    source = _function_code(payment_audit.record_event)

    assert "try" not in source
    assert "except" not in source


def test_the_deduplicated_write_uses_on_conflict_do_nothing():
    source = _function_code(
        payment_audit.record_deduplicated_event
    )

    assert "on_conflict_do_nothing" in source

    # Untargeted, deliberately. Naming the arbiter would
    # reference `dedupe_key` in the statement and so require
    # SELECT on it, which is measured as refused with 42501.
    assert "index_elements" not in source
    assert "index_where" not in source


def test_the_deduplicated_write_returns_the_inserted_id():
    """How the service knows whether a row was written."""

    source = _function_code(
        payment_audit.record_deduplicated_event
    )

    assert "returning" in source
    assert "scalar_one_or_none" in source


# ---------------------------------------------------------------
# Call-site coverage
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("module", "event"),
    [
        (payment_orders, "ORDER_CREATED"),
        (payment_attempts, "ATTEMPT_CREATED"),
        (payment_transitions, "TRANSITION_APPLIED"),
        (payment_transitions, "TRANSITION_DUPLICATE"),
    ],
)
def test_the_service_records_its_lifecycle_event(module, event):
    source = _executable_source(
        pathlib.Path(inspect.getfile(module))
    )

    assert event in source


@pytest.mark.parametrize(
    "module",
    [payment_orders, payment_attempts, payment_transitions],
)
def test_the_audit_write_is_not_wrapped_in_a_try(module):
    """Transactional consistency, asserted structurally.

    A payment service that caught the audit failure would let
    the business operation commit without its record.
    """

    tree = ast.parse(
        pathlib.Path(inspect.getfile(module)).read_text(
            encoding="utf-8"
        )
    )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue

        rendered = ast.unparse(node)

        assert "record_event" not in rendered, (
            "an audit write inside a try/except could let the "
            "business operation succeed unrecorded"
        )


@pytest.mark.parametrize(
    "module",
    [payment_orders, payment_attempts, payment_transitions],
)
def test_no_payment_service_logs_sensitive_metadata(module):
    """The metadata dicts carry no identifier or credential."""

    source = _executable_source(
        pathlib.Path(inspect.getfile(module))
    )

    for forbidden in (
        "password",
        "token",
        "secret",
        "merchant_order_reference=order.merchant_order_reference,\n"
        "            event_metadata",
    ):
        assert forbidden not in source


def test_the_trail_and_the_identity_trail_share_no_event_type():
    """No duplicate audit system: the two vocabularies disjoin.

    Identity events keep going to audit_events; payment and
    webhook events go here. Nothing is written to both.
    """

    identity_actions = set()

    for module in (
        "app/api/auth.py",
        "app/api/session.py",
        "app/services/email_verification.py",
        "app/services/invitation_acceptance.py",
        "app/services/invitation_issuance.py",
        "app/services/membership_management.py",
        "app/services/membership_revocation.py",
        "app/services/session_auth.py",
        "app/services/login_throttle.py",
        "app/services/login_source_throttle.py",
    ):
        source = (
            pathlib.Path(__file__).resolve().parents[1] / module
        ).read_text(encoding="utf-8")

        identity_actions.update(
            re.findall(r'"(identity\.[a-z_.]+)"', source)
        )

    assert identity_actions, "expected identity actions to exist"
    assert not identity_actions & set(vocabulary.EVENT_TYPES)
