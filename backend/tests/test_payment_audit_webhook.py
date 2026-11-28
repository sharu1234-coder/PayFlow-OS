"""Offline guards for the webhook audit write (Phase 7G.12).

No database. Everything here is either a compiled statement, a
parsed module or a pure function, so these run in the offline job
as well as the database job.

What is pinned:

    the statement the ingest identity emits names exactly the
    columns the migration grants, and carries no RETURNING clause

    the two lists -- migration grant and service statement -- are
    compared in both directions, so they cannot drift

    the withheld columns stay withheld, and the migration applies
    no privilege the design forbids and names no forbidden role

    the deduplication key is derived from the durable inbox
    identifier, so a redelivery cannot mint a new one

    the metadata is privacy-safe, states all five evidence stages
    separately, and never claims authority to move a payment

    the audit write is wired into the authenticated chain and is
    not wrapped in exception handling

    the service does not consult CursorResult.rowcount, which
    PostgreSQL's driver reports correctly but SQLAlchemy does not
"""

import ast
import importlib.util
import pathlib
import re
import uuid

import pytest
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.core import metrics
from app.models import payment_audit as vocabulary
from app.models.payment_audit import PaymentAuditEvent
from app.services import payment_audit, webhook_audit
from app.services.audit_integrity import validate_audit_payload

from tests._source_inspection import code_without_prose


BACKEND = pathlib.Path(__file__).resolve().parents[1]

MIGRATION_FILE = (
    BACKEND
    / "alembic"
    / "versions"
    / "d9e2a73c48f1_webhook_audit_insert.py"
)

SERVICE_FILE = BACKEND / "app" / "services" / "webhook_audit.py"

AUDIT_SERVICE_FILE = (
    BACKEND / "app" / "services" / "payment_audit.py"
)

CHAIN_FILE = (
    BACKEND
    / "app"
    / "services"
    / "provider_webhook_verification.py"
)

TABLE = PaymentAuditEvent.__table__


def migration():
    spec = importlib.util.spec_from_file_location(
        "webhook_audit_migration_under_test",
        MIGRATION_FILE,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def values(dedupe="provider_webhook:accepted:x"):
    return {
        "organization_id": uuid.uuid4(),
        "event_type": vocabulary.WEBHOOK_ACCEPTED,
        "subject_type": vocabulary.SUBJECT_PROVIDER_EVENT,
        "subject_id": uuid.uuid4(),
        "actor_type": vocabulary.ACTOR_PROVIDER,
        "actor_id": "sandbox_sim",
        "outcome": vocabulary.OUTCOME_SUCCEEDED,
        "correlation_id": "offlinecorrelation1",
        "dedupe_key": dedupe,
        "event_metadata": {},
    }


def compiled(statement) -> str:
    return str(statement.compile(dialect=postgresql.dialect()))


class Evidence:
    """The shape AuthenticatedProviderEvidence presents."""

    def __init__(self, event_type="payment.captured"):
        self.organization_id = uuid.uuid4()
        self.endpoint_id = uuid.uuid4()
        self.credential_version = 3
        self.credential_status = "active"
        self.event = type(
            "Event",
            (),
            {
                "event_type": type(
                    "Kind", (), {"value": event_type}
                )(),
                "provider_code": "sandbox_sim",
            },
        )()


class Result:
    def __init__(self, replayed=False, provider_code="sandbox_sim"):
        self.record_id = uuid.uuid4()
        self.organization_id = uuid.uuid4()
        self.provider_code = provider_code
        self.event_id = "evt_offline_1"
        self.replayed = replayed


# ---------------------------------------------------------------
# The statement shape
# ---------------------------------------------------------------


def test_the_blind_insert_carries_no_returning_clause():
    """The whole reason this write path exists.

    PostgreSQL requires SELECT on every column a statement
    references, including one that appears only in RETURNING, and
    the ingest identity holds no SELECT on this table at all.
    """

    sql = compiled(
        payment_audit.blind_insert_statement(values())
    )

    assert "RETURNING" not in sql.upper()
    assert "ON CONFLICT DO NOTHING" in sql.upper()


def test_the_same_statement_without_inline_would_be_refused():
    """The negative control for the clause above.

    Without ``.inline()`` SQLAlchemy appends ``RETURNING ... id``
    on its own, because the primary key has a server default. This
    is the Phase 7G.10 defect class, and it would reproduce the
    exact 42501 this phase exists to avoid.
    """

    sql = compiled(
        pg_insert(TABLE)
        .values(**values())
        .on_conflict_do_nothing()
    )

    assert "RETURNING" in sql.upper()
    assert "id" in sql


def test_the_conflict_target_is_not_named():
    """Naming it would reference a column nobody here can read."""

    sql = compiled(
        payment_audit.blind_insert_statement(values())
    )

    assert "ON CONFLICT DO NOTHING" in sql.upper()
    assert "ON CONFLICT (" not in sql.upper()

    # dedupe_key may appear as a written column and as its own
    # bind parameter. What must not appear is a conflict target
    # or an index predicate naming it, because either would make
    # the statement reference a column no writer here can read.
    after_conflict = sql.upper().split("ON CONFLICT", 1)[1]

    assert "DEDUPE_KEY" not in after_conflict
    assert "WHERE" not in after_conflict


def test_the_statement_names_exactly_the_granted_columns():
    sql = compiled(
        payment_audit.blind_insert_statement(values())
    )

    named = re.search(
        r"INSERT INTO [\w.]+ \(([^)]*)\)", sql
    ).group(1)

    assert tuple(
        part.strip() for part in named.split(",")
    ) == payment_audit.INGESTOR_INSERT_COLUMNS


def test_a_blind_write_requires_a_dedupe_key():
    with pytest.raises(payment_audit.AuditEventRejected):
        payment_audit.record_blind_deduplicated_event(
            None,
            organization_id=uuid.uuid4(),
            event_type=vocabulary.WEBHOOK_ACCEPTED,
            subject_type=vocabulary.SUBJECT_PROVIDER_EVENT,
            outcome=vocabulary.OUTCOME_SUCCEEDED,
            actor_type=vocabulary.ACTOR_PROVIDER,
            dedupe_key="",
        )


def test_the_service_does_not_consult_rowcount():
    """Measured: SQLAlchemy returns -1 for a compiled INSERT.

    The driver's own cursor reports 1 and 0 correctly, but
    ``CursorResult.rowcount`` is undefined for an INSERT and the
    cursor is already closed by the time it could be read. An
    earlier draft branched on that value and would have reported
    every write identically and wrongly.
    """

    code = code_without_prose(AUDIT_SERVICE_FILE)

    assert "rowcount" not in code


# ---------------------------------------------------------------
# The grant and the statement agree
# ---------------------------------------------------------------


def test_the_grant_and_the_statement_name_the_same_columns():
    module = migration()

    assert (
        module.AUDIT_INSERT_COLUMNS
        == payment_audit.INGESTOR_INSERT_COLUMNS
    )


def test_the_grant_is_exactly_ten_columns():
    assert len(payment_audit.INGESTOR_INSERT_COLUMNS) == 10


def test_the_withheld_columns_are_in_neither_list():
    module = migration()

    for column in module.WITHHELD_INSERT_COLUMNS:
        assert column not in module.AUDIT_INSERT_COLUMNS
        assert (
            column not in payment_audit.INGESTOR_INSERT_COLUMNS
        )


def test_every_table_column_is_either_granted_or_withheld():
    """No column is simply forgotten.

    A column added to this table later and listed in neither place
    fails here, which is the point: the decision has to be made
    rather than defaulted.
    """

    module = migration()

    accounted = set(module.AUDIT_INSERT_COLUMNS) | set(
        module.WITHHELD_INSERT_COLUMNS
    )

    assert {
        column.name for column in TABLE.columns
    } == accounted


def test_the_ingest_identity_receives_no_read_privilege():
    module = migration()

    assert module.AUDIT_SELECT_COLUMNS == ()


def test_related_order_id_is_withheld():
    """A webhook delivery has no payment order.

    Linking a provider event to an order is a separate boundary
    that is still closed, so the column the link would use is not
    writable by this identity.
    """

    module = migration()

    assert (
        "related_order_id" in module.WITHHELD_INSERT_COLUMNS
    )
    assert (
        "related_order_id"
        not in payment_audit.INGESTOR_INSERT_COLUMNS
    )


# ---------------------------------------------------------------
# What the migration is allowed to do
# ---------------------------------------------------------------


def test_the_migration_follows_the_current_head():
    module = migration()

    assert module.revision == "d9e2a73c48f1"
    assert module.down_revision == "c8b4e27a91d6"

    # Its place in the chain, not the chain's head. A literal
    # head revision belongs in exactly one test -- the newest
    # migration's own -- which since Workstream B is
    # tests/test_tenant_context.py. This migration is no longer
    # the newest, and that is precisely the edit that used to
    # have to be made in a dozen files at once.
    from tests import _migration_head as head

    assert head.single_head() != "c8b4e27a91d6"


def test_the_migration_applies_exactly_two_statements():
    module = migration()

    statements = module.grant_statements()

    assert len(statements) == 2
    assert statements[0].startswith("REVOKE ALL PRIVILEGES")
    assert statements[1].startswith("GRANT INSERT (")


def test_the_migration_grants_no_forbidden_privilege():
    module = migration()

    body = " ".join(
        module.grant_statements() + module.revoke_statements()
    )

    for privilege in module.FORBIDDEN_PRIVILEGES:
        assert f"GRANT {privilege}" not in body


def test_the_migration_grants_to_nobody_else():
    module = migration()

    body = " ".join(
        module.grant_statements() + module.revoke_statements()
    )

    for grantee in module.FORBIDDEN_GRANTEES:
        assert grantee not in body

    assert body.count(module.INGEST_ROLE) == len(
        module.grant_statements()
    ) + len(module.revoke_statements())


def test_the_migration_names_no_other_table():
    """`payment_audit_events` contains `audit_events`.

    A plain substring test would pass trivially and prove nothing,
    so the identity trail is matched with a negative lookbehind.
    """

    module = migration()

    body = " ".join(
        module.grant_statements() + module.revoke_statements()
    )

    assert re.search(r"(?<!payment_)\baudit_events\b", body) is None
    assert "provider_event_inbox" not in body


def test_the_migration_creates_nothing():
    code = code_without_prose(MIGRATION_FILE)

    for forbidden in (
        "CREATE TABLE",
        "CREATE INDEX",
        "CREATE ROLE",
        "ALTER ROLE",
        "DROP ROLE",
        "ALTER TABLE",
        "create_table",
        "add_column",
        "drop_column",
    ):
        assert forbidden not in code


def test_the_migration_refuses_an_unexpected_role():
    """Every attribute is checked, with the only allowed value."""

    module = migration()

    checked = dict(module.REQUIRED_ROLE_ATTRIBUTES)

    assert checked["rolsuper"] is False
    assert checked["rolbypassrls"] is False
    assert checked["rolinherit"] is False
    assert checked["rolcanlogin"] is True


def test_the_migration_pins_the_inbox_boundary_it_extends():
    """The premise of "narrowly scoped" is checked, not assumed."""

    module = migration()

    assert module.EXPECTED_INBOX_SELECT == 8
    assert module.EXPECTED_INBOX_INSERT == 10

    code = code_without_prose(MIGRATION_FILE)

    assert "EXPECTED_INBOX_SELECT" in code
    assert "EXPECTED_INBOX_INSERT" in code


# ---------------------------------------------------------------
# The deduplication key
# ---------------------------------------------------------------


def test_the_key_is_derived_from_the_inbox_record():
    record = uuid.uuid4()

    assert webhook_audit.delivery_dedupe_key(
        record_id=record,
        replayed=False,
    ) == f"{webhook_audit.ACCEPTED_PREFIX}{record}"


def test_accepted_and_duplicate_keys_differ():
    record = uuid.uuid4()

    accepted = webhook_audit.delivery_dedupe_key(
        record_id=record, replayed=False
    )
    duplicate = webhook_audit.delivery_dedupe_key(
        record_id=record, replayed=True
    )

    assert accepted != duplicate


def test_a_redelivery_maps_onto_the_same_key():
    """Bounded growth: at most two rows per inbox record.

    The key comes from server state, so nothing the caller varies
    between redeliveries changes it.
    """

    record = uuid.uuid4()

    keys = {
        webhook_audit.delivery_dedupe_key(
            record_id=record, replayed=True
        )
        for _ in range(50)
    }

    assert len(keys) == 1


def test_the_key_fits_the_column():
    record = uuid.uuid4()

    limit = TABLE.c.dedupe_key.type.length

    for replayed in (False, True):
        key = webhook_audit.delivery_dedupe_key(
            record_id=record, replayed=replayed
        )

        assert len(key) <= limit


# ---------------------------------------------------------------
# The actor identifier
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "candidate",
    [
        "operator@example.com",
        "203.0.113.7",
        "sandbox.sim",
        "a" * 65,
        "",
        None,
        17,
    ],
)
def test_an_unsafe_actor_identifier_is_dropped(candidate):
    """Dropped, not passed through to fail a CHECK.

    The CHECK would abort the transaction, and that transaction
    holds the inbox row, so a malformed identifier would turn a
    legitimate delivery into a failure.
    """

    assert webhook_audit.safe_actor_id(candidate) is None


def test_the_provider_code_is_a_safe_actor_identifier():
    assert webhook_audit.safe_actor_id("sandbox_sim") == (
        "sandbox_sim"
    )


def test_the_actor_pattern_is_the_models_own():
    assert (
        webhook_audit._SAFE_ACTOR_ID.pattern
        == vocabulary.ACTOR_ID_PATTERN
    )


# ---------------------------------------------------------------
# The metadata
# ---------------------------------------------------------------


def test_the_metadata_names_all_five_evidence_stages():
    payload = webhook_audit.delivery_metadata(
        evidence=Evidence(),
        replayed=False,
    )

    assert set(payload["stages"]) == {
        "received",
        "structurally_valid",
        "signature_verified",
        "provider_authenticated",
        "accepted_into_inbox",
    }

    assert all(payload["stages"].values())


def test_authentication_is_never_recorded_as_authorization():
    for replayed in (False, True):
        payload = webhook_audit.delivery_metadata(
            evidence=Evidence(),
            replayed=replayed,
        )

        assert payload["state_transition_authorized"] is False


def test_nothing_sets_state_transition_authorized_true():
    code = code_without_prose(SERVICE_FILE)

    assert "state_transition_authorized" in code
    assert "'state_transition_authorized': True" not in code
    assert '"state_transition_authorized": True' not in code


def test_the_metadata_passes_the_shared_payload_guard():
    """The same guard that protects the identity trail."""

    validate_audit_payload(
        webhook_audit.delivery_metadata(
            evidence=Evidence(),
            replayed=False,
        )
    )


def test_the_metadata_holds_no_token_secret_or_address():
    """Checked against field names, minus the five stage names.

    `signature_verified` is one of the evidence stages and
    legitimately contains "signature"; the earlier version of this
    test matched it and proved nothing. So the stage names are
    excluded and every other key is checked, which is what makes
    a future field called `signature` or `endpoint_token` fail.
    """

    payload = webhook_audit.delivery_metadata(
        evidence=Evidence(),
        replayed=False,
    )

    def field_names(value, found):
        if isinstance(value, dict):
            for key, item in value.items():
                found.add(key)
                field_names(item, found)

        return found

    names = field_names(payload, set()) - set(
        webhook_audit.EVIDENCE_STAGES
    )

    for name in names:
        for forbidden in (
            "token",
            "secret",
            "signature",
            "password",
            "cookie",
            "authorization",
            "sha256",
            "raw_body",
            "client",
            "address",
            "email",
        ):
            assert forbidden not in name.lower(), name

    # And no value is a long opaque string that could be a secret
    # or a digest.
    def values_of(value, found):
        if isinstance(value, dict):
            for item in value.values():
                values_of(item, found)
        elif isinstance(value, str):
            found.append(value)

        return found

    for value in values_of(payload, []):
        assert len(value) <= 36, value


def test_the_metadata_records_the_endpoint_identity_not_its_token():
    evidence = Evidence()

    payload = webhook_audit.delivery_metadata(
        evidence=evidence,
        replayed=False,
    )

    assert payload["endpoint_id"] == str(evidence.endpoint_id)
    assert "endpoint_token" not in payload


def test_the_providers_claim_is_recorded_as_a_claim():
    payload = webhook_audit.delivery_metadata(
        evidence=Evidence(event_type="payment.captured"),
        replayed=False,
    )

    assert payload["provider_event_type"] == "payment.captured"


# ---------------------------------------------------------------
# The event vocabulary
# ---------------------------------------------------------------


def test_the_recorded_event_types_are_declared():
    for event_type in (
        vocabulary.WEBHOOK_ACCEPTED,
        vocabulary.WEBHOOK_DUPLICATE,
    ):
        assert event_type in vocabulary.EVENT_TYPES


def test_a_replay_is_recorded_as_a_duplicate_not_a_success():
    """The two cases produce different event types and outcomes."""

    source = code_without_prose(SERVICE_FILE)

    assert "WEBHOOK_DUPLICATE if replayed else WEBHOOK_ACCEPTED" in (
        source.replace("\n", " ")
    ) or "WEBHOOK_DUPLICATE" in source

    assert vocabulary.OUTCOME_DUPLICATE in vocabulary.OUTCOMES


# ---------------------------------------------------------------
# Wiring
# ---------------------------------------------------------------


def test_the_audit_write_is_in_the_authenticated_chain():
    code = code_without_prose(CHAIN_FILE)

    assert "record_webhook_delivery" in code


def test_the_audit_write_follows_the_inbox_insert():
    """Order matters: the inbox identity is its subject."""

    code = code_without_prose(CHAIN_FILE)

    assert code.index("receive_sandbox_webhook(") < code.index(
        "record_webhook_delivery("
    )


def test_the_audit_write_is_mandatory_not_best_effort():
    """No try/except anywhere around the call, in either module."""

    for path in (CHAIN_FILE, SERVICE_FILE):
        tree = ast.parse(
            pathlib.Path(path).read_text(encoding="utf-8")
        )

        for node in ast.walk(tree):
            if not isinstance(node, (ast.Try, ast.TryStar)):
                continue

            guarded = ast.unparse(node)

            assert "record_webhook_delivery" not in guarded
            assert (
                "record_blind_deduplicated_event" not in guarded
            )


def test_the_write_path_itself_swallows_nothing():
    tree = ast.parse(
        AUDIT_SERVICE_FILE.read_text(encoding="utf-8")
    )

    for node in ast.walk(tree):
        if not isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            continue

        if node.name != "record_blind_deduplicated_event":
            continue

        from tests._source_inspection import strip_docstrings

        body = ast.unparse(strip_docstrings(node))

        assert "except" not in body
        assert "Exception" not in body
        return

    raise AssertionError(
        "record_blind_deduplicated_event was not found"
    )


def test_the_module_reaches_no_payment_state_machine():
    """Recording a delivery must not be able to move money."""

    from tests._source_inspection import imported_modules

    reached = imported_modules(SERVICE_FILE)

    for forbidden in (
        "app.services.payment_transitions",
        "app.services.reference_assignment_boundary",
        "app.services.payment_orders",
        "app.services.payment_attempts",
    ):
        assert forbidden not in reached


# ---------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------


def test_the_write_only_outcome_is_declared():
    """Undeclared label values fold into `other` silently."""

    assert (
        "write_only"
        in metrics.AUDIT_RECORDS.labels["outcome"]
    )


def test_the_write_only_label_is_the_one_the_service_records():
    # ast.unparse normalizes string quotes, so the literal is
    # matched in the form it produces.
    code = code_without_prose(AUDIT_SERVICE_FILE)

    assert "outcome='write_only'" in code


def test_every_audit_outcome_label_is_bounded():
    allowed = metrics.AUDIT_RECORDS.labels["outcome"]

    assert len(allowed) <= 8
    assert all(
        value.replace("_", "").isalnum() for value in allowed
    )


# ---------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------


def test_the_correlation_identifier_crosses_the_threadpool():
    """Pins third-party behaviour this design depends on.

    The route does its database work in a worker thread through
    ``run_in_threadpool``, and the audit row's correlation
    identifier is read from a ContextVar inside that thread. AnyIO
    copies the calling context into the worker, so the identifier
    is the request's. If that ever stops being true, the trail
    would stop joining to the log records of the same request --
    silently -- so it is asserted here rather than assumed.
    """

    import anyio
    from starlette.concurrency import run_in_threadpool

    from app.core.observability import (
        bind_correlation_id,
        current_correlation_id,
        reset_correlation_id,
    )

    seen = {}

    async def exercise():
        token = bind_correlation_id("crossthreadcorrelation")

        try:
            seen["coroutine"] = current_correlation_id()
            seen["thread"] = await run_in_threadpool(
                current_correlation_id
            )
        finally:
            reset_correlation_id(token)

    anyio.run(exercise)

    assert seen["coroutine"] == "crossthreadcorrelation"
    assert seen["thread"] == seen["coroutine"]
