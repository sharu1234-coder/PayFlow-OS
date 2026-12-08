"""The inbox-write identity's exact read and write surface.

Phase 7G.6E. The privilege proposal in
docs/security/WEBHOOK_INGEST_IDENTITY.md claims a specific set of
columns. These tests derive that set from the statements the
service actually emits, so the proposal and the code cannot drift
apart silently.

Nothing here connects to a database. The statements are compiled
for the PostgreSQL dialect and captured from a recording session,
which is how the column lists are measured rather than asserted
from the model definition. The ORM model lists twelve columns;
the whole point of this file is that the service touches fewer.

Two properties are worth naming because they are easy to lose:

    PostgreSQL requires SELECT privilege on every column a query
    references, including columns appearing only in WHERE. So
    moving a comparison from Python into SQL would narrow
    nothing - the predicate would still need the grant. The live
    proof is in test_webhook_ingest_privileges_postgres.py.

    An ORM entity select reads all twelve columns, and an ORM
    instance can be expired and silently re-read later in the
    same transaction. A column projection returns a Row, which
    cannot.
"""

import hashlib
import hmac
import json
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from sqlalchemy.dialects import postgresql

import app.services.webhook_inbox as inbox

from tests._source_inspection import code_without_prose


ORG = UUID("11111111-1111-4111-8111-111111111111")
SECRET = b"ingest-projection-key-" + b"z" * 32
NOW = 2_000_000_000

DIALECT = postgresql.dialect()

TABLE = "payflow.provider_event_inbox"

# The proposal, restated as data and compared in both directions
# against what the service emits.
PROPOSED_INSERT_COLUMNS = (
    "id",
    "organization_id",
    "provider_code",
    "event_id",
    "event_type",
    "provider_object_id",
    "occurred_at",
    "signed_at",
    "payload_sha256",
    "status",
)

PROPOSED_SELECT_COLUMNS = (
    "id",
    "organization_id",
    "provider_code",
    "event_id",
    "event_type",
    "provider_object_id",
    "occurred_at",
    "payload_sha256",
)

ALL_MODEL_COLUMNS = frozenset(
    column.name
    for column in inbox.VerifiedProviderEvent.__table__.columns
)

# Withheld from reading entirely.
WITHHELD_FROM_SELECT = (
    "signed_at",
    "status",
    "received_at",
    "processed_at",
)

# Withheld from writing entirely.
WITHHELD_FROM_INSERT = ("received_at", "processed_at")


# ---------------------------------------------------------------
# A delivery, and a session that records what the service does
# ---------------------------------------------------------------


def signed_delivery(
    *,
    organization_id=ORG,
    event_id="evt_projection_001",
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
            provider_object_id or "sim_pay_" + "b" * 32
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


class WithheldColumnRead(AssertionError):
    """The service read a column the proposal does not grant."""


class StoredRow:
    """A Row whose withheld columns are not merely absent.

    Reading one raises instead of returning None, so a service
    that quietly starts consulting `processed_at` fails the test
    rather than comparing successfully against a default.
    """

    def __init__(self, values):
        self._values = dict(values)

    def __getattr__(self, name):
        if name in WITHHELD_FROM_SELECT:
            raise WithheldColumnRead(name)

        try:
            return self._values[name]
        except KeyError:
            raise AttributeError(name) from None


class Result:
    __slots__ = ("_value",)

    def __init__(self, value):
        self._value = value

    def scalar_one_or_none(self):
        return self._value

    def one_or_none(self):
        return self._value


class RecordingSession:
    """Captures every statement the service hands the session.

    The stored row is built from the insert's own bound
    parameters, so a replay is consistent by construction and a
    conflict has to be introduced deliberately.
    """

    def __init__(self, *, inserted_id, stored_id, mutate):
        self.statements = []
        self._inserted_id = inserted_id
        self._stored_id = stored_id
        self._mutate = mutate
        self._pending = []

    def execute(self, statement, *args, **kwargs):
        compiled = statement.compile(dialect=DIALECT)

        self.statements.append(
            SimpleNamespace(
                sql=str(compiled),
                params=dict(compiled.params),
            )
        )

        if len(self.statements) == 1:
            self._plan(dict(compiled.params))

        if not self._pending:
            raise AssertionError(
                "The service issued an unexpected statement"
            )

        return self._pending.pop(0)

    def _plan(self, params):
        # The model's Python-side default for `id` is evaluated
        # at execution, not at compile time, so the compiled
        # bind is present but empty. Stand in for the value the
        # driver would have supplied.
        row_id = params.get("id") or uuid4()

        if self._inserted_id is False:
            # ON CONFLICT DO NOTHING returned no row.
            inserted = None
        elif self._inserted_id is None:
            inserted = row_id
        else:
            inserted = self._inserted_id

        if self._stored_id is False:
            stored = None
        else:
            values = {
                name: params[name]
                for name in PROPOSED_SELECT_COLUMNS
            }

            values["id"] = (
                row_id
                if self._stored_id is None
                else self._stored_id
            )

            if self._mutate is not None:
                values.update(self._mutate)

            stored = StoredRow(values)

        self._pending = [Result(inserted), Result(stored)]

    def scalar(self, *args, **kwargs):
        raise AssertionError(
            "Session.scalar emits an un-captured statement"
        )

    def commit(self):
        raise AssertionError("The service must not commit")

    def rollback(self):
        raise AssertionError("The service must not roll back")


DEVELOPMENT = SimpleNamespace(
    app_env="development",
    sandbox_payment_attempts_enabled=True,
)


def run(
    request,
    *,
    inserted_id=None,
    stored_id=None,
    mutate=None,
    settings=DEVELOPMENT,
):
    """Run the service against a recording session.

    `inserted_id=False` simulates ON CONFLICT DO NOTHING finding
    an existing row. `stored_id=False` simulates the read-back
    finding nothing.
    """

    session = RecordingSession(
        inserted_id=inserted_id,
        stored_id=stored_id,
        mutate=mutate,
    )

    result = None
    error = None

    try:
        result = inbox.receive_sandbox_webhook(
            session,
            settings=settings,
            **request,
        )
    except Exception as exc:  # noqa: BLE001 - returned, not swallowed
        error = exc

    return session, result, error


def columns_of_insert(sql):
    opening = sql.index("(") + 1
    closing = sql.index(")", opening)

    return tuple(
        name.strip() for name in sql[opening:closing].split(",")
    )


def columns_of_select(sql):
    body = sql[len("SELECT "):sql.index("FROM ")]

    return tuple(
        name.strip().split(".")[-1]
        for name in body.strip().split(",")
    )


# ---------------------------------------------------------------
# 1. The emitted statements are exactly two, and exactly these
# ---------------------------------------------------------------


def test_the_service_issues_exactly_two_statements():
    session, result, error = run(signed_delivery())

    assert error is None, error
    assert len(session.statements) == 2

    assert session.statements[0].sql.startswith(
        f"INSERT INTO {TABLE} ("
    )
    assert session.statements[1].sql.startswith("SELECT ")
    assert result.replayed is False


def test_the_insert_names_exactly_the_proposed_columns():
    session, _, error = run(signed_delivery())

    assert error is None, error
    assert (
        columns_of_insert(session.statements[0].sql)
        == PROPOSED_INSERT_COLUMNS
    )
    assert tuple(inbox.INSERT_COLUMNS) == PROPOSED_INSERT_COLUMNS


def test_the_insert_names_id_because_the_model_defaults_it():
    # A grant derived from "columns without a default" would omit
    # `id`, and the insert would then fail with
    # insufficient_privilege at runtime. This is exactly why the
    # proposal is derived from compiled SQL, not from the model.
    session, _, error = run(signed_delivery())

    assert error is None, error
    assert "id" in columns_of_insert(session.statements[0].sql)
    assert "id" in session.statements[0].params

    # The fact that makes the grant necessary: the column has a
    # client-side default, so SQLAlchemy names it rather than
    # letting the server default fill it in.
    column = inbox.VerifiedProviderEvent.__table__.c.id

    assert column.default is not None
    assert column.server_default is not None


def test_the_read_back_projects_exactly_the_proposed_columns():
    session, _, error = run(signed_delivery())

    assert error is None, error
    assert (
        columns_of_select(session.statements[1].sql)
        == PROPOSED_SELECT_COLUMNS
    )
    assert (
        tuple(inbox.READ_BACK_COLUMN_NAMES)
        == PROPOSED_SELECT_COLUMNS
    )


def test_the_read_back_is_strictly_narrower_than_the_model():
    session, _, error = run(signed_delivery())

    assert error is None, error

    projected = frozenset(
        columns_of_select(session.statements[1].sql)
    )

    assert projected < ALL_MODEL_COLUMNS
    assert len(ALL_MODEL_COLUMNS) == 12
    assert len(projected) == 8


def test_the_returning_clause_asks_only_for_the_identifier():
    session, _, error = run(signed_delivery())

    assert error is None, error
    assert session.statements[0].sql.endswith(
        f"RETURNING {TABLE}.id"
    )


# ---------------------------------------------------------------
# 2. Withheld columns appear nowhere they must not
# ---------------------------------------------------------------


@pytest.mark.parametrize("column", WITHHELD_FROM_SELECT)
def test_a_withheld_column_is_never_read(column):
    session, _, error = run(signed_delivery())

    assert error is None, error
    assert column not in columns_of_select(
        session.statements[1].sql
    )


@pytest.mark.parametrize("column", WITHHELD_FROM_INSERT)
def test_a_withheld_column_is_never_written(column):
    session, _, error = run(signed_delivery())

    assert error is None, error
    assert column not in columns_of_insert(
        session.statements[0].sql
    )


def test_reading_a_withheld_column_would_fail_the_test():
    # Guards the guard: the stored row raises on every withheld
    # column, so a service that consulted one could not pass the
    # tests above by accident.
    row = StoredRow({"id": uuid4()})

    for column in WITHHELD_FROM_SELECT:
        with pytest.raises(WithheldColumnRead):
            getattr(row, column)


def test_the_conflict_comparison_never_consults_signed_at():
    # A provider may legitimately re-sign the same event, so
    # signed_at is excluded from the comparison by design. The
    # stored row raises if it is read, so a passing run is the
    # proof.
    session, result, error = run(signed_delivery())

    assert error is None, error
    assert result.replayed is False
    assert "signed_at" not in columns_of_select(
        session.statements[1].sql
    )


def test_the_receipt_does_not_expose_processing_state():
    _, result, error = run(signed_delivery())

    assert error is None, error

    fields = frozenset(
        inbox.WebhookInboxResult.__dataclass_fields__
    )

    assert "status" not in fields
    assert "processed_at" not in fields
    assert not hasattr(result, "status")
    assert not hasattr(result, "processed_at")


def test_the_service_source_holds_no_entity_select():
    code = code_without_prose("app/services/webhook_inbox.py")

    assert "select(VerifiedProviderEvent)" not in code
    assert "READ_BACK_COLUMNS" in code


# ---------------------------------------------------------------
# 3. No statement needs a privilege beyond the proposal
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "forbidden",
    [
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "FOR SHARE",
        "LOCK ",
        "PG_ADVISORY",
        "NEXTVAL",
        "CURRVAL",
        "SETVAL",
    ],
)
def test_no_statement_requires_a_wider_privilege(forbidden):
    session, _, error = run(signed_delivery())

    assert error is None, error

    for statement in session.statements:
        assert forbidden not in statement.sql.upper()


def test_the_conflict_decision_is_the_unique_constraint():
    session, _, error = run(signed_delivery())

    assert error is None, error

    insert_sql = session.statements[0].sql

    assert (
        "ON CONFLICT ON CONSTRAINT "
        "uq_provider_event_inbox_identity DO NOTHING"
        in insert_sql
    )


def test_only_the_inbox_table_is_touched():
    session, _, error = run(signed_delivery())

    assert error is None, error

    for statement in session.statements:
        tables = {
            fragment.split()[0]
            for marker in ("INTO ", "FROM ", "JOIN ")
            for fragment in statement.sql.split(marker)[1:]
        }

        assert tables == {TABLE}


# ---------------------------------------------------------------
# 4. The decisions the narrowed read still supports
# ---------------------------------------------------------------


def test_a_new_delivery_is_recorded_and_not_a_replay():
    _, result, error = run(signed_delivery())

    assert error is None, error
    assert result.replayed is False
    assert result.organization_id == ORG
    assert result.provider_code == "sandbox_sim"
    assert result.event_id == "evt_projection_001"


def test_an_exact_duplicate_is_reported_as_a_replay():
    stored_id = uuid4()

    _, result, error = run(
        signed_delivery(),
        inserted_id=False,
        stored_id=stored_id,
    )

    assert error is None, error
    assert result.replayed is True
    assert result.record_id == stored_id


@pytest.mark.parametrize(
    "column,value",
    [
        ("event_type", "payment.failed"),
        ("provider_object_id", "sim_pay_" + "c" * 32),
        ("occurred_at", NOW - 600),
        ("payload_sha256", "f" * 64),
        ("event_id", "evt_projection_002"),
        (
            "organization_id",
            UUID("22222222-2222-4222-8222-222222222222"),
        ),
        ("provider_code", "other_sim"),
    ],
)
def test_the_same_identity_with_other_content_is_rejected(
    column, value
):
    _, result, error = run(
        signed_delivery(),
        inserted_id=False,
        mutate={column: value},
    )

    assert result is None
    assert isinstance(error, inbox.WebhookInboxConflict)


def test_an_absent_row_fails_closed():
    _, result, error = run(
        signed_delivery(),
        stored_id=False,
    )

    assert result is None
    assert isinstance(error, inbox.WebhookInboxUnavailable)


def test_an_identity_mismatch_fails_closed():
    # The insert claimed one row and the read-back found a
    # different one. Fail rather than report either.
    _, result, error = run(
        signed_delivery(),
        inserted_id=uuid4(),
        stored_id=uuid4(),
    )

    assert result is None
    assert isinstance(error, inbox.WebhookInboxUnavailable)


def test_a_disabled_environment_emits_no_statement():
    session, result, error = run(
        signed_delivery(),
        settings=SimpleNamespace(
            app_env="production",
            sandbox_payment_attempts_enabled=True,
        ),
    )

    assert result is None
    assert isinstance(error, inbox.WebhookInboxDisabled)
    assert session.statements == []
