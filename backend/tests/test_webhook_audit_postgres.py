"""Live verification of the webhook audit write (Phase 7G.12).

Explicit opt-in only, against the independently attested
disposable lab. Never runs by default and never against the
protected development database.

What is established here:

    the ingest identity's effective matrix on the payment audit
    trail is exactly ten writable columns, no readable column at
    all, and no table-level privilege

    it cannot read, update, delete or truncate a recorded event,
    cannot choose a primary key, cannot backdate one, and cannot
    name the withheld related_order_id

    the ordinary deduplicated write path is refused with 42501 for
    this identity, which is why the write-only path exists

    a redelivered delivery produces exactly one audit row, under
    sequential and concurrent redelivery

    an authenticated delivery and its audit row commit together,
    and a rolled-back delivery leaves no audit row

    the Phase 7G.6E inbox boundary and the identity trail's
    boundary are both exactly where they were

Rows that must persist are confined to the organization this
module creates and are removed in teardown. No payment is
processed, no provider is contacted and no worker runs.
"""

import os
import threading
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.core.observability import (
    bind_correlation_id,
    reset_correlation_id,
)
from app.core.tenant_context import bind_tenant
from app.models import payment_audit as vocabulary
from app.services import payment_audit, webhook_audit

from tests import _lab_target as lab
from tests import _migration_head as head


SELECTOR_VAR = "PAYFLOW_WEBHOOK_AUDIT_TEST_DB"

SCHEMA = "payflow"
TABLE = "payment_audit_events"
QUALIFIED = f"{SCHEMA}.{TABLE}"
INBOX = f"{SCHEMA}.provider_event_inbox"
IDENTITY_AUDIT = f"{SCHEMA}.audit_events"

APPROVED_INSERT = frozenset({
    "organization_id",
    "event_type",
    "subject_type",
    "subject_id",
    "actor_type",
    "actor_id",
    "outcome",
    "correlation_id",
    "dedupe_key",
    "event_metadata",
})

WITHHELD_INSERT = frozenset({
    "id",
    "related_order_id",
    "occurred_at",
})

# Phase 7G.6E, restated so this phase can prove it did not move.
INBOX_SELECT_COUNT = 8
INBOX_INSERT_COUNT = 10

# Phase 7G.5B, restated for the same reason.
IDENTITY_AUDIT_READABLE = frozenset({"id", "created_at"})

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
FOREIGN_KEY_VIOLATION = "23503"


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
# Engines and fixtures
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
def migrator_engine():
    yield from _checked(lab.MIGRATOR_ROLE)


@pytest.fixture(scope="module")
def ingest_engine():
    yield from _checked(lab.INGEST_ROLE)


@pytest.fixture(scope="module", autouse=True)
def schema_is_at_the_reviewed_revision(migrator_engine):
    with migrator_engine.connect() as connection:
        current = connection.execute(
            text(
                f"SELECT version_num FROM {SCHEMA}.alembic_version"
            )
        ).scalars().all()

    assert current == [head.single_head()], current


@pytest.fixture(scope="module")
def tenant(migrator_engine):
    """One committed tenant.

    Committed because the ingest identity connects separately and
    cannot see an uncommitted row, and because the audit table's
    organization_id is a foreign key that must resolve.
    """

    organization_id = uuid.uuid4()
    suffix = uuid.uuid4().hex[:12]

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"INSERT INTO {SCHEMA}.organizations "
                "(id, name, slug, status) "
                "VALUES (:id, :name, :slug, 'active')"
            ),
            {
                "id": organization_id,
                "name": "Webhook Audit Tenant",
                "slug": f"webhook-audit-{suffix}",
            },
        )

    yield organization_id

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"DELETE FROM {QUALIFIED} "
                "WHERE organization_id = :organization_id"
            ),
            {"organization_id": organization_id},
        )
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.organizations "
                "WHERE id = :organization_id"
            ),
            {"organization_id": organization_id},
        )


@pytest.fixture(autouse=True)
def clear_trail(migrator_engine, tenant):
    """Each test starts with this tenant's trail empty."""

    def purge():
        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    f"DELETE FROM {QUALIFIED} "
                    "WHERE organization_id = :organization_id"
                ),
                {"organization_id": tenant},
            )

    purge()
    yield
    purge()


@pytest.fixture
def correlation():
    token = bind_correlation_id("webhookauditcorrelation")

    try:
        yield "webhookauditcorrelation"
    finally:
        reset_correlation_id(token)


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------


def sqlstate(error):
    original = getattr(error, "orig", None)

    return getattr(original, "sqlstate", None) or getattr(
        getattr(original, "diag", None),
        "sqlstate",
        None,
    )


def columns_with(connection, *, role, table, privilege):
    rows = connection.execute(
        text(
            """
            SELECT c.column_name
            FROM information_schema.columns c
            WHERE c.table_schema = :schema
              AND c.table_name = :table
              AND has_column_privilege(
                      :role,
                      format('%I.%I', :schema, :table),
                      c.column_name,
                      :privilege
                  )
            """
        ),
        {
            "schema": SCHEMA,
            "table": table,
            "role": role,
            "privilege": privilege,
        },
    ).scalars().all()

    return frozenset(rows)


def ingest_connection_limit(migrator_engine):
    with migrator_engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT rolconnlimit FROM pg_roles "
                "WHERE rolname = :role"
            ),
            {"role": lab.INGEST_ROLE},
        ).scalar_one()


def table_privileges(connection, *, role, table):
    return {
        privilege: connection.execute(
            text(
                "SELECT has_table_privilege("
                ":role, :table, :privilege)"
            ),
            {
                "role": role,
                "table": f"{SCHEMA}.{table}",
                "privilege": privilege,
            },
        ).scalar_one()
        for privilege in TABLE_PRIVILEGES
    }


class Evidence:
    """The shape AuthenticatedProviderEvidence presents."""

    def __init__(self, organization_id, *, event_type="payment.captured"):
        self.organization_id = organization_id
        self.endpoint_id = uuid.uuid4()
        self.credential_version = 2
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
    """The shape WebhookInboxResult presents."""

    def __init__(self, organization_id, *, record_id=None, replayed=False):
        self.record_id = record_id or uuid.uuid4()
        self.organization_id = organization_id
        self.provider_code = "sandbox_sim"
        self.event_id = "evt_live_1"
        self.replayed = replayed


def trail(migrator_engine, organization_id):
    with migrator_engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT event_type, outcome, actor_type, actor_id, "
                "subject_type, subject_id, related_order_id, "
                "correlation_id, dedupe_key, event_metadata, "
                "occurred_at, id "
                f"FROM {QUALIFIED} "
                "WHERE organization_id = :organization_id "
                "ORDER BY occurred_at, id"
            ),
            {"organization_id": organization_id},
        ).all()


def values(organization_id, dedupe):
    return {
        "organization_id": organization_id,
        "event_type": vocabulary.WEBHOOK_ACCEPTED,
        "subject_type": vocabulary.SUBJECT_PROVIDER_EVENT,
        "subject_id": uuid.uuid4(),
        "actor_type": vocabulary.ACTOR_PROVIDER,
        "actor_id": "sandbox_sim",
        "outcome": vocabulary.OUTCOME_SUCCEEDED,
        "correlation_id": "livecorrelation12345",
        "dedupe_key": dedupe,
        "event_metadata": {"stages": {"received": True}},
    }


# ---------------------------------------------------------------
# The effective privilege matrix
# ---------------------------------------------------------------


def test_the_ingest_identity_writes_exactly_ten_columns(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        writable = columns_with(
            connection,
            role=lab.INGEST_ROLE,
            table=TABLE,
            privilege="INSERT",
        )

    assert writable == APPROVED_INSERT
    assert len(writable) == 10


def test_the_ingest_identity_can_read_no_column(migrator_engine):
    """The property the whole write-only path exists to preserve."""

    with migrator_engine.connect() as connection:
        readable = columns_with(
            connection,
            role=lab.INGEST_ROLE,
            table=TABLE,
            privilege="SELECT",
        )

    assert readable == frozenset()


def test_the_ingest_identity_holds_no_table_level_privilege(
    migrator_engine,
):
    """So a column added to this table later is not granted."""

    with migrator_engine.connect() as connection:
        held = table_privileges(
            connection,
            role=lab.INGEST_ROLE,
            table=TABLE,
        )

    assert not any(held.values()), held


@pytest.mark.parametrize("privilege", ["UPDATE", "REFERENCES"])
def test_the_ingest_identity_holds_no_column_privilege_beyond_insert(
    migrator_engine,
    privilege,
):
    with migrator_engine.connect() as connection:
        held = columns_with(
            connection,
            role=lab.INGEST_ROLE,
            table=TABLE,
            privilege=privilege,
        )

    assert held == frozenset()


def test_the_withheld_columns_are_not_writable(migrator_engine):
    with migrator_engine.connect() as connection:
        writable = columns_with(
            connection,
            role=lab.INGEST_ROLE,
            table=TABLE,
            privilege="INSERT",
        )

    assert WITHHELD_INSERT & writable == frozenset()


def test_the_ingest_identity_has_a_bounded_connection_budget(
    migrator_engine,
):
    """A compromised verifier cannot exhaust the server.

    The verifier process accepts unauthenticated traffic, so the
    identity behind it holds a connection limit rather than the
    server default. Measured here because the concurrency test
    above depends on the same number.
    """

    limit = ingest_connection_limit(migrator_engine)

    assert limit > 0
    assert limit <= 10


def test_the_inbox_boundary_did_not_move(migrator_engine):
    """Phase 7G.6E's 8 and 10, measured again after the grant."""

    with migrator_engine.connect() as connection:
        readable = columns_with(
            connection,
            role=lab.INGEST_ROLE,
            table="provider_event_inbox",
            privilege="SELECT",
        )
        writable = columns_with(
            connection,
            role=lab.INGEST_ROLE,
            table="provider_event_inbox",
            privilege="INSERT",
        )

    assert len(readable) == INBOX_SELECT_COUNT
    assert len(writable) == INBOX_INSERT_COUNT


def test_the_identity_trail_boundary_did_not_move(migrator_engine):
    """`audit_events` is the boundary this phase must not touch."""

    with migrator_engine.connect() as connection:
        runtime_readable = columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table="audit_events",
            privilege="SELECT",
        )

        ingest_anything = {
            privilege: columns_with(
                connection,
                role=lab.INGEST_ROLE,
                table="audit_events",
                privilege=privilege,
            )
            for privilege in COLUMN_PRIVILEGES
        }

    assert runtime_readable == IDENTITY_AUDIT_READABLE
    assert all(
        held == frozenset() for held in ingest_anything.values()
    ), ingest_anything


# ---------------------------------------------------------------
# What the identity can and cannot do, live
# ---------------------------------------------------------------


def test_the_write_only_insert_succeeds(
    ingest_engine,
    migrator_engine,
    tenant,
):
    with Session(ingest_engine) as session:
        with session.begin():
            # `record_webhook_delivery` binds this in production,
            # from the endpoint row the token selected. The writer
            # itself deliberately does not.
            bind_tenant(session, tenant)

            payment_audit.record_blind_deduplicated_event(
                session,
                organization_id=tenant,
                event_type=vocabulary.WEBHOOK_ACCEPTED,
                subject_type=vocabulary.SUBJECT_PROVIDER_EVENT,
                outcome=vocabulary.OUTCOME_SUCCEEDED,
                actor_type=vocabulary.ACTOR_PROVIDER,
                actor_id="sandbox_sim",
                dedupe_key="live:accepted:1",
                event_metadata={"stages": {"received": True}},
            )

    rows = trail(migrator_engine, tenant)

    assert len(rows) == 1
    assert rows[0].event_type == vocabulary.WEBHOOK_ACCEPTED
    assert rows[0].dedupe_key == "live:accepted:1"


def test_the_server_fills_the_columns_it_owns(
    ingest_engine,
    migrator_engine,
    tenant,
):
    """A caller cannot choose the key or backdate the event."""

    with Session(ingest_engine) as session:
        with session.begin():
            bind_tenant(session, tenant)

            payment_audit.record_blind_deduplicated_event(
                session,
                organization_id=tenant,
                event_type=vocabulary.WEBHOOK_ACCEPTED,
                subject_type=vocabulary.SUBJECT_PROVIDER_EVENT,
                outcome=vocabulary.OUTCOME_SUCCEEDED,
                actor_type=vocabulary.ACTOR_PROVIDER,
                dedupe_key="live:server:1",
            )

    rows = trail(migrator_engine, tenant)

    assert len(rows) == 1
    assert rows[0].id is not None
    assert rows[0].occurred_at is not None
    assert rows[0].related_order_id is None


def test_the_returning_form_is_refused(ingest_engine, tenant):
    """The measured reason the write-only path exists.

    `record_deduplicated_event` carries `RETURNING id`, and
    PostgreSQL requires SELECT on every referenced column.
    """

    with Session(ingest_engine) as session:
        with pytest.raises(DatabaseError) as raised:
            with session.begin():
                payment_audit.record_deduplicated_event(
                    session,
                    organization_id=tenant,
                    event_type=vocabulary.WEBHOOK_ACCEPTED,
                    subject_type=(
                        vocabulary.SUBJECT_PROVIDER_EVENT
                    ),
                    outcome=vocabulary.OUTCOME_SUCCEEDED,
                    actor_type=vocabulary.ACTOR_PROVIDER,
                    dedupe_key="live:returning:1",
                )

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE


def test_naming_the_withheld_order_column_is_refused(
    ingest_engine,
    tenant,
):
    """Even with a NULL value.

    PostgreSQL checks INSERT privilege per named column, which is
    what makes withholding `related_order_id` a real boundary and
    not a convention.
    """

    from sqlalchemy.dialects.postgresql import insert as pg_insert

    table = payment_audit.TABLE

    row = values(tenant, "live:order:1")
    row["related_order_id"] = None

    with Session(ingest_engine) as session:
        with pytest.raises(DatabaseError) as raised:
            with session.begin():
                session.execute(
                    pg_insert(table)
                    .values(**row)
                    .on_conflict_do_nothing()
                    .inline()
                )

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE


@pytest.mark.parametrize(
    "statement",
    [
        f"SELECT id FROM {QUALIFIED}",
        f"SELECT count(*) FROM {QUALIFIED}",
        f"SELECT dedupe_key FROM {QUALIFIED}",
        f"SELECT 1 FROM {QUALIFIED} WHERE dedupe_key IS NOT NULL",
    ],
)
def test_the_trail_cannot_be_read_by_the_ingest_identity(
    ingest_engine,
    statement,
):
    with Session(ingest_engine) as session:
        with pytest.raises(DatabaseError) as raised:
            with session.begin():
                session.execute(text(statement))

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE


@pytest.mark.parametrize(
    "statement",
    [
        f"UPDATE {QUALIFIED} SET outcome = 'denied'",
        f"DELETE FROM {QUALIFIED}",
        f"TRUNCATE {QUALIFIED}",
    ],
)
def test_a_recorded_event_cannot_be_altered_or_erased(
    ingest_engine,
    statement,
):
    with Session(ingest_engine) as session:
        with pytest.raises(DatabaseError) as raised:
            with session.begin():
                session.execute(text(statement))

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE


@pytest.mark.parametrize(
    "statement",
    [
        # Real columns, deliberately. An earlier version of this
        # test named `event_type`, which `audit_events` does not
        # have, so PostgreSQL answered 42703 undefined_column and
        # the test proved nothing about privileges.
        f"INSERT INTO {IDENTITY_AUDIT} (action) "
        "VALUES ('synthetic')",
        f"INSERT INTO {IDENTITY_AUDIT} DEFAULT VALUES",
        f"SELECT id FROM {IDENTITY_AUDIT}",
        f"SELECT action FROM {IDENTITY_AUDIT}",
    ],
)
def test_the_ingest_identity_cannot_touch_the_identity_trail(
    ingest_engine,
    statement,
):
    """The boundary this phase was forbidden to touch."""

    with Session(ingest_engine) as session:
        with pytest.raises(DatabaseError) as raised:
            with session.begin():
                session.execute(text(statement))

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE


def test_an_unsafe_actor_identifier_is_refused_by_the_database(
    ingest_engine,
    tenant,
):
    """Why `safe_actor_id` drops rather than passes through.

    The CHECK aborts the transaction, and in production that
    transaction also holds the inbox row, so a malformed
    identifier would turn a legitimate delivery into a failure.
    """

    from sqlalchemy.dialects.postgresql import insert as pg_insert

    row = values(tenant, "live:actor:1")
    row["actor_id"] = "operator@example.com"

    with Session(ingest_engine) as session:
        with pytest.raises(DatabaseError) as raised:
            with session.begin():
                bind_tenant(session, tenant)

                session.execute(
                    pg_insert(payment_audit.TABLE)
                    .values(**row)
                    .on_conflict_do_nothing()
                    .inline()
                )

    assert sqlstate(raised.value) == CHECK_VIOLATION


def test_an_event_for_an_unknown_tenant_is_refused(
    ingest_engine,
    migrator_engine,
):
    """Every audit row belongs to exactly one existing tenant.

    Refused twice over since Phase 7G.12 Workstream B. For the
    ingest identity the row-level security policy refuses it
    first: an unknown tenant is never the bound tenant, and here
    nothing is bound at all. The foreign key -- the constraint
    that guarantees the tenant exists -- is measured against the
    schema owner, which is exempt from the policy by ownership.
    """

    unknown = uuid.uuid4()

    with Session(ingest_engine) as session:
        with pytest.raises(DatabaseError) as raised:
            with session.begin():
                payment_audit.record_blind_deduplicated_event(
                    session,
                    organization_id=unknown,
                    event_type=vocabulary.WEBHOOK_ACCEPTED,
                    subject_type=(
                        vocabulary.SUBJECT_PROVIDER_EVENT
                    ),
                    outcome=vocabulary.OUTCOME_SUCCEEDED,
                    actor_type=vocabulary.ACTOR_PROVIDER,
                    dedupe_key="live:unknown:1",
                )

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE

    with Session(migrator_engine) as session:
        with pytest.raises(DatabaseError) as raised:
            with session.begin():
                payment_audit.record_blind_deduplicated_event(
                    session,
                    organization_id=unknown,
                    event_type=vocabulary.WEBHOOK_ACCEPTED,
                    subject_type=(
                        vocabulary.SUBJECT_PROVIDER_EVENT
                    ),
                    outcome=vocabulary.OUTCOME_SUCCEEDED,
                    actor_type=vocabulary.ACTOR_PROVIDER,
                    dedupe_key="live:unknown:2",
                )

    assert sqlstate(raised.value) == FOREIGN_KEY_VIOLATION


def test_an_unbound_write_is_refused(ingest_engine, tenant):
    """The policy, exercised directly.

    A write that reaches the database without a tenant context is
    refused. That is why no writer in `payment_audit` binds one
    for itself: a path that forgot to authorize fails closed and
    becomes visible, rather than writing a row.
    """

    with Session(ingest_engine) as session:
        with pytest.raises(DatabaseError) as raised:
            with session.begin():
                payment_audit.record_blind_deduplicated_event(
                    session,
                    organization_id=tenant,
                    event_type=vocabulary.WEBHOOK_ACCEPTED,
                    subject_type=(
                        vocabulary.SUBJECT_PROVIDER_EVENT
                    ),
                    outcome=vocabulary.OUTCOME_SUCCEEDED,
                    actor_type=vocabulary.ACTOR_PROVIDER,
                    dedupe_key="live:unbound:1",
                )

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE


def test_a_write_outside_the_bound_tenant_is_refused(
    ingest_engine,
    migrator_engine,
    tenant,
):
    """The WITH CHECK half of the policy.

    A delivery authenticated for one tenant cannot record an
    event against another, even though both tenants exist and the
    identity holds INSERT on every column it names.
    """

    other = uuid.uuid4()
    suffix = uuid.uuid4().hex[:12]

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"INSERT INTO {SCHEMA}.organizations "
                "(id, name, slug, status) "
                "VALUES (:id, :name, :slug, 'active')"
            ),
            {
                "id": other,
                "name": "Webhook Audit Foreign",
                "slug": f"webhook-audit-foreign-{suffix}",
            },
        )

    try:
        with Session(ingest_engine) as session:
            with pytest.raises(DatabaseError) as raised:
                with session.begin():
                    bind_tenant(session, tenant)

                    payment_audit.record_blind_deduplicated_event(
                        session,
                        organization_id=other,
                        event_type=vocabulary.WEBHOOK_ACCEPTED,
                        subject_type=(
                            vocabulary.SUBJECT_PROVIDER_EVENT
                        ),
                        outcome=vocabulary.OUTCOME_SUCCEEDED,
                        actor_type=vocabulary.ACTOR_PROVIDER,
                        dedupe_key="live:crosstenant:1",
                    )

        assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE
    finally:
        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    f"DELETE FROM {QUALIFIED} "
                    "WHERE organization_id = :organization_id"
                ),
                {"organization_id": other},
            )
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.organizations "
                    "WHERE id = :organization_id"
                ),
                {"organization_id": other},
            )


# ---------------------------------------------------------------
# The delivery record itself
# ---------------------------------------------------------------


def test_an_accepted_delivery_is_recorded(
    ingest_engine,
    migrator_engine,
    tenant,
    correlation,
):
    evidence = Evidence(tenant)
    result = Result(tenant)

    with Session(ingest_engine) as session:
        with session.begin():
            webhook_audit.record_webhook_delivery(
                session,
                evidence=evidence,
                result=result,
            )

    rows = trail(migrator_engine, tenant)

    assert len(rows) == 1

    row = rows[0]

    assert row.event_type == vocabulary.WEBHOOK_ACCEPTED
    assert row.outcome == vocabulary.OUTCOME_SUCCEEDED
    assert row.actor_type == vocabulary.ACTOR_PROVIDER
    assert row.actor_id == "sandbox_sim"
    assert row.subject_type == vocabulary.SUBJECT_PROVIDER_EVENT
    assert row.subject_id == result.record_id
    assert row.related_order_id is None
    assert row.correlation_id == correlation
    assert row.dedupe_key == (
        f"{webhook_audit.ACCEPTED_PREFIX}{result.record_id}"
    )

    metadata = row.event_metadata

    assert metadata["state_transition_authorized"] is False
    assert metadata["replayed"] is False
    assert set(metadata["stages"]) == set(
        webhook_audit.EVIDENCE_STAGES
    )
    assert metadata["endpoint_id"] == str(evidence.endpoint_id)
    assert metadata["credential_version"] == 2


def test_a_replay_is_recorded_as_a_duplicate(
    ingest_engine,
    migrator_engine,
    tenant,
):
    """Two deliveries of one event: accepted, then duplicate."""

    evidence = Evidence(tenant)
    record_id = uuid.uuid4()

    with Session(ingest_engine) as session:
        with session.begin():
            webhook_audit.record_webhook_delivery(
                session,
                evidence=evidence,
                result=Result(tenant, record_id=record_id),
            )

        with session.begin():
            webhook_audit.record_webhook_delivery(
                session,
                evidence=evidence,
                result=Result(
                    tenant,
                    record_id=record_id,
                    replayed=True,
                ),
            )

    rows = trail(migrator_engine, tenant)

    assert [row.event_type for row in rows] == [
        vocabulary.WEBHOOK_ACCEPTED,
        vocabulary.WEBHOOK_DUPLICATE,
    ]

    assert [row.outcome for row in rows] == [
        vocabulary.OUTCOME_SUCCEEDED,
        vocabulary.OUTCOME_DUPLICATE,
    ]


def test_repeated_redelivery_is_bounded_at_two_rows(
    ingest_engine,
    migrator_engine,
    tenant,
):
    """The growth bound, measured.

    A delivery redelivered many times must not grow the trail. The
    key is derived from the inbox record, which does not change
    between redeliveries.
    """

    evidence = Evidence(tenant)
    record_id = uuid.uuid4()

    with Session(ingest_engine) as session:
        with session.begin():
            webhook_audit.record_webhook_delivery(
                session,
                evidence=evidence,
                result=Result(tenant, record_id=record_id),
            )

        for _ in range(12):
            with session.begin():
                webhook_audit.record_webhook_delivery(
                    session,
                    evidence=evidence,
                    result=Result(
                        tenant,
                        record_id=record_id,
                        replayed=True,
                    ),
                )

    rows = trail(migrator_engine, tenant)

    assert len(rows) == 2


def test_concurrent_redelivery_records_one_row(
    ingest_engine,
    migrator_engine,
    tenant,
):
    """Every connection the role may hold, one event, one row.

    An untargeted ON CONFLICT DO NOTHING takes no lock and
    performs no prior read, so the unique index is the only
    serializing point.
    """

    evidence = Evidence(tenant)
    record_id = uuid.uuid4()

    # The ingest role's own connection limit bounds this. Six
    # concurrent connections is impossible for it -- measured:
    # "too many connections for role payflow_webhook_ingestor" --
    # and that limit is a deliberate property, not an obstacle to
    # work around, so the test runs at the limit instead.
    concurrency = min(ingest_connection_limit(migrator_engine), 6)

    assert concurrency >= 2, concurrency

    barrier = threading.Barrier(concurrency)
    errors = []

    def deliver():
        try:
            with Session(ingest_engine) as session:
                barrier.wait(timeout=20)

                with session.begin():
                    webhook_audit.record_webhook_delivery(
                        session,
                        evidence=evidence,
                        result=Result(
                            tenant,
                            record_id=record_id,
                            replayed=True,
                        ),
                    )
        except Exception as error:  # noqa: BLE001
            errors.append(error)

    threads = [
        threading.Thread(target=deliver)
        for _ in range(concurrency)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=40)

    assert errors == [], errors

    rows = trail(migrator_engine, tenant)

    assert len(rows) == 1
    assert rows[0].event_type == vocabulary.WEBHOOK_DUPLICATE


def test_a_rolled_back_delivery_leaves_no_audit_row(
    ingest_engine,
    migrator_engine,
    tenant,
):
    """Transactional consistency, in the direction that matters.

    The route rolls the ingest session back on any failure. The
    audit row is written in that same transaction, so a delivery
    that did not happen is not recorded as having happened.
    """

    evidence = Evidence(tenant)
    result = Result(tenant)

    with Session(ingest_engine) as session:
        session.begin()

        webhook_audit.record_webhook_delivery(
            session,
            evidence=evidence,
            result=result,
        )

        session.rollback()

    assert trail(migrator_engine, tenant) == []


def test_two_tenants_keep_separate_trails(
    ingest_engine,
    migrator_engine,
    tenant,
):
    """The same inbox identifier under two tenants is two rows.

    The unique index is per tenant, so one tenant's delivery can
    never suppress another tenant's audit row.
    """

    other = uuid.uuid4()
    suffix = uuid.uuid4().hex[:12]

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"INSERT INTO {SCHEMA}.organizations "
                "(id, name, slug, status) "
                "VALUES (:id, :name, :slug, 'active')"
            ),
            {
                "id": other,
                "name": "Webhook Audit Other",
                "slug": f"webhook-audit-other-{suffix}",
            },
        )

    record_id = uuid.uuid4()

    try:
        with Session(ingest_engine) as session:
            for organization_id in (tenant, other):
                with session.begin():
                    webhook_audit.record_webhook_delivery(
                        session,
                        evidence=Evidence(organization_id),
                        result=Result(
                            organization_id,
                            record_id=record_id,
                        ),
                    )

        assert len(trail(migrator_engine, tenant)) == 1
        assert len(trail(migrator_engine, other)) == 1
    finally:
        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    f"DELETE FROM {QUALIFIED} "
                    "WHERE organization_id = :organization_id"
                ),
                {"organization_id": other},
            )
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.organizations "
                    "WHERE id = :organization_id"
                ),
                {"organization_id": other},
            )
