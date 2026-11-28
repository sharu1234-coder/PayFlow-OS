"""Live verification of the payment audit trail.

Phase 7G.11. Explicit opt-in only, against the independently
attested disposable lab. Never runs by default and never against
the protected development database.

What is established here:

    the effective matrix is exactly twelve readable and eleven
    writable columns, with no table-level privilege at all

    a recorded event cannot be updated, deleted or truncated by
    the runtime role, cannot be backdated, and cannot be given a
    caller-chosen primary key

    tenant A cannot read tenant B's events, through the service
    the application actually uses, whether it guesses the other
    tenant's identifier or holds a membership elsewhere

    a business operation does not silently succeed when its
    mandatory audit write fails

    a redelivered provider webhook produces exactly one audit
    event, including under concurrency

    the correlation identifier of the request reaches the stored
    row, so a log record joins to the trail

    payflow_runtime's privileges on audit_events are completely
    unchanged, and the verifier and ingestor identities hold
    nothing on the new table

Rows that must persist are confined to the two organizations
this module creates and are removed in teardown. Every other
write runs in a transaction that is rolled back. No payment is
processed and no provider is contacted.
"""

import os
import threading
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import DatabaseError, IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.core.observability import (
    bind_correlation_id,
    reset_correlation_id,
)
from app.models import payment_audit as vocabulary
from app.models.payment_audit import PaymentAuditEvent
from app.payments.contracts import Money
from app.core.tenant_context import (
    bind_tenant,
    clear_tenant,
)
from app.services import payment_audit
from app.services.payment_orders import (
    CreatePaymentOrderInput,
    create_payment_order,
)

from tests import _lab_target as lab
from tests import _migration_head as head


SELECTOR_VAR = "PAYFLOW_PAYMENT_AUDIT_TEST_DB"

SCHEMA = "payflow"
TABLE = "payment_audit_events"
QUALIFIED = f"{SCHEMA}.{TABLE}"
AUDIT = f"{SCHEMA}.audit_events"

# The applied revision is compared against the migration
# scripts on disk rather than against a literal, so a new
# migration does not need an edit here. A lab that is
# behind the scripts still fails.
REVISION = head.single_head()

APPROVED_SELECT = frozenset({
    "id",
    "organization_id",
    "event_type",
    "subject_type",
    "subject_id",
    "related_order_id",
    "actor_type",
    "actor_id",
    "outcome",
    "correlation_id",
    "event_metadata",
    "occurred_at",
})

APPROVED_INSERT = frozenset({
    "organization_id",
    "event_type",
    "subject_type",
    "subject_id",
    "related_order_id",
    "actor_type",
    "actor_id",
    "outcome",
    "correlation_id",
    "dedupe_key",
    "event_metadata",
})

ALL_COLUMNS = APPROVED_SELECT | APPROVED_INSERT | {
    "id",
    "occurred_at",
}

# Phase 7G.5B's identity audit read surface, restated so this
# phase can prove it did not move.
AUDIT_READABLE = frozenset({"id", "created_at"})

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
UNIQUE_VIOLATION = "23505"
NOT_NULL_VIOLATION = "23502"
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
def runtime_engine():
    yield from _checked(lab.RUNTIME_ROLE)


@pytest.fixture(scope="module")
def migrator_engine():
    yield from _checked(lab.MIGRATOR_ROLE)


@pytest.fixture(scope="module", autouse=True)
def schema_is_at_the_reviewed_revision(migrator_engine):
    with migrator_engine.connect() as connection:
        current = connection.execute(
            text(
                "SELECT version_num FROM payflow.alembic_version"
            )
        ).scalars().all()

    assert current == [REVISION], current


@pytest.fixture(scope="module")
def tenants(migrator_engine):
    """Two committed tenants, each with its own owner.

    Committed because tenant isolation has to be exercised
    through separate connections, and an uncommitted row is
    invisible to another connection. The schema owner seeds,
    because `users.is_active` and `organizations.status` are
    deliberately outside the runtime role's grant.
    """

    suffix = uuid.uuid4().hex[:12]

    data = {}

    with migrator_engine.begin() as connection:
        for name in ("alpha", "beta"):
            organization_id = uuid.uuid4()
            user_id = uuid.uuid4()

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.organizations "
                    "(id, name, slug, status) VALUES "
                    "(:id, :name, :slug, 'active')"
                ),
                {
                    "id": organization_id,
                    "name": f"Audit Tenant {name}",
                    "slug": f"audit-{name}-{suffix}",
                },
            )

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.merchant_profiles "
                    "(organization_id, business_name, "
                    "onboarding_status) VALUES "
                    "(:organization_id, :business_name, "
                    "'approved')"
                ),
                {
                    "organization_id": organization_id,
                    "business_name": f"Audit Tenant {name}",
                },
            )

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.users "
                    "(id, email, password_hash, display_name, "
                    "is_active) VALUES "
                    "(:id, :email, :hash, :display_name, true)"
                ),
                {
                    "id": user_id,
                    "email": (
                        f"audit-{name}-{suffix}@example.invalid"
                    ),
                    "hash": "!synthetic-login-disabled!",
                    "display_name": f"Audit Owner {name}",
                },
            )

            connection.execute(
                text(
                    f"INSERT INTO "
                    f"{SCHEMA}.organization_memberships "
                    "(organization_id, user_id, role, status) "
                    "VALUES (:organization_id, :user_id, "
                    "'owner', 'active')"
                ),
                {
                    "organization_id": organization_id,
                    "user_id": user_id,
                },
            )

            data[name] = {
                "organization_id": organization_id,
                "user_id": user_id,
            }

    yield data

    organizations = [
        entry["organization_id"] for entry in data.values()
    ]
    users = [entry["user_id"] for entry in data.values()]

    with migrator_engine.begin() as connection:
        for statement in (
            f"DELETE FROM {QUALIFIED} "
            "WHERE organization_id = ANY(:organizations)",
            f"DELETE FROM {SCHEMA}.payment_attempts "
            "WHERE organization_id = ANY(:organizations)",
            f"DELETE FROM {SCHEMA}.payment_orders "
            "WHERE organization_id = ANY(:organizations)",
            f"DELETE FROM {SCHEMA}.organization_memberships "
            "WHERE organization_id = ANY(:organizations)",
            f"DELETE FROM {SCHEMA}.merchant_profiles "
            "WHERE organization_id = ANY(:organizations)",
            f"DELETE FROM {SCHEMA}.organizations "
            "WHERE id = ANY(:organizations)",
        ):
            connection.execute(
                text(statement),
                {"organizations": organizations},
            )

        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.users "
                "WHERE id = ANY(:users)"
            ),
            {"users": users},
        )


@pytest.fixture
def correlation():
    token = bind_correlation_id("audit-test-correlation-1")

    try:
        yield "audit-test-correlation-1"
    finally:
        reset_correlation_id(token)


def privileges(connection, *, role, table):
    return {
        privilege: connection.execute(
            text(
                "SELECT has_table_privilege("
                ":role, :table, :privilege)"
            ),
            {
                "role": role,
                "table": table,
                "privilege": privilege,
            },
        ).scalar()
        for privilege in TABLE_PRIVILEGES
    }


def columns_with(connection, *, role, table, privilege):
    return frozenset(
        connection.execute(
            text(
                """
                SELECT a.attname
                FROM pg_catalog.pg_attribute a
                WHERE a.attrelid = CAST(:table AS regclass)
                  AND a.attnum > 0
                  AND NOT a.attisdropped
                  AND has_column_privilege(
                      :role, CAST(:table AS regclass),
                      a.attname, :privilege
                  )
                """
            ),
            {
                "role": role,
                "table": table,
                "privilege": privilege,
            },
        ).scalars().all()
    )


def _refused(connection, statement, params=None):
    """Run one statement in a savepoint; return its SQLSTATE."""

    savepoint = connection.begin_nested()

    try:
        connection.execute(text(statement), params or {})
    except DatabaseError as exc:
        savepoint.rollback()

        return getattr(exc.orig, "sqlstate", None)

    savepoint.rollback()

    return None


# ---------------------------------------------------------------
# The effective matrix
# ---------------------------------------------------------------


def test_no_table_level_privilege_exists_at_all(runtime_engine):
    """All seven false proves nothing was granted table-wide."""

    with runtime_engine.connect() as connection:
        held = privileges(
            connection,
            role=lab.RUNTIME_ROLE,
            table=QUALIFIED,
        )

    assert held == {
        privilege: False for privilege in TABLE_PRIVILEGES
    }


def test_readable_columns_are_exactly_the_approved_twelve(
    runtime_engine,
):
    with runtime_engine.connect() as connection:
        readable = columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table=QUALIFIED,
            privilege="SELECT",
        )

    assert readable == APPROVED_SELECT
    assert len(readable) == 12


def test_writable_columns_are_exactly_the_approved_eleven(
    runtime_engine,
):
    with runtime_engine.connect() as connection:
        writable = columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table=QUALIFIED,
            privilege="INSERT",
        )

    assert writable == APPROVED_INSERT
    assert len(writable) == 11


@pytest.mark.parametrize("privilege", ("UPDATE", "REFERENCES"))
def test_no_column_carries_update_or_references(
    runtime_engine, privilege
):
    with runtime_engine.connect() as connection:
        assert (
            columns_with(
                connection,
                role=lab.RUNTIME_ROLE,
                table=QUALIFIED,
                privilege=privilege,
            )
            == frozenset()
        )


def test_the_dedupe_key_is_writable_but_not_readable(
    runtime_engine,
):
    with runtime_engine.connect() as connection:
        assert "dedupe_key" in columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table=QUALIFIED,
            privilege="INSERT",
        )
        assert "dedupe_key" not in columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table=QUALIFIED,
            privilege="SELECT",
        )


def test_reading_the_dedupe_key_is_refused(runtime_engine):
    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            assert (
                _refused(
                    connection,
                    f"SELECT dedupe_key FROM {QUALIFIED} LIMIT 1",
                )
                == INSUFFICIENT_PRIVILEGE
            )

            transaction.rollback()


def test_the_verifier_identity_cannot_reach_the_trail(
    migrator_engine,
):
    """The credential-read identity holds nothing, still.

    Phase 7G.12 extended the *ingest* identity, which is a
    different role. The identity that can open a sealed signing
    secret is read-only by design and gained nothing.
    """

    role = "payflow_webhook_verifier"

    with migrator_engine.connect() as connection:
        assert not any(
            privileges(
                connection, role=role, table=QUALIFIED
            ).values()
        )

        for privilege in COLUMN_PRIVILEGES:
            assert (
                columns_with(
                    connection,
                    role=role,
                    table=QUALIFIED,
                    privilege=privilege,
                )
                == frozenset()
            )


def test_the_ingest_identity_holds_only_the_approved_write(
    migrator_engine,
):
    """Phase 7G.12 Workstream A, measured from this suite too.

    Until that phase this role held nothing here, and this test
    asserted so. The grant it now holds is ten INSERT columns and
    nothing else -- no read, no table-level privilege -- which is
    why `payment_audit.record_blind_deduplicated_event` exists.
    `tests/test_webhook_audit_postgres.py` covers the behaviour;
    this restates the boundary where the trail's own matrix is
    measured, so the two cannot drift.
    """

    role = "payflow_webhook_ingestor"

    with migrator_engine.connect() as connection:
        assert not any(
            privileges(
                connection, role=role, table=QUALIFIED
            ).values()
        )

        writable = columns_with(
            connection,
            role=role,
            table=QUALIFIED,
            privilege="INSERT",
        )

        readable = columns_with(
            connection,
            role=role,
            table=QUALIFIED,
            privilege="SELECT",
        )

        for privilege in ("UPDATE", "REFERENCES"):
            assert (
                columns_with(
                    connection,
                    role=role,
                    table=QUALIFIED,
                    privilege=privilege,
                )
                == frozenset()
            )

    assert len(writable) == 10
    assert readable == frozenset()
    assert "related_order_id" not in writable
    assert "id" not in writable
    assert "occurred_at" not in writable


def test_public_holds_nothing_on_the_trail(migrator_engine):
    with migrator_engine.connect() as connection:
        assert not any(
            privileges(
                connection, role="public", table=QUALIFIED
            ).values()
        )


# ---------------------------------------------------------------
# Append-only
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "statement"),
    [
        (
            "UPDATE the outcome would rewrite history",
            f"UPDATE {QUALIFIED} SET outcome = 'succeeded'",
        ),
        (
            "UPDATE the metadata would rewrite evidence",
            f"UPDATE {QUALIFIED} "
            "SET event_metadata = '{}'::jsonb",
        ),
        (
            "UPDATE the tenant would move an event",
            f"UPDATE {QUALIFIED} "
            "SET organization_id = gen_random_uuid()",
        ),
        (
            "DELETE would erase history",
            f"DELETE FROM {QUALIFIED}",
        ),
        (
            "TRUNCATE would erase all history",
            f"TRUNCATE TABLE {QUALIFIED}",
        ),
    ],
)
def test_recorded_events_are_immutable_to_the_runtime_role(
    runtime_engine, label, statement
):
    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            assert (
                _refused(connection, statement)
                == INSUFFICIENT_PRIVILEGE
            ), label

            transaction.rollback()


def test_an_event_cannot_be_backdated(runtime_engine, tenants):
    """occurred_at is server-side only.

    If a caller could write it, an event could be placed outside
    a reporting or retention range.
    """

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            state = _refused(
                connection,
                f"INSERT INTO {QUALIFIED} "
                "(organization_id, event_type, subject_type, "
                "actor_type, outcome, correlation_id, "
                "occurred_at) VALUES "
                "(:organization_id, 'payment_order.created', "
                "'payment_order', 'system', 'succeeded', "
                "'backdate-correlation-1', "
                "now() - interval '1 year')",
                {
                    "organization_id": tenants["alpha"][
                        "organization_id"
                    ]
                },
            )

            assert state == INSUFFICIENT_PRIVILEGE

            transaction.rollback()


def test_a_caller_cannot_choose_the_primary_key(
    runtime_engine, tenants
):
    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            state = _refused(
                connection,
                f"INSERT INTO {QUALIFIED} "
                "(id, organization_id, event_type, subject_type, "
                "actor_type, outcome, correlation_id) VALUES "
                "(gen_random_uuid(), :organization_id, "
                "'payment_order.created', 'payment_order', "
                "'system', 'succeeded', 'chosen-key-corr-1')",
                {
                    "organization_id": tenants["alpha"][
                        "organization_id"
                    ]
                },
            )

            assert state == INSUFFICIENT_PRIVILEGE

            transaction.rollback()


# ---------------------------------------------------------------
# The vocabularies and the privacy guards are enforced live
# ---------------------------------------------------------------


def _insert(connection, tenants, **overrides):
    """One direct write, with the tenant context the service sets.

    Phase 7G.12 put this table under row-level security, so a
    write with no bound context is refused by the policy before
    any CHECK constraint is evaluated. Binding the context first
    is what keeps these tests measuring the constraints they are
    about, rather than re-measuring the policy. The context is the
    tenant the row claims, which is what an authorized service
    call would have bound.
    """

    bind_tenant(
        connection,
        overrides.get(
            "_context",
            tenants["alpha"]["organization_id"],
        ),
    )

    overrides.pop("_context", None)

    values = {
        "organization_id": tenants["alpha"]["organization_id"],
        "event_type": "payment_order.created",
        "subject_type": "payment_order",
        "actor_type": "merchant_user",
        "outcome": "succeeded",
        "correlation_id": "vocabulary-correlation-1",
        "actor_id": None,
    }

    values.update(overrides)

    return _refused(
        connection,
        f"INSERT INTO {QUALIFIED} "
        "(organization_id, event_type, subject_type, actor_type, "
        "outcome, correlation_id, actor_id) VALUES "
        "(:organization_id, :event_type, :subject_type, "
        ":actor_type, :outcome, :correlation_id, :actor_id)",
        values,
    )


@pytest.mark.parametrize(
    ("label", "overrides"),
    [
        ("an invented event type", {"event_type": "made.up"}),
        ("an invented subject type", {"subject_type": "wallet"}),
        ("an invented actor type", {"actor_type": "root"}),
        ("an invented outcome", {"outcome": "maybe"}),
        (
            "an email address as the actor",
            {"actor_id": "merchant@example.com"},
        ),
        (
            "a client address as the actor",
            {"actor_id": "192.0.2.42"},
        ),
        (
            "a malformed correlation id",
            {"correlation_id": "has space"},
        ),
        (
            "an injected correlation id",
            {"correlation_id": "line\nbreak"},
        ),
        ("a short correlation id", {"correlation_id": "abc"}),
    ],
)
def test_the_database_refuses_an_unsafe_event(
    runtime_engine, tenants, label, overrides
):
    """Defence in depth behind the service's own validation.

    A future call site that bypassed the service, or a defect in
    it, still cannot store an email address as an actor or an
    event type no reader understands.
    """

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            assert (
                _insert(connection, tenants, **overrides)
                == CHECK_VIOLATION
            ), label

            transaction.rollback()


def test_the_tenant_is_mandatory(
    runtime_engine, migrator_engine, tenants
):
    """Refused twice over, and the two refusals differ.

    For the runtime role the row-level security policy refuses a
    tenant-less row first: NULL never equals the bound tenant, so
    the policy rejects it before NOT NULL is evaluated. The NOT
    NULL constraint is a schema property, so it is measured
    against the schema owner, which is exempt from the policy by
    ownership.
    """

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            assert (
                _insert(
                    connection, tenants, organization_id=None
                )
                == INSUFFICIENT_PRIVILEGE
            )

            transaction.rollback()

    with migrator_engine.connect() as connection:
        with connection.begin() as transaction:
            assert (
                _insert(
                    connection, tenants, organization_id=None
                )
                == NOT_NULL_VIOLATION
            )

            transaction.rollback()


def test_an_event_for_an_unknown_tenant_is_refused(
    runtime_engine, migrator_engine, tenants
):
    """Refused twice over, for two different reasons.

    The policy refuses the runtime role: an unknown tenant is not
    the bound tenant. The foreign key refuses the owner, which is
    the constraint that guarantees the tenant exists at all.
    """

    unknown = uuid.uuid4()

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            assert (
                _insert(
                    connection,
                    tenants,
                    organization_id=unknown,
                )
                == INSUFFICIENT_PRIVILEGE
            )

            transaction.rollback()

    with migrator_engine.connect() as connection:
        with connection.begin() as transaction:
            assert (
                _insert(
                    connection,
                    tenants,
                    organization_id=unknown,
                )
                == FOREIGN_KEY_VIOLATION
            )

            transaction.rollback()


def test_the_service_refuses_a_sensitive_metadata_field(
    runtime_engine, tenants
):
    """Reuses the existing audit payload guard.

    The same forbidden field names apply to both trails, so the
    two cannot drift on what counts as sensitive.
    """

    from app.services.audit_integrity import UnsafeAuditPayload

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            with Session(bind=connection) as db:
                for forbidden in (
                    {"password": "x"},
                    {"session_token": "x"},
                    {"card_number": "x"},
                    {"nested": {"api_key": "x"}},
                ):
                    with pytest.raises(UnsafeAuditPayload):
                        payment_audit.record_event(
                            db,
                            organization_id=tenants["alpha"][
                                "organization_id"
                            ],
                            event_type=vocabulary.ORDER_CREATED,
                            subject_type=(
                                vocabulary.SUBJECT_PAYMENT_ORDER
                            ),
                            actor_type=vocabulary.ACTOR_SYSTEM,
                            outcome=(
                                vocabulary.OUTCOME_SUCCEEDED
                            ),
                            event_metadata=forbidden,
                        )

            transaction.rollback()


def test_the_service_refuses_an_unknown_vocabulary_value(
    runtime_engine, tenants
):
    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            with Session(bind=connection) as db:
                with pytest.raises(
                    payment_audit.AuditEventRejected
                ):
                    payment_audit.record_event(
                        db,
                        organization_id=tenants["alpha"][
                            "organization_id"
                        ],
                        event_type="invented.event",
                        subject_type=(
                            vocabulary.SUBJECT_PAYMENT_ORDER
                        ),
                        actor_type=vocabulary.ACTOR_SYSTEM,
                        outcome=vocabulary.OUTCOME_SUCCEEDED,
                    )

            transaction.rollback()


# ---------------------------------------------------------------
# Tenant isolation
# ---------------------------------------------------------------


def _record_for(db, tenants, name, **overrides):
    """Seed one event, with the context an authorized call binds.

    `record_event` deliberately binds no context of its own: a
    writer that declares its own tenant would make the policy's
    WITH CHECK compare the request against itself. The context
    comes from the authorization step, which these tests stand in
    for here.
    """

    bind_tenant(db, tenants[name]["organization_id"])

    values = {
        "organization_id": tenants[name]["organization_id"],
        "event_type": vocabulary.ORDER_CREATED,
        "subject_type": vocabulary.SUBJECT_PAYMENT_ORDER,
        "subject_id": uuid.uuid4(),
        "actor_type": vocabulary.ACTOR_MERCHANT_USER,
        "actor_id": str(tenants[name]["user_id"]),
        "outcome": vocabulary.OUTCOME_SUCCEEDED,
        "event_metadata": {"tenant": name},
    }

    values.update(overrides)

    return payment_audit.record_event(db, **values)


def test_a_tenant_reads_only_its_own_events(
    runtime_engine, tenants, correlation
):
    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            with Session(bind=connection) as db:
                _record_for(db, tenants, "alpha")
                _record_for(db, tenants, "alpha")
                _record_for(db, tenants, "beta")

                alpha = payment_audit.list_events(
                    db,
                    actor_user_id=tenants["alpha"]["user_id"],
                    organization_id=tenants["alpha"][
                        "organization_id"
                    ],
                )

                beta = payment_audit.list_events(
                    db,
                    actor_user_id=tenants["beta"]["user_id"],
                    organization_id=tenants["beta"][
                        "organization_id"
                    ],
                )

                assert len(alpha) == 2
                assert len(beta) == 1

                for row in alpha:
                    assert (
                        row.organization_id
                        == tenants["alpha"]["organization_id"]
                    )

                for row in beta:
                    assert (
                        row.organization_id
                        == tenants["beta"]["organization_id"]
                    )

            transaction.rollback()


def test_tenant_a_cannot_read_tenant_b_by_naming_its_id(
    runtime_engine, tenants, correlation
):
    """The headline isolation property.

    Alpha's owner asks for Beta's organization explicitly. The
    service authorizes before it filters, so the answer is a
    denial rather than Beta's rows.
    """

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            with Session(bind=connection) as db:
                _record_for(db, tenants, "beta")

                with pytest.raises(
                    payment_audit.PaymentAuditAccessDenied
                ):
                    payment_audit.list_events(
                        db,
                        actor_user_id=tenants["alpha"][
                            "user_id"
                        ],
                        organization_id=tenants["beta"][
                            "organization_id"
                        ],
                    )

            transaction.rollback()


def test_an_actor_with_no_membership_is_denied(
    runtime_engine, tenants
):
    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            with Session(bind=connection) as db:
                with pytest.raises(
                    payment_audit.PaymentAuditAccessDenied
                ):
                    payment_audit.list_events(
                        db,
                        actor_user_id=uuid.uuid4(),
                        organization_id=tenants["alpha"][
                            "organization_id"
                        ],
                    )

            transaction.rollback()


def test_an_unknown_organization_is_denied_not_empty(
    runtime_engine, tenants
):
    """A denial, not an empty list.

    An empty list would confirm the organization exists but holds
    no events; a denial reveals nothing either way.
    """

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            with Session(bind=connection) as db:
                with pytest.raises(
                    payment_audit.PaymentAuditAccessDenied
                ):
                    payment_audit.list_events(
                        db,
                        actor_user_id=tenants["alpha"][
                            "user_id"
                        ],
                        organization_id=uuid.uuid4(),
                    )

            transaction.rollback()


def test_a_subject_filter_stays_inside_the_tenant(
    runtime_engine, tenants, correlation
):
    """A subject identifier from another tenant yields nothing.

    Guessing an identifier must not be a way around the scope.
    """

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            with Session(bind=connection) as db:
                beta_subject = uuid.uuid4()

                _record_for(
                    db,
                    tenants,
                    "beta",
                    subject_id=beta_subject,
                )

                rows = payment_audit.list_events(
                    db,
                    actor_user_id=tenants["alpha"]["user_id"],
                    organization_id=tenants["alpha"][
                        "organization_id"
                    ],
                    subject_id=beta_subject,
                )

                assert rows == []

            transaction.rollback()


def test_a_suspended_tenant_cannot_read_its_trail(
    runtime_engine, migrator_engine, tenants, correlation
):
    """Authorization uses the same active-tenant rule as payments."""

    suspended_org = uuid.uuid4()
    suspended_user = uuid.uuid4()
    suffix = uuid.uuid4().hex[:12]

    try:
        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.organizations "
                    "(id, name, slug, status) VALUES "
                    "(:id, 'Suspended Audit', :slug, 'suspended')"
                ),
                {
                    "id": suspended_org,
                    "slug": f"audit-susp-{suffix}",
                },
            )
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.merchant_profiles "
                    "(organization_id, business_name, "
                    "onboarding_status) VALUES "
                    "(:id, 'Suspended Audit', 'approved')"
                ),
                {"id": suspended_org},
            )
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.users "
                    "(id, email, password_hash, is_active) "
                    "VALUES (:id, :email, '!x!', true)"
                ),
                {
                    "id": suspended_user,
                    "email": f"susp-{suffix}@example.invalid",
                },
            )
            connection.execute(
                text(
                    f"INSERT INTO "
                    f"{SCHEMA}.organization_memberships "
                    "(organization_id, user_id, role, status) "
                    "VALUES (:org, :user, 'owner', 'active')"
                ),
                {"org": suspended_org, "user": suspended_user},
            )

        with runtime_engine.connect() as connection:
            with connection.begin() as transaction:
                with Session(bind=connection) as db:
                    with pytest.raises(
                        payment_audit.PaymentAuditAccessDenied
                    ):
                        payment_audit.list_events(
                            db,
                            actor_user_id=suspended_user,
                            organization_id=suspended_org,
                        )

                transaction.rollback()
    finally:
        with migrator_engine.begin() as connection:
            for statement in (
                f"DELETE FROM {SCHEMA}.organization_memberships "
                "WHERE organization_id = :org",
                f"DELETE FROM {SCHEMA}.merchant_profiles "
                "WHERE organization_id = :org",
                f"DELETE FROM {SCHEMA}.organizations "
                "WHERE id = :org",
            ):
                connection.execute(
                    text(statement), {"org": suspended_org}
                )

            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.users WHERE id = :user"
                ),
                {"user": suspended_user},
            )


def test_row_level_security_is_enabled(migrator_engine):
    """The deliberate edit Phase 7G.11 said this would take.

    That phase asserted RLS was *off*, so the report could not
    overstate the position. Phase 7G.12 Workstream B turns it on
    for this table, which is why the assertion is inverted here
    rather than deleted. The behaviour it buys is measured in
    `tests/test_tenant_isolation_postgres.py`.
    """

    with migrator_engine.connect() as connection:
        enabled, forced = connection.execute(
            text(
                "SELECT relrowsecurity, relforcerowsecurity "
                "FROM pg_catalog.pg_class "
                "WHERE oid = CAST(:table AS regclass)"
            ),
            {"table": QUALIFIED},
        ).one()

        policies = connection.execute(
            text(
                "SELECT policyname FROM pg_policies "
                "WHERE schemaname = :schema AND tablename = :table"
            ),
            {"schema": SCHEMA, "table": TABLE},
        ).scalars().all()

    assert enabled is True

    # Not forced, so the table's owner -- the operator identity
    # that migrates and prunes -- stays exempt. Intended, and
    # asserted so it is a documented property.
    assert forced is False

    assert policies == ["tenant_scope"]


# ---------------------------------------------------------------
# A failed mandatory audit fails the business operation
# ---------------------------------------------------------------


def test_an_order_is_not_created_when_its_audit_write_fails(
    runtime_engine, tenants, monkeypatch, correlation
):
    """The property the whole design rests on.

    If the audit write could fail quietly, an order could exist
    with no record of who created it. The write runs in the
    caller's transaction with no exception handling, so the
    failure aborts the order too.
    """

    import app.services.payment_orders as orders_module

    def exploding_record(*args, **kwargs):
        raise IntegrityError(
            "INSERT INTO payflow.payment_audit_events",
            {},
            Exception("audit store unavailable"),
        )

    monkeypatch.setattr(
        orders_module.payment_audit,
        "record_event",
        exploding_record,
    )

    reference = f"audit-fail-{uuid.uuid4().hex[:12]}"
    organization_id = tenants["alpha"]["organization_id"]

    with runtime_engine.connect() as connection:
        outer = connection.begin()

        try:
            with Session(
                bind=connection,
                join_transaction_mode="create_savepoint",
            ) as db:
                with pytest.raises(IntegrityError):
                    with db.begin():
                        create_payment_order(
                            db,
                            actor_user_id=tenants["alpha"][
                                "user_id"
                            ],
                            request=CreatePaymentOrderInput(
                                organization_id=organization_id,
                                merchant_order_reference=reference,
                                amount=Money(12500, "INR"),
                            ),
                        )

            # The order did not survive the failed audit write.
            with Session(bind=connection) as db:
                remaining = db.scalar(
                    text(
                        f"SELECT count(*) FROM "
                        f"{SCHEMA}.payment_orders "
                        "WHERE merchant_order_reference = "
                        ":reference"
                    ),
                    {"reference": reference},
                )

            assert remaining == 0
        finally:
            if outer.is_active:
                outer.rollback()


def test_a_successful_order_and_its_audit_commit_together(
    runtime_engine, tenants, correlation
):
    with runtime_engine.connect() as connection:
        outer = connection.begin()

        try:
            reference = f"audit-ok-{uuid.uuid4().hex[:12]}"

            with Session(
                bind=connection,
                join_transaction_mode="create_savepoint",
            ) as db:
                with db.begin():
                    created = create_payment_order(
                        db,
                        actor_user_id=tenants["alpha"][
                            "user_id"
                        ],
                        request=CreatePaymentOrderInput(
                            organization_id=tenants["alpha"][
                                "organization_id"
                            ],
                            merchant_order_reference=reference,
                            amount=Money(12500, "INR"),
                        ),
                    )

            with Session(bind=connection) as db:
                rows = payment_audit.list_events(
                    db,
                    actor_user_id=tenants["alpha"]["user_id"],
                    organization_id=tenants["alpha"][
                        "organization_id"
                    ],
                    subject_id=created.id,
                )

            assert len(rows) == 1

            row = rows[0]

            assert row.event_type == vocabulary.ORDER_CREATED
            assert row.outcome == vocabulary.OUTCOME_SUCCEEDED
            assert (
                row.actor_type == vocabulary.ACTOR_MERCHANT_USER
            )
            assert row.actor_id == str(
                tenants["alpha"]["user_id"]
            )
            assert row.subject_id == created.id
            assert row.correlation_id == correlation

            # Privacy-safe metadata only.
            assert set(row.event_metadata) == {
                "currency",
                "amount_minor_units",
                "status",
                # Renamed from `role` in Phase 7G.16. An order
                # can now be created by a merchant user or by an
                # API credential, so this field carries a role
                # for the first and a key identifier for the
                # second. A field whose meaning depends on a
                # sibling field is a field a reader will
                # misread, so it says `actor`.
                "actor",
            }
            assert reference not in str(row.event_metadata)
        finally:
            if outer.is_active:
                outer.rollback()


# ---------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------


def test_a_redelivered_webhook_records_one_event(
    runtime_engine, tenants, correlation
):
    organization_id = tenants["alpha"]["organization_id"]
    dedupe_key = f"sandbox_sim:evt_{uuid.uuid4().hex}"

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            with Session(bind=connection) as db:
                # The context an authorized call binds. See
                # `_record_for` for why the writer does not bind
                # its own.
                bind_tenant(
                    db,
                    tenants["alpha"]["organization_id"],
                )

                first = payment_audit.record_deduplicated_event(
                    db,
                    organization_id=organization_id,
                    event_type=vocabulary.WEBHOOK_ACCEPTED,
                    subject_type=(
                        vocabulary.SUBJECT_PROVIDER_EVENT
                    ),
                    actor_type=vocabulary.ACTOR_PROVIDER,
                    actor_id="sandbox_sim",
                    outcome=vocabulary.OUTCOME_SUCCEEDED,
                    dedupe_key=dedupe_key,
                )

                second = payment_audit.record_deduplicated_event(
                    db,
                    organization_id=organization_id,
                    event_type=vocabulary.WEBHOOK_ACCEPTED,
                    subject_type=(
                        vocabulary.SUBJECT_PROVIDER_EVENT
                    ),
                    actor_type=vocabulary.ACTOR_PROVIDER,
                    actor_id="sandbox_sim",
                    outcome=vocabulary.OUTCOME_SUCCEEDED,
                    dedupe_key=dedupe_key,
                )

                assert first.written is True
                assert first.deduplicated is False
                assert second.written is False
                assert second.deduplicated is True

                stored = db.scalar(
                    select(func.count())
                    .select_from(PaymentAuditEvent.__table__)
                    .where(
                        PaymentAuditEvent.organization_id
                        == organization_id,
                        PaymentAuditEvent.event_type
                        == vocabulary.WEBHOOK_ACCEPTED,
                    )
                )

                assert stored == 1

            transaction.rollback()


def test_the_same_key_in_another_tenant_is_a_separate_event(
    runtime_engine, tenants, correlation
):
    """Uniqueness is per tenant, not global.

    Two providers can legitimately use the same event identifier
    for two different merchants.
    """

    dedupe_key = f"sandbox_sim:evt_{uuid.uuid4().hex}"

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            with Session(bind=connection) as db:
                for name in ("alpha", "beta"):
                    # One transaction, two tenants in turn. Each
                    # gets its own context, which is exactly the
                    # case `clear_tenant` exists for: a missing
                    # bind would otherwise reuse the previous
                    # tenant's context silently.
                    clear_tenant(db)
                    bind_tenant(
                        db,
                        tenants[name]["organization_id"],
                    )

                    result = (
                        payment_audit.record_deduplicated_event(
                            db,
                            organization_id=tenants[name][
                                "organization_id"
                            ],
                            event_type=(
                                vocabulary.WEBHOOK_ACCEPTED
                            ),
                            subject_type=(
                                vocabulary.SUBJECT_PROVIDER_EVENT
                            ),
                            actor_type=(
                                vocabulary.ACTOR_PROVIDER
                            ),
                            outcome=(
                                vocabulary.OUTCOME_SUCCEEDED
                            ),
                            dedupe_key=dedupe_key,
                        )
                    )

                    assert result.written is True

            transaction.rollback()


def test_the_table_has_exactly_two_unique_indexes(
    migrator_engine,
):
    """What makes an untargeted ON CONFLICT safe here.

    `record_deduplicated_event` uses `ON CONFLICT DO NOTHING`
    with no arbiter, because naming one would reference
    `dedupe_key` and so require SELECT on a column deliberately
    withheld from the read grant. An untargeted clause absorbs
    ANY unique violation, so the set of unique indexes is pinned:
    adding a third would otherwise start being silently swallowed
    by the audit write.
    """

    with migrator_engine.connect() as connection:
        unique = set(
            connection.execute(
                text(
                    """
                    SELECT i.relname
                    FROM pg_catalog.pg_index x
                    JOIN pg_catalog.pg_class i
                      ON i.oid = x.indexrelid
                    WHERE x.indrelid = CAST(:table AS regclass)
                      AND x.indisunique
                    """
                ),
                {"table": QUALIFIED},
            ).scalars().all()
        )

    assert unique == {
        "pk_payment_audit_events",
        "uq_payment_audit_events_dedupe_key",
    }, unique


def test_events_without_a_dedupe_key_are_unconstrained(
    runtime_engine, tenants, correlation
):
    """The unique index is partial, so ordinary events are free."""

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            with Session(bind=connection) as db:
                for _ in range(5):
                    _record_for(db, tenants, "alpha")

                rows = payment_audit.list_events(
                    db,
                    actor_user_id=tenants["alpha"]["user_id"],
                    organization_id=tenants["alpha"][
                        "organization_id"
                    ],
                )

                assert len(rows) == 5

            transaction.rollback()


def test_concurrent_redeliveries_record_one_event(
    runtime_engine, migrator_engine, tenants
):
    """Two deliveries arriving together still produce one row.

    ON CONFLICT DO NOTHING against the partial unique index needs
    no lock and no prior read, so this holds without serialising
    webhook ingestion.
    """

    organization_id = tenants["alpha"]["organization_id"]
    dedupe_key = f"sandbox_sim:evt_{uuid.uuid4().hex}"

    racers = 6
    barrier = threading.Barrier(racers)
    written = []
    deduplicated = []
    errors = []
    guard = threading.Lock()

    engine = _engine(lab.RUNTIME_ROLE)

    def racer():
        try:
            token = bind_correlation_id(
                "concurrent-dedupe-corr-1"
            )

            try:
                barrier.wait(timeout=30)

                with engine.connect() as connection:
                    with connection.begin():
                        with Session(
                            bind=connection,
                            join_transaction_mode=(
                                "create_savepoint"
                            ),
                        ) as db:
                            bind_tenant(db, organization_id)

                            result = payment_audit.record_deduplicated_event(
                                db,
                                organization_id=organization_id,
                                event_type=(
                                    vocabulary.WEBHOOK_ACCEPTED
                                ),
                                subject_type=(
                                    vocabulary.SUBJECT_PROVIDER_EVENT
                                ),
                                actor_type=(
                                    vocabulary.ACTOR_PROVIDER
                                ),
                                outcome=(
                                    vocabulary.OUTCOME_SUCCEEDED
                                ),
                                dedupe_key=dedupe_key,
                            )

                            db.commit()

                            with guard:
                                if result.written:
                                    written.append(1)
                                else:
                                    deduplicated.append(1)
            finally:
                reset_correlation_id(token)
        except Exception as exc:  # noqa: BLE001
            with guard:
                errors.append(repr(exc))

    threads = [
        threading.Thread(target=racer) for _ in range(racers)
    ]

    try:
        for thread in threads:
            thread.start()

        for thread in threads:
            thread.join(timeout=60)

        engine.dispose()

        assert errors == [], errors
        assert len(written) == 1, (
            f"{len(written)} of {racers} racers wrote a row"
        )
        assert len(deduplicated) == racers - 1

        with migrator_engine.connect() as connection:
            stored = connection.execute(
                text(
                    f"SELECT count(*) FROM {QUALIFIED} "
                    "WHERE dedupe_key = :dedupe_key"
                ),
                {"dedupe_key": dedupe_key},
            ).scalar()

        assert stored == 1
    finally:
        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    f"DELETE FROM {QUALIFIED} "
                    "WHERE dedupe_key = :dedupe_key"
                ),
                {"dedupe_key": dedupe_key},
            )


# ---------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------


def test_the_request_correlation_id_reaches_the_stored_row(
    runtime_engine, tenants
):
    token = bind_correlation_id("stored-correlation-abc123")

    try:
        with runtime_engine.connect() as connection:
            with connection.begin() as transaction:
                with Session(bind=connection) as db:
                    _record_for(db, tenants, "alpha")

                    rows = payment_audit.list_events(
                        db,
                        actor_user_id=tenants["alpha"][
                            "user_id"
                        ],
                        organization_id=tenants["alpha"][
                            "organization_id"
                        ],
                    )

                    assert rows
                    assert (
                        rows[0].correlation_id
                        == "stored-correlation-abc123"
                    )

                transaction.rollback()
    finally:
        reset_correlation_id(token)


def test_a_background_operation_still_gets_an_identifier(
    runtime_engine, tenants
):
    """No request, so one is generated rather than left null."""

    token = bind_correlation_id(None)

    try:
        with runtime_engine.connect() as connection:
            with connection.begin() as transaction:
                with Session(bind=connection) as db:
                    _record_for(db, tenants, "alpha")

                    rows = payment_audit.list_events(
                        db,
                        actor_user_id=tenants["alpha"][
                            "user_id"
                        ],
                        organization_id=tenants["alpha"][
                            "organization_id"
                        ],
                    )

                    assert rows
                    assert len(rows[0].correlation_id) == 32
                transaction.rollback()
    finally:
        reset_correlation_id(token)


# ---------------------------------------------------------------
# The identity audit boundary did not move
# ---------------------------------------------------------------


def test_identity_audit_readable_columns_are_unchanged(
    runtime_engine,
):
    with runtime_engine.connect() as connection:
        readable = columns_with(
            connection,
            role=lab.RUNTIME_ROLE,
            table=AUDIT,
            privilege="SELECT",
        )

    assert readable == AUDIT_READABLE


def test_the_old_throttle_query_is_still_refused(runtime_engine):
    """A standing regression guard from Phase 7G.10."""

    with runtime_engine.connect() as connection:
        with connection.begin() as transaction:
            assert (
                _refused(
                    connection,
                    f"SELECT count(*) FROM {AUDIT} "
                    "WHERE action = 'x'",
                )
                == INSUFFICIENT_PRIVILEGE
            )

            transaction.rollback()


def test_identity_audit_events_remain_immutable(runtime_engine):
    with runtime_engine.connect() as connection:
        held = privileges(
            connection,
            role=lab.RUNTIME_ROLE,
            table=AUDIT,
        )

    for privilege in (
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
    ):
        assert held[privilege] is False, privilege


def test_the_two_trails_are_different_tables(migrator_engine):
    with migrator_engine.connect() as connection:
        count = connection.execute(
            text(
                "SELECT count(*) FROM pg_catalog.pg_tables "
                "WHERE schemaname = :schema "
                "AND tablename IN "
                "('audit_events', 'payment_audit_events')"
            ),
            {"schema": SCHEMA},
        ).scalar()

    assert count == 2
