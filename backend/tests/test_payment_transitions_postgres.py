"""Real-PostgreSQL tests for the payment transition service.

Explicit opt-in only, against the attested disposable lab.

Covers the parts that cannot be proven without a database: the
conditional write under a real row lock, the append-only history
table and its constraints, the derived order status, and two
genuinely concurrent writers racing for the same attempt.

Most tests run inside a transaction that is rolled back. The
concurrency test must commit, because two connections cannot see
each other's uncommitted rows; it cleans up after itself and a
closing test asserts the payment tables are empty again.

No provider is contacted and no worker is started.
"""

import os
import threading
import uuid

from datetime import datetime, timezone

import pytest

from sqlalchemy import create_engine, text, update
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

import app.models  # noqa: F401
from app.core.tenant_context import bind_tenant
from app.models.payments import PaymentAttempt
from app.payments.contracts import PaymentState
from app.payments.state_machine import (
    IllegalTransition,
    OrderState,
    TransitionOutcome,
    TransitionTrigger,
)
from app.services import payment_transitions as service
from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_TRANSITION_TEST_DB"

SCHEMA = "payflow"

HISTORY = "payment_attempt_transitions"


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


def make_engine(role):
    return create_engine(
        lab.role_url(role),
        poolclass=NullPool,
        connect_args={"connect_timeout": 10},
    )


@pytest.fixture(scope="module")
def migrator_engine():
    engine = make_engine(lab.MIGRATOR_ROLE)

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection,
                expected_role=lab.MIGRATOR_ROLE,
            )

        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def runtime_engine():
    engine = make_engine(lab.RUNTIME_ROLE)

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection,
                expected_role=lab.RUNTIME_ROLE,
            )

        yield engine
    finally:
        engine.dispose()


def seed_identity(connection, *, role="owner"):
    """One organization, one member with the given role."""

    organization = uuid.uuid4()
    user = uuid.uuid4()

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.organizations "
            "(id, name, slug, status, created_at) VALUES "
            "(:id, :name, :slug, 'active', now())"
        ),
        {
            "id": organization,
            "name": "Txn Lab",
            "slug": f"org-{organization.hex[:12]}",
        },
    )

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.users "
            "(id, email, password_hash, is_active, created_at) "
            "VALUES (:id, :email, 'x', true, now())"
        ),
        {
            "id": user,
            "email": f"txn-{user.hex[:10]}@example.invalid",
        },
    )

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.organization_memberships "
            "(id, organization_id, user_id, role, status, "
            "created_at) VALUES (:id, :org, :user, :role, "
            "'active', now())"
        ),
        {
            "id": uuid.uuid4(),
            "org": organization,
            "user": user,
            "role": role,
        },
    )

    return organization, user


def seed_attempt(
    connection,
    organization,
    *,
    status="created",
    order_status="open",
):
    order = uuid.uuid4()
    attempt = uuid.uuid4()

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.payment_orders "
            "(id, organization_id, merchant_order_reference, "
            "amount_minor_units, currency, status, created_at) "
            "VALUES (:id, :org, :ref, 12500, 'INR', "
            ":status, now())"
        ),
        {
            "id": order,
            "org": organization,
            "ref": f"ref-{order.hex[:12]}",
            "status": order_status,
        },
    )

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.payment_attempts "
            "(id, organization_id, order_id, attempt_number, "
            "amount_minor_units, currency, provider_code, "
            "status, created_at) VALUES (:id, :org, :order, 1, "
            "12500, 'INR', 'sandbox', :status, now())"
        ),
        {
            "id": attempt,
            "org": organization,
            "order": order,
            "status": status,
        },
    )

    return order, attempt


def remove(connection, organization):
    for statement in (
        # Phase 7G.11 added payflow.payment_audit_events with a
        # RESTRICT foreign key to organizations, so a tenant
        # with recorded payment history cannot be deleted while
        # that history exists. That is the intended production
        # behaviour -- audit evidence is not silently orphaned
        # by removing a tenant -- so the teardown clears its own
        # audit rows first rather than the constraint being
        # relaxed.
        f"DELETE FROM {SCHEMA}.payment_audit_events "
        "WHERE organization_id = :org",
        f"DELETE FROM {SCHEMA}.{HISTORY} "
        "WHERE organization_id = :org",
        f"DELETE FROM {SCHEMA}.payment_attempts "
        "WHERE organization_id = :org",
        f"DELETE FROM {SCHEMA}.payment_orders "
        "WHERE organization_id = :org",
        f"DELETE FROM {SCHEMA}.organization_memberships "
        "WHERE organization_id = :org",
        f"DELETE FROM {SCHEMA}.organizations WHERE id = :org",
    ):
        connection.execute(text(statement), {"org": organization})

    connection.execute(
        text(
            f"DELETE FROM {SCHEMA}.users WHERE id NOT IN "
            f"(SELECT user_id FROM "
            f"{SCHEMA}.organization_memberships)"
        )
    )


@pytest.fixture
def lab_session(runtime_engine, migrator_engine):
    """A rolled-back session, with identity seeded and visible.

    Identity rows are committed by the migrator because the
    service's RBAC lookup runs on a different connection's
    snapshot; everything the service writes is rolled back.
    """

    with migrator_engine.begin() as connection:
        organization, user = seed_identity(connection)
        order, attempt = seed_attempt(connection, organization)

    connection = runtime_engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, expire_on_commit=False)

    try:
        yield {
            "db": session,
            "organization": organization,
            "user": user,
            "order": order,
            "attempt": attempt,
        }
    finally:
        session.close()
        transaction.rollback()
        connection.close()

        with migrator_engine.begin() as cleanup:
            remove(cleanup, organization)


def enable_system_triggers(monkeypatch):
    """Enable the non-merchant transition paths for one test.

    This is an operator setting, not a caller-supplied flag. It
    grants no principal and opens no route; it only makes the
    provider and sweep code paths reachable so they can be
    tested at all.
    """

    original = service.get_settings

    def enabled():
        settings = original()

        return type(
            "LabSettings",
            (),
            {
                "payment_transitions_enabled": True,
                "app_env": settings.app_env,
            },
        )()

    monkeypatch.setattr(service, "get_settings", enabled)


def history_rows(session, organization, attempt):
    return session.execute(
        text(
            f"SELECT from_status, to_status, trigger, reason, "
            f"occurred_at FROM {SCHEMA}.{HISTORY} "
            "WHERE organization_id = :org AND attempt_id = :att "
            "ORDER BY occurred_at"
        ),
        {"org": organization, "att": attempt},
    ).fetchall()


def attempt_status(session, attempt):
    return session.execute(
        text(
            f"SELECT status FROM {SCHEMA}.payment_attempts "
            "WHERE id = :id"
        ),
        {"id": attempt},
    ).scalar_one()


def order_status(session, order):
    return session.execute(
        text(
            f"SELECT status FROM {SCHEMA}.payment_orders "
            "WHERE id = :id"
        ),
        {"id": order},
    ).scalar_one()


# --- the lab is what we think it is --------------------------


def test_the_schema_holds_the_history_table(migrator_engine):
    with migrator_engine.connect() as connection:
        present, = connection.execute(
            text(
                "SELECT count(*) FROM pg_catalog.pg_tables "
                "WHERE schemaname = :schema AND tablename = :name"
            ),
            {"schema": SCHEMA, "name": HISTORY},
        ).one()

    assert present == 1


def test_the_tenant_unique_constraint_exists(migrator_engine):
    with migrator_engine.connect() as connection:
        present, = connection.execute(
            text(
                "SELECT count(*) FROM pg_catalog.pg_constraint "
                "WHERE conname = 'uq_payment_attempts_tenant_id'"
            )
        ).one()

    assert present == 1


# --- merchant cancellation -----------------------------------


def test_a_merchant_can_cancel_a_live_attempt(lab_session):
    receipt = service.cancel_attempt(
        lab_session["db"],
        actor_user_id=lab_session["user"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
    )

    assert receipt.changed
    assert receipt.to_state is PaymentState.CANCELLED
    assert receipt.reason == "merchant_requested"

    assert (
        attempt_status(lab_session["db"], lab_session["attempt"])
        == "cancelled"
    )


def test_cancellation_writes_exactly_one_history_row(
    lab_session,
):
    service.cancel_attempt(
        lab_session["db"],
        actor_user_id=lab_session["user"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
    )

    rows = history_rows(
        lab_session["db"],
        lab_session["organization"],
        lab_session["attempt"],
    )

    assert len(rows) == 1
    assert rows[0].from_status == "created"
    assert rows[0].to_status == "cancelled"
    assert rows[0].trigger == "merchant_cancel"
    assert rows[0].reason == "merchant_requested"


def test_the_history_timestamp_comes_from_the_database(
    lab_session,
):
    before = datetime.now(timezone.utc)

    service.cancel_attempt(
        lab_session["db"],
        actor_user_id=lab_session["user"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
    )

    rows = history_rows(
        lab_session["db"],
        lab_session["organization"],
        lab_session["attempt"],
    )

    # The application cannot choose this value, so it cannot
    # backdate history.
    assert rows[0].occurred_at >= before


def test_cancelling_twice_is_a_duplicate(lab_session):
    service.cancel_attempt(
        lab_session["db"],
        actor_user_id=lab_session["user"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
    )

    second = service.cancel_attempt(
        lab_session["db"],
        actor_user_id=lab_session["user"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
    )

    assert not second.changed
    assert second.outcome is TransitionOutcome.IGNORE_DUPLICATE

    rows = history_rows(
        lab_session["db"],
        lab_session["organization"],
        lab_session["attempt"],
    )

    assert len(rows) == 1


def test_a_settled_attempt_cannot_be_cancelled(
    lab_session,
    migrator_engine,
):
    # Phase 7G.13 put `payment_attempts` under a policy, so
    # this seeding UPDATE needs the tenant context the service
    # binds. Without it the statement affects zero rows and
    # raises nothing, the attempt stays in its original state,
    # and the test below stops testing what it says it does --
    # it was passing by accident before this bind was added.
    bind_tenant(
        lab_session["db"],
        lab_session["organization"],
    )

    updated = lab_session["db"].execute(
        update(PaymentAttempt.__table__)
        .where(PaymentAttempt.id == lab_session["attempt"])
        .values(status="succeeded")
    )

    assert updated.rowcount == 1, (
        "the seeding update affected no row, so the attempt is "
        "not settled and this test would pass vacuously"
    )

    with pytest.raises(IllegalTransition):
        service.cancel_attempt(
            lab_session["db"],
            actor_user_id=lab_session["user"],
            organization_id=lab_session["organization"],
            attempt_id=lab_session["attempt"],
        )


# --- authorization -------------------------------------------


def test_an_unknown_attempt_is_refused(lab_session):
    with pytest.raises(service.AttemptNotFound):
        service.cancel_attempt(
            lab_session["db"],
            actor_user_id=lab_session["user"],
            organization_id=lab_session["organization"],
            attempt_id=uuid.uuid4(),
        )


def test_another_tenants_attempt_is_invisible(lab_session):
    with pytest.raises(
        (service.AttemptNotFound, service.TransitionAccessDenied)
    ):
        service.cancel_attempt(
            lab_session["db"],
            actor_user_id=lab_session["user"],
            organization_id=uuid.uuid4(),
            attempt_id=lab_session["attempt"],
        )


def test_a_non_member_cannot_cancel(lab_session):
    with pytest.raises(service.TransitionAccessDenied):
        service.cancel_attempt(
            lab_session["db"],
            actor_user_id=uuid.uuid4(),
            organization_id=lab_session["organization"],
            attempt_id=lab_session["attempt"],
        )


def test_a_viewer_cannot_cancel(
    runtime_engine,
    migrator_engine,
):
    with migrator_engine.begin() as connection:
        organization, user = seed_identity(
            connection,
            role="viewer",
        )
        _, attempt = seed_attempt(connection, organization)

    connection = runtime_engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, expire_on_commit=False)

    try:
        with pytest.raises(service.TransitionAccessDenied):
            service.cancel_attempt(
                session,
                actor_user_id=user,
                organization_id=organization,
                attempt_id=attempt,
            )
    finally:
        session.close()
        transaction.rollback()
        connection.close()

        with migrator_engine.begin() as cleanup:
            remove(cleanup, organization)


# --- the system triggers stay gated --------------------------


@pytest.mark.parametrize(
    "trigger",
    [
        TransitionTrigger.PROVIDER_EVENT,
        TransitionTrigger.PROVIDER_FETCH,
        TransitionTrigger.EXPIRY_SWEEP,
        TransitionTrigger.RECOVERY,
    ],
)
def test_a_system_trigger_is_refused_by_default(
    lab_session,
    trigger,
):
    with pytest.raises(service.TransitionNotEnabled):
        service.apply_transition(
            lab_session["db"],
            organization_id=lab_session["organization"],
            attempt_id=lab_session["attempt"],
            to_state=PaymentState.SUCCEEDED,
            trigger=trigger,
        )


def test_a_system_trigger_may_not_carry_a_user(
    lab_session,
    monkeypatch,
):
    enable_system_triggers(monkeypatch)

    with pytest.raises(service.TransitionAccessDenied):
        service.apply_transition(
            lab_session["db"],
            organization_id=lab_session["organization"],
            attempt_id=lab_session["attempt"],
            to_state=PaymentState.SUCCEEDED,
            trigger=TransitionTrigger.PROVIDER_EVENT,
            actor_user_id=lab_session["user"],
        )


# --- the provider-driven lifecycle, once reachable -----------


def test_a_successful_payment_marks_the_order_paid(
    lab_session,
    monkeypatch,
):
    enable_system_triggers(monkeypatch)

    receipt = service.apply_transition(
        lab_session["db"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
        to_state=PaymentState.SUCCEEDED,
        trigger=TransitionTrigger.PROVIDER_EVENT,
        evidence_id="evt_lab_1",
    )

    assert receipt.changed
    assert receipt.order_state is OrderState.PAID

    assert (
        order_status(lab_session["db"], lab_session["order"])
        == "paid"
    )


def test_a_failed_payment_leaves_the_order_open(
    lab_session,
    monkeypatch,
):
    enable_system_triggers(monkeypatch)

    receipt = service.apply_transition(
        lab_session["db"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
        to_state=PaymentState.FAILED,
        trigger=TransitionTrigger.PROVIDER_EVENT,
    )

    assert receipt.changed
    assert receipt.reason == "provider_declined"

    # A merchant may still retry, so the order is not closed.
    assert (
        order_status(lab_session["db"], lab_session["order"])
        == "open"
    )


def test_a_full_lifecycle_records_every_step(
    lab_session,
    monkeypatch,
):
    enable_system_triggers(monkeypatch)

    for state in (
        PaymentState.PROCESSING,
        PaymentState.AUTHORIZED,
        PaymentState.SUCCEEDED,
    ):
        receipt = service.apply_transition(
            lab_session["db"],
            organization_id=lab_session["organization"],
            attempt_id=lab_session["attempt"],
            to_state=state,
            trigger=TransitionTrigger.PROVIDER_EVENT,
        )

        assert receipt.changed

    rows = history_rows(
        lab_session["db"],
        lab_session["organization"],
        lab_session["attempt"],
    )

    assert [row.to_status for row in rows] == [
        "processing",
        "authorized",
        "succeeded",
    ]

    assert [row.from_status for row in rows] == [
        "created",
        "processing",
        "authorized",
    ]


def test_a_stale_event_writes_nothing(
    lab_session,
    monkeypatch,
):
    enable_system_triggers(monkeypatch)

    service.apply_transition(
        lab_session["db"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
        to_state=PaymentState.SUCCEEDED,
        trigger=TransitionTrigger.PROVIDER_EVENT,
    )

    receipt = service.apply_transition(
        lab_session["db"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
        to_state=PaymentState.PROCESSING,
        trigger=TransitionTrigger.PROVIDER_EVENT,
    )

    assert receipt.outcome is TransitionOutcome.IGNORE_STALE

    rows = history_rows(
        lab_session["db"],
        lab_session["organization"],
        lab_session["attempt"],
    )

    assert len(rows) == 1


def test_a_contradiction_is_raised_not_recorded(
    lab_session,
    monkeypatch,
):
    enable_system_triggers(monkeypatch)

    service.apply_transition(
        lab_session["db"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
        to_state=PaymentState.SUCCEEDED,
        trigger=TransitionTrigger.PROVIDER_EVENT,
    )

    with pytest.raises(IllegalTransition):
        service.apply_transition(
            lab_session["db"],
            organization_id=lab_session["organization"],
            attempt_id=lab_session["attempt"],
            to_state=PaymentState.FAILED,
            trigger=TransitionTrigger.PROVIDER_EVENT,
        )


def test_an_expiry_sweep_fails_the_attempt(
    lab_session,
    monkeypatch,
):
    enable_system_triggers(monkeypatch)

    receipt = service.apply_transition(
        lab_session["db"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
        to_state=PaymentState.FAILED,
        trigger=TransitionTrigger.EXPIRY_SWEEP,
    )

    assert receipt.changed
    assert receipt.reason == "attempt_expired"

    rows = history_rows(
        lab_session["db"],
        lab_session["organization"],
        lab_session["attempt"],
    )

    assert rows[0].trigger == "expiry_sweep"
    assert rows[0].reason == "attempt_expired"


def test_history_is_readable_oldest_first(
    lab_session,
    monkeypatch,
):
    enable_system_triggers(monkeypatch)

    for state in (
        PaymentState.PROCESSING,
        PaymentState.SUCCEEDED,
    ):
        service.apply_transition(
            lab_session["db"],
            organization_id=lab_session["organization"],
            attempt_id=lab_session["attempt"],
            to_state=state,
            trigger=TransitionTrigger.PROVIDER_EVENT,
        )

    stored = service.transition_history(
        lab_session["db"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
    )

    assert [row.to_status for row in stored] == [
        "processing",
        "succeeded",
    ]


# --- the history table defends itself ------------------------


def test_the_runtime_role_cannot_amend_history(lab_session):
    service.cancel_attempt(
        lab_session["db"],
        actor_user_id=lab_session["user"],
        organization_id=lab_session["organization"],
        attempt_id=lab_session["attempt"],
    )

    with pytest.raises(ProgrammingError) as caught:
        lab_session["db"].execute(
            text(
                f"UPDATE {SCHEMA}.{HISTORY} "
                "SET to_status = 'succeeded'"
            )
        )

    assert "permission denied" in str(caught.value).lower()


def test_the_runtime_role_cannot_delete_history(lab_session):
    with pytest.raises(ProgrammingError) as caught:
        lab_session["db"].execute(
            text(f"DELETE FROM {SCHEMA}.{HISTORY}")
        )

    assert "permission denied" in str(caught.value).lower()


def test_the_runtime_role_cannot_choose_the_timestamp(
    lab_session,
):
    with pytest.raises(ProgrammingError) as caught:
        lab_session["db"].execute(
            text(
                f"INSERT INTO {SCHEMA}.{HISTORY} "
                "(organization_id, attempt_id, from_status, "
                "to_status, trigger, reason, occurred_at) "
                "VALUES (:org, :att, 'created', 'processing', "
                "'provider_event', 'provider_reported', now())"
            ),
            {
                "org": lab_session["organization"],
                "att": lab_session["attempt"],
            },
        )

    assert "permission denied" in str(caught.value).lower()


def test_a_backward_transition_cannot_be_stored(
    migrator_engine,
):
    with migrator_engine.begin() as connection:
        organization, _ = seed_identity(connection)
        _, attempt = seed_attempt(connection, organization)

    try:
        with migrator_engine.connect() as connection:
            transaction = connection.begin()

            with pytest.raises(IntegrityError):
                connection.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.{HISTORY} "
                        "(organization_id, attempt_id, "
                        "from_status, to_status, trigger, reason) "
                        "VALUES (:org, :att, 'succeeded', "
                        "'processing', 'provider_event', "
                        "'provider_reported')"
                    ),
                    {"org": organization, "att": attempt},
                )

            transaction.rollback()
    finally:
        with migrator_engine.begin() as cleanup:
            remove(cleanup, organization)


def test_a_state_cannot_be_entered_twice(migrator_engine):
    with migrator_engine.begin() as connection:
        organization, _ = seed_identity(connection)
        _, attempt = seed_attempt(connection, organization)

    try:
        with migrator_engine.connect() as connection:
            transaction = connection.begin()

            for _ in range(2):
                if _ == 1:
                    context = pytest.raises(IntegrityError)
                else:
                    context = None

                statement = text(
                    f"INSERT INTO {SCHEMA}.{HISTORY} "
                    "(organization_id, attempt_id, from_status, "
                    "to_status, trigger, reason) VALUES "
                    "(:org, :att, 'created', 'processing', "
                    "'provider_event', 'provider_reported')"
                )

                params = {
                    "org": organization,
                    "att": attempt,
                }

                if context is None:
                    connection.execute(statement, params)
                else:
                    with context:
                        connection.execute(statement, params)

            transaction.rollback()
    finally:
        with migrator_engine.begin() as cleanup:
            remove(cleanup, organization)


def test_history_cannot_name_another_tenants_attempt(
    migrator_engine,
):
    with migrator_engine.begin() as connection:
        organization, _ = seed_identity(connection)
        _, attempt = seed_attempt(connection, organization)

    try:
        with migrator_engine.connect() as connection:
            transaction = connection.begin()

            with pytest.raises(IntegrityError):
                connection.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.{HISTORY} "
                        "(organization_id, attempt_id, "
                        "from_status, to_status, trigger, reason) "
                        "VALUES (:org, :att, 'created', "
                        "'processing', 'provider_event', "
                        "'provider_reported')"
                    ),
                    {"org": uuid.uuid4(), "att": attempt},
                )

            transaction.rollback()
    finally:
        with migrator_engine.begin() as cleanup:
            remove(cleanup, organization)


# --- genuine concurrency -------------------------------------


def test_two_writers_race_and_only_one_wins(
    runtime_engine,
    migrator_engine,
    monkeypatch,
):
    """Two committed transactions, one attempt, opposite states.

    Both start from ``processing``. The row lock serialises
    them, so the second one re-reads the state the first
    committed and the policy then refuses the contradiction.
    Exactly one transition is recorded.
    """

    with migrator_engine.begin() as connection:
        organization, user = seed_identity(connection)
        order, attempt = seed_attempt(
            connection,
            organization,
            status="processing",
        )

    barrier = threading.Barrier(2)
    outcomes = {}

    def writer(name, target):
        engine = make_engine(lab.RUNTIME_ROLE)

        try:
            with engine.connect() as connection:
                session = Session(
                    bind=connection,
                    expire_on_commit=False,
                )

                # Make both sessions reach the lock together.
                barrier.wait(timeout=20)

                try:
                    service.apply_transition(
                        session,
                        organization_id=organization,
                        attempt_id=attempt,
                        to_state=target,
                        trigger=TransitionTrigger.PROVIDER_EVENT,
                    )
                    session.commit()
                    outcomes[name] = "applied"
                except IllegalTransition:
                    session.rollback()
                    outcomes[name] = "refused"
                except service.ConcurrentTransition:
                    session.rollback()
                    outcomes[name] = "replan"
                except Exception as error:  # noqa: BLE001
                    session.rollback()
                    outcomes[name] = f"error:{type(error).__name__}"
                finally:
                    session.close()
        finally:
            engine.dispose()

    original = service.get_settings

    def enabled():
        settings = original()

        return type(
            "LabSettings",
            (),
            {
                "payment_transitions_enabled": True,
                "app_env": settings.app_env,
            },
        )()

    monkeypatch.setattr(service, "get_settings", enabled)

    try:
        threads = [
            threading.Thread(
                target=writer,
                args=("winner", PaymentState.SUCCEEDED),
            ),
            threading.Thread(
                target=writer,
                args=("loser", PaymentState.FAILED),
            ),
        ]

        for thread in threads:
            thread.start()

        for thread in threads:
            thread.join(timeout=40)

        assert len(outcomes) == 2

        applied = [
            name
            for name, result in outcomes.items()
            if result == "applied"
        ]

        assert len(applied) == 1, outcomes

        # Exactly one history row, and the attempt holds exactly
        # one terminal state.
        with migrator_engine.connect() as connection:
            rows = connection.execute(
                text(
                    f"SELECT to_status FROM {SCHEMA}.{HISTORY} "
                    "WHERE attempt_id = :att"
                ),
                {"att": attempt},
            ).fetchall()

            status = connection.execute(
                text(
                    f"SELECT status FROM {SCHEMA}.payment_attempts "
                    "WHERE id = :id"
                ),
                {"id": attempt},
            ).scalar_one()

        assert len(rows) == 1, rows
        assert status in ("succeeded", "failed")
        assert rows[0].to_status == status
    finally:
        with migrator_engine.begin() as cleanup:
            remove(cleanup, organization)


def test_a_rolled_back_transition_leaves_no_trace(
    runtime_engine,
    migrator_engine,
):
    with migrator_engine.begin() as connection:
        organization, user = seed_identity(connection)
        _, attempt = seed_attempt(connection, organization)

    try:
        connection = runtime_engine.connect()
        transaction = connection.begin()
        session = Session(bind=connection, expire_on_commit=False)

        service.cancel_attempt(
            session,
            actor_user_id=user,
            organization_id=organization,
            attempt_id=attempt,
        )

        session.close()
        transaction.rollback()
        connection.close()

        with migrator_engine.connect() as connection:
            rows, = connection.execute(
                text(
                    f"SELECT count(*) FROM {SCHEMA}.{HISTORY} "
                    "WHERE attempt_id = :att"
                ),
                {"att": attempt},
            ).one()

            status = connection.execute(
                text(
                    f"SELECT status FROM {SCHEMA}.payment_attempts "
                    "WHERE id = :id"
                ),
                {"id": attempt},
            ).scalar_one()

        assert rows == 0
        assert status == "created"
    finally:
        with migrator_engine.begin() as cleanup:
            remove(cleanup, organization)


# --- integrity after the run ---------------------------------


def test_the_payment_tables_are_empty_again(migrator_engine):
    with migrator_engine.connect() as connection:
        for table in (
            HISTORY,
            "payment_attempts",
            "payment_orders",
            "organizations",
            "users",
        ):
            count, = connection.execute(
                text(f"SELECT count(*) FROM {SCHEMA}.{table}")
            ).one()

            assert count == 0, table
