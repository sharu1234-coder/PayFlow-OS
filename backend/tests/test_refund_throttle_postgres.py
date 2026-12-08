"""The refund rate limiter against real PostgreSQL.

Phase 7G.18, gap G29.

The offline suite (``test_refund_rate_policy.py``) proves the
arithmetic and the HTTP suite proves the endpoint's behaviour.
This file proves the three things that only a real database can
show.

**A.** The privilege boundary, measured as the runtime role. A
limiter is a control only while the identity being limited cannot
edit its counters. ``UPDATE`` withheld is what makes a count
uneditable, ``DELETE`` withheld is what stops a caller clearing a
bucket it just filled, and no ``SELECT`` on ``id`` is what forces
a Core insert with no ``RETURNING``.

**B.** Row-level security. The limiter's own state is tenant
state: a decision made from another tenant's rows would be a
tenant-isolation hole, and one merchant able to fill another's
bucket could deny them refunds.

**C.** Multi-instance safety. This is the claim that justifies a
database-backed limiter over the in-process token bucket the
webhook route uses, and it is the one claim that is false if the
advisory lock does not actually serialize. Two real connections,
two real threads.

Opt-in. Runs only when ``PAYFLOW_REFUND_THROTTLE_TEST_DB`` names
the same database the attested lab target declares. Nothing here
addresses port 5432.
"""

import os
import threading
import uuid

from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa

from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.core.tenant_context import bind_tenant
from app.models.request_throttle import RequestThrottleAttempt
from app.payments.refund_rate_policy import (
    SCOPE_ACTOR,
    SCOPE_DENIED,
    SCOPE_ORG,
    SCOPE_PAYMENT,
    SCOPES,
)
from app.services.refund_throttle import (
    RefundRateLimited,
    enforce_refund_rate_limits,
    lock_key,
)
from app.services.request_throttle_store import (
    insert_statement,
    observe_bucket,
    record_attempt,
)
from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_REFUND_THROTTLE_TEST_DB"

SCHEMA = "payflow"
TABLE = f"{SCHEMA}.request_throttle_attempts"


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
# Engines and a tenant
# ---------------------------------------------------------------


@pytest.fixture(scope="module")
def owner_engine():
    engine = sa.create_engine(
        lab.role_url(lab.MIGRATOR_ROLE), poolclass=NullPool
    )

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection, expected_role=lab.MIGRATOR_ROLE
            )

        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def runtime_engine():
    engine = sa.create_engine(
        lab.role_url(lab.RUNTIME_ROLE), poolclass=NullPool
    )

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection, expected_role=lab.RUNTIME_ROLE
            )

        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def tenants(owner_engine):
    """Two real organizations, removed afterwards."""

    first = uuid.uuid4()
    second = uuid.uuid4()

    with owner_engine.begin() as connection:
        for index, organization_id in enumerate((first, second)):
            connection.execute(
                sa.text(
                    f"INSERT INTO {SCHEMA}.organizations "
                    "(id, name, slug) VALUES (:id, :name, :slug)"
                ),
                {
                    "id": organization_id,
                    "name": f"throttle-{index}",
                    "slug": f"th-{organization_id.hex[:10]}",
                },
            )

    yield first, second

    with owner_engine.begin() as connection:
        connection.execute(
            sa.text(
                f"DELETE FROM {TABLE} "
                "WHERE organization_id = ANY(:ids)"
            ),
            {"ids": [first, second]},
        )
        connection.execute(
            sa.text(
                f"DELETE FROM {SCHEMA}.organizations "
                "WHERE id = ANY(:ids)"
            ),
            {"ids": [first, second]},
        )


class _Limits:
    """A settings double with tiny ceilings."""

    refund_rate_limit_enabled = True

    def __init__(self, **ceilings):
        for scope in SCOPES:
            setattr(self, f"{scope}_rate_window_seconds", 60)
            setattr(
                self,
                f"{scope}_rate_ceiling",
                ceilings.get(scope, 100),
            )


def _session(engine):
    return Session(bind=engine, expire_on_commit=False)


# ===============================================================
# A. The privilege boundary, as the runtime role
# ===============================================================


def _refuse(connection, sql, params, needle):
    """Assert the statement is refused, and for the right reason."""

    with pytest.raises(ProgrammingError) as caught:
        connection.execute(sa.text(sql), params)

    message = str(caught.value).lower()

    assert needle in message, message

    connection.rollback()


@pytest.fixture
def seeded(owner_engine, tenants):
    """One counted row, written as the owner."""

    organization_id = tenants[0]

    with owner_engine.begin() as connection:
        connection.execute(
            sa.text(
                f"INSERT INTO {TABLE} "
                "(organization_id, scope, subject) "
                "VALUES (:org, :scope, :subject)"
            ),
            {
                "org": organization_id,
                "scope": SCOPE_ORG,
                "subject": str(organization_id),
            },
        )

    return organization_id


def test_the_runtime_cannot_edit_a_count(
    runtime_engine, seeded
):
    """``UPDATE`` withheld is why the algorithm is a sliding
    window: there is no counter to decrement and no token to
    refund, so there is nothing for the limited identity to lower.
    """

    with runtime_engine.connect() as connection:
        bind_tenant(connection, seeded)

        _refuse(
            connection,
            f"UPDATE {TABLE} SET scope = :scope "
            "WHERE organization_id = :org",
            {"scope": SCOPE_ACTOR, "org": seeded},
            "permission denied",
        )


def test_the_runtime_cannot_backdate_a_row(
    runtime_engine, seeded
):
    """Which is what keeps a request inside the window it arrived
    in. A caller that could move ``occurred_at`` backwards could
    age its own traffic out of the count.
    """

    with runtime_engine.connect() as connection:
        bind_tenant(connection, seeded)

        _refuse(
            connection,
            f"UPDATE {TABLE} SET occurred_at = now() - "
            "interval '1 day' WHERE organization_id = :org",
            {"org": seeded},
            "permission denied",
        )


def test_the_runtime_cannot_clear_a_bucket(
    runtime_engine, seeded
):
    """A limiter a caller can reset is not a limiter."""

    with runtime_engine.connect() as connection:
        bind_tenant(connection, seeded)

        _refuse(
            connection,
            f"DELETE FROM {TABLE} WHERE organization_id = :org",
            {"org": seeded},
            "permission denied",
        )


def test_the_runtime_cannot_truncate_the_limiter(
    runtime_engine, seeded
):
    with runtime_engine.connect() as connection:
        bind_tenant(connection, seeded)

        _refuse(
            connection,
            f"TRUNCATE {TABLE}",
            {},
            "permission denied",
        )


def test_the_runtime_cannot_read_the_identifier(
    runtime_engine, seeded
):
    """Which is what makes ORM ``db.add()`` unusable here, and
    why the store's insert carries ``.inline()``.
    """

    with runtime_engine.connect() as connection:
        bind_tenant(connection, seeded)

        _refuse(
            connection,
            f"SELECT id FROM {TABLE} WHERE organization_id = :org",
            {"org": seeded},
            "permission denied",
        )


def test_the_runtime_may_count_and_append(
    runtime_engine, tenants
):
    """The two things the limiter actually needs, and nothing
    more.
    """

    organization_id = tenants[0]

    with _session(runtime_engine) as db:
        bind_tenant(db, organization_id)

        cutoff = datetime.now(timezone.utc) - timedelta(seconds=60)

        count, oldest = observe_bucket(
            db,
            organization_id=organization_id,
            scope=SCOPE_PAYMENT,
            subject=str(uuid.uuid4()),
            cutoff=cutoff,
        )

        assert count == 0
        assert oldest is None

        subject = str(uuid.uuid4())

        record_attempt(
            db,
            organization_id=organization_id,
            scope=SCOPE_PAYMENT,
            subject=subject,
        )

        count, oldest = observe_bucket(
            db,
            organization_id=organization_id,
            scope=SCOPE_PAYMENT,
            subject=subject,
            cutoff=cutoff,
        )

        assert count == 1
        assert oldest is not None

        db.rollback()


def test_the_append_carries_no_returning_clause(
    runtime_engine, tenants
):
    """The regression that broke every refund once already.

    Without ``.inline()`` SQLAlchemy appends ``RETURNING id`` to
    fetch the server-generated key, the role has no ``SELECT`` on
    ``id``, every append is refused, and because the limiter
    fails closed every refund answers 503 -- indistinguishable
    from a real outage.

    Asserted on the compiled SQL, so a future edit that drops
    ``.inline()`` fails here with a clear reason rather than as a
    mysterious 503.
    """

    statement = insert_statement(
        organization_id=tenants[0],
        scope=SCOPE_ORG,
        subject=str(tenants[0]),
    )

    compiled = str(
        statement.compile(
            dialect=runtime_engine.dialect,
            compile_kwargs={"literal_binds": False},
        )
    ).upper()

    assert "RETURNING" not in compiled, compiled


def test_an_orm_insert_is_refused(runtime_engine, tenants):
    """Stated behaviourally, not only in a docstring.

    ``db.add()`` goes through the unit of work, which fetches the
    generated primary key. The role cannot read it.
    """

    organization_id = tenants[0]

    with _session(runtime_engine) as db:
        bind_tenant(db, organization_id)

        db.add(
            RequestThrottleAttempt(
                organization_id=organization_id,
                scope=SCOPE_ORG,
                subject=str(organization_id),
            )
        )

        with pytest.raises(ProgrammingError) as caught:
            db.flush()

        assert "permission denied" in str(caught.value).lower()

        db.rollback()


@pytest.mark.parametrize(
    "subject",
    [
        "UPPERCASE",
        "has spaces",
        "has.dots",
        "user@example.invalid",
        "x" * 129,
    ],
)
def test_a_malformed_subject_is_refused_by_the_database(
    owner_engine, tenants, subject
):
    """Defence in depth against a future change that started
    writing an email address, a raw token or a free-text label
    into a column that is read back into log lines. Run as the
    OWNER, so this is the database refusing rather than a
    privilege.
    """

    organization_id = tenants[0]

    with owner_engine.connect() as connection:
        with pytest.raises(Exception) as caught:
            connection.execute(
                sa.text(
                    f"INSERT INTO {TABLE} "
                    "(organization_id, scope, subject) "
                    "VALUES (:org, :scope, :subject)"
                ),
                {
                    "org": organization_id,
                    "scope": SCOPE_ORG,
                    "subject": subject,
                },
            )

        message = str(caught.value).lower()

        assert (
            "subject" in message or "value too long" in message
        ), message

        connection.rollback()


def test_an_unknown_scope_is_refused_by_the_database(
    owner_engine, tenants
):
    """A code change that invented a fifth bucket would write
    rows no limiter reads.
    """

    with owner_engine.connect() as connection:
        with pytest.raises(Exception) as caught:
            connection.execute(
                sa.text(
                    f"INSERT INTO {TABLE} "
                    "(organization_id, scope, subject) "
                    "VALUES (:org, 'invented_scope', :subject)"
                ),
                {
                    "org": tenants[0],
                    "subject": str(tenants[0]),
                },
            )

        assert "scope" in str(caught.value).lower()

        connection.rollback()


# ===============================================================
# B. Row-level security
# ===============================================================


def test_an_unbound_session_sees_no_counters(
    runtime_engine, seeded
):
    """A read with no tenant bound answers nothing, so a limiter
    that forgot to bind would measure zero rather than another
    tenant's traffic -- and, because recording precedes deciding,
    would still record its own request.
    """

    with runtime_engine.connect() as connection:
        visible = connection.execute(
            sa.text(f"SELECT count(*) FROM {TABLE}")
        ).scalar_one()

        assert visible == 0


def test_a_wrongly_bound_session_sees_no_counters(
    runtime_engine, seeded, tenants
):
    other = tenants[1]

    with runtime_engine.connect() as connection:
        bind_tenant(connection, other)

        visible = connection.execute(
            sa.text(
                f"SELECT count(*) FROM {TABLE} "
                "WHERE organization_id = :org"
            ),
            {"org": seeded},
        ).scalar_one()

        assert visible == 0


def test_one_tenant_cannot_fill_anothers_bucket(
    runtime_engine, tenants
):
    """The denial-of-service version of the isolation property.

    If a tenant could append rows under another tenant's
    organization id, it could exhaust that merchant's quota and
    stop them refunding anybody. The policy's WITH CHECK refuses
    it.
    """

    mine, theirs = tenants

    with _session(runtime_engine) as db:
        bind_tenant(db, mine)

        # `db.execute` on a Core statement executes immediately,
        # so the refusal arrives here and not at a later flush.
        with pytest.raises(ProgrammingError) as caught:
            db.execute(
                insert_statement(
                    organization_id=theirs,
                    scope=SCOPE_ORG,
                    subject=str(theirs),
                )
            )

        message = str(caught.value).lower()

        assert "row-level security policy" in message, message

        db.rollback()


def test_the_limiter_measures_only_its_own_tenant(
    runtime_engine, owner_engine, tenants
):
    mine, theirs = tenants

    # Fill the other tenant's bucket, as the owner.
    with owner_engine.begin() as connection:
        for _ in range(5):
            connection.execute(
                sa.text(
                    f"INSERT INTO {TABLE} "
                    "(organization_id, scope, subject) "
                    "VALUES (:org, :scope, :subject)"
                ),
                {
                    "org": theirs,
                    "scope": SCOPE_ORG,
                    "subject": str(theirs),
                },
            )

    # Our own bucket is still empty, and a ceiling of two admits
    # us, which it would not if we could see their rows.
    with _session(runtime_engine) as db:
        bind_tenant(db, mine)

        enforce_refund_rate_limits(
            db,
            organization_id=mine,
            actor_subject="pf_sk_sbx_" + "0" * 16,
            attempt_id=uuid.uuid4(),
            settings=_Limits(refund_org=2),
        )


# ===============================================================
# C. Multi-instance safety
# ===============================================================


def test_the_bucket_lock_blocks_a_second_worker(
    runtime_engine, tenants
):
    """The advisory lock is what makes the count correct with more
    than one worker, and this is the only test that shows it
    actually blocks.

    ``pg_try_advisory_xact_lock`` returns false rather than
    waiting, so the contention is observable without a timeout
    and without a thread.
    """

    organization_id = tenants[0]
    subject = str(organization_id)
    key = lock_key(SCOPE_ORG, subject)

    with runtime_engine.connect() as first:
        first.execute(
            sa.text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": key},
        )

        with runtime_engine.connect() as second:
            taken = second.execute(
                sa.text(
                    "SELECT pg_try_advisory_xact_lock(:key)"
                ),
                {"key": key},
            ).scalar_one()

            assert taken is False, (
                "a second worker took the same bucket's lock"
            )

            # A different bucket is not blocked, so workers on
            # unrelated tenants do not contend.
            other = second.execute(
                sa.text(
                    "SELECT pg_try_advisory_xact_lock(:key)"
                ),
                {"key": lock_key(SCOPE_ORG, str(uuid.uuid4()))},
            ).scalar_one()

            assert other is True

        first.rollback()


def test_the_lock_releases_when_the_transaction_ends(
    runtime_engine, tenants
):
    """Transaction-scoped, so an exception cannot leak a lock and
    wedge a bucket for every later request.
    """

    key = lock_key(SCOPE_ORG, str(tenants[0]))

    with runtime_engine.connect() as first:
        first.execute(
            sa.text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": key},
        )
        first.rollback()

    with runtime_engine.connect() as second:
        taken = second.execute(
            sa.text("SELECT pg_try_advisory_xact_lock(:key)"),
            {"key": key},
        ).scalar_one()

        assert taken is True

        second.rollback()


def test_two_concurrent_workers_admit_exactly_one(
    runtime_engine, tenants
):
    """The claim that justifies a database-backed limiter.

    Two threads, two connections, one bucket with a ceiling of
    one. Exactly one must be admitted. An in-process counter
    would admit both, because each worker would have its own.

    Threads rather than a mocked clock, because the thing under
    test is the lock and the lock only exists in the database.
    """

    organization_id = tenants[0]
    attempt_id = uuid.uuid4()

    outcomes: list[str] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(2, timeout=20)

    def worker():
        try:
            with _session(runtime_engine) as db:
                bind_tenant(db, organization_id)

                # Both threads arrive at the limiter together.
                barrier.wait()

                enforce_refund_rate_limits(
                    db,
                    organization_id=organization_id,
                    actor_subject="pf_sk_sbx_" + "0" * 16,
                    attempt_id=attempt_id,
                    settings=_Limits(refund_payment=1),
                )

                outcomes.append("allowed")

        except RefundRateLimited:
            outcomes.append("limited")
        except BaseException as error:  # noqa: BLE001
            errors.append(error)

    threads = [threading.Thread(target=worker) for _ in range(2)]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=30)
        assert not thread.is_alive(), "a worker did not finish"

    assert not errors, [repr(error) for error in errors]

    assert sorted(outcomes) == ["allowed", "limited"], outcomes


def test_both_concurrent_workers_are_counted(
    runtime_engine, owner_engine, tenants
):
    """Recording precedes deciding, so the refused worker's
    request is in the window too. Otherwise a pair of callers
    could alternate at the boundary indefinitely.
    """

    organization_id = tenants[0]
    attempt_id = uuid.uuid4()

    errors: list[BaseException] = []
    barrier = threading.Barrier(2, timeout=20)

    def worker():
        try:
            with _session(runtime_engine) as db:
                bind_tenant(db, organization_id)
                barrier.wait()

                enforce_refund_rate_limits(
                    db,
                    organization_id=organization_id,
                    actor_subject="pf_sk_sbx_" + "0" * 16,
                    attempt_id=attempt_id,
                    settings=_Limits(refund_payment=1),
                )

        except RefundRateLimited:
            pass
        except BaseException as error:  # noqa: BLE001
            errors.append(error)

    threads = [threading.Thread(target=worker) for _ in range(2)]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=30)

    assert not errors, [repr(error) for error in errors]

    with owner_engine.connect() as connection:
        counted = connection.execute(
            sa.text(
                f"SELECT count(*) FROM {TABLE} "
                "WHERE organization_id = :org AND scope = :scope "
                "AND subject = :subject"
            ),
            {
                "org": organization_id,
                "scope": SCOPE_PAYMENT,
                "subject": str(attempt_id),
            },
        ).scalar_one()

    assert counted == 2, counted


def test_the_request_path_never_locks_the_denial_bucket(
    runtime_engine, tenants
):
    """The two paths lock disjoint key sets, which is why they
    cannot deadlock against each other.

    The request path locks actor, org and payment. The denial
    path locks only the denied bucket. Shown by holding the
    denied bucket's lock elsewhere and watching a request still
    complete.
    """

    organization_id = tenants[0]
    denied_key = lock_key(SCOPE_DENIED, str(organization_id))

    with runtime_engine.connect() as holder:
        holder.execute(
            sa.text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": denied_key},
        )

        with _session(runtime_engine) as db:
            bind_tenant(db, organization_id)

            # Would block forever if the request path took the
            # denied bucket's lock.
            enforce_refund_rate_limits(
                db,
                organization_id=organization_id,
                actor_subject="pf_sk_sbx_" + "0" * 16,
                attempt_id=uuid.uuid4(),
                settings=_Limits(),
            )

        holder.rollback()
