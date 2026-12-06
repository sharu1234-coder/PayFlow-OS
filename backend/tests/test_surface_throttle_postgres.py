"""The Phase 7G.19 rate limiter against real PostgreSQL.

Gap G29, extended beyond refunds.

``test_surface_rate_policy.py`` proves the arithmetic and the
vocabularies offline. This file proves the five things only a real
database can show.

**A.** The privilege boundary on BOTH tables, measured as the
runtime role. A limiter is a control only while the identity being
limited cannot edit its own counters.

**B.** The tenant boundary. ``request_throttle_attempts`` is under
the tenant policy and ``source_throttle_attempts`` is
deliberately not, because a row there names no tenant. Both
halves are asserted: one tenant cannot see or fill another's
bucket, and the tenant-less table carries no policy at all.

**C.** The asymmetry Phase 7G.19 relies on. A request that
resolves to a tenant is counted in the tenant-scoped table; one
that does not is counted in the tenant-less table. A real payer
with a valid link never writes a row to the tenant-less table,
which is what bounds the amplification a durable counter on an
unauthenticated path would otherwise introduce.

**D.** Multi-instance safety, on two real connections in two real
threads. This is the claim that justifies a database-backed
limiter over an in-process bucket, and the one claim that is
false if the advisory lock does not actually serialize.

**E.** The re-bind after the limiter's commit. Phase 7G.17 and
Phase 7G.18 each shipped a defect of exactly that shape, so it is
asserted rather than commented.

Nothing here sleeps. Opt-in: runs only when
``PAYFLOW_SURFACE_THROTTLE_TEST_DB`` names the same database the
attested lab target declares. Nothing here addresses port 5432.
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

from app.core.tenant_context import bind_tenant, require_tenant
from app.payments.surface_rate_policy import (
    SCOPE_CHECKOUT_CREATE_ORDER,
    SCOPE_CHECKOUT_DECLINE_ORG,
    SCOPE_CHECKOUT_REQUEST_SESSION,
    SCOPE_CHECKOUT_SOURCE,
    SCOPE_CHECKOUT_UNRESOLVED,
    SCOPE_DASHBOARD_REFUND_ACTOR,
    SCOPE_DASHBOARD_REFUND_ORG,
    SCOPE_MERCHANT_READ_ACTOR,
    SCOPE_MERCHANT_READ_ORG,
    SCOPE_ORDER_ACTOR,
    SCOPE_ORDER_DENIED,
    SCOPE_ORDER_ORG,
    SCOPE_REGISTER_SOURCE,
    SCOPE_RESEND_VERIFICATION_SOURCE,
    SCOPE_SESSION_PAYMENT_ACTOR,
    SCOPE_SESSION_PAYMENT_ORG,
    SCOPE_SESSION_READ_ACTOR,
    SCOPE_SESSION_READ_ORG,
    SCOPE_VERIFY_EMAIL_SOURCE,
    SOURCE_SCOPES,
    TENANT_SCOPES,
)
from app.services import source_throttle_store
from app.services.request_throttle_store import insert_statement
from app.services.surface_throttle import (
    RequestRateLimited,
    enforce_checkout_create_limits,
    enforce_checkout_request_limit,
    enforce_checkout_source_limit,
    enforce_dashboard_refund_limits,
    enforce_merchant_read_limits,
    enforce_order_create_limits,
    enforce_register_source_limit,
    enforce_resend_verification_source_limit,
    enforce_session_payment_limits,
    enforce_session_read_limits,
    enforce_verify_email_source_limit,
    record_checkout_unresolved,
    record_order_denial,
    record_payment_decline,
    register_source_fingerprint,
    resend_verification_source_fingerprint,
    verify_email_source_fingerprint,
)
from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_SURFACE_THROTTLE_TEST_DB"

SCHEMA = "payflow"
TENANT_TABLE = f"{SCHEMA}.request_throttle_attempts"
SOURCE_TABLE = f"{SCHEMA}.source_throttle_attempts"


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
# Engines, tenants and settings doubles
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
    """Two real organizations, and every row they caused removed."""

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
                    "name": f"surface-{index}",
                    "slug": f"sf-{organization_id.hex[:10]}",
                },
            )

    yield first, second

    with owner_engine.begin() as connection:
        connection.execute(
            sa.text(
                f"DELETE FROM {TENANT_TABLE} "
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


@pytest.fixture
def fingerprint(owner_engine):
    """A unique tenant-less bucket, cleared afterwards."""

    value = uuid.uuid4().hex[:32]

    yield value

    with owner_engine.begin() as connection:
        connection.execute(
            sa.text(
                f"DELETE FROM {SOURCE_TABLE} "
                "WHERE fingerprint = :value"
            ),
            {"value": value},
        )


class Limits:
    """A settings double with the ceilings a test needs."""

    order_rate_limit_enabled = True
    checkout_rate_limit_enabled = True
    identity_rate_limit_enabled = True
    merchant_read_rate_limit_enabled = True
    dashboard_refund_rate_limit_enabled = True
    session_read_rate_limit_enabled = True
    session_payment_rate_limit_enabled = True
    checkout_decline_tracking_enabled = True

    def __init__(self, **ceilings):
        for scope in TENANT_SCOPES:
            setattr(self, f"{scope}_rate_window_seconds", 60)
            setattr(self, f"{scope}_rate_ceiling", 10_000)

        for scope in SOURCE_SCOPES:
            setattr(self, f"{scope}_rate_window_seconds", 60)
            setattr(self, f"{scope}_rate_ceiling", 10_000)

        for scope, ceiling in ceilings.items():
            setattr(self, f"{scope}_rate_ceiling", ceiling)


def _count(connection, table, **where):
    clause = " AND ".join(
        f"{column} = :{column}" for column in where
    )

    return connection.execute(
        sa.text(f"SELECT count(*) FROM {table} WHERE {clause}"),
        where,
    ).scalar_one()


# ---------------------------------------------------------------
# A. The privilege boundary, as the runtime
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "table", [TENANT_TABLE, SOURCE_TABLE]
)
def test_the_runtime_cannot_edit_a_count(
    runtime_engine, owner_engine, table, tenants, fingerprint
):
    """``UPDATE`` withheld is what makes a count uneditable."""

    if table == TENANT_TABLE:
        with owner_engine.begin() as connection:
            connection.execute(
                sa.text(
                    f"INSERT INTO {table} "
                    "(organization_id, scope, subject) "
                    "VALUES (:org, :scope, :subject)"
                ),
                {
                    "org": tenants[0],
                    "scope": SCOPE_ORDER_ORG,
                    "subject": str(tenants[0]).lower(),
                },
            )
    else:
        with owner_engine.begin() as connection:
            connection.execute(
                sa.text(
                    f"INSERT INTO {table} (scope, fingerprint) "
                    "VALUES (:scope, :fingerprint)"
                ),
                {
                    "scope": SCOPE_CHECKOUT_SOURCE,
                    "fingerprint": fingerprint,
                },
            )

    with runtime_engine.connect() as connection:
        if table == TENANT_TABLE:
            bind_tenant(connection, tenants[0])

        with pytest.raises(ProgrammingError) as raised:
            connection.execute(
                sa.text(
                    f"UPDATE {table} "
                    "SET occurred_at = now() - interval '1 day'"
                )
            )

        assert "permission denied" in str(raised.value).lower()


@pytest.mark.parametrize("table", [TENANT_TABLE, SOURCE_TABLE])
@pytest.mark.parametrize("statement", ["DELETE FROM", "TRUNCATE"])
def test_the_runtime_cannot_clear_a_bucket(
    runtime_engine, table, statement
):
    """A limiter a caller can reset is not a limiter."""

    with runtime_engine.connect() as connection:
        with pytest.raises(ProgrammingError) as raised:
            connection.execute(sa.text(f"{statement} {table}"))

        assert "permission denied" in str(raised.value).lower()


@pytest.mark.parametrize("table", [TENANT_TABLE, SOURCE_TABLE])
def test_the_runtime_cannot_read_the_identifier(
    runtime_engine, table, tenants
):
    """No ``SELECT`` on ``id``.

    This is what forces a Core insert with no ``RETURNING``, and
    it is why ``db.add()`` is unusable on these tables.
    """

    with runtime_engine.connect() as connection:
        bind_tenant(connection, tenants[0])

        with pytest.raises(ProgrammingError) as raised:
            connection.execute(sa.text(f"SELECT id FROM {table}"))

        assert "permission denied" in str(raised.value).lower()


def test_the_tenant_append_carries_no_returning_clause(tenants):
    """The regression that broke every refund once already.

    Without ``.inline()`` SQLAlchemy appends ``RETURNING id`` to
    fetch the server-generated key, the role has no ``SELECT`` on
    ``id``, every append is refused, and because the limiter fails
    closed every request answers 503 -- indistinguishable from a
    real outage.

    Asserted on the compiled SQL, so an edit that drops
    ``.inline()`` fails here with a clear reason rather than as a
    mysterious 503.
    """

    statement = insert_statement(
        organization_id=tenants[0],
        scope=SCOPE_ORDER_ORG,
        subject=str(tenants[0]).lower(),
    )

    compiled = str(
        statement.compile(
            dialect=sa.dialects.postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )

    assert "RETURNING" not in compiled.upper()


def test_the_source_append_carries_no_returning_clause(
    fingerprint,
):
    statement = source_throttle_store.insert_statement(
        scope=SCOPE_CHECKOUT_SOURCE,
        fingerprint=fingerprint,
    )

    compiled = str(
        statement.compile(
            dialect=sa.dialects.postgresql.dialect(),
            compile_kwargs={"literal_binds": True},
        )
    )

    assert "RETURNING" not in compiled.upper()


def test_the_runtime_cannot_backdate_a_request(
    runtime_engine, tenants
):
    """``occurred_at`` is a server default it may not write.

    A request that could be backdated could be put outside the
    window it belongs to.
    """

    with runtime_engine.connect() as connection:
        bind_tenant(connection, tenants[0])

        with pytest.raises(ProgrammingError) as raised:
            connection.execute(
                sa.text(
                    f"INSERT INTO {TENANT_TABLE} "
                    "(organization_id, scope, subject, "
                    " occurred_at) "
                    "VALUES (:org, :scope, :subject, "
                    " now() - interval '1 day')"
                ),
                {
                    "org": tenants[0],
                    "scope": SCOPE_ORDER_ORG,
                    "subject": str(tenants[0]).lower(),
                },
            )

        assert "permission denied" in str(raised.value).lower()


# ---------------------------------------------------------------
# B. The tenant boundary
# ---------------------------------------------------------------


def test_the_tenant_table_is_under_a_policy(owner_engine):
    policy = owner_engine.connect().execute(
        sa.text(
            "SELECT policyname FROM pg_policies "
            "WHERE schemaname = :schema AND tablename = :table"
        ),
        {
            "schema": SCHEMA,
            "table": "request_throttle_attempts",
        },
    ).scalar_one()

    assert policy == "tenant_scope"


def test_the_source_table_is_under_no_policy(owner_engine):
    """Deliberate, and the reason is structural.

    A row there names no tenant -- its subject is a keyed digest
    of a client address presented by an unauthenticated caller --
    so there is nothing for a tenant predicate to confine it to.
    A NULL-tenant row under a tenant policy would be invisible to
    every tenant including the one that wrote it.
    """

    with owner_engine.connect() as connection:
        policies = connection.execute(
            sa.text(
                "SELECT count(*) FROM pg_policies "
                "WHERE schemaname = :schema AND tablename = :table"
            ),
            {
                "schema": SCHEMA,
                "table": "source_throttle_attempts",
            },
        ).scalar_one()

        enabled = connection.execute(
            sa.text(
                "SELECT relrowsecurity FROM pg_class rel "
                "JOIN pg_namespace ns "
                "ON ns.oid = rel.relnamespace "
                "WHERE ns.nspname = :schema "
                "AND rel.relname = :table"
            ),
            {
                "schema": SCHEMA,
                "table": "source_throttle_attempts",
            },
        ).scalar_one()

    assert policies == 0
    assert enabled is False


def test_an_unbound_session_sees_no_tenant_counters(
    runtime_engine, owner_engine, tenants
):
    with owner_engine.begin() as connection:
        connection.execute(
            sa.text(
                f"INSERT INTO {TENANT_TABLE} "
                "(organization_id, scope, subject) "
                "VALUES (:org, :scope, :subject)"
            ),
            {
                "org": tenants[0],
                "scope": SCOPE_ORDER_ORG,
                "subject": str(tenants[0]).lower(),
            },
        )

    with runtime_engine.connect() as connection:
        visible = connection.execute(
            sa.text(f"SELECT count(*) FROM {TENANT_TABLE}")
        ).scalar_one()

    assert visible == 0


def test_one_tenant_cannot_fill_anothers_bucket(
    runtime_engine, tenants
):
    """The isolation hole this policy exists to prevent.

    A merchant able to fill another's bucket could deny them
    order creation or checkouts entirely.
    """

    first, second = tenants

    with Session(runtime_engine) as session:
        for _ in range(3):
            enforce_order_create_limits(
                session,
                organization_id=first,
                actor_subject="pf-sk-sbx-aaaaaaaaaaaaaaaa",
                settings=Limits(),
            )

    with Session(runtime_engine) as session:
        bind_tenant(session, second)

        visible = session.execute(
            sa.text(f"SELECT count(*) FROM {TENANT_TABLE}")
        ).scalar_one()

    assert visible == 0


def test_the_runtime_cannot_write_a_tenant_less_scope_there(
    runtime_engine, tenants
):
    """The database refuses what the store refuses.

    Belt and braces: the store validates in Python, and the CHECK
    would refuse it anyway, so a code path that bypassed the
    store still cannot blur the two tables.
    """

    with runtime_engine.connect() as connection:
        bind_tenant(connection, tenants[0])

        with pytest.raises(sa.exc.IntegrityError):
            connection.execute(
                sa.text(
                    f"INSERT INTO {TENANT_TABLE} "
                    "(organization_id, scope, subject) "
                    "VALUES (:org, :scope, :subject)"
                ),
                {
                    "org": tenants[0],
                    "scope": SCOPE_CHECKOUT_SOURCE,
                    "subject": "x",
                },
            )


def test_the_runtime_cannot_write_a_tenant_scope_in_the_source_table(
    runtime_engine, fingerprint
):
    with runtime_engine.connect() as connection:
        with pytest.raises(sa.exc.IntegrityError):
            connection.execute(
                sa.text(
                    f"INSERT INTO {SOURCE_TABLE} "
                    "(scope, fingerprint) "
                    "VALUES (:scope, :fingerprint)"
                ),
                {
                    "scope": SCOPE_ORDER_ORG,
                    "fingerprint": fingerprint,
                },
            )


# ---------------------------------------------------------------
# C. The asymmetry between the two tiers
# ---------------------------------------------------------------


def test_a_resolved_request_writes_only_the_tenant_table(
    runtime_engine, owner_engine, tenants, fingerprint
):
    """The property that bounds the tenant-less table's growth.

    A payer holding a valid link is counted against their
    session, in the tenant-scoped table. They never write a row
    to the tenant-less one, so a real payer contributes nothing
    to the table an unauthenticated caller can grow.
    """

    session_id = uuid.uuid4()

    with Session(runtime_engine) as session:
        enforce_checkout_request_limit(
            session,
            organization_id=tenants[0],
            session_id=session_id,
            settings=Limits(),
        )

    with owner_engine.connect() as connection:
        tenant_rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_CHECKOUT_REQUEST_SESSION,
            subject=str(session_id).lower(),
        )
        source_rows = _count(
            connection,
            SOURCE_TABLE,
            fingerprint=fingerprint,
        )

    assert tenant_rows == 1
    assert source_rows == 0


def test_an_unresolved_token_writes_only_the_source_table(
    runtime_engine, owner_engine, tenants, fingerprint
):
    with Session(runtime_engine) as session:
        record_checkout_unresolved(
            session,
            fingerprint=fingerprint,
            settings=Limits(),
        )

    with owner_engine.connect() as connection:
        source_rows = _count(
            connection,
            SOURCE_TABLE,
            scope=SCOPE_CHECKOUT_UNRESOLVED,
            fingerprint=fingerprint,
        )
        tenant_rows = connection.execute(
            sa.text(
                f"SELECT count(*) FROM {TENANT_TABLE} "
                "WHERE organization_id = ANY(:ids)"
            ),
            {"ids": list(tenants)},
        ).scalar_one()

    assert source_rows == 1
    assert tenant_rows == 0


def test_the_source_tier_needs_no_tenant_bound(
    runtime_engine, fingerprint
):
    """It runs before a token has named anybody."""

    with Session(runtime_engine) as session:
        enforce_checkout_source_limit(
            session,
            fingerprint=fingerprint,
            settings=Limits(),
        )

    # No exception, and nothing was bound.
    with Session(runtime_engine) as session:
        enforce_checkout_source_limit(
            session,
            fingerprint=fingerprint,
            settings=Limits(),
        )


# ---------------------------------------------------------------
# D. Ceilings and concurrency
# ---------------------------------------------------------------


def test_a_ceiling_of_three_permits_exactly_three(
    runtime_engine, tenants
):
    """The off-by-one Phase 7G.18 shipped, pinned here too.

    The current request is in the count, so the policy refuses
    when the count EXCEEDS the ceiling. A ceiling of three
    permits three, not two.
    """

    limits = Limits(order_org=3)

    with Session(runtime_engine) as session:
        for _ in range(3):
            enforce_order_create_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-bbbbbbbbbbbbbbbb",
                settings=limits,
            )

        with pytest.raises(RequestRateLimited) as raised:
            enforce_order_create_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-bbbbbbbbbbbbbbbb",
                settings=limits,
            )

    assert raised.value.scope == SCOPE_ORDER_ORG
    assert raised.value.retry_after_seconds >= 1


def test_a_ceiling_of_one_permits_exactly_one(
    runtime_engine, tenants
):
    limits = Limits(checkout_create_order=1)
    order_id = uuid.uuid4()

    with Session(runtime_engine) as session:
        enforce_checkout_create_limits(
            session,
            organization_id=tenants[0],
            actor_subject="pf-sk-sbx-cccccccccccccccc",
            order_id=order_id,
            settings=limits,
        )

        with pytest.raises(RequestRateLimited) as raised:
            enforce_checkout_create_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-cccccccccccccccc",
                order_id=order_id,
                settings=limits,
            )

    assert raised.value.scope == SCOPE_CHECKOUT_CREATE_ORDER


def test_a_throttled_request_is_still_counted(
    runtime_engine, owner_engine, tenants
):
    """A limiter that stopped counting once it began refusing
    would let a caller hammer the boundary indefinitely."""

    limits = Limits(order_org=1)

    with Session(runtime_engine) as session:
        enforce_order_create_limits(
            session,
            organization_id=tenants[0],
            actor_subject="pf-sk-sbx-dddddddddddddddd",
            settings=limits,
        )

        for _ in range(3):
            with pytest.raises(RequestRateLimited):
                enforce_order_create_limits(
                    session,
                    organization_id=tenants[0],
                    actor_subject="pf-sk-sbx-dddddddddddddddd",
                    settings=limits,
                )

    with owner_engine.connect() as connection:
        rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_ORDER_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert rows == 4


def test_the_denial_bucket_is_read_but_not_written_by_requests(
    runtime_engine, owner_engine, tenants
):
    """Refusals are counted only by the refusal path."""

    with Session(runtime_engine) as session:
        enforce_order_create_limits(
            session,
            organization_id=tenants[0],
            actor_subject="pf-sk-sbx-eeeeeeeeeeeeeeee",
            settings=Limits(),
        )

    with owner_engine.connect() as connection:
        denied = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_ORDER_DENIED,
            subject=str(tenants[0]).lower(),
        )

    assert denied == 0

    with Session(runtime_engine) as session:
        record_order_denial(
            session,
            organization_id=tenants[0],
            settings=Limits(),
        )
        session.commit()

    with owner_engine.connect() as connection:
        denied = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_ORDER_DENIED,
            subject=str(tenants[0]).lower(),
        )

    assert denied == 1


def test_a_full_denial_bucket_refuses_the_next_request(
    runtime_engine, tenants
):
    """Probing is what this bucket is for."""

    limits = Limits(order_denied=2)

    with Session(runtime_engine) as session:
        for _ in range(3):
            record_order_denial(
                session,
                organization_id=tenants[0],
                settings=limits,
            )
            session.commit()

    with Session(runtime_engine) as session:
        with pytest.raises(RequestRateLimited) as raised:
            enforce_order_create_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-ffffffffffffffff",
                settings=limits,
            )

    assert raised.value.scope == SCOPE_ORDER_DENIED


def test_two_concurrent_workers_admit_exactly_one(
    runtime_engine, tenants
):
    """The claim that justifies a database-backed limiter.

    Two real threads on two real connections, a ceiling of one.
    Without the advisory lock both would observe a count of zero
    and both would be admitted. Nothing sleeps: the lock itself
    is the synchronization.
    """

    limits = Limits(order_org=1)
    outcomes: list[str] = []
    lock = threading.Lock()
    ready = threading.Barrier(2)

    def worker():
        ready.wait(timeout=10)

        with Session(runtime_engine) as session:
            try:
                enforce_order_create_limits(
                    session,
                    organization_id=tenants[0],
                    actor_subject="pf-sk-sbx-0000000000000000",
                    settings=limits,
                )
                result = "admitted"
            except RequestRateLimited:
                result = "refused"

        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=worker) for _ in range(2)]

    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert sorted(outcomes) == ["admitted", "refused"]


def test_both_concurrent_workers_are_counted(
    runtime_engine, owner_engine, tenants
):
    limits = Limits(order_org=1)
    ready = threading.Barrier(2)

    def worker():
        ready.wait(timeout=10)

        with Session(runtime_engine) as session:
            try:
                enforce_order_create_limits(
                    session,
                    organization_id=tenants[0],
                    actor_subject="pf-sk-sbx-1111111111111111",
                    settings=limits,
                )
            except RequestRateLimited:
                pass

    threads = [threading.Thread(target=worker) for _ in range(2)]

    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    with owner_engine.connect() as connection:
        rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_ORDER_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert rows == 2


def test_two_concurrent_source_workers_admit_exactly_one(
    runtime_engine, fingerprint
):
    """The tenant-less tier serializes too.

    It runs on the unauthenticated path, where a per-process
    counter would admit workers x capacity while reporting one
    number.
    """

    limits = Limits()
    setattr(limits, f"{SCOPE_CHECKOUT_SOURCE}_rate_ceiling", 1)

    outcomes: list[str] = []
    lock = threading.Lock()
    ready = threading.Barrier(2)

    def worker():
        ready.wait(timeout=10)

        with Session(runtime_engine) as session:
            try:
                enforce_checkout_source_limit(
                    session,
                    fingerprint=fingerprint,
                    settings=limits,
                )
                result = "admitted"
            except RequestRateLimited:
                result = "refused"

        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=worker) for _ in range(2)]

    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert sorted(outcomes) == ["admitted", "refused"]


def test_a_window_that_has_passed_reopens_the_bucket(
    runtime_engine, tenants
):
    """Window expiry, without sleeping.

    ``now`` is injectable, so the passage of time is an argument
    rather than a wait.
    """

    limits = Limits(order_org=1)
    start = datetime.now(timezone.utc)

    with Session(runtime_engine) as session:
        enforce_order_create_limits(
            session,
            organization_id=tenants[0],
            actor_subject="pf-sk-sbx-2222222222222222",
            settings=limits,
            now=start,
        )

        with pytest.raises(RequestRateLimited):
            enforce_order_create_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-2222222222222222",
                settings=limits,
                now=start,
            )

        # The row's occurred_at is the server clock, so advancing
        # the limiter's clock past the window moves the cutoff
        # beyond it.
        enforce_order_create_limits(
            session,
            organization_id=tenants[0],
            actor_subject="pf-sk-sbx-2222222222222222",
            settings=limits,
            now=start + timedelta(seconds=120),
        )


# ---------------------------------------------------------------
# E. The commit, and the re-bind it makes necessary
# ---------------------------------------------------------------


def test_the_limiter_commits_its_counters(
    runtime_engine, owner_engine, tenants
):
    """A throttled request's counter must survive the refusal it
    causes, so it cannot be left in a transaction the caller
    rolls back."""

    with Session(runtime_engine) as session:
        enforce_order_create_limits(
            session,
            organization_id=tenants[0],
            actor_subject="pf-sk-sbx-3333333333333333",
            settings=Limits(),
        )

        session.rollback()

    with owner_engine.connect() as connection:
        rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_ORDER_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert rows == 1


def test_the_tenant_is_still_bound_after_the_limiter(
    runtime_engine, tenants
):
    """The trap that has now cost two phases a defect.

    ``bind_tenant`` is transaction-scoped, so the limiter's own
    commit ends it. A caller that then read a tenant-scoped row
    would get nothing -- correctly, because row-level security
    answers nothing with no tenant bound. Phase 7G.17 shipped
    that defect and Phase 7G.18 shipped it again, so the re-bind
    lives inside the limiter and is asserted here.
    """

    with Session(runtime_engine) as session:
        enforce_checkout_request_limit(
            session,
            organization_id=tenants[0],
            session_id=uuid.uuid4(),
            settings=Limits(),
        )

        # Would raise if nothing were bound. `require_tenant`
        # returns the setting's string form, which is what the
        # policy predicate casts.
        assert require_tenant(session) == str(tenants[0])

        # And a tenant-scoped read actually returns this tenant's
        # rows rather than silently nothing.
        visible = session.execute(
            sa.text(f"SELECT count(*) FROM {TENANT_TABLE}")
        ).scalar_one()

        assert visible >= 1


def test_the_source_tier_leaves_no_tenant_bound(
    runtime_engine, fingerprint
):
    """It has no tenant to bind, and must not invent one."""

    with Session(runtime_engine) as session:
        enforce_checkout_source_limit(
            session,
            fingerprint=fingerprint,
            settings=Limits(),
        )

        bound = session.execute(
            sa.text(
                "SELECT NULLIF("
                "current_setting('payflow.tenant_id', true), '')"
            )
        ).scalar_one()

    assert bound is None


# ---------------------------------------------------------------
# The switches
# ---------------------------------------------------------------


def test_each_surface_has_its_own_switch(
    runtime_engine, owner_engine, tenants
):
    """One switch per surface, so an incident on the checkout
    does not require lifting protection from refunds."""

    class OrdersOff(Limits):
        order_rate_limit_enabled = False
        checkout_rate_limit_enabled = True

    limits = OrdersOff(order_org=1)

    with Session(runtime_engine) as session:
        for _ in range(3):
            enforce_order_create_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-4444444444444444",
                settings=limits,
            )

    with owner_engine.connect() as connection:
        rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_ORDER_ORG,
            subject=str(tenants[0]).lower(),
        )

    # Off means unmetered: nothing counted and nothing refused.
    assert rows == 0

    # The checkout switch is independent and still on.
    checkout_limits = OrdersOff(checkout_create_order=1)
    order_id = uuid.uuid4()

    with Session(runtime_engine) as session:
        enforce_checkout_create_limits(
            session,
            organization_id=tenants[0],
            actor_subject="pf-sk-sbx-4444444444444444",
            order_id=order_id,
            settings=checkout_limits,
        )

        with pytest.raises(RequestRateLimited):
            enforce_checkout_create_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-4444444444444444",
                order_id=order_id,
                settings=checkout_limits,
            )


# ---------------------------------------------------------------
# F. Phase 7G.21: pre-session identity endpoints (source tier)
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "enforce,fingerprint_fn,scope",
    [
        (
            enforce_register_source_limit,
            register_source_fingerprint,
            SCOPE_REGISTER_SOURCE,
        ),
        (
            enforce_verify_email_source_limit,
            verify_email_source_fingerprint,
            SCOPE_VERIFY_EMAIL_SOURCE,
        ),
        (
            enforce_resend_verification_source_limit,
            resend_verification_source_fingerprint,
            SCOPE_RESEND_VERIFICATION_SOURCE,
        ),
    ],
)
def test_each_identity_scope_admits_exactly_its_ceiling(
    runtime_engine, owner_engine, enforce, fingerprint_fn, scope
):
    """A ceiling of two permits two, not one and not three.

    Each of the three identity scopes is proven independently:
    they write to the same tenant-less table and share the same
    engine as the checkout source tier, but each has its own
    bucket and must not interfere with the other two.

    Cleanup runs as the owner, not the runtime: DELETE withheld
    from the runtime role is the whole point of this table's
    privilege design (section A above), so the runtime engine
    cannot clear the bucket it just filled, only the connection
    that created it can.
    """

    address = f"198.51.100.{hash(scope) % 250 + 1}"
    fingerprint = fingerprint_fn(address, environment="production")
    limits = Limits()
    setattr(limits, f"{scope}_rate_ceiling", 2)

    try:
        with Session(runtime_engine) as session:
            enforce(session, fingerprint=fingerprint, settings=limits)
            enforce(session, fingerprint=fingerprint, settings=limits)

            with pytest.raises(RequestRateLimited) as raised:
                enforce(
                    session, fingerprint=fingerprint, settings=limits
                )

        assert raised.value.scope == scope
    finally:
        with owner_engine.begin() as connection:
            connection.execute(
                sa.text(
                    f"DELETE FROM {SOURCE_TABLE} "
                    "WHERE fingerprint = :value"
                ),
                {"value": fingerprint},
            )


def test_the_three_identity_scopes_do_not_share_a_bucket(
    runtime_engine, owner_engine,
):
    """One address, three separate buckets.

    If registering, verifying and resending shared one counter, an
    integration test suite that does all three for one address
    would throttle itself on the third call regardless of any
    real abuse.
    """

    address = "198.51.100.200"
    limits = Limits()

    for scope in (
        SCOPE_REGISTER_SOURCE,
        SCOPE_VERIFY_EMAIL_SOURCE,
        SCOPE_RESEND_VERIFICATION_SOURCE,
    ):
        setattr(limits, f"{scope}_rate_ceiling", 1)

    fingerprints = []

    try:
        with Session(runtime_engine) as session:
            for enforce, fingerprint_fn in (
                (
                    enforce_register_source_limit,
                    register_source_fingerprint,
                ),
                (
                    enforce_verify_email_source_limit,
                    verify_email_source_fingerprint,
                ),
                (
                    enforce_resend_verification_source_limit,
                    resend_verification_source_fingerprint,
                ),
            ):
                fingerprint = fingerprint_fn(
                    address, environment="production"
                )
                fingerprints.append(fingerprint)

                # Each is its own first request against its own
                # ceiling of one: none may already be exhausted by
                # one of the other two.
                enforce(
                    session,
                    fingerprint=fingerprint,
                    settings=limits,
                )
    finally:
        with owner_engine.begin() as connection:
            for fingerprint in fingerprints:
                connection.execute(
                    sa.text(
                        f"DELETE FROM {SOURCE_TABLE} "
                        "WHERE fingerprint = :value"
                    ),
                    {"value": fingerprint},
                )


def test_identity_source_switch_is_independent_of_checkout(
    runtime_engine, owner_engine, fingerprint
):
    """Turning off the identity switch does not disable checkout."""

    class IdentityOff(Limits):
        identity_rate_limit_enabled = False

    limits = IdentityOff(register_source=1)
    address = "198.51.100.201"
    identity_fingerprint = register_source_fingerprint(
        address, environment="production"
    )

    try:
        with Session(runtime_engine) as session:
            for _ in range(3):
                # Off means unmetered: never refused, however many
                # times it is called.
                enforce_register_source_limit(
                    session,
                    fingerprint=identity_fingerprint,
                    settings=limits,
                )

        with runtime_engine.connect() as connection:
            rows = _count(
                connection,
                SOURCE_TABLE,
                fingerprint=identity_fingerprint,
            )

        assert rows == 0

        # The checkout source switch is independent and still on.
        with Session(runtime_engine) as session:
            enforce_checkout_source_limit(
                session, fingerprint=fingerprint, settings=limits
            )
    finally:
        with owner_engine.begin() as connection:
            connection.execute(
                sa.text(
                    f"DELETE FROM {SOURCE_TABLE} "
                    "WHERE fingerprint = :value"
                ),
                {"value": identity_fingerprint},
            )


# ---------------------------------------------------------------
# G. Phase 7G.21: the merchant API's remaining reads (tenant tier)
# ---------------------------------------------------------------


def test_merchant_read_admits_exactly_its_ceiling(
    runtime_engine, owner_engine, tenants
):
    limits = Limits(merchant_read_org=2)

    with Session(runtime_engine) as session:
        for _ in range(2):
            enforce_merchant_read_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-dddddddddddddddd",
                settings=limits,
            )

        with pytest.raises(RequestRateLimited) as raised:
            enforce_merchant_read_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-dddddddddddddddd",
                settings=limits,
            )

    assert raised.value.scope == SCOPE_MERCHANT_READ_ORG

    with owner_engine.connect() as connection:
        rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_MERCHANT_READ_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert rows == 3


def test_merchant_read_actor_ceiling_is_independent_of_org(
    runtime_engine, tenants
):
    """The unit of compromise is a credential, not the account."""

    limits = Limits(merchant_read_actor=1)

    with Session(runtime_engine) as session:
        enforce_merchant_read_limits(
            session,
            organization_id=tenants[0],
            actor_subject="pf-sk-sbx-eeeeeeeeeeeeeeee",
            settings=limits,
        )

        with pytest.raises(RequestRateLimited) as raised:
            enforce_merchant_read_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-eeeeeeeeeeeeeeee",
                settings=limits,
            )

    assert raised.value.scope == SCOPE_MERCHANT_READ_ACTOR


def test_one_tenant_cannot_fill_anothers_merchant_read_bucket(
    runtime_engine, tenants
):
    limits = Limits(merchant_read_org=1)

    with Session(runtime_engine) as session:
        enforce_merchant_read_limits(
            session,
            organization_id=tenants[0],
            actor_subject="pf-sk-sbx-ffffffffffffffff",
            settings=limits,
        )

        # The second tenant's own bucket is untouched.
        enforce_merchant_read_limits(
            session,
            organization_id=tenants[1],
            actor_subject="pf-sk-sbx-0000000000000000",
            settings=limits,
        )


def test_merchant_read_switch_is_independent_of_order(
    runtime_engine, owner_engine, tenants
):
    class ReadOff(Limits):
        merchant_read_rate_limit_enabled = False

    limits = ReadOff(merchant_read_org=1)

    with Session(runtime_engine) as session:
        for _ in range(3):
            enforce_merchant_read_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-9999999999999999",
                settings=limits,
            )

    with owner_engine.connect() as connection:
        rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_MERCHANT_READ_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert rows == 0

    # The order switch is independent and still on.
    order_limits = ReadOff(order_org=1)

    with Session(runtime_engine) as session:
        enforce_order_create_limits(
            session,
            organization_id=tenants[0],
            actor_subject="pf-sk-sbx-9999999999999999",
            settings=order_limits,
        )

        with pytest.raises(RequestRateLimited):
            enforce_order_create_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-9999999999999999",
                settings=order_limits,
            )


# ---------------------------------------------------------------
# H. Phase 7G.24: the dashboard's refund-synchronize route
#    (tenant tier). Refund *creation* needs no entry here --
#    `request_refund`'s own internal throttle already covers it
#    regardless of channel.
# ---------------------------------------------------------------


def test_dashboard_refund_admits_exactly_its_ceiling(
    runtime_engine, owner_engine, tenants
):
    limits = Limits(dashboard_refund_org=2)

    with Session(runtime_engine) as session:
        for _ in range(2):
            enforce_dashboard_refund_limits(
                session,
                organization_id=tenants[0],
                actor_subject=str(uuid.uuid4()),
                settings=limits,
            )

        with pytest.raises(RequestRateLimited) as raised:
            enforce_dashboard_refund_limits(
                session,
                organization_id=tenants[0],
                actor_subject=str(uuid.uuid4()),
                settings=limits,
            )

    assert raised.value.scope == SCOPE_DASHBOARD_REFUND_ORG

    with owner_engine.connect() as connection:
        rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_DASHBOARD_REFUND_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert rows == 3


def test_dashboard_refund_actor_ceiling_is_independent_of_org(
    runtime_engine, tenants
):
    """The unit of compromise is a session, not the account."""

    actor = str(uuid.uuid4())
    limits = Limits(dashboard_refund_actor=1)

    with Session(runtime_engine) as session:
        enforce_dashboard_refund_limits(
            session,
            organization_id=tenants[0],
            actor_subject=actor,
            settings=limits,
        )

        with pytest.raises(RequestRateLimited) as raised:
            enforce_dashboard_refund_limits(
                session,
                organization_id=tenants[0],
                actor_subject=actor,
                settings=limits,
            )

    assert raised.value.scope == SCOPE_DASHBOARD_REFUND_ACTOR


def test_one_tenant_cannot_fill_anothers_dashboard_refund_bucket(
    runtime_engine, tenants
):
    limits = Limits(dashboard_refund_org=1)

    with Session(runtime_engine) as session:
        enforce_dashboard_refund_limits(
            session,
            organization_id=tenants[0],
            actor_subject=str(uuid.uuid4()),
            settings=limits,
        )

        # The second tenant's own bucket is untouched.
        enforce_dashboard_refund_limits(
            session,
            organization_id=tenants[1],
            actor_subject=str(uuid.uuid4()),
            settings=limits,
        )


def test_dashboard_refund_switch_is_independent_of_merchant_read(
    runtime_engine, owner_engine, tenants
):
    class DashboardRefundOff(Limits):
        dashboard_refund_rate_limit_enabled = False

    limits = DashboardRefundOff(dashboard_refund_org=1)

    with Session(runtime_engine) as session:
        for _ in range(3):
            enforce_dashboard_refund_limits(
                session,
                organization_id=tenants[0],
                actor_subject=str(uuid.uuid4()),
                settings=limits,
            )

    with owner_engine.connect() as connection:
        rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_DASHBOARD_REFUND_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert rows == 0

    # The merchant-read switch is independent and still on.
    read_limits = Limits(merchant_read_org=1)

    with Session(runtime_engine) as session:
        enforce_merchant_read_limits(
            session,
            organization_id=tenants[0],
            actor_subject="pf-sk-sbx-9999999999999999",
            settings=read_limits,
        )

        with pytest.raises(RequestRateLimited):
            enforce_merchant_read_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-9999999999999999",
                settings=read_limits,
            )


# ---------------------------------------------------------------
# I. Phase 7G.25: the dashboard/session read protection, session-
#    authenticated payment initiation, and card-testing
#    resistance (tenant tier).
# ---------------------------------------------------------------


def test_session_read_admits_exactly_its_ceiling(
    runtime_engine, owner_engine, tenants
):
    limits = Limits(session_read_org=2)

    with Session(runtime_engine) as session:
        for _ in range(2):
            enforce_session_read_limits(
                session,
                organization_id=tenants[0],
                actor_subject=str(uuid.uuid4()),
                settings=limits,
            )

        with pytest.raises(RequestRateLimited) as raised:
            enforce_session_read_limits(
                session,
                organization_id=tenants[0],
                actor_subject=str(uuid.uuid4()),
                settings=limits,
            )

    assert raised.value.scope == SCOPE_SESSION_READ_ORG

    with owner_engine.connect() as connection:
        rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_SESSION_READ_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert rows == 3


def test_session_read_actor_ceiling_is_independent_of_org(
    runtime_engine, tenants
):
    """The unit of compromise is a session, not the account."""

    actor = str(uuid.uuid4())
    limits = Limits(session_read_actor=1)

    with Session(runtime_engine) as session:
        enforce_session_read_limits(
            session,
            organization_id=tenants[0],
            actor_subject=actor,
            settings=limits,
        )

        with pytest.raises(RequestRateLimited) as raised:
            enforce_session_read_limits(
                session,
                organization_id=tenants[0],
                actor_subject=actor,
                settings=limits,
            )

    assert raised.value.scope == SCOPE_SESSION_READ_ACTOR


def test_one_tenant_cannot_fill_anothers_session_read_bucket(
    runtime_engine, tenants
):
    limits = Limits(session_read_org=1)

    with Session(runtime_engine) as session:
        enforce_session_read_limits(
            session,
            organization_id=tenants[0],
            actor_subject=str(uuid.uuid4()),
            settings=limits,
        )

        # The second tenant's own bucket is untouched.
        enforce_session_read_limits(
            session,
            organization_id=tenants[1],
            actor_subject=str(uuid.uuid4()),
            settings=limits,
        )


def test_session_read_switch_is_independent_of_merchant_read(
    runtime_engine, owner_engine, tenants
):
    class SessionReadOff(Limits):
        session_read_rate_limit_enabled = False

    limits = SessionReadOff(session_read_org=1)

    with Session(runtime_engine) as session:
        for _ in range(3):
            enforce_session_read_limits(
                session,
                organization_id=tenants[0],
                actor_subject=str(uuid.uuid4()),
                settings=limits,
            )

    with owner_engine.connect() as connection:
        rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_SESSION_READ_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert rows == 0

    # The merchant-read switch is independent and still on.
    read_limits = Limits(merchant_read_org=1)

    with Session(runtime_engine) as session:
        enforce_merchant_read_limits(
            session,
            organization_id=tenants[0],
            actor_subject="pf-sk-sbx-8888888888888888",
            settings=read_limits,
        )

        with pytest.raises(RequestRateLimited):
            enforce_merchant_read_limits(
                session,
                organization_id=tenants[0],
                actor_subject="pf-sk-sbx-8888888888888888",
                settings=read_limits,
            )


def test_session_payment_admits_exactly_its_ceiling(
    runtime_engine, owner_engine, tenants
):
    limits = Limits(session_payment_org=2)

    with Session(runtime_engine) as session:
        for _ in range(2):
            enforce_session_payment_limits(
                session,
                organization_id=tenants[0],
                actor_subject=str(uuid.uuid4()),
                settings=limits,
            )

        with pytest.raises(RequestRateLimited) as raised:
            enforce_session_payment_limits(
                session,
                organization_id=tenants[0],
                actor_subject=str(uuid.uuid4()),
                settings=limits,
            )

    assert raised.value.scope == SCOPE_SESSION_PAYMENT_ORG

    with owner_engine.connect() as connection:
        rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_SESSION_PAYMENT_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert rows == 3


def test_session_payment_actor_ceiling_is_independent_of_org(
    runtime_engine, tenants
):
    actor = str(uuid.uuid4())
    limits = Limits(session_payment_actor=1)

    with Session(runtime_engine) as session:
        enforce_session_payment_limits(
            session,
            organization_id=tenants[0],
            actor_subject=actor,
            settings=limits,
        )

        with pytest.raises(RequestRateLimited) as raised:
            enforce_session_payment_limits(
                session,
                organization_id=tenants[0],
                actor_subject=actor,
                settings=limits,
            )

    assert raised.value.scope == SCOPE_SESSION_PAYMENT_ACTOR


def test_session_payment_switch_is_independent_of_session_read(
    runtime_engine, owner_engine, tenants
):
    class SessionPaymentOff(Limits):
        session_payment_rate_limit_enabled = False

    limits = SessionPaymentOff(session_payment_org=1)

    with Session(runtime_engine) as session:
        for _ in range(3):
            enforce_session_payment_limits(
                session,
                organization_id=tenants[0],
                actor_subject=str(uuid.uuid4()),
                settings=limits,
            )

    with owner_engine.connect() as connection:
        rows = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_SESSION_PAYMENT_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert rows == 0

    # The session-read switch is independent and still on.
    read_limits = Limits(session_read_org=1)

    with Session(runtime_engine) as session:
        enforce_session_read_limits(
            session,
            organization_id=tenants[0],
            actor_subject=str(uuid.uuid4()),
            settings=read_limits,
        )

        with pytest.raises(RequestRateLimited):
            enforce_session_read_limits(
                session,
                organization_id=tenants[0],
                actor_subject=str(uuid.uuid4()),
                settings=read_limits,
            )


def test_the_decline_bucket_is_read_but_not_written_by_requests(
    runtime_engine, owner_engine, tenants
):
    """Declines are counted only by `record_payment_decline`."""

    with Session(runtime_engine) as session:
        enforce_checkout_create_limits(
            session,
            organization_id=tenants[0],
            actor_subject=str(uuid.uuid4()),
            order_id=uuid.uuid4(),
            settings=Limits(),
        )

    with owner_engine.connect() as connection:
        declined = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_CHECKOUT_DECLINE_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert declined == 0

    with Session(runtime_engine) as session:
        record_payment_decline(
            session,
            organization_id=tenants[0],
            settings=Limits(),
        )
        session.commit()

    with owner_engine.connect() as connection:
        declined = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_CHECKOUT_DECLINE_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert declined == 1


def test_a_decline_cluster_tightens_checkout_create(
    runtime_engine, tenants
):
    """Card-testing resistance: declines gate new checkout sessions
    regardless of the three creation ceilings themselves."""

    limits = Limits(checkout_decline_org=2)

    with Session(runtime_engine) as session:
        for _ in range(3):
            record_payment_decline(
                session,
                organization_id=tenants[0],
                settings=limits,
            )
            session.commit()

    with Session(runtime_engine) as session:
        with pytest.raises(RequestRateLimited) as raised:
            enforce_checkout_create_limits(
                session,
                organization_id=tenants[0],
                actor_subject=str(uuid.uuid4()),
                order_id=uuid.uuid4(),
                settings=limits,
            )

    assert raised.value.scope == SCOPE_CHECKOUT_DECLINE_ORG


def test_a_decline_cluster_tightens_session_payment(
    runtime_engine, tenants
):
    """The same signal gates session-initiated payments too."""

    limits = Limits(checkout_decline_org=2)

    with Session(runtime_engine) as session:
        for _ in range(3):
            record_payment_decline(
                session,
                organization_id=tenants[0],
                settings=limits,
            )
            session.commit()

    with Session(runtime_engine) as session:
        with pytest.raises(RequestRateLimited) as raised:
            enforce_session_payment_limits(
                session,
                organization_id=tenants[0],
                actor_subject=str(uuid.uuid4()),
                settings=limits,
            )

    assert raised.value.scope == SCOPE_CHECKOUT_DECLINE_ORG


def test_declines_do_not_cross_tenants(runtime_engine, tenants):
    limits = Limits(checkout_decline_org=1)

    with Session(runtime_engine) as session:
        for _ in range(2):
            record_payment_decline(
                session,
                organization_id=tenants[0],
                settings=limits,
            )
            session.commit()

    with Session(runtime_engine) as session:
        # The second tenant's own checkout-creation is untouched.
        enforce_checkout_create_limits(
            session,
            organization_id=tenants[1],
            actor_subject=str(uuid.uuid4()),
            order_id=uuid.uuid4(),
            settings=limits,
        )


def test_decline_tracking_switch_disables_recording(
    runtime_engine, owner_engine, tenants
):
    class DeclineTrackingOff(Limits):
        checkout_decline_tracking_enabled = False

    limits = DeclineTrackingOff()

    with Session(runtime_engine) as session:
        for _ in range(3):
            record_payment_decline(
                session,
                organization_id=tenants[0],
                settings=limits,
            )
            session.commit()

    with owner_engine.connect() as connection:
        declined = _count(
            connection,
            TENANT_TABLE,
            scope=SCOPE_CHECKOUT_DECLINE_ORG,
            subject=str(tenants[0]).lower(),
        )

    assert declined == 0
