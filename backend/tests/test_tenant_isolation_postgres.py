"""Live verification of tenant isolation (Phase 7G.12 B).

Explicit opt-in only, against the independently attested
disposable lab. Never runs by default and never against the
protected development database.

This suite is about the **second** gate. The application already
authorizes and filters; Phase 7G.7 gap G10 was that nothing
behind it would stop a query whose predicate was missing or
wrong. Everything here is therefore measured with the application
filter deliberately absent or deliberately wrong, which is the
only way to see whether the database is holding the line.

What is established:

    a tenant reads only its own rows, even with no predicate at
    all, and even when it names another tenant's identifier

    a tenant cannot write, update or delete another tenant's rows

    an absent context reads nothing and writes nothing

    an empty context behaves exactly like an absent one

    a malformed context fails closed loudly rather than silently
    widening

    a pooled connection cannot carry one request's tenant into
    the next request's, measured on a real reused connection

    a suspended organization is denied, and binds no context

    the schema owner is exempt by ownership, deliberately, and no
    application role holds BYPASSRLS

    the policy is the same expression the application's own
    module declares
"""

import os
import uuid

import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool, QueuePool

from app.core.tenant_context import (
    TENANT_SETTING,
    bind_tenant,
    clear_tenant,
    current_tenant,
)
from app.models import payment_audit as vocabulary
from app.models.payment_audit import PaymentAuditEvent
from app.services import payment_audit
from app.services.organization_access import (
    get_accessible_organization,
)
from app.services.organization_rbac import (
    OrganizationUnavailable,
    require_organization_permission,
)

from tests import _lab_target as lab
from tests import _migration_head as head


SELECTOR_VAR = "PAYFLOW_TENANT_ISOLATION_TEST_DB"

SCHEMA = "payflow"
TABLE = "payment_audit_events"
QUALIFIED = f"{SCHEMA}.{TABLE}"

POLICY = "tenant_scope"

# Every protected table, restated independently of the
# migrations so a narrowing of any stage fails here. Stage one
# added the first three; Phase 7G.13's stage two completed the
# payment domain; Phase 7G.15's stage three added the ownership
# registry and the provider activation table.
PROTECTED_TABLES = (
    "payment_attempt_idempotency_records",
    "payment_attempt_transitions",
    "payment_attempts",
    "payment_audit_events",
    "payment_idempotency_records",
    "payment_orders",
    "payment_reference_registry",
    # Phase 7G.17. The refund ledger takes the same policy as
    # the rest of the payment graph.
    "payment_refunds",
    "provider_accounts",
    # Phase 7G.18, gap G29. The refund rate limiter's counters.
    # Under the policy because a rate-limit decision must not be
    # made from, or leak, another tenant's traffic -- and
    # because a limiter whose state were cross-tenant would let
    # one merchant deny another.
    "request_throttle_attempts",
)

STAGE_TWO_TABLES = (
    "payment_orders",
    "payment_attempts",
    "payment_attempt_transitions",
)

APPLICATION_ROLES = (
    "payflow_runtime",
    "payflow_webhook_verifier",
    "payflow_webhook_ingestor",
)

INSUFFICIENT_PRIVILEGE = "42501"
INVALID_TEXT_REPRESENTATION = "22P02"

AUDIT_TABLE = PaymentAuditEvent.__table__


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


def _engine(role, *, pooled=False):
    return create_engine(
        lab.role_url(role),
        poolclass=QueuePool if pooled else NullPool,
        **(
            {"pool_size": 1, "max_overflow": 0}
            if pooled
            else {}
        ),
        connect_args={"connect_timeout": 10},
    )


def _checked(engine, role):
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
    yield from _checked(
        _engine(lab.RUNTIME_ROLE),
        lab.RUNTIME_ROLE,
    )


@pytest.fixture(scope="module")
def migrator_engine():
    yield from _checked(
        _engine(lab.MIGRATOR_ROLE),
        lab.MIGRATOR_ROLE,
    )


@pytest.fixture(scope="module")
def single_connection_engine():
    """One real pooled connection, reused by every checkout.

    ``pool_size=1, max_overflow=0`` means the second checkout
    cannot be a different connection, which is what makes the
    pool-reuse test a measurement rather than a hope.
    """

    yield from _checked(
        _engine(lab.RUNTIME_ROLE, pooled=True),
        lab.RUNTIME_ROLE,
    )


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
def tenants(migrator_engine):
    """Three tenants: two active, one suspended.

    Seeded by the schema owner, which is exempt from the policies
    by ownership, so the fixture does not depend on the mechanism
    it exists to test.
    """

    suffix = uuid.uuid4().hex[:12]

    data = {}

    with migrator_engine.begin() as connection:
        for name, status in (
            ("alpha", "active"),
            ("beta", "active"),
            ("frozen", "suspended"),
        ):
            organization_id = uuid.uuid4()
            user_id = uuid.uuid4()

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.organizations "
                    "(id, name, slug, status) VALUES "
                    "(:id, :name, :slug, :status)"
                ),
                {
                    "id": organization_id,
                    "name": f"Isolation {name}",
                    "slug": f"isolation-{name}-{suffix}",
                    "status": status,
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
                    "business_name": f"Isolation {name}",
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
                        f"isolation-{name}-{suffix}"
                        "@example.invalid"
                    ),
                    "hash": "!synthetic-login-disabled!",
                    "display_name": f"Isolation {name}",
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


@pytest.fixture(scope="module", autouse=True)
def seeded_events(migrator_engine, tenants):
    """One audit event per tenant, committed by the owner."""

    with migrator_engine.begin() as connection:
        for name in ("alpha", "beta", "frozen"):
            connection.execute(
                text(
                    f"INSERT INTO {QUALIFIED} "
                    "(organization_id, event_type, subject_type, "
                    "actor_type, outcome, correlation_id, "
                    "event_metadata) VALUES "
                    "(:organization_id, 'payment_order.created', "
                    "'payment_order', 'system', 'succeeded', "
                    ":correlation, :metadata)"
                ),
                {
                    "organization_id": tenants[name][
                        "organization_id"
                    ],
                    "correlation": f"isolation-{name}-seed",
                    "metadata": '{"tenant": "' + name + '"}',
                },
            )

    yield

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"DELETE FROM {QUALIFIED} "
                "WHERE correlation_id LIKE 'isolation-%'"
            )
        )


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


def unfiltered_count(db):
    """Count every row the connection can see. No predicate.

    This is the point of the whole exercise: the application
    filter is absent, so whatever comes back came back because
    the database allowed it.
    """

    return db.execute(
        select(func.count()).select_from(AUDIT_TABLE)
    ).scalar_one()


def visible_tenants(db):
    return set(
        db.execute(
            select(AUDIT_TABLE.c.organization_id).distinct()
        ).scalars().all()
    )


def set_raw_context(db, value):
    """Bind a context without the module's UUID validation.

    Needed to exercise what the policy does with a value the
    application would have refused, which is the case that
    matters if a future caller bypasses the helper.
    """

    db.execute(
        text(
            f"SELECT set_config('{TENANT_SETTING}', :value, true)"
        ),
        {"value": value},
    )


# ---------------------------------------------------------------
# Tenant A cannot read tenant B
# ---------------------------------------------------------------


def test_a_tenant_sees_only_its_own_rows_with_no_predicate(
    runtime_engine, tenants
):
    alpha = tenants["alpha"]["organization_id"]

    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, alpha)

            assert unfiltered_count(db) == 1
            assert visible_tenants(db) == {alpha}


def test_naming_another_tenant_returns_nothing(
    runtime_engine, tenants
):
    """The predicate is deliberately wrong, in the worst way.

    A query that asks for another tenant's rows by identifier is
    exactly what a filtering defect produces, and it is what the
    second gate exists to stop.
    """

    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, tenants["alpha"]["organization_id"])

            found = db.execute(
                select(func.count())
                .select_from(AUDIT_TABLE)
                .where(
                    AUDIT_TABLE.c.organization_id
                    == tenants["beta"]["organization_id"]
                )
            ).scalar_one()

    assert found == 0


def test_each_tenant_sees_a_different_single_row(
    runtime_engine, tenants
):
    for name in ("alpha", "beta"):
        organization_id = tenants[name]["organization_id"]

        with Session(runtime_engine) as db:
            with db.begin():
                bind_tenant(db, organization_id)

                assert visible_tenants(db) == {organization_id}


def test_the_service_read_stays_inside_the_tenant(
    runtime_engine, tenants
):
    """The authorized path, end to end.

    `list_events` resolves access first, which is also what binds
    the context, so the two gates agree by construction.
    """

    with Session(runtime_engine) as db:
        with db.begin():
            rows = payment_audit.list_events(
                db,
                actor_user_id=tenants["alpha"]["user_id"],
                organization_id=tenants["alpha"][
                    "organization_id"
                ],
            )

    assert len(rows) == 1
    assert {row.organization_id for row in rows} == {
        tenants["alpha"]["organization_id"]
    }


def test_an_actor_naming_another_tenant_is_denied(
    runtime_engine, tenants
):
    with Session(runtime_engine) as db:
        with db.begin():
            with pytest.raises(
                payment_audit.PaymentAuditAccessDenied
            ):
                payment_audit.list_events(
                    db,
                    actor_user_id=tenants["alpha"]["user_id"],
                    organization_id=tenants["beta"][
                        "organization_id"
                    ],
                )


# ---------------------------------------------------------------
# Tenant A cannot modify tenant B
# ---------------------------------------------------------------


def test_a_tenant_cannot_write_a_row_for_another(
    runtime_engine, tenants
):
    with Session(runtime_engine) as db:
        with pytest.raises(DatabaseError) as raised:
            with db.begin():
                bind_tenant(
                    db,
                    tenants["alpha"]["organization_id"],
                )

                payment_audit.record_event(
                    db,
                    organization_id=tenants["beta"][
                        "organization_id"
                    ],
                    event_type=vocabulary.ORDER_CREATED,
                    subject_type=(
                        vocabulary.SUBJECT_PAYMENT_ORDER
                    ),
                    actor_type=vocabulary.ACTOR_SYSTEM,
                    outcome=vocabulary.OUTCOME_SUCCEEDED,
                )

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE


def test_a_cross_tenant_update_affects_nothing(
    runtime_engine, migrator_engine, tenants
):
    """The runtime role holds no UPDATE here, so this is layered.

    Measured as both: the privilege refuses it for the runtime
    role, and the policy confines it for the owner-equivalent
    case, which is what a table with UPDATE granted would rely on.
    """

    with Session(runtime_engine) as db:
        with pytest.raises(DatabaseError) as raised:
            with db.begin():
                bind_tenant(
                    db,
                    tenants["alpha"]["organization_id"],
                )

                db.execute(
                    text(
                        f"UPDATE {QUALIFIED} "
                        "SET outcome = 'denied' "
                        "WHERE organization_id = :other"
                    ),
                    {
                        "other": tenants["beta"][
                            "organization_id"
                        ]
                    },
                )

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE

    # And the other tenant's row is untouched.
    with migrator_engine.connect() as connection:
        outcome = connection.execute(
            text(
                f"SELECT outcome FROM {QUALIFIED} "
                "WHERE organization_id = :beta"
            ),
            {"beta": tenants["beta"]["organization_id"]},
        ).scalar_one()

    assert outcome == "succeeded"


def test_a_cross_tenant_delete_affects_nothing(
    runtime_engine, migrator_engine, tenants
):
    with Session(runtime_engine) as db:
        with pytest.raises(DatabaseError) as raised:
            with db.begin():
                bind_tenant(
                    db,
                    tenants["alpha"]["organization_id"],
                )

                db.execute(text(f"DELETE FROM {QUALIFIED}"))

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE

    with migrator_engine.connect() as connection:
        remaining = connection.execute(
            text(
                f"SELECT count(*) FROM {QUALIFIED} "
                "WHERE correlation_id LIKE 'isolation-%'"
            )
        ).scalar_one()

    assert remaining == 3


# ---------------------------------------------------------------
# Missing, empty and invalid context all fail closed
# ---------------------------------------------------------------


def test_an_absent_context_reads_nothing(runtime_engine):
    with Session(runtime_engine) as db:
        with db.begin():
            assert current_tenant(db) is None
            assert unfiltered_count(db) == 0


def test_an_absent_context_writes_nothing(
    runtime_engine, tenants
):
    with Session(runtime_engine) as db:
        with pytest.raises(DatabaseError) as raised:
            with db.begin():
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
                    outcome=vocabulary.OUTCOME_SUCCEEDED,
                )

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE


def test_an_empty_context_behaves_like_an_absent_one(
    runtime_engine, tenants
):
    """The case NULLIF exists for.

    Without it the empty string would reach the UUID cast and
    raise, which is a different and noisier failure for what is
    simply "no tenant".
    """

    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, tenants["alpha"]["organization_id"])

            assert unfiltered_count(db) == 1

            clear_tenant(db)

            assert current_tenant(db) is None
            assert unfiltered_count(db) == 0


def test_a_malformed_context_fails_closed_loudly(
    runtime_engine,
):
    """Not silently widened: the cast raises 22P02."""

    with Session(runtime_engine) as db:
        with pytest.raises(DatabaseError) as raised:
            with db.begin():
                set_raw_context(db, "not-a-uuid")

                unfiltered_count(db)

    assert sqlstate(raised.value) == (
        INVALID_TEXT_REPRESENTATION
    )


def test_a_wildcard_context_matches_nothing(runtime_engine):
    """`*` is not a UUID, so it is not an escape hatch."""

    for attempted in ("*", "all", "%", "0", "null", "NULL"):
        with Session(runtime_engine) as db:
            try:
                with db.begin():
                    set_raw_context(db, attempted)

                    assert unfiltered_count(db) == 0, attempted
            except DatabaseError as error:
                assert sqlstate(error) == (
                    INVALID_TEXT_REPRESENTATION
                ), attempted


def test_the_nil_uuid_is_not_a_wildcard(runtime_engine):
    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, uuid.UUID(int=0))

            assert unfiltered_count(db) == 0


def test_the_application_helper_refuses_a_non_uuid(
    runtime_engine,
):
    """Refused in Python too, so a defect is readable.

    Letting it through would abort the caller's transaction with
    a cast error instead of raising where the mistake was made.
    """

    from app.core.tenant_context import TenantContextError

    with Session(runtime_engine) as db:
        with db.begin():
            for attempted in ("*", "", "not-a-uuid", None, 7):
                with pytest.raises(TenantContextError):
                    bind_tenant(db, attempted)


# ---------------------------------------------------------------
# Connection-pool reuse
# ---------------------------------------------------------------


def test_a_pooled_connection_does_not_carry_a_tenant_over(
    single_connection_engine, tenants
):
    """The measurement that matters most for a pooled server.

    The pool holds exactly one connection, so the second session
    is guaranteed to be the same backend as the first. If the
    context survived, the second session would see the first
    tenant's row without ever binding anything.
    """

    alpha = tenants["alpha"]["organization_id"]

    first_backend = None
    second_backend = None

    with Session(single_connection_engine) as db:
        with db.begin():
            first_backend = db.execute(
                text("SELECT pg_backend_pid()")
            ).scalar_one()

            bind_tenant(db, alpha)

            assert current_tenant(db) == str(alpha)
            assert unfiltered_count(db) == 1

    with Session(single_connection_engine) as db:
        with db.begin():
            second_backend = db.execute(
                text("SELECT pg_backend_pid()")
            ).scalar_one()

            assert current_tenant(db) is None
            assert unfiltered_count(db) == 0

    # Proof the two sessions really shared one backend, so the
    # clean second read is the transaction boundary doing its job
    # and not a fresh connection hiding the question.
    assert first_backend == second_backend


def test_a_rollback_also_discards_the_context(
    single_connection_engine, tenants
):
    with Session(single_connection_engine) as db:
        db.begin()

        bind_tenant(db, tenants["alpha"]["organization_id"])

        assert unfiltered_count(db) == 1

        db.rollback()

        with db.begin():
            assert current_tenant(db) is None
            assert unfiltered_count(db) == 0


def test_a_commit_also_discards_the_context(
    single_connection_engine, tenants
):
    with Session(single_connection_engine) as db:
        with db.begin():
            bind_tenant(db, tenants["alpha"]["organization_id"])

            assert unfiltered_count(db) == 1

        with db.begin():
            assert current_tenant(db) is None
            assert unfiltered_count(db) == 0


def test_two_tenants_in_one_session_do_not_bleed(
    runtime_engine, tenants
):
    """Sequential tenants on one connection, each confined."""

    with Session(runtime_engine) as db:
        for name in ("alpha", "beta", "alpha"):
            organization_id = tenants[name]["organization_id"]

            with db.begin():
                bind_tenant(db, organization_id)

                assert visible_tenants(db) == {organization_id}


# ---------------------------------------------------------------
# Authorization binds the context, and only authorization does
# ---------------------------------------------------------------


def test_resolving_access_binds_the_context(
    runtime_engine, tenants
):
    with Session(runtime_engine) as db:
        with db.begin():
            assert current_tenant(db) is None

            access = get_accessible_organization(
                db,
                tenants["alpha"]["user_id"],
                tenants["alpha"]["organization_id"],
            )

            assert access is not None
            assert current_tenant(db) == str(
                tenants["alpha"]["organization_id"]
            )


def test_a_denied_resolution_binds_nothing(
    runtime_engine, tenants
):
    """The fail-closed direction.

    A caller whose membership does not cover the tenant it asked
    for leaves the connection with no context at all, so a
    subsequent query returns nothing rather than something.
    """

    with Session(runtime_engine) as db:
        with db.begin():
            access = get_accessible_organization(
                db,
                tenants["alpha"]["user_id"],
                tenants["beta"]["organization_id"],
            )

            assert access is None
            assert current_tenant(db) is None
            assert unfiltered_count(db) == 0


def test_a_suspended_organization_is_denied(
    runtime_engine, tenants
):
    """Its own owner, its own tenant, and still denied.

    The membership is active; the organization is not. Both
    resolvers require both, and neither binds a context.
    """

    frozen = tenants["frozen"]

    with Session(runtime_engine) as db:
        with db.begin():
            assert (
                get_accessible_organization(
                    db,
                    frozen["user_id"],
                    frozen["organization_id"],
                )
                is None
            )

            assert current_tenant(db) is None
            assert unfiltered_count(db) == 0


def test_a_suspended_organization_is_denied_by_the_rbac_path(
    runtime_engine, tenants
):
    frozen = tenants["frozen"]

    with Session(runtime_engine) as db:
        with db.begin():
            with pytest.raises(OrganizationUnavailable):
                require_organization_permission(
                    db,
                    frozen["user_id"],
                    frozen["organization_id"],
                    "payments.read",
                )

            assert current_tenant(db) is None


def test_the_permission_path_binds_the_context(
    runtime_engine, tenants
):
    with Session(runtime_engine) as db:
        with db.begin():
            require_organization_permission(
                db,
                tenants["alpha"]["user_id"],
                tenants["alpha"]["organization_id"],
                "payments.read",
            )

            assert current_tenant(db) == str(
                tenants["alpha"]["organization_id"]
            )


def test_a_non_member_binds_nothing(runtime_engine, tenants):
    with Session(runtime_engine) as db:
        with db.begin():
            with pytest.raises(OrganizationUnavailable):
                require_organization_permission(
                    db,
                    tenants["beta"]["user_id"],
                    tenants["alpha"]["organization_id"],
                    "payments.read",
                )

            assert current_tenant(db) is None
            assert unfiltered_count(db) == 0


# ---------------------------------------------------------------
# An empty read is the dangerous case, not the safe one
# ---------------------------------------------------------------


def test_an_unbound_trail_read_raises_rather_than_reads_empty(
    runtime_engine, tenants
):
    """The one failure mode row-level security introduces.

    On a write, a missing context raises. On a **read** it does
    not: it returns no rows, and for a query looking for rows
    that may or may not exist, "none" is a plausible answer. So a
    forgotten binding would be a silently wrong answer rather
    than a visible failure.

    `require_tenant` turns that back into a failure. Here the
    resolver is bypassed deliberately, which is what a future
    refactor separating authorization from binding would do.
    """

    from app.core.tenant_context import (
        MissingTenantContext,
        require_tenant,
    )

    with Session(runtime_engine) as db:
        with db.begin():
            assert current_tenant(db) is None

            # Without the guard this read simply returns nothing.
            assert unfiltered_count(db) == 0

            with pytest.raises(MissingTenantContext):
                require_tenant(db)


def test_the_guard_passes_once_access_is_resolved(
    runtime_engine, tenants
):
    from app.core.tenant_context import require_tenant

    with Session(runtime_engine) as db:
        with db.begin():
            get_accessible_organization(
                db,
                tenants["alpha"]["user_id"],
                tenants["alpha"]["organization_id"],
            )

            assert require_tenant(db) == str(
                tenants["alpha"]["organization_id"]
            )


def test_the_idempotency_reader_is_the_reason_the_guard_exists(
    runtime_engine, tenants
):
    """Recorded as a concrete consequence, not an abstraction.

    `payment_idempotency_records` is under a policy, and its
    reader decides whether a request is a replay by whether a
    record comes back. A reader with no context sees none,
    concludes "not a replay", and would create a second payment
    order for a retried request. The policy is correct; the
    danger is the plausibility of the empty result.
    """

    alpha = tenants["alpha"]["organization_id"]

    with Session(runtime_engine) as db:
        with db.begin():
            unbound = db.execute(
                text(
                    f"SELECT count(*) FROM {SCHEMA}"
                    ".payment_idempotency_records"
                )
            ).scalar_one()

            assert unbound == 0

            bind_tenant(db, alpha)

            # Same query, same connection, a context away.
            bound = db.execute(
                text(
                    f"SELECT count(*) FROM {SCHEMA}"
                    ".payment_idempotency_records"
                )
            ).scalar_one()

    # Nothing is seeded for this tenant, so both are zero. What
    # the test establishes is that the two reads are
    # indistinguishable to the caller, which is exactly why the
    # read path cannot rely on the count alone.
    assert bound == unbound == 0


# ---------------------------------------------------------------
# Stage two: the payment tables themselves
# ---------------------------------------------------------------


@pytest.fixture(scope="module")
def seeded_orders(migrator_engine, tenants):
    """One order and one attempt per active tenant.

    Seeded by the schema owner, which is exempt from the policies
    by ownership, so the fixture does not depend on the mechanism
    it exists to test. The attempt's amount and currency match
    its order because the tenant-qualified foreign key includes
    them.
    """

    data = {}

    with migrator_engine.begin() as connection:
        for name in ("alpha", "beta"):
            organization_id = tenants[name]["organization_id"]
            order_id = uuid.uuid4()
            attempt_id = uuid.uuid4()

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.payment_orders "
                    "(id, organization_id, "
                    "merchant_order_reference, "
                    "amount_minor_units, currency, status) "
                    "VALUES (:id, :org, :reference, 7700, "
                    "'INR', 'open')"
                ),
                {
                    "id": order_id,
                    "org": organization_id,
                    "reference": f"isolation-{name}-{order_id.hex[:8]}",
                },
            )

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.payment_attempts "
                    "(id, organization_id, order_id, "
                    "attempt_number, amount_minor_units, "
                    "currency, provider_code, status) "
                    "VALUES (:id, :org, :order, 1, 7700, "
                    "'INR', 'sandbox', 'created')"
                ),
                {
                    "id": attempt_id,
                    "org": organization_id,
                    "order": order_id,
                },
            )

            data[name] = {
                "organization_id": organization_id,
                "order_id": order_id,
                "attempt_id": attempt_id,
            }

    yield data

    organizations = [
        entry["organization_id"] for entry in data.values()
    ]

    with migrator_engine.begin() as connection:
        for table in (
            "payment_attempt_transitions",
            "payment_attempts",
            "payment_orders",
        ):
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.{table} "
                    "WHERE organization_id = ANY(:organizations)"
                ),
                {"organizations": organizations},
            )


def count_in(db, table, *, where="", params=None):
    return db.execute(
        text(f"SELECT count(*) FROM {SCHEMA}.{table} {where}"),
        params or {},
    ).scalar_one()


@pytest.mark.parametrize("table", STAGE_TWO_TABLES)
def test_an_absent_context_reads_no_payment_row(
    runtime_engine, seeded_orders, table
):
    """No predicate, no context, no rows."""

    with Session(runtime_engine) as db:
        with db.begin():
            assert current_tenant(db) is None
            assert count_in(db, table) == 0


@pytest.mark.parametrize(
    "table", ["payment_orders", "payment_attempts"]
)
def test_a_tenant_sees_only_its_own_payment_rows(
    runtime_engine, tenants, seeded_orders, table
):
    for name in ("alpha", "beta"):
        organization_id = tenants[name]["organization_id"]

        with Session(runtime_engine) as db:
            with db.begin():
                bind_tenant(db, organization_id)

                # No predicate at all: whatever comes back came
                # back because the database allowed it.
                visible = set(
                    db.execute(
                        text(
                            "SELECT DISTINCT organization_id "
                            f"FROM {SCHEMA}.{table}"
                        )
                    ).scalars().all()
                )

        assert visible == {organization_id}, (name, table)


@pytest.mark.parametrize(
    "table", ["payment_orders", "payment_attempts"]
)
def test_naming_another_tenants_payment_row_returns_nothing(
    runtime_engine, tenants, seeded_orders, table
):
    """The predicate is deliberately wrong, in the worst way."""

    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, tenants["alpha"]["organization_id"])

            found = count_in(
                db,
                table,
                where="WHERE organization_id = :other",
                params={
                    "other": tenants["beta"]["organization_id"]
                },
            )

    assert found == 0


def test_another_tenants_order_cannot_be_fetched_by_id(
    runtime_engine, tenants, seeded_orders
):
    """Even with the exact primary key in hand."""

    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, tenants["alpha"]["organization_id"])

            found = count_in(
                db,
                "payment_orders",
                where="WHERE id = :id",
                params={"id": seeded_orders["beta"]["order_id"]},
            )

    assert found == 0


def test_a_tenant_cannot_write_an_order_for_another(
    runtime_engine, migrator_engine, tenants
):
    with Session(runtime_engine) as db:
        with pytest.raises(DatabaseError) as raised:
            with db.begin():
                bind_tenant(
                    db, tenants["alpha"]["organization_id"]
                )

                db.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.payment_orders "
                        "(id, organization_id, "
                        "merchant_order_reference, "
                        "amount_minor_units, currency, status) "
                        "VALUES (gen_random_uuid(), :other, "
                        "'cross-tenant', 100, 'INR', 'open')"
                    ),
                    {
                        "other": tenants["beta"][
                            "organization_id"
                        ]
                    },
                )

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE


def test_a_tenant_cannot_update_another_tenants_attempt(
    runtime_engine, migrator_engine, tenants, seeded_orders
):
    """Two protections, measured separately.

    Phase 7G.15 revoked ``UPDATE (provider_payment_id)``
    entirely, so a reference write is refused by privilege
    before the tenant policy is consulted. The privilege that
    remains, ``UPDATE (status)``, is confined by the policy: the
    statement is permitted and reaches nothing.

    Measuring both tells "the policy works" apart from "the
    privilege is gone", which a single assertion could not.
    """

    with Session(runtime_engine) as db:
        with pytest.raises(DatabaseError) as refused:
            with db.begin():
                bind_tenant(
                    db,
                    tenants["alpha"]["organization_id"],
                )

                db.execute(
                    text(
                        f"UPDATE {SCHEMA}.payment_attempts "
                        "SET provider_payment_id = "
                        "'sim_pay_crosstenant' "
                        "WHERE id = :id"
                    ),
                    {"id": seeded_orders["beta"]["attempt_id"]},
                )

        assert sqlstate(refused.value) == INSUFFICIENT_PRIVILEGE

    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, tenants["alpha"]["organization_id"])

            result = db.execute(
                text(
                    f"UPDATE {SCHEMA}.payment_attempts "
                    "SET status = 'processing' WHERE id = :id"
                ),
                {"id": seeded_orders["beta"]["attempt_id"]},
            )

            assert result.rowcount == 0

    with migrator_engine.connect() as connection:
        reference = connection.execute(
            text(
                "SELECT provider_payment_id FROM "
                f"{SCHEMA}.payment_attempts WHERE id = :id"
            ),
            {"id": seeded_orders["beta"]["attempt_id"]},
        ).scalar_one()

    assert reference is None


def test_the_same_privilege_still_works_inside_the_tenant(
    runtime_engine, tenants, seeded_orders
):
    """The other half, so the test above is not vacuous.

    If the update reached nothing in both directions, the result
    above would prove the policy works or that the privilege is
    gone. Measuring both tells them apart.

    On ``status`` since Phase 7G.15, because that is the only
    column of this table the runtime may change.
    """

    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, tenants["alpha"]["organization_id"])

            result = db.execute(
                text(
                    f"UPDATE {SCHEMA}.payment_attempts "
                    "SET status = 'processing' WHERE id = :id"
                ),
                {"id": seeded_orders["alpha"]["attempt_id"]},
            )

            assert result.rowcount == 1

            db.rollback()


def test_a_malformed_context_fails_closed_on_payment_rows(
    runtime_engine, seeded_orders
):
    with Session(runtime_engine) as db:
        with pytest.raises(DatabaseError) as raised:
            with db.begin():
                set_raw_context(db, "not-a-uuid")

                count_in(db, "payment_orders")

    assert sqlstate(raised.value) == (
        INVALID_TEXT_REPRESENTATION
    )


def test_a_suspended_tenant_reads_no_payment_rows(
    runtime_engine, tenants, seeded_orders
):
    """Denied by the resolver, so no context, so no rows."""

    frozen = tenants["frozen"]

    with Session(runtime_engine) as db:
        with db.begin():
            assert (
                get_accessible_organization(
                    db,
                    frozen["user_id"],
                    frozen["organization_id"],
                )
                is None
            )

            assert current_tenant(db) is None
            assert count_in(db, "payment_orders") == 0
            assert count_in(db, "payment_attempts") == 0


def test_a_pooled_connection_does_not_carry_payment_access_over(
    single_connection_engine, tenants, seeded_orders
):
    """The pool-reuse measurement, on the payment tables.

    One connection in the pool, so the second session is
    guaranteed to be the same backend.
    """

    alpha = tenants["alpha"]["organization_id"]

    with Session(single_connection_engine) as db:
        with db.begin():
            first = db.execute(
                text("SELECT pg_backend_pid()")
            ).scalar_one()

            bind_tenant(db, alpha)

            assert count_in(db, "payment_orders") == 1

    with Session(single_connection_engine) as db:
        with db.begin():
            second = db.execute(
                text("SELECT pg_backend_pid()")
            ).scalar_one()

            assert current_tenant(db) is None
            assert count_in(db, "payment_orders") == 0

    assert first == second


# ---------------------------------------------------------------
# Joins
# ---------------------------------------------------------------


def test_a_join_between_two_protected_tables_stays_in_tenant(
    runtime_engine, tenants, seeded_orders
):
    """Both sides are filtered, so the join cannot cross.

    Worth measuring rather than assuming: a policy applies per
    relation, so a join of two protected tables is filtered twice
    and the result can only contain rows from the bound tenant.
    """

    alpha = tenants["alpha"]["organization_id"]

    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, alpha)

            rows = db.execute(
                text(
                    "SELECT o.organization_id, a.organization_id "
                    f"FROM {SCHEMA}.payment_orders o "
                    f"JOIN {SCHEMA}.payment_attempts a "
                    "ON a.order_id = o.id"
                )
            ).all()

    assert rows, "the join returned nothing at all"

    for order_tenant, attempt_tenant in rows:
        assert order_tenant == alpha
        assert attempt_tenant == alpha


def test_a_join_cannot_be_used_to_reach_another_tenant(
    runtime_engine, tenants, seeded_orders
):
    """A deliberately cross-tenant join condition returns nothing.

    This is the shape a filtering defect produces: joining on an
    identifier without also constraining the tenant.
    """

    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, tenants["alpha"]["organization_id"])

            found = db.execute(
                text(
                    "SELECT count(*) "
                    f"FROM {SCHEMA}.payment_orders o "
                    f"JOIN {SCHEMA}.payment_attempts a "
                    "ON a.order_id = o.id "
                    "WHERE o.id = :other_order"
                ),
                {
                    "other_order": seeded_orders["beta"][
                        "order_id"
                    ]
                },
            ).scalar_one()

    assert found == 0


def test_joining_an_unprotected_table_does_not_leak(
    runtime_engine, tenants, seeded_orders
):
    """`organizations` carries no policy, deliberately.

    It is a tenant-resolution input, so a policy on it would be
    circular. That means it is readable across tenants, and this
    measures that reading it cannot pull protected rows along:
    the protected side is still filtered.
    """

    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, tenants["alpha"]["organization_id"])

            visible = set(
                db.execute(
                    text(
                        "SELECT DISTINCT o.organization_id "
                        f"FROM {SCHEMA}.payment_orders o "
                        f"JOIN {SCHEMA}.organizations g "
                        "ON g.id = o.organization_id"
                    )
                ).scalars().all()
            )

    assert visible == {tenants["alpha"]["organization_id"]}


def test_an_aggregate_cannot_count_another_tenants_rows(
    runtime_engine, tenants, seeded_orders
):
    """Aggregates run over the filtered relation, not the table.

    A count or a sum is the easiest way to leak the existence and
    size of another tenant's data without reading a row.
    """

    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, tenants["alpha"]["organization_id"])

            total, amount = db.execute(
                text(
                    "SELECT count(*), "
                    "coalesce(sum(amount_minor_units), 0) "
                    f"FROM {SCHEMA}.payment_orders"
                )
            ).one()

    # One seeded order per tenant, so a leak would show as two.
    assert total == 1
    assert amount == 7700


def test_a_subquery_cannot_reach_another_tenant(
    runtime_engine, tenants, seeded_orders
):
    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(db, tenants["alpha"]["organization_id"])

            found = db.execute(
                text(
                    "SELECT count(*) "
                    f"FROM {SCHEMA}.payment_attempts a "
                    "WHERE a.order_id IN ("
                    f"  SELECT o.id FROM {SCHEMA}.payment_orders o"
                    ")"
                )
            ).scalar_one()

    assert found == 1


# ---------------------------------------------------------------
# The transitions table
# ---------------------------------------------------------------


def test_a_transition_cannot_be_written_for_another_tenant(
    runtime_engine, tenants, seeded_orders
):
    """Append-only history, and tenant-confined.

    The composite foreign key already makes the attempt belong to
    the row's tenant; the policy makes the write require the
    bound tenant as well.
    """

    with Session(runtime_engine) as db:
        with pytest.raises(DatabaseError) as raised:
            with db.begin():
                bind_tenant(
                    db, tenants["alpha"]["organization_id"]
                )

                db.execute(
                    text(
                        "INSERT INTO "
                        f"{SCHEMA}.payment_attempt_transitions "
                        "(organization_id, attempt_id, "
                        "from_status, to_status, trigger, "
                        "reason) VALUES "
                        "(:other, :attempt, 'created', "
                        "'processing', 'merchant_cancel', "
                        "'cross-tenant probe')"
                    ),
                    {
                        "other": tenants["beta"][
                            "organization_id"
                        ],
                        "attempt": seeded_orders["beta"][
                            "attempt_id"
                        ],
                    },
                )

    # Either the policy or the composite key refuses it. Both are
    # correct refusals, and which one fires first is not the
    # property under test.
    assert sqlstate(raised.value) in (
        INSUFFICIENT_PRIVILEGE,
        "23503",
    )


# ---------------------------------------------------------------
# The identities, as explicitly intended
# ---------------------------------------------------------------


def test_the_schema_owner_is_exempt_by_ownership(
    migrator_engine,
):
    """Intended, and stated so it is not a surprise.

    The migrator is the operator identity. Migrations, retention
    pruning and incident inspection are cross-tenant by nature,
    so FORCE ROW LEVEL SECURITY is deliberately not set. A test
    rather than a comment, because the alternative is discovering
    it during an incident.
    """

    with migrator_engine.connect() as connection:
        with connection.begin():
            total = connection.execute(
                text(
                    f"SELECT count(*) FROM {QUALIFIED} "
                    "WHERE correlation_id LIKE 'isolation-%'"
                )
            ).scalar_one()

    assert total == 3


def test_row_level_security_is_not_forced(migrator_engine):
    with migrator_engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT relname, relrowsecurity, "
                "relforcerowsecurity "
                "FROM pg_class c JOIN pg_namespace n "
                "ON n.oid = c.relnamespace "
                "WHERE n.nspname = :schema "
                "AND c.relname = ANY(:tables)"
            ),
            {
                "schema": SCHEMA,
                "tables": list(PROTECTED_TABLES),
            },
        ).all()

    assert len(rows) == len(PROTECTED_TABLES)

    for name, enabled, forced in rows:
        assert enabled is True, name
        assert forced is False, name


def test_every_protected_table_owns_the_same_policy(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT tablename, policyname, cmd, qual, "
                "with_check, roles "
                "FROM pg_policies WHERE schemaname = :schema "
                "ORDER BY tablename"
            ),
            {"schema": SCHEMA},
        ).all()

    assert {row.tablename for row in rows} == set(
        PROTECTED_TABLES
    )

    for row in rows:
        assert row.policyname == POLICY, row.tablename
        assert row.cmd == "ALL", row.tablename

        # Applies to PUBLIC, so a role added later is confined
        # rather than silently unrestricted.
        assert row.roles == ["public"], row.tablename

        # The same expression for reading and for writing, so a
        # row that cannot be read cannot be written either.
        assert row.qual == row.with_check, row.tablename

        assert TENANT_SETTING in row.qual, row.tablename


def test_no_application_role_bypasses_policies(migrator_engine):
    """BYPASSRLS would make every policy decorative."""

    with migrator_engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT rolname, rolbypassrls, rolsuper "
                "FROM pg_roles WHERE rolname = ANY(:roles)"
            ),
            {"roles": list(APPLICATION_ROLES)},
        ).all()

    assert len(rows) == len(APPLICATION_ROLES)

    for name, bypass, superuser in rows:
        assert bypass is False, name
        assert superuser is False, name


def test_no_application_role_owns_a_protected_table(
    migrator_engine,
):
    """An owner is exempt, so an owning application role would
    defeat the policy entirely."""

    with migrator_engine.connect() as connection:
        owners = connection.execute(
            text(
                "SELECT c.relname, "
                "pg_get_userbyid(c.relowner) AS owner "
                "FROM pg_class c JOIN pg_namespace n "
                "ON n.oid = c.relnamespace "
                "WHERE n.nspname = :schema "
                "AND c.relname = ANY(:tables)"
            ),
            {
                "schema": SCHEMA,
                "tables": list(PROTECTED_TABLES),
            },
        ).all()

    for name, owner in owners:
        assert owner == lab.MIGRATOR_ROLE, (name, owner)
        assert owner not in APPLICATION_ROLES, name


def test_nothing_in_the_payment_domain_is_left_unprotected(
    migrator_engine,
):
    """The inversion Phase 7G.12 said this test would take.

    That phase asserted these three were unprotected, so its
    report could not overstate the coverage. Phase 7G.13 covers
    them, so the assertion is inverted rather than deleted.

    The reason the deferral ended is recorded in the stage-two
    migration: re-measuring by parsing every module under `app/`
    found one unbound path, not the three the Phase 7G.12 report
    named. `payment_transitions` already bound a context and
    `sandbox_orchestrator` emits no statement against these
    tables at all.
    """

    with migrator_engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT relname, relrowsecurity "
                "FROM pg_class c JOIN pg_namespace n "
                "ON n.oid = c.relnamespace "
                "WHERE n.nspname = :schema "
                "AND c.relname = ANY(:tables)"
            ),
            {
                "schema": SCHEMA,
                "tables": list(STAGE_TWO_TABLES),
            },
        ).all()

    assert len(rows) == len(STAGE_TWO_TABLES)

    for name, enabled in rows:
        assert enabled is True, name


def test_every_tenant_owned_payment_table_is_protected(
    migrator_engine,
):
    """Measured against the catalog, not against a list.

    Every table in the schema that carries a NOT NULL
    `organization_id` and belongs to the payment domain must be
    protected. A table added later without a policy fails here.
    """

    with migrator_engine.connect() as connection:
        rows = connection.execute(
            text(
                """
                SELECT c.relname, c.relrowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN information_schema.columns col
                  ON col.table_schema = n.nspname
                 AND col.table_name = c.relname
                 AND col.column_name = 'organization_id'
                 AND col.is_nullable = 'NO'
                WHERE n.nspname = :schema
                  AND c.relkind = 'r'
                  AND c.relname LIKE 'payment%'
                ORDER BY c.relname
                """
            ),
            {"schema": SCHEMA},
        ).all()

    assert rows, "no payment tables were found at all"

    unprotected = [name for name, enabled in rows if not enabled]

    assert unprotected == [], unprotected
