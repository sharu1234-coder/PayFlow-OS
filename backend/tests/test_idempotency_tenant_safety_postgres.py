"""Idempotency cannot be fooled by a missing tenant context.

Phase 7G.13. Explicit opt-in only, against the independently
attested disposable lab. Never runs by default and never against
the protected development database.

Why this suite exists
---------------------

The Phase 7G.12 report warned that `payment_idempotency_records`
is under a row-level security policy and its reader decides
whether a request is a replay by whether a record comes back, so
a reader with no context would "conclude it is not a replay and
create a second payment order".

**That claim was wrong, and this suite is the measurement that
corrects it.** Both idempotency paths claim the key before
reading anything, and PostgreSQL evaluates an INSERT policy on
the proposed row *before* conflict arbitration. So with no
context bound the claim is refused with 42501 whether or not a
record already exists, and the replay read is never reached.

What is established here:

    an unbound claim is refused, for a new key and for an
    existing one, and creates nothing

    the same holds when the resolver authorizes without binding,
    which is the refactor that would otherwise introduce the
    hazard

    both services now assert a bound context explicitly, so the
    property no longer depends on the claim happening to be the
    first statement

    a genuine replay under the correct context returns the
    original order and creates nothing

    concurrent identical requests produce exactly one order

    one tenant's idempotency key is invisible to another

    the dormant local-reference lookup refuses rather than
    answering "not found" for every tenant
"""

import os
import threading
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool, QueuePool

from app.core.tenant_context import (
    MissingTenantContext,
    bind_tenant,
    clear_tenant,
    current_tenant,
)
from app.payments.contracts import CreatePaymentCommand, Money
from app.services import organization_access
from app.services import payment_order_idempotency as orders
from app.services import webhook_payment_linkage as linkage

from tests import _lab_target as lab
from tests import _migration_head as head


SELECTOR_VAR = "PAYFLOW_IDEMPOTENCY_SAFETY_TEST_DB"

SCHEMA = "payflow"

INSUFFICIENT_PRIVILEGE = "42501"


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
        **({"pool_size": 4, "max_overflow": 0} if pooled else {}),
        connect_args={"connect_timeout": 10},
    )


def _checked(engine, role):
    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection, expected_role=role
            )

        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def runtime_engine():
    yield from _checked(
        _engine(lab.RUNTIME_ROLE), lab.RUNTIME_ROLE
    )


@pytest.fixture(scope="module")
def pooled_runtime_engine():
    yield from _checked(
        _engine(lab.RUNTIME_ROLE, pooled=True), lab.RUNTIME_ROLE
    )


@pytest.fixture(scope="module")
def migrator_engine():
    yield from _checked(
        _engine(lab.MIGRATOR_ROLE), lab.MIGRATOR_ROLE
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
    """Two active tenants, each with one owner."""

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
                    "name": f"Idem safety {name}",
                    "slug": f"idem-safety-{name}-{suffix}",
                },
            )

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.merchant_profiles "
                    "(organization_id, business_name, "
                    "onboarding_status) VALUES "
                    "(:org, :name, 'approved')"
                ),
                {
                    "org": organization_id,
                    "name": f"Idem safety {name}",
                },
            )

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.users "
                    "(id, email, password_hash, display_name, "
                    "is_active) VALUES "
                    "(:id, :email, '!synthetic!', :name, true)"
                ),
                {
                    "id": user_id,
                    "email": (
                        f"idem-safety-{name}-{suffix}"
                        "@example.invalid"
                    ),
                    "name": f"Idem safety {name}",
                },
            )

            connection.execute(
                text(
                    f"INSERT INTO "
                    f"{SCHEMA}.organization_memberships "
                    "(organization_id, user_id, role, status) "
                    "VALUES (:org, :user, 'owner', 'active')"
                ),
                {"org": organization_id, "user": user_id},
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
        for table in (
            "payment_audit_events",
            "payment_attempt_transitions",
            "payment_attempt_idempotency_records",
            "payment_attempts",
            "payment_idempotency_records",
            "payment_orders",
            "audit_events",
            "organization_memberships",
            "merchant_profiles",
            "organizations",
        ):
            column = (
                "id" if table == "organizations" else
                "organization_id"
            )

            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.{table} "
                    f"WHERE {column} = ANY(:organizations)"
                ),
                {"organizations": organizations},
            )

        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.users "
                "WHERE id = ANY(:users)"
            ),
            {"users": users},
        )


@pytest.fixture(autouse=True)
def clear_payment_rows(migrator_engine, tenants):
    """Each test starts with both tenants' payment data empty."""

    organizations = [
        entry["organization_id"] for entry in tenants.values()
    ]

    def purge():
        with migrator_engine.begin() as connection:
            for table in (
                "payment_audit_events",
                "payment_attempt_transitions",
                "payment_attempt_idempotency_records",
                "payment_attempts",
                "payment_idempotency_records",
                "payment_orders",
            ):
                connection.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.{table} "
                        "WHERE organization_id = "
                        "ANY(:organizations)"
                    ),
                    {"organizations": organizations},
                )

    purge()
    yield
    purge()


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------


def sqlstate(error):
    original = getattr(error, "orig", None)

    return getattr(original, "sqlstate", None) or getattr(
        getattr(original, "diag", None), "sqlstate", None
    )


def command(tenants, name="alpha", *, reference=None, key=None):
    return CreatePaymentCommand(
        organization_id=tenants[name]["organization_id"],
        order_reference=reference or f"ref-{uuid.uuid4().hex[:12]}",
        amount=Money(minor_units=7700, currency="INR"),
        idempotency_key=key or f"key_{uuid.uuid4().hex}",
    )


def counts(migrator_engine, tenants):
    organizations = [
        entry["organization_id"] for entry in tenants.values()
    ]

    with migrator_engine.connect() as connection:
        orders_count = connection.execute(
            text(
                f"SELECT count(*) FROM {SCHEMA}.payment_orders "
                "WHERE organization_id = ANY(:organizations)"
            ),
            {"organizations": organizations},
        ).scalar_one()

        records = connection.execute(
            text(
                "SELECT count(*) FROM "
                f"{SCHEMA}.payment_idempotency_records "
                "WHERE organization_id = ANY(:organizations)"
            ),
            {"organizations": organizations},
        ).scalar_one()

    return orders_count, records


def unbinding_resolver(db, user_id, organization_id):
    """Authorize exactly as the real resolver does, but bind nothing.

    This is the refactor that would introduce the hazard the
    Phase 7G.12 report described: the membership check is intact,
    only the context binding is gone.
    """

    from sqlalchemy import select

    from app.models import (
        MerchantProfile,
        Organization,
        OrganizationMembership,
    )

    statement = (
        select(
            Organization,
            OrganizationMembership.role,
            MerchantProfile,
        )
        .join(
            OrganizationMembership,
            OrganizationMembership.organization_id
            == Organization.id,
        )
        .join(
            MerchantProfile,
            MerchantProfile.organization_id == Organization.id,
        )
        .where(
            Organization.id == organization_id,
            OrganizationMembership.user_id == user_id,
            OrganizationMembership.status == "active",
            Organization.status == "active",
        )
    )

    return db.execute(statement).one_or_none()


@pytest.fixture
def sandbox_linkage_enabled(monkeypatch):
    """Enable the dormant linkage path's environment gate.

    `inspect_local_payment_reference` refuses outright unless the
    sandbox flag is set, which is a separate and earlier gate
    than the tenant context. Patching only the two settings it
    reads keeps the test about the tenant guard rather than about
    configuration.
    """

    from types import SimpleNamespace

    monkeypatch.setattr(
        linkage,
        "get_settings",
        lambda: SimpleNamespace(
            app_env="development",
            sandbox_payment_attempts_enabled=True,
        ),
    )


@pytest.fixture
def without_binding(monkeypatch):
    """Remove every path by which a context could be bound.

    Two of them now, and the second is the one that matters.

    Phase 7G.16 made `payment_order_idempotency` bind the context
    explicitly, immediately after authorizing, because an
    API-credential principal performs no membership query and
    would therefore never have acquired one as a side effect --
    every API-created order would have failed on the guard.

    So removing the resolver's side effect is no longer enough to
    reproduce the hazard: the explicit call puts the context
    back. The hazard that remains is a future edit deleting that
    call, and that is what is simulated here.

    `payment_principals` is where the membership query lives now,
    so the resolver is patched there rather than on the service.
    """

    from app.services import payment_principals

    monkeypatch.setattr(
        payment_principals,
        "get_accessible_organization",
        unbinding_resolver,
    )

    # The explicit bind, removed. A no-op rather than a raise, so
    # the statement under test runs and the guard -- not this
    # patch -- is what refuses it.
    monkeypatch.setattr(
        orders,
        "bind_tenant",
        lambda db, organization_id: None,
    )


# ---------------------------------------------------------------
# The claim is refused without a context
# ---------------------------------------------------------------


def test_a_new_request_without_a_context_is_refused(
    runtime_engine, migrator_engine, tenants, without_binding
):
    """The hazard, measured with the binding removed.

    The exception is the explicit guard, not the policy: the
    service asserts a bound context before it emits anything.
    """

    before = counts(migrator_engine, tenants)

    with Session(runtime_engine) as db:
        with pytest.raises(MissingTenantContext):
            with db.begin():
                orders.create_payment_order_idempotent(
                    db,
                    actor_user_id=tenants["alpha"]["user_id"],
                    command=command(tenants),
                )

    assert counts(migrator_engine, tenants) == before


def test_a_retry_without_a_context_is_refused(
    runtime_engine, migrator_engine, tenants, without_binding
):
    """The decisive case the Phase 7G.12 report got wrong.

    An existing key, so the claim would conflict and the path
    would reach its replay read. It does not: the guard refuses
    first, and nothing is created.
    """

    original = command(tenants)

    # Create it with the real resolver AND the real bind,
    # through a separate session, so the key genuinely exists.
    from app.core import tenant_context
    from app.services import payment_principals

    unbinding = payment_principals.get_accessible_organization
    unbound = orders.bind_tenant

    payment_principals.get_accessible_organization = (
        organization_access.get_accessible_organization
    )
    orders.bind_tenant = tenant_context.bind_tenant

    try:
        with Session(runtime_engine) as db:
            with db.begin():
                first = orders.create_payment_order_idempotent(
                    db,
                    actor_user_id=tenants["alpha"]["user_id"],
                    command=original,
                )
    finally:
        payment_principals.get_accessible_organization = (
            unbinding
        )
        orders.bind_tenant = unbound

    assert first.replayed is False

    before = counts(migrator_engine, tenants)

    # Both binding paths are neutralized again by the block
    # above, so the retry below runs with no context.
    with Session(runtime_engine) as db:
        with pytest.raises(MissingTenantContext):
            with db.begin():
                orders.create_payment_order_idempotent(
                    db,
                    actor_user_id=tenants["alpha"]["user_id"],
                    command=original,
                )

    assert counts(migrator_engine, tenants) == before


def test_the_claim_statement_itself_is_refused_unbound(
    runtime_engine, tenants
):
    """Below the guard: the policy refuses the claim as well.

    Measured because it is the property the guard is standing in
    for, and the reason a missing context cannot be read as "no
    existing payment" even without the guard.
    """

    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from app.models.payments import PaymentIdempotencyRecord

    statement = (
        pg_insert(PaymentIdempotencyRecord)
        .values(
            id=uuid.uuid4(),
            organization_id=tenants["alpha"]["organization_id"],
            operation="create_payment",
            idempotency_key=f"key_{uuid.uuid4().hex}",
            request_fingerprint="0" * 64,
            status="reserved",
        )
        .on_conflict_do_nothing(
            constraint=(
                "uq_payment_idempotency_tenant_operation_key"
            )
        )
        .returning(PaymentIdempotencyRecord.id)
    )

    with Session(runtime_engine) as db:
        with pytest.raises(DatabaseError) as raised:
            with db.begin():
                assert current_tenant(db) is None
                db.execute(statement)

    assert sqlstate(raised.value) == INSUFFICIENT_PRIVILEGE


def test_the_guard_runs_before_any_statement(
    runtime_engine, tenants, without_binding
):
    """The guard, not the policy, is what the caller sees.

    If the guard were removed the caller would get a
    DatabaseError instead, which aborts the transaction and is
    reported as a storage failure. The guard makes it a
    diagnosable application error.
    """

    with Session(runtime_engine) as db:
        with pytest.raises(MissingTenantContext):
            with db.begin():
                orders.create_payment_order_idempotent(
                    db,
                    actor_user_id=tenants["alpha"]["user_id"],
                    command=command(tenants),
                )


# ---------------------------------------------------------------
# The authorized paths still behave
# ---------------------------------------------------------------


def test_a_first_request_creates_exactly_one_order(
    runtime_engine, migrator_engine, tenants
):
    with Session(runtime_engine) as db:
        with db.begin():
            result = orders.create_payment_order_idempotent(
                db,
                actor_user_id=tenants["alpha"]["user_id"],
                command=command(tenants),
            )

    assert result.replayed is False
    assert counts(migrator_engine, tenants) == (1, 1)


def test_a_replay_returns_the_original_and_creates_nothing(
    runtime_engine, migrator_engine, tenants
):
    original = command(tenants)

    with Session(runtime_engine) as db:
        with db.begin():
            first = orders.create_payment_order_idempotent(
                db,
                actor_user_id=tenants["alpha"]["user_id"],
                command=original,
            )

    with Session(runtime_engine) as db:
        with db.begin():
            second = orders.create_payment_order_idempotent(
                db,
                actor_user_id=tenants["alpha"]["user_id"],
                command=original,
            )

    assert first.replayed is False
    assert second.replayed is True
    assert second.order.id == first.order.id
    assert counts(migrator_engine, tenants) == (1, 1)


def test_a_replay_still_works_after_the_context_is_cleared(
    runtime_engine, migrator_engine, tenants
):
    """Clearing between requests must not break a replay.

    The resolver rebinds on every call, so a cleared context from
    a previous operation in the same session is not a problem.
    """

    original = command(tenants)

    with Session(runtime_engine) as db:
        with db.begin():
            orders.create_payment_order_idempotent(
                db,
                actor_user_id=tenants["alpha"]["user_id"],
                command=original,
            )

    with Session(runtime_engine) as db:
        with db.begin():
            clear_tenant(db)

            result = orders.create_payment_order_idempotent(
                db,
                actor_user_id=tenants["alpha"]["user_id"],
                command=original,
            )

    assert result.replayed is True
    assert counts(migrator_engine, tenants) == (1, 1)


def test_one_tenants_key_is_invisible_to_another(
    runtime_engine, migrator_engine, tenants
):
    """The same key under two tenants is two separate orders.

    The unique constraint is tenant-scoped and the policy hides
    the other tenant's record, so neither tenant can observe or
    collide with the other's key.
    """

    key = f"key_{uuid.uuid4().hex}"

    for name in ("alpha", "beta"):
        with Session(runtime_engine) as db:
            with db.begin():
                result = (
                    orders.create_payment_order_idempotent(
                        db,
                        actor_user_id=tenants[name]["user_id"],
                        command=command(
                            tenants, name, key=key
                        ),
                    )
                )

        assert result.replayed is False, name

    assert counts(migrator_engine, tenants) == (2, 2)


def test_a_non_member_cannot_replay_another_tenants_key(
    runtime_engine, migrator_engine, tenants
):
    original = command(tenants, "alpha")

    with Session(runtime_engine) as db:
        with db.begin():
            orders.create_payment_order_idempotent(
                db,
                actor_user_id=tenants["alpha"]["user_id"],
                command=original,
            )

    before = counts(migrator_engine, tenants)

    with Session(runtime_engine) as db:
        with pytest.raises(Exception) as raised:
            with db.begin():
                orders.create_payment_order_idempotent(
                    db,
                    actor_user_id=tenants["beta"]["user_id"],
                    command=original,
                )

    # Denied by authorization, before the key is ever consulted.
    assert "permitted" in str(raised.value).lower() or isinstance(
        raised.value, MissingTenantContext
    )

    assert counts(migrator_engine, tenants) == before


# ---------------------------------------------------------------
# Concurrency
# ---------------------------------------------------------------


def test_concurrent_identical_requests_create_one_order(
    pooled_runtime_engine, migrator_engine, tenants
):
    """Four connections, one key, one order.

    The unique constraint serializes the claim; the loser's
    transaction reaches the replay read, which needs the context
    its own authorization bound.
    """

    original = command(tenants)
    actor = tenants["alpha"]["user_id"]

    concurrency = 4
    barrier = threading.Barrier(concurrency)
    outcomes = []
    errors = []

    def attempt():
        try:
            with Session(pooled_runtime_engine) as db:
                barrier.wait(timeout=30)

                with db.begin():
                    result = (
                        orders.create_payment_order_idempotent(
                            db,
                            actor_user_id=actor,
                            command=original,
                        )
                    )

                outcomes.append(result.replayed)
        except Exception as error:  # noqa: BLE001
            errors.append(error)

    threads = [
        threading.Thread(target=attempt)
        for _ in range(concurrency)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=60)

    # Exactly one order, whatever each caller was told.
    assert counts(migrator_engine, tenants)[0] == 1, (
        outcomes,
        [str(error) for error in errors],
    )

    # And nobody was told they created it twice.
    assert outcomes.count(False) <= 1, outcomes


# ---------------------------------------------------------------
# The dormant local-reference lookup
# ---------------------------------------------------------------


def test_the_local_reference_lookup_refuses_without_a_context(
    runtime_engine, tenants, sandbox_linkage_enabled
):
    """The single unbound path stage two had to resolve.

    `payment_attempts` is now under a policy, so a caller with no
    context would be told every provider reference is unlinked.
    The function refuses instead. It does not bind a context of
    its own: this path has no authorization step, and binding
    from its argument would let a caller nominate its own tenant.
    """

    with Session(runtime_engine) as db:
        with db.begin():
            assert current_tenant(db) is None

            with pytest.raises(MissingTenantContext):
                linkage.inspect_local_payment_reference(
                    db,
                    organization_id=tenants["alpha"][
                        "organization_id"
                    ],
                    record_id=uuid.uuid4(),
                )


def test_the_local_reference_lookup_proceeds_with_a_context(
    runtime_engine, tenants, sandbox_linkage_enabled
):
    """With a context it gets past the guard.

    It then fails to find the inbox record, which is the correct
    answer for an identifier that does not exist, and is a
    different and named failure from the refusal above.
    """

    with Session(runtime_engine) as db:
        with db.begin():
            bind_tenant(
                db, tenants["alpha"]["organization_id"]
            )

            with pytest.raises(linkage.PaymentLinkNotFound):
                linkage.inspect_local_payment_reference(
                    db,
                    organization_id=tenants["alpha"][
                        "organization_id"
                    ],
                    record_id=uuid.uuid4(),
                )
