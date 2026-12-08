"""Rollback-only PostgreSQL integration tests for payment orders.

Explicit opt-in only, against the independently attested
disposable lab.

Ported to the shared harness in Phase 7G.10. Before that this
file hardcoded `payflow_db` on port 5432 and asserted that
identity in the fixture, so the only database it could ever run
against was the protected development database, and the CI
workflow had to ignore the file entirely. Nothing about the
tests themselves changed; only how the target is resolved and
verified.
"""

import os
import uuid

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy import text as sa_text
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from tests import _lab_target as lab

from app.models import (
    User,
    Organization,
    OrganizationMembership,
    MerchantProfile,
)
from app.models.payments import PaymentOrder
from app.payments.contracts import Money
from app.services.organization_rbac import permissions_for_role
from app.services.payment_orders import (
    CreatePaymentOrderInput,
    PaymentOrderAccessDenied,
    PaymentOrderReferenceConflict,
    create_payment_order,
)


def session_for(connection):
    return Session(
        bind=connection,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )


def make_request(organization_id, reference):
    return CreatePaymentOrderInput(
        organization_id=organization_id,
        merchant_order_reference=reference,
        amount=Money(12500, "INR"),
    )


def create_order(db, user_id, organization_id, reference):
    return create_payment_order(
        db,
        actor_user_id=user_id,
        request=make_request(
            organization_id,
            reference,
        ),
    )


def count_orders(db, organization_id):
    """Count one tenant's orders, as the runtime role.

    Phase 7G.13 put `payment_orders` under a row-level security
    policy, so this harness read needs the tenant context an
    authorized service call binds. Binding one tenant at a time
    is also what makes this a per-tenant count rather than a
    global one, which is what every caller here assumes.

    A test that counts two tenants in one transaction must
    therefore call this once per tenant, which it does: each
    call rebinds.
    """

    bind_tenant(db, organization_id)

    return db.scalar(
        select(func.count())
        .select_from(PaymentOrder)
        .where(
            PaymentOrder.organization_id == organization_id
        )
    )


SELECTOR_VAR = "PAYFLOW_PAYMENT_ORDER_TEST_DB"


def _declared_database():
    try:
        return lab.declared_target()[2]
    except lab.LabUnavailable:
        return None


# Two independent conditions, both required: the file has to be
# selected by name, and the selector has to agree with the
# declared approved target. A selector naming some other
# database skips rather than connecting somewhere unintended.
pytestmark = pytest.mark.skipif(
    not os.environ.get(SELECTOR_VAR)
    or os.environ.get(SELECTOR_VAR) != _declared_database(),
    reason="Explicit attested lab opt-in required",
)


def _engine(role):
    return create_engine(
        lab.role_url(role),
        poolclass=NullPool,
        connect_args={"connect_timeout": 10},
    )


ACTOR_NAMES = (
    "owner",
    "admin",
    "developer",
    "finance",
    "viewer",
    "other_owner",
    "revoked",
)


@pytest.fixture(scope="module")
def seeded():
    """Identity fixture data, written with the migrator identity.

    Phase 7G.10 split this out of the old single-connection
    fixture. The rows below set `users.is_active`,
    `organizations.status` and `organization_memberships.status`,
    and `payflow_runtime` holds no INSERT or UPDATE privilege on
    any of those columns -- deliberately, so the application
    cannot activate a user, un-suspend a tenant or revive a
    revoked membership. Seeding them through the runtime identity
    is refused with SQLSTATE 42501, which is why this file could
    only ever have run against a hand-configured database.

    So the schema owner seeds, and commits, because a second
    connection cannot see an uncommitted row. Teardown removes
    every row it created, in foreign-key order.

    The tests themselves still run as `payflow_runtime` against a
    rolled-back transaction, so the privilege realism that
    matters -- what the application itself can do -- is kept.
    """

    engine = _engine(lab.MIGRATOR_ROLE)

    with engine.connect() as connection:
        lab.verify_connected_server(
            connection,
            expected_role=lab.MIGRATOR_ROLE,
        )

    suffix = uuid.uuid4().hex
    data = None

    try:
        with engine.begin() as connection:
            with session_for(connection) as db:
                with db.begin():
                    actors = {}

                    for name in ACTOR_NAMES:
                        actor = User(
                            email=(
                                "payment-"
                                + name
                                + "-"
                                + suffix
                                + "@example.invalid"
                            ),
                            password_hash=(
                                "!synthetic-test-login-disabled!"
                            ),
                            is_active=True,
                        )

                        db.add(actor)
                        actors[name] = actor

                    db.flush()

                    org_a = Organization(
                        name="Integration Merchant Alpha",
                        slug="payment-alpha-" + suffix[:16],
                        status="active",
                    )

                    org_b = Organization(
                        name="Integration Merchant Beta",
                        slug="payment-beta-" + suffix[:16],
                        status="active",
                    )

                    # Pre-suspended rather than suspended by a test.
                    # The runtime role cannot write
                    # organizations.status, so a test that flipped it
                    # at run time was asserting against a state the
                    # application itself can never produce.
                    org_suspended = Organization(
                        name="Integration Merchant Suspended",
                        slug="payment-susp-" + suffix[:16],
                        status="suspended",
                    )

                    db.add_all([org_a, org_b, org_suspended])
                    db.flush()

                    db.add_all([
                        MerchantProfile(
                            organization_id=org_a.id,
                            business_name="Test Merchant Alpha",
                            onboarding_status="approved",
                        ),
                        MerchantProfile(
                            organization_id=org_b.id,
                            business_name="Test Merchant Beta",
                            onboarding_status="approved",
                        ),
                        MerchantProfile(
                            organization_id=org_suspended.id,
                            business_name="Test Merchant Suspended",
                            onboarding_status="approved",
                        ),
                    ])

                    for role_name in (
                        "owner",
                        "admin",
                        "developer",
                        "finance",
                        "viewer",
                    ):
                        db.add(
                            OrganizationMembership(
                                organization_id=org_a.id,
                                user_id=actors[role_name].id,
                                role=role_name,
                                status="active",
                            )
                        )

                    db.add_all([
                        OrganizationMembership(
                            organization_id=org_b.id,
                            user_id=actors["other_owner"].id,
                            role="owner",
                            status="active",
                        ),
                        OrganizationMembership(
                            organization_id=org_a.id,
                            user_id=actors["revoked"].id,
                            role="owner",
                            status="revoked",
                        ),
                        OrganizationMembership(
                            organization_id=org_suspended.id,
                            user_id=actors["owner"].id,
                            role="owner",
                            status="active",
                        ),
                    ])

                    db.flush()

                    data = {
                        "users": {
                            name: actor.id
                            for name, actor in actors.items()
                        },
                        "org_a": org_a.id,
                        "org_b": org_b.id,
                        "org_suspended": org_suspended.id,
                    }

        yield data

    finally:
        # Remove every seeded row, children first. Any payment
        # row a test created was rolled back with its own
        # transaction, so only the identity rows remain.
        if data is not None:
            organizations = [
                data["org_a"],
                data["org_b"],
                data["org_suspended"],
            ]

            users = list(data["users"].values())

            with engine.begin() as connection:
                for statement, params in (
                    (
                        "DELETE FROM "
                        "payflow.payment_idempotency_records "
                        "WHERE organization_id = ANY(:orgs)",
                        {"orgs": organizations},
                    ),
                    (
                        "DELETE FROM payflow.payment_orders "
                        "WHERE organization_id = ANY(:orgs)",
                        {"orgs": organizations},
                    ),
                    (
                        "DELETE FROM "
                        "payflow.organization_memberships "
                        "WHERE organization_id = ANY(:orgs)",
                        {"orgs": organizations},
                    ),
                    (
                        "DELETE FROM payflow.merchant_profiles "
                        "WHERE organization_id = ANY(:orgs)",
                        {"orgs": organizations},
                    ),
                    (
                        "DELETE FROM payflow.organizations "
                        "WHERE id = ANY(:orgs)",
                        {"orgs": organizations},
                    ),
                    (
                        "DELETE FROM payflow.users "
                        "WHERE id = ANY(:users)",
                        {"users": users},
                    ),
                ):
                    connection.execute(sa_text(statement), params)

        engine.dispose()


@pytest.fixture
def sandbox(seeded):
    """One rolled-back transaction as the restricted identity.

    Phase 7G.10 ported this file off its hardcoded target. It
    used to demand `payflow_db` on port 5432 -- the protected
    development database -- and assert that identity inside the
    fixture, so the only database it could ever run against was
    the one it must never touch, and the CI workflow had to
    ignore the whole file.

    It now resolves its target the same way every other
    PostgreSQL suite does: from the declared approved target,
    which is the value the session connection guard enforces, so
    a test and the guard cannot disagree about where they point.
    `verify_connected_server` then confirms the live server is
    the attested one, including the postmaster start time, so a
    stale attestation cannot be reused.
    """

    engine = _engine(lab.RUNTIME_ROLE)

    try:
        with engine.connect() as connection:
            outer = connection.begin()

            try:
                lab.verify_connected_server(
                    connection,
                    expected_role=lab.RUNTIME_ROLE,
                )

                yield connection, seeded

            finally:
                # No synthetic payment record is permanently
                # committed.
                if outer.is_active:
                    outer.rollback()
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("role", "allowed"),
    [
        ("owner", True),
        ("admin", True),
        ("developer", False),
        ("finance", False),
        ("viewer", False),
        ("unknown", False),
    ],
)
def test_payment_create_rbac(role, allowed):
    assert (
        "payments.create" in permissions_for_role(role)
    ) is allowed


def test_owner_and_admin_can_create_orders(sandbox):
    connection, data = sandbox

    with session_for(connection) as db:
        with db.begin():
            first = create_order(
                db,
                data["users"]["owner"],
                data["org_a"],
                "owner-" + uuid.uuid4().hex,
            )

            second = create_order(
                db,
                data["users"]["admin"],
                data["org_a"],
                "admin-" + uuid.uuid4().hex,
            )

            assert first.organization_id == data["org_a"]
            assert first.amount == Money(12500, "INR")
            assert first.status == "open"

            assert second.organization_id == data["org_a"]

            assert db.get(PaymentOrder, first.id) is not None
            assert db.get(PaymentOrder, second.id) is not None

            assert count_orders(db, data["org_a"]) == 2


@pytest.mark.parametrize(
    "role",
    ["developer", "finance", "viewer"],
)
def test_restricted_roles_cannot_create_orders(sandbox, role):
    connection, data = sandbox

    with session_for(connection) as db:
        with db.begin():
            with pytest.raises(PaymentOrderAccessDenied):
                create_order(
                    db,
                    data["users"][role],
                    data["org_a"],
                    "blocked-" + uuid.uuid4().hex,
                )

            assert count_orders(db, data["org_a"]) == 0


def test_cross_tenant_creation_is_denied(sandbox):
    connection, data = sandbox

    with session_for(connection) as db:
        with db.begin():
            with pytest.raises(PaymentOrderAccessDenied):
                create_order(
                    db,
                    data["users"]["owner"],
                    data["org_b"],
                    "cross-" + uuid.uuid4().hex,
                )

            assert count_orders(db, data["org_b"]) == 0


def test_unknown_user_cannot_create_order(sandbox):
    connection, data = sandbox

    with session_for(connection) as db:
        with db.begin():
            with pytest.raises(PaymentOrderAccessDenied):
                create_order(
                    db,
                    uuid.uuid4(),
                    data["org_a"],
                    "unknown-" + uuid.uuid4().hex,
                )


def test_revoked_membership_cannot_create_order(sandbox):
    connection, data = sandbox

    with session_for(connection) as db:
        with db.begin():
            with pytest.raises(PaymentOrderAccessDenied):
                create_order(
                    db,
                    data["users"]["revoked"],
                    data["org_a"],
                    "revoked-" + uuid.uuid4().hex,
                )


def test_suspended_organization_cannot_create_order(sandbox):
    """A suspended tenant cannot create an order.

    The tenant is seeded suspended by the schema owner rather
    than suspended here. `payflow_runtime` holds no UPDATE
    privilege on `organizations.status`, so the old form of this
    test -- flipping the status through the application's own
    identity -- was asserting against a transition the
    application can never perform, and was refused with
    SQLSTATE 42501 against a correctly privileged database.
    """

    connection, data = sandbox

    with session_for(connection) as db:
        with db.begin():
            organization = db.get(
                Organization,
                data["org_suspended"],
            )

            assert organization.status == "suspended"

            with pytest.raises(PaymentOrderAccessDenied):
                create_order(
                    db,
                    data["users"]["owner"],
                    data["org_suspended"],
                    "suspended-" + uuid.uuid4().hex,
                )


def test_duplicate_reference_and_tenant_isolation(sandbox):
    connection, data = sandbox

    reference = "shared-" + uuid.uuid4().hex

    with session_for(connection) as db:
        with db.begin():
            first = create_order(
                db,
                data["users"]["owner"],
                data["org_a"],
                reference,
            )

            # Isolate the expected unique-constraint
            # failure in a PostgreSQL savepoint.
            with pytest.raises(
                PaymentOrderReferenceConflict
            ):
                with db.begin_nested():
                    create_order(
                        db,
                        data["users"]["admin"],
                        data["org_a"],
                        reference,
                    )

            second = create_order(
                db,
                data["users"]["other_owner"],
                data["org_b"],
                reference,
            )

            assert first.id != second.id
            assert count_orders(db, data["org_a"]) == 1
            assert count_orders(db, data["org_b"]) == 1


def test_payment_order_transaction_rollback(sandbox):
    connection, data = sandbox
    reference = "rollback-" + uuid.uuid4().hex

    with session_for(connection) as db:
        transaction = db.begin()

        try:
            created = create_order(
                db,
                data["users"]["owner"],
                data["org_a"],
                reference,
            )

            assert db.get(PaymentOrder, created.id) is not None

        finally:
            if transaction.is_active:
                transaction.rollback()

    with session_for(connection) as db:
        remaining = db.scalar(
            select(func.count())
            .select_from(PaymentOrder)
            .where(
                PaymentOrder.organization_id
                == data["org_a"],
                PaymentOrder.merchant_order_reference
                == reference,
            )
        )

        assert remaining == 0

# PHASE 2B.2B: DURABLE PAYMENT-ORDER IDEMPOTENCY

from app.models.payments import PaymentIdempotencyRecord
from app.payments.contracts import CreatePaymentCommand
from app.core.tenant_context import bind_tenant
from app.services.payment_order_idempotency import (
    PaymentIdempotencyKeyConflict,
    PaymentIdempotencyStateUnavailable,
    create_payment_order_idempotent,
    fingerprint_create_payment_command,
)


def make_idempotent_command(
    organization_id,
    reference,
    key,
    amount=12500,
    currency="INR",
):
    return CreatePaymentCommand(
        organization_id=organization_id,
        order_reference=reference,
        amount=Money(amount, currency),
        idempotency_key=key,
    )


def idempotent_create(db, actor, command):
    return create_payment_order_idempotent(
        db,
        actor_user_id=actor,
        command=command,
    )


def test_idempotent_create_replays_across_sessions(sandbox):
    connection, data = sandbox

    command = make_idempotent_command(
        data["org_a"],
        "idem-" + uuid.uuid4().hex,
        "key_" + uuid.uuid4().hex,
    )

    with session_for(connection) as db:
        with db.begin():
            first = idempotent_create(
                db,
                data["users"]["owner"],
                command,
            )

            assert first.replayed is False
            assert first.order.status == "open"
            assert count_orders(db, data["org_a"]) == 1

    with session_for(connection) as db:
        with db.begin():
            replay = idempotent_create(
                db,
                data["users"]["admin"],
                command,
            )

            assert replay.replayed is True
            assert replay.order.id == first.order.id
            assert count_orders(db, data["org_a"]) == 1

            record = db.scalar(
                select(PaymentIdempotencyRecord).where(
                    PaymentIdempotencyRecord.organization_id
                    == data["org_a"],
                    PaymentIdempotencyRecord.idempotency_key
                    == command.idempotency_key,
                )
            )

            assert record is not None
            assert record.operation == "create_payment"
            assert record.status == "completed"
            assert record.request_fingerprint == (
                fingerprint_create_payment_command(command)
            )


@pytest.mark.parametrize(
    "change",
    ["reference", "amount", "currency"],
)
def test_same_key_different_payload_rejected(sandbox, change):
    connection, data = sandbox

    reference = "idem-" + uuid.uuid4().hex
    key = "key_" + uuid.uuid4().hex

    original = make_idempotent_command(
        data["org_a"],
        reference,
        key,
    )

    variations = {
        "reference": make_idempotent_command(
            data["org_a"],
            "different-" + uuid.uuid4().hex,
            key,
        ),
        "amount": make_idempotent_command(
            data["org_a"],
            reference,
            key,
            amount=12501,
        ),
        "currency": make_idempotent_command(
            data["org_a"],
            reference,
            key,
            currency="USD",
        ),
    }

    with session_for(connection) as db:
        with db.begin():
            first = idempotent_create(
                db,
                data["users"]["owner"],
                original,
            )

            with pytest.raises(PaymentIdempotencyKeyConflict):
                idempotent_create(
                    db,
                    data["users"]["owner"],
                    variations[change],
                )

            assert first.replayed is False
            assert count_orders(db, data["org_a"]) == 1


@pytest.mark.parametrize(
    "role",
    ["developer", "finance", "viewer", "revoked"],
)
def test_unauthorized_actor_cannot_claim_key(sandbox, role):
    connection, data = sandbox

    command = make_idempotent_command(
        data["org_a"],
        "blocked-" + uuid.uuid4().hex,
        "key_" + uuid.uuid4().hex,
    )

    with session_for(connection) as db:
        with db.begin():
            with pytest.raises(PaymentOrderAccessDenied):
                idempotent_create(
                    db,
                    data["users"][role],
                    command,
                )

            assert count_orders(db, data["org_a"]) == 0

            assert db.scalar(
                select(func.count())
                .select_from(PaymentIdempotencyRecord)
                .where(
                    PaymentIdempotencyRecord.organization_id
                    == data["org_a"],
                )
            ) == 0


def test_replay_rechecks_authorization(sandbox):
    connection, data = sandbox

    command = make_idempotent_command(
        data["org_a"],
        "secure-" + uuid.uuid4().hex,
        "key_" + uuid.uuid4().hex,
    )

    with session_for(connection) as db:
        with db.begin():
            first = idempotent_create(
                db,
                data["users"]["owner"],
                command,
            )

            with pytest.raises(PaymentOrderAccessDenied):
                idempotent_create(
                    db,
                    data["users"]["viewer"],
                    command,
                )

            assert first.replayed is False
            assert count_orders(db, data["org_a"]) == 1


def test_idempotency_key_is_tenant_scoped(sandbox):
    connection, data = sandbox

    key = "key_" + uuid.uuid4().hex
    reference = "shared-" + uuid.uuid4().hex

    with session_for(connection) as db:
        with db.begin():
            first = idempotent_create(
                db,
                data["users"]["owner"],
                make_idempotent_command(
                    data["org_a"],
                    reference,
                    key,
                ),
            )

            second = idempotent_create(
                db,
                data["users"]["other_owner"],
                make_idempotent_command(
                    data["org_b"],
                    reference,
                    key,
                ),
            )

            assert first.order.id != second.order.id
            assert first.replayed is False
            assert second.replayed is False
            assert count_orders(db, data["org_a"]) == 1
            assert count_orders(db, data["org_b"]) == 1


def test_different_key_same_reference_rolls_back_claim(sandbox):
    connection, data = sandbox

    reference = "same-ref-" + uuid.uuid4().hex

    first_command = make_idempotent_command(
        data["org_a"],
        reference,
        "first_" + uuid.uuid4().hex,
    )

    second_command = make_idempotent_command(
        data["org_a"],
        reference,
        "second_" + uuid.uuid4().hex,
    )

    with session_for(connection) as db:
        with db.begin():
            idempotent_create(
                db,
                data["users"]["owner"],
                first_command,
            )

            with pytest.raises(PaymentOrderReferenceConflict):
                with db.begin_nested():
                    idempotent_create(
                        db,
                        data["users"]["owner"],
                        second_command,
                    )

            assert count_orders(db, data["org_a"]) == 1

            second_record = db.scalar(
                select(PaymentIdempotencyRecord).where(
                    PaymentIdempotencyRecord.organization_id
                    == data["org_a"],
                    PaymentIdempotencyRecord.idempotency_key
                    == second_command.idempotency_key,
                )
            )

            assert second_record is None


@pytest.mark.parametrize(
    "status",
    ["reserved", "failed", "requires_reconciliation"],
)
def test_incomplete_record_fails_closed(sandbox, status):
    connection, data = sandbox

    command = make_idempotent_command(
        data["org_a"],
        "incomplete-" + uuid.uuid4().hex,
        "key_" + uuid.uuid4().hex,
    )

    with session_for(connection) as db:
        with db.begin():
            # Phase 7G.12 put the idempotency records under
            # row-level security, so seeding one as the runtime
            # role needs the tenant context that an authorized
            # service call binds. The service call below binds it
            # again through its own authorization step; this is
            # only for the seed that precedes it.
            bind_tenant(db, data["org_a"])

            db.add(
                PaymentIdempotencyRecord(
                    id=uuid.uuid4(),
                    organization_id=data["org_a"],
                    operation="create_payment",
                    idempotency_key=command.idempotency_key,
                    request_fingerprint=(
                        fingerprint_create_payment_command(command)
                    ),
                    status=status,
                )
            )

            db.flush()

            with pytest.raises(PaymentIdempotencyStateUnavailable):
                idempotent_create(
                    db,
                    data["users"]["owner"],
                    command,
                )

            assert count_orders(db, data["org_a"]) == 0


def test_completed_record_without_order_fails_closed(sandbox):
    connection, data = sandbox

    command = make_idempotent_command(
        data["org_a"],
        "missing-" + uuid.uuid4().hex,
        "key_" + uuid.uuid4().hex,
    )

    with session_for(connection) as db:
        with db.begin():
            # Phase 7G.12 put the idempotency records under
            # row-level security, so seeding one as the runtime
            # role needs the tenant context that an authorized
            # service call binds. The service call below binds it
            # again through its own authorization step; this is
            # only for the seed that precedes it.
            bind_tenant(db, data["org_a"])

            db.add(
                PaymentIdempotencyRecord(
                    id=uuid.uuid4(),
                    organization_id=data["org_a"],
                    operation="create_payment",
                    idempotency_key=command.idempotency_key,
                    request_fingerprint=(
                        fingerprint_create_payment_command(command)
                    ),
                    status="completed",
                )
            )

            db.flush()

            with pytest.raises(PaymentIdempotencyStateUnavailable):
                idempotent_create(
                    db,
                    data["users"]["owner"],
                    command,
                )


def test_replay_reflects_current_order_status(sandbox):
    connection, data = sandbox

    command = make_idempotent_command(
        data["org_a"],
        "status-" + uuid.uuid4().hex,
        "key_" + uuid.uuid4().hex,
    )

    with session_for(connection) as db:
        with db.begin():
            first = idempotent_create(
                db,
                data["users"]["owner"],
                command,
            )

            order = db.get(PaymentOrder, first.order.id)
            order.status = "paid"
            db.flush()

            replay = idempotent_create(
                db,
                data["users"]["admin"],
                command,
            )

            assert replay.replayed is True
            assert replay.order.id == first.order.id
            assert replay.order.status == "paid"
            assert count_orders(db, data["org_a"]) == 1


def test_rollback_removes_order_and_idempotency_record(sandbox):
    connection, data = sandbox

    command = make_idempotent_command(
        data["org_a"],
        "rollback-" + uuid.uuid4().hex,
        "key_" + uuid.uuid4().hex,
    )

    with session_for(connection) as db:
        transaction = db.begin()

        try:
            result = idempotent_create(
                db,
                data["users"]["owner"],
                command,
            )

            assert result.replayed is False
            assert count_orders(db, data["org_a"]) == 1

        finally:
            if transaction.is_active:
                transaction.rollback()

    with session_for(connection) as db:
        assert count_orders(db, data["org_a"]) == 0

        assert db.scalar(
            select(func.count())
            .select_from(PaymentIdempotencyRecord)
            .where(
                PaymentIdempotencyRecord.organization_id
                == data["org_a"],
                PaymentIdempotencyRecord.idempotency_key
                == command.idempotency_key,
            )
        ) == 0
