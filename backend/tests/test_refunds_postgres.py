"""The refund ledger, against real PostgreSQL.

Phase 7G.17.

Opt-in. Runs only when ``PAYFLOW_REFUND_TEST_DB`` names the same
database the attested lab target declares, so a developer cannot
reach a database they did not mean to by running the whole suite.
Nothing here addresses port 5432; ``tests/_db_target_guard.py``
refuses it for the whole session.

Four groups.

**A.** The invariants PostgreSQL holds whatever the application
does: the over-refund CHECK, the immutability trigger, global
reference uniqueness, and the tenant-qualified foreign keys. These
run as the table **owner**, deliberately -- a guard that stops the
owner stops every application role.

**B.** What the runtime may not do, run as ``payflow_runtime``.

**C.** Row-level security: a session with no tenant bound, and a
session bound to the wrong tenant, both see nothing.

**D.** The privilege matrix, measured from the catalogue rather
than asserted from the migration source.

The lifecycle end to end -- HTTP, a real API key, a real payment
the sandbox adapter actually made -- is **not** here. Phase 7G.17
described it in this docstring while leaving it in an uncommitted
harness, which overstated what this file covers. Phase 7G.17A
built it properly, in
``tests/test_refund_api_http_postgres.py``.
"""

import os
import uuid

import pytest
import sqlalchemy as sa

from sqlalchemy.orm import Session

from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_REFUND_TEST_DB"

SCHEMA = "payflow"
REFUNDS = f"{SCHEMA}.payment_refunds"
ATTEMPTS = f"{SCHEMA}.payment_attempts"

PROVIDER_CODE = "sandbox_sim"

# 2,49,900.00 in paise. Large enough that partial refunds leave a
# visible remainder.
CAPTURED = 24_990_000

CURRENCY = "INR"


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
# Engines
# ---------------------------------------------------------------


@pytest.fixture(scope="module")
def owner_engine():
    engine = sa.create_engine(lab.role_url(lab.MIGRATOR_ROLE))
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def runtime_engine():
    engine = sa.create_engine(lab.role_url(lab.RUNTIME_ROLE))
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def owner(owner_engine):
    """A connection whose work is always rolled back."""

    with owner_engine.connect() as conn:
        lab.verify_connected_server(
            conn, expected_role=lab.MIGRATOR_ROLE
        )
        try:
            yield conn
        finally:
            conn.rollback()


# ---------------------------------------------------------------
# A seeded, captured payment
# ---------------------------------------------------------------


INSERT_REFUND = (
    f"INSERT INTO {REFUNDS} "
    "(id, organization_id, attempt_id, order_id, "
    " amount_minor_units, currency, status, provider_code, "
    " provider_refund_id, idempotency_key, reason, "
    " requested_via, requested_by_key_identifier) "
    "VALUES (:id, :org, :attempt, :order, :amount, :currency, "
    " :status, :provider, :ref, :key, :reason, 'api', :kid)"
)


class Fixture:
    """Identifiers for one seeded tenant and payment."""

    def __init__(self):
        self.org = uuid.uuid4()
        self.other_org = uuid.uuid4()
        self.order = uuid.uuid4()
        self.other_order = uuid.uuid4()
        self.attempt = uuid.uuid4()
        self.other_attempt = uuid.uuid4()
        self.reference = "sim_ref_" + uuid.uuid4().hex
        self.key_identifier = "pf_sk_sbx_" + "0" * 16

    def refund_values(self, **overrides):
        values = {
            "id": uuid.uuid4(),
            "org": self.org,
            "attempt": self.attempt,
            "order": self.order,
            "amount": 1_000_000,
            "currency": CURRENCY,
            "status": "pending",
            "provider": PROVIDER_CODE,
            "ref": self.reference,
            "key": "idem-" + uuid.uuid4().hex[:16],
            "reason": "requested_by_customer",
            "kid": self.key_identifier,
        }
        values.update(overrides)
        return values


def _seed_tenant(conn, org, slug):
    conn.execute(
        sa.text(
            f"INSERT INTO {SCHEMA}.organizations "
            "(id, name, slug) VALUES (:i, :n, :s)"
        ),
        {"i": org, "n": slug, "s": slug},
    )


def _seed_payment(conn, *, org, order, attempt, reference):
    conn.execute(
        sa.text(
            f"INSERT INTO {SCHEMA}.payment_orders "
            "(id, organization_id, merchant_order_reference, "
            " amount_minor_units, currency, status) "
            "VALUES (:i, :o, :r, :a, :c, 'paid')"
        ),
        {
            "i": order,
            "o": org,
            "r": f"INV-{order.hex[:10]}",
            "a": CAPTURED,
            "c": CURRENCY,
        },
    )

    # Phase 7G.15's trigger refuses an attempt whose reference is
    # not already claimed by that attempt, so the claim comes
    # first. That control working is why this is two statements.
    conn.execute(
        sa.text(
            f"INSERT INTO {SCHEMA}.payment_reference_registry "
            "(organization_id, provider_code, "
            " provider_payment_id, state, owner_attempt_id) "
            "VALUES (:o, :p, :ref, 'claimed', :t)"
        ),
        {
            "o": org,
            "p": PROVIDER_CODE,
            "ref": reference,
            "t": attempt,
        },
    )

    conn.execute(
        sa.text(
            f"INSERT INTO {ATTEMPTS} "
            "(id, organization_id, order_id, attempt_number, "
            " amount_minor_units, currency, provider_code, "
            " provider_payment_id, status) "
            "VALUES (:i, :o, :d, 1, :a, :c, :p, :ref, "
            " 'succeeded')"
        ),
        {
            "i": attempt,
            "o": org,
            "d": order,
            "a": CAPTURED,
            "c": CURRENCY,
            "p": PROVIDER_CODE,
            "ref": reference,
        },
    )


@pytest.fixture
def seeded(owner):
    """Two tenants, each with one captured payment.

    Inside the rolled-back transaction, so nothing survives the
    test.
    """

    data = Fixture()

    _seed_tenant(owner, data.org, f"rf-{data.org.hex[:8]}")
    _seed_tenant(
        owner, data.other_org, f"rf-{data.other_org.hex[:8]}"
    )

    _seed_payment(
        owner,
        org=data.org,
        order=data.order,
        attempt=data.attempt,
        reference="sim_pay_" + uuid.uuid4().hex,
    )
    _seed_payment(
        owner,
        org=data.other_org,
        order=data.other_order,
        attempt=data.other_attempt,
        reference="sim_pay_" + uuid.uuid4().hex,
    )

    return data


def _refuse(conn, sql, params, needle):
    """Assert a statement is refused, and for the right reason.

    The reason matters. An earlier version of the
    succeeded-without-a-reference probe was refused by the
    completion CHECK instead, so it silently tested the wrong
    invariant while passing.
    """

    savepoint = conn.begin_nested()

    with pytest.raises(sa.exc.DatabaseError) as caught:
        conn.execute(sa.text(sql), params)

    savepoint.rollback()

    assert needle in str(caught.value), str(caught.value)[:300]


# ===============================================================
# A. What PostgreSQL holds, even against the owner
# ===============================================================


def test_the_over_refund_check_is_structural(owner, seeded):
    """Refunding the exact captured amount is fine; one more is
    not -- and PostgreSQL is what says so."""

    owner.execute(
        sa.text(
            f"UPDATE {ATTEMPTS} SET refunded_minor_units = :a "
            "WHERE id = :i"
        ),
        {"a": CAPTURED, "i": seeded.attempt},
    )

    _refuse(
        owner,
        f"UPDATE {ATTEMPTS} SET refunded_minor_units = :a "
        "WHERE id = :i",
        {"a": CAPTURED + 1, "i": seeded.attempt},
        "refunded_within_amount",
    )


def test_a_negative_refunded_total_is_refused(owner, seeded):
    _refuse(
        owner,
        f"UPDATE {ATTEMPTS} SET refunded_minor_units = -1 "
        "WHERE id = :i",
        {"i": seeded.attempt},
        "refunded_nonnegative",
    )


def test_the_provider_reference_is_immutable(owner, seeded):
    """Against the owner, which holds every privilege.

    The trigger exists for exactly this: a privilege is a
    decision a later migration can change, a trigger refuses
    regardless.
    """

    values = seeded.refund_values()
    owner.execute(sa.text(INSERT_REFUND), values)

    for replacement in ("sim_ref_" + "c" * 32, None):
        _refuse(
            owner,
            f"UPDATE {REFUNDS} SET provider_refund_id = :r "
            "WHERE id = :i",
            {"r": replacement, "i": values["id"]},
            "immutable",
        )


def test_the_refund_amount_is_immutable(owner, seeded):
    values = seeded.refund_values()
    owner.execute(sa.text(INSERT_REFUND), values)

    _refuse(
        owner,
        f"UPDATE {REFUNDS} SET amount_minor_units = 1 "
        "WHERE id = :i",
        {"i": values["id"]},
        "immutable",
    )


def test_settling_a_refund_is_allowed(owner, seeded):
    """The one thing that may change about a recorded refund."""

    values = seeded.refund_values()
    owner.execute(sa.text(INSERT_REFUND), values)

    owner.execute(
        sa.text(
            f"UPDATE {REFUNDS} SET status = 'succeeded', "
            "completed_at = now() WHERE id = :i"
        ),
        {"i": values["id"]},
    )

    status = owner.execute(
        sa.text(f"SELECT status FROM {REFUNDS} WHERE id = :i"),
        {"i": values["id"]},
    ).scalar_one()

    assert status == "succeeded"


def test_a_succeeded_refund_must_name_its_reference(
    owner, seeded
):
    """completed_at is supplied, or the completion CHECK refuses
    the row first and this tests the wrong thing."""

    _refuse(
        owner,
        f"INSERT INTO {REFUNDS} "
        "(id, organization_id, attempt_id, order_id, "
        " amount_minor_units, currency, status, provider_code, "
        " provider_refund_id, idempotency_key, reason, "
        " requested_via, requested_by_key_identifier, "
        " completed_at) "
        "VALUES (:id, :org, :attempt, :order, :amount, "
        " :currency, 'succeeded', :provider, NULL, :key, "
        " :reason, 'api', :kid, now())",
        seeded.refund_values(),
        "succeeded_requires_reference",
    )


def test_a_pending_refund_cannot_be_complete(owner, seeded):
    _refuse(
        owner,
        f"INSERT INTO {REFUNDS} "
        "(id, organization_id, attempt_id, order_id, "
        " amount_minor_units, currency, status, provider_code, "
        " provider_refund_id, idempotency_key, reason, "
        " requested_via, requested_by_key_identifier, "
        " completed_at) "
        "VALUES (:id, :org, :attempt, :order, :amount, "
        " :currency, 'pending', :provider, :ref, :key, "
        " :reason, 'api', :kid, now())",
        seeded.refund_values(),
        "completion_matches_status",
    )


def test_a_payment_reference_cannot_be_stored_as_a_refund_one(
    owner, seeded
):
    """Different prefixes, enforced by the database.

    Phase 7G.15's registry CHECK admits `sim_pay_` only and so
    could not hold a refund reference. This is the other half:
    the refund column will not hold a payment reference.
    """

    _refuse(
        owner,
        INSERT_REFUND,
        seeded.refund_values(ref="sim_pay_" + "e" * 32),
        "provider_refund_id_format",
    )


def test_a_provider_refund_reference_is_globally_unique(
    owner, seeded
):
    """Not merely unique per tenant.

    Two tenants holding one provider refund reference would make
    it ambiguous whose money moved.
    """

    owner.execute(
        sa.text(INSERT_REFUND), seeded.refund_values()
    )

    _refuse(
        owner,
        INSERT_REFUND,
        seeded.refund_values(
            org=seeded.other_org,
            attempt=seeded.other_attempt,
            order=seeded.other_order,
        ),
        "provider_refund_global",
    )


def test_a_refund_cannot_name_another_tenants_attempt(
    owner, seeded
):
    _refuse(
        owner,
        INSERT_REFUND,
        seeded.refund_values(
            org=seeded.other_org,
            order=seeded.other_order,
            ref="sim_ref_" + uuid.uuid4().hex,
        ),
        "tenant_attempt",
    )


def test_a_refund_cannot_invent_an_attempt(owner, seeded):
    _refuse(
        owner,
        INSERT_REFUND,
        seeded.refund_values(
            attempt=uuid.uuid4(),
            ref="sim_ref_" + uuid.uuid4().hex,
        ),
        "tenant_attempt",
    )


def test_an_idempotency_key_is_unique_per_tenant(owner, seeded):
    values = seeded.refund_values()
    owner.execute(sa.text(INSERT_REFUND), values)

    _refuse(
        owner,
        INSERT_REFUND,
        seeded.refund_values(
            key=values["key"],
            ref="sim_ref_" + uuid.uuid4().hex,
        ),
        "tenant_idempotency_key",
    )


def test_two_tenants_may_use_the_same_idempotency_key(
    owner, seeded
):
    """Per tenant, not global. One merchant's key choices must
    not be able to collide with another's."""

    values = seeded.refund_values()
    owner.execute(sa.text(INSERT_REFUND), values)

    owner.execute(
        sa.text(INSERT_REFUND),
        seeded.refund_values(
            org=seeded.other_org,
            attempt=seeded.other_attempt,
            order=seeded.other_order,
            key=values["key"],
            ref="sim_ref_" + uuid.uuid4().hex,
        ),
    )


def test_a_free_text_reason_is_refused(owner, seeded):
    """A closed vocabulary, because this is rendered on a page
    and could become a metric label."""

    _refuse(
        owner,
        INSERT_REFUND,
        seeded.refund_values(reason="because they shouted"),
        "reason_valid",
    )


def test_an_unattributed_refund_is_refused(owner, seeded):
    _refuse(
        owner,
        f"INSERT INTO {REFUNDS} "
        "(id, organization_id, attempt_id, order_id, "
        " amount_minor_units, currency, status, provider_code, "
        " provider_refund_id, idempotency_key, reason, "
        " requested_via) "
        "VALUES (:id, :org, :attempt, :order, :amount, "
        " :currency, :status, :provider, :ref, :key, :reason, "
        " 'api')",
        seeded.refund_values(),
        "requester_matches_channel",
    )


def test_an_api_refund_cannot_name_a_user(owner, seeded):
    """The channel and the requester must agree."""

    _refuse(
        owner,
        f"INSERT INTO {REFUNDS} "
        "(id, organization_id, attempt_id, order_id, "
        " amount_minor_units, currency, status, provider_code, "
        " provider_refund_id, idempotency_key, reason, "
        " requested_via, requested_by_user_id) "
        "VALUES (:id, :org, :attempt, :order, :amount, "
        " :currency, :status, :provider, :ref, :key, :reason, "
        " 'api', :user)",
        seeded.refund_values() | {"user": uuid.uuid4()},
        "requester_matches_channel",
    )


def test_a_zero_or_short_key_is_refused(owner, seeded):
    _refuse(
        owner,
        INSERT_REFUND,
        seeded.refund_values(amount=0),
        "amount_positive",
    )

    _refuse(
        owner,
        INSERT_REFUND,
        seeded.refund_values(
            key="short", ref="sim_ref_" + uuid.uuid4().hex
        ),
        "idempotency_key_format",
    )


# ===============================================================
# B. What the runtime may not do
# ===============================================================


@pytest.fixture
def runtime(runtime_engine):
    with runtime_engine.connect() as conn:
        lab.verify_connected_server(
            conn, expected_role=lab.RUNTIME_ROLE
        )
        try:
            yield conn
        finally:
            conn.rollback()


@pytest.mark.parametrize(
    "statement",
    [
        f"DELETE FROM {REFUNDS}",
        f"TRUNCATE {REFUNDS}",
        f"UPDATE {REFUNDS} SET amount_minor_units = 1",
        f"UPDATE {REFUNDS} "
        "SET provider_refund_id = 'sim_ref_"
        + "a" * 32
        + "'",
        f"UPDATE {REFUNDS} SET attempt_id = gen_random_uuid()",
        f"UPDATE {REFUNDS} "
        "SET idempotency_key = repeat('x', 12)",
        f"UPDATE {ATTEMPTS} SET amount_minor_units = 1",
    ],
)
def test_the_runtime_is_refused(runtime, statement):
    savepoint = runtime.begin_nested()

    with pytest.raises(sa.exc.ProgrammingError) as caught:
        runtime.execute(sa.text(statement))

    savepoint.rollback()

    assert "permission denied" in str(caught.value)


def test_the_runtime_may_move_the_refunded_total(runtime):
    """The one additive grant on an existing table.

    A no-op UPDATE: it proves the privilege exists without
    needing a row.
    """

    runtime.execute(
        sa.text(
            f"UPDATE {ATTEMPTS} SET refunded_minor_units = 0 "
            "WHERE false"
        )
    )


# ===============================================================
# C. Row-level security
# ===============================================================


def test_an_unbound_session_sees_no_refunds(runtime):
    """Forgetting to bind fails closed.

    The policy predicate is NULL without a bound tenant, so the
    table reads as empty rather than as everything.
    """

    visible = runtime.execute(
        sa.text(f"SELECT count(*) FROM {REFUNDS}")
    ).scalar_one()

    assert visible == 0


def test_a_wrongly_bound_session_sees_no_refunds(runtime):
    runtime.execute(
        sa.text(
            "SELECT set_config('payflow.tenant_id', :v, true)"
        ),
        {"v": str(uuid.uuid4())},
    )

    visible = runtime.execute(
        sa.text(f"SELECT count(*) FROM {REFUNDS}")
    ).scalar_one()

    assert visible == 0


def test_the_policy_binds_public_not_a_role_list(owner):
    """A role list would mean an identity added later got
    unrestricted access silently."""

    rows = owner.execute(
        sa.text(
            "SELECT policyname, roles::text, qual, with_check "
            "FROM pg_policies "
            "WHERE schemaname = :s AND tablename = :t"
        ),
        {"s": SCHEMA, "t": "payment_refunds"},
    ).all()

    assert len(rows) == 1

    name, roles, qual, with_check = rows[0]

    assert name == "tenant_scope"
    # PostgreSQL 18 renders no TO clause as {public}; older
    # versions rendered {-}.
    assert roles in ("{public}", "{-}"), roles
    assert "payflow.tenant_id" in qual
    assert "payflow.tenant_id" in with_check


def test_row_level_security_is_enabled(owner):
    enabled = owner.execute(
        sa.text(
            "SELECT relrowsecurity FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = :s AND c.relname = :t"
        ),
        {"s": SCHEMA, "t": "payment_refunds"},
    ).scalar_one()

    assert enabled is True


# ===============================================================
# D. Grants, measured rather than assumed
# ===============================================================


def _column_grants(conn, table, role, privilege):
    return {
        row[0]
        for row in conn.execute(
            sa.text(
                "SELECT column_name "
                "FROM information_schema.column_privileges "
                "WHERE table_schema = :s AND table_name = :t "
                "AND grantee = :g AND privilege_type = :p"
            ),
            {
                "s": SCHEMA,
                "t": table,
                "g": role,
                "p": privilege,
            },
        )
    }


def test_the_runtime_update_set_is_exactly_three_columns(owner):
    assert _column_grants(
        owner, "payment_refunds", lab.RUNTIME_ROLE, "UPDATE"
    ) == {"status", "completed_at", "failure_code"}


def test_no_application_role_may_update_the_reference(owner):
    """The owner always can -- it owns the table, and cannot be
    revoked out of it. The trigger is what stops the owner, and
    group A proves that behaviourally."""

    for role in (
        lab.RUNTIME_ROLE,
        lab.VERIFIER_ROLE,
        lab.INGEST_ROLE,
    ):
        granted = _column_grants(
            owner, "payment_refunds", role, "UPDATE"
        )
        assert "provider_refund_id" not in granted, role


def test_the_reference_is_insertable(owner):
    """It has to be: the reference is written once, at INSERT."""

    assert "provider_refund_id" in _column_grants(
        owner, "payment_refunds", lab.RUNTIME_ROLE, "INSERT"
    )


@pytest.mark.parametrize(
    "role",
    ["payflow_webhook_verifier", "payflow_webhook_ingestor"],
)
def test_neither_webhook_identity_holds_anything(owner, role):
    held = owner.execute(
        sa.text(
            "SELECT count(*) "
            "FROM information_schema.table_privileges "
            "WHERE table_schema = :s AND table_name = :t "
            "AND grantee = :g"
        ),
        {"s": SCHEMA, "t": "payment_refunds", "g": role},
    ).scalar_one()

    assert held == 0


@pytest.mark.parametrize(
    "privilege", ["DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"]
)
def test_the_runtime_holds_no_destructive_privilege(
    owner, privilege
):
    held = owner.execute(
        sa.text(
            "SELECT count(*) "
            "FROM information_schema.table_privileges "
            "WHERE table_schema = :s AND table_name = :t "
            "AND grantee = :g AND privilege_type = :p"
        ),
        {
            "s": SCHEMA,
            "t": "payment_refunds",
            "g": lab.RUNTIME_ROLE,
            "p": privilege,
        },
    ).scalar_one()

    assert held == 0


def test_the_attempt_amount_stays_unwritable(owner):
    """The additive grant must not have widened anything else."""

    granted = _column_grants(
        owner, "payment_attempts", lab.RUNTIME_ROLE, "UPDATE"
    )

    assert "refunded_minor_units" in granted
    assert "amount_minor_units" not in granted
    assert "provider_payment_id" not in granted
    assert "organization_id" not in granted
