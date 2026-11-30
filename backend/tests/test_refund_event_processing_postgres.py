"""Refund event settlement wiring, against real PostgreSQL.

Phase 7G.20, gap G31. Proves four things only a real database can
show:

**A.** A verified ``refund.succeeded``/``refund.failed`` event
actually settles a pending refund -- the wiring this phase adds.

**B.** The settlement is idempotent: replaying the same event, or
asking twice, never double-applies, double-audits or
double-releases a reservation.

**C.** A verified event that contradicts the stored state is
refused loudly, not applied and not swallowed.

**D.** Multi-instance safety. Two concurrent deliveries for the
*same* refund settle it exactly once -- the claim that justifies
the advisory lock this module adds, since ``settle_refund`` itself
takes none.

Opt-in. Runs only when ``PAYFLOW_REFUND_EVENT_PROCESSING_TEST_DB``
names the same database the attested lab target declares. Nothing
here addresses port 5432.
"""

import hashlib
import hmac
import json
import os
import threading
import uuid

import pytest
import sqlalchemy as sa

from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.services import refund_event_processing
from app.services import webhook_inbox
from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_REFUND_EVENT_PROCESSING_TEST_DB"

SCHEMA = "payflow"
REFUNDS = f"{SCHEMA}.payment_refunds"
ATTEMPTS = f"{SCHEMA}.payment_attempts"
AUDIT = f"{SCHEMA}.payment_audit_events"

PROVIDER_CODE = "sandbox_sim"
CURRENCY = "INR"
CAPTURED = 24_990_000
REFUND_AMOUNT = 1_000_000

SECRET = b"synthetic-refund-event-key-" + b"x" * 32
NOW = 2_000_000_000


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
# Settings: real settings, with the two sandbox flags forced on
# ---------------------------------------------------------------


class _Shim:
    """Real settings with the feature flags turned on.

    Every other value is the real one, so nothing here can mask a
    misconfiguration a deployment would hit.
    """

    def __init__(self, real, **overrides):
        self._real = real
        self._overrides = overrides

    def __getattr__(self, name):
        if name in self._overrides:
            return self._overrides[name]

        return getattr(self._real, name)


_SETTINGS_MODULES = (refund_event_processing, webhook_inbox)


@pytest.fixture(scope="module", autouse=True)
def sandbox_settings():
    shim = _Shim(
        refund_event_processing.get_settings(),
        sandbox_refunds_enabled=True,
        sandbox_payment_attempts_enabled=True,
    )

    originals = {}

    for module in _SETTINGS_MODULES:
        originals[module] = module.get_settings
        module.get_settings = lambda shim=shim: shim

    try:
        yield shim
    finally:
        for module, original in originals.items():
            module.get_settings = original


# ---------------------------------------------------------------
# Engines
# ---------------------------------------------------------------


@pytest.fixture(scope="module")
def owner_engine():
    engine = sa.create_engine(
        lab.role_url(lab.MIGRATOR_ROLE), poolclass=NullPool
    )
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def runtime_engine():
    engine = sa.create_engine(
        lab.role_url(lab.RUNTIME_ROLE), poolclass=NullPool
    )
    try:
        yield engine
    finally:
        engine.dispose()


def _runtime_session(engine):
    return Session(bind=engine, expire_on_commit=False)


# ---------------------------------------------------------------
# A seeded tenant, order, captured attempt and pending refund
# ---------------------------------------------------------------


INSERT_REFUND = (
    f"INSERT INTO {REFUNDS} "
    "(id, organization_id, attempt_id, order_id, "
    " amount_minor_units, currency, status, provider_code, "
    " provider_refund_id, idempotency_key, reason, "
    " requested_via, requested_by_key_identifier) "
    "VALUES (:id, :org, :attempt, :order, :amount, :currency, "
    " 'pending', :provider, :ref, :key, :reason, 'api', :kid)"
)


class Fixture:
    """Identifiers for one seeded tenant, payment and refund."""

    def __init__(self):
        self.org = uuid.uuid4()
        self.order = uuid.uuid4()
        self.attempt = uuid.uuid4()
        self.refund_id = uuid.uuid4()
        self.payment_reference = "sim_pay_" + uuid.uuid4().hex
        self.refund_reference = "sim_ref_" + uuid.uuid4().hex
        self.key_identifier = "pf_sk_sbx_" + "0" * 16

    def refund_values(self):
        return {
            "id": self.refund_id,
            "org": self.org,
            "attempt": self.attempt,
            "order": self.order,
            "amount": REFUND_AMOUNT,
            "currency": CURRENCY,
            "provider": PROVIDER_CODE,
            "ref": self.refund_reference,
            "key": "idem-" + uuid.uuid4().hex[:16],
            "reason": "requested_by_customer",
            "kid": self.key_identifier,
        }


def _seed(
    connection,
    data: Fixture,
    *,
    reserved=REFUND_AMOUNT,
    with_reference=True,
):
    connection.execute(
        sa.text(
            f"INSERT INTO {SCHEMA}.organizations "
            "(id, name, slug) VALUES (:i, :n, :s)"
        ),
        {
            "i": data.org,
            "n": f"g31-{data.org.hex[:8]}",
            "s": f"g31-{data.org.hex[:8]}",
        },
    )

    connection.execute(
        sa.text(
            f"INSERT INTO {SCHEMA}.payment_orders "
            "(id, organization_id, merchant_order_reference, "
            " amount_minor_units, currency, status) "
            "VALUES (:i, :o, :r, :a, :c, 'paid')"
        ),
        {
            "i": data.order,
            "o": data.org,
            "r": f"INV-{data.order.hex[:10]}",
            "a": CAPTURED,
            "c": CURRENCY,
        },
    )

    connection.execute(
        sa.text(
            f"INSERT INTO {SCHEMA}.payment_reference_registry "
            "(organization_id, provider_code, "
            " provider_payment_id, state, owner_attempt_id) "
            "VALUES (:o, :p, :ref, 'claimed', :t)"
        ),
        {
            "o": data.org,
            "p": PROVIDER_CODE,
            "ref": data.payment_reference,
            "t": data.attempt,
        },
    )

    # `reserved` is the amount already held against this attempt,
    # exactly as `request_refund`'s phase-one reservation would
    # have left it before the refund it describes ever became
    # pending. A failed settlement must give this back.
    connection.execute(
        sa.text(
            f"INSERT INTO {ATTEMPTS} "
            "(id, organization_id, order_id, attempt_number, "
            " amount_minor_units, currency, provider_code, "
            " provider_payment_id, status, refunded_minor_units) "
            "VALUES (:i, :o, :d, 1, :a, :c, :p, :ref, "
            " 'succeeded', :reserved)"
        ),
        {
            "i": data.attempt,
            "o": data.org,
            "d": data.order,
            "a": CAPTURED,
            "c": CURRENCY,
            "p": PROVIDER_CODE,
            "ref": data.payment_reference,
            "reserved": reserved,
        },
    )

    values = data.refund_values()

    if not with_reference:
        # provider_refund_id is write-once by trigger (the model's
        # own immutability guarantee), so "no reference yet" must
        # be seeded at INSERT, never reached by a later UPDATE.
        values["ref"] = None

    connection.execute(sa.text(INSERT_REFUND), values)


def _cleanup(connection, data: Fixture):
    connection.execute(
        sa.text(
            f"DELETE FROM {AUDIT} WHERE organization_id = :org"
        ),
        {"org": data.org},
    )
    connection.execute(
        sa.text(
            "DELETE FROM payflow.provider_event_inbox "
            "WHERE organization_id = :org"
        ),
        {"org": data.org},
    )
    connection.execute(
        sa.text(f"DELETE FROM {REFUNDS} WHERE organization_id = :org"),
        {"org": data.org},
    )
    # Before ATTEMPTS: payment_reference_registry's FK to
    # payment_attempts is ON DELETE RESTRICT, so the referencing
    # row must go first.
    connection.execute(
        sa.text(
            f"DELETE FROM {SCHEMA}.payment_reference_registry "
            "WHERE organization_id = :org"
        ),
        {"org": data.org},
    )
    connection.execute(
        sa.text(f"DELETE FROM {ATTEMPTS} WHERE organization_id = :org"),
        {"org": data.org},
    )
    connection.execute(
        sa.text(
            f"DELETE FROM {SCHEMA}.payment_orders "
            "WHERE organization_id = :org"
        ),
        {"org": data.org},
    )
    connection.execute(
        sa.text(
            f"DELETE FROM {SCHEMA}.organizations WHERE id = :org"
        ),
        {"org": data.org},
    )


@pytest.fixture
def seeded(owner_engine):
    """One tenant, one captured payment, one pending refund.

    Committed (not merely rolled back) because the test exercises
    a *second*, runtime-role session, which cannot see another
    session's uncommitted writes.
    """

    data = Fixture()

    with owner_engine.begin() as connection:
        _seed(connection, data)

    yield data

    with owner_engine.begin() as connection:
        _cleanup(connection, data)


# ---------------------------------------------------------------
# Seeding verified refund webhook events
# ---------------------------------------------------------------


def sign_refund_event(
    organization_id,
    *,
    event_type,
    provider_object_id,
    event_id,
    occurred_at=NOW - 5,
    timestamp=NOW,
):
    payload = {
        "event_id": event_id,
        "organization_id": str(organization_id),
        "provider_code": PROVIDER_CODE,
        "event_type": event_type,
        "provider_object_id": provider_object_id,
        "occurred_at": occurred_at,
    }

    body = json.dumps(
        payload, sort_keys=True, separators=(",", ":")
    ).encode()

    signed = b"v1." + str(timestamp).encode() + b"." + body

    signature = "v1=" + hmac.new(
        SECRET, signed, hashlib.sha256
    ).hexdigest()

    return {
        "expected_organization_id": organization_id,
        "signing_secret": SECRET,
        "timestamp": str(timestamp),
        "signature": signature,
        "raw_body": body,
        "now": NOW,
    }


def _deliver(owner_engine, data, *, event_type, event_id):
    """Insert one verified refund event, committed."""

    session = Session(bind=owner_engine, expire_on_commit=False)

    try:
        webhook_inbox.receive_sandbox_webhook(
            session,
            **sign_refund_event(
                data.org,
                event_type=event_type,
                provider_object_id=data.refund_reference,
                event_id=event_id,
            ),
        )
        session.commit()
    finally:
        session.close()


def _audit_count(connection, org, event_type):
    return connection.execute(
        sa.text(
            f"SELECT count(*) FROM {AUDIT} "
            "WHERE organization_id = :org AND event_type = :et"
        ),
        {"org": org, "et": event_type},
    ).scalar_one()


def _refund_row(connection, data):
    return connection.execute(
        sa.text(
            f"SELECT status, completed_at, failure_code "
            f"FROM {REFUNDS} WHERE id = :id"
        ),
        {"id": data.refund_id},
    ).mappings().one()


def _reserved(connection, data):
    return connection.execute(
        sa.text(
            f"SELECT refunded_minor_units FROM {ATTEMPTS} "
            "WHERE id = :id"
        ),
        {"id": data.attempt},
    ).scalar_one()


# ===============================================================
# A. Nothing to apply
# ===============================================================


def test_a_refund_with_no_events_is_unchanged(
    owner_engine, runtime_engine, seeded
):
    session = _runtime_session(runtime_engine)

    try:
        receipt = refund_event_processing.synchronize_refund(
            session,
            organization_id=seeded.org,
            refund_id=seeded.refund_id,
        )
        session.commit()
    finally:
        session.close()

    assert receipt.events == ()
    assert receipt.status == "pending"
    assert receipt.provider_refund_id == seeded.refund_reference
    assert not receipt.changed


def test_a_refund_with_no_reference_yet_is_unchanged(
    owner_engine, runtime_engine
):
    data = Fixture()

    with owner_engine.begin() as connection:
        _seed(connection, data, with_reference=False)

    try:
        session = _runtime_session(runtime_engine)

        try:
            receipt = refund_event_processing.synchronize_refund(
                session,
                organization_id=data.org,
                refund_id=data.refund_id,
            )
            session.commit()
        finally:
            session.close()

        assert receipt.events == ()
        assert receipt.provider_refund_id is None
    finally:
        with owner_engine.begin() as connection:
            _cleanup(connection, data)


def test_an_unknown_refund_is_refused(runtime_engine, seeded):
    session = _runtime_session(runtime_engine)

    try:
        with pytest.raises(
            refund_event_processing.RefundEventNotFound
        ):
            refund_event_processing.synchronize_refund(
                session,
                organization_id=seeded.org,
                refund_id=uuid.uuid4(),
            )
    finally:
        session.rollback()
        session.close()


def test_a_refund_id_from_another_tenant_is_refused(
    owner_engine, runtime_engine, seeded
):
    """Proves the lookup is tenant-qualified, not just the write."""

    session = _runtime_session(runtime_engine)

    try:
        with pytest.raises(
            refund_event_processing.RefundEventNotFound
        ):
            refund_event_processing.synchronize_refund(
                session,
                organization_id=uuid.uuid4(),
                refund_id=seeded.refund_id,
            )
    finally:
        session.rollback()
        session.close()


# ===============================================================
# B. Applying a verified event
# ===============================================================


def test_a_succeeded_event_settles_the_refund(
    owner_engine, runtime_engine, seeded
):
    _deliver(
        owner_engine,
        seeded,
        event_type="refund.succeeded",
        event_id="evt_succeed_1",
    )

    session = _runtime_session(runtime_engine)

    try:
        receipt = refund_event_processing.synchronize_refund(
            session,
            organization_id=seeded.org,
            refund_id=seeded.refund_id,
        )
        session.commit()
    finally:
        session.close()

    assert receipt.changed
    assert receipt.status == "succeeded"
    assert len(receipt.events) == 1
    assert receipt.events[0].disposition == (
        refund_event_processing.EventDisposition.APPLIED
    )

    with owner_engine.begin() as connection:
        row = _refund_row(connection, seeded)
        assert row["status"] == "succeeded"
        assert row["completed_at"] is not None

        # Success never releases a reservation -- only a failed
        # settlement does.
        assert _reserved(connection, seeded) == REFUND_AMOUNT

        assert (
            _audit_count(
                connection, seeded.org, "refund.succeeded"
            )
            == 1
        )
        assert (
            _audit_count(
                connection,
                seeded.org,
                "provider_webhook.processed",
            )
            == 1
        )


def test_a_failed_event_settles_and_releases_the_balance(
    owner_engine, runtime_engine
):
    data = Fixture()

    with owner_engine.begin() as connection:
        _seed(connection, data, reserved=REFUND_AMOUNT)

    try:
        _deliver(
            owner_engine,
            data,
            event_type="refund.failed",
            event_id="evt_fail_1",
        )

        session = _runtime_session(runtime_engine)

        try:
            receipt = refund_event_processing.synchronize_refund(
                session,
                organization_id=data.org,
                refund_id=data.refund_id,
            )
            session.commit()
        finally:
            session.close()

        assert receipt.status == "failed"

        with owner_engine.begin() as connection:
            row = _refund_row(connection, data)
            assert row["status"] == "failed"
            assert row["failure_code"] == "provider_declined"

            # The reservation this refund held is given back.
            assert _reserved(connection, data) == 0

            assert (
                _audit_count(
                    connection, data.org, "refund.failed"
                )
                == 1
            )
    finally:
        with owner_engine.begin() as connection:
            _cleanup(connection, data)


# ===============================================================
# C. Replay is idempotent, contradiction is refused
# ===============================================================


def test_a_pending_event_on_an_already_pending_refund_is_a_duplicate(
    owner_engine, runtime_engine, seeded
):
    _deliver(
        owner_engine,
        seeded,
        event_type="refund.pending",
        event_id="evt_pending_1",
    )

    session = _runtime_session(runtime_engine)

    try:
        receipt = refund_event_processing.synchronize_refund(
            session,
            organization_id=seeded.org,
            refund_id=seeded.refund_id,
        )
        session.commit()
    finally:
        session.close()

    assert receipt.status == "pending"
    assert receipt.events[0].disposition == (
        refund_event_processing.EventDisposition.DUPLICATE
    )

    with owner_engine.begin() as connection:
        assert (
            _audit_count(
                connection,
                seeded.org,
                "provider_webhook.processed",
            )
            == 0
        )


def test_synchronizing_twice_does_not_double_apply(
    owner_engine, runtime_engine, seeded
):
    _deliver(
        owner_engine,
        seeded,
        event_type="refund.succeeded",
        event_id="evt_twice_1",
    )

    for _ in range(2):
        session = _runtime_session(runtime_engine)

        try:
            refund_event_processing.synchronize_refund(
                session,
                organization_id=seeded.org,
                refund_id=seeded.refund_id,
            )
            session.commit()
        finally:
            session.close()

    with owner_engine.begin() as connection:
        assert (
            _audit_count(
                connection, seeded.org, "refund.succeeded"
            )
            == 1
        )
        assert (
            _audit_count(
                connection,
                seeded.org,
                "provider_webhook.processed",
            )
            == 1
        )


def test_a_contradictory_event_is_refused_and_nothing_changes(
    owner_engine, runtime_engine, seeded
):
    _deliver(
        owner_engine,
        seeded,
        event_type="refund.succeeded",
        event_id="evt_first_1",
    )

    session = _runtime_session(runtime_engine)

    try:
        refund_event_processing.synchronize_refund(
            session,
            organization_id=seeded.org,
            refund_id=seeded.refund_id,
        )
        session.commit()
    finally:
        session.close()

    # A second, different delivery contradicts the first.
    _deliver(
        owner_engine,
        seeded,
        event_type="refund.failed",
        event_id="evt_second_1",
    )

    session = _runtime_session(runtime_engine)

    try:
        with pytest.raises(
            refund_event_processing.ProcessingConflict
        ):
            refund_event_processing.synchronize_refund(
                session,
                organization_id=seeded.org,
                refund_id=seeded.refund_id,
            )
    finally:
        session.rollback()
        session.close()

    with owner_engine.begin() as connection:
        row = _refund_row(connection, seeded)
        # Still succeeded: the refused event never moved it.
        assert row["status"] == "succeeded"

        assert (
            _audit_count(
                connection, seeded.org, "refund.failed"
            )
            == 0
        )
        assert (
            _audit_count(
                connection, seeded.org, "refund.succeeded"
            )
            == 1
        )


# ===============================================================
# D. Multi-instance safety
# ===============================================================


def test_two_concurrent_deliveries_settle_exactly_once(
    owner_engine, runtime_engine, seeded
):
    _deliver(
        owner_engine,
        seeded,
        event_type="refund.succeeded",
        event_id="evt_concurrent_1",
    )

    barrier = threading.Barrier(2)
    results = []
    errors = []

    def attempt():
        session = _runtime_session(runtime_engine)

        try:
            barrier.wait(timeout=5)

            receipt = refund_event_processing.synchronize_refund(
                session,
                organization_id=seeded.org,
                refund_id=seeded.refund_id,
            )
            session.commit()
            results.append(receipt.events[0].disposition)
        except Exception as error:  # noqa: BLE001
            session.rollback()
            errors.append(error)
        finally:
            session.close()

    threads = [
        threading.Thread(target=attempt) for _ in range(2)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=10)

    assert not errors, errors
    assert len(results) == 2

    applied = [
        item
        for item in results
        if item == refund_event_processing.EventDisposition.APPLIED
    ]
    duplicate = [
        item
        for item in results
        if item
        == refund_event_processing.EventDisposition.DUPLICATE
    ]

    # Exactly one writer applied it; the other, serialized behind
    # the advisory lock, found it already settled.
    assert len(applied) == 1, results
    assert len(duplicate) == 1, results

    with owner_engine.begin() as connection:
        assert (
            _audit_count(
                connection, seeded.org, "refund.succeeded"
            )
            == 1
        )
        assert (
            _audit_count(
                connection,
                seeded.org,
                "provider_webhook.processed",
            )
            == 1
        )
