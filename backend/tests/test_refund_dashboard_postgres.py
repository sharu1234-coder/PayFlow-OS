"""The merchant dashboard's refund workflow, against real PostgreSQL.

Phase 7G.22, closing gap G32. Explicit opt-in only, against the
independently attested disposable lab -- the same convention
``test_checkout_flow_postgres.py`` uses, and this file borrows
its fixture shape rather than inventing a second one.

What this file proves, and what it deliberately leaves to
existing suites
================================================================

This file proves the **dashboard's own wiring**: that the order
page shows the real refundable balance and the real refund
history, that submitting the form calls the same service the
merchant API calls, that a refusal renders a plain explanation
rather than losing the order, that a role without
``refunds.request`` cannot reach it, that a double-click replays
rather than duplicating, and that cross-tenant isolation holds
for the one route that takes an attempt identifier.

It does **not** re-prove the refund policy itself (amount floors,
the refund-count limit, the forward-only state machine), the
reservation and idempotency mechanics, or the event-replay
semantics of ``synchronize_refund`` -- ``test_refund_policy.py``,
``test_refunds_postgres.py`` and
``test_refund_event_processing_postgres.py`` already do, directly
against the service, with far more scenarios than a browser-shaped
test could add without duplicating them. The synchronize test here
is correspondingly narrow: it proves the route calls the service
and renders the result, against a refund that stays pending
because nothing has been delivered for it -- not that event
replay itself works.
"""

import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from app.api import checkout as checkout_api
from app.api import dashboard as dashboard_api
from app.api.dependencies import get_db
from app.core.config import get_settings
from app.core.security import hash_secure_token
from app.payments import provider_resolution
from app.services import (
    checkout_sessions,
    payment_attempt_idempotency,
    payment_attempts,
    payment_initiation,
    payment_transitions,
    provider_event_processing,
    refund_event_processing,
    refund_throttle,
    refunds as refunds_service,
    surface_throttle,
)
from app.services.session_csrf import csrf_token_for_session
from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_REFUND_DASHBOARD_TEST_DB"

SCHEMA = "payflow"

PROVIDER_CODE = "sandbox_sim"

AMOUNT = 249900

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
# Settings
# ---------------------------------------------------------------


class _Shim:
    def __init__(self, real, **overrides):
        self._real = real
        self._overrides = overrides

    def __getattr__(self, name):
        if name in self._overrides:
            return self._overrides[name]

        return getattr(self._real, name)


_SETTINGS_MODULES = (
    checkout_api,
    dashboard_api,
    checkout_sessions,
    payment_initiation,
    payment_attempts,
    payment_attempt_idempotency,
    payment_transitions,
    provider_event_processing,
    provider_resolution,
    refunds_service,
    refund_event_processing,
    refund_throttle,
    surface_throttle,
)


@pytest.fixture(scope="module", autouse=True)
def refund_dashboard_settings():
    shim = _Shim(
        get_settings(),
        sandbox_payment_attempts_enabled=True,
        sandbox_refunds_enabled=True,
        payment_transitions_enabled=True,
        # Generous, not disabled: Phase 7G.24's dashboard throttle
        # is exercised on its own terms below, with its own tight
        # override local to that one test. Every other test in
        # this module must not brush against the real default
        # ceiling (20/10 per minute) just because several of them
        # share one tenant's owner session.
        dashboard_refund_org_rate_ceiling=10_000,
        dashboard_refund_actor_rate_ceiling=10_000,
        # Phase 7G.25. `order_view` (and every other dashboard
        # read `_paid_order` touches) now also calls
        # `enforce_session_read_limits`. New this phase and
        # nothing here deliberately fills it, so it is raised
        # generously for the same reason as the pair above.
        session_read_org_rate_ceiling=10_000,
        session_read_actor_rate_ceiling=10_000,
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


@pytest.fixture(autouse=True)
def fresh_simulator():
    provider_resolution.reset_provider_registry()

    yield

    provider_resolution.reset_provider_registry()


# ---------------------------------------------------------------
# Engines
# ---------------------------------------------------------------


@pytest.fixture(scope="module")
def runtime_engine():
    engine = create_engine(
        lab.role_url(lab.RUNTIME_ROLE),
        poolclass=NullPool,
        connect_args={"connect_timeout": 10},
    )

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection,
                expected_role=lab.RUNTIME_ROLE,
            )

        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def migrator_engine():
    engine = create_engine(
        lab.role_url(lab.MIGRATOR_ROLE),
        poolclass=NullPool,
        connect_args={"connect_timeout": 10},
    )

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection,
                expected_role=lab.MIGRATOR_ROLE,
            )

        yield engine
    finally:
        engine.dispose()


# ---------------------------------------------------------------
# Committed fixtures
# ---------------------------------------------------------------


#: name -> refund_scenario. Every tenant pays successfully; only
#: the refund outcome differs, which is the one axis these tests
#: need to vary. "stuck" never resolves, which is what the
#: synchronize test needs: a refund that stays pending with
#: nothing delivered for it. "ambiguous" never even reaches the
#: provider, which is what the "check again" test needs: a
#: reservation that reaches `requires_reconciliation` and has no
#: ledger row to show for it at all.
TENANTS = {
    "shop": "success",
    "other": "success",
    "stuck": "pending",
    "ambiguous": "unavailable_before_accept",
}


def _insert_tenant(connection, *, name, refund_scenario):
    organization_id = uuid.uuid4()
    owner_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    owner_token = uuid.uuid4().hex + uuid.uuid4().hex
    viewer_token = uuid.uuid4().hex + uuid.uuid4().hex

    now = datetime.now(timezone.utc)

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.organizations "
            "(id, name, slug, status, created_at) VALUES "
            "(:id, :name, :slug, 'active', :now)"
        ),
        {
            "id": organization_id,
            "name": f"refund-dash-{name}",
            "slug": f"refund-dash-{name}-{organization_id.hex[:8]}",
            "now": now,
        },
    )

    for identifier, role, token in (
        (owner_id, "owner", owner_token),
        (viewer_id, "viewer", viewer_token),
    ):
        connection.execute(
            text(
                f"INSERT INTO {SCHEMA}.users "
                "(id, email, password_hash, is_active, "
                "email_verified_at, created_at) VALUES "
                "(:id, :email, :hash, true, :now, :now)"
            ),
            {
                "id": identifier,
                "email": f"{identifier.hex[:12]}@refund-dash.test",
                "hash": "x" * 60,
                "now": now,
            },
        )

        connection.execute(
            text(
                f"INSERT INTO {SCHEMA}.organization_memberships "
                "(id, organization_id, user_id, role, status, "
                "created_at) VALUES "
                "(:id, :org, :user, :role, 'active', :now)"
            ),
            {
                "id": uuid.uuid4(),
                "org": organization_id,
                "user": identifier,
                "role": role,
                "now": now,
            },
        )

        connection.execute(
            text(
                f"INSERT INTO {SCHEMA}.user_sessions "
                "(id, user_id, token_hash, expires_at, "
                "created_at) VALUES "
                "(:id, :user, :digest, :expires, :now)"
            ),
            {
                "id": uuid.uuid4(),
                "user": identifier,
                "digest": hash_secure_token(token),
                "expires": now + timedelta(hours=4),
                "now": now,
            },
        )

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.merchant_profiles "
            "(id, organization_id, business_name, "
            "onboarding_status, created_at) VALUES "
            "(:id, :org, :name, 'approved', :now)"
        ),
        {
            "id": uuid.uuid4(),
            "org": organization_id,
            "name": f"Refund Dashboard Test {name}",
            "now": now,
        },
    )

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.provider_accounts "
            "(organization_id, provider_code, "
            "provider_account_ref, environment, status, "
            "payment_scenario, refund_scenario, created_at) "
            "VALUES (:org, :code, :ref, 'sandbox', 'active', "
            "'success', :refund_scenario, :now)"
        ),
        {
            "org": organization_id,
            "code": PROVIDER_CODE,
            "ref": f"acct_{name}",
            "refund_scenario": refund_scenario,
            "now": now,
        },
    )

    return SimpleNamespace(
        name=name,
        organization_id=organization_id,
        owner_id=owner_id,
        owner_token=owner_token,
        viewer_id=viewer_id,
        viewer_token=viewer_token,
    )


_CLEANUP = (
    ("payment_audit_events", "organization_id"),
    ("checkout_sessions", "organization_id"),
    ("payment_refunds", "organization_id"),
    ("payment_idempotency_records", "organization_id"),
    ("payment_attempt_transitions", "organization_id"),
    ("provider_event_inbox", "organization_id"),
    ("payment_attempt_idempotency_records", "organization_id"),
    ("payment_reference_registry", "organization_id"),
    ("payment_attempts", "organization_id"),
    ("payment_orders", "organization_id"),
    ("provider_accounts", "organization_id"),
    ("merchant_profiles", "organization_id"),
    ("organization_memberships", "organization_id"),
    ("user_sessions", None),
    ("users", None),
    ("organizations", "id"),
)


@pytest.fixture(scope="module")
def tenants(migrator_engine):
    created = {}

    with migrator_engine.begin() as connection:
        for name, refund_scenario in TENANTS.items():
            created[name] = _insert_tenant(
                connection,
                name=name,
                refund_scenario=refund_scenario,
            )

    try:
        yield created
    finally:
        organizations = [
            tenant.organization_id for tenant in created.values()
        ]

        users = [
            identifier
            for tenant in created.values()
            for identifier in (tenant.owner_id, tenant.viewer_id)
        ]

        with migrator_engine.begin() as connection:
            for table, column in _CLEANUP:
                if column is None:
                    connection.execute(
                        text(
                            f"DELETE FROM {SCHEMA}.{table} "
                            "WHERE user_id = ANY(:ids)"
                            if table == "user_sessions"
                            else f"DELETE FROM {SCHEMA}.{table} "
                            "WHERE id = ANY(:ids)"
                        ),
                        {"ids": users},
                    )
                else:
                    connection.execute(
                        text(
                            f"DELETE FROM {SCHEMA}.{table} "
                            f"WHERE {column} = ANY(:ids)"
                        ),
                        {"ids": organizations},
                    )


@pytest.fixture(autouse=True)
def clean_payments(migrator_engine, tenants):
    """Each test starts every tenant from zero orders and refunds."""

    yield

    organizations = [
        tenant.organization_id for tenant in tenants.values()
    ]

    with migrator_engine.begin() as connection:
        for table, column in (
            ("payment_audit_events", "organization_id"),
            ("checkout_sessions", "organization_id"),
            ("payment_refunds", "organization_id"),
            ("payment_attempt_transitions", "organization_id"),
            ("payment_attempt_idempotency_records", "organization_id"),
            ("payment_reference_registry", "organization_id"),
            ("payment_attempts", "organization_id"),
            ("payment_idempotency_records", "organization_id"),
            ("payment_orders", "organization_id"),
        ):
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.{table} "
                    f"WHERE {column} = ANY(:ids)"
                ),
                {"ids": organizations},
            )


# ---------------------------------------------------------------
# The application
# ---------------------------------------------------------------


@pytest.fixture(scope="module")
def merchant_client(runtime_engine):
    factory = sessionmaker(
        bind=runtime_engine,
        expire_on_commit=False,
    )

    application = FastAPI()
    application.include_router(checkout_api.router)
    application.include_router(dashboard_api.router)

    def session_override():
        session = factory()

        try:
            yield session
        finally:
            session.close()

    application.dependency_overrides[get_db] = session_override

    with TestClient(application) as client:
        yield client


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------


def _base(tenant):
    return f"/dashboard/{tenant.organization_id}"


def _session_headers(tenant, *, viewer=False):
    token = tenant.viewer_token if viewer else tenant.owner_token

    return {"Cookie": f"payflow_session={token}"}


def _form_headers(tenant, *, viewer=False):
    headers = _session_headers(tenant, viewer=viewer)
    headers["Content-Type"] = (
        "application/x-www-form-urlencoded"
    )

    return headers


def _form_csrf(tenant, *, viewer=False):
    token = tenant.viewer_token if viewer else tenant.owner_token

    return csrf_token_for_session(token)


def _create_order(client, tenant, *, amount=AMOUNT):
    reference = f"INV-{uuid.uuid4().hex[:10]}"

    response = client.post(
        f"{_base(tenant)}/payments",
        headers=_form_headers(tenant),
        content=(
            f"csrf_token={_form_csrf(tenant)}"
            f"&merchant_order_reference={reference}"
            f"&amount_minor_units={amount}"
            f"&currency={CURRENCY}"
        ),
        follow_redirects=False,
    )

    assert response.status_code == 303, response.text

    order_id = response.headers["location"].rsplit("/", 1)[-1]

    return uuid.UUID(order_id)


def _create_checkout(client, tenant, order_id):
    response = client.post(
        f"{_base(tenant)}/payments/{order_id}/checkouts",
        headers=_form_headers(tenant),
        content=(
            f"csrf_token={_form_csrf(tenant)}"
            "&lifetime_minutes=30"
        ),
    )

    assert response.status_code == 200, response.text

    match = re.search(
        r'class="reveal__secret">([^<]+)</p>',
        response.text,
    )

    assert match is not None, response.text

    return match.group(1).strip().rsplit("/", 1)[-1]


def _pay(client, token):
    page = client.get(f"/checkout/{token}")

    match = re.search(
        r'name="csrf_token" value="([0-9a-f]{64})"',
        page.text,
    )

    assert match is not None, page.text

    response = client.post(
        f"/checkout/{token}/pay",
        headers={
            "Content-Type": (
                "application/x-www-form-urlencoded"
            )
        },
        content=f"csrf_token={match.group(1)}",
    )

    assert response.status_code == 200, response.text

    return response


def _paid_order(client, tenant, *, amount=AMOUNT):
    """Create, link and pay one order. Returns (order_id, body)."""

    order_id = _create_order(client, tenant, amount=amount)
    token = _create_checkout(client, tenant, order_id)
    _pay(client, token)

    order_page = client.get(
        f"{_base(tenant)}/payments/{order_id}",
        headers=_session_headers(tenant),
    )

    assert order_page.status_code == 200, order_page.text

    return order_id, order_page.text


def _attempt_id(body):
    match = re.search(
        r'refund-amount-([0-9a-f-]{36})"',
        body,
    )

    assert match is not None, body

    return match.group(1)


def _refund_nonce(body, attempt_id):
    pattern = (
        r'action="[^"]*/attempts/'
        + re.escape(attempt_id)
        + r'/refunds">.*?name="refund_nonce" value="([0-9a-f]{32})"'
    )

    match = re.search(pattern, body, re.DOTALL)

    assert match is not None, body

    return match.group(1)


def _refund(
    client,
    tenant,
    order_id,
    attempt_id,
    *,
    amount,
    reason="requested_by_customer",
    nonce=None,
    csrf=None,
    currency=CURRENCY,
    viewer=False,
    follow_redirects=False,
):
    body = (
        f"csrf_token={csrf if csrf is not None else _form_csrf(tenant, viewer=viewer)}"
        f"&amount_minor_units={amount}"
        f"&currency={currency}"
        f"&reason={reason}"
        f"&refund_nonce={nonce or uuid.uuid4().hex}"
    )

    return client.post(
        f"{_base(tenant)}/payments/{order_id}"
        f"/attempts/{attempt_id}/refunds",
        headers=_form_headers(tenant, viewer=viewer),
        content=body,
        follow_redirects=follow_redirects,
    )


def _refund_rows(migrator_engine, organization_id):
    with migrator_engine.begin() as connection:
        return connection.execute(
            text(
                "SELECT id, status, amount_minor_units, "
                "idempotency_key "
                f"FROM {SCHEMA}.payment_refunds "
                "WHERE organization_id = :org"
            ),
            {"org": organization_id},
        ).all()


def _pending_reconciliation_count(migrator_engine, attempt_id):
    with migrator_engine.begin() as connection:
        return connection.execute(
            text(
                "SELECT pending_reconciliation_count "
                f"FROM {SCHEMA}.payment_attempts "
                "WHERE id = :id"
            ),
            {"id": attempt_id},
        ).scalar_one()


def _retry_key(body, attempt_id):
    """The exact idempotency key a "check again" form carries.

    Phase 7G.23. Scoped to the one matching attempt's form the
    same way ``_refund_nonce`` is, and DOTALL for the same reason:
    the key field follows the form tag by several lines.
    """

    pattern = (
        r'action="[^"]*/attempts/'
        + re.escape(attempt_id)
        + r'/refunds">.*?name="idempotency_key" '
        r'value="([A-Za-z0-9_-]{10,128})"'
    )

    match = re.search(pattern, body, re.DOTALL)

    assert match is not None, body

    return match.group(1)


def _check_again(
    client,
    tenant,
    order_id,
    attempt_id,
    *,
    idempotency_key,
    amount,
    currency=CURRENCY,
    reason="requested_by_customer",
    csrf=None,
    follow_redirects=False,
):
    """Resubmit a "check again" form: the same key, not a nonce."""

    body = (
        f"csrf_token={csrf if csrf is not None else _form_csrf(tenant)}"
        f"&amount_minor_units={amount}"
        f"&currency={currency}"
        f"&reason={reason}"
        f"&idempotency_key={idempotency_key}"
    )

    return client.post(
        f"{_base(tenant)}/payments/{order_id}"
        f"/attempts/{attempt_id}/refunds",
        headers=_form_headers(tenant),
        content=body,
        follow_redirects=follow_redirects,
    )


# ===============================================================
# A. The refund appears, is refundable, and can be requested
# ===============================================================


def test_the_order_page_shows_the_refundable_balance(
    merchant_client, tenants,
):
    tenant = tenants["shop"]

    order_id, body = _paid_order(merchant_client, tenant)

    assert "Refund this payment" in body
    assert "Still refundable" in body
    # The whole captured amount, nothing refunded yet.
    assert "2,499.00" in body


def test_a_partial_refund_then_the_rest_fully_refunds_it(
    merchant_client, tenants, migrator_engine,
):
    tenant = tenants["shop"]

    order_id, body = _paid_order(merchant_client, tenant)
    attempt_id = _attempt_id(body)
    nonce = _refund_nonce(body, attempt_id)

    first = _refund(
        merchant_client,
        tenant,
        order_id,
        attempt_id,
        amount=100000,
        nonce=nonce,
    )

    assert first.status_code == 303, first.text

    after_first = merchant_client.get(
        f"{_base(tenant)}/payments/{order_id}",
        headers=_session_headers(tenant),
    ).text

    assert "Refunded" in after_first
    # 1,499.00 left of 2,499.00 after a 1,000.00 refund.
    assert "1,499.00" in after_first
    # Still refundable, so the form is still offered.
    assert "Refund this payment" in after_first

    second_attempt_id = _attempt_id(after_first)
    second_nonce = _refund_nonce(after_first, second_attempt_id)

    second = _refund(
        merchant_client,
        tenant,
        order_id,
        second_attempt_id,
        amount=149900,
        nonce=second_nonce,
    )

    assert second.status_code == 303, second.text

    after_second = merchant_client.get(
        f"{_base(tenant)}/payments/{order_id}",
        headers=_session_headers(tenant),
    ).text

    # Nothing left, so the form is gone -- not merely disabled.
    assert "Refund this payment" not in after_second
    # Two refund rows, each tagged "Refunded" -- not the
    # "Refunded or pending" statement label, which also contains
    # the word but never as the whole tag text.
    assert after_second.count(">Refunded</span>") == 2

    rows = _refund_rows(migrator_engine, tenant.organization_id)

    assert len(rows) == 2
    assert {row.status for row in rows} == {"succeeded"}
    assert sum(row.amount_minor_units for row in rows) == AMOUNT


def test_the_refunds_list_page_shows_it_across_orders(
    merchant_client, tenants,
):
    tenant = tenants["shop"]

    empty = merchant_client.get(
        f"{_base(tenant)}/refunds",
        headers=_session_headers(tenant),
    )

    assert empty.status_code == 200
    assert "No refunds yet" in empty.text

    order_id, body = _paid_order(merchant_client, tenant)
    attempt_id = _attempt_id(body)
    nonce = _refund_nonce(body, attempt_id)

    _refund(
        merchant_client,
        tenant,
        order_id,
        attempt_id,
        amount=50000,
        reason="duplicate",
        nonce=nonce,
    )

    listing = merchant_client.get(
        f"{_base(tenant)}/refunds",
        headers=_session_headers(tenant),
    )

    assert listing.status_code == 200
    assert "Refunded" in listing.text
    assert "Duplicate payment" in listing.text
    assert str(order_id) in listing.text


# ===============================================================
# B. Permission boundary
# ===============================================================


def test_a_viewer_is_offered_no_refund_form(
    merchant_client, tenants,
):
    tenant = tenants["shop"]

    order_id, _ = _paid_order(merchant_client, tenant)

    body = merchant_client.get(
        f"{_base(tenant)}/payments/{order_id}",
        headers=_session_headers(tenant, viewer=True),
    ).text

    assert "Refund this payment" not in body
    assert "needs the owner, admin or finance role" in body


def test_a_viewer_cannot_request_a_refund_by_posting_directly(
    merchant_client, tenants, migrator_engine,
):
    tenant = tenants["shop"]

    order_id, body = _paid_order(merchant_client, tenant)
    attempt_id = _attempt_id(body)

    # A viewer never sees the form (and so never sees its nonce),
    # but the route must refuse even a hand-crafted submission.
    response = _refund(
        merchant_client,
        tenant,
        order_id,
        attempt_id,
        amount=50000,
        viewer=True,
    )

    assert response.status_code == 422, response.text
    assert "cannot request refunds" in response.text

    assert _refund_rows(migrator_engine, tenant.organization_id) == []


# ===============================================================
# C. Idempotent resubmission
# ===============================================================


def test_resubmitting_the_same_rendering_replays_once(
    merchant_client, tenants, migrator_engine,
):
    tenant = tenants["shop"]

    order_id, body = _paid_order(merchant_client, tenant)
    attempt_id = _attempt_id(body)
    nonce = _refund_nonce(body, attempt_id)

    first = _refund(
        merchant_client, tenant, order_id, attempt_id,
        amount=75000, nonce=nonce,
    )
    second = _refund(
        merchant_client, tenant, order_id, attempt_id,
        amount=75000, nonce=nonce,
    )

    assert first.status_code == 303
    assert second.status_code == 303

    rows = _refund_rows(migrator_engine, tenant.organization_id)

    assert len(rows) == 1
    assert rows[0].amount_minor_units == 75000


# ===============================================================
# D. Refusals render, in place, in plain language
# ===============================================================


def test_an_amount_over_the_balance_is_refused_in_place(
    merchant_client, tenants, migrator_engine,
):
    tenant = tenants["shop"]

    order_id, body = _paid_order(merchant_client, tenant)
    attempt_id = _attempt_id(body)
    nonce = _refund_nonce(body, attempt_id)

    response = _refund(
        merchant_client,
        tenant,
        order_id,
        attempt_id,
        amount=AMOUNT + 1,
        nonce=nonce,
    )

    assert response.status_code == 422, response.text
    assert "more than is still refundable" in response.text
    # The order itself is still shown, not a bare error page.
    assert "Refund this payment" in response.text

    assert _refund_rows(migrator_engine, tenant.organization_id) == []


def test_a_csrf_mismatch_is_refused_in_place(
    merchant_client, tenants, migrator_engine,
):
    tenant = tenants["shop"]

    order_id, body = _paid_order(merchant_client, tenant)
    attempt_id = _attempt_id(body)

    response = _refund(
        merchant_client,
        tenant,
        order_id,
        attempt_id,
        amount=50000,
        csrf="not-the-real-token",
    )

    assert response.status_code == 422, response.text
    assert "form had expired" in response.text

    assert _refund_rows(migrator_engine, tenant.organization_id) == []


# ===============================================================
# E. Cross-tenant isolation
# ===============================================================


def test_one_tenant_cannot_refund_anothers_attempt(
    merchant_client, tenants, migrator_engine,
):
    shop = tenants["shop"]
    other = tenants["other"]

    _, shop_body = _paid_order(merchant_client, shop)
    foreign_attempt_id = _attempt_id(shop_body)

    # `other`'s own order, so the route has something real to
    # re-render -- the attempt id is the only thing foreign here.
    other_order_id, _ = _paid_order(merchant_client, other)

    response = _refund(
        merchant_client,
        other,
        other_order_id,
        foreign_attempt_id,
        amount=50000,
    )

    assert response.status_code == 422, response.text
    assert "cannot be refunded" in response.text

    assert _refund_rows(migrator_engine, shop.organization_id) == []
    assert _refund_rows(migrator_engine, other.organization_id) == []


# ===============================================================
# F. Synchronize: the route calls the service and renders
# ===============================================================


def test_synchronize_is_safe_with_nothing_to_apply(
    merchant_client, tenants, migrator_engine,
):
    tenant = tenants["stuck"]

    order_id, body = _paid_order(merchant_client, tenant)
    attempt_id = _attempt_id(body)
    nonce = _refund_nonce(body, attempt_id)

    requested = _refund(
        merchant_client, tenant, order_id, attempt_id,
        amount=50000, nonce=nonce,
    )

    assert requested.status_code == 303, requested.text

    after_request = merchant_client.get(
        f"{_base(tenant)}/payments/{order_id}",
        headers=_session_headers(tenant),
    ).text

    assert "Processing" in after_request

    match = re.search(
        r'refunds/([0-9a-f-]{36})/synchronize',
        after_request,
    )

    assert match is not None, after_request

    refund_id = match.group(1)

    response = merchant_client.post(
        f"{_base(tenant)}/payments/{order_id}"
        f"/refunds/{refund_id}/synchronize",
        headers=_form_headers(tenant),
        content=f"csrf_token={_form_csrf(tenant)}",
        follow_redirects=False,
    )

    assert response.status_code == 303, response.text

    after_sync = merchant_client.get(
        f"{_base(tenant)}/payments/{order_id}",
        headers=_session_headers(tenant),
    ).text

    # Still pending: nothing was ever delivered for it, and
    # synchronizing an empty inbox must not invent an outcome.
    assert "Processing" in after_sync

    rows = _refund_rows(migrator_engine, tenant.organization_id)

    assert len(rows) == 1
    assert rows[0].status == "pending"


# ===============================================================
# G. An unresolved refund: visible, and "check again" is safe
# ===============================================================


def test_an_unresolved_refund_is_visible_and_check_again_is_honest(
    merchant_client, tenants, migrator_engine,
):
    """Phase 7G.23, gap G31's remaining half, from the dashboard.

    "ambiguous" never reaches the provider at all, so the refund
    request comes back `RefundUnresolved`: no row in the refunds
    table, and the held amount is explained on the order page
    rather than left as an unaccounted gap between "refunded or
    pending" and the (empty) table beneath it. The page offers
    "check again" against that exact reservation; using it is
    honest about still not knowing, and -- the behaviour this test
    exists to pin -- never opens a second reservation for the same
    stuck request.
    """

    tenant = tenants["ambiguous"]

    order_id, body = _paid_order(merchant_client, tenant)
    attempt_id = _attempt_id(body)
    nonce = _refund_nonce(body, attempt_id)

    first = _refund(
        merchant_client, tenant, order_id, attempt_id,
        amount=50000, nonce=nonce,
    )

    assert first.status_code == 422, first.text
    assert "has not confirmed this refund yet" in first.text
    assert "Check again" in first.text

    retry_key = _retry_key(first.text, attempt_id)

    # Visible: the held amount is explained, not just a gap
    # between "refunded or pending" and an empty refunds table.
    assert "Awaiting the provider" in first.text
    assert "1 refund(s) not yet confirmed" in first.text

    assert (
        _pending_reconciliation_count(migrator_engine, attempt_id)
        == 1
    )
    assert _refund_rows(migrator_engine, tenant.organization_id) == []

    second = _check_again(
        merchant_client, tenant, order_id, attempt_id,
        idempotency_key=retry_key, amount=50000,
    )

    # Still unknown -- "ambiguous" never stores anything a later
    # look could find -- so the honest answer is the same one,
    # not a conflict and not an invented resolution.
    assert second.status_code == 422, second.text
    assert "has not confirmed this refund yet" in second.text

    # Checking again must not have opened a second reservation:
    # one stuck request, counted once, no further balance held.
    assert (
        _pending_reconciliation_count(migrator_engine, attempt_id)
        == 1
    )
    assert _refund_rows(migrator_engine, tenant.organization_id) == []

    captured = merchant_client.get(
        f"{_base(tenant)}/payments/{order_id}",
        headers=_session_headers(tenant),
    ).text

    # 500.00 of 2,499.00 is held by the stuck reservation, so a
    # fresh page load still shows the true remaining refundable
    # balance -- 1,999.00 -- alongside the explained backlog, not
    # a form that pretends nothing is outstanding.
    assert "Awaiting the provider" in captured
    assert "1,999.00" in captured


def test_a_mismatched_check_again_is_refused_not_resolved(
    merchant_client, tenants, migrator_engine,
):
    """A retry's safety rests on matching the stuck request exactly.

    Resubmitting the same key with a different amount must not be
    treated as a resolution of the original reservation -- it is
    refused, the same way a reused key with different values
    already is on the API.
    """

    tenant = tenants["ambiguous"]

    order_id, body = _paid_order(merchant_client, tenant)
    attempt_id = _attempt_id(body)
    nonce = _refund_nonce(body, attempt_id)

    first = _refund(
        merchant_client, tenant, order_id, attempt_id,
        amount=50000, nonce=nonce,
    )

    assert first.status_code == 422, first.text

    retry_key = _retry_key(first.text, attempt_id)

    mismatched = _check_again(
        merchant_client, tenant, order_id, attempt_id,
        idempotency_key=retry_key, amount=60000,
    )

    assert mismatched.status_code == 422, mismatched.text
    assert "already been used for a different request" in (
        mismatched.text
    )

    assert (
        _pending_reconciliation_count(migrator_engine, attempt_id)
        == 1
    )


# ---------------------------------------------------------------
# H. Phase 7G.24: the dashboard's refund-synchronize route is
#    throttled
# ---------------------------------------------------------------


def test_a_throttled_synchronize_answers_429_with_retry_after(
    merchant_client, tenants, migrator_engine, monkeypatch,
):
    """Gap G29's dashboard item, proved through the real route.

    Requesting a refund needs no new limiter: `request_refund`'s
    own internal throttle already covers it regardless of
    channel, which is why the other tests in this file, run under
    the real default ceiling the whole time, never hit it and
    this file has no equivalent test for refund creation.
    `synchronize_refund` is different -- it has no throttle of its
    own, and the dashboard calls it directly, bypassing the
    merchant API's own synchronize route (and that route's Phase
    7G.21 limiter) entirely.

    The module-wide shim raises this ceiling so every other test
    in this file never brushes against it. This test lowers it
    back down, locally, to prove the route is actually wired to
    the limiter rather than merely importing it.

    ``request_throttle_attempts`` is not part of this module's own
    per-test cleanup (only payment artefacts are), and this tenant
    is shared with every other refund test in the file -- so this
    test clears exactly the two buckets it is about to pin, for
    exactly this organization, before pinning them. Nothing else
    in this table is touched.
    """

    tenant = tenants["stuck"]

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.request_throttle_attempts "
                "WHERE organization_id = :org "
                "AND scope IN "
                "('dashboard_refund_org', 'dashboard_refund_actor')"
            ),
            {"org": tenant.organization_id},
        )

    order_id, body = _paid_order(merchant_client, tenant)
    attempt_id = _attempt_id(body)
    nonce = _refund_nonce(body, attempt_id)

    requested = _refund(
        merchant_client, tenant, order_id, attempt_id,
        amount=50000, nonce=nonce,
    )

    assert requested.status_code == 303, requested.text

    after_request = merchant_client.get(
        f"{_base(tenant)}/payments/{order_id}",
        headers=_session_headers(tenant),
    ).text

    match = re.search(
        r'refunds/([0-9a-f-]{36})/synchronize',
        after_request,
    )

    assert match is not None, after_request

    refund_id = match.group(1)

    def _synchronize():
        return merchant_client.post(
            f"{_base(tenant)}/payments/{order_id}"
            f"/refunds/{refund_id}/synchronize",
            headers=_form_headers(tenant),
            content=f"csrf_token={_form_csrf(tenant)}",
            follow_redirects=False,
        )

    tight = _Shim(
        get_settings(),
        sandbox_payment_attempts_enabled=True,
        sandbox_refunds_enabled=True,
        payment_transitions_enabled=True,
        dashboard_refund_org_rate_ceiling=1,
        dashboard_refund_actor_rate_ceiling=1,
    )

    monkeypatch.setattr(surface_throttle, "get_settings", lambda: tight)

    first = _synchronize()

    assert first.status_code == 303, first.text

    second = _synchronize()

    assert second.status_code == 429, second.text
    assert "Retry-After" in second.headers
    assert int(second.headers["Retry-After"]) >= 1
    assert "Too many refund requests" in second.text

    # Refused by the limiter before `synchronize_refund` ran: the
    # refund stayed exactly as the first call left it.
    rows = _refund_rows(migrator_engine, tenant.organization_id)

    assert len(rows) == 1
    assert rows[0].status == "pending"
