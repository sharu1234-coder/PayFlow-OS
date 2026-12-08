"""The refund HTTP API, over real ASGI, against real PostgreSQL.

Phase 7G.17A.

Phase 7G.17 shipped the refund ledger with 94 permanent tests and
verified the two HTTP routes only through a temporary harness that
lived in a session scratchpad. That harness is gone. This file is
the permanent replacement, and it is deliberately not a port of
it: it was rebuilt from the committed implementation and the
published contract in ``docs/MERCHANT_API_REFERENCE.md`` section 8.

**Why it goes through HTTP rather than calling the service.**
Phase 7G.16 shipped a checkout endpoint whose ``order_id`` sat on
a ``strict=True`` model, which makes pydantic demand a
``uuid.UUID`` instance -- something JSON cannot express. Every
unit test passed, because they all passed UUID objects directly.
No HTTP client could call it. A refund endpoint is where money
leaves, so the request has to arrive the way a merchant's really
does: as bytes, over a transport, through the real dependency
graph.

**Why real API keys rather than an overridden principal.**
Overriding the principal dependency would test the handler and
skip the thing most likely to be wrong -- authentication, scope
enforcement and tenant derivation. Every request here carries a
``Bearer`` key issued through the real dashboard form, so
``require_api_scope`` and ``authenticate_merchant_api_key`` run
on every call. OWASP API1:2023 asks for exactly this: "Write
tests to evaluate the vulnerability of the authorization
mechanism."

**Why the client is a context manager.** Starlette's TestClient
documentation states that the lifespan handler "will not be
triggered when the TestClient is instantiated" and that a context
manager is required. The lost harness did not use one, so it
exercised an application whose lifespan had never run.

**What this file found.** A free-text ``reason`` was validated
nowhere before the INSERT in phase three -- which happens after
the reservation commits and after the provider has been asked to
move money. One unrecognised string therefore reserved balance,
called the provider, wrote no ledger row, left the reservation at
``reserved`` where no reconciliation path would ever claim it, and
answered ``503 unavailable`` -- a code the published contract
defines as "refunds are switched off". See
``test_a_free_text_reason_is_refused_at_the_edge``.

Opt-in. Runs only when ``PAYFLOW_REFUND_HTTP_TEST_DB`` names the
same database the attested lab target declares. Nothing here
addresses port 5432; ``tests/_db_target_guard.py`` refuses it for
the whole session. No real provider is contacted: every call goes
to the in-process sandbox simulator, whose outcome is chosen by
``provider_accounts.refund_scenario``.
"""

import os
import re
import secrets
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from app.api import dashboard as dashboard_api
from app.api import merchant_api as merchant_api_module
from app.api import merchant_auth as merchant_auth_api
from app.api import merchant_credentials as credentials_api
from app.api import organizations as organizations_api
from app.api import payments as payments_api
from app.api.dependencies import get_db
from app.core.config import get_settings
from app.core.security import hash_secure_token
from app.credentials.api_key_policy import MerchantApiPrincipal
from app.payments import provider_resolution
from app.payments.refund_policy import REFUND_REASON_VALUES
from app.services import (
    merchant_api_authentication,
    merchant_api_credentials,
    payment_attempt_idempotency,
    payment_attempts,
    payment_initiation,
    payment_transitions,
)
from app.services import refunds as refunds_service
from app.services import refund_throttle as throttle_service
from app.services.payment_initiation import (
    initiate_provider_payment,
)
from app.services.session_csrf import csrf_token_for_session
from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_REFUND_HTTP_TEST_DB"

SCHEMA = "payflow"
PROVIDER_CODE = "sandbox_sim"

#: 2,49,900.00 in paise. Large enough that several partial
#: refunds leave a visible remainder, and far above the 100
#: minor unit floor.
CAPTURED = 24_990_000

CURRENCY = "INR"

API = "/api/v1/merchant"

#: A valid reason, used wherever the reason is not what is under
#: test. Taken from the policy vocabulary rather than written out,
#: so a vocabulary change cannot leave this file quietly asserting
#: against a value the ledger has dropped.
REASON = REFUND_REASON_VALUES[0]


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


_SETTINGS_MODULES = (
    credentials_api,
    dashboard_api,
    merchant_api_authentication,
    merchant_api_credentials,
    merchant_api_module,
    merchant_auth_api,
    organizations_api,
    payment_attempt_idempotency,
    payment_attempts,
    payment_initiation,
    payment_transitions,
    payments_api,
    provider_resolution,
    refunds_service,
)


@pytest.fixture(scope="module", autouse=True)
def refund_settings():
    shim = _Shim(
        get_settings(),
        sandbox_payment_attempts_enabled=True,
        payment_transitions_enabled=True,
        merchant_api_credentials_enabled=True,
        sandbox_refunds_enabled=True,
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
# Tenants
# ---------------------------------------------------------------

#: Every table that carries an organization_id and could hold a
#: row this file created. Ordered child-first so the deletes never
#: trip a foreign key.
_TENANT_TABLES = (
    "payment_refunds",
    "payment_audit_events",
    "payment_idempotency_records",
    "payment_attempt_transitions",
    "payment_attempt_idempotency_records",
    "checkout_sessions",
    "payment_reference_registry",
    "payment_attempts",
    "payment_orders",
    "provider_accounts",
)


def _insert_tenant(connection, *, name):
    organization_id = uuid.uuid4()
    owner_id = uuid.uuid4()
    owner_token = secrets.token_urlsafe(32)

    now = datetime.now(timezone.utc)

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.organizations "
            "(id, name, slug, status, created_at) VALUES "
            "(:id, :name, :slug, 'active', :now)"
        ),
        {
            "id": organization_id,
            "name": f"refund-http-{name}",
            "slug": f"rh-{name}-{organization_id.hex[:8]}",
            "now": now,
        },
    )

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.users "
            "(id, email, password_hash, is_active, "
            " email_verified_at, created_at) VALUES "
            "(:id, :email, :hash, true, :now, :now)"
        ),
        {
            "id": owner_id,
            "email": (
                f"owner-{organization_id.hex[:8]}@lab.invalid"
            ),
            # A generated value that is never a real credential
            # and is never printed.
            "hash": hash_secure_token(secrets.token_urlsafe(32)),
            "now": now,
        },
    )

    # Required, and not decoration: get_accessible_organization
    # INNER JOINs merchant_profiles, so a tenant without one is
    # invisible to every dashboard route and the key could never
    # be issued.
    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.merchant_profiles "
            "(organization_id, business_name, created_at) "
            "VALUES (:org, :business, :now)"
        ),
        {
            "org": organization_id,
            "business": f"Refund HTTP {name.title()}",
            "now": now,
        },
    )

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.organization_memberships "
            "(id, organization_id, user_id, role, status, "
            " created_at) VALUES "
            "(:id, :org, :user, 'owner', 'active', :now)"
        ),
        {
            "id": uuid.uuid4(),
            "org": organization_id,
            "user": owner_id,
            "now": now,
        },
    )

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.user_sessions "
            "(id, user_id, token_hash, expires_at, "
            " created_at) VALUES "
            "(:id, :user, :hash, :expires, :now)"
        ),
        {
            "id": uuid.uuid4(),
            "user": owner_id,
            "hash": hash_secure_token(owner_token),
            "expires": datetime(
                2099, 1, 1, tzinfo=timezone.utc
            ),
            "now": now,
        },
    )

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.provider_accounts "
            "(organization_id, provider_code, "
            " provider_account_ref, environment, status, "
            " payment_scenario, refund_scenario, created_at) "
            "VALUES (:org, :code, :ref, 'sandbox', 'active', "
            " 'success', 'success', :now)"
        ),
        {
            "org": organization_id,
            "code": PROVIDER_CODE,
            "ref": f"acct_{organization_id.hex[:10]}",
            "now": now,
        },
    )

    return SimpleNamespace(
        name=name,
        organization_id=organization_id,
        owner_id=owner_id,
        owner_token=owner_token,
    )


@pytest.fixture(scope="module")
def tenants(migrator_engine):
    """Two real tenants. The second exists to be refused."""

    created = {}

    with migrator_engine.begin() as connection:
        for name in ("primary", "other"):
            created[name] = _insert_tenant(
                connection, name=name
            )

    yield SimpleNamespace(**created)

    organizations = [
        tenant.organization_id for tenant in created.values()
    ]
    users = [tenant.owner_id for tenant in created.values()]

    with migrator_engine.begin() as connection:
        for table in _TENANT_TABLES:
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.{table} "
                    "WHERE organization_id = ANY(:ids)"
                ),
                {"ids": organizations},
            )

        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}."
                "merchant_api_credential_scopes "
                "WHERE credential_id IN (SELECT id FROM "
                f"{SCHEMA}.merchant_api_credentials "
                "WHERE organization_id = ANY(:ids))"
            ),
            {"ids": organizations},
        )

        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}."
                "merchant_api_credentials "
                "WHERE organization_id = ANY(:ids)"
            ),
            {"ids": organizations},
        )

        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.user_sessions "
                "WHERE user_id = ANY(:ids)"
            ),
            {"ids": users},
        )

        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}."
                "organization_memberships "
                "WHERE organization_id = ANY(:ids)"
            ),
            {"ids": organizations},
        )

        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.merchant_profiles "
                "WHERE organization_id = ANY(:ids)"
            ),
            {"ids": organizations},
        )

        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.organizations "
                "WHERE id = ANY(:ids)"
            ),
            {"ids": organizations},
        )

        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.users "
                "WHERE id = ANY(:ids)"
            ),
            {"ids": users},
        )


# ---------------------------------------------------------------
# The application
# ---------------------------------------------------------------


def _build_application(runtime_engine, *, dashboard=False):
    factory = sessionmaker(
        bind=runtime_engine,
        expire_on_commit=False,
    )

    application = FastAPI()

    if dashboard:
        application.include_router(dashboard_api.router)
        application.include_router(credentials_api.router)

    application.include_router(merchant_api_module.router)

    def session_override():
        session = factory()

        try:
            yield session
        finally:
            session.close()

    application.dependency_overrides[get_db] = session_override

    return application


@pytest.fixture(scope="module")
def client(runtime_engine):
    """The real routers, on the real runtime role.

    Only ``get_db`` is overridden, and only to bind the session to
    the attested lab rather than to process configuration.
    Authentication, scope checks and tenant derivation all run for
    real.
    """

    application = _build_application(
        runtime_engine, dashboard=True
    )

    # A context manager, so the lifespan handler runs. Starlette
    # documents that it is "not triggered when the TestClient is
    # instantiated".
    with TestClient(application) as test_client:
        yield test_client


@pytest.fixture(scope="module")
def lenient_client(runtime_engine):
    """The same application, returning 500 bodies instead of raising.

    ``raise_server_exceptions`` defaults to True, which is what
    the main client keeps: an unhandled exception fails the test
    loudly rather than arriving as a body an assertion might
    accept. Inspecting a 500 body requires False, so the
    information-disclosure tests use this one.
    """

    application = _build_application(runtime_engine)

    with TestClient(
        application, raise_server_exceptions=False
    ) as test_client:
        yield test_client


# ---------------------------------------------------------------
# Real API keys, issued through the real dashboard form
# ---------------------------------------------------------------


_SECRET_PATTERN = re.compile(
    r'class="reveal__secret">(pf_sk_[^<\s]+)</p>'
)


def _issue_key(client, tenant, *, scopes):
    """Issue one API key the way a merchant would, and read it.

    Returns the secret exactly once, as the dashboard reveals it
    exactly once.
    """

    body = (
        "csrf_token="
        f"{csrf_token_for_session(tenant.owner_token)}"
        "&label=refund-regression&lifetime_days=30"
    )

    for scope in scopes:
        body += f"&scopes={scope}"

    response = client.post(
        f"/dashboard/{tenant.organization_id}/api-keys",
        headers={
            "Cookie": f"payflow_session={tenant.owner_token}",
            "Content-Type": (
                "application/x-www-form-urlencoded"
            ),
        },
        content=body,
    )

    assert response.status_code == 200, response.text

    match = _SECRET_PATTERN.search(response.text)

    assert match is not None, (
        "The dashboard did not reveal a key secret"
    )

    return match.group(1)


@pytest.fixture(scope="module")
def keys(client, tenants):
    """Four real credentials, covering the authorization matrix."""

    return SimpleNamespace(
        # Everything a refund flow needs.
        full=_issue_key(
            client,
            tenants.primary,
            scopes=(
                "payments.create",
                "payments.read",
                "refunds.request",
            ),
        ),
        # Can read a refund, cannot request one.
        read_only=_issue_key(
            client,
            tenants.primary,
            scopes=("payments.read",),
        ),
        # Can request a refund, cannot read one back.
        write_only=_issue_key(
            client,
            tenants.primary,
            scopes=("refunds.request",),
        ),
        # A fully scoped key belonging to somebody else.
        other=_issue_key(
            client,
            tenants.other,
            scopes=(
                "payments.create",
                "payments.read",
                "refunds.request",
            ),
        ),
    )


def _auth(key):
    return {"Authorization": f"Bearer {key}"}


# ---------------------------------------------------------------
# A real payment, actually made by the simulator
# ---------------------------------------------------------------


def _set_refund_scenario(migrator_engine, tenant, scenario):
    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"UPDATE {SCHEMA}.provider_accounts "
                "SET refund_scenario = :scenario "
                "WHERE organization_id = :org"
            ),
            {
                "scenario": scenario,
                "org": tenant.organization_id,
            },
        )


@pytest.fixture
def make_payment(runtime_engine, migrator_engine, tenants):
    """Take a real payment, and hand back its identifier.

    The payment is driven through ``initiate_provider_payment``
    rather than seeded, because the sandbox adapter is an
    in-memory simulator: a payment it has no record of cannot be
    refunded, and seeding ``payment_attempts`` directly makes it
    refuse with ``INVALID_REQUEST`` -- correctly.

    The refund scenario is set *before* the registry is reset and
    the payment taken, because the registry caches one adapter per
    tenant and the adapter captures the scenario when it is built.
    """

    factory = sessionmaker(
        bind=runtime_engine,
        expire_on_commit=False,
    )

    created = []

    def take(*, tenant=None, scenario="success", amount=CAPTURED):
        tenant = tenant or tenants.primary

        _set_refund_scenario(migrator_engine, tenant, scenario)
        provider_resolution.reset_provider_registry()

        order_id = uuid.uuid4()

        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.payment_orders "
                    "(id, organization_id, "
                    " merchant_order_reference, "
                    " amount_minor_units, currency, status, "
                    " created_at) VALUES "
                    "(:id, :org, :ref, :amount, :currency, "
                    " 'open', :now)"
                ),
                {
                    "id": order_id,
                    "org": tenant.organization_id,
                    "ref": f"INV-{order_id.hex[:12]}",
                    "amount": amount,
                    "currency": CURRENCY,
                    "now": datetime.now(timezone.utc),
                },
            )

        principal = MerchantApiPrincipal(
            organization_id=tenant.organization_id,
            key_identifier="pf_sk_sbx_" + "0" * 16,
            environment="sandbox",
            granted_scopes=frozenset(
                {
                    "payments.create",
                    "payments.read",
                    "refunds.request",
                }
            ),
        )

        with factory() as session:
            initiate_provider_payment(
                session,
                principal=principal,
                organization_id=tenant.organization_id,
                order_id=order_id,
                idempotency_key=f"rh-init-{order_id.hex[:14]}",
            )

        with migrator_engine.connect() as connection:
            attempt_id = connection.execute(
                text(
                    "SELECT id FROM "
                    f"{SCHEMA}.payment_attempts "
                    "WHERE order_id = :order"
                ),
                {"order": order_id},
            ).scalar_one()

        created.append(order_id)

        return attempt_id

    yield take

    _cleanup_orders(migrator_engine, created)

    provider_resolution.reset_provider_registry()


def _cleanup_orders(migrator_engine, order_ids):
    """Remove every row an order produced, child-first."""

    if not order_ids:
        return

    with migrator_engine.begin() as connection:
        # Every table that holds an order_id, child-first.
        # payment_attempt_idempotency_records is the one that is
        # easy to forget: initiate_provider_payment writes a row
        # there, and it carries foreign keys to BOTH
        # payment_attempts and payment_orders, so leaving it
        # behind makes the attempt delete fail rather than the
        # order delete.
        for table in (
            "payment_refunds",
            "checkout_sessions",
            "payment_attempt_idempotency_records",
        ):
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.{table} "
                    "WHERE order_id = ANY(:ids)"
                ),
                {"ids": order_ids},
            )

        attempts = connection.execute(
            text(
                f"SELECT id FROM {SCHEMA}.payment_attempts "
                "WHERE order_id = ANY(:ids)"
            ),
            {"ids": order_ids},
        ).scalars().all()

        if attempts:
            connection.execute(
                text(
                    "DELETE FROM "
                    f"{SCHEMA}.payment_attempt_transitions "
                    "WHERE attempt_id = ANY(:ids)"
                ),
                {"ids": attempts},
            )

            # The registry's one-owner invariant is keyed on
            # owner_attempt_id, not attempt_id.
            connection.execute(
                text(
                    "DELETE FROM "
                    f"{SCHEMA}.payment_reference_registry "
                    "WHERE owner_attempt_id = ANY(:ids)"
                ),
                {"ids": attempts},
            )

        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.payment_attempts "
                "WHERE order_id = ANY(:ids)"
            ),
            {"ids": order_ids},
        )

        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.payment_orders "
                "WHERE id = ANY(:ids)"
            ),
            {"ids": order_ids},
        )


@pytest.fixture(autouse=True)
def clean_refund_state(migrator_engine, tenants):
    """Clear refunds and reservations between tests.

    A reservation surviving a test would make the next one answer
    ``refund_in_progress``, which is correct behaviour and a
    useless test failure.
    """

    yield

    organizations = [
        tenants.primary.organization_id,
        tenants.other.organization_id,
    ]

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.payment_refunds "
                "WHERE organization_id = ANY(:ids)"
            ),
            {"ids": organizations},
        )

        connection.execute(
            text(
                "DELETE FROM "
                f"{SCHEMA}.payment_idempotency_records "
                "WHERE organization_id = ANY(:ids) "
                "AND operation = 'create_refund'"
            ),
            {"ids": organizations},
        )

        connection.execute(
            text(
                f"UPDATE {SCHEMA}.payment_attempts "
                "SET refunded_minor_units = 0 "
                "WHERE organization_id = ANY(:ids)"
            ),
            {"ids": organizations},
        )

        # Phase 7G.18. Without this every test after the first
        # inherits the previous test's rate-limit buckets, and
        # the suite would fail in an order-dependent way that
        # looks like a limiter bug.
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.request_throttle_attempts "
                "WHERE organization_id = ANY(:ids)"
            ),
            {"ids": organizations},
        )


# ---------------------------------------------------------------
# Request helpers
# ---------------------------------------------------------------


def _key(label):
    """A fresh idempotency key, long enough and well formed."""

    return f"{label}-{uuid.uuid4().hex[:16]}"


def _body(**overrides):
    body = {
        "amount_minor_units": 1_000_000,
        "currency": CURRENCY,
        "reason": REASON,
    }
    body.update(overrides)

    return body


def _refund(
    client,
    key,
    payment_id,
    *,
    body=None,
    idempotency_key=None,
    headers=None,
    content=None,
):
    request_headers = dict(_auth(key)) if key else {}

    if idempotency_key is not False:
        request_headers["Idempotency-Key"] = (
            idempotency_key or _key("refund")
        )

    if headers:
        request_headers.update(headers)

    path = f"{API}/payments/{payment_id}/refunds"

    if content is not None:
        request_headers.setdefault(
            "Content-Type", "application/json"
        )

        return client.post(
            path, content=content, headers=request_headers
        )

    return client.post(
        path,
        json=_body() if body is None else body,
        headers=request_headers,
    )


def _code(response):
    """The stable error code, or the payload for a readable failure."""

    payload = response.json()
    detail = payload.get("detail")

    if isinstance(detail, dict):
        return detail.get("code")

    return payload


def _refunded_total(migrator_engine, payment_id):
    with migrator_engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT refunded_minor_units FROM "
                f"{SCHEMA}.payment_attempts WHERE id = :id"
            ),
            {"id": payment_id},
        ).scalar_one()


def _pending_reconciliation_count(migrator_engine, payment_id):
    with migrator_engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT pending_reconciliation_count FROM "
                f"{SCHEMA}.payment_attempts WHERE id = :id"
            ),
            {"id": payment_id},
        ).scalar_one()


def _refund_rows(migrator_engine, payment_id):
    with migrator_engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT id, status, amount_minor_units, "
                " provider_refund_id, reason, failure_code, "
                " requested_via, requested_by_key_identifier, "
                " requested_by_user_id "
                f"FROM {SCHEMA}.payment_refunds "
                "WHERE attempt_id = :id ORDER BY created_at"
            ),
            {"id": payment_id},
        ).mappings().all()


def _reservations(migrator_engine, organization_id):
    with migrator_engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT status FROM "
                f"{SCHEMA}.payment_idempotency_records "
                "WHERE organization_id = :org "
                "AND operation = 'create_refund'"
            ),
            {"org": organization_id},
        ).scalars().all()


def _audit_events(migrator_engine, organization_id):
    with migrator_engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT event_type, outcome FROM "
                f"{SCHEMA}.payment_audit_events "
                "WHERE organization_id = :org "
                "AND event_type LIKE 'refund.%' "
                "ORDER BY occurred_at"
            ),
            {"org": organization_id},
        ).mappings().all()


# ===============================================================
# A. Authentication and authorization
#
# OWASP API1:2023 (BOLA) and API5:2023 (Broken Function Level
# Authorization). The payment and refund identifiers are both
# client-supplied, so each one needs an object-level check that a
# scope check cannot stand in for.
# ===============================================================


def test_an_unauthenticated_refund_is_refused(
    client, make_payment
):
    payment_id = make_payment()

    response = _refund(client, None, payment_id)

    assert response.status_code == 401, response.text


def test_a_garbage_bearer_token_is_refused(
    client, make_payment
):
    payment_id = make_payment()

    response = _refund(
        client, "pf_sk_sbx_" + "0" * 16 + "_not-a-real-secret",
        payment_id,
    )

    assert response.status_code == 401, response.text


def test_a_key_without_the_refund_scope_is_refused(
    client, keys, make_payment, migrator_engine
):
    """A scope check, and it must happen before anything moves.

    The answer is **401**, not 403, and that is deliberate:
    ``merchant_auth._refuse`` returns one status and one body for
    every refusal, keeping "the reason only in a metric". A 403
    would confirm that the presented key is valid and merely
    under-scoped, which is a fact a refusal should not disclose.

    So this asserts the stronger property -- an under-scoped key
    is refused *indistinguishably* from a key that does not
    authenticate at all.
    """

    payment_id = make_payment()

    under_scoped = _refund(client, keys.read_only, payment_id)

    invalid = _refund(
        client,
        "pf_sk_sbx_" + "0" * 16 + "_not-a-real-secret",
        payment_id,
    )

    assert under_scoped.status_code == 401, under_scoped.text
    assert under_scoped.status_code == invalid.status_code
    assert under_scoped.json() == invalid.json()

    assert _refunded_total(migrator_engine, payment_id) == 0
    assert _refund_rows(migrator_engine, payment_id) == []


def test_another_tenants_key_cannot_refund_this_payment(
    client, keys, make_payment, migrator_engine
):
    """BOLA, the one that matters most on this endpoint.

    The key is real, active and carries ``refunds.request``. Only
    the payment belongs to somebody else.
    """

    payment_id = make_payment(scenario="success")

    response = _refund(client, keys.other, payment_id)

    assert response.status_code == 409, response.text
    assert _code(response) == "attempt_not_refundable"

    assert _refunded_total(migrator_engine, payment_id) == 0
    assert _refund_rows(migrator_engine, payment_id) == []


def test_the_cross_tenant_refusal_is_the_same_as_a_missing_one(
    client, keys, make_payment
):
    """A refusal must not confirm that an identifier exists.

    OWASP does not take a position on 404 against 403 for this,
    so the property asserted here is PayFlow's own and the point
    is only that the two answers are indistinguishable.
    """

    real = make_payment()
    invented = uuid.uuid4()

    foreign = _refund(client, keys.other, real)
    missing = _refund(client, keys.other, invented)

    assert foreign.status_code == missing.status_code
    assert _code(foreign) == _code(missing)
    assert foreign.json() == missing.json()


def test_a_refund_cannot_be_read_by_another_tenant(
    client, keys, make_payment
):
    payment_id = make_payment()

    created = _refund(client, keys.full, payment_id)

    assert created.status_code == 201, created.text

    refund_id = created.json()["id"]

    mine = client.get(
        f"{API}/refunds/{refund_id}",
        headers=_auth(keys.full),
    )

    theirs = client.get(
        f"{API}/refunds/{refund_id}",
        headers=_auth(keys.other),
    )

    assert mine.status_code == 200, mine.text
    assert theirs.status_code == 404, theirs.text
    assert _code(theirs) == "refund_not_found"


def test_reading_a_refund_needs_the_read_scope(
    client, keys, make_payment
):
    payment_id = make_payment()

    created = _refund(client, keys.full, payment_id)

    assert created.status_code == 201, created.text

    refund_id = created.json()["id"]

    response = client.get(
        f"{API}/refunds/{refund_id}",
        headers=_auth(keys.write_only),
    )

    # 401, for the reason given in
    # test_a_key_without_the_refund_scope_is_refused.
    assert response.status_code == 401, response.text


def test_an_unknown_refund_identifier_is_not_found(
    client, keys
):
    response = client.get(
        f"{API}/refunds/{uuid.uuid4()}",
        headers=_auth(keys.full),
    )

    assert response.status_code == 404, response.text
    assert _code(response) == "refund_not_found"


def test_an_unauthenticated_read_is_refused(client):
    response = client.get(f"{API}/refunds/{uuid.uuid4()}")

    assert response.status_code == 401, response.text


def test_the_read_source_limit_fires_before_the_lookup(
    client, migrator_engine
):
    """Phase 7G.21. The real configured actor ceiling, not a double.

    A dedicated tenant and key, never touched by any other test:
    both the organization and the actor ceilings are shared
    buckets, and ``tenants.primary`` and ``keys.full`` are used
    throughout this file, so reusing either would make the count
    depend on what every other test already did with them.

    Every one of the 150 requests below names a different,
    nonexistent refund and would answer 404 on its own
    (``test_an_unknown_refund_identifier_is_not_found``). The
    151st proves the shared merchant-read tier refuses before the
    lookup ever runs, for any of the six routes it guards -- this
    one stands in for all of them, which the service-level suite
    (``test_surface_throttle_postgres.py``) already proves
    individually.
    """

    with migrator_engine.begin() as connection:
        tenant = _insert_tenant(connection, name="read-limit")

    try:
        dedicated_key = _issue_key(
            client, tenant, scopes=("payments.read",)
        )

        for _ in range(150):
            response = client.get(
                f"{API}/refunds/{uuid.uuid4()}",
                headers=_auth(dedicated_key),
            )

            assert response.status_code == 404, response.text

        throttled = client.get(
            f"{API}/refunds/{uuid.uuid4()}",
            headers=_auth(dedicated_key),
        )

        assert throttled.status_code == 429, throttled.text
        assert "Retry-After" in throttled.headers
    finally:
        with migrator_engine.begin() as connection:
            for table in _TENANT_TABLES:
                connection.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.{table} "
                        "WHERE organization_id = :org"
                    ),
                    {"org": tenant.organization_id},
                )

            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}."
                    "merchant_api_credential_scopes "
                    "WHERE credential_id IN (SELECT id FROM "
                    f"{SCHEMA}.merchant_api_credentials "
                    "WHERE organization_id = :org)"
                ),
                {"org": tenant.organization_id},
            )
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.merchant_api_credentials "
                    "WHERE organization_id = :org"
                ),
                {"org": tenant.organization_id},
            )
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.user_sessions "
                    "WHERE user_id = :owner"
                ),
                {"owner": tenant.owner_id},
            )
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.organization_memberships "
                    "WHERE organization_id = :org"
                ),
                {"org": tenant.organization_id},
            )
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.merchant_profiles "
                    "WHERE organization_id = :org"
                ),
                {"org": tenant.organization_id},
            )
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.organizations "
                    "WHERE id = :org"
                ),
                {"org": tenant.organization_id},
            )
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.users WHERE id = :owner"
                ),
                {"owner": tenant.owner_id},
            )


# ===============================================================
# B. Request validation
#
# Everything here is refused before the reservation commits and
# before the provider is asked, which is the property that makes
# a refusal free. Each test proves the refusal AND that nothing
# moved.
# ===============================================================


def test_a_full_refund_succeeds(
    client, keys, make_payment, migrator_engine
):
    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=CAPTURED),
    )

    assert response.status_code == 201, response.text

    payload = response.json()

    assert payload["status"] == "succeeded"
    assert payload["amount_minor_units"] == CAPTURED
    assert payload["refunded_minor_units"] == CAPTURED
    assert payload["refundable_minor_units"] == 0
    assert payload["refund_posture"] == "full"
    assert payload["failure_code"] is None
    assert payload["provider_refund_id"].startswith("sim_ref_")

    assert (
        _refunded_total(migrator_engine, payment_id) == CAPTURED
    )


def test_a_partial_refund_leaves_the_remainder_refundable(
    client, keys, make_payment, migrator_engine
):
    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=1_000_000),
    )

    assert response.status_code == 201, response.text

    payload = response.json()

    assert payload["refund_posture"] == "partial"
    assert payload["refunded_minor_units"] == 1_000_000
    assert (
        payload["refundable_minor_units"]
        == CAPTURED - 1_000_000
    )


def test_several_partial_refunds_accumulate(
    client, keys, make_payment, migrator_engine
):
    """Stripe: "You can issue more than one refund against a
    charge, but you can't refund a total greater than the
    original charge amount." Razorpay allows the same. The cap is
    held in the database as a CHECK, not in the handler.
    """

    payment_id = make_payment()

    for index in range(3):
        response = _refund(
            client,
            keys.full,
            payment_id,
            body=_body(amount_minor_units=1_000_000),
        )

        assert response.status_code == 201, response.text
        assert (
            response.json()["refunded_minor_units"]
            == 1_000_000 * (index + 1)
        )

    assert (
        _refunded_total(migrator_engine, payment_id) == 3_000_000
    )
    assert len(_refund_rows(migrator_engine, payment_id)) == 3


@pytest.mark.parametrize(
    "amount",
    [0, -1, -1_000_000],
)
def test_a_non_positive_amount_is_refused_by_the_model(
    client, keys, make_payment, migrator_engine, amount
):
    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=amount),
    )

    assert response.status_code == 422, response.text
    assert _refunded_total(migrator_engine, payment_id) == 0


@pytest.mark.parametrize(
    "amount",
    [
        # Cashfree states refund amounts in rupees with decimals
        # and Razorpay in paise. A client written against the
        # wrong one would send a float; it must not be coerced.
        pytest.param(100.81, id="float"),
        pytest.param("1000000", id="string"),
        pytest.param(True, id="bool"),
        pytest.param(None, id="null"),
        pytest.param([1_000_000], id="list"),
    ],
)
def test_an_amount_of_the_wrong_type_is_refused(
    client, keys, make_payment, migrator_engine, amount
):
    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=amount),
    )

    assert response.status_code == 422, response.text
    assert _refunded_total(migrator_engine, payment_id) == 0


def test_an_amount_over_the_captured_total_is_refused(
    client, keys, make_payment, migrator_engine
):
    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=CAPTURED + 1),
    )

    assert response.status_code == 409, response.text
    assert _code(response) == "amount_exceeds_refundable"

    assert _refunded_total(migrator_engine, payment_id) == 0
    assert _refund_rows(migrator_engine, payment_id) == []


def test_an_amount_over_the_remaining_balance_is_refused(
    client, keys, make_payment, migrator_engine
):
    """The second refund is refused by the balance, not the total."""

    payment_id = make_payment()

    first = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=CAPTURED - 100),
    )

    assert first.status_code == 201, first.text

    second = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=1_000),
    )

    assert second.status_code == 409, second.text
    assert _code(second) == "amount_exceeds_refundable"

    assert (
        _refunded_total(migrator_engine, payment_id)
        == CAPTURED - 100
    )


def test_the_last_remainder_is_refundable_below_the_floor(
    client, keys, make_payment
):
    """The floor is 100 minor units -- except for the remainder.

    Without this carve-out a payment could never be fully
    refunded, which is why the exception exists rather than being
    a leniency.
    """

    payment_id = make_payment()

    first = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=CAPTURED - 50),
    )

    assert first.status_code == 201, first.text

    remainder = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=50),
    )

    assert remainder.status_code == 201, remainder.text
    assert remainder.json()["refund_posture"] == "full"
    assert remainder.json()["refundable_minor_units"] == 0


def test_an_amount_below_the_floor_is_refused(
    client, keys, make_payment, migrator_engine
):
    """Adapted from Razorpay's documented INR 1.00 minimum."""

    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=99),
    )

    assert response.status_code == 409, response.text
    assert _code(response) == "amount_below_minimum"

    assert _refunded_total(migrator_engine, payment_id) == 0


def test_a_mismatched_currency_is_refused(
    client, keys, make_payment, migrator_engine
):
    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(currency="USD"),
    )

    assert response.status_code == 409, response.text
    assert _code(response) == "currency_mismatch"

    assert _refunded_total(migrator_engine, payment_id) == 0


@pytest.mark.parametrize(
    "currency",
    ["inr", "IN", "INRR", "", "I NR", "123"],
)
def test_a_malformed_currency_is_refused_by_the_model(
    client, keys, make_payment, currency
):
    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(currency=currency),
    )

    assert response.status_code == 422, response.text


def test_a_free_text_reason_is_refused_at_the_edge(
    client, keys, make_payment, migrator_engine, tenants
):
    """The defect this file was written to catch.

    ``payment_refunds`` holds ``CHECK (reason IN (...))``, and
    until Phase 7G.17A that CHECK was the only thing enforcing
    the vocabulary. It is evaluated at the INSERT, in phase
    three, which happens AFTER the reservation commits and AFTER
    the provider has been asked to move money.

    Observed before the fix, against this lab: ``503
    unavailable``, ``refunded_minor_units`` left at 1,000,000,
    zero rows in ``payment_refunds``, and a reservation stranded
    at ``reserved`` -- a status no reconciliation path claims.
    The provider had already been called.

    So this asserts four things, not one: the status, the code,
    that no balance was reserved, and that no reservation exists.
    """

    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(reason="because the customer shouted at me"),
    )

    assert response.status_code == 422, response.text

    # 422 and not 503: this is a malformed request, not an
    # outage, and the published contract defines `unavailable`
    # as "refunds are switched off".
    assert response.status_code != 503

    assert _refunded_total(migrator_engine, payment_id) == 0
    assert _refund_rows(migrator_engine, payment_id) == []
    assert (
        _reservations(
            migrator_engine, tenants.primary.organization_id
        )
        == []
    )


@pytest.mark.parametrize("reason", list(REFUND_REASON_VALUES))
def test_every_documented_reason_is_accepted(
    client, keys, make_payment, reason
):
    """The vocabulary is closed, so prove it is also complete.

    A closed vocabulary that refused one of its own documented
    values would be worse than an open one.
    """

    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(reason=reason),
    )

    assert response.status_code == 201, response.text
    assert response.json()["reason"] == reason


@pytest.mark.parametrize(
    "field",
    ["amount_minor_units", "currency", "reason"],
)
def test_a_missing_required_field_is_refused(
    client, keys, make_payment, field
):
    payment_id = make_payment()

    body = _body()
    del body[field]

    response = _refund(
        client, keys.full, payment_id, body=body
    )

    assert response.status_code == 422, response.text


def test_an_unknown_field_is_refused(
    client, keys, make_payment
):
    """``extra="forbid"``. OWASP API3:2023 is mass assignment.

    A body that could carry ``status`` or ``provider_refund_id``
    would be a body that could assert a financial fact.
    """

    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(status="succeeded"),
    )

    assert response.status_code == 422, response.text


def test_a_client_supplied_provider_reference_is_refused(
    client, keys, make_payment
):
    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(
            provider_refund_id="sim_ref_" + "a" * 32
        ),
    )

    assert response.status_code == 422, response.text


def test_malformed_json_is_refused(
    client, keys, make_payment
):
    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        content=b'{"amount_minor_units": 1000000,',
    )

    assert response.status_code == 422, response.text


def test_an_empty_body_is_refused(client, keys, make_payment):
    payment_id = make_payment()

    response = _refund(
        client, keys.full, payment_id, content=b""
    )

    assert response.status_code == 422, response.text


def test_a_malformed_payment_identifier_is_refused(
    client, keys
):
    response = _refund(client, keys.full, "not-a-uuid")

    assert response.status_code == 422, response.text


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("short", id="too-short"),
        pytest.param("has spaces here", id="spaces"),
        pytest.param("has/slash/chars", id="punctuation"),
        pytest.param("x" * 129, id="too-long"),
    ],
)
def test_a_malformed_idempotency_key_is_refused(
    client, keys, make_payment, value
):
    """Razorpay documents the same rule for its own refund
    idempotency header: at least 10 characters, alphanumerics,
    hyphens and underscores.
    """

    payment_id = make_payment()

    response = _refund(
        client, keys.full, payment_id, idempotency_key=value
    )

    assert response.status_code == 422, response.text


def test_a_missing_idempotency_key_is_refused(
    client, keys, make_payment
):
    """Required, not optional.

    Stripe makes the header optional; PayFlow does not, because a
    retried refund without one is how a payer gets refunded
    twice.
    """

    payment_id = make_payment()

    response = _refund(
        client, keys.full, payment_id, idempotency_key=False
    )

    assert response.status_code == 422, response.text


# ===============================================================
# C. Idempotency
#
# The contract in docs/MERCHANT_API_REFERENCE.md section 8, which
# follows Razorpay's documented 409 behaviour rather than
# Stripe's unspecified one.
# ===============================================================


def test_the_same_key_and_body_replays_with_200(
    client, keys, make_payment, migrator_engine
):
    payment_id = make_payment()
    key = _key("replay")

    first = _refund(
        client, keys.full, payment_id, idempotency_key=key
    )

    assert first.status_code == 201, first.text

    second = _refund(
        client, keys.full, payment_id, idempotency_key=key
    )

    assert second.status_code == 200, second.text

    # The same refund, not a new one.
    assert second.json()["id"] == first.json()["id"]
    assert (
        second.json()["provider_refund_id"]
        == first.json()["provider_refund_id"]
    )

    # And the money moved once.
    assert len(_refund_rows(migrator_engine, payment_id)) == 1
    assert (
        _refunded_total(migrator_engine, payment_id) == 1_000_000
    )


def test_the_same_key_with_a_different_body_is_a_conflict(
    client, keys, make_payment, migrator_engine
):
    """Returning the first refund would answer a question nobody
    asked, and would silently refund the wrong amount.
    """

    payment_id = make_payment()
    key = _key("reused")

    first = _refund(
        client, keys.full, payment_id, idempotency_key=key
    )

    assert first.status_code == 201, first.text

    second = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=2_000_000),
        idempotency_key=key,
    )

    assert second.status_code == 409, second.text
    assert _code(second) == "idempotency_key_reused"

    assert len(_refund_rows(migrator_engine, payment_id)) == 1
    assert (
        _refunded_total(migrator_engine, payment_id) == 1_000_000
    )


def test_a_reused_key_with_a_different_reason_is_a_conflict(
    client, keys, make_payment
):
    """The fingerprint covers the reason, not only the amount."""

    payment_id = make_payment()
    key = _key("reason-change")

    first = _refund(
        client, keys.full, payment_id, idempotency_key=key
    )

    assert first.status_code == 201, first.text

    second = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(reason="duplicate"),
        idempotency_key=key,
    )

    assert second.status_code == 409, second.text
    assert _code(second) == "idempotency_key_reused"


def test_a_reused_key_against_another_payment_is_a_conflict(
    client, keys, make_payment
):
    first_payment = make_payment()
    second_payment = make_payment()

    key = _key("cross-payment")

    first = _refund(
        client, keys.full, first_payment, idempotency_key=key
    )

    assert first.status_code == 201, first.text

    second = _refund(
        client, keys.full, second_payment, idempotency_key=key
    )

    assert second.status_code == 409, second.text
    assert _code(second) == "idempotency_key_reused"


def test_a_new_key_makes_a_second_refund(
    client, keys, make_payment, migrator_engine
):
    payment_id = make_payment()

    first = _refund(client, keys.full, payment_id)
    second = _refund(client, keys.full, payment_id)

    assert first.status_code == 201, first.text
    assert second.status_code == 201, second.text

    assert first.json()["id"] != second.json()["id"]
    assert len(_refund_rows(migrator_engine, payment_id)) == 2
    assert (
        _refunded_total(migrator_engine, payment_id) == 2_000_000
    )


def test_two_tenants_may_use_the_same_idempotency_key(
    client, keys, make_payment
):
    """The key is unique per tenant, not globally."""

    mine = make_payment()
    theirs = make_payment(tenant=None)

    shared = _key("shared-key")

    first = _refund(
        client, keys.full, mine, idempotency_key=shared
    )

    assert first.status_code == 201, first.text

    # The same key, a different tenant: refused on the payment,
    # not on the key, which is the point.
    second = _refund(
        client, keys.other, theirs, idempotency_key=shared
    )

    assert second.status_code == 409, second.text
    assert _code(second) == "attempt_not_refundable"


# ===============================================================
# D. Provider behaviour
#
# Deterministic, in process, chosen per tenant by
# provider_accounts.refund_scenario. No network call leaves this
# machine and no real money moves in either direction.
# ===============================================================


def test_a_pending_provider_answer_holds_the_balance(
    client, keys, make_payment, migrator_engine
):
    """Stripe holds a card refund as ``pending`` when the balance
    cannot cover it. A pending refund has been accepted and not
    settled, so the balance must stay reserved: releasing it
    would let the same money be refunded twice.
    """

    payment_id = make_payment(scenario="pending")

    response = _refund(client, keys.full, payment_id)

    assert response.status_code == 201, response.text

    payload = response.json()

    assert payload["status"] == "pending"
    assert payload["completed_at"] is None
    assert payload["failure_code"] is None

    # Held, not released.
    assert (
        _refunded_total(migrator_engine, payment_id) == 1_000_000
    )


def test_a_declined_refund_releases_the_balance(
    client, keys, make_payment, migrator_engine
):
    """A definite refusal means no money moved, so the amount
    becomes refundable again. That is the one case where
    releasing is correct.
    """

    payment_id = make_payment(scenario="declined")

    response = _refund(client, keys.full, payment_id)

    assert response.status_code == 201, response.text

    payload = response.json()

    assert payload["status"] == "failed"
    assert payload["failure_code"] == "provider_declined"
    assert payload["provider_refund_id"] is None

    # Released.
    assert _refunded_total(migrator_engine, payment_id) == 0
    assert payload["refundable_minor_units"] == CAPTURED


def test_a_timeout_after_acceptance_is_recorded_not_retried(
    client, keys, make_payment, migrator_engine
):
    """The dangerous case: the provider accepted and then the
    call failed.

    The adapter stores the refund before raising, so reconcile --
    a read, never a second create -- finds it. The refund is
    recorded with the provider's own reference rather than being
    attempted again.
    """

    payment_id = make_payment(scenario="timeout_after_accept")

    response = _refund(client, keys.full, payment_id)

    assert response.status_code == 201, response.text

    payload = response.json()

    assert payload["provider_refund_id"].startswith("sim_ref_")

    rows = _refund_rows(migrator_engine, payment_id)

    # Exactly one. A retry here is how a payer is refunded twice.
    assert len(rows) == 1
    assert rows[0]["provider_refund_id"] == (
        payload["provider_refund_id"]
    )


def test_an_unavailable_provider_holds_the_balance_and_says_so(
    client, keys, make_payment, migrator_engine, tenants
):
    """The provider never answered, so the outcome is unknown.

    503 and the balance STAYS HELD. The absence of a provider
    record is not proof that money did not move, so the
    reservation is marked for reconciliation instead of being
    released.
    """

    payment_id = make_payment(
        scenario="unavailable_before_accept"
    )

    response = _refund(client, keys.full, payment_id)

    assert response.status_code == 503, response.text
    assert _code(response) == "refund_unresolved"

    # Held.
    assert (
        _refunded_total(migrator_engine, payment_id) == 1_000_000
    )

    # No ledger row, because nothing is known.
    assert _refund_rows(migrator_engine, payment_id) == []

    # And the reservation is flagged, not left dangling.
    assert _reservations(
        migrator_engine, tenants.primary.organization_id
    ) == ["requires_reconciliation"]

    # Phase 7G.23: counted, not just flagged.
    assert (
        _pending_reconciliation_count(migrator_engine, payment_id)
        == 1
    )


def test_retrying_an_unresolved_refund_with_the_same_key(
    client, keys, make_payment, migrator_engine, tenants
):
    """The documented retry path, exercised, not just described.

    Phase 7G.17's module docstring has said since it was written
    that a retry calls ``reconcile_refund``, never ``create_refund``
    again. Until Phase 7G.23 nothing in the application ever
    reached that call: the second request was refused the moment
    the flagged reservation was found. This is that retry, actually
    taken -- and because ``unavailable_before_accept`` means the
    provider was never reached at all, there is nothing for
    ``reconcile_refund`` to find even on this second look, so the
    honest answer is still 503 ``refund_unresolved``, the same
    answer the first request got.

    The sandbox has no scenario this suite can use to prove the
    *other* half -- a retry whose reconcile call finds an answer
    and resolves. Every scenario that raises during ``create_
    refund`` either never stores anything to find
    (``unavailable_before_accept``, ``declined``) or stores it
    before raising, so the very first inline reconcile already
    finds it (``timeout_after_accept``) -- there is no scenario
    that is ambiguous on first contact and answerable only later.
    That half of the retry path is exercised by code, not by an
    integration test here; it reuses ``_record_refund_outcome``,
    which every successful and every declined refund in this file
    already exercises through the fresh-request path.
    """

    payment_id = make_payment(
        scenario="unavailable_before_accept"
    )

    key = _key("unresolved-same")

    first = _refund(
        client, keys.full, payment_id, idempotency_key=key
    )

    assert first.status_code == 503, first.text
    assert _code(first) == "refund_unresolved"

    second = _refund(
        client, keys.full, payment_id, idempotency_key=key
    )

    # Still unknown, not "in conflict": a retry asks the provider
    # again (a read), it does not refuse to ask.
    assert second.status_code == 503, second.text
    assert _code(second) == "refund_unresolved"

    # Nothing further was reserved, and the stuck count was not
    # double-counted for the one reservation retrying twice.
    assert (
        _refunded_total(migrator_engine, payment_id) == 1_000_000
    )
    assert _reservations(
        migrator_engine, tenants.primary.organization_id
    ) == ["requires_reconciliation"]
    assert (
        _pending_reconciliation_count(migrator_engine, payment_id)
        == 1
    )


def test_a_mismatched_retry_is_a_conflict_not_a_resolution(
    client, keys, make_payment, migrator_engine
):
    """A key can only retry the request it was minted for.

    Resending the same key with a *different* amount is refused
    outright, exactly as a same-key replay with different values
    already is on a settled refund. Without this check, a caller
    could "retry" its way into resolving someone else's stuck
    reservation with its own amount and reason.
    """

    payment_id = make_payment(
        scenario="unavailable_before_accept"
    )

    key = _key("unresolved-mismatch")

    first = _refund(
        client, keys.full, payment_id, idempotency_key=key
    )

    assert first.status_code == 503, first.text
    assert _code(first) == "refund_unresolved"

    second = _refund(
        client,
        keys.full,
        payment_id,
        idempotency_key=key,
        body=_body(amount_minor_units=500_000),
    )

    assert second.status_code == 409, second.text
    assert _code(second) == "idempotency_key_reused"

    assert (
        _refunded_total(migrator_engine, payment_id) == 1_000_000
    )
    assert (
        _pending_reconciliation_count(migrator_engine, payment_id)
        == 1
    )


def test_a_new_key_after_an_unresolved_refund_holds_more(
    client, keys, make_payment, migrator_engine, tenants
):
    """A new key after an unresolved refund reserves MORE balance.

    This is the behaviour, measured, and it is recorded rather
    than asserted away.

    ``_reservation`` is keyed on ``(organization_id, operation,
    idempotency_key)`` and not on the attempt, so a second request
    with a different key does not find the flagged reservation. It
    opens its own, reserves again, and holds again.

    Fail-closed, and defensible: each request is a distinct
    instruction, each may have moved money, so each one's balance
    is held. But it is **narrower than the published message**,
    which says "No further refund will be accepted until it is
    resolved" -- a payment-level promise the implementation does
    not make. That wording is corrected in this phase, and the
    payment-level block is recorded against G31 rather than
    invented here, because changing when a refund is refused is a
    money-path change and not test coverage.

    Pinned so that if the guarantee is ever widened to the
    payment, this test fails and says so.
    """

    payment_id = make_payment(
        scenario="unavailable_before_accept"
    )

    first = _refund(
        client,
        keys.full,
        payment_id,
        idempotency_key=_key("unresolved-a"),
    )

    assert first.status_code == 503, first.text

    second = _refund(
        client,
        keys.full,
        payment_id,
        idempotency_key=_key("unresolved-b"),
    )

    # Not a 409: a different key is a different instruction.
    assert second.status_code == 503, second.text
    assert _code(second) == "refund_unresolved"

    # Both amounts are held, and neither wrote a ledger row.
    assert (
        _refunded_total(migrator_engine, payment_id) == 2_000_000
    )
    assert _refund_rows(migrator_engine, payment_id) == []

    # Both reservations are flagged for reconciliation, so
    # neither is silently lost.
    assert sorted(
        _reservations(
            migrator_engine, tenants.primary.organization_id
        )
    ) == [
        "requires_reconciliation",
        "requires_reconciliation",
    ]

    # Phase 7G.23: the counter correctly reflects both, not one.
    assert (
        _pending_reconciliation_count(migrator_engine, payment_id)
        == 2
    )


def test_refunds_switched_off_answer_unavailable(
    client, keys, make_payment, refund_settings, monkeypatch
):
    payment_id = make_payment()

    monkeypatch.setattr(
        refunds_service,
        "get_settings",
        lambda: _Shim(
            refund_settings, sandbox_refunds_enabled=False
        ),
    )

    response = _refund(client, keys.full, payment_id)

    assert response.status_code == 503, response.text
    assert _code(response) == "unavailable"


# ===============================================================
# E. Ledger integrity
# ===============================================================


def test_the_ledger_row_records_who_asked_and_how(
    client, keys, make_payment, migrator_engine
):
    payment_id = make_payment()

    response = _refund(client, keys.full, payment_id)

    assert response.status_code == 201, response.text

    rows = _refund_rows(migrator_engine, payment_id)

    assert len(rows) == 1

    row = rows[0]

    assert row["requested_via"] == "api"
    assert row["reason"] == REASON
    assert row["amount_minor_units"] == 1_000_000

    # An API refund names the key, never a user.
    assert row["requested_by_key_identifier"] is not None
    assert row["requested_by_key_identifier"].startswith(
        "pf_sk_sbx_"
    )
    assert row["requested_by_user_id"] is None


def test_the_response_and_the_ledger_agree(
    client, keys, make_payment, migrator_engine
):
    """A response that disagreed with the row would be worse than
    an error.
    """

    payment_id = make_payment()

    response = _refund(client, keys.full, payment_id)

    assert response.status_code == 201, response.text

    payload = response.json()
    row = _refund_rows(migrator_engine, payment_id)[0]

    assert payload["id"] == str(row["id"])
    assert payload["status"] == row["status"]
    assert (
        payload["amount_minor_units"]
        == row["amount_minor_units"]
    )
    assert (
        payload["provider_refund_id"]
        == row["provider_refund_id"]
    )
    assert payload["reason"] == row["reason"]


def test_a_refund_reads_back_identically(
    client, keys, make_payment
):
    payment_id = make_payment()

    created = _refund(client, keys.full, payment_id)

    assert created.status_code == 201, created.text

    payload = created.json()

    fetched = client.get(
        f"{API}/refunds/{payload['id']}",
        headers=_auth(keys.full),
    )

    assert fetched.status_code == 200, fetched.text

    read = fetched.json()

    for field in (
        "id",
        "payment_id",
        "order_id",
        "status",
        "amount_minor_units",
        "currency",
        "reason",
        "provider_refund_id",
        "refunded_minor_units",
        "refundable_minor_units",
        "refund_posture",
    ):
        assert read[field] == payload[field], field


def test_the_payment_itself_is_not_rewritten(
    client, keys, make_payment, migrator_engine
):
    """A refunded payment still has status ``succeeded``.

    A refund is a separate record, not a payment running
    backwards. Stripe behaves the same way: the charge is not
    moved out of its successful state, a refund object is added.
    Reconciliation reads ``refunded_minor_units``.
    """

    payment_id = make_payment()

    with migrator_engine.connect() as connection:
        before = connection.execute(
            text(
                "SELECT status, amount_minor_units, "
                " provider_payment_id FROM "
                f"{SCHEMA}.payment_attempts WHERE id = :id"
            ),
            {"id": payment_id},
        ).mappings().one()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=CAPTURED),
    )

    assert response.status_code == 201, response.text

    with migrator_engine.connect() as connection:
        after = connection.execute(
            text(
                "SELECT status, amount_minor_units, "
                " provider_payment_id FROM "
                f"{SCHEMA}.payment_attempts WHERE id = :id"
            ),
            {"id": payment_id},
        ).mappings().one()

    assert after["status"] == before["status"] == "succeeded"
    assert (
        after["amount_minor_units"]
        == before["amount_minor_units"]
    )
    assert (
        after["provider_payment_id"]
        == before["provider_payment_id"]
    )


def test_a_successful_refund_is_audited(
    client, keys, make_payment, migrator_engine, tenants
):
    payment_id = make_payment()

    response = _refund(client, keys.full, payment_id)

    assert response.status_code == 201, response.text

    events = _audit_events(
        migrator_engine, tenants.primary.organization_id
    )

    types = [event["event_type"] for event in events]

    assert "refund.requested" in types
    assert "refund.succeeded" in types


def test_a_refused_refund_is_audited_as_denied(
    client, keys, make_payment, migrator_engine, tenants
):
    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=CAPTURED + 1),
    )

    assert response.status_code == 409, response.text

    events = _audit_events(
        migrator_engine, tenants.primary.organization_id
    )

    assert "refund.denied" in [
        event["event_type"] for event in events
    ]


def test_a_refusal_at_the_edge_writes_no_audit_event(
    client, keys, make_payment, migrator_engine, tenants
):
    """A request pydantic never let through is not a refund
    denial: nothing reached the service, so nothing should claim
    a decision was made about money.
    """

    payment_id = make_payment()

    # A delta, not an absolute: the audit trail is append-only
    # and deliberately not cleared between tests, so an
    # `events == []` assertion would be measuring the fixture
    # rather than the endpoint.
    before = len(
        _audit_events(
            migrator_engine, tenants.primary.organization_id
        )
    )

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(reason="not-a-reason"),
    )

    assert response.status_code == 422, response.text

    after = _audit_events(
        migrator_engine, tenants.primary.organization_id
    )

    assert len(after) == before


# ===============================================================
# F. HTTP contract and information disclosure
#
# OWASP Error Handling guidance: a generic response to the
# caller, the detail logged server side.
# ===============================================================


def test_every_response_is_no_store(
    client, keys, make_payment
):
    """A refund body names amounts. It must not be cached."""

    payment_id = make_payment()

    created = _refund(client, keys.full, payment_id)

    assert created.status_code == 201, created.text
    assert "no-store" in created.headers.get(
        "cache-control", ""
    )

    fetched = client.get(
        f"{API}/refunds/{created.json()['id']}",
        headers=_auth(keys.full),
    )

    assert "no-store" in fetched.headers.get(
        "cache-control", ""
    )


def test_a_refusal_is_also_no_store(
    client, keys, make_payment
):
    payment_id = make_payment()

    response = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(amount_minor_units=CAPTURED + 1),
    )

    assert response.status_code == 409, response.text
    assert "no-store" in response.headers.get(
        "cache-control", ""
    )


@pytest.mark.parametrize(
    "case",
    [
        pytest.param("over", id="over-balance"),
        pytest.param("currency", id="currency-mismatch"),
        pytest.param("foreign", id="cross-tenant"),
        pytest.param("unknown", id="unknown-payment"),
    ],
)
def test_no_refusal_leaks_an_internal_detail(
    lenient_client, keys, make_payment, case
):
    """No stack trace, no SQL, no driver name, no connection
    string, no role name, no table name.
    """

    payment_id = make_payment()

    key = keys.other if case == "foreign" else keys.full

    target = (
        uuid.uuid4() if case == "unknown" else payment_id
    )

    body = {
        "over": _body(amount_minor_units=CAPTURED + 1),
        "currency": _body(currency="USD"),
        "foreign": _body(),
        "unknown": _body(),
    }[case]

    response = _refund(
        lenient_client, key, target, body=body
    )

    assert response.status_code in (409, 422), response.text

    lowered = response.text.lower()

    for leak in (
        "traceback",
        "sqlalchemy",
        "psycopg",
        "payflow_runtime",
        "payflow_migrator",
        "payment_refunds",
        "payment_attempts",
        "select ",
        "insert into",
        "postgresql",
        "password",
        "127.0.0.1",
        "5543",
    ):
        assert leak not in lowered, (
            f"{leak!r} leaked into a {case} refusal"
        )


def test_no_response_carries_a_provider_secret(
    client, keys, make_payment, migrator_engine, tenants
):
    """The reference is synthetic and public; the account is not."""

    payment_id = make_payment()

    response = _refund(client, keys.full, payment_id)

    assert response.status_code == 201, response.text

    with migrator_engine.connect() as connection:
        account_ref = connection.execute(
            text(
                "SELECT provider_account_ref FROM "
                f"{SCHEMA}.provider_accounts "
                "WHERE organization_id = :org"
            ),
            {"org": tenants.primary.organization_id},
        ).scalar_one()

    assert account_ref not in response.text


def test_the_response_body_carries_exactly_the_contract(
    client, keys, make_payment
):
    """No extra field, so nothing internal arrives by accident.

    OWASP API3:2023: "Keep returned data structures to the
    minimum the business requires."
    """

    payment_id = make_payment()

    response = _refund(client, keys.full, payment_id)

    assert response.status_code == 201, response.text

    assert set(response.json()) == {
        "id",
        "payment_id",
        "order_id",
        "status",
        "amount_minor_units",
        "currency",
        "reason",
        "failure_code",
        "provider_refund_id",
        "refunded_minor_units",
        "refundable_minor_units",
        "refund_posture",
        "created_at",
        "completed_at",
    }


def test_a_uuid_arrives_as_a_json_string(
    client, keys, make_payment
):
    """The Phase 7G.16 defect class, asserted directly.

    ``payment_id`` is a path parameter and the body carries no
    UUID at all, which is why this endpoint cannot repeat that
    bug -- but the assertion is cheap and the regression would be
    silent.
    """

    payment_id = make_payment()

    response = _refund(client, keys.full, payment_id)

    assert response.status_code == 201, response.text

    payload = response.json()

    for field in ("id", "payment_id", "order_id"):
        assert isinstance(payload[field], str), field
        # Parses as a UUID, so it is a real identifier rendered
        # as text rather than an object that leaked out.
        uuid.UUID(payload[field])


def test_a_wrong_method_is_refused(client, keys, make_payment):
    payment_id = make_payment()

    response = client.get(
        f"{API}/payments/{payment_id}/refunds",
        headers=_auth(keys.full),
    )

    assert response.status_code == 405, response.text


def test_the_routes_are_in_the_published_schema(client):
    """A route its own OpenAPI lists but does not serve is the
    Phase 7G.16 ``_IncludedRouter`` trap. Both are asserted
    against the application actually under test.
    """

    schema = client.get("/openapi.json")

    assert schema.status_code == 200, schema.text

    paths = schema.json()["paths"]

    assert f"{API}/payments/{{payment_id}}/refunds" in paths
    assert f"{API}/refunds/{{refund_id}}" in paths


# ===============================================================
# G. Rate limiting and abuse protection
#
# Phase 7G.18, gap G29. OWASP API4:2023 asks for "a limit on how
# often a client can interact with the API within a defined
# timeframe", "fine tuned based on the business needs. Some API
# Endpoints might require stricter policies." A refund endpoint is
# such an endpoint.
#
# Every ceiling here is overridden to something small, so these
# are arithmetic rather than endurance. Nothing sleeps: window
# expiry is pure arithmetic and is exercised in
# `test_refund_rate_policy.py`, where it needs no clock at all.
# ===============================================================


def _limit_settings(real, **ceilings):
    """Real settings with small ceilings.

    Only the ceilings move. The windows stay at their shipped
    values, so a test cannot accidentally pass because its window
    expired mid-run.
    """

    overrides = {
        "refund_org_rate_ceiling": 100,
        "refund_actor_rate_ceiling": 100,
        "refund_payment_rate_ceiling": 100,
        "refund_denied_rate_ceiling": 100,
    }
    overrides.update(ceilings)

    return _Shim(real, **overrides)


@pytest.fixture
def limits(monkeypatch, refund_settings):
    """Override the limiter's ceilings for one test.

    Patches the settings the limiter itself reads, rather than a
    global, so an override cannot leak into another test.
    """

    def apply(**ceilings):
        shim = _limit_settings(refund_settings, **ceilings)

        monkeypatch.setattr(
            throttle_service, "get_settings", lambda: shim
        )

        return shim

    return apply


def _fill_bucket(
    migrator_engine,
    organization_id,
    *,
    scope,
    subject,
    count,
):
    """Pre-load a bucket, as the table owner.

    Used wherever a test needs a request to be turned away
    *without* a successful refund happening first, so the
    assertions can be "nothing moved at all" rather than "one
    refund's worth moved". Written as the owner because the
    runtime role deliberately cannot reach past its own
    three-column INSERT.
    """

    with migrator_engine.begin() as connection:
        for _ in range(count):
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}."
                    "request_throttle_attempts "
                    "(organization_id, scope, subject) "
                    "VALUES (:org, :scope, :subject)"
                ),
                {
                    "org": organization_id,
                    "scope": scope,
                    "subject": str(subject).lower(),
                },
            )


def _throttle_rows(migrator_engine, organization_id, scope=None):
    sql = (
        "SELECT scope, subject FROM "
        f"{SCHEMA}.request_throttle_attempts "
        "WHERE organization_id = :org"
    )

    params = {"org": organization_id}

    if scope is not None:
        sql += " AND scope = :scope"
        params["scope"] = scope

    with migrator_engine.connect() as connection:
        return connection.execute(
            text(sql), params
        ).mappings().all()


# ---------------------------------------------------------------
# Below, at, and over
# ---------------------------------------------------------------


def test_requests_below_the_limit_are_admitted(
    client, keys, make_payment, limits
):
    limits(refund_payment_rate_ceiling=5)

    payment_id = make_payment()

    for index in range(4):
        response = _refund(client, keys.full, payment_id)

        assert response.status_code == 201, (
            f"request {index + 1}: {response.text}"
        )


def test_a_ceiling_of_three_permits_exactly_three(
    client, keys, make_payment, limits
):
    """The ceiling is the last allowed request, not the first
    refused one.

    This was wrong in the first implementation: the policy
    compared ``>=`` against a count that already included the
    current request, so a ceiling of three permitted two and a
    ceiling of one permitted nothing at all. Pinned here at the
    HTTP boundary as well as in the offline suite, because the
    number an operator configures is the number they should get.
    """

    limits(refund_payment_rate_ceiling=3)

    payment_id = make_payment()

    for index in range(3):
        allowed = _refund(client, keys.full, payment_id)

        assert allowed.status_code == 201, (
            f"request {index + 1}: {allowed.text}"
        )

    refused = _refund(client, keys.full, payment_id)

    assert refused.status_code == 429, refused.text
    assert _code(refused) == "rate_limited"


def test_requests_over_the_limit_stay_refused(
    client, keys, make_payment, limits
):
    limits(refund_payment_rate_ceiling=2)

    payment_id = make_payment()

    for _ in range(2):
        assert (
            _refund(client, keys.full, payment_id).status_code
            == 201
        )

    for _ in range(3):
        refused = _refund(client, keys.full, payment_id)

        assert refused.status_code == 429, refused.text


def test_a_throttled_request_still_counts(
    client, keys, make_payment, limits, migrator_engine, tenants
):
    """A limiter that stopped counting once it began refusing
    would let a caller hammer the boundary indefinitely.
    """

    limits(refund_payment_rate_ceiling=1)

    payment_id = make_payment()

    # One allowed, two refused.
    for _ in range(3):
        _refund(client, keys.full, payment_id)

    rows = _throttle_rows(
        migrator_engine,
        tenants.primary.organization_id,
        scope="refund_payment",
    )

    # One row per request, including the two that were refused.
    assert len(rows) == 3


# ---------------------------------------------------------------
# What a refusal must not do
# ---------------------------------------------------------------


def test_a_throttled_request_reserves_no_balance(
    client, keys, make_payment, limits, migrator_engine, tenants
):
    limits(refund_payment_rate_ceiling=1)

    payment_id = make_payment()

    # Pre-fill the bucket as the owner, so THIS request is the
    # one turned away and the assertions below can be "nothing
    # moved at all" rather than "one refund's worth moved".
    _fill_bucket(
        migrator_engine,
        tenants.primary.organization_id,
        scope="refund_payment",
        subject=payment_id,
        count=1,
    )

    refused = _refund(client, keys.full, payment_id)

    assert refused.status_code == 429, refused.text

    assert _refunded_total(migrator_engine, payment_id) == 0
    assert _refund_rows(migrator_engine, payment_id) == []


def test_a_throttled_request_opens_no_reservation(
    client, keys, make_payment, limits, migrator_engine, tenants
):
    """Not merely "no balance moved": no idempotency reservation
    either. One left behind would make the caller's documented
    retry answer `refund_in_progress` indefinitely.
    """

    limits(refund_payment_rate_ceiling=1)

    payment_id = make_payment()

    # Pre-fill the bucket as the owner, so THIS request is the
    # one turned away and the assertions below can be "nothing
    # moved at all" rather than "one refund's worth moved".
    _fill_bucket(
        migrator_engine,
        tenants.primary.organization_id,
        scope="refund_payment",
        subject=payment_id,
        count=1,
    )

    refused = _refund(client, keys.full, payment_id)

    assert refused.status_code == 429, refused.text
    assert (
        _reservations(
            migrator_engine, tenants.primary.organization_id
        )
        == []
    )


def test_a_throttled_request_never_reaches_the_provider(
    client,
    keys,
    make_payment,
    limits,
    monkeypatch,
    migrator_engine,
    tenants,
):
    """Structural, not incidental.

    The limiter runs before `resolve_payment_provider`, so a
    throttled request cannot reach a provider even to look one
    up. Proven by making resolution itself fail: if the request
    still answers 429, the limiter refused first.
    """

    limits(refund_payment_rate_ceiling=1)

    payment_id = make_payment()

    # Pre-fill the bucket as the owner, so THIS request is the
    # one turned away and the assertions below can be "nothing
    # moved at all" rather than "one refund's worth moved".
    _fill_bucket(
        migrator_engine,
        tenants.primary.organization_id,
        scope="refund_payment",
        subject=payment_id,
        count=1,
    )

    def refuse_to_resolve(*args, **kwargs):
        raise AssertionError(
            "the provider was resolved for a throttled request"
        )

    monkeypatch.setattr(
        refunds_service,
        "resolve_payment_provider",
        refuse_to_resolve,
    )

    refused = _refund(client, keys.full, payment_id)

    assert refused.status_code == 429, refused.text


def test_a_throttled_request_writes_no_refund_audit_event(
    client, keys, make_payment, limits, migrator_engine, tenants
):
    """A request the limiter turned away is not a decision about
    money, so nothing should record one.
    """

    limits(refund_payment_rate_ceiling=1)

    payment_id = make_payment()

    # Pre-fill the bucket as the owner, so THIS request is the
    # one turned away and the assertions below can be "nothing
    # moved at all" rather than "one refund's worth moved".
    _fill_bucket(
        migrator_engine,
        tenants.primary.organization_id,
        scope="refund_payment",
        subject=payment_id,
        count=1,
    )

    before = len(
        _audit_events(
            migrator_engine, tenants.primary.organization_id
        )
    )

    refused = _refund(client, keys.full, payment_id)

    assert refused.status_code == 429, refused.text

    after = _audit_events(
        migrator_engine, tenants.primary.organization_id
    )

    assert len(after) == before


# ---------------------------------------------------------------
# Retry-After
# ---------------------------------------------------------------


def test_a_throttled_response_carries_retry_after(
    client, keys, make_payment, limits, migrator_engine, tenants
):
    limits(refund_payment_rate_ceiling=1)

    payment_id = make_payment()

    _fill_bucket(
        migrator_engine,
        tenants.primary.organization_id,
        scope="refund_payment",
        subject=payment_id,
        count=1,
    )

    refused = _refund(client, keys.full, payment_id)

    assert refused.status_code == 429, refused.text

    value = refused.headers.get("retry-after")

    assert value is not None, dict(refused.headers)

    # MDN documents the delay-seconds form as "a non-negative
    # decimal integer". Never zero: MDN does not define what a
    # client should do with 0, and a caller honouring the value
    # must have capacity when it returns.
    assert value.isdigit(), value
    assert int(value) >= 1

    # And bounded by the window it was derived from.
    assert int(value) <= 60


def test_a_throttled_response_is_no_store(
    client, keys, make_payment, limits, migrator_engine, tenants
):
    limits(refund_payment_rate_ceiling=1)

    payment_id = make_payment()

    _fill_bucket(
        migrator_engine,
        tenants.primary.organization_id,
        scope="refund_payment",
        subject=payment_id,
        count=1,
    )

    refused = _refund(client, keys.full, payment_id)

    assert refused.status_code == 429, refused.text
    assert "no-store" in refused.headers.get("cache-control", "")


def test_a_throttled_response_discloses_no_limit(
    client, keys, make_payment, limits, migrator_engine, tenants
):
    """The ceiling, the window, the count and which bucket was hit
    are all the shape of the control. The wait is in the header,
    which is where a client should read it from.
    """

    limits(refund_payment_rate_ceiling=1)

    payment_id = make_payment()

    _fill_bucket(
        migrator_engine,
        tenants.primary.organization_id,
        scope="refund_payment",
        subject=payment_id,
        count=1,
    )

    refused = _refund(client, keys.full, payment_id)

    assert refused.status_code == 429, refused.text

    body = refused.text.lower()

    for leak in (
        "refund_payment",
        "refund_org",
        "refund_actor",
        "refund_denied",
        "ceiling",
        "window",
        "bucket",
        "quota",
    ):
        assert leak not in body, f"{leak!r} leaked into a 429"


# ---------------------------------------------------------------
# Independence and isolation
# ---------------------------------------------------------------


def test_two_payments_have_independent_quotas(
    client, keys, make_payment, limits
):
    limits(refund_payment_rate_ceiling=1)

    first = make_payment()
    second = make_payment()

    assert _refund(client, keys.full, first).status_code == 201
    assert _refund(client, keys.full, first).status_code == 429

    # A different payment, same tenant, same key: its own bucket.
    assert _refund(client, keys.full, second).status_code == 201


def test_two_merchants_have_independent_quotas(
    client, keys, make_payment, limits, tenants
):
    """One tenant exhausting its quota must not throttle another.

    The organization comes from the authenticated principal, so
    this is also the tenant-isolation property: a limiter keyed on
    a request-supplied organization would let one merchant deny
    another.
    """

    limits(refund_org_rate_ceiling=1)

    mine = make_payment(tenant=tenants.primary)
    theirs = make_payment(tenant=tenants.other)

    assert _refund(client, keys.full, mine).status_code == 201
    assert _refund(client, keys.full, mine).status_code == 429

    # The other tenant is untouched.
    assert _refund(client, keys.other, theirs).status_code == 201


def test_limiter_state_is_confined_to_its_tenant(
    client, keys, make_payment, limits, migrator_engine, tenants
):
    """The limiter's own rows are under the tenant policy, so a
    decision can neither be made from nor leak another tenant's
    traffic.
    """

    limits(refund_org_rate_ceiling=50)

    mine = make_payment(tenant=tenants.primary)
    theirs = make_payment(tenant=tenants.other)

    assert _refund(client, keys.full, mine).status_code == 201
    assert _refund(client, keys.other, theirs).status_code == 201

    ours = _throttle_rows(
        migrator_engine, tenants.primary.organization_id
    )
    others = _throttle_rows(
        migrator_engine, tenants.other.organization_id
    )

    assert ours, "the primary tenant recorded nothing"
    assert others, "the other tenant recorded nothing"

    # Every subject in our rows is ours: our org, our key, our
    # payment. None of theirs.
    our_subjects = {row["subject"] for row in ours}

    assert str(tenants.other.organization_id) not in our_subjects
    assert str(theirs) not in our_subjects


def test_one_credential_is_bounded_more_tightly_than_its_tenant(
    client, keys, make_payment, limits
):
    """The unit of compromise is a credential.

    The actor ceiling is reached while the organization ceiling
    still has room, so this traffic is refused by the credential
    bucket and would be admitted without it.
    """

    limits(
        refund_org_rate_ceiling=50,
        refund_actor_rate_ceiling=1,
        refund_payment_rate_ceiling=50,
    )

    first = make_payment()
    second = make_payment()

    assert _refund(client, keys.full, first).status_code == 201

    # A different payment, so neither the payment bucket nor the
    # organization bucket is responsible.
    refused = _refund(client, keys.full, second)

    assert refused.status_code == 429, refused.text


# ---------------------------------------------------------------
# Idempotency
# ---------------------------------------------------------------


def test_an_idempotent_replay_consumes_capacity(
    client, keys, make_payment, limits, migrator_engine
):
    """Deliberate, and documented in the API reference.

    A limiter placed after the replay lookup is trivially
    bypassed: one valid key plus one completed refund would buy
    unlimited requests. So a replay counts.

    The replay still returns the original refund rather than
    making a second one, which is the property that actually
    matters, and it is asserted here too.
    """

    limits(refund_payment_rate_ceiling=2)

    payment_id = make_payment()
    key = _key("replay-cost")

    first = _refund(
        client, keys.full, payment_id, idempotency_key=key
    )

    assert first.status_code == 201, first.text

    replay = _refund(
        client, keys.full, payment_id, idempotency_key=key
    )

    assert replay.status_code == 200, replay.text
    assert replay.json()["id"] == first.json()["id"]

    # Third request: the ceiling is reached, replay or not.
    refused = _refund(
        client, keys.full, payment_id, idempotency_key=key
    )

    assert refused.status_code == 429, refused.text

    # And exactly one refund exists, throughout.
    assert len(_refund_rows(migrator_engine, payment_id)) == 1


def test_throttling_does_not_disturb_an_earlier_refund(
    client, keys, make_payment, limits, migrator_engine
):
    limits(refund_payment_rate_ceiling=1)

    payment_id = make_payment()

    created = _refund(client, keys.full, payment_id)

    assert created.status_code == 201, created.text

    assert _refund(client, keys.full, payment_id).status_code == 429

    # The refund that succeeded is untouched and still readable.
    fetched = client.get(
        f"{API}/refunds/{created.json()['id']}",
        headers=_auth(keys.full),
    )

    assert fetched.status_code == 200, fetched.text
    assert (
        fetched.json()["amount_minor_units"]
        == created.json()["amount_minor_units"]
    )
    assert (
        _refunded_total(migrator_engine, payment_id) == 1_000_000
    )


# ---------------------------------------------------------------
# Abuse: repeated refusals
# ---------------------------------------------------------------


def test_repeated_refusals_are_counted_against_the_probing_bucket(
    client, keys, make_payment, limits, migrator_engine, tenants
):
    """A caller discovering which payments exist by guessing
    produces refusals and nothing else, which is a shape
    legitimate traffic does not have.
    """

    limits(refund_denied_rate_ceiling=50)

    payment_id = make_payment()

    # Over the balance: refused by policy, after the limiter
    # admitted the request.
    for _ in range(3):
        refused = _refund(
            client,
            keys.full,
            payment_id,
            body=_body(amount_minor_units=CAPTURED + 1),
        )

        assert refused.status_code == 409, refused.text

    rows = _throttle_rows(
        migrator_engine,
        tenants.primary.organization_id,
        scope="refund_denied",
    )

    assert len(rows) == 3


def test_too_many_refusals_are_throttled(
    client, keys, make_payment, limits
):
    limits(
        refund_denied_rate_ceiling=2,
        refund_org_rate_ceiling=50,
        refund_actor_rate_ceiling=50,
        refund_payment_rate_ceiling=50,
    )

    payment_id = make_payment()

    over = _body(amount_minor_units=CAPTURED + 1)

    # The denied bucket is READ on the request path and WRITTEN
    # only by the refusal path, so unlike the other three its
    # count is of PRIOR refusals and does not include the
    # request being decided. Three refusals put the count past a
    # ceiling of two.
    for _ in range(3):
        refused = _refund(
            client, keys.full, payment_id, body=over
        )

        assert refused.status_code == 409, refused.text

    # Now any further request is turned away before it is even
    # evaluated.
    throttled = _refund(client, keys.full, payment_id)

    assert throttled.status_code == 429, throttled.text


def test_a_refusal_at_the_edge_is_not_counted_as_a_denial(
    client, keys, make_payment, limits, migrator_engine, tenants
):
    """A request pydantic never let through did not reach the
    service, so it is not a refund denial and must not fill the
    probing bucket. Otherwise one malformed field would throttle a
    client out of a working integration.
    """

    limits(refund_denied_rate_ceiling=50)

    payment_id = make_payment()

    refused = _refund(
        client,
        keys.full,
        payment_id,
        body=_body(reason="not-a-reason"),
    )

    assert refused.status_code == 422, refused.text

    assert (
        _throttle_rows(
            migrator_engine,
            tenants.primary.organization_id,
            scope="refund_denied",
        )
        == []
    )


# ---------------------------------------------------------------
# The limiter's own failure
# ---------------------------------------------------------------


def test_a_limiter_failure_refuses_the_refund(
    client, keys, make_payment, migrator_engine, monkeypatch
):
    """Fail closed, and the trade-off is deliberate.

    A limiter outage becomes a refund outage, which is a real
    cost. The alternative is an unmetered money-moving endpoint
    during a database incident -- precisely when a leaked
    credential is most valuable. OWASP's DoS cheat sheet takes no
    position on this; the choice is recorded in
    `docs/security/PHASE_7G_18_RATE_LIMITING_REPORT.md` section
    4.6.
    """

    payment_id = make_payment()

    def broken(*args, **kwargs):
        raise SQLAlchemyError("the limiter table is unreachable")

    monkeypatch.setattr(
        throttle_service, "observe_bucket", broken
    )

    response = _refund(client, keys.full, payment_id)

    assert response.status_code == 503, response.text
    assert _code(response) == "unavailable"

    # Nothing moved, and nothing was reserved.
    assert _refunded_total(migrator_engine, payment_id) == 0
    assert _refund_rows(migrator_engine, payment_id) == []


def test_a_limiter_failure_leaks_no_internal_detail(
    lenient_client, keys, make_payment, monkeypatch
):
    payment_id = make_payment()

    def broken(*args, **kwargs):
        raise SQLAlchemyError(
            "connection to server at 127.0.0.1 port 55434 failed"
        )

    monkeypatch.setattr(
        throttle_service, "observe_bucket", broken
    )

    response = _refund(lenient_client, keys.full, payment_id)

    assert response.status_code == 503, response.text

    body = response.text.lower()

    for leak in (
        "traceback",
        "sqlalchemy",
        "psycopg",
        "request_throttle_attempts",
        "127.0.0.1",
        "55434",
        "unreachable",
        "connection to server",
    ):
        assert leak not in body, f"{leak!r} leaked into a 503"


def test_the_limiter_can_be_switched_off_deliberately(
    client,
    keys,
    make_payment,
    monkeypatch,
    refund_settings,
    migrator_engine,
    tenants,
):
    """Switchable for an operational incident, exactly as
    `sandbox_refunds_enabled` is -- and off means unmetered, so
    the event and the metric exist to make that visible rather
    than silent.
    """

    monkeypatch.setattr(
        throttle_service,
        "get_settings",
        lambda: _Shim(
            refund_settings,
            refund_rate_limit_enabled=False,
            refund_payment_rate_ceiling=1,
        ),
    )

    payment_id = make_payment()

    # The ceiling is one, so with the limiter on the second
    # request would be refused. It is off, so both are admitted.
    assert _refund(client, keys.full, payment_id).status_code == 201
    assert _refund(client, keys.full, payment_id).status_code == 201

    # And nothing was recorded, because nothing was measured.
    assert (
        _throttle_rows(
            migrator_engine, tenants.primary.organization_id
        )
        == []
    )
