"""The complete sandbox payment lifecycle against real PostgreSQL.

Phase 7G.15. Explicit opt-in only, against the independently
attested disposable lab.

This is the file the phase is really about. Everything in the
chain is real at once:

    a real HTTP request with a real session cookie and a real
    CSRF token, a real RBAC check, a real order row, a real
    adapter call, a real ownership claim, a real database
    trigger, a real HMAC-signed webhook delivered over HTTP to
    the real verifier application, a real unique-constrained
    inbox insert, and a real state transition recorded in
    append-only history.

Nothing is stubbed. No provider is contacted -- the adapter is
the in-process simulator, which is the only provider this build
has -- and no real money exists anywhere in it.

Two applications run side by side, as they would in a
deployment: the merchant application, which holds the runtime
database identity and no key, and the verifier application,
which holds the credential-read identity and the keys and no
merchant configuration.

Five tenants, one per deterministic provider scenario, because
the simulator fixes its behaviour at construction and the
resolver caches one simulator per tenant. The scenario is stored
on ``provider_accounts`` by the operator, never chosen by a
request.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from app.api import payments as payments_api
from app.api.dependencies import get_db
from app.core.config import get_settings
from app.core.key_management import parse_keyring
from app.core.local_kms_backend import parse_kek_ring
from app.core.security import hash_secure_token
from app.credentials.provider_credential_policy import (
    endpoint_token_digest,
    generate_endpoint_token,
    provider_credential_aad,
)
from app.payments import provider_resolution
from app.services import (
    payment_attempt_idempotency,
    payment_attempts,
    payment_initiation,
    payment_transitions,
    provider_event_processing,
)
from app.services.session_csrf import csrf_token_for_session
from app.verifier_main import create_verifier_app
from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_LIFECYCLE_TEST_DB"

SCHEMA = "payflow"

PROVIDER_CODE = "sandbox_sim"

AMOUNT = 149900

CURRENCY = "INR"


def _key() -> str:
    return (
        base64.urlsafe_b64encode(secrets.token_bytes(32))
        .decode("ascii")
        .rstrip("=")
    )


LAB_KEY_ENCODED = _key()
LAB_KEK_ENCODED = _key()

LAB_KEYRING = parse_keyring(f"lck1:{LAB_KEY_ENCODED}", "lck1")
LAB_KEK_RING = parse_kek_ring(f"lkk1:{LAB_KEK_ENCODED}", "lkk1")


#: One tenant per scenario. Keyed by the name used throughout.
SCENARIOS = {
    "pending": "pending",
    "success": "success",
    "declined": "declined",
    "timeout": "timeout_after_accept",
    "outage": "unavailable_before_accept",
}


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
# Settings. The flags are configuration, so they are supplied as
# configuration rather than by patching a decision.
# ---------------------------------------------------------------


class _Shim:
    """Real settings with the two feature flags turned on.

    Every other value is the real one, so nothing here can mask
    a misconfiguration that a deployment would hit.
    """

    def __init__(self, real, **overrides):
        self._real = real
        self._overrides = overrides

    def __getattr__(self, name):
        if name in self._overrides:
            return self._overrides[name]

        return getattr(self._real, name)


_SETTINGS_MODULES = (
    payments_api,
    payment_initiation,
    payment_attempts,
    payment_attempt_idempotency,
    payment_transitions,
    provider_event_processing,
    provider_resolution,
)


@pytest.fixture(scope="module", autouse=True)
def lifecycle_settings():
    shim = _Shim(
        get_settings(),
        sandbox_payment_attempts_enabled=True,
        payment_transitions_enabled=True,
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
    """Discard simulated provider records between tests.

    The simulator is the provider's own side of the world, so
    one test's payments must not be visible to another's
    reconciliation.
    """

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
# Committed fixtures. The routes commit, so these cannot live in
# a rolled-back transaction.
# ---------------------------------------------------------------


def _insert_tenant(connection, *, name, scenario):
    organization_id = uuid.uuid4()
    user_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    session_token = secrets.token_urlsafe(32)
    viewer_token = secrets.token_urlsafe(32)

    now = datetime.now(timezone.utc)

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.organizations "
            "(id, name, slug, status, created_at) VALUES "
            "(:id, :name, :slug, 'active', :now)"
        ),
        {
            "id": organization_id,
            "name": f"lifecycle-{name}",
            "slug": f"lifecycle-{name}-{organization_id.hex[:8]}",
            "now": now,
        },
    )

    for identifier, role, token in (
        (user_id, "owner", session_token),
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
                "email": f"{identifier.hex[:12]}@lifecycle.test",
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

    # `get_accessible_organization` joins MerchantProfile, so a
    # tenant without one is not accessible to any actor. That is
    # the real authorization path, so the fixture satisfies it
    # rather than working around it.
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
            "name": f"lifecycle-{name}",
            "now": now,
        },
    )

    # The operator activates the provider. A tenant cannot do
    # this: payflow_runtime holds SELECT on this table only.
    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.provider_accounts "
            "(organization_id, provider_code, "
            "provider_account_ref, environment, status, "
            "payment_scenario, refund_scenario, created_at) "
            "VALUES (:org, :code, :ref, 'sandbox', 'active', "
            ":scenario, 'success', :now)"
        ),
        {
            "org": organization_id,
            "code": PROVIDER_CODE,
            "ref": f"acct_{name}",
            "scenario": scenario,
            "now": now,
        },
    )

    return SimpleNamespace(
        name=name,
        organization_id=organization_id,
        user_id=user_id,
        session_token=session_token,
        viewer_id=viewer_id,
        viewer_token=viewer_token,
        account_ref=f"acct_{name}",
    )


def _provision_endpoint(connection, *, organization_id, account_ref):
    """One active, envelope-sealed credential for one endpoint.

    Sealed with the envelope scheme of Phase 7G.14, because that
    is what a credential provisioned today looks like.
    """

    activated_at = datetime.now(timezone.utc) - timedelta(days=1)

    token = generate_endpoint_token()
    endpoint_id = uuid.uuid4()
    credential_id = uuid.uuid4()
    secret = secrets.token_bytes(32)

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.provider_webhook_endpoints "
            "(id, organization_id, provider_code, "
            "provider_account_ref, endpoint_token_sha256, "
            "status, created_at) VALUES (:id, :org, :code, "
            ":ref, :digest, 'active', :now)"
        ),
        {
            "id": endpoint_id,
            "org": organization_id,
            "code": PROVIDER_CODE,
            "ref": account_ref,
            "digest": endpoint_token_digest(token),
            "now": activated_at,
        },
    )

    sealed = LAB_KEYRING.seal(
        plaintext=secret,
        aad=provider_credential_aad(
            organization_id=organization_id,
            provider_code=PROVIDER_CODE,
            provider_account_ref=account_ref,
            endpoint_id=endpoint_id,
            credential_id=credential_id,
            version=1,
        ),
    )

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.provider_webhook_credentials "
            "(id, organization_id, endpoint_id, version, status, "
            "key_id, nonce, ciphertext, aad_sha256, "
            "provisioned_by, created_at, activated_at) VALUES "
            "(:id, :org, :endpoint, 1, 'active', :key_id, "
            ":nonce, :ciphertext, :aad, 'lab_fixture', "
            ":now, :now)"
        ),
        {
            "id": credential_id,
            "org": organization_id,
            "endpoint": endpoint_id,
            "key_id": sealed.key_id,
            "nonce": sealed.nonce,
            "ciphertext": sealed.ciphertext,
            "aad": sealed.aad_sha256,
            "now": activated_at,
        },
    )

    return SimpleNamespace(
        endpoint_id=endpoint_id,
        token=token,
        secret=secret,
        url=f"/api/v1/provider-webhooks/{token}",
    )


#: Deletion order for teardown. Children before parents, and the
#: ownership registry before the attempts its deferred foreign
#: key points at.
_CLEANUP = (
    ("payment_audit_events", "organization_id"),
    ("payment_attempt_transitions", "organization_id"),
    ("provider_event_inbox", "organization_id"),
    ("payment_attempt_idempotency_records", "organization_id"),
    ("payment_reference_registry", "organization_id"),
    ("payment_attempts", "organization_id"),
    ("payment_idempotency_records", "organization_id"),
    ("payment_orders", "organization_id"),
    ("provider_webhook_credentials", "organization_id"),
    ("provider_webhook_endpoints", "organization_id"),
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
        for name, scenario in SCENARIOS.items():
            tenant = _insert_tenant(
                connection,
                name=name,
                scenario=scenario,
            )

            tenant.endpoint = _provision_endpoint(
                connection,
                organization_id=tenant.organization_id,
                account_ref=tenant.account_ref,
            )

            created[name] = tenant

    try:
        yield created
    finally:
        organizations = [
            tenant.organization_id for tenant in created.values()
        ]

        users = [
            identifier
            for tenant in created.values()
            for identifier in (tenant.user_id, tenant.viewer_id)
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


@pytest.fixture
def order(migrator_engine, tenants):
    """Create one open order for a named tenant, then remove it."""

    created = []

    def make(name, *, amount=AMOUNT):
        tenant = tenants[name]
        order_id = uuid.uuid4()

        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.payment_orders "
                    "(id, organization_id, "
                    "merchant_order_reference, "
                    "amount_minor_units, currency, status, "
                    "created_at) VALUES (:id, :org, :ref, "
                    ":amount, :currency, 'open', :now)"
                ),
                {
                    "id": order_id,
                    "org": tenant.organization_id,
                    "ref": f"ord-{order_id.hex[:12]}",
                    "amount": amount,
                    "currency": CURRENCY,
                    "now": datetime.now(timezone.utc),
                },
            )

        created.append((tenant.organization_id, order_id))

        return order_id

    yield make

    with migrator_engine.begin() as connection:
        for organization_id, order_id in created:
            for table, column in (
                ("payment_audit_events", "related_order_id"),
                ("payment_attempt_transitions", None),
                (
                    "payment_attempt_idempotency_records",
                    "order_id",
                ),
                ("payment_reference_registry", None),
                ("payment_attempts", "order_id"),
                ("payment_orders", "id"),
            ):
                if table == "payment_attempt_transitions":
                    connection.execute(
                        text(
                            f"DELETE FROM {SCHEMA}.{table} "
                            "WHERE attempt_id IN ("
                            f"SELECT id FROM {SCHEMA}."
                            "payment_attempts "
                            "WHERE order_id = :order)"
                        ),
                        {"order": order_id},
                    )
                elif table == "payment_reference_registry":
                    connection.execute(
                        text(
                            f"DELETE FROM {SCHEMA}.{table} "
                            "WHERE owner_attempt_id IN ("
                            f"SELECT id FROM {SCHEMA}."
                            "payment_attempts "
                            "WHERE order_id = :order)"
                        ),
                        {"order": order_id},
                    )
                else:
                    connection.execute(
                        text(
                            f"DELETE FROM {SCHEMA}.{table} "
                            f"WHERE {column} = :order"
                        ),
                        {"order": order_id},
                    )


# ---------------------------------------------------------------
# The two applications
# ---------------------------------------------------------------


@pytest.fixture(scope="module")
def merchant_client(runtime_engine):
    factory = sessionmaker(
        bind=runtime_engine,
        expire_on_commit=False,
    )

    application = FastAPI()
    application.include_router(payments_api.router)

    def session_override():
        session = factory()

        try:
            yield session
        finally:
            session.close()

    application.dependency_overrides[get_db] = session_override

    with TestClient(application) as client:
        yield client


def _verifier_settings():
    from app.core.verifier_config import VerifierSettings

    return VerifierSettings(
        app_env="development",
        provider_webhook_ingestion_enabled=True,
        sandbox_payment_attempts_enabled=True,
        provider_credential_encryption_keys=SecretStr(
            f"lck1:{LAB_KEY_ENCODED}"
        ),
        provider_credential_active_key_id="lck1",
        provider_credential_kms_backend="local",
        provider_credential_kek_keys=SecretStr(
            f"lkk1:{LAB_KEK_ENCODED}"
        ),
        provider_credential_active_kek_id="lkk1",
        provider_webhook_verifier_database_url=os.environ.get(
            "PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL"
        ),
        provider_webhook_ingest_database_url=os.environ.get(
            "PROVIDER_WEBHOOK_INGEST_DATABASE_URL"
        ),
    )


@pytest.fixture(scope="module")
def verifier_client():
    from app.core import verifier_config

    settings = _verifier_settings()

    original = verifier_config.get_verifier_settings

    verifier_config.get_verifier_settings = lambda: settings

    from app.api import provider_webhooks as route_module

    route_original = route_module.get_settings
    route_module.get_settings = lambda: settings

    try:
        # Passed explicitly. `verifier_main` imported
        # `get_verifier_settings` into its own namespace, so
        # patching the configuration module would not reach it
        # -- and a test that patched the wrong name would be
        # exercising the real environment by accident.
        application = create_verifier_app(settings)

        with TestClient(application) as client:
            yield client
    finally:
        verifier_config.get_verifier_settings = original
        route_module.get_settings = route_original


# ---------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------


def _headers(tenant, *, viewer=False, idempotency_key=None):
    token = (
        tenant.viewer_token if viewer else tenant.session_token
    )

    headers = {
        "Cookie": f"payflow_session={token}",
        "X-CSRF-Token": csrf_token_for_session(token),
    }

    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key

    return headers


def _initiate(client, tenant, order_id, key, *, viewer=False):
    return client.post(
        f"/api/v1/organizations/{tenant.organization_id}"
        f"/payment-orders/{order_id}/payments",
        headers=_headers(
            tenant,
            viewer=viewer,
            idempotency_key=key,
        ),
    )


def _synchronize(client, tenant, attempt_id, *, viewer=False):
    return client.post(
        f"/api/v1/organizations/{tenant.organization_id}"
        f"/payment-attempts/{attempt_id}/synchronize",
        headers=_headers(tenant, viewer=viewer),
    )


def _read_attempt(client, tenant, attempt_id, *, viewer=False):
    token = (
        tenant.viewer_token if viewer else tenant.session_token
    )

    return client.get(
        f"/api/v1/organizations/{tenant.organization_id}"
        f"/payment-attempts/{attempt_id}",
        headers={"Cookie": f"payflow_session={token}"},
    )


def _read_order(client, tenant, order_id):
    return client.get(
        f"/api/v1/organizations/{tenant.organization_id}"
        f"/payment-orders/{order_id}/payments",
        headers={
            "Cookie": f"payflow_session={tenant.session_token}"
        },
    )


def _sign(secret, timestamp, raw):
    message = b"v1." + timestamp.encode("ascii") + b"." + raw

    return "v1=" + hmac.new(
        secret,
        message,
        hashlib.sha256,
    ).hexdigest()


def _deliver(
    client,
    tenant,
    *,
    event_type,
    object_id,
    event_id=None,
    occurred_at=None,
):
    """Deliver one genuinely signed webhook over HTTP."""

    payload = {
        "event_id": event_id or ("evt_" + uuid.uuid4().hex),
        "organization_id": str(tenant.organization_id),
        "provider_code": PROVIDER_CODE,
        "event_type": event_type,
        "provider_object_id": object_id,
        "occurred_at": occurred_at or (int(time.time()) - 5),
    }

    raw = json.dumps(payload).encode("utf-8")
    timestamp = str(int(time.time()))

    return client.post(
        tenant.endpoint.url,
        content=raw,
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(len(raw)),
            "X-Payflow-Timestamp": timestamp,
            "X-Payflow-Signature": _sign(
                tenant.endpoint.secret,
                timestamp,
                raw,
            ),
        },
    )


def _query(migrator_engine, sql, **params):
    with migrator_engine.begin() as connection:
        return connection.execute(text(sql), params).fetchall()


# ---------------------------------------------------------------
# 1. The whole lifecycle, once, end to end
# ---------------------------------------------------------------


def test_the_complete_sandbox_lifecycle(
    merchant_client,
    verifier_client,
    migrator_engine,
    tenants,
    order,
):
    """Order, attempt, provider response, webhook, transition.

    The one test the phase exists to make possible. Every step
    is a real request against a real database.
    """

    tenant = tenants["pending"]
    order_id = order("pending")
    key = "LIFECYCLE_PENDING_000001"

    # --- initiation ------------------------------------------
    created = _initiate(merchant_client, tenant, order_id, key)

    assert created.status_code == 201, created.text

    body = created.json()

    assert body["outcome"] == "created"
    assert body["provider_code"] == PROVIDER_CODE
    assert body["status"] == "processing"
    assert body["attempt_number"] == 1

    reference = body["provider_payment_id"]
    attempt_id = body["attempt_id"]

    assert reference.startswith("sim_pay_")

    # The amount came from the stored order, not the request.
    stored = _query(
        migrator_engine,
        f"SELECT amount_minor_units, currency, provider_code, "
        f"status, provider_payment_id FROM {SCHEMA}."
        "payment_attempts WHERE id = :id",
        id=uuid.UUID(attempt_id),
    )

    assert stored == [
        (AMOUNT, CURRENCY, PROVIDER_CODE, "processing", reference)
    ]

    # The ownership registry claimed it, for this attempt only.
    claims = _query(
        migrator_engine,
        "SELECT state, owner_attempt_id FROM "
        f"{SCHEMA}.payment_reference_registry "
        "WHERE organization_id = :org "
        "AND provider_payment_id = :reference",
        org=tenant.organization_id,
        reference=reference,
    )

    assert claims == [("claimed", uuid.UUID(attempt_id))]

    # The provider's own answer is in the history, as a fetch.
    history = _query(
        migrator_engine,
        "SELECT from_status, to_status, trigger, reason FROM "
        f"{SCHEMA}.payment_attempt_transitions "
        "WHERE attempt_id = :id ORDER BY occurred_at",
        id=uuid.UUID(attempt_id),
    )

    assert history == [
        (
            "created",
            "processing",
            "provider_fetch",
            "provider_reported",
        )
    ]

    # --- the provider delivers a webhook ---------------------
    delivered = _deliver(
        verifier_client,
        tenant,
        event_type="payment.succeeded",
        object_id=reference,
    )

    assert delivered.status_code == 202, delivered.text

    evidence = delivered.json()

    assert evidence["provider_authenticated"] is True
    # Recording a delivery is still not authority to move a
    # payment, and the response says so.
    assert evidence["state_transition_authorized"] is False

    # Nothing moved on its own.
    assert _query(
        migrator_engine,
        f"SELECT status FROM {SCHEMA}.payment_attempts "
        "WHERE id = :id",
        id=uuid.UUID(attempt_id),
    ) == [("processing",)]

    # --- the merchant asks us to look ------------------------
    synchronized = _synchronize(
        merchant_client,
        tenant,
        attempt_id,
    )

    assert synchronized.status_code == 200, synchronized.text

    refreshed = synchronized.json()

    assert refreshed["applied"] == 1
    assert refreshed["changed"] is True
    assert refreshed["status"] == "succeeded"
    assert refreshed["order_status"] == "paid"

    # --- the recorded result ---------------------------------
    history = _query(
        migrator_engine,
        "SELECT from_status, to_status, trigger, reason, "
        f"evidence_id FROM {SCHEMA}.payment_attempt_transitions "
        "WHERE attempt_id = :id ORDER BY occurred_at",
        id=uuid.UUID(attempt_id),
    )

    assert [row[:4] for row in history] == [
        (
            "created",
            "processing",
            "provider_fetch",
            "provider_reported",
        ),
        (
            "processing",
            "succeeded",
            "provider_event",
            "provider_reported",
        ),
    ]

    # The second transition cites the inbox row it came from.
    inbox = _query(
        migrator_engine,
        f"SELECT id, status, processed_at FROM {SCHEMA}."
        "provider_event_inbox WHERE organization_id = :org "
        "AND provider_object_id = :reference",
        org=tenant.organization_id,
        reference=reference,
    )

    assert len(inbox) == 1
    assert str(inbox[0][0]) == history[1][4]

    # The inbox is never rewritten by the thing that reacts
    # to it.
    assert inbox[0][1] == "received"
    assert inbox[0][2] is None

    # --- the merchant reads its own payment ------------------
    view = _read_attempt(merchant_client, tenant, attempt_id)

    assert view.status_code == 200

    assert view.json()["status"] == "succeeded"
    assert view.json()["provider_payment_id"] == reference
    assert len(view.json()["transitions"]) == 2

    order_view = _read_order(merchant_client, tenant, order_id)

    assert order_view.status_code == 200
    assert order_view.json()["derived_status"] == "paid"
    assert len(order_view.json()["attempts"]) == 1


# ---------------------------------------------------------------
# 2. Idempotency and the duplicate-charge rules
# ---------------------------------------------------------------


def test_the_same_key_replays_without_a_second_payment(
    merchant_client,
    migrator_engine,
    tenants,
    order,
):
    tenant = tenants["success"]
    order_id = order("success")
    key = "LIFECYCLE_REPLAY_000001"

    first = _initiate(merchant_client, tenant, order_id, key)

    assert first.status_code == 201

    second = _initiate(merchant_client, tenant, order_id, key)

    assert second.status_code == 200
    assert second.json()["outcome"] == "replayed"
    assert (
        second.json()["attempt_id"] == first.json()["attempt_id"]
    )

    attempts = _query(
        migrator_engine,
        f"SELECT count(*) FROM {SCHEMA}.payment_attempts "
        "WHERE order_id = :order",
        order=order_id,
    )

    assert attempts == [(1,)]


def test_a_second_key_cannot_open_a_second_payment(
    merchant_client,
    migrator_engine,
    tenants,
    order,
):
    """One live attempt per order, enforced before the call.

    The refusal happens in phase one, so the provider is never
    contacted a second time.
    """

    tenant = tenants["success"]
    order_id = order("success")

    first = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_SECOND_KEY_0001",
    )

    assert first.status_code == 201

    second = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_SECOND_KEY_0002",
    )

    assert second.status_code == 409

    assert _query(
        migrator_engine,
        f"SELECT count(*) FROM {SCHEMA}.payment_attempts "
        "WHERE order_id = :order",
        order=order_id,
    ) == [(1,)]


def test_the_same_key_against_another_order_conflicts(
    merchant_client,
    tenants,
    order,
):
    tenant = tenants["success"]
    first_order = order("success")
    second_order = order("success")
    key = "LIFECYCLE_CROSS_ORDER_001"

    assert (
        _initiate(
            merchant_client,
            tenant,
            first_order,
            key,
        ).status_code
        == 201
    )

    reused = _initiate(
        merchant_client,
        tenant,
        second_order,
        key,
    )

    assert reused.status_code == 409


def test_a_declined_payment_is_recorded_as_a_failed_attempt(
    merchant_client,
    migrator_engine,
    tenants,
    order,
):
    """The provider created an object and refused it.

    The simulator stores its record before raising, which is
    what a real gateway does for a decline, so the payment
    object exists with state failed. Recording it is right: the
    reference ties our row to theirs and the merchant can see
    the refusal. Reporting it as a *decline* rather than a
    creation is also right, because the money did not move.
    """

    tenant = tenants["declined"]
    order_id = order("declined")

    response = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_DECLINED_00001",
    )

    assert response.status_code == 402, response.text

    body = response.json()

    assert body["outcome"] == "declined"
    assert body["status"] == "failed"
    assert body["attempt_id"] is not None
    assert body["provider_payment_id"].startswith("sim_pay_")

    assert _query(
        migrator_engine,
        f"SELECT status, provider_payment_id FROM "
        f"{SCHEMA}.payment_attempts WHERE order_id = :order",
        order=order_id,
    ) == [("failed", body["provider_payment_id"])]

    # The reservation completed: there is an attempt for it.
    assert _query(
        migrator_engine,
        f"SELECT status FROM {SCHEMA}."
        "payment_attempt_idempotency_records "
        "WHERE order_id = :order",
        order=order_id,
    ) == [("completed",)]

    # The refusal is in the history as the provider's own
    # answer, not as a merchant action.
    assert _query(
        migrator_engine,
        "SELECT from_status, to_status, trigger, reason FROM "
        f"{SCHEMA}.payment_attempt_transitions "
        "WHERE attempt_id = :id",
        id=uuid.UUID(body["attempt_id"]),
    ) == [
        (
            "created",
            "failed",
            "provider_fetch",
            "provider_declined",
        )
    ]

    # A failed attempt does not block the order, so the merchant
    # may try again with a new key.
    retry = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_DECLINED_00002",
    )

    assert retry.status_code == 402
    assert retry.json()["attempt_number"] == 2


def test_a_timeout_after_acceptance_is_reconciled_not_retried(
    merchant_client,
    migrator_engine,
    tenants,
    order,
):
    """The provider accepted and then the call failed.

    The simulator stores its record before raising, so a
    reconciliation finds the original payment and it is recorded
    exactly once. No second create_payment happens.
    """

    tenant = tenants["timeout"]
    order_id = order("timeout")

    response = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_TIMEOUT_000001",
    )

    assert response.status_code == 201, response.text
    assert response.json()["status"] == "processing"

    reference = response.json()["provider_payment_id"]

    assert _query(
        migrator_engine,
        f"SELECT count(*) FROM {SCHEMA}.payment_attempts "
        "WHERE order_id = :order",
        order=order_id,
    ) == [(1,)]

    assert _query(
        migrator_engine,
        "SELECT count(*) FROM "
        f"{SCHEMA}.payment_reference_registry "
        "WHERE provider_payment_id = :reference",
        reference=reference,
    ) == [(1,)]


def test_an_unknown_outcome_blocks_the_order(
    merchant_client,
    migrator_engine,
    tenants,
    order,
):
    """The call failed before acceptance, which proves nothing.

    `sandbox_provider` is explicit that the absence of a record
    is not proof that money did not move, so the reservation is
    marked unresolved and the order stays blocked -- including
    against a *different* idempotency key, which is the rule
    that actually prevents the duplicate charge.
    """

    tenant = tenants["outage"]
    order_id = order("outage")

    response = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_OUTAGE_0000001",
    )

    assert response.status_code == 409, response.text
    assert "unresolved" in response.json()["detail"]

    assert _query(
        migrator_engine,
        f"SELECT status FROM {SCHEMA}."
        "payment_attempt_idempotency_records "
        "WHERE order_id = :order",
        order=order_id,
    ) == [("requires_reconciliation",)]

    assert _query(
        migrator_engine,
        f"SELECT count(*) FROM {SCHEMA}.payment_attempts "
        "WHERE order_id = :order",
        order=order_id,
    ) == [(0,)]

    # A different key must not start a second payment.
    second = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_OUTAGE_0000002",
    )

    assert second.status_code == 409

    assert _query(
        migrator_engine,
        f"SELECT count(*) FROM {SCHEMA}."
        "payment_attempt_idempotency_records "
        "WHERE order_id = :order",
        order=order_id,
    ) == [(1,)]

    # Retrying the SAME key reconciles rather than creating.
    # The simulator still has no record, so the answer is the
    # same and the block holds.
    resumed = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_OUTAGE_0000001",
    )

    assert resumed.status_code == 409

    assert _query(
        migrator_engine,
        f"SELECT count(*) FROM {SCHEMA}.payment_attempts "
        "WHERE order_id = :order",
        order=order_id,
    ) == [(0,)]


def test_a_provider_less_attempt_cannot_jump_an_initiation(
    runtime_engine,
    migrator_engine,
    tenants,
    order,
):
    """Both creation paths respect the same reservation.

    The legacy provider-less creator would otherwise consume the
    order's one live-attempt slot while a real provider payment
    was in flight.
    """

    from app.payments.attempt_idempotency import CreateAttemptIntent

    tenant = tenants["outage"]
    order_id = order("outage")

    factory = sessionmaker(bind=runtime_engine)

    # Leave a reservation behind by driving the unresolved path.
    with factory() as session:
        with pytest.raises(
            payment_initiation.InitiationRequiresReconciliation
        ):
            payment_initiation.initiate_provider_payment(
                session,
                actor_user_id=tenant.user_id,
                organization_id=tenant.organization_id,
                order_id=order_id,
                idempotency_key="LIFECYCLE_BLOCK_0000001",
            )

        session.rollback()

    with factory() as session:
        from app.core.tenant_context import bind_tenant

        bind_tenant(session, tenant.organization_id)

        with pytest.raises(
            payment_attempt_idempotency.AttemptIdempotencyKeyConflict
        ):
            payment_attempt_idempotency.create_sandbox_payment_attempt_idempotent(
                session,
                actor_user_id=tenant.user_id,
                intent=CreateAttemptIntent(
                    organization_id=tenant.organization_id,
                    order_id=order_id,
                    idempotency_key="LIFECYCLE_LEGACY_0000001",
                ),
            )

        session.rollback()

    assert _query(
        migrator_engine,
        f"SELECT count(*) FROM {SCHEMA}.payment_attempts "
        "WHERE order_id = :order",
        order=order_id,
    ) == [(0,)]


# ---------------------------------------------------------------
# 3. Concurrency
# ---------------------------------------------------------------


def test_two_concurrent_initiations_produce_one_payment(
    runtime_engine,
    migrator_engine,
    tenants,
    order,
):
    """Two keys, two threads, one order.

    Exactly one may reach the provider. The loser is refused in
    phase one, before any call, which is what makes this a
    duplicate-charge control rather than a cleanup.
    """

    tenant = tenants["success"]
    order_id = order("success")

    factory = sessionmaker(bind=runtime_engine)

    barrier = threading.Barrier(2)
    results = {}

    def attempt(label, key):
        barrier.wait(timeout=20)

        with factory() as session:
            try:
                receipt = (
                    payment_initiation.initiate_provider_payment(
                        session,
                        actor_user_id=tenant.user_id,
                        organization_id=tenant.organization_id,
                        order_id=order_id,
                        idempotency_key=key,
                    )
                )

                results[label] = receipt.outcome.value

            except Exception as error:
                session.rollback()
                results[label] = type(error).__name__

    threads = [
        threading.Thread(
            target=attempt,
            args=(label, key),
        )
        for label, key in (
            ("first", "LIFECYCLE_RACE_00000001"),
            ("second", "LIFECYCLE_RACE_00000002"),
        )
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=40)

    outcomes = sorted(results.values())

    assert "created" in outcomes, results
    assert len(outcomes) == 2

    # The other one was refused, by whichever of the two
    # serialising mechanisms got there first.
    assert outcomes.count("created") == 1, results

    assert _query(
        migrator_engine,
        f"SELECT count(*) FROM {SCHEMA}.payment_attempts "
        "WHERE order_id = :order",
        order=order_id,
    ) == [(1,)]

    assert _query(
        migrator_engine,
        "SELECT count(*) FROM "
        f"{SCHEMA}.payment_reference_registry "
        "WHERE organization_id = :org",
        org=tenant.organization_id,
    )[0][0] >= 1


def test_two_concurrent_synchronizations_apply_once(
    merchant_client,
    verifier_client,
    runtime_engine,
    migrator_engine,
    tenants,
    order,
):
    """One transition, however many callers ask at once.

    The append-only history's unique constraint is the guarantee,
    so the loser is told it lost rather than applying a decision
    planned against state that has changed.
    """

    tenant = tenants["pending"]
    order_id = order("pending")

    created = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_SYNCRACE_00001",
    )

    assert created.status_code == 201

    reference = created.json()["provider_payment_id"]
    attempt_id = uuid.UUID(created.json()["attempt_id"])

    assert (
        _deliver(
            verifier_client,
            tenant,
            event_type="payment.succeeded",
            object_id=reference,
        ).status_code
        == 202
    )

    factory = sessionmaker(bind=runtime_engine)

    barrier = threading.Barrier(2)
    results = {}

    def refresh(label):
        barrier.wait(timeout=20)

        with factory() as session:
            try:
                receipt = provider_event_processing.synchronize_payment_attempt(
                    session,
                    actor_user_id=tenant.user_id,
                    organization_id=tenant.organization_id,
                    attempt_id=attempt_id,
                )

                session.commit()

                results[label] = (
                    "applied" if receipt.changed else "no_change"
                )

            except Exception as error:
                session.rollback()
                results[label] = type(error).__name__

    threads = [
        threading.Thread(target=refresh, args=(label,))
        for label in ("first", "second")
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=40)

    assert len(results) == 2, results
    assert "applied" in results.values(), results

    rows = _query(
        migrator_engine,
        "SELECT count(*) FROM "
        f"{SCHEMA}.payment_attempt_transitions "
        "WHERE attempt_id = :id AND to_status = 'succeeded'",
        id=attempt_id,
    )

    assert rows == [(1,)]


# ---------------------------------------------------------------
# 4. Tenant isolation
# ---------------------------------------------------------------


def test_another_tenant_cannot_read_a_payment(
    merchant_client,
    tenants,
    order,
):
    owner = tenants["success"]
    other = tenants["pending"]

    order_id = order("success")

    created = _initiate(
        merchant_client,
        owner,
        order_id,
        "LIFECYCLE_ISOLATION_0001",
    )

    assert created.status_code == 201

    attempt_id = created.json()["attempt_id"]

    # The other tenant's own organization path: not their row.
    assert (
        _read_attempt(
            merchant_client,
            other,
            attempt_id,
        ).status_code
        == 404
    )

    # And naming the owner's organization does not help, because
    # the actor is not a member of it.
    stolen = merchant_client.get(
        f"/api/v1/organizations/{owner.organization_id}"
        f"/payment-attempts/{attempt_id}",
        headers={
            "Cookie": f"payflow_session={other.session_token}"
        },
    )

    assert stolen.status_code == 404


def test_another_tenant_cannot_synchronize_a_payment(
    merchant_client,
    tenants,
    order,
):
    owner = tenants["success"]
    other = tenants["pending"]

    order_id = order("success")

    created = _initiate(
        merchant_client,
        owner,
        order_id,
        "LIFECYCLE_ISOLATION_0002",
    )

    assert created.status_code == 201

    attempt_id = created.json()["attempt_id"]

    stolen = merchant_client.post(
        f"/api/v1/organizations/{owner.organization_id}"
        f"/payment-attempts/{attempt_id}/synchronize",
        headers=_headers(other),
    )

    assert stolen.status_code == 404


def test_another_tenants_event_moves_nothing(
    merchant_client,
    verifier_client,
    migrator_engine,
    tenants,
    order,
):
    """A verified event is bound to the tenant that signed it.

    Tenant B signs an authentic event naming tenant A's
    reference. The signature is valid, the delivery is recorded
    against B, and A's payment does not move -- because the
    lookup is tenant-qualified and the inbox row belongs to B.
    """

    owner = tenants["pending"]
    other = tenants["success"]

    order_id = order("pending")

    created = _initiate(
        merchant_client,
        owner,
        order_id,
        "LIFECYCLE_FOREIGN_EVT_01",
    )

    assert created.status_code == 201

    reference = created.json()["provider_payment_id"]
    attempt_id = created.json()["attempt_id"]

    delivered = _deliver(
        verifier_client,
        other,
        event_type="payment.succeeded",
        object_id=reference,
    )

    assert delivered.status_code == 202

    refreshed = _synchronize(merchant_client, owner, attempt_id)

    assert refreshed.status_code == 200
    assert refreshed.json()["applied"] == 0
    assert refreshed.json()["status"] == "processing"

    assert _query(
        migrator_engine,
        f"SELECT status FROM {SCHEMA}.payment_attempts "
        "WHERE id = :id",
        id=uuid.UUID(attempt_id),
    ) == [("processing",)]


def test_a_reference_cannot_be_claimed_by_two_tenants(
    runtime_engine,
    tenants,
):
    """One provider reference names one object at the provider.

    Two tenants claiming it is a contradiction, and the database
    refuses it rather than leaving the application to notice.
    """

    first = tenants["success"]
    second = tenants["pending"]

    reference = "sim_pay_" + uuid.uuid4().hex

    factory = sessionmaker(bind=runtime_engine)

    from app.core.tenant_context import bind_tenant

    with factory() as session:
        bind_tenant(session, first.organization_id)

        session.execute(
            text(
                f"INSERT INTO {SCHEMA}."
                "payment_reference_registry "
                "(organization_id, provider_code, "
                "provider_payment_id, state, owner_attempt_id) "
                "VALUES (:org, :code, :reference, 'claimed', "
                ":owner)"
            ),
            {
                "org": first.organization_id,
                "code": PROVIDER_CODE,
                "reference": reference,
                "owner": uuid.uuid4(),
            },
        )

        with pytest.raises(Exception) as refused:
            session.execute(
                text(
                    f"INSERT INTO {SCHEMA}."
                    "payment_reference_registry "
                    "(organization_id, provider_code, "
                    "provider_payment_id, state, "
                    "owner_attempt_id) VALUES "
                    "(:org, :code, :reference, 'claimed', "
                    ":owner)"
                ),
                {
                    "org": second.organization_id,
                    "code": PROVIDER_CODE,
                    "reference": reference,
                    "owner": uuid.uuid4(),
                },
            )

        assert refused.value.orig.sqlstate in ("23505", "42501")

        session.rollback()


# ---------------------------------------------------------------
# 5. Database-enforced reference ownership
# ---------------------------------------------------------------


def test_the_runtime_cannot_rewrite_a_provider_reference(
    merchant_client,
    runtime_engine,
    tenants,
    order,
):
    """The write-once property, from the application's identity.

    This is the inverse of the drift detector that Phase 7G.7
    recorded as G16: the database used to permit the merchant
    identity to write and rewrite this column.
    """

    tenant = tenants["success"]
    order_id = order("success")

    created = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_WRITEONCE_0001",
    )

    assert created.status_code == 201

    attempt_id = uuid.UUID(created.json()["attempt_id"])

    factory = sessionmaker(bind=runtime_engine)

    with factory() as session:
        with pytest.raises(ProgrammingError) as refused:
            session.execute(
                text(
                    f"UPDATE {SCHEMA}.payment_attempts "
                    "SET provider_payment_id = :reference "
                    "WHERE id = :id"
                ),
                {
                    "reference": "sim_pay_" + uuid.uuid4().hex,
                    "id": attempt_id,
                },
            )

        assert refused.value.orig.sqlstate == "42501"

        session.rollback()


def test_an_unclaimed_reference_cannot_be_inserted(
    runtime_engine,
    tenants,
    order,
):
    """The trigger refuses a reference the registry does not own.

    Without it, the ownership boundary would be enforced by
    application code alone, which is the finding this phase
    closes.
    """

    tenant = tenants["success"]
    order_id = order("success")

    factory = sessionmaker(bind=runtime_engine)

    from app.core.tenant_context import bind_tenant

    with factory() as session:
        bind_tenant(session, tenant.organization_id)

        with pytest.raises(Exception) as refused:
            session.execute(
                text(
                    f"INSERT INTO {SCHEMA}.payment_attempts "
                    "(id, organization_id, order_id, "
                    "attempt_number, amount_minor_units, "
                    "currency, provider_code, "
                    "provider_payment_id, status) VALUES "
                    "(:id, :org, :order, 1, :amount, "
                    ":currency, :code, :reference, 'created')"
                ),
                {
                    "id": uuid.uuid4(),
                    "org": tenant.organization_id,
                    "order": order_id,
                    "amount": AMOUNT,
                    "currency": CURRENCY,
                    "code": PROVIDER_CODE,
                    "reference": "sim_pay_" + uuid.uuid4().hex,
                },
            )

        assert "ownership registry" in str(refused.value)

        session.rollback()


def test_a_reference_write_without_tenant_context_fails_closed(
    runtime_engine,
    merchant_client,
    tenants,
    order,
):
    """Forgetting to bind the tenant refuses the write.

    The trigger runs as the invoker, so the registry row has to
    be visible under the tenant policy. An unbound context sees
    no claim, so the write is refused instead of succeeding
    unchecked.
    """

    tenant = tenants["success"]
    order_id = order("success")

    created = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_NOCONTEXT_0001",
    )

    assert created.status_code == 201

    reference = created.json()["provider_payment_id"]
    second_order = order("success")

    factory = sessionmaker(bind=runtime_engine)

    with factory() as session:
        # No bind_tenant here, deliberately.
        with pytest.raises(Exception) as refused:
            session.execute(
                text(
                    f"INSERT INTO {SCHEMA}.payment_attempts "
                    "(id, organization_id, order_id, "
                    "attempt_number, amount_minor_units, "
                    "currency, provider_code, "
                    "provider_payment_id, status) VALUES "
                    "(:id, :org, :order, 1, :amount, "
                    ":currency, :code, :reference, 'created')"
                ),
                {
                    "id": uuid.uuid4(),
                    "org": tenant.organization_id,
                    "order": second_order,
                    "amount": AMOUNT,
                    "currency": CURRENCY,
                    "code": PROVIDER_CODE,
                    "reference": reference,
                },
            )

        assert refused.value is not None

        session.rollback()


# ---------------------------------------------------------------
# 6. Events that must do nothing
# ---------------------------------------------------------------


def test_a_refund_event_is_recorded_and_not_applied(
    merchant_client,
    verifier_client,
    migrator_engine,
    tenants,
    order,
):
    """There is no refund state to move, so nothing moves.

    The delivery is still durable evidence, which is what a
    later phase will need.
    """

    tenant = tenants["pending"]
    order_id = order("pending")

    created = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_REFUNDEVT_001",
    )

    assert created.status_code == 201

    attempt_id = created.json()["attempt_id"]

    delivered = _deliver(
        verifier_client,
        tenant,
        event_type="refund.succeeded",
        object_id="sim_ref_" + uuid.uuid4().hex,
    )

    assert delivered.status_code == 202

    refreshed = _synchronize(merchant_client, tenant, attempt_id)

    assert refreshed.status_code == 200
    assert refreshed.json()["applied"] == 0
    assert refreshed.json()["status"] == "processing"


def test_an_event_for_an_unknown_reference_does_nothing(
    verifier_client,
    migrator_engine,
    tenants,
):
    """A verified event with no local owner is left alone.

    `PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md` section 7
    requires exactly this: absence of a local owner is not a
    terminal condition and must never drive a quarantine.
    """

    tenant = tenants["pending"]

    orphan = "sim_pay_" + uuid.uuid4().hex

    delivered = _deliver(
        verifier_client,
        tenant,
        event_type="payment.succeeded",
        object_id=orphan,
    )

    assert delivered.status_code == 202

    rows = _query(
        migrator_engine,
        f"SELECT status, processed_at FROM {SCHEMA}."
        "provider_event_inbox "
        "WHERE organization_id = :org "
        "AND provider_object_id = :reference",
        org=tenant.organization_id,
        reference=orphan,
    )

    assert rows == [("received", None)]


def test_a_contradictory_event_is_refused_loudly(
    merchant_client,
    verifier_client,
    tenants,
    order,
):
    """succeeded then failed is a contradiction, not a late event.

    Dropping it silently would hide either a provider defect or
    corrupted local state.
    """

    tenant = tenants["pending"]
    order_id = order("pending")

    created = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_CONTRADICT_01",
    )

    assert created.status_code == 201

    reference = created.json()["provider_payment_id"]
    attempt_id = created.json()["attempt_id"]

    for event_type in ("payment.succeeded", "payment.failed"):
        assert (
            _deliver(
                verifier_client,
                tenant,
                event_type=event_type,
                object_id=reference,
            ).status_code
            == 202
        )

    refused = _synchronize(merchant_client, tenant, attempt_id)

    assert refused.status_code == 409
    assert "conflict" in refused.json()["detail"].lower()


def test_a_duplicate_event_changes_nothing_twice(
    merchant_client,
    verifier_client,
    migrator_engine,
    tenants,
    order,
):
    tenant = tenants["pending"]
    order_id = order("pending")

    created = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_DUPLICATE_001",
    )

    assert created.status_code == 201

    reference = created.json()["provider_payment_id"]
    attempt_id = created.json()["attempt_id"]

    assert (
        _deliver(
            verifier_client,
            tenant,
            event_type="payment.succeeded",
            object_id=reference,
        ).status_code
        == 202
    )

    first = _synchronize(merchant_client, tenant, attempt_id)

    assert first.status_code == 200
    assert first.json()["applied"] == 1

    second = _synchronize(merchant_client, tenant, attempt_id)

    assert second.status_code == 200
    assert second.json()["applied"] == 0
    assert second.json()["status"] == "succeeded"

    assert _query(
        migrator_engine,
        "SELECT count(*) FROM "
        f"{SCHEMA}.payment_attempt_transitions "
        "WHERE attempt_id = :id",
        id=uuid.UUID(attempt_id),
    ) == [(2,)]


# ---------------------------------------------------------------
# 7. Authorization
# ---------------------------------------------------------------


def test_a_viewer_may_read_and_refresh_but_not_initiate(
    merchant_client,
    verifier_client,
    tenants,
    order,
):
    """`payments.read` authorizes asking, not the transition.

    A viewer can ask us to look at what the provider already
    said. It cannot start a payment, because that is
    `payments.create`.
    """

    tenant = tenants["pending"]
    order_id = order("pending")

    refused = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_VIEWER_000001",
        viewer=True,
    )

    assert refused.status_code == 404

    created = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_VIEWER_000002",
    )

    assert created.status_code == 201

    reference = created.json()["provider_payment_id"]
    attempt_id = created.json()["attempt_id"]

    assert (
        _deliver(
            verifier_client,
            tenant,
            event_type="payment.succeeded",
            object_id=reference,
        ).status_code
        == 202
    )

    assert (
        _read_attempt(
            merchant_client,
            tenant,
            attempt_id,
            viewer=True,
        ).status_code
        == 200
    )

    refreshed = _synchronize(
        merchant_client,
        tenant,
        attempt_id,
        viewer=True,
    )

    assert refreshed.status_code == 200
    assert refreshed.json()["applied"] == 1


def test_an_unauthenticated_request_is_refused(
    merchant_client,
    tenants,
    order,
):
    tenant = tenants["success"]
    order_id = order("success")

    response = merchant_client.post(
        f"/api/v1/organizations/{tenant.organization_id}"
        f"/payment-orders/{order_id}/payments",
        headers={"Idempotency-Key": "LIFECYCLE_ANON_00000001"},
    )

    assert response.status_code == 401


def test_a_missing_csrf_token_is_refused(
    merchant_client,
    tenants,
    order,
):
    tenant = tenants["success"]
    order_id = order("success")

    response = merchant_client.post(
        f"/api/v1/organizations/{tenant.organization_id}"
        f"/payment-orders/{order_id}/payments",
        headers={
            "Cookie": f"payflow_session={tenant.session_token}",
            "Idempotency-Key": "LIFECYCLE_NOCSRF_000001",
        },
    )

    assert response.status_code == 403


def test_a_tenant_without_a_provider_account_cannot_initiate(
    merchant_client,
    migrator_engine,
    tenants,
    order,
):
    """Activation is server state, not a feature flag.

    With the account suspended the same request is refused, and
    the refusal costs the caller nothing: no idempotency key is
    spent, because resolution happens before the claim.
    """

    tenant = tenants["success"]
    order_id = order("success")

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"UPDATE {SCHEMA}.provider_accounts "
                "SET status = 'suspended', suspended_at = now() "
                "WHERE organization_id = :org"
            ),
            {"org": tenant.organization_id},
        )

    try:
        refused = _initiate(
            merchant_client,
            tenant,
            order_id,
            "LIFECYCLE_SUSPENDED_001",
        )

        assert refused.status_code == 503

        assert _query(
            migrator_engine,
            f"SELECT count(*) FROM {SCHEMA}."
            "payment_attempt_idempotency_records "
            "WHERE order_id = :order",
            order=order_id,
        ) == [(0,)]

    finally:
        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    f"UPDATE {SCHEMA}.provider_accounts "
                    "SET status = 'active', suspended_at = NULL "
                    "WHERE organization_id = :org"
                ),
                {"org": tenant.organization_id},
            )


# ---------------------------------------------------------------
# 8. The audit trail
# ---------------------------------------------------------------


def test_the_lifecycle_is_recorded_in_the_payment_audit_trail(
    merchant_client,
    verifier_client,
    migrator_engine,
    tenants,
    order,
):
    """Gap G14 was "no payment operation writes an audit event".

    An initiation and an applied provider event both write one,
    attributed to the provider rather than to the merchant user,
    because the provider is what originated the fact.
    """

    tenant = tenants["pending"]
    order_id = order("pending")

    created = _initiate(
        merchant_client,
        tenant,
        order_id,
        "LIFECYCLE_AUDIT_0000001",
    )

    assert created.status_code == 201

    reference = created.json()["provider_payment_id"]
    attempt_id = created.json()["attempt_id"]

    assert (
        _deliver(
            verifier_client,
            tenant,
            event_type="payment.succeeded",
            object_id=reference,
        ).status_code
        == 202
    )

    assert (
        _synchronize(
            merchant_client,
            tenant,
            attempt_id,
        ).status_code
        == 200
    )

    rows = _query(
        migrator_engine,
        "SELECT event_type, actor_type, outcome FROM "
        f"{SCHEMA}.payment_audit_events "
        "WHERE organization_id = :org "
        "AND event_type IN ("
        "'payment_attempt.created', "
        "'provider_webhook.processed') "
        "ORDER BY event_type",
        org=tenant.organization_id,
    )

    assert (
        "payment_attempt.created",
        "provider",
        "succeeded",
    ) in rows

    assert (
        "provider_webhook.processed",
        "provider",
        "succeeded",
    ) in rows


#: Key names that must never appear in audit metadata. Compared
#: exactly against parsed keys rather than searched for as
#: substrings: `signature_verified` is a boolean saying a
#: signature was checked, and a substring search both flags that
#: wrongly and misses material stored under an innocent name.
_FORBIDDEN_METADATA_KEYS = frozenset(
    {
        "secret",
        "signing_secret",
        "signature",
        "token",
        "endpoint_token",
        "session_token",
        "password",
        "ciphertext",
        "nonce",
        "wrapped_dek",
        "key",
        "api_key",
    }
)


def _metadata_pairs(value, prefix=""):
    """Every (key, value) pair in a nested JSON structure."""

    if isinstance(value, dict):
        for key, item in value.items():
            yield key, item

            yield from _metadata_pairs(item, prefix=key)

    elif isinstance(value, list):
        for item in value:
            yield from _metadata_pairs(item, prefix=prefix)


def test_no_audit_row_carries_a_secret_or_a_token(
    migrator_engine,
    tenants,
):
    """The metadata names business facts only.

    A provider reference is a business identifier and is
    recorded deliberately. An endpoint token, a signing secret
    or a session token is not, and must never appear -- neither
    under a revealing key name nor under an innocent one, so
    both the names and the values are checked.
    """

    import re

    organizations = [
        tenant.organization_id for tenant in tenants.values()
    ]

    rows = _query(
        migrator_engine,
        "SELECT event_metadata FROM "
        f"{SCHEMA}.payment_audit_events "
        "WHERE organization_id = ANY(:ids)",
        ids=organizations,
    )

    assert rows, "the lifecycle wrote no audit rows"

    # Anything that could be 32 bytes of key material: a long
    # run of base64url or hex. A sandbox reference is
    # `sim_pay_<32 hex>`, which carries its prefix, so it does
    # not match.
    keylike = re.compile(r"\A[A-Za-z0-9_-]{40,}\Z")

    secrets_in_play = {
        tenant.endpoint.token for tenant in tenants.values()
    } | {
        tenant.session_token for tenant in tenants.values()
    } | {
        tenant.viewer_token for tenant in tenants.values()
    }

    for (metadata,) in rows:
        for key, value in _metadata_pairs(metadata):
            assert (
                key.lower() not in _FORBIDDEN_METADATA_KEYS
            ), (key, metadata)

            if not isinstance(value, str):
                continue

            assert value not in secrets_in_play, metadata

            assert keylike.fullmatch(value) is None, (
                key,
                metadata,
            )
