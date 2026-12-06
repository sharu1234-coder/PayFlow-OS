"""The complete merchant journey against real PostgreSQL.

Phase 7G.16, item 10. Explicit opt-in only, against the
independently attested disposable lab.

This is the file the phase is really about. It walks the journey a
merchant actually performs, in order, with nothing stubbed:

    sign in with a real session cookie
      -> create an order from the dashboard's HTML form
      -> create a checkout link
      -> open that link as an anonymous payer
      -> read the amount, the business name and the state
      -> press Pay
      -> receive a real HMAC-signed webhook at the real verifier
      -> apply the verified event
      -> see "Payment received" on the payer's page
      -> see the payment and its full provenance on the dashboard
      -> issue an API key, shown once
      -> do the whole thing again from a server with that key

Two applications run side by side, as they would in a deployment:
the merchant application, which holds the runtime database
identity and no key, and the verifier application, which holds
the credential-read identity and the keys and no merchant
configuration.

No provider is contacted. The adapter is the in-process
simulator, which is the only provider this build has, and no real
money exists anywhere in this file.

The rendered pages are written to ``PAYFLOW_UI_EVIDENCE_DIR`` when
that variable is set, so the HTML a human would see can be opened
in a browser. The tests assert on the same markup either way.
"""

import base64
import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from app.api import checkout as checkout_api
from app.api import dashboard as dashboard_api
from app.api import merchant_api as merchant_api_module
from app.api import merchant_auth as merchant_auth_api
from app.api import merchant_credentials as credentials_api
from app.api import organizations as organizations_api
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
    checkout_sessions,
    merchant_api_authentication,
    merchant_api_credentials,
    payment_attempt_idempotency,
    payment_attempts,
    payment_initiation,
    payment_transitions,
    provider_event_processing,
    surface_throttle,
)
from app.services.session_csrf import csrf_token_for_session
from app.verifier_main import create_verifier_app
from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_CHECKOUT_TEST_DB"

EVIDENCE_VAR = "PAYFLOW_UI_EVIDENCE_DIR"

SCHEMA = "payflow"

PROVIDER_CODE = "sandbox_sim"

# 2,499.00 in paise. Chosen so the Indian grouping is visible in
# the rendered page: a four-digit figure would not show it.
AMOUNT = 249900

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


#: Two tenants. One succeeds, one declines, and the second is
#: also the cross-tenant probe: every isolation test uses a real
#: second merchant rather than a fabricated identifier.
TENANTS = {
    "shop": "success",
    "other": "declined",
    # Phase 7G.24. The provider never stores anything for this
    # scenario before raising, so `initiate_provider_payment`
    # reaches `requires_reconciliation` with no attempt ever
    # written -- the payment-side mirror of the refund gap Phase
    # 7G.23 closed, used here to prove the dashboard's visibility
    # fix for it rather than its (already-correct) recovery path.
    "ambiguous": "unavailable_before_accept",
}

# A business name carrying markup and an apostrophe. It reaches
# the payer's page, the <title>, the meta description and the
# dashboard, so it is the right value to carry everywhere rather
# than a tidy one.
HOSTILE_NAME = "Anand & Co <script>alert('x')</script>"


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
    checkout_api,
    dashboard_api,
    merchant_api_module,
    merchant_auth_api,
    credentials_api,
    organizations_api,
    payments_api,
    checkout_sessions,
    merchant_api_authentication,
    merchant_api_credentials,
    payment_initiation,
    payment_attempts,
    payment_attempt_idempotency,
    payment_transitions,
    provider_event_processing,
    provider_resolution,
    surface_throttle,
)


@pytest.fixture(scope="module", autouse=True)
def flow_settings():
    shim = _Shim(
        get_settings(),
        sandbox_payment_attempts_enabled=True,
        payment_transitions_enabled=True,
        merchant_api_credentials_enabled=True,
        # Phase 7G.25. These three scopes are new this phase and
        # nothing in this file deliberately fills them the way
        # `_fill_order_bucket` does for `order_org`/
        # `checkout_create_org` (those keep their real, default
        # ceilings -- several tests below depend on filling them
        # to a known count and must still see a 429). Session
        # reads, session-initiated payments and the decline signal
        # have no such test here, so they are raised generously to
        # keep this module's own ordinary volume -- not abuse --
        # from tripping a ceiling meant to catch the latter; the
        # ceilings themselves are proved by
        # `test_surface_throttle_postgres.py` and
        # `test_surface_rate_policy.py`, not here.
        session_read_org_rate_ceiling=10_000,
        session_read_actor_rate_ceiling=10_000,
        session_payment_org_rate_ceiling=10_000,
        session_payment_actor_rate_ceiling=10_000,
        checkout_decline_org_rate_ceiling=10_000,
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


def _insert_tenant(connection, *, name, scenario, business):
    organization_id = uuid.uuid4()
    owner_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    owner_token = secrets.token_urlsafe(32)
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
            "name": f"flow-{name}",
            "slug": f"flow-{name}-{organization_id.hex[:8]}",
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
                "email": f"{identifier.hex[:12]}@flow.test",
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
            "name": business,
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
        business=business,
        organization_id=organization_id,
        owner_id=owner_id,
        owner_token=owner_token,
        viewer_id=viewer_id,
        viewer_token=viewer_token,
        account_ref=f"acct_{name}",
    )


def _provision_endpoint(
    connection,
    *,
    organization_id,
    account_ref,
):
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


#: Deletion order for teardown. Children before parents, the
#: ownership registry before the attempts its deferred foreign key
#: points at, and checkout sessions before both -- they reference
#: an order and an attempt.
_CLEANUP = (
    ("payment_audit_events", "organization_id"),
    ("checkout_sessions", "organization_id"),
    ("payment_attempt_transitions", "organization_id"),
    ("provider_event_inbox", "organization_id"),
    ("payment_attempt_idempotency_records", "organization_id"),
    ("payment_reference_registry", "organization_id"),
    ("payment_attempts", "organization_id"),
    ("payment_idempotency_records", "organization_id"),
    ("payment_orders", "organization_id"),
    ("merchant_api_credential_scopes", None),
    ("merchant_api_credentials", "organization_id"),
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
        for index, (name, scenario) in enumerate(
            TENANTS.items()
        ):
            tenant = _insert_tenant(
                connection,
                name=name,
                scenario=scenario,
                # The first tenant carries the hostile name, so
                # the escaping assertions run against the tenant
                # the journey actually uses.
                business=(
                    HOSTILE_NAME
                    if index == 0
                    else f"Other Merchant {name}"
                ),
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
            for identifier in (tenant.owner_id, tenant.viewer_id)
        ]

        with migrator_engine.begin() as connection:
            for table, column in _CLEANUP:
                if table == "merchant_api_credential_scopes":
                    connection.execute(
                        text(
                            f"DELETE FROM {SCHEMA}.{table} "
                            "WHERE credential_id IN ("
                            f"SELECT id FROM {SCHEMA}."
                            "merchant_api_credentials "
                            "WHERE organization_id = ANY(:ids))"
                        ),
                        {"ids": organizations},
                    )
                elif column is None:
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
    """Remove every payment artefact between tests.

    Each test walks its own journey from an empty account, so the
    "one open checkout session per order" index and the order
    reference uniqueness do not couple tests together.
    """

    yield

    organizations = [
        tenant.organization_id for tenant in tenants.values()
    ]

    with migrator_engine.begin() as connection:
        for table, column in (
            ("payment_audit_events", "organization_id"),
            ("checkout_sessions", "organization_id"),
            ("payment_attempt_transitions", "organization_id"),
            ("provider_event_inbox", "organization_id"),
            (
                "payment_attempt_idempotency_records",
                "organization_id",
            ),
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
                f"DELETE FROM {SCHEMA}.merchant_api_credentials "
                "WHERE organization_id = ANY(:ids)"
            ),
            {"ids": organizations},
        )


# ---------------------------------------------------------------
# The two applications
# ---------------------------------------------------------------


@pytest.fixture(scope="module")
def merchant_client(runtime_engine):
    """The merchant application, with every Phase 7G.16 router.

    Assembled here rather than via `create_app` so the test does
    not depend on process-wide settings for mounting; every
    handler still re-checks its own gates, which the
    `test_every_surface_refuses_when_disabled` tests exercise.
    """

    factory = sessionmaker(
        bind=runtime_engine,
        expire_on_commit=False,
    )

    application = FastAPI()
    application.include_router(payments_api.router)
    application.include_router(checkout_api.router)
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
        application = create_verifier_app(settings)

        with TestClient(application) as client:
            yield client
    finally:
        verifier_config.get_verifier_settings = original
        route_module.get_settings = route_original


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------


def _session_headers(tenant, *, viewer=False):
    token = (
        tenant.viewer_token if viewer else tenant.owner_token
    )

    return {"Cookie": f"payflow_session={token}"}


def _form_headers(tenant, *, viewer=False):
    headers = _session_headers(tenant, viewer=viewer)
    headers["Content-Type"] = (
        "application/x-www-form-urlencoded"
    )

    return headers


def _form_csrf(tenant, *, viewer=False):
    token = (
        tenant.viewer_token if viewer else tenant.owner_token
    )

    return csrf_token_for_session(token)


def _base(tenant):
    return f"/dashboard/{tenant.organization_id}"


def _evidence(name, body):
    """Write a rendered page out for a human to open.

    Only when `PAYFLOW_UI_EVIDENCE_DIR` is set. The tests assert
    on the same markup whether or not it is written, so the
    evidence is a by-product of the run rather than a separate
    thing that could disagree with it.
    """

    directory = os.environ.get(EVIDENCE_VAR)

    if not directory:
        return

    target = pathlib.Path(directory)
    target.mkdir(parents=True, exist_ok=True)

    (target / f"{name}.html").write_text(
        body,
        encoding="utf-8",
    )


def _create_order(client, tenant, *, reference=None, amount=AMOUNT):
    """Create an order through the dashboard's HTML form."""

    reference = reference or f"INV-{uuid.uuid4().hex[:10]}"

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

    return uuid.UUID(order_id), reference


def _create_checkout(
    client,
    tenant,
    order_id,
    *,
    return_url="",
    replace=False,
):
    """Create a checkout link through the dashboard's form.

    ``replace`` ticks the Phase 7G.19 control. An unchecked HTML
    checkbox submits nothing, so the default sends no field at
    all -- which is exactly what a browser does and what the
    handler must read as "no intent given".
    """

    body = (
        f"csrf_token={_form_csrf(tenant)}"
        "&lifetime_minutes=30"
    )

    if replace:
        body += "&replace_active_session=on"

    if return_url:
        from urllib.parse import quote

        body += f"&return_url={quote(return_url, safe='')}"

    response = client.post(
        f"{_base(tenant)}/payments/{order_id}/checkouts",
        headers=_form_headers(tenant),
        content=body,
    )

    assert response.status_code == 200, response.text

    match = re.search(
        r'class="reveal__secret">([^<]+)</p>',
        response.text,
    )

    assert match is not None, response.text

    url = match.group(1).strip()

    token = url.rsplit("/", 1)[-1]

    return token, url, response.text


def _pay(client, token, *, csrf=None):
    page = client.get(f"/checkout/{token}")

    if csrf is None:
        match = re.search(
            r'name="csrf_token" value="([0-9a-f]{64})"',
            page.text,
        )

        assert match is not None, page.text

        csrf = match.group(1)

    return client.post(
        f"/checkout/{token}/pay",
        headers={
            "Content-Type": (
                "application/x-www-form-urlencoded"
            )
        },
        content=f"csrf_token={csrf}",
    )


def _issue_key(
    client,
    tenant,
    *,
    scopes=(
        "organizations.read",
        "payments.create",
        "payments.read",
    ),
):
    """Issue an API key through the dashboard form, once."""

    body = (
        f"csrf_token={_form_csrf(tenant)}"
        "&label=integration&lifetime_days=30"
    )

    for scope in scopes:
        body += f"&scopes={scope}"

    response = client.post(
        f"{_base(tenant)}/api-keys",
        headers=_form_headers(tenant),
        content=body,
    )

    assert response.status_code == 200, response.text

    match = re.search(
        r'class="reveal__secret">(pf_sk_[^<\s]+)</p>',
        response.text,
    )

    assert match is not None, response.text

    return match.group(1), response.text


def _sign(secret, timestamp, raw):
    message = b"v1." + timestamp.encode("ascii") + b"." + raw

    return "v1=" + hmac.new(
        secret,
        message,
        hashlib.sha256,
    ).hexdigest()


def _deliver_event(
    verifier,
    tenant,
    *,
    event_type,
    provider_object_id,
    event_id=None,
):
    """Post a real signed webhook to the real verifier.

    The payload shape and the header names are the ones
    ``app/payments/webhook_ingestion_policy.py`` defines, not a
    guess: the first draft of this test used a Stripe-shaped
    envelope and ``X-Provider-*`` headers, and the verifier
    correctly answered ``401 Unauthenticated webhook``. That is
    the right behaviour -- an unrecognized envelope is an
    unauthenticated one -- so the test was wrong and is now
    written against the real contract.
    """

    payload = {
        "event_id": event_id or ("evt_" + uuid.uuid4().hex),
        "organization_id": str(tenant.organization_id),
        "provider_code": PROVIDER_CODE,
        "event_type": event_type,
        "provider_object_id": provider_object_id,
        "occurred_at": int(time.time()) - 5,
    }

    raw = json.dumps(payload).encode("utf-8")

    timestamp = str(int(time.time()))

    return verifier.post(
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


def _synchronize(client, tenant, attempt_id):
    token = tenant.owner_token

    return client.post(
        f"/api/v1/organizations/{tenant.organization_id}"
        f"/payment-attempts/{attempt_id}/synchronize",
        headers={
            "Cookie": f"payflow_session={token}",
            "X-CSRF-Token": csrf_token_for_session(token),
        },
    )


# ===============================================================
# A. The complete journey
# ===============================================================


def test_the_complete_merchant_journey(
    merchant_client,
    verifier_client,
    tenants,
    migrator_engine,
):
    """Sign in, sell something, get paid, see the record.

    One test, in order, because the phase brief asks for a
    coherent journey rather than disconnected screens -- and a
    journey is only coherent if each step's output is the next
    step's input, which separate tests with separate fixtures
    would not prove.
    """

    tenant = tenants["shop"]

    # --- 1. The dashboard lands on an empty payments page ---

    landing = merchant_client.get(
        f"{_base(tenant)}/payments",
        headers=_session_headers(tenant),
    )

    assert landing.status_code == 200
    assert "No orders yet" in landing.text

    # The sandbox declaration is on every page, always.
    assert "Sandbox" in landing.text

    # The merchant's own name is escaped, not executed.
    assert "<script>alert" not in landing.text
    assert "&lt;script&gt;" in landing.text

    _evidence("01-payments-empty", landing.text)

    # --- 2. Create an order from the form ---

    order_id, reference = _create_order(merchant_client, tenant)

    listing = merchant_client.get(
        f"{_base(tenant)}/payments",
        headers=_session_headers(tenant),
    )

    assert listing.status_code == 200
    assert reference in listing.text

    # Indian digit grouping, which is the point of `app/web/
    # money.py`: 249900 paise is not 2,499.00 in every market,
    # but it is here, and a lakh must read as a lakh.
    assert "2,499.00" in listing.text
    assert "Awaiting payment" in listing.text

    _evidence("02-payments-one-order", listing.text)

    # --- 3. The order page offers a checkout link ---

    detail = merchant_client.get(
        f"{_base(tenant)}/payments/{order_id}",
        headers=_session_headers(tenant),
    )

    assert detail.status_code == 200
    assert "No payment attempted yet" in detail.text
    assert "New checkout link" in detail.text

    _evidence("03-order-before-payment", detail.text)

    # --- 4. Create it. The URL appears exactly once. ---

    token, url, created_page = _create_checkout(
        merchant_client,
        tenant,
        order_id,
        return_url="https://anand.example/thank-you",
    )

    assert token.startswith("pf_cs_")
    assert "Record this" in created_page or "only time" in created_page

    _evidence("04-checkout-link-created", created_page)

    # The digest is stored; the token is not.
    with migrator_engine.begin() as connection:
        stored = connection.execute(
            text(
                "SELECT session_token_sha256, status, order_id "
                f"FROM {SCHEMA}.checkout_sessions "
                "WHERE organization_id = :org"
            ),
            {"org": tenant.organization_id},
        ).one()

    assert stored.status == "open"
    assert stored.order_id == order_id
    assert stored.session_token_sha256 == hashlib.sha256(
        token.encode("ascii")
    ).hexdigest()
    assert token not in stored.session_token_sha256

    # --- 5. The payer opens the link. No cookie, no session. ---

    page = merchant_client.get(f"/checkout/{token}")

    assert page.status_code == 200

    body = page.text

    # What a payer is owed: who, how much, in which currency.
    assert "You are paying" in body
    assert "2,49,900.00" in body or "2,499.00" in body
    assert "INR" in body
    assert reference in body

    # The business name is escaped everywhere it appears,
    # including the title and the meta description.
    assert "<script>alert" not in body
    assert body.count("&lt;script&gt;") >= 2

    # And the page says, unmissably, that nothing is real.
    assert "Sandbox" in body
    assert "No money moves" in body

    _evidence("05-checkout-page", body)

    # The headers that make this page safe to host.
    assert page.headers["referrer-policy"] == "no-referrer"
    assert page.headers["x-frame-options"] == "DENY"
    assert page.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in (
        page.headers["content-security-policy"]
    )

    # --- 6. The payer pays ---

    paid = _pay(merchant_client, token)

    assert paid.status_code == 200, paid.text

    receipt = paid.text

    # The success scenario answers synchronously, so the page
    # already says what happened.
    assert "Payment received." in receipt

    _evidence("06-checkout-paid", receipt)

    # --- 7. One attempt exists, holding a provider reference ---

    with migrator_engine.begin() as connection:
        attempts = connection.execute(
            text(
                "SELECT id, status, provider_payment_id, "
                "attempt_number "
                f"FROM {SCHEMA}.payment_attempts "
                "WHERE order_id = :order"
            ),
            {"order": order_id},
        ).all()

    assert len(attempts) == 1

    attempt = attempts[0]

    assert attempt.status == "succeeded"
    assert attempt.provider_payment_id.startswith("sim_pay_")
    assert attempt.attempt_number == 1

    # The session is spent and names the attempt it produced.
    with migrator_engine.begin() as connection:
        session_row = connection.execute(
            text(
                "SELECT status, attempt_id, completed_at "
                f"FROM {SCHEMA}.checkout_sessions "
                "WHERE organization_id = :org"
            ),
            {"org": tenant.organization_id},
        ).one()

    assert session_row.status == "completed"
    assert session_row.attempt_id == attempt.id
    assert session_row.completed_at is not None

    # --- 8. A real signed webhook, delivered to the verifier ---

    delivered = _deliver_event(
        verifier_client,
        tenant,
        event_type="payment.succeeded",
        provider_object_id=attempt.provider_payment_id,
    )

    assert delivered.status_code in (200, 202), delivered.text

    with migrator_engine.begin() as connection:
        inbox = connection.execute(
            text(
                "SELECT event_type, status, provider_object_id "
                f"FROM {SCHEMA}.provider_event_inbox "
                "WHERE organization_id = :org"
            ),
            {"org": tenant.organization_id},
        ).all()

    assert len(inbox) == 1
    assert inbox[0].event_type == "payment.succeeded"
    assert inbox[0].provider_object_id == (
        attempt.provider_payment_id
    )

    # --- 9. The dashboard shows it, with provenance ---

    final = merchant_client.get(
        f"{_base(tenant)}/payments/{order_id}",
        headers=_session_headers(tenant),
    )

    assert final.status_code == 200
    assert "Payment 1" in final.text
    assert attempt.provider_payment_id in final.text

    # Where the state came from, not just what it is.
    assert "provider_fetch" in final.text

    _evidence("07-order-after-payment", final.text)

    # --- 10. The webhooks page shows the verified delivery ---

    webhooks = merchant_client.get(
        f"{_base(tenant)}/webhooks",
        headers=_session_headers(tenant),
    )

    assert webhooks.status_code == 200
    assert "payment.succeeded" in webhooks.text
    assert PROVIDER_CODE in webhooks.text

    # And it states the item-8 prerequisite rather than hiding
    # the absence of a rotate button.
    assert "operator procedure" in webhooks.text

    _evidence("08-webhooks", webhooks.text)

    # --- 11. The activity page records the whole journey ---

    activity = merchant_client.get(
        f"{_base(tenant)}/activity",
        headers=_session_headers(tenant),
    )

    assert activity.status_code == 200
    assert "Order created" in activity.text
    assert "Checkout link created" in activity.text
    assert "A payer on a checkout link" in activity.text

    _evidence("09-activity", activity.text)


# ===============================================================
# B. The API journey, with a key issued through the dashboard
# ===============================================================


def test_the_same_journey_from_a_server_with_an_api_key(
    merchant_client,
    tenants,
    migrator_engine,
):
    """Issue a key, then do everything over JSON.

    The point of the API is that a merchant's server can do what
    the dashboard does. This walks the same four calls a merchant
    writes in their integration, and the last of them is the
    answer to "was I paid".
    """

    tenant = tenants["shop"]

    secret, page = _issue_key(merchant_client, tenant)

    # Shown once, and framed as a thing about to be lost.
    assert "only time" in page
    assert secret.startswith("pf_sk_sbx_")

    # The curl line uses the real key, so a merchant can prove
    # it works before leaving the page.
    assert "/api/v1/merchant/account" in page

    _evidence("10-api-key-created", page)

    # The digest is stored; the secret is not.
    with migrator_engine.begin() as connection:
        stored = connection.execute(
            text(
                "SELECT secret_sha256, key_identifier, status "
                f"FROM {SCHEMA}.merchant_api_credentials "
                "WHERE organization_id = :org"
            ),
            {"org": tenant.organization_id},
        ).one()

    assert stored.status == "active"
    assert stored.secret_sha256 == hashlib.sha256(
        secret.encode("utf-8")
    ).hexdigest()
    assert secret not in stored.secret_sha256

    auth = {"Authorization": f"Bearer {secret}"}

    # --- 1. Confirm the key works and which account it is for ---

    account = merchant_client.get(
        "/api/v1/merchant/account",
        headers=auth,
    )

    assert account.status_code == 200, account.text

    assert account.json()["organization_id"] == str(
        tenant.organization_id
    )

    assert account.json()["environment"] == "sandbox"

    # --- 2. Create an order ---

    reference = f"API-{uuid.uuid4().hex[:10]}"

    created = merchant_client.post(
        "/api/v1/merchant/payment-orders",
        headers={**auth, "Idempotency-Key": uuid.uuid4().hex},
        json={
            "merchant_order_reference": reference,
            "amount_minor_units": AMOUNT,
            "currency": CURRENCY,
        },
    )

    assert created.status_code == 201, created.text

    order_id = created.json()["id"]

    # --- 3. Create a checkout session ---

    checkout = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers=auth,
        json={
            "order_id": order_id,
            "lifetime_minutes": 15,
            "return_url": "https://anand.example/done",
        },
    )

    assert checkout.status_code == 201, checkout.text

    url = checkout.json()["checkout_url"]

    assert "/checkout/pf_cs_" in url

    session_id = checkout.json()["id"]

    # --- 4. The payer pays on the hosted page ---

    token = url.rsplit("/", 1)[-1]

    paid = _pay(merchant_client, token)

    assert paid.status_code == 200, paid.text
    assert "Payment received." in paid.text

    # --- 5. "Was I paid?" ---

    answer = merchant_client.get(
        f"/api/v1/merchant/payment-orders/{order_id}",
        headers=auth,
    )

    assert answer.status_code == 200, answer.text

    detail = answer.json()

    assert detail["derived_status"] == "paid"
    assert len(detail["payments"]) == 1

    payment = detail["payments"][0]

    assert payment["status"] == "succeeded"
    assert payment["provider_payment_id"].startswith("sim_pay_")

    # Provenance reaches the API too.
    assert any(
        item["trigger"] == "provider_fetch"
        for item in payment["transitions"]
    )

    # --- 6. Reading the session back never returns the URL ---

    reread = merchant_client.get(
        f"/api/v1/merchant/checkout-sessions/{session_id}",
        headers=auth,
    )

    assert reread.status_code == 200, reread.text

    assert "checkout_url" not in reread.json()
    assert token not in reread.text
    assert reread.json()["status"] == "completed"


# ===============================================================
# C. Tenant isolation, with a real second merchant
# ===============================================================


def test_an_api_key_cannot_reach_another_tenants_order(
    merchant_client,
    tenants,
):
    """The isolation that matters most for a server-to-server API.

    There is no organization identifier in any merchant API path,
    so this is not a question of a predicate being written the
    right way round: the tenant comes from the credential row.
    The probe is still real, because a defect could have passed
    the wrong organization to a service.
    """

    shop = tenants["shop"]
    other = tenants["other"]

    order_id, _ = _create_order(merchant_client, shop)

    secret, _ = _issue_key(merchant_client, other)

    response = merchant_client.get(
        f"/api/v1/merchant/payment-orders/{order_id}",
        headers={"Authorization": f"Bearer {secret}"},
    )

    assert response.status_code == 404
    assert response.json()["detail"]["code"] == "order_not_found"


def test_an_api_key_cannot_create_a_checkout_for_another_tenant(
    merchant_client,
    tenants,
):
    shop = tenants["shop"]
    other = tenants["other"]

    order_id, _ = _create_order(merchant_client, shop)

    secret, _ = _issue_key(merchant_client, other)

    response = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={"order_id": str(order_id)},
    )

    assert response.status_code == 404, response.text


def test_a_dashboard_session_cannot_read_another_tenant(
    merchant_client,
    tenants,
):
    shop = tenants["shop"]
    other = tenants["other"]

    order_id, _ = _create_order(merchant_client, shop)

    response = merchant_client.get(
        f"/dashboard/{other.organization_id}"
        f"/payments/{order_id}",
        headers=_session_headers(other),
    )

    assert response.status_code == 404


def test_a_checkout_token_authorizes_only_its_own_order(
    merchant_client,
    tenants,
    migrator_engine,
):
    """The narrowest principal in the product, proved narrow.

    A checkout session authorizes two operations on one order. If
    it were a tenant-wide `payments.create`, a token for a 5
    rupee order could have initiated a 50,000 rupee one.

    Probed at the service boundary, because no route accepts both
    a token and an arbitrary order -- which is itself part of the
    defence.
    """

    tenant = tenants["shop"]

    cheap_id, _ = _create_order(
        merchant_client,
        tenant,
        amount=500,
    )

    dear_id, _ = _create_order(
        merchant_client,
        tenant,
        amount=5_000_000,
    )

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        cheap_id,
    )

    from app.services.payment_principals import (
        PrincipalDenied,
        authorize_principal,
    )

    factory = sessionmaker(bind=migrator_engine)

    with factory() as session:
        resolved = checkout_sessions.resolve_checkout_session(
            session,
            token=token,
        )

        assert resolved.order_id == cheap_id

        # Its own order: permitted.
        authorize_principal(
            session,
            principal=resolved.principal,
            organization_id=tenant.organization_id,
            permission="payments.create",
            order_id=cheap_id,
        )

        # The expensive one: refused.
        with pytest.raises(PrincipalDenied):
            authorize_principal(
                session,
                principal=resolved.principal,
                organization_id=tenant.organization_id,
                permission="payments.create",
                order_id=dear_id,
            )

        # And it cannot manage credentials, whatever is asked.
        with pytest.raises(PrincipalDenied):
            authorize_principal(
                session,
                principal=resolved.principal,
                organization_id=tenant.organization_id,
                permission="credentials.manage",
                order_id=cheap_id,
            )

        session.rollback()


# ===============================================================
# D. Nothing can charge twice
# ===============================================================


def test_submitting_the_checkout_form_twice_charges_once(
    merchant_client,
    tenants,
    migrator_engine,
):
    """The property the derived idempotency key exists for.

    Every POST for one checkout session carries the same key,
    because the key is derived from the session rather than
    supplied. So a double-click, a refresh mid-request, a browser
    POST retry and a deliberately replayed form all resolve to
    one attempt.
    """

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    page = merchant_client.get(f"/checkout/{token}")

    csrf = re.search(
        r'name="csrf_token" value="([0-9a-f]{64})"',
        page.text,
    ).group(1)

    first = _pay(merchant_client, token, csrf=csrf)
    second = _pay(merchant_client, token, csrf=csrf)
    third = _pay(merchant_client, token, csrf=csrf)

    assert first.status_code == 200
    assert second.status_code == 200
    assert third.status_code == 200

    with migrator_engine.begin() as connection:
        count = connection.execute(
            text(
                "SELECT count(*) "
                f"FROM {SCHEMA}.payment_attempts "
                "WHERE order_id = :order"
            ),
            {"order": order_id},
        ).scalar_one()

        references = connection.execute(
            text(
                "SELECT count(DISTINCT provider_payment_id) "
                f"FROM {SCHEMA}.payment_attempts "
                "WHERE order_id = :order"
            ),
            {"order": order_id},
        ).scalar_one()

    assert count == 1, "three presses produced more than one payment"
    assert references == 1


def test_the_derived_key_is_stable_for_a_session(tenants):
    """And differs between sessions, so two links are two keys."""

    first = uuid.uuid4()
    second = uuid.uuid4()

    assert checkout_sessions.attempt_idempotency_key(
        first
    ) == checkout_sessions.attempt_idempotency_key(first)

    assert checkout_sessions.attempt_idempotency_key(
        first
    ) != checkout_sessions.attempt_idempotency_key(second)


def test_a_second_link_is_refused_while_the_first_still_works(
    merchant_client,
    tenants,
):
    """Phase 7G.19. The behaviour this phase changed.

    Until 7G.19 a second request silently cancelled the first
    link, which meant one request could invalidate a checkout URL
    a payer had open -- and a leaked API key could do it over and
    over. It is now refused, and the payer's link keeps working.

    This test replaces `test_a_second_link_cancels_the_first`,
    which asserted the old behaviour. The capability it asserted
    is not gone and is still tested, immediately below: it now
    requires explicit intent.
    """

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    first_token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    refused = merchant_client.post(
        f"{_base(tenant)}/payments/{order_id}/checkouts",
        headers=_form_headers(tenant),
        content=(
            f"csrf_token={_form_csrf(tenant)}"
            "&lifetime_minutes=30"
        ),
    )

    assert refused.status_code == 422, refused.text
    assert "still works" in refused.text
    assert "Replace the existing link" in refused.text

    # The payer's link is untouched. This is the whole point.
    alive = merchant_client.get(f"/checkout/{first_token}")

    assert alive.status_code == 200


def test_a_second_link_with_explicit_intent_cancels_the_first(
    merchant_client,
    tenants,
    migrator_engine,
):
    """Only the newest URL works, and that is the safe direction.

    Two live links for one amount is the confusing failure: two
    people are given a link, one pays, the other is told the
    payment failed. Superseding makes it unrepresentable, and the
    partial unique index means the database agrees.

    Phase 7G.19 did not change any of that. It changed only
    whether a caller can cause it without saying so.
    """

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    first_token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    second_token, _, page = _create_checkout(
        merchant_client,
        tenant,
        order_id,
        replace=True,
    )

    assert first_token != second_token
    assert "has been cancelled" in page

    dead = merchant_client.get(f"/checkout/{first_token}")

    assert dead.status_code == 404
    assert "no longer works" in dead.text

    _evidence("11-checkout-expired", dead.text)

    alive = merchant_client.get(f"/checkout/{second_token}")

    assert alive.status_code == 200

    with migrator_engine.begin() as connection:
        statuses = connection.execute(
            text(
                "SELECT status, count(*) "
                f"FROM {SCHEMA}.checkout_sessions "
                "WHERE order_id = :order GROUP BY status"
            ),
            {"order": order_id},
        ).all()

    assert dict(statuses) == {"cancelled": 1, "open": 1}


def test_a_paid_order_refuses_a_new_checkout_link(
    merchant_client,
    tenants,
):
    """An order that has been paid cannot be offered again."""

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    assert _pay(merchant_client, token).status_code == 200

    detail = merchant_client.get(
        f"{_base(tenant)}/payments/{order_id}",
        headers=_session_headers(tenant),
    )

    assert detail.status_code == 200
    assert "cannot take a new checkout link" in detail.text


# ===============================================================
# E. A declined payment
# ===============================================================


def test_a_declined_payment_tells_the_payer_they_were_not_charged(
    merchant_client,
    tenants,
    migrator_engine,
):
    """The sentence a declined payer actually needs.

    "Payment declined" alone leaves the one question that
    matters unanswered. The page says the money did not move.
    """

    tenant = tenants["other"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    response = _pay(merchant_client, token)

    assert response.status_code == 200, response.text

    assert "Payment declined." in response.text
    assert "You have not been charged." in response.text

    _evidence("12-checkout-declined", response.text)

    with migrator_engine.begin() as connection:
        status = connection.execute(
            text(
                "SELECT status "
                f"FROM {SCHEMA}.payment_attempts "
                "WHERE order_id = :order"
            ),
            {"order": order_id},
        ).scalar_one()

    assert status == "failed"


# ===============================================================
# E2. A payment the provider never confirmed, Phase 7G.24
# ===============================================================


def test_an_unconfirmed_payment_is_visible_not_silent(
    merchant_client,
    tenants,
    migrator_engine,
):
    """A defect discovered and closed in this phase.

    ``initiate_provider_payment`` writes a ``payment_attempts``
    row only once an outcome is known (phase three of its own
    three-phase commit). A provider call whose outcome is
    ambiguous leaves the order's reservation at
    ``requires_reconciliation`` and creates no attempt at all --
    so before this phase, this exact order was indistinguishable
    on the dashboard from one nobody had ever tried to pay. It no
    longer is, on both the order page and the list.

    This is a visibility fix only. Recovery already worked: a
    retry against the same reservation (the payer pressing "pay"
    again, or a caller resubmitting the same idempotency key)
    reconciles rather than re-creating, the precedent Phase
    7G.23's refund retry copied. Nothing here changes that.
    """

    tenant = tenants["ambiguous"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    response = _pay(merchant_client, token)

    assert response.status_code == 200, response.text
    assert "has not finished confirming" in response.text

    with migrator_engine.begin() as connection:
        attempts = connection.execute(
            text(
                "SELECT id FROM "
                f"{SCHEMA}.payment_attempts "
                "WHERE order_id = :order"
            ),
            {"order": order_id},
        ).all()

    # The whole point of the defect: no attempt was ever written.
    assert attempts == []

    order_page = merchant_client.get(
        f"{_base(tenant)}/payments/{order_id}",
        headers=_session_headers(tenant),
    )

    assert order_page.status_code == 200, order_page.text
    assert (
        "have not been confirmed by the provider yet"
        in order_page.text
    )
    # Not the empty-order copy: this order was tried, not ignored.
    assert "No payment attempted yet" not in order_page.text

    list_page = merchant_client.get(
        f"{_base(tenant)}/payments",
        headers=_session_headers(tenant),
    )

    assert list_page.status_code == 200, list_page.text
    assert "payment(s) unconfirmed" in list_page.text
    assert (
        "payment(s) on this page have not been confirmed"
        in list_page.text
    )


# ===============================================================
# E3. Card-testing resistance, Phase 7G.25
# ===============================================================


def test_a_decline_cluster_blocks_new_checkout_sessions(
    merchant_client,
    tenants,
    migrator_engine,
    flow_settings,
    monkeypatch,
):
    """Gap G29, carding resistance.

    Each declined payment against this tenant's checkout is a
    definite outcome (``InitiationOutcome.DECLINED``), recorded
    against ``checkout_decline_org``. Once enough cluster, new
    checkout-session creation for this tenant refuses -- even
    though none of the three ordinary creation ceilings
    (org/actor/order) are anywhere near exhausted, since each
    decline here uses a fresh order.
    """

    tenant = tenants["other"]

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.request_throttle_attempts "
                "WHERE organization_id = :org "
                "AND scope = 'checkout_decline_org'"
            ),
            {"org": tenant.organization_id},
        )

    tight = _Shim(
        flow_settings, checkout_decline_org_rate_ceiling=2
    )

    monkeypatch.setattr(
        surface_throttle, "get_settings", lambda: tight
    )

    for _ in range(3):
        order_id, _ = _create_order(merchant_client, tenant)

        token, _, _ = _create_checkout(
            merchant_client,
            tenant,
            order_id,
        )

        response = _pay(merchant_client, token)

        assert response.status_code == 200, response.text
        assert "Payment declined." in response.text

    with migrator_engine.begin() as connection:
        declined = connection.execute(
            text(
                "SELECT count(*) "
                f"FROM {SCHEMA}.request_throttle_attempts "
                "WHERE organization_id = :org "
                "AND scope = 'checkout_decline_org'"
            ),
            {"org": tenant.organization_id},
        ).scalar_one()

    assert declined == 3

    # A fourth order, on a tenant whose decline bucket is already
    # over its (tightened) ceiling: refused before any session is
    # created, regardless of the ordinary creation ceilings.
    order_id, _ = _create_order(merchant_client, tenant)

    response = merchant_client.post(
        f"{_base(tenant)}/payments/{order_id}/checkouts",
        headers=_form_headers(tenant),
        content=f"csrf_token={_form_csrf(tenant)}&lifetime_minutes=30",
    )

    assert response.status_code == 429, response.text

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.request_throttle_attempts "
                "WHERE organization_id = :org "
                "AND scope = 'checkout_decline_org'"
            ),
            {"org": tenant.organization_id},
        )


# ===============================================================
# F. Secrets appear exactly once
# ===============================================================


def test_no_listing_returns_a_checkout_url_or_a_key_secret(
    merchant_client,
    tenants,
):
    """Every page and endpoint that lists, checked for both."""

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, url, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    secret, _ = _issue_key(merchant_client, tenant)

    auth = {"Authorization": f"Bearer {secret}"}

    pages = (
        f"{_base(tenant)}/payments",
        f"{_base(tenant)}/payments/{order_id}",
        f"{_base(tenant)}/checkouts",
        f"{_base(tenant)}/api-keys",
        f"{_base(tenant)}/webhooks",
        f"{_base(tenant)}/activity",
    )

    for path in pages:
        response = merchant_client.get(
            path,
            headers=_session_headers(tenant),
        )

        assert response.status_code == 200, path

        assert token not in response.text, path
        assert url not in response.text, path
        assert secret not in response.text, path

        # Nor the digest of either, which is still
        # authentication-adjacent material.
        assert (
            hashlib.sha256(token.encode()).hexdigest()
            not in response.text
        ), path

        assert (
            hashlib.sha256(secret.encode()).hexdigest()
            not in response.text
        ), path

    # The JSON listings too.
    listed = merchant_client.get(
        f"/api/v1/organizations/{tenant.organization_id}"
        "/api-keys",
        headers=_session_headers(tenant),
    )

    assert listed.status_code == 200
    assert secret not in listed.text
    assert "secret" not in listed.text.lower()


def test_the_checkout_page_never_echoes_the_token_into_a_link(
    merchant_client,
    tenants,
):
    """The return link must not carry the token anywhere.

    The token is in this page's own URL, so the one way it could
    leak is the link back to the merchant. Both defences are
    asserted: the header, and `rel="noreferrer"` on the anchor.
    """

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
        return_url="https://anand.example/thanks",
    )

    paid = _pay(merchant_client, token)

    assert paid.status_code == 200

    assert "https://anand.example/thanks" in paid.text
    assert 'rel="noreferrer noopener"' in paid.text
    assert paid.headers["referrer-policy"] == "no-referrer"

    # The return URL is a link, never a redirect.
    assert paid.status_code != 302
    assert paid.status_code != 303
    assert "location" not in paid.headers


# ===============================================================
# G. Scope and permission enforcement
# ===============================================================


def test_a_read_only_key_cannot_create_anything(
    merchant_client,
    tenants,
):
    tenant = tenants["shop"]

    secret, _ = _issue_key(
        merchant_client,
        tenant,
        scopes=("payments.read",),
    )

    auth = {"Authorization": f"Bearer {secret}"}

    created = merchant_client.post(
        "/api/v1/merchant/payment-orders",
        headers={**auth, "Idempotency-Key": uuid.uuid4().hex},
        json={
            "merchant_order_reference": f"RO-{uuid.uuid4().hex[:8]}",
            "amount_minor_units": AMOUNT,
            "currency": CURRENCY,
        },
    )

    assert created.status_code == 401
    assert created.json()["detail"] == "Invalid API credential"

    # And the refusal says nothing about which check failed.
    assert "scope" not in created.text.lower()


def test_a_revoked_key_stops_working_at_once(
    merchant_client,
    tenants,
    migrator_engine,
):
    """Revocation needs no restart and no key operation."""

    tenant = tenants["shop"]

    secret, _ = _issue_key(merchant_client, tenant)

    auth = {"Authorization": f"Bearer {secret}"}

    assert (
        merchant_client.get(
            "/api/v1/merchant/account",
            headers=auth,
        ).status_code
        == 200
    )

    with migrator_engine.begin() as connection:
        credential_id = connection.execute(
            text(
                "SELECT id "
                f"FROM {SCHEMA}.merchant_api_credentials "
                "WHERE organization_id = :org"
            ),
            {"org": tenant.organization_id},
        ).scalar_one()

    revoked = merchant_client.post(
        f"{_base(tenant)}/api-keys/{credential_id}/revoke",
        headers=_form_headers(tenant),
        content=f"csrf_token={_form_csrf(tenant)}",
        follow_redirects=False,
    )

    assert revoked.status_code == 303

    assert (
        merchant_client.get(
            "/api/v1/merchant/account",
            headers=auth,
        ).status_code
        == 401
    )


def test_a_viewer_cannot_create_an_order_or_a_checkout(
    merchant_client,
    tenants,
):
    """A role without payments.create is refused on both paths."""

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    blocked = merchant_client.post(
        f"{_base(tenant)}/payments",
        headers=_form_headers(tenant, viewer=True),
        content=(
            f"csrf_token={_form_csrf(tenant, viewer=True)}"
            f"&merchant_order_reference=V-{uuid.uuid4().hex[:8]}"
            f"&amount_minor_units={AMOUNT}"
            f"&currency={CURRENCY}"
        ),
        follow_redirects=False,
    )

    assert blocked.status_code == 422
    assert "could not be created" in blocked.text

    refused = merchant_client.post(
        f"{_base(tenant)}/payments/{order_id}/checkouts",
        headers=_form_headers(tenant, viewer=True),
        content=(
            f"csrf_token={_form_csrf(tenant, viewer=True)}"
            "&lifetime_minutes=30"
        ),
    )

    assert refused.status_code == 404


def test_a_viewer_cannot_issue_an_api_key(
    merchant_client,
    tenants,
):
    """credentials.manage belongs to owners and admins only."""

    tenant = tenants["shop"]

    response = merchant_client.post(
        f"{_base(tenant)}/api-keys",
        headers=_form_headers(tenant, viewer=True),
        content=(
            f"csrf_token={_form_csrf(tenant, viewer=True)}"
            "&label=nope&lifetime_days=30&scopes=payments.read"
        ),
    )

    assert response.status_code == 422

    # The dashboard renders the service's own sanitized message.
    # "Organization not found" is the JSON module's translation
    # of the same refusal; this surface shows the service's,
    # which is equally uninformative about whether the
    # organization exists.
    assert "not permitted" in response.text

    # And no key was created.
    assert "reveal__secret" not in response.text


# ===============================================================
# H. CSRF, forms and bodies
# ===============================================================


def test_the_checkout_pay_form_needs_its_own_token(
    merchant_client,
    tenants,
    migrator_engine,
):
    """A cross-origin form post cannot start a payment."""

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    forged = merchant_client.post(
        f"/checkout/{token}/pay",
        headers={
            "Content-Type": (
                "application/x-www-form-urlencoded"
            )
        },
        content="csrf_token=" + "0" * 64,
    )

    # Rendered as the payable page with a message, not a 403: the
    # payer did nothing wrong and needs a form they can submit.
    assert forged.status_code == 200
    assert "had expired" in forged.text

    with migrator_engine.begin() as connection:
        count = connection.execute(
            text(
                "SELECT count(*) "
                f"FROM {SCHEMA}.payment_attempts "
                "WHERE order_id = :order"
            ),
            {"order": order_id},
        ).scalar_one()

    assert count == 0, "a forged form started a payment"


def test_a_checkout_form_token_is_bound_to_its_own_session(
    merchant_client,
    tenants,
):
    """One session's form token cannot submit another's form."""

    tenant = tenants["shop"]

    first_order, _ = _create_order(merchant_client, tenant)
    second_order, _ = _create_order(merchant_client, tenant)

    first_token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        first_order,
    )

    second_token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        second_order,
    )

    page = merchant_client.get(f"/checkout/{first_token}")

    stolen = re.search(
        r'name="csrf_token" value="([0-9a-f]{64})"',
        page.text,
    ).group(1)

    response = _pay(
        merchant_client,
        second_token,
        csrf=stolen,
    )

    assert response.status_code == 200
    assert "had expired" in response.text


def test_a_dashboard_form_without_csrf_changes_nothing(
    merchant_client,
    tenants,
    migrator_engine,
):
    tenant = tenants["shop"]

    reference = f"NOCSRF-{uuid.uuid4().hex[:8]}"

    response = merchant_client.post(
        f"{_base(tenant)}/payments",
        headers=_form_headers(tenant),
        content=(
            f"merchant_order_reference={reference}"
            f"&amount_minor_units={AMOUNT}"
            f"&currency={CURRENCY}"
        ),
        follow_redirects=False,
    )

    assert response.status_code == 422
    assert "had expired" in response.text

    with migrator_engine.begin() as connection:
        count = connection.execute(
            text(
                "SELECT count(*) "
                f"FROM {SCHEMA}.payment_orders "
                "WHERE merchant_order_reference = :ref"
            ),
            {"ref": reference},
        ).scalar_one()

    assert count == 0


def test_an_oversized_form_body_is_refused_without_parsing(
    merchant_client,
    tenants,
):
    """The bound is on the declared length, before any decoding."""

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    response = merchant_client.post(
        f"/checkout/{token}/pay",
        headers={
            "Content-Type": (
                "application/x-www-form-urlencoded"
            )
        },
        content="csrf_token=" + "a" * 9000,
    )

    assert response.status_code == 200
    assert "had expired" in response.text


# ===============================================================
# I. The hosted checkout reads no cookie
# ===============================================================


def test_a_signed_in_merchant_opening_a_checkout_uses_no_session(
    merchant_client,
    tenants,
):
    """The structural property, exercised.

    A merchant administrator with a dashboard session may open a
    checkout link -- their own, or one another merchant sent them.
    The page must behave identically with and without that
    cookie, because the token is the only authority it reads.
    """

    shop = tenants["shop"]
    other = tenants["other"]

    order_id, _ = _create_order(merchant_client, shop)

    token, _, _ = _create_checkout(
        merchant_client,
        shop,
        order_id,
    )

    anonymous = merchant_client.get(f"/checkout/{token}")

    # The other merchant's session cookie attached.
    with_cookie = merchant_client.get(
        f"/checkout/{token}",
        headers=_session_headers(other),
    )

    assert anonymous.status_code == 200
    assert with_cookie.status_code == 200

    # The form token depends on the checkout session, not on any
    # browser session, so the two pages are the same page.
    def form_token(body):
        return re.search(
            r'name="csrf_token" value="([0-9a-f]{64})"',
            body,
        ).group(1)

    assert form_token(anonymous.text) == form_token(
        with_cookie.text
    )


def test_a_malformed_or_unknown_token_reads_the_same(
    merchant_client,
):
    """Every reason a link fails produces one page.

    A payer cannot act on the difference, and distinguishing them
    would let someone with a list of guesses learn which tokens
    once existed.
    """

    from app.payments.checkout_policy import (
        generate_checkout_token,
    )

    bodies = set()

    for token in (
        "pf_cs_" + "a" * 43,
        generate_checkout_token().token,
    ):
        response = merchant_client.get(f"/checkout/{token}")

        assert response.status_code == 404
        assert "no longer works" in response.text

        bodies.add(response.text)

    assert len(bodies) == 1, "two refusals rendered differently"

    # A mis-shaped segment is refused before any query runs.
    bad = merchant_client.get("/checkout/not-a-token")

    assert bad.status_code == 404
    assert "no longer works" in bad.text


# ===============================================================
# J. Assets and progressive enhancement
# ===============================================================


def test_the_stylesheet_and_script_are_served_from_this_origin(
    merchant_client,
):
    """No third-party request anywhere on the payment path."""

    css = merchant_client.get("/checkout/assets/payflow.css")

    assert css.status_code == 200
    assert css.headers["content-type"].startswith("text/css")
    assert "--marigold" in css.text

    js = merchant_client.get("/checkout/assets/payflow.js")

    assert js.status_code == 200

    # The ETag is content-addressed, so a changed asset cannot
    # serve from cache.
    assert css.headers["etag"]

    repeat = merchant_client.get(
        "/checkout/assets/payflow.css",
        headers={"If-None-Match": css.headers["etag"]},
    )

    assert repeat.status_code == 304


def test_the_checkout_page_requests_nothing_off_origin(
    merchant_client,
    tenants,
):
    """Checked against the rendered markup, not the intent."""

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    body = merchant_client.get(f"/checkout/{token}").text

    for offender in (
        "http://",
        "fonts.googleapis",
        "fonts.gstatic",
        "cdn.",
        "unpkg",
        "jsdelivr",
        "googletagmanager",
    ):
        assert offender not in body, offender

    # No inline script and no inline event handler, so the
    # Content-Security-Policy needs no `unsafe-inline`.
    assert "<script>" not in body
    assert "onclick" not in body
    assert "onload" not in body
    assert "javascript:" not in body


def test_the_payment_flow_works_with_no_javascript(
    merchant_client,
    tenants,
    migrator_engine,
):
    """Nothing in the journey depends on the one script.

    The payable page loads no script at all, and paying is a form
    submission. The script appears only on a page whose outcome
    can still change, and the "Check again" link does the same
    job without it.
    """

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    payable = merchant_client.get(f"/checkout/{token}").text

    assert "payflow.js" not in payable
    assert '<form class="act" method="post"' in payable

    paid = _pay(merchant_client, token)

    assert paid.status_code == 200

    # A settled outcome needs no poll either.
    assert "payflow.js" not in paid.text

    with migrator_engine.begin() as connection:
        count = connection.execute(
            text(
                "SELECT count(*) "
                f"FROM {SCHEMA}.payment_attempts "
                "WHERE order_id = :order"
            ),
            {"order": order_id},
        ).scalar_one()

    assert count == 1


def test_the_status_endpoint_carries_no_payment_detail(
    merchant_client,
    tenants,
):
    """What a script can reach is deliberately dull."""

    tenant = tenants["shop"]

    order_id, reference = _create_order(
        merchant_client,
        tenant,
    )

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    response = merchant_client.get(f"/checkout/{token}/status")

    assert response.status_code == 200

    payload = response.json()

    assert set(payload) == {"settled", "state"}

    assert reference not in response.text
    assert str(AMOUNT) not in response.text
    assert str(tenant.organization_id) not in response.text


# ===============================================================
# K. Every rendered page carries the security headers
# ===============================================================


def test_every_rendered_page_carries_every_security_header(
    merchant_client,
    tenants,
):
    """Applied per route, so a route that forgets is visible."""

    from app.web.layout import SECURITY_HEADERS

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    paths = (
        (f"/checkout/{token}", None),
        (f"/checkout/{token}/status", None),
        ("/checkout/pf_cs_" + "a" * 43, None),
        (f"{_base(tenant)}/payments", tenant),
        (f"{_base(tenant)}/payments/{order_id}", tenant),
        (f"{_base(tenant)}/checkouts", tenant),
        (f"{_base(tenant)}/api-keys", tenant),
        (f"{_base(tenant)}/webhooks", tenant),
        (f"{_base(tenant)}/activity", tenant),
    )

    for path, as_tenant in paths:
        headers = (
            _session_headers(as_tenant) if as_tenant else {}
        )

        response = merchant_client.get(path, headers=headers)

        for name, value in SECURITY_HEADERS.items():
            assert response.headers.get(name) == value, (
                path,
                name,
            )


def test_no_rendered_page_leaks_an_internal_detail(
    merchant_client,
    tenants,
):
    """No database text, no role name, no exception string."""

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    _pay(merchant_client, token)

    paths = (
        (f"/checkout/{token}", None),
        (f"{_base(tenant)}/payments", tenant),
        (f"{_base(tenant)}/payments/{order_id}", tenant),
        (f"{_base(tenant)}/api-keys", tenant),
        (f"{_base(tenant)}/webhooks", tenant),
        (f"{_base(tenant)}/activity", tenant),
    )

    for path, as_tenant in paths:
        headers = (
            _session_headers(as_tenant) if as_tenant else {}
        )

        body = merchant_client.get(
            path,
            headers=headers,
        ).text.lower()

        for forbidden in (
            "payflow_runtime",
            "payflow_migrator",
            "payflow_webhook",
            "postgresql",
            "psycopg",
            "sqlalchemy",
            "traceback",
            "insufficient_privilege",
            "42501",
            "sslmode",
            "database_url",
        ):
            assert forbidden not in body, (path, forbidden)


# ===============================================================
# L. The audit trail records what this phase made recordable
# ===============================================================


def test_credential_issuance_and_revocation_are_audited(
    merchant_client,
    tenants,
    migrator_engine,
):
    """The gap Phase 7G.7 left open, closed and measured.

    `merchant_api_credentials.py` was complete and audited
    nothing. Issuing a key delegates authority for up to a year;
    after a suspected compromise, "who gave this out and when was
    it taken away" is the first question.
    """

    tenant = tenants["shop"]

    secret, _ = _issue_key(merchant_client, tenant)

    with migrator_engine.begin() as connection:
        credential_id = connection.execute(
            text(
                "SELECT id "
                f"FROM {SCHEMA}.merchant_api_credentials "
                "WHERE organization_id = :org"
            ),
            {"org": tenant.organization_id},
        ).scalar_one()

    merchant_client.post(
        f"{_base(tenant)}/api-keys/{credential_id}/revoke",
        headers=_form_headers(tenant),
        content=f"csrf_token={_form_csrf(tenant)}",
        follow_redirects=False,
    )

    with migrator_engine.begin() as connection:
        rows = connection.execute(
            text(
                "SELECT event_type, actor_type, actor_id, "
                "event_metadata "
                f"FROM {SCHEMA}.payment_audit_events "
                "WHERE organization_id = :org "
                "AND event_type LIKE 'credential.%' "
                "ORDER BY occurred_at"
            ),
            {"org": tenant.organization_id},
        ).all()

    kinds = [row.event_type for row in rows]

    assert kinds == ["credential.issued", "credential.revoked"]

    for row in rows:
        assert row.actor_type == "merchant_user"
        assert row.actor_id == str(tenant.owner_id)

        metadata = (
            row.event_metadata
            if isinstance(row.event_metadata, dict)
            else json.loads(row.event_metadata)
        )

        # The public locator, never the secret.
        assert metadata["key_identifier"].startswith(
            "pf_sk_sbx_"
        )

        flat = json.dumps(metadata)

        assert secret not in flat
        assert (
            hashlib.sha256(secret.encode()).hexdigest()
            not in flat
        )


def test_a_payer_is_recorded_as_anonymous_not_as_a_user(
    merchant_client,
    tenants,
    migrator_engine,
):
    """The reason `payment_principals` exists.

    The convenient shortcut was to record the credential's or the
    merchant's user id as the actor for a payer's action. That is
    a lie in the trail that settles disputes.
    """

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(
        merchant_client,
        tenant,
        order_id,
    )

    _pay(merchant_client, token)

    with migrator_engine.begin() as connection:
        rows = connection.execute(
            text(
                "SELECT event_type, actor_type, actor_id "
                f"FROM {SCHEMA}.payment_audit_events "
                "WHERE organization_id = :org "
                "ORDER BY occurred_at"
            ),
            {"org": tenant.organization_id},
        ).all()

    by_type = {row.event_type: row for row in rows}

    # The order and the checkout link were created by a person.
    assert (
        by_type["payment_order.created"].actor_type
        == "merchant_user"
    )

    assert (
        by_type["checkout_session.created"].actor_type
        == "merchant_user"
    )

    # The attempt's facts came from the provider.
    assert (
        by_type["payment_attempt.created"].actor_type
        == "provider"
    )


def test_an_api_created_order_is_attributed_to_the_credential(
    merchant_client,
    tenants,
    migrator_engine,
):
    """Not to the person who issued the key, months earlier."""

    tenant = tenants["shop"]

    secret, _ = _issue_key(merchant_client, tenant)

    reference = f"ATTR-{uuid.uuid4().hex[:8]}"

    created = merchant_client.post(
        "/api/v1/merchant/payment-orders",
        headers={
            "Authorization": f"Bearer {secret}",
            "Idempotency-Key": uuid.uuid4().hex,
        },
        json={
            "merchant_order_reference": reference,
            "amount_minor_units": AMOUNT,
            "currency": CURRENCY,
        },
    )

    assert created.status_code == 201, created.text

    with migrator_engine.begin() as connection:
        row = connection.execute(
            text(
                "SELECT actor_type, actor_id "
                f"FROM {SCHEMA}.payment_audit_events "
                "WHERE organization_id = :org "
                "AND event_type = 'payment_order.created' "
                "AND subject_id = :order"
            ),
            {
                "org": tenant.organization_id,
                "order": uuid.UUID(created.json()["id"]),
            },
        ).one()

    assert row.actor_type == "api_credential"
    assert row.actor_id.startswith("pf_sk_sbx_")
    assert row.actor_id != str(tenant.owner_id)


# ===============================================================
# M. Return URL validation, end to end
# ===============================================================


@pytest.mark.parametrize(
    "candidate",
    [
        "http://evil.test/",
        "javascript:alert(1)",
        "https://pay.example.com@evil.test/",
        "https://evil.test/#fragment",
        "ftp://evil.test/",
    ],
)
def test_a_dangerous_return_url_is_refused(
    merchant_client,
    tenants,
    candidate,
):
    """An open redirector on a payment domain is worth more to a
    phisher than most bugs in the payment path."""

    tenant = tenants["shop"]

    secret, _ = _issue_key(merchant_client, tenant)

    reference = f"RU-{uuid.uuid4().hex[:8]}"

    created = merchant_client.post(
        "/api/v1/merchant/payment-orders",
        headers={
            "Authorization": f"Bearer {secret}",
            "Idempotency-Key": uuid.uuid4().hex,
        },
        json={
            "merchant_order_reference": reference,
            "amount_minor_units": AMOUNT,
            "currency": CURRENCY,
        },
    )

    assert created.status_code == 201

    response = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={
            "order_id": created.json()["id"],
            "return_url": candidate,
        },
    )

    assert response.status_code == 422, candidate


# ---------------------------------------------------------------
# Phase 7G.19. The merchant API's checkout contract, over HTTP.
#
# These exercise the real ASGI application through the real
# dependency graph, with keys issued through the real dashboard
# form, which is the 7G.17A pattern. What is asserted here cannot
# be asserted against the service directly: the status code, the
# published code, the headers, and what the response does NOT
# contain.
# ---------------------------------------------------------------


def test_the_api_refuses_a_second_session_without_intent(
    merchant_client,
    tenants,
):
    """409 with a published code, and the payer's link survives."""

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)
    secret, _ = _issue_key(merchant_client, tenant)

    first = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={"order_id": str(order_id)},
    )

    assert first.status_code == 201, first.text

    token = first.json()["checkout_url"].rsplit("/", 1)[-1]

    second = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={"order_id": str(order_id)},
    )

    assert second.status_code == 409, second.text
    assert second.json()["detail"]["code"] == (
        "checkout_session_active"
    )

    # The link a payer may be holding still works.
    alive = merchant_client.get(f"/checkout/{token}")

    assert alive.status_code == 200


def test_the_api_replaces_a_session_when_asked(
    merchant_client,
    tenants,
):
    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)
    secret, _ = _issue_key(merchant_client, tenant)

    first = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={"order_id": str(order_id)},
    )

    first_token = first.json()["checkout_url"].rsplit("/", 1)[-1]

    second = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={
            "order_id": str(order_id),
            "replace_active_session": True,
        },
    )

    assert second.status_code == 201, second.text

    body = second.json()

    assert body["replaced_active_session"] is True
    assert body["replayed"] is False

    second_token = body["checkout_url"].rsplit("/", 1)[-1]

    assert first_token != second_token

    dead = merchant_client.get(f"/checkout/{first_token}")
    alive = merchant_client.get(f"/checkout/{second_token}")

    assert dead.status_code == 404
    assert alive.status_code == 200


def test_replacing_nothing_is_honoured_as_a_plain_creation(
    merchant_client,
    tenants,
):
    """Asking to replace when there is nothing to replace is not
    an error: the caller's intent is satisfiable."""

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)
    secret, _ = _issue_key(merchant_client, tenant)

    response = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={
            "order_id": str(order_id),
            "replace_active_session": True,
        },
    )

    assert response.status_code == 201, response.text
    assert response.json()["replaced_active_session"] is False


def test_the_same_key_and_body_replays_without_a_second_session(
    merchant_client,
    tenants,
    migrator_engine,
):
    """The product owner's requirement, asserted end to end.

    Same key, same payload: no second session, no cancelled
    link, and 200 rather than 201 because nothing was created.
    """

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)
    secret, _ = _issue_key(merchant_client, tenant)
    key = f"idem-{uuid.uuid4().hex}"

    first = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={
            "Authorization": f"Bearer {secret}",
            "Idempotency-Key": key,
        },
        json={"order_id": str(order_id)},
    )

    assert first.status_code == 201, first.text

    token = first.json()["checkout_url"].rsplit("/", 1)[-1]

    second = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={
            "Authorization": f"Bearer {secret}",
            "Idempotency-Key": key,
        },
        json={"order_id": str(order_id)},
    )

    assert second.status_code == 200, second.text

    body = second.json()

    assert body["replayed"] is True
    assert body["id"] == first.json()["id"]

    # The token is NOT returned again. Only its digest is stored,
    # so there is no copy to hand back, and the alternative --
    # keeping a working bearer token at rest -- is what this
    # schema refuses to do.
    assert body["checkout_url"] is None

    # Exactly one session exists, and the first link still works.
    with migrator_engine.begin() as connection:
        sessions = connection.execute(
            text(
                "SELECT count(*) FROM payflow.checkout_sessions "
                "WHERE order_id = :order_id"
            ),
            {"order_id": order_id},
        ).scalar_one()

    assert sessions == 1

    alive = merchant_client.get(f"/checkout/{token}")

    assert alive.status_code == 200


def test_the_same_key_with_a_different_body_is_refused(
    merchant_client,
    tenants,
):
    """Replaying would answer one request with another's session."""

    tenant = tenants["shop"]

    first_order, _ = _create_order(merchant_client, tenant)
    second_order, _ = _create_order(merchant_client, tenant)
    secret, _ = _issue_key(merchant_client, tenant)
    key = f"idem-{uuid.uuid4().hex}"

    created = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={
            "Authorization": f"Bearer {secret}",
            "Idempotency-Key": key,
        },
        json={"order_id": str(first_order)},
    )

    assert created.status_code == 201, created.text

    conflict = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={
            "Authorization": f"Bearer {secret}",
            "Idempotency-Key": key,
        },
        json={"order_id": str(second_order)},
    )

    assert conflict.status_code == 409, conflict.text
    assert conflict.json()["detail"]["code"] == (
        "idempotency_key_reused"
    )


def test_one_tenants_idempotency_key_cannot_resolve_anothers(
    merchant_client,
    tenants,
):
    """The index is tenant-qualified, so key choice cannot
    collide across merchants."""

    shop = tenants["shop"]
    other = tenants["other"]

    shop_order, _ = _create_order(merchant_client, shop)
    other_order, _ = _create_order(merchant_client, other)

    shop_secret, _ = _issue_key(merchant_client, shop)
    other_secret, _ = _issue_key(merchant_client, other)

    key = "shared-key-value-aaaa"

    first = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={
            "Authorization": f"Bearer {shop_secret}",
            "Idempotency-Key": key,
        },
        json={"order_id": str(shop_order)},
    )

    second = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={
            "Authorization": f"Bearer {other_secret}",
            "Idempotency-Key": key,
        },
        json={"order_id": str(other_order)},
    )

    assert first.status_code == 201, first.text
    assert second.status_code == 201, second.text
    assert first.json()["id"] != second.json()["id"]


def test_a_refused_replacement_is_audited(
    merchant_client,
    tenants,
    migrator_engine,
):
    """Auditable intent means the refusal is in the trail too.

    An operator investigating a disputed checkout needs to find
    attempts to invalidate a payer's live link, not only the ones
    that succeeded.
    """

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)
    secret, _ = _issue_key(merchant_client, tenant)

    merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={"order_id": str(order_id)},
    )

    refused = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={"order_id": str(order_id)},
    )

    assert refused.status_code == 409

    with migrator_engine.begin() as connection:
        rows = connection.execute(
            text(
                "SELECT outcome, event_metadata "
                "FROM payflow.payment_audit_events "
                "WHERE subject_id = :order_id "
                "AND event_type = 'checkout_session.denied'"
            ),
            {"order_id": order_id},
        ).fetchall()

    assert len(rows) == 1

    outcome, metadata = rows[0]

    assert outcome == "denied"
    assert metadata["reason"] == "checkout_session_active"
    assert metadata["replace_active_session"] is False
    # The active session is named, so the operator can find it.
    assert "active_checkout_session_id" in metadata


def test_a_successful_replacement_records_the_intent(
    merchant_client,
    tenants,
    migrator_engine,
):
    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)
    secret, _ = _issue_key(merchant_client, tenant)

    merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={"order_id": str(order_id)},
    )

    merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={
            "order_id": str(order_id),
            "replace_active_session": True,
        },
    )

    with migrator_engine.begin() as connection:
        rows = connection.execute(
            text(
                "SELECT event_metadata "
                "FROM payflow.payment_audit_events "
                "WHERE subject_id = :order_id "
                "AND event_type = 'checkout_session.created' "
                "ORDER BY occurred_at"
            ),
            {"order_id": order_id},
        ).fetchall()

    assert len(rows) == 2

    first, second = (row[0] for row in rows)

    assert first["replace_active_session"] is False
    assert first["replaced_active_session"] is False
    assert second["replace_active_session"] is True
    assert second["replaced_active_session"] is True


def test_no_audit_row_carries_an_idempotency_key(
    merchant_client,
    tenants,
    migrator_engine,
):
    """The key is caller-chosen and may encode the merchant's own
    identifiers, so only its presence is recorded."""

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)
    secret, _ = _issue_key(merchant_client, tenant)
    key = f"idem-{uuid.uuid4().hex}"

    merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={
            "Authorization": f"Bearer {secret}",
            "Idempotency-Key": key,
        },
        json={"order_id": str(order_id)},
    )

    with migrator_engine.begin() as connection:
        rows = connection.execute(
            text(
                "SELECT event_metadata::text "
                "FROM payflow.payment_audit_events "
                "WHERE subject_id = :order_id"
            ),
            {"order_id": order_id},
        ).fetchall()

    assert rows

    for (rendered,) in rows:
        assert key not in rendered

    assert any("idempotent" in row[0] for row in rows)


# ---------------------------------------------------------------
# Phase 7G.19. The rate limits, over HTTP.
# ---------------------------------------------------------------


def _fill_order_bucket(engine, organization_id, scope, count):
    """Put `count` rows in one bucket directly.

    Deterministic by construction: the ceiling is reached by
    writing rows, not by issuing requests at a rate and hoping.
    Nothing here sleeps.
    """

    with engine.begin() as connection:
        for _ in range(count):
            connection.execute(
                text(
                    "INSERT INTO "
                    "payflow.request_throttle_attempts "
                    "(organization_id, scope, subject) "
                    "VALUES (:org, :scope, :subject)"
                ),
                {
                    "org": organization_id,
                    "scope": scope,
                    "subject": str(organization_id).lower(),
                },
            )


def _drain_bucket(engine, organization_id, scope):
    """Remove every row `_fill_order_bucket` put in one bucket.

    Phase 7G.25. This tenant's `order_org`/`checkout_create_org`
    buckets are no longer read only by the API route this test
    exercises: `create_order_view`/`create_checkout_view` now
    share them too, and this tenant is reused by dozens of other
    tests in this module. Left unfilled, 200 rows this test wrote
    on purpose would otherwise throttle an unrelated later test's
    dashboard form submission for no reason it could see.
    """

    with engine.begin() as connection:
        connection.execute(
            text(
                "DELETE FROM payflow.request_throttle_attempts "
                "WHERE organization_id = :org AND scope = :scope"
            ),
            {"org": organization_id, "scope": scope},
        )


def test_order_creation_answers_429_with_retry_after(
    merchant_client,
    tenants,
    migrator_engine,
):
    """The published contract on a throttled order creation."""

    tenant = tenants["shop"]
    organization_id = tenant.organization_id

    secret, _ = _issue_key(merchant_client, tenant)

    _fill_order_bucket(
        migrator_engine, organization_id, "order_org", 200
    )

    response = merchant_client.post(
        "/api/v1/merchant/payment-orders",
        headers={
            "Authorization": f"Bearer {secret}",
            "Idempotency-Key": f"idem-{uuid.uuid4().hex}",
        },
        json={
            "merchant_order_reference": f"RL-{uuid.uuid4().hex[:8]}",
            "amount_minor_units": AMOUNT,
            "currency": CURRENCY,
        },
    )

    assert response.status_code == 429, response.text
    assert response.json()["detail"]["code"] == "rate_limited"

    retry_after = response.headers.get("Retry-After")

    assert retry_after is not None
    assert int(retry_after) >= 1

    _drain_bucket(migrator_engine, organization_id, "order_org")


def test_a_throttled_order_creation_creates_no_order(
    merchant_client,
    tenants,
    migrator_engine,
):
    """Structural, not careful: the limiter runs before the
    service, so a throttled request never reaches the code that
    could write anything."""

    tenant = tenants["shop"]
    organization_id = tenant.organization_id

    secret, _ = _issue_key(merchant_client, tenant)

    reference = f"RL-{uuid.uuid4().hex[:8]}"

    _fill_order_bucket(
        migrator_engine, organization_id, "order_org", 200
    )

    response = merchant_client.post(
        "/api/v1/merchant/payment-orders",
        headers={
            "Authorization": f"Bearer {secret}",
            "Idempotency-Key": f"idem-{uuid.uuid4().hex}",
        },
        json={
            "merchant_order_reference": reference,
            "amount_minor_units": AMOUNT,
            "currency": CURRENCY,
        },
    )

    assert response.status_code == 429

    with migrator_engine.begin() as connection:
        orders = connection.execute(
            text(
                "SELECT count(*) FROM payflow.payment_orders "
                "WHERE merchant_order_reference = :reference"
            ),
            {"reference": reference},
        ).scalar_one()

    assert orders == 0

    _drain_bucket(migrator_engine, organization_id, "order_org")


def test_the_429_body_names_no_ceiling_or_bucket(
    merchant_client,
    tenants,
    migrator_engine,
):
    """The limits are the shape of the control.

    A caller learns the wait from Retry-After and nothing else:
    not which bucket, not how large it is, not how much is left.
    """

    tenant = tenants["shop"]
    organization_id = tenant.organization_id

    secret, _ = _issue_key(merchant_client, tenant)

    _fill_order_bucket(
        migrator_engine, organization_id, "order_org", 200
    )

    response = merchant_client.post(
        "/api/v1/merchant/payment-orders",
        headers={
            "Authorization": f"Bearer {secret}",
            "Idempotency-Key": f"idem-{uuid.uuid4().hex}",
        },
        json={
            "merchant_order_reference": f"RL-{uuid.uuid4().hex[:8]}",
            "amount_minor_units": AMOUNT,
            "currency": CURRENCY,
        },
    )

    assert response.status_code == 429

    body = response.text

    for forbidden in (
        "order_org",
        "order_actor",
        "order_denied",
        "120",
        "ceiling",
        "bucket",
        "window",
    ):
        assert forbidden not in body, forbidden

    _drain_bucket(migrator_engine, organization_id, "order_org")


def test_a_throttled_checkout_creation_invalidates_no_link(
    merchant_client,
    tenants,
    migrator_engine,
):
    """The C1 threat, asserted on the live link rather than
    inferred from the ordering.

    A throttled request must not supersede the open session: the
    limiter runs before the service, so it cannot, and this
    asserts the consequence directly.
    """

    tenant = tenants["shop"]
    organization_id = tenant.organization_id

    order_id, _ = _create_order(merchant_client, tenant)
    secret, _ = _issue_key(merchant_client, tenant)

    created = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={"order_id": str(order_id)},
    )

    assert created.status_code == 201, created.text

    token = created.json()["checkout_url"].rsplit("/", 1)[-1]

    _fill_order_bucket(
        migrator_engine,
        organization_id,
        "checkout_create_org",
        200,
    )

    throttled = merchant_client.post(
        "/api/v1/merchant/checkout-sessions",
        headers={"Authorization": f"Bearer {secret}"},
        json={
            "order_id": str(order_id),
            "replace_active_session": True,
        },
    )

    assert throttled.status_code == 429, throttled.text

    # The payer's link survived a request that asked to replace
    # it, because the request never reached the service.
    alive = merchant_client.get(f"/checkout/{token}")

    assert alive.status_code == 200

    _drain_bucket(
        migrator_engine, organization_id, "checkout_create_org"
    )


def test_the_checkout_poll_survives_its_own_designed_rate(
    merchant_client,
    tenants,
):
    """The test that stops a future tightening breaking checkout.

    The client polls 24 times a minute. If a later edit lowered
    the per-session ceiling under that, the product would throttle
    itself and this fails rather than a payer discovering it.
    """

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)

    token, _, _ = _create_checkout(merchant_client, tenant, order_id)

    for index in range(24):
        response = merchant_client.get(f"/checkout/{token}/status")

        assert response.status_code == 200, (
            f"poll {index + 1} of 24 was refused: {response.text}"
        )


def test_the_hosted_checkout_answers_html_when_throttled(
    merchant_client,
    tenants,
    migrator_engine,
):
    """A payer is a person, so the refusal is a page.

    Not JSON and not a bare 429: the reader has done nothing
    wrong and the page says so.
    """

    tenant = tenants["shop"]
    organization_id = tenant.organization_id

    order_id, _ = _create_order(merchant_client, tenant)
    token, _, _ = _create_checkout(merchant_client, tenant, order_id)

    # Resolve the session id so its bucket can be filled.
    with migrator_engine.begin() as connection:
        session_id = connection.execute(
            text(
                "SELECT id FROM payflow.checkout_sessions "
                "WHERE order_id = :order_id "
                "AND status = 'open'"
            ),
            {"order_id": order_id},
        ).scalar_one()

        for _ in range(200):
            connection.execute(
                text(
                    "INSERT INTO "
                    "payflow.request_throttle_attempts "
                    "(organization_id, scope, subject) "
                    "VALUES (:org, :scope, :subject)"
                ),
                {
                    "org": organization_id,
                    "scope": "checkout_request_session",
                    "subject": str(session_id).lower(),
                },
            )

    response = merchant_client.get(f"/checkout/{token}")

    assert response.status_code == 429, response.text
    assert "text/html" in response.headers["content-type"]
    assert int(response.headers["Retry-After"]) >= 1

    # Reassuring, and revealing nothing.
    assert "Nothing has been charged" in response.text

    for forbidden in (
        "checkout_request_session",
        "ceiling",
        "bucket",
    ):
        assert forbidden not in response.text


def test_the_status_poll_answers_json_when_throttled(
    merchant_client,
    tenants,
    migrator_engine,
):
    """And it reports NOT settled.

    Being throttled says nothing about the payment. A client that
    treated 429 as a settled outcome would stop polling a payment
    still in flight.
    """

    tenant = tenants["shop"]
    organization_id = tenant.organization_id

    order_id, _ = _create_order(merchant_client, tenant)
    token, _, _ = _create_checkout(merchant_client, tenant, order_id)

    with migrator_engine.begin() as connection:
        session_id = connection.execute(
            text(
                "SELECT id FROM payflow.checkout_sessions "
                "WHERE order_id = :order_id "
                "AND status = 'open'"
            ),
            {"order_id": order_id},
        ).scalar_one()

        for _ in range(200):
            connection.execute(
                text(
                    "INSERT INTO "
                    "payflow.request_throttle_attempts "
                    "(organization_id, scope, subject) "
                    "VALUES (:org, :scope, :subject)"
                ),
                {
                    "org": organization_id,
                    "scope": "checkout_request_session",
                    "subject": str(session_id).lower(),
                },
            )

    response = merchant_client.get(f"/checkout/{token}/status")

    assert response.status_code == 429, response.text
    assert response.json()["settled"] is False
    assert int(response.headers["Retry-After"]) >= 1


def test_a_valid_checkout_token_writes_no_tenant_less_row(
    merchant_client,
    tenants,
    migrator_engine,
):
    """The asymmetry that bounds the tenant-less table.

    A real payer holding a valid link is counted against their
    session. They contribute nothing to the table an
    unauthenticated caller can grow.
    """

    tenant = tenants["shop"]

    order_id, _ = _create_order(merchant_client, tenant)
    token, _, _ = _create_checkout(merchant_client, tenant, order_id)

    with migrator_engine.begin() as connection:
        before = connection.execute(
            text(
                "SELECT count(*) FROM "
                "payflow.source_throttle_attempts "
                "WHERE scope = 'checkout_unresolved'"
            )
        ).scalar_one()

    response = merchant_client.get(f"/checkout/{token}")

    assert response.status_code == 200

    with migrator_engine.begin() as connection:
        after = connection.execute(
            text(
                "SELECT count(*) FROM "
                "payflow.source_throttle_attempts "
                "WHERE scope = 'checkout_unresolved'"
            )
        ).scalar_one()

    assert after == before


def test_an_unresolvable_token_is_counted_as_unresolved(
    merchant_client,
    migrator_engine,
):
    """And the response is still the ordinary expired page.

    A refusal that said "that token does not exist, and you are
    throttled for asking" would confirm the first half.
    """

    with migrator_engine.begin() as connection:
        before = connection.execute(
            text(
                "SELECT count(*) FROM "
                "payflow.source_throttle_attempts "
                "WHERE scope = 'checkout_unresolved'"
            )
        ).scalar_one()

    # Correctly shaped and certainly not issued: 32 random bytes.
    token = "pf_cs_" + secrets.token_urlsafe(32)[:43]

    response = merchant_client.get(f"/checkout/{token}")

    assert response.status_code == 404
    assert "no longer works" in response.text

    with migrator_engine.begin() as connection:
        after = connection.execute(
            text(
                "SELECT count(*) FROM "
                "payflow.source_throttle_attempts "
                "WHERE scope = 'checkout_unresolved'"
            )
        ).scalar_one()

    assert after == before + 1
