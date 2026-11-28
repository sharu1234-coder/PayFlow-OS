"""End-to-end provider webhook ingestion against real PostgreSQL.

Explicit opt-in only, against the independently attested
disposable lab. Never runs by default and never against the
protected development database.

This is the file where the whole chain is real at once: a real
sealed credential in a real table, a real HMAC over the real
bytes an HTTP client sent, and a real unique-constrained insert
deciding replay. The offline suites prove the HTTP layer's
contract and the policy's decision table; this one proves the
parts that only a database can prove.

The credential session is the real one
-------------------------------------

Since Phase 7G.6B these tests use the **shipped** secret-access
seam: `app.services.webhook_verifier_session`, configured with
`PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL` pointing at the
dedicated read-only `payflow_webhook_verifier` account. Nothing
is stubbed or stood in for. A delivery that authenticates here
authenticates through the same code and the same database role a
deployment would use.

That account can read 14 columns of the credential table and 8
of the endpoint table, and nothing else in the database. Its
privileges are verified independently in
test_webhook_verifier_privileges_postgres.py.

`payflow_runtime` still holds no privilege of any kind on the
credential table; it performs only the inbox insert. Two tests
pin that down:

    test_the_runtime_role_cannot_read_a_sealed_secret
    test_an_unconfigured_verifier_authenticates_nothing

The first proves the preserved restriction. The second proves
that with the verifier connection absent, the route still
authenticates nothing at all.

No payment is processed, no provider is contacted, no worker
runs, no payment state changes and no reference is assigned.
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
from pydantic import SecretStr
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from app.api import provider_webhooks as route_module
from app.core.key_management import parse_keyring
from app.core.local_key_backend import LocalKeyringOpener
from app.core.local_kms_backend import (
    LocalDataKeyOpener,
    parse_kek_ring,
)
from app.credentials.provider_credential_policy import (
    endpoint_token_digest,
    generate_endpoint_token,
    provider_credential_aad,
)
from app.payments.webhook_ingestion_policy import (
    MAX_WEBHOOK_BODY_BYTES,
    UNAUTHENTICATED_DETAIL,
)
from app.verifier_main import create_verifier_app
from app.core.tenant_context import bind_tenant
from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_WEBHOOK_HTTP_TEST_DB"

SCHEMA = "payflow"

NOW = datetime(2026, 11, 23, 12, 0, 0, tzinfo=timezone.utc)

PROVIDER_CODE = "sandbox_sim"


def _lab_key() -> str:
    """A real random key; the keyring refuses an all-zero one."""

    return (
        base64.urlsafe_b64encode(secrets.token_bytes(32))
        .decode("ascii")
        .rstrip("=")
    )


LAB_KEY_ENCODED = _lab_key()

LAB_KEYRING = parse_keyring(
    f"whk1:{LAB_KEY_ENCODED}", "whk1"
)

# The key-wrapping half, added in Phase 7G.14. A DIFFERENT key
# from the one above: a key-encryption key that is also a
# data-encryption key is refused, because it would wrap every
# data key under a value the legacy configuration already
# exposes.
#
# This suite deliberately keeps sealing LEGACY credentials. That
# is the coverage the dual-read window needs -- it proves a
# credential sealed before this phase still authenticates a real
# delivery over the whole HTTP path -- so the unwrap capability
# below is built and handed to the route without any row needing
# it. `test_credential_envelope_postgres.py` covers the envelope
# rows.
LAB_KEK_ENCODED = _lab_key()

LAB_KEK_RING = parse_kek_ring(
    f"kek1:{LAB_KEK_ENCODED}", "kek1"
)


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
# Signing helpers: the provider's side of the wire
# ---------------------------------------------------------------


def sign(secret: bytes, timestamp: str, raw: bytes) -> str:
    """Produce the header a provider holding `secret` would send."""

    message = b"v1." + timestamp.encode("ascii") + b"." + raw

    return "v1=" + hmac.new(
        secret,
        message,
        hashlib.sha256,
    ).hexdigest()


def event_bytes(
    *,
    organization_id,
    event_id,
    event_type="payment.succeeded",
    object_id=None,
    occurred_at=None,
    spacing=False,
) -> bytes:
    payload = {
        "event_id": event_id,
        "organization_id": str(organization_id),
        "provider_code": PROVIDER_CODE,
        "event_type": event_type,
        "provider_object_id": (
            object_id
            or ("sim_pay_" + uuid.uuid4().hex)
        ),
        "occurred_at": occurred_at or int(time.time()) - 5,
    }

    if spacing:
        # Deliberately non-canonical: wide separators and an
        # unsorted key order. The signature is over these exact
        # bytes, so any reserialization anywhere would break it.
        return json.dumps(
            payload,
            separators=(" ,  ", " :  "),
        ).encode("utf-8")

    return json.dumps(payload).encode("utf-8")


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
# Committed fixtures. The route commits, so these cannot live in
# a rolled-back transaction; they are removed on teardown.
# ---------------------------------------------------------------


@pytest.fixture(scope="module")
def tenants(migrator_engine):
    organization_a = uuid.uuid4()
    organization_b = uuid.uuid4()

    with migrator_engine.begin() as connection:
        for identifier, slug in (
            (organization_a, "whk-tenant-a"),
            (organization_b, "whk-tenant-b"),
        ):
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.organizations "
                    "(id, name, slug, status, created_at) VALUES "
                    "(:id, :name, :slug, 'active', :created_at)"
                ),
                {
                    "id": identifier,
                    "name": slug,
                    "slug": slug,
                    "created_at": NOW,
                },
            )

    try:
        yield {"a": organization_a, "b": organization_b}
    finally:
        with migrator_engine.begin() as connection:
            for table, column in (
                # Phase 7G.12: an accepted delivery now records a
                # payment audit event, whose organization_id
                # foreign key is ON DELETE RESTRICT. These rows
                # therefore have to go before the tenants do, or
                # the tenant delete is refused and the suite
                # leaves residue behind.
                ("payment_audit_events", "organization_id"),
                ("payment_attempt_transitions", "organization_id"),
                ("provider_event_inbox", "organization_id"),
                ("payment_attempts", "organization_id"),
                ("payment_orders", "organization_id"),
                (
                    "provider_webhook_credentials",
                    "organization_id",
                ),
                ("provider_webhook_endpoints", "organization_id"),
                ("organizations", "id"),
            ):
                connection.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.{table} "
                        f"WHERE {column} IN (:a, :b)"
                    ),
                    {"a": organization_a, "b": organization_b},
                )


def _provision(connection, *, organization_id, account_ref):
    """Create one endpoint with one active sealed credential.

    Activation is anchored a day in the past rather than at a
    fixed wall-clock constant. The schema requires
    retired_at >= activated_at, and a lifecycle test retires the
    credential "five minutes ago", so an activation timestamp
    that could sit in the future would violate that constraint.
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
            ":ref, :digest, 'active', :created_at)"
        ),
        {
            "id": endpoint_id,
            "org": organization_id,
            "code": PROVIDER_CODE,
            "ref": account_ref,
            "digest": endpoint_token_digest(token),
            "created_at": activated_at,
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
            ":created_at, :created_at)"
        ),
        {
            "id": credential_id,
            "org": organization_id,
            "endpoint": endpoint_id,
            "key_id": sealed.key_id,
            "nonce": sealed.nonce,
            "ciphertext": sealed.ciphertext,
            "aad": sealed.aad_sha256,
            "created_at": activated_at,
        },
    )

    return SimpleNamespace(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        account_ref=account_ref,
        token=token,
        secret=secret,
        url=f"/api/v1/provider-webhooks/{token}",
    )


@pytest.fixture(scope="module")
def endpoints(migrator_engine, tenants):
    with migrator_engine.begin() as connection:
        first = _provision(
            connection,
            organization_id=tenants["a"],
            account_ref="acct_tenant_a",
        )

        second = _provision(
            connection,
            organization_id=tenants["b"],
            account_ref="acct_tenant_b",
        )

    return {"a": first, "b": second}


@pytest.fixture
def inbox_rows(migrator_engine, tenants):
    """Count and clear inbox rows for the test organizations."""

    def count():
        with migrator_engine.begin() as connection:
            return connection.execute(
                text(
                    "SELECT count(*) FROM "
                    f"{SCHEMA}.provider_event_inbox "
                    "WHERE organization_id IN (:a, :b)"
                ),
                {"a": tenants["a"], "b": tenants["b"]},
            ).scalar_one()

    yield count

    with migrator_engine.begin() as connection:
        # The audit rows reference the tenant, not the inbox row,
        # so they are removed here as well rather than cascading.
        for table in (
            "payment_audit_events",
            "provider_event_inbox",
        ):
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.{table} "
                    "WHERE organization_id IN (:a, :b)"
                ),
                {"a": tenants["a"], "b": tenants["b"]},
            )


# ---------------------------------------------------------------
# The application under test
# ---------------------------------------------------------------


def lab_settings(**overrides):
    """VerifierSettings-shaped. No merchant fields at all.

    Deliberately carries no `database_url`: this suite drives the
    verifier application, which must work without the merchant
    application's configuration.
    """

    values = {
        "app_env": "development",
        "provider_webhook_ingestion_enabled": True,
        "sandbox_payment_attempts_enabled": True,
        # The same material as the rings above. Startup now
        # BUILDS the capabilities rather than only checking the
        # settings are present, so a placeholder would refuse to
        # start the app -- and naming the same material keeps the
        # configuration and the stubbed capability describing one
        # deployment rather than two.
        "provider_credential_encryption_keys": SecretStr(
            f"whk1:{LAB_KEY_ENCODED}"
        ),
        "provider_credential_active_key_id": "whk1",
        "provider_credential_kms_backend": "local",
        "provider_credential_kek_keys": SecretStr(
            f"kek1:{LAB_KEK_ENCODED}"
        ),
        "provider_credential_active_kek_id": "kek1",
        "provider_webhook_verifier_database_url": (
            os.environ.get(
                "PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL"
            )
        ),
        "provider_webhook_ingest_database_url": (
            os.environ.get(
                "PROVIDER_WEBHOOK_INGEST_DATABASE_URL"
            )
        ),
    }

    values.update(overrides)

    return SimpleNamespace(**values)


@pytest.fixture
def client(monkeypatch, runtime_engine, migrator_engine):
    """The real VERIFIER application, wired to real roles.

    Since Phase 7G.6D this drives `app.verifier_main`, not the
    merchant application. Nothing is stubbed except the opener's
    construction, which is built from the lab keyring rather than
    parsed from a configuration string.

    Two real database identities, as a deployment would have:

    - credential read: `payflow_webhook_verifier`, read-only,
      through the shipped seam,
    - inbox write: the separately configured ingest seam, which
      in this lab is `payflow_runtime` because the dedicated
      `payflow_webhook_ingestor` role is proposed and not
      approved. That interim is asserted below so the suite
      states what it is actually using.
    """

    settings = lab_settings()

    monkeypatch.setattr(
        route_module,
        "get_settings",
        lambda: settings,
    )

    # The opener capability, built from the lab keyring. It has
    # no `seal` method, so this process cannot mint a credential.
    monkeypatch.setattr(
        route_module,
        "verifier_key_capabilities",
        lambda _settings: (
            LocalKeyringOpener(LAB_KEYRING),
            LocalDataKeyOpener(LAB_KEK_RING),
        ),
    )

    from app.services import webhook_ingest_session as ingest
    from app.services import webhook_verifier_session as seam

    assert settings.provider_webhook_verifier_database_url, (
        "The verifier connection must be configured for this "
        "suite; migrations f1a9d4e82c73 and b2d5c81f4a37 "
        "must also be applied."
    )
    assert settings.provider_webhook_ingest_database_url, (
        "The ingest connection must be configured for this suite"
    )

    monkeypatch.setattr(seam, "get_settings", lambda: settings)
    seam.reset_verifier_connection()
    ingest.reset_ingest_connection()

    # Confirm both seams resolved the accounts we expect before
    # any delivery is attempted.
    assert seam.verifier_role_name() == lab.VERIFIER_ROLE
    assert ingest.ingest_role_name(settings) == lab.INGEST_ROLE
    assert ingest.ingest_role_name(settings) != lab.RUNTIME_ROLE

    route_module.reset_rate_limits()

    application = create_verifier_app(settings)

    with TestClient(application) as test_client:
        yield test_client

    route_module.reset_rate_limits()
    seam.reset_verifier_connection()
    ingest.reset_ingest_connection()


def deliver(client, endpoint, raw, *, timestamp=None, signature=None):
    stamp = timestamp or str(int(time.time()))

    return client.post(
        endpoint.url,
        content=raw,
        headers={
            "content-type": "application/json",
            "x-payflow-signature": (
                signature
                if signature is not None
                else sign(endpoint.secret, stamp, raw)
            ),
            "x-payflow-timestamp": stamp,
        },
    )


# ---------------------------------------------------------------
# The preserved restriction
# ---------------------------------------------------------------


def test_the_runtime_role_cannot_read_a_sealed_secret(
    runtime_engine,
):
    """The property this whole design exists to keep.

    The application's own database account must not be able to
    read a provider signing secret, so that a flaw anywhere in
    the authenticated surface cannot reach one.
    """

    with runtime_engine.connect() as connection:
        with pytest.raises(ProgrammingError) as error:
            connection.execute(
                text(
                    "SELECT ciphertext FROM "
                    f"{SCHEMA}.provider_webhook_credentials"
                )
            )

        assert "permission denied" in str(error.value).lower()

        connection.rollback()


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT * FROM {s}.provider_webhook_credentials",
        "SELECT id FROM {s}.provider_webhook_credentials",
        "SELECT count(*) FROM {s}.provider_webhook_credentials",
        "INSERT INTO {s}.provider_webhook_credentials (id) "
        "VALUES (gen_random_uuid())",
        "UPDATE {s}.provider_webhook_credentials SET version = 2",
        "DELETE FROM {s}.provider_webhook_credentials",
    ],
)
def test_the_runtime_role_is_refused_every_credential_statement(
    runtime_engine,
    statement,
):
    with runtime_engine.connect() as connection:
        with pytest.raises(ProgrammingError):
            connection.execute(
                text(statement.format(s=SCHEMA))
            )

        connection.rollback()


def test_the_runtime_role_may_still_read_endpoints(
    runtime_engine,
    endpoints,
):
    """Endpoints hold no secret, only a selector digest.

    Confirming the read works is what makes the credential
    refusal above meaningful: the restriction is specific, not a
    blanket failure to reach the schema.
    """

    with runtime_engine.connect() as connection:
        found = connection.execute(
            text(
                "SELECT status FROM "
                f"{SCHEMA}.provider_webhook_endpoints "
                "WHERE id = :id"
            ),
            {"id": endpoints["a"].endpoint_id},
        ).scalar_one()

        assert found == "active"


def test_an_unconfigured_verifier_refuses_to_start(
    monkeypatch,
):
    """Absent configuration is now caught at startup, not at the
    first delivery.

    Before Phase 7G.6D this produced a 503 per request, which is
    indistinguishable from a transport fault and hides a
    deployment mistake. The verifier now refuses to come up at
    all.
    """

    from app.core.verifier_config import (
        VerifierConfigurationError,
    )

    for field in (
        "provider_webhook_verifier_database_url",
        "provider_webhook_ingest_database_url",
        # The key-wrapping settings are mandatory since Phase
        # 7G.14: a verifier that cannot unwrap a data key cannot
        # open any credential provisioned since then.
        "provider_credential_kms_backend",
        "provider_credential_kek_keys",
        "provider_credential_active_kek_id",
    ):
        with pytest.raises(VerifierConfigurationError):
            create_verifier_app(lab_settings(**{field: None}))

    # The legacy pair is optional as a pair and forbidden as a
    # half, so removing one is still refused -- for a different
    # and now more informative reason.
    for field in (
        "provider_credential_encryption_keys",
        "provider_credential_active_key_id",
    ):
        with pytest.raises(VerifierConfigurationError):
            create_verifier_app(lab_settings(**{field: None}))


def test_an_unreachable_credential_store_fails_closed(
    monkeypatch,
    endpoints,
):
    """A configured but unusable verifier account gives 503.

    The real seam, pointed at the approved lab target with the
    wrong password, so the connection is attempted and refused.
    Nothing is stubbed, so this exercises the actual failure a
    credential-store outage would produce: fail closed, record
    nothing, let the provider retry.

    The target deliberately stays the attested lab: steering the
    URL at another host to force a failure would be refused by
    the session guard, and rightly.
    """

    from app.services import webhook_ingest_session as ingest
    from app.services import webhook_verifier_session as seam

    settings = lab_settings(
        provider_webhook_verifier_database_url=str(
            lab.role_url(lab.VERIFIER_ROLE).set(
                password="deliberately-wrong-password",
            )
        ),
    )

    monkeypatch.setattr(
        route_module,
        "get_settings",
        lambda: settings,
    )
    monkeypatch.setattr(seam, "get_settings", lambda: settings)
    monkeypatch.setattr(
        route_module,
        "verifier_key_capabilities",
        lambda _settings: (
            LocalKeyringOpener(LAB_KEYRING),
            LocalDataKeyOpener(LAB_KEK_RING),
        ),
    )

    seam.reset_verifier_connection()
    ingest.reset_ingest_connection()
    route_module.reset_rate_limits()

    endpoint = endpoints["a"]
    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_unreachable_" + uuid.uuid4().hex[:8],
    )

    try:
        with TestClient(
            create_verifier_app(settings)
        ) as unreachable:
            response = deliver(unreachable, endpoint, raw)

        assert response.status_code == 503

        # And the refusal must not quote the connection string.
        assert "deliberately-wrong-password" not in response.text
        assert "127.0.0.1" not in response.text
        assert "postgresql" not in response.text
    finally:
        seam.reset_verifier_connection()
        ingest.reset_ingest_connection()


# ---------------------------------------------------------------
# A real signature over real bytes
# ---------------------------------------------------------------


def test_a_correctly_signed_delivery_is_recorded_once(
    client,
    migrator_engine,
    endpoints,
    inbox_rows,
):
    endpoint = endpoints["a"]
    event_id = "evt_ok_" + uuid.uuid4().hex[:10]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id=event_id,
    )

    response = deliver(client, endpoint, raw)

    assert response.status_code == 202

    payload = response.json()

    assert payload["received"] is True
    assert payload["signature_verified"] is True
    assert payload["provider_authenticated"] is True
    assert payload["accepted_into_inbox"] is True
    assert payload["replayed"] is False
    assert payload["state_transition_authorized"] is False

    assert inbox_rows() == 1

    with migrator_engine.begin() as connection:
        row = connection.execute(
            text(
                "SELECT organization_id, provider_code, "
                "event_id, event_type, payload_sha256, status "
                f"FROM {SCHEMA}.provider_event_inbox "
                "WHERE event_id = :event_id"
            ),
            {"event_id": event_id},
        ).one()

    assert row.organization_id == endpoint.organization_id
    assert row.provider_code == PROVIDER_CODE
    assert row.event_type == "payment.succeeded"
    assert row.status == "received"

    # The decisive raw-body property, measured at the database.
    assert row.payload_sha256 == hashlib.sha256(raw).hexdigest()


def test_the_stored_hash_is_over_the_exact_received_bytes(
    client,
    migrator_engine,
    endpoints,
    inbox_rows,
):
    """Non-canonical JSON must survive the whole path intact.

    If anything between the socket and the verifier reserialized
    the body, this signature would not match and this hash would
    not equal the hash of what the client sent.
    """

    endpoint = endpoints["a"]
    event_id = "evt_raw_" + uuid.uuid4().hex[:10]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id=event_id,
        spacing=True,
    )

    assert b"  " in raw

    response = deliver(client, endpoint, raw)

    assert response.status_code == 202

    with migrator_engine.begin() as connection:
        stored = connection.execute(
            text(
                "SELECT payload_sha256 FROM "
                f"{SCHEMA}.provider_event_inbox "
                "WHERE event_id = :event_id"
            ),
            {"event_id": event_id},
        ).scalar_one()

    assert stored == hashlib.sha256(raw).hexdigest()

    # And a canonical re-encoding of the same data hashes
    # differently, which is what makes the check meaningful.
    canonical = json.dumps(
        json.loads(raw.decode("utf-8"))
    ).encode("utf-8")

    assert canonical != raw
    assert stored != hashlib.sha256(canonical).hexdigest()


# ---------------------------------------------------------------
# Replay and duplicates
# ---------------------------------------------------------------


def test_an_identical_redelivery_is_a_replay(
    client,
    endpoints,
    inbox_rows,
):
    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_replay_" + uuid.uuid4().hex[:8],
    )

    stamp = str(int(time.time()))

    first = deliver(client, endpoint, raw, timestamp=stamp)
    second = deliver(client, endpoint, raw, timestamp=stamp)

    assert first.status_code == 202
    assert first.json()["replayed"] is False

    assert second.status_code == 200
    assert second.json()["replayed"] is True

    assert first.json()["record_id"] == second.json()["record_id"]
    assert inbox_rows() == 1


def test_a_resigned_replay_with_a_new_timestamp_is_a_replay(
    client,
    endpoints,
    inbox_rows,
):
    """A fresh signature does not make an old event new.

    The replay guard is the event identity in the inbox, not the
    signature timestamp. A provider retrying a delivery will
    legitimately re-sign it with a current timestamp.
    """

    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_resign_" + uuid.uuid4().hex[:8],
    )

    first = deliver(
        client,
        endpoint,
        raw,
        timestamp=str(int(time.time()) - 30),
    )

    second = deliver(
        client,
        endpoint,
        raw,
        timestamp=str(int(time.time())),
    )

    assert first.status_code == 202
    assert second.status_code == 200
    assert inbox_rows() == 1


def test_a_conflicting_event_identity_is_refused(
    client,
    endpoints,
    inbox_rows,
):
    """One event ID must never mean two different things."""

    endpoint = endpoints["a"]
    event_id = "evt_conflict_" + uuid.uuid4().hex[:8]

    first_raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id=event_id,
        object_id="sim_pay_" + "1" * 32,
    )

    second_raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id=event_id,
        object_id="sim_pay_" + "2" * 32,
    )

    assert deliver(client, endpoint, first_raw).status_code == 202

    conflict = deliver(client, endpoint, second_raw)

    assert conflict.status_code == 409
    assert inbox_rows() == 1


def test_concurrent_identical_deliveries_record_one_row(
    client,
    endpoints,
    inbox_rows,
    runtime_engine,
):
    """Two deliveries of the same event at the same instant.

    Both are authentic. The unique constraint, not the
    application, decides which one inserted.
    """

    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_race_" + uuid.uuid4().hex[:8],
    )

    stamp = str(int(time.time()))
    signature = sign(endpoint.secret, stamp, raw)

    barrier = threading.Barrier(2)
    results: list[int] = []
    lock = threading.Lock()

    def send():
        barrier.wait(timeout=20)

        response = client.post(
            endpoint.url,
            content=raw,
            headers={
                "content-type": "application/json",
                "x-payflow-signature": signature,
                "x-payflow-timestamp": stamp,
            },
        )

        with lock:
            results.append(response.status_code)

    threads = [
        threading.Thread(target=send) for _ in range(2)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=40)

    assert sorted(results) in ([200, 202], [202, 202]), results
    assert inbox_rows() == 1


# ---------------------------------------------------------------
# Tenant and provider-account isolation
# ---------------------------------------------------------------


def test_a_signature_from_another_endpoints_secret_is_refused(
    client,
    endpoints,
    inbox_rows,
):
    """Provider-account isolation.

    Tenant B's secret is a perfectly valid secret. It is simply
    not the secret for tenant A's endpoint, and the endpoint is
    selected by the URL from server state.
    """

    target = endpoints["a"]
    other = endpoints["b"]

    raw = event_bytes(
        organization_id=target.organization_id,
        event_id="evt_cross_" + uuid.uuid4().hex[:8],
    )

    stamp = str(int(time.time()))

    response = deliver(
        client,
        target,
        raw,
        timestamp=stamp,
        signature=sign(other.secret, stamp, raw),
    )

    assert response.status_code == 401
    assert response.json() == {"detail": UNAUTHENTICATED_DETAIL}
    assert inbox_rows() == 0


def test_an_event_naming_another_tenant_is_refused(
    client,
    endpoints,
    tenants,
    inbox_rows,
):
    """The envelope cannot override the server's routing.

    The organization comes from the endpoint row. A correctly
    signed body naming a different tenant is refused rather than
    being recorded against the tenant it names.
    """

    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=tenants["b"],
        event_id="evt_wrongtenant_" + uuid.uuid4().hex[:8],
    )

    response = deliver(client, endpoint, raw)

    assert response.status_code == 401
    assert inbox_rows() == 0


def test_two_tenants_may_use_the_same_event_identifier(
    client,
    endpoints,
    inbox_rows,
):
    """The replay guard is tenant-scoped, as it must be.

    Two providers accounts numbering their events independently
    must not collide, or one tenant could suppress another's
    deliveries by using its identifiers first.
    """

    event_id = "evt_shared_" + uuid.uuid4().hex[:8]

    for key in ("a", "b"):
        endpoint = endpoints[key]

        raw = event_bytes(
            organization_id=endpoint.organization_id,
            event_id=event_id,
        )

        response = deliver(client, endpoint, raw)

        assert response.status_code == 202, key

    assert inbox_rows() == 2


# ---------------------------------------------------------------
# Signature and timestamp failures
# ---------------------------------------------------------------


def test_a_tampered_body_is_refused(
    client,
    endpoints,
    inbox_rows,
):
    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_tamper_" + uuid.uuid4().hex[:8],
    )

    stamp = str(int(time.time()))
    signature = sign(endpoint.secret, stamp, raw)

    tampered = raw.replace(
        b"payment.succeeded",
        b"payment.failed___",
    )

    assert tampered != raw
    assert len(tampered) == len(raw)

    response = deliver(
        client,
        endpoint,
        tampered,
        timestamp=stamp,
        signature=signature,
    )

    assert response.status_code == 401
    assert inbox_rows() == 0


def test_a_signature_bound_to_another_timestamp_is_refused(
    client,
    endpoints,
    inbox_rows,
):
    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_restamp_" + uuid.uuid4().hex[:8],
    )

    original = str(int(time.time()) - 60)
    signature = sign(endpoint.secret, original, raw)

    response = deliver(
        client,
        endpoint,
        raw,
        timestamp=str(int(time.time())),
        signature=signature,
    )

    assert response.status_code == 401
    assert inbox_rows() == 0


@pytest.mark.parametrize("offset", [-600, -301, 301, 3600])
def test_a_timestamp_outside_the_window_is_refused(
    client,
    endpoints,
    inbox_rows,
    offset,
):
    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_window_" + uuid.uuid4().hex[:8],
        occurred_at=int(time.time()) - 900,
    )

    response = deliver(
        client,
        endpoint,
        raw,
        timestamp=str(int(time.time()) + offset),
    )

    assert response.status_code == 401
    assert inbox_rows() == 0


def test_an_unknown_endpoint_token_is_refused_identically(
    client,
    endpoints,
    inbox_rows,
):
    """An unknown token and a wrong signature must look the same.

    Any difference would let an attacker enumerate valid webhook
    URLs without ever holding a secret.
    """

    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_unknown_" + uuid.uuid4().hex[:8],
    )

    stamp = str(int(time.time()))

    stranger = SimpleNamespace(
        url=(
            "/api/v1/provider-webhooks/"
            + generate_endpoint_token()
        ),
        secret=endpoint.secret,
    )

    unknown = deliver(client, stranger, raw, timestamp=stamp)

    wrong_signature = deliver(
        client,
        endpoint,
        raw,
        timestamp=stamp,
        signature="v1=" + ("b" * 64),
    )

    assert unknown.status_code == 401
    assert wrong_signature.status_code == 401
    assert unknown.json() == wrong_signature.json()
    assert inbox_rows() == 0


# ---------------------------------------------------------------
# Credential lifecycle
# ---------------------------------------------------------------


@pytest.fixture
def lifecycle_endpoint(migrator_engine, tenants):
    """An endpoint whose credential state a test may change."""

    with migrator_engine.begin() as connection:
        endpoint = _provision(
            connection,
            organization_id=tenants["a"],
            account_ref="acct_lifecycle_" + uuid.uuid4().hex[:8],
        )

    yield endpoint

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.provider_event_inbox "
                "WHERE organization_id = :org"
            ),
            {"org": endpoint.organization_id},
        )
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}"
                ".provider_webhook_credentials "
                "WHERE endpoint_id = :endpoint"
            ),
            {"endpoint": endpoint.endpoint_id},
        )
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.provider_webhook_endpoints "
                "WHERE id = :endpoint"
            ),
            {"endpoint": endpoint.endpoint_id},
        )


def _set_credential(migrator_engine, endpoint, **values):
    assignments = ", ".join(
        f"{name} = :{name}" for name in values
    )

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"UPDATE {SCHEMA}.provider_webhook_credentials "
                f"SET {assignments} WHERE id = :credential_id"
            ),
            {**values, "credential_id": endpoint.credential_id},
        )


def test_a_revoked_credential_authenticates_nothing(
    client,
    migrator_engine,
    lifecycle_endpoint,
    inbox_rows,
):
    """Revocation has no grace window, by design."""

    endpoint = lifecycle_endpoint

    _set_credential(
        migrator_engine,
        endpoint,
        status="revoked",
        revoked_at=NOW,
        activated_at=None,
        retired_at=None,
        verification_grace_until=None,
    )

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_revoked_" + uuid.uuid4().hex[:8],
    )

    response = deliver(client, endpoint, raw)

    assert response.status_code == 401
    assert inbox_rows() == 0


def test_a_pending_credential_authenticates_nothing(
    client,
    migrator_engine,
    lifecycle_endpoint,
    inbox_rows,
):
    """A secret the provider has not confirmed verifies nothing."""

    endpoint = lifecycle_endpoint

    _set_credential(
        migrator_engine,
        endpoint,
        status="pending",
        activated_at=None,
    )

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_pending_" + uuid.uuid4().hex[:8],
    )

    assert deliver(client, endpoint, raw).status_code == 401
    assert inbox_rows() == 0


def test_a_retired_credential_verifies_inside_its_grace_window(
    client,
    migrator_engine,
    lifecycle_endpoint,
    inbox_rows,
):
    """Events signed just before a cutover are still accepted."""

    endpoint = lifecycle_endpoint

    _set_credential(
        migrator_engine,
        endpoint,
        status="retired",
        retired_at=datetime.now(timezone.utc)
        - timedelta(minutes=5),
        verification_grace_until=datetime.now(timezone.utc)
        + timedelta(hours=1),
    )

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_grace_" + uuid.uuid4().hex[:8],
    )

    assert deliver(client, endpoint, raw).status_code == 202
    assert inbox_rows() == 1


def test_a_retired_credential_stops_verifying_after_the_window(
    client,
    migrator_engine,
    lifecycle_endpoint,
    inbox_rows,
):
    endpoint = lifecycle_endpoint

    _set_credential(
        migrator_engine,
        endpoint,
        status="retired",
        retired_at=datetime.now(timezone.utc)
        - timedelta(hours=3),
        verification_grace_until=datetime.now(timezone.utc)
        - timedelta(hours=1),
    )

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_expired_grace_" + uuid.uuid4().hex[:8],
    )

    assert deliver(client, endpoint, raw).status_code == 401
    assert inbox_rows() == 0


def test_a_rotated_credential_accepts_the_new_secret(
    client,
    migrator_engine,
    lifecycle_endpoint,
    inbox_rows,
):
    """After rotation the new version verifies and the old does.

    Both are expected during the grace window: that is the point
    of a bounded overlap rather than an instant cutover.
    """

    endpoint = lifecycle_endpoint

    new_credential_id = uuid.uuid4()
    new_secret = secrets.token_bytes(32)

    sealed = LAB_KEYRING.seal(
        plaintext=new_secret,
        aad=provider_credential_aad(
            organization_id=endpoint.organization_id,
            provider_code=PROVIDER_CODE,
            provider_account_ref=endpoint.account_ref,
            endpoint_id=endpoint.endpoint_id,
            credential_id=new_credential_id,
            version=2,
        ),
    )

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"UPDATE {SCHEMA}.provider_webhook_credentials "
                "SET status = 'retired', retired_at = :now, "
                "verification_grace_until = :until "
                "WHERE id = :credential_id"
            ),
            {
                "now": datetime.now(timezone.utc),
                "until": datetime.now(timezone.utc)
                + timedelta(hours=1),
                "credential_id": endpoint.credential_id,
            },
        )

        connection.execute(
            text(
                f"INSERT INTO {SCHEMA}"
                ".provider_webhook_credentials "
                "(id, organization_id, endpoint_id, version, "
                "status, key_id, nonce, ciphertext, aad_sha256, "
                "provisioned_by, created_at, activated_at) "
                "VALUES (:id, :org, :endpoint, 2, 'active', "
                ":key_id, :nonce, :ciphertext, :aad, "
                "'lab_fixture', :created_at, :created_at)"
            ),
            {
                "id": new_credential_id,
                "org": endpoint.organization_id,
                "endpoint": endpoint.endpoint_id,
                "key_id": sealed.key_id,
                "nonce": sealed.nonce,
                "ciphertext": sealed.ciphertext,
                "aad": sealed.aad_sha256,
                "created_at": datetime.now(timezone.utc),
            },
        )

    rotated = SimpleNamespace(
        url=endpoint.url,
        secret=new_secret,
        organization_id=endpoint.organization_id,
    )

    new_raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_rotated_new_" + uuid.uuid4().hex[:8],
    )

    old_raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_rotated_old_" + uuid.uuid4().hex[:8],
    )

    assert deliver(client, rotated, new_raw).status_code == 202
    assert deliver(client, endpoint, old_raw).status_code == 202

    assert inbox_rows() == 2


def test_a_disabled_endpoint_authenticates_nothing(
    client,
    migrator_engine,
    lifecycle_endpoint,
    inbox_rows,
):
    endpoint = lifecycle_endpoint

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"UPDATE {SCHEMA}.provider_webhook_endpoints "
                "SET status = 'disabled', disabled_at = :now "
                "WHERE id = :endpoint"
            ),
            {
                "now": datetime.now(timezone.utc),
                "endpoint": endpoint.endpoint_id,
            },
        )

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_disabled_" + uuid.uuid4().hex[:8],
    )

    assert deliver(client, endpoint, raw).status_code == 401
    assert inbox_rows() == 0


# ---------------------------------------------------------------
# Malformed and oversized payloads
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b"not json at all",
        b"[]",
        b"{}",
        b'{"event_id": "x"}',
        b'"a string"',
        b"null",
        b'{"event_id":"a","event_id":"b"}',
        b"\xff\xfe\x00binary",
    ],
    ids=[
        "not-json",
        "array",
        "empty-object",
        "missing-fields",
        "bare-string",
        "null",
        "duplicate-keys",
        "binary",
    ],
)
def test_a_correctly_signed_malformed_payload_is_refused(
    client,
    endpoints,
    inbox_rows,
    raw,
):
    """Structural validity is decided after the signature.

    These bodies are authentically signed, so the signature check
    passes and the payload check fails. The response is still the
    same uniform 401, because telling an authenticated caller
    about our parser is still telling a caller about our parser.
    """

    endpoint = endpoints["a"]

    response = deliver(client, endpoint, raw)

    assert response.status_code == 401
    assert response.json() == {"detail": UNAUTHENTICATED_DETAIL}
    assert inbox_rows() == 0


def test_an_oversized_request_never_reaches_verification(
    client,
    endpoints,
    inbox_rows,
):
    endpoint = endpoints["a"]

    raw = b"{" + b"x" * (MAX_WEBHOOK_BODY_BYTES + 100) + b"}"

    response = deliver(client, endpoint, raw)

    assert response.status_code == 413
    assert inbox_rows() == 0


def test_a_wrong_media_type_is_refused(
    client,
    endpoints,
    inbox_rows,
):
    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_media_" + uuid.uuid4().hex[:8],
    )

    stamp = str(int(time.time()))

    response = client.post(
        endpoint.url,
        content=raw,
        headers={
            "content-type": "text/plain",
            "x-payflow-signature": sign(
                endpoint.secret,
                stamp,
                raw,
            ),
            "x-payflow-timestamp": stamp,
        },
    )

    assert response.status_code == 415
    assert inbox_rows() == 0


def test_an_event_object_of_the_wrong_kind_is_refused(
    client,
    endpoints,
    inbox_rows,
):
    """A refund event must not carry a payment object."""

    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_kind_" + uuid.uuid4().hex[:8],
        event_type="refund.succeeded",
        object_id="sim_pay_" + uuid.uuid4().hex,
    )

    assert deliver(client, endpoint, raw).status_code == 401
    assert inbox_rows() == 0


# ---------------------------------------------------------------
# The route cannot move money
# ---------------------------------------------------------------


@pytest.fixture
def attempt(migrator_engine, tenants):
    """A real order and attempt the webhook must not touch."""

    order_id = uuid.uuid4()
    attempt_id = uuid.uuid4()

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"INSERT INTO {SCHEMA}.payment_orders "
                "(id, organization_id, merchant_order_reference, "
                "amount_minor_units, currency, status, "
                "created_at) VALUES (:id, :org, :ref, 5000, "
                "'INR', 'open', :created_at)"
            ),
            {
                "id": order_id,
                "org": tenants["a"],
                "ref": "whk-order-" + uuid.uuid4().hex[:10],
                "created_at": NOW,
            },
        )

        connection.execute(
            text(
                f"INSERT INTO {SCHEMA}.payment_attempts "
                "(id, organization_id, order_id, attempt_number, "
                "amount_minor_units, currency, provider_code, "
                "status, created_at) VALUES (:id, :org, :order, "
                "1, 5000, 'INR', :code, 'processing', "
                ":created_at)"
            ),
            {
                "id": attempt_id,
                "org": tenants["a"],
                "order": order_id,
                "code": PROVIDER_CODE,
                "created_at": NOW,
            },
        )

    yield SimpleNamespace(
        order_id=order_id,
        attempt_id=attempt_id,
        organization_id=tenants["a"],
    )

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}"
                ".payment_attempt_transitions "
                "WHERE attempt_id = :attempt"
            ),
            {"attempt": attempt_id},
        )
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.payment_attempts "
                "WHERE id = :attempt"
            ),
            {"attempt": attempt_id},
        )
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.payment_orders "
                "WHERE id = :order"
            ),
            {"order": order_id},
        )


def test_an_authenticated_success_event_changes_no_payment(
    client,
    migrator_engine,
    endpoints,
    attempt,
    inbox_rows,
):
    """The headline prohibition, measured against the database.

    A fully authentic `payment.succeeded` event for a live
    attempt is accepted into the inbox and changes nothing:
    the attempt is still `processing`, the order is still `open`,
    no provider reference is assigned and no transition exists.
    """

    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_nostate_" + uuid.uuid4().hex[:8],
        event_type="payment.succeeded",
    )

    response = deliver(client, endpoint, raw)

    assert response.status_code == 202
    assert (
        response.json()["state_transition_authorized"] is False
    )
    assert inbox_rows() == 1

    with migrator_engine.begin() as connection:
        attempt_row = connection.execute(
            text(
                "SELECT status, provider_payment_id FROM "
                f"{SCHEMA}.payment_attempts WHERE id = :id"
            ),
            {"id": attempt.attempt_id},
        ).one()

        order_status = connection.execute(
            text(
                "SELECT status FROM "
                f"{SCHEMA}.payment_orders WHERE id = :id"
            ),
            {"id": attempt.order_id},
        ).scalar_one()

        transitions = connection.execute(
            text(
                "SELECT count(*) FROM "
                f"{SCHEMA}.payment_attempt_transitions "
                "WHERE attempt_id = :id"
            ),
            {"id": attempt.attempt_id},
        ).scalar_one()

    assert attempt_row.status == "processing"
    assert attempt_row.provider_payment_id is None
    assert order_status == "open"
    assert transitions == 0


def test_the_reference_privilege_gap_is_closed(
    runtime_engine,
    attempt,
    tenants,
):
    """The inversion this test existed to require.

    Until Phase 7G.15 the runtime role held
    ``UPDATE (provider_payment_id, status)`` on
    ``payment_attempts``, so the **database** permitted the
    merchant identity to assign and reassign a provider
    reference even though the application path refused. That was
    gap G16, and this test asserted the gap as it actually was,
    with instructions: "When the restricting migration lands,
    this test will fail and must be inverted to assert the
    refusal."

    Migration ``b8f3d41c7a29`` revoked the column. The statement
    is now refused outright, with ``42501``, before row-level
    security is even consulted -- a privilege the identity does
    not hold is a stronger protection than a policy that
    confines a privilege it does.

    The write is rolled back; it never lands.
    """

    with runtime_engine.connect() as connection:
        bind_tenant(connection, attempt.organization_id)

        with pytest.raises(ProgrammingError) as refused:
            connection.execute(
                text(
                    f"UPDATE {SCHEMA}.payment_attempts "
                    "SET provider_payment_id = "
                    "'sim_pay_gap_probe' "
                    "WHERE id = :id"
                ),
                {"id": attempt.attempt_id},
            )

        # SQLAlchemy does not put the SQLSTATE in the message, so
        # it is read from the driver error rather than matched as
        # a substring -- otherwise this would pass for any
        # ProgrammingError at all.
        assert refused.value.orig.sqlstate == "42501"

        connection.rollback()

    # The privilege that remains is confined to the bound
    # tenant, which is the half Phase 7G.13 added. Measured on
    # `status`, because that is now the only column the runtime
    # may change.
    with runtime_engine.connect() as connection:
        bind_tenant(connection, tenants["b"])

        confined = connection.execute(
            text(
                f"UPDATE {SCHEMA}.payment_attempts "
                "SET status = 'processing' WHERE id = :id"
            ),
            {"id": attempt.attempt_id},
        )

        assert confined.rowcount == 0, (
            "the runtime role reached another tenant's attempt; "
            "row-level security is not confining this privilege"
        )

        connection.rollback()

    # And the reference is still unset, because nothing could
    # write it.
    with runtime_engine.connect() as connection:
        bind_tenant(connection, attempt.organization_id)

        reference = connection.execute(
            text(
                "SELECT provider_payment_id FROM "
                f"{SCHEMA}.payment_attempts WHERE id = :id"
            ),
            {"id": attempt.attempt_id},
        ).scalar_one()

    assert reference is None


def test_the_webhook_path_never_uses_that_privilege(
    client,
    migrator_engine,
    endpoints,
    attempt,
    inbox_rows,
):
    """The privilege exists; this route does not exercise it.

    Since the database would permit a reference assignment, the
    guarantee has to come from the code path. The route imports
    no payment service, issues no UPDATE of its own, and leaves
    the reference NULL after an authentic success event.
    """

    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_noref_" + uuid.uuid4().hex[:8],
        event_type="payment.succeeded",
    )

    assert deliver(client, endpoint, raw).status_code == 202

    with migrator_engine.begin() as connection:
        reference = connection.execute(
            text(
                "SELECT provider_payment_id FROM "
                f"{SCHEMA}.payment_attempts WHERE id = :id"
            ),
            {"id": attempt.attempt_id},
        ).scalar_one()

    assert reference is None


def test_a_refused_delivery_leaves_no_trace_anywhere(
    client,
    migrator_engine,
    endpoints,
    tenants,
    inbox_rows,
):
    """A battery of refusals must write nothing at all."""

    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_notrace_" + uuid.uuid4().hex[:8],
    )

    stamp = str(int(time.time()))

    # Wrong signature, stale timestamp, wrong tenant, malformed
    # body, oversized body, wrong media type.
    deliver(
        client,
        endpoint,
        raw,
        timestamp=stamp,
        signature="v1=" + ("c" * 64),
    )
    deliver(
        client,
        endpoint,
        raw,
        timestamp=str(int(time.time()) - 5000),
    )
    deliver(
        client,
        endpoint,
        event_bytes(
            organization_id=tenants["b"],
            event_id="evt_notrace_b",
        ),
    )
    deliver(client, endpoint, b"{broken")
    deliver(client, endpoint, b"y" * (MAX_WEBHOOK_BODY_BYTES + 1))

    assert inbox_rows() == 0

    with migrator_engine.begin() as connection:
        transitions = connection.execute(
            text(
                "SELECT count(*) FROM "
                f"{SCHEMA}.payment_attempt_transitions "
                "WHERE organization_id IN (:a, :b)"
            ),
            {"a": tenants["a"], "b": tenants["b"]},
        ).scalar_one()

    assert transitions == 0


# ---------------------------------------------------------------
# The payment audit trail, end to end (Phase 7G.12)
# ---------------------------------------------------------------
#
# These exercise the real route, so the audit row is written by
# the real ingest identity, inside the real delivery transaction.


def audit_rows(migrator_engine, tenants):
    with migrator_engine.begin() as connection:
        return connection.execute(
            text(
                "SELECT organization_id, event_type, outcome, "
                "actor_type, actor_id, subject_type, subject_id, "
                "related_order_id, correlation_id, dedupe_key, "
                "event_metadata "
                f"FROM {SCHEMA}.payment_audit_events "
                "WHERE organization_id IN (:a, :b) "
                "ORDER BY occurred_at, id"
            ),
            {"a": tenants["a"], "b": tenants["b"]},
        ).all()


def clear_audit(migrator_engine, tenants):
    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.payment_audit_events "
                "WHERE organization_id IN (:a, :b)"
            ),
            {"a": tenants["a"], "b": tenants["b"]},
        )


def test_an_accepted_delivery_records_one_audit_event(
    client,
    migrator_engine,
    endpoints,
    tenants,
    inbox_rows,
):
    """The route, the inbox row and the audit row in one commit."""

    clear_audit(migrator_engine, tenants)

    endpoint = endpoints["a"]
    event_id = "evt_audit_" + uuid.uuid4().hex[:10]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id=event_id,
    )

    response = deliver(client, endpoint, raw)

    assert response.status_code == 202
    assert inbox_rows() == 1

    rows = audit_rows(migrator_engine, tenants)

    assert len(rows) == 1

    row = rows[0]

    assert row.organization_id == endpoint.organization_id
    assert row.event_type == "provider_webhook.accepted"
    assert row.outcome == "succeeded"
    assert row.actor_type == "provider"
    assert row.actor_id == PROVIDER_CODE
    assert row.subject_type == "provider_event"
    assert row.related_order_id is None

    # The audit row's subject is the durable inbox record.
    assert row.subject_id == uuid.UUID(
        response.json()["record_id"]
    )

    metadata = row.event_metadata

    assert metadata["state_transition_authorized"] is False
    assert metadata["replayed"] is False
    assert metadata["stages"] == {
        "received": True,
        "structurally_valid": True,
        "signature_verified": True,
        "provider_authenticated": True,
        "accepted_into_inbox": True,
    }

    clear_audit(migrator_engine, tenants)


def test_the_requests_correlation_identifier_reaches_the_trail(
    client,
    migrator_engine,
    endpoints,
    tenants,
    inbox_rows,
):
    """A log line and an audit row join on the same identifier.

    The route does its database work in a worker thread, so this
    also exercises the ContextVar crossing that boundary.
    """

    clear_audit(migrator_engine, tenants)

    endpoint = endpoints["a"]
    correlation = "httpauditcorrelation1"

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_corr_" + uuid.uuid4().hex[:10],
    )

    stamp = str(int(time.time()))

    response = client.post(
        endpoint.url,
        content=raw,
        headers={
            "content-type": "application/json",
            "x-payflow-signature": sign(
                endpoint.secret, stamp, raw
            ),
            "x-payflow-timestamp": stamp,
            "X-Request-ID": correlation,
        },
    )

    assert response.status_code == 202
    assert response.headers["X-Request-ID"] == correlation

    rows = audit_rows(migrator_engine, tenants)

    assert len(rows) == 1
    assert rows[0].correlation_id == correlation

    clear_audit(migrator_engine, tenants)


def test_a_redelivery_records_a_duplicate_and_nothing_more(
    client,
    migrator_engine,
    endpoints,
    tenants,
    inbox_rows,
):
    """Bounded at two rows however many times it arrives."""

    clear_audit(migrator_engine, tenants)

    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_redeliver_" + uuid.uuid4().hex[:8],
    )

    first = deliver(client, endpoint, raw)

    assert first.status_code == 202

    for _ in range(4):
        again = deliver(client, endpoint, raw)

        assert again.status_code == 200
        assert again.json()["replayed"] is True

    assert inbox_rows() == 1

    rows = audit_rows(migrator_engine, tenants)

    assert [row.event_type for row in rows] == [
        "provider_webhook.accepted",
        "provider_webhook.duplicate",
    ]

    assert [row.outcome for row in rows] == [
        "succeeded",
        "duplicate",
    ]

    clear_audit(migrator_engine, tenants)


def test_a_refused_delivery_records_no_audit_event(
    client,
    migrator_engine,
    endpoints,
    tenants,
    inbox_rows,
):
    """Rejections are deliberately not in the trail.

    Recorded in metrics and the structured log instead: there is
    no transaction to join, nothing trustworthy to deduplicate on,
    and a caller holding a leaked endpoint token could otherwise
    grow the table at will. The phase report states this as a
    decision rather than leaving it to be discovered here.
    """

    clear_audit(migrator_engine, tenants)

    endpoint = endpoints["a"]

    raw = event_bytes(
        organization_id=endpoint.organization_id,
        event_id="evt_refused_" + uuid.uuid4().hex[:8],
    )

    stamp = str(int(time.time()))

    deliver(
        client,
        endpoint,
        raw,
        timestamp=stamp,
        signature="v1=" + ("d" * 64),
    )
    deliver(
        client,
        endpoint,
        raw,
        timestamp=str(int(time.time()) - 5000),
    )
    deliver(client, endpoint, b"{broken")

    assert inbox_rows() == 0
    assert audit_rows(migrator_engine, tenants) == []


def test_one_tenants_delivery_writes_nothing_for_the_other(
    client,
    migrator_engine,
    endpoints,
    tenants,
    inbox_rows,
):
    """Tenant isolation on the write side of the trail.

    The tenant comes from the endpoint row the unguessable token
    selects, which is server state, so a delivery cannot write an
    audit row against a tenant it does not belong to.
    """

    clear_audit(migrator_engine, tenants)

    for key in ("a", "b"):
        endpoint = endpoints[key]

        deliver(
            client,
            endpoint,
            event_bytes(
                organization_id=endpoint.organization_id,
                event_id="evt_sep_" + uuid.uuid4().hex[:8],
            ),
        )

    rows = audit_rows(migrator_engine, tenants)

    assert len(rows) == 2
    assert {row.organization_id for row in rows} == {
        tenants["a"],
        tenants["b"],
    }

    clear_audit(migrator_engine, tenants)
