"""Provider webhook HTTP route tests.

No PostgreSQL, no network, no real credential and no real
signature. The verification chain itself is exercised against
real cryptography in test_provider_verification_chain.py and
against real PostgreSQL in
test_provider_webhook_http_postgres.py.

What is established here is everything the HTTP layer owns:

    the route is absent unless explicitly enabled
    the body reaches the verifier as the exact received bytes
    framing is refused before any credential work happens
    every authentication failure is one indistinguishable 401
    a declared Content-Length cannot make the server buffer more
    acceptance never claims authority over payment state

The ingestion chain is replaced by a recorder so the bytes and
arguments the route hands it can be inspected. That is the point
of these tests: the route's contract with the chain, not the
chain's own correctness.
"""

import contextlib
import json
from dataclasses import dataclass
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr
from fastapi.testclient import TestClient

from tests._source_inspection import (
    attribute_names,
    code_without_prose,
    imported_modules,
)

from app.api import provider_webhooks as route_module
from app.core.key_management import KeyManagementUnavailable
from app.core.key_ports import Aad, KeyCapabilityUnavailable, Plaintext
from app.core.kms_ports import DataKey


def _parseable_key(seed: bytes) -> str:
    """A real 32-byte key, encoded as configuration expects.

    `create_verifier_app` builds the key capabilities at startup
    and refuses configuration it cannot parse, so a placeholder
    string no longer starts the app -- which is the whole point
    of that check.

    Derived from a fixed seed rather than generated randomly, so
    a failure in this file is reproducible, and distinct per
    seed because a key-encryption key that is also a
    data-encryption key is refused. Nothing in this file seals
    anything under either: both capabilities are stubbed.
    """

    import base64
    import hashlib

    return (
        base64.urlsafe_b64encode(hashlib.sha256(seed).digest())
        .decode("ascii")
        .rstrip("=")
    )


ROUTE_TEST_KEY = _parseable_key(b"payflow.route-suite.data-key")
ROUTE_TEST_KEK = _parseable_key(b"payflow.route-suite.wrapping")
from app.credentials.provider_credential_policy import (
    CredentialInvariantViolation,
)
from app.payments.webhook_contracts import SandboxEventType
from app.payments.webhook_ingestion_policy import (
    MAX_WEBHOOK_BODY_BYTES,
    UNAUTHENTICATED_DETAIL,
    RATE_LIMIT_CAPACITY,
)
from app.services.provider_webhook_verification import (
    ProviderAuthenticationError,
)
from app.services.webhook_inbox import (
    WebhookInboxConflict,
    WebhookInboxDisabled,
    WebhookInboxUnavailable,
)
from app.services.webhook_ingest_session import (
    IngestAccessUnavailable,
)
from app.services.webhook_verifier_session import (
    ProviderSecretAccessUnavailable,
)
from app.verifier_main import create_verifier_app


ROUTE_PATH = (
    __import__("pathlib").Path(__file__).resolve().parents[1]
    / "app"
    / "api"
    / "provider_webhooks.py"
)

TOKEN = "Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWprbG0"[:43]
URL = f"/api/v1/provider-webhooks/{TOKEN}"

SIGNATURE = "v1=" + ("a" * 64)
TIMESTAMP = "1795400000"

ORGANIZATION_ID = UUID("11111111-1111-4111-8111-111111111111")
ENDPOINT_ID = UUID("22222222-2222-4222-8222-222222222222")
CREDENTIAL_ID = UUID("33333333-3333-4333-8333-333333333333")


def body_bytes(**overrides) -> bytes:
    payload = {
        "event_id": "evt_route_0001",
        "organization_id": str(ORGANIZATION_ID),
        "provider_code": "sandbox_sim",
        "event_type": "payment.succeeded",
        "provider_object_id": "sim_pay_" + ("a" * 32),
        "occurred_at": 1795399999,
    }

    payload.update(overrides)

    return json.dumps(payload).encode("utf-8")


HEADERS = {
    "content-type": "application/json",
    "x-payflow-signature": SIGNATURE,
    "x-payflow-timestamp": TIMESTAMP,
}


@dataclass
class FakeResult:
    record_id: UUID
    replayed: bool = False
    organization_id: UUID = ORGANIZATION_ID
    provider_code: str = "sandbox_sim"
    event_id: str = "evt_route_0001"
    status: str = "received"


class FakeSession:
    """Records transaction calls; performs no I/O."""

    opened = 0
    closed = 0

    def __init__(self):
        self.commits = 0
        self.rollbacks = 0

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        pass


class Recorder:
    """Stands in for the ingestion chain."""

    def __init__(self, *, result=None, raises=None):
        self.result = result
        self.raises = raises
        self.calls = []

    def __call__(self, db, **kwargs):
        self.calls.append({"db": db, **kwargs})

        if self.raises is not None:
            raise self.raises

        evidence = SimpleNamespace(
            organization_id=ORGANIZATION_ID,
            endpoint_id=ENDPOINT_ID,
            credential_id=CREDENTIAL_ID,
            credential_version=2,
            credential_status="active",
            event=SimpleNamespace(
                event_type=SandboxEventType.PAYMENT_SUCCEEDED,
                event_id="evt_route_0001",
                organization_id=ORGANIZATION_ID,
            ),
        )

        return evidence, (
            self.result
            if self.result is not None
            else FakeResult(record_id=uuid4())
        )


class FakeCredentialSession:
    """A credential session that records whether it was opened."""

    opened = 0
    closed = 0

    def __init__(self, *, raises=None):
        self.raises = raises

    def __enter__(self):
        if self.raises is not None:
            raise self.raises

        FakeCredentialSession.opened += 1

        return SimpleNamespace(name="credential-session")

    def __exit__(self, *details):
        FakeCredentialSession.closed += 1

        return False


def enabled_settings(**overrides):
    """A valid VerifierSettings-shaped object.

    Deliberately carries NO merchant fields: no database_url, no
    csrf_secret, no smtp settings. The real VerifierSettings does
    not declare them, so a stand-in that did would let a test
    pass that production could not.
    """

    values = {
        "app_env": "development",
        "provider_webhook_ingestion_enabled": True,
        "sandbox_payment_attempts_enabled": True,
        # Present so startup validation passes. Never used: both
        # key capabilities are stubbed, so no key is parsed and
        # no cryptography runs in this file.
        "provider_credential_kms_backend": "local",
        # SecretStr, as the real VerifierSettings declares.
        # A stand-in using a plain string would let this file
        # pass against a configuration production refuses.
        "provider_credential_kek_keys": SecretStr(
            f"kek1:{ROUTE_TEST_KEK}"
        ),
        "provider_credential_active_kek_id": "kek1",
        "provider_credential_encryption_keys": SecretStr(
            f"whk1:{ROUTE_TEST_KEY}"
        ),
        "provider_credential_active_key_id": "whk1",
        "provider_webhook_verifier_database_url": (
            "postgresql+psycopg://payflow_webhook_verifier"
            ":pw@127.0.0.1:1/d"
        ),
        "provider_webhook_ingest_database_url": (
            "postgresql+psycopg://payflow_webhook_ingestor"
            ":pw@127.0.0.1:1/d"
        ),
    }

    values.update(overrides)

    return SimpleNamespace(**values)


class FakeOpener:
    """A SecretOpener stand-in. Has no `seal`, by design."""

    def __init__(self):
        self.opened = 0

    def can_open(self, key_ref) -> bool:
        return True

    def open(self, sealed, *, aad) -> Plaintext:
        self.opened += 1

        return Plaintext(b"s" * 32)


class FakeDataKeyOpener:
    """A DataKeyOpener stand-in.

    Has no `generate_data_key`, by design: this file exercises
    the route, and the route must never hold a capability that
    can mint a credential.

    Nothing in this file stores an envelope-sealed credential, so
    `unwrap_data_key` is never reached. It is defined rather than
    omitted because `open_envelope` checks for its presence, and
    a stand-in missing the method would make a future test that
    does seal one fail for the wrong reason.
    """

    def __init__(self):
        self.unwrapped = 0

    def can_unwrap(self, kek_ref) -> bool:
        return True

    def unwrap_data_key(self, wrapped, *, context):
        self.unwrapped += 1

        return DataKey(b"k" * 32)


def _capabilities(opener=None, raises=None):
    """A stand-in for `verifier_key_capabilities`."""

    def build(_settings):
        if raises is not None:
            raise raises

        return (
            FakeOpener() if opener is None else opener,
            FakeDataKeyOpener(),
        )

    return build


@pytest.fixture
def frozen_clock(monkeypatch):
    """Hold the limiter's clock still.

    The limiter refills at a rate per second, so a test that
    issued requests in real time would be refilled faster than it
    could spend. Freezing the clock isolates capacity from the
    speed of the test run.
    """

    monkeypatch.setattr(route_module, "monotonic", lambda: 1000.0)


@pytest.fixture(autouse=True)
def clean_limits():
    route_module.reset_rate_limits()
    FakeCredentialSession.opened = 0
    FakeCredentialSession.closed = 0
    FakeSession.opened = 0
    FakeSession.closed = 0
    yield
    route_module.reset_rate_limits()


@pytest.fixture
def harness(monkeypatch):
    """Build the VERIFIER app with the chain stubbed.

    The route takes no database dependency now, so there is
    nothing to override through FastAPI. Both sessions come from
    their own seams, which are patched here independently - which
    is itself the thing worth testing: two seams, not one.
    """

    def build(
        *,
        settings=None,
        recorder=None,
        credential_raises=None,
        ingest_raises=None,
        keyring_raises=None,
    ):
        settings = settings or enabled_settings()

        monkeypatch.setattr(
            route_module,
            "get_settings",
            lambda: settings,
        )

        monkeypatch.setattr(
            route_module,
            "verifier_key_capabilities",
            _capabilities(raises=keyring_raises),
        )

        monkeypatch.setattr(
            route_module,
            "credential_read_session",
            lambda: FakeCredentialSession(
                raises=credential_raises
            ),
        )

        session = FakeSession()

        @contextlib.contextmanager
        def fake_ingest(_settings):
            if ingest_raises is not None:
                raise ingest_raises

            FakeSession.opened += 1

            try:
                yield session
            finally:
                FakeSession.closed += 1

        monkeypatch.setattr(
            route_module,
            "ingest_write_session",
            fake_ingest,
        )

        recorder = recorder or Recorder()

        monkeypatch.setattr(
            route_module,
            "ingest_provider_webhook",
            recorder,
        )

        application = create_verifier_app(settings)

        return (
            TestClient(application),
            recorder,
            session,
        )

    return build


# ---------------------------------------------------------------
# The route does not exist unless it is turned on
# ---------------------------------------------------------------


def test_the_verifier_app_mounts_the_route_when_configured():
    """The verifier exists to serve this route.

    It is not mounted behind a feature flag inside the verifier,
    because a verifier process without its route is not a
    verifier. The gate is whether the process starts at all.
    """

    application = create_verifier_app(enabled_settings())

    paths = application.openapi().get("paths", {})

    assert "post" in paths.get(
        "/api/v1/provider-webhooks/{endpoint_token}",
        {},
    )


@pytest.mark.parametrize(
    "overrides,expected_fragment",
    [
        ({"app_env": "staging"}, "only in development"),
        ({"app_env": "production"}, "only in development"),
        (
            {"provider_webhook_ingestion_enabled": False},
            "PROVIDER_WEBHOOK_INGESTION_ENABLED",
        ),
        (
            {"sandbox_payment_attempts_enabled": False},
            "SANDBOX_PAYMENT_ATTEMPTS_ENABLED",
        ),
        (
            {"provider_webhook_verifier_database_url": None},
            "PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL",
        ),
        (
            {"provider_webhook_ingest_database_url": None},
            "PROVIDER_WEBHOOK_INGEST_DATABASE_URL",
        ),
        # The envelope capability is mandatory. A process that
        # cannot unwrap a data key cannot verify any credential
        # provisioned since Phase 7G.14.
        (
            {"provider_credential_kms_backend": None},
            "PROVIDER_CREDENTIAL_KMS_BACKEND",
        ),
        (
            {"provider_credential_kek_keys": None},
            "PROVIDER_CREDENTIAL_KEK_KEYS",
        ),
        (
            {"provider_credential_active_kek_id": None},
            "PROVIDER_CREDENTIAL_ACTIVE_KEK_ID",
        ),
        # The LEGACY capability is optional as a pair and
        # forbidden as a half. Setting one variable and not the
        # other is a mistake, and starting without the capability
        # the operator believes they configured is the wrong
        # answer to it.
        (
            {"provider_credential_encryption_keys": None},
            "must be set together or not at all",
        ),
        (
            {"provider_credential_active_key_id": None},
            "must be set together or not at all",
        ),
    ],
)
def test_the_verifier_refuses_to_start_when_misconfigured(
    overrides,
    expected_fragment,
):
    """Fail closed at startup, not at the first delivery.

    A verifier that started and then answered every provider with
    503 would look like a transport fault and hide a
    configuration mistake.
    """

    from app.core.verifier_config import (
        VerifierConfigurationError,
    )

    with pytest.raises(VerifierConfigurationError) as error:
        create_verifier_app(enabled_settings(**overrides))

    assert expected_fragment in str(error.value)


@pytest.mark.parametrize(
    "overrides, reason",
    [
        (
            {
                "provider_credential_kek_keys": SecretStr(
                    "kek1:not-base64url"
                )
            },
            "a malformed key-encryption key",
        ),
        (
            {"provider_credential_active_kek_id": "absent"},
            "an active identifier that is not loaded",
        ),
        (
            {"provider_credential_kms_backend": "aws-kms"},
            "a backend this build does not implement",
        ),
        (
            {
                "provider_credential_encryption_keys": SecretStr(
                    "whk1:not-base64url"
                )
            },
            "a malformed legacy key",
        ),
    ],
)
def test_present_but_unusable_keys_refuse_at_startup(
    overrides,
    reason,
):
    """Presence is not usability.

    Startup used to check only that the key settings were SET. A
    deployment with a mistyped key therefore started and answered
    every delivery with 503 -- which is exactly what this file's
    sibling test says must not happen, because it looks like a
    transport fault and hides a configuration mistake.

    `create_verifier_app` now builds the capabilities and
    discards them, so a key that cannot be parsed, an active
    identifier that is not loaded, and a backend this build does
    not implement are all refused before the process serves
    anything.

    Nothing is cached by that check: the route still constructs
    its capabilities per request, so a configuration that stops
    being valid stops serving rather than being held alive by an
    object captured at import time.
    """

    from app.core.verifier_config import (
        VerifierConfigurationError,
    )

    with pytest.raises(VerifierConfigurationError) as error:
        create_verifier_app(enabled_settings(**overrides))

    assert "not usable" in str(error.value), reason

    # The refusal must not quote any part of the configuration.
    message = str(error.value)

    for secret in (ROUTE_TEST_KEY, ROUTE_TEST_KEK):
        assert secret not in message
        assert secret[:8] not in message


def test_a_wrapping_key_that_is_also_a_data_key_refuses():
    """The custody rule, enforced at startup.

    If the same bytes serve as both, every wrapped data key opens
    with a value the legacy configuration already exposes, and
    the envelope layer buys nothing while appearing to.
    """

    from app.core.verifier_config import (
        VerifierConfigurationError,
    )

    shared = f"kek1:{ROUTE_TEST_KEY}"

    with pytest.raises(VerifierConfigurationError) as error:
        create_verifier_app(
            enabled_settings(
                provider_credential_kek_keys=SecretStr(shared),
                provider_credential_active_kek_id="kek1",
            )
        )

    assert "not usable" in str(error.value)
    assert ROUTE_TEST_KEY not in str(error.value)


def test_a_valid_configuration_still_starts():
    """The negative tests above must not pass for the wrong reason."""

    application = create_verifier_app(enabled_settings())

    assert application is not None


def test_the_verifier_refuses_one_identity_for_read_and_write():
    """Two capabilities must be two database principals.

    One role holding both the credential read and the inbox write
    is the configuration this phase exists to prevent, so it is
    refused at startup rather than merely discouraged.
    """

    from app.core.verifier_config import (
        VerifierConfigurationError,
    )

    shared = (
        "postgresql+psycopg://payflow_same:pw@127.0.0.1:1/d"
    )

    with pytest.raises(VerifierConfigurationError) as error:
        create_verifier_app(
            enabled_settings(
                provider_webhook_verifier_database_url=shared,
                provider_webhook_ingest_database_url=shared,
            )
        )

    assert "different database roles" in str(error.value)


def test_the_verifier_refuses_an_administrative_role():
    from app.core.verifier_config import (
        VerifierConfigurationError,
    )

    for role in ("payflow_migrator", "postgres", "root"):
        with pytest.raises(VerifierConfigurationError):
            create_verifier_app(
                enabled_settings(
                    provider_webhook_ingest_database_url=(
                        f"postgresql+psycopg://{role}"
                        ":pw@127.0.0.1:1/d"
                    ),
                )
            )


def test_the_verifier_refuses_the_merchant_role_for_ingestion():
    """payflow_runtime is never the ingestion identity again.

    It was the disclosed interim while the dedicated
    payflow_webhook_ingestor role was unapproved. Migration
    b2d5c81f4a37 created that grant, so the merchant identity is
    refused outright - in every environment, because a
    convenient development fallback is exactly how an interim
    becomes permanent.
    """

    from app.core.verifier_config import (
        FORBIDDEN_WRITE_ROLES,
        VerifierConfigurationError,
    )

    assert FORBIDDEN_WRITE_ROLES == frozenset(
        {"payflow_runtime"}
    )

    with pytest.raises(VerifierConfigurationError) as error:
        create_verifier_app(
            enabled_settings(
                provider_webhook_ingest_database_url=(
                    "postgresql+psycopg://payflow_runtime"
                    ":pw@127.0.0.1:1/d"
                ),
            )
        )

    message = str(error.value)

    assert "PROVIDER_WEBHOOK_INGEST_DATABASE_URL" in message
    assert "dedicated ingestion" in message

    # And the refusal names no credential.
    assert "pw@" not in message


def test_the_merchant_role_is_refused_for_either_capability():
    """Read and write are both closed to the merchant identity."""

    from app.core.verifier_config import (
        FORBIDDEN_READ_ROLES,
        FORBIDDEN_WRITE_ROLES,
        VerifierConfigurationError,
    )

    assert FORBIDDEN_READ_ROLES == FORBIDDEN_WRITE_ROLES

    runtime = (
        "postgresql+psycopg://payflow_runtime:pw@127.0.0.1:1/d"
    )

    for field in (
        "provider_webhook_verifier_database_url",
        "provider_webhook_ingest_database_url",
    ):
        with pytest.raises(VerifierConfigurationError):
            create_verifier_app(
                enabled_settings(**{field: runtime})
            )


def test_the_feature_flag_defaults_to_disabled():
    from app.core.verifier_config import VerifierSettings

    field = VerifierSettings.model_fields[
        "provider_webhook_ingestion_enabled"
    ]

    assert field.default is False


def test_the_default_application_has_no_webhook_route():
    """The repository's own configuration exposes nothing."""

    from app.main import app

    paths = {
        getattr(entry, "path", "") for entry in app.routes
    }

    assert not any(
        "provider-webhook" in path for path in paths
    )


def test_the_handler_refuses_even_if_mistakenly_mounted(
    harness,
):
    """Defense in depth: the handler rechecks the mount condition.

    An edit to main.py alone must not be able to expose the
    route, so the condition is enforced in both places.
    """

    client, recorder, _ = harness()

    # Mount with the flag on, then turn it off underneath.
    route_module.get_settings = lambda: enabled_settings(
        provider_webhook_ingestion_enabled=False,
    )

    response = client.post(URL, content=body_bytes(), headers=HEADERS)

    assert response.status_code == 404
    assert recorder.calls == []


def test_the_handler_refuses_outside_development(harness):
    client, recorder, _ = harness()

    route_module.get_settings = lambda: enabled_settings(
        app_env="production",
    )

    response = client.post(URL, content=body_bytes(), headers=HEADERS)

    assert response.status_code == 404
    assert recorder.calls == []


# ---------------------------------------------------------------
# The raw body reaches the verifier unchanged
# ---------------------------------------------------------------


def test_the_verifier_receives_the_exact_received_bytes(harness):
    """The decisive raw-body property.

    The body is deliberately not canonical JSON: unusual spacing,
    an unsorted key order and a trailing newline. All of it must
    arrive byte for byte, because the signature is over these
    bytes and no others.
    """

    client, recorder, _ = harness()

    raw = (
        b'{"provider_code":"sandbox_sim",   "event_id" : '
        b'"evt_raw_0001","organization_id":'
        b'"11111111-1111-4111-8111-111111111111",'
        b'"event_type":"payment.succeeded","provider_object_id":'
        b'"sim_pay_' + b"a" * 32 + b'","occurred_at":1795399999}\n'
    )

    response = client.post(URL, content=raw, headers=HEADERS)

    assert response.status_code == 202

    call = recorder.calls[0]

    assert call["raw_body"] == raw
    assert isinstance(call["raw_body"], bytes)


def test_the_route_never_parses_the_body_itself(harness):
    """No JSON decode anywhere in the HTTP layer.

    Parsing before verification, then signing or comparing the
    reserialized form, is the classic webhook flaw. The route
    cannot make that mistake because it never decodes.
    """

    code = code_without_prose(ROUTE_PATH)

    for forbidden in (
        "json.loads",
        "json.dumps",
        "await request.json()",
        "request.json",
        "await request.form()",
        "request.form",
        "parse_raw",
        "model_validate_json",
    ):
        assert forbidden not in code, forbidden

    assert "json" not in imported_modules(ROUTE_PATH)


def test_a_body_that_is_not_json_still_reaches_the_verifier(
    harness,
):
    """Structural validity is the verifier's decision, not ours.

    The route must not pre-screen the payload, because deciding
    "this is not valid JSON" before checking the signature means
    answering an unauthenticated caller about our parser.
    """

    client, recorder, _ = harness()

    raw = b"this is not json at all"

    client.post(URL, content=raw, headers=HEADERS)

    assert recorder.calls[0]["raw_body"] == raw


def test_the_declared_token_is_passed_through_verbatim(harness):
    client, recorder, _ = harness()

    client.post(URL, content=body_bytes(), headers=HEADERS)

    assert recorder.calls[0]["endpoint_token"] == TOKEN


def test_the_signature_and_timestamp_are_passed_through(harness):
    client, recorder, _ = harness()

    client.post(URL, content=body_bytes(), headers=HEADERS)

    call = recorder.calls[0]

    assert call["signature"] == SIGNATURE
    assert call["timestamp"] == TIMESTAMP


def test_a_separate_session_resolves_the_credential(harness):
    """The two database roles must be two sessions.

    The session that may reach a sealed secret and the session
    that performs the inbox insert are deliberately different
    objects, because they are expected to be different database
    accounts.
    """

    client, recorder, session = harness()

    client.post(URL, content=body_bytes(), headers=HEADERS)

    call = recorder.calls[0]

    assert call["db"] is session
    assert call["credential_db"] is not session
    assert call["credential_db"].name == "credential-session"
    assert FakeCredentialSession.opened == 1
    assert FakeCredentialSession.closed == 1


# ---------------------------------------------------------------
# Framing refusals
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "content_type,expected",
    [
        ("application/json", 202),
        ("application/json; charset=utf-8", 202),
        ("text/plain", 415),
        ("application/xml", 415),
        ("application/x-www-form-urlencoded", 415),
        ("application/vnd.api+json", 415),
    ],
)
def test_content_type_validation(harness, content_type, expected):
    client, _, _ = harness()

    headers = dict(HEADERS)
    headers["content-type"] = content_type

    response = client.post(
        URL,
        content=body_bytes(),
        headers=headers,
    )

    assert response.status_code == expected


def test_a_missing_content_type_is_refused(harness):
    client, recorder, _ = harness()

    headers = dict(HEADERS)
    headers.pop("content-type")

    response = client.post(
        URL,
        content=body_bytes(),
        headers=headers,
    )

    assert response.status_code == 415
    assert recorder.calls == []


def test_a_chunked_request_without_content_length_is_refused(
    harness,
):
    """Length is required so an oversized body is refused early."""

    client, recorder, _ = harness()

    def stream():
        yield body_bytes()

    response = client.post(
        URL,
        content=stream(),
        headers=HEADERS,
    )

    assert response.status_code == 411
    assert recorder.calls == []


def test_an_oversized_body_is_refused(harness):
    client, recorder, _ = harness()

    oversized = b"x" * (MAX_WEBHOOK_BODY_BYTES + 1)

    response = client.post(
        URL,
        content=oversized,
        headers=HEADERS,
    )

    assert response.status_code == 413
    assert recorder.calls == []


def test_a_body_at_the_limit_is_admitted(harness):
    client, recorder, _ = harness()

    padding = MAX_WEBHOOK_BODY_BYTES - len(body_bytes())

    at_limit = body_bytes(
        event_id="e" + "v" * max(padding - 1, 1),
    )

    if len(at_limit) > MAX_WEBHOOK_BODY_BYTES:
        pytest.skip("Padding overshot the limit")

    response = client.post(
        URL,
        content=b"x" * MAX_WEBHOOK_BODY_BYTES,
        headers=HEADERS,
    )

    assert response.status_code == 202
    assert len(recorder.calls[0]["raw_body"]) == (
        MAX_WEBHOOK_BODY_BYTES
    )


def test_an_empty_body_is_refused(harness):
    client, recorder, _ = harness()

    response = client.post(URL, content=b"", headers=HEADERS)

    assert response.status_code == 400
    assert recorder.calls == []


# ---------------------------------------------------------------
# Authentication refusals are one indistinguishable answer
# ---------------------------------------------------------------


def unauthenticated_cases():
    long_token = "A" * 44
    short_token = "A" * 42

    return [
        ("malformed token (short)", f"/api/v1/provider-webhooks/{short_token}", HEADERS),
        ("malformed token (long)", f"/api/v1/provider-webhooks/{long_token}", HEADERS),
        (
            "missing signature",
            URL,
            {k: v for k, v in HEADERS.items() if k != "x-payflow-signature"},
        ),
        (
            "missing timestamp",
            URL,
            {k: v for k, v in HEADERS.items() if k != "x-payflow-timestamp"},
        ),
        (
            "malformed signature",
            URL,
            {**HEADERS, "x-payflow-signature": "v1=zzzz"},
        ),
        (
            "uppercase signature hex",
            URL,
            {**HEADERS, "x-payflow-signature": "v1=" + "A" * 64},
        ),
        (
            "wrong signature version",
            URL,
            {**HEADERS, "x-payflow-signature": "v2=" + "a" * 64},
        ),
        (
            "malformed timestamp",
            URL,
            {**HEADERS, "x-payflow-timestamp": "not-a-time"},
        ),
        (
            "zero timestamp",
            URL,
            {**HEADERS, "x-payflow-timestamp": "0"},
        ),
    ]


@pytest.mark.parametrize(
    "label,url,headers",
    unauthenticated_cases(),
    ids=[case[0] for case in unauthenticated_cases()],
)
def test_every_authentication_failure_is_identical(
    harness,
    label,
    url,
    headers,
):
    client, recorder, _ = harness()

    response = client.post(
        url,
        content=body_bytes(),
        headers=headers,
    )

    assert response.status_code == 401, label
    assert response.json() == {
        "detail": UNAUTHENTICATED_DETAIL
    }, label
    assert recorder.calls == [], label


def test_a_verification_failure_matches_a_malformed_header(
    harness,
):
    """A real rejection is byte-identical to a framing rejection.

    This is the property that denies an attacker an oracle: a
    correctly shaped request with a wrong signature and a request
    with no signature at all produce the same answer.
    """

    client, _, _ = harness(
        recorder=Recorder(
            raises=ProviderAuthenticationError("unknown_endpoint"),
        ),
    )

    rejected = client.post(URL, content=body_bytes(), headers=HEADERS)

    headers = {
        key: value
        for key, value in HEADERS.items()
        if key != "x-payflow-signature"
    }

    missing = client.post(
        URL,
        content=body_bytes(),
        headers=headers,
    )

    assert rejected.status_code == missing.status_code == 401
    assert rejected.json() == missing.json()
    assert (
        rejected.headers.get("cache-control")
        == missing.headers.get("cache-control")
    )


@pytest.mark.parametrize(
    "reason",
    [
        "unknown_endpoint",
        "endpoint_unavailable",
        "no_verifying_credential",
        "verification_failed",
        "policy_rejected",
        "malformed_endpoint_token",
    ],
)
def test_no_rejection_reveals_the_stage_it_reached(
    harness,
    reason,
):
    client, _, _ = harness(
        recorder=Recorder(
            raises=ProviderAuthenticationError(reason),
        ),
    )

    response = client.post(URL, content=body_bytes(), headers=HEADERS)

    assert response.status_code == 401
    assert response.json() == {"detail": UNAUTHENTICATED_DETAIL}

    body = response.text.lower()

    for leak in (
        reason,
        "endpoint",
        "credential",
        "secret",
        "signature",
        "revoked",
        "timestamp",
    ):
        assert leak not in body, leak


def test_a_rejected_request_rolls_back(harness):
    client, _, session = harness(
        recorder=Recorder(
            raises=ProviderAuthenticationError("verification_failed"),
        ),
    )

    client.post(URL, content=body_bytes(), headers=HEADERS)

    assert session.rollbacks == 1
    assert session.commits == 0


# ---------------------------------------------------------------
# Acceptance is not authority
# ---------------------------------------------------------------


def test_a_new_delivery_is_accepted_not_processed(harness):
    record_id = uuid4()

    client, _, session = harness(
        recorder=Recorder(
            result=FakeResult(record_id=record_id, replayed=False),
        ),
    )

    response = client.post(URL, content=body_bytes(), headers=HEADERS)

    assert response.status_code == 202

    payload = response.json()

    assert payload == {
        "received": True,
        "structurally_valid": True,
        "signature_verified": True,
        "provider_authenticated": True,
        "accepted_into_inbox": True,
        "replayed": False,
        "state_transition_authorized": False,
        "record_id": str(record_id),
    }

    assert session.commits == 1


def test_a_replayed_delivery_answers_200(harness):
    client, _, _ = harness(
        recorder=Recorder(
            result=FakeResult(record_id=uuid4(), replayed=True),
        ),
    )

    response = client.post(URL, content=body_bytes(), headers=HEADERS)

    assert response.status_code == 200
    assert response.json()["replayed"] is True


def test_state_transition_authorized_is_never_true(harness):
    """Pinned False on every path that returns a body."""

    for replayed in (False, True):
        client, _, _ = harness(
            recorder=Recorder(
                result=FakeResult(
                    record_id=uuid4(),
                    replayed=replayed,
                ),
            ),
        )

        response = client.post(
            URL,
            content=body_bytes(),
            headers=HEADERS,
        )

        assert (
            response.json()["state_transition_authorized"]
            is False
        )


def test_the_response_claims_no_payment_outcome(harness):
    """Nothing in the response says the payment succeeded."""

    client, _, _ = harness()

    response = client.post(URL, content=body_bytes(), headers=HEADERS)

    body = response.text.lower()

    for claim in (
        "succeeded",
        "paid",
        "settled",
        "captured",
        "processed",
    ):
        assert claim not in body, claim

    # The only occurrence of "authorized" is the pinned negative.
    assert body.count("authorized") == 1
    assert '"state_transition_authorized":false' in body.replace(
        " ", ""
    )


# ---------------------------------------------------------------
# The route cannot move money
# ---------------------------------------------------------------


def test_the_route_imports_no_payment_mutation_service():
    """Checked structurally, not promised in a comment."""

    modules = imported_modules(ROUTE_PATH)

    for forbidden in (
        "app.services.payment_transitions",
        "app.services.payment_attempts",
        "app.services.payment_orders",
        "app.services.reference_assignment_boundary",
        "app.payments.reference_assignment_policy",
        "app.payments.state_machine",
        "app.services.payment_attempt_idempotency",
    ):
        assert forbidden not in modules, forbidden


def test_the_route_names_no_transition_or_reference_symbol():
    code = code_without_prose(ROUTE_PATH)

    for forbidden in (
        "apply_transition",
        "cancel_attempt",
        "assign_reference",
        "provider_payment_id",
        "PaymentAttempt",
        "PaymentOrder",
        "TransitionTrigger",
        "payments.assign_reference",
    ):
        assert forbidden not in code, forbidden


def test_the_route_issues_no_update_or_insert_of_its_own():
    """Every write goes through the audited inbox service."""

    code = code_without_prose(ROUTE_PATH)

    for forbidden in (
        "update(",
        "insert(",
        "delete(",
        "db.add",
        "db.execute",
        "db.flush",
        "text(",
        "GRANT",
        "SECURITY DEFINER",
    ):
        assert forbidden not in code, forbidden


def test_the_route_reads_no_cookie_and_no_user():
    """Provider identity never comes from a browser session."""

    code = code_without_prose(ROUTE_PATH)

    for forbidden in (
        "cookie",
        "Cookie",
        "session_token",
        "require_user",
        "csrf",
        "Csrf",
        "CSRF",
        "authorize_organization_action",
        "require_organization_permission",
        "merchant_api_authentication",
    ):
        assert forbidden not in code, forbidden


def test_a_session_cookie_changes_nothing(harness):
    """A browser cookie must not influence the outcome."""

    client, recorder, _ = harness()

    first = client.post(URL, content=body_bytes(), headers=HEADERS)

    client.cookies.set("payflow_session", "a" * 40)

    second = client.post(URL, content=body_bytes(), headers=HEADERS)

    assert first.status_code == second.status_code == 202
    assert len(recorder.calls) == 2


def test_merchant_authentication_cannot_establish_the_provider(
    harness,
):
    """The organization comes from the server's endpoint row.

    The route passes the URL token and nothing else that could
    name a tenant, so no caller-supplied value can select one.
    The exact keyword set is pinned, so a future edit cannot
    quietly start forwarding a header.
    """

    client, recorder, _ = harness()

    client.post(
        URL,
        content=body_bytes(
            organization_id=str(uuid4()),
        ),
        headers={
            **HEADERS,
            "authorization": "Bearer pk_live_whatever",
            "x-organization-id": str(uuid4()),
        },
    )

    call = recorder.calls[0]

    assert set(call) == {
        "db",
        "endpoint_token",
        "opener",
        # Added in Phase 7G.14. Like `opener`, a capability built
        # from this process's own configuration -- not anything
        # the request could influence.
        "data_keys",
        "timestamp",
        "signature",
        "raw_body",
        "now",
        "credential_db",
        "settings",
    }


# ---------------------------------------------------------------
# Error mapping
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "error,expected",
    [
        (ProviderSecretAccessUnavailable("x"), 503),
        (WebhookInboxDisabled("x"), 503),
        (WebhookInboxUnavailable("x"), 503),
        (WebhookInboxConflict("x"), 409),
        (KeyManagementUnavailable("x"), 503),
        (CredentialInvariantViolation("x"), 500),
    ],
)
def test_error_mapping(harness, error, expected):
    client, _, session = harness(
        recorder=Recorder(raises=error),
    )

    response = client.post(URL, content=body_bytes(), headers=HEADERS)

    assert response.status_code == expected
    assert session.rollbacks == 1
    assert session.commits == 0


def test_a_corrupt_row_is_not_reported_as_unauthenticated(
    harness,
):
    """Corruption must be distinguishable from ordinary traffic.

    Hiding an invariant violation behind a 401 would make a
    damaged credential row look exactly like a wrong signature,
    so it would never be investigated.
    """

    client, _, _ = harness(
        recorder=Recorder(
            raises=CredentialInvariantViolation("corrupt"),
        ),
    )

    response = client.post(URL, content=body_bytes(), headers=HEADERS)

    assert response.status_code == 500
    assert response.json() != {"detail": UNAUTHENTICATED_DETAIL}


def test_an_unconfigured_secret_path_fails_closed(harness):
    """The repository's own configuration verifies nothing.

    With no verifier connection configured there is no path to a
    sealed secret, so the route answers 503 rather than accepting
    anything.
    """

    client, recorder, _ = harness(
        credential_raises=ProviderSecretAccessUnavailable(
            "not configured"
        ),
    )

    response = client.post(URL, content=body_bytes(), headers=HEADERS)

    assert response.status_code == 503
    assert recorder.calls == []


def test_an_unavailable_keyring_fails_closed(harness):
    client, recorder, _ = harness(
        keyring_raises=KeyManagementUnavailable("no keys"),
    )

    response = client.post(URL, content=body_bytes(), headers=HEADERS)

    assert response.status_code == 503
    assert recorder.calls == []


def test_no_error_response_names_an_internal_detail(harness):
    for error in (
        ProviderSecretAccessUnavailable(
            "postgresql://payflow_webhook_verifier:hunter2@db"
        ),
        WebhookInboxUnavailable("constraint uq_x failed"),
        CredentialInvariantViolation("row 7 has no sealed secret"),
    ):
        client, _, _ = harness(recorder=Recorder(raises=error))

        response = client.post(
            URL,
            content=body_bytes(),
            headers=HEADERS,
        )

        body = response.text.lower()

        for leak in (
            "hunter2",
            "postgresql",
            "payflow_webhook_verifier",
            "constraint",
            "uq_",
            "sealed",
            "row 7",
        ):
            assert leak not in body, (error, leak)


# ---------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------


def test_a_flood_from_one_client_is_limited(harness, frozen_clock):
    client, recorder, _ = harness()

    statuses = [
        client.post(
            URL,
            content=body_bytes(),
            headers=HEADERS,
        ).status_code
        for _ in range(RATE_LIMIT_CAPACITY + 5)
    ]

    assert statuses[:RATE_LIMIT_CAPACITY] == (
        [202] * RATE_LIMIT_CAPACITY
    )
    assert set(statuses[RATE_LIMIT_CAPACITY:]) == {429}

    # The limiter stops work; the chain is never reached again.
    assert len(recorder.calls) == RATE_LIMIT_CAPACITY


def test_a_limited_response_carries_retry_after(harness, frozen_clock):
    client, _, _ = harness()

    for _ in range(RATE_LIMIT_CAPACITY):
        client.post(URL, content=body_bytes(), headers=HEADERS)

    response = client.post(URL, content=body_bytes(), headers=HEADERS)

    assert response.status_code == 429
    assert int(response.headers["retry-after"]) >= 1


def test_rate_limiting_applies_before_authentication(harness, frozen_clock):
    """An exhausted client gets 429, not 401.

    Ordering matters: a limited caller must not be able to make
    the server compute a digest or read a row.
    """

    client, recorder, _ = harness()

    for _ in range(RATE_LIMIT_CAPACITY):
        client.post(URL, content=body_bytes(), headers=HEADERS)

    before = len(recorder.calls)

    headers = {
        key: value
        for key, value in HEADERS.items()
        if key != "x-payflow-signature"
    }

    response = client.post(
        URL,
        content=body_bytes(),
        headers=headers,
    )

    assert response.status_code == 429
    assert len(recorder.calls) == before


def test_the_limiter_ignores_forwarded_headers(
    harness,
    frozen_clock,
):
    """Keying on X-Forwarded-For would erase the limit.

    A caller that could mint a new bucket per request would never
    be limited at all, so the forwarded header must not be used.
    """

    client, _, _ = harness()

    statuses = []

    for index in range(RATE_LIMIT_CAPACITY + 3):
        statuses.append(
            client.post(
                URL,
                content=body_bytes(),
                headers={
                    **HEADERS,
                    "x-forwarded-for": f"10.0.0.{index % 250}",
                    "x-real-ip": f"10.1.0.{index % 250}",
                },
            ).status_code
        )

    assert 429 in statuses


def test_the_bucket_map_is_bounded(harness):
    from app.payments.webhook_ingestion_policy import (
        MAX_TRACKED_CLIENTS,
    )

    client, _, _ = harness()

    for index in range(MAX_TRACKED_CLIENTS + 50):
        route_module._spend_token(
            f"client-{index}",
            now=float(index),
        )

    assert len(route_module._buckets) <= MAX_TRACKED_CLIENTS + 1


def test_an_unknown_client_address_is_limited_not_exempt(
    harness,
):
    """An unknown source must not be the cheapest source."""

    client, _, _ = harness()

    request = SimpleNamespace(client=None)

    key = route_module.client_key(
        request,
        environment="production",
    )

    assert key == route_module._UNKNOWN_CLIENT_KEY

    for _ in range(RATE_LIMIT_CAPACITY):
        route_module._spend_token(key, now=1000.0)

    decision = route_module._spend_token(key, now=1000.0)

    assert decision.allowed is False


# ---------------------------------------------------------------
# Response hygiene
# ---------------------------------------------------------------


def test_every_response_is_uncacheable(harness):
    client, _, _ = harness()

    accepted = client.post(URL, content=body_bytes(), headers=HEADERS)

    refused = client.post(
        URL,
        content=body_bytes(),
        headers={**HEADERS, "content-type": "text/plain"},
    )

    for response in (accepted, refused):
        assert response.headers["cache-control"] == "no-store"


def test_refusals_set_nosniff(harness):
    client, _, _ = harness()

    response = client.post(
        URL,
        content=body_bytes(),
        headers={**HEADERS, "x-payflow-signature": "bad"},
    )

    assert response.headers["x-content-type-options"] == "nosniff"


def test_no_response_sets_a_cookie(harness):
    client, _, _ = harness()

    response = client.post(URL, content=body_bytes(), headers=HEADERS)

    assert "set-cookie" not in response.headers


# ---------------------------------------------------------------
# Logging hygiene
# ---------------------------------------------------------------


def test_logging_never_records_the_endpoint_token_or_body(
    harness,
    caplog,
):
    """Access logs are a real exfiltration path for a selector."""

    client, _, _ = harness()

    with caplog.at_level("DEBUG", logger="payflow.provider_webhook"):
        client.post(URL, content=body_bytes(), headers=HEADERS)

        client.post(
            URL,
            content=body_bytes(),
            headers={**HEADERS, "x-payflow-signature": "nope"},
        )

    text = "\n".join(
        record.getMessage() + repr(record.__dict__)
        for record in caplog.records
    )

    assert TOKEN not in text
    assert SIGNATURE not in text
    assert "sim_pay_" not in text


def test_the_route_logs_no_secret_bearing_attribute():
    """No log call may reference a secret-bearing name."""

    code = code_without_prose(ROUTE_PATH)

    for forbidden in (
        "signing_secret",
        "ciphertext",
        "nonce",
        "endpoint_token_sha256",
        "password",
    ):
        assert forbidden not in code, forbidden

    assert "endpoint_token" in code

    # The token is passed to the chain but never to the logger.
    for line in code.splitlines():
        if "logger." in line:
            assert "endpoint_token" not in line


def test_the_route_touches_no_attribute_of_the_credential_row():
    attributes = attribute_names(ROUTE_PATH)

    for forbidden in (
        "ciphertext",
        "nonce",
        "key_id",
        "aad_sha256",
        "signing_secret",
    ):
        assert forbidden not in attributes, forbidden


# ---------------------------------------------------------------
# The body cap holds on memory, not only on the declared number
# ---------------------------------------------------------------


class FakeStreamRequest:
    """A request whose stream ignores its declared length."""

    def __init__(self, chunks):
        self._chunks = chunks

    async def stream(self):
        for chunk in self._chunks:
            yield chunk


def read_body(chunks):
    import asyncio

    return asyncio.run(
        route_module._read_capped_body(
            FakeStreamRequest(chunks)
        )
    )


def test_a_body_within_the_cap_is_returned_whole():
    assert read_body([b"abc", b"", b"def"]) == b"abcdef"


def test_a_lying_content_length_cannot_make_us_buffer(
    harness,
):
    """The cap is enforced while reading, not after.

    Content-Length is caller supplied. A request may declare a
    small body and then send megabytes, so the limit has to be
    applied to the bytes actually arriving or it protects nothing.
    """

    oversized = [
        b"x" * 4096
        for _ in range(MAX_WEBHOOK_BODY_BYTES // 4096 + 2)
    ]

    assert read_body(oversized) is None


def test_the_cap_triggers_on_the_chunk_that_crosses_it():
    limit = MAX_WEBHOOK_BODY_BYTES

    assert read_body([b"y" * limit]) == b"y" * limit
    assert read_body([b"y" * limit, b"y"]) is None


def test_an_empty_stream_reads_as_empty_bytes():
    assert read_body([]) == b""


# ---------------------------------------------------------------
# A provider request survives the application's middlewares
# ---------------------------------------------------------------


def test_the_origin_guard_admits_a_header_less_provider_request():
    """A provider sends no Origin, Referer or Sec-Fetch-Site.

    The browser origin guard must not refuse it, and the webhook
    path must not fall into the cookie-session branch, or inbound
    webhooks would be blocked outside development.
    """

    from starlette.datastructures import Headers

    from app.core.origin_guard import is_trusted_browser_request

    for environment in ("development", "staging", "production"):
        assert is_trusted_browser_request(
            Headers({"content-type": "application/json"}),
            path="/api/v1/provider-webhooks/" + TOKEN,
            environment=environment,
            allowed_origins=frozenset(),
        ) is True, environment


def test_the_webhook_path_is_not_an_organization_path():
    """Tenant routes are cookie-authenticated; this one is not.

    Sharing the /api/v1/organizations prefix would put the
    webhook behind the browser-session branch of the origin
    guard, which is the wrong authentication model for a
    provider.
    """

    assert not URL.startswith("/api/v1/organizations")
    assert not URL.startswith("/api/v1/auth/")


def test_the_route_declares_no_dependency_at_all():
    """Stronger than the CSRF check it replaces.

    The handler previously took a merchant database dependency.
    It now takes none: both sessions are opened inside the
    blocking worker from the verifier's own seams, so the
    merchant request dependency - and therefore the merchant
    database identity - is not reachable from this route.
    """

    import inspect

    from fastapi.params import Depends as DependsParameter

    signature = inspect.signature(
        route_module.receive_provider_webhook
    )

    dependencies = {
        parameter.default.dependency
        for parameter in signature.parameters.values()
        if isinstance(parameter.default, DependsParameter)
    }

    assert dependencies == set()

    assert set(signature.parameters) == {
        "endpoint_token",
        "request",
        "response",
    }


def test_the_verifier_app_exposes_exactly_one_unsafe_route():
    """The verifier's whole state-changing surface is one POST."""

    paths = (
        create_verifier_app(enabled_settings())
        .openapi()
        .get("paths", {})
    )

    unsafe = {
        (method.upper(), path)
        for path, methods in paths.items()
        for method in methods
        if method.upper() in {"POST", "PUT", "PATCH", "DELETE"}
    }

    assert unsafe == {
        (
            "POST",
            "/api/v1/provider-webhooks/{endpoint_token}",
        )
    }


def test_the_verifier_app_exposes_only_health_and_the_route():
    paths = set(
        create_verifier_app(enabled_settings())
        .openapi()
        .get("paths", {})
    )

    assert paths == {
        "/api/v1/health/live",
        "/api/v1/health/ready",
        "/api/v1/provider-webhooks/{endpoint_token}",
    }


def test_the_readiness_endpoint_reveals_only_role_names():
    """It must not leak a connection string or a key."""

    settings = enabled_settings()

    with TestClient(
        create_verifier_app(settings)
    ) as client:
        body = client.get("/api/v1/health/ready")

    assert body.status_code == 200

    payload = body.json()

    assert payload["credential_read_role"] == (
        "payflow_webhook_verifier"
    )
    assert payload["inbox_write_role"] == (
        "payflow_webhook_ingestor"
    )
    assert payload["payment_transitions"] == "not connected"

    text = body.text

    assert "pw@" not in text
    assert "127.0.0.1" not in text
    assert "postgresql" not in text
    assert "stub-not-a-key" not in text


# ---------------------------------------------------------------
# Blocking work stays off the event loop
# ---------------------------------------------------------------


def test_the_database_work_runs_in_a_worker_thread():
    """A coroutine must not hold the loop for two round trips.

    The handler is a coroutine because the body is read from the
    request stream. Every database statement on the path is
    blocking, so performing them inline would stall every other
    request the worker is serving for the duration of one
    delivery.
    """

    code = code_without_prose(ROUTE_PATH)

    assert "await run_in_threadpool(" in code

    # The chain is invoked from the blocking worker only, never
    # from the coroutine itself.
    handler = code.split("async def receive_provider_webhook")[1]

    assert "ingest_provider_webhook(" not in handler
    assert "credential_read_session(" not in handler
    assert ".commit()" not in handler


def test_the_worker_rolls_back_on_any_failure():
    """The caller must not have to remember to unwind."""

    import contextlib as _contextlib

    session = FakeSession()

    class Boom(RuntimeError):
        pass

    def explode(*args, **kwargs):
        raise Boom("inbox exploded")

    @_contextlib.contextmanager
    def fake_ingest(_settings):
        yield session

    original_chain = route_module.ingest_provider_webhook
    original_read = route_module.credential_read_session
    original_write = route_module.ingest_write_session

    route_module.ingest_provider_webhook = explode
    route_module.credential_read_session = (
        lambda: FakeCredentialSession()
    )
    route_module.ingest_write_session = fake_ingest

    try:
        with pytest.raises(Boom):
            route_module._record_delivery(
                enabled_settings(),
                endpoint_token=TOKEN,
                opener=FakeOpener(),
                data_keys=FakeDataKeyOpener(),
                timestamp=TIMESTAMP,
                signature=SIGNATURE,
                raw_body=body_bytes(),
                now=1795400000,
            )
    finally:
        route_module.ingest_provider_webhook = original_chain
        route_module.credential_read_session = original_read
        route_module.ingest_write_session = original_write

    assert session.rollbacks == 1
    assert session.commits == 0


def test_the_worker_commits_only_after_validating_the_response():
    """A malformed response must not leave a committed row."""

    code = code_without_prose(ROUTE_PATH)

    worker = code.split("def _record_delivery")[1].split(
        "@router.post"
    )[0]

    validation = worker.index("WebhookAcceptanceResponse(")
    commit = worker.index("db.commit()")

    assert validation < commit
