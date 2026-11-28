"""Liveness, readiness, diagnostics and correlation propagation.

Phase 7G.11. No database: the readiness path is exercised by
replacing the engine, so these run in the offline job too.

The properties under test are the ones that make a health
surface safe to expose to an orchestrator and to the internet:
liveness does not depend on PostgreSQL, readiness fails without
describing why, and diagnostics is unreachable outside
development.
"""

import json
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

import app.api.health as health

from app.core import metrics
from app.core.observability import CORRELATION_HEADER
from app.main import app


LIVE = "/api/v1/health/live"
READY = "/api/v1/health/ready"
DIAGNOSTICS = "/api/v1/health/diagnostics"


@pytest.fixture
def client():
    metrics.REGISTRY.reset()

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def broken_database(monkeypatch):
    """Make every connection attempt fail, loudly and in detail.

    The message deliberately contains the kind of content a real
    driver error carries -- host, role, database name, a
    statement and a credential -- so the tests can assert that
    none of it reaches the response.
    """

    def exploding_engine():
        raise OperationalError(
            "SELECT 1",
            {},
            Exception(
                "connection to server at 127.0.0.1 port 5432 "
                "failed: FATAL: password authentication failed "
                'for user "payflow_runtime" dbname=payflow_db '
                "password=super-secret-value"
            ),
        )

    monkeypatch.setattr(health, "get_engine", exploding_engine)


# ---------------------------------------------------------------
# Liveness
# ---------------------------------------------------------------


def test_liveness_is_ok(client):
    response = client.get(LIVE)

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "payflow-api",
    }


def test_liveness_does_not_touch_the_database(
    client, broken_database
):
    """The single most important property of this endpoint.

    A liveness probe that depends on PostgreSQL turns a database
    outage into a rolling restart of every instance, destroying
    the capacity that would have served traffic once the
    database came back.
    """

    response = client.get(LIVE)

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_liveness_is_not_cached(client):
    response = client.get(LIVE)

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_liveness_is_counted(client):
    client.get(LIVE)

    assert (
        metrics.HEALTH_CHECKS.value(kind="live", outcome="ok") == 1
    )


def test_the_health_router_declares_each_path_once():
    """The inline route in main.py used to shadow the router's.

    Two declarations for one path meant whichever was registered
    first answered, and an edit to the other had no effect.
    """

    paths = [
        getattr(route, "path", None) for route in health.router.routes
    ]

    assert paths.count(LIVE) == 1
    assert paths.count(READY) == 1
    assert paths.count(DIAGNOSTICS) == 1


def test_main_declares_no_inline_health_route():
    """Every health path comes from app/api/health.py.

    Asserted from parsed source rather than file text, so the
    comment that explains the removal does not satisfy the check.
    """

    import ast
    import pathlib

    from tests._source_inspection import code_without_prose

    source = code_without_prose(
        pathlib.Path(__file__).resolve().parents[1]
        / "app"
        / "main.py"
    )

    assert "health/live" not in source
    assert "health/ready" not in source
    assert "health/diagnostics" not in source

    # And the router is included exactly once.
    tree = ast.parse(source)

    included = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "include_router"
        and any(
            isinstance(argument, ast.Name)
            and argument.id == "health_router"
            for argument in node.args
        )
    ]

    assert len(included) == 1


# ---------------------------------------------------------------
# Readiness
# ---------------------------------------------------------------


def test_readiness_reports_unavailable_when_the_database_is_down(
    client, broken_database
):
    response = client.get(READY)

    assert response.status_code == 503
    assert response.json() == {
        "status": "unavailable",
        "database": "unavailable",
    }


_FORBIDDEN_IN_RESPONSE = (
    "payflow_runtime",
    "payflow_migrator",
    "payflow_db",
    "super-secret-value",
    "password",
    "127.0.0.1",
    "5432",
    "FATAL",
    "SELECT 1",
    "OperationalError",
    "psycopg",
    "sqlalchemy",
    "postgresql",
    "Traceback",
    "dbname",
)


@pytest.mark.parametrize("forbidden", _FORBIDDEN_IN_RESPONSE)
def test_readiness_failure_reveals_nothing_internal(
    client, broken_database, forbidden
):
    """A fixed string, not a rendering of the exception.

    A driver error carries the host, port, database name, role
    and sometimes the credential. The operator gets the error
    class from the structured log record instead, joined by the
    correlation identifier.
    """

    response = client.get(READY)
    body = response.text

    assert forbidden.lower() not in body.lower(), body


def test_readiness_failure_is_counted_as_a_database_failure(
    client, broken_database
):
    client.get(READY)

    assert (
        metrics.HEALTH_CHECKS.value(
            kind="ready", outcome="unavailable"
        )
        == 1
    )
    assert (
        metrics.DATABASE_FAILURES.value(operation="readiness") == 1
    )


def test_readiness_failure_logs_the_class_not_the_message(
    client, broken_database, caplog
):
    with caplog.at_level("WARNING", logger="payflow.health"):
        client.get(READY)

    record = next(
        item
        for item in caplog.records
        if item.name == "payflow.health"
    )

    assert record.error_class == "OperationalError"
    assert "super-secret-value" not in record.getMessage()
    assert not hasattr(record, "detail")


def test_readiness_is_not_cached(client, broken_database):
    response = client.get(READY)

    assert response.headers["cache-control"] == "no-store"


# ---------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------


def test_diagnostics_is_available_in_development(client):
    response = client.get(DIAGNOSTICS)

    assert response.status_code == 200

    payload = response.json()

    assert payload["status"] == "ok"
    assert "metrics" in payload
    assert re.fullmatch(
        r"[0-9a-f]{32}", payload["correlation_id"]
    )


@pytest.mark.parametrize("environment", ["staging", "production"])
def test_diagnostics_is_refused_outside_development(
    client, monkeypatch, environment
):
    """Two independent gates.

    The release gate already refuses this path outside
    development because it is not in PRELAUNCH_HEALTH_PATHS, and
    the handler refuses it again. Removing one must not expose
    the other.
    """

    class Settings:
        app_env = environment

    monkeypatch.setattr(health, "get_settings", lambda: Settings())

    response = client.get(DIAGNOSTICS)

    assert response.status_code == 503
    assert response.json() == {"status": "unavailable"}


def test_diagnostics_is_not_a_prelaunch_health_path():
    """So the release gate refuses it in staging and production."""

    from app.core.release_gate import PRELAUNCH_HEALTH_PATHS

    assert DIAGNOSTICS not in PRELAUNCH_HEALTH_PATHS
    assert LIVE in PRELAUNCH_HEALTH_PATHS
    assert READY in PRELAUNCH_HEALTH_PATHS


_FORBIDDEN_IN_DIAGNOSTICS = (
    "database_url",
    "postgresql",
    "payflow_runtime",
    "payflow_migrator",
    "csrf",
    "secret",
    "password",
    "sslmode",
    "encryption_key",
    "data_directory",
    "server_version",
)


@pytest.mark.parametrize("forbidden", _FORBIDDEN_IN_DIAGNOSTICS)
def test_diagnostics_reveals_no_configuration_or_topology(
    client, forbidden
):
    body = client.get(DIAGNOSTICS).text

    assert forbidden.lower() not in body.lower()


@pytest.mark.parametrize("forbidden", _FORBIDDEN_IN_DIAGNOSTICS)
def test_no_declared_metric_label_contains_a_forbidden_word(
    forbidden,
):
    """The guard above, moved to where the mistake is made.

    The test above reads a rendered body, so it only fails for a
    counter that has actually been incremented during that test
    run. A label value on a rarely-exercised series could reach
    production unnoticed and surface the forbidden word the first
    time it fired.

    So the same list is applied to every **declared** label value
    and every metric name, which is the complete set of strings
    the diagnostics endpoint can ever emit.

    This is not hypothetical. Phase 7G.16 first named two outcome
    labels ``csrf_failed`` and ``bad_secret``; both are harmless
    category names carrying no secret, and both would have put a
    forbidden word in a body whose whole purpose is to contain
    none. They are now ``stale_form`` and ``digest_mismatch``,
    which are more precise as well.
    """

    from app.core import metrics

    needle = forbidden.lower()

    offenders = []

    declared = metrics.REGISTRY.all()

    # A sanity check on the walk itself: a registry this test
    # found empty would pass vacuously forever.
    assert len(declared) >= 10, len(declared)

    for name, metric in declared.items():
        if needle in name.lower():
            offenders.append((name, "<metric name>"))

        for label, values in metric.labels.items():
            if needle in label.lower():
                offenders.append((name, f"<label {label}>"))

            for value in values:
                if needle in value.lower():
                    offenders.append((name, value))

    assert offenders == [], offenders


def test_diagnostics_exposes_only_bounded_label_values(client):
    """The snapshot is safe because its labels are declared.

    Every label value is one of the tokens in
    app/core/metrics.py, so even a call site that passed an
    organization or payment identifier cannot surface it here.
    """

    metrics.REGISTRY.reset()
    metrics.WEBHOOK_DELIVERIES.increment(
        outcome="a3f5c9e1-2b4d-4c6e-8a0b-1d2e3f4a5b6c"
    )
    metrics.PAYMENT_ORDERS_CREATED.increment(
        outcome="merchant@example.com"
    )

    body = client.get(DIAGNOSTICS).text

    assert "a3f5c9e1" not in body
    assert "@" not in body
    assert '"other"' in body


def test_diagnostics_does_not_expose_a_mutation(client):
    """It is read-only: no verb but GET is routed."""

    for method in ("post", "put", "patch", "delete"):
        response = getattr(client, method)(DIAGNOSTICS)

        assert response.status_code in (404, 405)


# ---------------------------------------------------------------
# Correlation propagation
# ---------------------------------------------------------------


def test_every_response_carries_a_correlation_id(client):
    response = client.get(LIVE)

    assert re.fullmatch(
        r"[0-9a-f]{32}",
        response.headers[CORRELATION_HEADER],
    )


def test_a_well_formed_inbound_id_is_echoed(client):
    response = client.get(
        LIVE,
        headers={CORRELATION_HEADER: "client-supplied-id-42"},
    )

    assert (
        response.headers[CORRELATION_HEADER]
        == "client-supplied-id-42"
    )


@pytest.mark.parametrize(
    "hostile",
    [
        "has space",
        "x" * 200,
        "short",
        "semi;colon",
        "../../etc/passwd",
    ],
)
def test_a_hostile_inbound_id_is_replaced(client, hostile):
    """A caller cannot choose what appears in the log line."""

    response = client.get(
        LIVE,
        headers={CORRELATION_HEADER: hostile},
    )

    echoed = response.headers[CORRELATION_HEADER]

    assert echoed != hostile
    assert re.fullmatch(r"[0-9a-f]{32}", echoed)


def test_two_requests_get_different_identifiers(client):
    first = client.get(LIVE).headers[CORRELATION_HEADER]
    second = client.get(LIVE).headers[CORRELATION_HEADER]

    assert first != second


def test_the_inbound_id_reaches_the_handler(client):
    """Propagation, not just echoing.

    The diagnostics handler reads the identifier from the
    context variable, so this proves the middleware bound it on
    the task that runs the endpoint.
    """

    response = client.get(
        DIAGNOSTICS,
        headers={CORRELATION_HEADER: "propagated-identifier-1"},
    )

    assert (
        response.json()["correlation_id"]
        == "propagated-identifier-1"
    )
    assert (
        response.headers[CORRELATION_HEADER]
        == "propagated-identifier-1"
    )


def test_a_refused_request_still_carries_a_correlation_id(
    client,
):
    """Including a 404, which no route handled."""

    response = client.get("/api/v1/health/does-not-exist")

    assert response.status_code == 404
    assert CORRELATION_HEADER in response.headers


def test_the_correlation_id_is_logged_with_the_failure(
    client, broken_database, caplog
):
    with caplog.at_level("WARNING", logger="payflow.health"):
        response = client.get(
            READY,
            headers={CORRELATION_HEADER: "joinable-identifier-1"},
        )

    record = next(
        item
        for item in caplog.records
        if item.name == "payflow.health"
    )

    assert record.correlation_id == "joinable-identifier-1"
    assert (
        response.headers[CORRELATION_HEADER]
        == "joinable-identifier-1"
    )


def test_no_health_response_body_contains_a_secret(client):
    """A sweep over every health response.

    The configured secret values are checked literally, and the
    config key names are checked as names. The substring
    "credential" is deliberately not among them: it is part of
    the declared metric label `invalid_credentials`, which is an
    outcome token and carries nothing.
    """

    bodies = json.dumps(
        [
            client.get(LIVE).json(),
            client.get(DIAGNOSTICS).json(),
        ]
    ).lower()

    from app.core.config import get_settings

    settings = get_settings()

    for secret in (
        settings.csrf_secret.get_secret_value(),
        settings.login_throttle_secret.get_secret_value(),
        settings.database_url,
        settings.migration_database_url,
    ):
        assert secret.lower() not in bodies

    for forbidden in (
        "csrf_secret",
        "login_throttle_secret",
        "database_url",
        "password",
        "private_key",
        "session_token",
    ):
        assert forbidden not in bodies
