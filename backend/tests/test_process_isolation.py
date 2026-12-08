"""Process-isolation tests for the merchant and verifier apps.

These do NOT import both applications into one test process and
inspect two objects. Two app objects in one interpreter share
every module, every cached setting and every connection pool, so
such a test would prove nothing about isolation - it would prove
the opposite environment works.

Instead each case launches a real subprocess running a real
entrypoint, with:

  - a controlled environment built from scratch, so nothing
    leaks in from the test runner,
  - a working directory with no `.env`, so configuration comes
    only from the variables the case sets,
  - a probe that reports what the interpreter actually loaded.

No probe connects to a database. Both applications build their
engines lazily, so importing and constructing them performs no
I/O, and the probes assert that too.

What is established, in the order the authorization asks:

 1. merchant startup does not load the decryption key
 2. merchant startup does not create a verifier database engine
 3. merchant does not mount the webhook ingestion route
 4. verifier startup does not load merchant database credentials
 5. verifier startup refuses missing or invalid configuration
 6. verifier uses the dedicated read-only credential role
 7. verifier cannot access payment tables      (see note below)
 8. verifier cannot perform payment transitions (structural)
12. one process failing does not expose the other's credentials

Items 7 and 8 are proved structurally here - the verifier's code
cannot reach a payment table because it imports no payment
service and issues no statement of its own - and behaviourally
against real PostgreSQL in
test_webhook_verifier_privileges_postgres.py, where the database
itself refuses them.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


BACKEND = Path(__file__).resolve().parents[1]

PYTHON = BACKEND / ".venv" / "Scripts" / "python.exe"

if not PYTHON.exists():  # pragma: no cover - posix fallback
    PYTHON = Path(sys.executable)

MARKER = "__PAYFLOW_PROBE__"

# A syntactically valid connection string that addresses nothing.
# Port 1 is never a PostgreSQL server, and no probe connects.
DEAD = "postgresql+psycopg://{role}:pw@127.0.0.1:1/probe"

MERCHANT_ENV = {
    "APP_ENV": "development",
    "DATABASE_URL": DEAD.format(role="payflow_runtime"),
    "MIGRATION_DATABASE_URL": DEAD.format(
        role="payflow_migrator"
    ),
    "CSRF_SECRET": "probe-csrf-secret-000000000000000000000000",
    "LOGIN_THROTTLE_SECRET": (
        "probe-throttle-secret-1111111111111111111111"
    ),
}

# base64url of b"payflow-isolation-probe-key-32by".
PROBE_KEY = "cGF5Zmxvdy1pc29sYXRpb24tcHJvYmUta2V5LTMyYnk"

# base64url of b"payflow-isolation-probe-kek-32by". A different
# value from PROBE_KEY, because a key-encryption key that is also
# a data-encryption key is refused: it would wrap every data key
# under a value the legacy configuration already exposes.
PROBE_KEK = "cGF5Zmxvdy1pc29sYXRpb24tcHJvYmUta2VrLTMyYnk"

VERIFIER_ENV = {
    "APP_ENV": "development",
    "PROVIDER_WEBHOOK_INGESTION_ENABLED": "true",
    "SANDBOX_PAYMENT_ATTEMPTS_ENABLED": "true",
    "PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL": DEAD.format(
        role="payflow_webhook_verifier"
    ),
    "PROVIDER_WEBHOOK_INGEST_DATABASE_URL": DEAD.format(
        role="payflow_webhook_ingestor"
    ),
    "PROVIDER_CREDENTIAL_ENCRYPTION_KEYS": (
        f"probe1:{PROBE_KEY}"
    ),
    "PROVIDER_CREDENTIAL_ACTIVE_KEY_ID": "probe1",
    # The key-wrapping settings, added in Phase 7G.14. A
    # DIFFERENT key from PROBE_KEY above, deliberately: a
    # key-encryption key that is also a data-encryption key is
    # refused at startup, and a probe environment that used one
    # value for both would be testing a configuration the
    # application does not accept.
    "PROVIDER_CREDENTIAL_KMS_BACKEND": "local",
    "PROVIDER_CREDENTIAL_KEK_KEYS": f"kek1:{PROBE_KEK}",
    "PROVIDER_CREDENTIAL_ACTIVE_KEK_ID": "kek1",
}

# Values that must never appear in a child's output.
SECRET_VALUES = (
    PROBE_KEY,
    PROBE_KEK,
    "probe-csrf-secret-000000000000000000000000",
    "probe-throttle-secret-1111111111111111111111",
    ":pw@",
)


def run_probe(body: str, env: dict, tmp_path) -> tuple[int, str, dict]:
    """Run a probe in a fresh interpreter and parse its report.

    The working directory is a scratch directory so no `.env` is
    discovered: configuration comes only from `env`.
    """

    script = tmp_path / "probe.py"
    script.write_text(body, encoding="utf-8")

    base = {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "PYTHONPATH": str(BACKEND),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }

    completed = subprocess.run(
        [str(PYTHON), str(script)],
        cwd=str(tmp_path),
        env={**base, **env},
        capture_output=True,
        text=True,
        timeout=120,
    )

    combined = completed.stdout + completed.stderr

    report: dict = {}

    for line in completed.stdout.splitlines():
        if line.startswith(MARKER):
            report = json.loads(line[len(MARKER):])

    return completed.returncode, combined, report


REPORT_HELPER = f'''
import json, sys

def report(**values):
    print("{MARKER}" + json.dumps(values))
'''


# ---------------------------------------------------------------
# 1, 2, 3. The merchant process
# ---------------------------------------------------------------


MERCHANT_PROBE = REPORT_HELPER + '''
import app.main as merchant
import app.core.database as database
from app.core.config import Settings

paths = [getattr(r, "path", "") for r in merchant.app.routes]

report(
    started=True,
    # 1. the decryption key cannot be loaded: no field exists
    key_fields=[
        name for name in Settings.model_fields
        if "provider_credential" in name
        or "provider_webhook" in name
    ],
    settings_has_key_attr=hasattr(
        merchant.app_config.get_settings(),
        "provider_credential_encryption_keys",
    ),
    # 2. no engine of any kind was built at startup
    merchant_engine_built=database.engine_was_created(),
    verifier_seam_loaded=(
        "app.services.webhook_verifier_session" in sys.modules
    ),
    ingest_seam_loaded=(
        "app.services.webhook_ingest_session" in sys.modules
    ),
    opener_module_loaded=(
        "app.core.local_key_backend" in sys.modules
    ),
    webhook_route_loaded=(
        "app.api.provider_webhooks" in sys.modules
    ),
    verifier_config_loaded=(
        "app.core.verifier_config" in sys.modules
    ),
    # 3. the route is absent
    webhook_paths=[p for p in paths if "provider-webhook" in p],
    route_count=len(paths),
)
'''


@pytest.fixture(scope="module")
def merchant_report(tmp_path_factory):
    """Start the merchant app WITH the verifier variables set.

    The environment deliberately contains the decryption key and
    both credential database URLs. The merchant process must
    ignore all of them, which is a stronger claim than "it works
    when they are absent".
    """

    tmp_path = tmp_path_factory.mktemp("merchant")

    code, output, report = run_probe(
        MERCHANT_PROBE,
        {**MERCHANT_ENV, **VERIFIER_ENV},
        tmp_path,
    )

    assert code == 0, output
    assert report, output

    return report, output


def test_merchant_startup_does_not_load_the_decryption_key(
    merchant_report,
):
    """Item 1. The field does not exist, so it cannot be read."""

    report, _ = merchant_report

    assert report["started"] is True
    assert report["key_fields"] == []
    assert report["settings_has_key_attr"] is False


def test_merchant_startup_does_not_import_the_opener(
    merchant_report,
):
    """The capability is not merely unused; it is not present."""

    report, _ = merchant_report

    assert report["opener_module_loaded"] is False
    assert report["webhook_route_loaded"] is False
    assert report["verifier_config_loaded"] is False


def test_merchant_startup_creates_no_verifier_engine(
    merchant_report,
):
    """Item 2. Neither credential seam is even imported."""

    report, _ = merchant_report

    assert report["verifier_seam_loaded"] is False
    assert report["ingest_seam_loaded"] is False


def test_merchant_startup_creates_no_engine_at_all(
    merchant_report,
):
    """Import builds no connection pool, merchant or otherwise."""

    report, _ = merchant_report

    assert report["merchant_engine_built"] is False


def test_merchant_does_not_mount_the_webhook_route(
    merchant_report,
):
    """Item 3."""

    report, _ = merchant_report

    assert report["webhook_paths"] == []
    assert report["route_count"] > 0


def test_merchant_output_leaks_no_credential(merchant_report):
    """Item 12, merchant half."""

    _, output = merchant_report

    for value in SECRET_VALUES:
        assert value not in output, value


MERCHANT_WITHOUT_KEYS_PROBE = REPORT_HELPER + '''
import app.main as merchant

report(started=True, routes=len(merchant.app.routes))
'''


def test_merchant_starts_without_any_provider_configuration(
    tmp_path,
):
    """The merchant app does not depend on the verifier's config.

    If it did, removing the key from the merchant environment
    would be a breaking change and the separation would never be
    deployed.
    """

    code, output, report = run_probe(
        MERCHANT_WITHOUT_KEYS_PROBE,
        MERCHANT_ENV,
        tmp_path,
    )

    assert code == 0, output
    assert report["started"] is True
    assert report["routes"] > 0


# ---------------------------------------------------------------
# 4, 6. The verifier process
# ---------------------------------------------------------------


VERIFIER_PROBE = REPORT_HELPER + '''
import app.verifier_main as verifier
from app.core.verifier_config import (
    VerifierSettings,
    get_verifier_settings,
    verifier_roles,
)


def _merchant_settings_built() -> bool:
    module = sys.modules.get("app.core.config")

    if module is None:
        return False

    return module.get_settings.cache_info().currsize > 0

application = verifier.create_verifier_app()

paths = sorted(
    p for p in application.openapi().get("paths", {})
)

settings = get_verifier_settings()
read_role, write_role = verifier_roles(settings)

merchant_fields = [
    name for name in VerifierSettings.model_fields
    if name in {
        "database_url", "migration_database_url",
        "csrf_secret", "login_throttle_secret",
        "smtp_password", "browser_allowed_origins",
    }
]

report(
    started=True,
    paths=paths,
    # 4. the merchant database module was never imported, so no
    # merchant credential was read and no pool was built
    merchant_database_loaded=(
        "app.core.database" in sys.modules
    ),
    merchant_dependencies_loaded=(
        "app.api.dependencies" in sys.modules
    ),
    # app.core.config is imported for a symbol by a shared
    # service module, which is harmless. What must never happen
    # is that the merchant Settings are CONSTRUCTED, and that is
    # observable: get_settings is lru_cached, so an empty cache
    # proves it was never called in this process.
    merchant_settings_constructed=_merchant_settings_built(),
    merchant_main_loaded=("app.main" in sys.modules),
    merchant_fields=merchant_fields,
    settings_has_database_url=hasattr(settings, "database_url"),
    # 6. the dedicated roles
    read_role=read_role,
    write_role=write_role,
    # 7 and 8, structurally
    payment_modules=[
        name for name in sys.modules
        if "payment_transitions" in name
        or "payment_attempts" in name
        or "payment_orders" in name
        or "reference_assignment" in name
    ],
    opener_loaded=("app.core.local_key_backend" in sys.modules),
)
'''


@pytest.fixture(scope="module")
def verifier_report(tmp_path_factory):
    """Start the verifier with ONLY its own variables.

    No DATABASE_URL, no MIGRATION_DATABASE_URL, no CSRF_SECRET.
    If anything in the verifier's import graph reached the
    merchant settings class, this would fail with a validation
    error rather than start - which is exactly the assertion.
    """

    tmp_path = tmp_path_factory.mktemp("verifier")

    code, output, report = run_probe(
        VERIFIER_PROBE,
        VERIFIER_ENV,
        tmp_path,
    )

    assert code == 0, output
    assert report, output

    return report, output


def test_the_verifier_starts_without_merchant_credentials(
    verifier_report,
):
    """Item 4. The decisive one.

    `Settings` requires DATABASE_URL, MIGRATION_DATABASE_URL,
    CSRF_SECRET and LOGIN_THROTTLE_SECRET. None is present in
    this child's environment, and there is no `.env` in its
    working directory. The verifier starts anyway, which can only
    be true if nothing it loads constructs the merchant settings.
    """

    report, _ = verifier_report

    assert report["started"] is True
    assert report["merchant_settings_constructed"] is False
    assert report["merchant_main_loaded"] is False


def test_the_verifier_never_touches_the_merchant_database_module(
    verifier_report,
):
    """Item 4, continued.

    Before this phase the webhook route imported the merchant
    request dependency, which imported the merchant engine at
    module scope. The verifier could not start without
    DATABASE_URL and, once given it, held a pool for a database
    it has no business touching.
    """

    report, _ = verifier_report

    assert report["merchant_database_loaded"] is False
    assert report["merchant_dependencies_loaded"] is False


def test_the_verifier_settings_cannot_hold_merchant_values(
    verifier_report,
):
    report, _ = verifier_report

    assert report["merchant_fields"] == []
    assert report["settings_has_database_url"] is False


def test_the_verifier_uses_the_dedicated_roles(verifier_report):
    """Item 6, and the read/write split."""

    report, _ = verifier_report

    assert report["read_role"] == "payflow_webhook_verifier"
    assert report["write_role"] == "payflow_webhook_ingestor"
    assert report["read_role"] != report["write_role"]


def test_the_verifier_serves_only_health_and_the_route(
    verifier_report,
):
    report, _ = verifier_report

    assert report["paths"] == [
        "/api/v1/health/live",
        "/api/v1/health/ready",
        "/api/v1/provider-webhooks/{endpoint_token}",
    ]


def test_the_verifier_loads_no_payment_module(verifier_report):
    """Items 7 and 8, structurally.

    The verifier cannot transition a payment or assign a
    reference because no module that could do either is loaded in
    its interpreter. The database refuses it as well, which is
    verified separately against real PostgreSQL.
    """

    report, _ = verifier_report

    assert report["payment_modules"] == []


def test_the_verifier_does_load_the_opener(verifier_report):
    """The positive case, so the merchant absence means something."""

    report, _ = verifier_report

    assert report["opener_loaded"] is True


def test_verifier_output_leaks_no_credential(verifier_report):
    """Item 12, verifier half."""

    _, output = verifier_report

    for value in SECRET_VALUES:
        assert value not in output, value


# ---------------------------------------------------------------
# 5. The verifier refuses invalid configuration
# ---------------------------------------------------------------


STARTUP_PROBE = REPORT_HELPER + '''
import app.verifier_main as verifier

verifier.create_verifier_app()

report(started=True)
'''

UVICORN_ATTRIBUTE_PROBE = REPORT_HELPER + '''
import app.verifier_main as verifier

# What `uvicorn app.verifier_main:app` resolves at startup.
application = verifier.app

report(started=True, routes=len(application.routes))
'''


@pytest.mark.parametrize(
    "missing",
    [
        "PROVIDER_WEBHOOK_INGESTION_ENABLED",
        "SANDBOX_PAYMENT_ATTEMPTS_ENABLED",
        "PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL",
        "PROVIDER_WEBHOOK_INGEST_DATABASE_URL",
        # The legacy pair. Removing either one is a half
        # configuration and is refused; removing both is the
        # intended end state and is covered separately.
        "PROVIDER_CREDENTIAL_ENCRYPTION_KEYS",
        "PROVIDER_CREDENTIAL_ACTIVE_KEY_ID",
        # The key-wrapping settings are mandatory. A verifier
        # that cannot unwrap a data key cannot open any
        # credential provisioned since Phase 7G.14.
        "PROVIDER_CREDENTIAL_KMS_BACKEND",
        "PROVIDER_CREDENTIAL_KEK_KEYS",
        "PROVIDER_CREDENTIAL_ACTIVE_KEK_ID",
    ],
)
def test_the_verifier_refuses_to_start_without(
    tmp_path,
    missing,
):
    """Item 5. Fail closed at startup, per variable."""

    env = dict(VERIFIER_ENV)
    env.pop(missing)

    code, output, report = run_probe(
        STARTUP_PROBE,
        env,
        tmp_path,
    )

    assert code != 0, output
    assert report == {}
    assert "VerifierConfigurationError" in output


@pytest.mark.parametrize(
    "variable,value",
    [
        ("APP_ENV", "production"),
        ("APP_ENV", "staging"),
        (
            "PROVIDER_WEBHOOK_INGEST_DATABASE_URL",
            DEAD.format(role="payflow_migrator"),
        ),
        (
            "PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL",
            DEAD.format(role="payflow_runtime"),
        ),
        (
            "PROVIDER_WEBHOOK_INGEST_DATABASE_URL",
            "not-a-url",
        ),
        (
            "PROVIDER_WEBHOOK_INGEST_DATABASE_URL",
            "mysql+pymysql://u:p@127.0.0.1:1/d",
        ),
    ],
)
def test_the_verifier_refuses_invalid_configuration(
    tmp_path,
    variable,
    value,
):
    """Item 5. Wrong environment and wrong roles, not just absent."""

    env = dict(VERIFIER_ENV)
    env[variable] = value

    code, output, _ = run_probe(STARTUP_PROBE, env, tmp_path)

    assert code != 0, output


def test_the_verifier_refuses_one_role_for_both_capabilities(
    tmp_path,
):
    """Read and write must be different database principals."""

    shared = DEAD.format(role="payflow_shared")

    env = dict(VERIFIER_ENV)
    env["PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL"] = shared
    env["PROVIDER_WEBHOOK_INGEST_DATABASE_URL"] = shared

    code, output, _ = run_probe(STARTUP_PROBE, env, tmp_path)

    assert code != 0, output
    assert "different database roles" in output


def test_the_verifier_refuses_the_merchant_role_for_ingestion(
    tmp_path,
):
    """A real process, not just a settings object.

    payflow_runtime was the disclosed interim for the inbox
    write while the dedicated role was unapproved. It is now
    refused, and the refusal does not depend on the environment
    gate: it holds in development too, where a fallback would
    quietly become the permanent arrangement.
    """

    env = dict(VERIFIER_ENV)
    env["PROVIDER_WEBHOOK_INGEST_DATABASE_URL"] = DEAD.format(
        role="payflow_runtime"
    )

    code, output, _ = run_probe(STARTUP_PROBE, env, tmp_path)

    assert code != 0, output
    assert "dedicated ingestion" in output

    for value in SECRET_VALUES:
        assert value not in output, value


def test_a_production_verifier_refuses_merchant_ingestion(
    tmp_path,
):
    """Both gates hold, independently.

    Nondevelopment operation of this process is unreviewed and
    refused on its own. Configuring the merchant identity for
    ingestion is refused on its own. Either is enough; a
    production process configured that way starts under neither.
    """

    env = dict(VERIFIER_ENV)
    env["APP_ENV"] = "production"
    env["PROVIDER_WEBHOOK_INGEST_DATABASE_URL"] = DEAD.format(
        role="payflow_runtime"
    )

    code, output, _ = run_probe(STARTUP_PROBE, env, tmp_path)

    assert code != 0, output

    for value in SECRET_VALUES:
        assert value not in output, value


def test_a_refusal_leaks_no_credential(tmp_path):
    """Item 12. A crash must not print the configuration.

    The failure path is where connection strings usually escape,
    because an exception that quotes its input is the easiest
    thing to write.
    """

    env = dict(VERIFIER_ENV)
    env.pop("PROVIDER_CREDENTIAL_ACTIVE_KEY_ID")

    code, output, _ = run_probe(STARTUP_PROBE, env, tmp_path)

    assert code != 0

    for value in SECRET_VALUES:
        assert value not in output, value


def test_the_uvicorn_entrypoint_resolves_the_app(tmp_path):
    """`uvicorn app.verifier_main:app` must work.

    The module builds `app` through `__getattr__` so that
    importing it does not require a full configuration. This
    confirms the attribute a process manager actually resolves
    still exists and still builds.
    """

    code, output, report = run_probe(
        UVICORN_ATTRIBUTE_PROBE,
        VERIFIER_ENV,
        tmp_path,
    )

    assert code == 0, output
    assert report["started"] is True
    assert report["routes"] > 0


def test_the_uvicorn_entrypoint_fails_closed(tmp_path):
    """And it must refuse, not serve, when misconfigured."""

    env = dict(VERIFIER_ENV)
    env.pop("PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL")

    code, output, _ = run_probe(
        UVICORN_ATTRIBUTE_PROBE,
        env,
        tmp_path,
    )

    assert code != 0, output
    assert "VerifierConfigurationError" in output


# ---------------------------------------------------------------
# 12. Neither process can reach the other's credentials
# ---------------------------------------------------------------


CROSS_PROBE = REPORT_HELPER + '''
import app.verifier_main as verifier

verifier.create_verifier_app()

# Can this process construct the merchant settings? It should not
# be able to: the variables are absent from its environment and
# there is no .env to fall back on.
try:
    from app.core.config import Settings

    Settings()
    merchant_settings = "constructed"
except Exception as error:
    merchant_settings = type(error).__name__

report(merchant_settings=merchant_settings)
'''


def test_the_verifier_cannot_construct_merchant_settings(
    tmp_path,
):
    """Even deliberately, it has nothing to construct them from.

    This is the test for "failure or shutdown of one process does
    not silently expose the other's credentials": the verifier
    process does not hold them, so there is nothing to expose
    when it crashes or is dumped.
    """

    code, output, report = run_probe(
        CROSS_PROBE,
        VERIFIER_ENV,
        tmp_path,
    )

    assert code == 0, output
    assert report["merchant_settings"] == "ValidationError"
