"""Resolve and verify the attested disposable PostgreSQL lab.

Unlike the older per-file harnesses, nothing here hardcodes a
port or a database name. The lab is whichever target
PAYFLOW_TEST_DB_APPROVED_TARGET declares, which is the same
value the session connection guard enforces, so a test and the
guard can never disagree about where they are pointed.

Before a test touches the lab, the connected server has to match
the administrator's independent attestation: address, port,
major version and the exact postmaster start time. A server that
restarted since the attestation was taken no longer matches, so
a stale attestation cannot be reused.
"""

from __future__ import annotations

import os

from sqlalchemy.engine import make_url

from app.core.config import get_settings
from tests._db_target_guard import (
    APPROVED_TARGET_VAR,
    PROTECTED_PORT,
    parse_target,
)


ATTESTED_START_EPOCH_VAR = "PAYFLOW_LAB_ATTESTED_START_EPOCH"

MIN_SERVER_VERSION = 180000
MAX_SERVER_VERSION = 190000

RUNTIME_ROLE = "payflow_runtime"
MIGRATOR_ROLE = "payflow_migrator"

# The dedicated read-only account that resolves a sealed provider
# signing secret. Configured only when the reviewed privilege
# migration has been applied; absent configuration fails closed.
VERIFIER_ROLE = "payflow_webhook_verifier"

# The inbox-write identity. Since Phase 7G.6E this is a real,
# dedicated role: column SELECT on 8 and INSERT on 10 columns of
# payflow.provider_event_inbox, and nothing else in the database.
# Configured only when migration b2d5c81f4a37 has been applied.
INGEST_ROLE = "payflow_webhook_ingestor"


class LabUnavailable(AssertionError):
    """The declared lab is absent, unattested or mismatched."""

    __slots__ = ()


def ensure(condition, message):
    if not condition:
        raise LabUnavailable(message)


def declared_target():
    """Return the declared (host, port, database) or stop."""

    declared = os.environ.get(APPROVED_TARGET_VAR)

    ensure(
        bool(declared),
        f"{APPROVED_TARGET_VAR} declares no lab database",
    )

    host, port, database = parse_target(declared)

    ensure(
        port != PROTECTED_PORT,
        "The protected port is never a lab",
    )

    return host, port, database


def attested_start_epoch():
    value = os.environ.get(ATTESTED_START_EPOCH_VAR)

    ensure(
        isinstance(value, str) and bool(value.strip()),
        "Missing isolated PostgreSQL administrator attestation",
    )

    return value.strip()


def role_url(role):
    """Return the configured URL for one role, lab-checked."""

    settings = get_settings()

    ensure(
        settings.app_env == "development",
        "Development environment required",
    )

    # The merchant Settings class no longer declares the
    # verifier or ingest URLs: since Phase 7G.6D they belong to
    # VerifierSettings, which the merchant process must not be
    # able to load. The lab harness therefore reads those two
    # from the environment that lab_env installed, and only the
    # merchant roles from merchant settings.
    raw = {
        RUNTIME_ROLE: settings.database_url,
        MIGRATOR_ROLE: settings.migration_database_url,
        VERIFIER_ROLE: os.environ.get(
            "PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL"
        ),
        INGEST_ROLE: os.environ.get(
            "PROVIDER_WEBHOOK_INGEST_DATABASE_URL"
        ),
    }[role]

    # The verifier setting is a SecretStr so it is not formatted
    # into a log line by accident.
    reveal = getattr(raw, "get_secret_value", None)

    if reveal is not None:
        raw = reveal()

    ensure(
        bool(raw),
        f"No lab connection is configured for {role}",
    )

    url = make_url(raw)
    host, port, database = declared_target()

    ensure(url.username == role, "Unexpected database role")
    ensure(
        url.drivername == "postgresql+psycopg",
        "The lab requires psycopg",
    )
    ensure(url.host == host, "Lab host mismatch")
    ensure(url.port == port, "Lab port mismatch")
    ensure(url.database == database, "Lab database mismatch")
    ensure(bool(url.password), "Lab role credentials required")

    return url


IDENTITY_QUERY = """
    SELECT
        current_database(),
        current_user,
        pg_catalog.host(inet_server_addr()),
        inet_server_port(),
        current_setting('server_version_num')::integer,
        EXTRACT(
            EPOCH FROM pg_catalog.pg_postmaster_start_time()
        )::text
"""


def verify_connected_server(connection, *, expected_role):
    """Confirm the live server is the attested lab.

    Accepts a psycopg connection or cursor, which execute a raw
    SQL string directly, and a SQLAlchemy connection, which
    needs exec_driver_sql for one.
    """

    host, port, database = declared_target()
    expected_epoch = attested_start_epoch()

    if hasattr(connection, "exec_driver_sql"):
        result = connection.exec_driver_sql(IDENTITY_QUERY)
    else:
        result = connection.execute(IDENTITY_QUERY)

    (
        current_database,
        current_role,
        address,
        server_port,
        version,
        start_epoch,
    ) = result.fetchone()

    ensure(
        current_database == database,
        "Connected to an unexpected database",
    )

    ensure(
        current_role == expected_role,
        "Connected as an unexpected role",
    )

    ensure(address == host, "Connected to an unexpected address")
    ensure(server_port == port, "Connected to an unexpected port")

    ensure(
        MIN_SERVER_VERSION <= version < MAX_SERVER_VERSION,
        "Connected PostgreSQL major version is not the attested one",
    )

    ensure(
        start_epoch == expected_epoch,
        "Connected PostgreSQL server differs from attested lab",
    )
