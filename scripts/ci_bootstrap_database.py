"""Provision a disposable CI database and its four roles.

Phase 7G.8. This is the isolated bootstrap step that runs once,
before any migration, against a PostgreSQL instance the CI runner
created for this job and will destroy with it.

Why this exists
---------------

Two of the migrations in this repository refuse to grant anything
unless their operator-managed role already exists with the exact
reviewed attributes and no role memberships. That is deliberate:
a column grant on sealed provider secrets is only as narrow as
the role receiving it. The consequence is that `alembic upgrade
head` cannot work on a cluster where only the migration and
runtime roles exist, which is why CI could not complete before
this phase.

So CI has to provision the same four roles a production operator
would, with the same attributes, and nothing more.

What this does NOT do
---------------------

- No `ALTER DEFAULT PRIVILEGES`. Every privilege in the end state
  comes from an explicit grant in a migration, so the CI baseline
  and the reviewed lab baseline are both "grant nothing". A
  blanket default would hide a migration that forgot to revoke.
- No table, column, sequence or function privilege of any kind.
  Those belong to migrations and are measured afterwards by
  ci_privilege_matrix.py.
- No `search_path`. Every model is schema-qualified through
  `MetaData(schema="payflow")`, so a search path would only mask
  a missing qualification.
- No superuser, no `CREATEDB`, no `CREATEROLE`, no `BYPASSRLS`
  and no membership for any application role.

Safety
------

- Refuses port 5432 outright, with no override of any kind.
- Refuses any host but the IPv4 loopback.
- Refuses a database name that does not look like a CI database.
- Passwords are generated here with `secrets`, masked in the
  runner log before they are written anywhere, and never printed.

Usage:
    ci_bootstrap_database.py
"""

from __future__ import annotations

import base64
import os
import pathlib
import secrets
import sys

import psycopg

from psycopg import sql


PROTECTED_PORT = 5432

ALLOWED_HOSTS = frozenset({"127.0.0.1"})

# A CI database must be recognisable as one. This is checked
# again, independently, by ci_attest_target.py.
DATABASE_PREFIX = "payflow_ci_"

SCHEMA = "payflow"

MIGRATOR = "payflow_migrator"
RUNTIME = "payflow_runtime"
VERIFIER = "payflow_webhook_verifier"
INGESTOR = "payflow_webhook_ingestor"

# Exactly the attributes the reviewed lab roles carry. Stated as
# explicit negatives so a role cannot acquire a capability by
# omission, and kept in one place so CI and the operator runbook
# cannot drift apart.
#
# `inherit` differs on purpose: the migration role owns the schema
# and inherits, every application role does not.
ROLE_SPECS = (
    {
        "name": MIGRATOR,
        "attrs": (
            "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOREPLICATION NOBYPASSRLS INHERIT "
            "CONNECTION LIMIT 10"
        ),
        "settings": (),
        "env": "MIGRATION_DATABASE_URL",
    },
    {
        "name": RUNTIME,
        "attrs": (
            "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOREPLICATION NOBYPASSRLS NOINHERIT "
            "CONNECTION LIMIT 10"
        ),
        # The merchant identity has no timeouts in the reviewed
        # lab either. Phase 7G.7 records that as gap G11; CI
        # mirrors the reviewed state rather than quietly
        # improving on it, so the parity measurement stays
        # meaningful. Closing G11 means changing both.
        "settings": (),
        "env": "DATABASE_URL",
    },
    {
        "name": VERIFIER,
        "attrs": (
            "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOREPLICATION NOBYPASSRLS NOINHERIT "
            "CONNECTION LIMIT 4"
        ),
        "settings": (
            ("default_transaction_read_only", "on"),
            ("statement_timeout", "5s"),
            ("idle_in_transaction_session_timeout", "15s"),
        ),
        "env": "PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL",
    },
    {
        "name": INGESTOR,
        "attrs": (
            "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOREPLICATION NOBYPASSRLS NOINHERIT "
            "CONNECTION LIMIT 4"
        ),
        # Deliberately not read-only: this identity inserts one
        # row per delivery. Migration b2d5c81f4a37 refuses to
        # grant an INSERT to a role that could never use it.
        "settings": (
            ("statement_timeout", "5s"),
            ("idle_in_transaction_session_timeout", "15s"),
        ),
        "env": "PROVIDER_WEBHOOK_INGEST_DATABASE_URL",
    },
)


class BootstrapRefused(RuntimeError):
    """The target is not a disposable CI instance."""


def _refuse(detail: str) -> None:
    raise BootstrapRefused(detail)


def target_from_environment() -> tuple[str, int, str, str]:
    host = os.environ.get("PAYFLOW_CI_PGHOST", "").strip()
    port = os.environ.get("PAYFLOW_CI_PGPORT", "").strip()
    database = os.environ.get("PAYFLOW_CI_DATABASE", "").strip()
    superuser = os.environ.get(
        "PAYFLOW_CI_SUPERUSER", ""
    ).strip()

    if host not in ALLOWED_HOSTS:
        _refuse(
            "PAYFLOW_CI_PGHOST must be the IPv4 loopback "
            f"address, not {host!r}"
        )

    if not port.isdigit():
        _refuse("PAYFLOW_CI_PGPORT is not a port number")

    port_number = int(port)

    if port_number == PROTECTED_PORT:
        _refuse(
            f"port {PROTECTED_PORT} is protected and is never a "
            "CI target"
        )

    if not 1 <= port_number <= 65535:
        _refuse("PAYFLOW_CI_PGPORT is not a valid port")

    if not database.startswith(DATABASE_PREFIX):
        _refuse(
            "PAYFLOW_CI_DATABASE must start with "
            f"{DATABASE_PREFIX!r}, so a developer database "
            "cannot be named by accident"
        )

    if not database.replace("_", "").isalnum():
        _refuse("PAYFLOW_CI_DATABASE is not a plain identifier")

    if not superuser:
        _refuse("PAYFLOW_CI_SUPERUSER is not set")

    return host, port_number, database, superuser


def generate_password() -> str:
    """43 characters of URL-safe base64 over 32 random bytes."""

    return (
        base64.urlsafe_b64encode(secrets.token_bytes(32))
        .decode("ascii")
        .rstrip("=")
    )


def mask(value: str) -> None:
    """Hide a value in the runner log before it is used."""

    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::add-mask::{value}", flush=True)


def export(name: str, value: str) -> None:
    """Publish one variable to later steps, or to stdout locally.

    In the runner this appends to $GITHUB_ENV, which is not
    echoed. Locally it writes to the file named by
    PAYFLOW_CI_ENV_FILE so the simulation can run the same code
    path. Nothing is printed either way.
    """

    path = os.environ.get("GITHUB_ENV") or os.environ.get(
        "PAYFLOW_CI_ENV_FILE"
    )

    if not path:
        _refuse(
            "neither GITHUB_ENV nor PAYFLOW_CI_ENV_FILE is set, "
            "so there is nowhere to publish the connection "
            "settings without printing them"
        )

    with pathlib.Path(path).open(
        "a", encoding="utf-8", newline="\n"
    ) as handle:
        handle.write(f"{name}={value}\n")


def connect(host, port, database, superuser):
    return psycopg.connect(
        host=host,
        port=port,
        dbname=database,
        user=superuser,
        password=os.environ.get("PGPASSWORD"),
        connect_timeout=15,
        autocommit=True,
    )


def verify_instance(conn, host, port) -> None:
    """Confirm the server is the loopback instance we were told."""

    address, server_port, version = conn.execute(
        "SELECT pg_catalog.host(inet_server_addr()), "
        "inet_server_port(), "
        "current_setting('server_version_num')::int"
    ).fetchone()

    if address not in ALLOWED_HOSTS:
        _refuse(
            "the server reports a non-loopback address; this is "
            "not the isolated CI instance"
        )

    if server_port != port:
        _refuse(
            "the server reports a different port than the one "
            "declared"
        )

    if server_port == PROTECTED_PORT:
        _refuse(f"the server is on protected port {port}")

    if not 180000 <= version < 190000:
        _refuse(
            "the CI instance is not PostgreSQL 18, which is the "
            f"reviewed major version (got {version})"
        )

    print(
        f"[PASS] loopback instance on port {server_port}, "
        f"server_version_num={version}"
    )


def main() -> int:
    try:
        host, port, database, superuser = (
            target_from_environment()
        )
    except BootstrapRefused as error:
        print(f"[FAIL] {error}")
        return 1

    passwords = {
        spec["name"]: generate_password() for spec in ROLE_SPECS
    }

    # Mask first, use second. A failure after this point cannot
    # echo a password into the log.
    for password in passwords.values():
        mask(password)

    try:
        # Connect to the maintenance database to create ours.
        with connect(host, port, "postgres", superuser) as conn:
            verify_instance(conn, host, port)

            existing = conn.execute(
                "SELECT 1 FROM pg_database WHERE datname = %s",
                (database,),
            ).fetchone()

            if existing is not None:
                _refuse(
                    "the CI database already exists; a CI run "
                    "must start from nothing"
                )

            for spec in ROLE_SPECS:
                name = spec["name"]

                if conn.execute(
                    "SELECT 1 FROM pg_roles WHERE rolname = %s",
                    (name,),
                ).fetchone() is not None:
                    _refuse(
                        f"role {name} already exists on this "
                        "cluster; a CI run must start from "
                        "nothing"
                    )

                conn.execute(
                    sql.SQL(
                        "CREATE ROLE {} WITH " + spec["attrs"]
                    ).format(sql.Identifier(name))
                    + sql.SQL(" PASSWORD {}").format(
                        sql.Literal(passwords[name])
                    )
                )

                for setting, value in spec["settings"]:
                    conn.execute(
                        sql.SQL(
                            "ALTER ROLE {} SET {} TO {}"
                        ).format(
                            sql.Identifier(name),
                            sql.Identifier(setting),
                            sql.Literal(value),
                        )
                    )

                print(f"[PASS] created role {name}")

            conn.execute(
                sql.SQL(
                    "CREATE DATABASE {} OWNER {} "
                    "ENCODING 'UTF8'"
                ).format(
                    sql.Identifier(database),
                    sql.Identifier(MIGRATOR),
                )
            )

            print(f"[PASS] created database owned by {MIGRATOR}")

            # PUBLIC holds nothing on this database. The reviewed
            # lab is tighter than a default PostgreSQL install in
            # exactly this way, and parity is the point.
            conn.execute(
                sql.SQL(
                    "REVOKE ALL ON DATABASE {} FROM PUBLIC"
                ).format(sql.Identifier(database))
            )

            for spec in ROLE_SPECS:
                conn.execute(
                    sql.SQL(
                        "GRANT CONNECT ON DATABASE {} TO {}"
                    ).format(
                        sql.Identifier(database),
                        sql.Identifier(spec["name"]),
                    )
                )

            print("[PASS] revoked PUBLIC, granted CONNECT")

        # Inside the new database: the schema and its USAGE.
        with connect(host, port, database, superuser) as conn:
            conn.execute(
                sql.SQL(
                    "CREATE SCHEMA {} AUTHORIZATION {}"
                ).format(
                    sql.Identifier(SCHEMA),
                    sql.Identifier(MIGRATOR),
                )
            )

            # Match the reviewed lab: the public schema is not a
            # place anything may use or create.
            conn.execute(
                "REVOKE ALL ON SCHEMA public FROM PUBLIC"
            )

            for name in (RUNTIME, VERIFIER, INGESTOR):
                conn.execute(
                    sql.SQL(
                        "GRANT USAGE ON SCHEMA {} TO {}"
                    ).format(
                        sql.Identifier(SCHEMA),
                        sql.Identifier(name),
                    )
                )

            print(
                f"[PASS] created schema {SCHEMA}, granted USAGE "
                "to the three application roles"
            )

        for spec in ROLE_SPECS:
            export(
                spec["env"],
                "postgresql+psycopg://"
                f"{spec['name']}:{passwords[spec['name']]}"
                f"@{host}:{port}/{database}",
            )

        print(
            "[PASS] published four connection URLs to the "
            "environment file; no secret was printed"
        )
    except BootstrapRefused as error:
        print(f"[FAIL] {error}")
        return 1
    except psycopg.Error as error:
        # Never echo the exception's own text: a connection error
        # can quote the conninfo it was given.
        print(
            "[FAIL] a database error occurred during bootstrap: "
            f"{type(error).__name__} (sqlstate "
            f"{getattr(error, 'sqlstate', 'unknown')})"
        )
        return 1

    print("\nBOOTSTRAP COMPLETE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
