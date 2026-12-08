"""Independently attest the CI database before tests may run.

Phase 7G.8. This is CI's analogue of the human attestation the
isolated lab requires, and it exists for the same reason: the
test suite refuses every database connection unless an approved
target is declared, and a declaration nobody checked is worth
nothing.

So this script does not accept the target it is handed. It
measures the live server and derives the approval values from
what it finds. If any check fails it exits non-zero and publishes
nothing, so the suite stays refused rather than running somewhere
unintended.

What is verified
----------------

 1. the declared host is the IPv4 loopback
 2. the declared port is not the protected port
 3. the server agrees about its own address and port
 4. the major version is the reviewed one
 5. the database name identifies a CI database
 6. the data directory is inside the runner's own workspace or
    temporary area, so this cannot be a developer's cluster
 7. the postmaster started recently, so this cannot be a
    long-running shared instance
 8. no other client backend is connected
 9. the four roles exist with exactly the reviewed attributes
10. no role has a membership in either direction
11. PUBLIC holds nothing on the database or either schema

Only then does it publish PAYFLOW_TEST_DB_APPROVED_TARGET and
PAYFLOW_LAB_ATTESTED_START_EPOCH, both taken from the
measurement.

Note what is deliberately NOT published: the protected-port
approval variable. There is no code path here that can authorise
port 5432, so a CI misconfiguration pointing at a developer's
PostgreSQL fails closed twice over.

Usage:
    ci_attest_target.py
"""

from __future__ import annotations

import os
import pathlib
import sys

import psycopg


PROTECTED_PORT = 5432

ALLOWED_HOSTS = frozenset({"127.0.0.1"})

DATABASE_PREFIX = "payflow_ci_"

MIN_SERVER_VERSION = 180000
MAX_SERVER_VERSION = 190000

# A fresh instance started by this job. Generous enough for a
# slow runner, far short of a developer instance left running.
MAX_UPTIME_SECONDS = 3600

# Mirrors scripts/ci_bootstrap_database.py. Duplicated as data on
# purpose: this script must be able to disagree with the
# bootstrap, which is the whole point of attesting.
EXPECTED_ROLES = {
    "payflow_migrator": {
        "rolsuper": False,
        "rolcreatedb": False,
        "rolcreaterole": False,
        "rolreplication": False,
        "rolbypassrls": False,
        "rolinherit": True,
        "rolcanlogin": True,
        "rolconnlimit": 10,
    },
    "payflow_runtime": {
        "rolsuper": False,
        "rolcreatedb": False,
        "rolcreaterole": False,
        "rolreplication": False,
        "rolbypassrls": False,
        "rolinherit": False,
        "rolcanlogin": True,
        "rolconnlimit": 10,
    },
    "payflow_webhook_verifier": {
        "rolsuper": False,
        "rolcreatedb": False,
        "rolcreaterole": False,
        "rolreplication": False,
        "rolbypassrls": False,
        "rolinherit": False,
        "rolcanlogin": True,
        "rolconnlimit": 4,
    },
    "payflow_webhook_ingestor": {
        "rolsuper": False,
        "rolcreatedb": False,
        "rolcreaterole": False,
        "rolreplication": False,
        "rolbypassrls": False,
        "rolinherit": False,
        "rolcanlogin": True,
        "rolconnlimit": 4,
    },
}

EXPECTED_SETTINGS = {
    "payflow_migrator": set(),
    "payflow_runtime": set(),
    "payflow_webhook_verifier": {
        "default_transaction_read_only=on",
        "statement_timeout=5s",
        "idle_in_transaction_session_timeout=15s",
    },
    "payflow_webhook_ingestor": {
        "statement_timeout=5s",
        "idle_in_transaction_session_timeout=15s",
    },
}

failures: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    mark = "PASS" if ok else "FAIL"
    print(f"[{mark}] {label}{': ' + detail if detail else ''}")

    if not ok:
        failures.append(label)


def allowed_data_directory(path: str) -> bool:
    """Is this data directory plausibly the runner's own?

    A developer's cluster lives in a user or system location. A
    runner's lives under the workspace, the runner temp area or
    the system temp area. Anything else is refused: a CI job has
    no business attesting a cluster it did not create.
    """

    candidates = [
        os.environ.get("RUNNER_TEMP"),
        os.environ.get("GITHUB_WORKSPACE"),
        os.environ.get("PAYFLOW_CI_DATADIR_ROOT"),
    ]

    roots = [
        pathlib.Path(value).resolve()
        for value in candidates
        if value
    ]

    if not roots:
        return False

    try:
        resolved = pathlib.Path(path).resolve()
    except OSError:
        return False

    return any(
        resolved == root or root in resolved.parents
        for root in roots
    )


def export(name: str, value: str) -> None:
    path = os.environ.get("GITHUB_ENV") or os.environ.get(
        "PAYFLOW_CI_ENV_FILE"
    )

    if not path:
        raise RuntimeError(
            "neither GITHUB_ENV nor PAYFLOW_CI_ENV_FILE is set"
        )

    with pathlib.Path(path).open(
        "a", encoding="utf-8", newline="\n"
    ) as handle:
        handle.write(f"{name}={value}\n")

    print(f"[INFO] published {name}")


def main() -> int:
    host = os.environ.get("PAYFLOW_CI_PGHOST", "").strip()
    port_text = os.environ.get("PAYFLOW_CI_PGPORT", "").strip()
    database = os.environ.get("PAYFLOW_CI_DATABASE", "").strip()
    superuser = os.environ.get(
        "PAYFLOW_CI_SUPERUSER", ""
    ).strip()

    check(
        "1. declared host is the IPv4 loopback",
        host in ALLOWED_HOSTS,
        host or "unset",
    )

    check(
        "2. declared port is not the protected port",
        port_text.isdigit()
        and int(port_text) != PROTECTED_PORT,
        port_text or "unset",
    )

    check(
        "5. database name identifies a CI database",
        database.startswith(DATABASE_PREFIX)
        and database.replace("_", "").isalnum(),
        database or "unset",
    )

    if failures:
        print("\nATTESTATION FAILED (declaration rejected)")
        return 1

    port = int(port_text)

    try:
        connection = psycopg.connect(
            host=host,
            port=port,
            dbname=database,
            user=superuser,
            password=os.environ.get("PGPASSWORD"),
            connect_timeout=15,
            autocommit=True,
        )
    except psycopg.Error as error:
        print(
            "[FAIL] could not connect to the declared CI "
            f"instance: {type(error).__name__}"
        )
        print("\nATTESTATION FAILED")
        return 1

    with connection as conn:
        (
            address,
            server_port,
            current_database,
            version,
            data_directory,
            start_epoch,
            uptime,
        ) = conn.execute(
            "SELECT pg_catalog.host(inet_server_addr()), "
            "inet_server_port(), "
            "current_database(), "
            "current_setting('server_version_num')::int, "
            "current_setting('data_directory'), "
            "EXTRACT("
            "EPOCH FROM pg_postmaster_start_time())::text, "
            "EXTRACT(EPOCH FROM "
            "(now() - pg_postmaster_start_time()))::int"
        ).fetchone()

        check(
            "3a. the server agrees about its address",
            address in ALLOWED_HOSTS,
            str(address),
        )

        check(
            "3b. the server agrees about its port",
            server_port == port and server_port != PROTECTED_PORT,
            str(server_port),
        )

        check(
            "3c. the server agrees about the database",
            current_database == database,
            str(current_database),
        )

        check(
            "4. major version is the reviewed one",
            MIN_SERVER_VERSION <= version < MAX_SERVER_VERSION,
            f"server_version_num={version}",
        )

        check(
            "6. data directory is the runner's own",
            allowed_data_directory(data_directory),
            data_directory,
        )

        check(
            "7. the instance started recently",
            0 <= uptime <= MAX_UPTIME_SECONDS,
            f"uptime {uptime}s",
        )

        others = conn.execute(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE pid <> pg_backend_pid() "
            "AND backend_type = 'client backend'"
        ).fetchone()[0]

        check(
            "8. no other client backend is connected",
            others == 0,
            f"{others} other client backend(s)",
        )

        for role, expected in EXPECTED_ROLES.items():
            row = conn.execute(
                "SELECT rolsuper, rolcreatedb, rolcreaterole, "
                "rolreplication, rolbypassrls, rolinherit, "
                "rolcanlogin, rolconnlimit "
                "FROM pg_roles WHERE rolname = %s",
                (role,),
            ).fetchone()

            if row is None:
                check(f"9. role {role} exists", False, "absent")
                continue

            actual = dict(
                zip(
                    (
                        "rolsuper",
                        "rolcreatedb",
                        "rolcreaterole",
                        "rolreplication",
                        "rolbypassrls",
                        "rolinherit",
                        "rolcanlogin",
                        "rolconnlimit",
                    ),
                    row,
                )
            )

            wrong = {
                key: (actual[key], value)
                for key, value in expected.items()
                if actual[key] != value
            }

            check(
                f"9. role {role} has the reviewed attributes",
                not wrong,
                "" if not wrong else str(wrong),
            )

            settings = conn.execute(
                "SELECT coalesce(s.setconfig, '{}') "
                "FROM pg_roles r "
                "LEFT JOIN pg_db_role_setting s "
                "  ON s.setrole = r.oid "
                "WHERE r.rolname = %s",
                (role,),
            ).fetchone()[0]

            observed = {
                value.replace(" ", "") for value in settings
            }

            check(
                f"9b. role {role} settings are the reviewed set",
                observed == EXPECTED_SETTINGS[role],
                str(sorted(observed)),
            )

        memberships = conn.execute(
            "SELECT count(*) FROM pg_auth_members m "
            "JOIN pg_roles r ON r.oid = m.member "
            "JOIN pg_roles g ON g.oid = m.roleid "
            "WHERE r.rolname LIKE 'payflow%' "
            "   OR g.rolname LIKE 'payflow%'"
        ).fetchone()[0]

        check(
            "10. no payflow role has any membership",
            memberships == 0,
            f"{memberships} membership(s)",
        )

        public_database = conn.execute(
            "SELECT has_database_privilege("
            "'public', current_database(), 'CONNECT') "
            "OR has_database_privilege("
            "'public', current_database(), 'CREATE') "
            "OR has_database_privilege("
            "'public', current_database(), 'TEMPORARY')"
        ).fetchone()[0]

        public_schemas = conn.execute(
            "SELECT coalesce(array_agg(nspname), '{}') "
            "FROM pg_namespace "
            "WHERE nspname IN ('payflow', 'public') "
            "AND (has_schema_privilege('public', nspname, "
            "'USAGE') OR has_schema_privilege('public', "
            "nspname, 'CREATE'))"
        ).fetchone()[0]

        check(
            "11a. PUBLIC holds nothing on the database",
            not public_database,
        )

        check(
            "11b. PUBLIC holds nothing on either schema",
            list(public_schemas) == [],
            str(list(public_schemas)),
        )

    print()

    if failures:
        print(f"ATTESTATION FAILED: {failures}")
        print(
            "No approval was published, so the test suite "
            "remains refused."
        )
        return 1

    target = f"{host}:{port}/{database}"

    export("PAYFLOW_TEST_DB_APPROVED_TARGET", target)
    export("PAYFLOW_LAB_ATTESTED_START_EPOCH", start_epoch)

    print()
    print("ATTESTATION PASSED")
    print(f"target {target}")
    print(f"postmaster start epoch {start_epoch}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
