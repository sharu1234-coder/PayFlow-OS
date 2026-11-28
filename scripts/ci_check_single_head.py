"""Assert the migration chain has one head, and that it is applied.

Phase 7G.8. A branched chain is a silent hazard: `alembic upgrade
head` fails, but `upgrade heads` would apply both branches in an
order nobody reviewed. CI checks the shape of the chain and the
state of the database separately, then checks that they agree.

Usage:
    ci_check_single_head.py
"""

from __future__ import annotations

import os
import pathlib
import sys

import psycopg

from alembic.config import Config
from alembic.script import ScriptDirectory


REPOSITORY = pathlib.Path(__file__).resolve().parents[1]
BACKEND = REPOSITORY / "backend"

SCHEMA = "payflow"
PROTECTED_PORT = 5432


def main() -> int:
    config = Config(str(BACKEND / "alembic.ini"))
    config.set_main_option(
        "script_location", str(BACKEND / "alembic")
    )

    heads = list(ScriptDirectory.from_config(config).get_heads())

    if len(heads) != 1:
        print(f"[FAIL] the chain has {len(heads)} heads: {heads}")
        return 1

    print(f"[PASS] exactly one head in the chain: {heads[0]}")

    host = os.environ.get("PAYFLOW_CI_PGHOST", "").strip()
    port = os.environ.get("PAYFLOW_CI_PGPORT", "").strip()

    if host != "127.0.0.1" or not port.isdigit():
        print("[FAIL] no loopback CI instance is declared")
        return 1

    if int(port) == PROTECTED_PORT:
        print(f"[FAIL] port {PROTECTED_PORT} is protected")
        return 1

    with psycopg.connect(
        host=host,
        port=int(port),
        dbname=os.environ.get("PAYFLOW_CI_DATABASE"),
        user=os.environ.get("PAYFLOW_CI_SUPERUSER"),
        password=os.environ.get("PGPASSWORD"),
        connect_timeout=15,
    ) as conn:
        applied = [
            row[0]
            for row in conn.execute(
                f"SELECT version_num "
                f"FROM {SCHEMA}.alembic_version"
            ).fetchall()
        ]

    if applied != heads:
        print(
            f"[FAIL] the database is at {applied}, the chain head "
            f"is {heads}"
        )
        return 1

    print(f"[PASS] the database is at the head: {applied[0]}")
    print("\nMIGRATION STATE VERIFIED")

    return 0


if __name__ == "__main__":
    sys.exit(main())
