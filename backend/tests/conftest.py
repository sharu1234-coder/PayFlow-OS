"""Suite-wide guard against unapproved database connections.

Installed once per pytest session. Every attempt to open a
PostgreSQL connection is compared with a single declared target
before the socket is opened. With nothing declared, which is the
default, no connection is permitted at all.

This is a floor, not a replacement. The per-file opt-in selectors
and the isolated lab attestation checks still run on top of it.
"""

from __future__ import annotations

import os

from typing import Any

import psycopg
import psycopg.conninfo
import pytest

from tests._db_target_guard import (
    UnapprovedDatabaseTarget,
    approve_connection,
)


def _requested_target(
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> tuple[Any, Any, Any]:
    """Extract host, port and database from a connect() call.

    Accepts both the conninfo-string form used by direct psycopg
    callers and the keyword form SQLAlchemy's dialect builds.
    Never returns, logs or stores credential fields.
    """

    conninfo = ""

    if args and isinstance(args[0], str):
        conninfo = args[0]

    candidates = {
        key: value
        for key, value in kwargs.items()
        if key
        in (
            "host",
            "hostaddr",
            "port",
            "dbname",
            "database",
            "user",
            "password",
        )
    }

    if "database" in candidates and "dbname" not in candidates:
        candidates["dbname"] = candidates.pop("database")

    try:
        parsed = psycopg.conninfo.conninfo_to_dict(
            conninfo,
            **candidates,
        )
    except Exception:
        # An unparsable target cannot be compared, so it is
        # refused rather than guessed at.
        return None, None, None

    host = parsed.get("host") or parsed.get("hostaddr")

    return host, parsed.get("port"), parsed.get("dbname")


@pytest.fixture(scope="session", autouse=True)
def _refuse_unapproved_databases():
    """Wrap psycopg.connect for the whole session.

    psycopg.connect is the single choke point: SQLAlchemy's
    psycopg dialect resolves it from the module at call time, and
    the tests that use psycopg directly call it by name.
    """

    original = psycopg.connect

    def guarded(*args: Any, **kwargs: Any):
        host, port, database = _requested_target(args, kwargs)

        approve_connection(
            host=host,
            port=port,
            database=database,
            env=os.environ,
        )

        return original(*args, **kwargs)

    psycopg.connect = guarded

    try:
        yield
    finally:
        psycopg.connect = original


__all__ = ["UnapprovedDatabaseTarget"]
