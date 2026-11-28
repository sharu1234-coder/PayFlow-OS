"""Pytest-time refusal of unapproved database connections.

Most of this suite never touches a database. A minority opens
real PostgreSQL connections, and some of those files carry no
opt-in gate of their own: they connect to whatever the resolved
settings name, which historically is the protected development
database on port 5432.

This module makes the approved test target an explicit, declared
value rather than whatever configuration happens to say. The
default is to refuse every connection, so an unrestricted pytest
run cannot reach any database at all.

Nothing here relaxes an existing guard. The per-file opt-in
selectors and the isolated lab attestation checks continue to
apply on top of this one.

No password, token or secret-bearing value is ever included in a
refusal message.
"""

from __future__ import annotations

import re

from collections.abc import Mapping
from typing import Any


APPROVED_TARGET_VAR = "PAYFLOW_TEST_DB_APPROVED_TARGET"
PROTECTED_APPROVAL_VAR = "PAYFLOW_TEST_DB_PROTECTED_PORT_APPROVAL"

PROTECTED_PORT = 5432

# IPv4 loopback only. "localhost" is excluded deliberately: it
# can resolve to ::1 or to a different stack than the one an
# operator believes they attested.
ALLOWED_HOSTS = frozenset({"127.0.0.1"})

_TARGET_PATTERN = re.compile(
    r"(?P<host>[0-9]{1,3}(?:\.[0-9]{1,3}){3})"
    r":(?P<port>[0-9]{1,5})"
    r"/(?P<database>[A-Za-z0-9_]{1,63})\Z",
    re.ASCII,
)


class UnapprovedDatabaseTarget(RuntimeError):
    """Raised instead of opening an unapproved connection."""

    __slots__ = ()


def _refuse(detail: str) -> None:
    raise UnapprovedDatabaseTarget(
        "Refusing to open a database connection: "
        f"{detail}. Declare the approved target in "
        f"{APPROVED_TARGET_VAR} as host:port/database."
    )


def parse_target(value: str) -> tuple[str, int, str]:
    """Parse ``host:port/database``, rejecting anything else."""

    if not isinstance(value, str):
        _refuse(f"{APPROVED_TARGET_VAR} is not a string")

    match = _TARGET_PATTERN.fullmatch(value.strip())

    if match is None:
        _refuse(
            f"{APPROVED_TARGET_VAR} is not a host:port/database "
            "triple"
        )

    port = int(match.group("port"))

    if not 1 <= port <= 65535:
        _refuse(f"{APPROVED_TARGET_VAR} names an invalid port")

    return match.group("host"), port, match.group("database")


def approve_connection(
    *,
    host: Any,
    port: Any,
    database: Any,
    env: Mapping[str, str],
) -> None:
    """Allow one connection, or raise.

    A connection is allowed only when every component matches the
    single declared target exactly. The protected port needs a
    second, independent declaration naming the same target, so it
    cannot be reached by one stray variable.
    """

    declared = env.get(APPROVED_TARGET_VAR)

    if not declared:
        _refuse("no approved test database target is declared")

    expected_host, expected_port, expected_database = parse_target(
        declared
    )

    if expected_host not in ALLOWED_HOSTS:
        _refuse(
            "the declared target is not on the IPv4 loopback "
            f"address ({expected_host})"
        )

    if host is None or port is None or database is None:
        _refuse(
            "the connection does not state a host, port and "
            "database, so it cannot be compared with the "
            "declared target"
        )

    try:
        actual_port = int(port)
    except (TypeError, ValueError):
        _refuse("the connection port is not an integer")

    actual = (str(host), actual_port, str(database))
    expected = (expected_host, expected_port, expected_database)

    if actual != expected:
        _refuse(
            f"{actual[0]}:{actual[1]}/{actual[2]} is not the "
            f"declared target {expected[0]}:{expected[1]}/"
            f"{expected[2]}"
        )

    if expected_port != PROTECTED_PORT:
        return

    approval = env.get(PROTECTED_APPROVAL_VAR)

    if approval is None or approval.strip() != declared.strip():
        _refuse(
            f"port {PROTECTED_PORT} is protected and requires "
            f"{PROTECTED_APPROVAL_VAR} to name the same target"
        )
