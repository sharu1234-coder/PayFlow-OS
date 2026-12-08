"""Tests for the suite-wide database connection guard.

Nothing here contacts a real database. The live interception
tests deliberately aim at 127.0.0.1 port 1, so that a broken
guard fails to connect to an unused port rather than reaching a
database that holds data.
"""

import os

import psycopg
import pytest

from sqlalchemy import create_engine
from sqlalchemy.dialects.postgresql import psycopg as pg_dialect
from sqlalchemy.engine import make_url

import tests.conftest as conftest

from tests._db_target_guard import (
    ALLOWED_HOSTS,
    APPROVED_TARGET_VAR,
    PROTECTED_APPROVAL_VAR,
    PROTECTED_PORT,
    UnapprovedDatabaseTarget,
    approve_connection,
    parse_target,
)


LAB = "127.0.0.1:55432/payflow_lab"
DEAD = "127.0.0.1:1/nothing_here"
PROTECTED = "127.0.0.1:5432/payflow_db"


def check(host, port, database, env):
    approve_connection(
        host=host,
        port=port,
        database=database,
        env=env,
    )


# --- the declared target ------------------------------------


def test_nothing_declared_refuses_every_connection():
    with pytest.raises(UnapprovedDatabaseTarget):
        check("127.0.0.1", 55432, "payflow_lab", {})


def test_empty_declaration_refuses():
    with pytest.raises(UnapprovedDatabaseTarget):
        check(
            "127.0.0.1",
            55432,
            "payflow_lab",
            {APPROVED_TARGET_VAR: ""},
        )


@pytest.mark.parametrize(
    "declared",
    [
        "127.0.0.1:55432",
        "127.0.0.1/payflow_lab",
        "payflow_lab",
        "localhost:55432/payflow_lab",
        "example.com:55432/payflow_lab",
        "127.0.0.1:55432/payflow_lab/extra",
        "127.0.0.1:55432/payflow lab",
        "127.0.0.1:0/payflow_lab",
        "127.0.0.1:99999/payflow_lab",
    ],
)
def test_malformed_declaration_refuses(declared):
    with pytest.raises(UnapprovedDatabaseTarget):
        check(
            "127.0.0.1",
            55432,
            "payflow_lab",
            {APPROVED_TARGET_VAR: declared},
        )


def test_only_ipv4_loopback_is_allowed():
    assert ALLOWED_HOSTS == frozenset({"127.0.0.1"})


def test_a_non_loopback_declaration_refuses():
    with pytest.raises(UnapprovedDatabaseTarget):
        check(
            "10.0.0.5",
            55432,
            "payflow_lab",
            {APPROVED_TARGET_VAR: "10.0.0.5:55432/payflow_lab"},
        )


def test_declared_target_parses():
    assert parse_target(LAB) == (
        "127.0.0.1",
        55432,
        "payflow_lab",
    )


def test_surrounding_whitespace_is_tolerated():
    check(
        "127.0.0.1",
        55432,
        "payflow_lab",
        {APPROVED_TARGET_VAR: "  " + LAB + "  "},
    )


# --- exact matching -----------------------------------------


def test_the_declared_target_is_allowed():
    check(
        "127.0.0.1",
        55432,
        "payflow_lab",
        {APPROVED_TARGET_VAR: LAB},
    )


def test_a_string_port_compares_equal():
    check(
        "127.0.0.1",
        "55432",
        "payflow_lab",
        {APPROVED_TARGET_VAR: LAB},
    )


@pytest.mark.parametrize(
    "host,port,database",
    [
        ("127.0.0.2", 55432, "payflow_lab"),
        ("localhost", 55432, "payflow_lab"),
        ("127.0.0.1", 55433, "payflow_lab"),
        ("127.0.0.1", 5432, "payflow_lab"),
        ("127.0.0.1", 55432, "payflow_db"),
        ("127.0.0.1", 55432, "postgres"),
        ("127.0.0.1", 55432, "payflow_lab2"),
    ],
)
def test_any_component_mismatch_refuses(host, port, database):
    with pytest.raises(UnapprovedDatabaseTarget):
        check(
            host,
            port,
            database,
            {APPROVED_TARGET_VAR: LAB},
        )


@pytest.mark.parametrize(
    "host,port,database",
    [
        (None, 55432, "payflow_lab"),
        ("127.0.0.1", None, "payflow_lab"),
        ("127.0.0.1", 55432, None),
        (None, None, None),
    ],
)
def test_an_incomplete_connection_refuses(host, port, database):
    with pytest.raises(UnapprovedDatabaseTarget):
        check(
            host,
            port,
            database,
            {APPROVED_TARGET_VAR: LAB},
        )


def test_a_non_numeric_port_refuses():
    with pytest.raises(UnapprovedDatabaseTarget):
        check(
            "127.0.0.1",
            "not-a-port",
            "payflow_lab",
            {APPROVED_TARGET_VAR: LAB},
        )


# --- the protected port -------------------------------------


def test_the_protected_port_is_5432():
    assert PROTECTED_PORT == 5432


def test_the_protected_port_needs_a_second_declaration():
    with pytest.raises(UnapprovedDatabaseTarget):
        check(
            "127.0.0.1",
            5432,
            "payflow_db",
            {APPROVED_TARGET_VAR: PROTECTED},
        )


@pytest.mark.parametrize(
    "approval",
    [
        "",
        "yes",
        "true",
        LAB,
        "127.0.0.1:5432/other_db",
        "127.0.0.1:5433/payflow_db",
    ],
)
def test_a_mismatched_protected_approval_refuses(approval):
    with pytest.raises(UnapprovedDatabaseTarget):
        check(
            "127.0.0.1",
            5432,
            "payflow_db",
            {
                APPROVED_TARGET_VAR: PROTECTED,
                PROTECTED_APPROVAL_VAR: approval,
            },
        )


def test_two_matching_declarations_reach_the_protected_port():
    # The escape hatch exists so that the refusal is a decision
    # and not an obstacle, but it takes two independent
    # variables naming the same database.
    check(
        "127.0.0.1",
        5432,
        "payflow_db",
        {
            APPROVED_TARGET_VAR: PROTECTED,
            PROTECTED_APPROVAL_VAR: PROTECTED,
        },
    )


def test_the_second_declaration_alone_is_not_enough():
    with pytest.raises(UnapprovedDatabaseTarget):
        check(
            "127.0.0.1",
            5432,
            "payflow_db",
            {PROTECTED_APPROVAL_VAR: PROTECTED},
        )


def test_an_unprotected_port_needs_no_second_declaration():
    check(
        "127.0.0.1",
        55432,
        "payflow_lab",
        {APPROVED_TARGET_VAR: LAB},
    )


# --- refusal messages ---------------------------------------


def test_the_refusal_names_the_declaring_variable():
    with pytest.raises(UnapprovedDatabaseTarget) as caught:
        check("127.0.0.1", 55432, "payflow_lab", {})

    assert APPROVED_TARGET_VAR in str(caught.value)


def test_the_refusal_states_what_was_attempted():
    with pytest.raises(UnapprovedDatabaseTarget) as caught:
        check(
            "127.0.0.1",
            5432,
            "payflow_db",
            {APPROVED_TARGET_VAR: LAB},
        )

    message = str(caught.value)

    assert "127.0.0.1:5432/payflow_db" in message
    assert "127.0.0.1:55432/payflow_lab" in message


def test_the_refusal_carries_no_credential():
    secret = "synthetic-password-never-real"

    host, port, database = conftest._requested_target(
        (),
        {
            "host": "127.0.0.1",
            "port": 5432,
            "dbname": "payflow_db",
            "user": "payflow_runtime",
            "password": secret,
        },
    )

    with pytest.raises(UnapprovedDatabaseTarget) as caught:
        check(host, port, database, {APPROVED_TARGET_VAR: LAB})

    assert secret not in str(caught.value)
    assert "payflow_runtime" not in str(caught.value)


# --- the shape of real connect() calls ----------------------


def test_the_dialect_keyword_form_is_understood():
    _, cparams = pg_dialect.dialect().create_connect_args(
        make_url(
            "postgresql+psycopg://payflow_runtime:pw"
            "@127.0.0.1:5432/payflow_db"
        )
    )

    assert conftest._requested_target((), cparams) == (
        "127.0.0.1",
        5432,
        "payflow_db",
    )


def test_the_conninfo_string_form_is_understood():
    assert conftest._requested_target(
        ("postgresql://u:pw@127.0.0.1:55432/payflow_lab",),
        {},
    ) == ("127.0.0.1", "55432", "payflow_lab")


def test_the_database_keyword_alias_is_normalized():
    assert conftest._requested_target(
        (),
        {
            "host": "127.0.0.1",
            "port": 55432,
            "database": "payflow_lab",
        },
    ) == ("127.0.0.1", 55432, "payflow_lab")


def test_hostaddr_is_understood():
    assert (
        conftest._requested_target(
            (),
            {
                "hostaddr": "127.0.0.1",
                "port": 55432,
                "dbname": "payflow_lab",
            },
        )[0]
        == "127.0.0.1"
    )


def test_an_unparsable_target_is_refused_not_guessed():
    assert conftest._requested_target(
        ("this is not a conninfo string",),
        {},
    ) == (None, None, None)


def test_a_connection_with_no_target_is_refused():
    host, port, database = conftest._requested_target((), {})

    with pytest.raises(UnapprovedDatabaseTarget):
        check(host, port, database, {APPROVED_TARGET_VAR: LAB})


# --- live interception --------------------------------------


def test_the_guard_is_installed():
    assert psycopg.connect.__name__ == "guarded"


def test_an_engine_to_an_undeclared_target_is_refused(
    monkeypatch,
):
    monkeypatch.delenv(APPROVED_TARGET_VAR, raising=False)

    engine = create_engine(
        "postgresql+psycopg://u:pw@127.0.0.1:1/nothing_here"
    )

    with pytest.raises(UnapprovedDatabaseTarget):
        engine.connect()


def test_direct_psycopg_to_an_undeclared_target_is_refused(
    monkeypatch,
):
    monkeypatch.delenv(APPROVED_TARGET_VAR, raising=False)

    with pytest.raises(UnapprovedDatabaseTarget):
        psycopg.connect(
            host="127.0.0.1",
            port=1,
            dbname="nothing_here",
            connect_timeout=1,
        )


def test_a_declared_target_passes_through(monkeypatch):
    # Declaring the dead target proves the guard lets a match
    # through to the driver, which then fails to connect because
    # nothing listens on port 1. No real database is contacted.
    monkeypatch.setenv(APPROVED_TARGET_VAR, DEAD)

    with pytest.raises(psycopg.OperationalError):
        psycopg.connect(
            host="127.0.0.1",
            port=1,
            dbname="nothing_here",
            connect_timeout=1,
        )


def test_the_protected_port_is_refused_before_any_socket(
    monkeypatch,
):
    # Declared, but without the second approval. The refusal has
    # to happen inside the guard, so this test never attempts a
    # connection to 5432.
    monkeypatch.setenv(APPROVED_TARGET_VAR, PROTECTED)
    monkeypatch.delenv(PROTECTED_APPROVAL_VAR, raising=False)

    with pytest.raises(UnapprovedDatabaseTarget):
        psycopg.connect(
            host="127.0.0.1",
            port=5432,
            dbname="payflow_db",
            connect_timeout=1,
        )


# --- the guard cannot be self-approved ----------------------


def test_no_test_file_can_approve_its_own_connection():
    """No test may set the declaring variables itself.

    Reading the declared target is legitimate, and the lab
    helper does exactly that. Writing it is not: a test that set
    the variable would approve its own connection and defeat the
    guard entirely. So this looks for assignment, not mention.

    Only this file may set them, and only through monkeypatch,
    which restores the environment afterwards.
    """

    here = os.path.dirname(os.path.abspath(__file__))

    setters = ("setenv(", "environ[", "environ.setdefault(")

    names = (
        APPROVED_TARGET_VAR,
        PROTECTED_APPROVAL_VAR,
        "APPROVED_TARGET_VAR",
        "PROTECTED_APPROVAL_VAR",
    )

    offenders = []

    for filename in sorted(os.listdir(here)):
        if not filename.endswith(".py"):
            continue

        if filename == os.path.basename(__file__):
            continue

        with open(
            os.path.join(here, filename),
            encoding="utf-8",
        ) as handle:
            body = handle.read()

        for setter in setters:
            start = 0

            while True:
                found = body.find(setter, start)

                if found == -1:
                    break

                window = body[found: found + 120]

                if any(name in window for name in names):
                    offenders.append((filename, setter))

                start = found + 1

    assert offenders == []


def test_the_default_environment_declares_no_target():
    # The checked-in default must be "no database reachable".
    assert not os.environ.get(APPROVED_TARGET_VAR)
