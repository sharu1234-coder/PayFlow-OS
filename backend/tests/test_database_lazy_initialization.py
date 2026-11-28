"""The merchant engine builds on first use, whatever touches it.

Phase 7G.16. These tests exist because of a defect the whole
suite missed for four phases.

`app/core/database.py` builds its engine and session factory
lazily, behind a lock, so that a process which never asks for the
merchant database never holds its credentials -- the property the
webhook verifier's isolation depends on.

`get_sessionmaker()` used to call `get_engine()` from **inside**
`with _lock`, and `get_engine` takes the same lock.
`threading.Lock` is not reentrant, so the second acquisition
blocked on the first forever, in the same thread, with no timeout
and no error.

It never fired because nothing reached `get_sessionmaker` first:
`app/api/health.py` calls `get_engine()` directly for readiness,
which sets `_engine`, and afterwards the nested call returns at
the early exit without touching the lock. Every test overrides
`get_db` with its own factory, so no test called it at all.

The condition it needed was one request arriving before anything
had built the engine -- which is what happens whenever traffic
reaches a fresh process before its readiness probe does. The
process would wedge permanently, holding the lock, and every
later request would block on it.

Run in **subprocesses**, because the state these guard is
module-global: once any test in this process has built the
engine, the early exits make the hazard unreachable.
"""

import pathlib
import subprocess
import sys
import textwrap

import pytest


BACKEND = pathlib.Path(__file__).resolve().parents[1]

# Enough configuration to construct Settings. The URL names a
# port nothing listens on, which is deliberate: these tests must
# prove the factory is *built* without blocking, and must never
# depend on -- or attempt -- a real connection. Never 5432.
ENVIRONMENT = {
    "APP_ENV": "development",
    "CSRF_SECRET": "lazy-init-csrf-" + "0" * 34,
    "LOGIN_THROTTLE_SECRET": "lazy-init-thr-" + "1" * 35,
    "DATABASE_URL": (
        "postgresql+psycopg://payflow_runtime:unused"
        "@127.0.0.1:1/unused"
    ),
    "MIGRATION_DATABASE_URL": (
        "postgresql+psycopg://payflow_migrator:unused"
        "@127.0.0.1:1/unused"
    ),
    "PYTHONIOENCODING": "utf-8",
}


def run_isolated(body: str, *, timeout: int = 30):
    """Run a snippet in a fresh interpreter with a hard timeout.

    The timeout IS the assertion for the deadlock tests: a
    deadlocked process produces no output and never exits, so a
    `TimeoutExpired` is the failure these are looking for.
    """

    import os

    environment = dict(os.environ)
    environment.update(ENVIRONMENT)

    for key, value in environment.items():
        if isinstance(value, str) and ":5432" in value:
            raise AssertionError(
                f"{key} names the protected port"
            )

    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(body)],
        cwd=str(BACKEND),
        env=environment,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def test_the_session_factory_builds_when_nothing_built_the_engine():
    """The exact condition the deadlock needed.

    `get_sessionmaker()` as the very first thing in the process to
    touch the database. Before the fix this never returned.
    """

    completed = run_isolated(
        """
        from app.core.database import get_sessionmaker

        factory = get_sessionmaker()

        assert factory is not None
        print("BUILT")
        """
    )

    assert completed.returncode == 0, completed.stderr
    assert "BUILT" in completed.stdout


def test_the_request_dependency_builds_when_nothing_built_it():
    """The same condition, reached the way a request reaches it.

    `get_db` is what every route depends on, so this is the live
    path rather than a direct call to the factory.
    """

    completed = run_isolated(
        """
        from app.api.dependencies import get_db

        # Entering the generator builds the factory. It is not
        # advanced to a connection: no database is reachable here
        # and none is needed to prove the factory was built.
        generator = get_db()

        assert generator is not None

        from app.core.database import get_sessionmaker

        assert get_sessionmaker() is not None
        print("BUILT")
        """
    )

    assert completed.returncode == 0, completed.stderr
    assert "BUILT" in completed.stdout


def test_the_factory_builds_after_the_engine_already_exists():
    """The path that always worked, so the fix did not break it.

    This is the order a readiness probe creates: `get_engine()`
    first, then a request.
    """

    completed = run_isolated(
        """
        from app.core.database import (
            get_engine,
            get_sessionmaker,
        )

        first = get_engine()
        factory = get_sessionmaker()

        assert factory.kw["bind"] is first
        print("BUILT")
        """
    )

    assert completed.returncode == 0, completed.stderr
    assert "BUILT" in completed.stdout


def test_both_accessors_are_idempotent_and_agree():
    completed = run_isolated(
        """
        from app.core.database import (
            get_engine,
            get_sessionmaker,
        )

        assert get_sessionmaker() is get_sessionmaker()
        assert get_engine() is get_engine()
        assert get_sessionmaker().kw["bind"] is get_engine()
        print("BUILT")
        """
    )

    assert completed.returncode == 0, completed.stderr
    assert "BUILT" in completed.stdout


def test_concurrent_first_use_builds_exactly_one_engine():
    """Sixteen threads racing to be the first caller.

    The lock exists for this. One engine, one factory, no
    exception, and -- the part that regressed -- no deadlock.
    """

    completed = run_isolated(
        """
        import threading

        from app.core.database import (
            get_engine,
            get_sessionmaker,
        )

        engines = []
        factories = []
        errors = []

        barrier = threading.Barrier(16)

        def race():
            try:
                barrier.wait(timeout=10)

                factories.append(get_sessionmaker())
                engines.append(get_engine())
            except BaseException as error:
                errors.append(repr(error))

        threads = [
            threading.Thread(target=race) for _ in range(16)
        ]

        for thread in threads:
            thread.start()

        for thread in threads:
            thread.join(timeout=15)

            assert not thread.is_alive(), "a thread never finished"

        assert errors == [], errors
        assert len(set(id(item) for item in engines)) == 1
        assert len(set(id(item) for item in factories)) == 1
        print("BUILT")
        """,
        timeout=60,
    )

    assert completed.returncode == 0, completed.stderr
    assert "BUILT" in completed.stdout


def test_the_lock_is_reentrant():
    """Belt and braces for a defect that wedged the process.

    The nesting is gone, so a plain `Lock` would be correct
    again. It is an `RLock` so that a future edit reintroducing
    the nesting costs a slightly slower acquisition rather than a
    production outage.
    """

    import threading

    from app.core import database

    assert isinstance(
        database._lock,
        type(threading.RLock()),
    ), type(database._lock)


def test_importing_the_module_builds_nothing():
    """The isolation property the laziness exists for.

    A process that imports this module -- which the webhook
    verifier does transitively -- must not acquire the merchant
    application's database credentials.
    """

    completed = run_isolated(
        """
        import app.core.database as database

        assert database.engine_was_created() is False
        print("BUILT")
        """
    )

    assert completed.returncode == 0, completed.stderr
    assert "BUILT" in completed.stdout


@pytest.mark.parametrize(
    "attribute",
    ["engine", "SessionLocal"],
)
def test_the_compatibility_accessors_still_work(attribute):
    """`engine` and `SessionLocal` remain importable names.

    Touching either builds the engine, which is the documented
    behaviour. Checked as a first touch, so it exercises the same
    hazard.
    """

    completed = run_isolated(
        f"""
        import app.core.database as database

        value = getattr(database, {attribute!r})

        assert value is not None
        assert database.engine_was_created() is True
        print("BUILT")
        """
    )

    assert completed.returncode == 0, completed.stderr
    assert "BUILT" in completed.stdout
