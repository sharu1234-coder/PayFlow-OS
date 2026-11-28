"""The merchant application's database engine.

Created lazily, on first use, rather than at import time.

That is a security property, not a performance one. The engine is
built from `Settings.database_url`, which is a **required**
field, so constructing it at import time meant that importing
anything which transitively reached this module forced the
process to hold the merchant application's database credentials.

The webhook verifier process imports the webhook route, which
imported the request dependency, which imported this module. The
verifier therefore could not start without `DATABASE_URL`, and
once given it, held a connection pool for the merchant database
it has no business touching.

Laziness breaks that chain: a process that never calls
`get_sessionmaker()` never reads `database_url` and never builds
a pool. The verifier never calls it.

`engine` and `SessionLocal` remain importable, through the module
`__getattr__` below, so existing merchant code and tests are
unchanged. Touching either name still builds the engine - which
is the point: the cost is paid by whoever actually wants it.
"""

from threading import RLock

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from app.core.config import get_settings


_engine: Engine | None = None
_sessionmaker: sessionmaker | None = None

#: Reentrant, deliberately.
#:
#: Phase 7G.16 fixed a deadlock caused by `get_sessionmaker`
#: calling `get_engine` while holding a non-reentrant lock -- see
#: that function's docstring. The nesting is gone, so a plain
#: `Lock` would be correct again.
#:
#: It is an `RLock` because the failure mode was invisible to the
#: entire test suite for four phases and wedged the process
#: permanently when it fired. A future edit that reintroduces the
#: nesting should produce a slightly slower lock acquisition, not
#: a production outage.
_lock = RLock()


def create_database_engine() -> Engine:
    settings = get_settings()

    return create_engine(
        settings.database_url,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=5,
        pool_timeout=10,
        pool_recycle=1800,
        connect_args={
            "connect_timeout": 5,
        },
    )


def get_engine() -> Engine:
    """The merchant engine, built on first use."""

    global _engine

    if _engine is not None:
        return _engine

    with _lock:
        if _engine is None:
            _engine = create_database_engine()

        return _engine


def get_sessionmaker() -> sessionmaker:
    """The merchant session factory, built on first use.

    The engine is resolved **before** the lock is taken, and that
    ordering is load-bearing rather than stylistic.

    Until Phase 7G.16 this function called ``get_engine()`` from
    inside ``with _lock``, and ``get_engine`` takes the same lock.
    ``threading.Lock`` is not reentrant, so the second acquisition
    blocked on the first **forever**, in the same thread, with no
    timeout and no error.

    It never fired in four phases for one reason: nothing reached
    this function first. ``app/api/health.py`` calls
    ``get_engine()`` directly for its readiness check, which sets
    ``_engine``, and afterwards the nested call returns at the
    early exit above without touching the lock. Every test
    overrides ``get_db`` with its own factory, so no test called
    this at all.

    So the deadlock needed exactly one condition: a request
    arriving before anything had built the engine. That is not an
    edge case -- it is what happens whenever traffic reaches a
    fresh process before its readiness probe does, which is
    ordinary for a container behind a load balancer. The process
    would then wedge permanently, holding the lock, and every
    later request would block on it too.

    Found by starting a real server and making one authenticated
    request to it. The whole suite passed throughout.
    """

    global _sessionmaker

    if _sessionmaker is not None:
        return _sessionmaker

    # Outside the lock, so there is no nesting to deadlock on.
    bound = get_engine()

    with _lock:
        if _sessionmaker is None:
            _sessionmaker = sessionmaker(
                bind=bound,
                autoflush=False,
                expire_on_commit=False,
            )

        return _sessionmaker


def engine_was_created() -> bool:
    """Whether this process has built the merchant engine.

    For the process-isolation tests, which assert that a verifier
    process never does.
    """

    return _engine is not None


def reset_engine() -> None:
    """Dispose the engine. For configuration changes and tests."""

    global _engine, _sessionmaker

    with _lock:
        existing, _engine = _engine, None
        _sessionmaker = None

    if existing is not None:
        existing.dispose()


def __getattr__(name: str):
    """Keep `engine` and `SessionLocal` importable.

    `from app.core.database import SessionLocal` still works and
    still yields a working factory; it simply builds it at the
    moment of access instead of at import.
    """

    if name == "engine":
        return get_engine()

    if name == "SessionLocal":
        return get_sessionmaker()

    raise AttributeError(
        f"module {__name__!r} has no attribute {name!r}"
    )
