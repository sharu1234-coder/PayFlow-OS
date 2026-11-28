"""The narrowly scoped write capability for the webhook inbox.

The verifier process needs exactly one write: a
unique-constrained insert into `payflow.provider_event_inbox`
that records one authenticated delivery, plus the SELECT that
insert reads back to decide replay.

It must not get that write from either of the two identities
already in play:

- `payflow_webhook_verifier` is deliberately read-only, with
  column SELECT on two credential tables and nothing else. It
  must stay that way; widening it would mean the identity that
  reads sealed secrets can also write.
- `payflow_runtime` is the merchant application's identity. It
  can read every user, session and payment, and can update
  payment status. Handing it to the verifier would undo the
  process split, because a compromised verifier would then hold
  the merchant application's database identity.

So this module is a third, separate seam with its own setting,
its own small connection pool and one job. Since Phase 7G.6E the
identity behind it is separate too: migration `b2d5c81f4a37`
grants `payflow_webhook_ingestor` column SELECT on eight and
INSERT on ten columns of the inbox table and nothing else in the
database. See docs/security/WEBHOOK_INGEST_IDENTITY.md.

What this seam refuses outright:

- the migration role, which holds every privilege,
- the merchant runtime role, which would hand a compromised
  verifier the merchant application's whole database identity,
- the credential-read role, because read and write must not be
  one principal,
- absent or malformed configuration, which fails closed.

The caller owns the transaction. Nothing here commits.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from threading import Lock

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker


# Roles this pool must never use.
#
# `payflow_runtime` is here as of Phase 7G.6E. It was the
# disclosed interim while the dedicated role was unapproved,
# because no other existing role held inbox SELECT and INSERT.
# Now that one does, the merchant identity is refused: a
# verifier holding it would hold the merchant application's
# whole database identity, which is the exposure the process
# split exists to remove. `app/core/verifier_config.py` refuses
# the same thing at startup, so a misconfigured deployment never
# reaches a delivery.
PROHIBITED_ROLES = frozenset({
    "payflow_migrator",
    "payflow_runtime",
    "postgres",
    "root",
})

# The role this seam is designed for. Not required - any
# non-prohibited role is accepted, because a deployment may name
# its own - but named so the migration and the code stay legible
# together.
EXPECTED_ROLE = "payflow_webhook_ingestor"

# The only table this capability is meant to touch. Recorded for
# the privilege proposal and asserted by tests against the
# service's actual SQL.
WRITE_TABLE = "payflow.provider_event_inbox"

REQUIRED_PRIVILEGES = ("SELECT", "INSERT")


class IngestAccessUnavailable(RuntimeError):
    """No approved path to the inbox is configured. Fail closed.

    The message never contains a connection string, a role
    password or any part of a secret.
    """


_engine: Engine | None = None
_sessionmaker: sessionmaker | None = None
_lock = Lock()


def _configured(settings) -> str:
    configured = getattr(
        settings,
        "provider_webhook_ingest_database_url",
        None,
    )

    if configured is None:
        raise IngestAccessUnavailable(
            "Webhook inbox ingestion is not configured"
        )

    reveal = getattr(configured, "get_secret_value", None)

    if reveal is not None:
        configured = reveal()

    if not isinstance(configured, str) or not configured.strip():
        raise IngestAccessUnavailable(
            "Webhook inbox ingestion is not configured"
        )

    return configured


def _validated_url(settings):
    try:
        url = make_url(_configured(settings))
    except IngestAccessUnavailable:
        raise
    except Exception:
        raise IngestAccessUnavailable(
            "Ingest connection configuration is invalid"
        ) from None

    if url.get_backend_name() != "postgresql":
        raise IngestAccessUnavailable(
            "Ingest connection must use PostgreSQL"
        )

    username = (url.username or "").strip()

    if not username or not url.password:
        raise IngestAccessUnavailable(
            "Ingest connection requires a dedicated account"
        )

    if username.lower() in PROHIBITED_ROLES:
        raise IngestAccessUnavailable(
            "Ingest connection must use the dedicated ingestion "
            "role, not an administrative or application role"
        )

    read_url = getattr(
        settings,
        "provider_webhook_verifier_database_url",
        None,
    )

    reveal = getattr(read_url, "get_secret_value", None)

    if reveal is not None:
        read_url = reveal()

    if isinstance(read_url, str) and read_url.strip():
        try:
            other = make_url(read_url)
        except Exception:
            other = None

        if (
            other is not None
            and other.username
            and other.username.lower() == username.lower()
        ):
            # The credential-read role is read-only by design. If
            # it were also the write identity, either it has been
            # granted writes (which the whole design forbids) or
            # every insert fails. Refusing is correct either way.
            raise IngestAccessUnavailable(
                "The inbox-write account must differ from the "
                "credential-read account"
            )

    return url


def ingest_role_name(settings) -> str:
    """The role this seam would use. Identifier only."""

    return _validated_url(settings).username


def _ensure_sessionmaker(settings) -> sessionmaker:
    global _engine, _sessionmaker

    if _sessionmaker is not None:
        return _sessionmaker

    with _lock:
        if _sessionmaker is not None:
            return _sessionmaker

        url = _validated_url(settings)

        try:
            engine = create_engine(
                url,
                pool_pre_ping=True,
                # One short insert per delivery. A small pool
                # bounds how much of the database's connection
                # budget this path can consume, and makes a
                # runaway verifier visible as pool exhaustion
                # rather than as database-wide pressure.
                pool_size=2,
                max_overflow=2,
                pool_timeout=5,
                pool_recycle=1800,
                connect_args={"connect_timeout": 5},
            )
        except SQLAlchemyError:
            raise IngestAccessUnavailable(
                "Ingest connection could not be established"
            ) from None

        _engine = engine
        _sessionmaker = sessionmaker(
            bind=engine,
            autoflush=False,
            expire_on_commit=False,
        )

        return _sessionmaker


@contextmanager
def ingest_write_session(settings) -> Iterator[Session]:
    """Open one session for the inbox insert.

    Unlike the credential-read seam this one is NOT read-only and
    has no automatic rollback-only guarantee: the caller commits
    the delivery record. It does roll back on the way out if the
    caller left a transaction open, so an exception cannot leave
    a half-written delivery pending.
    """

    factory = _ensure_sessionmaker(settings)

    session = factory()

    try:
        yield session
    except BaseException:
        try:
            session.rollback()
        except Exception:
            # The original failure matters more than a rollback
            # that failed on a broken connection.
            pass

        raise
    finally:
        session.close()


def reset_ingest_connection() -> None:
    """Discard the cached engine. For config changes and tests."""

    global _engine, _sessionmaker

    with _lock:
        engine, _engine = _engine, None
        _sessionmaker = None

    if engine is not None:
        engine.dispose()
