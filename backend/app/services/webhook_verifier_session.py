"""The single seam through which a provider secret is readable.

This module exists so that one reviewable file, rather than the
whole application, decides how a sealed provider signing secret
is reached. It is the application half of a two-part control; the
other half is a database privilege that this repository's
migrations deliberately do not grant.

The problem it solves
---------------------

Verifying a provider signature requires the sealed secret, and
the sealed secret lives in payflow.provider_webhook_credentials.
The application's own database role, payflow_runtime, is granted
no privilege of any kind on that table. That is not an oversight:
payflow_runtime is the role behind every merchant-facing route,
every identity write and every payment write, so a logic flaw or
an injection anywhere in that surface must not be able to reach a
signing secret. A table-level GRANT to payflow_runtime would hand
the entire authenticated surface the ability to read every
tenant's provider secrets, which is a much larger change than
"the webhook route can now verify".

The mechanism
-------------

A second, separately configured connection whose database role is
neither payflow_runtime nor payflow_migrator. It is intended to
hold exactly one privilege - SELECT on the columns needed to
resolve and open a credential - and nothing else, anywhere.

Three independent properties are enforced here, in application
code, on top of whatever the database grants:

1. Fail closed. With no verifier connection configured, there is
   no engine and no session, and every caller receives
   ProviderSecretAccessUnavailable. Absence of configuration is
   never read as permission.

2. A distinct role. The configured account must not be the
   runtime or the migration account. Pointing this pool at
   payflow_migrator would silently restore full read and write
   access to every table and defeat the separation entirely, so
   that configuration is refused rather than accepted.

3. A read-only transaction. Every transaction this module opens
   is PostgreSQL READ ONLY. If the verifier role were ever
   granted a write privilege by mistake, the transaction would
   still refuse the write. The privilege and the transaction mode
   have to fail together for a write to occur.

What this module does not do
----------------------------

It grants nothing. Creating the role and granting it SELECT is a
reviewed database change that this repository does not contain.
Until that change is approved and applied, this seam is
configured nowhere, so it fails closed and provider signature
verification is unavailable. That is the intended state.

It also performs no authorization. There is no actor, no
organization membership and no RBAC permission, because no user
is ever permitted to reach a provider secret. The interface
cannot express a user.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from threading import Lock

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.verifier_config import get_verifier_settings as get_settings


# Roles this pool must never use. The runtime role is excluded
# because the whole point is that it holds no credential
# privilege; the migration role is excluded because it holds
# every privilege.
PROHIBITED_ROLES = frozenset({
    "payflow_runtime",
    "payflow_migrator",
    "postgres",
    "root",
})

# The role the proposed privilege change would create. Not
# required - any non-prohibited role is accepted - but named here
# so configuration and proposal stay legible together.
EXPECTED_VERIFIER_ROLE = "payflow_webhook_verifier"


class ProviderSecretAccessUnavailable(RuntimeError):
    """No approved path to a provider secret is configured.

    Raised when the verifier connection is absent, misconfigured,
    or unreachable. The message never contains a connection
    string, a role password or any part of a secret.
    """


_engine: Engine | None = None
_sessionmaker: sessionmaker | None = None
_lock = Lock()


def _configured_url() -> str:
    settings = get_settings()

    configured = getattr(
        settings,
        "provider_webhook_verifier_database_url",
        None,
    )

    if configured is None:
        raise ProviderSecretAccessUnavailable(
            "Provider webhook verification is not configured"
        )

    # Accept a SecretStr as readily as a plain string so that the
    # setting can be tightened later without touching callers.
    revealed = getattr(configured, "get_secret_value", None)

    if revealed is not None:
        configured = revealed()

    if not isinstance(configured, str) or not configured.strip():
        raise ProviderSecretAccessUnavailable(
            "Provider webhook verification is not configured"
        )

    return configured


def verifier_role_name() -> str:
    """The database role the verifier connection would use.

    Returns the role name only. Deliberately returns nothing else
    from the connection string, so that a diagnostic endpoint or
    log line can confirm which account is in use without ever
    exposing its password or host.
    """

    url = _validated_url(_configured_url())

    return url.username


def _validated_url(configured: str):
    try:
        url = make_url(configured)
    except Exception:
        raise ProviderSecretAccessUnavailable(
            "Verifier connection configuration is invalid"
        ) from None

    if url.get_backend_name() != "postgresql":
        raise ProviderSecretAccessUnavailable(
            "Verifier connection must use PostgreSQL"
        )

    username = (url.username or "").strip()

    if not username or not url.password:
        raise ProviderSecretAccessUnavailable(
            "Verifier connection requires a dedicated account"
        )

    if username.lower() in PROHIBITED_ROLES:
        # Refusing this is the whole separation. A verifier pool
        # pointed at the runtime or migration account would read
        # credentials with that account's privileges.
        raise ProviderSecretAccessUnavailable(
            "Verifier connection must use a dedicated role"
        )

    settings = get_settings()

    for name in ("database_url", "migration_database_url"):
        other = getattr(settings, name, None)

        if not isinstance(other, str) or not other:
            continue

        try:
            other_url = make_url(other)
        except Exception:
            continue

        if (
            other_url.username
            and other_url.username.lower() == username.lower()
        ):
            raise ProviderSecretAccessUnavailable(
                "Verifier role must differ from application roles"
            )

    return url


def _ensure_sessionmaker() -> sessionmaker:
    global _engine, _sessionmaker

    if _sessionmaker is not None:
        return _sessionmaker

    with _lock:
        if _sessionmaker is not None:
            return _sessionmaker

        url = _validated_url(_configured_url())

        try:
            engine = create_engine(
                url,
                pool_pre_ping=True,
                # Credential resolution is one short read per
                # delivery. A small pool bounds how much of the
                # database's connection budget this path can take.
                pool_size=2,
                max_overflow=2,
                pool_timeout=5,
                pool_recycle=1800,
                connect_args={"connect_timeout": 5},
            ).execution_options(
                # Defense in depth behind the privilege: every
                # transaction on this engine is READ ONLY, so a
                # write needs both a mistaken GRANT and a changed
                # transaction mode to succeed.
                postgresql_readonly=True,
                postgresql_deferrable=False,
            )
        except SQLAlchemyError:
            raise ProviderSecretAccessUnavailable(
                "Verifier connection could not be established"
            ) from None

        _engine = engine
        _sessionmaker = sessionmaker(
            bind=engine,
            autoflush=False,
            expire_on_commit=False,
        )

        return _sessionmaker


@contextmanager
def credential_read_session() -> Iterator[Session]:
    """Open one read-only session for credential resolution.

    The session is rolled back unconditionally on the way out.
    There is no commit path: this context manager is incapable of
    persisting anything, whatever the caller does inside it.
    """

    factory = _ensure_sessionmaker()

    session = factory()

    try:
        yield session
    finally:
        # Rollback rather than commit, always. A read-only
        # transaction has nothing to commit, and leaving the
        # decision to the caller would create a path where this
        # pool committed something.
        try:
            session.rollback()
        finally:
            session.close()


def reset_verifier_connection() -> None:
    """Discard the cached engine.

    For configuration changes and for tests. Disposing the engine
    closes its pooled connections, so a reset does not leave an
    authenticated connection open under the old configuration.
    """

    global _engine, _sessionmaker

    with _lock:
        engine, _engine = _engine, None
        _sessionmaker = None

    if engine is not None:
        engine.dispose()
