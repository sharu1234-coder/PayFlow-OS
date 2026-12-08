"""Privileged test-data setup/cleanup, isolated from payflow_runtime.

Phase 7G.31. CAUSE B and CAUSE D (``ci/known_failures.txt``) are
tests that need a database state ``payflow_runtime`` has no
privilege to create: an inactive user, or a token/session/
invitation that is already expired at the moment the test reads it.
The reviewed privilege model intentionally withholds exactly these
writes from the application's own role (migrations
``d4f7b1e9c250``: no grant at all on ``users.is_active``; every one
of ``auth_tokens``, ``user_sessions`` and ``organization_invitations``
grants ``INSERT`` on ``expires_at`` but neither ``INSERT`` nor
``UPDATE`` on ``created_at``, and each table's own
``expiry_after_creation`` CHECK ties the two together, so no
combination of values the runtime role may write can ever produce a
row that is already expired). A test proving the *application*
correctly handles that state must construct it another way, without
widening what the application itself is allowed to do.

This module is that other way. Each helper is a context manager
that:

1. Opens a short-lived engine authenticated as ``payflow_migrator``
   -- never ``payflow_runtime``, never entering ``app.main.app``'s
   dependency overrides, never written to any application
   configuration object.
2. Creates exactly the row(s) the caller asked for, in one committed
   transaction, self-contained: its own dedicated user (and
   organization, where one is needed) rather than a file's shared
   fixture. A test using this module touches nothing of that shared
   fixture, and that shared fixture's other, already-passing tests
   are never affected by it.
3. Yields identifying values (never a raw secret the caller did not
   itself ask to receive).
4. Deletes exactly those rows in ``finally``, through the same
   migrator engine, in foreign-key-safe order -- so cleanup still
   runs when the caller's test body raises.

The actual behaviour under test is always exercised afterward
through the application's real, least-privilege ``payflow_runtime``
identity (the existing ``app.core.database.engine``, or a
``TestClient`` request) -- this module only ever constructs the
*precondition*, never calls a service function or asserts on
application behaviour itself.

Deliberately not ``SET ROLE`` / ``SET LOCAL ROLE``. A second,
independent engine makes "which identity is this connection" an
unambiguous property of the connection object for its entire
lifetime, never a mutable property of a connection that could be
returned to a pool, or reused by later code, still elevated. See
``docs/security/PHASE_7G_31_IMPLEMENTATION_REPORT.md``, section D,
for the full comparison against that and the other approaches
considered.

``tests/test_privileged_fixtures_safety.py`` is the proof that this
design holds: that the setup identity really is ``payflow_migrator``
and the application identity really is ``payflow_runtime`` and
never the other way around, that a failed setup leaves no partial
row, that a failed test still triggers cleanup, that an uncommitted
row stays invisible to a second connection while a committed one
does not, and that nothing here can target an unapproved database.
"""

from __future__ import annotations

import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.pool import NullPool

from app.core.security import generate_secure_token, hash_secure_token
from tests import _lab_target as lab


SCHEMA = "payflow"

# A password hash no real login can ever match -- these rows exist
# only to be read back by raw id/digest, never to authenticate.
UNUSABLE_PASSWORD_HASH = "privileged-fixture-unusable-hash"


def migrator_engine() -> Engine:
    """A disposable engine authenticated as ``payflow_migrator``.

    ``tests._lab_target.role_url`` is the same attested-lab check
    every other PostgreSQL test in this suite already depends on:
    it refuses to return a URL at all unless
    ``PAYFLOW_TEST_DB_APPROVED_TARGET`` names a declared, attested
    target and the configured ``MIGRATION_DATABASE_URL`` matches it
    exactly (host, port, role). There is no path through this
    function that can reach an undeclared database, a production
    database, or a database on the protected port.

    ``NullPool``: no connection this engine ever opens is returned
    to a pool and handed to later, unrelated code -- it is closed
    outright once its transaction ends.
    """

    return create_engine(
        lab.role_url(lab.MIGRATOR_ROLE),
        poolclass=NullPool,
        connect_args={"connect_timeout": 10},
    )


def _delete_audit_events(connection, *, organization_id=None, actor_user_id=None):
    if organization_id is not None:
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.audit_events "
                "WHERE organization_id = :organization_id"
            ),
            {"organization_id": organization_id},
        )

    if actor_user_id is not None:
        connection.execute(
            text(
                f"DELETE FROM {SCHEMA}.audit_events "
                "WHERE actor_user_id = :actor_user_id"
            ),
            {"actor_user_id": actor_user_id},
        )


def clear_source_throttle_since(scope, since):
    """Deletes committed rate-limit counter rows a swapped,
    really-committing ``get_db`` override necessarily wrote, from
    ``since`` onward.

    Not a privileged-fixture setup helper: it exists for a
    different reason. Some service functions (for example
    ``enforce_verify_email_source_limit``) commit a
    ``source_throttle_attempts`` row on their own, independent of
    the caller's transaction. A test that swaps ``get_db`` to a
    session bound directly to the application engine -- the
    pattern used to release a row lock a fixture's own cleanup
    would otherwise block on -- makes that commit real and
    permanent rather than rolled back with the rest of the test's
    sandbox connection, which would otherwise count toward a sibling
    test's own rate-limit assertions in the same file.

    ``source_throttle_attempts`` is append-only to
    ``payflow_runtime`` by design (see the model's own docstring:
    "Retention belongs to the migrator identity"), so this is the
    documented, intended way to prune it. Scoped to one surface and
    one time window so only rows the caller's own swapped-override
    call could have written are ever touched -- never a sibling
    test's own, unrelated attempts.
    """

    engine = migrator_engine()

    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.source_throttle_attempts "
                    "WHERE scope = :scope AND occurred_at >= :since"
                ),
                {"scope": scope, "since": since},
            )
    finally:
        engine.dispose()


def delete_real_user(user_id) -> None:
    """Deletes a committed, non-fixture-owned ``User`` row and
    everything FK-RESTRICTed to it, through ``payflow_migrator``.

    Not a setup fixture, and not a cleanup for anything this
    module itself created: for a caller that swapped ``get_db`` to
    a real, separately-committing session for reasons of its own
    (for example, so an independently-committing rate limiter's
    write becomes visible and cleanable at all -- see
    :func:`clear_source_throttle_since`) and so created a real,
    durable ``User`` row through the application's own path, not
    through this module. ``payflow_runtime`` holds no ``DELETE``
    at all on ``users`` or ``auth_tokens``, so only the migrator
    identity can remove it.
    """

    engine = migrator_engine()

    try:
        with engine.begin() as connection:
            _delete_owned_tokens_and_sessions(
                connection, user_id=user_id
            )
            _delete_audit_events(connection, actor_user_id=user_id)
            connection.execute(
                text(f"DELETE FROM {SCHEMA}.users WHERE id = :id"),
                {"id": user_id},
            )
    finally:
        engine.dispose()


@contextmanager
def inactive_user(
    *,
    email: str | None = None,
    display_name: str = "Inactive Test User",
    password_hash: str | None = None,
):
    """A committed ``User`` row with ``is_active = false``.

    CAUSE B. ``payflow_runtime`` holds neither ``INSERT`` nor
    ``UPDATE`` on ``users.is_active`` (migration ``d4f7b1e9c250``),
    so no path through the application's own role can ever produce
    this row. Self-contained: its own dedicated user, referenced by
    nothing else, deleted on exit regardless of how the caller's
    test body ends.

    ``password_hash`` defaults to a value no real login can match.
    A caller exercising the login endpoint itself (where the test
    needs a *real*, verifiable hash so the only thing under test is
    the inactive check, not an incidental hash-format mismatch)
    passes its own, generated the same way the rest of that file
    generates one -- never logged or written anywhere but this one
    row.

    ``auth_tokens`` and ``user_sessions`` both hold
    ``ondelete="RESTRICT"`` on ``user_id``, so cleanup here also
    removes any such rows a caller created against this user through
    its own, real, committing application call -- not only ones this
    module itself wrote (the same reasoning as
    :func:`deactivatable_user`).

    Yields ``{"user_id": ..., "email": ...}``.
    """

    engine = migrator_engine()
    user_id = uuid.uuid4()
    address = email or f"inactive-{user_id.hex}@example.com"

    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.users "
                    "(id, email, password_hash, display_name, "
                    "is_active, email_verified_at) "
                    "VALUES (:id, :email, :password_hash, "
                    ":display_name, false, now())"
                ),
                {
                    "id": user_id,
                    "email": address,
                    "password_hash": (
                        password_hash or UNUSABLE_PASSWORD_HASH
                    ),
                    "display_name": display_name,
                },
            )

        yield {"user_id": user_id, "email": address}

    finally:
        with engine.begin() as connection:
            _delete_owned_tokens_and_sessions(
                connection, user_id=user_id
            )
            _delete_audit_events(connection, actor_user_id=user_id)
            connection.execute(
                text(f"DELETE FROM {SCHEMA}.users WHERE id = :id"),
                {"id": user_id},
            )

        engine.dispose()


def _delete_owned_tokens_and_sessions(connection, *, user_id):
    connection.execute(
        text(
            f"DELETE FROM {SCHEMA}.auth_tokens "
            "WHERE user_id = :user_id"
        ),
        {"user_id": user_id},
    )
    connection.execute(
        text(
            f"DELETE FROM {SCHEMA}.user_sessions "
            "WHERE user_id = :user_id"
        ),
        {"user_id": user_id},
    )


@contextmanager
def deactivatable_user(
    *,
    email: str | None = None,
    display_name: str = "Deactivatable Test User",
):
    """A committed, still-active ``User`` row the caller may later
    flip inactive with :func:`deactivate_user`.

    CAUSE B, the two-step case: some application preconditions
    (``issue_email_verification`` is one -- it raises on an
    already-inactive user) require the user to still be active at
    the moment they run, and only inactive once the real behaviour
    under test runs afterward. :func:`inactive_user` cannot serve
    this case since it is inactive from creation.

    Created unverified on purpose: the same precondition
    (``issue_email_verification`` also raises
    ``"Email already verified"`` for a user who already is one) --
    the whole point of this fixture is to let the caller issue a
    verification token for this user before deactivating it, which
    is only possible while the user is still unverified.

    ``auth_tokens`` and ``user_sessions`` both hold
    ``ondelete="RESTRICT"`` on ``user_id``, so cleanup here also
    removes any such rows the caller created against this user
    through its own, real, committing application call -- not only
    ones this module itself wrote.

    Yields ``{"user_id": ..., "email": ...}``.
    """

    engine = migrator_engine()
    user_id = None
    address = email or (
        f"deactivatable-{uuid.uuid4().hex}@example.com"
    )

    try:
        with engine.begin() as connection:
            user_id = _insert_active_user(
                connection,
                email=address,
                display_name=display_name,
                verified=False,
            )

        yield {"user_id": user_id, "email": address}

    finally:
        with engine.begin() as connection:
            if user_id is not None:
                _delete_owned_tokens_and_sessions(
                    connection, user_id=user_id
                )
                _delete_audit_events(
                    connection, actor_user_id=user_id
                )
                connection.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.users "
                        "WHERE id = :id"
                    ),
                    {"id": user_id},
                )

        engine.dispose()


def deactivate_user(user_id) -> None:
    """Commits ``users.is_active = false`` for an already-committed
    row, through ``payflow_migrator``.

    The counterpart to :func:`deactivatable_user`: a plain
    function, not a context manager, because it performs one state
    transition mid-test rather than owning a row's whole lifecycle.
    Uses its own short-lived engine so the transition is a single,
    immediately-committed statement -- never left open on a
    connection the caller's own, possibly long-lived, transaction
    could block against.
    """

    engine = migrator_engine()

    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    f"UPDATE {SCHEMA}.users SET is_active = false "
                    "WHERE id = :id"
                ),
                {"id": user_id},
            )
    finally:
        engine.dispose()


def _insert_active_user(
    connection,
    *,
    email,
    display_name,
    password_hash=None,
    verified=True,
):
    user_id = uuid.uuid4()

    connection.execute(
        text(
            f"INSERT INTO {SCHEMA}.users "
            "(id, email, password_hash, display_name, "
            "email_verified_at) "
            "VALUES (:id, :email, :password_hash, "
            ":display_name, "
            + ("now()" if verified else "NULL")
            + ")"
        ),
        {
            "id": user_id,
            "email": email,
            "password_hash": password_hash or UNUSABLE_PASSWORD_HASH,
            "display_name": display_name,
        },
    )

    return user_id


@contextmanager
def expired_auth_token(
    *,
    purpose: str = "email_verification",
    created_days_ago: int = 10,
    expired_days_ago: int = 1,
):
    """A committed ``AuthToken`` whose ``expires_at`` is already
    past, for its own dedicated, active user.

    CAUSE D. ``payflow_runtime`` can ``INSERT`` ``expires_at`` but
    holds no privilege at all on ``created_at`` (server-default
    only), and ``expiry_after_creation`` requires
    ``expires_at > created_at`` -- so no value the runtime role may
    supply can ever make a freshly created row already expired.
    ``payflow_migrator`` owns the table and is bound by none of
    that.

    Yields ``{"user_id", "token_id", "raw_token"}``. ``raw_token``
    is this fixture's own, generated the same way
    ``app.core.security.generate_secure_token`` generates every
    other such token -- it is returned because the test needs to
    present it to the application; it is never logged or written
    anywhere but this one return value and the row's own digest.

    The dedicated user is created with ``verified=False``
    (``email_verified_at`` left ``NULL``), deliberately: the whole
    point of this fixture is a token whose *consumption* is under
    test, so the user must still be unverified going in, or a test
    asserting the expired token left the user unverified (Phase
    7G.31.1's own fix for exactly that gap -- see
    ``test_email_verification.py::test_expired_token_cannot_be_used``
    and ``test_verify_email_api.py::test_expired_token_is_rejected``)
    could never observe anything else.
    """

    engine = migrator_engine()
    user_id = None
    token_id = uuid.uuid4()
    raw_token = generate_secure_token()
    created_at = datetime.now(timezone.utc) - timedelta(
        days=created_days_ago
    )
    expires_at = datetime.now(timezone.utc) - timedelta(
        days=expired_days_ago
    )

    try:
        with engine.begin() as connection:
            user_id = _insert_active_user(
                connection,
                email=f"expired-token-{token_id.hex}@example.com",
                display_name="Expired Token Test User",
                verified=False,
            )

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.auth_tokens "
                    "(id, user_id, purpose, token_hash, "
                    "created_at, expires_at, consumed_at) "
                    "VALUES (:id, :user_id, :purpose, "
                    ":token_hash, :created_at, :expires_at, "
                    "NULL)"
                ),
                {
                    "id": token_id,
                    "user_id": user_id,
                    "purpose": purpose,
                    "token_hash": hash_secure_token(raw_token),
                    "created_at": created_at,
                    "expires_at": expires_at,
                },
            )

        yield {
            "user_id": user_id,
            "token_id": token_id,
            "raw_token": raw_token,
        }

    finally:
        with engine.begin() as connection:
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.auth_tokens "
                    "WHERE id = :id"
                ),
                {"id": token_id},
            )

            if user_id is not None:
                _delete_audit_events(connection, actor_user_id=user_id)
                connection.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.users "
                        "WHERE id = :id"
                    ),
                    {"id": user_id},
                )

        engine.dispose()


@contextmanager
def expired_user_session(
    *,
    created_days_ago: int = 10,
    expired_days_ago: int = 1,
):
    """A committed ``UserSession`` whose ``expires_at`` is already
    past, for its own dedicated, active user. CAUSE D, the same
    reasoning as :func:`expired_auth_token`.

    Yields ``{"user_id", "session_id", "raw_token"}``.

    The dedicated user is created with ``verified=True``,
    deliberately and explicitly: session validity
    (``app/api/dependencies.py``'s current-user check, exercised by
    every caller of this fixture through ``/api/v1/auth/me``) never
    reads ``email_verified_at`` at all, so this value does not
    affect the behaviour any test here exercises -- made explicit
    rather than left to ``_insert_active_user``'s own default, per
    the Phase 7G.31.1 audit of every call site in this module.
    """

    engine = migrator_engine()
    user_id = None
    session_id = uuid.uuid4()
    raw_token = generate_secure_token()
    created_at = datetime.now(timezone.utc) - timedelta(
        days=created_days_ago
    )
    expires_at = datetime.now(timezone.utc) - timedelta(
        days=expired_days_ago
    )

    try:
        with engine.begin() as connection:
            user_id = _insert_active_user(
                connection,
                email=f"expired-session-{session_id.hex}@example.com",
                display_name="Expired Session Test User",
                verified=True,
            )

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.user_sessions "
                    "(id, user_id, token_hash, created_at, "
                    "expires_at, revoked_at) "
                    "VALUES (:id, :user_id, :token_hash, "
                    ":created_at, :expires_at, NULL)"
                ),
                {
                    "id": session_id,
                    "user_id": user_id,
                    "token_hash": hash_secure_token(raw_token),
                    "created_at": created_at,
                    "expires_at": expires_at,
                },
            )

        yield {
            "user_id": user_id,
            "session_id": session_id,
            "raw_token": raw_token,
        }

    finally:
        with engine.begin() as connection:
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.user_sessions "
                    "WHERE id = :id"
                ),
                {"id": session_id},
            )

            if user_id is not None:
                _delete_audit_events(connection, actor_user_id=user_id)
                connection.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.users "
                        "WHERE id = :id"
                    ),
                    {"id": user_id},
                )

        engine.dispose()


@contextmanager
def expired_invitation(
    *,
    email: str,
    role: str = "viewer",
    organization_name: str = "Expired Invitation Test Co",
    created_days_ago: int = 10,
    expired_days_ago: int = 1,
    owner_password_hash: str | None = None,
):
    """A committed ``OrganizationInvitation`` whose ``expires_at``
    is already past, with its own dedicated organization and owner.
    CAUSE D, the same reasoning as :func:`expired_auth_token`.

    Self-contained on purpose: a caller that then wants to call
    ``issue_organization_invitation`` again for the same
    organization and email (to prove a reissue succeeds once the
    first invitation has expired) does so through the application's
    normal ``payflow_runtime`` path, using the ``organization_id``
    and ``invited_by_user_id`` this yields -- never through this
    module a second time, and never against a file's other, shared
    fixture.

    ``owner_password_hash`` defaults to a value no real login can
    match. A caller exercising the real login endpoint for this
    owner (an HTTP-adapter test reissuing through the actual route,
    not only the service function) passes its own, real hash.

    Yields ``{"organization_id", "owner_id" (alias
    "invited_by_user_id"), "owner_email", "invitation_id",
    "raw_token", "email"}``.
    """

    engine = migrator_engine()
    organization_id = uuid.uuid4()
    owner_id = None
    invitation_id = uuid.uuid4()
    raw_token = generate_secure_token()
    created_at = datetime.now(timezone.utc) - timedelta(
        days=created_days_ago
    )
    expires_at = datetime.now(timezone.utc) - timedelta(
        days=expired_days_ago
    )

    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.organizations "
                    "(id, name, slug) "
                    "VALUES (:id, :name, :slug)"
                ),
                {
                    "id": organization_id,
                    "name": organization_name,
                    "slug": f"expired-inv-{organization_id.hex[:16]}",
                },
            )

            owner_email = (
                f"expired-inv-owner-{organization_id.hex}"
                "@example.com"
            )

            # verified=True, deliberately and required: a caller
            # reissuing through the real application path
            # (issue_organization_invitation) requires the actor's
            # own User row to satisfy
            # ``email_verified_at.is_not(None)``
            # (app/services/invitation_issuance.py) or the reissue
            # itself raises PermissionDenied, regardless of the
            # expired-invitation precondition under test -- made
            # explicit per the Phase 7G.31.1 audit of every call
            # site in this module.
            owner_id = _insert_active_user(
                connection,
                email=owner_email,
                display_name="Expired Invitation Test Owner",
                password_hash=owner_password_hash,
                verified=True,
            )

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.organization_memberships "
                    "(id, organization_id, user_id, role, status) "
                    "VALUES (:id, :organization_id, :user_id, "
                    "'owner', 'active')"
                ),
                {
                    "id": uuid.uuid4(),
                    "organization_id": organization_id,
                    "user_id": owner_id,
                },
            )

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.organization_invitations "
                    "(id, organization_id, invited_by_user_id, "
                    "email, role, token_hash, created_at, "
                    "expires_at, accepted_at, accepted_user_id, "
                    "revoked_at) "
                    "VALUES (:id, :organization_id, :owner_id, "
                    ":email, :role, :token_hash, :created_at, "
                    ":expires_at, NULL, NULL, NULL)"
                ),
                {
                    "id": invitation_id,
                    "organization_id": organization_id,
                    "owner_id": owner_id,
                    "email": email.lower(),
                    "role": role,
                    "token_hash": hash_secure_token(raw_token),
                    "created_at": created_at,
                    "expires_at": expires_at,
                },
            )

        yield {
            "organization_id": organization_id,
            "owner_id": owner_id,
            "invited_by_user_id": owner_id,
            "owner_email": owner_email,
            "invitation_id": invitation_id,
            "raw_token": raw_token,
            "email": email.lower(),
        }

    finally:
        with engine.begin() as connection:
            # Foreign-key-safe order: a real application call made
            # during the test (e.g. reissuing) may have committed
            # its own audit event and/or a second invitation row
            # against this same organization_id; both must go
            # before the organization itself.
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.organization_invitations "
                    "WHERE organization_id = :organization_id"
                ),
                {"organization_id": organization_id},
            )

            # A real caller call made during the test (e.g. logging
            # in as the owner, or reissuing) may have committed a
            # UserSession and/or an audit event with actor_user_id
            # = owner_id, not only organization_id = organization_id
            # -- both are covered here, before the owner row itself.
            if owner_id is not None:
                _delete_owned_tokens_and_sessions(
                    connection, user_id=owner_id
                )

            _delete_audit_events(
                connection,
                organization_id=organization_id,
                actor_user_id=owner_id,
            )

            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.organization_memberships "
                    "WHERE organization_id = :organization_id"
                ),
                {"organization_id": organization_id},
            )

            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.organizations "
                    "WHERE id = :id"
                ),
                {"id": organization_id},
            )

            if owner_id is not None:
                connection.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.users "
                        "WHERE id = :id"
                    ),
                    {"id": owner_id},
                )

        engine.dispose()


@contextmanager
def organization_with_inactive_owner(
    *,
    role: str = "owner",
    organization_name: str = "Inactive Owner Test Co",
):
    """A committed ``Organization`` with one ``OrganizationMembership``
    whose ``User`` has ``is_active = false`` -- its own dedicated
    organization and user, both self-contained.

    CAUSE B, the actor-side case: a test proving the application
    refuses to act on behalf of an inactive member needs that
    membership to already exist, not merely the user. Building it
    end to end through ``payflow_migrator`` -- rather than inserting
    only the membership against a shared fixture's own organization
    -- keeps this helper's row entirely outside any other fixture's
    uncommitted transaction, so nothing it creates can ever be locked
    by, or lock, a row belonging to that other fixture.

    Yields ``{"organization_id", "user_id", "email"}``.
    """

    engine = migrator_engine()
    organization_id = uuid.uuid4()
    user_id = None

    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.organizations "
                    "(id, name, slug) "
                    "VALUES (:id, :name, :slug)"
                ),
                {
                    "id": organization_id,
                    "name": organization_name,
                    "slug": (
                        f"inactive-owner-{organization_id.hex[:16]}"
                    ),
                },
            )

            user_id = uuid.uuid4()
            address = (
                f"inactive-owner-{organization_id.hex}"
                "@example.com"
            )

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.users "
                    "(id, email, password_hash, display_name, "
                    "is_active, email_verified_at) "
                    "VALUES (:id, :email, :password_hash, "
                    ":display_name, false, now())"
                ),
                {
                    "id": user_id,
                    "email": address,
                    "password_hash": UNUSABLE_PASSWORD_HASH,
                    "display_name": "Inactive Owner Test User",
                },
            )

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.organization_memberships "
                    "(id, organization_id, user_id, role, status) "
                    "VALUES (:id, :organization_id, :user_id, "
                    ":role, 'active')"
                ),
                {
                    "id": uuid.uuid4(),
                    "organization_id": organization_id,
                    "user_id": user_id,
                    "role": role,
                },
            )

        yield {
            "organization_id": organization_id,
            "user_id": user_id,
            "email": address,
        }

    finally:
        with engine.begin() as connection:
            if user_id is not None:
                _delete_owned_tokens_and_sessions(
                    connection, user_id=user_id
                )
                _delete_audit_events(
                    connection,
                    organization_id=organization_id,
                    actor_user_id=user_id,
                )

            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.organization_memberships "
                    "WHERE organization_id = :organization_id"
                ),
                {"organization_id": organization_id},
            )

            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.organizations "
                    "WHERE id = :id"
                ),
                {"id": organization_id},
            )

            if user_id is not None:
                connection.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.users "
                        "WHERE id = :id"
                    ),
                    {"id": user_id},
                )

        engine.dispose()
