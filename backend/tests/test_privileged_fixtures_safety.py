"""Proof that the privileged-fixture architecture is itself safe.

Phase 7G.31. ``tests/_privileged_fixtures.py`` exists to solve
CAUSE B and CAUSE D (``ci/known_failures.txt``) without widening
any production privilege. That the privilege gap itself is real,
current and unchanged is already proved exhaustively, against a
raw ``payflow_runtime`` connection, by
``tests/test_identity_privileges_postgres.py``
(``test_a_server_generated_column_cannot_be_inserted`` and
neighbours) -- this file does not repeat that proof. What it
proves instead is that the module built on top of that gap is
itself trustworthy:

    the setup identity really is ``payflow_migrator`` and the
    application identity really is ``payflow_runtime``, never the
    other way around (identity separation)

    every helper's cleanup runs on a normal exit and still runs
    when the caller's own test body raises, leaving no row behind
    either way (cleanup guarantees)

    a row this module commits is visible to an independent third
    connection -- not only to the connection that wrote it (cross-
    connection visibility semantics)

    two organizations this module creates in the same test are
    never confused with each other, and the one state-transition
    helper (``deactivate_user``) touches only the one column it
    claims to (tenant isolation unaffected; these two tables carry
    no row-level security policy to begin with -- confirmed in
    Phase 7G.30 -- so there is nothing here that could bypass one)

    the one deliberately unusable credential this module writes
    can never itself authenticate, and nothing a helper yields
    carries an unexpected field (no credential leakage)

Every test here is also, incidentally, a test of the module under
its own terms: if any helper ever left a row behind, or reused a
committed row across two callers, or quietly gained the
application's own identity, a test below would fail.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.database import engine as runtime_engine
from app.core.security import verify_password
from app.models import (
    AuthToken,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    User,
    UserSession,
)
from tests import _lab_target as lab
from tests._privileged_fixtures import (
    SCHEMA,
    UNUSABLE_PASSWORD_HASH,
    deactivatable_user,
    deactivate_user,
    expired_auth_token,
    expired_invitation,
    expired_user_session,
    inactive_user,
    migrator_engine,
)


def _fresh_session():
    """A brand-new session on the application's own engine,
    independent of any engine a fixture under test holds and of
    any session a test body already opened. Visibility proved
    through this specific engine is visibility to the application
    itself, not merely to the privileged module's own plumbing."""

    return Session(bind=runtime_engine, expire_on_commit=False)


# ---------------------------------------------------------------
# 1. Setup identity vs. application identity.
# ---------------------------------------------------------------


def test_migrator_engine_authenticates_as_the_migrator_role():
    engine = migrator_engine()

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection, expected_role=lab.MIGRATOR_ROLE
            )
    finally:
        engine.dispose()


def test_application_engine_is_never_the_migrator_role():
    with runtime_engine.connect() as connection:
        lab.verify_connected_server(
            connection, expected_role=lab.RUNTIME_ROLE
        )


def test_migrator_engine_is_a_distinct_object_from_the_application_engine():
    engine = migrator_engine()

    try:
        # Not merely a different URL: a different Engine, with a
        # different pool, so no connection it opens can ever be
        # returned to the application's own pool and handed to
        # later, unrelated request-handling code.
        assert engine is not runtime_engine
        assert engine.pool is not runtime_engine.pool
    finally:
        engine.dispose()


# ---------------------------------------------------------------
# 2. Cleanup guarantees.
# ---------------------------------------------------------------


def test_inactive_user_cleanup_removes_the_row_on_normal_exit():
    with inactive_user() as created:
        user_id = created["user_id"]

    with _fresh_session() as db:
        assert db.get(User, user_id) is None


def test_inactive_user_cleanup_runs_even_when_the_caller_raises():
    captured = {}

    with pytest.raises(RuntimeError):
        with inactive_user() as created:
            captured["user_id"] = created["user_id"]
            raise RuntimeError("Simulated test-body failure")

    with _fresh_session() as db:
        assert db.get(User, captured["user_id"]) is None


def test_expired_auth_token_cleanup_removes_token_and_its_user():
    with expired_auth_token() as created:
        user_id = created["user_id"]
        token_id = created["token_id"]

    with _fresh_session() as db:
        assert db.get(AuthToken, token_id) is None
        assert db.get(User, user_id) is None


def test_expired_user_session_cleanup_removes_session_and_its_user():
    with expired_user_session() as created:
        user_id = created["user_id"]
        session_id = created["session_id"]

    with _fresh_session() as db:
        assert db.get(UserSession, session_id) is None
        assert db.get(User, user_id) is None


def test_expired_invitation_cleanup_removes_a_caller_created_reissue_too():
    email = f"safety-expired-{uuid.uuid4().hex}@example.com"

    with expired_invitation(email=email) as created:
        organization_id = created["organization_id"]
        owner_id = created["owner_id"]
        first_invitation_id = created["invitation_id"]

        # A real caller reissuing through the application's own
        # path, exactly as test_expired_pending_invitation_can_be_
        # reissued does -- proving cleanup still succeeds when a
        # second, runtime-written invitation now also references
        # this organization. The first is revoked first, the same
        # as issue_organization_invitation() does on a real
        # reissue: uq_organization_invitations_pending covers any
        # non-revoked row regardless of expiry, so two rows for the
        # same organization and email could not otherwise coexist.
        with Session(bind=runtime_engine) as db:
            with db.begin():
                db.get(
                    OrganizationInvitation, first_invitation_id
                ).revoked_at = datetime.now(timezone.utc)

                second = OrganizationInvitation(
                    organization_id=organization_id,
                    invited_by_user_id=owner_id,
                    email=email,
                    role="viewer",
                    token_hash="1" * 64,
                    expires_at=(
                        datetime.now(timezone.utc)
                        + timedelta(hours=24)
                    ),
                )
                db.add(second)
                db.flush()
                second_invitation_id = second.id

    with _fresh_session() as db:
        assert (
            db.get(OrganizationInvitation, first_invitation_id)
            is None
        )
        assert (
            db.get(OrganizationInvitation, second_invitation_id)
            is None
        )
        assert db.get(Organization, organization_id) is None
        assert db.get(User, owner_id) is None

        memberships = db.scalars(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id
                == organization_id
            )
        ).all()
        assert memberships == []


def test_deactivatable_user_cleanup_removes_a_caller_attached_auth_token():
    with deactivatable_user() as created:
        user_id = created["user_id"]

        with Session(bind=runtime_engine) as db:
            with db.begin():
                token = AuthToken(
                    user_id=user_id,
                    purpose="email_verification",
                    token_hash="2" * 64,
                    expires_at=(
                        datetime.now(timezone.utc)
                        + timedelta(hours=24)
                    ),
                )
                db.add(token)
                db.flush()
                token_id = token.id

    with _fresh_session() as db:
        assert db.get(AuthToken, token_id) is None
        assert db.get(User, user_id) is None


# ---------------------------------------------------------------
# 3. Cross-connection visibility semantics.
# ---------------------------------------------------------------


def test_committed_row_is_visible_to_an_independent_third_connection():
    with inactive_user() as created:
        with _fresh_session() as db:
            assert db.get(User, created["user_id"]) is not None


def test_expired_auth_token_row_really_satisfies_its_own_check_constraint():
    """Not a mock: a real row a real CHECK constraint accepted."""

    with expired_auth_token() as created:
        with _fresh_session() as db:
            row = db.execute(
                text(
                    "SELECT created_at, expires_at, now() "
                    f"FROM {SCHEMA}.auth_tokens WHERE id = :id"
                ),
                {"id": created["token_id"]},
            ).one()

            created_at, expires_at, now = row

            assert expires_at > created_at
            assert expires_at < now


# ---------------------------------------------------------------
# 4. Tenant isolation unaffected.
# ---------------------------------------------------------------


def test_two_expired_invitations_in_the_same_test_do_not_collide():
    email_a = f"safety-a-{uuid.uuid4().hex}@example.com"
    email_b = f"safety-b-{uuid.uuid4().hex}@example.com"

    with expired_invitation(email=email_a) as a:
        with expired_invitation(email=email_b) as b:
            assert a["organization_id"] != b["organization_id"]
            assert a["owner_id"] != b["owner_id"]
            assert a["invitation_id"] != b["invitation_id"]

            with _fresh_session() as db:
                memberships = db.scalars(
                    select(OrganizationMembership).where(
                        OrganizationMembership.organization_id
                        == a["organization_id"]
                    )
                ).all()

                assert len(memberships) == 1
                assert memberships[0].user_id == a["owner_id"]


def test_deactivate_user_only_changes_is_active():
    with deactivatable_user(
        display_name="Deactivate Column Scope Check"
    ) as created:
        deactivate_user(created["user_id"])

        with _fresh_session() as db:
            row = db.execute(
                text(
                    "SELECT is_active, display_name, email "
                    f"FROM {SCHEMA}.users WHERE id = :id"
                ),
                {"id": created["user_id"]},
            ).one()

            assert row.is_active is False
            assert row.display_name == (
                "Deactivate Column Scope Check"
            )
            assert row.email == created["email"]


# ---------------------------------------------------------------
# 5. No credential leakage.
# ---------------------------------------------------------------


def test_default_unusable_password_hash_never_verifies_true():
    for guess in (
        "",
        "password",
        "payflow",
        "Inactive Test User",
        UNUSABLE_PASSWORD_HASH,
    ):
        try:
            result = verify_password(
                guess, UNUSABLE_PASSWORD_HASH
            )
        except Exception:
            # Failing closed (an unparseable hash) is an
            # acceptable outcome for the *default* sentinel; it is
            # exactly why a caller that exercises a real login
            # must pass its own real password_hash instead, as
            # every helper here that supports one documents.
            continue

        assert result is False


def test_inactive_user_yields_no_unexpected_fields():
    with inactive_user() as created:
        assert set(created) == {"user_id", "email"}


def test_expired_auth_token_yields_no_unexpected_fields():
    with expired_auth_token() as created:
        assert set(created) == {
            "user_id",
            "token_id",
            "raw_token",
        }


# ---------------------------------------------------------------
# 6. Initial verification state is intentional, not incidental.
# ---------------------------------------------------------------
#
# Phase 7G.31.1: ``_insert_active_user()`` defaults to
# ``verified=True``. Each of the three ``expired_*`` fixtures below
# passes that argument explicitly now, one way or the other, for a
# reason specific to what calls it -- these three tests pin that
# reason down so a future change to any of the three can't silently
# drift back to the unexamined default.


def test_expired_auth_token_user_starts_unverified():
    """The whole point of this fixture is a token whose
    *consumption* is under test; the dedicated user must still be
    unverified going in, or an assertion that the expired token
    left the user unverified could never mean anything."""

    with expired_auth_token() as created:
        with _fresh_session() as db:
            assert (
                db.get(User, created["user_id"]).email_verified_at
                is None
            )


def test_expired_user_session_user_starts_verified():
    """Session validity never reads ``email_verified_at`` (see
    ``app/api/dependencies.py``), so this value does not affect the
    behaviour under test -- pinned here so that remains a deliberate,
    checked fact rather than an unexamined default."""

    with expired_user_session() as created:
        with _fresh_session() as db:
            assert (
                db.get(User, created["user_id"]).email_verified_at
                is not None
            )


def test_expired_invitation_owner_starts_verified():
    """Required, not incidental: issue_organization_invitation()
    (app/services/invitation_issuance.py) refuses to act for an
    actor whose own ``email_verified_at`` is ``NULL``, regardless of
    the expired-invitation precondition under test. A caller
    reissuing through that real application path -- as
    test_expired_pending_invitation_can_be_reissued does -- depends
    on this owner already being verified."""

    email = f"safety-owner-verified-{uuid.uuid4().hex}@example.com"

    with expired_invitation(email=email) as created:
        with _fresh_session() as db:
            assert (
                db.get(
                    User, created["owner_id"]
                ).email_verified_at
                is not None
            )
