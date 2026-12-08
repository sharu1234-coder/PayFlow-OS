import secrets
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.core.database import engine
from app.core.security import (
    generate_secure_token,
    hash_secure_token,
)
from app.main import app
from app.models import (
    AuthToken,
    Organization,
    OrganizationMembership,
    User,
)
from app.services.email_verification import (
    issue_email_verification,
)
from tests._privileged_fixtures import (
    clear_source_throttle_since,
    deactivate_user,
    deactivatable_user,
    expired_auth_token,
)


@pytest.fixture
def verification_client():
    with engine.connect() as connection:
        outer = connection.begin()

        def override_db():
            with Session(
                bind=connection,
                expire_on_commit=False,
                join_transaction_mode="create_savepoint",
            ) as session:
                yield session

        app.dependency_overrides[get_db] = override_db

        try:
            with TestClient(app) as client:
                yield client, connection
        finally:
            app.dependency_overrides.pop(get_db, None)

            if outer.is_active:
                outer.rollback()


def session_for(connection):
    return Session(
        bind=connection,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )


def seed_identity(connection):
    with session_for(connection) as db:
        with db.begin():
            user = User(
                email=f"verify-api-{uuid.uuid4().hex}@example.com",
                password_hash="test-only-placeholder",
                display_name="Verification API Test",
            )
            db.add(user)
            db.flush()

            organization = Organization(
                name="Verification API Company",
                slug=f"verify-api-{secrets.token_hex(10)}",
            )
            db.add(organization)
            db.flush()

            db.add(
                OrganizationMembership(
                    organization_id=organization.id,
                    user_id=user.id,
                    role="owner",
                    status="invited",
                )
            )

            token = issue_email_verification(db, user.id)

        return user.id, organization.id, token


def verify(client, token):
    return client.post(
        "/api/v1/auth/verify-email",
        json={"token": token},
    )


def test_successful_email_verification(verification_client):
    client, connection = verification_client
    user_id, organization_id, token = seed_identity(connection)

    response = verify(client, token)

    assert response.status_code == 200, response.text
    assert response.json() == {"status": "verified"}
    assert token not in response.text

    with session_for(connection) as db:
        user = db.get(User, user_id)
        assert user.email_verified_at is not None

        membership = db.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.user_id == user_id,
            )
        )
        assert membership.status == "active"

        record = db.scalar(
            select(AuthToken).where(
                AuthToken.token_hash == hash_secure_token(token)
            )
        )
        assert record.consumed_at is not None


def test_replayed_token_is_rejected(verification_client):
    client, connection = verification_client
    user_id, _, token = seed_identity(connection)

    assert verify(client, token).status_code == 200

    replay = verify(client, token)

    assert replay.status_code == 400
    assert replay.json()["detail"] == (
        "Invalid or expired verification token"
    )

    count = connection.execute(
        text("""
            SELECT count(*)
            FROM payflow.audit_events
            WHERE actor_user_id = :user_id
            AND action = 'identity.email_verified'
        """),
        {"user_id": user_id},
    ).scalar_one()

    assert count == 1


def test_expired_token_is_rejected(verification_client):
    # CAUSE D (ci/known_failures.txt), Phase 7G.31: payflow_runtime
    # holds no privilege at all on auth_tokens.created_at, and
    # expiry_after_creation requires expires_at > created_at, so no
    # backdate through the application's own role -- as this test
    # previously attempted -- can ever produce an already-expired
    # row. The privileged fixture creates one directly, with its
    # own dedicated user; verify() still exercises the real
    # endpoint.
    #
    # consume_email_verification() takes `SELECT ... FOR UPDATE`
    # on both the token and its user. This fixture's own
    # connection never commits (by design -- every other test
    # here relies on it for zero-residue isolation), so a lock
    # taken through it would outlive this one request and block
    # the privileged fixture's own cleanup, on a different
    # connection, the moment this ``with`` block exits. The
    # override is swapped to a real, separately-committing session
    # for this one request only, and restored immediately after,
    # so every other test in this file is unaffected.
    client, connection = verification_client
    original_override = app.dependency_overrides[get_db]

    def commit_per_request_db():
        # Not wrapped in its own `with db.begin():` here: the
        # endpoint itself opens the transaction it needs
        # (app/api/auth.py calls `with db.begin():` directly), the
        # same as every other override in this file. Pre-opening
        # one here conflicts with that and raises
        # ``InvalidRequestError`` the moment the endpoint tries to
        # begin its own.
        with Session(bind=engine) as db:
            yield db

    # enforce_verify_email_source_limit() commits its own counter
    # row to source_throttle_attempts regardless of the caller's
    # transaction. Through the swapped, really-committing override
    # above, that row is real and permanent rather than rolled back
    # with the rest of this test -- it would otherwise count toward
    # test_verification_source_limit_blocks_token_spraying's own
    # ceiling, later in this same file. Scrubbed by its own scope
    # and a time window bounding just this one call.
    throttle_window_start = datetime.now(timezone.utc)

    with expired_auth_token() as expired:
        app.dependency_overrides[get_db] = commit_per_request_db

        try:
            response = verify(client, expired["raw_token"])
        finally:
            app.dependency_overrides[get_db] = original_override
            clear_source_throttle_since(
                "verify_email_source", throttle_window_start
            )

        assert response.status_code == 400

        with session_for(connection) as db:
            assert (
                db.get(User, expired["user_id"]).email_verified_at
                is None
            )


def test_unknown_token_is_rejected(verification_client):
    client, _ = verification_client

    response = verify(client, generate_secure_token())

    assert response.status_code == 400


def test_password_reset_token_cannot_verify_email(
    verification_client,
):
    client, connection = verification_client
    user_id, _, _ = seed_identity(connection)

    reset_token = generate_secure_token()

    with session_for(connection) as db:
        with db.begin():
            db.add(
                AuthToken(
                    user_id=user_id,
                    purpose="password_reset",
                    token_hash=hash_secure_token(reset_token),
                    expires_at=(
                        datetime.now(timezone.utc)
                        + timedelta(minutes=30)
                    ),
                )
            )

    response = verify(client, reset_token)

    assert response.status_code == 400

    with session_for(connection) as db:
        assert db.get(User, user_id).email_verified_at is None


def test_inactive_user_cannot_verify(verification_client):
    # CAUSE B (ci/known_failures.txt), Phase 7G.31: payflow_runtime
    # holds no privilege at all on users.is_active, so the flip
    # this test previously made through its own runtime session can
    # never succeed. issue_email_verification() itself also refuses
    # to issue a token for an already-inactive user (it raises on
    # exactly that check), so the user must still be active at
    # issuance and only become inactive afterward -- the two-step
    # privileged fixture pair exists for this ordering. The token
    # is issued through a short, separately-committing session so
    # its own SELECT ... FOR UPDATE lock is released before
    # deactivate_user() runs on a different connection.
    # consume_email_verification() takes `SELECT ... FOR UPDATE`
    # on both the token and its user. verification_client's own
    # connection never commits (every other test here relies on
    # that for zero-residue isolation), so a lock taken through it
    # would outlive this one request and block deactivatable_
    # user()'s own cleanup, on a different connection, the moment
    # this ``with`` block exits. The override is swapped to a
    # real, separately-committing session for this one request
    # only, and restored immediately after.
    client, _ = verification_client
    original_override = app.dependency_overrides[get_db]

    def commit_per_request_db():
        # Not wrapped in its own `with db.begin():` here: the
        # endpoint itself opens the transaction it needs
        # (app/api/auth.py calls `with db.begin():` directly), the
        # same as every other override in this file. Pre-opening
        # one here conflicts with that and raises
        # ``InvalidRequestError`` the moment the endpoint tries to
        # begin its own.
        with Session(bind=engine) as db:
            yield db

    with deactivatable_user() as actor:
        with Session(engine) as db:
            with db.begin():
                token = issue_email_verification(
                    db, actor["user_id"]
                )

        deactivate_user(actor["user_id"])

        # enforce_verify_email_source_limit() commits its own
        # counter row regardless of the caller's transaction; see
        # test_expired_token_is_rejected for why that must be
        # scrubbed rather than left to outlive this test.
        throttle_window_start = datetime.now(timezone.utc)

        app.dependency_overrides[get_db] = commit_per_request_db

        try:
            response = verify(client, token)
        finally:
            app.dependency_overrides[get_db] = original_override
            clear_source_throttle_since(
                "verify_email_source", throttle_window_start
            )

        assert response.status_code == 400


def test_missing_token_is_rejected(verification_client):
    client, _ = verification_client

    response = client.post(
        "/api/v1/auth/verify-email",
        json={},
    )

    assert response.status_code == 422


def test_verification_source_limit_blocks_token_spraying(
    verification_client,
):
    """Phase 7G.21. Twenty submissions from one address, then stop.

    Each token below is unknown and would answer 400 on its own
    (``test_unknown_token_is_rejected``); the point here is the
    twenty-first, which the source tier refuses before the token
    is even looked up. The real configured ceiling, not a test
    double.
    """

    client, _ = verification_client

    for _ in range(20):
        response = verify(client, generate_secure_token())

        assert response.status_code == 400

    throttled = verify(client, generate_secure_token())

    assert throttled.status_code == 429
    assert "Retry-After" in throttled.headers


def test_verification_disabled_outside_development(
    verification_client,
    monkeypatch,
):
    client, _, = verification_client

    monkeypatch.setattr(
        "app.api.auth.get_settings",
        lambda: SimpleNamespace(app_env="production"),
    )

    response = verify(client, generate_secure_token())

    assert response.status_code == 503
