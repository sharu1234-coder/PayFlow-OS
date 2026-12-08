"""The HTML screens in front of /api/v1/auth.

Phase 7G.26. These tests do not re-prove the account-creation,
authentication or verification logic -- test_merchant_registration.py,
test_merchant_login.py, test_verify_email_api.py and
test_verification_resend.py already do that, against the exact
service functions these routes call. What is tested here is the
new adapter: that a browser posting a form reaches the same
outcome a JSON client already gets, that the page shown matches
that outcome, and that the one new piece of behaviour -- a
same-origin-only ``next`` redirect -- is enforced.
"""

import logging
import secrets
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.core.database import engine
from app.core.security import generate_secure_token, hash_password
from app.main import app
from app.models import Organization, OrganizationMembership, User
from app.services.email_delivery import get_verification_sender
from app.services.email_verification import issue_email_verification


TEST_PASSWORD = "Local-Auth-Page-Test-2026!"


class FakeSender:
    def __init__(self):
        self.sent = []

    def send_verification(self, recipient, token):
        self.sent.append((recipient, token))


@pytest.fixture
def sandbox():
    sender = FakeSender()

    with engine.connect() as connection:
        outer = connection.begin()

        def override_db():
            with Session(
                bind=connection,
                expire_on_commit=False,
                join_transaction_mode="create_savepoint",
            ) as db:
                yield db

        app.dependency_overrides[get_db] = override_db
        app.dependency_overrides[get_verification_sender] = (
            lambda: sender
        )

        try:
            with TestClient(app) as client:
                yield client, connection, sender
        finally:
            app.dependency_overrides.pop(get_db, None)
            app.dependency_overrides.pop(
                get_verification_sender, None
            )

            if outer.is_active:
                outer.rollback()


def session_for(connection):
    return Session(
        bind=connection,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )


def create_verified_user(connection, password=TEST_PASSWORD):
    email = f"auth-page-{uuid.uuid4().hex}@example.com"

    with session_for(connection) as db:
        with db.begin():
            user = User(
                email=email,
                password_hash=hash_password(password),
                display_name="Auth Page Test Merchant",
                email_verified_at=datetime.now(timezone.utc),
            )
            db.add(user)
            db.flush()
            user_id = user.id

    return user_id, email


def registration_form():
    return {
        "business_name": "Auth Page Test Co",
        "display_name": "Auth Page Tester",
        "email": f"auth-page-{uuid.uuid4().hex}@example.com",
        "password": TEST_PASSWORD,
    }


# ---------------------------------------------------------------
# Login.
# ---------------------------------------------------------------


def test_login_form_renders(sandbox):
    client, _, _ = sandbox

    response = client.get("/login")

    assert response.status_code == 200
    assert 'name="email"' in response.text
    assert 'name="password"' in response.text
    assert "Sandbox" in response.text


def test_successful_login_redirects_and_sets_cookie(sandbox):
    client, connection, _ = sandbox
    _, email = create_verified_user(connection)

    response = client.post(
        "/login",
        data={"email": email, "password": TEST_PASSWORD},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/dashboard"

    raw_token = response.cookies.get("payflow_session")
    assert raw_token is not None
    assert len(raw_token) >= 32

    cookie_header = response.headers["set-cookie"].lower()
    assert "httponly" in cookie_header
    assert "samesite=lax" in cookie_header


def test_successful_login_honours_a_safe_next_path(sandbox):
    client, connection, _ = sandbox
    _, email = create_verified_user(connection)

    response = client.post(
        "/login",
        data={
            "email": email,
            "password": TEST_PASSWORD,
            "next": "/dashboard/organization/payments",
        },
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert (
        response.headers["location"]
        == "/dashboard/organization/payments"
    )


@pytest.mark.parametrize(
    "unsafe_next",
    [
        "//evil.example/phish",
        "https://evil.example/phish",
        "javascript:alert(1)",
    ],
)
def test_login_refuses_an_unsafe_next_path(sandbox, unsafe_next):
    client, connection, _ = sandbox
    _, email = create_verified_user(connection)

    response = client.post(
        "/login",
        data={
            "email": email,
            "password": TEST_PASSWORD,
            "next": unsafe_next,
        },
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/dashboard"


def test_wrong_password_shows_a_generic_notice(sandbox):
    client, connection, _ = sandbox
    _, email = create_verified_user(connection)

    response = client.post(
        "/login",
        data={"email": email, "password": "Wrong-Password-2026!"},
    )

    assert response.status_code == 401
    assert "Invalid email or password." in response.text
    assert "set-cookie" not in response.headers


def test_unverified_account_has_the_same_notice_as_wrong_password(
    sandbox,
):
    client, connection, _ = sandbox
    email = f"auth-page-{uuid.uuid4().hex}@example.com"

    with session_for(connection) as db:
        with db.begin():
            db.add(
                User(
                    email=email,
                    password_hash=hash_password(TEST_PASSWORD),
                    display_name="Unverified",
                )
            )

    response = client.post(
        "/login",
        data={"email": email, "password": TEST_PASSWORD},
    )

    assert response.status_code == 401
    assert "Invalid email or password." in response.text


def test_login_pages_are_not_served_outside_development(
    sandbox, monkeypatch
):
    client, _, _ = sandbox

    monkeypatch.setattr(
        "app.api.auth_pages.get_settings",
        lambda: SimpleNamespace(app_env="production"),
    )

    assert client.get("/login").status_code == 404
    assert (
        client.post(
            "/login", data={"email": "a@example.com", "password": "x"}
        ).status_code
        == 404
    )


# ---------------------------------------------------------------
# Registration.
# ---------------------------------------------------------------


def test_register_form_renders(sandbox):
    client, _, _ = sandbox

    response = client.get("/register")

    assert response.status_code == 200
    assert 'name="business_name"' in response.text
    assert 'name="password"' in response.text


def test_successful_registration_creates_the_account_and_sends_mail(
    sandbox,
):
    client, connection, sender = sandbox
    payload = registration_form()

    response = client.post("/register", data=payload)

    assert response.status_code == 200, response.text
    assert "Check your email" in response.text
    assert payload["email"] in response.text

    with session_for(connection) as db:
        user = db.scalar(
            select(User).where(User.email == payload["email"])
        )
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert user.email_verified_at is None

    assert len(sender.sent) == 1
    assert sender.sent[0][0] == payload["email"]


def test_registration_rejects_a_short_password_and_keeps_input(
    sandbox,
):
    client, _, _ = sandbox
    payload = registration_form()
    payload["password"] = "short"

    response = client.post("/register", data=payload)

    assert response.status_code == 400
    assert payload["business_name"] in response.text
    assert payload["email"] in response.text


def test_duplicate_registration_is_refused(sandbox):
    client, _, _ = sandbox
    payload = registration_form()

    first = client.post("/register", data=payload)
    second = client.post("/register", data=payload)

    assert first.status_code == 200
    assert second.status_code == 409
    assert "already registered" in second.text


def test_registration_source_limit_applies_to_the_html_route(
    sandbox,
):
    """The real configured ceiling (10 per address), not a double.

    Phase 7G.21's register-source bucket is shared by both front
    doors, keyed by address rather than by channel.
    """

    client, _, _ = sandbox

    for _ in range(10):
        response = client.post("/register", data=registration_form())
        assert response.status_code == 200, response.text

    throttled = client.post("/register", data=registration_form())

    assert throttled.status_code == 429
    assert "Retry-After" in throttled.headers


def test_registration_pages_are_not_served_outside_development(
    sandbox, monkeypatch
):
    client, _, _ = sandbox

    monkeypatch.setattr(
        "app.api.auth_pages.get_settings",
        lambda: SimpleNamespace(app_env="production"),
    )

    assert client.get("/register").status_code == 404


# ---------------------------------------------------------------
# Email verification.
# ---------------------------------------------------------------


def seed_pending_identity(connection):
    with session_for(connection) as db:
        with db.begin():
            user = User(
                email=f"auth-page-{uuid.uuid4().hex}@example.com",
                password_hash=hash_password(TEST_PASSWORD),
                display_name="Pending Verification",
            )
            db.add(user)
            db.flush()

            organization = Organization(
                name="Pending Verification Co",
                slug=f"pending-{secrets.token_hex(10)}",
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

        return user.id, organization.id, user.email, token


def seed_pending_user_without_token(connection):
    """Like `seed_pending_identity`, but issues no token yet.

    `prepare_verification_resend` enforces a two-minute cooldown
    since the *last issued* token for the address -- a user
    already holding a fresh one from `seed_pending_identity` would
    make the very next resend call a no-op, which is the wrong
    fixture for a test asserting that a resend call succeeds.
    """

    with session_for(connection) as db:
        with db.begin():
            user = User(
                email=f"auth-page-{uuid.uuid4().hex}@example.com",
                password_hash=hash_password(TEST_PASSWORD),
                display_name="Pending Verification",
            )
            db.add(user)
            db.flush()
            email = user.email

    return email


def test_a_verification_link_shows_a_confirm_button(sandbox):
    client, connection, _ = sandbox
    _, _, _, token = seed_pending_identity(connection)

    response = client.get(f"/verify-email?token={token}")

    assert response.status_code == 200
    assert f'value="{token}"' in response.text
    assert "Confirm" in response.text
    assert token not in response.text.replace(
        f'value="{token}"', ""
    )


def test_visiting_without_a_token_offers_a_paste_form(sandbox):
    client, _, _ = sandbox

    response = client.get("/verify-email")

    assert response.status_code == 200
    assert 'name="token"' in response.text


def test_confirming_verifies_the_account_and_activates_membership(
    sandbox,
):
    client, connection, _ = sandbox
    user_id, organization_id, _, token = seed_pending_identity(
        connection
    )

    response = client.post("/verify-email", data={"token": token})

    assert response.status_code == 200
    assert "Email confirmed" in response.text
    assert token not in response.text

    with session_for(connection) as db:
        assert db.get(User, user_id).email_verified_at is not None

        membership = db.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id
                == organization_id,
                OrganizationMembership.user_id == user_id,
            )
        )
        assert membership.status == "active"


def test_verified_account_can_then_sign_in(sandbox):
    """The journey: register, confirm, sign in -- in one pass."""

    client, connection, sender = sandbox
    payload = registration_form()

    client.post("/register", data=payload)
    _, token = sender.sent[0]

    confirm = client.post("/verify-email", data={"token": token})
    assert confirm.status_code == 200

    login = client.post(
        "/login",
        data={"email": payload["email"], "password": payload["password"]},
        follow_redirects=False,
    )

    assert login.status_code == 303
    assert login.cookies.get("payflow_session") is not None


def test_an_unknown_token_is_rejected(sandbox):
    client, _, _ = sandbox

    response = client.post(
        "/verify-email",
        data={"token": generate_secure_token()},
    )

    assert response.status_code == 200
    assert "expired" in response.text.lower()
    assert "/resend-verification" in response.text


def test_opening_the_verification_link_does_not_consume_the_token_or_sign_in(
    sandbox,
):
    """RFC 9110 9.2.1: GET is safe. Opening the link -- even more
    than once, as a mail client's own link scanner might -- must
    leave the account unverified and the token usable. Only the
    explicit POST the confirm button submits may change state.
    """

    client, connection, _ = sandbox
    user_id, _, _, token = seed_pending_identity(connection)

    first = client.get(f"/verify-email?token={token}")
    second = client.get(f"/verify-email?token={token}")

    assert first.status_code == second.status_code == 200
    assert "set-cookie" not in first.headers
    assert "set-cookie" not in second.headers

    with session_for(connection) as db:
        assert db.get(User, user_id).email_verified_at is None

    # The token survived both GETs untouched.
    confirm = client.post("/verify-email", data={"token": token})

    assert confirm.status_code == 200
    assert "Email confirmed" in confirm.text


def test_the_verification_link_page_has_no_store_cache_and_no_referrer_headers(
    sandbox,
):
    client, connection, _ = sandbox
    _, _, _, token = seed_pending_identity(connection)

    response = client.get(f"/verify-email?token={token}")

    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Referrer-Policy"] == "no-referrer"


def test_opening_the_verification_link_logs_nothing_containing_the_token(
    sandbox, caplog
):
    client, connection, _ = sandbox
    _, _, _, token = seed_pending_identity(connection)

    with caplog.at_level(logging.DEBUG):
        response = client.get(f"/verify-email?token={token}")

    assert response.status_code == 200

    for record in caplog.records:
        assert token not in record.getMessage()


# ---------------------------------------------------------------
# Resend verification.
# ---------------------------------------------------------------


def test_resend_form_renders(sandbox):
    client, _, _ = sandbox

    response = client.get("/resend-verification")

    assert response.status_code == 200
    assert 'name="email"' in response.text


def test_resend_gives_the_same_page_for_a_real_and_unknown_address(
    sandbox,
):
    client, connection, sender = sandbox
    real_email = seed_pending_user_without_token(connection)

    real = client.post(
        "/resend-verification", data={"email": real_email}
    )
    unknown = client.post(
        "/resend-verification",
        data={"email": f"nobody-{uuid.uuid4().hex}@example.com"},
    )

    assert real.status_code == unknown.status_code == 200
    assert real.text == unknown.text
    assert len(sender.sent) == 1
    assert sender.sent[0][0] == real_email


def test_resend_pages_are_not_served_outside_development(
    sandbox, monkeypatch
):
    client, _, _ = sandbox

    monkeypatch.setattr(
        "app.api.auth_pages.get_settings",
        lambda: SimpleNamespace(app_env="production"),
    )

    assert client.get("/resend-verification").status_code == 404
    assert client.get("/verify-email").status_code == 404
