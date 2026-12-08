"""The HTML screen an invitation email's link opens.

Phase 7G.30. ``test_invitation_acceptance.py`` already proves
``preview_invitation``/``accept_organization_invitation`` at the
service layer; this proves the new adapter in
``app.api.invitation_pages`` -- the four viewer states a ``GET``
can render, that ``POST`` really is the only request that can
accept, CSRF on that ``POST``, and the login round trip an
anonymous visitor takes back to this exact page.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qs, unquote, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.core.database import engine
from app.core.security import hash_password
from app.main import app
from app.models import (
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    User,
)
from app.services.invitation_issuance import (
    issue_organization_invitation,
)
from app.services.session_csrf import csrf_token_for_session
from tests._privileged_fixtures import expired_invitation


PASSWORD = "PayFlow-Invitation-Page-Test-2026!"


def new_session(connection):
    return Session(
        bind=connection,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )


@pytest.fixture
def sandbox():
    with engine.connect() as connection:
        outer = connection.begin()

        try:
            with new_session(connection) as db:
                with db.begin():
                    prefix = uuid.uuid4().hex
                    now = datetime.now(timezone.utc)

                    owner = User(
                        email=f"owner-{prefix}@example.com",
                        password_hash=hash_password(PASSWORD),
                        display_name="Owner",
                        email_verified_at=now,
                    )

                    recipient = User(
                        email=f"recipient-{prefix}@example.com",
                        password_hash=hash_password(PASSWORD),
                        display_name="Recipient",
                        email_verified_at=now,
                    )

                    wrong_user = User(
                        email=f"wrong-{prefix}@example.com",
                        password_hash=hash_password(PASSWORD),
                        display_name="Wrong Account",
                        email_verified_at=now,
                    )

                    db.add_all([owner, recipient, wrong_user])
                    db.flush()

                    organization = Organization(
                        name="Invitation Page Test Co",
                        slug=f"inv-page-{prefix[:16]}",
                    )
                    db.add(organization)
                    db.flush()

                    db.add(
                        OrganizationMembership(
                            organization_id=organization.id,
                            user_id=owner.id,
                            role="owner",
                            status="active",
                        )
                    )

                    values = {
                        "connection": connection,
                        "organization_id": organization.id,
                        "owner_id": owner.id,
                        "recipient_id": recipient.id,
                        "recipient_email": recipient.email,
                        "wrong_email": wrong_user.email,
                    }

            def override_db():
                with new_session(connection) as db:
                    yield db

            app.dependency_overrides[get_db] = override_db

            try:
                with TestClient(app) as client:
                    values["client"] = client
                    yield values

            finally:
                app.dependency_overrides.pop(get_db, None)

        finally:
            if outer.is_active:
                outer.rollback()


def issue(s, *, email=None, role="viewer", organization_name=None):
    organization_id = s["organization_id"]

    if organization_name is not None:
        # payflow_runtime may INSERT a custom name but holds no
        # UPDATE on organizations at all, so a malicious name is
        # given to a fresh organization at creation time rather
        # than written onto the shared one afterward.
        with new_session(s["connection"]) as db:
            with db.begin():
                organization = Organization(
                    name=organization_name,
                    slug=f"inv-page-{uuid.uuid4().hex[:16]}",
                )
                db.add(organization)
                db.flush()

                db.add(
                    OrganizationMembership(
                        organization_id=organization.id,
                        user_id=s["owner_id"],
                        role="owner",
                        status="active",
                    )
                )

                organization_id = organization.id

    with new_session(s["connection"]) as db:
        with db.begin():
            return issue_organization_invitation(
                db,
                organization_id=organization_id,
                invited_by_user_id=s["owner_id"],
                email=(
                    email
                    if email is not None
                    else s["recipient_email"]
                ),
                role=role,
            )


def login_as(s, email, password):
    s["client"].cookies.clear()

    response = s["client"].post(
        "/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text

    s["session_token"] = response.cookies.get("payflow_session")
    assert s["session_token"] is not None


def landing(s, token=None):
    params = {} if token is None else {"token": token}

    return s["client"].get(
        "/invitations/accept",
        params=params,
        follow_redirects=False,
    )


def accept_post(s, token, *, csrf=True, follow_redirects=False):
    fields = {}

    if csrf:
        fields["csrf_token"] = csrf_token_for_session(
            s["session_token"]
        )

    return s["client"].post(
        "/invitations/accept",
        params={"token": token},
        data=fields,
        follow_redirects=follow_redirects,
    )


def membership_of(s, user_id):
    with new_session(s["connection"]) as db:
        record = db.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id
                == s["organization_id"],
                OrganizationMembership.user_id == user_id,
            )
        )

        if record is None:
            return None

        return {"role": record.role, "status": record.status}


# ---------------------------------------------------------------
# GET /invitations/accept
# ---------------------------------------------------------------


def test_a_missing_token_is_not_found(sandbox):
    assert landing(sandbox).status_code == 404


def test_an_unknown_token_is_not_found(sandbox):
    assert landing(sandbox, "z" * 48).status_code == 404


def test_anonymous_viewer_sees_sign_in_and_register_links(sandbox):
    issued = issue(sandbox)

    response = landing(sandbox, issued.raw_token)

    assert response.status_code == 200
    assert "Sign in" in response.text
    assert "/register" in response.text
    # No accept form is offered to an anonymous visitor.
    assert 'action="/invitations/accept?' not in response.text


def test_wrong_account_viewer_is_told_plainly(sandbox):
    issued = issue(sandbox)

    login_as(sandbox, sandbox["wrong_email"], PASSWORD)

    response = landing(sandbox, issued.raw_token)

    assert response.status_code == 200
    assert "Wrong account" in response.text
    assert sandbox["recipient_email"] in response.text
    assert sandbox["wrong_email"] in response.text
    assert 'action="/invitations/accept?' not in response.text


def test_matching_account_viewer_sees_the_accept_form(sandbox):
    issued = issue(sandbox, role="finance")

    login_as(sandbox, sandbox["recipient_email"], PASSWORD)

    response = landing(sandbox, issued.raw_token)

    assert response.status_code == 200
    assert (
        f'action="/invitations/accept?token={issued.raw_token}"'
        in response.text
    )
    assert re.search(
        r'name="csrf_token" value="[0-9a-f]{64}"',
        response.text,
    )


def test_expired_invitation_says_so(sandbox):
    # CAUSE D (ci/known_failures.txt), Phase 7G.31: payflow_runtime
    # holds no privilege at all on
    # organization_invitations.created_at, and expiry_after_creation
    # requires expires_at > created_at, so no backdate through the
    # application's own role -- as this test previously attempted --
    # can ever produce an already-expired row. The privileged
    # fixture creates one directly, self-contained in its own
    # dedicated organization; landing() only ever reads
    # sandbox["client"], so the page is still rendered for real.
    email = f"expired-page-{uuid.uuid4().hex}@example.com"

    with expired_invitation(email=email) as expired:
        response = landing(sandbox, expired["raw_token"])

        assert response.status_code == 200
        assert "expired" in response.text.lower()


def test_revoked_invitation_says_so(sandbox):
    issued = issue(sandbox)

    with new_session(sandbox["connection"]) as db:
        with db.begin():
            db.get(
                OrganizationInvitation, issued.invitation_id
            ).revoked_at = datetime.now(timezone.utc)

    response = landing(sandbox, issued.raw_token)

    assert "withdrawn" in response.text.lower()


def test_accepted_invitation_says_already_used(sandbox):
    issued = issue(sandbox)

    login_as(sandbox, sandbox["recipient_email"], PASSWORD)
    assert accept_post(sandbox, issued.raw_token).status_code == 200

    response = landing(sandbox, issued.raw_token)

    assert "already been used" in response.text.lower()


def test_a_malicious_organization_name_is_escaped(sandbox):
    """The same bug class caught in the invitation email, this
    time on the page itself."""

    issued = issue(
        sandbox,
        organization_name='<script>alert(1)</script> & Co',
    )

    response = landing(sandbox, issued.raw_token)

    assert "<script>alert(1)</script>" not in response.text
    assert "&lt;script&gt;" in response.text


def test_the_login_link_carries_a_next_back_to_this_page(sandbox):
    issued = issue(sandbox)

    response = landing(sandbox, issued.raw_token)

    match = re.search(
        r'href="([^"]+)">Sign in</a>', response.text
    )
    assert match is not None, response.text

    login_href = match.group(1)
    parsed = urlsplit(login_href)
    assert parsed.path == "/login"

    next_value = parse_qs(parsed.query)["next"][0]
    assert next_value == (
        f"/invitations/accept?token={issued.raw_token}"
    )


# ---------------------------------------------------------------
# POST /invitations/accept
# ---------------------------------------------------------------


def test_accepting_creates_membership_and_shows_the_accepted_page(
    sandbox,
):
    issued = issue(sandbox, role="finance")

    login_as(sandbox, sandbox["recipient_email"], PASSWORD)

    response = accept_post(sandbox, issued.raw_token)

    assert response.status_code == 200, response.text
    assert "You have joined" in response.text
    assert "finance" in response.text.lower()

    member = membership_of(sandbox, sandbox["recipient_id"])
    assert member == {"role": "finance", "status": "active"}


def test_missing_csrf_is_rejected(sandbox):
    issued = issue(sandbox)

    login_as(sandbox, sandbox["recipient_email"], PASSWORD)

    response = accept_post(sandbox, issued.raw_token, csrf=False)

    assert response.status_code == 403
    assert membership_of(sandbox, sandbox["recipient_id"]) is None


def test_accepting_an_invalid_token_is_generic_404(sandbox):
    login_as(sandbox, sandbox["recipient_email"], PASSWORD)

    response = accept_post(sandbox, "z" * 48)

    assert response.status_code == 404
    assert "invalid or no longer available" in response.text


def test_accepting_while_already_a_member_conflicts(sandbox):
    issued = issue(sandbox)

    with new_session(sandbox["connection"]) as db:
        with db.begin():
            db.add(
                OrganizationMembership(
                    organization_id=sandbox["organization_id"],
                    user_id=sandbox["recipient_id"],
                    role="viewer",
                    status="active",
                )
            )

    login_as(sandbox, sandbox["recipient_email"], PASSWORD)

    assert accept_post(
        sandbox, issued.raw_token
    ).status_code == 409


def test_unauthenticated_post_redirects_with_the_token_preserved(
    sandbox,
):
    issued = issue(sandbox)

    response = accept_post(
        sandbox, issued.raw_token, csrf=False
    )

    assert response.status_code == 303
    location = response.headers["location"]
    assert location.startswith("/login?")

    next_value = unquote(
        parse_qs(urlsplit(location).query)["next"][0]
    )
    assert next_value == (
        f"/invitations/accept?token={issued.raw_token}"
    )


def test_the_full_anonymous_round_trip(sandbox):
    """Click the link signed out, sign in, land back, accept."""

    issued = issue(sandbox, role="developer")

    anonymous = landing(sandbox, issued.raw_token)
    match = re.search(
        r'href="([^"]+)">Sign in</a>', anonymous.text
    )
    login_href = match.group(1)

    login_page = sandbox["client"].get(login_href)
    assert login_page.status_code == 200

    next_value = parse_qs(
        urlsplit(login_href).query
    )["next"][0]
    assert f'value="{next_value}"' in login_page.text

    signed_in = sandbox["client"].post(
        "/login",
        data={
            "email": sandbox["recipient_email"],
            "password": PASSWORD,
            "next": next_value,
        },
        follow_redirects=False,
    )

    assert signed_in.status_code == 303
    assert signed_in.headers["location"] == (
        f"/invitations/accept?token={issued.raw_token}"
    )

    sandbox["session_token"] = signed_in.cookies.get(
        "payflow_session"
    )

    back_on_page = landing(sandbox, issued.raw_token)
    assert (
        f'action="/invitations/accept?token={issued.raw_token}"'
        in back_on_page.text
    )

    accepted = accept_post(sandbox, issued.raw_token)
    assert accepted.status_code == 200

    assert membership_of(sandbox, sandbox["recipient_id"])[
        "role"
    ] == "developer"
