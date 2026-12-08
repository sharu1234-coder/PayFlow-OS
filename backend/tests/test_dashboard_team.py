"""The dashboard's Team pages: ``/dashboard/{org}/team`` and its
three mutations.

Phase 7G.30. These prove the HTML adapter in front of
``change_member_role``/``revoke_organization_member``/
``issue_organization_invitation`` -- the same services
``test_membership_management.py``, ``test_membership_revocation.py``
and ``test_invitation_issuance.py`` already exercise directly.
What is new here is session authentication, CSRF on every form,
the two-step revoke confirmation, and that one organization's team
is never visible or actionable through another organization's id.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.core.database import engine
from app.core.security import hash_password
from app.main import app
from app.models import (
    MerchantProfile,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    User,
)
from app.services.email_delivery import get_invitation_sender
from app.services.session_csrf import csrf_token_for_session


PASSWORD = "PayFlow-Dashboard-Team-Test-2026!"


class FakeSender:
    def __init__(self):
        self.sent = []

    def send_invitation(self, recipient, token, **kwargs):
        self.sent.append({"recipient": recipient, "token": token, **kwargs})


def new_session(connection):
    return Session(
        bind=connection,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )


@pytest.fixture
def sandbox():
    sender = FakeSender()

    with engine.connect() as connection:
        outer = connection.begin()

        try:
            with new_session(connection) as db:
                with db.begin():
                    prefix = uuid.uuid4().hex

                    owner = User(
                        email=f"owner-{prefix}@example.com",
                        password_hash=hash_password(PASSWORD),
                        display_name="Team Owner",
                        email_verified_at=datetime.now(
                            timezone.utc
                        ),
                    )

                    teammate = User(
                        email=f"teammate-{prefix}@example.com",
                        password_hash="test-only-hash",
                        display_name="Dev Teammate",
                        email_verified_at=datetime.now(
                            timezone.utc
                        ),
                    )

                    admin_peer = User(
                        email=f"admin-peer-{prefix}@example.com",
                        password_hash="test-only-hash",
                        display_name="Admin Peer",
                        email_verified_at=datetime.now(
                            timezone.utc
                        ),
                    )

                    outsider = User(
                        email=f"outsider-{prefix}@example.com",
                        password_hash=hash_password(PASSWORD),
                        display_name="Outside Owner",
                        email_verified_at=datetime.now(
                            timezone.utc
                        ),
                    )

                    db.add_all([
                        owner,
                        teammate,
                        admin_peer,
                        outsider,
                    ])
                    db.flush()

                    own = Organization(
                        name="Dashboard Team Test Alpha",
                        slug=f"team-alpha-{prefix[:16]}",
                    )

                    other = Organization(
                        name="Dashboard Team Test Beta",
                        slug=f"team-beta-{prefix[:16]}",
                    )

                    db.add_all([own, other])
                    db.flush()

                    db.add_all([
                        MerchantProfile(
                            organization_id=own.id,
                            business_name="Dashboard Team Test Alpha",
                            onboarding_status="draft",
                        ),
                        MerchantProfile(
                            organization_id=other.id,
                            business_name="Dashboard Team Test Beta",
                            onboarding_status="draft",
                        ),
                    ])
                    db.flush()

                    db.add_all([
                        OrganizationMembership(
                            organization_id=own.id,
                            user_id=owner.id,
                            role="owner",
                            status="active",
                        ),
                        OrganizationMembership(
                            organization_id=own.id,
                            user_id=teammate.id,
                            role="developer",
                            status="active",
                        ),
                        OrganizationMembership(
                            organization_id=own.id,
                            user_id=admin_peer.id,
                            role="admin",
                            status="active",
                        ),
                        OrganizationMembership(
                            organization_id=other.id,
                            user_id=outsider.id,
                            role="owner",
                            status="active",
                        ),
                    ])

                    values = {
                        "connection": connection,
                        "owner_id": owner.id,
                        "owner_email": owner.email,
                        "teammate_id": teammate.id,
                        "teammate_email": teammate.email,
                        "admin_peer_id": admin_peer.id,
                        "admin_peer_email": admin_peer.email,
                        "outsider_id": outsider.id,
                        "outsider_email": outsider.email,
                        "own_id": own.id,
                        "other_id": other.id,
                    }

            def override_db():
                with new_session(connection) as db:
                    yield db

            app.dependency_overrides[get_db] = override_db
            app.dependency_overrides[get_invitation_sender] = (
                lambda: sender
            )

            try:
                with TestClient(app) as client:
                    values["client"] = client
                    values["sender"] = sender

                    login_as(
                        values, values["owner_email"], PASSWORD
                    )

                    yield values

            finally:
                app.dependency_overrides.pop(get_db, None)
                app.dependency_overrides.pop(
                    get_invitation_sender, None
                )

        finally:
            if outer.is_active:
                outer.rollback()


def login_as(s, email, password):
    s["client"].cookies.clear()

    response = s["client"].post(
        "/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text

    token = response.cookies.get("payflow_session")
    assert token is not None
    s["session_token"] = token


def set_role(s, user_id, *, organization_id=None, role=None, status=None):
    with new_session(s["connection"]) as db:
        with db.begin():
            membership = db.scalar(
                select(OrganizationMembership).where(
                    OrganizationMembership.organization_id
                    == (organization_id or s["own_id"]),
                    OrganizationMembership.user_id == user_id,
                )
            )
            assert membership is not None

            if role is not None:
                membership.role = role

            if status is not None:
                membership.status = status


def membership_of(s, user_id, organization_id=None):
    with new_session(s["connection"]) as db:
        record = db.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id
                == (organization_id or s["own_id"]),
                OrganizationMembership.user_id == user_id,
            )
        )

        if record is None:
            return None

        return {"role": record.role, "status": record.status}


def _post_form(s, path, fields):
    return s["client"].post(
        path,
        headers={
            "Content-Type": "application/x-www-form-urlencoded"
        },
        content=urlencode(fields),
        follow_redirects=False,
    )


def _csrf(s):
    return csrf_token_for_session(s["session_token"])


def team_page(s, organization_id=None):
    return s["client"].get(
        f"/dashboard/{organization_id or s['own_id']}/team",
        follow_redirects=False,
    )


def invite(
    s,
    *,
    email=None,
    role="viewer",
    organization_id=None,
    csrf=True,
):
    fields = {
        "email": (
            email
            if email is not None
            else f"invitee-{uuid.uuid4().hex}@example.com"
        ),
        "role": role,
    }

    if csrf:
        fields["csrf_token"] = _csrf(s)

    return _post_form(
        s,
        f"/dashboard/{organization_id or s['own_id']}/team/invite",
        fields,
    )


def change_role(
    s, member_id, role, *, organization_id=None, csrf=True
):
    fields = {"role": role}

    if csrf:
        fields["csrf_token"] = _csrf(s)

    return _post_form(
        s,
        f"/dashboard/{organization_id or s['own_id']}"
        f"/team/{member_id}/role",
        fields,
    )


def confirm_revoke(s, member_id, organization_id=None):
    return s["client"].get(
        f"/dashboard/{organization_id or s['own_id']}"
        f"/team/{member_id}/revoke",
        follow_redirects=False,
    )


def revoke(s, member_id, *, organization_id=None, csrf=True):
    fields = {}

    if csrf:
        fields["csrf_token"] = _csrf(s)

    return _post_form(
        s,
        f"/dashboard/{organization_id or s['own_id']}"
        f"/team/{member_id}/revoke",
        fields,
    )


# ---------------------------------------------------------------
# GET /team
# ---------------------------------------------------------------


def test_owner_sees_members_and_the_invite_form(sandbox):
    response = team_page(sandbox)

    assert response.status_code == 200
    assert sandbox["owner_email"] in response.text
    assert sandbox["teammate_email"] in response.text
    assert "Send invitation" in response.text


def test_admin_sees_the_team_page(sandbox):
    set_role(sandbox, sandbox["owner_id"], role="admin")

    assert team_page(sandbox).status_code == 200


@pytest.mark.parametrize("role", ["developer", "finance", "viewer"])
def test_non_manager_cannot_view_the_team_page(sandbox, role):
    set_role(sandbox, sandbox["owner_id"], role=role)

    assert team_page(sandbox).status_code == 403


def test_unauthenticated_visit_redirects_to_login(sandbox):
    sandbox["client"].cookies.clear()

    response = team_page(sandbox)

    assert response.status_code == 303
    assert response.headers["location"].startswith("/login?")


def test_an_outsider_gets_404_not_the_member_list(sandbox):
    login_as(sandbox, sandbox["outsider_email"], PASSWORD)

    response = team_page(sandbox, organization_id=sandbox["own_id"])

    assert response.status_code == 404


def test_pending_invitations_appear_on_the_page(sandbox):
    assert invite(
        sandbox, email="hopeful@example.com", role="viewer"
    ).status_code in (303,)

    response = team_page(sandbox)

    assert "hopeful@example.com" in response.text


def test_revoked_members_do_not_appear(sandbox):
    set_role(sandbox, sandbox["teammate_id"], status="revoked")

    response = team_page(sandbox)

    assert sandbox["teammate_email"] not in response.text


# ---------------------------------------------------------------
# POST /team/invite
# ---------------------------------------------------------------


def test_owner_can_invite_a_teammate(sandbox):
    response = invite(
        sandbox, email="new.hire@example.com", role="finance"
    )

    assert response.status_code == 303, response.text
    assert response.headers["location"] == (
        f"/dashboard/{sandbox['own_id']}/team"
    )
    assert len(sandbox["sender"].sent) == 1
    assert sandbox["sender"].sent[0]["recipient"] == (
        "new.hire@example.com"
    )

    with new_session(sandbox["connection"]) as db:
        row = db.scalar(
            select(OrganizationInvitation).where(
                OrganizationInvitation.organization_id
                == sandbox["own_id"],
                OrganizationInvitation.email
                == "new.hire@example.com",
            )
        )
        assert row is not None
        assert row.role == "finance"


def test_admin_can_invite_a_teammate(sandbox):
    set_role(sandbox, sandbox["owner_id"], role="admin")

    assert invite(sandbox, role="viewer").status_code == 303


def test_admin_cannot_invite_an_admin(sandbox):
    set_role(sandbox, sandbox["owner_id"], role="admin")

    response = invite(sandbox, role="admin")

    assert response.status_code == 403
    assert sandbox["sender"].sent == []


def test_missing_csrf_on_invite_is_rejected(sandbox):
    response = invite(sandbox, csrf=False)

    assert response.status_code == 422
    assert "had expired" in response.text
    assert sandbox["sender"].sent == []


def test_inviting_into_an_organization_you_do_not_belong_to_is_hidden(
    sandbox,
):
    login_as(sandbox, sandbox["outsider_email"], PASSWORD)

    response = invite(sandbox, organization_id=sandbox["own_id"])

    assert response.status_code == 404
    assert sandbox["sender"].sent == []


def test_unauthenticated_invite_redirects_to_login(sandbox):
    sandbox["client"].cookies.clear()

    response = invite(sandbox)

    assert response.status_code == 303
    assert response.headers["location"].startswith("/login?")


def test_inviting_an_existing_member_shows_a_notice(sandbox):
    response = invite(sandbox, email=sandbox["teammate_email"])

    assert response.status_code == 422
    assert "already a member" in response.text


# ---------------------------------------------------------------
# POST /team/{member_id}/role
# ---------------------------------------------------------------


def test_owner_can_change_a_members_role(sandbox):
    response = change_role(
        sandbox, sandbox["teammate_id"], "finance"
    )

    assert response.status_code == 303
    assert membership_of(sandbox, sandbox["teammate_id"])[
        "role"
    ] == "finance"


def test_admin_cannot_change_another_admins_role(sandbox):
    set_role(sandbox, sandbox["owner_id"], role="admin")

    response = change_role(
        sandbox, sandbox["admin_peer_id"], "viewer"
    )

    assert response.status_code == 403
    # The template HTML-escapes the apostrophe.
    assert "don&#39;t have permission" in response.text
    assert membership_of(sandbox, sandbox["admin_peer_id"])[
        "role"
    ] == "admin"


def test_owner_cannot_change_their_own_role(sandbox):
    response = change_role(
        sandbox, sandbox["owner_id"], "viewer"
    )

    assert response.status_code == 403
    assert membership_of(sandbox, sandbox["owner_id"])[
        "role"
    ] == "owner"


def test_admin_cannot_change_their_own_role(sandbox):
    set_role(sandbox, sandbox["owner_id"], role="admin")

    response = change_role(
        sandbox, sandbox["owner_id"], "viewer"
    )

    assert response.status_code == 403
    assert membership_of(sandbox, sandbox["owner_id"])[
        "role"
    ] == "admin"


def test_an_invalid_role_value_shows_a_notice(sandbox):
    response = change_role(
        sandbox, sandbox["teammate_id"], "owner"
    )

    assert response.status_code == 422
    assert "valid role" in response.text


def test_changing_an_unknown_member_shows_a_notice(sandbox):
    response = change_role(sandbox, uuid.uuid4(), "viewer")

    assert response.status_code == 422
    assert "could not be found" in response.text


def test_missing_csrf_on_role_change_is_rejected(sandbox):
    response = change_role(
        sandbox, sandbox["teammate_id"], "finance", csrf=False
    )

    assert response.status_code == 422
    assert membership_of(sandbox, sandbox["teammate_id"])[
        "role"
    ] == "developer"


def test_changing_a_role_in_an_organization_you_do_not_belong_to_is_hidden(
    sandbox,
):
    login_as(sandbox, sandbox["outsider_email"], PASSWORD)

    response = change_role(
        sandbox,
        sandbox["teammate_id"],
        "finance",
        organization_id=sandbox["own_id"],
    )

    assert response.status_code == 404


def test_unauthenticated_role_change_redirects_to_login(sandbox):
    sandbox["client"].cookies.clear()

    response = change_role(
        sandbox, sandbox["teammate_id"], "finance"
    )

    assert response.status_code == 303
    assert response.headers["location"].startswith("/login?")


# ---------------------------------------------------------------
# GET /team/{member_id}/revoke -- the confirmation page.
# ---------------------------------------------------------------


def test_confirmation_page_names_the_member(sandbox):
    response = confirm_revoke(sandbox, sandbox["teammate_id"])

    assert response.status_code == 200
    assert sandbox["teammate_email"] in response.text
    assert "Revoke access" in response.text


def test_confirmation_page_404s_for_an_owner_target(sandbox):
    response = confirm_revoke(sandbox, sandbox["owner_id"])

    assert response.status_code == 404


def test_confirmation_page_404s_for_self(sandbox):
    set_role(sandbox, sandbox["owner_id"], role="admin")

    response = confirm_revoke(sandbox, sandbox["owner_id"])

    assert response.status_code == 404


def test_confirmation_page_404s_when_admin_targets_admin(sandbox):
    set_role(sandbox, sandbox["owner_id"], role="admin")

    response = confirm_revoke(
        sandbox, sandbox["admin_peer_id"]
    )

    assert response.status_code == 404


def test_confirmation_page_404s_for_an_unknown_member(sandbox):
    response = confirm_revoke(sandbox, uuid.uuid4())

    assert response.status_code == 404


@pytest.mark.parametrize("role", ["developer", "finance", "viewer"])
def test_non_manager_cannot_reach_the_confirmation_page(
    sandbox, role
):
    set_role(sandbox, sandbox["owner_id"], role=role)

    response = confirm_revoke(sandbox, sandbox["teammate_id"])

    assert response.status_code == 403


# ---------------------------------------------------------------
# POST /team/{member_id}/revoke
# ---------------------------------------------------------------


def test_owner_can_revoke_a_member(sandbox):
    response = revoke(sandbox, sandbox["teammate_id"])

    assert response.status_code == 303
    assert membership_of(sandbox, sandbox["teammate_id"])[
        "status"
    ] == "revoked"


def test_admin_cannot_revoke_another_admin(sandbox):
    set_role(sandbox, sandbox["owner_id"], role="admin")

    response = revoke(sandbox, sandbox["admin_peer_id"])

    assert response.status_code == 403
    assert membership_of(sandbox, sandbox["admin_peer_id"])[
        "status"
    ] == "active"


def test_missing_csrf_on_revoke_is_rejected(sandbox):
    response = revoke(
        sandbox, sandbox["teammate_id"], csrf=False
    )

    assert response.status_code == 422
    assert membership_of(sandbox, sandbox["teammate_id"])[
        "status"
    ] == "active"


def test_revoking_an_unknown_member_shows_a_notice(sandbox):
    response = revoke(sandbox, uuid.uuid4())

    assert response.status_code == 422
    assert "could not be found" in response.text


def test_revoking_in_an_organization_you_do_not_belong_to_is_hidden(
    sandbox,
):
    login_as(sandbox, sandbox["outsider_email"], PASSWORD)

    response = revoke(
        sandbox,
        sandbox["teammate_id"],
        organization_id=sandbox["own_id"],
    )

    assert response.status_code == 404


def test_unauthenticated_revoke_redirects_to_login(sandbox):
    sandbox["client"].cookies.clear()

    response = revoke(sandbox, sandbox["teammate_id"])

    assert response.status_code == 303
    assert response.headers["location"].startswith("/login?")
