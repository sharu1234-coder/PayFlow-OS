"""The HTTP layer in front of organization invitations.

Phase 7G.30. ``test_invitation_issuance.py`` and
``test_invitation_acceptance.py`` already prove every invariant at
the service layer; this file proves the new adapter instead --
that a JSON client reaches the same outcome, that authentication,
authorization and CSRF are each enforced at this layer too, and
that one organization's invitations are never visible or actionable
through another organization's path.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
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
from app.services.email_delivery import get_invitation_sender
from app.services.session_auth import authenticate_and_create_session
from tests._privileged_fixtures import expired_invitation


PASSWORD = "PayFlow-Invitation-Http-Test-2026!"


class FakeSender:
    def __init__(self):
        self.sent = []
        self.fail = False

    def send_invitation(
        self,
        recipient,
        token,
        *,
        organization_name,
        inviter_email,
        role,
    ):
        self.sent.append({
            "recipient": recipient,
            "token": token,
            "organization_name": organization_name,
            "inviter_email": inviter_email,
            "role": role,
        })

        if self.fail:
            raise OSError("Simulated delivery failure")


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
                        display_name="Invitation Owner",
                        email_verified_at=datetime.now(
                            timezone.utc
                        ),
                    )

                    existing_member = User(
                        email=f"member-{prefix}@example.com",
                        password_hash="test-only-hash",
                        display_name="Existing Member",
                        email_verified_at=datetime.now(
                            timezone.utc
                        ),
                    )

                    recipient = User(
                        email=f"recipient-{prefix}@example.com",
                        password_hash=hash_password(PASSWORD),
                        display_name="Invitation Recipient",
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
                        existing_member,
                        recipient,
                        outsider,
                    ])
                    db.flush()

                    own = Organization(
                        name="Invitation Http Test Alpha",
                        slug=f"inv-alpha-{prefix[:16]}",
                    )

                    other = Organization(
                        name="Invitation Http Test Beta",
                        slug=f"inv-beta-{prefix[:16]}",
                    )

                    db.add_all([own, other])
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
                            user_id=existing_member.id,
                            role="viewer",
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
                        "existing_member_id": existing_member.id,
                        "existing_member_email": (
                            existing_member.email
                        ),
                        "recipient_id": recipient.id,
                        "recipient_email": recipient.email,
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

    login = s["client"].post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200, login.text

    csrf = s["client"].get("/api/v1/auth/csrf")
    assert csrf.status_code == 200
    s["csrf"] = csrf.json()["token"]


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


def issue(
    s,
    *,
    email=None,
    role="viewer",
    organization_id=None,
    csrf=True,
):
    path = (
        f"/api/v1/organizations/"
        f"{organization_id or s['own_id']}/invitations"
    )

    headers = {"X-CSRF-Token": s["csrf"]} if csrf else {}

    return s["client"].post(
        path,
        json={
            "email": (
                email
                if email is not None
                else f"invitee-{uuid.uuid4().hex}@example.com"
            ),
            "role": role,
        },
        headers=headers,
    )


def list_invitations(s, *, organization_id=None):
    path = (
        f"/api/v1/organizations/"
        f"{organization_id or s['own_id']}/invitations"
    )

    return s["client"].get(path)


def accept(s, token, *, csrf=True):
    headers = {"X-CSRF-Token": s["csrf"]} if csrf else {}

    return s["client"].post(
        "/api/v1/invitations/accept",
        json={"token": token},
        headers=headers,
    )


def pending_count(s, organization_id=None):
    with new_session(s["connection"]) as db:
        return db.scalar(
            select(func.count(OrganizationInvitation.id)).where(
                OrganizationInvitation.organization_id
                == (organization_id or s["own_id"]),
                OrganizationInvitation.accepted_at.is_(None),
                OrganizationInvitation.revoked_at.is_(None),
            )
        )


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

        return {"id": record.id, "role": record.role, "status": record.status}


# ---------------------------------------------------------------
# Issuance.
# ---------------------------------------------------------------


def test_owner_can_issue_an_invitation_and_it_is_emailed(sandbox):
    response = issue(
        sandbox, email="new.hire@example.com", role="finance"
    )

    assert response.status_code == 201, response.text
    body = response.json()
    assert body["email"] == "new.hire@example.com"
    assert body["role"] == "finance"
    assert body["organization_id"] == str(sandbox["own_id"])

    # The raw token is never returned to the HTTP caller.
    assert "token" not in body
    assert "raw_token" not in str(body)

    assert len(sandbox["sender"].sent) == 1
    sent = sandbox["sender"].sent[0]
    assert sent["recipient"] == "new.hire@example.com"
    assert sent["role"] == "finance"
    assert sent["inviter_email"] == sandbox["owner_email"]

    # Regression: the organization's own name, not the inviter's.
    assert sent["organization_name"] == (
        "Invitation Http Test Alpha"
    )
    assert sandbox["owner_email"] not in sent["organization_name"]


def test_admin_can_issue_an_invitation(sandbox):
    set_role(sandbox, sandbox["owner_id"], role="admin")

    response = issue(sandbox, role="viewer")

    assert response.status_code == 201, response.text


@pytest.mark.parametrize("role", ["viewer", "finance", "developer"])
def test_non_manager_cannot_issue_an_invitation(sandbox, role):
    set_role(sandbox, sandbox["owner_id"], role=role)

    response = issue(sandbox, role="viewer")

    assert response.status_code == 403
    assert sandbox["sender"].sent == []


def test_admin_cannot_invite_an_admin(sandbox):
    set_role(sandbox, sandbox["owner_id"], role="admin")

    response = issue(sandbox, role="admin")

    assert response.status_code == 403
    assert sandbox["sender"].sent == []


def test_owner_can_invite_an_admin(sandbox):
    response = issue(sandbox, role="admin")

    assert response.status_code == 201


def test_missing_csrf_is_rejected(sandbox):
    response = issue(sandbox, csrf=False)

    assert response.status_code == 403
    assert sandbox["sender"].sent == []


def test_invalid_csrf_is_rejected(sandbox):
    response = sandbox["client"].post(
        f"/api/v1/organizations/{sandbox['own_id']}/invitations",
        json={
            "email": "someone@example.com",
            "role": "viewer",
        },
        headers={"X-CSRF-Token": "0" * 64},
    )

    assert response.status_code == 403


def test_unauthenticated_issuance_is_rejected(sandbox):
    sandbox["client"].cookies.clear()

    response = issue(sandbox)

    assert response.status_code == 401


def test_issuing_into_an_unknown_organization_is_hidden(sandbox):
    response = issue(sandbox, organization_id=uuid.uuid4())

    assert response.status_code == 404


def test_outsider_cannot_issue_into_an_organization_they_do_not_belong_to(
    sandbox,
):
    login_as(sandbox, sandbox["outsider_email"], PASSWORD)

    response = issue(sandbox, organization_id=sandbox["own_id"])

    assert response.status_code == 404
    assert sandbox["sender"].sent == []


def test_inviting_an_existing_member_is_refused(sandbox):
    response = issue(
        sandbox, email=sandbox["existing_member_email"]
    )

    assert response.status_code == 409
    assert sandbox["sender"].sent == []


def test_inviting_while_a_pending_invitation_exists_is_refused(
    sandbox,
):
    email = "double-invite@example.com"
    assert issue(sandbox, email=email).status_code == 201

    response = issue(sandbox, email=email)

    assert response.status_code == 409
    assert len(sandbox["sender"].sent) == 1

    # The refused attempt inserted no second row.
    assert pending_count(sandbox) == 1


def test_reinviting_after_the_pending_invitation_expired_succeeds(
    sandbox,
):
    # CAUSE D (ci/known_failures.txt), Phase 7G.31: payflow_runtime
    # holds no privilege at all on
    # organization_invitations.created_at, and expiry_after_creation
    # requires expires_at > created_at, so no backdate through the
    # application's own role -- as this test previously attempted --
    # can ever produce an already-expired row. This file's own
    # sandbox organization is itself never committed until test
    # teardown, so the privileged fixture cannot extend it either
    # (an uncommitted parent row is invisible to the migrator's own
    # connection) -- it is self-contained instead, with its own
    # dedicated organization and owner, and the test logs in as
    # that owner to reissue through the real HTTP adapter under
    # test, exactly as every other test in this file does.
    #
    # The request below runs against a temporary, separately-
    # committing override, not this fixture's own shared, never-
    # committed connection: issuing takes an explicit
    # ``SELECT ... FOR UPDATE`` on the owner's own
    # OrganizationMembership row inside issue_organization_
    # invitation(). That lock, taken through the sandbox's shared
    # connection, would outlive the call and block the privileged
    # fixture's own cleanup, on a different connection, the moment
    # this ``with`` block exits. The override is swapped for just
    # this request and restored immediately after.
    #
    # Logging in as this owner is deliberately NOT done through the
    # real ``/login`` endpoint. ``enforce_login_source_limit`` takes
    # a ``pg_advisory_xact_lock`` keyed by the client's source
    # address, identical for every ``TestClient`` call in the whole
    # suite; the sandbox fixture's own setup already logs in once
    # on its shared, savepoint-mode connection and holds that same
    # lock (advisory locks are scoped to the real underlying
    # transaction, not a savepoint) until the sandbox's own teardown
    # -- so a second, concurrent request for the same lock here
    # would deadlock against the sandbox's own fixture setup.
    # Calling the session-creation service directly, the same way
    # the endpoint itself does right after that same guard, creates
    # a real, committed session without ever contending for it.
    # ``issue()`` -- the actual behaviour under test -- still goes
    # through the real HTTP adapter.
    email = "expired-then-reinvited@example.com"

    original_override = app.dependency_overrides[get_db]

    def commit_per_request_db():
        # Not wrapped in its own `with db.begin():` here: the real
        # issuance endpoint opens the transaction it needs itself,
        # the same as the sandbox fixture's own override. Pre-
        # opening one here conflicts with that and raises
        # ``InvalidRequestError`` the moment the endpoint tries to
        # begin its own.
        with Session(bind=engine) as db:
            yield db

    with expired_invitation(
        email=email,
        owner_password_hash=hash_password(PASSWORD),
    ) as expired:
        with Session(bind=engine) as login_db:
            with login_db.begin():
                raw_session_token = authenticate_and_create_session(
                    login_db,
                    expired["owner_email"],
                    PASSWORD,
                )

        assert raw_session_token is not None

        sandbox["client"].cookies.clear()
        sandbox["client"].cookies.set(
            "payflow_session", raw_session_token, path="/"
        )

        app.dependency_overrides[get_db] = commit_per_request_db

        try:
            csrf = sandbox["client"].get("/api/v1/auth/csrf")
            assert csrf.status_code == 200
            sandbox["csrf"] = csrf.json()["token"]

            second = issue(
                sandbox,
                email=email,
                organization_id=expired["organization_id"],
            )
        finally:
            app.dependency_overrides[get_db] = original_override

        assert second.status_code == 201, second.text
        assert second.json()["invitation_id"] != (
            str(expired["invitation_id"])
        )


def test_an_invalid_email_is_rejected_by_the_schema(sandbox):
    response = sandbox["client"].post(
        f"/api/v1/organizations/{sandbox['own_id']}/invitations",
        json={"email": "not-an-email", "role": "viewer"},
        headers={"X-CSRF-Token": sandbox["csrf"]},
    )

    assert response.status_code == 422


def test_an_invalid_role_is_rejected_by_the_schema(sandbox):
    response = sandbox["client"].post(
        f"/api/v1/organizations/{sandbox['own_id']}/invitations",
        json={
            "email": "someone@example.com",
            "role": "owner",
        },
        headers={"X-CSRF-Token": sandbox["csrf"]},
    )

    assert response.status_code == 422


def test_delivery_failure_does_not_fail_the_request(sandbox):
    sandbox["sender"].fail = True

    response = issue(sandbox)

    assert response.status_code == 201, response.text


def test_no_email_is_sent_when_delivery_is_unconfigured(sandbox):
    app.dependency_overrides[get_invitation_sender] = (
        lambda: None
    )

    response = issue(sandbox)

    assert response.status_code == 201
    assert sandbox["sender"].sent == []


# ---------------------------------------------------------------
# Listing pending invitations.
# ---------------------------------------------------------------


def test_owner_can_list_pending_invitations(sandbox):
    issue(sandbox, email="pending-one@example.com", role="viewer")

    response = list_invitations(sandbox)

    assert response.status_code == 200
    emails = [item["email"] for item in response.json()]
    assert "pending-one@example.com" in emails


@pytest.mark.parametrize("role", ["viewer", "finance", "developer"])
def test_non_manager_cannot_list_pending_invitations(
    sandbox, role
):
    set_role(sandbox, sandbox["owner_id"], role=role)

    response = list_invitations(sandbox)

    assert response.status_code == 403


def test_accepted_and_revoked_invitations_are_not_listed(sandbox):
    issued = issue(sandbox, email="will-not-show@example.com")
    invitation_id = issued.json()["invitation_id"]

    with new_session(sandbox["connection"]) as db:
        with db.begin():
            record = db.get(
                OrganizationInvitation, invitation_id
            )
            record.revoked_at = datetime.now(timezone.utc)

    response = list_invitations(sandbox)

    assert response.status_code == 200
    emails = [item["email"] for item in response.json()]
    assert "will-not-show@example.com" not in emails


def test_listing_an_organization_you_do_not_belong_to_is_hidden(
    sandbox,
):
    login_as(sandbox, sandbox["outsider_email"], PASSWORD)

    response = list_invitations(
        sandbox, organization_id=sandbox["own_id"]
    )

    assert response.status_code == 404


def test_unauthenticated_listing_is_rejected(sandbox):
    sandbox["client"].cookies.clear()

    assert list_invitations(sandbox).status_code == 401


# ---------------------------------------------------------------
# Acceptance.
# ---------------------------------------------------------------


def test_accepting_a_valid_invitation_creates_membership(sandbox):
    issued = issue(
        sandbox,
        email=sandbox["recipient_email"],
        role="finance",
    )
    assert issued.status_code == 201

    token = sandbox["sender"].sent[0]["token"]

    login_as(sandbox, sandbox["recipient_email"], PASSWORD)

    response = accept(sandbox, token)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["organization_id"] == str(sandbox["own_id"])
    assert body["role"] == "finance"

    member = membership_of(sandbox, sandbox["recipient_id"])
    assert member is not None
    assert member["role"] == "finance"
    assert member["status"] == "active"


def test_accept_requires_csrf(sandbox):
    issued = issue(sandbox, email=sandbox["recipient_email"])
    token = sandbox["sender"].sent[0]["token"]

    login_as(sandbox, sandbox["recipient_email"], PASSWORD)

    response = accept(sandbox, token, csrf=False)

    assert response.status_code == 403
    assert membership_of(sandbox, sandbox["recipient_id"]) is None


def test_accepting_while_already_a_member_conflicts(sandbox):
    """The acceptance-side check, not the issuance-side one.

    A token issued while the recipient was not yet a member can
    still be presented after they became one some other way --
    added directly through the membership API, for instance --
    while the invitation itself was never revoked.
    """

    issued = issue(sandbox, email=sandbox["recipient_email"])
    assert issued.status_code == 201
    token = sandbox["sender"].sent[0]["token"]

    with new_session(sandbox["connection"]) as db:
        with db.begin():
            db.add(
                OrganizationMembership(
                    organization_id=sandbox["own_id"],
                    user_id=sandbox["recipient_id"],
                    role="viewer",
                    status="active",
                )
            )

    login_as(sandbox, sandbox["recipient_email"], PASSWORD)

    response = accept(sandbox, token)

    assert response.status_code == 409


def test_accepting_an_unknown_or_invalid_token_is_generic_404(
    sandbox,
):
    login_as(sandbox, sandbox["recipient_email"], PASSWORD)

    response = accept(sandbox, "z" * 48)

    assert response.status_code == 404
    assert "invalid or no longer available" in (
        response.json()["detail"]
    )


def test_unauthenticated_accept_is_rejected(sandbox):
    sandbox["client"].cookies.clear()

    response = accept(sandbox, "z" * 48)

    assert response.status_code == 401


def test_accept_does_not_consume_a_token_meant_for_someone_else(
    sandbox,
):
    issued = issue(
        sandbox,
        email=sandbox["recipient_email"],
        role="viewer",
    )
    assert issued.status_code == 201
    token = sandbox["sender"].sent[0]["token"]

    # The outsider is signed in under their own, different,
    # verified email -- not the invited address.
    login_as(sandbox, sandbox["outsider_email"], PASSWORD)

    response = accept(sandbox, token)

    assert response.status_code == 404
    assert membership_of(sandbox, sandbox["recipient_id"]) is None

    # The real recipient can still accept it afterwards.
    login_as(sandbox, sandbox["recipient_email"], PASSWORD)

    assert accept(sandbox, token).status_code == 200
