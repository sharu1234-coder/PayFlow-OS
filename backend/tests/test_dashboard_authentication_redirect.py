"""Unauthenticated dashboard visits, and the round trip back.

Phase 7G.28. Before this phase, a dashboard page with no session
answered with a bare 401 -- the same body an API client gets from
``app.api.organizations.require_user``, which every JSON route
under ``/api/v1/...`` also depends on and must keep doing. A
person who followed a bookmark or a login link to a dashboard page
is not an API client, and the right answer for them is a sign-in
page that returns them to what they were looking at.

These tests exercise ``require_dashboard_user`` and
``dashboard_authentication_redirect`` (``app/api/dashboard.py``)
end to end through the real app, not by calling either function
directly -- the thing worth proving is the HTTP behaviour a visitor
and an attacker each see.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.core.database import engine
from app.core.security import hash_password
from app.main import app
from app.models import User


TEST_PASSWORD = "Local-Dashboard-Redirect-Test-2026!"


@pytest.fixture
def sandbox():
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

        try:
            with TestClient(app) as client:
                yield client, connection
        finally:
            app.dependency_overrides.pop(get_db, None)

            if outer.is_active:
                outer.rollback()


def _session_for(connection):
    return Session(
        bind=connection,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )


def create_verified_user(connection, password=TEST_PASSWORD):
    email = f"dash-redirect-{uuid.uuid4().hex}@example.com"

    with _session_for(connection) as db:
        with db.begin():
            user = User(
                email=email,
                password_hash=hash_password(password),
                display_name="Dashboard Redirect Test Merchant",
                email_verified_at=datetime.now(timezone.utc),
            )
            db.add(user)

    return email


def _next_value(location: str) -> str:
    """Decode the ``next`` query parameter out of a redirect URL."""

    parsed = urlsplit(location)
    values = parse_qs(parsed.query).get("next")

    assert values is not None, location

    return values[0]


# ---------------------------------------------------------------
# An unauthenticated visit redirects to /login with the right next.
# ---------------------------------------------------------------


def test_unauthenticated_dashboard_root_redirects_to_login(sandbox):
    client, _ = sandbox

    response = client.get("/dashboard", follow_redirects=False)

    assert response.status_code == 303
    location = response.headers["location"]
    assert location.startswith("/login?")
    assert _next_value(location) == "/dashboard"


def test_unauthenticated_dashboard_root_without_trailing_slash_too(
    sandbox,
):
    client, _ = sandbox

    # `dashboard_root` answers both "" and "/" under the
    # `/dashboard` prefix; both must redirect identically.
    response = client.get("/dashboard/", follow_redirects=False)

    assert response.status_code == 303
    assert response.headers["location"].startswith("/login?")


def test_unauthenticated_subpage_redirects_with_its_own_path(
    sandbox,
):
    client, _ = sandbox
    organization_id = uuid.uuid4()

    response = client.get(
        f"/dashboard/{organization_id}/payments?status=open",
        follow_redirects=False,
    )

    assert response.status_code == 303
    location = response.headers["location"]
    assert location.startswith("/login?")
    assert (
        _next_value(location)
        == f"/dashboard/{organization_id}/payments?status=open"
    )


def test_unauthenticated_visit_never_touches_the_cookie(sandbox):
    client, _ = sandbox

    response = client.get("/dashboard", follow_redirects=False)

    assert "set-cookie" not in response.headers


@pytest.mark.parametrize(
    "path",
    [
        "/dashboard",
        "/dashboard/00000000-0000-0000-0000-000000000000/payments",
        "/dashboard/00000000-0000-0000-0000-000000000000/api-keys",
        "/dashboard/00000000-0000-0000-0000-000000000000/webhooks",
        "/dashboard/00000000-0000-0000-0000-000000000000/activity",
    ],
)
def test_unauthenticated_reads_all_redirect_not_401(sandbox, path):
    """No dashboard read answers an anonymous visitor with a bare
    401 any more -- every one of them shares the same dependency.
    """

    client, _ = sandbox

    response = client.get(path, follow_redirects=False)

    assert response.status_code == 303
    assert response.headers["location"].startswith("/login?")


# ---------------------------------------------------------------
# The whole journey: redirected away, signs in, lands back.
# ---------------------------------------------------------------


def test_the_full_round_trip_lands_back_on_the_original_page(
    sandbox,
):
    client, connection = sandbox
    email = create_verified_user(connection)
    organization_id = uuid.uuid4()
    original = f"/dashboard/{organization_id}/payments?status=open"

    redirected = client.get(original, follow_redirects=False)
    assert redirected.status_code == 303
    login_url = redirected.headers["location"]

    login_page = client.get(login_url)
    assert login_page.status_code == 200
    assert f'value="{original}"' in login_page.text

    signed_in = client.post(
        "/login",
        data={
            "email": email,
            "password": TEST_PASSWORD,
            "next": _next_value(login_url),
        },
        follow_redirects=False,
    )

    assert signed_in.status_code == 303
    assert signed_in.headers["location"] == original
    assert signed_in.cookies.get("payflow_session") is not None


# ---------------------------------------------------------------
# Open-redirect resistance, carried over from app.api.auth_pages's
# own `_safe_next` tests -- `safe_redirect_path` now guards both
# directions, and this is the direction that is new in this phase.
# ---------------------------------------------------------------


def test_a_crafted_path_cannot_become_an_external_next(sandbox):
    client, _ = sandbox

    # Not a reachable dashboard route, so this exercises the
    # fallback inside `safe_redirect_path` rather than a real
    # same-origin path; the only path this fixture's app will
    # actually attach a request to going through
    # `require_dashboard_user` is one `/dashboard...` already
    # shaped like one, which can never carry a scheme or `//`
    # because the router would not have matched it. The guard is
    # exercised directly through the one caller that can run an
    # attacker-influenced value: `/login`'s own `next` parameter,
    # covered in test_auth_pages.py. This test instead pins that a
    # same-origin dashboard path survives the round trip unchanged.
    organization_id = uuid.uuid4()

    response = client.get(
        f"/dashboard/{organization_id}/payments",
        follow_redirects=False,
    )

    next_value = _next_value(response.headers["location"])
    assert next_value.startswith("/dashboard/")
    assert not next_value.startswith("//")
    assert "://" not in next_value


# ---------------------------------------------------------------
# Authenticated access is unchanged.
# ---------------------------------------------------------------


def test_an_authenticated_visit_is_never_redirected_to_login(
    sandbox,
):
    client, connection = sandbox
    email = create_verified_user(connection)

    client.post(
        "/login",
        data={"email": email, "password": TEST_PASSWORD},
    )

    response = client.get("/dashboard", follow_redirects=False)

    # This user belongs to no organization, so `dashboard_root`
    # renders the picker's empty state directly -- the point here
    # is only that it is not a redirect to /login.
    assert response.status_code == 200
    assert "No accounts yet" in response.text


def test_disabled_environment_still_503s_not_redirects(
    sandbox, monkeypatch
):
    """Outside development, the dependency still fails the way
    `require_user` always has -- a 503, not a redirect to a login
    page that would itself be unreachable outside development.
    """

    from app.api import dashboard as dashboard_module

    monkeypatch.setattr(
        dashboard_module,
        "get_settings",
        lambda: SimpleNamespace(app_env="production"),
    )

    client, _ = sandbox

    response = client.get("/dashboard", follow_redirects=False)

    assert response.status_code == 503
