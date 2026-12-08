import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.core.database import engine
from app.core.security import hash_secure_token
from app.main import app
from app.models import AuthToken, User
from app.services.email_delivery import get_verification_sender
from tests._privileged_fixtures import (
    clear_source_throttle_since,
    delete_real_user,
)


class FakeSender:
    def __init__(self):
        self.sent = []
        self.fail = False

    def send_verification(self, recipient, token):
        if self.fail:
            raise OSError("Simulated email failure")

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


def new_session(connection):
    return Session(
        bind=connection,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )


def make_user(connection, verified=False):
    email = f"resend-{uuid.uuid4().hex}@example.com"

    with new_session(connection) as db:
        with db.begin():
            user = User(
                email=email,
                password_hash="isolated-test-hash",
                display_name="Resend Test",
            )

            if verified:
                user.email_verified_at = (
                    datetime.now(timezone.utc)
                )

            db.add(user)
            db.flush()
            user_id = user.id

    return user_id, email


def resend(client, email):
    return client.post(
        "/api/v1/auth/resend-verification",
        json={"email": email},
    )


def token_count(connection, user_id):
    with new_session(connection) as db:
        return db.scalar(
            select(func.count(AuthToken.id))
            .where(AuthToken.user_id == user_id)
        )


def test_resend_creates_hashed_token_and_sends(sandbox):
    client, connection, sender = sandbox
    user_id, email = make_user(connection)

    response = resend(client, email)

    assert response.status_code == 202
    assert response.json() == {"status": "accepted"}
    assert len(sender.sent) == 1

    recipient, raw_token = sender.sent[0]
    assert recipient == email
    assert raw_token not in response.text

    with new_session(connection) as db:
        record = db.scalar(
            select(AuthToken).where(
                AuthToken.user_id == user_id
            )
        )

        assert record is not None
        assert record.token_hash == hash_secure_token(raw_token)

    verification = client.post(
        "/api/v1/auth/verify-email",
        json={"token": raw_token},
    )

    assert verification.status_code == 200


def test_unknown_account_gets_generic_response(sandbox):
    client, _, sender = sandbox

    response = resend(
        client, f"unknown-{uuid.uuid4().hex}@example.com"
    )

    assert response.status_code == 202
    assert response.json() == {"status": "accepted"}
    assert sender.sent == []


def test_verified_account_cannot_request_new_token(sandbox):
    client, connection, sender = sandbox
    user_id, email = make_user(connection, verified=True)

    response = resend(client, email)

    assert response.status_code == 202
    assert response.json() == {"status": "accepted"}
    assert sender.sent == []
    assert token_count(connection, user_id) == 0


def test_immediate_resend_is_rate_limited(sandbox):
    client, connection, sender = sandbox
    user_id, email = make_user(connection)

    first = resend(client, email)
    second = resend(client, email)

    assert first.status_code == 202
    assert second.status_code == 202
    assert first.json() == second.json()
    assert len(sender.sent) == 1
    assert token_count(connection, user_id) == 1


def test_daily_token_limit(sandbox, monkeypatch):
    # CAUSE D (ci/known_failures.txt), Phase 7G.31: payflow_runtime
    # holds no privilege at all on auth_tokens.created_at, so this
    # test cannot seed five already-"recent" rows by writing that
    # column directly, as it previously did. The five prior
    # issuances are instead real, through the endpoint itself, each
    # just past the per-call cooldown -- moving the clock the
    # service reads for its own rate-limit checks (Approach C: no
    # row is backdated, no new production clock abstraction, and
    # ``app.services.verification_resend`` already binds its own
    # ``datetime`` name, so the test patches that name, not any
    # production code).
    #
    # Phase 7G.31.1 (F2): this monkeypatch moves only the clock
    # ``app.services.verification_resend`` reads for the
    # *per-account* cooldown/daily-cap logic under test here --
    # never ``app/services/surface_throttle.py``'s own, which
    # ``enforce_resend_verification_source_limit`` reads from the
    # real wall clock. ``app/api/auth.py``'s route never threads a
    # ``now`` into that call, so there is no production hook this
    # test could use to move it instead. Six real calls land within
    # real milliseconds of each other regardless of how far apart
    # the test's own narrative places them, so they trip the
    # unrelated per-source ceiling (``resend_verification_source``,
    # five per 600 real seconds) by themselves -- confirmed by
    # reproducing this test alone, with no other test in the file
    # run before or after it, and in both orders against
    # test_resend_source_limit_blocks_spreading_across_targets,
    # which neither affects nor is affected by it either way. Not
    # cross-test pollution: a same-test side effect from a rate
    # limiter this test does not intend to exercise at all.
    #
    # The fix needs this test's own user and every one of its six
    # calls to go through one real, separately-committing session
    # rather than this file's normal, rollback-safe ``sandbox``
    # fixture (unlike the single-call swap
    # test_verify_email_api.py::test_expired_token_is_rejected
    # uses): the per-source throttle's own row is only ever visible
    # to a second, independent connection -- including the
    # privileged one ``clear_source_throttle_since`` needs to clean
    # it up at all -- once it is genuinely committed, not merely
    # released to a savepoint still inside this sandbox's own,
    # always-rolled-back outer transaction. Confirmed directly: the
    # original attempt, calling ``clear_source_throttle_since``
    # against the plain ``sandbox`` override, found nothing to
    # delete and the test still failed. A real session for the
    # whole test makes the five AuthToken rows real too, so cleanup
    # afterward is this module's own ``delete_real_user``, not the
    # sandbox's usual rollback.
    client, _, sender = sandbox

    def commit_per_request_db():
        # Not pre-opened with its own ``with db.begin():`` here,
        # for the same reason test_verify_email_api.py's own swap
        # is not: the endpoint itself opens the transaction it
        # needs (app/api/auth.py's resend_verification calls
        # ``with db.begin():`` directly).
        with Session(bind=engine) as db:
            yield db

    original_override = app.dependency_overrides[get_db]
    app.dependency_overrides[get_db] = commit_per_request_db

    throttle_window_start = datetime.now(timezone.utc)
    user_id = None
    email = f"resend-daily-{uuid.uuid4().hex}@example.com"

    try:
        with Session(bind=engine) as db:
            with db.begin():
                user = User(
                    email=email,
                    password_hash="isolated-test-hash",
                    display_name="Resend Daily Limit Test",
                )
                db.add(user)
                db.flush()
                user_id = user.id

        base = datetime.now(timezone.utc)

        for i in range(5):
            monkeypatch.setattr(
                "app.services.verification_resend.datetime",
                SimpleNamespace(
                    now=(
                        lambda tz=None, _t=base
                        + timedelta(minutes=3 * i): _t
                    )
                ),
            )

            assert resend(client, email).status_code == 202

        monkeypatch.setattr(
            "app.services.verification_resend.datetime",
            SimpleNamespace(
                now=lambda tz=None, _t=base
                + timedelta(minutes=15): _t
            ),
        )

        # The five calls above are real now (see the function's
        # own docstring), so their source-throttle rows are real
        # too -- scrubbed here, before the sixth call, or the
        # sixth trips the unrelated per-source ceiling exactly as
        # it did before this fix existed.
        clear_source_throttle_since(
            "resend_verification_source", throttle_window_start
        )

        response = resend(client, email)

        assert response.status_code == 202
        assert len(sender.sent) == 5

        with Session(bind=engine) as db:
            assert (
                db.scalar(
                    select(func.count(AuthToken.id)).where(
                        AuthToken.user_id == user_id
                    )
                )
                == 5
            )
    finally:
        app.dependency_overrides[get_db] = original_override
        clear_source_throttle_since(
            "resend_verification_source", throttle_window_start
        )
        if user_id is not None:
            delete_real_user(user_id)


def test_delivery_failure_can_be_retried_after_cooldown(
    sandbox,
    monkeypatch,
):
    # CAUSE D (ci/known_failures.txt), Phase 7G.31: payflow_runtime
    # holds no privilege at all on auth_tokens.created_at, so this
    # test cannot backdate the token's row directly, as it
    # previously did. The cooldown elapsing is instead simulated by
    # moving the clock the service reads for its own check
    # (Approach C), not the row -- the real second row this test
    # then checks for is still written with its own real timestamp.
    client, connection, sender = sandbox
    user_id, email = make_user(connection)

    sender.fail = True
    first = resend(client, email)

    assert first.status_code == 202
    assert first.json() == {"status": "accepted"}
    assert token_count(connection, user_id) == 1

    later = datetime.now(timezone.utc) + timedelta(minutes=3)
    monkeypatch.setattr(
        "app.services.verification_resend.datetime",
        SimpleNamespace(now=lambda tz=None: later),
    )

    sender.fail = False
    second = resend(client, email)

    assert second.status_code == 202
    assert len(sender.sent) == 1
    assert token_count(connection, user_id) == 2


def test_unconfigured_sender_issues_no_token(sandbox):
    client, connection, sender = sandbox
    user_id, email = make_user(connection)

    app.dependency_overrides[get_verification_sender] = (
        lambda: None
    )

    response = resend(client, email)

    assert response.status_code == 202
    assert response.json() == {"status": "accepted"}
    assert sender.sent == []
    assert token_count(connection, user_id) == 0


def test_invalid_email_is_rejected(sandbox):
    client, _, _ = sandbox

    response = resend(client, "not-an-email")

    assert response.status_code == 422


def test_resend_source_limit_blocks_spreading_across_targets(
    sandbox,
):
    """Phase 7G.21. One address, many target emails.

    The existing per-account cooldown
    (``test_immediate_resend_is_rate_limited``) cannot see this:
    each call below names a different, never-before-seen email,
    so no per-account rule has anything to refuse. Only the new
    per-source tier sees the pattern and stops it, at the real
    configured ceiling of five per ten minutes.
    """

    client, connection, sender = sandbox

    for _ in range(5):
        _, email = make_user(connection)

        response = resend(client, email)

        assert response.status_code == 202

    throttled = resend(
        client, f"spread-{uuid.uuid4().hex}@example.com"
    )

    assert throttled.status_code == 429
    assert "Retry-After" in throttled.headers

    # Five distinct, real accounts, each actually sent to -- and
    # no sixth: the guard ran before the sixth request's lookup.
    assert len(sender.sent) == 5


def test_resend_disabled_in_production(sandbox, monkeypatch):
    client, _, sender = sandbox

    monkeypatch.setattr(
        "app.api.auth.get_settings",
        lambda: SimpleNamespace(app_env="production"),
    )

    response = resend(
        client, f"prod-{uuid.uuid4().hex}@example.com"
    )

    assert response.status_code == 503
    assert sender.sent == []
