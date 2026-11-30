import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.core.database import engine
from app.core.security import hash_password
from app.main import app
from app.models import User
from app.models.source_throttle import IDENTIFIER_SCOPE
from app.services.login_throttle import login_fingerprint
from app.services.source_throttle_store import TABLE as THROTTLE


PASSWORD = "PayFlow-Throttle-Test-2026!"
WRONG_PASSWORD = "Incorrect-Password-2026!"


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

        def override_db():
            with new_session(connection) as db:
                yield db

        app.dependency_overrides[get_db] = override_db

        try:
            with TestClient(app) as client:
                yield client, connection
        finally:
            app.dependency_overrides.pop(get_db, None)

            if outer.is_active:
                outer.rollback()


def create_user(connection, verified=True):
    email = f"throttle-{uuid.uuid4().hex}@example.com"

    with new_session(connection) as db:
        with db.begin():
            db.add(
                User(
                    email=email,
                    password_hash=hash_password(PASSWORD),
                    display_name="Throttle Test User",
                    email_verified_at=(
                        datetime.now(timezone.utc)
                        if verified else None
                    ),
                )
            )

    return email


def login(client, email, password=WRONG_PASSWORD):
    return client.post(
        "/api/v1/auth/login",
        json={
            "email": email,
            "password": password,
        },
    )


def failure_count(connection, email):
    """Count this identifier's recorded failures.

    Since Phase 7G.10 the limiter's counter lives in
    payflow.source_throttle_attempts, not in payflow.audit_events,
    which payflow_runtime deliberately cannot read. The forensic
    audit event is still written alongside; it is verified with
    the migrator identity in
    tests/test_login_throttle_privileges_postgres.py, because
    reading it requires a privilege the application does not have.

    `func.count()` names no column on purpose: the runtime role
    holds no privilege on `id`.
    """

    with new_session(connection) as db:
        return db.scalar(
            select(func.count())
            .select_from(THROTTLE)
            .where(
                THROTTLE.c.scope == IDENTIFIER_SCOPE,
                THROTTLE.c.fingerprint
                == login_fingerprint(email),
            )
        )


def test_correct_password_still_logs_in(sandbox):
    client, connection = sandbox
    email = create_user(connection)

    response = login(client, email, PASSWORD)

    assert response.status_code == 200
    assert "payflow_session" in response.cookies
    assert failure_count(connection, email) == 0


def test_sixth_failed_login_is_throttled(sandbox):
    client, connection = sandbox
    email = create_user(connection)

    for _ in range(5):
        response = login(client, email)
        assert response.status_code == 401

    blocked = login(client, email)

    assert blocked.status_code == 429
    assert blocked.headers["retry-after"] == "900"
    assert "set-cookie" not in blocked.headers
    assert failure_count(connection, email) == 5


def test_unknown_email_receives_same_throttle(sandbox):
    client, connection = sandbox
    email = f"unknown-{uuid.uuid4().hex}@example.com"

    for _ in range(5):
        assert login(client, email).status_code == 401

    response = login(client, email)

    assert response.status_code == 429
    assert failure_count(connection, email) == 5


def test_correct_password_cannot_bypass_lockout(sandbox):
    client, connection = sandbox
    email = create_user(connection)

    for _ in range(5):
        assert login(client, email).status_code == 401

    response = login(client, email, PASSWORD)

    assert response.status_code == 429
    assert "set-cookie" not in response.headers


def test_email_case_does_not_reset_attempts(sandbox):
    client, connection = sandbox
    email = create_user(connection)

    for _ in range(3):
        assert login(client, email.upper()).status_code == 401

    for _ in range(2):
        assert login(client, email).status_code == 401

    assert login(client, email.upper()).status_code == 429
    assert failure_count(connection, email) == 5


def test_one_identifier_does_not_block_another(sandbox):
    client, connection = sandbox
    first = create_user(connection)
    second = create_user(connection)

    for _ in range(5):
        assert login(client, first).status_code == 401

    assert login(client, first).status_code == 429

    response = login(client, second, PASSWORD)

    assert response.status_code == 200


def test_counter_row_contains_no_plain_credentials(sandbox):
    """The stored bucket key is an opaque digest.

    This used to assert on the audit row. The limiter's counter
    now lives in its own table, so the privacy property is
    asserted where the data actually is. The equivalent check on
    the audit event is in
    tests/test_login_throttle_privileges_postgres.py, which has
    the privilege to read it.
    """

    client, connection = sandbox
    email = create_user(connection)

    assert login(client, email).status_code == 401

    with new_session(connection) as db:
        rows = db.execute(
            select(THROTTLE.c.scope, THROTTLE.c.fingerprint)
            .where(
                THROTTLE.c.scope == IDENTIFIER_SCOPE,
                THROTTLE.c.fingerprint
                == login_fingerprint(email),
            )
        ).all()

        assert len(rows) == 1

        scope, fingerprint = rows[0]

        assert scope == IDENTIFIER_SCOPE
        assert len(fingerprint) == 32
        assert re.fullmatch(r"[0-9a-f]{32}", fingerprint)
        assert fingerprint != email
        assert email not in fingerprint
        assert email.split("@")[0] not in fingerprint
        assert WRONG_PASSWORD not in fingerprint

    # The whole table holds nothing but opaque buckets: no
    # column could carry an address or a password.
    assert set(THROTTLE.c.keys()) == {
        "id",
        "scope",
        "fingerprint",
        "occurred_at",
    }


# The sliding-window boundary test moved to
# tests/test_login_throttle_privileges_postgres.py.
#
# It has to seed a backdated attempt, and `occurred_at` is
# deliberately NOT writable by payflow_runtime, so the row
# cannot be created by this rollback-only fixture. Writing it
# needs the migrator identity and a commit, which that module
# has and this one does not. Withholding the column is the
# property that stops a caller backdating a row out of its own
# window, so the test moved rather than the grant widening.


def test_unverified_user_attempts_are_throttled(sandbox):
    client, connection = sandbox
    email = create_user(connection, verified=False)

    for _ in range(5):
        assert login(client, email, PASSWORD).status_code == 401

    assert login(client, email, PASSWORD).status_code == 429


def test_throttled_requests_do_not_append_failures(sandbox):
    client, connection = sandbox
    email = create_user(connection)

    for _ in range(5):
        assert login(client, email).status_code == 401

    before = failure_count(connection, email)

    for _ in range(2):
        assert login(client, email).status_code == 429

    assert before == 5
    assert failure_count(connection, email) == before
