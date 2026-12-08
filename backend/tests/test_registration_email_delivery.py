import logging
import re
import secrets
import uuid

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.core.database import engine
from app.core.security import hash_secure_token
from app.main import app
from app.models import AuthToken, User
from app.services.email_delivery import (
    SmtpVerificationEmailSender,
    get_verification_sender,
)

from tests._settings_double import settings_double


class FakeSender:
    def __init__(self):
        self.sent = []
        self.fail = False

    def send_verification(self, recipient, token):
        self.sent.append((recipient, token))

        if self.fail:
            raise OSError("Simulated delivery failure")


@pytest.fixture
def registration_with_email():
    sender = FakeSender()

    with engine.connect() as connection:
        transaction = connection.begin()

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

            if transaction.is_active:
                transaction.rollback()


def payload():
    return {
        "email": f"email-{uuid.uuid4().hex}@example.com",
        "password": "Local-Testing-Password-2026!",
        "display_name": "Email Test User",
        "business_name": "Email Test Business",
    }


def test_registration_issues_and_sends_verification(
    registration_with_email,
):
    client, connection, sender = registration_with_email
    data = payload()

    response = client.post(
        "/api/v1/auth/register", json=data
    )

    assert response.status_code == 201, response.text
    assert response.json()["verification_delivery"] == "sent"
    assert len(sender.sent) == 1

    recipient, token = sender.sent[0]

    assert recipient == data["email"]
    assert token not in response.text

    with Session(bind=connection) as db:
        user = db.scalar(
            select(User).where(User.email == data["email"])
        )

        assert user is not None
        assert user.email_verified_at is None

        record = db.scalar(
            select(AuthToken).where(
                AuthToken.user_id == user.id
            )
        )

        assert record is not None
        assert record.token_hash == hash_secure_token(token)
        assert record.token_hash != token

    verify_response = client.post(
        "/api/v1/auth/verify-email",
        json={"token": token},
    )

    assert verify_response.status_code == 200
    assert verify_response.json() == {"status": "verified"}


def test_duplicate_registration_does_not_send_again(
    registration_with_email,
):
    client, _, sender = registration_with_email
    data = payload()

    assert client.post(
        "/api/v1/auth/register", json=data
    ).status_code == 201

    assert client.post(
        "/api/v1/auth/register", json=data
    ).status_code == 409

    assert len(sender.sent) == 1


def test_delivery_failure_keeps_account_unverified(
    registration_with_email,
):
    client, connection, sender = registration_with_email
    sender.fail = True
    data = payload()

    response = client.post(
        "/api/v1/auth/register", json=data
    )

    assert response.status_code == 201
    assert response.json()["verification_delivery"] == "failed"

    with Session(bind=connection) as db:
        user = db.scalar(
            select(User).where(User.email == data["email"])
        )

        assert user is not None
        assert user.email_verified_at is None


def test_unconfigured_delivery_issues_no_token(
    registration_with_email,
):
    client, connection, sender = registration_with_email

    app.dependency_overrides[get_verification_sender] = (
        lambda: None
    )

    data = payload()

    response = client.post(
        "/api/v1/auth/register", json=data
    )

    assert response.status_code == 201
    assert response.json()["verification_delivery"] == (
        "not_configured"
    )
    assert sender.sent == []

    with Session(bind=connection) as db:
        user = db.scalar(
            select(User).where(User.email == data["email"])
        )

        token_count = db.query(AuthToken).filter(
            AuthToken.user_id == user.id
        ).count()

        assert token_count == 0


def test_smtp_sender_requires_encrypted_connection(monkeypatch):
    events = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            assert host == "smtp.example.test"
            assert port == 587
            events.append("connected")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            events.append("ehlo")

        def has_extn(self, extension):
            assert extension == "starttls"
            return True

        def starttls(self, context):
            assert context is not None
            events.append("tls")

        def login(self, username, password):
            assert username == "test-user"
            assert password == "test-password"
            events.append("authenticated")

        def send_message(self, message):
            assert message["To"] == "merchant@example.com"
            assert "test-token" in message.get_content()
            events.append("sent")

    monkeypatch.setattr(
        "app.services.email_delivery.smtplib.SMTP",
        FakeSMTP,
    )

    sender = SmtpVerificationEmailSender(
        host="smtp.example.test",
        port=587,
        username="test-user",
        password="test-password",
        from_email="noreply@example.test",
    )

    sender.send_verification(
        "merchant@example.com",
        "test-token",
    )

    assert events.index("tls") < events.index("authenticated")
    assert events.index("authenticated") < events.index("sent")


# ---------------------------------------------------------------
# Phase 7G.27. The verification email's clickable link.
# ---------------------------------------------------------------


class _RecordingSMTP:
    """A FakeSMTP that records every message instead of asserting
    on one recipient, for the link-construction tests below."""

    def __init__(self, sink):
        self._sink = sink

    def __call__(self, host, port, timeout):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def ehlo(self):
        pass

    def has_extn(self, extension):
        return True

    def starttls(self, context):
        pass

    def login(self, username, password):
        pass

    def send_message(self, message):
        self._sink.append(message)


def test_smtp_sender_sends_plain_token_only_when_no_origin_configured(
    monkeypatch,
):
    """Preserves the exact pre-7G.27 shape when unset: no link,
    no HTML alternative, bare token only."""

    sent = []
    monkeypatch.setattr(
        "app.services.email_delivery.smtplib.SMTP",
        _RecordingSMTP(sent),
    )

    sender = SmtpVerificationEmailSender(
        host="smtp.example.test",
        port=587,
        username="test-user",
        password="test-password",
        from_email="noreply@example.test",
    )

    sender.send_verification("merchant@example.com", "test-token")

    assert len(sent) == 1
    message = sent[0]

    assert message.get_content_type() == "text/plain"
    assert "test-token" in message.get_content()
    assert "http" not in message.get_content()


def test_smtp_sender_includes_a_clickable_link_and_html_alternative_when_origin_configured(
    monkeypatch,
):
    sent = []
    monkeypatch.setattr(
        "app.services.email_delivery.smtplib.SMTP",
        _RecordingSMTP(sent),
    )

    sender = SmtpVerificationEmailSender(
        host="smtp.example.test",
        port=587,
        username="test-user",
        password="test-password",
        from_email="noreply@example.test",
        verification_origin="https://app.payflow.example",
    )

    sender.send_verification("merchant@example.com", "test-token")

    assert len(sent) == 1
    message = sent[0]
    expected_link = (
        "https://app.payflow.example/verify-email?token=test-token"
    )

    plain = message.get_body(
        preferencelist=("plain",)
    ).get_content()
    html = message.get_body(
        preferencelist=("html",)
    ).get_content()

    assert expected_link in plain
    assert "test-token" in plain
    assert f'href="{expected_link}"' in html
    assert "test-token" in html


def _smtp_double_settings(**overrides):
    values = {
        "app_env": "development",
        "smtp_host": "smtp.example.test",
        "smtp_port": 587,
        "smtp_username": "test-user",
        "smtp_password": SecretStr("test-password"),
        "smtp_from_email": "noreply@example.test",
    }
    values.update(overrides)
    return settings_double(**values)


def test_get_verification_sender_resolves_a_configured_origin(
    monkeypatch,
):
    monkeypatch.setattr(
        "app.services.email_delivery.get_settings",
        lambda: _smtp_double_settings(
            public_app_origin="http://localhost:8000",
        ),
    )

    sender = get_verification_sender()

    assert isinstance(sender, SmtpVerificationEmailSender)
    assert sender.verification_origin == "http://localhost:8000"


def test_get_verification_sender_rejects_a_malformed_public_app_origin(
    monkeypatch,
):
    monkeypatch.setattr(
        "app.services.email_delivery.get_settings",
        lambda: _smtp_double_settings(
            public_app_origin="not a url",
        ),
    )

    with pytest.raises(RuntimeError):
        get_verification_sender()


def test_get_verification_sender_requires_https_outside_development(
    monkeypatch,
):
    monkeypatch.setattr(
        "app.services.email_delivery.get_settings",
        lambda: _smtp_double_settings(
            app_env="production",
            public_app_origin="http://app.payflow.example",
        ),
    )

    with pytest.raises(RuntimeError):
        get_verification_sender()


def test_get_verification_sender_accepts_https_outside_development(
    monkeypatch,
):
    monkeypatch.setattr(
        "app.services.email_delivery.get_settings",
        lambda: _smtp_double_settings(
            app_env="production",
            public_app_origin="https://app.payflow.example",
        ),
    )

    sender = get_verification_sender()

    assert (
        sender.verification_origin
        == "https://app.payflow.example"
    )


@pytest.fixture
def registration_with_real_sender(monkeypatch):
    """Registration driven through the real SMTP sender, with SMTP
    delivery faked, to prove the verification link is built from
    configuration -- never from the request.
    """

    sent = []
    monkeypatch.setattr(
        "app.services.email_delivery.smtplib.SMTP",
        _RecordingSMTP(sent),
    )
    monkeypatch.setattr(
        "app.services.email_delivery.get_settings",
        lambda: _smtp_double_settings(
            public_app_origin="https://app.payflow.example",
        ),
    )

    with engine.connect() as connection:
        transaction = connection.begin()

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
                yield client, sent
        finally:
            app.dependency_overrides.pop(get_db, None)

            if transaction.is_active:
                transaction.rollback()


def test_registration_email_link_uses_configured_origin_not_the_host_header(
    registration_with_real_sender, caplog
):
    client, sent = registration_with_real_sender
    data = payload()

    with caplog.at_level(logging.DEBUG):
        response = client.post(
            "/api/v1/auth/register",
            json=data,
            headers={"Host": "evil.example"},
        )

    assert response.status_code == 201, response.text
    assert len(sent) == 1

    message = sent[0]
    plain = message.get_body(
        preferencelist=("plain",)
    ).get_content()
    html = message.get_body(
        preferencelist=("html",)
    ).get_content()

    assert (
        "https://app.payflow.example/verify-email?token="
        in plain
    )
    assert "evil.example" not in plain
    assert "evil.example" not in html

    token = re.search(r"token=(\S+)", plain).group(1)

    for record in caplog.records:
        assert token not in record.getMessage()
