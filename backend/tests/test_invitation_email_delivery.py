"""The invitation email: its two bodies, its link, and the one
escaping rule that makes the HTML body safe.

Phase 7G.30. No database -- this mirrors the offline half of
test_registration_email_delivery.py, against the invitation
sender instead of the verification one.
"""

from __future__ import annotations

import pytest
from pydantic import SecretStr

from app.services.email_delivery import (
    SmtpInvitationEmailSender,
    get_invitation_sender,
)

from tests._settings_double import settings_double


class _RecordingSMTP:
    """A FakeSMTP that records every message sent through it."""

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


def _sender(monkeypatch, **overrides):
    sent = []
    monkeypatch.setattr(
        "app.services.email_delivery.smtplib.SMTP",
        _RecordingSMTP(sent),
    )

    sender = SmtpInvitationEmailSender(
        host="smtp.example.test",
        port=587,
        username="test-user",
        password="test-password",
        from_email="noreply@example.test",
        **overrides,
    )

    return sender, sent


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
            assert message["To"] == "invitee@example.com"
            assert "test-token" in message.get_content()
            events.append("sent")

    monkeypatch.setattr(
        "app.services.email_delivery.smtplib.SMTP",
        FakeSMTP,
    )

    sender = SmtpInvitationEmailSender(
        host="smtp.example.test",
        port=587,
        username="test-user",
        password="test-password",
        from_email="noreply@example.test",
    )

    sender.send_invitation(
        "invitee@example.com",
        "test-token",
        organization_name="Anand & Co",
        inviter_email="owner@example.com",
        role="viewer",
    )

    assert events.index("tls") < events.index("authenticated")
    assert events.index("authenticated") < events.index("sent")


def test_subject_names_the_organization(monkeypatch):
    sender, sent = _sender(monkeypatch)

    sender.send_invitation(
        "invitee@example.com",
        "test-token",
        organization_name="Anand & Co",
        inviter_email="owner@example.com",
        role="viewer",
    )

    assert sent[0]["Subject"] == "Join Anand & Co on PayFlow"


def test_no_origin_configured_sends_a_bare_token_only(monkeypatch):
    sender, sent = _sender(monkeypatch)

    sender.send_invitation(
        "invitee@example.com",
        "test-token",
        organization_name="Anand & Co",
        inviter_email="owner@example.com",
        role="viewer",
    )

    assert len(sent) == 1
    message = sent[0]

    assert message.get_content_type() == "text/plain"
    assert "test-token" in message.get_content()
    assert "http" not in message.get_content()


def test_configured_origin_adds_a_clickable_link_and_html_part(
    monkeypatch,
):
    sender, sent = _sender(
        monkeypatch,
        invitation_origin="https://app.payflow.example",
    )

    sender.send_invitation(
        "invitee@example.com",
        "test-token",
        organization_name="Anand & Co",
        inviter_email="owner@example.com",
        role="viewer",
    )

    message = sent[0]
    expected_link = (
        "https://app.payflow.example/invitations/accept"
        "?token=test-token"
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
    assert "Anand &amp; Co" in html


def test_a_malicious_organization_name_is_escaped_in_html(
    monkeypatch,
):
    """The bug caught and fixed before this ever ran.

    A merchant chooses their own business name, and it is
    interpolated into an HTML email body. Unescaped, a name like
    this would execute in whatever reads the message as HTML --
    exactly the stored-XSS shape the Phase 7G.29 research flagged
    in a comparable payment-link page elsewhere in the industry.
    """

    sender, sent = _sender(
        monkeypatch,
        invitation_origin="https://app.payflow.example",
    )

    payload = '<script>alert(1)</script> & "quoted"'

    sender.send_invitation(
        "invitee@example.com",
        "test-token",
        organization_name=payload,
        inviter_email="attacker+<b>@example.com",
        role="viewer",
    )

    message = sent[0]
    html = message.get_body(
        preferencelist=("html",)
    ).get_content()
    plain = message.get_body(
        preferencelist=("plain",)
    ).get_content()

    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "<b>" not in html

    # The plain-text body needs no escaping -- it is never parsed
    # as markup -- so the organization name appears verbatim.
    assert payload in plain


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


def test_get_invitation_sender_resolves_a_configured_origin(
    monkeypatch,
):
    monkeypatch.setattr(
        "app.services.email_delivery.get_settings",
        lambda: _smtp_double_settings(
            public_app_origin="http://localhost:8000",
        ),
    )

    sender = get_invitation_sender()

    assert isinstance(sender, SmtpInvitationEmailSender)
    assert sender.invitation_origin == "http://localhost:8000"


def test_get_invitation_sender_rejects_a_malformed_public_app_origin(
    monkeypatch,
):
    monkeypatch.setattr(
        "app.services.email_delivery.get_settings",
        lambda: _smtp_double_settings(
            public_app_origin="not a url",
        ),
    )

    with pytest.raises(RuntimeError):
        get_invitation_sender()


def test_get_invitation_sender_requires_https_outside_development(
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
        get_invitation_sender()


def test_get_invitation_sender_accepts_https_outside_development(
    monkeypatch,
):
    monkeypatch.setattr(
        "app.services.email_delivery.get_settings",
        lambda: _smtp_double_settings(
            app_env="production",
            public_app_origin="https://app.payflow.example",
        ),
    )

    sender = get_invitation_sender()

    assert (
        sender.invitation_origin
        == "https://app.payflow.example"
    )


def test_get_invitation_sender_returns_none_when_unconfigured(
    monkeypatch,
):
    monkeypatch.setattr(
        "app.services.email_delivery.get_settings",
        lambda: _smtp_double_settings(
            smtp_host=None,
            smtp_username=None,
            smtp_password=None,
            smtp_from_email=None,
        ),
    )

    assert get_invitation_sender() is None


def test_get_invitation_sender_rejects_incomplete_configuration(
    monkeypatch,
):
    monkeypatch.setattr(
        "app.services.email_delivery.get_settings",
        lambda: _smtp_double_settings(smtp_username=None),
    )

    with pytest.raises(RuntimeError):
        get_invitation_sender()
