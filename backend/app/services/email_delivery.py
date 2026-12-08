import html
import smtplib
import ssl
from email.message import EmailMessage
from typing import Protocol

from app.core.config import get_settings
from app.core.origin_guard import source_origin


class VerificationEmailSender(Protocol):
    def send_verification(
        self,
        recipient: str,
        token: str,
    ) -> None:
        ...


class InvitationEmailSender(Protocol):
    def send_invitation(
        self,
        recipient: str,
        token: str,
        *,
        organization_name: str,
        inviter_email: str,
        role: str,
    ) -> None:
        ...


VERIFY_EMAIL_PATH = "/verify-email"

INVITATION_ACCEPT_PATH = "/invitations/accept"


def _verification_link(origin: str, token: str) -> str:
    return f"{origin}{VERIFY_EMAIL_PATH}?token={token}"


def _invitation_link(origin: str, token: str) -> str:
    return f"{origin}{INVITATION_ACCEPT_PATH}?token={token}"


def _plain_body(*, link: str | None, token: str) -> str:
    if link is None:
        return (
            "Welcome to PayFlow.\n\n"
            "Your email verification token is:\n\n"
            f"{token}\n\n"
            "This token expires in 24 hours. "
            "If you did not register, ignore this email.\n"
        )

    return (
        "Welcome to PayFlow.\n\n"
        "Confirm your email address by opening this link:\n\n"
        f"{link}\n\n"
        "If the link does not work, open the verification page "
        "and paste this code by hand:\n\n"
        f"{token}\n\n"
        "This link and code expire in 24 hours. "
        "If you did not create a PayFlow account, "
        "you can ignore this email.\n"
    )


def _html_body(*, link: str, token: str) -> str:
    # Inline styles only, no third-party resources, no tracking
    # pixel -- plain `app/web/design.py` tokens (`--ink`,
    # `--paper`, `--rule`), since an email client reads none of
    # that stylesheet.
    return (
        "<!DOCTYPE html><html><body style=\"margin:0;padding:32px "
        "16px;background:#F4F3EE;font-family:system-ui,"
        "-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,"
        "sans-serif;\">"
        "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" "
        "cellspacing=\"0\"><tr><td align=\"center\">"
        "<table role=\"presentation\" width=\"480\" cellpadding=\"0\" "
        "cellspacing=\"0\" style=\"max-width:480px;background:"
        "#FDFDFB;border:1px solid #DAD7CE;border-radius:3px;\">"
        "<tr><td style=\"padding:32px;\">"
        "<p style=\"margin:0 0 24px;font-size:13px;letter-spacing:"
        "0.04em;text-transform:uppercase;color:#4A5468;\">"
        "PayFlow</p>"
        "<h1 style=\"margin:0 0 16px;font-size:20px;color:"
        "#141B2D;\">Confirm your email address</h1>"
        "<p style=\"margin:0 0 24px;font-size:15px;line-height:"
        "1.5;color:#141B2D;\">Welcome to PayFlow. Press the "
        "button below to confirm this address and finish setting "
        "up your account.</p>"
        f"<p style=\"margin:0 0 24px;\"><a href=\"{link}\" "
        "style=\"display:inline-block;padding:12px 24px;"
        "background:#141B2D;color:#FDFDFB;text-decoration:none;"
        "border-radius:3px;font-size:15px;\">Confirm your email"
        "</a></p>"
        "<p style=\"margin:0 0 8px;font-size:13px;color:"
        "#4A5468;\">If the button does not work, open the "
        "verification page and paste this code by hand:</p>"
        "<p style=\"margin:0 0 24px;font-size:14px;font-family:"
        "ui-monospace,'SF Mono',Menlo,Consolas,monospace;color:"
        f"#141B2D;word-break:break-all;\">{token}</p>"
        "<p style=\"margin:0;font-size:13px;color:#4A5468;\">This "
        "link and code expire in 24 hours. If you did not create "
        "a PayFlow account, you can ignore this email.</p>"
        "</td></tr></table></td></tr></table></body></html>"
    )


def _invitation_plain_body(
    *,
    link: str | None,
    token: str,
    organization_name: str,
    inviter_email: str,
    role: str,
) -> str:
    invite_line = (
        f"{inviter_email} has invited you to join "
        f"{organization_name} on PayFlow as {role}.\n\n"
    )

    if link is None:
        return (
            invite_line
            + "Your invitation token is:\n\n"
            f"{token}\n\n"
            "This invitation expires in 7 days. If you were not "
            "expecting this, ignore this email.\n"
        )

    return (
        invite_line
        + "Accept the invitation by opening this link:\n\n"
        f"{link}\n\n"
        "If the link does not work, open the invitation page and "
        "paste this code by hand:\n\n"
        f"{token}\n\n"
        "This invitation expires in 7 days. If you were not "
        "expecting this, you can ignore this email.\n"
    )


def _invitation_html_body(
    *,
    link: str,
    token: str,
    organization_name: str,
    inviter_email: str,
    role: str,
) -> str:
    # Same inline-styles-only posture as `_html_body` above. Unlike
    # that function's `link`/`token` -- both system-generated from
    # a safe alphabet -- `organization_name` is a merchant-chosen
    # business name and `inviter_email` is another account's email,
    # so both are HTML-escaped before interpolation. `role` comes
    # from `INVITABLE_ROLES`, a closed set, but is escaped too
    # rather than relying on that staying true.
    organization_name = html.escape(organization_name)
    inviter_email = html.escape(inviter_email)
    role = html.escape(role)

    return (
        "<!DOCTYPE html><html><body style=\"margin:0;padding:32px "
        "16px;background:#F4F3EE;font-family:system-ui,"
        "-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,"
        "sans-serif;\">"
        "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" "
        "cellspacing=\"0\"><tr><td align=\"center\">"
        "<table role=\"presentation\" width=\"480\" cellpadding=\"0\" "
        "cellspacing=\"0\" style=\"max-width:480px;background:"
        "#FDFDFB;border:1px solid #DAD7CE;border-radius:3px;\">"
        "<tr><td style=\"padding:32px;\">"
        "<p style=\"margin:0 0 24px;font-size:13px;letter-spacing:"
        "0.04em;text-transform:uppercase;color:#4A5468;\">"
        "PayFlow</p>"
        "<h1 style=\"margin:0 0 16px;font-size:20px;color:"
        f"#141B2D;\">Join {organization_name} on PayFlow</h1>"
        "<p style=\"margin:0 0 24px;font-size:15px;line-height:"
        f"1.5;color:#141B2D;\">{inviter_email} has invited you to "
        f"join {organization_name} as {role}. Press the button "
        "below to accept.</p>"
        f"<p style=\"margin:0 0 24px;\"><a href=\"{link}\" "
        "style=\"display:inline-block;padding:12px 24px;"
        "background:#141B2D;color:#FDFDFB;text-decoration:none;"
        "border-radius:3px;font-size:15px;\">Accept invitation"
        "</a></p>"
        "<p style=\"margin:0 0 8px;font-size:13px;color:"
        "#4A5468;\">If the button does not work, open the "
        "invitation page and paste this code by hand:</p>"
        "<p style=\"margin:0 0 24px;font-size:14px;font-family:"
        "ui-monospace,'SF Mono',Menlo,Consolas,monospace;color:"
        f"#141B2D;word-break:break-all;\">{token}</p>"
        "<p style=\"margin:0;font-size:13px;color:#4A5468;\">This "
        "invitation expires in 7 days. If you were not expecting "
        "this, you can ignore this email.</p>"
        "</td></tr></table></td></tr></table></body></html>"
    )


class SmtpVerificationEmailSender:
    def __init__(
        self,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        from_email: str,
        verification_origin: str | None = None,
    ):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.from_email = from_email
        self.verification_origin = verification_origin

    def send_verification(
        self,
        recipient: str,
        token: str,
    ) -> None:
        message = EmailMessage()
        message["From"] = self.from_email
        message["To"] = recipient
        message["Subject"] = "Verify your PayFlow account"

        link = (
            _verification_link(self.verification_origin, token)
            if self.verification_origin is not None
            else None
        )

        message.set_content(_plain_body(link=link, token=token))

        if link is not None:
            message.add_alternative(
                _html_body(link=link, token=token),
                subtype="html",
            )

        context = ssl.create_default_context()

        with smtplib.SMTP(
            self.host,
            self.port,
            timeout=10,
        ) as smtp:
            smtp.ehlo()

            if not smtp.has_extn("starttls"):
                raise RuntimeError(
                    "SMTP server does not support STARTTLS"
                )

            smtp.starttls(context=context)
            smtp.ehlo()
            smtp.login(self.username, self.password)
            smtp.send_message(message)


class SmtpInvitationEmailSender:
    def __init__(
        self,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        from_email: str,
        invitation_origin: str | None = None,
    ):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.from_email = from_email
        self.invitation_origin = invitation_origin

    def send_invitation(
        self,
        recipient: str,
        token: str,
        *,
        organization_name: str,
        inviter_email: str,
        role: str,
    ) -> None:
        message = EmailMessage()
        message["From"] = self.from_email
        message["To"] = recipient
        message["Subject"] = f"Join {organization_name} on PayFlow"

        link = (
            _invitation_link(self.invitation_origin, token)
            if self.invitation_origin is not None
            else None
        )

        message.set_content(
            _invitation_plain_body(
                link=link,
                token=token,
                organization_name=organization_name,
                inviter_email=inviter_email,
                role=role,
            )
        )

        if link is not None:
            message.add_alternative(
                _invitation_html_body(
                    link=link,
                    token=token,
                    organization_name=organization_name,
                    inviter_email=inviter_email,
                    role=role,
                ),
                subtype="html",
            )

        context = ssl.create_default_context()

        with smtplib.SMTP(
            self.host,
            self.port,
            timeout=10,
        ) as smtp:
            smtp.ehlo()

            if not smtp.has_extn("starttls"):
                raise RuntimeError(
                    "SMTP server does not support STARTTLS"
                )

            smtp.starttls(context=context)
            smtp.ehlo()
            smtp.login(self.username, self.password)
            smtp.send_message(message)


def _resolve_public_origin(settings) -> str | None:
    """The configured origin for a link this process emails out, or
    ``None``.

    Shared by the verification and invitation senders below --
    both carry a link built the same way, from the same setting,
    under the same constraint. Deliberately reads only ``settings``
    -- never a request, so there is no ``Host`` header for an
    attacker to influence this with. Unset is a valid, honest
    answer ("no link, bare token only"); a value that cannot be
    parsed as a bare origin, or that is not HTTPS outside
    development, fails closed rather than silently falling back to
    a fake-looking hostname.
    """

    raw = settings.public_app_origin

    if not raw:
        return None

    origin = source_origin(raw)

    if origin is None:
        raise RuntimeError(
            "PUBLIC_APP_ORIGIN is not a valid http(s) origin"
        )

    if settings.app_env != "development" and not origin.startswith(
        "https://"
    ):
        raise RuntimeError(
            "PUBLIC_APP_ORIGIN must use HTTPS outside development"
        )

    return origin


def get_verification_sender() -> VerificationEmailSender | None:
    settings = get_settings()

    values = (
        settings.smtp_host,
        settings.smtp_username,
        settings.smtp_password,
        settings.smtp_from_email,
    )

    if not any(values):
        # No SMTP configuration means no email is sent.
        return None

    if not all(values):
        raise RuntimeError(
            "SMTP configuration is incomplete"
        )

    return SmtpVerificationEmailSender(
        host=settings.smtp_host,
        port=settings.smtp_port,
        username=settings.smtp_username,
        password=settings.smtp_password.get_secret_value(),
        from_email=settings.smtp_from_email,
        verification_origin=_resolve_public_origin(settings),
    )


def get_invitation_sender() -> InvitationEmailSender | None:
    settings = get_settings()

    values = (
        settings.smtp_host,
        settings.smtp_username,
        settings.smtp_password,
        settings.smtp_from_email,
    )

    if not any(values):
        # No SMTP configuration means no email is sent.
        return None

    if not all(values):
        raise RuntimeError(
            "SMTP configuration is incomplete"
        )

    return SmtpInvitationEmailSender(
        host=settings.smtp_host,
        port=settings.smtp_port,
        username=settings.smtp_username,
        password=settings.smtp_password.get_secret_value(),
        from_email=settings.smtp_from_email,
        invitation_origin=_resolve_public_origin(settings),
    )
