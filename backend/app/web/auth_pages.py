"""Sign-in, registration and email verification, as a merchant sees them.

Phase 7G.26. Pure rendering, like ``checkout_pages`` and
``dashboard_pages``: every function here takes already-resolved
values and returns markup. Nothing reads a database, calls a
service or makes a security decision -- that stays in
``app.api.auth_pages``, which calls the same account-creation,
authentication and verification logic the JSON API under
``/api/v1/auth`` already uses.

The gap this closes
====================

Registration, login, email verification and resend have existed
as a JSON API since early in the project, fully throttled and
fully tested, with no screen in front of any of them. A shop
owner with a browser and no API client had no way to use the
product the rest of this package renders. This module is that
screen, built from the same tokens, the same markup primitives and
the same "a plain form that works with JavaScript off" posture as
the rest of ``app.web``.

Why a standalone sheet, not the dashboard shell
================================================

The dashboard's ``.shell`` assumes an organization already exists
to navigate within. Nobody reaching these pages has signed in yet,
so they use the same single centred document the hosted checkout
uses -- ``.sheet`` -- rather than a navigation rail with nothing
yet to link to.

Why there is no CSRF token here
================================

Every dashboard mutation after this point carries one, because it
acts on an existing session. These four actions have no session to
act on yet: the JSON routes they mirror
(``/api/v1/auth/register``, ``/login``, ``/verify-email``,
``/resend-verification``) have never required one either, relying
instead on per-source rate limiting and a ``SameSite=Lax`` session
cookie that cannot be sent cross-site by the request that would
try to forge one. Adding a CSRF requirement here would be a new
security decision for this phase to own, not a gap in an old one.
"""

from __future__ import annotations

from app.web.layout import document, sandbox_bar
from app.web.render import Markup, attribute, html, join


__all__ = [
    "login_page",
    "register_page",
    "register_success_page",
    "resend_verification_page",
    "resend_verification_sent_page",
    "verify_email_confirm_page",
    "verify_email_paste_page",
    "verify_email_result_page",
]


SANDBOX_NOTE = (
    "Test data only. No money moves and no card is charged."
)


def _notice(message: str, *, tone: str) -> Markup:
    if not message:
        return Markup("")

    role = 'role="alert"' if tone == "refused" else 'role="status"'

    return html(
        '<p class="notice notice--{tone}" {role}>{message}</p>',
        tone=raw_tone(tone),
        role=raw_tone(role),
        message=message,
    )


def raw_tone(value: str) -> Markup:
    # `tone` and `role` are both literals chosen by this module,
    # never request data, so they are safe to mark raw -- doing it
    # through a named helper keeps the `html()` call above
    # escaping every *other* argument by default.
    return Markup(value)


def _field(
    *,
    label: str,
    name: str,
    type_: str,
    autocomplete: str,
    value: str = "",
    hint: str = "",
    required: bool = True,
) -> Markup:
    hint_markup = (
        html('<p class="field__hint">{}</p>', hint)
        if hint
        else Markup("")
    )

    return html(
        '<label class="field">'
        '<span class="field__label">{label}</span>'
        '<input type="{type}" name="{name}" value="{value}" '
        "autocomplete=\"{autocomplete}\"{required}>"
        "{hint}"
        "</label>",
        label=label,
        type=type_,
        name=name,
        value=value,
        autocomplete=autocomplete,
        required=attribute("required", required),
        hint=hint_markup,
    )


def _sheet(*, title: str, description: str, body: Markup) -> Markup:
    return document(
        title=title,
        description=description,
        body=join([
            sandbox_bar(note=SANDBOX_NOTE),
            html('<main class="sheet stack">{}</main>', body),
        ]),
    )


def _switch_link(*, prompt: str, href: str, label: str) -> Markup:
    return html(
        '<p class="act__note">{prompt} '
        '<a href="{href}">{label}</a></p>',
        prompt=prompt,
        href=href,
        label=label,
    )


def login_page(
    *,
    action_path: str = "/login",
    next_path: str = "/dashboard",
    prefill_email: str = "",
    error: str = "",
) -> Markup:
    """The sign-in form.

    The footer hint is static, not conditional on the error: the
    backend returns the same "Invalid email or password" message
    for a wrong password and for an unverified account, by
    design -- it must not let a login attempt confirm which
    account exists or how far its owner got through sign-up. So
    this page offers the resend link to everyone who sees an
    error, rather than guessing which case applies.
    """

    body = html(
        "<h1 class=\"main__title\">Sign in</h1>"
        '<p class="main__lede">Use the email and password you '
        "registered with.</p>"
        "{notice}"
        '<form class="stack" method="post" action="{action}">'
        '<input type="hidden" name="next" value="{next}">'
        "{email_field}"
        "{password_field}"
        '<button class="button" type="submit">Sign in</button>'
        "</form>"
        "{resend_hint}"
        "{register_hint}",
        notice=_notice(error, tone="refused"),
        action=action_path,
        next=next_path,
        email_field=_field(
            label="Email",
            name="email",
            type_="email",
            autocomplete="email",
            value=prefill_email,
        ),
        password_field=_field(
            label="Password",
            name="password",
            type_="password",
            autocomplete="current-password",
        ),
        resend_hint=_switch_link(
            prompt=(
                "Registered but never got a verification link, "
                "or it expired?"
            ),
            href="/resend-verification",
            label="Resend it",
        ),
        register_hint=_switch_link(
            prompt="New to PayFlow?",
            href="/register",
            label="Create an account",
        ),
    )

    return _sheet(
        title="Sign in",
        description="Sign in to the PayFlow merchant dashboard.",
        body=body,
    )


def register_page(
    *,
    action_path: str = "/register",
    error: str = "",
    business_name: str = "",
    display_name: str = "",
    email: str = "",
) -> Markup:
    body = html(
        "<h1 class=\"main__title\">Create your account</h1>"
        '<p class="main__lede">This creates both your sign-in and '
        "your business's organization. You will need to confirm "
        "your email before you can sign in.</p>"
        "{notice}"
        '<form class="stack" method="post" action="{action}">'
        "{business_field}"
        "{name_field}"
        "{email_field}"
        "{password_field}"
        '<button class="button" type="submit">'
        "Create account</button>"
        "</form>"
        "{login_hint}",
        notice=_notice(error, tone="refused"),
        action=action_path,
        business_field=_field(
            label="Business name",
            name="business_name",
            type_="text",
            autocomplete="organization",
            value=business_name,
        ),
        name_field=_field(
            label="Your name",
            name="display_name",
            type_="text",
            autocomplete="name",
            value=display_name,
        ),
        email_field=_field(
            label="Email",
            name="email",
            type_="email",
            autocomplete="email",
            value=email,
        ),
        password_field=_field(
            label="Password",
            name="password",
            type_="password",
            autocomplete="new-password",
            hint="At least 12 characters.",
        ),
        login_hint=_switch_link(
            prompt="Already have an account?",
            href="/login",
            label="Sign in",
        ),
    )

    return _sheet(
        title="Create your account",
        description="Register a new PayFlow merchant account.",
        body=body,
    )


def register_success_page(*, email: str) -> Markup:
    body = html(
        '<div class="stamp stamp--pending">'
        '<p class="stamp__headline">Check your email</p>'
        '<p class="stamp__detail">We sent a verification link to '
        "{email}. Open it and confirm to finish setting up your "
        "account -- you cannot sign in until you do.</p>"
        "</div>"
        "{resend_hint}",
        email=email,
        resend_hint=_switch_link(
            prompt="No email after a few minutes?",
            href="/resend-verification",
            label="Resend it",
        ),
    )

    return _sheet(
        title="Check your email",
        description="Confirm your email to finish registration.",
        body=body,
    )


def verify_email_paste_page(*, error: str = "") -> Markup:
    """No token in the link. Let a merchant paste one in by hand.

    The delivered email currently states the token as text rather
    than as a clickable link, so this is not a fallback for a rare
    case -- today, it is the only way this page is ever reached
    with a token the merchant typed themselves rather than one
    carried in the URL.
    """

    body = html(
        "<h1 class=\"main__title\">Confirm your email</h1>"
        '<p class="main__lede">Paste the verification token from '
        "your email below.</p>"
        "{notice}"
        '<form class="stack" method="post" '
        'action="/verify-email">'
        "{token_field}"
        '<button class="button" type="submit">Confirm</button>'
        "</form>",
        notice=_notice(error, tone="refused"),
        token_field=_field(
            label="Verification token",
            name="token",
            type_="text",
            autocomplete="one-time-code",
        ),
    )

    return _sheet(
        title="Confirm your email",
        description="Confirm your PayFlow account email address.",
        body=body,
    )


def verify_email_confirm_page(*, token: str) -> Markup:
    """A token arrived in the URL. One button, not an auto-submit.

    Verification is a state change, so it happens on a POST the
    merchant presses -- never on the GET a mail client's own link
    scanner or prefetcher might issue on their behalf.
    """

    body = html(
        "<h1 class=\"main__title\">Confirm your email</h1>"
        '<p class="main__lede">Press confirm to finish verifying '
        "your address.</p>"
        '<form class="stack" method="post" '
        'action="/verify-email">'
        '<input type="hidden" name="token" value="{token}">'
        '<button class="button" type="submit">Confirm</button>'
        "</form>",
        token=token,
    )

    return _sheet(
        title="Confirm your email",
        description="Confirm your PayFlow account email address.",
        body=body,
    )


def verify_email_result_page(*, verified: bool) -> Markup:
    if verified:
        stamp = html(
            '<div class="stamp stamp--sealed">'
            '<p class="stamp__headline">Email confirmed</p>'
            '<p class="stamp__detail">Your account is ready. '
            "You can sign in now.</p>"
            "</div>"
            '<p class="act">'
            '<a class="button" href="/login">Sign in</a></p>'
        )
    else:
        stamp = html(
            '<div class="stamp stamp--refused">'
            '<p class="stamp__headline">That link has expired or '
            "was already used</p>"
            '<p class="stamp__detail">Request a new verification '
            "link and try again.</p>"
            "</div>"
            "{resend_hint}",
            resend_hint=_switch_link(
                prompt="",
                href="/resend-verification",
                label="Resend the verification email",
            ),
        )

    return _sheet(
        title="Email confirmation",
        description="The result of your email confirmation.",
        body=stamp,
    )


def resend_verification_page(*, error: str = "") -> Markup:
    body = html(
        "<h1 class=\"main__title\">Resend verification email</h1>"
        '<p class="main__lede">Enter the email you registered '
        "with.</p>"
        "{notice}"
        '<form class="stack" method="post" '
        'action="/resend-verification">'
        "{email_field}"
        '<button class="button" type="submit">Send</button>'
        "</form>",
        notice=_notice(error, tone="refused"),
        email_field=_field(
            label="Email",
            name="email",
            type_="email",
            autocomplete="email",
        ),
    )

    return _sheet(
        title="Resend verification email",
        description="Request a new PayFlow email verification link.",
        body=body,
    )


def resend_verification_sent_page() -> Markup:
    """One sentence, regardless of what actually happened.

    The service behind this deliberately returns the same outcome
    whether the address exists, is already verified, or was rate
    limited -- so this page cannot say anything more specific
    without contradicting it and leaking exactly what the service
    was built not to.
    """

    body = html(
        '<div class="stamp stamp--pending">'
        '<p class="stamp__headline">Check your email</p>'
        '<p class="stamp__detail">If that address has an account '
        "waiting on verification, a new link is on its way.</p>"
        "</div>"
    )

    return _sheet(
        title="Check your email",
        description="A new verification link may be on its way.",
        body=body,
    )
