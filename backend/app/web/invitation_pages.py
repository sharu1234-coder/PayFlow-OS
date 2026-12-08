"""The invitation link, as the person who received it sees it.

Phase 7G.30. Pure rendering, like ``auth_pages`` and
``dashboard_pages``: every function here takes already-resolved
values and returns markup. Nothing reads a database, calls a
service, or makes a security decision -- that stays in
``app.api.invitation_pages``.

Why a standalone sheet, not the dashboard shell
================================================

The same reasoning ``app.web.auth_pages`` gives: whoever opens this
link may hold no membership in any organization yet, so there is
nothing for a navigation rail to link to.

Four states, not one
=====================

An invitation link is opened by four different people: someone with
no account yet, someone signed in as the right account, someone
signed in as the wrong one, and someone whose link no longer works
(expired, revoked, or already used). Each gets a distinct, honest
sentence -- never a single blurred "something went wrong", because
the brief this phase implements asks for exactly that distinction,
and a probe gains nothing from it that the token's own possession
did not already reveal.
"""

from __future__ import annotations

from app.web.layout import document, sandbox_bar
from app.web.render import Markup, html, join


__all__ = [
    "invitation_accepted_page",
    "invitation_landing_page",
]


SANDBOX_NOTE = (
    "Test data only. No money moves and no card is charged."
)

# Worded for the person who received the link, not for the column
# name a database happens to use for it.
STATUS_WORDS = {
    "expired": "This invitation has expired.",
    "revoked": "This invitation was withdrawn.",
    "accepted": "This invitation has already been used.",
}


def _sheet(*, title: str, description: str, body: Markup) -> Markup:
    return document(
        title=title,
        description=description,
        body=join([
            sandbox_bar(note=SANDBOX_NOTE),
            html('<main class="sheet stack">{}</main>', body),
        ]),
    )


def _unusable_page(*, status: str) -> Markup:
    body = html(
        '<div class="stamp stamp--refused">'
        '<p class="stamp__headline">{headline}</p>'
        '<p class="stamp__detail">Ask whoever invited you to send '
        "a new invitation if you still need access.</p>"
        "</div>",
        headline=STATUS_WORDS.get(
            status, "That invitation is invalid."
        ),
    )

    return _sheet(
        title="Invitation unavailable",
        description="This invitation link no longer works.",
        body=body,
    )


def invitation_landing_page(
    *,
    organization_name: str,
    email: str,
    role: str,
    status: str,
    viewer_state: str,
    token: str = "",
    login_href: str = "",
    viewer_email: str = "",
    csrf_token: str = "",
) -> Markup:
    """The page an invitation link's ``GET`` opens.

    ``viewer_state`` is one of:

    ``"ready"``
        Signed in as exactly the invited address. One button,
        carrying the token in a hidden field -- the same way
        ``verify_email_confirm_page`` carries a verification
        token, so a mail client's own link scanner or prefetcher
        can never accept on a visitor's behalf.
    ``"wrong_account"``
        Signed in, but not as ``email``. Nothing here can safely
        act on their behalf, so they are told what to do instead
        of being shown a dead end.
    ``"anonymous"``
        No session. Offered sign-in, which carries ``login_href``
        back to this exact page, and registration -- which does
        not, a known limitation this phase's report names rather
        than silently works around.
    """

    if status != "pending":
        return _unusable_page(status=status)

    description = f"Join {organization_name} on PayFlow as {role}."

    if viewer_state == "ready":
        # The token rides the form's own ``action`` query string,
        # not a hidden field: a signed-in session can still have
        # expired by the time this is submitted, and
        # ``require_dashboard_user``'s redirect-to-login-and-back
        # rebuilds ``next`` from the request's own URL -- which for
        # a ``POST`` has no body to read. Query string only, so
        # that reconstruction carries the token through unchanged
        # exactly as it already does for this same link's ``GET``.
        body = html(
            "<h1 class=\"main__title\">Join {organization}</h1>"
            '<p class="main__lede">You have been invited to join '
            "{organization} as {role}.</p>"
            '<form class="stack" method="post" '
            'action="/invitations/accept?token={token}">'
            '<input type="hidden" name="csrf_token" '
            'value="{csrf}">'
            '<button class="button" type="submit">Accept '
            "invitation</button>"
            "</form>",
            organization=organization_name,
            role=role,
            csrf=csrf_token,
            token=token,
        )

    elif viewer_state == "wrong_account":
        body = html(
            "<h1 class=\"main__title\">Wrong account signed in"
            "</h1>"
            '<p class="main__lede">This invitation is for '
            "{invited}, but you are signed in as {current}. Sign "
            "out of this browser and sign in as {invited} to "
            "accept it.</p>",
            invited=email,
            current=viewer_email,
        )

    else:
        body = html(
            "<h1 class=\"main__title\">Join {organization}</h1>"
            '<p class="main__lede">You have been invited to join '
            "{organization} as {role}. Sign in or create an "
            "account with {email} to accept.</p>"
            '<p class="act">'
            '<a class="button" href="{login_href}">Sign in</a>'
            "</p>"
            '<p class="act__note">New to PayFlow? '
            '<a href="/register">Create an account</a>, then open '
            "this link again to accept.</p>",
            organization=organization_name,
            role=role,
            email=email,
            login_href=login_href,
        )

    return _sheet(
        title=f"Join {organization_name}",
        description=description,
        body=body,
    )


def invitation_accepted_page(
    *, organization_name: str, role: str
) -> Markup:
    body = html(
        '<div class="stamp stamp--sealed">'
        '<p class="stamp__headline">You have joined {organization}'
        "</p>"
        '<p class="stamp__detail">You can now sign in and act as '
        "{role}.</p>"
        "</div>"
        '<p class="act">'
        '<a class="button" href="/dashboard">Go to dashboard</a>'
        "</p>",
        organization=organization_name,
        role=role,
    )

    return _sheet(
        title="Invitation accepted",
        description="You have joined a PayFlow organization.",
        body=body,
    )
