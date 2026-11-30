"""The hosted checkout, as a payer sees it.

Phase 7G.16, items 3 and 4. Pure rendering: every function here
takes already-resolved values and returns markup. Nothing in this
module reads a database, a setting or a clock, so the pages are
testable without a server and a page cannot accidentally become
the place a decision is made.

What a payer is owed, and where each page says it
=================================================

**Who is being paid.** The business name, from the merchant
profile, at the top -- before the amount, because "who" changes
whether "how much" is acceptable. Escaped like everything else: a
business name is merchant-supplied text on a stranger's screen.

**How much, unambiguously.** The amount is the largest thing on
the page, with Indian digit grouping, tabular figures, the symbol
set smaller than the figure, and the ISO code spelled out
underneath. ``₹2,49,900.00`` and ``INR`` leave nothing to
infer.

**What state this payment is in, in words.** Never a colour
alone, never an icon alone. Three states and three sentences:

    succeeded   "Payment received."
    failed      "Payment declined. You have not been charged."
    processing  "Confirming your payment."

The middle one carries the reassurance a declined payer actually
needs, which is that no money left their account.

**What to do next.** Exactly one action per state. On an open
session, pay. On a settled one, return to the merchant if the
merchant gave somewhere to return to. On a pending one, check
again.

**That the amount is the whole amount.** The platform has no fee
model -- no column, no calculation, nothing on any request or
response -- so nothing is added at checkout. Saying so is the
point: a payment page silent about fees invites the assumption
that something is being taken. The sentence beside the button
names the figure again, because that is the moment a payer
decides.

**Who holds this page.** The colophon names PayFlow, because a
payer typing their details into a domain that is not the shop's
is entitled to know whose page it is.

What a payer is never shown
===========================

No exception text, no database detail, no internal identifier, no
provider name, and no part of any token. A payer seeing
"checkout session not found" learns the link does not work, which
is all that is theirs to know; whether it expired, was cancelled,
was superseded or never existed is a merchant's question, and the
merchant has a dashboard.

The error pages here are deliberately dull. A payment page that
renders a stack trace has already told an attacker more than the
payment was worth.
"""

from __future__ import annotations

from datetime import datetime

from app.web.layout import (
    PRODUCT_NAME,
    document,
    sandbox_bar,
    statement_row,
)
from app.web.money import format_amount, format_minor_units
from app.web.render import Markup, html, join


__all__ = [
    "STATE_PRESENTATION",
    "checkout_page",
    "expired_page",
    "receipt_page",
    "unavailable_page",
]


# Each payment state as a payer should read it: a headline that is
# a complete sentence, and a detail line that answers the question
# that state raises. The key is the stored attempt state; the
# `tone` selects the stamp colour.
#
# Written out rather than derived, because this is the text a
# person reads at the moment they are most anxious, and it should
# be edited deliberately.
STATE_PRESENTATION = {
    "succeeded": {
        "tone": "sealed",
        "headline": "Payment received.",
        "detail": (
            "This payment is complete. A record of it is on "
            "your receipt below."
        ),
    },
    "failed": {
        "tone": "refused",
        "headline": "Payment declined.",
        "detail": (
            "You have not been charged. You can ask the "
            "business for a new payment link and try again."
        ),
    },
    "processing": {
        "tone": "pending",
        "headline": "Confirming your payment.",
        "detail": (
            "We are waiting for confirmation. This page updates "
            "on its own, and nothing is charged twice if you "
            "reload it."
        ),
    },
    "created": {
        "tone": "pending",
        "headline": "Starting your payment.",
        "detail": "This takes a moment.",
    },
    "cancelled": {
        "tone": "refused",
        "headline": "Payment cancelled.",
        "detail": "You have not been charged.",
    },
    # Two states the first draft left to the generic fallback.
    # A payer who has something left to do should be told, and a
    # payer whose money is committed but not yet taken should not
    # be told it is complete.
    "requires_action": {
        "tone": "pending",
        "headline": "One more step is needed.",
        "detail": (
            "Your bank needs to confirm this payment. If you "
            "were sent somewhere to approve it, finish there "
            "and come back to this page."
        ),
    },
    "authorized": {
        "tone": "pending",
        "headline": "Payment approved.",
        "detail": (
            "Your bank has approved this payment and the "
            "business is completing it. Nothing further is "
            "needed from you."
        ),
    },
}

_FALLBACK_PRESENTATION = {
    "tone": "pending",
    "headline": "Checking your payment.",
    "detail": (
        "We are confirming the outcome with the payment "
        "provider."
    ),
}

SANDBOX_NOTE = (
    "This is a test payment. No money moves and no card is "
    "charged."
)


def _amount_block(
    minor_units: int,
    currency: str,
) -> Markup:
    """The hero. The one place this design spends boldness.

    The currency mark and the figure are separate elements so the
    stylesheet can set the mark smaller and align it to the
    figure's cap height, which is the relationship a well-set
    price has. Splitting them here rather than in CSS also means
    a screen reader is handed the whole amount as one phrase by
    the visually hidden label.
    """

    figure = format_minor_units(minor_units, currency)
    spoken = format_amount(minor_units, currency, symbol=False)

    from app.web.money import CURRENCY_SYMBOLS

    mark = CURRENCY_SYMBOLS.get(currency, "")

    return html(
        '<p class="sr-only">Amount to pay: {spoken}</p>'
        '<div class="amount" aria-hidden="true">'
        '<span class="amount__mark">{mark}</span>'
        '<span class="amount__value">{figure}</span>'
        "</div>"
        '<p class="amount__code">{currency}</p>',
        spoken=spoken,
        mark=mark,
        figure=figure,
        currency=currency,
    )


def _stamp(presentation: dict) -> Markup:
    return html(
        '<div class="stamp stamp--{tone}" role="status">'
        '<p class="stamp__headline">{headline}</p>'
        '<p class="stamp__detail">{detail}</p>'
        "</div>",
        tone=presentation["tone"],
        headline=presentation["headline"],
        detail=presentation["detail"],
    )


def _colophon() -> Markup:
    return html(
        '<footer class="colophon">'
        '<span><span class="colophon__mark">{product}</span> '
        "holds this page</span>"
        "<span>Sandbox environment</span>"
        "</footer>",
        product=PRODUCT_NAME,
    )


def _payee(business_name: str) -> Markup:
    return html(
        '<p class="payee">You are paying '
        '<strong class="payee__name">{}</strong></p>',
        business_name,
    )


def _minutes_left(expires_at: datetime, now: datetime) -> str:
    """How long is left, in words a person uses.

    Never a negative number and never a bare timestamp: a payer
    does not want to subtract a UTC offset from the current time
    under pressure.
    """

    remaining = int((expires_at - now).total_seconds())

    if remaining <= 0:
        return "now"

    if remaining < 90:
        return "in under a minute"

    minutes = remaining // 60

    if minutes < 60:
        return f"in {minutes} minutes"

    hours = minutes // 60

    if hours == 1:
        return "in about an hour"

    return f"in about {hours} hours"


def _return_link(return_url: str | None) -> Markup:
    """The way back, as a link a payer presses.

    Never an automatic redirect. Two reasons, and both matter:

    A payment page that bounces the instant a provider answers
    takes away the one screen that told the payer what happened,
    which is the screen they will want if the money is disputed.

    And an automatic redirect to a merchant-supplied URL makes
    this page a redirector on a payment provider's trusted
    domain, which is worth more to a phisher than most bugs in
    the payment path. ``validate_return_url`` already refuses the
    obvious abuses; not redirecting at all removes the primitive.

    ``rel="noreferrer"`` is belt and braces beside the
    ``Referrer-Policy: no-referrer`` header, because this URL is
    the one place a checkout token could leak to a third party.
    """

    if not return_url:
        return Markup("")

    return html(
        '<p class="act">'
        '<a class="button button--quiet" href="{url}" '
        'rel="noreferrer noopener">Return to the business</a>'
        "</p>",
        url=return_url,
    )


def checkout_page(
    *,
    business_name: str,
    order_reference: str,
    amount_minor_units: int,
    currency: str,
    expires_at: datetime,
    now: datetime,
    action_path: str,
    csrf_token: str,
    return_url: str | None = None,
    error: str | None = None,
) -> Markup:
    """The open session: one amount, one button.

    ``error`` is a message this module chose, never an exception
    string, and it appears above the action so a payer reads why
    the last press did nothing before pressing again.
    """

    pretty_amount = format_amount(amount_minor_units, currency)

    notice = (
        html(
            '<p class="notice notice--refused" role="alert">'
            "{}</p>",
            error,
        )
        if error
        else Markup("")
    )

    body = join([
        sandbox_bar(note=SANDBOX_NOTE),
        html(
            '<main class="sheet">'
            "{payee}"
            "{amount}"
            '<dl class="statement">{statement}</dl>'
            "{notice}"
            '<form class="act" method="post" action="{action}">'
            '<input type="hidden" name="csrf_token" '
            'value="{csrf}">'
            '<button class="button" type="submit">'
            "Pay {pretty}</button>"
            '<p class="act__note">{pretty} is the full amount. '
            "No fee is added. Nothing is charged until you press "
            "Pay, and you can close this page if you change your "
            "mind.</p>"
            "</form>"
            "{colophon}"
            "</main>",
            payee=_payee(business_name),
            amount=_amount_block(amount_minor_units, currency),
            statement=join([
                statement_row("Order", order_reference),
                statement_row("Amount", pretty_amount),
                statement_row(
                    "Link expires",
                    _minutes_left(expires_at, now),
                ),
            ]),
            notice=notice,
            action=action_path,
            csrf=csrf_token,
            pretty=pretty_amount,
            colophon=_colophon(),
        ),
    ])

    return document(
        title=f"Pay {business_name}",
        body=body,
        description=(
            f"Sandbox payment of {pretty_amount} to "
            f"{business_name}."
        ),
    )


def receipt_page(
    *,
    business_name: str,
    order_reference: str,
    amount_minor_units: int,
    currency: str,
    state: str,
    provider_reference: str | None,
    completed_at: datetime | None,
    status_path: str,
    return_url: str | None = None,
    live: bool = False,
) -> Markup:
    """The settled or in-flight session: what happened, in words.

    ``live`` renders the "Check again" action and arms the
    status poll. It is true only while the outcome can still
    change, so a finished payment is a static page that will not
    poll a server for the rest of the day.
    """

    presentation = STATE_PRESENTATION.get(
        state,
        _FALLBACK_PRESENTATION,
    )

    rows = [
        statement_row("Order", order_reference),
        statement_row(
            "Amount",
            format_amount(amount_minor_units, currency),
        ),
    ]

    if provider_reference:
        # The provider's own reference, shown because it is what a
        # payer quotes when they ring the business. Monospace
        # because they will read it out character by character.
        rows.append(
            statement_row(
                "Payment reference",
                html(
                    '<span class="mono">{}</span>',
                    provider_reference,
                ),
            )
        )

    if completed_at is not None:
        rows.append(
            statement_row(
                "Completed",
                completed_at.strftime("%d %b %Y, %H:%M UTC"),
            )
        )

    recheck = (
        html(
            '<p class="act">'
            '<a class="button button--quiet" href="{}">'
            "Check again</a></p>",
            status_path,
        )
        if live
        else Markup("")
    )

    body = join([
        sandbox_bar(note=SANDBOX_NOTE),
        html(
            '<main class="sheet">'
            "{payee}"
            "{stamp}"
            '<dl class="statement">{statement}</dl>'
            "{recheck}"
            "{back}"
            "{colophon}"
            "</main>",
            payee=_payee(business_name),
            stamp=_stamp(presentation),
            statement=join(rows),
            recheck=recheck,
            back=_return_link(return_url),
            colophon=_colophon(),
        ),
    ])

    return document(
        title=presentation["headline"].rstrip("."),
        body=body,
        with_script=live,
        refresh_to=status_path if live else None,
    )


def expired_page() -> Markup:
    """A link that does not work, and what to do about it.

    One page for every reason a link might not work: expired,
    cancelled, superseded, already used, never existed. A payer
    cannot act on the difference, and distinguishing them would
    let someone with a list of guesses learn which tokens once
    existed.

    An empty or broken state is a moment for direction, so this
    page says what to do rather than apologising.
    """

    body = join([
        sandbox_bar(note=SANDBOX_NOTE),
        html(
            '<main class="sheet">'
            '<div class="stamp" role="status">'
            '<p class="stamp__headline">'
            "This payment link no longer works.</p>"
            '<p class="stamp__detail">Payment links are valid '
            "for a short time and can only be used once. Ask "
            "the business for a new one.</p>"
            "</div>"
            "{colophon}"
            "</main>",
            colophon=_colophon(),
        ),
    ])

    return document(
        title="Payment link expired",
        body=body,
    )


def unavailable_page() -> Markup:
    """Checkout cannot run right now.

    Separate from ``expired_page`` because the advice differs: a
    payer should wait and retry rather than ask for a new link.
    Still says nothing about why.
    """

    body = join([
        sandbox_bar(note=SANDBOX_NOTE),
        html(
            '<main class="sheet">'
            '<div class="stamp stamp--pending" role="status">'
            '<p class="stamp__headline">'
            "Payments are briefly unavailable.</p>"
            '<p class="stamp__detail">Nothing has been charged. '
            "Wait a moment and reload this page; your payment "
            "link is still valid.</p>"
            "</div>"
            "{colophon}"
            "</main>",
            colophon=_colophon(),
        ),
    ])

    return document(
        title="Payments unavailable",
        body=body,
    )


def busy_page() -> Markup:
    """Too many requests from this caller, or for this session.

    Phase 7G.19. Separate from ``unavailable_page`` because the
    cause differs and so does the honest wording: nothing is
    broken, the link is fine, and waiting a moment will work.

    It says nothing about which limit was reached, how large it
    is, or how much of it is left. Those are the shape of the
    control, and a payer has no use for them; an automated
    client reads the interval from the ``Retry-After`` header,
    which is the place a client should read it from.
    """

    body = join([
        sandbox_bar(note=SANDBOX_NOTE),
        html(
            '<main class="sheet">'
            '<div class="stamp stamp--pending" role="status">'
            '<p class="stamp__headline">'
            "Just a moment.</p>"
            '<p class="stamp__detail">This page has been asked '
            "for several times in quick succession. Nothing has "
            "been charged and your payment link is still valid. "
            "Wait a few seconds and reload.</p>"
            "</div>"
            "{colophon}"
            "</main>",
            colophon=_colophon(),
        ),
    ])

    return document(
        title="Please wait a moment",
        body=body,
    )
