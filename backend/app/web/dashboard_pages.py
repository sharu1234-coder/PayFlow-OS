"""The merchant dashboard, as an operator sees it.

Phase 7G.16, items 1, 6 and 8. Pure rendering, like
``checkout_pages``: every function takes resolved values and
returns markup, reads no database and makes no decision.

The job this surface has
========================

One question, asked under pressure: **did that money arrive, and
if not, why.** Everything here is arranged around answering it,
which is why the payments view is a table and not a wall of
cards -- the operator is comparing rows, and comparison is what a
table is for.

Figures right-align with tabular numerals so a column of amounts
can be scanned, and Indian grouping means a lakh reads as a lakh.

Three things this dashboard shows that most do not
==================================================

**Both statuses.** An order carries a stored ``status`` and a
``derived_status`` computed from its payments. The table shows the
derived one and the detail page shows both, because if they ever
disagree an operator should see it rather than have one silently
preferred.

**Provenance on every transition.** The history on an order says
where each state change came from: ``provider_fetch`` for a
synchronous provider answer, ``provider_event`` for a verified
webhook. "It says succeeded" and "a signed provider delivery said
succeeded" are different facts, and a disputed payment turns on
the difference.

**Unresolved as its own state.** A payment whose outcome is
unknown is shown as unknown, in its own colour, with the sentence
that it needs a human. A dashboard that rendered it as either
success or failure would be lying at the one moment lying is
expensive.

Secrets
=======

A checkout URL and an API key each appear in exactly one response:
the one that created them. Both are rendered by a dedicated
"record this now" page rather than placed in a table, so there is
no listing that could leak one and no redirect that could put one
in a URL. ``CredentialSummary`` and ``CheckoutSessionSummary``
have no field that could carry either.
"""

from __future__ import annotations

from datetime import datetime

from app.payments.refund_policy import REFUND_REASON_VALUES
from app.web.layout import (
    PRODUCT_NAME,
    document,
    sandbox_bar,
    statement_row,
)
from app.web.money import format_amount
from app.web.render import Markup, html, join


__all__ = [
    "NAV",
    "ORDER_FILTERS",
    "REASON_WORDS",
    "ROLE_WORDS",
    "activity_page",
    "api_keys_page",
    "checkout_created_page",
    "confirm_revoke_page",
    "issued_key_page",
    "order_page",
    "organization_picker_page",
    "payments_page",
    "refunds_page",
    "team_page",
    "webhooks_page",
]


SANDBOX_NOTE = (
    "Test data only. No money moves and no card is charged."
)


# Label, path suffix. Named for what a merchant does, not for how
# the system is built: "Payments", not "Payment orders and
# attempts"; "Webhooks", not "Provider event inbox".
NAV = (
    ("Payments", "payments"),
    ("Refunds", "refunds"),
    ("Checkout links", "checkouts"),
    ("API keys", "api-keys"),
    ("Webhooks", "webhooks"),
    ("Activity", "activity"),
    ("Team", "team"),
)

# The roles an invitation or a role change may ever name. Never
# "owner": ownership has no second grant, only the one membership
# `merchant_registration.register_merchant_account` creates.
TEAM_ROLES = ("admin", "developer", "finance", "viewer")

# What each role can do, in one sentence, derived from
# `app.services.organization_rbac.ROLE_PERMISSIONS`. Shown beside
# the invite form so a choice is informed rather than a guess at
# what a label like "finance" implies.
ROLE_WORDS = {
    "admin": "Everything except billing.",
    "developer": (
        "API keys and payment data. Cannot manage the team."
    ),
    "finance": (
        "Payments, refunds and billing. Cannot manage the team."
    ),
    "viewer": "Read-only access to payments and reports.",
}

# The filters the payments table offers, as (label, value). The
# empty value means no filter.
ORDER_FILTERS = (
    ("All", ""),
    ("Awaiting payment", "open"),
    ("Paid", "paid"),
    ("Cancelled", "cancelled"),
)

# Which stamp colour a payment or order state earns. Absent from
# this map means the neutral grey, which is correct for a state
# whose meaning is "nothing has happened yet".
STATE_TONES = {
    "succeeded": "sealed",
    "paid": "sealed",
    # A checkout link that was used is a good outcome.
    "completed": "sealed",
    # Money is committed but not captured: not done, not failed.
    "authorized": "pending",
    # The payer has something left to do.
    "requires_action": "pending",
    "failed": "refused",
    "cancelled": "refused",
    "processing": "pending",
    "requires_reconciliation": "pending",
    # A refund's own pending state. Not "processing" or
    # "requires_reconciliation": a refund has its own lifecycle
    # (see `app/payments/refund_policy.py`) and the stored value
    # really is the literal string "pending".
    "pending": "pending",
}

# How a state is worded for a human. A stored value like
# `requires_reconciliation` is precise and unreadable; an operator
# needs the sentence.
STATE_WORDS = {
    "succeeded": "Paid",
    "failed": "Declined",
    "processing": "Confirming",
    "created": "Started",
    "cancelled": "Cancelled",
    "paid": "Paid",
    "open": "Awaiting payment",
    "requires_reconciliation": "Needs review",
    "unpaid": "Awaiting payment",
    # Checkout session statuses. Without these a table cell read
    # the raw stored value -- "completed" -- beside neighbours
    # reading title-case prose. Found by reading the rendered
    # markup the live test writes out.
    "completed": "Used",
    "expired": "Expired",
    # Two PaymentState members the first draft had no words for,
    # found by `test_no_page_renders_a_raw_stored_status`. Both
    # are reachable, so both needed wording a merchant can act
    # on rather than the stored token.
    "requires_action": "Waiting on payer",
    "authorized": "Authorized",
}


def _words(state: str) -> str:
    return STATE_WORDS.get(state, state.replace("_", " "))


def _tag(state: str) -> Markup:
    tone = STATE_TONES.get(state)

    return html(
        '<span class="tag{modifier}">{label}</span>',
        modifier=f" tag--{tone}" if tone else "",
        label=_words(state),
    )


# A refund's three states, worded for a merchant. Separate from
# `STATE_WORDS`: that vocabulary already uses "succeeded" to mean
# "Paid", which is the right word for a payment and the wrong one
# for a refund that succeeded in coming back.
REFUND_STATE_WORDS = {
    "pending": "Processing",
    "succeeded": "Refunded",
    "failed": "Not completed",
}

# Why a merchant said they were refunding. `REFUND_REASON_VALUES`
# is the closed vocabulary the database itself admits; this is
# only how each value reads to the merchant who chose it.
REASON_WORDS = {
    "requested_by_customer": "The customer asked for it",
    "duplicate": "Duplicate payment",
    "fraudulent": "Fraudulent",
    "order_cancelled": "Order cancelled",
    "service_not_delivered": "Service not delivered",
    "other": "Other",
}


def _refund_tag(state: str) -> Markup:
    tone = STATE_TONES.get(state)

    return html(
        '<span class="tag{modifier}">{label}</span>',
        modifier=f" tag--{tone}" if tone else "",
        label=REFUND_STATE_WORDS.get(
            state, state.replace("_", " ")
        ),
    )


def _moment(value: datetime | None) -> str:
    if value is None:
        return "—"

    return value.strftime("%d %b %Y, %H:%M UTC")


def _rail(
    *,
    organization_name: str,
    base: str,
    current: str,
) -> Markup:
    links = join([
        html(
            '<a class="rail__link" href="{href}"{current}>'
            "{label}</a>",
            href=f"{base}/{suffix}",
            current=(
                Markup(' aria-current="page"')
                if suffix == current
                else Markup("")
            ),
            label=label,
        )
        for label, suffix in NAV
    ])

    return html(
        '<nav class="rail" aria-label="Dashboard">'
        '<p class="rail__brand">{product}</p>'
        '<p class="rail__org">{organization}</p>'
        '<div class="rail__nav">{links}</div>'
        "</nav>",
        product=PRODUCT_NAME,
        organization=organization_name,
        links=links,
    )


def _shell(
    *,
    title: str,
    organization_name: str,
    base: str,
    current: str,
    heading: str,
    actions: Markup = Markup(""),
    body: Markup,
) -> Markup:
    return document(
        title=title,
        body=join([
            sandbox_bar(note=SANDBOX_NOTE),
            html(
                '<div class="shell">'
                "{rail}"
                '<main class="main">'
                '<div class="main__head">'
                '<h1 class="main__title">{heading}</h1>'
                "{actions}"
                "</div>"
                "{body}"
                "</main>"
                "</div>",
                rail=_rail(
                    organization_name=organization_name,
                    base=base,
                    current=current,
                ),
                heading=heading,
                actions=actions,
                body=body,
            ),
        ]),
    )


def _empty(title: str, body: str) -> Markup:
    """An empty screen is an invitation to act, not an apology."""

    return html(
        '<div class="empty">'
        '<p class="empty__title">{title}</p>'
        '<p class="empty__body">{body}</p>'
        "</div>",
        title=title,
        body=body,
    )


def _notice(message: str, *, tone: str = "") -> Markup:
    if not message:
        return Markup("")

    return html(
        '<p class="notice{modifier}" role="status">{message}</p>',
        modifier=f" notice--{tone}" if tone else "",
        message=message,
    )


def _csrf(token: str) -> Markup:
    return html(
        '<input type="hidden" name="csrf_token" value="{}">',
        token,
    )


# ---------------------------------------------------------------
# Organization picker.
# ---------------------------------------------------------------


def organization_picker_page(*, organizations) -> Markup:
    """Which account to work in.

    Shown when a user belongs to more than one, and when they
    belong to none -- where the empty state has to say what to do,
    because a merchant staring at an empty dashboard will
    otherwise conclude the product is broken.
    """

    if not organizations:
        body = _empty(
            "No accounts yet",
            "Your sign-in works, but it is not a member of any "
            "merchant account. Ask whoever runs your account to "
            "invite you, or register a new one.",
        )
    else:
        body = html(
            '<ul class="history">{items}</ul>',
            items=join([
                html(
                    '<li class="history__item">'
                    '<p class="history__what">'
                    '<a href="/dashboard/{slug}/payments">'
                    "{name}</a></p>"
                    '<span class="history__when">{role}</span>'
                    "</li>",
                    slug=item["id"],
                    name=item["name"],
                    role=item["role"],
                )
                for item in organizations
            ]),
        )

    return document(
        title="Choose an account",
        body=join([
            sandbox_bar(note=SANDBOX_NOTE),
            html(
                '<main class="sheet">'
                '<h1 class="main__title">Choose an account</h1>'
                "{body}"
                "</main>",
                body=body,
            ),
        ]),
    )


# ---------------------------------------------------------------
# Payments.
# ---------------------------------------------------------------


def payments_page(
    *,
    organization_name: str,
    base: str,
    orders,
    active_filter: str,
    csrf_token: str,
    notice: str = "",
    notice_tone: str = "",
) -> Markup:
    """The table an operator lives in, plus the way to add a row.

    The create-order form is on this page rather than behind a
    separate screen because creating an order is the first thing
    anyone does here, and a product whose first action is two
    clicks away reads as unfinished.
    """

    # Wrapped in `.filters`, which is what the stylesheet lays
    # out. The first draft emitted the links bare, so the flex
    # container and its gaps never applied and the filters ran
    # together as inline text. Found by reading the markup the
    # live test writes out, which is what that evidence is for.
    #
    # `role="group"` with a label, because a row of links that
    # narrows a table is a set rather than four unrelated links.
    filters = html(
        '<nav class="filters" aria-label="Filter by state">'
        "{items}</nav>",
        items=join([
            html(
                '<a class="filters__item" href="{href}"{current}>'
                "{label}</a>",
                href=(
                    f"{base}/payments?status={value}"
                    if value
                    else f"{base}/payments"
                ),
                current=(
                    Markup(' aria-current="true"')
                    if value == active_filter
                    else Markup("")
                ),
                label=label,
            )
            for label, value in ORDER_FILTERS
        ]),
    )

    if orders:
        rows = join([
            html(
                "<tr>"
                '<td><a href="{href}">{reference}</a></td>'
                '<td class="num">{amount}</td>'
                "<td>{state}</td>"
                '<td class="num">{payments}</td>'
                "<td>{review}</td>"
                "<td>{created}</td>"
                "</tr>",
                href=f"{base}/payments/{order['id']}",
                reference=order["reference"],
                amount=format_amount(
                    order["amount_minor_units"],
                    order["currency"],
                ),
                state=_tag(order["derived_status"]),
                payments=order["payment_count"],
                review=_needs_review_badge(order),
                created=_moment(order["created_at"]),
            )
            for order in orders
        ])

        table = html(
            '<div class="scroller">'
            "<table>"
            "<caption>{count} orders, newest first</caption>"
            "<thead><tr>"
            "<th>Order</th>"
            '<th class="num">Amount</th>'
            "<th>State</th>"
            '<th class="num">Payments</th>'
            "<th>Needs review</th>"
            "<th>Created</th>"
            "</tr></thead>"
            "<tbody>{rows}</tbody>"
            "</table>"
            "</div>",
            count=len(orders),
            rows=rows,
        )
    elif active_filter:
        table = _empty(
            "Nothing matches this filter",
            "No orders are in that state right now. Clear the "
            "filter to see everything.",
        )
    else:
        table = _empty(
            "No orders yet",
            "An order is the amount you want to collect. Create "
            "one below, then make a checkout link and open it to "
            "pay it yourself in the sandbox.",
        )

    # Phase 7G.24. A total across this page's orders, so backlog
    # is visible without opening each one. Two independent counts,
    # never added together: a payment the provider has not
    # confirmed and a refund it has not confirmed are different
    # facts about different money, and a merged number would blur
    # them into one the merchant could not act on.
    pending_initiation_total = sum(
        order["pending_initiation_count"] for order in orders
    )
    pending_reconciliation_total = sum(
        order["pending_reconciliation_count"] for order in orders
    )

    backlog_lines = []

    if pending_initiation_total > 0:
        backlog_lines.append(
            "{} payment(s) on this page have not been confirmed "
            "by the provider yet.".format(pending_initiation_total)
        )

    if pending_reconciliation_total > 0:
        backlog_lines.append(
            "{} refund(s) on this page are still awaiting "
            "provider confirmation.".format(
                pending_reconciliation_total
            )
        )

    backlog_notice = (
        _notice(" ".join(backlog_lines), tone="refused")
        if backlog_lines
        else Markup("")
    )

    form = html(
        '<form class="stack" method="post" '
        'action="{base}/payments">'
        "{csrf}"
        "<fieldset>"
        "<legend>New order</legend>"
        '<p class="field">'
        '<label class="field__label" for="reference">'
        "Your order reference</label>"
        '<input id="reference" name="merchant_order_reference" '
        'type="text" required maxlength="128" '
        'pattern="[A-Za-z0-9][A-Za-z0-9._:-]*" '
        'autocomplete="off" placeholder="INV-2026-0914">'
        '<span class="field__hint">Letters, digits and '
        ". _ : - only. Must be unique in this account.</span>"
        "</p>"
        '<p class="field">'
        '<label class="field__label" for="amount">'
        "Amount in paise</label>"
        '<input id="amount" name="amount_minor_units" '
        'type="number" required min="1" step="1" '
        'inputmode="numeric" placeholder="249900">'
        '<span class="field__hint">The smallest unit of the '
        "currency. 249900 is ₹2,499.00.</span>"
        "</p>"
        '<p class="field">'
        '<label class="field__label" for="currency">'
        "Currency</label>"
        '<input id="currency" name="currency" type="text" '
        'required value="INR" maxlength="3" pattern="[A-Z]{{3}}" '
        'autocomplete="off">'
        "</p>"
        '<p class="row-actions">'
        '<button class="button button--inline" type="submit">'
        "Create order</button></p>"
        "</fieldset>"
        "</form>",
        base=base,
        csrf=_csrf(csrf_token),
    )

    return _shell(
        title="Payments",
        organization_name=organization_name,
        base=base,
        current="payments",
        heading="Payments",
        body=join([
            _notice(notice, tone=notice_tone),
            backlog_notice,
            filters,
            table,
            form,
        ]),
    )


def _needs_review_badge(order) -> Markup:
    """One order's row, for the "Needs review" column.

    Two independent counts, shown as two independent lines rather
    than merged into one word: a payment and a refund the provider
    has not confirmed are different facts, and collapsing them
    would ask a merchant to click through to find out which.
    """

    lines = []

    if order["pending_initiation_count"] > 0:
        lines.append(
            "{} payment(s) unconfirmed".format(
                order["pending_initiation_count"]
            )
        )

    if order["pending_reconciliation_count"] > 0:
        lines.append(
            "{} refund(s) unconfirmed".format(
                order["pending_reconciliation_count"]
            )
        )

    if not lines:
        return Markup("")

    return html(
        '<span class="tag tag--pending">{label}</span>',
        label="; ".join(lines),
    )


def _refund_reason_options() -> Markup:
    return join([
        html(
            '<option value="{value}">{label}</option>',
            value=value,
            label=REASON_WORDS.get(value, value),
        )
        for value in REFUND_REASON_VALUES
    ])


def _refund_control(
    payment,
    *,
    base: str,
    order_id: str,
    csrf_token: str,
    can_refund: bool,
) -> Markup:
    """What a merchant sees under one payment, about refunding it.

    Only a succeeded attempt can be refunded (Phase 7G.17's own
    policy), so every other state renders nothing here -- the
    figures below would all read zero and add nothing a merchant
    needs. Three amounts, not one, because "refunded" and
    "settled" answer different questions: the first is what still
    counts against the balance, including a refund still in
    flight; the second is what the provider has actually
    confirmed. Showing only one would misstate the other.
    """

    if payment["status"] != "succeeded":
        return Markup("")

    backlog = payment["pending_reconciliation_count"]

    rows = [
        statement_row(
            "Refunded or pending",
            format_amount(
                payment["refunded_minor_units"],
                payment["currency"],
            ),
        ),
        statement_row(
            "Confirmed by provider",
            format_amount(
                payment["settled_minor_units"],
                payment["currency"],
            ),
        ),
        statement_row(
            "Still refundable",
            format_amount(
                payment["refundable_minor_units"],
                payment["currency"],
            ),
        ),
    ]

    if backlog > 0:
        # A `requires_reconciliation` reservation holds balance
        # with no row in the refunds table below to show for it
        # -- that row is written in a phase such a reservation
        # never reaches. Phase 7G.23, gap G31's remaining half:
        # this is the one durable, stated reason the three
        # figures above would otherwise not fully add up.
        rows.append(
            statement_row(
                "Awaiting the provider",
                "{} refund(s) not yet confirmed".format(backlog),
            )
        )

    facts = join(rows)

    retry = payment.get("pending_retry")

    if retry is not None:
        action = html(
            '<form class="stack" method="post" '
            'action="{base}/payments/{order_id}/attempts/'
            '{attempt_id}/refunds">'
            "{csrf}"
            '<input type="hidden" name="idempotency_key" '
            'value="{key}">'
            '<input type="hidden" name="amount_minor_units" '
            'value="{amount}">'
            '<input type="hidden" name="currency" '
            'value="{currency}">'
            '<input type="hidden" name="reason" value="{reason}">'
            '<p class="field__hint">The provider has not '
            "confirmed this refund yet. The amount stays held; "
            "nothing further is sent until you check again.</p>"
            '<p class="row-actions">'
            '<button class="button button--inline" '
            'type="submit">Check again</button></p>'
            "</form>",
            base=base,
            order_id=order_id,
            attempt_id=payment["attempt_id"],
            csrf=_csrf(csrf_token),
            key=retry["idempotency_key"],
            amount=retry["amount_minor_units"],
            currency=retry["currency"],
            reason=retry["reason"],
        )
    elif payment["refundable_minor_units"] <= 0:
        action = Markup("")
    elif not can_refund:
        action = _notice(
            "Refunding this payment needs the owner, admin or "
            "finance role. Ask someone with one of those roles."
        )
    else:
        action = html(
            '<form class="stack" method="post" '
            'action="{base}/payments/{order_id}/attempts/'
            '{attempt_id}/refunds">'
            "{csrf}"
            '<input type="hidden" name="refund_nonce" '
            'value="{nonce}">'
            '<input type="hidden" name="currency" '
            'value="{currency}">'
            "<fieldset>"
            "<legend>Refund this payment</legend>"
            '<p class="field">'
            '<label class="field__label" '
            'for="refund-amount-{attempt_id}">'
            "Refund amount in paise</label>"
            '<input id="refund-amount-{attempt_id}" '
            'name="amount_minor_units" type="number" required '
            'min="1" max="{max_amount}" step="1" '
            'inputmode="numeric" value="{max_amount}">'
            '<span class="field__hint">Up to {refundable}, '
            "what is still refundable on this payment.</span>"
            "</p>"
            '<p class="field">'
            '<label class="field__label" '
            'for="refund-reason-{attempt_id}">'
            "Why you are refunding</label>"
            '<select id="refund-reason-{attempt_id}" '
            'name="reason" required>{reasons}</select>'
            "</p>"
            '<p class="row-actions">'
            '<button class="button button--inline" '
            'type="submit">Refund this payment</button></p>'
            "</fieldset></form>",
            base=base,
            order_id=order_id,
            attempt_id=payment["attempt_id"],
            csrf=_csrf(csrf_token),
            nonce=payment["refund_nonce"],
            currency=payment["currency"],
            max_amount=payment["refundable_minor_units"],
            refundable=format_amount(
                payment["refundable_minor_units"],
                payment["currency"],
            ),
            reasons=_refund_reason_options(),
        )

    return join([
        html('<dl class="statement">{}</dl>', facts),
        action,
    ])


def _refunds_table(refunds, *, base: str, order_id: str,
                    csrf_token: str) -> Markup:
    rows = join([
        html(
            "<tr>"
            '<td class="num">{amount}</td>'
            "<td>{state}</td>"
            "<td>{reason}</td>"
            "<td>{created}</td>"
            "<td>{completed}</td>"
            "<td>{actions}</td>"
            "</tr>",
            amount=format_amount(
                row["amount_minor_units"], row["currency"]
            ),
            state=_refund_tag(row["status"]),
            reason=REASON_WORDS.get(row["reason"], row["reason"]),
            created=_moment(row["created_at"]),
            completed=_moment(row["completed_at"]),
            actions=(
                html(
                    '<form method="post" '
                    'action="{base}/payments/{order_id}/'
                    'refunds/{rid}/synchronize">'
                    "{csrf}"
                    '<button class="button button--quiet '
                    'button--inline" type="submit">'
                    "Synchronize</button></form>",
                    base=base,
                    order_id=order_id,
                    rid=row["id"],
                    csrf=_csrf(csrf_token),
                )
                if row["status"] == "pending"
                else Markup("—")
            ),
        )
        for row in refunds
    ])

    return html(
        '<div class="stack">'
        '<h2 class="main__title">Refunds</h2>'
        '<div class="scroller"><table>'
        "<caption>{count} refunds for this order, newest "
        "first. A pending one can be synchronized against "
        "verified provider events already on file.</caption>"
        '<thead><tr><th class="num">Amount</th><th>State</th>'
        "<th>Reason</th><th>Requested</th><th>Completed</th>"
        "<th>Actions</th></tr></thead>"
        "<tbody>{rows}</tbody></table></div></div>",
        count=len(refunds),
        rows=rows,
    )


def order_page(
    *,
    organization_name: str,
    base: str,
    order,
    payments,
    sessions,
    refunds,
    can_refund: bool,
    csrf_token: str,
    notice: str = "",
    notice_tone: str = "",
) -> Markup:
    """One order: what it is, what happened, and what to do next.

    The payment history is the point of this page. Each transition
    says where it came from, because "succeeded" and "a verified
    provider delivery said succeeded" are different facts.
    """

    rows = [
        statement_row("Your reference", order["reference"]),
        statement_row(
            "Amount",
            format_amount(
                order["amount_minor_units"],
                order["currency"],
            ),
        ),
        # Stated rather than omitted. A merchant reading an
            # amount needs to know whether anything was taken
            # out of it, and "nothing, and here is why" is an
            # answer where silence is not.
        statement_row(
            "Fees deducted",
            "None. This platform has no fee model yet.",
        ),
        statement_row("Stored status", _tag(order["status"])),
        statement_row(
            "Status from payments",
            _tag(order["derived_status"]),
        ),
        statement_row("Created", _moment(order["created_at"])),
    ]

    if order["status"] != order["derived_status"]:
        disagreement = _notice(
            "The stored status and the status computed from this "
            "order's payments disagree. Both are shown above. "
            "Nothing has been hidden, and this needs review.",
            tone="refused",
        )
    else:
        disagreement = Markup("")

    pending_initiation = order["pending_initiation_count"]

    if pending_initiation > 0:
        awaiting_payment = _notice(
            "{} payment attempt(s) on this order have not been "
            "confirmed by the provider yet. The outcome is "
            "unknown -- this is not the same as a failed "
            "payment, and nothing here assumes it is. No new "
            "attempt is needed: the payer retrying the same "
            "checkout link, or your own next request with the "
            "same reference, resolves it automatically once the "
            "provider answers.".format(pending_initiation),
            tone="refused",
        )
    else:
        awaiting_payment = Markup("")

    if payments:
        history = join([
            html(
                '<div class="stack">'
                # h2, not h3: the page's h1 is the order, and
                # skipping a level breaks the document outline a
                # screen reader navigates by.
                '<h2 class="main__title">'
                "Payment {number} — {state}</h2>"
                '<dl class="statement">{facts}</dl>'
                '<ul class="history">{transitions}</ul>'
                "{refund}"
                "</div>",
                number=payment["attempt_number"],
                state=_words(payment["status"]),
                refund=_refund_control(
                    payment,
                    base=base,
                    order_id=order["id"],
                    csrf_token=csrf_token,
                    can_refund=can_refund,
                ),
                facts=join([
                    statement_row(
                        "Provider reference",
                        html(
                            '<span class="mono">{}</span>',
                            payment["provider_payment_id"]
                            or "—",
                        ),
                    ),
                    statement_row(
                        "State",
                        _tag(payment["status"]),
                    ),
                    statement_row(
                        "Started",
                        _moment(payment["created_at"]),
                    ),
                ]),
                transitions=join([
                    html(
                        '<li class="history__item">'
                        '<p class="history__what">'
                        "{from_state} → {to_state}"
                        '<br><span class="history__why">'
                        "From {trigger}: {reason}</span></p>"
                        '<span class="history__when">{when}'
                        "</span></li>",
                        from_state=_words(item["from_status"]),
                        to_state=_words(item["to_status"]),
                        trigger=item["trigger"],
                        reason=item["reason"],
                        when=_moment(item["occurred_at"]),
                    )
                    for item in payment["transitions"]
                ])
                or html(
                    '<li class="history__item">'
                    '<p class="history__what">'
                    "No transitions recorded.</p></li>"
                ),
            )
            for payment in payments
        ])
    elif pending_initiation > 0:
        # Not "No payment attempted yet": one was, and the notice
        # above already says so. This empty state would otherwise
        # contradict it, telling the merchant to make a link when
        # one was already used.
        history = _empty(
            "Waiting on the provider",
            "A payment was attempted and the provider has not "
            "confirmed it yet. Nothing more to do here until it "
            "resolves -- see the notice above.",
        )
    else:
        history = _empty(
            "No payment attempted yet",
            "Make a checkout link below and open it to pay this "
            "order. Every attempt, and every state change with "
            "where it came from, appears here.",
        )

    if sessions:
        session_rows = join([
            html(
                "<tr>"
                "<td>{state}</td>"
                "<td>{created}</td>"
                "<td>{expires}</td>"
                "<td>{via}</td>"
                "</tr>",
                state=_tag(
                    "expired"
                    if session["expired"]
                    else session["status"]
                ),
                created=_moment(session["created_at"]),
                expires=_moment(session["expires_at"]),
                via=session["created_via"],
            )
            for session in sessions
        ])

        session_table = html(
            '<div class="scroller"><table>'
            "<caption>Checkout links for this order. A link's "
            "URL is shown once, when it is created.</caption>"
            "<thead><tr><th>State</th><th>Created</th>"
            "<th>Expires</th><th>Made from</th></tr></thead>"
            "<tbody>{rows}</tbody></table></div>",
            rows=session_rows,
        )
    else:
        session_table = Markup("")

    refund_table = (
        _refunds_table(
            refunds,
            base=base,
            order_id=order["id"],
            csrf_token=csrf_token,
        )
        if refunds
        else Markup("")
    )

    checkout_form = (
        html(
            '<form class="stack" method="post" '
            'action="{base}/payments/{order_id}/checkouts">'
            "{csrf}"
            "<fieldset>"
            "<legend>New checkout link</legend>"
            '<p class="field">'
            '<label class="field__label" for="lifetime">'
            "Valid for, in minutes</label>"
            '<input id="lifetime" name="lifetime_minutes" '
            'type="number" value="30" min="5" max="1440" '
            'step="1" inputmode="numeric">'
            "</p>"
            '<p class="field">'
            '<label class="field__label" for="return_url">'
            "Send the payer back to</label>"
            '<input id="return_url" name="return_url" '
            'type="url" maxlength="512" '
            'placeholder="https://your-shop.example/thanks">'
            '<span class="field__hint">Optional. HTTPS only. '
            "Shown as a button the payer presses, never as an "
            "automatic redirect.</span>"
            "</p>"
            '<p class="field field--check">'
            '<label class="field__label" '
            'for="replace_active_session">'
            '<input id="replace_active_session" '
            'name="replace_active_session" type="checkbox" '
            'value="on"> '
            "Replace the existing link</label>"
            '<span class="field__hint">Only needed if this order '
            "already has a link that still works. Ticking this "
            "stops that link working immediately, including for "
            "a payer who has it open.</span>"
            "</p>"
            '<p class="row-actions">'
            '<button class="button button--inline" '
            'type="submit">Create checkout link</button></p>'
            '<p class="field__hint">An order can have one '
            "working link at a time. If one is still valid, "
            "creating another is refused unless you tick the "
            "box above.</p>"
            "</fieldset>"
            "</form>",
            base=base,
            order_id=order["id"],
            csrf=_csrf(csrf_token),
        )
        if order["status"] == "open"
        else _notice(
            "This order is "
            f"{_words(order['status']).lower()}, so it cannot "
            "take a new checkout link."
        )
    )

    return _shell(
        title=f"Order {order['reference']}",
        organization_name=organization_name,
        base=base,
        current="payments",
        heading=f"Order {order['reference']}",
        actions=html(
            '<a class="button button--quiet button--inline" '
            'href="{base}/payments">All payments</a>',
            base=base,
        ),
        body=join([
            _notice(notice, tone=notice_tone),
            disagreement,
            awaiting_payment,
            html(
                '<dl class="statement">{}</dl>',
                join(rows),
            ),
            history,
            refund_table,
            session_table,
            checkout_form,
        ]),
    )


def checkout_created_page(
    *,
    organization_name: str,
    base: str,
    order_reference: str,
    order_id: str,
    checkout_url: str,
    expires_at: datetime,
    superseded: int,
) -> Markup:
    """The checkout URL, shown once.

    A dedicated page rather than a row in a table, because the URL
    is the payment authority and this is the only response that
    will ever contain it. Rendered from the POST directly, so it
    is never placed in a redirect's ``Location`` header or in the
    browser's address bar.
    """

    superseded_note = (
        _notice(
            "The link that was open for this order has been "
            "cancelled. Only the link below works now."
        )
        if superseded
        else Markup("")
    )

    return _shell(
        title="Checkout link created",
        organization_name=organization_name,
        base=base,
        current="payments",
        heading="Checkout link created",
        body=join([
            html(
                '<div class="reveal">'
                '<p class="reveal__title">'
                "Send this link to your payer</p>"
                '<p class="reveal__body">This is the only time '
                "it is shown. It is not stored anywhere we can "
                "read, so if you lose it, create another link."
                "</p>"
                '<p class="reveal__secret">{url}</p>'
                "</div>",
                url=checkout_url,
            ),
            superseded_note,
            html(
                '<dl class="statement">{}</dl>',
                join([
                    statement_row("Order", order_reference),
                    statement_row(
                        "Link expires",
                        _moment(expires_at),
                    ),
                ]),
            ),
            html(
                '<p class="row-actions">'
                '<a class="button button--inline" href="{url}">'
                "Open it as the payer</a>"
                '<a class="button button--quiet '
                'button--inline" href="{base}/payments/{oid}">'
                "Back to the order</a></p>",
                url=checkout_url,
                base=base,
                oid=order_id,
            ),
        ]),
    )


# ---------------------------------------------------------------
# Refunds.
# ---------------------------------------------------------------


def refunds_page(
    *,
    organization_name: str,
    base: str,
    refunds,
) -> Markup:
    """Every refund in this account, across every order.

    The per-order view (`order_page`) is where a refund is
    created and where its own order's context lives; this page
    answers the other question, "what has this account refunded,
    lately" -- the one a merchant asks without an order in hand.
    """

    if refunds:
        rows = join([
            html(
                "<tr>"
                '<td><a href="{href}">{order}</a></td>'
                '<td class="num">{amount}</td>'
                "<td>{state}</td>"
                "<td>{reason}</td>"
                "<td>{created}</td>"
                "<td>{completed}</td>"
                "</tr>",
                href=f"{base}/payments/{row['order_id']}",
                order=row["order_id"],
                amount=format_amount(
                    row["amount_minor_units"],
                    row["currency"],
                ),
                state=_refund_tag(row["status"]),
                reason=REASON_WORDS.get(
                    row["reason"], row["reason"]
                ),
                created=_moment(row["created_at"]),
                completed=_moment(row["completed_at"]),
            )
            for row in refunds
        ])

        body = html(
            '<div class="scroller"><table>'
            "<caption>{count} refunds, newest first.</caption>"
            "<thead><tr><th>Order</th>"
            '<th class="num">Amount</th><th>State</th>'
            "<th>Reason</th><th>Requested</th>"
            "<th>Completed</th></tr></thead>"
            "<tbody>{rows}</tbody></table></div>",
            count=len(refunds),
            rows=rows,
        )
    else:
        body = _empty(
            "No refunds yet",
            "A refund appears here as soon as one is requested "
            "from an order's page, whatever its outcome turns "
            "out to be.",
        )

    return _shell(
        title="Refunds",
        organization_name=organization_name,
        base=base,
        current="refunds",
        heading="Refunds",
        body=body,
    )


# ---------------------------------------------------------------
# Checkout links.
# ---------------------------------------------------------------


def _sessions_table(sessions, base: str) -> Markup:
    rows = join([
        html(
            "<tr>"
            '<td><a href="{href}">{order}</a></td>'
            "<td>{state}</td>"
            "<td>{created}</td>"
            "<td>{expires}</td>"
            "<td>{via}</td>"
            "</tr>",
            href=f"{base}/payments/{session['order_id']}",
            order=session["order_id"],
            state=_tag(
                "expired"
                if session["expired"]
                else session["status"]
            ),
            created=_moment(session["created_at"]),
            expires=_moment(session["expires_at"]),
            via=session["created_via"],
        )
        for session in sessions
    ])

    return html(
        '<div class="scroller"><table>'
        "<caption>{count} checkout links, newest first. A "
        "link's URL is shown only when it is created.</caption>"
        "<thead><tr><th>Order</th><th>State</th>"
        "<th>Created</th><th>Expires</th><th>Made from</th>"
        "</tr></thead><tbody>{rows}</tbody></table></div>",
        count=len(sessions),
        rows=rows,
    )


def checkouts_page(
    *,
    organization_name: str,
    base: str,
    sessions,
) -> Markup:
    body = (
        _sessions_table(sessions, base)
        if sessions
        else _empty(
            "No checkout links yet",
            "Open an order and create a checkout link. The link "
            "is a URL you send your payer; they pay on a page we "
            "host, so you never handle payment details.",
        )
    )

    return _shell(
        title="Checkout links",
        organization_name=organization_name,
        base=base,
        current="checkouts",
        heading="Checkout links",
        body=body,
    )


# ---------------------------------------------------------------
# API keys.
# ---------------------------------------------------------------


def api_keys_page(
    *,
    organization_name: str,
    base: str,
    credentials,
    grantable_scopes,
    csrf_token: str,
    notice: str = "",
    notice_tone: str = "",
) -> Markup:
    """Keys, what each may do, and when each was last used.

    ``last_used_at`` is the field that makes a revocation decision
    possible: a key no integration has used in months is a key
    that can be revoked without ringing anyone.
    """

    if credentials:
        rows = join([
            html(
                "<tr>"
                '<td><span class="mono">{locator}</span>'
                "{label}</td>"
                "<td>{state}</td>"
                "<td>{scopes}</td>"
                "<td>{last_used}</td>"
                '<td class="num">{uses}</td>'
                "<td>{expires}</td>"
                "<td>{actions}</td>"
                "</tr>",
                locator=record["key_identifier"],
                label=(
                    html("<br>{}", record["label"])
                    if record["label"]
                    else Markup("")
                ),
                state=_tag(
                    "cancelled"
                    if record["status"] == "revoked"
                    else (
                        "failed"
                        if record["expired"]
                        else "succeeded"
                    )
                ),
                scopes=html(
                    '<span class="mono">{}</span>',
                    ", ".join(record["scopes"]),
                ),
                last_used=(
                    _moment(record["last_used_at"])
                    if record["last_used_at"]
                    else "Never"
                ),
                uses=record["usage_count"],
                expires=_moment(record["expires_at"]),
                actions=(
                    html(
                        '<form method="post" '
                        'action="{base}/api-keys/{cid}/rotate">'
                        "{csrf}"
                        '<button class="button button--quiet '
                        'button--inline" type="submit">Rotate'
                        "</button></form>"
                        '<form method="post" '
                        'action="{base}/api-keys/{cid}/revoke">'
                        "{csrf}"
                        '<button class="button button--quiet '
                        'button--inline" type="submit">Revoke'
                        "</button></form>",
                        base=base,
                        cid=record["id"],
                        csrf=_csrf(csrf_token),
                    )
                    if record["status"] == "active"
                    else Markup("—")
                ),
            )
            for record in credentials
        ])

        table = html(
            '<div class="scroller"><table>'
            "<caption>A key's secret is shown once, when the key "
            "is created. Only its digest is stored, so it cannot "
            "be shown again.</caption>"
            "<thead><tr><th>Key</th><th>State</th>"
            "<th>Can do</th><th>Last used</th>"
            '<th class="num">Uses</th><th>Expires</th>'
            "<th>Actions</th></tr></thead>"
            "<tbody>{rows}</tbody></table></div>",
            rows=rows,
        )
    else:
        table = _empty(
            "No API keys yet",
            "An API key lets your server create orders and "
            "checkout links without a browser. Create one below; "
            "the secret is shown once and never again.",
        )

    scope_inputs = join([
        html(
            "<label><input type=\"checkbox\" name=\"scopes\" "
            'value="{scope}"{checked}>'
            '<span><span class="mono">{scope}</span><br>'
            '<span class="field__hint">{description}</span>'
            "</span></label>",
            scope=scope,
            checked=(
                Markup(" checked")
                if scope in {"payments.create", "payments.read"}
                else Markup("")
            ),
            description=SCOPE_DESCRIPTIONS.get(scope, ""),
        )
        for scope in grantable_scopes
    ])

    form = html(
        '<form class="stack" method="post" '
        'action="{base}/api-keys">'
        "{csrf}"
        "<fieldset>"
        "<legend>New API key</legend>"
        '<p class="field">'
        '<label class="field__label" for="label">'
        "What is it for</label>"
        '<input id="label" name="label" type="text" '
        'maxlength="64" autocomplete="off" '
        'placeholder="Website checkout">'
        "</p>"
        '<p class="field">'
        '<label class="field__label" for="days">'
        "Valid for, in days</label>"
        '<input id="days" name="lifetime_days" type="number" '
        'value="90" min="1" max="365" step="1" '
        'inputmode="numeric">'
        "</p>"
        '<div class="field">'
        '<span class="field__label">What it may do</span>'
        '<div class="scopes">{scopes}</div>'
        '<span class="field__hint">A key can never manage keys '
        "or members, whatever your own role allows.</span>"
        "</div>"
        '<p class="row-actions">'
        '<button class="button button--inline" type="submit">'
        "Create key</button></p>"
        "</fieldset>"
        "</form>",
        base=base,
        csrf=_csrf(csrf_token),
        scopes=scope_inputs,
    )

    return _shell(
        title="API keys",
        organization_name=organization_name,
        base=base,
        current="api-keys",
        heading="API keys",
        body=join([
            _notice(notice, tone=notice_tone),
            table,
            form,
        ]),
    )


# Plain descriptions of each scope. Named by what the integrator
# will do with it, not by the permission's internal shape.
SCOPE_DESCRIPTIONS = {
    "organizations.read": "Confirm which account a key is for.",
    "payments.read": "Read orders, payments and checkout links.",
    "payments.create": (
        "Create orders and checkout links, and start payments."
    ),
    "refunds.request": "Request refunds on captured payments.",
    "reports.read": (
        "Read reports. Nothing accepts this yet; see the API "
        "reference."
    ),
}


def issued_key_page(
    *,
    organization_name: str,
    base: str,
    key_identifier: str,
    secret: str,
    scopes,
    expires_at: datetime,
    rotated_from: str | None = None,
) -> Markup:
    """The key secret, shown once.

    Rendered straight from the POST, so the secret never appears
    in a ``Location`` header, in the address bar or in browser
    history. The curl example beside it is the whole point of
    showing a secret at all: the merchant should be able to prove
    the key works before they leave this page.
    """

    rotation_note = (
        _notice(
            "The key you rotated is still active, so nothing has "
            "broken. Revoke it once your servers are using the "
            "new one."
        )
        if rotated_from
        else Markup("")
    )

    return _shell(
        title="API key created",
        organization_name=organization_name,
        base=base,
        current="api-keys",
        heading="API key created",
        body=join([
            html(
                '<div class="reveal">'
                '<p class="reveal__title">'
                "Record this key now</p>"
                '<p class="reveal__body">This is the only time '
                "it is shown. Only its digest is stored, so we "
                "cannot show it again or recover it for you."
                "</p>"
                '<p class="reveal__secret">{secret}</p>'
                "</div>",
                secret=secret,
            ),
            rotation_note,
            html(
                '<dl class="statement">{}</dl>',
                join([
                    statement_row(
                        "Key",
                        html(
                            '<span class="mono">{}</span>',
                            key_identifier,
                        ),
                    ),
                    statement_row(
                        "Can do",
                        html(
                            '<span class="mono">{}</span>',
                            ", ".join(sorted(scopes)),
                        ),
                    ),
                    statement_row(
                        "Expires",
                        _moment(expires_at),
                    ),
                ]),
            ),
            html(
                '<div class="stack">'
                '<h2 class="main__title">Check that it works'
                "</h2>"
                '<p class="reveal__secret">curl -s '
                "http://127.0.0.1:8000/api/v1/merchant/account "
                "\\\n  -H &#39;Authorization: Bearer "
                "{secret}&#39;</p>"
                '<p class="field__hint">This returns the account '
                "the key belongs to and what it may do. Full "
                "examples are in docs/MERCHANT_API_REFERENCE.md."
                "</p></div>",
                secret=secret,
            ),
            html(
                '<p class="row-actions">'
                '<a class="button button--quiet button--inline" '
                'href="{base}/api-keys">Done</a></p>',
                base=base,
            ),
        ]),
    )


# ---------------------------------------------------------------
# Webhooks.
# ---------------------------------------------------------------


def webhooks_page(
    *,
    organization_name: str,
    base: str,
    endpoints,
    deliveries,
    rotation_prerequisite: str,
) -> Markup:
    """Endpoints and deliveries, read-only, and why.

    Item 8 of the phase brief asks for webhook endpoint management
    with secret rotation "if the existing model supports it". It
    does not, and this page says so in the merchant's own words
    rather than silently offering nothing: the merchant process
    holds **no database privilege of any kind** on the table
    holding provider signing secrets, and does not hold the
    decryption key either. Rotation is an operator procedure.

    Saying that on the page is better than omitting the section.
    An operator who cannot find a rotate button concludes the
    product is incomplete; one who reads why it is absent learns
    something true about how their secrets are held.
    """

    if endpoints:
        endpoint_rows = join([
            html(
                "<tr><td>{provider}</td>"
                '<td><span class="mono">{account}</span></td>'
                "<td>{state}</td><td>{created}</td></tr>",
                provider=endpoint["provider_code"],
                account=endpoint["provider_account_ref"],
                state=_tag(
                    "succeeded"
                    if endpoint["status"] == "active"
                    else "cancelled"
                ),
                created=_moment(endpoint["created_at"]),
            )
            for endpoint in endpoints
        ])

        endpoint_block = html(
            '<div class="scroller"><table>'
            "<caption>Where your provider sends events. The URL "
            "is not shown: it contains a secret token that only "
            "its digest is stored for.</caption>"
            "<thead><tr><th>Provider</th><th>Account</th>"
            "<th>State</th><th>Added</th></tr></thead>"
            "<tbody>{rows}</tbody></table></div>",
            rows=endpoint_rows,
        )
    else:
        endpoint_block = _empty(
            "No webhook endpoint yet",
            "An endpoint is provisioned for you when your "
            "provider account is activated. Until then, read "
            "payment state with the API instead.",
        )

    if deliveries:
        delivery_rows = join([
            html(
                "<tr><td>{kind}</td>"
                '<td><span class="mono">{object_id}</span></td>'
                "<td>{state}</td><td>{received}</td>"
                "<td>{processed}</td></tr>",
                kind=delivery["event_type"],
                object_id=delivery["provider_object_id"],
                state=_tag(
                    "succeeded"
                    if delivery["status"] == "processed"
                    else "processing"
                ),
                received=_moment(delivery["received_at"]),
                # Phase 7G.24. A verified delivery with a received
                # time and no processed one is sitting unapplied --
                # not because it failed, but because nothing has
                # asked to apply it yet (synchronize is a merchant
                # action, not automatic). Said plainly rather than
                # left blank, which would read as a missing value
                # rather than a true "not yet".
                processed=(
                    _moment(delivery["processed_at"])
                    if delivery["processed_at"] is not None
                    else "Not yet processed"
                ),
            )
            for delivery in deliveries
        ])

        delivery_block = html(
            '<div class="scroller"><table>'
            "<caption>{count} events your provider delivered and "
            "we verified. Every one was signature-checked before "
            "it was recorded.</caption>"
            "<thead><tr><th>Event</th><th>Payment reference</th>"
            "<th>State</th><th>Received</th>"
            "<th>Processed</th></tr></thead>"
            "<tbody>{rows}</tbody></table></div>",
            count=len(deliveries),
            rows=delivery_rows,
        )
    else:
        delivery_block = _empty(
            "No events delivered yet",
            "Verified provider events appear here. They are what "
            "move a payment to its final state, so this is the "
            "page to check when a payment seems stuck.",
        )

    return _shell(
        title="Webhooks",
        organization_name=organization_name,
        base=base,
        current="webhooks",
        heading="Webhooks",
        body=join([
            html(
                '<p class="main__lede">Your provider signs every '
                "event it sends us, and we verify the signature "
                "before recording it. Only a verified event can "
                "move one of your payments.</p>"
            ),
            endpoint_block,
            delivery_block,
            _notice(rotation_prerequisite),
        ]),
    )


# ---------------------------------------------------------------
# Activity.
# ---------------------------------------------------------------


def activity_page(
    *,
    organization_name: str,
    base: str,
    events,
) -> Markup:
    """The audit trail, in the merchant's own words.

    This is the page that answers "who did this". It includes key
    issuance and revocation, which before this phase were recorded
    nowhere at all.
    """

    if events:
        rows = join([
            html(
                "<tr><td>{when}</td><td>{what}</td>"
                "<td>{who}</td><td>{outcome}</td></tr>",
                when=_moment(event["occurred_at"]),
                what=EVENT_WORDS.get(
                    event["event_type"],
                    event["event_type"],
                ),
                who=ACTOR_WORDS.get(
                    event["actor_type"],
                    event["actor_type"],
                ),
                outcome=_tag(
                    "succeeded"
                    if event["outcome"] == "succeeded"
                    else "failed"
                ),
            )
            for event in events
        ])

        body = html(
            '<div class="scroller"><table>'
            "<caption>{count} events, newest first.</caption>"
            "<thead><tr><th>When</th><th>What happened</th>"
            "<th>Who</th><th>Result</th></tr></thead>"
            "<tbody>{rows}</tbody></table></div>",
            count=len(events),
            rows=rows,
        )
    else:
        body = _empty(
            "Nothing recorded yet",
            "Orders, payments, checkout links and API keys are "
            "all recorded here as they happen.",
        )

    return _shell(
        title="Activity",
        organization_name=organization_name,
        base=base,
        current="activity",
        heading="Activity",
        body=body,
    )


# Each recorded event, said plainly. A merchant reads this column
# to understand their own account, so it is written for them and
# not for whoever named the constants.
EVENT_WORDS = {
    "payment_order.created": "Order created",
    "payment_order.replayed": "Order creation retried",
    "payment_order.denied": "Order creation refused",
    "payment_order.reference_conflict": (
        "Order reference already in use"
    ),
    "payment_attempt.created": "Payment started",
    "payment_attempt.denied": "Payment refused",
    "payment_attempt.conflict": "Payment conflicted",
    "payment_attempt.cancelled": "Payment cancelled",
    "payment_transition.applied": "Payment state changed",
    "payment_transition.duplicate": (
        "Repeat state change ignored"
    ),
    "payment_transition.denied": "State change refused",
    "payment_transition.conflict": "State change conflicted",
    "provider_webhook.accepted": "Provider event verified",
    "provider_webhook.duplicate": (
        "Repeat provider event ignored"
    ),
    "provider_webhook.rejected": "Provider event rejected",
    "provider_webhook.processed": "Provider event applied",
    "checkout_session.created": "Checkout link created",
    "checkout_session.cancelled": "Checkout link cancelled",
    "credential.issued": "API key created",
    "credential.rotated": "API key rotated",
    "credential.revoked": "API key revoked",
    "refund.requested": "Refund requested",
    "refund.denied": "Refund refused",
    "refund.succeeded": "Refund completed",
    "refund.failed": "Refund did not complete",
    "security.authorization_denied": "Access refused",
}

ACTOR_WORDS = {
    "merchant_user": "A person in your account",
    "api_credential": "One of your API keys",
    "provider": "Your payment provider",
    "system": "PayFlow",
    "anonymous": "A payer on a checkout link",
}


# ---------------------------------------------------------------
# Team.
# ---------------------------------------------------------------


def _member_row(member, *, base: str, csrf_token: str) -> Markup:
    identity = html(
        "<strong>{email}</strong>{you}{name}",
        email=member["email"],
        you=(
            Markup(' <span class="field__hint">(you)</span>')
            if member["is_self"]
            else Markup("")
        ),
        name=(
            html(
                '<br><span class="field__hint">{}</span>',
                member["display_name"],
            )
            if member["display_name"]
            else Markup("")
        ),
    )

    if member["selectable_roles"]:
        role_cell = html(
            '<form class="row-form" method="post" '
            'action="{base}/team/{uid}/role">'
            "{csrf}"
            '<select name="role" aria-label="Role for {email}">'
            "{options}"
            "</select>"
            '<button class="button button--quiet '
            'button--inline" type="submit">Update</button>'
            "</form>",
            base=base,
            uid=member["user_id"],
            email=member["email"],
            csrf=_csrf(csrf_token),
            options=join([
                html(
                    '<option value="{value}"{selected}>{label}'
                    "</option>",
                    value=role,
                    selected=(
                        Markup(" selected")
                        if role == member["role"]
                        else Markup("")
                    ),
                    label=role.capitalize(),
                )
                for role in member["selectable_roles"]
            ]),
        )
    else:
        role_cell = html("{}", member["role"].capitalize())

    if member["revocable"]:
        actions = html(
            '<a class="button button--quiet button--inline" '
            'href="{base}/team/{uid}/revoke">Revoke</a>',
            base=base,
            uid=member["user_id"],
        )
    else:
        actions = Markup("—")

    return html(
        "<tr><td>{identity}</td><td>{role}</td>"
        "<td>{actions}</td></tr>",
        identity=identity,
        role=role_cell,
        actions=actions,
    )


def _pending_invitation_row(invitation) -> Markup:
    return html(
        "<tr><td>{email}</td><td>{role}</td>"
        "<td>{invited}</td><td>{expires}</td></tr>",
        email=invitation["email"],
        role=invitation["role"].capitalize(),
        invited=_moment(invitation["created_at"]),
        expires=_moment(invitation["expires_at"]),
    )


def team_page(
    *,
    organization_name: str,
    base: str,
    can_manage: bool,
    members,
    pending_invitations,
    invitable_roles,
    csrf_token: str,
    notice: str = "",
    notice_tone: str = "",
) -> Markup:
    """Who can act for this organization, and who has been asked to.

    Role changes and revocation call the same
    ``change_member_role``/``revoke_organization_member`` services
    the JSON API under ``/api/v1/organizations`` already uses, so
    there is one authorization decision, reached twice from two
    front doors, never two decisions that could disagree.

    ``can_manage`` gates the invite form and every per-row control.
    It is advisory, like every other dashboard permission check in
    this package: the services re-authorize independently, so a
    role revoked between render and submission is still refused
    there, not merely hidden here.
    """

    if members:
        member_table = html(
            '<div class="scroller"><table>'
            "<thead><tr><th>Member</th><th>Role</th>"
            "<th>Actions</th></tr></thead>"
            "<tbody>{rows}</tbody></table></div>",
            rows=join([
                _member_row(
                    member, base=base, csrf_token=csrf_token
                )
                for member in members
            ]),
        )
    else:
        member_table = _empty(
            "No team members yet",
            "You are the only member of this organization.",
        )

    if pending_invitations:
        pending_table = html(
            '<div class="scroller"><table>'
            "<caption>An invitation expires 7 days after it is "
            "sent.</caption>"
            "<thead><tr><th>Email</th><th>Role</th>"
            "<th>Invited</th><th>Expires</th></tr></thead>"
            "<tbody>{rows}</tbody></table></div>",
            rows=join([
                _pending_invitation_row(invitation)
                for invitation in pending_invitations
            ]),
        )
    else:
        pending_table = _empty(
            "No pending invitations",
            "Invite a teammate below. They will be able to "
            "accept once they sign in with the invited address.",
        )

    if can_manage:
        invite_form = html(
            '<form class="stack" method="post" '
            'action="{base}/team/invite">'
            "{csrf}"
            "<fieldset>"
            "<legend>Invite a teammate</legend>"
            '<p class="field">'
            '<label class="field__label" for="email">Email'
            "</label>"
            '<input id="email" name="email" type="email" '
            'maxlength="320" autocomplete="off" required>'
            "</p>"
            '<div class="field">'
            '<span class="field__label">Role</span>'
            '<select name="role" aria-label="Role to invite">'
            "{role_options}"
            "</select>"
            "</div>"
            '<p class="row-actions">'
            '<button class="button button--inline" '
            'type="submit">Send invitation</button></p>'
            "</fieldset>"
            "</form>",
            base=base,
            csrf=_csrf(csrf_token),
            role_options=join([
                html(
                    '<option value="{value}">{label} -- {hint}'
                    "</option>",
                    value=role,
                    label=role.capitalize(),
                    hint=ROLE_WORDS.get(role, ""),
                )
                for role in invitable_roles
            ]),
        )
    else:
        invite_form = Markup("")

    body = join([
        _notice(notice, tone=notice_tone),
        html('<h2 class="main__title">Members</h2>'),
        member_table,
        html('<h2 class="main__title">Pending invitations</h2>')
        if can_manage
        else Markup(""),
        pending_table if can_manage else Markup(""),
        invite_form,
    ])

    return _shell(
        title="Team",
        organization_name=organization_name,
        base=base,
        current="team",
        heading="Team",
        body=body,
    )


def confirm_revoke_page(
    *,
    organization_name: str,
    base: str,
    member_email: str,
    member_id: str,
    csrf_token: str,
) -> Markup:
    """One question, asked plainly, before access is withdrawn.

    A GET that only asks; the ``POST`` this form submits is the
    only request that actually revokes anything. See
    ``app.api.dashboard.confirm_revoke_team_member_view``.
    """

    body = html(
        '<div class="stamp stamp--refused">'
        '<p class="stamp__headline">Revoke {email}&#39;s access?'
        "</p>"
        '<p class="stamp__detail">They will immediately lose '
        "access to this organization's dashboard and API. This "
        "can be undone later by sending a new invitation.</p>"
        "</div>"
        '<form class="row-actions" method="post" '
        'action="{base}/team/{uid}/revoke">'
        "{csrf}"
        '<button class="button" type="submit">Revoke access'
        "</button>"
        '<a class="button button--quiet" href="{base}/team">'
        "Cancel</a>"
        "</form>",
        email=member_email,
        base=base,
        uid=member_id,
        csrf=_csrf(csrf_token),
    )

    return _shell(
        title="Revoke access",
        organization_name=organization_name,
        base=base,
        current="team",
        heading="Revoke access",
        body=body,
    )
