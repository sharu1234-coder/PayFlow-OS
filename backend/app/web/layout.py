"""Page chrome and the response headers both surfaces share.

Two things live here because getting either wrong on one page
would be worse than getting it wrong everywhere: the document
shell, and the security headers.

The headers, and why each one is here
=====================================

``Referrer-Policy: no-referrer``
    **The load-bearing one.** A checkout URL *contains the secret
    token*: ``/checkout/pf_cs_<43 characters>``. Without this
    header, a payer pressing "Return to merchant" sends

        Referer: https://pay.example/checkout/pf_cs_<secret>

    to the merchant's own server, where it lands in an access log
    the merchant may not even administer. The link also carries
    ``rel="noreferrer"``, so the protection does not depend on one
    header surviving a proxy.

    The same reasoning covers the dashboard, whose URLs carry
    tenant and order identifiers.

``Content-Security-Policy``
    ``default-src 'none'`` and then only what is actually used:
    one stylesheet and one script from this origin, form posts to
    this origin. There is no ``unsafe-inline`` anywhere, which is
    why the stylesheet is a served asset rather than a ``<style>``
    block, and no third-party origin, which is why there are no
    web fonts.

``frame-ancestors 'none'`` and ``X-Frame-Options: DENY``
    A hosted checkout that can be framed is a hosted checkout
    whose origin a payer cannot verify, which removes the entire
    reason for hosting it. Both are sent: the header for old
    browsers, the directive for current ones.

``Cache-Control: no-store``
    The URL contains a secret and the page contains payment
    state. Neither belongs in a shared cache, a browser's
    back-forward cache, or a proxy.

``Permissions-Policy``
    Denies the capabilities these pages never use. A payment page
    has no business asking for a camera, and saying so explicitly
    means a future edit that does ask will fail visibly.

Progressive enhancement
=======================

Every page here works with JavaScript disabled. The payment flow
is forms and links; the only script in the product polls a status
endpoint on the pending page, and its absence degrades to the
"Check again" button that is always rendered beside it.

That is not a gesture. A payer on a locked-down corporate browser
or a low-end Android device is exactly the person least able to
recover from a payment page that silently does nothing.
"""

from __future__ import annotations

from app.web.design import STYLESHEET_PATH
from app.web.render import Markup, html, join


__all__ = [
    "PRODUCT_NAME",
    "SCRIPT_PATH",
    "SECURITY_HEADERS",
    "apply_security_headers",
    "document",
    "sandbox_bar",
    "statement_row",
]


PRODUCT_NAME = "PayFlow"

SCRIPT_PATH = "/checkout/assets/payflow.js"


SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; "
        "style-src 'self'; "
        "script-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "Permissions-Policy": (
        "accelerometer=(), camera=(), geolocation=(), "
        "gyroscope=(), magnetometer=(), microphone=(), "
        "payment=(), usb=()"
    ),
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def apply_security_headers(response) -> None:
    """Put every header above on one response.

    Applied by each route rather than by middleware, so that a
    route which forgets is a route with no headers -- visible in
    a test -- instead of a route silently covered by a middleware
    whose path matching might not include it.

    A test asserts every rendered route sends all of them.
    """

    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value


def sandbox_bar(*, note: str) -> Markup:
    """The permanent sandbox declaration.

    On every page of both surfaces, at the top, never dismissible.
    A payment product that leaves anyone wondering whether a
    charge was real has failed before it started, and a test
    asserts this appears in every rendered page.
    """

    return html(
        '<div class="testbar" role="note">'
        '<span class="testbar__mark">Sandbox</span>'
        '<span class="testbar__note">{}</span>'
        "</div>",
        note,
    )


def document(
    *,
    title: str,
    body: Markup,
    description: str = "",
    with_script: bool = False,
    refresh_to: str | None = None,
) -> Markup:
    """The full HTML document.

    ``title`` and ``description`` are escaped like everything
    else: a merchant's business name reaches the ``<title>``, and
    a ``</title>`` inside a business name would otherwise end the
    element.

    ``refresh_to`` is deliberately **not** a meta refresh. It is
    the URL the page's script polls, passed as a data attribute,
    so a person who has JavaScript off is never moved without
    asking and a screen reader is never interrupted mid-sentence.
    """

    head = join([
        html("<title>{} · {}</title>", title, PRODUCT_NAME),
        (
            html(
                '<meta name="description" content="{}">',
                description,
            )
            if description
            else Markup("")
        ),
    ])

    script = (
        html(
            '<script src="{}" defer></script>',
            SCRIPT_PATH,
        )
        if with_script
        else Markup("")
    )

    poll = (
        html(' data-poll="{}"', refresh_to)
        if refresh_to
        else Markup("")
    )

    return html(
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" '
        'content="width=device-width, initial-scale=1">\n'
        '<meta name="robots" content="noindex, nofollow">\n'
        "{head}\n"
        '<link rel="stylesheet" href="{stylesheet}">\n'
        "{script}\n"
        "</head>\n"
        "<body{poll}>\n"
        "{body}\n"
        "</body>\n"
        "</html>\n",
        head=head,
        stylesheet=STYLESHEET_PATH,
        script=script,
        poll=poll,
        body=body,
    )


def statement_row(label: str, value) -> Markup:
    """One labelled fact with a dotted leader to its value.

    The leader is the structural device of this design: on a wide
    row it is what tells a reader which value belongs to which
    label, which is the problem a printed statement solves the
    same way. It collapses on a narrow screen, where a leader
    across 300 pixels would be decoration.

    Drawn as a pseudo-element behind the label, with the label's
    own text masking the dots it sits on -- the way leader dots
    have always been set. The alternative, an element between the
    ``dt`` and the ``dd``, is not valid inside a ``dl`` group: that
    position admits only ``dt``, ``dd`` and script-supporting
    elements.
    """

    return html(
        '<div class="statement__row">'
        '<dt class="statement__label"><span>{label}</span></dt>'
        '<dd class="statement__value">{value}</dd>'
        "</div>",
        label=label,
        value=value,
    )
