"""Checkout session value logic: tokens, expiry, return URLs.

Pure. No database access, no configuration reads, no clock. The
clock is always passed in, because a checkout window is the kind
of thing that must be derived from one authority -- the database's
clock -- rather than from whichever host happened to serve the
request.

The token
---------

    pf_cs_<43 base64url characters>

256 bits from ``secrets.token_bytes``, the same budget as an API
key's secret part. What is stored is SHA-256 over the **whole**
presented token, prefix included, for the same reason the API key
digest covers the whole string: it binds the secret to its shape,
so a captured secret cannot be replayed under a different prefix.

There is no locator. An API key has one because a merchant server
presents a key on every request and the lookup must be indexed
without the database holding anything replayable; a checkout token
is presented by one payer a handful of times, so the unique index
on the digest is lookup enough, and omitting the locator means
there is nothing in the URL that is safe to log. The entire token
is secret, which is the simpler rule to hold.

Why the return URL is validated here and refused loudly
-------------------------------------------------------

``return_url`` is the only merchant-supplied value that ends up
rendered on a page a stranger visits. An unvalidated one makes a
hosted checkout into an open redirector living on the payment
provider's trusted domain, which is a phishing primitive worth
more to an attacker than most bugs in the payment path.

So: HTTPS only, except for loopback in the sandbox, where
integrators genuinely do develop against ``http://localhost``;
no embedded credentials, because ``https://pay.example.com@evil``
reads as the first host to a human and resolves to the second; no
fragment, because it never reaches the server and only confuses
the comparison; and a bounded length.

**And it is never used as an automatic redirect.** The page
renders it as a button the payer presses. That is a deliberate
product decision as much as a security one: an automatic bounce
off a payment page the instant a provider answers is also how a
payer loses the one screen that told them what happened. See
``docs/HOSTED_CHECKOUT.md``.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import urlsplit


__all__ = [
    "CHECKOUT_TOKEN_PREFIX",
    "DEFAULT_LIFETIME_MINUTES",
    "MAX_LIFETIME_MINUTES",
    "MAX_RETURN_URL_CHARS",
    "MIN_LIFETIME_MINUTES",
    "CheckoutPolicyError",
    "GeneratedCheckoutToken",
    "checkout_token_digest",
    "generate_checkout_token",
    "is_checkout_token",
    "plan_checkout_expiry",
    "validate_return_url",
]


CHECKOUT_TOKEN_PREFIX = "pf_cs"

SECRET_BYTES = 32
ENCODED_SECRET_CHARS = 43

# "pf_cs_" plus the encoded secret.
TOKEN_CHARS = len(CHECKOUT_TOKEN_PREFIX) + 1 + ENCODED_SECRET_CHARS

_TOKEN_PATTERN = re.compile(
    rf"{CHECKOUT_TOKEN_PREFIX}_([A-Za-z0-9_-]{{{ENCODED_SECRET_CHARS}}})\Z",
    flags=re.ASCII,
)

MIN_LIFETIME_MINUTES = 5
MAX_LIFETIME_MINUTES = 1440
DEFAULT_LIFETIME_MINUTES = 30

MAX_RETURN_URL_CHARS = 512

# Hosts for which plain HTTP is accepted. Sandbox integrators
# develop against their own machine, and refusing that would push
# them towards disabling validation entirely, which is worse.
# Written as an exact set: no suffix matching, so
# "localhost.evil.test" is not a loopback host.
_LOOPBACK_HOSTS = frozenset({
    "localhost",
    "127.0.0.1",
    "[::1]",
    "::1",
})


class CheckoutPolicyError(ValueError):
    """A checkout value is not acceptable.

    The message is safe to return to a merchant: these are the
    merchant's own API inputs, so naming the problem helps them
    integrate and tells an attacker nothing they did not send.

    It is **not** safe to show to a payer, and the checkout page
    never does.
    """


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class GeneratedCheckoutToken:
    """A fresh token and its digest.

    ``token`` exists here, in the response that created the
    session, and nowhere else. repr is redacted so that putting
    this object in a log line or a traceback cannot disclose a
    working checkout URL.
    """

    token: str
    digest: str

    def __repr__(self) -> str:
        return "GeneratedCheckoutToken(token=<redacted>)"


def _encode(raw: bytes) -> str:
    return (
        base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    )


def generate_checkout_token() -> GeneratedCheckoutToken:
    """Mint a token. Reads the operating system CSPRNG only."""

    token = (
        f"{CHECKOUT_TOKEN_PREFIX}_"
        f"{_encode(secrets.token_bytes(SECRET_BYTES))}"
    )

    return GeneratedCheckoutToken(
        token=token,
        digest=checkout_token_digest(token),
    )


def is_checkout_token(value) -> bool:
    """True when the value is shaped like a checkout token.

    Shape proves nothing about authenticity. It bounds the work
    done before a database lookup, and nothing more.
    """

    return (
        type(value) is str
        and len(value) == TOKEN_CHARS
        and _TOKEN_PATTERN.fullmatch(value) is not None
    )


def checkout_token_digest(token: str) -> str:
    """SHA-256 hex digest over the whole presented token."""

    if not is_checkout_token(token):
        raise CheckoutPolicyError("Invalid checkout token")

    return hashlib.sha256(token.encode("ascii")).hexdigest()


def plan_checkout_expiry(
    created_at: datetime,
    lifetime_minutes: int = DEFAULT_LIFETIME_MINUTES,
) -> datetime:
    """Bound the window, from the caller's single clock."""

    if (
        not isinstance(created_at, datetime)
        or created_at.tzinfo is None
        or created_at.tzinfo.utcoffset(created_at) is None
    ):
        raise CheckoutPolicyError(
            "A timezone-aware creation time is required"
        )

    if (
        type(lifetime_minutes) is not int
        or isinstance(lifetime_minutes, bool)
        or not MIN_LIFETIME_MINUTES
        <= lifetime_minutes
        <= MAX_LIFETIME_MINUTES
    ):
        raise CheckoutPolicyError(
            "Checkout lifetime must be between "
            f"{MIN_LIFETIME_MINUTES} and {MAX_LIFETIME_MINUTES} "
            "minutes"
        )

    return created_at + timedelta(minutes=lifetime_minutes)


def validate_return_url(value, *, allow_loopback: bool) -> str | None:
    """Normalize a merchant return URL, or refuse it.

    ``None`` passes through: a session without a return URL is
    perfectly usable, and the page simply offers no button.

    ``allow_loopback`` is passed by the caller from the application
    environment rather than read here, so this function stays pure
    and a test can exercise both answers.
    """

    if value is None:
        return None

    if type(value) is not str:
        raise CheckoutPolicyError("Invalid return URL")

    candidate = value.strip()

    if not candidate:
        return None

    if len(candidate) > MAX_RETURN_URL_CHARS:
        raise CheckoutPolicyError(
            "Return URL is longer than "
            f"{MAX_RETURN_URL_CHARS} characters"
        )

    # Control characters would survive into an attribute and
    # could terminate it. Checked before parsing, because
    # urlsplit strips some of them silently.
    if any(character < " " or character == "\x7f" for character in candidate):
        raise CheckoutPolicyError("Invalid return URL")

    try:
        parts = urlsplit(candidate)
    except ValueError:
        raise CheckoutPolicyError("Invalid return URL") from None

    if parts.scheme not in {"http", "https"}:
        raise CheckoutPolicyError(
            "Return URL must use HTTPS"
        )

    # Embedded credentials. `https://pay.example.com@evil.test`
    # reads as the first host to a person and resolves to the
    # second, which is precisely the confusion a payment page
    # must not help with.
    if parts.username is not None or parts.password is not None:
        raise CheckoutPolicyError(
            "Return URL must not embed credentials"
        )

    try:
        host = parts.hostname
    except ValueError:
        raise CheckoutPolicyError("Invalid return URL") from None

    if not host:
        raise CheckoutPolicyError(
            "Return URL must name a host"
        )

    loopback = host.lower() in _LOOPBACK_HOSTS

    if parts.scheme == "http":
        if not (allow_loopback and loopback):
            raise CheckoutPolicyError(
                "Return URL must use HTTPS"
            )

    # A fragment never reaches the server, so keeping one would
    # only make the stored value differ from what any comparison
    # would see.
    if parts.fragment:
        raise CheckoutPolicyError(
            "Return URL must not carry a fragment"
        )

    return candidate
