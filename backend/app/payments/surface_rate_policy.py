"""Rate-limit vocabularies for the surfaces beyond refunds.

Phase 7G.19, extending gap G29's coverage to payment-order
creation, checkout-session creation and the hosted checkout.

**This module holds vocabulary, not arithmetic.** The sliding
window, the ceiling comparison and the ``Retry-After``
calculation all live in ``app/payments/refund_rate_policy.py``
and are imported here unchanged. That module's functions were
always generic -- they take observations and rules and know
nothing about refunds beyond the *names* in its scope tuple -- so
Phase 7G.19 adds scopes rather than a second implementation.

The function is still called ``plan_refund_rate_limit`` and is
aliased to :func:`plan_rate_limit` here. The name is historical.
Renaming a shipped symbol would churn seventy-six passing tests
for no behavioural gain, and an alias with this paragraph
attached is more honest than a rename that pretends the history
did not happen.

Two tables, and the line between them
-------------------------------------
What decides which table a counter belongs in is the **tenant
boundary**, not the surface it came from.

``request_throttle_attempts`` carries ``organization_id NOT NULL``
and is under the ``tenant_scope`` row-level security policy. It
holds every counter whose subject has an authorized tenant, so a
rate-limit decision can neither be made from, nor leak, another
tenant's traffic. Its subjects are stored in clear, because
organization ids, order ids, attempt ids and key identifiers are
already first-class columns elsewhere in this schema.

``source_throttle_attempts`` has no tenant column and no policy,
because its subjects have no tenant yet: a request carrying an
unresolvable checkout token names nobody. Its subjects are keyed
digests, because a client address is personal data a counter
table has no business holding in clear.

A request that resolves to a tenant is counted in the first
table. A request that does not is counted in the second. That
asymmetry is deliberate and it is what bounds the amplification
an unauthenticated counter would otherwise introduce: a real
payer with a valid token never writes a row to the tenant-less
table at all.

Where these numbers come from
-----------------------------
They are PayFlow's own, with two anchors and one measurement.

*Anchor.* Cashfree publishes per-endpoint limits: "Create Order"
at 200 per minute keyed on the account, and "Pay Order" at 100
per minute keyed on **IP** -- the one payer-facing action in its
table is the one it limits by address, which is the precedent for
``checkout_source`` existing at all. Source:
``https://www.cashfree.com/docs/api-reference/payments/rate-limits.md``
accessed 2026-11-30. Stripe publishes 100 requests/second live
and a 25 requests/second per-endpoint default, and nothing
specific to these operations.

*Measurement, and it is the load-bearing one.*
``app/web/script.py`` polls the checkout status every
``INTERVAL_MS = 2500`` for at most ``MAX_POLLS = 48``. One open
checkout page therefore issues **at most 24 requests per minute**
to ``/checkout/{token}/status``. Any per-session ceiling at or
below 24 would break the product with its own client. A payer who
reloads mid-poll starts a second count against the same session,
so the real floor is 48. ``checkout_request_session`` is
therefore 60: two and a half times the designed rate, enough to
absorb a reload and a slow network, and far below what a script
needs to be worth writing. The product owner set the mandatory
floor at 30; this is double it.

*Judgement.* ``checkout_create_order`` at 5 per minute is the
tightest ceiling in the system and the one worth defending. It is
the only bound on link invalidation: before Phase 7G.19 every
call to create a checkout session superseded the open one, so
repeated calls cancelled the URL a payer was looking at. That
behaviour now requires explicit intent, which closes the hole
properly -- and this ceiling remains, because a merchant
re-minting one order's link more than five times a minute is not
a use case anyone has described.
"""

from __future__ import annotations

from types import MappingProxyType

from app.payments import rate_scopes
from app.payments.refund_rate_policy import (
    MAX_CEILING,
    MAX_SUBJECT_CHARS,
    MAX_WINDOW_SECONDS,
    RateLimitRule,
    RateLimitVerdict,
    ScopeObservation,
    plan_refund_rate_limit as plan_rate_limit,
    retry_after_seconds,
)


__all__ = [
    # Re-exported arithmetic, unchanged.
    "RateLimitRule",
    "RateLimitVerdict",
    "ScopeObservation",
    "plan_rate_limit",
    "retry_after_seconds",
    "MAX_CEILING",
    "MAX_SUBJECT_CHARS",
    "MAX_WINDOW_SECONDS",
    # Scope names.
    "SCOPE_ORDER_ORG",
    "SCOPE_ORDER_ACTOR",
    "SCOPE_ORDER_DENIED",
    "SCOPE_CHECKOUT_CREATE_ORG",
    "SCOPE_CHECKOUT_CREATE_ACTOR",
    "SCOPE_CHECKOUT_CREATE_ORDER",
    "SCOPE_CHECKOUT_REQUEST_SESSION",
    "SCOPE_CHECKOUT_SOURCE",
    "SCOPE_CHECKOUT_UNRESOLVED",
    "SCOPE_REGISTER_SOURCE",
    "SCOPE_VERIFY_EMAIL_SOURCE",
    "SCOPE_RESEND_VERIFICATION_SOURCE",
    "SCOPE_MERCHANT_READ_ORG",
    "SCOPE_MERCHANT_READ_ACTOR",
    "SCOPE_DASHBOARD_REFUND_ORG",
    "SCOPE_DASHBOARD_REFUND_ACTOR",
    "SCOPE_SESSION_READ_ORG",
    "SCOPE_SESSION_READ_ACTOR",
    "SCOPE_SESSION_PAYMENT_ORG",
    "SCOPE_SESSION_PAYMENT_ACTOR",
    "SCOPE_CHECKOUT_DECLINE_ORG",
    # Groups.
    "ORDER_SCOPES",
    "CHECKOUT_CREATE_SCOPES",
    "CHECKOUT_REQUEST_SCOPES",
    "CHECKOUT_SOURCE_SCOPES",
    "CHECKOUT_DECLINE_SCOPES",
    "IDENTITY_SOURCE_SCOPES",
    "MERCHANT_READ_SCOPES",
    "DASHBOARD_REFUND_SCOPES",
    "SESSION_READ_SCOPES",
    "SESSION_PAYMENT_SCOPES",
    "TENANT_SCOPES",
    "SOURCE_SCOPES",
    "DEFAULTS_BY_SCOPE",
    "rules_for",
    "settings_names",
]


# ---------------------------------------------------------------
# Scope names and groups
# ---------------------------------------------------------------
#
# Re-exported from ``rate_scopes``, which is the single module
# that knows which buckets exist. Nothing is redeclared here: a
# second copy of a scope name is a second chance for the database
# CHECK and the limiter to disagree.

SCOPE_ORDER_ORG = rate_scopes.SCOPE_ORDER_ORG
SCOPE_ORDER_ACTOR = rate_scopes.SCOPE_ORDER_ACTOR
SCOPE_ORDER_DENIED = rate_scopes.SCOPE_ORDER_DENIED

SCOPE_CHECKOUT_CREATE_ORG = rate_scopes.SCOPE_CHECKOUT_CREATE_ORG
SCOPE_CHECKOUT_CREATE_ACTOR = (
    rate_scopes.SCOPE_CHECKOUT_CREATE_ACTOR
)
SCOPE_CHECKOUT_CREATE_ORDER = (
    rate_scopes.SCOPE_CHECKOUT_CREATE_ORDER
)

SCOPE_CHECKOUT_REQUEST_SESSION = (
    rate_scopes.SCOPE_CHECKOUT_REQUEST_SESSION
)

SCOPE_CHECKOUT_SOURCE = rate_scopes.SCOPE_CHECKOUT_SOURCE
SCOPE_CHECKOUT_UNRESOLVED = rate_scopes.SCOPE_CHECKOUT_UNRESOLVED

SCOPE_LOGIN_IDENTIFIER = rate_scopes.SCOPE_LOGIN_IDENTIFIER
SCOPE_LOGIN_SOURCE = rate_scopes.SCOPE_LOGIN_SOURCE

SCOPE_REGISTER_SOURCE = rate_scopes.SCOPE_REGISTER_SOURCE
SCOPE_VERIFY_EMAIL_SOURCE = rate_scopes.SCOPE_VERIFY_EMAIL_SOURCE
SCOPE_RESEND_VERIFICATION_SOURCE = (
    rate_scopes.SCOPE_RESEND_VERIFICATION_SOURCE
)

SCOPE_MERCHANT_READ_ORG = rate_scopes.SCOPE_MERCHANT_READ_ORG
SCOPE_MERCHANT_READ_ACTOR = rate_scopes.SCOPE_MERCHANT_READ_ACTOR

SCOPE_DASHBOARD_REFUND_ORG = rate_scopes.SCOPE_DASHBOARD_REFUND_ORG
SCOPE_DASHBOARD_REFUND_ACTOR = (
    rate_scopes.SCOPE_DASHBOARD_REFUND_ACTOR
)

SCOPE_SESSION_READ_ORG = rate_scopes.SCOPE_SESSION_READ_ORG
SCOPE_SESSION_READ_ACTOR = rate_scopes.SCOPE_SESSION_READ_ACTOR
SCOPE_SESSION_PAYMENT_ORG = rate_scopes.SCOPE_SESSION_PAYMENT_ORG
SCOPE_SESSION_PAYMENT_ACTOR = rate_scopes.SCOPE_SESSION_PAYMENT_ACTOR
SCOPE_CHECKOUT_DECLINE_ORG = rate_scopes.SCOPE_CHECKOUT_DECLINE_ORG

ORDER_SCOPES = rate_scopes.ORDER_SCOPES
CHECKOUT_CREATE_SCOPES = rate_scopes.CHECKOUT_CREATE_SCOPES
CHECKOUT_REQUEST_SCOPES = rate_scopes.CHECKOUT_REQUEST_SCOPES
CHECKOUT_SOURCE_SCOPES = rate_scopes.CHECKOUT_SOURCE_SCOPES
CHECKOUT_DECLINE_SCOPES = rate_scopes.CHECKOUT_DECLINE_SCOPES
IDENTITY_SOURCE_SCOPES = rate_scopes.IDENTITY_SOURCE_SCOPES
MERCHANT_READ_SCOPES = rate_scopes.MERCHANT_READ_SCOPES
DASHBOARD_REFUND_SCOPES = rate_scopes.DASHBOARD_REFUND_SCOPES
SESSION_READ_SCOPES = rate_scopes.SESSION_READ_SCOPES
SESSION_PAYMENT_SCOPES = rate_scopes.SESSION_PAYMENT_SCOPES

TENANT_SCOPES = rate_scopes.TENANT_SCOPES
SOURCE_SCOPES = rate_scopes.SOURCE_SCOPES


# ---------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------

#: (window_seconds, ceiling) per scope. Refund scopes are absent:
#: they keep their own defaults in ``refund_rate_policy``, which
#: Phase 7G.19 does not touch, because the product owner kept
#: them as the configurable initial values.
_DEFAULTS = MappingProxyType(
    {
        # Order creation. Below Cashfree's published 200/min for
        # "Create Order"; the actor ceiling is half the
        # organization's, on Phase 7G.18's reasoning that the
        # unit of compromise is a credential, not an account.
        SCOPE_ORDER_ORG: (60, 120),
        SCOPE_ORDER_ACTOR: (60, 60),
        # Refusals only. Longer window, because probing is
        # patient. Bounds reference-collision probing.
        SCOPE_ORDER_DENIED: (300, 20),
        # Checkout-session creation tracks order creation: a
        # session normally follows an order.
        SCOPE_CHECKOUT_CREATE_ORG: (60, 120),
        SCOPE_CHECKOUT_CREATE_ACTOR: (60, 60),
        # The tightest ceiling in the system. See the module
        # docstring.
        SCOPE_CHECKOUT_CREATE_ORDER: (60, 5),
        # 2.5x the measured 24/min client poll. Must stay above
        # 30, which the product owner set as the floor.
        SCOPE_CHECKOUT_REQUEST_SESSION: (60, 60),
        # Per client address, across the three checkout routes
        # together. Above Cashfree's 100/min IP-keyed "Pay
        # Order", because this one figure covers page, status and
        # pay rather than one action.
        SCOPE_CHECKOUT_SOURCE: (60, 120),
        # Unresolvable tokens only. This bounds database read
        # cost, NOT token secrecy: a checkout token is 32 CSPRNG
        # bytes and only its SHA-256 is stored, so enumeration is
        # not a credible path to a valid token. Claiming
        # otherwise would be security theatre.
        SCOPE_CHECKOUT_UNRESOLVED: (300, 30),
        # Phase 7G.21, gap G29. Pre-session identity endpoints.
        # No external anchor for any of the three: no provider in
        # this project's research covers account creation or
        # verification endpoints, so these are PayFlow's own
        # configurable initial defaults, the same footing the
        # refund ceilings started on in Phase 7G.18.
        #
        # Sized generously for the same NAT/shared-address reason
        # the checkout source ceiling is: an office or a carrier
        # gateway puts many real registrants behind one address.
        SCOPE_REGISTER_SOURCE: (600, 10),
        # Bounds request cost, not token secrecy -- a verification
        # token is 32-256 characters and only consumed once
        # correctly, so guessing it is not the threat a tighter
        # ceiling here would address.
        SCOPE_VERIFY_EMAIL_SOURCE: (600, 20),
        # Tighter, because this one triggers an outbound email per
        # admitted request. Complements, and does not replace,
        # `prepare_verification_resend`'s own per-account cooldown
        # and daily cap: this bounds one address spraying resend
        # requests across many target emails, which a per-account
        # limit cannot see.
        SCOPE_RESEND_VERIFICATION_SOURCE: (600, 5),
        # The last of the merchant API's own routes with no
        # limiter: five GETs plus the refund-synchronize POST,
        # sharing one pair so moving between routes cannot
        # multiply a caller's effective ceiling. Generous relative
        # to the mutation ceilings above, because polling an
        # order or a payment for a status change is the normal
        # integration pattern this must not break. No external
        # anchor -- PayFlow's own configurable default, the same
        # footing every ceiling without one of Cashfree's starts
        # on.
        SCOPE_MERCHANT_READ_ORG: (60, 300),
        SCOPE_MERCHANT_READ_ACTOR: (60, 150),
        # Phase 7G.24, gap G29's dashboard item: the dashboard's
        # refund-synchronize route, the one dashboard refund
        # action `request_refund`'s own internal throttle does
        # not already cover (that covers refund *creation*
        # regardless of channel; see
        # `app.api.dashboard.create_refund_view`'s comment for why
        # it needed no second limiter). `synchronize_refund`
        # applies evidence already verified and durably stored and
        # never calls a provider -- the same reasoning Phase
        # 7G.21 sized the API's own synchronize route by, bucketed
        # with its reads rather than with money-moving writes. So
        # this pair matches the merchant-read pair above, not the
        # tighter refund pair.
        SCOPE_DASHBOARD_REFUND_ORG: (60, 300),
        SCOPE_DASHBOARD_REFUND_ACTOR: (60, 150),
        # Phase 7G.25, gap G29's "dashboard read protection" item.
        # One pair across every GET the dashboard's HTML surface
        # and the two session-authenticated JSON routers
        # (`payment_orders.py`, `payments.py`) expose through
        # `require_user` -- the same reasoning the merchant-read
        # pair above uses: aggregate read cost, not any one route.
        # Sized identically to that pair; there is no reason a
        # signed-in session should be read more cheaply or more
        # expensively than an API credential reading the same
        # data.
        SCOPE_SESSION_READ_ORG: (60, 300),
        SCOPE_SESSION_READ_ACTOR: (60, 150),
        # Phase 7G.25. `payments.py`'s `initiate_payment_api`, the
        # one way to call `initiate_provider_payment` outside the
        # hosted checkout, had no limiter of any kind. Tighter
        # than order/checkout-session creation because this one
        # actually calls the provider; looser than the refund pair
        # because this is payment IN, not a reservation against a
        # stored balance. PayFlow's own configurable default --
        # no provider in this project's research publishes a
        # number for a session-initiated (as opposed to hosted-
        # checkout) payment call, because this shape of endpoint
        # is specific to this project's own history.
        SCOPE_SESSION_PAYMENT_ORG: (60, 30),
        SCOPE_SESSION_PAYMENT_ACTOR: (60, 15),
        # Phase 7G.25, card-testing resistance. Counts definite
        # provider declines only (`InitiationOutcome.DECLINED`),
        # never an ambiguous or unresolved outcome. A ten-minute
        # window with a generous ceiling: sized to stay clear of
        # a real merchant's ordinary decline noise (insufficient
        # funds, expired cards -- genuine customers produce these
        # too) while still bounding a rapid-fire burst against one
        # tenant's checkout. This is PayFlow's own first attempt at
        # the signal, explicitly a heuristic rather than a
        # guarantee -- see
        # `docs/security/PHASE_7G_25_RESEARCH_AND_PLAN.md` for why
        # device fingerprinting and issuer-side risk scoring are
        # NOT what this bucket claims to provide.
        SCOPE_CHECKOUT_DECLINE_ORG: (600, 20),
    }
)

DEFAULTS_BY_SCOPE = MappingProxyType(
    {
        scope: RateLimitRule(
            scope=scope,
            window_seconds=window,
            ceiling=ceiling,
        )
        for scope, (window, ceiling) in _DEFAULTS.items()
    }
)

#: The floor the product owner set for the checkout poll. Pinned
#: here and asserted by a test, so a later tightening cannot
#: quietly drop below the product's own client behaviour.
CHECKOUT_REQUEST_CEILING_FLOOR = 30


def settings_names(scope: str) -> tuple[str, str]:
    """The two configuration attributes that drive one scope.

    Derived from the scope name rather than listed, which is what
    stops a scope and its settings from drifting apart. The same
    convention Phase 7G.18 used.
    """

    return (
        f"{scope}_rate_window_seconds",
        f"{scope}_rate_ceiling",
    )


def rules_for(scopes, settings=None) -> tuple[RateLimitRule, ...]:
    """Build the rules for ``scopes``, in the order given.

    A missing attribute falls back to the shipped default rather
    than disabling the bucket, so a configuration object that
    predates a new scope cannot silently remove a limit. The
    failure mode of a typo must be "the default applied", never
    "no limit applied".

    Order is preserved exactly as passed, because the caller's
    iteration order is its lock order.
    """

    built = []

    for scope in scopes:
        default = DEFAULTS_BY_SCOPE.get(scope)

        if default is None:
            raise ValueError(
                f"No default is declared for scope {scope!r}"
            )

        window_name, ceiling_name = settings_names(scope)

        window = (
            getattr(settings, window_name, default.window_seconds)
            if settings is not None
            else default.window_seconds
        )
        ceiling = (
            getattr(settings, ceiling_name, default.ceiling)
            if settings is not None
            else default.ceiling
        )

        built.append(
            RateLimitRule(
                scope=scope,
                window_seconds=int(window),
                ceiling=int(ceiling),
            )
        )

    return tuple(built)
