"""The closed set of rate-limit bucket namespaces.

Phase 7G.19.

This module exists so there is exactly one place that knows which
buckets the system has. It imports nothing from the rest of the
application, which is what lets both policy modules and both
models depend on it without a cycle.

Why it was extracted
--------------------
Phase 7G.18 declared the four refund scopes inside
``refund_rate_policy``, and ``RateLimitRule`` validated against
that tuple. The arithmetic in that module was always generic, but
the *validation* was not: the first attempt at Phase 7G.19 built a
rule for ``order_org`` and the shipped dataclass refused it with
"Unknown refund rate scope". Widening the tuple in place would
have been worse, because ``DEFAULT_RULES`` is derived from it and
every new scope would have silently acquired a refund default.

So the vocabulary moved here and the defaults stayed where they
belong: refund defaults in ``refund_rate_policy``, everything
else in ``surface_rate_policy``.

The two groups, and why the line is where it is
-----------------------------------------------
:data:`TENANT_SCOPES` are counters whose subject has an
**authorized tenant**. They live in
``payflow.request_throttle_attempts``, which carries
``organization_id NOT NULL`` and is under the ``tenant_scope``
row-level security policy, so one tenant's limiter state can
neither be read from nor written by another.

:data:`SOURCE_SCOPES` are counters whose subject has **no
tenant** -- a client address behind an unauthenticated request.
They live in ``payflow.source_throttle_attempts``, which has no
tenant column and no policy, because there is nothing to confine
them to. Their subjects are keyed digests rather than clear text,
because a client address is personal data.

The division is by tenant boundary, not by surface. A hosted
checkout request appears in both groups: once per resolved
session in the tenant-scoped table, and once per client address
in the tenant-less one.

Both tuples are **sorted**, and that is load-bearing rather than
tidy: every enforcement call site takes its advisory locks in
this order, and one fixed order across all of them is the whole
of the deadlock argument.
"""

from __future__ import annotations


__all__ = [
    "SCOPE_REFUND_ORG",
    "SCOPE_REFUND_ACTOR",
    "SCOPE_REFUND_PAYMENT",
    "SCOPE_REFUND_DENIED",
    "SCOPE_ORDER_ORG",
    "SCOPE_ORDER_ACTOR",
    "SCOPE_ORDER_DENIED",
    "SCOPE_CHECKOUT_CREATE_ORG",
    "SCOPE_CHECKOUT_CREATE_ACTOR",
    "SCOPE_CHECKOUT_CREATE_ORDER",
    "SCOPE_CHECKOUT_REQUEST_SESSION",
    "SCOPE_CHECKOUT_SOURCE",
    "SCOPE_CHECKOUT_UNRESOLVED",
    "SCOPE_LOGIN_IDENTIFIER",
    "SCOPE_LOGIN_SOURCE",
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
    "REFUND_SCOPES",
    "ORDER_SCOPES",
    "CHECKOUT_CREATE_SCOPES",
    "CHECKOUT_REQUEST_SCOPES",
    "CHECKOUT_SOURCE_SCOPES",
    "CHECKOUT_DECLINE_SCOPES",
    "LOGIN_SCOPES",
    "IDENTITY_SOURCE_SCOPES",
    "MERCHANT_READ_SCOPES",
    "DASHBOARD_REFUND_SCOPES",
    "SESSION_READ_SCOPES",
    "SESSION_PAYMENT_SCOPES",
    "TENANT_SCOPES",
    "SOURCE_SCOPES",
    "ALL_SCOPES",
]


# ---------------------------------------------------------------
# Refunds, Phase 7G.18
# ---------------------------------------------------------------

#: A whole tenant. Bounds a tenant's total burst, including the
#: burst a leaked credential can produce.
SCOPE_REFUND_ORG = "refund_org"

#: One credential. Deliberately tighter than the organization,
#: because the unit of compromise is a credential.
SCOPE_REFUND_ACTOR = "refund_actor"

#: One payment.
SCOPE_REFUND_PAYMENT = "refund_payment"

#: Refused refund requests only.
SCOPE_REFUND_DENIED = "refund_denied"


# ---------------------------------------------------------------
# Payment-order creation, Phase 7G.19
# ---------------------------------------------------------------

SCOPE_ORDER_ORG = "order_org"
SCOPE_ORDER_ACTOR = "order_actor"

#: Refused order requests only. Bounds reference-collision
#: probing through the 409 that a duplicate merchant reference
#: produces.
SCOPE_ORDER_DENIED = "order_denied"


# ---------------------------------------------------------------
# Checkout-session creation, Phase 7G.19
# ---------------------------------------------------------------

SCOPE_CHECKOUT_CREATE_ORG = "checkout_create_org"
SCOPE_CHECKOUT_CREATE_ACTOR = "checkout_create_actor"

#: One order. The tightest ceiling in the system, because before
#: Phase 7G.19 every call to create a session superseded the open
#: one and so cancelled the URL a payer was holding.
SCOPE_CHECKOUT_CREATE_ORDER = "checkout_create_order"


# ---------------------------------------------------------------
# The hosted checkout, Phase 7G.19
# ---------------------------------------------------------------

#: One resolved checkout session, across page, status and pay.
SCOPE_CHECKOUT_REQUEST_SESSION = "checkout_request_session"

#: One client address. Tenant-less.
SCOPE_CHECKOUT_SOURCE = "checkout_source"

#: One client address, counted only for checkout tokens that do
#: not resolve. Tenant-less. This bounds database read cost, not
#: token secrecy.
SCOPE_CHECKOUT_UNRESOLVED = "checkout_unresolved"


# ---------------------------------------------------------------
# Login, Phase 7G.10
# ---------------------------------------------------------------

SCOPE_LOGIN_IDENTIFIER = "login_identifier"
SCOPE_LOGIN_SOURCE = "login_source"


# ---------------------------------------------------------------
# Pre-session identity endpoints, Phase 7G.21
# ---------------------------------------------------------------
#
# Registration, email verification and verification-resend have
# no tenant and, unlike login, no existing account to key a
# second tier on -- registration creates the account the request
# names, and a verification token is 32-256 CSPRNG characters, so
# a per-token tier would bound nothing a per-source tier does not
# already bound more cheaply. Each is therefore one tenant-less,
# per-address tier only, the same shape as the checkout source
# tier it reuses the engine of.

#: Account creation, per client address.
SCOPE_REGISTER_SOURCE = "register_source"

#: Verification-token submission, per client address. Bounds
#: request cost, not token secrecy -- see the scope's own default
#: in ``surface_rate_policy`` for why guessing is not the threat.
SCOPE_VERIFY_EMAIL_SOURCE = "verify_email_source"

#: Verification-resend requests, per client address. Complements
#: ``prepare_verification_resend``'s own per-account cooldown and
#: daily cap, which this source tier does not replace: an
#: attacker spreading resend requests across many target emails
#: from one address is bounded here; one target email is bounded
#: there.
SCOPE_RESEND_VERIFICATION_SOURCE = "resend_verification_source"


# ---------------------------------------------------------------
# Merchant API reads, Phase 7G.21
# ---------------------------------------------------------------
#
# GET /account, GET /payment-orders/{id}, GET /payments/{id},
# GET /checkout-sessions/{id}, GET /refunds/{id} and POST
# /refunds/{id}/synchronize were the last of the merchant API
# left with no limiter at all. One shared pair of scopes across
# all six, not one pair per route: the threat these close is
# aggregate read cost and enumeration pressure, which is the same
# shape regardless of which of the six a caller is hitting, and a
# caller moving between them must not be able to multiply its
# effective ceiling by spreading calls across routes.

#: A whole tenant, across every covered read route.
SCOPE_MERCHANT_READ_ORG = "merchant_read_org"

#: One credential. Tighter than the organization, the same
#: reasoning every other actor-scoped bucket in this module uses.
SCOPE_MERCHANT_READ_ACTOR = "merchant_read_actor"


# ---------------------------------------------------------------
# The dashboard's refund-synchronize route, Phase 7G.24
# ---------------------------------------------------------------
#
# Gap G29's register named "the dashboard" as the one merchant
# surface left uncovered after Phase 7G.21. Of its two refund
# actions, only one actually needed a limiter here: requesting a
# refund already runs through `request_refund`, whose own
# internal throttle (`refund_org`/`refund_actor` in
# `refund_rate_policy`) applies to every caller regardless of
# channel -- a second, dashboard-only pair over the same two
# dimensions would close no gap the first does not already close,
# and Phase 7G.22 already recorded leaving it that way as a
# deliberate choice. `synchronize_refund`, called directly by the
# dashboard, has no such internal throttle of its own: the
# merchant API's own synchronize route got one in Phase 7G.21
# (shared with its reads), but that lives in the API route
# handler the dashboard never passes through.
#
# One pair, named for the surface rather than the single route it
# currently covers, so a future dashboard action with the same
# gap -- verified-evidence-only, no provider call, no existing
# service-level throttle -- can reuse it without a new migration.

#: A whole tenant, across the dashboard's refund-synchronize
#: route.
SCOPE_DASHBOARD_REFUND_ORG = "dashboard_refund_org"

#: One signed-in user. Tighter than the organization, the same
#: reasoning every other actor-scoped bucket in this module uses.
SCOPE_DASHBOARD_REFUND_ACTOR = "dashboard_refund_actor"


# ---------------------------------------------------------------
# The session-authenticated surfaces, Phase 7G.25
# ---------------------------------------------------------------
#
# Three distinct findings from this phase's G29 audit, all sharing
# one identity model: `require_user` -- a signed-in browser session,
# never an API key and never a checkout token. Two routers hold this
# model besides the dashboard: `app/api/payment_orders.py` (an
# earlier, always-mounted session JSON API predating the merchant
# API's key-based one) and `app/api/payments.py` (the Phase 7G.15
# provider-backed lifecycle API, sandbox-gated). Both expose the
# exact operations the dashboard and the merchant API already
# throttle, through the same `require_user` dependency the dashboard
# uses, with no limiter of their own.
#
# Reads. The dashboard's own GET routes (order list, one order, the
# refund list, the checkout list, the API-key list, the webhook-
# delivery list, the activity log) plus `payment_orders.py`'s one
# order read, plus `payments.py`'s order-with-attempts read, one-
# attempt read, and attempt-synchronize (verified-evidence-only, no
# provider call -- the exact criterion `SCOPE_DASHBOARD_REFUND_ORG`'s
# own comment names for reuse) all share ONE pair, for the same
# reason `SCOPE_MERCHANT_READ_ORG` shares one pair across six API
# routes: the threat is aggregate read cost across a surface, not
# any one route, so moving between routes must not multiply a
# caller's effective ceiling.
SCOPE_SESSION_READ_ORG = "session_read_org"
SCOPE_SESSION_READ_ACTOR = "session_read_actor"

# Payment initiation. `payments.py`'s `initiate_payment_api` is the
# one way to call `initiate_provider_payment` outside the hosted
# checkout, and unlike the checkout's own pay route -- guarded by
# `SCOPE_CHECKOUT_REQUEST_SESSION` -- it enforced nothing at all.
# This is money-moving, so it gets its own pair rather than joining
# the read pair above, tighter than order/checkout-session creation
# because this one actually calls the provider.
SCOPE_SESSION_PAYMENT_ORG = "session_payment_org"
SCOPE_SESSION_PAYMENT_ACTOR = "session_payment_actor"

#: A whole tenant's recent provider-declined payment attempts
#: (`InitiationOutcome.DECLINED` only -- a definite refusal, never
#: an ambiguous or unresolved outcome). Measured, not counted, by
#: `enforce_checkout_create_limits` and `enforce_session_payment_
#: limits`: once declines cluster, new checkout sessions and new
#: session-initiated payments for that tenant tighten, the same
#: "refusal bucket raises the ceiling's own alarm" shape
#: `SCOPE_ORDER_DENIED` already uses for 409 probing. Written only
#: by `record_payment_decline`, called from the two routes that
#: receive a definite decline outcome. This is a heuristic signal,
#: not device fingerprinting or issuer-grade fraud detection --
#: see `docs/security/PHASE_7G_25_RESEARCH_AND_PLAN.md`.
SCOPE_CHECKOUT_DECLINE_ORG = "checkout_decline_org"


# ---------------------------------------------------------------
# Groups
# ---------------------------------------------------------------

REFUND_SCOPES = tuple(
    sorted(
        (
            SCOPE_REFUND_ACTOR,
            SCOPE_REFUND_DENIED,
            SCOPE_REFUND_ORG,
            SCOPE_REFUND_PAYMENT,
        )
    )
)

ORDER_SCOPES = tuple(
    sorted((SCOPE_ORDER_ACTOR, SCOPE_ORDER_DENIED, SCOPE_ORDER_ORG))
)

CHECKOUT_CREATE_SCOPES = tuple(
    sorted(
        (
            SCOPE_CHECKOUT_CREATE_ACTOR,
            SCOPE_CHECKOUT_CREATE_ORDER,
            SCOPE_CHECKOUT_CREATE_ORG,
        )
    )
)

CHECKOUT_REQUEST_SCOPES = (SCOPE_CHECKOUT_REQUEST_SESSION,)

CHECKOUT_SOURCE_SCOPES = tuple(
    sorted((SCOPE_CHECKOUT_SOURCE, SCOPE_CHECKOUT_UNRESOLVED))
)

LOGIN_SCOPES = tuple(
    sorted((SCOPE_LOGIN_IDENTIFIER, SCOPE_LOGIN_SOURCE))
)

IDENTITY_SOURCE_SCOPES = tuple(
    sorted(
        (
            SCOPE_REGISTER_SOURCE,
            SCOPE_VERIFY_EMAIL_SOURCE,
            SCOPE_RESEND_VERIFICATION_SOURCE,
        )
    )
)

MERCHANT_READ_SCOPES = tuple(
    sorted((SCOPE_MERCHANT_READ_ORG, SCOPE_MERCHANT_READ_ACTOR))
)

DASHBOARD_REFUND_SCOPES = tuple(
    sorted(
        (SCOPE_DASHBOARD_REFUND_ORG, SCOPE_DASHBOARD_REFUND_ACTOR)
    )
)

SESSION_READ_SCOPES = tuple(
    sorted((SCOPE_SESSION_READ_ORG, SCOPE_SESSION_READ_ACTOR))
)

SESSION_PAYMENT_SCOPES = tuple(
    sorted((SCOPE_SESSION_PAYMENT_ORG, SCOPE_SESSION_PAYMENT_ACTOR))
)

CHECKOUT_DECLINE_SCOPES = (SCOPE_CHECKOUT_DECLINE_ORG,)


#: Every scope ``payflow.request_throttle_attempts`` admits.
TENANT_SCOPES = tuple(
    sorted(
        REFUND_SCOPES
        + ORDER_SCOPES
        + CHECKOUT_CREATE_SCOPES
        + CHECKOUT_REQUEST_SCOPES
        + MERCHANT_READ_SCOPES
        + DASHBOARD_REFUND_SCOPES
        + SESSION_READ_SCOPES
        + SESSION_PAYMENT_SCOPES
        + CHECKOUT_DECLINE_SCOPES
    )
)

#: Every scope ``payflow.source_throttle_attempts`` admits.
SOURCE_SCOPES = tuple(
    sorted(
        LOGIN_SCOPES
        + CHECKOUT_SOURCE_SCOPES
        + IDENTITY_SOURCE_SCOPES
    )
)

#: Everything a ``RateLimitRule`` may name. Deliberately the
#: union of both tables: a rule is arithmetic and does not care
#: which table its counters land in, while the *stores* each
#: validate against their own table's tuple, so a scope still
#: cannot be written to the wrong table.
ALL_SCOPES = tuple(sorted(TENANT_SCOPES + SOURCE_SCOPES))
