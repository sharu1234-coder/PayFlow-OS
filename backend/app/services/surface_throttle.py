"""Rate limiting for order creation, checkout creation, the
hosted checkout, and pre-session identity endpoints.

Phase 7G.19, extending gap G29's coverage beyond the refund
endpoint. Phase 7G.21 adds registration, email verification and
verification-resend, reusing the tenant-less engine this module
already built for the hosted checkout's source tier rather than
adding a second one.

The decisions are pure and live in
``app/payments/surface_rate_policy.py``, which in turn reuses the
sliding-window arithmetic Phase 7G.18 wrote. This module supplies
measurements, records requests, and commits -- in that order, and
for the reasons given below.

Two tiers on the hosted checkout
--------------------------------
The hosted checkout has no authenticated principal, so it is
limited twice::

    shape check -> SOURCE limit (tenant-less, by address)
      -> resolve token -> POST-RESOLUTION limit (by session)
      -> read or initiate

The shape check already exists and already refuses "before any
database work", because an unbounded or mis-shaped path segment
is not worth a query. The source limit goes immediately after it:
cheapest refusal first, then the tenant-less counter, then
resolution.

**The asymmetry is the design.** A token that resolves is counted
in the tenant-scoped table, against its session. A token that
does not resolve is counted in the tenant-less table, against the
caller's address. So a real payer with a valid link never writes
a row to the tenant-less table at all, and an attacker with no
valid token pays one row per attempt. That is what bounds the
amplification a durable counter on an unauthenticated path would
otherwise introduce.

``provider_webhooks.py`` rejects that trade-off for its own route
-- "a shared limiter would need a datastore on the
pre-authentication path, and a write there is itself an
amplification lever" -- and accepts a per-process bucket instead.
``/auth/login`` makes the opposite call and ships a durable,
HMAC-fingerprinted row per attempt. Both answers are in this
codebase, chosen per route. The checkout follows the login
precedent, because a wrong refusal there costs a real payment and
a per-process limiter would admit workers x capacity while
reporting one number.

Why these functions commit
--------------------------
The row for the request being decided is inserted *before* the
verdict and committed *before* a refusal is raised, so a
throttled request still counts. A limiter that stopped counting
once it began refusing would let a caller hammer the boundary
indefinitely.

Because the current request is in the count, the policy refuses
when the count *exceeds* the ceiling rather than when it meets
it: a ceiling of twenty permits twenty requests, not nineteen.
Phase 7G.18 shipped that off-by-one and its concurrency test
caught it.

**A commit ends the transaction ``bind_tenant`` was scoped to.**
Every caller that needs a tenant bound afterwards must re-bind.
Phase 7G.17 shipped a defect of exactly this shape and Phase
7G.18 shipped another, so it is asserted by a test here rather
than described in a comment.

Lock ordering
-------------
Buckets are always locked in the fixed sorted order of
``TENANT_SCOPES``, which is the same order every other call site
uses. That is the whole of the deadlock argument: two concurrent
requests can never take the same two locks in opposite orders.
The tenant-less scopes use a separate key space, derived from a
different prefix, so the two tiers cannot collide either.

Failure is closed
-----------------
If a limiter cannot read or write its table, the request is
refused.

The cost of that is smaller than it looks, and the reason is
worth stating because Phase 7G.18's report overstated it: **the
limiter and the resource it protects share one PostgreSQL
instance.** An order, a checkout session, a payment attempt and
their audit rows all live beside these counters. If the limiter
cannot reach the database, neither can the operation it guards,
so failing open buys nothing against the dominant failure -- the
request fails a few milliseconds later regardless.

The residual risk is therefore not "database down" but "limiter
specifically broken while the database is healthy", which is a
privilege and configuration risk rather than an availability one.
It is exactly what the missing ``.inline()`` produced in Phase
7G.18, and it is mitigated the same way: a compiled-SQL assertion
per store call, a privilege-matrix assertion per grant, and a
per-surface kill switch that defaults **on**.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import uuid

from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core import metrics
from app.core.config import get_settings
from app.core.observability import log_event
from app.core.tenant_context import bind_tenant
from app.payments.surface_rate_policy import (
    CHECKOUT_CREATE_SCOPES,
    SCOPE_CHECKOUT_CREATE_ACTOR,
    SCOPE_CHECKOUT_CREATE_ORDER,
    SCOPE_CHECKOUT_CREATE_ORG,
    SCOPE_CHECKOUT_REQUEST_SESSION,
    SCOPE_CHECKOUT_SOURCE,
    SCOPE_CHECKOUT_UNRESOLVED,
    SCOPE_CHECKOUT_DECLINE_ORG,
    SCOPE_DASHBOARD_REFUND_ACTOR,
    SCOPE_DASHBOARD_REFUND_ORG,
    SCOPE_MERCHANT_READ_ACTOR,
    SCOPE_MERCHANT_READ_ORG,
    SCOPE_ORDER_ACTOR,
    SCOPE_ORDER_DENIED,
    SCOPE_ORDER_ORG,
    SCOPE_REGISTER_SOURCE,
    SCOPE_RESEND_VERIFICATION_SOURCE,
    SCOPE_SESSION_PAYMENT_ACTOR,
    SCOPE_SESSION_PAYMENT_ORG,
    SCOPE_SESSION_READ_ACTOR,
    SCOPE_SESSION_READ_ORG,
    SCOPE_VERIFY_EMAIL_SOURCE,
    TENANT_SCOPES,
    ScopeObservation,
    plan_rate_limit,
    rules_for,
)
from app.services.login_source_throttle import (
    ClientAddressUnavailable,
    normalize_client_address,
)
from app.services.request_throttle_store import (
    observe_bucket,
    record_attempt,
)
from app.services import source_throttle_store


logger = logging.getLogger("payflow.surface_throttle")


__all__ = [
    "RequestRateLimited",
    "RequestThrottleUnavailable",
    "ClientAddressUnavailable",
    "checkout_source_fingerprint",
    "enforce_order_create_limits",
    "record_order_denial",
    "enforce_merchant_read_limits",
    "enforce_dashboard_refund_limits",
    "enforce_session_read_limits",
    "enforce_session_payment_limits",
    "record_payment_decline",
    "enforce_checkout_create_limits",
    "enforce_checkout_request_limit",
    "enforce_checkout_source_limit",
    "record_checkout_unresolved",
    "register_source_fingerprint",
    "verify_email_source_fingerprint",
    "resend_verification_source_fingerprint",
    "enforce_register_source_limit",
    "enforce_verify_email_source_limit",
    "enforce_resend_verification_source_limit",
    "lock_key",
    "source_lock_key",
]


# ---------------------------------------------------------------
# Failure modes
# ---------------------------------------------------------------


class RequestRateLimited(Exception):
    """Too many requests in the window.

    Carries the wait in whole seconds. The scope is carried for
    logs and metrics and is deliberately **not** published to the
    caller: which bucket was hit, and how large it is, is the
    shape of the control.
    """

    __slots__ = ("retry_after_seconds", "scope")

    def __init__(self, *, retry_after_seconds: int, scope: str):
        super().__init__("Rate limit reached")

        self.retry_after_seconds = int(retry_after_seconds)
        self.scope = scope


class RequestThrottleUnavailable(Exception):
    """The limiter could not decide, so nothing may proceed."""

    __slots__ = ()


# ---------------------------------------------------------------
# Lock keys
# ---------------------------------------------------------------


def _key(prefix: str, scope: str, subject: str) -> int:
    digest = hashlib.sha256(
        f"{prefix}:{scope}:{subject}".encode("utf-8")
    ).digest()

    return int.from_bytes(digest[:8], byteorder="big", signed=True)


def lock_key(scope: str, subject: str) -> int:
    """An advisory lock key for one tenant-scoped bucket.

    ``pg_advisory_xact_lock`` takes a signed bigint, so the digest
    is truncated to eight bytes and read as signed. A collision
    between unrelated buckets is a 2**-64 event and would cost
    only a little serialization, never a wrong answer: the lock
    orders access, the count decides.

    The prefix differs from the refund limiter's, so Phase
    7G.18's buckets and these cannot serialize against each other
    for no reason.
    """

    if scope not in TENANT_SCOPES:
        raise ValueError(f"Unknown tenant rate scope: {scope!r}")

    if type(subject) is not str or not subject:
        raise ValueError("subject must be a non-empty string")

    return _key("payflow.surface_rate", scope, subject)


def source_lock_key(scope: str, fingerprint: str) -> int:
    """An advisory lock key for one tenant-less bucket.

    A separate key space from :func:`lock_key`, so the two tiers
    of the checkout limiter cannot collide and cannot deadlock
    against each other.
    """

    return _key("payflow.surface_source_rate", scope, fingerprint)


# ---------------------------------------------------------------
# The address fingerprint
# ---------------------------------------------------------------

#: Domain separation. It MUST differ from the login limiter's
#: ``payflow.login.source.v1:``, so a login fingerprint and a
#: checkout fingerprint for the same address cannot be correlated
#: or counted against each other. No new secret is introduced:
#: the existing `login_throttle_secret` is reused under this
#: different label, which is the same technique
#: `login_source_throttle` already uses to separate its own two
#: buckets.
_CHECKOUT_DOMAIN = "payflow.checkout.source.v1:"

_MINIMUM_SECRET_CHARS = 32


def checkout_source_fingerprint(
    client_address: str | None,
    *,
    environment: str,
) -> str:
    """A keyed digest of the caller's address, 32 hex characters.

    Raises :class:`ClientAddressUnavailable` when the address
    cannot be determined. The caller decides what that means; see
    :func:`enforce_checkout_source_limit`.

    The address is normalized first, which groups IPv6 by /64 to
    limit trivial bypass through temporary interface addresses,
    and which refuses to treat Starlette's synthetic
    ``testclient`` host as a real address outside development.
    """

    normalized = normalize_client_address(
        client_address,
        environment=environment,
    )

    secret = (
        get_settings().login_throttle_secret.get_secret_value()
    )

    if len(secret) < _MINIMUM_SECRET_CHARS:
        raise RuntimeError("Login throttle secret is too short")

    digest = hmac.new(
        secret.encode("utf-8"),
        (_CHECKOUT_DOMAIN + normalized).encode("utf-8"),
        hashlib.sha256,
    ).digest()

    return digest[:16].hex()


# ---------------------------------------------------------------
# Shared enforcement over the tenant-scoped table
# ---------------------------------------------------------------


def _enabled(settings, name: str) -> bool:
    return getattr(settings, name, True) is True


def _disabled(surface: str) -> None:
    log_event(
        logger,
        "surface_throttle.disabled",
        rate_surface=surface,
    )
    metrics.SURFACE_THROTTLE.increment(
        surface=surface, decision="disabled"
    )


def _unavailable(db: Session, surface: str) -> None:
    db.rollback()

    metrics.SURFACE_THROTTLE.increment(
        surface=surface, decision="unavailable"
    )

    # The exception text is deliberately not logged: it can carry
    # a connection string. The event name and the metric are what
    # an operator alerts on.
    log_event(
        logger,
        "surface_throttle.unavailable",
        rate_surface=surface,
    )

    raise RequestThrottleUnavailable(
        "The rate limiter is unavailable"
    )


def _enforce_tenant_scoped(
    db: Session,
    *,
    surface: str,
    organization_id: uuid.UUID,
    subjects: dict[str, str],
    counted: tuple[str, ...],
    settings,
    now: datetime | None,
) -> None:
    """Measure, record and decide over the tenant-scoped table.

    ``subjects`` maps every scope to be *read* to its subject.
    ``counted`` names the subset that is also *written*, which is
    every scope except a refusal bucket: those are written only
    by the refusal path.

    **Commits.** See the module docstring.
    """

    rules = rules_for(tuple(subjects), settings)
    by_scope = {rule.scope: rule for rule in rules}

    moment = now if now is not None else datetime.now(timezone.utc)

    observations: dict[str, ScopeObservation] = {}

    try:
        # The limiter's own rows are under the tenant policy, so
        # the tenant must be bound before they can be read or
        # written. Bound here rather than assumed, because this
        # runs before the service that would otherwise bind it.
        bind_tenant(db, organization_id)

        # Fixed sorted order. See the module docstring.
        for scope in TENANT_SCOPES:
            if scope not in subjects:
                continue

            rule = by_scope[scope]
            subject = subjects[scope]

            if scope in counted:
                db.execute(
                    text("SELECT pg_advisory_xact_lock(:key)"),
                    {"key": lock_key(scope, subject)},
                )

            cutoff = moment - timedelta(seconds=rule.window_seconds)

            count, oldest = observe_bucket(
                db,
                organization_id=organization_id,
                scope=scope,
                subject=subject,
                cutoff=cutoff,
            )

            if scope in counted:
                record_attempt(
                    db,
                    organization_id=organization_id,
                    scope=scope,
                    subject=subject,
                )
                count += 1

            observations[scope] = ScopeObservation(
                scope=scope,
                count=count,
                oldest_age_seconds=(
                    None
                    if oldest is None
                    else (moment - oldest).total_seconds()
                ),
            )

        db.commit()

        # The commit above ended the transaction the bind was
        # scoped to, so the context is re-established here --
        # inside the limiter, where the organization is already
        # known and already authorized, rather than in the API
        # handler.
        #
        # That placement is deliberate. `bind_tenant` call sites
        # are a pinned set (see
        # `test_only_the_approved_modules_bind_a_tenant_context`)
        # and every member is a service that binds only after
        # authorization. Putting the re-bind in a route handler
        # would have added an app/api module to that set, and the
        # whole point of the pin is that a tenant is never bound
        # from somewhere a request body can reach.
        bind_tenant(db, organization_id)

    except SQLAlchemyError:
        _unavailable(db, surface)

    verdict = plan_rate_limit(observations, rules=rules)

    if not verdict.allowed:
        metrics.SURFACE_THROTTLE.increment(
            surface=surface, decision="limited"
        )

        log_event(
            logger,
            "surface_throttle.limited",
            rate_surface=surface,
            rate_scope=verdict.scope,
        )

        raise RequestRateLimited(
            retry_after_seconds=verdict.retry_after_seconds,
            scope=verdict.scope,
        )

    metrics.SURFACE_THROTTLE.increment(
        surface=surface, decision="allowed"
    )


# ---------------------------------------------------------------
# Payment-order creation
# ---------------------------------------------------------------

SURFACE_ORDER = "order_create"


def enforce_order_create_limits(
    db: Session,
    *,
    organization_id: uuid.UUID,
    actor_subject: str,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Admit one payment-order creation, or refuse it.

    **Commits**, and therefore ends any tenant binding the caller
    held. The caller must re-bind, or call a service that binds
    for itself.

    Runs after authorization, because a limiter keyed on an
    organization the caller has not proved it may act for would
    itself be a tenant-isolation hole: a caller could burn a
    known merchant's quota and deny them order creation.

    Runs before the idempotent replay lookup, so a replay
    consumes capacity. A limiter after that lookup is trivially
    bypassed: one valid key plus one completed order would buy
    unlimited requests.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "order_rate_limit_enabled"):
        _disabled(SURFACE_ORDER)
        return

    _validate_subject(actor_subject, "actor_subject")

    _enforce_tenant_scoped(
        db,
        surface=SURFACE_ORDER,
        organization_id=organization_id,
        subjects={
            SCOPE_ORDER_ORG: str(organization_id).lower(),
            SCOPE_ORDER_ACTOR: actor_subject.lower(),
            SCOPE_ORDER_DENIED: str(organization_id).lower(),
        },
        counted=(SCOPE_ORDER_ORG, SCOPE_ORDER_ACTOR),
        settings=settings,
        now=now,
    )


def record_order_denial(
    db: Session,
    *,
    organization_id: uuid.UUID,
    settings=None,
) -> None:
    """Count one refused order request against the probing bucket.

    Does **not** commit: the caller's refusal path owns its own
    transaction boundary.

    A failure here is swallowed rather than raised. The request
    has already been refused and the caller is already being told
    no; turning a counter write into a second, different failure
    would replace a precise refusal with a vague one. The miss is
    surfaced as a metric instead.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "order_rate_limit_enabled"):
        return

    subject = str(organization_id).lower()

    try:
        bind_tenant(db, organization_id)

        db.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": lock_key(SCOPE_ORDER_DENIED, subject)},
        )

        record_attempt(
            db,
            organization_id=organization_id,
            scope=SCOPE_ORDER_DENIED,
            subject=subject,
        )

    except SQLAlchemyError:
        metrics.SURFACE_THROTTLE.increment(
            surface=SURFACE_ORDER, decision="unavailable"
        )

        log_event(
            logger,
            "surface_throttle.denial_not_counted",
            rate_surface=SURFACE_ORDER,
        )


# ---------------------------------------------------------------
# The merchant API's remaining reads, Phase 7G.21
# ---------------------------------------------------------------

SURFACE_MERCHANT_READ = "merchant_read"


def enforce_merchant_read_limits(
    db: Session,
    *,
    organization_id: uuid.UUID,
    actor_subject: str,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Admit one call to a merchant-API read route, or refuse it.

    Shared by every route that was left with no limiter -- the
    five GETs and the refund-synchronize POST -- as one pair of
    buckets rather than one pair per route, so moving between
    routes cannot multiply a caller's effective ceiling.

    **Commits**, and therefore ends any tenant binding the caller
    held. The caller must re-bind, or call a service that binds
    for itself -- every route this guards already does, through
    the read it performs afterwards.

    Runs after authorization, for the same reason
    :func:`enforce_order_create_limits` does: a limiter keyed on
    an organization the caller has not proved it may act for
    would itself be a tenant-isolation hole.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "merchant_read_rate_limit_enabled"):
        _disabled(SURFACE_MERCHANT_READ)
        return

    _validate_subject(actor_subject, "actor_subject")

    _enforce_tenant_scoped(
        db,
        surface=SURFACE_MERCHANT_READ,
        organization_id=organization_id,
        subjects={
            SCOPE_MERCHANT_READ_ORG: str(organization_id).lower(),
            SCOPE_MERCHANT_READ_ACTOR: actor_subject.lower(),
        },
        counted=(
            SCOPE_MERCHANT_READ_ORG,
            SCOPE_MERCHANT_READ_ACTOR,
        ),
        settings=settings,
        now=now,
    )


# ---------------------------------------------------------------
# Dashboard refund writes, Phase 7G.24
# ---------------------------------------------------------------

SURFACE_DASHBOARD_REFUND = "dashboard_refund"


def enforce_dashboard_refund_limits(
    db: Session,
    *,
    organization_id: uuid.UUID,
    actor_subject: str,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Admit one dashboard refund-synchronize call, or refuse it.

    Gap G29's dashboard item. Named for the surface rather than
    the one route it currently guards: requesting a refund needs
    no call here, because `request_refund`'s own internal throttle
    already covers every caller regardless of channel (Phase
    7G.22 recorded that as deliberate, not an oversight). This
    guards `synchronize_refund`, which the dashboard calls
    directly and which has no throttle of its own -- the merchant
    API's equivalent route got one in Phase 7G.21, but as part of
    its own route handler, which the dashboard never passes
    through.

    **Commits**, and therefore ends any tenant binding the caller
    held. The caller must re-bind, or call a service that binds
    for itself -- the route this guards already does, through the
    refund-event-processing call that follows.

    Runs after authorization and CSRF, for the same reason
    :func:`enforce_order_create_limits` does: a limiter keyed on
    an organization the caller has not proved it may act for
    would itself be a tenant-isolation hole.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "dashboard_refund_rate_limit_enabled"):
        _disabled(SURFACE_DASHBOARD_REFUND)
        return

    _validate_subject(actor_subject, "actor_subject")

    _enforce_tenant_scoped(
        db,
        surface=SURFACE_DASHBOARD_REFUND,
        organization_id=organization_id,
        subjects={
            SCOPE_DASHBOARD_REFUND_ORG: str(organization_id).lower(),
            SCOPE_DASHBOARD_REFUND_ACTOR: actor_subject.lower(),
        },
        counted=(
            SCOPE_DASHBOARD_REFUND_ORG,
            SCOPE_DASHBOARD_REFUND_ACTOR,
        ),
        settings=settings,
        now=now,
    )


# ---------------------------------------------------------------
# The session-authenticated surfaces, Phase 7G.25
# ---------------------------------------------------------------
#
# `payment_orders.py` and `payments.py` share the dashboard's own
# `require_user` identity model -- a signed-in browser session,
# never an API key, never a checkout token -- and were found during
# this phase's G29 audit exposing the exact operations the dashboard
# and the merchant API already throttle, with no limiter at all.

SURFACE_SESSION_READ = "session_read"


def enforce_session_read_limits(
    db: Session,
    *,
    organization_id: uuid.UUID,
    actor_subject: str,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Admit one call to a session-authenticated read route, or
    refuse it.

    Shares one pair of buckets across every GET the dashboard's
    HTML surface exposes (the order list, one order, the refund
    list, the checkout list, the API-key list, the webhook-
    delivery list, the activity log), plus `payment_orders.py`'s
    one-order read, plus `payments.py`'s order-with-attempts read,
    one-attempt read, and attempt-synchronize (verified-evidence-
    only, no provider call -- the same criterion
    :func:`enforce_dashboard_refund_limits` already uses to justify
    sharing a pair rather than building a second one). One pair
    rather than one per route, for the same reason
    :func:`enforce_merchant_read_limits` shares one pair across six
    API routes: the threat is aggregate read cost across a surface,
    not any one route, so moving between routes must not multiply a
    caller's effective ceiling.

    **Commits**, and therefore ends any tenant binding the caller
    held. The caller must re-bind, or call a service that binds for
    itself -- every route this guards already does, through the
    read it performs afterwards.

    Runs after authorization, for the same reason
    :func:`enforce_order_create_limits` does.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "session_read_rate_limit_enabled"):
        _disabled(SURFACE_SESSION_READ)
        return

    _validate_subject(actor_subject, "actor_subject")

    _enforce_tenant_scoped(
        db,
        surface=SURFACE_SESSION_READ,
        organization_id=organization_id,
        subjects={
            SCOPE_SESSION_READ_ORG: str(organization_id).lower(),
            SCOPE_SESSION_READ_ACTOR: actor_subject.lower(),
        },
        counted=(SCOPE_SESSION_READ_ORG, SCOPE_SESSION_READ_ACTOR),
        settings=settings,
        now=now,
    )


SURFACE_SESSION_PAYMENT = "session_payment"


def enforce_session_payment_limits(
    db: Session,
    *,
    organization_id: uuid.UUID,
    actor_subject: str,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Admit one session-authenticated payment initiation, or
    refuse it.

    Guards `payments.py`'s `initiate_payment_api`, the one way to
    call `initiate_provider_payment` outside the hosted checkout.
    Unlike the checkout's own pay route -- guarded by
    :func:`enforce_checkout_request_limit`'s per-session tier --
    this route enforced nothing at all before this phase.

    Also measures ``checkout_decline_org`` (see
    :func:`record_payment_decline`): once this tenant's recent
    provider declines cluster, new session-initiated payments
    tighten here too, not only new checkout-session creation.

    **Commits**, and therefore ends any tenant binding the caller
    held. The caller must re-bind, or call a service that binds for
    itself -- `initiate_provider_payment` already does.

    Runs after authorization, for the same reason
    :func:`enforce_order_create_limits` does.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "session_payment_rate_limit_enabled"):
        _disabled(SURFACE_SESSION_PAYMENT)
        return

    _validate_subject(actor_subject, "actor_subject")

    _enforce_tenant_scoped(
        db,
        surface=SURFACE_SESSION_PAYMENT,
        organization_id=organization_id,
        subjects={
            SCOPE_SESSION_PAYMENT_ORG: str(organization_id).lower(),
            SCOPE_SESSION_PAYMENT_ACTOR: actor_subject.lower(),
            SCOPE_CHECKOUT_DECLINE_ORG: str(organization_id).lower(),
        },
        counted=(
            SCOPE_SESSION_PAYMENT_ORG,
            SCOPE_SESSION_PAYMENT_ACTOR,
        ),
        settings=settings,
        now=now,
    )


def record_payment_decline(
    db: Session,
    *,
    organization_id: uuid.UUID,
    settings=None,
) -> None:
    """Count one definite provider decline against the card-
    testing-resistance bucket.

    Call this only for ``InitiationOutcome.DECLINED`` -- a
    *definite* refusal, never an ambiguous or unresolved outcome.
    An ambiguous outcome raises ``InitiationRequiresReconciliation``
    instead of returning a receipt, so this function is never
    reachable from one.

    Does **not** commit: the caller owns its own transaction
    boundary, the same contract :func:`record_order_denial` uses.

    A failure here is swallowed rather than raised. The payment
    outcome is already decided and already being told to the
    caller; turning a counter write into a second, different
    failure would replace a precise answer with a vague one. The
    miss is surfaced as a metric instead.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "checkout_decline_tracking_enabled"):
        return

    subject = str(organization_id).lower()

    try:
        bind_tenant(db, organization_id)

        db.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": lock_key(SCOPE_CHECKOUT_DECLINE_ORG, subject)},
        )

        record_attempt(
            db,
            organization_id=organization_id,
            scope=SCOPE_CHECKOUT_DECLINE_ORG,
            subject=subject,
        )

    except SQLAlchemyError:
        metrics.SURFACE_THROTTLE.increment(
            surface=SURFACE_CHECKOUT_CREATE, decision="unavailable"
        )

        log_event(
            logger,
            "surface_throttle.decline_not_counted",
            rate_surface=SURFACE_CHECKOUT_CREATE,
        )


# ---------------------------------------------------------------
# Checkout-session creation
# ---------------------------------------------------------------

SURFACE_CHECKOUT_CREATE = "checkout_create"


def enforce_checkout_create_limits(
    db: Session,
    *,
    organization_id: uuid.UUID,
    actor_subject: str,
    order_id: uuid.UUID,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Admit one checkout-session creation, or refuse it.

    **Commits.** See :func:`enforce_order_create_limits`.

    The per-order bucket is the important one here and it is the
    tightest ceiling in the system. Before Phase 7G.19 every call
    to this endpoint superseded the open session on the order, so
    repeated calls cancelled the checkout URL a payer was looking
    at. That behaviour now requires explicit intent, which closes
    the hole properly; this ceiling remains as the bound on how
    often a link can be re-minted at all.

    **Phase 7G.25.** Also measures ``checkout_decline_org`` (see
    :func:`record_payment_decline`), card-testing resistance: once
    this tenant's recent provider declines cluster, new checkout
    sessions for it tighten too, regardless of the three ceilings
    above.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "checkout_rate_limit_enabled"):
        _disabled(SURFACE_CHECKOUT_CREATE)
        return

    _validate_subject(actor_subject, "actor_subject")

    if not isinstance(order_id, uuid.UUID):
        raise TypeError("order_id must be a UUID")

    _enforce_tenant_scoped(
        db,
        surface=SURFACE_CHECKOUT_CREATE,
        organization_id=organization_id,
        subjects={
            SCOPE_CHECKOUT_CREATE_ORG: str(organization_id).lower(),
            SCOPE_CHECKOUT_CREATE_ACTOR: actor_subject.lower(),
            SCOPE_CHECKOUT_CREATE_ORDER: str(order_id).lower(),
            SCOPE_CHECKOUT_DECLINE_ORG: str(organization_id).lower(),
        },
        counted=CHECKOUT_CREATE_SCOPES,
        settings=settings,
        now=now,
    )


# ---------------------------------------------------------------
# The hosted checkout, post-resolution
# ---------------------------------------------------------------

SURFACE_CHECKOUT_REQUEST = "checkout_request"


def enforce_checkout_request_limit(
    db: Session,
    *,
    organization_id: uuid.UUID,
    session_id: uuid.UUID,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Admit one request against one resolved checkout session.

    **Commits**, which ends the tenant binding
    ``resolve_checkout_session`` established. The caller must
    re-bind before reading anything else, and a test asserts it
    does.

    The ceiling must stay above the product's own client
    behaviour: ``app/web/script.py`` polls every 2500 ms up to 48
    times, which is 24 requests per minute from one open page,
    and a payer who reloads mid-poll starts a second count
    against the same session.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "checkout_rate_limit_enabled"):
        _disabled(SURFACE_CHECKOUT_REQUEST)
        return

    if not isinstance(session_id, uuid.UUID):
        raise TypeError("session_id must be a UUID")

    _enforce_tenant_scoped(
        db,
        surface=SURFACE_CHECKOUT_REQUEST,
        organization_id=organization_id,
        subjects={
            SCOPE_CHECKOUT_REQUEST_SESSION: str(session_id).lower(),
        },
        counted=(SCOPE_CHECKOUT_REQUEST_SESSION,),
        settings=settings,
        now=now,
    )


# ---------------------------------------------------------------
# The hosted checkout, pre-resolution and tenant-less
# ---------------------------------------------------------------

SURFACE_CHECKOUT_SOURCE = "checkout_source"


def _enforce_source_scoped(
    db: Session,
    *,
    surface: str,
    scope: str,
    fingerprint: str,
    settings,
    now: datetime | None,
) -> None:
    """Measure, record and decide over the tenant-less table.

    No tenant is bound, because a row here names none and the
    table carries no policy.
    """

    rule = rules_for((scope,), settings)[0]

    moment = now if now is not None else datetime.now(timezone.utc)
    cutoff = moment - timedelta(seconds=rule.window_seconds)

    try:
        db.execute(
            text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": source_lock_key(scope, fingerprint)},
        )

        count = source_throttle_store.count_recent_attempts(
            db,
            scope=scope,
            fingerprint=fingerprint,
            cutoff=cutoff,
        )

        source_throttle_store.record_attempt(
            db,
            scope=scope,
            fingerprint=fingerprint,
        )

        db.commit()

    except SQLAlchemyError:
        _unavailable(db, surface)

    observation = ScopeObservation(scope=scope, count=count + 1)

    verdict = plan_rate_limit(
        {scope: observation}, rules=(rule,)
    )

    if not verdict.allowed:
        metrics.SURFACE_THROTTLE.increment(
            surface=surface, decision="limited"
        )

        log_event(
            logger,
            "surface_throttle.limited",
            rate_surface=surface,
            rate_scope=scope,
        )

        raise RequestRateLimited(
            retry_after_seconds=verdict.retry_after_seconds,
            scope=scope,
        )

    metrics.SURFACE_THROTTLE.increment(
        surface=surface, decision="allowed"
    )


def enforce_checkout_source_limit(
    db: Session,
    *,
    fingerprint: str,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Admit one hosted-checkout request from one address.

    **Commits.** Runs before the token is resolved, so it costs
    one row per request from an address regardless of whether the
    token is valid -- which is the amplification this tier
    introduces, and it is bounded by the ceiling itself.

    The caller obtains ``fingerprint`` from
    :func:`checkout_source_fingerprint` and decides what to do
    when the address is unavailable. This function does not make
    that decision, because "no address" is a deployment fact and
    not a rate-limit one.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "checkout_rate_limit_enabled"):
        _disabled(SURFACE_CHECKOUT_SOURCE)
        return

    _enforce_source_scoped(
        db,
        surface=SURFACE_CHECKOUT_SOURCE,
        scope=SCOPE_CHECKOUT_SOURCE,
        fingerprint=fingerprint,
        settings=settings,
        now=now,
    )


def record_checkout_unresolved(
    db: Session,
    *,
    fingerprint: str,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Count, and bound, checkout tokens that do not resolve.

    **Commits.** Raises :class:`RequestRateLimited` when the
    address has exceeded its unresolved-token ceiling, which the
    caller may surface exactly as it surfaces an expired link:
    the two must stay indistinguishable, because a refusal that
    told a prober "that token does not exist, and you are being
    throttled for asking" would confirm the first half.

    This bounds **database read cost**, not token secrecy. A
    checkout token is 32 CSPRNG bytes and only its SHA-256 is
    stored, so enumeration is not a credible path to a valid
    token. Claiming this bucket protects the token would be
    security theatre.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "checkout_rate_limit_enabled"):
        return

    _enforce_source_scoped(
        db,
        surface=SURFACE_CHECKOUT_SOURCE,
        scope=SCOPE_CHECKOUT_UNRESOLVED,
        fingerprint=fingerprint,
        settings=settings,
        now=now,
    )


# ---------------------------------------------------------------
# Pre-session identity endpoints, tenant-less. Phase 7G.21.
# ---------------------------------------------------------------
#
# Registration, email verification and verification-resend all
# have no tenant and no existing identifier to key a second tier
# on, so each gets exactly one tier here: the same tenant-less
# engine the checkout source tier above already uses, with its
# own domain-separated fingerprint so an address's bucket in one
# of these three can never be correlated with its bucket in
# another, or with its login or checkout buckets.

SURFACE_REGISTER_SOURCE = "register_source"
SURFACE_VERIFY_EMAIL_SOURCE = "verify_email_source"
SURFACE_RESEND_VERIFICATION_SOURCE = "resend_verification_source"

_REGISTER_DOMAIN = "payflow.register.source.v1:"
_VERIFY_EMAIL_DOMAIN = "payflow.verify_email.source.v1:"
_RESEND_VERIFICATION_DOMAIN = (
    "payflow.resend_verification.source.v1:"
)


def _identity_fingerprint(
    domain: str,
    client_address: str | None,
    *,
    environment: str,
) -> str:
    normalized = normalize_client_address(
        client_address,
        environment=environment,
    )

    secret = (
        get_settings().login_throttle_secret.get_secret_value()
    )

    if len(secret) < _MINIMUM_SECRET_CHARS:
        raise RuntimeError("Login throttle secret is too short")

    digest = hmac.new(
        secret.encode("utf-8"),
        (domain + normalized).encode("utf-8"),
        hashlib.sha256,
    ).digest()

    return digest[:16].hex()


def register_source_fingerprint(
    client_address: str | None,
    *,
    environment: str,
) -> str:
    """A keyed digest of the caller's address, for registration.

    Raises :class:`ClientAddressUnavailable` when the address
    cannot be determined; the caller decides what that means, the
    same contract :func:`checkout_source_fingerprint` carries.
    """

    return _identity_fingerprint(
        _REGISTER_DOMAIN, client_address, environment=environment
    )


def verify_email_source_fingerprint(
    client_address: str | None,
    *,
    environment: str,
) -> str:
    """A keyed digest of the caller's address, for email verification."""

    return _identity_fingerprint(
        _VERIFY_EMAIL_DOMAIN,
        client_address,
        environment=environment,
    )


def resend_verification_source_fingerprint(
    client_address: str | None,
    *,
    environment: str,
) -> str:
    """A keyed digest of the caller's address, for resend requests."""

    return _identity_fingerprint(
        _RESEND_VERIFICATION_DOMAIN,
        client_address,
        environment=environment,
    )


def enforce_register_source_limit(
    db: Session,
    *,
    fingerprint: str,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Admit one registration attempt from one address.

    **Commits.** Must be called before any registration write, so
    a throttled request never creates a user, an organization or
    a membership row.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "identity_rate_limit_enabled"):
        _disabled(SURFACE_REGISTER_SOURCE)
        return

    _enforce_source_scoped(
        db,
        surface=SURFACE_REGISTER_SOURCE,
        scope=SCOPE_REGISTER_SOURCE,
        fingerprint=fingerprint,
        settings=settings,
        now=now,
    )


def enforce_verify_email_source_limit(
    db: Session,
    *,
    fingerprint: str,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Admit one verification-token submission from one address.

    **Commits.** Bounds request cost, not token secrecy: a
    verification token is 32-256 characters and consumed once
    correctly, so a tighter ceiling here would not address
    guessing -- see the scope's own default for why.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "identity_rate_limit_enabled"):
        _disabled(SURFACE_VERIFY_EMAIL_SOURCE)
        return

    _enforce_source_scoped(
        db,
        surface=SURFACE_VERIFY_EMAIL_SOURCE,
        scope=SCOPE_VERIFY_EMAIL_SOURCE,
        fingerprint=fingerprint,
        settings=settings,
        now=now,
    )


def enforce_resend_verification_source_limit(
    db: Session,
    *,
    fingerprint: str,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Admit one verification-resend request from one address.

    **Commits.** Complements, and does not replace,
    ``prepare_verification_resend``'s own per-account cooldown and
    daily cap: this bounds one address spreading resend requests
    across many target emails, which a per-account limit cannot
    see.
    """

    settings = settings if settings is not None else get_settings()

    if not _enabled(settings, "identity_rate_limit_enabled"):
        _disabled(SURFACE_RESEND_VERIFICATION_SOURCE)
        return

    _enforce_source_scoped(
        db,
        surface=SURFACE_RESEND_VERIFICATION_SOURCE,
        scope=SCOPE_RESEND_VERIFICATION_SOURCE,
        fingerprint=fingerprint,
        settings=settings,
        now=now,
    )


# ---------------------------------------------------------------
# Shared validation
# ---------------------------------------------------------------


def _validate_subject(value, label: str) -> None:
    if type(value) is not str or not value:
        raise ValueError(f"{label} must be a non-empty string")
