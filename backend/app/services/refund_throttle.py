"""Enforce how fast a merchant may ask for refunds.

Phase 7G.18, closing gap G29 for the refund surface.

The decision itself is pure and lives in
``app/payments/refund_rate_policy.py``. This module supplies it
with measurements, records the request, and commits -- in that
order, and for reasons given below.

**Where this runs.** Inside ``request_refund``, after
``authorize_principal`` and ``bind_tenant``, and before the
idempotent replay lookup, the reservation and the provider call.

*After authorization*, because a limiter keyed on an organization
the caller has not proved it may act for would itself be a
tenant-isolation hole: an unauthenticated caller could burn a
known merchant's quota and deny them refunds. The organization
comes from the verified principal, never from the request.

*Before the replay lookup*, which means an idempotent replay
consumes capacity. Deliberate: a limiter placed after that lookup
is trivially bypassed, because one valid key plus one completed
refund would buy unlimited requests. The documented recovery path
-- resend with the same key -- needs a few requests, not dozens.

*Before the reservation and the provider call*, which is what
makes "a throttled request reserves no balance and calls no
provider" structural rather than careful. A throttled request
never reaches the code that could do either.

**Count, record, then decide.** The row for the request being
decided is inserted *before* the verdict and committed *before*
the refusal is raised, so a throttled request still counts. A
limiter that stopped counting once it began refusing would let a
caller hammer the boundary indefinitely.

Because the current request is in the count, the policy refuses
when the count *exceeds* the ceiling rather than when it meets
it: a ceiling of twenty permits twenty requests, not nineteen.

**Lock ordering.** Up to three buckets are locked in one
transaction, and they are always locked in the fixed order of
``SCOPES`` -- which is sorted -- so two concurrent requests can
never take the same two locks in opposite orders. That is the
whole of the deadlock argument, and it is why the iteration order
is not an implementation detail to be tidied away.

``refund_denied`` is *read* on the request path but *written*
only by :func:`record_refund_denial`, so the two paths lock
disjoint sets of keys and cannot deadlock against each other
either.

**Failure is closed.** If the limiter cannot read or write its
table, the refund is refused. A limiter outage becomes a refund
outage, which is a real cost, and the alternative is an unmetered
money-moving endpoint during a database incident -- precisely
when a leaked credential would be most valuable. OWASP's DoS
cheat sheet does not take a position on this; the choice is ours
and it is recorded in
``docs/security/PHASE_7G_18_RATE_LIMITING_REPORT.md`` §4.6.
"""

from __future__ import annotations

import hashlib
import logging
import uuid

from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core import metrics
from app.core.config import get_settings
from app.core.observability import log_event
from app.payments.refund_rate_policy import (
    SCOPE_ACTOR,
    SCOPE_DENIED,
    SCOPE_ORG,
    SCOPE_PAYMENT,
    SCOPES,
    RateLimitVerdict,
    ScopeObservation,
    plan_refund_rate_limit,
    rules_from_settings,
)
from app.services.request_throttle_store import (
    observe_bucket,
    record_attempt,
)


logger = logging.getLogger("payflow.refund_throttle")


__all__ = [
    "RefundRateLimited",
    "RefundThrottleUnavailable",
    "enforce_refund_rate_limits",
    "record_refund_denial",
    "lock_key",
]


#: The scopes measured and recorded on the request path. Every
#: scope except `refund_denied`, which counts only refusals.
REQUEST_SCOPES = tuple(
    scope for scope in SCOPES if scope != SCOPE_DENIED
)


class RefundRateLimited(Exception):
    """Too many refund requests in the window.

    Carries the wait in whole seconds. The scope is carried for
    logs and metrics and is deliberately **not** published to the
    caller: which bucket was hit, and how large it is, is the
    shape of the control.
    """

    __slots__ = ("retry_after_seconds", "scope")

    def __init__(self, *, retry_after_seconds: int, scope: str):
        super().__init__("Refund rate limit reached")

        self.retry_after_seconds = int(retry_after_seconds)
        self.scope = scope


class RefundThrottleUnavailable(Exception):
    """The limiter could not decide, so nothing may proceed."""

    __slots__ = ()


def lock_key(scope: str, subject: str) -> int:
    """A stable signed 64-bit advisory lock key for one bucket.

    ``pg_advisory_xact_lock`` takes a signed bigint, so the digest
    is truncated to eight bytes and read as signed. Collisions
    between unrelated buckets are possible at 2**-64 and would
    cost only a little serialization, never a wrong answer: the
    lock orders access, the count decides.
    """

    if scope not in SCOPES:
        raise ValueError(f"Unknown refund rate scope: {scope!r}")

    if type(subject) is not str or not subject:
        raise ValueError("subject must be a non-empty string")

    digest = hashlib.sha256(
        f"refund_rate:{scope}:{subject}".encode("utf-8")
    ).digest()

    return int.from_bytes(digest[:8], byteorder="big", signed=True)


def _lock(db: Session, scope: str, subject: str) -> None:
    db.execute(
        text("SELECT pg_advisory_xact_lock(:key)"),
        {"key": lock_key(scope, subject)},
    )


def _subjects(
    *,
    organization_id: uuid.UUID,
    actor_subject: str,
    attempt_id: uuid.UUID,
) -> dict[str, str]:
    """Map each scope to the value it buckets on.

    Rendered lowercase because the column's CHECK admits
    ``^[a-z0-9_-]{1,128}$``: a UUID formats lowercase already, and
    an API key identifier is lowercase hex, but stating it keeps a
    future identifier format from failing the CHECK at runtime on
    a money path.
    """

    return {
        SCOPE_ORG: str(organization_id).lower(),
        SCOPE_ACTOR: actor_subject.lower(),
        SCOPE_PAYMENT: str(attempt_id).lower(),
        SCOPE_DENIED: str(organization_id).lower(),
    }


def enforce_refund_rate_limits(
    db: Session,
    *,
    organization_id: uuid.UUID,
    actor_subject: str,
    attempt_id: uuid.UUID,
    settings=None,
    now: datetime | None = None,
) -> None:
    """Admit one refund request, or refuse it.

    **Commits.** The attempt rows must survive the refusal they
    cause, so this cannot leave them in an open transaction the
    caller will roll back.

    Raises :class:`RefundRateLimited` when a ceiling is met, and
    :class:`RefundThrottleUnavailable` when the limiter could not
    decide at all.

    ``now`` is injectable so window expiry is testable without
    sleeping.
    """

    if not isinstance(organization_id, uuid.UUID):
        raise TypeError("organization_id must be a UUID")

    if not isinstance(attempt_id, uuid.UUID):
        raise TypeError("attempt_id must be a UUID")

    if type(actor_subject) is not str or not actor_subject:
        raise ValueError("actor_subject must be a non-empty string")

    settings = settings if settings is not None else get_settings()

    if getattr(settings, "refund_rate_limit_enabled", True) is not True:
        # Switchable for an operational incident, exactly as
        # `sandbox_refunds_enabled` is. Off means unmetered, which
        # is why it defaults to on and why turning it off is
        # recorded as an event rather than being silent.
        log_event(
            logger,
            "refund_throttle.disabled",
            refund_rate_scope="none",
        )
        metrics.REFUND_THROTTLE.increment(
            scope="none", decision="disabled"
        )
        return

    rules = rules_from_settings(settings)
    by_scope = {rule.scope: rule for rule in rules}

    moment = now if now is not None else datetime.now(timezone.utc)

    subjects = _subjects(
        organization_id=organization_id,
        actor_subject=actor_subject,
        attempt_id=attempt_id,
    )

    observations: dict[str, ScopeObservation] = {}

    try:
        # Fixed order, so two requests cannot take the same locks
        # in opposite orders. See the module docstring.
        for scope in SCOPES:
            rule = by_scope[scope]
            subject = subjects[scope]

            if scope in REQUEST_SCOPES:
                _lock(db, scope, subject)

            cutoff = moment - timedelta(seconds=rule.window_seconds)

            count, oldest = observe_bucket(
                db,
                organization_id=organization_id,
                scope=scope,
                subject=subject,
                cutoff=cutoff,
            )

            if scope in REQUEST_SCOPES:
                # Record before deciding. The row for THIS
                # request has to be in the count, which is why
                # the policy refuses on `>` rather than `>=`.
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

    except SQLAlchemyError:
        db.rollback()

        metrics.REFUND_THROTTLE.increment(
            scope="none", decision="unavailable"
        )

        # The exception text is deliberately not logged: it can
        # carry a connection string. The event name and the
        # metric are what an operator alerts on.
        log_event(
            logger,
            "refund_throttle.unavailable",
            refund_rate_scope="none",
        )

        raise RefundThrottleUnavailable(
            "The refund rate limiter is unavailable"
        ) from None

    verdict: RateLimitVerdict = plan_refund_rate_limit(
        observations, rules=rules
    )

    if not verdict.allowed:
        metrics.REFUND_THROTTLE.increment(
            scope=verdict.scope, decision="limited"
        )

        log_event(
            logger,
            "refund_throttle.limited",
            refund_rate_scope=verdict.scope,
        )

        raise RefundRateLimited(
            retry_after_seconds=verdict.retry_after_seconds,
            scope=verdict.scope,
        )

    metrics.REFUND_THROTTLE.increment(
        scope="none", decision="allowed"
    )


def record_refund_denial(
    db: Session,
    *,
    organization_id: uuid.UUID,
    settings=None,
) -> None:
    """Count one refused refund against the probing bucket.

    Called from the refusal path, which already audits and
    commits, so this does not commit on its own.

    A failure here is swallowed rather than raised. The request
    has already been refused and the caller is already being told
    no; converting a counter write into a second, different
    failure would replace a precise refusal with a vague one. The
    miss is surfaced as a metric instead.
    """

    if not isinstance(organization_id, uuid.UUID):
        raise TypeError("organization_id must be a UUID")

    settings = settings if settings is not None else get_settings()

    if getattr(settings, "refund_rate_limit_enabled", True) is not True:
        return

    try:
        _lock(db, SCOPE_DENIED, str(organization_id).lower())

        record_attempt(
            db,
            organization_id=organization_id,
            scope=SCOPE_DENIED,
            subject=str(organization_id).lower(),
        )

    except SQLAlchemyError:
        metrics.REFUND_THROTTLE.increment(
            scope=SCOPE_DENIED, decision="unavailable"
        )

        log_event(
            logger,
            "refund_throttle.denial_not_counted",
            refund_rate_scope=SCOPE_DENIED,
        )
