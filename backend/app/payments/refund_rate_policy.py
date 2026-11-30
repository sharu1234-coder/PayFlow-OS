"""How fast a merchant may ask for refunds. Pure policy.

Phase 7G.18, closing gap G29 for the refund surface.

No database, no network, no filesystem, no clock. Every function
here is a pure function of values the caller supplies, including
the current time, so exhaustion, recovery and the exact
``Retry-After`` are all testable without sleeping.

**The algorithm is a sliding window over an append-only log**, not
a token bucket, and the reason is privilege rather than
smoothness. A durable token bucket has to decrement a ``tokens``
column, which needs ``UPDATE`` on the limiter's table. No
application role holds ``UPDATE`` on any throttle table in this
system, deliberately, and widening that boundary to build a
limiter would be self-defeating. ``app/models/login_throttle.py``
records the same conclusion from the other direction: an
aggregated counter was rejected there partly because "it would
require ``UPDATE`` on the counter column", and partly because it
"turns a sliding window into a tumbling one, which admits up to
twice the threshold across a boundary".

A token bucket is still the right shape where its state is
genuinely per-process: ``plan_rate_limit`` in
``webhook_ingestion_policy`` is unchanged and still guards the
webhook route.

**The ceilings here are PayFlow's own**, and nothing in this
module imitates a provider's policy.

Corrected 2026-11-30, Phase 7G.19 Step A: this docstring
previously claimed that "no payment provider documents a refund
rate limit -- Stripe, Razorpay, Cashfree and PayPal were all read
for Phase 7G.17A and none states one". **That was wrong, and it
named Cashfree among the providers said to publish nothing.**
Cashfree documents, for the endpoint it calls "Initiate Refund",
a published production limit of **100 requests per minute** with
a "Rate limit type" of "Account", and **30 per minute** in
sandbox. Source:
``https://www.cashfree.com/docs/api-reference/payments/rate-limits.md``
accessed 2026-11-30. Phase 7G.17A read Cashfree's refund API
documentation but not its rate-limits page, which lives under
``api-reference/payments/`` and is not linked from the refund
endpoint reference.

That figure is one provider, one named endpoint, keyed on the
account, with separate production and sandbox values. It is not a
per-credential limit and not a cross-provider norm. Stripe
publishes general limits but nothing refund-specific; PayPal
states that it does not publish a rate-limiting policy; no
published Razorpay figure was found.

The ceilings below were chosen before that figure was known and
are unchanged by it. They remain judgement, set for interactive
and small-batch use, and configuration precisely because a larger
merchant will need them raised. For reference, ``refund_org`` at
20 per minute is five times tighter than Cashfree's published
account figure.
"""

from __future__ import annotations

import math

from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from app.payments import rate_scopes


__all__ = [
    "SCOPES",
    "SCOPE_ACTOR",
    "SCOPE_DENIED",
    "SCOPE_ORG",
    "SCOPE_PAYMENT",
    "DEFAULT_RULES",
    "RefundRateScope",
    "RateLimitRule",
    "ScopeObservation",
    "RateLimitVerdict",
    "plan_refund_rate_limit",
    "retry_after_seconds",
    "rules_from_settings",
]


# ---------------------------------------------------------------
# Scopes
# ---------------------------------------------------------------

#: A whole tenant. Bounds a tenant's total burst, including the
#: burst a leaked credential can produce.
SCOPE_ORG = rate_scopes.SCOPE_REFUND_ORG

#: One credential: an API key identifier, or a dashboard user.
#: Deliberately TIGHTER than the organization, because the unit of
#: compromise is a credential and a tenant with several keys
#: should not have its whole quota drained by one of them.
SCOPE_ACTOR = rate_scopes.SCOPE_REFUND_ACTOR

#: One payment. Bounds repeated attempts against the same
#: attempt, which is the amplification Phase 7G.17A measured: when
#: the provider is unreachable, each request with a NEW
#: idempotency key reserves more balance and flags another
#: reservation.
SCOPE_PAYMENT = rate_scopes.SCOPE_REFUND_PAYMENT

#: Refused requests only. Catches probing and enumeration, which
#: look nothing like legitimate use: a merchant's integration does
#: not discover its own payments by guessing.
SCOPE_DENIED = rate_scopes.SCOPE_REFUND_DENIED

#: The refund buckets, and only those. Unchanged by Phase 7G.19:
#: ``DEFAULT_RULES`` and :func:`rules_from_settings` are derived
#: from it, so widening it in place would have given every new
#: scope a refund default by accident.
#:
#: What Phase 7G.19 did change is where the *vocabulary* lives
#: and what :class:`RateLimitRule` validates against. The names
#: now come from ``app/payments/rate_scopes.py`` so that one
#: module knows every bucket the system has, and a rule may name
#: any of them -- see :data:`rate_scopes.ALL_SCOPES` and the
#: comment in ``__post_init__``.
SCOPES = rate_scopes.REFUND_SCOPES


class RefundRateScope(str, Enum):
    """The same four values, for callers that prefer an enum."""

    ORG = SCOPE_ORG
    ACTOR = SCOPE_ACTOR
    PAYMENT = SCOPE_PAYMENT
    DENIED = SCOPE_DENIED


#: Subject values are stored in a fixed-width column with a
#: CHECK. 128 characters accommodates a UUID and an API key
#: identifier with room to spare, and bounds what one row costs.
MAX_SUBJECT_CHARS = 128

#: The widest window any rule may declare, in seconds. A window
#: longer than this would make the count scan an unbounded number
#: of rows, which turns the limiter into the resource-consumption
#: problem it exists to prevent.
MAX_WINDOW_SECONDS = 86_400

#: The largest ceiling any rule may declare. Not a limit on
#: traffic -- a limit on misconfiguration. A ceiling above this is
#: almost certainly a typo, and a limiter that never fires is
#: indistinguishable from no limiter.
MAX_CEILING = 10_000


# ---------------------------------------------------------------
# Rules
# ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RateLimitRule:
    """One bucket: how many, over how long."""

    scope: str
    window_seconds: int
    ceiling: int

    def __post_init__(self) -> None:
        # Validated against every scope the system declares, not
        # only the refund ones, because this is the shared
        # arithmetic for all of them since Phase 7G.19. The
        # narrower check lives where it can still do work: each
        # store validates the scope against its OWN table's
        # tuple, so a tenant-less scope cannot be written into
        # the tenant-scoped table or the other way round.
        if self.scope not in rate_scopes.ALL_SCOPES:
            raise ValueError(f"Unknown rate limit scope: {self.scope!r}")

        for label, value in (
            ("window_seconds", self.window_seconds),
            ("ceiling", self.ceiling),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{label} must be an int")

            if value < 1:
                raise ValueError(f"{label} must be positive")

        if self.window_seconds > MAX_WINDOW_SECONDS:
            raise ValueError("window_seconds exceeds the maximum")

        if self.ceiling > MAX_CEILING:
            raise ValueError("ceiling exceeds the maximum")


#: The shipped ceilings and windows. Interactive and small-batch
#: use.
#:
#: `refund_actor` is half of `refund_org` on purpose; see
#: SCOPE_ACTOR. `refund_payment` is far above any plausible
#: partial-refund sequence and still bounds the unresolved-balance
#: amplification. `refund_denied` runs over five minutes rather
#: than one because probing is patient.
_DEFAULTS = MappingProxyType(
    {
        SCOPE_ORG: (60, 20),
        SCOPE_ACTOR: (60, 10),
        SCOPE_PAYMENT: (60, 5),
        SCOPE_DENIED: (300, 10),
    }
)

#: The shipped rule set, in ``SCOPES`` order.
#:
#: The order is load-bearing twice over, which is why it is
#: derived from ``SCOPES`` rather than written out again. The
#: limiter locks buckets in rule order, and a fixed order is the
#: whole of the deadlock argument; and ``plan_refund_rate_limit``
#: reports the FIRST breached scope, so a rule set built in a
#: different order than ``SCOPES`` would make a configured
#: deployment report a different bucket than a default one for
#: identical traffic. Deriving both from one sorted sequence
#: removes that divergence instead of documenting it.
DEFAULT_RULES = tuple(
    RateLimitRule(
        scope=scope,
        window_seconds=_DEFAULTS[scope][0],
        ceiling=_DEFAULTS[scope][1],
    )
    for scope in SCOPES
)

_DEFAULTS_BY_SCOPE = MappingProxyType(
    {rule.scope: rule for rule in DEFAULT_RULES}
)


def rules_from_settings(settings) -> tuple[RateLimitRule, ...]:
    """Build the rule set from configuration.

    A missing attribute falls back to the shipped default rather
    than disabling the bucket, so a configuration object that
    predates a new scope cannot silently remove a limit. That
    direction matters: the failure mode of a typo should be "the
    default applied", never "no limit applied".
    """

    built = []

    for scope in SCOPES:
        default = _DEFAULTS_BY_SCOPE[scope]

        window = getattr(
            settings,
            f"{scope}_rate_window_seconds",
            default.window_seconds,
        )
        ceiling = getattr(
            settings,
            f"{scope}_rate_ceiling",
            default.ceiling,
        )

        built.append(
            RateLimitRule(
                scope=scope,
                window_seconds=int(window),
                ceiling=int(ceiling),
            )
        )

    return tuple(built)


# ---------------------------------------------------------------
# Observations and verdicts
# ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ScopeObservation:
    """What the store measured for one bucket.

    ``count`` is how many rows fall inside the window.
    ``oldest_age_seconds`` is how long ago the oldest of them was
    recorded, or ``None`` when there are none. The age, rather
    than a timestamp, so this module needs no timezone handling
    and no clock.
    """

    scope: str
    count: int
    oldest_age_seconds: float | None = None

    def __post_init__(self) -> None:
        # Validated against every scope the system declares, not
        # only the refund ones, because this is the shared
        # arithmetic for all of them since Phase 7G.19. The
        # narrower check lives where it can still do work: each
        # store validates the scope against its OWN table's
        # tuple, so a tenant-less scope cannot be written into
        # the tenant-scoped table or the other way round.
        if self.scope not in rate_scopes.ALL_SCOPES:
            raise ValueError(f"Unknown rate limit scope: {self.scope!r}")

        if isinstance(self.count, bool) or not isinstance(self.count, int):
            raise TypeError("count must be an int")

        if self.count < 0:
            raise ValueError("count must not be negative")

        if self.oldest_age_seconds is not None:
            if isinstance(self.oldest_age_seconds, bool) or not isinstance(
                self.oldest_age_seconds, (int, float)
            ):
                raise TypeError("oldest_age_seconds must be a number")


@dataclass(frozen=True, slots=True)
class RateLimitVerdict:
    """Allow, or refuse with a scope and a wait."""

    allowed: bool
    scope: str | None = None
    retry_after_seconds: int = 0


def retry_after_seconds(
    *,
    window_seconds: int,
    oldest_age_seconds: float | None,
) -> int:
    """How long until the oldest row leaves the window.

    In a sliding window, capacity returns when the oldest counted
    row ages out. That is ``window - age``, rounded **up** so a
    caller that waits exactly this long has actually regained a
    slot, and floored at 1.

    Never zero. MDN documents ``Retry-After`` as "a non-negative
    decimal integer" but does not say what a client should do with
    ``0``, so the header never carries it: a caller honouring the
    value must have capacity when it returns.

    A clock that moved backwards produces a negative age. That is
    clamped to zero elapsed rather than used as a signed value,
    which is the same decision ``plan_rate_limit`` takes: a clock
    adjustment must not hand a caller free capacity, and it must
    not hand them an absurd wait either.
    """

    if oldest_age_seconds is None:
        # Nothing is in the window, so nothing has to age out.
        # Reaching here means the ceiling was met with no rows,
        # which only a zero ceiling could do -- and a rule cannot
        # carry one. Defensive, and bounded.
        return 1

    age = max(float(oldest_age_seconds), 0.0)
    remaining = float(window_seconds) - age

    if remaining <= 0.0:
        return 1

    return max(1, math.ceil(remaining))


def plan_refund_rate_limit(
    observations,
    *,
    rules=DEFAULT_RULES,
) -> RateLimitVerdict:
    """Decide whether one more refund request may proceed.

    ``observations`` maps a scope to its :class:`ScopeObservation`.
    A scope with a rule but no observation is treated as **not
    measured**, which is an error rather than an allowance: a
    limiter that silently skipped a bucket it could not read would
    be the "limiter failures must not disable protection" hole.

    Scopes are evaluated in a fixed order -- the order of
    ``rules`` -- so the same traffic always reports the same
    breached scope and the answer is reproducible.

    **What a ceiling means.** ``count`` is the number of requests
    in the window *including the one being decided* -- the
    service records before it asks -- and a request is refused
    when that count **exceeds** the ceiling. So a ceiling of
    twenty permits twenty requests per window and refuses the
    twenty-first.

    That is ``>``, not ``>=``, and the difference is not
    cosmetic. With ``>=`` the ceiling would be the first refused
    request rather than the last allowed one, so a ceiling of one
    would refuse everything and an operator configuring twenty
    would get nineteen. The concurrency test in
    ``test_refund_throttle_postgres.py`` found exactly that, by
    setting a ceiling of one and watching both workers be
    refused.
    """

    if not rules:
        raise ValueError("At least one rate limit rule is required")

    if not isinstance(observations, dict):
        raise TypeError("observations must be a dict")

    for rule in rules:
        observation = observations.get(rule.scope)

        if observation is None:
            raise ValueError(
                f"No observation supplied for scope {rule.scope!r}"
            )

        if observation.scope != rule.scope:
            raise ValueError("Observation scope does not match its rule")

        if observation.count > rule.ceiling:
            return RateLimitVerdict(
                allowed=False,
                scope=rule.scope,
                retry_after_seconds=retry_after_seconds(
                    window_seconds=rule.window_seconds,
                    oldest_age_seconds=observation.oldest_age_seconds,
                ),
            )

    return RateLimitVerdict(allowed=True)
