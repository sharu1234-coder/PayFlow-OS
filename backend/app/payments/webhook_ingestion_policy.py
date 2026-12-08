"""Admission policy for inbound provider webhook requests.

Pure policy. No I/O, no database, no clock, no logging, no
framework types. Everything here is a function of its arguments,
so the whole admission decision table can be exercised offline.

This module answers one question: may this HTTP request be
allowed to consume server work, and if not, what exactly do we
say back? It deliberately does NOT decide whether the request is
authentic. Authenticity is decided by the verification chain in
app.services.provider_webhook_verification, after admission.

Two separate ideas are kept apart on purpose:

    Framing problems are about HTTP transport. A missing
    Content-Length, an oversized body or the wrong media type is
    a public, non-secret property of the request, and reporting
    them distinctly tells an attacker nothing it did not already
    know from the specification.

    Credential problems are about authenticity. Missing headers,
    malformed headers, unknown endpoint tokens, wrong signatures,
    stale timestamps and unopenable secrets all collapse into one
    identical 401 response. A caller must not be able to tell
    which stage it reached, because that difference is an oracle:
    it would distinguish a real endpoint token from a guess.

The rate limiter is here rather than in the route because a
token bucket is a pure function of its previous state and the
current time. Keeping it pure is what makes it testable without
sleeping.
"""

from dataclasses import dataclass
from enum import Enum
import re

from app.payments.webhook_contracts import MAX_EVENT_BYTES


# One body-size limit for the whole system. The verifier applies
# the same bound to the bytes it signs over; admitting a larger
# body here would only move the rejection later, after the server
# had already paid to buffer it.
MAX_WEBHOOK_BODY_BYTES = MAX_EVENT_BYTES

SIGNATURE_HEADER = "x-payflow-signature"
TIMESTAMP_HEADER = "x-payflow-timestamp"

# The only media type the sandbox provider sends. Parameters are
# permitted so that "application/json; charset=utf-8" is accepted,
# but the type itself must match exactly: no wildcards, and no
# "+json" suffix matching, because a structured-suffix type is a
# different format with different parsing rules.
JSON_MEDIA_TYPE = "application/json"

# Pre-authentication work is bounded per client. These numbers
# allow a provider to burst a backlog of retries while keeping a
# single unauthenticated source from forcing unbounded HMAC and
# AEAD work. Verification is deliberately cheap but not free.
RATE_LIMIT_CAPACITY = 60
RATE_LIMIT_REFILL_PER_SECOND = 2.0

# The limiter keeps one small record per client key. The map is
# bounded so that a flood of distinct source addresses cannot
# grow it without limit; the least recently updated record is
# discarded first.
MAX_TRACKED_CLIENTS = 4096

# The single client-facing message for every authentication
# failure. One string, one status, no variation.
UNAUTHENTICATED_DETAIL = "Unauthenticated webhook"

_SIGNATURE_PATTERN = re.compile(
    r"v1=[0-9a-f]{64}\Z",
    flags=re.ASCII,
)

_TIMESTAMP_PATTERN = re.compile(
    r"[1-9][0-9]{9,11}\Z",
    flags=re.ASCII,
)

_CONTENT_LENGTH_PATTERN = re.compile(
    r"(?:0|[1-9][0-9]{0,9})\Z",
    flags=re.ASCII,
)

# The endpoint selector as it appears in the URL path: 43
# characters of URL-safe base64 without padding. Matching the
# shape here lets an obviously-malformed path be refused before
# any digest is computed or any row is read.
_ENDPOINT_TOKEN_PATTERN = re.compile(
    r"[A-Za-z0-9_-]{43}\Z",
    flags=re.ASCII,
)


class AdmissionOutcome(str, Enum):
    """Why a request was admitted or refused.

    The value is a stable, sanitized identifier for server-side
    logs and metrics. It is never returned to a caller.
    """

    ACCEPT = "accept"

    # Framing. Distinguishable; nothing secret is revealed.
    LENGTH_REQUIRED = "length_required"
    BODY_TOO_LARGE = "body_too_large"
    EMPTY_BODY = "empty_body"
    LENGTH_MISMATCH = "length_mismatch"
    UNSUPPORTED_MEDIA_TYPE = "unsupported_media_type"
    RATE_LIMITED = "rate_limited"

    # Authentication. All of these produce one identical response.
    MALFORMED_ENDPOINT_TOKEN = "malformed_endpoint_token"
    MISSING_SIGNATURE = "missing_signature"
    MALFORMED_SIGNATURE = "malformed_signature"
    MISSING_TIMESTAMP = "missing_timestamp"
    MALFORMED_TIMESTAMP = "malformed_timestamp"


# Outcomes that must be indistinguishable from one another, and
# from a failed signature check, in the HTTP response.
AUTHENTICATION_OUTCOMES = frozenset({
    AdmissionOutcome.MALFORMED_ENDPOINT_TOKEN,
    AdmissionOutcome.MISSING_SIGNATURE,
    AdmissionOutcome.MALFORMED_SIGNATURE,
    AdmissionOutcome.MISSING_TIMESTAMP,
    AdmissionOutcome.MALFORMED_TIMESTAMP,
})

_STATUS_CODES = {
    AdmissionOutcome.ACCEPT: 202,
    AdmissionOutcome.LENGTH_REQUIRED: 411,
    AdmissionOutcome.BODY_TOO_LARGE: 413,
    AdmissionOutcome.EMPTY_BODY: 400,
    AdmissionOutcome.LENGTH_MISMATCH: 400,
    AdmissionOutcome.UNSUPPORTED_MEDIA_TYPE: 415,
    AdmissionOutcome.RATE_LIMITED: 429,
    AdmissionOutcome.MALFORMED_ENDPOINT_TOKEN: 401,
    AdmissionOutcome.MISSING_SIGNATURE: 401,
    AdmissionOutcome.MALFORMED_SIGNATURE: 401,
    AdmissionOutcome.MISSING_TIMESTAMP: 401,
    AdmissionOutcome.MALFORMED_TIMESTAMP: 401,
}

_DETAILS = {
    AdmissionOutcome.LENGTH_REQUIRED: (
        "Content-Length is required"
    ),
    AdmissionOutcome.BODY_TOO_LARGE: "Webhook body is too large",
    AdmissionOutcome.EMPTY_BODY: "Webhook body is empty",
    AdmissionOutcome.LENGTH_MISMATCH: (
        "Webhook body length does not match Content-Length"
    ),
    AdmissionOutcome.UNSUPPORTED_MEDIA_TYPE: (
        "Webhook body must be application/json"
    ),
    AdmissionOutcome.RATE_LIMITED: "Too many webhook requests",
}


def status_code_for(outcome: AdmissionOutcome) -> int:
    """The HTTP status one outcome must produce."""

    return _STATUS_CODES[AdmissionOutcome(outcome)]


def detail_for(outcome: AdmissionOutcome) -> str:
    """The client-facing message one outcome must produce.

    Every authentication outcome yields the same string, so the
    response body cannot be used to tell them apart.
    """

    outcome = AdmissionOutcome(outcome)

    if outcome in AUTHENTICATION_OUTCOMES:
        return UNAUTHENTICATED_DETAIL

    return _DETAILS[outcome]


@dataclass(frozen=True, slots=True)
class AdmissionDecision:
    """The complete admission answer for one request."""

    outcome: AdmissionOutcome
    declared_length: int = 0
    retry_after_seconds: int = 0

    @property
    def admitted(self) -> bool:
        return self.outcome is AdmissionOutcome.ACCEPT

    @property
    def status_code(self) -> int:
        return status_code_for(self.outcome)

    @property
    def detail(self) -> str:
        return detail_for(self.outcome)

    @property
    def reveals_stage(self) -> bool:
        """True when the response distinguishes auth stages.

        Always False by construction. Asserted by tests so that a
        future edit which gives one authentication outcome its own
        status or message fails loudly.
        """

        if self.outcome not in AUTHENTICATION_OUTCOMES:
            return False

        return (
            self.status_code != 401
            or self.detail != UNAUTHENTICATED_DETAIL
        )


def is_endpoint_token_shaped(value) -> bool:
    """Cheap shape check on the URL selector.

    A digest is not computed and no row is read for a path that
    cannot possibly be a token. This is an efficiency guard, not a
    security boundary: a correctly shaped unknown token still ends
    at the same 401.
    """

    return (
        type(value) is str
        and _ENDPOINT_TOKEN_PATTERN.fullmatch(value) is not None
    )


def is_json_media_type(value) -> bool:
    """Whether a Content-Type header names exactly JSON.

    Only the media type is compared; parameters such as a charset
    are ignored. A missing header is not JSON.
    """

    if type(value) is not str:
        return False

    media_type = value.split(";", 1)[0].strip().lower()

    return media_type == JSON_MEDIA_TYPE


def parse_content_length(value) -> int | None:
    """Parse a declared body length, or None if unusable.

    A missing, non-numeric, negative, signed, padded or
    multi-valued Content-Length is unusable. Requiring a clean
    declaration is what lets the body be refused before it is
    read.
    """

    if type(value) is not str:
        return None

    if _CONTENT_LENGTH_PATTERN.fullmatch(value) is None:
        return None

    return int(value)


def plan_admission(
    *,
    endpoint_token,
    content_type,
    content_length,
    signature,
    timestamp,
    rate_limited: bool = False,
    retry_after_seconds: int = 0,
) -> AdmissionDecision:
    """Decide whether one request may proceed to verification.

    Order matters. The cheapest and least revealing checks run
    first: a request refused for its framing never reaches the
    credential store, and a rate-limited client never causes a
    digest to be computed.

    Framing is checked before authentication so that an oversized
    or wrongly typed body is reported as such instead of being
    buffered and then rejected as unauthenticated. This ordering
    reveals nothing, because framing is a property of the caller's
    own request rather than of our stored state.
    """

    if rate_limited:
        return AdmissionDecision(
            outcome=AdmissionOutcome.RATE_LIMITED,
            retry_after_seconds=max(int(retry_after_seconds), 1),
        )

    if not is_json_media_type(content_type):
        return AdmissionDecision(
            outcome=AdmissionOutcome.UNSUPPORTED_MEDIA_TYPE,
        )

    declared = parse_content_length(content_length)

    if declared is None:
        return AdmissionDecision(
            outcome=AdmissionOutcome.LENGTH_REQUIRED,
        )

    if declared > MAX_WEBHOOK_BODY_BYTES:
        return AdmissionDecision(
            outcome=AdmissionOutcome.BODY_TOO_LARGE,
            declared_length=declared,
        )

    if declared == 0:
        return AdmissionDecision(
            outcome=AdmissionOutcome.EMPTY_BODY,
        )

    if not is_endpoint_token_shaped(endpoint_token):
        return AdmissionDecision(
            outcome=AdmissionOutcome.MALFORMED_ENDPOINT_TOKEN,
            declared_length=declared,
        )

    if signature is None:
        return AdmissionDecision(
            outcome=AdmissionOutcome.MISSING_SIGNATURE,
            declared_length=declared,
        )

    if (
        type(signature) is not str
        or _SIGNATURE_PATTERN.fullmatch(signature) is None
    ):
        return AdmissionDecision(
            outcome=AdmissionOutcome.MALFORMED_SIGNATURE,
            declared_length=declared,
        )

    if timestamp is None:
        return AdmissionDecision(
            outcome=AdmissionOutcome.MISSING_TIMESTAMP,
            declared_length=declared,
        )

    if (
        type(timestamp) is not str
        or _TIMESTAMP_PATTERN.fullmatch(timestamp) is None
    ):
        return AdmissionDecision(
            outcome=AdmissionOutcome.MALFORMED_TIMESTAMP,
            declared_length=declared,
        )

    return AdmissionDecision(
        outcome=AdmissionOutcome.ACCEPT,
        declared_length=declared,
    )


@dataclass(frozen=True, slots=True)
class BucketState:
    """One client's token bucket at a point in time."""

    tokens: float
    updated_at: float


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    allowed: bool
    state: BucketState
    retry_after_seconds: int


def new_bucket(*, now: float) -> BucketState:
    return BucketState(
        tokens=float(RATE_LIMIT_CAPACITY),
        updated_at=float(now),
    )


def plan_rate_limit(
    state: BucketState | None,
    *,
    now: float,
    capacity: int = RATE_LIMIT_CAPACITY,
    refill_per_second: float = RATE_LIMIT_REFILL_PER_SECOND,
) -> RateLimitDecision:
    """Spend one token from a client's bucket.

    A pure function of the previous state and the current time, so
    exhaustion and recovery are both testable without sleeping.

    Time running backwards is treated as no elapsed time rather
    than as a refund. A clock adjustment must not hand a caller
    free capacity, which is why the elapsed interval is clamped at
    zero instead of being used as a signed value.
    """

    if capacity < 1:
        raise ValueError("Rate limit capacity must be positive")

    if refill_per_second <= 0:
        raise ValueError("Rate limit refill must be positive")

    now = float(now)

    if state is None:
        tokens = float(capacity)
    else:
        elapsed = max(now - state.updated_at, 0.0)

        tokens = min(
            float(capacity),
            state.tokens + elapsed * refill_per_second,
        )

    if tokens >= 1.0:
        return RateLimitDecision(
            allowed=True,
            state=BucketState(
                tokens=tokens - 1.0,
                updated_at=now,
            ),
            retry_after_seconds=0,
        )

    # Report whole seconds, rounded up and never zero, so a
    # caller honouring Retry-After actually has a token when it
    # returns.
    missing = 1.0 - tokens
    wait = missing / refill_per_second

    return RateLimitDecision(
        allowed=False,
        state=BucketState(tokens=tokens, updated_at=now),
        retry_after_seconds=max(1, -(-int(wait * 1000) // 1000)),
    )
