"""In-process metrics with cardinality bounded by construction.

Phase 7G.11. No external monitoring service, no new dependency
and no cloud resource: this is a plain in-process registry, so
it costs nothing and can be scraped or snapshotted by whatever a
future deployment chooses.

The central design decision is that **a label's allowed values
are declared when the metric is declared**. A label value that
was not declared is folded into ``other`` rather than creating a
new series. So cardinality is bounded by the source code, and a
defect that passed a payment identifier, an organization
identifier or an email address as a label cannot grow the
registry at all. A test walks every registered metric and
asserts that every label has a finite allowed set and that no
allowed value looks like an identifier.

The alternative — validating label values at the call site —
was rejected because it fails open: the one call site that
forgets is the one that blows up the time series database.

Metrics never participate in an authorization decision. Nothing
here reads a metric, and recording is wrapped so that a defect
in this module cannot fail a payment.
"""

from __future__ import annotations

import re
import threading
from typing import Any


__all__ = [
    "Counter",
    "Histogram",
    "OTHER",
    "REGISTRY",
    "counter",
    "histogram",
    "snapshot",
]


OTHER = "other"

# Fixed millisecond buckets, shared by every duration metric so
# they can be compared with each other.
DURATION_BUCKETS_MS = (
    1.0,
    5.0,
    10.0,
    25.0,
    50.0,
    100.0,
    250.0,
    500.0,
    1000.0,
    2500.0,
    5000.0,
)

# A declared label value must be a short, lowercase, enumerable
# token. This refuses a UUID, an email address, a hex digest and
# anything else unbounded at declaration time, which is where a
# cardinality mistake is cheap to fix.
_ALLOWED_VALUE = re.compile(r"\A[a-z][a-z0-9_]{0,31}\Z")

_MAX_ALLOWED_VALUES = 24


class MetricDefinitionError(ValueError):
    """A metric was declared with an unbounded label."""


def _validate_labels(
    name: str,
    labels: dict[str, tuple[str, ...]],
) -> dict[str, tuple[str, ...]]:
    validated: dict[str, tuple[str, ...]] = {}

    for label, values in labels.items():
        if not _ALLOWED_VALUE.fullmatch(label):
            raise MetricDefinitionError(
                f"{name}: label {label!r} is not a short "
                "lowercase token"
            )

        if not values:
            raise MetricDefinitionError(
                f"{name}: label {label!r} declares no allowed "
                "values, so its cardinality is unbounded"
            )

        if len(values) > _MAX_ALLOWED_VALUES:
            raise MetricDefinitionError(
                f"{name}: label {label!r} declares "
                f"{len(values)} values, above the "
                f"{_MAX_ALLOWED_VALUES} limit"
            )

        for value in values:
            if not _ALLOWED_VALUE.fullmatch(value):
                raise MetricDefinitionError(
                    f"{name}: label {label!r} allows {value!r}, "
                    "which is not a short lowercase token. A "
                    "value derived from data belongs in the "
                    "audit trail, not in a metric label."
                )

        allowed = tuple(values)

        if OTHER not in allowed:
            allowed = allowed + (OTHER,)

        validated[label] = allowed

    return validated


class _Metric:
    __slots__ = ("name", "description", "labels", "_lock", "_series")

    def __init__(self, name, description, labels):
        if not re.fullmatch(r"\A[a-z][a-z0-9_]{2,63}\Z", name):
            raise MetricDefinitionError(
                f"{name!r} is not a valid metric name"
            )

        self.name = name
        self.description = description
        self.labels = _validate_labels(name, labels or {})
        self._lock = threading.Lock()
        self._series: dict[tuple[str, ...], Any] = {}

    def _key(self, given: dict[str, Any]) -> tuple[str, ...]:
        """Fold every label value into its declared set.

        An undeclared value becomes ``other``. This is what makes
        cardinality a property of the source rather than of the
        traffic.
        """

        key = []

        for label, allowed in self.labels.items():
            value = given.get(label, OTHER)

            if not isinstance(value, str):
                value = OTHER
            elif value not in allowed:
                value = OTHER

            key.append(value)

        return tuple(key)

    def series(self):
        with self._lock:
            return {
                tuple(
                    zip(self.labels.keys(), key, strict=True)
                ): self._copy(value)
                for key, value in self._series.items()
            }

    @staticmethod
    def _copy(value):
        return value


class Counter(_Metric):
    """A monotonically increasing count."""

    __slots__ = ()

    def increment(self, amount: int = 1, **labels: Any) -> None:
        try:
            key = self._key(labels)

            with self._lock:
                self._series[key] = (
                    self._series.get(key, 0) + amount
                )
        except Exception:  # noqa: BLE001
            # A metric must never fail the operation it measures.
            return

    def value(self, **labels: Any) -> int:
        key = self._key(labels)

        with self._lock:
            return self._series.get(key, 0)

    def total(self) -> int:
        with self._lock:
            return sum(self._series.values())


class Histogram(_Metric):
    """Bucketed observations, for durations in milliseconds."""

    __slots__ = ("buckets",)

    def __init__(
        self,
        name,
        description,
        labels=None,
        buckets=DURATION_BUCKETS_MS,
    ):
        super().__init__(name, description, labels)
        self.buckets = tuple(buckets)

    def observe(self, value: float, **labels: Any) -> None:
        try:
            key = self._key(labels)
            amount = float(value)

            with self._lock:
                entry = self._series.get(key)

                if entry is None:
                    entry = {
                        "count": 0,
                        "sum": 0.0,
                        "buckets": [0] * (len(self.buckets) + 1),
                    }
                    self._series[key] = entry

                entry["count"] += 1
                entry["sum"] += amount

                index = len(self.buckets)

                for position, edge in enumerate(self.buckets):
                    if amount <= edge:
                        index = position
                        break

                entry["buckets"][index] += 1
        except Exception:  # noqa: BLE001
            return

    def count(self, **labels: Any) -> int:
        key = self._key(labels)

        with self._lock:
            entry = self._series.get(key)

            return 0 if entry is None else entry["count"]

    @staticmethod
    def _copy(value):
        return {
            "count": value["count"],
            "sum": value["sum"],
            "buckets": list(value["buckets"]),
        }


class _Registry:
    def __init__(self):
        self._lock = threading.Lock()
        self._metrics: dict[str, _Metric] = {}

    def register(self, metric: _Metric) -> _Metric:
        with self._lock:
            existing = self._metrics.get(metric.name)

            if existing is not None:
                return existing

            self._metrics[metric.name] = metric

            return metric

    def all(self):
        with self._lock:
            return dict(self._metrics)

    def reset(self) -> None:
        """Clear recorded series. For tests only."""

        with self._lock:
            for metric in self._metrics.values():
                with metric._lock:  # noqa: SLF001
                    metric._series.clear()  # noqa: SLF001


REGISTRY = _Registry()


def counter(name, description, labels=None) -> Counter:
    return REGISTRY.register(Counter(name, description, labels))


def histogram(
    name, description, labels=None, buckets=DURATION_BUCKETS_MS
) -> Histogram:
    return REGISTRY.register(
        Histogram(name, description, labels, buckets)
    )


def snapshot() -> dict[str, Any]:
    """A plain structure describing every recorded series.

    Safe to render: every label value is one of the declared
    tokens, so a snapshot cannot carry tenant or payment data.
    """

    result: dict[str, Any] = {}

    for name, metric in REGISTRY.all().items():
        entry: dict[str, Any] = {
            "description": metric.description,
            "type": (
                "counter"
                if isinstance(metric, Counter)
                else "histogram"
            ),
            "labels": {
                label: list(values)
                for label, values in metric.labels.items()
            },
            "series": [],
        }

        if isinstance(metric, Histogram):
            entry["buckets_ms"] = list(metric.buckets)

        for labels, value in metric.series().items():
            entry["series"].append(
                {
                    "labels": dict(labels),
                    "value": value,
                }
            )

        result[name] = entry

    return result


# ---------------------------------------------------------------
# The declared metric set
# ---------------------------------------------------------------

OUTCOMES = ("ok", "error")

# -- authentication ---------------------------------------------

LOGIN_ATTEMPTS = counter(
    "payflow_login_attempts_total",
    "Login attempts by outcome.",
    {
        "outcome": (
            "succeeded",
            "invalid_credentials",
            "throttled_identifier",
            "throttled_source",
            "address_unavailable",
            "disabled",
            # A database failure during login. Declared, because
            # a login that could not be evaluated is not a
            # credential failure and must be distinguishable.
            "error",
        )
    },
)

# -- payment orders ---------------------------------------------

PAYMENT_ORDERS_CREATED = counter(
    "payflow_payment_orders_total",
    "Payment order creation attempts by outcome.",
    {
        "outcome": (
            "created",
            "replayed",
            "denied",
            "reference_conflict",
            "key_conflict",
            "error",
        )
    },
)

PAYMENT_ORDER_DURATION = histogram(
    "payflow_payment_order_duration_ms",
    "Time to create or replay a payment order.",
    {"outcome": OUTCOMES},
)

# -- payment attempts -------------------------------------------

PAYMENT_ATTEMPTS_CREATED = counter(
    "payflow_payment_attempts_total",
    "Payment attempt creation by outcome.",
    {
        "outcome": (
            "created",
            "denied",
            "order_not_found",
            "conflict",
            "error",
        )
    },
)

# -- payment transitions ----------------------------------------

PAYMENT_TRANSITIONS = counter(
    "payflow_payment_transitions_total",
    "Payment attempt state transitions by trigger and outcome.",
    {
        # Exactly TransitionTrigger's values. A test asserts
        # the enum is a subset of this tuple, because a missing
        # trigger would fold into `other` and the metric would
        # silently aggregate real transitions with unknown ones.
        "trigger": (
            "merchant_cancel",
            "provider_event",
            "provider_fetch",
            "expiry_sweep",
            "recovery",
        ),
        "outcome": (
            "applied",
            "duplicate",
            "denied",
            "not_enabled",
            "conflict",
            "not_found",
            "error",
        ),
    },
)

# -- provider-backed initiation ---------------------------------

PAYMENT_INITIATIONS = counter(
    "payflow_payment_initiations_total",
    "Provider-backed payment initiations by outcome.",
    {
        "outcome": (
            # A provider payment exists and is recorded.
            "created",
            # The key was already used; the stored attempt was
            # returned without calling the provider.
            "replayed",
            # The provider refused and created nothing.
            "declined",
            # Refused before any provider call.
            "denied",
            "conflict",
            "unavailable",
            "not_enabled",
            # The provider outcome is unknown and the order is
            # deliberately left blocked. This is the series to
            # alert on: it needs a human, and retrying is
            # exactly what must not happen.
            "unresolved",
            "error",
        )
    },
)

API_AUTHENTICATIONS = counter(
    "payflow_api_authentications_total",
    "Merchant API key authentications by outcome.",
    {
        # Every sanitized reason the authentication path can
        # produce, plus the two this dependency adds before
        # reaching it. The caller is told none of them -- each
        # failure is the same opaque 401 -- so this series is the
        # only place the difference is visible, which is what
        # makes a credential-stuffing attempt legible to an
        # operator.
        #
        # `tests/test_merchant_api.py` asserts this tuple is a
        # superset of every reason the service and the policy can
        # raise, so a new rejection reason cannot silently become
        # an unlabelled metric.
        "outcome": (
            "ok",
            # Added here, before the service is called.
            "absent",
            "malformed",
            # From merchant_api_authentication.
            "feature_disabled",
            "unknown_locator",
            "digest_mismatch",
            "no_scopes",
            "clock_unavailable",
            "invariant_violation",
            # From api_key_policy.REJECTION_REASONS.
            "not_active",
            "revoked",
            "expired",
            "environment_mismatch",
            "scope_insufficient",
        )
    },
)

CHECKOUT_SESSIONS = counter(
    "payflow_checkout_sessions_total",
    "Hosted checkout sessions created, by creation path.",
    {
        # `dashboard` or `api`. Which path a merchant integrated
        # through is the one operational fact worth knowing here,
        # and it has two values, so the series stays bounded.
        "path": ("dashboard", "api"),
        "outcome": (
            "created",
            "denied",
            "rejected",
            "order_unavailable",
            "unavailable",
            "error",
        ),
    },
)

REFUNDS = counter(
    "payflow_refunds_total",
    "Refund requests, by channel and outcome.",
    {
        # `dashboard` or `api`, matching
        # payment_refunds.requested_via. Two values, so the
        # series stays bounded.
        "path": ("dashboard", "api"),
        "outcome": (
            # The provider accepted and settled it.
            "succeeded",
            # The provider accepted it but has not settled yet.
            "pending",
            # The provider refused. No money moved.
            "failed",
            # The same idempotency key; the first outcome was
            # returned and no second refund was requested.
            "replayed",
            # Refused by policy before any provider was asked:
            # not refundable, wrong currency, over the balance,
            # below the floor, too many refunds.
            "refused",
            # Refused by authorization.
            "denied",
            # Another refund for this payment is in flight, or
            # the same key arrived with different parameters.
            "conflict",
            # The provider's answer is unknown and the reserved
            # balance is deliberately still held. Alert on this
            # one: money may have moved.
            "unresolved",
            # The feature is switched off.
            "unavailable",
            # Refused by the rate limiter before the replay
            # lookup, the reservation and the provider call.
            # Phase 7G.18.
            "rate_limited",
        ),
    },
    # No amount, no currency, no attempt id, no key identifier.
    # An amount is unbounded cardinality and a reference
    # identifies a payer's transaction.
)

REFUND_THROTTLE = counter(
    "payflow_refund_throttle_total",
    "Refund rate-limit decisions, by bucket and decision.",
    {
        # Which bucket refused, or `none` when no single bucket
        # is responsible: an allowed request, a limiter outage,
        # or the limiter switched off.
        "scope": (
            "refund_actor",
            "refund_denied",
            "refund_org",
            "refund_payment",
            "none",
        ),
        "decision": (
            # Admitted. The request went on to the replay
            # lookup.
            "allowed",
            # A ceiling was met. No balance was reserved and no
            # provider was called.
            "limited",
            # The limiter could not decide. The refund was
            # refused, because this endpoint moves money and is
            # not permitted to run unmetered. ALERT ON THIS.
            "unavailable",
            # Switched off by configuration, which means
            # unmetered. Alert on this too: it should be rare
            # and brief.
            "disabled",
        ),
    },
    # No organization id, no key identifier, no attempt id. The
    # bucket's subject is exactly the unbounded-cardinality
    # label this must not carry.
)

SURFACE_THROTTLE = counter(
    "payflow_surface_throttle_total",
    "Rate-limit decisions outside refunds, by surface.",
    {
        # Which surface decided. Deliberately the SURFACE and
        # not the bucket: the refund limiter publishes its scope
        # because four buckets is a bounded, meaningful set,
        # while this counter covers nine buckets across four
        # surfaces and an operator's first question is always
        # "which endpoint", never "which of the three ceilings".
        # The bucket still reaches the logs.
        "surface": (
            # POST /api/v1/merchant/payment-orders
            "order_create",
            # POST /api/v1/merchant/checkout-sessions
            "checkout_create",
            # The hosted checkout, per resolved session.
            "checkout_request",
            # The hosted checkout, per client address, before
            # the token is resolved. Tenant-less.
            "checkout_source",
            # Phase 7G.21. Pre-session identity endpoints, each
            # per client address and tenant-less.
            "register_source",
            "verify_email_source",
            "resend_verification_source",
            # Phase 7G.21. The merchant API's remaining
            # unlimited reads, shared across all of them.
            "merchant_read",
            # Phase 7G.24, gap G29's dashboard item. The
            # dashboard's refund-synchronize route; refund
            # creation is already covered by `request_refund`'s
            # own internal throttle regardless of channel.
            "dashboard_refund",
            # Phase 7G.25, gap G29's "dashboard read protection"
            # item. Every GET the dashboard's HTML surface and the
            # session-authenticated JSON routers share, plus
            # attempt-synchronization (verified-evidence-only, no
            # provider call).
            "session_read",
            # Phase 7G.25. `payments.py`'s session-authenticated
            # payment initiation, the one way to call
            # `initiate_provider_payment` outside the hosted
            # checkout.
            "session_payment",
        ),
        "decision": (
            # Admitted.
            "allowed",
            # A ceiling was met. Nothing was written and no
            # provider was called.
            "limited",
            # The limiter could not decide, so the request was
            # refused. ALERT ON THIS: it means the limiter is
            # broken while the database is otherwise healthy,
            # which is the failure Phase 7G.18's missing
            # `.inline()` produced.
            "unavailable",
            # Switched off by configuration, which means
            # unmetered. Alert on this too: it should be rare
            # and brief.
            "disabled",
        ),
    },
    # No organization id, no key identifier, no order id, no
    # session id, and no address or fingerprint. Every bucket
    # subject on these surfaces is exactly the
    # unbounded-cardinality label this must not carry, and the
    # source fingerprint is additionally a keyed digest of
    # personal data.
)

CHECKOUT_SESSION_REPLACEMENTS = counter(
    "payflow_checkout_session_replacements_total",
    "Attempts to replace an active checkout session.",
    {
        "outcome": (
            # Explicit intent was given and an active session
            # was replaced. The payer's previous link stopped
            # working, which is what the caller asked for.
            "replaced",
            # An active session existed and no explicit intent
            # was given, so the request was REFUSED and the
            # payer's link still works. Phase 7G.19's main
            # behavioural change.
            "refused",
            # Explicit intent was given but there was no active
            # session to replace. Honoured as a plain creation.
            "nothing_to_replace",
            # An idempotent replay of a creation already made.
            # No second session, and no link invalidated.
            "replayed",
        ),
    },
)

CHECKOUT_PAYMENTS = counter(
    "payflow_checkout_payments_total",
    "Payment presses on the hosted checkout, by outcome.",
    {
        "outcome": (
            # The press produced a provider payment.
            "initiated",
            # The same checkout session was submitted again; the
            # derived idempotency key returned the first
            # outcome and no second payment was made.
            "replayed",
            # The provider refused. No money moved.
            "declined",
            # A stale form token. The payer is shown the page
            # again rather than an error.
            #
            # Named `stale_form` rather than after the mechanism:
            # `/api/v1/health/diagnostics` publishes every
            # declared label value, and
            # `test_diagnostics_reveals_no_configuration_or_topology`
            # refuses a body containing "csrf" or "secret" so
            # that a real configuration leak cannot hide among
            # harmless words. It caught both of this phase's
            # first choices. The names below are also the better
            # ones: this is what the page tells the payer.
            "stale_form",
            "conflict",
            "denied",
            # The order has an unresolved provider outcome and
            # is deliberately blocked. Alert on this one.
            "unresolved",
            "unavailable",
        )
    },
)

PROVIDER_EVENT_PROCESSING = counter(
    "payflow_provider_event_processing_total",
    "Verified provider events applied to payment state.",
    {
        "outcome": (
            # A transition was applied from verified evidence.
            "applied",
            # The event named a state the attempt already holds
            # or has moved past.
            "duplicate",
            "stale",
            # No local attempt owns the reference yet.
            "unmatched",
            # A refund event, which this build has no state for.
            "unsupported",
            # The event contradicts the stored state, or a
            # concurrent writer won.
            "conflict",
            "not_enabled",
            "denied",
            "error",
        )
    },
)

REFUND_EVENT_PROCESSING = counter(
    "payflow_refund_event_processing_total",
    "Verified provider events applied to refund state.",
    {
        "outcome": (
            # A transition was applied from verified evidence.
            "applied",
            # The event named a state the refund already holds
            # or has moved past.
            "duplicate",
            "stale",
            # No local refund reference is waiting for events yet.
            "unmatched",
            # The event contradicts the stored state, or a
            # concurrent writer won.
            "conflict",
            "error",
        )
    },
)

# -- webhooks ---------------------------------------------------

WEBHOOK_DELIVERIES = counter(
    "payflow_webhook_deliveries_total",
    "Inbound provider webhook deliveries by outcome.",
    {
        "outcome": (
            "accepted",
            "duplicate",
            "unauthenticated",
            "refused",
            "rate_limited",
            "conflict",
            "unavailable",
            "error",
        )
    },
)

# -- provider credential key management -------------------------

# The local observability for envelope encryption. Deliberately
# label-only and identifier-free: a per-credential decrypt trail
# is what a hosted KMS's own audit log provides, and these series
# do not pretend to replace it. See
# docs/security/PHASE_7G_14_IMPLEMENTATION_REPORT.md for why a
# database-backed decrypt audit was not added.

PROVIDER_CREDENTIAL_SEALS = counter(
    "payflow_provider_credential_seals_total",
    "Provider credential sealing operations by scheme.",
    {
        "scheme": ("legacy", "envelope"),
        "outcome": ("ok", "error"),
    },
)

PROVIDER_CREDENTIAL_OPENS = counter(
    "payflow_provider_credential_opens_total",
    "Provider credential opening attempts by scheme.",
    {
        "scheme": ("legacy", "envelope"),
        "outcome": (
            "ok",
            # The bytes did not verify: a wrong key, a tampered
            # ciphertext or a misbound context, deliberately not
            # distinguished.
            "refused",
            # The key-management service could not answer at
            # all. Separate from "refused" because an outage and
            # a bad signature must not be one number.
            "unavailable",
            # The stored row names a scheme or a key this
            # deployment does not hold, so nothing was tried.
            "unopenable",
        ),
    },
)

PROVIDER_KEK_OPERATIONS = counter(
    "payflow_provider_kek_operations_total",
    "Key-encryption-key operations by provider and outcome.",
    {
        # Label values must match the metric token format, so a
        # provider name is rendered with underscores. The stored
        # column keeps the provider's own spelling.
        "provider": ("local", "aws_kms", "gcp_kms", "openbao"),
        "operation": ("generate", "unwrap"),
        "outcome": ("ok", "refused", "unavailable"),
    },
)

# -- audit ------------------------------------------------------

AUDIT_RECORDS = counter(
    "payflow_audit_records_total",
    "Payment audit records by outcome of the write.",
    {
        "outcome": (
            "written",
            "deduplicated",
            "failed",
            # A write-only path that cannot read back, so
            # new-versus-deduplicated is not observable. Its own
            # label rather than a guess. See
            # payment_audit.record_blind_deduplicated_event.
            "write_only",
        )
    },
)

# -- infrastructure ---------------------------------------------

DATABASE_FAILURES = counter(
    "payflow_database_failures_total",
    "Database failures by operation class.",
    {
        "operation": (
            "readiness",
            "payment_order",
            "payment_attempt",
            "payment_transition",
            "audit",
            "login",
            "webhook",
        )
    },
)

INTERNAL_ERRORS = counter(
    "payflow_internal_errors_total",
    "Unhandled internal errors by component.",
    {
        "component": (
            "payment_order",
            "payment_attempt",
            "payment_transition",
            "audit",
            "login",
            "webhook",
            "health",
        )
    },
)

HEALTH_CHECKS = counter(
    "payflow_health_checks_total",
    "Health probes by kind and outcome.",
    {
        "kind": ("live", "ready"),
        "outcome": ("ok", "unavailable"),
    },
)
