"""Structured logging, correlation and metric cardinality.

Phase 7G.11. No database. These are the properties that make
logs and metrics safe to keep: nothing sensitive is rendered,
a caller cannot inject into a log line, and no label can grow
the registry without a source change.
"""

import json
import logging
import re
import uuid

import pytest

from app.core import metrics
from app.core.observability import (
    CORRELATION_HEADER,
    JsonLogFormatter,
    SENSITIVE_FIELD_PATTERNS,
    bind_correlation_id,
    current_correlation_id,
    log_event,
    new_correlation_id,
    redact,
    reset_correlation_id,
    safe_correlation_id,
    timed_operation,
)


SECRET = "super-secret-value-01234567890123456789"


def render(record_fields, *, event="test.event", level=logging.INFO):
    """Format one record the way the application will."""

    logger = logging.getLogger("payflow.test.render")
    formatter = JsonLogFormatter()

    record = logger.makeRecord(
        logger.name,
        level,
        "test.py",
        1,
        event,
        (),
        None,
    )

    for key, value in record_fields.items():
        setattr(record, key, value)

    return json.loads(formatter.format(record))


# ---------------------------------------------------------------
# Correlation identifiers
# ---------------------------------------------------------------


def test_a_generated_identifier_is_hex_and_long_enough():
    value = new_correlation_id()

    assert re.fullmatch(r"[0-9a-f]{32}", value)
    assert new_correlation_id() != value


def test_a_well_formed_inbound_identifier_is_kept():
    assert safe_correlation_id("abc123-XYZ_456") == "abc123-XYZ_456"


@pytest.mark.parametrize(
    "candidate",
    [
        None,
        "",
        "short",
        "x" * 65,
        "has space",
        "has\nnewline",
        "has\rcarriage",
        "has\x1b[31mescape",
        "semi;colon",
        "quote\"mark",
        "brace{}",
        "../traversal",
        b"bytes",
        12345,
        "tab\there",
        "null\x00byte",
    ],
)
def test_a_malformed_inbound_identifier_is_replaced(candidate):
    """A caller cannot inject into a log line.

    X-Request-ID is attacker-controlled. Accepting it verbatim
    would let one request write arbitrary content, including
    newlines, into every record of that request.
    """

    value = safe_correlation_id(candidate)

    assert value != candidate
    assert re.fullmatch(r"[0-9a-f]{32}", value)


def test_a_malformed_identifier_never_raises():
    class Hostile:
        def __str__(self):
            raise RuntimeError("boom")

    assert re.fullmatch(
        r"[0-9a-f]{32}", safe_correlation_id(Hostile())
    )


def test_the_identifier_is_stable_within_a_context():
    token = bind_correlation_id("stable-identifier-1")

    try:
        assert current_correlation_id() == "stable-identifier-1"
        assert current_correlation_id() == "stable-identifier-1"
    finally:
        reset_correlation_id(token)


def test_one_is_generated_outside_a_request():
    """A background operation's records must still join up."""

    token = bind_correlation_id(None)

    try:
        assert re.fullmatch(
            r"[0-9a-f]{32}", current_correlation_id()
        )
    finally:
        reset_correlation_id(token)


def test_every_record_carries_a_correlation_id():
    token = bind_correlation_id("record-correlation-1")

    try:
        assert (
            render({})["correlation_id"]
            == "record-correlation-1"
        )
    finally:
        reset_correlation_id(token)


# ---------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------


@pytest.mark.parametrize("pattern", SENSITIVE_FIELD_PATTERNS)
def test_every_declared_sensitive_pattern_is_redacted(pattern):
    field = f"merchant_{pattern}_value"

    assert render({field: SECRET})[field] == "[redacted]"


@pytest.mark.parametrize(
    "field",
    [
        "password",
        "Password",
        "PASSWORD",
        "user_password",
        "session_token",
        "csrf_token",
        "authorization",
        "Authorization",
        "cookie",
        "api_key",
        "apiKey",
        "webhook_signature",
        "signing_secret",
        "private_key",
        "card_number",
        "cvv",
        "bank_account",
        "email",
        "user_email",
        "client_ip",
        "source_ip",
        "ip_address",
        "login_fingerprint",
    ],
)
def test_sensitive_field_names_are_redacted(field):
    assert render({field: SECRET})[field] == "[redacted]"


def test_a_nested_sensitive_field_is_redacted():
    rendered = render(
        {"context": {"outer": {"session_token": SECRET}}}
    )

    assert (
        rendered["context"]["outer"]["session_token"]
        == "[redacted]"
    )
    assert SECRET not in json.dumps(rendered)


def test_an_email_address_is_redacted_by_shape():
    """Even under an innocent field name."""

    rendered = render({"note": "contact merchant@example.com now"})

    assert "merchant@example.com" not in rendered["note"]
    assert "[redacted]" in rendered["note"]


def test_a_bearer_token_is_redacted_by_shape():
    rendered = render(
        {"note": "Authorization was Bearer abcdef0123456789xyz"}
    )

    assert "abcdef0123456789xyz" not in rendered["note"]


def test_a_long_hex_digest_is_redacted_by_shape():
    """Catches a fingerprint or digest under any field name."""

    digest = "a" * 48
    rendered = render({"note": f"value {digest} seen"})

    assert digest not in rendered["note"]


def test_a_uuid_value_is_redacted():
    """High-cardinality and tenant-identifying.

    The audit trail records an order or attempt identifier; the
    log records the correlation identifier instead.
    """

    rendered = render({"order": uuid.uuid4()})

    assert rendered["order"] == "[redacted]"


def test_the_log_message_itself_is_scrubbed():
    rendered = render({}, event="failed for merchant@example.com")

    assert "merchant@example.com" not in rendered["event"]


def test_a_very_long_value_is_truncated():
    rendered = render({"note": "x" * 5000})

    assert len(rendered["note"]) < 1000
    assert rendered["note"].endswith("...[truncated]")


def test_redaction_bounds_recursion():
    nested = current = {}

    for _ in range(40):
        current["inner"] = {}
        current = current["inner"]

    assert "[nested]" in json.dumps(redact(nested))


def test_a_long_list_is_bounded():
    assert len(redact(list(range(500)))) == 32


# ---------------------------------------------------------------
# Exception detail never reaches a record
# ---------------------------------------------------------------


def test_only_the_exception_class_is_recorded():
    """An exception message can carry a statement or a parameter.

    psycopg renders the failing SQL and its bound parameters into
    the exception string, so recording the message would put row
    data in the log.
    """

    logger = logging.getLogger("payflow.test.exception")
    formatter = JsonLogFormatter()

    try:
        raise ValueError(
            "connection to host=db user=payflow_runtime "
            f"password={SECRET} failed"
        )
    except ValueError:
        import sys

        record = logger.makeRecord(
            logger.name,
            logging.ERROR,
            "test.py",
            1,
            "operation failed",
            (),
            sys.exc_info(),
        )

    rendered = json.loads(formatter.format(record))

    assert rendered["error_class"] == "ValueError"
    assert SECRET not in json.dumps(rendered)
    assert "password" not in json.dumps(rendered).lower()
    assert "traceback" not in json.dumps(rendered).lower()


# ---------------------------------------------------------------
# Record shape
# ---------------------------------------------------------------


def test_a_record_is_one_line_of_json():
    logger = logging.getLogger("payflow.test.shape")
    formatter = JsonLogFormatter()

    record = logger.makeRecord(
        logger.name,
        logging.INFO,
        "test.py",
        1,
        "multi\nline\nmessage",
        (),
        None,
    )

    rendered = formatter.format(record)

    assert "\n" not in rendered
    json.loads(rendered)


def test_the_consistent_fields_are_always_present():
    rendered = render({})

    for field in (
        "timestamp",
        "level",
        "logger",
        "event",
        "correlation_id",
    ):
        assert field in rendered, field


def test_log_event_attaches_fields_and_correlation(caplog):
    logger = logging.getLogger("payflow.test.log_event")
    token = bind_correlation_id("log-event-correlation")

    try:
        with caplog.at_level(logging.INFO, logger=logger.name):
            log_event(
                logger,
                "payment.order.created",
                outcome="created",
                tenant_known=True,
            )
    finally:
        reset_correlation_id(token)

    record = caplog.records[-1]

    assert record.getMessage() == "payment.order.created"
    assert record.outcome == "created"
    assert record.correlation_id == "log-event-correlation"


# ---------------------------------------------------------------
# timed_operation
# ---------------------------------------------------------------


def test_timed_operation_records_duration_and_outcome(caplog):
    logger = logging.getLogger("payflow.test.timed")

    with caplog.at_level(logging.INFO, logger=logger.name):
        with timed_operation(logger, "payment.order.create") as ctx:
            ctx["outcome"] = "created"

    record = caplog.records[-1]

    assert record.outcome == "created"
    assert isinstance(record.duration_ms, float)
    assert record.duration_ms >= 0


def test_timed_operation_reraises_and_records_the_class(caplog):
    """Observability must never swallow a failure."""

    logger = logging.getLogger("payflow.test.timed_error")

    with caplog.at_level(logging.WARNING, logger=logger.name):
        with pytest.raises(KeyError):
            with timed_operation(logger, "payment.order.create"):
                raise KeyError("boom")

    record = caplog.records[-1]

    assert record.outcome == "error"
    assert record.error_class == "KeyError"


def test_timed_operation_feeds_a_histogram():
    metrics.REGISTRY.reset()

    logger = logging.getLogger("payflow.test.timed_histogram")

    with timed_operation(
        logger,
        "payment.order.create",
        histogram=metrics.PAYMENT_ORDER_DURATION,
    ) as ctx:
        ctx["outcome"] = "ok"

    assert metrics.PAYMENT_ORDER_DURATION.count(outcome="ok") == 1


# ---------------------------------------------------------------
# Metric cardinality is bounded by construction
# ---------------------------------------------------------------


def test_every_registered_metric_declares_finite_labels():
    registered = metrics.REGISTRY.all()

    assert registered

    for name, metric in registered.items():
        for label, allowed in metric.labels.items():
            assert allowed, f"{name}.{label} declares no values"
            assert len(allowed) <= 24, f"{name}.{label}"


_IDENTIFIER_SHAPES = (
    re.compile(r"\A[0-9a-f]{8}-"),
    re.compile(r"\A[0-9a-f]{16,}\Z"),
    re.compile(r"@"),
    re.compile(r"\A\d+\Z"),
)


def test_no_declared_label_value_looks_like_an_identifier():
    """Bounded cardinality, asserted over the whole registry.

    A label value derived from data -- an organization id, an
    order id, an email address, a digest -- belongs in the audit
    trail, which has tenant scoping and privilege control. A
    metric label has neither and is unbounded.
    """

    for name, metric in metrics.REGISTRY.all().items():
        for label, allowed in metric.labels.items():
            for value in allowed:
                assert re.fullmatch(
                    r"[a-z][a-z0-9_]{0,31}", value
                ), f"{name}.{label}={value!r}"

                for shape in _IDENTIFIER_SHAPES:
                    assert not shape.search(value), (
                        f"{name}.{label}={value!r} looks like an "
                        "identifier"
                    )


@pytest.mark.parametrize(
    "hostile",
    [
        "a3f5c9e1-2b4d-4c6e-8a0b-1d2e3f4a5b6c",
        "merchant@example.com",
        "f" * 32,
        "ORG-12345",
        "org id with spaces",
        "",
        None,
        12345,
        object(),
    ],
)
def test_an_undeclared_label_value_does_not_create_a_series(
    hostile,
):
    """The property that makes a cardinality defect harmless.

    An undeclared value is folded into `other` rather than
    opening a new time series, so passing an identifier by
    mistake cannot grow the registry.
    """

    metrics.REGISTRY.reset()

    before = len(metrics.WEBHOOK_DELIVERIES.series())

    metrics.WEBHOOK_DELIVERIES.increment(outcome=hostile)

    after = metrics.WEBHOOK_DELIVERIES.series()

    assert len(after) == before + 1
    assert metrics.WEBHOOK_DELIVERIES.value(outcome="other") == 1


def test_many_distinct_hostile_values_collapse_to_one_series():
    metrics.REGISTRY.reset()

    for index in range(500):
        metrics.WEBHOOK_DELIVERIES.increment(
            outcome=f"{uuid.uuid4()}"
        )

    assert len(metrics.WEBHOOK_DELIVERIES.series()) == 1
    assert metrics.WEBHOOK_DELIVERIES.value(outcome="other") == 500


def test_a_declared_value_records_normally():
    metrics.REGISTRY.reset()

    metrics.WEBHOOK_DELIVERIES.increment(outcome="accepted")
    metrics.WEBHOOK_DELIVERIES.increment(outcome="accepted")
    metrics.WEBHOOK_DELIVERIES.increment(outcome="duplicate")

    assert (
        metrics.WEBHOOK_DELIVERIES.value(outcome="accepted") == 2
    )
    assert (
        metrics.WEBHOOK_DELIVERIES.value(outcome="duplicate") == 1
    )


def test_an_unbounded_label_is_refused_at_declaration():
    with pytest.raises(metrics.MetricDefinitionError):
        metrics.Counter(
            "payflow_test_unbounded",
            "Declares a label with no allowed values.",
            {"organization": ()},
        )


@pytest.mark.parametrize(
    "value",
    [
        "a3f5c9e1-2b4d",
        "merchant@example.com",
        "MixedCase",
        "has space",
        "x" * 40,
    ],
)
def test_an_identifier_shaped_allowed_value_is_refused(value):
    """A cardinality mistake fails where it is cheap to fix."""

    with pytest.raises(metrics.MetricDefinitionError):
        metrics.Counter(
            "payflow_test_identifier_label",
            "Declares an identifier as an allowed value.",
            {"subject": (value,)},
        )


def test_too_many_allowed_values_are_refused():
    with pytest.raises(metrics.MetricDefinitionError):
        metrics.Counter(
            "payflow_test_wide_label",
            "Declares more values than the limit.",
            {"outcome": tuple(f"v{n}" for n in range(40))},
        )


def test_recording_never_raises_on_a_hostile_value():
    """A metric must not be able to fail a payment."""

    class Hostile:
        def __hash__(self):
            raise RuntimeError("boom")

    metrics.PAYMENT_ORDERS_CREATED.increment(outcome=Hostile())
    metrics.PAYMENT_ORDER_DURATION.observe(
        float("nan"), outcome=Hostile()
    )


def test_histogram_buckets_are_shared_and_fixed():
    for metric in metrics.REGISTRY.all().values():
        if isinstance(metric, metrics.Histogram):
            assert metric.buckets == metrics.DURATION_BUCKETS_MS


def test_histogram_places_observations_in_buckets():
    metrics.REGISTRY.reset()

    for value in (0.5, 7.0, 300.0, 99999.0):
        metrics.PAYMENT_ORDER_DURATION.observe(
            value, outcome="ok"
        )

    assert metrics.PAYMENT_ORDER_DURATION.count(outcome="ok") == 4

    series = metrics.PAYMENT_ORDER_DURATION.series()
    entry = series[(("outcome", "ok"),)]

    assert entry["count"] == 4
    assert sum(entry["buckets"]) == 4
    # The last bucket is the overflow bucket.
    assert entry["buckets"][-1] == 1


# ---------------------------------------------------------------
# The snapshot is safe to render
# ---------------------------------------------------------------


def test_a_snapshot_carries_no_identifier_or_secret():
    metrics.REGISTRY.reset()

    metrics.LOGIN_ATTEMPTS.increment(outcome="succeeded")
    metrics.WEBHOOK_DELIVERIES.increment(
        outcome=f"{uuid.uuid4()}"
    )
    metrics.PAYMENT_ORDERS_CREATED.increment(
        outcome="merchant@example.com"
    )

    rendered = json.dumps(metrics.snapshot())

    assert "@" not in rendered
    assert not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}", rendered)
    assert SECRET not in rendered


def test_the_snapshot_describes_every_declared_metric():
    taken = metrics.snapshot()

    for name in metrics.REGISTRY.all():
        assert name in taken
        assert taken[name]["description"]
        assert taken[name]["type"] in ("counter", "histogram")


def test_the_required_metric_families_exist():
    """Phase 7G.11 asked for these specifically."""

    names = set(metrics.REGISTRY.all())

    for required in (
        "payflow_login_attempts_total",
        "payflow_payment_orders_total",
        "payflow_payment_attempts_total",
        "payflow_payment_transitions_total",
        "payflow_webhook_deliveries_total",
        "payflow_database_failures_total",
        "payflow_internal_errors_total",
        "payflow_audit_records_total",
        "payflow_health_checks_total",
    ):
        assert required in names, required


def test_login_metric_covers_success_failure_and_throttling():
    allowed = metrics.LOGIN_ATTEMPTS.labels["outcome"]

    assert "succeeded" in allowed
    assert "invalid_credentials" in allowed
    assert "throttled_identifier" in allowed
    assert "throttled_source" in allowed


def test_webhook_metric_covers_accepted_rejected_and_duplicate():
    allowed = metrics.WEBHOOK_DELIVERIES.labels["outcome"]

    assert "accepted" in allowed
    assert "duplicate" in allowed
    assert "unauthenticated" in allowed
    assert "refused" in allowed


def test_the_correlation_header_name_is_the_conventional_one():
    assert CORRELATION_HEADER == "X-Request-ID"


# ---------------------------------------------------------------
# Hardening found while instrumenting the webhook route
# ---------------------------------------------------------------


def test_a_stringified_uuid_is_redacted():
    """`str(some_id)` survived the long-hex pattern.

    A UUID's dashes break the word boundary, and several call
    sites pass the text form rather than the object. A tenant or
    payment identifier belongs in the audit trail, which has
    tenant scoping; a log line carries the correlation
    identifier instead.
    """

    identifier = str(uuid.uuid4())

    rendered = render({"note": f"organization {identifier} seen"})

    assert identifier not in rendered["note"]
    assert "[redacted]" in rendered["note"]


def test_a_stringified_uuid_field_value_is_redacted():
    rendered = render({"organization_id": str(uuid.uuid4())})

    assert rendered["organization_id"] == "[redacted]"


@pytest.mark.parametrize(
    "field", ["client", "peer", "host", "peer_host"]
)
def test_a_client_address_field_is_redacted(field):
    """The webhook route logs its peer as a bare `client`.

    That is a client address, and Phase 7G.7 gap G13 notes that
    client attribution is attacker-influenced without a trusted
    proxy policy. Either way it does not belong in a log line.
    """

    assert render({field: "192.0.2.42"})[field] == "[redacted]"


def test_the_correlation_id_is_never_scrubbed():
    """It is 32 hex characters, which the long-hex rule matches.

    It has to survive: it is the only field that joins a record
    to the audit trail.
    """

    token = bind_correlation_id(None)

    try:
        value = current_correlation_id()
        rendered = render({})

        assert rendered["correlation_id"] == value
        assert len(rendered["correlation_id"]) == 32
    finally:
        reset_correlation_id(token)


# ---------------------------------------------------------------
# The request line contains a secret for this system
# ---------------------------------------------------------------


def test_request_line_loggers_are_held_at_warning():
    """The webhook endpoint token lives in the URL path.

    `POST /api/v1/provider-webhooks/<endpoint token>` -- so any
    logger that emits a request line emits the token. Both
    uvicorn's access logger and the httpx client do, at INFO.

    Raising the root level to INFO without holding these down
    converts a known-and-avoided leak into an active one. That
    regression happened while writing this module and was caught
    by the webhook route's own
    test_logging_never_records_the_endpoint_token_or_body.
    """

    from app.core.observability import (
        REQUEST_LINE_LOGGERS,
        configure_logging,
    )

    root = logging.getLogger()
    previous_handlers = list(root.handlers)
    previous_level = root.level
    previous = {
        name: logging.getLogger(name).level
        for name in REQUEST_LINE_LOGGERS
    }

    try:
        configure_logging()

        for name in REQUEST_LINE_LOGGERS:
            assert (
                logging.getLogger(name).level
                >= logging.WARNING
            ), name

        # And the root is still at INFO, so application records
        # are kept.
        assert root.level == logging.INFO
    finally:
        for name, level in previous.items():
            logging.getLogger(name).setLevel(level)

        for handler in list(root.handlers):
            root.removeHandler(handler)

        for handler in previous_handlers:
            root.addHandler(handler)

        root.setLevel(previous_level)


def test_uvicorn_access_is_in_the_silenced_set():
    """Named explicitly: it is the production leak, not httpx.

    httpx only emits a request line under the test client.
    uvicorn.access emits one for every real delivery.
    """

    from app.core.observability import REQUEST_LINE_LOGGERS

    assert "uvicorn.access" in REQUEST_LINE_LOGGERS
    assert "httpx" in REQUEST_LINE_LOGGERS
