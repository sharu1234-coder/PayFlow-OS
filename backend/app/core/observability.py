"""Structured logging and request correlation.

Phase 7G.11. Closes Phase 7G.7 gap G15: the webhook route
already used ``extra={...}``, which is the right shape, but
nothing configured a structured formatter, a request identifier
or explicit redaction, so records from the two processes could
not be correlated with each other or with database state.

Three properties are load-bearing and each is pinned by a test.

**An inbound correlation identifier is never trusted verbatim.**
``X-Request-ID`` is caller-supplied. A caller could otherwise
inject newlines, ANSI escapes or a megabyte of text into every
log line, or forge another request's identifier. So an inbound
value is accepted only if it matches a strict shape, and is
replaced with a freshly generated one otherwise.

**Redaction is applied to the rendered record, not trusted to
call sites.** A field whose name looks sensitive is replaced
before the record is emitted, so a future ``extra={...}`` that
passes a token cannot leak it just because the author did not
know the rule.

**No log record carries a payment identifier, an email address
or a raw client address.** Those belong in the database, which
has tenant scoping and privilege control; a log file has
neither. Logs carry the correlation identifier, which joins back
to the audit trail.

This module configures logging only when ``configure_logging``
is called, so importing it changes nothing.
"""

from __future__ import annotations

import datetime as _datetime
import json
import logging
import re
import secrets
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any


__all__ = [
    "CORRELATION_HEADER",
    "CorrelationIdMiddleware",
    "JsonLogFormatter",
    "bind_correlation_id",
    "configure_logging",
    "current_correlation_id",
    "log_event",
    "new_correlation_id",
    "redact",
    "safe_correlation_id",
    "timed_operation",
]


CORRELATION_HEADER = "X-Request-ID"

# 16 bytes of entropy, hex encoded. Long enough not to collide
# across a deployment's lifetime, short enough to read in a log.
_GENERATED_LENGTH = 32

# A caller-supplied identifier is accepted only in this shape.
# No whitespace, no control character, no escape sequence, and a
# hard length bound, so a request cannot inject a log line or
# inflate a record.
_ACCEPTED_CORRELATION = re.compile(r"\A[A-Za-z0-9_-]{8,64}\Z")

_correlation_id: ContextVar[str | None] = ContextVar(
    "payflow_correlation_id",
    default=None,
)


# ---------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------

# Field names whose values must never reach a log record. The
# first group mirrors app/services/audit_integrity.py so the two
# guards cannot drift apart in spirit; the rest are log-specific.
SENSITIVE_FIELD_PATTERNS = (
    "password",
    "token",
    "secret",
    "authorization",
    "cookie",
    "private_key",
    "api_key",
    "apikey",
    "cvv",
    "card_number",
    "pan",
    "bank_account",
    "signature",
    "credential",
    "session",
    # Identifying, not secret, but still never in a log line.
    "email",
    "client_ip",
    "source_ip",
    "ip_address",
    "fingerprint",
    "address",
    # The webhook route logs its peer under the bare name
    # `client`. That is a client address, so it is covered here
    # rather than left to each call site to remember.
    "client",
    "peer",
    "host",
)

REDACTED = "[redacted]"

# Values that look like a secret regardless of their field name.
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")
_EMAIL = re.compile(
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
)
_LONG_HEX = re.compile(r"\b[0-9a-fA-F]{32,}\b")

# A UUID in text form. The long-hex pattern does not catch one,
# because the dashes break the word boundary, and several call
# sites pass `str(some_id)` rather than the UUID object. A tenant
# or payment identifier belongs in the audit trail, which has
# tenant scoping; a log line carries the correlation identifier.
_UUID_TEXT = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)

_MAX_VALUE_LENGTH = 512


def _normalize(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(name).casefold())


def _looks_sensitive(name: str) -> bool:
    normalized = _normalize(name)

    return any(
        pattern in normalized
        for pattern in SENSITIVE_FIELD_PATTERNS
    )


def _scrub_text(value: str) -> str:
    value = _BEARER.sub(REDACTED, value)
    value = _EMAIL.sub(REDACTED, value)
    value = _UUID_TEXT.sub(REDACTED, value)
    value = _LONG_HEX.sub(REDACTED, value)

    if len(value) > _MAX_VALUE_LENGTH:
        value = value[:_MAX_VALUE_LENGTH] + "...[truncated]"

    return value


def redact(value: Any, *, depth: int = 0) -> Any:
    """Return ``value`` with sensitive fields and shapes removed.

    Applied to every structured field before a record is
    emitted, so a call site that passes something it should not
    is corrected rather than trusted.
    """

    if depth > 6:
        return "[nested]"

    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}

        for key, item in value.items():
            name = str(key)

            if _looks_sensitive(name):
                cleaned[name] = REDACTED
            else:
                cleaned[name] = redact(item, depth=depth + 1)

        return cleaned

    if isinstance(value, (list, tuple)):
        return [
            redact(item, depth=depth + 1) for item in value[:32]
        ]

    if isinstance(value, str):
        return _scrub_text(value)

    if isinstance(value, (int, float, bool)) or value is None:
        return value

    if isinstance(value, uuid.UUID):
        # A raw identifier is not a secret, but it is
        # high-cardinality and tenant-identifying. The audit
        # trail records it; the log does not.
        return REDACTED

    return _scrub_text(str(value))


# ---------------------------------------------------------------
# Correlation identifiers
# ---------------------------------------------------------------


def new_correlation_id() -> str:
    return secrets.token_hex(_GENERATED_LENGTH // 2)


def safe_correlation_id(candidate: object) -> str:
    """Accept a caller's identifier, or mint a fresh one.

    Never raises: a malformed inbound header must not be able to
    fail a request, only to be ignored.
    """

    if isinstance(candidate, str) and _ACCEPTED_CORRELATION.fullmatch(
        candidate
    ):
        return candidate

    return new_correlation_id()


def current_correlation_id() -> str:
    """The identifier for the operation in flight.

    Outside a request, for example in a test or a management
    command, one is generated and bound on first use so every
    record can still be joined.
    """

    value = _correlation_id.get()

    if value is None:
        value = new_correlation_id()
        _correlation_id.set(value)

    return value


def bind_correlation_id(value: object):
    """Bind an identifier for the current context.

    Returns the context token, so a caller can restore the
    previous value.
    """

    return _correlation_id.set(safe_correlation_id(value))


def reset_correlation_id(token) -> None:
    _correlation_id.reset(token)


class CorrelationIdMiddleware:
    """Bind a correlation identifier for the duration of a request.

    Pure ASGI rather than Starlette's BaseHTTPMiddleware, so the
    context variable is set on the same task that runs the
    endpoint and therefore remains visible to it.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        inbound = None

        for raw_name, raw_value in scope.get("headers") or ():
            if raw_name.lower() == CORRELATION_HEADER.lower().encode():
                try:
                    inbound = raw_value.decode("latin-1")
                except Exception:  # noqa: BLE001
                    inbound = None
                break

        correlation_id = safe_correlation_id(inbound)
        token = _correlation_id.set(correlation_id)

        async def send_with_header(message):
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers") or [])
                headers.append(
                    (
                        CORRELATION_HEADER.encode("latin-1"),
                        correlation_id.encode("latin-1"),
                    )
                )
                message = {**message, "headers": headers}

            await send(message)

        try:
            await self.app(scope, receive, send_with_header)
        finally:
            _correlation_id.reset(token)


# ---------------------------------------------------------------
# Structured records
# ---------------------------------------------------------------

# Attributes LogRecord always carries. Anything else on a record
# came from `extra=` and is treated as a structured field.
_RESERVED = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)


class JsonLogFormatter(logging.Formatter):
    """One line of JSON per record, with every field redacted.

    The exception type is recorded; the exception message and
    traceback are not. A message can carry a connection string,
    a parameter list or a row of data, and a log file is the
    wrong place for any of those. The correlation identifier is
    how an operator joins a record to the audit trail, which
    does have tenant scoping.
    """

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": _datetime.datetime.fromtimestamp(
                record.created,
                tz=_datetime.timezone.utc,
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": _scrub_text(record.getMessage()),
            "correlation_id": getattr(
                record,
                "correlation_id",
                None,
            )
            or current_correlation_id(),
        }

        for key, value in record.__dict__.items():
            if key in _RESERVED or key.startswith("_"):
                continue

            if key in payload:
                continue

            if _looks_sensitive(key):
                payload[key] = REDACTED
                continue

            payload[key] = redact(value)

        if record.exc_info and record.exc_info[0] is not None:
            # Class only. A message or traceback can contain a
            # statement, a parameter or a credential.
            payload["error_class"] = record.exc_info[0].__name__

        return json.dumps(payload, sort_keys=True, default=str)


# Loggers that record a request line, which for this system
# contains a secret.
#
# The provider webhook route selects an endpoint by a token in
# the URL PATH:
#
#     POST /api/v1/provider-webhooks/<endpoint token>
#
# The application's own logging never records that token, which
# Phase 7G.7 gap G12 verified. But any logger that emits the
# request line does, and both `uvicorn.access` and the `httpx`
# client emit one at INFO. Raising the root level to INFO without
# this list turns a known-and-avoided leak into an active one --
# which is exactly what happened while writing this module, and
# `test_logging_never_records_the_endpoint_token_or_body` caught
# it.
#
# These are held at WARNING rather than removed, so a genuine
# transport failure is still recorded.
REQUEST_LINE_LOGGERS = (
    "uvicorn.access",
    "httpx",
    "httpcore",
)


def configure_logging(level: int = logging.INFO) -> None:
    """Install the structured formatter on the root logger.

    Idempotent, and safe to call from either entrypoint. Replaces
    existing handlers so a default plain-text handler cannot keep
    emitting unredacted records alongside this one.

    Also holds every logger in ``REQUEST_LINE_LOGGERS`` at
    WARNING, because a request line for this system can contain a
    webhook endpoint token.
    """

    handler = logging.StreamHandler()
    handler.setFormatter(JsonLogFormatter())

    root = logging.getLogger()

    for existing in list(root.handlers):
        root.removeHandler(existing)

    root.addHandler(handler)
    root.setLevel(level)

    for name in REQUEST_LINE_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)


def log_event(
    logger: logging.Logger,
    event: str,
    *,
    level: int = logging.INFO,
    **fields: Any,
) -> None:
    """Emit one structured record.

    Every field passes through redaction, and the correlation
    identifier is attached automatically.
    """

    logger.log(
        level,
        event,
        extra={
            "correlation_id": current_correlation_id(),
            **{
                key: value
                for key, value in fields.items()
                if key not in _RESERVED
            },
        },
    )


@contextmanager
def timed_operation(
    logger: logging.Logger,
    operation: str,
    *,
    histogram=None,
    **fields: Any,
):
    """Time an operation and record its outcome exactly once.

    Yields a mutable dict the caller can add safe fields to. On
    an exception the outcome is ``error`` and the exception class
    is recorded, never its message, and the exception is
    re-raised: observability must not swallow a failure.
    """

    started = time.perf_counter()
    context: dict[str, Any] = {}

    try:
        yield context
    except BaseException as exc:
        duration_ms = (time.perf_counter() - started) * 1000.0

        if histogram is not None:
            histogram.observe(duration_ms, outcome="error")

        log_event(
            logger,
            operation,
            level=logging.WARNING,
            outcome="error",
            error_class=type(exc).__name__,
            duration_ms=round(duration_ms, 3),
            **fields,
            **context,
        )

        raise
    else:
        duration_ms = (time.perf_counter() - started) * 1000.0
        outcome = context.pop("outcome", "ok")

        if histogram is not None:
            histogram.observe(duration_ms, outcome=outcome)

        log_event(
            logger,
            operation,
            outcome=outcome,
            duration_ms=round(duration_ms, 3),
            **fields,
            **context,
        )
