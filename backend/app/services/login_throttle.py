import hashlib
import hmac
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import AuditEvent
from app.services.source_throttle_store import (
    IDENTIFIER_SCOPE,
    count_recent_attempts,
    record_attempt,
)


MAX_FAILED_ATTEMPTS = 5
FAILURE_WINDOW = timedelta(minutes=15)

FAILED_ACTION = "identity.login_failed"
FAILED_SUBJECT_TYPE = "login_identifier"

# The bucket namespace in payflow.source_throttle_attempts. Since
# Phase 7G.10 the counter lives there rather than in
# payflow.audit_events, which the runtime role cannot read.
THROTTLE_SCOPE = IDENTIFIER_SCOPE


class LoginRateLimited(Exception):
    pass


def _login_digest(email: str) -> bytes:
    secret = (
        get_settings()
        .login_throttle_secret
        .get_secret_value()
    )

    if len(secret) < 32:
        raise RuntimeError(
            "Login throttle secret is too short"
        )

    normalized = email.strip().lower()

    return hmac.new(
        secret.encode("utf-8"),
        (
            "payflow.login.identifier.v1:"
            + normalized
        ).encode("utf-8"),
        hashlib.sha256,
    ).digest()


def login_fingerprint(email: str) -> str:
    # Truncated, keyed digest: no plain email address
    # appears in the failed-login audit event.
    return _login_digest(email)[:16].hex()


def enforce_login_attempt_limit(
    db: Session,
    email: str,
) -> str:
    """
    Must be called inside the login transaction.

    PostgreSQL transaction-scoped advisory locks serialize
    attempts for the same normalized login identifier,
    even when multiple application workers are running.
    """
    digest = _login_digest(email)
    fingerprint = digest[:16].hex()

    lock_key = int.from_bytes(
        digest[:8],
        byteorder="big",
        signed=True,
    )

    db.execute(
        text("SELECT pg_advisory_xact_lock(:lock_key)"),
        {"lock_key": lock_key},
    )

    # The cutoff is computed application-side, unchanged from the
    # pre-7G.10 implementation. Moving it into SQL as
    # `now() - interval` would remove clock skew between the
    # application and the database, but that is a semantic change
    # and decision D-3 did not authorize it.
    cutoff = datetime.now(timezone.utc) - FAILURE_WINDOW

    recent_failures = count_recent_attempts(
        db,
        scope=THROTTLE_SCOPE,
        fingerprint=fingerprint,
        cutoff=cutoff,
    )

    if recent_failures >= MAX_FAILED_ATTEMPTS:
        raise LoginRateLimited()

    return fingerprint


def record_failed_login(
    db: Session,
    fingerprint: str,
) -> None:
    # Caller must already hold the identifier's
    # transaction-scoped advisory lock.
    #
    # Two writes, one transaction. The counter row is what the
    # limiter reads; the audit event is the forensic record an
    # incident responder reads. Decision D-1 keeps both: dropping
    # the audit event would delete the only durable evidence of a
    # failed login.
    record_attempt(
        db,
        scope=THROTTLE_SCOPE,
        fingerprint=fingerprint,
    )

    db.add(
        AuditEvent(
            organization_id=None,
            actor_user_id=None,
            action=FAILED_ACTION,
            subject_type=FAILED_SUBJECT_TYPE,
            subject_id=fingerprint,
            payload={"result": "authentication_failed"},
        )
    )

    db.flush()
