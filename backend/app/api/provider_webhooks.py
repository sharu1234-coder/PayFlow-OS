"""Inbound provider webhook HTTP ingestion.

Mounted only when provider webhook ingestion is explicitly
enabled. What this route does, exactly and completely:

    It records that an authenticated provider account delivered
    one specific event payload, once.

What it does not do, by construction rather than by convention:

    It transitions no payment. It assigns no provider reference.
    It activates no worker. It makes no outbound call. It reads
    no cookie and consults no user. This module imports nothing
    from the payment transition service or the reference
    assignment boundary, and a test asserts that those imports
    stay absent, so "the webhook cannot move money" is checked
    rather than promised.

The evidence boundary
---------------------

Six separate facts are kept separate, because collapsing any two
of them is how webhook handlers become vulnerabilities:

    received                     the bytes arrived
    structurally valid           the authenticated JSON parsed
    signature verified           HMAC matched the raw bytes
    provider authenticated       a named credential version signed
    accepted into inbox          durably recorded exactly once
    state transition authorized  ALWAYS FALSE here

The success response names all six. The last is a literal False
that no code path can set, so a caller cannot read acceptance as
authority.

Raw body handling
-----------------

The body is read as bytes and signed over as bytes. It is never
parsed, normalized or reserialized before verification; the JSON
decode happens inside the verifier, after the HMAC comparison has
already succeeded against the exact received bytes. Reserializing
first would mean verifying a signature over bytes the provider
never sent, which defeats the signature.

Failure reporting
-----------------

Every authentication failure - unknown endpoint token, malformed
headers, wrong signature, stale timestamp, unopenable secret,
revoked credential - returns one identical 401 with one identical
body. The caller cannot tell which stage it reached, because that
difference would distinguish a real endpoint token from a guess.
Framing failures are reported distinctly: a wrong media type or
an oversized body is a property of the caller's own request and
reveals nothing about our stored state.
"""

import logging
import time
import uuid
from threading import Lock

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.core.key_management import KeyManagementUnavailable
from app.core.key_ports import KeyCapabilityUnavailable
from app.core.kms_ports import KmsUnavailable
from app.core.verifier_keys import verifier_key_capabilities
from app.core.verifier_config import (
    get_verifier_settings as get_settings,
)
from app.credentials.provider_credential_policy import (
    CredentialInvariantViolation,
    ProviderCredentialPolicyError,
)
from app.payments.webhook_ingestion_policy import (
    MAX_TRACKED_CLIENTS,
    MAX_WEBHOOK_BODY_BYTES,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    UNAUTHENTICATED_DETAIL,
    AdmissionDecision,
    AdmissionOutcome,
    BucketState,
    plan_admission,
    plan_rate_limit,
)
from app.services.login_source_throttle import (
    ClientAddressUnavailable,
    normalize_client_address,
)
from app.services.provider_webhook_verification import (
    ProviderAuthenticationError,
    ingest_provider_webhook,
)
from app.services.webhook_inbox import (
    WebhookInboxConflict,
    WebhookInboxDisabled,
    WebhookInboxUnavailable,
)
from app.services.webhook_ingest_session import (
    IngestAccessUnavailable,
    ingest_write_session,
)
from app.services.webhook_verifier_session import (
    ProviderSecretAccessUnavailable,
    credential_read_session,
)


router = APIRouter(
    prefix="/api/v1/provider-webhooks",
    tags=["Provider Webhooks"],
)

logger = logging.getLogger("payflow.provider_webhook")

# Bounded, in-process counters. Every label value is
# one of the tokens declared in app/core/metrics.py,
# so no endpoint token, organization identifier or
# provider event identifier can become a series.
from app.core import metrics as _metrics


# One bucket per client key. Deliberately per process: a shared
# limiter would need a datastore on the pre-authentication path,
# and a write there is itself an amplification lever. A multi
# process deployment therefore permits up to workers x capacity,
# which is recorded in the deployment runbook rather than hidden.
_buckets: dict[str, BucketState] = {}
_bucket_lock = Lock()

# Requests whose source address cannot be determined share one
# bucket. They are limited collectively rather than exempted,
# because an unknown source must not be the cheapest source.
_UNKNOWN_CLIENT_KEY = "\x00unknown"


class WebhookAcceptanceResponse(BaseModel):
    """The evidence boundary, stated field by field.

    Each field is one of the six facts kept separate above.
    `state_transition_authorized` is always False.
    """

    received: bool
    structurally_valid: bool
    signature_verified: bool
    provider_authenticated: bool
    accepted_into_inbox: bool
    replayed: bool
    state_transition_authorized: bool
    record_id: uuid.UUID


def monotonic() -> float:
    """The limiter's clock.

    A named indirection so the rate limiter can be driven to
    exhaustion in a test without sleeping, and so the limiter
    never depends on wall-clock time, which can step backwards.
    """

    return time.monotonic()


def current_epoch() -> int:
    """The trusted current time handed to signature verification.

    Wall clock, deliberately: the provider's signature timestamp
    is wall-clock seconds, so the acceptance window has to be
    compared against the same scale.
    """

    return int(time.time())


def client_key(request: Request, *, environment: str) -> str:
    """Derive the rate-limit key for one request.

    Uses the transport peer address only. Forwarded headers are
    never consulted: X-Forwarded-For is caller-supplied, so
    keying on it would let one source mint unlimited buckets and
    erase the limit entirely. A deployment behind a proxy must
    therefore set the limit at the proxy as well, which the
    runbook records.
    """

    peer = getattr(request, "client", None)
    host = getattr(peer, "host", None)

    try:
        return normalize_client_address(
            host,
            environment=environment,
        )
    except ClientAddressUnavailable:
        return _UNKNOWN_CLIENT_KEY


def _spend_token(key: str, *, now: float):
    """Spend one token under the lock and prune if needed."""

    with _bucket_lock:
        decision = plan_rate_limit(_buckets.get(key), now=now)

        _buckets[key] = decision.state

        if len(_buckets) > MAX_TRACKED_CLIENTS:
            # Discard the least recently touched record. A record
            # at full capacity is equivalent to no record, so
            # evicting it loses nothing an attacker could exploit
            # beyond one extra burst.
            oldest = min(
                _buckets,
                key=lambda name: _buckets[name].updated_at,
            )

            if oldest != key:
                del _buckets[oldest]

        return decision


def reset_rate_limits() -> None:
    """Clear every bucket. For configuration changes and tests."""

    with _bucket_lock:
        _buckets.clear()


async def _read_capped_body(request: Request) -> bytes | None:
    """Read the body as bytes, refusing to buffer beyond the cap.

    Content-Length has already been checked, but it is caller
    supplied. Streaming with a running total means a lying header
    cannot make the server buffer more than the cap, so the limit
    holds on memory and not merely on the declared number.

    Returns None when the cap is exceeded.
    """

    chunks: list[bytes] = []
    total = 0

    async for chunk in request.stream():
        if not chunk:
            continue

        total += len(chunk)

        if total > MAX_WEBHOOK_BODY_BYTES:
            return None

        chunks.append(chunk)

    return b"".join(chunks)


def _refuse(
    decision: AdmissionDecision,
    *,
    client: str,
) -> HTTPException:
    headers = {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }

    if decision.outcome is AdmissionOutcome.RATE_LIMITED:
        headers["Retry-After"] = str(
            decision.retry_after_seconds
        )

    _metrics.WEBHOOK_DELIVERIES.increment(
        outcome=(
            "rate_limited"
            if decision.outcome is AdmissionOutcome.RATE_LIMITED
            else "refused"
        )
    )

    logger.info(
        "provider webhook refused",
        extra={
            "outcome": decision.outcome.value,
            "status": decision.status_code,
            "client": client,
        },
    )

    return HTTPException(
        status_code=decision.status_code,
        detail=decision.detail,
        headers=headers,
    )


def _sanitized_401(reason: str, *, client: str) -> HTTPException:
    """The one response every authentication failure produces.

    `reason` is recorded server-side and never returned.
    """

    _metrics.WEBHOOK_DELIVERIES.increment(
        outcome="unauthenticated"
    )

    logger.info(
        "provider webhook unauthenticated",
        extra={
            "outcome": "unauthenticated",
            "reason": reason,
            "status": 401,
            "client": client,
        },
    )

    return HTTPException(
        status_code=401,
        detail=UNAUTHENTICATED_DETAIL,
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


def _record_delivery(
    settings,
    *,
    endpoint_token: str,
    opener,
    data_keys,
    timestamp: str,
    signature: str,
    raw_body: bytes,
    now: int,
):
    """Authenticate and record one delivery. Blocking.

    Runs in a worker thread, because every statement in it is
    blocking while the handler itself is a coroutine. Doing this
    work inline would hold the event loop for two database round
    trips, so one slow delivery would stall every other request
    the worker is serving.

    Opens **two** sessions against **two** database identities,
    and that split is the point:

    - the credential read uses `payflow_webhook_verifier`, which
      is read-only and can see 14 columns of two credential
      tables and nothing else in the database,
    - the inbox write uses the separately configured ingest
      identity, which needs only SELECT and INSERT on
      `provider_event_inbox`.

    Neither session is the merchant application's. This process
    never builds the merchant engine and never reads
    `DATABASE_URL`.

    Owns the transaction outcome: commits on success, rolls back
    on any failure, so the caller maps exceptions to status codes
    without having to remember to unwind first.
    """

    with ingest_write_session(settings) as db:
        try:
            with credential_read_session() as credential_db:
                evidence, result = ingest_provider_webhook(
                    db,
                    endpoint_token=endpoint_token,
                    opener=opener,
                    data_keys=data_keys,
                    timestamp=timestamp,
                    signature=signature,
                    raw_body=raw_body,
                    now=now,
                    credential_db=credential_db,
                    settings=settings,
                )

            validated = WebhookAcceptanceResponse(
                received=True,
                structurally_valid=True,
                signature_verified=True,
                provider_authenticated=True,
                accepted_into_inbox=True,
                replayed=result.replayed,
                # Not a variable. Recording authenticated
                # evidence is not authority to move a payment,
                # and no code path here may claim otherwise.
                state_transition_authorized=False,
                record_id=result.record_id,
            )

            # The response is validated before the insert is made
            # durable, so a malformed response cannot leave a
            # committed inbox row behind an HTTP 500.
            db.commit()

            return evidence, validated

        except BaseException:
            try:
                db.rollback()
            except Exception:
                # A rollback can itself fail on a broken
                # connection. The original failure is the one
                # worth reporting, so it propagates unchanged.
                pass

            raise


@router.post(
    "/{endpoint_token}",
    response_model=WebhookAcceptanceResponse,
    status_code=202,
    responses={
        200: {
            "model": WebhookAcceptanceResponse,
            "description": "Delivery already recorded",
        },
        401: {"description": "Unauthenticated webhook"},
        409: {"description": "Event identity conflicts"},
        411: {"description": "Content-Length is required"},
        413: {"description": "Webhook body is too large"},
        415: {"description": "Body must be application/json"},
        429: {"description": "Too many webhook requests"},
        503: {"description": "Ingestion unavailable"},
    },
)
async def receive_provider_webhook(
    endpoint_token: str,
    request: Request,
    response: Response,
) -> WebhookAcceptanceResponse:
    """Authenticate one provider delivery and record it once.

    Takes no database dependency. The two sessions this path
    needs are opened inside the blocking worker from the
    verifier's own configuration, so the merchant application's
    request dependency - and therefore its database identity - is
    not reachable from here.
    """

    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"

    settings = get_settings()

    # Defense in depth even if mistakenly mounted. The verifier
    # process validates this at startup as well, so an edit to
    # one place alone cannot expose the route.
    if (
        settings.app_env != "development"
        or settings.provider_webhook_ingestion_enabled is not True
    ):
        raise HTTPException(
            status_code=404,
            detail="Not found",
            headers={"Cache-Control": "no-store"},
        )

    client = client_key(request, environment=settings.app_env)

    limit = _spend_token(client, now=monotonic())

    headers = request.headers

    decision = plan_admission(
        endpoint_token=endpoint_token,
        content_type=headers.get("content-type"),
        content_length=headers.get("content-length"),
        signature=headers.get(SIGNATURE_HEADER),
        timestamp=headers.get(TIMESTAMP_HEADER),
        rate_limited=not limit.allowed,
        retry_after_seconds=limit.retry_after_seconds,
    )

    if not decision.admitted:
        raise _refuse(decision, client=client)

    raw_body = await _read_capped_body(request)

    if raw_body is None:
        raise _refuse(
            AdmissionDecision(
                outcome=AdmissionOutcome.BODY_TOO_LARGE,
            ),
            client=client,
        )

    if len(raw_body) != decision.declared_length:
        raise _refuse(
            AdmissionDecision(
                outcome=AdmissionOutcome.LENGTH_MISMATCH,
            ),
            client=client,
        )

    # Known non-None and well formed: plan_admission refused the
    # request otherwise.
    signature = headers.get(SIGNATURE_HEADER)
    timestamp = headers.get(TIMESTAMP_HEADER)

    try:
        # Two decryption capabilities, neither of them a key.
        #
        # `opener` opens legacy directly sealed credentials and
        # `data_keys` unwraps the data key of an envelope-sealed
        # one. Both are open-only: neither has a `seal` or a
        # `generate_data_key` method, so this process cannot mint
        # a credential whose secret it chose.
        #
        # Both are built here, per request, rather than once at
        # startup. That is deliberate: a configuration that stops
        # being valid must stop serving, and a long-lived object
        # captured at import time would keep answering from a
        # configuration the deployment no longer has.
        opener, data_keys = verifier_key_capabilities(settings)

    except (
        KeyCapabilityUnavailable,
        KeyManagementUnavailable,
        KmsUnavailable,
    ):
        _metrics.WEBHOOK_DELIVERIES.increment(
            outcome="unavailable"
        )
        _metrics.INTERNAL_ERRORS.increment(component="webhook")

        logger.warning(
            "provider webhook opener unavailable",
            extra={
                "outcome": "opener_unavailable",
                "client": client,
            },
        )

        raise HTTPException(
            status_code=503,
            detail="Webhook verification is unavailable",
            headers={"Cache-Control": "no-store"},
        ) from None

    try:
        evidence, validated = await run_in_threadpool(
            _record_delivery,
            settings,
            endpoint_token=endpoint_token,
            opener=opener,
            data_keys=data_keys,
            timestamp=timestamp,
            signature=signature,
            raw_body=raw_body,
            now=current_epoch(),
        )

    except HTTPException:
        raise

    except KmsUnavailable:
        # The key-management service could not answer, so no
        # credential could be opened and nothing is known about
        # this delivery. A 503 tells the provider to retry on its
        # own schedule; a 401 would tell it the signature was
        # wrong and to stop. Nothing is recorded, because nothing
        # was authenticated.
        #
        # There is deliberately no fallback key to reach for
        # here. A fallback would reinstate every threat the
        # envelope layer removes, and it would be reachable by
        # the same attacker the design exists to stop.
        _metrics.WEBHOOK_DELIVERIES.increment(
            outcome="unavailable"
        )
        _metrics.INTERNAL_ERRORS.increment(component="webhook")

        logger.warning(
            "provider webhook key management unavailable",
            extra={
                "outcome": "key_management_unavailable",
                "client": client,
            },
        )

        raise HTTPException(
            status_code=503,
            detail="Webhook verification is unavailable",
            headers={"Cache-Control": "no-store"},
        ) from None

    except (
        ProviderSecretAccessUnavailable,
        IngestAccessUnavailable,
    ):
        _metrics.WEBHOOK_DELIVERIES.increment(
            outcome="unavailable"
        )
        _metrics.DATABASE_FAILURES.increment(
            operation="webhook"
        )

        logger.warning(
            "provider webhook database access unavailable",
            extra={
                "outcome": "database_access_unavailable",
                "client": client,
            },
        )

        raise HTTPException(
            status_code=503,
            detail="Webhook verification is unavailable",
            headers={"Cache-Control": "no-store"},
        ) from None

    except WebhookInboxDisabled:
        raise HTTPException(
            status_code=503,
            detail="Webhook ingestion is unavailable",
            headers={"Cache-Control": "no-store"},
        ) from None

    except CredentialInvariantViolation:
        # Caught BEFORE the sanitized authentication clause,
        # because CredentialInvariantViolation is a subclass of
        # ProviderCredentialPolicyError. A stored row that
        # contradicts a schema invariant is a corruption signal:
        # reporting it as a 401 would make a damaged credential
        # indistinguishable from an ordinary wrong signature, so
        # it would never be investigated.
        logger.error(
            "provider webhook credential invariant violated",
            extra={
                "outcome": "credential_invariant_violation",
                "client": client,
            },
        )

        raise HTTPException(
            status_code=500,
            detail="Webhook verification failed",
            headers={"Cache-Control": "no-store"},
        ) from None

    except (
        ProviderAuthenticationError,
        ProviderCredentialPolicyError,
    ) as error:
        raise _sanitized_401(
            getattr(error, "reason", "policy_rejected"),
            client=client,
        ) from None

    except (KeyCapabilityUnavailable, KeyManagementUnavailable):
        raise HTTPException(
            status_code=503,
            detail="Webhook verification is unavailable",
            headers={"Cache-Control": "no-store"},
        ) from None

    except WebhookInboxConflict:
        # The same event identity arrived with different content.
        # This is a real conflict about the caller's own data and
        # is reported as one; it is not an authentication result.
        _metrics.WEBHOOK_DELIVERIES.increment(
            outcome="conflict"
        )

        logger.warning(
            "provider webhook identity conflict",
            extra={
                "outcome": "identity_conflict",
                "client": client,
            },
        )

        raise HTTPException(
            status_code=409,
            detail=(
                "Webhook event conflicts with a recorded event"
            ),
            headers={"Cache-Control": "no-store"},
        ) from None

    except WebhookInboxUnavailable:
        raise HTTPException(
            status_code=503,
            detail="Webhook ingestion is unavailable",
            headers={"Cache-Control": "no-store"},
        ) from None

    except SQLAlchemyError:
        raise HTTPException(
            status_code=503,
            detail="Webhook storage is temporarily unavailable",
            headers={"Cache-Control": "no-store"},
        ) from None

    if validated.replayed:
        response.status_code = 200

    _metrics.WEBHOOK_DELIVERIES.increment(
        outcome="duplicate" if validated.replayed else "accepted"
    )

    logger.info(
        "provider webhook recorded",
        extra={
            "outcome": "recorded",
            "replayed": validated.replayed,
            "endpoint_id": str(evidence.endpoint_id),
            "organization_id": str(evidence.organization_id),
            "credential_version": evidence.credential_version,
            "event_type": evidence.event.event_type.value,
            "client": client,
        },
    )

    return validated
