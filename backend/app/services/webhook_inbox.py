"""Atomic ingestion of verified synthetic sandbox webhooks.

No public HTTP route, real gateway connection, financial-state
mutation, automatic retries, or event-processing worker.

The tenant ID and signing secret must come from trusted
server-side configuration, never the incoming event body.

The caller owns the SQLAlchemy transaction: commit on success
and rollback on any error. PostgreSQL READ COMMITTED is the
intended isolation level. Higher isolation may raise a
serialization error, which callers must not silently retry.

The inbox only records delivery evidence. It never confirms
that the corresponding payment or refund is settled.
"""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.webhooks import VerifiedProviderEvent
from app.payments.webhook_contracts import (
    verify_sandbox_webhook,
)


IDENTITY_CONSTRAINT = "uq_provider_event_inbox_identity"


# The columns the insert names. `id` appears because the model
# carries a Python-side default, so SQLAlchemy sends it rather
# than letting the server default fill it. `received_at` has a
# server default and is omitted. `processed_at` is nullable and
# is never written here: only a processing worker would set it,
# and no worker is enabled.
INSERT_COLUMNS = (
    "id",
    "organization_id",
    "provider_code",
    "event_id",
    "event_type",
    "provider_object_id",
    "occurred_at",
    "signed_at",
    "payload_sha256",
    "status",
)

# The columns the read-back reads - and nothing else.
#
# Deliberately NOT `select(VerifiedProviderEvent)`. An ORM entity
# select reads all twelve columns, four of which this service
# never consults:
#
#   signed_at    An identical re-signed delivery legitimately
#                carries a different signature timestamp, so it
#                is excluded from the conflict comparison by
#                design. Reading it back would be reading a
#                value we must not compare.
#   status       Processing state. Not needed to identify the
#                event, to compare its content, or to tell a
#                replay from a conflict.
#   received_at  Server-assigned arrival time. Nothing here
#                depends on it.
#   processed_at Processing state again: the
#                `status_timestamp_match` CHECK ties it to
#                `status`, so the two encode one fact. Reading
#                either would make the ingestion identity a
#                partial observer of processing, which no
#                ingestion path needs.
#
# `status` and `processed_at` are therefore withheld together.
# Granting one and withholding the other would disclose half of
# the same fact for no benefit.
#
# A projection rather than an entity also removes a subtler
# hazard: an ORM instance can be expired and silently re-read,
# which would emit a full twelve-column SELECT later in the
# transaction. A Row cannot.
READ_BACK_COLUMNS = (
    VerifiedProviderEvent.id,
    VerifiedProviderEvent.organization_id,
    VerifiedProviderEvent.provider_code,
    VerifiedProviderEvent.event_id,
    VerifiedProviderEvent.event_type,
    VerifiedProviderEvent.provider_object_id,
    VerifiedProviderEvent.occurred_at,
    VerifiedProviderEvent.payload_sha256,
)

READ_BACK_COLUMN_NAMES = tuple(
    column.key for column in READ_BACK_COLUMNS
)


class WebhookInboxDisabled(Exception):
    """Synthetic event ingestion disabled by deployment policy."""


class WebhookInboxConflict(Exception):
    """An event identity already references different content."""


class WebhookInboxUnavailable(Exception):
    """An inserted or existing event cannot safely be resolved."""


@dataclass(frozen=True, slots=True)
class WebhookInboxResult:
    """What one recorded delivery proves, and nothing more.

    There is deliberately no `status` field. The stored
    processing state is not needed to identify the event, to
    compare its content or to tell a replay from a conflict, and
    reporting it would require the inbox-write identity to hold
    SELECT on `status` - which, with `processed_at`, is the
    processing state this identity must not observe. A caller
    that genuinely needs processing state reads it with an
    identity entitled to it.
    """

    record_id: UUID
    organization_id: UUID
    provider_code: str
    event_id: str
    replayed: bool


def insert_statement(event):
    """The exact insert this service emits.

    Exposed so a test can compile the real statement instead of
    reconstructing one that might drift from it.
    """

    return (
        pg_insert(VerifiedProviderEvent)
        .values(
            organization_id=event.organization_id,
            provider_code=event.provider_code,
            event_id=event.event_id,
            event_type=event.event_type.value,
            provider_object_id=event.provider_object_id,
            occurred_at=event.occurred_at,
            signed_at=event.signed_at,
            payload_sha256=event.payload_sha256,
            status="received",
        )
        .on_conflict_do_nothing(
            constraint=IDENTITY_CONSTRAINT
        )
        .returning(VerifiedProviderEvent.id)
    )


def read_back_statement(event):
    """The exact read-back this service emits.

    Narrowed to READ_BACK_COLUMNS. The three identity columns
    appear in both the projection and the predicate: the
    predicate already requires SELECT on them, so projecting
    them costs no additional privilege, and it keeps the receipt
    sourced from the stored row rather than from the request.
    """

    return select(*READ_BACK_COLUMNS).where(
        VerifiedProviderEvent.organization_id
        == event.organization_id,
        VerifiedProviderEvent.provider_code
        == event.provider_code,
        VerifiedProviderEvent.event_id == event.event_id,
    )


def receive_sandbox_webhook(
    db: Session,
    *,
    expected_organization_id: UUID,
    signing_secret: bytes,
    timestamp: str,
    signature: str,
    raw_body: bytes,
    now: int,
    settings=None,
) -> WebhookInboxResult:
    """Verify and insert/replay one sandbox event atomically.

    The unique constraint serializes conflicting claims for the
    same (organization, provider, event ID).

    An identical re-signed delivery may have a different
    signature timestamp; the authenticated raw-body hash and
    event details must remain identical.

    REPLAYED means already recorded, not already processed.

    `settings` is injectable because this service now runs in two
    different processes with two different settings classes. The
    verifier process cannot construct the merchant `Settings` at
    all - it is missing the required merchant fields by design -
    so it passes its own. Defaulting to `get_settings()` keeps
    every existing caller unchanged.
    """

    if settings is None:
        settings = get_settings()

    if (
        settings.app_env != "development"
        or settings.sandbox_payment_attempts_enabled is not True
    ):
        raise WebhookInboxDisabled(
            "Sandbox webhook ingestion disabled"
        )

    # Always verify inside this service. Never accept a
    # caller-constructed VerifiedSandboxEvent as proof.
    event = verify_sandbox_webhook(
        expected_organization_id=expected_organization_id,
        signing_secret=signing_secret,
        timestamp=timestamp,
        signature=signature,
        raw_body=raw_body,
        now=now,
    )

    # One atomic database conflict decision. No SELECT-then-
    # INSERT race and no UPDATE of an existing event.
    inserted_id = db.execute(
        insert_statement(event)
    ).scalar_one_or_none()

    stored = db.execute(
        read_back_statement(event)
    ).one_or_none()

    if stored is None:
        raise WebhookInboxUnavailable(
            "Verified webhook record not available"
        )

    # The identity key is unique, but the same event ID must
    # never silently represent different business content.
    if (
        stored.organization_id != event.organization_id
        or stored.provider_code != event.provider_code
        or stored.event_id != event.event_id
        or stored.event_type != event.event_type.value
        or stored.provider_object_id != event.provider_object_id
        or stored.occurred_at != event.occurred_at
        or stored.payload_sha256 != event.payload_sha256
    ):
        raise WebhookInboxConflict(
            "Webhook event identity conflicts with existing content"
        )

    if (
        inserted_id is not None
        and inserted_id != stored.id
    ):
        raise WebhookInboxUnavailable(
            "Webhook insertion identity mismatch"
        )

    return WebhookInboxResult(
        record_id=stored.id,
        organization_id=stored.organization_id,
        provider_code=stored.provider_code,
        event_id=stored.event_id,
        replayed=(inserted_id is None),
    )
