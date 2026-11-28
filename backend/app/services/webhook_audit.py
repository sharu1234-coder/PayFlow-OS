"""The payment-audit record for one provider webhook delivery.

Phase 7G.12 Workstream A. Closes the first of the two items
Phase 7G.11 deliberately left open: webhook receipt and
authentication were recorded in metrics and structured logs only,
because writing them to ``payflow.payment_audit_events`` needed a
grant to ``payflow_webhook_ingestor`` that had not been reviewed.

Why this is its own module
--------------------------

The ingest identity cannot use the trail's ordinary write path.
``payment_audit.record_deduplicated_event`` carries a
``RETURNING id`` clause, and PostgreSQL requires ``SELECT`` on
every column a statement references -- including one that appears
only in ``RETURNING``. The ingest identity holds no ``SELECT`` on
this table at all, which is the point: the process that accepts
unauthenticated traffic must not be able to read stored state
back out. So this path writes through
``payment_audit.record_blind_deduplicated_event``, which reads
nothing and takes the new-versus-duplicate decision from the
affected row count.

Which deliveries are recorded, and which are not
------------------------------------------------

Recorded: a delivery that reached the inbox. By then the endpoint
token has selected a real endpoint row, so the tenant is known
from **server** state, the signature has verified against a named
credential version, and the delivery is durable. The audit row
names all five evidence stages separately, so "authenticated" is
never collapsed into "authorized" -- ``state_transition_authorized``
is recorded as a literal ``False``, matching the HTTP response's
own evidence boundary.

Not recorded: a rejected delivery. This is a deliberate omission,
reported for decision rather than hidden, and the reasoning is
the same one that ruled out best-effort authorization-denial rows
in Phase 7G.11:

1. There is no business transaction to join. The ingest session
   is rolled back on rejection, so an audit row would have to be
   committed separately and best-effort. A write that must be
   swallowed on failure is evidence nobody can rely on.
2. It would be attacker-driven. A caller holding a leaked
   endpoint token but no signing secret can send unlimited
   unverifiable bodies, and nothing in a rejected delivery is
   trustworthy enough to deduplicate on -- the body is unverified
   by definition, so hashing it yields an attacker-chosen key.
3. Turning a failed audit write into an HTTP error would make the
   uniform 401 non-uniform, which is what tells a prober whether
   its endpoint token is real.

Rejections therefore stay in ``WEBHOOK_DELIVERIES`` metrics and
the structured log, which are bounded by construction. A bounded
alternative is described in the phase report for approval.

Growth bound
------------

At most two audit rows per inbox row: one ``accepted`` and, if the
same delivery ever arrives again, one ``duplicate``. Both keys are
derived from the durable inbox record identifier, so a delivery
redelivered a thousand times still yields exactly two rows. The
trail therefore grows with the number of distinct event
identities a provider signs -- which requires the signing secret
-- and not with request volume.
"""

from __future__ import annotations

import re
import uuid

from sqlalchemy.orm import Session

from app.core.tenant_context import bind_tenant
from app.models.payment_audit import (
    ACTOR_ID_PATTERN,
    ACTOR_PROVIDER,
    OUTCOME_DUPLICATE,
    OUTCOME_SUCCEEDED,
    SUBJECT_PROVIDER_EVENT,
    WEBHOOK_ACCEPTED,
    WEBHOOK_DUPLICATE,
)
from app.services.payment_audit import (
    record_blind_deduplicated_event,
)


__all__ = [
    "ACCEPTED_PREFIX",
    "DUPLICATE_PREFIX",
    "EVIDENCE_STAGES",
    "delivery_dedupe_key",
    "delivery_metadata",
    "record_webhook_delivery",
    "safe_actor_id",
]


# The five facts the HTTP route keeps separate, kept separate here
# too. Collapsing any two of them is how a webhook handler becomes
# a vulnerability, so the audit row states each one rather than
# recording a single "authenticated" boolean.
EVIDENCE_STAGES = (
    "received",
    "structurally_valid",
    "signature_verified",
    "provider_authenticated",
    "accepted_into_inbox",
)

ACCEPTED_PREFIX = "provider_webhook:accepted:"
DUPLICATE_PREFIX = "provider_webhook:duplicate:"

_SAFE_ACTOR_ID = re.compile(ACTOR_ID_PATTERN)


def safe_actor_id(candidate: object) -> str | None:
    """The provider code, or nothing, never a constraint failure.

    ``actor_id`` carries a database CHECK that refuses anything
    outside ``[A-Za-z0-9_:-]{1,64}``, which is what keeps an email
    address or a dotted address out of the column. A value that
    would violate it must not reach the insert: the CHECK aborts
    the whole transaction, and that transaction also holds the
    inbox row, so a malformed identifier would turn a legitimate
    delivery into a failure. Dropping the identifier instead keeps
    ``actor_type`` -- the fact that a provider acted -- intact.
    """

    if not isinstance(candidate, str):
        return None

    if _SAFE_ACTOR_ID.fullmatch(candidate) is None:
        return None

    return candidate


def delivery_dedupe_key(
    *,
    record_id: uuid.UUID,
    replayed: bool,
) -> str:
    """One key per inbox record per outcome class.

    Derived from the durable inbox identifier rather than from
    anything in the request, so a redelivery maps onto the same
    key no matter what the caller varies.
    """

    prefix = DUPLICATE_PREFIX if replayed else ACCEPTED_PREFIX

    return f"{prefix}{record_id}"


def delivery_metadata(*, evidence, replayed: bool) -> dict:
    """Structured, privacy-safe metadata for one delivery.

    Deliberately absent: the endpoint token, which is the shared
    secret in the URL; the signing secret and any signature; the
    request body and its hash preimage; the client address. The
    endpoint's internal identifier is recorded instead of its
    token, which is what makes the row useful for forensics
    without making the trail a place to look up credentials.
    """

    return {
        # Every stage this delivery established, named one by one.
        "stages": {stage: True for stage in EVIDENCE_STAGES},
        # Not a variable anywhere in this codebase. Authenticated
        # evidence that a provider said something is not authority
        # to move a payment.
        "state_transition_authorized": False,
        "replayed": replayed,
        # The provider's own claim about what happened, which is a
        # claim and not a ledger entry.
        "provider_event_type": evidence.event.event_type.value,
        "endpoint_id": str(evidence.endpoint_id),
        "credential_version": evidence.credential_version,
        "credential_status": evidence.credential_status,
    }


def record_webhook_delivery(
    db: Session,
    *,
    evidence,
    result,
) -> None:
    """Record one authenticated, durable delivery. Mandatory.

    Runs in the caller's transaction -- the same one holding the
    inbox row -- so the delivery and its audit record commit
    together or not at all. No exception handling: a delivery that
    could not be recorded must not be reported as accepted.

    Returns nothing. The write path reads nothing back, so whether
    the row was new is not observable here; the caller already
    knows whether the delivery was a replay, from the inbox
    result, and the at-most-one-row guarantee is the unique
    index's job rather than this function's.
    """

    replayed = bool(result.replayed)

    # The third place a tenant context is bound, and the only one
    # outside the merchant process. The tenant comes from the
    # endpoint row an unguessable token selected, which is server
    # state: the delivery never names its own tenant. Without
    # this, a row-level security policy on the trail would refuse
    # the insert, which is the correct failure but not the
    # intended behaviour for an authenticated delivery.
    bind_tenant(db, evidence.organization_id)

    record_blind_deduplicated_event(
        db,
        organization_id=evidence.organization_id,
        event_type=(
            WEBHOOK_DUPLICATE if replayed else WEBHOOK_ACCEPTED
        ),
        subject_type=SUBJECT_PROVIDER_EVENT,
        subject_id=result.record_id,
        actor_type=ACTOR_PROVIDER,
        actor_id=safe_actor_id(result.provider_code),
        outcome=(
            OUTCOME_DUPLICATE if replayed else OUTCOME_SUCCEEDED
        ),
        dedupe_key=delivery_dedupe_key(
            record_id=result.record_id,
            replayed=replayed,
        ),
        event_metadata=delivery_metadata(
            evidence=evidence,
            replayed=replayed,
        ),
    )
