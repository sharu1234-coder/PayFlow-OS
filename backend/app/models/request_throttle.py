"""Refund rate-limiter state. One row per counted request.

Phase 7G.18, closing gap G29 for the refund surface.

Deliberately modelled on ``source_throttle_attempts``, which
solved the same problem under the same privilege constraints in
Phase 7G.10: one row per counted attempt, a sliding window over
them, and a transaction-scoped advisory lock so the count is
correct with several workers running. See
``app/payments/refund_rate_policy.py`` for why that shape is
chosen over a token bucket.

**Three deliberate differences from the login table**, each for a
stated reason.

*It carries ``organization_id``, and it is under the tenant
policy.* The login limiter counts attempts against an identifier
that belongs to nobody yet -- a login has no tenant until it
succeeds. A refund always has one, established from the
authenticated principal before the limiter runs. Putting the
tenant on the row lets row-level security confine a tenant's
limiter state the same way it confines their refunds, so a
limiter decision cannot be made from, or leak, another tenant's
traffic.

*The subject is stored in clear, not as a keyed digest.* The
login table HMACs its fingerprint because the raw subject is an
email address or a client address -- personal data that a
counter table has no business holding. A refund subject is an
organization id, an attempt id, or an API key identifier, and
every one of those is already a first-class column elsewhere in
this schema, ``payment_refunds.requested_by_key_identifier``
among them. Hashing them would add ceremony without adding
secrecy, and it would make the table unreadable to an operator
diagnosing a throttled merchant. There is therefore **no new
secret** in this phase.

*There is no ``fingerprint`` CHECK pattern, because the subject
is not one shape.* It is constrained by length and by a
character class instead; see ``SUBJECT_PATTERN``.

**What the runtime role may do**, and the reasons are privilege
requirements rather than style:

    SELECT (organization_id, scope, subject, occurred_at)
    INSERT (organization_id, scope, subject)

No ``UPDATE``, so a count cannot be edited down and a token
cannot be refunded. No ``DELETE`` or ``TRUNCATE``, so the runtime
cannot reset a limit it has hit -- retention belongs to the
migrator identity. ``occurred_at`` is a server default the
runtime cannot write, so a request cannot be backdated out of its
window. ``id`` is a server default that is **not** granted, which
is what makes ``db.add()`` unusable for this table: a client-side
default would send ``id`` in the column list, and a server
default alone makes SQLAlchemy add ``RETURNING id``. Both are
refused. The store module therefore uses a Core ``INSERT`` with
no ``RETURNING``.

No foreign key is declared, to anything. The table must stay
writable at full speed on the hot path of a money-moving
endpoint, and a reference to ``payment_attempts`` would make the
limiter's append contend with the ledger's own locks. The subject
is an opaque string here on purpose: this table constrains
nothing and infers nothing about the rows it names.
"""

import uuid

from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Index,
    String,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.model_base import Base
from app.payments.surface_rate_policy import (
    MAX_SUBJECT_CHARS,
    TENANT_SCOPES,
)


#: Mirrored from the policy module so the database and the
#: limiter cannot disagree about which buckets exist. A test
#: compares the two, and a third test compares both against the
#: CHECK in migration ``b7e4c9a21f58``.
#:
#: Phase 7G.19 widened this from the four refund scopes to every
#: scope whose subject has an authorized tenant. The order is the
#: sorted order, and that is load-bearing: it is the lock order
#: every enforcement call site uses.
SCOPES = TENANT_SCOPES

#: An organization id or attempt id rendered as a UUID, or an API
#: key identifier like ``pf_sk_sbx_<16 hex>``. Both fit a
#: conservative class: lowercase hex, digits, hyphens and
#: underscores. Constrained so a future change cannot start
#: writing an email address, a raw token or a free-text label
#: into a column that is read back into log lines.
SUBJECT_PATTERN = "^[a-z0-9_-]{1,128}$"


class RequestThrottleAttempt(Base):
    """One counted refund request in one rate-limit bucket."""

    __tablename__ = "request_throttle_attempts"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        server_default=text("gen_random_uuid()"),
    )

    # The tenant whose traffic this row counts. Not nullable: a
    # row that belonged to no tenant could not be confined by the
    # policy, and every refund request has an authorized tenant
    # before the limiter runs.
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    scope: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )

    # The bucket's subject within the scope. For `refund_org` this
    # repeats organization_id, which is intentional: one query
    # shape serves every scope, and a scope whose subject happened
    # to equal the tenant is not a special case worth branching
    # for.
    subject: Mapped[str] = mapped_column(
        String(MAX_SUBJECT_CHARS),
        nullable=False,
    )

    # Transaction start time, supplied by the server. The runtime
    # role cannot write this column.
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        CheckConstraint(
            "scope IN ('" + "', '".join(SCOPES) + "')",
            name="scope",
        ),
        CheckConstraint(
            f"subject ~ '{SUBJECT_PATTERN}'",
            name="subject",
        ),
        # Makes the window count an index-only scan over at most
        # `ceiling` rows. organization_id leads, because every
        # query is tenant-qualified and the policy adds that
        # predicate whether the caller does or not.
        Index(
            "ix_request_throttle_attempts_bucket",
            "organization_id",
            "scope",
            "subject",
            text("occurred_at DESC"),
        ),
        # Used only by the operator's retention delete. The
        # bucket index cannot serve it, because organization_id
        # leads.
        Index(
            "ix_request_throttle_attempts_occurred_at",
            "occurred_at",
        ),
    )

    def __repr__(self) -> str:
        # Never render the subject: it identifies a tenant, a
        # payment or a credential.
        return (
            "RequestThrottleAttempt("
            f"scope={self.scope!r}, "
            f"occurred_at={self.occurred_at!r})"
        )
