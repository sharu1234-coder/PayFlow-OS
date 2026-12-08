"""Login rate-limiter state, kept out of the audit log.

Phase 7G.10.

Both login limiters used to count rows in ``audit_events``,
filtering on ``action``, ``subject_type``, ``subject_id`` and
``created_at``. Migration ``d4f7b1e9c250`` deliberately makes
that table append-only AND unreadable: ``payflow_runtime`` holds
``SELECT`` on ``id`` and ``created_at`` only. PostgreSQL requires
``SELECT`` on every column a query references, including one that
appears only in ``WHERE``, so every login attempt was refused
with SQLSTATE 42501 and login returned HTTP 500 for every caller.

Phase 7G.9 proved the read surface is irreducible: a predicate
column needs the same grant as a projected one, so no rewriting
of the query could have avoided it. The two concerns were
therefore separated rather than the audit boundary widened:

    ``audit_events``          the forensic record. Append-only,
                              unreadable, unchanged.

    ``source_throttle_attempts``  the operational counter the
                              limiters read. Readable, prunable,
                              immutable to the runtime role.

One row per counted attempt, so the sliding window of the
original implementation is preserved exactly. An aggregated
``(bucket, window_start)`` counter was rejected because it turns
a sliding window into a tumbling one, which admits up to twice
the threshold across a boundary, and because it would require
``UPDATE`` on the counter column.

The runtime role receives ``SELECT`` on the three columns the
window count names and ``INSERT`` on the two the append writes.
It receives no ``UPDATE``, ``DELETE``, ``TRUNCATE``,
``REFERENCES`` or ``TRIGGER``, so it cannot prune attempts,
backdate a row out of its window, move a row between buckets or
reset a lockout. Retention belongs to the migrator identity.

No foreign key is declared. The table references no user,
organization or audit row, so it cannot be used to infer or
constrain anything about them, and no ``REFERENCES`` privilege
is needed anywhere.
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
from app.payments.surface_rate_policy import SOURCE_SCOPES


# The closed set of bucket namespaces. A code change that
# invented a new scope would write rows no limiter reads, so the
# database refuses one.
#
# Phase 7G.19 added the two hosted-checkout source scopes. They
# belong here, and not in `request_throttle_attempts`, because a
# request carrying an unresolvable checkout token has no tenant:
# there is no value for a NOT NULL organization column and no
# tenant to bind for row-level security. The split between the
# two tables is by tenant boundary, not by surface.
IDENTIFIER_SCOPE = "login_identifier"
SOURCE_SCOPE = "login_source"

#: Sorted, and imported rather than restated, so this table's
#: CHECK and the policy module cannot disagree. A test pins both
#: against the CHECK in migration ``c9f1d38e7b42``.
SCOPES = SOURCE_SCOPES

# A truncated keyed digest, 16 bytes rendered as lowercase hex.
FINGERPRINT_LENGTH = 32
FINGERPRINT_PATTERN = "^[0-9a-f]{32}$"


class SourceThrottleAttempt(Base):
    """One counted login attempt in one rate-limit bucket."""

    __tablename__ = "source_throttle_attempts"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        server_default=text("gen_random_uuid()"),
    )

    scope: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )

    # HMAC-SHA256 of the normalized identifier or source address,
    # keyed with login_throttle_secret and domain-separated per
    # scope, truncated to 128 bits. The raw email address and the
    # raw client address never reach the database.
    fingerprint: Mapped[str] = mapped_column(
        String(FINGERPRINT_LENGTH),
        nullable=False,
    )

    # Transaction start time, supplied by the server. The runtime
    # role cannot write this column, so an attempt cannot be
    # backdated out of the window it belongs to.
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
        # Defense in depth against a future change that passed a
        # raw email address or IP literal: the database refuses
        # anything that is not a 32-character lowercase digest.
        CheckConstraint(
            f"fingerprint ~ '{FINGERPRINT_PATTERN}'",
            name="fingerprint",
        ),
        # Makes the window count an index-only scan over at most
        # `threshold` rows.
        Index(
            "ix_source_throttle_attempts_bucket",
            "scope",
            "fingerprint",
            text("occurred_at DESC"),
        ),
        # Used only by the operator's retention delete. The
        # bucket index cannot serve it, because `scope` leads.
        Index(
            "ix_source_throttle_attempts_occurred_at",
            "occurred_at",
        ),
    )

    def __repr__(self) -> str:
        # Never render the fingerprint: it is bucket-identifying.
        return (
            "SourceThrottleAttempt("
            f"scope={self.scope!r}, "
            f"occurred_at={self.occurred_at!r})"
        )
