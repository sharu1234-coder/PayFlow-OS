"""PayFlow payment persistence models.

Schema definitions only. No payment processing, network
operations, transaction orchestration or database migration.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.schema import conv

from app.core.model_base import Base


class PaymentOrder(Base):
    __tablename__ = "payment_orders"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "payflow.organizations.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )

    merchant_order_reference: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )

    amount_minor_units: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
    )

    currency: Mapped[str] = mapped_column(
        String(3),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        server_default=text("'open'"),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "merchant_order_reference",
            name="uq_payment_orders_tenant_reference",
        ),
        UniqueConstraint(
            "organization_id",
            "id",
            name="uq_payment_orders_tenant_id",
        ),
        UniqueConstraint(
            "organization_id",
            "id",
            "amount_minor_units",
            "currency",
            name="uq_payment_orders_tenant_amount_identity",
        ),
        CheckConstraint(
            "amount_minor_units > 0",
            name="amount_positive",
        ),
        CheckConstraint(
            "currency ~ '^[A-Z]{3}$'",
            name="currency_format",
        ),
        CheckConstraint(
            "merchant_order_reference ~ "
            "'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'",
            name="reference_format",
        ),
        CheckConstraint(
            "status IN ('open', 'paid', 'cancelled')",
            name="status_valid",
        ),
        Index(
            "ix_payment_orders_org_created_at",
            "organization_id",
            "created_at",
        ),
    )


class PaymentAttempt(Base):
    __tablename__ = "payment_attempts"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    order_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    attempt_number: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    amount_minor_units: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
    )

    currency: Mapped[str] = mapped_column(
        String(3),
        nullable=False,
    )

    provider_code: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )

    provider_payment_id: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
    )

    status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        server_default=text("'created'"),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    #: How much of this attempt is refunded **or reserved** for
    #: an in-flight refund, in minor units.
    #:
    #: A stored running total rather than a sum over
    #: ``payment_refunds``, because only a stored column can
    #: carry the CHECK that makes over-refunding impossible --
    #: see migration b4e8c2f71a05's docstring. It counts
    #: in-flight refunds because a balance check that ignored
    #: them would let two concurrent requests each find room for
    #: the same money. Last in the declaration because
    #: ``ADD COLUMN`` appends it.
    refunded_minor_units: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        server_default=text("0"),
    )

    #: How many of this attempt's refund reservations are stuck
    #: at ``requires_reconciliation`` -- held, with no row in
    #: ``payment_refunds`` naming them, because that row is
    #: written in a phase a reservation at this status never
    #: reaches. See migration c2f84a9e71b3's docstring: this is
    #: what gives that silent possibility a durable, countable
    #: fact. Last in the declaration for the same reason
    #: ``refunded_minor_units`` is: ``ADD COLUMN`` appends it.
    pending_reconciliation_count: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        server_default=text("0"),
    )

    __table_args__ = (
        ForeignKeyConstraint(
            [
                "organization_id",
                "order_id",
                "amount_minor_units",
                "currency",
            ],
            [
                "payflow.payment_orders.organization_id",
                "payflow.payment_orders.id",
                "payflow.payment_orders.amount_minor_units",
                "payflow.payment_orders.currency",
            ],
            name="fk_payment_attempts_tenant_order_amount",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "organization_id",
            "order_id",
            "attempt_number",
            name="uq_payment_attempts_order_number",
        ),
        UniqueConstraint(
            "organization_id",
            "provider_code",
            "provider_payment_id",
            name="uq_payment_attempts_provider_payment",
        ),
        CheckConstraint(
            "attempt_number > 0",
            name="attempt_number_positive",
        ),
        CheckConstraint(
            "amount_minor_units > 0",
            name="amount_positive",
        ),
        CheckConstraint(
            "currency ~ '^[A-Z]{3}$'",
            name="currency_format",
        ),
        CheckConstraint(
            "provider_code ~ '^[a-z][a-z0-9_]{1,31}$'",
            name="provider_code_format",
        ),
        CheckConstraint(
            "provider_payment_id IS NULL OR "
            "length(provider_payment_id) > 0",
            name="provider_payment_id_nonempty",
        ),
        CheckConstraint(
            "status IN ("
            "'created', 'requires_action', 'processing', "
            "'authorized', 'succeeded', 'failed', 'cancelled'"
            ")",
            name="status_valid",
        ),
        Index(
            "ix_payment_attempts_org_order_status",
            "organization_id",
            "order_id",
            "status",
        ),
        Index(
            "ux_payment_attempts_one_live_or_successful",
            "organization_id",
            "order_id",
            unique=True,
            postgresql_where=text(
                "status IN ("
                "'created', 'requires_action', 'processing', "
                "'authorized', 'succeeded'"
                ")"
            ),
        ),
        CheckConstraint(
            "refunded_minor_units >= 0",
            name="refunded_nonnegative",
        ),
        # The structural over-refund guard. A table CHECK rather
        # than application logic, precisely so that it holds when
        # the application is wrong.
        CheckConstraint(
            "refunded_minor_units <= amount_minor_units",
            name="refunded_within_amount",
        ),
        CheckConstraint(
            "pending_reconciliation_count >= 0",
            name="pending_reconciliation_count_nonnegative",
        ),
    )


class PaymentAttemptIdempotencyRecord(Base):
    """Durable attempt-key reservation and original-attempt mapping."""

    __tablename__ = "payment_attempt_idempotency_records"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    order_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    idempotency_key: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )

    request_fingerprint: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    attempt_number: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        server_default=text("'reserved'"),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "order_id"],
            [
                "payflow.payment_orders.organization_id",
                "payflow.payment_orders.id",
            ],
            name="fk_attempt_idem_tenant_order",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [
                "organization_id",
                "order_id",
                "attempt_number",
            ],
            [
                "payflow.payment_attempts.organization_id",
                "payflow.payment_attempts.order_id",
                "payflow.payment_attempts.attempt_number",
            ],
            name="fk_attempt_idem_tenant_attempt",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "organization_id",
            "idempotency_key",
            name="uq_attempt_idem_tenant_key",
        ),
        CheckConstraint(
            "idempotency_key ~ '^[A-Za-z0-9_-]{10,128}$'",
            name=conv("ck_attempt_idem_key_format"),
        ),
        CheckConstraint(
            "request_fingerprint ~ '^[0-9a-f]{64}$'",
            name=conv("ck_attempt_idem_fingerprint_format"),
        ),
        CheckConstraint(
            "status IN ("
            "'reserved', 'completed', "
            "'failed', 'requires_reconciliation'"
            ")",
            name=conv("ck_attempt_idem_status_valid"),
        ),
        CheckConstraint(
            "("
            "status = 'completed' "
            "AND attempt_number IS NOT NULL"
            ") OR ("
            "status <> 'completed' "
            "AND attempt_number IS NULL"
            ")",
            name=conv("ck_attempt_idem_status_mapping"),
        ),
    )


class PaymentIdempotencyRecord(Base):
    __tablename__ = "payment_idempotency_records"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "payflow.organizations.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )

    operation: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )

    idempotency_key: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )

    request_fingerprint: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        server_default=text("'reserved'"),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "operation",
            "idempotency_key",
            name="uq_payment_idempotency_tenant_operation_key",
        ),
        CheckConstraint(
            "operation IN ('create_payment', 'create_refund')",
            name="operation_valid",
        ),
        CheckConstraint(
            "idempotency_key ~ '^[A-Za-z0-9_-]{10,128}$'",
            name="key_format",
        ),
        CheckConstraint(
            "request_fingerprint ~ '^[0-9a-f]{64}$'",
            name="fingerprint_format",
        ),
        CheckConstraint(
            "status IN ("
            "'reserved', 'completed', "
            "'requires_reconciliation', 'failed'"
            ")",
            name="status_valid",
        ),
        Index(
            "ix_payment_idempotency_org_created_at",
            "organization_id",
            "created_at",
        ),
    )


class ProviderAccount(Base):
    """A tenant's activated provider relationship, without secrets.

    This table answers one question the application could not
    previously answer from server state: *is this organization
    activated for this provider, and under which provider
    account?*

    Phase 7G.5A recorded that ``ProviderRegistry.register_sandbox``
    had zero callers inside ``app/``, so a provider adapter
    identity had no server-side origin and could not authorize
    anything. A row here is that origin.

    It deliberately holds **no secret**. The webhook signing
    secret stays in ``provider_webhook_credentials``, on which
    ``payflow_runtime`` holds no privilege of any kind, and that
    separation is why the merchant runtime may read this table at
    all.

    The primary key is ``(organization_id, provider_code)``:
    initiation must resolve exactly one account, so two accounts
    for one provider are unrepresentable rather than
    tie-broken. Provisioning is an operator operation through the
    migrator identity; the runtime holds ``SELECT`` only.
    """

    __tablename__ = "provider_accounts"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        nullable=False,
    )

    provider_code: Mapped[str] = mapped_column(
        String(32),
        primary_key=True,
        nullable=False,
    )

    provider_account_ref: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )

    #: Constrained to ``'sandbox'``. The "sandbox credentials
    #: only" rule of Phase 7G.15 is a database constraint rather
    #: than a code path that could be edited.
    environment: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text("'active'"),
    )

    #: Deterministic simulator behaviour, chosen by the operator.
    #: Never by a request: a caller that could select its own
    #: provider outcome would be choosing whether its payment
    #: succeeds.
    payment_scenario: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        server_default=text("'success'"),
    )

    refund_scenario: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        server_default=text("'success'"),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    suspended_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "provider_code",
            "provider_account_ref",
            name="uq_provider_accounts_account",
        ),
        ForeignKeyConstraint(
            ["organization_id"],
            ["payflow.organizations.id"],
            name="fk_provider_accounts_organization",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "provider_code = 'sandbox_sim'",
            name="provider_code_sandbox_only",
        ),
        CheckConstraint(
            "environment = 'sandbox'",
            name="environment_sandbox_only",
        ),
        CheckConstraint(
            "provider_account_ref ~ "
            "'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'",
            name="account_ref_format",
        ),
        CheckConstraint(
            "status IN ('active', 'suspended')",
            name="status_valid",
        ),
        CheckConstraint(
            "("
            "status = 'active' AND suspended_at IS NULL"
            ") OR ("
            "status = 'suspended' AND suspended_at IS NOT NULL"
            ")",
            name="status_timestamp_match",
        ),
        CheckConstraint(
            "payment_scenario IN ("
            "'success', 'pending', 'declined', "
            "'timeout_after_accept', 'unavailable_before_accept'"
            ")",
            name="payment_scenario_valid",
        ),
        CheckConstraint(
            "refund_scenario IN ("
            "'success', 'pending', 'declined', "
            "'timeout_after_accept', 'unavailable_before_accept'"
            ")",
            name="refund_scenario_valid",
        ),
    )


class PaymentReferenceRegistryEntry(Base):
    """Durable ownership of one provider payment reference.

    One row per provider reference, with at most one owning
    attempt, forever. Three uniqueness properties, each of which
    removes a distinct attack:

    * the primary key gives one row per reference per tenant;
    * ``uq_payment_reference_registry_global`` makes a reference
      unique **across** tenants, because a provider reference
      names one object at the provider and two tenants claiming
      it is a contradiction rather than a conflict to resolve;
    * ``uq_payment_reference_registry_owner`` gives one reference
      per attempt, so an attempt cannot accumulate references.

    ``claimed_at`` is withheld from the runtime's INSERT grant,
    so a claim cannot be backdated. The runtime holds no
    ``UPDATE`` and no ``DELETE``, so a claim is permanent: the
    ``retired`` state the pure policy defines is representable
    and unreachable in this build, which is why
    ``app/services/reference_assignment_boundary.py`` stays
    fail-closed rather than being enabled.

    The tenant-qualified foreign key is deferred. The registry
    row must be written before the attempt row that the
    ownership trigger checks it against, while the foreign key
    points the other way; a deferred constraint is how both
    orders are satisfied without weakening either.
    """

    __tablename__ = "payment_reference_registry"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        nullable=False,
    )

    provider_code: Mapped[str] = mapped_column(
        String(32),
        primary_key=True,
        nullable=False,
    )

    provider_payment_id: Mapped[str] = mapped_column(
        String(128),
        primary_key=True,
        nullable=False,
    )

    state: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
    )

    owner_attempt_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        nullable=True,
    )

    claimed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    retired_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    __table_args__ = (
        UniqueConstraint(
            "provider_code",
            "provider_payment_id",
            name="uq_payment_reference_registry_global",
        ),
        UniqueConstraint(
            "organization_id",
            "owner_attempt_id",
            name="uq_payment_reference_registry_owner",
        ),
        ForeignKeyConstraint(
            ["organization_id", "owner_attempt_id"],
            [
                "payflow.payment_attempts.organization_id",
                "payflow.payment_attempts.id",
            ],
            name="fk_payment_reference_registry_tenant_attempt",
            ondelete="RESTRICT",
            deferrable=True,
            initially="DEFERRED",
        ),
        CheckConstraint(
            "state IN ('unclaimed', 'claimed', 'retired')",
            name="state_valid",
        ),
        CheckConstraint(
            "("
            "state = 'unclaimed' AND owner_attempt_id IS NULL"
            ") OR ("
            "state IN ('claimed', 'retired') "
            "AND owner_attempt_id IS NOT NULL"
            ")",
            name="owner_matches_state",
        ),
        CheckConstraint(
            "("
            "state = 'retired' AND retired_at IS NOT NULL"
            ") OR ("
            "state <> 'retired' AND retired_at IS NULL"
            ")",
            name="retired_timestamp_match",
        ),
        CheckConstraint(
            "provider_code = 'sandbox_sim'",
            name="provider_code_sandbox_only",
        ),
        CheckConstraint(
            "provider_payment_id ~ '^sim_pay_[0-9a-f]{32}$'",
            name="reference_format",
        ),
    )


class CheckoutSession(Base):
    """An unguessable authority to pay one order, once, until a
    moment.

    Phase 7G.16. This is what lets a merchant redirect a payer to
    PayFlow instead of touching payment data themselves, and it is
    the only object in the schema whose holder is anonymous.

    Three absences are the design:

    **No amount and no currency.** They live on the order. A copy
    here would be a second place for the price to live, and the
    first question after a disputed charge would be which copy was
    authoritative. The checkout page re-reads the order on every
    render.

    **No token.** Only ``session_token_sha256``, over the whole
    presented token, the same shape ``merchant_api_credentials``
    uses. A database dump cannot be replayed into a working URL.

    **No runtime UPDATE on ``expires_at``.** The migration grants
    column ``UPDATE`` on ``status``, ``completed_at`` and
    ``attempt_id`` and nothing else, so the application can spend a
    session but cannot extend one. Re-opening a closed window means
    creating a new session, which is visibly a new object.

    This table is deliberately **not** under the tenant row-level
    security policy: it is the table whose token establishes the
    tenant, so the lookup necessarily precedes any tenant context.
    ``provider_webhook_endpoints`` is excluded for the same reason.
    What makes that safe is the globally unique token digest --
    there is no tenant predicate that could be wrong -- and
    ``fk_checkout_sessions_tenant_order``, which makes a session
    naming another tenant's order unstorable rather than merely
    rejected.
    """

    __tablename__ = "checkout_sessions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        nullable=False,
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    order_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    #: SHA-256 over the entire presented token. Readable by the
    #: runtime because resolving a presented token requires it,
    #: and never placed in any response: a digest is still
    #: authentication material. A test asserts no serializer
    #: carries this column.
    session_token_sha256: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    #: Set at creation from the database clock and never
    #: changeable: the runtime holds no UPDATE privilege on it.
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    #: The attempt this session produced, once it produced one.
    #: Tenant-qualified, so it cannot name another tenant's
    #: attempt.
    attempt_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        nullable=True,
    )

    #: ``dashboard`` or ``api``. A CHECK ties this to which of the
    #: two creator columns is populated, so the audit trail can
    #: always answer who created a session.
    created_via: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
    )

    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        nullable=True,
    )

    #: The API credential's public locator, never its secret.
    created_by_key_identifier: Mapped[str | None] = (
        mapped_column(
            String(32),
            nullable=True,
        )
    )

    #: Merchant-supplied, and therefore the only attacker-
    #: influenced value in this table. Rendered as a link the
    #: payer clicks, never as an automatic redirect; see
    #: ``app/payments/checkout_policy.py``.
    return_url: Mapped[str | None] = mapped_column(
        Text(),
        nullable=True,
    )

    #: Phase 7G.19. The caller's ``Idempotency-Key``, so a
    #: repeated creation resolves the first session instead of
    #: minting a second one and cancelling the payer's link.
    #:
    #: Nullable because every session created before Phase 7G.19
    #: has none and because the dashboard supplies none. The
    #: uniqueness that makes it an idempotency key is a PARTIAL
    #: unique index on ``(organization_id, idempotency_key)``,
    #: declared in migration ``d4a7b19c0e36`` rather than here:
    #: SQLAlchemy's ``UniqueConstraint`` cannot express the
    #: ``WHERE ... IS NOT NULL`` clause, and a full unique
    #: constraint would permit exactly one NULL row per tenant.
    #:
    #: The runtime may SELECT and INSERT it and may NOT UPDATE
    #: it. A key that could be edited afterwards would let a
    #: caller re-point another request's key at their own
    #: session.
    idempotency_key: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
    )

    #: SHA-256 of the normalized creation request, so the same
    #: key presented with a DIFFERENT payload is refused rather
    #: than silently replaying the first request's answer.
    idempotency_fingerprint: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    __table_args__ = (
        UniqueConstraint(
            "session_token_sha256",
            name=conv("uq_checkout_sessions_session_token_sha256"),
        ),
        ForeignKeyConstraint(
            ["organization_id"],
            ["payflow.organizations.id"],
            name=conv(
                "fk_checkout_sessions_organization_id"
                "_organizations"
            ),
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organization_id", "order_id"],
            [
                "payflow.payment_orders.organization_id",
                "payflow.payment_orders.id",
            ],
            name="fk_checkout_sessions_tenant_order",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["organization_id", "attempt_id"],
            [
                "payflow.payment_attempts.organization_id",
                "payflow.payment_attempts.id",
            ],
            name="fk_checkout_sessions_tenant_attempt",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["created_by_user_id"],
            ["payflow.users.id"],
            name=conv(
                "fk_checkout_sessions_created_by_user_id_users"
            ),
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "status IN ('open', 'completed', 'cancelled', "
            "'expired')",
            name="status_valid",
        ),
        CheckConstraint(
            "created_via IN ('dashboard', 'api')",
            name="created_via_valid",
        ),
        CheckConstraint(
            "session_token_sha256 ~ '^[0-9a-f]{64}$'",
            name="token_digest_format",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="expiry_after_creation",
        ),
        CheckConstraint(
            "(status = 'completed'"
            " AND completed_at IS NOT NULL"
            " AND attempt_id IS NOT NULL)"
            " OR (status <> 'completed'"
            " AND completed_at IS NULL"
            " AND attempt_id IS NULL)",
            name="completion_consistent",
        ),
        CheckConstraint(
            "(created_via = 'dashboard'"
            " AND created_by_user_id IS NOT NULL"
            " AND created_by_key_identifier IS NULL)"
            " OR (created_via = 'api'"
            " AND created_by_key_identifier IS NOT NULL"
            " AND created_by_user_id IS NULL)",
            name="creator_matches_path",
        ),
        CheckConstraint(
            "created_by_key_identifier IS NULL"
            " OR created_by_key_identifier ~"
            " '^pf_sk_(sbx|live)_[0-9a-f]{16}$'",
            name="key_identifier_format",
        ),
        # Phase 7G.19. The same shape the merchant API enforces
        # on its `Idempotency-Key` header, so a value that could
        # not have come from a real request cannot be stored.
        CheckConstraint(
            "idempotency_key IS NULL"
            " OR idempotency_key ~ '^[A-Za-z0-9_-]{10,128}$'",
            name="idempotency_key_format",
        ),
        CheckConstraint(
            "idempotency_fingerprint IS NULL"
            " OR idempotency_fingerprint ~ '^[0-9a-f]{64}$'",
            name="idempotency_fingerprint_format",
        ),
        # Both or neither. A key with no fingerprint could not
        # detect a conflicting replay; a fingerprint with no key
        # could never be found.
        CheckConstraint(
            "(idempotency_key IS NULL"
            " AND idempotency_fingerprint IS NULL)"
            " OR (idempotency_key IS NOT NULL"
            " AND idempotency_fingerprint IS NOT NULL)",
            name="idempotency_pair_complete",
        ),
        CheckConstraint(
            "return_url IS NULL"
            " OR (return_url ~ '^https?://[A-Za-z0-9]'"
            " AND length(return_url) <= 512)",
            name="return_url_shape",
        ),
        Index(
            "uq_checkout_sessions_one_open_per_order",
            "organization_id",
            "order_id",
            unique=True,
            postgresql_where=text("status = 'open'"),
        ),
        Index(
            "ix_checkout_sessions_org_created",
            "organization_id",
            "created_at",
        ),
        Index(
            "ix_checkout_sessions_open_expiry",
            "expires_at",
            postgresql_where=text("status = 'open'"),
        ),
    )
