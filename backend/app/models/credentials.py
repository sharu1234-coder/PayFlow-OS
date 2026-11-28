"""Credential persistence models.

Two trust boundaries, kept structurally separate on purpose.
There is deliberately no shared credential table and no `purpose`
discriminator column: a single table would make "may a merchant
read this row?" a value-dependent question, and every future query
would have to remember the answer. Separate tables make the
boundary a schema fact that a missing WHERE clause cannot cross.

Merchant side, merchant-readable:
    merchant_api_credentials
    merchant_api_credential_scopes

Provider side, never merchant-readable:
    provider_webhook_endpoints
    provider_webhook_credentials

The provider tables hold a sealed signing secret. They carry no
ORM relationship to any merchant-facing model, so no eager load,
no `selectinload` and no accidental serializer traversal can reach
them from an organization or user object. Their repr is redacted so
that a stray log line or traceback cannot print ciphertext.

Persistence only. No verification, provisioning, authorization or
provider calls happen in this module.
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
    LargeBinary,
    SmallInteger,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.model_base import Base


class MerchantApiCredential(Base):
    """An organization-scoped merchant API key.

    Only a SHA-256 digest of the presented key is stored. The
    plaintext exists solely in the response to the request that
    created it, so re-disclosure is impossible by construction.

    The tenant-qualified UNIQUE (organization_id, id) exists so
    that the self-referencing rotation link can be a composite
    foreign key. A plain reference to id alone would let a rotation
    chain cross tenants.
    """

    __tablename__ = "merchant_api_credentials"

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

    key_identifier: Mapped[str] = mapped_column(
        String(27),
        nullable=False,
        unique=True,
    )

    secret_sha256: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    environment: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
    )

    label: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text("'active'"),
    )

    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "payflow.users.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "payflow.users.id",
            ondelete="RESTRICT",
        ),
        nullable=True,
    )

    # Rotation lineage: the replacement points at what it replaces.
    rotates_credential_id: Mapped[uuid.UUID | None] = (
        mapped_column(
            UUID(as_uuid=True),
            nullable=True,
        )
    )

    last_used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    usage_count: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        server_default=text("0"),
    )

    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "id",
            name="uq_merchant_api_credentials_tenant_id",
        ),
        ForeignKeyConstraint(
            ["organization_id", "rotates_credential_id"],
            [
                "payflow.merchant_api_credentials."
                "organization_id",
                "payflow.merchant_api_credentials.id",
            ],
            name="fk_merchant_api_credentials_rotation_tenant",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "environment = 'sandbox'",
            name="sandbox_only",
        ),
        CheckConstraint(
            "key_identifier ~ "
            "'^pf_sk_(sbx|live)_[0-9a-f]{16}$'",
            name="key_identifier_format",
        ),
        # The locator encodes its own environment. Disagreement
        # between the two is the silent sandbox/live confusion
        # that must never be representable.
        CheckConstraint(
            "("
            "environment = 'sandbox' "
            "AND key_identifier ~ '^pf_sk_sbx_'"
            ") OR ("
            "environment = 'live' "
            "AND key_identifier ~ '^pf_sk_live_'"
            ")",
            name="environment_matches_locator",
        ),
        CheckConstraint(
            "secret_sha256 ~ '^[0-9a-f]{64}$'",
            name="secret_hash_format",
        ),
        CheckConstraint(
            "status IN ('active', 'revoked')",
            name="status_valid",
        ),
        CheckConstraint(
            "("
            "status = 'active' "
            "AND revoked_at IS NULL "
            "AND revoked_by_user_id IS NULL"
            ") OR ("
            "status = 'revoked' "
            "AND revoked_at IS NOT NULL"
            ")",
            name="status_revocation_match",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="expiry_after_creation",
        ),
        CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name="revocation_after_creation",
        ),
        CheckConstraint(
            "last_used_at IS NULL "
            "OR last_used_at >= created_at",
            name="usage_after_creation",
        ),
        CheckConstraint(
            "usage_count >= 0",
            name="usage_count_nonnegative",
        ),
        CheckConstraint(
            "rotates_credential_id IS NULL "
            "OR rotates_credential_id <> id",
            name="rotation_not_self",
        ),
        CheckConstraint(
            "label IS NULL OR length(btrim(label)) > 0",
            name="label_not_blank",
        ),
        # Listing a tenant's credentials newest first.
        Index(
            "ix_merchant_api_credentials_org_created",
            "organization_id",
            "created_at",
        ),
    )

    def __repr__(self) -> str:
        # The digest is not a usable credential, but it is still
        # authentication material and does not belong in logs.
        return (
            "MerchantApiCredential("
            f"id={self.id!r}, "
            f"key_identifier={self.key_identifier!r}, "
            f"status={self.status!r}, "
            "secret_sha256=<redacted>"
            ")"
        )


class MerchantApiCredentialScope(Base):
    """One granted scope on a merchant API credential.

    A child table rather than a JSON array so that scope validity
    and scope uniqueness are database invariants. An unrecognized
    scope string cannot be stored at all, which means a corrupted
    or hand-edited row cannot widen a credential's authority.
    """

    __tablename__ = "merchant_api_credential_scopes"

    credential_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "payflow.merchant_api_credentials.id",
            ondelete="CASCADE",
        ),
        primary_key=True,
    )

    scope: Mapped[str] = mapped_column(
        String(48),
        primary_key=True,
    )

    __table_args__ = (
        CheckConstraint(
            "scope IN ("
            "'organizations.read', "
            "'payments.read', "
            "'payments.create', "
            "'refunds.request', "
            "'reports.read'"
            ")",
            name="scope_grantable",
        ),
    )


class ProviderWebhookEndpoint(Base):
    """A provider-account-scoped inbound webhook endpoint.

    The endpoint token in the URL is stored only as a digest, so
    reading this table does not yield a working webhook URL. The
    selector is unguessable rather than a tenant identifier, so
    inbound URLs cannot be enumerated and an organization's UUID is
    never published to a provider.

    This table holds no secret. It is separated from the credential
    versions below so that the URL a provider calls stays stable
    across a secret rotation.
    """

    __tablename__ = "provider_webhook_endpoints"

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

    provider_code: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )

    provider_account_ref: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )

    endpoint_token_sha256: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
    )

    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text("'active'"),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    disabled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "provider_code",
            "provider_account_ref",
            name="uq_provider_webhook_endpoints_account",
        ),
        # Tenant-qualified target for the credential composite FK.
        UniqueConstraint(
            "organization_id",
            "id",
            name="uq_provider_webhook_endpoints_tenant_id",
        ),
        CheckConstraint(
            "provider_code = 'sandbox_sim'",
            name="sandbox_only",
        ),
        CheckConstraint(
            "provider_account_ref ~ "
            "'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'",
            name="account_ref_format",
        ),
        CheckConstraint(
            "endpoint_token_sha256 ~ '^[0-9a-f]{64}$'",
            name="token_digest_format",
        ),
        CheckConstraint(
            "status IN ('active', 'disabled')",
            name="status_valid",
        ),
        CheckConstraint(
            "("
            "status = 'active' AND disabled_at IS NULL"
            ") OR ("
            "status = 'disabled' AND disabled_at IS NOT NULL"
            ")",
            name="status_timestamp_match",
        ),
    )

    def __repr__(self) -> str:
        return (
            "ProviderWebhookEndpoint("
            f"id={self.id!r}, "
            f"status={self.status!r}, "
            "endpoint_token_sha256=<redacted>"
            ")"
        )


class ProviderWebhookCredential(Base):
    """One sealed version of a provider webhook signing secret.

    The secret is stored as AES-256-GCM ciphertext bound to the
    tenant, provider account, endpoint, credential id and version
    through the AEAD additional authenticated data. A ciphertext
    moved to any other row therefore cannot be opened, so database
    write access alone does not let an attacker point a known
    secret at a tenant they control.

    The composite foreign key on (organization_id, endpoint_id)
    makes a cross-tenant endpoint link unrepresentable rather than
    merely incorrect.

    No merchant-reachable code path may read this table. The
    migration grants it no runtime privilege at all.
    """

    __tablename__ = "provider_webhook_credentials"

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

    endpoint_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        nullable=False,
    )

    version: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text("'pending'"),
    )

    # Which sealing scheme this row uses. 1 is the legacy direct
    # scheme, where `key_id` names a key held in process
    # configuration that encrypts the secret itself. 2 is
    # envelope encryption, where the secret is encrypted under a
    # per-secret data key and that data key is stored only in
    # wrapped form.
    #
    # A marker rather than an inference from which columns are
    # populated: reading a row must never require guessing how it
    # was sealed.
    envelope_version: Mapped[int] = mapped_column(
        SmallInteger,
        nullable=False,
        server_default=text("1"),
    )

    # Legacy scheme only, and therefore nullable since Phase
    # 7G.14. Its format CHECK admits a short local identifier and
    # no hosted KMS key name, which is one of the two reasons the
    # envelope scheme needs its own reference columns.
    key_id: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    # The key-encryption key that wraps this row's data key.
    # Envelope scheme only. An identifier, never material: for
    # the local backend the configured identifier, for a hosted
    # backend that provider's key ARN or resource path, which is
    # why this column is 512 characters and `key_id` is 64.
    kek_provider: Mapped[str | None] = mapped_column(
        String(16),
        nullable=True,
    )

    kek_key_id: Mapped[str | None] = mapped_column(
        String(512),
        nullable=True,
    )

    # Empty string where a provider does not version its keys
    # separately from the identifier, which is true of the local
    # backend and of AWS. Recorded so that a deployment can
    # answer "which KEK versions must still exist" with a query
    # rather than an assumption -- the question a rotation and a
    # key-deletion window both turn on.
    kek_key_version: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    dek_wrap_algorithm: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )

    # The data key, encrypted under the KEK. Opaque: a hosted
    # provider's blob layout is its own, and the local backend
    # embeds its nonce in the blob rather than adding a column
    # no hosted backend could fill.
    wrapped_dek: Mapped[bytes | None] = mapped_column(
        LargeBinary,
        nullable=True,
    )

    nonce: Mapped[bytes] = mapped_column(
        LargeBinary,
        nullable=False,
    )

    ciphertext: Mapped[bytes] = mapped_column(
        LargeBinary,
        nullable=False,
    )

    aad_sha256: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    provisioned_by: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    activated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    retired_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    verification_grace_until: Mapped[datetime | None] = (
        mapped_column(
            DateTime(timezone=True),
            nullable=True,
        )
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "endpoint_id"],
            [
                "payflow.provider_webhook_endpoints."
                "organization_id",
                "payflow.provider_webhook_endpoints.id",
            ],
            name="fk_provider_webhook_credentials_tenant_endpoint",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "organization_id",
            "endpoint_id",
            "version",
            name="uq_provider_webhook_credentials_version",
        ),
        CheckConstraint(
            "version > 0 AND version <= 10000",
            name="version_range",
        ),
        CheckConstraint(
            "status IN "
            "('pending', 'active', 'retired', 'revoked')",
            name="status_valid",
        ),
        CheckConstraint(
            "key_id ~ '^[a-z0-9][a-z0-9_-]{2,63}$'",
            name="key_id_format",
        ),
        CheckConstraint(
            "envelope_version IN (1, 2)",
            name="envelope_version_valid",
        ),
        CheckConstraint(
            "kek_provider IS NULL OR kek_provider IN "
            "('local', 'aws-kms', 'gcp-kms', 'openbao')",
            name="kek_provider_valid",
        ),
        # Permits an AWS ARN and a GCP resource path, and
        # nothing with whitespace or a control character. Not a
        # provider-specific pattern: a per-provider format would
        # have to be relaxed on the day a provider changes one.
        # Split in two because PostgreSQL's regex engine
        # refuses a repetition count above 255. See the
        # migration for the full account.
        CheckConstraint(
            "kek_key_id IS NULL OR ("
            "kek_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/=#-]*$' "
            "AND length(kek_key_id) BETWEEN 3 AND 512)",
            name="kek_key_id_format",
        ),
        CheckConstraint(
            "kek_key_version IS NULL OR kek_key_version ~ "
            "'^[A-Za-z0-9._:/=#-]{0,64}$'",
            name="kek_key_version_format",
        ),
        CheckConstraint(
            "dek_wrap_algorithm IS NULL OR dek_wrap_algorithm "
            "IN ('aes-256-gcm-kw', "
            "'aws-kms-symmetric-default', "
            "'gcp-kms-symmetric-default')",
            name="dek_wrap_algorithm_valid",
        ),
        CheckConstraint(
            "wrapped_dek IS NULL OR ("
            "octet_length(wrapped_dek) >= 48 "
            "AND octet_length(wrapped_dek) <= 1024)",
            name="wrapped_dek_length",
        ),
        # The two schemes are mutually exclusive per row, and
        # each one is complete. Without this, a partially
        # re-sealed row -- a wrapped data key present but the
        # version marker still 1, or the reverse -- would be
        # storable, and whichever reader looked first would
        # decide what the row meant.
        CheckConstraint(
            "("
            "envelope_version = 1 "
            "AND key_id IS NOT NULL "
            "AND kek_provider IS NULL "
            "AND kek_key_id IS NULL "
            "AND kek_key_version IS NULL "
            "AND dek_wrap_algorithm IS NULL "
            "AND wrapped_dek IS NULL"
            ") OR ("
            "envelope_version = 2 "
            "AND key_id IS NULL "
            "AND kek_provider IS NOT NULL "
            "AND kek_key_id IS NOT NULL "
            "AND kek_key_version IS NOT NULL "
            "AND dek_wrap_algorithm IS NOT NULL "
            "AND wrapped_dek IS NOT NULL"
            ")",
            name="envelope_shape_complete",
        ),
        CheckConstraint(
            "octet_length(nonce) = 12",
            name="nonce_length",
        ),
        CheckConstraint(
            "octet_length(ciphertext) > 16 "
            "AND octet_length(ciphertext) <= 528",
            name="ciphertext_length",
        ),
        CheckConstraint(
            "aad_sha256 ~ '^[0-9a-f]{64}$'",
            name="aad_digest_format",
        ),
        CheckConstraint(
            "provisioned_by IN ('operator_cli', 'lab_fixture')",
            name="provisioned_by_valid",
        ),
        # Status and timestamps must agree. These mirror
        # CredentialVersionSnapshot.__post_init__ exactly.
        CheckConstraint(
            "("
            "status = 'pending' "
            "AND activated_at IS NULL "
            "AND retired_at IS NULL "
            "AND revoked_at IS NULL "
            "AND verification_grace_until IS NULL"
            ") OR ("
            "status = 'active' "
            "AND activated_at IS NOT NULL "
            "AND retired_at IS NULL "
            "AND revoked_at IS NULL"
            ") OR ("
            "status = 'retired' "
            "AND activated_at IS NOT NULL "
            "AND retired_at IS NOT NULL "
            "AND revoked_at IS NULL "
            "AND verification_grace_until IS NOT NULL "
            "AND verification_grace_until > retired_at"
            ") OR ("
            "status = 'revoked' "
            "AND revoked_at IS NOT NULL"
            ")",
            name="status_timestamp_match",
        ),
        CheckConstraint(
            "activated_at IS NULL "
            "OR activated_at >= created_at",
            name="activation_after_creation",
        ),
        CheckConstraint(
            "retired_at IS NULL "
            "OR activated_at IS NULL "
            "OR retired_at >= activated_at",
            name="retirement_after_activation",
        ),
        # At most one active and at most one pending version per
        # endpoint. Two unconfirmed secrets at once would make it
        # ambiguous which one the provider actually holds.
        Index(
            "ux_provider_webhook_credentials_one_active",
            "endpoint_id",
            unique=True,
            postgresql_where=text("status = 'active'"),
        ),
        Index(
            "ux_provider_webhook_credentials_one_pending",
            "endpoint_id",
            unique=True,
            postgresql_where=text("status = 'pending'"),
        ),
    )

    def __repr__(self) -> str:
        # Never print ciphertext, nonce or key identifier.
        return (
            "ProviderWebhookCredential("
            f"id={self.id!r}, "
            f"version={self.version!r}, "
            f"status={self.status!r}, "
            "sealed_secret=<redacted>"
            ")"
        )
