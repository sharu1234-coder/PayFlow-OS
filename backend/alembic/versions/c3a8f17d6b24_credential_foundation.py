"""Create merchant API and provider webhook credential tables.

Revision ID: c3a8f17d6b24
Revises: a7c4e91d2b30

Schema and restrictive grants only.

This migration creates no credential, enables no route, activates
no worker, performs no provider call and changes no payment state.

Privilege summary, which is the security boundary of this change:

    merchant_api_credentials          SELECT, column INSERT,
                                      column UPDATE
    merchant_api_credential_scopes    SELECT, column INSERT
    provider_webhook_endpoints        SELECT
    provider_webhook_credentials      NOTHING

The provider credential table holds the sealed provider signing
secret. The runtime role is granted no privilege of any kind on
it, so every statement that reads or writes it fails with
insufficient_privilege under the application's own database
account. Provisioning is an out-of-band operator action using the
migration role.

Granting runtime access later requires a separate, separately
reviewed migration. The gate is a database privilege rather than
an application flag because any code path can flip a flag and
none can grant itself a privilege.

Column-level INSERT and UPDATE grants are only safe if the
emitted column lists are known exactly. The credential services
use explicit Core statements with pinned column lists for that
reason, and an offline test compiles those statements and asserts
their column lists equal the grants below.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "c3a8f17d6b24"
down_revision = "a7c4e91d2b30"
branch_labels = None
depends_on = None


MERCHANT_TABLE = "merchant_api_credentials"
SCOPE_TABLE = "merchant_api_credential_scopes"
ENDPOINT_TABLE = "provider_webhook_endpoints"
PROVIDER_TABLE = "provider_webhook_credentials"

MERCHANT_INSERT_COLUMNS = (
    "id",
    "organization_id",
    "key_identifier",
    "secret_sha256",
    "environment",
    "label",
    "status",
    "created_by_user_id",
    "created_at",
    "expires_at",
    "rotates_credential_id",
)

MERCHANT_UPDATE_COLUMNS = (
    "status",
    "revoked_at",
    "revoked_by_user_id",
    "last_used_at",
    "usage_count",
)

SCOPE_INSERT_COLUMNS = (
    "credential_id",
    "scope",
)


def _column_list(columns) -> str:
    return ", ".join(columns)


def _create_merchant_tables() -> None:
    op.create_table(
        MERCHANT_TABLE,
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "key_identifier",
            sa.String(length=27),
            nullable=False,
        ),
        sa.Column(
            "secret_sha256",
            sa.String(length=64),
            nullable=False,
        ),
        sa.Column(
            "environment",
            sa.String(length=16),
            nullable=False,
        ),
        sa.Column(
            "label",
            sa.String(length=64),
            nullable=True,
        ),
        sa.Column(
            "status",
            sa.String(length=16),
            server_default=sa.text("'active'"),
            nullable=False,
        ),
        sa.Column(
            "created_by_user_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "expires_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column(
            "revoked_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "revoked_by_user_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
        ),
        sa.Column(
            "rotates_credential_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
        ),
        sa.Column(
            "last_used_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "usage_count",
            sa.BigInteger(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint(
            "id",
            name=op.f("pk_merchant_api_credentials"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["payflow.organizations.id"],
            name=op.f(
                "fk_merchant_api_credentials_organization_id"
                "_organizations"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["payflow.users.id"],
            name=op.f(
                "fk_merchant_api_credentials_created_by_user_id"
                "_users"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["revoked_by_user_id"],
            ["payflow.users.id"],
            name=op.f(
                "fk_merchant_api_credentials_revoked_by_user_id"
                "_users"
            ),
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "key_identifier",
            name=op.f("uq_merchant_api_credentials_key_identifier"),
        ),
        # Tenant-qualified target for the rotation foreign key.
        sa.UniqueConstraint(
            "organization_id",
            "id",
            name="uq_merchant_api_credentials_tenant_id",
        ),
        sa.CheckConstraint(
            "environment = 'sandbox'",
            name=op.f("ck_merchant_api_credentials_sandbox_only"),
        ),
        sa.CheckConstraint(
            "key_identifier ~ "
            "'^pf_sk_(sbx|live)_[0-9a-f]{16}$'",
            name=op.f(
                "ck_merchant_api_credentials_key_identifier_format"
            ),
        ),
        sa.CheckConstraint(
            "("
            "environment = 'sandbox' "
            "AND key_identifier ~ '^pf_sk_sbx_'"
            ") OR ("
            "environment = 'live' "
            "AND key_identifier ~ '^pf_sk_live_'"
            ")",
            name=op.f(
                "ck_merchant_api_credentials"
                "_environment_matches_locator"
            ),
        ),
        sa.CheckConstraint(
            "secret_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f(
                "ck_merchant_api_credentials_secret_hash_format"
            ),
        ),
        sa.CheckConstraint(
            "status IN ('active', 'revoked')",
            name=op.f("ck_merchant_api_credentials_status_valid"),
        ),
        sa.CheckConstraint(
            "("
            "status = 'active' "
            "AND revoked_at IS NULL "
            "AND revoked_by_user_id IS NULL"
            ") OR ("
            "status = 'revoked' "
            "AND revoked_at IS NOT NULL"
            ")",
            name=op.f(
                "ck_merchant_api_credentials_status_revocation_match"
            ),
        ),
        sa.CheckConstraint(
            "expires_at > created_at",
            name=op.f(
                "ck_merchant_api_credentials_expiry_after_creation"
            ),
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name=op.f(
                "ck_merchant_api_credentials"
                "_revocation_after_creation"
            ),
        ),
        sa.CheckConstraint(
            "last_used_at IS NULL "
            "OR last_used_at >= created_at",
            name=op.f(
                "ck_merchant_api_credentials_usage_after_creation"
            ),
        ),
        sa.CheckConstraint(
            "usage_count >= 0",
            name=op.f(
                "ck_merchant_api_credentials_usage_count_nonnegative"
            ),
        ),
        sa.CheckConstraint(
            "rotates_credential_id IS NULL "
            "OR rotates_credential_id <> id",
            name=op.f(
                "ck_merchant_api_credentials_rotation_not_self"
            ),
        ),
        sa.CheckConstraint(
            "label IS NULL OR length(btrim(label)) > 0",
            name=op.f(
                "ck_merchant_api_credentials_label_not_blank"
            ),
        ),
        schema="payflow",
    )

    # A tenant-qualified self reference. Referring to id alone
    # would let a rotation chain cross tenants.
    op.create_foreign_key(
        "fk_merchant_api_credentials_rotation_tenant",
        MERCHANT_TABLE,
        MERCHANT_TABLE,
        ["organization_id", "rotates_credential_id"],
        ["organization_id", "id"],
        source_schema="payflow",
        referent_schema="payflow",
        ondelete="RESTRICT",
    )

    op.create_index(
        "ix_merchant_api_credentials_org_created",
        MERCHANT_TABLE,
        ["organization_id", "created_at"],
        unique=False,
        schema="payflow",
    )

    op.create_table(
        SCOPE_TABLE,
        sa.Column(
            "credential_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "scope",
            sa.String(length=48),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint(
            "credential_id",
            "scope",
            name=op.f("pk_merchant_api_credential_scopes"),
        ),
        sa.ForeignKeyConstraint(
            ["credential_id"],
            ["payflow.merchant_api_credentials.id"],
            name=op.f(
                "fk_merchant_api_credential_scopes_credential_id"
                "_merchant_api_credentials"
            ),
            ondelete="CASCADE",
        ),
        # Scope validity is a database invariant. A hand-edited or
        # corrupted row cannot widen a credential's authority.
        sa.CheckConstraint(
            "scope IN ("
            "'organizations.read', "
            "'payments.read', "
            "'payments.create', "
            "'refunds.request', "
            "'reports.read'"
            ")",
            name=op.f(
                "ck_merchant_api_credential_scopes_scope_grantable"
            ),
        ),
        schema="payflow",
    )


def _create_provider_tables() -> None:
    op.create_table(
        ENDPOINT_TABLE,
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "provider_code",
            sa.String(length=32),
            nullable=False,
        ),
        sa.Column(
            "provider_account_ref",
            sa.String(length=128),
            nullable=False,
        ),
        sa.Column(
            "endpoint_token_sha256",
            sa.String(length=64),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=16),
            server_default=sa.text("'active'"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "disabled_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.PrimaryKeyConstraint(
            "id",
            name=op.f("pk_provider_webhook_endpoints"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["payflow.organizations.id"],
            name=op.f(
                "fk_provider_webhook_endpoints_organization_id"
                "_organizations"
            ),
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "endpoint_token_sha256",
            name=op.f(
                "uq_provider_webhook_endpoints"
                "_endpoint_token_sha256"
            ),
        ),
        sa.UniqueConstraint(
            "organization_id",
            "provider_code",
            "provider_account_ref",
            name="uq_provider_webhook_endpoints_account",
        ),
        # Tenant-qualified target for the credential composite FK.
        sa.UniqueConstraint(
            "organization_id",
            "id",
            name="uq_provider_webhook_endpoints_tenant_id",
        ),
        sa.CheckConstraint(
            "provider_code = 'sandbox_sim'",
            name=op.f(
                "ck_provider_webhook_endpoints_sandbox_only"
            ),
        ),
        sa.CheckConstraint(
            "provider_account_ref ~ "
            "'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'",
            name=op.f(
                "ck_provider_webhook_endpoints_account_ref_format"
            ),
        ),
        sa.CheckConstraint(
            "endpoint_token_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f(
                "ck_provider_webhook_endpoints_token_digest_format"
            ),
        ),
        sa.CheckConstraint(
            "status IN ('active', 'disabled')",
            name=op.f(
                "ck_provider_webhook_endpoints_status_valid"
            ),
        ),
        sa.CheckConstraint(
            "("
            "status = 'active' AND disabled_at IS NULL"
            ") OR ("
            "status = 'disabled' AND disabled_at IS NOT NULL"
            ")",
            name=op.f(
                "ck_provider_webhook_endpoints"
                "_status_timestamp_match"
            ),
        ),
        schema="payflow",
    )

    op.create_table(
        PROVIDER_TABLE,
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "endpoint_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "version",
            sa.Integer(),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=16),
            server_default=sa.text("'pending'"),
            nullable=False,
        ),
        sa.Column(
            "key_id",
            sa.String(length=64),
            nullable=False,
        ),
        sa.Column(
            "nonce",
            sa.LargeBinary(),
            nullable=False,
        ),
        sa.Column(
            "ciphertext",
            sa.LargeBinary(),
            nullable=False,
        ),
        sa.Column(
            "aad_sha256",
            sa.String(length=64),
            nullable=False,
        ),
        sa.Column(
            "provisioned_by",
            sa.String(length=64),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "activated_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "retired_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "revoked_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "verification_grace_until",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.PrimaryKeyConstraint(
            "id",
            name=op.f("pk_provider_webhook_credentials"),
        ),
        # A cross-tenant endpoint link is unrepresentable rather
        # than merely incorrect.
        sa.ForeignKeyConstraint(
            ["organization_id", "endpoint_id"],
            [
                "payflow.provider_webhook_endpoints."
                "organization_id",
                "payflow.provider_webhook_endpoints.id",
            ],
            name="fk_provider_webhook_credentials_tenant_endpoint",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "organization_id",
            "endpoint_id",
            "version",
            name="uq_provider_webhook_credentials_version",
        ),
        sa.CheckConstraint(
            "version > 0 AND version <= 10000",
            name=op.f(
                "ck_provider_webhook_credentials_version_range"
            ),
        ),
        sa.CheckConstraint(
            "status IN "
            "('pending', 'active', 'retired', 'revoked')",
            name=op.f(
                "ck_provider_webhook_credentials_status_valid"
            ),
        ),
        sa.CheckConstraint(
            "key_id ~ '^[a-z0-9][a-z0-9_-]{2,63}$'",
            name=op.f(
                "ck_provider_webhook_credentials_key_id_format"
            ),
        ),
        sa.CheckConstraint(
            "octet_length(nonce) = 12",
            name=op.f(
                "ck_provider_webhook_credentials_nonce_length"
            ),
        ),
        sa.CheckConstraint(
            "octet_length(ciphertext) > 16 "
            "AND octet_length(ciphertext) <= 528",
            name=op.f(
                "ck_provider_webhook_credentials_ciphertext_length"
            ),
        ),
        sa.CheckConstraint(
            "aad_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f(
                "ck_provider_webhook_credentials_aad_digest_format"
            ),
        ),
        sa.CheckConstraint(
            "provisioned_by IN ('operator_cli', 'lab_fixture')",
            name=op.f(
                "ck_provider_webhook_credentials"
                "_provisioned_by_valid"
            ),
        ),
        sa.CheckConstraint(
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
            name=op.f(
                "ck_provider_webhook_credentials"
                "_status_timestamp_match"
            ),
        ),
        sa.CheckConstraint(
            "activated_at IS NULL "
            "OR activated_at >= created_at",
            name=op.f(
                "ck_provider_webhook_credentials"
                "_activation_after_creation"
            ),
        ),
        sa.CheckConstraint(
            "retired_at IS NULL "
            "OR activated_at IS NULL "
            "OR retired_at >= activated_at",
            name=op.f(
                "ck_provider_webhook_credentials"
                "_retirement_after_activation"
            ),
        ),
        schema="payflow",
    )

    # At most one active and at most one pending version per
    # endpoint. Two unconfirmed secrets at once would make it
    # ambiguous which one the provider actually holds.
    op.create_index(
        "ux_provider_webhook_credentials_one_active",
        PROVIDER_TABLE,
        ["endpoint_id"],
        unique=True,
        schema="payflow",
        postgresql_where=sa.text("status = 'active'"),
    )

    op.create_index(
        "ux_provider_webhook_credentials_one_pending",
        PROVIDER_TABLE,
        ["endpoint_id"],
        unique=True,
        schema="payflow",
        postgresql_where=sa.text("status = 'pending'"),
    )


def _apply_grants() -> None:
    # Merchant credentials: never runtime DELETE or TRUNCATE.
    op.execute(
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"payflow.{MERCHANT_TABLE} "
        "FROM PUBLIC, payflow_runtime"
    )

    op.execute(
        "GRANT SELECT ON TABLE "
        f"payflow.{MERCHANT_TABLE} "
        "TO payflow_runtime"
    )

    op.execute(
        "GRANT INSERT "
        f"({_column_list(MERCHANT_INSERT_COLUMNS)}) "
        f"ON TABLE payflow.{MERCHANT_TABLE} "
        "TO payflow_runtime"
    )

    op.execute(
        "GRANT UPDATE "
        f"({_column_list(MERCHANT_UPDATE_COLUMNS)}) "
        f"ON TABLE payflow.{MERCHANT_TABLE} "
        "TO payflow_runtime"
    )

    # A credential's scope set is immutable once issued. Changing
    # scopes means issuing a new credential, so there is no
    # UPDATE and no DELETE privilege here.
    op.execute(
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"payflow.{SCOPE_TABLE} "
        "FROM PUBLIC, payflow_runtime"
    )

    op.execute(
        "GRANT SELECT ON TABLE "
        f"payflow.{SCOPE_TABLE} "
        "TO payflow_runtime"
    )

    op.execute(
        "GRANT INSERT "
        f"({_column_list(SCOPE_INSERT_COLUMNS)}) "
        f"ON TABLE payflow.{SCOPE_TABLE} "
        "TO payflow_runtime"
    )

    # Endpoints hold no secret. SELECT only; provisioning is an
    # operator action under the migration role.
    op.execute(
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"payflow.{ENDPOINT_TABLE} "
        "FROM PUBLIC, payflow_runtime"
    )

    op.execute(
        "GRANT SELECT ON TABLE "
        f"payflow.{ENDPOINT_TABLE} "
        "TO payflow_runtime"
    )

    # The provider signing secret table. No privilege of any kind
    # is granted to the runtime role. This is the gate. Changing
    # it requires its own reviewed migration.
    op.execute(
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"payflow.{PROVIDER_TABLE} "
        "FROM PUBLIC, payflow_runtime"
    )


def upgrade() -> None:
    _create_merchant_tables()
    _create_provider_tables()
    _apply_grants()


def downgrade() -> None:
    """Refuse to discard credential history.

    A credential row is security-relevant evidence: it records who
    issued what authority, when, and when it was revoked. Dropping
    it silently would erase the audit trail for any key that was
    ever used, so a downgrade with data present requires a manual
    review rather than an automatic drop.
    """

    bind = op.get_bind()

    for table in (
        MERCHANT_TABLE,
        ENDPOINT_TABLE,
        PROVIDER_TABLE,
    ):
        has_rows = bind.execute(
            sa.text(
                "SELECT EXISTS ("
                f"SELECT 1 FROM payflow.{table}"
                ")"
            )
        ).scalar_one()

        if has_rows:
            raise RuntimeError(
                "Refusing to drop non-empty credential table "
                f"payflow.{table}"
            )

    op.drop_index(
        "ux_provider_webhook_credentials_one_pending",
        table_name=PROVIDER_TABLE,
        schema="payflow",
    )

    op.drop_index(
        "ux_provider_webhook_credentials_one_active",
        table_name=PROVIDER_TABLE,
        schema="payflow",
    )

    op.drop_table(PROVIDER_TABLE, schema="payflow")
    op.drop_table(ENDPOINT_TABLE, schema="payflow")
    op.drop_table(SCOPE_TABLE, schema="payflow")

    op.drop_index(
        "ix_merchant_api_credentials_org_created",
        table_name=MERCHANT_TABLE,
        schema="payflow",
    )

    op.drop_table(MERCHANT_TABLE, schema="payflow")
