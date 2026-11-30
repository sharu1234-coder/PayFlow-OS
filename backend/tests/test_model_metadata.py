import app.models
from app.core.model_base import Base


EXPECTED_TABLES = {
    "payflow.users",
    "payflow.organizations",
    "payflow.organization_memberships",
    "payflow.merchant_profiles",
    "payflow.audit_events",
    "payflow.user_sessions",
    "payflow.auth_tokens",
    "payflow.organization_invitations",
}


def test_identity_tables_are_registered():
    # Payment and webhook tables share Base.metadata.
    # Exclude them when checking identity tables.
    non_identity_tables = {
        "payflow.payment_orders",
        "payflow.payment_attempts",
        "payflow.payment_idempotency_records",
        "payflow.payment_attempt_idempotency_records",
        "payflow.provider_event_inbox",
        "payflow.webhook_quarantine_audit",
        "payflow.merchant_api_credentials",
        "payflow.merchant_api_credential_scopes",
        "payflow.provider_webhook_endpoints",
        "payflow.provider_webhook_credentials",
        "payflow.payment_attempt_transitions",
        # Login rate-limiter state. Registered here rather than
        # in EXPECTED_TABLES because it is not identity data: it
        # holds opaque bucket counters, no tenant or user
        # reference, and no foreign key.
        "payflow.source_throttle_attempts",
        # The payment-domain audit trail. Not identity data: it
        # records payment and webhook events, and is a separate
        # table from payflow.audit_events for the reasons in
        # app/models/payment_audit.py.
        "payflow.payment_audit_events",
        # Phase 7G.15. A tenant's activated provider
        # relationship, holding no secret, and the durable
        # ownership of one provider payment reference. Both are
        # payment-domain tables, not identity ones.
        "payflow.provider_accounts",
        "payflow.payment_reference_registry",
        # Phase 7G.16.
        "payflow.checkout_sessions",
        # Phase 7G.17. The refund ledger: money out. A
        # payment-domain table holding no identity data -- its
        # only user reference is the merchant who asked for the
        # refund, which is attribution, not identity.
        "payflow.payment_refunds",
        # Phase 7G.18, gap G29. Refund rate-limiter counters.
        # Not identity data, for the same reason
        # source_throttle_attempts is not: opaque bucket counters
        # and no foreign key to anything. Unlike the login
        # table it does carry organization_id, because the
        # limiter's state is tenant state and goes under the
        # tenant policy -- but a tenant reference is not
        # identity data either.
        "payflow.request_throttle_attempts",
    }
    identity_tables = set(Base.metadata.tables) - non_identity_tables
    assert identity_tables == EXPECTED_TABLES


def test_all_tables_use_payflow_schema():
    assert all(
        table.schema == "payflow"
        for table in Base.metadata.tables.values()
    )


def test_membership_has_unique_pair_constraint():
    table = Base.metadata.tables[
        "payflow.organization_memberships"
    ]

    unique_pairs = {
        tuple(column.name for column in constraint.columns)
        for constraint in table.constraints
        if constraint.__class__.__name__ == "UniqueConstraint"
    }

    assert (
        "organization_id",
        "user_id",
    ) in unique_pairs
