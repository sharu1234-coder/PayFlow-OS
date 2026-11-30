from app.models.identity import (
    AuditEvent,
    MerchantProfile,
    Organization,
    OrganizationMembership,
    User,
)

from app.models.auth import AuthToken, UserSession

from app.models.invitations import OrganizationInvitation

__all__ = [
    "User",
    "Organization",
    "OrganizationMembership",
    "MerchantProfile",
    "AuditEvent",
    "UserSession",
    "AuthToken",
    "OrganizationInvitation",
]

# Register payment tables for Alembic metadata discovery.
from app.models.payments import (
    CheckoutSession,
    PaymentOrder,
    PaymentAttempt,
    PaymentIdempotencyRecord,
    PaymentReferenceRegistryEntry,
    ProviderAccount,
)

from app.models.webhooks import VerifiedProviderEvent
from app.models.webhook_quarantine import WebhookQuarantineAudit

# Credential tables. The provider-side models are registered for
# Alembic metadata discovery only; no merchant-facing model holds
# a relationship to them.
from app.models.credentials import (
    MerchantApiCredential,
    MerchantApiCredentialScope,
    ProviderWebhookCredential,
    ProviderWebhookEndpoint,
)

# Immutable payment attempt transition history.
from app.models.transitions import PaymentAttemptTransition

# The refund ledger: money out. Its own module because a refund
# is a distinct object with a distinct lifecycle, not another
# shape of payment. See app/payments/refund_policy.py.
from app.models.refunds import PaymentRefund

# Login rate-limiter state. Deliberately separate from
# audit_events, which stays append-only and unreadable.
from app.models.source_throttle import SourceThrottleAttempt

# Refund rate-limiter state. Phase 7G.18, gap G29. Modelled on
# the login limiter, with organization_id added so the limiter's
# own state sits under the same tenant policy as the refunds it
# protects.
from app.models.request_throttle import RequestThrottleAttempt

# The payment-domain audit trail. Deliberately separate from
# audit_events, which stays append-only and unreadable; see
# app/models/payment_audit.py for the five measured reasons.
from app.models.payment_audit import PaymentAuditEvent
