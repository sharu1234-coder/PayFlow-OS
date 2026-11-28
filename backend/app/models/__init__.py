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

# Login rate-limiter state. Deliberately separate from
# audit_events, which stays append-only and unreadable.
from app.models.login_throttle import LoginThrottleAttempt

# The payment-domain audit trail. Deliberately separate from
# audit_events, which stays append-only and unreadable; see
# app/models/payment_audit.py for the five measured reasons.
from app.models.payment_audit import PaymentAuditEvent
