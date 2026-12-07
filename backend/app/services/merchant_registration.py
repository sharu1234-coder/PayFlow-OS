"""The core of merchant self-registration, shared by every caller.

Phase 7G.26. Extracted from ``app.api.auth.register_merchant`` so
that the dashboard's new HTML registration screen and the JSON
``/api/v1/auth/register`` route call the same account-creation
logic instead of a second copy of it. Every other identity action
-- login, email verification, verification resend -- was already
factored into its own service module; registration was the one
left inline in the route, and this file closes that gap without
changing what it does.

The caller still owns throttling, delivery and the HTTP response
shape. This function owns only the database work: one user, one
organization, one owner membership (``invited`` until the email is
verified), one merchant profile, one audit event, and -- when
asked -- one verification token, all in a single transaction.
"""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.models import (
    AuditEvent,
    MerchantProfile,
    Organization,
    OrganizationMembership,
    User,
)
from app.services.email_verification import issue_email_verification


__all__ = [
    "MerchantRegistrationResult",
    "register_merchant_account",
]


@dataclass(frozen=True)
class MerchantRegistrationResult:
    user_id: uuid.UUID
    organization_id: uuid.UUID
    email: str
    verification_token: str | None


def register_merchant_account(
    db: Session,
    *,
    email: str,
    password: str,
    display_name: str,
    business_name: str,
    issue_verification: bool,
) -> MerchantRegistrationResult:
    """Create the account inside one transaction.

    Raises ``sqlalchemy.exc.IntegrityError`` on a duplicate email,
    exactly as the inline version did; the caller decides what that
    becomes in its own response shape.
    """

    normalized_email = email.lower()

    user = User(
        email=normalized_email,
        password_hash=hash_password(password),
        display_name=display_name,
    )

    organization = Organization(
        name=business_name,
        slug=f"org-{secrets.token_hex(12)}",
    )

    verification_token: str | None = None

    with db.begin():
        db.add(user)
        db.flush()

        db.add(organization)
        db.flush()

        db.add(
            OrganizationMembership(
                organization_id=organization.id,
                user_id=user.id,
                role="owner",
                status="invited",
            )
        )

        db.add(
            MerchantProfile(
                organization_id=organization.id,
                business_name=business_name,
                onboarding_status="draft",
            )
        )

        db.add(
            AuditEvent(
                organization_id=organization.id,
                actor_user_id=user.id,
                action="identity.organization_registered",
                subject_type="organization",
                subject_id=str(organization.id),
                payload={"email_verification": "pending"},
            )
        )

        if issue_verification:
            verification_token = issue_email_verification(
                db, user.id
            )

    return MerchantRegistrationResult(
        user_id=user.id,
        organization_id=organization.id,
        email=normalized_email,
        verification_token=verification_token,
    )
