import logging
import uuid
from datetime import datetime
from typing import Literal

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    status,
)
from pydantic import BaseModel, EmailStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.csrf_dependencies import require_authenticated_csrf
from app.api.dependencies import get_db
from app.api.organizations import (
    authorize_organization_action,
    require_user,
)
from app.models import (
    MerchantProfile,
    Organization,
    OrganizationInvitation,
    User,
)
from app.services.email_delivery import (
    InvitationEmailSender,
    get_invitation_sender,
)
from app.services.invitation_acceptance import (
    InvalidInvitation,
    accept_organization_invitation,
)
from app.services.invitation_issuance import (
    ExistingOrganizationMember,
    ExistingPendingInvitation,
    InvalidInvitationEmail,
    InvalidInvitationRole,
    issue_organization_invitation,
)
from app.services.organization_rbac import (
    OrganizationUnavailable,
    PermissionDenied,
)


router = APIRouter(tags=["Invitations"])


def _organization_display_name(
    db: Session, organization_id: uuid.UUID
) -> str:
    """The name to put in an invitation email, after issuance has
    already proven the caller may act for this organization.

    Same fallback as ``app.api.dashboard._organization``: a
    merchant's chosen business name if one is set, otherwise the
    organization's own name.
    """

    row = db.execute(
        select(
            Organization.name,
            MerchantProfile.business_name,
        )
        .join(
            MerchantProfile,
            MerchantProfile.organization_id == Organization.id,
            isouter=True,
        )
        .where(Organization.id == organization_id)
    ).one_or_none()

    if row is None:
        return "PayFlow"

    return row.business_name or row.name


class IssueInvitationRequest(BaseModel):
    email: EmailStr
    role: Literal["admin", "developer", "finance", "viewer"]


class IssuedInvitationResponse(BaseModel):
    invitation_id: uuid.UUID
    organization_id: uuid.UUID
    email: str
    role: str
    expires_at: datetime


class PendingInvitationResponse(BaseModel):
    invitation_id: uuid.UUID
    email: str
    role: str
    created_at: datetime
    expires_at: datetime


class AcceptInvitationRequest(BaseModel):
    token: str


class AcceptedInvitationResponse(BaseModel):
    organization_id: uuid.UUID
    role: str
    membership_id: uuid.UUID


@router.post(
    "/api/v1/organizations/{organization_id}/invitations",
    response_model=IssuedInvitationResponse,
    status_code=status.HTTP_201_CREATED,
)
def issue_invitation(
    organization_id: uuid.UUID,
    payload: IssueInvitationRequest,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
    sender: InvitationEmailSender | None = Depends(
        get_invitation_sender
    ),
    csrf_verified: None = Depends(require_authenticated_csrf),
) -> IssuedInvitationResponse:
    try:
        issued = issue_organization_invitation(
            db,
            organization_id=organization_id,
            invited_by_user_id=user.id,
            email=payload.email,
            role=payload.role,
        )

        db.commit()

    except OrganizationUnavailable:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found",
        ) from None

    except PermissionDenied:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions",
        ) from None

    except (InvalidInvitationEmail, InvalidInvitationRole):
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid email or role",
        ) from None

    except ExistingOrganizationMember:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="That person is already a member",
        ) from None

    except ExistingPendingInvitation:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An invitation is already pending for that "
            "email",
        ) from None

    except Exception:
        db.rollback()
        raise

    if sender is not None:
        try:
            sender.send_invitation(
                issued.email,
                issued.raw_token,
                organization_name=_organization_display_name(
                    db, issued.organization_id
                ),
                inviter_email=user.email,
                role=issued.role,
            )
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "Invitation email delivery failed: %s",
                type(exc).__name__,
            )

    return IssuedInvitationResponse(
        invitation_id=issued.invitation_id,
        organization_id=issued.organization_id,
        email=issued.email,
        role=issued.role,
        expires_at=issued.expires_at,
    )


@router.get(
    "/api/v1/organizations/{organization_id}/invitations",
    response_model=list[PendingInvitationResponse],
)
def list_pending_invitations(
    organization_id: uuid.UUID,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> list[PendingInvitationResponse]:
    # Pending-invitation visibility follows the same rule as the
    # member list: owners and admins only. See
    # `app.api.organizations.list_organization_members`.
    authorize_organization_action(
        db,
        user.id,
        organization_id,
        "members.read",
    )

    rows = db.execute(
        select(OrganizationInvitation)
        .where(
            OrganizationInvitation.organization_id
            == organization_id,
            OrganizationInvitation.accepted_at.is_(None),
            OrganizationInvitation.revoked_at.is_(None),
        )
        .order_by(OrganizationInvitation.created_at.desc())
    ).scalars().all()

    return [
        PendingInvitationResponse(
            invitation_id=row.id,
            email=row.email,
            role=row.role,
            created_at=row.created_at,
            expires_at=row.expires_at,
        )
        for row in rows
    ]


@router.post(
    "/api/v1/invitations/accept",
    response_model=AcceptedInvitationResponse,
)
def accept_invitation(
    payload: AcceptInvitationRequest,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
    csrf_verified: None = Depends(require_authenticated_csrf),
) -> AcceptedInvitationResponse:
    try:
        accepted = accept_organization_invitation(
            db,
            raw_token=payload.token,
            accepting_user_id=user.id,
        )

        db.commit()

    except InvalidInvitation:
        db.rollback()
        # Deliberately generic: the same response for an unknown,
        # expired, revoked or already-accepted token, so a probe
        # cannot tell these apart. See
        # `app.services.invitation_acceptance.InvalidInvitation`.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="That invitation is invalid or no longer "
            "available",
        ) from None

    except ExistingOrganizationMember:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You are already a member of that "
            "organization",
        ) from None

    except Exception:
        db.rollback()
        raise

    return AcceptedInvitationResponse(
        organization_id=accepted.organization_id,
        role=accepted.role,
        membership_id=accepted.membership_id,
    )
