"""Merchant API key management, for the dashboard.

Phase 7G.16, item 1. The one HTTP module permitted to import
``merchant_api_credentials``; a test in
``tests/test_credential_trust_boundary.py`` pins that.

    GET    /api/v1/organizations/{organization_id}/api-keys
    POST   /api/v1/organizations/{organization_id}/api-keys
    POST   /api/v1/organizations/{organization_id}/api-keys/
             {credential_id}/rotate
    DELETE /api/v1/organizations/{organization_id}/api-keys/
             {credential_id}

Every route requires an authenticated browser session, a valid
CSRF token on the mutations, and the ``credentials.manage``
permission in the named organization. An API key cannot reach
these routes at all: ``credentials.manage`` is in
``API_FORBIDDEN_SCOPES``, so no key can ever hold it, which is
what stops a stolen key from minting more keys.

Display once, and really once
=============================

``secret`` appears in the ``201`` response of the request that
created the credential, and in no other response in the product.
It is not stored -- only SHA-256 over the whole presented string
is -- so showing it again is impossible rather than merely
disallowed. The response carries ``Cache-Control: no-store``, and
``CredentialSummary`` has no secret field for a listing to leak.

A test renders every response model in this module and asserts
that only ``IssuedCredentialResponse`` carries a secret.

Rotation leaves the old key working
===================================

Deliberately. Revoking the predecessor at the moment of rotation
breaks every running integration at exactly the moment the
merchant is mid-change, so the new key is issued alongside the old
one and ``rotates_credential_id`` records the lineage. Cutover is
the merchant's to make, and the dashboard prompts for revocation
once traffic has moved.

Why organization_id IS in these paths
=====================================

Unlike the merchant API, this is a browser surface and a user may
belong to several organizations, so the organization is a
necessary part of the request. It is then authorized against an
active membership on every call -- never trusted because it was
in the URL -- and an organization the actor cannot manage reads
the same as one that does not exist.
"""

from __future__ import annotations

import uuid

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Response,
    status,
)
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.csrf_dependencies import require_authenticated_csrf
from app.api.dependencies import get_db
from app.api.organizations import require_user
from app.core import metrics
from app.core.config import get_settings
from app.credentials.api_key_policy import (
    API_GRANTABLE_SCOPES,
    MAX_CREDENTIAL_LIFETIME_DAYS,
    MIN_CREDENTIAL_LIFETIME_DAYS,
    DEFAULT_CREDENTIAL_LIFETIME_DAYS,
)
from app.models import User
from app.services.merchant_api_credentials import (
    CredentialAccessDenied,
    CredentialLimitReached,
    CredentialNotFound,
    CredentialRequestRejected,
    CredentialServiceError,
    CredentialsDisabled,
    IssuedCredential,
    issue_credential,
    list_credentials,
    revoke_credential,
    rotate_credential,
)


router = APIRouter(
    prefix="/api/v1/organizations",
    tags=["API keys"],
)


def _require_enabled() -> None:
    """Refuse even if this router was mounted by mistake."""

    settings = get_settings()

    if (
        settings.app_env != "development"
        or settings.merchant_api_credentials_enabled is not True
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


def _require_identifier(*values: uuid.UUID) -> None:
    for value in values:
        if value.int == 0:
            raise HTTPException(
                status_code=(
                    status.HTTP_422_UNPROCESSABLE_CONTENT
                ),
                detail="Invalid identifier",
            )


class IssueCredentialRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    scopes: list[str] = Field(
        min_length=1,
        max_length=16,
        description=(
            "What this key may do. Capped by what your own role "
            "can delegate, and never able to include "
            "credentials.manage or any member-management "
            "permission."
        ),
    )

    label: str | None = Field(
        default=None,
        max_length=64,
        description="Your own name for this key.",
    )

    lifetime_days: int = Field(
        default=DEFAULT_CREDENTIAL_LIFETIME_DAYS,
        strict=True,
        ge=MIN_CREDENTIAL_LIFETIME_DAYS,
        le=MAX_CREDENTIAL_LIFETIME_DAYS,
    )


class RotateCredentialRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    label: str | None = Field(default=None, max_length=64)

    lifetime_days: int = Field(
        default=DEFAULT_CREDENTIAL_LIFETIME_DAYS,
        strict=True,
        ge=MIN_CREDENTIAL_LIFETIME_DAYS,
        le=MAX_CREDENTIAL_LIFETIME_DAYS,
    )


class CredentialResponse(BaseModel):
    """A credential as a dashboard may show it.

    No secret and no digest. ``key_identifier`` is the public
    locator, which ``api_key_format`` documents as safe to
    display and which is what a merchant matches against their
    own configuration.
    """

    id: uuid.UUID
    key_identifier: str
    environment: str
    label: str | None
    status: str
    scopes: list[str]
    created_at: str
    expires_at: str
    revoked_at: str | None
    last_used_at: str | None
    usage_count: int
    rotates_credential_id: uuid.UUID | None


class IssuedCredentialResponse(BaseModel):
    """The only model in the product carrying a key secret.

    Returned once, by the request that created the credential.
    """

    id: uuid.UUID
    key_identifier: str
    environment: str
    scopes: list[str]
    created_at: str
    expires_at: str
    rotates_credential_id: uuid.UUID | None
    secret: str = Field(
        description=(
            "The API key. Shown once and never retrievable: only "
            "its SHA-256 digest is stored. Record it now."
        )
    )


class GrantableScopesResponse(BaseModel):
    scopes: list[str]


def _summary(record) -> CredentialResponse:
    return CredentialResponse(
        id=record.id,
        key_identifier=record.key_identifier,
        environment=record.environment,
        label=record.label,
        status=record.status,
        scopes=sorted(record.scopes),
        created_at=record.created_at.isoformat(),
        expires_at=record.expires_at.isoformat(),
        revoked_at=(
            record.revoked_at.isoformat()
            if record.revoked_at is not None
            else None
        ),
        last_used_at=(
            record.last_used_at.isoformat()
            if record.last_used_at is not None
            else None
        ),
        usage_count=record.usage_count,
        rotates_credential_id=record.rotates_credential_id,
    )


def _issued(record: IssuedCredential) -> IssuedCredentialResponse:
    return IssuedCredentialResponse(
        id=record.id,
        key_identifier=record.key_identifier,
        environment=record.environment,
        scopes=sorted(record.scopes),
        created_at=record.created_at.isoformat(),
        expires_at=record.expires_at.isoformat(),
        rotates_credential_id=record.rotates_credential_id,
        secret=record.secret,
    )


def _translate(error: Exception) -> HTTPException:
    """Map a service error onto a response that reveals nothing.

    ``CredentialRequestRejected`` carries its message through,
    because those are the caller's own inputs -- an unknown scope
    name, a label too long -- and naming the problem is how an
    integrator fixes it. Everything else is flattened.
    """

    if isinstance(error, CredentialAccessDenied):
        # One answer for "no such organization" and "not
        # permitted": the difference is a tenant existence
        # oracle.
        return HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found",
        )

    if isinstance(error, CredentialNotFound):
        return HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API key not found",
        )

    if isinstance(error, CredentialLimitReached):
        return HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "This organization holds the maximum number of "
                "active API keys. Revoke one first."
            ),
        )

    if isinstance(error, CredentialRequestRejected):
        return HTTPException(
            status_code=(
                status.HTTP_422_UNPROCESSABLE_CONTENT
            ),
            detail=str(error),
        )

    if isinstance(error, CredentialsDisabled):
        return HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )

    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="API key management is temporarily unavailable",
    )


@router.get(
    "/{organization_id}/api-key-scopes",
    response_model=GrantableScopesResponse,
    summary="What an API key may be granted",
)
def read_grantable_scopes_api(
    organization_id: uuid.UUID,
    response: Response,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> GrantableScopesResponse:
    """The scope vocabulary, so a form need not hardcode it.

    Authorized like the others rather than served as a constant:
    the list is not secret, but an endpoint that answers before
    checking membership is an endpoint that confirms an
    organization exists.
    """

    _no_store(response)
    _require_enabled()
    _require_identifier(organization_id)

    try:
        # Listing is the cheapest operation that proves
        # credentials.manage in this organization.
        list_credentials(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
        )

    except Exception as error:
        db.rollback()

        raise _translate(error) from None

    finally:
        db.rollback()

    return GrantableScopesResponse(
        scopes=sorted(API_GRANTABLE_SCOPES)
    )


@router.get(
    "/{organization_id}/api-keys",
    response_model=list[CredentialResponse],
    summary="List API keys",
)
def list_credentials_api(
    organization_id: uuid.UUID,
    response: Response,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
) -> list[CredentialResponse]:
    """Every key this organization holds, without any secret."""

    _no_store(response)
    _require_enabled()
    _require_identifier(organization_id)

    try:
        records = list_credentials(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
        )

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="api_credential"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "API key management is temporarily unavailable"
            ),
        ) from None

    except Exception as error:
        db.rollback()

        raise _translate(error) from None

    finally:
        db.rollback()

    return [_summary(record) for record in records]


@router.post(
    "/{organization_id}/api-keys",
    response_model=IssuedCredentialResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create an API key",
    responses={
        status.HTTP_409_CONFLICT: {
            "description": "Too many active keys"
        },
    },
)
def issue_credential_api(
    organization_id: uuid.UUID,
    payload: IssueCredentialRequest,
    response: Response,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
    csrf_verified: None = Depends(require_authenticated_csrf),
) -> IssuedCredentialResponse:
    """Mint one key and return its secret exactly once.

    The response is validated into its model **before** the
    commit, so a serialization failure cannot leave a credential
    in the database whose secret was never shown to anyone.
    """

    _no_store(response)
    _require_enabled()
    _require_identifier(organization_id)

    try:
        record = issue_credential(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
            requested_scopes=payload.scopes,
            label=payload.label,
            lifetime_days=payload.lifetime_days,
        )

        validated = _issued(record)

        db.commit()

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="api_credential"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "API key management is temporarily unavailable"
            ),
        ) from None

    except CredentialServiceError as error:
        db.rollback()

        raise _translate(error) from None

    except Exception:
        db.rollback()
        raise

    return validated


@router.post(
    "/{organization_id}/api-keys/{credential_id}/rotate",
    response_model=IssuedCredentialResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Rotate an API key",
)
def rotate_credential_api(
    organization_id: uuid.UUID,
    credential_id: uuid.UUID,
    payload: RotateCredentialRequest,
    response: Response,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
    csrf_verified: None = Depends(require_authenticated_csrf),
) -> IssuedCredentialResponse:
    """Issue a replacement carrying the same scopes.

    The predecessor stays active so a running integration does
    not break mid-cutover. Revoke it once traffic has moved.
    """

    _no_store(response)
    _require_enabled()
    _require_identifier(organization_id, credential_id)

    try:
        record = rotate_credential(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
            credential_id=credential_id,
            label=payload.label,
            lifetime_days=payload.lifetime_days,
        )

        validated = _issued(record)

        db.commit()

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="api_credential"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "API key management is temporarily unavailable"
            ),
        ) from None

    except CredentialServiceError as error:
        db.rollback()

        raise _translate(error) from None

    except Exception:
        db.rollback()
        raise

    return validated


@router.delete(
    "/{organization_id}/api-keys/{credential_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke an API key",
)
def revoke_credential_api(
    organization_id: uuid.UUID,
    credential_id: uuid.UUID,
    response: Response,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
    csrf_verified: None = Depends(require_authenticated_csrf),
) -> Response:
    """Withdraw a key. Takes effect on the next request.

    Revocation needs no key operation and no restart: the
    authentication path excludes a revoked credential before it
    compares anything, so the key stops working as soon as this
    transaction commits.
    """

    _require_enabled()
    _require_identifier(organization_id, credential_id)

    try:
        revoke_credential(
            db,
            actor_user_id=user.id,
            organization_id=organization_id,
            credential_id=credential_id,
        )

        db.commit()

    except SQLAlchemyError:
        db.rollback()

        metrics.DATABASE_FAILURES.increment(
            operation="api_credential"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "API key management is temporarily unavailable"
            ),
        ) from None

    except CredentialServiceError as error:
        db.rollback()

        raise _translate(error) from None

    except Exception:
        db.rollback()
        raise

    empty = Response(status_code=status.HTTP_204_NO_CONTENT)

    _no_store(empty)

    return empty
