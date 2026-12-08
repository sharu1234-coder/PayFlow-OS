"""Resolving which tenant an actor may act for.

This module is one of the two places a tenant context is bound
for row-level security, and it is bound only after a query has
required an active membership in an active organization. See
app/core/tenant_context.py for why the context must come from the
authorization result and never from the requested identifier.
"""

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.tenant_context import bind_tenant
from app.models import (
    MerchantProfile,
    Organization,
    OrganizationMembership,
)


def list_accessible_organizations(
    db: Session,
    user_id: uuid.UUID,
):
    statement = (
        select(
            Organization,
            OrganizationMembership.role,
        )
        .join(
            OrganizationMembership,
            OrganizationMembership.organization_id
            == Organization.id,
        )
        .where(
            OrganizationMembership.user_id == user_id,
            OrganizationMembership.status == "active",
            Organization.status == "active",
        )
        .order_by(Organization.name, Organization.id)
    )

    return db.execute(statement).all()


def get_accessible_organization(
    db: Session,
    user_id: uuid.UUID,
    organization_id: uuid.UUID,
):
    # Authorization is enforced inside the database query.
    # Never fetch an organization by ID alone and assume
    # that knowing its identifier grants access.
    statement = (
        select(
            Organization,
            OrganizationMembership.role,
            MerchantProfile,
        )
        .join(
            OrganizationMembership,
            OrganizationMembership.organization_id
            == Organization.id,
        )
        .join(
            MerchantProfile,
            MerchantProfile.organization_id
            == Organization.id,
        )
        .where(
            Organization.id == organization_id,
            OrganizationMembership.user_id == user_id,
            OrganizationMembership.status == "active",
            Organization.status == "active",
        )
    )

    access = db.execute(statement).one_or_none()

    if access is None:
        # No context is bound, so every row-level security policy
        # sees an absent tenant and refuses. Failing closed is the
        # whole point: a caller that was not authorized does not
        # get a usable connection, not merely an empty result.
        return None

    # Bound from the authorization result, not from the requested
    # identifier. A read whose own WHERE clause is wrong or
    # missing still cannot leave this tenant.
    bind_tenant(db, access[0].id)

    return access
