import uuid
from types import MappingProxyType

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.tenant_context import bind_tenant
from app.models import (
    Organization,
    OrganizationMembership,
)


ALL_PERMISSIONS = frozenset({
    "organizations.read",
    "organizations.manage",
    "members.read",
    "members.manage",
    "credentials.manage",
    "payments.read",
    "payments.create",
    "refunds.request",
    "reports.read",
    "billing.manage",
})


ROLE_PERMISSIONS = MappingProxyType({
    "owner": ALL_PERMISSIONS,

    "admin": ALL_PERMISSIONS - {
        "billing.manage",
    },

    "developer": frozenset({
        "organizations.read",
        "credentials.manage",
        "payments.read",
        "reports.read",
    }),

    "finance": frozenset({
        "organizations.read",
        "payments.read",
        "refunds.request",
        "reports.read",
        "billing.manage",
    }),

    "viewer": frozenset({
        "organizations.read",
        "payments.read",
        "reports.read",
    }),
})


class OrganizationUnavailable(Exception):
    pass


class PermissionDenied(Exception):
    pass


def permissions_for_role(role: str) -> frozenset[str]:
    # Unrecognized roles never gain permissions.
    return ROLE_PERMISSIONS.get(role, frozenset())


def require_organization_permission(
    db: Session,
    user_id: uuid.UUID,
    organization_id: uuid.UUID,
    permission: str,
) -> str:
    if permission not in ALL_PERMISSIONS:
        raise ValueError(
            f"Unrecognized application permission: {permission}"
        )

    # The organization AND active membership must match
    # in the same database query.
    #
    # `Organization.id` is projected as well as filtered, so the
    # tenant context below is bound from the row the
    # authorization query returned rather than from the
    # identifier the caller asked for. The two are equal today
    # because the query filters on it; projecting it means they
    # stay equal even if the predicate is ever changed, which is
    # the property `app/core/tenant_context.py` depends on.
    resolved = db.execute(
        select(
            OrganizationMembership.role,
            Organization.id,
        )
        .join(
            Organization,
            Organization.id
            == OrganizationMembership.organization_id,
        )
        .where(
            Organization.id == organization_id,
            Organization.status == "active",
            OrganizationMembership.user_id == user_id,
            OrganizationMembership.status == "active",
        )
    ).one_or_none()

    if resolved is None:
        # Do not reveal whether the organization exists.
        raise OrganizationUnavailable()

    role, authorized_organization_id = resolved

    if permission not in permissions_for_role(role):
        # Membership exists but this action is not permitted, so
        # no tenant context is bound. Authentication is not
        # authorization, and neither is membership.
        raise PermissionDenied()

    # The second place a tenant context is bound, and again only
    # after server-side state established the tenant, from the
    # value that query returned. See app/core/tenant_context.py.
    bind_tenant(db, authorized_organization_id)

    return role
