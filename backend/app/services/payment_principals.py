"""Who is asking, and what that proves.

Phase 7G.16. Until this module existed, every payment service
took an ``actor_user_id`` and authorized it by looking up an
active membership in an active organization. That is correct for
the browser dashboard and expresses nothing else, so the three
callers this phase adds had nowhere to stand:

- a merchant **server** presenting an API key, which has an
  organization and a scope set but no user;
- a **payer** on a hosted checkout page, who is anonymous and
  whose only authority is an unguessable checkout token;
- and, later, an operator or a sweeper.

The tempting shortcut was to pass the credential's
``created_by_user_id`` as the actor. That is a lie in the audit
trail: it records a person as having initiated a payment that
their server's key initiated, possibly months after they left the
organization. A payment platform's audit trail is the artifact
that settles disputes, so it may not contain a convenient
fiction.

So authorization becomes explicit about which kind of principal
is asking, and each kind proves a different thing:

====================  =================================  ==============
principal             what authentication established    audit actor
====================  =================================  ==============
MerchantUser          a session cookie identified a      merchant_user
                      user; membership and role are
                      re-queried here, every time
MerchantApiPrincipal  a presented key matched a stored    api_credential
                      digest; the organization and the
                      scope set come from that row
CheckoutSession       an unguessable token selected one   anonymous
                      checkout row, which supplies both
                      the tenant and the single order
====================  =================================  ==============

The organization is NOT a parameter the caller gets to choose for
the latter two. It is carried **inside** the principal, placed
there by authentication, and this module refuses when the
organization a caller asks about is not the one the principal
authenticated for. That is the property the phase brief requires:
tenant context comes from authenticated authorization and never
from a request-supplied organization identifier.

Narrowness of the checkout principal
------------------------------------

A checkout session authorizes two operations on **one** order and
nothing else. It is not a tenant-wide authority that happens to
be used on one order: ``authorize_principal`` requires the caller
to name the order, compares it, and denies a mismatch. So a
checkout token for order A cannot be made to act on order B even
by a caller that passes the wrong identifier.

What this module does not do
----------------------------

It does not authenticate. Each principal is constructed only by
the code that has just finished authenticating: the session
dependency, ``merchant_api_authentication``, or
``checkout_sessions.resolve_checkout_session``. It does not bind
the tenant row-level-security context either -- its callers do
that immediately afterwards, because binding is a database
operation inside their transaction and this module performs none
except the membership query it delegates.

It also never widens anything. An API credential cannot satisfy a
permission outside ``API_GRANTABLE_SCOPES``, so a key can never
authorize credential management however its scopes were recorded,
and a checkout session cannot satisfy anything but the two
operations named below.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from enum import Enum

from sqlalchemy.orm import Session

from app.credentials.api_key_policy import (
    API_GRANTABLE_SCOPES,
    MerchantApiPrincipal,
)
from app.models import payment_audit as audit_vocabulary
from app.services.organization_access import (
    get_accessible_organization,
)
from app.services.organization_rbac import permissions_for_role


__all__ = [
    "AuthorizedActor",
    "CheckoutSessionPrincipal",
    "MerchantUserPrincipal",
    "PrincipalDenied",
    "CHECKOUT_PERMISSIONS",
    "authorize_principal",
    "principal_organization",
]


# The only two things a payer holding a checkout token may cause.
# Written as a frozen set rather than derived from anything, so
# widening it is a visible edit to this line.
CHECKOUT_PERMISSIONS = frozenset({
    "payments.create",
    "payments.read",
})


class PrincipalDenied(Exception):
    """This principal may not perform this operation.

    One exception type, deliberately. Each calling service maps it
    onto whatever its own callers already expect -- an access
    denial that is reported identically to "no such object", so
    that neither answer confirms the other's existence.
    """


@dataclass(frozen=True, slots=True)
class MerchantUserPrincipal:
    """A human, identified by an authenticated browser session.

    Carries no organization: a user may belong to several, so the
    organization is a per-call parameter and membership in it is
    re-queried on every authorization.
    """

    user_id: uuid.UUID

    def __post_init__(self) -> None:
        if (
            not isinstance(self.user_id, uuid.UUID)
            or self.user_id.int == 0
        ):
            raise ValueError("Valid actor user UUID required")


@dataclass(frozen=True, slots=True)
class CheckoutSessionPrincipal:
    """A payer holding an unguessable checkout token.

    Anonymous, single-tenant and single-order. Constructed only by
    ``checkout_sessions.resolve_checkout_session`` after the token
    digest selected exactly one row.

    ``checkout_session_id`` is carried for the audit metadata, not
    for authorization: the authority is the token that was already
    verified, and this object is the result of that check rather
    than a restatement of it.
    """

    organization_id: uuid.UUID
    checkout_session_id: uuid.UUID
    order_id: uuid.UUID

    def __post_init__(self) -> None:
        for label, value in (
            ("organization", self.organization_id),
            ("checkout session", self.checkout_session_id),
            ("order", self.order_id),
        ):
            if (
                not isinstance(value, uuid.UUID)
                or value.int == 0
            ):
                raise ValueError(f"Valid {label} UUID required")


@dataclass(frozen=True, slots=True)
class AuthorizedActor:
    """The outcome of a successful authorization.

    ``actor_type`` and ``actor_id`` are exactly what the payment
    audit trail records, so a service does not have to know how to
    describe a principal it did not authenticate.

    ``actor_id`` is ``None`` for a payer, because there is no
    identity to record: the honest statement is that an anonymous
    holder of a valid checkout token acted. The checkout session
    goes in ``descriptor`` instead, which services place in audit
    metadata, never in a metric label.
    """

    actor_type: str
    actor_id: str | None
    descriptor: str
    organization_id: uuid.UUID

    def __post_init__(self) -> None:
        if self.actor_type not in audit_vocabulary.ACTOR_TYPES:
            raise ValueError("Unrecognized audit actor type")


def principal_organization(principal) -> uuid.UUID | None:
    """The organization a principal authenticated for, if fixed.

    ``None`` for a merchant user, whose organization is chosen per
    call from the set they are a member of. A caller that needs to
    default the organization -- the merchant API, where there is no
    organization in the URL at all -- uses this and refuses when it
    is ``None``.
    """

    if isinstance(
        principal,
        (MerchantApiPrincipal, CheckoutSessionPrincipal),
    ):
        return principal.organization_id

    if isinstance(principal, MerchantUserPrincipal):
        return None

    raise TypeError("Unrecognized principal")


def _authorize_user(
    db: Session,
    *,
    principal: MerchantUserPrincipal,
    organization_id: uuid.UUID,
    permission: str,
) -> AuthorizedActor:
    """Re-query membership and role. Unchanged from before.

    This is the existing check, moved rather than altered: an
    active membership in an active organization whose role carries
    the permission. It is re-queried on every call because a role
    can be revoked between two requests, and between a lock being
    requested and granted.
    """

    access = get_accessible_organization(
        db,
        principal.user_id,
        organization_id,
    )

    if access is None:
        raise PrincipalDenied("Not permitted")

    role = access[1]

    if isinstance(role, Enum):
        role = role.value

    if (
        not isinstance(role, str)
        or permission not in permissions_for_role(role)
    ):
        raise PrincipalDenied("Not permitted")

    return AuthorizedActor(
        actor_type=audit_vocabulary.ACTOR_MERCHANT_USER,
        actor_id=str(principal.user_id),
        descriptor=role,
        organization_id=organization_id,
    )


def _authorize_api_credential(
    *,
    principal: MerchantApiPrincipal,
    organization_id: uuid.UUID,
    permission: str,
) -> AuthorizedActor:
    """Compare the organization, then the scope.

    The organization check is first and is not a formality. The
    principal's organization came from the credential row; the
    ``organization_id`` argument came from whatever the calling
    service was told. If they disagree, something upstream is
    passing an organization a caller supplied, and the right
    answer is to refuse rather than to pick one.
    """

    if principal.organization_id != organization_id:
        raise PrincipalDenied("Not permitted")

    # A key may never hold a permission outside the grantable
    # vocabulary, whatever its stored scope rows say. The scope
    # table has a CHECK constraint to the same effect; this is the
    # application-side half of that pair, so a credential issued
    # before a vocabulary change still cannot exceed it.
    if permission not in API_GRANTABLE_SCOPES:
        raise PrincipalDenied("Not permitted")

    if permission not in principal.granted_scopes:
        raise PrincipalDenied("Not permitted")

    return AuthorizedActor(
        actor_type=audit_vocabulary.ACTOR_API_CREDENTIAL,
        actor_id=principal.key_identifier,
        descriptor=principal.key_identifier,
        organization_id=organization_id,
    )


def _authorize_checkout_session(
    *,
    principal: CheckoutSessionPrincipal,
    organization_id: uuid.UUID,
    permission: str,
    order_id: uuid.UUID | None,
) -> AuthorizedActor:
    """Compare the organization, the order, then the operation."""

    if principal.organization_id != organization_id:
        raise PrincipalDenied("Not permitted")

    if permission not in CHECKOUT_PERMISSIONS:
        raise PrincipalDenied("Not permitted")

    # A checkout principal is authority over one order. A caller
    # that did not name an order cannot be authorized by one,
    # because there would be nothing to compare and the principal
    # would silently become tenant-wide.
    if order_id is None or principal.order_id != order_id:
        raise PrincipalDenied("Not permitted")

    return AuthorizedActor(
        actor_type=audit_vocabulary.ACTOR_ANONYMOUS,
        actor_id=None,
        descriptor=f"checkout:{principal.checkout_session_id}",
        organization_id=organization_id,
    )


def authorize_principal(
    db: Session,
    *,
    principal,
    organization_id: uuid.UUID,
    permission: str,
    order_id: uuid.UUID | None = None,
) -> AuthorizedActor:
    """Decide whether this principal may do this, here.

    Raises ``PrincipalDenied`` for every refusal, with one message,
    so a caller cannot distinguish "wrong tenant" from "missing
    scope" from "no such membership".

    ``order_id`` is required when the principal is a checkout
    session and ignored otherwise. It is not defaulted away: see
    ``_authorize_checkout_session``.
    """

    if (
        not isinstance(organization_id, uuid.UUID)
        or organization_id.int == 0
    ):
        raise ValueError("Valid organization UUID required")

    if type(permission) is not str or not permission:
        raise ValueError("A permission must be named")

    if isinstance(principal, MerchantUserPrincipal):
        return _authorize_user(
            db,
            principal=principal,
            organization_id=organization_id,
            permission=permission,
        )

    if isinstance(principal, MerchantApiPrincipal):
        return _authorize_api_credential(
            principal=principal,
            organization_id=organization_id,
            permission=permission,
        )

    if isinstance(principal, CheckoutSessionPrincipal):
        return _authorize_checkout_session(
            principal=principal,
            organization_id=organization_id,
            permission=permission,
            order_id=order_id,
        )

    # Not PrincipalDenied: an unrecognized principal is a
    # programming error and must not be reported as a routine
    # authorization failure that a caller might retry.
    raise TypeError("Unrecognized principal")
