"""The database-side tenant context for row-level security.

Phase 7G.12 Workstream B. Addresses Phase 7G.7 gap **G10**:
tenant isolation was enforced only by the application, so every
tenant-scoped query depended on a ``WHERE organization_id = ...``
clause being present and correct. One missing predicate was one
cross-tenant disclosure.

Row-level security adds a second, independent gate. It does not
replace the first: a policy cannot tell whether the caller was
authorized, only which tenant the connection says it is acting
for. So the application still authorizes, and still filters, and
the database refuses anything outside the tenant the connection
declared.

Where the context comes from, and why that matters
--------------------------------------------------

The context is **never** set from a caller-supplied identifier.
It is set in exactly three places, each of which has just
established the tenant from server-side state:

- ``organization_access.get_accessible_organization``, after a
  query that required an active membership in an active
  organization.
- ``organization_rbac.require_organization_permission``, after
  the same requirement plus a permission check.
- the provider webhook ingest path, after an unguessable endpoint
  token selected one endpoint row, which supplies the tenant.

That is the property that makes the second gate worth having. If
the context were bound from the ``organization_id`` a request
asked for, a policy comparing a row's tenant against it would be
comparing the request to itself, and would stop nothing. Bound
from the authorization result instead, a read whose ``WHERE``
clause is wrong, or missing, still returns only rows belonging to
the tenant the caller was actually authorized for.

Nothing here binds a context on a write path. A write that
reaches the database without one is refused, which surfaces the
gap instead of papering over it.

Why ``set_config`` and not ``SET LOCAL``
----------------------------------------

``SET LOCAL`` takes no bind parameters, so using it would mean
formatting a value into SQL text. ``set_config(name, value,
true)`` has identical transaction-local semantics and takes the
value as a parameter. The identifier is validated as a UUID here
as well, so neither path depends on the other being correct.

Connection-pool safety
----------------------

Transaction-local means PostgreSQL discards the setting at
``COMMIT`` or ``ROLLBACK``. SQLAlchemy ends a transaction before
returning a connection to the pool -- ``Session.close()`` rolls
back -- so a pooled connection cannot carry one request's tenant
into the next request's. That is load-bearing, so it is measured
rather than assumed: see
``tests/test_tenant_isolation_postgres.py``.

Absent or invalid context
-------------------------

``current_setting(name, true)`` returns NULL when the setting was
never set, so the policy predicate is NULL, so no row matches and
no row may be written: missing context fails closed. An empty
string is mapped to NULL by ``NULLIF`` and behaves the same way.
A value that is not a UUID fails the cast and raises, which fails
closed loudly. All three are measured.
"""

from __future__ import annotations

import uuid

from sqlalchemy import text
from sqlalchemy.orm import Session


__all__ = [
    "TENANT_SETTING",
    "TENANT_PREDICATE",
    "MissingTenantContext",
    "bind_tenant",
    "clear_tenant",
    "current_tenant",
    "require_tenant",
]


# A customized option, so no PostgreSQL extension or
# configuration entry is needed and no privilege is required to
# set it. The prefix keeps it out of the way of anything built in.
TENANT_SETTING = "payflow.tenant_id"

# The exact predicate every policy uses, kept here so the
# migration, the policies and the tests cannot disagree about it.
#
# NULLIF maps the empty string to NULL, so a cleared context
# behaves like an absent one rather than failing the UUID cast.
TENANT_PREDICATE = (
    "organization_id = "
    f"NULLIF(current_setting('{TENANT_SETTING}', true), '')::uuid"
)

_SET = text(
    f"SELECT set_config('{TENANT_SETTING}', :value, true)"
)

_GET = text(
    f"SELECT NULLIF(current_setting('{TENANT_SETTING}', true), '')"
)


class TenantContextError(ValueError):
    """The value offered as a tenant identifier is not one."""


class MissingTenantContext(RuntimeError):
    """A tenant-scoped read ran with no tenant declared.

    Raised by ``require_tenant``, which exists because of the one
    failure mode row-level security introduces: on a **read**, a
    missing context does not raise, it returns no rows. For a
    query that is only looking for rows that may or may not
    exist, "no rows" is a plausible answer, so a forgotten
    binding would be a silently wrong answer rather than a
    visible failure.

    That is not hypothetical. The payment idempotency records are
    under a policy, and their reader decides whether a request is
    a replay by whether a record comes back. A reader with no
    context would see none, conclude "not a replay", and create a
    second payment order for a retried request.

    So a read path whose correctness depends on finding a row
    calls this first and fails loudly instead.
    """


def _canonical(organization_id: object) -> str:
    """The identifier as canonical UUID text, or refuse.

    Validated here as well as by the policy's cast, so a defect
    is a readable Python error rather than a database error that
    aborts the caller's transaction.
    """

    if isinstance(organization_id, uuid.UUID):
        return str(organization_id)

    if isinstance(organization_id, str):
        try:
            return str(uuid.UUID(organization_id))
        except (ValueError, AttributeError, TypeError):
            raise TenantContextError(
                "A tenant context requires a UUID"
            ) from None

    raise TenantContextError(
        "A tenant context requires a UUID"
    )


def bind_tenant(db: Session, organization_id) -> str:
    """Declare, for this transaction, which tenant is in scope.

    Called only by code that has just established the tenant from
    server-side state. Returns the canonical identifier so a
    caller can assert on it.
    """

    value = _canonical(organization_id)

    db.execute(_SET, {"value": value})

    return value


def clear_tenant(db: Session) -> None:
    """Drop the context without ending the transaction.

    For the uncommon case of one transaction touching two tenants
    in turn: clearing between them means a missing ``bind_tenant``
    fails closed rather than silently reusing the previous
    tenant's context.
    """

    db.execute(_SET, {"value": ""})


def current_tenant(db: Session) -> str | None:
    """What the connection currently says it is acting for.

    The query already maps the empty string to NULL, so a real
    session cannot return one. It is normalized here as well so
    that any caller -- including a test double standing in for a
    session -- cannot present an empty string as a bound tenant.
    """

    value = db.execute(_GET).scalar_one()

    if value is None or not str(value).strip():
        return None

    return value


def require_tenant(db: Session) -> str:
    """The declared tenant, or refuse to continue.

    For a read whose correctness depends on finding a row. See
    ``MissingTenantContext`` for why an empty result is the
    dangerous case rather than the safe one.
    """

    value = current_tenant(db)

    if value is None:
        raise MissingTenantContext(
            "No tenant context is bound, so a tenant-scoped read "
            "would return no rows rather than the rows it is "
            "looking for. Refusing to continue."
        )

    return value
