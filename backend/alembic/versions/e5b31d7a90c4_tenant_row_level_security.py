"""Row-level security for the payment-domain tenant tables.

Revision ID: e5b31d7a90c4
Revises: d9e2a73c48f1

Phase 7G.12 Workstream B, stage one. Addresses Phase 7G.7 gap
**G10**: tenant isolation was enforced only by the application,
so every tenant-scoped query depended on a
``WHERE organization_id = ...`` clause being present and correct.
One missing predicate was one cross-tenant disclosure.

This migration creates no table, no column, no constraint, no
index, no function and no role, and grants no privilege. It
enables row-level security and creates one policy per table.

What a policy can and cannot do
-------------------------------

A policy cannot tell whether the caller was authorized. It can
only compare a row's tenant against the tenant the connection
declared. So this is a **second** gate, not a replacement: the
application still authorizes and still filters, and the database
refuses anything outside the declared tenant.

The gate is worth having because of where the declaration comes
from. ``app/core/tenant_context.py`` binds it in exactly three
places, each immediately after server-side state established the
tenant: the two membership-checking resolvers, and the webhook
ingest path after an unguessable endpoint token selected one
endpoint row. It is never bound from an identifier a request
supplied. A read whose own ``WHERE`` clause is wrong, or absent,
therefore still returns only rows belonging to the tenant the
caller was actually authorized for.

The policy predicate
--------------------

    organization_id = NULLIF(
        current_setting('payflow.tenant_id', true), ''
    )::uuid

One expression, used for both ``USING`` and ``WITH CHECK``, so a
row that cannot be read also cannot be written. Measured
behaviour for each context state, in a rolled-back transaction
before this migration existed and again in
``tests/test_tenant_isolation_postgres.py`` afterwards:

    absent      ``current_setting(.., true)`` is NULL, the
                predicate is NULL, no row matches and no row may
                be inserted. Fails closed.
    empty       ``NULLIF`` maps it to NULL. Identical.
    wrong       A valid UUID for another tenant matches nothing,
                including under an explicit cross-tenant
                ``WHERE``.
    malformed   The cast raises 22P02. Fails closed loudly.

``current_setting(name, true)`` is used rather than the
one-argument form because the one-argument form raises 42704 when
the setting was never set, which would make the first request on
a fresh connection fail differently from later ones.

Which tables, and why only these
--------------------------------

Stage one covers the tables whose every access path provably
binds a context first:

    payment_audit_events
    payment_idempotency_records
    payment_attempt_idempotency_records

Deliberately **not** covered, each for a stated reason rather
than by omission:

``organizations``, ``organization_memberships``,
``merchant_profiles``
    These are the inputs to tenant resolution. A policy on them
    would be circular: the context cannot be bound until they
    have been read, and they could not be read until the context
    was bound.

``users``, ``user_sessions``, ``auth_tokens``,
``login_throttle_attempts``
    No tenant column at all. Authentication happens before any
    tenant exists, and a login attempt belongs to no tenant.

``audit_events``
    ``organization_id`` is nullable there, so identity events
    legitimately have no tenant and a policy would hide them from
    everyone. It is also already unreadable by the runtime role,
    which is a stronger boundary than a policy.

``provider_webhook_endpoints``, ``provider_webhook_credentials``,
``provider_event_inbox``, ``webhook_quarantine_audit``
    These are read by the verifier and ingest identities in order
    to *determine* the tenant from an endpoint token. Circular in
    the same way as the resolution inputs.

``merchant_api_credentials``
    Read to authenticate an API key, which is what determines the
    tenant. Circular for the same reason.

``organization_invitations``
    An invitation is accepted by a user who is not yet a member,
    so at that moment no tenant context can legitimately exist.

``payment_orders``, ``payment_attempts``,
``payment_attempt_transitions``
    Stage two, and the reason is recorded in the phase report
    rather than hidden here. Their merchant paths bind a context
    correctly, but three further paths reach them with an
    ``organization_id`` taken as a trusted argument and no
    authorization step: the system and provider triggers in
    ``payment_transitions``, ``webhook_payment_linkage``'s local
    reference inspection, and the sandbox orchestrator. Each
    would need a binding of its own. For those paths a policy is
    a consistency gate -- every row one transaction touches
    belongs to one declared tenant -- rather than an
    authorization gate, which is worth having and is a different,
    larger change. Enabling it before every such path is wired
    would make a missed path fail closed, and failing closed on a
    payment write is an outage.

Table ownership and BYPASSRLS
-----------------------------

``payflow_migrator`` owns these tables, and PostgreSQL exempts a
table's owner from its policies unless ``FORCE ROW LEVEL
SECURITY`` is set. That exemption is **intended and kept**: the
migrator is the operator identity, and migrations, retention
pruning and incident inspection are cross-tenant by nature. It is
asserted by a test so that it is a documented property rather
than a surprise.

``FORCE`` is deliberately not set. Setting it would break the
operator's own tooling, and it would not improve isolation for
any application role, because no application role owns a table.

No application role holds ``BYPASSRLS``; the privilege gate
asserts that, and the migration below refuses to run if any of
them does.

Downgrade
---------

Drops each policy and disables row-level security, returning the
tables to exactly the state before. It grants and revokes
nothing, so no privilege is affected in either direction.
"""

from alembic import op


revision = "e5b31d7a90c4"
down_revision = "d9e2a73c48f1"
branch_labels = None
depends_on = None


SCHEMA = "payflow"

POLICY = "tenant_scope"

# Kept in step with app/core/tenant_context.py, and compared
# against it by a test in both directions.
TENANT_SETTING = "payflow.tenant_id"

TENANT_PREDICATE = (
    "organization_id = "
    f"NULLIF(current_setting('{TENANT_SETTING}', true), '')::uuid"
)

# Stage one. Every access path to each of these binds a tenant
# context first.
RLS_TABLES = (
    "payment_audit_events",
    "payment_idempotency_records",
    "payment_attempt_idempotency_records",
)

# Named so each exclusion is a decision with a reason in the
# docstring above, rather than an oversight.
DEFERRED_TABLES = (
    "payment_orders",
    "payment_attempts",
    "payment_attempt_transitions",
)

EXCLUDED_TABLES = (
    "audit_events",
    "auth_tokens",
    "login_throttle_attempts",
    "merchant_api_credentials",
    "merchant_api_credential_scopes",
    "merchant_profiles",
    "organization_invitations",
    "organization_memberships",
    "organizations",
    "provider_event_inbox",
    "provider_webhook_credentials",
    "provider_webhook_endpoints",
    "user_sessions",
    "users",
    "webhook_quarantine_audit",
)

# The application identities. None of them may hold BYPASSRLS,
# which would make every policy below decorative.
APPLICATION_ROLES = (
    "payflow_runtime",
    "payflow_webhook_verifier",
    "payflow_webhook_ingestor",
)

# The owner, exempt by ownership. Stated so the exemption is part
# of the reviewed design rather than an accident of who ran the
# migration.
OWNER_ROLE = "payflow_migrator"


class TenantPolicyPreconditionFailed(RuntimeError):
    """A premise of the policies does not hold."""


def check_preconditions(bind) -> None:
    """Refuse unless each premise still holds."""

    from sqlalchemy import text

    # 1. Every table this migration protects must have a NOT NULL
    #    tenant column. A nullable one would let a row with no
    #    tenant become invisible to every role at once, which
    #    looks like data loss.
    for table in RLS_TABLES:
        row = bind.execute(
            text(
                """
                SELECT is_nullable
                FROM information_schema.columns
                WHERE table_schema = :schema
                  AND table_name = :table
                  AND column_name = 'organization_id'
                """
            ),
            {"schema": SCHEMA, "table": table},
        ).scalar_one_or_none()

        if row is None:
            raise TenantPolicyPreconditionFailed(
                f"{SCHEMA}.{table} has no organization_id "
                "column, so a tenant policy cannot be written "
                "for it."
            )

        if row != "NO":
            raise TenantPolicyPreconditionFailed(
                f"{SCHEMA}.{table}.organization_id is nullable. "
                "A row with no tenant would be invisible to "
                "every role once a policy is enabled, which is "
                "indistinguishable from data loss. Refusing."
            )

    # 2. No application role may bypass policies.
    bypassing = bind.execute(
        text(
            """
            SELECT rolname
            FROM pg_roles
            WHERE rolname = ANY(:roles) AND rolbypassrls
            ORDER BY rolname
            """
        ),
        {"roles": list(APPLICATION_ROLES)},
    ).scalars().all()

    if bypassing:
        raise TenantPolicyPreconditionFailed(
            f"These roles hold BYPASSRLS: {sorted(bypassing)}. "
            "Every policy this migration creates would be "
            "decorative for them. Refusing."
        )

    # 3. No application role may own a protected table, because
    #    an owner is exempt unless FORCE is set, and FORCE is
    #    deliberately not set.
    owners = bind.execute(
        text(
            """
            SELECT c.relname, pg_get_userbyid(c.relowner)
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = :schema
              AND c.relname = ANY(:tables)
            ORDER BY c.relname
            """
        ),
        {"schema": SCHEMA, "tables": list(RLS_TABLES)},
    ).all()

    wrong = [
        (name, owner)
        for name, owner in owners
        if owner != OWNER_ROLE
    ]

    if wrong:
        raise TenantPolicyPreconditionFailed(
            f"These tables are not owned by {OWNER_ROLE}: "
            f"{wrong}. A table's owner is exempt from its own "
            "policies, so an application role owning one would "
            "defeat the policy entirely. Refusing."
        )

    if len(owners) != len(RLS_TABLES):
        found = {name for name, _ in owners}

        raise TenantPolicyPreconditionFailed(
            "These tables do not exist: "
            f"{sorted(set(RLS_TABLES) - found)}."
        )


def policy_statements() -> tuple[str, ...]:
    """The exact SQL this migration applies, in order.

    Returned as data so an offline test can assert the whole list
    without a database.
    """

    statements = []

    for table in RLS_TABLES:
        statements.append(
            f"ALTER TABLE {SCHEMA}.{table} "
            "ENABLE ROW LEVEL SECURITY"
        )

        # No TO clause, so the policy applies to PUBLIC: every
        # role that is not the table's owner, including a role
        # added later. A role list here would mean a new identity
        # silently got unrestricted access.
        statements.append(
            f"CREATE POLICY {POLICY} ON {SCHEMA}.{table} "
            f"FOR ALL USING ({TENANT_PREDICATE}) "
            f"WITH CHECK ({TENANT_PREDICATE})"
        )

    return tuple(statements)


def drop_statements() -> tuple[str, ...]:
    """The exact SQL the downgrade applies, in order."""

    statements = []

    for table in RLS_TABLES:
        statements.append(
            f"DROP POLICY IF EXISTS {POLICY} "
            f"ON {SCHEMA}.{table}"
        )
        statements.append(
            f"ALTER TABLE {SCHEMA}.{table} "
            "DISABLE ROW LEVEL SECURITY"
        )

    return tuple(statements)


def upgrade() -> None:
    check_preconditions(op.get_bind())

    for statement in policy_statements():
        op.execute(statement)


def downgrade() -> None:
    for statement in drop_statements():
        op.execute(statement)
