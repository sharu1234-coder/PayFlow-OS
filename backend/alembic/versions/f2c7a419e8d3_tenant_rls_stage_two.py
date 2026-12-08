"""Row-level security for the payment tables themselves.

Revision ID: f2c7a419e8d3
Revises: e5b31d7a90c4

Phase 7G.13. Stage two of the rollout migration `e5b31d7a90c4`
began, and the completion of Phase 7G.7 gap **G10** for the
payment domain.

This migration creates no table, no column, no constraint, no
index, no function and no role, and grants no privilege. It
enables row-level security and creates one policy per table,
using the same expression stage one uses.

What stage one deferred, and why it is safe now
-----------------------------------------------

Stage one covered the audit trail and the two idempotency
tables, and deferred these three:

    payment_orders
    payment_attempts
    payment_attempt_transitions

The Phase 7G.12 report gave the reason as three paths that reach
them with ``organization_id`` as a trusted argument and no
authorization step. Re-measured for this phase by parsing every
module under ``app/`` rather than reading, that was **wrong in
two of the three cases**:

    payment_transitions            already binds a context, since
                                   Phase 7G.12.
    sandbox_orchestrator           emits no statement against any
                                   of these tables at all. It
                                   calls providers and delegates
                                   to the authorized services.
    webhook_payment_linkage        correct. It queries
                                   ``payment_attempts`` and
                                   ``payment_orders`` with no
                                   authorization step.

So one path needed resolving, not three. It is resolved by
refusal rather than by binding:
``inspect_local_payment_reference`` now calls
``tenant_context.require_tenant`` and raises
``MissingTenantContext`` if no context is bound.

That choice is deliberate. The function is a lookup whose answer
is "found" or "not found", its only caller is the dormant
quarantine worker, and under a policy a missing context would
make it answer "not found" for every tenant -- silently, inside
the payment state machine. Refusing costs nothing while the path
is dormant and forces whoever activates it to establish a
context on purpose. Binding from its argument instead would have
made it a fourth binder and would have let a caller nominate its
own tenant, which is the property this design exists to prevent.

Cross-tenant references were already impossible
-----------------------------------------------

Worth recording because it is easy to assume row-level security
is what prevents it, and it is not. Row-level security does
**not** constrain a foreign-key check: PostgreSQL performs those
internally without applying policies. An attempt could therefore
reference another tenant's order as far as RLS is concerned.

The schema already prevents it, through tenant-qualified
composite foreign keys that predate this phase. Read from the
live catalog rather than from the models, they are:

    payment_attempts
        (organization_id, order_id, amount_minor_units, currency)
        -> payment_orders

    payment_attempt_transitions
        (organization_id, attempt_id)
        -> payment_attempts

Because the tenant is part of both sides of the reference, a row
can only point at a parent in its own tenant. The first one is
stronger than tenant-qualification alone: the amount and currency
are part of the key, so an attempt cannot even disagree with its
order about how much money is involved.

The policies added here are a second gate over reads and writes;
the composite keys are what make the graph itself single-tenant.
Both are checked as preconditions below, because a policy over a
graph that could span tenants would give false assurance.

The policy
----------

Identical to stage one's, and a test compares the two
expressions:

    organization_id = NULLIF(
        current_setting('payflow.tenant_id', true), ''
    )::uuid

One expression for both ``USING`` and ``WITH CHECK``, so a row
that cannot be read cannot be written. No ``TO`` clause, so it
applies to PUBLIC and an identity added later is confined rather
than silently unrestricted.

What this migration deliberately does NOT do
--------------------------------------------

- No ``FORCE ROW LEVEL SECURITY``. ``payflow_migrator`` owns
  these tables and stays exempt, because migrations, retention
  pruning and incident inspection are cross-tenant by nature.
  Forcing it would break operator tooling without improving
  isolation for any application role, since no application role
  owns a table.
- No grant and no revoke. In particular the runtime role keeps
  ``UPDATE (provider_payment_id, status)`` on
  ``payment_attempts``, which is gap **G16** and is not this
  migration's business. What changes is that the privilege is now
  confined to the bound tenant, so a cross-tenant reference
  assignment is refused even though the privilege remains.
- Nothing on any table outside the three named here.

Downgrade
---------

Drops each policy and disables row-level security on these three
tables only, leaving stage one's three untouched.
"""

from alembic import op


revision = "f2c7a419e8d3"
down_revision = "e5b31d7a90c4"
branch_labels = None
depends_on = None


SCHEMA = "payflow"

POLICY = "tenant_scope"

# Restated rather than imported from the stage-one migration.
# Migrations must not depend on each other at import time, and a
# test asserts these three values are identical across both.
TENANT_SETTING = "payflow.tenant_id"

TENANT_PREDICATE = (
    "organization_id = "
    f"NULLIF(current_setting('{TENANT_SETTING}', true), '')::uuid"
)

# Exactly the tables e5b31d7a90c4 listed as DEFERRED_TABLES.
RLS_TABLES = (
    "payment_orders",
    "payment_attempts",
    "payment_attempt_transitions",
)

# Stage one's protected set, restated so this migration can
# refuse to run before it.
STAGE_ONE_TABLES = (
    "payment_audit_events",
    "payment_idempotency_records",
    "payment_attempt_idempotency_records",
)

APPLICATION_ROLES = (
    "payflow_runtime",
    "payflow_webhook_verifier",
    "payflow_webhook_ingestor",
)

OWNER_ROLE = "payflow_migrator"

# The tenant-qualified composite foreign keys that make the
# payment graph single-tenant regardless of any policy. Checked
# as a precondition, because a policy added over a graph that
# could span tenants would give false assurance.
REQUIRED_COMPOSITE_KEYS = (
    (
        "payment_attempts",
        "fk_payment_attempts_tenant_order_amount",
        (
            "organization_id",
            "order_id",
            "amount_minor_units",
            "currency",
        ),
    ),
    (
        "payment_attempt_transitions",
        "fk_payment_attempt_transitions_attempt",
        ("organization_id", "attempt_id"),
    ),
)


class TenantPolicyPreconditionFailed(RuntimeError):
    """A premise of the policies does not hold."""


def check_preconditions(bind) -> None:
    """Refuse unless each premise still holds."""

    from sqlalchemy import text

    # 1. A NOT NULL tenant column on every table covered here.
    #    A nullable one would let a tenant-less row become
    #    invisible to every role at once, which looks like data
    #    loss.
    for table in RLS_TABLES:
        nullable = bind.execute(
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

        if nullable is None:
            raise TenantPolicyPreconditionFailed(
                f"{SCHEMA}.{table} has no organization_id "
                "column, so a tenant policy cannot be written "
                "for it."
            )

        if nullable != "NO":
            raise TenantPolicyPreconditionFailed(
                f"{SCHEMA}.{table}.organization_id is nullable. "
                "A row with no tenant would be invisible to "
                "every role once a policy is enabled, which is "
                "indistinguishable from data loss. Refusing."
            )

    # 2. Stage one must already be in place. Enabling stage two
    #    first would mean the payment tables were protected while
    #    the idempotency records they depend on were not, which is
    #    the more dangerous half unprotected.
    missing = []

    for table in STAGE_ONE_TABLES:
        enabled = bind.execute(
            text(
                """
                SELECT c.relrowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = :schema AND c.relname = :table
                """
            ),
            {"schema": SCHEMA, "table": table},
        ).scalar_one_or_none()

        if enabled is not True:
            missing.append(table)

    if missing:
        raise TenantPolicyPreconditionFailed(
            "Stage one of the row-level security rollout is not "
            f"in place: {sorted(missing)} have no policy. "
            "Refusing to protect the payment tables while the "
            "idempotency records they depend on are unprotected."
        )

    # 3. No application role may bypass policies.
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

    # 4. No application role may own a protected table, because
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

    if len(owners) != len(RLS_TABLES):
        found = {name for name, _ in owners}

        raise TenantPolicyPreconditionFailed(
            "These tables do not exist: "
            f"{sorted(set(RLS_TABLES) - found)}."
        )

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

    # 5. The tenant-qualified composite foreign keys must exist.
    #    Row-level security does not constrain a foreign-key
    #    check, so these are what keep the payment graph inside
    #    one tenant. A policy over a graph that could span
    #    tenants would give false assurance.
    for table, constraint, columns in REQUIRED_COMPOSITE_KEYS:
        found = bind.execute(
            text(
                """
                SELECT array_agg(
                           a.attname ORDER BY k.ordinality
                       )
                FROM pg_constraint c
                JOIN pg_class t ON t.oid = c.conrelid
                JOIN pg_namespace n ON n.oid = t.relnamespace
                JOIN LATERAL unnest(c.conkey)
                     WITH ORDINALITY AS k(attnum, ordinality)
                     ON TRUE
                JOIN pg_attribute a
                     ON a.attrelid = t.oid
                    AND a.attnum = k.attnum
                WHERE n.nspname = :schema
                  AND t.relname = :table
                  AND c.conname = :constraint
                  AND c.contype = 'f'
                """
            ),
            {
                "schema": SCHEMA,
                "table": table,
                "constraint": constraint,
            },
        ).scalar_one_or_none()

        if found is None or tuple(found) != columns:
            raise TenantPolicyPreconditionFailed(
                f"{SCHEMA}.{table} does not carry the "
                f"tenant-qualified foreign key {constraint} over "
                f"{list(columns)}; found {found}. Row-level "
                "security does not constrain foreign-key checks, "
                "so without this a row could reference a parent "
                "in another tenant. Refusing."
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
