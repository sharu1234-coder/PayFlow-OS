"""Hosted checkout sessions.

Revision ID: c5d9b02e8a14
Revises: b8f3d41c7a29

One new table and one widened CHECK constraint.

The table is the thing that lets a merchant hand a payer a URL
instead of handling money themselves, which is the whole
proposition of a hosted checkout.

The widened CHECK adds five event types to
``payment_audit_events``, because two things this phase makes
reachable were previously unrecordable:

- creating, completing and cancelling a checkout
  session, and
- issuing, rotating and revoking a merchant API credential.

The second is the more important omission. Phase 7G.7 recorded
``merchant_api_credentials.py`` as complete and dormant, and it is
complete -- except that **nothing audited it**. Issuing an API key
delegates a subset of a human's authority to a machine for up to a
year; revoking one withdraws it. A payment platform whose audit
trail cannot answer "who gave this key out, and when was it taken
away" is missing the record that matters most after a credential
compromise. So the vocabulary is widened here, in the same
migration that makes the credential routes reachable, and
``merchant_api_credentials.py`` now records all three operations.

Widening an ``IN`` list is safe in both directions in a way that
narrowing is not: every existing row still satisfies the new
constraint, and the downgrade below refuses rather than guesses if
any row uses one of the new values.

A checkout session says: *this unguessable token authorizes one
anonymous person to initiate payment on exactly one order, once,
before this moment.* Everything in the shape below exists to make
some part of that sentence impossible to violate.

What it deliberately does not store
-----------------------------------

**The amount and the currency.** They live on the order and
nowhere else. A session carrying its own copy would be a second
place for the price to live, and the first question after any
disputed charge would be which copy was authoritative. The
checkout page reads the amount from the order every time it
renders, so a merchant cannot change the price a payer agreed to
by editing the session, and cannot change it by editing the order
either -- ``payment_orders`` has no runtime ``UPDATE`` privilege
on ``amount_minor_units``.

**The token.** Only ``session_token_sha256``, the SHA-256 of the
whole token, the same shape ``merchant_api_credentials`` and
``provider_webhook_endpoints`` already use. A database dump
therefore cannot be replayed into a working checkout URL.

Why this table is NOT under row-level security
----------------------------------------------

Every tenant-scoped payment table added since Phase 7G.12 is
under the tenant policy. This one is not, and the exclusion is a
decision rather than an oversight:

    This is the table whose token *establishes* the tenant. The
    lookup necessarily runs before any tenant is known, so under a
    policy it would match no row and the hosted checkout could
    never work at all.

``provider_webhook_endpoints`` is excluded for exactly this reason
and was named in stage one's ``EXCLUDED_TABLES`` with the same
argument. Two properties make the exclusion safe:

1. The lookup is by ``session_token_sha256``, which is **globally
   unique** across every tenant. So there is no tenant predicate
   that could be wrong -- the digest selects one row or none, and
   the tenant is read *out of* that row rather than compared
   against something a caller supplied.

2. ``fk_checkout_sessions_tenant_order`` is tenant-qualified: it
   points at ``uq_payment_orders_tenant_id``, so a session's
   ``(organization_id, order_id)`` pair must already exist as a
   real order in that same tenant. A session naming another
   tenant's order is not merely rejected by application code, it
   is unstorable.

Everything the resolved session then touches -- the order, the
attempts, the transitions, the idempotency records -- *is* under
the policy, and the service binds the tenant context from the
resolved row before reading any of it.

The privilege narrowing
-----------------------

``payflow_runtime`` gets ``SELECT``, column ``INSERT`` on eleven
columns, and column ``UPDATE`` on exactly three:

    status, completed_at, attempt_id

So the merchant runtime can spend a session and record which
attempt came of it, and cannot:

- re-point a session at a different order (no ``order_id``),
- move it to another tenant (no ``organization_id``),
- rewrite its token (no ``session_token_sha256``),
- extend its life (no ``expires_at``), or
- backdate its creation (no ``created_at``).

Extending expiry is the interesting one. A session that could be
extended would make "before this moment" meaningless, and a
compromised application process could then keep a leaked checkout
URL alive indefinitely. Re-opening a closed window is therefore
not an application operation at all: the merchant creates a new
session, which is cheap, auditable and visibly a new object.

There is no ``DELETE`` and no ``TRUNCATE``. A session is evidence
about a payment attempt that may have moved money, so the
expired ones stay. Pruning, if it is ever wanted, is an operator
action under the migration role, which is the rule this schema
already applies to login-throttle attempts.

One open session per order
--------------------------

``uq_checkout_sessions_one_open_per_order`` is a partial unique
index over ``(organization_id, order_id) WHERE status = 'open'``.

This is not the control that prevents a double charge -- the
order lock, the attempt reservation and the idempotency key do
that, and they are what the concurrency tests exercise. It
prevents a *confusing* one: two live URLs for the same order,
handed to two people, one of whom is told the payment failed
because the other person's succeeded. Making that unrepresentable
is worth one index.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql


revision = "c5d9b02e8a14"
down_revision = "b8f3d41c7a29"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
TABLE = "checkout_sessions"

RUNTIME_ROLE = "payflow_runtime"
MIGRATOR_ROLE = "payflow_migrator"
OTHER_ROLES = (
    "payflow_webhook_verifier",
    "payflow_webhook_ingestor",
)

ORDERS_TABLE = "payment_orders"
ORGANIZATIONS_TABLE = "organizations"
USERS_TABLE = "users"
ATTEMPTS_TABLE = "payment_attempts"
AUDIT_TABLE = "payment_audit_events"
AUDIT_EVENT_CHECK = f"ck_{AUDIT_TABLE}_event_type"

# The seventeen types migration c8b4e27a91d6 established. Restated
# rather than imported, so this migration is a self-contained
# record of what it changed and the downgrade can restore the
# exact prior list.
LEGACY_EVENT_TYPES = (
    "payment_order.created",
    "payment_order.replayed",
    "payment_order.denied",
    "payment_order.reference_conflict",
    "payment_attempt.created",
    "payment_attempt.denied",
    "payment_attempt.conflict",
    "payment_attempt.cancelled",
    "payment_transition.applied",
    "payment_transition.duplicate",
    "payment_transition.denied",
    "payment_transition.conflict",
    "provider_webhook.accepted",
    "provider_webhook.duplicate",
    "provider_webhook.rejected",
    "provider_webhook.processed",
    "security.authorization_denied",
)

# What Phase 7G.16 makes recordable. See the module docstring for
# why the credential three are the consequential ones.
NEW_EVENT_TYPES = (
    "checkout_session.created",
    "checkout_session.completed",
    "checkout_session.cancelled",
    "credential.issued",
    "credential.rotated",
    "credential.revoked",
)

# Written out in full rather than concatenated, because the ORDER
# matters: PostgreSQL stores a CHECK as the text it was given, and
# `app/models/payment_audit.py` groups the new types with their
# neighbours and keeps `security.authorization_denied` last. A
# concatenation would put the new five after it, and the schema
# would then disagree with the model by whitespace-insignificant
# but text-significant ordering, which
# `tests/test_model_metadata.py` compares.
EVENT_TYPES = (
    "payment_order.created",
    "payment_order.replayed",
    "payment_order.denied",
    "payment_order.reference_conflict",
    "payment_attempt.created",
    "payment_attempt.denied",
    "payment_attempt.conflict",
    "payment_attempt.cancelled",
    "payment_transition.applied",
    "payment_transition.duplicate",
    "payment_transition.denied",
    "payment_transition.conflict",
    "provider_webhook.accepted",
    "provider_webhook.duplicate",
    "provider_webhook.rejected",
    "provider_webhook.processed",
    "checkout_session.created",
    "checkout_session.completed",
    "checkout_session.cancelled",
    "credential.issued",
    "credential.rotated",
    "credential.revoked",
    "security.authorization_denied",
)

# The exact column list the issuing INSERT emits. A test compiles
# the service's statement and asserts its columns equal this.
INSERT_COLUMNS = (
    "id",
    "organization_id",
    "order_id",
    "session_token_sha256",
    "status",
    "created_at",
    "expires_at",
    "created_via",
    "created_by_user_id",
    "created_by_key_identifier",
    "return_url",
)

# The only three columns the runtime may change. See the module
# docstring for why `expires_at` is not among them.
UPDATE_COLUMNS = (
    "status",
    "completed_at",
    "attempt_id",
)

STATUSES = ("open", "completed", "cancelled", "expired")

# This migration's contribution to the tenant
# row-level-security classification. Declared here
# rather than appended to stage one's list, because
# stage one did not know about this table and its
# constant should keep recording what it knew.
#
# `tests/test_tenant_context.py` unions every
# migration's classification and fails on a table
# listed nowhere, so the exclusion is a decision
# with a reason -- see the module docstring -- and
# not an omission.
EXCLUDED_TABLES = ("checkout_sessions",)

CREATION_PATHS = ("dashboard", "api")

# `pf_cs_` plus 43 base64url characters: 256 bits of CSPRNG
# output, the same budget as an API key's secret part.
TOKEN_DIGEST_PATTERN = "^[0-9a-f]{64}$"

# A return URL is merchant-supplied and therefore the one field
# here that an attacker controls. The CHECK is the outer bound;
# `checkout_policy.validate_return_url` is stricter still and is
# what the API actually applies. Both exist because a constraint
# cannot express "no private IP literal" readably, and
# application code cannot be relied on for a stored invariant.
RETURN_URL_PATTERN = "^https?://[A-Za-z0-9]"


def _columns(values) -> str:
    return ", ".join(values)


def _quoted(values) -> str:
    return ", ".join(f"'{value}'" for value in values)


def event_type_check_sql(values) -> str:
    """The audit event-type CHECK over a given vocabulary."""

    return (
        f"ALTER TABLE {SCHEMA}.{AUDIT_TABLE} "
        f"ADD CONSTRAINT {AUDIT_EVENT_CHECK} "
        f"CHECK (event_type IN ({_quoted(values)}))"
    )


def drop_event_type_check_sql() -> str:
    return (
        f"ALTER TABLE {SCHEMA}.{AUDIT_TABLE} "
        f"DROP CONSTRAINT {AUDIT_EVENT_CHECK}"
    )


def check_preconditions(bind) -> None:
    """Refuse to run against a database this migration assumes.

    Six checks. Each one is a thing that, if untrue, would make
    the table below quietly weaker than its docstring claims.
    """

    existing = bind.execute(
        sa.text(
            """
            SELECT 1
            FROM information_schema.tables
            WHERE table_schema = :schema
              AND table_name = :table
            """
        ),
        {"schema": SCHEMA, "table": TABLE},
    ).scalar_one_or_none()

    if existing is not None:
        raise RuntimeError(
            f"{SCHEMA}.{TABLE} already exists; refusing to "
            "redefine a table this migration did not create"
        )

    # 2. The tenant-qualified target for the composite foreign
    #    key. Without it the FK can only reference the order's
    #    primary key, and a session could then name an order in
    #    another tenant.
    target = bind.execute(
        sa.text(
            """
            SELECT 1
            FROM pg_constraint
            WHERE conname = 'uq_payment_orders_tenant_id'
              AND connamespace = CAST(:schema AS regnamespace)
            """
        ),
        {"schema": SCHEMA},
    ).scalar_one_or_none()

    if target is None:
        raise RuntimeError(
            "uq_payment_orders_tenant_id is absent, so a "
            "tenant-qualified order reference cannot be "
            "expressed; apply e4b3c1a8d205 first"
        )

    # 3. The same for attempts, which `attempt_id` references.
    attempt_target = bind.execute(
        sa.text(
            """
            SELECT 1
            FROM pg_constraint
            WHERE conname = 'uq_payment_attempts_tenant_id'
              AND connamespace = CAST(:schema AS regnamespace)
            """
        ),
        {"schema": SCHEMA},
    ).scalar_one_or_none()

    if attempt_target is None:
        raise RuntimeError(
            "uq_payment_attempts_tenant_id is absent, so a "
            "tenant-qualified attempt reference cannot be "
            "expressed"
        )

    # 4. The runtime role must exist, or the grants below would
    #    fail halfway through and leave the table ungranted.
    role = bind.execute(
        sa.text(
            "SELECT rolbypassrls FROM pg_roles "
            "WHERE rolname = :role"
        ),
        {"role": RUNTIME_ROLE},
    ).scalar_one_or_none()

    if role is None:
        raise RuntimeError(
            f"{RUNTIME_ROLE} does not exist"
        )

    # 5. A role that bypasses row-level security would make every
    #    policy in this schema advisory. This table is not under a
    #    policy, but the order it resolves to is.
    if role is True:
        raise RuntimeError(
            f"{RUNTIME_ROLE} holds BYPASSRLS, which would "
            "defeat the tenant policy on the tables a resolved "
            "checkout session reads"
        )

    # 6. The orders table must still be owned by the migrator, so
    #    that the FK below cannot be dropped by the runtime.
    owner = bind.execute(
        sa.text(
            """
            SELECT pg_get_userbyid(relowner)
            FROM pg_class
            WHERE relname = :table
              AND relnamespace = CAST(:schema AS regnamespace)
            """
        ),
        {"schema": SCHEMA, "table": ORDERS_TABLE},
    ).scalar_one_or_none()

    if owner != MIGRATOR_ROLE:
        raise RuntimeError(
            f"{SCHEMA}.{ORDERS_TABLE} is owned by {owner!r}, "
            f"not {MIGRATOR_ROLE!r}"
        )

    # 7. The audit event-type CHECK must still be the one
    #    c8b4e27a91d6 wrote. Replacing a constraint whose
    #    definition is not what this migration believes would
    #    silently discard whatever a later change had added.
    definition = bind.execute(
        sa.text(
            """
            SELECT pg_get_constraintdef(oid)
            FROM pg_constraint
            WHERE conname = :name
              AND connamespace = CAST(:schema AS regnamespace)
            """
        ),
        {"name": AUDIT_EVENT_CHECK, "schema": SCHEMA},
    ).scalar_one_or_none()

    if definition is None:
        raise RuntimeError(
            f"{AUDIT_EVENT_CHECK} is absent; apply "
            "c8b4e27a91d6 first"
        )

    missing = [
        value
        for value in LEGACY_EVENT_TYPES
        if f"'{value}'" not in definition
    ]

    if missing:
        raise RuntimeError(
            f"{AUDIT_EVENT_CHECK} does not admit "
            f"{missing!r}, so it is not the constraint this "
            "migration was written against"
        )

    already = [
        value
        for value in NEW_EVENT_TYPES
        if f"'{value}'" in definition
    ]

    if already:
        raise RuntimeError(
            f"{AUDIT_EVENT_CHECK} already admits {already!r}"
        )


def table_checks() -> tuple[tuple[str, str], ...]:
    """The CHECK constraints, as (name, expression) pairs.

    Returned from a function so the migration, the ORM model and
    the schema-agreement test all read the same list.
    """

    return (
        (
            "status_valid",
            f"status IN ({_quoted(STATUSES)})",
        ),
        (
            "created_via_valid",
            f"created_via IN ({_quoted(CREATION_PATHS)})",
        ),
        (
            "token_digest_format",
            f"session_token_sha256 ~ '{TOKEN_DIGEST_PATTERN}'",
        ),
        (
            "expiry_after_creation",
            "expires_at > created_at",
        ),
        # A completed session has both a completion time and the
        # attempt it produced; an uncompleted one has neither.
        # Half a completion is a state no reader should have to
        # interpret.
        (
            "completion_consistent",
            "(status = 'completed'"
            " AND completed_at IS NOT NULL"
            " AND attempt_id IS NOT NULL)"
            " OR (status <> 'completed'"
            " AND completed_at IS NULL"
            " AND attempt_id IS NULL)",
        ),
        # Exactly one creator, matching the path. The dashboard
        # path has a user and no key; the API path has a key and
        # no user. Neither has both, and neither has none, so the
        # audit trail can always answer "who created this".
        (
            "creator_matches_path",
            "(created_via = 'dashboard'"
            " AND created_by_user_id IS NOT NULL"
            " AND created_by_key_identifier IS NULL)"
            " OR (created_via = 'api'"
            " AND created_by_key_identifier IS NOT NULL"
            " AND created_by_user_id IS NULL)",
        ),
        (
            "key_identifier_format",
            "created_by_key_identifier IS NULL"
            " OR created_by_key_identifier ~"
            " '^pf_sk_(sbx|live)_[0-9a-f]{16}$'",
        ),
        (
            "return_url_shape",
            "return_url IS NULL"
            f" OR (return_url ~ '{RETURN_URL_PATTERN}'"
            " AND length(return_url) <= 512)",
        ),
    )


def check_names() -> tuple[str, ...]:
    """The CHECK names as PostgreSQL stores them.

    The naming convention lives in ``app/core/model_base.py`` and
    Alembic applies it to ``op.create_table``, so these are
    derived rather than restated; a test compares them against
    what the database actually holds.
    """

    return tuple(
        f"ck_{TABLE}_{name}" for name, _ in table_checks()
    )


def grant_statements() -> tuple[str, ...]:
    """Least privilege, stated explicitly rather than inherited.

    The REVOKE comes first and names PUBLIC as well as every
    application role, so a default privilege configured on the
    schema cannot leave anything behind.
    """

    roles = ", ".join((RUNTIME_ROLE,) + OTHER_ROLES)

    return (
        f"REVOKE ALL PRIVILEGES ON TABLE {SCHEMA}.{TABLE} "
        f"FROM PUBLIC, {roles}",
        f"GRANT SELECT ON TABLE {SCHEMA}.{TABLE} "
        f"TO {RUNTIME_ROLE}",
        f"GRANT INSERT ({_columns(INSERT_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{TABLE} TO {RUNTIME_ROLE}",
        f"GRANT UPDATE ({_columns(UPDATE_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{TABLE} TO {RUNTIME_ROLE}",
    )


def _create_table() -> None:
    op.create_table(
        TABLE,
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "order_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "session_token_sha256",
            sa.String(length=64),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column(
            "expires_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column(
            "completed_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "attempt_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
        ),
        sa.Column(
            "created_via",
            sa.String(length=16),
            nullable=False,
        ),
        sa.Column(
            "created_by_user_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
        ),
        sa.Column(
            "created_by_key_identifier",
            sa.String(length=32),
            nullable=True,
        ),
        sa.Column(
            "return_url",
            sa.Text(),
            nullable=True,
        ),
        sa.PrimaryKeyConstraint(
            "id",
            name=op.f("pk_checkout_sessions"),
        ),
        # Globally unique, not unique per tenant. Two tenants
        # holding one token would make the token ambiguous about
        # which tenant it names, which is the one thing the
        # resolution path reads out of it.
        sa.UniqueConstraint(
            "session_token_sha256",
            name=op.f(
                "uq_checkout_sessions_session_token_sha256"
            ),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            [f"{SCHEMA}.{ORGANIZATIONS_TABLE}.id"],
            name=op.f(
                "fk_checkout_sessions_organization_id"
                "_organizations"
            ),
            ondelete="RESTRICT",
        ),
        # Tenant-qualified. This is what makes the row-level
        # security exclusion safe; see the module docstring.
        sa.ForeignKeyConstraint(
            ["organization_id", "order_id"],
            [
                f"{SCHEMA}.{ORDERS_TABLE}.organization_id",
                f"{SCHEMA}.{ORDERS_TABLE}.id",
            ],
            name="fk_checkout_sessions_tenant_order",
            ondelete="RESTRICT",
        ),
        # Also tenant-qualified: the attempt a session produced
        # cannot belong to another tenant.
        sa.ForeignKeyConstraint(
            ["organization_id", "attempt_id"],
            [
                f"{SCHEMA}.{ATTEMPTS_TABLE}.organization_id",
                f"{SCHEMA}.{ATTEMPTS_TABLE}.id",
            ],
            name="fk_checkout_sessions_tenant_attempt",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            [f"{SCHEMA}.{USERS_TABLE}.id"],
            name=op.f(
                "fk_checkout_sessions_created_by_user_id_users"
            ),
            ondelete="RESTRICT",
        ),
        *(
            sa.CheckConstraint(expression, name=name)
            for name, expression in table_checks()
        ),
        schema=SCHEMA,
    )

    # At most one live URL per order. See the module docstring for
    # what this does and does not protect against.
    op.create_index(
        "uq_checkout_sessions_one_open_per_order",
        TABLE,
        ["organization_id", "order_id"],
        unique=True,
        schema=SCHEMA,
        postgresql_where=sa.text("status = 'open'"),
    )

    # The dashboard lists a tenant's sessions newest first.
    op.create_index(
        "ix_checkout_sessions_org_created",
        TABLE,
        ["organization_id", "created_at"],
        unique=False,
        schema=SCHEMA,
    )

    # Expiry sweeps look for open sessions past their moment.
    op.create_index(
        "ix_checkout_sessions_open_expiry",
        TABLE,
        ["expires_at"],
        unique=False,
        schema=SCHEMA,
        postgresql_where=sa.text("status = 'open'"),
    )


def upgrade() -> None:
    bind = op.get_bind()

    check_preconditions(bind)

    _create_table()

    for statement in grant_statements():
        op.execute(statement)

    # Widen the audit vocabulary. Dropped and re-added rather than
    # altered, because PostgreSQL has no ALTER CONSTRAINT for a
    # CHECK expression. Both statements are in this transaction, so
    # there is no window in which the table is unconstrained.
    op.execute(drop_event_type_check_sql())
    op.execute(event_type_check_sql(EVENT_TYPES))


def downgrade() -> None:
    """Refuse while any session exists.

    A checkout session records that an anonymous person was
    authorized to initiate a payment, and which attempt resulted.
    For any order that was actually paid, that row is the only
    record of how the payer got there. Dropping it silently would
    erase part of the trail for a real payment, so a downgrade
    with data present is a decision an operator makes explicitly
    after reading the rows, not something a migration does.
    """

    bind = op.get_bind()

    present = bind.execute(
        sa.text(
            f"SELECT EXISTS (SELECT 1 FROM {SCHEMA}.{TABLE})"
        )
    ).scalar_one()

    if present:
        raise RuntimeError(
            f"{SCHEMA}.{TABLE} holds rows that record how payers "
            "were authorized to pay. Refusing to drop them. "
            "Review and remove them deliberately first."
        )

    # The same reasoning for the audit vocabulary: narrowing the
    # CHECK would make existing rows violate it, and an audit row
    # may not be deleted to accommodate a schema change.
    recorded = bind.execute(
        sa.text(
            f"""
            SELECT DISTINCT event_type
            FROM {SCHEMA}.{AUDIT_TABLE}
            WHERE event_type = ANY(:types)
            """
        ),
        {"types": list(NEW_EVENT_TYPES)},
    ).scalars().all()

    if recorded:
        raise RuntimeError(
            f"{SCHEMA}.{AUDIT_TABLE} holds "
            f"{sorted(recorded)!r} events, which the earlier "
            "constraint does not admit. Refusing to narrow a "
            "CHECK that recorded history would then violate."
        )

    op.execute(drop_event_type_check_sql())
    op.execute(event_type_check_sql(LEGACY_EVENT_TYPES))

    op.drop_index(
        "ix_checkout_sessions_open_expiry",
        table_name=TABLE,
        schema=SCHEMA,
    )

    op.drop_index(
        "ix_checkout_sessions_org_created",
        table_name=TABLE,
        schema=SCHEMA,
    )

    op.drop_index(
        "uq_checkout_sessions_one_open_per_order",
        table_name=TABLE,
        schema=SCHEMA,
    )

    op.drop_table(TABLE, schema=SCHEMA)
