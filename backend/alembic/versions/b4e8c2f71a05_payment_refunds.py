"""Payment refunds: the money-out side of the ledger.

Revision ID: b4e8c2f71a05
Revises: c5d9b02e8a14
Create Date: Phase 7G.17

Phase 7G.15 recorded five prerequisites for refunds and declined
to invent any of them. This migration supplies four; the fifth is
a policy question answered in ``app/payments/refund_policy.py``.
Each is named here so the schema is a record of the decision.

**1. No refund record.** ``payflow.payment_refunds`` is created:
one row per requested refund, never edited except along the
narrow path below.

**2. No refund state.** ``status`` admits exactly the three
values ``RefundState`` defines. Hyperswitch's ``RefundStatus``
additionally carries ``ManualReview``, and we do not copy it: no
manual-review queue exists, and a state no code can leave is a
trap, not a feature. If review arrives, it arrives with the
workflow that services it.

**3. No ownership shape for a refund reference.** The payment
reference registry's CHECK admits ``^sim_pay_[0-9a-f]{32}$``
only, so it cannot hold a refund reference. Widening it was
considered and rejected, for three reasons:

* its primary key is ``(organization_id, provider_code,
  provider_payment_id)`` and ``uq_..._owner`` is on
  ``(organization_id, owner_attempt_id)``. A refund is owned by a
  refund, not an attempt, so holding refunds there would mean
  making ``owner_attempt_id`` nullable and adding a second owner
  column -- which weakens the one-owner invariant the registry
  exists to enforce;
* the registry's privilege model and trigger were reviewed and
  approved for payment references specifically. Changing them is
  a change to an approved security boundary;
* nothing is gained. The properties the registry provides --
  global uniqueness and write-once ownership -- are provided here
  by two unique constraints and a trigger on this table.

So ``provider_refund_id`` is nullable (it does not exist until a
provider accepts the refund -- Hyperswitch's
``connector_refund_id`` is ``Option`` for the same reason),
globally unique once set, and write-once by trigger.

**4. No amount arithmetic.** ``payment_attempts
.refunded_minor_units`` is added: ``NOT NULL DEFAULT 0``, bounded
below by zero and above by that attempt's own
``amount_minor_units``. This is the deliberate divergence from
Hyperswitch, which stores no aggregate and sums refunds on read.
A read-time sum cannot be constrained: two concurrent partial
refunds can each read the same prior total, each find room, and
each be admitted, leaving the ledger over-refunded with no
constraint violated. A stored column with a CHECK makes
over-refund a constraint violation rather than a race, and the
service's conditional UPDATE then turns it into a clean refusal
instead of an error.

**5. No reversal semantics.** Answered in policy, not schema: a
refund has its own forward-only lifecycle and an attempt's status
never changes because a refund happened. See
``refund_policy``'s module docstring.

Row-level security
------------------
``payment_refunds`` **is** covered, unlike ``checkout_sessions``.
The exclusion there was specific: a checkout session's token is
what *establishes* the tenant, so a tenant predicate would be
circular. A refund has no such role -- it is reached only after a
principal has already proved a tenant -- so it takes the same
``tenant_scope`` policy as the rest of the payment graph, with
the identical predicate restated below.

What the runtime may not do
---------------------------
No DELETE, no TRUNCATE, no REFERENCES, no TRIGGER. UPDATE is
granted on three columns -- ``status``, ``completed_at`` and
``failure_code`` -- so a recorded refund's amount, attempt,
tenant, idempotency key, creation time and **provider reference**
are immutable once written. A refund is financial evidence; the
runtime may record how it resolved and nothing else.

``provider_refund_id`` is not updatable by anyone. Phase 7G.15
established that a provider reference is written once, at
INSERT, from a result the adapter returned, and that no identity
holds UPDATE on it. A refund reference is held to the same rule,
which is why a refund row is created *after* the provider call
and why the durable pre-call record is a reservation in
``payment_idempotency_records``.

What ``refunded_minor_units`` counts
------------------------------------
Refunded **or reserved**: the sum of succeeded and in-flight
refunds. It is incremented before the provider is called and
decremented only when a refund is known to have failed, because
a balance check that ignored in-flight refunds would let two
concurrent requests each find room for the same money. A display
that needs "actually refunded" sums the succeeded rows instead,
which is safe precisely because nothing is constrained by it.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op
from sqlalchemy.dialects import postgresql


revision = "b4e8c2f71a05"
down_revision = "c5d9b02e8a14"
branch_labels = None
depends_on = None


SCHEMA = "payflow"

TABLE = "payment_refunds"
ATTEMPTS_TABLE = "payment_attempts"
ORDERS_TABLE = "payment_orders"
ORGANIZATIONS_TABLE = "organizations"
USERS_TABLE = "users"
AUDIT_TABLE = "payment_audit_events"

RUNTIME_ROLE = "payflow_runtime"
OWNER_ROLE = "payflow_migrator"
VERIFIER_ROLE = "payflow_webhook_verifier"
INGESTOR_ROLE = "payflow_webhook_ingestor"

AUDIT_EVENT_CHECK = f"ck_{AUDIT_TABLE}_event_type"
AUDIT_SUBJECT_CHECK = f"ck_{AUDIT_TABLE}_subject_type"

TRIGGER_FUNCTION = "assert_refund_immutability"
TRIGGER_NAME = f"trg_{TABLE}_immutability"

# Restated, not imported. Migrations must not depend on one
# another at import time, and a test asserts these three values
# are identical in every migration that names them.
POLICY = "tenant_scope"
TENANT_SETTING = "payflow.tenant_id"
TENANT_PREDICATE = (
    "organization_id = "
    f"NULLIF(current_setting('{TENANT_SETTING}', true), '')::uuid"
)

REFUNDED_COLUMN = "refunded_minor_units"

#: The tables this migration places under the tenant policy.
#:
#: Named as a list, in the shape the three earlier staged RLS
#: migrations use, so `test_every_tenant_table_is_classified`
#: reads the list this migration actually applies instead of a
#: copy maintained beside it.
RLS_TABLES = (TABLE,)

#: The refund reference the sandbox adapter mints. Must equal
#: ``refund_policy.REFUND_REFERENCE_PATTERN``; a test asserts it.
REFUND_REFERENCE_PATTERN = "^sim_ref_[0-9a-f]{32}$"

#: Must equal ``refund_policy.REFUND_STATUS_VALUES``.
REFUND_STATUSES = ("pending", "succeeded", "failed")

#: Why a merchant says they are refunding. A constrained
#: vocabulary rather than free text: this is read back on an
#: audit page, and free text there is an injection surface and an
#: unbounded-cardinality metric label waiting to happen.
REFUND_REASONS = (
    "requested_by_customer",
    "duplicate",
    "fraudulent",
    "order_cancelled",
    "service_not_delivered",
    "other",
)

#: How a refund was asked for. Mirrors
#: ``checkout_sessions.created_via``.
REQUESTED_VIA = ("dashboard", "api")

#: The exact column list the issuing INSERT emits. A test
#: compiles the service's statement and asserts equality.
#:
#: ``provider_refund_id`` is here, which is the whole point: the
#: reference is written **once, at INSERT**, from a result the
#: adapter returned, exactly as ``payment_attempts
#: .provider_payment_id`` is. The row is therefore created
#: *after* the provider call, and the durable record of the
#: request that precedes the call is the reservation in
#: ``payment_idempotency_records`` -- whose ``operation`` CHECK
#: has admitted ``'create_refund'`` since the payment foundation
#: migration.
INSERT_COLUMNS = (
    "id",
    "organization_id",
    "attempt_id",
    "order_id",
    "amount_minor_units",
    "currency",
    "status",
    "provider_code",
    "provider_refund_id",
    "idempotency_key",
    "reason",
    "requested_via",
    "requested_by_user_id",
    "requested_by_key_identifier",
    "created_at",
    # Both settled at INSERT, not afterwards.
    # `ck_payment_refunds_completion_matches_status` is checked
    # per statement, so a refund the provider has already
    # resolved must arrive complete -- inserting it as settled
    # and then filling in the timestamp is two statements and the
    # first one is invalid.
    "completed_at",
    "failure_code",
)

#: The only columns the runtime may ever UPDATE.
#:
#: ``provider_refund_id`` is deliberately **absent**. Phase
#: 7G.15 established that no identity holds UPDATE on a provider
#: reference, so that assigning one to an existing row is not a
#: thing this system can do; a refund reference is held to the
#: same rule. What remains updatable is only how a refund
#: resolved, for the case where a provider accepts it pending and
#: settles it later.
UPDATE_COLUMNS = (
    "status",
    "completed_at",
    "failure_code",
)

# The twenty-three types in force after c5d9b02e8a14. Restated so
# the downgrade can restore the exact prior list.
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
    "checkout_session.created",
    "checkout_session.completed",
    "checkout_session.cancelled",
    "credential.issued",
    "credential.rotated",
    "credential.revoked",
    "security.authorization_denied",
)

NEW_EVENT_TYPES = (
    "refund.requested",
    "refund.denied",
    "refund.succeeded",
    "refund.failed",
)

# Written out in full rather than concatenated, because the ORDER
# matters: PostgreSQL stores a CHECK as the text it was given,
# and tests/test_model_metadata.py compares that text against the
# model's tuple. The refund four sit after the credential three
# and before security.authorization_denied, which stays last.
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
    "refund.requested",
    "refund.denied",
    "refund.succeeded",
    "refund.failed",
    "security.authorization_denied",
)

LEGACY_SUBJECT_TYPES = (
    "payment_order",
    "payment_attempt",
    "provider_event",
    "organization",
)

SUBJECT_TYPES = (
    "payment_order",
    "payment_attempt",
    "payment_refund",
    "provider_event",
    "organization",
)


def _quoted(values) -> str:
    return ", ".join(f"'{value}'" for value in values)


def check_name(table: str, suffix: str) -> str:
    """The full CHECK name the metadata naming convention makes.

    The convention is ``ck_%(table_name)s_%(constraint_name)s``,
    so the helpers below deal in bare suffixes and this derives
    the name PostgreSQL will actually hold. Passing an
    already-prefixed name to SQLAlchemy produces
    ``ck_t_ck_t_suffix`` -- and, past 63 characters, a truncated
    name with a hash on the end, which is unpredictable and
    therefore undroppable by a later migration. Only ``ck`` is
    affected: the ``uq``, ``fk``, ``pk`` and ``ix`` conventions
    do not interpolate the given name.
    """

    return f"ck_{table}_{suffix}"


def table_checks() -> tuple[tuple[str, str], ...]:
    """Every CHECK on ``payment_refunds``, bare suffix first.

    Bare, because SQLAlchemy prefixes it. Returned as data so a
    test can assert the live schema holds exactly these and no
    others.
    """

    return (
        (
            "amount_positive",
            "amount_minor_units > 0",
        ),
        (
            "currency_format",
            "currency ~ '^[A-Z]{3}$'",
        ),
        (
            "status_valid",
            f"status IN ({_quoted(REFUND_STATUSES)})",
        ),
        (
            "reason_valid",
            f"reason IN ({_quoted(REFUND_REASONS)})",
        ),
        (
            "requested_via_valid",
            f"requested_via IN ({_quoted(REQUESTED_VIA)})",
        ),
        (
            "provider_code_format",
            "provider_code ~ '^[a-z][a-z0-9_]{0,31}$'",
        ),
        (
            "idempotency_key_format",
            "idempotency_key ~ '^[A-Za-z0-9_-]{10,128}$'",
        ),
        # A reference, when present, is a sandbox refund
        # reference and nothing else. A payment reference cannot
        # be stored here even by mistake.
        (
            "provider_refund_id_format",
            "provider_refund_id IS NULL OR "
            f"provider_refund_id ~ '{REFUND_REFERENCE_PATTERN}'",
        ),
        # Settled exactly when it has a settlement time. One
        # equivalence instead of two implications, so neither
        # half can drift.
        (
            "completion_matches_status",
            "(status = 'pending') = (completed_at IS NULL)",
        ),
        (
            "completed_not_before_created",
            "completed_at IS NULL OR completed_at >= created_at",
        ),
        # The invariant that keeps a refund honest: a refund may
        # not claim success without naming the provider reference
        # that evidences it.
        (
            "succeeded_requires_reference",
            "status <> 'succeeded' OR "
            "provider_refund_id IS NOT NULL",
        ),
        # And a failure code belongs only to a failure.
        (
            "failure_code_requires_failure",
            "failure_code IS NULL OR status = 'failed'",
        ),
        (
            "failure_code_format",
            "failure_code IS NULL OR "
            "failure_code ~ '^[a-z][a-z0-9_]{0,31}$'",
        ),
        (
            "key_identifier_format",
            "requested_by_key_identifier IS NULL"
            " OR requested_by_key_identifier ~"
            " '^pf_sk_(sbx|live)_[0-9a-f]{16}$'",
        ),
        # Exactly one requester, and it must agree with the
        # channel. A dashboard refund names a user; an API refund
        # names a key. Neither names both, and neither names
        # nothing -- an unattributed financial mutation is not
        # something this table will hold.
        (
            "requester_matches_channel",
            "(requested_via = 'dashboard' AND "
            "requested_by_user_id IS NOT NULL AND "
            "requested_by_key_identifier IS NULL) OR "
            "(requested_via = 'api' AND "
            "requested_by_user_id IS NULL AND "
            "requested_by_key_identifier IS NOT NULL)",
        ),
    )


def attempt_checks() -> tuple[tuple[str, str], ...]:
    """The two CHECKs added to ``payment_attempts``.

    The second is the structural over-refund guard. It is a table
    CHECK rather than application logic precisely so that it
    holds when the application is wrong.

    Applied and dropped by explicit SQL with the full name
    derived through :func:`check_name`, rather than through
    ``op.create_check_constraint``, so the name in the database
    is the name written here and not whatever a naming
    convention makes of it.
    """

    return (
        (
            "refunded_nonnegative",
            f"{REFUNDED_COLUMN} >= 0",
        ),
        (
            "refunded_within_amount",
            f"{REFUNDED_COLUMN} <= amount_minor_units",
        ),
    )


def event_type_check_sql(values) -> str:
    return (
        f"ALTER TABLE {SCHEMA}.{AUDIT_TABLE} "
        f"ADD CONSTRAINT {AUDIT_EVENT_CHECK} "
        f"CHECK (event_type IN ({_quoted(values)}))"
    )


def subject_type_check_sql(values) -> str:
    return (
        f"ALTER TABLE {SCHEMA}.{AUDIT_TABLE} "
        f"ADD CONSTRAINT {AUDIT_SUBJECT_CHECK} "
        f"CHECK (subject_type IN ({_quoted(values)}))"
    )


def trigger_function_sql() -> str:
    """Two ledger invariants, held independently of any grant.

    Neither is reachable today: the runtime holds UPDATE on three
    columns and ``provider_refund_id`` and ``amount_minor_units``
    are not among them. That is exactly why the trigger is worth
    having. A privilege is a decision someone can change in a
    later migration or an operator can change by hand; a trigger
    refuses regardless, loudly, for every role that is not the
    table's owner.

    ``provider_refund_id`` is written once, at INSERT, and never
    afterwards. Overwriting it would let a settled refund be
    re-attributed to a different provider record, which is the
    attack the payment reference registry exists to prevent.
    """

    return (
        f"CREATE FUNCTION {SCHEMA}.{TRIGGER_FUNCTION}() "
        "RETURNS trigger LANGUAGE plpgsql AS $$ "
        "BEGIN "
        "  IF NEW.provider_refund_id "
        "     IS DISTINCT FROM OLD.provider_refund_id THEN "
        "    RAISE EXCEPTION "
        "      'refund provider reference is immutable' "
        "      USING ERRCODE = 'raise_exception'; "
        "  END IF; "
        "  IF NEW.amount_minor_units "
        "     IS DISTINCT FROM OLD.amount_minor_units THEN "
        "    RAISE EXCEPTION "
        "      'refund amount is immutable' "
        "      USING ERRCODE = 'raise_exception'; "
        "  END IF; "
        "  RETURN NEW; "
        "END $$"
    )


def revoke_function_sql() -> tuple[str, ...]:
    """Take back what CREATE FUNCTION gives away.

    PostgreSQL grants EXECUTE on a new function to PUBLIC. The
    function is only ever reached through the trigger, so no role
    needs to call it directly.
    """

    return (
        f"REVOKE ALL ON FUNCTION {SCHEMA}.{TRIGGER_FUNCTION}() "
        f"FROM PUBLIC",
        f"REVOKE ALL ON FUNCTION {SCHEMA}.{TRIGGER_FUNCTION}() "
        f"FROM {RUNTIME_ROLE}",
    )


def trigger_sql() -> str:
    return (
        f"CREATE TRIGGER {TRIGGER_NAME} "
        f"BEFORE UPDATE ON {SCHEMA}.{TABLE} "
        f"FOR EACH ROW "
        f"EXECUTE FUNCTION {SCHEMA}.{TRIGGER_FUNCTION}()"
    )


def rls_statements() -> tuple[str, ...]:
    """Enable RLS on the refund table with the shared policy."""

    return (
        f"ALTER TABLE {SCHEMA}.{TABLE} "
        "ENABLE ROW LEVEL SECURITY",
        # No TO clause, so the policy applies to PUBLIC: every
        # role that is not the owner, including one added later.
        f"CREATE POLICY {POLICY} ON {SCHEMA}.{TABLE} "
        f"FOR ALL USING ({TENANT_PREDICATE}) "
        f"WITH CHECK ({TENANT_PREDICATE})",
    )


def privilege_statements() -> tuple[str, ...]:
    """Exactly the grants the runtime needs, and no others."""

    insert_columns = ", ".join(INSERT_COLUMNS)
    update_columns = ", ".join(UPDATE_COLUMNS)

    return (
        # Start from nothing, so a default privilege or an
        # inherited grant cannot widen this.
        f"REVOKE ALL ON TABLE {SCHEMA}.{TABLE} "
        f"FROM PUBLIC, {RUNTIME_ROLE}, "
        f"{VERIFIER_ROLE}, {INGESTOR_ROLE}",
        f"GRANT SELECT ON TABLE {SCHEMA}.{TABLE} "
        f"TO {RUNTIME_ROLE}",
        f"GRANT INSERT ({insert_columns}) "
        f"ON TABLE {SCHEMA}.{TABLE} TO {RUNTIME_ROLE}",
        f"GRANT UPDATE ({update_columns}) "
        f"ON TABLE {SCHEMA}.{TABLE} TO {RUNTIME_ROLE}",
        # The one additive grant on an existing table: the
        # refunded running total. Nothing else about an attempt
        # becomes writable.
        f"GRANT UPDATE ({REFUNDED_COLUMN}) "
        f"ON TABLE {SCHEMA}.{ATTEMPTS_TABLE} TO {RUNTIME_ROLE}",
    )


def check_preconditions(bind) -> None:
    """Refuse to run against a database this migration assumes.

    Seven checks. Each is a thing that, if untrue, would make the
    table quietly weaker than this docstring claims.
    """

    # 1. The table must not already exist.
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
    ).first()

    if existing is not None:
        raise RuntimeError(
            f"{SCHEMA}.{TABLE} already exists; refusing to run."
        )

    # 2. The refunded column must not already exist.
    column = bind.execute(
        sa.text(
            """
            SELECT 1
            FROM information_schema.columns
            WHERE table_schema = :schema
              AND table_name = :table
              AND column_name = :column
            """
        ),
        {
            "schema": SCHEMA,
            "table": ATTEMPTS_TABLE,
            "column": REFUNDED_COLUMN,
        },
    ).first()

    if column is not None:
        raise RuntimeError(
            f"{ATTEMPTS_TABLE}.{REFUNDED_COLUMN} already exists."
        )

    # 3. Both parents must exist, or the composite FKs below
    #    would be created against nothing.
    for parent in (ATTEMPTS_TABLE, ORDERS_TABLE):
        found = bind.execute(
            sa.text(
                """
                SELECT 1
                FROM information_schema.tables
                WHERE table_schema = :schema
                  AND table_name = :table
                """
            ),
            {"schema": SCHEMA, "table": parent},
        ).first()

        if found is None:
            raise RuntimeError(
                f"{SCHEMA}.{parent} is missing."
            )

    # 4. The tenant-qualified unique constraints the composite
    #    FKs target must exist. Without them the FK would fall
    #    back to nothing and cross-tenant references would be
    #    possible.
    for parent, constraint in (
        (ATTEMPTS_TABLE, f"uq_{ATTEMPTS_TABLE}_tenant_id"),
        (ORDERS_TABLE, f"uq_{ORDERS_TABLE}_tenant_id"),
    ):
        found = bind.execute(
            sa.text(
                """
                SELECT 1
                FROM pg_constraint c
                JOIN pg_class t ON t.oid = c.conrelid
                JOIN pg_namespace n
                  ON n.oid = t.relnamespace
                WHERE n.nspname = :schema
                  AND t.relname = :table
                  AND c.conname = :constraint
                  AND c.contype = 'u'
                """
            ),
            {
                "schema": SCHEMA,
                "table": parent,
                "constraint": constraint,
            },
        ).first()

        if found is None:
            raise RuntimeError(
                f"{constraint} is missing on {parent}; the "
                "tenant-qualified foreign key cannot be made "
                "safe without it."
            )

    # 5. Every application role must already exist, so the
    #    REVOKE below cannot silently skip one.
    for role in (
        RUNTIME_ROLE,
        OWNER_ROLE,
        VERIFIER_ROLE,
        INGESTOR_ROLE,
    ):
        found = bind.execute(
            sa.text(
                "SELECT 1 FROM pg_roles WHERE rolname = :role"
            ),
            {"role": role},
        ).first()

        if found is None:
            raise RuntimeError(f"Role {role} is missing.")

    # 6. The audit CHECKs must hold exactly the lists this
    #    migration intends to widen. If either has drifted, the
    #    downgrade could not restore it.
    for constraint, expected in (
        (AUDIT_EVENT_CHECK, LEGACY_EVENT_TYPES),
        (AUDIT_SUBJECT_CHECK, LEGACY_SUBJECT_TYPES),
    ):
        definition = bind.execute(
            sa.text(
                """
                SELECT pg_get_constraintdef(c.oid)
                FROM pg_constraint c
                JOIN pg_class t ON t.oid = c.conrelid
                JOIN pg_namespace n
                  ON n.oid = t.relnamespace
                WHERE n.nspname = :schema
                  AND t.relname = :table
                  AND c.conname = :constraint
                """
            ),
            {
                "schema": SCHEMA,
                "table": AUDIT_TABLE,
                "constraint": constraint,
            },
        ).scalar_one_or_none()

        if definition is None:
            raise RuntimeError(
                f"{constraint} is missing on {AUDIT_TABLE}."
            )

        for value in expected:
            if f"'{value}'" not in definition:
                raise RuntimeError(
                    f"{constraint} does not admit '{value}'; "
                    "the audit vocabulary has drifted."
                )

    # 7. The trigger function name must be free.
    function = bind.execute(
        sa.text(
            """
            SELECT 1
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = :schema
              AND p.proname = :name
            """
        ),
        {"schema": SCHEMA, "name": TRIGGER_FUNCTION},
    ).first()

    if function is not None:
        raise RuntimeError(
            f"{SCHEMA}.{TRIGGER_FUNCTION} already exists."
        )


def upgrade() -> None:
    bind = op.get_bind()

    check_preconditions(bind)

    # ---------------------------------------------------------
    # The running total, on the attempt whose money it is.
    # ---------------------------------------------------------
    op.add_column(
        ATTEMPTS_TABLE,
        sa.Column(
            REFUNDED_COLUMN,
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        schema=SCHEMA,
    )

    for suffix, expression in attempt_checks():
        op.execute(
            f"ALTER TABLE {SCHEMA}.{ATTEMPTS_TABLE} "
            f"ADD CONSTRAINT "
            f"{check_name(ATTEMPTS_TABLE, suffix)} "
            f"CHECK ({expression})"
        )

    # ---------------------------------------------------------
    # The refund ledger.
    # ---------------------------------------------------------
    op.create_table(
        TABLE,
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "attempt_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "order_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column(
            "amount_minor_units",
            sa.BigInteger(),
            nullable=False,
        ),
        sa.Column("currency", sa.String(length=3), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column(
            "provider_code", sa.String(length=32), nullable=False
        ),
        sa.Column(
            "provider_refund_id",
            sa.String(length=128),
            nullable=True,
        ),
        sa.Column(
            "idempotency_key",
            sa.String(length=128),
            nullable=False,
        ),
        sa.Column("reason", sa.String(length=32), nullable=False),
        sa.Column(
            "failure_code", sa.String(length=32), nullable=True
        ),
        sa.Column(
            "requested_via", sa.String(length=16), nullable=False
        ),
        sa.Column(
            "requested_by_user_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
        ),
        sa.Column(
            "requested_by_key_identifier",
            sa.String(length=32),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "completed_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.PrimaryKeyConstraint("id", name=f"pk_{TABLE}"),
        # Tenant-qualified identity, so a later table can make a
        # composite FK to a refund without re-deriving this.
        sa.UniqueConstraint(
            "organization_id",
            "id",
            name=f"uq_{TABLE}_tenant_id",
        ),
        # Durable idempotency, per tenant. Two requests carrying
        # one key are one refund.
        sa.UniqueConstraint(
            "organization_id",
            "idempotency_key",
            name=f"uq_{TABLE}_tenant_idempotency_key",
        ),
        # Globally unique, not merely per tenant -- the same
        # property uq_payment_reference_registry_global gives
        # payment references. Two tenants holding one provider
        # refund reference would make the reference ambiguous
        # about whose money moved.
        sa.UniqueConstraint(
            "provider_code",
            "provider_refund_id",
            name=f"uq_{TABLE}_provider_refund_global",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            [f"{SCHEMA}.{ORGANIZATIONS_TABLE}.id"],
            name=f"fk_{TABLE}_organization",
            ondelete="RESTRICT",
        ),
        # Tenant-qualified: a refund cannot name another
        # tenant's attempt, regardless of any policy.
        sa.ForeignKeyConstraint(
            ["organization_id", "attempt_id"],
            [
                f"{SCHEMA}.{ATTEMPTS_TABLE}.organization_id",
                f"{SCHEMA}.{ATTEMPTS_TABLE}.id",
            ],
            name=f"fk_{TABLE}_tenant_attempt",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "order_id"],
            [
                f"{SCHEMA}.{ORDERS_TABLE}.organization_id",
                f"{SCHEMA}.{ORDERS_TABLE}.id",
            ],
            name=f"fk_{TABLE}_tenant_order",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"],
            [f"{SCHEMA}.{USERS_TABLE}.id"],
            name=f"fk_{TABLE}_requested_by_user",
            ondelete="RESTRICT",
        ),
        *(
            sa.CheckConstraint(expression, name=name)
            for name, expression in table_checks()
        ),
        schema=SCHEMA,
    )

    # Listing a merchant's refunds, newest first, per tenant.
    op.create_index(
        f"ix_{TABLE}_tenant_created",
        TABLE,
        ["organization_id", sa.text("created_at DESC")],
        schema=SCHEMA,
    )

    # Reading one attempt's refunds, which is what the order page
    # and the balance check both do.
    op.create_index(
        f"ix_{TABLE}_tenant_attempt",
        TABLE,
        ["organization_id", "attempt_id"],
        schema=SCHEMA,
    )

    op.execute(trigger_function_sql())

    for statement in revoke_function_sql():
        op.execute(statement)

    op.execute(trigger_sql())

    for statement in rls_statements():
        op.execute(statement)

    for statement in privilege_statements():
        op.execute(statement)

    # ---------------------------------------------------------
    # Make refunds recordable in the existing audit trail.
    # ---------------------------------------------------------
    op.execute(
        f"ALTER TABLE {SCHEMA}.{AUDIT_TABLE} "
        f"DROP CONSTRAINT {AUDIT_EVENT_CHECK}"
    )
    op.execute(event_type_check_sql(EVENT_TYPES))

    op.execute(
        f"ALTER TABLE {SCHEMA}.{AUDIT_TABLE} "
        f"DROP CONSTRAINT {AUDIT_SUBJECT_CHECK}"
    )
    op.execute(subject_type_check_sql(SUBJECT_TYPES))


def downgrade() -> None:
    bind = op.get_bind()

    # A refund is a financial record. Dropping the table while
    # rows exist would destroy evidence that nothing else holds,
    # so the downgrade refuses rather than cascading.
    rows = bind.execute(
        sa.text(f"SELECT count(*) FROM {SCHEMA}.{TABLE}")
    ).scalar_one()

    if rows:
        raise RuntimeError(
            f"{SCHEMA}.{TABLE} holds {rows} refund(s). "
            "Refusing to drop recorded financial evidence; "
            "export and remove them deliberately first."
        )

    refunded = bind.execute(
        sa.text(
            f"SELECT count(*) FROM {SCHEMA}.{ATTEMPTS_TABLE} "
            f"WHERE {REFUNDED_COLUMN} <> 0"
        )
    ).scalar_one()

    if refunded:
        raise RuntimeError(
            f"{refunded} attempt(s) carry a non-zero "
            f"{REFUNDED_COLUMN}. Refusing to drop the column "
            "while it records refunded money."
        )

    # Narrowing the audit vocabulary is refused if any widened
    # value is in use, for the same reason: the row would become
    # unrepresentable and the CHECK would fail to apply.
    for column, values in (
        ("event_type", NEW_EVENT_TYPES),
        ("subject_type", ("payment_refund",)),
    ):
        used = bind.execute(
            sa.text(
                f"SELECT count(*) FROM {SCHEMA}.{AUDIT_TABLE} "
                f"WHERE {column} = ANY(:values)"
            ),
            {"values": list(values)},
        ).scalar_one()

        if used:
            raise RuntimeError(
                f"{used} audit row(s) use a refund {column}. "
                "Refusing to narrow the CHECK and orphan them."
            )

    op.execute(
        f"ALTER TABLE {SCHEMA}.{AUDIT_TABLE} "
        f"DROP CONSTRAINT {AUDIT_SUBJECT_CHECK}"
    )
    op.execute(subject_type_check_sql(LEGACY_SUBJECT_TYPES))

    op.execute(
        f"ALTER TABLE {SCHEMA}.{AUDIT_TABLE} "
        f"DROP CONSTRAINT {AUDIT_EVENT_CHECK}"
    )
    op.execute(event_type_check_sql(LEGACY_EVENT_TYPES))

    op.execute(
        f"REVOKE UPDATE ({REFUNDED_COLUMN}) "
        f"ON TABLE {SCHEMA}.{ATTEMPTS_TABLE} "
        f"FROM {RUNTIME_ROLE}"
    )

    op.execute(f"DROP TRIGGER {TRIGGER_NAME} ON {SCHEMA}.{TABLE}")
    op.execute(f"DROP POLICY {POLICY} ON {SCHEMA}.{TABLE}")

    op.drop_index(
        f"ix_{TABLE}_tenant_attempt", TABLE, schema=SCHEMA
    )
    op.drop_index(
        f"ix_{TABLE}_tenant_created", TABLE, schema=SCHEMA
    )
    op.drop_table(TABLE, schema=SCHEMA)

    op.execute(f"DROP FUNCTION {SCHEMA}.{TRIGGER_FUNCTION}()")

    for suffix, _ in attempt_checks():
        op.execute(
            f"ALTER TABLE {SCHEMA}.{ATTEMPTS_TABLE} "
            f"DROP CONSTRAINT "
            f"{check_name(ATTEMPTS_TABLE, suffix)}"
        )

    op.drop_column(ATTEMPTS_TABLE, REFUNDED_COLUMN, schema=SCHEMA)
