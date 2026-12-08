"""Provider accounts and database-enforced reference ownership.

Revision ID: b8f3d41c7a29
Revises: a4e7c92f1b58

This is the migration four design documents have been waiting
for. It closes the schema half of gap G16 and it makes one
sentence true in the database rather than in application code:

    An attempt cannot hold a provider payment reference that the
    ownership registry has not assigned to that exact attempt,
    and once written the reference can never be changed.

Three things arrive together, because none of them is safe
alone.

``provider_accounts``
---------------------

The non-secret half of a provider relationship: which tenant is
activated for which provider, under which provider account, in
which environment, and with which deterministic simulator
behaviour. It holds no secret, so the merchant runtime may read
it; the signing secret stays in ``provider_webhook_credentials``
where ``payflow_runtime`` still holds no privilege of any kind.

This table is what turns `ProviderRegistry` from a test object
into server state. Phase 7G.5A recorded that
``register_sandbox`` had **zero** callers inside ``app/``, so an
adapter identity had no server-side origin and therefore could
not authorize anything. Now an adapter can only be constructed
for an ``(organization, provider)`` pair an operator has
activated, and the activation row -- not a request field and not
a Python object a caller built -- is what says so.

The primary key is ``(organization_id, provider_code)``, so one
tenant has at most one account per provider. Initiation has to
resolve exactly one account; making two accounts unrepresentable
is better than tie-breaking between them at runtime. A tenant
moving between provider accounts is therefore a reviewed
operator change, which is the correct weight for that event.

``environment`` is ``CHECK (environment = 'sandbox')``. The
"sandbox credentials only" rule of this phase is a database
constraint, not a code path that could be edited.

The runtime receives ``SELECT`` on named columns and nothing
else. Provisioning is an operator operation through the migrator
identity, exactly as credential provisioning already is.

``payment_reference_registry``
------------------------------

Specified in ``PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md``
section 5.2 and built here, with three additions that section
did not have:

* ``uq_payment_reference_registry_global`` makes
  ``(provider_code, provider_payment_id)`` unique **across
  tenants**. The design document's primary key allowed two
  tenants to claim one provider reference, which is a
  contradiction rather than a conflict to resolve: a provider
  reference names one object at the provider. If a future
  provider ever issues colliding identifiers in separate
  provider accounts, this constraint must be widened to include
  the account -- it is an assumption, so it is written down.
* ``uq_payment_reference_registry_owner`` makes
  ``(organization_id, owner_attempt_id)`` unique, so one attempt
  owns at most one reference, ever. An attempt cannot accumulate
  references.
* ``claimed_at`` carries ``DEFAULT now()`` and is **withheld
  from the INSERT grant**, so a claim cannot be backdated by the
  application.

``state`` keeps all three values the pure policy defines, so
``ck_registry_owner_matches_state`` and
``RegistrySnapshot.__post_init__`` cannot disagree. Only
``claimed`` is reachable in this build: the runtime receives no
``UPDATE`` on this table, so a claim is permanent and a
retirement is unperformable. That is deliberate -- see the
trigger note below.

The tenant-qualified foreign key is ``DEFERRABLE INITIALLY
DEFERRED``, and that is load-bearing rather than cosmetic. The
registry row must exist *before* the attempt row, because the
trigger below reads it during the attempt's INSERT; the foreign
key points the other way, from the registry to the attempt. One
of the two has to wait, and a deferred foreign key waits until
COMMIT, where it is still enforced in full.

The ownership trigger
---------------------

``BEFORE INSERT OR UPDATE OF provider_payment_id`` on
``payment_attempts``, exactly as section 6.4 requires: it reads
the registry with a plain ``SELECT``, acquires no lock, and
raises when ownership and the proposed reference disagree. It is
a consistency assertion, not a lock acquirer; correctness of the
locking protocol rests on the writer, and non-cooperative
writers are stopped by privilege restriction instead.

One consequence worth stating, because it is a property and not
an accident: the trigger runs as the **invoker**, so the
registry row has to be visible to the writing identity. Row
level security on the registry means that a reference write
issued without a bound tenant context sees no registry row and
is therefore refused. Forgetting to bind the tenant fails
closed.

The privilege narrowing
-----------------------

``b2c1f20a7d31`` granted ``payflow_runtime``:

    GRANT SELECT, INSERT ON payflow.payment_attempts
    GRANT UPDATE (status, provider_payment_id)
                 ON payflow.payment_attempts

So the database permitted the merchant identity to write and
*rewrite* a provider reference, which is the finding recorded as
G16 and pinned by the drift detector
``test_the_reference_privilege_gap_is_still_open``. After this
migration:

    GRANT SELECT ON payflow.payment_attempts
    GRANT INSERT (id, organization_id, order_id, attempt_number,
                  amount_minor_units, currency, provider_code,
                  provider_payment_id, status)
    GRANT UPDATE (status)

Two separate narrowings. The table-level ``INSERT`` becomes a
column list, so a column added later is not insertable by
default -- part of G19. And ``UPDATE (provider_payment_id)`` is
revoked outright, which is what makes the reference write-once:
there is no identity in this system that can change a reference
after the row that carries it was created.

That removes the need for the mutation path
``app/services/reference_assignment_boundary.py`` was designed
for. It stays fail-closed, permanently, and the reason is now
better than "not yet implemented": an assignment to an existing
attempt is not a thing this schema can perform.

Scope
-----

No worker starts. No route opens. No provider is contacted. The
credential schema's privileges are untouched: ``payflow_runtime``
still holds nothing on ``provider_webhook_endpoints`` or
``provider_webhook_credentials``, and the verifier and ingestor
boundaries are not modified.
"""

import sqlalchemy as sa

from alembic import op
from sqlalchemy.dialects import postgresql


revision = "b8f3d41c7a29"
down_revision = "a4e7c92f1b58"
branch_labels = None
depends_on = None


SCHEMA = "payflow"

MIGRATOR_ROLE = "payflow_migrator"
RUNTIME_ROLE = "payflow_runtime"

ACCOUNTS_TABLE = "provider_accounts"
REGISTRY_TABLE = "payment_reference_registry"
ATTEMPTS_TABLE = "payment_attempts"
ORGANIZATIONS_TABLE = "organizations"
RESERVATIONS_TABLE = "payment_attempt_idempotency_records"

FUNCTION_NAME = "assert_payment_reference_ownership"
TRIGGER_NAME = "trg_payment_attempts_reference_ownership"

POLICY = "tenant_scope"

# Kept identical to app/core/tenant_context.py and to the two
# earlier row-level-security migrations, and compared against
# all three by a test.
TENANT_SETTING = "payflow.tenant_id"

TENANT_PREDICATE = (
    "organization_id = "
    f"NULLIF(current_setting('{TENANT_SETTING}', true), '')::uuid"
)

# The one provider this build can describe. G4: the schema
# itself refuses any other provider code, here as everywhere.
SANDBOX_PROVIDER_CODE = "sandbox_sim"

SANDBOX_ENVIRONMENT = "sandbox"

# Mirrors app/payments/sandbox_provider.py SandboxScenario. A
# test asserts the two still agree.
SANDBOX_SCENARIOS = (
    "success",
    "pending",
    "declined",
    "timeout_after_accept",
    "unavailable_before_accept",
)

# Mirrors app/payments/reference_assignment_policy.py
# RegistryState. A test asserts the two still agree.
REGISTRY_STATES = ("unclaimed", "claimed", "retired")

ACCOUNT_SELECT_COLUMNS = (
    "organization_id",
    "provider_code",
    "provider_account_ref",
    "environment",
    "status",
    "payment_scenario",
    "refund_scenario",
    "created_at",
    "suspended_at",
)

REGISTRY_SELECT_COLUMNS = (
    "organization_id",
    "provider_code",
    "provider_payment_id",
    "state",
    "owner_attempt_id",
    "claimed_at",
    "retired_at",
)

# claimed_at and retired_at are withheld, so a claim cannot be
# backdated and a retirement cannot be invented.
REGISTRY_INSERT_COLUMNS = (
    "organization_id",
    "provider_code",
    "provider_payment_id",
    "state",
    "owner_attempt_id",
)

# The exact columns payflow_runtime may name in an INSERT on
# payment_attempts after this migration. created_at is absent
# because the database owns it.
ATTEMPT_INSERT_COLUMNS = (
    "id",
    "organization_id",
    "order_id",
    "attempt_number",
    "amount_minor_units",
    "currency",
    "provider_code",
    "provider_payment_id",
    "status",
)

ATTEMPT_UPDATE_COLUMNS = ("status",)

# What b2c1f20a7d31 granted, restored verbatim by downgrade().
LEGACY_ATTEMPT_UPDATE_COLUMNS = ("status", "provider_payment_id")

RESERVATION_STATUS_CHECK = "ck_attempt_idem_status_valid"
RESERVATION_MAPPING_CHECK = "ck_attempt_idem_status_mapping"

#: The reservation endings a provider-backed initiation needs.
#: ``reserved`` and ``completed`` are unchanged; the two new
#: values describe a refused call and an unknown outcome, which
#: the original vocabulary could not express.
RESERVATION_STATUSES = (
    "reserved",
    "completed",
    "failed",
    "requires_reconciliation",
)

LEGACY_RESERVATION_STATUSES = ("reserved", "completed")

REFERENCE_PATTERN = "^sim_pay_[0-9a-f]{32}$"

ACCOUNT_REF_PATTERN = "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"


class ReferenceOwnershipPreconditionFailed(RuntimeError):
    """A precondition for reference ownership was not met.

    Raised before anything is created or granted, so a refusal
    leaves the database exactly as it was.
    """


def _quoted(values) -> str:
    return ", ".join(f"'{value}'" for value in values)


def _columns(values) -> str:
    return ", ".join(values)


def check_preconditions(bind) -> None:
    """Refuse unless the database is the one this expects.

    Every check is a thing that would make the end state wrong
    rather than merely unexpected, so each one is a refusal.
    """

    def scalar(query, **params):
        return bind.execute(sa.text(query), params).scalar_one()

    # 1. Neither new table may already exist. A name collision
    #    would mean something else owns that name, and granting
    #    on it would be granting on someone else's object.
    for table in (ACCOUNTS_TABLE, REGISTRY_TABLE):
        if scalar(
            "SELECT count(*) FROM pg_catalog.pg_tables "
            "WHERE schemaname = :schema AND tablename = :table",
            schema=SCHEMA,
            table=table,
        ):
            raise ReferenceOwnershipPreconditionFailed(
                f"{SCHEMA}.{table} already exists. This "
                "migration creates it and would otherwise grant "
                "privileges on an object it did not define."
            )

    # 2. The tables being referenced must exist and be owned by
    #    the migrator, because the trigger and both foreign keys
    #    attach to them.
    for table in (ATTEMPTS_TABLE, ORGANIZATIONS_TABLE):
        owner = bind.execute(
            sa.text(
                "SELECT tableowner FROM pg_catalog.pg_tables "
                "WHERE schemaname = :schema "
                "AND tablename = :table"
            ),
            {"schema": SCHEMA, "table": table},
        ).scalar_one_or_none()

        if owner is None:
            raise ReferenceOwnershipPreconditionFailed(
                f"{SCHEMA}.{table} is absent. Reference "
                "ownership attaches to it."
            )

        if owner != MIGRATOR_ROLE:
            raise ReferenceOwnershipPreconditionFailed(
                f"{SCHEMA}.{table} is owned by {owner!r}, not "
                f"{MIGRATOR_ROLE!r}. A trigger created by a "
                "non-owner would be a privilege escalation "
                "waiting to be found."
            )

    # 3. The runtime role must exist. Its privileges are being
    #    narrowed, and a missing grantee would leave the
    #    narrowing silently unapplied.
    if not scalar(
        "SELECT count(*) FROM pg_catalog.pg_roles "
        "WHERE rolname = :role",
        role=RUNTIME_ROLE,
    ):
        raise ReferenceOwnershipPreconditionFailed(
            f"Role {RUNTIME_ROLE!r} does not exist. It is "
            "created and managed by the operator, never by a "
            "migration."
        )

    # 4. No role may hold BYPASSRLS. The registry's tenant
    #    policy is part of how the trigger fails closed, and an
    #    exempt role would quietly remove that.
    exempt = [
        name
        for name, in bind.execute(
            sa.text(
                "SELECT rolname FROM pg_catalog.pg_roles "
                "WHERE rolbypassrls AND NOT rolsuper "
                "ORDER BY rolname"
            )
        ).fetchall()
    ]

    if exempt:
        raise ReferenceOwnershipPreconditionFailed(
            "These roles hold BYPASSRLS and would not be "
            f"constrained by the registry's tenant policy: "
            f"{exempt}."
        )

    # 5. Stage-two row-level security must already be applied to
    #    payment_attempts. The registry is stage three of the
    #    same staged rollout, and enabling it against an
    #    unprotected parent would describe a protection that is
    #    not there.
    protected = scalar(
        "SELECT c.relrowsecurity FROM pg_catalog.pg_class c "
        "JOIN pg_catalog.pg_namespace n "
        "ON n.oid = c.relnamespace "
        "WHERE n.nspname = :schema AND c.relname = :table",
        schema=SCHEMA,
        table=ATTEMPTS_TABLE,
    )

    if not protected:
        raise ReferenceOwnershipPreconditionFailed(
            f"{SCHEMA}.{ATTEMPTS_TABLE} does not have row level "
            "security enabled. Stage two (f2c7a419e8d3) must be "
            "applied before this stage."
        )

    # 6. Both reservation CHECK constraints must be present
    #    under the names this migration replaces. Replacing a
    #    constraint that is not there would silently widen
    #    nothing while appearing to succeed.
    for name in (
        RESERVATION_STATUS_CHECK,
        RESERVATION_MAPPING_CHECK,
    ):
        if not scalar(
            "SELECT count(*) FROM pg_catalog.pg_constraint c "
            "JOIN pg_catalog.pg_class t ON t.oid = c.conrelid "
            "JOIN pg_catalog.pg_namespace n "
            "ON n.oid = t.relnamespace "
            "WHERE n.nspname = :schema "
            "AND t.relname = :table "
            "AND c.conname = :name "
            "AND c.contype = 'c'",
            schema=SCHEMA,
            table=RESERVATIONS_TABLE,
            name=name,
        ):
            raise ReferenceOwnershipPreconditionFailed(
                f"{SCHEMA}.{RESERVATIONS_TABLE} has no CHECK "
                f"named {name!r}. This migration replaces it."
            )

    # 7. Every reference that already exists must be
    #    representable in the registry, because upgrade()
    #    backfills a claim for each one. A reference the registry
    #    could not accept would leave an attempt holding a
    #    reference the trigger will later refuse to re-state,
    #    which is a silent trap rather than an error.
    unrepresentable = bind.execute(
        sa.text(
            "SELECT count(*) FROM "
            f"{SCHEMA}.{ATTEMPTS_TABLE} "
            "WHERE provider_payment_id IS NOT NULL "
            "AND (provider_code <> :provider "
            "OR provider_payment_id !~ :pattern)"
        ),
        {
            "provider": SANDBOX_PROVIDER_CODE,
            "pattern": REFERENCE_PATTERN,
        },
    ).scalar_one()

    if unrepresentable:
        raise ReferenceOwnershipPreconditionFailed(
            f"{unrepresentable} payment attempt(s) hold a "
            "provider reference the ownership registry cannot "
            "describe. Each one needs a reviewed decision; this "
            "migration will not guess."
        )


def account_checks() -> tuple[tuple[str, str], ...]:
    """The CHECK constraints on provider_accounts."""

    return (
        (
            "provider_code_sandbox_only",
            f"provider_code = '{SANDBOX_PROVIDER_CODE}'",
        ),
        (
            "environment_sandbox_only",
            f"environment = '{SANDBOX_ENVIRONMENT}'",
        ),
        (
            "account_ref_format",
            f"provider_account_ref ~ '{ACCOUNT_REF_PATTERN}'",
        ),
        (
            "status_valid",
            "status IN ('active', 'suspended')",
        ),
        (
            "status_timestamp_match",
            "("
            "status = 'active' AND suspended_at IS NULL"
            ") OR ("
            "status = 'suspended' AND suspended_at IS NOT NULL"
            ")",
        ),
        (
            "payment_scenario_valid",
            f"payment_scenario IN ({_quoted(SANDBOX_SCENARIOS)})",
        ),
        (
            "refund_scenario_valid",
            f"refund_scenario IN ({_quoted(SANDBOX_SCENARIOS)})",
        ),
    )


def registry_checks() -> tuple[tuple[str, str], ...]:
    """The CHECK constraints on payment_reference_registry."""

    return (
        (
            "state_valid",
            f"state IN ({_quoted(REGISTRY_STATES)})",
        ),
        # Mirrors RegistrySnapshot.__post_init__ exactly, so the
        # pure policy and the schema cannot disagree about what
        # an owner means.
        (
            "owner_matches_state",
            "("
            "state = 'unclaimed' AND owner_attempt_id IS NULL"
            ") OR ("
            "state IN ('claimed', 'retired') "
            "AND owner_attempt_id IS NOT NULL"
            ")",
        ),
        (
            "retired_timestamp_match",
            "("
            "state = 'retired' AND retired_at IS NOT NULL"
            ") OR ("
            "state <> 'retired' AND retired_at IS NULL"
            ")",
        ),
        (
            "provider_code_sandbox_only",
            f"provider_code = '{SANDBOX_PROVIDER_CODE}'",
        ),
        (
            "reference_format",
            f"provider_payment_id ~ '{REFERENCE_PATTERN}'",
        ),
    )


def account_check_names() -> tuple[str, ...]:
    """The CHECK names as PostgreSQL stores them.

    The naming convention lives in ``app/core/model_base.py`` and
    Alembic applies it to ``op.create_table``, so these are
    derived rather than restated; a test compares them with the
    constraints the database actually holds.
    """

    return tuple(
        f"ck_{ACCOUNTS_TABLE}_{name}"
        for name, _ in account_checks()
    )


def registry_check_names() -> tuple[str, ...]:
    return tuple(
        f"ck_{REGISTRY_TABLE}_{name}"
        for name, _ in registry_checks()
    )


def trigger_function_sql() -> str:
    """The ownership assertion, as it is installed.

    Fully qualified names and a pinned ``search_path``, because a
    trigger function that resolved a table name through a
    caller-influenced search path would be assertable away.

    SECURITY INVOKER, deliberately: the registry row must be
    visible to the identity performing the write, so a write
    without a bound tenant context is refused rather than
    silently permitted by a definer's wider view.
    """

    return (
        f"CREATE FUNCTION {SCHEMA}.{FUNCTION_NAME}() "
        "RETURNS trigger "
        "LANGUAGE plpgsql "
        "SECURITY INVOKER "
        "SET search_path = pg_catalog "
        "AS $ownership$ "
        "DECLARE claimed_owner uuid; "
        "BEGIN "
        "  IF NEW.provider_payment_id IS NULL THEN "
        "    RETURN NEW; "
        "  END IF; "
        "  SELECT registry.owner_attempt_id "
        "    INTO claimed_owner "
        f"    FROM {SCHEMA}.{REGISTRY_TABLE} AS registry "
        "   WHERE registry.organization_id = NEW.organization_id "
        "     AND registry.provider_code = NEW.provider_code "
        "     AND registry.provider_payment_id "
        "         = NEW.provider_payment_id "
        "     AND registry.state = 'claimed'; "
        "  IF claimed_owner IS NULL THEN "
        "    RAISE EXCEPTION "
        "      'provider payment reference is not claimed in "
        "the ownership registry' "
        "      USING ERRCODE = 'integrity_constraint_violation'; "
        "  END IF; "
        "  IF claimed_owner <> NEW.id THEN "
        "    RAISE EXCEPTION "
        "      'provider payment reference is claimed by "
        "another payment attempt' "
        "      USING ERRCODE = 'integrity_constraint_violation'; "
        "  END IF; "
        "  RETURN NEW; "
        "END; "
        "$ownership$"
    )


def function_revoke_sql() -> str:
    """Take back what CREATE FUNCTION gave away.

    PostgreSQL grants ``EXECUTE`` on a new function to ``PUBLIC``
    by default, so creating this one handed the privilege to
    every role in the cluster -- including the two that hold
    nothing else in the database at all. The privilege gate
    caught it, which is the gate working;
    ``PAYMENT_REFERENCE_TRUSTED_WRITER_GATE.md`` section 6 says
    the rule outright: do not grant function EXECUTE to PUBLIC
    by default.

    Revoking it does **not** break the trigger. Measured against
    PostgreSQL 18.4 in the attested lab: with ``EXECUTE``
    revoked from ``PUBLIC``, ``payflow_runtime`` still has a
    claimed reference accepted and an unclaimed one refused by
    this exact function. A trigger function is invoked by the
    trigger mechanism, and the privilege is checked when the
    trigger is created rather than each time it fires.
    """

    return (
        f"REVOKE ALL ON FUNCTION {SCHEMA}.{FUNCTION_NAME}() "
        "FROM PUBLIC"
    )


def trigger_sql() -> str:
    return (
        f"CREATE TRIGGER {TRIGGER_NAME} "
        "BEFORE INSERT OR UPDATE OF provider_payment_id "
        f"ON {SCHEMA}.{ATTEMPTS_TABLE} "
        "FOR EACH ROW "
        f"EXECUTE FUNCTION {SCHEMA}.{FUNCTION_NAME}()"
    )


def grant_statements() -> tuple[str, ...]:
    """Every privilege statement this migration issues."""

    return (
        # provider_accounts: read-only for the runtime.
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"{SCHEMA}.{ACCOUNTS_TABLE} "
        f"FROM PUBLIC, {RUNTIME_ROLE}",
        f"GRANT SELECT ({_columns(ACCOUNT_SELECT_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{ACCOUNTS_TABLE} "
        f"TO {RUNTIME_ROLE}",
        # payment_reference_registry: claim and read. No UPDATE,
        # so a claim is permanent; no DELETE, so ownership
        # evidence cannot be erased by the application.
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"{SCHEMA}.{REGISTRY_TABLE} "
        f"FROM PUBLIC, {RUNTIME_ROLE}",
        f"GRANT SELECT ({_columns(REGISTRY_SELECT_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{REGISTRY_TABLE} "
        f"TO {RUNTIME_ROLE}",
        f"GRANT INSERT ({_columns(REGISTRY_INSERT_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{REGISTRY_TABLE} "
        f"TO {RUNTIME_ROLE}",
    )


def narrowing_statements() -> tuple[str, ...]:
    """The two narrowings on payment_attempts.

    Separated from grant_statements so the privilege audit can
    name them individually: one converts a table-level INSERT to
    a column list, the other removes the reference write.
    """

    return (
        f"REVOKE INSERT ON TABLE {SCHEMA}.{ATTEMPTS_TABLE} "
        f"FROM {RUNTIME_ROLE}",
        f"GRANT INSERT ({_columns(ATTEMPT_INSERT_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{ATTEMPTS_TABLE} "
        f"TO {RUNTIME_ROLE}",
        "REVOKE UPDATE (provider_payment_id) "
        f"ON TABLE {SCHEMA}.{ATTEMPTS_TABLE} "
        f"FROM {RUNTIME_ROLE}",
    )


def reservation_statements() -> tuple[str, ...]:
    """Replace the two reservation CHECK constraints.

    Dropped and recreated rather than altered, because
    PostgreSQL has no ALTER for a CHECK expression. Both
    statements run in the migration's own transaction, so the
    table is never left without its constraint.
    """

    return (
        f"ALTER TABLE {SCHEMA}.{RESERVATIONS_TABLE} "
        f"DROP CONSTRAINT {RESERVATION_STATUS_CHECK}",
        f"ALTER TABLE {SCHEMA}.{RESERVATIONS_TABLE} "
        f"ADD CONSTRAINT {RESERVATION_STATUS_CHECK} "
        f"CHECK (status IN ({_quoted(RESERVATION_STATUSES)}))",
        f"ALTER TABLE {SCHEMA}.{RESERVATIONS_TABLE} "
        f"DROP CONSTRAINT {RESERVATION_MAPPING_CHECK}",
        f"ALTER TABLE {SCHEMA}.{RESERVATIONS_TABLE} "
        f"ADD CONSTRAINT {RESERVATION_MAPPING_CHECK} "
        "CHECK ("
        "(status = 'completed' AND attempt_number IS NOT NULL) "
        "OR (status <> 'completed' "
        "AND attempt_number IS NULL))",
    )


def legacy_reservation_statements() -> tuple[str, ...]:
    """Restore exactly what e4b3c1a8d205 created."""

    return (
        f"ALTER TABLE {SCHEMA}.{RESERVATIONS_TABLE} "
        f"DROP CONSTRAINT {RESERVATION_STATUS_CHECK}",
        f"ALTER TABLE {SCHEMA}.{RESERVATIONS_TABLE} "
        f"ADD CONSTRAINT {RESERVATION_STATUS_CHECK} "
        "CHECK (status IN "
        f"({_quoted(LEGACY_RESERVATION_STATUSES)}))",
        f"ALTER TABLE {SCHEMA}.{RESERVATIONS_TABLE} "
        f"DROP CONSTRAINT {RESERVATION_MAPPING_CHECK}",
        f"ALTER TABLE {SCHEMA}.{RESERVATIONS_TABLE} "
        f"ADD CONSTRAINT {RESERVATION_MAPPING_CHECK} "
        "CHECK ("
        "(status = 'reserved' AND attempt_number IS NULL) "
        "OR (status = 'completed' "
        "AND attempt_number IS NOT NULL))",
    )


def rls_statements() -> tuple[str, ...]:
    """Stage three of the staged row-level-security rollout.

    ``FORCE ROW LEVEL SECURITY`` is deliberately not set, for the
    same reason stages one and two did not set it: the migrator
    owns these tables and must be able to provision accounts and
    inspect ownership without binding a tenant.
    """

    statements = []

    for table in (ACCOUNTS_TABLE, REGISTRY_TABLE):
        statements.append(
            f"ALTER TABLE {SCHEMA}.{table} "
            "ENABLE ROW LEVEL SECURITY"
        )
        statements.append(
            f"CREATE POLICY {POLICY} ON {SCHEMA}.{table} "
            "FOR ALL TO PUBLIC "
            f"USING ({TENANT_PREDICATE}) "
            f"WITH CHECK ({TENANT_PREDICATE})"
        )

    return tuple(statements)


def _backfill_sql() -> str:
    """Claim a registry row for every reference already stored.

    The precondition check has already refused anything this
    cannot describe, so this either inserts an exact claim for
    each existing reference or inserts nothing at all.
    """

    return (
        f"INSERT INTO {SCHEMA}.{REGISTRY_TABLE} "
        "(organization_id, provider_code, provider_payment_id, "
        "state, owner_attempt_id) "
        "SELECT organization_id, provider_code, "
        "provider_payment_id, 'claimed', id "
        f"FROM {SCHEMA}.{ATTEMPTS_TABLE} "
        "WHERE provider_payment_id IS NOT NULL"
    )


def upgrade() -> None:
    bind = op.get_bind()

    check_preconditions(bind)

    op.create_table(
        ACCOUNTS_TABLE,
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column("provider_code", sa.String(32), nullable=False),
        sa.Column(
            "provider_account_ref",
            sa.String(128),
            nullable=False,
        ),
        sa.Column("environment", sa.String(16), nullable=False),
        sa.Column(
            "status",
            sa.String(16),
            nullable=False,
            server_default=sa.text("'active'"),
        ),
        sa.Column(
            "payment_scenario",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'success'"),
        ),
        sa.Column(
            "refund_scenario",
            sa.String(32),
            nullable=False,
            server_default=sa.text("'success'"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "suspended_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.PrimaryKeyConstraint(
            "organization_id",
            "provider_code",
            name=f"pk_{ACCOUNTS_TABLE}",
        ),
        sa.UniqueConstraint(
            "organization_id",
            "provider_code",
            "provider_account_ref",
            name=f"uq_{ACCOUNTS_TABLE}_account",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            [f"{SCHEMA}.{ORGANIZATIONS_TABLE}.id"],
            name=f"fk_{ACCOUNTS_TABLE}_organization",
            ondelete="RESTRICT",
        ),
        *(
            sa.CheckConstraint(expression, name=name)
            for name, expression in account_checks()
        ),
        schema=SCHEMA,
    )

    op.create_table(
        REGISTRY_TABLE,
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            nullable=False,
        ),
        sa.Column("provider_code", sa.String(32), nullable=False),
        sa.Column(
            "provider_payment_id",
            sa.String(128),
            nullable=False,
        ),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column(
            "owner_attempt_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
        ),
        sa.Column(
            "claimed_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "retired_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.PrimaryKeyConstraint(
            "organization_id",
            "provider_code",
            "provider_payment_id",
            name=f"pk_{REGISTRY_TABLE}",
        ),
        sa.UniqueConstraint(
            "provider_code",
            "provider_payment_id",
            name=f"uq_{REGISTRY_TABLE}_global",
        ),
        sa.UniqueConstraint(
            "organization_id",
            "owner_attempt_id",
            name=f"uq_{REGISTRY_TABLE}_owner",
        ),
        *(
            sa.CheckConstraint(expression, name=name)
            for name, expression in registry_checks()
        ),
        schema=SCHEMA,
    )

    # Deferred, so the registry claim can be written before the
    # attempt row the trigger will check it against. Enforced in
    # full at COMMIT.
    op.execute(
        f"ALTER TABLE {SCHEMA}.{REGISTRY_TABLE} "
        f"ADD CONSTRAINT fk_{REGISTRY_TABLE}_tenant_attempt "
        "FOREIGN KEY (organization_id, owner_attempt_id) "
        f"REFERENCES {SCHEMA}.{ATTEMPTS_TABLE} "
        "(organization_id, id) "
        "ON DELETE RESTRICT "
        "DEFERRABLE INITIALLY DEFERRED"
    )

    op.execute(trigger_function_sql())

    # Immediately after creation and before the trigger exists,
    # so the privilege is never held by anyone for any window a
    # concurrent session could use.
    op.execute(function_revoke_sql())

    op.execute(trigger_sql())

    for statement in rls_statements():
        op.execute(statement)

    for statement in grant_statements():
        op.execute(statement)

    for statement in narrowing_statements():
        op.execute(statement)

    for statement in reservation_statements():
        op.execute(statement)

    # Last, so a failure anywhere above leaves no rows behind.
    op.execute(_backfill_sql())


def downgrade() -> None:
    bind = op.get_bind()

    claims = bind.execute(
        sa.text(f"SELECT count(*) FROM {SCHEMA}.{REGISTRY_TABLE}")
    ).scalar_one()

    if claims:
        raise ReferenceOwnershipPreconditionFailed(
            f"{claims} provider reference claim(s) exist. "
            "Dropping the registry would discard the only record "
            "of which attempt owns which provider object, and "
            "would leave attempts holding references nothing "
            "accounts for."
        )

    widened = bind.execute(
        sa.text(
            "SELECT count(*) FROM "
            f"{SCHEMA}.{RESERVATIONS_TABLE} "
            "WHERE status NOT IN "
            "('reserved', 'completed')"
        )
    ).scalar_one()

    if widened:
        raise ReferenceOwnershipPreconditionFailed(
            f"{widened} attempt reservation(s) hold a status "
            "the earlier vocabulary cannot express. Narrowing "
            "the CHECK would make those rows unstorable, and "
            "rewriting them would destroy the record of a "
            "refused or unresolved provider call."
        )

    for statement in legacy_reservation_statements():
        op.execute(statement)

    op.execute(
        f"DROP TRIGGER {TRIGGER_NAME} "
        f"ON {SCHEMA}.{ATTEMPTS_TABLE}"
    )

    op.execute(f"DROP FUNCTION {SCHEMA}.{FUNCTION_NAME}()")

    for table in (REGISTRY_TABLE, ACCOUNTS_TABLE):
        op.execute(f"DROP POLICY {POLICY} ON {SCHEMA}.{table}")
        op.execute(
            f"ALTER TABLE {SCHEMA}.{table} "
            "DISABLE ROW LEVEL SECURITY"
        )

    op.drop_table(REGISTRY_TABLE, schema=SCHEMA)
    op.drop_table(ACCOUNTS_TABLE, schema=SCHEMA)

    # Restore exactly what b2c1f20a7d31 granted, so a downgrade
    # returns the privilege matrix to its previous state rather
    # than to something merely similar.
    op.execute(
        "REVOKE INSERT "
        f"({_columns(ATTEMPT_INSERT_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{ATTEMPTS_TABLE} "
        f"FROM {RUNTIME_ROLE}"
    )

    op.execute(
        f"GRANT INSERT ON TABLE {SCHEMA}.{ATTEMPTS_TABLE} "
        f"TO {RUNTIME_ROLE}"
    )

    op.execute(
        "GRANT UPDATE "
        f"({_columns(LEGACY_ATTEMPT_UPDATE_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{ATTEMPTS_TABLE} "
        f"TO {RUNTIME_ROLE}"
    )
