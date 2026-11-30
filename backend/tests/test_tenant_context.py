"""Offline guards for the tenant context and its policies.

No database. The policy expression, the migration's statements
and the module's own validation are all checkable without one,
and they are the parts that must not drift.
"""

import ast
import importlib.util
import pathlib
import re

import pytest

from app.core.tenant_context import (
    TENANT_PREDICATE,
    TENANT_SETTING,
    TenantContextError,
    bind_tenant,
)

from tests._source_inspection import (
    code_without_prose,
    imported_modules,
)


BACKEND = pathlib.Path(__file__).resolve().parents[1]

MIGRATION_FILE = (
    BACKEND
    / "alembic"
    / "versions"
    / "e5b31d7a90c4_tenant_row_level_security.py"
)

STAGE_TWO_FILE = (
    BACKEND
    / "alembic"
    / "versions"
    / "f2c7a419e8d3_tenant_rls_stage_two.py"
)

CONTEXT_FILE = BACKEND / "app" / "core" / "tenant_context.py"

ACCESS_FILE = (
    BACKEND / "app" / "services" / "organization_access.py"
)

RBAC_FILE = (
    BACKEND / "app" / "services" / "organization_rbac.py"
)

AUDIT_SERVICE_FILE = (
    BACKEND / "app" / "services" / "payment_audit.py"
)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def migration():
    return _load(
        "tenant_rls_migration_under_test",
        MIGRATION_FILE,
    )


def stage_two():
    return _load(
        "tenant_rls_stage_two_under_test",
        STAGE_TWO_FILE,
    )


def checkout_migration():
    """Phase 7G.16's one deliberately excluded table.

    Loaded for its own ``EXCLUDED_TABLES``, so the
    classification check reads the migration's declaration
    rather than a copy of it.
    """

    return _load(
        "checkout_sessions_migration_under_test",
        BACKEND
        / "alembic"
        / "versions"
        / "c5d9b02e8a14_checkout_sessions.py",
    )


def stage_four():
    """Phase 7G.17's refund ledger.

    Covered, unlike `checkout_sessions`. The exclusion there was
    specific to a table whose token establishes the tenant; a
    refund is reached only after a principal has proved one.
    """

    return _load(
        "tenant_rls_stage_four_under_test",
        BACKEND
        / "alembic"
        / "versions"
        / "b4e8c2f71a05_payment_refunds.py",
    )


def stage_five():
    """Phase 7G.18's refund rate limiter.

    Covered, like the ledger it protects. The limiter's counters
    are tenant state: a decision made from another tenant's rows
    would be an isolation hole, and a tenant able to fill
    another's bucket could deny them refunds.

    Loaded for its own ``RLS_TABLES``, so this reads the list the
    migration applies rather than a copy of it.
    """

    return _load(
        "tenant_rls_stage_five_under_test",
        BACKEND
        / "alembic"
        / "versions"
        / "f2c9a47e81d3_refund_throttle_store.py",
    )


def stage_six():
    """Phase 7G.19's rename of the stage-five table.

    The limiter table was generalised from
    ``refund_throttle_attempts`` to
    ``request_throttle_attempts`` so four more surfaces could use
    it. The policy was not re-created: ``ALTER TABLE RENAME``
    carries it over, which the phase measured before writing the
    migration.

    This module is loaded for two lists. ``RLS_TABLES`` is the
    current name, and ``RENAMED_FROM`` is the old one, which
    :func:`protected_tables` subtracts. Migration
    ``f2c9a47e81d3`` still names the old table and is history: it
    is not rewritten, so the rename is recorded in the migration
    that performed it.
    """

    return _load(
        "tenant_rls_stage_six_under_test",
        BACKEND
        / "alembic"
        / "versions"
        / "b7e4c9a21f58_rename_request_throttle.py",
    )


def source_rename():
    """Phase 7G.19's rename of the tenant-LESS throttle table.

    ``login_throttle_attempts`` became
    ``source_throttle_attempts`` so the hosted checkout's
    pre-resolution counters could live beside the login
    counters. It stays excluded from the tenant policy, and the
    migration declares that exclusion itself: a row there names
    no tenant, so there is nothing for a predicate to confine it
    to.
    """

    return _load(
        "tenant_rls_source_rename_under_test",
        BACKEND
        / "alembic"
        / "versions"
        / "c9f1d38e7b42_rename_source_throttle.py",
    )


def stage_three():
    """Phase 7G.15's two tenant-owned tables.

    A module with its own ``RLS_TABLES`` attribute, so the
    classification check reads the same list the migration
    applies rather than a copy of it.
    """

    module = _load(
        "tenant_rls_stage_three_under_test",
        BACKEND
        / "alembic"
        / "versions"
        / "b8f3d41c7a29_payment_reference_ownership.py",
    )

    module.RLS_TABLES = (
        module.REGISTRY_TABLE,
        module.ACCOUNTS_TABLE,
    )

    return module


def protected_tables():
    """The union of all six rollout stages.

    Stage six renamed stage five's table rather than adding one,
    so its ``RENAMED_FROM`` is subtracted. Without that this
    would report a table that no longer exists, and every
    live-database assertion built on it would look for it.
    """

    return tuple(
        sorted(
            (
                set(migration().RLS_TABLES)
                | set(stage_two().RLS_TABLES)
                | set(stage_three().RLS_TABLES)
                | set(stage_four().RLS_TABLES)
                | set(stage_five().RLS_TABLES)
                | set(stage_six().RLS_TABLES)
            )
            - set(stage_six().RENAMED_FROM)
        )
    )


# ---------------------------------------------------------------
# The predicate is one expression, declared once
# ---------------------------------------------------------------


def test_the_migration_uses_the_modules_predicate():
    """One expression, so the two cannot disagree."""

    module = migration()

    assert module.TENANT_PREDICATE == TENANT_PREDICATE
    assert module.TENANT_SETTING == TENANT_SETTING


def test_the_predicate_tolerates_an_unset_setting():
    """`current_setting(name, true)` rather than the one-arg form.

    The one-argument form raises 42704 when the setting was never
    set, which would make the first statement on a fresh
    connection fail differently from every later one.
    """

    assert f"current_setting('{TENANT_SETTING}', true)" in (
        TENANT_PREDICATE
    )


def test_the_predicate_maps_the_empty_string_to_null():
    assert "NULLIF(" in TENANT_PREDICATE


def test_the_predicate_casts_to_uuid():
    """So a non-UUID context cannot match by string comparison."""

    assert TENANT_PREDICATE.rstrip().endswith("::uuid")


def test_the_predicate_compares_the_tenant_column():
    assert TENANT_PREDICATE.startswith("organization_id = ")


def test_the_setting_is_namespaced():
    """A customized option needs a prefix to be settable at all."""

    assert "." in TENANT_SETTING
    assert TENANT_SETTING.startswith("payflow.")


# ---------------------------------------------------------------
# The migration
# ---------------------------------------------------------------


def test_the_migration_follows_the_webhook_audit_grant():
    module = migration()

    assert module.revision == "e5b31d7a90c4"
    assert module.down_revision == "d9e2a73c48f1"


def test_stage_two_is_on_the_single_chain():
    """One head, and stage two is an ancestor of it.

    No longer "stage two IS the head": Phase 7G.14 adds a
    migration after it. The invariant this test exists for is
    that there is exactly one head and that stage two is on the
    path to it, so `alembic upgrade head` still applies both
    policy stages. The head's identity is pinned in exactly one
    place -- the test for the migration that currently is the
    head -- because a literal repeated across files is what
    `tests/_migration_head.py` was written to remove.
    """

    from alembic.config import Config
    from alembic.script import ScriptDirectory

    from tests import _migration_head as head

    one_head = head.single_head()

    scripts = ScriptDirectory.from_config(
        Config(str(head.BACKEND / "alembic.ini"))
    )

    ancestry = {
        revision.revision
        for revision in scripts.walk_revisions(
            base="base",
            head=one_head,
        )
    }

    assert "f2c7a419e8d3" in ancestry
    assert "e5b31d7a90c4" in ancestry


def test_stage_two_follows_stage_one():
    module = stage_two()

    assert module.revision == "f2c7a419e8d3"
    assert module.down_revision == "e5b31d7a90c4"


def test_both_stages_use_one_predicate():
    """Two migrations, one expression, compared in both."""

    one = migration()
    two = stage_two()

    assert one.TENANT_PREDICATE == TENANT_PREDICATE
    assert two.TENANT_PREDICATE == TENANT_PREDICATE
    assert two.TENANT_SETTING == TENANT_SETTING
    assert two.POLICY == one.POLICY


def test_stage_two_covers_exactly_what_stage_one_deferred():
    one = migration()
    two = stage_two()

    assert set(two.RLS_TABLES) == set(one.DEFERRED_TABLES)


def test_stage_two_refuses_before_stage_one():
    """Protecting the payment tables first would be worse.

    The idempotency records are what stop a retried request from
    becoming a second payment, so leaving them unprotected while
    the payment tables are protected is the more dangerous half
    uncovered.
    """

    module = stage_two()

    assert set(module.STAGE_ONE_TABLES) == set(
        migration().RLS_TABLES
    )

    code = code_without_prose(STAGE_TWO_FILE)

    assert "STAGE_ONE_TABLES" in code
    assert "relrowsecurity" in code


def test_stage_two_requires_the_tenant_qualified_keys():
    """Row-level security does not constrain a foreign key.

    PostgreSQL performs those checks internally without applying
    policies, so a row could reference a parent in another tenant
    as far as RLS is concerned. The composite keys are what
    prevent it, and the migration refuses to run without them.
    """

    module = stage_two()

    keys = {
        table: (constraint, columns)
        for table, constraint, columns in (
            module.REQUIRED_COMPOSITE_KEYS
        )
    }

    assert set(keys) == {
        "payment_attempts",
        "payment_attempt_transitions",
    }

    for constraint, columns in keys.values():
        assert columns[0] == "organization_id"
        assert len(columns) >= 2

    code = code_without_prose(STAGE_TWO_FILE)

    assert "REQUIRED_COMPOSITE_KEYS" in code
    assert "contype" in code


def test_stage_two_grants_nothing_and_creates_nothing():
    code = code_without_prose(STAGE_TWO_FILE)

    for forbidden in (
        "GRANT ",
        "REVOKE ",
        "CREATE TABLE",
        "CREATE INDEX",
        "CREATE ROLE",
        "ALTER ROLE",
        "FORCE ROW LEVEL SECURITY",
        "create_table",
        "add_column",
    ):
        assert forbidden not in code


def test_stage_two_enables_and_drops_symmetrically():
    module = stage_two()

    applied = module.policy_statements()
    dropped = module.drop_statements()

    assert len(applied) == 2 * len(module.RLS_TABLES)
    assert len(dropped) == len(applied)

    for table in module.RLS_TABLES:
        assert (
            f"ALTER TABLE payflow.{table} "
            "ENABLE ROW LEVEL SECURITY" in applied
        )
        assert (
            f"ALTER TABLE payflow.{table} "
            "DISABLE ROW LEVEL SECURITY" in dropped
        )
        assert any(
            s.startswith(
                f"CREATE POLICY tenant_scope ON payflow.{table} "
            )
            for s in applied
        )


def test_stage_two_names_no_role_in_a_policy():
    for statement in stage_two().policy_statements():
        assert " TO " not in statement


def test_the_migration_enables_and_creates_one_policy_each():
    module = migration()

    statements = module.policy_statements()

    assert len(statements) == 2 * len(module.RLS_TABLES)

    for table in module.RLS_TABLES:
        assert any(
            f"ALTER TABLE payflow.{table} ENABLE ROW LEVEL "
            "SECURITY" == statement
            for statement in statements
        ), table

        assert any(
            statement.startswith(
                f"CREATE POLICY tenant_scope ON payflow.{table} "
            )
            for statement in statements
        ), table


def test_every_policy_covers_reading_and_writing():
    module = migration()

    for statement in module.policy_statements():
        if not statement.startswith("CREATE POLICY"):
            continue

        assert "FOR ALL" in statement
        assert "USING (" in statement
        assert "WITH CHECK (" in statement

        # The same expression on both sides, so a row that cannot
        # be read cannot be written either.
        using = re.search(r"USING \((.*)\) WITH CHECK", statement)
        check = re.search(r"WITH CHECK \((.*)\)$", statement)

        assert using.group(1) == check.group(1)


def test_no_policy_names_a_role():
    """No TO clause, so the policy applies to PUBLIC.

    A role list would mean an identity added later got
    unrestricted access without anyone deciding to grant it.
    """

    module = migration()

    for statement in module.policy_statements():
        assert " TO " not in statement


def test_the_migration_grants_and_revokes_nothing():
    code = code_without_prose(MIGRATION_FILE)

    for forbidden in ("GRANT ", "REVOKE "):
        assert forbidden not in code


def test_the_migration_creates_no_schema_object():
    code = code_without_prose(MIGRATION_FILE)

    for forbidden in (
        "CREATE TABLE",
        "CREATE INDEX",
        "CREATE FUNCTION",
        "CREATE ROLE",
        "ALTER ROLE",
        "ADD COLUMN",
        "DROP COLUMN",
        "create_table",
        "add_column",
    ):
        assert forbidden not in code


def test_row_level_security_is_not_forced():
    """Forcing it would break the operator's own tooling.

    The table owner is the migrator, which must stay cross-tenant
    for migrations, pruning and incident inspection.
    """

    code = code_without_prose(MIGRATION_FILE)

    assert "FORCE ROW LEVEL SECURITY" not in code


def test_the_downgrade_reverses_exactly_the_upgrade():
    module = migration()

    drops = module.drop_statements()

    assert len(drops) == len(module.policy_statements())

    for table in module.RLS_TABLES:
        assert any(
            f"DROP POLICY IF EXISTS tenant_scope ON "
            f"payflow.{table}" == statement
            for statement in drops
        ), table

        assert any(
            f"ALTER TABLE payflow.{table} DISABLE ROW LEVEL "
            "SECURITY" == statement
            for statement in drops
        ), table


def test_the_stage_one_set_is_unchanged():
    """Stage two must not rewrite stage one's applied list."""

    module = migration()

    assert module.RLS_TABLES == (
        "payment_audit_events",
        "payment_idempotency_records",
        "payment_attempt_idempotency_records",
    )


def test_nothing_is_deferred_any_more():
    """Stage one's deferred list is now fully covered."""

    one = migration()
    two = stage_two()

    assert (
        set(one.DEFERRED_TABLES) - set(two.RLS_TABLES) == set()
    )


def test_the_protected_set_is_the_whole_payment_domain():
    """Every table under the tenant policy, enumerated exactly.

    Since Phase 7G.18 the set is the payment domain *plus* one
    operational table: the refund rate limiter's counters. The
    name is kept because the payment domain is still what the
    bulk of it is, and the one addition is called out below.
    """

    assert protected_tables() == (
        "payment_attempt_idempotency_records",
        "payment_attempt_transitions",
        "payment_attempts",
        "payment_audit_events",
        "payment_idempotency_records",
        "payment_orders",
        # Phase 7G.15, stage three.
        "payment_reference_registry",
        # Phase 7G.17, stage four. The refund ledger. Covered
        # rather than excluded: `checkout_sessions` is excluded
        # because its token establishes the tenant, which would
        # make a tenant predicate circular. A refund is reached
        # only after a principal has already proved a tenant.
        "payment_refunds",
        "provider_accounts",
        # Phase 7G.18, stage five; renamed by Phase 7G.19,
        # stage six. The rate limiter's counters for every
        # surface whose subject has an authorized tenant. NOT
        # payment data -- opaque bucket counts with no foreign
        # key to anything -- but tenant data, and therefore
        # covered: a rate-limit decision made from another
        # tenant's rows would be an isolation hole, and a tenant
        # able to fill another's bucket could deny them refunds
        # or checkouts entirely.
        #
        # Its tenant-less counterpart, `source_throttle_attempts`,
        # is deliberately NOT here: its rows name no tenant, so
        # there is nothing for a tenant predicate to confine them
        # to. See migration c9f1d38e7b42.
        "request_throttle_attempts",
    )


def test_every_tenant_table_is_classified():
    """No table is simply forgotten.

    Every table in the metadata is either protected, explicitly
    deferred, or explicitly excluded with a reason recorded in
    the migration's docstring. A table added later and listed
    nowhere fails here, which forces the decision to be made.
    """

    import app.models  # noqa: F401
    from app.core.model_base import Base

    module = migration()

    classified = (
        set(module.RLS_TABLES)
        | set(module.DEFERRED_TABLES)
        | set(module.EXCLUDED_TABLES)
        | set(stage_two().RLS_TABLES)
        | set(stage_three().RLS_TABLES)
        | set(stage_four().RLS_TABLES)
        | set(stage_five().RLS_TABLES)
        # Phase 7G.16 declares its exclusion in its own
        # migration. See `test_checkout_sessions_is_excluded`
        # below for why that table cannot be under a policy.
        | set(checkout_migration().EXCLUDED_TABLES)
        # Phase 7G.19 renamed both throttle tables. The new names
        # are classified by the migrations that performed the
        # renames -- one covered, one excluded -- and the old
        # names are subtracted, so this set describes the schema
        # that exists rather than the one the history describes.
        | set(stage_six().RLS_TABLES)
        | set(source_rename().EXCLUDED_TABLES)
    ) - (
        set(stage_six().RENAMED_FROM)
        | set(source_rename().RENAMED_FROM)
    )

    actual = {
        name.split(".")[-1]
        for name in Base.metadata.tables
    }

    assert actual - classified == set(), sorted(
        actual - classified
    )


def test_the_classifications_do_not_overlap():
    module = migration()

    protected = set(module.RLS_TABLES)
    deferred = set(module.DEFERRED_TABLES)
    excluded = set(module.EXCLUDED_TABLES)

    assert protected & deferred == set()
    assert protected & excluded == set()
    assert deferred & excluded == set()


def test_the_preconditions_refuse_a_nullable_tenant_column():
    """A tenant-less row would become invisible to everyone.

    Which is indistinguishable from data loss, so the migration
    refuses rather than enabling a policy over a nullable column.
    """

    code = code_without_prose(MIGRATION_FILE)

    assert "is_nullable" in code
    assert "rolbypassrls" in code
    assert "relowner" in code


def test_the_excluded_tables_include_the_resolution_inputs():
    """A policy on these would be circular.

    The context cannot be bound until they have been read, and
    they could not be read until it was bound.
    """

    module = migration()

    for table in (
        "organizations",
        "organization_memberships",
        "merchant_profiles",
        "provider_webhook_endpoints",
        "merchant_api_credentials",
    ):
        assert table in module.EXCLUDED_TABLES


def test_checkout_sessions_is_excluded():
    """The exclusion Phase 7G.16 added, and the reason.

    This is the table whose unguessable token *establishes* the
    tenant, so the lookup necessarily runs before any tenant is
    known. Under a policy it would match no row and the hosted
    checkout could never work at all --
    `provider_webhook_endpoints` is excluded for exactly this
    reason and is asserted beside it here.

    Two things make the exclusion safe, and both are asserted
    live in `tests/test_checkout_flow_postgres.py`:

    1. `session_token_sha256` is globally unique across every
       tenant, so there is no tenant predicate that could be
       wrong -- the digest selects one row or none, and the
       tenant is read out of that row.
    2. `fk_checkout_sessions_tenant_order` is tenant-qualified,
       so a session naming another tenant's order is unstorable
       rather than merely rejected.
    """

    module = checkout_migration()

    assert module.EXCLUDED_TABLES == ("checkout_sessions",)

    # The precedent it follows really is excluded too.
    assert (
        "provider_webhook_endpoints"
        in migration().EXCLUDED_TABLES
    )


def test_audit_events_is_excluded():
    """Its tenant column is nullable, and it is already unread."""

    module = migration()

    assert "audit_events" in module.EXCLUDED_TABLES
    assert "audit_events" not in module.RLS_TABLES


# ---------------------------------------------------------------
# Where the context is bound
# ---------------------------------------------------------------


def test_only_the_approved_modules_bind_a_tenant_context():
    """The property the second gate rests on.

    If a context could be bound from an identifier a request
    supplied, a policy comparing a row's tenant against it would
    be comparing the request to itself. So the set of binders is
    pinned, and adding a fourth is a deliberate edit that fails
    here first.
    """

    allowed = {
        "app/services/organization_access.py",
        "app/services/organization_rbac.py",
        "app/services/webhook_audit.py",
        "app/services/payment_transitions.py",
        # Phase 7G.15. Each of these binds only after an
        # authorization query has confirmed an active membership
        # for the organization, or -- for the two functions whose
        # docstrings require it -- from an organization the
        # caller has already established as trusted server
        # state, which is the same contract
        # payment_transitions.apply_transition carries.
        #
        # None of them binds from a request body, and no handler
        # in app/api/payments.py calls bind_tenant at all.
        "app/services/payment_initiation.py",
        "app/services/payment_status.py",
        "app/services/provider_event_processing.py",
        # Phase 7G.17. Binds only after
        # `authorize_principal` has confirmed the principal may
        # act in the organization, and the organization is a
        # parameter rather than a request field -- an API
        # credential naming another tenant is denied before the
        # bind is reached.
        "app/services/refunds.py",
        # Phase 7G.16.
        #
        # `checkout_sessions` binds after `authorize_principal`
        # has confirmed the principal may act on the tenant --
        # an active membership for a merchant user, the
        # credential's own organization for an API key. It
        # deliberately does NOT bind in
        # `resolve_checkout_session`, which has no tenant to bind
        # until the token has selected a row and performs no
        # policy-protected read.
        #
        # `merchant_overview` binds in `list_orders` only, after
        # the same authorization. Its other two listings read
        # tables that are not under a policy and therefore carry
        # their tenant predicate unconditionally instead.
        #
        # `payment_order_idempotency` is new to this list and is
        # the interesting one: it ALWAYS needed a bound context
        # and never bound one. It relied on
        # `get_accessible_organization` binding as a side effect
        # of its membership query, which was true and invisible,
        # and which stopped being true the moment a principal
        # without a membership query existed. See that module's
        # comment at the `bind_tenant` call.
        "app/services/checkout_sessions.py",
        "app/services/merchant_overview.py",
        "app/services/payment_order_idempotency.py",
        # Phase 7G.19. The rate limiter for order creation,
        # checkout creation and the hosted checkout.
        #
        # It binds from an `organization_id` ARGUMENT, never from
        # a request field, and every caller passes one that
        # authorization has already established: the credential's
        # own organization for the merchant API routes, and -- for
        # the hosted checkout -- the organization the presented
        # token selected, which `resolve_checkout_session` read
        # from the session row rather than from the request.
        #
        # It binds TWICE in one call: once before reading its own
        # counters, which are under the tenant policy, and again
        # after the commit that makes a throttled request's
        # counter durable, because that commit ends the
        # transaction the first bind was scoped to. The second
        # bind is here rather than in the route handlers for a
        # reason this very test exists to enforce: no app/api
        # module binds a tenant, so a request body can never
        # reach a bind.
        #
        # Its tenant-less counterpart does NOT appear here and
        # must not: `source_throttle_attempts` carries no tenant
        # column and no policy, so there is nothing to bind.
        "app/services/surface_throttle.py",
    }

    found = set()

    for path in (BACKEND / "app").rglob("*.py"):
        relative = path.relative_to(BACKEND).as_posix()

        if relative == "app/core/tenant_context.py":
            continue

        if "bind_tenant" in code_without_prose(path):
            found.add(relative)

    assert found == allowed, sorted(found)


def test_the_resolvers_bind_the_context():
    for path in (ACCESS_FILE, RBAC_FILE):
        code = code_without_prose(path)

        assert "bind_tenant" in code


def test_neither_resolver_binds_its_own_argument():
    """The property the second gate rests on, structurally.

    Both resolvers take `organization_id` from the caller. If
    either bound that parameter directly, a policy comparing a
    row's tenant against the context would be comparing the
    request against itself, and the gate would stop nothing.

    Both now bind a value their authorization query returned, so
    the context cannot be request-derived even if a predicate is
    later changed.
    """

    import ast

    for path in (ACCESS_FILE, RBAC_FILE):
        tree = ast.parse(path.read_text(encoding="utf-8-sig"))

        calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "bind_tenant"
        ]

        assert calls, path.name

        for call in calls:
            value = call.args[1]

            # `bind_tenant(db, organization_id)` is the form
            # this test exists to forbid.
            assert not (
                isinstance(value, ast.Name)
                and value.id == "organization_id"
            ), f"{path.name} binds its own argument"


def test_the_rbac_query_projects_the_tenant_it_authorizes():
    code = code_without_prose(RBAC_FILE)

    assert "Organization.id" in code
    assert "authorized_organization_id" in code


def test_the_audit_writers_bind_nothing_themselves():
    """A writer that declares its own tenant proves nothing.

    The WITH CHECK half of the policy would be comparing the row
    against a context derived from the same argument. Binding
    belongs to the authorization step, so a path that skipped it
    fails closed and becomes visible.
    """

    code = code_without_prose(AUDIT_SERVICE_FILE)

    assert "bind_tenant" not in code

    # It does use `require_tenant`, which is the opposite: an
    # assertion that someone else bound one, not a binding.
    assert "require_tenant" in code


def test_the_context_module_reaches_no_service():
    """It is a primitive, so nothing may make it a dependency."""

    reached = imported_modules(CONTEXT_FILE)

    for forbidden in (
        "app.services.organization_access",
        "app.services.organization_rbac",
        "app.services.payment_audit",
        "app.models",
    ):
        assert forbidden not in reached


def test_the_setting_is_never_formatted_from_a_value():
    """`set_config` with a bind parameter, not `SET LOCAL`.

    `SET LOCAL` takes no parameters, so using it would mean
    formatting a value into SQL text.
    """

    code = code_without_prose(CONTEXT_FILE)

    assert "set_config" in code
    assert "SET LOCAL" not in code


def test_the_module_exports_no_unused_abstraction():
    """Everything declared is used somewhere in the application.

    An unused helper in a security primitive is a liability: it
    looks reviewed and is not exercised by anything.
    """

    import app.core.tenant_context as module

    callables = {
        name
        for name in module.__all__
        if callable(getattr(module, name))
    }

    used = set()

    for path in (BACKEND / "app").rglob("*.py"):
        if path.name == "tenant_context.py":
            continue

        code = code_without_prose(path)

        used |= {name for name in callables if name in code}

    # Three are not called from application code, each for a
    # stated reason. Enumerated rather than waived, so a fourth
    # fails here. `tenant_scope` was such a fourth and was
    # removed rather than kept as a reviewed-looking no-op.
    expected_unused = {
        # Exercised by the test suite. It exists for one
        # transaction touching two tenants in turn, which no
        # application path does yet.
        "clear_tenant",
        # Raised inside this module and caught by callers, so it
        # is referenced as an exception type rather than called.
        "MissingTenantContext",
        # Called by `require_tenant`, which application code does
        # use, and directly by tests and operators.
        "current_tenant",
    }

    assert callables - used == expected_unused, sorted(
        callables - used
    )


def test_the_setting_is_transaction_local():
    """The third argument to `set_config` is the whole point.

    Without it the setting would be session-scoped and a pooled
    connection would carry one request's tenant into the next.
    """

    source = CONTEXT_FILE.read_text(encoding="utf-8")

    assert ":value, true)" in source


# ---------------------------------------------------------------
# The helper's own validation
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "candidate",
    ["*", "", "all", "not-a-uuid", None, 7, b"x", "%"],
)
def test_a_non_uuid_is_refused_before_it_reaches_sql(candidate):
    class Refuses:
        def execute(self, *args, **kwargs):
            raise AssertionError(
                "the value reached the database"
            )

    with pytest.raises(TenantContextError):
        bind_tenant(Refuses(), candidate)


def test_a_uuid_is_canonicalized():
    import uuid as uuid_module

    recorded = {}

    class Records:
        def execute(self, statement, params=None):
            recorded.update(params or {})

    value = uuid_module.uuid4()

    assert bind_tenant(Records(), value) == str(value)
    assert recorded["value"] == str(value)


def test_uppercase_and_braced_forms_are_accepted():
    """A caller may hold the identifier in another form."""

    import uuid as uuid_module

    class Accepts:
        def execute(self, statement, params=None):
            return None

    value = uuid_module.uuid4()

    for form in (
        str(value).upper(),
        "{" + str(value) + "}",
        value.hex,
    ):
        assert bind_tenant(Accepts(), form) == str(value)


def test_nothing_in_the_module_swallows_an_error():
    tree = ast.parse(CONTEXT_FILE.read_text(encoding="utf-8"))

    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler):
            continue

        body = ast.unparse(node)

        # The one handler re-raises as TenantContextError.
        assert "TenantContextError" in body
