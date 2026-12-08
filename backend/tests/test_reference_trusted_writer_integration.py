"""Phase 7G.4E.3C contract tests for the trusted writer integration.

These tests pin the facts that the integration design in
docs/PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md depends on.

They are offline. No database connection, provider call,
migration, privilege change or financial write occurs here.

Their purpose is to make the BLOCKED decision durable: if a
later change removes the blocker's cause, or weakens a
fail-closed property, a test here must fail.
"""

import importlib.util
import inspect as stdlib_inspect
import re
import uuid
from pathlib import Path

import pytest
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import object_mapper

from app.core.config import Settings
from app.models.payments import PaymentAttempt, PaymentOrder
from app.models.webhooks import VerifiedProviderEvent
from app.payments import reference_assignment_policy as policy
from app.payments.webhook_contracts import (
    SANDBOX_PROVIDER_CODE as INBOX_PROVIDER_CODE,
)
from app.payments.webhook_processing_policy import InboxLifecycle
from app.services.organization_rbac import (
    ALL_PERMISSIONS,
    ROLE_PERMISSIONS,
    permissions_for_role,
)
from app.services.payment_attempts import (
    SANDBOX_PROVIDER_CODE as CREATOR_PROVIDER_CODE,
)
from app.services.reference_assignment_boundary import (
    ReferenceAssignmentUnavailable,
    assign_sandbox_payment_reference,
)
from tests import _source_inspection as inspection


REPO_ROOT = Path(__file__).resolve().parents[2]
APP_DIR = REPO_ROOT / "backend" / "app"

DESIGN_DOC = (
    REPO_ROOT
    / "docs"
    / "PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md"
)

INBOX_STATUSES = frozenset({
    "received",
    "processed",
    "quarantined",
})


def app_sources():
    return sorted(APP_DIR.rglob("*.py"))


def reference(suffix="a" * 32):
    return "sim_pay_" + suffix


def identity(organization_id, suffix="a" * 32):
    return policy.ReferenceIdentity(
        organization_id=organization_id,
        provider_code=policy.SANDBOX_REFERENCE_PROVIDER,
        provider_payment_id=reference(suffix),
    )


def new_attempt(**overrides):
    """Construct exactly as create_sandbox_payment_attempt does."""
    values = {
        "id": uuid.uuid4(),
        "organization_id": uuid.uuid4(),
        "order_id": uuid.uuid4(),
        "attempt_number": 1,
        "amount_minor_units": 12500,
        "currency": "INR",
        "provider_code": CREATOR_PROVIDER_CODE,
        "provider_payment_id": None,
        "status": "created",
    }
    values.update(overrides)
    return PaymentAttempt(**values)


def unique_column_sets(model):
    return {
        frozenset(column.name for column in constraint.columns)
        for constraint in model.__table__.constraints
        if type(constraint).__name__ == "UniqueConstraint"
    }


# ---------------------------------------------------------------
# A. The boundary still fails closed
# ---------------------------------------------------------------


def test_boundary_fails_closed_on_well_formed_input():
    organization_id = uuid.uuid4()

    with pytest.raises(ReferenceAssignmentUnavailable):
        assign_sandbox_payment_reference(
            None,
            organization_id=organization_id,
            attempt_id=uuid.uuid4(),
            target=identity(organization_id),
        )


def test_boundary_fails_closed_when_replacing_a_reference():
    organization_id = uuid.uuid4()

    with pytest.raises(ReferenceAssignmentUnavailable):
        assign_sandbox_payment_reference(
            None,
            organization_id=organization_id,
            attempt_id=uuid.uuid4(),
            target=identity(organization_id, "b" * 32),
            expected_previous=identity(organization_id),
        )


@pytest.mark.parametrize(
    "database",
    [
        None,
        object(),
        "postgresql+psycopg://localhost/anything",
        {"autocommit": True},
    ],
)
def test_boundary_ignores_any_supplied_database_handle(database):
    """No db-like object can turn the boundary into a writer."""
    organization_id = uuid.uuid4()

    with pytest.raises(ReferenceAssignmentUnavailable):
        assign_sandbox_payment_reference(
            database,
            organization_id=organization_id,
            attempt_id=uuid.uuid4(),
            target=identity(organization_id),
        )


def test_boundary_accepts_no_trust_bearing_parameter():
    """A caller must have no way to assert its own authority."""
    parameters = stdlib_inspect.signature(
        assign_sandbox_payment_reference
    ).parameters

    assert set(parameters) == {
        "db",
        "organization_id",
        "attempt_id",
        "target",
        "expected_previous",
    }

    forbidden = (
        "trusted",
        "is_trusted",
        "principal",
        "actor",
        "actor_user_id",
        "role",
        "permission",
        "scope",
        "force",
        "override",
        "system",
    )

    for name in parameters:
        assert name not in forbidden, name


# ---------------------------------------------------------------
# B, C. Merchant RBAC is not provider authority
# ---------------------------------------------------------------


def test_no_reference_assignment_permission_exists():
    for permission in ALL_PERMISSIONS:
        assert "assign_reference" not in permission
        assert "reference" not in permission

    assert "payments.assign_reference" not in ALL_PERMISSIONS


def test_no_role_grants_reference_assignment():
    for role in ROLE_PERMISSIONS:
        for permission in permissions_for_role(role):
            assert "assign_reference" not in permission


def test_payments_create_holders_gain_no_assignment_authority():
    holders = [
        role
        for role in ROLE_PERMISSIONS
        if "payments.create" in permissions_for_role(role)
    ]

    # The permission exists and is held by real roles, so this
    # test is proving a conflation risk, not a vacuous case.
    assert holders

    organization_id = uuid.uuid4()

    for _ in holders:
        with pytest.raises(ReferenceAssignmentUnavailable):
            assign_sandbox_payment_reference(
                None,
                organization_id=organization_id,
                attempt_id=uuid.uuid4(),
                target=identity(organization_id),
            )


# ---------------------------------------------------------------
# D. The boundary is not wired into the application
# ---------------------------------------------------------------


def test_boundary_has_no_callers_in_application():
    """Still true after Phase 7G.15, and for a better reason.

    The boundary was disabled pending "trusted provenance,
    database permissions, transactional locking and
    compatibility". All four now exist -- and the boundary stays
    closed anyway, because the operation it guarded does not:
    a reference is written once, in the INSERT that creates the
    attempt, and no identity holds UPDATE on the column. There
    is no such thing as assigning a reference to an existing
    attempt.

    Compared over code with prose removed. Two modules now
    *explain* in a docstring why the boundary is permanently
    closed, and a raw text search counted that explanation as a
    caller -- the exact failure mode `_source_inspection`
    exists for.
    """

    boundary = (
        APP_DIR / "services" / "reference_assignment_boundary.py"
    )

    referencing = [
        path.name
        for path in app_sources()
        if path != boundary
        and "reference_assignment_boundary"
        in inspection.code_without_prose(path)
    ]

    assert referencing == []


def test_the_policy_is_wired_into_exactly_one_writer():
    """Changed by Phase 7G.15, deliberately.

    This test used to assert the pure policy had no writer at
    all, which was the correct property while no writer could
    establish provenance. Now exactly one does:
    `payment_initiation`, which claims a reference from an
    authenticated provider response.

    "Exactly one" is the property worth keeping. A second writer
    would mean two code paths deciding reference ownership, and
    the registry's guarantees rest on there being one.
    """

    policy_module = (
        APP_DIR / "payments" / "reference_assignment_policy.py"
    )

    boundary = (
        APP_DIR / "services" / "reference_assignment_boundary.py"
    )

    importers = sorted(
        path.name
        for path in app_sources()
        if path not in (policy_module, boundary)
        and "reference_assignment_policy"
        in inspection.code_without_prose(path)
    )

    assert importers == ["payment_initiation.py"]


def test_the_one_writer_does_not_call_the_disabled_boundary():
    source = inspection.code_without_prose(
        APP_DIR / "services" / "payment_initiation.py"
    )

    assert "assign_sandbox_payment_reference" not in source
    assert "reference_assignment_boundary" not in source


# ---------------------------------------------------------------
# E, F, G. ORM insert compatibility
# ---------------------------------------------------------------


def test_orm_insert_includes_explicit_provider_reference():
    """The creator's explicit None puts the column in the INSERT.

    SQLAlchemy includes a mapped column in the INSERT when the
    attribute is present in the instance dictionary, regardless
    of its value. The creator passes provider_payment_id=None,
    so the column is written explicitly.
    """
    attempt = new_attempt()
    state = sa_inspect(attempt)

    assert "provider_payment_id" in attempt.__dict__
    assert attempt.__dict__["provider_payment_id"] is None
    assert "provider_payment_id" not in state.unloaded


def test_orm_insert_omits_server_default_columns():
    attempt = new_attempt()
    state = sa_inspect(attempt)

    assert "created_at" not in attempt.__dict__
    assert "created_at" in state.unloaded


def test_omitting_the_keyword_would_omit_the_column():
    """Pins the Phase C remedy without applying it yet."""
    attempt = PaymentAttempt(
        id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        order_id=uuid.uuid4(),
        attempt_number=1,
        amount_minor_units=12500,
        currency="INR",
        provider_code=CREATOR_PROVIDER_CODE,
        status="created",
    )

    state = sa_inspect(attempt)

    assert "provider_payment_id" not in attempt.__dict__
    assert "provider_payment_id" in state.unloaded


def compiled_insert_for(instance):
    """Compile the INSERT for the instance's loaded columns.

    The loaded-attribute set is asserted separately above. This
    helper only renders SQL for that set. Wire-level
    confirmation is deferred to the lab-guarded test in
    test_reference_orm_insert_sql_postgres.py.
    """
    mapper = object_mapper(instance)

    values = {
        attribute.expression.name: instance.__dict__[attribute.key]
        for attribute in mapper.column_attrs
        if attribute.key in instance.__dict__
    }

    statement = instance.__table__.insert().values(**values)

    return str(
        statement.compile(dialect=postgresql.dialect())
    )


def test_compiled_insert_column_list_matches_mapper_state():
    sql = compiled_insert_for(new_attempt())

    assert "provider_payment_id" in sql
    assert "created_at" not in sql

    for column in (
        "organization_id",
        "order_id",
        "attempt_number",
        "amount_minor_units",
        "currency",
        "provider_code",
        "status",
    ):
        assert column in sql, column


# ---------------------------------------------------------------
# H, I, J. Tenant uniqueness and the registry foreign key
# ---------------------------------------------------------------


def test_payment_attempts_lacks_tenant_id_unique_constraint():
    """The registry composite FK cannot be created without it."""
    assert (
        frozenset({"organization_id", "id"})
        not in unique_column_sets(PaymentAttempt)
    )

    names = {
        constraint.name
        for constraint in PaymentAttempt.__table__.constraints
    }

    assert "uq_payment_attempts_tenant_id" not in names


def test_payment_orders_has_tenant_id_unique_constraint():
    assert (
        frozenset({"organization_id", "id"})
        in unique_column_sets(PaymentOrder)
    )


def test_the_reference_registry_now_exists():
    """Built by Phase 7G.15, with one name and one shape.

    This test used to assert the table's absence, which was the
    blocker's fifth cause. It now pins what was built, including
    that the two alternative names the design considered were
    not used -- one registry, under the name the approved design
    document specified.
    """

    from app.core.model_base import Base

    tables = set(Base.metadata.tables)

    assert "payflow.payment_reference_registry" in tables

    for rejected in (
        "payflow.reference_registry",
        "payflow.provider_reference_registry",
    ):
        assert rejected not in tables, rejected


def test_the_registry_has_the_three_uniqueness_properties():
    from app.models.payments import (
        PaymentReferenceRegistryEntry,
    )

    table = PaymentReferenceRegistryEntry.__table__

    primary = frozenset(
        column.name for column in table.primary_key
    )

    assert primary == frozenset(
        {
            "organization_id",
            "provider_code",
            "provider_payment_id",
        }
    )

    uniques = {
        frozenset(column.name for column in constraint.columns)
        for constraint in table.constraints
        if constraint.__class__.__name__ == "UniqueConstraint"
    }

    # Globally unique, so two tenants cannot claim one provider
    # reference, and one reference per attempt.
    assert (
        frozenset({"provider_code", "provider_payment_id"})
        in uniques
    )

    assert (
        frozenset({"organization_id", "owner_attempt_id"})
        in uniques
    )


def test_the_registry_key_is_tenant_qualified_and_deferred():
    """The deferral is load-bearing, not cosmetic.

    The claim must be written before the attempt the ownership
    trigger checks it against, while the foreign key points the
    other way. A deferred constraint satisfies both orders and
    is still enforced in full at COMMIT.
    """

    from app.models.payments import (
        PaymentReferenceRegistryEntry,
    )

    keys = [
        constraint
        for constraint in (
            PaymentReferenceRegistryEntry.__table__.constraints
        )
        if constraint.__class__.__name__
        == "ForeignKeyConstraint"
    ]

    assert len(keys) == 1

    constraint = keys[0]

    assert [column.name for column in constraint.columns] == [
        "organization_id",
        "owner_attempt_id",
    ]

    assert constraint.deferrable is True
    assert constraint.initially == "DEFERRED"


# ---------------------------------------------------------------
# K, L, M. Provider identity mismatch
# ---------------------------------------------------------------


def test_creator_and_inbox_provider_codes_are_distinct():
    assert CREATOR_PROVIDER_CODE == "sandbox"
    assert INBOX_PROVIDER_CODE == "sandbox_sim"
    assert CREATOR_PROVIDER_CODE != INBOX_PROVIDER_CODE


def test_reference_policy_rejects_the_creator_provider_code():
    with pytest.raises(ValueError):
        policy.ReferenceIdentity(
            organization_id=uuid.uuid4(),
            provider_code=CREATOR_PROVIDER_CODE,
            provider_payment_id=reference(),
        )


def test_inbox_schema_rejects_the_creator_provider_code():
    constraint = next(
        item
        for item in VerifiedProviderEvent.__table__.constraints
        if item.name == "ck_provider_event_inbox_sandbox_only"
    )

    assert "sandbox_sim" in str(constraint.sqltext)


def test_source_contains_no_silent_provider_code_mapping():
    """No alias, fallback or normalization may bridge the codes."""
    mapping_patterns = (
        re.compile(
            r"""['"]sandbox['"]\s*:\s*['"]sandbox_sim['"]"""
        ),
        re.compile(
            r"""['"]sandbox_sim['"]\s*:\s*['"]sandbox['"]"""
        ),
        re.compile(
            r"""\.replace\(\s*['"]sandbox['"]"""
        ),
        re.compile(
            r"""sandbox['"]\s*\+\s*['"]_sim"""
        ),
    )

    for path in app_sources():
        source = path.read_text(encoding="utf-8")

        for pattern in mapping_patterns:
            assert pattern.search(source) is None, (
                f"{path.name}: {pattern.pattern}"
            )


# ---------------------------------------------------------------
# N, O. Inbox lifecycle vocabulary
# ---------------------------------------------------------------


def test_inbox_lifecycle_matches_database_check_exactly():
    assert {
        member.value for member in InboxLifecycle
    } == INBOX_STATUSES

    constraint = next(
        item
        for item in VerifiedProviderEvent.__table__.constraints
        if item.name == "ck_provider_event_inbox_status_valid"
    )

    text = str(constraint.sqltext)

    for status in INBOX_STATUSES:
        assert f"'{status}'" in text, status


def test_review_pending_is_not_an_inbox_status():
    assert "review_pending" not in INBOX_STATUSES

    assert all(
        member.value != "review_pending"
        for member in InboxLifecycle
    )

    for path in app_sources():
        source = path.read_text(encoding="utf-8")
        assert "review_pending" not in source, path.name


# ---------------------------------------------------------------
# P. Deterministic lock ordering
# ---------------------------------------------------------------


def sort_key(item):
    return (
        item.organization_id.int,
        item.provider_code,
        item.provider_payment_id,
    )


@pytest.mark.parametrize(
    ("target_suffix", "previous_suffix"),
    [
        ("b" * 32, "a" * 32),
        ("a" * 32, "b" * 32),
    ],
)
def test_lock_order_is_deterministic(
    target_suffix,
    previous_suffix,
):
    organization_id = uuid.uuid4()
    attempt_id = uuid.uuid4()

    target = identity(organization_id, target_suffix)
    previous = identity(organization_id, previous_suffix)

    plan = policy.plan_reference_assignment(
        organization_id=organization_id,
        attempt_id=attempt_id,
        target=target,
        expected_previous=previous,
        target_snapshot=None,
        previous_snapshot=policy.RegistrySnapshot(
            identity=previous,
            state=policy.RegistryState.CLAIMED,
            owner_attempt_id=attempt_id,
        ),
    )

    assert plan.action is policy.AssignmentAction.CLAIM
    assert plan.previous_to_retire == previous

    expected = tuple(sorted([target, previous], key=sort_key))

    assert plan.lock_order == expected


def test_lock_order_for_a_single_identity():
    organization_id = uuid.uuid4()
    attempt_id = uuid.uuid4()
    target = identity(organization_id)

    plan = policy.plan_reference_assignment(
        organization_id=organization_id,
        attempt_id=attempt_id,
        target=target,
        expected_previous=None,
        target_snapshot=None,
        previous_snapshot=None,
    )

    assert plan.lock_order == (target,)


# ---------------------------------------------------------------
# Q. The blocker: trusted-principal prerequisites are absent
# ---------------------------------------------------------------


def test_no_webhook_signing_secret_configuration_exists():
    """Verified webhook provenance has nowhere to read a key."""
    fields = set(Settings.model_fields)

    for field in fields:
        lowered = field.lower()

        assert not (
            "webhook" in lowered
            and ("secret" in lowered or "signing" in lowered)
        ), field

    assert "webhook_signing_secret" not in fields
    assert "provider_signing_secret" not in fields


def test_no_provider_credential_model_exists():
    from app.core.model_base import Base

    forbidden = (
        "signing_secret",
        "webhook_secret",
        "api_key",
        "api_secret",
        "key_hash",
        "secret_hash",
    )

    for table in Base.metadata.tables.values():
        for column in table.columns:
            assert column.name not in forbidden, (
                f"{table.name}.{column.name}"
            )


def test_the_provider_registry_has_exactly_one_caller():
    """Changed by Phase 7G.15: adapter identity has an origin.

    This test used to assert zero application callers, and drew
    the right conclusion from it -- an adapter identity that no
    server-side configuration establishes cannot authorize a
    financial write.

    There is now exactly one caller, and what it reads is a row
    of `payflow.provider_accounts` that an operator wrote
    through the migrator identity. The merchant runtime holds
    SELECT on that table and nothing else, so it can discover a
    binding and cannot invent one.

    "Exactly one" is again the property to keep: a second
    composition root would be a second answer to "which
    provider speaks for this tenant".
    """

    registry = APP_DIR / "payments" / "provider_registry.py"
    orchestrator = (
        APP_DIR / "payments" / "sandbox_orchestrator.py"
    )

    # `ensure_sandbox` is the entry point: it registers on
    # first use and then resolves, because resolution now
    # happens per request from a stored row rather than once
    # from trusted setup. Searching for `register_sandbox`
    # alone would report no callers forever, which is how a
    # structural test quietly stops testing anything.
    callers = sorted(
        path.name
        for path in app_sources()
        if path not in (registry, orchestrator)
        and any(
            name in inspection.code_without_prose(path)
            for name in ("register_sandbox", "ensure_sandbox")
        )
    )

    assert callers == ["provider_resolution.py"]


def test_the_adapter_origin_is_a_stored_row():
    """The caller reads server state, not a request field."""

    source = inspection.code_without_prose(
        APP_DIR / "payments" / "provider_resolution.py"
    )

    assert "ProviderAccount" in source

    # Nothing in the resolver accepts a provider code, an
    # account reference or a scenario from a caller.
    arguments = inspection.function_argument_names(
        APP_DIR / "payments" / "provider_resolution.py"
    )

    assert arguments["resolve_payment_provider"] == {
        "db",
        "organization_id",
    }


# ---------------------------------------------------------------
# R, S. Preserved safety properties
# ---------------------------------------------------------------


def test_inspections_never_persist_by_default():
    from app.services.webhook_linked_triage import (
        LinkedWebhookTriageInspection,
    )
    from app.services.webhook_triage import (
        WebhookTriageInspection,
    )

    base = WebhookTriageInspection(
        record_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        event_id="evt_1",
        action=None,
        reason=None,
    )

    linked = LinkedWebhookTriageInspection(
        organization_id=uuid.uuid4(),
        record_id=uuid.uuid4(),
        event_id="evt_1",
        action=None,
        reason=None,
        linkage_kind=None,
    )

    assert base.persisted is False
    assert linked.persisted is False


def test_repository_declares_no_security_definer_object():
    for directory in ("app", "alembic", "tests"):
        root = REPO_ROOT / "backend" / directory

        for path in root.rglob("*.py"):
            source = path.read_text(encoding="utf-8").upper()

            if "SECURITY DEFINER" not in source:
                continue

            # Only a negative assertion in a test may mention it.
            assert "tests" in path.parts, path.name


def test_the_registry_grant_is_claim_and_read_only():
    """One migration creates it, with no privilege to spare.

    The registry's whole value is that a claim is permanent: no
    UPDATE means a reference cannot be re-pointed, no DELETE
    means ownership evidence cannot be erased, and `claimed_at`
    is withheld from the INSERT list so a claim cannot be
    backdated.
    """

    versions = REPO_ROOT / "backend" / "alembic" / "versions"

    # Code, not prose. The refund migration explains in its
    # docstring why it did NOT widen this registry, and a scan
    # over raw text counted that explanation as ownership --
    # which is the one thing this test must not do, since the
    # whole point is to find migrations that touch the table.
    owners = [
        path.name
        for path in sorted(versions.rglob("*.py"))
        if "payment_reference_registry"
        in inspection.code_without_prose(path)
    ]

    assert owners == [
        "b8f3d41c7a29_payment_reference_ownership.py"
    ]

    spec = importlib.util.spec_from_file_location(
        "trusted_writer_ownership_migration",
        versions / owners[0],
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    rendered = " ".join(module.grant_statements())

    assert "GRANT UPDATE" not in rendered
    assert "GRANT DELETE" not in rendered
    assert "GRANT TRUNCATE" not in rendered

    assert "claimed_at" not in module.REGISTRY_INSERT_COLUMNS
    assert "retired_at" not in module.REGISTRY_INSERT_COLUMNS

    # The alternative name the design considered was not used.
    for path in sorted(versions.rglob("*.py")):
        assert "provider_reference_registry" not in (
            path.read_text(encoding="utf-8")
        )


# ---------------------------------------------------------------
# T. The design document records its own status honestly
# ---------------------------------------------------------------


def test_design_document_exists_and_records_blocked():
    assert DESIGN_DOC.is_file()

    text = DESIGN_DOC.read_text(encoding="utf-8")

    assert "Phase: 7G.4E.3C" in text
    assert "BLOCKED" in text
    assert "NO-GO" in text
    assert "REMAINS DISABLED" in text


@pytest.mark.parametrize(
    "heading",
    [
        "## 1. Threat model by trust domain",
        "## 2. Missing trust mechanism (the blocker)",
        "## 3. Provider identity mismatch resolution",
        "## 4. ORM insert compatibility",
        "## 5. Schema design: tenant uniqueness and registry",
        "## 6. Deterministic locking protocol",
        "## 7. Late-arriving reference reconsideration",
        "## 8. Test matrix",
        "## 9. Gate decision",
    ],
)
def test_design_document_sections_present(heading):
    text = DESIGN_DOC.read_text(encoding="utf-8")

    assert heading in text


def test_design_document_records_canonical_lock_order():
    text = DESIGN_DOC.read_text(encoding="utf-8")

    ordered = (
        "pg_advisory_xact_lock",
        "Registry identity rows",
        "payment_orders` row",
        "payment_attempts` row",
    )

    positions = [text.index(item) for item in ordered]

    assert positions == sorted(positions)


def test_design_document_rejects_relabelling_the_creator():
    text = DESIGN_DOC.read_text(encoding="utf-8")

    assert "Rejected option: relabel the creator" in text
    assert "must remain distinct values" in text
