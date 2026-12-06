"""Offline tests for the provider-backed payment lifecycle.

Phase 7G.15.

These run with no database and no network. They cover the parts
that are decidable from source and from pure policy: where a
provider reference may come from, what a request may influence,
whether the schema and the policy still agree, and whether the
privilege narrowing in the migration still matches the column
lists the services name.

`test_payment_lifecycle_postgres.py` covers everything that only
a real PostgreSQL server can answer.
"""

import ast
import importlib.util
import pathlib
import uuid

import pytest

from app.core import metrics
from app.credentials import provider_credential_policy
from app.models.payments import (
    PaymentAttempt,
    PaymentReferenceRegistryEntry,
    ProviderAccount,
)
from app.payments import reference_assignment_policy
from app.payments.contracts import PaymentState
from app.payments.provider_identity import (
    SANDBOX_ENVIRONMENT,
    SANDBOX_PROVIDER_CODE,
    ProviderAccountBinding,
    ProviderIdentityError,
    ProviderReferenceEvidence,
    ReferenceEvidenceSource,
    require_reference_evidence,
)
from app.payments.sandbox_provider import SandboxScenario
from app.payments.state_machine import (
    TransitionTrigger,
    forward_pairs,
)
from app.payments.webhook_contracts import SandboxEventType
from app.services import payment_initiation, provider_event_processing
from app.services.reference_assignment_boundary import (
    ReferenceAssignmentUnavailable,
    assign_sandbox_payment_reference,
)
from tests import _source_inspection as inspection


APP = pathlib.Path(__file__).resolve().parents[1] / "app"

MIGRATION_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "b8f3d41c7a29_payment_reference_ownership.py"
)

ORGANIZATION = uuid.UUID("11111111-2222-3333-4444-555555555555")

REFERENCE = "sim_pay_" + "a" * 32


def ownership_migration():
    """Load the migration as a module, without alembic."""

    spec = importlib.util.spec_from_file_location(
        "payflow_reference_ownership_migration",
        MIGRATION_PATH,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def binding(**overrides):
    values = {
        "organization_id": ORGANIZATION,
        "provider_code": SANDBOX_PROVIDER_CODE,
        "provider_account_ref": "acct_sandbox_1",
        "environment": SANDBOX_ENVIRONMENT,
    }

    values.update(overrides)

    return ProviderAccountBinding(**values)


def evidence(**overrides):
    values = {
        "source": ReferenceEvidenceSource.PROVIDER_RESPONSE,
        "organization_id": ORGANIZATION,
        "provider_code": SANDBOX_PROVIDER_CODE,
        "provider_payment_id": REFERENCE,
        "correlation": "LIFECYCLE_KEY_0001",
    }

    values.update(overrides)

    return ProviderReferenceEvidence(**values)


# ---------------------------------------------------------------
# A. Where a reference may come from
# ---------------------------------------------------------------


def test_there_are_exactly_two_evidence_sources():
    """A third source would be a third thing to trust.

    The phase's rule is "authenticated provider responses or
    verified callbacks". Two values, so the enum holds two.
    """

    assert {item.value for item in ReferenceEvidenceSource} == {
        "provider_response",
        "verified_callback",
    }


def test_no_evidence_source_describes_a_caller():
    names = {item.name.lower() for item in ReferenceEvidenceSource}

    for forbidden in (
        "merchant",
        "client",
        "request",
        "caller",
        "user",
        "unverified",
        "trusted",
    ):
        assert not any(forbidden in name for name in names)


def test_evidence_carries_no_payment_outcome():
    """A valid reference does not prove a payment succeeded.

    `PAYMENT_REFERENCE_TRUSTED_WRITER_GATE.md` section 7 states
    that rule, so the type must have no field that could be read
    as an outcome.
    """

    item = evidence()

    for forbidden in (
        "state",
        "status",
        "authorized",
        "settled",
        "succeeded",
        "amount",
        "paid",
    ):
        assert not hasattr(item, forbidden)


def test_evidence_refuses_a_foreign_reference_shape():
    for bad in (
        "sim_ref_" + "a" * 32,
        "sim_pay_" + "A" * 32,
        "sim_pay_" + "a" * 31,
        "pay_123",
        "",
    ):
        with pytest.raises(ProviderIdentityError):
            evidence(provider_payment_id=bad)


def test_evidence_refuses_another_provider():
    with pytest.raises(ProviderIdentityError):
        evidence(provider_code="stripe")


def test_require_reference_evidence_refuses_a_plain_object():
    """A duck-typed stand-in is not evidence.

    This is the same failure mode as a caller-supplied
    `trusted=True`: an object that merely has the right
    attributes.
    """

    class Lookalike:
        source = ReferenceEvidenceSource.PROVIDER_RESPONSE
        organization_id = ORGANIZATION
        provider_code = SANDBOX_PROVIDER_CODE
        provider_payment_id = REFERENCE
        correlation = "LIFECYCLE_KEY_0001"

    with pytest.raises(ProviderIdentityError):
        require_reference_evidence(
            Lookalike(),
            organization_id=ORGANIZATION,
            provider_code=SANDBOX_PROVIDER_CODE,
        )


def test_require_reference_evidence_refuses_another_tenant():
    """Genuine evidence for the wrong tenant is still refused.

    A caller able to present its own tenant's evidence against
    another tenant's attempt is the cross-tenant attack the
    registry exists to prevent, so the check is on the identity
    and not only on the type.
    """

    with pytest.raises(ProviderIdentityError):
        require_reference_evidence(
            evidence(),
            organization_id=uuid.uuid4(),
            provider_code=SANDBOX_PROVIDER_CODE,
        )


def test_a_binding_refuses_a_live_environment():
    """Sandbox only, in two independent places.

    The database CHECK makes a live row unstorable; this makes
    one unusable if it somehow existed.
    """

    for bad in ("production", "live", "staging", ""):
        with pytest.raises(ProviderIdentityError):
            binding(environment=bad)


def test_a_binding_covers_only_its_own_tenant():
    item = binding()

    assert item.covers(ORGANIZATION) is True
    assert item.covers(uuid.uuid4()) is False
    assert item.covers(str(ORGANIZATION)) is False
    assert item.covers(None) is False


def test_a_binding_carries_no_secret_shaped_field():
    item = binding()

    for forbidden in (
        "secret",
        "signing_secret",
        "key",
        "token",
        "password",
        "api_key",
    ):
        assert not hasattr(item, forbidden)


# ---------------------------------------------------------------
# A2. The adapter wrapper's contract
# ---------------------------------------------------------------


class _Delegate:
    """A stand-in for the simulator. Records what it was asked."""

    def __init__(self, result=None, reconciled=None):
        self.result = result
        self.reconciled = reconciled
        self.created = []
        self.reconciles = []
        self.fetched = []

    def create_payment(self, command):
        self.created.append(command)

        if self.result is None:
            raise AssertionError("no result configured")

        return self.result

    def reconcile_payment(self, command):
        self.reconciles.append(command)

        return self.reconciled

    def fetch_payment(self, command):
        self.fetched.append(command)

        return self.result


def _command(organization_id=ORGANIZATION, key="ADAPTER_KEY_0001"):
    from app.payments.contracts import CreatePaymentCommand, Money

    return CreatePaymentCommand(
        organization_id=organization_id,
        order_reference="ord-adapter-0001",
        amount=Money(minor_units=1000, currency="INR"),
        idempotency_key=key,
    )


def _result(reference=REFERENCE):
    from app.payments.contracts import PaymentResult, PaymentState

    return PaymentResult(
        provider_payment_id=reference,
        state=PaymentState.SUCCEEDED,
    )


def _provider(delegate):
    from app.payments.provider_resolution import (
        AuthenticatedProvider,
    )

    return AuthenticatedProvider(
        binding=binding(),
        delegate=delegate,
    )


def test_the_adapter_refuses_a_command_for_another_tenant():
    """The last line of defence, after every other control.

    A command assembled for another tenant is refused here even
    if authorization, the order lock and the tenant policy had
    all somehow failed -- and the delegate is never reached, so
    no provider call is made.
    """

    from app.payments.provider_resolution import (
        ProviderNotActivated,
    )

    delegate = _Delegate(result=_result())
    provider = _provider(delegate)

    with pytest.raises(ProviderNotActivated):
        provider.create_payment(
            _command(organization_id=uuid.uuid4())
        )

    assert delegate.created == []


def test_the_adapter_refuses_a_reconcile_for_another_tenant():
    from app.payments.provider_resolution import (
        ProviderNotActivated,
    )

    delegate = _Delegate(reconciled=_result())
    provider = _provider(delegate)

    with pytest.raises(ProviderNotActivated):
        provider.reconcile_payment(
            _command(organization_id=uuid.uuid4())
        )

    assert delegate.reconciles == []


def test_the_adapter_refuses_a_foreign_command_type():
    delegate = _Delegate(result=_result())
    provider = _provider(delegate)

    for bad in (None, object(), {"organization_id": ORGANIZATION}):
        with pytest.raises(TypeError):
            provider.create_payment(bad)

    assert delegate.created == []


def test_a_created_payment_carries_matching_evidence():
    delegate = _Delegate(result=_result())
    provider = _provider(delegate)

    outcome = provider.create_payment(_command())

    assert outcome.result.provider_payment_id == REFERENCE
    assert outcome.evidence.provider_payment_id == REFERENCE
    assert outcome.evidence.from_provider_response is True
    assert outcome.evidence.correlation == "ADAPTER_KEY_0001"
    assert outcome.binding.organization_id == ORGANIZATION


def test_an_outcome_refuses_evidence_for_another_reference():
    """The two halves cannot be made to disagree.

    `result` and `evidence` always name the same reference, so a
    caller cannot hold a reference without holding the evidence
    that explains where it came from.
    """

    from app.payments.provider_resolution import (
        ProviderPaymentOutcome,
    )

    with pytest.raises(ProviderIdentityError):
        ProviderPaymentOutcome(
            binding=binding(),
            result=_result(),
            evidence=evidence(
                provider_payment_id="sim_pay_" + "b" * 32
            ),
        )


def test_an_outcome_refuses_evidence_for_another_tenant():
    from app.payments.provider_resolution import (
        ProviderPaymentOutcome,
    )

    other = uuid.uuid4()

    with pytest.raises(ProviderIdentityError):
        ProviderPaymentOutcome(
            binding=binding(),
            result=_result(),
            evidence=evidence(organization_id=other),
        )


def test_a_reconciliation_that_finds_nothing_returns_none():
    """And `None` is not permission to create.

    `sandbox_provider` is explicit that the absence of a record
    is not proof that money did not move, so this value carries
    no evidence and the caller must not read it as a refusal.
    """

    delegate = _Delegate(reconciled=None)
    provider = _provider(delegate)

    assert provider.reconcile_payment(_command()) is None
    assert len(delegate.reconciles) == 1
    assert delegate.created == []


def test_a_fetch_produces_no_evidence():
    """A fetch confirms a state; it cannot originate a reference.

    It is performed with a reference we already hold, so
    returning evidence from it would let a read mint the very
    thing a read is not allowed to mint.
    """

    from app.payments.contracts import PaymentResult

    delegate = _Delegate(result=_result())
    provider = _provider(delegate)

    from app.payments.contracts import FetchPaymentCommand

    answer = provider.fetch_payment(
        FetchPaymentCommand(
            organization_id=ORGANIZATION,
            provider_payment_id=REFERENCE,
        )
    )

    assert isinstance(answer, PaymentResult)
    assert not hasattr(answer, "evidence")


def test_the_adapter_exposes_no_way_to_mint_a_credential():
    """It is a payment adapter, not a key holder."""

    provider = _provider(_Delegate(result=_result()))

    for forbidden in (
        "seal",
        "generate_data_key",
        "signing_secret",
        "open_signing_secret",
        "secret",
    ):
        assert not hasattr(provider, forbidden), forbidden


# ---------------------------------------------------------------
# B. Evidence is constructed in exactly two places
# ---------------------------------------------------------------


def _modules_constructing(name):
    found = []

    for path in sorted(APP.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8-sig"))

        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == name
            ):
                found.append(
                    path.relative_to(APP).as_posix()
                )
                break

    return found


def test_only_two_modules_construct_reference_evidence():
    """Python cannot hide a constructor, so this checks instead.

    The guarantee is structural rather than enforced by the
    language: the adapter wrapper produces a provider response,
    the event reader produces a verified callback, and nothing
    else produces either. The same technique pins "no static
    fallback key" in test_credential_envelope.py.
    """

    assert _modules_constructing(
        "ProviderReferenceEvidence"
    ) == [
        "payments/provider_resolution.py",
        "services/provider_event_processing.py",
    ]


def test_no_api_module_constructs_reference_evidence():
    for path in sorted((APP / "api").rglob("*.py")):
        source = inspection.code_without_prose(path)

        assert "ProviderReferenceEvidence" not in source
        assert "ReferenceEvidenceSource" not in source


def test_the_resolver_is_the_only_provider_response_source():
    """PROVIDER_RESPONSE is named by one module only."""

    users = []

    for path in sorted(APP.rglob("*.py")):
        source = inspection.code_without_prose(path)

        if "PROVIDER_RESPONSE" in source:
            users.append(path.relative_to(APP).as_posix())

    assert users == [
        "payments/provider_identity.py",
        "payments/provider_resolution.py",
    ]


def test_the_event_reader_is_the_only_callback_source():
    users = []

    for path in sorted(APP.rglob("*.py")):
        source = inspection.code_without_prose(path)

        if "VERIFIED_CALLBACK" in source:
            users.append(path.relative_to(APP).as_posix())

    assert users == [
        "payments/provider_identity.py",
        "services/provider_event_processing.py",
    ]


# ---------------------------------------------------------------
# C. A request influences nothing financial
# ---------------------------------------------------------------


def test_no_payment_route_declares_a_request_body():
    """Every financial input comes from server state.

    An amount, a currency, a provider code, a status or a
    reference in a request body would each be an input to a
    financial decision. There is no body on any of these routes,
    so there is nothing to validate and nothing to forget to
    validate.
    """

    tree = ast.parse(
        (APP / "api" / "payments.py").read_text(
            encoding="utf-8-sig"
        )
    )

    models = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ClassDef)
        and any(
            isinstance(base, ast.Name) and base.id == "BaseModel"
            for base in node.bases
        )
    }

    # Every declared model is a response model. None of them is
    # annotated as a parameter of a handler.
    handlers = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and node.name.endswith("_api")
    ]

    assert len(handlers) == 4

    for handler in handlers:
        arguments = (
            handler.args.posonlyargs
            + handler.args.args
            + handler.args.kwonlyargs
        )

        for argument in arguments:
            annotation = argument.annotation

            if annotation is None:
                continue

            rendered = ast.unparse(annotation)

            assert rendered not in models, (
                handler.name,
                argument.arg,
                rendered,
            )


def test_the_payment_api_never_names_a_financial_input():
    """No handler reads an amount or a reference from a caller."""

    source = inspection.code_without_prose(
        APP / "api" / "payments.py"
    )

    tree = ast.parse(source)

    # The response models legitimately *carry* these names. What
    # must not exist is a handler parameter named after one.
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue

        if not node.name.endswith("_api"):
            continue

        names = {
            argument.arg
            for argument in (
                node.args.posonlyargs
                + node.args.args
                + node.args.kwonlyargs
            )
        }

        for forbidden in (
            "amount",
            "amount_minor_units",
            "currency",
            "provider_code",
            "provider_payment_id",
            "status",
            "state",
        ):
            assert forbidden not in names, (node.name, forbidden)


def test_initiation_takes_no_amount_or_reference_argument():
    """The financial facts are never parameters.

    Pinned as an exact set, so a new argument has to be a
    deliberate edit here rather than something that slips in.
    Phase 7G.16 added ``principal``, which names *who* is asking
    -- a merchant user, an API credential or a payer holding a
    checkout token -- and carries no amount, currency, provider or
    state. The forbidden list below is the property the exact set
    is protecting, restated so that it is checked directly and not
    merely implied by the set's contents.
    """

    arguments = inspection.function_argument_names(
        APP / "services" / "payment_initiation.py"
    )

    assert arguments["initiate_provider_payment"] == {
        "db",
        "actor_user_id",
        "principal",
        "organization_id",
        "order_id",
        "idempotency_key",
    }

    for forbidden in (
        "amount",
        "amount_minor_units",
        "currency",
        "provider_code",
        "provider_payment_id",
        "status",
        "state",
        "attempt_number",
    ):
        assert (
            forbidden
            not in arguments["initiate_provider_payment"]
        ), forbidden


def test_synchronization_takes_no_state_argument():
    arguments = inspection.function_argument_names(
        APP / "services" / "provider_event_processing.py"
    )

    assert arguments["synchronize_payment_attempt"] == {
        "db",
        "actor_user_id",
        "organization_id",
        "attempt_id",
    }


# ---------------------------------------------------------------
# D. The reference is write-once
# ---------------------------------------------------------------


def test_no_module_updates_the_provider_reference_column():
    """Nothing in the application writes it after creation.

    The database refuses it too -- the runtime holds no
    UPDATE (provider_payment_id) -- so this is the application
    half of the same statement.
    """

    for path in sorted(APP.rglob("*.py")):
        source = inspection.code_without_prose(path)

        assert (
            "provider_payment_id=" not in source.replace(" ", "")
            or "update" not in source.lower()
            or path.name
            in (
                "payment_initiation.py",
                "provider_resolution.py",
                # Phase 7G.17. Reads the column to build a
                # refund command and never writes it; proved by
                # test_the_refund_service_never_writes_a_payment
                # _reference, which is a narrower claim than this
                # textual scan can make.
                "refunds.py",
            )
        ), path


def test_the_reference_is_inserted_and_never_updated():
    source = inspection.code_without_prose(
        APP / "services" / "payment_initiation.py"
    )

    tree = ast.parse(source)

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "update"
        ):
            # The only UPDATE this module issues is on the
            # reservation table.
            rendered = ast.unparse(node)

            assert "PaymentAttemptIdempotencyRecord" in rendered


def test_the_assignment_boundary_is_still_fail_closed():
    """The mutation path is not enabled, and never will be.

    Four design documents specified assigning a reference to an
    existing attempt. That is not what was built: a reference is
    written once, in the INSERT that creates the attempt, and no
    identity holds UPDATE on the column. So the boundary stays
    closed because the operation it guarded does not exist, which
    is a better reason than "not yet implemented".
    """

    with pytest.raises(ReferenceAssignmentUnavailable):
        assign_sandbox_payment_reference(
            object(),
            organization_id=ORGANIZATION,
            attempt_id=uuid.uuid4(),
            target=reference_assignment_policy.ReferenceIdentity(
                organization_id=ORGANIZATION,
                provider_code=SANDBOX_PROVIDER_CODE,
                provider_payment_id=REFERENCE,
            ),
        )


def test_nothing_calls_the_assignment_boundary():
    for path in sorted(APP.rglob("*.py")):
        if path.name == "reference_assignment_boundary.py":
            continue

        assert (
            "assign_sandbox_payment_reference"
            not in inspection.code_without_prose(path)
        ), path


# ---------------------------------------------------------------
# E. Schema and policy still agree
# ---------------------------------------------------------------


def test_the_migration_registry_states_match_the_policy():
    migration = ownership_migration()

    assert set(migration.REGISTRY_STATES) == {
        item.value
        for item in reference_assignment_policy.RegistryState
    }


def test_the_migration_scenarios_match_the_simulator():
    migration = ownership_migration()

    assert set(migration.SANDBOX_SCENARIOS) == {
        item.value for item in SandboxScenario
    }


def test_the_migration_provider_code_matches_everywhere():
    migration = ownership_migration()

    assert (
        migration.SANDBOX_PROVIDER_CODE
        == SANDBOX_PROVIDER_CODE
        == provider_credential_policy.SANDBOX_PROVIDER_CODE
        == payment_initiation.INITIATION_PROVIDER_CODE
    )


def test_the_migration_insert_columns_match_the_writer():
    """The grant and the writer's column list are one list.

    If they drift, the writer emits a column the database
    refuses, which is a 42501 at runtime rather than a test
    failure, so they are compared here.
    """

    migration = ownership_migration()

    assert (
        migration.ATTEMPT_INSERT_COLUMNS
        == payment_initiation.ATTEMPT_INSERT_COLUMNS
    )

    assert (
        migration.REGISTRY_INSERT_COLUMNS
        == payment_initiation.REGISTRY_INSERT_COLUMNS
    )


def test_the_attempt_insert_columns_are_real_columns():
    names = {
        column.name for column in PaymentAttempt.__table__.columns
    }

    assert set(payment_initiation.ATTEMPT_INSERT_COLUMNS) <= names

    # Columns the database owns rather than the initiation path:
    # `created_at`; `refunded_minor_units`, since Phase 7G.17,
    # which defaults to 0 and is only ever moved by the refund
    # service; and `pending_reconciliation_count`, since Phase
    # 7G.23, the same shape for the same reason.
    assert names - set(
        payment_initiation.ATTEMPT_INSERT_COLUMNS
    ) == {
        "created_at",
        "refunded_minor_units",
        "pending_reconciliation_count",
    }


def test_the_registry_insert_columns_withhold_the_timestamps():
    names = {
        column.name
        for column in PaymentReferenceRegistryEntry.__table__.columns
    }

    assert set(
        payment_initiation.REGISTRY_INSERT_COLUMNS
    ) <= names

    assert names - set(
        payment_initiation.REGISTRY_INSERT_COLUMNS
    ) == {"claimed_at", "retired_at"}


def test_the_model_and_the_migration_declare_the_same_checks():
    migration = ownership_migration()

    for table, names in (
        (ProviderAccount, migration.account_check_names()),
        (
            PaymentReferenceRegistryEntry,
            migration.registry_check_names(),
        ),
    ):
        declared = {
            constraint.name
            for constraint in table.__table__.constraints
            if constraint.__class__.__name__
            == "CheckConstraint"
        }

        assert declared == set(names), table.__tablename__


def test_no_migration_check_uses_a_refused_repetition_count():
    """PostgreSQL refuses a regex repetition count above 255.

    Phase 7G.14 shipped a CHECK with `{2,511}` that PostgreSQL
    *accepted* at creation, because every existing row had the
    column NULL and the OR short-circuited before the pattern
    compiled. It would have failed on the first real value. This
    checks every count this migration writes.
    """

    import re

    migration = ownership_migration()

    expressions = [
        expression
        for _, expression in (
            migration.account_checks() + migration.registry_checks()
        )
    ]

    expressions.extend(migration.reservation_statements())
    expressions.append(migration.trigger_function_sql())

    for expression in expressions:
        for match in re.finditer(
            r"\{(\d+)(?:,(\d+))?\}",
            expression,
        ):
            for group in match.groups():
                if group is None:
                    continue

                assert int(group) <= 255, (expression, group)


def test_the_migration_names_its_place_in_the_chain():
    migration = ownership_migration()

    assert migration.revision == "b8f3d41c7a29"
    assert migration.down_revision == "a4e7c92f1b58"


def test_the_narrowing_removes_the_reference_write():
    migration = ownership_migration()

    statements = migration.narrowing_statements()

    assert any(
        "REVOKE UPDATE (provider_payment_id)" in statement
        for statement in statements
    )

    assert any(
        statement.startswith("REVOKE INSERT ON TABLE")
        for statement in statements
    )

    assert migration.ATTEMPT_UPDATE_COLUMNS == ("status",)


def test_the_migration_grants_the_runtime_no_registry_update():
    migration = ownership_migration()

    rendered = " ".join(migration.grant_statements())

    assert "GRANT UPDATE" not in rendered
    assert "GRANT DELETE" not in rendered
    assert "GRANT TRUNCATE" not in rendered


def test_the_migration_touches_no_credential_privilege():
    migration = ownership_migration()

    rendered = " ".join(
        migration.grant_statements()
        + migration.narrowing_statements()
        + migration.rls_statements()
        + migration.reservation_statements()
    )

    for table in (
        "provider_webhook_credentials",
        "provider_webhook_endpoints",
        "audit_events",
        "provider_event_inbox",
    ):
        assert table not in rendered, table


def test_the_trigger_is_security_invoker_with_a_pinned_path():
    migration = ownership_migration()

    rendered = migration.trigger_function_sql()

    assert "SECURITY INVOKER" in rendered
    assert "SET search_path = pg_catalog" in rendered
    assert "SECURITY DEFINER" not in rendered
    assert "FOR UPDATE" not in rendered


def test_the_trigger_function_is_not_executable_by_public():
    """CREATE FUNCTION grants EXECUTE to PUBLIC by default.

    So creating the ownership function handed the privilege to
    every role in the cluster, including the two that hold
    nothing else in the database. The CI privilege gate caught
    it. `PAYMENT_REFERENCE_TRUSTED_WRITER_GATE.md` section 6
    states the rule: do not grant function EXECUTE to PUBLIC by
    default.

    Revoking it does not break the trigger -- measured against
    PostgreSQL 18.4, both the accept and the refuse path, as a
    role with no EXECUTE.
    """

    migration = ownership_migration()

    rendered = migration.function_revoke_sql()

    assert rendered.startswith("REVOKE ALL ON FUNCTION")
    assert "FROM PUBLIC" in rendered
    assert migration.FUNCTION_NAME in rendered

    # And it is actually issued, between creating the function
    # and creating the trigger.
    import ast

    source = inspection.code_without_prose(
        pathlib.Path(migration.__file__)
        if getattr(migration, "__file__", None)
        else MIGRATION_PATH
    )

    tree = ast.parse(source)

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.FunctionDef)
            and node.name == "upgrade"
        ):
            body = ast.unparse(node)

            assert "function_revoke_sql()" in body

            assert body.index(
                "trigger_function_sql()"
            ) < body.index("function_revoke_sql()") < body.index(
                "trigger_sql()"
            )

            return

    raise AssertionError("upgrade() is absent")


def test_the_trigger_fires_before_both_write_kinds():
    migration = ownership_migration()

    rendered = migration.trigger_sql()

    assert "BEFORE INSERT OR UPDATE OF provider_payment_id" in (
        rendered
    )
    assert "FOR EACH ROW" in rendered


# ---------------------------------------------------------------
# F. Event mapping
# ---------------------------------------------------------------


def test_every_payment_event_names_a_state():
    mapping = provider_event_processing.EVENT_TARGET_STATES

    payment_events = {
        item
        for item in SandboxEventType
        if item.value.startswith("payment.")
    }

    assert set(mapping) == payment_events


def test_no_refund_event_is_mapped_to_a_payment_state():
    """A refund has no state to move in this build.

    Mapping `refund.succeeded` onto a payment state would be the
    unsafe invention this phase was told not to make, so the
    mapping simply has no entry and the processor reports the
    event as unsupported.
    """

    mapping = provider_event_processing.EVENT_TARGET_STATES

    for item in provider_event_processing.REFUND_EVENT_TYPES:
        assert item not in mapping


def test_the_mapped_states_are_reachable_from_created():
    pairs = set(forward_pairs())

    for state in (
        provider_event_processing.EVENT_TARGET_STATES.values()
    ):
        assert (
            PaymentState.CREATED.value,
            state.value,
        ) in pairs


def test_each_path_uses_its_own_trigger():
    """Two provenances, two triggers, neither borrowed.

    A synchronous provider answer is `provider_fetch`. A
    delivered webhook is `provider_event`. Recording one as the
    other would make the history lie about where the fact came
    from.
    """

    initiation = inspection.code_without_prose(
        APP / "services" / "payment_initiation.py"
    )

    processing = inspection.code_without_prose(
        APP / "services" / "provider_event_processing.py"
    )

    assert "TransitionTrigger.PROVIDER_FETCH" in initiation
    assert "TransitionTrigger.PROVIDER_EVENT" not in initiation

    assert "TransitionTrigger.PROVIDER_EVENT" in processing
    assert "TransitionTrigger.PROVIDER_FETCH" not in processing


def test_no_path_uses_a_merchant_trigger_for_a_provider_fact():
    for module in (
        "payment_initiation.py",
        "provider_event_processing.py",
    ):
        source = inspection.code_without_prose(
            APP / "services" / module
        )

        assert "MERCHANT_CANCEL" not in source
        assert "EXPIRY_SWEEP" not in source


def test_both_triggers_exist_in_the_recorded_vocabulary():
    migration_path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "e7c3b58a1f94_payment_transition_history.py"
    )

    spec = importlib.util.spec_from_file_location(
        "payflow_transition_history_migration",
        migration_path,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert TransitionTrigger.PROVIDER_EVENT.value in module.TRIGGERS
    assert TransitionTrigger.PROVIDER_FETCH.value in module.TRIGGERS


# ---------------------------------------------------------------
# G. Metrics stay bounded
# ---------------------------------------------------------------


def test_the_new_counters_carry_only_closed_vocabularies():
    for counter in (
        metrics.PAYMENT_INITIATIONS,
        metrics.PROVIDER_EVENT_PROCESSING,
    ):
        assert set(counter.labels) == {"outcome"}

        for value in counter.labels["outcome"]:
            assert metrics._ALLOWED_VALUE.fullmatch(value), value


def test_every_event_disposition_is_a_metric_value():
    allowed = set(
        metrics.PROVIDER_EVENT_PROCESSING.labels["outcome"]
    )

    for item in provider_event_processing.EventDisposition:
        assert item.value in allowed


def _is_closed_label(node) -> bool:
    """Whether a label argument can only be a fixed token.

    A literal and an enum member attribute are both fixed. A
    conditional between two fixed values is still fixed, which
    is why this recurses rather than rejecting an `IfExp`
    outright. Anything else -- a name, a format string, a call,
    a subscript -- could carry a request value into a metric
    series, which is the unbounded-cardinality mistake.
    """

    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)

    if isinstance(node, ast.Attribute):
        return True

    if isinstance(node, ast.IfExp):
        return _is_closed_label(node.body) and _is_closed_label(
            node.orelse
        )

    return False


def test_no_payment_module_puts_an_identifier_in_a_label():
    for module in (
        "payment_initiation.py",
        "provider_event_processing.py",
        "payment_status.py",
    ):
        source = inspection.code_without_prose(
            APP / "services" / module
        )

        tree = ast.parse(source)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            if not (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "increment"
            ):
                continue

            for keyword in node.keywords:
                assert _is_closed_label(keyword.value), (
                    module,
                    ast.unparse(node),
                )


# ---------------------------------------------------------------
# H. The guard both creation paths share
# ---------------------------------------------------------------


def test_both_attempt_creation_paths_check_for_an_initiation():
    """One order, one initiation at a time, from either path.

    A provider-less attempt created while a provider-backed
    initiation is mid-flight would consume the order's single
    live-attempt slot and leave a real provider payment with
    nowhere to be recorded.
    """

    for module in (
        "payment_initiation.py",
        "payment_attempt_idempotency.py",
    ):
        source = inspection.code_without_prose(
            APP / "services" / module
        )

        assert "initiation_in_progress" in source, module


def test_only_unresolved_statuses_block_an_order():
    """`completed` and `failed` must never block.

    A completed reservation has an attempt, and the live-attempt
    index decides from there. A failed one means the provider
    refused and created nothing, so the order is free. Including
    either here would block an order permanently.
    """

    assert payment_initiation.UNRESOLVED_STATUSES == (
        "reserved",
        "requires_reconciliation",
    )


def test_the_guard_asks_only_about_reserved_rows():
    source = inspection.code_without_prose(
        APP / "services" / "payment_initiation.py"
    )

    tree = ast.parse(source)

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.FunctionDef)
            and node.name == "initiation_in_progress"
        ):
            rendered = ast.unparse(node)

            # Both unresolved statuses block the order: one call
            # is in flight, the other happened and nobody knows
            # what it did. The second is the stronger reason to
            # refuse another initiation, not a weaker one.
            assert "UNRESOLVED_STATUSES" in rendered
            assert "COMPLETED" not in rendered
            return

    raise AssertionError("initiation_in_progress is absent")


# ---------------------------------------------------------------
# I. Process and privilege boundaries are unchanged
# ---------------------------------------------------------------


def test_the_merchant_process_still_cannot_reach_a_secret():
    """Phase 7G.15 adds no credential reach to this process.

    The provider binding comes from `provider_accounts`, which
    holds no secret. A test in test_credential_trust_boundary.py
    pins the privilege side; this pins the import side.
    """

    for module in (
        "services/payment_initiation.py",
        "services/provider_event_processing.py",
        "services/payment_status.py",
        "payments/provider_resolution.py",
        "api/payments.py",
    ):
        imported = inspection.imported_modules(APP / module)

        for forbidden in (
            "app.core.key_management",
            "app.core.key_ports",
            "app.core.kms_ports",
            "app.core.local_key_backend",
            "app.core.local_kms_backend",
            "app.core.verifier_keys",
            "app.core.verifier_config",
            "app.services.provider_webhook_credentials",
            "app.services.webhook_verifier_session",
        ):
            assert forbidden not in imported, (module, forbidden)


def test_the_webhook_route_still_acts_on_nothing():
    """Recording a delivery and reacting to one stay separate.

    The route's own test already asserts this; it is repeated
    here because this phase is the one that created something
    for it to import.
    """

    imported = inspection.imported_modules(
        APP / "api" / "provider_webhooks.py"
    )

    for forbidden in (
        "app.services.payment_transitions",
        "app.services.provider_event_processing",
        "app.services.payment_initiation",
        "app.services.reference_assignment_boundary",
    ):
        assert forbidden not in imported, forbidden


def test_the_provider_account_model_declares_no_secret():
    names = {
        column.name for column in ProviderAccount.__table__.columns
    }

    for forbidden in (
        "secret",
        "signing_secret",
        "ciphertext",
        "nonce",
        "key_id",
        "wrapped_dek",
        "token",
        "api_key",
        "endpoint_token_sha256",
    ):
        assert forbidden not in names, forbidden


def test_the_provider_account_is_not_the_endpoint_table():
    """The binding is deliberately a separate table.

    `provider_webhook_endpoints` carries the same account triple
    and the runtime can already read it, so reusing it was
    possible. It was not reused for three reasons, each of which
    this test pins:

    * an endpoint allows several accounts per provider, so
      resolution would need a tie-break;
    * it has no environment column, so "sandbox only" could not
      be a constraint;
    * an inbound endpoint existing is not the same decision as a
      tenant being activated to initiate outbound payments.
    """

    names = {
        column.name for column in ProviderAccount.__table__.columns
    }

    assert "environment" in names

    primary = {
        column.name
        for column in ProviderAccount.__table__.primary_key
    }

    assert primary == {"organization_id", "provider_code"}

    source = inspection.code_without_prose(
        APP / "payments" / "provider_resolution.py"
    )

    assert "ProviderWebhookEndpoint" not in source
    assert "provider_webhook_endpoints" not in source


# ---------------------------------------------------------------
# J. Refunds: the prerequisite, stated as a test
# ---------------------------------------------------------------


def test_a_refund_now_has_somewhere_to_live():
    """What Phase 7G.15 recorded as a prerequisite, now built.

    This test used to assert that NO table contained "refund",
    because a refund without a ledger would have been an
    unrecorded financial mutation. Phase 7G.17 built the ledger,
    so the assertion becomes its positive form: the table exists,
    and it exists with the properties that make a recorded
    refund trustworthy rather than merely stored.
    """

    from app.core.model_base import Base

    import app.models  # noqa: F401

    tables = set(Base.metadata.tables)

    assert "payflow.payment_refunds" in tables

    table = Base.metadata.tables["payflow.payment_refunds"]

    # The attempt it refunds, tenant-qualified so it cannot
    # name another tenant's payment.
    assert "attempt_id" in table.columns
    assert "organization_id" in table.columns

    # Its own reference column, nullable because the provider
    # mints it in response to the request.
    assert table.columns["provider_refund_id"].nullable

    # And the stored running total that makes over-refunding a
    # constraint violation rather than a race.
    attempts = Base.metadata.tables["payflow.payment_attempts"]

    assert "refunded_minor_units" in attempts.columns
    assert not attempts.columns[
        "refunded_minor_units"
    ].nullable


def test_the_registry_still_refuses_a_refund_reference():
    """The prerequisite that was NOT solved by widening.

    Phase 7G.15 recorded that the payment reference registry
    admits `^sim_pay_...` only and so could not hold a refund
    reference. Widening it was considered and rejected -- see
    the refund migration's docstring for the three reasons -- so
    this half of the original assertion stands unchanged, and
    must keep standing.
    """

    migration = ownership_migration()

    assert "sim_pay_" in migration.REFERENCE_PATTERN
    assert "sim_ref_" not in migration.REFERENCE_PATTERN


def test_only_the_refund_service_performs_a_refund():
    """One service may ask a provider for a refund. One.

    This test used to refuse `create_refund` in every service,
    because none was allowed to perform one. Now exactly one is,
    and the property worth holding is that the list has one
    entry: a second service calling it would be a second,
    unreviewed path to moving money out.
    """

    permitted = {"refunds.py"}

    callers = set()

    for path in sorted((APP / "services").rglob("*.py")):
        source = inspection.code_without_prose(path)

        if "create_refund" in source:
            callers.add(path.name)

    assert callers == permitted, sorted(callers)


def test_the_refund_service_calls_the_provider_through_the_adapter(
):
    """Never a raw delegate, and never with a caller's reference.

    `AuthenticatedProvider.create_refund` re-checks that the
    command names the bound organization. Reaching the sandbox
    adapter directly would skip that check.
    """

    source = inspection.code_without_prose(
        APP / "services" / "refunds.py"
    )

    assert "resolve_payment_provider" in source
    assert "provider.create_refund(" in source
    assert "provider.reconcile_refund(" in source

    # No direct registry or simulator access.
    assert "SandboxProvider" not in source
    assert "ensure_sandbox" not in source


def test_the_refund_service_never_writes_a_payment_reference():
    """It reads `provider_payment_id` to build a command.

    Reading it is the whole point -- a refund has to name the
    payment it reverses. Writing it is what Phase 7G.15 made
    impossible, and this asserts the file does not, which is why
    it may appear in the allowlist above.
    """

    source = inspection.code_without_prose(
        APP / "services" / "refunds.py"
    )

    squashed = source.replace(" ", "").replace("\n", "")

    # No assignment to the column, in SQL or in a values dict.
    assert "provider_payment_id=:" not in squashed
    assert '"provider_payment_id":' not in squashed
    assert "SETprovider_payment_id" not in squashed

    # And no INSERT into payment_attempts at all.
    assert "INSERTINTOpayflow.payment_attempts" not in squashed
