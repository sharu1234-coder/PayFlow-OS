"""Fail-closed trusted reference-assignment boundary tests.

All tests are offline and database-independent.
"""

import ast
import inspect
from pathlib import Path
from uuid import uuid4

import pytest

from app.payments.reference_assignment_policy import (
    ReferenceIdentity,
    plan_reference_assignment,
)
from app.services.reference_assignment_boundary import (
    ReferenceAssignmentUnavailable,
    assign_sandbox_payment_reference,
)


ROOT = Path(__file__).resolve().parents[1]

SERVICE = (
    ROOT / "app/services/reference_assignment_boundary.py"
)

DESIGN = (
    ROOT.parent / "docs/PAYMENT_REFERENCE_TRUSTED_WRITER_GATE.md"
)

RBAC = ROOT / "app/services/organization_rbac.py"


class TrapDatabase:
    """Any attempted DB access fails this test immediately."""

    def __getattribute__(self, name):
        raise AssertionError(
            "Disabled service attempted database access"
        )


def reference(organization=None):
    return ReferenceIdentity(
        organization_id=organization or uuid4(),
        provider_code="sandbox_sim",
        provider_payment_id="sim_pay_" + "a" * 32,
    )


def test_valid_assignment_is_still_disabled():
    target = reference()

    with pytest.raises(
        ReferenceAssignmentUnavailable,
        match="remains disabled",
    ) as raised:
        assign_sandbox_payment_reference(
            TrapDatabase(),
            organization_id=target.organization_id,
            attempt_id=uuid4(),
            target=target,
        )

    assert target.provider_payment_id not in str(raised.value)


def test_pure_policy_plan_is_not_write_authorization():
    target = reference()
    owner = uuid4()

    # A valid pure plan must not enable database writes.
    plan = plan_reference_assignment(
        organization_id=target.organization_id,
        attempt_id=owner,
        target=target,
        expected_previous=None,
        target_snapshot=None,
        previous_snapshot=None,
    )

    assert plan.target == target

    with pytest.raises(ReferenceAssignmentUnavailable):
        assign_sandbox_payment_reference(
            TrapDatabase(),
            organization_id=target.organization_id,
            attempt_id=owner,
            target=plan.target,
        )


@pytest.mark.parametrize(
    "case",
    [
        "missing_database",
        "invalid_tenant",
        "invalid_attempt",
        "untrusted_reference",
        "different_tenant",
    ],
)
def test_all_untrusted_inputs_fail_closed(case):
    target = reference()
    tenant = target.organization_id
    attempt = uuid4()
    db = TrapDatabase()

    if case == "missing_database":
        db = None
    elif case == "invalid_tenant":
        tenant = None
    elif case == "invalid_attempt":
        attempt = None
    elif case == "untrusted_reference":
        target = "sim_pay_" + "a" * 32
    elif case == "different_tenant":
        tenant = uuid4()

    with pytest.raises(ReferenceAssignmentUnavailable):
        assign_sandbox_payment_reference(
            db,
            organization_id=tenant,
            attempt_id=attempt,
            target=target,
        )


def test_interface_accepts_no_caller_trust_flag():
    signature = inspect.signature(
        assign_sandbox_payment_reference
    )

    parameters = signature.parameters

    for untrusted_authorization_parameter in (
        "trusted",
        "is_trusted",
        "system_role",
        "actor_user_id",
        "allow_reference_write",
        "provider_verified",
    ):
        assert (
            untrusted_authorization_parameter
            not in parameters
        )

    assert "organization_id" in parameters
    assert "attempt_id" in parameters
    assert "target" in parameters


def test_existing_merchant_permission_is_not_assignment_permission():
    source = RBAC.read_text(encoding="utf-8")

    assert '"payments.create"' in source
    assert '"payments.assign_reference"' not in source


def test_service_contains_only_fail_closed_body():
    tree = ast.parse(
        SERVICE.read_text(encoding="utf-8")
    )

    function = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "assign_sandbox_payment_reference"
    )

    operational_statements = [
        node
        for node in function.body
        if not (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        )
    ]

    assert len(operational_statements) == 1
    assert isinstance(
        operational_statements[0], ast.Raise
    )


def test_service_uses_no_database_or_provider_imports():
    tree = ast.parse(
        SERVICE.read_text(encoding="utf-8")
    )

    modules = {
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
    }

    assert modules == {
        "typing",
        "uuid",
        "app.payments.reference_assignment_policy",
    }


def test_service_is_not_wired_into_existing_application():
    # The only app-side usage should be its own definition.
    # Test files may import it to prove that it fails closed.
    for path in (ROOT / "app").rglob("*.py"):
        if path == SERVICE:
            continue

        assert (
            "assign_sandbox_payment_reference"
            not in path.read_text(encoding="utf-8")
        ), f"Unexpected application integration: {path}"


@pytest.mark.parametrize(
    "requirement",
    [
        "referenceassignmentunavailable",
        "payments.create is a merchant permission",
        "trusted system provenance",
        "do not silently map sandbox to sandbox_sim",
        "registry identities in deterministic order",
        "payment order",
        "payment attempt",
        "security definer",
        "search_path",
        "public",
        "direct sql",
        "late reference",
        "idempotency",
        "quarantine worker remains disabled",
        "no-go",
    ],
)
def test_trusted_writer_design(requirement):
    source = DESIGN.read_text(encoding="utf-8").casefold()

    assert requirement in source
