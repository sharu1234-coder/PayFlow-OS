"""Offline regression contract for reference ownership design.

Design checks only. No PostgreSQL connections or migrations.
Passing tests do not prove production enforcement.
"""

from pathlib import Path

import pytest
import app.services.payment_attempts as service


ROOT = Path(__file__).resolve().parents[2]

DOCUMENT = ROOT / (
    "docs/PAYMENT_REFERENCE_OWNERSHIP_BOUNDARY_DESIGN.md"
)

MODEL = ROOT / "backend/app/models/payments.py"

MIGRATION = ROOT / (
    "backend/alembic/versions/"
    "b2c1f20a7d31_payment_persistence_foundation.py"
)

CREATOR = ROOT / (
    "backend/app/services/payment_attempts.py"
)


def design():
    return DOCUMENT.read_text(encoding="utf-8")


def test_existing_reference_uniqueness_preserved():
    source = MODEL.read_text(encoding="utf-8")

    assert 'name="uq_payment_attempts_provider_payment"' in source


def test_existing_direct_reference_update_grant_identified():
    source = MIGRATION.read_text(encoding="utf-8")

    assert "GRANT UPDATE (status, provider_payment_id)" in source


def test_existing_attempt_creator_starts_with_null_reference():
    source = CREATOR.read_text(encoding="utf-8")

    assert "ATTEMPT_INSERT_COLUMNS" in source
    assert "provider_payment_id=None" not in source
    assert "provider_payment_id" not in (
        service.ATTEMPT_INSERT_COLUMNS
    )


@pytest.mark.parametrize(
    "requirement",
    [
        "organization_id",
        "provider_code",
        "provider_payment_id",
        "owning payment_attempt_id",
        "unique database constraint",
        "tenant identity",
        "exact reference matching",
    ],
)
def test_registry_identity_requirements(requirement):
    assert requirement.casefold() in design().casefold()


@pytest.mark.parametrize(
    "requirement",
    [
        "direct SQL",
        "INSERT",
        "UPDATE",
        "runtime role",
        "NULL-reference",
        "REVOKE",
    ],
)
def test_write_boundary_requirements(requirement):
    source = design()

    if requirement == "REVOKE":
        assert "Revoking UPDATE alone" in source
    else:
        assert requirement in source


@pytest.mark.parametrize(
    "requirement",
    [
        "row locks",
        "commit or rollback",
        "READ COMMITTED",
        "deadlock",
        "recheck ownership",
        "old and new reference",
    ],
)
def test_atomicity_requirements(requirement):
    assert requirement in design()


@pytest.mark.parametrize(
    "requirement",
    [
        "late",
        "review_pending",
        "idempotent reconsideration",
        "settlement",
        "refund",
        "irreversible quarantine",
    ],
)
def test_late_reference_requirements(requirement):
    assert requirement in design()


def test_privileged_interface_review_required():
    source = design()

    for requirement in (
        "SECURITY DEFINER",
        "search_path",
        "EXECUTE permissions",
        "actor authorization",
        "privilege escalation",
    ):
        assert requirement in source


def test_refund_linkage_is_separate():
    assert "separate durable linkage contract" in design()


def test_existing_runtime_creation_must_be_preserved():
    source = design()

    assert "legitimate NULL-reference attempt creation" in source


def test_worker_activation_remains_blocked():
    source = design()

    assert "NO-GO" in source
    assert "NOT DEPLOYED" in source
    assert "No production migrations" in source
    assert "No worker credentials" in source


def test_design_does_not_claim_enforcement_implemented():
    source = design()

    assert "not an implemented or verified enforcement" in source
    assert "None is approved for deployment yet" in source
