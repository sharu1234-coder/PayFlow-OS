"""Offline verification of the proposed reference boundary.

This test does not implement enforcement or access PostgreSQL.
It checks documented requirements against the existing source.
"""

from pathlib import Path

import pytest
import app.services.payment_attempts as service


ROOT = Path(__file__).resolve().parents[2]

DECISION = ROOT / (
    "docs/PAYMENT_REFERENCE_ENFORCEMENT_DECISION.md"
)

MIGRATION = ROOT / (
    "backend/alembic/versions/"
    "b2c1f20a7d31_payment_persistence_foundation.py"
)

MODEL = ROOT / "backend/app/models/payments.py"

CREATOR = ROOT / "backend/app/services/payment_attempts.py"


def document():
    return DECISION.read_text(encoding="utf-8").casefold()


def test_current_migration_exposes_direct_reference_update():
    source = MIGRATION.read_text(encoding="utf-8")

    assert "GRANT UPDATE (status, provider_payment_id)" in source


def test_current_migration_grants_table_insert():
    source = MIGRATION.read_text(encoding="utf-8")

    assert '"GRANT SELECT, INSERT ON TABLE "' in source


def test_existing_uniqueness_is_preserved():
    source = MODEL.read_text(encoding="utf-8")

    assert 'name="uq_payment_attempts_provider_payment"' in source


def test_existing_creator_inserts_null_reference():
    """The creator never writes a provider reference.

    It used to express this as provider_payment_id=None in an
    ORM construction. That proved unusable as the basis for a
    narrowed column privilege, because a flush names the column
    either way, so the creator now emits an explicit Core INSERT
    over a pinned column list that omits it. The invariant is
    unchanged and the guarantee is stronger: the statement does
    not name the column at all.
    """

    source = CREATOR.read_text(encoding="utf-8")

    assert "ATTEMPT_INSERT_COLUMNS" in source
    assert "provider_payment_id=None" not in source

    assert "provider_payment_id" not in (
        service.ATTEMPT_INSERT_COLUMNS
    )


@pytest.mark.parametrize(
    "requirement",
    [
        "durable registry",
        "restricted write",
        "defensive database trigger",
        "table-level insert",
        "column-level revoke",
        "null-reference attempt creation",
        "registry ownership",
        "tenant-consistent ownership",
        "historical ownership",
        "retired reference",
    ],
)
def test_boundary_requirements(requirement):
    assert requirement in document()


@pytest.mark.parametrize(
    "requirement",
    [
        "security definer",
        "fixed search_path",
        "explicit tenant and actor authorization",
        "no public default execute",
        "no dynamic untrusted sql",
        "role membership",
    ],
)
def test_privileged_interface_requirements(requirement):
    assert requirement in document()


@pytest.mark.parametrize(
    "requirement",
    [
        "insert with non-null",
        "update from null",
        "update from one reference",
        "update from a reference to null",
        "same postgresql transaction",
        "rollback",
    ],
)
def test_trigger_scenarios(requirement):
    assert requirement in document()


@pytest.mark.parametrize(
    "requirement",
    [
        "two writers cannot claim",
        "cross-tenant ownership",
        "late-arriving linkage",
        "idempotent",
        "lock timeouts and deadlocks",
        "worker permissions remain disabled",
    ],
)
def test_negative_security_cases(requirement):
    assert requirement in document()


def test_no_worker_approval():
    text = document()

    assert "no-go" in text
    assert "not implemented" in text
    assert "no production schema deployment" in text
    assert "passing offline tests does not demonstrate" in text
