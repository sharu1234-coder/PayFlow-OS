"""Offline contract for proposed reference concurrency.

Documentation and existing-prototype checks only.
These tests do not execute concurrent PostgreSQL sessions.
"""

from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]

PROTOCOL = ROOT / (
    "docs/PAYMENT_REFERENCE_CONCURRENCY_PROTOCOL.md"
)

POC = ROOT / (
    "backend/tests/test_reference_ownership_poc_postgres.py"
)

RUNTIME = ROOT / (
    "backend/tests/test_reference_runtime_boundary_postgres.py"
)


def protocol():
    return PROTOCOL.read_text(encoding="utf-8").casefold()


@pytest.mark.parametrize(
    "requirement",
    [
        "organization_id",
        "provider_code",
        "provider_payment_id",
        "unclaimed",
        "claimed",
        "retired",
        "unique constraint",
        "on conflict do nothing",
        "read committed",
        "for update",
        "subsequent statement",
        "recheck",
    ],
)
def test_reservation_contract(requirement):
    assert requirement in protocol()


@pytest.mark.parametrize(
    "requirement",
    [
        "independently authorized",
        "least-privilege",
        "database write",
        "cannot",
        "same durable reference identity",
        "atomically",
        "cannot promote",
        "unclaimed",
    ],
)
def test_ownership_authorization_contract(requirement):
    assert requirement in protocol()


@pytest.mark.parametrize(
    "requirement",
    [
        "case a:",
        "case b:",
        "case c:",
        "case d:",
        "case e:",
        "case f:",
        "case g:",
        "case h:",
        "case i:",
        "case j:",
    ],
)
def test_scheduling_cases(requirement):
    assert requirement in protocol()


@pytest.mark.parametrize(
    "requirement",
    [
        "lock-order inversion",
        "after update",
        "deadlock",
        "deterministic lock ordering",
        "reference replacement",
        "rollback",
        "lock timeout",
    ],
)
def test_lock_order_risks(requirement):
    assert requirement in protocol()


@pytest.mark.parametrize(
    "requirement",
    [
        "review_pending",
        "idempotent reconsideration",
        "later independently authorized claim",
        "read-only provider confirmation",
        "no irreversible quarantine",
        "settlement",
        "refund",
    ],
)
def test_late_reference_policy(requirement):
    assert requirement in protocol()


def test_existing_prototype_cannot_claim_reserved_row():
    source = POC.read_text(encoding="utf-8")

    assert "ON CONFLICT DO NOTHING" in source
    assert "IF NOT FOUND THEN" in source
    assert "'claimed', 'retired'" in source


def test_existing_runtime_experiment_is_not_concurrency_proof():
    source = RUNTIME.read_text(encoding="utf-8").casefold()

    assert "does not establish concurrent" in source
    assert "payflow_runtime" in source


def test_work_remains_non_deployable():
    source = protocol()

    assert "not implemented" in source
    assert "no-go" in source
    assert "quarantine worker remains disabled" in source
    assert "does not prove" in source
    assert "original port 5432" in source
