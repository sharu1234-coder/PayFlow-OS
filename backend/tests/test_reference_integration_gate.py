"""Offline production-shaped reference integration review.

Checks existing source and a candidate lock-order model only.

Does not test database concurrency, deploy migrations, grant
permissions or authorize payment and worker operations.
"""

import ast
from pathlib import Path

import pytest
import app.services.payment_attempts as service


ROOT = Path(__file__).resolve().parents[2]

DOC = ROOT / "docs/PAYMENT_REFERENCE_INTEGRATION_GATE.md"

ATTEMPTS = ROOT / "backend/app/services/payment_attempts.py"

LINKAGE = ROOT / "backend/app/services/webhook_payment_linkage.py"

WEBHOOKS = ROOT / "backend/app/models/webhooks.py"

PAYMENTS = ROOT / "backend/app/models/payments.py"

MIGRATION = ROOT / (
    "backend/alembic/versions/"
    "b2c1f20a7d31_payment_persistence_foundation.py"
)


def read(path):
    return path.read_text(encoding="utf-8")


def design():
    return read(DOC).casefold()


def test_existing_provider_identity_mismatch():
    attempts = read(ATTEMPTS)
    webhooks = read(WEBHOOKS)

    assert 'SANDBOX_PROVIDER_CODE = "sandbox"' in attempts
    assert "provider_code = 'sandbox_sim'" in webhooks


def test_existing_attempt_lock_and_null_reference():
    source = read(ATTEMPTS)

    assert ".with_for_update(of=PaymentOrder)" in source
    assert "ATTEMPT_INSERT_COLUMNS" in source
    assert "provider_payment_id=None" not in source
    assert "provider_payment_id" not in (
        service.ATTEMPT_INSERT_COLUMNS
    )


def test_current_linkage_has_inbox_advisory_lock():
    source = read(LINKAGE)

    assert "pg_advisory_xact_lock" in source
    assert "_advisory_lock_key" in source


def test_reference_uniqueness_exists():
    tree = ast.parse(read(PAYMENTS))

    model = next(
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef)
        and node.name == "PaymentAttempt"
    )

    unique_fields = []

    for node in ast.walk(model):
        if not isinstance(node, ast.Call):
            continue

        if not (
            isinstance(node.func, ast.Name)
            and node.func.id == "UniqueConstraint"
        ):
            continue

        fields = tuple(
            item.value
            for item in node.args
            if isinstance(item, ast.Constant)
            and isinstance(item.value, str)
        )

        unique_fields.append(fields)

    assert (
        "organization_id",
        "provider_code",
        "provider_payment_id",
    ) in unique_fields

    # Current source does not provide this exact
    # proposed composite FK target.
    assert ("organization_id", "id") not in unique_fields


def test_current_grants_expose_reference_writes():
    migration = read(MIGRATION)

    assert '"GRANT SELECT, INSERT ON TABLE "' in migration

    assert (
        "GRANT UPDATE (status, provider_payment_id)"
        in migration
    )


LOCK_PHASES = {
    "registry": 0,
    "order": 1,
    "attempt": 2,
    "inbox": 3,
}


def candidate_lock_plan_is_ordered(locks):
    """Pure model; not proof of PostgreSQL safety."""

    kinds = [lock.split(":", 1)[0] for lock in locks]

    if any(kind not in LOCK_PHASES for kind in kinds):
        return False

    phases = [LOCK_PHASES[kind] for kind in kinds]

    if phases != sorted(phases):
        return False

    registry_keys = [
        lock.split(":", 1)[1]
        for lock in locks
        if lock.startswith("registry:")
    ]

    return registry_keys == sorted(registry_keys)


@pytest.mark.parametrize(
    "locks",
    [
        ("registry:a",),
        ("order:a", "attempt:a"),
        ("registry:a", "order:a", "attempt:a"),
        (
            "registry:a",
            "order:a",
            "attempt:a",
            "inbox:a",
        ),
        (
            "registry:a",
            "registry:b",
            "order:a",
            "attempt:a",
        ),
    ],
)
def test_candidate_lock_order_accepts_valid_paths(locks):
    assert candidate_lock_plan_is_ordered(locks)


@pytest.mark.parametrize(
    "locks",
    [
        ("order:a", "registry:a"),
        ("attempt:a", "registry:a"),
        ("inbox:a", "registry:a"),
        ("registry:b", "registry:a"),
        ("registry:a", "attempt:a", "order:a"),
        ("unknown:a",),
    ],
)
def test_candidate_lock_order_rejects_inversions(locks):
    assert not candidate_lock_plan_is_ordered(locks)


@pytest.mark.parametrize(
    "requirement",
    [
        "trusted authorization",
        "provider identity compatibility",
        "do not silently map sandbox to sandbox_sim",
        "registry identity rows",
        "payment order row",
        "payment attempt row",
        "verified inbox record row",
        "reference replacement",
        "deterministic key order",
        "roll back",
        "defensive trigger",
        "orm",
        "composite foreign key",
        "security definer",
        "public execute",
        "search_path",
        "late-arriving reference",
        "idempotent reconsideration",
        "no-go",
    ],
)
def test_integration_review_requirements(requirement):
    assert requirement in design()


def test_worker_and_payment_actions_remain_blocked():
    source = design()

    assert "quarantine worker activation remains blocked" in source
    assert "no migration is created or executed" in source
    assert "no gateway call" in source
    assert "cannot prove real postgresql deadlock freedom" in source
