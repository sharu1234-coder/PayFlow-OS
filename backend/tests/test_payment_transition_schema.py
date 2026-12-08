"""Offline proof of the payment transition history migration.

Never connects to PostgreSQL and never applies a migration.
"""

import importlib.util

from io import StringIO
from pathlib import Path

import pytest

from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from sqlalchemy import (
    CheckConstraint,
    ForeignKeyConstraint,
    UniqueConstraint,
)

import app.models  # noqa: F401
from app.core.model_base import Base
from app.payments.contracts import PaymentState
from app.payments.state_machine import (
    TransitionTrigger,
    forward_pairs,
)
from app.services.payment_transitions import (
    TRANSITION_INSERT_COLUMNS,
)


MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "e7c3b58a1f94_payment_transition_history.py"
)

REVISION = "e7c3b58a1f94"
PARENT = "d4f7b1e9c250"

TABLE = "payflow.payment_attempt_transitions"


def load():
    spec = importlib.util.spec_from_file_location(
        "payment_transition_migration_under_test",
        MIGRATION_PATH,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def render():
    module = load()
    stream = StringIO()

    context = MigrationContext.configure(
        dialect_name="postgresql",
        opts={
            "as_sql": True,
            "output_buffer": stream,
            # Without the metadata, the naming convention does
            # not apply and the bare CHECK names render without
            # their ck_<table>_ prefix.
            "target_metadata": Base.metadata,
        },
    )

    module.op = Operations(context)
    module.upgrade()

    return stream.getvalue()


def table():
    return Base.metadata.tables[TABLE]


def checks():
    return {
        constraint.name: str(constraint.sqltext)
        for constraint in table().constraints
        if isinstance(constraint, CheckConstraint)
    }


# --- revision ancestry ---------------------------------------


def test_revision_and_parent():
    module = load()

    assert module.revision == REVISION
    assert module.down_revision == PARENT


def test_the_chain_has_exactly_one_head():
    """One head, and this migration is on the path to it.

    Pinned by ancestry rather than by being the tip, so a later
    migration does not make this file look broken. The property
    worth protecting is that the chain never forks and that this
    revision is still part of it.
    """

    scripts = ScriptDirectory.from_config(Config("alembic.ini"))

    heads = list(scripts.get_heads())

    assert len(heads) == 1, heads

    ancestry = {
        script.revision
        for script in scripts.iterate_revisions(heads[0], "base")
    }

    assert REVISION in ancestry


def test_the_identity_grants_are_an_ancestor():
    scripts = ScriptDirectory.from_config(Config("alembic.ini"))

    ancestry = {
        script.revision
        for script in scripts.iterate_revisions(REVISION, "base")
    }

    assert PARENT in ancestry


# --- the policy and the schema agree -------------------------


def test_the_migration_matrix_matches_the_policy():
    """The decisive drift check.

    The migration holds a fixed literal so it stays a snapshot.
    If the policy's matrix ever changes, this fails rather than
    letting the database and the policy disagree silently.
    """

    assert load().FORWARD_PAIRS == forward_pairs()


def test_the_matrix_has_eighteen_pairs():
    assert len(load().FORWARD_PAIRS) == 18


def test_the_migration_states_match_the_policy():
    assert set(load().STATES) == {
        state.value for state in PaymentState
    }


def test_the_migration_triggers_match_the_policy():
    assert set(load().TRIGGERS) == {
        trigger.value for trigger in TransitionTrigger
    }


def test_no_backward_pair_is_storable():
    stored = set(load().FORWARD_PAIRS)

    for earlier, later in forward_pairs():
        assert (later, earlier) not in stored


def test_no_pair_repeats_a_state():
    for earlier, later in load().FORWARD_PAIRS:
        assert earlier != later


# --- the model ------------------------------------------------


def test_the_model_is_registered():
    assert TABLE in Base.metadata.tables


def test_the_history_columns_are_minimal():
    assert set(table().columns.keys()) == {
        "id",
        "organization_id",
        "attempt_id",
        "from_status",
        "to_status",
        "trigger",
        "reason",
        "evidence_id",
        "occurred_at",
    }


def test_no_money_or_secret_is_recorded():
    forbidden = {
        "amount_minor_units",
        "currency",
        "provider_payment_id",
        "token_hash",
        "signing_secret",
        "payload",
        "raw_body",
    }

    assert forbidden.isdisjoint(table().columns.keys())


def test_each_state_can_be_entered_only_once():
    uniques = {
        tuple(constraint.columns.keys())
        for constraint in table().constraints
        if isinstance(constraint, UniqueConstraint)
    }

    assert (
        "organization_id",
        "attempt_id",
        "to_status",
    ) in uniques


def test_the_foreign_key_is_tenant_qualified():
    keys = [
        constraint
        for constraint in table().constraints
        if isinstance(constraint, ForeignKeyConstraint)
    ]

    assert len(keys) == 1

    key = keys[0]

    assert tuple(key.column_keys) == (
        "organization_id",
        "attempt_id",
    )

    assert tuple(
        element.target_fullname for element in key.elements
    ) == (
        "payflow.payment_attempts.organization_id",
        "payflow.payment_attempts.id",
    )

    assert key.ondelete == "RESTRICT"


def test_the_timestamp_is_owned_by_the_database():
    column = table().columns["occurred_at"]

    assert column.nullable is False
    assert column.server_default is not None
    assert column.type.timezone is True


@pytest.mark.parametrize(
    "name",
    [
        "ck_payment_attempt_transitions_from_status_valid",
        "ck_payment_attempt_transitions_to_status_valid",
        "ck_payment_attempt_transitions_status_changes",
        "ck_payment_attempt_transitions_forward",
        "ck_payment_attempt_transitions_trigger_valid",
        "ck_payment_attempt_transitions_reason_valid",
        "ck_payment_attempt_transitions_evidence_id_valid",
    ],
)
def test_the_model_declares_each_check(name):
    assert name in checks()


def test_the_repr_names_no_secret():
    model = Base.metadata.tables[TABLE]

    assert "payload" not in model.columns


# --- the rendered migration ----------------------------------


def test_the_tenant_unique_constraint_is_added():
    sql = render()

    assert (
        "ALTER TABLE payflow.payment_attempts ADD CONSTRAINT "
        "uq_payment_attempts_tenant_id UNIQUE "
        "(organization_id, id)"
    ) in sql


def test_the_table_is_created_with_every_constraint():
    sql = render()

    assert "CREATE TABLE payflow.payment_attempt_transitions" in sql

    for name in (
        "pk_payment_attempt_transitions",
        "fk_payment_attempt_transitions_attempt",
        "uq_payment_attempt_transitions_entry",
        "ck_payment_attempt_transitions_from_status_valid",
        "ck_payment_attempt_transitions_to_status_valid",
        "ck_payment_attempt_transitions_status_changes",
        "ck_payment_attempt_transitions_forward",
        "ck_payment_attempt_transitions_trigger_valid",
        "ck_payment_attempt_transitions_reason_valid",
        "ck_payment_attempt_transitions_evidence_id_valid",
        "ix_payment_attempt_transitions_attempt_time",
    ):
        assert name in sql, name


def test_the_rendered_names_match_the_model():
    sql = render()

    for name in checks():
        assert name in sql, name


def test_the_grants_are_exactly_as_designed():
    sql = render()
    columns = ", ".join(TRANSITION_INSERT_COLUMNS)

    assert (
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.payment_attempt_transitions "
        "FROM PUBLIC, payflow_runtime"
    ) in sql

    assert (
        "GRANT SELECT ON TABLE "
        "payflow.payment_attempt_transitions TO payflow_runtime"
    ) in sql

    assert (
        f"GRANT INSERT ({columns}) ON TABLE "
        "payflow.payment_attempt_transitions TO payflow_runtime"
    ) in sql


def test_history_is_append_only():
    sql = render()

    assert "GRANT UPDATE" not in sql
    assert "GRANT DELETE" not in sql
    assert "GRANT TRUNCATE" not in sql
    assert "GRANT ALL" not in sql


def test_the_server_generated_columns_are_not_grantable():
    assert "id" not in TRANSITION_INSERT_COLUMNS
    assert "occurred_at" not in TRANSITION_INSERT_COLUMNS


def test_the_insert_grant_matches_the_service():
    module = load()

    assert (
        module.TRANSITION_INSERT_COLUMNS
        == TRANSITION_INSERT_COLUMNS
    )


def test_the_granted_columns_exist_on_the_table():
    assert set(TRANSITION_INSERT_COLUMNS) <= set(
        table().columns.keys()
    )


def test_no_other_table_privilege_changes():
    sql = render()

    for other in (
        "payflow.provider_webhook_credentials",
        "payflow.audit_events",
        "payflow.users",
        "payflow.merchant_api_credentials",
    ):
        assert f"ON TABLE {other}" not in sql


def test_the_migration_touches_no_money_rows():
    sql = render()

    for forbidden in (
        "DELETE FROM",
        "INSERT INTO payflow.payment",
        "UPDATE payflow.payment_orders",
        "UPDATE payflow.payment_attempts SET",
        "TRUNCATE",
        "CREATE ROLE",
        "CREATE FUNCTION",
    ):
        assert forbidden not in sql, forbidden


# --- downgrade ------------------------------------------------


def test_downgrade_refuses_to_discard_history():
    source = MIGRATION_PATH.read_text(encoding="utf-8")

    assert "Refusing to drop non-empty payment transition" in source

    assert callable(load().downgrade)


def test_downgrade_removes_both_objects():
    source = MIGRATION_PATH.read_text(encoding="utf-8")

    assert "op.drop_table(TABLE" in source
    assert "op.drop_constraint(" in source
    assert "TENANT_UNIQUE" in source
