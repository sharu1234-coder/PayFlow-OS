"""Refund policy, and the agreement between its three copies.

Phase 7G.17. Offline: no database, no network, no provider.

Three groups.

**A.** The pure policy -- amount arithmetic, the refusal
vocabulary, and the refund lifecycle.

**B.** The policy, the model and the migration agreeing. Every
constant that appears in more than one place is compared, because
a refund ledger whose CHECK and whose Python disagree is worse
than one with neither.

**C.** The boundary properties: that a refund cannot borrow a
payment reference's authority, and that the refund reference is
written once at INSERT and is not updatable by anyone.
"""

import importlib.util
import pathlib
import uuid

import pytest

from app.models import payment_audit as vocabulary
from app.models.refunds import (
    REFUND_REASONS,
    REFUND_STATUSES,
    REQUESTED_VIA,
)
from app.payments.contracts import PaymentState, RefundState
from app.payments.refund_policy import (
    MAX_REFUNDS_PER_ATTEMPT,
    MIN_REFUND_MINOR_UNITS,
    REFUNDABLE_ATTEMPT_STATE,
    REFUND_REASON_VALUES,
    REFUND_REFERENCE_PATTERN,
    REFUND_TERMINAL_STATES,
    AttemptRefundSnapshot,
    IllegalRefundTransition,
    RefundOutcome,
    RefundPosture,
    RefundRefusal,
    RefundRefused,
    derive_refund_posture,
    is_refund_reference,
    plan_refund,
    plan_refund_transition,
    refund_rank,
    refund_status_values,
    refund_terminal,
    refundable_balance,
    validate_refund_reason,
)


def load_migration():
    path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "b4e8c2f71a05_payment_refunds.py"
    )

    spec = importlib.util.spec_from_file_location(
        "payment_refunds_migration", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


migration = load_migration()


CAPTURED = 24_990_000  # Rs 2,49,900.00

ORG = uuid.UUID("11111111-1111-1111-1111-111111111111")
ATTEMPT = uuid.UUID("22222222-2222-2222-2222-222222222222")


def snapshot(
    *,
    state=PaymentState.SUCCEEDED,
    amount=CAPTURED,
    refunded=0,
    count=0,
    currency="INR",
):
    return AttemptRefundSnapshot(
        attempt_id=ATTEMPT,
        organization_id=ORG,
        state=state,
        amount_minor_units=amount,
        currency=currency,
        refunded_minor_units=refunded,
        refund_count=count,
    )


# ===============================================================
# A. The pure policy
# ===============================================================


def test_a_partial_refund_is_planned_with_exact_arithmetic():
    plan = plan_refund(
        attempt=snapshot(),
        amount_minor_units=1_000_000,
        currency="INR",
    )

    assert plan.refunded_before == 0
    assert plan.refunded_after == 1_000_000
    assert plan.captured_minor_units == CAPTURED
    assert plan.initial_state is RefundState.PENDING
    assert plan.posture_after is RefundPosture.PARTIAL


def test_a_refund_starts_pending_never_succeeded():
    """A refund is pending until a provider says otherwise.

    The same default Hyperswitch's `RefundStatus` carries. A plan
    that started `succeeded` would be a claim about money nobody
    has moved yet.
    """

    plan = plan_refund(
        attempt=snapshot(),
        amount_minor_units=1_000_000,
        currency="INR",
    )

    assert plan.initial_state is RefundState.PENDING
    assert plan.initial_state is not RefundState.SUCCEEDED


def test_refunding_the_whole_balance_reads_as_full():
    plan = plan_refund(
        attempt=snapshot(refunded=CAPTURED - 1_000_000),
        amount_minor_units=1_000_000,
        currency="INR",
    )

    assert plan.refunded_after == CAPTURED
    assert plan.posture_after is RefundPosture.FULL


def test_one_minor_unit_short_is_still_partial():
    """`FULL` means nothing is left, not nearly nothing.

    Reporting a payment as fully refunded while a unit remains
    would misstate the ledger in the direction that matters.
    """

    assert (
        derive_refund_posture(
            captured_minor_units=CAPTURED,
            refunded_minor_units=CAPTURED - 1,
        )
        is RefundPosture.PARTIAL
    )

    assert (
        derive_refund_posture(
            captured_minor_units=CAPTURED,
            refunded_minor_units=CAPTURED,
        )
        is RefundPosture.FULL
    )


def test_nothing_refunded_reads_as_none():
    assert (
        derive_refund_posture(
            captured_minor_units=CAPTURED,
            refunded_minor_units=0,
        )
        is RefundPosture.NONE
    )


@pytest.mark.parametrize(
    "kwargs, expected",
    [
        (
            {"state": PaymentState.FAILED},
            RefundRefusal.ATTEMPT_NOT_REFUNDABLE,
        ),
        (
            {"state": PaymentState.CANCELLED},
            RefundRefusal.ATTEMPT_NOT_REFUNDABLE,
        ),
        # Authorized is not captured. Razorpay refuses a refund
        # on an uncaptured payment for the same reason.
        (
            {"state": PaymentState.AUTHORIZED},
            RefundRefusal.ATTEMPT_NOT_REFUNDABLE,
        ),
        (
            {"state": PaymentState.PROCESSING},
            RefundRefusal.ATTEMPT_NOT_REFUNDABLE,
        ),
        (
            {"state": PaymentState.CREATED},
            RefundRefusal.ATTEMPT_NOT_REFUNDABLE,
        ),
    ],
)
def test_only_a_succeeded_attempt_may_be_refunded(
    kwargs, expected
):
    with pytest.raises(RefundRefused) as caught:
        plan_refund(
            attempt=snapshot(**kwargs),
            amount_minor_units=1_000_000,
            currency="INR",
        )

    assert caught.value.refusal is expected


def test_the_refundable_state_is_succeeded():
    assert REFUNDABLE_ATTEMPT_STATE is PaymentState.SUCCEEDED


def test_a_currency_mismatch_is_refused_before_the_amount():
    """Order matters: a mismatched currency makes the amount
    meaningless, so it is not reported as an amount problem."""

    with pytest.raises(RefundRefused) as caught:
        plan_refund(
            attempt=snapshot(),
            # Would also exceed the balance in another currency.
            amount_minor_units=CAPTURED * 2,
            currency="USD",
        )

    assert caught.value.refusal is RefundRefusal.CURRENCY_MISMATCH


def test_a_zero_refund_is_refused():
    with pytest.raises(RefundRefused) as caught:
        plan_refund(
            attempt=snapshot(),
            amount_minor_units=0,
            currency="INR",
        )

    assert caught.value.refusal is RefundRefusal.AMOUNT_NOT_POSITIVE


def test_a_sub_unit_refund_is_refused():
    with pytest.raises(RefundRefused) as caught:
        plan_refund(
            attempt=snapshot(),
            amount_minor_units=MIN_REFUND_MINOR_UNITS - 1,
            currency="INR",
        )

    assert (
        caught.value.refusal
        is RefundRefusal.AMOUNT_BELOW_MINIMUM
    )


def test_the_last_dust_may_always_be_refunded_in_full():
    """The floor must not strand a remainder below it.

    Otherwise a payment refunded down to 50 paise could never be
    fully refunded, and the ledger would carry a balance no
    merchant could clear.
    """

    dust = MIN_REFUND_MINOR_UNITS - 50

    plan = plan_refund(
        attempt=snapshot(refunded=CAPTURED - dust),
        amount_minor_units=dust,
        currency="INR",
    )

    assert plan.amount_minor_units == dust
    assert plan.posture_after is RefundPosture.FULL


def test_over_refunding_by_one_unit_is_refused():
    with pytest.raises(RefundRefused) as caught:
        plan_refund(
            attempt=snapshot(),
            amount_minor_units=CAPTURED + 1,
            currency="INR",
        )

    assert (
        caught.value.refusal
        is RefundRefusal.AMOUNT_EXCEEDS_REFUNDABLE
    )
    assert caught.value.refundable_minor_units == CAPTURED


def test_a_refusal_states_the_real_refundable_balance():
    """So a caller can tell a merchant what *would* work."""

    with pytest.raises(RefundRefused) as caught:
        plan_refund(
            attempt=snapshot(refunded=1_000_000),
            amount_minor_units=CAPTURED,
            currency="INR",
        )

    assert caught.value.refundable_minor_units == (
        CAPTURED - 1_000_000
    )


def test_a_fully_refunded_payment_refuses_everything():
    with pytest.raises(RefundRefused) as caught:
        plan_refund(
            attempt=snapshot(refunded=CAPTURED),
            amount_minor_units=MIN_REFUND_MINOR_UNITS,
            currency="INR",
        )

    assert (
        caught.value.refusal
        is RefundRefusal.AMOUNT_EXCEEDS_REFUNDABLE
    )
    assert caught.value.refundable_minor_units == 0


def test_the_refund_count_is_bounded():
    """Defence in depth while there is no rate limiting (G29)."""

    with pytest.raises(RefundRefused) as caught:
        plan_refund(
            attempt=snapshot(count=MAX_REFUNDS_PER_ATTEMPT),
            amount_minor_units=MIN_REFUND_MINOR_UNITS,
            currency="INR",
        )

    assert (
        caught.value.refusal is RefundRefusal.REFUND_LIMIT_REACHED
    )


def test_one_below_the_limit_is_still_allowed():
    plan = plan_refund(
        attempt=snapshot(count=MAX_REFUNDS_PER_ATTEMPT - 1),
        amount_minor_units=MIN_REFUND_MINOR_UNITS,
        currency="INR",
    )

    assert plan.amount_minor_units == MIN_REFUND_MINOR_UNITS


def test_the_balance_never_goes_negative():
    """Clamped rather than returned negative.

    A negative remainder would mean the database CHECK had been
    bypassed, and a caller must not be able to read it as room.
    """

    assert (
        refundable_balance(
            captured_minor_units=100,
            refunded_minor_units=500,
        )
        == 0
    )


def test_a_boolean_amount_is_a_type_error():
    """`True` would otherwise be a one-minor-unit refund."""

    with pytest.raises(TypeError):
        plan_refund(
            attempt=snapshot(),
            amount_minor_units=True,
            currency="INR",
        )

    with pytest.raises(TypeError):
        snapshot(amount=True)


def test_a_negative_amount_is_rejected_outright():
    with pytest.raises(ValueError):
        plan_refund(
            attempt=snapshot(),
            amount_minor_units=-100,
            currency="INR",
        )


def test_a_non_snapshot_attempt_is_a_type_error():
    with pytest.raises(TypeError):
        plan_refund(
            attempt={"amount_minor_units": CAPTURED},
            amount_minor_units=100,
            currency="INR",
        )


# --------------------------------------------- the lifecycle


def test_a_repeated_report_is_a_duplicate():
    decision = plan_refund_transition(
        current=RefundState.PENDING,
        reported=RefundState.PENDING,
    )

    assert decision.outcome is RefundOutcome.IGNORE_DUPLICATE
    assert decision.changes_state is False


def test_pending_to_settled_is_applied():
    for target in (RefundState.SUCCEEDED, RefundState.FAILED):
        decision = plan_refund_transition(
            current=RefundState.PENDING,
            reported=target,
        )

        assert decision.outcome is RefundOutcome.APPLY
        assert decision.changes_state is True


@pytest.mark.parametrize(
    "settled, other",
    [
        (RefundState.SUCCEEDED, RefundState.FAILED),
        (RefundState.FAILED, RefundState.SUCCEEDED),
    ],
)
def test_a_settled_refund_contradicted_raises(settled, other):
    """Loudly, not silently.

    Both terminal states share a rank, so this is a
    contradiction rather than a late report, and dropping it
    would hide either a provider defect or corrupted state.
    """

    with pytest.raises(IllegalRefundTransition):
        plan_refund_transition(current=settled, reported=other)


@pytest.mark.parametrize(
    "settled",
    [RefundState.SUCCEEDED, RefundState.FAILED],
)
def test_a_settled_refund_cannot_go_back_to_pending(settled):
    with pytest.raises(IllegalRefundTransition):
        plan_refund_transition(
            current=settled,
            reported=RefundState.PENDING,
        )


def test_both_settled_states_are_terminal_and_share_a_rank():
    assert REFUND_TERMINAL_STATES == {
        RefundState.SUCCEEDED,
        RefundState.FAILED,
    }

    assert refund_terminal(RefundState.SUCCEEDED)
    assert refund_terminal(RefundState.FAILED)
    assert not refund_terminal(RefundState.PENDING)

    assert refund_rank(RefundState.SUCCEEDED) == refund_rank(
        RefundState.FAILED
    )
    assert refund_rank(RefundState.PENDING) < refund_rank(
        RefundState.SUCCEEDED
    )


def test_a_non_refund_state_is_a_type_error():
    with pytest.raises(TypeError):
        plan_refund_transition(
            current="pending",
            reported=RefundState.SUCCEEDED,
        )


# ===============================================================
# B. The three copies agree
# ===============================================================


def test_the_status_vocabulary_is_identical_everywhere():
    assert refund_status_values() == REFUND_STATUSES
    assert refund_status_values() == migration.REFUND_STATUSES
    assert refund_status_values() == tuple(
        state.value for state in RefundState
    )


def test_the_reason_vocabulary_is_identical():
    """Three declarations, one vocabulary.

    Policy, model and migration each name the reasons. Before
    Phase 7G.17A only the last two existed and nothing compared
    them to a check performed before the INSERT, which is how a
    free-text reason reached the provider. The three-way equality
    is what stops them drifting now that a refusal depends on the
    first one.
    """

    assert REFUND_REASONS == migration.REFUND_REASONS
    assert REFUND_REASON_VALUES == migration.REFUND_REASONS
    assert REFUND_REASON_VALUES == REFUND_REASONS

    # Spelled out once, so a silent edit to all three at the
    # same time still fails.
    assert REFUND_REASON_VALUES == (
        "requested_by_customer",
        "duplicate",
        "fraudulent",
        "order_cancelled",
        "service_not_delivered",
        "other",
    )


@pytest.mark.parametrize("reason", list(REFUND_REASON_VALUES))
def test_every_documented_reason_validates(reason):
    assert validate_refund_reason(reason) == reason


@pytest.mark.parametrize(
    "reason",
    [
        "",
        "REQUESTED_BY_CUSTOMER",
        "requested_by_customer ",
        "requested-by-customer",
        "because the customer shouted at me",
        "other; DROP TABLE payflow.payment_refunds",
        "null",
    ],
)
def test_an_unrecognised_reason_is_refused(reason):
    """Refused, with a stable code, before anything moves.

    The database CHECK would also refuse every one of these --
    but only at the INSERT, which happens after the reservation
    has committed and after the provider has been asked to move
    money. That is the defect Phase 7G.17A fixed, and these are
    the values that reach it.
    """

    with pytest.raises(RefundRefused) as caught:
        validate_refund_reason(reason)

    assert (
        caught.value.refusal
        is RefundRefusal.REASON_NOT_RECOGNISED
    )


@pytest.mark.parametrize(
    "reason",
    [None, 0, 1, True, False, b"duplicate", ["duplicate"]],
)
def test_a_reason_of_the_wrong_type_is_refused(reason):
    """Refused, not coerced. ``str(True)`` is not a reason."""

    with pytest.raises(RefundRefused) as caught:
        validate_refund_reason(reason)

    assert (
        caught.value.refusal
        is RefundRefusal.REASON_NOT_RECOGNISED
    )


def test_the_reason_refusal_is_a_published_api_code():
    """Every refusal the policy can raise must be publishable.

    A refusal whose code the HTTP layer does not know becomes
    ``invalid_request``, which would turn a precise answer into a
    vague one.
    """

    from app.api.merchant_api import CODES

    for refusal in RefundRefusal:
        assert refusal.value in CODES, refusal.value


def test_the_request_channels_are_identical():
    assert REQUESTED_VIA == migration.REQUESTED_VIA
    assert REQUESTED_VIA == ("dashboard", "api")


def test_the_reference_pattern_is_identical():
    assert (
        REFUND_REFERENCE_PATTERN
        == migration.REFUND_REFERENCE_PATTERN
    )


def test_the_audit_vocabulary_matches_the_migration():
    """Subject types are still this migration's.

    Event types are NOT: Phase 7G.19's e6b2f04d8a17 widened that
    CHECK by one value for `checkout_session.denied`, so this
    migration is no longer its last author. The full comparison
    lives in `tests/test_payment_audit_migration.py`, which
    loads the current author and pins the delta to exactly one
    value. What is asserted here is the part this migration still
    owns, plus that the only difference is the one Phase 7G.19
    added -- so a THIRD author could not appear without failing
    one of the two.
    """

    assert vocabulary.SUBJECT_TYPES == migration.SUBJECT_TYPES

    assert (
        set(vocabulary.EVENT_TYPES) - set(migration.EVENT_TYPES)
        == {"checkout_session.denied"}
    )
    assert (
        set(migration.EVENT_TYPES) - set(vocabulary.EVENT_TYPES)
        == set()
    )


def test_the_model_and_migration_declare_the_same_checks():
    """The assertion that catches a renamed or missing CHECK.

    Counting them is not enough: the first run of this migration
    created all fifteen with a doubled `ck_payment_refunds_`
    prefix, and three of those were then truncated to an
    unpredictable hash by the 63-character identifier limit. A
    count passed. This compares names.
    """

    from app.core.model_base import Base

    import app.models  # noqa: F401  (registers every table)

    table = Base.metadata.tables["payflow.payment_refunds"]

    model_checks = {
        constraint.name
        for constraint in table.constraints
        if type(constraint).__name__ == "CheckConstraint"
    }

    migration_checks = {
        migration.check_name(migration.TABLE, suffix)
        for suffix, _ in migration.table_checks()
    }

    assert model_checks == migration_checks
    assert len(model_checks) == 15


def test_no_check_name_is_doubled_or_truncated():
    migration_checks = [
        migration.check_name(migration.TABLE, suffix)
        for suffix, _ in migration.table_checks()
    ]

    for name in migration_checks:
        assert name.count("ck_payment_refunds") == 1, name
        # PostgreSQL truncates past 63 and appends a hash, which
        # a later migration could not then drop by name.
        assert len(name) <= 63, (name, len(name))


def test_the_attempt_checks_are_named_predictably():
    for suffix, _ in migration.attempt_checks():
        name = migration.check_name(
            migration.ATTEMPTS_TABLE, suffix
        )

        assert name.count("ck_payment_attempts") == 1
        assert len(name) <= 63


# ===============================================================
# C. Boundaries
# ===============================================================


def test_a_refund_reference_is_not_a_payment_reference():
    """Different prefix, so neither can be stored as the other.

    Phase 7G.15 recorded that the payment reference registry's
    CHECK admits `^sim_pay_...` only, so it cannot hold a refund
    reference -- and it is not asked to.
    """

    assert is_refund_reference("sim_ref_" + "a" * 32)
    assert not is_refund_reference("sim_pay_" + "a" * 32)
    assert not is_refund_reference("sim_ref_" + "A" * 32)
    assert not is_refund_reference("sim_ref_" + "a" * 31)
    assert not is_refund_reference("sim_ref_" + "a" * 33)
    assert not is_refund_reference("")
    assert not is_refund_reference(None)
    assert not is_refund_reference(b"sim_ref_" + b"a" * 32)


def test_the_reference_is_insertable_but_never_updatable():
    """The rule Phase 7G.15 established, applied to refunds.

    A provider reference is written once, at INSERT, from a
    result the adapter returned. If `provider_refund_id` were
    ever in `UPDATE_COLUMNS`, a settled refund could be
    re-attributed to a different provider record.
    """

    assert "provider_refund_id" in migration.INSERT_COLUMNS
    assert "provider_refund_id" not in migration.UPDATE_COLUMNS


def test_the_ledger_facts_are_not_updatable():
    """What a recorded refund may never become."""

    for immutable in (
        "id",
        "organization_id",
        "attempt_id",
        "order_id",
        "amount_minor_units",
        "currency",
        "provider_code",
        "provider_refund_id",
        "idempotency_key",
        "reason",
        "requested_via",
        "requested_by_user_id",
        "requested_by_key_identifier",
        "created_at",
    ):
        assert immutable not in migration.UPDATE_COLUMNS


def test_only_how_a_refund_resolved_is_updatable():
    assert set(migration.UPDATE_COLUMNS) == {
        "status",
        "completed_at",
        "failure_code",
    }


def test_completion_is_written_at_insert():
    """Because the completion CHECK is checked per statement.

    Inserting a settled refund and then filling in
    `completed_at` is two statements, and the first one violates
    `(status = 'pending') = (completed_at IS NULL)`. This is a
    real defect that the end-to-end run caught.
    """

    assert "completed_at" in migration.INSERT_COLUMNS
    assert "failure_code" in migration.INSERT_COLUMNS


def test_the_service_statement_matches_the_insert_grant():
    """The statement and the privilege cannot drift apart.

    If the service emitted a column the grant omits, the refund
    path would fail only at runtime, against a real database.
    """

    from app.services.refunds import refund_insert_statement

    statement = refund_insert_statement(
        {name: None for name in migration.INSERT_COLUMNS}
    )

    assert (
        tuple(c.name for c in statement.table.columns)
        == migration.INSERT_COLUMNS
    )


def test_the_refund_table_is_under_row_level_security():
    """Unlike checkout_sessions, which is excluded on purpose.

    The exclusion there was specific: a checkout token is what
    establishes the tenant, so a tenant predicate would be
    circular. A refund is reached only after a principal has
    already proved a tenant, so it takes the shared policy.
    """

    statements = migration.rls_statements()

    assert any(
        "ENABLE ROW LEVEL SECURITY" in s for s in statements
    )
    assert any(
        "CREATE POLICY tenant_scope" in s for s in statements
    )
    # No TO clause, so it binds PUBLIC -- including a role added
    # later.
    assert not any(" TO " in s for s in statements)


def test_the_tenant_predicate_is_the_shared_one():
    """Restated in every migration, identical in all of them."""

    assert migration.TENANT_SETTING == "payflow.tenant_id"
    assert migration.POLICY == "tenant_scope"
    assert (
        migration.TENANT_PREDICATE
        == "organization_id = NULLIF(current_setting("
        "'payflow.tenant_id', true), '')::uuid"
    )


def test_the_runtime_gets_no_destructive_privilege():
    statements = " ".join(migration.privilege_statements())

    assert "GRANT DELETE" not in statements
    assert "GRANT TRUNCATE" not in statements
    assert "GRANT REFERENCES" not in statements
    assert "GRANT TRIGGER" not in statements
    assert "GRANT ALL" not in statements


def test_neither_webhook_identity_is_granted_anything():
    """They have no business reading a merchant's refunds."""

    statements = migration.privilege_statements()

    grants = [s for s in statements if s.startswith("GRANT")]

    for role in (
        "payflow_webhook_verifier",
        "payflow_webhook_ingestor",
    ):
        assert not any(role in s for s in grants), role

    # And both are explicitly revoked first.
    assert any(
        "REVOKE ALL" in s
        and "payflow_webhook_verifier" in s
        and "payflow_webhook_ingestor" in s
        for s in statements
    )


def test_the_only_attempt_grant_is_the_refunded_total():
    """Nothing else about an attempt becomes writable."""

    attempt_grants = [
        s
        for s in migration.privilege_statements()
        if "payment_attempts" in s
    ]

    assert len(attempt_grants) == 1
    assert "GRANT UPDATE (refunded_minor_units)" in (
        attempt_grants[0]
    )


def test_the_trigger_guards_both_immutable_columns():
    sql = migration.trigger_function_sql()

    assert "provider_refund_id" in sql
    assert "amount_minor_units" in sql
    assert sql.count("RAISE EXCEPTION") == 2
    assert "BEGIN" in sql


def test_the_trigger_function_is_not_executable_by_anyone():
    """CREATE FUNCTION grants EXECUTE to PUBLIC by default."""

    revokes = " ".join(migration.revoke_function_sql())

    assert "FROM PUBLIC" in revokes
    assert "FROM payflow_runtime" in revokes


def test_the_downgrade_refuses_to_destroy_evidence():
    """A refund is a financial record, not application state."""

    source = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "b4e8c2f71a05_payment_refunds.py"
    ).read_text(encoding="utf-8")

    downgrade = source.split("def downgrade()", 1)[1]

    assert "Refusing to drop recorded financial evidence" in (
        downgrade
    )
    assert "CASCADE" not in downgrade


def test_there_is_no_fee_on_a_refund_either():
    """The platform has no fee model, including on the way out.

    Phase 7G.16 asserted this for payments. A refund that
    quietly kept a fee would be the most expensive place for
    that claim to stop being true.
    """

    from app.core.model_base import Base

    import app.models  # noqa: F401

    table = Base.metadata.tables["payflow.payment_refunds"]

    for column in table.columns:
        assert "fee" not in column.name.lower()

    assert not any(
        "fee" in name.lower()
        for name, _ in migration.table_checks()
    )
