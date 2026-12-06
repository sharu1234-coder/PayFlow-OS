"""The refund rate limiter's policy, offline.

Phase 7G.18, gap G29.

No database, no clock, no sleeping. ``plan_refund_rate_limit`` is
a pure function of the measurements it is handed, so exhaustion,
recovery and the exact ``Retry-After`` are all arithmetic that can
be checked directly. That is the point of separating the policy
from the store: a limiter whose behaviour could only be observed
by waiting would be tested by flaky tests or not at all.

Four groups.

**A.** The arithmetic: below, at and over each ceiling, and what
the caller is told to wait.

**B.** The vocabulary, pinned three ways -- policy, model and
migration -- because a scope the database refuses would be a
bucket no limiter can write, and a scope the database admits but
no rule covers would be a bucket nothing reads.

**C.** Rule and observation validation, including the values that
must be refused rather than coerced.

**D.** Configuration: that the shipped defaults are what the
report documents, and that a missing setting falls back to a
default rather than to no limit.
"""

import importlib.util
import pathlib

import pytest

from app.models.request_throttle import (
    SCOPES as TABLE_SCOPES,
    SUBJECT_PATTERN,
)
from app.payments.refund_rate_policy import (
    DEFAULT_RULES,
    MAX_CEILING,
    MAX_SUBJECT_CHARS,
    MAX_WINDOW_SECONDS,
    SCOPE_ACTOR,
    SCOPE_DENIED,
    SCOPE_ORG,
    SCOPE_PAYMENT,
    SCOPES,
    RateLimitRule,
    RefundRateScope,
    ScopeObservation,
    plan_refund_rate_limit,
    retry_after_seconds,
    rules_from_settings,
)


MIGRATION = "f2c9a47e81d3_refund_throttle_store.py"

# Phase 7G.19 renamed the table and widened its scope CHECK. The
# historical migration above is unchanged and still names four
# scopes; this one names every scope the table admits now.
RENAME_MIGRATION = "b7e4c9a21f58_rename_request_throttle.py"


def load_migration(filename: str = MIGRATION):
    """Load a migration module without running Alembic.

    ``utf-8-sig`` because several files in this repository carry a
    byte-order mark.
    """

    path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / filename
    )

    spec = importlib.util.spec_from_file_location(
        f"{filename.split('_')[0]}_migration_under_test", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


migration = load_migration()
rename_migration = load_migration(RENAME_MIGRATION)

# Phase 7G.21 widened this CHECK again, for the merchant API's
# remaining reads. Not the authority for the current set any
# more -- see DASHBOARD_WIDEN_MIGRATION below -- but still history
# and still names what it always named.
WIDEN_MIGRATION = "b4d7f29a63e8_widen_request_throttle_read_scopes.py"
widen_migration = load_migration(WIDEN_MIGRATION)

# Phase 7G.24 widened this CHECK a third time, for the dashboard's
# refund-synchronize route. Not the authority for the current set
# any more -- see SESSION_WIDEN_MIGRATION below -- but still
# history and still names what it always named.
DASHBOARD_WIDEN_MIGRATION = (
    "3fa06a73e476_widen_request_throttle_dashboard_refund.py"
)
dashboard_widen_migration = load_migration(DASHBOARD_WIDEN_MIGRATION)

# Phase 7G.25 widened this CHECK a fourth time, for dashboard/
# session read protection, session-authenticated payment
# initiation, and card-testing resistance. The authority for the
# current set.
SESSION_WIDEN_MIGRATION = (
    "1cf9e4df2da2_widen_request_throttle_session_surfaces.py"
)
session_widen_migration = load_migration(SESSION_WIDEN_MIGRATION)


def _observations(**counts):
    """Build a full observation set, defaulting to empty buckets.

    Full, because ``plan_refund_rate_limit`` refuses a scope it
    was given a rule for but no measurement of -- a limiter that
    silently skipped an unreadable bucket would be the hole this
    phase exists to close.
    """

    built = {}

    for scope in SCOPES:
        count, age = counts.get(scope, (0, None))

        built[scope] = ScopeObservation(
            scope=scope,
            count=count,
            oldest_age_seconds=age,
        )

    return built


# ===============================================================
# A. The arithmetic
# ===============================================================


def test_an_empty_window_is_allowed():
    verdict = plan_refund_rate_limit(_observations())

    assert verdict.allowed is True
    assert verdict.scope is None
    assert verdict.retry_after_seconds == 0


@pytest.mark.parametrize("rule", list(DEFAULT_RULES))
def test_one_below_the_ceiling_is_allowed(rule):
    verdict = plan_refund_rate_limit(
        _observations(
            **{rule.scope: (rule.ceiling - 1, 1.0)}
        )
    )

    assert verdict.allowed is True, rule.scope


@pytest.mark.parametrize("rule", list(DEFAULT_RULES))
def test_exactly_at_the_ceiling_is_allowed(rule):
    """A ceiling of twenty permits twenty requests.

    ``count`` includes the request being decided -- the service
    records before it asks -- so the ceiling is the last allowed
    request, not the first refused one.

    This direction was wrong in the first implementation, which
    compared ``>=`` and therefore permitted ``ceiling - 1``: a
    ceiling of one refused everything. The concurrency test in
    ``test_refund_throttle_postgres.py`` found it by setting a
    ceiling of one and watching both workers be refused.
    """

    verdict = plan_refund_rate_limit(
        _observations(**{rule.scope: (rule.ceiling, 1.0)})
    )

    assert verdict.allowed is True, rule.scope


@pytest.mark.parametrize("rule", list(DEFAULT_RULES))
def test_one_past_the_ceiling_is_refused(rule):
    verdict = plan_refund_rate_limit(
        _observations(**{rule.scope: (rule.ceiling + 1, 1.0)})
    )

    assert verdict.allowed is False, rule.scope
    assert verdict.scope == rule.scope


def test_a_ceiling_of_one_permits_exactly_one():
    """The case that exposed the off-by-one.

    With the wrong comparison this bucket admitted nothing at
    all, which is the single most damaging misconfiguration a
    limiter can have: it looks like an outage.
    """

    rule = RateLimitRule(
        scope=SCOPE_ORG, window_seconds=60, ceiling=1
    )

    first = plan_refund_rate_limit(
        _observations(**{SCOPE_ORG: (1, 0.0)}), rules=(rule,)
    )

    assert first.allowed is True

    second = plan_refund_rate_limit(
        _observations(**{SCOPE_ORG: (2, 0.0)}), rules=(rule,)
    )

    assert second.allowed is False


@pytest.mark.parametrize("rule", list(DEFAULT_RULES))
def test_far_over_the_ceiling_is_refused(rule):
    verdict = plan_refund_rate_limit(
        _observations(
            **{rule.scope: (rule.ceiling + 500, 1.0)}
        )
    )

    assert verdict.allowed is False, rule.scope
    assert verdict.scope == rule.scope


def test_the_window_resets_as_the_oldest_row_ages_out():
    """Recovery, without waiting for it.

    A full bucket whose oldest row is older than the window has
    nothing left inside it, so the count the store measures is
    zero and the request is admitted. Expressed as the store
    would report it, rather than by mutating state.
    """

    rule = DEFAULT_RULES[0]

    full = plan_refund_rate_limit(
        _observations(**{rule.scope: (rule.ceiling + 1, 0.0)})
    )

    assert full.allowed is False

    # The same bucket, one window later: the rows have aged out,
    # so the window count is zero.
    expired = plan_refund_rate_limit(
        _observations(**{rule.scope: (0, None)})
    )

    assert expired.allowed is True


def test_the_first_breached_scope_in_rule_order_is_reported():
    """Reproducible, so the same traffic always reports the same
    scope. Every bucket is over its ceiling here; the answer must
    be the first rule, not whichever dict iteration produced.
    """

    over = {
        rule.scope: (rule.ceiling + 1, 1.0)
        for rule in DEFAULT_RULES
    }


    verdict = plan_refund_rate_limit(_observations(**over))

    assert verdict.allowed is False
    assert verdict.scope == DEFAULT_RULES[0].scope


def test_a_tighter_scope_refuses_before_a_looser_one_fills():
    """The per-payment bucket is the point of having one.

    Five requests against one payment is under the per-tenant
    ceiling of twenty, so without the payment scope this traffic
    would be admitted.
    """

    payment_rule = next(
        rule
        for rule in DEFAULT_RULES
        if rule.scope == SCOPE_PAYMENT
    )

    verdict = plan_refund_rate_limit(
        _observations(
            **{
                SCOPE_ORG: (payment_rule.ceiling + 1, 1.0),
                SCOPE_PAYMENT: (payment_rule.ceiling + 1, 1.0),
            }
        )
    )

    assert verdict.allowed is False
    assert verdict.scope == SCOPE_PAYMENT


# ---------------------------------------------------------------
# Retry-After
# ---------------------------------------------------------------


def test_retry_after_is_the_time_until_the_oldest_row_expires():
    assert (
        retry_after_seconds(
            window_seconds=60, oldest_age_seconds=10.0
        )
        == 50
    )


def test_retry_after_rounds_up():
    """Rounded up, so a caller that waits exactly this long has
    actually regained a slot rather than missing it by a
    fraction.
    """

    assert (
        retry_after_seconds(
            window_seconds=60, oldest_age_seconds=10.5
        )
        == 50
    )

    assert (
        retry_after_seconds(
            window_seconds=60, oldest_age_seconds=9.5
        )
        == 51
    )


@pytest.mark.parametrize(
    "age",
    [60.0, 60.5, 120.0, 10_000.0],
)
def test_retry_after_is_never_zero(age):
    """MDN documents ``Retry-After`` as a non-negative integer but
    does not say what a client should do with ``0``, so the
    header never carries it.
    """

    value = retry_after_seconds(
        window_seconds=60, oldest_age_seconds=age
    )

    assert value >= 1


def test_retry_after_survives_a_clock_that_moved_backwards():
    """A negative age is clamped to zero elapsed.

    The same decision ``plan_rate_limit`` takes for the webhook
    bucket: a clock adjustment must not hand a caller free
    capacity, and it must not hand them an absurd wait either.
    Without the clamp this would return 120 for a 60 second
    window.
    """

    assert (
        retry_after_seconds(
            window_seconds=60, oldest_age_seconds=-60.0
        )
        == 60
    )


def test_retry_after_with_no_rows_is_bounded():
    """Defensive. Only a zero ceiling could reach here, and a
    rule cannot carry one -- but the answer is still a usable
    number rather than an exception or a zero.
    """

    assert (
        retry_after_seconds(
            window_seconds=60, oldest_age_seconds=None
        )
        == 1
    )


def test_a_refusal_carries_a_usable_wait():
    rule = DEFAULT_RULES[0]

    verdict = plan_refund_rate_limit(
        _observations(**{rule.scope: (rule.ceiling + 1, 15.0)})
    )

    assert verdict.allowed is False
    assert verdict.retry_after_seconds == rule.window_seconds - 15


# ===============================================================
# B. The vocabulary, pinned three ways
# ===============================================================


def test_the_scope_vocabulary_is_identical_everywhere():
    """Policy, model and migration agree about the refund buckets.

    A scope the database refuses is a bucket no limiter can
    write. A scope the database admits but no rule covers is a
    bucket nothing reads. Both are silent failures, so the
    declarations are compared rather than trusted.

    Phase 7G.19 changed the shape of this check, not its point.
    The table now holds counters for five surfaces, so the refund
    scopes are a strict SUBSET of what it admits rather than the
    whole of it. Both halves still matter: every refund scope
    must be writable, and the four must stay exactly four, so a
    new scope cannot quietly join the refund rule set and acquire
    a refund default.
    """

    # Every refund scope is one the table admits.
    assert set(SCOPES) <= set(TABLE_SCOPES)

    # And the table admits exactly what its most recent widening
    # migration does.
    assert TABLE_SCOPES == session_widen_migration.NEW_SCOPES
    assert (
        rename_migration.NEW_SCOPES == widen_migration.PREVIOUS_SCOPES
    )
    assert (
        widen_migration.NEW_SCOPES
        == dashboard_widen_migration.PREVIOUS_SCOPES
    )
    assert (
        dashboard_widen_migration.NEW_SCOPES
        == session_widen_migration.PREVIOUS_SCOPES
    )

    # The historical migration still names only the four, and is
    # not rewritten.
    assert migration.SCOPES == (
        "refund_actor",
        "refund_denied",
        "refund_org",
        "refund_payment",
    )

    # Spelled out once, so an edit to all of them at the same
    # time still fails.
    assert SCOPES == (
        "refund_actor",
        "refund_denied",
        "refund_org",
        "refund_payment",
    )


def test_the_scopes_are_sorted():
    """Not cosmetic. ``enforce_refund_rate_limits`` locks buckets
    in this order, and a fixed order is the whole of the
    deadlock argument: two concurrent requests can never take
    the same two advisory locks in opposite orders.
    """

    assert list(SCOPES) == sorted(SCOPES)


def test_the_enum_and_the_constants_agree():
    assert {scope.value for scope in RefundRateScope} == set(SCOPES)


def test_the_subject_pattern_is_identical():
    assert SUBJECT_PATTERN == migration.SUBJECT_PATTERN
    assert MAX_SUBJECT_CHARS == migration.MAX_SUBJECT_CHARS


def test_every_scope_has_exactly_one_default_rule():
    assert sorted(rule.scope for rule in DEFAULT_RULES) == sorted(
        SCOPES
    )
    assert len(DEFAULT_RULES) == len(SCOPES)


def test_the_rule_order_is_the_scope_order():
    """Load-bearing twice over.

    The limiter locks buckets in rule order, and a fixed order is
    the whole of the deadlock argument. And the policy reports
    the FIRST breached scope, so a configured deployment whose
    rules came out in a different order would report a different
    bucket than a default one for identical traffic. This caught
    exactly that divergence when `DEFAULT_RULES` was written out
    by hand instead of derived.
    """

    assert tuple(rule.scope for rule in DEFAULT_RULES) == SCOPES

    from app.payments.refund_rate_policy import rules_from_settings

    configured = rules_from_settings(_Settings())

    assert tuple(rule.scope for rule in configured) == SCOPES


def test_the_migration_forbids_the_privileges_that_matter():
    """The limiter's integrity is a privilege property.

    ``UPDATE`` withheld is what makes a count uneditable, and it
    is why the algorithm is a sliding window rather than a token
    bucket. ``DELETE`` and ``TRUNCATE`` withheld are what stop a
    caller clearing a bucket it just filled.
    """

    for privilege in ("UPDATE", "DELETE", "TRUNCATE"):
        assert privilege in migration.FORBIDDEN_PRIVILEGES


def test_the_runtime_cannot_write_the_timestamp():
    """``occurred_at`` is granted for SELECT and not for INSERT,
    so a request cannot be backdated out of its window.
    """

    assert "occurred_at" in migration.SELECT_COLUMNS
    assert "occurred_at" not in migration.INSERT_COLUMNS
    assert "occurred_at" in migration.WITHHELD_FROM_INSERT


def test_the_runtime_holds_nothing_on_the_identifier():
    """Which is what makes ``db.add()`` unusable for this table.

    A client-side default would send ``id`` in the column list; a
    server default alone makes SQLAlchemy add ``RETURNING id``.
    Both are refused, which is why the store uses a Core INSERT.
    """

    assert "id" not in migration.SELECT_COLUMNS
    assert "id" not in migration.INSERT_COLUMNS


def test_the_table_is_under_the_tenant_policy():
    assert migration.RLS_TABLES == (migration.TABLE,)
    assert migration.POLICY == "tenant_scope"
    assert migration.TENANT_SETTING == "payflow.tenant_id"
    assert "organization_id" in migration.TENANT_PREDICATE


def test_no_check_name_is_doubled_or_truncated():
    """Phase 7G.17 shipped every CHECK misnamed: the ``ck``
    convention interpolates the given name, so an
    already-prefixed name comes out doubled, and past 63
    characters PostgreSQL truncates it to an unpredictable hash
    that a later migration cannot drop by name.
    """

    for suffix, _ in migration.table_checks():
        name = migration.check_name(suffix)

        assert name.startswith("ck_")
        assert not name.startswith("ck_ck_")
        assert "ck_" not in name[3:]
        assert len(name) <= 63, name


def test_the_grants_are_exactly_select_and_insert():
    statements = migration.grant_statements()

    assert len(statements) == 3
    assert statements[0].startswith("REVOKE ALL PRIVILEGES")

    granted = " ".join(statements[1:])

    assert "GRANT SELECT" in granted
    assert "GRANT INSERT" in granted

    for forbidden in ("GRANT UPDATE", "GRANT DELETE", "GRANT ALL"):
        assert forbidden not in granted


def test_the_revoke_precedes_every_grant():
    """So the result is the stated matrix and not its union with
    whatever the database happened to hold already.
    """

    statements = migration.grant_statements()

    first_grant = next(
        index
        for index, text in enumerate(statements)
        if text.startswith("GRANT")
    )

    assert any(
        text.startswith("REVOKE")
        for text in statements[:first_grant]
    )


def test_the_webhook_identities_are_revoked_explicitly():
    revoked = migration.grant_statements()[0]

    for role in migration.FORBIDDEN_GRANTEES:
        assert role in revoked


def test_the_table_declares_no_foreign_key():
    """The append is on the hot path of a money-moving endpoint.
    A reference to payment_attempts would make the limiter's
    insert contend with the ledger's own row locks.
    """

    source = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / MIGRATION
    ).read_text(encoding="utf-8-sig")

    assert "ForeignKey" not in source
    assert "REFERENCES " not in source.upper().replace(
        "REFERENCES PRIVILEGE", ""
    ) or "FOREIGN KEY" not in source.upper()


# ===============================================================
# C. Validation
# ===============================================================


@pytest.mark.parametrize(
    "kwargs",
    [
        {"scope": "not_a_scope", "window_seconds": 60, "ceiling": 5},
        {"scope": SCOPE_ORG, "window_seconds": 0, "ceiling": 5},
        {"scope": SCOPE_ORG, "window_seconds": -1, "ceiling": 5},
        {"scope": SCOPE_ORG, "window_seconds": 60, "ceiling": 0},
        {"scope": SCOPE_ORG, "window_seconds": 60, "ceiling": -1},
        {
            "scope": SCOPE_ORG,
            "window_seconds": MAX_WINDOW_SECONDS + 1,
            "ceiling": 5,
        },
        {
            "scope": SCOPE_ORG,
            "window_seconds": 60,
            "ceiling": MAX_CEILING + 1,
        },
    ],
)
def test_an_impossible_rule_is_refused(kwargs):
    with pytest.raises(ValueError):
        RateLimitRule(**kwargs)


@pytest.mark.parametrize(
    "value",
    [True, False, 1.5, "60", None],
)
def test_a_rule_refuses_a_non_integer(value):
    """``bool`` explicitly: ``True`` is an ``int`` in Python, and
    a ceiling of ``True`` would be a ceiling of one.
    """

    with pytest.raises((TypeError, ValueError)):
        RateLimitRule(
            scope=SCOPE_ORG, window_seconds=value, ceiling=5
        )


def test_a_zero_ceiling_cannot_be_configured():
    """Which is why ``retry_after_seconds`` with no rows is only
    ever reached defensively.
    """

    with pytest.raises(ValueError):
        RateLimitRule(
            scope=SCOPE_ORG, window_seconds=60, ceiling=0
        )


@pytest.mark.parametrize("count", [True, 1.5, "3", None])
def test_an_observation_refuses_a_non_integer_count(count):
    with pytest.raises((TypeError, ValueError)):
        ScopeObservation(scope=SCOPE_ORG, count=count)


def test_an_observation_refuses_a_negative_count():
    with pytest.raises(ValueError):
        ScopeObservation(scope=SCOPE_ORG, count=-1)


def test_an_observation_refuses_an_unknown_scope():
    with pytest.raises(ValueError):
        ScopeObservation(scope="invented", count=0)


def test_a_missing_observation_is_an_error_not_an_allowance():
    """The "limiter failures must not disable protection" rule,
    expressed in the policy itself. A scope with a rule but no
    measurement cannot be silently treated as empty.
    """

    partial = _observations()
    del partial[SCOPE_ORG]

    with pytest.raises(ValueError):
        plan_refund_rate_limit(partial)


def test_an_observation_must_match_its_rule():
    mismatched = _observations()
    mismatched[SCOPE_ORG] = ScopeObservation(
        scope=SCOPE_ACTOR, count=0
    )

    with pytest.raises(ValueError):
        plan_refund_rate_limit(mismatched)


def test_an_empty_rule_set_is_refused():
    with pytest.raises(ValueError):
        plan_refund_rate_limit(_observations(), rules=())


def test_observations_must_be_a_mapping():
    with pytest.raises(TypeError):
        plan_refund_rate_limit([])


# ===============================================================
# D. Configuration
# ===============================================================


class _Settings:
    """A settings double carrying only what is set."""

    def __init__(self, **values):
        for name, value in values.items():
            setattr(self, name, value)


def test_the_shipped_defaults_are_what_the_report_documents():
    """If these change, the report's §4.2 table is wrong, and a
    limit nobody documented is a limit nobody can operate.
    """

    by_scope = {rule.scope: rule for rule in DEFAULT_RULES}

    assert by_scope[SCOPE_ORG].window_seconds == 60
    assert by_scope[SCOPE_ORG].ceiling == 20

    assert by_scope[SCOPE_ACTOR].window_seconds == 60
    assert by_scope[SCOPE_ACTOR].ceiling == 10

    assert by_scope[SCOPE_PAYMENT].window_seconds == 60
    assert by_scope[SCOPE_PAYMENT].ceiling == 5

    assert by_scope[SCOPE_DENIED].window_seconds == 300
    assert by_scope[SCOPE_DENIED].ceiling == 10


def test_the_credential_ceiling_is_tighter_than_the_tenants():
    """The unit of compromise is a credential, not a tenant."""

    by_scope = {rule.scope: rule for rule in DEFAULT_RULES}

    assert (
        by_scope[SCOPE_ACTOR].ceiling
        < by_scope[SCOPE_ORG].ceiling
    )


def test_the_payment_ceiling_is_the_tightest():
    """It is what bounds the unresolved-balance amplification
    Phase 7G.17A measured.
    """

    by_scope = {rule.scope: rule for rule in DEFAULT_RULES}

    assert by_scope[SCOPE_PAYMENT].ceiling == min(
        rule.ceiling for rule in DEFAULT_RULES
    )


def test_settings_override_every_scope():
    settings = _Settings(
        refund_org_rate_window_seconds=30,
        refund_org_rate_ceiling=3,
        refund_actor_rate_window_seconds=31,
        refund_actor_rate_ceiling=4,
        refund_payment_rate_window_seconds=32,
        refund_payment_rate_ceiling=5,
        refund_denied_rate_window_seconds=33,
        refund_denied_rate_ceiling=6,
    )

    by_scope = {
        rule.scope: rule
        for rule in rules_from_settings(settings)
    }

    assert by_scope[SCOPE_ORG].window_seconds == 30
    assert by_scope[SCOPE_ORG].ceiling == 3
    assert by_scope[SCOPE_DENIED].ceiling == 6


def test_a_missing_setting_falls_back_to_the_default():
    """And never to no limit.

    The failure mode of a typo must be "the default applied",
    never "the bucket removed".
    """

    rules = rules_from_settings(_Settings())

    assert rules == DEFAULT_RULES


def test_the_real_settings_object_produces_the_defaults():
    """The shipped configuration and the shipped defaults agree,
    so a deployment that sets nothing gets exactly what the
    report documents.
    """

    from app.core.config import get_settings

    assert rules_from_settings(get_settings()) == DEFAULT_RULES


def test_the_limiter_defaults_to_enabled():
    """Unlike every other refund flag.

    A payment feature that is off by default is a feature nobody
    can use yet. A limiter that is off by default is a
    money-moving endpoint running unmetered.
    """

    from app.core.config import get_settings

    assert get_settings().refund_rate_limit_enabled is True


def test_a_configured_limit_cannot_be_made_absurd():
    """A ceiling above the maximum is almost certainly a typo,
    and a limiter that never fires is indistinguishable from no
    limiter.
    """

    settings = _Settings(
        refund_org_rate_ceiling=MAX_CEILING + 1,
    )

    with pytest.raises(ValueError):
        rules_from_settings(settings)
