"""The Phase 7G.19 rate-limit vocabularies and defaults, offline.

No database and no clock. Everything here is a pure function of
its arguments, which is why it can be asserted exactly rather
than approximately, and why nothing in this file sleeps.

What it pins:

**A.** The scope vocabularies, three ways: the registry module,
each model's CHECK list, and the migration that widened the
database constraint. A scope the database refuses is a bucket no
limiter can write; a scope the database admits that no rule
covers is a bucket nothing reads. Both are silent failures.

**B.** The tenant boundary between the two tables. A scope
belongs to exactly one of them, and each store refuses the
other's scopes. That is the whole architecture of this phase, so
it is asserted rather than described.

**C.** The defaults, including the one number measured from the
product rather than chosen: the checkout poll ceiling must stay
above what `app/web/script.py` actually does, or the product
throttles its own client.

**D.** The lock key spaces, which the deadlock argument rests on.
"""

from __future__ import annotations

import importlib.util
import pathlib
import uuid

import pytest

from app.models.request_throttle import SCOPES as TENANT_TABLE_SCOPES
from app.models.source_throttle import (
    IDENTIFIER_SCOPE,
    SCOPES as SOURCE_TABLE_SCOPES,
    SOURCE_SCOPE,
)
from app.payments import rate_scopes
from app.payments.surface_rate_policy import (
    CHECKOUT_CREATE_SCOPES,
    CHECKOUT_REQUEST_CEILING_FLOOR,
    DEFAULTS_BY_SCOPE,
    ORDER_SCOPES,
    SCOPE_CHECKOUT_CREATE_ORDER,
    SCOPE_CHECKOUT_REQUEST_SESSION,
    SCOPE_CHECKOUT_SOURCE,
    SCOPE_CHECKOUT_UNRESOLVED,
    SCOPE_ORDER_DENIED,
    SOURCE_SCOPES,
    TENANT_SCOPES,
    RateLimitRule,
    rules_for,
    settings_names,
)
from app.services import request_throttle_store, source_throttle_store
from app.services.surface_throttle import lock_key, source_lock_key


VERSIONS = (
    pathlib.Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
)


def _load(filename: str):
    path = VERSIONS / filename

    spec = importlib.util.spec_from_file_location(
        f"{path.stem}_under_test", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


tenant_migration = _load("b7e4c9a21f58_rename_request_throttle.py")
source_migration = _load("c9f1d38e7b42_rename_source_throttle.py")

# Phase 7G.21 widened both CHECKs again, for the merchant API's
# remaining reads and three pre-session identity endpoints. These
# are the authority for the current, post-7G.21 sets; the two
# above are history and still name what they always named.
tenant_widen_migration = _load(
    "b4d7f29a63e8_widen_request_throttle_read_scopes.py"
)
source_widen_migration = _load(
    "a8f3e61c9d52_widen_source_throttle_identity_scopes.py"
)

# Phase 7G.24 widened the tenant-scoped CHECK a third time, for
# the dashboard's two refund-write routes. This is the authority
# for the current, post-7G.24 set; the two tenant migrations
# above are history and still name what they always named.
tenant_dashboard_widen_migration = _load(
    "3fa06a73e476_widen_request_throttle_dashboard_refund.py"
)

# Phase 7G.25 widened the tenant-scoped CHECK a fourth time, for
# the dashboard/session read protection, session-authenticated
# payment initiation, and card-testing resistance. This is the
# authority for the current, post-7G.25 set; every tenant
# migration above is history and still names what it always
# named.
tenant_session_widen_migration = _load(
    "1cf9e4df2da2_widen_request_throttle_session_surfaces.py"
)


# ---------------------------------------------------------------
# A. The vocabularies, three ways
# ---------------------------------------------------------------


def test_the_tenant_vocabulary_agrees_three_ways():
    """Registry, model and migration name the same buckets."""

    assert TENANT_SCOPES == rate_scopes.TENANT_SCOPES
    assert TENANT_SCOPES == TENANT_TABLE_SCOPES
    assert TENANT_SCOPES == tenant_session_widen_migration.NEW_SCOPES

    # Phase 7G.19's own widening still names exactly what it did;
    # Phase 7G.21's delta over it is exactly the two it added,
    # Phase 7G.24's delta over 7G.21 is exactly its own two, and
    # Phase 7G.25's delta over 7G.24 is exactly its own five.
    assert set(TENANT_SCOPES) - set(tenant_migration.NEW_SCOPES) == {
        "checkout_decline_org",
        "dashboard_refund_actor",
        "dashboard_refund_org",
        "merchant_read_actor",
        "merchant_read_org",
        "session_payment_actor",
        "session_payment_org",
        "session_read_actor",
        "session_read_org",
    }
    assert (
        tenant_migration.NEW_SCOPES
        == tenant_widen_migration.PREVIOUS_SCOPES
    )
    assert (
        tenant_widen_migration.NEW_SCOPES
        == tenant_dashboard_widen_migration.PREVIOUS_SCOPES
    )
    assert (
        tenant_dashboard_widen_migration.NEW_SCOPES
        == tenant_session_widen_migration.PREVIOUS_SCOPES
    )


def test_the_source_vocabulary_agrees_three_ways():
    assert SOURCE_SCOPES == rate_scopes.SOURCE_SCOPES
    assert SOURCE_SCOPES == SOURCE_TABLE_SCOPES
    assert SOURCE_SCOPES == source_widen_migration.NEW_SCOPES

    assert set(SOURCE_SCOPES) - set(source_migration.NEW_SCOPES) == {
        "register_source",
        "resend_verification_source",
        "verify_email_source",
    }
    assert (
        source_migration.NEW_SCOPES
        == source_widen_migration.PREVIOUS_SCOPES
    )


def test_the_tenant_vocabulary_is_spelled_out_once():
    """So an edit to all three at once still fails."""

    assert TENANT_SCOPES == (
        "checkout_create_actor",
        "checkout_create_order",
        "checkout_create_org",
        "checkout_decline_org",
        "checkout_request_session",
        "dashboard_refund_actor",
        "dashboard_refund_org",
        "merchant_read_actor",
        "merchant_read_org",
        "order_actor",
        "order_denied",
        "order_org",
        "refund_actor",
        "refund_denied",
        "refund_org",
        "refund_payment",
        "session_payment_actor",
        "session_payment_org",
        "session_read_actor",
        "session_read_org",
    )


def test_the_source_vocabulary_is_spelled_out_once():
    assert SOURCE_SCOPES == (
        "checkout_source",
        "checkout_unresolved",
        "login_identifier",
        "login_source",
        "register_source",
        "resend_verification_source",
        "verify_email_source",
    )


def test_both_vocabularies_are_sorted():
    """Not cosmetic.

    Every enforcement call site iterates buckets in this order to
    take its advisory locks, and one fixed order across all of
    them is the entire deadlock argument: two concurrent requests
    can never take the same two locks in opposite orders.
    """

    assert list(TENANT_SCOPES) == sorted(TENANT_SCOPES)
    assert list(SOURCE_SCOPES) == sorted(SOURCE_SCOPES)


def test_the_refund_scopes_survived_the_widening():
    """Phase 7G.18's buckets are still writable.

    The table was renamed and its CHECK widened. If a refund
    scope had been dropped in the process, every refund would
    answer 503 -- the exact failure the missing `.inline()`
    produced in 7G.18, from a different cause.
    """

    for scope in (
        "refund_actor",
        "refund_denied",
        "refund_org",
        "refund_payment",
    ):
        assert scope in TENANT_SCOPES


def test_the_login_scopes_survived_the_widening():
    assert IDENTIFIER_SCOPE in SOURCE_SCOPES
    assert SOURCE_SCOPE in SOURCE_SCOPES
    assert source_migration.OLD_SCOPES == (
        IDENTIFIER_SCOPE,
        SOURCE_SCOPE,
    )


def test_the_two_vocabularies_do_not_overlap():
    """A scope belongs to exactly one table.

    If a scope were in both, the question "which table does this
    counter live in" would have two answers and the tenant
    boundary would stop meaning anything.
    """

    assert set(TENANT_SCOPES).isdisjoint(set(SOURCE_SCOPES))


def test_every_scope_is_in_exactly_one_table():
    assert set(rate_scopes.ALL_SCOPES) == (
        set(TENANT_SCOPES) | set(SOURCE_SCOPES)
    )
    assert len(rate_scopes.ALL_SCOPES) == len(TENANT_SCOPES) + len(
        SOURCE_SCOPES
    )


def test_the_migrations_record_what_they_renamed():
    """So the protected-table set can subtract the old names."""

    assert tenant_migration.RENAMED_FROM == (
        "refund_throttle_attempts",
    )
    assert tenant_migration.RLS_TABLES == (
        "request_throttle_attempts",
    )
    assert source_migration.RENAMED_FROM == (
        "login_throttle_attempts",
    )
    assert source_migration.EXCLUDED_TABLES == (
        "source_throttle_attempts",
    )


# ---------------------------------------------------------------
# B. The tenant boundary, enforced by the stores
# ---------------------------------------------------------------


@pytest.mark.parametrize("scope", SOURCE_SCOPES)
def test_the_tenant_store_refuses_a_tenant_less_scope(scope):
    """A tenant-less scope is a legitimate scope and an
    illegitimate row here."""

    with pytest.raises(ValueError, match="tenant-scoped"):
        request_throttle_store._validate(
            uuid.uuid4(), scope, "subject"
        )


@pytest.mark.parametrize("scope", TENANT_SCOPES)
def test_the_source_store_refuses_a_tenant_scope(scope):
    with pytest.raises(ValueError, match="tenant-less"):
        source_throttle_store._validate(scope, "a" * 32)


def test_the_source_store_refuses_a_malformed_fingerprint():
    for bad in ("", "a" * 31, "a" * 33, "A" * 32, "z" * 32):
        with pytest.raises(ValueError, match="32 lowercase hex"):
            source_throttle_store._validate(SOURCE_SCOPE, bad)


def test_the_source_store_never_puts_the_subject_in_the_message():
    """The fingerprint is a keyed digest of personal data.

    An exception string reaches logs, so the value must not be in
    it even when the value is what was wrong.
    """

    secret_looking = "deadbeef" * 5

    with pytest.raises(ValueError) as raised:
        source_throttle_store._validate(
            SOURCE_SCOPE, secret_looking
        )

    assert secret_looking not in str(raised.value)


def test_the_source_store_accepts_a_well_formed_fingerprint():
    source_throttle_store._validate(SOURCE_SCOPE, "0123456789abcdef" * 2)


# ---------------------------------------------------------------
# C. Defaults
# ---------------------------------------------------------------


def test_every_new_scope_has_a_default():
    """A scope with no default cannot be configured or applied."""

    expected = set(ORDER_SCOPES) | set(CHECKOUT_CREATE_SCOPES) | {
        SCOPE_CHECKOUT_REQUEST_SESSION,
        SCOPE_CHECKOUT_SOURCE,
        SCOPE_CHECKOUT_UNRESOLVED,
    } | set(rate_scopes.IDENTITY_SOURCE_SCOPES) | set(
        rate_scopes.MERCHANT_READ_SCOPES
    ) | set(rate_scopes.DASHBOARD_REFUND_SCOPES) | set(
        rate_scopes.SESSION_READ_SCOPES
    ) | set(rate_scopes.SESSION_PAYMENT_SCOPES) | set(
        rate_scopes.CHECKOUT_DECLINE_SCOPES
    )

    assert set(DEFAULTS_BY_SCOPE) == expected


def test_the_refund_scopes_keep_their_own_defaults():
    """Phase 7G.19 did not touch them.

    The product owner kept 20/10/5/10 as the configurable
    initial values, so this module must not declare a second
    opinion about them.
    """

    for scope in (
        "refund_actor",
        "refund_denied",
        "refund_org",
        "refund_payment",
    ):
        assert scope not in DEFAULTS_BY_SCOPE


def test_the_checkout_poll_ceiling_clears_the_product_floor():
    """The one number measured rather than chosen.

    ``app/web/script.py`` polls every ``INTERVAL_MS`` up to
    ``MAX_POLLS`` times. One open page therefore issues
    60_000 / 2_500 = 24 requests a minute, and a payer who
    reloads mid-poll starts a second count against the same
    session. A ceiling at or below that would make the product
    throttle its own client, which is why this is asserted
    against the script rather than against a remembered number.
    """

    from app.web import script

    assert "INTERVAL_MS = 2500" in script.SCRIPT
    assert "MAX_POLLS = 48" in script.SCRIPT

    per_minute = 60_000 // 2_500

    assert per_minute == 24

    rule = DEFAULTS_BY_SCOPE[SCOPE_CHECKOUT_REQUEST_SESSION]

    assert rule.window_seconds == 60
    assert rule.ceiling > per_minute
    assert rule.ceiling >= CHECKOUT_REQUEST_CEILING_FLOOR
    # And above a reload mid-poll, which doubles it.
    assert rule.ceiling >= per_minute * 2


def test_the_product_owner_floor_is_pinned():
    """30/minute, set by the product owner. Not lowerable here."""

    assert CHECKOUT_REQUEST_CEILING_FLOOR == 30


def test_the_per_order_checkout_ceiling_is_the_tightest():
    """It is the only bound on re-minting one order's link."""

    order_rule = DEFAULTS_BY_SCOPE[SCOPE_CHECKOUT_CREATE_ORDER]

    assert order_rule.ceiling == 5

    for scope, rule in DEFAULTS_BY_SCOPE.items():
        if scope == SCOPE_CHECKOUT_CREATE_ORDER:
            continue
        assert rule.ceiling >= order_rule.ceiling


def test_an_actor_ceiling_is_tighter_than_its_organization():
    """The unit of compromise is a credential, not an account."""

    for actor, organization in (
        ("order_actor", "order_org"),
        ("checkout_create_actor", "checkout_create_org"),
    ):
        assert (
            DEFAULTS_BY_SCOPE[actor].ceiling
            < DEFAULTS_BY_SCOPE[organization].ceiling
        )


def test_the_refusal_buckets_use_a_longer_window():
    """Probing is patient, so its window is."""

    assert DEFAULTS_BY_SCOPE[SCOPE_ORDER_DENIED].window_seconds > 60
    assert (
        DEFAULTS_BY_SCOPE[SCOPE_CHECKOUT_UNRESOLVED].window_seconds
        > 60
    )


def test_settings_names_are_derived_from_the_scope():
    """So a scope and its configuration cannot drift apart."""

    assert settings_names("order_org") == (
        "order_org_rate_window_seconds",
        "order_org_rate_ceiling",
    )


def test_every_default_has_both_settings_on_the_real_settings():
    """A declared default with no setting is unconfigurable."""

    from app.core.config import Settings

    for scope in DEFAULTS_BY_SCOPE:
        for name in settings_names(scope):
            assert name in Settings.model_fields, name


def test_rules_for_falls_back_to_the_default_not_to_no_limit():
    """The failure mode of a typo must be "default applied".

    Never "no limit applied": a configuration object that
    predates a scope must not silently remove its ceiling.
    """

    class Empty:
        pass

    rules = rules_for(ORDER_SCOPES, Empty())

    for rule in rules:
        assert rule == DEFAULTS_BY_SCOPE[rule.scope]


def test_rules_for_preserves_the_order_it_is_given():
    """The caller's iteration order is its lock order."""

    forward = tuple(
        rule.scope for rule in rules_for(ORDER_SCOPES, None)
    )
    backward = tuple(
        rule.scope
        for rule in rules_for(tuple(reversed(ORDER_SCOPES)), None)
    )

    assert forward == ORDER_SCOPES
    assert backward == tuple(reversed(ORDER_SCOPES))


def test_rules_for_refuses_a_scope_with_no_default():
    with pytest.raises(ValueError, match="No default"):
        rules_for(("refund_org",), None)


def test_a_rule_may_name_any_declared_scope():
    """The arithmetic is shared, so the dataclass admits them all.

    The narrower check lives in the stores, where it can still
    stop a scope reaching the wrong table.
    """

    for scope in rate_scopes.ALL_SCOPES:
        RateLimitRule(scope=scope, window_seconds=60, ceiling=1)


def test_a_rule_refuses_an_undeclared_scope():
    with pytest.raises(ValueError, match="Unknown rate limit"):
        RateLimitRule(
            scope="order_everything", window_seconds=60, ceiling=1
        )


# ---------------------------------------------------------------
# D. Lock keys
# ---------------------------------------------------------------


def test_a_lock_key_fits_a_signed_bigint():
    """``pg_advisory_xact_lock`` takes one; an overflow would
    fail at the database rather than here."""

    bound = 2 ** 63

    for scope in TENANT_SCOPES:
        key = lock_key(scope, "subject-value")
        assert -bound <= key < bound


def test_a_lock_key_is_stable():
    assert lock_key("order_org", "abc") == lock_key(
        "order_org", "abc"
    )


def test_scopes_do_not_share_a_lock_key():
    keys = {
        lock_key(scope, "same-subject") for scope in TENANT_SCOPES
    }

    assert len(keys) == len(TENANT_SCOPES)


def test_subjects_do_not_share_a_lock_key():
    keys = {
        lock_key("order_org", f"subject-{index}")
        for index in range(32)
    }

    assert len(keys) == 32


def test_the_two_tiers_use_separate_key_spaces():
    """So the tenant-scoped and tenant-less tiers cannot
    serialize against each other, or deadlock.

    Both tiers run in one request on the hosted checkout, so a
    shared key space would mean one request holding two locks
    that another request could hold in the other order.
    """

    assert lock_key(
        "checkout_request_session", "x"
    ) != source_lock_key("checkout_source", "x")


def test_the_surface_keys_differ_from_the_refund_limiters():
    """Phase 7G.18's buckets keep their own key space.

    A collision would only cost serialization, never a wrong
    answer, but two limiters queueing behind each other for no
    reason on a money path is worth preventing.
    """

    from app.services.refund_throttle import (
        lock_key as refund_lock_key,
    )

    assert refund_lock_key("refund_org", "x") != lock_key(
        "refund_org", "x"
    )


def test_a_lock_key_refuses_an_unknown_scope():
    with pytest.raises(ValueError, match="Unknown tenant rate"):
        lock_key("login_source", "x")


def test_a_lock_key_refuses_an_empty_subject():
    for bad in ("", None, 7):
        with pytest.raises(ValueError):
            lock_key("order_org", bad)


# ---------------------------------------------------------------
# E. Phase 7G.21: the identity-source fingerprints
# ---------------------------------------------------------------
#
# ``checkout_source_fingerprint`` already has this shape proven by
# the Postgres suite's fixtures; these three are new domains, so
# determinism and cross-domain separation are pinned offline,
# where they need no database to check.


from app.services.surface_throttle import (  # noqa: E402
    checkout_source_fingerprint,
    register_source_fingerprint,
    resend_verification_source_fingerprint,
    verify_email_source_fingerprint,
)


_IDENTITY_FINGERPRINT_FNS = (
    register_source_fingerprint,
    verify_email_source_fingerprint,
    resend_verification_source_fingerprint,
    checkout_source_fingerprint,
)


def test_each_identity_fingerprint_is_deterministic():
    for fn in _IDENTITY_FINGERPRINT_FNS:
        assert fn(
            "203.0.113.5", environment="production"
        ) == fn("203.0.113.5", environment="production")


def test_each_identity_fingerprint_is_32_lowercase_hex():
    for fn in _IDENTITY_FINGERPRINT_FNS:
        value = fn("203.0.113.5", environment="production")

        assert len(value) == 32
        assert value == value.lower()
        int(value, 16)  # raises if not hex


def test_the_three_new_domains_do_not_collide_with_each_other():
    """Domain separation prevents cross-correlating one address's
    buckets across registration, verification and resend."""

    address = "203.0.113.5"
    values = {
        fn(address, environment="production")
        for fn in (
            register_source_fingerprint,
            verify_email_source_fingerprint,
            resend_verification_source_fingerprint,
        )
    }

    assert len(values) == 3


def test_the_new_domains_do_not_collide_with_checkout():
    address = "203.0.113.5"

    checkout_value = checkout_source_fingerprint(
        address, environment="production"
    )

    for fn in (
        register_source_fingerprint,
        verify_email_source_fingerprint,
        resend_verification_source_fingerprint,
    ):
        assert (
            fn(address, environment="production")
            != checkout_value
        )
