"""Call-site instrumentation: metrics and log safety.

Phase 7G.11. No database. These assert that the instrumented
paths record what they should and leak nothing, from parsed
source and from the metric registry.

The live end-to-end counts are exercised by the PostgreSQL
suites; what is checked here is the shape and the safety, which
must hold whether or not a database is in reach.
"""

import ast
import inspect
import pathlib

import pytest

from tests._source_inspection import (
    code_without_prose,
    strip_docstrings,
)

from app.core import metrics
from app.core.observability import SENSITIVE_FIELD_PATTERNS


BACKEND = pathlib.Path(__file__).resolve().parents[1]

INSTRUMENTED = (
    "app/api/auth.py",
    "app/api/health.py",
    "app/api/provider_webhooks.py",
    "app/services/payment_orders.py",
    "app/services/payment_attempts.py",
    "app/services/payment_transitions.py",
    "app/services/payment_audit.py",
)


def source_of(relative: str) -> str:
    return ast.unparse(strip_docstrings(tree_of(relative)))


def tree_of(relative: str):
    # Several first-party modules carry a UTF-8 BOM, which is an
    # existing convention in this repository. utf-8-sig strips
    # it; plain utf-8 leaves U+FEFF and ast.parse refuses it.
    return ast.parse(
        (BACKEND / relative).read_text(encoding="utf-8-sig")
    )


# ---------------------------------------------------------------
# Login outcomes are all accounted for
# ---------------------------------------------------------------


def test_every_login_outcome_token_is_recorded_somewhere():
    """Each declared outcome has a call site, and vice versa.

    A declared outcome with no call site is a metric that never
    moves; a recorded outcome that is not declared would fold
    into `other` and be invisible.
    """

    source = source_of("app/api/auth.py")

    recorded = {
        node.args[0].value
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_record_login_outcome"
        and node.args
        and isinstance(node.args[0], ast.Constant)
    }

    declared = set(metrics.LOGIN_ATTEMPTS.labels["outcome"]) - {
        metrics.OTHER
    }

    assert recorded == declared, (
        f"recorded only {sorted(recorded)}, "
        f"declared {sorted(declared)}"
    )


def test_the_login_outcome_helper_records_no_identifier():
    """No email, no client address, no throttle fingerprint."""

    from app.api.auth import _record_login_outcome

    source = code_without_prose(
        pathlib.Path(inspect.getfile(_record_login_outcome))
    )

    body = source[
        source.index("def _record_login_outcome") :
    ]
    body = body[: body.index("\nclass ")]

    for forbidden in (
        "email",
        "fingerprint",
        "client",
        "password",
        "payload",
    ):
        assert forbidden not in body, forbidden


def test_a_database_failure_during_login_is_counted_and_closed():
    """It must not be reported as a credential failure.

    A 401 would tell an attacker the credentials were wrong when
    in fact nothing was checked, and would also mean the outcome
    counter under-reports infrastructure problems.
    """

    source = source_of("app/api/auth.py")

    assert "SQLAlchemyError" in source
    assert "operation='login'" in source.replace('"', "'")
    assert "_record_login_outcome('error')" in source.replace(
        '"', "'"
    )


def test_login_never_logs_the_submitted_address():
    tree = tree_of("app/api/auth.py")

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        if not (
            isinstance(node.func, ast.Name)
            and node.func.id == "log_event"
        ):
            continue

        rendered = ast.unparse(node)

        for forbidden in ("payload.email", "email", "password"):
            assert forbidden not in rendered, rendered


# ---------------------------------------------------------------
# Payment paths
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("relative", "metric"),
    [
        (
            "app/services/payment_orders.py",
            "PAYMENT_ORDERS_CREATED",
        ),
        (
            "app/services/payment_attempts.py",
            "PAYMENT_ATTEMPTS_CREATED",
        ),
        (
            "app/services/payment_transitions.py",
            "PAYMENT_TRANSITIONS",
        ),
    ],
)
def test_the_payment_path_records_its_metric(relative, metric):
    assert metric in source_of(relative)


def test_order_creation_counts_success_and_both_failures():
    source = source_of("app/services/payment_orders.py").replace(
        '"', "'"
    )

    for outcome in (
        "outcome='created'",
        "outcome='denied'",
        "outcome='reference_conflict'",
    ):
        assert outcome in source, outcome


def test_transition_metric_uses_both_declared_dimensions():
    source = source_of(
        "app/services/payment_transitions.py"
    ).replace('"', "'")

    assert "trigger=trigger.value" in source
    assert "outcome=" in source


def test_the_transition_trigger_values_are_all_declared():
    """So a real trigger never folds into `other`.

    If a trigger were missing from the declared set, the metric
    would silently aggregate it with unknown values.
    """

    from app.payments.state_machine import TransitionTrigger

    declared = set(
        metrics.PAYMENT_TRANSITIONS.labels["trigger"]
    ) - {metrics.OTHER}

    actual = {member.value for member in TransitionTrigger}

    assert actual <= declared, (
        f"undeclared triggers: {sorted(actual - declared)}"
    )


# ---------------------------------------------------------------
# Webhook outcomes
# ---------------------------------------------------------------


def test_the_webhook_route_records_each_outcome_class():
    recorded = set()

    for node in ast.walk(tree_of("app/api/provider_webhooks.py")):
        if not isinstance(node, ast.Call):
            continue

        rendered = ast.unparse(node)

        if "WEBHOOK_DELIVERIES.increment" not in rendered:
            continue

        recorded.update(
            literal.value
            for literal in ast.walk(node)
            if isinstance(literal, ast.Constant)
            and isinstance(literal.value, str)
        )

    for outcome in (
        "accepted",
        "duplicate",
        "unauthenticated",
        "refused",
        "rate_limited",
        "conflict",
        "unavailable",
    ):
        assert outcome in recorded, outcome

    # And every one is a declared label value, so none folds
    # into `other`.
    declared = set(
        metrics.WEBHOOK_DELIVERIES.labels["outcome"]
    )

    assert recorded <= declared, sorted(recorded - declared)


def test_the_webhook_route_passes_no_identifier_as_a_label():
    """Metric labels must carry no endpoint token or event id."""

    tree = tree_of("app/api/provider_webhooks.py")

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        rendered = ast.unparse(node)

        if "WEBHOOK_DELIVERIES.increment" not in rendered:
            continue

        for forbidden in (
            "token",
            "endpoint_id",
            "organization_id",
            "event_id",
            "signature",
            "client",
        ):
            assert forbidden not in rendered, rendered


# ---------------------------------------------------------------
# Cross-process correlation
# ---------------------------------------------------------------


def test_both_entrypoints_install_the_correlation_middleware():
    """Phase 7G.7 gap G15 named this specifically.

    Without one identifier shape in both processes, a webhook
    delivery and the merchant-side work it causes cannot be
    joined.
    """

    for relative in ("app/main.py", "app/verifier_main.py"):
        source = source_of(relative)

        assert "CorrelationIdMiddleware" in source, relative
        assert "configure_logging" in source, relative


def test_both_entrypoints_use_the_same_correlation_module():
    for relative in ("app/main.py", "app/verifier_main.py"):
        source = source_of(relative)

        assert "app.core.observability" in source, relative


# ---------------------------------------------------------------
# No instrumented module logs something sensitive
# ---------------------------------------------------------------


@pytest.mark.parametrize("relative", INSTRUMENTED)
def test_no_instrumented_module_prints(relative):
    """A print bypasses the formatter and its redaction."""

    tree = tree_of(relative)

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "print"
        ):
            raise AssertionError(
                f"{relative} prints instead of logging"
            )


@pytest.mark.parametrize("relative", INSTRUMENTED)
def test_no_instrumented_module_logs_an_exception_message(
    relative,
):
    """Only the class.

    A driver's exception string renders the failing statement,
    its bound parameters and sometimes the connection
    credentials.
    """

    tree = tree_of(relative)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        rendered = ast.unparse(node)

        if "log_event" not in rendered and "logger." not in rendered:
            continue

        for forbidden in (
            "str(exc)",
            "str(error)",
            "repr(exc)",
            "repr(error)",
            "exc.args",
            "traceback",
            "format_exc",
        ):
            assert forbidden not in rendered, (
                f"{relative}: {rendered[:160]}"
            )


@pytest.mark.parametrize("relative", INSTRUMENTED)
def test_no_instrumented_module_sets_exc_info(relative):
    """exc_info renders a traceback into the record."""

    source = source_of(relative)

    assert "exc_info=True" not in source


def test_the_sensitive_pattern_list_covers_the_obvious_names():
    """A floor on the redaction list, independent of the module."""

    for required in (
        "password",
        "token",
        "secret",
        "authorization",
        "cookie",
        "session",
        "email",
        "client",
        "signature",
        "card_number",
        "cvv",
        "fingerprint",
    ):
        assert required in SENSITIVE_FIELD_PATTERNS, required


# ---------------------------------------------------------------
# The metric module itself stays free of payment logic
# ---------------------------------------------------------------


def test_metrics_participate_in_no_authorization_decision():
    """No authorization path reads a metric.

    A counter that gated a payment or auth decision would be an
    availability dependency and a race. The diagnostics endpoint
    is the single legitimate reader and is excluded here; the
    test below pins that it is the only one.
    """

    for relative in INSTRUMENTED:
        if relative == "app/api/health.py":
            continue

        tree = tree_of(relative)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            rendered = ast.unparse(node)

            # Reading a value back is the shape to refuse;
            # increment and observe are write-only.
            for forbidden in (".value(", ".total(", ".count(", "snapshot("):
                if forbidden in rendered and (
                    "metrics." in rendered
                    or "_metrics." in rendered
                ):
                    raise AssertionError(
                        f"{relative} reads a metric: {rendered}"
                    )


def test_metrics_module_imports_no_application_service():
    """It must stay a leaf, so it cannot create a cycle."""

    from tests._source_inspection import imported_modules

    imported = imported_modules(BACKEND / "app/core/metrics.py")

    for module in imported:
        assert not module.startswith("app.services"), module
        assert not module.startswith("app.api"), module
        assert not module.startswith("app.models"), module


def test_the_only_metric_reader_is_the_diagnostics_endpoint():
    """health.py may read the snapshot; nothing else may.

    Scoped so that adding a metric read to a payment or auth
    path has to be a deliberate edit here.
    """

    readers = []

    for node in ast.walk(tree_of("app/api/health.py")):
        if not isinstance(node, ast.FunctionDef):
            continue

        rendered = ast.unparse(node)

        if "snapshot(" in rendered:
            readers.append(node.name)

    assert readers == ["diagnostics"], readers


def test_the_diagnostics_endpoint_makes_no_decision_from_metrics():
    """It renders the snapshot; it does not branch on it."""

    for node in ast.walk(tree_of("app/api/health.py")):
        if (
            not isinstance(node, ast.FunctionDef)
            or node.name != "diagnostics"
        ):
            continue

        for inner in ast.walk(node):
            if isinstance(inner, (ast.If, ast.While, ast.Compare)):
                rendered = ast.unparse(inner)

                assert "metrics" not in rendered, rendered


def test_every_transition_trigger_is_classified_by_actor():
    """No trigger may fall through to an unexamined default.

    The audit actor type follows the trigger, because a
    provider-driven or swept transition has no merchant
    principal. If a new trigger were added without classifying
    it, it would silently be recorded as a system actor.
    """

    from app.payments.state_machine import TransitionTrigger
    from app.services.payment_transitions import (
        MERCHANT_TRIGGERS,
        PROVIDER_TRIGGERS,
        SYSTEM_TRIGGERS,
    )

    classified = (
        PROVIDER_TRIGGERS | SYSTEM_TRIGGERS | MERCHANT_TRIGGERS
    )

    assert classified == set(TransitionTrigger), (
        "unclassified: "
        f"{sorted(m.name for m in set(TransitionTrigger) - classified)}"
    )

    # And the three sets are disjoint.
    assert not PROVIDER_TRIGGERS & SYSTEM_TRIGGERS
    assert not PROVIDER_TRIGGERS & MERCHANT_TRIGGERS
    assert not SYSTEM_TRIGGERS & MERCHANT_TRIGGERS
