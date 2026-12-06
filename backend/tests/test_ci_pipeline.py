"""The CI gate is now security-relevant code, so it is tested.

Phase 7G.8. The workflow and the four scripts under `scripts/`
enforce properties the rest of the suite relies on: that CI never
reaches the protected port, that the approved test target is
derived from a live measurement rather than asserted, that the
four roles carry exactly the reviewed attributes, and that the
failing set is gated against a recorded baseline.

Nothing here connects to a database. The scripts are imported as
modules and their data and pure logic are asserted.
"""

from __future__ import annotations

import importlib.util
import pathlib
import re

import pytest
import yaml

from tests._source_inspection import code_without_prose


REPOSITORY = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS = REPOSITORY / "scripts"
WORKFLOW = (
    REPOSITORY / ".github" / "workflows" / "backend-ci.yml"
)
BASELINE = REPOSITORY / "ci" / "known_failures.txt"

PROTECTED_PORT = 5432

APPROVAL_VAR = "PAYFLOW_TEST_DB_APPROVED_TARGET"
PROTECTED_APPROVAL_VAR = (
    "PAYFLOW_TEST_DB_PROTECTED_PORT_APPROVAL"
)


def load(name: str):
    path = SCRIPTS / name

    spec = importlib.util.spec_from_file_location(
        f"ci_script_{path.stem}", path
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


bootstrap = load("ci_bootstrap_database.py")
attest = load("ci_attest_target.py")
matrix = load("ci_privilege_matrix.py")
gate = load("ci_assert_suite_result.py")


@pytest.fixture(scope="module")
def workflow():
    return yaml.safe_load(
        WORKFLOW.read_text(encoding="utf-8")
    )


# ---------------------------------------------------------------
# The protected port is unreachable from CI
# ---------------------------------------------------------------


def test_the_workflow_never_declares_the_protected_port(workflow):
    """No value anywhere in the workflow names the port.

    Scanned over the parsed document rather than the file text,
    so the design note in the header comment that explains the
    choice does not count as a declaration.
    """

    def values(node):
        if isinstance(node, dict):
            for key, value in node.items():
                yield str(key)
                yield from values(value)
        elif isinstance(node, list):
            for item in node:
                yield from values(item)
        else:
            yield str(node)

    offenders = [
        value
        for value in values(workflow)
        if str(PROTECTED_PORT) in value
    ]

    assert offenders == [], offenders

    assert (
        workflow["env"]["PAYFLOW_CI_PGPORT"]
        != str(PROTECTED_PORT)
    )
    assert workflow["env"]["PAYFLOW_CI_PGHOST"] == "127.0.0.1"


def test_the_workflow_never_authorizes_the_protected_port():
    """The second approval variable must never be set in CI.

    The connection guard requires it, in addition to the declared
    target, before anything may reach port 5432. If CI never sets
    it, a misconfiguration pointing at a developer's PostgreSQL
    fails closed even if the target were somehow wrong.
    """

    text = WORKFLOW.read_text(encoding="utf-8")

    assert PROTECTED_APPROVAL_VAR not in text

    for name in (
        "ci_bootstrap_database.py",
        "ci_attest_target.py",
        "ci_privilege_matrix.py",
        "ci_check_single_head.py",
    ):
        assert PROTECTED_APPROVAL_VAR not in (
            SCRIPTS / name
        ).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "module", [bootstrap, attest, matrix]
)
def test_every_script_knows_the_protected_port(module):
    assert module.PROTECTED_PORT == PROTECTED_PORT


def test_the_bootstrap_refuses_the_protected_port(monkeypatch):
    monkeypatch.setenv("PAYFLOW_CI_PGHOST", "127.0.0.1")
    monkeypatch.setenv(
        "PAYFLOW_CI_PGPORT", str(PROTECTED_PORT)
    )
    monkeypatch.setenv("PAYFLOW_CI_DATABASE", "payflow_ci_1")
    monkeypatch.setenv("PAYFLOW_CI_SUPERUSER", "admin")

    with pytest.raises(bootstrap.BootstrapRefused) as error:
        bootstrap.target_from_environment()

    assert "protected" in str(error.value)


@pytest.mark.parametrize(
    "host", ["localhost", "::1", "0.0.0.0", "10.0.0.5", ""]
)
def test_the_bootstrap_refuses_any_other_host(monkeypatch, host):
    monkeypatch.setenv("PAYFLOW_CI_PGHOST", host)
    monkeypatch.setenv("PAYFLOW_CI_PGPORT", "55433")
    monkeypatch.setenv("PAYFLOW_CI_DATABASE", "payflow_ci_1")
    monkeypatch.setenv("PAYFLOW_CI_SUPERUSER", "admin")

    with pytest.raises(bootstrap.BootstrapRefused):
        bootstrap.target_from_environment()


@pytest.mark.parametrize(
    "database",
    ["payflow_db", "payflow", "postgres", "ci_payflow", "",
     "payflow_ci_1; DROP DATABASE x"],
)
def test_the_bootstrap_refuses_a_non_ci_database(
    monkeypatch, database
):
    monkeypatch.setenv("PAYFLOW_CI_PGHOST", "127.0.0.1")
    monkeypatch.setenv("PAYFLOW_CI_PGPORT", "55433")
    monkeypatch.setenv("PAYFLOW_CI_DATABASE", database)
    monkeypatch.setenv("PAYFLOW_CI_SUPERUSER", "admin")

    with pytest.raises(bootstrap.BootstrapRefused):
        bootstrap.target_from_environment()


def test_the_bootstrap_accepts_a_ci_database(monkeypatch):
    monkeypatch.setenv("PAYFLOW_CI_PGHOST", "127.0.0.1")
    monkeypatch.setenv("PAYFLOW_CI_PGPORT", "55433")
    monkeypatch.setenv(
        "PAYFLOW_CI_DATABASE", "payflow_ci_1234567890"
    )
    monkeypatch.setenv("PAYFLOW_CI_SUPERUSER", "admin")

    host, port, database, superuser = (
        bootstrap.target_from_environment()
    )

    assert (host, port) == ("127.0.0.1", 55433)
    assert database == "payflow_ci_1234567890"
    assert superuser == "admin"


# ---------------------------------------------------------------
# The roles are exactly the reviewed ones
# ---------------------------------------------------------------


def test_the_bootstrap_provisions_exactly_four_roles():
    names = [spec["name"] for spec in bootstrap.ROLE_SPECS]

    assert names == [
        "payflow_migrator",
        "payflow_runtime",
        "payflow_webhook_verifier",
        "payflow_webhook_ingestor",
    ]


def test_no_role_is_granted_an_administrative_capability():
    for spec in bootstrap.ROLE_SPECS:
        attrs = spec["attrs"]

        for forbidden in (
            "SUPERUSER",
            "CREATEDB",
            "CREATEROLE",
            "REPLICATION",
            "BYPASSRLS",
        ):
            # Only the negated form may appear.
            assert f" {forbidden}" not in f" {attrs}", (
                spec["name"],
                forbidden,
            )
            assert f"NO{forbidden}" in attrs, (
                spec["name"],
                forbidden,
            )


def test_only_the_migration_role_inherits():
    for spec in bootstrap.ROLE_SPECS:
        if spec["name"] == "payflow_migrator":
            assert "INHERIT" in spec["attrs"]
            assert "NOINHERIT" not in spec["attrs"]
        else:
            assert "NOINHERIT" in spec["attrs"]


def test_the_verifier_is_read_only_and_the_ingestor_is_not():
    settings = {
        spec["name"]: dict(spec["settings"])
        for spec in bootstrap.ROLE_SPECS
    }

    verifier = settings["payflow_webhook_verifier"]
    ingestor = settings["payflow_webhook_ingestor"]

    assert verifier["default_transaction_read_only"] == "on"
    assert "default_transaction_read_only" not in ingestor

    # Migration b2d5c81f4a37 refuses to grant an INSERT to a role
    # that could never use it, so a copied read-only setting would
    # fail the migration rather than the first delivery.
    for role in (verifier, ingestor):
        assert role["statement_timeout"] == "5s"
        assert (
            role["idle_in_transaction_session_timeout"] == "15s"
        )


def test_the_attestation_expects_the_bootstrap_attributes():
    """Two independent copies, which must still agree.

    The attestation deliberately restates the expected attributes
    instead of importing them: a bootstrap that drifted from the
    reviewed design must be caught, not mirrored. They are
    compared here so a deliberate change has to touch both.
    """

    for spec in bootstrap.ROLE_SPECS:
        expected = attest.EXPECTED_ROLES[spec["name"]]
        attrs = spec["attrs"]

        assert expected["rolsuper"] is False
        assert expected["rolcreatedb"] is False
        assert expected["rolcreaterole"] is False
        assert expected["rolreplication"] is False
        assert expected["rolbypassrls"] is False
        assert expected["rolcanlogin"] is True

        assert expected["rolinherit"] is (
            "NOINHERIT" not in attrs
        )

        assert (
            f"CONNECTION LIMIT {expected['rolconnlimit']}"
            in attrs
        )

        assert attest.EXPECTED_SETTINGS[spec["name"]] == {
            f"{name}={value}"
            for name, value in spec["settings"]
        }


# ---------------------------------------------------------------
# The bootstrap grants nothing a migration should grant
# ---------------------------------------------------------------


def test_the_bootstrap_sets_no_default_privileges():
    """Phase 7G.7 gap G18: the old workflow did.

    A blanket default would grant every later table full DML and
    hide a migration that forgot to revoke, so both the CI
    baseline and the reviewed lab baseline must be "grant
    nothing".
    """

    code = code_without_prose(
        SCRIPTS / "ci_bootstrap_database.py"
    )

    assert "DEFAULT PRIVILEGES" not in code
    assert "search_path" not in code


def test_the_bootstrap_grants_no_object_privilege():
    code = code_without_prose(
        SCRIPTS / "ci_bootstrap_database.py"
    )

    for forbidden in (
        "GRANT SELECT",
        "GRANT INSERT",
        "GRANT UPDATE",
        "GRANT DELETE",
        "GRANT ALL",
        "GRANT EXECUTE",
        "ON TABLE",
        "ON ALL TABLES",
        "ON SEQUENCE",
    ):
        assert forbidden not in code, forbidden

    # Only these two, which are the operator steps the privilege
    # migrations deliberately leave out so a migration-only
    # deployment fails closed.
    assert "GRANT CONNECT ON DATABASE" in code
    assert "GRANT USAGE ON SCHEMA" in code


def test_the_bootstrap_revokes_public():
    code = code_without_prose(
        SCRIPTS / "ci_bootstrap_database.py"
    )

    assert "REVOKE ALL ON DATABASE" in code
    assert "REVOKE ALL ON SCHEMA public FROM PUBLIC" in code


def test_no_script_weakens_the_connection_guard():
    for name in (
        "ci_bootstrap_database.py",
        "ci_attest_target.py",
        "ci_privilege_matrix.py",
        "ci_check_single_head.py",
        "ci_negative_controls.py",
        "ci_assert_suite_result.py",
    ):
        code = (SCRIPTS / name).read_text(encoding="utf-8")

        assert "UnapprovedDatabaseTarget" not in code or name == (
            "ci_negative_controls.py"
        )
        assert "approve_connection" not in code


# ---------------------------------------------------------------
# Secrets never reach the log
# ---------------------------------------------------------------


def test_the_bootstrap_masks_before_it_uses_a_password():
    code = code_without_prose(
        SCRIPTS / "ci_bootstrap_database.py"
    )

    # The mask call must come before the first use of the
    # generated passwords.
    mask_at = code.index("mask(password)")
    create_at = code.index("CREATE ROLE")

    assert mask_at < create_at

    assert "add-mask" in code


def test_connection_urls_are_published_not_printed():
    code = code_without_prose(
        SCRIPTS / "ci_bootstrap_database.py"
    )

    # Every URL goes through export(), which appends to the
    # runner's environment file. No print statement may carry a
    # password or a URL.
    assert "def export(" in code
    assert "GITHUB_ENV" in code

    for line in code.splitlines():
        stripped = line.strip()

        if not stripped.startswith("print("):
            continue

        for forbidden in (
            "password",
            "passwords",
            "postgresql+psycopg",
            "PGPASSWORD",
        ):
            assert forbidden not in stripped, stripped


def test_a_database_error_is_reported_without_its_text():
    """A connection error can quote the conninfo it was given."""

    code = code_without_prose(
        SCRIPTS / "ci_bootstrap_database.py"
    )

    assert "type(error).__name__" in code


# ---------------------------------------------------------------
# The attestation derives the approval, it does not assert it
# ---------------------------------------------------------------


def test_the_attestation_publishes_only_after_every_check():
    code = code_without_prose(SCRIPTS / "ci_attest_target.py")

    published_at = code.index(
        f'export({APPROVAL_VAR!r}'.replace("'", '"')
    ) if f'export("{APPROVAL_VAR}"' in code else code.index(
        APPROVAL_VAR
    )

    guard_at = code.index("if failures:")

    assert guard_at < published_at, (
        "the approval must be published after the failure check"
    )


def test_the_attestation_derives_the_target_from_measurement():
    code = code_without_prose(SCRIPTS / "ci_attest_target.py")

    # The target string is built from the verified values, and
    # the epoch comes straight from the server.
    # ast.unparse normalises quoting, so match the shape.
    assert "{host}:{port}/{database}" in code
    assert "pg_postmaster_start_time()" in code


def test_the_attestation_bounds_the_instance_uptime():
    """A long-running instance is not a job's own cluster."""

    assert attest.MAX_UPTIME_SECONDS <= 3600


@pytest.mark.parametrize(
    "path,allowed",
    [
        ("/runner/_temp/pgdata", True),
        ("/runner/_temp", True),
        ("/var/lib/postgresql/18/main", False),
        ("/home/developer/pgdata", False),
        ("", False),
    ],
)
def test_only_the_runners_data_directory_is_accepted(
    monkeypatch, path, allowed
):
    monkeypatch.setenv("RUNNER_TEMP", "/runner/_temp")
    monkeypatch.delenv("GITHUB_WORKSPACE", raising=False)
    monkeypatch.delenv(
        "PAYFLOW_CI_DATADIR_ROOT", raising=False
    )

    assert attest.allowed_data_directory(path) is allowed


def test_no_data_directory_is_accepted_without_a_root(
    monkeypatch,
):
    for name in (
        "RUNNER_TEMP",
        "GITHUB_WORKSPACE",
        "PAYFLOW_CI_DATADIR_ROOT",
    ):
        monkeypatch.delenv(name, raising=False)

    assert attest.allowed_data_directory("/anything") is False


# ---------------------------------------------------------------
# The privilege matrix reads the migrations, not a copy
# ---------------------------------------------------------------


def test_the_matrix_takes_its_columns_from_the_migrations():
    assert len(matrix.ingestor_migration.INBOX_SELECT_COLUMNS) == 8
    assert len(matrix.ingestor_migration.INBOX_INSERT_COLUMNS) == 10
    assert len(
        matrix.verifier_migration.CREDENTIAL_SELECT_COLUMNS
    ) == 14

    code = code_without_prose(
        SCRIPTS / "ci_privilege_matrix.py"
    )

    # Column lists are referenced, never restated.
    assert "INBOX_SELECT_COLUMNS" in code
    assert "CREDENTIAL_SELECT_COLUMNS" in code


def test_the_matrix_pins_the_closed_reference_gap():
    """Inverted by Phase 7G.15.

    This detector used to pin the *open* gap -- the runtime
    could write a provider reference at the database level --
    so that it could not widen unnoticed. Migration
    b8f3d41c7a29 revoked that column, so the same check now
    pins the narrowed set, and an edit that restored the write
    fails CI rather than being mirrored by it.

    Phase 7G.17 added `refunded_minor_units`, the stored running
    total that makes over-refunding a constraint violation
    rather than a race. That is a deliberate, reviewed grant, so
    the pinned set grows by exactly one -- and the assertion
    that matters is stated separately below, because it is the
    reason this test exists and it must survive any future
    addition.

    Phase 7G.23 added `pending_reconciliation_count`, the
    durable count of this attempt's refund reservations stuck at
    `requires_reconciliation`. Same reasoning, same one-column
    growth.
    """

    assert matrix.RUNTIME_ATTEMPT_UPDATE == frozenset(
        {
            "status",
            "refunded_minor_units",
            "pending_reconciliation_count",
        }
    )

    # The property, not the list. A provider reference is never
    # writable, whatever else is.
    assert (
        "provider_payment_id"
        not in matrix.RUNTIME_ATTEMPT_UPDATE
    )

    assert not hasattr(
        matrix,
        "KNOWN_RUNTIME_ATTEMPT_UPDATE",
    )


def test_the_matrix_uses_effective_privilege_functions():
    code = code_without_prose(
        SCRIPTS / "ci_privilege_matrix.py"
    )

    for required in (
        "has_column_privilege",
        "has_table_privilege",
        "has_schema_privilege",
        "has_database_privilege",
    ):
        assert required in code

    # relacl would miss column grants entirely.
    assert "relacl" not in code


# ---------------------------------------------------------------
# The suite gate
# ---------------------------------------------------------------


REPORT = """<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite name="pytest" tests="3" failures="1"
 errors="0" skipped="0">
<testcase classname="tests.test_alpha" name="test_one"/>
<testcase classname="tests.test_beta" name="test_two">
<failure message="boom">boom</failure></testcase>
<testcase classname="tests.test_gamma" name="test_three">
<error message="setup">setup</error></testcase>
</testsuite></testsuites>
"""


@pytest.fixture
def report(tmp_path):
    path = tmp_path / "report.xml"
    path.write_text(REPORT, encoding="utf-8")
    return path


def test_the_gate_reads_failures_and_errors_alike(report):
    assert gate.observed_failures(report) == {
        "tests/test_beta.py::test_two",
        "tests/test_gamma.py::test_three",
    }


def test_the_gate_passes_on_an_exact_match(
    report, tmp_path, capsys
):
    baseline = tmp_path / "baseline.txt"
    baseline.write_text(
        "# a comment\n\n"
        "tests/test_beta.py::test_two\n"
        "tests/test_gamma.py::test_three\n",
        encoding="utf-8",
    )

    assert (
        gate.load_baseline(baseline)
        == gate.observed_failures(report)
    )


def test_the_gate_fails_on_a_new_failure(report, tmp_path):
    baseline = tmp_path / "baseline.txt"
    baseline.write_text(
        "tests/test_beta.py::test_two\n", encoding="utf-8"
    )

    new = gate.observed_failures(report) - gate.load_baseline(
        baseline
    )

    assert new == {"tests/test_gamma.py::test_three"}


def test_the_gate_fails_on_a_repaired_failure(report, tmp_path):
    """So the recorded debt has to shrink, not rot."""

    baseline = tmp_path / "baseline.txt"
    baseline.write_text(
        "tests/test_beta.py::test_two\n"
        "tests/test_gamma.py::test_three\n"
        "tests/test_delta.py::test_four\n",
        encoding="utf-8",
    )

    repaired = gate.load_baseline(
        baseline
    ) - gate.observed_failures(report)

    assert repaired == {"tests/test_delta.py::test_four"}


# ---------------------------------------------------------------
# The recorded baseline itself
# ---------------------------------------------------------------


def test_the_baseline_exists_and_documents_its_causes():
    text = BASELINE.read_text(encoding="utf-8")

    for cause in (
        "CAUSE A",
        "CAUSE B",
        "CAUSE C",
        "CAUSE D",
        "CAUSE E",
    ):
        assert cause in text


def test_the_baseline_records_the_resolved_login_defect():
    """The defect that made every login return HTTP 500.

    Phase 7G.8 recorded it here as production-blocking. Phase
    7G.10 fixed it, so the baseline must now record it as
    resolved, and must name both migrations: the one that
    created the incompatibility and the one that closed it
    without widening the audit grant.

    Keeping the history in the file is the point. Someone
    reverting a6d1f94c73b2 would otherwise have no record of
    why the dedicated table exists.
    """

    text = BASELINE.read_text(encoding="utf-8")

    assert "RESOLVED IN PHASE 7G.10" in text
    assert "login_throttle.py" in text

    # The migration that made audit_events unreadable...
    assert "d4f7b1e9c250" in text

    # ...and the one that moved the counter out of it.
    assert "a6d1f94c73b2" in text


def test_the_baseline_states_that_no_application_defect_remains():
    """A deliberate tripwire.

    Every remaining entry is a test-harness defect. If an
    application defect is ever recorded here, this claim becomes
    false and whoever adds the entry has to amend the header
    rather than filing the defect quietly in a list of 99.
    """

    text = BASELINE.read_text(encoding="utf-8")

    assert "No application defect is recorded in this file" in text
    assert "PRODUCTION-BLOCKING" not in text


def test_every_baseline_entry_is_a_test_identifier():
    entries = gate.load_baseline(BASELINE)

    assert entries

    for entry in entries:
        assert entry.startswith("tests/")
        assert "::" in entry
        assert entry.split("::")[0].endswith(".py")


def test_the_baseline_carries_no_postgres_suite_entry():
    """The database-backed suites must stay green.

    They have run against a correctly privileged database all
    along, so a failure there would be a genuine regression and
    must never be absorbed into the baseline.
    """

    for entry in gate.load_baseline(BASELINE):
        assert "postgres" not in entry, entry


# ---------------------------------------------------------------
# The workflow wires the pipeline in the right order
# ---------------------------------------------------------------


def test_the_workflow_has_the_three_jobs(workflow):
    assert set(workflow["jobs"]) == {
        "offline-guard",
        "database-suite",
        "security",
    }


def test_the_database_job_runs_the_steps_in_order(workflow):
    names = [
        step.get("name", "")
        for step in workflow["jobs"]["database-suite"]["steps"]
    ]

    def position(fragment):
        for index, name in enumerate(names):
            if fragment.lower() in name.lower():
                return index

        raise AssertionError(f"no step named {fragment!r}")

    # Bootstrap, then attest, then migrate. Attesting after
    # migrating would mean migrating somewhere unattested.
    assert (
        position("Bootstrap")
        < position("Attest")
        < position("Apply migrations")
        < position("Verify exactly one head")
        < position("Measure the privilege matrix")
        < position("Downgrade")
        < position("complete intended suite")
        < position("Gate on the recorded failure baseline")
        < position("Negative controls")
    )


def test_the_suite_step_tolerates_failure_but_the_gate_does_not(
    workflow,
):
    steps = {
        step.get("name", ""): step
        for step in workflow["jobs"]["database-suite"]["steps"]
    }

    suite = steps["Run the complete intended suite"]
    verdict = steps["Gate on the recorded failure baseline"]

    # The suite step records the result; the gate step decides it.
    assert suite.get("continue-on-error") is True
    assert verdict.get("continue-on-error") is not True


def test_the_workflow_publishes_verification_artifacts(workflow):
    steps = workflow["jobs"]["database-suite"]["steps"]

    upload = [
        step
        for step in steps
        if "upload-artifact" in str(step.get("uses", ""))
    ]

    assert len(upload) == 1
    assert upload[0]["with"]["if-no-files-found"] == "error"


def test_the_offline_job_declares_no_approved_target(workflow):
    job = workflow["jobs"]["offline-guard"]

    for step in job["steps"]:
        for key in step.get("env", {}):
            assert key != APPROVAL_VAR


# ---------------------------------------------------------------
# Phase 7G.10: the harness exclusions are gone and must stay gone
# ---------------------------------------------------------------


def _suite_step(workflow):
    for step in workflow["jobs"]["database-suite"]["steps"]:
        if step.get("name") == "Run the complete intended suite":
            return step

    raise AssertionError("the suite step is missing")


def test_the_suite_ignores_no_test_file(workflow):
    """Phase 7G.10 removed the last --ignore.

    test_payment_order_postgres.py was excluded because it was
    hardwired to the protected database. It now resolves its
    target through the shared harness, so nothing in the suite
    is skipped wholesale any more. A new --ignore would hide a
    file from the gate entirely, so it has to be a deliberate
    edit here.
    """

    assert "--ignore" not in _suite_step(workflow)["run"]


def test_only_one_deselect_remains_and_it_is_the_known_one(
    workflow,
):
    run = _suite_step(workflow)["run"]

    assert run.count("--deselect") == 1
    assert (
        "test_the_default_environment_declares_no_target" in run
    )


@pytest.mark.parametrize(
    "selector",
    [
        # The suite that was ported off the protected database.
        "PAYFLOW_PAYMENT_ORDER_TEST_DB",
        # The suite whose guard was self-contradictory, so it
        # could never run anywhere.
        "PAYFLOW_HTTP_TEST_DB",
        # The login throttle store's live privilege suite.
        "PAYFLOW_THROTTLE_PRIVILEGE_TEST_DB",
        # The payment audit trail's live privilege and
        # tenant-isolation suite.
        "PAYFLOW_PAYMENT_AUDIT_TEST_DB",
        # Phase 7G.12: the webhook ingest identity's audit write.
        "PAYFLOW_WEBHOOK_AUDIT_TEST_DB",
        # Phase 7G.13: idempotency safety under tenant policies.
        "PAYFLOW_IDEMPOTENCY_SAFETY_TEST_DB",
    ],
)
def test_the_repaired_suites_are_selected_in_ci(
    workflow, selector
):
    environment = _suite_step(workflow)["env"]

    assert selector in environment, (
        f"{selector} is not set, so that suite would skip "
        "silently in CI"
    )

    assert "PAYFLOW_CI_DATABASE" in environment[selector]


def test_every_declared_selector_is_set_in_ci(workflow):
    """The generic form of the list above.

    A live suite skips silently when its selector is unset, which
    is the worst failure mode available: the gate stays green and
    the coverage is gone. The parametrized list of selectors is a
    hand-maintained subset, and a hand-maintained list of files
    that must not be forgotten is exactly the thing that gets
    forgotten. So every selector any test module declares is
    discovered here and required to be present.
    """

    declared = set()

    for path in pathlib.Path(__file__).parent.glob("test_*.py"):
        source = path.read_text(encoding="utf-8-sig")

        for match in re.finditer(
            r'"(PAYFLOW_[A-Z0-9_]*_TEST_DB)"', source
        ):
            declared.add(match.group(1))

    # Declared by the guard's own negative tests rather than by a
    # live suite, so they are not selectors the workflow sets.
    declared -= {
        "PAYFLOW_TEST_DB_APPROVED_TARGET",
    }

    environment = _suite_step(workflow)["env"]

    missing = sorted(
        name for name in declared if name not in environment
    )

    assert missing == [], (
        f"these selectors are declared by a test module but not "
        f"set in the CI suite step, so those suites would skip "
        f"silently: {missing}"
    )


def test_every_selector_names_the_ci_database(workflow):
    """No selector may point anywhere but the CI database.

    A selector naming a literal would send one file at a
    different target than the one the guard enforces.
    """

    environment = _suite_step(workflow)["env"]

    selectors = {
        name: value
        for name, value in environment.items()
        if name.endswith("_TEST_DB")
    }

    assert len(selectors) >= 32

    for name, value in selectors.items():
        assert "PAYFLOW_CI_DATABASE" in value, name


def test_the_throttle_store_migration_is_in_the_chain():
    """The login outage fix must be part of what CI applies.

    If this migration were dropped, the suite would still pass
    offline while every login in a real deployment returned 500.
    """

    versions = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
    )

    names = {path.name for path in versions.glob("*.py")}

    assert "a6d1f94c73b2_login_throttle_store.py" in names


def test_the_payment_audit_migration_is_in_the_chain():
    """The payment audit trail must be part of what CI applies.

    Without it the suite would pass offline while no payment
    operation in a real deployment recorded who performed it.
    """

    versions = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
    )

    names = {path.name for path in versions.glob("*.py")}

    assert "c8b4e27a91d6_payment_audit_trail.py" in names


def test_the_webhook_audit_grant_is_in_the_chain():
    """Phase 7G.12's grant must be part of what CI applies.

    Without it the verifier process would be refused with 42501
    on every accepted delivery, which would turn a working webhook
    into a 503 rather than into a missing audit row.
    """

    versions = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
    )

    names = {path.name for path in versions.glob("*.py")}

    assert "d9e2a73c48f1_webhook_audit_insert.py" in names


def test_the_tenant_policy_migration_is_in_the_chain():
    """Phase 7G.12 Workstream B must be part of what CI applies.

    Without it the tenant-isolation suite would still pass -- its
    policy assertions would simply measure an unprotected table
    and fail -- but the privilege gate's row-level security
    checks would report every table as unprotected, which is the
    outcome this file exists to make impossible to miss.
    """

    versions = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
    )

    names = {path.name for path in versions.glob("*.py")}

    assert "e5b31d7a90c4_tenant_row_level_security.py" in names


def test_the_stage_two_policy_migration_is_in_the_chain():
    """Phase 7G.13 completes the payment domain's coverage.

    Without it the payment tables carry no policy, the
    tenant-isolation suite's stage-two assertions fail, and the
    privilege gate reports the protected set as three tables
    rather than six.
    """

    versions = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
    )

    names = {path.name for path in versions.glob("*.py")}

    assert "f2c7a419e8d3_tenant_rls_stage_two.py" in names


def test_the_migration_graph_has_exactly_one_head():
    """Asserted once, here, instead of in a dozen suites.

    Phase 7G.12 removed the hardcoded head revision from twelve
    test files. The invariant they were all partly asserting is
    this one, and it belongs in the pipeline's own gate.
    """

    from tests import _migration_head as head

    assert head.single_head()
