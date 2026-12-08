"""Prove the security gates actually fail when they should.

Phase 7G.8, acceptance criterion "CI fails when a required
security condition is deliberately broken".

A green pipeline proves the gates do not fire on correct input.
It says nothing about whether they fire on bad input — a guard
that always passes looks identical. So each control below breaks
one condition on purpose and **fails the build if the gate stays
quiet**.

Controls:

  1. attestation refuses the protected port 5432
  2. attestation refuses a database that is not a CI database
  3. attestation refuses a cluster the runner does not own
  4. the pytest connection guard refuses every connection when
     no approved target is declared
  5. the privilege matrix detects a widened grant
  6. a privilege migration refuses a missing role, against the
     live catalog rather than a mock
  7. the matrix detects a widened ingestor grant on the audit
     trail
  8. the matrix detects any privilege on the provider signing
     secret table reaching the merchant identity, and detects a
     verifier that can write one

Control 5 temporarily grants one privilege and then revokes it,
re-measuring afterwards to prove the revoke restored the matrix.
It runs **after** the pipeline's real privilege assertion, so
even a failure mid-control cannot turn a widened state into a
PASS. The CI database is destroyed with the job either way.

Nothing here weakens a guard, and no control is skipped when it
cannot run: an unrunnable control is a failure.

Usage:
    ci_negative_controls.py OUTPUT.json
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys

import psycopg


REPOSITORY = pathlib.Path(__file__).resolve().parents[1]
BACKEND = REPOSITORY / "backend"
VERSIONS = BACKEND / "alembic" / "versions"

PYTHON = sys.executable

SCHEMA = "payflow"
RUNTIME = "payflow_runtime"
INGESTOR = "payflow_webhook_ingestor"
CREDENTIALS = f"{SCHEMA}.provider_webhook_credentials"
AUDIT_TRAIL = f"{SCHEMA}.payment_audit_events"
ATTEMPTS = f"{SCHEMA}.payment_attempts"
REGISTRY = f"{SCHEMA}.payment_reference_registry"
ACCOUNTS = f"{SCHEMA}.provider_accounts"
VERIFIER = "payflow_webhook_verifier"

controls: list[dict] = []


def record(name, passed, detail=""):
    mark = "PASS" if passed else "FAIL"
    print(f"[{mark}] {name}{': ' + detail if detail else ''}")
    controls.append(
        {"control": name, "passed": passed, "detail": detail}
    )


def script_environment(**overrides) -> dict:
    env = dict(os.environ)
    env.update({key: str(value) for key, value in overrides.items()})
    return env


def expect_refusal(name, command, env, *, cwd, needle=None):
    """Run a command that must fail, and check why."""

    completed = subprocess.run(
        [str(part) for part in command],
        env=env,
        cwd=str(cwd),
        capture_output=True,
        text=True,
    )

    output = (completed.stdout or "") + (completed.stderr or "")

    if completed.returncode == 0:
        record(
            name,
            False,
            "the command succeeded; the gate did not fire",
        )
        return False

    if needle is not None and needle not in output:
        record(
            name,
            False,
            f"refused, but without the expected reason "
            f"({needle!r})",
        )
        return False

    record(name, True, f"refused with exit {completed.returncode}")
    return True


def load_migration(filename: str):
    path = VERSIONS / filename

    spec = importlib.util.spec_from_file_location(
        f"negative_{path.stem}", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def superuser_connection():
    return psycopg.connect(
        host=os.environ["PAYFLOW_CI_PGHOST"],
        port=int(os.environ["PAYFLOW_CI_PGPORT"]),
        dbname=os.environ["PAYFLOW_CI_DATABASE"],
        user=os.environ["PAYFLOW_CI_SUPERUSER"],
        password=os.environ.get("PGPASSWORD"),
        connect_timeout=15,
        autocommit=True,
    )


# ---------------------------------------------------------------
# 1 to 3. The attestation refuses bad declarations
# ---------------------------------------------------------------


def control_attestation_refusals(matrix_path) -> None:
    attest = ["scripts/ci_attest_target.py"]

    expect_refusal(
        "1. attestation refuses the protected port",
        [PYTHON, *attest],
        script_environment(
            PAYFLOW_CI_PGPORT="5432",
            PAYFLOW_CI_ENV_FILE=str(
                matrix_path.parent / "must-not-be-written.env"
            ),
        ),
        cwd=REPOSITORY,
        needle="declared port is not the protected port",
    )

    expect_refusal(
        "2. attestation refuses a non-CI database name",
        [PYTHON, *attest],
        script_environment(
            PAYFLOW_CI_DATABASE="payflow_db",
            PAYFLOW_CI_ENV_FILE=str(
                matrix_path.parent / "must-not-be-written.env"
            ),
        ),
        cwd=REPOSITORY,
        needle="database name identifies a CI database",
    )

    expect_refusal(
        "3. attestation refuses a cluster the runner does not own",
        [PYTHON, *attest],
        script_environment(
            RUNNER_TEMP="",
            GITHUB_WORKSPACE="",
            PAYFLOW_CI_DATADIR_ROOT="C:/nonexistent-root",
            PAYFLOW_CI_ENV_FILE=str(
                matrix_path.parent / "must-not-be-written.env"
            ),
        ),
        cwd=REPOSITORY,
        needle="data directory is the runner's own",
    )

    leaked = matrix_path.parent / "must-not-be-written.env"

    record(
        "3b. a refused attestation publishes no approval",
        not leaked.exists() or not leaked.read_text(
            encoding="utf-8"
        ).strip(),
        "approval file is empty" if True else "",
    )


# ---------------------------------------------------------------
# 4. The pytest connection guard
# ---------------------------------------------------------------


def control_connection_guard() -> None:
    env = script_environment()

    # Remove the approval the pipeline published. The guard must
    # then refuse every connection, including the one this test
    # file opens unconditionally.
    env.pop("PAYFLOW_TEST_DB_APPROVED_TARGET", None)
    env.pop("PAYFLOW_TEST_DB_PROTECTED_PORT_APPROVAL", None)

    expect_refusal(
        "4. the connection guard refuses an undeclared target",
        [
            PYTHON, "-m", "pytest", "-q", "-p", "no:randomly",
            "tests/test_database.py::test_database_connection",
        ],
        env,
        cwd=BACKEND,
        needle="UnapprovedDatabaseTarget",
    )


# ---------------------------------------------------------------
# 5. The privilege matrix detects a widened grant
# ---------------------------------------------------------------


def control_privilege_detection(matrix_path) -> None:
    """Grant one privilege the design forbids, then revoke it."""

    widened = matrix_path.parent / "widened-matrix.json"
    restored = matrix_path.parent / "restored-matrix.json"

    granted = False

    try:
        with superuser_connection() as conn:
            conn.execute(
                f"GRANT SELECT (ciphertext) ON TABLE "
                f"{CREDENTIALS} TO {RUNTIME}"
            )
            granted = True

        print(
            "[INFO] granted payflow_runtime SELECT (ciphertext) "
            "on the credential table, on purpose"
        )

        detected = expect_refusal(
            "5. the privilege matrix detects a widened grant",
            [
                PYTHON,
                "scripts/ci_privilege_matrix.py",
                str(widened),
            ],
            script_environment(),
            cwd=REPOSITORY,
            needle="runtime holds nothing on the sealed "
            "credentials",
        )
    finally:
        if granted:
            with superuser_connection() as conn:
                conn.execute(
                    f"REVOKE SELECT (ciphertext) ON TABLE "
                    f"{CREDENTIALS} FROM {RUNTIME}"
                )

            print("[INFO] revoked the deliberate grant")

    completed = subprocess.run(
        [
            PYTHON,
            "scripts/ci_privilege_matrix.py",
            str(restored),
        ],
        env=script_environment(),
        cwd=str(REPOSITORY),
        capture_output=True,
        text=True,
    )

    record(
        "5b. the matrix passes again after the revoke",
        completed.returncode == 0,
        f"exit {completed.returncode}",
    )

    if matrix_path.exists() and restored.exists():
        record(
            "5c. the restored matrix equals the original",
            matrix_path.read_text(encoding="utf-8")
            == restored.read_text(encoding="utf-8"),
        )
    else:
        record(
            "5c. the restored matrix equals the original",
            False,
            "a matrix file is missing",
        )

    return detected


# ---------------------------------------------------------------
# 6. A privilege migration refuses a missing role
# ---------------------------------------------------------------


def control_migration_precondition() -> None:
    """Fire the gate against the live catalog, not a fake bind."""

    from sqlalchemy import create_engine
    from sqlalchemy.pool import NullPool

    url = os.environ.get("MIGRATION_DATABASE_URL")

    if not url:
        record(
            "6. a privilege migration refuses a missing role",
            False,
            "MIGRATION_DATABASE_URL is not set",
        )
        return

    engine = create_engine(
        url,
        poolclass=NullPool,
        connect_args={"connect_timeout": 15},
    )

    cases = (
        (
            "f1a9d4e82c73_webhook_verifier_privileges.py",
            "VERIFIER_ROLE",
            "VerifierRolePreconditionFailed",
        ),
        (
            "b2d5c81f4a37_webhook_ingestor_privileges.py",
            "INGEST_ROLE",
            "IngestorRolePreconditionFailed",
        ),
    )

    try:
        for filename, attribute, error_name in cases:
            migration = load_migration(filename)
            expected = getattr(migration, error_name)

            # The real role exists, so the gate must pass first.
            with engine.connect() as connection:
                try:
                    migration.check_preconditions(connection)
                    baseline = True
                except Exception as error:  # noqa: BLE001
                    baseline = False
                    detail = f"{type(error).__name__}: {error}"

            if not baseline:
                record(
                    f"6. {filename} accepts its real role",
                    False,
                    detail,
                )
                continue

            # Now point it at a role that does not exist.
            setattr(
                migration,
                attribute,
                "payflow_absent_role_negative_control",
            )

            with engine.connect() as connection:
                try:
                    migration.check_preconditions(connection)
                    record(
                        f"6. {filename} refuses a missing role",
                        False,
                        "the gate accepted a nonexistent role",
                    )
                except expected as error:
                    record(
                        f"6. {filename} refuses a missing role",
                        "does not exist" in str(error),
                        "refused with the expected error",
                    )
                except Exception as error:  # noqa: BLE001
                    record(
                        f"6. {filename} refuses a missing role",
                        False,
                        f"unexpected {type(error).__name__}",
                    )
    finally:
        engine.dispose()


# ---------------------------------------------------------------
# 7. The webhook ingest identity's audit boundary (Phase 7G.12)
# ---------------------------------------------------------------


def control_webhook_audit_boundary(matrix_path) -> None:
    """Grant the ingestor each forbidden thing, in turn.

    Phase 7G.12 widened one identity by one privilege on one
    table. The risk that creates is the next edit: a reviewer
    seeing an existing grant is far likelier to extend it than to
    question it. So each extension the design forbids is applied
    on purpose here and the gate must refuse it.

    Two are exercised, chosen because they are the two a plausible
    future change would reach for:

    - ``SELECT (dedupe_key)``, which someone would add to make the
      write path able to report whether a row was new. It would
      also let the process that accepts unauthenticated traffic
      enumerate which provider event identifiers are recorded.
    - ``INSERT (related_order_id)``, which someone would add when
      wiring a provider event to a payment order. That is a
      separate, still-closed boundary, and this grant would be the
      first quiet step across it.
    """

    forbidden = (
        (
            "7a. the matrix detects a read granted to the "
            "ingestor on the audit trail",
            f"GRANT SELECT (dedupe_key) ON TABLE {AUDIT_TRAIL} "
            f"TO {INGESTOR}",
            f"REVOKE SELECT (dedupe_key) ON TABLE {AUDIT_TRAIL} "
            f"FROM {INGESTOR}",
            "ingestor can read no column of the payment audit "
            "trail",
        ),
        (
            "7b. the matrix detects a withheld audit column "
            "granted to the ingestor",
            f"GRANT INSERT (related_order_id) ON TABLE "
            f"{AUDIT_TRAIL} TO {INGESTOR}",
            f"REVOKE INSERT (related_order_id) ON TABLE "
            f"{AUDIT_TRAIL} FROM {INGESTOR}",
            "ingestor cannot write related_order_id on the audit "
            "trail",
        ),
    )

    for index, (label, grant, revoke, needle) in enumerate(
        forbidden
    ):
        widened = (
            matrix_path.parent / f"widened-audit-{index}.json"
        )

        applied = False

        try:
            with superuser_connection() as conn:
                conn.execute(grant)
                applied = True

            print(f"[INFO] applied on purpose: {grant}")

            expect_refusal(
                label,
                [
                    PYTHON,
                    "scripts/ci_privilege_matrix.py",
                    str(widened),
                ],
                script_environment(),
                cwd=REPOSITORY,
                needle=needle,
            )
        finally:
            if applied:
                with superuser_connection() as conn:
                    conn.execute(revoke)

                print("[INFO] revoked the deliberate grant")

    restored = matrix_path.parent / "restored-audit-matrix.json"

    completed = subprocess.run(
        [
            PYTHON,
            "scripts/ci_privilege_matrix.py",
            str(restored),
        ],
        env=script_environment(),
        cwd=str(REPOSITORY),
        capture_output=True,
        text=True,
    )

    record(
        "7c. the matrix passes again after both revokes",
        completed.returncode == 0,
        f"exit {completed.returncode}",
    )

    if matrix_path.exists() and restored.exists():
        record(
            "7d. the restored matrix equals the original",
            matrix_path.read_text(encoding="utf-8")
            == restored.read_text(encoding="utf-8"),
        )
    else:
        record(
            "7d. the restored matrix equals the original",
            False,
            "a matrix file is missing",
        )


def control_credential_envelope_boundary(matrix_path) -> None:
    """Break the envelope boundary four ways, on purpose.

    Phase 7G.14 added six columns to
    ``provider_webhook_credentials``, the one table on which the
    merchant identity holds nothing at all. Each control below is
    the grant a future change would plausibly make, and the gate
    must refuse every one.

    - ``SELECT (wrapped_dek)`` to the merchant runtime. The
      single most damaging grant available in this schema: it
      would put the wrapped data key of every tenant's signing
      secret in reach of the process that serves merchant
      traffic. Someone would add it to "show key status in the
      dashboard".
    - ``SELECT (ciphertext)`` to the merchant runtime. The same
      boundary from the other side, and the one a reader might
      think is harmless because a ciphertext "is not a secret".
    - ``UPDATE (wrapped_dek)`` to the verifier. Someone would add
      it to let the verifier re-seal lazily on read. A verifier
      that can write a credential can mint one.
    - ``SELECT (provisioned_by)`` to the verifier. The column
      deliberately withheld from it since f1a9d4e82c73, and the
      easiest one to add by accident when extending a grant that
      now names twenty columns.
    """

    forbidden = (
        (
            "8a. the matrix detects the wrapped data key "
            "granted to the merchant identity",
            f"GRANT SELECT (wrapped_dek) ON TABLE "
            f"{CREDENTIALS} TO {RUNTIME}",
            f"REVOKE SELECT (wrapped_dek) ON TABLE "
            f"{CREDENTIALS} FROM {RUNTIME}",
            "holds nothing on the signing secret table",
        ),
        (
            "8b. the matrix detects the ciphertext granted to "
            "the merchant identity",
            f"GRANT SELECT (ciphertext) ON TABLE "
            f"{CREDENTIALS} TO {RUNTIME}",
            f"REVOKE SELECT (ciphertext) ON TABLE "
            f"{CREDENTIALS} FROM {RUNTIME}",
            "holds nothing on the signing secret table",
        ),
        (
            "8c. the matrix detects a verifier able to write a "
            "credential",
            f"GRANT UPDATE (wrapped_dek) ON TABLE "
            f"{CREDENTIALS} TO {VERIFIER}",
            f"REVOKE UPDATE (wrapped_dek) ON TABLE "
            f"{CREDENTIALS} FROM {VERIFIER}",
            "verifier cannot write a credential",
        ),
        (
            "8d. the matrix detects the withheld column granted "
            "to the verifier",
            f"GRANT SELECT (provisioned_by) ON TABLE "
            f"{CREDENTIALS} TO {VERIFIER}",
            f"REVOKE SELECT (provisioned_by) ON TABLE "
            f"{CREDENTIALS} FROM {VERIFIER}",
            "verifier",
        ),
    )

    for index, (label, grant, revoke, needle) in enumerate(
        forbidden
    ):
        widened = (
            matrix_path.parent / f"widened-envelope-{index}.json"
        )

        applied = False

        try:
            with superuser_connection() as conn:
                conn.execute(grant)
                applied = True

            print(f"[INFO] applied on purpose: {grant}")

            expect_refusal(
                label,
                [
                    PYTHON,
                    "scripts/ci_privilege_matrix.py",
                    str(widened),
                ],
                script_environment(),
                cwd=REPOSITORY,
                needle=needle,
            )
        finally:
            if applied:
                with superuser_connection() as conn:
                    conn.execute(revoke)

                print("[INFO] revoked the deliberate grant")

    restored = (
        matrix_path.parent / "restored-envelope-matrix.json"
    )

    completed = subprocess.run(
        [
            PYTHON,
            "scripts/ci_privilege_matrix.py",
            str(restored),
        ],
        env=script_environment(),
        cwd=str(REPOSITORY),
        capture_output=True,
        text=True,
    )

    record(
        "8e. the matrix passes again after all four revokes",
        completed.returncode == 0,
        f"exit {completed.returncode}",
    )

    if matrix_path.exists() and restored.exists():
        record(
            "8f. the restored matrix equals the original",
            matrix_path.read_text(encoding="utf-8")
            == restored.read_text(encoding="utf-8"),
        )
    else:
        record(
            "8f. the restored matrix equals the original",
            False,
            "a matrix file is missing",
        )


CHECKOUTS = f"{SCHEMA}.checkout_sessions"


def control_checkout_session_boundary(matrix_path) -> None:
    """Break the hosted-checkout boundary four ways, on purpose.

    Phase 7G.16 gave the merchant runtime column UPDATE on
    exactly three columns of `checkout_sessions` and nothing
    destructive, and gave both webhook identities nothing at all.
    The privilege gate asserts that from the live catalog. These
    controls prove the gate would notice if it stopped being
    true.
    """

    forbidden = (
        (
            "10a. the matrix detects a checkout session whose "
            "life could be extended",
            f"GRANT UPDATE (expires_at) ON TABLE "
            f"{CHECKOUTS} TO {RUNTIME}",
            f"REVOKE UPDATE (expires_at) ON TABLE "
            f"{CHECKOUTS} FROM {RUNTIME}",
            "cannot UPDATE checkout expires_at",
        ),
        (
            "10b. the matrix detects a checkout session that "
            "could be re-pointed at another order",
            f"GRANT UPDATE (order_id) ON TABLE "
            f"{CHECKOUTS} TO {RUNTIME}",
            f"REVOKE UPDATE (order_id) ON TABLE "
            f"{CHECKOUTS} FROM {RUNTIME}",
            "cannot UPDATE checkout order_id",
        ),
        (
            "10c. the matrix detects checkout evidence that "
            "could be erased",
            f"GRANT DELETE ON TABLE {CHECKOUTS} TO {RUNTIME}",
            f"REVOKE DELETE ON TABLE {CHECKOUTS} FROM {RUNTIME}",
            "holds no DELETE on checkout_sessions",
        ),
        (
            "10d. the matrix detects the verifier identity "
            "reaching a merchant's checkout",
            f"GRANT SELECT ON TABLE {CHECKOUTS} TO {VERIFIER}",
            f"REVOKE SELECT ON TABLE {CHECKOUTS} FROM {VERIFIER}",
            "holds nothing on checkout_sessions",
        ),
    )

    for index, (label, grant, revoke, needle) in enumerate(
        forbidden
    ):
        widened = (
            matrix_path.parent / f"widened-checkout-{index}.json"
        )

        applied = False

        try:
            with superuser_connection() as conn:
                conn.execute(grant)
                applied = True

            print(f"[INFO] applied on purpose: {grant}")

            expect_refusal(
                label,
                [
                    PYTHON,
                    "scripts/ci_privilege_matrix.py",
                    str(widened),
                ],
                script_environment(),
                cwd=REPOSITORY,
                needle=needle,
            )
        finally:
            if applied:
                with superuser_connection() as conn:
                    conn.execute(revoke)

                print("[INFO] revoked the deliberate grant")

    restored = (
        matrix_path.parent / "restored-checkout-matrix.json"
    )

    completed = subprocess.run(
        [
            PYTHON,
            "scripts/ci_privilege_matrix.py",
            str(restored),
        ],
        env=script_environment(),
        cwd=str(REPOSITORY),
        capture_output=True,
        text=True,
    )

    record(
        "10e. the matrix passes again after all four revokes",
        completed.returncode == 0,
        f"exit {completed.returncode}",
    )

    if matrix_path.exists() and restored.exists():
        record(
            "10f. the restored matrix equals the original",
            matrix_path.read_text(encoding="utf-8")
            == restored.read_text(encoding="utf-8"),
        )
    else:
        record(
            "10f. the restored matrix equals the original",
            False,
            "a matrix file is missing",
        )


REFUNDS = f"{SCHEMA}.payment_refunds"


def control_refund_boundary(matrix_path) -> None:
    """Break the refund boundary five ways, on purpose.

    Phase 7G.17 gave the merchant runtime column UPDATE on
    exactly three columns of `payment_refunds`, INSERT-only
    access to the provider reference, one additive column grant
    on `payment_attempts`, and nothing destructive. Both webhook
    identities got nothing at all.

    The first control is the one that matters most. A refund
    whose `provider_refund_id` could be updated is a refund that
    can be re-attributed to a different provider record after
    the fact, which is precisely the attack the payment
    reference registry was built to prevent -- so the gate must
    refuse it even though the immutability trigger would also
    refuse the write.
    """

    forbidden = (
        (
            "11a. the matrix detects a refund whose provider "
            "reference could be re-attributed",
            f"GRANT UPDATE (provider_refund_id) ON TABLE "
            f"{REFUNDS} TO {RUNTIME}",
            f"REVOKE UPDATE (provider_refund_id) ON TABLE "
            f"{REFUNDS} FROM {RUNTIME}",
            "cannot UPDATE refund provider_refund_id",
        ),
        (
            "11b. the matrix detects a refund whose amount "
            "could be edited after the fact",
            f"GRANT UPDATE (amount_minor_units) ON TABLE "
            f"{REFUNDS} TO {RUNTIME}",
            f"REVOKE UPDATE (amount_minor_units) ON TABLE "
            f"{REFUNDS} FROM {RUNTIME}",
            "cannot UPDATE refund amount_minor_units",
        ),
        (
            "11c. the matrix detects refund evidence that "
            "could be erased",
            f"GRANT DELETE ON TABLE {REFUNDS} TO {RUNTIME}",
            f"REVOKE DELETE ON TABLE {REFUNDS} FROM {RUNTIME}",
            "holds no DELETE on payment_refunds",
        ),
        (
            "11d. the matrix detects the verifier identity "
            "reaching a merchant's refunds",
            f"GRANT SELECT ON TABLE {REFUNDS} TO {VERIFIER}",
            f"REVOKE SELECT ON TABLE {REFUNDS} FROM {VERIFIER}",
            "holds nothing on payment_refunds",
        ),
        (
            "11e. the matrix detects a captured amount that "
            "could be raised to allow a larger refund",
            f"GRANT UPDATE (amount_minor_units) ON TABLE "
            f"{ATTEMPTS} TO {RUNTIME}",
            f"REVOKE UPDATE (amount_minor_units) ON TABLE "
            f"{ATTEMPTS} FROM {RUNTIME}",
            "cannot UPDATE attempt amount_minor_units",
        ),
    )

    for index, (label, grant, revoke, needle) in enumerate(
        forbidden
    ):
        widened = (
            matrix_path.parent / f"widened-refund-{index}.json"
        )

        applied = False

        try:
            with superuser_connection() as conn:
                conn.execute(grant)
                applied = True

            print(f"[INFO] applied on purpose: {grant}")

            expect_refusal(
                label,
                [
                    PYTHON,
                    "scripts/ci_privilege_matrix.py",
                    str(widened),
                ],
                script_environment(),
                cwd=REPOSITORY,
                needle=needle,
            )
        finally:
            if applied:
                with superuser_connection() as conn:
                    conn.execute(revoke)

                print("[INFO] revoked the deliberate grant")

    restored = (
        matrix_path.parent / "restored-refund-matrix.json"
    )

    completed = subprocess.run(
        [
            PYTHON,
            "scripts/ci_privilege_matrix.py",
            str(restored),
        ],
        env=script_environment(),
        cwd=str(REPOSITORY),
        capture_output=True,
        text=True,
    )

    record(
        "11f. the matrix passes again after all five revokes",
        completed.returncode == 0,
        f"exit {completed.returncode}",
    )

    if matrix_path.exists() and restored.exists():
        record(
            "11g. the restored matrix equals the original",
            matrix_path.read_text(encoding="utf-8")
            == restored.read_text(encoding="utf-8"),
        )
    else:
        record(
            "11g. the restored matrix equals the original",
            False,
            "a matrix file is missing",
        )


def control_reference_ownership_boundary(matrix_path) -> None:
    """Break the ownership boundary four ways, on purpose.

    Phase 7G.15 moved reference ownership from application code
    into the database: a reference is written once, against a
    claim the database checks, and no identity holds UPDATE on
    the column. The privilege gate asserts that. These controls
    prove the gate would notice if it stopped being true.
    """

    forbidden = (
        (
            "9a. the matrix detects the reference write "
            "restored to the merchant identity",
            f"GRANT UPDATE (provider_payment_id) ON TABLE "
            f"{ATTEMPTS} TO {RUNTIME}",
            f"REVOKE UPDATE (provider_payment_id) ON TABLE "
            f"{ATTEMPTS} FROM {RUNTIME}",
            "payment_attempts UPDATE is exactly",
        ),
        (
            "9b. the matrix detects a registry claim that "
            "could be re-pointed",
            f"GRANT UPDATE (owner_attempt_id) ON TABLE "
            f"{REGISTRY} TO {RUNTIME}",
            f"REVOKE UPDATE (owner_attempt_id) ON TABLE "
            f"{REGISTRY} FROM {RUNTIME}",
            "cannot move a registry claim",
        ),
        (
            "9c. the matrix detects ownership evidence that "
            "could be erased",
            f"GRANT DELETE ON TABLE {REGISTRY} TO {RUNTIME}",
            f"REVOKE DELETE ON TABLE {REGISTRY} FROM {RUNTIME}",
            # The gate's wording, not a paraphrase of it. This
            # control insists the refusal be for the *right*
            # reason, so a needle that drifts from the check's
            # label fails here -- which is exactly what happened
            # when the label gained the words "table-level".
            "destructive privilege",
        ),
        (
            "9d. the matrix detects a tenant able to activate "
            "its own provider",
            f"GRANT INSERT (organization_id, provider_code, "
            f"provider_account_ref, environment) ON TABLE "
            f"{ACCOUNTS} TO {RUNTIME}",
            f"REVOKE INSERT (organization_id, provider_code, "
            f"provider_account_ref, environment) ON TABLE "
            f"{ACCOUNTS} FROM {RUNTIME}",
            "cannot activate or suspend its own provider",
        ),
    )

    for index, (label, grant, revoke, needle) in enumerate(
        forbidden
    ):
        widened = (
            matrix_path.parent / f"widened-ownership-{index}.json"
        )

        applied = False

        try:
            with superuser_connection() as conn:
                conn.execute(grant)
                applied = True

            print(f"[INFO] applied on purpose: {grant}")

            expect_refusal(
                label,
                [
                    PYTHON,
                    "scripts/ci_privilege_matrix.py",
                    str(widened),
                ],
                script_environment(),
                cwd=REPOSITORY,
                needle=needle,
            )
        finally:
            if applied:
                with superuser_connection() as conn:
                    conn.execute(revoke)

                print("[INFO] revoked the deliberate grant")

    restored = (
        matrix_path.parent / "restored-ownership-matrix.json"
    )

    completed = subprocess.run(
        [
            PYTHON,
            "scripts/ci_privilege_matrix.py",
            str(restored),
        ],
        env=script_environment(),
        cwd=str(REPOSITORY),
        capture_output=True,
        text=True,
    )

    record(
        "9e. the matrix passes again after all four revokes",
        completed.returncode == 0,
        f"exit {completed.returncode}",
    )

    if matrix_path.exists() and restored.exists():
        record(
            "9f. the restored matrix equals the original",
            matrix_path.read_text(encoding="utf-8")
            == restored.read_text(encoding="utf-8"),
        )
    else:
        record(
            "9f. the restored matrix equals the original",
            False,
            "a matrix file is missing",
        )


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: ci_negative_controls.py OUTPUT.json")
        return 2

    output = pathlib.Path(sys.argv[1])
    output.parent.mkdir(parents=True, exist_ok=True)

    # The pipeline's own measurement, for comparison in 5c.
    matrix_path = output.parent / "privilege-matrix.json"

    control_attestation_refusals(output)
    control_connection_guard()
    control_privilege_detection(matrix_path)
    control_migration_precondition()
    control_webhook_audit_boundary(matrix_path)
    control_credential_envelope_boundary(matrix_path)
    control_reference_ownership_boundary(matrix_path)
    control_checkout_session_boundary(matrix_path)
    control_refund_boundary(matrix_path)

    failed = [
        entry["control"]
        for entry in controls
        if not entry["passed"]
    ]

    output.write_text(
        json.dumps(
            {
                "controls": controls,
                "verdict": "PASS" if not failed else "FAIL",
                "failed": failed,
            },
            indent=1,
        ),
        encoding="utf-8",
    )

    print()
    print(f"written to {output}")

    if failed:
        print(f"NEGATIVE CONTROLS FAILED: {failed}")
        return 1

    print(f"NEGATIVE CONTROLS PASSED ({len(controls)} controls)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
