"""Provider-secret access seam tests.

No database connection is made. SQLAlchemy's create_engine is
lazy, so configuration can be validated without a server, and
every URL below names an unreachable port so that an accidental
connection attempt could not reach anything real. The session
guard in conftest.py would refuse it regardless.

What these tests establish is the application half of the
control: with no verifier connection configured there is no path
to a sealed provider signing secret, and a connection configured
with the wrong database role is refused rather than used.
"""

import ast
import pathlib
from types import SimpleNamespace

import pytest

from tests._source_inspection import (
    code_without_prose,
    function_argument_names,
)

from app.services import webhook_verifier_session as seam
from app.services.webhook_verifier_session import (
    EXPECTED_VERIFIER_ROLE,
    PROHIBITED_ROLES,
    ProviderSecretAccessUnavailable,
    credential_read_session,
    reset_verifier_connection,
    verifier_role_name,
)


SEAM_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "app"
    / "services"
    / "webhook_verifier_session.py"
)

RUNTIME_URL = (
    "postgresql+psycopg://payflow_runtime:pw@127.0.0.1:1/payflow"
)

MIGRATION_URL = (
    "postgresql+psycopg://payflow_migrator:pw@127.0.0.1:1/payflow"
)

VERIFIER_URL = (
    "postgresql+psycopg://payflow_webhook_verifier"
    ":pw@127.0.0.1:1/payflow"
)

SECRET_PASSWORD = "an-unmistakable-password-value-2026"


def settings_with(verifier):
    return SimpleNamespace(
        app_env="development",
        database_url=RUNTIME_URL,
        migration_database_url=MIGRATION_URL,
        provider_webhook_verifier_database_url=verifier,
    )


@pytest.fixture(autouse=True)
def clean_seam():
    reset_verifier_connection()
    yield
    reset_verifier_connection()


@pytest.fixture
def configured(monkeypatch):
    def install(verifier):
        monkeypatch.setattr(
            seam,
            "get_settings",
            lambda: settings_with(verifier),
        )

    return install


# ---------------------------------------------------------------
# Absent configuration fails closed
# ---------------------------------------------------------------


def test_the_setting_defaults_to_absent():
    """A deployment that configures nothing verifies nothing."""

    from app.core.config import Settings
    from app.core.verifier_config import VerifierSettings

    field = VerifierSettings.model_fields[
        "provider_webhook_verifier_database_url"
    ]

    assert field.default is None

    # And the merchant settings class cannot hold it at all,
    # which is the Phase 7G.6D boundary.
    assert (
        "provider_webhook_verifier_database_url"
        not in Settings.model_fields
    )


def test_an_absent_connection_fails_closed(configured):
    configured(None)

    with pytest.raises(ProviderSecretAccessUnavailable):
        with credential_read_session():
            pass


@pytest.mark.parametrize("value", ["", "   ", 12345, b"x"])
def test_an_unusable_connection_value_fails_closed(
    configured,
    value,
):
    configured(value)

    with pytest.raises(ProviderSecretAccessUnavailable):
        with credential_read_session():
            pass


def test_absence_is_never_read_as_permission(configured):
    """The failure mode is refusal, not an open session."""

    configured(None)

    with pytest.raises(ProviderSecretAccessUnavailable):
        verifier_role_name()


# ---------------------------------------------------------------
# The wrong role is refused
# ---------------------------------------------------------------


@pytest.mark.parametrize("role", sorted(PROHIBITED_ROLES))
def test_a_prohibited_role_is_refused(configured, role):
    """The separation is the point; this is where it is kept.

    A verifier pool pointed at the runtime account would mean the
    runtime role needs the privilege after all. Pointed at the
    migration account it would hold every privilege there is.
    """

    configured(
        f"postgresql+psycopg://{role}:pw@127.0.0.1:1/payflow"
    )

    with pytest.raises(ProviderSecretAccessUnavailable):
        with credential_read_session():
            pass


@pytest.mark.parametrize("role", ["PAYFLOW_RUNTIME", "PayFlow_Migrator"])
def test_a_prohibited_role_is_refused_case_insensitively(
    configured,
    role,
):
    configured(
        f"postgresql+psycopg://{role}:pw@127.0.0.1:1/payflow"
    )

    with pytest.raises(ProviderSecretAccessUnavailable):
        with credential_read_session():
            pass


def test_a_role_matching_the_runtime_account_is_refused(
    monkeypatch,
):
    """Even a role not on the list is refused if it is in use."""

    monkeypatch.setattr(
        seam,
        "get_settings",
        lambda: SimpleNamespace(
            app_env="development",
            database_url=(
                "postgresql+psycopg://payflow_app"
                ":pw@127.0.0.1:1/payflow"
            ),
            migration_database_url=MIGRATION_URL,
            provider_webhook_verifier_database_url=(
                "postgresql+psycopg://payflow_app"
                ":pw@127.0.0.1:1/payflow"
            ),
        ),
    )

    with pytest.raises(ProviderSecretAccessUnavailable):
        with credential_read_session():
            pass


def test_a_role_matching_the_migration_account_is_refused(
    monkeypatch,
):
    monkeypatch.setattr(
        seam,
        "get_settings",
        lambda: SimpleNamespace(
            app_env="development",
            database_url=RUNTIME_URL,
            migration_database_url=(
                "postgresql+psycopg://payflow_ddl"
                ":pw@127.0.0.1:1/payflow"
            ),
            provider_webhook_verifier_database_url=(
                "postgresql+psycopg://payflow_ddl"
                ":pw@127.0.0.1:1/payflow"
            ),
        ),
    )

    with pytest.raises(ProviderSecretAccessUnavailable):
        with credential_read_session():
            pass


@pytest.mark.parametrize(
    "url",
    [
        "mysql+pymysql://verifier:pw@127.0.0.1:1/payflow",
        "sqlite:///:memory:",
        "not a url at all",
        "postgresql+psycopg://@127.0.0.1:1/payflow",
        "postgresql+psycopg://verifier@127.0.0.1:1/payflow",
        "postgresql+psycopg://:pw@127.0.0.1:1/payflow",
    ],
)
def test_an_invalid_connection_is_refused(configured, url):
    """A non-PostgreSQL, anonymous or passwordless account."""

    configured(url)

    with pytest.raises(ProviderSecretAccessUnavailable):
        with credential_read_session():
            pass


# ---------------------------------------------------------------
# A correctly configured seam
# ---------------------------------------------------------------


def test_a_dedicated_role_is_accepted(configured):
    configured(VERIFIER_URL)

    assert verifier_role_name() == EXPECTED_VERIFIER_ROLE


def test_a_secret_str_setting_is_accepted(configured):
    from pydantic import SecretStr

    configured(SecretStr(VERIFIER_URL))

    assert verifier_role_name() == EXPECTED_VERIFIER_ROLE


def test_every_transaction_is_read_only(configured):
    """Defense in depth behind the privilege.

    A write needs both a mistaken GRANT and a changed transaction
    mode. One alone is not enough.
    """

    configured(VERIFIER_URL)

    factory = seam._ensure_sessionmaker()

    options = factory.kw["bind"].get_execution_options()

    assert options.get("postgresql_readonly") is True
    assert options.get("postgresql_deferrable") is False


def test_the_engine_is_cached_and_resettable(configured):
    configured(VERIFIER_URL)

    first = seam._ensure_sessionmaker()
    second = seam._ensure_sessionmaker()

    assert first is second

    reset_verifier_connection()

    assert seam._sessionmaker is None
    assert seam._engine is None


def test_the_pool_is_small(configured):
    """Credential resolution must not monopolize connections."""

    configured(VERIFIER_URL)

    engine = seam._ensure_sessionmaker().kw["bind"]

    assert engine.pool.size() <= 2


# ---------------------------------------------------------------
# No secret-bearing value escapes
# ---------------------------------------------------------------


def test_no_error_message_contains_the_password(configured):
    """A refusal must not quote the connection string."""

    for url in (
        f"postgresql+psycopg://payflow_runtime"
        f":{SECRET_PASSWORD}@127.0.0.1:1/payflow",
        f"mysql+pymysql://verifier"
        f":{SECRET_PASSWORD}@127.0.0.1:1/payflow",
        f"postgresql+psycopg://postgres"
        f":{SECRET_PASSWORD}@127.0.0.1:1/payflow",
    ):
        configured(url)

        with pytest.raises(
            ProviderSecretAccessUnavailable
        ) as error:
            with credential_read_session():
                pass

        assert SECRET_PASSWORD not in str(error.value)
        assert SECRET_PASSWORD not in repr(error.value)


def test_the_role_name_accessor_reveals_only_the_role(
    configured,
):
    configured(
        f"postgresql+psycopg://payflow_webhook_verifier"
        f":{SECRET_PASSWORD}@127.0.0.1:1/payflow"
    )

    name = verifier_role_name()

    assert name == EXPECTED_VERIFIER_ROLE
    assert SECRET_PASSWORD not in name
    assert "127.0.0.1" not in name


# ---------------------------------------------------------------
# The seam grants nothing and writes nothing
# ---------------------------------------------------------------


def test_the_seam_grants_no_privilege():
    """This module is the application half of the control only.

    Creating the role and granting it SELECT is a reviewed
    database change that this repository does not contain. Nothing
    here may issue one.
    """

    code = code_without_prose(SEAM_PATH)

    for forbidden in (
        "GRANT ",
        "CREATE ROLE",
        "ALTER ROLE",
        "SECURITY DEFINER",
        "set_config",
        "SET ROLE",
    ):
        assert forbidden not in code, forbidden


def test_the_seam_has_no_commit_path():
    """The context manager cannot persist anything."""

    tree = ast.parse(
        code_without_prose(SEAM_PATH)
    )

    commits = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and node.attr == "commit"
    ]

    assert commits == []

    rollbacks = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and node.attr == "rollback"
    ]

    assert len(rollbacks) >= 1


def test_the_seam_takes_no_actor_or_permission():
    """No user may ever reach a provider secret.

    The interface cannot express one, which is stronger than a
    check that could be passed the wrong value.
    """

    for name, names in function_argument_names(
        SEAM_PATH
    ).items():
        for forbidden in (
            "actor_user_id",
            "user_id",
            "user",
            "role",
            "permission",
            "organization_id",
        ):
            assert forbidden not in names, (name, forbidden)


def test_the_seam_imports_no_rbac_service():
    code = code_without_prose(SEAM_PATH)

    for forbidden in (
        "organization_rbac",
        "organization_access",
        "session_auth",
        "require_organization_permission",
    ):
        assert forbidden not in code, forbidden
