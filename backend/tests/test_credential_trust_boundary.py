"""Credential schema, privilege and trust-separation contract.

Offline. No database connection.

This file is the adversarial counterpart to the credential design.
It pins the properties that make the two credential trust domains
separate, and it fails if a later change quietly merges them.

The most important assertions:

- The provider signing secret table is granted NO runtime
  privilege, so the application's own database account cannot
  read it.
- No merchant-reachable RBAC permission, scope or ORM path leads
  to a provider credential.
- The column-level INSERT and UPDATE grants exactly equal the
  column lists the services actually emit. A mismatch here is the
  defect class that Phase 7G.4E.3C found in the attempt creator.
- The trusted reference-assignment boundary is still closed.
"""

import importlib.util
import inspect
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import insert, update
from sqlalchemy.dialects import postgresql

import app.models  # noqa: F401
from app.core.model_base import Base
from app.models.credentials import (
    MerchantApiCredential,
    MerchantApiCredentialScope,
    ProviderWebhookCredential,
    ProviderWebhookEndpoint,
)


REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND = REPO_ROOT / "backend"
APP_DIR = BACKEND / "app"

MIGRATION_PATH = (
    BACKEND
    / "alembic"
    / "versions"
    / "c3a8f17d6b24_credential_foundation.py"
)

MERCHANT_TABLE = "payflow.merchant_api_credentials"
SCOPE_TABLE = "payflow.merchant_api_credential_scopes"
ENDPOINT_TABLE = "payflow.provider_webhook_endpoints"
PROVIDER_TABLE = "payflow.provider_webhook_credentials"

CREDENTIAL_TABLES = (
    MERCHANT_TABLE,
    SCOPE_TABLE,
    ENDPOINT_TABLE,
    PROVIDER_TABLE,
)

NOW = datetime(2026, 11, 23, 12, 0, tzinfo=timezone.utc)


def migration_module():
    spec = importlib.util.spec_from_file_location(
        "credential_foundation_migration",
        MIGRATION_PATH,
    )

    assert spec is not None and spec.loader is not None

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def migration_source() -> str:
    return MIGRATION_PATH.read_text(encoding="utf-8")


class _GrantRecorder:
    """Captures the SQL a migration step would execute."""

    def __init__(self):
        self.statements = []

    def execute(self, statement):
        self.statements.append(" ".join(str(statement).split()))

    def __getattr__(self, name):
        raise AssertionError(
            f"The grant step must only call execute, not {name}"
        )


def rendered_grants() -> list[str]:
    """Run only the privilege step and return its real SQL.

    Scanning source text misses statements built across several
    lines. Executing the step against a recorder gives the exact
    strings PostgreSQL would receive.
    """

    module = migration_module()

    recorder = _GrantRecorder()
    original = module.op
    module.op = recorder

    try:
        module._apply_grants()
    finally:
        module.op = original

    assert recorder.statements

    return recorder.statements


def statements_for(table: str) -> list[str]:
    needle = f"payflow.{table}"

    return [
        statement
        for statement in rendered_grants()
        if needle in statement
    ]


def compiled(statement) -> str:
    return str(statement.compile(dialect=postgresql.dialect()))


def insert_columns(statement) -> tuple[str, ...]:
    text = compiled(statement)

    match = re.search(r"INSERT INTO [^(]+\(([^)]*)\)", text)

    assert match is not None, text

    return tuple(
        name.strip().strip('"')
        for name in match.group(1).split(",")
    )


def update_columns(statement) -> tuple[str, ...]:
    text = compiled(statement)

    match = re.search(r"\bSET\b(.*?)(?:\bWHERE\b|$)", text, re.S)

    assert match is not None, text

    names = []

    depth = 0
    current = ""

    for character in match.group(1):
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1

        if character == "," and depth == 0:
            names.append(current)
            current = ""
        else:
            current += character

    names.append(current)

    return tuple(
        assignment.split("=", 1)[0].strip().strip('"')
        for assignment in names
        if assignment.strip()
    )


def python_sources():
    return sorted(APP_DIR.rglob("*.py"))


# --- A. The tables exist and are tenant-safe ---------------------


def test_all_credential_tables_are_registered():
    for name in CREDENTIAL_TABLES:
        assert name in Base.metadata.tables, name


def test_credential_tables_live_in_the_payflow_schema():
    for name in CREDENTIAL_TABLES:
        assert Base.metadata.tables[name].schema == "payflow"


def test_there_is_no_shared_credential_table():
    """Separate trust domains must be separate tables.

    A single table with a purpose discriminator would make
    "may a merchant read this row?" a value-dependent question
    that every future query has to remember to ask.
    """

    for name in CREDENTIAL_TABLES:
        columns = set(Base.metadata.tables[name].columns.keys())

        assert "purpose" not in columns, name
        assert "kind" not in columns, name
        assert "credential_type" not in columns, name

    merchant_columns = set(
        Base.metadata.tables[MERCHANT_TABLE].columns.keys()
    )
    provider_columns = set(
        Base.metadata.tables[PROVIDER_TABLE].columns.keys()
    )

    # The merchant table holds no sealed secret and the provider
    # table holds no merchant-presentable digest.
    assert "ciphertext" not in merchant_columns
    assert "nonce" not in merchant_columns
    assert "secret_sha256" not in provider_columns
    assert "key_identifier" not in provider_columns


def test_the_merchant_table_stores_no_plaintext_key():
    columns = set(
        Base.metadata.tables[MERCHANT_TABLE].columns.keys()
    )

    for forbidden in (
        "secret",
        "api_key",
        "plaintext",
        "token",
        "secret_value",
    ):
        assert forbidden not in columns, forbidden

    assert "secret_sha256" in columns


def test_the_endpoint_table_stores_no_usable_token():
    columns = set(
        Base.metadata.tables[ENDPOINT_TABLE].columns.keys()
    )

    assert "endpoint_token_sha256" in columns

    for forbidden in (
        "endpoint_token",
        "token",
        "url",
        "webhook_url",
    ):
        assert forbidden not in columns, forbidden


def test_tenant_qualified_uniqueness_supports_composite_keys():
    """The Phase 7G lesson, applied from the start.

    A composite foreign key needs a UNIQUE on (organization_id, id)
    to point at. Phase 7G.4E.3C could not create its registry key
    because payment_attempts lacks one.
    """

    for name in (MERCHANT_TABLE, ENDPOINT_TABLE):
        table = Base.metadata.tables[name]

        unique_sets = {
            tuple(column.name for column in constraint.columns)
            for constraint in table.constraints
            if type(constraint).__name__ == "UniqueConstraint"
        }

        assert ("organization_id", "id") in unique_sets, name


def test_the_provider_credential_endpoint_link_is_tenant_qualified():
    table = Base.metadata.tables[PROVIDER_TABLE]

    composite = [
        constraint
        for constraint in table.constraints
        if type(constraint).__name__ == "ForeignKeyConstraint"
        and len(constraint.columns) == 2
    ]

    assert len(composite) == 1

    constraint = composite[0]

    assert {column.name for column in constraint.columns} == {
        "organization_id",
        "endpoint_id",
    }

    targets = {
        element.target_fullname for element in constraint.elements
    }

    assert targets == {
        "payflow.provider_webhook_endpoints.organization_id",
        "payflow.provider_webhook_endpoints.id",
    }


def test_the_rotation_link_is_tenant_qualified():
    """A rotation chain must not be able to cross tenants."""
    table = Base.metadata.tables[MERCHANT_TABLE]

    composite = [
        constraint
        for constraint in table.constraints
        if type(constraint).__name__ == "ForeignKeyConstraint"
        and len(constraint.columns) == 2
    ]

    assert len(composite) == 1

    assert {
        column.name for column in composite[0].columns
    } == {"organization_id", "rotates_credential_id"}


def test_no_credential_table_allows_cascade_tenant_deletion():
    """Credential history must not vanish with an organization."""
    for name in (MERCHANT_TABLE, ENDPOINT_TABLE, PROVIDER_TABLE):
        table = Base.metadata.tables[name]

        for constraint in table.constraints:
            if type(constraint).__name__ != "ForeignKeyConstraint":
                continue

            assert constraint.ondelete == "RESTRICT", (
                name,
                constraint.name,
            )


def test_one_active_and_one_pending_provider_version_per_endpoint():
    table = Base.metadata.tables[PROVIDER_TABLE]

    partial = {
        index.name: index.dialect_options["postgresql"]["where"]
        for index in table.indexes
        if index.unique
    }

    assert set(partial) == {
        "ux_provider_webhook_credentials_one_active",
        "ux_provider_webhook_credentials_one_pending",
    }

    for name, where in partial.items():
        assert where is not None, name

    assert "active" in str(
        partial["ux_provider_webhook_credentials_one_active"]
    )
    assert "pending" in str(
        partial["ux_provider_webhook_credentials_one_pending"]
    )


# --- B. Privileges are the real gate -----------------------------


def test_the_provider_credential_table_is_granted_nothing():
    """The gate. A privilege cannot be flipped by application code."""
    statements = statements_for("provider_webhook_credentials")

    assert statements == [
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.provider_webhook_credentials "
        "FROM PUBLIC, payflow_runtime"
    ]

    for statement in statements:
        assert not statement.startswith("GRANT")


def test_every_credential_table_is_revoked_before_being_granted():
    """A REVOKE first means no inherited privilege survives."""
    for table in (
        "merchant_api_credentials",
        "merchant_api_credential_scopes",
        "provider_webhook_endpoints",
        "provider_webhook_credentials",
    ):
        own = statements_for(table)

        assert own, table
        assert own[0] == (
            f"REVOKE ALL PRIVILEGES ON TABLE payflow.{table} "
            "FROM PUBLIC, payflow_runtime"
        ), table


def test_the_rendered_grant_matrix_is_exactly_as_designed():
    """The complete privilege surface of this migration."""
    assert rendered_grants() == [
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.merchant_api_credentials "
        "FROM PUBLIC, payflow_runtime",
        "GRANT SELECT ON TABLE "
        "payflow.merchant_api_credentials TO payflow_runtime",
        "GRANT INSERT (id, organization_id, key_identifier, "
        "secret_sha256, environment, label, status, "
        "created_by_user_id, created_at, expires_at, "
        "rotates_credential_id) ON TABLE "
        "payflow.merchant_api_credentials TO payflow_runtime",
        "GRANT UPDATE (status, revoked_at, revoked_by_user_id, "
        "last_used_at, usage_count) ON TABLE "
        "payflow.merchant_api_credentials TO payflow_runtime",
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.merchant_api_credential_scopes "
        "FROM PUBLIC, payflow_runtime",
        "GRANT SELECT ON TABLE "
        "payflow.merchant_api_credential_scopes "
        "TO payflow_runtime",
        "GRANT INSERT (credential_id, scope) ON TABLE "
        "payflow.merchant_api_credential_scopes "
        "TO payflow_runtime",
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.provider_webhook_endpoints "
        "FROM PUBLIC, payflow_runtime",
        "GRANT SELECT ON TABLE "
        "payflow.provider_webhook_endpoints TO payflow_runtime",
        "REVOKE ALL PRIVILEGES ON TABLE "
        "payflow.provider_webhook_credentials "
        "FROM PUBLIC, payflow_runtime",
    ]


def test_the_migration_declares_the_exact_grant_columns():
    module = migration_module()

    assert module.MERCHANT_INSERT_COLUMNS == (
        "id",
        "organization_id",
        "key_identifier",
        "secret_sha256",
        "environment",
        "label",
        "status",
        "created_by_user_id",
        "created_at",
        "expires_at",
        "rotates_credential_id",
    )

    assert module.MERCHANT_UPDATE_COLUMNS == (
        "status",
        "revoked_at",
        "revoked_by_user_id",
        "last_used_at",
        "usage_count",
    )

    assert module.SCOPE_INSERT_COLUMNS == (
        "credential_id",
        "scope",
    )


def test_the_issuing_insert_matches_the_granted_columns():
    """A column-level grant is only safe if the SQL is pinned.

    Phase 7G.4E.3C found that the attempt creator's ORM flush
    includes provider_payment_id because the attribute is present
    in instance state. These statements are explicit Core inserts
    precisely so that this comparison can be exact.
    """

    module = migration_module()

    statement = insert(MerchantApiCredential).values(
        id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        key_identifier="pf_sk_sbx_" + "0" * 16,
        secret_sha256="a" * 64,
        environment="sandbox",
        label=None,
        status="active",
        created_by_user_id=uuid.uuid4(),
        created_at=NOW,
        expires_at=NOW,
        rotates_credential_id=None,
    )

    assert insert_columns(statement) == (
        module.MERCHANT_INSERT_COLUMNS
    )


def test_the_scope_insert_matches_the_granted_columns():
    module = migration_module()

    statement = insert(MerchantApiCredentialScope).values(
        credential_id=uuid.uuid4(),
        scope="payments.read",
    )

    assert insert_columns(statement) == module.SCOPE_INSERT_COLUMNS


def test_the_revocation_update_stays_inside_the_granted_columns():
    module = migration_module()

    statement = update(MerchantApiCredential).values(
        status="revoked",
        revoked_at=NOW,
        revoked_by_user_id=uuid.uuid4(),
    )

    columns = update_columns(statement)

    assert set(columns) <= set(module.MERCHANT_UPDATE_COLUMNS)
    assert columns == ("status", "revoked_at", "revoked_by_user_id")


def test_the_usage_update_stays_inside_the_granted_columns():
    module = migration_module()

    statement = update(MerchantApiCredential).values(
        last_used_at=NOW,
        usage_count=MerchantApiCredential.usage_count + 1,
    )

    columns = update_columns(statement)

    assert set(columns) <= set(module.MERCHANT_UPDATE_COLUMNS)
    assert columns == ("last_used_at", "usage_count")


def test_the_service_constants_agree_with_the_migration():
    module = migration_module()

    from app.services.merchant_api_authentication import (
        USAGE_UPDATE_COLUMNS,
    )
    from app.services.merchant_api_credentials import (
        CREDENTIAL_INSERT_COLUMNS,
        REVOKE_UPDATE_COLUMNS,
    )

    assert CREDENTIAL_INSERT_COLUMNS == (
        module.MERCHANT_INSERT_COLUMNS
    )

    assert set(REVOKE_UPDATE_COLUMNS) | set(
        USAGE_UPDATE_COLUMNS
    ) == set(module.MERCHANT_UPDATE_COLUMNS)


def test_the_granted_columns_exist_on_the_table():
    module = migration_module()

    columns = set(
        Base.metadata.tables[MERCHANT_TABLE].columns.keys()
    )

    for name in (
        module.MERCHANT_INSERT_COLUMNS
        + module.MERCHANT_UPDATE_COLUMNS
    ):
        assert name in columns, name


def test_columns_omitted_from_the_insert_have_defaults():
    """An omitted NOT NULL column without a default would fail."""
    module = migration_module()

    table = Base.metadata.tables[MERCHANT_TABLE]

    omitted = set(table.columns.keys()) - set(
        module.MERCHANT_INSERT_COLUMNS
    )

    assert omitted == {
        "revoked_at",
        "revoked_by_user_id",
        "last_used_at",
        "usage_count",
    }

    for name in omitted:
        column = table.columns[name]

        assert (
            column.nullable or column.server_default is not None
        ), name


def test_no_credential_table_grants_delete_or_truncate():
    for statement in rendered_grants():
        if not statement.startswith("GRANT"):
            continue

        assert "DELETE" not in statement, statement
        assert "TRUNCATE" not in statement, statement


def test_the_scope_set_is_immutable_once_issued():
    """Changing scopes means issuing a new credential."""
    grants = [
        statement
        for statement in statements_for(
            "merchant_api_credential_scopes"
        )
        if statement.startswith("GRANT")
    ]

    assert grants

    for statement in grants:
        assert "UPDATE" not in statement, statement
        assert "DELETE" not in statement, statement


def test_the_migration_uses_no_elevated_privilege_mechanism():
    source = migration_source()

    for forbidden in (
        "SECURITY DEFINER",
        "GRANT ALL",
        "TO PUBLIC",
        "SUPERUSER",
        "BYPASSRLS",
        "CREATEROLE",
        "GRANT payflow_migrator",
    ):
        assert forbidden not in source, forbidden


def test_the_downgrade_refuses_to_discard_credential_history():
    source = migration_source()

    assert "Refusing to drop non-empty credential table" in source

    module = migration_module()

    for table in (
        module.MERCHANT_TABLE,
        module.ENDPOINT_TABLE,
        module.PROVIDER_TABLE,
    ):
        assert table in source


# --- C. No merchant path reaches a provider credential -----------


def test_no_rbac_permission_grants_provider_credential_access():
    from app.services.organization_rbac import (
        ALL_PERMISSIONS,
        ROLE_PERMISSIONS,
    )

    for permission in ALL_PERMISSIONS:
        lowered = permission.lower()

        for forbidden in (
            "signing",
            "webhook_credential",
            "provider_credential",
            "assign_reference",
        ):
            assert forbidden not in lowered, permission

    # credentials.manage governs MERCHANT credentials only. The
    # provider provisioning service accepts no actor at all, which
    # the interface test below proves.
    assert "credentials.manage" in ALL_PERMISSIONS

    for role, permissions in ROLE_PERMISSIONS.items():
        assert permissions <= ALL_PERMISSIONS, role


def test_api_key_scopes_cannot_reach_provider_credentials():
    from app.credentials.api_key_policy import (
        API_FORBIDDEN_SCOPES,
        API_GRANTABLE_SCOPES,
    )

    for scope in API_GRANTABLE_SCOPES | API_FORBIDDEN_SCOPES:
        lowered = scope.lower()

        for forbidden in (
            "signing",
            "provider_credential",
            "webhook",
            "assign_reference",
        ):
            assert forbidden not in lowered, scope


def test_provider_provisioning_accepts_no_user_identity():
    """The strongest guarantee is an interface that cannot say it."""
    from app.services import provider_webhook_credentials as service

    forbidden = {
        "actor_user_id",
        "user_id",
        "actor",
        "principal",
        "role",
        "membership",
        "permission",
        "trusted",
        "is_trusted",
        "force",
        "override",
        "merchant",
        "session",
    }

    public = [
        (name, value)
        for name, value in vars(service).items()
        if not name.startswith("_")
        and inspect.isfunction(value)
        and value.__module__ == service.__name__
    ]

    assert public

    for name, function in public:
        parameters = set(
            inspect.signature(function).parameters
        )

        leaked = parameters & forbidden

        assert not leaked, (name, leaked)


def test_provider_provisioning_never_calls_the_rbac_service():
    source = (
        APP_DIR
        / "services"
        / "provider_webhook_credentials.py"
    ).read_text(encoding="utf-8")

    for forbidden in (
        "require_organization_permission",
        "get_accessible_organization",
        "permissions_for_role",
        "organization_rbac",
        "organization_access",
    ):
        assert forbidden not in source, forbidden


def test_no_orm_relationship_reaches_a_provider_credential():
    """No eager load or serializer traversal may find these rows."""
    provider_classes = {
        ProviderWebhookCredential,
        ProviderWebhookEndpoint,
    }

    for mapper in Base.registry.mappers:
        for relationship in mapper.relationships:
            assert (
                relationship.mapper.class_ not in provider_classes
            ), (mapper.class_.__name__, relationship.key)

    for model in provider_classes:
        assert not list(model.__mapper__.relationships)


# The one HTTP module approved to reach the provider
# verification chain, in Phase 7G.6A. Everything else in app/api
# is still forbidden from touching any credential service.
VERIFICATION_ROUTE_MODULE = "provider_webhooks.py"


# Phase 7G.16 split this invariant in two, because it had been
# enforcing two unrelated things with one list.
#
# The provider signing secret keeps the absolute rule: no HTTP
# module anywhere may import the service that mints, activates,
# rotates or revokes one. That service holds the capability to
# forge a provider's signature, the merchant process holds no
# database privilege on its table, and nothing about this phase
# changes either fact.
#
# The merchant API credential services were in the same list for
# a different reason: Phase 7G.7 recorded gap G20 -- they were
# complete, tested and reachable from nowhere -- and this test was
# the thing pinning that dormancy in place. The Phase 7G.16 brief
# asks for merchant API-key creation, rotation, revocation and
# authentication, which is the human decision G20 was waiting on.
#
# So the rule becomes an allowlist rather than a prohibition, and
# it is narrower than a prohibition that has been lifted: each
# capability names the one module permitted to hold it, so the
# authenticator cannot be imported by the module that issues keys
# and a third module reaching either still fails.
CREDENTIAL_IMPORT_ALLOWLIST = {
    # Issue, rotate and revoke a merchant API key. Two
    # carriers of one authorization: the JSON endpoints a
    # future single-page dashboard will call, and the HTML
    # forms the server-rendered dashboard posts to. Both sit
    # behind a browser session, a CSRF check and the
    # credentials.manage permission, and neither is reachable
    # with an API key -- credentials.manage is in
    # API_FORBIDDEN_SCOPES, so no key can ever hold it.
    #
    # `test_every_credential_route_requires_a_session_and_csrf`
    # is what actually guards this now, and it is a stronger
    # check than counting modules was: it asserts the
    # authorization on each route rather than the number of
    # files holding the import.
    "merchant_api_credentials": frozenset(
        {"merchant_credentials.py", "dashboard.py"}
    ),
    # Authenticate a presented key. Reached only by the
    # dependency that guards the merchant API.
    "merchant_api_authentication": frozenset(
        {"merchant_auth.py"}
    ),
    # The provider signing secret. Permitted nowhere, forever.
    "provider_webhook_credentials": frozenset(),
}


def test_no_api_route_module_reaches_a_credential_mutator():
    """Each credential capability has at most one HTTP entry.

    The provider-secret half of this invariant has not changed and
    must not: ``provider_webhook_credentials`` maps to the empty
    set, so any HTTP module importing it fails here, including the
    approved webhook route.
    """

    offenders = []

    for path in sorted((APP_DIR / "api").rglob("*.py")):
        imported = imported_modules(path)

        for module, permitted in (
            CREDENTIAL_IMPORT_ALLOWLIST.items()
        ):
            if module in imported and path.name not in permitted:
                offenders.append((path.name, module))

    assert offenders == []


def imported_modules(path) -> set[str]:
    """The module names a file imports, from its parsed syntax.

    Two false positives a substring scan over source text could
    not avoid, both of which this test hit:

    - a docstring naming the module a file must **not** import,
      which is the clearest way to explain a boundary;
    - the settings flag ``merchant_api_credentials_enabled``,
      whose name contains ``merchant_api_credentials`` and which
      says nothing about importing anything.

    Reading the import statements answers the question that was
    actually being asked. ``test_the_scan_still_sees_a_real_
    import`` proves the parse did not disarm the check.
    """

    import ast

    # `utf-8-sig`, not `utf-8`: several files in this repository
    # begin with a byte-order mark, and `ast.parse` refuses one
    # as a non-printable character. Reading them as plain UTF-8
    # made this check raise a SyntaxError about U+FEFF instead of
    # answering the question.
    tree = ast.parse(path.read_text(encoding="utf-8-sig"))

    found: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.update(alias.name.split("."))

        elif isinstance(node, ast.ImportFrom):
            if node.module:
                found.update(node.module.split("."))

            for alias in node.names:
                found.add(alias.name)

    return found


def test_the_scan_still_sees_a_real_import():
    """A detector that stopped detecting would pass forever.

    ``merchant_auth.py`` genuinely imports the authenticator and
    mentions the issuer only in prose and in a settings flag
    name. Both facts are asserted, so the parse is proved to
    distinguish them rather than to ignore everything.
    """

    imported = imported_modules(
        APP_DIR / "api" / "merchant_auth.py"
    )

    assert "merchant_api_authentication" in imported
    assert "authenticate_merchant_api_key" in imported

    # Named in a docstring and in `merchant_api_credentials_
    # enabled`, imported nowhere.
    assert "merchant_api_credentials" not in imported

    source = (
        APP_DIR / "api" / "merchant_auth.py"
    ).read_text(encoding="utf-8")

    assert "merchant_api_credentials" in source


def test_the_provider_secret_service_is_permitted_nowhere():
    """The half of the rule that is not an allowlist.

    Stated as its own test so that widening it requires editing a
    line that says, in words, that no HTTP surface may reach the
    service which can forge a provider signature. A future phase
    adding an entry to the allowlist dictionary above cannot do
    that by accident.
    """

    assert (
        CREDENTIAL_IMPORT_ALLOWLIST["provider_webhook_credentials"]
        == frozenset()
    )


def test_the_authenticator_and_the_issuer_stay_separate():
    """The module that issues keys cannot authenticate them.

    Issuing and authenticating are different capabilities with
    different authorizations -- a browser session with
    credentials.manage, versus a presented key -- and keeping
    them in different files means a defect in one cannot reach
    the other's inputs.
    """

    issuers = CREDENTIAL_IMPORT_ALLOWLIST[
        "merchant_api_credentials"
    ]

    authenticators = CREDENTIAL_IMPORT_ALLOWLIST[
        "merchant_api_authentication"
    ]

    assert issuers & authenticators == frozenset()

    # The authenticator has exactly one entry point. Unlike
    # issuance, there is no second carrier for it: every
    # API-key-authenticated route goes through the one
    # dependency.
    assert len(authenticators) == 1, sorted(authenticators)


def test_every_credential_route_requires_a_session_and_csrf():
    """What the module count was really standing in for.

    Every route that issues, rotates or revokes a merchant API
    key must require an authenticated browser session and verify
    CSRF. Counting modules was a proxy for that; this asserts it
    directly, so adding a third carrier is safe and adding an
    unauthenticated one is not.

    Checked structurally, on the source of each permitted
    module: each must reach the session dependency and a CSRF
    verification, and neither may be absent.
    """

    from tests._source_inspection import code_without_prose

    for name in CREDENTIAL_IMPORT_ALLOWLIST[
        "merchant_api_credentials"
    ]:
        path = APP_DIR / "api" / name

        assert path.exists(), name

        code = code_without_prose(path)

        # The session. `merchant_credentials.py` reaches it
        # through `require_user`, which refuses outside
        # development and refuses without a valid session cookie.
        # `dashboard.py` reaches it through `require_dashboard_user`
        # (Phase 7G.28), a sibling that performs the identical
        # check and differs only in what it does when there is no
        # session -- a redirect to sign in, not a bare 401, because
        # this module's caller is a browser rather than an API
        # client. Either name proves the same property; a route
        # reaching neither still fails here.
        assert (
            "require_user" in code
            or "require_dashboard_user" in code
        ), name

        # The CSRF check. The JSON module uses the header
        # dependency; the HTML module verifies a hidden field
        # with the same `valid_csrf_token` against the same
        # cookie.
        assert (
            "require_authenticated_csrf" in code
            or "valid_csrf_token" in code
        ), name


def test_only_the_webhook_route_reaches_the_verification_chain():
    """The verification chain has exactly one HTTP entry point.

    Phase 7G.6A approves one route that authenticates inbound
    provider deliveries, so this test no longer asserts that no
    such route exists. It asserts the narrower thing that is
    still true: exactly one module may reach the verification
    chain, the keyring loader or the secret-access seam, and it
    is the webhook route.
    """

    offenders = []

    for path in sorted((APP_DIR / "api").rglob("*.py")):
        if path.name == VERIFICATION_ROUTE_MODULE:
            continue

        source = path.read_text(encoding="utf-8")

        for forbidden in (
            "provider_webhook_verification",
            "webhook_verifier_session",
            "key_management",
        ):
            if forbidden in source:
                offenders.append((path.name, forbidden))

    assert offenders == []


def test_the_application_registers_no_provider_secret_surface():
    """The merchant app cannot reach a provider signing secret.

    This test used to forbid the word "credential" in main.py
    outright, which pinned two different things at once: the
    provider-secret boundary, which must never move, and gap
    G20's dormancy of the merchant API-key path, which the Phase
    7G.16 brief deliberately ends.

    What is forbidden below is the provider half and only the
    provider half. The merchant application still may not mount
    the webhook router, import the key-management modules, or
    name the verifier -- so a remote-code-execution flaw in any
    merchant route still cannot reach a tenant's provider signing
    secret, because the capability to open one is not in this
    process at all.

    Comments and docstrings are stripped before scanning: this
    file previously tripped on prose that explained why a
    construct was absent, which is the wrong direction for a
    structural check.
    """

    from tests._source_inspection import code_without_prose

    code = code_without_prose(APP_DIR / "main.py").lower()

    for forbidden in (
        "provider_webhook",
        "key_management",
        "local_key_backend",
        "local_kms_backend",
        "verifier_main",
        "verifier_keys",
        "verifier_config",
        "open_signing_secret",
        "envelope",
    ):
        assert forbidden not in code, forbidden


def test_the_application_mounts_exactly_the_approved_routers():
    """What main.py may mount, as an exact list.

    Replacing a word-level prohibition with an exact router list
    keeps the change deliberate: a new router in main.py fails
    here and has to be added by hand, which is what the old test
    achieved for credentials and what is now achieved for every
    router at once.
    """

    import re

    from tests._source_inspection import code_without_prose

    code = code_without_prose(APP_DIR / "main.py")

    mounted = set(
        re.findall(r"include_router\(\s*(\w+)", code)
    )

    assert mounted == {
        "health_router",
        "payment_orders_router",
        "auth_router",
        # Phase 7G.26. The HTML screens in front of auth_router's
        # own four JSON routes.
        "auth_pages_router",
        "session_router",
        "organizations_router",
        "membership_management_router",
        "membership_revocation_router",
        "sandbox_attempts_router",
        "payments_router",
        # Phase 7G.16. The merchant product.
        "checkout_router",
        "dashboard_router",
        "merchant_credentials_router",
        "merchant_api_router",
        # Phase 7G.30. Secure team invitations: the JSON API is
        # mounted unconditionally, the HTML landing/accept pages
        # only where dashboard_router's own exception handler for
        # require_dashboard_user is registered.
        "invitations_router",
        "invitation_pages_router",
    }, sorted(mounted)


def test_the_merchant_app_never_mounts_the_webhook_route():
    """Stronger than the flag check it replaces.

    Before Phase 7G.6D the webhook route lived in the merchant
    application behind a feature flag. It now lives in its own
    process, so there is no setting and no environment in which
    the merchant application serves it.
    """

    from unittest.mock import patch

    from app.main import create_app
    from tests._settings_double import settings_double

    path = "/api/v1/provider-webhooks/{endpoint_token}"

    # Both merchant feature flags, in every combination and
            # every environment. Turning them ON is the stronger
            # claim: the webhook route stays absent even with
            # every merchant capability enabled, because it is
            # not in this process and not imported by it.
    for environment in ("development", "staging", "production"):
        for sandbox in (False, True):
            settings = settings_double(
                app_env=environment,
                sandbox_payment_attempts_enabled=sandbox,
                merchant_api_credentials_enabled=sandbox,
            )

            with patch(
                "app.core.config.get_settings",
                return_value=settings,
            ):
                paths = create_app().openapi().get("paths", {})

            assert path not in paths, (environment, sandbox)

            assert not any(
                "provider-webhook" in name for name in paths
            ), (environment, sandbox)


def test_the_merchant_settings_cannot_hold_the_decryption_key():
    """The field does not exist, so it cannot be loaded.

    pydantic-settings reads an environment variable only into a
    declared field. Removing the field from the merchant class
    means the merchant process cannot load the provider
    decryption key even in a deployment where the variable is
    present in its environment.
    """

    from app.core.config import Settings

    for forbidden in (
        "provider_credential_encryption_keys",
        "provider_credential_active_key_id",
        # Phase 7G.14. The key-encryption keys are the ones that
        # matter most here: they are what makes a database backup
        # inert, so a merchant process able to load them would
        # undo the whole envelope layer.
        "provider_credential_kms_backend",
        "provider_credential_kek_keys",
        "provider_credential_active_kek_id",
        "provider_webhook_verifier_database_url",
        "provider_webhook_ingest_database_url",
        "provider_webhook_ingestion_enabled",
    ):
        assert forbidden not in Settings.model_fields, forbidden


def test_the_verifier_settings_cannot_hold_merchant_credentials():
    """The converse boundary, in the same shape."""

    from app.core.verifier_config import (
        MERCHANT_ONLY_SETTINGS,
        VerifierSettings,
    )

    for forbidden in MERCHANT_ONLY_SETTINGS:
        assert (
            forbidden not in VerifierSettings.model_fields
        ), forbidden


def test_credential_settings_default_to_disabled():
    from app.core.config import Settings
    from app.core.verifier_config import VerifierSettings

    assert (
        Settings.model_fields[
            "merchant_api_credentials_enabled"
        ].default
        is False
    )

    verifier = VerifierSettings.model_fields

    assert (
        verifier["provider_credential_encryption_keys"].default
        is None
    )
    assert (
        verifier["provider_credential_active_key_id"].default
        is None
    )
    assert (
        verifier["provider_credential_kms_backend"].default
        is None
    )
    assert (
        verifier["provider_credential_kek_keys"].default is None
    )
    assert (
        verifier["provider_credential_active_kek_id"].default
        is None
    )
    assert (
        verifier["provider_webhook_ingestion_enabled"].default
        is False
    )


def test_the_encryption_key_setting_is_a_secret_type():
    """A bare string would print in a settings repr."""

    from pydantic import SecretStr

    from app.core.verifier_config import VerifierSettings

    for name in (
        "provider_credential_encryption_keys",
        "provider_credential_kek_keys",
        "provider_webhook_verifier_database_url",
        "provider_webhook_ingest_database_url",
    ):
        annotation = VerifierSettings.model_fields[
            name
        ].annotation

        assert SecretStr in getattr(
            annotation,
            "__args__",
            (annotation,),
        ), name


def test_model_reprs_are_redacted():
    credential = MerchantApiCredential(
        id=uuid.uuid4(),
        key_identifier="pf_sk_sbx_" + "0" * 16,
        secret_sha256="deadbeef" * 8,
        status="active",
    )

    text = repr(credential)

    assert "deadbeef" not in text
    assert "redacted" in text

    endpoint = ProviderWebhookEndpoint(
        id=uuid.uuid4(),
        endpoint_token_sha256="cafebabe" * 8,
        status="active",
    )

    text = repr(endpoint)

    assert "cafebabe" not in text
    assert "redacted" in text

    sealed = ProviderWebhookCredential(
        id=uuid.uuid4(),
        version=1,
        status="pending",
        key_id="primary",
        nonce=b"\x01" * 12,
        ciphertext=b"\x02" * 48,
        aad_sha256="f" * 64,
    )

    text = repr(sealed)

    assert "redacted" in text
    assert (b"\x02" * 48).hex() not in text
    assert "primary" not in text


def test_credential_summaries_expose_no_digest():
    from app.services.merchant_api_credentials import (
        CredentialSummary,
    )

    fields = set(CredentialSummary.__dataclass_fields__)

    for forbidden in (
        "secret",
        "secret_sha256",
        "secret_hash",
        "digest",
    ):
        assert forbidden not in fields, forbidden

    assert "key_identifier" in fields
    assert "status" in fields


def test_the_issued_credential_repr_hides_the_secret():
    from app.services.merchant_api_credentials import (
        IssuedCredential,
    )

    issued = IssuedCredential(
        id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        key_identifier="pf_sk_sbx_" + "0" * 16,
        environment="sandbox",
        scopes=frozenset({"payments.read"}),
        created_at=NOW,
        expires_at=NOW,
        secret="pf_sk_sbx_" + "0" * 16 + "_" + "S" * 43,
    )

    text = repr(issued)

    assert issued.secret not in text
    assert "redacted" in text
    assert "shown once" in text


def test_the_provisioned_objects_hide_their_one_time_material():
    from app.services.provider_webhook_credentials import (
        ProvisionedCredential,
        ProvisionedEndpoint,
    )

    endpoint = ProvisionedEndpoint(
        endpoint_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        provider_code="sandbox_sim",
        provider_account_ref="acct_1",
        endpoint_token="T" * 43,
    )

    assert "T" * 43 not in repr(endpoint)
    assert "redacted" in repr(endpoint)

    credential = ProvisionedCredential(
        credential_id=uuid.uuid4(),
        endpoint_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        version=1,
        key_id="primary",
        signing_secret=b"\x33" * 32,
    )

    text = repr(credential)

    assert "redacted" in text
    assert (b"\x33" * 32).hex() not in text
    assert "\\x33" not in text


# --- E. Repository-wide invariants -------------------------------


def test_no_source_file_declares_a_security_definer_object():
    for path in python_sources():
        source = path.read_text(encoding="utf-8")

        assert "SECURITY DEFINER" not in source, path.name


def test_no_fallback_encryption_key_exists_in_source():
    """A default key would make encryption at rest cosmetic."""
    for path in python_sources():
        source = path.read_text(encoding="utf-8")

        for forbidden in (
            "DEFAULT_ENCRYPTION_KEY",
            "FALLBACK_KEY",
            "dev_key",
            "DEV_ENCRYPTION_KEY",
            "insecure_default",
        ):
            assert forbidden not in source, (path.name, forbidden)


def test_the_trusted_reference_writer_is_still_closed():
    """Nothing in this phase opened the Phase 7G boundary."""
    from app.payments.reference_assignment_policy import (
        SANDBOX_REFERENCE_PROVIDER,
        ReferenceIdentity,
    )
    from app.services.reference_assignment_boundary import (
        ReferenceAssignmentUnavailable,
        assign_sandbox_payment_reference,
    )

    organization_id = uuid.uuid4()

    with pytest.raises(ReferenceAssignmentUnavailable):
        assign_sandbox_payment_reference(
            None,
            organization_id=organization_id,
            attempt_id=uuid.uuid4(),
            target=ReferenceIdentity(
                organization_id=organization_id,
                provider_code=SANDBOX_REFERENCE_PROVIDER,
                provider_payment_id="sim_pay_" + "0" * 32,
            ),
        )


def test_the_boundary_still_takes_no_trust_bearing_parameter():
    from app.services.reference_assignment_boundary import (
        assign_sandbox_payment_reference,
    )

    parameters = set(
        inspect.signature(
            assign_sandbox_payment_reference
        ).parameters
    )

    assert parameters == {
        "db",
        "organization_id",
        "attempt_id",
        "target",
        "expected_previous",
    }


def test_authenticated_provider_evidence_is_not_wired_to_the_writer():
    """The chain must not have become an authorization source."""
    source = (
        APP_DIR
        / "services"
        / "provider_webhook_verification.py"
    ).read_text(encoding="utf-8")

    assert "reference_assignment" not in source
    assert "assign_sandbox_payment_reference" not in source

    boundary = (
        APP_DIR
        / "services"
        / "reference_assignment_boundary.py"
    ).read_text(encoding="utf-8")

    assert "provider_webhook" not in boundary
    assert "AuthenticatedProviderEvidence" not in boundary


def test_the_migration_chain_has_exactly_one_head():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    scripts = ScriptDirectory.from_config(Config("alembic.ini"))

    # Exactly one head is the invariant. The specific
    # revision is not: pinning it meant editing a dozen
    # unrelated files on every migration. See
    # tests/_migration_head.py.
    assert len(list(scripts.get_heads())) == 1


def test_the_dormant_quarantine_migration_now_needs_repointing():
    """Record a branch hazard this phase created.

    tests/fixtures/b6e2d40c9a51_dormant_quarantine_function.py is
    a deliberately unapplied migration whose down_revision is
    a7c4e91d2b30. The credential foundation now also descends from
    a7c4e91d2b30.

    Both are correct today, because the dormant file is not in
    alembic/versions and so is not part of the chain. But moving
    it into versions unchanged would create two heads branching
    from the same revision, and `alembic upgrade head` would fail.

    When that function is activated, its down_revision must be
    re-pointed to c3a8f17d6b24 (or to whatever the head is then).
    This test fails the moment the file is moved into the chain
    without that change, so the requirement cannot be forgotten.
    """

    fixture = (
        BACKEND
        / "tests"
        / "fixtures"
        / "b6e2d40c9a51_dormant_quarantine_function.py"
    )

    assert fixture.exists(), (
        "The dormant quarantine migration fixture moved; "
        "recheck the revision chain for a branch"
    )

    versions = BACKEND / "alembic" / "versions"

    assert not (versions / fixture.name).exists(), (
        "The dormant quarantine migration entered the chain. "
        "Re-point its down_revision to the current head first."
    )

    source = fixture.read_text(encoding="utf-8")

    assert 'down_revision = "a7c4e91d2b30"' in source


def test_no_module_maps_the_creator_code_to_the_verified_code():
    """The Phase 7G.4E.3C prohibition still holds."""
    patterns = (
        re.compile(r"sandbox['\"]\s*:\s*['\"]sandbox_sim"),
        re.compile(r"replace\(\s*['\"]sandbox['\"]"),
        re.compile(r"sandbox_sim['\"]\s*if\s"),
        re.compile(r"=\s*['\"]sandbox['\"]\s*\+"),
    )

    for path in python_sources():
        source = path.read_text(encoding="utf-8")

        for pattern in patterns:
            assert pattern.search(source) is None, (
                path.name,
                pattern.pattern,
            )
