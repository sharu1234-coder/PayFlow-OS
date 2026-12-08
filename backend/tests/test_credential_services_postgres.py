"""Real-PostgreSQL tests for the merchant credential services.

Explicit opt-in only, against the attested disposable lab.

The companion file test_credential_privileges_postgres.py proves
the grant matrix with raw SQL. This file proves the other half:
that the services the application actually calls work *within*
those grants, and that the provider provisioning services do
not, because the runtime role holds no privilege on the provider
credential table.

Every test owns a transaction that is rolled back.

No payment is processed and no provider is contacted.
"""

import base64
import os
import secrets
import uuid

from datetime import datetime, timezone

import pytest

from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.core.key_management import parse_keyring
from app.credentials.provider_credential_policy import (
    endpoint_token_digest,
    generate_endpoint_token,
)
from app.credentials.api_key_format import (
    parse_api_key,
    verify_api_key_digest,
)
from app.services import merchant_api_authentication as auth
from app.services import merchant_api_credentials as credentials
from app.services import provider_webhook_credentials as provider
from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_CREDENTIAL_SERVICE_TEST_DB"

SCHEMA = "payflow"

NOW = datetime(2026, 11, 23, 12, 0, 0, tzinfo=timezone.utc)

def _lab_key():
    """A real random key; the keyring refuses an all-zero one."""

    raw = base64.urlsafe_b64encode(secrets.token_bytes(32))

    return raw.decode("ascii").rstrip("=")


LAB_KEYRING = parse_keyring(f"lab1:{_lab_key()}", "lab1")


def _declared_database():
    try:
        return lab.declared_target()[2]
    except lab.LabUnavailable:
        return None


pytestmark = pytest.mark.skipif(
    not os.environ.get(SELECTOR_VAR)
    or os.environ.get(SELECTOR_VAR) != _declared_database(),
    reason="Explicit attested lab opt-in required",
)


# --- engines and sessions -----------------------------------


@pytest.fixture(scope="module")
def runtime_engine():
    engine = create_engine(
        lab.role_url(lab.RUNTIME_ROLE),
        poolclass=NullPool,
        connect_args={"connect_timeout": 10},
    )

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection,
                expected_role=lab.RUNTIME_ROLE,
            )

        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def migrator_engine():
    engine = create_engine(
        lab.role_url(lab.MIGRATOR_ROLE),
        poolclass=NullPool,
        connect_args={"connect_timeout": 10},
    )

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection,
                expected_role=lab.MIGRATOR_ROLE,
            )

        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def tenants(migrator_engine):
    """Two organizations and four users with distinct roles."""

    people = {
        "owner": uuid.uuid4(),
        "developer": uuid.uuid4(),
        "viewer": uuid.uuid4(),
        "stranger": uuid.uuid4(),
    }

    organization_a = uuid.uuid4()
    organization_b = uuid.uuid4()

    with migrator_engine.begin() as connection:
        for identifier, slug in (
            (organization_a, "svc-tenant-a"),
            (organization_b, "svc-tenant-b"),
        ):
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.organizations "
                    "(id, name, slug, status, created_at) VALUES "
                    "(:id, :name, :slug, 'active', :created_at)"
                ),
                {
                    "id": identifier,
                    "name": slug,
                    "slug": slug,
                    "created_at": NOW,
                },
            )

        for role, identifier in people.items():
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.users "
                    "(id, email, password_hash, is_active, "
                    "created_at) VALUES (:id, :email, :hash, "
                    "true, :created_at)"
                ),
                {
                    "id": identifier,
                    "email": f"svc-{identifier.hex[:10]}@a.invalid",
                    "hash": "not-a-real-hash",
                    "created_at": NOW,
                },
            )

            if role == "stranger":
                continue

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}."
                    "organization_memberships (id, "
                    "organization_id, user_id, role, status, "
                    "created_at) VALUES (:id, :org, :user, "
                    ":role, 'active', :created_at)"
                ),
                {
                    "id": uuid.uuid4(),
                    "org": organization_a,
                    "user": identifier,
                    "role": role,
                    "created_at": NOW,
                },
            )

        # The owner also runs organization B, so a cross-tenant
        # request is refused for the right reason.
        connection.execute(
            text(
                f"INSERT INTO {SCHEMA}.organization_memberships "
                "(id, organization_id, user_id, role, status, "
                "created_at) VALUES (:id, :org, :user, 'viewer', "
                "'active', :created_at)"
            ),
            {
                "id": uuid.uuid4(),
                "org": organization_b,
                "user": people["owner"],
                "created_at": NOW,
            },
        )

    try:
        yield {
            "a": organization_a,
            "b": organization_b,
            **people,
        }
    finally:
        with migrator_engine.begin() as connection:
            for statement, params in (
                (
                    "DELETE FROM {s}.merchant_api_credential_scopes "
                    "WHERE credential_id IN (SELECT id FROM "
                    "{s}.merchant_api_credentials WHERE "
                    "organization_id IN (:a, :b))",
                    {"a": organization_a, "b": organization_b},
                ),
                (
                    "DELETE FROM {s}.merchant_api_credentials "
                    "WHERE organization_id IN (:a, :b)",
                    {"a": organization_a, "b": organization_b},
                ),
                (
                    "DELETE FROM {s}.organization_memberships "
                    "WHERE organization_id IN (:a, :b)",
                    {"a": organization_a, "b": organization_b},
                ),
                (
                    "DELETE FROM {s}.users WHERE id = ANY(:ids)",
                    {"ids": list(people.values())},
                ),
                (
                    "DELETE FROM {s}.organizations "
                    "WHERE id IN (:a, :b)",
                    {"a": organization_a, "b": organization_b},
                ),
            ):
                connection.execute(
                    text(statement.format(s=SCHEMA)),
                    params,
                )


@pytest.fixture
def db(runtime_engine):
    """A session whose transaction is always rolled back."""

    connection = runtime_engine.connect()
    transaction = connection.begin()

    session = Session(bind=connection, expire_on_commit=False)

    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture(autouse=True)
def credentials_enabled(monkeypatch):
    """Enable the credential feature for these tests only."""

    for module in (credentials, auth):
        original = module.get_settings

        def enabled(_original=original):
            settings = _original()

            return type(
                "LabSettings",
                (),
                {
                    name: getattr(settings, name)
                    for name in dir(settings)
                    if not name.startswith("_")
                }
                | {"merchant_api_credentials_enabled": True},
            )()

        monkeypatch.setattr(module, "get_settings", enabled)


# --- issuance -----------------------------------------------


def test_a_credential_is_issued_and_stored(db, tenants):
    issued = credentials.issue_credential(
        db,
        actor_user_id=tenants["owner"],
        organization_id=tenants["a"],
        requested_scopes=["payments.read", "payments.create"],
        label="lab key",
    )

    assert issued.environment == "sandbox"
    assert issued.organization_id == tenants["a"]

    stored = db.execute(
        text(
            f"SELECT secret_sha256, status, environment, "
            f"organization_id FROM {SCHEMA}.merchant_api_credentials "
            "WHERE key_identifier = :locator"
        ),
        {"locator": issued.key_identifier},
    ).one()

    digest, status, environment, organization_id = stored

    assert status == "active"
    assert environment == "sandbox"
    assert organization_id == tenants["a"]

    # The plaintext never reached the database, but it does
    # verify against the digest that did.
    assert verify_api_key_digest(issued.secret, digest)
    assert issued.secret not in digest


def test_the_stored_row_holds_no_usable_key(db, tenants):
    issued = credentials.issue_credential(
        db,
        actor_user_id=tenants["owner"],
        organization_id=tenants["a"],
        requested_scopes=["payments.read"],
    )

    row = db.execute(
        text(
            f"SELECT * FROM {SCHEMA}.merchant_api_credentials "
            "WHERE key_identifier = :locator"
        ),
        {"locator": issued.key_identifier},
    ).mappings().one()

    for value in row.values():
        assert value != issued.secret


def test_the_issued_scopes_are_stored(db, tenants):
    issued = credentials.issue_credential(
        db,
        actor_user_id=tenants["owner"],
        organization_id=tenants["a"],
        requested_scopes=["payments.read", "reports.read"],
    )

    stored = {
        scope
        for scope, in db.execute(
            text(
                "SELECT scope FROM "
                f"{SCHEMA}.merchant_api_credential_scopes s "
                "JOIN "
                f"{SCHEMA}.merchant_api_credentials c "
                "ON c.id = s.credential_id "
                "WHERE c.key_identifier = :locator"
            ),
            {"locator": issued.key_identifier},
        ).fetchall()
    }

    assert stored == {"payments.read", "reports.read"}


def test_a_forbidden_scope_is_refused(db, tenants):
    with pytest.raises(credentials.CredentialRequestRejected):
        credentials.issue_credential(
            db,
            actor_user_id=tenants["owner"],
            organization_id=tenants["a"],
            requested_scopes=["credentials.manage"],
        )


def test_listing_never_returns_a_digest(db, tenants):
    credentials.issue_credential(
        db,
        actor_user_id=tenants["owner"],
        organization_id=tenants["a"],
        requested_scopes=["payments.read"],
    )

    listed = credentials.list_credentials(
        db,
        actor_user_id=tenants["owner"],
        organization_id=tenants["a"],
    )

    assert len(listed) == 1

    for summary in listed:
        fields = {
            name
            for name in dir(summary)
            if not name.startswith("_")
        }

        assert "secret" not in fields
        assert "secret_sha256" not in fields


# --- authorization on every management operation ------------


def test_a_developer_may_issue(db, tenants):
    issued = credentials.issue_credential(
        db,
        actor_user_id=tenants["developer"],
        organization_id=tenants["a"],
        requested_scopes=["payments.read"],
    )

    assert issued.organization_id == tenants["a"]


def test_a_viewer_may_not_issue(db, tenants):
    with pytest.raises(credentials.CredentialAccessDenied):
        credentials.issue_credential(
            db,
            actor_user_id=tenants["viewer"],
            organization_id=tenants["a"],
            requested_scopes=["payments.read"],
        )


def test_a_non_member_may_not_issue(db, tenants):
    with pytest.raises(credentials.CredentialAccessDenied):
        credentials.issue_credential(
            db,
            actor_user_id=tenants["stranger"],
            organization_id=tenants["a"],
            requested_scopes=["payments.read"],
        )


def test_a_member_of_another_tenant_may_not_issue(db, tenants):
    # The owner of A is only a viewer in B.
    with pytest.raises(credentials.CredentialAccessDenied):
        credentials.issue_credential(
            db,
            actor_user_id=tenants["owner"],
            organization_id=tenants["b"],
            requested_scopes=["payments.read"],
        )


def test_an_unknown_organization_is_indistinguishable(db, tenants):
    with pytest.raises(credentials.CredentialAccessDenied):
        credentials.issue_credential(
            db,
            actor_user_id=tenants["owner"],
            organization_id=uuid.uuid4(),
            requested_scopes=["payments.read"],
        )


def test_listing_is_authorized(db, tenants):
    with pytest.raises(credentials.CredentialAccessDenied):
        credentials.list_credentials(
            db,
            actor_user_id=tenants["stranger"],
            organization_id=tenants["a"],
        )


# --- authentication -----------------------------------------


def issue(db, tenants, scopes=("payments.read",)):
    return credentials.issue_credential(
        db,
        actor_user_id=tenants["owner"],
        organization_id=tenants["a"],
        requested_scopes=list(scopes),
    )


def test_an_issued_key_authenticates(db, tenants):
    issued = issue(db, tenants)

    principal = auth.authenticate_merchant_api_key(
        db,
        presented_key=issued.secret,
        required_scope="payments.read",
    )

    assert principal.organization_id == tenants["a"]
    assert principal.environment == "sandbox"
    assert "payments.read" in principal.granted_scopes


def test_a_key_without_the_scope_is_refused(db, tenants):
    issued = issue(db, tenants, scopes=("payments.read",))

    with pytest.raises(auth.ApiAuthenticationError):
        auth.authenticate_merchant_api_key(
            db,
            presented_key=issued.secret,
            required_scope="payments.create",
        )


def test_an_unknown_key_is_refused(db, tenants):
    from app.credentials.api_key_format import generate_api_key

    stranger = generate_api_key("sandbox")

    with pytest.raises(auth.ApiAuthenticationError):
        auth.authenticate_merchant_api_key(
            db,
            presented_key=stranger.secret,
            required_scope="payments.read",
        )


def test_a_tampered_key_is_refused(db, tenants):
    issued = issue(db, tenants)

    tampered = issued.secret[:-1] + (
        "A" if issued.secret[-1] != "A" else "B"
    )

    with pytest.raises(auth.ApiAuthenticationError):
        auth.authenticate_merchant_api_key(
            db,
            presented_key=tampered,
            required_scope="payments.read",
        )


def test_a_secret_on_another_locator_is_refused(db, tenants):
    first = issue(db, tenants)
    second = issue(db, tenants)

    parsed_first = parse_api_key(first.secret)
    parsed_second = parse_api_key(second.secret)

    assert parsed_first.key_identifier != parsed_second.key_identifier

    # Graft the first key's random tail onto the second locator.
    grafted = (
        parsed_second.key_identifier + "_" + first.secret.rsplit("_", 1)[1]
    )

    with pytest.raises(auth.ApiAuthenticationError):
        auth.authenticate_merchant_api_key(
            db,
            presented_key=grafted,
            required_scope="payments.read",
        )


def test_every_authentication_failure_reads_the_same(db, tenants):
    issued = issue(db, tenants)

    from app.credentials.api_key_format import generate_api_key

    messages = set()
    reasons = set()

    # The tampered key must actually differ: flipping to a fixed
    # character would leave the key unchanged whenever it already
    # ends in that character, and it would then authenticate.
    tampered = issued.secret[:-1] + (
        "A" if issued.secret[-1] != "A" else "B"
    )

    for presented, scope in (
        (generate_api_key("sandbox").secret, "payments.read"),
        (issued.secret, "payments.create"),
        (tampered, "payments.read"),
    ):
        with pytest.raises(auth.ApiAuthenticationError) as caught:
            auth.authenticate_merchant_api_key(
                db,
                presented_key=presented,
                required_scope=scope,
            )

        messages.add(str(caught.value))
        reasons.add(caught.value.reason)

    # Three different causes, one indistinguishable message, and
    # three distinct server-side reasons that never leak into it.
    assert len(messages) == 1
    assert len(reasons) == 3

    message = messages.pop()

    for reason in reasons:
        assert reason not in message


def test_authentication_records_usage(db, tenants):
    issued = issue(db, tenants)

    auth.authenticate_merchant_api_key(
        db,
        presented_key=issued.secret,
        required_scope="payments.read",
    )

    last_used, usage = db.execute(
        text(
            "SELECT last_used_at, usage_count FROM "
            f"{SCHEMA}.merchant_api_credentials "
            "WHERE key_identifier = :locator"
        ),
        {"locator": issued.key_identifier},
    ).one()

    # This is the column-level UPDATE grant working through the
    # real service rather than through hand-written SQL.
    assert last_used is not None
    assert usage == 1


# --- revocation and rotation --------------------------------


def test_a_revoked_key_stops_authenticating(db, tenants):
    issued = issue(db, tenants)

    credentials.revoke_credential(
        db,
        actor_user_id=tenants["owner"],
        organization_id=tenants["a"],
        credential_id=issued.id,
    )

    with pytest.raises(auth.ApiAuthenticationError):
        auth.authenticate_merchant_api_key(
            db,
            presented_key=issued.secret,
            required_scope="payments.read",
        )


def test_revocation_is_authorized(db, tenants):
    issued = issue(db, tenants)

    with pytest.raises(credentials.CredentialAccessDenied):
        credentials.revoke_credential(
            db,
            actor_user_id=tenants["viewer"],
            organization_id=tenants["a"],
            credential_id=issued.id,
        )


def test_revoking_an_unknown_credential_is_refused(db, tenants):
    with pytest.raises(credentials.CredentialNotFound):
        credentials.revoke_credential(
            db,
            actor_user_id=tenants["owner"],
            organization_id=tenants["a"],
            credential_id=uuid.uuid4(),
        )


def test_rotation_issues_a_successor_and_records_lineage(
    db,
    tenants,
):
    original = issue(db, tenants, scopes=("payments.read",))

    replacement = credentials.rotate_credential(
        db,
        actor_user_id=tenants["owner"],
        organization_id=tenants["a"],
        credential_id=original.id,
    )

    assert replacement.id != original.id
    assert replacement.secret != original.secret

    lineage, = db.execute(
        text(
            "SELECT rotates_credential_id FROM "
            f"{SCHEMA}.merchant_api_credentials WHERE id = :id"
        ),
        {"id": replacement.id},
    ).one()

    assert lineage == original.id


def test_both_keys_work_across_a_rotation(db, tenants):
    original = issue(db, tenants, scopes=("payments.read",))

    replacement = credentials.rotate_credential(
        db,
        actor_user_id=tenants["owner"],
        organization_id=tenants["a"],
        credential_id=original.id,
    )

    # The predecessor stays usable, because revoking it at the
    # moment of rotation would break a running integration.
    for presented in (original.secret, replacement.secret):
        principal = auth.authenticate_merchant_api_key(
            db,
            presented_key=presented,
            required_scope="payments.read",
        )

        assert principal.organization_id == tenants["a"]


def test_the_rotated_scopes_carry_over(db, tenants):
    original = issue(
        db,
        tenants,
        scopes=("payments.read", "reports.read"),
    )

    replacement = credentials.rotate_credential(
        db,
        actor_user_id=tenants["owner"],
        organization_id=tenants["a"],
        credential_id=original.id,
    )

    stored = {
        scope
        for scope, in db.execute(
            text(
                "SELECT scope FROM "
                f"{SCHEMA}.merchant_api_credential_scopes "
                "WHERE credential_id = :id"
            ),
            {"id": replacement.id},
        ).fetchall()
    }

    assert stored == {"payments.read", "reports.read"}


# --- the provider boundary stays shut -----------------------


@pytest.fixture
def seeded_endpoint(migrator_engine, tenants):
    """A real, committed provider endpoint.

    The runtime role can SELECT the endpoint table, so without a
    real row the provider calls below would stop at "endpoint not
    found" and prove nothing about the credential table.
    """

    token = generate_endpoint_token()
    endpoint_id = uuid.uuid4()

    with migrator_engine.begin() as connection:
        connection.execute(
            text(
                f"INSERT INTO {SCHEMA}.provider_webhook_endpoints "
                "(id, organization_id, provider_code, "
                "provider_account_ref, endpoint_token_sha256, "
                "status, created_at) VALUES (:id, :org, "
                "'sandbox_sim', :ref, :digest, 'active', :created)"
            ),
            {
                "id": endpoint_id,
                "org": tenants["a"],
                "ref": f"acct-{endpoint_id.hex[:10]}",
                "digest": endpoint_token_digest(token),
                "created": NOW,
            },
        )

    try:
        yield {"id": endpoint_id, "token": token}
    finally:
        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    "DELETE FROM "
                    f"{SCHEMA}.provider_webhook_endpoints "
                    "WHERE id = :id"
                ),
                {"id": endpoint_id},
            )


def test_the_runtime_role_cannot_provision_an_endpoint(
    db,
    tenants,
):
    with pytest.raises(ProgrammingError) as caught:
        provider.provision_endpoint(
            db,
            organization_id=tenants["a"],
            provider_code="sandbox_sim",
            provider_account_ref="acct-lab-1",
        )

    assert "permission denied" in str(caught.value).lower()


def test_the_runtime_role_cannot_provision_a_credential(
    db,
    tenants,
    seeded_endpoint,
):
    """The decisive reachability check.

    The endpoint exists and the keyring is real, so the call is
    correct in every respect. It still cannot write a provider
    signing secret, because the application's own database
    account holds no privilege on that table. The provider
    verification chain therefore cannot be completed from the
    running application.
    """

    with pytest.raises(ProgrammingError) as caught:
        provider.provision_credential_version(
            db,
            organization_id=tenants["a"],
            endpoint_id=seeded_endpoint["id"],
            keyring=LAB_KEYRING,
            provisioned_by="lab_fixture",
        )

    assert "permission denied" in str(caught.value).lower()


def test_the_runtime_role_cannot_resolve_an_endpoint_secret(
    db,
    seeded_endpoint,
):
    """The application can locate an endpoint but read no secret."""

    with pytest.raises(ProgrammingError) as caught:
        provider.resolve_endpoint_by_token(
            db,
            endpoint_token=seeded_endpoint["token"],
        )

    assert "permission denied" in str(caught.value).lower()


# --- the feature gate ---------------------------------------


def test_issuance_is_refused_when_the_feature_is_disabled(
    db,
    tenants,
    monkeypatch,
):
    monkeypatch.setattr(
        credentials,
        "get_settings",
        lambda: type(
            "Disabled",
            (),
            {"merchant_api_credentials_enabled": False},
        )(),
    )

    with pytest.raises(credentials.CredentialsDisabled):
        credentials.issue_credential(
            db,
            actor_user_id=tenants["owner"],
            organization_id=tenants["a"],
            requested_scopes=["payments.read"],
        )
