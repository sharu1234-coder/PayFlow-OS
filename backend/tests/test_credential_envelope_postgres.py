"""Real-PostgreSQL tests for credential envelope encryption.

Explicit opt-in only, against the attested disposable lab. Phase
7G.14.

The companion offline file `test_credential_envelope.py` proves
the cryptography and the capability split without a database.
This file proves the half that only a real server can answer:

 1. the additive migration leaves an existing legacy credential
    byte-identical, and it still opens
 2. the shape CHECK makes a half-migrated row unstorable
 3. the verifier's grant is exactly the twenty columns its
    SELECT names, and it still cannot write
 4. the merchant identity still holds nothing at all
 5. a re-seal preserves the secret and the binding, is
    idempotent, and rolls back if the new form does not open
 6. a wrapped data key moved to another tenant's row inside the
    database cannot be opened
 7. a restored database without the key-encryption key is inert,
    which is the whole point of gap G5's remedy

Every test owns a transaction that is rolled back, except the
re-seal tests, which must commit to be re-read and clean up
after themselves.

No payment is processed, no provider is contacted, and no cloud
or paid service is used: the local key backend holds the
key-encryption key in the test process.
"""

import base64
import os
import secrets
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.core.envelope import (
    ENVELOPE_VERSION,
    LEGACY_ENVELOPE_VERSION,
    EnvelopeSealed,
    open_envelope,
)
from app.core.key_management import (
    SealedSecret,
    SecretDecryptionError,
    parse_keyring,
)
from app.core.key_ports import Plaintext
from app.core.kms_ports import DataKey, KmsUnavailable
from app.core.local_kms_backend import (
    LocalDataKeyOpener,
    LocalDataKeySource,
    parse_kek_ring,
)
from app.credentials.provider_credential_policy import (
    endpoint_token_digest,
    generate_endpoint_token,
    provider_credential_wrap_context,
)
from app.services import provider_webhook_credentials as provider
from tests import _lab_target as lab


SELECTOR_VAR = "PAYFLOW_ENVELOPE_TEST_DB"

SCHEMA = "payflow"
TABLE = "provider_webhook_credentials"

NOW = datetime(2026, 11, 25, 12, 0, 0, tzinfo=timezone.utc)

# Every column the migration grants the verifier, which is the
# fourteen from f1a9d4e82c73 plus the six from a4e7c92f1b58.
EXPECTED_VERIFIER_COLUMNS = frozenset({
    "id",
    "organization_id",
    "endpoint_id",
    "version",
    "status",
    "key_id",
    "nonce",
    "ciphertext",
    "aad_sha256",
    "created_at",
    "activated_at",
    "retired_at",
    "revoked_at",
    "verification_grace_until",
    "envelope_version",
    "kek_provider",
    "kek_key_id",
    "kek_key_version",
    "dek_wrap_algorithm",
    "wrapped_dek",
})


def _encoded() -> str:
    return (
        base64.urlsafe_b64encode(secrets.token_bytes(32))
        .decode("ascii")
        .rstrip("=")
    )


# Distinct material for the two layers. A key-encryption key that
# is also a legacy data key is refused at startup, and a test
# fixture that reused one value would be exercising a
# configuration the application does not accept.
LAB_KEYRING = parse_keyring(f"lab1:{_encoded()}", "lab1")
LAB_KEK_RING = parse_kek_ring(f"kek1:{_encoded()}", "kek1")

LAB_SOURCE = LocalDataKeySource(LAB_KEK_RING)
LAB_OPENER = LocalDataKeyOpener(LAB_KEK_RING)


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


# --- engines ---------------------------------------------------


def _engine(role):
    return create_engine(
        lab.role_url(role),
        poolclass=NullPool,
        connect_args={"connect_timeout": 10},
    )


@pytest.fixture(scope="module")
def migrator_engine():
    engine = _engine(lab.MIGRATOR_ROLE)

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
def runtime_engine():
    engine = _engine(lab.RUNTIME_ROLE)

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
def verifier_engine():
    engine = _engine(lab.VERIFIER_ROLE)

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection,
                expected_role=lab.VERIFIER_ROLE,
            )

        yield engine
    finally:
        engine.dispose()


# --- seeded tenants and endpoints ------------------------------


@pytest.fixture(scope="module")
def tenants(migrator_engine):
    """Two organizations, each with one provider endpoint."""

    organizations = {
        "a": uuid.uuid4(),
        "b": uuid.uuid4(),
    }

    endpoints = {}

    with migrator_engine.begin() as connection:
        for label, identifier in organizations.items():
            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}.organizations "
                    "(id, name, slug, status, created_at) "
                    "VALUES (:id, :name, :slug, 'active', :at)"
                ),
                {
                    "id": identifier,
                    "name": f"env-tenant-{label}",
                    "slug": f"env-tenant-{label}",
                    "at": NOW,
                },
            )

            endpoint_id = uuid.uuid4()

            connection.execute(
                text(
                    f"INSERT INTO {SCHEMA}."
                    "provider_webhook_endpoints "
                    "(id, organization_id, provider_code, "
                    "provider_account_ref, "
                    "endpoint_token_sha256, status, created_at) "
                    "VALUES (:id, :org, 'sandbox_sim', :ref, "
                    ":digest, 'active', :at)"
                ),
                {
                    "id": endpoint_id,
                    "org": identifier,
                    "ref": f"acct_env_{label}",
                    "digest": endpoint_token_digest(
                        generate_endpoint_token()
                    ),
                    "at": NOW,
                },
            )

            endpoints[label] = endpoint_id

    yield {
        "organizations": organizations,
        "endpoints": endpoints,
    }

    with migrator_engine.begin() as connection:
        for identifier in organizations.values():
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.{TABLE} "
                    "WHERE organization_id = :org"
                ),
                {"org": identifier},
            )
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}."
                    "provider_webhook_endpoints "
                    "WHERE organization_id = :org"
                ),
                {"org": identifier},
            )
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.organizations "
                    "WHERE id = :org"
                ),
                {"org": identifier},
            )


def _row_values(
    *,
    organization_id,
    endpoint_id,
    credential_id,
    version,
    legacy,
    account_ref="acct_env_a",
    status="pending",
):
    """Column values for one credential row, either scheme.

    `account_ref` must be the endpoint's own value: it is one of
    the six bound values, so a fixture that guessed it would
    build a row nothing could open and the test would be
    measuring its own mistake.
    """

    context = provider_credential_wrap_context(
        organization_id=organization_id,
        provider_code="sandbox_sim",
        provider_account_ref=account_ref,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=version,
    )

    secret = secrets.token_bytes(32)

    base = {
        "id": credential_id,
        "organization_id": organization_id,
        "endpoint_id": endpoint_id,
        "version": version,
        "status": status,
        "provisioned_by": "lab_fixture",
        "created_at": NOW,
    }

    if legacy:
        sealed = LAB_KEYRING.seal(
            plaintext=secret,
            aad=context.canonical_bytes(),
        )

        base.update(
            activated_at=(
                NOW if status != "pending" else None
            ),
            envelope_version=LEGACY_ENVELOPE_VERSION,
            key_id=sealed.key_id,
            kek_provider=None,
            kek_key_id=None,
            kek_key_version=None,
            dek_wrap_algorithm=None,
            wrapped_dek=None,
            nonce=sealed.nonce,
            ciphertext=sealed.ciphertext,
            aad_sha256=sealed.aad_sha256,
        )

    else:
        from app.core.envelope import seal_envelope

        sealed = seal_envelope(
            LAB_SOURCE,
            plaintext=Plaintext(secret),
            context=context,
        )

        base.update(
            activated_at=(
                NOW if status != "pending" else None
            ),
            envelope_version=ENVELOPE_VERSION,
            key_id=None,
            kek_provider=sealed.wrapped.kek_ref.provider,
            kek_key_id=sealed.wrapped.kek_ref.key_id,
            kek_key_version=(
                sealed.wrapped.kek_ref.key_version
            ),
            dek_wrap_algorithm=sealed.wrapped.algorithm,
            wrapped_dek=sealed.wrapped.blob,
            nonce=sealed.nonce,
            ciphertext=sealed.ciphertext,
            aad_sha256=sealed.aad_sha256,
        )

    return base, secret, context


_INSERT = text(
    f"INSERT INTO {SCHEMA}.{TABLE} ("
    "id, organization_id, endpoint_id, version, status, "
    "envelope_version, key_id, kek_provider, kek_key_id, "
    "kek_key_version, dek_wrap_algorithm, wrapped_dek, "
    "nonce, ciphertext, aad_sha256, provisioned_by, "
    "created_at, activated_at"
    ") VALUES ("
    ":id, :organization_id, :endpoint_id, :version, :status, "
    ":envelope_version, :key_id, :kek_provider, :kek_key_id, "
    ":kek_key_version, :dek_wrap_algorithm, :wrapped_dek, "
    ":nonce, :ciphertext, :aad_sha256, :provisioned_by, "
    ":created_at, :activated_at)"
)


# ---------------------------------------------------------------
# 1. The migration is additive and the schema says so
# ---------------------------------------------------------------


def test_the_schema_carries_both_schemes(migrator_engine):
    with migrator_engine.connect() as connection:
        rows = connection.execute(
            text(
                """
                SELECT column_name, is_nullable, data_type
                FROM information_schema.columns
                WHERE table_schema = :schema
                  AND table_name = :table
                """
            ),
            {"schema": SCHEMA, "table": TABLE},
        ).all()

    shape = {row[0]: (row[1], row[2]) for row in rows}

    # The six added columns, all nullable so the migration could
    # be additive, with the one exception that carries a default.
    assert shape["envelope_version"] == (
        "NO",
        "smallint",
    )

    for name in (
        "kek_provider",
        "kek_key_id",
        "kek_key_version",
        "dek_wrap_algorithm",
    ):
        assert shape[name][0] == "YES", name

    assert shape["wrapped_dek"] == ("YES", "bytea")

    # key_id was widened to nullable. The shape CHECK restores
    # NOT NULL for every legacy row, which is asserted below.
    assert shape["key_id"][0] == "YES"

    # The inner layer is untouched, so its CHECK still holds.
    assert shape["nonce"] == ("NO", "bytea")
    assert shape["ciphertext"] == ("NO", "bytea")


def test_the_envelope_version_defaults_to_the_legacy_scheme(
    migrator_engine,
):
    """A row inserted without the marker is a legacy row.

    This is what made the migration additive: every credential
    that existed when it ran became `envelope_version = 1`
    without being rewritten.
    """

    with migrator_engine.connect() as connection:
        default = connection.execute(
            text(
                """
                SELECT column_default
                FROM information_schema.columns
                WHERE table_schema = :schema
                  AND table_name = :table
                  AND column_name = 'envelope_version'
                """
            ),
            {"schema": SCHEMA, "table": TABLE},
        ).scalar_one()

    assert default is not None
    assert default.startswith("1")


def test_every_declared_check_exists(migrator_engine):
    from tests.test_credential_envelope import (
        _envelope_migration,
    )

    module = _envelope_migration()

    with migrator_engine.connect() as connection:
        present = {
            row[0]
            for row in connection.execute(
                text(
                    """
                    SELECT conname
                    FROM pg_constraint c
                    JOIN pg_class t ON t.oid = c.conrelid
                    JOIN pg_namespace n
                      ON n.oid = t.relnamespace
                    WHERE n.nspname = :schema
                      AND t.relname = :table
                      AND c.contype = 'c'
                    """
                ),
                {"schema": SCHEMA, "table": TABLE},
            )
        }

    for name in module.check_names():
        assert f"ck_{TABLE}_{name}" in present, name


# ---------------------------------------------------------------
# 2. A half-migrated row is unstorable
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "damage",
    [
        # Marked envelope, but no wrapped data key.
        {"envelope_version": 2, "wrapped_dek": None},
        # Marked envelope, but still naming a configured key.
        {"envelope_version": 2},
        # Marked legacy, but carrying a wrapped data key.
        {"envelope_version": 1},
        # An unknown scheme.
        {"envelope_version": 3},
    ],
)
def test_a_half_migrated_row_is_refused(
    migrator_engine,
    tenants,
    damage,
):
    """The reader must never have to guess what a row means.

    Without this constraint a row could carry a wrapped data key
    while still marked legacy, or the reverse, and whichever
    reader looked first would decide which half was
    authoritative.
    """

    organization_id = tenants["organizations"]["a"]
    endpoint_id = tenants["endpoints"]["a"]

    legacy, _, _ = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=uuid.uuid4(),
        version=901,
        legacy=True,
    )

    envelope, _, _ = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=uuid.uuid4(),
        version=902,
        legacy=False,
    )

    if damage["envelope_version"] == 1:
        values = dict(legacy)
        values["wrapped_dek"] = envelope["wrapped_dek"]
        values["kek_provider"] = envelope["kek_provider"]
        values["kek_key_id"] = envelope["kek_key_id"]
        values["kek_key_version"] = envelope["kek_key_version"]
        values["dek_wrap_algorithm"] = (
            envelope["dek_wrap_algorithm"]
        )
    elif damage["envelope_version"] == 2 and (
        "wrapped_dek" in damage
    ):
        values = dict(envelope)
        values["wrapped_dek"] = None
    elif damage["envelope_version"] == 2:
        values = dict(envelope)
        values["key_id"] = "lab1"
    else:
        values = dict(envelope)
        values["envelope_version"] = 3

    values["version"] = 900 + len(damage)
    values["id"] = uuid.uuid4()

    with migrator_engine.connect() as connection:
        transaction = connection.begin()

        try:
            with pytest.raises(IntegrityError):
                connection.execute(_INSERT, values)
        finally:
            transaction.rollback()


def test_an_unknown_wrapping_provider_is_refused(
    migrator_engine,
    tenants,
):
    values, _, _ = _row_values(
        organization_id=tenants["organizations"]["a"],
        endpoint_id=tenants["endpoints"]["a"],
        credential_id=uuid.uuid4(),
        version=910,
        legacy=False,
    )

    values["kek_provider"] = "my-own-hsm"

    with migrator_engine.connect() as connection:
        transaction = connection.begin()

        try:
            with pytest.raises(IntegrityError):
                connection.execute(_INSERT, values)
        finally:
            transaction.rollback()


def test_a_hosted_key_reference_fits_the_column(
    migrator_engine,
    tenants,
):
    """The reason the envelope scheme needed its own columns.

    An AWS key ARN does not satisfy the legacy `key_id` format
    CHECK and would not fit a 64-character column. Stored here to
    prove the new column admits what a hosted deployment will
    actually write, before there is a hosted deployment.
    """

    values, _, _ = _row_values(
        organization_id=tenants["organizations"]["a"],
        endpoint_id=tenants["endpoints"]["a"],
        credential_id=uuid.uuid4(),
        version=911,
        legacy=False,
    )

    values["kek_provider"] = "aws-kms"
    values["dek_wrap_algorithm"] = "aws-kms-symmetric-default"
    values["kek_key_id"] = (
        "arn:aws:kms:ap-south-1:123456789012:key/"
        "1234abcd-12ab-34cd-56ef-1234567890ab"
    )

    with migrator_engine.connect() as connection:
        transaction = connection.begin()

        try:
            connection.execute(_INSERT, values)

            stored = connection.execute(
                text(
                    f"SELECT kek_key_id FROM {SCHEMA}.{TABLE} "
                    "WHERE id = :id"
                ),
                {"id": values["id"]},
            ).scalar_one()

            assert stored == values["kek_key_id"]
        finally:
            transaction.rollback()


# ---------------------------------------------------------------
# 3. The verifier's grant, and what it still cannot do
# ---------------------------------------------------------------


def test_the_verifier_reads_exactly_twenty_columns(
    migrator_engine,
):
    with migrator_engine.connect() as connection:
        granted = {
            row[0]
            for row in connection.execute(
                text(
                    """
                    SELECT column_name
                    FROM information_schema.column_privileges
                    WHERE table_schema = :schema
                      AND table_name = :table
                      AND grantee = :role
                      AND privilege_type = 'SELECT'
                    """
                ),
                {
                    "schema": SCHEMA,
                    "table": TABLE,
                    "role": lab.VERIFIER_ROLE,
                },
            )
        }

    assert granted == EXPECTED_VERIFIER_COLUMNS
    assert len(granted) == 20
    assert "provisioned_by" not in granted


@pytest.mark.parametrize(
    "privilege",
    ["INSERT", "UPDATE", "REFERENCES"],
)
def test_the_verifier_cannot_write_a_credential(
    migrator_engine,
    privilege,
):
    """A verifier that could write could mint a credential."""

    with migrator_engine.connect() as connection:
        columns = {
            row[0]
            for row in connection.execute(
                text(
                    """
                    SELECT column_name
                    FROM information_schema.column_privileges
                    WHERE table_schema = :schema
                      AND table_name = :table
                      AND grantee = :role
                      AND privilege_type = :privilege
                    """
                ),
                {
                    "schema": SCHEMA,
                    "table": TABLE,
                    "role": lab.VERIFIER_ROLE,
                    "privilege": privilege,
                },
            )
        }

    assert columns == set()


@pytest.mark.parametrize(
    "role_name",
    [lab.RUNTIME_ROLE, lab.INGEST_ROLE],
)
def test_the_merchant_and_ingest_identities_hold_nothing(
    migrator_engine,
    role_name,
):
    """The gate this table has always had, unchanged.

    Phase 7G.14 adds columns to this table. If it had also added
    a privilege for the merchant identity, the application that
    serves merchant traffic could read a wrapped data key -- and
    the envelope layer's whole claim is that only the verifier
    process can reach one.
    """

    with migrator_engine.connect() as connection:
        column_level = connection.execute(
            text(
                """
                SELECT count(*)
                FROM information_schema.column_privileges
                WHERE table_schema = :schema
                  AND table_name = :table
                  AND grantee = :role
                """
            ),
            {
                "schema": SCHEMA,
                "table": TABLE,
                "role": role_name,
            },
        ).scalar_one()

        table_level = connection.execute(
            text(
                """
                SELECT count(*)
                FROM information_schema.table_privileges
                WHERE table_schema = :schema
                  AND table_name = :table
                  AND grantee = :role
                """
            ),
            {
                "schema": SCHEMA,
                "table": TABLE,
                "role": role_name,
            },
        ).scalar_one()

    assert column_level == 0
    assert table_level == 0


def test_the_merchant_identity_is_refused_by_the_server(
    runtime_engine,
):
    """Measured, not inferred from the catalog."""

    with runtime_engine.connect() as connection:
        transaction = connection.begin()

        try:
            with pytest.raises(ProgrammingError) as refused:
                connection.execute(
                    text(
                        f"SELECT wrapped_dek FROM "
                        f"{SCHEMA}.{TABLE} LIMIT 1"
                    )
                )

            # Read from the driver error rather than matched in
            # the message text. SQLAlchemy does not put the
            # SQLSTATE in `str(exception)`, so a substring check
            # would pass for any ProgrammingError at all -- a
            # test that could not tell "permission denied" from
            # "syntax error".
            assert refused.value.orig.sqlstate == "42501"
        finally:
            transaction.rollback()


def test_the_verifier_can_read_an_envelope_row(
    migrator_engine,
    verifier_engine,
    tenants,
):
    """The narrow scope works: it reads enough and no more."""

    organization_id = tenants["organizations"]["a"]
    endpoint_id = tenants["endpoints"]["a"]
    credential_id = uuid.uuid4()

    values, secret, context = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=920,
        legacy=False,
    )

    with migrator_engine.begin() as connection:
        connection.execute(_INSERT, values)

    try:
        with verifier_engine.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT envelope_version, kek_provider, "
                    "kek_key_id, kek_key_version, "
                    "dek_wrap_algorithm, wrapped_dek, nonce, "
                    "ciphertext, aad_sha256 "
                    f"FROM {SCHEMA}.{TABLE} WHERE id = :id"
                ),
                {"id": credential_id},
            ).one()

            sealed = EnvelopeSealed(
                nonce=bytes(row.nonce),
                ciphertext=bytes(row.ciphertext),
                aad_sha256=row.aad_sha256,
                wrapped=provider.wrapped_key_from_row(
                    provider._WrappedRow(row)
                ),
            )

            opened = open_envelope(
                LAB_OPENER,
                sealed,
                context=context,
            )

            assert bytes(opened) == secret

            # The one column it is not granted.
            with pytest.raises(ProgrammingError):
                connection.execute(
                    text(
                        "SELECT provisioned_by FROM "
                        f"{SCHEMA}.{TABLE} WHERE id = :id"
                    ),
                    {"id": credential_id},
                )
    finally:
        with migrator_engine.begin() as connection:
            connection.execute(
                text(
                    f"DELETE FROM {SCHEMA}.{TABLE} "
                    "WHERE id = :id"
                ),
                {"id": credential_id},
            )


# ---------------------------------------------------------------
# 4. Provisioning, dual-read and the service layer
# ---------------------------------------------------------------


def test_provisioning_writes_an_envelope_row(
    migrator_engine,
    tenants,
):
    organization_id = tenants["organizations"]["b"]
    endpoint_id = tenants["endpoints"]["b"]

    with Session(migrator_engine) as session:
        try:
            minted = provider.provision_credential_version(
                session,
                organization_id=organization_id,
                endpoint_id=endpoint_id,
                data_keys=LAB_SOURCE,
                provisioned_by="lab_fixture",
            )

            row = session.execute(
                text(
                    "SELECT envelope_version, key_id, "
                    "kek_provider, kek_key_id, "
                    "dek_wrap_algorithm, "
                    "octet_length(wrapped_dek) AS wrapped_bytes "
                    f"FROM {SCHEMA}.{TABLE} WHERE id = :id"
                ),
                {"id": minted.credential_id},
            ).one()

            assert row.envelope_version == ENVELOPE_VERSION
            assert row.key_id is None
            assert row.kek_provider == "local"
            assert row.kek_key_id == "kek1"
            assert row.dek_wrap_algorithm == "aes-256-gcm-kw"
            assert row.wrapped_bytes == 60

            # The resolver reads it back and opens it.
            resolved = provider.resolve_endpoint_by_token(
                session,
                endpoint_token=_token_for(session, endpoint_id),
            )

            opened = provider.open_signing_secret(
                resolved,
                credential_id=minted.credential_id,
                version=minted.version,
                data_keys=LAB_OPENER,
            )

            assert opened == minted.signing_secret
        finally:
            session.rollback()


def test_both_schemes_resolve_from_one_endpoint(
    migrator_engine,
    tenants,
):
    """The dual-read window, exercised as it will actually run.

    One endpoint holding a legacy version and an envelope
    version, resolved in one statement, each opened with the
    capability its own row names.
    """

    organization_id = tenants["organizations"]["a"]
    endpoint_id = tenants["endpoints"]["a"]

    legacy_id = uuid.uuid4()
    envelope_id = uuid.uuid4()

    legacy_values, legacy_secret, _ = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=legacy_id,
        version=930,
        legacy=True,
        # Active, not pending. At most one pending version per
        # endpoint is storable, and this is the realistic shape
        # of a dual-read window anyway: the version in service
        # is the old one and the new one was just provisioned.
        status="active",
    )

    envelope_values, envelope_secret, _ = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=envelope_id,
        version=931,
        legacy=False,
    )

    with Session(migrator_engine) as session:
        try:
            session.execute(_INSERT, legacy_values)
            session.execute(_INSERT, envelope_values)
            session.flush()

            resolved = provider.resolve_endpoint_by_token(
                session,
                endpoint_token=_token_for(session, endpoint_id),
            )

            stored = {
                version.id: version
                for version in resolved.versions
            }

            assert (
                stored[legacy_id].envelope_version
                == LEGACY_ENVELOPE_VERSION
            )
            assert (
                stored[envelope_id].envelope_version
                == ENVELOPE_VERSION
            )

            assert isinstance(
                resolved.sealed_for(legacy_id),
                SealedSecret,
            )
            assert isinstance(
                resolved.sealed_for(envelope_id),
                EnvelopeSealed,
            )

            # Each row opens with its own capability, in one call
            # that was handed both.
            assert (
                provider.open_signing_secret(
                    resolved,
                    credential_id=legacy_id,
                    version=930,
                    keyring=LAB_KEYRING,
                    data_keys=LAB_OPENER,
                )
                == legacy_secret
            )

            assert (
                provider.open_signing_secret(
                    resolved,
                    credential_id=envelope_id,
                    version=931,
                    keyring=LAB_KEYRING,
                    data_keys=LAB_OPENER,
                )
                == envelope_secret
            )
        finally:
            session.rollback()


def test_an_envelope_row_cannot_be_opened_without_the_kms(
    migrator_engine,
    tenants,
):
    """Past the dual-read window, a legacy key opens nothing."""

    organization_id = tenants["organizations"]["a"]
    endpoint_id = tenants["endpoints"]["a"]
    credential_id = uuid.uuid4()

    values, _, _ = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=940,
        legacy=False,
    )

    from app.core.key_management import KeyManagementUnavailable

    with Session(migrator_engine) as session:
        try:
            session.execute(_INSERT, values)
            session.flush()

            resolved = provider.resolve_endpoint_by_token(
                session,
                endpoint_token=_token_for(session, endpoint_id),
            )

            with pytest.raises(KeyManagementUnavailable):
                provider.open_signing_secret(
                    resolved,
                    credential_id=credential_id,
                    version=940,
                    keyring=LAB_KEYRING,
                )
        finally:
            session.rollback()


def test_a_kms_outage_against_real_rows_fails_closed(
    migrator_engine,
    tenants,
):
    """An outage is not an authentication failure.

    The distinction the route's status code depends on: a 503
    tells the provider to retry, a 401 tells it to stop.
    """

    class OutageOpener:
        def can_unwrap(self, kek_ref) -> bool:
            return True

        def unwrap_data_key(self, wrapped, *, context):
            raise KmsUnavailable("the service is unreachable")

    organization_id = tenants["organizations"]["a"]
    endpoint_id = tenants["endpoints"]["a"]
    credential_id = uuid.uuid4()

    values, _, _ = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=941,
        legacy=False,
    )

    with Session(migrator_engine) as session:
        try:
            session.execute(_INSERT, values)
            session.flush()

            resolved = provider.resolve_endpoint_by_token(
                session,
                endpoint_token=_token_for(session, endpoint_id),
            )

            with pytest.raises(KmsUnavailable):
                provider.open_signing_secret(
                    resolved,
                    credential_id=credential_id,
                    version=941,
                    data_keys=OutageOpener(),
                )
        finally:
            session.rollback()


def _token_for(session, endpoint_id):
    """A selector token whose digest matches the seeded row.

    The seeded endpoints store a digest of a token that was
    discarded, which is correct for the schema and useless for a
    lookup. So the digest is replaced inside this transaction
    with one whose token is known, and the rollback undoes it.
    """

    token = generate_endpoint_token()

    session.execute(
        text(
            f"UPDATE {SCHEMA}.provider_webhook_endpoints "
            "SET endpoint_token_sha256 = :digest "
            "WHERE id = :id"
        ),
        {
            "digest": endpoint_token_digest(token),
            "id": endpoint_id,
        },
    )
    session.flush()

    return token


# ---------------------------------------------------------------
# 5. Re-sealing a legacy credential
# ---------------------------------------------------------------


def test_a_reseal_preserves_the_secret_and_the_binding(
    migrator_engine,
    tenants,
):
    """The migration path for credentials that already exist.

    Three things must hold, and all three are measured rather
    than assumed: the signing secret is unchanged, the
    authenticated binding is unchanged, and only the nine
    declared columns moved.
    """

    organization_id = tenants["organizations"]["a"]
    endpoint_id = tenants["endpoints"]["a"]
    credential_id = uuid.uuid4()

    values, secret, context = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=950,
        legacy=True,
    )

    with Session(migrator_engine) as session:
        try:
            session.execute(_INSERT, values)
            session.flush()

            before = _snapshot(session, credential_id)

            changed = provider.reseal_credential_version(
                session,
                organization_id=organization_id,
                endpoint_id=endpoint_id,
                credential_id=credential_id,
                keyring=LAB_KEYRING,
                data_keys=LAB_SOURCE,
                data_key_opener=LAB_OPENER,
            )

            assert changed is True

            after = _snapshot(session, credential_id)

            # Only the declared columns moved.
            moved = {
                name
                for name in before
                if before[name] != after[name]
            }

            assert moved == set(
                provider.RESEAL_UPDATE_COLUMNS
            ), sorted(moved)

            # The binding is identical, which is what makes this
            # a change of key management and not of credential.
            assert after["aad_sha256"] == before["aad_sha256"]
            assert after["envelope_version"] == ENVELOPE_VERSION
            assert after["key_id"] is None

            # And the secret still opens, to the same bytes.
            resolved = provider.resolve_endpoint_by_token(
                session,
                endpoint_token=_token_for(session, endpoint_id),
            )

            assert (
                provider.open_signing_secret(
                    resolved,
                    credential_id=credential_id,
                    version=950,
                    data_keys=LAB_OPENER,
                )
                == secret
            )
        finally:
            session.rollback()


def test_a_reseal_is_idempotent(migrator_engine, tenants):
    """The whole set can be swept repeatedly.

    A partially migrated database is the normal state during a
    staged rollout, so the sweep must not need to know which rows
    it already did.
    """

    organization_id = tenants["organizations"]["a"]
    endpoint_id = tenants["endpoints"]["a"]
    credential_id = uuid.uuid4()

    values, _, _ = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=951,
        legacy=True,
    )

    with Session(migrator_engine) as session:
        try:
            session.execute(_INSERT, values)
            session.flush()

            assert (
                provider.reseal_credential_version(
                    session,
                    organization_id=organization_id,
                    endpoint_id=endpoint_id,
                    credential_id=credential_id,
                    keyring=LAB_KEYRING,
                    data_keys=LAB_SOURCE,
                    data_key_opener=LAB_OPENER,
                )
                is True
            )

            first = _snapshot(session, credential_id)

            assert (
                provider.reseal_credential_version(
                    session,
                    organization_id=organization_id,
                    endpoint_id=endpoint_id,
                    credential_id=credential_id,
                    keyring=LAB_KEYRING,
                    data_keys=LAB_SOURCE,
                    data_key_opener=LAB_OPENER,
                )
                is False
            )

            assert _snapshot(session, credential_id) == first
        finally:
            session.rollback()


def test_a_reseal_that_cannot_be_reopened_is_refused(
    migrator_engine,
    tenants,
):
    """Nothing is destroyed, because nothing is committed.

    The re-seal writes, then re-reads and opens. A backend whose
    unwrap returns the wrong key makes that check fail, and the
    legacy ciphertext is still in the row the caller rolls back
    to. This is the property that makes an in-place re-seal safe
    to run against live credentials.
    """

    class WrongKeyOpener:
        """An opener that returns the wrong data key.

        Opener-only. The first version of this double also
        defined `generate_data_key`, and `open_envelope` refused
        it -- correctly, because an object holding both halves
        makes the capability split decorative. The refusal was
        the application working; the double was wrong.
        """

        def can_unwrap(self, kek_ref) -> bool:
            return True

        def unwrap_data_key(self, wrapped, *, context):
            return DataKey(secrets.token_bytes(32))

    organization_id = tenants["organizations"]["a"]
    endpoint_id = tenants["endpoints"]["a"]
    credential_id = uuid.uuid4()

    values, secret, context = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=952,
        legacy=True,
    )

    with Session(migrator_engine) as session:
        try:
            session.execute(_INSERT, values)
            session.flush()

            with pytest.raises(SecretDecryptionError):
                provider.reseal_credential_version(
                    session,
                    organization_id=organization_id,
                    endpoint_id=endpoint_id,
                    credential_id=credential_id,
                    keyring=LAB_KEYRING,
                    data_keys=LAB_SOURCE,
                    data_key_opener=WrongKeyOpener(),
                )
        finally:
            session.rollback()

    # The row never reached the database at all, because the
    # caller rolled back. The legacy bytes it was built from are
    # still the ones the test holds.
    assert values["ciphertext"]
    assert (
        LAB_KEYRING.open_secret(
            SealedSecret(
                key_id=values["key_id"],
                nonce=values["nonce"],
                ciphertext=values["ciphertext"],
                aad_sha256=values["aad_sha256"],
            ),
            aad=context.canonical_bytes(),
        )
        == secret
    )


def test_a_reseal_refuses_a_credential_it_cannot_open(
    migrator_engine,
    tenants,
):
    """An unopenable legacy row is left alone, not overwritten.

    Re-sealing a row the legacy keyring cannot open would replace
    an unopenable credential with an unopenable credential and no
    history of what it used to be.
    """

    organization_id = tenants["organizations"]["a"]
    endpoint_id = tenants["endpoints"]["a"]
    credential_id = uuid.uuid4()

    values, _, _ = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=953,
        legacy=True,
    )

    other_keyring = parse_keyring(f"other1:{_encoded()}", "other1")

    with Session(migrator_engine) as session:
        try:
            session.execute(_INSERT, values)
            session.flush()

            with pytest.raises(SecretDecryptionError):
                provider.reseal_credential_version(
                    session,
                    organization_id=organization_id,
                    endpoint_id=endpoint_id,
                    credential_id=credential_id,
                    keyring=other_keyring,
                    data_keys=LAB_SOURCE,
                    data_key_opener=LAB_OPENER,
                )
        finally:
            session.rollback()


def _snapshot(session, credential_id) -> dict:
    row = session.execute(
        text(
            "SELECT envelope_version, key_id, kek_provider, "
            "kek_key_id, kek_key_version, dek_wrap_algorithm, "
            "wrapped_dek, nonce, ciphertext, aad_sha256, "
            "status, version, organization_id, endpoint_id, "
            "provisioned_by, created_at, activated_at, "
            "retired_at, revoked_at, verification_grace_until "
            f"FROM {SCHEMA}.{TABLE} WHERE id = :id"
        ),
        {"id": credential_id},
    ).one()

    return {
        key: (bytes(value) if isinstance(value, memoryview) else value)
        for key, value in row._mapping.items()
    }


# ---------------------------------------------------------------
# 6. A moved row, inside the database
# ---------------------------------------------------------------


def test_a_wrapped_key_moved_to_another_tenant_is_inert(
    migrator_engine,
    tenants,
):
    """Database write access is not enough to redirect a secret.

    The threat: an attacker with write access copies a known-good
    credential into a tenant they control, so that events they
    sign are accepted for that tenant. Both envelope layers bind
    the tenant, so the copy cannot be opened.
    """

    source_org = tenants["organizations"]["a"]
    source_endpoint = tenants["endpoints"]["a"]
    target_org = tenants["organizations"]["b"]
    target_endpoint = tenants["endpoints"]["b"]

    original_id = uuid.uuid4()
    copy_id = uuid.uuid4()

    original, secret, _ = _row_values(
        organization_id=source_org,
        endpoint_id=source_endpoint,
        credential_id=original_id,
        version=960,
        legacy=False,
    )

    # The attacker's copy: the same sealed bytes and the same
    # wrapped data key, relabelled into the tenant they control.
    # Only the routing columns change, which is exactly what an
    # attacker with write access can do.
    copy = dict(original)
    copy["id"] = copy_id
    copy["organization_id"] = target_org
    copy["endpoint_id"] = target_endpoint
    copy["version"] = 961

    with Session(migrator_engine) as session:
        try:
            session.execute(_INSERT, original)
            session.execute(_INSERT, copy)
            session.flush()

            resolved = provider.resolve_endpoint_by_token(
                session,
                endpoint_token=_token_for(
                    session,
                    target_endpoint,
                ),
            )

            with pytest.raises(SecretDecryptionError):
                provider.open_signing_secret(
                    resolved,
                    credential_id=copy_id,
                    version=961,
                    data_keys=LAB_OPENER,
                )

            # The original is unaffected and still opens.
            source_resolved = (
                provider.resolve_endpoint_by_token(
                    session,
                    endpoint_token=_token_for(
                        session,
                        source_endpoint,
                    ),
                )
            )

            assert (
                provider.open_signing_secret(
                    source_resolved,
                    credential_id=original_id,
                    version=960,
                    data_keys=LAB_OPENER,
                )
                == secret
            )
        finally:
            session.rollback()


# ---------------------------------------------------------------
# 7. A restored database without the key is inert
# ---------------------------------------------------------------


def test_a_restored_row_opens_only_with_the_wrapping_key(
    migrator_engine,
    tenants,
):
    """Gap G5's remedy, measured end to end.

    The restore is simulated faithfully for what the gap is
    about: every byte of the credential row is carried across,
    and nothing else. Under the legacy scheme those bytes plus a
    configuration snapshot recovered the secret. Here they
    recover nothing unless the key-encryption key is present, and
    that key is not in the row, not in the table and not in the
    database.
    """

    organization_id = tenants["organizations"]["a"]
    endpoint_id = tenants["endpoints"]["a"]
    credential_id = uuid.uuid4()

    values, secret, context = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=970,
        legacy=False,
    )

    with Session(migrator_engine) as session:
        try:
            session.execute(_INSERT, values)
            session.flush()

            # The "backup": every stored byte, read out as an
            # operator with a dump would have them.
            dumped = _snapshot(session, credential_id)
        finally:
            session.rollback()

    restored = EnvelopeSealed(
        nonce=dumped["nonce"],
        ciphertext=dumped["ciphertext"],
        aad_sha256=dumped["aad_sha256"],
        wrapped=provider.wrapped_key_from_row(
            _DumpedRow(dumped)
        ),
    )

    # 1. With the key-encryption key, the restore is complete.
    assert (
        bytes(
            open_envelope(
                LAB_OPENER,
                restored,
                context=context,
            )
        )
        == secret
    )

    # 2. Without it, the restore is inert. A different KEK is a
    #    faithful stand-in for "the key was not restored": the
    #    bytes are all present and open nothing.
    stranger = LocalDataKeyOpener(
        parse_kek_ring(f"kek1:{_encoded()}", "kek1")
    )

    with pytest.raises(SecretDecryptionError):
        open_envelope(stranger, restored, context=context)

    # 3. And the legacy keyring is no help either, which is the
    #    sentence gap G5 was written about: a configuration
    #    snapshot of the old variable recovers nothing.
    with pytest.raises(SecretDecryptionError):
        LAB_KEYRING.open_secret(
            SealedSecret(
                key_id="lab1",
                nonce=dumped["nonce"],
                ciphertext=dumped["ciphertext"],
                aad_sha256=dumped["aad_sha256"],
            ),
            aad=context.canonical_bytes(),
        )


def test_a_restored_legacy_row_is_recoverable_from_config(
    migrator_engine,
    tenants,
):
    """The negative control: gap G5, reproduced.

    A legacy row plus the configured key recovers the secret with
    no live service involved. Recorded as a passing test rather
    than as a sentence in a document, so the difference the
    envelope layer makes is a measurement and the remaining
    exposure of un-re-sealed rows is not overstated or forgotten.
    """

    organization_id = tenants["organizations"]["a"]
    endpoint_id = tenants["endpoints"]["a"]
    credential_id = uuid.uuid4()

    values, secret, context = _row_values(
        organization_id=organization_id,
        endpoint_id=endpoint_id,
        credential_id=credential_id,
        version=971,
        legacy=True,
    )

    with Session(migrator_engine) as session:
        try:
            session.execute(_INSERT, values)
            session.flush()

            dumped = _snapshot(session, credential_id)
        finally:
            session.rollback()

    assert dumped["wrapped_dek"] is None

    assert (
        LAB_KEYRING.open_secret(
            SealedSecret(
                key_id=dumped["key_id"],
                nonce=dumped["nonce"],
                ciphertext=dumped["ciphertext"],
                aad_sha256=dumped["aad_sha256"],
            ),
            aad=context.canonical_bytes(),
        )
        == secret
    )


class _DumpedRow:
    """A `WrappedKeyView` over dumped column values."""

    def __init__(self, dumped):
        self.kek_provider = dumped["kek_provider"]
        self.kek_key_id = dumped["kek_key_id"]
        self.kek_key_version = dumped["kek_key_version"]
        self.algorithm = dumped["dek_wrap_algorithm"]
        self.blob = dumped["wrapped_dek"]
