"""Configuration for the webhook verifier process, alone.

A separate settings class, not a subset of the merchant one, and
that distinction is the security boundary rather than a tidiness
preference.

`app.core.config.Settings` declares `database_url`,
`migration_database_url`, `csrf_secret` and
`login_throttle_secret` as **required**. A process that loads it
must therefore be given the merchant application's database
credentials and session secrets merely to start up. The verifier
needs none of them, so it does not load that class and cannot be
handed those values through it.

The converse holds too, and is the half that matters more: the
provider decryption keys and the credential-database URLs are
declared **here and nowhere else**. `Settings` does not name
them, so pydantic-settings will not read them from the
environment for the merchant process even when they are present
in it. The merchant application cannot load the provider
decryption key because the field it would load it into does not
exist.

What this process owns:

    PROVIDER_CREDENTIAL_KMS_BACKEND          which KMS backend
    PROVIDER_CREDENTIAL_KEK_KEYS             key-wrapping keys
    PROVIDER_CREDENTIAL_ACTIVE_KEK_ID        active KEK id
    PROVIDER_CREDENTIAL_ENCRYPTION_KEYS      legacy direct key
    PROVIDER_CREDENTIAL_ACTIVE_KEY_ID        legacy active key id
    PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL   read-only, credentials
    PROVIDER_WEBHOOK_INGEST_DATABASE_URL     write, inbox only
    PROVIDER_WEBHOOK_INGESTION_ENABLED       the mount gate

What it must never own: DATABASE_URL, MIGRATION_DATABASE_URL,
CSRF_SECRET, LOGIN_THROTTLE_SECRET, or any SMTP setting.

Key custody is deliberately not database administration. The
key-wrapping settings above are the *only* key settings in the
application, they live on this class and no other, and the role
that administers the database appears in none of them. A
compromised database credential therefore yields ciphertext and
wrapped data keys and no way to open either; a compromised
key credential yields no rows to open. That separation is the
property ADR 0002 asked for, and in a hosted deployment it
becomes an IAM fact rather than a configuration habit -- the
verifier workload holds Decrypt and nothing else.
"""

from functools import lru_cache
from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url


# Database roles this process must never use for anything. The
# runtime role is the merchant application's identity and the
# migration role holds every privilege; either would collapse the
# separation this process exists to create.
FORBIDDEN_ROLES = frozenset({
    "payflow_migrator",
    "postgres",
    "root",
})

# Additionally forbidden for the CREDENTIAL-READ connection. The
# runtime role is the merchant application's identity; using it
# to read sealed secrets would mean the merchant identity can
# reach them, which is the arrangement this process exists to
# end.
FORBIDDEN_READ_ROLES = frozenset({"payflow_runtime"})

# Forbidden for the INBOX-WRITE connection as well, since
# Phase 7G.6E. Until the dedicated payflow_webhook_ingestor
# role existed, payflow_runtime was the only role holding
# inbox SELECT and INSERT, so a deployment had to use it and
# the limitation was disclosed. Migration b2d5c81f4a37 ends
# that: the dedicated role holds column SELECT on 8 and
# INSERT on 10 columns of the inbox and nothing else.
#
# The merchant identity is therefore refused here outright,
# in every environment. A verifier holding payflow_runtime
# would hold the merchant application's whole database
# identity, which is the blast radius the process split
# exists to remove, so it must not start - not even in
# development, where a convenient fallback would quietly
# become the permanent arrangement.
FORBIDDEN_WRITE_ROLES = frozenset({"payflow_runtime"})

# Settings the merchant process owns. Named so that a test can
# assert they are absent from this class rather than trusting the
# field list to stay correct.
MERCHANT_ONLY_SETTINGS = (
    "database_url",
    "migration_database_url",
    "csrf_secret",
    "login_throttle_secret",
    "smtp_host",
    "smtp_username",
    "smtp_password",
    "browser_allowed_origins",
)


class VerifierConfigurationError(RuntimeError):
    """The verifier process is not safely configured.

    Raised at startup. The message never contains a connection
    string, a password or any part of a key.
    """


class VerifierSettings(BaseSettings):
    """Everything the verifier process may know, and no more."""

    app_env: Literal["development", "staging", "production"]

    # Off by default. A verifier process started without this is
    # refused rather than started inert, because an inert
    # verifier that returns 404 looks like a routing problem and
    # hides a configuration mistake.
    provider_webhook_ingestion_enabled: bool = False

    # The inbox gate the existing ingestion service enforces.
    sandbox_payment_attempts_enabled: bool = False

    # Read-only credential resolution. The dedicated
    # payflow_webhook_verifier role.
    provider_webhook_verifier_database_url: SecretStr | None = None

    # The narrowly scoped inbox write. A SEPARATE identity from
    # the read above, so the capability to read a sealed secret
    # and the capability to record a delivery are not the same
    # database principal.
    provider_webhook_ingest_database_url: SecretStr | None = None

    # Which key-management backend wraps data keys. Only
    # "local" is implemented. Required: there is no default,
    # because defaulting it would mean a deployment that
    # mis-spelled its intended backend would silently fall back
    # to keys held in its own configuration file while believing
    # it had a key-management service.
    provider_credential_kms_backend: str | None = None

    # The key-encryption keys. These wrap each credential's data
    # key; they never encrypt a credential secret directly, and
    # they are not interchangeable with the legacy keys below --
    # a startup check refuses a deployment that uses the same
    # bytes for both.
    provider_credential_kek_keys: SecretStr | None = None
    provider_credential_active_kek_id: str | None = None

    # The LEGACY direct decryption key, for credentials sealed
    # before Phase 7G.14. Optional, and intended to become
    # absent: once every credential is re-sealed, a deployment
    # removes these two variables and this process then holds no
    # key that decrypts a stored secret directly.
    #
    # Declared here and in no other settings class in the
    # application.
    provider_credential_encryption_keys: SecretStr | None = None
    provider_credential_active_key_id: str | None = None

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_verifier_settings() -> VerifierSettings:
    return VerifierSettings()


def _role_of(
    value,
    label: str,
    *,
    also_forbidden=(),
    reason: str = (
        "the credential read must not share the merchant "
        "application's database identity"
    ),
) -> str:
    """The database role in a configured URL, or refuse.

    Returns only the username. Nothing else from the connection
    string is returned, logged or raised, so a diagnostic can
    name the account without exposing its password or host.
    """

    if value is None:
        raise VerifierConfigurationError(
            f"{label} is not configured"
        )

    reveal = getattr(value, "get_secret_value", None)

    if reveal is not None:
        value = reveal()

    if not isinstance(value, str) or not value.strip():
        raise VerifierConfigurationError(
            f"{label} is not configured"
        )

    try:
        url = make_url(value)
    except Exception:
        raise VerifierConfigurationError(
            f"{label} is not a valid connection URL"
        ) from None

    if url.get_backend_name() != "postgresql":
        raise VerifierConfigurationError(
            f"{label} must use PostgreSQL"
        )

    username = (url.username or "").strip()

    if not username or not url.password:
        raise VerifierConfigurationError(
            f"{label} requires a dedicated account"
        )

    if username.lower() in FORBIDDEN_ROLES:
        raise VerifierConfigurationError(
            f"{label} must not use an administrative role"
        )

    if username.lower() in {
        role.lower() for role in also_forbidden
    }:
        raise VerifierConfigurationError(
            f"{label} must not use {username}: {reason}"
        )

    return username


def validate_verifier_configuration(settings) -> None:
    """Refuse to start unless the process is safely configured.

    Fails closed on every missing or contradictory value. There
    is no partial start: a verifier that cannot resolve a
    credential, cannot record a delivery, or cannot decrypt is
    not a verifier, and starting it would mean answering
    providers with errors that look like transport faults.
    """

    if settings.app_env != "development":
        # Nondevelopment operation of this process has not been
        # reviewed. The merchant application has its own release
        # gate; this one refuses outright rather than relying on
        # a middleware a future edit could reorder.
        raise VerifierConfigurationError(
            "The webhook verifier runs only in development"
        )

    if settings.provider_webhook_ingestion_enabled is not True:
        raise VerifierConfigurationError(
            "PROVIDER_WEBHOOK_INGESTION_ENABLED must be set for "
            "the verifier process"
        )

    if settings.sandbox_payment_attempts_enabled is not True:
        raise VerifierConfigurationError(
            "SANDBOX_PAYMENT_ATTEMPTS_ENABLED must be set for "
            "the verifier process"
        )

    read_role = _role_of(
        settings.provider_webhook_verifier_database_url,
        "PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL",
        also_forbidden=FORBIDDEN_READ_ROLES,
    )

    write_role = _role_of(
        settings.provider_webhook_ingest_database_url,
        "PROVIDER_WEBHOOK_INGEST_DATABASE_URL",
        also_forbidden=FORBIDDEN_WRITE_ROLES,
        reason=(
            "the inbox write must use the dedicated ingestion "
            "role, not the merchant application's database "
            "identity"
        ),
    )

    if read_role.lower() == write_role.lower():
        # The capability to read a sealed secret and the
        # capability to write a delivery record must not be the
        # same database principal. One identity holding both is
        # the configuration this phase exists to prevent.
        raise VerifierConfigurationError(
            "The credential-read and inbox-write accounts must "
            "be different database roles"
        )

    # The envelope capability is mandatory. Every credential
    # provisioned since Phase 7G.14 is envelope-sealed, so a
    # process without it could not verify a single current
    # credential -- and would answer every delivery with an
    # authentication failure, which looks like a provider problem
    # rather than a configuration one.
    if settings.provider_credential_kms_backend is None:
        raise VerifierConfigurationError(
            "PROVIDER_CREDENTIAL_KMS_BACKEND is not configured"
        )

    if settings.provider_credential_kek_keys is None:
        raise VerifierConfigurationError(
            "PROVIDER_CREDENTIAL_KEK_KEYS is not configured"
        )

    if settings.provider_credential_active_kek_id is None:
        raise VerifierConfigurationError(
            "PROVIDER_CREDENTIAL_ACTIVE_KEK_ID is not configured"
        )

    # The legacy capability is optional, because a deployment
    # past the re-seal window holds no legacy keys. Half of it is
    # not: a deployment that set one variable and not the other
    # has made a mistake, and starting without the capability it
    # believes it configured is the wrong answer.
    legacy_present = (
        settings.provider_credential_encryption_keys is not None,
        settings.provider_credential_active_key_id is not None,
    )

    if any(legacy_present) and not all(legacy_present):
        raise VerifierConfigurationError(
            "PROVIDER_CREDENTIAL_ENCRYPTION_KEYS and "
            "PROVIDER_CREDENTIAL_ACTIVE_KEY_ID must be set "
            "together or not at all"
        )


def verifier_roles(settings) -> tuple[str, str]:
    """The two database roles this process uses.

    For the readiness endpoint and for startup logging. Returns
    role names only, never a connection string.
    """

    return (
        _role_of(
            settings.provider_webhook_verifier_database_url,
            "PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL",
            also_forbidden=FORBIDDEN_READ_ROLES,
        ),
        _role_of(
            settings.provider_webhook_ingest_database_url,
            "PROVIDER_WEBHOOK_INGEST_DATABASE_URL",
            also_forbidden=FORBIDDEN_WRITE_ROLES,
            reason=(
                "the inbox write must use the dedicated "
                "ingestion role, not the merchant application's "
                "database identity"
            ),
        ),
    )
