from typing import Literal
from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_env: Literal["development", "staging", "production"]
    database_url: str
    migration_database_url: str
    csrf_secret: SecretStr
    login_throttle_secret: SecretStr
    browser_allowed_origins: str = ""
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_from_email: str | None = None
    sandbox_payment_attempts_enabled: bool = False

    # Merchant server-to-server credentials. Disabled by default;
    # issuing a credential is a privileged tenant operation.
    merchant_api_credentials_enabled: bool = False

    # Provider-driven and swept transitions have no
    # authenticated caller yet. Enabling this opens no
    # route and grants no principal; it only makes the
    # non-merchant transition paths reachable.
    payment_transitions_enabled: bool = False

    # Refunds move money out. Off by default and switchable
    # independently of payment initiation, so a merchant
    # operations incident can stop refunds without stopping
    # the ability to take payments. Enabling this grants no
    # principal: a caller still needs `refunds.request`.
    sandbox_refunds_enabled: bool = False

    # Phase 7G.18, gap G29. The refund rate limiter.
    #
    # Defaults to ON, unlike every other refund flag in this
    # class. A payment feature that is off by default is a
    # feature nobody can use yet; a *limiter* that is off by
    # default is a money-moving endpoint running unmetered, so
    # the safe default is the opposite one. Switchable so an
    # operations incident can lift it deliberately -- which is
    # recorded as an event and a metric, never silently.
    refund_rate_limit_enabled: bool = True

    # Ceilings and windows per bucket. PayFlow's own numbers: no
    # provider documents a refund rate limit. Defaults suit
    # interactive and small-batch use and are expected to be
    # raised for a larger merchant, which is an operational
    # change rather than a code one.
    #
    # The names are read by `refund_rate_policy.rules_from_
    # settings` as f"{scope}_rate_window_seconds" and
    # f"{scope}_rate_ceiling", so a scope and its settings
    # cannot drift apart.
    refund_org_rate_window_seconds: int = 60
    refund_org_rate_ceiling: int = 20

    # Deliberately tighter than the organization: the unit of
    # compromise is a credential, and one leaked key should not
    # drain a tenant's whole quota.
    refund_actor_rate_window_seconds: int = 60
    refund_actor_rate_ceiling: int = 10

    # Bounds repeated attempts on one payment, which is the
    # amplification Phase 7G.17A measured against an unreachable
    # provider.
    refund_payment_rate_window_seconds: int = 60
    refund_payment_rate_ceiling: int = 5

    # Refusals only. Longer window, because probing is patient.
    refund_denied_rate_window_seconds: int = 300
    refund_denied_rate_ceiling: int = 10

    # Provider credential encryption keys and the webhook
    # verifier's database URLs are deliberately NOT declared
    # here. They live on VerifierSettings in
    # app/core/verifier_config.py, which only the webhook
    # verifier process loads.
    #
    # This is the merchant application's settings class. A field
    # declared here is read from the environment by the merchant
    # process; a field absent here is not. So the merchant
    # application cannot load the provider decryption key, even
    # in a deployment where the variable is present in the
    # environment, because there is no field to load it into.
    #
    # Moved to VerifierSettings in Phase 7G.6D:
    #   PROVIDER_CREDENTIAL_ENCRYPTION_KEYS
    #   PROVIDER_CREDENTIAL_ACTIVE_KEY_ID
    #   PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL
    #   PROVIDER_WEBHOOK_INGEST_DATABASE_URL
    #   PROVIDER_WEBHOOK_INGESTION_ENABLED

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
