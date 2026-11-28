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
