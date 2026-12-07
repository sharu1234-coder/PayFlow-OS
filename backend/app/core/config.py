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

    # Phase 7G.27. The origin the verification email's link is
    # built from -- never the request's Host header, which an
    # attacker fully controls. Unset keeps the email exactly as it
    # was before this phase: the bare token, no link. A malformed
    # value, or a non-HTTPS value outside development, fails
    # closed in `email_delivery.get_verification_sender` rather
    # than guessing or falling back to a production-looking fake
    # hostname.
    public_app_origin: str | None = None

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

    # Ceilings and windows per bucket. PayFlow's own numbers, not
    # an imitation of a provider's policy. Defaults suit
    # interactive and small-batch use and are expected to be
    # raised for a larger merchant, which is an operational
    # change rather than a code one.
    #
    # Corrected 2026-11-30 (Phase 7G.19 Step A): this comment
    # previously said "no provider documents a refund rate
    # limit". That was false. Cashfree publishes 100 requests per
    # minute, type "Account", for its "Initiate Refund" endpoint
    # (30 per minute in sandbox):
    # https://www.cashfree.com/docs/api-reference/payments/rate-limits.md
    # accessed 2026-11-30. That is one provider, one named
    # endpoint, account-keyed -- not a per-credential limit and
    # not a cross-provider norm. The defaults below predate the
    # finding and are unchanged by it; `refund_org_rate_ceiling`
    # is five times tighter than Cashfree's published figure. See
    # app/payments/refund_rate_policy.py for the full record.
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

    # Phase 7G.19, gap G29. Rate limiting for the surfaces
    # beyond refunds.
    #
    # ONE SWITCH PER SURFACE rather than one global switch, so an
    # incident on the hosted checkout does not require lifting
    # protection from the money-moving refund path. Both default
    # ON, for the same reason the refund switch does: a limiter
    # that is off by default is an endpoint running unmetered.
    order_rate_limit_enabled: bool = True
    checkout_rate_limit_enabled: bool = True

    # Phase 7G.21, gap G29. Registration, email verification and
    # verification-resend -- one switch for all three, since they
    # are one pre-session identity surface sharing one engine.
    identity_rate_limit_enabled: bool = True

    # Phase 7G.21, gap G29. The merchant API's remaining reads.
    # A separate switch from the one above: an incident on one
    # surface must not require lifting protection from the other.
    merchant_read_rate_limit_enabled: bool = True

    # Payment-order creation. Below Cashfree's published 200 per
    # minute for "Create Order"
    # (https://www.cashfree.com/docs/api-reference/payments/rate-limits.md
    # accessed 2026-11-30). The actor ceiling is half the
    # organization's: the unit of compromise is a credential, not
    # an account.
    order_org_rate_window_seconds: int = 60
    order_org_rate_ceiling: int = 120

    order_actor_rate_window_seconds: int = 60
    order_actor_rate_ceiling: int = 60

    # Refusals only. Longer window, because probing is patient.
    order_denied_rate_window_seconds: int = 300
    order_denied_rate_ceiling: int = 20

    # Checkout-session creation. Tracks order creation, because a
    # session normally follows an order.
    checkout_create_org_rate_window_seconds: int = 60
    checkout_create_org_rate_ceiling: int = 120

    checkout_create_actor_rate_window_seconds: int = 60
    checkout_create_actor_rate_ceiling: int = 60

    # The tightest ceiling in the system, and per ORDER rather
    # than per account. Bounds how often one order's checkout
    # link can be re-minted at all.
    checkout_create_order_rate_window_seconds: int = 60
    checkout_create_order_rate_ceiling: int = 5

    # The hosted checkout, per resolved session.
    #
    # DO NOT LOWER THIS BELOW 30. app/web/script.py polls the
    # status endpoint every 2500 ms up to 48 times, which is 24
    # requests per minute from one open page, and a payer who
    # reloads mid-poll starts a second count against the same
    # session. A ceiling at or below 24 would make the product
    # throttle its own client. 60 is 2.5x the designed rate.
    # `surface_rate_policy.CHECKOUT_REQUEST_CEILING_FLOOR` pins
    # the floor and a test asserts it.
    checkout_request_session_rate_window_seconds: int = 60
    checkout_request_session_rate_ceiling: int = 60

    # The hosted checkout, per client address, across the page,
    # the status poll and the pay press together. Above
    # Cashfree's 100 per minute IP-keyed "Pay Order", because
    # this one figure covers three routes rather than one action.
    #
    # Sized generously on purpose: a NAT'd office or a mobile
    # carrier gateway puts many real payers behind one address,
    # and a per-source ceiling tight enough to stop an attacker
    # is tight enough to break them. The per-session ceiling
    # above is the one meant to bind.
    checkout_source_rate_window_seconds: int = 60
    checkout_source_rate_ceiling: int = 120

    # Checkout tokens that do NOT resolve, per client address.
    # This bounds database read cost, not token secrecy: a
    # checkout token is 32 CSPRNG bytes and only its SHA-256 is
    # stored, so enumeration is not a credible path to a valid
    # token.
    checkout_unresolved_rate_window_seconds: int = 300
    checkout_unresolved_rate_ceiling: int = 30

    # Phase 7G.21, gap G29. Account creation, per client address.
    # No external anchor; PayFlow's own configurable default.
    register_source_rate_window_seconds: int = 600
    register_source_rate_ceiling: int = 10

    # Verification-token submission, per client address. Bounds
    # request cost, not token secrecy -- the token itself is
    # 32-256 CSPRNG characters.
    verify_email_source_rate_window_seconds: int = 600
    verify_email_source_rate_ceiling: int = 20

    # Verification-resend, per client address. Tighter than the
    # other two because it sends an outbound email per admitted
    # request. Complements rather than replaces
    # `prepare_verification_resend`'s own per-account cooldown
    # and daily cap.
    resend_verification_source_rate_window_seconds: int = 600
    resend_verification_source_rate_ceiling: int = 5

    # Phase 7G.21, gap G29. The merchant API's remaining
    # unlimited routes: five GETs and the refund-synchronize
    # POST, sharing one pair of buckets. Generous relative to the
    # mutation ceilings above -- polling for a status change is
    # the normal integration pattern this must not break.
    merchant_read_org_rate_window_seconds: int = 60
    merchant_read_org_rate_ceiling: int = 300

    merchant_read_actor_rate_window_seconds: int = 60
    merchant_read_actor_rate_ceiling: int = 150

    # Phase 7G.24, gap G29's dashboard item. The dashboard's
    # refund-synchronize route: applies verified evidence already
    # durably stored, never calls a provider, so it is bucketed
    # like the merchant API's own reads rather than like a
    # money-moving write. Refund *creation* needs no entry here --
    # `request_refund`'s own internal throttle already covers it
    # regardless of channel.
    dashboard_refund_rate_limit_enabled: bool = True

    dashboard_refund_org_rate_window_seconds: int = 60
    dashboard_refund_org_rate_ceiling: int = 300

    dashboard_refund_actor_rate_window_seconds: int = 60
    dashboard_refund_actor_rate_ceiling: int = 150

    # Phase 7G.25, gap G29's "dashboard read protection" item. One
    # pair across every GET the dashboard's HTML surface and the
    # two session-authenticated JSON routers (`payment_orders.py`,
    # `payments.py`) expose through `require_user`. Sized like the
    # merchant-read pair above: a signed-in session should be read
    # no more cheaply, and no more expensively, than an API
    # credential reading the same data.
    session_read_rate_limit_enabled: bool = True

    session_read_org_rate_window_seconds: int = 60
    session_read_org_rate_ceiling: int = 300

    session_read_actor_rate_window_seconds: int = 60
    session_read_actor_rate_ceiling: int = 150

    # Phase 7G.25. `payments.py`'s `initiate_payment_api`, the one
    # way to call `initiate_provider_payment` outside the hosted
    # checkout, had no limiter at all. Tighter than order/
    # checkout-session creation because this one actually calls
    # the provider.
    session_payment_rate_limit_enabled: bool = True

    session_payment_org_rate_window_seconds: int = 60
    session_payment_org_rate_ceiling: int = 30

    session_payment_actor_rate_window_seconds: int = 60
    session_payment_actor_rate_ceiling: int = 15

    # Phase 7G.25, card-testing resistance. Counts definite
    # provider declines per tenant; measured by checkout-session
    # creation and session-initiated payment initiation, written
    # by neither alone -- see `record_payment_decline`. A ten-
    # minute window with a generous ceiling, sized to stay clear
    # of a real merchant's ordinary decline noise. Disabling this
    # flag stops new declines from being counted; it does not
    # remove the bucket from either enforcement call, which simply
    # measures zero.
    checkout_decline_tracking_enabled: bool = True

    checkout_decline_org_rate_window_seconds: int = 600
    checkout_decline_org_rate_ceiling: int = 20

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
