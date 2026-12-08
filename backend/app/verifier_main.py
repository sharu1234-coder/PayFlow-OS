"""The webhook verifier application. A separate process.

Run this instead of, and alongside, `app.main`:

    uvicorn app.verifier_main:app --port 8001

What this process is for: authenticating inbound provider
webhook deliveries and recording each one exactly once. Nothing
else.

Why it is a separate process rather than a separate router
----------------------------------------------------------

Until Phase 7G.6D the webhook route lived in the merchant
application. The database roles were separate, but the process
was not, so one Python process held the merchant runtime
credentials, the credential-read credentials and the provider
decryption key at the same time. A single remote-code-execution
flaw in any merchant route - sessions, RBAC, orders, email
flows - yielded every tenant's provider signing secret, and no
amount of further privilege narrowing could change that, because
the process held the key.

This module is the other half of the fix. It imports **nothing**
from `app.main`, and it loads `VerifierSettings`, which does not
declare `database_url`, `migration_database_url`, `csrf_secret`
or `login_throttle_secret`. It therefore cannot be handed the
merchant application's identity through configuration, and the
merchant application cannot be handed the decryption key,
because `Settings` no longer declares it.

What this process holds
-----------------------

    PROVIDER_CREDENTIAL_ENCRYPTION_KEYS      the decryption key
    PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL   read-only, 2 tables
    PROVIDER_WEBHOOK_INGEST_DATABASE_URL     write, inbox only

Three credentials, each narrow, and two different database
identities: one that can read sealed secrets and cannot write,
one that can record a delivery and cannot read a secret.

What it cannot do
-----------------

Transition a payment, assign a provider reference, write
transition history, read any merchant table, or provision,
rotate or revoke a credential. The route imports no payment
service and issues no statement of its own; the decryption
capability it holds is a `SecretOpener`, which has no sealing
method, so it cannot mint a credential either.

Startup is fail-closed: `validate_verifier_configuration` raises
on any missing or contradictory setting, so a misconfigured
verifier does not start and answer providers with errors that
look like transport faults.
"""

import logging

from fastapi import FastAPI

from app.api.provider_webhooks import router as webhooks_router
from app.core.key_management import (
    KeyManagementUnavailable,
)
from app.core.key_ports import KeyCapabilityUnavailable
from app.core.kms_ports import KmsUnavailable
from app.core.verifier_config import (
    VerifierConfigurationError,
    get_verifier_settings,
    validate_verifier_configuration,
    verifier_roles,
)
from app.core.verifier_keys import verifier_key_capabilities


logger = logging.getLogger("payflow.verifier")

from app.core.observability import (
    CorrelationIdMiddleware,
    configure_logging,
)

configure_logging()

SERVICE_NAME = "payflow-webhook-verifier"


def create_verifier_app(settings=None) -> FastAPI:
    """Build the verifier application, or refuse to.

    Configuration is validated before the application object
    exists, so an invalid deployment fails at startup rather than
    serving a route that cannot work.
    """

    if settings is None:
        settings = get_verifier_settings()

    validate_verifier_configuration(settings)

    # Presence is not usability. The call above proves the key
    # settings are set; this one proves they parse and that the
    # custody rule holds, so a mistyped key is refused at startup
    # instead of becoming a 503 on every delivery that looks like
    # a transport fault.
    #
    # Built and discarded. The route constructs its own
    # capabilities per request, so nothing here is cached and a
    # configuration that stops being valid stops serving.
    try:
        verifier_key_capabilities(settings)

    except (
        KeyCapabilityUnavailable,
        KeyManagementUnavailable,
        KmsUnavailable,
    ) as error:
        # The message from the key layer never contains
        # configuration text, a connection string or any part of
        # a key -- that is asserted by its own tests -- so it is
        # safe to surface as a startup diagnostic.
        raise VerifierConfigurationError(
            f"Provider credential keys are not usable: {error}"
        ) from None

    read_role, write_role = verifier_roles(settings)

    api = FastAPI(
        title="PayFlow OS Webhook Verifier",
        description=(
            "Authenticates inbound provider webhook deliveries "
            "and records each one once. Transitions no payment."
        ),
        version="0.1.0",
    )

    @api.get("/api/v1/health/live", tags=["Health"])
    def liveness() -> dict[str, str]:
        """Process is up. Touches no database."""

        return {"status": "ok", "service": SERVICE_NAME}

    @api.get("/api/v1/health/ready", tags=["Health"])
    def readiness() -> dict[str, object]:
        """Configuration is present and coherent.

        Reports role NAMES only - never a connection string, a
        password or any part of a key - and opens no database
        connection, so a readiness probe cannot be used to
        exhaust the small pools this process owns.
        """

        return {
            "status": "ok",
            "service": SERVICE_NAME,
            "credential_read_role": read_role,
            "inbox_write_role": write_role,
            "ingestion_enabled": True,
            "payment_transitions": "not connected",
        }

    api.include_router(webhooks_router)

    # One correlation identifier per delivery, in the same shape
    # the merchant process uses, so a record from either process
    # joins to the other and to the payment audit trail. Phase
    # 7G.7 gap G15 named this as the thing that made the two
    # processes impossible to reason about together.
    #
    # An inbound X-Request-ID is caller-supplied -- for this
    # process the caller is the provider -- and is accepted only
    # in a strict shape.
    api.add_middleware(CorrelationIdMiddleware)

    logger.info(
        "verifier application configured",
        extra={
            "service": SERVICE_NAME,
            "credential_read_role": read_role,
            "inbox_write_role": write_role,
        },
    )

    return api


def __getattr__(name: str):
    """Build `app` when it is asked for, not when imported.

    `uvicorn app.verifier_main:app` resolves this attribute at
    startup, so a misconfigured deployment still fails closed and
    still fails immediately - the process does not come up.

    Importing the module, which a test or a tool may do to reach
    `create_verifier_app`, does not. Building the application at
    import time instead would make the module unimportable
    without a full verifier configuration present, which would
    mean the only way to test the refusal is to trigger it.
    """

    if name == "app":
        return create_verifier_app()

    raise AttributeError(
        f"module {__name__!r} has no attribute {name!r}"
    )
