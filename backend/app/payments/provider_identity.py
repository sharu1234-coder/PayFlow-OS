"""Server-established provider identity, and the evidence a
provider reference may come from.

Phase 7G.15.

This module holds no database access, no network access and no
authorization lookup. It holds the two types that decide where a
provider payment reference is allowed to come from, and it
exists as its own module so that "what may originate a
reference" is one short file a reviewer can read in full.

Why an identity type at all
---------------------------

Phase 7G.5A measured that ``ProviderRegistry.register_sandbox``
had **zero** callers inside ``app/``, and drew the right
conclusion from it: an adapter identity that no server-side
configuration establishes cannot authorize a financial write,
because a Python object is not a security capability.

``ProviderAccountBinding`` is that object again, with the
difference that matters: it is only ever built from a row of
``payflow.provider_accounts``, by
``app/payments/provider_resolution.py``, and that row is
operator-provisioned through the migrator identity. The merchant
runtime holds ``SELECT`` on the table and nothing else, so it
can discover a binding and cannot invent one.

A binding is still not authorization. It says which provider
account a tenant is activated for. Whether a *caller* may ask
for a payment is a separate RBAC decision, taken elsewhere.

Why an evidence type at all
---------------------------

Item 4 of this phase: a provider payment reference may be
assigned "exclusively from authenticated provider responses or
verified callbacks". Both halves of that sentence are real
sources and neither is a request field, so the type names
exactly two sources and no third:

``PROVIDER_RESPONSE``
    The adapter we constructed from a binding returned this
    reference, synchronously, inside this process. Nothing a
    caller sent chose it.

``VERIFIED_CALLBACK``
    A row of ``payflow.provider_event_inbox`` carries it. That
    row exists because a separate process verified an
    HMAC-SHA256 signature over the exact received bytes with a
    secret only that process can decrypt, and inserted the row
    under a unique constraint on the event identity.

There is deliberately no ``MERCHANT_SUPPLIED`` member, no
``UNVERIFIED`` member and no way to express "the caller told
us". A test asserts the enum holds exactly these two values, so
adding a third is a visible act.

Construction discipline
-----------------------

Python cannot make a dataclass unconstructible from elsewhere,
and pretending otherwise would be the same mistake as a
caller-supplied ``trusted=True`` flag. So the guarantee is
structural instead, and it is checked rather than promised: a
test walks the abstract syntax tree of every module under
``app/`` and asserts that ``ProviderReferenceEvidence`` is
constructed in exactly two places -- the adapter wrapper and the
verified-event reader -- and in neither API module. The same
technique already pins "no static fallback key" in
``test_credential_envelope.py``.

What evidence does not establish
--------------------------------

A reference is not a payment outcome. Evidence that a provider
issued reference ``R`` for attempt ``A`` says nothing about
whether ``A`` succeeded; that is a state-machine decision taken
from the event type or the provider result, and
``PAYMENT_REFERENCE_TRUSTED_WRITER_GATE.md`` section 7 states
the rule this module preserves: *a valid reference does not
prove a payment succeeded.* There is therefore no state field
here, and a test asserts the type has no ``state``,
``authorized``, ``settled`` or ``succeeded`` attribute.
"""

from __future__ import annotations

import re
import uuid

from dataclasses import dataclass
from enum import Enum


#: The provider this build can describe. Identical to the CHECK
#: constraint on ``provider_accounts``, to the one on
#: ``provider_event_inbox``, and to
#: ``app/payments/webhook_contracts.py``. A test compares them.
SANDBOX_PROVIDER_CODE = "sandbox_sim"

#: The only environment a provider account may name. Phase
#: 7G.15 permits sandbox and test credentials only, and the
#: database says so as well.
SANDBOX_ENVIRONMENT = "sandbox"

MAX_CORRELATION_CHARS = 128

_ACCOUNT_REF_PATTERN = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z",
    flags=re.ASCII,
)

#: The shape of a sandbox payment reference. Identical to the
#: registry CHECK and to
#: ``app/payments/reference_assignment_policy.py``.
_REFERENCE_PATTERN = re.compile(
    r"sim_pay_[0-9a-f]{32}\Z",
    flags=re.ASCII,
)

_CORRELATION_PATTERN = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z",
    flags=re.ASCII,
)


class ProviderIdentityError(Exception):
    """A provider identity or evidence value is not acceptable.

    Deliberately not a ``ValueError`` subclass of the payment
    contracts' own errors: a malformed binding is a server-state
    problem, and conflating it with a caller's bad input would
    let the two be handled by one ``except`` clause.
    """


def _require_uuid(value, label: str) -> uuid.UUID:
    if not isinstance(value, uuid.UUID) or value.int == 0:
        raise ProviderIdentityError(f"Valid {label} required")

    return value


class ReferenceEvidenceSource(str, Enum):
    """Where a provider reference came from. Exactly two values.

    Both are server-side facts. Neither can be asserted by a
    caller: one is produced by an adapter this process
    constructed, the other by a durable row a separate process
    wrote after verifying a signature.
    """

    PROVIDER_RESPONSE = "provider_response"
    VERIFIED_CALLBACK = "verified_callback"


@dataclass(frozen=True, slots=True)
class ProviderAccountBinding:
    """One activated provider account, as stored.

    Built only from a ``payflow.provider_accounts`` row. Carries
    no secret, because the table carries none: the webhook
    signing secret lives in ``provider_webhook_credentials``, on
    which the merchant runtime holds no privilege.
    """

    organization_id: uuid.UUID
    provider_code: str
    provider_account_ref: str
    environment: str

    def __post_init__(self) -> None:
        _require_uuid(self.organization_id, "organization id")

        if self.provider_code != SANDBOX_PROVIDER_CODE:
            raise ProviderIdentityError(
                "Unsupported provider code"
            )

        if (
            type(self.provider_account_ref) is not str
            or _ACCOUNT_REF_PATTERN.fullmatch(
                self.provider_account_ref
            )
            is None
        ):
            raise ProviderIdentityError(
                "Invalid provider account reference"
            )

        # Belt and braces with the database CHECK. A binding
        # that named a live environment would be the one value
        # in this phase that could move real money, so it is
        # refused in two independent places.
        if self.environment != SANDBOX_ENVIRONMENT:
            raise ProviderIdentityError(
                "Only sandbox provider accounts are permitted"
            )

    def covers(self, organization_id) -> bool:
        """Whether this binding speaks for one organization."""

        return (
            isinstance(organization_id, uuid.UUID)
            and organization_id == self.organization_id
        )


@dataclass(frozen=True, slots=True)
class ProviderReferenceEvidence:
    """Why one provider reference may be recorded.

    ``correlation`` names the thing that ties this evidence to a
    request: the attempt idempotency key for a provider
    response, the inbox record identifier for a verified
    callback. It exists so that a claim can be traced back to
    the exact delivery or the exact call that produced it, and
    so a replay carrying a different correlation is a conflict
    rather than a silent overwrite.

    There is no payment-state field. A reference is not an
    outcome.
    """

    source: ReferenceEvidenceSource
    organization_id: uuid.UUID
    provider_code: str
    provider_payment_id: str
    correlation: str

    def __post_init__(self) -> None:
        if not isinstance(self.source, ReferenceEvidenceSource):
            raise ProviderIdentityError(
                "Invalid reference evidence source"
            )

        _require_uuid(self.organization_id, "organization id")

        if self.provider_code != SANDBOX_PROVIDER_CODE:
            raise ProviderIdentityError(
                "Unsupported provider code"
            )

        if (
            type(self.provider_payment_id) is not str
            or _REFERENCE_PATTERN.fullmatch(
                self.provider_payment_id
            )
            is None
        ):
            raise ProviderIdentityError(
                "Invalid provider payment reference"
            )

        if (
            type(self.correlation) is not str
            or _CORRELATION_PATTERN.fullmatch(self.correlation)
            is None
        ):
            raise ProviderIdentityError(
                "Invalid evidence correlation"
            )

    @property
    def from_provider_response(self) -> bool:
        return (
            self.source
            is ReferenceEvidenceSource.PROVIDER_RESPONSE
        )

    @property
    def from_verified_callback(self) -> bool:
        return (
            self.source
            is ReferenceEvidenceSource.VERIFIED_CALLBACK
        )


def require_reference_evidence(
    value,
    *,
    organization_id: uuid.UUID,
    provider_code: str,
) -> ProviderReferenceEvidence:
    """Refuse anything that is not evidence for this identity.

    Used at the boundary of the one service that writes a
    reference. It checks the type **and** the tenant and
    provider, so a genuine piece of evidence for another tenant
    is refused as firmly as a fabricated object: a caller able
    to present its own tenant's evidence against another
    tenant's attempt would be the cross-tenant attack the whole
    registry exists to prevent.
    """

    if not isinstance(value, ProviderReferenceEvidence):
        raise ProviderIdentityError(
            "Authenticated provider reference evidence required"
        )

    if value.organization_id != _require_uuid(
        organization_id,
        "organization id",
    ):
        raise ProviderIdentityError(
            "Reference evidence belongs to another organization"
        )

    if value.provider_code != provider_code:
        raise ProviderIdentityError(
            "Reference evidence names another provider"
        )

    return value
