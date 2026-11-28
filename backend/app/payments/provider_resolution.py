"""Resolve a provider adapter from stored server state.

Phase 7G.15.

This is the composition root that Phase 7G.5A said was missing.
Its measurement was that ``ProviderRegistry.register_sandbox``
had **zero** callers inside ``app/``, so every adapter instance
in the system was built by test code, and an adapter identity
with no server-side origin cannot authorize anything.

This module is that origin. One function reads one row of
``payflow.provider_accounts`` and returns an adapter bound to
it. A caller cannot name a provider, choose a scenario, or
supply an account reference; all three come from the row.

Three independent gates
-----------------------

A payment can only be initiated when all of these hold, and
each is enforced in a different place so that editing one is not
enough:

1. ``app_env == "development"`` and
   ``sandbox_payment_attempts_enabled`` -- process configuration.
2. ``provider_accounts.status = 'active'`` for this tenant --
   a stored row, written by the operator through the migrator
   identity. The runtime holds ``SELECT`` and nothing else.
3. ``environment = 'sandbox'`` -- a CHECK constraint on the
   table *and* a validation in ``ProviderAccountBinding``, so a
   row naming a live environment is unstorable and, if it
   somehow existed, unusable.

The simulator's state is process-local
--------------------------------------

``SandboxPaymentProvider`` keeps its simulated provider records
in memory, which is what lets a reconciliation find the original
result of a call that timed out. Those records therefore live
for the lifetime of one process and are not shared between
workers.

That is a property of a simulator, not of the payment design,
and it is stated rather than hidden: with more than one worker,
a reconciliation may reach a worker that never saw the original
call and will correctly report an unknown outcome rather than
retrying. The adapter refuses to run outside development, so
this cannot reach a deployment.

What this module never does
---------------------------

It takes no authorization decision. Membership and RBAC are
checked by the initiation service before it is called, against
the organization the request was routed to by trusted state. A
binding says which provider account a tenant has; it does not
say who may spend through it.
"""

from __future__ import annotations

import uuid

from dataclasses import dataclass
from threading import Lock

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.payments import ProviderAccount
from app.payments.contracts import (
    CreatePaymentCommand,
    CreateRefundCommand,
    FetchPaymentCommand,
    PaymentResult,
    RefundResult,
)
from app.payments.provider_identity import (
    SANDBOX_PROVIDER_CODE,
    ProviderAccountBinding,
    ProviderIdentityError,
    ProviderReferenceEvidence,
    ReferenceEvidenceSource,
)
from app.payments.provider_registry import (
    ProviderNotAvailable,
    ProviderRegistry,
    RegistryPolicy,
)
from app.payments.sandbox_provider import SandboxScenario


class ProviderResolutionError(Exception):
    """Base error. The caller must not retry a mutation on it."""


class ProviderNotActivated(ProviderResolutionError):
    """No active provider account for this organization.

    One message for "no row", "suspended" and "sandbox
    disabled", because the distinction tells a caller which of
    those three states an organization it may not be able to see
    is in.
    """


# One registry per process, built on first use. A module-level
# object is correct here and would not be for a key or a
# session: it holds simulated provider records, which is exactly
# the state a provider would hold on its own side.
_registry: ProviderRegistry | None = None
_registry_lock = Lock()


def reset_provider_registry() -> None:
    """Discard every simulated provider record in this process.

    For tests and for a configuration change. Named rather than
    implicit, because discarding simulator state is how a
    reconciliation is made to forget an outcome, and that should
    never happen as a side effect of something else.
    """

    global _registry

    with _registry_lock:
        _registry = None


def _require_sandbox_enabled() -> None:
    settings = get_settings()

    if (
        settings.app_env != "development"
        or settings.sandbox_payment_attempts_enabled is not True
    ):
        raise ProviderNotActivated(
            "Provider payment initiation is not available"
        )


def _process_registry() -> ProviderRegistry:
    global _registry

    settings = get_settings()

    with _registry_lock:
        if _registry is None:
            _registry = ProviderRegistry(
                policy=RegistryPolicy(
                    environment=settings.app_env,
                    sandbox_enabled=(
                        settings.sandbox_payment_attempts_enabled
                    ),
                )
            )

        return _registry


@dataclass(frozen=True, slots=True)
class ProviderPaymentOutcome:
    """A provider result together with the evidence for it.

    The two are returned as one value so that a caller cannot
    hold a reference without holding the evidence that explains
    where it came from. ``result`` and ``evidence`` always name
    the same reference; ``__post_init__`` refuses anything else.
    """

    binding: ProviderAccountBinding
    result: PaymentResult
    evidence: ProviderReferenceEvidence

    def __post_init__(self) -> None:
        if not isinstance(self.binding, ProviderAccountBinding):
            raise ProviderIdentityError("Invalid binding")

        if not isinstance(self.result, PaymentResult):
            raise ProviderIdentityError("Invalid provider result")

        if not isinstance(
            self.evidence,
            ProviderReferenceEvidence,
        ):
            raise ProviderIdentityError("Invalid evidence")

        if (
            self.evidence.provider_payment_id
            != self.result.provider_payment_id
        ):
            raise ProviderIdentityError(
                "Evidence names a different provider reference"
            )

        if (
            self.evidence.organization_id
            != self.binding.organization_id
        ):
            raise ProviderIdentityError(
                "Evidence names a different organization"
            )


class AuthenticatedProvider:
    """An adapter bound to one stored provider account.

    Every operation re-checks that the command names the bound
    organization, so a command assembled for another tenant is
    refused here even if every other control had already failed.

    ``create_payment`` and ``reconcile_payment`` are the only two
    methods that produce evidence, and they are the only two
    places in ``app/`` that construct
    ``ProviderReferenceEvidence`` with
    ``PROVIDER_RESPONSE``. A test asserts that by walking the
    syntax tree.

    The refund methods deliberately produce **no** evidence and
    return the adapter's ``RefundResult`` unchanged. A refund
    reference is not a payment reference: it never reaches
    ``payment_attempts.provider_payment_id``, it is not claimed
    in the payment reference registry, and it must not satisfy
    the reference-assignment boundary. Returning payment
    evidence from a refund would hand a refund the authority to
    name a payment, so the two stay separate and the syntax-tree
    test above keeps holding.
    """

    __slots__ = ("_binding", "_delegate")

    def __init__(self, *, binding, delegate) -> None:
        if not isinstance(binding, ProviderAccountBinding):
            raise ProviderIdentityError("Invalid binding")

        self._binding = binding
        self._delegate = delegate

    @property
    def binding(self) -> ProviderAccountBinding:
        return self._binding

    @property
    def provider_code(self) -> str:
        return self._binding.provider_code

    def _check(self, command) -> None:
        if not self._binding.covers(command.organization_id):
            raise ProviderNotActivated(
                "Provider payment initiation is not available"
            )

    def _evidence(
        self,
        result: PaymentResult,
        *,
        correlation: str,
    ) -> ProviderReferenceEvidence:
        return ProviderReferenceEvidence(
            source=ReferenceEvidenceSource.PROVIDER_RESPONSE,
            organization_id=self._binding.organization_id,
            provider_code=self._binding.provider_code,
            provider_payment_id=result.provider_payment_id,
            correlation=correlation,
        )

    def create_payment(
        self,
        command: CreatePaymentCommand,
    ) -> ProviderPaymentOutcome:
        """Ask the provider to create one payment.

        Raises ``ProviderError`` unchanged, so the caller decides
        recovery through ``choose_provider_recovery`` rather than
        receiving a decision taken here.
        """

        if not isinstance(command, CreatePaymentCommand):
            raise TypeError("Expected CreatePaymentCommand")

        self._check(command)

        result = self._delegate.create_payment(command)

        return ProviderPaymentOutcome(
            binding=self._binding,
            result=result,
            evidence=self._evidence(
                result,
                correlation=command.idempotency_key,
            ),
        )

    def reconcile_payment(
        self,
        command: CreatePaymentCommand,
    ) -> ProviderPaymentOutcome | None:
        """Look up the original result of an earlier request.

        A read. It creates nothing, so it is the only safe thing
        to do after an ambiguous create: ``None`` means this
        process has no record of the call, and
        ``sandbox_provider`` is explicit that absence is **not**
        proof that money did not move. The caller must therefore
        not translate ``None`` into permission to create again,
        and ``payment_initiation`` does not.
        """

        if not isinstance(command, CreatePaymentCommand):
            raise TypeError("Expected CreatePaymentCommand")

        self._check(command)

        result = self._delegate.reconcile_payment(command)

        if result is None:
            return None

        return ProviderPaymentOutcome(
            binding=self._binding,
            result=result,
            evidence=self._evidence(
                result,
                correlation=command.idempotency_key,
            ),
        )

    def fetch_payment(
        self,
        command: FetchPaymentCommand,
    ) -> PaymentResult:
        """Read one payment's provider-side state.

        Returns no evidence, deliberately: a fetch is performed
        with a reference we already hold, so it can confirm a
        state and cannot originate a reference.
        """

        if not isinstance(command, FetchPaymentCommand):
            raise TypeError("Expected FetchPaymentCommand")

        self._check(command)

        return self._delegate.fetch_payment(command)

    def create_refund(
        self,
        command: CreateRefundCommand,
    ) -> RefundResult:
        """Ask the provider to refund part or all of a payment.

        Raises ``ProviderError`` unchanged, so the caller decides
        recovery through ``choose_provider_recovery`` rather than
        receiving a decision taken here -- the same contract
        ``create_payment`` offers.

        Returns no ``ProviderReferenceEvidence``. See the class
        docstring: a refund reference may not acquire the
        authority a payment reference carries.
        """

        if not isinstance(command, CreateRefundCommand):
            raise TypeError("Expected CreateRefundCommand")

        self._check(command)

        return self._delegate.create_refund(command)

    def reconcile_refund(
        self,
        command: CreateRefundCommand,
    ) -> RefundResult | None:
        """Look up the original result of an earlier refund.

        A read. It creates nothing, so it is the only safe thing
        to do after an ambiguous ``create_refund``. ``None``
        means this process has no record of the call, and that is
        **not** proof that money did not move -- so a caller must
        not turn it into permission to refund again, and
        ``app/services/refunds.py`` does not.
        """

        if not isinstance(command, CreateRefundCommand):
            raise TypeError("Expected CreateRefundCommand")

        self._check(command)

        return self._delegate.reconcile_refund(command)


def read_provider_account(
    db: Session,
    *,
    organization_id: uuid.UUID,
) -> ProviderAccountBinding:
    """Read one tenant's active provider account.

    Tenant-qualified in the statement, not after it. The table is
    also under the row-level-security tenant policy, so a read
    without a bound tenant context returns nothing and this
    raises -- forgetting to bind fails closed.
    """

    if (
        not isinstance(organization_id, uuid.UUID)
        or organization_id.int == 0
    ):
        raise ProviderResolutionError(
            "Valid organization id required"
        )

    row = db.execute(
        select(
            ProviderAccount.organization_id,
            ProviderAccount.provider_code,
            ProviderAccount.provider_account_ref,
            ProviderAccount.environment,
            ProviderAccount.status,
            ProviderAccount.payment_scenario,
            ProviderAccount.refund_scenario,
        ).where(
            ProviderAccount.organization_id == organization_id,
            ProviderAccount.provider_code
            == SANDBOX_PROVIDER_CODE,
        )
    ).one_or_none()

    if row is None or row.status != "active":
        raise ProviderNotActivated(
            "Provider payment initiation is not available"
        )

    return ProviderAccountBinding(
        organization_id=row.organization_id,
        provider_code=row.provider_code,
        provider_account_ref=row.provider_account_ref,
        environment=row.environment,
    )


def resolve_payment_provider(
    db: Session,
    *,
    organization_id: uuid.UUID,
) -> AuthenticatedProvider:
    """Return the adapter this tenant is activated for.

    Reads the stored account first and the process registry
    second, so an organization with no active account never
    causes a simulator to be constructed for it.
    """

    _require_sandbox_enabled()

    binding = read_provider_account(
        db,
        organization_id=organization_id,
    )

    row = db.execute(
        select(
            ProviderAccount.payment_scenario,
            ProviderAccount.refund_scenario,
        ).where(
            ProviderAccount.organization_id == organization_id,
            ProviderAccount.provider_code
            == binding.provider_code,
        )
    ).one()

    try:
        delegate = _process_registry().ensure_sandbox(
            organization_id=binding.organization_id,
            payment_scenario=SandboxScenario(
                row.payment_scenario
            ),
            refund_scenario=SandboxScenario(row.refund_scenario),
        )

    except (ProviderNotAvailable, ValueError):
        # ValueError covers a stored scenario this build does not
        # define, which can only happen if the CHECK constraint
        # and the enum have drifted. Either way the provider is
        # unusable, and guessing a default would be choosing the
        # tenant's provider behaviour on their behalf.
        raise ProviderNotActivated(
            "Provider payment initiation is not available"
        ) from None

    return AuthenticatedProvider(
        binding=binding,
        delegate=delegate,
    )
