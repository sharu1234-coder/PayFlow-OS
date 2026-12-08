"""Disabled PayFlow reference-assignment service boundary.

Reference ownership is NOT enabled.

The pure assignment policy is not authorization. This module
must remain fail-closed until trusted system provenance,
database permissions, transactional locking and compatibility
have all been independently implemented and verified.

No caller-controlled principal, tenant identifier, role string,
boolean or payment reference is sufficient authorization.

No database access, provider calls, financial writes, transaction
commits, refunds, webhook dispositions or worker activation.
"""

from typing import NoReturn
from uuid import UUID

from app.payments.reference_assignment_policy import (
    ReferenceIdentity,
)


class ReferenceAssignmentUnavailable(RuntimeError):
    """Trusted reference assignment has not been enabled."""


def assign_sandbox_payment_reference(
    db: object,
    *,
    organization_id: UUID,
    attempt_id: UUID,
    target: ReferenceIdentity,
    expected_previous: ReferenceIdentity | None = None,
) -> NoReturn:
    """Fail closed regardless of inputs or execution environment.

    The parameters describe a future interface, not authority.
    A separate trusted application service and database-enforced
    boundary are required before any assignment can execute.

    Do not interpret merchant RBAC payments.create as permission
    to assign a provider-issued payment reference.
    """

    raise ReferenceAssignmentUnavailable(
        "Trusted reference assignment remains disabled"
    )
