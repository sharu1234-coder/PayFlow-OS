"""Checkout session lifecycle.

Phase 7G.16, item 5. The caller owns the transaction: nothing here
commits or rolls back, with one exception noted on
``complete_checkout_session``.

Writes use explicit Core statements with pinned column lists
rather than ORM object mutation, for the reason the credential
service gives: column-level ``INSERT`` and ``UPDATE`` privileges
can only be relied upon if the emitted column list is known
exactly, and an ORM flush emits whichever attributes happen to be
loaded. A test compiles these statements and compares their
columns with what migration ``c5d9b02e8a14`` grants.

The four operations
-------------------

``create_checkout_session``
    Requires ``payments.create`` for a merchant user or an API
    credential. Supersedes any open session on the same order --
    see below. Returns the token exactly once.

``resolve_checkout_session``
    Takes a presented token and nothing else. Returns a
    ``CheckoutSessionPrincipal`` and a snapshot, or refuses. This
    is the only authentication a payer performs, and it performs
    **no write**, so rendering a checkout page cannot change
    state.

``complete_checkout_session``
    Records which attempt a session produced.

``list_checkout_sessions`` / ``read_checkout_session``
    Merchant-facing reads, tenant-scoped, never carrying a digest.

Why creating supersedes instead of refusing
-------------------------------------------

``uq_checkout_sessions_one_open_per_order`` permits one open
session per order. A merchant who has lost a checkout link, or
whose payer never arrived, wants a new one; refusing until they
cancel the old one would be a worse product and would teach
integrators to catch and ignore a 409.

So creating a session cancels any open sibling **in the same
transaction**, which means:

- the unique index never observes two open rows, so it is a real
  guarantee rather than a race, and
- the previous URL stops working the moment a replacement exists,
  which is strictly safer than two live links for one amount.

Why there is no decoy comparison here
-------------------------------------

``merchant_api_authentication`` compares against a fixed decoy
digest when no credential row matches, because an API key's
*locator* is public: an attacker can present a real locator with a
wrong secret and must not learn, from the timing, whether that
locator exists.

A checkout token has no public part. The whole 256-bit string is
secret and the lookup is by its digest, so there is no probe to
equalize: to measure the difference between "found" and "not
found" an attacker would already need the token. Adding a decoy
here would be ceremony that implies a threat this shape does not
have.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.tenant_context import bind_tenant
from app.models import payment_audit as audit_vocabulary
from app.models.payments import CheckoutSession, PaymentOrder
from app.payments.checkout_policy import (
    DEFAULT_LIFETIME_MINUTES,
    CheckoutPolicyError,
    GeneratedCheckoutToken,
    checkout_token_digest,
    generate_checkout_token,
    is_checkout_token,
    plan_checkout_expiry,
    validate_return_url,
)
from app.services import payment_audit
from app.services.payment_principals import (
    CheckoutSessionPrincipal,
    MerchantApiPrincipal,
    MerchantUserPrincipal,
    PrincipalDenied,
    authorize_principal,
)


__all__ = [
    "CREATE_PERMISSION",
    "PAYABLE_STATUS",
    "READ_PERMISSION",
    "RESOLVABLE_STATUSES",
    "SESSION_INSERT_COLUMNS",
    "SESSION_UPDATE_COLUMNS",
    "CheckoutAccessDenied",
    "CheckoutNotFound",
    "CheckoutOrderUnavailable",
    "CheckoutRejected",
    "CheckoutServiceError",
    "CheckoutSessionSummary",
    "CheckoutUnavailable",
    "IssuedCheckoutSession",
    "ResolvedCheckout",
    "attempt_idempotency_key",
    "cancel_checkout_session",
    "complete_checkout_session",
    "create_checkout_session",
    "database_now",
    "list_checkout_sessions",
    "read_checkout_session",
    "resolve_checkout_session",
]


CREATE_PERMISSION = "payments.create"
READ_PERMISSION = "payments.read"

# The exact column list the issuing INSERT emits, matching
# migration c5d9b02e8a14's INSERT grant.
SESSION_INSERT_COLUMNS = (
    "id",
    "organization_id",
    "order_id",
    "session_token_sha256",
    "status",
    "created_at",
    "expires_at",
    "created_via",
    "created_by_user_id",
    "created_by_key_identifier",
    "return_url",
)

# The only three columns any statement here updates.
SESSION_UPDATE_COLUMNS = (
    "status",
    "completed_at",
    "attempt_id",
)

# An order in any other state cannot accept a new checkout link:
# `paid` is done and `cancelled` is withdrawn.
PAYABLE_ORDER_STATUS = "open"

MAX_SESSIONS_LISTED = 50


class CheckoutServiceError(Exception):
    """Base error; the caller is responsible for rollback."""


class CheckoutAccessDenied(CheckoutServiceError):
    """This principal may not act on this tenant's checkouts."""


class CheckoutNotFound(CheckoutServiceError):
    """No such session inside the authorized tenant.

    Also raised for a presented token that is malformed, unknown,
    spent, cancelled or past its moment. A payer learns only that
    the link does not work, because the differences are not theirs
    to know and would let someone probe which tokens once existed.
    """


class CheckoutOrderUnavailable(CheckoutServiceError):
    """The order cannot accept a checkout session."""


class CheckoutRejected(CheckoutServiceError):
    """The request describes a session that may not be created."""


class CheckoutUnavailable(CheckoutServiceError):
    """Hosted checkout is not enabled in this build."""


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class IssuedCheckoutSession:
    """A new session, including its one-time token.

    The token is in this object and in the response of the request
    that created it. Nothing persists it, so re-disclosure is
    impossible by construction rather than by policy, and repr is
    redacted so a traceback cannot leak a working checkout URL.
    """

    id: uuid.UUID
    organization_id: uuid.UUID
    order_id: uuid.UUID
    status: str
    created_at: datetime
    expires_at: datetime
    created_via: str
    return_url: str | None
    token: str
    superseded: int

    def __repr__(self) -> str:
        return (
            "IssuedCheckoutSession("
            f"id={self.id!r}, "
            f"order_id={self.order_id!r}, "
            "token=<redacted, shown once>"
            ")"
        )


@dataclass(frozen=True, slots=True)
class CheckoutSessionSummary:
    """A session as safely shown to an authorized merchant user.

    Carries no token and no digest. A digest is authentication
    material and has no business in a dashboard response.
    """

    id: uuid.UUID
    organization_id: uuid.UUID
    order_id: uuid.UUID
    status: str
    created_at: datetime
    expires_at: datetime
    completed_at: datetime | None
    attempt_id: uuid.UUID | None
    created_via: str
    created_by_user_id: uuid.UUID | None
    created_by_key_identifier: str | None
    return_url: str | None
    expired: bool


#: Statuses a presented token still resolves for.
#:
#: ``open`` is payable. ``completed`` is not, and resolves anyway
#: so the payer can see the receipt for the payment they just
#: made: expiry bounds the window in which someone may *pay*, not
#: the window in which they may see *what happened*. A session
#: that was cancelled, superseded or left to expire unpaid is a
#: dead link and resolves for nothing.
RESOLVABLE_STATUSES = ("open", "completed")

PAYABLE_STATUS = "open"


@dataclass(frozen=True, slots=True)
class ResolvedCheckout:
    """What a valid presented token resolves to.

    ``principal`` is narrow authority: one tenant, one order, two
    operations. It is produced here and nowhere else, which is why
    a test asserts ``CheckoutSessionPrincipal`` is constructed in
    exactly one module.

    ``payable`` is the field a caller branches on. A completed
    session resolves but is not payable, and the distinction is
    carried here rather than re-derived from ``status`` at each
    call site.
    """

    principal: CheckoutSessionPrincipal
    session_id: uuid.UUID
    organization_id: uuid.UUID
    order_id: uuid.UUID
    expires_at: datetime
    return_url: str | None
    status: str
    payable: bool


def _validate_uuid(value, label: str) -> None:
    if not isinstance(value, uuid.UUID) or value.int == 0:
        raise ValueError(f"Valid {label} UUID required")


def _require_enabled() -> None:
    settings = get_settings()

    if (
        settings.app_env != "development"
        or settings.sandbox_payment_attempts_enabled is not True
    ):
        raise CheckoutUnavailable(
            "Hosted checkout is not enabled"
        )


def _transaction_now(db: Session) -> datetime:
    """Read the database clock.

    A checkout window is derived from one authority, so an
    application host with a skewed clock cannot mint a session
    that outlives its intended life or is born already expired.
    """

    moment = db.scalar(select(func.now()))

    if not isinstance(moment, datetime) or moment.tzinfo is None:
        raise CheckoutUnavailable("Database time is unavailable")

    return moment


def database_now(db: Session) -> datetime:
    """The database clock, for a caller that needs to render it.

    The checkout page shows how long a link has left, which is a
    comparison against the same clock the expiry was derived from.
    Exported so a route does not have to reach for a private name
    or open a second notion of "now".
    """

    return _transaction_now(db)


def attempt_idempotency_key(session_id: uuid.UUID) -> str:
    """The one idempotency key a given checkout session may use.

    Derived from the session rather than supplied, which is the
    property that makes the hosted checkout page safe to submit
    twice: every POST for one session carries the same key, so the
    existing attempt-idempotency machinery answers the second one
    with the first one's outcome instead of starting a second
    payment.

    A payer who double-clicks, refreshes mid-request, or whose
    browser retries the POST therefore cannot produce two attempts
    -- and neither can anyone who replays the form.
    """

    _validate_uuid(session_id, "checkout session")

    # 35 characters: inside KEY_PATTERN's 10..128 and matching its
    # [A-Za-z0-9_-] vocabulary.
    return f"cs_{session_id.hex}"


def _authorize(
    db: Session,
    *,
    principal,
    organization_id: uuid.UUID,
    permission: str,
    order_id: uuid.UUID | None = None,
) -> object:
    try:
        return authorize_principal(
            db,
            principal=principal,
            organization_id=organization_id,
            permission=permission,
            order_id=order_id,
        )
    except PrincipalDenied:
        raise CheckoutAccessDenied(
            "Checkout access is not permitted"
        ) from None


def _creator_columns(actor, principal) -> dict:
    """Which of the two creator columns this path populates.

    The CHECK constraint requires exactly one, matching
    ``created_via``. Deriving both from the principal here means a
    route cannot pass a user id on the API path by mistake.
    """

    if isinstance(principal, MerchantUserPrincipal):
        return {
            "created_via": "dashboard",
            "created_by_user_id": principal.user_id,
            "created_by_key_identifier": None,
        }

    if isinstance(principal, MerchantApiPrincipal):
        return {
            "created_via": "api",
            "created_by_user_id": None,
            "created_by_key_identifier": principal.key_identifier,
        }

    # A checkout session cannot create another checkout session.
    # Authorization would already have refused -- CHECKOUT_
    # PERMISSIONS does not widen -- so reaching here is a
    # programming error.
    raise TypeError(
        "A checkout session cannot be created by this principal"
    )


def _read_payable_order(
    db: Session,
    *,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
):
    """The order, if it exists in this tenant and can be paid.

    Read with the tenant context bound, so the row-level-security
    policy on ``payment_orders`` is a second filter beside the
    predicate.
    """

    row = db.execute(
        select(
            PaymentOrder.id,
            PaymentOrder.organization_id,
            PaymentOrder.merchant_order_reference,
            PaymentOrder.amount_minor_units,
            PaymentOrder.currency,
            PaymentOrder.status,
        ).where(
            PaymentOrder.organization_id == organization_id,
            PaymentOrder.id == order_id,
        )
    ).one_or_none()

    if row is None:
        # Reported as "not found" rather than "forbidden", for the
        # same reason the status service does: the two answers must
        # not let a caller map another tenant's identifiers.
        raise CheckoutNotFound("Payment order not found")

    if row.status != PAYABLE_ORDER_STATUS:
        raise CheckoutOrderUnavailable(
            "This order cannot accept a checkout session"
        )

    return row


def _supersede_open_sessions(
    db: Session,
    *,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
) -> int:
    """Cancel any open session on this order. Returns how many.

    Runs in the caller's transaction, before the INSERT, so the
    partial unique index is never asked to hold two open rows.
    """

    result = db.execute(
        update(CheckoutSession)
        .where(
            CheckoutSession.organization_id == organization_id,
            CheckoutSession.order_id == order_id,
            CheckoutSession.status == "open",
        )
        .values(status="cancelled")
    )

    return result.rowcount or 0


def create_checkout_session(
    db: Session,
    *,
    principal,
    organization_id: uuid.UUID,
    order_id: uuid.UUID,
    lifetime_minutes: int = DEFAULT_LIFETIME_MINUTES,
    return_url: str | None = None,
) -> IssuedCheckoutSession:
    """Mint one checkout session inside the caller's transaction.

    The returned token is the only copy that will ever exist.
    """

    _validate_uuid(organization_id, "organization")
    _validate_uuid(order_id, "order")

    _require_enabled()

    actor = _authorize(
        db,
        principal=principal,
        organization_id=organization_id,
        permission=CREATE_PERMISSION,
        order_id=order_id,
    )

    creator = _creator_columns(actor, principal)

    settings = get_settings()

    try:
        clean_return_url = validate_return_url(
            return_url,
            allow_loopback=settings.app_env == "development",
        )
    except CheckoutPolicyError as error:
        raise CheckoutRejected(str(error)) from None

    bind_tenant(db, organization_id)

    order = _read_payable_order(
        db,
        organization_id=organization_id,
        order_id=order_id,
    )

    created_at = _transaction_now(db)

    try:
        expires_at = plan_checkout_expiry(
            created_at,
            lifetime_minutes,
        )
    except CheckoutPolicyError as error:
        raise CheckoutRejected(str(error)) from None

    superseded = _supersede_open_sessions(
        db,
        organization_id=organization_id,
        order_id=order_id,
    )

    material: GeneratedCheckoutToken = generate_checkout_token()

    session_id = uuid.uuid4()

    statement = insert(CheckoutSession).values(
        id=session_id,
        organization_id=organization_id,
        order_id=order_id,
        session_token_sha256=material.digest,
        status="open",
        created_at=created_at,
        expires_at=expires_at,
        return_url=clean_return_url,
        **creator,
    )

    try:
        db.execute(statement)
        db.flush()
    except IntegrityError:
        # A digest collision is a 2^-128 event; anything else here
        # means a CHECK and this module disagree, which is not a
        # client error worth describing.
        raise CheckoutServiceError(
            "Checkout session could not be created"
        ) from None

    # Mandatory audit, in the caller's transaction, so the session
    # and the record of who created it commit together or not at
    # all. The token is not recorded: an audit row that carried a
    # working checkout URL would turn the audit trail into a
    # payment instrument.
    payment_audit.record_event(
        db,
        organization_id=organization_id,
        event_type=audit_vocabulary.CHECKOUT_SESSION_CREATED,
        subject_type=audit_vocabulary.SUBJECT_PAYMENT_ORDER,
        subject_id=order_id,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        outcome=audit_vocabulary.OUTCOME_SUCCEEDED,
        event_metadata={
            "checkout_session_id": str(session_id),
            "created_via": creator["created_via"],
            "currency": order.currency,
            "amount_minor_units": order.amount_minor_units,
            "lifetime_minutes": lifetime_minutes,
            "superseded_open_sessions": superseded,
            "has_return_url": clean_return_url is not None,
        },
    )

    return IssuedCheckoutSession(
        id=session_id,
        organization_id=organization_id,
        order_id=order_id,
        status="open",
        created_at=created_at,
        expires_at=expires_at,
        created_via=creator["created_via"],
        return_url=clean_return_url,
        token=material.token,
        superseded=superseded,
    )


def resolve_checkout_session(
    db: Session,
    *,
    token: str,
) -> ResolvedCheckout:
    """Authenticate a presented checkout token.

    Performs **no write**. A page render must not be able to
    change payment state, and lazy expiry marking would make every
    GET a write -- which would also mean a crawler following a
    stale link could alter a row.

    The tenant is read out of the matched row. It is never
    compared against anything a caller supplied, because there is
    nothing for a caller to supply: this function takes one
    argument.
    """

    _require_enabled()

    if not is_checkout_token(token):
        raise CheckoutNotFound("Checkout session not found")

    digest = checkout_token_digest(token)

    row = db.execute(
        select(
            CheckoutSession.id,
            CheckoutSession.organization_id,
            CheckoutSession.order_id,
            CheckoutSession.status,
            CheckoutSession.expires_at,
            CheckoutSession.return_url,
        ).where(
            CheckoutSession.session_token_sha256 == digest
        )
    ).one_or_none()

    if row is None:
        raise CheckoutNotFound("Checkout session not found")

    if row.status not in RESOLVABLE_STATUSES:
        raise CheckoutNotFound("Checkout session not found")

    payable = row.status == PAYABLE_STATUS

    # Expiry is checked only for a session that is still open.
    # A completed session is past the point expiry protects: the
    # payment was made inside the window, and refusing to show
    # the receipt afterwards would tell someone who had just paid
    # that their link was dead.
    if payable and row.expires_at <= _transaction_now(db):
        raise CheckoutNotFound("Checkout session not found")

    return ResolvedCheckout(
        principal=CheckoutSessionPrincipal(
            organization_id=row.organization_id,
            checkout_session_id=row.id,
            order_id=row.order_id,
        ),
        session_id=row.id,
        organization_id=row.organization_id,
        order_id=row.order_id,
        expires_at=row.expires_at,
        return_url=row.return_url,
        status=row.status,
        payable=payable,
    )


def complete_checkout_session(
    db: Session,
    *,
    organization_id: uuid.UUID,
    session_id: uuid.UUID,
    attempt_id: uuid.UUID,
) -> bool:
    """Record which attempt a session produced.

    Returns ``True`` when this call closed the session and
    ``False`` when it was already closed, which a caller retrying
    after a failed commit should treat as success.

    Takes no principal. The authority for this write is that the
    caller has just completed an initiation for this exact session,
    which it could only do by resolving the token first. Adding a
    principal parameter would invite a route to pass one that had
    not resolved a token.

    The tenant context IS bound, and it has to be. The session
    table is not under the policy, so the UPDATE below would not
    need it -- but the audit row this writes goes to
    ``payment_audit_events``, which has been under the tenant
    policy since Phase 7G.12. Without a bound context that INSERT
    is refused with ``insufficient_privilege``, the whole call
    fails, and because the caller deliberately swallows a failure
    here the session would silently stay ``open`` for a payment
    that had completed.

    That is not hypothetical: it is exactly what happened on the
    first run of ``test_the_complete_merchant_journey``, and it is
    the failure mode ``tenant_context.MissingTenantContext``
    documents -- a missing binding that produces a plausible
    wrong answer rather than an error.

    Binding is legitimate here because the organization was
    established by the token the caller resolved, which is the
    same provenance the webhook ingest path uses.
    """

    _validate_uuid(organization_id, "organization")
    _validate_uuid(session_id, "checkout session")
    _validate_uuid(attempt_id, "attempt")

    bind_tenant(db, organization_id)

    completed_at = _transaction_now(db)

    result = db.execute(
        update(CheckoutSession)
        .where(
            CheckoutSession.organization_id == organization_id,
            CheckoutSession.id == session_id,
            CheckoutSession.status == "open",
        )
        .values(
            status="completed",
            completed_at=completed_at,
            attempt_id=attempt_id,
        )
    )

    if result.rowcount != 1:
        return False

    # The payer's action, recorded. Until Phase 7G.16 fixed this,
    # nothing in the audit trail said that an anonymous holder of
    # a valid checkout token had paid: the attempt's facts are
    # attributed to the provider, correctly, and no row carried
    # the payer at all.
    #
    # `actor_id` is None. There is no identity to record, and
    # recording the merchant who created the link -- or the API
    # key that created it -- would be a convenient fiction in the
    # artifact that settles disputes.
    payment_audit.record_event(
        db,
        organization_id=organization_id,
        event_type=audit_vocabulary.CHECKOUT_SESSION_COMPLETED,
        subject_type=audit_vocabulary.SUBJECT_PAYMENT_ATTEMPT,
        subject_id=attempt_id,
        actor_type=audit_vocabulary.ACTOR_ANONYMOUS,
        actor_id=None,
        outcome=audit_vocabulary.OUTCOME_SUCCEEDED,
        event_metadata={
            "checkout_session_id": str(session_id),
            "attempt_id": str(attempt_id),
        },
    )

    db.flush()

    return True


def cancel_checkout_session(
    db: Session,
    *,
    principal,
    organization_id: uuid.UUID,
    session_id: uuid.UUID,
) -> None:
    """Withdraw an open session. The URL stops working at once."""

    _validate_uuid(organization_id, "organization")
    _validate_uuid(session_id, "checkout session")

    _require_enabled()

    actor = _authorize(
        db,
        principal=principal,
        organization_id=organization_id,
        permission=CREATE_PERMISSION,
    )

    # For the audit row below, which is under the tenant policy.
    # See `complete_checkout_session` for what goes wrong without
    # this.
    bind_tenant(db, organization_id)

    result = db.execute(
        update(CheckoutSession)
        .where(
            CheckoutSession.organization_id == organization_id,
            CheckoutSession.id == session_id,
            CheckoutSession.status == "open",
        )
        .values(status="cancelled")
    )

    if result.rowcount != 1:
        # Either it is not in this tenant or it was not open. The
        # two are not distinguished.
        raise CheckoutNotFound("Checkout session was not cancelled")

    payment_audit.record_event(
        db,
        organization_id=organization_id,
        event_type=audit_vocabulary.CHECKOUT_SESSION_CANCELLED,
        subject_type=audit_vocabulary.SUBJECT_PAYMENT_ORDER,
        subject_id=None,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        outcome=audit_vocabulary.OUTCOME_SUCCEEDED,
        event_metadata={
            "checkout_session_id": str(session_id),
        },
    )

    db.flush()


def _summary(row, *, now: datetime) -> CheckoutSessionSummary:
    return CheckoutSessionSummary(
        id=row.id,
        organization_id=row.organization_id,
        order_id=row.order_id,
        status=row.status,
        created_at=row.created_at,
        expires_at=row.expires_at,
        completed_at=row.completed_at,
        attempt_id=row.attempt_id,
        created_via=row.created_via,
        created_by_user_id=row.created_by_user_id,
        created_by_key_identifier=row.created_by_key_identifier,
        return_url=row.return_url,
        # Derived, not stored. An open session past its moment is
        # dead in effect, and a merchant should see that rather
        # than a status that says otherwise.
        expired=(
            row.status == "open" and row.expires_at <= now
        ),
    )


# The columns a merchant may see. `session_token_sha256` is
# deliberately absent, and a test asserts it never appears in any
# selected column list in this module.
_SUMMARY_COLUMNS = (
    CheckoutSession.id,
    CheckoutSession.organization_id,
    CheckoutSession.order_id,
    CheckoutSession.status,
    CheckoutSession.created_at,
    CheckoutSession.expires_at,
    CheckoutSession.completed_at,
    CheckoutSession.attempt_id,
    CheckoutSession.created_via,
    CheckoutSession.created_by_user_id,
    CheckoutSession.created_by_key_identifier,
    CheckoutSession.return_url,
)


def list_checkout_sessions(
    db: Session,
    *,
    principal,
    organization_id: uuid.UUID,
    order_id: uuid.UUID | None = None,
) -> tuple[CheckoutSessionSummary, ...]:
    """One tenant's sessions, newest first, without any digest."""

    _validate_uuid(organization_id, "organization")

    _require_enabled()

    _authorize(
        db,
        principal=principal,
        organization_id=organization_id,
        permission=READ_PERMISSION,
        order_id=order_id,
    )

    statement = (
        select(*_SUMMARY_COLUMNS)
        .where(
            CheckoutSession.organization_id == organization_id
        )
        .order_by(CheckoutSession.created_at.desc())
        .limit(MAX_SESSIONS_LISTED)
    )

    if order_id is not None:
        _validate_uuid(order_id, "order")

        statement = statement.where(
            CheckoutSession.order_id == order_id
        )

    now = _transaction_now(db)

    return tuple(
        _summary(row, now=now)
        for row in db.execute(statement).all()
    )


def read_checkout_session(
    db: Session,
    *,
    principal,
    organization_id: uuid.UUID,
    session_id: uuid.UUID,
) -> CheckoutSessionSummary:
    """One session, by identifier, inside the authorized tenant."""

    _validate_uuid(organization_id, "organization")
    _validate_uuid(session_id, "checkout session")

    _require_enabled()

    _authorize(
        db,
        principal=principal,
        organization_id=organization_id,
        permission=READ_PERMISSION,
    )

    row = db.execute(
        select(*_SUMMARY_COLUMNS).where(
            CheckoutSession.organization_id == organization_id,
            CheckoutSession.id == session_id,
        )
    ).one_or_none()

    if row is None:
        raise CheckoutNotFound("Checkout session not found")

    return _summary(row, now=_transaction_now(db))
