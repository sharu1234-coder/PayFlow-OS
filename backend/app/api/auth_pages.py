"""HTML screens for sign-in, registration and email verification.

Phase 7G.26, closing a gap in G29's namesake dashboard work: the
JSON routes under ``/api/v1/auth`` have existed since early in
the project, fully throttled and fully tested, with no screen a
browser could use. These routes render that screen. They call the
same account-creation, authentication and verification logic the
JSON routes call -- ``register_merchant_account``,
``authenticate_and_create_session``, ``consume_email_verification``,
``prepare_verification_resend`` -- and the same rate limiters,
keyed the same way, with the same ceilings. Nothing here is a
second implementation of anything; it is a second front door onto
the one that exists.

Not under ``/dashboard``
========================

Everything under that prefix assumes a signed-in session; these
four actions are how a session comes to exist, so they are
mounted at the top level instead and gated the same way their
JSON counterparts already are: development only, checked on every
request, independently of each other, because that is how
``app.api.auth`` already decided it.

No ``Form()``, for the reason ``app.api.dashboard`` gives
===========================================================

FastAPI's ``Form`` needs ``python-multipart`` for a dependency
this package does not otherwise have, and these are a handful of
short text fields. Parsed with the standard library the same way,
bounded the same way, for the same reason.

No CSRF token, for the reason ``app/web/auth_pages.py`` gives
================================================================

None of the four actions below act on an existing session, so
there is no session to fixate. See that module's docstring.
"""

from __future__ import annotations

import logging
from urllib.parse import parse_qsl

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.dependencies import get_db
from app.core import metrics
from app.core.config import get_settings
from app.core.cookie_policy import set_auth_session_cookie
from app.core.observability import log_event
from app.services.email_delivery import (
    VerificationEmailSender,
    get_verification_sender,
)
from app.services.email_verification import consume_email_verification
from app.services.login_source_throttle import (
    ClientAddressUnavailable,
    LoginSourceRateLimited,
    enforce_login_source_limit,
)
from app.services.login_throttle import (
    LoginRateLimited,
    enforce_login_attempt_limit,
    record_failed_login,
)
from app.services.merchant_registration import register_merchant_account
from app.services.session_auth import (
    SESSION_LIFETIME_SECONDS,
    authenticate_and_create_session,
)
from app.services.surface_throttle import (
    RequestRateLimited,
    RequestThrottleUnavailable,
    enforce_register_source_limit,
    enforce_resend_verification_source_limit,
    enforce_verify_email_source_limit,
    register_source_fingerprint,
    resend_verification_source_fingerprint,
    verify_email_source_fingerprint,
)
from app.services.verification_resend import prepare_verification_resend
from app.web import auth_pages as pages
from app.web.layout import apply_security_headers


router = APIRouter(tags=["Authentication pages"])

login_logger = logging.getLogger("payflow.login")

MAX_FORM_BYTES = 4_096
FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"


def _require_enabled() -> None:
    if get_settings().app_env != "development":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


async def read_form(request: Request) -> dict[str, str]:
    """Parse a bounded urlencoded form. See the module docstring."""

    declared = request.headers.get("content-length")

    if declared is not None:
        try:
            if int(declared) > MAX_FORM_BYTES:
                return {}
        except ValueError:
            return {}

    media_type = (
        request.headers.get("content-type", "")
        .split(";")[0]
        .strip()
        .lower()
    )

    if media_type != FORM_CONTENT_TYPE:
        return {}

    body = await request.body()

    if len(body) > MAX_FORM_BYTES:
        return {}

    try:
        pairs = parse_qsl(
            body.decode("utf-8"),
            keep_blank_values=True,
            strict_parsing=False,
            max_num_fields=16,
        )
    except (UnicodeDecodeError, ValueError):
        return {}

    fields: dict[str, str] = {}

    for name, value in pairs:
        if len(value) > 1024:
            continue

        fields.setdefault(name, value.strip())

    return fields


def _safe_next(value: str) -> str:
    """Refuse anything that is not a same-origin absolute path.

    Guards the one piece of the login form an attacker could
    otherwise use to build a convincing phishing redirect:
    ``//evil.example`` is scheme-relative, and anything with a
    ``:`` before the first ``/`` can be a different scheme
    entirely.
    """

    if (
        not value
        or not value.startswith("/")
        or value.startswith("//")
        or ":" in value.split("/", 1)[0]
    ):
        return "/dashboard"

    return value


def _client_host(request: Request) -> str | None:
    return request.client.host if request.client is not None else None


def _html(markup, *, code: int = 200) -> HTMLResponse:
    response = HTMLResponse(content=str(markup), status_code=code)
    apply_security_headers(response)
    return response


def _redirect(path: str) -> RedirectResponse:
    response = RedirectResponse(
        url=path,
        status_code=status.HTTP_303_SEE_OTHER,
    )
    apply_security_headers(response)
    return response


def _rate_limited(build_page, limited: RequestRateLimited) -> HTMLResponse:
    response = _html(
        build_page(), code=status.HTTP_429_TOO_MANY_REQUESTS
    )
    response.headers["Retry-After"] = str(
        max(1, int(limited.retry_after_seconds))
    )
    return response


def _unavailable(build_page) -> HTMLResponse:
    return _html(
        build_page(), code=status.HTTP_503_SERVICE_UNAVAILABLE
    )


def _source_guard(
    db: Session,
    request: Request,
    *,
    fingerprint_fn,
    enforce_fn,
    build_error_page,
):
    """The HTML-rendering sibling of ``auth._identity_source_guard``.

    Same fingerprint, same enforcement call, same fail-closed
    posture -- the only difference is the result on the unhappy
    path: a styled page with the right status code and
    ``Retry-After`` header instead of a bare ``HTTPException``,
    which is what a browser-facing route owes a person filling in
    a form rather than an API client.

    Returns an ``HTMLResponse`` to send back immediately, or
    ``None`` to mean "proceed".
    """

    try:
        fingerprint = fingerprint_fn(
            _client_host(request),
            environment=get_settings().app_env,
        )
    except ClientAddressUnavailable:
        return _unavailable(build_error_page)

    try:
        enforce_fn(db, fingerprint=fingerprint)
    except RequestRateLimited as limited:
        return _rate_limited(build_error_page, limited)
    except RequestThrottleUnavailable:
        return _unavailable(build_error_page)

    return None


# ---------------------------------------------------------------
# Registration.
# ---------------------------------------------------------------


@router.get("/register", response_class=HTMLResponse)
def register_form() -> Response:
    _require_enabled()

    return _html(pages.register_page())


def _register_error(
    *, error: str, business_name: str = "", display_name: str = "", email: str = ""
):
    return lambda: pages.register_page(
        error=error,
        business_name=business_name,
        display_name=display_name,
        email=email,
    )


@router.post("/register", response_class=HTMLResponse)
def register_submit(
    request: Request,
    form: dict = Depends(read_form),
    db: Session = Depends(get_db),
    sender: VerificationEmailSender | None = Depends(
        get_verification_sender
    ),
) -> Response:
    _require_enabled()

    business_name = form.get("business_name", "")
    display_name = form.get("display_name", "")
    email = form.get("email", "")
    password = form.get("password", "")

    guarded = _source_guard(
        db,
        request,
        fingerprint_fn=register_source_fingerprint,
        enforce_fn=enforce_register_source_limit,
        build_error_page=_register_error(
            error="Too many registrations from this connection. "
            "Try again later.",
            business_name=business_name,
            display_name=display_name,
            email=email,
        ),
    )
    if guarded is not None:
        return guarded

    normalized_name = " ".join(display_name.split())
    normalized_business = " ".join(business_name.split())

    if (
        "@" not in email
        or len(email) > 320
        or not (12 <= len(password) <= 128)
        or not normalized_name
        or len(normalized_name) > 160
        or not normalized_business
        or len(normalized_business) > 200
    ):
        db.rollback()

        return _html(
            pages.register_page(
                error="Check the form: the email must be valid, "
                "the password at least 12 characters, and the "
                "name fields filled in.",
                business_name=business_name,
                display_name=display_name,
                email=email,
            ),
            code=status.HTTP_400_BAD_REQUEST,
        )

    try:
        result = register_merchant_account(
            db,
            email=email,
            password=password,
            display_name=normalized_name,
            business_name=normalized_business,
            issue_verification=sender is not None,
        )
    except IntegrityError:
        db.rollback()

        return _html(
            pages.register_page(
                error="That email is already registered. "
                "Sign in instead, or resend the verification "
                "email if you never confirmed it.",
                business_name=business_name,
                display_name=display_name,
                email=email,
            ),
            code=status.HTTP_409_CONFLICT,
        )

    if sender is not None and result.verification_token is not None:
        try:
            sender.send_verification(
                result.email,
                result.verification_token,
            )
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "Verification email delivery failed: %s",
                type(exc).__name__,
            )

    return _html(pages.register_success_page(email=result.email))


# ---------------------------------------------------------------
# Sign-in.
# ---------------------------------------------------------------


def _record_login_outcome(outcome: str) -> None:
    metrics.LOGIN_ATTEMPTS.increment(outcome=outcome)
    log_event(login_logger, "identity.login", outcome=outcome)


@router.get("/login", response_class=HTMLResponse)
def login_form(
    next_path: str = Query(default="/dashboard", alias="next"),
) -> Response:
    _require_enabled()

    return _html(pages.login_page(next_path=_safe_next(next_path)))


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    form: dict = Depends(read_form),
    db: Session = Depends(get_db),
) -> Response:
    _require_enabled()

    email = form.get("email", "")
    password = form.get("password", "")
    next_path = _safe_next(form.get("next", "/dashboard"))

    def invalid_page():
        return pages.login_page(
            next_path=next_path,
            prefill_email=email,
            error="Invalid email or password.",
        )

    raw_session_token: str | None = None
    email_limited = False

    try:
        with db.begin():
            enforce_login_source_limit(
                db,
                client_address=_client_host(request),
                environment=get_settings().app_env,
            )

            try:
                fingerprint = enforce_login_attempt_limit(db, email)
            except LoginRateLimited:
                email_limited = True
            else:
                raw_session_token = authenticate_and_create_session(
                    db, email, password
                )

                if raw_session_token is None:
                    record_failed_login(db, fingerprint)

    except LoginSourceRateLimited as limited:
        _record_login_outcome("throttled_source")

        response = _html(
            pages.login_page(
                next_path=next_path,
                prefill_email=email,
                error="Too many sign-in attempts. Try again "
                "later.",
            ),
            code=status.HTTP_429_TOO_MANY_REQUESTS,
        )
        response.headers["Retry-After"] = "900"
        return response

    except ClientAddressUnavailable:
        _record_login_outcome("address_unavailable")

        return _unavailable(invalid_page)

    except SQLAlchemyError:
        metrics.DATABASE_FAILURES.increment(operation="login")
        _record_login_outcome("error")

        return _unavailable(invalid_page)

    if email_limited:
        _record_login_outcome("throttled_identifier")

        response = _html(invalid_page(), code=status.HTTP_429_TOO_MANY_REQUESTS)
        response.headers["Retry-After"] = "900"
        return response

    if raw_session_token is None:
        _record_login_outcome("invalid_credentials")

        return _html(invalid_page(), code=status.HTTP_401_UNAUTHORIZED)

    _record_login_outcome("succeeded")

    response = _redirect(next_path)
    set_auth_session_cookie(
        response, raw_session_token, SESSION_LIFETIME_SECONDS
    )
    return response


# ---------------------------------------------------------------
# Email verification.
# ---------------------------------------------------------------


@router.get("/verify-email", response_class=HTMLResponse)
def verify_email_form(token: str = "") -> Response:
    _require_enabled()

    if token:
        return _html(pages.verify_email_confirm_page(token=token))

    return _html(pages.verify_email_paste_page())


@router.post("/verify-email", response_class=HTMLResponse)
def verify_email_submit(
    request: Request,
    form: dict = Depends(read_form),
    db: Session = Depends(get_db),
) -> Response:
    _require_enabled()

    token = form.get("token", "")

    guarded = _source_guard(
        db,
        request,
        fingerprint_fn=verify_email_source_fingerprint,
        enforce_fn=enforce_verify_email_source_limit,
        build_error_page=lambda: pages.verify_email_paste_page(
            error="Too many attempts from this connection. Try "
            "again later."
        ),
    )
    if guarded is not None:
        return guarded

    with db.begin():
        verified = consume_email_verification(db, token)

    return _html(pages.verify_email_result_page(verified=verified))


# ---------------------------------------------------------------
# Resend verification.
# ---------------------------------------------------------------


@router.get("/resend-verification", response_class=HTMLResponse)
def resend_verification_form() -> Response:
    _require_enabled()

    return _html(pages.resend_verification_page())


@router.post("/resend-verification", response_class=HTMLResponse)
def resend_verification_submit(
    request: Request,
    form: dict = Depends(read_form),
    db: Session = Depends(get_db),
    sender: VerificationEmailSender | None = Depends(
        get_verification_sender
    ),
) -> Response:
    _require_enabled()

    email = form.get("email", "").lower()

    guarded = _source_guard(
        db,
        request,
        fingerprint_fn=resend_verification_source_fingerprint,
        enforce_fn=enforce_resend_verification_source_limit,
        build_error_page=lambda: pages.resend_verification_page(
            error="Too many requests from this connection. Try "
            "again later."
        ),
    )
    if guarded is not None:
        return guarded

    token = None

    if sender is not None:
        with db.begin():
            token = prepare_verification_resend(db, email)

    if token is not None and sender is not None:
        try:
            sender.send_verification(email, token)
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "Verification resend delivery failed: %s",
                type(exc).__name__,
            )

    # Same public response regardless of account existence,
    # verification status, cooldown or delivery outcome -- see
    # `app.services.verification_resend` and the JSON route this
    # mirrors.
    return _html(pages.resend_verification_sent_page())
