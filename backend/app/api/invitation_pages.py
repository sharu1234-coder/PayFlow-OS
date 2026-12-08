"""The HTML screen an invitation email's link opens.

Phase 7G.30. Not under ``/dashboard``, for the reason
``app.api.auth_pages`` gives for its own four routes: whoever opens
this link may hold no session yet, so there is nothing a dashboard
dependency could authenticate against. Mounted at the top level
instead, gated the same way its sibling pages already are --
development only, checked on every request.

Reuses ``app.api.dashboard.require_dashboard_user`` for the one
request that must be authenticated
=====================================================================

``POST /invitations/accept`` needs a signed-in session before it can
decide anything, and the right answer to a missing one is exactly
what that dependency already does: redirect to ``/login?next=...``
naming this page, so a visitor signs in and lands right back here.
Importing it rather than writing a second copy means a change to
that redirect behaviour is never mistaken for a change to only one
of its two callers. ``GET`` does not use it: this page must render
something for an anonymous visitor too, which a dependency that
raises on a missing session cannot do.
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode

from fastapi import (
    APIRouter,
    Cookie,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.api.dashboard import require_dashboard_user
from app.api.dependencies import get_db
from app.core.config import get_settings
from app.core.origin_guard import safe_redirect_path
from app.models import User
from app.services.invitation_acceptance import (
    ExistingOrganizationMember,
    InvalidInvitation,
    accept_organization_invitation,
    preview_invitation,
)
from app.services.session_csrf import (
    csrf_token_for_session,
    valid_csrf_token,
)
from app.services.session_identity import get_authenticated_user
from app.web import invitation_pages as pages
from app.web.layout import apply_security_headers


router = APIRouter(tags=["Invitation pages"])

ACCEPT_PATH = "/invitations/accept"

MAX_FORM_BYTES = 2_048
FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"


def _require_enabled() -> None:
    if get_settings().app_env != "development":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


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


async def read_form(request: Request) -> dict[str, str]:
    """Parse a small bounded urlencoded form. See
    ``app.api.auth_pages.read_form``, which this mirrors: a token
    and a CSRF token are the only two fields this form ever
    carries.
    """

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
            max_num_fields=4,
        )
    except (UnicodeDecodeError, ValueError):
        return {}

    fields: dict[str, str] = {}

    for name, value in pairs:
        if len(value) > 320:
            continue

        fields.setdefault(name, value.strip())

    return fields


def _current_url(request: Request) -> str:
    path = request.url.path

    return f"{path}?{request.url.query}" if request.url.query else path


@router.get(ACCEPT_PATH, response_class=HTMLResponse)
def invitation_landing(
    request: Request,
    token: str = Query(default=""),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """A safe preview. Never consumes the invitation.

    Reads ``preview_invitation``, which takes no lock and changes
    no row -- the only function in this module allowed to mutate
    anything is the ``POST`` handler below, through
    ``accept_organization_invitation``.
    """

    _require_enabled()

    if not token:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )

    preview = preview_invitation(db, token)
    db.rollback()

    if preview is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )

    viewer = (
        get_authenticated_user(db, session_token)
        if session_token
        else None
    )
    db.rollback()

    if viewer is None:
        viewer_state = "anonymous"
        viewer_email = ""
        csrf_token = ""
    elif viewer.email.lower() != preview.email:
        viewer_state = "wrong_account"
        viewer_email = viewer.email
        csrf_token = ""
    else:
        viewer_state = "ready"
        viewer_email = viewer.email
        csrf_token = csrf_token_for_session(session_token)

    login_href = "/login?" + urlencode({
        "next": safe_redirect_path(_current_url(request)),
    })

    return _html(
        pages.invitation_landing_page(
            organization_name=preview.organization_name,
            email=preview.email,
            role=preview.role,
            status=preview.status,
            viewer_state=viewer_state,
            token=token,
            login_href=login_href,
            viewer_email=viewer_email,
            csrf_token=csrf_token,
        )
    )


@router.post(ACCEPT_PATH, response_class=HTMLResponse)
def invitation_accept(
    token: str = Query(default=""),
    form: dict = Depends(read_form),
    user: User = Depends(require_dashboard_user),
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(
        default=None,
        alias="payflow_session",
    ),
) -> Response:
    """Accept, the one request that actually can.

    ``require_dashboard_user`` has already proven there is a
    session by the time this body runs; an unauthenticated visitor
    never reaches here; see this module's own docstring for why
    ``GET`` cannot use the same dependency.

    ``token`` is a query parameter, not a form field, so that
    dependency's own redirect-to-login-and-back -- built from
    nothing but the request's URL, which for a ``POST`` has no
    body to read -- still carries it through unchanged when a
    session expires between this page loading and its form being
    submitted.
    """

    _require_enabled()

    if not token:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )

    if not valid_csrf_token(
        session_token, form.get("csrf_token", "")
    ):
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed",
        )

    try:
        # Not ``with db.begin()``: ``require_dashboard_user``
        # above has already read through this same session, which
        # autobegins a transaction on first use, so an explicit
        # non-nested ``begin()`` here would always raise
        # "A transaction is already begun on this Session."
        # ``invitations.py``'s JSON accept endpoint commits the
        # same way for the same reason.
        accepted = accept_organization_invitation(
            db,
            raw_token=token,
            accepting_user_id=user.id,
        )
        db.commit()

    except InvalidInvitation:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="That invitation is invalid or no longer "
            "available",
        ) from None

    except ExistingOrganizationMember:
        db.rollback()

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You are already a member of that "
            "organization",
        ) from None

    preview = preview_invitation(db, token)
    db.rollback()

    organization_name = (
        preview.organization_name if preview is not None else ""
    )

    return _html(
        pages.invitation_accepted_page(
            organization_name=organization_name,
            role=accepted.role,
        )
    )
