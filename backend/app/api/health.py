"""Liveness, readiness and internal diagnostics.

Phase 7G.11 separated three things that were previously one
endpoint, because they answer different questions and have
different blast radii.

**Liveness** answers "is this process running". It must not
touch the database. A liveness probe that depends on PostgreSQL
turns a database outage into a rolling restart of every
application instance, which removes the capacity that would have
served traffic once the database recovered. So liveness is
deliberately dependency-free.

**Readiness** answers "should this instance receive traffic".
It does check the database, and returns 503 when it cannot, so
an orchestrator removes the instance from rotation without
killing it.

**Diagnostics** answers "what is this process doing". It is not
in ``PRELAUNCH_HEALTH_PATHS``, so the release gate already
refuses it with 503 outside development, and this module refuses
it again on its own. Two independent gates, because a diagnostic
surface reachable in production is a reconnaissance surface.

What none of these endpoints reveal, verified by test: the
database host, port, name, driver or version; any role name; any
credential; any configured origin, secret or key identifier; any
exception message, SQL statement or stack frame. A readiness
failure is a fixed string. The operator correlates it with the
structured log record, which carries the error class and the
correlation identifier.
"""

import logging

from fastapi import APIRouter, Response, status
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.core import metrics
from app.core.config import get_settings
from app.core.database import get_engine
from app.core.observability import current_correlation_id, log_event


router = APIRouter(
    prefix="/api/v1/health",
    tags=["Health"],
)

logger = logging.getLogger("payflow.health")

NO_STORE = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}

# The only readiness failure body. Deliberately not derived from
# the exception: a SQLAlchemy message renders the failing
# statement and, for a connection error, the connection
# parameters.
UNAVAILABLE_DETAIL = "unavailable"


@router.get("/live")
def liveness(response: Response) -> dict[str, str]:
    """The process is running. No dependency is consulted."""

    response.headers.update(NO_STORE)

    metrics.HEALTH_CHECKS.increment(kind="live", outcome="ok")

    return {
        "status": "ok",
        "service": "payflow-api",
    }


@router.get("/ready")
def readiness(response: Response) -> dict[str, str]:
    """Required dependencies are reachable."""

    response.headers.update(NO_STORE)

    try:
        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))

    except SQLAlchemyError as exc:
        metrics.HEALTH_CHECKS.increment(
            kind="ready",
            outcome="unavailable",
        )
        metrics.DATABASE_FAILURES.increment(operation="readiness")

        # The class, never the message. The correlation
        # identifier is how an operator joins this to the
        # response the probe saw.
        log_event(
            logger,
            "health.readiness.unavailable",
            level=logging.WARNING,
            outcome="unavailable",
            error_class=type(exc).__name__,
        )

        response.status_code = (
            status.HTTP_503_SERVICE_UNAVAILABLE
        )

        return {
            "status": UNAVAILABLE_DETAIL,
            "database": UNAVAILABLE_DETAIL,
        }

    metrics.HEALTH_CHECKS.increment(kind="ready", outcome="ok")

    return {
        "status": "ok",
        "database": "connected",
    }


@router.get("/diagnostics")
def diagnostics(response: Response):
    """Bounded operational counters, for development only.

    Returns the metric snapshot and nothing else. Every label
    value in it is one of the tokens declared in
    ``app/core/metrics.py``, so the snapshot cannot carry a
    tenant, payment or actor identifier even if a call site
    passed one.

    Refused outside development here as well as by the release
    gate, so removing one gate does not expose it.
    """

    response.headers.update(NO_STORE)

    if get_settings().app_env != "development":
        response.status_code = (
            status.HTTP_503_SERVICE_UNAVAILABLE
        )

        return {"status": UNAVAILABLE_DETAIL}

    return {
        "status": "ok",
        "correlation_id": current_correlation_id(),
        "metrics": metrics.snapshot(),
    }
