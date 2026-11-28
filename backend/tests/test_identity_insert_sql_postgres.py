"""Wire-level capture of the identity layer's emitted SQL.

DIAGNOSTIC TEST ONLY - NOT A PRIVILEGE CHANGE.

The identity privilege migration grants column-level INSERT and
UPDATE. A grant that is narrower than the SQL the application
sends breaks the application; a grant that is wider than it
needs is privilege the application does not use. This file is
the evidence for both directions: it records the statements
psycopg actually sends for every identity write path and
compares their column lists against the migration's matrix.

Safety design: every statement runs inside a transaction that is
rolled back, and the statements are recorded by an engine event
BEFORE execution, so the capture does not depend on whether a
statement would have succeeded. It runs as payflow_migrator,
because the grants under test are precisely what the runtime
role does not have yet.

This file executes no GRANT or REVOKE, applies no migration, and
commits nothing. It is skipped unless the isolated-lab opt-in
and a fresh administrator attestation are both present. It must
never run against PostgreSQL 5432.
"""

import hashlib
import os
import re
import uuid

from datetime import datetime, timedelta, timezone

import pytest

from sqlalchemy import create_engine, event, update
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

import app.models  # noqa: F401
from app.models.auth import AuthToken, UserSession
from app.models.identity import (
    AuditEvent,
    MerchantProfile,
    Organization,
    OrganizationMembership,
    User,
)
from app.models.invitations import OrganizationInvitation
from tests import _lab_target as lab
from tests.test_identity_privileges_migration import (
    RETURNING_COLUMNS,
    load as load_migration,
)


OPT_IN = "PAYFLOW_IDENTITY_SQL_TEST_DB"

# A single reference instant for one run, anchored to the
# present rather than written as a literal.
#
# This was `datetime(2026, 11, 23, 12, 0, 0)`. Nothing asserts
# that exact value -- NOW is only used to derive expiry and
# consumption timestamps -- but `user_sessions` and
# `auth_tokens` both CHECK `expires_at > created_at`, and
# `created_at` defaults to the server's now(). So on
# 2026-11-24 the literal put `NOW + 12 hours` in the past and
# the session insert began failing with 23514, a day after it
# last passed. A fixed future date would only move the problem;
# anchoring to the present removes it.
NOW = datetime.now(timezone.utc).replace(microsecond=0)

INSERT_RE = re.compile(
    r"INSERT INTO (payflow\.\w+) \(([^)]*)\)",
    re.S,
)

UPDATE_RE = re.compile(
    r"UPDATE (payflow\.\w+) SET (.*?)(?: WHERE |$)",
    re.S,
)


def _declared_database():
    try:
        return lab.declared_target()[2]
    except lab.LabUnavailable:
        return None


pytestmark = pytest.mark.skipif(
    not os.environ.get(OPT_IN)
    or os.environ.get(OPT_IN) != _declared_database(),
    reason="Explicit isolated identity-SQL opt-in required",
)


def digest():
    """A 64-character SHA-256 hex digest, as the code stores."""

    return hashlib.sha256(uuid.uuid4().bytes).hexdigest()


def audit(**overrides):
    values = {
        "organization_id": None,
        "actor_user_id": None,
        "action": "identity.probe",
        "subject_type": "user",
        "subject_id": str(uuid.uuid4()),
        "payload": {},
    }

    values.update(overrides)

    return AuditEvent(**values)


def exercise(session):
    """Mirror every identity write the services perform.

    Each block names the service it reproduces so the two can be
    compared when either changes.
    """

    # app/api/auth.py - registration
    user = User(
        email=f"probe-{uuid.uuid4().hex[:12]}@example.invalid",
        password_hash="not-a-real-hash",
        display_name="Probe Person",
    )
    session.add(user)
    session.flush()

    organization = Organization(
        name="Probe Business",
        slug=f"org-{uuid.uuid4().hex[:12]}",
    )
    session.add(organization)
    session.flush()

    membership = OrganizationMembership(
        organization_id=organization.id,
        user_id=user.id,
        role="owner",
        status="invited",
    )
    session.add(membership)

    session.add(
        MerchantProfile(
            organization_id=organization.id,
            business_name="Probe Business",
            onboarding_status="draft",
        )
    )

    session.add(
        audit(
            organization_id=organization.id,
            actor_user_id=user.id,
            action="identity.organization_registered",
            subject_type="organization",
            subject_id=str(organization.id),
            payload={"email_verification": "pending"},
        )
    )
    session.flush()

    # app/services/email_verification.py - token issuance
    token = AuthToken(
        user_id=user.id,
        purpose="email_verification",
        token_hash=digest(),
        expires_at=NOW + timedelta(hours=24),
    )
    session.add(token)
    session.flush()

    # app/services/session_auth.py - login
    user_session = UserSession(
        user_id=user.id,
        token_hash=digest(),
        expires_at=NOW + timedelta(hours=12),
    )
    session.add(user_session)
    session.add(
        audit(actor_user_id=user.id, action="identity.login")
    )
    session.flush()

    # app/services/email_verification.py - consumption
    user.email_verified_at = NOW
    token.consumed_at = NOW
    session.flush()

    session.execute(
        update(OrganizationMembership)
        .where(
            OrganizationMembership.user_id == user.id,
            OrganizationMembership.role == "owner",
            OrganizationMembership.status == "invited",
        )
        .values(status="active")
    )

    # app/services/session_identity.py - session revocation
    session.execute(
        update(UserSession)
        .where(
            UserSession.token_hash == user_session.token_hash,
            UserSession.revoked_at.is_(None),
        )
        .values(revoked_at=NOW)
    )

    # app/services/invitation_issuance.py - issue and supersede
    invitation = OrganizationInvitation(
        organization_id=organization.id,
        invited_by_user_id=user.id,
        email=f"guest-{uuid.uuid4().hex[:10]}@example.invalid",
        role="developer",
        token_hash=digest(),
        expires_at=NOW + timedelta(days=7),
    )
    session.add(invitation)
    session.flush()

    invitation.revoked_at = NOW
    session.flush()

    # app/services/invitation_acceptance.py - acceptance
    second = OrganizationInvitation(
        organization_id=organization.id,
        invited_by_user_id=user.id,
        email=f"guest-{uuid.uuid4().hex[:10]}@example.invalid",
        role="developer",
        token_hash=digest(),
        expires_at=NOW + timedelta(days=7),
    )
    session.add(second)
    session.flush()

    second.accepted_at = NOW
    second.accepted_user_id = user.id
    session.flush()

    # app/services/membership_management.py - role change
    membership.role = "admin"
    session.flush()

    # app/services/membership_revocation.py - revocation
    membership.status = "revoked"
    session.flush()


@pytest.fixture(scope="module")
def captured():
    """Every statement the identity writes emit, rolled back."""

    engine = create_engine(
        lab.role_url(lab.MIGRATOR_ROLE),
        poolclass=NullPool,
        connect_args={"connect_timeout": 10},
    )

    statements = []

    @event.listens_for(engine, "before_cursor_execute")
    def record(
        conn,
        cursor,
        statement,
        parameters,
        context,
        executemany,
    ):
        statements.append(statement)

    try:
        with engine.connect() as connection:
            lab.verify_connected_server(
                connection,
                expected_role=lab.MIGRATOR_ROLE,
            )

            try:
                with Session(
                    bind=connection,
                    expire_on_commit=False,
                    join_transaction_mode="create_savepoint",
                ) as session:
                    exercise(session)
            finally:
                connection.rollback()

        yield statements
    finally:
        event.remove(engine, "before_cursor_execute", record)
        engine.dispose()


def observed(statements, pattern):
    found = {}

    for statement in statements:
        match = pattern.search(statement)

        if match is None:
            continue

        table = match.group(1).split(".", 1)[1]

        columns = {
            part.split("=")[0].strip().strip('"')
            for part in match.group(2).split(",")
        }

        found.setdefault(table, set()).update(
            name.strip() for name in columns
        )

    return found


@pytest.fixture(scope="module")
def observed_inserts(captured):
    return observed(captured, INSERT_RE)


@pytest.fixture(scope="module")
def observed_updates(captured):
    return observed(captured, UPDATE_RE)


def matrix():
    return {
        entry.table: entry
        for entry in load_migration().IDENTITY_PRIVILEGES
    }


# --- the capture itself ---------------------------------------


def test_statements_were_captured(captured):
    assert len(captured) > 15


def test_every_identity_table_was_exercised(observed_inserts):
    assert set(observed_inserts) == {
        "users",
        "user_sessions",
        "organizations",
        "organization_memberships",
        "merchant_profiles",
        "auth_tokens",
        "organization_invitations",
        "audit_events",
    }


def test_nothing_was_committed(captured):
    for statement in captured:
        assert "COMMIT" not in statement.upper()


# --- the grants match the emitted SQL ------------------------


def test_the_insert_grants_match_the_emitted_sql(
    observed_inserts,
):
    """Neither narrower nor wider than the application needs."""

    entries = matrix()

    for table, columns in observed_inserts.items():
        assert set(entries[table].insert) == columns, table


def test_the_update_grants_match_the_emitted_sql(
    observed_updates,
):
    entries = matrix()

    for table, columns in observed_updates.items():
        assert set(entries[table].update) == columns, table


def test_no_table_emits_an_update_without_a_grant(
    observed_updates,
):
    entries = matrix()

    for table, columns in observed_updates.items():
        assert columns, table
        assert entries[table].update, table


def test_tables_with_no_update_grant_emit_no_update(
    observed_updates,
):
    for entry in load_migration().IDENTITY_PRIVILEGES:
        if entry.update:
            continue

        assert entry.table not in observed_updates, entry.table


def test_server_generated_columns_are_never_inserted(
    observed_inserts,
):
    for table, columns in observed_inserts.items():
        assert not RETURNING_COLUMNS & columns, table


def returning_columns(captured):
    """What each INSERT reads back, per table."""

    found = {}

    for statement in captured:
        if "RETURNING" not in statement:
            continue

        match = INSERT_RE.search(statement)

        if match is None:
            continue

        table = match.group(1).split(".", 1)[1]
        tail = statement.split("RETURNING", 1)[1]

        columns = {
            token.rsplit(".", 1)[1].rstrip(",")
            for token in tail.replace(",", " ").split()
            if token.startswith("payflow.")
        }

        found.setdefault(table, set()).update(columns)

    return found


def test_every_returned_column_is_covered_by_a_select_grant(
    captured,
):
    """RETURNING reads, so it needs SELECT on what it reads.

    This is what makes the deliberately narrow audit_events
    SELECT grant safe: that table reads back only id and
    created_at, which is exactly what it is granted.
    """

    module = load_migration()
    entries = matrix()

    for table, columns in returning_columns(captured).items():
        entry = entries[table]

        if entry.select is module.TABLE_WIDE:
            continue

        assert columns <= set(entry.select), (table, columns)


def test_the_audit_table_reads_back_no_content(captured):
    returned = returning_columns(captured)["audit_events"]

    assert returned == {"created_at", "id"}


def test_a_returned_column_is_always_server_generated(captured):
    """Nothing the application supplied is read back."""

    entries = matrix()

    for table, columns in returning_columns(captured).items():
        assert not columns & set(entries[table].insert), table


# --- no write reaches a table outside the matrix -------------


def test_no_identity_write_touches_a_credential_table(captured):
    for statement in captured:
        for table in (
            "provider_webhook_credentials",
            "provider_webhook_endpoints",
            "merchant_api_credentials",
            "merchant_api_credential_scopes",
        ):
            assert f"payflow.{table}" not in statement


def test_no_identity_write_touches_the_quarantine_audit(
    captured,
):
    for statement in captured:
        assert "webhook_quarantine_audit" not in statement


def test_no_delete_or_truncate_is_emitted(captured):
    for statement in captured:
        upper = statement.upper()

        assert "DELETE FROM" not in upper
        assert "TRUNCATE" not in upper


def test_the_reference_instant_is_not_in_the_past():
    """Guards against reintroducing a hardcoded date.

    `user_sessions` and `auth_tokens` both CHECK
    `expires_at > created_at` against the server's now(), so a
    literal reference instant turns this suite into a time bomb
    that passes until the date it names goes by.
    """

    assert NOW <= datetime.now(timezone.utc)
    assert NOW + timedelta(hours=12) > datetime.now(timezone.utc)
