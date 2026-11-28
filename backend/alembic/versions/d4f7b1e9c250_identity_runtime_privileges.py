"""Grant the identity layer its runtime privileges.

Phase 7G.5B.

Until this migration, a database built only from the migration
chain could not run the application. The payment, inbox and
credential tables carried explicit grants, but the identity and
audit layer carried none, so ``payflow_runtime`` held no
privilege at all on users, sessions, organizations, memberships,
profiles, tokens, invitations or audit events. Those privileges
existed only in a hand-configured development database and were
not reproducible from source.

Every privilege below was derived from the SQL the application
actually emits, captured at the wire against PostgreSQL 18 in
the isolated lab with every statement rolled back. Nothing here
is a blanket grant: each INSERT and UPDATE names columns, and a
table gets table-wide SELECT only where the application reads
the table.

Three deliberate restrictions are worth naming.

``audit_events`` is append-only AND unreadable. The application
never queries it; the audit guard inspects pending objects in
the session, not stored rows. So the runtime role receives
INSERT on the six columns it writes and SELECT on only ``id``
and ``created_at``, which the ORM reads back through RETURNING.
It receives no UPDATE and no DELETE, so a stored audit event
cannot be altered or removed by the application, and audit
history cannot be read back out through the application's own
database account.

``webhook_quarantine_audit`` receives nothing. No application
code writes or reads it; it belongs to the quarantine worker,
which is dormant. Granting it anything now would create a
privilege with no caller.

``provider_webhook_credentials`` is untouched. The zero-runtime-
privilege policy proven in Phase 7G.5A stands, and this
migration neither names nor grants that table.

No DELETE, TRUNCATE, REFERENCES or TRIGGER privilege is granted
on any table. No role is created, altered or granted membership,
and no privilege-elevating function is defined. A repository-wide
test asserts the absence of definer-rights functions, so this
file deliberately avoids naming that construct even in prose.
"""

from typing import NamedTuple

from alembic import op


revision = "d4f7b1e9c250"
down_revision = "c3a8f17d6b24"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
RUNTIME_ROLE = "payflow_runtime"

# Sentinel meaning "the application reads this table, so grant
# SELECT at table level rather than naming columns".
TABLE_WIDE = "TABLE_WIDE"


class TablePrivileges(NamedTuple):
    """One table's runtime privilege grant.

    ``select`` is either TABLE_WIDE or an explicit column tuple.
    ``insert`` and ``update`` are always explicit column tuples;
    an empty tuple means the privilege is not granted at all.
    """

    table: str
    select: object
    insert: tuple[str, ...]
    update: tuple[str, ...]


# Observed emitted SQL, alphabetical within each privilege so the
# rendered statements are deterministic.
IDENTITY_PRIVILEGES: tuple[TablePrivileges, ...] = (
    TablePrivileges(
        table="users",
        select=TABLE_WIDE,
        insert=(
            "display_name",
            "email",
            "email_verified_at",
            "password_hash",
        ),
        # Email verification is the only field the application
        # changes. A password or an email address cannot be
        # rewritten, and is_active cannot be flipped.
        update=("email_verified_at",),
    ),
    TablePrivileges(
        table="user_sessions",
        select=TABLE_WIDE,
        insert=(
            "expires_at",
            "revoked_at",
            "token_hash",
            "user_id",
        ),
        # A session can be revoked. Its digest, owner and expiry
        # are immutable once issued, so a session cannot be
        # extended or transferred to another user.
        update=("revoked_at",),
    ),
    TablePrivileges(
        table="organizations",
        select=TABLE_WIDE,
        insert=("name", "slug"),
        # Nothing in the application updates an organization.
        # status in particular cannot be changed, so a suspended
        # tenant cannot be reactivated through the runtime role.
        update=(),
    ),
    TablePrivileges(
        table="organization_memberships",
        select=TABLE_WIDE,
        insert=(
            "organization_id",
            "role",
            "status",
            "user_id",
        ),
        # Role changes and revocation. The tenant and the user a
        # membership belongs to are immutable, so a membership
        # cannot be moved between organizations or users.
        update=("role", "status"),
    ),
    TablePrivileges(
        table="merchant_profiles",
        select=TABLE_WIDE,
        insert=(
            "business_name",
            "onboarding_status",
            "organization_id",
        ),
        # No application path updates a profile yet.
        update=(),
    ),
    TablePrivileges(
        table="auth_tokens",
        select=TABLE_WIDE,
        insert=(
            "consumed_at",
            "expires_at",
            "purpose",
            "token_hash",
            "user_id",
        ),
        # A token can be marked consumed. Its purpose, digest,
        # owner and expiry are immutable, so a consumed token
        # cannot be revived and an email-verification token
        # cannot be repurposed.
        update=("consumed_at",),
    ),
    TablePrivileges(
        table="organization_invitations",
        select=TABLE_WIDE,
        insert=(
            "accepted_at",
            "accepted_user_id",
            "email",
            "expires_at",
            "invited_by_user_id",
            "organization_id",
            "revoked_at",
            "role",
            "token_hash",
        ),
        # Acceptance and revocation. The invited address, the
        # granted role, the digest and the issuing tenant are
        # immutable, so an invitation cannot be escalated to a
        # different role or redirected to another tenant after
        # it has been issued.
        update=(
            "accepted_at",
            "accepted_user_id",
            "revoked_at",
        ),
    ),
    TablePrivileges(
        table="audit_events",
        # Write-only: only the columns RETURNING reads back.
        select=("created_at", "id"),
        insert=(
            "action",
            "actor_user_id",
            "organization_id",
            "payload",
            "subject_id",
            "subject_type",
        ),
        # Append-only. A stored audit event is immutable.
        update=(),
    ),
)

# Reachable from no application code path. Left with nothing.
ZERO_PRIVILEGE_TABLES: tuple[str, ...] = (
    "webhook_quarantine_audit",
)

# Named here only to assert the policy is not disturbed. This
# migration issues no statement against it.
UNTOUCHED_TABLES: tuple[str, ...] = (
    "provider_webhook_credentials",
)

GRANTED_TABLES: tuple[str, ...] = tuple(
    entry.table for entry in IDENTITY_PRIVILEGES
)

ALL_TABLES: tuple[str, ...] = GRANTED_TABLES + ZERO_PRIVILEGE_TABLES

# Privileges this migration must never grant anywhere.
FORBIDDEN_PRIVILEGES: tuple[str, ...] = (
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)


def _qualified(table: str) -> str:
    return f"{SCHEMA}.{table}"


def _revoke_everything(table: str) -> str:
    return (
        "REVOKE ALL PRIVILEGES ON TABLE "
        f"{_qualified(table)} FROM PUBLIC, {RUNTIME_ROLE}"
    )


def _grant(privilege: str, table: str, columns=None) -> str:
    target = ""

    if columns is not None:
        target = " (" + ", ".join(columns) + ")"

    return (
        f"GRANT {privilege}{target} ON TABLE "
        f"{_qualified(table)} TO {RUNTIME_ROLE}"
    )


def grant_statements() -> tuple[str, ...]:
    """Render the full statement list, in application order.

    Exposed so tests can assert the exact rendered SQL without
    executing it.
    """

    statements: list[str] = []

    for entry in IDENTITY_PRIVILEGES:
        # Revoke before granting, so the result is the stated
        # matrix and not the union of it with whatever a
        # database happened to hold already.
        statements.append(_revoke_everything(entry.table))

        if entry.select is TABLE_WIDE:
            statements.append(_grant("SELECT", entry.table))
        elif entry.select:
            statements.append(
                _grant("SELECT", entry.table, entry.select)
            )

        if entry.insert:
            statements.append(
                _grant("INSERT", entry.table, entry.insert)
            )

        if entry.update:
            statements.append(
                _grant("UPDATE", entry.table, entry.update)
            )

    for table in ZERO_PRIVILEGE_TABLES:
        statements.append(_revoke_everything(table))

    return tuple(statements)


def revoke_statements() -> tuple[str, ...]:
    """Render the downgrade statements.

    Before this migration the runtime role held nothing on these
    tables, so the reversal is a plain revocation rather than a
    restoration of some earlier grant.
    """

    return tuple(
        _revoke_everything(table) for table in ALL_TABLES
    )


def upgrade() -> None:
    for statement in grant_statements():
        op.execute(statement)


def downgrade() -> None:
    for statement in revoke_statements():
        op.execute(statement)
