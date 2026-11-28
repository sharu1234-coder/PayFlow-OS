"""Add the envelope-encryption columns for provider credentials.

Revision ID: a4e7c92f1b58
Revises: f2c7a419e8d3

Additive. It creates no table, drops no column, rewrites no row
and changes no existing value. Every credential that exists when
this runs keeps its bytes, keeps opening under the key it was
sealed with, and is marked ``envelope_version = 1`` by the
column default.

What this is for
----------------

Phase 7G.7 recorded gap G5: provider signing secrets are sealed
*directly* under a key held in process configuration, so a
database dump plus a configuration snapshot recovers every
tenant's secret offline and permanently, and rotating the key
requires rewriting every row. ADR 0002 requested envelope
encryption as the remedy and listed the schema consequence. This
migration is that consequence.

Why new columns rather than reusing the old ones
------------------------------------------------

Three existing constraints make the current columns unable to
describe an envelope:

``key_id`` is ``VARCHAR(64)`` constrained to
``^[a-z0-9][a-z0-9_-]{2,63}$``. No AWS key ARN and no GCP
``projects/.../cryptoKeys/...`` resource path satisfies that, so a
hosted key reference cannot be stored in it. Widening the
constraint instead would have been the cheaper edit and the wrong
one: the column means "which configured key encrypts this secret"
and a KEK does not encrypt the secret -- it encrypts the key that
does.

There is no column for a wrapped data key, which is the one thing
an envelope scheme must persist.

``octet_length(nonce) = 12`` survives untouched, because envelope
encryption keeps a 12-byte nonce on the inner layer. That is one
of the reasons ADR 0001 chose envelope encryption over encrypting
the secret with the KMS directly: the inner ciphertext stays
byte-for-byte the shape it already was.

The end state of one row
------------------------

    envelope_version = 1          envelope_version = 2
    -------------------------     -------------------------
    key_id          set           key_id          NULL
    kek_provider    NULL          kek_provider    set
    kek_key_id      NULL          kek_key_id      set
    kek_key_version NULL          kek_key_version set
    dek_wrap_algo   NULL          dek_wrap_algo   set
    wrapped_dek     NULL          wrapped_dek     set
    nonce           12 bytes      nonce           12 bytes
    ciphertext      secret under  ciphertext      secret under
                    the config                    its data key
                    key
    aad_sha256      unchanged     aad_sha256      unchanged

``aad_sha256`` is identical in both columns of that table, and
that is the point. Both schemes bind the same six values -- the
tenant, provider code, provider account, endpoint, credential and
version -- with byte-identical additional authenticated data. A
re-seal therefore changes how a secret's key is managed and does
not change what the ciphertext is bound to. The re-seal path
asserts the digest is unchanged and refuses the row otherwise.

``key_id`` becomes nullable. That is a widening, so no existing
row is affected, and the new
``ck_provider_webhook_credentials_envelope_shape_complete``
constraint makes it NOT NULL again for every ``envelope_version =
1`` row -- which is every row that exists today. A row cannot be
half-migrated: either it is a complete legacy row or a complete
envelope row.

Privileges
----------

    payflow_migrator            owner               (unchanged)
    payflow_runtime             NOTHING             (unchanged)
    payflow_webhook_ingestor    NOTHING             (unchanged)
    PUBLIC                      NOTHING             (unchanged)
    payflow_webhook_verifier    + 6 column SELECT   (this one)

The verifier gains ``SELECT`` on exactly the six new columns,
which is exactly what ``_resolve_versions`` names once it can
read an envelope row. Nothing else changes. In particular the
merchant identity still holds **no privilege of any kind** on
this table, so the application that serves merchant traffic
cannot read a wrapped data key any more than it could read a
ciphertext -- and a verifier that could *write* one could mint a
credential, so no INSERT or UPDATE is granted here either.

Downgrade
---------

Refuses while any envelope-sealed row exists. Dropping
``wrapped_dek`` would delete the only copy of the key that opens
those rows' ciphertext, and a migration must not be the thing
that destroys a credential. Re-seal the rows back to the legacy
scheme first, or accept that the downgrade is unavailable -- which
is the honest position, since the point of the envelope layer is
that its keys are not in the database.
"""

import sqlalchemy as sa
from alembic import op


revision = "a4e7c92f1b58"
down_revision = "f2c7a419e8d3"
branch_labels = None
depends_on = None


SCHEMA = "payflow"
TABLE = "provider_webhook_credentials"

MIGRATOR_ROLE = "payflow_migrator"
RUNTIME_ROLE = "payflow_runtime"
VERIFIER_ROLE = "payflow_webhook_verifier"
INGESTOR_ROLE = "payflow_webhook_ingestor"

# The six columns this migration adds, in the order they are
# added. The verifier's grant is exactly this tuple, and a test
# compares it against the columns the application's SELECT names.
ENVELOPE_COLUMNS = (
    "envelope_version",
    "kek_provider",
    "kek_key_id",
    "kek_key_version",
    "dek_wrap_algorithm",
    "wrapped_dek",
)

# The verifier's existing grant, restated rather than imported:
# migrations must not depend on each other at import time. A
# precondition asserts the live grant equals this set before any
# column is added, so this migration's effect is additive to a
# known baseline rather than to whatever happens to be there.
EXISTING_VERIFIER_SELECT = (
    "id",
    "organization_id",
    "endpoint_id",
    "version",
    "status",
    "key_id",
    "nonce",
    "ciphertext",
    "aad_sha256",
    "created_at",
    "activated_at",
    "retired_at",
    "revoked_at",
    "verification_grace_until",
)

# Still withheld. A verifier has no reason to know which
# operational workflow minted a credential.
WITHHELD_FROM_VERIFIER = ("provisioned_by",)

# Privileges this migration must never emit. Asserted against
# its own SQL by a test, so a future edit that adds one fails
# offline rather than in a review.
FORBIDDEN_PRIVILEGES = (
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)

KNOWN_KEK_PROVIDERS = ("local", "aws-kms", "gcp-kms", "openbao")

KNOWN_WRAP_ALGORITHMS = (
    "aes-256-gcm-kw",
    "aws-kms-symmetric-default",
    "gcp-kms-symmetric-default",
)

MIN_WRAPPED_DEK_BYTES = 48
MAX_WRAPPED_DEK_BYTES = 1024


class EnvelopePreconditionFailed(RuntimeError):
    """A premise of this migration does not hold."""


def _quoted(columns) -> str:
    return ", ".join(f'"{name}"' for name in columns)


def check_preconditions(bind) -> None:
    """Refuse unless every premise still holds.

    Each check exists because the corresponding assumption, if
    wrong, produces a database that looks migrated and is not.
    """

    from sqlalchemy import text

    # 1. The table exists and none of the new columns does. A
    #    partial earlier attempt must not be silently completed
    #    with different definitions.
    present = {
        row[0]
        for row in bind.execute(
            text(
                """
                SELECT column_name
                FROM information_schema.columns
                WHERE table_schema = :schema
                  AND table_name = :table
                """
            ),
            {"schema": SCHEMA, "table": TABLE},
        )
    }

    if not present:
        raise EnvelopePreconditionFailed(
            f"{SCHEMA}.{TABLE} does not exist."
        )

    collisions = sorted(set(ENVELOPE_COLUMNS) & present)

    if collisions:
        raise EnvelopePreconditionFailed(
            f"{SCHEMA}.{TABLE} already has {collisions}. "
            "Refusing to redefine columns this migration did "
            "not create."
        )

    for required in ("key_id", "nonce", "ciphertext", "aad_sha256"):
        if required not in present:
            raise EnvelopePreconditionFailed(
                f"{SCHEMA}.{TABLE} has no {required} column, so "
                "the legacy sealing scheme it is meant to "
                "extend is not the one in this database."
            )

    # 2. Every existing row must be a complete legacy row. The
    #    shape constraint added below is validated against
    #    existing data, so a row with a NULL key_id would fail
    #    the ALTER with a constraint-violation message that says
    #    nothing about why. Checked first so the refusal names
    #    the cause.
    unsealed = bind.execute(
        text(
            f"""
            SELECT count(*)
            FROM {SCHEMA}.{TABLE}
            WHERE key_id IS NULL
            """
        )
    ).scalar_one()

    if unsealed:
        raise EnvelopePreconditionFailed(
            f"{unsealed} row(s) in {SCHEMA}.{TABLE} have no "
            "key_id. Every existing row must be a complete "
            "legacy row before the envelope columns are added."
        )

    # 3. The table owner must be the migration role. An owner is
    #    not constrained by this migration's grants, so a
    #    different owner would mean the privilege model asserted
    #    below describes someone other than the actual holder.
    owner = bind.execute(
        text(
            """
            SELECT pg_get_userbyid(c.relowner)
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = :schema AND c.relname = :table
            """
        ),
        {"schema": SCHEMA, "table": TABLE},
    ).scalar_one()

    if owner != MIGRATOR_ROLE:
        raise EnvelopePreconditionFailed(
            f"{SCHEMA}.{TABLE} is owned by {owner!r}, not "
            f"{MIGRATOR_ROLE!r}."
        )

    # 4. The verifier's existing grant must be exactly the
    #    fourteen columns this migration expects to extend. If it
    #    is wider, something granted a privilege outside the
    #    reviewed model and this migration must not add to it; if
    #    it is narrower, the application's SELECT is already
    #    broken and adding columns would hide that.
    granted = _verifier_select_columns(bind)

    if granted != frozenset(EXISTING_VERIFIER_SELECT):
        unexpected = sorted(
            granted - frozenset(EXISTING_VERIFIER_SELECT)
        )
        absent = sorted(
            frozenset(EXISTING_VERIFIER_SELECT) - granted
        )

        raise EnvelopePreconditionFailed(
            f"{VERIFIER_ROLE} does not hold the expected "
            f"SELECT on {SCHEMA}.{TABLE}. "
            f"Unexpected: {unexpected}. Absent: {absent}. "
            "Refusing to extend a privilege set that is not the "
            "reviewed one."
        )

    # 5. The merchant identity and the ingest identity must hold
    #    nothing at all. This table's gate is a database
    #    privilege rather than an application flag precisely so
    #    that it cannot be flipped by code, and this migration
    #    must not be the thing that opens it.
    for role in (RUNTIME_ROLE, INGESTOR_ROLE):
        held = bind.execute(
            text(
                """
                SELECT count(*)
                FROM information_schema.column_privileges
                WHERE table_schema = :schema
                  AND table_name = :table
                  AND grantee = :role
                """
            ),
            {"schema": SCHEMA, "table": TABLE, "role": role},
        ).scalar_one()

        table_level = bind.execute(
            text(
                """
                SELECT count(*)
                FROM information_schema.table_privileges
                WHERE table_schema = :schema
                  AND table_name = :table
                  AND grantee = :role
                """
            ),
            {"schema": SCHEMA, "table": TABLE, "role": role},
        ).scalar_one()

        if held or table_level:
            raise EnvelopePreconditionFailed(
                f"{role} already holds privileges on "
                f"{SCHEMA}.{TABLE}. The merchant and ingest "
                "identities must hold nothing on the provider "
                "signing secret table."
            )

    # 6. No application role may bypass row security, because a
    #    BYPASSRLS role would also be exempt from any future
    #    policy on this table and the privilege model would then
    #    describe a boundary that does not hold.
    bypassers = [
        row[0]
        for row in bind.execute(
            text(
                """
                SELECT rolname
                FROM pg_roles
                WHERE rolbypassrls
                  AND rolname = ANY(:roles)
                """
            ),
            {
                "roles": [
                    RUNTIME_ROLE,
                    VERIFIER_ROLE,
                    INGESTOR_ROLE,
                ]
            },
        )
    ]

    if bypassers:
        raise EnvelopePreconditionFailed(
            f"Roles {sorted(bypassers)} hold BYPASSRLS."
        )


def _verifier_select_columns(bind) -> frozenset:
    """Which columns the verifier may SELECT, from the catalog."""

    from sqlalchemy import text

    rows = bind.execute(
        text(
            """
            SELECT column_name
            FROM information_schema.column_privileges
            WHERE table_schema = :schema
              AND table_name = :table
              AND grantee = :role
              AND privilege_type = 'SELECT'
            """
        ),
        {
            "schema": SCHEMA,
            "table": TABLE,
            "role": VERIFIER_ROLE,
        },
    )

    return frozenset(row[0] for row in rows)


def _checks() -> tuple[tuple[str, str], ...]:
    """Each CHECK this migration adds, as (name, expression)."""

    return (
        (
            "envelope_version_valid",
            "envelope_version IN (1, 2)",
        ),
        (
            "kek_provider_valid",
            "kek_provider IS NULL OR kek_provider IN ("
            + ", ".join(
                f"'{value}'" for value in KNOWN_KEK_PROVIDERS
            )
            + ")",
        ),
        # Two rules, not one pattern. PostgreSQL's regex
        # engine refuses a repetition count above 255, so
        # "{2,511}" is not a valid expression -- and a
        # constraint carrying it is accepted at creation and
        # fails on the first row that exercises it, because an
        # `IS NULL OR` short-circuits before the pattern is
        # ever compiled. Found by running it, not by reading it.
        (
            "kek_key_id_format",
            "kek_key_id IS NULL OR ("
            "kek_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/=#-]*$' "
            "AND length(kek_key_id) BETWEEN 3 AND 512)",
        ),
        (
            "kek_key_version_format",
            "kek_key_version IS NULL OR kek_key_version ~ "
            "'^[A-Za-z0-9._:/=#-]{0,64}$'",
        ),
        (
            "dek_wrap_algorithm_valid",
            "dek_wrap_algorithm IS NULL OR dek_wrap_algorithm "
            "IN ("
            + ", ".join(
                f"'{value}'" for value in KNOWN_WRAP_ALGORITHMS
            )
            + ")",
        ),
        (
            "wrapped_dek_length",
            "wrapped_dek IS NULL OR ("
            f"octet_length(wrapped_dek) >= {MIN_WRAPPED_DEK_BYTES} "
            "AND octet_length(wrapped_dek) <= "
            f"{MAX_WRAPPED_DEK_BYTES})",
        ),
        (
            "envelope_shape_complete",
            "("
            "envelope_version = 1 "
            "AND key_id IS NOT NULL "
            "AND kek_provider IS NULL "
            "AND kek_key_id IS NULL "
            "AND kek_key_version IS NULL "
            "AND dek_wrap_algorithm IS NULL "
            "AND wrapped_dek IS NULL"
            ") OR ("
            "envelope_version = 2 "
            "AND key_id IS NULL "
            "AND kek_provider IS NOT NULL "
            "AND kek_key_id IS NOT NULL "
            "AND kek_key_version IS NOT NULL "
            "AND dek_wrap_algorithm IS NOT NULL "
            "AND wrapped_dek IS NOT NULL"
            ")",
        ),
    )



def check_names() -> tuple[str, ...]:
    """The constraint names, in the order they are added."""

    return tuple(name for name, _ in _checks())


def column_statements() -> tuple[str, ...]:
    """The DDL, as text, so a test can read it without a database."""

    return tuple(
        f"ALTER TABLE {SCHEMA}.{TABLE} "
        f"ADD CONSTRAINT ck_{TABLE}_{name} CHECK ({expression})"
        for name, expression in _checks()
    )


def grant_statements() -> tuple[str, ...]:
    """The grant, as text, so a test can read it offline."""

    return (
        f"GRANT SELECT ({_quoted(ENVELOPE_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{TABLE} "
        f"TO {VERIFIER_ROLE}",
    )


def revoke_statements() -> tuple[str, ...]:
    return (
        f"REVOKE SELECT ({_quoted(ENVELOPE_COLUMNS)}) "
        f"ON TABLE {SCHEMA}.{TABLE} "
        f"FROM {VERIFIER_ROLE}",
    )


def upgrade() -> None:
    check_preconditions(op.get_bind())

    op.add_column(
        TABLE,
        sa.Column(
            "envelope_version",
            sa.SmallInteger(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        schema=SCHEMA,
    )

    for name, column_type in (
        ("kek_provider", sa.String(16)),
        ("kek_key_id", sa.String(512)),
        ("kek_key_version", sa.String(64)),
        ("dek_wrap_algorithm", sa.String(32)),
        ("wrapped_dek", sa.LargeBinary()),
    ):
        op.add_column(
            TABLE,
            sa.Column(name, column_type, nullable=True),
            schema=SCHEMA,
        )

    # A widening. No existing row is affected, and the shape
    # constraint below restores NOT NULL for every legacy row.
    op.alter_column(
        TABLE,
        "key_id",
        existing_type=sa.String(64),
        nullable=True,
        schema=SCHEMA,
    )

    for statement in column_statements():
        op.execute(statement)

    for statement in grant_statements():
        op.execute(statement)


def downgrade() -> None:
    """Refuse while any credential is envelope-sealed.

    Dropping ``wrapped_dek`` destroys the only copy of the key
    that opens those rows. A migration must not be the thing that
    makes a credential unrecoverable, so this refuses and names
    what to do instead.
    """

    bind = op.get_bind()

    sealed = bind.execute(
        sa.text(
            f"""
            SELECT count(*)
            FROM {SCHEMA}.{TABLE}
            WHERE envelope_version = 2
            """
        )
    ).scalar_one()

    if sealed:
        raise EnvelopePreconditionFailed(
            f"{sealed} credential version(s) are envelope-sealed. "
            "Dropping wrapped_dek would delete the only copy of "
            "the data key that opens their ciphertext. Re-seal "
            "them under the legacy scheme first, or leave this "
            "migration in place."
        )

    for statement in revoke_statements():
        op.execute(statement)

    for name in reversed(check_names()):
        op.execute(
            f"ALTER TABLE {SCHEMA}.{TABLE} "
            f"DROP CONSTRAINT ck_{TABLE}_{name}"
        )

    op.alter_column(
        TABLE,
        "key_id",
        existing_type=sa.String(64),
        nullable=False,
        schema=SCHEMA,
    )

    for name in reversed(ENVELOPE_COLUMNS):
        op.drop_column(TABLE, name, schema=SCHEMA)
