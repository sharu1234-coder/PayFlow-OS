# The inbox-write identity

**Status: implemented and verified in the isolated lab only.**
The role `payflow_webhook_ingestor` was created by an operator in
the disposable lab, and migration `b2d5c81f4a37` grants it column
`SELECT` on eight and `INSERT` on ten columns of
`payflow.provider_event_inbox` and nothing else in the database.

**Production privilege changes remain unapproved.** Nothing here
has been applied to the protected development database or to any
deployed environment, and the migration creates no role and sets
no password anywhere.

History: proposed in Phase 7G.6D, narrowed from twelve readable
columns to eight in Phase 7G.6E, then created, applied and
verified in the lab in the same phase. Section 8 records what
changed; section 7 records the measured results.

## 1. Why a third identity is needed

The webhook verifier process performs exactly one write: a
unique-constrained insert into `payflow.provider_event_inbox`
recording one authenticated delivery, plus the read-back that
insert needs to decide replay.

Neither identity already in play can supply it:

- **`payflow_webhook_verifier`** is the credential-read role. It
  is read-only by design — `default_transaction_read_only=on`,
  column `SELECT` on two credential tables, nothing else in the
  database. Granting it a write would mean the identity that can
  read sealed provider secrets can also write, which is the
  opposite of the separation Phase 7G.6B established. Verified
  live: it holds nothing whatsoever on the inbox, and a `SELECT`
  from it is refused with `42501`.
- **`payflow_runtime`** is the merchant application's identity.
  It can read every user, session, organization and payment, and
  can `UPDATE` payment status. (Until Phase 7G.15 it could also
  write `provider_payment_id`; migration `b8f3d41c7a29` revoked
  that column, so a provider reference is now write-once at
  creation.) Handing this identity to the verifier would undo
  the process split: a compromised verifier would hold the
  merchant application's full database identity, which is
  precisely the blast radius Phase 7G.6D exists to remove.

So the write has its own principal, holding the least privilege
that makes the insert work and nothing more.

## 2. Minimum operations required

Derived from the statements the service actually emits, by
compiling them — not by reading the model definition. The model
declares twelve columns; the service touches fewer, and the
difference is the point of this section.
`tests/test_webhook_ingest_projection.py` captures both
statements from a recording session and compares them against
the lists below in both directions, and
`tests/test_webhook_ingestor_privileges_migration.py` compares
the migration's own column lists against the service module, so
the grant and the code cannot drift apart silently.

### 2.1 The insert — ten columns

```sql
INSERT INTO payflow.provider_event_inbox
    (id, organization_id, provider_code, event_id, event_type,
     provider_object_id, occurred_at, signed_at, payload_sha256,
     status)
VALUES (...)
ON CONFLICT ON CONSTRAINT uq_provider_event_inbox_identity
DO NOTHING
RETURNING payflow.provider_event_inbox.id
```

Note `id`: the model carries a Python-side `default=uuid.uuid4`,
so SQLAlchemy names it explicitly rather than letting the server
default fill it. A grant derived from "columns without defaults"
would therefore be wrong, and the insert would fail with
`insufficient_privilege` at runtime.

`received_at` has a server default and is omitted.
`processed_at` is nullable, is not named, and is not granted:
only a processing worker would ever set it, and no worker is
enabled.

`RETURNING id` requires `SELECT` on `id`.

### 2.2 The read-back — eight columns

```sql
SELECT id, organization_id, provider_code, event_id, event_type,
       provider_object_id, occurred_at, payload_sha256
FROM payflow.provider_event_inbox
WHERE organization_id = ... AND provider_code = ...
  AND event_id = ...
```

Every column, and why it is required:

| Column | Why it is read |
|---|---|
| `id` | The `RETURNING` clause needs it, and it is the receipt's record identifier. It is also compared against the id the insert returned, so an insert and a read-back that disagree fail closed instead of reporting either. |
| `organization_id` | Identity predicate. Required for `SELECT` regardless, because PostgreSQL checks a column referenced in `WHERE`. Also compared, so the receipt is sourced from the stored row rather than from the request. |
| `provider_code` | Identity predicate, as above. |
| `event_id` | Identity predicate, as above. |
| `event_type` | Business-content comparison. One event identity must never silently mean two different things. |
| `provider_object_id` | Business-content comparison. |
| `occurred_at` | Business-content comparison. |
| `payload_sha256` | Business-content comparison, and the strongest term in it: the authenticated digest of the exact bytes the provider sent. |

Withheld, with the reason:

| Column | Why it is not read |
|---|---|
| `signed_at` | A provider may legitimately re-sign the same event, so an identical delivery can carry a different signature timestamp. It is deliberately excluded from the content comparison, which makes reading it back reading a value we must not compare. |
| `status` | Processing state. Not needed to identify the event, to compare its content, or to tell a replay from an identity conflict. |
| `received_at` | Server-assigned arrival time. Nothing in the ingestion path depends on it. |
| `processed_at` | Processing state again. `ck_provider_event_inbox_status_timestamp_match` ties it to `status`, so the two encode one fact; granting either would make the ingestion identity a partial observer of processing. They are withheld together. |

### 2.3 Why it cannot be narrower

Three things were considered and rejected:

- **Moving the content comparison into SQL.** A predicate such
  as `AND payload_sha256 = :expected` would not narrow the grant:
  PostgreSQL checks `SELECT` privilege on every column a query
  references, including columns appearing only in `WHERE`.
  Measured live as the ingestor itself: a predicate on each of
  the four withheld columns is refused with `42501`, exactly as
  projecting it is, while the same query shape on a granted
  column succeeds. The rewrite would also lose the distinction
  between "absent" and "conflicting", which is the difference
  between a first delivery and a rejected one.
- **Dropping the three identity columns from the projection.**
  They appear in the predicate, so the grant is required anyway.
  Projecting them costs nothing and keeps the receipt sourced
  from the stored row.
- **Dropping `id`.** `RETURNING id` requires it, and the
  insert/read-back agreement check depends on it.

### 2.4 Idempotency, duplicates and concurrency

No additional privilege. All three are handled by mechanisms
that need none:

- **Idempotency and duplicate detection** come from the unique
  constraint `uq_provider_event_inbox_identity` on
  `(organization_id, provider_code, event_id)` combined with
  `ON CONFLICT DO NOTHING`. One atomic database decision; no
  `SELECT`-then-`INSERT` race.
- **Concurrent delivery** is serialized by that same unique
  index. There is no advisory lock, no `SELECT ... FOR UPDATE`
  and no `UPDATE` of an existing event, so no `UPDATE` privilege
  and no lock-related privilege is needed. Verified as the
  ingestor across two real connections released from a barrier:
  one insert, one replay, one row.
- **Replay** is reported by whether the insert returned a row,
  which the `RETURNING` clause already provides.

No function is called, so no `EXECUTE` is needed. No sequence is
used — `id` is a client-generated UUID — so no sequence privilege
is needed either. Verified live: the role holds `EXECUTE` on no
function and no privilege on any sequence.

### 2.5 `status` is granted on INSERT, and bounded to one value

`status` is named by the insert, so it needs `INSERT` privilege.
It is **not** readable, and the grant cannot be used to claim a
processed delivery:
`ck_provider_event_inbox_status_timestamp_match` requires
`processed_at IS NOT NULL` for `processed` and `quarantined`, and
this identity holds no `INSERT` on `processed_at`. So the only
status it can ever write is `received`.

Measured as the ingestor, in rolled-back transactions: an insert
claiming `processed` or `quarantined` is refused with `23514`
(the CHECK), naming `processed_at` alongside it is refused
earlier still with `42501` (privilege), and a `received` row with
no `processed_at` passes every CHECK and reaches only the foreign
key. The application sends `'received'` explicitly rather than
relying on the server default, so a later DDL change to that
default cannot silently change what gets recorded.

## 3. The applied SQL

Operator step, because a password must never enter the
repository. Run in the isolated lab:

```sql
CREATE ROLE payflow_webhook_ingestor
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS
    CONNECTION LIMIT 4
    PASSWORD :'generated';

ALTER ROLE payflow_webhook_ingestor
    SET statement_timeout = '5s';
ALTER ROLE payflow_webhook_ingestor
    SET idle_in_transaction_session_timeout = '15s';

GRANT CONNECT ON DATABASE <database>
    TO payflow_webhook_ingestor;
GRANT USAGE ON SCHEMA payflow
    TO payflow_webhook_ingestor;
```

Note: **no** `default_transaction_read_only`, unlike the verifier
role. This identity must write, and the migration refuses to
grant it an `INSERT` it could never use — see section 5.

Migration `b2d5c81f4a37`, which renders exactly three statements:

```sql
REVOKE ALL PRIVILEGES ON TABLE payflow.provider_event_inbox
    FROM payflow_webhook_ingestor;

-- Eight columns. Three are the identity predicate, four are the
-- business-content comparison, and `id` serves both RETURNING
-- and the receipt. `signed_at`, `status`, `received_at` and
-- `processed_at` are deliberately absent: see section 2.2.
GRANT SELECT (
    id, organization_id, provider_code, event_id, event_type,
    provider_object_id, occurred_at, payload_sha256
) ON TABLE payflow.provider_event_inbox
  TO payflow_webhook_ingestor;

-- Ten columns. `id` is named because the model has a
-- Python-side default. `received_at` has a server default.
-- `processed_at` is deliberately withheld: only a processing
-- worker would set it, and no worker is enabled. `status` is
-- granted but bounded to 'received' by the CHECK constraint,
-- because this role cannot write `processed_at`.
GRANT INSERT (
    id, organization_id, provider_code, event_id, event_type,
    provider_object_id, occurred_at, signed_at, payload_sha256,
    status
) ON TABLE payflow.provider_event_inbox
  TO payflow_webhook_ingestor;
```

The `REVOKE` names the ingestor role only, so no existing role's
privileges are touched. It comes first so the end state does not
depend on whatever the role held before.

That is the whole grant. Deliberately absent:

- no `UPDATE`, so a recorded delivery is immutable and
  `processed_at` cannot be set later either,
- no `DELETE` and no `TRUNCATE`, so delivery evidence cannot be
  erased,
- no `REFERENCES`, no `TRIGGER`,
- no table-wide `SELECT` or `INSERT`, so a column added later is
  not granted by default and fails loudly instead,
- no `SELECT` on `status` or `processed_at`, so this identity
  cannot observe processing state at all,
- nothing on any other table in the database — not the
  credential tables, not the payment tables, not
  `payment_attempt_transitions`, not identity,
- no `EXECUTE` on any function and no sequence privilege,
- no `CREATE` on any schema and none on the database,
- no grant to `payflow_runtime`, `payflow_migrator`,
  `payflow_webhook_verifier` or `PUBLIC`.

## 4. Effective privilege matrix, as measured

On `payflow.provider_event_inbox`, measured with
`has_column_privilege` and `has_table_privilege` rather than read
from `relacl` — column grants live in `pg_attribute.attacl`, so
an ACL reading of the table alone is misleading.

| Column | SELECT | INSERT | UPDATE | REFERENCES |
|---|---|---|---|---|
| `id` | yes | yes | no | no |
| `organization_id` | yes | yes | no | no |
| `provider_code` | yes | yes | no | no |
| `event_id` | yes | yes | no | no |
| `event_type` | yes | yes | no | no |
| `provider_object_id` | yes | yes | no | no |
| `occurred_at` | yes | yes | no | no |
| `payload_sha256` | yes | yes | no | no |
| `signed_at` | **no** | yes | no | no |
| `status` | **no** | yes | no | no |
| `received_at` | **no** | **no** | no | no |
| `processed_at` | **no** | **no** | no | no |

Table level: every one of `SELECT`, `INSERT`, `UPDATE`,
`DELETE`, `TRUNCATE`, `REFERENCES` and `TRIGGER` is **false**.
`has_table_privilege` is true only for a privilege held on the
table as a whole, so those seven falses are the proof that
nothing was granted table-wide.

Database: `CONNECT` yes, `CREATE` no, `TEMPORARY` no. Schema
`payflow`: `USAGE` yes, `CREATE` no. Every other table in the
database: nothing, by table privilege or column privilege.
Functions: none. Sequences: none. Role memberships: none in
either direction.

The raw ACLs confirm the shape as well as the effect — `ar` on
the eight shared columns, `a` alone on `signed_at` and `status`,
and no ACL entry at all for `received_at` or `processed_at`.

So: **8 readable columns, 10 writable columns, 0 modifiable
columns.**

## 5. Preconditions the migration enforces

The grants are refused unless the operator-managed role already
exists with the expected attributes and no role memberships. A
narrow column grant is only as narrow as the role receiving it.
Checked against `pg_roles` rather than assumed:

- non-superuser, `NOCREATEDB`, `NOCREATEROLE`, `NOREPLICATION`,
  `NOBYPASSRLS`, `NOINHERIT`, `LOGIN`,
- no role membership, checked recursively, because an indirect
  membership is a privilege path too,
- not configured for read-only transactions, because every
  insert would then fail at delivery time rather than at
  migration time.

Every branch is covered offline against a fake bind. The
read-only branch was additionally fired against the live
catalog: the setting was applied to the role, the real check
raised with the expected message, and the setting was reset and
confirmed gone. The attribute and membership branches were not
fired live, because creating throwaway probe roles was outside
the authorization for this phase.

## 6. Reversibility and reproducibility

Verified as a complete cycle against the lab, with one inbox row
planted beforehand so data preservation was observable:

- `alembic downgrade -1` returns the chain to `f1a9d4e82c73` and
  leaves the ingestor holding **nothing** on the inbox —
  `SELECT`, `INSERT`, `UPDATE` and `REFERENCES` all empty, every
  table privilege false.
- The role itself survives, as do its operator-granted `CONNECT`,
  its schema `USAGE` and its two timeout settings. The downgrade
  revokes only what the migration granted; dropping the role
  would discard operator state the migration never created.
- `payflow_runtime` and `payflow_webhook_verifier` matrices are
  unchanged at every step.
- The planted row survives both the downgrade and the
  re-upgrade. This is a privilege-only migration and it destroys
  no data.
- `alembic upgrade head` restores a matrix **identical** to the
  one captured before the cycle.

## 7. Verified results

39 live tests in
`tests/test_webhook_ingest_privileges_postgres.py`, plus 54
offline tests in
`tests/test_webhook_ingestor_privileges_migration.py` and 39 in
`tests/test_webhook_ingest_projection.py`. All pass.

What the live suite establishes, as the ingestor role itself
wherever possible:

1. The role exists with exactly the reviewed attributes,
   `CONNECTION LIMIT 4`, no memberships in either direction, and
   is not configured read-only.
2. The effective matrix is exactly section 4, stated in both
   directions so a widening shows up as a missing withholding
   and not only as a count.
3. Each of the four withheld columns is refused in a projection
   **and** in a `WHERE` clause, with a granted column as the
   control.
4. `processed_at` and `received_at` are refused on `INSERT`.
5. `processed` and `quarantined` are refused by the CHECK, so the
   role cannot record an already-handled delivery.
6. `UPDATE`, `DELETE` and `TRUNCATE` are refused, including an
   `UPDATE` of a row this role had just inserted itself.
7. The role can reach no other table — measured over every table
   in the schema, by table privilege *or* column privilege, so a
   column grant without a table grant could not hide — and holds
   no function or sequence privilege and no `CREATE` anywhere.
8. It cannot read `provider_webhook_credentials` or
   `provider_webhook_endpoints`; the credential role cannot read
   the inbox. The separation holds from both sides.
9. A real delivery is recorded and read back through the
   production inbox-write seam, an exact duplicate is recognised
   as a replay, a re-signed duplicate is still a replay, a
   conflicting event identity is rejected with the stored row
   unchanged, and two concurrent deliveries produce exactly one
   row.
10. `payflow_runtime` and `payflow_webhook_verifier` privileges
    are unchanged, and nothing reached `PUBLIC`.

The full webhook HTTP lab suite now runs end to end with this
role as the write identity, so the complete authenticated
delivery chain works under the narrow grant rather than only the
inbox service in isolation.

## 8. What changed, and the interim that is now closed

**Phase 7G.6E narrowed the read surface from twelve columns to
eight.** The service's read-back was
`select(VerifiedProviderEvent)` — an ORM entity select, which
reads every mapped column whether or not the code consults it.
Four of the twelve were read and discarded. The service now
projects eight columns explicitly (`READ_BACK_COLUMNS` in
`app/services/webhook_inbox.py`). Consequences:

- `WebhookInboxResult` no longer carries a `status` field.
  Nothing in the route read it; a caller that genuinely needs
  processing state should read it with an identity entitled to
  it. The inbox lab test now verifies the stored status directly
  instead of trusting the service's own receipt, which is the
  stronger check.
- A projection returns a `Row` rather than an ORM instance. An
  ORM instance can be expired and silently re-read, which would
  emit a full twelve-column `SELECT` later in the same
  transaction and fail with `insufficient_privilege` under the
  narrow grant. A `Row` cannot, so the grant and the code cannot
  disagree at runtime.
- The read-back changed from `Session.scalar`, which returns the
  first row of however many, to `one_or_none`, which raises if
  the unique constraint is ever absent.

**The interim is closed.** Before this role existed,
`payflow_runtime` was the only role holding inbox `SELECT` and
`INSERT`, so a deployment had to configure it for ingestion and
that limitation was disclosed rather than hidden. It is now
**refused outright, in every environment**:

- `app/core/verifier_config.py` adds `FORBIDDEN_WRITE_ROLES`, so
  a verifier configured with `payflow_runtime` for ingestion does
  not start. The refusal does not depend on the environment gate,
  so it holds in development too — a convenient fallback is
  exactly how an interim becomes permanent.
- `app/services/webhook_ingest_session.py` adds
  `payflow_runtime` to `PROHIBITED_ROLES`, so the seam refuses it
  as well, and `is_interim_identity()` is gone because there is
  no interim to report.
- Subprocess tests assert a real verifier process refuses to
  start with the merchant role configured for ingestion, in
  development and in production, and that the refusal prints no
  credential.

For the record, what the interim had been granted and what the
dedicated role is not: `payflow_runtime` holds table-level
`SELECT` and `INSERT` on the inbox, so all twelve columns for
both — four more readable than this role and two more writable.
Because it can write `processed_at`, the interim could insert a
delivery already marked `processed`, evidence no worker
produced. Beyond the inbox it is the merchant identity, reaching
`users`, `payment_attempts` and the rest of the schema. That is
why this role exists, and
`test_the_merchant_identity_is_unchanged_on_the_inbox` keeps the
difference a measured number rather than a claim.

## 9. Still not approved

- Any privilege change to the protected development database or
  to a deployed environment. This role and this grant exist in
  the isolated lab only.
- Activating a processing worker. Nothing holds `UPDATE` on the
  inbox, so `processed_at` cannot be set by anyone but the
  migration role; a worker would need its own reviewed identity.
- Connecting webhook ingestion to payment-state transitions, and
  trusted reference assignment. Both remain closed.
