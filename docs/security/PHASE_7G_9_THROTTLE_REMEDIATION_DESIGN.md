# Phase 7G.9 — Login Throttling Remediation Design

**Status: DESIGN ONLY. NOT IMPLEMENTED. APPROVAL REQUIRED.**

No migration file was written. No role, grant, schema object or
application file was changed by this phase. The verification
described below ran against the disposable isolated lab at
`127.0.0.1:55434/payflow_lab_20261123`, which was independently
attested immediately before each operation, and the design
prototype ran inside a single transaction that was rolled back
unconditionally. Section 11 proves the lab is unchanged.

| | |
|---|---|
| Phase | 7G.9 |
| Date | 2026-11-24 |
| Defect | 7G.8 known-failure baseline, CAUSE A (18 tests) |
| Predecessor findings | 7G.7 G1, G10, G11, G16 |
| Chain head at time of writing | `b2d5c81f4a37` |
| Recommendation | **APPROVE** with four decisions resolved (§10) |

---

## 1. Confirmed root cause

### 1.1 The incompatible pair

Two deliberate, individually correct decisions are mutually
incompatible, and each was verified in isolation by an earlier
phase.

**Decision one — the audit log is unreadable by the application.**
Migration `d4f7b1e9c250` grants `payflow_runtime` `SELECT` on
exactly two columns of `payflow.audit_events`, `id` and
`created_at`, described in that migration's own docstring as
"only the columns RETURNING reads back". Its stated intent:

> `audit_events` is append-only AND unreadable. The application
> never queries it; the audit guard inspects pending objects in
> the session, not stored rows.

**Decision two — login throttling counts stored audit rows.**
That premise is false. Both throttles query the table:

- [login_throttle.py:80-88](../../backend/app/services/login_throttle.py#L80-L88)
- [login_source_throttle.py:129-137](../../backend/app/services/login_source_throttle.py#L129-L137)

Both emit the same shape:

```python
select(func.count(AuditEvent.id)).where(
    AuditEvent.action == ...,
    AuditEvent.subject_type == ...,
    AuditEvent.subject_id == ...,
    AuditEvent.created_at >= cutoff,
)
```

Three of those four predicate columns — `action`,
`subject_type`, `subject_id` — are among the six the migration
deliberately withholds.

### 1.2 Why narrowing the query cannot help

PostgreSQL requires `SELECT` on **every column a query
references**, including a column that appears only in `WHERE`
and is never projected. Measured on the attested lab as
`payflow_runtime`:

```
predicate-only reference (column never projected):
  [42501] count(id) WHERE action IS NOT NULL
  [42501] count(id) WHERE subject_type IS NOT NULL
  [42501] count(id) WHERE subject_id IS NOT NULL
  [ok   ] count(id) WHERE created_at IS NOT NULL -> [(0,)]
```

The granted pair alone is usable — `count(id) WHERE created_at
>= now()` succeeds — but a bucketed count is impossible without
the three withheld predicate columns. **No rewriting of the
query, no projection change and no move of the comparison into
SQL can avoid the grant.** The read surface is irreducible for
this query shape, which is why the remediation must move the
data rather than reshape the query.

### 1.3 Live reproduction of the exact failure

```
login_throttle.enforce_login_attempt_limit:
  [42501] count(id) WHERE action, subject_type, subject_id, created_at
           permission denied for table audit_events
```

End to end, through the real HTTP endpoint, against the attested
lab, with the **correct** password and a verified user:

```
[RESULT] correct-password login -> HTTP 500
[RESULT] session cookie issued: False
[RESULT] set-cookie header present: False
[RESULT] body: Internal Server Error
[RESULT] internal detail leaked in body: none
```

Both throttle suites against the attested lab:

```
18 failed, 7 passed, 1 warning in 6.43s
```

The 18 failures are exactly CAUSE A of the 7G.8 baseline. The 7
passes are the pure-function address-normalisation tests, which
touch no database.

### 1.4 Severity, stated precisely

The failing query is the **source** throttle, which
[auth.py:311](../../backend/app/api/auth.py#L311) calls *first*,
before the per-email throttle and before password verification.
Every login request therefore aborts before authentication.

- **It is a total availability failure.** 100% of login attempts
  return HTTP 500. `test_correct_password_still_logs_in` fails.
- **It is not an authentication bypass.** No session cookie and
  no `Set-Cookie` header is issued. The throttle calls run
  inside `with db.begin():` in the same transaction that would
  create the session, so the abort is enforced by transaction
  atomicity, not by an exception handler. Fail-closed holds.
- **It leaks nothing.** The 500 body is `Internal Server Error`;
  no table name, SQLSTATE, role name or SQL text reaches the
  client.

So the defect is production-blocking on availability grounds,
and the fail-closed design limits it to that. It must not be
closed by widening the audit grant, which would convert a
contained availability defect into a permanent erosion of the
audit boundary.

---

## 2. Existing semantics to be preserved

Both limiters are database-backed, so they are already
distributed across application workers — a property 7G.7
recorded as missing elsewhere. Everything in this section is
behaviour the remediation must reproduce exactly unless §10
records an approved deviation.

### 2.1 Counter keys and dimensions

| | Per-identifier limiter | Per-source limiter |
|---|---|---|
| Module | `login_throttle.py` | `login_source_throttle.py` |
| Bucket key | normalised email | normalised client address |
| Normalisation | `email.strip().lower()` | `ipaddress.ip_address`; IPv6 grouped to `/64`; `testclient` accepted only when `app_env == "development"` |
| Domain string | `payflow.login.identifier.v1:` | `payflow.login.source.v1:` |
| Stored key | `hmac_sha256(secret, domain + value)[:16].hex()` — 32 hex chars, 128 bits | same construction, different domain |
| `action` | `identity.login_failed` | `identity.login_source_attempt` |
| `subject_type` | `login_identifier` | `login_source` |
| Counted event | **failed** attempts only | **every** attempt, successful or not |

The two domain strings give domain separation, so an identifier
digest can never collide with or be replayed as a source digest.
The raw email, raw IP address and password never reach the
database; `login_throttle_secret` must be at least 32 bytes and
`RuntimeError` is raised if it is shorter.

The buckets are deliberately independent rather than an
`(IP, email)` pair, so that an attacker spreading attempts
across many accounts from one source is still caught by the
source limiter.

### 2.2 Windows, thresholds and boundary behaviour

| | Identifier | Source |
|---|---|---|
| Threshold | 5 | 30 |
| Window | 15 minutes | 10 minutes |
| Comparison | `recent >= 5` → refuse | `attempts >= 30` → refuse |
| `Retry-After` sent | 900 | 900 |

Both are **sliding** windows, evaluated per request as
`created_at >= now() − window`. There is no fixed bucket
boundary and therefore no boundary-reset burst.

Two details follow from the order of operations:

- The identifier limiter checks, and only the caller appends on
  failure. The row for the current attempt is written *after*
  the check, so an attempt never counts itself.
- The source limiter checks and then appends within the same
  call, so the same holds.

### 2.3 Reset, expiry and lockout duration

**There is no explicit lockout duration and no stored lock
state.** A refusal is a re-evaluation of the window on every
request. Consequences:

- A lockout lifts by expiry, when enough of the counted events
  age past the window. For the identifier limiter that is 15
  minutes after the *oldest* of the 5 counted failures.
- **A lockout cannot extend itself.** Both limiters raise before
  appending once at the limit, so blocked requests add no rows.
  `test_throttled_requests_do_not_append_failures` pins this for
  the identifier limiter.
- **A successful login does not reset the failure counter.**
  Nothing clears or ages rows on success, so 4 failures then a
  success then 1 failure reaches the threshold. This is existing
  behaviour; §10 D-4 asks whether to keep it.
- The source limiter still records an attempt that the
  identifier limiter blocked, so per-email throttling cannot be
  used to hide volume from the source limiter.
  `test_per_email_throttle_does_not_erase_source_audit` pins
  this.
- `Retry-After: 900` is sent for both refusals, but the source
  window is 600 seconds. The header overstates the source
  lockout by 5 minutes. §10 D-5.

### 2.4 Concurrency

Both limiters take a transaction-scoped PostgreSQL advisory lock
on the first 8 bytes of the digest, read as a big-endian signed
integer, before counting:

```python
db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": lock_key})
```

This serialises concurrent attempts against the same bucket
across every worker and connection, which is what makes
check-then-insert atomic under `READ COMMITTED`; without it two
concurrent requests could each observe `count < limit` and both
insert, admitting one attempt over the threshold per concurrent
request. `auth.py` takes the **source lock first, then the
identifier lock**, a fixed order that prevents deadlock between
two requests sharing one source and one identifier.

`pg_advisory_xact_lock` needs no table privilege. Measured as
`payflow_runtime` on the attested lab: `[ok] pg_advisory_xact_lock(1)`.

### 2.5 Behaviour when the database is unavailable

There is no explicit handling. `auth.py` catches only
`LoginSourceRateLimited` and `ClientAddressUnavailable`; any
database error propagates and FastAPI returns **HTTP 500**. The
login transaction aborts, so no session is created.

This is fail-closed, and it is the current behaviour under the
defect — measured in §1.3. It is correct on the security axis
and poor on the operational axis: a 500 is indistinguishable
from a code defect, carries no `Retry-After`, and is not
separately observable. §10 D-6.

---

## 3. Every audit-event dependency, and whether anything else breaks

### 3.1 Audit-event readers

Across the whole application there are exactly **two** reads of
`audit_events`, and both are the defect:

```
app/services/login_throttle.py:81         select(func.count(AuditEvent.id))
app/services/login_source_throttle.py:130 select(func.count(AuditEvent.id))
```

Every other reference constructs and appends rows. Writers are
`api/auth.py:137`, `api/session.py:149`,
`services/email_verification.py:115`,
`services/invitation_acceptance.py:200`,
`services/invitation_issuance.py:226`,
`services/membership_management.py:88`,
`services/membership_revocation.py:93`,
`services/session_auth.py:66` and the two throttles. None of
them reads a stored row.

`services/audit_integrity.py` is the guard the migration
docstring refers to. It inspects `session.new` in a
`before_flush` hook, so it validates pending payloads in memory
and issues no SQL. It is unaffected by this design and needs no
change.

### 3.2 Is any other application path incompatible?

**No.** Measured across all 20 tables of the `payflow` schema on
the attested lab, using `has_column_privilege`:

| Read surface for `payflow_runtime` | Tables |
|---|---|
| Every column readable | 16 |
| **Partially readable** | **1 — `audit_events`** |
| No column readable | 3 |

`audit_events` is the **only** table in the schema with a
partial read surface, so it is the only table where a query can
be refused for naming an ungranted column. Its readable set is
`['created_at', 'id']`; its denied set is `['action',
'actor_user_id', 'organization_id', 'payload', 'subject_id',
'subject_type']`.

The three unreadable tables are each unreachable from the
merchant runtime by design, and each was checked for a caller:

- `alembic_version` — no application code references
  `alembic_version`, `MigrationContext` or `ScriptDirectory`.
  Nothing reads the revision at runtime.
- `provider_webhook_credentials` — the zero-runtime-privilege
  policy from 7G.5A. Reached only through
  `services/provider_webhook_verification.py`, imported only by
  `api/provider_webhooks.py`, which `app/main.py` does not
  mount. It belongs to the separate verifier process and its
  own database identity.
- `webhook_quarantine_audit` — named only as a string in
  `services/webhook_quarantine_worker_preflight.py`, a
  diagnostic for a role that does not exist. Its only importer
  is its own test. The worker is dormant.

### 3.3 A second, independent manifestation in the write surface

Mapping the write surface surfaced a distinct problem that the
SELECT discussion hides. `payflow_runtime` **cannot write
`audit_events.created_at`** — the column is not in the
migration's six-column `INSERT` grant:

```
can the runtime role insert created_at? (tests seed it)
  [42501] INSERT ... (action, subject_type, subject_id, payload, created_at)
  [ok   ] INSERT ... (action, subject_type, subject_id, payload)
```

Normal appends succeed because `created_at` has a server
default. But the two window-boundary tests —
`test_old_failures_are_outside_sliding_window` and
`test_old_source_records_do_not_trigger_lockout` — seed
`created_at=old_time` explicitly through the runtime identity,
so they would fail with `42501` **even if the SELECT problem
were fixed**. Any replacement design inherits this constraint:
backdating a counter row must not be a runtime privilege, so
window-boundary tests must seed through the migrator identity.
§8 D-7 and §9.

Completing the write-surface audit: no table in the schema has a
`NOT NULL` column without a default that `payflow_runtime`
cannot insert, so there is no table the runtime role can reach
but not write. `PUBLIC` can `SELECT` 0 tables.

---

## 4. Proposed architecture

### 4.1 The separation

> Rate-limiter state and the audit record are two different
> things with two different lifetimes, two different
> readabilities and two different retention rules. The defect
> exists because one table was made to serve both.

The remediation introduces one dedicated table,
`payflow.login_throttle_attempts`, holding **only** the counter
rows the limiters read. It carries no payload, no actor, no
organisation and no free-text field.

The audit boundary is not touched at all. The proposed migration
issues **no statement against `audit_events`**, and the
reviewed grants from `d4f7b1e9c250` and `c7e1054a9b20` stand
byte for byte.

### 4.2 The audit event is still written

Recommended, subject to D-1: the throttles continue to append
`identity.login_failed` and `identity.login_source_attempt` to
`audit_events` exactly as today, **in addition** to the counter
row. The two writes happen in one transaction.

This matters because removing them would delete the forensic
record of failed logins — the evidence an incident responder
needs, and an input 7G.7 §7 already found under-served. After
this change:

- `audit_events` remains the append-only, unreadable forensic
  record. Nothing about it changes.
- `login_throttle_attempts` is the readable, prunable
  operational derivative that the limiter counts.

The cost is one extra small insert per login attempt. Write
volume to `audit_events` is unchanged from today.

### 4.3 Why row-per-attempt rather than an aggregated counter

A counter row per `(scope, fingerprint, window_start)` updated
with `ON CONFLICT DO UPDATE SET n = n + 1` was considered and
rejected:

- It converts the sliding window into a tumbling window, which
  permits up to 2× the threshold across a boundary. That is a
  **semantic weakening**, and §2.2's sliding behaviour is pinned
  by two existing tests.
- It requires `UPDATE` on the counter column. Row-per-attempt
  requires no `UPDATE` anywhere, which keeps the whole table
  immutable to the runtime role.
- It does not actually bound growth. The number of distinct
  fingerprints is unbounded either way, because an attacker
  chooses the emails and addresses.

Row-per-attempt preserves §2.2 exactly, needs only `INSERT` and
`SELECT`, and writes exactly the same number of rows per login
attempt as the system writes to `audit_events` today — so it
introduces no new growth rate, and unlike audit rows these are
prunable.

---

## 5. Proposed schema

```sql
CREATE TABLE payflow.login_throttle_attempts (
    id          uuid        NOT NULL DEFAULT gen_random_uuid(),
    scope       varchar(32) NOT NULL,
    fingerprint varchar(32) NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT pk_login_throttle_attempts PRIMARY KEY (id),

    CONSTRAINT ck_login_throttle_attempts_scope
        CHECK (scope IN ('login_identifier', 'login_source')),

    CONSTRAINT ck_login_throttle_attempts_fingerprint
        CHECK (fingerprint ~ '^[0-9a-f]{32}$')
);

CREATE INDEX ix_login_throttle_attempts_bucket
    ON payflow.login_throttle_attempts
    (scope, fingerprint, occurred_at DESC);

CREATE INDEX ix_login_throttle_attempts_occurred_at
    ON payflow.login_throttle_attempts (occurred_at);
```

Design notes, each load-bearing:

- **No foreign keys.** Deliberate. The table references no user,
  organisation or audit row, so it cannot be used to pin, block
  or infer anything about those tables, and no `REFERENCES`
  privilege is needed anywhere.
- **`ck_..._fingerprint` is a PII guard.** The pattern admits
  only 32 lowercase hex characters, so a future code change that
  accidentally passed a raw email address or IP literal is
  rejected by the database rather than silently stored.
  Measured: inserting `'user@example.com'` fails with `23514`.
- **`ck_..._scope` closes the bucket namespace**, so a code
  defect cannot invent a third scope that no limiter reads and
  that therefore silently counts nothing.
- **`occurred_at` defaults to `now()`** — transaction start
  time — and is not writable by the runtime role, so a counter
  row cannot be backdated out of its own window.
- **The bucket index** makes the window count an index-only scan
  over at most `threshold` rows.
- **The second index** exists only so the pruning `DELETE` in
  §6.4 does not seq-scan; the bucket index is unusable for it
  because `scope` leads.
- **Reuses the existing fingerprints.** `login_fingerprint` and
  `source_fingerprint` are unchanged, so the HMAC construction,
  domain separation and secret-length check in §2.1 carry over
  untouched and no new key material is introduced.

A mapped model is added for schema management. Note that
`tests/test_model_metadata.py::EXPECTED_TABLES` is an exact-set
assertion and must be extended in the same change.

---

## 6. Exact SQL operations and required privileges

### 6.1 The three runtime statements

Unchanged from today — no privilege required:

```sql
SELECT pg_advisory_xact_lock($1);
```

The window count. The cutoff moves into SQL (see D-3):

```sql
SELECT count(*)
FROM payflow.login_throttle_attempts
WHERE scope = $1
  AND fingerprint = $2
  AND occurred_at >= now() - $3::interval;
```

The append. **It must carry no `RETURNING` clause** (see §6.3):

```sql
INSERT INTO payflow.login_throttle_attempts (scope, fingerprint)
VALUES ($1, $2);
```

### 6.2 The grants

Exactly three statements, in this order:

```sql
REVOKE ALL PRIVILEGES ON TABLE payflow.login_throttle_attempts
    FROM PUBLIC, payflow_runtime;

GRANT SELECT (scope, fingerprint, occurred_at)
    ON TABLE payflow.login_throttle_attempts TO payflow_runtime;

GRANT INSERT (scope, fingerprint)
    ON TABLE payflow.login_throttle_attempts TO payflow_runtime;
```

Revoke-before-grant follows `d4f7b1e9c250`, so the end state is
the stated matrix rather than its union with whatever a database
already held.

`id` is granted nothing. `occurred_at` is readable but **not
insertable**. No `UPDATE`, `DELETE`, `TRUNCATE`, `REFERENCES` or
`TRIGGER` is granted to anyone, and no privilege is granted to
`payflow_webhook_verifier`, `payflow_webhook_ingestor` or
`PUBLIC`.

Measured effective matrix under exactly these three statements:

```
table-level SELECT/INSERT/UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER = all False

column id           SELECT=False  INSERT=False  UPDATE=False
column scope        SELECT=True   INSERT=True   UPDATE=False
column fingerprint  SELECT=True   INSERT=True   UPDATE=False
column occurred_at  SELECT=True   INSERT=False  UPDATE=False
```

All seven table-level privileges are false, which is the proof
that nothing was granted table-wide: `has_table_privilege` is
true only for a privilege held on the whole table.

### 6.3 Two measured constraints on the implementation

**`count(*)` naming no column is permitted** under column-level
`SELECT` — measured `[ok] count(*) bare -> [(0,)]`. So the count
need not name `id`, and `id` can stay ungranted.

**The ORM cannot be used to write this table.** Measured:

```
3e. insert with RETURNING id (what the ORM emits):
  [42501] INSERT ... RETURNING id: permission denied
```

Both ORM paths fail, for different reasons:

- a model with `default=uuid.uuid4` sends `id` in the column
  list → refused, because `INSERT (id)` is not granted;
- a model with only `server_default` makes SQLAlchemy add
  `RETURNING id` → refused, because `SELECT (id)` is not granted.

So the service **must** use a Core `insert()` executed via
`db.execute(...)`, not `db.add()`. This is a hard requirement of
the privilege design, not a style preference, and §9 includes a
test that pins it. D-2 offers the alternative of granting
`SELECT (id)` to permit `db.add()`.

### 6.4 Pruning

Retention is an operator action run with the **migrator**
identity, never the runtime identity:

```sql
DELETE FROM payflow.login_throttle_attempts
WHERE occurred_at < now() - interval '24 hours';
```

24 hours is ~96× the longest window (15 minutes), which leaves
ample forensic headroom while bounding the table. The audit log
retains the permanent record regardless, so pruning this table
destroys no evidence.

**The runtime role is deliberately given no `DELETE`.** If it
had one, an SQL-injection defect or a leaked runtime credential
could clear a bucket and reset its own lockout, defeating
brute-force protection entirely. The existing CI gate already
enforces this: `scripts/ci_privilege_matrix.py` asserts
*"runtime holds no DELETE, TRUNCATE or TRIGGER anywhere"*, so a
future change that granted it would fail the build rather than
pass quietly.

Failing to prune degrades storage only, never correctness: the
bucket index keeps the window count on at most `threshold` rows
however large the table grows. So the design has no hard
dependency on a scheduler, which 7G.7 G2 established does not
yet exist. D-2 asks whether to add a dedicated pruner role now
or defer until there is something to run it.

---

## 7. Migration and downgrade

### 7.1 Shape

| | |
|---|---|
| `down_revision` | `b2d5c81f4a37` (current single head) |
| Statements against `audit_events` | **none** |
| Roles created or altered | **none** |
| Memberships granted | **none** |
| Definer-rights functions | **none** |

The migration follows the reviewed structure of
`f1a9d4e82c73` and `b2d5c81f4a37`: module-level constants for
the column lists, a `check_preconditions(bind)` gate, and
`grant_statements()` / `revoke_statements()` exposed so tests can
assert the rendered SQL without executing it.

### 7.2 Precondition gate

Before issuing any grant, the migration refuses unless
`payflow_runtime` is present and matches the operator-managed
specification exactly:

- exists and can log in;
- not `SUPERUSER`, `CREATEDB`, `CREATEROLE`, `REPLICATION` or
  `BYPASSRLS`;
- `NOINHERIT`, `rolconnlimit = 10`;
- holds **no** role memberships, checked recursively;
- is not configured read-only.

The migration **creates no role**. Role provisioning stays with
the operator and with `scripts/ci_bootstrap_database.py`, so the
privilege model remains reproducible from source without the
migration chain being able to mint identities.

### 7.3 Downgrade

Downgrade is permitted here, which is a deliberate difference
from `c7e1054a9b20`, whose downgrade raises because reversing it
would re-open audit history to the application. This table holds
operational state, not audit history, so its reversal destroys
no evidence:

```sql
REVOKE ALL PRIVILEGES ON TABLE payflow.login_throttle_attempts
    FROM PUBLIC, payflow_runtime;
DROP TABLE payflow.login_throttle_attempts;
```

**Operational warning to be recorded in the runbook:** a
downgrade drops live counter rows, so every active lockout is
cleared the moment it runs and the limiters start from zero.
Combined with §7.4, a downgrade on a running deployment also
breaks login outright. It is a maintenance-window operation.

### 7.4 Deployment ordering is load-bearing

The new code cannot run before the table exists, and the old
code is already broken. Required order:

1. apply the migration (table + grants);
2. deploy the application change.

Between the two steps the old code keeps returning 500 on
login — no worse than today. The reverse order would leave the
new code failing on a missing relation, i.e. the same outage
with a different SQLSTATE. Because login is already fully
broken, there is no working state to regress, so no maintenance
window is required for the forward path.

---

## 8. Runtime privilege matrix, before and after

Measured before (attested lab at `b2d5c81f4a37`), proposed after:

| | Before | After |
|---|---|---|
| Tables in `payflow` | 20 | 21 |
| Tables `payflow_runtime` can reach | 17 | 18 |
| Tables with a **partial read** surface | 1 (`audit_events`) | 2 (`audit_events`, `login_throttle_attempts`) |
| Tables with **no** readable column | 3 | 3 |
| `audit_events` readable columns | `created_at`, `id` | **`created_at`, `id` — unchanged** |
| `audit_events` `UPDATE`/`DELETE`/`TRUNCATE`/`REFERENCES` | all false | **all false — unchanged** |
| Runtime `DELETE`/`TRUNCATE`/`TRIGGER` anywhere | none | none |
| Tables `PUBLIC` can `SELECT` | 0 | 0 |
| `payflow_webhook_verifier` reachable tables | 2 | **2 — unchanged** |
| `payflow_webhook_ingestor` reachable tables | 1 | **1 — unchanged** |

The only delta is one new table with column-level `SELECT` on 3
of 4 columns and column-level `INSERT` on 2 of 4, and no
table-level privilege at all. Verified after the prototype's
rollback, on a fresh connection:

```
audit_events readable by runtime: ['created_at', 'id']
```

`scripts/ci_privilege_matrix.py` must be extended in the same
change to pin the new table's expected column sets, so the
matrix remains an exact-set assertion rather than a lower bound.

---

## 9. Concurrency and failure-mode analysis

### 9.1 Concurrency

The locking design is **unchanged**: the same
`pg_advisory_xact_lock` on the same key derived from the same
digest, taken in the same order, before the count. The window
count and the append simply move to a different table inside the
same transaction. So §2.4's reasoning carries over unmodified,
and the two existing concurrency tests continue to describe the
real behaviour.

Verified in the prototype, as `payflow_runtime`: the lock is
acquired, three appends land, the subsequent count returns
exactly `3`, a different fingerprint returns `0`, and the same
fingerprint under the other scope returns `0` — so buckets are
isolated on both dimensions.

**Not verified here, and therefore in the §10 test plan:** true
two-session concurrency. The prototype runs in one rolled-back
transaction, and a second session cannot see an uncommitted
table, so a cross-session lock-contention test is only possible
once the migration is applied. The claim that locking is
unchanged rests on reading the code and on the existing tests,
not on a new two-session measurement.

### 9.2 Window boundary

Verified with a row seeded 30 minutes old, as `payflow_runtime`:

```
  [ok   ] total rows for FP_B (no window)        -> [(1,)]
  [ok   ] FP_B inside the 15 minute window       -> [(0,)]
```

An expired attempt is excluded, so the sliding window of §2.2
holds. The seed had to be written by the table owner, because
the runtime role cannot write `occurred_at` — the §3.3
constraint, reproduced by design.

### 9.3 Every write the design must refuse

All measured as `payflow_runtime` against the prototype,
all `42501`:

| Attempt | Why it must fail |
|---|---|
| `UPDATE occurred_at` | would slide a row into or out of a window |
| `UPDATE fingerprint` | would move an attempt between buckets |
| `DELETE` | **would reset a lockout** |
| `TRUNCATE` | would clear every lockout |
| `INSERT (… , occurred_at)` | would backdate an attempt out of its window |
| `INSERT (id, …)` | would let the caller choose a primary key |
| `SELECT id` | not needed; withheld to keep the surface minimal |

And the malformed-key guards, all `23514`:

| Attempt | Constraint |
|---|---|
| `scope = 'admin_bypass'` | `ck_login_throttle_attempts_scope` |
| `fingerprint = 'user@example.com'` | `ck_login_throttle_attempts_fingerprint` |
| `fingerprint = 'abcd'` | `ck_login_throttle_attempts_fingerprint` |

The audit boundary was re-checked from inside the same
transaction: `runtime still cannot read audit_events` → `42501`,
and `UPDATE`/`DELETE`/`TRUNCATE`/`REFERENCES` all false.

### 9.4 Failure modes

| Failure | Behaviour | Verdict |
|---|---|---|
| Counter table unreachable (outage, privilege regression) | the throttle statement raises inside `with db.begin():`; the transaction aborts; no session row is written; no cookie is set | **fail-closed by transaction atomicity.** Login is denied, never silently un-throttled. §10 D-6 converts the surfaced 500 into a 503. |
| Migration applied, application not yet deployed | old code still queries `audit_events` → 500 | no change from today (§7.4) |
| Application deployed, migration not applied | `42P01 undefined_table` → 500 | same outage, different SQLSTATE; ordering in §7.4 prevents it |
| Pruning never runs | table grows; window count stays index-only over ≤ `threshold` rows | storage degradation only, never incorrect throttling |
| Advisory-lock contention on one bucket | requests for that bucket serialise; `payflow_runtime` has `connlimit 10`, so a flood against one fingerprint can occupy the pool while waiting | **pre-existing, not introduced here.** Worsened by 7G.7 **G11**: `payflow_runtime` has no `statement_timeout` or `idle_in_transaction_session_timeout`, so a waiter can block indefinitely. Setting those is a dependency, not part of this design. |
| Clock skew between application and database | eliminated for the window, see D-3 | improvement over today |
| `login_throttle_secret` rotated | every fingerprint changes, so all buckets reset once and in-flight lockouts clear | pre-existing property of the HMAC keying; unchanged. Worth a runbook line. |
| Leaked runtime credential | attacker can read bucket volumes and append rows, but cannot delete, update or backdate; cannot clear a lockout | strictly better than granting `DELETE` |

### 9.5 Information exposure

The counter table is readable by the runtime role, where
`audit_events` was not. What becomes readable is the set of
`(scope, fingerprint, occurred_at)` triples.

- A fingerprint is a 128-bit truncated HMAC-SHA256 under
  `login_throttle_secret`, which lives only in the application
  process environment and never in the database. Without the
  secret a fingerprint is not invertible to an email or an IP.
- With the secret, an attacker could confirm whether a *guessed*
  email or address attempted login — a membership oracle, not a
  disclosure. That is the same property the current audit rows
  have, and the secret is the same secret.
- What is newly readable is **activity volume per opaque
  bucket**. This is materially less than the `audit_events` read
  surface the withheld grant protects: no `action`, no
  `payload`, no `actor_user_id`, no `organization_id`.
- `SELECT` on `fingerprint` is **irreducible**, because §1.2
  proves a `WHERE` column needs the same grant as a projected
  one. There is no narrower design that still counts buckets
  without a definer-rights function, which is forbidden without
  separate review.

Residual risk, disclosed rather than designed away: a runtime
read of this table reveals per-bucket login volume. Accepted on
the grounds that the alternative is a broken limiter.

---

## 10. Decisions required before implementation

| # | Decision | Recommendation |
|---|---|---|
| **D-1** | Keep appending `identity.login_failed` and `identity.login_source_attempt` to `audit_events` in addition to the counter row? | **Yes.** Dropping them would delete the forensic record of failed logins, which 7G.7 §7 already found thin. Costs one small insert per attempt and leaves `audit_events` write volume exactly as today. |
| **D-2** | Pruning ownership: operator-run migrator `DELETE` now, or a fifth role `payflow_throttle_pruner` holding only `DELETE` on this table? | **Migrator-run now.** There is no scheduler to run a pruner (7G.7 G2), failing to prune costs storage and not correctness, and a fifth identity is better introduced together with the thing that would use it. Revisit when a scheduler exists. |
| **D-3** | Move the window cutoff from Python (`datetime.now(timezone.utc) - WINDOW`) into SQL (`occurred_at >= now() - interval`)? | **Yes.** It removes application/database clock skew from a security control, and makes the inserted row and the cutoff share one transaction timestamp. It is a deviation from §2.2's implementation, though not from its intent, so it needs explicit sign-off. |
| **D-4** | Should a successful login reset the per-email failure counter? | **No — preserve today's behaviour.** Not resetting is the brute-force-resistant choice. Changing it is a security-semantics change that belongs in its own reviewed phase, not smuggled into a remediation. |
| **D-5** | `Retry-After: 900` is sent for source refusals whose window is 600s. Correct it to 600? | **Yes**, and send each limiter its own window. Cosmetic, honest, and no security effect. |
| **D-6** | Convert a counter-store failure from HTTP 500 to an explicit 503 with `Retry-After`? | **Yes**, narrowly: catch only the database error classes around the throttle calls, log the exception *class* and never the parameters (they carry fingerprints), and re-raise as 503. Fail-closed is already guaranteed by transaction atomicity, so this is observability and UX, not a security control — and the catch must stay narrow enough that a genuine code defect does not disappear into a 503. |
| **D-7** | The two window-boundary tests must seed `occurred_at` through the migrator identity, since runtime cannot write it. Accept that test-harness change? | **Yes.** It is the same remediation shape as the 7G.8 CAUSE B/C test debt, and it correctly reflects that backdating is not a runtime capability. |

---

## 11. What this phase actually did to the database

Every operation ran against the disposable isolated lab
`127.0.0.1:55434/payflow_lab_20261123`. **Port 5432 was never
addressed**, and every script asserts `PORT != 5432` before
connecting.

`lab/attest.py` was run independently immediately before each of
the five database operations and passed all 11 checks every
time, with the postmaster start epoch constant at
`1795413997.680202` — so no restart invalidated an attestation,
and no attestation was reused across a restart. Each probe
additionally re-read the start epoch itself and refuses to
proceed on a mismatch, so the measurement is bound to the
attestation rather than merely preceded by it.

Operations performed:

1. `throttle_probe.py` — read-only; defect reproduction and
   read-surface mapping. Every statement in a rolled-back
   savepoint.
2. `write_surface.py` — catalog queries only; no statement
   against any application table.
3. `run_throttle_tests.py` — the two throttle suites; the
   existing fixtures roll back their outer transaction.
4. `login_failure_mode.py` — one real login request; the
   enclosing transaction rolled back.
5. `design_prototype.py` — the proposed table, index and grants
   created inside **one** transaction and rolled back
   unconditionally via `force_rollback=True`.

Proof the lab is unchanged, taken on a **new connection** after
the prototype's rollback:

```
proposed table exists after rollback: False
payflow schema table count: 20 (was 20)
alembic revision: ['b2d5c81f4a37']
audit_events readable by runtime: ['created_at', 'id']
```

No migration file was written. No role was created or altered.
No grant survives. No application file, migration or schema
object was modified. The known-failure baseline
`ci/known_failures.txt` was not edited, so the 18 CAUSE A
failures remain recorded and un-reclassified.

**Disclosure.** The prototype in step 5 issued `CREATE TABLE`
and `GRANT` statements as the lab superuser, with `SET ROLE
payflow_runtime` to exercise them under the restricted identity,
before rolling the whole transaction back. I judged this to be
within "do not change existing role grants, migrations, or
schema" — it created a new object rather than altering an
existing one, and left no trace — and worth doing, because it
moves §6 and §9 from argument to measurement. If you read that
restriction more strictly, the output of step 5 should be
treated as a proposal rather than evidence, and the §9.3 refusal
table would need re-measuring during implementation. Flagging it
rather than leaving it for you to find.

---

## 12. Test plan

### 12.1 Offline, no database

| Test | Asserts |
|---|---|
| migration renders exactly 3 grant statements, in order | no statement drift |
| rendered grants name only `payflow_runtime` | no verifier/ingestor/PUBLIC grant |
| rendered grants contain no `UPDATE`, `DELETE`, `TRUNCATE`, `REFERENCES`, `TRIGGER` | forbidden-privilege set |
| the migration source contains no occurrence of `audit_events` | the audit boundary is untouched **by construction** |
| the migration creates no role and grants no membership | role provisioning stays with the operator |
| `INSERT` column tuple is exactly `(scope, fingerprint)` | `id` and `occurred_at` stay unwritable |
| `SELECT` column tuple is exactly `(scope, fingerprint, occurred_at)` | `id` stays unreadable |
| the service emits a Core `insert()` with **no** `RETURNING` and no `id` | pins §6.3, which is a privilege requirement |
| the service's count names only the three granted columns | prevents re-introducing the defect |
| `down_revision == "b2d5c81f4a37"` and the chain has one head | single-head invariant |
| fingerprints are unchanged for a fixed secret | no bucket churn on deploy |
| the window cutoff is rendered as SQL, not a Python literal | pins D-3 |

### 12.2 Restricted-role database tests, against the attested target

These run through the shared CI/attested-target harness, with no
target-guard bypass, as `payflow_webhook_*`-style privilege
suites already do.

| Test | Asserts |
|---|---|
| effective matrix equals §6.2 exactly, via `has_table_privilege` and `has_column_privilege` | all 7 table-level privileges false; the 4 columns' 12 privilege bits exact |
| `UPDATE`, `DELETE`, `TRUNCATE`, backdated `INSERT`, `INSERT (id)`, `SELECT id` each refused with `42501` | §9.3, re-measured post-migration |
| `scope` and `fingerprint` check constraints reject `'admin_bypass'`, a raw email and a short string with `23514` | §5 guards |
| five failures then a sixth request → 429, and the counter holds 5 | threshold and §2.2 |
| a blocked request appends no row | lockouts cannot self-extend |
| a row seeded 30 minutes old (**via the migrator**) does not trigger a lockout | sliding window; D-7 |
| 30 attempts across 30 distinct emails from one source → source refusal | §2.1 independence of buckets |
| a per-email refusal still records a source attempt | §2.3 |
| distinct fingerprints and distinct scopes do not interfere | bucket isolation on both dimensions |
| a correct password **succeeds** | the regression test for this entire defect |
| `audit_events` readable columns are still exactly `{id, created_at}` after the migration | the boundary is intact in the measured end state |
| the audit event is still appended for both actions | D-1 |
| **two concurrent sessions** against one bucket admit exactly the threshold | the §9.1 gap, closable only post-migration |
| transaction rollback leaves no counter row | the limiter cannot be poisoned by a failed request |
| downgrade then re-upgrade restores a byte-identical matrix | §7.3, matching the 7G.8 cycle gate |
| the migration refuses against a role with a membership, or wrong attributes | §7.2, against the live catalog |

### 12.3 CI gate changes required in the same change

- extend `scripts/ci_privilege_matrix.py` with the new table's
  exact expected column sets, keeping it an exact-set assertion;
- remove the 18 CAUSE A entries from `ci/known_failures.txt`
  **only when they actually pass** — the exact-set gate fails
  the build on a repaired-but-still-listed failure, which is the
  mechanism that forces this;
- extend `tests/test_model_metadata.py::EXPECTED_TABLES`;
- confirm the `offline-guard` job still refuses every connection.

The 7G.8 gate is what makes this verifiable: the suite must move
from 167 recorded failures to 149, with no new failure and no
reclassification.

---

## 13. Risks

| Risk | Severity | Mitigation |
|---|---|---|
| The fix is adopted but the 18 tests are rewritten to assert the new table without asserting login works | High | §12.2 includes "a correct password succeeds" as the named regression test |
| A later change grants `DELETE` for convenient pruning | High | already blocked by the CI matrix assertion; §12.1 adds a rendered-SQL assertion |
| A later change grants the three withheld audit columns "to simplify" | High | §12.1 asserts the migration source never names `audit_events`; the matrix pins the readable set |
| Advisory-lock contention exhausts the 10-connection runtime pool | Medium | pre-existing; depends on 7G.7 **G11** timeouts, which this design does not fix and must not be assumed to |
| Unpruned growth | Low | storage only; bucket index keeps counts index-only |
| Counter rows readable where audit rows were not | Low | §9.5, disclosed and accepted |
| Downgrade in production clears live lockouts | Low | §7.3 runbook warning; maintenance-window operation |
| Secret rotation silently resets every bucket | Low | pre-existing; runbook line |

Out of scope and explicitly **not** addressed here: 7G.7 G10
(no RLS), G11 (no runtime statement timeout), G16
(`payment_attempts` UPDATE gap), G2 (no production environment),
G5/G6 (KMS envelope encryption). None is a prerequisite for this
remediation, and G11 is named above as a dependency for the
contention failure mode rather than a blocker.

---

## 14. Recommendation

**APPROVE**, conditional on the seven decisions in §10 being
resolved — D-1, D-2 and D-3 materially shape the implementation,
and D-4 through D-7 are confirmations.

The reasoning:

- The root cause is confirmed by live measurement, not
  inference, and the failure is reproduced end to end through
  the real endpoint.
- The read surface is proven irreducible, so moving the data is
  the only remedy that does not weaken the audit boundary.
- The proposed design preserves every semantic in §2 — same
  fingerprints, same thresholds, same sliding windows, same
  advisory locking, same fail-closed behaviour — with one
  deliberate improvement (D-3) that is called out for sign-off
  rather than slipped in.
- Its full privilege matrix, every refusal it depends on, and
  its constraint guards were measured under the restricted role
  and then rolled back, leaving the lab provably unchanged.
- It adds one table, three grant statements and no role, and the
  audit boundary is untouched by construction — a property a
  test asserts from the migration source itself.

What approval is **not**: this design does not make the system
production-ready. 7G.7's **NO-GO** stands. It closes one
production-blocking defect and leaves the other registered gaps
exactly where they were.

Two honest limits on the evidence, repeated here so they are not
buried: cross-session concurrency is argued from unchanged code
and existing tests rather than newly measured (§9.1), and the
prototype's privilege evidence depends on accepting the
rolled-back `CREATE`/`GRANT` disclosed in §11.
