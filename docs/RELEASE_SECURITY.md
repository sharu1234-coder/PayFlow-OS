# PayFlow OS ? Release Security Checklist

## Status
PRELAUNCH ? production launch approval: NOT GRANTED.

A successful unit or CI test run does not grant production
approval or establish regulatory compliance.

## Verified development controls
- Private GitHub repository was verified.
- Explicit APP_ENV requirement is implemented.
- Prelaunch API lockdown is implemented and tested.
- Authentication and tenant RBAC tests exist.
- Source secret-pattern and pinned dependency audits run in CI.

These are development and CI findings, not production controls
proven in a live environment.

## CI verification pipeline (Phase 7G.8)

### Status of the previous evidence - WITHDRAWN

The earlier entry "CI tests on commit d358ae4 passed on GitHub"
has been removed. That commit is dated 2026-11-16 and is 62
commits behind the current tree. More importantly, Phase 7G.7
established that the workflow in place at the time could not
complete at all on a clean runner, for two independent reasons:

- it provisioned only `payflow_migrator` and `payflow_runtime`,
  while migrations `f1a9d4e82c73` and `b2d5c81f4a37` refuse to
  grant unless their operator-managed role already exists, so
  `alembic upgrade head` could not finish; and
- it ran the suite with no approved database target declared, so
  the session connection guard refused every connection.

No CI evidence should be relied on for any commit after
d358ae4 until a run on the current tree is recorded below.

### The restored pipeline

`.github/workflows/backend-ci.yml` now runs three jobs:

- **offline-guard** - no database in reach. Proves the
  default-deny connection guard refuses every connection when no
  target is declared, and that a database test cannot run
  without one.
- **database-suite** - installs PostgreSQL 18 on the runner,
  creates a disposable cluster in the runner's own temporary
  directory on port 55433, provisions the four
  operator-managed roles, attests the instance, migrates,
  verifies a single applied head, measures the privilege matrix,
  runs a downgrade and re-upgrade and compares the matrix,
  runs the suite, gates on the recorded failure baseline, and
  runs the negative controls.
- **security** - source secret-pattern scan and `pip-audit`
  against the pinned lock file.

Properties that must not be undone by a later edit:

- PostgreSQL runs natively on the runner rather than as a
  service container, because the suite's attestation requires
  the server to agree it is reachable on the IPv4 loopback and a
  container reached through a published port reports its own
  bridge address.
- Port 5432 is refused outright by every `scripts/ci_*.py`
  script, and `PAYFLOW_TEST_DB_PROTECTED_PORT_APPROVAL` is never
  set anywhere in CI, so the protected port cannot be authorised
  even by a misconfiguration.
- `PAYFLOW_TEST_DB_APPROVED_TARGET` is never a literal. It is
  published by `scripts/ci_attest_target.py` only after eleven
  checks pass against the live server, including that the data
  directory belongs to the runner and that the instance started
  within the hour.
- The bootstrap grants no table, column, sequence or function
  privilege, and sets no default privileges. Every privilege in
  the end state comes from an explicit migration grant, which
  closes Phase 7G.7 gap G18.

### Recorded evidence

Verified on 2026-11-24 by executing the identical steps, with the
identical scripts, against a freshly created disposable
PostgreSQL 18 cluster on the IPv4 loopback. All 14 pipeline steps
passed, including 10 of 10 negative controls.

**A GitHub Actions run has not yet occurred, because nothing has
been committed or pushed.** This evidence is local execution of
the same pipeline, not a runner result, and the checklist entry
above stays withdrawn until a run on the current tree is
recorded.

### Honest status of the test suite

The restored gate immediately surfaced **167 pre-existing test
failures** that had never run against the reviewed
least-privilege database model. They are recorded individually,
with a cause per group, in `ci/known_failures.txt`, and
`scripts/ci_assert_suite_result.py` gates the build on the
failing set being exactly that list: a new failure fails the
build, and so does a repaired one, so the recorded debt must
shrink rather than rot.

One of those causes was **production-blocking** and was not a
test defect. Phase 7G.10 closed it; see below. The baseline now
holds **99** entries, every one a test-harness defect.

The database-backed PostgreSQL suites are unaffected and remain
green; the baseline contains no entry from them, and a test
asserts that.

## Login throttling remediation (Phase 7G.10)

### The defect, and why it mattered

`app/services/login_throttle.py` and
`app/services/login_source_throttle.py` both counted rows in
`audit_events` filtered on `action`, `subject_type`,
`subject_id` and `created_at`. Migration `d4f7b1e9c250`
deliberately makes that table append-only and unreadable -
`payflow_runtime` holds `SELECT` on `id` and `created_at` only.
PostgreSQL requires `SELECT` on every referenced column,
including one that appears only in `WHERE`.

Measured end to end against the attested lab, before the fix: a
login with the **correct** password for a verified user returned
**HTTP 500**, issued no session cookie, and leaked no internal
detail. The source limiter runs before the per-email limiter and
before password verification, so the denial was total: no caller
could authenticate at all.

It failed closed rather than open, so it was an availability
defect and not an authentication bypass. That is the only
mitigating fact about it.

### What was done

Migration `a6d1f94c73b2` adds a dedicated counter table,
`payflow.login_throttle_attempts`, and the limiters read and
append there instead. One row per counted attempt, so the
sliding windows, thresholds, bucket keying and advisory locking
of the original implementation are unchanged.

**The audit grant was not widened.** The migration issues no
statement against `audit_events`, and
`tests/test_login_throttle_store_migration.py` asserts that from
the migration's own parsed source, with prose and comments
stripped, so a future edit cannot reintroduce one quietly.

Properties that must not be undone by a later edit:

- The runtime role holds `SELECT` on three columns and `INSERT`
  on two, and **no table-level privilege at all**. It cannot
  `UPDATE`, `DELETE` or `TRUNCATE` a counter row, cannot write
  `occurred_at` so cannot backdate an attempt out of its own
  window, and cannot read or write `id`. It therefore **cannot
  reset a lockout**.
- Retention is an operator action run with the migrator
  identity. Granting the runtime role `DELETE` would let an
  injection defect or a leaked runtime credential clear its own
  bucket, which is the single privilege that would defeat the
  limiter outright. `scripts/ci_privilege_matrix.py` already
  asserts the runtime role holds no `DELETE` anywhere.
- The counter is row-per-attempt, not an aggregated
  `(bucket, window_start)` counter. An aggregate turns a sliding
  window into a tumbling one, which admits up to twice the
  threshold across a boundary.
- The window cutoff stays application-side. Moving it into SQL
  would remove clock skew, but that is a semantic change and
  decision D-3 did not authorise it.
- The forensic audit event is still appended alongside the
  counter row (decision D-1), so the record of a failed login
  survives. It is verified with the migrator identity, because
  the application deliberately cannot read it.

### Correction to Phase 7G.8's own analysis

Phase 7G.8 attributed 18 of the 167 failures to this defect and
96 to "tests reading the audit log they wrote". Both groups
reported `permission denied for table audit_events`, so grouping
them by the table named in the error could not separate them.

Fixing the login defect repaired **68** baseline failures, not
18: any test that authenticates goes through the login endpoint.
The earlier estimate understated the blast radius by nearly a
factor of four. The suite moved from 167 failing to 99, with
zero new failures.

### Harness debt closed in the same phase

Two files had been excluded from the gate and are now inside it:

- `tests/test_payment_order_postgres.py` was `--ignore`d because
  it hardcoded `payflow_db` on port 5432 and asserted that
  identity in its fixture, so the only database it could ever
  run against was the protected one. It now resolves its target
  through `tests/_lab_target.py` like every other PostgreSQL
  suite. The `--ignore` is gone and a test asserts the suite
  ignores no file at all.
- `tests/test_payment_orders_api_postgres.py` had a
  self-contradictory guard: it required `PAYFLOW_HTTP_TEST_DB`
  to name a disposable database that no longer existed, **and**
  required the configured database to be `payflow_db`, **and**
  then built its own engine for that disposable name on the same
  host and port - which was the protected port. No environment
  could satisfy all three. It now uses the shared harness, skips
  when the optional selector is absent, and **fails** rather
  than skipping when the selector names anything other than the
  declared target. All three behaviours are verified.

## Required before production approval
- [ ] Production threat model and independent security review.
- [ ] Enforced branch protection or approved compensating controls.
- [ ] Production secrets manager and secret rotation procedure.
- [ ] Verified TLS, network isolation and trusted proxy policy.
- [ ] Production database backup, retention and restore testing.
- [ ] Approved RPO/RTO supported by recovery drills.
- [ ] Centralized redacted logs, monitoring and alerting.
- [ ] Incident response contacts and exercised runbook.
- [ ] Staging deployment and rollback rehearsal.
- [ ] Live payment provider contracts and credential boundaries.
- [ ] Webhook verification, replay defense and idempotency tests.
- [ ] Reconciliation, ledger integrity and operational controls.
- [ ] Privacy, regulatory and contractual requirements review.
- [ ] Production acceptance by the designated release authority.

## Source-control governance
Branch protection was not enabled during initial setup because
GitHub returned HTTP 403 to the current credentials.

Until enforcement is available, use feature branches, pull
requests and passing CI before merging. Direct pushes remain a
governance risk and are not automatically blocked.

## Payment and data boundaries
PayFlow is intended as an orchestration and merchant operations
service, not as a holder of merchant or customer funds.

Do not store raw cardholder credentials or introduce real-money
processing without separately approved provider integration,
data minimization, applicable compliance review and operations.

Do not infer payment regulatory approval from a passing test suite.

## Evidence and sign-off
The release authority must record each verified control, the
supporting evidence, any approved exception, and sign-off date.

No checklist item should be marked complete solely because a
document describing the intended process exists.

## Payment audit trail and observability (Phase 7G.11)

### The payment audit trail

`payflow.payment_audit_events` (migration `c8b4e27a91d6`)
records the payment and webhook domain. Phase 7G.7 gap **G14**
is closed for the order, attempt, transition and cancellation
lifecycles; two sub-items are deliberately not wired and are
listed under open blockers below.

**It is a second table, not a second audit system.** G14's own
note said to reuse `audit_events`, which turned out to be
impossible for five measured reasons. Four are schema facts:
`correlation_id`, `actor_type`, `outcome`, `related_order_id`
and a deduplication key have no column there;
`organization_id` is nullable; `actor_user_id` is a foreign key
into `users`, so a provider or system actor cannot be recorded
at all; and `subject_id` is a singular `varchar(100)`. The fifth
is decisive: `audit_events` is deliberately unreadable by
`payflow_runtime`, so a tenant-scoped read — and the
requirement that tenant A cannot read tenant B's events — is
not expressible on it without widening the grant Phase 7G.10
was forbidden to widen.

The two trails are disjoint. Identity and session events keep
going to `audit_events`, unchanged; payment and webhook events
go to the new table. Nothing is written to both, and a test
asserts the two vocabularies do not intersect.

Properties that must not be undone by a later edit:

- `payflow_runtime` holds `SELECT` on 12 columns and `INSERT`
  on 11, and **no table-level privilege at all**. No `UPDATE`,
  `DELETE`, `TRUNCATE`, `REFERENCES` or `TRIGGER`, so a
  recorded event cannot be altered or removed by the
  application.
- `id` and `occurred_at` are server-side only, so a caller
  cannot choose a primary key or backdate an event out of a
  reporting range.
- `dedupe_key` is writable but **not readable**, so a merchant
  cannot enumerate provider event identifiers through the trail.
- `organization_id` is `NOT NULL` with a `RESTRICT` foreign key,
  so an event always belongs to exactly one existing tenant and
  a tenant with recorded payment history cannot be deleted while
  it exists.
- A mandatory audit write has **no exception handling** and runs
  inside the caller's transaction, so a business operation whose
  audit write fails does not take effect. Verified live: with the
  audit insert forced to fail, no payment order survives.
- Tenant isolation is enforced by the service, which authorizes
  through `get_accessible_organization` **before** it filters.
  Row-level security is still absent (gap **G10**), and a test
  asserts RLS is off so the position cannot be overstated.
- The migration issues no statement against `audit_events`, and
  a test asserts that from its parsed source with prose and
  comments stripped.

### Observability

`app/core/observability.py` and `app/core/metrics.py` close gap
**G15**. Both entrypoints install the same correlation
middleware and the same JSON formatter, so a record from the
merchant process, a record from the verifier process and a row
in the audit trail all carry the same `correlation_id`.

- An inbound `X-Request-ID` is caller-supplied and is accepted
  only as `[A-Za-z0-9_-]{8,64}`; anything else is replaced with
  a generated identifier. Without that, one request could inject
  newlines or arbitrary content into every log line of that
  request.
- Redaction is applied to the rendered record, not trusted to
  call sites. Sensitive field names, email addresses, bearer
  tokens, long hex digests and UUIDs — including UUIDs in text
  form — are replaced before emission.
- Only an exception's **class** is recorded, never its message
  or traceback, because a driver message renders the failing
  statement, its bound parameters and sometimes the connection
  credentials.
- Metric cardinality is bounded **by construction**: each
  label's allowed values are declared with the metric, and an
  undeclared value folds into `other` rather than opening a time
  series. A declaration whose allowed value looks like an
  identifier is refused at import.
- No external monitoring service, no new dependency and no cloud
  resource: the registry is in-process.

**A leak found and closed while doing this.** The provider
webhook route selects an endpoint by a token in the URL *path*.
The application's own logging never recorded it, which gap G12
had verified, but `uvicorn.access` and the `httpx` client both
emit a request line at INFO. Raising the root log level to INFO
turned that known-and-avoided leak into an active one;
`test_logging_never_records_the_endpoint_token_or_body` caught
it immediately. `configure_logging` now holds every logger in
`REQUEST_LINE_LOGGERS` at WARNING. **This would have leaked
every endpoint token into the production access log.**

### Health and readiness

Liveness, readiness and diagnostics are now three endpoints with
three different blast radii.

- `/api/v1/health/live` touches **no dependency**. A liveness
  probe that depends on PostgreSQL turns a database outage into
  a rolling restart of every instance.
- `/api/v1/health/ready` checks the database and returns 503
  with a fixed string. Verified against a driver error carrying
  a host, port, database name, role and credential: none of it
  reaches the response.
- `/api/v1/health/diagnostics` returns the bounded metric
  snapshot and is refused outside development by **two
  independent gates** — it is not in `PRELAUNCH_HEALTH_PATHS`,
  and the handler refuses it as well.

### A latent defect found by the suite

`tests/test_identity_insert_sql_postgres.py` carried
`NOW = datetime(2026, 11, 23, 12, 0, 0)`. `user_sessions` and
`auth_tokens` both `CHECK (expires_at > created_at)` against the
server's `now()`, so on 2026-11-24 the literal placed
`NOW + 12 hours` in the past and 14 tests began failing a day
after they last passed. Unrelated to this phase; found because
the gate runs. The reference instant is now anchored to the
present and a test guards the shape.

## Webhook audit and tenant isolation (Phase 7G.12)

### The webhook delivery audit record

Phase 7G.11 left webhook receipt and authentication out of the
payment audit trail because writing them needed a grant to
`payflow_webhook_ingestor` that had not been reviewed. Migration
`d9e2a73c48f1` grants it, narrowly: **INSERT on ten columns of
`payflow.payment_audit_events`, and nothing else.**

Properties that must not be undone by a later edit:

- **No SELECT on any column.** This is not a formality, it
  constrains the code. The trail's ordinary deduplicated write
  path carries a `RETURNING id` clause, PostgreSQL requires
  SELECT on every column a statement references including one
  that appears only in `RETURNING`, so that path is refused with
  42501 for this identity. Measured, not assumed.
  `payment_audit.record_blind_deduplicated_event` exists because
  of this grant's shape: it reads nothing back.
- Withholding SELECT on `dedupe_key` in particular means the
  process that accepts unauthenticated traffic cannot enumerate
  which provider event identifiers are already recorded, which is
  exactly the lookup an attacker with a leaked endpoint token
  would want.
- **`related_order_id` is not granted.** A webhook delivery has
  no payment order; linking a provider event to one is a separate
  boundary that is still closed. PostgreSQL checks INSERT
  privilege per named column, so a future statement that starts
  naming it is refused rather than silently accepted.
- No table-level privilege at all, so a column added to this
  table later is not granted by default.
- No UPDATE, DELETE, TRUNCATE, REFERENCES or TRIGGER.
- **The Phase 7G.6E inbox boundary did not move.** It is still
  exactly 8-column SELECT and 10-column INSERT on
  `provider_event_inbox`, the migration refuses to run if that has
  already changed, and the privilege gate asserts both numbers.
- The audit row is written in the same transaction as the inbox
  row, with no exception handling, so a delivery and the record of
  it commit together or not at all.

**At most two audit rows per delivery, forever.** One `accepted`
and, if the same delivery ever arrives again, one `duplicate`.
Both deduplication keys are derived from the durable inbox record
identifier, so a delivery redelivered a thousand times still
yields two rows. The trail grows with the number of distinct event
identities a provider signs -- which requires the signing secret
-- and not with request volume.

**Rejected deliveries are deliberately not recorded**, and this is
a decision rather than an omission. There is no transaction to
join, since the ingest session is rolled back on rejection;
nothing in an unverified delivery is trustworthy enough to
deduplicate on, so a caller with a leaked endpoint token could
grow the table at will; and turning a failed audit write into an
HTTP error would make the uniform 401 non-uniform, which is what
tells a prober whether its endpoint token is real. Rejections stay
in metrics and the structured log, which are bounded by
construction.

### Tenant isolation (gap G10, stage one)

Until this phase, tenant isolation was enforced by the application
alone: every tenant-scoped query depended on a
`WHERE organization_id = ...` clause being present and correct,
and one missing predicate was one cross-tenant disclosure.
Migration `e5b31d7a90c4` adds a second, independent gate.

**Where the context comes from is the whole design.** It is bound
in exactly four places, each immediately after server-side state
established the tenant, and a test pins that set:

    organization_access.get_accessible_organization
        after a query requiring an active membership in an
        active organization

    organization_rbac.require_organization_permission
        after the same requirement plus a permission check

    the provider webhook ingest path
        after an unguessable endpoint token selected one endpoint
        row, which supplies the tenant from server state

    payment_transitions.apply_transition
        from the trusted `organization_id` its contract already
        requires, because a system trigger has no user to
        authorize

It is never bound from an identifier a request supplied. That is
what makes the second gate worth having: bound from the request,
a policy comparing a row's tenant against it would be comparing
the request to itself. Bound from the authorization result, a read
whose own `WHERE` clause is wrong, or absent, still returns only
rows belonging to the tenant the caller was actually authorized
for. No writer in `payment_audit` binds a context for itself, and
a test asserts that: a path that reached a write without
authorizing fails closed and becomes visible.

The policy predicate, one expression used for both `USING` and
`WITH CHECK` so a row that cannot be read cannot be written:

    organization_id = NULLIF(
        current_setting('payflow.tenant_id', true), ''
    )::uuid

Measured behaviour for every context state:

| context | behaviour |
| --- | --- |
| absent | `current_setting(.., true)` is NULL, the predicate is NULL, no row matches and none may be written. Fails closed. |
| empty | `NULLIF` maps it to NULL. Identical. |
| another tenant's | Matches nothing, including under an explicit cross-tenant `WHERE`. |
| malformed | The cast raises 22P02. Fails closed loudly. |
| `*`, `all`, `%`, nil UUID | None is a wildcard. |

`current_setting(name, true)` is used rather than the one-argument
form, which raises 42704 when the setting was never set and would
make the first statement on a fresh connection fail differently
from every later one.

**Correction, Phase 7G.13.** The Phase 7G.12 write-up of this
section warned that an unbound read of `payment_idempotency_records`
would be taken as "not a replay" and produce a second payment
order. That was wrong, and the measurement is recorded below
under Phase 7G.13: both idempotency paths claim the key before
reading anything, and PostgreSQL evaluates an INSERT policy on
the proposed row *before* conflict arbitration, so an unbound
claim is refused with 42501 whether or not a record already
exists. The general point -- that a missing context filters a
read rather than failing it -- stands, and `require_tenant` now
guards it explicitly.

**Connection-pool safety is measured, not assumed.** The context
is transaction-local, so PostgreSQL discards it at COMMIT or
ROLLBACK, and SQLAlchemy ends a transaction before returning a
connection to the pool. The test that proves it uses a pool of
exactly one connection and asserts that both sessions ran on the
same backend process, so the clean second read is the transaction
boundary doing its job rather than a fresh connection hiding the
question.

**Table ownership.** `payflow_migrator` owns these tables, and
PostgreSQL exempts a table's owner from its policies unless
`FORCE ROW LEVEL SECURITY` is set. That exemption is intended and
kept: the migrator is the operator identity, and migrations,
retention pruning and incident inspection are cross-tenant by
nature. `FORCE` is deliberately not set, because setting it would
break the operator's own tooling without improving isolation for
any application role -- no application role owns a table, and the
privilege gate asserts that, along with the absence of
`BYPASSRLS` on all three.

Each policy is created with no `TO` clause, so it applies to
PUBLIC. A role added later is confined rather than silently
unrestricted.

### What stage one covers, and what it does not

Covered:

    payment_audit_events
    payment_idempotency_records
    payment_attempt_idempotency_records

Every table in the schema is classified as protected, deferred or
excluded, and a test fails if a table is listed nowhere, so the
decision has to be made rather than defaulted. The excluded set
is excluded for stated reasons, not by oversight: the tenant
resolution inputs (`organizations`, `organization_memberships`,
`merchant_profiles`, the webhook credential and endpoint tables,
`merchant_api_credentials`) would be circular, because the context
cannot be bound until they have been read; the identity tables
have no tenant column at all; `audit_events` has a nullable tenant
column, so a policy would hide tenant-less identity events from
everyone; and an invitation is accepted by a user who is not yet a
member, so no context can legitimately exist at that moment.

Deferred at the time, and asserted as unprotected by a test so
this document could not overstate the coverage:

    payment_orders
    payment_attempts
    payment_attempt_transitions

**Closed by Phase 7G.13**, and the reason given here for the
deferral was partly wrong. Phase 7G.12 named three paths that
reach those tables with `organization_id` as a trusted argument
and no authorization step. Re-measured by parsing every module
under `app/` rather than by reading them, there was **one**:
`webhook_payment_linkage`. `payment_transitions` already bound a
context, and `sandbox_orchestrator` emits no statement against
any of those tables at all.

## Tenant isolation completed (Phase 7G.13)

### The payment domain is fully covered

Migration `f2c7a419e8d3` completes the rollout `e5b31d7a90c4`
began. Row-level security is now enabled, with one policy each,
on all six tenant-owned payment tables:

    payment_orders                       (stage two)
    payment_attempts                     (stage two)
    payment_attempt_transitions          (stage two)
    payment_audit_events                 (stage one)
    payment_idempotency_records          (stage one)
    payment_attempt_idempotency_records  (stage one)

Both stages use one predicate, and a test compares the two
migrations' expressions directly:

    organization_id = NULLIF(
        current_setting('payflow.tenant_id', true), ''
    )::uuid

Stage two refuses to run before stage one, because protecting the
payment tables while the idempotency records were unprotected
would leave the more dangerous half uncovered.

### Row-level security does not constrain a foreign key

Worth recording because it is easy to assume otherwise.
PostgreSQL performs foreign-key checks internally without
applying policies, so as far as RLS is concerned a payment
attempt could reference another tenant's order.

The schema already prevents it, through tenant-qualified
composite foreign keys that predate this phase. Read from the
live catalog:

    payment_attempts
        (organization_id, order_id, amount_minor_units, currency)
        -> payment_orders

    payment_attempt_transitions
        (organization_id, attempt_id)
        -> payment_attempts

The first is stronger than tenant-qualification alone: the amount
and currency are part of the key, so an attempt cannot even
disagree with its order about how much money is involved. The
policies are a second gate over reads and writes; these keys are
what make the payment graph itself single-tenant. Stage two
refuses to run unless both exist, and the privilege gate asserts
them.

### Idempotency cannot be fooled by a missing context

The hazard Phase 7G.12 warned about was measured and does not
exist as described. With the tenant binding removed from the
resolver -- the refactor that would introduce it -- both
idempotency paths fail closed and create nothing:

| Case | Result |
| --- | --- |
| new key, no context | refused, nothing created |
| existing key, no context | refused, nothing created |
| raw claim statement, no context | 42501 |
| replay read, no context | returns nothing |

The reason is that the claim is the first statement either path
emits, and an INSERT policy is evaluated on the proposed row
before conflict arbitration, so `ON CONFLICT DO NOTHING` does not
absorb the refusal.

That protection was positional, not stated. Both services now
call `tenant_context.require_tenant` immediately after
authorizing, so a future change that puts a read ahead of the
claim -- "look for an existing record first, so a retry does not
burn an idempotency key" -- fails loudly instead of treating an
empty result as "no such key".

### The one unbound path, resolved by refusal

`webhook_payment_linkage.inspect_local_payment_reference` reads
`payment_attempts` and `payment_orders` with no authorization
step. It now calls `require_tenant` and raises
`MissingTenantContext` rather than binding from its argument.

Refusal rather than binding, deliberately: the function is a
lookup whose answer is "found" or "not found", its only caller is
the dormant quarantine worker, and under a policy a missing
context would make it report every provider reference as unlinked
-- silently, inside the payment state machine. Binding from its
argument would have made it a fourth binder and would have let a
caller nominate its own tenant, which is the property the design
exists to prevent.

### Gap G16 is narrower, though not closed

`payflow_runtime` still holds `UPDATE (provider_payment_id,
status)` on `payment_attempts`. This phase grants and revokes
nothing, so the privilege is unchanged. What changed is that it
is now confined to the bound tenant: the same statement against
another tenant's attempt affects zero rows. Both halves are
measured, so neither can be mistaken for the other.

## Provider credential envelope encryption (Phase 7G.14)

### What was wrong, stated plainly

`app/core/key_management.py` was documented as envelope
encryption and was not. The configured key encrypted each
provider signing secret **directly**, so a database dump plus a
configuration snapshot recovered every tenant's secret, offline
and permanently -- and those two artifacts are routinely stored
in the same place by the same backup process. That is gap G5, and
the documentation defect was found in Phase 7G.6C rather than the
code being changed to match the documentation.

Key rotation had the matching problem: with no envelope layer,
rotating meant rewriting every credential row, so it was the kind
of task that gets postponed indefinitely and the key's effective
lifetime became unbounded.

### What exists now

    signing secret  --AES-256-GCM-->  ciphertext
                    under a data key used for this one secret

    data key        --AES-256-GCM-->  wrapped_dek
                    under a key-encryption key

**Both layers bind the same authenticated metadata.** The six
bound values -- tenant, provider code, provider account,
endpoint, credential, version -- are unchanged from the previous
scheme, and `WrapContext.canonical_bytes()` is byte-identical to
what `provider_credential_aad` has always produced. A test
asserts that equality rather than trusting it, because it is what
makes a re-seal a change of key management and not a change of
binding.

A consequence worth stating: a row copied into another tenant
fails at the **outer** layer, before the inner ciphertext is
attempted. Database write access is therefore not enough to point
a known-good secret at a tenant an attacker controls, which is
measured against real rows.

### The interface names no vendor, for one concrete reason

`app/core/kms_ports.py` takes authenticated metadata as a
**structured context**, not as bytes. That is not tidiness:

    AWS KMS   EncryptionContext, a map of at most 10 string
              pairs -- it cannot take opaque bytes
    GCP KMS   additionalAuthenticatedData, raw bytes
    local     AES-256-GCM aad, raw bytes

A port taking `bytes` would be unimplementable on AWS without the
backend inventing an encoding, and two backends inventing
different encodings is a ciphertext that opens under one
deployment and not another. `WrapContext` renders both forms from
one definition. Six entries are bound, under AWS's limit of ten,
and a test asserts the count -- a seventh bound value would
silently make the context inexpressible on a provider ADR 0002
recommends.

A hosted backend is therefore a new adapter beside
`app/core/local_key_backend.py`: no schema change, no re-wrapping,
no application change.

### The capability split, one layer up

`DataKeySource` mints a data key and cannot unwrap one.
`DataKeyOpener` unwraps and cannot mint. Neither inherits from the
other and neither defines the other's method, and
`seal_envelope` / `open_envelope` **refuse an object offering
both halves** -- so the split cannot be relaxed by passing in a
convenient adapter. The verifier process is handed an opener and
cannot construct a source.

That enforcement found a real problem in this phase's own first
implementation, which is recorded below rather than smoothed over.

### Three things the implementation measured

**A re-seal needs both capabilities on the same key.** ADR 0002
gives the verifier `Decrypt` only and the provisioning identity
`Encrypt` only. A re-seal must mint a data key *and* prove the
rewritten row opens before committing, so it needs
`GenerateDataKey` and `Decrypt` together. The first version hid
this behind an adapter that reached through the capability split;
that adapter is deleted and the two capabilities are now two
explicit parameters, so the requirement is visible at every call
site. **It needs an operating decision**: a short-lived migration
identity holding both, or a two-pass re-seal with two identities.

**PostgreSQL refuses a regex repetition count above 255.** The
`kek_key_id` CHECK was written `{2,511}` to admit a 512-character
hosted key name. PostgreSQL *accepted the constraint* and would
have rejected the first row that actually named a hosted key,
because every existing row had `kek_key_id IS NULL` and the `OR`
short-circuited before the pattern was ever compiled. A
constraint that cannot fail on today's data and is wrong for
tomorrow's is exactly what review misses; it was found by running
the migration against a seeded row. An offline test now checks
every repetition count in every CHECK the migration writes.

**There is deliberately no data key cache.** ADR 0002 D4
suggested a bounded in-memory cache. It is not implemented,
because a cache means most decryptions never reach the KMS --
which removes the per-decrypt audit trail that is half of what a
hosted KMS is being bought for -- and holds data key plaintext in
the process across requests. The cost of omitting it is that
every delivery is one KMS call, so spend scales with webhook
volume rather than credential count, and ADR 0002's "$3-4 a
month" assumed caching. **That trade needs a decision**; it is
not resolved here.

### Presence is not usability

`validate_verifier_configuration` checked that the key settings
were set, not that they were usable, so a verifier with a
mistyped key started and then answered every delivery with 503 --
which is exactly what that file's own docstring says must not
happen, because it looks like a transport fault and hides a
configuration mistake.

`create_verifier_app` now builds the key capabilities at startup
and discards them. A key that is not valid base64url, an active
identifier that is not loaded, a backend this build does not
implement, and a wrapping key that is also a legacy data key are
each refused before the process serves anything. The refusal
quotes no part of any key, and a test asserts that.

Two test fixtures were relying on the weaker check and are now
honest: both carried placeholder key strings, and one passed
plain strings where the real settings class declares
`SecretStr`, so that suite could have passed against a
configuration production refuses.

### The migration is additive, and survival is measured

Migration `a4e7c92f1b58` adds six columns and rewrites no row.
Every credential that existed when it ran is marked
`envelope_version = 1` by the column default.

That claim was tested the only way it can be: a credential was
seeded **before** the migration, re-read after it, and found
byte-identical -- nonce, ciphertext, binding digest, key
identifier and lifecycle timestamps all unchanged -- and it still
opened under the configured key. The lab held zero credential
rows, so running the migration against it as found would have
proved the DDL applies and nothing about whether a credential
survives.

A **half-migrated row is unstorable.** A cross-column CHECK
requires either a complete legacy row or a complete envelope row,
so a reader never has to decide which half of a row is
authoritative. Four deliberate half-migrated rows are refused.

`octet_length(nonce) = 12` survives untouched, because envelope
encryption keeps the inner nonce -- one of the three reasons
ADR 0001 chose envelope over encrypting the secret with the KMS
directly.

### The restore property, measured both ways

This is what gap G5 was written about, so it is a test and not a
sentence:

| What is restored | Result |
| --- | --- |
| every stored byte of an envelope row, plus the wrapping key | the secret is recovered |
| every stored byte, without the wrapping key | **inert** |
| every stored byte, plus the old configured key | **inert** |
| every stored byte of a *legacy* row, plus the configured key | the secret is recovered -- gap G5, reproduced |

The last line is a passing test on purpose. Legacy rows remain
recoverable from a backup plus a configuration snapshot until
they are re-sealed, and recording that as a measurement is how
the remaining exposure stays impossible to overstate or forget.

### Privileges: the gate on this table is unchanged

    payflow_migrator            owner             (unchanged)
    payflow_runtime             NOTHING           (unchanged)
    payflow_webhook_ingestor    NOTHING           (unchanged)
    PUBLIC                      NOTHING           (unchanged)
    payflow_webhook_verifier    + 6 column SELECT (this phase)

The verifier reads twenty columns, which is exactly what its
resolver names, and holds no `INSERT` and no `UPDATE` -- a
verifier that could write a credential could mint one. The
merchant identity still holds nothing of any kind, which matters
more than usual in a phase that added columns to this table: a
reviewer who sees an existing grant is likelier to extend it than
to question it.

Four negative controls apply the four grants a future edit would
plausibly reach for -- the wrapped data key to the merchant
identity, the ciphertext to the merchant identity, `UPDATE` to
the verifier, and the withheld `provisioned_by` column -- and the
privilege gate must refuse each one.

### Gap G5 is narrowed, not closed

The scheme, the schema, the provider-neutral interface, the
staged re-seal and the tests are in place. **The key still lives
in process configuration**, because no vendor has been chosen.
Until one is, a backup plus a configuration snapshot still
recovers a data key and therefore a secret -- the layer is real,
and the key custody it was built for does not exist yet. ADR 0003
records what is built; ADR 0002's D1, D2 and D3 record what is
still needed and from whom.

The local backend's own `custody_note()` returns that sentence,
so no report or readiness response can describe it as more than
it is by omission.

## Open blockers
Production infrastructure, recovery, monitoring, provider
operations and release authorization remain unverified.

Closed by Phase 7G.10: login throttling, which could not work
under the reviewed database privilege model and returned HTTP
500 for every login attempt. Migration `a6d1f94c73b2` moved the
counter to a dedicated table without widening the audit grant.
See the remediation section above.

Still open, and recorded in `ci/known_failures.txt`: 99
test-harness defects. None is an application defect, and a test
asserts that claim so it cannot drift.

Phase 7G.12 closed the first of the two items Phase 7G.11 left
open. Accepted and redelivered webhook deliveries are now in the
payment audit trail, written by `payflow_webhook_ingestor` under
the narrow grant migration `d9e2a73c48f1` adds.
Still open, and now explicitly declined rather than merely
deferred:

- **Authorization denials are not written to the trail.** A
  denial inside the caller's transaction is rolled back with it,
  and a denial naming a non-existent tenant cannot satisfy the
  `RESTRICT` foreign key. Recording them needs a separate
  best-effort transaction, which an attacker probing identifiers
  could use to grow the table. Phase 7G.12 declined this
  explicitly. Denials are counted and logged with their
  correlation identifier.
- **Rejected webhook deliveries are not in the trail**, for the
  same class of reason: no transaction to join, nothing
  trustworthy to deduplicate on, and a uniform 401 that must stay
  uniform. Recorded in metrics and the structured log.
- **Eighteen live PostgreSQL suites cannot run, and have not
  been running.** Discovered and measured in Phase 7G.13: 25
  tests across 18 `*_postgres.py` files skip unconditionally,
  because their opt-in guard compares the selector against the
  literal database name
  `payflow_payment_drill_20261117_020846_9fbac781`, which no
  longer exists. Setting the selector cannot help: the cause is
  not a stale name but an obsolete premise. Those suites stage
  three migrations themselves and assert that
  `provider_event_inbox`, `payment_attempt_idempotency_records`
  and the partial attempt index do **not** yet exist, which has
  been false since those migrations became permanent chain
  members. Their shared harness also asserts that no table in
  the schema has row-level security enabled.

  This corrects the Phase 7G.12 report's statement that "all 33
  live PostgreSQL suites run green against the attested lab". Of
  the 33 that existed then, 15 ran and 18 did not; the 687 tests
  reported green came from those 15. The defect is pre-existing,
  is not caused by either tenant-isolation stage, and reviving
  them means rewriting them against the migrated schema rather
  than repointing them. Scoped out of Phase 7G.13 deliberately
  and quantified instead; see that phase's report.

Production launch approval: NOT GRANTED.

## Phase 7G.15 — payment lifecycle controls

Added to the verified development controls above. Every item is
measured by a named test against the independently attested
disposable PostgreSQL 18 lab, not asserted here.

| Control | Evidence |
| --- | --- |
| A provider payment reference can only come from an authenticated provider response or a verified callback | `ReferenceEvidenceSource` has exactly two values; a syntax-tree test asserts the type is constructed in exactly two modules and in no API module |
| A reference is write-once and no identity can change it | `UPDATE (provider_payment_id)` revoked; live test asserts `42501`; four negative controls require the gate to refuse its restoration |
| An attempt cannot hold a reference the registry has not assigned to it | `BEFORE INSERT OR UPDATE` trigger; live test asserts the refusal message |
| A reference write with no bound tenant context is refused | the trigger is `SECURITY INVOKER` and the registry is under the tenant policy; measured as a live test |
| One provider reference, one owner, forever, across tenants | three uniqueness constraints; live test asserts two tenants cannot claim one reference |
| A provider call never happens inside a transaction | three transaction boundaries in `initiate_provider_payment`, documented and tested |
| One order cannot start two payments | reservation committed before the call; both creation paths check it under the order lock; two-thread live test yields exactly one attempt |
| An ambiguous provider outcome blocks the order instead of being retried | `requires_reconciliation` blocks a *different* key too; live test |
| A verified event moves nothing until asked, and then only forwards | webhook response carries `state_transition_authorized: false`; a contradiction between terminal states is a 409 |
| Processing a verified event is exactly-once | `uq_payment_attempt_transitions_entry`; two-thread live test yields one transition row |
| The record of what a provider delivered is not editable by what reacts to it | no identity holds `UPDATE` on `provider_event_inbox`; live test asserts the row stays `received` |
| A tenant cannot read, synchronize or affect another tenant's payment | four live tests, including an authentically signed event from tenant B naming tenant A's reference |
| A tenant cannot activate its own provider or choose its own simulator outcome | `provider_accounts` is operator-provisioned; `42501` measured |
| No payment route accepts a request body | syntax-tree test over every handler |
| Payment operations write an audit event attributed to the provider | live test; metadata scanned by parsed key and by value for anything key-shaped |

Unchanged and still required before production approval: a
timed restore drill with restore testing and key availability as
one procedure, a passing test suite in CI on a real runner, a
real provider, and a production environment.

**Production launch approval: NOT GRANTED.**
