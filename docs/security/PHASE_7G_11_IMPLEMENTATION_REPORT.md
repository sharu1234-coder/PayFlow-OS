# Phase 7G.11 — Implementation Report

**Status: PARTIAL**

The payment audit trail and the observability foundation are
built, wired and verified against the attested disposable
target. Phase 7G.7 gaps **G14** and **G15** are closed for every
area except two, and those two were stopped deliberately —
each would have required either a broader privilege or a
security trade-off, which §7 of the phase instruction said to
stop and explain rather than take. They are in §11.

| | |
|---|---|
| Phase | 7G.11 |
| Date | 2026-11-24 |
| Migration added | `c8b4e27a91d6` |
| Chain head | `c8b4e27a91d6` (single) |
| Suite | 3,812 collected, **3,688 passed** (+328) |
| Known-failure baseline | **99, unchanged** — not expanded, not reclassified |
| CI pipeline | 14/14 steps PASS |
| Commits / pushes | **none** |

---

## 1. Files changed

### Created

| File | Purpose |
|---|---|
| `backend/app/core/observability.py` | Correlation identifiers, JSON formatter, redaction, `timed_operation` |
| `backend/app/core/metrics.py` | In-process registry with cardinality bounded by construction; the declared metric set |
| `backend/app/models/payment_audit.py` | `PaymentAuditEvent`, the four closed vocabularies, and the five measured reasons `audit_events` could not serve |
| `backend/app/services/payment_audit.py` | `record_event`, `record_deduplicated_event`, authorized `list_events` |
| `backend/alembic/versions/c8b4e27a91d6_payment_audit_trail.py` | Table, 3 indexes, 6 CHECKs, precondition gate, exactly 3 grants |
| `backend/tests/test_observability.py` | 124 tests: redaction, correlation, cardinality |
| `backend/tests/test_health_observability.py` | 53 tests: liveness/readiness/diagnostics, correlation propagation |
| `backend/tests/test_instrumentation.py` | 41 tests: call-site coverage and log safety |
| `backend/tests/test_payment_audit_migration.py` | 58 offline tests: rendered SQL, schema, compiled statements |
| `backend/tests/test_payment_audit_postgres.py` | 50 live tests: matrix, append-only, tenant isolation, dedupe, mandatory failure |

### Modified

| File | Change |
|---|---|
| `app/api/health.py` | Split into liveness / readiness / diagnostics; metrics; no internal detail on failure |
| `app/main.py` | Removed the inline liveness route that shadowed the router's; installs correlation middleware and structured logging |
| `app/verifier_main.py` | Same correlation middleware and formatter, so the two processes correlate |
| `app/api/auth.py` | Login outcome metrics and structured logging; a database failure now returns 503, not 500 |
| `app/api/provider_webhooks.py` | Delivery outcome metrics at all seven outcome classes |
| `app/services/payment_orders.py` | Mandatory audit on creation; outcome metrics |
| `app/services/payment_attempts.py` | Mandatory audit on creation; outcome metrics |
| `app/services/payment_transitions.py` | Mandatory audit on applied and duplicate transitions; trigger→actor classification; metrics |
| `app/models/__init__.py` | Registers the new model |
| `scripts/ci_privilege_matrix.py` | New `assert_payment_audit_trail` (13 checks) |
| `.github/workflows/backend-ci.yml` | `PAYFLOW_PAYMENT_AUDIT_TEST_DB` selector (31 → 32) |
| `docs/RELEASE_SECURITY.md` | Phase 7G.11 section; two new open items |
| `tests/test_identity_insert_sql_postgres.py` | Fixed an expired hardcoded date (§9) |
| `tests/test_payment_attempt_service.py` | Emitted-SQL expectation now includes the audit insert |
| `tests/test_payment_transitions_postgres.py` | Teardown clears its audit rows (the `RESTRICT` FK blocks tenant deletion) |
| `tests/test_ci_pipeline.py`, `tests/test_model_metadata.py` | Selector and table-set expectations |
| 10 test files | Migration head pins `a6d1f94c73b2` → `c8b4e27a91d6` |

**Not touched:** `c7e1054a9b20`, `d4f7b1e9c250`, `f1a9d4e82c73`,
`b2d5c81f4a37`, `a6d1f94c73b2`. No role created or altered. No
production role policy changed.

---

## 2. Migration

```
revision      c8b4e27a91d6
down_revision a6d1f94c73b2
heads         ['c8b4e27a91d6']   exactly one
applied       ['c8b4e27a91d6']   database is at the head
```

Downgrade removes only what it created: revoke, drop three
indexes, drop the table. **Verified byte-identical matrix across
a downgrade / re-upgrade cycle**, and the downgraded state
returns the schema to 21 tables. The docstring records that a
downgrade discards recorded payment audit history, which for a
financial system is evidence, so it is a maintenance-window
operation that should be preceded by an export.

As with the two preceding gated migrations, `alembic
upgrade --sql` cannot render this one: the precondition gate
queries the live catalog and offline mode has no bind. That is
the established pattern, not a regression.

---

## 3. Audit event schema

```sql
CREATE TABLE payflow.payment_audit_events (
    id               uuid        NOT NULL DEFAULT gen_random_uuid(),
    organization_id  uuid        NOT NULL REFERENCES payflow.organizations(id)
                                          ON DELETE RESTRICT,
    event_type       varchar(64) NOT NULL,
    subject_type     varchar(32) NOT NULL,
    subject_id       uuid        NULL,
    related_order_id uuid        NULL,
    actor_type       varchar(24) NOT NULL,
    actor_id         varchar(64) NULL,
    outcome          varchar(24) NOT NULL,
    correlation_id   varchar(64) NOT NULL,
    dedupe_key       varchar(160) NULL,
    event_metadata   jsonb       NOT NULL DEFAULT '{}'::jsonb,
    occurred_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CHECK (event_type   IN (…17 values…)),
    CHECK (subject_type IN (…4 values…)),
    CHECK (actor_type   IN (…5 values…)),
    CHECK (outcome      IN (…5 values…)),
    CHECK (correlation_id ~ '^[A-Za-z0-9_-]{8,64}$'),
    CHECK (actor_id IS NULL OR actor_id ~ '^[A-Za-z0-9_:-]{1,64}$')
);

CREATE UNIQUE INDEX uq_payment_audit_events_dedupe_key
    ON … (organization_id, dedupe_key) WHERE dedupe_key IS NOT NULL;
CREATE INDEX ix_payment_audit_events_tenant_time
    ON … (organization_id, occurred_at DESC);
CREATE INDEX ix_payment_audit_events_subject
    ON … (organization_id, subject_type, subject_id);
```

Every field the phase asked for maps to a column: event
identifier (`id`), tenant (`organization_id`), event type, the
related payment/order/attempt (`subject_id` plus
`related_order_id`), actor type and safe actor identifier,
timestamp, correlation identifier, and structured metadata.

Two CHECKs are privacy guards rather than data hygiene. The
`actor_id` pattern excludes `@` and `.`, so **the database
refuses an email address or a dotted IP literal as an actor** no
matter what a future call site passes — measured, SQLSTATE
23514. The `correlation_id` pattern is the same shape the logger
accepts, so an identifier that cannot be logged cannot be stored
either.

`event_metadata` is validated by the **existing**
`app/services/audit_integrity.py` payload guard, reused rather
than reimplemented, so the two trails cannot drift on what
counts as a sensitive field name. Measured: `password`,
`session_token`, `card_number` and a nested `api_key` are all
refused.

### Why this is not a duplicate audit system

`audit_events` cannot carry these events, for five reasons
measured rather than assumed:

| | Fact |
|---|---|
| 1 | `correlation_id`, `actor_type`, `outcome`, `related_order_id` and a dedupe key **have no column** there |
| 2 | `organization_id` is **nullable**, so a tenant is not guaranteed |
| 3 | `actor_user_id` is a **foreign key into `users`**, so a provider or system actor is a FK violation |
| 4 | `subject_id` is a singular `varchar(100)`, but a transition has both an attempt and an order |
| 5 | **It is deliberately unreadable** — `SELECT` on `id` and `created_at` only — so a tenant-scoped read is impossible without widening the grant Phase 7G.10 was forbidden to widen |

The two trails are disjoint: a test asserts the identity
`identity.*` action strings and the 17 payment event types do
not intersect, so nothing is written twice and the identity
writers are untouched.

### Event coverage

| Area asked for | Event types | Wired |
|---|---|---|
| Payment order creation | `payment_order.created` | **yes** |
| Payment order replay / denial / conflict | `.replayed` `.denied` `.reference_conflict` | declared; `.created` wired, rest §11 |
| Payment attempt creation | `payment_attempt.created` | **yes** |
| Payment state transitions | `payment_transition.applied` `.duplicate` | **yes** |
| Payment cancellation | `payment_attempt.cancelled` + `.applied` via `cancel_attempt` | **yes** (routes through `apply_transition`) |
| Webhook receipt / authentication / acceptance | `provider_webhook.accepted` `.duplicate` `.rejected` | **declared and tested, not wired — §11.1** |
| Webhook processing outcomes | `provider_webhook.processed` | declared; no merchant-side processor exists (workers dormant) |
| Authorization failures | `security.authorization_denied` | **declared, not wired — §11.2** |

---

## 4. Exact privilege matrix

Measured with `has_table_privilege` / `has_column_privilege`
against the attested lab, and identical after a downgrade /
re-upgrade cycle.

```
payflow_runtime on payflow.payment_audit_events

  table-level SELECT/INSERT/UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER
      = all False          (nothing granted table-wide)

  SELECT (12)  actor_id, actor_type, correlation_id, event_metadata,
               event_type, id, occurred_at, organization_id, outcome,
               related_order_id, subject_id, subject_type
  INSERT (11)  actor_id, actor_type, correlation_id, dedupe_key,
               event_metadata, event_type, organization_id, outcome,
               related_order_id, subject_id, subject_type
  UPDATE       none
  REFERENCES   none
```

| Property | Measured |
|---|---|
| `dedupe_key` writable, **not readable** | reading it → `42501` |
| `id` not insertable | choosing a key → `42501` |
| `occurred_at` readable, not writable | backdating → `42501` |
| `UPDATE` / `DELETE` / `TRUNCATE` | all → `42501` |
| `payflow_webhook_verifier` on the trail | nothing |
| `payflow_webhook_ingestor` on the trail | nothing |
| `PUBLIC` on the trail | nothing |
| Unique indexes | exactly 2, pinned |
| Row-level security | **off** (gap G10) |

### The identity audit boundary did not move

```
payflow_runtime on payflow.audit_events

  readable columns       ['created_at', 'id']      ← unchanged
  table-level privileges  all False                ← unchanged
  UPDATE/DELETE/TRUNCATE/REFERENCES  all False     ← unchanged
  the old throttle query  still refused with 42501
```

Three independent mechanisms keep it that way: the migration's
parsed source may not contain `audit_events`; the live suite
pins the readable set at two columns; and
`scripts/ci_privilege_matrix.py` asserts the same in CI.

### A design decision the privilege model forced

The deduplicated write first used `ON CONFLICT (organization_id,
dedupe_key) WHERE dedupe_key IS NOT NULL`. That references
`dedupe_key` in the statement and therefore needs `SELECT` on
it — **measured, refused with `42501`**. Rather than widen the
read grant purely to express a conflict target, the write uses
an untargeted `ON CONFLICT DO NOTHING`, which is safe here
because the table has exactly two unique indexes and the other
is a server-generated primary key. Both the live suite and the
CI matrix pin that set, so adding a third unique index becomes a
deliberate edit instead of a silently absorbed conflict.

---

## 5. Tenant-isolation test results

All against the attested lab, through the service the
application actually uses, with two committed tenants.

| Test | Result |
|---|---|
| A tenant reads only its own events (2 vs 1) | **pass** |
| **Tenant A naming tenant B's organization → denied, not B's rows** | **pass** |
| An actor with no membership → denied | **pass** |
| An unknown organization → **denied, not an empty list** | **pass** |
| A subject identifier from another tenant → `[]` | **pass** |
| A suspended tenant cannot read its own trail | **pass** |
| Tenant column is `NOT NULL` | **pass** |
| An event for a non-existent tenant → `23503` | **pass** |
| Row-level security is off | **pass** (asserted, not claimed) |

Authorization happens **before** filtering: `list_events`
resolves access through the same `get_accessible_organization`
query the payment services use, which requires an active
membership in an active organization. An unknown organization
returns a denial rather than an empty list, so the response does
not confirm whether a guessed identifier exists.

Isolation is enforced by the service, not the database. Gap
**G10** (no RLS) is unchanged, and a test asserts RLS is off so
this report cannot overstate the position.

### A business operation does not succeed unrecorded

With the audit insert forced to fail, `create_payment_order`
raises and **no order survives** — verified live. The audit
write has no exception handling and runs in the caller's
transaction; a structural test asserts no `record_event` call in
any payment service sits inside a `try`.

Conversely, a successful order and its audit row commit
together, and the stored row carries the right actor, subject,
correlation identifier and privacy-safe metadata — with the
merchant order reference absent from it.

### Duplicate webhook delivery

| Test | Result |
|---|---|
| Redelivery records one event (`written` then `deduplicated`) | **pass** |
| The same key in another tenant is a separate event | **pass** |
| Events without a dedupe key are unconstrained | **pass** |
| **6 concurrent redeliveries → exactly 1 row** | **pass** |

Uniqueness is per tenant, because two providers can legitimately
use the same event identifier for different merchants. The
concurrent case needs no lock and no prior read.

---

## 6. Observability features and metric definitions

### Structured logging

One JSON record per line from both entrypoints, every record
carrying `timestamp`, `level`, `logger`, `event` and
`correlation_id`.

- **An inbound `X-Request-ID` is never trusted verbatim.**
  Accepted only as `[A-Za-z0-9_-]{8,64}`; 16 hostile forms
  tested (newline, carriage return, ANSI escape, NUL, 200
  characters, traversal, bytes, integer, an object whose
  `__str__` raises) all replaced with a generated identifier,
  and none raises.
- **Redaction applies to the rendered record**, not to call
  sites: 22 sensitive field names, email addresses, bearer
  tokens, long hex digests, UUID objects **and UUIDs in text
  form**, with values truncated at 512 characters and recursion
  and list length bounded.
- **Only an exception's class is recorded.** Verified against a
  message containing `host`, `user`, `password=…` — none of it
  reaches the record.
- Correlation survives: it is set before the scrubber and is the
  one field never redacted.

### Metrics

In-process, no dependency, no external service, no cloud
resource. **Cardinality is bounded by construction**: each
label's allowed values are declared with the metric, and an
undeclared value folds into `other`.

| Metric | Labels |
|---|---|
| `payflow_login_attempts_total` | `outcome`: succeeded, invalid_credentials, throttled_identifier, throttled_source, address_unavailable, disabled, error |
| `payflow_payment_orders_total` | `outcome`: created, replayed, denied, reference_conflict, key_conflict, error |
| `payflow_payment_order_duration_ms` | `outcome`: ok, error (11 fixed buckets) |
| `payflow_payment_attempts_total` | `outcome`: created, denied, order_not_found, conflict, error |
| `payflow_payment_transitions_total` | `trigger`: merchant_cancel, provider_event, provider_fetch, expiry_sweep, recovery · `outcome`: applied, duplicate, denied, not_enabled, conflict, not_found, error |
| `payflow_webhook_deliveries_total` | `outcome`: accepted, duplicate, unauthenticated, refused, rate_limited, conflict, unavailable, error |
| `payflow_audit_records_total` | `outcome`: written, deduplicated, failed |
| `payflow_database_failures_total` | `operation`: readiness, payment_order, payment_attempt, payment_transition, audit, login, webhook |
| `payflow_internal_errors_total` | `component`: payment_order, payment_attempt, payment_transition, audit, login, webhook, health |
| `payflow_health_checks_total` | `kind`: live, ready · `outcome`: ok, unavailable |

Verified: 500 distinct UUID label values collapse to **one**
series; a declaration naming an identifier-shaped allowed value
is **refused at import**; recording never raises on a hostile
value, so a metric cannot fail a payment; and no metric is read
by any authorization path — the diagnostics endpoint is the
single reader, pinned by test.

Two declaration defects were caught by these tests and fixed:
the transition `trigger` values did not match `TransitionTrigger`
**at all** (so every transition would have folded into `other`),
and the login `error` outcome was recorded but never declared.

---

## 7. Health and readiness behaviour

| Endpoint | Dependencies | Outside development |
|---|---|---|
| `/api/v1/health/live` | **none** | reachable (probe) |
| `/api/v1/health/ready` | database; 503 on failure | reachable (probe) |
| `/api/v1/health/diagnostics` | none | **refused, two gates** |

Liveness touching no dependency is the load-bearing choice: a
liveness probe that depends on PostgreSQL turns a database
outage into a rolling restart of every instance, destroying the
capacity that would have served traffic on recovery. Verified
with the engine replaced by one that always raises — liveness
still returns 200.

Readiness returns a fixed `{"status": "unavailable", "database":
"unavailable"}`. Checked against a driver error carrying
`127.0.0.1`, port `5432`, `payflow_runtime`, `payflow_db`,
`FATAL`, `SELECT 1` and a credential: **15 forbidden strings,
none present** in the response. The operator gets the error
class from the log record, joined by correlation identifier.

Diagnostics returns only the metric snapshot, whose labels are
declared tokens, so it cannot carry tenant or payment data even
if a call site passed some — verified by pushing a UUID and an
email address through a counter and confirming neither appears.
11 configuration and topology strings checked absent.

---

## 8. Test counts

### Full suite, inside the pipeline, against a fresh disposable cluster

| | Phase 7G.10 | Phase 7G.11 |
|---|---|---|
| Collected | 3,484 | **3,812** (+328) |
| **Passed** | 3,360 | **3,688** (+328) |
| **Failed** | 75 | **75** |
| **Errored** | 24 | **24** |
| **Skipped** | 25 | **25** |
| Failing | 99 | **99** |
| Baseline entries | 99 | **99, unchanged** |
| Gate | equal | **equal** |

Compared by individual test identity: **0 new failures, 0
repaired-but-listed**. The baseline was not edited — not
expanded to hide anything and nothing reclassified. Every one of
the 328 new tests passes.

### New suites

| Suite | Tests |
|---|---|
| `test_observability.py` | 124 |
| `test_payment_audit_migration.py` | 58 |
| `test_health_observability.py` | 53 |
| `test_payment_audit_postgres.py` | 50 |
| `test_instrumentation.py` | 41 |

### Offline suite, no database in reach

| | Phase 7G.10 | Phase 7G.11 |
|---|---|---|
| Passed | 2,729 | **3,006** (+277) |
| Failed | 5 | **5** (same pre-existing guard refusals) |
| Skipped | 560 | 611 |
| Errors | 191 | **191** |

---

## 9. Three defects found by the suite

**A production log leak, introduced and caught in the same
phase.** The webhook route selects an endpoint by a token in the
URL *path*. Installing structured logging raised the root level
to INFO, which enabled `httpx` and `uvicorn.access` request-line
records — and those contain the token. The route's own
`test_logging_never_records_the_endpoint_token_or_body` failed
immediately. `configure_logging` now holds
`REQUEST_LINE_LOGGERS` at WARNING. **Left unfixed this would
have written every endpoint token into the production access
log**, which is exactly the residual risk gap G12 described.

**An expired hardcoded date.**
`tests/test_identity_insert_sql_postgres.py` carried
`NOW = datetime(2026, 11, 23, 12, 0, 0)`. Both `user_sessions`
and `auth_tokens` `CHECK (expires_at > created_at)` against the
server's `now()`, so on 2026-11-24 the literal put
`NOW + 12 hours` in the past and 14 tests began failing a day
after they last passed. Unrelated to this phase, found because
the gate runs. Anchored to the present, with a guard test.

**Two metric declarations that would have been useless.** The
declared transition `trigger` values (`merchant`,
`provider_webhook`, `reconciliation`, `sweeper`) matched **none**
of `TransitionTrigger`'s real values, so every transition would
have folded into `other`; and the login path recorded an `error`
outcome that was never declared. Both caught by the
registry-walking tests, both fixed, and a test now asserts the
enum is a subset of the declared tuple.

---

## 10. CI pipeline results

### 14/14 PASS

Executed with the identical scripts against a **freshly created
disposable PostgreSQL 18 cluster** on `127.0.0.1:55436`.

```
[PASS] 0. disposable cluster started port 55436
[PASS] 1. bootstrap roles and database
[PASS] 2. attest the CI target                 (11 checks)
[PASS] 3. alembic upgrade head
[PASS] 4. exactly one head, applied            c8b4e27a91d6
[PASS] 5. privilege matrix after upgrade       verdict PASS
[PASS] 6a. alembic downgrade -1
[PASS] 6b. alembic upgrade head again
[PASS] 6c. privilege matrix after the cycle
[PASS] 6d. the matrix is identical across the cycle
[PASS] 7. suite gate: failing set equals the baseline
[PASS] 7b. offline guard job (no target declared)
[PASS] 8. negative controls                    10/10
[PASS] 9. secret scan                          292 files
PIPELINE PASSED
```

**No GitHub Actions run has occurred**, because nothing is
committed or pushed. This is local execution of the same
pipeline, and `docs/RELEASE_SECURITY.md` says so.

The privilege matrix gained 13 checks covering the new trail,
with column lists imported **from the migration**, so a
migration drifting from its verification is caught rather than
mirrored.

---

## 11. Decisions requiring approval

### 11.1 Webhook audit events need a second grant to the ingestor

**Stopped, not attempted.** Webhook receipt and authentication
happen in the verifier process. Its two identities hold, by the
reviewed Phase 7G.6E boundary, privileges on **exactly one
table** — `provider_event_inbox` — and
`scripts/ci_privilege_matrix.py` asserts *"ingestor reaches
exactly the inbox"*.

Writing `provider_webhook.*` audit rows from that process needs
`INSERT` on a second table. That is a narrow, column-scoped,
append-only grant containing no secrets, and it is defensible —
but it breaks a deliberate, separately reviewed boundary, so
§7's instruction applies and the change was not made.

What exists today: the event types, the deduplication
mechanism and `record_deduplicated_event` are implemented and
**live-tested, including under concurrency**, so approving the
grant is a wiring change rather than new design. Accepted
deliveries remain durably recorded in `provider_event_inbox`
with its own unique constraint; every delivery outcome is
counted in `payflow_webhook_deliveries_total` and logged with a
correlation identifier.

**Options:** (a) grant the ingestor column `INSERT` on the
trail; (b) have a future merchant-side processor record
`provider_webhook.processed` from the inbox, which needs no new
grant but cannot record *rejected* deliveries, since those never
reach the inbox; (c) a fifth identity for verifier-side audit.
**Recommendation: (a)**, with the CI assertion updated to
"inbox plus the append-only audit trail" so the boundary stays
pinned rather than loosened.

### 11.2 Authorization-denial audit rows need a best-effort write

**Stopped, not attempted.** `security.authorization_denied` is
declared but not written, for two reasons:

1. A denial recorded inside the caller's transaction is rolled
   back with it, so it would have to be a **separate committed
   transaction** — which contradicts the mandatory-and-
   transactional rule the rest of the trail depends on.
2. A denial naming a non-existent organization cannot satisfy
   the `RESTRICT` foreign key, so the audit write itself would
   fail. Making it best-effort gives an attacker probing random
   identifiers a way to **grow the audit table**.

Denials are counted (`payflow_payment_orders_total{outcome=
"denied"}`) and logged with their correlation identifier today.

**Recommendation:** record denials only where the organization
exists and the actor is authenticated, in a separate
transaction, with an explicit rate bound — and treat that write
as best-effort, documented as the one exception to the mandatory
rule.

### 11.3 No HTTP endpoint exposes the trail

`list_events` is implemented and tenant-isolation-tested, but no
route is mounted. A merchant-facing audit route needs an RBAC
permission decision (which roles may read the trail) and a
pagination contract, neither of which the phase specified.
**Recommendation:** add `payments.audit.read` to the RBAC matrix
in a phase that can review the role mapping.

### 11.4 Retention is undecided

`RETENTION_STATEMENT_TEMPLATE` carries `<operator horizon>`
rather than a number. Retention for a financial audit trail is a
compliance decision, not an engineering default, so the
migration does not assume one. Pruning is a migrator-identity
operation; the runtime role holds no `DELETE`.

### 11.5 A recurring maintenance cost worth fixing

Each new migration requires updating ~10 head pins across test
files; this phase touched 10, the previous one 9. **A shared
`tests/_migration_head.py` helper would reduce that to one
place.** Not done here because it would touch files unrelated to
this phase's scope.

---

## 12. Remaining production blockers

Closed by this phase: **G14** (payment audit coverage) for the
order, attempt, transition and cancellation lifecycles, and
**G15** (structured logging and correlation) in full.

Still open:

| Ref | Gap |
|---|---|
| **G2** | No production environment, scheduler or deployment |
| **G5 / G6** | KMS envelope encryption deferred |
| **G9** | All work uncommitted |
| **G10** | **No row-level security** — tenant isolation is service-enforced, asserted by test |
| **G11** | No runtime statement or idle-transaction timeout |
| **G12** | No distributed rate limiting; proxy redaction unenforced (the *application* log leak is now closed, §9) |
| **G13** | No TLS, HSTS or trusted-proxy policy |
| **G16** | `payment_reference_registry` unbuilt; the `payment_attempts` UPDATE gap remains, pinned |
| — | 99 test-harness defects in the baseline |
| — | No GitHub Actions run on the current tree |
| — | §11.1 and §11.2 above |

**7G.7's NO-GO stands.**

---

## 13. Safety boundaries

Every database operation ran against the disposable isolated lab
`127.0.0.1:55434/payflow_lab_20261123`, or a fresh `initdb`
cluster on `127.0.0.1:55436` inside the pipeline. **Port 5432
was never addressed**; every script asserts `PORT != 5432` and
refuses any environment value containing `:5432/`.

`lab/attest.py` ran independently immediately before each
database operation and passed all 11 checks every time —
port and address, data directory, PostgreSQL 18.4, postmaster
start epoch, database name and owner, role attributes,
superuser inventory, active client backends, single-headed
revision, separation from 5432. The start epoch was constant at
`1795413997.680202`, so no restart invalidated an attestation
and none was reused across one.

No target guard or privilege check was weakened. The
`audit_events` boundary is unchanged. No provider was contacted;
no charge, refund or settlement occurred. No worker was
activated and no payment state transition was enabled beyond the
existing dormant configuration. No cloud, KMS or monitoring
resource was created, and no dependency was added —
`backend/requirements.txt` is untouched.

**Lab state after all work:** revision `c8b4e27a91d6`, 22 schema
tables, **0 rows** across the payment, identity, audit and
throttle tables. One intermediate run left residue when a
teardown hit the new `RESTRICT` foreign key; that was cleaned up,
the teardown fixed, and the suite re-run green on a clean lab.

**Git:** `HEAD 5238479`, nothing staged, no commit, no push, no
merge. No unrelated working-tree change was overwritten. Secret
scan PASS over 292 files.

---

## 14. Status

**PARTIAL.**

Delivered and verified: the payment audit trail with an exact
12-read / 11-write column matrix and no table-level privilege;
append-only enforced at the database and measured; tenant
isolation enforced before filtering and tested nine ways
including the cross-tenant case; mandatory audit proven to fail
the business operation it records; per-tenant deduplication
holding under 6-way concurrency; structured logging with
untrusted-input handling and redaction applied at render time;
cardinality-bounded metrics across ten families; and three
separated health surfaces that reveal nothing internal. 328 new
tests, all passing, with the known-failure baseline unchanged
at 99 and the pipeline green at 14/14.

Not delivered, both by instruction rather than by defect:
webhook receipt and authentication audit rows, which need a
second grant to an identity whose one-table boundary was
separately reviewed (§11.1); and authorization-denial audit
rows, which need a best-effort write with an attacker-reachable
growth path (§11.2). Each is a one-line approval away from a
wiring change, since the mechanism for both is built and tested.

The most valuable output of the phase may be none of that: it is
that installing logging surfaced a path by which **every webhook
endpoint token would have been written to the production access
log**, and the existing test suite caught it within one run.
