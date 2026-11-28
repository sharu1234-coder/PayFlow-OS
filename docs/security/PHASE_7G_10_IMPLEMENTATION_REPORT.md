# Phase 7G.10 — Implementation Report

**Status: PASS**

The production-blocking login defect is closed. Login returns
HTTP 200 and issues a session where it previously returned HTTP
500 for every caller. The audit boundary is byte-for-byte
unchanged. Both CI harness exclusions are removed and the suites
behind them now run inside the gate.

| | |
|---|---|
| Phase | 7G.10 |
| Date | 2026-11-24 |
| Migration added | `a6d1f94c73b2` |
| Chain head | `a6d1f94c73b2` (single) |
| Known-failure baseline | **167 → 99**, zero new |
| CI pipeline | 14/14 steps PASS |
| Verification gates | 10/10 PASS |
| Commits / pushes | **none** |

---

## 1. Decisions as resolved

All seven Phase 7G.9 decisions were resolved by the phase
instructions; none needed to be asked.

| # | Decision | Resolution | Source |
|---|---|---|---|
| D-1 | Keep appending the forensic audit event | **Yes** | "Preserve forensic audit-event creation alongside throttle attempts, as specified by D-1" |
| D-2 | Pruning ownership | **Migrator/operator, no fifth role** | "Pruning must be performed by the migrator/operator process, not by a new fifth role" |
| D-3 | Move the window cutoff into SQL | **No — not authorised** | "Do not silently implement the proposed SQL-clock cutoff change unless D-3 explicitly authorizes it" |
| D-4 | Successful login resets the counter | **No — behaviour preserved** | "Threshold and lockout behavior match the previous implementation" |
| D-5 | Correct `Retry-After` 900 → 600 for the source limiter | **Not changed** | Not authorised; preserving existing behaviour was instructed. Still open, §10 |
| D-6 | Convert a counter-store failure to HTTP 503 | **Not changed** | Not authorised. Fail-closed verified as-is, §6 |
| D-7 | Window-boundary tests seed via the migrator | **Yes** | Required to preserve the lockout behaviour |

---

## 2. Files changed, and why

### Created

| File | Purpose |
|---|---|
| `backend/app/models/login_throttle.py` | `LoginThrottleAttempt` model, scope namespace, fingerprint pattern |
| `backend/app/services/login_throttle_store.py` | The count and append statements, with the two privilege requirements documented at the top |
| `backend/alembic/versions/a6d1f94c73b2_login_throttle_store.py` | Table, indexes, constraints, precondition gate, exactly three grants |
| `backend/tests/test_login_throttle_store_migration.py` | 71 offline tests: rendered SQL, schema shape, compiled service statements |
| `backend/tests/test_login_throttle_privileges_postgres.py` | 37 live tests: effective matrix, every refusal, constraints, concurrency, fail-closed, D-1 |

### Modified

| File | Change |
|---|---|
| `backend/app/services/login_throttle.py` | Counts and appends through the store; still appends the audit event |
| `backend/app/services/login_source_throttle.py` | Same |
| `backend/app/models/__init__.py` | Registers the new model for Alembic discovery |
| `backend/tests/test_login_throttle.py` | Helper counts the counter table; audit-content test became a counter-privacy test; boundary test relocated |
| `backend/tests/test_login_source_throttle.py` | Same |
| `backend/tests/test_model_metadata.py` | `login_throttle_attempts` registered as non-identity |
| `backend/tests/test_payment_order_postgres.py` | Ported off the protected database onto the shared harness; fixture split into migrator seed + runtime sandbox |
| `backend/tests/test_payment_orders_api_postgres.py` | Contradictory target guard repaired |
| `backend/tests/test_ci_pipeline.py` | 54 → 63 tests: exclusions pinned gone, selectors pinned present, baseline claims restated |
| `scripts/ci_privilege_matrix.py` | Added `assert_audit_boundary` and `assert_throttle_store` |
| `.github/workflows/backend-ci.yml` | `--ignore` removed; three selectors added (28 → 31) |
| `ci/known_failures.txt` | 167 → 99 entries, causes rewritten |
| `docs/RELEASE_SECURITY.md` | Phase 7G.10 remediation section; blocker moved to closed |
| 9 test files | Chain-head and applied-revision pins `b2d5c81f4a37` → `a6d1f94c73b2` |

### Deliberately not changed

`c7e1054a9b20`, `d4f7b1e9c250`, `f1a9d4e82c73` and
`b2d5c81f4a37` were not modified — confirmed by file
modification time, all predating this session. No role was
created or altered. No production role policy was touched.

---

## 3. Migration

```
revision      a6d1f94c73b2
down_revision b2d5c81f4a37   (the head at phase start)
heads         ['a6d1f94c73b2']   exactly one
applied       ['a6d1f94c73b2']   database is at the head
```

The SQL was reviewed before being applied. The full rendered
output:

```sql
CREATE TABLE payflow.login_throttle_attempts (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    scope varchar(32) NOT NULL,
    fingerprint varchar(32) NOT NULL,
    occurred_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT pk_login_throttle_attempts PRIMARY KEY (id),
    CONSTRAINT ck_login_throttle_attempts_scope
        CHECK (scope IN ('login_identifier', 'login_source')),
    CONSTRAINT ck_login_throttle_attempts_fingerprint
        CHECK (fingerprint ~ '^[0-9a-f]{32}$')
);
CREATE INDEX ix_login_throttle_attempts_bucket
    ON payflow.login_throttle_attempts (scope, fingerprint, occurred_at DESC);
CREATE INDEX ix_login_throttle_attempts_occurred_at
    ON payflow.login_throttle_attempts (occurred_at);

REVOKE ALL PRIVILEGES ON TABLE payflow.login_throttle_attempts
    FROM PUBLIC, payflow_runtime;
GRANT SELECT (scope, fingerprint, occurred_at)
    ON TABLE payflow.login_throttle_attempts TO payflow_runtime;
GRANT INSERT (scope, fingerprint)
    ON TABLE payflow.login_throttle_attempts TO payflow_runtime;
```

Three grant statements, revoke-before-grant. The precondition
gate runs **before** any DDL, so a database whose
`payflow_runtime` does not match the operator-managed
specification is left untouched rather than left holding a table
with no usable grant.

`alembic upgrade --sql` cannot render this migration, because the
precondition gate queries the live catalog and offline mode has
no bind. The already-reviewed `b2d5c81f4a37` behaves identically,
which was checked rather than assumed — this is the established
pattern for a gated migration, not a regression.

**Downgrade** removes only what the migration created: revoke,
drop both indexes, drop the table. Verified: the downgraded state
is **byte-identical** to the pre-migration snapshot, and the
re-upgraded state is byte-identical to the first upgrade. Unlike
`c7e1054a9b20`, this downgrade is permitted, because the table
holds operational state and no forensic record — but it discards
live counter rows, so it clears every active lockout and is a
maintenance-window operation. That warning is in the migration
docstring.

---

## 4. Audit-event privileges: before and after

Measured with `has_table_privilege` and `has_column_privilege`
against the attested lab, before and after the upgrade.

| | Before | After |
|---|---|---|
| Readable columns | `created_at`, `id` | **`created_at`, `id`** |
| Withheld columns | `action`, `actor_user_id`, `organization_id`, `payload`, `subject_id`, `subject_type` | **identical** |
| Table-level `SELECT`…`TRIGGER` | all false | **all false** |
| `UPDATE` / `DELETE` / `TRUNCATE` / `REFERENCES` | all false | **all false** |
| Verifier / ingestor privileges on the table | none | **none** |

A structural comparison of the two snapshots reports:

```
[PASS] audit_events matrix is byte-identical for every role
[PASS] runtime audit SELECT is still exactly {created_at, id}
[PASS] runtime holds no audit UPDATE/DELETE/TRUNCATE/REFERENCES
```

And the defect's own query is still refused, which is now a
permanent test:

```
test_the_old_throttle_query_is_still_refused   42501
```

Three independent mechanisms stop the audit grant being widened
later: the migration's parsed source may not contain the string
`audit_events` outside its docstring; the live suite asserts the
readable set is exactly two columns; and
`scripts/ci_privilege_matrix.py` asserts the same thing in CI,
including that the four columns the old query needed are absent.

---

## 5. Throttle-table privilege matrix

```
table-level SELECT      = False
table-level INSERT      = False
table-level UPDATE      = False
table-level DELETE      = False
table-level TRUNCATE    = False
table-level REFERENCES  = False
table-level TRIGGER     = False

column id           SELECT=False  INSERT=False  UPDATE=False  REFERENCES=False
column scope        SELECT=True   INSERT=True   UPDATE=False  REFERENCES=False
column fingerprint  SELECT=True   INSERT=True   UPDATE=False  REFERENCES=False
column occurred_at  SELECT=True   INSERT=False  UPDATE=False  REFERENCES=False
```

All seven table-level privileges false is the proof that nothing
was granted table-wide: `has_table_privilege` is true only for a
privilege held on the whole table, so column grants cannot
satisfy it.

Every refusal the design depends on, measured live as
`payflow_runtime`, all SQLSTATE `42501`:

| Attempt | Why it must fail |
|---|---|
| `UPDATE occurred_at` | would slide a row into or out of a window |
| `UPDATE fingerprint` | would move an attempt between buckets |
| `DELETE` | **would reset a lockout** |
| `TRUNCATE` | would clear every lockout |
| `INSERT (…, occurred_at)` | would backdate an attempt out of its window |
| `INSERT (id, …)` | would let the caller choose a primary key |
| `SELECT id` | not needed, so withheld |

And malformed bucket keys, all SQLSTATE `23514`: an invented
scope, a raw email address, a raw IP address, a short key, an
uppercase key, a non-hex key.

The headline property is asserted end to end: fill a bucket to
its threshold, then try `DELETE`, `TRUNCATE` and a backdating
`UPDATE` through the application's identity — all refused, and
the bucket still holds exactly `MAX_FAILED_ATTEMPTS` afterwards,
so the lockout still stands.

Other roles and structures:

```
[PASS] payflow_webhook_verifier holds nothing on the new table
[PASS] payflow_webhook_ingestor holds nothing on the new table
[PASS] PUBLIC holds nothing on the new table
[PASS] runtime gained only the new table and lost nothing (17 → 18)
[PASS] verifier reachable tables unchanged (2)
[PASS] ingestor reachable tables unchanged (1)
[PASS] no default privileges exist
[PASS] no function, sequence or definer-rights function introduced
[PASS] no role gained a membership; every role still has zero
[PASS] the throttle store declares no foreign key
```

### Two implementation constraints the privilege model imposed

Both were measured, not assumed, and both are pinned by tests.

**`count(*)` must name no column.** `count(id)` would be refused,
so the service counts with a bare `func.count()`.

**A Core insert is not sufficient on its own.** SQLAlchemy
appends `RETURNING payflow.login_throttle_attempts.id` to fetch
the server-generated primary key, which this role cannot read —
so the first implementation would have failed with the same
SQLSTATE `42501` this phase exists to remove. My own offline test
caught it before it reached the database. `.inline()` suppresses
the implicit returning, and
`test_insert_suppresses_sqlalchemy_implicit_returning` asserts
both halves so the regression cannot return.

---

## 6. Login endpoint results

End to end through the real HTTP endpoint, against the attested
lab, as `payflow_runtime`, correct password, verified user:

| | Before | After |
|---|---|---|
| Status | **500** | **200** |
| Session cookie issued | No | **Yes** |
| `Set-Cookie` present | No | **Yes** |
| Body | `Internal Server Error` | `{"status":"authenticated"}` |
| Internal detail leaked | none | none |

The two throttle suites, same target, same identity:

| | Before | After |
|---|---|---|
| `test_login_throttle.py` + `test_login_source_throttle.py` | 18 failed, 7 passed | **23 passed, 0 failed** |

Scenario coverage, all passing:

- correct password succeeds and issues a valid session
- incorrect password increments the per-identifier counter
- the sixth failed attempt returns 429 with `Retry-After`
- a correct password cannot bypass an active lockout
- email case does not reset attempts
- one identifier does not block another
- 30 attempts across 30 distinct emails from one source triggers
  the source limiter
- a per-email refusal still records a source attempt
- throttled requests append no further attempts, so a lockout
  cannot extend itself
- a successful login does **not** reset the failure counter (D-4)
- an expired bucket does not lock out, proved with a backdated
  row written by the migrator (D-7)
- the stored key is an opaque 32-character digest containing no
  email address, address literal or password
- the forensic audit event is still written, read back with the
  migrator identity, with no plaintext in its payload (D-1)
- a counter-store failure denies login, issues no cookie, writes
  no session row, and leaks no SQL, table name, role name or
  SQLSTATE

On the last point: fail-closed is enforced by **transaction
atomicity**, not by an exception handler. The limiter runs inside
the same transaction that would create the session, so a failure
there cannot leave a session behind. The surfaced status is still
500 rather than a 503, because D-6 was not authorised.

---

## 7. Concurrency results

The real limiter, including its advisory lock, raced by 8 threads
on 8 separate connections against one bucket seeded to
`threshold − 1`, released simultaneously by a barrier:

```
admitted  1
refused   7
stored rows afterwards  5  == MAX_FAILED_ATTEMPTS
errors    none
```

Exactly one racer was admitted, which is the most that may be.
Without the transaction-scoped advisory lock each racer would
observe a count below the threshold under `READ COMMITTED` and
all eight would append.

A second test proves the lock is **per bucket, not global**: six
threads on six distinct fingerprints all proceed, so one attacker
hammering a single identifier cannot stall every login.

A third test guards the fidelity of the concurrency helper
against the real `enforce_login_attempt_limit`, so if the limiter
changes shape the helper must be brought back into line rather
than silently testing something else.

The locking design itself is unchanged from the pre-7G.10
implementation — the same advisory lock on the same key derived
from the same digest, taken in the same order (source first, then
identifier). Only the table the count and append target moved.

---

## 8. Payment-order PostgreSQL results

### A. `tests/test_payment_order_postgres.py`

Was `--ignore`d in CI. It hardcoded `payflow_db` on port 5432 and
asserted that identity in its fixture, so the only database it
could ever run against was the protected one.

Now resolves its target through `tests/_lab_target.py`, with
`verify_connected_server` confirming address, port, major version
and the exact postmaster start time, so a stale attestation
cannot be reused. A two-condition opt-in gate requires both
`PAYFLOW_PAYMENT_ORDER_TEST_DB` and agreement with the declared
approved target.

Its fixture also needed splitting. It seeded `users.is_active`,
`organizations.status` and a revoked membership —
`payflow_runtime` holds no INSERT or UPDATE privilege on the
first two, deliberately, so the application cannot activate a
user or un-suspend a tenant. The schema owner now seeds and
commits, teardown removes every row in foreign-key order, and the
tests still run as `payflow_runtime` in a rolled-back
transaction, so the privilege realism that matters is preserved.

One test was rewritten rather than ported:
`test_suspended_organization_cannot_create_order` used to flip
`organizations.status` to `suspended` through the application's
own identity — a transition the application can never perform.
The tenant is now seeded suspended, which is what the test was
actually trying to express.

| | Before | After |
|---|---|---|
| Result | 27 errors, 6 passed (and `--ignore`d in CI) | **33 passed** |

### B. `tests/test_payment_orders_api_postgres.py`

Its guard was self-contradictory: it required
`PAYFLOW_HTTP_TEST_DB` to equal a hardcoded disposable database
name that no longer existed, **and** required the configured
database to be `payflow_db`, **and** then built its own engine
for that disposable name on the same host and port — which was
the protected port 5432. No environment could satisfy all three,
so it skipped in CI and could not have run safely if it had not.

Repaired to use the shared harness, with the two outcomes kept
deliberately distinct, all three verified:

| Selector | Behaviour | Verified |
|---|---|---|
| absent | **skips** (optional target) | 22 skipped |
| names the declared target | runs | **22 passed** |
| names another database | **fails closed** | error |
| names `payflow_db` | **fails closed** | error |

Its "fail closed if prior synthetic records remain" check was
also scoped to this suite's own identifiers. The old whole-table
emptiness check assumed a database created solely for this file;
against the shared CI database, where the rest of the suite also
writes, it would have failed for reasons unrelated to this file.

Two seeded values were dropped rather than changed:
`users.is_active=True` and `organizations.status="active"` are
both already the server defaults, so omitting them is
semantically identical and makes the insert grantable.

---

## 9. Suite counts and baseline changes

### Full suite, inside the pipeline, against a fresh disposable cluster

| | Phase 7G.8 | Phase 7G.10 |
|---|---|---|
| Collected | 3,339 | **3,484** |
| **Passed** | 3,125 | **3,360** |
| **Failed** | 74 | **75** |
| **Errored** | 93 | **24** |
| **Skipped** | 47 | **25** |
| Failing (failed + errored) | 167 | **99** |
| Baseline entries | 167 | **99** |
| Gate | equal | **equal** |

Compared by individual test identity, not by totals:

```
baseline entries   99
observed failures  99
NEW failures        0
repaired-but-still-listed  0
```

### Baseline change: 68 removed, 0 added

The baseline regeneration script **refuses** to write any entry
that was not already in the previous baseline, and refuses any
`*_postgres` entry, so the file cannot be used to absorb a
regression. It reported `added 0`.

Nine new failures appeared mid-phase and were fixed, not
absorbed: chain-head pins in nine test files still asserting
`b2d5c81f4a37`. Each was updated to the new head; each migration's
own `revision` was left alone.

### A correction to Phase 7G.8's analysis

Phase 7G.8 attributed 18 failures to the login defect and 96 to
"tests reading the audit log they wrote". Both groups reported
`permission denied for table audit_events`, so grouping them by
the table named in the error could not separate them.

Fixing the login defect repaired **68** failures, not 18 — any
test that authenticates goes through the login endpoint. The
earlier estimate understated the blast radius by nearly four
times. That correction is recorded in `ci/known_failures.txt`
and `docs/RELEASE_SECURITY.md` rather than quietly absorbed.

### What remains: 99 entries, all test-harness defects

Reclassified by the actual SQLSTATE and statement rather than by
the table named in the error:

| Cause | Tests | Nature |
|---|---|---|
| **A** fixtures seeding `organizations` state | 34 | test-only |
| **B** fixtures seeding `users.is_active` | 33 | test-only |
| **C** tests reading the audit log they wrote | 24 | test-only |
| **D** fixtures seeding `auth_tokens` / `user_sessions` | 5 | test-only |
| **E** environment and route-inventory assumptions | 3 | test-only |

**No application defect is recorded in the baseline any more.**
A test asserts that claim against the file, so an application
defect cannot be filed quietly in a list of 99 — whoever adds one
has to amend the header.

### Offline suite, no database in reach

| | Phase 7G.8 | Phase 7G.10 |
|---|---|---|
| Passed | 2,658 | **2,729** |
| Failed | 5 | **5** |
| Skipped | 490 | **560** |
| Errors | 220 | **191** |

The 5 failures are the same pre-existing `UnapprovedDatabaseTarget`
guard refusals in `test_database.py` and
`test_security_audit_integrity.py`, unchanged. Errors fell by 29
because the two repaired suites now skip cleanly instead of
erroring.

---

## 10. CI pipeline and verification gates

### Pipeline: 14/14 PASS

Executed with the identical scripts against a **freshly created
disposable PostgreSQL 18 cluster** on `127.0.0.1:55436`, built
from `initdb`.

```
[PASS] 0. disposable cluster started port 55436
[PASS] 1. bootstrap roles and database
[PASS] 2. attest the CI target                 (11 checks)
[PASS] 3. alembic upgrade head
[PASS] 4. exactly one head, applied            a6d1f94c73b2
[PASS] 5. privilege matrix after upgrade       verdict PASS
[PASS] 6a. alembic downgrade -1
[PASS] 6b. alembic upgrade head again
[PASS] 6c. privilege matrix after the cycle
[PASS] 6d. the matrix is identical across the cycle
[PASS] 7. suite gate: failing set equals the baseline
[PASS] 7b. offline guard job (no target declared)
[PASS] 8. negative controls                    10/10
[PASS] 9. secret scan                          281 files
PIPELINE PASSED
```

**No GitHub Actions run has occurred**, because nothing is
committed or pushed. This is local execution of the same
pipeline, and `docs/RELEASE_SECURITY.md` says so rather than
claiming a runner result.

### Gates, in the required order

| # | Gate | Result |
|---|---|---|
| 1 | Focused throttle unit tests (no database) | **72 passed** |
| 2 | Migration upgrade, downgrade, re-upgrade | **PASS** |
| 3 | Effective privilege matrix | **PASS** |
| 4 | Restricted-role login integration | **23 passed** |
| 5 | Concurrent throttle and live boundary | **37 passed** |
| 6 | Payment-order PostgreSQL | **33 passed** |
| 7 | HTTP payment-order PostgreSQL | **22 passed** |
| 8 | Full backend suite | **3,360 passed / 99 == baseline** |
| 9 | CI workflow local execution | **14/14 PASS** |
| 10 | Secret scan and migration head | **PASS / single head verified** |

The gate runner re-attests the disposable target immediately
before every gate that touches a database and aborts if an
attestation fails or the postmaster start epoch moves.

### Workflow changes

`--ignore` is gone entirely; one `--deselect` remains, and it is
the correct one that only the offline job can satisfy. Selectors
went 28 → 31. Seven new tests in `test_ci_pipeline.py` pin all of
it: no `--ignore` may return, exactly one `--deselect` may exist,
the three new selectors must be present, every selector must name
the CI database, and the throttle migration must be in the chain.

---

## 11. Safety boundaries

Every database operation ran against the disposable isolated lab
`127.0.0.1:55434/payflow_lab_20261123`, or against a fresh
`initdb` cluster on `127.0.0.1:55436` inside the pipeline.

**Port 5432 was never addressed.** Every script asserts
`PORT != 5432` before connecting, the gate runner refuses to run
if any environment value contains `:5432/`, and
`PAYFLOW_TEST_DB_PROTECTED_PORT_APPROVAL` is set nowhere.

`lab/attest.py` was run independently immediately before each
database operation and passed all 11 checks every time —
port and address, data directory, PostgreSQL 18.4 major version,
postmaster start epoch, database name and owner, role attributes,
superuser inventory, active client backends, single-headed
revision, and separation from port 5432. The start epoch was
constant at `1795413997.680202` throughout, so no restart
invalidated an attestation and none was reused across one.

No target guard was weakened and no protected-port override was
added. No production database, production credential or external
provider was contacted. No worker was activated and no payment
state transition was performed. No cloud or KMS resource was
created. No real charge, refund or settlement occurred.

**Lab state after all work:** revision `a6d1f94c73b2`, and zero
rows across `users`, `organizations`,
`organization_memberships`, `merchant_profiles`,
`payment_orders`, `payment_idempotency_records`,
`login_throttle_attempts`, `audit_events`, `user_sessions` and
`auth_tokens`. Every test that had to commit cleaned up after
itself.

**Git:** `HEAD 5238479`, nothing staged, no commit, no push, no
merge, no publish. No unrelated working-tree change was
overwritten — the 22 pre-existing modified files and 87 untracked
files from earlier phases are intact.

---

## 12. Not completed, and why

| Item | Why |
|---|---|
| **D-5** — `Retry-After: 900` is still sent for source refusals whose window is 600s | Cosmetic and honest to fix, but changing it deviates from "threshold and lockout behavior match the previous implementation". Needs one line of approval. |
| **D-6** — a counter-store failure still surfaces as HTTP 500, not 503 | Not authorised. Fail-closed is already guaranteed by transaction atomicity and is verified; this is observability and UX only. |
| **Retention is not scheduled** | D-2 put pruning with the operator, and 7G.7 **G2** established there is no scheduler to run it. `RETENTION_STATEMENT` is defined in the migration and documented but deliberately not executed by it. Failing to prune costs storage, never correctness: the bucket index keeps the window count over at most `threshold` rows. |
| **The 99 remaining baseline failures** | All test-harness defects, each with a documented remedy. Fixing 99 fixtures was not in this phase's scope; the gate keeps them from growing or rotting. |
| **7G.7 G11** — `payflow_runtime` has no `statement_timeout` or `idle_in_transaction_session_timeout` | Out of scope here. It matters for one failure mode this design inherits: a flood against a single fingerprint serialises on the advisory lock, and with `connlimit 10` a waiter can occupy the pool indefinitely. **Pre-existing, not introduced by this phase, and not fixed by it.** |

---

## 13. Remaining security gaps and production blockers

Closed by this phase: the login throttling defect (7G.7 **G1**
follow-on). It is the only item that moved.

Still open, unchanged:

| Ref | Gap |
|---|---|
| **G2** | No production environment, no scheduler, no deployment |
| **G5 / G6** | KMS envelope encryption deferred (ADR 0002 undecided) |
| **G9** | All work uncommitted |
| **G10** | No row-level security |
| **G11** | No runtime statement or idle-transaction timeout |
| **G16** | `payment_reference_registry` unbuilt; `payflow_runtime` still holds `UPDATE (status, provider_payment_id)` on `payment_attempts`, pinned as an exact expectation in the CI matrix |
| — | 99 test-harness defects in the baseline |
| — | No GitHub Actions run on the current tree |

**7G.7's NO-GO stands.** This phase closed one
production-blocking defect; it did not make the system
production-ready.

---

## 14. Status

**PASS.**

The defect is closed and the fix is measured rather than asserted:
HTTP 500 → 200 through the real endpoint, 18 failing throttle
tests → 23 passing, 167 baseline failures → 99 with zero new, and
the audit boundary provably byte-identical before and after.

Both harness exclusions are gone, so the gate now covers 3,484
tests instead of 3,339 with a file hidden from it.

Two things worth remembering from this phase: the privilege model
caught an implementation bug the design had predicted but I still
nearly shipped — SQLAlchemy's implicit `RETURNING id` would have
reproduced the exact failure being fixed — and Phase 7G.8's own
failure taxonomy was wrong by a factor of four, which only became
visible once the underlying defect was fixed.
