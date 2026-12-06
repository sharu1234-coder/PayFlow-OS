# Phase 7G.24 — Payment Operations Closure & Production Risk Reduction

- **Branch:** `feature/refund-ledger`
- **Starting HEAD:** `298dc84` (parent `46b1cfb`)
- **Scope:** G29 (rate limiting) audit and closure of its
  remaining dashboard item; a payment-side observability defect
  found while auditing G30's intended scope and closed in the
  same batch; dashboard backlog visibility; webhook-delivery
  status visibility; documentation accuracy corrections to G8,
  G15, G29 and G30.

---

## 1. Repository and history verification

Verified directly, not assumed: branch `feature/refund-ledger`,
HEAD `298dc84`, parent `46b1cfb`, working tree clean, no upstream
configured for this branch (`git rev-parse` fails with "no
upstream configured"). This matches the brief's reported state
exactly; no discrepancy to report before starting.

## 2. The G29/G30 label mismatch, and the G29 audit

The brief's Stage Three section is headed "G30: Payment
Operations and Reliability" and describes payment-lifecycle
observability, webhook reliability, provider-failure recovery and
reconciliation visibility. The project's own gap register's actual
G30 is "The hosted checkout shares an origin with the dashboard" —
a deployment/origin-separation gap, blocked on G2 (no production
environment exists), complexity S once G2 exists, and not about
payment operations at all. This is recorded plainly in
`PRODUCTION_READINESS_ASSESSMENT.md`'s G30 entry rather than
silently reinterpreted in either direction. The brief's intended
scope is real work and landed under G29 (the one closable piece)
and a new G33 (the defect this phase actually found and closed).

Two parallel read-only audit forks covered the G29 cluster and the
payment-ops/webhook/reconciliation cluster respectively. Findings,
cross-checked by direct reading before any code was written:

**G29 (rate limiting), audited:**

- **Dashboard throttling — the one real, closable gap.** No
  dashboard route enforced a limiter (confirmed by grep, not
  assumed). Of the two refund-write routes, only one actually
  needed one: `create_refund_view` already runs through
  `request_refund`, whose own internal throttle
  (`refund_org`/`refund_actor`, Phase 7G.18) applies to every
  caller regardless of channel and is keyed, for a dashboard
  principal, by exactly the organization and user id a
  dashboard-specific limiter would also use — Phase 7G.22 already
  recorded leaving this uncovered by a second limiter as a
  deliberate choice, and this phase confirmed that reasoning
  rather than reopening it (an early draft of this phase's work
  added a redundant limiter here before this was found; it was
  removed before verification, not shipped and then walked back).
  `synchronize_refund_view` is different: the dashboard calls
  `synchronize_refund` directly, bypassing the merchant API's own
  synchronize route and that route's Phase 7G.21 limiter entirely,
  and the service function itself enforces nothing. **This is the
  gap closed.**
- **Global cross-tenant burst protection** — re-examined, not
  reinvented. Still requires a shared store outside the tenant
  policy (a new dependency), and the one dependency-free
  alternative (a per-worker in-process concurrency ceiling) was
  considered and rejected again: it reports one number while
  admitting `workers × capacity`, the exact failure mode
  `surface_throttle.py`'s own docstring already names. Stays
  OPEN, decision reaffirmed.
- **Checkout/card-testing abuse** — no new gap. The hosted
  checkout's payment-attempt idempotency key is derived solely
  from the session id, so key-multiplication is structurally
  impossible; card-testing at volume needs many sessions, which
  needs an API key, which is already bounded by existing
  per-order/per-org buckets (cost containment, not fraud
  detection, and this phase does not claim otherwise).
- **Throttle correctness** — spot-checked, no defect: fail-closed
  on a limiter-table failure confirmed in code; advisory-lock
  ordering confirmed fixed and sorted; 429 + `Retry-After`
  confirmed wired; `/health/*` confirmed untouched by any
  throttle.

## 3. The defect found and closed: G33

While auditing payment-lifecycle observability (the brief's
intended G30 scope), reading `payment_initiation.py` in full
surfaced a defect with no prior record: a `create_payment`
reservation that reaches `requires_reconciliation` (an ambiguous
provider outcome on first contact) never gets a `payment_attempts`
row, because `_insert_attempt` is only called once an outcome is
known. Before this phase, such an order was indistinguishable on
the dashboard from one nobody had ever tried to pay, on both the
order-list page and the order's own page — `OrderStatusView` and
its `derived_state` are pure functions of `attempts`, and there
were none.

This is the exact structural shape of G31 (closed for refunds in
Phase 7G.23), on the payment-creation side instead. Unlike G31,
the **recovery** path here was never broken:
`payment_initiation._reserve`'s resumed branch already calls
`provider.reconcile_payment`, never `create_payment`, against a
held reservation — in fact this is the precedent Phase 7G.23's
refund-retry fix copied. So this phase's fix is visibility only,
smaller and lower-risk than 7G.23's: no new reconcile path, no new
recovery mechanism, no schema change beyond reading an existing
table.

Tracked as new gap **G33**, closed in the same phase it was
opened, documented in full in
`docs/security/PRODUCTION_READINESS_ASSESSMENT.md`.

## 4. What was implemented

### 4.1 G29 — dashboard refund-synchronize throttle

- New scopes `dashboard_refund_org` / `dashboard_refund_actor`
  (`app/payments/rate_scopes.py`, `surface_rate_policy.py`),
  added to `TENANT_SCOPES`.
- New defaults, sized like the merchant-API's own synchronize
  route (bucketed with reads, not writes, since this action
  applies already-verified evidence and never calls a provider):
  300/minute per organization, 150/minute per user.
- New settings fields in `app/core/config.py`
  (`dashboard_refund_rate_limit_enabled`, window/ceiling pairs).
- New `enforce_dashboard_refund_limits` in
  `app/services/surface_throttle.py`, modeled exactly on the
  existing `enforce_merchant_read_limits` pattern.
- New `"dashboard_refund"` label on the `SURFACE_THROTTLE` metric.
- New migration `3fa06a73e476` widening
  `request_throttle_attempts`'s `scope` CHECK by the two new
  values, chained from the current head `c2f84a9e71b3`. No
  privilege, role, index or other constraint touched.
- Wired into `app/api/dashboard.py`'s `synchronize_refund_view`
  only, with a 429 + `Retry-After` response reusing the existing
  order-page notice mechanism, and a 503 on limiter unavailability.
  **Not** wired into `create_refund_view` — see §2 for why.

### 4.2 G33 — payment-creation reservation visibility

- `payment_status.OrderStatusView` and
  `merchant_overview.OrderRow` each gained
  `pending_initiation_count: int`, a plain `COUNT` against
  `payment_attempt_idempotency_records` (status =
  `requires_reconciliation`), scoped by the existing tenant
  binding and an explicit `organization_id` predicate. No
  migration: this reads an existing table, adds no column.
- The order page (`dashboard_pages.order_page`) now states
  plainly, when the count is nonzero, that a payment attempt has
  not been confirmed, that this is not the same as a failed
  payment, and that retrying (the payer's own checkout link, or a
  caller's own retry with the same reference) resolves it
  automatically.
- The order-list page (`dashboard_pages.payments_page`) gained a
  "Needs review" column and a page-level backlog banner, covering
  **both** this new payment-side count and the existing refund-side
  `pending_reconciliation_count` (Phase 7G.23), summed per order
  via a correlated subquery the same shape as the existing
  `payment_count` one. The two counts are always reported
  separately, never merged into one number.

### 4.3 Webhook-delivery processed status (cheap, found during the
G30-cluster audit)

`merchant_overview.WebhookDeliveryRow` has carried `processed_at`
since before this phase; the dashboard's webhooks page never
rendered it. A merchant could not tell a delivery that arrived and
was applied from one that arrived and is still sitting there. Now
shown as a "Processed" column, with "Not yet processed" when null.
Additive only; no new query.

### 4.4 Audited and deliberately not built

- **Webhook quarantine/triage activation.** A fully built,
  independently tested subsystem (`webhook_triage.py`,
  `webhook_linked_triage.py`,
  `webhook_quarantine_worker_preflight.py`, the quarantine audit
  table) has no caller anywhere outside its own tests. Confirmed
  real and confirmed a genuine operational-visibility gap — and
  confirmed, by the branch history, that activating it already has
  two of its own planned review gates (a privilege preflight, a
  security gate) that this phase has no mandate to skip. Recorded
  as new gap **G34**, **REQUIRES PRODUCT-OWNER DECISION**. Not
  activated.
- **G21 (clock-skew monitoring), G24 (database-outage behaviour).**
  Re-read against the current code. Both correctly remain
  partially open: they need real NTP-alerting infrastructure and
  retry/backoff/circuit-breaker design work respectively, neither
  of which this phase manufactures. G24's claim that the merchant
  application has "no documented degraded mode" is mildly stale
  (the dashboard already fails closed to 503 on every
  `SQLAlchemyError`), but the real asks — backoff, a circuit
  breaker — remain genuinely undesigned, so the entry's status is
  left as PARTIALLY VERIFIED rather than rewritten for one
  narrower true fact.
- **A production-safe metrics endpoint.** Already exists
  (`/api/v1/health/diagnostics`, exposing `metrics.snapshot()`)
  but is correctly refused outside `development` by two
  independent gates. Making it safe to expose in a real
  environment needs real authentication and environment
  separation — i.e. G2 — and this phase does not build around
  that dependency.

### 4.5 Documentation accuracy corrections (not new work; stale
records of already-completed work)

- **G8** was stale: dated against a pre-Phase-7G.11 measurement
  ("application logging exists in exactly three modules"), despite
  `app/core/observability.py` and `app/core/metrics.py` landing in
  Phase 7G.11 and never updating this entry. Corrected to NARROWED
  with the original finding preserved, unedited, below it — the
  same convention every other narrowed/closed entry in this
  document already uses.
- **G15** was stale in the same way and is now marked CLOSED
  (Phase 7G.11), for the same reason.

## 5. Security and financial invariants preserved

No new authentication path; no new unauthenticated route; no
change to tenant isolation, row-level security, or any existing
privilege grant; no weakening of any existing throttle, assertion,
or negative control; no change to any applied migration; no
duplicate refund/reconciliation implementation created; no
automatic financial-state mutation; the refund-creation path's
existing throttle, authorization, and audit coverage are untouched
and unduplicated.

## 6. Files and migrations changed

15 application/test files, 1 new migration, 1 new implementation
report, 1 updated readiness assessment:

```
backend/app/api/dashboard.py
backend/app/core/config.py
backend/app/core/metrics.py
backend/app/payments/rate_scopes.py
backend/app/payments/surface_rate_policy.py
backend/app/services/merchant_overview.py
backend/app/services/payment_status.py
backend/app/services/surface_throttle.py
backend/app/web/dashboard_pages.py
backend/tests/test_checkout_flow_postgres.py
backend/tests/test_merchant_product.py
backend/tests/test_refund_dashboard_postgres.py
backend/tests/test_refund_rate_policy.py
backend/tests/test_surface_rate_policy.py
backend/tests/test_surface_throttle_postgres.py
backend/alembic/versions/3fa06a73e476_widen_request_throttle_dashboard_refund.py
docs/security/PRODUCTION_READINESS_ASSESSMENT.md
docs/security/PHASE_7G_24_IMPLEMENTATION_REPORT.md
```

## 7. Tests executed

Offline (no database), run locally and passing before
verification was handed to a disposable-Postgres fork:

- `test_surface_rate_policy.py`: 61/61
- `test_refund_rate_policy.py`: included in the 220/220 figure
  below after its own fix (§9.1)
- `test_merchant_product.py`: 144/144
- `test_ci_pipeline.py`: 72/72
- `test_payment_lifecycle.py`, `test_attempt_idempotency_contract.py`,
  `test_sandbox_orchestrator.py`, `test_tenant_context.py`: 180/180
- `test_surface_rate_policy.py` + `test_refund_rate_policy.py` +
  `test_merchant_product.py`: 220/220 (final, after §9.1's fix)
- `scripts/check_secrets.py`: PASS, 397 files locally (398 on the
  verification cluster, which also counts its own disposable
  working files)
- Syntax check (`ast.parse`) on every changed file: PASS

Postgres-dependent (new and touched):

- `test_surface_throttle_postgres.py`: new section H (4 tests)
  exercising `enforce_dashboard_refund_limits` directly —
  ceiling-exact admission, actor/org independence, cross-tenant
  isolation, switch independence from `merchant_read`.
- `test_refund_dashboard_postgres.py`: new section H (1 test)
  exercising the real HTTP route end to end — a throttled
  `synchronize` answers 429 with `Retry-After`, and the refund
  row is left exactly as the first call made it.
- `test_checkout_flow_postgres.py`: new tenant `"ambiguous"`
  (`unavailable_before_accept`) and one new test proving (a) no
  `payment_attempts` row is ever written, (b) the order page
  states the backlog rather than rendering empty-order copy, (c)
  the order-list page states it too.

These require a live PostgreSQL instance and were handed to a
verification fork rather than run against the developer's
long-lived lab or any protected instance. See §9 for its results.

## 8. Baseline

Working tree was clean at `298dc84` before this phase; no code
changed upstream of this phase's own edits, so the Phase 7G.23
baseline (4,962 collected, 99 known failures) is the baseline this
phase's full-suite run is compared against.

## 9. Verification (disposable PostgreSQL)

Run twice against two independently attested, freshly bootstrapped
PostgreSQL 18.4 clusters (ports 55970 then 55971 — never 5432 or
5433; both long-lived instances confirmed under the same PIDs,
8068 and 7956, throughout both runs). The first run found two
regressions; both were fixed (see §9.1) and the second run came
back fully clean.

**First pass — found two regressions, both fixed before the
second pass:**

1. `test_checkout_flow_postgres.py::test_an_unconfirmed_payment_is_visible_not_silent`
   failed: `order_page()`'s empty-state branch rendered "No
   payment attempted yet" *alongside* the new "have not been
   confirmed by the provider yet" notice when `payments` was
   empty but `pending_initiation_count > 0` — contradictory copy,
   not a logic defect in the count itself.
2. `test_refund_rate_policy.py::test_the_scope_vocabulary_is_identical_everywhere`
   failed: this file keeps its own, separate two-level
   migration-chain pin (parallel to the one already widened to
   three levels in `test_surface_rate_policy.py` for this same
   phase) and was missed in the first pass.

Both are now fixed — see §9.1 — and confirmed resolved by name in
the second pass.

**Final (second pass) results:**

| Gate | Result |
|---|---|
| Disposable cluster attestation (11 independent checks) | PASS |
| Migration chain to head (`3fa06a73e476`) | PASS |
| Migration downgrade → upgrade round trip | PASS |
| Privilege matrix, byte-identical across the round trip | PASS |
| Targeted test files (367 → **536** with this phase's additions) | **536/536 PASSED** |
| Full suite | 4,971 collected; 75 failed + 24 errors = **99**, exact match to `ci/known_failures.txt` |
| New failures vs. baseline | **0** |
| Baseline entries now passing | **0** |
| Negative controls | **39/39 PASSED** |
| Secret scan | PASS, 398 files |
| Port safety (5432 PID 8068, 5433 PID 7956) | Untouched, confirmed before/after both runs |
| Teardown | Clean; both disposable clusters and data directories removed |

**SUITE GATE PASSED. No new failures. No known-failure baseline
entry was modified.**

### 9.1 Fixes applied between the two verification passes

1. `backend/app/web/dashboard_pages.py`, `order_page()`: added an
   `elif pending_initiation > 0:` branch (between the existing
   `if payments:` and the final `else:`) rendering "Waiting on the
   provider" / "A payment was attempted and the provider has not
   confirmed it yet..." instead of the empty-order copy, so the
   page never states both "no payment attempted" and "a payment is
   unconfirmed" at once.
2. `backend/tests/test_refund_rate_policy.py`: added a third
   loaded migration, `dashboard_widen_migration`
   (`3fa06a73e476_...`), and repointed
   `test_the_scope_vocabulary_is_identical_everywhere`'s table-vs-
   migration assertion at it instead of the now-superseded
   `b4d7f29a63e8`, with a chain-continuity assertion added between
   the two — the same fix already applied to
   `test_surface_rate_policy.py`'s own three-level chain, missed
   here on the first pass because this is a separate, parallel
   pinning file for the refund-specific policy module.

Both fixes are additive/corrective only: no assertion was
weakened, no test was deleted, and no known-failure baseline entry
was touched.

## 10. Known limitations

- The dashboard's order-list "Needs review" column and backlog
  banner sum over the fetched page only (newest 100 orders, or the
  active filter), not the whole account unconditionally. For an
  account with more than 100 orders and backlog outside that
  window, the banner would under-report. Judged acceptable for
  this phase's scope (current order volumes) and cheaper than an
  unpaginated aggregate query; flagged rather than hidden.
- G34 (webhook quarantine/triage) remains dormant by design,
  pending a product-owner decision this phase does not make.
- G29's dashboard item is now closed only for `synchronize`; the
  dashboard's read routes (order list, one order) remain
  unthrottled, deliberately, per §2.

## 11. Remaining G29/G30/G31/G33/G34 status

- **G29** — OPEN. Dashboard synchronize closed; dashboard reads,
  global burst protection, and carding resistance remain open, by
  design decisions recorded in this document.
- **G30** (the actual registered gap: shared checkout/dashboard
  origin) — OPEN, unchanged, blocked on G2.
- **G31** — CLOSED (Phase 7G.23), unchanged.
- **G32** — IMPLEMENTED (Phase 7G.22), unchanged.
- **G33** (new) — CLOSED (this phase).
- **G34** (new) — REQUIRES PRODUCT-OWNER DECISION.

## 12. Production blockers

Unchanged. Phase 7G.7's three independent structural blockers
remain: the merchant application serves nothing outside
development, the webhook verifier refuses to start outside
development, and no real provider exists. **Production NO-GO
remains active.**

## 13. Explicit confirmation

Nothing was pushed, merged, deployed, or approved for production.
No real payment, refund, or provider call was made. No protected
or long-lived database was touched; all destructive testing ran
against a disposable, independently attested PostgreSQL cluster
bootstrapped and torn down for this verification. This is a phase
implementation record, not a production-readiness declaration.
