# Phase 7G.25 — G29 Abuse-Protection Closure & Card-Testing Resistance

- **Branch:** `feature/refund-ledger`
- **Starting HEAD:** `8d59cad` (parent `298dc84`)
- **Scope:** Research-first audit of every route in `app/api/`
  against G29's three real remaining open items (dashboard read
  protection, global cross-tenant burst protection, carding
  resistance); closure of the dashboard read item; two previously
  undiscovered order/checkout-creation throttle bypasses found and
  closed; a card-testing decline-velocity signal; a permanent
  research-first engineering rule added to `docs/DELIVERY_PLAN.md`.

---

## 1. Repository and history verification

Verified directly before any change: branch `feature/refund-ledger`,
HEAD `8d59cad`, parent `298dc84`, working tree clean, remote
`https://github.com/sharu1234-coder/PayFlow-OS.git` with no matching
ref (`git ls-remote` empty, confirming `8d59cad` was never pushed).
Alembic head `3fa06a73e476`. This matches the brief's reported
state exactly; no discrepancy to report before starting.

## 2. Research performed before implementation

Per the brief's Section 2 and the new permanent rule this phase adds
to `docs/DELIVERY_PLAN.md` (item 11), a dedicated research pass ran
before any code was written, recorded in full in
`docs/security/PHASE_7G_25_RESEARCH_AND_PLAN.md`. Summary, with the
full citations and `[FACT]`/`[PAYFLOW]`/`[REC]`/`[OPEN]` tagging
left in that document:

- **Repositories reviewed:** `juspay/hyperswitch` (Apache 2.0;
  flat 80 req/s platform-wide default documented, backing store
  unconfirmed), the Cashfree and Razorpay GitHub organizations
  (client SDKs only — MIT/standard SDK licenses — no server-side
  reference architecture exists to learn from, recorded as such
  rather than invented), `killbill/killbill` (Apache 2.0, no
  G29-relevant findings), `moov-io/achgateway` (Apache 2.0, ACH
  batch rail, low relevance to real-time carding), and
  `adyen-examples/adyen-node-online-payments` (MIT, sample
  integration only, not read for production-hardening code per the
  brief's own caution).
- **Documentation reviewed:** Cashfree's rate-limit and
  webhook-signature pages, Razorpay's rate-limit/error docs and its
  own fraud-prevention blog, Hyperswitch's docs, Stripe's
  card-testing guidance, Adyen's velocity-rule documentation, OWASP
  API Security Top 10 (API4:2023, API6:2023) and the OWASP Bot
  Management and Anti-Automation Cheat Sheet, and the RBI Payment
  Aggregator Master Direction's table of contents.
- **This research pass had no page-fetch tool** (unlike Phase
  7G.19's own research, which did), so every claim is tagged by
  confidence and several items are marked `[OPEN]` rather than
  guessed — disclosed prominently in the research note itself
  rather than papered over.
- **The three decisions this directly produced** (detailed in §4
  below): close the dashboard read item by reusing the existing
  `merchant_read`-shaped pattern; do **not** introduce Redis or an
  edge/WAF layer for global burst protection, leaving it OPEN with
  a documented comparison table for the product owner; add a
  decline-velocity signal for carding resistance, narrowing (not
  closing) that item, directly licensed by Razorpay's own published
  guidance ("repeated failures within a time window... do not
  collect raw card numbers or CVV for this purpose").
- **Permanent rule added**, `docs/DELIVERY_PLAN.md` Engineering
  Principles item 11: research current provider documentation,
  maintained payment-platform repositories, and security/regulatory
  standards before every substantial phase; record sources and
  decisions; verify licenses before reuse; never copy payment-
  critical code blindly.

## 3. The actual G29 definition, read from the register, not the brief

`docs/security/PRODUCTION_READINESS_ASSESSMENT.md`'s G29 entry, as
it stood after Phase 7G.24, named exactly three items still open
(plus `/health/*`, open by design, not a gap):

1. The dashboard's read routes (the order list, one order).
2. Global cross-tenant burst protection.
3. Carding/card-cracking the hosted checkout as an oracle.

This phase's brief also asked for a full audit of "other verified
payment API abuse gaps." That audit — reading every route in
`app/api/`, not just the dashboard — found two more, previously
undocumented gaps of the exact shape Phase 7G.24 found for
`synchronize_refund`: a shared service function throttled on one
call site and not another.

## 4. Audit matrix and verified defects

| Route(s) | Purpose | Auth | Existing protection before this phase | Decision |
|---|---|---|---|---|
| `dashboard.py`: `payments_view`, `order_view`, `refunds_view`, `checkouts_view`, `api_keys_view`, `webhooks_view`, `activity_view` (GET) | Dashboard reads | Session | None | **ADD** — `enforce_session_read_limits`, one shared pair |
| `payment_orders.py`: `get_payment_order_api` (GET) | Session-authenticated order read | Session | None | **ADD** — same pair as above |
| `payments.py`: order-with-attempts read, one-attempt read, attempt-synchronize | Session-authenticated payment reads / verified-evidence-only sync | Session | None | **ADD** — same pair as above |
| `dashboard.py`: `create_order_view` (POST) | Create order via HTML form | Session | **None — bypassed `enforce_order_create_limits`, which the merchant API's `create_order_api` already enforced for the identical service call** | **FIX** — call the existing function, keyed by user id |
| `dashboard.py`: `create_checkout_view` (POST) | Mint checkout link | Session | **None — bypassed `enforce_checkout_create_limits`** | **FIX** — same pattern |
| `payment_orders.py`: `create_payment_order_api` (POST) | Create order via session JSON API (always mounted, pre-dates the merchant API) | Session | **None — same bypass, a third call site** | **FIX** — same pattern |
| `payments.py`: `initiate_payment_api` (POST) | Session-authenticated payment initiation (sandbox-gated); the only way to call `initiate_provider_payment` outside the hosted checkout | Session | None of any kind — money-moving, calls the provider directly | **ADD** — new `enforce_session_payment_limits` |
| `dashboard.py`: `create_refund_view` (POST) | Request a refund | Session | `request_refund`'s own internal throttle, channel-agnostic | **EXEMPT** — confirmed, not reopened; adding a second limiter here would be pure duplication, as Phase 7G.22 and 7G.24 already recorded |
| `dashboard.py`: `synchronize_refund_view` (POST) | Replay verified refund events | Session | `enforce_dashboard_refund_limits` (Phase 7G.24) | **KEEP** — unchanged |
| `merchant_credentials.py` (5 routes) + dashboard's own key create/rotate/revoke forms | API-key lifecycle management | Session, `credentials.manage` | `MAX_ACTIVE_CREDENTIALS_PER_ORGANIZATION = 25` (a count cap, not a rate limit) | **EXEMPT this phase** — bounded, session+CSRF-protected, not named in G29's remaining-items list; recorded as a candidate for a future phase if evidence of abuse emerges, not closed silently |
| `provider_webhooks.py` (inbound webhook) | Trusted provider callback | Signature-verified | None | **EXEMPT, correctly** — a throttle here would let a bad actor's quota affect webhook ingestion, or risk blocking real provider traffic during a legitimate burst; protected by mandatory signature verification and idempotent event handling instead |
| `health.py` (`/live`, `/ready`, `/diagnostics`) | Liveness/readiness probes | Mixed | None | **EXEMPT, correctly, unchanged** — a probe that throttled itself would convert a database outage into an orchestrator killing every instance |
| `checkout.py` (page/status/pay) | Hosted checkout | Unauthenticated, token | `enforce_checkout_request_limit` + `enforce_checkout_source_limit` (Phase 7G.19) | **KEEP**, plus this phase's new decline-velocity measurement (see §5) |
| `organizations.py`, `session.py`, `membership_management.py`, `membership_revocation.py` | Account/org management, not payment-related | Session | None | **EXEMPT this phase** — low-volume identity actions, not named in G29's remaining items; out of scope for "do not manufacture additional scope" |

**Identity-normalization and proxy-trust audit (Section 5 of the
brief):** confirmed, not changed. `checkout.py`'s
`_source_fingerprint` and `login_source_throttle.py`'s
`normalize_client_address` read only `request.client.host`, never
`X-Forwarded-For` — grepped project-wide to confirm no file reads
that header anywhere. The deployment consequence (a reverse proxy
puts every payer behind one address until trusted-proxy handling is
configured) is already recorded in `PHASE_7G_19_IMPLEMENTATION_REPORT.md`
and unchanged by this phase. Existing tests
(`test_login_source_throttle.py`, `test_provider_webhook_route.py`)
already assert this; no new test was needed since nothing changed.
Route/path-encoding bypass: FastAPI/Starlette route matching is
case-sensitive and decodes percent-encoding before matching, with no
`redirect_slashes` override in `app/main.py`, so there is no
alternate, unprotected path to the same handler. Audited, no defect
found, no change made.

## 5. What was implemented

**G29, dashboard/session read protection — CLOSED.** One new pair
of tenant-scoped buckets, `session_read_org`/`session_read_actor`
(300/minute per organization, 150/minute per signed-in user — the
same sizing `merchant_read` and `dashboard_refund` already use),
shared across 11 routes across three files (the dashboard's 7 GETs,
`payment_orders.py`'s GET, and `payments.py`'s 3 read/sync routes),
for the same reason `enforce_merchant_read_limits` already shares
one pair across six merchant-API routes: the threat is aggregate
read cost across a surface, not any one route.

**G29, two previously undiscovered bypasses — FIXED.** Found by
reading every route in `app/api/`, not assumed from the brief:
`create_order_view`, `create_checkout_view` and
`create_payment_order_api` each called the shared service function
`enforce_order_create_limits`/`enforce_checkout_create_limits`
protects on the merchant API, directly, with no limiter at all on
these three call sites. Fixed by calling the SAME existing
functions — no new scope, no new migration for this part — keyed by
`str(user.id)` instead of an API credential's identifier, sharing
the SAME organization-level bucket regardless of channel. This
mirrors the reasoning Phase 7G.22/7G.24 already established for
refund creation: order/checkout creation is a cost problem, not a
money-moving one, so a merchant mixing dashboard and API traffic
draws from one ceiling, not two.

**G29, session-authenticated payment initiation — CLOSED.**
`payments.py`'s `initiate_payment_api` (sandbox-gated, the only way
to call `initiate_provider_payment` outside the hosted checkout) had
no limiter of any kind on a route that calls the provider directly.
New `enforce_session_payment_limits` (`session_payment_org`/
`session_payment_actor`, 30/15 per minute — tighter than order/
checkout-session creation because this one actually calls the
provider). Because `initiate_provider_payment` and
`synchronize_payment_attempt` authorize themselves inside their own
call with no separable pre-check, each of the three affected routes
(`initiate_payment_api`, `synchronize_attempt_api`,
`read_attempt_api`, `read_order_payments_api`) now calls
`authorize_organization_action` with the SAME permission string the
service checks internally (`payments.create`/`payments.read`)
before the throttle, so the throttle is never keyed on an
organization the caller has not already been shown to belong to —
the same tenant-isolation reasoning every other `enforce_*` call
site in this system follows — and every one of those pre-checks is
folded into the route's own existing flat 404, so a caller still
cannot distinguish "no permission" from "not found" by status code.

**G29, carding resistance — NARROWED, NOT CLOSED.** A new scope,
`checkout_decline_org` (10-minute window, ceiling 20), written only
for a *definite* decline (`InitiationOutcome.DECLINED` — never an
ambiguous or unresolved outcome, which raises
`InitiationRequiresReconciliation` instead and never reaches the
recording call) by a new `record_payment_decline`, called from both
the hosted checkout's pay route and the session-authenticated one.
Measured — not written — by both `enforce_checkout_create_limits`
and `enforce_session_payment_limits`, mirroring the existing
`order_denied`/`record_order_denial` "refusal bucket raises the
ceiling's own alarm" shape exactly: once a tenant's declines
cluster, new checkout-session creation and new session-initiated
payments for that tenant tighten too, regardless of the ordinary
creation ceilings. This directly implements Razorpay's own
published guidance (count repeated failures, never raw card data)
and does **not** claim to be device fingerprinting or issuer-grade
fraud detection — OWASP API6:2023's actual answer to this threat
class remains unbuilt, deliberately, for the reason every prior
phase gave: "half-building one is worse than naming the gap."

**G29, global cross-tenant burst protection — left OPEN,
deliberately.** Evaluated with real evidence this phase (Hyperswitch
ships a flat, platform-wide default, which is evidence a global
ceiling is a normal control for this class of system, but its
backing store could not be confirmed). Redis and an edge/WAF layer
were each considered and explicitly **not introduced**: both are new
infrastructure this project has not budgeted, which the project's
own standing rules route to a product-owner decision; an edge layer
is additionally blocked on the same G2 hosting decision that blocks
G30. A full comparison table (cross-instance correctness, atomicity,
DB load, storage, clock skew, hot-key behavior, failover, cost,
operational complexity, fit for PayFlow's actual deployment today)
is recorded in `PHASE_7G_25_RESEARCH_AND_PLAN.md` §4.2 for the
product owner to decide against.

**G34 — not reopened.** The webhook quarantine/triage subsystem
remains dormant, unchanged, requiring its own product-owner review
per Phase 7G.24.

## 6. Security and financial invariants preserved

- No new authentication path; every new throttle call site sits
  behind the same session/CSRF or API-scope dependency the route
  already had.
- No duplicate business logic: the two bypass fixes call the
  EXISTING `enforce_order_create_limits`/`enforce_checkout_create_limits`
  functions, not new copies. The three new pre-authorization checks
  call the EXISTING `authorize_organization_action`, not a new
  permission system.
- No change to the payment or refund state machines, the 3-phase
  commit pattern, or `initiate_provider_payment`'s/
  `synchronize_payment_attempt`'s internal transaction boundaries.
  `record_payment_decline` is called only AFTER a receipt is
  already returned and any prior commit/rollback has already
  happened, as its own isolated, best-effort, separately-committed
  write — the same contract `record_order_denial` already uses.
- An ambiguous or unresolved provider outcome never increments the
  decline bucket; only `InitiationOutcome.DECLINED` does.
- No raw card data, CVV, or other sensitive authentication data is
  collected, logged, or persisted anywhere in this phase's changes.
- Advisory locks for every new/modified `enforce_*` call continue to
  iterate `TENANT_SCOPES` in its fixed sorted order (verified by
  reading `_enforce_tenant_scoped` directly); `SCOPE_CHECKOUT_DECLINE_ORG`
  was added to `enforce_checkout_create_limits`'s `subjects` dict
  without changing its `counted` tuple, so it is measured but never
  double-written by that call site.
- Privilege model unchanged: the new migration widens a CHECK
  constraint only — no grant, role, or index change.
- Tenant isolation: every new scope lives in the same
  `request_throttle_attempts` table under the existing `tenant_scope`
  row-level-security policy; no new table, no new policy.

## 7. Files and migrations changed

20 files: 9 application files (`app/api/checkout.py`,
`app/api/dashboard.py`, `app/api/payment_orders.py`,
`app/api/payments.py`, `app/core/config.py`, `app/core/metrics.py`,
`app/payments/rate_scopes.py`, `app/payments/surface_rate_policy.py`,
`app/services/surface_throttle.py`), 6 test files
(`tests/test_checkout_flow_postgres.py`,
`tests/test_payment_orders_api_contract.py`,
`tests/test_refund_dashboard_postgres.py`,
`tests/test_refund_rate_policy.py`, `tests/test_surface_rate_policy.py`,
`tests/test_surface_throttle_postgres.py`), 1 new migration
(`alembic/versions/1cf9e4df2da2_widen_request_throttle_session_surfaces.py`),
2 documentation files (`docs/DELIVERY_PLAN.md`,
`docs/security/PRODUCTION_READINESS_ASSESSMENT.md`), and 2 new
documentation files (this report and
`docs/security/PHASE_7G_25_RESEARCH_AND_PLAN.md`).

**Migration `1cf9e4df2da2`**, down-revision `3fa06a73e476`: widens
`payflow.request_throttle_attempts`'s `scope` CHECK by exactly five
values (`checkout_decline_org`, `session_payment_actor`,
`session_payment_org`, `session_read_actor`, `session_read_org`).
No privilege, role, or index change. Downgrade deletes rows naming
the five added scopes, then narrows the CHECK back, the same
precedent every prior widening migration for this table used.

## 8. Tests added

- `tests/test_surface_throttle_postgres.py`, new Section I (13
  tests against the real engine): boundary and isolation tests for
  `enforce_session_read_limits` and `enforce_session_payment_limits`
  (org ceiling, actor-independent-of-org, cross-tenant isolation,
  kill-switch independence), plus the decline-bucket mechanics
  (measured-but-not-written, a decline cluster tightening both
  `enforce_checkout_create_limits` and `enforce_session_payment_limits`,
  cross-tenant isolation of declines, and the tracking kill switch).
- `tests/test_checkout_flow_postgres.py`, new Section E3: one
  end-to-end test exercising the decline circuit breaker through the
  real HTTP checkout flow against the pre-existing "other" tenant's
  "declined" sandbox scenario — three real declines, confirmed
  exactly three rows in `checkout_decline_org`, then a fourth
  checkout-session-creation call confirmed refused with 429.
- Fixed 4 pre-existing tests in that same file (deliberate
  `order_org`/`checkout_create_org` bucket-fill tests) to drain the
  rows they insert, since those buckets are no longer read only by
  the one route each test exercises.
- Fixed `tests/test_payment_orders_api_contract.py` to no-op the two
  new throttle calls for its FakeSession-based handler tests, the
  same way it already fakes `authorize_organization_action`.
- Updated both parallel migration-chain-pinning files
  (`test_surface_rate_policy.py`, `test_refund_rate_policy.py`) to
  load the new migration and re-point their chain assertions.

## 9. Test results

Run twice: an offline local pass (every test not requiring a live
database connection) during implementation, and a full independent
verification pass against a disposable, freshly bootstrapped,
independently attested PostgreSQL 18 cluster (loopback-only, port
`55432`, confirmed under the same process IDs throughout, never
port 5432 or 5433).

| Gate | Result |
|---|---|
| Migration chain to head (`1cf9e4df2da2`) | **PASS** — single head; verified against `app.payments.rate_scopes.TENANT_SCOPES` |
| Migration downgrade/upgrade round trip | **PASS** — byte-exact against `NEW_SCOPES`/`PREVIOUS_SCOPES` in both directions |
| Privilege matrix | **PASS** — byte-identical before/after (only the revision-id stamp differs) |
| Targeted tests | **PASS** — 564/564 (`test_surface_rate_policy.py` + `test_refund_rate_policy.py`: 142; `test_surface_throttle_postgres.py`: 58, including the 13 new Section I tests; `test_checkout_flow_postgres.py`: 58, including the new decline-circuit-breaker test and the 4 fixed fill-bucket tests; `test_refund_dashboard_postgres.py` + `test_payment_orders_api_contract.py` + `test_payment_orders_api_postgres.py` + `test_payment_lifecycle_postgres.py` + `test_merchant_product.py` + `test_ci_pipeline.py`: 306) |
| Full suite vs. `ci/known_failures.txt` | **PASS** — 4,989 collected (1 deselected, matching the project's own CI deselect), 75 failed + 24 errors = 99, **exact identity match** to the baseline — 0 new, 0 fixed, confirmed by `scripts/ci_assert_suite_result.py` itself ("SUITE GATE PASSED") |
| Negative controls | **PASS** — 39/39 (`scripts/ci_negative_controls.py`) |
| Secret scan | **PASS** — 401 files |
| Port safety | **PASS** — loopback-only, port 55432, independently attested; 5432/5433 never touched |

### 9.1 Corrections made by the verification fork to its own harness

Three apparent discrepancies surfaced on the fork's first pass, all
traced to its own lab setup rather than this phase's code, and
resolved before the result above was reported:

1. `test_database_target_guard.py::test_the_default_environment_declares_no_target`
   is deselected by the project's own `.github/workflows/backend-ci.yml`
   because it is structurally incompatible with a suite-wide declared
   lab target. Missed on the first run; the corrected run deselects it
   exactly as CI does.
2. Two `test_provider_webhook_http_postgres.py` tests initially failed
   because the fork's disposable cluster was bootstrapped with
   `initdb -A trust`, so a deliberately-wrong-password connection
   attempt never actually failed. The fork fixed its own `pg_hba.conf`
   to require `scram-sha-256`, re-attested, and both tests passed — a
   harness defect, not a code defect.
3. `test_csrf_route_audit.py::test_all_unsafe_api_routes_are_classified`
   appeared to pass only because the fork's first run had not set the
   feature flags (`sandbox_payment_attempts_enabled`,
   `merchant_api_credentials_enabled`, etc.) that mount the dashboard
   and merchant-API routers in the first place. Once the fork matched
   CI's full environment, this test correctly reappeared as part of
   the unchanged, genuine baseline.

No defect in this phase's implementation was found or fixed during
verification — both verification passes exercised the same
application code; only the fork's own lab configuration changed
between them.

## 10. Known limitations

- Global cross-tenant burst protection remains OPEN, requiring a
  product-owner infrastructure decision (budget, Redis or
  edge/WAF, timing relative to G2).
- Carding resistance is narrowed, not closed: device fingerprinting,
  CAPTCHA, and non-human pattern analysis (OWASP API6:2023's actual
  answer) remain unbuilt.
- The decline-velocity bucket is a first attempt at this signal,
  explicitly a heuristic rather than a guarantee, sized
  conservatively to avoid false positives against a real merchant's
  ordinary decline noise; it is not tuned against real production
  traffic, because none exists.
- API-key management remains unthrottled, audited and exempted this
  phase (see §4), not closed.
- This research pass had no page-fetch tool, so several findings in
  the research note are tagged `[OPEN]` rather than confirmed; a
  future phase with fetch access could resolve them (see
  `PHASE_7G_25_RESEARCH_AND_PLAN.md` §7, outstanding question 3).

## 11. Remaining G29/G30/G33/G34 status

G29 narrowed further: dashboard/session reads, the two
order/checkout-creation bypasses, and session-authenticated payment
initiation are now covered; carding resistance is narrowed by a
decline-velocity signal; global burst protection and device-level
carding detection remain OPEN, both with documented, evidenced
reasons rather than a repeated unexamined decline. G30 unchanged,
blocked on G2. G33 unchanged (closed, Phase 7G.24). G34 unchanged
(dormant, requires its own product-owner review).

## 12. Production blockers

Unchanged. Phase 7G.7's structural NO-GO reasons stand. **Production
NO-GO remains active.**

## 13. Explicit confirmation

No git push, merge, or deployment occurred at any point in this
phase. No production credentials, provider calls, or production
database operations were used. This report and the accompanying
commit are not production approval.
