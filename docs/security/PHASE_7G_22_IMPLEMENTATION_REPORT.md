# Phase 7G.22 — the merchant dashboard's refund workflow (gap G32)

**Status: a phase commit, not production approval.** G29's
remaining items (dashboard mutation protection beyond refunds,
global cross-tenant burst protection, checkout carding), G30,
G31's unresolved-refund-policy half, and Phase 7G.7's production
NO-GO all remain exactly as recorded.

## 1. Why this batch

The brief asked for the highest-value merchant-facing workflow,
evaluated against actual repository state rather than assumed.
Discovery (`backend/app/web/dashboard_pages.py`,
`backend/app/api/dashboard.py`, `docs/security/
PRODUCTION_READINESS_ASSESSMENT.md`) found two facts that changed
the plan from what the brief's own framing anticipated:

- **There is no frontend to extend.** `frontend/` is an empty
  directory and was unrelated to this surface; the real merchant
  dashboard has existed since Phase 7G.16 as server-rendered HTML
  in `app/api/dashboard.py` / `app/web/dashboard_pages.py` —
  session-cookie authenticated, CSRF-protected on every mutation,
  no JavaScript framework, one stylesheet. Extending it rather
  than starting a second, separate SPA was the smallest-complexity
  option and the only one that reuses the existing session/CSRF
  machinery instead of adding CORS and a second auth story.
- **G32 was already independently scoped**, in writing, before
  this phase started: `PRODUCTION_READINESS_ASSESSMENT.md`'s G32
  entry (added Phase 7G.17) already said the remediation was "a
  refund control on the order page and a refunds view, both
  reading the service that already exists. Dependencies: none.
  Complexity: M." This phase did exactly that, nothing more and
  nothing duplicated.

## 2. What was built

Three new routes in `app/api/dashboard.py`, all calling the
**existing** refund services with a `MerchantUserPrincipal` in
place of an API credential — no second refund implementation, no
new authorization path, no new rate limiter:

| Route | Calls | Behaviour |
|---|---|---|
| `POST /{org}/payments/{order}/attempts/{attempt}/refunds` | `app/services/refunds.py::request_refund` | Redirects to the order page on success; re-renders that same page with a plain-language notice on every refusal |
| `POST /{org}/payments/{order}/refunds/{refund}/synchronize` | `app/services/refund_event_processing.py::synchronize_refund` | Replays verified provider events already on file; never calls a provider itself |
| `GET /{org}/refunds` | `app/services/refunds.py::list_refunds` | An organization-wide refunds list, newest first, capped at 100 rows |

`request_refund` already authorizes, rate-limits, reserves
balance, calls the sandbox provider, records the ledger row and
writes the audit trail — none of that is reimplemented; the
dashboard route is a thin HTTP wrapper, the same shape every other
dashboard route already has. `authorize_principal` re-queries the
signed-in user's role on every call, so a role change between
page-load and submission is caught at submission, not merely at
display.

**The order page** (`order_page` in `dashboard_pages.py`) now
shows, per succeeded payment attempt: the refunded-or-reserved
total, the amount a provider has actually confirmed, and what
remains refundable — three figures because "reserved" and
"settled" answer different questions and showing one would
misstate the other. A refund form appears exactly when there is
still a refundable balance and the signed-in role carries
`refunds.request` (owner, admin, finance); a role without it sees
a plain explanation in the same place the webhooks page already
explains an absent rotate button, rather than a silently missing
control. Every refusal — an amount over the balance, an exhausted
refund-count limit, a CSRF mismatch, an unresolved provider
outcome, a role denial — re-renders the same order page with the
real current state and a stated reason, never a bare error and
never a lost order. A refunds table beneath the payment history
lists every refund for that order, with a "Synchronize" action on
any still-pending one.

**Idempotency on a form a browser can resubmit.** The merchant
API's idempotency key comes from the caller; a browser form has
none to carry one in. The dashboard derives its key from the
request *and* a nonce the order page mints fresh on every render,
embedded as a hidden field. A double-click or browser retry
resubmits the same nonce and safely replays into the same refund;
reloading the page and submitting again mints a new nonce and
states a genuinely new refund — which two separate partial
refunds for the same amount and reason are legitimately allowed
to be, and a purely content-derived key would have wrongly
collapsed into one.

**One small, safe backend extension**: `PaymentAttempt
.refunded_minor_units` — a column that already existed, already
had a table-wide `SELECT` grant for the runtime role since Phase
7G.17 (confirmed by reading the grant migrations; no new grant
was needed) — is now also selected by `app/services/
payment_status.py`'s `read_payment_order`/`read_payment_attempt`,
and carried on `AttemptStatusView`. This is the only production
code touched outside `dashboard.py`/`dashboard_pages.py`; it is
additive (every existing caller reads named attributes and is
unaffected) and was the one genuine gap found during discovery:
the dashboard previously had no way to show a refund's effect on
a payment without a second, hand-rolled query.

No migration. No new table, column, grant, or index. No new
dependency.

## 3. Tests

A new file, `backend/tests/test_refund_dashboard_postgres.py`,
proves the **dashboard's own wiring** against real PostgreSQL —
the order page shows the real refundable balance, submitting the
form calls the real service, a refusal renders in place, a role
without `refunds.request` cannot reach the route even by posting
directly, a double-click replays rather than duplicating, an
over-balance amount and a CSRF mismatch are each refused with the
order still shown, cross-tenant isolation holds on the one route
that takes a payment-attempt identifier, and the synchronize
route commits cleanly with nothing to apply.

It deliberately does **not** re-prove the refund policy itself
(amount floors, the refund-count limit, the forward-only state
machine), the reservation/idempotency mechanics, or event-replay
semantics — `test_refund_policy.py`, `test_refunds_postgres.py`
and `test_refund_event_processing_postgres.py` already do, with
far more scenarios than a browser-shaped test should duplicate.
The synchronize test is correspondingly narrow: a refund that
stays pending because nothing was ever delivered for it, proving
the route calls the service and renders the result, not that
event replay works.

`tests/test_merchant_product.py` — the file with the generic
rendered-markup invariants (heading levels, no raw stored status,
every page declares the sandbox banner, etc.) — had its shared
`_every_page()` fixture and one standalone test updated for
`order_page`'s two new required parameters (`refunds`,
`can_refund`), and its hardcoded page count moved from 13 to 14
for the new `refunds_page`.

## 4. Gate results

Run against a fresh, independently attested disposable PostgreSQL
18.4 cluster (port 55441), bootstrapped and torn down for this
verification. Never port 5432 or 5433; the separately long-lived
instances on 55434 and 55440 confirmed untouched before and after.

```
Single Alembic head:        PASS, b4d7f29a63e8 -- unchanged,
                             no migrations added
Targeted (6 files):         364 passed, 0 failed, 0 errors
  test_refund_dashboard_postgres.py (new):      10/10
  test_checkout_flow_postgres.py:               56/56
  test_refund_api_http_postgres.py:            106/106
  test_refunds_postgres.py:                     39/39
  test_refund_event_processing_postgres.py:     10/10
  test_merchant_product.py:                    143/143
Negative controls:          39/39 PASSED (exact match, 7G.21)
Secret scan:                PASSED, 393 files (+2 over 7G.21's
                             391: the new test file and the two
                             docs this phase touched)
Privilege matrix:           PASSED; byte-identical before and
                             after a full downgrade/upgrade cycle
                             -- no grant changed, none was added
Full suite:                 4,960 collected (+11 over 7G.21's
                             4,949, from the new test file),
                             75 failed + 24 errors = 99, an EXACT
                             identity match to the recorded
                             baseline in ci/known_failures.txt,
                             on the first run -- no investigation
                             needed, unlike 7G.21's own 102-vs-99
                             incident
test_ci_pipeline.py:        72/72 passed, including confirmation
                             that the new PAYFLOW_REFUND_
                             DASHBOARD_TEST_DB selector this phase
                             registered in backend-ci.yml is
                             correctly set
```

`test_checkout_flow_postgres.py`'s full pass (56/56) is the most
important single result here: `order_view`'s GET handler was
refactored into a shared `_order_response` helper so the refund
routes' failure paths could reuse it, and that file is the
existing regression check for the dashboard's whole prior journey
— sign-in through payment to provenance. It is unaffected.
`test_refund_api_http_postgres.py`'s 106/106 (matching 7G.21's own
recorded count for that file) confirms the new
`refunded_minor_units` field on `AttemptStatusView` broke nothing
on the merchant-API side that also reads it.

## 5. What was deliberately kept minimal, not hidden

- **No pagination or status filter on the refunds list.** The
  remediation note asked for "a refunds view," not a search
  surface; a 100-row cap is the smallest thing that answers the
  question asked.
- **No rate limit added on the dashboard's own refund route.**
  `request_refund` already rate-limits, authorizes and audits
  regardless of which channel calls it, so the dashboard inherits
  the exact same protection the API has, for free. Adding a second
  limiter would be a second thing to keep consistent with the
  first, not more safety.
- **No change to `settle_refund`, migration safety, or
  `ci/known_failures.txt`.**
- **Two small, honest documentation fixes, not a full rewrite**:
  README.md's dashboard route table and feature-status line were
  updated to include refunds, since this phase is what made them
  wrong. The rest of README.md is considerably more stale than
  that — its "What is planned" section still claims refunds do
  not exist at all, five phases after they shipped — and fixing
  five phases of unrelated documentation drift was out of scope
  for this one. Flagged here rather than silently left for someone
  else to discover.

## 6. Readiness

| Gate | Status |
|---|---|
| **G29** — rate limiting on any merchant surface | OPEN, unchanged. Refunds, orders/checkout, the merchant API's reads, and identity endpoints are covered (7G.18–7G.21); the dashboard, global cross-tenant burst protection, and checkout carding remain open |
| **G30** — hosted checkout shares an origin with the dashboard | OPEN, unchanged |
| **G31** — pending refund settlement wiring | Wiring closed (7G.20); the block-payment-vs-key policy question remains open |
| **G32** — merchant dashboard refund workflow | **IMPLEMENTED.** A refund control on the order page and an organization-wide refunds view, both reading the existing refund service; verified end to end on PostgreSQL 18 |
| **Phase 7G.7** — production readiness | **NO-GO, unchanged** |

No real providers, charges, refunds, settlements, production
activation, or deployment. Every database operation in this phase
ran against the freshly attested, torn-down disposable cluster
described above.
