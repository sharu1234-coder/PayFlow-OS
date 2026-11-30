# Phase 7G.21 — identity endpoints and the merchant API's remaining reads (gap G29)

**Status: a phase commit, not production approval.** G30, G31's
unresolved-refund-policy half, G32, and Phase 7G.7's production
NO-GO all remain exactly as recorded.

## 1. Why this batch

Per the development-acceleration brief, the objective was verified
risk reduction per session, not the largest plan. The route
inventory (§2) found the genuinely still-open parts of G29 split
into roughly three risk tiers: mechanical extensions of the
existing, twice-proven throttle architecture (the merchant API's
remaining reads; registration and verification); surfaces that
need a product decision before any code is justified (dashboard
rate limits, which risk breaking ordinary merchant usage;
checkout anti-carding, which needs a payer-experience tradeoff
only the product owner can make; global cross-tenant protection,
which needs a new shared-store dependency); and one surface that
is already correctly designed and should not be touched
(`/health/*` — see §5). This phase did the first tier only,
choosing it because it is simultaneously real risk reduction and
the smallest-complexity option, exactly the same reasoning Phase
7G.20 applied to pick G31 over G29's other items.

## 2. The route inventory

Every route in `backend/app/api/` (17 files, ~55 routes) was
traced to its actual authentication, tenant-scoping and
rate-limit status by reading the code, not inferred from naming.
Findings that mattered:

- `backend/app/api/merchant_auth.py` is not a route file; it is
  the API-key dependency (`require_api_scope`) that
  `merchant_api.py` imports.
- `backend/app/api/merchant_credentials.py`, despite the name
  reading like it might be an API-key-authenticated credential
  surface, is session-authenticated and CSRF-protected, and its
  own docstring states that an API key can never reach it
  (`credentials.manage` is in `API_FORBIDDEN_SCOPES`). It is a
  dashboard surface, not a merchant-API one, and this phase left
  it alone along with the rest of the dashboard.
- `backend/app/api/auth.py`'s `register_merchant`,
  `verify_email` and `resend_verification` are all already gated
  `app_env != "development"` → 503, and two of the three
  docstring comments explicitly name "throttling" as one of the
  prerequisites still missing before that gate could ever be
  lifted for a real deployment.
- `backend/app/api/health.py` was already carefully hardened: a
  dependency-free liveness check, a readiness check that answers
  only `{"status": "unavailable"}` on failure, and a diagnostics
  route gated twice (once by the release gate, once by its own
  `app_env` check) that returns only bounded metric-label
  snapshot values. Verified clean by inspection and by this
  module's own existing tests; nothing here needed a limiter, and
  adding one would risk converting a database outage into an
  orchestrator killing every instance (see §5).

The remaining genuinely-open, genuinely-mechanical gap was exactly
what Phase 7G.19's own plan document had already named: the
merchant API's five unauthenticated-ceiling GETs (plus the
refund-synchronize POST Phase 7G.20 added afterward), and
registration/verification. This phase closed those.

## 3. What was built

**Pre-session identity endpoints** (`backend/app/api/auth.py`):
`POST /register`, `POST /verify-email`, `POST /resend-verification`
each gained one tenant-less, per-client-address bucket
(`register_source`, `verify_email_source`,
`resend_verification_source` in `source_throttle_attempts`),
reusing `_enforce_source_scoped` — the exact engine the hosted
checkout's source tier already uses, not a new one. Each has its
own domain-separated HMAC fingerprint, so an address's bucket in
one cannot be correlated with its bucket in another or with its
login/checkout buckets. One shared switch,
`identity_rate_limit_enabled` (default on).

Real default ceilings, all PayFlow's own — no provider in this
project's prior research publishes a comparable figure for
account-creation or verification endpoints, so these are judgment,
stated as such:

| Scope | Window | Ceiling |
|---|---|---|
| `register_source` | 10 min | 10 |
| `verify_email_source` | 10 min | 20 (bounds request cost, not token secrecy — a token is 32-256 CSPRNG characters) |
| `resend_verification_source` | 10 min | 5 (tighter: triggers an outbound email per admitted request) |

`resend_verification_source` is new coverage, not just a
narrower version of something that existed: `prepare_verification_
resend`'s own per-account cooldown and daily cap already bound one
target email, but had no answer for one address spreading requests
across many target emails. The two controls are complementary, not
duplicative.

**The merchant API's remaining reads** (`backend/app/api/
merchant_api.py`): `GET /account`, `GET /payment-orders/{id}`,
`GET /payments/{id}`, `GET /checkout-sessions/{id}`,
`GET /refunds/{id}`, and `POST /refunds/{id}/synchronize` now
share one pair of tenant-scoped buckets (`merchant_read_org`,
`merchant_read_actor` in `request_throttle_attempts`), reusing
`_enforce_tenant_scoped` — the same engine order/checkout-session
creation already use. One pair across all six, not one pair each:
the risk is aggregate read cost and enumeration pressure across
the surface, so a caller moving between routes must not be able to
multiply its effective ceiling by spreading calls across them.
Default 300/min per organization, 150/min per credential — the
credential ceiling tighter for the same reason every other
actor-scoped bucket in this system is: the unit of compromise is a
credential, not the account. Guarded by a separate switch,
`merchant_read_rate_limit_enabled` (default on), independent of the
identity switch above — an incident on one surface must not
require lifting protection from the other.

Two migrations, each widening one table's `scope` CHECK by exactly
the new values — no new table, column, grant or index:
- `a8f3e61c9d52` — `source_throttle_attempts`, +3 (identity scopes)
- `b4d7f29a63e8` — `request_throttle_attempts`, +2 (merchant-read scopes)

## 4. Tests

| File | What's new |
|---|---|
| `test_surface_rate_policy.py` | Offline: fingerprint determinism, cross-domain non-collision (the three new identity domains against each other and against checkout's), the widened-defaults coverage check |
| `test_refund_rate_policy.py`, `test_login_throttle_store_migration.py` | Offline: vocabulary pins repointed at the two new migrations, with the delta from each prior widening asserted exactly |
| `test_surface_throttle_postgres.py` | New sections F and G: each identity scope's ceiling proven independently; the three identity scopes proven not to share a bucket; both new switches proven independent of the existing ones; the merchant-read ceiling proven both per-org and per-actor; cross-tenant isolation on the new bucket |
| `test_merchant_registration.py`, `test_verify_email_api.py`, `test_verification_resend.py` | One HTTP-level test each, against the real shipped ceiling (10, 20, 5), through the live route |
| `test_refund_api_http_postgres.py` | One HTTP-level test for the merchant-read tier, using a dedicated tenant and key created and torn down within the test itself — the file's shared `tenants`/`keys` fixtures are used throughout its ~3,000 lines, and this ceiling is exactly the kind of shared bucket that reusing them would have made order-dependent |

Two defects, both caught by this phase's own tests in the test
code itself, not the application code, both found and fixed during
verification: the Postgres file's new cleanup blocks tried to
`DELETE` as the runtime role, which this table's whole privilege
design denies it (fixed: cleanup runs as the table owner, matching
every other fixture in that file); and the new dedicated-tenant
cleanup in the HTTP file deleted the organization and user rows
before three of their own child rows (`user_sessions`,
`organization_memberships`, `merchant_profiles`), which a foreign
key refuses and which silently rolled the whole cleanup back,
leaving a fully orphaned tenant behind. The second one was caught
precisely: three suite-wide "table is empty again" sentinels
failed on an initial full-suite run, the actual orphaned rows were
traced by table and by timestamp (created before that run even
started, proving they were residue from an earlier debugging pass
rather than something the shipped test produced), the cleanup was
corrected to delete every child row in foreign-key order, the
stale rows were removed once by hand from the disposable cluster,
and a clean re-run confirmed zero residue.

## 5. What was deliberately not done

- **`/health/*`.** Reviewed and left alone on purpose. Rate
  limiting a liveness or readiness probe risks the exact failure
  Phase 7G.11 built these routes to avoid: an orchestrator that
  cannot tell "the database is down" from "the health check itself
  is throttled" will kill instances it should be removing from
  rotation instead, turning an outage into a worse one.
- **The dashboard** (`merchant_credentials.py`, and `dashboard.py`'s
  own mutations). Session-authenticated, CSRF-protected,
  permission-checked already; adding a rate limit tuned for a
  server-to-server credential is a different, more easily
  over-tightened problem than this phase's mechanical reuse, and
  the brief's own caution against breaking ordinary merchant usage
  applies specifically here.
- **Checkout carding / anti-automation.** Unchanged from Phase
  7G.19's own conclusion: this needs device fingerprinting or
  human-detection, which is a payer-experience tradeoff requiring a
  product decision, not an engineering default.
- **Global cross-tenant burst protection.** Still declined: it
  needs state outside the tenant policy, which means a shared
  store, which means a new dependency this phase was not asked to
  introduce.
- **No change to `settle_refund`, migration safety, `ci/known_
  failures.txt`, or any existing control.**

## 6. Gate results

Run against a fresh, independently attested disposable PostgreSQL
18.4 cluster (port 55441), bootstrapped and torn down for this
verification. Never port 5432 or 5433; never the separately
long-lived instances on 55434 or 55440, confirmed untouched.

```
Targeted (9 files, this phase's changes):  315 passed, 6 failed
  -- all 6 independently confirmed pre-existing entries in
     ci/known_failures.txt (the documented auth_tokens grant gap),
     unrelated to this phase
test_refund_api_http_postgres.py (full file): 106/106 passed
Full suite (clean run):  4,949 collected, 75 failed + 24 errors
                         = 99, exact identity match to the
                         recorded baseline
Negative controls:       39/39 PASSED
Secret scan:             PASSED, 391 files
Privilege matrix:        PASSED; byte-identical after both a
                         single-step and a full two-migration
                         downgrade/upgrade cycle
```

A first full-suite run observed 102 against the 99 baseline,
identity-mismatched on three suite-wide "table empty again"
sentinels. Investigated rather than dismissed: the three failures
traced to one real orphaned tenant left by an earlier debugging
pass of this phase's own new HTTP test (§4), proven by timestamp
to predate that run and therefore not caused by it. Once the
underlying test cleanup was fixed and the stale rows cleared, a
second full run matched the baseline exactly, including those
three sentinels. No application code required any change.

## 7. Readiness

| Gate | Status |
|---|---|
| **G29** — rate limiting on any merchant surface | **OPEN — narrowed further.** Refunds (7G.18); order/checkout creation and the hosted checkout (7G.19); refund settlement sync (7G.20); the merchant API's remaining reads, registration, email verification and verification-resend (7G.21). Still open: the dashboard, global cross-tenant burst protection, checkout carding, and `/health/*` (the last by deliberate design, not oversight) |
| **G30** — hosted checkout shares an origin with the dashboard | OPEN, unchanged |
| **G31** — pending refund settlement wiring | Wiring closed (7G.20); the block-payment-vs-key policy question remains open |
| **G32** — merchant dashboard refund workflow | OPEN, unchanged |
| **Phase 7G.7** — production readiness | **NO-GO, unchanged** |

No real providers, charges, refunds, settlements, production
activation, or deployment. Every database operation in this phase
ran against the freshly attested, torn-down disposable cluster
described above.
