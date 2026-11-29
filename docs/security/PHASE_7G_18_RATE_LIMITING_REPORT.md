# Phase 7G.18 — Refund Rate Limiting and Abuse Protection

**Phase:** 7G.18
**Branch:** `feature/refund-ledger`
**Parent commit:** `ac3a2465a0bdcc7a53dbd094ff7f2bc314bc8e4f` (Phase 7G.17A)
**Research performed:** 2026-11-29
**Production readiness:** unchanged — **NO-GO** (Phase 7G.7)

> **Status of this document.** Sections 1–6 were written **before any
> code was changed**, as the design the brief asked for. Sections 7
> onward record what was then built and measured. Where a design
> decision changed once it met the code, the change is stated rather
> than back-edited into the proposal.

---

## 1. Why this phase exists

G29 has been open since Phase 7G.16 and was escalated twice: by Phase
7G.17, because the refund endpoint moves money *out*, and by Phase
7G.17A, which closed the last defect on that endpoint and left G29 as
the largest remaining externally reachable risk on it.

Two bounds exist today and neither is a rate limit:
`MAX_REFUNDS_PER_ATTEMPT = 32`, and the stored refundable balance that
PostgreSQL will not let a refund exceed. Both bound the *total* damage
to one payment. Neither bounds the *rate* of requests, and neither
bounds anything across payments.

Phase 7G.17A also measured a specific amplification that rate limiting
directly addresses: when the provider is unreachable, each request with
a **new** idempotency key reserves more balance and flags another
reservation. Two requests held 2,000,000 minor units with zero ledger
rows. Nothing currently bounds how fast that can be repeated.

---

## 2. Research

### 2.1 Pages read

| Source | URL | Accessed |
|---|---|---|
| OWASP API4:2023 — Unrestricted Resource Consumption | `https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/` | 2026-11-29 |
| OWASP API6:2023 — Unrestricted Access to Sensitive Business Flows | `https://api-security.owasp.org/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/` | 2026-11-29 |
| OWASP — Denial of Service Cheat Sheet | `https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html` | 2026-11-29 |
| MDN — `Retry-After` | `https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Retry-After` | 2026-11-29 |
| MDN — 429 Too Many Requests | `https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status/429` | 2026-11-29 |

Carried forward from Phase 7G.17A, read on the same date and cited
again here: Stripe's refunds and idempotency pages, Razorpay's
create-normal and create-instant refund specs, Cashfree's create-refund
spec, PayPal's captures-refund operation, and Hyperswitch's
`diesel_models/src/refund.rs` and `api_models/src/refunds.rs`. Their
URLs and access results are listed in
`PHASE_7G_17A_RESEARCH_AND_TEST_PLAN.md` §2 and §3 and are not
restated.

**Not read, and therefore not cited:** RFC 9110 §10.2.3 and RFC 6585
§4 themselves. The `Retry-After` and 429 statements below rest on MDN,
which names those specifications as its source. Recorded so the chain
of authority is visible.

**Redis documentation was not read, because Redis is not a candidate.**
See §4.1.

### 2.2 Findings that shaped the design

**[FACT — OWASP API4:2023]** "Implement a limit on how often a client
can interact with the API within a defined timeframe (rate limiting)",
and "Rate limiting should be fine tuned based on the business needs.
Some API Endpoints might require stricter policies." It also asks for
limiting "how often a single client can execute a single operation".

**[FACT — a negative finding, recorded because it would be easy to
misattribute]** **OWASP API6:2023 does not mention rate limiting,
throttling, or per-account quotas at all.** Its prevention guidance is
device fingerprinting, human detection (CAPTCHA and biometrics),
non-human pattern analysis, and blocking Tor exit nodes and known
proxies. The brief named API6 alongside API4; only **API4** supports a
rate limit. API6 remains relevant as a *threat* framing — a refund is
exactly the "sensitive business flow" it describes — but it is not
authority for this control, and this report does not present it as
such.

**[FACT — OWASP DoS cheat sheet]** It covers ingress data rates,
connection timeouts, bandwidth caps and a per-resource "load limit",
and states "The principle of least privilege can play a key role in
preventing DoS attacks". **It does not discuss per-user or per-tenant
quotas versus IP-based limits, and it does not discuss failing open
versus failing closed when a limiter is unavailable.** Those two
decisions are therefore ours, taken in §4.4 and §4.6, and are labelled
`[PAYFLOW]`.

**[FACT — MDN `Retry-After`]** Two forms only: `<http-date>`, or
`<delay-seconds>`, "A non-negative decimal integer indicating the
seconds to delay after the response is received." Documented for 503,
429 and redirects. MDN does not say what `0` means for a client.

**[FACT — MDN 429]** "429 Too Many Requests" indicates "the client has
sent too many requests in a given amount of time". `Retry-After`
"may be included" — it is **optional**, not required. MDN says nothing
about concealing limit values.

**[REC]** Because MDN does not define client behaviour for
`Retry-After: 0`, a limiter should never emit zero. A caller that
honours the header must actually have capacity when it returns.

### 2.3 Algorithms considered

| Algorithm | Boundary behaviour | Durable state needs | Verdict |
|---|---|---|---|
| Fixed / tumbling window | Admits up to **2×** the ceiling across a boundary | A counter per (bucket, window) — needs `UPDATE` | Rejected |
| Sliding window over an append log | Exact; no boundary doubling | One row per attempt — `INSERT` + `SELECT` only | **Chosen** |
| Token bucket | Exact, with burst allowance | Tokens and a timestamp per bucket — needs `UPDATE` | Rejected for durable state; already in use in process |
| Leaky bucket | Equivalent to token bucket for this purpose | Same as token bucket | Rejected, same reason |

The decisive factor is not smoothness, it is **privilege**. See §4.3.

---

## 3. Existing architecture, as inspected

Read from the code at `ac3a246`, not assumed.

| Element | Location | What it is |
|---|---|---|
| **A PostgreSQL-backed limiter already exists** | `app/services/login_throttle.py`, `app/services/login_throttle_store.py`, `app/models/login_throttle.py`, migration `a6d1f94c73b2` | One row per counted attempt, sliding window, `pg_advisory_xact_lock` for multi-worker serialization |
| **A pure token-bucket policy already exists** | `plan_rate_limit` in `app/payments/webhook_ingestion_policy.py` | Pure function of `(state, now)`, injectable time, clamps a backwards clock, returns `retry_after_seconds` rounded up and never zero |
| **An in-memory limiter already exists** | `_buckets` in `app/api/provider_webhooks.py`, with `MAX_TRACKED_CLIENTS` eviction and `reset_rate_limits()` | Per-process only |
| Refund service | `app/services/refunds.py` | reserve (commits) → call (no transaction) → record (commits) |
| Refund routes | `app/api/merchant_api.py` | `POST /payments/{payment_id}/refunds`, `GET /refunds/{refund_id}` |
| Error convention | `CODES` + `_fail(code, status)` in `merchant_api.py` | One stable code and one fixed message per refusal; `Cache-Control: no-store` |
| Metrics convention | `app/core/metrics.py` | Bounded label value sets; `REFUNDS` has 9 `outcome` values; no amounts, ids or key identifiers as labels |
| **Infrastructure** | `backend/requirements.txt` | FastAPI, uvicorn, pydantic-settings, SQLAlchemy, psycopg, Alembic, pwdlib, cryptography, email-validator. **No Redis. No cache. No queue.** |

### 3.1 The privilege boundary this phase must respect

`a6d1f94c73b2` grants `payflow_runtime`, on `login_throttle_attempts`,
exactly:

```
REVOKE ALL PRIVILEGES ON TABLE ... FROM ...
GRANT SELECT (scope, fingerprint, occurred_at) ... TO payflow_runtime
GRANT INSERT (scope, fingerprint)             ... TO payflow_runtime
```

No `UPDATE`, no `DELETE`, no `TRUNCATE`, no `REFERENCES`, no `TRIGGER`.
`occurred_at` is a server default the runtime cannot write, so an
attempt **cannot be backdated out of its window**. `id` is a server
default that is not granted, which is why `db.add()` is refused for
this table and a Core `INSERT` with no `RETURNING` is required.

`app/models/login_throttle.py` records the reasoning that settles this
phase's algorithm choice:

> "An aggregated `(bucket, window_start)` counter was rejected because
> it turns a sliding window into a tumbling one, which admits up to
> twice the threshold across a boundary, and because it would require
> `UPDATE` on the counter column."

---

## 4. The protection model

### 4.1 Storage: PostgreSQL, not Redis — **[PAYFLOW]**

Redis appears nowhere in `requirements.txt`, in configuration, or in
any module. Adding it would mean a new runtime dependency and, in any
real deployment, a new paid managed service — which the brief forbids
without approval, and which this phase does not request.

PostgreSQL is already present, already the system of record for the
refund ledger, already has a reviewed limiter pattern, and gives the
limiter the same durability and the same transaction semantics as the
money it is protecting. It is also the only store that lets the
limiter's state live **under the same row-level security policy as the
tenant it describes**.

Recorded as a trade-off, not a free win: a database-backed limiter
costs one lock, one count and one insert per refund request. On an
endpoint that is about to do a provider round-trip, that is not the
expensive part.

### 4.2 Scopes and limits — **[PAYFLOW]**

Four buckets, one table, one code path. Every ceiling and window is
configuration with a default.

| Scope | Subject | Counts | Default window | Default ceiling | What it bounds |
|---|---|---|---|---|---|
| `refund_org` | `organization_id` | every authenticated refund request | 60 s | 20 | A tenant's total burst, including a leaked key |
| `refund_actor` | key identifier, or user id | every authenticated refund request | 60 s | 10 | **One** leaked credential, more tightly than the org |
| `refund_payment` | `attempt_id` | every refund request against one payment | 60 s | 5 | Repeated attempts on one payment — the 7G.17A unresolved-balance amplification |
| `refund_denied` | `organization_id` | **only refused** requests | 300 s | 10 | Probing and enumeration |

**These numbers are PayFlow's own**, and they are not an imitation of
anyone's policy. The defaults are set for interactive and small-batch
use: a merchant refunding by hand does a handful per minute, and a
caller that needs more should be told to slow down rather than be
silently throttled into an inconsistent retry loop. They are
configuration precisely because a larger merchant will need them
raised, and raising them is an operational decision, not a code
change.

> **CORRECTION, 2026-11-30 (Phase 7G.19 Step A).** This paragraph
> originally read "No provider documents a refund rate limit." **That
> claim was false.** Cashfree documents one: for the endpoint it names
> **"Initiate Refund"**, the published production limit is **100
> requests per minute**, with a "Rate limit type" of **"Account"**;
> the sandbox figure for the same endpoint is **30 per minute,
> Account**. Source:
> `https://www.cashfree.com/docs/api-reference/payments/rate-limits.md`,
> accessed 2026-11-30, HTTP 200. The page carries no publication or
> last-updated date.
>
> The scope of that figure is exactly what the source supports and no
> wider: it is **one provider, one named endpoint, keyed on the
> account, with separate production and sandbox values.** It is not a
> per-credential limit, not a cross-provider norm, and not an
> industry standard. Of the four providers read, Stripe publishes
> general limits but nothing refund-specific, PayPal states "While we
> do not publish a rate limiting policy", and no published Razorpay
> figure was found.
>
> PayFlow's `refund_org` default of 20 per minute is therefore **five
> times tighter** than the one published comparable figure. See
> §12.3 and `docs/security/PHASE_7G_19_RESEARCH_AND_PLAN.md` §1 for
> how the error was made and why it was not caught in 7G.17A.

`refund_actor` is deliberately **tighter** than `refund_org`: the unit
of compromise is a credential, not a tenant, and a tenant with several
keys should not have its whole quota drained by one of them.

### 4.3 Algorithm: sliding window over an append-only log — **[PAYFLOW]**

One row per counted request. A decision counts the rows in the window.

Chosen over a token bucket for a reason that is specific to this
codebase rather than general: a durable token bucket must decrement a
`tokens` column, which requires `UPDATE` on the limiter table. The
runtime role holds no `UPDATE` on any throttle table, by design, and
widening that boundary **for a limiter** would be self-defeating — a
control that weakens the privilege model to protect the privilege model
is not a control. The append-only sliding window needs only `INSERT`
and `SELECT`, which is exactly what the reviewed pattern already
grants.

It also avoids the tumbling-window boundary defect quoted in §3.1.

The existing token bucket is not removed and not changed. It stays
where its per-process state is already appropriate: the webhook route.

### 4.4 Identity: the credential, never the IP — **[PAYFLOW]**

No scope is keyed on a client address. Merchants sit behind NAT,
proxies and CI runners; an IP ceiling would throttle a shared office
and miss a distributed key. The authenticated credential **is** the
identity on this endpoint, and it is the thing that leaks.

The brief permits IP limits as supplementary. None is added here: there
is no evidence it would catch anything the credential scopes miss, and
an unused control is a maintenance cost. OWASP's DoS cheat sheet
mentions IP-based limiting but, as recorded in §2.2, does not compare
it with per-tenant quotas.

### 4.5 Multi-instance safety

`pg_advisory_xact_lock`, on a key derived from the scope and subject,
taken before the count — exactly as `enforce_login_attempt_limit`
does. Two workers deciding on the same bucket serialize; workers on
different buckets do not contend. The lock is transaction-scoped, so it
releases on commit or rollback and cannot be leaked by an exception.

This is the property an in-memory counter cannot provide, and it is why
the limiter is not in memory.

### 4.6 Failure behaviour: fail closed — **[PAYFLOW]**

If the limiter cannot reach its table, cannot read it, or raises for
any reason, the refund is **refused**, not permitted.

OWASP's cheat sheet does not address this (§2.2), so the reasoning is
ours and it is a genuine trade-off, stated plainly: a limiter outage
becomes a refund outage. The alternative is worse. An unmetered
money-moving endpoint during a database incident is precisely when an
attacker with a leaked key would want to use it, and "the limiter was
down" is not an acceptable entry in a post-incident report about money
leaving.

The standing project rule — do not weaken an existing fail-closed
control — points the same way.

The failure is surfaced, not swallowed: a dedicated metric outcome so
it is alertable, and a server-side log line. The response carries the
existing `unavailable` code and its fixed message, with no detail about
what failed.

### 4.7 Ordering

```
authenticate  →  scope check  →  tenant authorization  →  bind tenant
              →  RATE LIMIT          ← here
              →  idempotent replay lookup
              →  reserve balance
              →  provider call
              →  record
```

The limiter sits **after** tenant authorization and **before**
everything that costs anything.

**After authorization**, because a limiter keyed on an organization the
caller has not proved it may act for would itself be a tenant-isolation
hole: an unauthenticated caller could consume a known merchant's quota
and deny them refunds. The organization is taken from the verified
principal, never from the request.

**Before the replay lookup**, which means **an idempotent replay
consumes capacity**. This is a deliberate choice against the gentler
alternative, for two reasons. A limiter placed after the replay lookup
is trivially bypassed: one valid key plus one completed refund would
buy unlimited requests. And the documented recovery path — resend with
the *same* key — needs a few requests, not dozens, so it sits far
under any of the ceilings in §4.2.

**Before the reservation and before the provider call**, which is what
makes the brief's two hard requirements structural rather than
careful: a throttled request cannot reserve balance and cannot call the
provider, because it never reaches the code that does either.

### 4.8 Recording: count, record, then decide

Inside one transaction, holding the advisory lock:

1. count the rows in each scope's window,
2. insert this request's row in every scope,
3. commit,
4. and only then raise if any ceiling was met.

The insert happens **before** the decision and is committed **before**
the refusal, so a throttled request still counts. A limiter that
stopped counting once it started refusing would let a caller hammer the
boundary forever.

This adds one commit to `request_refund`, which already commits twice
and documents that it does.

### 4.9 Global burst protection: **not implemented**, and why

The brief asks the model to cover it. It is covered here by being
reasoned about and declined, rather than half-built.

A genuine cross-tenant global limit needs state that is not
tenant-scoped. The limiter's table is under the tenant policy — which
§4.5 and §4.7 rely on — so it cannot count across tenants without
either a privileged read that defeats the isolation, or a second
non-tenant store. A per-process in-memory bucket would not be global at
all; with more than one worker it would be a per-worker limit wearing a
global label, which is worse than nothing because it reads as coverage.

A real global limit wants a shared store. That is Redis or equivalent,
which is a new dependency and needs approval (§4.1).

What contains the reachable threat meanwhile: every tenant is bounded
by `refund_org`, and every credential by `refund_actor`. A burst large
enough to matter has to arrive across many tenants at once, which is a
different threat from the one G29 describes.

**Recorded as an open decision requiring approval — see §12.**

---

## 5. API contract

### 5.1 Throttled response

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 12
Cache-Control: no-store
Content-Type: application/json

{
  "detail": {
    "code": "rate_limited",
    "message": "Too many refund requests. Retry after the interval in the Retry-After header."
  }
}
```

**429**, per MDN: "the client has sent too many requests in a given
amount of time."

**`Retry-After` in delay-seconds**, the integer form MDN documents,
always **≥ 1** — never `0`, because MDN does not define client
behaviour for zero and a caller honouring the header must have capacity
when it returns.

**Which scope was hit is not disclosed.** The message is fixed and
carries no ceiling, no window and no count. A caller does not need to
know whether it hit the per-payment or per-organization bucket, and
publishing the limits would hand an attacker the shape of the control.
This follows the existing convention in `CODES`, where every refusal
has one fixed message. MDN says nothing either way (§2.2), so this is
`[PAYFLOW]`.

### 5.2 What does not change

- No existing status code changes.
- No existing error code changes meaning.
- Idempotency semantics are untouched: same key and body still replays
  with 200, same key and different body is still 409
  `idempotency_key_reused`.
- Settlement and reconciliation semantics are untouched, as the brief
  requires.
- The stored refunded-total design is untouched.

### 5.3 The one new code

`rate_limited`, HTTP 429. Added to `CODES`, so it is published rather
than degrading to `invalid_request`. The standing assertion added in
Phase 7G.17A — that every `RefundRefusal` member has a published code —
continues to hold.

---

---

## 6. Threat model

| # | Threat | Bounded by | Residual |
|---|---|---|---|
| T1 | A leaked API key drains a merchant's refundable balances as fast as HTTP allows | `refund_actor` (10/min), then `refund_org` (20/min) | A key refunding at a legitimate-looking rate still moves 10/min until somebody notices. Rate limiting buys time; it is not detection |
| T2 | The 7G.17A amplification: against an unreachable provider, each new idempotency key reserves more balance and strands another reservation | `refund_payment` (5/min) | Five stranded reservations a minute per payment still accumulate. G31's settlement path is the real fix |
| T3 | Enumeration: probing payment identifiers to learn which exist | `refund_denied` (10 per 5 min) | A patient prober staying under 2/min is not caught by rate limiting |
| T4 | Cost abuse: unbounded authenticated calls burning database and provider capacity | All four buckets | Unchanged for the rest of the merchant API — see §12.1 and G29 |
| T5 | One merchant denying another by filling a shared counter | The limiter's rows are tenant-scoped and keyed on the **authorized** organization | None known. Pinned by `test_one_tenant_cannot_fill_anothers_bucket` |
| T6 | A caller resetting or editing its own counters | `UPDATE`, `DELETE` and `TRUNCATE` all withheld from the runtime | The migrator can, which is why retention is an operator action |
| T7 | A caller backdating requests out of the window | `occurred_at` is a server default absent from `INSERT_COLUMNS` | None known |
| T8 | Stepping around the limiter by replaying one idempotency key | The limiter runs **before** the replay lookup, so a replay consumes capacity | None known |
| T9 | Two workers each admitting a request that should have been refused | `pg_advisory_xact_lock` on the bucket, taken before the count | None known. Pinned by `test_two_concurrent_workers_admit_exactly_one` |
| T10 | Exploiting a limiter outage to get unmetered access | Fail closed: the refund is refused | A limiter outage is a refund outage. Accepted, §4.6 |
| T11 | A cross-tenant burst | **Not bounded.** Per-tenant and per-credential only | §4.9. Needs a shared store and approval |

## 7. Defects found during implementation

Two, both found by tests rather than by review, and both recorded
because in each case the reasoning that would have prevented them
was already written down.

### 7.1 The missing `.inline()` — every refund answered 503

The store's first `INSERT` omitted `.inline()`. SQLAlchemy
appended `RETURNING payflow.refund_throttle_attempts.id` to fetch
the server-generated key; the runtime holds no `SELECT` on `id`;
PostgreSQL refused with SQLSTATE 42501; the limiter failed closed;
**every refund answered 503 `unavailable`** — indistinguishable
from a real outage.

What makes it worth recording is that the migration docstring and
the model docstring both already stated the trap, in detail,
because `login_throttle_store.py` hit it in Phase 7G.10 and
documents `.inline()` as "load-bearing, not decoration". A design
can describe a trap precisely and still fall into it.

Pinned two ways now: `test_the_append_carries_no_returning_clause`
asserts on the compiled SQL, so an edit that drops `.inline()`
fails with a clear reason instead of as a mysterious 503; and
`test_an_orm_insert_is_refused` states the privilege behaviour
directly.

### 7.2 The ceiling was off by one

The policy compared `count >= ceiling` against a count that
already included the request being decided. A ceiling of `N`
therefore permitted `N - 1`, and **a ceiling of 1 permitted
nothing at all.** An operator configuring 20 would have got 19.

Found by `test_two_concurrent_workers_admit_exactly_one`, which
set a ceiling of 1 and expected exactly one worker admitted. Both
were refused. The test was right and the implementation was
wrong.

Corrected to `>`: the ceiling is the last permitted request
rather than the first refused one. Pinned offline
(`test_exactly_at_the_ceiling_is_allowed`,
`test_a_ceiling_of_one_permits_exactly_one`) and at the HTTP
boundary (`test_a_ceiling_of_three_permits_exactly_three`).

**One asymmetry, stated because it is real.** The three request
scopes count the current request. `refund_denied` is read on the
request path and written only by the refusal path, so its count
is of *prior* refusals. Both refuse on `>`, so `refund_denied: 10`
means "refused once more than ten refusals are already in the
window" while `refund_org: 20` means "twenty requests
permitted". The distinction is in the code and in the API
reference rather than smoothed over.

## 8. Files changed

**New**

| File | What |
|---|---|
| `backend/app/payments/refund_rate_policy.py` | Pure policy: scopes, rules, the sliding-window verdict, the `Retry-After` arithmetic |
| `backend/app/models/refund_throttle.py` | `RefundThrottleAttempt` |
| `backend/app/services/refund_throttle_store.py` | Core count and append, no `RETURNING` |
| `backend/app/services/refund_throttle.py` | Locking, measuring, recording, committing, and the two failure modes |
| `backend/alembic/versions/f2c9a47e81d3_refund_throttle_store.py` | The table, two CHECKs, two indexes, the tenant policy, the grants |
| `backend/tests/test_refund_rate_policy.py` | Offline tests |
| `backend/tests/test_refund_throttle_postgres.py` | Tests against real PostgreSQL |
| `docs/security/PHASE_7G_18_RATE_LIMITING_REPORT.md` | This document |

**Modified**

| File | What |
|---|---|
| `backend/app/services/refunds.py` | The limiter call, the re-bind after its commit, the denial counter on the refusal path |
| `backend/app/api/merchant_api.py` | `rate_limited` in `CODES`, `Retry-After` on `_fail`, the 429 handler, the documented 429 response |
| `backend/app/core/config.py` | Nine settings: the switch, four windows, four ceilings |
| `backend/app/core/metrics.py` | `REFUND_THROTTLE`, and `rate_limited` added to `REFUNDS.outcome` |
| `backend/app/models/__init__.py` | Registers the table for Alembic discovery |
| `backend/tests/test_refund_api_http_postgres.py` | Group G, plus limiter cleanup between tests |
| `backend/tests/test_tenant_isolation_postgres.py` | The new table joins the protected set |
| `scripts/ci_privilege_matrix.py` | `assert_refund_throttle` |
| `.github/workflows/backend-ci.yml` | `PAYFLOW_REFUND_THROTTLE_TEST_DB` |
| `docs/MERCHANT_API_REFERENCE.md` | The rate-limit contract and the `rate_limited` code |
| `docs/security/PRODUCTION_READINESS_ASSESSMENT.md` | G29 narrowed, not closed |

### 8.1 The one transaction-shape change worth reviewing

`enforce_refund_rate_limits` **commits**, because a throttled
request's counter row has to survive the refusal it causes. That
ends the transaction `bind_tenant` was scoped to, so
`request_refund` **re-binds the tenant immediately afterwards.**

This is not a new pattern: phase 3 of the same function already
re-binds after its own commit. It is called out because Phase
7G.17 shipped a defect of exactly this shape — a receipt read
after a commit returned nothing, because row-level security
correctly answered nothing with no tenant bound.

`request_refund` now commits three times: the limiter, the
reservation, the record. Its docstring says it commits; the count
has changed.

## 9. What was deliberately not done

- **No Redis and no new dependency.** §4.1.
- **No global cross-tenant limit.** §4.9 and §12.2.
- **No IP-based limit.** §4.4. The hosted checkout is the surface
  where an address signal would be the right identity, and that
  surface is not in this phase.
- **No change to settlement or reconciliation.** The brief
  forbade it; nothing here touches it.
- **No change to the stored refunded-total design.** Untouched.
- **No CAPTCHA and no device fingerprinting.** Those are OWASP
  API6:2023's prevention list and they belong to a payer-facing
  surface, not to an authenticated server-to-server API.
- **No retention job.** `RETENTION_STATEMENT` in the migration is
  the statement an operator runs, and the runtime deliberately
  cannot delete. The bucket index keeps the limiter's reads
  bounded regardless of how large the table grows.

## 10. Verification

Lab re-attested at the start of the phase and again before the
migration: `127.0.0.1:55434/payflow_lab_20261123`, PostgreSQL
18.4, postmaster epoch `1795879246.267852`, 0 other client
backends, port 5432 confirmed a separate postmaster and never
addressed.

Migration applied and verified in the lab: head `f2c9a47e81d3`,
row-level security enabled, exactly one policy named
`tenant_scope` bound to PUBLIC with identical `USING` and
`WITH CHECK` predicates, both CHECK names exact and
undoubled, runtime `SELECT` exactly four columns and `INSERT`
exactly three, no `UPDATE` / `DELETE` / `TRUNCATE` /
`REFERENCES`, and both webhook identities holding nothing.

| Suite | Result |
|---|---|
| `test_refund_rate_policy.py` (offline) | **76 passed** |
| `test_refund_throttle_postgres.py` | **23 passed** |
| `test_refund_api_http_postgres.py` | **105 passed** (82 from 7G.17A + 23 group G) |

Totals for the refund surface after this phase: **204 permanent
tests** — 76 offline policy, 23 limiter against PostgreSQL, 105
over real HTTP against PostgreSQL. The 7G.17 ledger suites (76
offline + 39 PostgreSQL) are unchanged and still pass.

## 11. Gate results

Run against a freshly bootstrapped disposable PostgreSQL 18
cluster on port 55436, created by the pipeline and destroyed
after it. The same scripts the GitHub Actions workflow runs, in
the same order.

| Gate | Result |
|---|---|
| Pipeline steps | **14/14 PASS, 0 FAIL** |
| Suite gate | **99 == 99** — the failing set is exactly the recorded baseline |
| `ci/known_failures.txt` | **not staged, zero diff, 99 entries** |
| Negative controls | **39/39 PASS** — unchanged, none added, none removed |
| Secret scan | **PASS**, 373 files |
| Privilege matrix | PASS after upgrade, PASS after a full downgrade/upgrade cycle, and **identical across the cycle** |
| Suite size | 4,797 tests, 4,673 passed (7G.17A was 4,675 — **+122**) |

The privilege matrix ran 17 limiter assertions on each of its two
passes.

### 11.1 Three regressions the gates caught

Recorded because the gates finding them is the point of having
them, and because two were in this phase's own new code.

**The suite gate caught two.** Adding a table broke
`test_identity_tables_are_registered` and
`test_every_tenant_table_is_classified`, both of which exist to
make a new table an explicit decision rather than an omission.
`refund_throttle_attempts` is now classified as non-identity
(opaque counters, no foreign key — the same reasoning as the
login throttle, except that it does carry `organization_id`
because the limiter's state is tenant state) and registered as
RLS rollout **stage five**.

Registering it then broke a third,
`test_the_protected_set_is_the_whole_payment_domain`, which
enumerates the protected set exactly. The table was added there
too rather than left out: `protected_tables()` is "the union of
all rollout stages", so omitting a genuinely protected table
would make it misreport coverage. That test's docstring now
states plainly that the set is the payment domain *plus* one
operational table.

`ci/known_failures.txt` was not touched. Nothing was added to the
baseline and nothing was reclassified.

**The privilege matrix caught one, in my own gate code.** The
first version of `assert_refund_throttle` asked
`has_column_privilege` about `DELETE`. PostgreSQL has no
column-level `DELETE` — only `SELECT`, `INSERT`, `UPDATE` and
`REFERENCES` are column-level — so it raised "unrecognized
privilege type" and crashed the gate instead of failing it. All
ten of the limiter's real privilege assertions had already passed
before the crash. `DELETE` and `TRUNCATE` are covered by the
table-level loop, which is where they belong.

## 12. Decisions requiring your approval

### 12.1 Is G29 closed? **No, and this report does not claim it is**

The refund surface is covered. `POST /payment-orders`,
`POST /checkout-sessions`, the hosted checkout and the dashboard
are not. G29's title still reads "any merchant surface" because
that remains accurate, and the readiness assessment records it as
**narrowed, not closed**, naming the four remaining surfaces.

The limiter is built to be reused for the first three: the policy
module is pure and scope-agnostic, and only the subjects change.

### 12.2 Global burst protection needs a decision

A cross-tenant limit needs state outside the tenant policy, which
means a shared store — Redis or equivalent — which is a new
runtime dependency and, in a real deployment, a paid managed
service. Not added, not prototyped, and deliberately not
half-built as a per-process counter wearing a global label.

**What I need:** whether to add that dependency, or to accept
per-tenant and per-credential bounds as the limit of what this
control does.

### 12.3 The default limits are judgement, with one evidence anchor

20/min per account, 10/min per credential, 5/min per payment, 10
refusals per 5 minutes. They suit interactive and small-batch
use, and a merchant running a nightly refund batch will hit the
account limit.

**What I need:** whether these are right for the merchants you
have in mind, or whether the defaults should start higher and be
tightened operationally.

> **CORRECTION, 2026-11-30 (Phase 7G.19 Step A).** This section
> originally read "**No provider documents a refund rate limit**,
> so these are not derived from anyone's practice." **The first
> half was false.** Cashfree publishes, for its **"Initiate
> Refund"** endpoint, **100 requests per minute** in production
> with a "Rate limit type" of **"Account"** (sandbox: **30 per
> minute, Account**). Source:
> `https://www.cashfree.com/docs/api-reference/payments/rate-limits.md`,
> accessed 2026-11-30, HTTP 200; the page carries no publication
> date.
>
> The second half of the sentence stands: PayFlow's numbers were
> **not** derived from that figure, because it was not known when
> they were chosen. They remain judgement. What changes is that
> the judgement can now be compared against one published figure
> — and PayFlow is **five times tighter** than it.
>
> Claimed no more widely than the source supports: one provider,
> one named endpoint, account-keyed, with distinct production and
> sandbox values. Stripe publishes general limits (100 req/s live,
> 25 req/s sandbox, 25 req/s per endpoint by default) but nothing
> refund-specific; PayPal states "While we do not publish a rate
> limiting policy"; no published Razorpay figure was found.

### 12.4 Fail closed is an availability trade-off

A limiter outage becomes a refund outage. OWASP takes no position
(§2.2). The reasoning is in §4.6 and I think it is right for an
endpoint that moves money, but it is the kind of decision that
should be made deliberately rather than discovered during an
incident.

### 12.5 A replay consumes capacity

Documented in the API reference. The alternative — exempting
replays — makes the limiter bypassable with one valid key and one
completed refund. Flagged because an integrator could be
surprised by it.

## 13. Readiness

| Gate | Status |
|---|---|
| **G29** — rate limiting on any merchant surface | **OPEN — narrowed, refund endpoint now covered** |
| **G31** — pending refund settlement wiring | **OPEN** |
| **G32** — merchant dashboard refund workflow | **OPEN** |
| **Phase 7G.7** — production readiness | **NO-GO** |

Phase 7G.18 adds a control and fixes two defects it found in
itself. It is not production approval, and PayFlow is not
production-ready.
