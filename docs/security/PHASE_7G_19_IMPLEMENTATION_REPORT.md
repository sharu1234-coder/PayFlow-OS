# Phase 7G.19 — Implementation Report

## Rate-limit coverage extended beyond the refund endpoint

**Status: a phase commit, not production approval.** G31, G32
and Phase 7G.7's production NO-GO all remain exactly as recorded.
**PayFlow is not production-ready.**

This report follows the research and the four product-owner
decisions recorded in
`docs/security/PHASE_7G_19_RESEARCH_AND_PLAN.md`, and the
documentation correction recorded as Phase 7G.19 Step A
(commit `233c8de`). It documents Step B: the implementation.

---

## 1. What was approved, and what this delivers against it

| Product-owner decision | Delivered |
|---|---|
| D1 — Rename `refund_throttle_attempts` → `request_throttle_attempts`, `login_throttle_attempts` → `source_throttle_attempts` | **Done.** Two migrations, additive in the sense that matters: `ALTER TABLE ... RENAME TO`, which preserves OID, owner, RLS, grants and data — measured in the lab before being relied on, not assumed. §3 |
| D2 — Cover only existing surfaces: `POST /payment-orders`, `POST /checkout-sessions`, the hosted checkout. No dashboard refund routes | **Done.** No dashboard refund route was added; none existed and none was created |
| D3 — Correct the Cashfree claim in its own commit first | **Done**, as Step A, commit `233c8de`, before any of this code |
| D4 — Explicit, auditable intent required to replace an active checkout session | **Done.** §5 |
| D5 — Ceilings as proposed, checkout polling protected at ≥30/min | **Done**, at 60/min — double the floor. §4 |
| D6 — Optional readiness signal, only if it fits cleanly | **Not added.** See §9 |

---

## 2. The rename (D1)

### 2.1 What was measured before it was relied on

The brief required additive migrations that preserve data, RLS,
grants, indexes and constraints. Before writing either migration,
`ALTER TABLE ... RENAME TO` was run inside a transaction in the
attested lab, rolled back, with a seeded row:

```
rows before=1 after=1   seeded row found after rename
oid unchanged: True
owner preserved, rls True -> True
policies ['tenant_scope'] -> ['tenant_scope']
runtime column privileges preserved: True (7 entries)

constraint names AFTER rename:
   [STALE] ck_refund_throttle_attempts_scope_valid
   ... (all eight constraint names, unrenamed)
index names AFTER rename:
   [STALE] ix_refund_throttle_attempts_bucket
   ... (both index names, unrenamed)
```

**What this proved:** the relation keeps its OID across a rename,
which is why ownership, RLS and grants — all stored against the
OID, not the name — survive automatically. **What it also
proved:** nothing else is renamed. Every constraint and index
name stays exactly as it was, so a migration that renamed the
table alone would have left `ck_refund_throttle_attempts_scope_
valid` sitting on a table called `request_throttle_attempts`.

Both migrations (`b7e4c9a21f58`, `c9f1d38e7b42`) therefore rename
the table, all eight (tenant table) or seven (source table)
constraints, and both indexes, explicitly, each inside its own
`_rename()` helper that measures the before/after state and
**refuses the migration** if anything the rename should have
preserved — OID, RLS flag, owner, row count, column privileges —
differs.

### 2.2 One divergence closed in passing

The original table's CHECK constraints were created as
`..._scope_valid` and `..._subject_format`, while the model
declared them (for SQLAlchemy's own metadata comparison purposes)
as `ck_<table>_scope` and `ck_<table>_subject`. Nothing had ever
asserted the two agreed, so they silently didn't. The rename
migration renames them to match the model's names. No test
previously caught this; one now does
(`test_the_tenant_vocabulary_agrees_three_ways`, and its mirror
for the source table).

### 2.3 Widening what each table admits

`request_throttle_attempts`'s `scope` CHECK widened from the four
refund scopes to eleven: the four refund scopes plus three order
scopes, three checkout-creation scopes, and one checkout-request
scope (§4).

`source_throttle_attempts`'s `scope` CHECK widened from the two
login scopes to four: the two login scopes plus `checkout_source`
and `checkout_unresolved` (§4).

### 2.4 Why two tables, and the rule for which counter goes where

Not "which surface", but **whether the subject has an authorized
tenant at the point the counter is written.**

`request_throttle_attempts` carries `organization_id NOT NULL`
and sits under the `tenant_scope` row-level security policy. A
row here can only be written once a principal has been
authorized for that organization, which is what lets row-level
security confine one tenant's limiter state from another's.

`source_throttle_attempts` carries no tenant column and no
policy, because a request against the hosted checkout that has
not yet resolved its token names nobody. Making the tenant column
nullable to accommodate this would have been the wrong fix: a
NULL-tenant row cannot be confined by a tenant predicate, so it
would sit, unconfined, in a table whose whole security argument
is that every row is confined.

The consequence is an **asymmetry that is the actual design**: a
hosted-checkout request that resolves to a real session is
counted in the tenant-scoped table, against that session. A
request that does not resolve is counted in the tenant-less
table, against the caller's address. A real payer holding a valid
link therefore never writes a row to the table an unauthenticated
caller can grow — which is what keeps the pre-authentication
write from being the amplification lever
`provider_webhooks.py`'s own docstring warns a shared,
pre-authentication limiter store would otherwise be. Pinned by
`test_a_valid_checkout_token_writes_no_tenant_less_row` (HTTP)
and `test_a_resolved_request_writes_only_the_tenant_table` /
`test_an_unresolved_token_writes_only_the_source_table`
(PostgreSQL).

### 2.5 Verified in the lab, both directions, twice

```
=== ALTER TABLE RENAME TO: measured (dry run, rolled back) ===
[see §2.1]

=== real migration run ===
upgrade to head (4 new migrations) ........ succeeded
throttle_before.json == throttle_downgraded.json (byte-identical)
throttle_after.json  == throttle_reupgraded.json (byte-identical)

=== scripts/ci_privilege_matrix.py against the lab ===
upgraded:     PRIVILEGE MATRIX PASSED
downgraded:   (expected failure -- matrix describes head, and the
               table briefly did not exist under its head name;
               not evidence of a problem, evidence the script is
               checking the schema that is actually there)
re-upgraded:  PRIVILEGE MATRIX PASSED
matrix_7g19.json == matrix_7g19_reupgraded.json (byte-identical)
```

A full downgrade-then-upgrade cycle across all four new
migrations reproduced the identical schema, identical grants,
identical RLS state, and identical row data, byte for byte in
both directions.

---

## 3. Endpoint inventory and threat model

Carried over from the research plan (§4, §7 there) without
material change; repeated here only where the implementation
sharpened something.

| Route | Auth | Idempotent before 7G.19 | Limited now |
|---|---|---|---|
| `POST /api/v1/merchant/payment-orders` | API key | Yes (required header) | **Yes** |
| `POST /api/v1/merchant/checkout-sessions` | API key | **No** | **Yes**, and now idempotent |
| `GET /checkout/{token}` | None | n/a (read) | **Yes**, two tiers |
| `GET /checkout/{token}/status` | None | n/a (read) | **Yes**, two tiers |
| `POST /checkout/{token}/pay` | None + form token | Yes (one key per session) | **Yes**, two tiers |

**The dashboard's own order- and checkout-creation forms are
deliberately out of the rate-limiter's scope**, per the
product-owner's D2: it names `POST /payment-orders`,
`POST /checkout-sessions` and the hosted checkout, not the
dashboard. `enforce_order_create_limits` and
`enforce_checkout_create_limits` are called only from
`app/api/merchant_api.py`'s two handlers; `app/api/dashboard.py`
calls `create_checkout_session` directly and does not call either
limiter, so a dashboard user is **not** rate-limited when creating
orders or checkout links. This is recorded, not accidental — see
`docs/security/PRODUCTION_READINESS_ASSESSMENT.md`'s updated G29
entry, which names it as a product-surface question rather than a
security one.

**The intent requirement (D4) is different: it is not an
endpoint-level check and both callers inherit it automatically.**
`create_checkout_session` itself — the one function both
`merchant_api.py` and `dashboard.py` call — refuses to replace an
active session without `replace_active_session=True`. That rule
lives in the service precisely so it cannot be bypassed by calling
through a different front end, and the dashboard's own form gained
an explicit "Replace the existing link" checkbox (§5, 
`app/web/dashboard_pages.py`) so a human user can give the same
intent a program gives via the JSON field.

---

## 4. Chosen algorithm, limits, and configuration

**Algorithm: unchanged from Phase 7G.18 — a sliding window over
an append-only table**, for the identical privilege reason: a
durable token bucket needs `UPDATE` on a `tokens` column, and no
application role holds `UPDATE` on either throttle table. The
arithmetic (`plan_rate_limit`, the ceiling comparison, the
`Retry-After` calculation) is `refund_rate_policy`'s own
functions, re-exported rather than duplicated — see
`app/payments/surface_rate_policy.py`'s module docstring for why
duplicating working arithmetic would have been the wrong kind of
caution.

**A new registry module, `app/payments/rate_scopes.py`**, was
added when the obvious approach broke: widening
`refund_rate_policy.SCOPES` in place would have made
`DEFAULT_RULES` — which is *derived* from that tuple — assign a
refund default to every new scope by accident. `rate_scopes.py`
is the one module that knows every bucket in the system; the
refund policy keeps its own four-scope default set, and the new
surfaces get theirs from `surface_rate_policy.py`, both drawing
their *vocabulary* from the shared registry so a scope's name
cannot drift between the two.

### 4.1 Tenant-scoped buckets (`request_throttle_attempts`)

| Scope | Subject | Window | Ceiling | Anchor |
|---|---|---|---|---|
| `order_org` | organization | 60s | 120 | Below Cashfree's published 200/min "Create Order" |
| `order_actor` | key/user | 60s | 60 | Half the org ceiling — the unit of compromise is a credential |
| `order_denied` | organization | 300s | 20 | Refusal bucket; bounds reference-collision probing |
| `checkout_create_org` | organization | 60s | 120 | Tracks order creation |
| `checkout_create_actor` | key/user | 60s | 60 | As above |
| `checkout_create_order` | **order** | 60s | **5** | The tightest ceiling in the system. The only bound on re-minting one order's link (see §5) |
| `checkout_request_session` | session | 60s | **60** | 2.5× the measured 24/min client poll (§4.2) |

### 4.2 The one number measured rather than chosen

`app/web/script.py` polls `/checkout/{token}/status` every
`INTERVAL_MS = 2500` for up to `MAX_POLLS = 48`. One open checkout
page therefore issues **exactly 24 requests per minute**, and a
reload mid-poll starts a second count against the same session,
so the real floor is 48 in a two-minute window. The product
owner's instruction set a mandatory floor of 30/minute; the
shipped ceiling is **60**, pinned by
`test_the_checkout_poll_ceiling_clears_the_product_floor`, which
asserts against the script's own constants rather than against a
remembered number, and exercised end-to-end by
`test_the_checkout_poll_survives_its_own_designed_rate`, which
polls the real endpoint 24 times over real HTTP and asserts none
of them is refused.

The client script was also changed: on a `429` it now stops
polling rather than retrying at the same rate, which would
otherwise hold its own bucket full indefinitely. The page itself,
and the "Check again" action, are unaffected.

### 4.3 Tenant-less buckets (`source_throttle_attempts`)

| Scope | Subject | Window | Ceiling | Anchor |
|---|---|---|---|---|
| `checkout_source` | client address (keyed digest) | 60s | 120 | Above Cashfree's 100/min IP-keyed "Pay Order" — this one figure covers the page, the poll and the pay press together, not one action |
| `checkout_unresolved` | client address | 300s | 30 | Bounds database read cost from tokens that do not resolve. **Not** a token-secrecy control — the token is 32 CSPRNG bytes and only its SHA-256 is stored, so enumeration is not a credible path to a valid one |

The address fingerprint reuses `login_throttle_secret` under a
**new domain-separation string**
(`payflow.checkout.source.v1:`), distinct from the login
limiter's `payflow.login.source.v1:`, so a fingerprint for the
same address cannot be correlated or cross-counted between the
two limiters. No new secret was introduced.

**A documented deployment constraint.** `request.client.host` is
used and nothing else — `X-Forwarded-For` is not consulted
anywhere in this application, on the existing principle (stated
in `provider_webhooks.py`) that a caller-supplied header is not a
safe limiter key. Behind a reverse proxy, `request.client.host`
is the **proxy's** address, so every payer would collapse into
one bucket and this ceiling would become an outage. A deployment
behind a proxy must configure trusted-proxy handling before the
per-source limits mean anything; this is an operational
precondition, not a code change, and it is recorded here rather
than discovered during an incident.

### 4.4 Switches

One switch per surface (`order_rate_limit_enabled`,
`checkout_rate_limit_enabled`), both defaulting **on**, for the
same reason Phase 7G.18's refund switch does: a limiter off by
default is a surface running unmetered. One switch per surface
rather than one global switch, so an incident on the checkout
does not require lifting protection from the refund path or vice
versa. Pinned by `test_each_surface_has_its_own_switch`.

---

## 5. The checkout-session replacement contract (D4)

### 5.1 What changed, precisely

**Before this phase:** `create_checkout_session` on an order with
an open session unconditionally cancelled it and minted a new
one. One request, from anyone holding a valid API key, silently
invalidated whatever checkout URL a payer might have open.

**Now:** an **active** session (open **and unexpired**) causes
`409 checkout_session_active` unless the caller sends
`"replace_active_session": true`. An **expired**-but-open session
is still cleared without asking — that link had already stopped
working, so clearing it is not a destructive act on anything live.

The distinction between "open" and "open and unexpired" is drawn
once, in `_active_session()`, and is the entire rule.

### 5.2 Idempotency, added to the same endpoint

This endpoint previously took no idempotency key at all. It now
accepts an **optional** `Idempotency-Key` header. Same key, same
request body (order id, lifetime, return URL, and the replace
flag — all part of the digest) replays the original session:
`200`, `replayed: true`, `checkout_url: null`. Same key, different
body: `409 idempotency_key_reused`. The guarantee is enforced by a
**partial unique index** on `(organization_id, idempotency_key)
WHERE idempotency_key IS NOT NULL` — not by an application-level
read-then-write, which two concurrent requests could both pass —
so a race between two identical requests is resolved by
PostgreSQL refusing the second `INSERT`, which the caller observes
as `CheckoutIdempotencyConflict` → `409`.

`checkout_url` is `null` on a replay because only the token's
SHA-256 is stored; there is no copy of the original token left to
return. This is a documented, deliberate asymmetry, not a
degraded response — the alternative is storing a working bearer
token at rest, which this schema was built from Phase 7G.16 to
refuse to do.

### 5.3 Why intent is auditable

A refusal writes an audit row (`checkout_session.denied`) naming
the active session, **before** raising — committed on its own,
specifically so a caller's rollback cannot discard it. A
successful replacement's existing `checkout_session.created` audit
row gained two fields, `replace_active_session` and
`replaced_active_session`, so "asked and there was nothing to
replace" and "asked and cancelled a payer's link" are
distinguishable by an operator without re-deriving it from
session history. Pinned by `test_a_refused_replacement_is_audited`
and `test_a_successful_replacement_records_the_intent`, both
against real audit rows read back from PostgreSQL.

### 5.4 API compatibility impact — documented where an integrator reads it

`docs/MERCHANT_API_REFERENCE.md` §2 and §4 were rewritten, not
appended to: the old text stated the cancel-and-replace behaviour
as the normal case ("retrying is safe by construction... only the
newest link works"), which is no longer true and would have
misled a reader who trusted it. The new text states the breaking
change explicitly, gives the one-field migration
(`"replace_active_session": true`) to restore the old behaviour
deliberately, and explains why the change was made. §10 (Rate
limits) and the error-codes table were extended with the same
discipline: nothing claims coverage this phase did not build.

### 5.5 Tested as a state transition, not just as an endpoint

`tests/test_checkout_flow_postgres.py` carries the state-machine
tests directly: a refusal leaves the prior session's row
untouched and its URL resolvable (`test_a_second_link_is_refused_
while_the_first_still_works`); an explicit replacement cancels
the prior row and the new one resolves while the old one 404s
(`test_a_second_link_with_explicit_intent_cancels_the_first`);
asking to replace when there is nothing active is honoured as a
plain creation (`test_replacing_nothing_is_honoured_as_a_plain_
creation`); and a throttled request — which runs before any of
this logic — cannot invalidate a link even when it carries
`replace_active_session: true`
(`test_a_throttled_checkout_creation_invalidates_no_link`).

---

## 6. Failure behaviour

**Fail closed, on every new surface**, for a sharper reason than
Phase 7G.18 gave for the refund limiter. Every limited operation
here writes to the same PostgreSQL instance as its limiter — an
order, a checkout session, their audit rows, and the limiter's
own counters are neighbours. If the limiter cannot reach the
database, neither can the operation it guards, so failing open
would buy nothing against the dominant failure (the database
itself being unreachable); the request fails a few milliseconds
later regardless. The residual risk fail-closed actually costs is
narrower: a limiter specifically misconfigured — wrong privilege,
dropped `.inline()` — while the database is otherwise healthy.
That is a privilege-and-testing problem, and it is mitigated the
same way Phase 7G.18 mitigated it: a compiled-SQL assertion per
store call
(`test_the_tenant_append_carries_no_returning_clause`,
`test_the_source_append_carries_no_returning_clause`), a privilege-
matrix assertion per grant, and the per-surface kill switch.

**The hosted checkout's two public failure modes are rendered,
not bare.** A throttled page request renders `busy_page()` — HTML,
`429`, `Retry-After`, reassuring and specific to nothing: no
bucket name, no ceiling, no window. A throttled status poll
answers JSON with `"settled": false`, so a polling client does not
mistake a refusal for a resolved payment. A limiter-unavailable
page renders the existing `unavailable_page()`, because that is
what is actually true: the payer cannot tell a limiter outage
from a database outage, and should not be told anything that
implies they can.

---

## 7. Files changed

**New (migrations)**

| File | What |
|---|---|
| `backend/alembic/versions/b7e4c9a21f58_rename_request_throttle.py` | Renames the tenant-scoped table and widens its scope CHECK to eleven values |
| `backend/alembic/versions/c9f1d38e7b42_rename_source_throttle.py` | Renames the tenant-less table and widens its scope CHECK to four values |
| `backend/alembic/versions/d4a7b19c0e36_checkout_session_idempotency.py` | Two nullable columns, a partial unique index, on `checkout_sessions` |
| `backend/alembic/versions/e6b2f04d8a17_checkout_session_denied_audit.py` | Admits `checkout_session.denied` to the audit `event_type` CHECK |

**New (application)**

| File | What |
|---|---|
| `backend/app/payments/rate_scopes.py` | The one registry of every rate-limit scope in the system, and which table each belongs to |
| `backend/app/payments/surface_rate_policy.py` | Scopes, defaults and rule-building for order creation, checkout creation and the hosted checkout; reuses `refund_rate_policy`'s arithmetic |
| `backend/app/services/surface_throttle.py` | Enforcement: measuring, locking, recording, committing, the two tiers on the checkout, and the re-bind after each commit |
| `backend/tests/test_surface_rate_policy.py` | 50 offline tests |
| `backend/tests/test_surface_throttle_postgres.py` | 33 tests against real PostgreSQL |
| `docs/security/PHASE_7G_19_RESEARCH_AND_PLAN.md` | The plan this report follows (committed in Step A) |
| `docs/security/PHASE_7G_19_IMPLEMENTATION_REPORT.md` | This document |

**Modified**

| File | What |
|---|---|
| `backend/app/models/request_throttle.py` *(renamed from `refund_throttle.py`)* | Scope vocabulary widened via `rate_scopes` |
| `backend/app/models/source_throttle.py` *(renamed from `login_throttle.py`)* | Scope vocabulary widened via `rate_scopes` |
| `backend/app/services/request_throttle_store.py` *(renamed)* | Validates against the tenant-scoped vocabulary |
| `backend/app/services/source_throttle_store.py` *(renamed)* | New `_validate()`: refuses a tenant-scoped scope or a malformed fingerprint |
| `backend/app/services/refund_throttle.py`, `login_throttle.py`, `login_source_throttle.py` | Import paths updated for the renames; no behavioural change |
| `backend/app/payments/refund_rate_policy.py` | Scope constants and validation now draw from `rate_scopes`; Cashfree correction (Step A) |
| `backend/app/services/checkout_sessions.py` | Intent-gated replacement, idempotency, the request fingerprint, two new exceptions, three new `IssuedCheckoutSession` fields |
| `backend/app/models/payments.py` | Two new `checkout_sessions` columns, three new CHECKs |
| `backend/app/models/payment_audit.py` | `CHECKOUT_SESSION_DENIED` event type |
| `backend/app/api/merchant_api.py` | Order-creation and checkout-creation limiter calls; `replace_active_session`/idempotency on checkout-sessions; two new response fields; two new error codes |
| `backend/app/api/dashboard.py` | Explicit-replacement checkbox wiring; `CheckoutSessionActive` handling |
| `backend/app/api/checkout.py` | Two-tier limiter on all three public routes; the source fingerprint helpers; the busy-page and busy-JSON responses |
| `backend/app/web/checkout_pages.py` | `busy_page()` |
| `backend/app/web/dashboard_pages.py` | The "Replace the existing link" checkbox |
| `backend/app/web/script.py` | Stops polling on `429` instead of retrying at the same rate |
| `backend/app/core/config.py` | 20 new settings: two kill switches (`order_rate_limit_enabled`, `checkout_rate_limit_enabled`) and nine window/ceiling pairs — `order_org`, `order_actor`, `order_denied`, `checkout_create_org`, `checkout_create_actor`, `checkout_create_order`, `checkout_request_session`, `checkout_source`, `checkout_unresolved` |
| `backend/app/core/metrics.py` | `SURFACE_THROTTLE`, `CHECKOUT_SESSION_REPLACEMENTS` |
| `backend/app/models/__init__.py` | Import paths for the renamed modules |
| `scripts/ci_privilege_matrix.py` | Renamed table references; new checkout-idempotency column and index assertions |
| `.github/workflows/backend-ci.yml` | `PAYFLOW_SURFACE_THROTTLE_TEST_DB` |
| `backend/tests/test_checkout_flow_postgres.py` | One test rewritten into two (refusal, then explicit replacement) to match the new contract; 18 new HTTP-level tests |
| `backend/tests/test_refund_throttle_postgres.py`, `test_login_throttle_store_migration.py`, `test_login_throttle.py`, `test_login_source_throttle.py`, `test_login_throttle_privileges_postgres.py`, `test_model_metadata.py`, `test_refund_api_http_postgres.py`, `test_tenant_isolation_postgres.py` | Updated for the renamed tables/modules; no assertions weakened |
| `backend/tests/test_tenant_context.py` | `surface_throttle.py` added to the pinned tenant-binder set, with the reason; stage-six/source-rename classification for the renamed tables |
| `backend/tests/test_payment_audit_migration.py`, `test_refund_policy.py` | Repointed the audit-vocabulary pin at the migration that now owns the CHECK; the delta against the prior author pinned to exactly one value |
| `backend/tests/test_refund_rate_policy.py` | The four-scope pin reshaped to a subset check against the widened table |
| `docs/MERCHANT_API_REFERENCE.md` | §2, §4, §6, §10 rewritten for the new contract; the stale refund-rate-limit message text corrected |
| `docs/security/PRODUCTION_READINESS_ASSESSMENT.md` | G29 narrowed further, with what remains named explicitly |

---

## 8. Tests and results

| Suite | Tests | Result |
|---|---|---|
| `test_surface_rate_policy.py` (offline) | 50 | **50 passed** |
| `test_surface_throttle_postgres.py` (PostgreSQL) | 33 | **33 passed** |
| `test_checkout_flow_postgres.py` (full HTTP, including 18 new) | 56 | **56 passed** |
| Full offline suite (`-k "not postgres"`) | 3,635 collected, 1,069 deselected | **3,635 passed, 5 failed** (target-guard refusals, expected and unchanged) |
| Full suite against a fresh disposable cluster (every `PAYFLOW_*_TEST_DB` selector set) | 4,899 total | **4,742 passed**, 75 failed + 24 errors = **99**, exactly the recorded baseline; 58 skipped, 1 deliberately deselected |

4,899 is **+102** over Phase 7G.18's 4,797 — exactly the three new
files' test counts (50 + 33 + 19, the 19 counting the one
rewritten test as a net +1 against the 18 newly added).
`ci/known_failures.txt` was not edited: `git diff` against it is
empty, and the suite gate's own comparison confirms the failing
set is still exactly those 99 recorded entries.

Two defects were found and fixed by this phase's own tests before
this report was written, not after:

1. **`RateLimitRule.__post_init__` refused every new scope.**
   `rate_scopes.py` was extracted specifically because the first
   attempt to validate a `RateLimitRule(scope="order_org", ...)`
   raised `ValueError: Unknown refund rate scope` — the dataclass
   validated against the refund-only tuple. Caught immediately on
   first import, before any test ran, which is the fastest a
   wrong assumption can be caught and is recorded for that reason:
   it is evidence the shared-arithmetic design was checked, not
   merely asserted.

2. **A mechanical slip in applying an edit dropped the new audit
   fields.** A multi-statement in-memory edit raised an
   `AssertionError` on its second `assert` before writing the file,
   so only the first of two intended changes landed; the second —
   three new keys in the checkout-session audit metadata — was
   silently absent from the file on disk. Found by
   `test_a_successful_replacement_records_the_intent` and
   `test_no_audit_row_carries_an_idempotency_key`, both of which
   failed with a precise `KeyError` / missing-string assertion
   rather than passing vacuously. Fixed by re-reading the actual
   function body and applying the missing three lines directly;
   both tests then passed, and the full 56-test file was rerun to
   confirm nothing else regressed.

---

## 9. What was deliberately not done

- **No dashboard refund routes.** D2. None existed; none was
  built.
- **No shared store, no Redis, no global cross-tenant limit.**
  Unapproved and unneeded for this phase's scope; the per-source
  bucket on the checkout is the nearest thing to it and is not a
  substitute — it bounds one address, not all addresses together.
- **No readiness probe (D6).** Conditional on fitting the existing
  operational architecture "without exposing internal details".
  `GET /api/v1/health/ready` currently reports exactly
  `{"status": "ok", "database": "connected"}` or the 503
  equivalent, with no per-subsystem detail — adding a limiter check
  would mean either growing that response's shape (a design
  decision touching a public, unauthenticated endpoint) or adding
  detail to `/diagnostics`, which is already gated to development
  only. Neither is a small addition that "fits cleanly" without a
  decision of its own, so it was left out rather than built
  speculatively. Flagged in §11 as a decision for the product
  owner rather than assumed.
- **No change to settlement, reconciliation, or the stored
  refunded-total design.** Untouched, as required.
- **No change to `ci/known_failures.txt`.** Zero diff.
- **No X-Forwarded-For parsing.** A spoofable limiter key is worse
  than none because it reads as coverage; recorded as a deployment
  precondition instead (§4.3).

---

## 10. Gate results

Run against a brand-new disposable PostgreSQL 18 cluster,
created on port 55436, bootstrapped, attested, migrated and torn
down by `run_pipeline.py` — the same sequence the GitHub Actions
workflow runs, executed locally so it can be evidenced without
pushing. Never touched port 5432; never touched the long-lived
attested lab on 55434, which was used separately and earlier for
the manual rename verification in §2.5.

```
================ PIPELINE SUMMARY ================
[PASS] 0. disposable cluster started port 55436
[PASS] 1. bootstrap roles and database
[PASS] 2. attest the CI target
[PASS] 3. alembic upgrade head
[PASS] 4. exactly one head, applied
[PASS] 5. privilege matrix after upgrade
[PASS] 6a. alembic downgrade -1
[PASS] 6b. alembic upgrade head again
[PASS] 6c. privilege matrix after the cycle
[PASS] 6d. the matrix is identical across the cycle
[PASS] 7. suite gate: failing set equals the baseline
[PASS] 7b. offline guard job (no target declared)
[PASS] 8. negative controls
[PASS] 9. secret scan

PIPELINE PASSED
```

| Gate | Result |
|---|---|
| Alembic — single head, applied | **PASS.** `b7e4c9a21f58` → `c9f1d38e7b42` → `d4a7b19c0e36` → `e6b2f04d8a17`, one linear chain |
| Privilege matrix, after upgrade | **PASS** |
| Privilege matrix, after a downgrade/upgrade cycle | **PASS**, and **byte-identical** to the pre-cycle measurement |
| Suite gate (failing set == baseline) | **PASS. 99 == 99** — 75 failed + 24 errors, exactly `ci/known_failures.txt`'s 99 recorded entries, unedited |
| Negative controls | **PASS. 39/39** |
| Secret scan | **PASS.** 384 files |
| Full suite total | 4,899 tests, **4,742 passed**, 99 known failures, 58 skipped, 1 deliberately deselected |

The pipeline's own downgrade/upgrade cycle (step 6) exercises one
step back and forward (`e6b2f04d8a17` → `d4a7b19c0e36` → back),
which is the standard smoke test every phase's pipeline run
performs. The **full** four-migration downgrade, back through
both renames, was additionally exercised by hand against the
attested lab before this pipeline run (§2.5), with the resulting
schema compared byte-for-byte against the pre-migration capture —
a stricter check than the pipeline's own default cycle, run
because this phase's migrations do more than add a table.

---

## 11. Remaining risks and decisions for the product owner

1. **The trusted-proxy precondition (§4.3) is currently
   undocumented anywhere an operator would see it before a
   deployment, other than this report and the module docstrings.**
   Needs a line in the deployment runbook once one exists.
2. **The readiness probe (D6) was not built.** If operational
   visibility into "is the limiter itself healthy" matters before
   production, it needs its own small design decision about what
   `/health/ready` or `/diagnostics` may say.
3. **The dashboard remains unlimited.** Named in the readiness
   assessment as deliberate — it is a product surface question,
   not a security one — but it is still a gap if dashboard-driven
   abuse ever becomes a concern.
4. **The default ceilings (§4.1, §4.3) are still judgement**,
   anchored to the one provider (Cashfree) that publishes
   anything comparable, and to one measured fact about this
   product's own client. They have not been exercised against
   real merchant traffic.

---

## 12. Readiness

| Gate | Status |
|---|---|
| **G29** — rate limiting on any merchant surface | **OPEN — narrowed further.** Refund endpoint (7G.18); order creation, checkout-session creation, and the hosted checkout (7G.19) are now covered. The dashboard, every read endpoint, `/health/*`, registration/verification, and global cross-tenant burst protection are not |
| **G31** — pending refund settlement wiring | **OPEN, unchanged** |
| **G32** — merchant dashboard refund workflow | **OPEN, unchanged.** No dashboard refund route exists; none was added |
| **Phase 7G.7** — production readiness | **NO-GO, unchanged** |

This is a phase commit. **PayFlow is not production-ready.**
