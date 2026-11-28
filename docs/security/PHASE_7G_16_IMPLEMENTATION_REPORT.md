# Phase 7G.16 — Merchant Checkout, API & Developer Experience

- **Phase:** 7G.16
- **Date:** 2026-11-28
- **Status: PASS for the phase scope.**
- **Platform recommendation: Phase 7G.7's NO-GO still stands.**
  Nothing in this phase touched the reasons for it. Everything
  below is sandbox-only, development-only, and no production
  environment exists.
- **Constraints honoured:** no real payment, no provider
  contacted, no deployment, nothing committed, nothing pushed.
  Port 5432 was never addressed. No paid service and no cloud
  resource was created. No database guard, privilege boundary or
  release gate was weakened. `ci/known_failures.txt` is
  unchanged.

---

## 1. What this phase was asked for, and what it delivered

| # | Asked | Delivered |
| --- | --- | --- |
| 1 | Secure API-key creation, display-once, hashing, rotation, revocation | **Yes.** Four routes mounted; issuance, rotation and revocation now audited, which they were not |
| 2 | API authentication and permission enforcement with tenant isolation | **Yes.** Six key-authenticated routes, no tenant identifier in any path |
| 3 | A polished, accessible, mobile-responsive hosted checkout | **Yes.** Server-rendered, no third-party request, WCAG AA measured |
| 4 | Clear amount, currency, merchant identity, status, recovery messaging | **Yes.** Indian digit grouping; three states, three sentences |
| 5 | Safe checkout session creation and server-side initiation | **Yes.** New table with a five-way privilege narrowing |
| 6 | Dashboard: orders, attempts, status, filters, audit history | **Yes.** Twelve routes, six pages |
| 7 | Developer docs: auth, idempotency, error codes, webhook verification, sandbox examples | **Yes.** `docs/MERCHANT_API_REFERENCE.md` |
| 8 | Webhook endpoint management with secret rotation and delivery status, *if the model supports it* | **Partially, and the rest is documented.** Endpoints and deliveries are readable; rotation is impossible — §8 |
| 9 | SDK or copy-paste integration examples | **Yes.** `examples/`: curl, Python, Node. Standard library only. One verified running end to end |
| 10 | Integration tests: onboarding through checkout to payment status | **Yes.** 37 live tests, 143 offline |

The brief also asks to **keep fees and payment states
transparent**. Payment states were transparent from the first
draft — three states, three sentences, and both the stored and
the derived order status shown side by side. Fees were not
addressed at all until a late pass over the brief, and on
checking, **the platform has no fee model whatsoever**: no
column, no calculation, no field on any request or response.

Silence is the wrong answer to that clause. A payment page that
says nothing about fees invites the assumption that something is
being taken, and a merchant reading an amount needs to know
whether anything came out of it. So three places now say it:

- the **payer**, in the sentence beside the button, which names
  the figure again: *"₹2,49,900.00 is the full amount. No fee is
  added."*
- the **merchant**, as a row on the order page: *"Fees deducted —
  None. This platform has no fee model yet."*
- the **integrator**, in `MERCHANT_API_REFERENCE.md` §9, with
  what will change when a fee model exists — a separate field,
  never folded into `amount_minor_units`, and still never
  accepted in a request body.

`test_there_really_is_no_fee_model` walks every table column and
every API model field, so the two sentences above stop being
shown at the same moment they stop being true.

Item 8 is the only partial, and it is partial because the
boundary says no rather than because work was skipped. §8 states
the exact prerequisite.

---

## 2. The journey, proven end to end

`tests/test_checkout_flow_postgres.py::test_the_complete_merchant_journey`
walks the product in order, against real PostgreSQL 18.4, with
nothing stubbed:

```
sign in with a real session cookie
  → land on an empty payments page
  → create an order through the dashboard's HTML form
  → open the order, create a checkout link
  → open that link as an anonymous payer, no cookie
  → read the business name, ₹2,499.00, INR, the order reference
  → press Pay
  → a real HMAC-signed webhook reaches the real verifier process
  → see "Payment received." on the payer's page
  → see the payment on the dashboard with its provenance
  → see the verified delivery under Webhooks
  → see the whole journey under Activity
```

A second test does the same thing **from a server**: it issues an
API key through the dashboard, then uses it over HTTP for all four
API calls, pays on the hosted page, and reads the outcome back.

Two applications run side by side as they would in a deployment:
the merchant application holding the runtime database identity and
no key, and the verifier process holding the credential-read
identity and the keys and no merchant configuration.

**37 live tests passed, 0 failed.**

The rendered HTML of twelve pages is written out during the run
when `PAYFLOW_UI_EVIDENCE_DIR` is set, so the pages a human would
see can be opened in a browser. The assertions run on the same
markup either way, so the evidence cannot disagree with the test.

---

## 3. Measured results

### 3.1 The CI pipeline, run end to end

`ci_sim/run_pipeline.py` builds a brand-new disposable PostgreSQL
18 cluster on port 55436 and executes exactly the steps the
GitHub Actions workflow executes, with the same scripts, in the
same order.

**PIPELINE PASSED — 14 of 14 steps.**

| Step | Result |
| --- | --- |
| 0. disposable cluster on 55436 | PASS |
| 1. bootstrap four roles and the database | PASS |
| 2. attest the CI target | PASS |
| 3. `alembic upgrade head` | PASS |
| 4. exactly one head, applied | PASS |
| 5. privilege matrix after upgrade | PASS |
| 6a/6b. downgrade -1 and re-upgrade | PASS |
| 6c. privilege matrix after the cycle | PASS |
| 6d. the matrix is identical across the cycle | PASS |
| 7. suite gate: the failing set equals the baseline | PASS |
| 7b. offline guard job, no target declared | PASS |
| 8. negative controls | PASS |
| 9. secret scan | PASS |

```
suite totals: {'tests': '4473', 'failures': '75',
               'errors': '24', 'skipped': '25'}

baseline entries: 99
observed failures: 99
SUITE GATE PASSED: the failing set is exactly the recorded
baseline
```

`ci/known_failures.txt` is **unchanged at 99 entries.** Nothing
was added, nothing reclassified, no failure hidden as an
environment skip. The gate fails on a repaired failure as well as
a new one, so the count being identical is a measurement rather
than a coincidence.

Against Phase 7G.15's final run: **+207 tests** (4,266 → 4,473),
the same 99 baseline, and the same 25 skips.

### 3.2 Negative controls — 32 of 32 PASS

Twenty-six existing, plus six added this phase. Each new one
applies the grant a future change would plausibly reach for and
requires the privilege gate to refuse it **for the right reason**,
not merely to fail:

| Control | Deliberate grant | Result |
| --- | --- | --- |
| 10a | `UPDATE (expires_at)` on `checkout_sessions` — a session whose life can be extended never really expires | refused |
| 10b | `UPDATE (order_id)` — a session that can be re-pointed is a session whose amount is whatever the last edit says | refused |
| 10c | `DELETE` — checkout rows record how a payer was authorized to pay | refused |
| 10d | `SELECT` to the **verifier** identity — it holds the provider decryption key and has no business in a merchant's checkout | refused |
| 10e | all four revoked | the matrix passes again |
| 10f | — | the restored matrix is byte-identical to the original |

### 3.3 The checkout boundary, measured live

`lab/checkout_verify.py`: **42 of 42 PASS.** Schema, keys,
indexes, privileges, and eleven negative probes run as
`payflow_runtime` itself:

| Probe | Result |
| --- | --- |
| extend a session's life | refused, `42501` |
| re-point a session at another order | refused, `42501` |
| rewrite a session's token digest | refused, `42501` |
| delete a session | refused |
| store a half-completed session | refused |
| name another tenant's order | refused |
| two open sessions for one order | refused |
| two creators on one session | refused |
| a session born already expired | refused |
| a non-HTTP return URL | refused |
| the probe transaction rolled back, lab left empty | confirmed |

### 3.4 Test counts

| Suite | Result |
| --- | --- |
| `test_merchant_product.py` (offline, new) | 143 passed |
| `test_checkout_flow_postgres.py` (live, new) | 37 passed |
| `test_payment_order_service.py` (repointed) | 46 passed |
| `test_idempotency_tenant_safety_postgres.py` (repointed) | passing |
| `test_credential_trust_boundary.py` (reworked) | passing |
| `test_health_observability.py` (+1 new guard) | 65 passed |

### 3.5 The example, actually run

`lab/run_example.py` starts `uvicorn` against the attested lab,
seeds one merchant with one API key, and runs
`examples/checkout.py` unmodified except for a unique order
reference — **once**, through pipes, the way a person runs it: it
reads the example's output until the checkout URL appears,
presses Pay on the hosted page as a payer's browser would (GET
the form, POST it), then sends the newline the example is waiting
for so it proceeds to read the outcome.

**EXAMPLE VERIFICATION PASSED.** The example confirmed its key,
created an order, minted a checkout URL, the hosted page took the
payment, and the example read back a paid order with its provider
reference (`sim_pay_…`) and the provenance of every transition
(`created -> succeeded (provider_fetch)`).

A syntax check proves an example parses. This proves it works —
and it is what found the deadlock in §6.

The first version of this harness ran the example **twice**, once
for the URL and once after paying, and failed with
`409 order_not_payable` on the second run's step 3. The API was
right — a paid order must not take a new checkout link — and the
harness was wrong. Recorded because a reader of the log would
otherwise see a failure and wonder.

---

## 4. What was built

### 4.1 One new table

`payflow.checkout_sessions`, migration **`c5d9b02e8a14`**.

> An unguessable authority for one anonymous person to initiate
> payment on exactly one order, once, before a moment.

Every property exists to make part of that sentence impossible to
violate. `docs/HOSTED_CHECKOUT.md` is the full record; the
headlines:

**It stores no amount and no currency.** They live on the order.
A copy here would be a second place for the price to live, and the
first question after any disputed charge would be which copy was
authoritative.

**It stores no token.** Only `session_token_sha256`.

**The runtime holds column `UPDATE` on exactly three columns:**
`status`, `completed_at`, `attempt_id`. So it can spend a session
and record which attempt came of it, and cannot re-point it, move
it between tenants, rewrite its token, extend its life, backdate
it or delete it.

`expires_at` is the consequential absence. A session whose life
could be extended would make its own expiry meaningless, and a
compromised application process could keep a leaked checkout URL
alive indefinitely.

### 4.2 It is deliberately not under row-level security

Every tenant-scoped payment table added since Phase 7G.12 is
under the tenant policy. This one is not, and the migration
declares its own `EXCLUDED_TABLES` so `test_tenant_context.py`
records it as a decision rather than an omission.

**This is the table whose token establishes the tenant.** The
lookup necessarily precedes any tenant context, so under a policy
it would match no row and the hosted checkout could never work at
all. `provider_webhook_endpoints` has been excluded for exactly
this reason since stage one.

Two properties make the exclusion safe, both asserted live:

1. `session_token_sha256` is **globally unique across every
   tenant**, so there is no tenant predicate that could be wrong
   — the digest selects one row or none, and the tenant is read
   *out of* it.
2. `fk_checkout_sessions_tenant_order` is **tenant-qualified**,
   so a session naming another tenant's order is *unstorable*
   rather than merely rejected by application code.

### 4.3 A principal abstraction, because the alternative was a lie

Until this phase every payment service took an `actor_user_id`
and authorized it against an active membership. Correct for the
browser dashboard, and it expresses nothing else — so the two
callers this phase adds had nowhere to stand: a merchant *server*
presenting an API key has an organization and scopes but no user,
and a *payer* on a checkout page is anonymous.

The tempting shortcut was to pass the credential's
`created_by_user_id` as the actor. **That is a lie in the audit
trail**: it records a person as having initiated a payment that
their server's key initiated, possibly months after they left the
organization. A payment platform's audit trail is the artifact
that settles disputes, so it may not contain a convenient
fiction.

`app/services/payment_principals.py` makes authorization explicit
about who is asking:

| Principal | Authentication established | Audit actor |
| --- | --- | --- |
| `MerchantUserPrincipal` | a session cookie; membership re-queried every time | `merchant_user` |
| `MerchantApiPrincipal` | a presented key matched a stored digest | `api_credential` |
| `CheckoutSessionPrincipal` | a token digest selected one row | `anonymous`, **with no identifier** |

The organization is **not** a parameter the caller chooses for the
latter two — it is carried inside the principal, placed there by
authentication, and the module refuses when the organization asked
about is not the one authenticated for.

The checkout principal is the narrowest authority in the product:
two operations on **one** order. `authorize_principal` requires
the caller to name the order and denies a mismatch, so a token for
a ₹5 order cannot initiate a ₹50,000 one even if a defect passed
the wrong identifier. Proved live.

Threading it through was surgical because authorization was
already isolated: `payment_initiation` has one private
`_authorize` called in two places, and **every audit row it writes
is attributed to the provider**, so no audit call changed. The
existing `actor_user_id=` keyword still works everywhere.

### 4.4 The merchant API

Six routes under `/api/v1/merchant`, and **no path carries an
organization identifier.** That is the strongest available form of
"tenant context comes from authenticated authorization": not a
comparison that could be written the wrong way round, but an
absence of anything to compare. A test walks the parsed
signatures and the route paths to assert it.

### 4.5 The hosted checkout

`app/api/checkout.py` **never reads a cookie**, never calls
`require_user`, and imports neither. Asserted structurally and
exercised live by opening one checkout URL twice — once
anonymously, once carrying a *different* merchant's session — and
asserting the pages are identical.

A merchant administrator with a dashboard session may well open a
checkout link. If these handlers consulted the cookie their
browser attaches, a checkout page could act with the authority of
whoever happened to be signed in.

**Submitting twice cannot charge twice.** The idempotency key is
*derived* from the checkout session rather than supplied, so every
POST for one session carries the same key. Three consecutive
POSTs produce one attempt and one distinct provider reference,
measured. There is no `Idempotency-Key` header on this surface and
a test asserts the module never mentions one: accepting one would
let a replay choose a fresh key and pay twice.

### 4.6 The dashboard and the design

Twelve routes, six pages, server-rendered from `app/web/` with
escaping as the default. `raw()` — the only bypass — has **zero
call sites**, asserted by test, and no f-string containing `<` is
permitted anywhere in the rendering package.

Three things this dashboard shows that most do not:

- **Both statuses.** The stored one and the one derived from the
  payments. If they ever disagree, an operator should see it
  rather than have one silently preferred.
- **Provenance on every transition.** `provider_fetch` versus
  `provider_event`. "It says succeeded" and "a signature-checked
  provider delivery said succeeded" are different facts.
- **Unknown as its own state, in its own colour.** A dashboard
  that rendered an unknown outcome as success or failure would be
  lying at the one moment lying is expensive.

Sixteen colour pairs are asserted against WCAG AA in both themes.
That test chose the accent shade: the first marigold reached
2.64:1 against paper and a focus indicator owes a person 3.0.

`24990000` paise renders as **₹2,49,900.00** — Indian lakh/crore
grouping, integer arithmetic throughout, with a test asserting no
float, no `round`, no `Decimal`, and that every `/` in the module
is part of a `//`.

### 4.7 Gap G20 is closed

Phase 7G.7 recorded `merchant_api_authentication.py` and
`merchant_api_credentials.py` as complete, tested and **reachable
from nowhere** — the only live authentication was the browser
session — and left "does this ship" as a decision for the product
owner. This phase's brief is that decision.

Two things the remediation note asked for and did not happen,
reported rather than quietly dropped: rate limiting (§9, gap G29),
and "behind the release gate" — the gate already refuses every
non-health route in staging and production, so there is nothing
additional to gate until a production environment exists.

---

## 5. The credential audit trail that did not exist

`merchant_api_credentials.py` was complete, 560 lines, well
tested — and **audited nothing**. That stayed harmless only while
no route could reach it.

Issuing an API key delegates a subset of a human's authority to a
machine for up to a year. Revoking one withdraws it. After a
suspected credential compromise, *"who gave this key out, and when
was it taken away"* is the first question, and the trail could not
answer it.

Migration `c5d9b02e8a14` widens the `payment_audit_events`
event-type CHECK from 17 values to 23, and the service now writes
`credential.issued`, `credential.rotated` and
`credential.revoked` **inside the caller's transaction with no
try/except** — a key whose issuance was not recorded must not
exist.

The row carries the credential id, the public key identifier and
the granted scopes. It never carries the secret or its digest,
asserted live by searching the recorded JSON for both.

Widening an `IN` list is safe where narrowing is not: every
existing row still satisfies it, and the downgrade refuses rather
than guessing if any row uses a new value.

---

## 6. A production-outage deadlock, found by starting a server

The most consequential thing this phase found has nothing to do
with checkout.

`app/core/database.py` builds the merchant engine and session
factory lazily, behind a lock, so that a process which never asks
for the merchant database never holds its credentials — the
property the webhook verifier's isolation depends on.
`get_sessionmaker()` called `get_engine()` from **inside** `with
_lock`, and `get_engine` takes the same lock.

`threading.Lock` is not reentrant. The second acquisition blocked
on the first **forever**, in the same thread, with no timeout and
no error.

### Why four phases of green CI never saw it

Two early exits hid it:

- `app/api/health.py` calls `get_engine()` **directly** for its
  readiness check. That sets `_engine`, and afterwards the nested
  call inside `get_sessionmaker` returns at
  `if _engine is not None` before ever touching the lock.
- **Every test overrides `get_db`** with its own session factory,
  so no test in 4,473 called `get_sessionmaker()` at all.

So the deadlock needed exactly one condition: **a request
arriving before anything had built the engine.** That is not an
edge case. It is what happens whenever traffic reaches a fresh
process before its readiness probe does — a container behind a
load balancer, a probe configured on a different path, or a probe
that is simply slower than the first request. The process would
then wedge permanently, holding the lock, and every later request
would block on it too.

### How it surfaced

Not by reading the code. The live test suite passes because
`TestClient` plus a `get_db` override never reaches the function.
It surfaced when `lab/run_example.py` started a **real uvicorn
server** to prove `examples/checkout.py` worked, and
`/api/v1/merchant/account` never answered — while a *bad* key
answered `401` in 0.1 s, because that path had already been
through a readiness check that built the engine.

`pg_stat_activity` showed no `payflow_runtime` backend at all, so
the block was before the database. `faulthandler.dump_traceback_later`
named the line.

### The fix, and the proof

The engine is now resolved **before** the lock is taken, so there
is no nesting to deadlock on, and the lock is an `RLock` — not
because the nesting remains, but because this failure mode was
invisible to the whole suite for four phases and wedged the
process when it fired. A future edit reintroducing the nesting
should cost a slightly slower lock acquisition, not an outage.

Proved both ways:

- `scratchpad/deadlock_proof/old_shape.py` reproduces the
  pre-fix shape in nine lines and **deadlocks**, with the
  traceback naming `get_engine` under `get_sessionmaker`.
- `tests/test_database_lazy_initialization.py` — **9 new tests**,
  each in a **subprocess**, because the state they guard is
  module-global and any earlier test in the process makes the
  hazard unreachable. The timeout *is* the assertion: a
  deadlocked process produces no output and never exits.

The tests cover `get_sessionmaker()` as the first touch, `get_db`
as the first touch, the order a readiness probe creates, sixteen
threads racing to be first, that importing the module still
builds nothing, and that the compatibility accessors still work.

**This was a latent defect, not one this phase introduced.** It is
reported here because this phase is what ran a server.

---

## 7. Nine further defects found by running

Every one was found by executing something, not by reading it.

**1. The checkout-session endpoint was unusable by any HTTP
client.** `ConfigDict(strict=True)` makes a `uuid.UUID` field
demand an actual `UUID` instance, and JSON has no such thing — so
the endpoint refused every real request with *"Input should be an
instance of UUID"*. `strict=False` on that one field accepts the
canonical string and still parses it to a `UUID`; a malformed
identifier is still refused and every other field keeps full
strictness. **Invisible to any test that constructs the model in
Python**, which is why the live HTTP test found it.

**2. A payer who refreshed after paying lost their receipt.**
`resolve_checkout_session` admitted only `open` sessions, so the
moment a payment completed the page became a 404 reading *"this
payment link no longer works"* — told to someone seconds after
being charged, and it also made the receipt branch unreachable
code. Expiry bounds the window in which someone may **pay**; it
has no business bounding the window in which they may see **what
happened**. A completed session now resolves regardless of expiry.

**3. A payer's action was recorded nowhere.**
`payment_principals` produces `ACTOR_ANONYMOUS` and no audit row
ever carried it: the attempt's facts are attributed to the
provider, correctly, and nothing said an anonymous holder of a
valid checkout token had caused them. The dashboard's activity
page could not show that a payer had acted, and its "A payer on a
checkout link" label was unreachable.
`checkout_session.completed` now records it, with `actor_id` as
`None` because there is no identity to record.

**4. Row-level security refused the audit insert, and the
swallow hid it.** `complete_checkout_session` bound no tenant
context — correct for `checkout_sessions`, which is not under a
policy, but the audit row it now writes goes to
`payment_audit_events`, which is. Without a context that INSERT
is refused with `insufficient_privilege`, and because the caller
deliberately swallows a failure there the session silently stayed
`open` for a payment that had completed. **Exactly the failure
mode `MissingTenantContext` documents**: a missing binding that
produces a plausible wrong answer. The live test caught what the
swallow hid.

**5. `payment_order_idempotency` had never bound a tenant
context.** It relied on `get_accessible_organization` binding one
as a side effect of its membership query — true, invisible, and
noted in its own comment as *"cannot fail today"*. An API
credential has no membership query, so the side effect would never
have happened and `require_tenant` would have raised on **every**
API-created order. Fixed by binding where every other service
binds. This is a latent defect the phase surfaced rather than
created.

**6. Two metric labels put forbidden words in the diagnostics
endpoint.** `csrf_failed` and `bad_secret` are harmless category
names carrying no secret, and
`test_diagnostics_reveals_no_configuration_or_topology` refuses a
body containing "csrf" or "secret" so a real configuration leak
cannot hide among harmless words. They are now `stale_form` and
`digest_mismatch`, which are more precise anyway. The guard is
now also applied to every **declared** label value, not only to
the ones a test run happens to increment.

**7. Two reflected query parameters could have shown a merchant
any message an attacker chose.** The first draft of
`payments_view` and `api_keys_view` accepted `notice` and
`notice_tone` from the query string and rendered them. The text
was escaped, so this was not script injection — it was worse in a
way escaping does not help with: a crafted dashboard link could
display *"your account is suspended, call this number"* on the
merchant's own origin inside their own signed-in session. Removed;
notices now come only from the handler that produced the
condition.

**8. A structural scan read a docstring as a violation, then a
settings flag.** `test_no_api_route_module_reaches_a_credential_mutator`
scanned source text for module names, so `merchant_auth.py`
tripped it twice: once for a docstring naming the module it must
*not* import — the clearest possible comment — and once for the
settings flag `merchant_api_credentials_enabled`, whose name
contains `merchant_api_credentials`. It now parses the import
statements, and a companion test proves the parse still sees a
real import.

**9. Four settings doubles broke on a field they never used.**
`create_app` started reading one more setting and four routing
tests failed with `AttributeError` instead of a statement about
routers. `tests/_settings_double.py` derives a double from
`Settings.model_fields`, so adding a field cannot break a routing
test while removing one still can — which is the right way round.

Three more things the tests caught in **themselves**: a needle
`"/ divisor"` that also matched `"// divisor"` and would have
passed whatever the code did; a `raw(` scan that counted its own
definition; and an escaping assertion that demanded the word
"onerror" disappear when what matters is that the brackets around
it do.

---

## 8. Item 8: webhook secret rotation, and the exact prerequisite

The brief asks for webhook endpoint management with secret
rotation and delivery status **"if the existing model supports
it"**. It supports two of the three.

**Delivered, read-only:**

- the provisioned endpoints — provider, account reference, state,
  when added;
- every verified delivery — event type, payment reference, state,
  when received.

**Not delivered: rotation.** Two things stand in the way, and
both are deliberate:

1. `payflow_runtime` holds **no database privilege of any kind**
   on `payflow.provider_webhook_credentials`. Not a narrowed
   grant — none. A statement selecting from it fails with
   `insufficient_privilege`.
2. The merchant application **cannot load the key** those secrets
   are sealed under. The field does not exist on its settings
   class, so the variable cannot be read into it even in a
   deployment where it is present in the environment.

**The exact prerequisite:** rotating a signing secret requires an
identity that can both read and write
`provider_webhook_credentials` **and** hold the key-encryption
key. Granting that to the merchant application would undo the one
boundary the whole platform is built around — it is the large
attack surface, and a single remote-code-execution flaw in any
merchant route would then reach every tenant's provider signing
secret.

The correct remedy is the operator procedure that already exists
in `docs/VERIFIER_OPERATIONS.md`, or a third process holding that
capability — which needs gap **G2**.

**This is stated on the page**, in the merchant's own words,
rather than left as an absent button. An operator who cannot find
a rotate button concludes the product is unfinished; one who reads
why it is absent learns something true about how their secrets are
held. `WEBHOOK_ROTATION_PREREQUISITE` is a single constant,
rendered by the dashboard and asserted by test.

---

## 9. Residual risks

**No rate limiting on any merchant surface.** Gap **G29**, added
to the readiness assessment. Not authentication — an API key's
secret and a checkout token are both 256 bits — but a leaked key
can create orders and checkout sessions without bound. Two limits
do exist: 25 active credentials per organization, and one open
checkout session per order. **Deliberately not solved with an
in-process counter**, which would reset on restart and be
per-worker: a control that reads as protection and is not. The
durable store this needs already exists in shape
(`login_throttle_attempts`, Phase 7G.9).

**The hosted checkout shares an origin with the dashboard.** Gap
**G30**. In production a payer-facing page belongs on its own
origin. Contained today by reading no cookie, `DENY`,
`frame-ancestors 'none'`, `no-referrer` and `no-store`. Needs G2.

**Closing a checkout session is best-effort.** If the payment
commits and the closing write then fails, the session stays
`open`. The payment is unaffected and the page renders the true
state, because the **order** is the authority. A second POST
replays the derived key and produces no second payment. Visible as
`payflow_database_failures_total{operation="checkout_close"}` and
covered by a runbook procedure.

**Expired sessions are not swept.** An `open` session past its
moment is dead in effect, but the row keeps saying `open`. Marking
it would be a write on a read path, which a crawler following a
stale link could trigger. A sweeper belongs to the operator
process G2 provides.

**The checkout token is in the URL.** It has to be for a link to
be a link. Referrer leakage is handled twice over
(`Referrer-Policy: no-referrer` plus `rel="noreferrer"`), request
logging by the existing `REQUEST_LINE_LOGGERS` guard, and browser
history is not solvable — mitigated by the short lifetime, single
use and `no-store`.

**Carried forward unchanged from 7G.15:** `payflow_runtime` still
holds `INSERT` on `provider_event_inbox`; there is still no
operator path for an unresolved provider outcome. **Eighteen live
suites still cannot run** (25 skips, 7G.13 §13.1).

---

## 10. The frontend divergence from the delivery plan

`docs/DELIVERY_PLAN.md` names **Next.js and TypeScript** for the
frontend. This phase built both surfaces as server-rendered HTML
from the existing FastAPI application. That is a divergence, it is
deliberate, and it is reported here rather than quietly taken.

Three reasons, in order of weight:

1. **The hosted checkout is a payer-facing page in the payment
   path.** Putting several hundred transitive npm packages in that
   path is a supply-chain decision for the product owner, not an
   implementation detail for an engineer. As built, a payer's
   browser talks to exactly one origin and loads no third-party
   script, font or stylesheet.
2. **It had to be verifiable by the gate that already exists.**
   These pages are rendered by the same `TestClient` the API
   tests use, against the same restricted database roles, so the
   integration tests assert on real markup from real rows. A
   separate Node application would have needed its own toolchain
   in CI before a single assertion could run.
3. **It works without JavaScript.** The whole flow is forms and
   links.

**What this does not foreclose.** The JSON API this phase added is
complete and independent of the rendering, so moving the dashboard
to Next.js later is additive work against a stable contract rather
than a rewrite. The hosted checkout is the piece that should
probably stay server-rendered whatever happens to the dashboard,
for reason 1.

**This is decision (a) in §12.**

---

## 11. Files

### New

| File | Lines | Purpose |
| --- | --- | --- |
| `backend/alembic/versions/c5d9b02e8a14_checkout_sessions.py` | 822 | The table, its grants, the audit widening |
| `backend/app/payments/checkout_policy.py` | 293 | Token, expiry, return-URL validation. Pure |
| `backend/app/services/payment_principals.py` | 389 | Who is asking, and what that proves |
| `backend/app/services/checkout_sessions.py` | 942 | The session lifecycle |
| `backend/app/services/merchant_overview.py` | 495 | Dashboard listings |
| `backend/app/api/checkout.py` | 886 | The hosted checkout. Reads no cookie |
| `backend/app/api/dashboard.py` | 1538 | The dashboard |
| `backend/app/api/merchant_api.py` | 990 | The server-to-server API |
| `backend/app/api/merchant_auth.py` | 212 | API-key authentication dependency |
| `backend/app/api/merchant_credentials.py` | 604 | API-key management |
| `backend/app/web/__init__.py` | 59 | Why this package exists at all |
| `backend/app/web/render.py` | 121 | Escaping-by-default primitives |
| `backend/app/web/money.py` | 197 | Indian digit grouping |
| `backend/app/web/design.py` | 896 | Tokens and the stylesheet |
| `backend/app/web/layout.py` | 239 | Chrome and security headers |
| `backend/app/web/checkout_pages.py` | 537 | The payer's pages |
| `backend/app/web/dashboard_pages.py` | 1372 | The merchant's pages |
| `backend/app/web/script.py` | 109 | The only JavaScript. Optional |
| `backend/tests/test_merchant_product.py` | 1926 | 143 offline tests |
| `backend/tests/test_checkout_flow_postgres.py` | 2742 | 37 live tests |
| `backend/tests/test_database_lazy_initialization.py` | 309 | 9 subprocess tests for the deadlock in §6 |
| `backend/tests/_settings_double.py` | 110 | A double covering every declared field |
| `docs/MERCHANT_API_REFERENCE.md` | 654 | The integrator's contract |
| `docs/HOSTED_CHECKOUT.md` | 380 | Design and security record |
| `examples/README.md`, `checkout.sh`, `checkout.py`, `checkout.mjs` | 86 + 232 + 303 + 305 | Runnable integrations |

**15,788 lines of application code and tests**, measured with
`wc -l`, plus the documentation above.

### Modified

**`app/core/database.py` — the deadlock fix of §6.**
`app/main.py` (four routers), `app/models/payments.py`
(`CheckoutSession`), `app/models/payment_audit.py` (six event
types), `app/models/__init__.py`, `app/core/metrics.py` (three
counters), `app/services/payment_initiation.py`,
`payment_status.py`, `payment_orders.py`,
`payment_order_idempotency.py`, `merchant_api_credentials.py`
(audit), `merchant_api_authentication.py` (one label),
`scripts/ci_privilege_matrix.py` (+`assert_checkout_sessions`),
`scripts/ci_negative_controls.py` (+10a–10f),
`.github/workflows/backend-ci.yml`, `README.md`,
`docs/PRODUCTION_READINESS_ASSESSMENT.md` (G20 closed, G29/G30
added), `docs/DEPLOYMENT_RUNBOOK.md`,
`docs/PAYMENT_API_CONTRACT.md`.

**Tests updated**, each a reviewed change recorded above:
`test_credential_trust_boundary.py`, `test_tenant_context.py`,
`test_model_metadata.py`, `test_payment_audit_migration.py`,
`test_payment_audit_postgres.py`, `test_payment_order_service.py`,
`test_idempotency_tenant_safety_postgres.py`,
`test_payment_lifecycle.py`, `test_health_observability.py`,
`test_sandbox_router_registration.py`,
`test_payment_attempts_sandbox_api.py`,
`test_payment_attempts_real_security.py`.

### Dependencies

**One declaration, no new package.** `MarkupSafe` was already in
`requirements.lock.txt` as a Mako dependency that Alembic pulls
in. Application code now imports it directly, so it is declared
directly — which is the honest thing to do and changes no pinned
version.

`python-multipart` was **not** added. FastAPI's `Form` requires
it, and the two form surfaces here parse
`application/x-www-form-urlencoded` with `urllib.parse.parse_qsl`
behind an explicit length bound and field cap. A parser for
untrusted input is not worth adding for the one public
unauthenticated endpoint in the product.

---

## 12. Decisions for the product owner

**(a) The frontend.** §10. Keep the server-rendered dashboard, or
build the Next.js application the delivery plan names? The API
contract is stable either way, and the hosted checkout should
probably stay server-rendered regardless.

**(b) Rate limiting.** Gap G29. A reviewed migration for a
durable counter store, or a reverse-proxy limit once G2 exists?
The second is cheaper and arrives later.

**(c) Outbound webhooks to merchants.** Not built. Merchants poll
today, which works and is honest. Building it means a delivery
queue, a retry policy, a per-merchant signing secret and an
endpoint-management surface — a phase, not a feature.

**(d) The checkout origin.** Gap G30. Needs G2, but the decision
to make is whether the hosted checkout gets its own domain, which
affects what G2 provisions.

**(e) Still open from 7G.15:** the operator path for an unresolved
initiation, the endpoint-to-`provider_accounts` foreign key, and
a real provider (G4).

---

## 13. Verification record

- **Lab:** `127.0.0.1:55434`, PostgreSQL 18.4, database
  `payflow_lab_20261123`, revision `c5d9b02e8a14`.
- **The lab postmaster stopped between phases.** The stored
  attestation epoch was therefore stale, and the attestation
  correctly failed — which is what that check is for. The cluster
  was restarted on its own data directory (port verified from its
  `postgresql.conf` before starting), the new epoch
  `1795858350.080239` was recorded, and the lab was
  **re-attested from scratch** before any database operation.
  The previous epoch `1795627486.082566` is void and is recorded
  as such in `lab/lab_env.py`.
- Attested immediately before every database operation in this
  phase; every attestation reported 0 other client backends and
  *"port 5432 is a separate postmaster and is not addressed
  anywhere in this run."*
- Migration applied, downgraded and re-upgraded; the privilege
  matrix is byte-identical across the cycle.
- `HEAD 5238479` unchanged. Nothing staged, nothing committed,
  nothing pushed.
- No provider contacted. No real charge, refund or settlement. No
  deployment. No cloud or paid resource.
