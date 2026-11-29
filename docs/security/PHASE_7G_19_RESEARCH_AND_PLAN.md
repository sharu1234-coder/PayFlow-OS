# Phase 7G.19 — Research and Plan

## Extending rate-limit coverage beyond the refund endpoint

**Status: PLAN ONLY. No implementation has begun. Nothing is
committed.**

This document is written before any code, as the phase brief
requires. It also answers the four policy questions left open by
Phase 7G.18 §12, and records one **correction** to a claim that
Phase 7G.18 committed.

Claims are separated throughout:

- `[FACT]` — supported by a cited source I loaded, with the URL
  and access date.
- `[PAYFLOW]` — measured by reading or running this repository
  in this session.
- `[REC]` — my recommendation. A judgement, not a finding.
- `[OPEN]` — not established. No source and no measurement.

**Phase 7G.7's production NO-GO stands. G29, G31 and G32 are all
open. This plan is not production approval.**

---

## 1. Correction to Phase 7G.18

Phase 7G.18 stated, in its commit message, in
`PHASE_7G_18_RATE_LIMITING_REPORT.md` §12.3, and in my report to
you:

> **No provider documents a refund rate limit.**

**That claim is wrong.** Cashfree documents one.

`[FACT]` Cashfree publishes per-endpoint, per-minute API rate
limits. In production: **Initiate Refund — 100 per minute, keyed
on Account**; Create Order — 200; Get Order — 400; Get Payments
— 100; Get Payments by ID — 130; Get Settlements — 30; Get
Refund — 30. In sandbox: Initiate Refund 30, Create Order 30.
The page states "Rate limiting is based on your IP and your
account Id. By default, the following rate limits are applied per
minute." Source:
`https://www.cashfree.com/docs/api-reference/payments/rate-limits.md`,
loaded 2026-11-30, HTTP 200. I verified this with a second,
independent fetch of the same URL before writing this section,
because it corrects a committed document.

**How the error happened.** Phase 7G.17A read Cashfree's refund
API reference and its payments documentation. It did not read
Cashfree's rate-limits page, which lives under
`api-reference/payments/` and is not linked from the refund
endpoint documentation. I then wrote "none documents a refund
rate limit" on the strength of having read four providers'
*refund* documentation — which is a different claim from the one
I made. The research was real; the generalisation was not
licensed by it.

**What it changes.** PayFlow's `refund_org` default is 20 per
minute. Cashfree's published figure for the same operation is
**100 per minute**. PayFlow is five times tighter than the one
provider that publishes a number. That is relevant to your
§12.3 decision and it is now evidence rather than silence.

**What it does not change.** No *shipped code* was wrong. The
limiter, its tables, its privileges and its tests are unaffected.
What was wrong was a sentence of justification in three places:

`[PAYFLOW]` I grepped for the claim rather than guessing where it
lives. It appears in **three files, four places**:

| File | Line | Text |
|---|---|---|
| `docs/security/PHASE_7G_18_RATE_LIMITING_REPORT.md` | 197 | "**These numbers are PayFlow's own.** No provider documents a refund rate limit" |
| `docs/security/PHASE_7G_18_RATE_LIMITING_REPORT.md` | 653 | §12.3, "**No provider documents a refund rate limit**" |
| `backend/app/payments/refund_rate_policy.py` | 28–31 | "No payment provider documents a refund rate limit -- Stripe, Razorpay, Cashfree and ..." — **this one names Cashfree explicitly**, so it is the most wrong of the four |
| `backend/app/core/config.py` | 51 | "provider documents a refund rate limit. Defaults suit ..." |

`[PAYFLOW]` It does **not** appear in
`docs/MERCHANT_API_REFERENCE.md` — I checked that file's rate-limit
section specifically, and it makes no provider claim. The commit
message of `1728ad2` also carries the claim and is immutable,
which is correct: history records what was believed at the time,
and this document is the correction.

**APPLIED.** The product owner approved this as Phase 7G.19
Step A, and the correction is in its own commit, separate from
the implementation, so it is legible in history rather than
buried in a feature diff. Each of the four locations now carries
the source URL, the endpoint name, the limit, the key type and
the access date, and each states explicitly that the figure is
not generalised beyond one provider, one named endpoint and the
account scope the source supports.

Phase 7G.18's commit `1728ad2` is **not** to be amended. It is
accepted and its history stays intact.

---

## 2. Research log

Access date for every source below: **2026-11-30**.

### 2.1 OWASP API4:2023 — Unrestricted Resource Consumption

Loaded: `https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/`
→ HTTP 308 → `https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/`
→ HTTP 200.

`[FACT]` Its "How To Prevent" list includes "Implement a limit on
how often a client can interact with the API within a defined
timeframe (rate limiting)"; "Rate limiting should be fine tuned
based on the business needs. Some API Endpoints might require
stricter policies"; and "Limit/throttle how many times or how
often a single API client/user can execute a single operation".
It also lists "Configure spending limits for all service
providers/API integrations".

`[FACT]` It names only "client" and "single API client/user". It
does **not** mention API keys, and it does **not** say whether
limits should be keyed on IP address.

`[FACT]` It mentions **no HTTP status code** — 429 does not
appear — and **no `Retry-After` header**.

`[FACT]` Its Scenario #2 describes a bypass: "The API implements
a traditional rate limiting protection" and the attacker then
uses GraphQL batching to get around it, because one request
carries many operations.

`[PAYFLOW]` That bypass does not apply here, and I checked rather
than assumed: no PayFlow endpoint accepts a batch or array of
operations. Every creating endpoint takes exactly one object.
There is no GraphQL in the stack. A request is one operation, so
a per-request count is a per-operation count.

### 2.2 OWASP API6:2023 — Unrestricted Access to Sensitive Business Flows

Loaded: `https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/`
→ HTTP 308 → `https://api-security.owasp.org/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/`
→ HTTP 200.

`[FACT]` Prevention is planned "in two layers": a business layer
that identifies "the business flows that might harm the business
if they are excessively used", and an engineering layer that
chooses mechanisms. The mechanisms listed, introduced by "The
following methods are used to slow down automated threats", are:
device fingerprinting ("denying service to unexpected client
devices"); human detection ("using either captcha or more
advanced biometric solutions"); non-human pattern analysis;
"Consider blocking IP addresses of Tor exit nodes and well-known
proxies"; and "Secure and limit access to APIs that are consumed
directly by machines (such as developer and B2B APIs)".

`[FACT]` **The words "rate limit" and "rate limiting" do not
appear on the page.** This confirms, for the second phase
running, that API4:2023 is the only OWASP API Top 10 authority
for rate limiting. Phase 7G.18 recorded the same thing.

`[FACT]` Its examples are purchase flows: "Purchasing a product
flow - an attacker can buy all the stock of a high-demand item at
once"; a gaming-console scenario in which bots run "across
different IP addresses and locations"; and an airline scenario
in which a user "books 90% of the seats of a desired flight".

`[PAYFLOW]` This matters more for 7G.19 than it did for 7G.18.
The hosted checkout is a payer-facing business flow, which is
exactly API6's subject — and API6's answer is **not** rate
limiting. It is device fingerprinting, CAPTCHA and bot detection,
none of which exist in PayFlow and none of which this phase
proposes to build. See §11.

### 2.3 OWASP Automated Threats — carding

Loaded, both HTTP 200 after a 308 to `owasp.github.io`:

- `https://owasp.github.io/www-project-automated-threats-to-web-applications/assets/oats/EN/OAT-001_Carding.html`
- `https://owasp.github.io/www-project-automated-threats-to-web-applications/assets/oats/EN/OAT-010_Card_Cracking.html`

`[FACT]` OAT-001 Carding: "Multiple payment authorisation
attempts to verify the validity of bulk stolen payment card
data." "Lists of full credit and/or debit card data are tested
against a merchant's payment processes to identify valid card
details."

`[FACT]` OAT-010 Card Cracking: "Identify missing start/expiry
dates and security codes for stolen payment card data." "Brute
force attack against application payment card processes to
identify the missing values".

`[FACT]` **Neither page carries a countermeasures list.** Both
point to a separate handbook. Both cross-reference CWE-799
"Improper Control of Interaction Frequency" and WASC-21
"Insufficient Anti-Automation" — classification labels, not
recommendations.

**Research failure, recorded rather than papered over.** I tried
to read the handbook's countermeasures and **could not**. The PDF
downloaded (`automated-threat-handbook-EN-1v30.pdf`, ~2.3 MB,
from
`https://raw.githubusercontent.com/OWASP/www-project-automated-threats-to-web-applications/master/assets/files/EN/automated-threat-handbook-EN-1v30.pdf`,
HTTP 200). No PDF library is installed in `backend/.venv`, and I
did not add one. I wrote two stdlib extractors. The first
recovered only text in standard-encoded fonts; the second added
per-font `ToUnicode` CMap decoding and still failed, because the
document's font dictionaries live inside PDF object streams that
a regex over the raw file cannot reach. What I *can* confirm from
the structure tree is that a `Countermeasures_Table` element
exists on page 57 — so the content is there and I did not read
it.

`[OPEN]` **OWASP's own countermeasures for OAT-001 and OAT-010
are unread.** I am not going to describe them from memory. Any
claim in this plan about anti-automation for the checkout rests
on API6:2023, which I did read, and on nothing else.

### 2.4 Provider published limits

| Provider | Publishes a number? | What, exactly |
|---|---|---|
| **Stripe** | Yes | `[FACT]` Live mode 100 requests/second per account; sandbox 25/second. "Individual API endpoints (unless otherwise noted) 25 requests per second". Payment Intents: "1000 update requests per PaymentIntent object, per hour" — **updates, not creation**. Global concurrency 50 in-progress requests. **No** endpoint-specific limit is published for creating payment intents, checkout sessions or refunds. 429 responses carry a `Stripe-Rate-Limited-Reason` header with values `global-rate`, `endpoint-rate`, `global-concurrency`, `endpoint-concurrency`, `resource-specific`. **`Retry-After` is not mentioned.** Advice: "Follow an exponential backoff schedule ... and add randomness to the backoff schedule". Source: `https://docs.stripe.com/rate-limits`, HTTP 200. |
| **Cashfree** | Yes, per endpoint | `[FACT]` See §1. Initiate Refund 100/min (Account), Create Order 200/min (Account), **Pay Order 100/min (IP)**. Headers on every response: `x-ratelimit-limit`, `x-ratelimit-remaining`, `x-ratelimit-retry` ("Number of seconds you will have to wait to make the next call"), `x-ratelimit-type` (`app_id` or `ip`). No standard `Retry-After`. Limit increases via the dashboard, "reviewed and approved within 1-2 business days". Source: `https://www.cashfree.com/docs/api-reference/payments/rate-limits.md`, HTTP 200. |
| **PayPal** | No, explicitly | `[FACT]` "While we do not publish a rate limiting policy". It "might temporarily rate limit if we identify traffic that appears to be abusive". Its refusal is `429 Unprocessable Entity - RATE_LIMIT_REACHED`. No `Retry-After`, no backoff guidance; the advice is to avoid polling and use webhooks. Page last updated 17 August 2026. Source: `https://developer.paypal.com/api/rest/reference/rate-limiting/`, HTTP 200. |
| **Razorpay** | Not found | `[FACT]` `https://razorpay.com/docs/api/rate-limits/` → HTTP 404. `https://razorpay.com/docs/api/` and `https://razorpay.com/docs/api/best-practices.md` both HTTP 200 and contain no numeric limit and no 429 guidance. `https://razorpay.com/docs/llms.txt` indexes no rate-limit page. `[OPEN]` Absence from the pages read is not proof that no limit exists. |

**Two findings worth carrying into the design.**

`[FACT]` **Cashfree keys "Pay Order" on IP, not on account** —
the one payer-facing action in its table is the one it limits by
address. This is direct provider precedent for IP-keying
PayFlow's hosted checkout, and it answers a question Phase 7G.18
left explicitly open: that report noted "the hosted checkout is
the surface where an address signal would be the right identity"
without a source. Now there is one.

`[FACT]` **Not one of the four providers uses the standard
`Retry-After` header.** Stripe uses a reason header, Cashfree
uses `x-ratelimit-retry`, PayPal documents none. PayFlow already
sends `Retry-After` in delay-seconds, which is the HTTP standard
and better than all four. No change proposed; recorded because it
means PayFlow's contract is not imitating anyone and cannot be
justified by appeal to provider practice.

### 2.5 What no source settles

`[OPEN]` No source read in 7G.18 or 7G.19 takes a position on:

- Whether an unauthenticated endpoint should be limited by a
  durable store or in process.
- Whether a rate-limit refusal may reveal that an identifier
  exists.
- Fail-open versus fail-closed when the limiter is unavailable.
- What a public checkout's limits should be in requests per
  minute.

Every number and every behaviour in §7–§10 is therefore `[REC]`.
Where a provider figure exists I anchor to it and say so.

---

## 3. Answers to the four Phase 7G.18 policy questions

You gave provisional decisions. I agree with three of them and
have one substantive addition. Evidence and trade-offs follow.

### 3.1 Fail-closed for refund operations — **agreed, and the cost is smaller than 7G.18 implied**

Your decision: keep fail-closed.

`[PAYFLOW]` There is an argument available now that Phase 7G.18
did not make, and it strengthens the decision: **the limiter and
the resource it protects share one PostgreSQL instance.** The
refund ledger, the reservation, the audit row and
`refund_throttle_attempts` are all in the same database. If the
limiter cannot write, the refund cannot be written either. So
for the dominant failure — the database being unreachable —
fail-open buys **nothing**: the request fails a few milliseconds
later regardless. Phase 7G.18 framed this as "a limiter outage
becomes a refund outage", which overstates the cost by implying
an otherwise-healthy system.

The residual risk is therefore not "database down". It is
**"limiter specifically broken while the database is healthy"** —
which is exactly the `.inline()` defect that made every refund
answer 503 in this phase's own development. That is a real risk
and it is a *configuration and privilege* risk, not an
availability one.

Trade-off, stated honestly: fail-closed converts a limiter
misconfiguration into a total refund outage. The mitigations are
the two gates Phase 7G.18 added
(`test_the_append_carries_no_returning_clause` on the compiled
SQL, `test_an_orm_insert_is_refused` on the privilege), the
privilege matrix assertions, and the
`refund_rate_limit_enabled` kill switch.

`[REC]` Keep fail-closed, and apply the same reasoning to every
surface in 7G.19 — because every one of them writes to the same
database (§10). `[REC]` Also add a readiness-probe assertion that
the limiter can perform one no-op count, so a privilege
regression shows up in `/health/ready` rather than as a wave of
503s. That is new work and it is listed in §12 as optional.

### 3.2 Keep 20/10/5/10 as configurable initial defaults — **agreed, now with one evidence anchor**

Your decision: keep them, as defaults and not as provider
requirements.

`[FACT]` There is now exactly one comparable published figure:
Cashfree's Initiate Refund, **100 per minute per account**.
PayFlow's `refund_org` is 20 per minute — **5× tighter**.
Stripe's generic per-endpoint default is 25 requests per second
(1,500 per minute), and it publishes nothing refund-specific.

So PayFlow is the strictest of everyone who publishes anything.

Trade-off: a merchant running a nightly refund batch will hit
20/min and will experience PayFlow as broken. The failure is
visible and recoverable — a 429 with `Retry-After` — but it is a
support call. The alternative error, starting too loose, is
undetectable until it is exploited.

`[REC]` Keep 20/10/5/10. They are the right shape for an
unproven platform with no merchant traffic to measure, and
raising a limit after a complaint is a configuration change,
while tightening one after an incident is an incident. Revisit
when there is real traffic, not before. `[OPEN]` What your
intended merchants actually need is still unknown to me; nothing
in the repository records an expected refund volume.

### 3.3 No shared store and no Redis yet — **agreed, and here is what it costs**

Your decision: do not introduce one yet.

`[PAYFLOW]` The consequence is precise and should be stated
plainly rather than left as an abstraction: **PayFlow has no
cross-tenant burst protection and 7G.19 will not add any.** Every
limit proposed below is per-tenant, per-credential, per-payment,
per-session or per-source-address. A thousand tenants each
staying inside their own ceiling can saturate the service
together, and nothing in the application will refuse them.

`[PAYFLOW]` There is a partial, honest exception worth knowing
about: a **per-source-address** bucket (§7.3) is not per-tenant.
It bounds one address across all tenants. It is not a global
limit — an attacker with a thousand addresses is unaffected — but
it is the first control in PayFlow that is not tenant-scoped.

Trade-off: the thing a shared store buys is a true global
ceiling, and the thing it costs is a new runtime dependency, a
new operational surface, and in a real deployment a paid managed
service. A global ceiling is also the control most naturally
provided by infrastructure — a reverse proxy, a WAF, or the
platform the service runs on — rather than by application code.

`[REC]` Hold. When a deployment target is chosen, revisit this as
an infrastructure decision rather than an application one.
Recorded as still-open in §13.

### 3.4 Investigate idempotent replay capacity separately — **agreed, and this is the one I want to add to**

Your decision: investigate separately; do not change behaviour
until the contract and tests are clear.

I agree, and the investigation has a sharper question than
Phase 7G.18 posed. 7G.18 framed it as a fairness question: should
a replay cost capacity? The sharper question is **what a caller
must do after a 429 on a request that may already have
succeeded.**

`[PAYFLOW]` The present behaviour, read from the code: the
limiter runs **before** the replay lookup, so a 429 is returned
without the system knowing whether that idempotency key already
has a refund behind it. The caller is told "too many requests"
and nothing about state. The documented recovery — resend with
the same key — is correct, and it consumes capacity each time it
is attempted. A caller that retries three times before succeeding
has spent four requests of its ceiling on one refund.

That is defensible and it is not free. The danger case: a caller
hits its ceiling, retries with backoff, and each retry is itself
refused, so the caller never learns the refund already completed.
`[PAYFLOW]` Bounded in practice — the window is 60 seconds and
`Retry-After` tells the caller exactly how long to wait — but it
means **a 429 is the one PayFlow response that leaves payment
state genuinely unknown to the caller.** No other refusal does
that: a 409 or 422 means nothing happened.

`[REC]` Keep the current behaviour for 7G.19 — moving the limiter
after the replay lookup would make it bypassable with one valid
key and one completed refund, which is worse. But treat this as a
documentation and contract defect to fix separately, as you said:
the API reference should state explicitly that a 429 does not
mean the operation did not happen, and that the correct recovery
is to wait `Retry-After` and resend the same key. `[REC]` Also
consider a read-only status path that is **not** limited by the
same bucket, so a caller can always discover the outcome of a key
it already sent. That is a design question with tenant-isolation
implications and belongs in its own phase, not in 7G.19.

---

## 4. Endpoint inventory

`[PAYFLOW]` Extracted programmatically from the route decorators
in `backend/app/api/*.py`, cross-checked against the router
registration in `backend/app/main.py`. Every row below was read
in this session.

Reachability note: `[PAYFLOW]` the checkout, dashboard, sandbox
and provider-backed payment routers are mounted **only** when
`app_env == "development"` and their feature flag is on; the
merchant API and credential routers are mounted only when
`app_env == "development"` and `merchant_api_credentials_enabled`
is on. Every handler re-checks its own gates. `[PAYFLOW]` Inbound
provider webhooks are **not** in this process at all — they run
in `app.verifier_main`.

### 4.1 Named in your brief for 7G.19

| Route | Auth | Tenant from | Idempotent? | Limited today |
|---|---|---|---|---|
| `POST /api/v1/merchant/payment-orders` | API key, scope `payments.create` | Credential's own org | **Yes** — `Idempotency-Key` header **required**, `^[A-Za-z0-9_-]{10,128}$` | **No** |
| `POST /api/v1/merchant/checkout-sessions` | API key, scope `payments.create` | Credential's own org | **No key at all** | **No** |
| `GET /checkout/{token}` | **None** — bearer token in the URL | Resolved from the token | Read-only, no write | **No** |
| `GET /checkout/{token}/status` | **None** | Resolved from the token | Read-only | **No** |
| `POST /checkout/{token}/pay` | **None** + per-session form token | Resolved from the token | **Yes** — one fixed key per session | **No** |
| Dashboard refund surface | — | — | — | **Does not exist** (§4.3) |

### 4.2 The rest of the attack surface, for G29's sake

| Route | Auth | Limited today |
|---|---|---|
| `POST /api/v1/merchant/payments/{id}/refunds` | API key | **Yes — Phase 7G.18** |
| `GET /api/v1/merchant/account`, `/payment-orders/{id}`, `/payments/{id}`, `/checkout-sessions/{id}`, `/refunds/{id}` | API key | No |
| `POST /api/v1/auth/login` | None | **Yes** — per-email and per-source, Phase 7G.10 |
| `POST /api/v1/auth/register` | None | **No** — and it sends an email (§13) |
| `POST /api/v1/auth/resend-verification` | None | Partly — `RESEND_COOLDOWN = 2 minutes`, per account |
| `POST /api/v1/auth/verify-email` | None | No |
| `POST /dashboard/{org}/payments`, `/payments/{id}/checkouts` | Session + CSRF | No |
| `POST /dashboard/{org}/api-keys`, `/rotate`, `/revoke` | Session + CSRF | No — but `MAX_ACTIVE_CREDENTIALS_PER_ORGANIZATION = 25` bounds the stock |
| `POST /api/v1/organizations/{org}/payment-orders` and the `payments` router | Session + CSRF | No |
| `GET /api/v1/health/live`, `/ready`, `/diagnostics` | None | No |

### 4.3 The dashboard refund surface does not exist

`[PAYFLOW]` **`backend/app/api/dashboard.py` contains zero
occurrences of the string "refund".** I checked by count, not by
reading for it. The dashboard's thirteen routes are: the root,
payments list, order creation, order detail, checkout creation,
checkouts list, API keys list, key create / rotate / revoke,
webhooks, and activity. There is no refund route, no refund form
and no refund view.

This is G32, which the readiness assessment already records as
open.

`[REC]` **7G.19 cannot rate-limit this surface, and should not
pretend to.** Writing a limiter for a route that does not exist
would produce untestable code and a false claim of coverage. The
honest options are:

1. **Reduce 7G.19's scope to the three surfaces that exist**, and
   specify the dashboard refund limits as a *requirement on
   G32* — so that whoever builds that surface inherits a
   written, reviewed control rather than deciding afresh.
   **Recommended.**
2. Build the dashboard refund surface first, in its own phase,
   then limit it.
3. Build both at once. Not recommended: it merges a product
   feature and a security control in one diff, and the control
   is the part that must be reviewable.

Option 1 is what §7–§12 below are written for. If you want
option 2 or 3, say so and I will re-plan.

---

## 5. Existing idempotency behaviour

`[PAYFLOW]` Read from the implementation this session. This
matters because idempotency is already a bound on abuse, and a
limiter should be sized against what is *not* already bounded.

### 5.1 `POST /merchant/payment-orders` — strongly idempotent

`Idempotency-Key` is a **required** header, length- and
pattern-validated at the edge. `payment_order_idempotency.py`
reserves the key, creates the order and marks the record complete
in **one transaction**; it never commits, never calls a provider
and never starts background work. A same-key-same-body retry
returns the original order with HTTP 200 instead of creating a
second one. A same-key-different-body retry is a 409.

**Residual abuse:** a caller using a **new** key each time
creates a new order each time. Each order writes an order row, an
idempotency record and an audit row. Nothing bounds the rate.

### 5.2 `POST /merchant/checkout-sessions` — not idempotent at all, and destructive on repeat

**There is no idempotency key on this endpoint.** `[PAYFLOW]` The
handler takes `payload`, `request`, `response`, `principal` and
`db` — no `Idempotency-Key` header, none optional.

Worse than merely unbounded: `create_checkout_session` calls
`_supersede_open_sessions`, which `UPDATE`s every open session on
the order to `cancelled` before inserting the new one. The
docstring states the intent plainly — a merchant asking for a
second link means the first should stop working, which is safer
than two live links for one amount. I agree with that design for
the *intended* use.

**Its abuse consequence is specific and it is the most
interesting finding in this inventory:** every call to this
endpoint **invalidates the checkout URL a payer may be looking at
right now**. A leaked API key can therefore deny a merchant's
customers the ability to pay, repeatedly and cheaply, without
moving any money and without tripping any existing control. Each
call also writes a session row and an audit row.

`[REC]` This makes the **per-order** bucket the important one on
this endpoint — not per-org and not per-credential. A legitimate
merchant re-mints a link for one order perhaps a handful of
times; an attacker re-mints it continuously.

### 5.3 `POST /checkout/{token}/pay` — idempotent per session, by construction

`[PAYFLOW]` The handler calls
`initiate_provider_payment(..., idempotency_key=attempt_idempotency_key(resolved.session_id))`.
`attempt_idempotency_key` derives **one fixed key from the session
id**, documented as "the one idempotency key a given checkout
session may use".

The consequence is strong and it should shape the limits:
`initiate_provider_payment` reserves under that key, commits, and
only then calls the provider. A completed key replays with **no
provider call**. An in-progress key raises
`InitiationRequiresReconciliation`. So **one checkout session can
cause at most one provider call, ever.** A payer hammering Pay,
or refreshing after paying, costs database reads and no provider
spend.

`[PAYFLOW]` The handler is also careful before that: a
non-payable session gets its receipt rendered rather than a
refusal — because a payer who refreshed after paying must not be
told their link is dead seconds after being charged.

**Residual abuse:** unbounded *requests*, each costing a token
lookup and several reads. Not unbounded *payments*.

### 5.4 Summary

| Endpoint | Provider calls bounded? | Writes bounded? | Rate bounded? |
|---|---|---|---|
| `POST /merchant/payment-orders` | n/a — calls none | No (new key ⇒ new order) | **No** |
| `POST /merchant/checkout-sessions` | n/a — calls none | **No**, and each call cancels a live link | **No** |
| `GET /checkout/{token}` | n/a | Writes nothing | **No** |
| `GET /checkout/{token}/status` | n/a | Writes nothing | **No** |
| `POST /checkout/{token}/pay` | **Yes — one per session** | Yes, by the same key | **No** |

---

## 6. Can the Phase 7G.18 limiter be reused?

The brief says to reuse it "where technically correct". The answer
is: for the authenticated surfaces yes, for the public checkout
only after the session resolves, and never before.

### 6.1 What blocks reuse on the public surface

`[PAYFLOW]` `refund_throttle_attempts.organization_id` is
`nullable=False`, and the table is under the `tenant_scope`
row-level security policy. The model's own docstring explains
why: a refund always has a tenant, established from the
authenticated principal before the limiter runs, so putting the
tenant on the row lets RLS confine limiter state exactly as it
confines refunds.

That property is correct and it is also the blocker. **A request
carrying an unresolvable checkout token has no organization.**
There is no value to put in a `NOT NULL` tenant column and no
tenant to bind for RLS. The table cannot hold the counter for a
request that has not yet named a tenant.

`[PAYFLOW]` Making `organization_id` nullable would be the wrong
fix and I am not proposing it: a NULL-tenant row cannot be
confined by a tenant policy, so it would put un-scoped rows in a
table whose entire security argument is that every row is scoped.

### 6.2 What is already reusable

`[PAYFLOW]` Three pieces carry over without modification:

- **`app/payments/refund_rate_policy.py` is pure and
  scope-agnostic.** `plan_refund_rate_limit(observations, rules=...)`
  takes observations and rules and returns a verdict. It has no
  database, no clock and no knowledge of refunds beyond its
  scope *names*. New scopes need no new arithmetic.
- **`_actor()` in `app/services/refunds.py` already maps both
  principal types** to a subject string: a `MerchantUserPrincipal`
  to `str(principal.user_id)`, an API credential to its
  `key_identifier`. The dashboard and the merchant API therefore
  need no new actor-subject logic.
- **The advisory-lock ordering argument** holds for any scope
  set, because it depends only on locks being taken in a fixed
  sorted order.

`[PAYFLOW]` One thing does **not** carry over for free: **both
throttle tables constrain `scope` with an enumerated
`CHECK (scope IN (...))`.** `refund_throttle_attempts` pins
`REFUND_RATE_SCOPES`; `login_throttle_attempts` pins its own two.
**So any new scope requires a migration on either table.** There
is no configuration-only path. That changes the shape of the
decision in §6.3: since a migration is unavoidable, the choice is
about naming and coupling, not about cost.

### 6.3 The architectural question this phase has to answer

The tenant boundary, not the surface, decides which table a
counter belongs in:

| | Tenant-scoped counters | Tenant-less counters |
|---|---|---|
| Table today | `refund_throttle_attempts` | `login_throttle_attempts` |
| Tenant column | `organization_id NOT NULL` | none |
| RLS | `tenant_scope` policy | none |
| Subject | stored in clear | HMAC'd, `login_throttle_secret`, domain-separated |
| Fits | order creation, checkout-session creation, dashboard, post-resolution checkout | pre-resolution checkout, by source address |

`[PAYFLOW]` The clear-versus-HMAC split is principled and already
documented: refund subjects are organization ids, attempt ids and
key identifiers, all of which are first-class columns elsewhere
in the schema, so hashing adds ceremony without secrecy. A source
address is personal data that a counter table has no business
holding in clear, which is why the login table HMACs it.

Both tables are **named for their first use**, and both names
become wrong the moment a second surface uses them.

`[REC]` **Rename both, in dedicated migrations, before adding
scopes:**

- `refund_throttle_attempts` → `request_throttle_attempts`
- `login_throttle_attempts` → `source_throttle_attempts`

This is the cheapest it will ever be: one surface uses each table
today, and five will use them after 7G.19. A rename touches the
Alembic migration pair, the RLS policy name, the index names, the
column grants, `scripts/ci_privilege_matrix.py`, the
tenant-isolation protected set, the model-metadata
classification, and the 23 + existing limiter tests. It is real
work and it is mechanical.

`[REC]` **Fallback if you would rather not rename:** add the new
scopes to the existing tables and accept that a scope called
`order_create` lives in a table called
`refund_throttle_attempts`. It works. It will mislead every
future reader, and it will make the privilege matrix read as
though refunds own counters they do not. I recommend against it,
but it is a legitimate call and it is faster.

**This is decision D1 in §12 and I will not pick it for you** —
it changes a shipped table's name, which is exactly the kind of
thing that needs your approval before it goes in a migration.

---

## 7. Threat model

`[PAYFLOW]` Measured facts are marked. Residual risk is stated
for every row, because a threat model with no residual column is
a sales document.

### 7.1 `POST /merchant/payment-orders`

| # | Threat | Proposed bound | Residual |
|---|---|---|---|
| O1 | Leaked key creates unbounded orders, inflating the order table, the idempotency table and the audit log | per-org and per-credential ceilings | A key creating orders at a plausible rate is indistinguishable from a busy merchant. Rate limiting is not detection |
| O2 | Audit-log flooding to bury a real event | the same ceilings | `[PAYFLOW]` the runtime cannot delete audit rows, so flooding cannot *erase* anything — it can only dilute |
| O3 | Reference-collision probing via `merchant_order_reference` 409s | a refusal bucket, as `refund_denied` does | A patient prober under the ceiling is not caught |

### 7.2 `POST /merchant/checkout-sessions`

| # | Threat | Proposed bound | Residual |
|---|---|---|---|
| C1 | **Link-invalidation denial of service.** Each call supersedes the open session, so repeated calls keep cancelling the URL the payer is holding (§5.2) | **per-order** ceiling, the tightest of the three | Even a few per minute make a payer's experience unreliable. The real fix is a decision about whether superseding should require intent — out of scope here, raised in §12 |
| C2 | Unbounded session and audit rows | per-org, per-credential | As O2 |
| C3 | Minting many live links across many orders to spray payment URLs | per-org | `[PAYFLOW]` each link is still bound to one order and one amount, so this is noise, not theft |

### 7.3 The public hosted checkout

This is the surface with no authenticated identity, and it is
where I am least willing to overstate what a limiter achieves.

| # | Threat | Proposed bound | Residual |
|---|---|---|---|
| H1 | Token enumeration against `GET /checkout/{token}` | per-source bucket on **unresolvable** tokens | `[PAYFLOW]` the token is `pf_cs_` + base64url of **32 CSPRNG bytes** = 256 bits, and only its SHA-256 is stored. Enumeration is not a credible path to a *valid* token. This bucket exists to bound **database read cost**, not to protect the secret. Stating otherwise would be security theatre |
| H2 | Status-poll amplification — a script hitting `/status` continuously | per-session and per-source ceilings, sized off the real poll (§8) | A distributed poll from many addresses is unaffected |
| H3 | **Carding / card cracking** (OAT-001, OAT-010): using the checkout as an oracle to test stolen card data | **Not meaningfully bounded by rate limiting, and this plan does not claim it is.** `[PAYFLOW]` one session ⇒ at most one provider call (§5.3), so testing N cards needs N sessions, and minting sessions needs an authenticated API key — which C1/C2 bound. The attacker PayFlow cannot stop this way is a **merchant abusing its own account** | `[FACT]` API6:2023's answer is device fingerprinting, human detection and non-human pattern analysis. PayFlow has none of these and 7G.19 proposes none. `[OPEN]` OWASP's own carding countermeasures are unread (§2.3). **This is a named, unclosed gap, not a solved problem** |
| H4 | Form-token grinding against `POST /pay` | per-session, per-source | `[PAYFLOW]` already bounded in effect: a stale form re-renders the page rather than initiating |
| H5 | A NAT'd office or a mobile carrier gateway sharing one address, so real payers collide in one bucket | **Accepted, not solved.** `[REC]` size the per-source bucket generously and keep the per-session bucket as the tight one | `[REC]` A per-source ceiling tight enough to stop an attacker is tight enough to break a shared-address payer. The per-session bucket is the one that should bind; the per-source bucket is a backstop |

`[PAYFLOW]` **A correctness constraint on any IP-keyed limit, and
it is load-bearing.** `app/api/auth.py` derives the client address
as `request.client.host`, never from a header. I grepped the whole
backend, `scripts/` and `.github/`: **there is no
`ProxyHeadersMiddleware`, no `forwarded_allow_ips` setting and no
`X-Forwarded-For` parsing anywhere.** `provider_webhooks.py`
states the reason in a comment — "X-Forwarded-For is
caller-supplied, so never consulted".

That is the right default, and it has a consequence that must be
written down before anyone deploys behind a load balancer:
**`request.client.host` behind a proxy is the proxy's address.**
Every payer would then share one bucket, and a per-source limit
would become an outage. `[REC]` The per-source buckets must
therefore ship with (a) a deployment note stating that a reverse
proxy requires trusted-proxy configuration before per-source
limits are meaningful, and (b) a metric that makes
single-bucket saturation visible. `[REC]` Do **not** add
`X-Forwarded-For` parsing in this phase: a spoofable limiter key
is worse than none, because it reads as coverage.

### 7.4 Interactions with the Phase 7G.18 control

`[PAYFLOW]` Two I checked rather than assumed:

- **Can minting credentials dilute the per-credential refund
  bucket?** `refund_actor` is 10/min per credential, so 25 keys
  would be 250/min — except `MAX_ACTIVE_CREDENTIALS_PER_ORGANIZATION = 25`
  caps the stock and `refund_org` caps the total at 20/min. **The
  org bucket is what defeats this.** It holds. Worth a permanent
  test, since it is currently an argument and not an assertion.
- **Can order or checkout limits interfere with refund limits?**
  No: separate scopes, separate subjects, separate buckets. The
  only shared resource is the table and the advisory-lock
  keyspace, and `lock_key` is domain-separated by scope name.

---

## 8. Expected legitimate traffic and retry behaviour

A limit set without this is a guess. `[PAYFLOW]` These are
measured from the product's own code.

### 8.1 The checkout poll is a measured number, not an estimate

`[PAYFLOW]` `backend/app/web/script.py` sets
`INTERVAL_MS = 2500` and `MAX_POLLS = 48`. So **one open checkout
page issues at most 24 requests per minute to
`/checkout/{token}/status`, for at most about two minutes, then
stops.** The script is documented as not polling forever and
`MAX_POLLS` bounds it.

`[REC]` Any per-session ceiling on `/status` **must exceed 24 per
minute** or the product breaks itself. A payer who reloads
mid-poll starts a second counter against the same session, so the
floor is really 48. **Proposed: 60 per minute per session** — 2.5×
the designed rate, which absorbs a reload and a slow network
without admitting a script.

This is the kind of number that is obvious in hindsight and
invisible without reading the client. A ceiling of 20 would have
been a plausible-looking guess that broke every checkout.

### 8.2 The other surfaces

| Surface | Legitimate shape | Anchor |
|---|---|---|
| Order creation | One per customer transaction. A busy small merchant: a few per minute. A batch importer: hundreds | `[FACT]` Cashfree 200/min; Stripe generic 25/s |
| Checkout-session creation | Normally **one per order**. Re-minting is an exception | `[PAYFLOW]` supersedes on repeat (§5.2) |
| Checkout page `GET` | One per payer, plus reloads | — |
| `POST /pay` | One per payer, plus refresh-after-pay | `[PAYFLOW]` already idempotent per session |
| Dashboard mutations | Human-paced: single digits per minute | `[PAYFLOW]` form posts, no automation |

### 8.3 Retry behaviour PayFlow already expects

`[PAYFLOW]` The merchant API's documented recovery is to resend
with the same idempotency key. `[FACT]` Stripe advises
"exponential backoff ... and add randomness". `[FACT]` Cashfree
publishes `x-ratelimit-retry` in seconds. PayFlow sends standard
`Retry-After` in delay-seconds, always at least 1.

`[REC]` Keep `Retry-After` on every new 429, with the same
floor-of-1 reasoning. `[REC]` State in the API reference that a
client should honour it rather than retry immediately, and — per
§3.4 — that a 429 does **not** imply the operation did not
happen.

---

## 9. Limiter placement and ordering

`[REC]` For authenticated surfaces, the Phase 7G.18 ordering
applies unchanged, for the same three reasons it was chosen:

```
authenticate -> scope -> authorize -> bind tenant -> RATE LIMIT
  -> idempotent replay lookup -> write -> (provider call)
```

- **After authorization**, because a limiter keyed on an
  organization the caller has not proved it may act for is itself
  a tenant-isolation hole: a caller could burn a known merchant's
  quota.
- **Before the replay lookup**, so a replay consumes capacity and
  the limiter is not bypassable with one valid key plus one
  completed operation.
- **Before any write and any provider call**, which makes "a
  throttled request writes nothing" structural rather than
  careful.

`[PAYFLOW]` **One trap, already paid for once.**
`enforce_refund_rate_limits` **commits**, which ends the
transaction `bind_tenant` was scoped to, so `request_refund`
re-binds immediately afterwards. Phase 7G.17 shipped a defect of
exactly this shape. **Every new call site must re-bind after the
limiter**, and `[REC]` this must be a test, not a comment:
Phase 7G.18 proved that documenting a trap precisely does not
prevent falling into it.

### 9.1 The public checkout needs two tiers

```
shape check -> PRE-RESOLUTION LIMIT (source)
  -> resolve token -> bind tenant -> POST-RESOLUTION LIMIT
  (session, org) -> read or initiate
```

`[PAYFLOW]` The shape check comes first and already exists:
`is_checkout_token` rejects a mis-shaped path segment "before any
database work", because "an unbounded or mis-shaped path segment
is not worth a query". The pre-resolution limit goes immediately
after it — the cheapest possible refusal first, then the
tenant-less counter, then resolution.

**The honest cost of the pre-resolution tier, stated before it is
built:** it writes a row for an unauthenticated request.
`[PAYFLOW]` `provider_webhooks.py` rejects that trade-off
explicitly for its own route: "a shared limiter would need a
datastore on the pre-authentication path, and a write there is
itself an amplification lever", and it accepts "workers ×
capacity" in a multi-process deployment instead, recorded in the
runbook rather than hidden.

`[PAYFLOW]` But `/auth/login` makes the **opposite** call and
ships it: `enforce_login_source_limit` writes a durable,
HMAC-fingerprinted row per attempt on a fully unauthenticated
route. So PayFlow already contains both answers, chosen per route
rather than as a rule.

`[REC]` Follow the login precedent for the checkout, because the
checkout is a payer-facing surface where a wrong refusal costs a
real payment, and a per-process limiter in a multi-worker
deployment would admit workers × capacity while reporting one
number. `[REC]` Bound the amplification it introduces by keeping
the pre-resolution write **only for unresolvable tokens** —
a resolvable token proceeds to the tenant-scoped tier and writes
there instead. An attacker with no valid token then pays one row
per attempt; a real payer never touches the tenant-less table at
all. **This asymmetry is the design, and it needs a test proving
a valid token writes no tenant-less row.**

---

## 10. Failure policy

`[REC]` **Fail closed on every surface in this phase**, for the
reason developed in §3.1 and not for the reason Phase 7G.18 gave.

`[PAYFLOW]` Every endpoint in scope writes to the same PostgreSQL
instance as its limiter. An order, a checkout session, a payment
attempt and their audit rows all live beside
`refund_throttle_attempts` and `login_throttle_attempts`. **If
the limiter cannot reach the database, neither can the operation
it guards.** Fail-open buys nothing against the dominant failure.

Two places where that reasoning needs care, stated rather than
glossed:

1. **The public checkout's read paths.** `GET /checkout/{token}`
   and `/status` are reads. `[REC]` A limiter failure should render
   the existing `_unavailable()` page — which the route already
   has for exactly this case — rather than a bare refusal. The
   payer sees the same thing they would see if the database were
   down, which is what is actually true.
2. **The asymmetric risk is misconfiguration, not outage.** A
   broken privilege or a missing `.inline()` takes the endpoint
   down while the database is healthy. `[REC]` Mitigate the same
   way 7G.18 did — a compiled-SQL assertion per new store call,
   a privilege-matrix assertion per new grant, and a kill switch
   per surface, defaulting **on**.

`[REC]` One kill switch per surface rather than one global one, so
an incident on the checkout does not require lifting protection
from the money-moving refund path.

### 10.1 Response contract per surface

`[PAYFLOW]` The surfaces answer in different media and a 429 must
match:

| Surface | On refusal |
|---|---|
| Merchant API (JSON) | `429` + `Retry-After`, body in the existing `CODES` shape, new code `rate_limited` reused. **The body must not name the bucket or its size** — that is the shape of the control |
| Hosted checkout (HTML) | A rendered page with a "try again shortly" message + `Retry-After`. **Not** a JSON error and **not** a bare 429, because the reader is a payer |
| `/checkout/{token}/status` (JSON) | `429` + `Retry-After`; the client script must treat it as "stop polling", not as a payment outcome |
| Dashboard (HTML) | The existing error-rendering path + `Retry-After` |

---

## 11. Proposed scopes and defaults

**All `[REC]`.** Anchored to a `[FACT]` where one exists; the rest
is judgement and labelled as such.

### 11.1 Tenant-scoped (the `request_throttle_attempts` table, §6.3)

| Scope | Subject | Window | Ceiling | Why this number |
|---|---|---|---|---|
| `order_create_org` | organization | 60s | **120** | `[FACT]` Cashfree 200/min for Create Order. Below it, deliberately |
| `order_create_actor` | key identifier or user id | 60s | **60** | Half the org ceiling, mirroring 7G.18's reasoning that the unit of compromise is a credential |
| `order_denied` | organization | 300s | **20** | Refusal bucket, mirroring `refund_denied` |
| `checkout_create_org` | organization | 60s | **120** | Tracks order creation; a session normally follows an order |
| `checkout_create_actor` | key identifier or user id | 60s | **60** | As above |
| `checkout_create_order` | order id | 60s | **5** | **The important one.** Bounds the link-invalidation attack (C1). A merchant re-minting one order's link more than five times a minute is not a use case I can construct |
| `checkout_session_request` | checkout session id | 60s | **60** | `[PAYFLOW]` 2.5× the measured 24/min poll (§8.1) |
| `dashboard_mutation_actor` | user id | 60s | **30** | Human-paced forms |

### 11.2 Tenant-less (the `source_throttle_attempts` table, §6.3)

| Scope | Subject | Window | Ceiling | Why |
|---|---|---|---|---|
| `checkout_source` | HMAC of normalized client address | 60s | **120** | `[FACT]` Cashfree keys Pay Order on IP at 100/min. Sized above it because PayFlow's figure covers page, status and pay together |
| `checkout_unresolved_source` | same | 300s | **30** | Unresolvable tokens only (§9.1). Bounds read cost, **not** token secrecy (H1) |

`[PAYFLOW]` Address normalization should reuse
`normalize_client_address`, which already groups IPv6 by /64 to
limit trivial bypass through temporary interface addresses, and
already refuses to treat Starlette's synthetic `testclient` host
as a real address outside development.

`[REC]` The HMAC must use a **new domain-separation string** —
the existing code already does this correctly, with
`"payflow.login.source.v1:"`, and a checkout string must differ so
a login fingerprint and a checkout fingerprint for the same
address cannot be correlated or cross-counted. **No new secret is
needed**; `login_throttle_secret` is reused, which is also why
renaming that table (§6.3) matters for legibility.

### 11.3 Configuration

`[REC]` Follow the Phase 7G.18 convention exactly, because it
already prevents a class of bug: settings named
`f"{scope}_rate_window_seconds"` and `f"{scope}_rate_ceiling"`,
read by a `rules_from_settings` equivalent, so a scope and its
settings cannot drift apart. Per-surface enable flags default
**on**, for 7G.18's reason: a limiter that is off by default is an
endpoint running unmetered.

---

## 12. Tests required

`[REC]` Permanent tests, no sleeps, deterministic. Phase 7G.18's
structure worked and found two real defects, so it is reused.

**Offline, pure policy** — new scopes in the existing
`test_refund_rate_policy.py` pattern:

1. The rule order is the scope order (7G.18's defect: rule order
   drives lock order and the reported bucket).
2. Exactly at the ceiling is allowed; one past it is refused.
3. A ceiling of 1 permits exactly one (7G.18's off-by-one).
4. `Retry-After` arithmetic for every new window.
5. Three-way vocabulary pin per table: policy scopes == model
   `SCOPES` == migration CHECK.

**Against real PostgreSQL** — privilege and isolation:

6. The runtime cannot `UPDATE`, `DELETE` or `TRUNCATE` any
   throttle table, and cannot read `id`.
7. **Every new store `INSERT` compiles without a `RETURNING`
   clause** — the assertion that would have caught the defect
   that made every refund 503.
8. An ORM `db.add()` insert is refused.
9. `occurred_at` cannot be written by the runtime, so a request
   cannot be backdated out of its window.
10. One tenant cannot fill another's bucket.
11. An unbound session sees no rows; a wrong-tenant session sees
    none.
12. **A valid checkout token writes no row to the tenant-less
    table** — the §9.1 asymmetry.
13. Two concurrent workers on two real connections admit exactly
    one at a ceiling of 1, and both are counted.
14. **The tenant is re-bound after the limiter's commit** — the
    §9 trap, as an assertion rather than a comment.

**Over real HTTP, through the ASGI app** — the 7G.17A pattern,
real API keys issued through the real dashboard form:

15. A ceiling of N permits exactly N, via a deterministic
    bucket-filling helper rather than timing.
16. A throttled request **creates no order, no checkout session
    and no audit row**, and calls no provider.
17. **A throttled `checkout-sessions` call does not supersede the
    open session** — the C1 threat, asserted on the live link
    still working.
18. 429 carries `Retry-After` ≥ 1 and **does not name the bucket
    or its size**.
19. The hosted checkout returns an HTML page, not JSON, when
    throttled.
20. `/status` can be polled at the product's real cadence —
    24/min — **without** being throttled. The test that stops a
    future tightening from breaking checkout.
21. A rate-limited request and an authorization failure remain
    indistinguishable where 7G.17A established they must be.
22. The limiter runs **after** authorization: an unauthorized
    caller cannot consume another tenant's quota.
23. `MAX_ACTIVE_CREDENTIALS_PER_ORGANIZATION` keys cannot exceed
    the org ceiling (§7.4), as an assertion rather than an
    argument.

**Gates, unchanged and not negotiable:** 14/14 pipeline, suite
gate equality, negative controls, secret scan, privilege matrix
before and after a full downgrade/upgrade cycle. **`ci/known_failures.txt`
is not to be edited, extended or reclassified.** Any new test
module must register its `PAYFLOW_*_TEST_DB` selector in
`.github/workflows/backend-ci.yml`, because
`test_every_declared_selector_is_set_in_ci` fails a module whose
selector the workflow does not set.

---

## 13. Remaining G29 scope after 7G.19

`[PAYFLOW]` Stated so that G29 is never reported as closed while
any of this is true.

**Covered after this phase, if the plan is executed as written:**
the refund endpoint (7G.18), order creation, checkout-session
creation, the hosted checkout's three routes, and dashboard
mutations.

**Still not covered:**

| Surface | Why it is still open |
|---|---|
| **Global cross-tenant burst** | Needs state outside the tenant policy — a shared store, a new dependency, your §3.3 decision. The per-source bucket is the nearest thing and it is not a global limit |
| **The dashboard refund surface** | **Does not exist** (§4.3). This is G32. 7G.19 specifies its limits as a requirement; it cannot test them |
| `POST /api/v1/auth/register` | `[PAYFLOW]` No throttle of any kind, and it sends a verification email. Unbounded account creation and unbounded outbound email. `[FACT]` API4:2023 lists "Configure spending limits for all service providers/API integrations". **Recommend a per-source limit in a follow-up phase** |
| `POST /api/v1/auth/verify-email` | No limit; a token-verification endpoint with no attempt bound |
| Merchant API **read** endpoints | Five GETs, unlimited. Cheap individually; unbounded in aggregate |
| The session-authenticated `payment_orders` and `payments` routers | Unlimited. Older surfaces, same abuse shape as the merchant API |
| API key issue / rotate / revoke | Rate-unlimited; stock bounded at 25 active |
| `/health/*` | Unauthenticated and unlimited. `/diagnostics` deserves a look of its own |
| **Carding via the hosted checkout (H3)** | Rate limiting does not address it. `[FACT]` API6:2023's answer is anti-automation — device fingerprinting, human detection, non-human pattern analysis — none of which PayFlow has. `[OPEN]` OWASP's own carding countermeasures are unread (§2.3) |

`[REC]` After 7G.19, G29 should read **"OPEN — narrowed to the
surfaces listed"**, not closed. Its title refers to "any merchant
surface" and that will still be accurate.

---

## 14. What 7G.19 will deliberately not do

- **No Redis and no new dependency.** §3.3.
- **No global cross-tenant limit.** §3.3, §13.
- **No `X-Forwarded-For` parsing.** §7.3 — a spoofable limiter
  key reads as coverage and is worse than none.
- **No CAPTCHA, device fingerprinting or bot detection.** §7.3
  H3. These are API6:2023's mechanisms, they are a product
  decision with a payer-experience cost, and half-building one is
  worse than naming the gap.
- **No change to the superseding behaviour** of checkout-session
  creation. It is correct for its intended use; the abuse case is
  bounded with a limiter instead. Whether superseding should
  require explicit intent is a product question (§12 / D4).
- **No change to idempotency, settlement or reconciliation
  semantics**, and no change to the stored refunded-total design.
- **No change to `ci/known_failures.txt`.**
- **No dashboard refund surface.** That is G32.
- **No claim that G29 is closed.**

---

## 15. Decisions needed before implementation

> **ALL RESOLVED by the product owner, 2026-11-30.** Recorded here
> as given, because the implementation is bound by them:
>
> - **D1 — APPROVED.** Rename both tables. Additive migrations;
>   preserve data, RLS, grants, indexes and constraints.
> - **D2 — APPROVED.** Cover only the surfaces that exist:
>   `POST /payment-orders`, `POST /checkout-sessions`, and the
>   existing hosted-checkout routes. **No dashboard refund
>   routes.**
> - **D3 — APPROVED and done.** Step A, its own commit.
> - **D4 — APPROVED, with conditions.** Replacing an active
>   checkout session now requires **explicit, auditable intent**;
>   a conflicting replacement must **not** silently invalidate the
>   payer's current link; same key + same payload must replay
>   safely; and the API compatibility impact must be documented
>   and the state transition tested **before** the behaviour
>   changes. This turns §7.2 C1 from a mitigated threat into a
>   closed one and is the largest change in the phase. See §17.
> - **D5 — APPROVED, with one amendment.** Ceilings as proposed,
>   **except** that checkout polling must not be blocked at the
>   measured 24/min and the initial configurable ceiling must be
>   **at least 30/min**. §11.1 is updated accordingly.
> - **D6 — CONDITIONAL.** Add a protected readiness signal **only
>   if** it fits the existing operational architecture without
>   exposing internal details.
>
> Standing instruction: if any approved decision conflicts with
> the actual code or with migration safety, **stop and report the
> conflict rather than improvising.**

**D1 — Rename the throttle tables, or not? (§6.3)** Any new scope
needs a migration either way, so this is about naming, not cost.
`[REC]` rename `refund_throttle_attempts` →
`request_throttle_attempts` and `login_throttle_attempts` →
`source_throttle_attempts`, in dedicated migrations before the
feature work. It touches the privilege matrix, RLS policy names,
the protected-table set and existing tests. **Renaming a shipped
table needs your approval and I will not do it unasked.**

**D2 — 7G.19's scope given that the dashboard refund surface does
not exist (§4.3).** `[REC]` Reduce to the three surfaces that
exist and specify the dashboard refund limits as a written
requirement on G32.

**D3 — Correct the Cashfree claim in a separate commit (§1).**
**APPROVED AND DONE.** Phase 7G.19 Step A. Three files, four
places, documentation-only, in a commit of its own ahead of any
implementation.

**D4 — Should superseding an open checkout session require
explicit intent? (§5.2, §7.2 C1)** Out of 7G.19's scope and
raised because the limiter is a mitigation for it rather than a
fix. A product decision.

**D5 — The proposed ceilings in §11.** `[REC]` as listed, with
two I would defend hardest: `checkout_create_order` at 5/min
because it is the only bound on link invalidation, and
`checkout_session_request` at 60/min because `[PAYFLOW]` anything
at or below 24 breaks the product's own poll.

**D6 — Optional: a limiter readiness probe (§3.1).** Would turn a
privilege regression into a failed `/health/ready` instead of a
wave of 503s. New work, not required by the brief.

---

## 16. Readiness

| Gate | Status |
|---|---|
| **G29** — rate limiting on any merchant surface | **OPEN** — refund endpoint covered by 7G.18; this document plans four more and names what stays uncovered |
| **G31** — pending refund settlement wiring | **OPEN** |
| **G32** — merchant dashboard refund workflow | **OPEN** — and now measured: the surface does not exist (§4.3) |
| **Phase 7G.7** — production readiness | **NO-GO** |

This is a plan. No code has been written, no migration exists, no
test has been added and nothing has been committed. **PayFlow is
not production-ready and this document does not move it closer to
being so** — it records one correction to a committed claim,
answers four open policy questions, and specifies work that has
not been done.
