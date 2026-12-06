# Phase 7G.25 — Research and Plan

## G29 abuse-protection closure & payment gateway security hardening

**Status: RESEARCH ONLY. No implementation code in this document.
G29 and G30 remain OPEN. This is not production approval.**

Claims are tagged throughout, the convention this project has used
since `PHASE_7G_19_RESEARCH_AND_PLAN.md`:

- `[FACT]` — supported by a cited source, with URL and access
  date. Access date for every `[FACT]` below is **2026-12-07**
  unless stated otherwise.
- `[PAYFLOW]` — measured by reading this repository in this
  session.
- `[REC]` — a recommendation. Judgement, not a finding.
- `[OPEN]` — not established. No source, no measurement.

**A limitation that applies to this entire document, stated up
front rather than buried:** this research pass had `WebSearch`
available but **no page-fetch tool** (`WebFetch`) and no ability to
delegate to a fetch-capable agent. Every `[FACT]` below is therefore
grounded in a search engine's **result snippets** of the cited page,
not a full, independently-rendered read of that page's complete
text. Phase 7G.19's own research note (`PHASE_7G_19_RESEARCH_AND_PLAN.md`)
had a real page-fetch tool and could quote exact tables and confirm
HTTP status codes; this note cannot and does not claim to. Where a
snippet directly quotes the source page, that quote is reproduced
verbatim and attributed. Where a conclusion required reading more
of a page than a snippet showed, it is marked `[OPEN]` instead of
guessed. **Treat every numeric limit below with lower confidence
than Phase 7G.19's own anchors, which were independently re-fetched
before being relied on.**

---

## 1. Grounding in PayFlow's current state

`[PAYFLOW]` Read directly in this session before any external
research, so the comparison below is against what the code actually
does, not a description of it:

- `backend/app/services/surface_throttle.py` — the enforcement
  layer. Tenant-scoped buckets commit through `_enforce_tenant_scoped`,
  which takes `pg_advisory_xact_lock` in the fixed sorted order of
  `TENANT_SCOPES`, observes and records against
  `request_throttle_attempts`, and fails closed on `SQLAlchemyError`.
  Tenant-less buckets (`_enforce_source_scoped`) do the same against
  `source_throttle_attempts`, keyed by an HMAC'd client-address
  fingerprint rather than a tenant.
- `backend/app/payments/rate_scopes.py` — the closed scope
  vocabulary. Thirteen tenant-scoped scopes across refunds, order
  creation, checkout-session creation, checkout-session requests,
  merchant reads, and the dashboard's refund-synchronize route; five
  tenant-less scopes across login and three identity routes plus two
  checkout-source buckets.
- `backend/app/payments/surface_rate_policy.py` — defaults and
  settings-name derivation (`f"{scope}_rate_window_seconds"` /
  `f"{scope}_rate_ceiling"`), reusing the pure arithmetic in
  `refund_rate_policy.plan_refund_rate_limit`.
- `docs/security/PHASE_7G_18_RATE_LIMITING_REPORT.md` and
  `PHASE_7G_19_RESEARCH_AND_PLAN.md` — the design history. 7G.18
  built the engine for refunds; 7G.19 generalised it to order
  creation, checkout-session creation and the hosted checkout, and
  answered the shared-store question once already (§3.3 of that
  note: "Hold. When a deployment target is chosen, revisit this as
  an infrastructure decision rather than an application one.").
  7G.21 added merchant reads and identity routes; 7G.24 added the
  dashboard's refund-synchronize route.
- `docs/DEPLOYMENT_RUNBOOK.md` — states plainly, in its last line
  on the dashboard/checkout section: **"No rate limit to tune.
  There is none; see gap G29."** Its webhook-ingestion section
  records a *different*, already-shipped answer for one route: the
  webhook token-bucket is explicitly **per-process** — "Rate
  limiting is per process. The route's token bucket lives in
  process memory, so a deployment with N workers permits up to N x
  capacity... the intended answer is a limit at the proxy."
- `README.md` — `infra/` is listed as an empty directory, and
  "Deployment and infrastructure" is listed under "What is
  planned" with nothing built. `[PAYFLOW]` There is no Redis, no
  message broker, no cache and no reverse proxy anywhere in this
  repository. The only datastore of any kind is PostgreSQL.

`[PAYFLOW]` Four prior phases (7G.18, 7G.19, 7G.21, 7G.24) have each
independently reaffirmed the same decision: no shared store for
global cross-tenant burst protection, because it is new
infrastructure and a product-owner decision, not an application
one. This phase's job is to test whether that remains the right
call with real evidence, not to repeat the reasoning a fifth time
unexamined.

---

## 2. Repositories reviewed

### 2.1 `github.com/juspay/hyperswitch`

`[FACT]` Apache 2.0. Source: the project's own README and docs state
"This product is licensed under the Apache 2.0 License." Multiple
independent search results agree; I did not open the `LICENSE` file
byte-for-byte (no fetch tool), so this is a snippet-level
confirmation, not a file read.

`[FACT]` **Rate limiting.** Hyperswitch's API reference states a
flat, platform-wide default: *"the default rate limit for all
Hyperswitch APIs is 80 requests per second"*, with merchants
exceeding it receiving `429` errors, and higher limits available on
request. Source: `https://api-reference.hyperswitch.io/essentials/rate_limit`.
The same page distinguishes a `429` caused by **rate limiting** from
a different `429`-adjacent condition it calls "API locking," which
it says is unrelated to request volume — `[OPEN]` I could not
determine what "API locking" actually guards from the snippet
alone.

`[OPEN]` **How is it implemented?** Not established. Search results
show the `router` crate workspace includes a `redis_interface`
crate ("A user-friendly interface to Redis"), which is used
elsewhere in Hyperswitch (e.g. caching, distributed locking), but no
search result confirmed that the 80 req/s limit specifically is
enforced through Redis rather than, say, an API-gateway layer in
front of the service. **This is the single most important
unanswered question for this phase's §5 decision, and I am not
claiming an answer I do not have.** `[REC]` If a later phase needs
certainty here, it requires a page-fetch tool or a clone of the
`router` crate's source — out of this session's reach.

`[FACT]` **Webhooks.** The official integration guide
(`docs.hyperswitch.io/integration-guide/webhooks`) distinguishes
incoming webhooks (connector → Hyperswitch) from outgoing ones
(Hyperswitch → merchant), and states that a connector's declared
"webhook flows" are informational only — Hyperswitch does not use
them to accept or reject a callback. `[OPEN]` A third-party guide
(Hookdeck) states outgoing webhooks get "16 retries over roughly 24
hours" with no ordering guarantee; I could not confirm this figure
against Hyperswitch's own docs in this session, so it is not relied
on below.

`[FACT]` **Reconciliation.** The official recon-product docs
describe a three-way reconciliation between merchant, PSP and bank
data, with a "secondary status" column specific to the three-way
case, and describe exceptions as kept "beside the underlying
staging entry or transaction" rather than in a separate unexplained
bucket. Source: `docs.hyperswitch.io/other-features/payments-modules/reconciliation-product/how-reconciliation-works`
and sibling pages.

**What PayFlow can learn:** a flat, platform-wide numeric ceiling
(not per-tenant, not per-route) is a real, shipped design in a
production payment orchestrator of comparable scope to PayFlow's
stated direction. It is evidence that a global ceiling is a
normal, expected control for this class of system — which weighs
*for* eventually closing PayFlow's "global cross-tenant burst
protection" item, not against it. It does **not** by itself tell
PayFlow whether to build that ceiling on Postgres, Redis or an edge
layer, because Hyperswitch's own mechanism is unconfirmed.

**What PayFlow should not copy:** nothing here is copyable code —
this was documentation and architecture research only, never a
code read of the `router` crate. Do not infer from "Hyperswitch has
a `redis_interface` crate" that Redis is required to build a global
limit; it is evidence that one well-regarded project uses Redis
*somewhere*, not evidence of what specifically backs its rate
limiter.

### 2.2 Cashfree and Razorpay — no relevant reference-architecture repository found

`[PAYFLOW]`/`[FACT]` Both are GitHub *organizations*, not single
repositories, as the brief's own phrasing ("github.com/cashfree",
"github.com/razorpay") anticipates. I inspected their public
repository listings via search rather than browsing the org pages
directly (no fetch tool).

`[FACT]` Cashfree's org (`github.com/cashfree`, ~76 repositories per
search results) consists entirely of **client SDKs and integration
kits** — `cashfree-pg-sdk-php`, `cashfree-pg-sdk-nodejs`, payout and
verification-suite SDKs, Laravel/Node integration-kit samples. None
of these is a server-side reference implementation; none plausibly
contains rate-limiting or anti-carding *architecture* to learn from,
because an SDK's job is to call Cashfree's API, not to decide how
Cashfree itself throttles or screens requests.

`[FACT]` Razorpay's org is the same shape: `razorpay-php` (MIT,
confirmed via the package's own README and Packagist listing) and
`razorpay-node` (MIT, per its npm listing) are both client
libraries. Razorpay also publishes an open-source index at
`opensource.razorpay.com`, but search results did not surface a
server-side payments-platform repository there either.

**Conclusion, as the brief's own instruction anticipates
("if nothing relevant exists, say so"):** neither provider publishes
a reference backend architecture to learn abuse-protection patterns
from. **What is actually useful from these two is their published
documentation** (rate-limit numbers, webhook signature schemes, and
fraud-prevention guidance), covered in §3 below, not their GitHub
repositories. I did not expand the repository search to unrelated
third parties for either provider, per the brief's instruction not
to go on a wide tangent.

### 2.3 `github.com/killbill/killbill`

`[FACT]` Apache License 2.0, confirmed from the project's own README
("completely open-source under the Apache Licence 2.0 license") and
corroborated by an independent third-party catalog (ecosyste.ms).
Actively maintained — the org publishes a separate
`killbill-platform` repository and provider plugins (e.g. a Stripe
plugin), consistent with ongoing development, though I did not
retrieve a specific recent commit date.

`[OPEN]` No search result described Kill Bill's rate-limiting or
abuse-protection design specifically. Its documented strength is
subscription billing and a payment state machine with pluggable
gateway routing — adjacent to PayFlow's payment-state-machine work
(`app/payments/state_machine.py`), but not informative for G29.

**What PayFlow can learn:** nothing specific surfaced for this
phase's scope. Recorded for completeness, as the brief requires,
rather than omitted because it was unhelpful.

**What PayFlow should not copy:** nothing was read closely enough
to copy, and Kill Bill's billing-subscription domain differs enough
from PayFlow's orchestration-only model that wholesale architecture
adoption would be a mismatch regardless.

### 2.4 `github.com/moov-io/achgateway`

`[FACT]` Apache License 2.0, confirmed via the Go package page's
license badge and the ecosyste.ms listing (`apache-2.0`).

`[FACT]` Described, in its own ecosystem, as "a payment gateway
enabling automated ACH operations in a distributed and fault
tolerant way," event-driven, and explicitly run in production at
Moov (`moov-io/ach`'s own README: "Moov built moov-io/achgateway and
runs it in production"). It is inspired by an earlier Moov project,
`paygate`.

`[OPEN]` No search result described `achgateway`'s rate-limiting or
abuse-protection mechanisms. ACH is a batch-file-based rail with a
very different abuse surface from card-present-style checkout
carding (no real-time card authorization oracle to probe), so this
repository's relevance to G29's card-testing item specifically is
low regardless.

**What PayFlow can learn:** its "distributed and fault tolerant"
framing for file-based batch processing is not directly transferable
to PayFlow's synchronous checkout flow. Recorded for completeness.

### 2.5 `github.com/adyen-examples/adyen-node-online-payments`

`[FACT]` MIT License, per the repository's own README and
independent confirmation from `awesome.ecosyste.ms`
(`Owner: adyen-examples; License: mit`). Adyen's own documentation
site links to this organization's repositories as its official
sample integrations.

`[OPEN]` I did not retrieve the sample's actual source files (no
fetch tool), so I cannot report what abuse-protection code, if any,
the sample itself contains. Adyen's own explicit statement
elsewhere (its docs) is that this class of sample demonstrates
*integration*, not production hardening — consistent with this
phase's own instruction not to assume a sample app is
production-ready.

**What PayFlow should not copy:** nothing — no code was read.

### 2.6 `github.com/stripe-samples`

`[OPEN]` Search did not surface a specific `stripe-samples`
repository dedicated to card-testing prevention or rate limiting.
Stripe's own **documentation** (not a sample repo) is the
substantive source here and is covered in §3.4. I did not expand
into Stripe's dozens of other `stripe-samples` repositories
individually, since none was named as relevant by search and the
brief does not ask for an exhaustive sweep of that organization.

---

## 3. Official documentation reviewed

### 3.1 Cashfree

`[FACT]` **Rate limits.** The primary page
(`https://www.cashfree.com/docs/api-reference/payments/rate-limits.md`,
re-checked this session) and a sibling page
(`https://www.cashfree.com/docs/payments/online/resources/rate-limits`)
both describe per-minute, per-endpoint limits, consistent with what
Phase 7G.19 recorded on 2026-11-30: Create Order 200/min, Get Order
400/min, Get Payments 100/min, **Pay Order 100/min keyed on IP**,
Get Settlements and Get Refund 30/min. `[OPEN]` A third-party mirror
domain (`telr-docs.cashfree.com`) showed materially *lower* numbers
for the same endpoints (e.g. Get Order 60/min, Pay Order 30/min).
I cannot resolve this discrepancy without a direct, dated fetch of
the canonical page's current table — which Phase 7G.19 had and this
session did not re-verify with the same confidence. **Treat the
200/400/100/100/30 figures as last confirmed 2026-11-30 by a session
with a real fetch tool, not freshly reconfirmed today.**

`[FACT]` Response headers include `x-ratelimit-limit`,
`x-ratelimit-remaining`, `x-ratelimit-retry` (seconds to wait), and
`x-ratelimit-type` (`app_id` or `ip`) — matching Phase 7G.19's
record exactly. Limit increases go through the merchant dashboard
and are "reviewed and approved within 1-2 business days."

`[FACT]` **Webhook signatures.** Cashfree's Payment Gateway
webhooks use HMAC-SHA256 over `timestamp + raw_body` (no
separator), delivered in `x-webhook-signature` (base64) with
`x-webhook-timestamp`. Source:
`https://www.cashfree.com/docs/payments/online/webhooks/signature-verification.md`
and the security checklist page. The checklist explicitly
recommends validating that timestamp "to prevent replay attacks
(recommended window: 5 minutes)" and states plainly: "Always use
the raw request body for signature computation. Don't modify,
parse, or reformat the payload before verification." `[PAYFLOW]`
This matches PayFlow's own existing webhook-verifier design exactly
in spirit — `app.verifier_main` reads the body as bytes and signs
over the exact received bytes before any JSON decode — so no change
is indicated here. This is a confirmation of an existing PayFlow
decision, not a new finding.

`[OPEN]` The unit of `x-webhook-timestamp` (seconds vs.
milliseconds) was not confirmed in the snippets available. Not
relevant to this phase's G29 scope, which does not touch webhook
signature verification; noted only because it surfaced during
research.

### 3.2 Razorpay

`[FACT]` **Rate limiting.** Razorpay's own error reference
describes a `429 Too many requests` response as "Your integration
has exceeded the allowed API request rate limit within a given time
window," with the stated remedy being exponential backoff and
retry, and a path to request a higher limit through support,
"reviewed case-by-case." `[OPEN]` I could not retrieve the specific
numeric limits from `razorpay.com/docs/api/understand`'s Rate
Limits section — the search snippet showed only the page's table of
contents. Unlike Cashfree, Razorpay does not appear to publish
per-endpoint numbers in a page a search snippet surfaced; this is
consistent with Phase 7G.19's own finding ("Razorpay — Not found...
Absence from the pages read is not proof that no limit exists").

`[FACT]` **Webhook signatures.** HMAC-SHA256 over the raw request
body, keyed by a webhook secret distinct from the API key secret,
delivered in `X-Razorpay-Signature`. Razorpay's own SDKs expose a
verification helper (e.g. `utility.verifyWebhookSignature`).
`[OPEN]` The official idempotency/deduplication guidance on the
`validate-test` page was not retrievable at snippet depth; a
third-party (non-Razorpay) guide recommends deduplicating by event
ID inside a transaction, which is sound general practice but is not
attributed to Razorpay's own docs here.

`[FACT]` **Card-testing / fraud guidance, from Razorpay's own
blog** (marketing/educational content, not a formal spec, and
flagged as such): Razorpay explicitly names "a burst of small-value
attempts or repeated failures within a time window" as a card-testing
signal, and gives a concrete illustrative figure — "300 small-value
card attempts reaching your checkout in four minutes." Critically,
it also states a boundary PayFlow should respect: **"Use
gateway-provided instrument identifiers and supported device
signals for velocity analysis. Do not collect raw card numbers or
CVV for this purpose."** Source: Razorpay blog posts surfaced via
search (`razorpay.com/blog/...`), cross-referenced against
`razorpay.com/blog/payment-gateways-reduce-fraud-risk/` and a
related post. This is the single most directly actionable finding
in this research note for §4 below: it names "repeated failures
within a time window," which PayFlow already has the data to
measure (declined `payment_attempts` per checkout session or
source), without needing any new sensitive-data collection.

**License note:** both official SDKs (`razorpay-php`, `razorpay-node`)
are MIT per §2.2; not relevant to the documentation findings above,
which are not code.

### 3.3 Hyperswitch documentation

Covered in §2.1 (repository and docs are the same project). The
one addition here: the **payment suite / orchestration guide**
lists "managing retries and failover" as a named orchestration
step distinct from rate limiting — i.e. Hyperswitch treats
connector-retry policy and request-rate policy as two separate
concerns, which matches PayFlow's own existing separation (the
sandbox adapter's retry/outage behaviour is unrelated to
`surface_throttle.py`).

### 3.4 Stripe — card-testing prevention

`[FACT]` Stripe's support/docs pages
(`docs.stripe.com/disputes/prevention/card-testing`,
`support.stripe.com/questions/how-do-i-prevent-card-testing-attacks`)
recommend, in combination: (a) Stripe Checkout/Payment Element's
built-in, automated CAPTCHA-based protection — opting out requires
contacting Stripe support; (b) supplying rich signals (IP address,
customer email, name, billing address) to improve Stripe's own
card-testing models; (c) for a custom integration, rate-limiting
customer creation by IP address, combined with CAPTCHA and
login/session validation; (d) Stripe's own platform-side defence:
"Stripe introduced dozens of new rate limiters, which cap the
number of requests the Stripe API will process in a short period of
time" (Stripe newsroom, `stripe.com/newsroom/news/card-testing-surge`).

`[PAYFLOW]` PayFlow is a payment **orchestrator**, not the card-data
holder — it never sees a raw PAN (confirmed by this project's own
long-standing invariant, `DELIVERY_PLAN.md` item 3, "Never store
sensitive card credentials," unchanged by this phase). Stripe's
CAPTCHA/device-signal advice targets a party that renders the
card-entry form; **Cashfree's and Razorpay's sandbox-style
integration model in PayFlow routes the payer to the provider's own
hosted page or SDK for card entry in a real deployment**, so a
captcha on PayFlow's own checkout page would sit in front of the
wrong step for the threat it is meant to stop, unless PayFlow's own
checkout page is itself the thing an attacker is probing (which it
is, per the existing `checkout_source`/`checkout_create_order`
buckets — see §4).

`[REC]` The directly transferable piece is (c) and Razorpay's
decline-velocity framing together: **rate-limit repeated attempts,
and separately watch the rate of declines**, not just the rate of
requests. PayFlow already does the former (§4 below); it does not
yet do the latter at the checkout layer specifically, though
`refund_denied`/`order_denied` already apply the same pattern to
other surfaces.

### 3.5 Adyen — risk management / velocity rules

`[FACT]` Adyen's RevenueProtect documentation describes velocity
rules as checks on "the number of transactions a shopper has
attempted in a given time," configurable per card number, email
address, IP address and shipping address, scoped **per merchant
account** (not aggregated across a company's accounts). Adyen
explicitly cautions against over-weighting them: "It is not
recommended to assign a very high scoring to Velocity rules as the
risk of blocking genuine shoppers is higher." Source:
`docs.adyen.com/risk-management/configure-manual-risk/standard-risk-rules/`
and `help.adyen.com/knowledge/risk/risk-profiles/how-do-i-manage-velocity-rules`.

**What PayFlow can learn:** the "scored, not absolute" framing —
velocity is a *signal into a decision*, not itself a hard block —
and the caution about false positives from shared infrastructure
(a NAT, a shared card) are consistent with what Phase 7G.19 already
recorded for PayFlow's own IP-keyed buckets (§7.3 H5 of that note:
"A per-source ceiling tight enough to stop an attacker is tight
enough to break a shared-address payer"). No new PayFlow mechanism
is implied beyond what already exists; this corroborates rather
than changes the existing design philosophy.

**What PayFlow should not copy:** a scored risk engine with
per-rule weighting is a materially larger system than anything this
phase's "highest-impact verified gaps, implemented in a coherent
batch" instruction licenses. Not proposed.

### 3.6 OWASP

`[FACT]` **API4:2023 (Unrestricted Resource Consumption).** Per
secondary sources quoting the official page (I could not retrieve
the English page's body directly — see the limitation note in the
header), it replaced API4:2019 ("Lack of Resources and Rate
Limiting") with a root-cause framing covering CPU, memory, storage
and bandwidth, not just request counts. This matches what Phase
7G.18/7G.19 already recorded.

`[FACT]` **API6:2023 (Unrestricted Access to Sensitive Business
Flows).** Confirmed again this phase, consistent with 7G.19's own
direct read: this category's answer is **not** rate limiting. Its
prevention mechanisms are device fingerprinting, human detection
(CAPTCHA or biometric), non-human pattern analysis, and blocking
known proxy/Tor exit nodes — none of which PayFlow has, and none of
which this phase proposes to build, for the same reason 7G.19 gave:
"half-building one is worse than naming the gap."

`[FACT]` **OWASP Bot Management and Anti-Automation Cheat Sheet**
(`cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet`)
— a source Phase 7G.19 did not cite. For "Checkout / cart" flows it
names **"OAT-005 Scalping, OAT-001 Carding"** together and
recommends, as a first-layer combination: **"Queue + purchase
limits + 3D Secure."** At the business layer it recommends "anomaly
detection on transactions, account-velocity rules, fraud scoring,
async review queues," with an illustrative pattern: "10 checkouts
in 30 seconds with different cards" as something "a single-layer
check can miss." It also makes an argument against over-relying on
CAPTCHA for high-value flows: "possession of a registered
authenticator is a far stronger bot signal than any CAPTCHA."

`[OPEN]` **OWASP's own OAT-001/OAT-010 countermeasures in the
Automated Threat Handbook remain unread**, exactly as Phase 7G.19
recorded — that phase's session had a PDF but no working extractor
for its object-stream-encoded fonts, and this phase's session has
neither the PDF nor a fetch tool to retry differently. This gap is
carried forward unchanged, not re-attempted with a weaker tool than
last time.

`[OPEN]` OWASP's Web Security Testing Guide (WSTG) section numbers
for rate-limiting and resource-consumption test cases were not
confirmed directly; secondary sources describe the general testing
approach (small scoped bursts, stop at first throttle, check
payload/parameter size caps) but I could not cite the WSTG's own
section identifiers. `[REC]` §6 below's test plan does not depend
on citing a specific WSTG section number — it is written from
PayFlow's own threat model, consistent with how 7G.18/7G.19 built
their own test plans.

### 3.7 RBI Payment Aggregator Master Direction

`[FACT]` The RBI's consolidated direction (RBI/DPSS/2025-26/141,
issued 2025-09-15, shown on `rbi.org.in` as updated 2026-11-11)
applies to "all bank and non-bank entities undertaking the business
of Payment Aggregator (PA)." Its table of contents includes a
dedicated chapter on "Security, Fraud Prevention and Risk
Management Framework" and a separate KYC/due-diligence chapter.
`[OPEN]` The chapter's actual content (specific technical or
procedural requirements) was not retrieved — only the table of
contents was visible at snippet depth. **This document does not
draw any compliance conclusion from an unread chapter.**

`[FACT]` The same Master Direction defines a **Payment Gateway**
(as distinct from a Payment Aggregator) as "an entity that provides
technology infrastructure to route and facilitate processing of a
payment transaction without any involvement in handling of funds."

`[PAYFLOW]` PayFlow's own stated initial operating model in this
phase's brief is "payment orchestration using eligible, established
payment service providers" — i.e. PayFlow does not itself take
custody of merchant funds; a PSP/provider does. `[OPEN]` **Whether
that makes PayFlow a Payment Gateway, a Payment Aggregator, both, or
neither under the current Direction's exact definitions is a legal
question this document does not answer.** It is flagged here only
because this phase's own brief invited RBI research, and the
honest finding is: there appear to be two distinct regulatory
labels with different direct obligations, and this repository
should not assume which one applies without counsel. No code
decision in this phase depends on resolving it.

**Outstanding questions requiring product-owner / legal input** are
listed in §7.

---

## 4. Findings mapped to G29's three real open items

G29's actual, current register entry (read directly from
`docs/security/PRODUCTION_READINESS_ASSESSMENT.md` in this session,
not from the phase brief's paraphrase of it) lists exactly these as
still open after Phase 7G.24:

1. The dashboard's read routes (order list, one order).
2. Global cross-tenant burst protection.
3. Carding / card-cracking the hosted checkout as an oracle.
4. `/health/*` — open **by design**, not a gap.

### 4.1 Dashboard read protection

`[PAYFLOW]` PayFlow already has a directly reusable precedent:
`enforce_merchant_read_limits` (Phase 7G.21) is the *exact* shape
this needs — one pair of tenant-scoped buckets
(`merchant_read_org`/`merchant_read_actor`) shared across several
GET-style routes, "so a caller moving between routes cannot
multiply its effective ceiling." `enforce_dashboard_refund_limits`
(Phase 7G.24) is the most recent instance of applying that exact
pattern to a dashboard route and bucketing it like a read (300/150
per minute) because it "applies evidence already verified and
durably stored and never calls a provider."

`[REC]` The dashboard's order-list and single-order views are
**more** read-like than `synchronize_refund` was — they are pure
reads with no write of any kind — so the same bucket shape, at the
same or a looser ceiling, is a direct, non-novel reuse. No external
research changes this: Cashfree's own published numbers for reads
(Get Order 400/min, Get Payments 100/min) are, if anything, evidence
that PayFlow's existing `merchant_read` defaults (300/150) are
already in the right neighbourhood for a read bucket.

`[PAYFLOW]` No research finding argues *against* closing this item
this phase. It requires no migration decision beyond the same
"widen the CHECK, in lockstep with `TENANT_SCOPES`" pattern already
used four times.

### 4.2 Global cross-tenant burst protection

`[FACT]` Hyperswitch's flat 80 req/s platform-wide default (§2.1)
is real-world evidence that a **global** ceiling is a normal design
choice for a production payment orchestrator — more direct evidence
than any prior PayFlow phase had for this specific question.

`[OPEN]` It is **not** evidence for *how* to build one safely on
PayFlow's current stack, because Hyperswitch's own backing store
for that limit is unconfirmed (§2.1). The honest comparison this
phase can make is therefore structural, not an appeal to "the
reference project does X":

| | A. PostgreSQL (today's engine, extended) | B. Redis-backed | C. Edge / WAF / reverse-proxy |
|---|---|---|---|
| Cross-instance correctness | `[PAYFLOW]` Correct today for N app processes against one DB — this is exactly what `pg_advisory_xact_lock` already buys. Scales to "many workers," not demonstrated at "many regions." | `[REC]` Correct across instances by construction; this is what Redis-backed limiters (e.g. the `redis_interface` crate `[FACT]` Hyperswitch's workspace includes) are normally used for. | `[REC]` Correct by construction — the limiter runs once, in front of every backend instance. |
| Atomicity | `[PAYFLOW]` `pg_advisory_xact_lock` is synchronous and serializes correctly; proven by this project's own concurrency tests (7G.18 §12 item 13 pattern, reused every phase since). | `[REC]` Atomic increment (`INCR`/Lua script) is the standard pattern; well-proven elsewhere, not proven in *this* codebase. | `[REC]` Depends entirely on the chosen product; out of this project's code control. |
| DB/infra load | `[PAYFLOW]` Adds a row and a lock per counted request to the **same** database that already serves every payment write. At global scale this is the dominant cost: every request, not just money-moving ones, now writes to the primary OLTP store. | `[REC]` Off the critical payment database entirely; a Redis outage affects only the limiter, not payment writes — the opposite failure-coupling PayFlow currently has deliberately *chosen* for fail-closed reasoning (§3.1 of `PHASE_7G_19_RESEARCH_AND_PLAN.md`: "the limiter and the resource it protects share one PostgreSQL instance... fail-open buys nothing"). **Decoupling the limiter from the database is therefore not a free win for PayFlow — it would have to re-derive a new failure policy, not just add a cache.** | `[REC]` Zero database load; cost appears in the edge product instead. |
| Storage growth / cleanup | `[PAYFLOW]` `request_throttle_attempts` and `source_throttle_attempts` are append-only with no pruning mechanism granted to the runtime role by design ("pruning belongs to the migrator... not to a fifth role" — `PHASE_7G_19_RESEARCH_AND_PLAN.md` §6.3/README precedent). A global bucket at platform scale multiplies row count by every request rather than every *tenant's* requests, which changes the growth-rate math materially. | `[REC]` TTL/expiry is native to Redis; no migrator-owned pruning job needed. | `[REC]` No PayFlow-owned storage at all. |
| Clock skew | `[PAYFLOW]` Single source of truth: one database's `now()`. No skew possible between the limiter and the data it reads. | `[REC]` Depends on the Redis server's clock vs. the app servers'; usually fine within a data-center, a new variable PayFlow has not had to reason about before. | `[REC]` Depends on the product; typically centrally managed by the provider. |
| Hot-key behavior | `[PAYFLOW]` A global bucket is, by definition, one key — every request serializes through one advisory lock. `[REC]` This is the real risk of a *global* Postgres-backed limiter specifically: it converts "many tenants each under their own lock" into "everyone contends for one lock," which is the opposite of what this system's current sharded-by-tenant design achieves. | `[REC]` Redis handles single hot-key contention far better than a relational advisory lock (it's the textbook use case), but a single global key is still a single point of coordination. | `[REC]` Purpose-built for exactly this; typically implemented as a distributed counter at the edge. |
| Failover / outage behavior | `[PAYFLOW]` Matches the rest of this system's fail-closed design: if the database is down, nothing works anyway (§3.1 reasoning above). | `[REC]` A **new** failure mode: Redis down while Postgres is healthy. Must be designed explicitly — fail open (loses the global ceiling exactly when it's needed) or fail closed (a second datastore now gates every request, which is a new single point of failure the system does not have today). | `[REC]` Provider-managed; PayFlow inherits whatever SLA the product offers. |
| Cost | `[PAYFLOW]`/`[FACT]` Zero new infrastructure cost — reuses the existing PostgreSQL instance. | `[REC]` A managed Redis/cache tier is a real recurring cost (and, per this project's own standing rule, "no expensive infrastructure without approval"). | `[REC]` A WAF/reverse-proxy tier with rate limiting is also a real recurring cost, and typically bundled with the hosting/CDN decision this project has not made yet (G2). |
| Operational complexity | `[PAYFLOW]` None added — same database, same migration discipline, same privilege model already audited four times. | `[REC]` A new principal to provision, monitor, back up (or deliberately not back up, since it's a cache), and reason about in an incident. | `[REC]` Usually the *lowest* app-side complexity, since the control lives outside the application entirely — but it requires a hosting/network decision PayFlow has not made. |
| PayFlow deployment fit today | `[PAYFLOW]` Fits what exists right now: one Windows dev machine, one PostgreSQL instance, `infra/` empty, no cloud target chosen. | `[REC]` Requires choosing and provisioning a cache service before any code benefits from it — a dependency on a decision, not just a library. | `[REC]` Requires a hosting/edge decision that is explicitly gated on G2 ("a separate origin... is a deployment decision with nowhere to be deployed" — G30's own text). Cannot be built before G2 regardless of budget. |

`[REC]` **Recommendation for this phase: do not introduce Redis or
an edge/WAF layer.** Not because the research found a technical flaw
in either — both are standard, well-understood approaches, and
Hyperswitch's own precedent (§2.1) is real evidence a global ceiling
belongs in this class of system eventually — but because:

1. `[PAYFLOW]` Both require infrastructure this project does not
   have and has not budgeted, which this phase's own governing
   rules ("no expensive infrastructure without approval," "if
   something needs... paid infra... document it and continue with
   independent safe work") route to a product-owner decision, not
   a unilateral implementation choice.
2. `[PAYFLOW]` A hosting/edge decision is already named as blocking
   a *different*, already-registered gap (G30, the origin-separation
   item) on exactly this same dependency — G2. Building a bespoke
   edge rate limiter ahead of that decision risks being thrown away
   or duplicated once G2 actually lands.
3. `[PAYFLOW]` Introducing Redis specifically would, for the reason
   in the table's "DB/infra load" row, require re-deriving this
   system's fail-closed philosophy rather than simply add a cache —
   that is a design decision with the same weight as the original
   fail-closed choice in Phase 7G.18/7G.19, not a drop-in.

`[REC]` **What is safe to build now, without new infrastructure, as
a partial, honest step:** nothing new beyond what §4.1 already
covers. PayFlow's *existing* per-source bucket
(`checkout_source`/`checkout_unresolved`) already is, as Phase
7G.19 itself put it, "not a global limit... but it is the first
control in PayFlow that is not tenant-scoped" — this phase's
research does not find a way to make that a true global ceiling
without the infrastructure decision above. **G29's "global
cross-tenant burst protection" item should remain OPEN after this
phase**, now with a comparison table and a concrete cost/ops
disclosure for the product owner to decide against, rather than a
fifth repetition of "declined again."

### 4.3 Carding / card-cracking resistance

This is the item the brief calls out as a priority, and the
research changes what PayFlow can honestly claim here, though not
by closing OWASP API6:2023's own gap (device fingerprinting, human
detection — still correctly not built, for the same reason 7G.19
gave).

`[PAYFLOW]` The structural fact that bounds this threat is
unchanged from 7G.19: one checkout session produces **at most one
provider call**, because `initiate_provider_payment` is called with
`idempotency_key=attempt_idempotency_key(resolved.session_id)`, a
fixed key derived from the session. Testing *N* stolen cards
therefore needs *N* sessions, and minting a session needs either (a)
an authenticated API key — already bounded by `checkout_create_*`
buckets — or (b) going through the hosted checkout's own order
flow, which this phase's research newly informs.

`[FACT]` Razorpay's own guidance (§3.2) and the OWASP Bot Management
cheat sheet (§3.6) both independently name the **same** signal:
repeated failures / declines within a short window, counted
*regardless of which card number was tried* — Razorpay: "repeated
failures within a time window"; OWASP: "10 checkouts in 30 seconds
with different cards" as the pattern a naive request-counting check
misses.

`[PAYFLOW]` **PayFlow does not currently count declines
specifically** — `checkout_create_order`, `checkout_request_session`
and `checkout_source` all count *requests*, not *outcomes*. A card
tester who paces requests just under those ceilings, trying a
different stored instrument each time inside otherwise-legitimate-
looking request volume, is not specifically caught by any existing
bucket. This is a real, newly-articulated gap this phase's research
surfaces, distinct from the request-volume gaps 7G.19 already
closed.

`[REC]` **The highest-value, infrastructure-free improvement this
phase can make**, directly licensed by Razorpay's own "do not
collect raw card numbers or CVV for this purpose" boundary and
achievable entirely from data PayFlow already writes: a
**decline-velocity bucket on the hosted checkout**, mirroring the
existing `*_denied` pattern (`order_denied`, `refund_denied`) that
already counts *refusals* rather than *requests* for other surfaces,
applied to repeated **provider-declined** payment attempts on one
checkout session (and, tenant-less, on one source address for
attempts that never resolve to a session). This:

- Needs no new sensitive data — `payment_attempts.status` and its
  decline/failure signal already exist for every attempt.
- Needs no new infrastructure — it is one more scope in the
  existing `request_throttle_attempts`/`source_throttle_attempts`
  pattern, exactly like every prior phase's extension.
- Does not claim to be anti-fingerprinting or device detection —
  it is explicitly a velocity control on a measurable outcome,
  consistent with what this research found providers actually
  ship (Razorpay, Adyen's velocity rules) rather than an invented
  mechanism.
- **Does not close G29's carding item outright.** OWASP API6:2023's
  own answer (device fingerprinting, CAPTCHA, non-human pattern
  analysis) remains unbuilt, and this phase does not claim
  otherwise. It narrows the item from "rate limiting does not
  address this at all" to "request-velocity and decline-velocity
  both now bound it; device-level detection still does not exist."

This is carried into the implementation plan in §6.

---

## 5. Comparison recap (requested format)

| Architecture | Cross-instance correct | Atomic | DB load | Storage/cleanup | Clock skew | Hot-key | Failover | Cost | Ops complexity | Fits PayFlow today |
|---|---|---|---|---|---|---|---|---|---|---|
| A. PostgreSQL (current) | Yes, proven | Yes, proven (`pg_advisory_xact_lock`) | Adds to primary OLTP load | Append-only, migrator-pruned, no new mechanism | None (one clock) | Would become single-lock-contended if made global | Fails closed; matches existing philosophy | None | None added | Fits now |
| B. Redis | Yes, by design | Yes, standard pattern | Off the primary DB | TTL-native | New variable to reason about | Handles hot keys well | **New** failure mode vs. Postgres, needs its own fail-open/closed decision | Recurring, real | New principal to run | Requires a provisioning decision not yet made |
| C. Edge/WAF | Yes, by design | Depends on product | None on app DB | None owned by PayFlow | Provider-managed | Purpose-built | Provider SLA | Recurring, bundled with hosting | Lowest app-side | Blocked on G2 (hosting/origin decision) |

---

## 6. Decisions adopted for this phase

`[REC]` Adopted, pending the product owner's read of this note and
the implementation that follows it in the same phase:

1. **Close the dashboard read-protection item (§4.1)** by reusing
   `enforce_merchant_read_limits`'s exact pattern for the
   dashboard's order-list and single-order views, the same
   tenant-scoped engine, no new infrastructure.
2. **Do not introduce Redis or an edge/WAF layer this phase (§4.2).**
   Document the comparison and cost disclosure (§4.2, §5) for the
   product owner; leave "global cross-tenant burst protection" OPEN
   with that evidence attached, rather than re-declining it with no
   new information for a fifth time.
3. **Add a decline-velocity bucket to the hosted checkout (§4.3)**,
   reusing the existing `*_denied`-style scope pattern, keyed the
   same way the existing checkout buckets already are (per-session
   where a session resolves, per-source-address where it does not).
   This is the phase's answer to the brief's "priority" framing on
   carding, stated honestly as a narrowing, not a closure.
4. **Do not build device fingerprinting, CAPTCHA, or any OWASP
   API6:2023 mechanism.** Unchanged from every prior phase's
   decision, now re-confirmed against this phase's own fresh
   reading of API6:2023 and the Bot Management cheat sheet, not
   merely repeated from memory.

## Decisions rejected, and why

- **Redis-backed global rate limiting** — rejected for this phase.
  Real technical merit exists (§4.2), but it is a new infrastructure
  dependency this project's standing rules route to the product
  owner, and it would force a re-derivation of the fail-closed
  philosophy that currently depends on the limiter and the
  protected resource sharing one database.
- **Edge/WAF-level rate limiting** — rejected for this phase, for
  the same infrastructure-approval reason, and additionally because
  it is already structurally blocked on the G2 hosting decision
  that also blocks G30.
- **A homemade device-fingerprinting or CAPTCHA layer** — rejected,
  per the brief's own explicit instruction and this project's
  repeated prior reasoning: "half-building one is worse than naming
  the gap."
- **Treating Hyperswitch's 80 req/s global default as a number to
  copy** — rejected. It is evidence that a global ceiling is a
  normal control, not evidence of what PayFlow's own number should
  be or how to enforce it; PayFlow has no comparable measured
  traffic to size a global ceiling against, the same reasoning
  7G.18 used to justify starting its own refund ceilings as
  configurable defaults rather than provider-derived requirements.

## Outstanding questions for the product owner

1. **Budget and timeline for a managed cache (Redis or equivalent)**,
   if and when global cross-tenant burst protection is prioritized
   over the current per-tenant/per-source model. No figure is
   proposed here; this note only establishes that it is a real,
   recurring cost once the product owner is ready to weigh it against
   G2's own hosting decision, which may make an edge-level control
   cheaper than a bespoke Redis tier.
2. **Whether PayFlow, as "payment orchestration using eligible,
   established PSPs" with no fund custody, should be analyzed
   against the RBI's Payment Gateway definition, the Payment
   Aggregator definition, both, or neither** (§3.7). This document
   takes no position; it is a legal question outside engineering
   research.
3. **Whether to pursue a page-fetch-capable research pass** before
   the next phase that depends on external documentation depth —
   this session's `WebSearch`-only research is systematically
   shallower than Phase 7G.19's fetch-tool-equipped pass, and
   several `[OPEN]` items above (Hyperswitch's actual rate-limiter
   backing store chief among them) would likely resolve with one.

## Draft addition to `docs/DELIVERY_PLAN.md` — Engineering Principles

For the product owner to review and, if accepted, have applied as
item 11 (items 1–10 already exist and are unedited by this note):

> 11. Before every substantial development phase, research current
>     official payment-provider documentation, relevant maintained
>     payment-platform repositories, applicable security standards
>     and regulatory dependencies. Record sources and decisions
>     before implementation. Verify licenses before reuse. Never
>     copy payment-critical code blindly.

---

## 7. Readiness

| Gate | Status |
|---|---|
| **G29** | OPEN. This note plans closing the dashboard-read item and narrowing (not closing) the carding item; the implementation that follows this note in the same phase carries those out. |
| **G30** | OPEN, unchanged, blocked on G2. Not touched by this research. |
| **G34** | Unchanged — webhook quarantine/triage subsystem remains dormant, still requires a separate product-owner decision, not reopened here. |
| **Phase 7G.7 production readiness** | **NO-GO.** |

This is a research note. No code has been written against it yet in
this file; the implementation it informs is carried out separately,
in the same phase, and reported on its own terms.
