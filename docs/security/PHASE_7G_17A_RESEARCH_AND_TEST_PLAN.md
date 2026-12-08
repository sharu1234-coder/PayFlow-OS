# Phase 7G.17A — Refund API Regression Coverage

## Research and Permanent Test Plan

**Phase:** 7G.17A
**Branch:** `feature/refund-ledger`
**Parent commit:** `4603baf4ce0d351e05a9343ad7adb5f46700421b` (Phase 7G.17)
**Research performed:** 2026-11-29
**Lab:** `127.0.0.1:55434/payflow_lab_20261123`, attested 2026-11-29,
postmaster epoch `1795879246.267852`, Alembic head `b4e8c2f71a05`
**Production readiness:** unchanged — **NO-GO** (Phase 7G.7)

---

## 0. Why this phase exists

Phase 7G.17 shipped the refund ledger: a migration, a policy module, a
service, two HTTP routes, and 94 permanent tests (55 offline + 39
against real PostgreSQL). Those 94 tests cover the schema, the
privilege matrix, the immutability trigger, row-level security and the
pure policy.

They do not cover the HTTP surface. The two routes were verified only
through a 16-check harness that lived in a session scratchpad, was
never committed, and is gone. The endpoint through which money leaves
the platform therefore had **no committed test** — which Phase 7G.17's
own report recorded as its single genuine coverage exclusion.

This phase closes that gap, and the research below is what determined
*what* the tests had to assert rather than only *that* they exist.

**It also found a defect.** See §5.1 and §7.1. The research question
"is the refund reason validated anywhere before the money moves?" came
directly from reading Stripe's and Razorpay's reason-field
documentation, and the answer in the committed code was no.

---

## 1. Research questions

Framed before any code was read, from the brief and from what a refund
endpoint can get wrong.

| # | Question | Answered in |
|---|---|---|
| Q1 | How should a FastAPI/Starlette app be driven in a test so that the request arrives the way a real client's does — including lifespan, dependency resolution and validation? | §5.2 |
| Q2 | Does `TestClient` run the application lifespan when it is not used as a context manager? | §5.2 |
| Q3 | Do providers state refund amounts in minor or major units, and can a client written against the wrong one silently succeed? | §6 |
| Q4 | Is a refund `reason` a closed vocabulary or free text at the providers, and is PayFlow's enforced *before* money moves? | §5.1, §6 |
| Q5 | Is there a documented minimum refund amount, and where does PayFlow's 100-minor-unit floor come from? | §6 |
| Q6 | Are multiple partial refunds allowed, and is there a documented cap on how many? | §6 |
| Q7 | What is the correct HTTP answer to an idempotency key reused with a different body? | §6 |
| Q8 | What does a provider do when its own answer is ambiguous, and what must PayFlow do with the reserved balance? | §5.3, §8 |
| Q9 | What does OWASP require of an endpoint that acts on a client-supplied object ID? | §5.4, §7 |
| Q10 | Should a refusal reveal that an identifier exists? | §5.4 (**not settled by OWASP**) |
| Q11 | Can a client-supplied value reach a database CHECK and surface as a 5xx? | §5.1 — **yes, it could** |
| Q12 | Does a refund change the payment it reverses? | §6, §10 group E |

---

## 2. Official documentation reviewed

Every page below was fetched and read during this phase. Pages that
failed to load are listed too, because a research report that hides a
failed fetch is worse than one that admits it.

### Loaded

| Source | URL | Accessed |
|---|---|---|
| FastAPI — Testing Dependencies with Overrides | `https://fastapi.tiangolo.com/advanced/testing-dependencies/` | 2026-11-29 |
| FastAPI — Test Client (TestClient) reference | `https://fastapi.tiangolo.com/reference/testclient/` | 2026-11-29 |
| FastAPI — Testing | `https://fastapi.tiangolo.com/tutorial/testing/` | 2026-11-29 |
| Starlette — TestClient docs source (master) | `https://raw.githubusercontent.com/encode/starlette/master/docs/testclient.md` | 2026-11-29 |
| HTTPX — Transports | `https://www.python-httpx.org/advanced/transports/` | 2026-11-29 |
| Stripe — Refund and cancel payments | `https://docs.stripe.com/refunds` | 2026-11-29 |
| Stripe — Idempotent requests | `https://docs.stripe.com/api/idempotent_requests` | 2026-11-29 |
| Razorpay — Create a normal refund | `https://razorpay.com/docs/api/refunds/create-normal.md` | 2026-11-29 |
| Razorpay — Create an instant refund | `https://razorpay.com/docs/api/refunds/create-instant.md` | 2026-11-29 |
| PayPal — Refund captured payment (Payments v2) | `https://developer.paypal.com/api/payments/v2/captures-refund` | 2026-11-29 |
| Cashfree — Create Refund (API version 2026-01-01) | `https://www.cashfree.com/docs/api-reference/payments/latest/refunds/create-refund.md` | 2026-11-29 |
| OWASP API Security Top 10 — 2023 list | `https://api-security.owasp.org/editions/2023/en/0x11-t10/` | 2026-11-29 |
| OWASP API1:2023 — Broken Object Level Authorization | `https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/` | 2026-11-29 |
| OWASP API3:2023 — Broken Object Property Level Authorization | `https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization/` | 2026-11-29 |
| OWASP API4:2023 — Unrestricted Resource Consumption | `https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/` | 2026-11-29 |
| OWASP — Error Handling Cheat Sheet | `https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html` | 2026-11-29 |

The four OWASP API-Security URLs were requested at `owasp.org` and
served from `api-security.owasp.org` after a 308 redirect on the same
paths.

### Failed to load — recorded, not worked around

| Source | URL | Result |
|---|---|---|
| Starlette — TestClient (rendered docs) | `https://www.starlette.io/testclient/` | DNS failure, `getaddrinfo ENOTFOUND` |
| Starlette — TestClient (no `www.`) | `https://starlette.io/testclient/` | DNS failure, same |
| Cashfree — Create Refund (reference path) | `https://docs.cashfree.com/reference/create-refund` | 301 → `www.cashfree.com/docs/reference/create-refund` → **404** |
| Hyperswitch — refund validator | `.../crates/router/src/core/refunds/validator.rs` | **404** |

The Starlette TestClient API surface was therefore taken from two
substitutes that *did* load: the FastAPI reference page, which renders
Starlette's own source, and Starlette's `docs/testclient.md` on
`master`. **These are different versions** — the FastAPI-rendered
source uses `httpx`, while `master` says the TestClient "is built on
`httpx2`" and that plain `httpx` is "supported, but deprecated". Our
installed FastAPI emits exactly that deprecation warning at import, so
the repository is on the `httpx` path. Statements in §5.2 are
attributed to whichever source carried them.

### Not reviewed

- PayPal's error-code catalogue (`developer.paypal.com/api/codes/`).
  PayPal refund error names such as `CAPTURE_FULLY_REFUNDED` are
  therefore **unverified** and are not cited anywhere in this report.
- Hyperswitch's payment model and its refund table DDL/migrations.
  Consequently §6's "stored aggregate" row for Hyperswitch records
  only what the two files read actually show.

---

## 3. Open-source implementations reviewed

One, in this phase: **Hyperswitch** (`juspay/hyperswitch`, `main`).

| File | URL | Result |
|---|---|---|
| `crates/diesel_models/src/refund.rs` | `https://raw.githubusercontent.com/juspay/hyperswitch/main/crates/diesel_models/src/refund.rs` | read in full |
| `crates/api_models/src/refunds.rs` | `https://raw.githubusercontent.com/juspay/hyperswitch/main/crates/api_models/src/refunds.rs` | read in full |
| `crates/router/src/core/refunds/validator.rs` | as above | **404** |

Phase 7G.17 separately read `diesel_models/src/refund.rs` when it chose
a stored balance over a read-time sum; that earlier reading is recorded
in that phase's report and in the migration docstring, and is not
re-claimed here as new work.

**No code was copied.** What was taken is architecture, field typing
and the shape of the validation gap — all of which informed the test
matrix rather than the implementation.

---

## 4. How to read the rest of this report

Claims are separated, because they carry different weight:

- **[FACT]** — stated by a source I loaded, or measured against the
  attested lab. Reproducible.
- **[REC]** — a recommendation derived from research. Not a fact about
  any system.
- **[PAYFLOW]** — a decision that is ours, and that no external source
  requires.
- **[OPEN]** — unresolved, and recorded as unresolved.

---

## 5. Important findings

### 5.1 The defect: a free-text reason reached the provider

**[FACT]** `payment_refunds` carries
`CHECK (reason IN (...))` — constraint `ck_payment_refunds_reason_valid`,
declared in migration `b4e8c2f71a05`.

**[FACT]** Before this phase, nothing validated `reason` before that
CHECK:

- `RefundRequest.reason` in `app/api/merchant_api.py` was a bare `str`
  with a description, no pattern and no vocabulary.
- `request_refund` in `app/services/refunds.py` checked only
  `type(reason) is not str`.
- `plan_refund` in `app/payments/refund_policy.py` never received the
  reason at all.

**[FACT]** The CHECK is reached at the INSERT, which `request_refund`
performs in **phase three** — *after* phase one has committed the
reservation and *after* phase two has called the provider.

**[FACT — measured against the attested lab, 2026-11-29]** Sending
`reason: "because the customer shouted at me"` to
`POST /api/v1/merchant/payments/{payment_id}/refunds` produced:

| Observation | Value |
|---|---|
| HTTP status | `503` |
| Body code | `unavailable` |
| `payment_attempts.refunded_minor_units` | `1000000` — **held** |
| Rows in `payment_refunds` | `0` |
| Reservation status | `reserved` |
| Audit trail | `refund.requested` / `succeeded` recorded |
| Provider | **called** |

Severity, stated plainly: one unrecognised string in a
client-controlled field reserved part of a payment's refundable
balance, asked the provider to move money, wrote no ledger row, left
the reservation at `reserved` — a status **no reconciliation path
claims**, unlike `requires_reconciliation` — and answered with the one
code the published contract defines as *"Refunds are switched off, or
no active provider"*. Retrying with the same key answers
`refund_in_progress` indefinitely; retrying with a new key reserves
*more* balance. Repeated calls could freeze a payment's entire
refundable balance.

**[FACT]** No sibling column has this gap. The other
client-controllable columns' CHECKs are mirrored at the edge:
`currency_format` is `^[A-Z]{3}$` and the model's pattern is
`^[A-Z]{3}$`; `idempotency_key_format` is `^[A-Za-z0-9_-]{10,128}$`
and the header's pattern is identical. `reason` was the only one whose
CHECK had no edge counterpart.

**[FACT]** Hyperswitch has the same *unenforced vocabulary*, with a
materially different outcome. Its request field is
`pub reason: Option<String>` with `max_length = 255`, and its doc
comment states that for Stripe the value must be one of `duplicate`,
`fraudulent` or `requested_by_customer` — enforcement that, as the
file shows, the type does not provide. But its **storage** column is
also `pub refund_reason: Option<String>`, so there is no constraint to
trip. PayFlow had the worse combination: a strict database CHECK with
no edge validation, which converts a client mistake into a 5xx and a
stranded reservation.

**[REC]** Any value that a database CHECK constrains and a client can
supply must be refused at the edge. The CHECK is the floor, not the
gate — and when the gate is missing, the floor is reached too late to
be useful.

### 5.2 ASGI testing

**[FACT — Starlette `docs/testclient.md`, master]** "If you want the
`TestClient` to run the `lifespan` handler, you will need to use the
`TestClient` as a context manager. It will not be triggered when the
`TestClient` is instantiated."

This matters directly: the lost 16-check harness constructed
`TestClient(app, raise_server_exceptions=False)` and never entered a
`with` block, so every one of its checks ran against an application
whose lifespan had never executed.

**[FACT — FastAPI reference page, rendering Starlette's source]** The
constructor is:

```
TestClient(
    app,
    base_url="http://testserver",
    raise_server_exceptions=True,
    root_path="",
    backend="asyncio",
    backend_options=None,
    cookies=None,
    headers=None,
    follow_redirects=True,
    client=("testclient", 50000),
)
```

**[FACT — Starlette docs]** `raise_server_exceptions` defaults to
`True`, and the documented purpose of `False` is to "test the content
of 500 error responses, rather than allowing the client to raise the
server exception."

**[REC]** Both values are needed, for opposite reasons. `True` is the
right default: an unhandled exception should fail a test loudly rather
than arrive as a 500 body that a loose assertion might accept.
`False` is required only where the test's subject *is* the body of an
error. The test file therefore exposes two fixtures and says which is
which.

**[FACT — FastAPI docs]** `app.dependency_overrides` is "a simple
`dict`" keyed by "the original dependency (a function)", and an
override applies "for a dependency used anywhere in your FastAPI
application".

**[PAYFLOW]** Only `get_db` is overridden, and only to bind the
session to the attested lab rather than to process configuration.
Authentication, scope checks and tenant derivation run for real
against real issued credentials. Overriding the principal — which the
lost harness did, by walking the route tree and replacing every
non-`get_db` dependency — would have skipped precisely the layer most
likely to be wrong.

**[FACT — HTTPX docs]** `ASGITransport` exists and takes `app`,
`raise_app_exceptions`, `root_path` and `client`; and "It is not in
the scope of HTTPX to trigger ASGI lifespan events of your app."

**[PAYFLOW]** `ASGITransport` was considered and not used. The
repository's two existing HTTP+PostgreSQL suites
(`test_provider_webhook_http_postgres.py`,
`test_checkout_flow_postgres.py`) both use `TestClient` as a context
manager with synchronous tests; introducing an async transport and an
`asgi-lifespan` dependency for one file would add a second testing
idiom and a third-party package to solve a problem the existing idiom
does not have.

### 5.3 Ambiguous provider outcomes

**[FACT — Stripe]** A refund can sit in `pending` for reasons
unrelated to the merchant's request: if the available balance cannot
cover it, "Stripe holds the refund as pending for card transactions
(refunds for other payment method types fail)", and after 45 days it
fails with `failure_reason` `insufficient_funds`.

**[FACT — Stripe]** On failure, the bank returns the funds and
"Stripe adds it back to your Stripe account balance", which "can take
up to 30 days".

**[FACT — Stripe, idempotency]** "If incoming parameters fail
validation, or the request conflicts with another request that's
executing concurrently, we don't save the idempotent result" — those
are retryable. Once execution begins the status code and body are
saved and replayed, "including `500` errors".

**[REC]** Three outcomes must be distinguished, and conflating any two
loses money or duplicates it: a definite refusal (release the
reservation), an accepted-but-unsettled refund (hold it), and no
answer at all (hold it, and mark it for reconciliation rather than
leaving it indistinguishable from an in-flight request).

### 5.4 Security

**[FACT — OWASP API1:2023]** "Every API endpoint that receives an ID
of an object, and performs any action on the object, should implement
object-level authorization checks." The page also states that
comparing the session user ID with the ID parameter "isn't a
sufficient solution".

**[FACT — OWASP API1:2023, prevention list]** "Write tests to evaluate
the vulnerability of the authorization mechanism. Do not deploy
changes that make the tests fail."

Both refund routes take a client-supplied identifier — `payment_id` in
the path of the create route, `refund_id` in the path of the read
route. Both need an object-level check, and the scope check cannot
stand in for either.

**[FACT — OWASP API3:2023]** The risk merges 2019's Excessive Data
Exposure and Mass Assignment, and the prevention list includes
allowing changes "only to the properties the client should update" and
keeping "returned data structures to the minimum the business
requires".

**[FACT — OWASP API4:2023]** "Implement a limit on how often a client
can interact with the API within a defined timeframe (rate limiting)",
"fine tuned based on the business needs. Some API Endpoints might
require stricter policies."

**[FACT — OWASP Error Handling Cheat Sheet]** Recommends a global
handler returning a generic response with details logged server-side,
and says "Using error messages that do not provide implementation
details is important to avoid information leakage."

**[FACT — a negative finding, recorded because it matters]** **None of
the five OWASP pages read takes any position on 404 versus 403, on
whether a refusal may reveal that an identifier exists, or on
enumeration.** The Error Handling cheat sheet does not cover it.
PayFlow's choice to answer 404 for another tenant's refund, and to
answer `attempt_not_refundable` identically for "not succeeded", "no
such payment" and "not yours", is therefore **[PAYFLOW]** — our own
decision. It is defensible and it is *not* something this report may
present as an OWASP requirement.

### 5.5 A second finding: the reconciliation hold is per key, not per payment

**[FACT]** `_reservation` in `app/services/refunds.py` selects on
`(organization_id, operation, idempotency_key)`. It does not look at
the attempt.

**[FACT]** Consequently `refund_requires_reconciliation` can only be
raised when the *same* idempotency key is retried. A second request
with a different key does not find the flagged reservation; it opens
its own, reserves balance again, and holds again.

**[FACT — measured against the attested lab, 2026-11-29]** Two
requests with different keys against a payment whose provider is
unreachable left `payment_attempts.refunded_minor_units` at
`2000000`, zero rows in `payment_refunds`, and two reservations at
`requires_reconciliation`.

**[FACT]** The message the API published for that code said: "A
previous refund for this payment has an unknown outcome and is being
held deliberately. **No further refund will be accepted until it is
resolved.**" That is a payment-level promise. The implementation makes
a key-level one.

**[PAYFLOW]** The behaviour is fail-closed and defensible: each
request is a distinct instruction, each may have moved money, so each
one's balance is held, and each reservation is flagged rather than
lost. The **wording** was wrong, and the wording is what was changed.
Whether an unresolved refund should block the whole payment is a
money-path decision — when a refund is refused — and this phase was
scoped to coverage, so it is recorded against G31 rather than decided
here. It is pinned by
`test_a_new_key_after_an_unresolved_refund_holds_more`, so widening
the guarantee will fail a test and be visible.

**[REC]** A stable error code's *message* is part of the contract. A
message that promises more than the code delivers is a defect even
when the code behaves correctly, because integrators build retry logic
on it.

---

## 6. Provider behaviour comparison

Every row cites a page from §2 or a file from §3. Blank conclusions are
left blank rather than guessed.

| Topic | Provider behaviour | PayFlow requirement | Source |
|---|---|---|---|
| Amount unit | **Razorpay:** minor units — "₹1500 … refund only ₹500, you must pass `50000`". **Stripe:** "an integer in cents (or the charge currency's smallest currency unit)". **Hyperswitch:** `MinorUnit`. **Cashfree:** major units — `"refund_amount": 100.81`. **PayPal:** major units as a decimal string, `"value": "1.00"`. | Minor units, always. **Providers genuinely disagree**, so a client written against Cashfree or PayPal would send a float or a string; both must be refused, never coerced. | Stripe refunds; Razorpay create-normal; Cashfree create-refund; PayPal captures-refund; `refund.rs` |
| Minimum amount | **Razorpay:** documented only as an error — "The amount must be at least INR 1.00." (HTTP 400), i.e. 100 paise. **Hyperswitch:** `minimum = 100` as an OpenAPI annotation. **Stripe / Cashfree / PayPal:** not stated. | 100 minor units, with one carve-out: the final remainder is always refundable even below the floor, or a payment could never be fully refunded. | Razorpay create-normal; `refunds.rs` |
| Multiple partial refunds | **Stripe:** "You can issue more than one refund against a charge, but you can't refund a total greater than the original charge amount." **Razorpay:** allowed; cumulative tracking implied by "The payment has been fully refunded already." **Cashfree:** bounded by "lesser than or equal to the transaction amount". | Allowed. The cap is a database CHECK, `refunded_minor_units <= amount_minor_units`, not a handler comparison. | Stripe refunds; Razorpay; Cashfree |
| Cap on refund count | **Not documented by any of the five.** | 32 per attempt. **[PAYFLOW]** — defence in depth, not a provider rule, and explicitly tied to the absence of rate limiting (G29). | — |
| Refunded total | **Hyperswitch:** no stored aggregate in the two files read; each row holds its own `refund_amount` beside `total_amount`. | A **stored**, CHECK-constrained column on the attempt. A read-time sum cannot be constrained, so two concurrent partial refunds could each find room. Recorded in 7G.17 as a deliberate divergence. | `refund.rs`; 7G.17 report |
| Reason vocabulary | **Stripe:** the Dashboard offers a reason list and requires a note for "Other"; **the API `reason` parameter is not documented on the refunds page**. **Hyperswitch:** `Option<String>`, max 255, with a doc comment naming Stripe's three values that the type does not enforce. **Razorpay / Cashfree / PayPal:** free-text notes (`notes`, `refund_note`, `note_to_payer`). | A closed vocabulary of six values, enforced at the edge (422) **and** in policy (409) **and** by a database CHECK. | Stripe refunds; `refunds.rs`; Razorpay; Cashfree; PayPal |
| Idempotency mechanism | **Razorpay:** header `X-Refund-Idempotency`, ≥10 chars, alphanumerics/hyphens/underscores. **Stripe:** `Idempotency-Key`, optional, V4 UUID suggested, ≤255 chars. **Cashfree:** `x-idempotency-key` (UUID). **PayPal:** `PayPal-Request-Id`. **Hyperswitch:** merchant-supplied `refund_id`, exactly 30 chars, "to ensure idempotency". | `Idempotency-Key`, **required**, `^[A-Za-z0-9_-]{10,128}$`. The character class and 10-char floor match Razorpay's documented rule. Required rather than optional because a retried refund without one is how a payer is refunded twice. | Razorpay; Stripe idempotency; Cashfree; PayPal; `refunds.rs` |
| Same key, different body | **Razorpay:** HTTP **409**. **Cashfree:** HTTP **422** `idempotency_error`, "Different request body with the same idempotent key." **Stripe:** "errors if they're not the same" — **status not stated**. | **409** `idempotency_key_reused`. Follows Razorpay, the closest analogue and the only one of the three that names a status for this case. | Razorpay; Cashfree; Stripe idempotency |
| Key still in flight | **Razorpay:** HTTP **409**, "a request with the same key is still in progress". **Stripe:** not saved, retryable; status not stated. | **409** `refund_in_progress`. | Razorpay; Stripe |
| Refunding an uncaptured payment | **Stripe:** "the charge … remains uncaptured and can't be refunded directly. You must cancel the PaymentIntent." **Razorpay:** "The payment status should be captured for action to be taken." | Only a `succeeded` attempt is refundable. `attempt_not_refundable` deliberately covers "not succeeded", "no such payment" and "not yours" with one answer. | Stripe refunds; Razorpay |
| Over-refund | **Razorpay:** HTTP 400, "The refund amount provided is greater than amount captured." | **409** `amount_exceeds_refundable`, and the refusal reports the real remaining figure. | Razorpay |
| Refund status vocabulary | **Stripe:** `requires_action`, `pending`, `succeeded`, `failed`, plus a cancellation state the page spells both `cancelled` and `canceled`. **Razorpay:** `pending`, `processed`, `failed`. **Cashfree:** `SUCCESS`, `PENDING`, `PENDING_APPROVAL`, `CANCELLED`, `ONHOLD`, `REJECTED` — **no `FAILED`**. **Hyperswitch API:** `Succeeded`, `Failed`, `Pending`, `Review`. **PayPal:** only `COMPLETED` appears on the page read. | Three: `pending`, `succeeded`, `failed`. **[PAYFLOW]** — a deliberate narrowing. The providers' vocabularies are mutually incompatible, so adopting any one of them would leak that provider into our contract. | all |
| Does the payment change? | **Not explicitly stated by any of the five.** Stripe emits `charge.refunded` "including partial refunds" and its Dashboard has a `partially_refunded` filter; it does not document a status transition. | A refunded payment keeps status `succeeded`. A refund is a separate record, not a payment running backwards. Reconciliation reads `refunded_minor_units`. | Stripe refunds |
| Speed / mode | **Razorpay:** `speed` `normal` or `optimum`; response `speed_requested` / `speed_processed`. **Cashfree:** `refund_speed` `STANDARD` or `INSTANT`. | Not modelled. **[OPEN]** — see §11.5. | Razorpay; Cashfree |

### 6.1 Provider-specific behaviour PayFlow deliberately does not adopt

Recorded so the distinction is explicit rather than implied:

- **Stripe's balance-dependent `pending`.** Stripe holds a card refund
  when the *merchant's Stripe balance* is insufficient. That is a
  property of Stripe's settlement model, not of refunds, and PayFlow
  has no such balance. PayFlow's `pending` means only "the provider
  accepted and has not settled".
- **Razorpay's `speed` and instant-refund fee.** Commercial, India-only,
  and it would put a provider's fee schedule in our contract.
- **Cashfree's order-keyed refunds.** Cashfree refunds an `order_id`;
  PayFlow refunds a payment, because a refund reverses a specific
  captured attempt.
- **Stripe's optional idempotency key.** PayFlow requires one.
- **Hyperswitch's mutable reason.** Its
  `RefundUpdate::MetadataAndReasonUpdate` lets the reason change after
  creation. In PayFlow a refund's reason is part of the idempotency
  fingerprint and the audit record; it is written once.

---

## 7. Security risks identified

| # | Risk | OWASP | Mitigation in PayFlow | Verified by |
|---|---|---|---|---|
| R1 | Refunding another tenant's payment with a valid, fully scoped key | API1:2023 | Tenant from the authenticated principal only; attempt load is tenant-qualified under RLS | group A |
| R2 | Reading another tenant's refund | API1:2023 | `read_refund` is tenant-qualified; answers 404 | group A |
| R3 | A refusal confirming that an identifier exists | — (**not covered by OWASP**) | One answer for "not yours", "not found" and "not refundable" | group A |
| R4 | Calling the endpoint without the refund scope | API5:2023 | `require_api_scope("refunds.request")`, before any DB work | group A |
| R5 | Asserting a financial fact in the request body | API3:2023 | `extra="forbid"`; no request model in the module names a payment, attempt, reference or status | group B |
| R6 | A client-supplied provider reference | API3:2023 | `provider_refund_id` is INSERT-only, no identity holds UPDATE, and a trigger refuses a change even from the owner | group B + 7G.17 |
| R7 | **A client-supplied value reaching a database CHECK and surfacing as 5xx, after the provider was called** | API3:2023 / API8:2023 | **Fixed this phase.** Closed vocabulary at the edge (422) and in policy (409) | **group B, `test_a_free_text_reason_is_refused_at_the_edge`** |
| R8 | Double refund via a retried request | — | Four mechanisms: stored balance + CHECK, reservation, idempotency key, reconcile-never-recreate | group C, group D |
| R9 | Releasing a reservation when the outcome is unknown | — | 503, balance held, reservation marked `requires_reconciliation` | group D |
| R10 | Internal detail in an error body | Error Handling | Stable codes and fixed messages; no exception text in any response | group F |
| R11 | Provider account reference or secret in a response | API3:2023 | Only the synthetic `sim_ref_` reference is published | group F |
| R12 | Unbounded authenticated calls to a money-moving endpoint | API4:2023 | **NOT MITIGATED — gap G29.** 32-refund cap bounds per-payment damage only | — |

### 7.1 R7 in full

R7 is the one this phase found, and it is worth stating what made it
invisible. Every layer behaved correctly in isolation:

- The migration was right to constrain `reason` — a free-text reason
  is a display and retention problem.
- The service was right to perform the INSERT in phase three — the
  provider's reference cannot be known earlier.
- The route was right to treat `SQLAlchemyError` as `unavailable` — a
  handler must not leak driver detail.

The defect lived in the *absence* of a check, and it was reachable only
by a request that got past the edge and then failed at the floor. No
unit test could see it, because no unit test calls all three phases
with a value the database will reject. It took a request arriving over
HTTP, against a real database, with a real provider call in between —
which is exactly what this phase's tests do, and why the brief was
right to require them.

---

## 8. Existing PayFlow behaviour

Read from the committed implementation at `4603baf`, not assumed.

| Element | File | Behaviour |
|---|---|---|
| Create route | `app/api/merchant_api.py` | `POST /api/v1/merchant/payments/{payment_id}/refunds`, 201, or 200 on replay. Scope `refunds.request`. Header `Idempotency-Key` required, `^[A-Za-z0-9_-]{10,128}$` |
| Read route | same | `GET /api/v1/merchant/refunds/{refund_id}`, scope `payments.read`, 404 when absent or foreign |
| Request model | same | `extra="forbid"`, `strict=True`; `amount_minor_units: int` `gt=0 le=10_000_000_000`; `currency` `^[A-Z]{3}$`; `reason` — **a bare `str` before this phase** |
| Transaction shape | `app/services/refunds.py` | reserve (commits) → call (no transaction) → record (commits). No row lock is held across a provider call (G11) |
| Balance | migration `b4e8c2f71a05` | `payment_attempts.refunded_minor_units`, `CHECK (refunded_minor_units <= amount_minor_units)`; counts refunded **or in flight** |
| Reference | same | `provider_refund_id` in `INSERT_COLUMNS`, absent from `UPDATE_COLUMNS`; globally unique; trigger refuses a change even from the owner |
| Refusals | `app/payments/refund_policy.py` | Ordered: attempt state → currency → refund count → amount |
| Unknown outcome | `app/services/refunds.py` | Reservation → `requires_reconciliation`, balance held, `RefundUnresolved` → 503 |
| Tenant binding | same | `bind_tenant` in the service only; no route binds a tenant |

### 8.1 What PayFlow already had right

Stated because a report that lists only gaps misrepresents the work:

- **Minor units everywhere**, matching Razorpay and Hyperswitch, with
  `strict=True` so a Cashfree-shaped float cannot be coerced.
- **A stored, constrained balance** rather than Hyperswitch's read-time
  sum — the stronger choice, and 7G.17 recorded why.
- **A write-once provider reference**, enforced four ways.
- **Required idempotency**, stricter than Stripe's optional header, with
  Razorpay's documented character class and length floor.
- **409 for a reused key**, matching the only provider that documents a
  status for it.
- **Hold-on-unknown**, which is the correct and least obvious choice.
- **The payment is never rewritten**, matching Stripe's model.
- **One answer for three different refusals**, so a refusal cannot be
  used to enumerate.

---

## 9. Gaps between PayFlow and the research

| # | Gap | Severity | Status |
|---|---|---|---|
| 1 | `reason` unvalidated before the provider call (§5.1) | **High** — client-triggerable, strands balance | **Fixed this phase** |
| 2 | No committed test on either HTTP route | **High** | **Fixed this phase** — 81 tests |
| 3 | No rate limiting on a money-moving endpoint (OWASP API4:2023) | **High** | **Open — G29** |
| 4 | A `pending` refund has no settlement path | **High** | **Open — G31** |
| 5 | Refunds unreachable from the dashboard | Medium | **Open — G32** |
| 6 | `test_refunds_postgres.py` docstring claims a group D "lifecycle end to end" that the file does not contain | Low — but it overstates coverage | **Corrected this phase** |
| 7 | Refund speed/mode not modelled (Razorpay, Cashfree) | Low | **[OPEN]** §11.5 |
| 8 | No `GET /payments/{id}/refunds` listing, though `list_refunds` exists in the service | Low | **[OPEN]** §11.6 |
| 9 | An unresolved refund is held per **idempotency key**, not per payment, while the published message claimed "No further refund will be accepted until it is resolved" | Medium — wording, not behaviour | **Wording corrected this phase; behaviour recorded against G31** |

Gap 6 is worth a sentence. The committed docstring describes four
groups and says group D is "the lifecycle end to end, through the real
service, against a real payment the sandbox adapter actually made".
The file's last test is a privilege assertion; there is no lifecycle
group. That group *was* written — as the scratchpad e2e harness — and
was never committed. A docstring that claims absent coverage is the
same category of problem as a test that asserts nothing, so it is
corrected rather than left.

---

## 10. Permanent test matrix

**File:** `backend/tests/test_refund_api_http_postgres.py`
**Selector:** `PAYFLOW_REFUND_HTTP_TEST_DB`
**Collected:** 82 tests, from 58 functions (parametrised)

Registered in `.github/workflows/backend-ci.yml`. This is not
optional: `test_every_declared_selector_is_set_in_ci` scans every test
module for `PAYFLOW_*_TEST_DB` literals and fails if the workflow does
not set one, "because a live suite skips silently when its selector is
unset". The gate is what makes this coverage permanent rather than
nominal.

| Group | Subject | Functions | Tests |
|---|---|---|---|
| **A** | Authentication and authorization (OWASP API1/API5) | 9 | 9 |
| **B** | Request validation | 21 | 42 |
| **C** | Idempotency | 6 | 6 |
| **D** | Provider behaviour | 7 | 7 |
| **E** | Ledger integrity | 7 | 7 |
| **F** | HTTP contract and information disclosure | 8 | 11 |
| | **Total** | **58** | **82** |

A further **21** offline tests were added to
`backend/tests/test_refund_policy.py`, taking it from 55 to 76: the
three-way vocabulary pin, every documented reason accepted, seven
unrecognised strings refused, seven wrong-typed values refused, and a
standing assertion that **every** member of `RefundRefusal` has a
published HTTP code — so a future refusal cannot silently degrade to
`invalid_request`.

### Group A — authentication and authorization

Unauthenticated create; garbage bearer token; key without
`refunds.request` (and nothing moved); **another tenant's fully scoped
key cannot refund this payment**; the cross-tenant refusal is
byte-identical to the not-found refusal; a refund cannot be read by
another tenant; reading needs `payments.read`; unknown refund id;
unauthenticated read.

### Group B — request validation

Full refund; partial refund; three accumulating partials; non-positive
amounts (0, −1, −1,000,000); **wrong-typed amounts (float, string,
bool, null, list)**; over captured total; over remaining balance;
remainder below the floor accepted; below floor refused; currency
mismatch; six malformed currencies; **free-text reason refused at the
edge with nothing reserved**; all six documented reasons accepted;
three missing required fields; unknown field; client-supplied
`provider_refund_id`; malformed JSON; empty body; malformed payment id;
four malformed idempotency keys; missing idempotency key.

Every refusal test asserts the status **and** that no balance moved and
no row was written.

### Group C — idempotency

Same key and body replays with 200 and the same refund id, one row,
one balance movement; same key with a different amount → 409; same key
with a different reason → 409; same key against another payment → 409;
a new key makes a second refund; two tenants may use the same key.

### Group D — provider behaviour

All five sandbox scenarios, chosen per tenant by
`provider_accounts.refund_scenario`, in process, no network:
`pending` holds the balance; `declined` releases it; **`timeout_after_accept`
is reconciled, not retried** — exactly one row, carrying the
provider's own reference; `unavailable_before_accept` → 503, balance
held, reservation `requires_reconciliation`; **the documented same-key
retry** answers 409 `refund_requires_reconciliation` and reserves
nothing further; **a different key after an unresolved refund reserves
again** — measured, 2,000,000 held with zero ledger rows and two
flagged reservations (see §9 gap 9 and G31); refunds switched off →
503 `unavailable`.

### Group E — ledger integrity

The row records the key identifier and never a user id; the response
and the row agree field by field; a refund reads back identically; the
payment itself is not rewritten (status, amount and provider reference
unchanged after a full refund); a success is audited
`refund.requested` + `refund.succeeded`; a refusal is audited
`refund.denied`; **a refusal at the edge writes no audit event at all**,
because a request pydantic never let through is not a decision about
money.

### Group F — HTTP contract and information disclosure

`no-store` on success and on refusal; four refusal shapes checked
against thirteen leak needles (`traceback`, `sqlalchemy`, `psycopg`,
role names, table names, `select `, `insert into`, `postgresql`,
`password`, the lab address and port); the provider account reference
never appears in a response; the response body carries exactly the
fourteen contract fields and nothing more; identifiers arrive as JSON
strings that parse as UUIDs; wrong method → 405; both routes appear in
the served application's own OpenAPI document.

### 10.1 Deliberately not covered, and why

- **True concurrent partial refunds.** `test_payment_attempt_concurrency_postgres.py`
  and `test_reference_lock_contention_postgres.py` own two-connection
  contention. The invariant that matters here — that two refunds cannot
  spend the same money — is held by a database CHECK and a conditional
  UPDATE, and `test_refunds_postgres.py` already proves it at the
  constraint level as the table owner. Adding a second concurrency
  harness would duplicate that without testing anything new.
- **A malformed provider response, or a provider response with missing
  fields.** The brief asks for these. They are not reachable through
  HTTP: the sandbox adapter returns a typed `RefundResult`, so a
  malformed response is a type error inside the process, not a
  transport event. `test_payment_provider_contracts.py` and
  `test_provider_recovery.py` own adapter-contract violations. Recorded
  here rather than silently dropped.
- **Expired credentials.** `test_credential_services_postgres.py` owns
  credential lifecycle; this file asserts only that a non-authenticating
  key is refused before anything moves.
- **Concurrent duplicate requests with the same idempotency key.** The
  brief lists this. It is refused structurally rather than by timing,
  by two unique indexes verified against the lab on 2026-11-29:
  `uq_payment_idempotency_tenant_operation_key` on
  `payment_idempotency_records (organization_id, operation,
  idempotency_key)`, so the second concurrent `_open_reservation`
  cannot insert; and
  `uq_payment_refunds_tenant_idempotency_key` on `payment_refunds
  (organization_id, idempotency_key)`, which
  `test_an_idempotency_key_is_unique_per_tenant` in
  `test_refunds_postgres.py` already proves as the table owner. A
  two-connection HTTP race would be testing PostgreSQL's unique
  index, which does not need our help. **Noted honestly:** no
  committed test exercises the *reservation* index under real
  contention — the index is verified to exist, not to have been
  raced. Recorded here rather than implied to be covered.
- **A missing or invalid tenant context.** There is no request field
  through which a caller can supply one: the organization is derived
  from the authenticated principal and nothing else, which is the
  property rather than a case to test. The reachable version of this
  risk is "a valid key for the wrong tenant", which **is** covered —
  `test_another_tenants_key_cannot_refund_this_payment`. A separate
  standing assertion,
  `test_only_the_approved_modules_bind_a_tenant_context`, keeps routes
  out of the binding business entirely.

---

## 11. Design decisions requiring your approval

### 11.1 A production fix in a phase briefed as test coverage — **please confirm**

The brief said "Do not change production code merely to make tests
easier." This change is not that: it repairs the defect in §5.1. But
it *is* a production change in a phase scoped to tests, so it is
flagged rather than absorbed.

Three files, all additive:

- `app/payments/refund_policy.py` — added `REFUND_REASON_VALUES`,
  added `RefundRefusal.REASON_NOT_RECOGNISED`, added
  `validate_refund_reason()`.
- `app/services/refunds.py` — calls it inside the existing
  `plan_refund` try block, so the refusal is audited as
  `refund.denied` through the existing path, before the reservation
  opens and before the provider is called.
- `app/api/merchant_api.py` — `reason` becomes
  `Literal[*REFUND_REASON_VALUES]`; published `reason_not_recognised`
  in `CODES`.

**Observable contract change:** a request with an unrecognised reason
answered `503 unavailable` and now answers `422`. No previously valid
request changes behaviour. Nothing was weakened; no existing assertion
was removed.

### 11.2 422 at the edge, 409 in policy — **confirm the split**

An API caller gets **422** from pydantic, before any database work. A
non-HTTP caller — the dashboard surface G32 will add — gets a **409**
`reason_not_recognised` refusal. Two statuses for one mistake is a
little untidy; the alternative is to drop the model-level vocabulary
and answer 409 everywhere, which would let the request reach the
service before being refused. I chose the earlier refusal. Say if you
prefer one status.

### 11.3 Reason checked before attempt refundability — **confirm the order**

`validate_refund_reason` runs first inside the refusal block, so a bad
reason on a non-refundable payment answers `reason_not_recognised`
rather than `attempt_not_refundable`. A malformed request before a
business refusal, which I think is right — and it does not leak
existence, because a *missing* attempt is still refused earlier with
`attempt_not_refundable`.

### 11.4 Correcting the `test_refunds_postgres.py` docstring

Gap 6 in §9. The claim of a group D lifecycle is removed and replaced
with a pointer to this file, which actually provides it. No test
changes.

### 11.5 **[OPEN]** Refund speed and mode

Razorpay documents `speed` (`normal`/`optimum`, with
`speed_processed`), Cashfree `refund_speed` (`STANDARD`/`INSTANT`).
PayFlow models neither. Adding it later is additive. Not proposed now
— instant refunds carry a fee, which is a commercial decision.

### 11.6 **[OPEN]** A refunds listing endpoint

`list_refunds` exists in the service and no route exposes it. A
`GET /payments/{payment_id}/refunds` would complete the subresource and
is what a merchant polling a `pending` refund actually wants. Related
to G31. Not built this phase; it would be new surface, not coverage.

### 11.7 **[OPEN]** G29 is now the top risk on this endpoint

OWASP API4:2023 asks for rate limiting, "fine tuned based on the
business needs. Some API Endpoints might require stricter policies."
An authenticated caller can still call the refund endpoint without
limit. The 32-refund cap bounds damage to one payment; it does not
bound calls. With §5.1 fixed, this is the largest remaining
externally-reachable risk on the surface.

---

## 12. Readiness

Unchanged by this phase, and stated explicitly so a coverage
improvement is not read as a release.

| Gate | Status |
|---|---|
| **G29** — refund endpoint rate limiting | **OPEN** |
| **G31** — pending refund settlement wiring | **OPEN** |
| **G32** — merchant dashboard refund workflow | **OPEN** |
| **Phase 7G.7** — production readiness | **NO-GO** |

Phase 7G.17A adds regression coverage and fixes one defect. It is not
production approval, and PayFlow is not production-ready.
