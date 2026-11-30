# PayFlow Merchant API

**Sandbox only.** Every key is a sandbox key, every payment is
simulated, and no money moves. There is no live environment yet.
The API refuses to issue a live credential at the database level,
not just in code.

Base URL in local development:

```
http://127.0.0.1:8000
```

---

## The integration, in four calls

```
1.  POST /api/v1/merchant/payment-orders      the amount you want
2.  POST /api/v1/merchant/checkout-sessions   a URL to send a payer
3.  (redirect your payer to checkout_url)
4.  GET  /api/v1/merchant/payment-orders/{id} were you paid?
```

Step 3 is a redirect, not a form you render. Your payer pays on a
page we host, so your servers never see payment details and never
need to be in scope for handling them.

---

## 1. Authentication

Every request carries your secret key as a bearer token:

```
Authorization: Bearer pf_sk_sbx_4f2a9c7e1b3d8056_kT9xQ...
```

A key looks like this:

```
pf_sk_sbx_4f2a9c7e1b3d8056_kT9xQ2mN...
│     │   │                │
│     │   │                └─ 43 characters of secret
│     │   └─ 16-character locator; safe to log, safe to show
│     └─ environment: sbx (sandbox). live is not issuable.
└─ prefix
```

**The locator is safe to put in your logs and your config
display. The part after it is not.** We store only a SHA-256
digest of the whole string, so if you lose the key we cannot
recover it — rotate instead.

### Creating a key

From your dashboard: **API keys → New API key**. Choose what the
key may do, then record the secret shown. It is displayed once;
there is no second chance, because there is no stored copy.

### Confirm a key works

```bash
curl -s http://127.0.0.1:8000/api/v1/merchant/account \
  -H 'Authorization: Bearer YOUR_KEY'
```

```json
{
  "organization_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
  "environment": "sandbox",
  "key_identifier": "pf_sk_sbx_4f2a9c7e1b3d8056",
  "granted_scopes": ["organizations.read", "payments.create", "payments.read"]
}
```

This creates nothing, so it is safe to call from a health check.

### There is no account identifier in any URL

Your account comes from the key. You will not find an
`organization_id` path segment anywhere in this API, and sending
one in a body is a `422`. This is deliberate: there is nothing you
can supply that selects an account, so there is nothing we can get
wrong.

### Scopes

| Scope | What a key with it may do |
| --- | --- |
| `organizations.read` | Call `/account`. |
| `payments.read` | Read orders, payments and checkout sessions. |
| `payments.create` | Create orders and checkout sessions. |
| `refunds.request` | Nothing yet — see [Refunds](#refunds). |
| `reports.read` | Nothing yet. |

A key can **never** hold `credentials.manage`, `members.manage`,
`members.read`, `organizations.manage` or `billing.manage`,
whatever your own role is. A stolen key therefore cannot mint more
keys, cannot change who has access to your account, and cannot
move your settlement destination.

Requesting a scope your own role cannot delegate silently caps the
grant rather than failing — so an owner creating a key for a
developer gets the developer's ceiling, not the owner's.

### Rotation

**API keys → Rotate** issues a replacement carrying the same
scopes. **The old key keeps working.** Nothing breaks at the
moment you rotate; move your servers across, confirm, then revoke
the old key. The replacement records which key it replaced, so
your dashboard shows the lineage.

### Revocation

Immediate. The next request with that key is refused — no restart,
no cache to wait for, no key operation on our side.

### Every authentication failure looks identical

A malformed key, an unknown key, a wrong secret, a revoked key, an
expired key, a suspended account and an insufficient scope all
return exactly this:

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer

{"detail": "Invalid API credential"}
```

We will not tell you which it was, because any difference you can
observe is a difference an attacker can observe. If a key stops
working, check your dashboard: it shows the key's state, its
scopes, its expiry and when it was last used.

---

## 2. Idempotency

`POST /payment-orders` **requires** an `Idempotency-Key` header:

```
Idempotency-Key: a1b2c3d4e5f6a7b8
```

10–128 characters from `A–Z a–z 0–9 _ -`. Use something you can
regenerate from your own data — an order row's primary key works
well — so that a retry after a timeout sends the same key.

| Situation | Response |
| --- | --- |
| First call | `201` with the new order |
| Same key, same body | `200` with the **original** order |
| Same key, different body | `409 idempotency_key_reused` |

The `200` versus `201` is how you tell a replay from a creation
without comparing anything.

### Checkout sessions: idempotency, and what changed in Phase 7G.19

**Before Phase 7G.19**, this section said checkout sessions needed
no idempotency key, because creating a session for an order that
already had an open one cancelled the old one and returned a new
URL — so retrying was "safe by construction". That reasoning no
longer holds: the cancel-and-replace behaviour is no longer
automatic (see [§4, Create](#create-1)), so a bare retry that lands
on an order with a still-active session now gets
`409 checkout_session_active` instead of a second link.

An `Idempotency-Key` on this endpoint is **optional**, unlike on
order creation where it is required — this endpoint's natural
replay key, the token itself, does not exist until after creation,
so there was never a *requirement* for a header-level key the way
there is for an order. If you send one:

| Situation | Response |
| --- | --- |
| First call | `201` with the new session |
| Same key, same body | `200` with the **original** session, `checkout_url: null` |
| Same key, different body | `409 idempotency_key_reused` |

If you do not send one, every call is independent, and whether a
retry succeeds, is refused, or replaces a link depends on
`replace_active_session` and on whether a session is still active
— see the compatibility note under [§4, Create](#create-1).

A replay's `checkout_url` is `null` for the same reason it is on
the original response a second time would otherwise require
storing: only the token's digest is kept, so there is no copy to
hand back.

### The hosted checkout page cannot double-charge

You do not have to do anything for this. The key the page uses is
derived from the checkout session itself, so every submission of
one session carries the same key. A payer who double-clicks,
refreshes mid-request, or whose browser retries the POST produces
**one** payment attempt. So does anyone who replays the form
deliberately.

---

## 3. Payment orders

### Create

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/merchant/payment-orders \
  -H 'Authorization: Bearer YOUR_KEY' \
  -H 'Idempotency-Key: order-2026-0914-attempt-1' \
  -H 'Content-Type: application/json' \
  -d '{
        "merchant_order_reference": "INV-2026-0914",
        "amount_minor_units": 249900,
        "currency": "INR"
      }'
```

```json
{
  "id": "3f1a7c20-9e4b-4d58-8a21-5bc0e7d41f93",
  "merchant_order_reference": "INV-2026-0914",
  "amount_minor_units": 249900,
  "currency": "INR",
  "status": "open",
  "created_at": "2026-11-28T09:35:49.702376+00:00",
  "replayed": false
}
```

**`amount_minor_units` is the smallest unit of the currency.**
`249900` is ₹2,499.00, not ₹249,900. Getting this wrong by a
factor of 100 is the most common integration mistake in payments,
so we take only integers: a decimal or a numeric string is a
`422`, never a rounded guess.

`merchant_order_reference` must be unique in your account. Reusing
one is `409 order_reference_taken`.

### Read

```bash
curl -s http://127.0.0.1:8000/api/v1/merchant/payment-orders/ORDER_ID \
  -H 'Authorization: Bearer YOUR_KEY'
```

```json
{
  "id": "3f1a7c20-9e4b-4d58-8a21-5bc0e7d41f93",
  "merchant_order_reference": "INV-2026-0914",
  "amount_minor_units": 249900,
  "currency": "INR",
  "status": "paid",
  "derived_status": "paid",
  "created_at": "2026-11-28T09:35:49.702376+00:00",
  "payments": [
    {
      "id": "8d2e4b17-6c39-4f80-b5a1-2e7c90f41ab8",
      "order_id": "3f1a7c20-9e4b-4d58-8a21-5bc0e7d41f93",
      "attempt_number": 1,
      "amount_minor_units": 249900,
      "currency": "INR",
      "provider_payment_id": "sim_pay_4b8c1e7a2f90d356a1b4c7e0f2938d15",
      "status": "succeeded",
      "created_at": "2026-11-28T09:35:51.411203+00:00",
      "transitions": [
        {
          "from_status": "created",
          "to_status": "processing",
          "trigger": "provider_fetch",
          "reason": "provider accepted the payment",
          "occurred_at": "2026-11-28T09:35:51.427553+00:00"
        },
        {
          "from_status": "processing",
          "to_status": "succeeded",
          "trigger": "provider_event",
          "reason": "verified provider event",
          "occurred_at": "2026-11-28T09:35:51.451449+00:00"
        }
      ]
    }
  ]
}
```

#### Two statuses, and why you get both

`status` is what we stored. `derived_status` is what the payments
add up to. They should always agree. **If they ever disagree, you
should be able to see it** rather than have us quietly show you
one, so both are returned. Treat a disagreement as a reason to
contact us, not as a value to pick between.

#### `trigger` is the provenance, and you want it

- `provider_fetch` — the provider answered our request directly.
- `provider_event` — a provider webhook we verified said so.

"It says succeeded" and "a signature-checked provider delivery
said succeeded" are different facts. When a payment is disputed,
the second is the one that settles it.

#### Order status

| Value | Meaning |
| --- | --- |
| `open` | No successful payment yet. |
| `paid` | A payment succeeded. |
| `cancelled` | Every attempt ended without success. |

#### Payment status

| Value | Meaning | Money moved? |
| --- | --- | --- |
| `created` | Recorded, not yet with the provider | No |
| `processing` | The provider accepted it | Not confirmed |
| `succeeded` | Confirmed | **Yes** |
| `failed` | The provider refused | No |

There is no status that means "probably". If we do not know, the
payment stays `processing` and the order stays blocked — see
[When an outcome is unknown](#when-an-outcome-is-unknown).

---

## 4. Checkout sessions

### Create

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/merchant/checkout-sessions \
  -H 'Authorization: Bearer YOUR_KEY' \
  -H 'Idempotency-Key: checkout-2026-1130-attempt-1' \
  -H 'Content-Type: application/json' \
  -d '{
        "order_id": "3f1a7c20-9e4b-4d58-8a21-5bc0e7d41f93",
        "lifetime_minutes": 30,
        "return_url": "https://your-shop.example/thank-you"
      }'
```

```json
{
  "id": "b4c7e091-2d38-4a65-9f10-7e3b85c2a4d6",
  "order_id": "3f1a7c20-9e4b-4d58-8a21-5bc0e7d41f93",
  "status": "open",
  "checkout_url": "http://127.0.0.1:8000/checkout/pf_cs_9mK2xQ...",
  "expires_at": "2026-11-28T10:05:49.702376+00:00",
  "created_at": "2026-11-28T09:35:49.702376+00:00",
  "return_url": "https://your-shop.example/thank-you",
  "replayed": false,
  "replaced_active_session": false
}
```

**`checkout_url` is returned once.** It contains the session
token, which we store only as a digest. Redirect your payer to it
immediately; do not log it, do not email it to yourself, and do
not put it in a page your analytics can read.

#### Compatibility note (Phase 7G.19)

**Before this phase**, a second call on an order that already
had an open session **silently cancelled it** and minted a new
one. That is no longer true, and if your integration relied on
it, this is a breaking change:

If the order already has an **active** (open and unexpired)
session, a plain call like the one above now answers
**`409 checkout_session_active`** and does **not** touch the
existing session. Your payer's link keeps working. To get the
old behaviour back deliberately, add
`"replace_active_session": true` to the request body — this
cancels the active session and mints a new one, exactly as every
call used to:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/merchant/checkout-sessions \
  -H 'Authorization: Bearer YOUR_KEY' \
  -H 'Content-Type: application/json' \
  -d '{
        "order_id": "3f1a7c20-9e4b-4d58-8a21-5bc0e7d41f93",
        "replace_active_session": true
      }'
```

If the order's session has merely **expired** (open but past
`expires_at`), it is still cleared automatically with no flag
needed: that link had already stopped working, so clearing it is
not destructive to anything.

**Why this changed.** Before 7G.19, a leaked API key could
invalidate a payer's live checkout link with a single repeatable
request, at no cost and leaving no trace that distinguished it
from ordinary use. The old behaviour is still available — it now
has to be asked for, and asking for it is recorded in the audit
trail (`checkout_session.created` with `"replace_active_session":
true`), while a refusal is recorded too
(`checkout_session.denied`), so either way there is a record of
who tried to replace a payer's link and when.

**`Idempotency-Key` is optional** on this endpoint, unlike on
`POST /payment-orders` where it is required. Send one and a retry
with the *same key and the same body* resolves the original
session rather than creating a second one — `replayed: true` in
the response, and `checkout_url: null`, because the one copy of
the token was already returned to the request that created the
session and cannot be produced again from what we store (only its
digest). The same key with a *different* body is refused with
`409 idempotency_key_reused`. If you do not send a key, every
call is a fresh request as far as this endpoint is concerned, and
the active-session rule above is what stands between you and a
duplicate link.

`lifetime_minutes` is 5–1440, default 30.

### `return_url`

Optional. HTTPS only (`http://localhost` is accepted in the
sandbox so you can develop). We render it as a **button the payer
presses**, never as an automatic redirect. Two reasons:

1. A page that bounces the instant a provider answers takes away
   the one screen that told your payer what happened — the screen
   they will want if the charge is ever disputed.
2. An automatic redirect to a URL you supply would make our
   payment domain an open redirector, which is worth more to a
   phisher than most bugs in a payment system.

Rejected with `422`: plain HTTP off the loopback, embedded
credentials (`https://you.example@evil.test`), a fragment, a
non-web scheme, anything over 512 characters.

### Read

```bash
curl -s http://127.0.0.1:8000/api/v1/merchant/checkout-sessions/SESSION_ID \
  -H 'Authorization: Bearer YOUR_KEY'
```

```json
{
  "id": "b4c7e091-2d38-4a65-9f10-7e3b85c2a4d6",
  "order_id": "3f1a7c20-9e4b-4d58-8a21-5bc0e7d41f93",
  "status": "completed",
  "expired": false,
  "created_at": "2026-11-28T09:35:49.702376+00:00",
  "expires_at": "2026-11-28T10:05:49.702376+00:00",
  "completed_at": "2026-11-28T09:35:51.489044+00:00",
  "payment_id": "8d2e4b17-6c39-4f80-b5a1-2e7c90f41ab8",
  "created_via": "api",
  "return_url": "https://your-shop.example/thank-you"
}
```

Note what is **not** here: `checkout_url`. Reading a session back
never returns the URL, because we cannot produce it from a digest
and because a read endpoint that returned payment authority would
make every `payments.read` key a payment instrument.

| `status` | Meaning |
| --- | --- |
| `open` | Payable, until `expires_at`. |
| `completed` | A payment was made. `payment_id` names it. |
| `cancelled` | You replaced it, or cancelled it. |
| `expired` | Its window closed unpaid. |

`expired` is also returned as a separate boolean, because an
`open` session past its moment is dead in effect.

### What your payer sees

A single page showing your business name, the amount with its
currency, your order reference, and one button. After paying, a
plain sentence: *Payment received*, or *Payment declined. You have
not been charged.*

The page loads no third-party script, no web font and no remote
stylesheet, and works with JavaScript disabled.

---

## 5. Webhook verification

**Inbound provider webhooks are received by PayFlow, not by you.**
A separate process verifies the provider's signature before
anything is recorded, and only a verified event can move one of
your payments.

You can see every verified delivery in your dashboard under
**Webhooks**, including the event type, the payment reference and
when it arrived.

### Outbound webhooks to your server

**Not implemented.** There is no endpoint you register and no
signature for you to verify today. Poll
`GET /payment-orders/{id}` after redirecting your payer, or read
the order when they return.

When outbound webhooks ship, they will be signed the way inbound
ones are, and the scheme is recorded now so you can plan:

```
X-Payflow-Timestamp: 1795858350
X-Payflow-Signature: v1=<hex hmac-sha256>
```

The signed message is `v1.<timestamp>.<raw request body>` and the
HMAC key is a per-endpoint secret. Verify in constant time,
reject a timestamp outside a few minutes, and verify **before**
parsing the body.

```python
import hashlib
import hmac

def verify(secret: bytes, timestamp: str, body: bytes, header: str) -> bool:
    expected = "v1=" + hmac.new(
        secret,
        b"v1." + timestamp.encode("ascii") + b"." + body,
        hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(expected, header)
```

### Rotating a webhook signing secret

Not available from the dashboard or the API, and this is a
boundary rather than missing work: the application that serves
your dashboard holds **no database privilege of any kind** on the
table storing provider signing secrets, and cannot load the key
they are sealed under. Rotation is an operator procedure. See
`docs/VERIFIER_OPERATIONS.md`.

---

## 6. Error codes

Every error carries a stable `code` beside a message. **Branch on
`code`**; the message may be reworded at any time.

```json
{"detail": {"code": "order_not_found", "message": "No payment order with that identifier."}}
```

| HTTP | `code` | What to do |
| --- | --- | --- |
| 401 | *(no code)* | `{"detail": "Invalid API credential"}`. Check the key in your dashboard. |
| 404 | `order_not_found` | Wrong id, or it belongs to another account. |
| 404 | `checkout_not_found` | Same, for a session. |
| 404 | `payment_not_found` | Same, for a payment. |
| 409 | `order_reference_taken` | Pick a different `merchant_order_reference`. |
| 409 | `idempotency_key_reused` | Same key, different body. Use a new key. |
| 409 | `order_not_payable` | The order is already paid or cancelled. |
| 409 | `checkout_session_active` | This order already has a working link. Resend with `replace_active_session: true` to cancel it, or let it expire. Phase 7G.19. |
| 422 | `invalid_request` | The message names the problem. |
| 422 | *(validation detail)* | A field failed validation; `loc` names it. |
| 429 | `rate_limited` | Too many requests. Wait for the interval in `Retry-After` and retry. See [§10](#10-rate-limits). |
| 503 | `unavailable` | Retry with backoff. Nothing was created. |

### An unknown object and someone else's object read the same

Both are `404` with the same code. We will not confirm that an
identifier exists in another account, so you cannot map another
merchant's orders by comparing responses — and neither can anyone
else.

### 503 means nothing happened

A `503` from a create endpoint means the transaction rolled back.
Retry with the **same** idempotency key; you will either create
the order or get the one your earlier call created.

---

## 7. When an outcome is unknown

Payments have a third outcome besides success and failure: *we do
not know yet*.

If a provider accepts a payment and then becomes unreachable
before confirming, we **do not guess**. The payment stays
`processing`, and the order is **deliberately blocked** — a new
payment on it returns:

```
409 {"code": "order_not_payable", ...}
```

It stays blocked until the outcome is resolved. This is the
correct behaviour and the reason to prefer it is arithmetic: a
blocked order costs you one support conversation, and a
double-charged customer costs you a chargeback, a refund and the
customer.

Do not retry your way out of a `409` here. Contact support with
the order id.

---

## 8. Refunds

Requires the `refunds.request` scope. Reading a refund requires
`payments.read`.

### Refund a payment

A refund is a subresource of the payment it reverses, so the
payment is named in the path and the body carries only the
instruction. No request body in this API names a payment, an
attempt, a provider reference or a status.

```http
POST /api/v1/merchant/payments/{payment_id}/refunds
Authorization: Bearer pf_sk_sbx_<id>_<secret>
Idempotency-Key: refund-invoice-2026-0914-01
Content-Type: application/json

{
  "amount_minor_units": 1000000,
  "currency": "INR",
  "reason": "requested_by_customer"
}
```

`201 Created`:

```json
{
  "id": "0f1a...",
  "payment_id": "6d7bfc9c-2e6a-4011-a2a2-9a063741c6f2",
  "order_id": "43adeca8-...",
  "status": "succeeded",
  "amount_minor_units": 1000000,
  "currency": "INR",
  "reason": "requested_by_customer",
  "failure_code": null,
  "provider_refund_id": "sim_ref_<32 hex>",
  "refunded_minor_units": 1000000,
  "refundable_minor_units": 23990000,
  "refund_posture": "partial",
  "created_at": "2026-11-29T02:41:53.451906Z",
  "completed_at": "2026-11-29T02:41:53.489112Z"
}
```

`reason` is a closed vocabulary:
`requested_by_customer`, `duplicate`, `fraudulent`,
`order_cancelled`, `service_not_delivered`, `other`. Free text is
refused, because this value is rendered on a page and read back
in an audit trail.

The refusal is a `422` and it happens before anything else: no
balance is reserved and the provider is never asked. Until Phase
7G.17A this was enforced only by a database constraint reached
after the provider call, which answered `503`; if you integrated
against that behaviour, the status for an unrecognised reason has
changed.

`status` is `pending`, `succeeded` or `failed`. A `pending`
refund has been accepted by the provider and not yet settled;
poll `GET /refunds/{id}` rather than refunding again.

### Read a refund

```http
GET /api/v1/merchant/refunds/{refund_id}
```

A refund belonging to another account answers `404`, not `403`.
A refusal does not confirm that an identifier exists.

### Apply verified provider events (synchronize)

```http
POST /api/v1/merchant/refunds/{refund_id}/synchronize
Authorization: Bearer pf_sk_sbx_<id>_<secret>
```

Requires `payments.read` — the same scope [reading a
refund](#read-a-refund) does, because this asks the platform to
*look*, not to request anything. The authority for any state
change is a durable, previously verified provider delivery, never
the caller: this is the refund-side counterpart of
`POST .../payment-attempts/{id}/synchronize`, for the one case a
synchronous response cannot cover — a refund the provider accepted
as `pending` and settled afterwards.

`200 OK`:

```json
{
  "id": "0f1a...",
  "status": "succeeded",
  "provider_refund_id": "sim_ref_<32 hex>",
  "events_applied": 1
}
```

`events_applied: 0` means nothing new had arrived, not that the
call failed — most calls on a refund that is still genuinely
pending will look like this. Calling it twice in a row for the
same event is always safe: the second call finds the refund
already in the reported state and does nothing a second time.

If a verified event contradicts the refund's own recorded state —
a `failed` delivery arriving after an earlier, different delivery
already settled it `succeeded` — this answers `409
refund_event_conflict` and changes nothing. That needs a look, not
a retry.

### Partial refunds, and the balance

You may refund a payment many times. The platform holds one
invariant in the database itself:

> the total refunded or in flight never exceeds the amount
> captured.

`refundable_minor_units` on every response is what is left. It
is not a hint: a request above it is refused with
`amount_exceeds_refundable`, and the refusal tells you the real
figure so you do not have to recompute it.

The minimum refund is **100 minor units** — except for the last
remainder. If 50 paise are all that is left, you may refund
exactly 50 paise, because otherwise a payment could never be
fully refunded.

A payment may carry at most **32 refunds**.

### Idempotency

`Idempotency-Key` is required, minimum 10 characters, from
`[A-Za-z0-9_-]`.

- The **same key with the same body** returns the original
  refund with `200`, not `201`. No second refund is made.
- The **same key with a different body** is `409
  idempotency_key_reused`. Returning the first refund for a
  second, different request would silently refund the wrong
  amount.
- A **failed** refund keeps its key. To try again, use a new
  key: the first attempt is a recorded fact, not a draft.

### What happens to the money if something goes wrong

Three outcomes, and they are different on purpose.

**The provider refuses.** `status` is `failed`, `failure_code`
is set, and the reserved balance is **released** — the amount
becomes refundable again.

**Another refund is in flight.** `409 refund_in_progress`. Retry
with the same key once it settles.

**The provider does not answer.** `503 refund_unresolved`, and
**the balance stays held**. Nothing is released and no refund
row is written, because the absence of a provider record is not
proof that money did not move. Resending with the **same** key
is safe. Do not resend with a new key — that is how a payer gets
refunded twice.

### What this endpoint will not do

- **It will not accept a provider reference.** `provider_refund_id`
  comes from the provider's own answer and is written once. No
  identity in the system can update it afterwards.
- **It will not change the payment.** A refunded payment still
  has status `succeeded`. A refund is a separate record, not a
  payment running backwards, so your reconciliation should read
  `refunded_minor_units` rather than expecting a payment status
  to change.
- **It will not refund an uncaptured payment.** Only a
  `succeeded` payment can be refunded;
  `attempt_not_refundable` covers "not succeeded", "no such
  payment" and "not yours", deliberately.
- **It will not convert currency.** `currency` must equal the
  payment's, or `currency_mismatch`.

### Refund error codes

| Code | HTTP | Meaning |
| --- | --- | --- |
| `attempt_not_refundable` | 409 | Not a succeeded payment of yours |
| `currency_mismatch` | 409 | Currency is not the payment's |
| `amount_not_positive` | 409 | Amount was zero |
| `amount_below_minimum` | 409 | Under 100 minor units and not the remainder |
| `amount_exceeds_refundable` | 409 | Over the remaining balance |
| `refund_limit_reached` | 409 | 32 refunds already on this payment |
| `idempotency_key_reused` | 409 | Same key, different body |
| `refund_in_progress` | 409 | Another refund is in flight |
| `refund_requires_reconciliation` | 409 | This key's refund outcome is unknown and held; it will be reconciled |
| `refund_unresolved` | 503 | This refund's outcome is unknown and held |
| `refund_not_found` | 404 | No such refund in this account |
| `refund_event_conflict` | 409 | A verified provider event conflicts with this refund's recorded state |
| `reason_not_recognised` | 422 | `reason` is not one of the six documented values |
| `rate_limited` | 429 | Too many refund requests. See `Retry-After` |
| `unavailable` | 503 | Refunds are switched off, or no active provider |

### Rate limits

Refund requests are rate limited. A request over a limit answers
**429** with a `Retry-After` header:

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 12
Cache-Control: no-store

{
  "detail": {
    "code": "rate_limited",
    "message": "Too many requests. Retry after the interval in the Retry-After header."
  }
}
```

(As of Phase 7G.19, `rate_limited` is the one code used across
every limited endpoint — see [§10](#10-rate-limits) — so the
wording no longer names "refund" specifically. The code is what
your integration should branch on; the message may be improved at
any time.)

**Honour `Retry-After`.** It is a whole number of seconds and it
is never `0`. Waiting that long is enough to regain capacity.

**A throttled request does nothing.** No balance is reserved, no
refund row is written, no reservation is opened and the provider
is never contacted. It is safe to retry — with the **same**
idempotency key, as always.

There are four limits, and they apply together:

- per merchant account,
- per API key or dashboard user — **tighter** than the account,
  because one leaked credential should not drain your whole
  quota,
- per payment,
- and one on **refused** requests, which is lower than the
  others. Repeated refusals look like probing, so an integration
  that retries into a `409` rather than fixing the request will
  be throttled sooner than one that succeeds.

**The response does not say which limit you hit, or what it is.**
That is deliberate. Use `Retry-After`.

**An idempotent replay consumes capacity.** Resending the same
key returns the original refund and still counts as a request. A
limiter you could step around by replaying one key would not be
a limiter. The documented recovery path needs a handful of
requests and sits far below any of the limits.

If you need higher limits, ask. They are configuration, not
code — the defaults suit interactive and small-batch use.

> **Availability note.** If the rate limiter itself cannot be
> reached, refunds are refused with `503 unavailable` rather than
> allowed through unmetered. An endpoint that moves money is not
> permitted to run without its limiter.

### Sandbox

Refunds run against the sandbox adapter only. The refund outcome
is driven by your provider account's `refund_scenario`, the same
way payments are driven by `payment_scenario`, so you can
exercise `succeeded`, `pending` and refused paths without a real
provider. **No real money moves, in either direction.**

---

## 9. Fees

**There are none, and there is no fee model.** Not a zero rate —
no column, no calculation, no field on any request or response,
nothing deducted anywhere. The amount you state when you create
an order is the amount your payer is shown, the amount the
provider is asked for, and the amount recorded against the order.

Your payer is told this too, on the page where they decide:
*"₹2,499.00 is the full amount. No fee is added."*

**What changes when a fee model arrives.** It will be additive
and visible:

- a fee will appear as its own field on the payment, never folded
  into `amount_minor_units`, so the amount you asked for stays
  the amount you asked for;
- the hosted checkout will show the payer the total and what it
  is composed of, before the button;
- a request body still will not accept a fee. A caller who could
  state a fee could state a different one.

Nothing in your integration needs to anticipate it. If you are
reconciling today, `amount_minor_units` is the whole figure.

---

## 10. Rate limits

**Enforced on four of this API's endpoints, as of Phase 7G.19.**
Every other endpoint — every `GET`, and the webhook-receiving
side entirely — is **not yet limited**. That is still a known
gap; do not read coverage on some endpoints as coverage on all of
them.

| Endpoint | Limited since |
| --- | --- |
| `POST /payment-orders` | Phase 7G.19 |
| `POST /checkout-sessions` | Phase 7G.19 |
| `POST /payments/{id}/refunds` | Phase 7G.18 |
| The hosted checkout (`GET`/`POST /checkout/...`) | Phase 7G.19 |

A request over a limit answers **429** with a `Retry-After`
header and `{"detail": {"code": "rate_limited", ...}}` — see the
refund section's example above, which is now representative of
every limited endpoint. **Honour `Retry-After`**: it is a whole
number of seconds, never `0`, and it is the only thing in the
response you should act on. It does not say which limit you hit
or how large it is, on any endpoint; that is deliberate.

**A throttled request does nothing**, on every limited endpoint:
no order, no checkout session, no refund reservation, no provider
call. It is safe to retry — with the same `Idempotency-Key` where
one applies.

**An idempotent replay still consumes capacity.** A limiter that
could be stepped around by replaying a key you already used would
not be a limiter.

**Limits are per account and per credential**, tighter on the
credential: the unit of compromise is a key, not your whole
account. Checkout-session creation is additionally limited **per
order**, because repeated creation is what can disrupt a link
your payer is holding — see the compatibility note under
[§4, Create](#create-1). These are our own numbers; no payment
provider we checked publishes one for order or checkout-session
creation, and only one (Cashfree) publishes anything for refunds,
which our default is well under.

**The hosted checkout polls its own status endpoint** roughly
every 2.5 seconds while a payment is pending. That is accounted
for in its limit, which sits well above that rate. If you embed
the checkout page yourself rather than redirecting to it, you do
not need to do anything differently — the page's own script
already backs off if it is ever throttled.

**If the limiter itself cannot be reached**, the request it
would have decided is refused with `503 unavailable` rather than
allowed through unmetered. That applies to every limited
endpoint, not only refunds: each one moves state (money, a
checkout link, or an order) that is not permitted to change
without its limiter able to answer.

If you need higher limits for a specific account, ask. They are
configuration, not code.

---

## 11. Sandbox behaviour

Your account is activated for the simulated provider with a fixed
outcome, chosen by an operator — not by anything you send. That is
deliberate: a caller who could choose a payment's outcome could
choose success.

| Scenario | What happens |
| --- | --- |
| `success` | Accepted, then confirmed. `succeeded`. |
| `pending` | Accepted, stays `processing` until an event arrives. |
| `declined` | Refused. `failed`. Nothing moved. |
| `timeout_after_accept` | Accepted, then silence. Order blocks. |
| `unavailable_before_accept` | Refused before accepting. Nothing moved. |

Ask for the scenario you want to test. The last two are worth
testing against: they are what a real outage looks like, and
`timeout_after_accept` is the one that exercises §7.

---

## 12. A complete sandbox run

```bash
KEY='pf_sk_sbx_...'
BASE='http://127.0.0.1:8000'

# 1. confirm the key
curl -s "$BASE/api/v1/merchant/account" \
  -H "Authorization: Bearer $KEY"

# 2. an order for 2,499.00
ORDER=$(curl -s -X POST "$BASE/api/v1/merchant/payment-orders" \
  -H "Authorization: Bearer $KEY" \
  -H "Idempotency-Key: demo-$(date +%s)" \
  -H 'Content-Type: application/json' \
  -d '{"merchant_order_reference":"DEMO-1",
       "amount_minor_units":249900,
       "currency":"INR"}' | python -c 'import json,sys; print(json.load(sys.stdin)["id"])')

# 3. a checkout link
curl -s -X POST "$BASE/api/v1/merchant/checkout-sessions" \
  -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' \
  -d "{\"order_id\":\"$ORDER\"}" | python -m json.tool

# 4. open checkout_url in a browser and press Pay, then:
curl -s "$BASE/api/v1/merchant/payment-orders/$ORDER" \
  -H "Authorization: Bearer $KEY" | python -m json.tool
```

Runnable versions in [`examples/`](../examples/): `curl`, Python
and Node, each about forty lines with no dependency beyond the
standard library.

---

## 13. What this API will not do

Stated plainly, because knowing the shape of a system's refusals
is part of integrating with it.

- **It will not accept a payment status from you.** No endpoint
  takes `status`, `state`, `provider_payment_id`, `provider_code`,
  `paid`, `captured` or `settled` in a request body. A caller who
  could state that a payment succeeded would be a caller who could
  state that a payment succeeded.
- **It will not accept an amount at payment time.** The amount
  comes from the stored order, every time the checkout page
  renders. You cannot change what a payer agreed to by editing
  anything.
- **It will not deduct a fee.** See §9. There is no fee model, so
  `amount_minor_units` is the whole figure everywhere it
  appears.
- **It will not let a key manage keys.** See
  [Scopes](#scopes).
- **It will not show a secret twice.** Not as a policy — we store
  digests, so there is nothing to show.
- **It will not tell you why authentication failed.** See
  [Every authentication failure looks identical](#every-authentication-failure-looks-identical).
