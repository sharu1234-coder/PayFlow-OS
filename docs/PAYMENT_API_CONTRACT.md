# PayFlow OS — Payment API Contract

Phase: 7G.15, extended by 7G.16

Status: IMPLEMENTED, DEVELOPMENT ONLY

> **This document covers the browser-session payment routes.**
> Phase 7G.16 added two further surfaces on top of the same
> services, and each has its own contract:
>
> - the **merchant server-to-server API**, authenticated by API
>   key — see [`MERCHANT_API_REFERENCE.md`](MERCHANT_API_REFERENCE.md);
> - the **hosted checkout**, authenticated by an unguessable
>   session token and read by an anonymous payer — see
>   [`HOSTED_CHECKOUT.md`](HOSTED_CHECKOUT.md).
>
> The rule below — that no caller may state a financial fact —
> holds on all three. The merchant API accepts an amount only
> when *creating* an order, which is the merchant stating their
> own price, and never at payment time; the hosted checkout
> accepts no financial field at all.

Environment gate: every route below is mounted only when
`APP_ENV=development` **and**
`SANDBOX_PAYMENT_ATTEMPTS_ENABLED=true`, and every handler
re-checks both, so a router mounted by mistake still answers
404.

Provider: `sandbox_sim` only. The schema refuses any other
provider code, in four separate CHECK constraints. No real
money can move through any of this.

## 1. What a caller may send

Nothing that decides anything financial.

There is **no request body on any payment route.** That is the
contract, not an omission. An amount, a currency, a provider
code, a status or a provider reference supplied by a caller
would each be an input to a financial decision, so none of them
is accepted:

| Value | Where it comes from |
| --- | --- |
| amount, currency | the stored `payment_orders` row |
| provider, provider account | the stored `provider_accounts` row |
| provider payment reference | the provider's own response |
| payment status | the provider's response, or a verified webhook |
| tenant | the authorization query, not the URL |
| attempt number | derived from the order's existing attempts |

The only caller-supplied value anywhere in this contract is the
`Idempotency-Key` header, which names a request and decides
nothing. A test asserts that no handler declares a Pydantic
request body.

### Authentication

A `payflow_session` cookie, resolved to a user with a
non-revoked unexpired session, an active account and a verified
email address. Mutating routes additionally require
`X-CSRF-Token`.

Server-to-server merchant API credentials exist in the codebase
and are **not** wired to these routes (gap G20). The only live
authentication is the browser session.

### Authorization

| Route | Permission | Why that one |
| --- | --- | --- |
| initiate | `payments.create` | starting a payment is a mutation of the tenant's money |
| synchronize | `payments.read` | it authorizes *asking us to look*; the transition's authority is the verified provider event |
| read attempt | `payments.read` | |
| read order payments | `payments.read` | |

`payments.assign_reference` does not exist and must never be
added to a merchant role. The reasoning is in
`PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md` §1.3: a
merchant admin able to claim a provider reference could attach a
successful provider payment to an attempt of its choosing.

## 2. Routes

### 2.1 Initiate a payment

```
POST /api/v1/organizations/{organization_id}
     /payment-orders/{order_id}/payments

Headers: Cookie: payflow_session=...
         X-CSRF-Token: ...
         Idempotency-Key: [A-Za-z0-9_-]{10,128}

Body:    none
```

Response `201`, or `200` on a replay, or `402` when the provider
declined:

```json
{
  "outcome": "created",
  "organization_id": "...",
  "order_id": "...",
  "provider_code": "sandbox_sim",
  "attempt_id": "...",
  "attempt_number": 1,
  "provider_payment_id": "sim_pay_<32 hex>",
  "status": "processing",
  "order_status": "open"
}
```

`outcome` is the field to branch on:

| `outcome` | Status | Meaning |
| --- | --- | --- |
| `created` | 201 | A provider payment exists and is recorded. |
| `replayed` | 200 | This key was already used; the stored attempt is returned. No provider call was made. |
| `declined` | 402 | The payment did not happen. `attempt_id` is present when the provider created an object and refused it, and null when it refused before creating anything. |

Errors:

| Status | Meaning |
| --- | --- |
| 401 | No session. |
| 403 | Missing or invalid CSRF token. |
| 404 | No such order, not this tenant's order, or the actor may not create payments. The three are deliberately indistinguishable. |
| 409 | The order cannot accept a payment: a live or successful attempt exists, another initiation is in flight, the key was used for a different order, or a previous provider outcome is **unresolved**. |
| 503 | The tenant has no active provider account, or initiation is unavailable. |
| 422 | A nil UUID in the path. |

#### The 409 that matters

One 409 is different from the others:

> A provider outcome for this order is unresolved and needs
> operator review

It means a provider call was made and nobody knows what it did.
The order is deliberately blocked — including against a
different idempotency key — until the outcome is established.
**Retrying is the one thing that must not happen**, which is why
this is a 409 and not a 503: a 503 invites a retry.

Retrying with the **same** key is safe and is the recovery path:
it reconciles rather than creating, so it can find a payment the
provider made and record it, and it can never make a second one.

### 2.2 Synchronize an attempt from verified events

```
POST /api/v1/organizations/{organization_id}
     /payment-attempts/{attempt_id}/synchronize

Headers: Cookie, X-CSRF-Token
Body:    none
```

Applies every verified provider event whose
`provider_object_id` equals this attempt's
`provider_payment_id`. Response `200`:

```json
{
  "organization_id": "...",
  "attempt_id": "...",
  "provider_payment_id": "sim_pay_...",
  "status": "succeeded",
  "order_status": "paid",
  "events_considered": 1,
  "applied": 1,
  "changed": true
}
```

`applied` counts transitions this call performed, so a caller can
tell "nothing had arrived yet" (`0`) from "an event arrived and
moved the payment" (`1`).

It is a POST because it changes state; a read that moved a
payment would be reached by crawlers, prefetchers and retries.
It is idempotent all the same — applying it twice does nothing
the second time — so it may be retried freely.

| Status | Meaning |
| --- | --- |
| 404 | No such attempt in this tenant, or the actor may not read payments. |
| 409 | A verified event contradicts the recorded state: the provider reported a different terminal state from the one stored, or a concurrent writer won. Raised rather than dropped, because silence would hide a provider defect or corrupted state. |

### 2.3 Read one attempt

```
GET /api/v1/organizations/{organization_id}
    /payment-attempts/{attempt_id}
```

Response `200`:

```json
{
  "id": "...",
  "organization_id": "...",
  "order_id": "...",
  "attempt_number": 1,
  "amount_minor_units": 149900,
  "currency": "INR",
  "provider_code": "sandbox_sim",
  "provider_payment_id": "sim_pay_...",
  "status": "succeeded",
  "created_at": "2026-11-26T...",
  "transitions": [
    {
      "from_status": "created",
      "to_status": "processing",
      "trigger": "provider_fetch",
      "reason": "provider_reported",
      "occurred_at": "..."
    },
    {
      "from_status": "processing",
      "to_status": "succeeded",
      "trigger": "provider_event",
      "reason": "provider_reported",
      "occurred_at": "..."
    }
  ]
}
```

`trigger` says where each fact came from, and the two values a
provider-backed payment produces are distinct on purpose:

- `provider_fetch` — the provider answered our call directly.
- `provider_event` — a signed webhook delivery said so.

A read issues no UPDATE, writes no audit row, applies no
transition and contacts no provider.

### 2.4 Read an order with its payments

```
GET /api/v1/organizations/{organization_id}
    /payment-orders/{order_id}/payments
```

Returns the order, every attempt against it and each attempt's
history. Two status fields are reported rather than one:

- `status` — the order's stored status.
- `derived_status` — computed from the attempts by
  `plan_order_state`.

Both, because if they ever disagree a merchant and an operator
should both be able to see that. Showing only the derived value
would hide a real inconsistency in stored state.

Bounded at 64 attempts per order and 32 transitions per attempt,
so one request cannot be made arbitrarily expensive by stored
data.

### 2.5 Inbound provider webhooks

```
POST /api/v1/provider-webhooks/{endpoint_token}
```

Unchanged by this phase and documented in
`docs/VERIFIER_OPERATIONS.md`. It runs in a **different
process** with a different database identity, and it transitions
nothing: its success response carries
`state_transition_authorized: false`, which is a literal that no
code path can set.

What this phase added is the consumer. A delivery is recorded;
`synchronize` is what acts on it.

## 3. The lifecycle, as a sequence

```
  merchant                PayFlow                provider
     |                       |                      |
     |-- POST payment-orders ->  order row          |
     |                       |                      |
     |-- POST .../payments  ->  reserve, commit     |
     |                       |-- create_payment --->|
     |                       |<-- reference + state-|
     |                       |  claim + attempt +   |
     |                       |  transition, commit  |
     |<-- 201 processing ----|                      |
     |                       |                      |
     |                       |<== signed webhook ===|   (verifier
     |                       |    inbox row, once   |    process)
     |                       |                      |
     |-- POST .../synchronize ->  transition applied|
     |<-- 200 succeeded -----|                      |
     |                       |                      |
     |-- GET .../payments   ->  order paid          |
```

Three transaction boundaries, and the provider call sits between
them with **no transaction open**. Holding a row lock across a
gateway round trip would make one slow provider response a
denial of service against every other writer for that order.

## 4. Idempotency and duplicate-charge rules

1. **Before the call.** A reservation row is committed before the
   provider is contacted, and an order with an unresolved
   reservation refuses another initiation. At most one initiation
   per order can be in flight. The provider-less sandbox creator
   asks the same question under the same order lock, so neither
   path can slip past the other.
2. **The call.** The command carries the idempotency key, so a
   provider implementing idempotency returns the original
   payment rather than creating a second one.
3. **After an ambiguous call.** A retry never calls
   `create_payment` again — it reconciles, which is a read. If
   the provider has no record, the outcome stays unknown and the
   order stays blocked. The absence of a record is not proof that
   money did not move.

Key reuse rules, unchanged from
`app/payments/attempt_idempotency.py`:

- same tenant, key and order → replay the original attempt;
- same tenant and key, different order → 409;
- a new attempt after a failure or cancellation → a new key.

## 5. What a provider reference is, and is not

A provider payment reference (`provider_payment_id`) may only
come from an authenticated provider response or a verified
callback. It is written **once**, in the INSERT that creates the
attempt, against a claim in `payment_reference_registry` that
the database checks with a trigger. No identity in this system
holds `UPDATE (provider_payment_id)`.

A reference is not an outcome. Evidence that the provider issued
reference `R` for attempt `A` says nothing about whether `A`
succeeded; that is a state-machine decision taken from the
provider's reported state.

## 6. Refunds

Implemented in Phase 7G.17. `payflow.payment_refunds` is the
ledger; `POST /api/v1/merchant/payments/{payment_id}/refunds`
is the contract, and
`docs/MERCHANT_API_REFERENCE.md` §8 is the reference.

Four properties the contract rests on:

- **The refundable balance is a stored, constrained quantity.**
  `payment_attempts.refunded_minor_units` carries
  `CHECK (refunded_minor_units <= amount_minor_units)`, so
  over-refunding is a constraint violation rather than a race
  between two concurrent requests.
- **The provider reference is written once, at INSERT.** The
  ownership registry still admits `sim_pay_` references only —
  it was deliberately not widened. A refund carries its own
  `sim_ref_` reference, globally unique, and no identity holds
  `UPDATE` on it.
- **A refund is not a payment reversed.** The attempt's status
  never changes because a refund happened. Reconcile against
  `refunded_minor_units`, not against a payment status.
- **An unknown outcome holds the balance.** No refund row is
  written and nothing is released, because the absence of a
  provider record is not proof that money did not move.

## 7. What no response ever contains

- an exception message, a database error or a SQLSTATE;
- an endpoint selector token, a signing secret or any key
  material;
- a credential identifier, a key identifier or a wrapped data
  key;
- an internal role name, connection string or topology detail;
- any indication of whether another tenant's resource exists.

Every response carries `Cache-Control: no-store`.
