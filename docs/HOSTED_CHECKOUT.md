# Hosted checkout: design and security

Phase 7G.16. The record of why this surface is shaped the way it
is, for whoever changes it next.

The reference for integrators is
[`MERCHANT_API_REFERENCE.md`](MERCHANT_API_REFERENCE.md). This
document is for engineers working on PayFlow.

---

## 1. What a checkout session is

> An unguessable authority for one anonymous person to initiate
> payment on exactly one order, once, before a moment.

Every property of `payflow.checkout_sessions` exists to make some
part of that sentence impossible to violate. The table is created
by migration `c5d9b02e8a14`.

| Clause | How it is held |
| --- | --- |
| *unguessable* | 256 bits of CSPRNG output; only its SHA-256 is stored |
| *one anonymous person* | no cookie is read on this surface at all |
| *one order* | `CheckoutSessionPrincipal` carries the order, and `authorize_principal` compares it |
| *once* | the attempt idempotency key is **derived** from the session |
| *before a moment* | `expires_at`, on which the runtime holds no `UPDATE` |

---

## 2. What the table does not store

**The amount and the currency.** They live on the order. A copy
on the session would be a second place for the price to live, and
the first question after any disputed charge would be which copy
was authoritative. The page re-reads the order every render, and
`payment_orders` has no runtime `UPDATE` on
`amount_minor_units` — so neither a merchant nor a compromised
application process can change what a payer agreed to.

**The token.** Only `session_token_sha256`, over the whole
presented string. A database dump cannot be replayed into a
working checkout URL.

---

## 3. The privilege narrowing

`payflow_runtime` holds `SELECT`, column `INSERT` on eleven
columns, and column `UPDATE` on exactly three:

```
status, completed_at, attempt_id
```

So the merchant runtime can spend a session and record which
attempt came of it, and **cannot**:

- re-point a session at a different order (no `order_id`),
- move it to another tenant (no `organization_id`),
- rewrite its token (no `session_token_sha256`),
- extend its life (no `expires_at`),
- backdate its creation (no `created_at`),
- delete it (no `DELETE`, no `TRUNCATE`).

`expires_at` is the consequential one. A session whose life could
be extended would make its own expiry meaningless, and a
compromised application process could keep a leaked checkout URL
alive indefinitely. Re-opening a closed window is therefore not an
application operation at all: the merchant creates a new session,
which is cheap, audited and visibly a new object.

Measured live by `scripts/ci_privilege_matrix.py`
(`assert_checkout_sessions`) and probed by negative controls
10a–10f, which apply each of these grants on purpose and require
the gate to refuse **for the right reason**.

---

## 4. Why this table is not under row-level security

Every tenant-scoped payment table added since Phase 7G.12 is
under the tenant policy. This one is not, and the exclusion is
declared in the migration's own `EXCLUDED_TABLES` so that
`tests/test_tenant_context.py` records it as a decision rather
than an omission.

**The reason:** this is the table whose token *establishes* the
tenant. The lookup necessarily runs before any tenant is known,
so under a policy it would match no row and the hosted checkout
could never work at all. `provider_webhook_endpoints` is excluded
for exactly this reason and has been since stage one.

Two properties make the exclusion safe, and both are asserted
live:

1. **`session_token_sha256` is globally unique across every
   tenant.** There is no tenant predicate that could be written
   the wrong way round — the digest selects one row or none, and
   the tenant is read *out of* that row rather than compared
   against anything a caller supplied.

2. **`fk_checkout_sessions_tenant_order` is tenant-qualified.** A
   session's `(organization_id, order_id)` pair must already
   exist as a real order in that same tenant, so a session naming
   another tenant's order is *unstorable* rather than merely
   rejected by application code.

Everything a resolved session then touches — the order, the
attempts, the transitions, the idempotency records — **is** under
the policy, and the service binds the tenant context from the
resolved row before reading any of it.

---

## 5. Why there is no decoy comparison

`merchant_api_authentication` compares against a fixed decoy
digest when no credential row matches, because an API key's
*locator* is public: an attacker can present a real locator with a
wrong secret and must not learn from the timing whether that
locator exists.

A checkout token has no public part. The whole 256-bit string is
secret and the lookup is by its digest, so there is no probe to
equalize — to measure the difference between "found" and "not
found" an attacker would already need the token. A decoy here
would be ceremony implying a threat this shape does not have.

---

## 6. The surface reads no cookie

`app/api/checkout.py` never reads a cookie, never calls
`require_user`, and never imports the session dependency.
`tests/test_merchant_product.py` asserts the absence both by
source scan and by walking the parsed function signatures.

This is structural, not incidental. A merchant administrator with
a dashboard session may well open a checkout link — their own, or
one another merchant sent them. If these handlers consulted the
session cookie their browser dutifully attaches, a checkout page
could act with the authority of whoever happened to be signed in.
Not reading it means the page acts with exactly the authority of
the token in the URL, which is the authority the design intends.

A live test opens the same checkout URL twice, once anonymously
and once carrying a *different* merchant's session cookie, and
asserts the two pages are identical.

---

## 7. CSRF without a session

The browser-session CSRF dependency cannot help: there is no
session. But the pay route changes payment state, so a
third-party page must not be able to cause it.

The form carries an HMAC over the checkout session identifier
under `csrf_secret`, scoped by the fixed label
`payflow.checkout.form.v1:` so a value minted here can never be
presented as a browser-session CSRF token or the reverse.

An attacker who does not hold the checkout token cannot produce
it. An attacker who *does* hold the checkout token does not need
CSRF — they can simply open the page. The protection is therefore
exactly as strong as it can be: **a cross-origin form post cannot
start a payment.**

A stale token re-renders the payable page with a message rather
than returning a bare 403. A payer whose tab sat open did nothing
wrong, and a 403 they cannot act on is a support call.

---

## 8. Submitting twice cannot charge twice

`checkout_sessions.attempt_idempotency_key(session_id)` returns
`cs_<32 hex>` — derived from the session, never supplied.

Every POST for one session therefore carries the same key, so the
existing attempt-idempotency machinery answers the second one
with the first one's outcome. A double-click, a mid-request
refresh, a browser POST retry and a deliberately replayed form all
produce **one** attempt.

There is no `Idempotency-Key` header on this surface, and a test
asserts the module never mentions one: a payer does not have one,
and accepting one would let a replay choose a fresh key and pay
twice.

Proved live: three consecutive POSTs with the same form token
produce one attempt and one distinct provider reference.

---

## 9. The token is in the URL, so

Three consequences, each handled:

**Referrer leakage.** `Referrer-Policy: no-referrer` on every
response, *and* `rel="noreferrer noopener"` on the return link.
Without them, a payer pressing "Return to the business" would send
`Referer: https://pay.example/checkout/pf_cs_<secret>` to the
merchant's server, where it lands in an access log the merchant may
not even administer. Both are sent so the protection does not
depend on one header surviving a proxy.

**Request logging.** `app/core/observability.py` holds
`uvicorn.access`, `httpx` and `httpcore` at `WARNING` in
`REQUEST_LINE_LOGGERS`, precisely because a request line for this
system can contain a secret path segment. That guard predates this
phase (it was added for webhook endpoint tokens) and covers
checkout tokens unchanged. The application's own structured
logger records no request path at all.

**Browser history.** Not solvable while the token is in the URL,
and the token has to be in the URL for a link to be a link. The
mitigations are the short lifetime, the single use, and
`Cache-Control: no-store` on every response.

---

## 10. The return URL is a link, never a redirect

Validated by `app/payments/checkout_policy.validate_return_url`:
HTTPS only (loopback HTTP accepted in the sandbox), no embedded
credentials, no fragment, no control characters, 512 characters
maximum. A database CHECK holds the outer bound independently.

And then it is **rendered as a button the payer presses.** Two
reasons, and both matter:

1. A payment page that bounces the instant a provider answers
   takes away the one screen that told the payer what happened —
   the screen they will want if the charge is ever disputed.
2. An automatic redirect to a merchant-supplied URL makes this
   page an open redirector on a payment provider's trusted
   domain, which is worth more to a phisher than most bugs in the
   payment path. Validation refuses the obvious abuses; not
   redirecting at all removes the primitive.

---

## 11. A payer keeps their receipt

`resolve_checkout_session` admits `open` **and** `completed`.

The first draft admitted only `open`, so the moment a payment
completed the page became a 404 reading *"this payment link no
longer works"*. A payer who paid and pressed refresh — which
re-submits the form — was told their link was dead seconds after
being charged. The live journey test caught it.

**Expiry bounds the window in which someone may pay. It has no
business bounding the window in which they may see what
happened.** So a completed session resolves regardless of its
expiry and renders the receipt; `cancelled`, `expired` and
`open`-past-expiry remain a dead link.

A completed session's principal cannot initiate anything: the
order is already paid, the state machine refuses, and the page
offers no form.

---

## 12. One open session per order

`uq_checkout_sessions_one_open_per_order` is a partial unique
index over `(organization_id, order_id) WHERE status = 'open'`.

This is **not** the control that prevents a double charge — the
order lock, the attempt reservation and the idempotency key do
that. It prevents a *confusing* one: two live URLs for the same
amount, handed to two people, one of whom is told the payment
failed because the other person's succeeded.

Creating a session cancels any open sibling **in the same
transaction**, so the index never observes two open rows and the
previous URL stops working the moment a replacement exists. That
is what a merchant asking for a second link means, and it is
strictly safer than two live links.

---

## 13. What a payer is never shown

No exception text, no database detail, no internal identifier, no
provider name, no part of any token.

Every reason a link can fail renders the same page: expired,
cancelled, superseded, already spent, malformed, never existed. A
payer cannot act on the difference, and distinguishing them would
let someone holding a list of guesses learn which tokens once
existed. The merchant sees the real reason in their dashboard.

A live test asserts two different refusals render byte-identical
bodies.

---

## 14. The page itself

Server-rendered from `app/web/`, with escaping as the default:
every substituted value passes through `markupsafe.Markup.format`,
and `raw()` — the only bypass — has zero call sites, asserted by
test. A test also forbids any f-string containing `<` anywhere in
the rendering package, because an f-string carrying a merchant's
business name into markup is the one mistake this package exists
to prevent.

**No third-party request.** No web font, no remote stylesheet, no
CDN script. A payment page that fetches a font from a third party
tells that third party who is paying whom, and blocks the first
paint on a connection the payer may not have. Asserted against the
rendered markup, not the intent.

**Works without JavaScript.** The flow is forms and links. The one
script in the product polls a status endpoint on the pending page
and is bounded to 48 polls; without it, a "Check again" link does
the same job in one press.

**Content-Security-Policy** `default-src 'none'` with no
`unsafe-inline` anywhere — which is why the stylesheet is a served
asset rather than a `<style>` block.

### Design

Recorded in `app/web/design.py`. The decisions worth knowing:

- **Indian digit grouping.** `24990000` paise renders as
  `₹2,49,900.00`, not `₹249,900.00`. Integer arithmetic
  throughout; a test asserts no float, no `round`, no `Decimal`,
  and that every `/` in the module is part of a `//`.
- **Three states, three sentences.** `succeeded` → "Payment
  received." `failed` → "Payment declined. **You have not been
  charged.**" `processing` → "Confirming your payment." The middle
  one carries the reassurance a declined payer actually needs.
- **"We do not know" has its own colour.** A payment platform that
  renders an unknown outcome as either success or failure is
  lying.
- **Contrast is measured, not eyeballed.** Sixteen
  foreground/background pairs are asserted against WCAG AA in
  `tests/test_merchant_product.py`. That test chose the accent
  shade: the first marigold reached 2.64:1 against paper and a
  focus indicator owes a person 3.0.

---

## 15. Residual risks

**The hosted checkout shares an origin with the dashboard.** In
production it belongs on a separate origin, so a cross-site flaw
in one cannot reach the other and a payer can verify the domain
they are on. There is no production environment to put it on
(gap G2), and `X-Frame-Options: DENY` plus `frame-ancestors
'none'` plus reading no cookie contain the consequences in the
meantime.

**No rate limiting.** Not on the checkout page, not on the
merchant API. A 256-bit token is not brute-forcible, so this is a
capacity and abuse concern rather than an authentication one, but
it is a real gap. The remedy needs the shared store that
`login_throttle_attempts` established, or a reverse proxy.

**Closing a session is best-effort.** If the payment commits and
the session-closing write then fails, the session stays `open`.
The payment is unaffected and the page still renders the true
state, because the **order** is the authority and the session
status is a convenience. A second POST replays the derived key and
produces no second payment. The failure increments
`payflow_database_failures_total{operation="checkout_close"}`.

**Expired sessions are not swept.** An `open` session past its
moment is dead in effect — `resolve_checkout_session` refuses it
and the summary reports `expired: true` — but the row keeps saying
`open`. Marking it would be a write on a read path, which a
crawler following a stale link could then trigger. A sweeper
belongs to the same operator process the unresolved-outcome
remedy needs (gap G2).
