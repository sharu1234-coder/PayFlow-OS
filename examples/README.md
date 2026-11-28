# PayFlow integration examples

Three runnable integrations of the same four calls, in the three
languages a merchant is most likely to be using. Each is
self-contained, uses **only its language's standard library**, and
is short enough to read in one sitting.

| File | Runs with |
| --- | --- |
| [`checkout.sh`](checkout.sh) | `bash`, `curl`, `python3` |
| [`checkout.py`](checkout.py) | Python 3.11+ |
| [`checkout.mjs`](checkout.mjs) | Node 18+ |

No SDK to install, no dependency to audit, nothing to keep
up to date. That is the point: a payment integration that pulls in
a package tree is a payment integration whose attack surface you
did not choose, and this API is four HTTP calls.

## Before you start

```bash
export PAYFLOW_KEY='pf_sk_sbx_...'          # from your dashboard
export PAYFLOW_BASE='http://127.0.0.1:8000' # optional
```

Create a key in the dashboard under **API keys**. It needs
`organizations.read`, `payments.create` and `payments.read`.

## Run one

```bash
./examples/checkout.sh
python3 examples/checkout.py
node examples/checkout.mjs
```

Each prints a checkout URL and waits. Open the URL, press **Pay**,
come back and press Enter — it then reads the order and prints
whether you were paid.

## What each one shows

1. **Confirm the key.** `GET /account` creates nothing, so it is
   the right first call and a sound health check.
2. **Create an order** with an `Idempotency-Key` you can
   regenerate from your own data. Every example derives it from
   the order reference, so re-running with the same reference
   replays instead of creating a second order — press Ctrl-C
   mid-run and try it.
3. **Create a checkout session** and read `checkout_url` once. No
   example logs it beyond printing it for you to open, and each
   says so in a comment, because the URL is payment authority.
4. **Read the order** and branch on `derived_status`, with
   `status` printed beside it so a disagreement would be visible
   rather than hidden.

## What none of them does

- **No retry on `409`.** A conflict means the request was
  understood and refused; retrying changes nothing. The examples
  retry only `503`, and only with the same idempotency key.
- **No polling loop around the payer.** Each waits for you rather
  than hammering the API for ten minutes. In production, read the
  order when your payer returns.
- **No amount at payment time.** The amount is stated once, when
  the order is created, and the hosted page reads it from there.

## Error handling worth copying

Every example treats the three HTTP classes differently, which is
the part most integrations get wrong:

```
2xx  →  parse and continue
401  →  stop. The key is wrong, revoked, expired or
        under-scoped. Retrying will not help; check the
        dashboard.
409  →  stop and read `code`. The request was understood and
        refused.
422  →  stop. A field is wrong; `detail` names it.
503  →  retry, with backoff, with the SAME idempotency key.
        Nothing was created.
```

See [`../docs/MERCHANT_API_REFERENCE.md`](../docs/MERCHANT_API_REFERENCE.md)
for every error code.
