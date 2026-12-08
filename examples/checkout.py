#!/usr/bin/env python3
"""Take a sandbox payment with PayFlow, in four calls.

Standard library only. No SDK, no dependency to audit.

    export PAYFLOW_KEY='pf_sk_sbx_...'
    python3 examples/checkout.py

Reads the key from the environment and never prints it: a key in
your terminal scrollback is a key in your terminal scrollback.
"""

import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request


BASE = os.environ.get(
    "PAYFLOW_BASE",
    "http://127.0.0.1:8000",
).rstrip("/")

KEY = os.environ.get("PAYFLOW_KEY", "")

# Your own reference for this order. Change it to create another.
ORDER_REFERENCE = "EXAMPLE-0001"

# 2,499.00 in paise. The API takes the smallest unit of the
# currency and refuses a decimal, because a payment amount off by
# a factor of a hundred is the commonest integration bug there is.
AMOUNT_MINOR_UNITS = 249900

CURRENCY = "INR"


class PayFlowError(RuntimeError):
    """A refusal that retrying will not fix."""


def call(method, path, *, body=None, idempotency_key=None):
    """One request, with the three HTTP classes handled apart.

    Retries only 503, and only with the same idempotency key: a
    503 from a create endpoint means the transaction rolled back,
    so the same key either creates the object or returns the one
    an earlier attempt created.

    A 409 or a 422 is never retried. The request was understood
    and refused; sending it again changes nothing.
    """

    payload = (
        json.dumps(body).encode("utf-8")
        if body is not None
        else None
    )

    headers = {
        "Authorization": f"Bearer {KEY}",
        "Accept": "application/json",
    }

    if payload is not None:
        headers["Content-Type"] = "application/json"

    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key

    delay = 0.5

    for attempt in range(5):
        request = urllib.request.Request(
            f"{BASE}{path}",
            data=payload,
            headers=headers,
            method=method,
        )

        try:
            with urllib.request.urlopen(
                request,
                timeout=15,
            ) as response:
                return json.loads(
                    response.read().decode("utf-8")
                )

        except urllib.error.HTTPError as error:
            text = error.read().decode("utf-8", "replace")

            if error.code == 401:
                raise PayFlowError(
                    "The key was refused. Check its state, its "
                    "scopes and its expiry in your dashboard; "
                    "every authentication failure returns this "
                    "same 401, so the dashboard is where the "
                    "reason is."
                ) from None

            if error.code in (409, 422):
                raise PayFlowError(
                    f"{error.code} refused: {text}"
                ) from None

            if error.code == 503 and attempt < 4:
                print(
                    f"  503; retrying in {delay:.1f}s "
                    "with the same idempotency key",
                    file=sys.stderr,
                )

                time.sleep(delay)
                delay *= 2

                continue

            raise PayFlowError(
                f"{error.code}: {text}"
            ) from None

        except urllib.error.URLError as error:
            if attempt < 4:
                print(
                    f"  unreachable; retrying in {delay:.1f}s",
                    file=sys.stderr,
                )

                time.sleep(delay)
                delay *= 2

                continue

            raise PayFlowError(
                f"{BASE} is unreachable: {error.reason}"
            ) from None

    raise PayFlowError("gave up after five attempts")


def idempotency_key(reference):
    """Derived from your own data, so a retry sends the same one.

    A random key regenerated on retry is not an idempotency key;
    it is a second request.
    """

    digest = hashlib.sha256(
        reference.encode("utf-8")
    ).hexdigest()

    return f"example-{digest[:32]}"


def main():
    if not KEY:
        print(
            "Set PAYFLOW_KEY to a sandbox key from your "
            "dashboard.",
            file=sys.stderr,
        )

        return 2

    # --- 1. Confirm the key. Creates nothing. ----------------
    account = call("GET", "/api/v1/merchant/account")

    print(f"account      {account['organization_id']}")
    print(f"environment  {account['environment']}")
    print(f"key          {account['key_identifier']}")
    print(f"can do       {', '.join(account['granted_scopes'])}")
    print()

    # --- 2. The amount you want to collect -------------------
    order = call(
        "POST",
        "/api/v1/merchant/payment-orders",
        body={
            "merchant_order_reference": ORDER_REFERENCE,
            "amount_minor_units": AMOUNT_MINOR_UNITS,
            "currency": CURRENCY,
        },
        idempotency_key=idempotency_key(ORDER_REFERENCE),
    )

    print(f"order        {order['id']}")
    print(
        "amount       "
        f"{order['amount_minor_units']} "
        f"{order['currency']} minor units"
    )

    if order["replayed"]:
        print(
            "             (replayed: this reference already "
            "existed, so no second order was created)"
        )

    print()

    # --- 3. A URL to send your payer -------------------------
    #
    # `checkout_url` contains the session token and is returned
    # exactly once -- only its digest is stored. Redirect your
    # payer to it; do not log it, and do not put it anywhere your
    # analytics can read.
    checkout = call(
        "POST",
        "/api/v1/merchant/checkout-sessions",
        body={
            "order_id": order["id"],
            "lifetime_minutes": 30,
            # HTTPS only in production. Rendered as a button your
            # payer presses, never as an automatic redirect.
            "return_url": "http://localhost:3000/thank-you",
        },
    )

    print("Open this and press Pay:")
    print()
    print(f"  {checkout['checkout_url']}")
    print()
    print(f"It expires at {checkout['expires_at']}.")
    print()

    try:
        input("Press Enter once you have paid... ")
    except (EOFError, KeyboardInterrupt):
        print()

    # --- 4. Were you paid? -----------------------------------
    #
    # This is the authoritative answer. Never treat your payer
    # arriving back on your site as proof of payment.
    final = call(
        "GET",
        f"/api/v1/merchant/payment-orders/{order['id']}",
    )

    print()
    print(f"stored status   {final['status']}")
    print(f"derived status  {final['derived_status']}")

    if final["status"] != final["derived_status"]:
        print(
            "  the two disagree, which should never happen; "
            "contact support with the order id"
        )

    for payment in final["payments"]:
        print()
        print(f"  payment    {payment['id']}")
        print(f"  state      {payment['status']}")
        print(
            "  reference  "
            f"{payment['provider_payment_id']}"
        )

        for transition in payment["transitions"]:
            # `trigger` is the provenance: `provider_fetch` means
            # the provider answered us directly, `provider_event`
            # means a signature-checked provider webhook said so.
            # When a payment is disputed, the second is what
            # settles it.
            print(
                f"    {transition['from_status']} -> "
                f"{transition['to_status']}  "
                f"({transition['trigger']})"
            )

    print()

    if final["derived_status"] == "paid":
        print("Paid. Fulfil the order.")

        return 0

    if final["derived_status"] == "cancelled":
        print(
            "Not paid, and no attempt is still live. Ask for a "
            "new payment link."
        )

        return 1

    print(
        "Not paid yet. A payment may still be confirming; read "
        "the order again shortly rather than creating another."
    )

    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PayFlowError as error:
        print(f"\nPayFlow refused: {error}", file=sys.stderr)

        sys.exit(1)
