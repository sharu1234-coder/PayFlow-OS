#!/usr/bin/env bash
#
# Take a sandbox payment with PayFlow, in four calls.
#
#     export PAYFLOW_KEY='pf_sk_sbx_...'
#     ./examples/checkout.sh
#
# Needs curl and python3 (for reading JSON; no library beyond the
# standard one). Reads the key from the environment and never
# echoes it.

set -euo pipefail

BASE="${PAYFLOW_BASE:-http://127.0.0.1:8000}"
BASE="${BASE%/}"

KEY="${PAYFLOW_KEY:-}"

# Your own reference for this order. Change it to create another.
REFERENCE='EXAMPLE-0001'

# 2,499.00 in paise. The API takes the smallest unit of the
# currency and refuses a decimal, because an amount off by a
# factor of a hundred is the commonest integration bug there is.
AMOUNT=249900

CURRENCY='INR'

if [ -z "$KEY" ]; then
  echo 'Set PAYFLOW_KEY to a sandbox key from your dashboard.' >&2
  exit 2
fi

# An idempotency key derived from your own data, so a retry sends
# the same one. A random key regenerated on retry is not an
# idempotency key; it is a second request.
IDEMPOTENCY="example-$(
  printf '%s' "$REFERENCE" | sha256sum | cut -c1-32
)"

field() {
  # Read one top-level field from JSON on stdin.
  python3 -c '
import json
import sys

print(json.load(sys.stdin).get(sys.argv[1], ""))
' "$1"
}

# One request. Separates the status line from the body so the
# three HTTP classes can be handled apart, which is the part most
# integrations get wrong.
#
#   401  stop. The key is wrong, revoked, expired or
#        under-scoped. Retrying will not help.
#   409  stop and read the code. Understood and refused.
#   422  stop. A field is wrong.
#   503  retry, with the SAME idempotency key. Nothing was
#        created.
request() {
  local method="$1" path="$2" body="${3:-}" idem="${4:-}"
  local delay=1 attempt=0 response status payload

  while [ "$attempt" -lt 5 ]; do
    attempt=$((attempt + 1))

    local -a args=(
      --silent --show-error
      --max-time 15
      --write-out '\n%{http_code}'
      -X "$method"
      -H "Authorization: Bearer $KEY"
      -H 'Accept: application/json'
    )

    if [ -n "$body" ]; then
      args+=(-H 'Content-Type: application/json' --data "$body")
    fi

    if [ -n "$idem" ]; then
      args+=(-H "Idempotency-Key: $idem")
    fi

    response="$(curl "${args[@]}" "$BASE$path" || true)"

    status="$(printf '%s' "$response" | tail -n 1)"
    payload="$(printf '%s' "$response" | sed '$d')"

    case "$status" in
      2*)
        printf '%s' "$payload"
        return 0
        ;;
      401)
        echo >&2
        echo 'The key was refused. Check its state, its scopes' >&2
        echo 'and its expiry in your dashboard; every' >&2
        echo 'authentication failure returns this same 401, so' >&2
        echo 'the dashboard is where the reason is.' >&2
        return 1
        ;;
      409|422)
        echo >&2
        echo "$status refused: $payload" >&2
        return 1
        ;;
      503)
        echo "  503; retrying in ${delay}s with the same key" >&2
        sleep "$delay"
        delay=$((delay * 2))
        ;;
      *)
        echo >&2
        echo "$status: $payload" >&2
        return 1
        ;;
    esac
  done

  echo 'gave up after five attempts' >&2
  return 1
}

# --- 1. Confirm the key. Creates nothing. --------------------
ACCOUNT="$(request GET /api/v1/merchant/account)"

echo "account      $(printf '%s' "$ACCOUNT" | field organization_id)"
echo "environment  $(printf '%s' "$ACCOUNT" | field environment)"
echo "key          $(printf '%s' "$ACCOUNT" | field key_identifier)"
echo

# --- 2. The amount you want to collect -----------------------
ORDER="$(
  request POST /api/v1/merchant/payment-orders \
    "{\"merchant_order_reference\":\"$REFERENCE\",
      \"amount_minor_units\":$AMOUNT,
      \"currency\":\"$CURRENCY\"}" \
    "$IDEMPOTENCY"
)"

ORDER_ID="$(printf '%s' "$ORDER" | field id)"
REPLAYED="$(printf '%s' "$ORDER" | field replayed)"

echo "order        $ORDER_ID"
echo "amount       $AMOUNT $CURRENCY minor units"

if [ "$REPLAYED" = 'True' ] || [ "$REPLAYED" = 'true' ]; then
  echo '             (replayed: this reference already existed,'
  echo '              so no second order was created)'
fi

echo

# --- 3. A URL to send your payer -----------------------------
#
# checkout_url contains the session token and is returned exactly
# once -- only its digest is stored. Redirect your payer to it;
# do not log it, and do not put it anywhere your analytics can
# read.
CHECKOUT="$(
  request POST /api/v1/merchant/checkout-sessions \
    "{\"order_id\":\"$ORDER_ID\",
      \"lifetime_minutes\":30,
      \"return_url\":\"http://localhost:3000/thank-you\"}"
)"

echo 'Open this and press Pay:'
echo
echo "  $(printf '%s' "$CHECKOUT" | field checkout_url)"
echo
echo "It expires at $(printf '%s' "$CHECKOUT" | field expires_at)."
echo

read -r -p 'Press Enter once you have paid... ' _ || true

# --- 4. Were you paid? ---------------------------------------
#
# This is the authoritative answer. Never treat your payer
# arriving back on your site as proof of payment.
FINAL="$(request GET "/api/v1/merchant/payment-orders/$ORDER_ID")"

echo
printf '%s' "$FINAL" | python3 -c '
import json
import sys

order = json.load(sys.stdin)

print(f"stored status   {order[\"status\"]}")
print(f"derived status  {order[\"derived_status\"]}")

if order["status"] != order["derived_status"]:
    print(
        "  the two disagree, which should never happen; "
        "contact support with the order id"
    )

for payment in order["payments"]:
    print()
    print(f"  payment    {payment[\"id\"]}")
    print(f"  state      {payment[\"status\"]}")
    print(f"  reference  {payment[\"provider_payment_id\"]}")

    for item in payment["transitions"]:
        # `trigger` is the provenance: provider_fetch means the
        # provider answered us directly, provider_event means a
        # signature-checked provider webhook said so.
        print(
            f"    {item[\"from_status\"]} -> "
            f"{item[\"to_status\"]}  ({item[\"trigger\"]})"
        )

print()

if order["derived_status"] == "paid":
    print("Paid. Fulfil the order.")
    sys.exit(0)

if order["derived_status"] == "cancelled":
    print(
        "Not paid, and no attempt is still live. Ask for a new "
        "payment link."
    )
    sys.exit(1)

print(
    "Not paid yet. A payment may still be confirming; read the "
    "order again shortly rather than creating another."
)
sys.exit(1)
'
