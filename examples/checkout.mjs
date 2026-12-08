#!/usr/bin/env node
/**
 * Take a sandbox payment with PayFlow, in four calls.
 *
 * Node 18+, standard library only -- `fetch` is built in, so
 * there is nothing to install and nothing to audit.
 *
 *     export PAYFLOW_KEY='pf_sk_sbx_...'
 *     node examples/checkout.mjs
 *
 * Reads the key from the environment and never prints it.
 */

import { createHash } from "node:crypto";
import { createInterface } from "node:readline/promises";
import { stdin, stdout } from "node:process";

const BASE = (
  process.env.PAYFLOW_BASE || "http://127.0.0.1:8000"
).replace(/\/+$/, "");

const KEY = process.env.PAYFLOW_KEY || "";

// Your own reference for this order. Change it to create another.
const ORDER_REFERENCE = "EXAMPLE-0001";

// 2,499.00 in paise. The API takes the smallest unit of the
// currency and refuses a decimal, because an amount off by a
// factor of a hundred is the commonest integration bug there is.
const AMOUNT_MINOR_UNITS = 249900;

const CURRENCY = "INR";

class PayFlowError extends Error {}

const sleep = (ms) =>
  new Promise((resolve) => setTimeout(resolve, ms));

/**
 * One request, with the three HTTP classes handled apart.
 *
 * Retries only 503, and only with the same idempotency key: a
 * 503 from a create endpoint means the transaction rolled back,
 * so the same key either creates the object or returns the one
 * an earlier attempt created.
 *
 * A 409 or a 422 is never retried. The request was understood
 * and refused; sending it again changes nothing.
 */
async function call(method, path, { body, idempotencyKey } = {}) {
  const headers = {
    Authorization: `Bearer ${KEY}`,
    Accept: "application/json"
  };

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  if (idempotencyKey !== undefined) {
    headers["Idempotency-Key"] = idempotencyKey;
  }

  let delay = 500;

  for (let attempt = 0; attempt < 5; attempt += 1) {
    let response;

    try {
      response = await fetch(`${BASE}${path}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(15000)
      });
    } catch (error) {
      if (attempt < 4) {
        console.error(
          `  unreachable; retrying in ${delay}ms`
        );

        await sleep(delay);
        delay *= 2;

        continue;
      }

      throw new PayFlowError(
        `${BASE} is unreachable: ${error.message}`
      );
    }

    if (response.ok) {
      return await response.json();
    }

    const text = await response.text();

    if (response.status === 401) {
      throw new PayFlowError(
        "The key was refused. Check its state, its scopes and " +
          "its expiry in your dashboard; every authentication " +
          "failure returns this same 401, so the dashboard is " +
          "where the reason is."
      );
    }

    if (response.status === 409 || response.status === 422) {
      throw new PayFlowError(
        `${response.status} refused: ${text}`
      );
    }

    if (response.status === 503 && attempt < 4) {
      console.error(
        `  503; retrying in ${delay}ms with the same ` +
          "idempotency key"
      );

      await sleep(delay);
      delay *= 2;

      continue;
    }

    throw new PayFlowError(`${response.status}: ${text}`);
  }

  throw new PayFlowError("gave up after five attempts");
}

/**
 * Derived from your own data, so a retry sends the same one.
 *
 * A random key regenerated on retry is not an idempotency key;
 * it is a second request.
 */
function idempotencyKeyFor(reference) {
  const digest = createHash("sha256")
    .update(reference, "utf8")
    .digest("hex");

  return `example-${digest.slice(0, 32)}`;
}

async function main() {
  if (!KEY) {
    console.error(
      "Set PAYFLOW_KEY to a sandbox key from your dashboard."
    );

    return 2;
  }

  // --- 1. Confirm the key. Creates nothing. -----------------
  const account = await call("GET", "/api/v1/merchant/account");

  console.log(`account      ${account.organization_id}`);
  console.log(`environment  ${account.environment}`);
  console.log(`key          ${account.key_identifier}`);
  console.log(
    `can do       ${account.granted_scopes.join(", ")}`
  );
  console.log();

  // --- 2. The amount you want to collect --------------------
  const order = await call(
    "POST",
    "/api/v1/merchant/payment-orders",
    {
      body: {
        merchant_order_reference: ORDER_REFERENCE,
        amount_minor_units: AMOUNT_MINOR_UNITS,
        currency: CURRENCY
      },
      idempotencyKey: idempotencyKeyFor(ORDER_REFERENCE)
    }
  );

  console.log(`order        ${order.id}`);
  console.log(
    `amount       ${order.amount_minor_units} ` +
      `${order.currency} minor units`
  );

  if (order.replayed) {
    console.log(
      "             (replayed: this reference already " +
        "existed, so no second order was created)"
    );
  }

  console.log();

  // --- 3. A URL to send your payer --------------------------
  //
  // `checkout_url` contains the session token and is returned
  // exactly once -- only its digest is stored. Redirect your
  // payer to it; do not log it, and do not put it anywhere your
  // analytics can read.
  const checkout = await call(
    "POST",
    "/api/v1/merchant/checkout-sessions",
    {
      body: {
        order_id: order.id,
        lifetime_minutes: 30,
        // HTTPS only in production. Rendered as a button your
        // payer presses, never as an automatic redirect.
        return_url: "http://localhost:3000/thank-you"
      }
    }
  );

  console.log("Open this and press Pay:");
  console.log();
  console.log(`  ${checkout.checkout_url}`);
  console.log();
  console.log(`It expires at ${checkout.expires_at}.`);
  console.log();

  const prompt = createInterface({
    input: stdin,
    output: stdout
  });

  await prompt.question("Press Enter once you have paid... ");
  prompt.close();

  // --- 4. Were you paid? ------------------------------------
  //
  // This is the authoritative answer. Never treat your payer
  // arriving back on your site as proof of payment.
  const final = await call(
    "GET",
    `/api/v1/merchant/payment-orders/${order.id}`
  );

  console.log();
  console.log(`stored status   ${final.status}`);
  console.log(`derived status  ${final.derived_status}`);

  if (final.status !== final.derived_status) {
    console.log(
      "  the two disagree, which should never happen; " +
        "contact support with the order id"
    );
  }

  for (const payment of final.payments) {
    console.log();
    console.log(`  payment    ${payment.id}`);
    console.log(`  state      ${payment.status}`);
    console.log(
      `  reference  ${payment.provider_payment_id}`
    );

    for (const transition of payment.transitions) {
      // `trigger` is the provenance: `provider_fetch` means the
      // provider answered us directly, `provider_event` means a
      // signature-checked provider webhook said so. When a
      // payment is disputed, the second is what settles it.
      console.log(
        `    ${transition.from_status} -> ` +
          `${transition.to_status}  (${transition.trigger})`
      );
    }
  }

  console.log();

  if (final.derived_status === "paid") {
    console.log("Paid. Fulfil the order.");

    return 0;
  }

  if (final.derived_status === "cancelled") {
    console.log(
      "Not paid, and no attempt is still live. Ask for a new " +
        "payment link."
    );

    return 1;
  }

  console.log(
    "Not paid yet. A payment may still be confirming; read the " +
      "order again shortly rather than creating another."
  );

  return 1;
}

try {
  process.exitCode = await main();
} catch (error) {
  if (error instanceof PayFlowError) {
    console.error(`\nPayFlow refused: ${error.message}`);

    process.exitCode = 1;
  } else {
    throw error;
  }
}
