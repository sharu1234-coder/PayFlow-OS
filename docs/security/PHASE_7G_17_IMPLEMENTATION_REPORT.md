# Phase 7G.17 — The Refund Ledger

**Money out.** The one hole in the payment core that everything
downstream — settlement, reconciliation, disputes, merchant
reporting — was waiting on.

Phase 7G.15 recorded five concrete prerequisites for refunds and
declined to invent any of them, on the grounds that applying a
refund with nowhere to record it would be an unrecorded financial
mutation. This phase builds four of them and answers the fifth in
policy.

**Status: PASS for the phase scope. Phase 7G.7's NO-GO for live
traffic still stands**, unchanged by this work.

---

## 1. What was asked, and what this answers

The master brief is a multi-month roadmap across twenty sections.
This phase takes the highest-priority item in dependency order:
section 5 item 16, "refund initiation where supported", which
section 6 lists as a required adapter capability and which
`PAYMENT_API_CONTRACT.md` §6 recorded as not implemented.

It does **not** attempt sections 4 (subscription billing), 7
(routing), 8 (AI), 14 (differentiators) or 17 (compliance), nor
the settlement, reconciliation and dispute parts of section 9.
Section 10 of this report says what order those should come in
and why.

---

## 2. The five prerequisites

Phase 7G.15 §9 listed these. Each is answered here.

| # | Prerequisite | Answer |
| --- | --- | --- |
| 1 | No refund record | `payflow.payment_refunds`, 17 columns, 15 CHECKs |
| 2 | No refund state | `status IN ('pending','succeeded','failed')`, matching `RefundState` |
| 3 | No ownership shape for a refund reference | Its own write-once, globally unique column — **not** a widened registry |
| 4 | No amount arithmetic | `payment_attempts.refunded_minor_units`, a stored column with a bounding CHECK |
| 5 | No reversal semantics | Answered in policy: a refund has its own forward-only lifecycle and is not a payment reversed |

### 2.1 Why the registry was not widened

Prerequisite 3 said the shortest route was to widen the payment
reference registry's CHECK, which admits `^sim_pay_[0-9a-f]{32}$`
only. That was considered and rejected for three reasons:

- its one-owner invariant is `UNIQUE (organization_id,
  owner_attempt_id)`. A refund is owned by a refund, not an
  attempt, so holding refunds there would mean making
  `owner_attempt_id` nullable and adding a second owner column —
  weakening the invariant the registry exists to enforce;
- its privilege model and trigger were reviewed and approved for
  payment references specifically. Changing them is a change to
  an approved security boundary;
- nothing is gained. The two properties the registry provides —
  global uniqueness and write-once ownership — are provided here
  by two unique constraints and a trigger on the refund table.

`ADR 0004` has been updated to record this divergence from what
it anticipated. The registry CHECK is unchanged, and a test
asserts it still refuses `sim_ref_`.

---

## 3. The deliberate divergence from Hyperswitch

`juspay/hyperswitch`'s `crates/diesel_models/src/refund.rs` was
read in full for this phase. It stores `total_amount` (the
payment) and `refund_amount` (this refund) and has **no aggregate
column**: the refunded total is summed when needed.

We diverge, and the reason is the whole design:

> A sum computed at read time cannot be constrained.

Two concurrent partial refunds can each read the same prior
total, each find room, and each be admitted — leaving the ledger
over-refunded with no constraint violated.
`payment_attempts.refunded_minor_units` is therefore a stored
column carrying `CHECK (refunded_minor_units <=
amount_minor_units)`. Over-refunding is a constraint violation
rather than a race, and the service's conditional `UPDATE` turns
it into a clean refusal instead of an error.

**Verified behaviourally:** refunding the exact captured amount
is accepted; one minor unit more is refused by PostgreSQL, by
name, as the table owner.

What was adopted rather than invented:

- **`connector_refund_id` is `Option`** in Hyperswitch. Ours is
  nullable for the same reason — the reference does not exist at
  request time, because the provider mints it in response.
- **`RefundStatus` defaults to `Pending`.** So does ours. A
  refund that started `succeeded` would be a claim about money
  nobody has moved yet.
- **Hyperswitch carries a `ManualReview` status. We did not copy
  it.** No manual-review workflow exists, and a state no code
  can leave is a trap, not a feature.
- **Razorpay's minimum of INR 1.00 per refund** is adopted as a
  100-minor-unit floor — with a carve-out Razorpay's docs do not
  state: the last remainder is always refundable in full, or a
  payment refunded down to 50 paise could never be closed.
- **Razorpay refuses refunds on uncaptured payments.** So does
  ours: only a `succeeded` attempt is refundable, not merely a
  terminal one. `authorized` is not captured.
- **Razorpay's `X-Refund-Idempotency`** became the existing
  `Idempotency-Key` header, because this API already has one and
  a second idempotency mechanism would be two things to get
  right.

---

## 4. What was built

| File | Lines | What it is |
| --- | --- | --- |
| `app/payments/refund_policy.py` | 561 | Pure policy: arithmetic, refusals, lifecycle |
| `alembic/versions/b4e8c2f71a05_payment_refunds.py` | 1,069 | The ledger, its privileges, RLS and trigger |
| `app/models/refunds.py` | 316 | The model |
| `app/services/refunds.py` | 1,328 | Reserve → call → record |
| `tests/test_refund_policy.py` | 809 | 55 offline tests |
| `tests/test_refunds_postgres.py` | 814 | 39 tests against real PostgreSQL |

Modified: `app/api/merchant_api.py` (two routes),
`app/payments/provider_resolution.py` (two adapter methods),
`app/core/config.py`, `app/core/metrics.py`,
`app/models/payments.py`, `app/models/payment_audit.py`,
`app/models/__init__.py`, `scripts/ci_privilege_matrix.py`,
`scripts/ci_negative_controls.py`,
`.github/workflows/backend-ci.yml`, and seven test files whose
guards the ledger made false (§7).

### 4.1 The transaction shape

Deliberately the same as `payment_initiation.py`, because a
refund has the same hard problem: an outbound call that cannot be
rolled back.

```
1. reserve    one transaction, commits
2. call       no transaction at all
3. record     one transaction, commits
```

**A database row lock is never held across a provider call** —
the risk `PRODUCTION_READINESS_ASSESSMENT.md` records as G11.

### 4.2 How a double refund is prevented

Four mechanisms, in the order they act.

1. **The stored balance.** Incremented before any provider is
   asked, bounded by a CHECK. Two concurrent requests cannot
   both find room for the same money: the second one's
   conditional `UPDATE` matches no row and it is told to
   re-plan. This is the mechanism that does not depend on a
   single line of Python being correct.
2. **The reservation.** A row in `payment_idempotency_records`
   with `operation = 'create_refund'` — a value that CHECK has
   admitted since the payment foundation migration, which is why
   no schema change was needed for it.
3. **The call itself** carries the idempotency key, so a
   provider implementing idempotency returns the original refund.
4. **After an ambiguous call**, a retry never calls
   `create_refund` again. It calls `reconcile_refund`, which is a
   read. If that finds nothing, the reservation is marked
   `requires_reconciliation` **and the reserved balance stays
   held**, because the absence of a provider record is not proof
   that money did not move.

### 4.3 Where the reference comes from

Only from a `RefundResult` the adapter returned, written **once,
at INSERT**. `provider_refund_id` is in `INSERT_COLUMNS` and
absent from `UPDATE_COLUMNS`; no identity holds `UPDATE` on it;
and a trigger refuses a change even from the table's owner.

This is the rule Phase 7G.15 established for payment references,
applied unchanged — and it is why a refund row is created *after*
the provider call rather than before it.

The refund methods on `AuthenticatedProvider` deliberately
produce **no** `ProviderReferenceEvidence`. A refund reference
must not acquire the authority to name a payment, so the
syntax-tree test asserting only two methods construct
`PROVIDER_RESPONSE` evidence still holds.

### 4.4 What the runtime may not do

No `DELETE`, no `TRUNCATE`, no `REFERENCES`, no `TRIGGER`.
`UPDATE` on three columns — `status`, `completed_at`,
`failure_code` — so a recorded refund's amount, attempt, tenant,
idempotency key, creation time and provider reference are
immutable. Both webhook identities hold nothing at all.

One additive grant on an existing table: `UPDATE
(refunded_minor_units)` on `payment_attempts`. Nothing else about
an attempt became writable, and the matrix asserts the exact set.

### 4.5 Row-level security

`payment_refunds` **is** covered, unlike `checkout_sessions`. The
exclusion there was specific: a checkout token is what
*establishes* the tenant, so a tenant predicate would be
circular. A refund is reached only after a principal has already
proved a tenant, so it takes the shared `tenant_scope` policy
with the identical predicate.

---

## 5. Verification

### 5.1 The pipeline

**PASSED 14/14** against a freshly bootstrapped disposable
cluster on port 55436.

```
suite totals: {'tests': '4572', 'failures': '75',
               'errors': '24', 'skipped': '25'}

baseline entries: 99
observed failures: 99
SUITE GATE PASSED: the failing set is exactly the recorded
baseline
```

`ci/known_failures.txt` is **unchanged at 99 entries.** Nothing
added, nothing reclassified, no failure hidden as an environment
skip. The gate fails on a repaired failure as well as a new one,
so an identical count is a measurement rather than a
coincidence.

Against Phase 7G.16's final run: **+99 tests** (4,473 → 4,572),
the same 99 baseline, the same 25 skips.

**Negative controls: 39 of 39** (32 existing, plus seven added
here). **Secret scan: 363 files.**

### 5.2 The seven new negative controls

Each applies the grant a future change would plausibly reach for
and requires the privilege gate to refuse it **for the right
reason**, not merely to fail.

| Control | Deliberate grant | Why it matters |
| --- | --- | --- |
| 11a | `UPDATE (provider_refund_id)` on refunds | A refund that could be re-attributed to a different provider record |
| 11b | `UPDATE (amount_minor_units)` on refunds | A ledger whose amounts can be edited is not a ledger |
| 11c | `DELETE` on refunds | Refund evidence that could be erased |
| 11d | `SELECT` to the verifier | The identity holding the provider decryption key reading merchant refunds |
| 11e | `UPDATE (amount_minor_units)` on attempts | Raising the captured amount to allow a larger refund |
| 11f | — | The matrix passes again after all five revokes |
| 11g | — | The restored matrix is byte-identical to the original |

### 5.3 Measured results

| Suite | Result |
| --- | --- |
| `test_refund_policy.py` (offline) | **55 passed** |
| `test_refunds_postgres.py` (real PostgreSQL) | **39 passed** |
| Refund schema verification | **51 checks passed** |
| Refund invariants, as the table owner | **27 checks passed** |
| Refund lifecycle end to end | **29 checks passed** |
| `POST /payments/{id}/refunds` over real HTTP | **16 checks passed** |
| Full pipeline | **14/14 PASS** |

The end-to-end run refunds a payment the sandbox adapter
*actually made*, taken through `initiate_provider_payment`.
Seeding `payment_attempts` directly made the adapter refuse with
`INVALID_REQUEST` — correctly, since it is an in-memory simulator
and had no record of the payment. A refund test against a payment
that never happened would not be a refund test.

---

## 6. Defects found and fixed

### 6.1 Every CHECK constraint was misnamed

The naming convention is
`ck_%(table_name)s_%(constraint_name)s`, so passing an
already-prefixed name produced
`ck_payment_refunds_ck_payment_refunds_amount_positive` — and
three names exceeded PostgreSQL's 63-character limit and were
truncated with a hash, making them **undroppable by name from a
later migration**.

Only `ck` interpolates the given name; `uq`, `fk`, `pk` and `ix`
do not, which is why every other constraint came out correct and
the defect was invisible in a summary.

My first verification counted names starting with `ck_` and
passed. The test now compares the exact name **set** against what
the migration declares, and separately asserts no name is doubled
or over 63 characters.

### 6.2 `MerchantUserPrincipal` carries no organization

Deliberately — a user may belong to several, so the organization
is a per-call parameter. The service read
`principal.organization_id`, which would have failed for every
dashboard refund. The tenant is now an explicit parameter that
`authorize_principal` verifies against an API credential's own
organization, or against a user's membership.

### 6.3 A settled refund could not be inserted

CHECK constraints are evaluated per statement, so inserting a
settled status and then filling in `completed_at` makes the first
statement violate `(status = 'pending') = (completed_at IS
NULL)`. Both are now written at `INSERT`, and `INSERT_COLUMNS`
grew to 17 to say so.

### 6.4 The receipt was read after commit — twice

`bind_tenant` is scoped to the transaction, so a read after
`db.commit()` runs with no tenant bound and row-level security
correctly answers nothing. The service hit this, and then the
HTTP route hit it again. The receipt now carries its own
timestamps so no caller needs a second read.

### 6.5 A credential was printed

A psycopg DSN parse error printed the lab migrator's password,
because psycopg embeds the whole connection string in that
exception message. The credential was rotated immediately and the
probes switched to SQLAlchemy, which masks passwords in every
repr and error it raises.

The lab is a disposable local cluster, but "never print a
secret-bearing connection string" is not conditional on the
target's importance. Recorded here rather than quietly fixed.

---

## 7. The nine guards the ledger made false

Every one of these failed in the first pipeline run because it
asserted something that was true only while refunds did not
exist. **None was deleted and none was loosened.** Where a pinned
list had to grow, the property it was really protecting was added
as its own standing assertion, so the next addition cannot erode
it.

| Guard | Was | Now |
| --- | --- | --- |
| `test_no_refund_can_be_recorded_in_this_build` | no table may contain "refund" | the ledger exists **with** the properties that make a refund trustworthy |
| *(split out)* | — | the registry still refuses `sim_ref_` — the prerequisite deliberately not solved by widening |
| `test_no_service_performs_a_refund` | no service may call `create_refund` | exactly one may, and the set is pinned at one |
| *(added)* | — | that service calls it through `AuthenticatedProvider`, never a raw simulator |
| *(added)* | — | that service **never writes** `provider_payment_id` |
| `test_no_module_updates_the_provider_reference_column` | textual scan | allowlists `refunds.py`, earned by the proof above |
| `test_the_attempt_insert_columns_are_real_columns` | `{created_at}` database-owned | `{created_at, refunded_minor_units}` |
| `test_the_registry_grant_is_claim_and_read_only` | scanned **raw text** | scans code without prose |
| `test_every_tenant_table_is_classified` | three RLS stages | four, reading the migration's own list |
| `test_only_the_approved_modules_bind_a_tenant_context` | 8 modules | 9, with the authorization order recorded |
| `test_every_protected_table_owns_the_same_policy` | 8 tables | 9 |
| `test_the_matrix_pins_the_closed_reference_gap` | `== {status}` | `== {status, refunded_minor_units}` **plus** a standing assertion that `provider_payment_id` is never in it |

### 7.1 The two the API endpoint broke

Added after the first green run, so they are listed separately.

**`test_no_merchant_api_request_model_accepts_a_financial_fact`**
forbids `payment_id` on any request model — "a caller that could
state a status could state success". My `RefundRequest` named the
payment in the body. The fix was not a carve-out: the payment
moved into the **path**, as a subresource
(`POST /payments/{payment_id}/refunds`). Better REST shape, and
the guard holds unchanged. Amounts were never forbidden —
`CreateOrderRequest` states one — because a refund amount is a new
instruction rather than a restatement of something the ledger
already holds.

**`test_only_the_approved_modules_bind_a_tenant_context`** caught
the `GET` route calling `bind_tenant` itself. A route binding a
tenant is precisely what that test exists to prevent, so the bind
moved into `read_refund`, where it belongs: a caller that has to
remember to bind will eventually forget.

One of these deserves its own note.
`test_the_registry_grant_is_claim_and_read_only` asserted that
exactly one migration mentions `payment_reference_registry`, by
scanning raw file text. It failed because this migration's
docstring *explains why it did not widen the registry* — and the
explanation was counted as ownership. It now scans code with
prose removed, which is what it always claimed to measure.

**The first pipeline run failing was the system working.**
`GRANT UPDATE (refunded_minor_units)` is a deliberate widening of
a boundary four earlier phases had pinned shut, and seven of the
nine failures were that one grant being caught by the gate built
to catch exactly it.

---

## 8. Transparency

### 8.1 Fees

Unchanged and still none. The platform has no fee model — no
column, no calculation, no field on any request or response —
and a refund keeps nothing. `test_there_is_no_fee_on_a_refund_either`
walks every column and CHECK on the refund table, because a
refund that quietly kept a fee would be the most expensive place
for that claim to stop being true.

### 8.2 States

A refunded payment still has status `succeeded`, and the API
reference says so explicitly, because a merchant reconciling
against a payment status would otherwise wait forever for a
change that never comes. `refunded_minor_units` and
`refund_posture` (`none` / `partial` / `full`) are what to read.

### 8.3 The merchant's reason is a closed vocabulary

Six values, not free text. The value is rendered on a page and
read back in an audit trail, and free text in either place is an
injection surface and an unbounded-cardinality hazard.

---

## 9. What is NOT built, stated plainly

- **No dashboard UI.** There is no refund button and no refunds
  list in the merchant dashboard. The ledger and the API are
  complete; the server-rendered surface is not. A merchant
  integrating over HTTP can refund today; a merchant who only
  uses the dashboard cannot.
- **No webhook-driven settlement.** `settle_refund` exists and is
  tested at the policy level, but no webhook handler calls it, so
  a `pending` refund stays pending until something does. The
  sandbox resolves synchronously, which is why this has not
  surfaced in testing — and is exactly why it is called out
  here.
- **No refund in the hosted checkout or receipt pages.** A payer
  is not told about a refund.
- **No reconciliation tooling.** A refund marked
  `requires_reconciliation` blocks further refunds on that
  payment and there is no authenticated operator identity to
  resolve it (the same gap ADR 0004 records for payments).
- **No rate limiting** on the refund endpoint. Gap **G29** is
  unchanged and now matters more: `MAX_REFUNDS_PER_ATTEMPT = 32`
  is defence in depth, not a substitute.
- **No real provider.** Sandbox adapter only, gated on
  `sandbox_refunds_enabled`, which is **off by default** and
  switchable independently of payment initiation so that a
  merchant-operations incident can stop refunds without stopping
  the ability to take payments.

---

## 10. Recommended next order

In dependency order, with the reason each comes where it does.

1. **G29, rate limiting.** It is now the largest single gap. A
   compromised credential with `refunds.request` is bounded only
   by 32 refunds per payment and the refundable balance. This is
   a launch blocker and is self-contained.
2. **Webhook-driven refund settlement.** Closes §9's second item
   and is small — the policy and the privilege already exist.
3. **The refund UI.** Makes the feature reachable by merchants
   who do not write code.
4. **Settlements and reconciliation.** Both read the refund
   ledger, which is why they come after it and not before.
5. **Subscription billing (brief §4).** The ₹499 plan has no
   model at all. Independent of everything above, so it can run
   in parallel.
6. **Compliance readiness (brief §17).** Document-only, needs
   current RBI research, and should precede any real-provider
   conversation rather than follow it.
7. **Routing (brief §7) and AI (brief §8)** last, deliberately.
   Routing needs more than one real provider to route between,
   and the genuinely useful, cost-free part of the AI section —
   deterministic failure explanations from normalized provider
   errors — needs the error corpus that real providers produce.

---

## 11. Gate status

| Gate | Status |
| --- | --- |
| Phase 7G.17 scope | **PASS** |
| Pipeline | **PASS 14/14** |
| Suite gate vs baseline | **PASS**, 99 == 99, file untouched |
| Negative controls | **PASS**, 39/39 |
| Production GO/NO-GO | **NO-GO**, unchanged — see `PRODUCTION_READINESS_ASSESSMENT.md` §7 |

No real payments. No real refunds. No provider calls. No
deployment. No commit or push. Port 5432 was never addressed;
every database operation ran against the independently attested
disposable lab on port 55434, or the pipeline's own bootstrapped
cluster on 55436, and the target was re-attested before each
session of work.
