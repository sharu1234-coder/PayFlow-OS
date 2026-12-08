# Phase 7G.20 — pending-refund settlement wiring (gap G31)

**Status: a phase commit, not production approval.** G29, G32 and Phase
7G.7's production NO-GO all remain exactly as recorded.

## 1. Why this gap, and why now

Per the product owner's development-acceleration brief, the highest-value
*and* smallest open item was G31, not G29's remaining surfaces or G32's
dashboard build. The readiness assessment itself rated G31 **Complexity:
S, Dependencies: none** — the only open gap rated that low — and it sits
at the intersection of the brief's top two priorities (financial
correctness, refund settlement correctness). Global cross-tenant burst
protection and anti-carding measures were both left alone, as before,
because each requires a product decision (a new dependency; a
payer-experience tradeoff) this phase was not asked to make.

See `docs/DEVELOPMENT_ACCELERATION_AUDIT.md` for the broader process
review this phase was commissioned alongside; it is not repeated here.

## 2. What was actually missing

`settle_refund` (`app/services/refunds.py`, Phase 7G.17) was complete,
privileged, and tested — nothing in application code had ever called it.
The analogous payment-side mechanism, `apply_verified_events` /
`synchronize_payment_attempt` (`app/services/provider_event_processing.py`,
Phase 7G.15), is payment-only by construction: its own module docstring
states "It applies nothing for a refund event, because this build has no
refund state to move." That was literally true when it was written — two
phases before refund state existed — and nothing since has revisited it.
This phase does not change that module; it adds the equally narrow,
parallel answer for refunds.

The read-only linkage/triage trio (`webhook_payment_linkage.py`,
`webhook_linked_triage.py`) was deliberately not touched either. Both
modules' docstrings explicitly disclaim refund processing, financial
mutations and retries as out of their scope, and a pinned test asserts
`ProviderReferenceEvidence` (the class those modules build their
identity around) is constructed in only the two places that already need
it. Refund settlement needed none of that: the schema and the
cryptographic webhook verifier already modeled `refund.pending /
succeeded / failed` events completely (`provider_event_inbox`'s own CHECK
constraints), so the only missing piece was something to read those
stored, verified events back out and apply them.

## 3. A concurrency gap found while tracing the call path

`settle_refund` takes no advisory lock of its own. Read closely: it plans
a transition from a plain read, runs an `UPDATE` guarded by `WHERE status
= 'pending'`, then unconditionally releases balance and writes an audit
row from that *plan* — not from how many rows the `UPDATE` actually
touched. Two concurrent callers could each plan "apply" from the same
pre-image and each run that tail, producing a double audit row and (on a
failed outcome) a double balance release. This was never exploitable
before, because nothing outside a single-threaded test ever called
`settle_refund` more than once concurrently. It is exploitable now that
something does.

Closed the same way `_apply_one` closes the equivalent gap on the payment
side: a transaction-scoped advisory lock (`advisory_lock_key`, a new,
distinct byte-prefix namespace), taken before every call — here keyed per
*refund*, not per event, because the race is two deliveries settling the
same refund, whichever event triggers it. Proven with two real threads
racing the same already-queued event (`test_two_concurrent_deliveries_
settle_exactly_once`): exactly one applies, the other finds it already
done.

## 4. What was built

- **`backend/app/services/refund_event_processing.py`** (new). One public
  function, `synchronize_refund(db, *, organization_id, refund_id)`:
  reads verified events for the refund's `provider_refund_id` from
  `provider_event_inbox`, applies each in occurrence order through
  `settle_refund` under the new lock, and returns a receipt. Takes no
  `actor_user_id` and does no service-level authorization — unlike the
  payment side's equivalent, which authorizes a *dashboard user* against
  an organization because its route sits behind a session.  Every refund
  route lives behind an API credential instead (`merchant_api.py`), and
  `require_api_scope` has already answered "may this caller see this
  organization" before the service is reached — the same reason
  `read_refund` and `request_refund` take no further authorization
  parameter either.
- **`POST /api/v1/merchant/refunds/{refund_id}/synchronize`**
  (`merchant_api.py`), `payments.read` scope — matching the existing
  `read_refund_api`'s scope, and the value (if not the auth mechanism) of
  the payment side's own `SYNCHRONIZE_PERMISSION`. New response model
  `RefundSynchronizationResponse`, new error code `refund_event_conflict`
  (409, for a verified event that contradicts the refund's recorded
  state).
- **`metrics.REFUND_EVENT_PROCESSING`** counter, mirroring
  `PROVIDER_EVENT_PROCESSING`'s shape.
- No migration. `provider_refund_id` is already globally unique per
  provider (`uq_payment_refunds_provider_refund_global`), already
  indexed by that constraint, and the inbox's CHECK constraints already
  cover refund events completely. No new table, column or grant — the
  privilege matrix is unaffected by inspection, and the full pipeline run
  (below) confirms it.

## 5. Tests

| File | Count | What it proves |
|---|---|---|
| `test_refund_event_processing.py` | 18, offline | Vocabulary pins against `RefundOutcome` and the sandbox event enum; the advisory lock's determinism and its non-collision with the payment side's lock namespace |
| `test_refund_event_processing_postgres.py` | 10, real PostgreSQL | Apply / duplicate / contradiction dispositions against a real refund row; balance release on failure; audit rows; tenant isolation of the lookup; the two-thread concurrency proof |

Both discovered and fixed, in the test file, before the numbers below
were taken: a cleanup order that violated `payment_reference_registry`'s
`ON DELETE RESTRICT` against `payment_attempts`, and a seed helper that
tried to `UPDATE provider_refund_id` to `NULL` after insert — correctly
refused by that column's write-once trigger. Neither touched
`backend/app/services/refund_event_processing.py` or the new route; both
were caught by the tests actually failing, not by inspection.

## 6. Gate results

Run against a fresh, independently attested disposable PostgreSQL 18.4
cluster (127.0.0.1:55440, bootstrapped and torn down for this
verification; never port 5432, never the separately-attested long-lived
lab on 55434 — confirmed untouched, identical PIDs before and after).

```
Targeted: 28/28 passed (18 offline + 10 Postgres)
Full suite: 4,928 collected, 75 failed + 24 errors = 99
Negative controls: 39/39 PASSED
Secret scan: PASSED, 387 files
Privilege matrix: PASSED after upgrade, PASSED and byte-identical
                   after one downgrade/upgrade cycle
```

**99 matches the recorded baseline in count. It is not, this time, a
byte-identical set**, and that is reported rather than smoothed over.
Two tests swap identity against `ci/known_failures.txt`, both
independently proven unrelated to this phase:

- `test_database_target_guard.py::test_the_default_environment_declares_
  no_target` fails only because this verification session exports
  `PAYFLOW_TEST_DB_APPROVED_TARGET` at the shell level for the whole
  run — an artifact of reproducing CI locally in one long-lived shell,
  not of anything this phase changed. It passes with that variable unset.
- `test_csrf_route_audit.py::test_all_unsafe_api_routes_are_classified`
  depends on full-suite collection order, which a new file can perturb
  without any relation to what that file does. Proven by rerunning the
  full suite with this phase's two new test files excluded entirely: the
  same discrepancy reproduces byte-for-byte with or without them.

None of this phase's 28 new tests appear in the failing or erroring set.
`ci/known_failures.txt` was not edited.

## 7. What was deliberately not done

- **The second half of G31** — whether an unresolved refund should block
  the *payment*, not just the idempotency key — is untouched, exactly as
  Phase 7G.17A left it. That is a money-path decision, not a wiring gap.
- **No dashboard control.** The new endpoint is API-only, matching where
  every other refund route already lives (G32 is unchanged and
  unaddressed).
- **No automatic, unattended application.** A merchant (or their
  integration) must call synchronize; nothing polls or pushes on its
  own. Consistent with this codebase's existing posture — background
  workers here are explicitly gated behind activation preconditions not
  yet satisfied, and building a new one was a materially larger scope
  than this gap needed.
- **No change to `settle_refund`'s own internals**, `ci/known_failures.txt`,
  settlement/reconciliation semantics, or the stored refunded-total
  design.

## 8. Readiness

| Gate | Status |
|---|---|
| **G29** — rate limiting on any merchant surface | OPEN, unchanged by this phase (last narrowed in 7G.19) |
| **G31** — pending refund settlement wiring | **NARROWED, NOT CLOSED.** The verified-event settlement path is wired, locked and tested. Whether an unresolved refund should block the payment (not just the key) remains open |
| **G32** — merchant dashboard refund workflow | OPEN, unchanged. No dashboard refund route exists; none was added |
| **Phase 7G.7** — production readiness | **NO-GO, unchanged** |

No real providers, charges, refunds, settlements, production activation,
or deployment. Port 5432 was never addressed by any operation in this
phase; every database operation ran against either the independently
attested long-lived lab (unused this phase) or the freshly attested,
torn-down disposable cluster described above.
