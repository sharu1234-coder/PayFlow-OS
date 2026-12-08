# Phase 7G.23 — payment operations & reconciliation readiness (gap G31)

**Status: a phase commit, not production approval.** G29's
remaining items, G30, and Phase 7G.7's production NO-GO all remain
exactly as recorded.

## 1. Why this batch

The brief asked for an evidence-based audit before any
implementation, framed around four objectives: reassess G29/G30/G31,
find the highest-value dashboard workflow gap, assess reconciliation
readiness, and resolve the refund-reconciliation policy question.
A read-only discovery pass across `app/services/refunds.py`,
`app/services/refund_event_processing.py`,
`app/services/refund_throttle.py`, `app/api/dashboard.py` and
`docs/security/PRODUCTION_READINESS_ASSESSMENT.md` settled each
objective with evidence, and two of the brief's own premises turned
out to be already resolved rather than open:

- **The throttle-vs-replay ordering the brief flagged (§5) is not a
  defect.** `enforce_refund_rate_limits` runs before the idempotency
  replay lookup deliberately — `refund_throttle.py`'s own module
  docstring states the reasoning: a limiter placed after the replay
  lookup is trivially bypassed by one valid key plus one completed
  refund. Reviewed and closed in Phase 7G.18. No change made.
- **The G31 "distinct unresolved refund requests may create
  separate reservations" behaviour the brief described is true, but
  it is not a new finding.** It is exactly what
  `PRODUCTION_READINESS_ASSESSMENT.md`'s G31 entry already recorded
  from Phase 7G.17A's own measurement, pinned by
  `test_a_new_key_after_an_unresolved_refund_holds_more`. Confirming
  it again added no evidence the register did not already have.

What the audit found instead, by reading the code rather than
re-reading the register, was a **confirmed defect no prior phase had
recorded**: a refund reservation that reaches
`requires_reconciliation` (the provider's answer is unknown) had **no
path back from that state at all**. `refunds.py`'s own module
docstring has said since Phase 7G.17 that a retry calls
`reconcile_refund` — a read — rather than `create_refund` again; in
the actual code, a second request carrying the same idempotency key
was refused the instant the held reservation was found, before that
retry could ever run. Nothing else could resolve it either:
`synchronize_refund` requires a `refund_id`, and a reservation at
this status never gets one, because the ledger row it would need is
written in phase three — the phase this status means a request never
reached. It was also invisible: no row anywhere named it, so a
merchant comparing the order page's "refunded or reserved" figure
against an empty refunds table saw a gap with no stated reason. This
is the single coherent batch this phase implements: close that
dead end, make the backlog it leaves countable and visible, and put
the one genuine policy question — stacking — to the product owner
with the new mitigation already in hand.

## 2. What was built

**One additive migration**, `c2f84a9e71b3_refund_reconciliation_
backlog.py` (down-revises the confirmed head `b4d7f29a63e8`): adds
`payment_attempts.pending_reconciliation_count` (`BigInteger NOT
NULL DEFAULT 0`, `CHECK >= 0`), and grants the one matching `UPDATE`
to `payflow_runtime` — the same shape Phase 7G.17's
`refunded_minor_units` addition used. A plain counter, not a
boolean, because more than one reservation can independently reach
`requires_reconciliation` on the same attempt (the stacking G31
already documented); a boolean cleared by the first of several to
resolve would misreport the rest as settled. `app/models/payments.py`
carries the matching column and `CHECK`.

**The retry path, in `app/services/refunds.py`.** `request_refund`
now loads the attempt before checking for a held reservation
(previously the other way around — a pure reordering, no behaviour
change for the attempt-not-found case). When a held reservation's
status is `requires_reconciliation`:

- its stored `request_fingerprint` is compared against the incoming
  request's own fingerprint (attempt, amount, currency, reason);
- a **mismatch** is refused as `idempotency_key_reused`, the same
  code a reused key with different values already gets on a settled
  refund — without this check, a caller could "retry" its way into
  resolving someone else's stuck reservation with its own amount;
- a **match** calls `provider.reconcile_refund` — never
  `create_refund` again — and, if that resolves, records the outcome
  through `_record_refund_outcome`, a new helper extracted from the
  phase-three logic a fresh request already used, now shared by
  both paths. Resolving decrements `pending_reconciliation_count`.
  Still ambiguous, it raises `RefundUnresolved` again and leaves the
  counter untouched — one stuck reservation, counted once, however
  many times it is checked.

`pending_reconciliation_count` is incremented at the point a
reservation first becomes `requires_reconciliation` (unchanged
otherwise). The pre-existing, deliberately-unchanged behaviour — a
*different* key on the same attempt still opens its own independent
reservation and stacks — is untouched and now additionally measured
by this counter.

**Passthrough and dashboard**, mirroring the Phase 7G.22
`refunded_minor_units` pattern exactly: `payment_status.py`'s
`AttemptStatusView`/`_ATTEMPT_COLUMNS` carry the new column;
`dashboard.py`'s `_attempt_payload` includes it plus a `pending_
retry` field (normally `None`); `create_refund_view` accepts an
optional `idempotency_key` form field (validated against
`^dashrf_[0-9a-f]{32}$`) as an alternative to deriving one from the
page's nonce, and populates `pending_retry` with the exact
attempt/amount/currency/reason/key a request just failed under when
it raises `RefundUnresolved`. `dashboard_pages.py`'s `_refund_
control` shows an "Awaiting the provider: N refund(s) not yet
confirmed" row whenever the count is nonzero — on every page load,
not only right after a failure — and, when `pending_retry` names
this attempt, renders a small "check again" form (hidden
idempotency_key/amount/currency/reason, no nonce) in place of the
ordinary refund form, so resubmitting it replays the exact stuck
request rather than starting a new, independent one.

No new route. No new authorization path, no new rate limiter — the
retry still runs through the same `enforce_refund_rate_limits` and
`authorize_principal` calls every refund request already does.

## 3. The policy decision (Objective D)

The one genuine product-policy question this phase surfaced — should
a *new, distinct* refund request be refused while
`pending_reconciliation_count > 0` on the same attempt, rather than
proceeding independently as it does today — was put to the product
owner directly, with both the mechanism (cheap: the counter already
exists, no further migration) and the risk (a backlog that never
resolves, such as the sandbox's `unavailable_before_accept`
scenario, would make the payment permanently unable to receive any
further refund, with no manual recovery tool) stated.

**Decided: leave the behaviour unchanged.** No blocking check was
added. The recorded reasoning: the stored-balance `CHECK` on
`refunded_minor_units` already bounds total exposure regardless of
how many reservations are open — stacked refunds can delay and
accumulate, but the sum can never exceed the captured amount — and
this phase's two fixes (visibility, retry) close the actual risk
stacking created without needing to also forbid it.
`test_a_new_key_after_an_unresolved_refund_holds_more` continues to
pin exactly the current behaviour.

## 4. Tests

`backend/tests/test_refund_api_http_postgres.py`: new `_pending_
reconciliation_count` helper; `test_retrying_an_unresolved_refund_
with_the_same_key` rewritten for the new behaviour (a same-key retry
against `unavailable_before_accept` now gets 503 `refund_unresolved`
again, not 409 `refund_requires_reconciliation`, because the retry
is actually attempted); new
`test_a_mismatched_retry_is_a_conflict_not_a_resolution`;
`test_an_unavailable_provider_holds_the_balance_and_says_so` and
`test_a_new_key_after_an_unresolved_refund_holds_more` gained
`pending_reconciliation_count` assertions (1 and 2 respectively, the
latter proving the counter correctly reflects stacking).

`backend/tests/test_refund_dashboard_postgres.py`: new tenant
`"ambiguous"` (`refund_scenario = unavailable_before_accept`); new
helpers `_pending_reconciliation_count`, `_retry_key`, `_check_
again`; two new tests —
`test_an_unresolved_refund_is_visible_and_check_again_is_honest`
(the backlog is shown, "check again" is offered, checking again
stays honestly unresolved, opens no second reservation, and a fresh
page load still shows the true remaining refundable balance beside
the explained backlog) and
`test_a_mismatched_check_again_is_refused_not_resolved`.

`backend/tests/test_merchant_product.py`: the shared sample payment
dict gained `pending_reconciliation_count: 0` and `pending_retry:
None` — already-passing generic markup invariants (heading levels,
no raw stored status, sandbox banner on every page) are unaffected.

**Known, deliberate coverage gap.** No test proves a retry's
`reconcile_refund` call can resolve a stuck reservation to success
or failure, because the sandbox simulator
(`app/payments/sandbox_provider.py`) has no scenario that is
ambiguous on first contact and answerable only on a later retry:
`unavailable_before_accept` never stores anything a later look could
find, and `timeout_after_accept` stores its result *before* raising,
so the very first inline reconcile (already part of the pre-existing
phase-two logic) resolves it immediately — there is no window in
which a second, later reconcile behaves differently from the first.
That resolving branch is exercised by code — it reuses `_record_
refund_outcome`, the exact path every successful and declined
refund in the suite already exercises — not by an integration test.
Recorded here as a simulator limitation, not an application gap;
extending the simulator with a new scenario was judged out of scope
for this phase.

## 5. Gate results

Run against a fresh, independently attested disposable PostgreSQL
cluster, bootstrapped and torn down for this verification. Never
port 5432 or 5433; the separately long-lived instances on 55434 and
55440 confirmed untouched before and after, under the same process
IDs throughout.

```
Single Alembic head:        PASS, c2f84a9e71b3 -- chain and DB agree
Migration round trip:       PASS -- downgrade (-1) then upgrade
                             (head) clean, on a fresh zero-count
                             table
Targeted (6 files):         367 passed, 0 failed, 0 errors
  test_refund_dashboard_postgres.py:              12/12
  test_refund_api_http_postgres.py:              107/107
  test_refunds_postgres.py:                        39/39
  test_refund_event_processing_postgres.py:        10/10
  test_checkout_flow_postgres.py:                  56/56
  test_merchant_product.py:                       143/143
Secret scan:                 PASS, 395 files
Privilege matrix:            PASS; byte-identical across a full
                              downgrade/upgrade cycle, including the
                              one new, deliberate grant below
Negative controls:            39/39 PASSED
test_ci_pipeline.py:           72/72 PASSED
test_payment_lifecycle.py:     67/67 PASSED
Full suite:                   4,962 collected (+2 over Phase
                              7G.22's 4,960, from the two new
                              dashboard tests), 75 failed + 24
                              errors = 99, an EXACT identity match
                              to ci/known_failures.txt -- 0 new,
                              0 fixed
```

**One self-caught issue during verification, fixed before this
report.** The first verification pass found the new grant
(`GRANT UPDATE (pending_reconciliation_count) ON payment_attempts`)
itself correct, but three locations still pinned the *old*,
two-column expectation `{status, refunded_minor_units}` from before
this phase — exactly the kind of pin Phase 7G.17's own
`refunded_minor_units` addition had to widen when it landed, and
the comments already explained this. Widened in all three, in the
same change:

- `scripts/ci_privilege_matrix.py`'s `RUNTIME_ATTEMPT_UPDATE`
  frozenset and its printed check label;
- `backend/tests/test_ci_pipeline.py::test_the_matrix_pins_the_
  closed_reference_gap`'s matching frozenset;
- `backend/tests/test_payment_lifecycle.py::test_the_attempt_
  insert_columns_are_real_columns`'s database-owned-columns set.

Before the fix, this was the one new full-suite failure beyond the
99-entry baseline and the cause of 12 (of 39) negative-control
sub-failures reporting as failed — every actual "detects a widened
grant" check was already firing correctly; the sub-failures were
all downstream of the same stale three-column expectation, not three
separate issues. Re-verified clean after the fix, on a second fresh
disposable cluster: the numbers above are from that run.

## 6. What was deliberately kept minimal, not hidden

- **No change to the stacking policy.** §3 above.
- **No simulator scenario added** to exercise the retry's
  resolving branch end to end; §4 above records why and what proxy
  coverage exists instead.
- **No new route, no new authorization path, no new rate limiter.**
  The retry is additional logic inside the existing `request_refund`
  entry point, not a new surface.
- **README.md was not touched.** Nothing this phase did makes any
  line in it newly wrong — no new route, no changed feature-status
  claim. Its "Refunds | Planned (nothing exists...)" line, already
  flagged as stale in the Phase 7G.22 report, remains exactly as
  stale as it was; fixing five-plus phases of unrelated
  documentation drift is still out of scope for a batch this size.

## 7. Readiness

| Gate | Status |
|---|---|
| **G29** — rate limiting on any merchant surface | OPEN, unchanged |
| **G30** — hosted checkout shares an origin with the dashboard | OPEN, unchanged |
| **G31** — pending refund settlement path | **CLOSED.** Settlement wiring (7G.20), the stacking policy question now has an explicit, recorded answer, and the previously-unrecorded dead-end defect (no recovery path for a `requires_reconciliation` reservation) is fixed and tested (7G.23) |
| **G32** — merchant dashboard refund workflow | IMPLEMENTED (7G.22), unchanged |
| **Phase 7G.7** — production readiness | **NO-GO, unchanged** |

No real providers, charges, refunds, settlements, production
activation, or deployment. Every database operation in this phase
ran against freshly attested, torn-down disposable clusters.
