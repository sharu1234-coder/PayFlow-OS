# PayFlow OS — Phase 7G.15 Implementation Report

**End-to-End Payment Processing Core**

- **Date:** 2026-11-26
- **Phase status:** **PASS** for the scope of this phase.
- **Platform status:** Phase 7G.7's **NO-GO stands.** This is
  sandbox-only, development-only, and moves no money.
- **Deliverables:** this report;
  `docs/PAYMENT_API_CONTRACT.md`; migration
  `b8f3d41c7a29`; ADR 0004.
- **Not done, by instruction:** no commit, no push, no
  deployment, no cloud or KMS resource, no provider contacted.
  Port 5432 was never addressed.

## 1. What this phase was for

The brief: *"Do not leave the payment flow disconnected between
modules. Prove the complete sandbox lifecycle."*

It was disconnected in three specific places, and each one had
been measured and recorded by an earlier phase rather than
guessed at:

**No provider-backed initiation.** The only way to create a
payment attempt was `app/services/payment_attempts.py`, which
performs **no provider call** and therefore records
`provider_code = 'sandbox'` and no reference.
`PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md` §3 refused to
fix that by relabelling: an attempt that never contacted the
simulator may not claim the simulator's provenance, and the
remedy named there was "a provider-backed initiation path, not a
relabel or a mapping".

**No owner for a provider reference.**
`payment_reference_registry` did not exist in any model or
migration. `payflow_runtime` held
`UPDATE (status, provider_payment_id)` on `payment_attempts`, so
the **database** permitted the merchant identity to write and
rewrite the field that decides which provider object a payment
reconciles against. That is gap G16, and the drift detector
`test_the_reference_privilege_gap_is_still_open` existed to keep
it visible.

**No consumer for the inbox.** The webhook route has been
recording authenticated deliveries into
`payflow.provider_event_inbox` since Phase 7G.6D, and nothing
has ever read one. Its own docstring says so, and a test asserts
the route imports neither the transition service nor the
reference boundary. Evidence had been accumulating with no
consumer.

Everything else the brief asked for already existed and was
reused: the state machine (7G.5C), the transition service
(7G.5C), the pure reference-assignment policy, the provider
adapter contracts, the attempt idempotency store, the webhook
verification chain (7G.5A/7G.6D), the inbox replay guard, the
payment audit trail (7G.12) and three stages of row-level
security (7G.12/7G.13).

## 2. The sequence that was built

```
  merchant                PayFlow                provider
     |                       |                      |
     |-- POST .../payments  ->  phase 1: reserve    |
     |                       |            COMMIT    |
     |                       |                      |
     |                       |  phase 2: no transaction open
     |                       |-- create_payment --->|
     |                       |<-- reference + state-|
     |                       |                      |
     |                       |  phase 3: claim +    |
     |                       |  attempt + audit +   |
     |                       |  transition, COMMIT  |
     |<-- 201 processing ----|                      |
     |                       |<== signed webhook ===|  (verifier
     |                       |    inbox row, once   |   process)
     |-- POST .../synchronize ->  transition applied|
     |<-- 200 succeeded -----|                      |
```

### 2.1 Why three transactions

Every other payment service in this repository takes a session
and lets the caller own commit and rollback.
`initiate_provider_payment` commits twice, and that is the most
important decision in the phase:

> A database row lock is never held across a provider call.

Holding the order lock through a gateway round trip would make
one slow provider response a denial of service against every
other writer for that order — which is the risk
`PRODUCTION_READINESS_ASSESSMENT.md` records as G11, where
`payflow_runtime` has no statement or idle timeout.

The cost is that phase 2 cannot be rolled back. Everything in
§4 follows from that.

### 2.2 Why initiation needs the transition path

An initiation records the provider's own answer as a state
transition, so it refuses to run unless
`PAYMENT_TRANSITIONS_ENABLED` is set. Without it an attempt
could be created and then be unable to say what the provider
said — sitting at `created` while the provider considered it
settled. Refusing is better than a silent gap.

## 3. Where a provider reference may come from

Item 4 of the brief: *exclusively from authenticated provider
responses or verified callbacks.* Both halves are real sources
and neither is a request field, so
`ReferenceEvidenceSource` has exactly two values and a test
asserts there is no third:

| Source | What makes it trustworthy |
| --- | --- |
| `PROVIDER_RESPONSE` | The adapter this process built from a stored provider-account row returned it, synchronously. Nothing a caller sent chose it. |
| `VERIFIED_CALLBACK` | An inbox row carries it, and that row exists only because a separate process verified HMAC-SHA256 over the exact received bytes with a secret only that process can decrypt, and survived a unique constraint on the event identity. |

There is no `MERCHANT_SUPPLIED` member and no way to express
"the caller told us".

Python cannot make a dataclass unconstructible from elsewhere,
and pretending otherwise would be the same mistake as a
caller-supplied `trusted=True` flag. So the guarantee is
structural and **checked**: a test walks the syntax tree of
every module under `app/` and asserts
`ProviderReferenceEvidence` is constructed in exactly two
places — the adapter wrapper and the verified-event reader — and
in no API module. The same technique pins "no static fallback
key" in Phase 7G.14.

**A reference is not an outcome.** The type carries no state
field, and a test asserts it has no `state`, `status`,
`authorized`, `settled` or `succeeded` attribute.
`PAYMENT_REFERENCE_TRUSTED_WRITER_GATE.md` §7 states the rule
this preserves: *a valid reference does not prove a payment
succeeded.*

### 3.1 Write-once, and why the old design was not built

Four design documents specified a trusted writer that would
**assign** a reference to an existing attempt. That is not what
was built, and the difference is a strict improvement:

> `provider_payment_id` is written exactly once, in the INSERT
> that creates the attempt, and **no identity in this system
> holds `UPDATE` on it.**

An attempt row only exists once a provider outcome is in hand,
so there is never an attempt that needs a reference added
later. That removes the mutation path entirely.

`app/services/reference_assignment_boundary.py` therefore stays
fail-closed, permanently, and the reason is now better than "not
yet implemented": **the operation it guarded is not one this
schema can perform.** Its tests are unchanged and still pass.

### 3.2 The database enforces it

Application code deciding reference ownership is what G16 called
out. Three mechanisms now make it a database property.

`payment_reference_registry`, built to the shape
`PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md` §5.2
specified, with three additions that section did not have:

| Constraint | What it removes |
| --- | --- |
| `pk_payment_reference_registry` on `(organization_id, provider_code, provider_payment_id)` | one row per reference per tenant |
| `uq_payment_reference_registry_global` on `(provider_code, provider_payment_id)` | **cross-tenant reference theft.** The design document's primary key allowed two tenants to claim one provider reference, which is a contradiction rather than a conflict to resolve: a provider reference names one object at the provider. |
| `uq_payment_reference_registry_owner` on `(organization_id, owner_attempt_id)` | an attempt accumulating references |
| `claimed_at DEFAULT now()`, withheld from the INSERT grant | a backdated claim |

The global uniqueness constraint rests on an assumption, so it
is written down rather than left implicit: if a provider ever
issues colliding identifiers in separate provider accounts, this
constraint must be widened to include the account.

A `BEFORE INSERT OR UPDATE OF provider_payment_id` trigger on
`payment_attempts`, exactly as §6.4 requires: it reads the
registry with a plain `SELECT`, acquires no lock, and raises when
ownership and the proposed reference disagree. It is a
consistency assertion, not a lock acquirer.

One consequence is a property rather than an accident. The
trigger is `SECURITY INVOKER`, so the registry row has to be
visible to the writing identity — and the registry is under the
tenant row-level-security policy. **A reference write issued
without a bound tenant context sees no claim and is refused.**
Forgetting to bind the tenant fails closed. Measured, as probe
10d and as a live test.

The ordering problem this creates is real and is solved rather
than worked around: the claim must be written *before* the
attempt the trigger checks it against, while the registry's
tenant-qualified foreign key points the other way. The foreign
key is therefore `DEFERRABLE INITIALLY DEFERRED` — one of the
two waits until COMMIT, where it is still enforced in full.

## 4. How a duplicate charge is prevented

Three mechanisms, in the order they act.

**Before the call.** Phase 1 commits a reservation row, and
refuses to create one while another reservation for the same
order is unresolved. At most one initiation per order can be
between phases 1 and 3. The provider-less creator asks the same
question under the same order lock, so neither path can slip
past the other — `initiation_in_progress` is shared, and a test
asserts both paths call it.

**The call itself.** The command carries the idempotency key, so
a provider implementing idempotency returns the original payment
rather than creating a second one. The simulator does exactly
that.

**After an ambiguous call.** A retry never calls
`create_payment` again. It calls `reconcile_payment`, which is a
read. If that finds the original result, phase 3 records it; if
it finds nothing, the reservation is marked
`requires_reconciliation` — **and that status still blocks the
order.**

That last point is the one I got wrong first and had to fix; see
§8.2. An initiation whose fate is unknown is a *stronger* reason
to refuse another one than one still in flight, because
`app/payments/sandbox_provider.py` says the thing that matters
out loud: *the absence of a record is not proof that money did
not move.* Blocking one order until the provider answers, or
until an operator looks, is the cheap failure. Charging a card
twice is not.

### 4.1 The reservation's four endings

The two-value vocabulary `reserved | completed` could not
express a refused or unknown outcome, so the migration widens it
(additively — every old value is still accepted and no row is
rewritten):

| Status | Meaning | Order blocked? |
| --- | --- | --- |
| `reserved` | a provider call is in flight | yes |
| `requires_reconciliation` | a call happened; the outcome is unknown | **yes** |
| `completed` | an attempt exists for this key | no — the live-attempt index decides from here |
| `failed` | the provider refused and created nothing | no — the key is spent, the order is free |

Without the two new values an ambiguous initiation would leave a
reservation at `reserved` forever, and because the runtime holds
no `DELETE` on that table the order could never be initiated
again, with no record of why. Deleting the reservation instead
would discard the only evidence that a provider call was made.

### 4.2 A definite refusal is not an ambiguous one

`choose_provider_recovery` already draws this line —
`_DEFINITE_REJECTIONS` versus everything else — and phase 2 now
carries that decision out of the call instead of discarding it.
`_ProviderAnswer.definite_refusal` is true only for an error
kind where no money moved. For anything else, an absent provider
record proves nothing.

### 4.3 A decline that created an object is recorded

The simulator stores its record and *then* raises for a decline,
which is what a real gateway does: the payment object exists
with state failed. So it is recorded, with its reference, and
reported as a **decline** rather than a creation. Two kinds of
decline are distinguishable by whether `attempt_id` is present,
and both answer `402`.

## 5. The privilege narrowing

`b2c1f20a7d31` granted the merchant identity:

```
GRANT SELECT, INSERT ON payflow.payment_attempts
GRANT UPDATE (status, provider_payment_id) ON payflow.payment_attempts
```

After `b8f3d41c7a29`:

```
GRANT SELECT ON payflow.payment_attempts
GRANT INSERT (id, organization_id, order_id, attempt_number,
              amount_minor_units, currency, provider_code,
              provider_payment_id, status)
GRANT UPDATE (status)
```

Two separate narrowings. The table-level `INSERT` becomes a
column list, so a column added later is not insertable by
default — part of G19. And `UPDATE (provider_payment_id)` is
revoked outright, which is what makes the reference write-once.

Measured in the lab, as the migrator, with
`has_column_privilege`:

| Identity | `payment_attempts` INSERT | UPDATE |
| --- | --- | --- |
| `payflow_runtime` | 9 named columns | `status` only |
| `payflow_webhook_verifier` | none | none |
| `payflow_webhook_ingestor` | none | none |

The new tables:

| Table | `payflow_runtime` |
| --- | --- |
| `provider_accounts` | `SELECT` on 9 named columns. No INSERT, UPDATE or DELETE: provisioning is an operator operation through the migrator identity, exactly as credential provisioning already is. |
| `payment_reference_registry` | `SELECT` on 7, `INSERT` on 5. **No UPDATE** — a claim is permanent. **No DELETE** — ownership evidence cannot be erased by the application. `claimed_at` and `retired_at` withheld. |

Unchanged, and asserted again because this phase is the one that
gave the merchant process a reason to want more:
`payflow_runtime` still holds **nothing of any kind** on
`provider_webhook_credentials`, and the verifier and ingestor
boundaries are untouched. The migration issues no statement
naming either credential table — a test asserts that by reading
its own rendered SQL.

The drift detector is inverted rather than deleted. It used to
pin the *open* gap so it could not widen unnoticed; it now pins
`{"status"}`, so an edit that restored the reference write fails
CI instead of being mirrored by it. Four new negative controls
apply the four grants a future change would plausibly reach for
and require the gate to refuse each.

### 5.1 `provider_accounts`, and why it is not the endpoint table

`provider_webhook_endpoints` already carries the same account
triple, and — measured for this phase, contradicting a
convenient assumption — `payflow_runtime` **already holds
table-level `SELECT` on it.** So reusing it was possible and
would have needed no privilege change at all.

It was not reused, for three reasons, each pinned by a test:

- an endpoint allows several accounts per `(organization,
  provider)`, so resolution would need a runtime tie-break; the
  new table's primary key is `(organization_id, provider_code)`,
  making two accounts for one provider unrepresentable;
- it has no environment column, so "sandbox credentials only"
  could not be a `CHECK` constraint;
- an inbound webhook endpoint existing is not the same decision
  as a tenant being activated to initiate outbound payments.

The consistency obligation this creates is stated rather than
enforced: an operator must keep an endpoint's account triple and
its `provider_accounts` row in agreement. A foreign key from the
endpoint table would enforce it, costs nothing at runtime, and
was **not** added this phase because it touches the credential
schema and adds no enforcement to the path that actually matches
events to attempts (the inbox carries no account column). It is
named as the next narrowing in §10.

The scenario columns are what make the sandbox deterministic
without letting a caller choose its own outcome: the scenario is
operator configuration, and a request cannot influence whether
its payment succeeds.

## 6. The lifecycle, proven

`backend/tests/test_payment_lifecycle_postgres.py` —
**27 passed, 0 failed** against the attested lab, with two
applications running side by side as they would in a deployment:
the merchant application holding the runtime database identity
and no key, and the verifier application holding the
credential-read identity and the keys and no merchant
configuration.

Nothing is stubbed. The headline test
`test_the_complete_sandbox_lifecycle` performs, in order:

1. a real HTTP `POST` with a real session cookie and a real CSRF
   token, through a real RBAC check;
2. a real adapter call returning a real reference;
3. a real ownership claim and a real attempt INSERT through the
   real trigger;
4. a real HMAC-SHA256-signed webhook delivered over HTTP to the
   real verifier application, opening a real envelope-sealed
   credential and surviving the real unique-constrained inbox
   insert;
5. a real `synchronize` applying a real transition;
6. a real status read showing the result.

Measured along the way:

- the attempt's amount and currency equal the **order row's**,
  not anything a request sent;
- the registry holds exactly one claim, owned by exactly that
  attempt;
- the webhook response says
  `state_transition_authorized: false`, and the attempt does not
  move until asked;
- the history is `created → processing` with trigger
  `provider_fetch` and then `processing → succeeded` with trigger
  `provider_event`, so the record says *where each fact came
  from*;
- the second transition's `evidence_id` is the inbox row's
  identifier;
- the inbox row is still `received` with `processed_at IS NULL` —
  **the record of what a provider delivered is not editable by
  the thing that reacts to it**, because no identity holds
  `UPDATE` on that table.

### 6.1 Five deterministic scenarios, one tenant each

| Scenario | Behaviour | Result |
| --- | --- | --- |
| `pending` | accepts, reports processing | attempt at `processing`; the webhook completes it |
| `success` | accepts, reports succeeded | attempt at `succeeded` immediately |
| `declined` | creates an object, then refuses | failed attempt recorded with its reference, `402`, order free for a retry |
| `timeout_after_accept` | stores its record, then raises TIMEOUT | reconciled, **not retried**; one attempt, one claim |
| `unavailable_before_accept` | raises before storing anything | `409 unresolved`; no attempt; the order blocked against a *different* key; retrying the same key reconciles and still creates nothing |

### 6.2 Concurrency

- **Two keys, two threads, one order.** Exactly one reaches the
  provider; the loser is refused in phase 1, before any call. One
  attempt exists afterwards.
- **Two concurrent synchronizes of one attempt.** Exactly one
  `succeeded` transition row exists afterwards. The guarantee is
  `uq_payment_attempt_transitions_entry` on
  `(organization_id, attempt_id, to_status)`: an attempt enters
  any state at most once, so the loser is told it lost rather
  than applying a decision planned against state that has
  changed.
- **The provider-less path cannot jump an initiation.** Driving
  an unresolved initiation and then calling the legacy creator
  raises a conflict, and no attempt exists.

### 6.3 Tenant isolation

- Another tenant's actor reading the attempt: `404`, whether
  they name their own organization or the owner's.
- Another tenant's actor synchronizing it: `404`.
- **Tenant B signs an authentic event naming tenant A's
  reference.** The signature is valid and the delivery is
  recorded against B. A's payment does not move: `applied: 0`,
  still `processing`. The lookup is tenant-qualified in the
  statement, which it has to be — `provider_event_inbox` is
  deliberately *not* under the tenant policy, because the ingest
  identity writes it with no tenant context.
- Two tenants claiming one reference: refused by the database.

### 6.4 Events that must do nothing

- a `refund.*` event: recorded, `applied: 0`, nothing moved —
  there is no refund state to move;
- an event naming a reference no attempt owns: the inbox row
  stays `received`, which is exactly what
  `PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md` §7 requires
  — absence of a local owner is not a terminal condition and
  must never drive a quarantine;
- `succeeded` then `failed` for one reference: `409`, raised
  loudly, because silently dropping a contradiction would hide
  either a provider defect or corrupted local state;
- a duplicate event: `applied: 0` the second time, two history
  rows total.

### 6.5 Audit

Gap G14 was "no payment order, payment attempt, transition or
webhook delivery writes an audit event". An initiation and an
applied provider event each write one, attributed to
`actor_type = 'provider'` rather than to the merchant user,
because the provider is what originated the fact.

A test walks the parsed metadata of every audit row the
lifecycle wrote and asserts no key name is in a forbidden set
and no value is an endpoint token, a session token or anything
key-shaped. (It compares **parsed keys**, not substrings — see
§8.4.)

## 7. Measured evidence

### 7.1 Lab verification — 26 of 26 PASS

`lab/ownership_verify.py`, against the attested lab at
`127.0.0.1:55434`, postmaster epoch `1795627486.082566`:

both tables created; the backfilled claim for a pre-migration
reference; exactly one claim; the pre-migration attempt
byte-unchanged; one `BEFORE INSERT OR UPDATE` row trigger;
`SECURITY INVOKER` with `search_path=pg_catalog`; row-level
security plus one `tenant_scope` policy on each new table, with
`USING` and `WITH CHECK`; the deferred tenant-qualified foreign
key; the widened reservation vocabulary; the three uniqueness
properties; nine insertable attempt columns; `status` the only
updatable one; the registry claim-and-read only; provider
accounts read-only; the credential table still unreachable.

Eight negative probes, each in a rolled-back transaction, all
refused:

| Probe | Result |
| --- | --- |
| rewrite a reference | `42501` |
| insert an unclaimed reference | *provider payment reference is not claimed in the ownership registry* |
| insert a reference claimed by another attempt | *claimed by another payment attempt* |
| write a reference with no tenant context | refused — fails closed |
| re-point a claim | `42501` |
| delete a claim | `42501` |
| backdate a claim | `42501` |
| activate its own provider | `42501` |

### 7.2 Migration cycle — 13 of 13 PASS

`lab/ownership_cycle.py`:

- with one claim present, **the downgrade refuses**:
  *1 provider reference claim(s) exist. Dropping the registry
  would discard the only record of which attempt owns which
  provider object* — and the revision is unchanged;
- with the registry empty, downgrade applies; both tables, the
  trigger and the function are gone;
- the downgrade restores **exactly** what `b2c1f20a7d31`
  granted: `UPDATE (provider_payment_id, status)` and table-level
  `INSERT`;
- re-upgrade applies, and the privilege matrix is
  **byte-identical across the cycle**.

### 7.3 The CI pipeline, run end to end

`ci_sim/run_pipeline.py` builds a brand-new disposable
PostgreSQL 18 cluster on port 55436 and executes exactly the
steps the GitHub Actions workflow executes, with the same
scripts, in the same order.

**PIPELINE PASSED — 14 of 14 steps.**

| Step | Result |
| --- | --- |
| 0. disposable cluster on 55436 | PASS |
| 1. bootstrap four roles and the database | PASS |
| 2. attest the CI target | PASS |
| 3. `alembic upgrade head` | PASS |
| 4. exactly one head, applied | PASS |
| 5. privilege matrix after upgrade | PASS |
| 6a/6b. downgrade -1 and re-upgrade | PASS |
| 6c. privilege matrix after the cycle | PASS |
| 6d. the matrix is identical across the cycle | PASS |
| 7. suite gate: the failing set equals the baseline | PASS |
| 7b. offline guard job, no target declared | PASS |
| 8. negative controls | PASS |
| 9. secret scan | PASS |

```
suite totals: {'tests': '4266', 'failures': '75',
               'errors': '24', 'skipped': '25'}
75 failed, 4142 passed, 25 skipped, 1 deselected,
108 warnings, 24 errors in 404.94s

baseline entries: 99
observed failures: 99
SUITE GATE PASSED: the failing set is exactly the recorded
baseline
```

`ci/known_failures.txt` is **unchanged at 99 entries.** Nothing
was added to it, nothing was reclassified, and no failure was
hidden as an environment skip. The gate fails on a repaired
failure as well as a new one, so the count being identical is a
measurement rather than a coincidence.

Against Phase 7G.14's final run: **+125 passing tests** (4,017 →
4,142) and **28 fewer skips** (53 → 25).

#### The skips that stopped being skips

Twenty-eight of them, and the reason is worth recording because
it was a hole in the simulator rather than in the code.

The GitHub workflow has set `PAYFLOW_ENVELOPE_TEST_DB` since
Phase 7G.14, and the local pipeline simulator did not, so the
envelope live suite was **skipping locally while running in
CI** — the opposite of what a pipeline simulator is for. Adding
that selector and the new `PAYFLOW_LIFECYCLE_TEST_DB` made both
suites run here, and both pass on a freshly bootstrapped
cluster. The simulator now mirrors the workflow's selector list
exactly.

### 7.4 Negative controls — 26 of 26 PASS

Twenty existing controls, plus six added this phase. Each new
one applies the grant a future change would plausibly reach for
and requires the privilege gate to refuse it **for the right
reason**, not merely to fail:

| Control | Deliberate grant | Result |
| --- | --- | --- |
| 9a | `UPDATE (provider_payment_id)` to the merchant identity — the restoration of gap G16 | refused |
| 9b | `UPDATE (owner_attempt_id)` on the registry — a claim that could be re-pointed, which is the single change that turns the registry into a comment | refused |
| 9c | `DELETE` on the registry — ownership evidence that could be erased | refused |
| 9d | `INSERT` on `provider_accounts` — a tenant able to activate its own provider and choose its own simulator outcome | refused |
| 9e | all four revoked | the matrix passes again |
| 9f | — | the restored matrix is byte-identical to the original |

Control 9c found a defect in itself on the first run: the gate
refused as required, but my expected-reason string had drifted
from the check's label after I renamed it. The control reported
*"refused, but without the expected reason"* and failed, which
is exactly what a needle is for — a control that accepted any
refusal would pass while the gate refused for an unrelated
reason.

### 7.5 Every live suite, against the attested lab

All 36 `*_postgres.py` files, with every selector set, against
the independently attested disposable lab:

```
747 passed, 25 skipped, 94 warnings in 237.94s
```

**Zero failures.** Phase 7G.14's equivalent run was
720 passed, 25 skipped — so the +27 is exactly this phase's new
live suite, with nothing else disturbed.

The 25 skips are unchanged and are the eighteen architecturally
obsolete suites reported in Phase 7G.13 §13.1, which that phase
recommended repairing as its own piece of work. They are not
this phase's selectors: every selector a test module declares is
set both here and in the GitHub workflow, and
`test_every_declared_selector_is_set_in_ci` fails the build
otherwise.

### 7.6 Test counts

| Suite | Result |
| --- | --- |
| `test_payment_lifecycle.py` (offline, new) | 64 passed |
| `test_payment_lifecycle_postgres.py` (live, new) | 27 passed |
| `test_payment_attempt_idempotency_service.py` | 45 passed |
| `test_provider_webhook_http_postgres.py`, `test_tenant_isolation_postgres.py`, `test_identity_privileges_postgres.py`, the two privilege suites and the new live file, together | 354 passed |
| `test_reference_trusted_writer_integration.py` and the four other document-pinned suites | 135 passed |

## 8. Defects found by running, not by review

Seven. Each one changed the code, and none was found by reading
it.

### 8.1 Creating a function granted EXECUTE to the world

`CREATE FUNCTION` grants `EXECUTE` to `PUBLIC` by default, so
creating the ownership trigger function handed the privilege to
every role in the cluster — **including
`payflow_webhook_verifier` and `payflow_webhook_ingestor`, which
hold nothing else in the database at all.**

The CI privilege gate caught it: *payflow_webhook_verifier holds
no function or sequence privilege* — FAIL. That gate exists for
exactly this, and
`PAYMENT_REFERENCE_TRUSTED_WRITER_GATE.md` §6 states the rule
outright: *do not grant function EXECUTE to PUBLIC by default.*

Whether revoking it breaks the trigger is a question about
PostgreSQL's privilege model that the documentation can be read
two ways on, so it was **measured** rather than assumed:
`lab/function_acl_probe.py` revoked `EXECUTE` from `PUBLIC` and
then, as `payflow_runtime` with no `EXECUTE`, had a claimed
reference accepted and an unclaimed one refused by that exact
function. A trigger function is invoked by the trigger
mechanism; the privilege is checked when the trigger is created,
not each time it fires.

The migration now revokes immediately after creating the
function and before creating the trigger, so the privilege is
never held by anyone for a window a concurrent session could
use.

### 8.2 "The order stays blocked" was not true

I wrote that an unknown provider outcome leaves the order
blocked until it is resolved. It did not. Marking the
reservation `requires_reconciliation` moved it out of
`reserved`, so `initiation_in_progress` stopped reporting it,
and **a different idempotency key could have started a second
payment for the same order** — the exact duplicate charge the
whole design exists to prevent.

Both statuses are now unresolved and both block. Retrying the
same key against an unresolved reservation now resumes
(reconcile-only) rather than refusing, which makes the retry the
recovery path for a provider that answered late instead of
needing an operator for the common case. Pinned by
`test_only_unresolved_statuses_block_an_order` and by the live
test that tries a second key and is refused.

### 8.3 An ambiguous failure was settled as a definite decline

The first version of phase 2 returned `None` both for "the
provider refused and created nothing" and for "the call failed
in a way that says nothing about whether money moved", and the
orchestrator treated a fresh `None` as a decline. That is wrong
in the one direction that matters: an outage or a timeout whose
reconciliation finds no record would have **freed the order and
reported a decline** when the honest answer is that the outcome
is unknown.

`choose_provider_recovery` already drew that line, so the fix
was to carry its decision out of the call rather than discard
it.

### 8.4 Two of my own tests were wrong in opposite directions

`test_a_declined_payment_creates_no_attempt` expected no attempt
at all. The simulator stores its record before refusing, as a
real gateway does, so the honest expectation is a recorded
*failed* attempt with its reference — which also made the
API's answer better (`402` with the attempt, rather than `201`
for a refusal).

`test_no_audit_row_carries_a_secret_or_a_token` searched the
rendered JSON for the substring `signature`, and matched
`"signature_verified": true` — a boolean saying a signature was
checked. Substring matching over JSON was wrong in both
directions: it would also have missed key material stored under
an innocuous key name. It now walks the parsed structure,
compares key names exactly, and scans values for anything
key-shaped.

### 8.5 A structural test was asking about the wrong name

`test_provider_registry_has_no_application_callers` searched for
`register_sandbox`. The resolver calls `ensure_sandbox`, which
registers on first use, so the test would have reported "no
application callers" forever — a structural test that had
quietly stopped testing anything. It now asks about both names
and asserts there is exactly one caller.

### 8.6 A text search counted an explanation as a caller

`test_boundary_has_no_callers_in_application` read raw file
text, so two modules that *explain in a docstring* why the
assignment boundary is permanently closed counted as callers.
That is precisely the failure mode `tests/_source_inspection.py`
was written for — its own docstring records that it has happened
here before — and the test now compares code with prose
removed.

### 8.7 A negative control that would have accepted any refusal

Control 9c grants `DELETE` on the registry and requires the
privilege gate to refuse. On its first run the gate did refuse —
and the control **failed anyway**, reporting *"refused, but
without the expected reason"*, because I had renamed the gate's
check to say "no table-level destructive privilege" and the
control was still looking for "no destructive privilege".

That is the needle doing its job. A control that accepted any
non-zero exit would pass while the gate refused for a completely
unrelated reason, which is how a negative control quietly stops
being evidence. The needle is now the gate's own wording, with a
comment recording why it is not a paraphrase.

## 9. Refunds: the exact prerequisites

Item 10 of the brief permits documenting the prerequisite rather
than inventing unsafe logic, and that is the correct answer
here. A refund needs somewhere to live, and there is nowhere:

1. **No refund record.** No table, no model, no migration. A
   repository-wide search for a table whose name contains
   "refund" returns nothing, and a test asserts that.
2. **No refund state.** `RefundState` exists as a pure contract
   and is persisted nowhere. The attempt status `CHECK` has no
   refund value, and `forward_pairs()` has no refund transition.
3. **No ownership shape for a refund reference.** The registry's
   `CHECK` admits `^sim_pay_[0-9a-f]{32}$` only. A
   `sim_ref_...` reference cannot be claimed, so a refund could
   not be given the write-once ownership a payment now has.
4. **No amount arithmetic.** Partial refunds need a remaining
   balance that is a stored, constrained quantity rather than a
   sum computed at read time. The simulator does this in memory;
   a ledger does not get to.
5. **No reversal semantics in the state machine.** Every
   transition it allows is forward, by rank. A refund is not a
   payment moving backwards and must not be modelled as one.

What exists and is deliberately unused: the adapter contract has
`create_refund`, the orchestrator exposes it, the `refunds.request`
permission is in the RBAC vocabulary, and the inbox accepts
`refund.*` events — so a refund delivery **is** durable
evidence, waiting for a consumer. Applying one today would be an
unrecorded financial mutation.

A test asserts no service in `app/services/` calls
`create_refund`.

## 10. What is still open

### 10.1 Residuals of this phase

**The merchant runtime can still write the inbox.** It holds
table-level `SELECT, INSERT` on `provider_event_inbox` from
`f3c2a119b607`. So within the merchant process, provider-event
evidence is only as trustworthy as the runtime identity.

This is reported rather than fixed, and the reasoning matters:
the runtime **already** holds `UPDATE (status)` on
`payment_attempts`, so an attacker who has the runtime identity
can move a payment's status directly and gains nothing by
forging an inbox row. The privilege is not the boundary that
matters; `provider_payment_id` is, and that one is closed. The
real remedy is a separate processor identity in a separate
process, which needs G2 (no production environment exists). No
test suite was re-plumbed to chase a change with no behavioural
gain.

**An unresolved outcome needs a human and there is no human
path.** If a provider never has a record of an ambiguous call,
the order stays blocked and only a migrator-level edit clears
it. Retrying the same key reconciles, which handles the common
case. Marking a reservation `failed` *without* provider
confirmation is a decision, and there is no authenticated
operator identity to make it — the same blocker as everywhere
else. A reviewed operator path is the next piece of work here.

**The orphan window is narrow, not zero.** The in-progress guard
means no new attempt can appear between phases 1 and 3, so phase
3 should never conflict. If it does anyway, the code reports
`requires_reconciliation` and never retries — but a real
provider payment then exists unrecorded until someone looks.
Eliminating the window entirely would require holding a lock
across the provider call, which is the trade §2.1 refuses.

**The endpoint/account consistency obligation** is an operator
rule, not a constraint. §5.1 names the migration that would make
it one.

**The simulator's state is process-local.** A reconciliation in
a multi-worker deployment may reach a worker that never saw the
original call and will correctly report an unknown outcome. That
is a property of a simulator, and the adapter refuses to run
outside development.

### 10.2 Gap register movement

| Gap | Before | After |
| --- | --- | --- |
| G16 reference-ownership registry; runtime grant open | PARTIALLY VERIFIED | **CLOSED.** Registry built, grant narrowed, trigger installed, drift detector inverted, four negative controls added. |
| G14 audit coverage is identity-only | PARTIALLY VERIFIED | **NARROWED.** Initiation and verified-event processing write payment audit events. Order creation and merchant cancellation already did. |
| G10 tenant isolation | PARTIALLY VERIFIED | **NARROWED.** Row-level security stage three covers both new tables. |
| G19 runtime holds table-level privileges | PARTIALLY VERIFIED | **NARROWED.** `payment_attempts` INSERT is now column-scoped; both new tables are column-scoped from the start. |
| G4 no real provider integration | NOT IMPLEMENTED | Unchanged. Everything here is `sandbox_sim`, in four `CHECK` constraints. |
| G2, G3, G7, G11, G12, G13, G20, G26 | — | Unchanged. |

Unchanged and still true: **eighteen live PostgreSQL suites
cannot run** (25 skips), reported in 7G.13 §13.1 and recommended
there as its own phase. Phase 7G.7's **NO-GO stands.**

## 11. Decisions required

Only these. The engineering in scope is done and measured.

1. **The operator path for an unresolved initiation.** Who may
   mark a provider outcome refused without provider
   confirmation, and through what authenticated identity. Today
   the order simply stays blocked, which is safe and
   indefinite.
2. **The endpoint-to-account foreign key** (§5.1). It touches
   the credential schema, so it is a reviewed change rather than
   one I made while here.
3. **Whether the merchant API credential path ships** (G20).
   This phase's routes are session-authenticated only, so there
   is still no server-to-server merchant integration.
4. **A real provider** (G4), which changes the AAD surface, the
   event vocabulary, four `CHECK` constraints and the
   outbound-credential question at once. The adapter contract
   and the registry are provider-neutral in shape; the
   constraints are not, deliberately, because a schema that
   admitted an unimplemented provider would be describing a
   capability that does not exist.

## 12. Scope compliance

- No commit, no push, no merge. `HEAD` unchanged.
- No deployment, no cloud resource, no KMS resource.
- No provider contacted; no charge, refund or settlement.
- No worker activated. The quarantine worker remains disabled.
- All database work in the independently attested disposable lab
  at `127.0.0.1:55434`, re-attested immediately before every
  operation. **Port 5432 was never addressed.**
- No guard weakened, no privilege granted beyond those listed in
  §5, no test weakened to pass, and no entry added to
  `ci/known_failures.txt`.

### Closing attestation

Taken after the last database operation of the phase:

```
[PASS] 1. port and address: 127.0.0.1:55434
[PASS] 2. data directory:
       C:/Users/deepi/AppData/Local/payflow-lab-20261123/data
[PASS] 3a. major version: server_version_num=180004
[PASS] 3b. postmaster start: epoch=1795627486.082566
[PASS] 4. database and owner: payflow_lab_20261123
       owned by payflow_migrator
[PASS] 5. roles: no superuser, createdb, createrole,
       replication or bypassrls attribute on either
[PASS] 5b. superuser roles: payflow_lab_admin
[PASS] 6. unexpected active clients: 0 other client backends
[PASS] 7. alembic revision: current=['b8f3d41c7a29']
[INFO] payflow schema holds 24 tables
[INFO] 8. this process connected only to 127.0.0.1:55434;
       port 5432 is a separate postmaster and is not addressed
       anywhere in this run
ATTESTATION PASSED
```

The postmaster start epoch is identical to the one every
operation in this phase was taken against, so no restart
invalidated an attestation mid-phase.

The lab holds no residue — zero rows in `provider_accounts`,
`payment_reference_registry`, `payment_attempts`,
`payment_orders`, `payment_attempt_idempotency_records`,
`provider_event_inbox`, `payment_audit_events`,
`payment_attempt_transitions` and `organizations` — and the two
end-state properties hold:

```
runtime payment_attempts UPDATE columns: ['status']
ownership function ACL: {payflow_migrator=X/payflow_migrator}
```

### Repository state

`HEAD` is `5238479`, unchanged. Nothing is staged, nothing is
committed, nothing is pushed. The secret scan passes over 327
files.
