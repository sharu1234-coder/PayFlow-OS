# Phase 7G.13 — Tenant Isolation Completion & Idempotency Safety

**Status: PARTIAL.**

Every item this phase asked for is implemented and measured. The
status is PARTIAL for one reason, and it is not an item on the
list: while running the suites the phase required, I found that
**18 of the 33 live PostgreSQL suites cannot run and have not
been running.** That is a pre-existing defect, it is not caused
by either tenant-isolation stage, and reviving it means rewriting
those suites rather than repointing them. I measured it precisely
and scoped it out rather than half-fixing it under a phase that
was also changing row-level security underneath them.

It also corrects a claim in my own Phase 7G.12 report, which said
all 33 ran green.

---

## 1. Three Phase 7G.12 claims this phase measured as wrong

These are listed first because each one changed what this phase
did, and two of them were load-bearing for its instructions.

### 1.1 Idempotency could not have been fooled

**Phase 7G.12 said:** a reader with no tenant context would see
no idempotency record, conclude "not a replay", and create a
second payment order for a retried request.

**Measured: that cannot happen.** Both idempotency paths claim
the key before reading anything, and PostgreSQL evaluates an
`INSERT` policy on the proposed row *before* conflict
arbitration. So `ON CONFLICT DO NOTHING` does not absorb the
refusal:

| Case | Result |
| --- | --- |
| new key, no context | refused, 42501, nothing created |
| **existing key, no context** | **refused, 42501, nothing created** |
| whole path, resolver authorizing but not binding, new key | refused, nothing created |
| whole path, resolver authorizing but not binding, retry | refused, nothing created |
| replay read in isolation, no context | returns nothing |
| replay read in isolation, context bound | finds the record |

The second row is the decisive one: an existing key means the
claim conflicts and the path would reach its replay read. It
never gets there.

I was wrong in a way that is worth naming: I reasoned that
`DO NOTHING` skips `WITH CHECK` because no row is inserted, and
predicted the refusal would be absorbed. The database does not
work that way, and the probe said so.

**The instruction was still worth carrying out**, because the
protection was *positional* rather than stated. The claim happens
to be the first statement. A plausible change — "look for an
existing record first so a retry does not burn an idempotency
key" — puts an RLS-filtered `SELECT` ahead of it, and an empty
result from that read is indistinguishable from "no such key".
Both services now call `tenant_context.require_tenant`
immediately after authorizing, so the property no longer depends
on statement order.

### 1.2 One unbound path, not three

**Phase 7G.12 said** three paths reach the payment tables with
`organization_id` as a trusted argument and no authorization
step: `payment_transitions`' system triggers,
`webhook_payment_linkage`, and the sandbox orchestrator.

**Measured by parsing every module under `app/`** rather than
reading them:

| Path | Actual state |
| --- | --- |
| `payment_transitions` | already binds a context, since Phase 7G.12 |
| `sandbox_orchestrator` | emits **no statement** against any of those tables; it calls providers and delegates to the authorized services |
| `webhook_payment_linkage` | correct — queries `payment_attempts` and `payment_orders` with no authorization step |

One path needed resolving. That is why stage two was affordable
in this phase rather than being a larger piece of work.

### 1.3 Fifteen live suites ran green, not thirty-three

Covered in §7.

---

## 2. Stage two: the payment domain is fully covered

Migration `f2c7a419e8d3` completes the rollout `e5b31d7a90c4`
began.

| Table | Stage |
| --- | --- |
| `payment_orders` | two |
| `payment_attempts` | two |
| `payment_attempt_transitions` | two |
| `payment_audit_events` | one |
| `payment_idempotency_records` | one |
| `payment_attempt_idempotency_records` | one |

Six tables, six policies, one predicate. Both migrations declare
the expression independently and a test compares them, so the two
stages cannot drift:

    organization_id = NULLIF(
        current_setting('payflow.tenant_id', true), ''
    )::uuid

One expression for both `USING` and `WITH CHECK`, so a row that
cannot be read cannot be written. No `TO` clause, so each policy
applies to PUBLIC and an identity added later is confined rather
than silently unrestricted.

A test measures coverage **against the catalog** rather than
against a list: every table in the schema with a NOT NULL
`organization_id` whose name begins `payment` must have a policy.
A table added later without one fails there.

### Stage two refuses to run before stage one

Protecting the payment tables while the idempotency records were
unprotected would leave the more dangerous half uncovered — the
records are what stop a retried request from becoming a second
payment. The migration checks and refuses, measured in §6.

---

## 2b. The inventory

### Every tenant-owned table, classified

All 22 tables in the schema are classified as protected,
excluded, or (previously) deferred, and a test fails if a table
is listed nowhere, so the decision has to be made rather than
defaulted.

**Protected (6).** The whole payment domain; see §2.

**Excluded (16), each for a stated reason.**

| Tables | Reason |
| --- | --- |
| `organizations`, `organization_memberships`, `merchant_profiles` | The inputs to tenant resolution. A policy would be circular: the context cannot be bound until they are read, and they could not be read until it was bound. |
| `provider_webhook_endpoints`, `provider_webhook_credentials`, `provider_event_inbox`, `webhook_quarantine_audit` | Read by the verifier and ingest identities in order to *determine* the tenant from an endpoint token. Circular the same way. |
| `merchant_api_credentials`, `merchant_api_credential_scopes` | Read to authenticate an API key, which is what determines the tenant. |
| `users`, `user_sessions`, `auth_tokens`, `login_throttle_attempts` | No tenant column. Authentication happens before any tenant exists. |
| `audit_events` | `organization_id` is nullable, so identity events legitimately have no tenant and a policy would hide them from everyone. Already unreadable by the runtime role, which is a stronger boundary. |
| `organization_invitations` | An invitation is accepted by a user who is not yet a member, so no context can legitimately exist at that moment. |

### Every module that queries a protected table

Measured by parsing each module under `app/` and matching the
mapped entities against statement constructors, rather than by
reading them. This is the evidence that stage two is safe to
enable:

| Module | Tenant context | Tables |
| --- | --- | --- |
| `api/payment_orders.py` | resolver binds | orders |
| `services/payment_attempts.py` | resolver binds | attempts, orders |
| `services/payment_transitions.py` | binds directly | transitions, attempts, orders |
| `services/payment_order_idempotency.py` | **requires** a context | idempotency records, orders |
| `services/payment_attempt_idempotency.py` | **requires** a context | attempt idempotency records, attempts, orders |
| `services/payment_audit.py` | **requires** a context | audit events |
| `services/webhook_payment_linkage.py` | **requires** a context | attempts, orders |

    UNBOUND modules: none

"Resolver binds" means the module's only entry points call
`get_accessible_organization`, `require_organization_permission`
or `authorize_organization_action`, each of which binds on
success. "Requires a context" means the module additionally
calls `require_tenant`, so it fails loudly rather than reading an
empty result.

`api/payment_attempts_sandbox.py`,
`payments/sandbox_orchestrator.py`,
`payments/state_machine.py`, `services/webhook_triage.py`,
`services/webhook_linked_triage.py`,
`services/webhook_inbox.py` and
`services/webhook_quarantine_worker_preflight.py` mention these
tables in prose or type annotations but emit no statement against
them, which is why they are absent above. That measurement is
what corrected §1.2.

### Background and reporting paths

| Path | State |
| --- | --- |
| provider webhook ingestion | binds from the endpoint row; writes audit events |
| quarantine worker | dormant; its local-reference lookup now refuses without a context |
| expiry sweep / recovery triggers | dormant; `apply_transition` binds from its trusted argument |
| `payment_audit.list_events` | the only reporting read; authorizes, then asserts the context, then filters. No HTTP caller exists (§13.3) |

---

## 3. The one unbound path, resolved by refusal

`webhook_payment_linkage.inspect_local_payment_reference` now
calls `require_tenant` and raises `MissingTenantContext`.

**Refusal rather than binding**, and the reasoning matters:

- It is a lookup whose answer is "found" or "not found". Under a
  policy, a missing context makes it report **every** provider
  reference as unlinked — silently, inside the payment state
  machine, where a wrong "unlinked" is worse than an error.
- Its only caller is the dormant quarantine worker. Refusing
  costs nothing today and forces whoever activates that worker to
  establish a context deliberately.
- Binding from its `organization_id` argument would have made it
  a fourth binder and would have let a caller nominate its own
  tenant, which is the property the whole design exists to
  prevent.

---

## 4. Tenant context comes from authorization, not the request

This was already the intent; this phase made it structural.

`organization_rbac.require_organization_permission` previously
bound its own `organization_id` **argument** after proving
membership. The two values were equal because the query filtered
on it, but the form was weaker: a later change to the predicate
would silently make the context request-derived.

It now projects `Organization.id` and binds the value the
authorization query **returned**. Both binders are therefore
identical in form, and an AST test forbids the weaker shape:

    bind_tenant(db, organization_id)   <- fails the test

The four binders, each immediately after server-side state
established the tenant:

| Binder | Source of the tenant |
| --- | --- |
| `organization_access.get_accessible_organization` | the organization row the membership query returned |
| `organization_rbac.require_organization_permission` | the organization id that query projected |
| the provider webhook ingest path | the endpoint row an unguessable token selected |
| `payment_transitions.apply_transition` | the trusted argument its contract requires, because a system trigger has no user to authorize |

A test pins that set. No writer in `payment_audit` binds a
context for itself, so a path that reached a write without
authorizing fails closed and becomes visible.

---

## 5. Row-level security does not constrain a foreign key

Recorded because it is easy to assume otherwise, and because
assuming it would be a false assurance.

PostgreSQL performs foreign-key checks internally without
applying policies. As far as RLS is concerned, a payment attempt
could reference another tenant's order.

The schema already prevents it, through tenant-qualified
composite foreign keys that predate this phase. Read from the
live catalog rather than from the models:

    payment_attempts
        (organization_id, order_id, amount_minor_units, currency)
        -> payment_orders

    payment_attempt_transitions
        (organization_id, attempt_id)
        -> payment_attempts

The first is stronger than tenant-qualification alone: the amount
and currency are part of the key, so an attempt cannot even
disagree with its order about how much money is involved. I had
assumed a two-column key and the catalog corrected me.

The policies are a second gate over reads and writes; these keys
are what make the payment graph itself single-tenant. Stage two
refuses to run unless both exist, and the privilege gate asserts
them.

---

## 6. Migration and downgrade evidence

| Check | Result |
| --- | --- |
| `alembic upgrade head` applies `f2c7a419e8d3` | 6 tables, 6 policies |
| `alembic downgrade -1` | drops exactly stage two's three policies, leaving stage one's three |
| `alembic upgrade head` again | 6 tables, 6 policies |
| privilege matrix across the cycle | **byte-identical** |
| exactly one head, applied | `f2c7a419e8d3` |

### Precondition negative controls

Each premise was broken on purpose against the live catalog and
the migration had to refuse:

| Premise broken | Result |
| --- | --- |
| nothing (both stages applied) | preconditions pass |
| stage one not applied | refused: "Stage one of the row-level security rollout is not in place" |
| a required composite key absent | refused: "does not carry the tenant-qualified foreign key" |
| an application role holds `BYPASSRLS` | refused: "These roles hold BYPASSRLS" |

The lab was restored to revision `f2c7a419e8d3` with 6 policies
afterwards, and the probe verifies that before exiting.

---

## 7. The defect this phase found: 18 dead live suites

Requirement 10 was to run all 33 existing live suites. Running
them is how this surfaced.

**25 tests across 18 `*_postgres.py` files skip unconditionally.**
Of the 33 live suites that existed before this phase, 15 run and
18 do not. The 687 passing tests reported in §8 come from those
15.

Their opt-in guard compares the selector against the literal
database name
`payflow_payment_drill_20261117_020846_9fbac781`, which no longer
exists. **Setting the selector cannot fix them**, because the
cause is not a stale name:

- They stage three migrations themselves — `d7a2f6c8b310`,
  `e4b3c1a8d205`, `f3c2a119b607` — and assert that
  `provider_event_inbox`, `payment_attempt_idempotency_records`
  and the partial attempt index do **not** yet exist. All three
  became permanent members of the chain long ago, so that premise
  has been false ever since.
- Their shared harness asserts the schema holds exactly 11 tables
  plus `alembic_version`. It holds 22.
- It asserts the applied revision is `b2c1f20a7d31`. The head is
  `f2c7a419e8d3`.
- It asserts **no table in the schema has row-level security
  enabled**, which both tenant-isolation stages contradict by
  design.
- Its connection resolution has a legacy branch that expects the
  configured database to be `payflow_db` on port **5432**, and an
  isolated-lab branch hardcoded to port 55432. Neither matches
  the attested lab or CI.

Thirteen of the eighteen share that one harness module, so the
work has a single centre of gravity — but it is a rewrite against
the migrated schema, not a repoint.

**Why I did not do it here.** Rewriting 13 suites covering
reference ownership, triage and quarantine, while simultaneously
enabling row-level security on the tables they exercise, would
make it impossible to distinguish "I broke this" from "this was
already broken". The right sequence is to revive them first,
against a known-good schema, and then change policy underneath
them.

**What is lost meanwhile.** These suites are the live coverage
for the reference-ownership boundary, attempt concurrency,
webhook triage and the quarantine worker. Stage two's effect on
`payment_attempts` is therefore evidenced by the 15 suites that
do run plus the new tests in §8 — not by them.

One of the dead suites covers
`webhook_payment_linkage`, the module §3 changed. Rather than
rely on it, this phase added live coverage for that guard to the
new idempotency-safety suite and offline coverage to the module's
unit suite.

---

## 8. Test results

### The complete suite, database job

Run through `run_pipeline.py`, which executes exactly the steps
`.github/workflows/backend-ci.yml` executes, in the same order,
with the same scripts, against a brand-new disposable PostgreSQL
18.4 cluster on a non-protected port.

| | Phase 7G.12 | Phase 7G.13 |
| --- | --- | --- |
| collected | 3,980 | **4,032** |
| passed | 3,856 | **3,908** |
| failed | 75 | 75 |
| errors | 24 | 24 |
| skipped | 25 | 25 |
| deselected | 1 | 1 |
| recorded baseline | 99 | **99** |

    observed failures: 99
    baseline entries:  99
    SUITE GATE PASSED: the failing set is exactly the recorded
    baseline

**+52 collected, +52 passed, zero new failures and zero repaired
ones.** The gate compares by individual test identity in both
directions, so a repaired baseline failure would have failed the
build just as a new one would. `ci/known_failures.txt` was not
modified.

The 25 skipped are the 18 dead suites of §7. They were skipped
before this phase too, which is precisely why nobody noticed.

### Offline job

| | Result |
| --- | --- |
| Default-deny guard job (no target declared) | PASS |
| Full suite with no target declared | 5 failed, **3,120 passed**, 717 skipped, 191 errors |

The five failures and 191 errors are the recorded offline
baseline: tests that require a database and correctly refuse to
run without an approved target. Passed count up from 3,101.

### Live suites, against the attested lab

| | Result |
| --- | --- |
| All runnable live suites | **687 passed, 0 failed, 25 skipped** |
| `test_tenant_isolation_postgres.py` | 77 passed |
| `test_idempotency_tenant_safety_postgres.py` | 12 passed |

### New tests

| Suite | Count | Kind |
| --- | --- | --- |
| `test_idempotency_tenant_safety_postgres.py` | 12 | live |
| added to `test_tenant_isolation_postgres.py` | 25 | live |
| added to `test_tenant_context.py` | 13 | offline |
| added to `test_webhook_payment_linkage.py` | 3 | offline |
| added to `test_payment_attempt_idempotency_service.py` | 2 | offline |
| added to `test_ci_pipeline.py` | 1 | offline |
| **total** | **56** | |

### CI pipeline

**14 of 14 steps PASS.**

| Step | Result |
| --- | --- |
| 0. disposable cluster started | PASS (port 55436) |
| 1. bootstrap roles and database | PASS |
| 2. attest the CI target | PASS |
| 3. `alembic upgrade head` | PASS |
| 4. exactly one head, applied | PASS |
| 5. privilege matrix after upgrade | PASS |
| 6a. `alembic downgrade -1` | PASS |
| 6b. `alembic upgrade head` again | PASS |
| 6c. privilege matrix after the cycle | PASS |
| 6d. the matrix is identical across the cycle | PASS |
| 7. suite gate: failing set equals the baseline | PASS |
| 7b. offline guard job (no target declared) | PASS |
| 8. negative controls | PASS (14 controls) |
| 9. secret scan | PASS |

The privilege gate runs **278 assertions**, every one passing, up
from 222 in Phase 7G.12. The row-level-security section
contributes **128** of them, up from 72, having taken on the
six-table policy set, the deferral check and the
composite-foreign-key assertions.

### Secret scans

| Scan | Result |
| --- | --- |
| `scripts/check_secrets.py` | PASS |
| Pipeline step 9 | PASS |

---

## 9. The exact policy and privilege matrices

### Policies

Every protected table carries exactly one policy, measured from
`pg_policies`:

| Property | Value |
| --- | --- |
| name | `tenant_scope` |
| command | `ALL` |
| roles | `{public}` |
| `USING` | the tenant predicate |
| `WITH CHECK` | identical to `USING` |
| `relrowsecurity` | true |
| `relforcerowsecurity` | **false**, deliberately |
| owner | `payflow_migrator` on all six |

### Identities

| Identity | Behaviour under the policies |
| --- | --- |
| `payflow_migrator` | **exempt by ownership**, intended: migrations, retention pruning and incident inspection are cross-tenant by nature |
| `payflow_runtime` | confined to the bound tenant |
| `payflow_webhook_ingestor` | confined; holds INSERT on 10 columns of `payment_audit_events` and no SELECT |
| `payflow_webhook_verifier` | holds nothing on any protected table |
| PUBLIC | holds nothing |

No application role holds `BYPASSRLS` or `rolsuper`, and none
owns a protected table — asserted by the gate and by the
migration's preconditions, because an owner is exempt and
`FORCE` is deliberately not set.

### Privileges unchanged

This phase grants and revokes nothing. The privilege matrix is
byte-identical across the migration cycle. In particular
`payflow_runtime` keeps `UPDATE (provider_payment_id, status)` on
`payment_attempts`, which is gap **G16**.

**G16 is narrower, not closed.** The privilege is unchanged; it
is now confined to the bound tenant. Both halves are measured, so
neither can be mistaken for the other:

| Statement | Result |
| --- | --- |
| update own tenant's attempt | `rowcount == 1` — the gap is still open |
| update another tenant's attempt | `rowcount == 0` — confined |

---

## 10. Cross-tenant results

### Reads

| Attempt | Result |
| --- | --- |
| no predicate at all, context bound | only the bound tenant's rows |
| another tenant's identifier named explicitly | 0 rows |
| another tenant's order fetched by primary key | 0 rows |
| `count(*)` and `sum(amount)` | only the bound tenant's, so size does not leak |
| subquery over a protected table | only the bound tenant's |
| join of two protected tables | filtered on both sides |
| join of a protected table to unprotected `organizations` | the protected side still filtered |
| join condition deliberately crossing tenants | 0 rows |

### Writes

| Attempt | Result |
| --- | --- |
| insert an order for another tenant | 42501 |
| update another tenant's attempt | 0 rows affected, value verified unchanged |
| delete another tenant's rows | 42501 |
| insert a transition for another tenant | refused (policy or composite key) |
| insert an audit event for another tenant | 42501 |

### Context states

| Context | Result |
| --- | --- |
| absent | reads 0 rows; writes refused |
| empty string | identical to absent, in SQL **and** in Python |
| another tenant's | matches nothing |
| malformed | 22P02, fails closed loudly |
| `*`, `all`, `%`, `0`, `null`, nil UUID | none is a wildcard |
| non-UUID via the helper | refused in Python before reaching SQL |

### Suspended tenants

Denied by both resolvers, which bind nothing, so a following read
returns 0 rows. Measured for the audit trail, `payment_orders`
and `payment_attempts`.

### Connection-pool reuse

Measured on a pool of exactly **one** connection, so the second
session cannot be a different backend:

1. session one binds a tenant and sees its rows,
2. session two, having bound nothing, sees `current_tenant() is
   None` and **0 rows**,
3. `pg_backend_pid()` is **the same value** in both.

Point 3 is what makes it a measurement rather than a hope.
Commit and rollback are covered separately, and the same test
exists for stage one's tables and for `payment_orders`.

---

## 11. Defects found and fixed

**11.1 — My own guard broke two offline suites, and the fakes
were lying.** Adding `require_tenant` to the linkage service and
the attempt idempotency service failed 51 offline tests, because
both suites' `FakeSession.execute` asserted that every statement
was the one they expected and raised otherwise. Both fakes now
answer the context query, and deliberately do **not** record it:
several tests assert the exact number and order of statements the
service emits, and a precondition read is not one of them.

**11.2 — `current_tenant` relied on SQL to normalize the empty
string.** The query maps `''` to NULL through `NULLIF`, so a real
session cannot return one — but a test double could, and did.
`current_tenant` now normalizes in Python as well, so an empty
string cannot be presented as a bound tenant by any caller.

**11.3 — A test that was passing vacuously.**
`test_a_settled_attempt_cannot_be_cancelled` seeds its state with
an `UPDATE` on `payment_attempts`. Under the new policy that
statement silently affected **zero rows** and raised nothing, so
the attempt was never settled and the test asserted that an
unsettled attempt cannot be cancelled — which is not what it
says. It now binds a context and asserts `rowcount == 1`, so it
cannot pass vacuously again.

**11.4 — The composite foreign key was stronger than I
documented.** I assumed `(organization_id, order_id)`. The live
catalog reports
`(organization_id, order_id, amount_minor_units, currency)`. The
migration's precondition and the gate now assert the real one.

**11.5 — A fixture written against a guessed schema.** My first
stage-two fixture used `status = 'created'` for orders, which
only accepts `open`/`paid`/`cancelled`, and
`from_state`/`to_state` columns that are actually
`from_status`/`to_status` with a mandatory `reason`. Corrected
from the catalog.

### Assertions deliberately inverted

| Test | Was | Now |
| --- | --- | --- |
| `test_the_deferred_tables_are_honestly_unprotected` | the three payment tables have no policy | they do, and a second test measures coverage from the catalog |
| `test_every_protected_table_owns_the_same_policy` | three tables | six |
| `test_the_reference_privilege_gap_is_still_open` | the runtime role can update an attempt | it still can inside its tenant, **and** reaches nothing outside it |

### Harness changes are not weakened checks

Six sites bind a tenant context before a direct write or read
that the real service reaches through an authorization step. No
assertion was relaxed; two gained a second assertion, and one
(11.3) was repaired from vacuous to meaningful.

---

## 12. Safety

| Constraint | Evidence |
| --- | --- |
| Never contact PostgreSQL 5432 | Attested before every database operation; the lab is 127.0.0.1 on a non-protected port; no file created by this phase mentions the port in any form |
| Independent attestation before every operation | Run before each migration, probe, matrix measurement and suite; the postmaster start epoch was constant throughout at `1795413997.680202`, so no restart invalidated it |
| No weakened target guard | No change to `tests/_db_target_guard.py`, `tests/_lab_target.py` or any `scripts/ci_*.py` port check |
| No weakened authorization | Both resolvers keep their membership-and-status predicates; the RBAC one additionally projects the tenant it authorizes |
| No weakened privilege check | The gate gained assertions and lost none; this phase grants and revokes nothing |
| `audit_events` boundary preserved | Untouched; the stage-two migration names no table outside its three |
| No provider call, charge, refund or settlement | No outbound call in any path touched |
| No worker or state transition activated | `_require_enabled` unchanged; the quarantine worker stays dormant and now refuses without a context |
| No cloud resource, KMS change or new dependency | `requirements.txt` untouched |
| Baseline shrink-only | `ci/known_failures.txt` not modified |
| No commit, push or merge | `HEAD 5238479`, nothing staged, no commit, push or merge. The new
migration, the new live suite and all source and documentation
changes are in the working tree only. |
| Lab left clean | 21 tables, **0 rows** across all of them. Head
`f2c7a419e8d3`. Row-level security enabled on exactly six tables
with exactly six policies. Zero other client backends connected.
Residue from one interrupted run was found during the phase and
removed; the final attestation confirms the lab is clean. |

---

## 13. Remaining gaps and decisions requiring approval

**13.1 — Revive the 18 dead live suites.** §7. The single
highest-value remaining work in the test estate, and the reason
this phase is PARTIAL. It is a rewrite against the migrated
schema: drop the self-staged migrations, replace the bespoke
connection resolution with `tests/_lab_target.py`, update the
schema and revision expectations, invert the "no row-level
security anywhere" assertion, and bind a tenant context where
each suite reads or writes a protected table as the runtime role.
Thirteen of the eighteen share one harness module. I recommend
doing this as its own phase, before any further policy change, so
that breakage can be attributed.

**13.2 — Gap G16 proper.** `payflow_runtime` still holds
`UPDATE (provider_payment_id, status)` on `payment_attempts`.
Stage two confined it to the tenant; closing it needs the
column-privilege migration the reference-ownership work has been
waiting on. Note that the live suites covering that boundary are
among the eighteen in 13.1, so 13.1 should come first.

**13.3 — No HTTP endpoint reads the payment audit trail.**
Carried forward from Phase 7G.11 unchanged. `list_events` has no
application caller.

**13.4 — Retention horizons undecided.** Carried forward.
`payment_audit_events` and `login_throttle_attempts` both carry a
documented retention statement for the operator and no horizon.

**13.5 — Authorization-denial audit rows remain declined.**
Carried forward from Phase 7G.12 and explicitly not revisited.

**13.6 — Rejected webhook deliveries remain unaudited.**
Carried forward from Phase 7G.12.

---

## 14. Verdict

**PARTIAL.**

Items 1 through 9 of this phase are done and measured. Item 10 is
what exposed §7: the suites were run, and 18 of them proved
unable to run at all.

Nothing here closes a Phase 7G.7 production blocker other than
**G10**, which is now complete for the payment domain. G2, G5,
G6, G9, G11, G12, G13 and G16 are untouched, there is still no
production environment, and all work remains uncommitted.

Phase 7G.7's **NO-GO stands.**
