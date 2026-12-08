# Phase 7G.12 — Webhook Audit Integration & Tenant Isolation

**Status: PARTIAL.**

Workstream A is complete. Workstream B is implemented for three
tables and deliberately not implemented for three more, with the
cost of finishing it measured rather than estimated. The
authorization-denial audit rows this phase instructed me not to
build were not built.

Calling this PASS would overstate it: the two tables that matter
most for tenant isolation — `payment_orders` and
`payment_attempts` — are not yet under a policy, and a test
asserts that so no document in this repository can claim
otherwise.

---

## 1. What changed

### New files

| File | Lines | Purpose |
| --- | --- | --- |
| `backend/alembic/versions/d9e2a73c48f1_webhook_audit_insert.py` | 447 | The ingest identity's INSERT grant on the audit trail |
| `backend/alembic/versions/e5b31d7a90c4_tenant_row_level_security.py` | 378 | Row-level security and one policy per protected table |
| `backend/app/services/webhook_audit.py` | 240 | The audit record for one webhook delivery |
| `backend/app/core/tenant_context.py` | ~230 | Binding, reading and requiring the database-side tenant |
| `backend/tests/test_payment_audit_webhook.py` | 840 | Offline guards for the webhook audit write |
| `backend/tests/test_webhook_audit_postgres.py` | 1170 | Live verification of the ingest identity's write |
| `backend/tests/test_tenant_isolation_postgres.py` | 1191 | Live verification of tenant isolation |
| `backend/tests/test_tenant_context.py` | 499 | Offline guards for the context and the policies |
| `backend/tests/_migration_head.py` | 77 | The single migration head, computed rather than pinned |

### Modified

| File | Change |
| --- | --- |
| `app/services/payment_audit.py` | `INGESTOR_INSERT_COLUMNS`, `blind_insert_statement`, `record_blind_deduplicated_event`; `list_events` now asserts a bound context |
| `app/services/provider_webhook_verification.py` | Step 6: the audit write, in the delivery's own transaction |
| `app/services/organization_access.py` | Binds the tenant context on a successful resolution |
| `app/services/organization_rbac.py` | Binds it after the permission check passes |
| `app/services/payment_transitions.py` | Binds it from the trusted `organization_id` for system triggers |
| `app/core/metrics.py` | `AUDIT_RECORDS` gained the `write_only` outcome |
| `scripts/ci_privilege_matrix.py` | `assert_webhook_audit_boundary`, `assert_tenant_row_level_security`, an AST cross-check against the service's column list |
| `scripts/ci_negative_controls.py` | Control 7: two forbidden grants applied on purpose, each refused |
| `.github/workflows/backend-ci.yml` | Two new suite selectors |
| `tests/_source_inspection.py` | Every read is now BOM-tolerant |
| 12 test files | The hardcoded head revision removed |
| 5 test files | Harness reads and seeds now bind a tenant context |

### Migrations

    before this phase   c8b4e27a91d6
    added               d9e2a73c48f1   webhook audit insert grant
    added               e5b31d7a90c4   tenant row-level security
    head                e5b31d7a90c4   single, applied

Downgrade and re-upgrade verified for both, one step at a time.
The privilege matrix after the full cycle is **byte-identical** to
the matrix before it, and the intermediate downgraded state is
byte-identical to the pre-grant state.

---

## 2. Workstream A — the webhook audit event flow

### Where the row is written, and why there

    1  endpoint selection      unguessable token selects one
                               endpoint row, which supplies the
                               tenant from SERVER state
    2  credential selection    lifecycle policy names which
                               versions may verify now
    3  secret opening          AEAD, bound to the endpoint row
    4  signature verification  HMAC over the raw received bytes
    5  replay protection       unique-constrained inbox insert
    6  audit record            <- added by this phase

Step 6 runs inside `ingest_provider_webhook`, on the same session
as step 5, so the delivery and the record of it commit together
or not at all. It is not in the HTTP route, for two reasons: this
is the only point at which both the authenticated evidence and
the durable inbox identity exist, and the route commits
afterwards, so a row written there would be outside the
delivery's transaction.

The write is mandatory — no `try`/`except` anywhere around it, and
a test parses both modules' ASTs to assert no `Try` node contains
the call. A delivery whose audit write fails is answered 503, not
202.

### The five evidence stages stay five facts

Requirement 9 asked that receipt, structural validity, signature
verification, provider authentication and inbox acceptance be
distinguished. The audit row records them as five separate
metadata fields rather than one "authenticated" boolean, and
records `state_transition_authorized` as a literal `False` — the
same evidence boundary the HTTP response states field by field.
A test asserts no code path can set it true.

### What is recorded

| Delivery | Event type | Outcome | Dedupe key |
| --- | --- | --- | --- |
| accepted | `provider_webhook.accepted` | `succeeded` | `provider_webhook:accepted:<inbox record id>` |
| redelivered | `provider_webhook.duplicate` | `duplicate` | `provider_webhook:duplicate:<inbox record id>` |

Both keys are derived from the durable inbox record identifier, so
**at most two audit rows exist per delivery identity, forever.**
A delivery redelivered twelve times yields two rows; measured.
The trail therefore grows with the number of distinct event
identities a provider signs — which requires the signing secret —
and not with request volume.

Metadata carries the five stages, `replayed`,
`state_transition_authorized: false`, the provider's claimed event
type, `endpoint_id`, `credential_version` and
`credential_status`. Deliberately absent: the endpoint token
(the shared secret in the URL), the signing secret, any
signature, the request body and its hash preimage, and the client
address. A test extracts every field name, removes the five stage
names, and checks the rest against a forbidden-substring list;
it also asserts no stored value exceeds 36 characters, so a
secret or a digest cannot hide in a value.

`actor_type` is `provider` and `actor_id` is the provider code.
An identifier that would violate the column's CHECK is **dropped
rather than passed through**, because the CHECK aborts the
transaction and that transaction holds the inbox row — a
malformed identifier would otherwise turn a legitimate delivery
into a failure. Measured live: `operator@example.com` as
`actor_id` is refused with 23514.

### What is NOT recorded, and why

**Rejected deliveries are not in the trail.** This is a decision,
stated rather than discovered:

1. There is no business transaction to join. The ingest session is
   rolled back on rejection, so the row would have to be
   committed separately and best-effort. A write that must be
   swallowed on failure is evidence nobody can rely on.
2. It would be attacker-driven. A caller holding a leaked endpoint
   token but no signing secret can send unlimited unverifiable
   bodies, and nothing in a rejected delivery is trustworthy
   enough to deduplicate on — the body is unverified by
   definition, so hashing it yields an attacker-chosen key.
3. Turning a failed audit write into an HTTP error would make the
   uniform 401 non-uniform, which is exactly what tells a prober
   whether its endpoint token is real.

This is the same hazard class as the authorization-denial rows
this phase instructed me not to build ("Do not create an
unbounded attacker-controlled audit insertion path"), so I
applied the instruction to it as well. Rejections remain in
`WEBHOOK_DELIVERIES` metrics and the structured log. A bounded
alternative is offered in §9 for decision.

---

## 3. The ingestor privilege matrix, before and after

Measured with `has_table_privilege` and `has_column_privilege`
against the attested lab, for all four roles across all three
relevant tables.

### `payflow.payment_audit_events`

| Role | Before | After |
| --- | --- | --- |
| `payflow_migrator` | owner, all 7 table privileges | unchanged |
| `payflow_runtime` | no table privilege; SELECT 12, INSERT 11 | unchanged |
| `payflow_webhook_verifier` | nothing | unchanged |
| `payflow_webhook_ingestor` | **nothing** | **INSERT on 10 columns; no SELECT; no table privilege** |

The ten: `organization_id`, `event_type`, `subject_type`,
`subject_id`, `actor_type`, `actor_id`, `outcome`,
`correlation_id`, `dedupe_key`, `event_metadata`.

Withheld on purpose: `id`, `occurred_at` (server-side only, so no
chosen key and no backdating) and **`related_order_id`** — a
webhook delivery has no payment order, and linking a provider
event to one is a separate boundary that is still closed.

### Unchanged boundaries, re-measured

| Boundary | Measured |
| --- | --- |
| `provider_event_inbox` / ingestor | SELECT 8, INSERT 10 — the Phase 7G.6E numbers, unmoved |
| `audit_events` / runtime readable | `['created_at', 'id']` — the Phase 7G.5B surface, unmoved |
| `audit_events` / ingestor | nothing, in all four column privileges |
| Tables the ingestor can reach | exactly two |

**Exactly one of the twelve role/table entries changed.** A diff
of the full before/after matrix shows a single difference: the
ingestor's INSERT column list on the audit trail, from `[]` to the
ten above.

### The grant's shape constrains the code

Three measured refusals, each 42501, each a reason the write path
looks the way it does:

| Statement | Why it is refused |
| --- | --- |
| `... ON CONFLICT DO NOTHING RETURNING id` | `RETURNING` references `id`, and PostgreSQL requires SELECT on every referenced column |
| `... ON CONFLICT (organization_id, dedupe_key) DO NOTHING` | the arbiter references `dedupe_key`, which is writable but not readable |
| `INSERT ... (..., related_order_id) ...` with a NULL value | INSERT privilege is checked per **named** column, value irrelevant |

So `record_blind_deduplicated_event` uses an untargeted
`ON CONFLICT DO NOTHING` with `.inline()`, reads nothing back, and
builds its values from a dedicated ten-column tuple rather than
the eleven-column one the runtime path uses.

---

## 4. CI negative-control results

The privilege gate runs 222 assertions in total; the
row-level-security section contributes 72, the audit-trail
section 52 and the ingestor section 24. Negative control 7 applies the two grants a
plausible future change would reach for, and requires the gate to
refuse each:

| Applied on purpose | Gate must say |
| --- | --- |
| `GRANT SELECT (dedupe_key) ON payment_audit_events TO payflow_webhook_ingestor` | "ingestor can read no column of the payment audit trail" |
| `GRANT INSERT (related_order_id) ON payment_audit_events TO payflow_webhook_ingestor` | "ingestor cannot write related_order_id on the audit trail" |

Each is then revoked, the gate must pass again, and the restored
matrix must be byte-identical to the original.

The gate also cross-checks the migration's column list against
`payment_audit.INGESTOR_INSERT_COLUMNS` — read by parsing the
module's AST rather than importing it, because a privilege gate
that cannot run without application configuration is a gate that
gets skipped.

---

## 5. Workstream B — tenant isolation architecture

### The inventory

All 22 tables in the schema were classified, and a test fails if
any table is listed nowhere, so the decision has to be made
rather than defaulted.

**Protected (3).** Every access path provably binds a context
first.

    payment_audit_events
    payment_idempotency_records
    payment_attempt_idempotency_records

**Deferred (3).** §6.

    payment_orders
    payment_attempts
    payment_attempt_transitions

**Excluded (16), each for a stated reason.**

| Tables | Reason |
| --- | --- |
| `organizations`, `organization_memberships`, `merchant_profiles` | The inputs to tenant resolution. A policy would be circular: the context cannot be bound until they are read, and they could not be read until it was bound. |
| `provider_webhook_endpoints`, `provider_webhook_credentials`, `provider_event_inbox`, `webhook_quarantine_audit` | Read by the verifier and ingest identities in order to *determine* the tenant from an endpoint token. Circular the same way. |
| `merchant_api_credentials`, `merchant_api_credential_scopes` | Read to authenticate an API key, which is what determines the tenant. |
| `users`, `user_sessions`, `auth_tokens`, `login_throttle_attempts` | No tenant column. Authentication happens before any tenant exists. |
| `audit_events` | `organization_id` is nullable, so identity events legitimately have no tenant and a policy would hide them from everyone. It is also already unreadable by the runtime role, which is a stronger boundary. |
| `organization_invitations` | An invitation is accepted by a user who is not yet a member, so no context can legitimately exist at that moment. |

### Where the context comes from — the load-bearing decision

Four places bind it, each immediately after server-side state
established the tenant, and a test pins the set:

| Binder | The tenant comes from |
| --- | --- |
| `organization_access.get_accessible_organization` | the organization row a membership query returned |
| `organization_rbac.require_organization_permission` | the identifier a membership-and-permission query just proved |
| the provider webhook ingest path | the endpoint row an unguessable token selected |
| `payment_transitions.apply_transition` | the trusted argument its contract already requires, because a system trigger has no user to authorize |

It is **never** bound from an identifier a request supplied, and
that is the whole point. Bound from the request, a policy
comparing a row's tenant against it would be comparing the
request to itself and would stop nothing. Bound from the
authorization result, a read whose own `WHERE` clause is wrong, or
absent, still returns only rows belonging to the tenant the caller
was actually authorized for.

No writer in `payment_audit` binds a context for itself, and a
test asserts that. A path that reached a write without
authorizing fails closed and becomes visible.

For the system-trigger case the honest description is narrower: a
policy there is a **consistency** gate, not an authorization gate.
It cannot say whether the caller was entitled to that tenant, but
it does guarantee that every row one transaction touches belongs
to the one tenant the caller declared, so a system path cannot mix
two tenants. That distinction is written into the code comment,
not just this report.

### The policy

One expression, used for both `USING` and `WITH CHECK`, so a row
that cannot be read cannot be written:

    organization_id = NULLIF(
        current_setting('payflow.tenant_id', true), ''
    )::uuid

`current_setting(name, true)` rather than the one-argument form,
which raises 42704 when the setting was never set and would make
the first statement on a fresh connection fail differently from
every later one.

`set_config(name, value, true)` rather than `SET LOCAL`, because
`SET LOCAL` takes no bind parameters and using it would mean
formatting a value into SQL text. The value is validated as a
UUID in Python as well, so neither path depends on the other.

Each policy is created with no `TO` clause, so it applies to
PUBLIC: an identity added later is confined rather than silently
unrestricted.

---

## 6. Measured behaviour

### Every context state

| Context | Result | Measured as |
| --- | --- | --- |
| absent | 0 rows read; a write refused 42501 | `test_an_absent_context_reads_nothing`, `..._writes_nothing` |
| empty string | identical to absent | `test_an_empty_context_behaves_like_an_absent_one` |
| another tenant's | 0 rows, including under an explicit cross-tenant `WHERE` | `test_naming_another_tenant_returns_nothing` |
| malformed | 22P02, fails closed loudly | `test_a_malformed_context_fails_closed_loudly` |
| `*`, `all`, `%`, `0`, `null` | none is a wildcard | `test_a_wildcard_context_matches_nothing` |
| nil UUID | not a wildcard | `test_the_nil_uuid_is_not_a_wildcard` |
| non-UUID via the helper | refused in Python before reaching SQL | `test_the_application_helper_refuses_a_non_uuid` |

### Cross-tenant results

| Property | Result |
| --- | --- |
| Tenant A reads its own rows with **no predicate at all** | sees exactly its own |
| Tenant A names tenant B's identifier | 0 rows |
| Tenant A writes a row for tenant B | 42501 |
| Tenant A updates tenant B's rows | 42501, and B's row verified untouched |
| Tenant A deletes everything | 42501, and all three rows verified present |
| A denied resolution | binds nothing; a following read returns 0 rows |
| A suspended organization, its own owner | denied by both resolvers; binds nothing |
| A non-member | denied; binds nothing; 0 rows |
| The authorized service read | returns only its own tenant's rows |
| Two tenants in one session, in turn | each confined to its own |

### Connection-pool isolation

The test uses a pool of exactly **one** connection
(`pool_size=1, max_overflow=0`), so the second session cannot be a
different backend. It asserts:

1. session one binds a tenant and sees its row,
2. session two, having bound nothing, sees `current_tenant() is
   None` and **0 rows**,
3. `pg_backend_pid()` is **the same value** in both.

Point 3 is what makes this a measurement rather than a hope: the
clean second read is the transaction boundary discarding the
setting, not a fresh connection hiding the question. Commit and
rollback are each covered separately.

### Identities, as explicitly intended

| Property | Result |
| --- | --- |
| `payflow_migrator` (owner) | sees all tenants' rows — **intended**, asserted |
| `FORCE ROW LEVEL SECURITY` | not set on any protected table, asserted |
| `rolbypassrls` on runtime, verifier, ingestor | false, asserted |
| `rolsuper` on the same three | false, asserted |
| Any protected table owned by an application role | none, asserted |

The owner exemption is kept deliberately: the migrator is the
operator identity, and migrations, retention pruning and incident
inspection are cross-tenant by nature. Forcing it would break the
operator's own tooling without improving isolation for any
application role, because no application role owns a table. It is
a test rather than a comment because the alternative is
discovering it during an incident.

---

## 7. The failure mode row-level security introduces

This deserves its own section because it is the one way this
change can make things worse rather than better.

**On a write, a missing context raises. On a read, it returns no
rows.** For a query looking for rows that may or may not exist,
"none" is a plausible answer, so a forgotten binding would be a
silently wrong answer rather than a visible failure.

That is not hypothetical. `payment_idempotency_records` is under a
policy, and its reader decides whether a request is a replay by
whether a record comes back. A reader with no context would see
none, conclude "not a replay", and **create a second payment
order for a retried request**.

So `tenant_context.require_tenant` raises `MissingTenantContext`,
and `payment_audit.list_events` calls it immediately after
resolving access. It cannot fail today, because resolving access
is also what binds the context — it is there so that a refactor
separating the two is caught instead of producing an empty audit
trail. Three live tests cover it, including one that demonstrates
the bound and unbound reads are indistinguishable to the caller.

This is also the decisive argument for not rushing stage two.

---

## 8. Stage two — measured, not estimated

I applied policies to the three deferred tables in the attested
lab, ran **every** live suite (33 files, 34 selectors), recorded
what changed, then removed them and verified the lab was
byte-identically back to the stage-one state.

| Run | Result |
| --- | --- |
| stage one only | 655 passed, 25 skipped, 0 failed |
| plus the three deferred tables | 647 passed, 25 skipped, 8 failed |

Of the eight, two are my own tests asserting that stage two is
*not* done. The six real ones:

| Test | Cause |
| --- | --- |
| `test_duplicate_reference_and_tenant_isolation` | harness counts two tenants in one transaction after binding the second |
| `test_idempotency_key_is_tenant_scoped` (×2 suites) | harness verification read with no context |
| `test_a_settled_attempt_cannot_be_cancelled` | harness `UPDATE` seeding attempt state |
| `test_an_orm_flush_always_names_provider_payment_id` | harness insert |
| `test_the_pinned_core_insert_omits_provider_payment_id` | harness insert |

**No application path failed.** Six harness fixes of the kind
already applied to five files in this phase.

So why not finish it? Because of §7. Three paths reach those
tables with `organization_id` as a trusted argument and no
authorization step:

| Path | State |
| --- | --- |
| `payment_transitions` system and provider triggers | bound by this phase |
| `webhook_payment_linkage.inspect_local_payment_reference` | **not bound**; dormant, no application caller |
| `app/payments/sandbox_orchestrator` | **not bound**; dormant, no application caller |

The last two are lookups whose answer is "found" or "not found".
Under a policy with no context bound they would answer "not
found" — silently, for every tenant. They are dormant today, and
that is precisely the problem: whoever activates a worker later
would get wrong answers in the payment state machine rather than
a visible failure, and would have no reason to suspect a policy
they did not know existed.

Finishing stage two is therefore not "six test fixes". It is six
test fixes plus a decision about how those two dormant paths
establish a tenant — bind from the trusted argument, or call
`require_tenant` and fail loudly. That decision is in §9.

---

## 9. Decisions requiring approval

**9.1 — Stage two of the row-level security rollout.** Covers
`payment_orders`, `payment_attempts` and
`payment_attempt_transitions`. Measured cost: six test-harness
fixes and one migration. Blocking question: for
`webhook_payment_linkage.inspect_local_payment_reference` and the
sandbox orchestrator, should the context be bound from their
trusted `organization_id` argument (consistency gate, work
continues), or should they call `require_tenant` and refuse
(authorization gate, dormant paths must be wired before they can
be activated)? My recommendation is `require_tenant`: both paths
are dormant, so refusing costs nothing today and forces the
wiring to be done deliberately when a worker is activated.

**9.2 — A bounded record of rejected webhook deliveries.** Not
built, for the reasons in §2. If a record is wanted, the bounded
form is one row per endpoint per UTC hour, keyed
`provider_webhook:rejected:<endpoint id>:<hour>`, which caps
growth at 24 rows per endpoint per day regardless of request
volume. It still needs a separate committed transaction and must
still be best-effort, so I recommend against it and recommend
alerting on the existing `WEBHOOK_DELIVERIES{outcome=...}`
counters instead.

**9.3 — No HTTP endpoint reads the payment audit trail.**
Carried forward from Phase 7G.11. `list_events` has no
application caller; it is exercised only by tests. The trail is
written but not yet readable by a merchant.

**9.4 — Retention.** Still undecided, carried forward. Both
`payment_audit_events` and `login_throttle_attempts` carry a
documented retention statement for the operator and no horizon.

**9.5 — G16 partial mitigation available for free.** The runtime
role still holds `UPDATE (provider_payment_id, status)` on
`payment_attempts`. Stage two would not remove it, but would
confine it to the bound tenant, so a cross-tenant reference
assignment becomes impossible at the database even while the
privilege remains. Worth weighing in 9.1.

---

## 10. Defects found and fixed

Seven, all found by running things rather than reading them.

**10.1 — `CursorResult.rowcount` is unusable for an INSERT.**
My first implementation of the write-only path took the
new-versus-duplicate decision from `result.rowcount`. Measured
against the real statement on PostgreSQL 18.4: SQLAlchemy returns
**-1**, while the driver's own cursor reports 1 and 0 correctly —
SQLAlchemy leaves the value undefined for an INSERT and the
cursor is already closed by the time it could be read. The
function would have reported every write identically and wrongly.
Rewritten to report nothing at all, since nothing needs the
distinction: uniqueness is the index's job, and the caller already
knows whether the delivery was a replay. The `-1` is pinned by a
test so a future SQLAlchemy change is a visible failure rather
than a quietly revived assumption.

**10.2 — The implicit `RETURNING id`.** Caught offline, by
compiling both forms. Without `.inline()` SQLAlchemy appends
`RETURNING payflow.payment_audit_events.id`, which needs a SELECT
this identity must not hold. Left in, **every accepted webhook
delivery would have failed with 42501**, which the route answers
as 503. Same defect class as Phase 7G.10's.

**10.3 — The ingest role's connection limit is 4.** A six-way
concurrency test is impossible for it ("too many connections for
role payflow_webhook_ingestor"). The limit is a deliberate
property, not an obstacle, so the test now derives its
concurrency from `rolconnlimit` and a separate test asserts the
limit is bounded at all — a compromised verifier must not be able
to exhaust the server's connection budget.

**10.4 — A negative control that proved nothing.** My test that
the ingest identity cannot write the identity trail named
`audit_events.event_type`. That column does not exist — it is
`action` — so PostgreSQL answered 42703 undefined_column and the
test passed through a privilege check it never reached. Now four
statements against real columns, each asserting 42501.

**10.5 — The head-pin maintenance cost, fixed at the root.**
Twelve test files hardcoded the current head revision. Phase
7G.10 updated nine of them, Phase 7G.11 ten, and this phase found
twelve. Two different assertions were tangled in that literal:
"there is exactly one head", which is a real invariant, and "the
head is this exact revision", which is not and changes with every
migration. The literal is gone. Eight files now assert the
invariant directly, four compare a **live database's** applied
revision against the migration scripts on disk through
`tests/_migration_head.py` — not circular, because one side is
the code and the other is what the lab actually has — and the
head revision appears as a literal in exactly one place: the
newest migration's own test.

**10.6 — `code_without_prose` could not read eight of its own
files.** The shared source-inspection helper read with `utf-8`,
and eight first-party modules carry a UTF-8 BOM, which `ast.parse`
refuses outright. Any helper walking the whole package failed on
an unrelated file. Every read in that module is now `utf-8-sig`.

**10.7 — Dead code in a security primitive.** `tenant_scope` was
an unused context manager in `tenant_context`. Removed, with a
test asserting every remaining export is reached from application
code, and the three that are not enumerated with reasons.

### Assertions deliberately inverted

Three existing tests failed because this phase intentionally
changed what they asserted. Each was inverted with the reason
recorded, not deleted:

| Test | Was | Now |
| --- | --- | --- |
| `test_the_role_can_reach_no_other_table` (7G.6E) | the ingestor reaches exactly one table | exactly two, as an exact list |
| `test_no_other_application_identity_can_reach_the_trail` (7G.11) | verifier and ingestor hold nothing | split: verifier holds nothing; ingestor holds exactly the approved ten |
| `test_row_level_security_is_not_enabled` (7G.11) | RLS is off | RLS is on, unforced, with one policy |

The third is the edit Phase 7G.11 predicted when it wrote that
test "so enabling RLS later is a deliberate edit."

### Harness changes are not weakened checks

Five test files now bind a tenant context before a direct write
that the real service reaches through an authorization step. No
assertion was relaxed: every constraint test still asserts the
same SQLSTATE, and two gained a **second** assertion against the
schema owner, which is exempt from the policy, so the NOT NULL
constraint and the foreign key are still measured as schema
properties rather than disappearing behind the policy.

---

## 11. Test and CI results

### The complete suite, database job

Run through `run_pipeline.py`, which executes exactly the steps
`.github/workflows/backend-ci.yml` executes, in the same order,
with the same scripts, against a brand-new disposable PostgreSQL
18.4 cluster on a non-protected port.

| | Phase 7G.11 | Phase 7G.12 |
| --- | --- | --- |
| collected | 3,812 | **3,980** |
| passed | 3,688 | **3,856** |
| failed | 75 | 75 |
| errors | 24 | 24 |
| skipped | 25 | 25 |
| deselected | 1 | 1 |
| recorded baseline | 99 | **99** |

    observed failures: 99
    baseline entries:  99
    SUITE GATE PASSED: the failing set is exactly the recorded
    baseline

**+168 collected, +168 passed, zero new failures and zero
repaired ones.** The gate compares by individual test identity in
both directions, so a repaired baseline failure would have failed
the build just as a new failure would. The baseline file was not
touched.

The 99 are the pre-existing harness defects recorded in Phase
7G.8 and unchanged since. They look alarming in a failure list
because they are mostly whole files -- the invitation,
membership, login and audit-integrity suites -- and they fail for
the same recorded reason they failed before this phase.

### Offline job

| | Result |
| --- | --- |
| Default-deny guard job (no target declared) | 72 passed |
| Full suite with no target declared | 5 failed, 3,101 passed, 684 skipped, 191 errors |

The five failures and 191 errors are the recorded offline
baseline: tests that require a database and correctly refuse to
run without an approved target. Passed count up from 3,006.

### New tests

| Suite | Count | Kind |
| --- | --- | --- |
| `test_payment_audit_webhook.py` | 51 | offline |
| `test_tenant_context.py` | 39 | offline |
| `test_webhook_audit_postgres.py` | 34 | live |
| `test_tenant_isolation_postgres.py` | 34 | live |
| added to `test_provider_webhook_http_postgres.py` | 6 | live, end to end |
| added to `test_ci_pipeline.py` | 2 | offline |
| added to `test_payment_audit_postgres.py` | 1 | live |
| **total** | **167** | |

### Live suites

All 33 live PostgreSQL suites run green against the attested lab.
The one failure the full live sweep found -- Phase 7G.6E's
`test_the_role_can_reach_no_other_table`, which asserted the
ingest identity reaches exactly one table -- was this phase's own
intentional change and is now an exact two-table assertion. The
CI gate confirms the fix: that test is not in the baseline, so if
it were still failing the gate would have refused the build.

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

The privilege gate runs **222 assertions**, every one passing. The
new row-level-security section contributes 72 of them; the
payment-audit-trail section grew to 52 as it took on this phase's
webhook boundary checks; the ingestor section is 24.

Negative controls 7a to 7d are new in this phase and all four
pass: each forbidden grant is applied on purpose, the gate
refuses with exit 1 and the expected message, both are revoked,
the gate passes again, and the restored matrix is byte-identical
to the original.

### Secret scans

| Scan | Result |
| --- | --- |
| `scripts/check_secrets.py` (302 files) | PASS |
| Targeted scan of this phase's 26 new and modified files | PASS |

The targeted scan looks for the lab password file, the lab
database name, the lab port, a connection to the protected port,
any connection string carrying a password, long opaque blobs,
email addresses and inline `PGPASSWORD`. It separately asserts
that **no file this phase created mentions port 5432 in any
form**, which none does.

---

## 12. Safety

| Constraint | Evidence |
| --- | --- |
| Never contact PostgreSQL 5432 | Attested before every database operation; no file created by this phase mentions the port in any form; the lab is 127.0.0.1 on a non-protected port |
| Independent attestation before every operation | Run before each migration, probe, matrix measurement and suite; postmaster start epoch constant throughout at `1795413997.680202`, so no restart invalidated it |
| No weakened target guard | No change to `tests/_db_target_guard.py`, `tests/_lab_target.py` or any `scripts/ci_*.py` port check |
| No weakened privilege check | The gate runs 222 assertions, all passing; none was removed or relaxed |
| `audit_events` boundary preserved | Runtime readable columns still exactly `['created_at', 'id']`; the ingestor holds nothing; neither migration names the table, asserted by a negative-lookbehind regex because `payment_audit_events` contains it as a substring |
| No real provider call, charge, refund or settlement | No outbound call in any path touched; the webhook route makes none by construction |
| No worker or state transition activated | `_require_enabled` unchanged; transitions remain disabled |
| No cloud resource, KMS change or new dependency | `requirements.txt` untouched by this phase |
| Baseline shrink-only | `ci/known_failures.txt` not modified |
| No commit, push or merge | `HEAD 5238479`, nothing staged, no commit, push or merge. The
two new migrations, four new application and test modules and all
documentation changes are in the working tree only. |
| Lab left clean | 21 tables, **0 rows** across all of them. Head
`e5b31d7a90c4`. Row-level security enabled on exactly the three
intended tables with exactly three policies. Zero other client
backends connected. |

---

## 13. Verdict

**PARTIAL.**

Workstream A is done and verified end to end through the real HTTP
route. Workstream B's mechanism is built, measured against every
context state, and enabled on three tables; its remaining three
tables are a decision (§9.1), not a defect, and the cost of
finishing has been measured rather than guessed.

Phase 7G.7's **NO-GO stands**. Nothing in this phase addresses
G2, G5, G6, G9, G11, G12, G13 or G16, there is still no
production environment, and all work remains uncommitted.
