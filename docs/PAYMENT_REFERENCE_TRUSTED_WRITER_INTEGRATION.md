# PayFlow OS - Trusted Reference Writer Integration Design

Phase: 7G.4E.3C

Status: DESIGN COMPLETE - IMPLEMENTATION BLOCKED

Decision: BLOCKED - no server-controlled trusted principal exists

Deployment: NO-GO

Quarantine worker: NO-GO

Reference assignment service: REMAINS DISABLED

## 0. Summary

This phase designs the integration boundary for a trusted
provider-reference writer and tests the design's preconditions
against the actual repository.

The outcome is BLOCKED, for a specific and verifiable reason:

The repository contains no mechanism by which any code path
can construct a non-merchant, server-authenticated principal.

Every candidate provenance source either does not exist in
persistence, has zero callers in the application, or is a
plain Python object constructed by test code.

Therefore `assign_sandbox_payment_reference` remains disabled.
No privilege, migration, route, trigger or worker is created.

Section 2 records the missing trust mechanism precisely.
Sections 3 to 7 record the design that becomes implementable
once that mechanism exists.

Every factual claim below is pinned by a test in
`backend/tests/test_reference_trusted_writer_integration.py`.

## 1. Threat model by trust domain

Eight distinct trust domains are involved. Conflating any two
of them is the central financial-integrity risk of this phase.

### 1.1 Authenticated user identity

Established by `app/services/session_identity.py`.

`get_authenticated_user` resolves a SHA-256 token digest
against `user_sessions`, requiring a non-revoked, unexpired
session, an active user and a verified email address.

Establishes: a human principal exists.

Does NOT establish: organization scope, payment authority,
or any provider relationship.

### 1.2 Organization membership

Established by `app/services/organization_access.py` and
`app/services/organization_rbac.py`.

Both place the tenant predicate inside the SQL statement and
require `Organization.status = 'active'` together with
`OrganizationMembership.status = 'active'`.

Establishes: this user is an active member with a role.

Does NOT establish: provider authority.

### 1.3 Tenant authorization (RBAC permission)

`ROLE_PERMISSIONS` grants `payments.create` to `owner` and
`admin` only.

`ALL_PERMISSIONS` contains no reference-assignment permission.

Establishes: a merchant may create orders and attempts.

Does NOT establish: authority over a provider-issued
reference.

Attack if conflated: any organization `admin` could claim,
replace or retire a provider reference, which would let a
merchant attach a successful provider payment to an attempt
of its choosing. This is the primary privilege-escalation
risk and the reason no `payments.assign_reference` permission
may ever be added to a merchant role.

### 1.4 Payment-order ownership

Enforced by tenant-qualified predicates plus
`SELECT ... FOR UPDATE` in
`app/services/payment_attempts.py`.

`payment_orders` carries `uq_payment_orders_tenant_id` on
`(organization_id, id)`, so an order can be referenced in a
tenant-safe composite foreign key.

Establishes: the order belongs to this tenant and is locked.

### 1.5 Payment-attempt ownership

Enforced by the four-column foreign key
`fk_payment_attempts_tenant_order_amount`, which binds
organization, order, amount and currency together.

Gaps, both verified:

- `payment_attempts` has NO unique constraint on
  `(organization_id, id)`, so nothing may currently point at
  an attempt through a tenant-qualified composite foreign key.
- The linkage inspector in
  `app/services/webhook_payment_linkage.py` reads the attempt
  with no row lock, so its observation can become stale before
  any decision is applied.

### 1.6 Trusted provider adapter identity

`SandboxPaymentProvider.provider_code` is `sandbox_sim`.
`_TenantBoundSandboxProvider` re-checks `organization_id`
on every delegated command.

This is defense in depth, not provenance:

- `ProviderRegistry` is in-memory and process-local.
- `register_sandbox` has zero callers inside `app/`.
- Instances are constructed only by test code.

A Python object is not a security capability. An adapter
identity that no server-side configuration establishes cannot
authorize a financial write.

### 1.7 Verified webhook identity

`app/payments/webhook_contracts.py` is the strongest
provenance primitive in the repository. It verifies
HMAC-SHA256 over `b"v1." + timestamp + b"." + raw_body`,
compares in constant time, parses JSON only after signature
verification, rejects duplicate JSON keys, enforces a
+/-300s acceptance window and requires an exact field set.

Its blocking limitation: `verify_sandbox_webhook` requires a
`signing_secret: bytes` supplied by the caller, and the
repository has nowhere to store one.

- `app/core/config.py` `Settings` declares no webhook signing
  secret field.
- No SQLAlchemy model declares a provider credential or
  signing-secret column.
- No migration creates such a column.

So the verified-webhook principal cannot be instantiated by
any production code path.

### 1.8 Durable registry and database authority

Does not exist.

- No reference registry table.
- `payflow_runtime` holds
  `GRANT SELECT, INSERT ON payflow.payment_attempts` plus
  `GRANT UPDATE (status, provider_payment_id)`.

The runtime role can therefore write provider references
directly today. No database object prevents it.

### 1.9 Anticipated but unauthenticated processor identity

`webhook_quarantine_audit.processor_identity` is a
`String(128)` validated only by the regex
`^[a-z][a-z0-9_.:-]{2,127}$`.

It records a claim about who acted. It authenticates nothing.
It must never be read as authorization.

## 2. Missing trust mechanism (the blocker)

A trusted writer requires a principal that satisfies all of:

1. Established by server-side state, not request content.
2. Not reachable by any merchant-authenticated caller.
3. Bound to one organization and one provider account.
4. Carrying authenticated provider evidence for the exact
   reference being claimed.
5. Durable and auditable.

The repository satisfies none of these, because:

- There is no non-merchant authentication scheme. The only
  caller identity is a `payflow_session` cookie resolved to a
  `User`, which is by definition a merchant-side principal.
- There is no storage for provider webhook signing secrets,
  so authenticated provider evidence cannot be produced.
- There is no provider credential model, so provider-account
  scope cannot be expressed.
- The provider registry has no application callers, so adapter
  identity has no server-side origin.

Minimum additions required before Phase C can proceed:

- A per-organization, per-provider credential model holding a
  one-way-stored webhook signing secret.
- A trusted internal invocation path whose authority does not
  derive from a merchant session.
- A durable reference registry with database-enforced
  ownership.
- Restricted runtime privileges on `provider_payment_id`.

Until all four exist, the correct engineering outcome is to
keep the boundary closed. That is the decision of this phase.

## 3. Provider identity mismatch resolution

### 3.1 Verified facts

- `app/services/payment_attempts.py` sets
  `SANDBOX_PROVIDER_CODE = "sandbox"`.
- `provider_event_inbox` enforces
  `CHECK (provider_code = 'sandbox_sim')`.
- `webhook_payment_linkage` matches attempts with
  `PaymentAttempt.provider_code == event.provider_code`.
- `reference_assignment_policy` accepts only `sandbox_sim`.

Consequence: every attempt the system can currently create is
permanently unlinkable to every webhook it can currently
receive.

### 3.2 Rejected option: relabel the creator

Changing the creator to emit `sandbox_sim` would make rows
linkable and requires no new privilege, because
`provider_payment_id` stays NULL.

It is rejected on provenance grounds.

`create_sandbox_payment_attempt` performs no provider call.
It contacts no adapter and receives no provider result.
Labelling its output `sandbox_sim` would assert that the
simulator originated the attempt when it did not.

That is the same class of error as a caller-supplied trust
flag: a value that claims provenance it does not have. It is
forbidden by the same reasoning.

### 3.3 Accepted design

`sandbox` and `sandbox_sim` denote different provenance and
must remain distinct values.

- `sandbox` means: an attempt created by the provider-less
  development creator. It has no provider relationship and
  must stay unlinkable.
- `sandbox_sim` means: an attempt initiated through the
  simulator adapter, whose reference originated from
  `SandboxPaymentProvider`.

The mismatch is therefore not a defect to patch. It is a
missing feature: there is no provider-backed initiation path.

The real fix, deferred to Phase D/E, is to add an initiation
service that calls the adapter and records the provider code
and reference it actually returned. No mapping table, alias,
fallback or normalization may bridge the two values.

Legacy `sandbox` rows are never backfilled to `sandbox_sim`.
They remain accurate historical records of attempts that had
no provider.

## 4. ORM insert compatibility

### 4.1 Verified behavior

`create_sandbox_payment_attempt` passes
`provider_payment_id=None` explicitly to the `PaymentAttempt`
constructor.

That places the key in the instance `__dict__`, so the
SQLAlchemy unit of work includes the column in the INSERT
column list.

`created_at` is never assigned, remains in
`inspect(instance).unloaded`, and is omitted from the INSERT
so the server default applies.

Therefore a column-level INSERT restriction excluding
`provider_payment_id` would break the current creator. This
is proven, not assumed.

### 4.2 Design

Two changes are required, and they must land together in one
migration plus one source change, in Phase C:

1. Source: drop the explicit `provider_payment_id=None`
   keyword from the creator. The column is nullable with no
   default, so the stored value is unchanged, but the column
   leaves the INSERT column list.

2. Privilege: replace the table-level grant with an explicit
   column list. A table-level `GRANT INSERT` covers every
   column, and a column-level `REVOKE` does not narrow it.

```
REVOKE INSERT ON payflow.payment_attempts FROM payflow_runtime;

GRANT INSERT (
  id, organization_id, order_id, attempt_number,
  amount_minor_units, currency, provider_code, status
) ON payflow.payment_attempts TO payflow_runtime;

REVOKE UPDATE (provider_payment_id)
  ON payflow.payment_attempts FROM payflow_runtime;
```

This phase deliberately does NOT apply change 1. Removing the
keyword while the broad privilege is still in place would
decouple the source from the test that currently pins its
behavior, with no security gain. The two changes are only
safe as one reviewed unit.

### 4.3 Verification requirement

The offline tests pin the ORM mapper state and the compiled
INSERT column list.

Wire-level confirmation of the SQL psycopg actually sends
requires a real connection and is implemented as a
lab-guarded test in
`backend/tests/test_reference_orm_insert_sql_postgres.py`.

That test has never been executed. It skips unless the
isolated lab opt-in and a fresh administrator attestation are
both present.

## 5. Schema design: tenant uniqueness and registry

### 5.1 Required attempt constraint

```
ALTER TABLE payflow.payment_attempts
  ADD CONSTRAINT uq_payment_attempts_tenant_id
  UNIQUE (organization_id, id);
```

Without it no tenant-qualified composite foreign key can
reference an attempt. Its absence is verified by test.

### 5.2 Candidate registry table

```
CREATE TABLE payflow.payment_reference_registry (
  organization_id      uuid         NOT NULL,
  provider_code        varchar(32)  NOT NULL,
  provider_payment_id  varchar(128) NOT NULL,
  state                varchar(16)  NOT NULL,
  owner_attempt_id     uuid         NULL,
  claimed_at           timestamptz  NULL,
  retired_at           timestamptz  NULL,

  CONSTRAINT pk_payment_reference_registry
    PRIMARY KEY (organization_id, provider_code,
                 provider_payment_id),

  CONSTRAINT fk_registry_tenant_attempt
    FOREIGN KEY (organization_id, owner_attempt_id)
    REFERENCES payflow.payment_attempts (organization_id, id)
    ON DELETE RESTRICT,

  CONSTRAINT ck_registry_state_valid
    CHECK (state IN ('unclaimed', 'claimed', 'retired')),

  CONSTRAINT ck_registry_owner_matches_state
    CHECK (
      (state = 'unclaimed' AND owner_attempt_id IS NULL)
      OR (state IN ('claimed', 'retired')
          AND owner_attempt_id IS NOT NULL)
    ),

  CONSTRAINT ck_registry_provider_sandbox_only
    CHECK (provider_code = 'sandbox_sim'),

  CONSTRAINT ck_registry_reference_format
    CHECK (provider_payment_id ~ '^sim_pay_[0-9a-f]{32}$')
);
```

Design properties:

- The primary key is exactly the policy's `ReferenceIdentity`,
  so one reference has at most one row and at most one owner.
- The composite foreign key is tenant-qualified, making a
  cross-tenant owner impossible at the database level rather
  than by application convention.
- `ck_registry_owner_matches_state` mirrors the invariant
  already enforced in `RegistrySnapshot.__post_init__`, so the
  pure policy and the schema cannot disagree.
- `ON DELETE RESTRICT` preserves historical ownership
  evidence, as required for retirement.

No migration is written or executed in this phase.

## 6. Deterministic locking protocol

### 6.1 Existing participants, verified from source

- Creator: `SELECT payment_orders ... FOR UPDATE`, then reads
  attempts unlocked, then inserts. It acquires no registry or
  inbox lock.
- Triage inspector: `pg_advisory_xact_lock(org, record_id)`,
  then unlocked reads.
- Linkage inspector: the same advisory lock, then unlocked
  reads of attempt and order.

### 6.2 Canonical order

Every writer and every inspector that takes a protected
decision must acquire locks in this order and never reverse it:

1. `pg_advisory_xact_lock` on the inbox event identity,
   for event-driven operations only.
2. Registry identity rows, sorted by
   `(organization_id, provider_code, provider_payment_id)`.
   `ReferenceAssignmentPlan.lock_order` already emits exactly
   this sequence.
3. The parent `payment_orders` row.
4. The `payment_attempts` row.

### 6.3 Why the advisory lock moves to position 1

The gate document warned that acquiring the inbox lock first
could reverse a dependency. Resolved as follows.

Today the inspectors cannot participate in a deadlock cycle,
because after taking the advisory lock they only perform
unlocked reads, so they wait on nothing else.

That changes as soon as the linkage inspector gains the
`FOR UPDATE` attempt lock it currently lacks. Then the
inspector holds the advisory lock and waits for an attempt
row. A writer holding the attempt row and waiting for the
advisory lock would close the cycle.

Placing the advisory lock first for both roles removes the
cycle without weakening either party.

### 6.4 Trigger discipline

The earlier `AFTER UPDATE` prototype reached the registry
after the attempt row had already been modified, which
inverts steps 2 and 4.

The defensive trigger must instead:

- Fire `BEFORE INSERT OR UPDATE OF provider_payment_id` on
  `payment_attempts`.
- Read the registry row with a plain `SELECT`, acquiring no
  new row lock and never using `FOR UPDATE`.
- Raise an exception when registry ownership and the proposed
  reference disagree.

Correctness rests on the writer already holding the registry
lock from step 2. The trigger is a consistency assertion, not
a lock acquirer. Non-cooperative writers are stopped by
privilege restriction, not by the trigger.

### 6.5 Writer sequence

1. Verify trusted provenance independently of all caller input.
2. Acquire locks in canonical order.
3. Re-read tenant, order, attempt, amount, currency, status,
   current reference and both registry snapshots under lock.
4. Evaluate `plan_reference_assignment` on the re-read state.
5. Apply claim and retirement atomically.
6. Return an outcome without changing payment status.

The caller owns commit and rollback. A plan computed before
the locks were held is void.

## 7. Late-arriving reference reconsideration

Valid inbox statuses are `received`, `processed` and
`quarantined`. `review_pending` is not one of them and must
not be introduced.

Design:

- A verified event whose reference has no local owner leaves
  the inbox row at `received`. Absence of a reference is not
  a terminal condition and must never drive a transition to
  `quarantined`.
- Reconsideration is re-running the existing inspection. It is
  idempotent and free of side effects, so it needs no new
  status and no new privilege.
- Once a trusted writer claims the reference, a later
  inspection reaches `LOCAL_REFERENCE` and recommends
  reconciliation on its own.
- A `webhook_quarantine_audit` row may record an inspection
  outcome without finalizing the inbox row, and its
  `processor_identity` is descriptive only.

Current behavior already satisfies this: both inspectors
return `persisted=False` and write nothing. The property is
pinned by test so a future change cannot silently remove it.

## 8. Test matrix

Implemented offline in
`backend/tests/test_reference_trusted_writer_integration.py`:

- A. Boundary still fails closed on every input shape.
- B. No reference-assignment permission exists in RBAC.
- C. `payments.create` holders gain no assignment authority.
- D. The boundary has zero callers in `app/`.
- E. ORM insert includes `provider_payment_id`.
- F. ORM insert omits server-default columns.
- G. Compiled INSERT column list matches E and F.
- H. `payment_attempts` lacks `(organization_id, id)` unique.
- I. `payment_orders` has it, for contrast.
- J. The registry composite FK is therefore not creatable yet.
- K. Creator and inbox provider codes differ.
- L. No silent `sandbox` to `sandbox_sim` mapping in source.
- M. The policy rejects the creator's provider code.
- N. Inbox statuses exclude `review_pending`.
- O. `InboxLifecycle` matches the database CHECK exactly.
- P. Policy lock order is deterministic and total.
- Q. Trusted-principal prerequisites are absent (the blocker).
- R. Inspections never persist.
- S. No `SECURITY DEFINER` object exists in the repository.
- T. This document records its own BLOCKED status.

Deferred to the isolated lab, written but never executed:

- U. Wire-level INSERT SQL capture
  (`test_reference_orm_insert_sql_postgres.py`).

Required before Phase C, not yet written because the
mechanism they would test does not exist:

- Trusted-principal authentication tests.
- Runtime privilege denial under restricted grants.
- Two-session registry claim, replacement and retirement.
- Lock-order and deadlock tests across four lock classes.
- Composite foreign-key integrity tests.
- Late-event reconsideration tests.

## 9. Gate decision

BLOCKED.

Design complete and tested. Implementation cannot proceed
because no server-controlled trusted principal exists.

The reference assignment service remains disabled.

No privilege was granted. No migration was created or
executed. No route was enabled. No worker was activated.
No trigger or privileged function was created.

Recommended next decision, for the product owner:

Build the merchant API credential and provider credential
models first. That work is independently required by the
product roadmap, and it is also the shortest path to the
missing provenance mechanism, because a per-organization
provider signing secret is the prerequisite for the verified
webhook principal described in section 1.7.

## 10. Phase 7G.15 outcome

Status: **UNBLOCKED, and resolved differently from this design.**

This phase reached BLOCKED for a precise reason: "The repository
contains no mechanism by which any code path can construct a
non-merchant, server-authenticated principal." Section 2 listed
four minimum additions. Their final state:

| Required addition | Status |
| --- | --- |
| A per-organization, per-provider credential model with a one-way-stored signing secret | **Done**, Phase 7G.5A, and envelope-encrypted in 7G.14. |
| A trusted internal invocation path whose authority does not derive from a merchant session | **Done differently.** There is no non-merchant *caller*. There is non-merchant *evidence*: an adapter response produced inside this process from a stored activation row, or a durable inbox row a separate process wrote after verifying an HMAC signature. A merchant request can ask for a payment; it cannot choose the reference or the state. |
| A durable reference registry with database-enforced ownership | **Done**, Phase 7G.15, `payment_reference_registry` plus a BEFORE trigger. |
| Restricted runtime privileges on `provider_payment_id` | **Done.** Revoked outright, not narrowed. |

Three things this design specified were deliberately **not**
built, and each is an improvement rather than a shortfall:

**Section 5.1's attempt uniqueness constraint** was already
added by `e7c3b58a1f94` in Phase 7G.5C.

**Section 5.2's registry** gained three constraints it did not
have: global uniqueness across tenants on `(provider_code,
provider_payment_id)`, because this design's primary key allowed
two tenants to claim one provider reference and that is a
contradiction rather than a conflict; one reference per attempt;
and a `claimed_at` default withheld from the INSERT grant so a
claim cannot be backdated. The tenant-qualified foreign key is
`DEFERRABLE INITIALLY DEFERRED`, because the claim must exist
before the attempt the trigger checks it against while the key
points the other way.

**Section 6's four-class lock order** is not needed in full,
because the reference write is no longer a separate operation.
What remains is used: the inbox advisory lock is taken first for
event-driven work, then the order, then the attempt, exactly as
section 6.2 and 6.3 require. Section 6.4's trigger discipline is
followed exactly -- BEFORE, a plain SELECT, no `FOR UPDATE`.

**Section 7's** late-reference design is measured rather than
anticipated, and in the mirror-image case this design did not
consider: an event can arrive before the attempt exists. The
inbox row stays at `received` and a later synchronize finds it.

**Section 3's** rejection of a relabel stands. Both creation
paths exist, legacy `sandbox` attempts are never backfilled, and
both paths respect the same reservation guard so neither can
consume an order's live-attempt slot while the other is
mid-flight.
