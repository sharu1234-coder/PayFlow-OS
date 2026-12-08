# PayFlow OS - Payment Reference Ownership Boundary

Status: DESIGN ONLY - NOT DEPLOYED

Decision: NO-GO for quarantine worker activation.

## 1. Existing verified constraints

The payment_attempts table already has a unique constraint
on organization_id, provider_code, provider_payment_id.

PostgreSQL permits multiple NULL values in this constraint.

The current runtime role has INSERT privilege on
payment_attempts and column-level UPDATE privilege
on status and provider_payment_id.

The existing sandbox attempt creator initializes
provider_payment_id as NULL.

Webhook linkage inspection currently uses an advisory
lock keyed to the inbox record rather than a durable
database-enforced payment reference identity.

These controls do not establish safe serialization
between unlinked inspection and reference assignment.

## 2. Proposed durable reference registry

Evaluate a registry with exact identity:

- organization_id
- provider_code
- provider_payment_id

Candidate registry records also contain:

- an optional owning payment_attempt_id
- a conservative linkage lifecycle
- creation and change timestamps
- immutable ownership history or historical entries

A unique database constraint must prevent duplicate
reference identities within a tenant and provider.

Tenant identity must be enforced by database constraints,
including any foreign key to a payment attempt.

A composite tenant-and-attempt identity must be supported
by an appropriate unique or primary key on the target.

Use exact reference matching.

The first experimental scope is sandbox_sim with
synthetic sim_pay references only.

No real provider is authorized by this design.

## 3. Registry lifecycle

A verified inbox event may cause a reference identity
to exist without proving payment ownership.

A payment-attempt reference assignment may establish
an owner only through a separately authorized operation.

Unclaimed reference records must remain eligible for
future linkage and reconciliation.

A reference observed before any local attempt exists
must not be treated as permanently invalid.

Replacement must handle both the old and new references.

Historical or revoked ownership must be preserved for
audit and anti-reuse policy review.

Unlinking must not silently erase attribution evidence.

## 4. Database-enforced write boundary

An application-only locking helper is insufficient.

Every permitted INSERT or UPDATE of a non-NULL
provider_payment_id must cross a database-enforced
boundary, including direct SQL by the runtime role.

Candidate implementation strategies:

A. A controlled database write function with direct
   column write privileges revoked.

B. A reviewed database trigger that enforces registry
   participation on reference INSERT and UPDATE.

C. A combined registry, restricted write interface and
   trigger-based bypass prevention strategy.

None is approved for deployment yet.

The selected strategy must address the current runtime
INSERT grant as well as UPDATE(provider_payment_id).

Revoking UPDATE alone does not prevent INSERT of an
already populated provider reference.

Existing legitimate NULL-reference attempt creation
must continue to work through an approved interface.

Ordinary application roles must not be able to bypass
the chosen enforcement using raw SQL.

Privileged database owners and administrators remain
outside the ordinary runtime threat boundary and
require separate operational controls and audit.

## 5. Atomic concurrency contract

Both verified reference inspection and permitted
reference writers must coordinate on the same durable
reference identity.

A missing registry row must be created or claimed
atomically under a database uniqueness invariant.

Transactions must acquire appropriate row locks before
making protected decisions or changing ownership.

A transaction must recheck ownership after waiting
for a competing lock.

The lock must remain held through commit or rollback.

Define deterministic ordering for old and new reference
identities and their related payment order and inbox rows.

Review READ COMMITTED visibility and deadlock recovery.

Hash-derived advisory locks alone are not sufficient.

## 6. Security of restricted interfaces

If SECURITY DEFINER is considered, separately review:

- trusted function ownership
- fixed and minimal search_path
- schema-qualified object references
- explicitly constrained EXECUTE permissions
- safe tenant and actor authorization
- avoidance of caller-controlled privilege escalation
- auditability and error handling

Database roles alone do not establish the human actor
or merchant authorization of a request.

No permission, function, trigger or role is created here.

## 7. Late-arriving reference policy

Even a fully serialized reference registry cannot
prove that a reference will never arrive later.

A missing or unclaimed reference must remain eligible
for conservative pending reconciliation.

Use review_pending as a conceptual design disposition,
not as an approved new database status.

A later valid linkage must be able to trigger a safe,
authorized and idempotent reconsideration.

Reference absence alone must never authorize:

- settlement
- payment failure
- refund
- ledger mutation
- irreversible quarantine finality

No scheduler or reconciliation worker is activated.

## 8. Provider object and refund separation

Local payment-attempt linkage is not provider confirmation.

Refund objects need a separate durable linkage contract
before any refund-event processing is considered.

An event ID must not substitute for provider object ID.

A reference must never serve as an authorization token.

## 9. Migration and deployment blockers

Before implementing enforcement:

1. Complete the payment-reference writer inventory.
2. Inspect live database grants in the isolated lab.
3. Select the database-enforcement strategy.
4. Define a safe legacy-row and NULL-reference policy.
5. Design durable history and reference replacement.
6. Design backfill and rollback safeguards.
7. Test concurrent INSERT and UPDATE bypass prevention.
8. Test tenant isolation, commit and rollback ordering.
9. Test late-reference reconciliation and finality rules.
10. Establish trusted durable job authorization.

Any schema migration, trigger, ACL change or privileged
function requires separate review and authorization.

## 10. Current decision

NO-GO: Quarantine worker activation remains blocked.

No worker credentials, CONNECT, schema USAGE or
EXECUTE privileges are granted.

No production migrations or runtime changes are made.

This document establishes candidate design requirements,
not an implemented or verified enforcement mechanism.
