# PayFlow OS - Payment Reference Concurrency Protocol

Status: CANDIDATE CONTRACT - NOT IMPLEMENTED

Database enforcement: NOT APPROVED

Quarantine worker: NO-GO

## 1. Verified previous experiments

Phase 7G.4B established a rollback-only shadow registry
and database trigger prototype.

Phase 7G.4C exercised actual payflow_runtime SQL.

The trial runtime privileges denied direct reference
INSERT, direct reference UPDATE, registry mutation and
trigger disabling.

These experiments did not prove absent-reference locking,
two-session concurrency, late-reference reconciliation
or trusted authorization.

## 2. Reference identity

The initial sandbox identity is:

- organization_id
- provider_code
- provider_payment_id

Future provider-account scope requires separate review.

One durable registry row represents one exact identity.

Uniqueness must be enforced by PostgreSQL, not by a
read-before-insert application check.

The reference is not a payment authorization token.

## 3. Candidate registry states

unclaimed:
    Identity exists without established local ownership.

claimed:
    Trusted attribution to one local payment attempt.

retired:
    Historical ownership is preserved and cannot be
    silently reused.

The database implementation must enforce valid state
transitions and tenant-consistent ownership.

## 4. Candidate reservation algorithm

A trusted inspection service receives an already verified
stored inbox event and derives an exact reference identity.

The operation must be authorized independently.

The proposed sequence is:

1. Validate trusted organization and event identity.
2. Enter a database transaction.
3. Insert the registry identity as unclaimed if absent,
   using a unique constraint and ON CONFLICT DO NOTHING.
4. In a subsequent statement under READ COMMITTED,
   SELECT the exact registry row FOR UPDATE.
5. Recheck its current ownership and lifecycle state.
6. Read the relevant local attribution as permitted.
7. Produce a non-final disposition.
8. Commit or roll back the entire transaction.

The second SELECT must not rely on the snapshot of an
earlier read-before-insert query.

A successful reservation must not overwrite an existing
claim or retired record.

A plain SELECT on an absent registry row is insufficient.

## 5. Inspector privilege boundary

Creating an unclaimed reservation is a database write.

The current strictly read-only inspection service cannot
perform this reservation unchanged.

A future reservation interface requires separate
authorization, least-privilege grants and audit controls.

The inspector must not receive permission to claim an
attempt, change payment status, refund or settle funds.

An application-provided organization ID is not sufficient
authorization by itself.

The selected interface must be reviewed before deployment.

## 6. Candidate writer algorithm

Only an independently authorized reference-assignment
operation may establish an attempt owner.

The writer must use the same durable reference identity.

It must create or acquire the registry row and obtain the
required lock before establishing ownership.

If the existing row is unclaimed, an authorized claim may
promote it to claimed within the same transaction.

If it is claimed by another attempt or retired, the
operation must fail closed.

The attempt-reference change and registry ownership
change must commit or roll back atomically.

The old prototype trigger uses ON CONFLICT DO NOTHING
and rejects a conflicting existing row.

That prototype cannot promote a previously reserved
unclaimed row without a redesigned claim path.

Do not weaken ownership checks merely to allow promotion.

## 7. Global lock ordering

All writer and inspector operations need one documented
lock order across reference, payment attempt, payment order
and inbox record identities.

The current prototype AFTER UPDATE trigger reaches the
registry after the payment attempt row has been updated.

An inspector that locks the registry before the attempt
could create a lock-order inversion and deadlock.

Do not approve the prototype trigger unchanged.

Reference replacement must account for both old and new
identities using deterministic lock ordering.

No lock-order protocol is approved until real
multi-session deadlock and timeout tests pass.

## 8. Required scheduling cases

Case A: Writer commits before inspector acquires row lock.
Expected: inspector sees claimed owner.

Case B: Inspector reserves and locks an absent reference
before writer claims it.
Expected: writer waits; inspector remains pending until
a separately authorized later reconsideration.

Case C: Writer creates an uncommitted identity first.
Expected: inspector waits for unique-key arbitration and
then rereads the committed row.

Case D: Inspector commits pending before a later writer
arrives.
Expected: later claim is permitted when independently
authorized and prompts idempotent reconsideration.

Case E: Two writers claim the same identity.
Expected: at most one distinct owner succeeds.

Case F: One writer rolls back its identity claim.
Expected: another authorized claimant can proceed after
the rollback without inheriting phantom ownership.

Case G: Reference replacement.
Expected: previous ownership history is preserved
without lock-order inversion.

Case H: Cross-tenant reference operations.
Expected: no cross-tenant ownership mutation.

Case I: Unauthorized direct SQL.
Expected: database ACL and trigger boundary fail closed.

Case J: Deadlock or lock timeout.
Expected: a safe rollback and explicitly reviewed retry
policy, never an automatic payment retry.

## 9. Late-arriving reference reconciliation

A missing or unclaimed reference is not proof of fraud.

An inspection with no owner returns a non-final
review_pending conceptual disposition.

A later independently authorized claim must support
idempotent reconsideration of affected verified inbox
events.

The original event must remain auditable.

The system must not silently reprocess financial effects.

Local reference ownership does not confirm provider state.

Separate read-only provider confirmation remains required.

No irreversible quarantine, payment failure, settlement,
refund or ledger mutation follows from reference absence.

## 10. Real PostgreSQL test requirements

Use only the existing attested isolated PostgreSQL lab.

Use independent PostgreSQL sessions to test:

- unique-key contention
- conflicting registry claims
- waiting on uncommitted rows
- READ COMMITTED recheck behavior
- inspector-before-writer ordering
- writer-before-inspector ordering
- writer rollback
- late-arriving claims
- reference replacement and deadlock handling
- tenant isolation
- direct SQL denial

Check original baseline before and after experiments.

Use only synthetic sandbox references.

The next test must not access the original port 5432.

No production migrations are approved.

## 11. Security decision

The design remains NO-GO for deployment.

The quarantine worker remains disabled.

An offline document or model test does not prove
database concurrency safety.

Production reference ownership is not yet enforced.
