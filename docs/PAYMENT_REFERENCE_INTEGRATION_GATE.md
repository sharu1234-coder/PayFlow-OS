# PayFlow OS - Reference Ownership Integration Gate

Status: CANDIDATE DESIGN ONLY - NOT IMPLEMENTED

Decision: NO-GO for deployment and quarantine worker activation.

## 1. Existing production-shaped behavior

The sandbox payment-attempt creator locks a PaymentOrder
before inserting an attempt.

It currently selects provider_code=sandbox and explicitly
assigns provider_payment_id=None in its ORM model.

Verified inbox records use provider_code=sandbox_sim.

The existing linkage service acquires an inbox-oriented
transaction advisory lock before reading local attempts.

There is no durable reference registry in the current
application persistence schema.

These are compatibility gaps, not authorization to
change provider identity or activate financial processing.

## 2. Provider identity compatibility

Do not silently map sandbox to sandbox_sim.

Only trusted, independently validated provider results
may supply a provider reference for attribution.

For the first prototype, retain exact sandbox_sim and
sim_pay reference matching.

Do not infer a provider identity from untrusted input.

Before supporting real providers, review provider-account
scoping, reference uniqueness and tenant ownership.

## 3. Candidate reference ownership lock order

For transactions requiring these locks, use:

1. Reference registry identity rows.
2. Payment order row.
3. Payment attempt row.
4. Verified inbox record row.

This order is a design hypothesis, not an approved
implementation or verified universal lock graph.

### Reference replacement

When replacing a reference, lock both old and new
registry identity rows in deterministic key order
before acquiring an order or attempt row lock.

If a lookup is required to discover an attempt or
order ID, it may be done without a protected row lock.

After acquiring the required locks, recheck all
previously observed identifiers and state.

If the earlier observation has changed, roll back
and apply a separately reviewed retry policy.

Do not hold an attempt lock while discovering and
waiting for an additional registry identity lock.

## 4. Trusted reference assignment

A reference assignment requires an independently
authenticated and authorized internal principal.

An ordinary merchant request cannot claim a reference.

Never treat a caller-provided actor ID, tenant ID,
session variable or provider reference as authorization.

The assignment operation must verify:

- trusted caller provenance
- exact organization and provider identity
- payment attempt and parent order ownership
- expected old reference and current attempt state
- permitted new reference state
- acceptable registry lifecycle transition
- idempotency of the exact original operation

The candidate writer sequence is:

1. Verify trusted authorization context.
2. Obtain or reserve the exact registry identity.
3. Lock registry identities in deterministic order.
4. Lock the parent payment order.
5. Lock the payment attempt.
6. Recheck tenant, reference, status, amount and currency.
7. Update registry ownership and attempt reference
   atomically within one PostgreSQL transaction.
8. Commit only after all integrity checks succeed.

For replacement, the old reference must be retired
without deleting historical ownership evidence.

The same-owner replay may be idempotent.

Different-owner claims and retired-reference reuse
must fail closed.

No gateway call is performed inside this design.

## 5. Avoid trigger lock inversion

The previous AFTER UPDATE prototype reaches the
registry after the payment attempt has been modified.

That prototype must not be copied unchanged into the
production migration.

If an inspector holds a registry lock and then waits
for an attempt while a writer holds that attempt and
waits for the registry, a deadlock is possible.

The controlled writer must acquire registry locks
before modifying an attempt row.

A defensive trigger must validate that the database
ownership state is consistent, but must not introduce
a contradictory lock acquisition sequence.

Any direct privileged SQL writer must be audited and
subject to a reviewed common locking discipline.

The current application and migration writers must
be inventoried again before implementation.

## 6. Verified inbox inspection

The current read-only linkage service must not
silently acquire new mutation privileges.

A separate trusted reservation operation may create
an unclaimed registry identity for a verified event.

The inspector may initially read event identity
without taking a conflicting protected row lock.

After acquiring the registry lock, it must recheck
the inbox identity and lifecycle under an appropriate
lock before making a protected decision.

If a local owner is present, it must follow the
candidate order of registry, order, attempt and inbox.

The existing inbox advisory lock cannot be acquired
first if doing so reverses a shared lock dependency.

A local linkage is not provider confirmation.

The inspector must not settle, refund, change ledger
balances, retry a payment or finalize quarantine.

## 7. Database privilege and schema changes

Existing runtime table-level INSERT privilege includes
the provider_payment_id column.

Column-level REVOKE alone does not cancel that grant.

Any deployment candidate must restrict the complete
table-level and column-level effective privileges.

The ORM currently sets provider_payment_id=None.

Determine the actual emitted INSERT SQL before deciding
whether to omit the column or use a reviewed interface.

Do not assume an ORM assignment always produces a
specific SQL column list.

The proposed composite foreign key from registry
ownership to a payment attempt requires a qualifying
unique key for organization_id and id.

The current PaymentAttempt model does not declare
that exact composite UNIQUE constraint.

A candidate migration must separately review:

- legacy reference backfill
- duplicate and conflicting identities
- composite FK creation
- null-reference compatibility
- existing role grants and privileges
- transaction and lock ordering
- safe downgrade and rollback policy

No migration is created or executed in this phase.

## 8. Privileged function security

A SECURITY DEFINER function is not automatically
a safe authorization boundary.

A future controlled function requires review of:

- trusted owner and restricted database role
- secure search_path with untrusted schemas excluded
- schema-qualified database object names
- PUBLIC EXECUTE revoked in the creation transaction
- minimum explicit EXECUTE grants
- actor and job authority independent of caller text
- parameter validation and tenant constraints
- exception handling and audit records
- prohibition of untrusted dynamic SQL

No privileged function is created or granted here.

## 9. Late-arriving reference reconsideration

A missing or unclaimed reference must remain non-final.

review_pending is conceptual only: it is not an
existing provider_event_inbox status.

A later valid claim must have an independently
authorized, idempotent reconsideration mechanism.

The original verified event must remain auditable.

Do not infer provider-confirmed payment success from
local ownership.

No permanent quarantine, failure, settlement, refund
or ledger mutation may follow from reference absence.

The reconsideration mechanism and trusted job
authorization remain unresolved.

## 10. Required implementation tests

Before any deployment decision, verify:

A. Trusted assignment with an authorized principal.
B. Unauthorized merchant and runtime-role denial.
C. Actual ORM SQL under restricted privileges.
D. Composite tenant/attempt FK integrity.
E. Registry-before-attempt lock ordering.
F. Order and attempt lock compatibility.
G. Both old and new registry keys during replacement.
H. Reference reassignment and retirement restrictions.
I. Two-session deadlock and timeout behavior.
J. Concurrent inspector and writer transactions.
K. Provider identity compatibility.
L. Late-arriving inbox reconsideration.
M. Exactly-once or idempotent event disposition.
N. Safe legacy backfill and rollback.
O. Independent database role and worker isolation.
P. No real gateway effects or live financial mutations.

All database experiments must use the independently
attested isolated PostgreSQL lab on port 55432.

## 11. Deployment decision

NO-GO: Reference ownership enforcement remains unimplemented.

NO-GO: Quarantine worker activation remains blocked.

No source runtime changes, production migrations,
financial transactions, grants or worker permissions
are authorized by this document.

Offline tests of the candidate lock-order model
cannot prove real PostgreSQL deadlock freedom.
