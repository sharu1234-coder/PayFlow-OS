# PayFlow OS - Payment Reference Enforcement Decision

Status: CANDIDATE DESIGN - NOT IMPLEMENTED

Decision: Prototype a durable registry, restricted write
interfaces and defensive database trigger in combination.

Quarantine worker: NO-GO.

## 1. Verified baseline

The isolated PostgreSQL 18 privilege audit confirmed:

- Runtime SELECT and table-level INSERT on payment_attempts.
- Direct runtime UPDATE of provider_payment_id.
- Existing tenant/provider/reference UNIQUE constraint.
- Nullable provider_payment_id.
- No application reference-enforcement trigger.
- No worker access to the isolated database.

These conditions mean cooperating advisory locks alone
cannot protect reference assignment.

## 2. Selected enforcement architecture

The candidate architecture combines:

A. Durable reference identity and ownership registry.

B. Restricted write privileges and reviewed interfaces.

C. Defensive database trigger on reference changes.

No individual component is sufficient by itself.

This is a candidate design pending PostgreSQL experiments.

## 3. Durable registry identity

Candidate identity:

- organization_id
- provider_code
- provider_payment_id

Potential future provider-account scoping must be reviewed
before supporting non-sandbox providers.

The first prototype supports only sandbox_sim and
synthetic sim_pay references.

A unique database constraint prevents duplicate identities.

The registry is authoritative only for local reference
ownership, not authoritative provider settlement state.

Possible lifecycle states:

- unclaimed
- claimed
- retired

The actual schema and naming remain subject to review.

A claimed registry row identifies one payment attempt.

A foreign key must enforce tenant-consistent ownership.
If necessary, add the appropriate composite UNIQUE
constraint on organization_id and payment attempt ID.

Historical ownership must not disappear on reassignment.

A retired reference must not silently become reusable.

## 4. Restricted runtime reference writes

The existing runtime table-level INSERT grant must be
removed or replaced in any proposed enforcement migration.

A column-level REVOKE cannot cancel a table-level INSERT.

The final privilege plan must be evaluated using
PostgreSQL effective privilege checks.

Do not grant unrestricted UPDATE(provider_payment_id).

Do not grant unrestricted INSERT of populated references.

Preserve legitimate NULL-reference attempt creation.

The current ORM creator explicitly sends
provider_payment_id=None and may need an approved
interface or an adjusted INSERT statement.

A privilege change must not silently break this path.

Other tenant, amount and payment-state protections must
remain intact.

The runtime role cannot modify registry ownership directly.

Do not grant ordinary runtime roles ALTER TABLE,
trigger-disabling privileges or registry ownership rights.

Database owners, migrations and administrators require
separate operational controls and auditing.

## 5. Defensive trigger contract

A trigger must cover:

- INSERT with non-NULL provider_payment_id.
- UPDATE from NULL to a reference.
- UPDATE from one reference to another.
- UPDATE from a reference to NULL.

It must not trust an application-provided claim that
another layer already acquired the correct lock.

The trigger must enforce registry participation in the
same PostgreSQL transaction as the attempt change.

If ownership is invalid, the attempt change fails.

Rollback must roll back both the attempt mutation and
the associated ownership operation.

Ordinary runtime roles must not disable the trigger.

A trigger is not a substitute for actor authorization.

## 6. Controlled privileged interfaces

Any SECURITY DEFINER interface requires:

- A minimal trusted function owner.
- Explicit execution grants only where needed.
- A secure fixed search_path.
- Schema-qualified references to application objects.
- Explicit tenant and actor authorization.
- No trust in caller-provided tenant IDs alone.
- No dynamic untrusted SQL.
- No public default EXECUTE exposure.
- No escalation through role membership.

An authorized interface must distinguish a verified
internal job from an ordinary merchant-facing request.

Worker authorization remains a separate blocker.

No privileged functions are created in this phase.

## 7. Atomic inspection and ownership

Verified inbox inspections and payment-reference writers
must coordinate on the same durable reference identity.

For an absent identity, a protected registry reservation
must establish a row that competing writes contend on.

The inspector must recheck reference ownership after
acquiring the registry row lock.

Commit and rollback ordering must be verified.

Define deterministic order for reference, order and inbox
locks, including replacement of old and new references.

Avoid relying on a hash lock as the only enforcement.

A registry reservation is not payment authorization.

## 8. Late-arriving references

Even correct concurrency serialization cannot prevent
reference assignment after an inspection commits.

An unclaimed or absent reference is not proof of fraud.

Use review_pending as a conceptual disposition only.

Later linkage must support safe, authorized,
idempotent reconsideration.

Reference absence alone cannot authorize settlement,
payment failure, refund or irreversible quarantine.

A safe reconciliation lifecycle must be designed
before worker activation.

## 9. Required negative security experiments

Before approving an implementation, demonstrate:

1. Direct runtime INSERT with a populated reference denied
   or forced through the reviewed enforcement boundary.
2. Direct runtime UPDATE of a reference denied or enforced.
3. Legitimate NULL-reference attempt creation still works.
4. Registry ownership cannot be modified directly.
5. Two writers cannot claim the same reference.
6. Commit and rollback maintain atomic ownership.
7. Reference replacement preserves old ownership history.
8. Cross-tenant ownership is rejected.
9. Unauthorized tenant or actor cannot claim a reference.
10. Late-arriving linkage remains reconcilable.
11. Repeated operations are idempotent.
12. Trigger disabling is unavailable to runtime.
13. Existing payment-order and amount constraints hold.
14. Error recovery handles lock timeouts and deadlocks.
15. Worker permissions remain disabled throughout.

These must be verified with synthetic data in an isolated
PostgreSQL lab before considering any application migration.

## 10. Implementation sequence

Phase A: Design contract and threat model.

Phase B: Disposable PostgreSQL registry/trigger prototype.

Phase C: Privilege-denial and concurrency experiments.

Phase D: Review compatibility with legitimate creators.

Phase E: Review late-link reconciliation and job authority.

Phase F: Independently approve or reject implementation.

No production schema deployment is authorized here.

## 11. Final security decision

NO-GO: Quarantine worker activation remains blocked.

No runtime database migrations, triggers, grants,
payment transitions or production deployments are
performed by this design phase.

Passing offline tests does not demonstrate that the
database-enforcement vulnerability has been fixed.
