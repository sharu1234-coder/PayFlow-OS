# ADR 0004 — Provider-backed initiation and database-enforced reference ownership

- **Status:** **ACCEPTED and IMPLEMENTED** for the sandbox
  provider. Production remains NO-GO for the reasons in
  `docs/security/PRODUCTION_READINESS_ASSESSMENT.md`.
- **Date:** 2026-11-26
- **Phase:** 7G.15
- **Supersedes:** the trusted-writer design in
  `PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md` §5 and §6.5,
  which specified a service that **assigns** a reference to an
  existing attempt. That service was not built, and this ADR
  records why what was built instead is narrower and stronger.
- **Relates to:** ADR 0001 (isolation first), ADR 0003
  (envelope encryption), gaps G4, G14, G16, G19.

## What this ADR decides

Four things. Each one closes a question four earlier design
documents left open, and each is enforced by the database rather
than by application convention.

### D1. A provider reference is write-once at creation

The rejected alternative is the one that was designed: a trusted
writer that locks the registry, the order and the attempt, then
**updates** `provider_payment_id`.

What was built:

> An attempt row only exists once a provider outcome is in hand.
> The ownership claim and the attempt row are written in one
> transaction, the reference is on the row from the moment it
> exists, and **no identity in this system holds
> `UPDATE (provider_payment_id)`.**

Consequences, accepted deliberately:

- There is no "late reference" case for an attempt, because an
  attempt without a reference is never created by this path. A
  verified event naming a reference nothing owns leaves the
  inbox row at `received`, which is what
  `PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md` §7 requires.
- The policy's `retired` state and its replacement path are
  representable and **unreachable**. The registry grants no
  `UPDATE`, so a claim cannot be re-pointed and a reference
  cannot be retired. Keeping the vocabulary means the pure
  policy and the schema still describe the same thing;
  `ck_payment_reference_registry_owner_matches_state` mirrors
  `RegistrySnapshot.__post_init__` exactly.
- `app/services/reference_assignment_boundary.py` stays
  fail-closed permanently, and for a better reason than "not yet
  implemented": the operation it guarded is not one this schema
  can perform.

### D2. Ownership is a database property, not an application one

Three mechanisms, because none is sufficient alone.

**The registry.** Built to §5.2's shape, plus global uniqueness
across tenants on `(provider_code, provider_payment_id)` — the
design document's primary key allowed two tenants to claim one
provider reference, which is a contradiction rather than a
conflict to resolve — plus one-reference-per-attempt on
`(organization_id, owner_attempt_id)`, plus a `claimed_at`
default withheld from the INSERT grant so a claim cannot be
backdated.

The global constraint rests on an assumption and so is written
down: if a provider ever issues colliding identifiers in
separate provider accounts, it must be widened to include the
account.

**The trigger.** `BEFORE INSERT OR UPDATE OF
provider_payment_id`, reading the registry with a plain `SELECT`
and acquiring no lock, exactly as §6.4 requires. A consistency
assertion, not a lock acquirer; non-cooperative writers are
stopped by privilege restriction instead.

It is `SECURITY INVOKER` and the registry is under the tenant
row-level-security policy, so **a reference write with no bound
tenant context sees no claim and is refused.** Forgetting to
bind fails closed. That is a property, not an accident, and it
is measured.

`EXECUTE` on the function is revoked from `PUBLIC`.
`CREATE FUNCTION` grants it by default, which handed the
privilege to every role in the cluster including the two that
hold nothing else in the database;
`PAYMENT_REFERENCE_TRUSTED_WRITER_GATE.md` §6 states the rule.
Revoking it does not break the trigger — measured against
PostgreSQL 18.4, both the accept and the refuse path, as a role
with no `EXECUTE`.

**The privilege narrowing.** `UPDATE (provider_payment_id)` is
revoked from `payflow_runtime`, and its table-level `INSERT` on
`payment_attempts` becomes a nine-column list. This is gap G16
closed, and the drift detector that recorded it is inverted
rather than deleted.

**The ordering problem is real and is solved, not avoided.** The
claim must exist before the attempt the trigger checks it
against, while the registry's tenant-qualified foreign key
points the other way. One of the two has to wait, so the foreign
key is `DEFERRABLE INITIALLY DEFERRED` — enforced in full at
COMMIT.

### D3. A provider call never happens inside a transaction

`initiate_provider_payment` owns three transaction boundaries —
reserve/commit, call, record/commit — and is the only payment
service in the repository that commits.

The alternative, one transaction around everything, would hold
the order's row lock through a gateway round trip, making one
slow provider response a denial of service against every other
writer for that order. `payflow_runtime` has no statement or
idle-in-transaction timeout (gap G11), so there is no backstop.

The cost is that the provider call cannot be rolled back.
Everything about duplicate-charge prevention follows from that:

1. a reservation row is committed **before** the call, and an
   order with an unresolved reservation refuses another
   initiation — from either creation path, under the same order
   lock;
2. the call carries the idempotency key;
3. a retry after an ambiguous outcome **reconciles rather than
   creates**, and when reconciliation finds nothing the
   reservation is marked `requires_reconciliation`, which
   **still blocks the order**.

An initiation whose fate is unknown is a stronger reason to
refuse another one than one still in flight. Blocking one order
until the provider answers, or until an operator looks, is the
cheap failure.

### D4. The provider binding is a separate, secret-free table

`provider_accounts` answers "is this tenant activated for this
provider, under which account, in which environment, with which
deterministic behaviour" from **server state**. Phase 7G.5A
measured that `ProviderRegistry.register_sandbox` had zero
callers inside `app/` and drew the right conclusion: an adapter
identity no server-side configuration establishes cannot
authorize a financial write. A row here is that origin.

`provider_webhook_endpoints` carries the same account triple and
— measured, contradicting a convenient assumption —
`payflow_runtime` already holds table-level `SELECT` on it. It
was still not reused:

- an endpoint permits several accounts per provider, so
  resolution would need a runtime tie-break; the new primary key
  `(organization_id, provider_code)` makes that unrepresentable;
- it has no environment column, so "sandbox only" could not be a
  `CHECK`;
- an inbound endpoint existing is not the same decision as
  activating a tenant to initiate outbound payments.

The consistency obligation that creates is an operator rule
today. A foreign key from the endpoint table would make it a
constraint; it touches the credential schema, adds no
enforcement to the path that matches events to attempts (the
inbox carries no account column), and is therefore a separately
reviewed change.

The scenario columns are what make the sandbox deterministic
without letting a caller choose its own outcome. A request that
could select its provider behaviour would be choosing whether
its payment succeeds.

## Two provenances, two triggers

A synchronous provider answer is recorded with trigger
`provider_fetch`. A delivered webhook is recorded with
`provider_event`. Both values already existed in the transition
vocabulary, so no `CHECK` constraint changed — and recording one
as the other would make the history lie about where the fact
came from. A test asserts neither module names the other's
trigger.

## Consequences

**Accepted.** `sandbox` and `sandbox_sim` remain distinct
provider codes and nothing maps between them, as
`PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md` §3 requires.
Legacy `sandbox` attempts stay unlinkable to every webhook,
because they are accurate historical records of attempts that
had no provider. Two creation paths therefore exist; the
provider-less one is retained rather than removed, and both
respect the same reservation guard.

**Accepted.** Initiation refuses unless
`PAYMENT_TRANSITIONS_ENABLED` is set, because an attempt that
could be created but not told what the provider said would sit
at `created` while the provider considered it settled.

**Accepted.** The reservation vocabulary gained `failed` and
`requires_reconciliation`. Without them an ambiguous initiation
would leave a reservation at `reserved` forever and, since the
runtime holds no `DELETE`, the order could never be initiated
again, with no record of why.

**Accepted, and the main residual.** The merchant runtime still
holds `INSERT` on `provider_event_inbox`, so inside the merchant
process a verified event is only as trustworthy as the runtime
identity. That identity already holds `UPDATE (status)` on
`payment_attempts`, so forging an inbox row gains an attacker
nothing they could not already do; the privilege that mattered
was `provider_payment_id`, and it is closed. The real remedy is
a separate processor identity in a separate process, which
requires a production environment to exist (G2).

**Closed by Phase 7G.17.** Refunds are implemented. Four of the
five prerequisites listed in
`docs/security/PHASE_7G_15_IMPLEMENTATION_REPORT.md` §9 were
built and the fifth was answered in policy; see
`docs/security/PHASE_7G_17_IMPLEMENTATION_REPORT.md`.

The prerequisite named here was **not** solved the way this note
anticipated. The ownership registry still admits `sim_pay_`
references only, and widening it was considered and rejected:
its one-owner invariant is keyed on `owner_attempt_id`, and a
refund is owned by a refund. A refund therefore carries its own
`provider_refund_id` column with the same two properties the
registry provides — global uniqueness, and write-once by trigger
with no `UPDATE` granted to any identity — rather than borrowing
the registry's. The decision recorded here is unchanged: a
provider reference is written once, at `INSERT`, from a result
the adapter returned.

**Open.** There is no authenticated operator identity, so an
unresolved provider outcome blocks one order indefinitely rather
than being resolvable by anyone. Retrying the same idempotency
key reconciles, which handles a provider that answered late; a
decision that no payment was made is not something this build
can authorize.
