# PayFlow OS - Trusted Reference Writer Gate

Status: NOT IMPLEMENTED - FAIL CLOSED

Deployment: NO-GO

Quarantine worker remains disabled.

## 1. Current service boundary

The service assign_sandbox_payment_reference always raises
ReferenceAssignmentUnavailable.

It does not authenticate, authorize, query, lock, update,
commit or call a payment provider.

The existing pure reference_assignment_policy produces
plans, not database capabilities or permission grants.

No public HTTP endpoint is authorized.

## 2. Merchant authorization is not provider authority

The existing organization RBAC grants payments.create
to certain merchant organization roles.

payments.create is a merchant permission for ordinary
attempt creation; it is not a trusted provider-reference
assignment permission.

A merchant owner or admin is not automatically a trusted
payment-provider identity.

A caller-controlled trusted=True flag, actor_user_id,
organization_id, role string or dataclass cannot
establish an internal trusted principal.

The service must fail closed if trusted system provenance
cannot be established independently.

## 3. Candidate trusted system principal

Before enabling a writer, choose and verify a concrete
server-controlled identity mechanism.

Candidate provenance may involve a tightly scoped
backend job or authenticated provider adapter.

The actual mechanism is not selected or implemented.

Its identity must be established from trusted server-side
authentication and authenticated provider evidence,
not from merchant-supplied fields.

The trusted context must bind:

- source system identity
- authorized operation
- exact organization
- exact provider and provider-account scope
- target payment attempt and parent order
- authenticated provider-reference evidence
- idempotency or correlation identity

A Python object alone is not a security capability.

## 4. Existing provider mismatch

The attempt creator currently uses provider_code=sandbox.

The verified webhook source uses sandbox_sim.

Do not silently map sandbox to sandbox_sim.

Existing legacy sandbox attempts remain separate from
verified sandbox_sim webhook identities.

A new compatible reference source must be designed
and tested before a trusted writer is allowed.

## 5. Transactional assignment outline

An authorized writer must:

1. Verify trusted system provenance independently.
2. Establish the exact tenant/provider/reference identity.
3. Enter one caller-owned database transaction.
4. Reserve or locate the durable registry identity.
5. Lock registry identities in deterministic order.
6. Lock the associated payment order.
7. Lock the payment attempt.
8. Recheck tenant, order, amount, currency, status,
   prior reference and current registry ownership.
9. Evaluate the pure reference-assignment policy.
10. Atomically claim the new reference and preserve
    or retire the old identity as appropriate.
11. Recheck database ownership constraints.
12. Return an outcome without changing payment status.

The caller owns commit and rollback.

No gateway call or provider settlement is performed here.

The plan is valid only for the rechecked locked state.

All competing writers must follow a compatible lock order.

## 6. Database authorization boundary

The current runtime role can directly modify
provider_payment_id in the original payment schema.

That is not acceptable for a deployed ownership boundary.

Review and restrict effective table-level and column-level
INSERT/UPDATE permissions before enabling a writer.

An ORM attempt creator currently explicitly assigns
provider_payment_id=None.

Check actual emitted SQL against the proposed restricted
column grants; do not assume compatibility.

The exact tenant-safe composite foreign key and supporting
UNIQUE constraint must be reviewed before migration.

A future SECURITY DEFINER function, if selected, requires
a separately audited owner, search_path, EXECUTE grants,
trusted authorization mechanism and tenant checks.

Do not grant function EXECUTE to PUBLIC by default.

No privileged function or grant is created by this phase.

## 7. Adversarial requirements

The authorized assignment interface must reject:

- anonymous or merchant-only caller
- fabricated system principal
- caller-controlled authorization flags
- wrong tenant, provider or provider account
- missing or invalid provider evidence
- cross-tenant attempt ownership
- mismatched payment order
- mismatched amount or currency
- claimed reference belonging to another attempt
- reuse of retired reference
- stale prior-reference snapshot
- changed attempt state after lock acquisition
- lock-order inversion
- unauthorized direct SQL
- replay with mismatched correlation identity

Same-owner idempotence requires exact verified evidence.

A valid reference does not prove a payment succeeded.

## 8. Late reference and inbox handling

A reference arriving after an unlinked inspection
must support separately authorized reconsideration.

The original verified inbox event remains auditable.

review_pending is conceptual, not a current inbox status.

No irreversible quarantine, settlement, refund, failure,
ledger change or automatic provider retry is authorized.

Read-only provider confirmation remains independent.

## 9. Test and deployment gates

Before enabling this service, require:

- trusted caller authentication tests
- merchant impersonation and bypass tests
- exact provider evidence validation
- runtime database privilege-denial tests
- actual ORM INSERT compatibility tests
- tenant-safe composite foreign-key tests
- two-session reference claim and replacement tests
- full lock-order and deadlock tests
- rollback, retirement and idempotency tests
- late-arriving event reconsideration tests
- migration and legacy-data review
- independent worker permission audit

All database experiments use only the attested,
disposable PostgreSQL 18 lab at 127.0.0.1:55432.

Do not connect these experiments to PostgreSQL 5432.

## 10. Current decision

The reference assignment service remains disabled.

The quarantine worker remains disabled.

Production reference enforcement remains NO-GO.

No deployment, migration, role grant, financial mutation,
gateway operation, commit or Git push is approved.

## 11. Phase 7G.4E.3C outcome

Superseding detail now lives in
docs/PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md.

That phase completed the integration design and answered the
open questions this document left unresolved:

- Section 3 of this document asked for a concrete trusted
  system principal. None exists. The integration design
  records the precise reason: there is no storage for a
  provider webhook signing secret, no provider credential
  model, no non-merchant authentication scheme, and the
  provider registry has zero application callers.

- Section 4 of this document flagged the sandbox versus
  sandbox_sim mismatch. The integration design resolves it by
  keeping the two codes distinct, because the current creator
  performs no provider call and may not claim simulator
  provenance. The remedy is a provider-backed initiation
  path, not a relabel or a mapping.

- Section 6 of this document asked whether the ORM INSERT is
  compatible with restricted column grants. It is not. The
  explicit provider_payment_id=None keyword places the column
  in the INSERT column list. The remedy and its paired
  privilege change are specified for Phase C.

The gate decision is unchanged: FAIL CLOSED, NO-GO.

The assignment service remains disabled.

## 12. Phase 7G.15 outcome

The gate decision above is superseded, and not by building what
it asked for.

Sections 3, 5 and 6 of this document describe a service that
**assigns** a provider reference to an existing payment attempt,
behind a trusted principal, under a four-class lock order. That
service was not built. What was built is narrower:

    A provider reference is written exactly once, in the INSERT
    that creates the attempt, against a claim in
    payment_reference_registry that a database trigger checks,
    and no identity in this system holds
    UPDATE (provider_payment_id).

An attempt row only exists once a provider outcome is in hand,
so there is never an attempt that needs a reference added later.
The mutation path this document guarded therefore has nothing to
guard, and `assign_sandbox_payment_reference` stays fail-closed
permanently -- a better reason than "not yet implemented".

Section by section:

- **Section 2** stands unchanged and is now enforced by the
  database as well. `payments.assign_reference` still does not
  exist in `ROLE_PERMISSIONS` and must never be added.
- **Section 3's** trusted principal exists as
  `ProviderReferenceEvidence`, with exactly two sources: an
  authenticated provider response from an adapter built from a
  stored `provider_accounts` row, or a verified callback row in
  `provider_event_inbox`. A test asserts it is constructed in
  exactly two modules and in no API module.
- **Section 4's** mismatch is resolved as that section required:
  `sandbox` and `sandbox_sim` remain distinct, nothing maps
  between them, and the provider-backed initiation path emits
  `sandbox_sim` because it genuinely calls the adapter.
- **Section 6's** database authorization boundary is built. The
  runtime's `UPDATE (provider_payment_id)` is revoked and its
  table-level INSERT is now a nine-column list. No SECURITY
  DEFINER object was created; the trigger function is SECURITY
  INVOKER with a pinned `search_path`, and its EXECUTE privilege
  is revoked from PUBLIC -- which this section's own warning
  required, and which the CI privilege gate caught when the
  first version of the migration relied on the default.
- **Section 7's** adversarial list is covered, except the
  entries that describe replacing or retiring a reference. Those
  are unreachable rather than tested: the registry grants no
  UPDATE and no DELETE.
- **Section 8's** late-reference handling is measured: a
  verified event naming a reference nothing owns leaves the
  inbox row at `received`, and no quarantine follows.

The quarantine worker remains disabled. Production reference
enforcement remains NO-GO, because the platform is sandbox-only
and has no production environment.

Evidence: `docs/security/PHASE_7G_15_IMPLEMENTATION_REPORT.md`,
ADR 0004, migration `b8f3d41c7a29`.
