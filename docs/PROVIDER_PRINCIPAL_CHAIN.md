# PayFlow OS - Provider Principal Chain

Phase: 7G.5A

Status: CHAIN DESIGNED AND UNIT-TESTED, NOT REACHABLE

Decision: the credential models do NOT by themselves establish a
trusted provider principal.

Trusted reference writer: REMAINS DISABLED.

Deployment: NO-GO.

## 1. What this document is for

Phase 7G.4E.3C reached a BLOCKED decision with a specific reason:

> The repository contains no mechanism by which any code path can
> construct a non-merchant, server-authenticated principal.

That blocker rested on four independently verified facts. This
phase addresses two of them and leaves the others standing. This
document records exactly which, so that the remaining distance is
visible rather than assumed.

It also states the chain that must hold end to end before any
authenticated provider evidence is allowed to influence payment
state. Each step proves one thing and no step substitutes for
another.

## 2. The five steps

### Step 1 - Endpoint selection

The inbound URL carries an unguessable 256-bit selector token.
`sha256(token)` selects one `provider_webhook_endpoints` row,
which supplies the organization and the provider account from
**server** state.

This is what makes the tenant identity a trusted routing input
rather than an attacker-chosen field. The existing verifier
requires `expected_organization_id` to come from trusted routing
and then requires the signed envelope to match it, so a tenant
cannot replay its own authentic event against another tenant's
endpoint. A test asserts that mismatch is rejected even when the
signature itself is valid.

Proves: which endpoint, and therefore which tenant and provider
account, this request claims to be for.

Proves nothing about authenticity. A selector is a locator.

### Step 2 - Credential selection

`plan_verification_candidates` names which credential versions
may verify right now:

- `active` always,
- `retired` only while `verification_grace_until > now`,
- `pending` never,
- `revoked` never, with no grace.

Proves: which secrets are currently permitted to authenticate an
event for this endpoint.

A corrupt version set (two actives, a cross-tenant row, duplicate
version numbers) raises a corruption signal rather than an
authentication failure. Hiding a database contradiction behind a
401 would turn a schema problem into a silent mystery. A test
asserts the corruption error propagates.

### Step 3 - Secret opening

The sealed secret is decrypted with the AEAD additional
authenticated data **rebuilt from the endpoint row**, binding the
tenant, provider account, endpoint, credential and version.

Proves: this ciphertext was sealed for this exact identity. A
ciphertext relocated to another row cannot be opened.

### Step 4 - Signature verification

HMAC-SHA256 over `b"v1." + timestamp + b"." + raw_body`, compared
with `hmac.compare_digest`, **before the body is parsed**, within
a bounded timestamp acceptance window (300 seconds old, 30
seconds of future skew). JSON is decoded only after the raw bytes
are verified, and duplicate JSON keys are rejected.

Proves: the holder of this provider account's signing secret
produced these exact bytes at approximately this time.

Proves nothing about uniqueness. A valid signature on a replayed
body is still a valid signature.

### Step 5 - Replay protection

A durable insert into `payflow.provider_event_inbox`, serialized
by `uq_provider_event_inbox_identity` on
`(organization_id, provider_code, event_id)`.

Proves: this delivery has not been accepted before.

This step is delegated to the existing `receive_sandbox_webhook`
service rather than reimplemented. That service already performs
verification and the unique-constrained insert atomically and has
its own tests, so one audited writer owns the replay guard
instead of two. The cost is that the signature is checked twice,
once to learn which credential version verifies and once inside
the inbox; that is a few microseconds of HMAC over a bounded body
in exchange for a single write path.

## 3. Bounded work

A rotation exposes at most one active and one retired version
inside a grace window, but a corrupt or hostile row set could
present many. `MAX_VERIFICATION_ATTEMPTS` is 3, so a crafted
request cannot force an unbounded number of decryptions and HMAC
computations. A test builds eight verifying candidates, signs
with an unknown secret, and asserts exactly three opens occur.

Bodies above 16 KiB are rejected before any verification work.

## 4. Error discipline

Every authentication failure raises one exception type with one
message: `"Provider authentication failed"`.

Unknown endpoint token, disabled endpoint, no verifying
credential, undecryptable secret, bad signature and stale
timestamp are all reported identically, because distinguishing
them tells an unauthenticated caller which stage it reached.

A sanitized `reason` attribute exists for server-side logs and
metrics and must never be returned to a caller. A test asserts
three different failure causes yield three distinct reasons and
one identical message, and that no reason string appears inside
the message.

## 5. What is still missing for a trusted principal

This is the section that matters. **The credential models do not
establish a trusted provider principal.**

Of the four facts that produced the Phase 7G.4E.3C blocker:

| Blocker fact | Status after this phase |
|---|---|
| No storage for provider webhook signing secrets | **Addressed.** Sealed, versioned, provider-account-bound storage now exists. |
| No provider credential model | **Addressed.** Endpoint plus versioned credential, bound to organization and provider account. |
| No non-merchant authentication scheme | **Partially addressed.** A provider-authenticated verification chain is designed and unit-tested, but it is not reachable: see below. |
| `ProviderRegistry.register_sandbox` has zero application callers | **Not addressed.** The provider adapter registry is still unused by application code. |

And the chain is not reachable, by design:

1. **No HTTP route exists.** Step 1 has no entry point. There is
   no evidence about header handling, raw-body capture before
   parsing, or error shaping, because no request can arrive. A
   test asserts no API module imports any credential service and
   that `app/main.py` registers no credential or webhook router.
2. **No runtime database privilege.** Step 3 requires reading
   `provider_webhook_credentials`, on which `payflow_runtime`
   holds no privilege at all. The application's own database
   account cannot complete the chain.
3. **The migration has never been executed.** The privilege
   matrix is a property of unexecuted SQL. No
   `insufficient_privilege` error has been observed.

Beyond reachability, authenticated provider evidence is still not
authority over payment state:

4. **Evidence is not authorization.** An authenticated event is
   the provider's *claim* about state. Acting on it requires a
   payment state machine that decides which transitions are
   legal. No state machine exists.
5. **The reference ownership boundary is incomplete.** Assigning
   a provider reference to an attempt still requires the
   `payment_reference_registry` table, the
   `uq_payment_attempts_tenant_id` constraint that the registry's
   tenant-qualified foreign key must point at, the restricted
   column privileges on `payment_attempts`, and the ORM keyword
   removal. All four are specified in
   `PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md` section 4
   and 5 and none is built.
6. **The provider-backed initiation path does not exist.** The
   attempt creator still emits `provider_code = 'sandbox'` and
   performs no provider call. The verified webhook identity is
   `sandbox_sim`. Those codes remain distinct and are never
   mapped, for the reason given in that document's section 3: the
   creator may not claim simulator provenance it does not have. A
   test still forbids any alias, `.replace()` or dict mapping
   between them.

`AuthenticatedProviderEvidence` says all of this in its docstring
and carries no field that could be mistaken for authority. A test
asserts it has no `authorized`, `settled`, `trusted`,
`may_assign_reference` or `payment_state` field, and that the
verification module never imports the reference assignment
boundary.

## 6. What a merchant API credential is not

`MerchantApiPrincipal` is the strongest caller identity the
application can build today. It is a **merchant** identity.

It is not a trusted provider principal, it does not carry
authenticated provider evidence, and it does not satisfy the
reference assignment boundary. A test constructs a real merchant
principal with `payments.create` and feeds it to
`assign_sandbox_payment_reference`, asserting the boundary still
raises `ReferenceAssignmentUnavailable`.

A test also asserts the principal has no `provider_code`,
`provider_account_ref`, `signature`, `signing_secret`, `trusted`
or `provider_evidence` field.

## 7. `provisioned_by` is not an authorization input

`provider_webhook_credentials.provisioned_by` records which
server-side operational workflow created a row, constrained by a
CHECK to `operator_cli` or `lab_fixture`.

It is audit metadata. It is never read to decide anything. A test
asserts no permitted workflow name contains `user`, `merchant`,
`owner`, `admin`, `member`, `role` or `trusted`, so the column
cannot drift into looking like an identity claim.

This mirrors the warning recorded in Phase 7G.4E.3C about
`webhook_quarantine_audit.processor_identity`: a schema may
anticipate a processor identity while authenticating nothing, and
such a column must never be read as authorization.

## 8. Test coverage

| Area | File | Tests |
|---|---|---|
| Envelope encryption | `test_key_management.py` | 80 |
| Key material and format | `test_merchant_api_key_format.py` | 59 |
| Scope and usability policy | `test_api_key_policy.py` | 73 |
| Provider lifecycle policy | `test_provider_credential_policy.py` | 119 |
| The chain, end to end | `test_provider_verification_chain.py` | 39 |
| Schema, privilege, separation | `test_credential_trust_boundary.py` | 46 |

The chain tests use real AES-256-GCM sealing and real
HMAC-SHA256 signatures against hand-built endpoint and version
snapshots. They exercise the trust decision in full without a
database, which is what makes them runnable while the privilege
gate is closed.

## 9. The shortest path to a trusted principal

In order, with the gate that each step opens:

1. Execute the credential migration in the isolated lab at
   127.0.0.1:55432 and verify, against a real server, that
   `payflow_runtime` receives `insufficient_privilege` on
   `provider_webhook_credentials` and that the column-level
   INSERT and UPDATE grants accept exactly the statements the
   services emit. This is the first real evidence for the
   privilege matrix.
2. Add real-PostgreSQL tests for the merchant credential
   services: issuance, scope capping, revocation, rotation
   lineage across tenants, and the composite rotation foreign key
   refusing a cross-tenant parent.
3. Build the payment state machine, which is what turns a
   provider claim into a legal transition.
4. Add the webhook HTTP route, with raw-body capture before
   parsing, and the inbox write under the existing replay guard.
5. Only then revisit the reference ownership boundary, with the
   registry table, the missing attempt uniqueness constraint and
   the restricted privileges from
   `PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md`.

Steps 1 and 2 require an approved database operation. Step 4 is
the first step that accepts traffic. Step 5 is the only one that
touches payment reference ownership, and it stays NO-GO until
every step before it has real execution evidence.

## 10. Decision

The provider authentication chain is designed, implemented and
unit-tested.

It is not reachable, by two independent mechanisms: no HTTP route
and no runtime database privilege.

The credential models alone do not establish a trusted provider
principal.

The trusted reference assignment service remains disabled.

Production reference enforcement remains NO-GO.

## 11. Phase 7G.15 outcome

Section 9 of this document set out the shortest path to a
trusted principal in five steps. All five are now done, and the
fifth is this phase:

| Step | Status |
| --- | --- |
| 1. Execute the credential migration in the isolated lab and observe a real `insufficient_privilege` | Done, Phase 7G.6A. |
| 2. Real-PostgreSQL tests for the credential services | Done, Phase 7G.6A/7G.6B. |
| 3. Build the payment state machine | Done, Phase 7G.5C. |
| 4. Add the webhook HTTP route with raw-body capture | Done, Phase 7G.6D, in a separate process. |
| 5. Revisit the reference ownership boundary | **Done, Phase 7G.15.** |

Section 5's remaining items, resolved:

- **"No HTTP route exists"** and **"no runtime database
  privilege"** were about the credential chain and were closed in
  7G.6D/7G.6A. The chain is reachable and has been exercised
  end to end over real HTTP against a real sealed credential.
- **"`register_sandbox` has zero application callers"** is
  closed. It has exactly one, `app/payments/provider_resolution.py`,
  and what it reads is a row of `payflow.provider_accounts`
  written by an operator through the migrator identity. The
  merchant runtime holds `SELECT` on that table and nothing
  else, so it can discover a binding and cannot invent one. A
  test asserts "exactly one caller", because a second
  composition root would be a second answer to "which provider
  speaks for this tenant".
- **"Evidence is not authorization"** is still the governing
  rule and is now implemented as such. A verified event names a
  provider-reported state; `app/payments/state_machine.py`
  decides whether that state is reachable, and a contradiction
  between two terminal states is refused with a 409 rather than
  applied or dropped.
- **"The reference ownership boundary is incomplete"** is
  closed. All four prerequisites that section named now exist,
  and the boundary is enforced by a trigger and a revoked
  privilege rather than by application code.
- **"The provider-backed initiation path does not exist"** is
  closed. It exists, it emits `sandbox_sim` because it calls the
  adapter, and no alias or mapping bridges the two provider
  codes.

Section 6 stands unchanged: `MerchantApiPrincipal` is still a
merchant identity, still carries no provider evidence, and is
still not wired to any route (gap G20).

Section 7 stands unchanged: `provisioned_by` is audit metadata
and is read to decide nothing. `provider_accounts` follows the
same rule -- it records an activation an operator made, and the
runtime cannot write it.
