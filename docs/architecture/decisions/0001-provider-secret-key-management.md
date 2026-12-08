# ADR 0001 — Provider secret key management and verifier isolation

- **Status:** Partially implemented. The process split and the
  capability abstraction are **built** (Phase 7G.6D). The
  KMS-backed envelope encryption is **not approved and not
  implemented**.
- **Date:** 2026-11-23
- **Phase:** proposed 7G.6C, first half implemented 7G.6D
- **Supersedes:** nothing
- **Detail:** `docs/security/PROVIDER_SECRET_KEY_MANAGEMENT.md`,
  `docs/VERIFIER_OPERATIONS.md`,
  `docs/security/WEBHOOK_INGEST_IDENTITY.md`

## Implementation status

| Decision | Status |
|---|---|
| Separate verifier process and workload identity | **Done** — `app/verifier_main.py`, independent `VerifierSettings` |
| `SecretSealer` / `SecretOpener` capability split | **Done** — `app/core/key_ports.py`, `app/core/local_key_backend.py` |
| Distinct `Plaintext` / `Ciphertext` / `KeyRef` types | **Done** |
| Local backend preserving the existing format | **Done** — proved by a frozen byte-level vector |
| Separate inbox-write identity (mechanism) | **Done** — `app/services/webhook_ingest_session.py` |
| Separate inbox-write identity (database role) | **Done in the isolated lab** — `payflow_webhook_ingestor`, migration `b2d5c81f4a37`: column `SELECT` on 8, `INSERT` on 10, nothing else. Production privilege changes remain unapproved |
| KMS envelope encryption, wrapped DEKs, `scheme` column | **Not approved, deferred** |

The sequencing this ADR argued for held up: the process split
needed no vendor decision, no cloud account and no schema change,
and it is the half that closes the critical scenario.

## Context

Provider webhook signing secrets are stored sealed with
AES-256-GCM in `payflow.provider_webhook_credentials`, bound by
AAD to tenant, provider account, endpoint, credential and
version. Phase 7G.6B added a dedicated read-only database role,
`payflow_webhook_verifier`, holding column `SELECT` on two tables
and nothing else, and verified that `payflow_runtime` holds zero
privileges on the credential table.

That separated the *database credentials*. It did not separate
the *processes*. Reading the implementation for this ADR
established that `app/main.py` builds one FastAPI application
containing both the merchant routers and the webhook route, and
`app/core/database.py` creates the runtime engine at import. One
process therefore holds, simultaneously:

1. `payflow_runtime` database credentials,
2. `payflow_webhook_verifier` database credentials,
3. the AES-256-GCM key material that decrypts every ciphertext.

(Since Phase 7G.6E there is a fourth database identity,
`payflow_webhook_ingestor`, which records the delivery. It is
held by the verifier process alone and holds nothing but a
narrow column grant on one table.)

A single remote-code-execution flaw anywhere in the merchant
application — session handling, RBAC, order creation, email
flows, any authenticated route — yields every tenant's provider
signing secret. No further narrowing of database privileges can
address this, because the process holds the key.

Two further facts shape the decision:

- There is **no envelope encryption**, despite the module
  docstring saying so. The configured key encrypts the signing
  secret directly, so rotating it requires re-encrypting every
  row.
- A database backup plus a copy of the deployment configuration
  recovers every secret offline and permanently. Those two
  artefacts are commonly stored together.

## Decision

Adopt **an isolated webhook verification service combined with
KMS-backed envelope encryption**, and sequence it so the isolated
service comes **first**.

### Why isolation first

Key non-exportability is not protection against unauthorized use
of an authorized decrypt operation. A KMS prevents an attacker
from *taking* the key; it does not prevent an attacker already
inside a process that holds a valid decrypt authorization from
calling `Decrypt` on every row they can read.

So KMS alone hardens the exploitation of a surface it does not
shrink. Process isolation shrinks the surface: after it, the
merchant application holds no verifier database credential and no
decrypt authorization, and cannot reach ciphertext or decryption
at all. The remaining target is one route whose input must
already carry a valid HMAC.

Isolation also costs nothing but compute, needs no cloud account,
and does not require choosing a vendor — so it can proceed while
the KMS decision stays open.

### Why KMS second, not never

KMS closes what isolation cannot:

- **Key leak becomes impossible** rather than catastrophic and
  silent. There is no exportable key.
- **Stolen backups become inert.** Recovery requires live
  authorization in the correct account, which a backup does not
  carry.
- **KEK rotation becomes free.** `Decrypt` resolves the key
  version from the blob, so previously wrapped DEKs keep opening
  after rotation with no re-encryption and no AAD change — which
  is exactly what today's design cannot do.
- **Every decryption becomes observable and revocable.** Harvest
  attempts generate rate-limitable, audited API calls instead of
  nothing.

### Shape

One DEK per credential version; the DEK wrapped by a KMS-held
KEK; the secret encrypted under the DEK with the **existing AAD
unchanged in both layers**. Envelope rather than direct KMS
encryption, for three reasons: it keeps the inner 12-byte nonce
and so satisfies the existing `nonce_length` CHECK, it allows the
unwrapped DEK to be cached so KMS is not on every delivery, and
it makes KEK rotation a rewrap rather than a re-encryption.

Provider-neutral interface with four backends — `local` (today's
keyring, for development and CI), AWS KMS, Google Cloud KMS,
OpenBao. Local development requires no paid service.

## Consequences

### Accepted

- **A new hard dependency on the webhook path.** KMS
  unavailability fails verification closed: `503`, the provider
  retries, nothing is recorded. There will be no static fallback
  key, because a fallback would reinstate every threat KMS
  removes. A bounded in-memory DEK cache (TTL ≤ 300 s, never
  persisted) shortens but does not remove an outage.
- **Losing the KEK destroys every provider credential,
  irrecoverably.** This is the price of making backups inert. It
  is managed by key deletion protection, the longest available
  deletion window, multi-region key replication, and a DR runbook
  that records database restore and KMS key availability as a
  *joint* requirement.
- **A second deployable** to build, deploy, monitor and
  authenticate.
- **Added latency** of one network call per cache miss.
- **Schema change required.** Three existing CHECK constraints
  block a KMS scheme: `key_id` is `VARCHAR(64)` matching
  `^[a-z0-9][a-z0-9_-]{2,63}$`, which no AWS ARN or GCP resource
  name satisfies; and there is no column for a wrapped DEK. The
  `nonce_length` CHECK survives only because we chose envelope
  over direct encryption.
- **Moderate vendor lock-in** on the wrapped-DEK blob format,
  escapable by rewrapping.

### Improved

Every threat scenario in the model is addressed to the extent it
can be. The merchant-RCE scenario is eliminated; the key-leak and
backup-theft scenarios are eliminated or strongly mitigated; the
verifier-RCE and IAM-abuse scenarios become bounded, audited and
immediately revocable.

### Not addressed

- **A determined malicious operator.** Splitting database-admin
  from key-admin principals, requiring a second principal for key
  policy changes, and immutable provider-side audit logs raise
  the bar. Genuinely preventing a single trusted insider needs
  dual control and is out of scope for this ADR.
- **An attacker resident in the verifier process** can still
  harvest secrets through legitimate decrypt calls. Bounded,
  observable and revocable — not prevented. This is the
  irreducible residual, and it is why the verifier's code surface
  must stay small.

## Alternatives rejected

- **Keep the current design.** Leaves the critical scenario
  unmitigated and makes key rotation prohibitively expensive.
- **KMS only, no process split.** Does not address the critical
  scenario. Hardens a surface that the split removes.
- **Isolated service only, no KMS.** Closes the critical scenario
  but leaves a static key in the verifier, so key leak and backup
  theft remain total and silent, and rotation stays expensive.
- **Direct KMS `Encrypt` on the secret, no DEK.** Simpler, and
  our 32-byte secret is well inside the 4096-byte plaintext
  limit. Rejected: it puts a network call on every delivery with
  no cacheable intermediate, and the returned blob has no
  separable nonce, so it violates the existing `nonce_length`
  CHECK.
- **CloudHSM or a payment HSM.** Materially higher cost and
  operational burden than this threat model justifies today.
  Revisit if card data or PCI scope enters the system, which is a
  different decision with different drivers.
- **HashiCorp Vault Transit in production.** Vault is now under
  the Business Source Licence and the commercial product is IBM
  Vault Enterprise. OpenBao (MPL-2.0, forked at Vault 1.14) is
  the appropriate self-hosted option, and self-hosting is
  recommended for development and CI rather than production,
  where an unsealed compromise is equivalent to key compromise
  and availability becomes our problem.

## Implementation gate

Nothing here is approved for implementation. The first increment
requiring approval is the provider-neutral interface with the
`local` backend only (a pure refactor, no new dependency) plus
the verifier process split. Both avoid choosing a vendor.

Production key creation, production migration and production
deployment remain **NO-GO**.
