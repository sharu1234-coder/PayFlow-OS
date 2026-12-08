# ADR 0002 — KMS envelope encryption: decision requested

- **Status:** **PARTLY DISCHARGED. DECISION STILL REQUIRED.**
  Updated 2026-11-25 (Phase 7G.14).

  The *engineering* this ADR described is built, tested and
  recorded in **ADR 0003**: genuine envelope encryption, a
  provider-neutral interface, a local backend, an additive
  migration and a staged re-seal. Still no cloud resource exists
  and none was created.

  What remains open is what only a human can settle, and it is
  the reason this ADR is not closed: **D1 the vendor**, **D2 the
  custody model**, **D3 recovery**, and **D4's data key cache**,
  which was deliberately not implemented because it trades away
  the per-decrypt audit trail. ADR 0003 §"What is still required"
  states each one and what it blocks.

  One item in D2 needs re-reading in light of what the
  implementation measured: a re-seal needs `GenerateDataKey` AND
  `Decrypt` on the same key, so the clean "verifier decrypts,
  operator encrypts" split cannot cover the migration window
  without a third, short-lived identity. That is a decision, not
  a detail.
- **Date:** 2026-11-24
- **Phase:** 7G.7
- **Relates to:** ADR 0001 (which chose the architecture and
  sequenced isolation first), `docs/security/PROVIDER_SECRET_KEY_MANAGEMENT.md`
  (threat model, architecture comparison, cost), and
  `docs/security/PRODUCTION_READINESS_ASSESSMENT.md` gaps G5, G6
  and G26.
- **Supersedes:** nothing. ADR 0001 remains the architecture
  decision; this ADR is the **vendor, custody and recovery**
  decision it deferred.

## Why this is a separate decision

ADR 0001 settled two things and deliberately left one open. It
settled that the target is an isolated verifier service **plus**
KMS-backed envelope encryption, and that **isolation comes
first** because key non-exportability does not protect against
unauthorized use of an authorized decrypt operation. The isolated
half is built and verified (Phase 7G.6D).

What it left open is everything that cannot be decided by an
engineer alone: which provider holds the key, who may administer
it, and what happens when the key is unavailable or lost. Those
are custody questions. They have cost and legal consequences,
they are hard to reverse, and getting them wrong is the one
failure mode in this design that is **permanent**.

## The problem, restated precisely

Provider webhook signing secrets are sealed with AES-256-GCM
under a key held in **process configuration**
(`PROVIDER_CREDENTIAL_ENCRYPTION_KEYS`). Two consequences follow,
both verified rather than assumed:

1. **A database backup plus a configuration snapshot recovers
   every tenant's signing secret, offline and permanently.**
   Those two artifacts are routinely stored in the same place by
   the same backup process.
2. **Key rotation costs a full re-seal of every credential row,**
   because there is no envelope layer. Each row records its
   `key_id`, so the remaining set is a query — but it is still a
   write to every row, which makes rotation something that gets
   postponed.

Neither is mitigated by the process split. The verifier holds the
key because it must decrypt; what the split removed was the
merchant application's access to it.

There is also a mirror-image risk that is easy to miss while
focusing on theft: **the current key is trivially losable.** It
is a configuration value. If it is lost and no copy exists, every
provider credential is unrecoverable — exactly the failure mode
a KMS is criticised for, except today there is no deletion
protection, no replication and no custody procedure at all.

## Decisions requested

### D1. Provider

| Option | Case for | Case against |
|---|---|---|
| **AWS KMS** | Broadest availability including India regions; mature IAM; `EncryptionContext` is a natural fit for our AAD | Proprietary blob format; rotation adds a per-month charge whose cap our sources disagreed on |
| **Google Cloud KMS** | Cheapest per key version; rotation and other admin operations are free; `additionalAuthenticatedData` takes raw bytes up to 64 KiB, which matches our AAD shape more directly than AWS's 10-item map | Proprietary blob format; a second cloud relationship if the rest of the platform is elsewhere |
| **Azure Key Vault** | Viable in principle | **Pricing could not be verified** — every figure on the retrieved pricing pages rendered as a placeholder. Not recommended for a decision made on unverified numbers |
| **OpenBao, self-hosted** | MPL-2.0, no lock-in, no per-key cost, good for development and CI | You own availability, upgrades, seal/unseal and key backup — and an unsealed compromise is equivalent to key compromise. A real commitment in production |

**Recommendation: Google Cloud KMS or AWS KMS, whichever matches
where the rest of the platform will run.** Free rotation and the
raw-bytes AAD make GCP marginally the better technical fit; being
in the same account and IAM model as everything else matters
more. **OpenBao for local development and CI** either way, so
development stays free of paid dependencies — which is already
how the `local` backend is used.

Cost is **not** the discriminator and should not be presented as
one: at the workload assumed in
`docs/security/PROVIDER_SECRET_KEY_MANAGEMENT.md` §5 (1,000
credentials, 10 deliveries/second, 300 s DEK cache, a
conservative 1 M requests/month) the line item is roughly **$3–4
a month** on either hosted provider — less than the compute for
the verifier process itself. Those figures are marked verified
against the providers' official pricing pages as of Phase 7G.6C
(2026-11-23); re-check before committing a budget, and note that
Google's free tier applies only to Autokey-created keys and
AWS's excludes asymmetric operations.

### D2. Custody — who may administer the key

The threat this addresses is a malicious or compromised operator,
which ADR 0001 lists as **not addressed**. A KMS does not fix it
by itself; key policy does.

**Recommendation:**

- The principal that administers the KMS key is **not** the
  principal that administers the database. Splitting them means
  no single compromised credential yields both the ciphertext
  and the ability to decrypt it.
- Changing key policy or scheduling key deletion requires a
  **second principal**. Without this, an attacker with key-admin
  access can simply grant themselves decrypt.
- The verifier workload's identity holds **`Decrypt` only** —
  never `Encrypt`, never `ScheduleKeyDeletion`, never policy
  edit. This mirrors the `SecretOpener`/`SecretSealer` capability
  split already enforced in code, so the database-privilege
  model, the code capability model and the KMS policy model all
  say the same thing.
- Sealing new credentials is an **operator** action with a
  separate identity holding `Encrypt`. This is already true of
  provisioning today.

### D3. Recovery — the half ADR 0001 named and nothing implements

This is the decision with permanent consequences, and it is
currently **unanswered in every document**.
`docs/DATABASE_RECOVERY.md` does not mention key availability at
all, so a restore drill today would "succeed" while producing a
database whose provider credentials cannot be opened.

**Recommendation, each item with its reason:**

1. **Treat database restore and KMS key availability as one
   joint requirement.** A restore that does not also verify
   decrypt against the restored rows has not been tested. The
   drill must decrypt at least one credential from the restored
   database.
2. **Key deletion protection on, with the longest available
   deletion window.** The window is the only thing standing
   between an operator error and permanent loss of every
   provider integration.
3. **Multi-region key replication.** A single-region key makes
   regional failure equivalent to total credential loss.
4. **No key material export, ever** — that is the property being
   bought. Therefore **no key escrow**, and therefore the
   deletion window and replication are the *entire* recovery
   story. This trade must be made consciously: we are choosing
   "a backup is inert" over "a backup is sufficient".
5. **A documented tenant re-provisioning path** for the residual
   case where the key is genuinely gone. Every merchant must
   rotate their provider webhook secret. Knowing this procedure
   exists, and roughly how long it takes, is the difference
   between a bad week and an existential incident.
6. **Alert on decrypt-rate anomalies and on any key-policy
   change.** Every decryption becomes an audited API call, which
   is the detection capability the current design cannot offer at
   all. Not using it would waste half the benefit.

### D4. Outage behaviour

**Recommendation: fail closed, with no exceptions.** KMS
unavailability means verification cannot complete, so the webhook
returns `503`, the provider retries on its own schedule, and
nothing is recorded. A bounded in-memory DEK cache (TTL ≤ 300 s,
never persisted) shortens an outage; it does not remove one.

**There must be no static fallback key.** A fallback reinstates
every threat the KMS removes, and it would be reachable by the
same attacker the design exists to stop. ADR 0001 already states
this; it is restated here because a fallback is exactly what gets
added under outage pressure, and the acceptance criteria below
make its absence testable.

## What implementation would require

Unchanged from `docs/security/PROVIDER_SECRET_KEY_MANAGEMENT.md`
§6, summarised so the schema consequence is visible at decision
time:

- **A schema migration is unavoidable.** Three existing `CHECK`
  constraints block a KMS scheme: `key_id` is `VARCHAR(64)`
  matching `^[a-z0-9][a-z0-9_-]{2,63}$`, which **no** AWS ARN or
  GCP resource name satisfies, and there is no column for a
  wrapped DEK. The `nonce_length` CHECK survives only because
  envelope encryption keeps the inner 12-byte nonce — which is
  one of the three reasons ADR 0001 chose envelope over direct
  KMS encryption.
- One DEK per credential version, wrapped by the KMS-held KEK,
  with the **existing AAD unchanged in both layers**, so the
  tenant/account/endpoint/credential/version binding is
  preserved exactly.
- The capability interfaces are already in place
  (`app/core/key_ports.py`), so a KMS backend is a new adapter
  beside `app/core/local_key_backend.py`, not a refactor.

## Acceptance criteria

Measurable, so approval has a definition of done:

1. The checked-in golden vector in
   `backend/tests/test_key_capabilities.py` still decrypts after
   migration — existing credentials survive.
2. KEK rotation performs **no** re-encryption and **no** AAD
   change; a test asserts previously wrapped DEKs still open.
3. A simulated KMS outage yields `503`, records nothing, and a
   test asserts **no static fallback key exists** in
   configuration or code.
4. A restore drill restores the database **and** decrypts a
   credential from the restored rows, timed, against approved
   RPO and RTO.
5. The verifier's KMS identity is refused `Encrypt` and
   `ScheduleKeyDeletion`, verified against the live policy rather
   than read from Terraform.
6. Decrypt-rate and key-policy-change alerts fire in a drill.
7. Local development and CI run the `local` backend and require
   no paid service.

## Consequences if this is declined

A conscious decision to stay on the configured keyring is
defensible for a pre-revenue platform, provided the consequences
are accepted explicitly rather than by default:

- A database backup plus a configuration snapshot remains **every
  tenant's provider secret, permanently and undetectably**.
  Backup storage becomes secret storage and must be handled, and
  access-audited, as such.
- Key rotation remains a full re-seal of every credential row, so
  it will be postponed, so the key's effective lifetime becomes
  unbounded.
- Key loss remains unrecoverable and currently has **no**
  protection at all — no deletion window, no replication, no
  procedure. If this ADR is declined, the minimum compensating
  control is a documented, access-controlled key custody and
  recovery procedure, which is cheaper than a KMS migration and
  closes the loss half of the risk without touching the theft
  half.
- There is no audit of decryption, so credential harvesting
  stays invisible.

**Declining is a decision to accept G5 and G6 as standing risks,
and it should be recorded as such — not left as an open item.**
