# Provider secret key management

**Status:** investigation and design only. Phase 7G.6C.
**Nothing in this document is implemented.** No KMS resource
exists, no cloud account was touched, no price was incurred, no
grant was changed, and no production configuration was modified.

This document answers one question: how should PayFlow separate
*encrypted provider credentials*, *the keys that decrypt them*,
and *the process that performs verification*, by the time it
operates as a public payment gateway?

---

## 1. What is actually implemented today

Verified against source and tests, not against prior
documentation. Two documentation defects were found and are
recorded in §1.6.

### 1.1 The sealing scheme

`backend/app/core/key_management.py` is the only module that
encrypts or decrypts secret material.

| Property | Actual value |
|---|---|
| Algorithm | AES-256-GCM (`cryptography` `AESGCM`) |
| Key size | 32 raw bytes, `KEY_BYTES` |
| Nonce | 12 random bytes per message, `secrets.token_bytes` |
| Tag | 16 bytes, appended by `AESGCM.encrypt` |
| Plaintext cap | 512 bytes, `MAX_PLAINTEXT_BYTES` |
| Signing secret | 32 bytes, `generate_signing_secret()` |
| Key source | `PROVIDER_CREDENTIAL_ENCRYPTION_KEYS` env var |
| Key format | `key_id:base64url32bytes`, comma-separated |
| Active key | `PROVIDER_CREDENTIAL_ACTIVE_KEY_ID` |

`EncryptionKeyring` validates every key on load: exactly 32
bytes, not all-zero, no duplicate material, no duplicate
identifier, and the active identifier must be present. Absent or
malformed configuration raises `KeyManagementUnavailable`. There
is **no development fallback key**, which is correct: a fallback
would turn encryption at rest into obfuscation at rest.

Key material never leaves the keyring object. `seal` and
`open_secret` are methods on it, `__repr__` redacts, and
`SealedSecret` defines neither a value-derived `repr` nor
equality — the latter deliberately, so it cannot become a
comparison oracle.

`open_secret` raises one `SecretDecryptionError` for a wrong key,
a tampered ciphertext and a mismatched AAD alike. Distinguishing
them would be an oracle.

### 1.2 The AAD binding

`provider_credential_aad()` in
`backend/app/credentials/provider_credential_policy.py` joins
seven parts with `0x1f` (unit separator) and appends a trailing
separator:

```
b"payflow.provider_webhook_credential.v1"  (38 bytes)
organization_id        (36)
provider_code          (11, "sandbox_sim")
provider_account_ref   (1..128)
endpoint_id            (36)
credential_id          (36)
version                (1..5)
```

Maximum length is therefore about 300 bytes. `0x1f` cannot occur
in any validated field, so no two different field combinations
can produce the same byte string — the encoding is unambiguous
rather than merely delimited.

`open_signing_secret()` rebuilds the AAD **from the endpoint
row**, not from the stored `aad_sha256`. That is the whole point
of the binding: trusting the stored digest would reduce it to a
self-attestation. `aad_sha256` is a diagnostic only, and
`aad_digest()` documents it as never an authorization input.

Consequence: a ciphertext moved to another tenant, provider
account, endpoint, credential id or version number cannot be
opened. This is tested against real cryptography.

### 1.3 The storage schema

`payflow.provider_webhook_credentials`, from migration
`c3a8f17d6b24`. The constraints that matter for any future
scheme:

| Constraint | Definition |
|---|---|
| `key_id` column | `VARCHAR(64)`, `NOT NULL` |
| `..._key_id_format` | `key_id ~ '^[a-z0-9][a-z0-9_-]{2,63}$'` |
| `..._nonce_length` | `octet_length(nonce) = 12` |
| `..._ciphertext_length` | `> 16 AND <= 528` |
| `..._aad_digest_format` | `aad_sha256 ~ '^[0-9a-f]{64}$'` |
| `..._version_range` | `0 < version <= 10000` |
| `..._status_valid` | `pending`/`active`/`retired`/`revoked` |
| `..._status_timestamp_match` | each status implies an exact timestamp shape |
| `ux_..._one_active` | partial unique index, one active per endpoint |
| `ux_..._one_pending` | partial unique index, one pending per endpoint |
| tenant FK | composite `(organization_id, endpoint_id)`, `RESTRICT` |

**Three of these block a KMS scheme outright**, and they are the
most useful output of this investigation. See §6.2.

### 1.4 Lifecycle

`plan_verification_candidates()` returns, in order: the single
`active` version, then any `retired` version whose
`verification_grace_until > now`, newest first. `pending` and
`revoked` never verify. An endpoint that is not `active`
verifies nothing. More than one active or pending version per
endpoint is a `CredentialInvariantViolation`, enforced both in
policy and by partial unique index.

`MAX_VERIFICATION_ATTEMPTS = 3` bounds how many
decrypt-plus-HMAC attempts one request can force, which stops a
crafted delivery from being an amplification lever.

Provisioning, activation and revocation live in
`provider_webhook_credentials.py` and take **no actor argument
of any kind** — no `user_id`, no role, no RBAC call. No user is
ever permitted to reach a provider secret, so the interface
cannot express one.

### 1.5 The verification path, end to end

```
POST /api/v1/provider-webhooks/{endpoint_token}
  app/api/provider_webhooks.py
    plan_admission()                 pure, no I/O
    _read_capped_body()              16 KiB streaming cap
    load_provider_credential_keyring(settings)   ← per request
    run_in_threadpool(_record_delivery)
      credential_read_session()      payflow_webhook_verifier
        resolve_endpoint_by_token()  SELECT endpoint + versions
        plan_verification_candidates()
        open_signing_secret()        ← AES-GCM decrypt, in process
        verify_sandbox_webhook()     ← HMAC over raw bytes
      receive_sandbox_webhook(db)    payflow_runtime, INSERT
      db.commit()
```

Database roles on this path, confirmed live in Phase 7G.6B:

- `payflow_webhook_verifier` — column `SELECT` on 14 credential
  columns and 8 endpoint columns. Nothing else in the database.
  `READ ONLY` transactions, no `TEMP`, no `CREATE`, no role
  memberships, `NOINHERIT`, `statement_timeout=5s`.
- `payflow_runtime` — **zero** privileges on the credential
  table. Performs only the inbox insert.

`webhook_verifier_session.py` refuses a verifier URL whose role
is the runtime or migration account, has no commit path, takes
no actor argument, and fails closed when unconfigured.

### 1.6 Documentation defects found

**Defect 1 — "envelope encryption" does not exist.** The module
docstring of `key_management.py` reads "Envelope encryption for
server-held secrets", and `EncryptionKeyring` is described as "an
immutable, non-exporting set of key-encryption keys". There is no
envelope and there are no key-encryption keys. The configured
32-byte key encrypts the provider signing secret **directly**, in
one layer. There is no data encryption key.

This matters beyond pedantry: a reader who believes an envelope
exists would also believe a KEK rotation is cheap, when in fact
rotating the configured key today requires decrypting and
re-encrypting every credential row.

**Defect 2 — the "two systems" claim is not true of processes.**
Earlier reports, including mine, said the verifier role and the
encryption key are "deliberately two different systems". They are
two different *credentials*, but they are loaded by **one
process**. `app/main.py` builds a single FastAPI application
containing the merchant routers *and* the webhook router, and
`app/core/database.py` creates the runtime engine at import time.

So one Python process simultaneously holds:

1. `payflow_runtime` database credentials — all tenants' identity
   and payment data,
2. `payflow_webhook_verifier` database credentials — all tenants'
   credential ciphertext,
3. the AES-256-GCM key material that decrypts that ciphertext.

**A single remote-code-execution flaw anywhere in the merchant
application therefore yields every tenant's provider signing
secret.** The database-role separation achieved in 7G.6B is real
and worth having, but it does not address this, and no amount of
further privilege narrowing will. This is the central finding of
this phase.

### 1.7 Other gaps found

- **No decryption audit event exists.** Nothing in
  `key_management.py`, `provider_webhook_credentials.py`,
  `provider_webhook_verification.py` or `provider_webhooks.py`
  emits an audit record when a secret is opened. A successful
  harvest of every credential would leave no application trace
  beyond ordinary request logs.
- **The keyring is parsed per request.** `load_provider_credential_keyring(settings)`
  runs inside the handler. `Settings` is `lru_cache`d so the
  `SecretStr` is resident for the process lifetime regardless;
  the per-request cost is parsing, not exposure.
- **Backups are a full-recovery path.** A database backup plus a
  copy of the deployment configuration recovers every tenant's
  secret offline, permanently, with no live system involved. See
  scenario 9.

---

## 2. Threat model

Nine scenarios, evaluated against **today's** implementation and
against the **recommended target** (§4). "All tenants" means a
single exploitation yields every tenant's secrets.

### 2.1 The distinction that governs everything

**Key non-exportability is not protection against unauthorized
use of an authorized decrypt operation.** These are different
properties and conflating them is the most common error in KMS
adoption.

- *Non-exportability* means the attacker cannot obtain key
  material. A KMS or HSM provides this. The consequence is that
  the attacker cannot decrypt **later**, **offline**, or
  **elsewhere**.
- *Unauthorized use* means the attacker, while resident in a
  process that holds a valid KMS authorization, calls `Decrypt`
  on data they can read. A KMS does **not** prevent this. If the
  verifier can decrypt 10,000 credential rows, so can an attacker
  inside the verifier.

What KMS actually converts:

| Without KMS | With KMS |
|---|---|
| Steal 32 bytes once | Must remain resident |
| Decrypt offline, forever | Must call the API per secret |
| Silent | Every call is logged and rate-limitable |
| Backup + config = full recovery | Backup alone is useless |

That is a large improvement in *detection, containment and
revocability* and **no improvement in prevention** for a process
already compromised. The control that reduces the prevention
surface is process isolation (§3C), not KMS.

### 2.2 Threat table

| # | Scenario | Data obtained | Secrets recoverable? | Can invoke decrypt? | Scope | Controls today | Residual today | With target (§4) |
|---|---|---|---|---|---|---|---|---|
| 1 | **Database-only compromise** (stolen replica, SQL read, disk image) | Ciphertext, nonce, `key_id`, `aad_sha256`, endpoint metadata, token digests | **No** | No | All tenants' ciphertext | AES-256-GCM; key not in DB; token stored only as digest so no working URL is recoverable | Ciphertext is durable — a future key leak retroactively unlocks these rows | Same, plus KEK never existed on disk anywhere |
| 2 | **`payflow_runtime` credential compromise** | Identity, sessions, payments, inbox; **nothing** from the credential table | **No** | No | All tenants' payment data | Zero privilege on `provider_webhook_credentials`, verified live in both directions | Large payment-data exposure, unrelated to secrets | Unchanged — this boundary already holds |
| 3 | **Verifier database-role compromise** (URL + password leak) | All ciphertext + 14 columns; 8 endpoint columns | **No**, without the key | No | All tenants' ciphertext | Column-level SELECT only; `READ ONLY`; no `TEMP`/`CREATE`; no memberships; 5s statement timeout; connection limit 4 | Needs only one more leak (the key) to become total | Same; and the key is not leakable, so the attacker must also be *inside* the verifier process |
| 4 | **Merchant-facing application process compromise** (RCE in auth, RBAC, orders, CSRF, any user-input path) | Everything in 2 **and** 3 **and** the live key material in memory | **YES — all of them** | Yes, trivially | **All tenants, total** | **None.** This is the gap. One process holds all three credentials (§1.6) | **Critical.** Largest attack surface in the system reaches every provider secret | **Eliminated.** The merchant process holds no verifier DB credential and no KMS permission, so it cannot reach ciphertext *or* decryption |
| 5 | **Webhook verification process compromise** | Ciphertext + the ability to decrypt it | **YES** | Yes | All tenants | Same single process as 4, so indistinguishable today | Critical | **Reduced, not eliminated.** Attacker must harvest via N observable, rate-limited, audited KMS calls; cannot exfiltrate the key; no merchant DB credential; no payment write privilege; tiny code surface (one route, HMAC-authenticated input) |
| 6 | **Encryption-key compromise** (leaked `.env`, config store, CI log, process dump) | The 32-byte key | **YES, for every row ever sealed, offline, forever** | N/A — no API needed | All tenants, retroactively and permanently | Key never logged, never in `repr`, `SecretStr`-wrapped, absent from git | **Critical and silent.** Recovery requires re-sealing every credential *and* rotating every provider secret with every provider | **Not applicable.** There is no exportable key. KEK compromise is replaced by scenario 7 |
| 7 | **KMS authorization / workload-identity compromise** | The ability to call `Decrypt` as the verifier | **YES, while the authorization lasts** | Yes | All tenants | N/A today | N/A | Bounded: revoke the IAM binding or disable the key and decryption stops **immediately and globally**. Every call was logged. No offline capability, no retroactive capability after revocation |
| 8 | **Malicious or compromised operator** | Whatever their role grants; `payflow_migrator` can read every credential column including `provisioned_by` | **YES** if they also hold the key or KMS access | Yes | All tenants | Provisioning requires out-of-band operator action; `provisioned_by` CHECK limits workflows to two | **High and largely unaddressed.** A single operator with config access and DB access is sufficient | Reduced, not solved: separate IAM principals for DB admin vs KMS key admin, KMS key policy requiring a second principal for policy changes, and immutable KMS audit logs the operator cannot erase. Genuinely preventing a determined insider requires dual control, which is out of scope here |
| 9 | **Backup / DR compromise** | A database backup | **YES if a config backup is also obtained** — and backups of both are commonly stored together | N/A | All tenants, retroactively | None specific to backups | **High.** The backup is ciphertext, but the thing that unlocks it is a short string in a config store that is itself routinely backed up | **Strong.** The backup contains ciphertext and a KEK *reference*. Recovery requires live KMS authorization in the correct account, which a stolen backup does not carry. This is one of KMS's clearest wins |

### 2.3 Reading the table

Scenario 4 is the one that matters. It is also the most likely:
the merchant application is where the attack surface actually
lives — session handling, RBAC, order creation, email flows,
CSRF, every authenticated route. The webhook verifier's own
surface is one route whose input must already carry a valid HMAC.

Today those two surfaces are the same process. Scenarios 4 and 5
are therefore the same scenario, and it is unmitigated.

---

## 3. Architecture comparison

### A. Current application-configured AES-GCM keyring

Direct AES-256-GCM under a config-supplied key, inside the
merchant application process.

- **Security:** strong cryptography, correct AAD binding, correct
  fail-closed behaviour. Defeated entirely by scenario 4, 6 or 9.
- **Operational complexity:** lowest. No external dependency.
- **Cost:** zero.
- **Latency:** microseconds, in-process.
- **Availability:** no external dependency, so no new failure
  mode.
- **Rotation:** expensive. No envelope, so rotating the key means
  decrypting and re-encrypting every credential row (§1.6).
- **DR:** backup + config = full recovery, which is both the
  convenience and the vulnerability.
- **Effort:** already built.

### B. KMS-backed envelope encryption (same process)

Per-credential DEK; DEK wrapped by a KMS-held KEK; secret
encrypted under the DEK with the existing AAD.

- **Security:** removes scenarios 6 and 9 almost entirely. Makes
  5 and 7 observable and revocable. **Does not address 4.**
- **Operational complexity:** moderate. A new runtime dependency
  on the critical path, IAM to manage, outage behaviour to
  define, a cache to reason about.
- **Cost:** small (§5).
- **Latency:** one network call per unwrap, single-digit to low
  tens of milliseconds, on a path that currently has none.
  Mitigated by caching the unwrapped DEK in memory.
- **Availability:** introduces a hard dependency. KMS outage ⇒
  verification fails closed ⇒ providers retry. Acceptable, but
  must not be "fixed" by a static fallback key.
- **Rotation:** cheap and the main structural win. KEK rotation
  rewraps DEKs only; `Decrypt` resolves the key version from the
  blob, so **old wrapped DEKs keep opening without any
  re-encryption at all**. The secret ciphertext and its AAD never
  change.
- **DR:** backup is useless alone. Requires KMS key deletion
  protection, because losing the KEK destroys every credential.
- **Effort:** medium — schema change (§6.2), interface, migration.

### C. Dedicated webhook verification service (no KMS)

A separate process and workload identity owning verification.
Merchant app holds no verifier DB credential.

- **Security:** **eliminates scenario 4**, the critical one. The
  largest attack surface loses all access to ciphertext and to
  decryption. Scenario 5 becomes a much smaller target: one
  route, HMAC-gated input, no merchant DB credential, no payment
  write privilege. Does not address 6, 7 or 9 — the service still
  holds a static key.
- **Operational complexity:** moderate. A second deployable, an
  authenticated internal interface, its own config and rollout.
- **Cost:** compute only; one small container.
- **Latency:** one internal hop if the merchant app must call it.
  **For webhooks, zero**, because the provider can address the
  verifier service directly — the route is already a separate
  path with no shared session state.
- **Availability:** the webhook path becomes independently
  deployable, which *improves* availability isolation: a merchant
  app deploy cannot interrupt webhook ingestion.
- **Rotation:** unchanged from A, still expensive.
- **DR:** unchanged from A, still weak.
- **Effort:** medium — process split, deployment, internal auth.

### D. Isolated verifier service **and** KMS envelope encryption

- **Security:** addresses every scenario to the extent each can
  be addressed. 4 eliminated; 6 eliminated; 9 strongly mitigated;
  5 and 7 bounded, audited and revocable; 8 reduced by splitting
  DB-admin and key-admin principals.
- **Everything else:** the union of B and C.
- **Effort:** highest, but the two halves are independent and
  can ship in either order.

### Comparison summary

| | A (today) | B KMS only | C Service only | D Both |
|---|---|---|---|---|
| Scenario 4 — merchant RCE | ✗ total loss | ✗ total loss | ✓ eliminated | ✓ eliminated |
| Scenario 6 — key leak | ✗ total, silent, retroactive | ✓ no key to leak | ✗ total | ✓ |
| Scenario 9 — backup theft | ✗ with config | ✓ | ✗ with config | ✓ |
| Scenario 5 — verifier RCE | ✗ | ◐ observable, bounded | ◐ smaller target | ◐ smallest + bounded |
| Scenario 7 — IAM abuse | n/a | ◐ revocable | n/a | ◐ revocable |
| Cheap KEK rotation | ✗ | ✓ | ✗ | ✓ |
| Decrypt audit trail | ✗ | ✓ | ◐ app-level | ✓ |
| New hard dependency | — | KMS | — | KMS |
| Added latency | — | ~5–30 ms/unwrap | ~0 | ~5–30 ms/unwrap |
| Recurring cost | $0 | ~$1–2/mo | compute | ~$1–2/mo + compute |
| Effort | done | medium | medium | high |

**The ordering that falls out of this: C is the higher-value half
and the cheaper one.** B hardens exploitation of a surface that C
removes from the picture entirely.

---

## 4. Recommended target architecture

**D, sequenced C → B.** Isolated verifier service first, KMS
envelope encryption second.

```
   provider
      │  POST /api/v1/provider-webhooks/{token}
      ▼
┌──────────────────────────────────────────────┐
│ payflow-webhook-verifier    (own workload)   │
│  · one route, HMAC-gated input               │
│  · DB role: payflow_webhook_verifier         │
│      column SELECT on 2 tables, READ ONLY    │
│  · KMS: Decrypt on one KEK alias, nothing    │
│  · NO merchant DB credential                 │
│  · NO payment write privilege                │
└───────────┬──────────────────────────┬───────┘
            │ unwrap DEK               │ authenticated
            ▼                          ▼ internal call
      ┌───────────┐          ┌──────────────────────┐
      │    KMS    │          │ payflow-api          │
      │  KEK only │          │  (merchant surface)  │
      └───────────┘          │  DB: payflow_runtime │
                             │  NO verifier cred    │
                             │  NO KMS permission   │
                             └──────────────────────┘
```

The verifier returns **authenticated evidence**, never a secret,
and writes the inbox row through the runtime role exactly as
today — or, cleaner, hands the evidence to the API to record. The
boundary from Phase 7G.6A holds unchanged: evidence is not
authority, and `state_transition_authorized` stays pinned false.

### 4.1 Envelope structure

One DEK per credential **version**:

```
secret       = 32 random bytes
DEK          = 32 random bytes
ciphertext   = AES-256-GCM(DEK, nonce12, secret, AAD)   ← unchanged
wrapped_dek  = KMS.Encrypt(KEK, DEK, encryption_context=AAD)
stored       = key_id(KEK ref) | nonce | ciphertext
               | wrapped_dek | aad_sha256 | scheme
```

Why per-version rather than per-tenant or global:

- Revocation and rotation are already per-version, so the
  cache key, the lifecycle and the blast radius line up.
- A compromised DEK exposes exactly one credential version.
- `MAX_VERIFICATION_ATTEMPTS = 3` already bounds unwraps per
  request.

**The existing AAD is reused verbatim, in both layers.** It binds
tenant, provider account, endpoint, credential and version. It
contains no key material and no timestamp, so it is stable across
re-encryption — which is what makes migration non-destructive
(§6.3).

### 4.2 Requirements, each addressed

**Tenant isolation.** AAD includes `organization_id`. A
ciphertext or a wrapped DEK moved between tenants fails to open
at both layers. Already tested for the inner layer; the KMS
encryption context gives the same property for the outer one.

**Credential rotation and overlapping grace.** Unchanged.
`plan_verification_candidates()` already returns active plus
in-grace retired versions, newest first. Each version has its own
DEK, so an overlap means two unwraps at most, within the existing
cap of three.

**KEK rotation without losing access.** The structural win. KMS
versions keys and resolves the version from the blob on
`Decrypt`, so previously wrapped DEKs keep opening after
rotation with **no re-encryption and no AAD change**. Optional
background rewrap migrates old DEKs to the new KEK version at
leisure; it is housekeeping, not a correctness requirement.

**Credential revocation.** Policy gates first:
`plan_verification_candidates()` excludes `revoked` and `pending`
**before** any unwrap or cache lookup. A revoked credential is
never opened regardless of cache state. Revocation needs no key
operation and takes effect immediately.

**AAD integrity.** The AAD is rebuilt from the endpoint row on
every open, never read from `aad_sha256`. Both layers must bind
the *same* AAD, and a mismatch at either layer must be
indistinguishable from the other failures.

**Key compromise recovery.** With no exportable key, "key
compromise" becomes IAM compromise (scenario 7): revoke the
binding or disable the KEK and decryption stops globally and
immediately. If a *provider secret* leaks, the existing
revoke-and-rotate path already handles it, with no grace window
on revocation.

**KMS outage behaviour — explicitly fail closed.** On KMS
unavailability the verifier returns `503`, the provider retries,
and nothing is recorded. It must **never** fall back to a static
key, never accept an unverified delivery, and never record one as
authenticated. The only permitted mitigation is the bounded
in-memory DEK cache below, which shortens but does not remove
the outage. A cache that persists plaintext to disk to survive an
outage would recreate scenario 9 and is prohibited.

**Caching policy and invalidation.**
- Cache **unwrapped DEKs only**, never provider secrets.
- In memory only. Never written to disk, never to the database,
  never to a shared cache another workload could read.
- Keyed by `credential_id`; bounded entry count with
  least-recently-used eviction; TTL ≤ 300 s.
- Invalidated by: TTL expiry, process restart, and — critically —
  the policy gate, which runs first and refuses revoked or
  pending versions before the cache is consulted. So revocation
  does not need to reach into the cache to be effective.
- Expected hit rate is high, because a provider account's
  deliveries all use one active version. Steady-state KMS call
  volume is therefore roughly one unwrap per credential per TTL,
  not one per delivery — which is what makes §5's cost estimate
  small.

**Decryption audit without logging secrets.** Emit one structured
event per unwrap: timestamp, `credential_id`, `organization_id`,
`endpoint_id`, `key_id`, cache hit or miss, outcome, caller
identity. **Never** the plaintext, the DEK, the ciphertext, the
nonce, or the AAD bytes — `aad_sha256` is the safe reference.

These go to the verifier's structured log and to the KMS
provider's own audit trail (CloudTrail / Cloud Audit Logs), which
the application cannot alter. They deliberately do **not** go to
`audit_events`: the verifier holds no write privilege on any
table and must not gain one.

**Rate limits and abuse controls.** Keep the existing per-client
HTTP token bucket and `MAX_VERIFICATION_ATTEMPTS = 3`. Add a
per-process unwrap rate ceiling and a per-tenant unwrap ceiling,
both alerting rather than silently dropping, so a harvest attempt
inside the verifier is visibly anomalous rather than
indistinguishable from traffic. Set a KMS-side request alarm as
an independent tripwire.

**Backup and DR.** Backups contain ciphertext and a KEK
*reference*, so a stolen backup is inert. The corollary is a hard
operational requirement: **the KEK must outlive every backup.**
Enable key deletion protection and the longest available deletion
window, replicate the KEK per the provider's multi-region
mechanism, and record in the DR runbook that database restore and
KMS key availability are a *joint* recovery requirement. Losing
the KEK destroys every provider credential irrecoverably; that
risk is the price of removing scenario 9 and must be managed
explicitly rather than discovered.

**Local development without paid services.** The provider-neutral
interface (§6) keeps a `local` backend that is exactly today's
AES-GCM keyring. Developers need no cloud account, no container
and no network. For anyone who wants to exercise the KMS path
locally, OpenBao's Transit engine (MPL-2.0, self-hosted, free)
provides encrypt/decrypt-as-a-service in a container and is the
recommended dev/CI stand-in. Fail-closed behaviour is identical
in all backends.

**Separating development, staging and production keys.** One KEK
per environment, in separate accounts or projects, with IAM that
does not span environments. A production ciphertext is then
undecryptable in development as a matter of authorization, not
convention. The `key_id` records which KEK sealed each row, so a
cross-environment row is detectable as well as unopenable.

Note deliberately **not** doing: adding the environment name to
the AAD would be a stronger binding, but it would invalidate
every existing ciphertext for no gain over separate KEKs.

---

## 5. Cost and operational assessment

Workload assumption, stated so the arithmetic is checkable:
1,000 provider accounts, each with one active credential, 10
deliveries per second aggregate, DEK cache TTL 300 s. Cached
unwraps dominate, so KMS calls ≈ 1,000 credentials ÷ 300 s ≈
**3.3 unwraps/second ≈ 8.6 M/month** worst case with zero cache
locality, and far less in practice because delivery traffic is
concentrated in active accounts.

A deliberately conservative planning figure of **1 M KMS
requests/month** is used below.

| | AWS KMS | Google Cloud KMS | Azure Key Vault | OpenBao (self-hosted) |
|---|---|---|---|---|
| Pricing model | per key/month + per request | per active key version/month + per operation | per-operation; HSM adds per-key/month | none — software licence is MPL-2.0 |
| Key charge | **$1.00/key/month** (verified) | **~$0.06/key version/month** software; **$1.00–$2.50** HSM; **$3.00** EKM (verified) | Standard has no per-key charge; Premium HSM keys billed monthly per key, tiered by key count (**figures not verified**) | n/a |
| Request charge | **$0.03 / 10,000** symmetric (verified); asymmetric higher and excluded from free tier | **$0.03 / 10,000** crypto operations (verified); admin ops incl. rotation free | flat per 10,000 operations (**figure not verified**) | your compute |
| Free tier | **20,000 requests/month** (verified) | 100 key versions + 10,000 crypto ops/month **only via Autokey**, not manually created keys (verified) | not established | n/a |
| Est. monthly at 1 M requests | $1 key + $3 requests ≈ **$4** | $0.06 key + $3 requests ≈ **$3** | ≈ $3 requests + unverified key fee | $0 licence + ~$15–40 compute for a small HA pair (estimate) |
| Rotation cost | first and second rotations add $1/month each; sources disagree on the cap (**check before budgeting**) | admin operations including rotation are **free** (verified) | not established | free |
| AAD support | `EncryptionContext`: key/value pairs, **max 10 items**, max 8192 bytes total, symmetric keys only (verified) | `additionalAuthenticatedData`: **raw bytes, ≤ 64 KiB** software / 8 KiB combined for HSM (verified) | supported | supported |
| Ciphertext/plaintext limits | `Encrypt` plaintext **≤ 4096 B**; `Decrypt` blob **≤ 6144 B** (verified) | plaintext ≤ 64 KiB software (verified) | n/a | n/a |
| Regional availability | broad, incl. India regions | broad, incl. India regions | broad | wherever you run it |
| Vendor lock-in | moderate — blob format is proprietary | moderate — same | moderate | **none** |
| Migration implication | rewrap DEKs to move provider | same | same | same |
| Operational overhead | IAM, key policy, alarms, deletion protection | IAM, key ring, alarms | IAM, vault policy | **you run, patch, seal/unseal, back up and HA it** |

**Cost is not the deciding factor.** At PayFlow's plausible launch
volume the KMS line item is a few dollars a month in every hosted
option — less than the compute for the verifier service itself.
Choose on operational fit and lock-in, not price.

### 5.1 Important pricing caveats

- AWS and Google figures above come from their official pricing
  pages and are marked **verified**. I found no evidence of a 2026
  change, but neither page was confirmed as re-dated for 2026, so
  re-check before committing a budget.
- **Azure Key Vault figures could not be verified.** Every price
  on the retrieved pricing pages rendered as a placeholder. The
  *structure* is described above; the numbers are not, and I will
  not estimate them as if they were.
- Google's free tier applies only to keys created through
  Autokey, not to manually created keys — easy to over-count.
- AWS's free tier excludes asymmetric operations. Our use is
  symmetric, so it applies, but a later signing feature would not
  be covered.
- HashiCorp Vault itself is now under the Business Source Licence
  and the commercial product is IBM Vault Enterprise. **OpenBao**
  is the MPL-2.0 community fork (forked at Vault 1.14) and is the
  appropriate self-hosted choice; do not plan around Vault's
  Transit engine being freely usable.

### 5.2 Ongoing operational burden

- **Hosted KMS:** low. One key per environment, an IAM binding
  per workload, a request-rate alarm, deletion protection, and an
  annual review of key policy. No patching, no availability work.
- **Self-hosted OpenBao:** materially higher. You own
  availability, upgrades, seal/unseal and key backup — and an
  unsealed-Vault compromise is equivalent to key compromise. Good
  for development and CI; a real commitment in production.
- **Either way, new standing work:** DEK cache behaviour becomes
  a thing to reason about during incidents, and KMS availability
  joins the list of dependencies that can fail the webhook path
  closed.

---

## 6. Implementation readiness

### 6.1 Proposed provider-neutral interface

**Not implemented.** Presented for approval per §6 of the
authorization.

The type system is doing the safety work here. The requirement is
that four confusions be *unrepresentable*, not merely discouraged:

```python
# --- distinct types, so the compiler/reader cannot confuse them

class Plaintext(bytes):   """Secret material. Never logged, never stored."""
class Ciphertext(bytes):  """Sealed bytes. Safe at rest."""

@dataclass(frozen=True, slots=True)
class KeyRef:
    """An IDENTIFIER, never material. Safe to log and store."""
    provider: str          # "local" | "aws-kms" | "gcp-kms" | "openbao"
    key_id: str            # opaque to us; provider resolves it
    def __repr__(self): ...  # identifier only; there is no material

@dataclass(frozen=True, slots=True)
class Aad:
    """Rebuilt from trusted rows. Never read back from storage."""
    value: bytes

@dataclass(frozen=True, slots=True)
class SealedSecretV2:
    scheme: str            # "aesgcm-direct-v1" | "kms-envelope-v1"
    key_ref: KeyRef
    nonce: bytes
    ciphertext: Ciphertext
    wrapped_dek: bytes | None   # None for aesgcm-direct-v1
    aad_sha256: str             # diagnostic only, never authorization

# --- two interfaces, not one, so the trust domains cannot merge

class SecretSealer(Protocol):
    """Provisioning only. Operator-side."""
    def seal(self, *, plaintext: Plaintext, aad: Aad) -> SealedSecretV2: ...

class SecretOpener(Protocol):
    """Verification only. Cannot seal, cannot provision."""
    def open(self, sealed: SealedSecretV2, *, aad: Aad) -> Plaintext: ...
```

How each required confusion is made impossible:

| Confusion | Why it cannot happen |
|---|---|
| Encryption vs decryption | Two separate protocols. The verifier is handed a `SecretOpener` and has no `seal` method to call. |
| Key identifier vs key material | `KeyRef` holds only an identifier and there is no material anywhere in the type. In the KMS backends material never enters the process at all. |
| Ciphertext vs plaintext | Distinct `bytes` subclasses. `open` returns `Plaintext`, `seal` consumes it; a swap is a type error and is caught by a test that asserts the annotations. |
| Provisioning vs verification | Already structural today — the provisioning service takes no actor and the verifier has no write privilege — and `SecretSealer` is simply not constructed in the verifier process. |

`Aad` is a named type for a reason: it must always be *rebuilt*
from the endpoint row, never read back from `aad_sha256`. Taking
`Aad` rather than `bytes` makes "where did this come from?" a
reviewable question at every call site.

Backends: `LocalKeyringOpener` (today's AES-GCM, dev and CI),
`AwsKmsOpener`, `GcpKmsOpener`, `OpenBaoOpener`. All four fail
closed identically and raise one indistinguishable error.

### 6.2 Compatibility with existing sealed credentials

**Three database constraints block any KMS scheme.** This is the
concrete blocker list:

| # | Constraint | Problem | Required change |
|---|---|---|---|
| 1 | `key_id ~ '^[a-z0-9][a-z0-9_-]{2,63}$'` and `VARCHAR(64)` | An AWS key ARN (`arn:aws:kms:…:key/…`, ~75 chars, contains `:` and `/`) and a GCP resource name (`projects/…/cryptoKeyVersions/1`, ~120 chars, contains `/`) violate **both** the pattern and the length | Widen to `VARCHAR(256)`; relax the pattern to permit `:`, `/` and `.`; keep it anchored and non-empty |
| 2 | `octet_length(nonce) = 12` | Survives **envelope** encryption, because we keep our own 12-byte nonce for the inner AES-GCM layer. Breaks only if we call KMS `Encrypt` on the secret directly, since the returned blob has no separable nonce | None — provided we choose envelope over direct KMS encryption. A reason to prefer envelope beyond latency |
| 3 | `octet_length(ciphertext) <= 528` | Inner ciphertext stays 48 bytes, so this is fine. But there is **no column for the wrapped DEK**, which is a few hundred bytes | Add `wrapped_dek BYTEA NULL`, with a length CHECK; add `scheme VARCHAR(32) NOT NULL DEFAULT 'aesgcm-direct-v1'` |

Plus one logical requirement: a `scheme` discriminator, so a row
records how to open itself and the two schemes can coexist.

The AAD requires **no** change. It contains no key material and
no timestamp, so it is identical before and after re-sealing, and
`aad_sha256` stays valid. That is what makes the migration
non-destructive.

Mapping the AAD to each provider: GCP takes our ~300-byte AAD as
raw bytes directly. AWS `EncryptionContext` is key/value pairs
(max 10, max 8192 bytes), so the six fields map to six pairs
under a documented canonical ordering — the inner AES-GCM layer
keeps using the existing byte string either way, so the two
layers bind the same facts in two encodings.

### 6.3 Migration plan — no downtime, no loss

Five stages, each independently revertible, none requiring a
write from the runtime or verifier role.

**Stage 0 — interface, no behaviour change.** Introduce the §6.1
types with only the `local` backend, which is today's keyring.
Every existing row keeps opening. Pure refactor, provable by the
existing lab and offline suites.

**Stage 1 — schema, additive only.** Migration adds
`wrapped_dek BYTEA NULL` and `scheme VARCHAR(32) NOT NULL DEFAULT
'aesgcm-direct-v1'`, widens `key_id`, relaxes the `key_id`
pattern. Existing rows are valid and unchanged. The verifier's
column grants must be extended to the two new columns — a
reviewed privilege change, in the same style as `f1a9d4e82c73`.

**Stage 2 — dual-read.** The opener dispatches on `scheme`.
`aesgcm-direct-v1` uses the local keyring; `kms-envelope-v1` uses
the KMS backend. Nothing is re-sealed yet. Verification is
unaffected, and this stage is where the KMS path earns
confidence in the lab.

**Stage 3 — re-seal, lazily or in batch.** An **operator** job
under the migration role reads a row, opens it with the local
keyring, generates a DEK, re-seals, and writes
`scheme='kms-envelope-v1'` with the new `wrapped_dek`. One row
per transaction.

Properties that make this safe:
- The AAD is unchanged, so the binding is preserved exactly.
- A failed row stays on the old scheme and keeps working.
- No provider is contacted and **no provider secret changes**, so
  no provider needs to rotate anything. The plaintext secret is
  byte-identical before and after; only its wrapping changes.
- Verification continues throughout, because stage 2 reads both.
- Zero downtime, and reversion is simply re-sealing back.

**Stage 4 — tighten.** Once no `aesgcm-direct-v1` row remains:
make `wrapped_dek` `NOT NULL` for the KMS scheme via a CHECK,
remove the local keyring from production configuration, and
delete the old key material from the config store. **Only after**
confirming the row count for the old scheme is zero. Keep the
local backend in the code for development.

Rollback at any stage: stages 0–2 are no-ops to revert; stage 3
is reversible per row while the old key still exists, which is
precisely why stage 4 is separate and gated on a count.

---

## 7. Roadmap and decision points

| Stage | Work | Needs approval? |
|---|---|---|
| 0 | Provider-neutral interface, `local` backend only | **Yes** — API shape (§6.1) |
| 1 | Additive schema migration + verifier grant extension | **Yes** — privilege change |
| C | Split the verifier into its own process and workload identity | **Yes** — deployment topology |
| 2 | Dual-read opener; KMS backend behind a flag, lab only | **Yes** — provider choice |
| — | KMS provider selection and a *free-tier-only* lab key | **Yes** — creates a cloud resource |
| 3 | Operator re-seal job, lab only | Yes |
| 4 | Tighten and retire the old key, lab only | Yes |
| — | Anything in production | **NO-GO** |

**Recommended first increment: stage 0 plus C.** Stage 0 is a
pure refactor with no new dependency, and C is the control that
closes the critical scenario, costs nothing but compute, and
needs no cloud account. Neither requires choosing a KMS vendor,
so both can proceed while that decision stays open.

---

## 8. What this phase did not change

No code was modified. No migration was added. No grant was
changed. `payflow_runtime` still holds zero privileges on
`provider_webhook_credentials`; the verifier's privileges are
exactly those verified in Phase 7G.6B; no `SECURITY DEFINER`
object exists; webhook ingestion is still not connected to
payment transitions; no worker is enabled; reference assignment
is still closed; no external provider was contacted; no cloud
resource was created and no charge incurred.

---

## Sources

Pricing and API limits were taken from the providers' own
documentation on 2026-11-23. Figures marked *verified* above come
from these pages; Azure's rendered as placeholders and are
reported as unverified.

- [AWS Key Management Service pricing](https://aws.amazon.com/kms/pricing/)
- [AWS KMS concepts — keys](https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html)
- [AWS KMS `Decrypt` API reference](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html)
- [AWS KMS — encrypting and decrypting data keys](https://docs.aws.amazon.com/kms/latest/developerguide/programming-encryption.html)
- [AWS KMS or AWS CloudHSM: choosing a key management solution](https://aws.amazon.com/blogs/security/aws-kms-or-aws-cloudhsm-choose-the-right-key-management-solution/)
- [Cloud Key Management Service pricing](https://cloud.google.com/kms/pricing)
- [Cloud KMS — additional authenticated data](https://docs.cloud.google.com/kms/docs/additional-authenticated-data)
- [Cloud KMS — `cryptoKeys.encrypt`](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys/encrypt)
- [Cloud Key Management Service overview](https://docs.cloud.google.com/kms/docs/key-management-service)
- [Azure Key Vault pricing](https://azure.microsoft.com/en-us/pricing/details/key-vault/) — prices not rendered
- [OpenBao Transit secrets engine](https://openbao.org/docs/secrets/transit/)
- [HashiCorp Vault Transit secrets engine](https://developer.hashicorp.com/vault/docs/secrets/transit)
