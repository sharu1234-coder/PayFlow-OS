# Phase 7G.14 — Provider credential envelope encryption

**Status: PARTIAL.**

The engineering asked for is built, applied and measured. What
remains is not engineering: the KMS vendor, the custody model and
the recovery procedure are human decisions, and until they are
taken the key that wraps every data key still lives in process
configuration. Gap G5 is therefore **narrowed, not closed**, and
this report says so in the same words in every section rather
than once in a footnote.

Two things were deliberately **not** implemented, each because
implementing it would trade away something the phase was meant
to buy: a data key cache (§12.3) and a database-backed decrypt
audit trail (§12.5). Both are stated as trades with the reasoning
rather than left as gaps someone has to notice.

- Repository: `C:\Users\deepi\source\PayFlow`
- Branch: `feature/payment-reference-ownership-design`
- `HEAD`: `5238479` — **nothing committed, nothing pushed**
- Migration: `a4e7c92f1b58`, single head
- Lab: `127.0.0.1:55434/payflow_lab_20261123`, PostgreSQL 18.4
- Port 5432 was never addressed by any process in this phase

---

## 1. What was actually wrong

`app/core/key_management.py` was documented as envelope
encryption and was not. The configured key encrypted each
provider signing secret **directly**. Two consequences, both
verified rather than assumed:

1. **A database dump plus a configuration snapshot recovered
   every tenant's signing secret, offline and permanently.** The
   two artifacts are routinely stored in the same place by the
   same backup process. That is gap G5.
2. **Key rotation required rewriting every credential row,** so
   it was the kind of task that gets postponed indefinitely and
   the key's effective lifetime became unbounded.

The documentation defect was found in Phase 7G.6C and recorded in
`docs/security/PROVIDER_SECRET_KEY_MANAGEMENT.md` §1.6. Nothing
was changed then to make the code match the documentation, which
was the right call: the remedy needed a schema migration and a
vendor decision.

ADR 0002 asked for that decision and listed what implementation
would require. This phase implemented it against an interface
that names no vendor, so the decision can still be taken later
without reopening the design.

---

## 2. The scheme that now exists

    signing secret  --AES-256-GCM-->  ciphertext      (inner)
                    under a data key used for this one
                    secret and never stored in the clear

    data key        --AES-256-GCM-->  wrapped_dek     (outer)
                    under a key-encryption key that, in a
                    hosted deployment, never enters the
                    process at all

One data key per credential version. The inner layer is
**byte-for-byte the format the previous scheme produced** —
AES-256-GCM, a fresh random 12-byte nonce, a 16-byte tag, and the
same additional authenticated data — which is why no stored
credential had to be rewritten for this module to exist and why
the checked-in compatibility vector still decrypts.

### 2.1 Both layers bind the same metadata

The six bound values are unchanged from the previous scheme: the
tenant, provider code, provider account, endpoint, credential and
version. The data key is wrapped under the *same* context, so a
row copied into another tenant fails at the **outer** layer,
before the inner ciphertext is attempted.

That matters for a specific threat. An attacker with database
write access cannot copy a known-good credential into a tenant
they control and have events they sign accepted for it. Measured
against real rows in
`test_a_wrapped_key_moved_to_another_tenant_is_inert`: the copy
is refused and the original still opens.

### 2.2 The equality the whole migration rests on

`WrapContext.canonical_bytes()` is byte-identical to what
`provider_credential_aad` has always produced. If it differed by
one byte, a re-sealed credential would be bound to something else
and the provider holding that secret would start failing
authentication — months later, for no visible reason.

So it is asserted rather than trusted, over several value shapes,
and `provider_credential_wrap_context` additionally compares the
two renderings **at runtime** and raises if they ever diverge.
Discovering that divergence from a failed webhook is the worst
available way to find out.

### 2.3 Data keys are not erased, and the code says so

CPython cannot overwrite an immutable `bytes`, and `AESGCM`
copies the key into its backend regardless. The mitigation is
lifetime, not erasure: a data key is unwrapped, used for one AEAD
operation, and dropped, with no cache, no logging and no return
path to a caller. The module docstring states this and a test
keeps it stating it, because a comment claiming zeroization would
stop someone asking the real question.

---

## 3. The interface names no vendor, for one concrete reason

`app/core/kms_ports.py` takes authenticated metadata as a
**structured context**, not as raw bytes. This is the one design
choice shaped entirely by what real providers accept.

| Provider | What it accepts |
| --- | --- |
| AWS KMS | `EncryptionContext`, a map of at most 10 string pairs — **it cannot take opaque bytes** |
| GCP KMS | `additionalAuthenticatedData`, raw bytes up to 64 KiB |
| OpenBao | transit context, raw bytes |
| local | AES-256-GCM `aad`, raw bytes |

A port taking `bytes` would be unimplementable on AWS without the
backend inventing an encoding, and two backends inventing
different encodings is a ciphertext that opens under one
deployment and not another. `WrapContext` carries ordered ASCII
pairs and renders both forms from one definition:
`as_mapping()` for AWS, `canonical_bytes()` for the rest.

Six entries are bound, under AWS's limit of ten, and a test
asserts the count — a seventh bound value would silently make the
context inexpressible on a provider ADR 0002 recommends, and that
would be discovered during a vendor migration rather than now.

The names appear **only** in the mapping form. Adding them to the
byte rendering is the natural thing to do and would invalidate
every existing ciphertext, so a test asserts they are absent from
the bytes.

### 3.1 What a hosted backend costs to add

A new adapter beside `app/core/local_kms_backend.py`. No schema
change, no re-wrapping, no application change, no migration. The
`kek_provider` and `dek_wrap_algorithm` columns already admit
`aws-kms`, `gcp-kms` and `openbao`, and `kek_key_id` is 512
characters — a real AWS key ARN is stored and read back in
`test_a_hosted_key_reference_fits_the_column`, against live
PostgreSQL, before any hosted deployment exists.

---

## 4. The capability split, one layer up

ADR 0001's `SecretSealer` / `SecretOpener` split is mirrored at
the key-encrypting layer:

| Capability | Can | Cannot |
| --- | --- | --- |
| `DataKeySource` | mint a data key and return it wrapped | unwrap |
| `DataKeyOpener` | unwrap a stored data key | mint |

Neither inherits from the other and neither defines the other's
method, so `hasattr` is a true answer rather than a convention.
`seal_envelope` and `open_envelope` **refuse an object that
offers both halves**, so the split cannot be relaxed by handing
in a convenient adapter.

The verifier process is handed an opener and could not construct
a source: the configuration a source needs is declared on
`VerifierSettings`, read only by `operator_key_capabilities`, and
no request path calls it.

### 4.1 Generation happens in the KMS, not in application code

`generate_data_key(context)` returns the plaintext key and its
wrapped copy together, because that is what AWS `GenerateDataKey`
and GCP's generate-then-encrypt both do. An interface that
wrapped a caller-supplied data key would be one a hosted backend
had to work around, and it would put key generation in
application code, where the quality of the randomness becomes
this repository's problem.

---

## 5. Schema: additive, and survival is measured

Migration `a4e7c92f1b58`. It creates no table, drops no column,
rewrites no row and changes no existing value.

    envelope_version   SMALLINT NOT NULL DEFAULT 1
    kek_provider       VARCHAR(16)   NULL
    kek_key_id         VARCHAR(512)  NULL
    kek_key_version    VARCHAR(64)   NULL
    dek_wrap_algorithm VARCHAR(32)   NULL
    wrapped_dek        BYTEA         NULL

`key_id` becomes nullable — a widening, so no existing row is
affected — and a cross-column CHECK makes it NOT NULL again for
every legacy row.

### 5.1 One row, both schemes

| | `envelope_version = 1` | `envelope_version = 2` |
| --- | --- | --- |
| `key_id` | set | NULL |
| `kek_provider` | NULL | set |
| `kek_key_id` | NULL | set |
| `kek_key_version` | NULL | set |
| `dek_wrap_algorithm` | NULL | set |
| `wrapped_dek` | NULL | set |
| `nonce` | 12 bytes | 12 bytes |
| `ciphertext` | secret under the configured key | secret under its data key |
| `aad_sha256` | unchanged | unchanged |

`aad_sha256` is identical in both columns, and that is the point:
a re-seal changes how a secret's key is managed and does not
change what the ciphertext is bound to.

`octet_length(nonce) = 12` survives untouched, because envelope
encryption keeps the inner nonce. That is one of the three
reasons ADR 0001 chose envelope encryption over encrypting the
secret with the KMS directly.

### 5.2 A half-migrated row is unstorable

`ck_provider_webhook_credentials_envelope_shape_complete`
requires either a complete legacy row or a complete envelope row.
Without it, a row could carry a wrapped data key while still
marked legacy, or the reverse, and whichever reader looked first
would decide what the row meant.

Five deliberately malformed rows, refused against live
PostgreSQL. Four are shape violations and the fifth is an
unknown wrapping provider, which is the same class of error one
layer out — a row naming a backend this build cannot interpret:

| Row | Result |
| --- | --- |
| marked envelope, no wrapped data key | refused, 23514 |
| marked envelope, still naming a configured key | refused, 23514 |
| marked legacy, carrying a wrapped data key | refused, 23514 |
| an unknown scheme number | refused, 23514 |
| an unknown wrapping provider | refused, 23514 |

### 5.3 Preconditions

Six, each refusing a state in which the migration would produce
a database that looks migrated and is not:

1. the table exists and none of the six columns already does
2. every existing row is a complete legacy row — checked before
   the constraint is added, so the refusal names the cause
   instead of surfacing as an opaque constraint violation
3. the table owner is `payflow_migrator`
4. `payflow_webhook_verifier` holds **exactly** the fourteen
   columns from `f1a9d4e82c73` — wider means something granted
   outside the reviewed model and this migration must not add to
   it; narrower means the application's SELECT is already broken
   and adding columns would hide that
5. `payflow_runtime` and `payflow_webhook_ingestor` hold nothing
   at all
6. no application role holds `BYPASSRLS`

### 5.4 Survival, measured the only way it can be

The lab held **zero** credential rows. Running the migration
against it as found would have proved the DDL applies and nothing
about whether an existing credential survives.

So a credential was seeded **before** the migration — a real
sealed secret, an active lifecycle, a recorded copy of every
stored byte — and re-read afterwards:

| Property | Result |
| --- | --- |
| `nonce` | unchanged |
| `ciphertext` (48 bytes) | unchanged |
| `aad_sha256` | unchanged |
| `key_id` | unchanged |
| `status`, `activated_at` | unchanged |
| `envelope_version` | `1`, by the column default |
| the five envelope columns | all NULL |
| **opens under the configured key** | **yes** |

---

## 6. Dual-read and the staged re-seal

### 6.1 Dual-read

The row says how it was sealed; the caller does not guess.
`open_signing_secret` dispatches on `envelope_version` and
consumes only the capability that row needs. A deployment in the
migration window passes all three and each row takes what it
requires. Measured with one endpoint holding an active legacy
version and a pending envelope version, resolved in one
statement, each opened correctly.

Past the window, a deployment passes only the data key opener and
a legacy row raises `KeyManagementUnavailable` — correctly,
because that credential genuinely cannot be opened any more and
must be rotated rather than guessed at.

### 6.2 Re-seal

`reseal_credential_version` is an operator function run as the
migration role. `payflow_runtime` holds nothing on this table and
the verifier holds `SELECT` only, so neither can perform a
re-seal even by calling the function.

Three properties, each enforced rather than asserted in a
comment:

**The signing secret does not change.** Exactly nine columns
move. Identity, version, status and lifecycle timestamps are
untouched, so the provider holding the secret keeps verifying
with it. The nine columns are declared and the statement is
checked against the declaration.

**The binding does not change.** `aad_sha256` must be identical,
and that is compared, not assumed. A changed digest would mean
the re-sealed row is bound to something else — a different
credential wearing the same row.

**The new form is proven to open before anything commits.** After
the update the row is **re-read from the database** and opened,
and the recovered bytes are compared with the original. Re-read
rather than taken from the object just built, because what must
be verified is what was actually stored: a CHECK, a type coercion
or a truncated column would otherwise be discovered by a provider
months later as an authentication failure.

A mismatch raises, the caller rolls back, and the legacy
ciphertext is still there. The old bytes are overwritten only
inside a transaction that has already demonstrated the new bytes
recover the same secret. That is what makes an in-place re-seal
safe against live credentials, and it is tested by injecting a
backend whose unwrap returns the wrong key.

It is idempotent: a row already envelope-sealed returns `False`
untouched, so the whole set can be swept repeatedly without
tracking progress.

A legacy row the keyring cannot open is **refused**, not
re-sealed. Re-sealing it would replace an unopenable credential
with an unopenable credential and no history of what it was.

---

## 7. Outage behaviour, and the absence of a fallback

### 7.1 An outage is not an authentication failure

This distinction is load-bearing and was easy to get wrong.

| Condition | Exception | Route | What the provider is told |
| --- | --- | --- | --- |
| the KMS could not answer | `KmsUnavailable` | **503** | retry on your own schedule |
| the bytes do not verify | `SecretDecryptionError` | 401 | this signature is wrong |
| no capability for that row's scheme | `KeyManagementUnavailable` | 401 | this signature is wrong |

The verifier's candidate loop catches the second and third and
tries the next version. It deliberately does **not** catch
`KmsUnavailable`: under an outage no version opens, so walking
the candidate list would convert an outage into "no credential
verified" — a 401, which tells the provider to stop retrying a
delivery that was never authenticated, and gives an operator a
silent authentication failure to misread.

Nothing is recorded, because nothing was authenticated.

### 7.2 Presence is not usability: refuse at startup

`validate_verifier_configuration` checked that the key settings
were **set**. It did not check that they were **usable**, so a
verifier with a mistyped key started successfully and then
answered every delivery with 503 — which is precisely the
failure mode that file's own docstring says it exists to
prevent:

> a verifier that cannot resolve a credential, cannot record a
> delivery, or cannot decrypt is not a verifier, and starting it
> would mean answering providers with errors that look like
> transport faults

That was already true of the legacy keys before this phase. It
matters more now, because the key-wrapping configuration is
mandatory and a typo in it makes every current credential
unopenable.

`create_verifier_app` now **builds the capabilities and discards
them**, so four conditions are refused before the process serves
anything:

| Configuration | Result |
| --- | --- |
| a key that is not valid base64url | refused at startup |
| an active identifier that is not loaded | refused at startup |
| a backend this build does not implement | refused at startup |
| a wrapping key that is also a legacy data key | refused at startup |

The check lives in `verifier_main`, not in `verifier_config`, so
the configuration module stays free of the cryptographic layer:
it decides what the process may know, not how keys work.

Nothing is cached by it. The route still constructs its
capabilities per request, so a configuration that stops being
valid stops serving rather than being held alive by an object
captured at import time. A test asserts the refusal message
quotes no part of any key.

This change made two test fixtures honest as a side effect: both
had been carrying placeholder strings that the weaker check
accepted, and one passed plain strings where the real settings
class declares `SecretStr` — so that suite could have passed
against a configuration production refuses.

### 7.3 There is no static fallback key

ADR 0002 required this to be *testable*, not merely stated. It is
tested three ways across all six key modules:

1. **No embedded key material.** Every `bytes` literal of 16 or
   more bytes must start `payflow.` (the AAD domain and
   separator); every string literal of 40 or more characters must
   not look like a base64url 32-byte key.
2. **No defaulted key.** A fallback in real code looks like
   `key = configured or SOMETHING`, or a parameter default. An
   `or` whose right operand is a literal is refused unless that
   literal is `None`/`""`/`0`/a boolean, and no function may
   default a `bytes` parameter.
3. **No defaulted setting.** Every key setting on
   `VerifierSettings` must default to `None`.

And at the composition root, a backend name the build does not
implement is **refused rather than defaulted**. A default there
would be the single worst fallback this system could have: a
deployment that mis-spelled its intended backend would silently
fall back to keys in its own configuration file while believing
it had a key-management service.

### 7.4 A key-encryption key may not also be a data key

If the same bytes served as both, every wrapped data key would
open with a value the old `PROVIDER_CREDENTIAL_ENCRYPTION_KEYS`
already exposes, and the envelope layer would buy nothing while
appearing to. Startup refuses it.

Compared by **material, not identifier**, because the mistake
this guards against is a copy-paste into the new variable under a
new name, which keeps neither identifier and every byte. The
comparison is done by behaviour — sealing a fixed probe under
each legacy key and attempting to open it with each
key-encryption key — so that neither object has to grow an
accessor returning key material. Adding one for a safety check
would be a worse outcome than the check.

---

## 8. Privileges

### 8.1 The boundary, before and after

| Role | Before | After |
| --- | --- | --- |
| `payflow_migrator` | owner | owner (unchanged) |
| `payflow_runtime` | **NOTHING** | **NOTHING** (unchanged) |
| `payflow_webhook_ingestor` | **NOTHING** | **NOTHING** (unchanged) |
| `PUBLIC` | **NOTHING** | **NOTHING** (unchanged) |
| `payflow_webhook_verifier` | 14 column `SELECT` | **20 column `SELECT`** |

The verifier gains `SELECT` on exactly the six new columns, which
is exactly what `_resolve_versions` names. It holds no `INSERT`,
no `UPDATE`, no `DELETE`, no `REFERENCES` and no table-level
privilege — a verifier that could write a credential could mint
one.

`provisioned_by` remains withheld. A verifier has no reason to
know which operational workflow minted a credential.

Two further layers already stood behind that grant and are
unchanged by this phase, both re-measured by the pipeline: the
role carries `default_transaction_read_only=on`, so a write is
refused by the session before privileges are even consulted, and
`statement_timeout=5s` with
`idle_in_transaction_session_timeout=15s` bound what a
compromised verifier could hold open.

### 8.2 Measured, not inferred

Against the live catalog: 20 columns granted, exactly the
expected set, nothing extra and nothing absent; zero non-SELECT
privileges; zero column-level and zero table-level privileges for
`payflow_runtime`, `payflow_webhook_ingestor` and `PUBLIC`.

And measured against the server rather than the catalog: the
merchant identity attempting `SELECT wrapped_dek` is refused
with SQLSTATE **42501**, read from the driver error rather than
matched in the message text — a substring check would have passed
for any `ProgrammingError` at all.

### 8.3 Four negative controls

A green privilege gate proves the gate does not fire on correct
input. It says nothing about whether it fires on the grants this
phase forbids — and this phase added columns to the one table
whose entire purpose is that the merchant identity cannot read
it. The next edit is the risk: a reviewer who sees the verifier
holding `SELECT` on twenty columns is likelier to extend that
than to question it.

Each control applies the grant a plausible future change would
actually reach for, and the gate must refuse it:

| Control | The grant | Why someone would add it |
| --- | --- | --- |
| 8a | `SELECT (wrapped_dek)` to `payflow_runtime` | "show key status in the dashboard" — the most damaging grant available in this schema |
| 8b | `SELECT (ciphertext)` to `payflow_runtime` | the same boundary from the other side, and the one a reader may think is harmless because a ciphertext "is not a secret" |
| 8c | `UPDATE (wrapped_dek)` to the verifier | "let the verifier re-seal lazily on read" |
| 8d | `SELECT (provisioned_by)` to the verifier | the easiest column to add by accident when extending a grant that now names twenty |

Each grant is applied, the gate is required to refuse, the grant
is revoked, and the matrix is re-measured and compared with the
original to prove the revoke restored it.

---

## 9. The restore property, measured both ways

This is what gap G5 was written about, so it is a test and not a
sentence. Every stored byte of a credential row is carried across
— which is exactly what a dump contains — and nothing else.

| What is restored | Result |
| --- | --- |
| an envelope row, plus the wrapping key | the secret is recovered |
| an envelope row, without the wrapping key | **inert** |
| an envelope row, plus the old configured key | **inert** |
| a **legacy** row, plus the configured key | the secret is recovered |

The last line is a passing test on purpose
(`test_a_restored_legacy_row_is_recoverable_from_config`). It is
gap G5 reproduced. Legacy rows remain recoverable from a backup
plus a configuration snapshot until they are re-sealed, and
recording that as a measurement is how the remaining exposure
stays impossible to overstate or forget.

The mirror image is the risk, and it is the same sentence: **a
restore without the wrapping key is unrecoverable, not merely
degraded.** There is no key escrow, by design, so the deletion
window and key replication are the entire recovery story. That is
ADR 0002 D3, still an open decision, and it is now demonstrably
load-bearing rather than theoretical.

---

## 10. Defects found, and what found them

Recorded because each one changed the code, and because two of
them were found by *running* things rather than by review.

### 10.1 A CHECK constraint PostgreSQL accepted and could never satisfy

`kek_key_id_format` was written with `{2,511}` to admit a
512-character hosted key name. **PostgreSQL refuses a regex
repetition count above 255** — measured directly: 255 is
accepted, 256 and 511 are not.

The constraint was created successfully anyway, because every
existing row had `kek_key_id IS NULL` and the `IS NULL OR`
short-circuited before the pattern was ever compiled. It would
have failed on the first row that actually named a hosted key —
in production, on the day the deployment switched to a KMS, with
an error naming a regular expression rather than a key.

A constraint that cannot fail on today's data and is wrong for
tomorrow's is exactly what a review misses. Found by seeding a
row and running the re-seal.

The rule is now a character-set pattern plus an explicit length
bound. Two offline tests guard the class rather than the
instance: one checks **every** repetition count in **every**
CHECK the migration writes, and one evaluates the extracted
pattern against a real AWS ARN and a real GCP resource path.

### 10.2 The capability split caught my own first implementation

`_verify_reseal` must unwrap, and a `DataKeySource` cannot —
that absence *is* the split. My first version worked around it
with an `_UnwrapOnly` adapter over a backend that happened to
offer both halves, and `open_envelope` refused it.

The enforcement was right and the code was wrong. The adapter
only worked because the local backend's two classes share a key
ring; against a hosted KMS, a mint-only identity genuinely cannot
decrypt, so it would have failed at the worst possible moment.

The adapter is deleted. The two capabilities are now two explicit
parameters, which makes a custody requirement visible instead of
hidden: **a re-seal needs `GenerateDataKey` and `Decrypt` on the
same key**, where ADR 0002 D2 gives the verifier `Decrypt` only
and the provisioning identity `Encrypt` only. That is a decision,
in §12.

### 10.3 Three defects in my own tests

None was a defect in the code under test, and two were the
application refusing exactly as designed while the test was wrong
about how to observe it.

- `test_the_merchant_identity_is_refused_by_the_server` asserted
  `"42501" in str(exception)`. SQLAlchemy does not put the
  SQLSTATE in the message, so the check would have passed for any
  `ProgrammingError` — a test that could not tell "permission
  denied" from "syntax error". Now reads
  `exception.orig.sqlstate`.
- `test_both_schemes_resolve_from_one_endpoint` seeded two
  **pending** versions on one endpoint, which a partial unique
  index correctly forbids: two unconfirmed secrets at once would
  make it ambiguous which one the provider holds. The legacy half
  is now an *active* version, which is also the realistic shape
  of a dual-read window.
- `WrongKeyBackend` defined both `generate_data_key` and
  `unwrap_data_key`, and `open_envelope` refused it — correctly.
  The double is now opener-only.

Two offline tests of my own were also over-claiming and were
corrected rather than deleted: one asserted that no attribute of
a capability object is the key ring, which Python cannot
guarantee for a private slot — the real claim is about the
*public* surface, and that is what it now checks; and the
no-fallback test flagged every validation guard of the form
`type(x) is not str or not x` because its rendering contains
"key". A fallback has a **literal** on the right of the `or`,
which is what distinguishes it, and that is now what is searched
for.

### 10.4 Startup accepted configuration it could not use

Found by asking what `validate_verifier_configuration` actually
proves. It proved presence, not usability — so the documented
principle "fail closed at startup, not at the first delivery"
did not hold for the one setting this phase made mandatory. §7.2
records the fix and what it exposed in two test fixtures.

### 10.5 A host fault that stopped the lab, and what fixed it

Not a product defect, but it cost real time and the remedy is
worth recording for the next phase.

Mid-phase the lab stopped accepting connections. Every backend
fork died with Windows `0xC0000142` (DLL initialisation failed)
and the postmaster logged `could not reserve shared memory region
... error code 487`, then reinitialised the entire cluster — so
each failed connection took the database down with it.

Memory was not the constraint (commit at 47% of limit, 5 GB
physical free) and mandatory ASLR was not forced. The cause was
process-tree inheritance: a postmaster started as a child of this
session could not fork backends. Started **detached**, it was
immediately stable — 8 of 8 connections where 0 of 6 had
succeeded.

The lab's `shared_buffers` was also reduced to 32 MB, which did
not fix it on its own. The CI pipeline simulator was patched to
start its cluster detached as well. The restart invalidated the
previous attestation, so the attested epoch was re-recorded and
the lab re-attested before any further database operation.

---

## 11. Verification

### 11.1 Attestation

Taken before every database operation, never reused across a
restart.

    port and address      127.0.0.1:55434
    data directory        .../payflow-lab-20261123/data
    version               PostgreSQL 18.4 (180004)
    postmaster start      epoch 1795627486.082566
    database owner        payflow_migrator
    roles                 no superuser, no BYPASSRLS, no CREATEDB
    other clients         0
    port 5432             never addressed by any process

The epoch changed once during the phase, by the restart in
§10.4. `tests/_lab_target.py` refused every test until the new
epoch was recorded — the guard working exactly as intended, and
the one failure mode a stale attestation is supposed to produce.

### 11.2 Migration cycle

Captured as JSON snapshots of columns, CHECK definitions, indexes
and column grants, and compared rather than eyeballed.

| | columns | CHECKs | indexes | grant rows | revision |
| --- | --- | --- | --- | --- | --- |
| before | 21 | 31 | 4 | 104 | `a4e7c92f1b58` |
| downgraded | 15 | 24 | 4 | 74 | `f2c7a419e8d3` |
| re-upgraded | 21 | 31 | 4 | 104 | `a4e7c92f1b58` |

**Byte-identical** before and after the cycle, across all four
categories. The downgrade removes exactly the six columns, the
seven CHECKs and the thirty grant rows it added, and restores
`key_id` to NOT NULL. The one credential row present was
preserved throughout.

### 11.3 The downgrade refuses while a credential is envelope-sealed

With one envelope-sealed row present:

    EnvelopePreconditionFailed: 1 credential version(s) are
    envelope-sealed. Dropping wrapped_dek would delete the only
    copy of the data key that opens their ciphertext. Re-seal
    them under the legacy scheme first, or leave this migration
    in place.

The revision was unchanged afterwards. A migration must not be
the thing that makes a credential unrecoverable.

### 11.4 The verification drill

Thirty checks, all PASS: the pre-migration credential
byte-identical and still opening (A1–A5, B1–B3), the schema and
all seven CHECKs (C1–C5), the privilege boundary (E1–E4), the
half-migrated refusals (D1, four probes in one check), the full
re-seal with the binding preserved (F1–F8), and the restore
inertness both ways (G1–G2).

The live suite covers the same ground as repeatable tests and
adds the fifth malformed row; the drill exists because the
survival claim in §5.4 needs a credential that predates the
migration, which a test cannot create for itself.

### 11.5 Test suites

**Live PostgreSQL suites**, every selector set as CI sets them,
against the attested lab:

    720 passed, 25 skipped, 0 failed

The 25 skips are the eighteen architecturally obsolete suites
reported in Phase 7G.13 §13.1. They are unchanged by this phase
and are disclosed rather than counted as passes. The new live
file is a nineteenth that does run.

Of those 720, this phase's own live coverage is 22 tests in
`test_credential_envelope_postgres.py`, plus the three existing
suites extended to the new boundary:
`test_provider_webhook_http_postgres.py` (52),
`test_webhook_verifier_privileges_postgres.py` and
`test_webhook_ingest_privileges_postgres.py`.

**Offline**, no database reachable and no approved target
declared: 68 tests in `test_credential_envelope.py`, and the
suites this phase touched re-run clean —
`test_provider_webhook_route.py` 105 (up 6, the new startup
refusals), `test_key_capabilities.py`,
`test_provider_verification_chain.py`,
`test_credential_trust_boundary.py` and
`test_process_isolation.py` among them.

**The full suite and the gate**, run by the pipeline simulator
against a cluster built from nothing on a non-5432 loopback port,
executing the same steps and the same scripts as the GitHub
Actions workflow:

    4,169 collected
    4,017 passed      (+109 over Phase 7G.13's 3,908)
       75 failed
       24 errors      -> 99 observed failures
       53 skipped
       99 baseline entries

    SUITE GATE PASSED: the failing set is exactly the recorded
    baseline

Zero new failures and zero repaired ones. Every step of the
pipeline passed:

    0.  disposable cluster started, port 55436
    1.  bootstrap roles and database
    2.  attest the CI target
    3.  alembic upgrade head
    4.  exactly one head, applied
    5.  privilege matrix after upgrade
    6a. alembic downgrade -1
    6b. alembic upgrade head again
    6c. privilege matrix after the cycle
    6d. the matrix is identical across the cycle
    7.  suite gate: failing set equals the baseline
    7b. offline guard job (no target declared)
    8.  negative controls           (20 controls)
    9.  secret scan                 (315 files)

`ci/known_failures.txt` was **not edited**. It still holds 99
entries and `git diff` on it is empty. The gate asserts exact-set
equality, so a repaired failure would fail the build too — the
baseline can only shrink, and this phase neither shrank nor grew
it.

---

## 12. Decisions required

Only these. The engineering is done and tested.

### 12.1 The KMS vendor — ADR 0002 D1, gap G26

Unchanged and still open, and now the **only** thing blocking
gap G5. A hosted backend is a new adapter: no schema change, no
re-wrapping, no application change.

One thing to re-derive before committing a budget: ADR 0002's
"$3–4 a month" assumed a data key cache, and there is none — see
§12.3.

### 12.2 Custody, including the re-seal identity — ADR 0002 D2

A re-seal needs `GenerateDataKey` **and** `Decrypt` on the same
key, which the clean "verifier decrypts, operator encrypts" split
does not cover. Two options, and the choice is yours:

- **A short-lived migration identity** holding both, removed when
  the window closes. Simpler, bounded in time.
- **A two-pass re-seal** with two identities. Holds the split
  absolutely, more work, and the intermediate state needs its own
  design.

Do not resolve it by granting the verifier `GenerateDataKey`.

### 12.3 The data key cache — ADR 0002 D4

**Deliberately not implemented.** A cache would mean most
decryptions never reach the KMS, which removes the per-decrypt
audit trail that is half of what a hosted KMS is being bought
for, and it would hold data key plaintext in the process across
requests.

The cost of omitting it: every delivery is one KMS call, so spend
scales with webhook volume rather than credential count, and
latency gains a network round trip per delivery.

Audit fidelity against cost and latency. The trade belongs to
whoever owns the budget, not to whoever first notices the
latency.

### 12.4 Recovery — ADR 0002 D3, gap G6

`docs/DATABASE_RECOVERY.md` did not mention keys at all, which
Phase 7G.7 recorded as a defect: a restore drill would report
success while producing a database whose provider credentials
cannot be opened. That document now carries a key-availability
section stating what a restore drill must include (decrypt at
least one credential from the restored rows, and time to
*decrypted*, not to *accepting connections*), the residual for
rows still at `envelope_version = 1`, and the four things that
are undecided and therefore unprotected: deletion protection,
replication, recovery custody and a tenant re-provisioning path.


Unchanged, and sharper than before: the inertness of a backup is
now measured, which makes "a restore without the key is
unrecoverable" a measured property too. Deletion protection, the
longest available deletion window and multi-region replication
are the entire recovery story because there is no escrow.

A restore drill that does not decrypt at least one credential
from the restored rows has not been tested. There is still no
approved RPO or RTO (gap G7).

### 12.5 A decrypt audit trail in the database — not implemented

Per-credential decrypt attribution is what a hosted KMS's own
audit log provides. This phase emits metrics and structured logs
with **no identifier of any kind**, and does not pretend to
replace that trail.

A database-backed decrypt audit was considered and rejected for
two reasons, both of which would need answering before revisiting
it:

1. The verifier role is read-only on two tables. Writing audit
   rows would need a new `INSERT` privilege for the identity that
   accepts unauthenticated traffic.
2. Decryption happens **before** authentication completes, so an
   unauthenticated attacker could drive unbounded audit inserts.
   That is the same unbounded attacker-controlled insertion path
   rejected in Phase 7G.12 for authorization denials.

The existing `payment_audit_events` table cannot support it for
the first reason. Recording this explicitly because
"do not create duplicate audit systems without explaining why
the existing one cannot serve" is a standing constraint.

---

## 13. What this phase did not do

- **No cloud resource, no paid service, no KMS account.** No
  network call leaves the machine in any test.
- **No production deployment** and no change to the release gate.
- **No provider contact,** no charge, no refund, no settlement.
- **No worker activated** and no payment state transition.
- **Nothing committed and nothing pushed.** `HEAD` is still
  `5238479`.
- **No guard weakened.** No target guard, no privilege check, no
  connection guard, no release gate.
- **No privilege broadened** beyond the six-column `SELECT` for
  the verifier. The merchant identity's access to the provider
  signing secret table is still nothing at all.
- **The known-failure baseline was not edited.**
- **Port 5432 was never addressed** by any process in this phase.

---

## 14. Remaining open gaps

Unchanged by this phase unless noted:

- **G2** — no production environment, no scheduler, no alerting.
  §12.4's drill and ADR 0002 D3's alerts both depend on this.
- **G5** — **narrowed, not closed.** See §9 and §12.1.
- **G6** — open, and sharper. See §12.4.
- **G7** — no verified backup or restore; no approved RPO/RTO.
- **G9** — all work is uncommitted.
- **G11** — no runtime statement timeout.
- **G12** — no distributed rate limiting.
- **G13** — no TLS, HSTS or trusted-proxy policy.
- **G16** — reference-ownership registry not built; the runtime
  `UPDATE` grant on `payment_attempts` is tenant-confined since
  Phase 7G.13 but not narrowed.
- **G26** — the vendor and custody decision. See §12.1 and §12.2.
- **Eighteen live PostgreSQL suites still cannot run**, as
  reported in Phase 7G.13 §13.1. This phase did not revive them
  and did not add to them; the new live suite is a nineteenth
  file that does run.

Phase 7G.7's **NO-GO stands.**

---

## 15. Status

**PARTIAL.**

Everything in the phase instruction that is engineering was
implemented, applied to a real database and measured: genuine
envelope encryption with data keys, wrapped data keys, key
identifiers and authenticated metadata; a provider-neutral
interface with a local backend; byte-level compatibility for
existing credentials; an additive migration with a staged,
verified re-seal; the merchant runtime unable to decrypt; the
verifier's access narrowly scoped and fail-closed; and tests for
rotation, key-version migration, tampering, wrong tenant and
provider binding, missing keys, KMS outage, and
backup/restore/recovery.

It is PARTIAL for one reason, stated in the phase instruction
itself: the hosting and vendor choice is unresolved. Item 5 asked
that in that case the abstraction and integration tests be
completed and only that decision be asked for. That is what this
report does — §12.1, §12.2, §12.3 and §12.4 — and until those are
taken, the key that wraps every data key lives in process
configuration and gap G5 is narrowed rather than closed.
