# ADR 0003 — Provider-neutral envelope encryption, implemented

- **Status:** **ACCEPTED and IMPLEMENTED** for the scheme and the
  interface. The **vendor and custody decision of ADR 0002
  remains open** and is the only thing still blocking a hosted
  deployment.
- **Date:** 2026-11-25
- **Phase:** 7G.14
- **Relates to:** ADR 0001 (architecture: isolated verifier plus
  envelope encryption, isolation first), ADR 0002 (the vendor,
  custody and recovery decision), and
  `docs/security/PRODUCTION_READINESS_ASSESSMENT.md` gaps G5, G6
  and G26.
- **Supersedes:** nothing. It discharges the *engineering* half of
  ADR 0002 and leaves its custody half untouched.

## What this ADR records

ADR 0002 asked for a decision and listed what implementation
would require. Phase 7G.14 implemented it, against an interface
that names no vendor, and measured the result. This ADR records
the scheme that now exists so that a reader of the code has one
document describing it, and so that the vendor decision can be
taken later without reopening the design.

Three things are decided here. None of them is "which cloud".

### D1. The envelope layer is real, and the previous scheme was not

Before this phase, `app/core/key_management.py` was documented as
envelope encryption and was not: the configured key encrypted
each signing secret **directly**. That defect was found in Phase
7G.6C and recorded in
`docs/security/PROVIDER_SECRET_KEY_MANAGEMENT.md` §1.6, and it is
the whole of gap G5.

What exists now:

    signing secret  --AES-256-GCM-->  ciphertext      (inner)
                    under a per-secret data key

    data key        --AES-256-GCM-->  wrapped_dek     (outer)
                    under a key-encryption key the
                    process does not hold in a hosted
                    deployment

One data key per credential version, used for exactly one secret
and never stored in the clear. **Both layers bind the same
authenticated metadata**, so a row copied into another tenant,
provider account, endpoint, credential or version fails at the
outer layer before the inner one is reached. That is measured in
`tests/test_credential_envelope.py` and, against real rows, in
`tests/test_credential_envelope_postgres.py`.

### D2. The port takes a structured context, not raw bytes

This is the one design choice shaped entirely by what real
providers accept, and it is load-bearing rather than tidy.

| Provider | What it takes |
| --- | --- |
| AWS KMS | `EncryptionContext`, a map of at most 10 string pairs — it cannot take opaque bytes |
| GCP KMS | `additionalAuthenticatedData`, raw bytes up to 64 KiB |
| local | AES-256-GCM `aad`, raw bytes |

A port that took `bytes` would be unimplementable on AWS without
the backend inventing an encoding, and two backends inventing
different encodings is a ciphertext that opens under one
deployment and not another. So `WrapContext` carries ordered
ASCII pairs and renders both forms: `as_mapping()` for AWS and
`canonical_bytes()` for GCP and local.

`canonical_bytes()` is **byte-identical** to what
`provider_credential_aad` has always produced. A test asserts the
equality over several value shapes rather than trusting it. That
is what makes a re-seal a change of key management and not a
change of binding, and it is why the checked-in compatibility
vector still decrypts.

The six bound values are the tenant, provider code, provider
account, endpoint, credential and version — six entries, under
AWS's limit of ten, and a test asserts that too, because a
seventh bound value would silently make the context
inexpressible on a provider ADR 0002 recommends.

### D3. The capability split extends to the key-encrypting key

ADR 0001's `SecretSealer` / `SecretOpener` split is mirrored one
layer up: `DataKeySource` can mint a data key and cannot unwrap
one; `DataKeyOpener` can unwrap and cannot mint. Neither inherits
from the other and neither defines the other's method, so
`hasattr` is a true answer. The verifier process is handed an
opener and could not construct a source: the configuration a
source needs is declared on `VerifierSettings` and read only by
`operator_key_capabilities`, which no request path calls.

`seal_envelope` and `open_envelope` **refuse an object that
offers both halves**, so the split cannot be relaxed by handing
in a convenient adapter.

## What the implementation measured that the design did not predict

Recorded because each one changed the code or the operating
procedure.

**A re-seal needs both capabilities on the same key.** ADR 0002
D2 gives the verifier `Decrypt` only and the provisioning
identity `Encrypt` only. A re-seal must mint a data key *and*
prove the rewritten row opens before committing, so it needs
`GenerateDataKey` and `Decrypt` together. The first
implementation hid this behind an adapter that reached through
the split; that adapter is gone and the two capabilities are now
two parameters, so the requirement is visible at every call site.
**This needs an operating decision** — see "What is still
required" below.

**PostgreSQL refuses a regex repetition count above 255.** The
`kek_key_id` CHECK was written as `{2,511}` to admit a 512-
character hosted key name. PostgreSQL accepted the constraint at
creation and would have rejected the first row that actually
named a hosted key, because every existing row had
`kek_key_id IS NULL` and the `OR` short-circuited before the
pattern was ever compiled. Found by running the migration against
a seeded row, not by review. The rule is now a character-set
pattern plus an explicit length bound, and an offline test checks
every repetition count in every CHECK the migration writes.

**Startup accepted configuration it could not use.**
`validate_verifier_configuration` proved the key settings were
present, not that they parsed, so a mistyped key started the
process and then failed every delivery with a 503 that looks
like a transport fault. `create_verifier_app` now builds the
capabilities and discards them, so a malformed key, an unloaded
active identifier, an unimplemented backend and a wrapping key
that is also a legacy data key are each refused before the
process serves anything.

**A deliberate non-decision: there is no data key cache.** ADR
0002 D4 suggested a bounded in-memory cache with a TTL under 300
seconds. It is **not implemented**, and that is a choice with a
cost. A cache would mean most decryptions never reach the KMS,
which removes the per-decrypt audit trail that is half of what a
hosted KMS is being bought for, and it would hold data key
plaintext in the process across requests. Without it, every
delivery costs one KMS call, so cost scales with webhook volume
rather than with credential count — and ADR 0002's "$3–4 a month"
assumed caching. **This needs a decision**, stated plainly rather
than resolved by whoever notices the latency first.

## Schema consequence, as applied

Migration `a4e7c92f1b58`, additive. It rewrites no row and
changes no existing value; every credential that existed when it
ran is marked `envelope_version = 1` by the column default and
keeps its bytes.

    envelope_version   SMALLINT NOT NULL DEFAULT 1
    kek_provider       VARCHAR(16)   NULL
    kek_key_id         VARCHAR(512)  NULL
    kek_key_version    VARCHAR(64)   NULL
    dek_wrap_algorithm VARCHAR(32)   NULL
    wrapped_dek        BYTEA         NULL

`key_id` becomes nullable — a widening, so no existing row is
affected — and a cross-column CHECK makes it NOT NULL again for
every legacy row. **A half-migrated row is unstorable**: either
the row is a complete legacy row or a complete envelope row, so a
reader never has to decide which half is authoritative.

`octet_length(nonce) = 12` survives untouched, because envelope
encryption keeps the inner nonce. That is one of the three reasons
ADR 0001 chose envelope over encrypting the secret with the KMS
directly.

The verifier gains `SELECT` on exactly the six new columns, which
is exactly what its resolver names. The merchant identity still
holds **no privilege of any kind** on this table, and the
verifier still holds no `INSERT` or `UPDATE` — a verifier that
could write a credential could mint one. Four negative controls
in `scripts/ci_negative_controls.py` apply the four grants a
future edit would plausibly reach for and require the gate to
refuse each.

## What is still required, and from whom

Only these. The engineering is done and tested.

1. **The vendor (ADR 0002 D1).** Unchanged and still open. The
   interface admits `aws-kms`, `gcp-kms` and `openbao`; a backend
   is a new adapter beside `app/core/local_kms_backend.py` and no
   schema change, no re-wrapping and no application change.
2. **The custody model (ADR 0002 D2), plus the re-seal
   identity.** A re-seal needs `GenerateDataKey` and `Decrypt` on
   one key. Either accept a short-lived migration identity that
   holds both and is removed when the window closes, or re-seal
   in two passes with two identities. The first is simpler and
   has a bounded lifetime; the second holds the split absolutely
   and is more work.
3. **Recovery (ADR 0002 D3).** Unchanged and still open, and now
   demonstrably load-bearing: a restored database without the
   key-encryption key is **inert**, which is proved by a passing
   test rather than asserted. That is the property being bought,
   and it is also the failure mode — deletion protection, the
   longest available deletion window and multi-region
   replication are the entire recovery story, because there is no
   key escrow.
4. **The data key cache.** See above. Audit fidelity and cost
   pull in opposite directions and the trade belongs to whoever
   owns the budget.

## Acceptance criteria from ADR 0002, as measured

| Criterion | Status |
| --- | --- |
| 1. The checked-in golden vector still decrypts after migration | **Met.** And more directly: a credential seeded *before* the migration was re-read after it with every byte unchanged, and still opened. |
| 2. KEK rotation performs no re-encryption and no AAD change | **Met.** A rotation loads a second key and changes which one new secrets use; a test opens an existing row afterwards and asserts the stored bytes are untouched. |
| 3. A simulated KMS outage yields 503, records nothing, and no static fallback key exists | **Met.** The outage is a distinct exception from a decryption failure, so it cannot be mistaken for a bad signature; the route answers 503. The absence of a fallback is asserted by inspecting the source of all six key modules for embedded material and defaulted keys. |
| 4. A restore drill restores the database and decrypts a credential from the restored rows, timed, against approved RPO and RTO | **Partly met.** The decrypt-from-restored-rows half is measured, both ways: with the wrapping key it recovers the secret, without it the rows are inert. The timed drill against approved RPO and RTO is **not** done — there is no approved RPO or RTO (gap G7). |
| 5. The verifier's KMS identity is refused Encrypt and ScheduleKeyDeletion, verified against the live policy | **Not applicable yet, and asserted in the form that exists.** There is no KMS policy to read because there is no KMS. What is verified is the code-level equivalent: the verifier is handed an opener with no mint method and cannot construct one. |
| 6. Decrypt-rate and key-policy-change alerts fire in a drill | **Not met.** No alerting exists (gap G2, no production environment). Metrics and structured logs are emitted; there is nothing to alert from. |
| 7. Local development and CI run the `local` backend and require no paid service | **Met.** No cloud account, no paid service, no network call. |

## Consequences

**Accepted.** Every credential provisioned from now on is
envelope-sealed, so the verifier process cannot start without a
key-wrapping configuration — a deployment that omits it refuses
rather than serving and failing every delivery with an
authentication error.

**Accepted.** Legacy rows remain recoverable from a backup plus a
configuration snapshot until they are re-sealed. That is gap G5
for exactly those rows, and it is recorded as a *passing test*
rather than a sentence, so the remaining exposure cannot be
overstated or forgotten. The dual-read window is the only time
both key sets exist.

**Accepted.** The local backend is not a security equivalent of a
hosted KMS and must not be described as one. Its
`custody_note()` returns that sentence so no report can imply
otherwise by omission.

**Open.** Until a vendor is chosen, G5 is **narrowed, not
closed**: the scheme, the schema, the interface and the tests are
in place, and the key still lives in process configuration.
