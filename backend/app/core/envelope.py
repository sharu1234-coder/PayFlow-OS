"""The inner layer of envelope encryption.

A provider signing secret is sealed under a data-encryption key
(DEK) that is used for exactly one secret and is itself stored
only in wrapped form. The key-encryption key (KEK) that wraps it
is reached through `app.core.kms_ports` and, in a hosted
deployment, never enters this process.

What that buys, stated precisely, because the previous scheme was
documented as envelope encryption when it was not:

- **A database backup is inert.** The rows hold a wrapped DEK,
  and unwrapping it requires a live call to the KMS under an
  identity the backup does not contain. Under the previous scheme
  a dump plus a configuration snapshot recovered every tenant's
  signing secret offline and permanently.
- **KEK rotation re-encrypts nothing.** A new KEK version wraps
  new DEKs; existing wrapped DEKs keep opening under the version
  recorded beside them. The previous scheme had to rewrite every
  credential row to rotate, which is why rotation never happened.
- **Every decrypt is an audited call** in a hosted deployment.
  That is the detection capability the previous scheme could not
  offer at all. The local backend cannot provide it, and says so
  rather than implying otherwise.

What it does not buy: an attacker who can make the verifier
process decrypt on demand still gets plaintext. Key
non-exportability is not a defence against authorized use of an
authorized decrypt operation. That is why the process isolation
came first and why this layer is defence in depth rather than the
whole defence.

Two properties are deliberate and easy to get wrong.

**Both layers bind the same authenticated metadata.** The secret
is sealed under the DEK with `context.canonical_bytes()`, and the
DEK is wrapped under the KEK with the same context. A row moved
to another tenant, provider account, endpoint, credential or
version therefore fails at *both* layers, and the inner bytes are
byte-identical to what the previous direct scheme produced -- so
the checked-in golden vector still decrypts and no stored
credential had to be rewritten for this module to exist.

**A DEK is not erased, and this module does not claim it is.**
CPython cannot overwrite an immutable `bytes` object, and
`AESGCM` copies the key into its backend regardless. The
mitigation is lifetime, not erasure: a DEK is unwrapped, used for
one AEAD operation, and dropped with no cache, no logging and no
return path to a caller. Claiming zeroization here would be the
kind of comment that stops someone asking the real question.

This module performs no database, network, filesystem or
configuration access.
"""

import hashlib
import logging
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core import metrics
from app.core.key_management import (
    GCM_TAG_BYTES,
    MAX_CIPHERTEXT_BYTES,
    MAX_PLAINTEXT_BYTES,
    NONCE_BYTES,
    SecretDecryptionError,
    SecretSealingError,
)
from app.core.key_ports import Aad, Plaintext, require_plaintext
from app.core.kms_ports import (
    DataKeyOpener,
    DataKeySource,
    GeneratedDataKey,
    KekRef,
    KmsMisuse,
    KmsUnavailable,
    WrapContext,
    WrappedKey,
    WrappedKeyView,
    require_data_key,
)


logger = logging.getLogger("payflow.envelope")

# The format marker persisted beside every row, so that reading a
# row never requires guessing which scheme sealed it.
#
#   1  the legacy direct scheme: the signing secret encrypted
#      under a key held in process configuration
#   2  envelope: the signing secret encrypted under a per-secret
#      DEK, and that DEK wrapped under a KMS-held KEK
LEGACY_ENVELOPE_VERSION = 1
ENVELOPE_VERSION = 2

SUPPORTED_ENVELOPE_VERSIONS = frozenset({
    LEGACY_ENVELOPE_VERSION,
    ENVELOPE_VERSION,
})

_HEX_DIGEST_LENGTH = 64


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class EnvelopeSealed:
    """A secret sealed under a DEK, plus that DEK wrapped.

    Holds no plaintext and no DEK. Still treated as sensitive:
    neither a value-derived repr nor equality is defined, because
    a repr can reach a log and a derived equality over
    ciphertext can become a comparison oracle.

    The field names of the inner layer match the legacy
    `SealedSecret` exactly -- `nonce`, `ciphertext`, `aad_sha256`
    -- because they are stored in the same three columns and hold
    the same kind of value. What differs is which key opens them.
    """

    nonce: bytes
    ciphertext: bytes
    aad_sha256: str
    wrapped: WrappedKey

    def __post_init__(self) -> None:
        if (
            type(self.nonce) is not bytes
            or len(self.nonce) != NONCE_BYTES
        ):
            raise ValueError("Invalid sealed secret nonce")

        if (
            type(self.ciphertext) is not bytes
            or not GCM_TAG_BYTES
            < len(self.ciphertext)
            <= MAX_CIPHERTEXT_BYTES
        ):
            raise ValueError("Invalid sealed secret ciphertext")

        if (
            type(self.aad_sha256) is not str
            or len(self.aad_sha256) != _HEX_DIGEST_LENGTH
            or any(
                character not in "0123456789abcdef"
                for character in self.aad_sha256
            )
        ):
            raise ValueError("Invalid sealed secret AAD digest")

        if not isinstance(self.wrapped, WrappedKey):
            raise ValueError("A wrapped data key is required")

    @property
    def envelope_version(self) -> int:
        return ENVELOPE_VERSION

    @property
    def kek_ref(self) -> KekRef:
        return self.wrapped.kek_ref

    def __repr__(self) -> str:
        return (
            "EnvelopeSealed("
            f"kek={self.wrapped.kek_ref!s}, "
            f"ciphertext_bytes={len(self.ciphertext)}, "
            "nonce=<redacted>, "
            "wrapped_dek=<redacted>, "
            "material=<redacted>"
            ")"
        )


def context_digest(context: WrapContext) -> str:
    """The diagnostic digest stored beside a ciphertext.

    Identical to `key_management.aad_digest` over the same bytes,
    so the `aad_sha256` column means the same thing for both
    schemes and a re-seal does not change it. That invariant is
    asserted by the re-seal path: a changed digest means the
    binding changed, which would make the re-seal a different
    credential wearing the same row.

    A diagnostic value, never an authorization input, and never
    the source of the AAD used to open anything -- that would
    reduce the binding to a self-attestation.
    """

    if not isinstance(context, WrapContext):
        raise KmsMisuse("A wrap context is required")

    return hashlib.sha256(context.canonical_bytes()).hexdigest()


def seal_envelope(
    source: DataKeySource,
    *,
    plaintext: Plaintext,
    context: WrapContext,
) -> EnvelopeSealed:
    """Seal `plaintext` under a fresh DEK wrapped by the KEK.

    Provisioning and re-seal only. Requires a `DataKeySource`,
    which has no unwrap method, so this path cannot read back a
    credential it did not just create.
    """

    material = require_plaintext(plaintext)

    if not 0 < len(material) <= MAX_PLAINTEXT_BYTES:
        raise SecretSealingError("Invalid secret length")

    if not isinstance(context, WrapContext):
        raise KmsMisuse("A wrap context is required")

    if not hasattr(source, "generate_data_key"):
        raise KmsUnavailable("A data key source is required")

    if hasattr(source, "unwrap_data_key"):
        # A single object offering both halves would make the
        # capability split decorative. Refused rather than
        # tolerated, because the whole point of two protocols is
        # that no process holds both.
        raise KmsMisuse(
            "A data key source must not also unwrap"
        )

    generated = source.generate_data_key(context=context)

    if not isinstance(generated, GeneratedDataKey):
        raise KmsUnavailable("Malformed data key response")

    aad = context.canonical_bytes()

    # A fresh random 96-bit nonce. The DEK encrypts exactly one
    # message, so the birthday bound for random GCM nonces is not
    # merely distant here -- it is unreachable.
    nonce = secrets.token_bytes(NONCE_BYTES)

    try:
        ciphertext = AESGCM(
            bytes(generated.plaintext)
        ).encrypt(nonce, bytes(material), aad)

    except Exception:
        metrics.PROVIDER_CREDENTIAL_SEALS.increment(
            outcome="error",
            scheme="envelope",
        )

        raise SecretSealingError(
            "Secret could not be sealed"
        ) from None

    sealed = EnvelopeSealed(
        nonce=nonce,
        ciphertext=ciphertext,
        aad_sha256=context_digest(context),
        wrapped=generated.wrapped,
    )

    metrics.PROVIDER_CREDENTIAL_SEALS.increment(
        outcome="ok",
        scheme="envelope",
    )

    return sealed


def open_envelope(
    opener: DataKeyOpener,
    sealed: EnvelopeSealed,
    *,
    context: WrapContext,
) -> Plaintext:
    """Unwrap the DEK and decrypt the secret it protects.

    Verification only. Requires a `DataKeyOpener`, which has no
    generate method.

    Two failure kinds are kept apart, and the distinction matters
    to the caller even though neither reveals anything about a
    key:

    `KmsUnavailable` means the KMS could not answer. The caller
    must refuse -- a webhook becomes a `503` and the provider
    retries. It must never be treated as "this version does not
    open, try the next", because under an outage *no* version
    opens and walking the list would turn an outage into an
    authentication failure, which is the wrong answer to give a
    provider and the wrong signal to give an operator.

    `SecretDecryptionError` means the KMS answered and the bytes
    do not verify: a wrong KEK, a tampered blob, a tampered
    ciphertext or a misbound context, deliberately
    indistinguishable from each other.
    """

    if not isinstance(sealed, EnvelopeSealed):
        raise SecretDecryptionError("Secret cannot be opened")

    if not isinstance(context, WrapContext):
        raise KmsMisuse("A wrap context is required")

    if not hasattr(opener, "unwrap_data_key"):
        raise KmsUnavailable("A data key opener is required")

    if hasattr(opener, "generate_data_key"):
        raise KmsMisuse("A data key opener must not also mint")

    aad = context.canonical_bytes()

    try:
        data_key = opener.unwrap_data_key(
            sealed.wrapped,
            context=context,
        )

    except KmsUnavailable:
        # Deliberately not converted into a decryption failure.
        # See the docstring: an outage and a bad signature must
        # not reach the caller as the same thing.
        metrics.PROVIDER_CREDENTIAL_OPENS.increment(
            outcome="unavailable",
            scheme="envelope",
        )

        raise

    except SecretDecryptionError:
        metrics.PROVIDER_CREDENTIAL_OPENS.increment(
            outcome="refused",
            scheme="envelope",
        )

        raise

    # One definition of "this is a 32-byte data key", shared
    # with every other caller. A backend that returned raw
    # bytes, or a 16-byte key, is refused here rather than
    # silently weakening the inner layer.
    try:
        require_data_key(data_key)

    except KmsMisuse:
        metrics.PROVIDER_CREDENTIAL_OPENS.increment(
            outcome="refused",
            scheme="envelope",
        )

        raise SecretDecryptionError(
            "Secret cannot be opened"
        ) from None

    try:
        opened = AESGCM(bytes(data_key)).decrypt(
            sealed.nonce,
            sealed.ciphertext,
            aad,
        )

    except InvalidTag:
        metrics.PROVIDER_CREDENTIAL_OPENS.increment(
            outcome="refused",
            scheme="envelope",
        )

        raise SecretDecryptionError(
            "Secret cannot be opened"
        ) from None

    finally:
        # The DEK goes out of scope here. CPython will not
        # overwrite it and this does not pretend to: see the
        # module docstring. What is guaranteed is that it is
        # never cached, never logged and never returned.
        del data_key

    metrics.PROVIDER_CREDENTIAL_OPENS.increment(
        outcome="ok",
        scheme="envelope",
    )

    return Plaintext(opened)


def legacy_aad(context: WrapContext) -> Aad:
    """The legacy scheme's AAD, built from a wrap context.

    One definition of the bytes, used by both schemes. The legacy
    direct path takes an `Aad`; the envelope path takes a
    `WrapContext`; both resolve to the same bytes, which is what
    makes a re-seal a change of key management rather than a
    change of binding.
    """

    if not isinstance(context, WrapContext):
        raise KmsMisuse("A wrap context is required")

    return Aad(context.canonical_bytes())


def wrapped_key_from_row(row: WrappedKeyView) -> WrappedKey:
    """Build a `WrappedKey` from stored columns, failing closed.

    A row whose provider, algorithm or blob length is not one
    this build knows is refused here, at the boundary, rather
    than inside a cryptographic primitive. A deployment that has
    been downgraded past the backend that wrote a row therefore
    refuses to open it instead of misinterpreting its bytes.
    """

    try:
        return WrappedKey(
            kek_ref=KekRef(
                provider=row.kek_provider,
                key_id=row.kek_key_id,
                key_version=row.kek_key_version,
            ),
            algorithm=row.algorithm,
            blob=bytes(row.blob),
        )

    except KmsMisuse:
        raise SecretDecryptionError(
            "Secret cannot be opened"
        ) from None
