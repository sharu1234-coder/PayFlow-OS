"""Provider-neutral key-management-service capabilities.

Pure types and protocols for the OUTER layer of envelope
encryption: the key-encryption key (KEK) that wraps a
data-encryption key (DEK). The inner layer -- the provider
signing secret sealed under its DEK -- is `app.core.envelope`.
Neither module performs I/O.

This file sits beside `app.core.key_ports`, which defines the
capability split for the *legacy direct* scheme. The two are
deliberately separate modules rather than one: the direct scheme
has a key that encrypts data, and the envelope scheme has a key
that encrypts keys. Collapsing them into one interface is how a
"KEK" quietly becomes something a caller can hand a 512-byte
payload to.

Four properties are made structural rather than conventional.

1. **Generation and opening are separate capabilities.**
   `DataKeySource` can mint a DEK and cannot unwrap one;
   `DataKeyOpener` can unwrap and cannot mint. There is no
   inheritance between them and no shared method, mirroring the
   `SecretSealer` / `SecretOpener` split one layer down. The
   verifier process holds an opener. The operator provisioning
   path holds a source. The merchant application holds neither
   and cannot name the configuration that would build either.

2. **Key material never appears in a `KekRef`.** Its `__slots__`
   are three strings and it is frozen, so there is nowhere for
   bytes to live even by accident. A hosted KMS never puts KEK
   material in the process at all; the local backend keeps it in
   a private slot behind these same protocols, so the shape of
   the code does not change when the backend does.

3. **Additional authenticated data is a structured context, not
   raw bytes.** This is the one place where the interface is
   shaped by what real providers accept rather than by what is
   convenient here, and it is load-bearing:

       AWS KMS   `EncryptionContext`, a map of at most 10
                 string pairs -- it cannot take opaque bytes
       GCP KMS   `additionalAuthenticatedData`, raw bytes up
                 to 64 KiB
       local     AES-256-GCM `aad`, raw bytes

   A port that took `bytes` would be unimplementable on AWS
   without a backend inventing its own encoding, and two
   backends inventing different encodings is a ciphertext that
   opens under one deployment and not another. `WrapContext`
   therefore carries ordered ASCII pairs and renders *both*
   forms: `as_mapping()` for AWS, `canonical_bytes()` for GCP
   and local. The canonical byte rendering is defined here, once.

4. **A wrapped DEK is an opaque blob.** `WrappedKey` carries the
   provider's bytes and does not model a nonce, a tag or any
   other internal structure, because AWS and GCP return a
   self-contained ciphertext whose layout is theirs. A local
   backend that needs a nonce embeds it in its own blob. Any
   field this type added would be a field one backend could not
   fill.

Nothing here is secret except `DataKey`, which is noted on the
type.
"""

from dataclasses import dataclass
from typing import Protocol, runtime_checkable


# Backends this interface is designed to admit. Only "local" is
# implemented; the others are named so that a persisted KEK
# reference from another backend is recognisable rather than
# opaque, and so that a migration can constrain the column to a
# known set instead of accepting any string.
LOCAL_KMS_PROVIDER = "local"

KNOWN_KMS_PROVIDERS = frozenset({
    LOCAL_KMS_PROVIDER,
    "aws-kms",
    "gcp-kms",
    "openbao",
})

# The one wrapping algorithm implemented. Persisted beside each
# wrapped DEK so that a future second algorithm is a new value
# rather than a silent reinterpretation of existing blobs.
#
# A hosted KMS does not disclose its internal algorithm, so its
# backend records the operation it performed rather than a
# primitive: "aws-kms-symmetric-default" and the like. The column
# answers "how do I unwrap this", which is the only question a
# reader of the row needs answered.
LOCAL_WRAP_ALGORITHM = "aes-256-gcm-kw"

KNOWN_WRAP_ALGORITHMS = frozenset({
    LOCAL_WRAP_ALGORITHM,
    "aws-kms-symmetric-default",
    "gcp-kms-symmetric-default",
})

# A DEK is always AES-256. Fixed rather than configurable: a
# configurable key size is a downgrade attack waiting for someone
# to write the configuration.
DATA_KEY_BYTES = 32

# Bounds on a wrapped blob, so a migration can CHECK the column
# and a malformed row is refused at the boundary rather than
# inside a cryptographic primitive. The local blob is
# 12 + 32 + 16 = 60 bytes; hosted providers return a few hundred.
MIN_WRAPPED_KEY_BYTES = 48
MAX_WRAPPED_KEY_BYTES = 1024

# A hosted key identifier is an ARN or a resource path, neither
# of which fits the short identifier format the legacy scheme
# uses. Both are well under this bound; AWS ARNs run to about 90
# characters and GCP resource names to about 160.
MAX_KEK_KEY_ID_CHARS = 512


class KmsUnavailable(RuntimeError):
    """The KMS cannot serve this request. Fail closed.

    Raised for absent configuration, malformed configuration, an
    unreachable provider, a throttled provider and a KEK the
    deployment does not hold. Deliberately one exception for all
    of them at this boundary: the caller's only correct response
    is to refuse the operation, and telling it *which* condition
    applies invites a caller to retry with something weaker.

    Never carries configuration text, a connection string, a
    credential or any part of a key.
    """


class KmsMisuse(TypeError):
    """A capability was called with the wrong kind of value.

    A programming error, not a cryptographic or availability
    failure. Surfaced loudly rather than coerced, so that
    handing a wrapped blob to a parameter expecting a context
    cannot silently produce a ciphertext nobody can open.
    """


class DataKey(bytes):
    """A data-encryption key in the clear. Secret material.

    The only secret-bearing type in this module. Its `__repr__`
    is redacted because a `bytes` repr of a DEK in a traceback is
    an exfiltration path, and a DEK opens exactly one provider
    signing secret.

    A DEK's lifetime is meant to be short: generated or
    unwrapped, used for one AEAD operation, dropped. Python
    cannot guarantee erasure of an immutable `bytes` object, and
    this type does not pretend otherwise -- see
    `app.core.envelope` for what is and is not done about that.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return f"DataKey(<redacted, {len(self)} bytes>)"


@dataclass(frozen=True, slots=True)
class KekRef:
    """An identifier for a key-encryption key. Never the key.

    Safe to log, store, compare and return from an API. Three
    frozen strings and no byte field, so material cannot be
    attached later.

    `key_id` is opaque to the application: the configured
    identifier for the local backend, a key ARN for AWS, a
    `projects/.../cryptoKeys/...` path for GCP. Only the backend
    interprets it.

    `key_version` is separate because rotation is a KEK-version
    event, and the whole point of the envelope layer is that
    rotating the KEK re-wraps nothing and re-encrypts nothing.
    Recording the version a DEK was wrapped under is what lets a
    deployment prove which KEK version is still required. Empty
    string means "the backend does not version its keys
    separately from the identifier", which is true of AWS, where
    the version is inside the blob.
    """

    provider: str
    key_id: str
    key_version: str = ""

    def __post_init__(self) -> None:
        if (
            type(self.provider) is not str
            or self.provider not in KNOWN_KMS_PROVIDERS
        ):
            raise KmsMisuse("Unknown key-management provider")

        if (
            type(self.key_id) is not str
            or not self.key_id
            or len(self.key_id) > MAX_KEK_KEY_ID_CHARS
        ):
            raise KmsMisuse("A key identifier is required")

        if type(self.key_version) is not str:
            raise KmsMisuse("Invalid key version")

    @property
    def is_local(self) -> bool:
        return self.provider == LOCAL_KMS_PROVIDER

    def __str__(self) -> str:
        if self.key_version:
            return (
                f"{self.provider}:{self.key_id}"
                f"#{self.key_version}"
            )

        return f"{self.provider}:{self.key_id}"


@dataclass(frozen=True, slots=True)
class WrapContext:
    """Authenticated metadata binding a wrapped DEK to its row.

    Ordered ASCII pairs. Rendered two ways so that one definition
    serves every backend: `as_mapping()` is what AWS KMS calls an
    `EncryptionContext`, and `canonical_bytes()` is the raw AAD
    that GCP KMS and the local backend take.

    The ordering is the caller's and is preserved, because
    `canonical_bytes()` is order-sensitive. A caller that builds
    a context from a row in a different order produces different
    bytes and will not open the ciphertext -- which is the
    intended behaviour for a *different* binding and a bug for
    the same one, so contexts are built in exactly one place
    (`app.credentials.provider_credential_policy`) rather than at
    each call site.

    Not secret. It carries tenant and endpoint identifiers, so it
    is not logged wholesale either.
    """

    pairs: tuple[tuple[str, str], ...]
    domain: bytes

    # AWS KMS accepts at most 10 EncryptionContext entries. The
    # limit is enforced here rather than in the AWS backend, so a
    # context that cannot be expressed on a provider this
    # interface admits is refused when it is built -- not on the
    # day someone switches provider.
    MAX_PAIRS = 10

    # Each value is a UUID, a short code or an integer. The cap
    # exists so a context cannot grow into a payload.
    MAX_VALUE_CHARS = 160

    def __post_init__(self) -> None:
        if type(self.domain) is not bytes or not self.domain:
            raise KmsMisuse("A context domain is required")

        if (
            type(self.pairs) is not tuple
            or not self.pairs
            or len(self.pairs) > self.MAX_PAIRS
        ):
            raise KmsMisuse(
                "A wrap context requires 1 to "
                f"{self.MAX_PAIRS} entries"
            )

        seen: set[str] = set()

        for entry in self.pairs:
            if type(entry) is not tuple or len(entry) != 2:
                raise KmsMisuse("Invalid wrap context entry")

            name, value = entry

            if (
                type(name) is not str
                or not name
                or not name.isascii()
                or not name.replace("_", "").isalnum()
            ):
                raise KmsMisuse("Invalid wrap context name")

            if name in seen:
                raise KmsMisuse("Duplicate wrap context name")

            seen.add(name)

            if (
                type(value) is not str
                or not value
                or not value.isascii()
                or len(value) > self.MAX_VALUE_CHARS
            ):
                raise KmsMisuse("Invalid wrap context value")

            # The separator must not be representable inside a
            # value, or two different contexts could render to
            # the same bytes. Checked rather than escaped: there
            # is no legitimate value in this system that
            # contains it.
            if "\x1f" in value or "\x1f" in name:
                raise KmsMisuse(
                    "Wrap context values must not contain the "
                    "field separator"
                )

    def as_mapping(self) -> dict[str, str]:
        """The AWS KMS `EncryptionContext` form.

        A plain dict, because that is what the AWS SDK takes. The
        ordering is not significant to AWS, which sorts
        internally; it is significant to `canonical_bytes`, which
        is why the ordered `pairs` and not this mapping is the
        stored representation.
        """

        return {name: value for name, value in self.pairs}

    def canonical_bytes(self) -> bytes:
        """The raw AAD form, for GCP KMS and the local backend.

        Values joined by the unit separator with a trailing
        separator, prefixed by the domain. Byte-identical to what
        `provider_credential_aad` has always produced, which is
        what makes the inner layer of an envelope-sealed secret
        bind exactly as a directly sealed one did. A test asserts
        the equality rather than trusting this comment.

        Names are not included in the bytes. They exist for the
        AWS mapping form, and adding them here would change the
        byte string and break every existing ciphertext.
        """

        separator = b"\x1f"

        parts = [self.domain]
        parts.extend(
            value.encode("ascii") for _, value in self.pairs
        )

        return separator.join(parts) + separator

    def __repr__(self) -> str:
        return f"WrapContext(<{len(self.pairs)} entries>)"


@dataclass(frozen=True, slots=True)
class WrappedKey:
    """A DEK encrypted under a KEK, and where to find that KEK.

    Not secret: a wrapped DEK is useless without the KEK, which
    is the property the envelope layer exists to buy. Still not
    printed, because a hex dump in a log is noise that invites
    someone to attack it offline.

    `blob` is opaque. This type models no nonce and no tag
    because a hosted provider's blob layout is its own; a local
    backend puts its nonce inside the blob.
    """

    kek_ref: KekRef
    algorithm: str
    blob: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.kek_ref, KekRef):
            raise KmsMisuse("A KEK reference is required")

        if (
            type(self.algorithm) is not str
            or self.algorithm not in KNOWN_WRAP_ALGORITHMS
        ):
            raise KmsMisuse("Unknown key-wrapping algorithm")

        if (
            type(self.blob) is not bytes
            or not MIN_WRAPPED_KEY_BYTES
            <= len(self.blob)
            <= MAX_WRAPPED_KEY_BYTES
        ):
            raise KmsMisuse("Invalid wrapped key length")

    def __repr__(self) -> str:
        return (
            "WrappedKey("
            f"kek={self.kek_ref!s}, "
            f"algorithm={self.algorithm!r}, "
            f"blob=<{len(self.blob)} bytes>"
            ")"
        )


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class GeneratedDataKey:
    """A fresh DEK and the wrapped copy to persist.

    Both halves come back from one call because that is what a
    real KMS does: AWS `GenerateDataKey` and GCP's
    generate-then-encrypt both hand back the plaintext key and
    its wrapped form together. An interface that wrapped a
    caller-supplied DEK instead would be one a hosted backend had
    to work around, and it would put DEK generation in
    application code, where the quality of the randomness becomes
    this repository's problem.

    Neither equality nor a value-derived repr is defined: a
    derived equality over a DEK is a comparison oracle.
    """

    plaintext: DataKey
    wrapped: WrappedKey

    def __post_init__(self) -> None:
        if (
            type(self.plaintext) is not DataKey
            or len(self.plaintext) != DATA_KEY_BYTES
        ):
            raise KmsMisuse("A 32-byte data key is required")

        if not isinstance(self.wrapped, WrappedKey):
            raise KmsMisuse("A wrapped data key is required")

    def __repr__(self) -> str:
        return (
            "GeneratedDataKey("
            f"kek={self.wrapped.kek_ref!s}, "
            "plaintext=<redacted>"
            ")"
        )


@runtime_checkable
class WrappedKeyView(Protocol):
    """The shape of a stored wrapped DEK.

    Structural, so the persistence layer can satisfy it from a
    database row without this module importing the ORM and
    without a row having to be converted into a `WrappedKey`
    first. A row whose stored provider or algorithm is unknown
    would be refused by `WrappedKey.__post_init__`, and refusing
    it at the boundary instead is the backend's job.
    """

    @property
    def kek_provider(self) -> str: ...

    @property
    def kek_key_id(self) -> str: ...

    @property
    def kek_key_version(self) -> str: ...

    @property
    def algorithm(self) -> str: ...

    @property
    def blob(self) -> bytes: ...


@runtime_checkable
class DataKeySource(Protocol):
    """The capability to MINT a DEK. Provisioning only.

    Held by the operator path that provisions credentials. Has no
    unwrap, so a compromised provisioning path cannot read back a
    credential it did not just create.
    """

    @property
    def kek_ref(self) -> KekRef:
        """Which KEK new DEKs are wrapped under. Identifier only."""

    def generate_data_key(
        self,
        *,
        context: WrapContext,
    ) -> GeneratedDataKey:
        """Mint a DEK and return it with its wrapped copy.

        Raises `KmsUnavailable` and nothing else for every
        availability and configuration failure.
        """


@runtime_checkable
class DataKeyOpener(Protocol):
    """The capability to UNWRAP a DEK. Verification only.

    Held only by the webhook verifier process. Has no
    `generate_data_key`, so a compromised verifier cannot mint a
    credential whose secret it chose -- the same reason
    `SecretOpener` has no `seal`.
    """

    def unwrap_data_key(
        self,
        wrapped: WrappedKeyView,
        *,
        context: WrapContext,
    ) -> DataKey:
        """Recover a DEK, verifying its context binding.

        Raises one indistinguishable error for a wrong KEK, a
        tampered blob and a mismatched context. Distinguishing
        them is an oracle.

        Raises `KmsUnavailable` when the KMS could not answer at
        all, which a caller must treat as "refuse", never as
        "proceed without".
        """

    def can_unwrap(self, kek_ref: KekRef) -> bool:
        """Whether this opener holds the named KEK at all.

        For deciding whether a stored row is openable by this
        deployment, not for reporting why an unwrap failed.
        """


def require_data_key(value) -> DataKey:
    """Accept only an explicit `DataKey`.

    Raw `bytes` is refused on purpose, for the same reason
    `require_plaintext` refuses it: the wrapping is the caller
    stating that what they hold is key material, and that is
    precisely the judgement that gets made wrongly when the
    parameter is just `bytes`.
    """

    if type(value) is not DataKey:
        raise KmsMisuse(
            "A DataKey is required; wrap the value explicitly"
        )

    if len(value) != DATA_KEY_BYTES:
        raise KmsMisuse("A 32-byte data key is required")

    return value
