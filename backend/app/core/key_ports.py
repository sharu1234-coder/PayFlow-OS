"""Provider-neutral key-management capabilities.

Pure types and protocols. This module performs no cryptography,
no I/O and no configuration loading, and it imports nothing from
the rest of the application. A backend implements the protocols;
this file decides what a backend is permitted to be asked.

The point of this module is that four confusions are made
*unrepresentable* rather than merely discouraged:

1. Encryption versus decryption. `SecretSealer` and
   `SecretOpener` are separate protocols with no shared method
   and no inheritance between them. A process handed an opener
   has no `seal`; a process handed a sealer has no `open`. The
   merchant application is handed neither.

2. Key identifiers versus key material. `KeyRef` carries two
   strings and can carry nothing else - its `__slots__` admit no
   byte field, and it is frozen. There is no accessor for
   material because no backend puts material in it. In a future
   KMS backend, material never enters the process at all.

3. Ciphertext versus plaintext. `Plaintext` and `Ciphertext` are
   distinct `bytes` subclasses, and the local backend checks the
   *exact* type at runtime rather than accepting anything
   bytes-like. Handing a `Ciphertext` to a parameter that wants
   `Plaintext` raises instead of silently sealing a ciphertext a
   second time - or, worse, storing a plaintext as if sealed.

4. Credential provisioning versus credential verification.
   Provisioning needs a sealer; verification needs an opener. A
   process that can only verify cannot mint a credential, and a
   process that can only provision cannot read one back.

Nothing here is secret, with one exception noted on `Plaintext`.
"""

from dataclasses import dataclass
from typing import Protocol, runtime_checkable


# Backends this interface is designed to admit. Only "local" is
# implemented in this phase; the rest are named so that a KeyRef
# from a future backend is recognisable rather than opaque.
LOCAL_PROVIDER = "local"

KNOWN_PROVIDERS = frozenset({
    LOCAL_PROVIDER,
    "aws-kms",
    "gcp-kms",
    "openbao",
})


class KeyCapabilityUnavailable(RuntimeError):
    """The requested capability is not configured. Fail closed.

    Raised when a sealer or opener cannot be constructed at all:
    absent configuration, malformed configuration, or a backend
    that is unreachable. Never carries configuration text, a
    connection string or any part of a key.
    """


class CapabilityMisuse(TypeError):
    """A capability was called with the wrong kind of value.

    Distinct from a cryptographic failure. This means the caller
    passed a ciphertext where a plaintext was wanted, or raw
    bytes where an explicit wrapper was required. It is a
    programming error, surfaced loudly rather than coerced.
    """


class Plaintext(bytes):
    """Secret material in the clear.

    The only secret-bearing type in this module. It exists so
    that "this value must never be logged, stored or returned by
    an API" is a property of the type rather than a convention,
    and so that a reviewer can grep for it.

    `__repr__` is redacted because a plain `bytes` repr of a
    signing secret in a traceback is an exfiltration path.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return f"Plaintext(<redacted, {len(self)} bytes>)"


class Ciphertext(bytes):
    """Sealed bytes. Safe at rest, not safe to treat as a secret.

    Distinct from `Plaintext` so the two cannot be swapped. Its
    repr reports only a length: ciphertext is not secret, but a
    full hex dump in a log is noise that invites someone to try
    offline attacks against it.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return f"Ciphertext(<{len(self)} bytes>)"


@dataclass(frozen=True, slots=True)
class KeyRef:
    """An identifier for a key. Never the key itself.

    Safe to log, store, compare and return from an API. The
    `__slots__` of this dataclass are exactly two strings, so
    there is nowhere for material to live even by accident, and
    `frozen=True` stops anything being attached later.

    `key_id` is deliberately opaque to the application: for the
    local backend it is the configured identifier, and for a KMS
    backend it would be that provider's key name or ARN. Only the
    backend interprets it.
    """

    provider: str
    key_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.provider, str) or not self.provider:
            raise CapabilityMisuse("A key provider is required")

        if not isinstance(self.key_id, str) or not self.key_id:
            raise CapabilityMisuse("A key identifier is required")

    @property
    def is_local(self) -> bool:
        return self.provider == LOCAL_PROVIDER

    def __str__(self) -> str:
        return f"{self.provider}:{self.key_id}"


@dataclass(frozen=True, slots=True)
class Aad:
    """Additional authenticated data for one sealed secret.

    A named type rather than bare `bytes` for one reason: AAD
    must always be *rebuilt* from trusted rows, never read back
    from the `aad_sha256` column beside the ciphertext. Trusting
    the stored digest would reduce the binding to a
    self-attestation.

    Requiring callers to construct an `Aad` makes "where did this
    come from?" a reviewable question at every call site.

    Not secret. It contains tenant and endpoint identifiers, so
    it is not logged wholesale either; `digest` is the value to
    record.
    """

    value: bytes

    def __post_init__(self) -> None:
        if type(self.value) is not bytes or not self.value:
            raise CapabilityMisuse(
                "Additional authenticated data required"
            )

    def __repr__(self) -> str:
        return f"Aad(<{len(self.value)} bytes>)"


@runtime_checkable
class SealedView(Protocol):
    """The shape of a stored sealed secret.

    Structural rather than a concrete class, so this module does
    not import the cryptographic layer and a future storage
    format can satisfy it without changing these protocols.
    """

    @property
    def key_id(self) -> str: ...

    @property
    def nonce(self) -> bytes: ...

    @property
    def ciphertext(self) -> bytes: ...

    @property
    def aad_sha256(self) -> str: ...


@runtime_checkable
class SecretSealer(Protocol):
    """The capability to ENCRYPT. Provisioning only.

    Held by the out-of-band operator path that mints credentials.
    Deliberately has no `open`: an implementation that offered
    both would make the split decorative.
    """

    @property
    def key_ref(self) -> KeyRef:
        """Which key this sealer writes under. Identifier only."""

    def seal(
        self,
        *,
        plaintext: Plaintext,
        aad: Aad,
    ) -> SealedView:
        """Encrypt `plaintext`, bound to `aad`."""


@runtime_checkable
class SecretOpener(Protocol):
    """The capability to DECRYPT. Verification only.

    Held only by the webhook verifier process. Deliberately has
    no `seal`, so a compromised verifier cannot mint a credential
    whose secret it chose.
    """

    def open(
        self,
        sealed: SealedView,
        *,
        aad: Aad,
    ) -> Plaintext:
        """Decrypt `sealed`, verifying its `aad` binding.

        Raises one indistinguishable error for a wrong key, a
        tampered ciphertext and a mismatched AAD. Distinguishing
        them is an oracle.
        """

    def can_open(self, key_ref: KeyRef) -> bool:
        """Whether this opener holds the named key at all.

        For deciding whether to try a candidate, not for
        reporting why an open failed.
        """


def require_plaintext(value) -> Plaintext:
    """Accept only an explicit `Plaintext`.

    Raw `bytes` is refused on purpose. The wrapping is the point:
    it forces the caller to have decided that what they hold is
    secret material, which is exactly the decision that gets made
    wrongly when the parameter is just `bytes`.
    """

    if type(value) is not Plaintext:
        raise CapabilityMisuse(
            "Plaintext is required; wrap the value explicitly"
        )

    return value


def require_ciphertext(value) -> Ciphertext:
    """Accept only an explicit `Ciphertext`."""

    if type(value) is not Ciphertext:
        raise CapabilityMisuse(
            "Ciphertext is required; wrap the value explicitly"
        )

    return value
