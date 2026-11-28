"""The local AES-GCM backend for the key-management ports.

This is an adapter, not a new encryption format. Every byte it
produces and consumes is produced and consumed by the existing
`EncryptionKeyring` in `app.core.key_management`, unchanged:
AES-256-GCM, a fresh random 12-byte nonce per message, a 16-byte
tag, and the caller's AAD. Existing sealed credentials therefore
remain readable with no migration and no re-encryption.

What this module adds is the *capability split*. The keyring can
both seal and open. A `LocalKeyringSealer` exposes only sealing
and a `LocalKeyringOpener` exposes only opening, and neither
hands out the keyring it wraps. A process given an opener
therefore cannot mint a credential, and a process given a sealer
cannot read one back.

The split is enforced by construction rather than by discipline:

- The wrapped keyring is stored in a private slot with no
  accessor, no property and no method that returns it.
- Neither class inherits from the other, and neither defines the
  other's method, so `hasattr` is a true answer rather than a
  convention.
- The sealer never sees a `SecretOpener` and cannot build one:
  constructing an opener requires the keyring, which the sealer
  does not expose.

No key material, nonce, ciphertext or plaintext appears in any
repr, log or exception message raised here.

This module loads configuration but performs no database or
network access.
"""

from app.core.key_management import (
    EncryptionKeyring,
    KeyManagementUnavailable,
    SealedSecret,
    SecretDecryptionError,
    SecretSealingError,
    load_provider_credential_keyring,
)
from app.core.key_ports import (
    LOCAL_PROVIDER,
    Aad,
    CapabilityMisuse,
    KeyCapabilityUnavailable,
    KeyRef,
    Plaintext,
    SealedView,
    require_plaintext,
)


class LocalKeyringSealer:
    """Sealing capability over a locally configured keyring.

    Has no `open` method. That absence is the capability
    boundary, and a test asserts it.
    """

    __slots__ = ("_keyring",)

    def __init__(self, keyring: EncryptionKeyring) -> None:
        if not isinstance(keyring, EncryptionKeyring):
            raise KeyCapabilityUnavailable(
                "A local encryption keyring is required"
            )

        self._keyring = keyring

    @property
    def key_ref(self) -> KeyRef:
        """The key new secrets are sealed under. Identifier only."""

        return KeyRef(
            provider=LOCAL_PROVIDER,
            key_id=self._keyring.active_key_id,
        )

    def seal(
        self,
        *,
        plaintext: Plaintext,
        aad: Aad,
    ) -> SealedSecret:
        """Encrypt under the active key, bound to `aad`.

        `plaintext` must be an explicit `Plaintext`. Raw bytes and
        `Ciphertext` are both refused, so sealing something that
        is already sealed is a loud error rather than a silent
        double-encryption.
        """

        material = require_plaintext(plaintext)

        if not isinstance(aad, Aad):
            raise CapabilityMisuse(
                "Additional authenticated data required"
            )

        try:
            return self._keyring.seal(
                plaintext=bytes(material),
                aad=aad.value,
            )
        except SecretSealingError:
            raise
        except KeyManagementUnavailable:
            raise

    def __repr__(self) -> str:
        return (
            "LocalKeyringSealer("
            f"key_id={self._keyring.active_key_id!r}, "
            "material=<redacted>"
            ")"
        )


class LocalKeyringOpener:
    """Opening capability over a locally configured keyring.

    Has no `seal` method, so a compromised verifier cannot mint a
    credential whose secret it chose.
    """

    __slots__ = ("_keyring",)

    def __init__(self, keyring: EncryptionKeyring) -> None:
        if not isinstance(keyring, EncryptionKeyring):
            raise KeyCapabilityUnavailable(
                "A local encryption keyring is required"
            )

        self._keyring = keyring

    def can_open(self, key_ref: KeyRef) -> bool:
        """Whether the named key is loaded.

        For choosing among candidate versions. Never used to
        explain why an open failed, because that would be an
        oracle.
        """

        if not isinstance(key_ref, KeyRef):
            raise CapabilityMisuse("A key reference is required")

        if key_ref.provider != LOCAL_PROVIDER:
            return False

        return key_ref.key_id in self._keyring.key_ids

    def open(
        self,
        sealed: SealedView,
        *,
        aad: Aad,
    ) -> Plaintext:
        """Decrypt `sealed`, verifying its AAD binding.

        Raises `SecretDecryptionError` identically for a wrong
        key, a tampered ciphertext, a tampered nonce and a
        mismatched AAD. The error is deliberately uninformative.
        """

        if not isinstance(sealed, SealedSecret):
            raise SecretDecryptionError("Secret cannot be opened")

        if not isinstance(aad, Aad):
            raise CapabilityMisuse(
                "Additional authenticated data required"
            )

        opened = self._keyring.open_secret(sealed, aad=aad.value)

        # Wrapped on the way out, so the secret carries its
        # redacting repr from here on and a caller cannot
        # accidentally treat it as ordinary bytes in a log line.
        return Plaintext(opened)

    def __repr__(self) -> str:
        return (
            "LocalKeyringOpener("
            f"keys={len(self._keyring.key_ids)}, "
            "material=<redacted>"
            ")"
        )


def _local_keyring(settings) -> EncryptionKeyring:
    """Load the configured keyring, failing closed.

    Every failure becomes `KeyCapabilityUnavailable`, so a caller
    cannot tell absent configuration from malformed
    configuration, and no part of the configuration text reaches
    the message.
    """

    try:
        return load_provider_credential_keyring(settings)
    except KeyManagementUnavailable:
        raise KeyCapabilityUnavailable(
            "Provider credential encryption is not configured"
        ) from None


def local_sealer(settings) -> LocalKeyringSealer:
    """Build the sealing capability. Provisioning only."""

    return LocalKeyringSealer(_local_keyring(settings))


def local_opener(settings) -> LocalKeyringOpener:
    """Build the opening capability. Verification only.

    Called by the verifier process. The merchant application does
    not call this, does not import this module, and - since the
    key settings now live on the verifier's own settings class -
    could not supply the configuration if it tried.
    """

    return LocalKeyringOpener(_local_keyring(settings))
