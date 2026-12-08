"""Envelope encryption for server-held secrets.

This module is the ONLY approved place where secret material is
encrypted or decrypted. It exists so that a secret-bearing column
can never be read as plaintext by an ordinary database SELECT.

Design rules enforced here:

- Key material is loaded once from trusted server configuration and
  is never returned by any public method. Sealing and opening are
  methods ON the keyring, so the raw bytes never leave this object.
- Every ciphertext is bound to additional authenticated data (AAD)
  supplied by the caller. A ciphertext moved to a different tenant,
  provider account or version therefore fails to open.
- No value derived from secret material, and no part of the raw
  configuration string, ever appears in an exception message or a
  repr. Tests assert this.
- Absent or malformed configuration fails closed. There is no
  development fallback key, because a fallback key would silently
  turn encryption at rest into obfuscation at rest.

This module performs no database, network or filesystem access.
"""

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass
from typing import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


KEY_BYTES = 32
NONCE_BYTES = 12
GCM_TAG_BYTES = 16

MAX_PLAINTEXT_BYTES = 512
MAX_CIPHERTEXT_BYTES = MAX_PLAINTEXT_BYTES + GCM_TAG_BYTES

ENCODED_KEY_CHARS = 43

_KEY_ID_PATTERN = re.compile(
    r"[a-z0-9][a-z0-9_-]{2,63}\Z",
    flags=re.ASCII,
)


def is_key_identifier(value) -> bool:
    """Whether `value` is a well-formed short key identifier.

    Shared with the local KMS backend so that a KEK identifier
    and a legacy key identifier have one definition. A hosted
    KMS key name is NOT this shape -- that is the whole reason
    the envelope scheme stores its key reference in its own
    column rather than reusing `key_id`.
    """

    return (
        type(value) is str
        and _KEY_ID_PATTERN.fullmatch(value) is not None
    )

_ENCODED_KEY_PATTERN = re.compile(
    r"[A-Za-z0-9_-]{43}\Z",
    flags=re.ASCII,
)

_HEX_DIGEST_PATTERN = re.compile(
    r"[0-9a-f]{64}\Z",
    flags=re.ASCII,
)


class KeyManagementUnavailable(RuntimeError):
    """Encryption keys are not configured. Fail closed."""


class SecretSealingError(RuntimeError):
    """Sanitized sealing failure."""


class SecretDecryptionError(RuntimeError):
    """Sanitized opening failure.

    This is raised for a wrong key, a tampered ciphertext and a
    mismatched AAD alike. The caller is never told which, because
    distinguishing them is an oracle.
    """


def aad_digest(aad: bytes) -> str:
    """Diagnostic digest of additional authenticated data.

    The digest is stored alongside a ciphertext so an operator can
    tell a misbinding from a corrupt ciphertext without holding a
    key. It is a diagnostic value and never an authorization input.
    """

    if type(aad) is not bytes or not aad:
        raise ValueError("Additional authenticated data required")

    return hashlib.sha256(aad).hexdigest()


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class SealedSecret:
    """An AEAD ciphertext and the metadata needed to open it.

    This object holds no plaintext. It is still treated as
    sensitive, so neither repr nor equality is derived from its
    bytes: a repr could reach a log and a derived equality could
    become a comparison oracle.
    """

    key_id: str
    nonce: bytes
    ciphertext: bytes
    aad_sha256: str

    def __post_init__(self) -> None:
        if (
            type(self.key_id) is not str
            or _KEY_ID_PATTERN.fullmatch(self.key_id) is None
        ):
            raise ValueError("Invalid encryption key identifier")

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
            or _HEX_DIGEST_PATTERN.fullmatch(self.aad_sha256)
            is None
        ):
            raise ValueError("Invalid sealed secret AAD digest")

    def __repr__(self) -> str:
        return (
            "SealedSecret("
            f"key_id={self.key_id!r}, "
            f"ciphertext_bytes={len(self.ciphertext)}, "
            "nonce=<redacted>, "
            "material=<redacted>"
            ")"
        )


class EncryptionKeyring:
    """An immutable, non-exporting set of key-encryption keys.

    Several key identifiers may be loaded at once so that a key
    rotation can open secrets sealed under a previous key while
    sealing new secrets under the active one.
    """

    __slots__ = ("_keys", "_active_key_id")

    def __init__(
        self,
        keys: Mapping[str, bytes],
        active_key_id: str,
    ) -> None:
        if not isinstance(keys, Mapping) or not keys:
            raise KeyManagementUnavailable(
                "No encryption keys are configured"
            )

        validated: dict[str, bytes] = {}
        seen_material: set[bytes] = set()

        for key_id, material in keys.items():
            if (
                type(key_id) is not str
                or _KEY_ID_PATTERN.fullmatch(key_id) is None
            ):
                raise KeyManagementUnavailable(
                    "Invalid encryption key identifier"
                )

            if (
                type(material) is not bytes
                or len(material) != KEY_BYTES
            ):
                raise KeyManagementUnavailable(
                    "Encryption keys must be 32 raw bytes"
                )

            if not any(material):
                raise KeyManagementUnavailable(
                    "Refusing an all-zero encryption key"
                )

            if material in seen_material:
                raise KeyManagementUnavailable(
                    "Duplicate encryption key material"
                )

            seen_material.add(material)
            validated[key_id] = material

        if active_key_id not in validated:
            raise KeyManagementUnavailable(
                "Active encryption key is not loaded"
            )

        self._keys = validated
        self._active_key_id = active_key_id

    @property
    def active_key_id(self) -> str:
        return self._active_key_id

    @property
    def key_ids(self) -> frozenset[str]:
        return frozenset(self._keys)

    def seal(
        self,
        *,
        plaintext: bytes,
        aad: bytes,
        key_id: str | None = None,
    ) -> SealedSecret:
        """Encrypt plaintext under the active or a named key."""

        if (
            type(plaintext) is not bytes
            or not 0 < len(plaintext) <= MAX_PLAINTEXT_BYTES
        ):
            raise SecretSealingError("Invalid secret length")

        if type(aad) is not bytes or not aad:
            raise SecretSealingError(
                "Additional authenticated data required"
            )

        chosen = (
            self._active_key_id if key_id is None else key_id
        )

        material = self._keys.get(chosen)

        if material is None:
            raise KeyManagementUnavailable(
                "Requested encryption key is not loaded"
            )

        # A fresh random 96-bit nonce per message. Credential
        # sealing volume is far below the birthday bound for
        # random GCM nonces under a single key.
        nonce = secrets.token_bytes(NONCE_BYTES)

        ciphertext = AESGCM(material).encrypt(
            nonce,
            plaintext,
            aad,
        )

        return SealedSecret(
            key_id=chosen,
            nonce=nonce,
            ciphertext=ciphertext,
            aad_sha256=aad_digest(aad),
        )

    def open_secret(
        self,
        sealed: SealedSecret,
        *,
        aad: bytes,
    ) -> bytes:
        """Decrypt a sealed secret, verifying its AAD binding."""

        if not isinstance(sealed, SealedSecret):
            raise SecretDecryptionError("Invalid sealed secret")

        if type(aad) is not bytes or not aad:
            raise SecretDecryptionError(
                "Additional authenticated data required"
            )

        material = self._keys.get(sealed.key_id)

        if material is None:
            raise SecretDecryptionError(
                "Secret cannot be opened"
            )

        try:
            return AESGCM(material).decrypt(
                sealed.nonce,
                sealed.ciphertext,
                aad,
            )
        except InvalidTag:
            # Deliberately indistinguishable: wrong key,
            # tampered ciphertext and misbound AAD all land here.
            raise SecretDecryptionError(
                "Secret cannot be opened"
            ) from None

    def __repr__(self) -> str:
        return (
            "EncryptionKeyring("
            f"keys={len(self._keys)}, "
            f"active_key_id={self._active_key_id!r}, "
            "material=<redacted>"
            ")"
        )


def decode_key_material(encoded: str) -> bytes:
    """Decode one base64url-encoded 32-byte key.

    Public because the local KMS backend in
    `app.core.local_kms_backend` parses key-encryption keys from
    the same configuration shape. Two decoders would mean two
    sets of accepted strings, and a key that loads under one and
    not the other is a deployment that starts in one process and
    fails closed in another.

    No part of `encoded` reaches any exception message.
    """

    if (
        type(encoded) is not str
        or _ENCODED_KEY_PATTERN.fullmatch(encoded) is None
    ):
        raise KeyManagementUnavailable(
            "Encryption keys must be 43 base64url characters"
        )

    try:
        material = base64.urlsafe_b64decode(encoded + "=")
    except (ValueError, TypeError):
        raise KeyManagementUnavailable(
            "Encryption key is not valid base64url"
        ) from None

    if len(material) != KEY_BYTES:
        raise KeyManagementUnavailable(
            "Encryption keys must decode to 32 bytes"
        )

    return material


def parse_keyring(
    configured_keys: str,
    active_key_id: str,
) -> EncryptionKeyring:
    """Build a keyring from a trusted configuration string.

    The expected format is a comma-separated list of entries:

        key_id:base64url_32_bytes

    No part of the configuration string is echoed into any
    exception message.
    """

    if type(configured_keys) is not str or not configured_keys:
        raise KeyManagementUnavailable(
            "No encryption keys are configured"
        )

    if (
        type(active_key_id) is not str
        or _KEY_ID_PATTERN.fullmatch(active_key_id) is None
    ):
        raise KeyManagementUnavailable(
            "Invalid active encryption key identifier"
        )

    keys: dict[str, bytes] = {}

    for entry in configured_keys.split(","):
        entry = entry.strip()

        if not entry:
            continue

        key_id, separator, encoded = entry.partition(":")

        if not separator:
            raise KeyManagementUnavailable(
                "Malformed encryption key entry"
            )

        key_id = key_id.strip()

        if key_id in keys:
            raise KeyManagementUnavailable(
                "Duplicate encryption key identifier"
            )

        keys[key_id] = decode_key_material(encoded.strip())

    return EncryptionKeyring(keys, active_key_id)


def load_provider_credential_keyring(settings) -> EncryptionKeyring:
    """Load the provider-credential keyring from settings.

    Fails closed when the deployment has not provisioned keys.
    """

    configured = getattr(
        settings,
        "provider_credential_encryption_keys",
        None,
    )

    active = getattr(
        settings,
        "provider_credential_active_key_id",
        None,
    )

    if configured is None or active is None:
        raise KeyManagementUnavailable(
            "Provider credential encryption is not configured"
        )

    try:
        revealed = configured.get_secret_value()
    except AttributeError:
        raise KeyManagementUnavailable(
            "Provider credential keys must be a secret value"
        ) from None

    return parse_keyring(revealed, active)
