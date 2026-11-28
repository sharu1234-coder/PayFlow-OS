"""A local key-management backend for development and CI.

Implements `app.core.kms_ports` with key-encryption keys held in
the verifier process's own configuration. It exists so that
development, the offline test suite and CI require **no paid
service and no cloud account**, which is one of ADR 0002's
acceptance criteria rather than a convenience.

What this backend is and is not:

- It **is** a faithful implementation of the envelope *shape*. A
  DEK is minted per secret, wrapped under a KEK, and the wrapped
  blob is what persists. Swapping in a hosted backend changes
  which object is constructed at startup and nothing else: no
  schema change, no re-wrapping, no application code.
- It is **not** a security equivalent of a hosted KMS, and the
  difference is the entire point of ADR 0002. The KEK is a
  configuration value, so a backup plus a configuration snapshot
  still recovers every DEK and therefore every signing secret.
  A hosted KEK cannot be read out of the process at all.
  `custody_note()` returns that sentence so a readiness
  response or a report cannot describe this backend as more than
  it is.

Two controls here are not obvious and are deliberate.

**No fallback, anywhere.** Absent or malformed KEK configuration
raises `KmsUnavailable`. There is no default KEK, no
development-only KEK, no "derive one from another secret" and no
plaintext path. A fallback would reinstate every threat the
envelope layer removes, and it would be reachable by exactly the
attacker the design exists to stop. A test asserts the absence by
inspecting this module's source, because the honest statement is
not "we did not add one" but "adding one would fail the build".

**A KEK may not be a data key.** `assert_distinct_key_custody`
refuses a deployment whose KEK material is also loaded as a
legacy direct-encryption key. If the two were the same bytes, the
envelope layer would wrap each DEK under a key the legacy
configuration already exposes, and the layer would buy nothing
while appearing to.

This module reads configuration. It performs no database, network
or filesystem access.
"""

import logging
import secrets
from typing import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core import metrics
from app.core.key_management import (
    GCM_TAG_BYTES,
    KEY_BYTES,
    NONCE_BYTES,
    EncryptionKeyring,
    SecretDecryptionError,
    decode_key_material,
    is_key_identifier,
)
from app.core.kms_ports import (
    DATA_KEY_BYTES,
    LOCAL_KMS_PROVIDER,
    LOCAL_WRAP_ALGORITHM,
    DataKey,
    GeneratedDataKey,
    KekRef,
    KmsMisuse,
    KmsUnavailable,
    WrapContext,
    WrappedKey,
    WrappedKeyView,
)
from app.core.observability import log_event


logger = logging.getLogger("payflow.kms.local")

# The local wrapped blob: a fresh 12-byte nonce, then AES-256-GCM
# over the 32-byte DEK, then the 16-byte tag. Opaque to everything
# above `kms_ports`, which is why the layout is defined here and
# nowhere else.
WRAPPED_BLOB_BYTES = NONCE_BYTES + DATA_KEY_BYTES + GCM_TAG_BYTES


class LocalKekRing:
    """An immutable, non-exporting set of key-encryption keys.

    Deliberately **not** an `EncryptionKeyring`. That class can
    encrypt arbitrary data up to 512 bytes; this one accepts a
    32-byte data key and nothing else. Reusing the data-key class
    for the key-encrypting key is how a KEK quietly becomes
    something a caller hands a payload to, and after that the
    envelope layer is a naming convention.

    Several identifiers may be loaded at once so that a rotation
    can unwrap DEKs sealed under a previous KEK while wrapping
    new DEKs under the active one. That is the property that
    makes rotation cost nothing: no row is rewritten.
    """

    __slots__ = ("_keys", "_active_kek_id")

    def __init__(
        self,
        keys: Mapping[str, bytes],
        active_kek_id: str,
    ) -> None:
        if not isinstance(keys, Mapping) or not keys:
            raise KmsUnavailable(
                "No key-encryption keys are configured"
            )

        validated: dict[str, bytes] = {}
        seen_material: set[bytes] = set()

        for kek_id, material in keys.items():
            if not is_key_identifier(kek_id):
                raise KmsUnavailable(
                    "Invalid key-encryption key identifier"
                )

            if (
                type(material) is not bytes
                or len(material) != KEY_BYTES
            ):
                raise KmsUnavailable(
                    "Key-encryption keys must be 32 raw bytes"
                )

            if not any(material):
                raise KmsUnavailable(
                    "Refusing an all-zero key-encryption key"
                )

            if material in seen_material:
                raise KmsUnavailable(
                    "Duplicate key-encryption key material"
                )

            seen_material.add(material)
            validated[kek_id] = material

        if active_kek_id not in validated:
            raise KmsUnavailable(
                "Active key-encryption key is not loaded"
            )

        self._keys = validated
        self._active_kek_id = active_kek_id

    @property
    def active_kek_id(self) -> str:
        return self._active_kek_id

    @property
    def kek_ids(self) -> frozenset[str]:
        return frozenset(self._keys)

    def _material(self, kek_id: str) -> bytes:
        material = self._keys.get(kek_id)

        if material is None:
            # Not an availability failure: the KMS answered, and
            # the answer is that this deployment does not hold
            # that key. Reported as a decryption failure so that
            # it is indistinguishable from a tampered blob.
            raise SecretDecryptionError(
                "Data key cannot be unwrapped"
            )

        return material

    def __repr__(self) -> str:
        return (
            "LocalKekRing("
            f"keks={len(self._keys)}, "
            f"active_kek_id={self._active_kek_id!r}, "
            "material=<redacted>"
            ")"
        )


class LocalDataKeySource:
    """The DEK-minting capability. Provisioning only.

    Has no `unwrap_data_key`. That absence is the capability
    boundary and a test asserts it: `hasattr` is a true answer
    here rather than a convention, because neither class inherits
    from the other and neither defines the other's method.
    """

    __slots__ = ("_ring",)

    def __init__(self, ring: LocalKekRing) -> None:
        if not isinstance(ring, LocalKekRing):
            raise KmsUnavailable(
                "A local key-encryption keyring is required"
            )

        self._ring = ring

    @property
    def kek_ref(self) -> KekRef:
        """The KEK new DEKs are wrapped under. Identifier only.

        `key_version` is empty for this backend: a local
        rotation is a new identifier, so the identifier *is* the
        version. A hosted backend reports the version its API
        returned.
        """

        return KekRef(
            provider=LOCAL_KMS_PROVIDER,
            key_id=self._ring.active_kek_id,
            key_version="",
        )

    def generate_data_key(
        self,
        *,
        context: WrapContext,
    ) -> GeneratedDataKey:
        """Mint a DEK and wrap it under the active KEK.

        The DEK is generated here rather than being supplied by
        the caller, matching `GenerateDataKey` on a hosted KMS.
        It is bound to `context`, so a wrapped DEK copied into
        another tenant's row cannot be unwrapped -- the outer
        layer refuses before the inner layer is even reached.
        """

        if not isinstance(context, WrapContext):
            raise KmsMisuse("A wrap context is required")

        kek_id = self._ring.active_kek_id
        material = self._ring._material(kek_id)

        data_key = secrets.token_bytes(DATA_KEY_BYTES)
        nonce = secrets.token_bytes(NONCE_BYTES)

        try:
            blob = nonce + AESGCM(material).encrypt(
                nonce,
                data_key,
                context.canonical_bytes(),
            )

        except Exception:
            _audit("generate", "unavailable")

            raise KmsUnavailable(
                "A data key could not be generated"
            ) from None

        wrapped = WrappedKey(
            kek_ref=self.kek_ref,
            algorithm=LOCAL_WRAP_ALGORITHM,
            blob=blob,
        )

        _audit("generate", "ok")

        return GeneratedDataKey(
            plaintext=DataKey(data_key),
            wrapped=wrapped,
        )

    def __repr__(self) -> str:
        return (
            "LocalDataKeySource("
            f"active_kek_id={self._ring.active_kek_id!r}, "
            "material=<redacted>"
            ")"
        )


class LocalDataKeyOpener:
    """The DEK-unwrapping capability. Verification only.

    Has no `generate_data_key`, so a compromised verifier cannot
    mint a credential whose secret it chose.
    """

    __slots__ = ("_ring",)

    def __init__(self, ring: LocalKekRing) -> None:
        if not isinstance(ring, LocalKekRing):
            raise KmsUnavailable(
                "A local key-encryption keyring is required"
            )

        self._ring = ring

    def can_unwrap(self, kek_ref: KekRef) -> bool:
        """Whether the named KEK is loaded.

        For deciding whether a stored row is openable by this
        deployment at all. Never used to explain why an unwrap
        failed, because that would be an oracle.
        """

        if not isinstance(kek_ref, KekRef):
            raise KmsMisuse("A KEK reference is required")

        if kek_ref.provider != LOCAL_KMS_PROVIDER:
            return False

        return kek_ref.key_id in self._ring.kek_ids

    def unwrap_data_key(
        self,
        wrapped: WrappedKeyView,
        *,
        context: WrapContext,
    ) -> DataKey:
        """Recover a DEK, verifying its context binding.

        Raises `SecretDecryptionError` identically for a KEK this
        deployment does not hold, a tampered blob, a tampered
        nonce and a mismatched context. The error is deliberately
        uninformative: distinguishing those cases would let a
        caller probe which tenant a blob belongs to.
        """

        if not isinstance(context, WrapContext):
            raise KmsMisuse("A wrap context is required")

        if not isinstance(wrapped, WrappedKey):
            # Rows are converted by
            # `envelope.wrapped_key_from_row`, which validates
            # the stored provider, algorithm and length. Anything
            # else reaching here is a programming error.
            raise KmsMisuse("A wrapped data key is required")

        if (
            wrapped.kek_ref.provider != LOCAL_KMS_PROVIDER
            or wrapped.algorithm != LOCAL_WRAP_ALGORITHM
        ):
            _audit("unwrap", "refused")

            raise SecretDecryptionError(
                "Data key cannot be unwrapped"
            )

        if len(wrapped.blob) != WRAPPED_BLOB_BYTES:
            _audit("unwrap", "refused")

            raise SecretDecryptionError(
                "Data key cannot be unwrapped"
            )

        try:
            material = self._ring._material(
                wrapped.kek_ref.key_id
            )

        except SecretDecryptionError:
            _audit("unwrap", "refused")

            raise

        nonce = wrapped.blob[:NONCE_BYTES]
        body = wrapped.blob[NONCE_BYTES:]

        try:
            data_key = AESGCM(material).decrypt(
                nonce,
                body,
                context.canonical_bytes(),
            )

        except InvalidTag:
            _audit("unwrap", "refused")

            raise SecretDecryptionError(
                "Data key cannot be unwrapped"
            ) from None

        if len(data_key) != DATA_KEY_BYTES:
            # Unreachable for a blob this backend wrote, since
            # the length is fixed. Checked anyway: a 16-byte
            # "DEK" accepted here would silently weaken every
            # inner layer.
            _audit("unwrap", "refused")

            raise SecretDecryptionError(
                "Data key cannot be unwrapped"
            )

        _audit("unwrap", "ok")

        return DataKey(data_key)

    def __repr__(self) -> str:
        return (
            "LocalDataKeyOpener("
            f"keks={len(self._ring.kek_ids)}, "
            "material=<redacted>"
            ")"
        )


def _audit(operation: str, outcome: str) -> None:
    """Record one KEK operation.

    Metrics plus one structured record, with no identifier of any
    kind. That is a real limitation of this backend, not a
    privacy choice: a per-credential decrypt trail is what a
    hosted KMS's audit log provides, and this backend has no
    equivalent. Recording a tenant or credential identifier here
    would produce something that looks like that trail without
    being one -- and attacker-driven, since an unauthenticated
    delivery reaches this code before any signature is checked.
    """

    metrics.PROVIDER_KEK_OPERATIONS.increment(
        provider="local",
        operation=operation,
        outcome=outcome,
    )

    log_event(
        logger,
        "kek operation",
        level=logging.INFO if outcome == "ok" else logging.WARNING,
        kms_provider="local",
        kek_operation=operation,
        outcome=outcome,
    )


def custody_note() -> str:
    """One sentence describing this backend's custody model.

    Returned to a report or a readiness response so that no
    document can describe the local backend as equivalent to a
    hosted KMS by omission.
    """

    return (
        "Key-encryption keys are held in this process's "
        "configuration, so a database backup plus a "
        "configuration snapshot still recovers every data key. "
        "This backend is for development and CI only."
    )


def parse_kek_ring(
    configured_keks: str,
    active_kek_id: str,
) -> LocalKekRing:
    """Build a KEK ring from a trusted configuration string.

    The format matches the legacy keyring's so that an operator
    has one thing to learn:

        kek_id:base64url_32_bytes[,kek_id:base64url_32_bytes]

    No part of the configuration string is echoed into any
    exception message.
    """

    if type(configured_keks) is not str or not configured_keks:
        raise KmsUnavailable(
            "No key-encryption keys are configured"
        )

    if not is_key_identifier(active_kek_id):
        raise KmsUnavailable(
            "Invalid active key-encryption key identifier"
        )

    keks: dict[str, bytes] = {}

    for entry in configured_keks.split(","):
        entry = entry.strip()

        if not entry:
            continue

        kek_id, separator, encoded = entry.partition(":")

        if not separator:
            raise KmsUnavailable(
                "Malformed key-encryption key entry"
            )

        kek_id = kek_id.strip()

        if kek_id in keks:
            raise KmsUnavailable(
                "Duplicate key-encryption key identifier"
            )

        try:
            keks[kek_id] = decode_key_material(encoded.strip())

        except Exception:
            # The legacy decoder raises its own exception type.
            # Converted here so that every failure out of this
            # module is one the caller must treat as "refuse".
            raise KmsUnavailable(
                "Key-encryption keys must be 43 base64url "
                "characters decoding to 32 bytes"
            ) from None

    return LocalKekRing(keks, active_kek_id)


def assert_distinct_key_custody(
    ring: LocalKekRing,
    legacy: EncryptionKeyring | None,
) -> None:
    """Refuse a KEK that is also a legacy data-encryption key.

    The envelope layer's value is that the key which opens a DEK
    is not the key the legacy configuration already exposes. If
    the same bytes serve as both, every wrapped DEK is openable
    with a value an operator already has in the old variable, and
    the layer buys nothing while appearing to.

    Compared by material rather than by identifier, because the
    identifiers are independent namespaces and a copy-paste into
    the new variable would keep neither.

    `legacy` may be None: a deployment past the dual-read window
    holds no legacy keys at all, which is the end state.
    """

    if not isinstance(ring, LocalKekRing):
        raise KmsUnavailable(
            "A local key-encryption keyring is required"
        )

    if legacy is None:
        return

    if not isinstance(legacy, EncryptionKeyring):
        raise KmsUnavailable("Invalid legacy keyring")

    # Probed by behaviour, so that neither object has to grow
    # an accessor that returns key material -- adding one for a
    # safety check would be a worse outcome than the check. Two
    # keys are the same bytes if and only if a message sealed
    # under one opens under the other, so sealing a fixed probe
    # under each legacy key and attempting to open it with each
    # KEK is decisive. The probe is a constant, so nothing
    # secret is involved on either side.
    probe = b"\x00" * DATA_KEY_BYTES
    aad = b"payflow.key_custody_probe.v1"

    for key_id in sorted(legacy.key_ids):
        sealed = legacy.seal(
            plaintext=probe,
            aad=aad,
            key_id=key_id,
        )

        for kek_id in sorted(ring.kek_ids):
            material = ring._material(kek_id)

            try:
                AESGCM(material).decrypt(
                    sealed.nonce,
                    sealed.ciphertext,
                    aad,
                )

            except InvalidTag:
                continue

            raise KmsUnavailable(
                "A key-encryption key must not also be a "
                "legacy data-encryption key"
            )
