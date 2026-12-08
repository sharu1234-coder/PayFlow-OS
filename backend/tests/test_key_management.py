"""Envelope encryption contract tests.

Offline. No database, no network, no configuration files.

These tests exist to pin four properties that the rest of the
credential design depends on:

1. A sealed secret cannot be opened without the right key AND the
   right additional authenticated data.
2. Key material never escapes the keyring, including through
   repr, equality or any public accessor.
3. No exception message carries key material or any part of the
   raw configuration string.
4. Absent or malformed configuration fails closed, with no
   development fallback key.
"""

import base64
import re

import pytest

from app.core.key_management import (
    GCM_TAG_BYTES,
    KEY_BYTES,
    MAX_PLAINTEXT_BYTES,
    NONCE_BYTES,
    EncryptionKeyring,
    KeyManagementUnavailable,
    SealedSecret,
    SecretDecryptionError,
    SecretSealingError,
    aad_digest,
    load_provider_credential_keyring,
    parse_keyring,
)


AAD = b"test.domain\x1ftenant-a\x1f1\x1f"
OTHER_AAD = b"test.domain\x1ftenant-b\x1f1\x1f"

SECRET = b"\x11" * 32


def material(seed: int) -> bytes:
    """Distinct, non-zero 32-byte key material."""
    return bytes([(seed + index) % 255 + 1 for index in range(32)])


def encoded(seed: int) -> str:
    return (
        base64.urlsafe_b64encode(material(seed))
        .decode("ascii")
        .rstrip("=")
    )


def keyring(active: str = "primary", extra: bool = False):
    keys = {"primary": material(1)}

    if extra:
        keys["secondary"] = material(90)

    return EncryptionKeyring(keys, active)


# --- A. Round trip and binding -----------------------------------


def test_seal_then_open_returns_the_plaintext():
    ring = keyring()

    sealed = ring.seal(plaintext=SECRET, aad=AAD)

    assert ring.open_secret(sealed, aad=AAD) == SECRET


def test_sealing_is_randomized():
    ring = keyring()

    first = ring.seal(plaintext=SECRET, aad=AAD)
    second = ring.seal(plaintext=SECRET, aad=AAD)

    # A fresh nonce per message, so identical plaintext under
    # identical AAD must not produce identical ciphertext.
    assert first.nonce != second.nonce
    assert first.ciphertext != second.ciphertext

    assert ring.open_secret(first, aad=AAD) == SECRET
    assert ring.open_secret(second, aad=AAD) == SECRET


def test_open_with_different_aad_fails():
    ring = keyring()

    sealed = ring.seal(plaintext=SECRET, aad=AAD)

    with pytest.raises(SecretDecryptionError):
        ring.open_secret(sealed, aad=OTHER_AAD)


def test_open_with_a_different_key_fails():
    sealing = EncryptionKeyring({"primary": material(1)}, "primary")

    sealed = sealing.seal(plaintext=SECRET, aad=AAD)

    # Same key identifier, different material: exactly the attack
    # of swapping a key file while keeping its name.
    opening = EncryptionKeyring(
        {"primary": material(200)},
        "primary",
    )

    with pytest.raises(SecretDecryptionError):
        opening.open_secret(sealed, aad=AAD)


def test_open_under_an_unloaded_key_id_fails():
    ring = keyring()

    sealed = ring.seal(plaintext=SECRET, aad=AAD)

    moved = SealedSecret(
        key_id="absent-key",
        nonce=sealed.nonce,
        ciphertext=sealed.ciphertext,
        aad_sha256=sealed.aad_sha256,
    )

    with pytest.raises(SecretDecryptionError):
        ring.open_secret(moved, aad=AAD)


@pytest.mark.parametrize("position", [0, 7, -1])
def test_tampered_ciphertext_fails(position):
    ring = keyring()

    sealed = ring.seal(plaintext=SECRET, aad=AAD)

    raw = bytearray(sealed.ciphertext)
    raw[position] ^= 0x01

    tampered = SealedSecret(
        key_id=sealed.key_id,
        nonce=sealed.nonce,
        ciphertext=bytes(raw),
        aad_sha256=sealed.aad_sha256,
    )

    with pytest.raises(SecretDecryptionError):
        ring.open_secret(tampered, aad=AAD)


def test_tampered_nonce_fails():
    ring = keyring()

    sealed = ring.seal(plaintext=SECRET, aad=AAD)

    raw = bytearray(sealed.nonce)
    raw[0] ^= 0x01

    tampered = SealedSecret(
        key_id=sealed.key_id,
        nonce=bytes(raw),
        ciphertext=sealed.ciphertext,
        aad_sha256=sealed.aad_sha256,
    )

    with pytest.raises(SecretDecryptionError):
        ring.open_secret(tampered, aad=AAD)


def test_every_failure_mode_reports_the_same_message():
    """Distinguishing failure modes would be a decryption oracle."""
    ring = keyring()

    sealed = ring.seal(plaintext=SECRET, aad=AAD)

    raw = bytearray(sealed.ciphertext)
    raw[0] ^= 0x01

    failures = []

    for candidate, aad in (
        (sealed, OTHER_AAD),
        (
            SealedSecret(
                key_id=sealed.key_id,
                nonce=sealed.nonce,
                ciphertext=bytes(raw),
                aad_sha256=sealed.aad_sha256,
            ),
            AAD,
        ),
        (
            SealedSecret(
                key_id="absent-key",
                nonce=sealed.nonce,
                ciphertext=sealed.ciphertext,
                aad_sha256=sealed.aad_sha256,
            ),
            AAD,
        ),
    ):
        with pytest.raises(SecretDecryptionError) as caught:
            ring.open_secret(candidate, aad=aad)

        failures.append(str(caught.value))

    assert len(set(failures)) == 1, failures


def test_sealing_a_second_key_opens_under_that_key():
    ring = keyring(extra=True)

    sealed = ring.seal(
        plaintext=SECRET,
        aad=AAD,
        key_id="secondary",
    )

    assert sealed.key_id == "secondary"
    assert ring.open_secret(sealed, aad=AAD) == SECRET


def test_rotating_keys_can_still_open_older_secrets():
    """A keyring holds several keys so rotation is not a cliff."""
    old = EncryptionKeyring({"old": material(5)}, "old")

    sealed = old.seal(plaintext=SECRET, aad=AAD)

    rotated = EncryptionKeyring(
        {"old": material(5), "new": material(150)},
        "new",
    )

    assert rotated.active_key_id == "new"
    assert rotated.open_secret(sealed, aad=AAD) == SECRET

    # New secrets are sealed under the new key.
    fresh = rotated.seal(plaintext=SECRET, aad=AAD)
    assert fresh.key_id == "new"


# --- B. Input validation -----------------------------------------


@pytest.mark.parametrize(
    "plaintext",
    [b"", None, "not bytes", bytearray(b"abc")],
)
def test_sealing_rejects_invalid_plaintext(plaintext):
    with pytest.raises(SecretSealingError):
        keyring().seal(plaintext=plaintext, aad=AAD)


def test_sealing_rejects_oversized_plaintext():
    with pytest.raises(SecretSealingError):
        keyring().seal(
            plaintext=b"x" * (MAX_PLAINTEXT_BYTES + 1),
            aad=AAD,
        )


@pytest.mark.parametrize("aad", [b"", None, "not bytes"])
def test_sealing_rejects_invalid_aad(aad):
    with pytest.raises(SecretSealingError):
        keyring().seal(plaintext=SECRET, aad=aad)


@pytest.mark.parametrize("aad", [b"", None, "not bytes"])
def test_opening_rejects_invalid_aad(aad):
    ring = keyring()
    sealed = ring.seal(plaintext=SECRET, aad=AAD)

    with pytest.raises(SecretDecryptionError):
        ring.open_secret(sealed, aad=aad)


@pytest.mark.parametrize(
    "candidate",
    [None, "string", 42, object()],
)
def test_opening_rejects_non_sealed_objects(candidate):
    with pytest.raises(SecretDecryptionError):
        keyring().open_secret(candidate, aad=AAD)


def test_sealed_secret_rejects_a_wrong_length_nonce():
    with pytest.raises(ValueError):
        SealedSecret(
            key_id="primary",
            nonce=b"\x00" * (NONCE_BYTES - 1),
            ciphertext=b"\x00" * 48,
            aad_sha256="a" * 64,
        )


def test_sealed_secret_rejects_a_ciphertext_without_room_for_a_tag():
    with pytest.raises(ValueError):
        SealedSecret(
            key_id="primary",
            nonce=b"\x00" * NONCE_BYTES,
            ciphertext=b"\x00" * GCM_TAG_BYTES,
            aad_sha256="a" * 64,
        )


@pytest.mark.parametrize(
    "key_id",
    ["", "A", "ab", "Primary", "has space", "x" * 65, None, 5],
)
def test_sealed_secret_rejects_bad_key_identifiers(key_id):
    with pytest.raises(ValueError):
        SealedSecret(
            key_id=key_id,
            nonce=b"\x00" * NONCE_BYTES,
            ciphertext=b"\x00" * 48,
            aad_sha256="a" * 64,
        )


@pytest.mark.parametrize(
    "digest",
    ["", "A" * 64, "a" * 63, "a" * 65, None],
)
def test_sealed_secret_rejects_bad_aad_digests(digest):
    with pytest.raises(ValueError):
        SealedSecret(
            key_id="primary",
            nonce=b"\x00" * NONCE_BYTES,
            ciphertext=b"\x00" * 48,
            aad_sha256=digest,
        )


@pytest.mark.parametrize("aad", [b"", None, "not bytes"])
def test_aad_digest_rejects_invalid_input(aad):
    with pytest.raises(ValueError):
        aad_digest(aad)


def test_aad_digest_is_a_hex_sha256():
    digest = aad_digest(AAD)

    assert re.fullmatch(r"[0-9a-f]{64}", digest)


# --- C. Key material containment ---------------------------------


def test_keyring_repr_does_not_contain_key_material():
    ring = keyring(extra=True)

    text = repr(ring)

    assert "redacted" in text

    for seed in (1, 90):
        assert material(seed).hex() not in text
        assert encoded(seed) not in text


def test_sealed_secret_repr_does_not_contain_its_bytes():
    sealed = keyring().seal(plaintext=SECRET, aad=AAD)

    text = repr(sealed)

    assert "redacted" in text
    assert sealed.ciphertext.hex() not in text
    assert sealed.nonce.hex() not in text


def test_sealed_secret_has_no_derived_equality():
    """A derived __eq__ on secret bytes is a comparison oracle."""
    ring = keyring()

    sealed = ring.seal(plaintext=SECRET, aad=AAD)

    twin = SealedSecret(
        key_id=sealed.key_id,
        nonce=sealed.nonce,
        ciphertext=sealed.ciphertext,
        aad_sha256=sealed.aad_sha256,
    )

    assert sealed != twin
    assert sealed == sealed


def test_no_public_accessor_exposes_key_material():
    ring = keyring(extra=True)

    secrets_present = {material(1), material(90)}

    for name in dir(ring):
        if name.startswith("_"):
            continue

        value = getattr(ring, name)

        if callable(value):
            continue

        rendered = repr(value).encode("utf-8", errors="replace")

        for candidate in secrets_present:
            assert candidate not in rendered, name
            assert candidate.hex().encode() not in rendered, name


def test_keyring_exposes_only_identifiers():
    ring = keyring(extra=True)

    assert ring.key_ids == frozenset({"primary", "secondary"})
    assert ring.active_key_id == "primary"
    assert isinstance(ring.key_ids, frozenset)


# --- D. Configuration fails closed -------------------------------


@pytest.mark.parametrize(
    "keys",
    [
        {},
        None,
        "not a mapping",
        {"primary": b"short"},
        {"primary": b"\x00" * KEY_BYTES},
        {"PRIMARY": material(1)},
        {"a": material(1)},
        {"primary": "not bytes"},
    ],
)
def test_keyring_rejects_unusable_key_sets(keys):
    with pytest.raises(KeyManagementUnavailable):
        EncryptionKeyring(keys, "primary")


def test_keyring_rejects_duplicate_key_material():
    with pytest.raises(KeyManagementUnavailable):
        EncryptionKeyring(
            {"primary": material(1), "secondary": material(1)},
            "primary",
        )


def test_keyring_rejects_an_unloaded_active_key():
    with pytest.raises(KeyManagementUnavailable):
        EncryptionKeyring({"primary": material(1)}, "secondary")


def test_sealing_under_an_unloaded_key_id_fails_closed():
    with pytest.raises(KeyManagementUnavailable):
        keyring().seal(
            plaintext=SECRET,
            aad=AAD,
            key_id="absent",
        )


def test_parse_keyring_accepts_a_valid_configuration():
    ring = parse_keyring(
        f"primary:{encoded(1)},secondary:{encoded(90)}",
        "secondary",
    )

    assert ring.key_ids == frozenset({"primary", "secondary"})
    assert ring.active_key_id == "secondary"


def test_parse_keyring_tolerates_whitespace():
    ring = parse_keyring(
        f"  primary : {encoded(1)} ",
        "primary",
    )

    assert ring.key_ids == frozenset({"primary"})


@pytest.mark.parametrize(
    "configured",
    [
        "",
        None,
        12345,
        "no-separator",
        "primary:short",
        "primary:" + "!" * 43,
        f"primary:{encoded(1)},primary:{encoded(90)}",
    ],
)
def test_parse_keyring_fails_closed(configured):
    with pytest.raises(KeyManagementUnavailable):
        parse_keyring(configured, "primary")


@pytest.mark.parametrize(
    "active",
    ["", None, "Primary", "ab", "x" * 65],
)
def test_parse_keyring_rejects_bad_active_identifiers(active):
    with pytest.raises(KeyManagementUnavailable):
        parse_keyring(f"primary:{encoded(1)}", active)


def test_configuration_errors_never_echo_key_material():
    bad = f"primary:{encoded(1)},primary:{encoded(90)}"

    with pytest.raises(KeyManagementUnavailable) as caught:
        parse_keyring(bad, "primary")

    message = str(caught.value)

    assert encoded(1) not in message
    assert encoded(90) not in message
    assert "primary:" not in message


class _Settings:
    def __init__(self, keys=None, active=None):
        self.provider_credential_encryption_keys = keys
        self.provider_credential_active_key_id = active


class _Secret:
    def __init__(self, value):
        self._value = value

    def get_secret_value(self):
        return self._value


def test_loading_without_configuration_fails_closed():
    """There is deliberately no development fallback key."""
    for settings in (
        _Settings(),
        _Settings(keys=_Secret(f"primary:{encoded(1)}")),
        _Settings(active="primary"),
    ):
        with pytest.raises(KeyManagementUnavailable):
            load_provider_credential_keyring(settings)


def test_loading_requires_a_secret_wrapper():
    """A bare string would print in a settings repr."""
    settings = _Settings(
        keys=f"primary:{encoded(1)}",
        active="primary",
    )

    with pytest.raises(KeyManagementUnavailable):
        load_provider_credential_keyring(settings)


def test_loading_a_valid_configuration_succeeds():
    settings = _Settings(
        keys=_Secret(f"primary:{encoded(1)}"),
        active="primary",
    )

    ring = load_provider_credential_keyring(settings)

    assert ring.active_key_id == "primary"
    assert ring.open_secret(
        ring.seal(plaintext=SECRET, aad=AAD),
        aad=AAD,
    ) == SECRET
