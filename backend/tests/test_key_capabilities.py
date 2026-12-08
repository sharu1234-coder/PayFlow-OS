"""Key-management capability tests.

No PostgreSQL, no network. Real cryptography throughout: these
tests encrypt and decrypt for real, because the one thing that
must not change in this phase is the bytes.

What is established here, in the order the authorization asks:

 1. an existing sealed credential still decrypts - proved against
    a frozen byte-level vector, not by round-tripping new output
 2. ciphertext tampering fails authentication
 3. AAD mismatch fails authentication
 4. an unknown key identifier fails closed
 5. missing key configuration fails closed
 6. sealer-only code cannot obtain the opener capability
 7. plaintext and ciphertext cannot be interchanged

The golden vector below was produced by the pre-refactor code
path (`AESGCM(key).encrypt(nonce, secret, aad)` with the AAD
built by `provider_credential_aad`). It is checked in so that a
future change to the sealing format fails this test instead of
silently making every stored credential unreadable.

The key in it is a fixed test string, not a generated secret, and
decrypts nothing but this one vector.
"""

import base64
import hashlib
import uuid

import pytest

from app.core.key_management import (
    EncryptionKeyring,
    KeyManagementUnavailable,
    SealedSecret,
    SecretDecryptionError,
    parse_keyring,
)
from app.core.key_ports import (
    LOCAL_PROVIDER,
    Aad,
    CapabilityMisuse,
    Ciphertext,
    KeyCapabilityUnavailable,
    KeyRef,
    Plaintext,
    SecretOpener,
    SecretSealer,
    require_ciphertext,
    require_plaintext,
)
from app.core.local_key_backend import (
    LocalKeyringOpener,
    LocalKeyringSealer,
    local_opener,
    local_sealer,
)
from app.credentials.provider_credential_policy import (
    provider_credential_aad,
)


# --- the frozen compatibility vector ---------------------------

GOLDEN_KEY_ID = "golden1"

# A fixed test string, base64url of b"payflow-golden-vector-key-32byte".
GOLDEN_ENCODED_KEY = (
    "cGF5Zmxvdy1nb2xkZW4tdmVjdG9yLWtleS0zMmJ5dGU"
)

GOLDEN_NONCE = bytes.fromhex("000102030405060708090a0b")

GOLDEN_SECRET = b"provider-signing-secret-32bytes!"

GOLDEN_CIPHERTEXT = bytes.fromhex(
    "19ecaa9eee490b337232a0707823cdab998459db171efe5c"
    "6e09c7650c11a1aec6b458e392b2a2c04d47bf8ab3553d36"
)

GOLDEN_AAD_SHA256 = (
    "cbf471f257ef8dc9b5dc2a967507d7e061d792d6a1f3be24"
    "12db2802c3009747"
)

ORGANIZATION_ID = uuid.UUID(
    "11111111-1111-4111-8111-111111111111"
)
ENDPOINT_ID = uuid.UUID("22222222-2222-4222-8222-222222222222")
CREDENTIAL_ID = uuid.UUID("33333333-3333-4333-8333-333333333333")

ACCOUNT_REF = "acct_golden"


def golden_aad() -> bytes:
    return provider_credential_aad(
        organization_id=ORGANIZATION_ID,
        provider_code="sandbox_sim",
        provider_account_ref=ACCOUNT_REF,
        endpoint_id=ENDPOINT_ID,
        credential_id=CREDENTIAL_ID,
        version=1,
    )


def golden_sealed() -> SealedSecret:
    return SealedSecret(
        key_id=GOLDEN_KEY_ID,
        nonce=GOLDEN_NONCE,
        ciphertext=GOLDEN_CIPHERTEXT,
        aad_sha256=GOLDEN_AAD_SHA256,
    )


@pytest.fixture
def golden_keyring() -> EncryptionKeyring:
    return parse_keyring(
        f"{GOLDEN_KEY_ID}:{GOLDEN_ENCODED_KEY}",
        GOLDEN_KEY_ID,
    )


def fresh_key(seed: bytes) -> str:
    material = hashlib.sha256(seed).digest()

    return (
        base64.urlsafe_b64encode(material)
        .decode("ascii")
        .rstrip("=")
    )


# ---------------------------------------------------------------
# 1. Existing credentials still decrypt
# ---------------------------------------------------------------


def test_the_frozen_vector_still_decrypts(golden_keyring):
    """The compatibility proof, at byte level.

    These bytes were sealed by the pre-refactor code path. If
    this fails, every credential already in a database has become
    unreadable.
    """

    opener = LocalKeyringOpener(golden_keyring)

    opened = opener.open(golden_sealed(), aad=Aad(golden_aad()))

    assert bytes(opened) == GOLDEN_SECRET


def test_the_frozen_vector_matches_its_recorded_aad_digest():
    """The stored digest is diagnostic, and still correct."""

    assert (
        hashlib.sha256(golden_aad()).hexdigest()
        == GOLDEN_AAD_SHA256
    )


def test_the_opener_returns_a_redacting_plaintext(golden_keyring):
    """A secret must not print itself into a traceback."""

    opened = LocalKeyringOpener(golden_keyring).open(
        golden_sealed(),
        aad=Aad(golden_aad()),
    )

    assert type(opened) is Plaintext
    assert "provider-signing-secret" not in repr(opened)
    assert "redacted" in repr(opened)
    assert "32 bytes" in repr(opened)


def test_the_old_and_new_paths_agree(golden_keyring):
    """Direct keyring use and the capability agree exactly."""

    direct = golden_keyring.open_secret(
        golden_sealed(),
        aad=golden_aad(),
    )

    through = LocalKeyringOpener(golden_keyring).open(
        golden_sealed(),
        aad=Aad(golden_aad()),
    )

    assert direct == bytes(through) == GOLDEN_SECRET


def test_a_sealer_and_opener_round_trip(golden_keyring):
    sealer = LocalKeyringSealer(golden_keyring)
    opener = LocalKeyringOpener(golden_keyring)

    aad = Aad(golden_aad())

    sealed = sealer.seal(
        plaintext=Plaintext(b"n" * 32),
        aad=aad,
    )

    assert bytes(opener.open(sealed, aad=aad)) == b"n" * 32


def test_sealing_preserves_the_wire_format(golden_keyring):
    """A new seal is shaped exactly like an old one.

    Same nonce length, same tag overhead, same key identifier
    semantics. The schema's CHECK constraints depend on all
    three, so a drift here would be rejected by the database
    rather than caught here - which is a much worse place to find
    out.
    """

    sealed = LocalKeyringSealer(golden_keyring).seal(
        plaintext=Plaintext(b"x" * 32),
        aad=Aad(golden_aad()),
    )

    assert len(sealed.nonce) == 12
    assert len(sealed.ciphertext) == 32 + 16
    assert sealed.key_id == GOLDEN_KEY_ID
    assert len(sealed.aad_sha256) == 64


def test_the_nonce_is_fresh_for_every_seal(golden_keyring):
    """Nonce reuse under one key would be catastrophic for GCM."""

    sealer = LocalKeyringSealer(golden_keyring)
    aad = Aad(golden_aad())

    nonces = {
        sealer.seal(
            plaintext=Plaintext(b"y" * 32),
            aad=aad,
        ).nonce
        for _ in range(64)
    }

    assert len(nonces) == 64


# ---------------------------------------------------------------
# 2 and 3. Tampering and AAD mismatch fail authentication
# ---------------------------------------------------------------


def test_a_tampered_ciphertext_fails(golden_keyring):
    opener = LocalKeyringOpener(golden_keyring)

    for index in (0, 7, len(GOLDEN_CIPHERTEXT) - 1):
        broken = bytearray(GOLDEN_CIPHERTEXT)
        broken[index] ^= 0x01

        sealed = SealedSecret(
            key_id=GOLDEN_KEY_ID,
            nonce=GOLDEN_NONCE,
            ciphertext=bytes(broken),
            aad_sha256=GOLDEN_AAD_SHA256,
        )

        with pytest.raises(SecretDecryptionError):
            opener.open(sealed, aad=Aad(golden_aad()))


def test_a_tampered_tag_fails(golden_keyring):
    """The last 16 bytes are the GCM tag."""

    broken = bytearray(GOLDEN_CIPHERTEXT)
    broken[-1] ^= 0xFF

    with pytest.raises(SecretDecryptionError):
        LocalKeyringOpener(golden_keyring).open(
            SealedSecret(
                key_id=GOLDEN_KEY_ID,
                nonce=GOLDEN_NONCE,
                ciphertext=bytes(broken),
                aad_sha256=GOLDEN_AAD_SHA256,
            ),
            aad=Aad(golden_aad()),
        )


def test_a_tampered_nonce_fails(golden_keyring):
    broken = bytearray(GOLDEN_NONCE)
    broken[0] ^= 0x01

    with pytest.raises(SecretDecryptionError):
        LocalKeyringOpener(golden_keyring).open(
            SealedSecret(
                key_id=GOLDEN_KEY_ID,
                nonce=bytes(broken),
                ciphertext=GOLDEN_CIPHERTEXT,
                aad_sha256=GOLDEN_AAD_SHA256,
            ),
            aad=Aad(golden_aad()),
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("organization_id", uuid.uuid4()),
        ("endpoint_id", uuid.uuid4()),
        ("credential_id", uuid.uuid4()),
        ("provider_account_ref", "acct_other"),
        ("version", 2),
    ],
)
def test_an_aad_mismatch_fails(golden_keyring, field, value):
    """The tenant binding, field by field.

    A ciphertext moved to another tenant, provider account,
    endpoint, credential or version cannot be opened. This is the
    property that makes database write access insufficient to
    redirect a known-good secret.
    """

    arguments = {
        "organization_id": ORGANIZATION_ID,
        "provider_code": "sandbox_sim",
        "provider_account_ref": ACCOUNT_REF,
        "endpoint_id": ENDPOINT_ID,
        "credential_id": CREDENTIAL_ID,
        "version": 1,
    }

    arguments[field] = value

    with pytest.raises(SecretDecryptionError):
        LocalKeyringOpener(golden_keyring).open(
            golden_sealed(),
            aad=Aad(provider_credential_aad(**arguments)),
        )


def test_an_empty_aad_is_refused(golden_keyring):
    with pytest.raises(CapabilityMisuse):
        Aad(b"")


def test_every_failure_reports_the_same_message(golden_keyring):
    """Wrong key, bad ciphertext and bad AAD are one answer.

    Distinguishing them would be an oracle.
    """

    opener = LocalKeyringOpener(golden_keyring)

    messages = set()

    broken = bytearray(GOLDEN_CIPHERTEXT)
    broken[0] ^= 0x01

    for sealed, aad in (
        (
            SealedSecret(
                key_id=GOLDEN_KEY_ID,
                nonce=GOLDEN_NONCE,
                ciphertext=bytes(broken),
                aad_sha256=GOLDEN_AAD_SHA256,
            ),
            Aad(golden_aad()),
        ),
        (
            golden_sealed(),
            Aad(b"a different aad entirely"),
        ),
    ):
        with pytest.raises(SecretDecryptionError) as error:
            opener.open(sealed, aad=aad)

        messages.add(str(error.value))

    assert messages == {"Secret cannot be opened"}


def test_no_error_message_contains_secret_material(
    golden_keyring,
):
    opener = LocalKeyringOpener(golden_keyring)

    with pytest.raises(SecretDecryptionError) as error:
        opener.open(
            golden_sealed(),
            aad=Aad(b"wrong"),
        )

    text = str(error.value) + repr(error.value)

    assert GOLDEN_ENCODED_KEY not in text
    assert "provider-signing-secret" not in text
    assert GOLDEN_CIPHERTEXT.hex() not in text


# ---------------------------------------------------------------
# 4. Unknown key identifiers fail closed
# ---------------------------------------------------------------


def test_an_unknown_key_identifier_fails_closed(golden_keyring):
    """A row sealed under a key this process does not hold."""

    sealed = SealedSecret(
        key_id="notloaded",
        nonce=GOLDEN_NONCE,
        ciphertext=GOLDEN_CIPHERTEXT,
        aad_sha256=GOLDEN_AAD_SHA256,
    )

    with pytest.raises(SecretDecryptionError):
        LocalKeyringOpener(golden_keyring).open(
            sealed,
            aad=Aad(golden_aad()),
        )


def test_can_open_reports_which_keys_are_held(golden_keyring):
    opener = LocalKeyringOpener(golden_keyring)

    assert opener.can_open(
        KeyRef(provider=LOCAL_PROVIDER, key_id=GOLDEN_KEY_ID)
    )
    assert not opener.can_open(
        KeyRef(provider=LOCAL_PROVIDER, key_id="notloaded")
    )


def test_can_open_rejects_another_providers_key(golden_keyring):
    """A KMS reference is not openable by the local backend."""

    opener = LocalKeyringOpener(golden_keyring)

    assert not opener.can_open(
        KeyRef(provider="aws-kms", key_id=GOLDEN_KEY_ID)
    )


def test_a_wrong_key_fails_closed():
    """Same identifier, different material."""

    other = parse_keyring(
        f"{GOLDEN_KEY_ID}:{fresh_key(b'other')}",
        GOLDEN_KEY_ID,
    )

    with pytest.raises(SecretDecryptionError):
        LocalKeyringOpener(other).open(
            golden_sealed(),
            aad=Aad(golden_aad()),
        )


# ---------------------------------------------------------------
# 5. Missing configuration fails closed
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "keys,active",
    [
        (None, None),
        (None, "golden1"),
        ("golden1:" + GOLDEN_ENCODED_KEY, None),
    ],
)
def test_absent_configuration_fails_closed(keys, active):
    from types import SimpleNamespace

    from pydantic import SecretStr

    settings = SimpleNamespace(
        provider_credential_encryption_keys=(
            None if keys is None else SecretStr(keys)
        ),
        provider_credential_active_key_id=active,
    )

    for build in (local_opener, local_sealer):
        with pytest.raises(KeyCapabilityUnavailable):
            build(settings)


@pytest.mark.parametrize(
    "keys",
    [
        "",
        "nocolon",
        "golden1:tooshort",
        "golden1:" + "A" * 43,          # all-zero after decode
        "Golden1:" + GOLDEN_ENCODED_KEY,  # bad identifier
        f"a:{GOLDEN_ENCODED_KEY},a:{GOLDEN_ENCODED_KEY}",
    ],
)
def test_malformed_configuration_fails_closed(keys):
    from types import SimpleNamespace

    from pydantic import SecretStr

    settings = SimpleNamespace(
        provider_credential_encryption_keys=SecretStr(keys),
        provider_credential_active_key_id="golden1",
    )

    with pytest.raises(KeyCapabilityUnavailable):
        local_opener(settings)


def test_an_unloaded_active_key_fails_closed():
    from types import SimpleNamespace

    from pydantic import SecretStr

    settings = SimpleNamespace(
        provider_credential_encryption_keys=SecretStr(
            f"{GOLDEN_KEY_ID}:{GOLDEN_ENCODED_KEY}"
        ),
        provider_credential_active_key_id="somethingelse",
    )

    with pytest.raises(KeyCapabilityUnavailable):
        local_opener(settings)


def test_there_is_no_fallback_key():
    """Absent configuration must never mean a default key.

    A fallback would turn encryption at rest into obfuscation at
    rest, silently.
    """

    import pathlib

    from tests._source_inspection import code_without_prose

    root = pathlib.Path(__file__).resolve().parents[1]

    for name in (
        "app/core/key_management.py",
        "app/core/local_key_backend.py",
        "app/core/key_ports.py",
    ):
        code = code_without_prose(root / name)

        for forbidden in (
            "DEFAULT_KEY",
            "FALLBACK",
            "fallback",
            "or b'",
            'or b"',
        ):
            assert forbidden not in code, (name, forbidden)


def test_failure_messages_never_echo_configuration():
    from types import SimpleNamespace

    from pydantic import SecretStr

    marker = "an-unmistakable-configuration-value"

    settings = SimpleNamespace(
        provider_credential_encryption_keys=SecretStr(
            f"golden1:{marker}"
        ),
        provider_credential_active_key_id="golden1",
    )

    with pytest.raises(KeyCapabilityUnavailable) as error:
        local_opener(settings)

    assert marker not in str(error.value)
    assert marker not in repr(error.value)


# ---------------------------------------------------------------
# 6. The capability split
# ---------------------------------------------------------------


def test_a_sealer_has_no_open_method(golden_keyring):
    """The absence IS the boundary."""

    sealer = LocalKeyringSealer(golden_keyring)

    assert not hasattr(sealer, "open")
    assert not hasattr(sealer, "open_secret")
    assert not hasattr(sealer, "can_open")
    assert not isinstance(sealer, SecretOpener)


def test_an_opener_has_no_seal_method(golden_keyring):
    """So a compromised verifier cannot mint a credential."""

    opener = LocalKeyringOpener(golden_keyring)

    assert not hasattr(opener, "seal")
    assert not hasattr(opener, "key_ref")
    assert not isinstance(opener, SecretSealer)


def test_each_backend_satisfies_only_its_own_protocol(
    golden_keyring,
):
    assert isinstance(
        LocalKeyringSealer(golden_keyring),
        SecretSealer,
    )
    assert isinstance(
        LocalKeyringOpener(golden_keyring),
        SecretOpener,
    )


def test_neither_class_inherits_from_the_other():
    assert not issubclass(LocalKeyringSealer, LocalKeyringOpener)
    assert not issubclass(LocalKeyringOpener, LocalKeyringSealer)


def test_a_sealer_does_not_expose_its_keyring(golden_keyring):
    """Sealer-only code cannot reach the opener capability.

    Constructing an opener requires the keyring. A sealer holds
    one but publishes no attribute, property or method that
    returns it, and `__slots__` means there is no instance
    dictionary to walk either.
    """

    sealer = LocalKeyringSealer(golden_keyring)

    assert not hasattr(sealer, "__dict__")

    public = [
        name for name in dir(sealer) if not name.startswith("_")
    ]

    assert public == ["key_ref", "seal"]

    for name in public:
        value = getattr(sealer, name)

        assert not isinstance(value, EncryptionKeyring)


def test_the_sealers_key_ref_carries_no_material(golden_keyring):
    """A KeyRef is an identifier, and can hold nothing else."""

    reference = LocalKeyringSealer(golden_keyring).key_ref

    assert reference == KeyRef(
        provider=LOCAL_PROVIDER,
        key_id=GOLDEN_KEY_ID,
    )

    assert not hasattr(reference, "__dict__")

    for name in dir(reference):
        if name.startswith("_"):
            continue

        value = getattr(reference, name)

        assert not isinstance(value, (bytes, bytearray)), name

    text = repr(reference) + str(reference)

    assert GOLDEN_ENCODED_KEY not in text
    assert "payflow-golden" not in text


def test_a_key_ref_is_frozen():
    reference = KeyRef(provider=LOCAL_PROVIDER, key_id="k1")

    with pytest.raises(Exception):
        reference.key_id = "k2"

    with pytest.raises(Exception):
        reference.material = b"x" * 32


def test_a_repr_never_leaks_material(golden_keyring):
    for holder in (
        LocalKeyringSealer(golden_keyring),
        LocalKeyringOpener(golden_keyring),
        golden_keyring,
    ):
        text = repr(holder)

        assert GOLDEN_ENCODED_KEY not in text
        assert "payflow-golden" not in text
        assert "redacted" in text


# ---------------------------------------------------------------
# 7. Plaintext and ciphertext cannot be interchanged
# ---------------------------------------------------------------


def test_sealing_a_ciphertext_is_refused(golden_keyring):
    """Double-sealing must be loud, not silent."""

    sealer = LocalKeyringSealer(golden_keyring)

    with pytest.raises(CapabilityMisuse):
        sealer.seal(
            plaintext=Ciphertext(GOLDEN_CIPHERTEXT),
            aad=Aad(golden_aad()),
        )


def test_sealing_raw_bytes_is_refused(golden_keyring):
    """The wrapping is the decision, so it is mandatory.

    A `bytes` parameter is exactly where "is this secret?" gets
    answered wrongly.
    """

    sealer = LocalKeyringSealer(golden_keyring)

    with pytest.raises(CapabilityMisuse):
        sealer.seal(
            plaintext=b"x" * 32,
            aad=Aad(golden_aad()),
        )


def test_the_two_types_are_not_interchangeable():
    plain = Plaintext(b"abc")
    cipher = Ciphertext(b"abc")

    # Equal as bytes, and that is exactly why the type matters.
    assert plain == cipher

    assert type(plain) is not type(cipher)
    assert not isinstance(plain, Ciphertext)
    assert not isinstance(cipher, Plaintext)

    assert require_plaintext(plain) is plain
    assert require_ciphertext(cipher) is cipher

    with pytest.raises(CapabilityMisuse):
        require_plaintext(cipher)

    with pytest.raises(CapabilityMisuse):
        require_ciphertext(plain)

    with pytest.raises(CapabilityMisuse):
        require_plaintext(b"abc")


def test_a_ciphertext_repr_does_not_dump_bytes():
    assert repr(Ciphertext(b"\x00\x01\x02")) == (
        "Ciphertext(<3 bytes>)"
    )


def test_an_aad_repr_does_not_dump_its_fields():
    """AAD is not secret, but it names tenants."""

    text = repr(Aad(golden_aad()))

    assert str(ORGANIZATION_ID) not in text
    assert ACCOUNT_REF not in text
    assert "176 bytes" in text


def test_an_opener_requires_an_aad_object(golden_keyring):
    with pytest.raises(CapabilityMisuse):
        LocalKeyringOpener(golden_keyring).open(
            golden_sealed(),
            aad=golden_aad(),
        )


def test_a_non_keyring_cannot_build_a_capability():
    for build in (LocalKeyringSealer, LocalKeyringOpener):
        with pytest.raises(KeyCapabilityUnavailable):
            build(object())

        with pytest.raises(KeyCapabilityUnavailable):
            build(None)


def test_the_ports_module_performs_no_io():
    import pathlib

    from tests._source_inspection import imported_roots

    root = pathlib.Path(__file__).resolve().parents[1]

    imported = imported_roots(root / "app" / "core" / "key_ports.py")

    assert imported <= {"dataclasses", "typing"}, imported
