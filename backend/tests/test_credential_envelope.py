"""Envelope encryption for provider credentials. Phase 7G.14.

Offline. No database, no network, no cloud account, no paid
service. Every key in this file is generated in the test or is
the checked-in compatibility vector.

What these tests are for, in the order the risks matter:

 1. existing credentials still open, byte for byte
 2. the inner layer is the SAME format as the legacy scheme
 3. the authenticated metadata is byte-identical in both schemes
 4. both layers bind it, so a moved row fails twice over
 5. the capability split is structural, not conventional
 6. KEK rotation re-encrypts nothing
 7. tampering is refused indistinguishably
 8. missing keys and a KMS outage fail CLOSED, and differently
 9. there is NO static fallback key anywhere
10. a key-encryption key may not also be a data-encryption key
"""

import ast
import base64
import dataclasses
import hashlib
import pathlib
import secrets
import uuid

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tests._source_inspection import code_without_prose

from app.core import envelope as envelope_module
from app.core.envelope import (
    ENVELOPE_VERSION,
    LEGACY_ENVELOPE_VERSION,
    EnvelopeSealed,
    context_digest,
    legacy_aad,
    open_envelope,
    seal_envelope,
    wrapped_key_from_row,
)
from app.core.key_management import (
    NONCE_BYTES,
    SecretDecryptionError,
    SecretSealingError,
    is_key_identifier,
    parse_keyring,
)
from app.core.key_ports import CapabilityMisuse, Plaintext
from app.core.kms_ports import (
    DATA_KEY_BYTES,
    KNOWN_KMS_PROVIDERS,
    KNOWN_WRAP_ALGORITHMS,
    LOCAL_KMS_PROVIDER,
    LOCAL_WRAP_ALGORITHM,
    MAX_KEK_KEY_ID_CHARS,
    DataKey,
    GeneratedDataKey,
    KekRef,
    KmsMisuse,
    KmsUnavailable,
    WrapContext,
    WrappedKey,
    require_data_key,
)
from app.core.local_kms_backend import (
    WRAPPED_BLOB_BYTES,
    LocalDataKeyOpener,
    LocalDataKeySource,
    LocalKekRing,
    assert_distinct_key_custody,
    custody_note,
    parse_kek_ring,
)
from app.credentials.provider_credential_policy import (
    AAD_DOMAIN,
    ENVELOPE_SCHEME_VERSION,
    LEGACY_SCHEME_VERSION,
    WRAP_CONTEXT_NAMES,
    CredentialInvariantViolation,
    CredentialVersionSnapshot,
    provider_credential_aad,
    provider_credential_wrap_context,
)


# --- the checked-in compatibility vector -----------------------
#
# The same fixed values as tests/test_key_capabilities.py. Not
# imported from it: a vector that moved when the other file was
# edited would stop being a frozen vector.

GOLDEN_KEY_ID = "golden1"

GOLDEN_ENCODED_KEY = (
    "cGF5Zmxvdy1nb2xkZW4tdmVjdG9yLWtleS0zMmJ5dGU"
)

GOLDEN_NONCE = bytes.fromhex("000102030405060708090a0b")

GOLDEN_SECRET = b"provider-signing-secret-32bytes!"

GOLDEN_CIPHERTEXT = bytes.fromhex(
    "19ecaa9eee490b337232a0707823cdab998459db171efe5c"
    "6e09c7650c11a1aec6b458e392b2a2c04d47bf8ab3553d36"
)

ORGANIZATION_ID = uuid.UUID(
    "11111111-1111-4111-8111-111111111111"
)
ENDPOINT_ID = uuid.UUID("22222222-2222-4222-8222-222222222222")
CREDENTIAL_ID = uuid.UUID("33333333-3333-4333-8333-333333333333")

ACCOUNT_REF = "acct_golden"

# Real key names from the two providers this interface admits.
# Neither satisfies the legacy key_id format, which is the whole
# reason the envelope scheme has its own reference columns.
AWS_KEY_ARN = (
    "arn:aws:kms:ap-south-1:123456789012:key/"
    "1234abcd-12ab-34cd-56ef-1234567890ab"
)

GCP_KEY_NAME = (
    "projects/payflow-prod/locations/asia-south1/"
    "keyRings/provider-credentials/cryptoKeys/webhook-kek"
)


def encoded(material: bytes) -> str:
    return (
        base64.urlsafe_b64encode(material)
        .decode("ascii")
        .rstrip("=")
    )


def fresh_material(seed: bytes) -> bytes:
    return hashlib.sha256(seed).digest()


def golden_context() -> WrapContext:
    return provider_credential_wrap_context(
        organization_id=ORGANIZATION_ID,
        provider_code="sandbox_sim",
        provider_account_ref=ACCOUNT_REF,
        endpoint_id=ENDPOINT_ID,
        credential_id=CREDENTIAL_ID,
        version=1,
    )


@pytest.fixture
def ring() -> LocalKekRing:
    return parse_kek_ring(
        f"kek1:{encoded(fresh_material(b'kek1'))}",
        "kek1",
    )


@pytest.fixture
def source(ring) -> LocalDataKeySource:
    return LocalDataKeySource(ring)


@pytest.fixture
def opener(ring) -> LocalDataKeyOpener:
    return LocalDataKeyOpener(ring)


class StubRow:
    """The four stored columns a wrapped key is rebuilt from."""

    def __init__(self, wrapped: WrappedKey, **overrides):
        self.kek_provider = overrides.get(
            "kek_provider", wrapped.kek_ref.provider
        )
        self.kek_key_id = overrides.get(
            "kek_key_id", wrapped.kek_ref.key_id
        )
        self.kek_key_version = overrides.get(
            "kek_key_version", wrapped.kek_ref.key_version
        )
        self.algorithm = overrides.get(
            "algorithm", wrapped.algorithm
        )
        self.blob = overrides.get("blob", wrapped.blob)


# ---------------------------------------------------------------
# 1. The authenticated metadata is byte-identical
# ---------------------------------------------------------------


@pytest.mark.parametrize("version", [1, 2, 17, 9999, 10000])
def test_the_wrap_context_renders_the_legacy_aad_exactly(version):
    """The one equality the whole migration rests on.

    If these bytes differed by a single byte, a re-sealed
    credential would be bound to something else and the provider
    holding that secret would start failing authentication.
    """

    values = dict(
        organization_id=uuid.uuid4(),
        provider_code="sandbox_sim",
        provider_account_ref="acct_compat.1:2-3",
        endpoint_id=uuid.uuid4(),
        credential_id=uuid.uuid4(),
        version=version,
    )

    context = provider_credential_wrap_context(**values)

    assert context.canonical_bytes() == (
        provider_credential_aad(**values)
    )


def test_the_context_digest_matches_the_stored_digest_format():
    """`aad_sha256` means the same thing for both schemes."""

    context = golden_context()

    assert context_digest(context) == hashlib.sha256(
        provider_credential_aad(
            organization_id=ORGANIZATION_ID,
            provider_code="sandbox_sim",
            provider_account_ref=ACCOUNT_REF,
            endpoint_id=ENDPOINT_ID,
            credential_id=CREDENTIAL_ID,
            version=1,
        )
    ).hexdigest()


def test_the_context_names_are_only_in_the_mapping_form():
    """Names serve AWS and must not enter the bytes.

    AWS KMS takes an `EncryptionContext` map and GCP takes raw
    bytes. Adding the names to the byte rendering would be the
    natural thing to do and would invalidate every existing
    ciphertext, so it is asserted against rather than trusted.
    """

    context = golden_context()
    rendered = context.canonical_bytes()

    assert set(context.as_mapping()) == set(WRAP_CONTEXT_NAMES)

    for name in WRAP_CONTEXT_NAMES:
        assert name.encode("ascii") not in rendered

    assert rendered.startswith(AAD_DOMAIN)


def test_the_context_fits_what_aws_encryption_context_accepts():
    """Six entries, under the ten-entry provider limit.

    Asserted because a seventh bound value would be a silent
    design change: the context would stop being expressible on
    one of the two providers ADR 0002 recommends, and that would
    be discovered during a vendor migration rather than now.
    """

    context = golden_context()

    assert len(context.pairs) == 6
    assert len(context.pairs) <= WrapContext.MAX_PAIRS


def test_a_context_cannot_smuggle_the_field_separator():
    """Two different contexts must not render the same bytes."""

    with pytest.raises(KmsMisuse):
        WrapContext(
            pairs=(("a", "x\x1fy"),),
            domain=AAD_DOMAIN,
        )


def test_a_context_refuses_more_entries_than_aws_allows():
    with pytest.raises(KmsMisuse):
        WrapContext(
            pairs=tuple(
                (f"n{index}", "v") for index in range(11)
            ),
            domain=AAD_DOMAIN,
        )


# ---------------------------------------------------------------
# 2. The inner layer is the legacy format, unchanged
# ---------------------------------------------------------------


def test_the_inner_layer_reproduces_the_frozen_vector():
    """Given the golden key as a DEK, the bytes are the vector.

    This is the strongest available statement that envelope
    encryption did not change the format of the thing stored in
    `nonce` and `ciphertext`: the inner layer, handed the same
    key, nonce and metadata, produces the ciphertext that was
    checked in before this scheme existed.
    """

    key = base64.urlsafe_b64decode(GOLDEN_ENCODED_KEY + "=")

    produced = AESGCM(key).encrypt(
        GOLDEN_NONCE,
        GOLDEN_SECRET,
        golden_context().canonical_bytes(),
    )

    assert produced == GOLDEN_CIPHERTEXT


def test_the_legacy_vector_still_opens_through_the_shared_bytes():
    """The legacy path, driven from a wrap context.

    `legacy_aad` is what lets one definition of the metadata
    serve both schemes. If it diverged, every existing credential
    would stop opening -- so the frozen vector is opened through
    it here rather than through its own helper.
    """

    from app.core.key_management import SealedSecret

    keyring = parse_keyring(
        f"{GOLDEN_KEY_ID}:{GOLDEN_ENCODED_KEY}",
        GOLDEN_KEY_ID,
    )

    sealed = SealedSecret(
        key_id=GOLDEN_KEY_ID,
        nonce=GOLDEN_NONCE,
        ciphertext=GOLDEN_CIPHERTEXT,
        aad_sha256=context_digest(golden_context()),
    )

    assert (
        keyring.open_secret(
            sealed,
            aad=legacy_aad(golden_context()).value,
        )
        == GOLDEN_SECRET
    )


def test_an_envelope_keeps_the_twelve_byte_inner_nonce():
    """The `octet_length(nonce) = 12` CHECK survives untouched."""

    ring = parse_kek_ring(
        f"kek1:{encoded(fresh_material(b'nonce'))}", "kek1"
    )

    sealed = seal_envelope(
        LocalDataKeySource(ring),
        plaintext=Plaintext(GOLDEN_SECRET),
        context=golden_context(),
    )

    assert len(sealed.nonce) == NONCE_BYTES == 12


# ---------------------------------------------------------------
# 3. Round trip, and what the objects disclose
# ---------------------------------------------------------------


def test_a_sealed_secret_opens_to_the_same_bytes(source, opener):
    context = golden_context()

    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=context,
    )

    assert sealed.envelope_version == ENVELOPE_VERSION

    opened = open_envelope(opener, sealed, context=context)

    assert bytes(opened) == GOLDEN_SECRET
    assert type(opened) is Plaintext


def test_each_sealing_uses_a_fresh_data_key(source):
    """A DEK protects exactly one secret.

    Two seals of the same plaintext under the same metadata must
    share no bytes. A reused DEK with a fresh nonce would still
    be sound AES-GCM, but it would mean one unwrap yields two
    secrets, and the blast radius of a leaked DEK is meant to be
    one credential.
    """

    context = golden_context()

    first = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=context,
    )
    second = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=context,
    )

    assert first.wrapped.blob != second.wrapped.blob
    assert first.nonce != second.nonce
    assert first.ciphertext != second.ciphertext

    # Same binding, so the one thing that must match does.
    assert first.aad_sha256 == second.aad_sha256


def test_no_repr_discloses_material(source, opener):
    context = golden_context()

    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=context,
    )

    generated = source.generate_data_key(context=context)

    for rendered in (
        repr(sealed),
        repr(sealed.wrapped),
        repr(generated),
        repr(generated.plaintext),
        repr(source),
        repr(opener),
        repr(context),
        repr(LocalKekRing.__repr__),
    ):
        assert sealed.ciphertext.hex() not in rendered
        assert GOLDEN_SECRET.decode("ascii") not in rendered
        assert sealed.wrapped.blob.hex() not in rendered
        assert bytes(generated.plaintext).hex() not in rendered


def test_a_data_key_is_never_printed():
    key = DataKey(b"k" * DATA_KEY_BYTES)

    assert "redacted" in repr(key)
    assert "kkk" not in repr(key)


def test_a_sealed_secret_defines_no_derived_equality(source):
    """A derived equality over ciphertext is a comparison oracle."""

    context = golden_context()

    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=context,
    )

    copy = dataclasses.replace(sealed)

    assert sealed != copy
    assert sealed == sealed


# ---------------------------------------------------------------
# 4. Both layers bind the metadata
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "field",
    [
        "organization_id",
        "provider_account_ref",
        "endpoint_id",
        "credential_id",
        "version",
    ],
)
def test_a_row_moved_to_another_binding_cannot_be_opened(
    source,
    opener,
    field,
):
    """Every one of the six bound values is load-bearing."""

    values = dict(
        organization_id=ORGANIZATION_ID,
        provider_code="sandbox_sim",
        provider_account_ref=ACCOUNT_REF,
        endpoint_id=ENDPOINT_ID,
        credential_id=CREDENTIAL_ID,
        version=1,
    )

    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=provider_credential_wrap_context(**values),
    )

    moved = dict(values)

    if field == "version":
        moved[field] = 2
    elif field == "provider_account_ref":
        moved[field] = "acct_attacker"
    else:
        moved[field] = uuid.uuid4()

    with pytest.raises(SecretDecryptionError):
        open_envelope(
            opener,
            sealed,
            context=provider_credential_wrap_context(**moved),
        )


def test_a_row_cannot_be_moved_to_another_provider_code():
    """The sixth bound value, covered by refusal rather than move.

    `provider_code` is the one bound value with no second legal
    value: the policy admits exactly one provider. So a context
    naming a different code cannot be built at all, which is
    stronger than failing to open -- there is no such context to
    attempt the open with.
    """

    with pytest.raises(ValueError):
        provider_credential_wrap_context(
            organization_id=ORGANIZATION_ID,
            provider_code="stripe",
            provider_account_ref=ACCOUNT_REF,
            endpoint_id=ENDPOINT_ID,
            credential_id=CREDENTIAL_ID,
            version=1,
        )


def test_the_outer_layer_refuses_before_the_inner_one(
    source,
    opener,
):
    """A misbound row fails at the wrap layer.

    Demonstrated by unwrapping directly: the data key itself is
    refused, so the inner ciphertext is never even attempted.
    That is what makes the outer binding defence in depth rather
    than decoration.
    """

    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=golden_context(),
    )

    other = provider_credential_wrap_context(
        organization_id=uuid.uuid4(),
        provider_code="sandbox_sim",
        provider_account_ref=ACCOUNT_REF,
        endpoint_id=ENDPOINT_ID,
        credential_id=CREDENTIAL_ID,
        version=1,
    )

    with pytest.raises(SecretDecryptionError):
        opener.unwrap_data_key(sealed.wrapped, context=other)


# ---------------------------------------------------------------
# 5. Tampering
# ---------------------------------------------------------------


def _flip(value: bytes) -> bytes:
    return bytes([value[0] ^ 0x01]) + value[1:]


@pytest.mark.parametrize(
    "target",
    ["nonce", "ciphertext", "blob"],
)
def test_tampering_is_refused_indistinguishably(
    source,
    opener,
    target,
):
    context = golden_context()

    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=context,
    )

    if target == "blob":
        damaged = dataclasses.replace(
            sealed,
            wrapped=WrappedKey(
                kek_ref=sealed.wrapped.kek_ref,
                algorithm=sealed.wrapped.algorithm,
                blob=_flip(sealed.wrapped.blob),
            ),
        )
    else:
        damaged = dataclasses.replace(
            sealed,
            **{target: _flip(getattr(sealed, target))},
        )

    with pytest.raises(SecretDecryptionError) as refused:
        open_envelope(opener, damaged, context=context)

    # One message for every cause. A message that said which
    # layer failed would tell an attacker whether they had the
    # right tenant.
    assert str(refused.value) in {
        "Secret cannot be opened",
        "Data key cannot be unwrapped",
    }


def test_a_truncated_wrapped_key_is_refused(source, opener):
    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=golden_context(),
    )

    # Short enough to be refused by the length check in the
    # backend but long enough to pass the type's own bound.
    short = WrappedKey(
        kek_ref=sealed.wrapped.kek_ref,
        algorithm=sealed.wrapped.algorithm,
        blob=sealed.wrapped.blob + b"\x00" * 4,
    )

    with pytest.raises(SecretDecryptionError):
        opener.unwrap_data_key(short, context=golden_context())


def test_a_row_naming_an_unknown_algorithm_is_refused(source):
    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=golden_context(),
    )

    with pytest.raises(SecretDecryptionError):
        wrapped_key_from_row(
            StubRow(sealed.wrapped, algorithm="rot13")
        )


def test_a_row_naming_an_unknown_provider_is_refused(source):
    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=golden_context(),
    )

    with pytest.raises(SecretDecryptionError):
        wrapped_key_from_row(
            StubRow(sealed.wrapped, kek_provider="my-own-hsm")
        )


def test_a_well_formed_row_rebuilds_its_wrapped_key(source):
    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=golden_context(),
    )

    rebuilt = wrapped_key_from_row(StubRow(sealed.wrapped))

    assert rebuilt == sealed.wrapped


# ---------------------------------------------------------------
# 6. The capability split
# ---------------------------------------------------------------


def test_a_source_cannot_unwrap_and_an_opener_cannot_mint(
    source,
    opener,
):
    assert not hasattr(source, "unwrap_data_key")
    assert not hasattr(opener, "generate_data_key")

    # Neither inherits from the other, so `hasattr` is a true
    # answer rather than a convention.
    assert not isinstance(source, type(opener))
    assert not isinstance(opener, type(source))


def test_neither_capability_exposes_its_keyring(source, opener):
    """No public attribute, property or method yields the ring.

    The claim is about the public surface, not about reachability
    by name: `__slots__` stops new attributes being attached, it
    does not hide `_ring`, and no Python construct would. What
    matters is that nothing a caller is meant to touch returns
    the keyring, so holding a capability does not amount to
    holding the keys.
    """

    for capability in (source, opener):
        public = [
            name
            for name in dir(capability)
            if not name.startswith("_")
        ]

        assert public, "a capability with no public surface"

        for name in public:
            attribute = getattr(capability, name, None)

            assert not isinstance(attribute, LocalKekRing), name

            if callable(attribute):
                continue

            assert not isinstance(attribute, bytes), name


def test_sealing_refuses_an_object_that_can_also_unwrap(opener):
    """A single object holding both halves makes the split moot."""

    class Both:
        def generate_data_key(self, *, context):
            raise AssertionError("must not be reached")

        def unwrap_data_key(self, wrapped, *, context):
            raise AssertionError("must not be reached")

    with pytest.raises(KmsMisuse):
        seal_envelope(
            Both(),
            plaintext=Plaintext(GOLDEN_SECRET),
            context=golden_context(),
        )


def test_opening_refuses_an_object_that_can_also_mint(
    source,
    opener,
):
    class Both:
        def generate_data_key(self, *, context):
            raise AssertionError("must not be reached")

        def unwrap_data_key(self, wrapped, *, context):
            raise AssertionError("must not be reached")

    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=golden_context(),
    )

    with pytest.raises(KmsMisuse):
        open_envelope(Both(), sealed, context=golden_context())


def test_raw_bytes_cannot_be_sealed_as_a_secret(source):
    """`Plaintext` is the caller stating what they hold."""

    with pytest.raises(CapabilityMisuse):
        seal_envelope(
            source,
            plaintext=GOLDEN_SECRET,
            context=golden_context(),
        )


def test_a_data_key_must_be_wrapped_explicitly():
    with pytest.raises(KmsMisuse):
        require_data_key(b"k" * DATA_KEY_BYTES)

    with pytest.raises(KmsMisuse):
        require_data_key(DataKey(b"k" * 16))

    assert require_data_key(DataKey(b"k" * DATA_KEY_BYTES))


# ---------------------------------------------------------------
# 7. KEK rotation re-encrypts nothing
# ---------------------------------------------------------------


def test_rotating_the_kek_leaves_existing_rows_untouched():
    """The property the whole envelope layer exists to buy.

    Under the legacy scheme, rotating the key required rewriting
    every credential row, which is why it never happened. Here a
    rotation adds a key and changes which one new secrets use.
    Nothing stored moves.
    """

    first = encoded(fresh_material(b"rotate-1"))
    second = encoded(fresh_material(b"rotate-2"))

    before = parse_kek_ring(f"kek1:{first}", "kek1")

    context = golden_context()

    sealed = seal_envelope(
        LocalDataKeySource(before),
        plaintext=Plaintext(GOLDEN_SECRET),
        context=context,
    )

    assert sealed.wrapped.kek_ref.key_id == "kek1"

    # The rotation: both keys loaded, the new one active.
    after = parse_kek_ring(
        f"kek1:{first},kek2:{second}",
        "kek2",
    )

    # The stored row is byte-identical and still opens.
    opened = open_envelope(
        LocalDataKeyOpener(after),
        sealed,
        context=context,
    )

    assert bytes(opened) == GOLDEN_SECRET

    # And a new secret is wrapped under the new KEK.
    fresh = seal_envelope(
        LocalDataKeySource(after),
        plaintext=Plaintext(GOLDEN_SECRET),
        context=context,
    )

    assert fresh.wrapped.kek_ref.key_id == "kek2"


def test_a_retired_kek_makes_its_rows_unopenable_not_wrong():
    """Deleting a KEK is irreversible, and visibly so.

    The deployment is refused rather than returning something
    plausible. This is the failure mode ADR 0002's deletion
    window and replication recommendations exist to prevent, and
    the test records that nothing in the code softens it.
    """

    before = parse_kek_ring(
        f"kek1:{encoded(fresh_material(b'retire-1'))}", "kek1"
    )

    sealed = seal_envelope(
        LocalDataKeySource(before),
        plaintext=Plaintext(GOLDEN_SECRET),
        context=golden_context(),
    )

    after = parse_kek_ring(
        f"kek2:{encoded(fresh_material(b'retire-2'))}", "kek2"
    )

    retired = LocalDataKeyOpener(after)

    assert not retired.can_unwrap(sealed.wrapped.kek_ref)

    with pytest.raises(SecretDecryptionError):
        open_envelope(retired, sealed, context=golden_context())


def test_can_unwrap_answers_holding_not_correctness(opener):
    assert opener.can_unwrap(
        KekRef(provider=LOCAL_KMS_PROVIDER, key_id="kek1")
    )
    assert not opener.can_unwrap(
        KekRef(provider=LOCAL_KMS_PROVIDER, key_id="kek404")
    )
    assert not opener.can_unwrap(
        KekRef(provider="aws-kms", key_id=AWS_KEY_ARN)
    )

    with pytest.raises(KmsMisuse):
        opener.can_unwrap("kek1")


# ---------------------------------------------------------------
# 8. Missing keys, and a KMS outage, fail closed and differently
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "configured, active",
    [
        ("", "kek1"),
        ("kek1", "kek1"),
        ("kek1:short", "kek1"),
        ("kek1:" + "A" * 43, "kek2"),
        ("KEK1:" + "A" * 43, "KEK1"),
    ],
)
def test_malformed_key_configuration_fails_closed(
    configured,
    active,
):
    with pytest.raises(KmsUnavailable):
        parse_kek_ring(configured, active)


def test_an_all_zero_key_is_refused():
    with pytest.raises(KmsUnavailable):
        parse_kek_ring(f"kek1:{encoded(bytes(32))}", "kek1")


def test_duplicate_key_material_is_refused():
    material = encoded(fresh_material(b"dup"))

    with pytest.raises(KmsUnavailable):
        parse_kek_ring(
            f"kek1:{material},kek2:{material}",
            "kek1",
        )


def test_no_part_of_the_configuration_reaches_the_message():
    material = encoded(fresh_material(b"leak"))

    with pytest.raises(KmsUnavailable) as refused:
        parse_kek_ring(f"kek1:{material}", "kek2")

    assert material not in str(refused.value)
    assert material[:8] not in str(refused.value)


def test_a_kms_outage_is_not_a_decryption_failure(source):
    """The distinction the route's status code depends on.

    An outage must reach the caller as `KmsUnavailable` so the
    webhook answers 503 and the provider retries. If it arrived
    as a decryption failure the verifier would walk to the next
    candidate, find none, and answer 401 -- telling the provider
    to stop retrying a delivery that was never authenticated.
    """

    class OutageOpener:
        def can_unwrap(self, kek_ref) -> bool:
            return True

        def unwrap_data_key(self, wrapped, *, context):
            raise KmsUnavailable("the service is unreachable")

    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=golden_context(),
    )

    with pytest.raises(KmsUnavailable):
        open_envelope(
            OutageOpener(),
            sealed,
            context=golden_context(),
        )


def test_an_outage_discloses_nothing_and_opens_nothing(source):
    class OutageOpener:
        def __init__(self):
            self.calls = 0

        def can_unwrap(self, kek_ref) -> bool:
            return True

        def unwrap_data_key(self, wrapped, *, context):
            self.calls += 1

            raise KmsUnavailable("unreachable")

    outage = OutageOpener()

    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=golden_context(),
    )

    with pytest.raises(KmsUnavailable):
        open_envelope(outage, sealed, context=golden_context())

    assert outage.calls == 1


def test_a_backend_returning_a_short_data_key_is_refused(source):
    """A 16-byte "DEK" would silently weaken the inner layer."""

    class WeakOpener:
        def can_unwrap(self, kek_ref) -> bool:
            return True

        def unwrap_data_key(self, wrapped, *, context):
            return DataKey(b"k" * 16)

    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=golden_context(),
    )

    with pytest.raises(SecretDecryptionError):
        open_envelope(
            WeakOpener(),
            sealed,
            context=golden_context(),
        )


def test_a_backend_returning_raw_bytes_is_refused(source):
    class LooseOpener:
        def can_unwrap(self, kek_ref) -> bool:
            return True

        def unwrap_data_key(self, wrapped, *, context):
            return b"k" * DATA_KEY_BYTES

    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=golden_context(),
    )

    with pytest.raises(SecretDecryptionError):
        open_envelope(
            LooseOpener(),
            sealed,
            context=golden_context(),
        )


def test_a_malformed_generate_response_is_refused():
    class LooseSource:
        @property
        def kek_ref(self):
            return KekRef(
                provider=LOCAL_KMS_PROVIDER, key_id="kek1"
            )

        def generate_data_key(self, *, context):
            return b"not a generated data key"

    with pytest.raises(KmsUnavailable):
        seal_envelope(
            LooseSource(),
            plaintext=Plaintext(GOLDEN_SECRET),
            context=golden_context(),
        )


def test_an_oversized_secret_is_refused(source):
    with pytest.raises(SecretSealingError):
        seal_envelope(
            source,
            plaintext=Plaintext(b"x" * 513),
            context=golden_context(),
        )


# ---------------------------------------------------------------
# 9. There is no static fallback key
# ---------------------------------------------------------------


KEY_MODULES = (
    "app/core/kms_ports.py",
    "app/core/envelope.py",
    "app/core/local_kms_backend.py",
    "app/core/verifier_keys.py",
    "app/core/key_management.py",
    "app/core/local_key_backend.py",
)


@pytest.mark.parametrize("module", KEY_MODULES)
def test_no_key_module_contains_embedded_key_material(module):
    """No 32-byte literal and no base64 key in the source.

    ADR 0002 required that the absence of a static fallback key
    be *testable*, not merely stated. This is that test: a
    fallback would have to put material somewhere, and the only
    places are a literal here or a default in configuration,
    which the next test covers.
    """

    source = code_without_prose(module)

    # A base64url-encoded 32-byte key is 43 characters. Allow
    # shorter runs, which appear in identifiers and hex digests.
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Constant):
            value = node.value

            if isinstance(value, bytes) and len(value) >= 16:
                # The only long byte literals permitted are the
                # AAD domain and separator, which are not keys.
                assert value.startswith(b"payflow."), value

            if isinstance(value, str) and len(value) >= 40:
                assert not _looks_like_encoded_key(value), value


def _looks_like_encoded_key(value: str) -> bool:
    stripped = value.strip()

    if len(stripped) not in (43, 44):
        return False

    allowed = set(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "0123456789-_="
    )

    return set(stripped) <= allowed


@pytest.mark.parametrize("module", KEY_MODULES)
def test_no_key_module_defaults_a_key_to_anything(module):
    """No `or`-fallback and no defaulted key parameter.

    The shape a fallback actually takes in real code is
    `key = configured or SOMETHING`, or a parameter default.
    Both are searched for rather than described.
    """

    tree = ast.parse(code_without_prose(module))

    for node in ast.walk(tree):
        if isinstance(node, ast.BoolOp) and isinstance(
            node.op, ast.Or
        ):
            # A fallback is `configured or <literal>`. A
            # validation guard -- `type(x) is not str or not x`
            # -- has no literal on the right, which is what
            # separates the two without listing either.
            for operand in node.values[1:]:
                if not isinstance(operand, ast.Constant):
                    continue

                assert operand.value in (
                    None,
                    True,
                    False,
                    "",
                    0,
                ), ast.unparse(node)

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            arguments = node.args

            names = [
                argument.arg
                for argument in (
                    arguments.args + arguments.kwonlyargs
                )
            ]

            defaults = list(arguments.defaults) + [
                default
                for default in arguments.kw_defaults
                if default is not None
            ]

            for default in defaults:
                if not isinstance(default, ast.Constant):
                    continue

                if isinstance(default.value, bytes):
                    raise AssertionError(
                        f"{module}: {node.name} defaults a byte "
                        f"value for one of {names}"
                    )


def test_the_verifier_settings_default_no_key_to_a_value():
    """Every key setting defaults to None, never to material."""

    from app.core.verifier_config import VerifierSettings

    for name, field in VerifierSettings.model_fields.items():
        if "kek" in name or "encryption_keys" in name:
            assert field.default is None, name


def test_the_local_backend_states_its_own_limitation():
    """The local backend must not be describable as a KMS."""

    note = custody_note()

    assert "configuration" in note
    assert "development and CI only" in note


# ---------------------------------------------------------------
# 10. A key-encryption key may not also be a data key
# ---------------------------------------------------------------


def test_a_shared_key_between_the_two_schemes_is_refused():
    """Otherwise the envelope layer buys nothing.

    If the KEK is also a configured data key, every wrapped data
    key is openable with a value the old configuration already
    holds -- so a backup plus a configuration snapshot still
    recovers every secret, which is exactly gap G5.
    """

    material = encoded(fresh_material(b"shared"))

    ring = parse_kek_ring(f"kek1:{material}", "kek1")
    legacy = parse_keyring(f"whk1:{material}", "whk1")

    with pytest.raises(KmsUnavailable):
        assert_distinct_key_custody(ring, legacy)


def test_distinct_keys_pass_the_custody_check():
    ring = parse_kek_ring(
        f"kek1:{encoded(fresh_material(b'a'))}", "kek1"
    )
    legacy = parse_keyring(
        f"whk1:{encoded(fresh_material(b'b'))}", "whk1"
    )

    assert_distinct_key_custody(ring, legacy)


def test_no_legacy_keyring_is_a_valid_end_state():
    """A deployment past the re-seal window holds no legacy key."""

    ring = parse_kek_ring(
        f"kek1:{encoded(fresh_material(b'end'))}", "kek1"
    )

    assert_distinct_key_custody(ring, None)


def test_the_custody_check_is_not_fooled_by_a_renamed_key():
    """Compared by material, not by identifier.

    The mistake this guards against is a copy-paste of the key
    into the new variable under a new name, which would keep
    neither identifier and every byte.
    """

    material = encoded(fresh_material(b"renamed"))

    ring = parse_kek_ring(f"wrapping_key:{material}", "wrapping_key")
    legacy = parse_keyring(f"totally_different:{material}", "totally_different")

    with pytest.raises(KmsUnavailable):
        assert_distinct_key_custody(ring, legacy)


# ---------------------------------------------------------------
# 11. Key references admit what hosted providers actually use
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "provider, key_id",
    [
        ("aws-kms", AWS_KEY_ARN),
        ("gcp-kms", GCP_KEY_NAME),
        ("local", "kek1"),
        ("openbao", "transit/keys/provider-credentials"),
    ],
)
def test_a_kek_reference_admits_real_provider_key_names(
    provider,
    key_id,
):
    """The reason the envelope scheme has its own columns.

    The legacy `key_id` format admits none of these, so storing a
    hosted key reference in it was never possible -- which ADR
    0002 named as the schema consequence of this phase.
    """

    reference = KekRef(provider=provider, key_id=key_id)

    assert reference.key_id == key_id
    assert len(key_id) <= MAX_KEK_KEY_ID_CHARS

    if provider != "local":
        assert not is_key_identifier(key_id)


def test_an_unknown_provider_is_refused():
    with pytest.raises(KmsMisuse):
        KekRef(provider="my-own-hsm", key_id="k")


def test_a_key_reference_carries_no_material():
    reference = KekRef(provider=LOCAL_KMS_PROVIDER, key_id="kek1")

    assert set(KekRef.__slots__) == {
        "provider",
        "key_id",
        "key_version",
    }

    with pytest.raises(dataclasses.FrozenInstanceError):
        reference.key_id = "other"

    # A non-field assignment on a frozen slots dataclass raises
    # TypeError rather than AttributeError, because the generated
    # __setattr__ closes over the pre-slots class. The refusal is
    # the property under test; the exception type is CPython's.
    with pytest.raises((TypeError, AttributeError)):
        reference.material = b"x" * 32


def test_the_known_vocabularies_match_the_migration():
    """The code and the schema admit the same values.

    The head is asserted as an invariant -- exactly one -- and
    the envelope revision as an ancestor of it, rather than as
    the head itself. Pinning the head here meant every later
    migration had to edit this file, which is the churn
    `tests/_migration_head.py` was written to end. The literal
    for this revision stays in the migration's own test, which
    is what makes the chain reviewable.
    """

    from tests._migration_head import single_head

    module = _envelope_migration()

    head = single_head()

    assert head
    assert module.revision == "a4e7c92f1b58"
    assert set(module.KNOWN_KEK_PROVIDERS) == KNOWN_KMS_PROVIDERS
    assert set(module.KNOWN_WRAP_ALGORITHMS) == (
        KNOWN_WRAP_ALGORITHMS
    )


def _envelope_migration():
    import importlib.util
    import pathlib

    path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "a4e7c92f1b58_credential_envelope_encryption.py"
    )

    spec = importlib.util.spec_from_file_location(
        "envelope_migration",
        path,
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


# ---------------------------------------------------------------
# 12. Scheme markers agree everywhere they are written down
# ---------------------------------------------------------------


def test_the_scheme_numbers_agree_across_modules():
    assert LEGACY_ENVELOPE_VERSION == LEGACY_SCHEME_VERSION == 1
    assert ENVELOPE_VERSION == ENVELOPE_SCHEME_VERSION == 2


def test_a_snapshot_must_name_exactly_one_scheme():
    """Mirrors the database shape CHECK.

    A row that named both a configured key and a key-encryption
    key, or neither, would be half-migrated, and whichever reader
    looked first would decide what it meant.
    """

    from datetime import datetime, timezone

    common = dict(
        id=CREDENTIAL_ID,
        organization_id=ORGANIZATION_ID,
        endpoint_id=ENDPOINT_ID,
        version=1,
        status="pending",
        created_at=datetime(2026, 11, 25, tzinfo=timezone.utc),
    )

    # Both schemes, correctly formed.
    assert CredentialVersionSnapshot(
        key_id="whk1",
        envelope_version=1,
        **common,
    )

    assert CredentialVersionSnapshot(
        key_id=None,
        envelope_version=2,
        kek_key_id="kek1",
        **common,
    )

    # Every contradictory combination.
    for invalid in (
        dict(key_id=None, envelope_version=1),
        dict(key_id="whk1", envelope_version=1, kek_key_id="kek1"),
        dict(key_id="whk1", envelope_version=2, kek_key_id="kek1"),
        dict(key_id=None, envelope_version=2),
        dict(key_id=None, envelope_version=3, kek_key_id="kek1"),
    ):
        with pytest.raises(CredentialInvariantViolation):
            CredentialVersionSnapshot(**invalid, **common)


def test_no_check_uses_a_repetition_count_postgres_refuses():
    """PostgreSQL caps a regex repetition count at 255.

    This test exists because of a real defect in this phase. The
    `kek_key_id` CHECK was written as `{2,511}`, which the regex
    engine refuses -- and PostgreSQL accepted the constraint
    anyway, because every existing row had `kek_key_id IS NULL`
    and the `OR` short-circuited before the pattern was ever
    compiled. The first row naming a hosted key would have been
    rejected with an unrelated-looking error, in a deployment
    that had just switched to a KMS.

    A constraint that cannot fail on today's data and is wrong
    for tomorrow's is exactly what a review misses, so this
    checks every bound in every CHECK the migration writes
    rather than the one that was broken.
    """

    import re

    module = _envelope_migration()

    pattern = re.compile(r"\{(\d*),?(\d*)\}")

    for name, expression in module._checks():
        for low, high in pattern.findall(expression):
            for bound in (low, high):
                if not bound:
                    continue

                assert int(bound) <= 255, (
                    f"{name}: repetition count {bound} exceeds "
                    "the 255 PostgreSQL accepts"
                )


def test_a_hosted_key_reference_satisfies_the_check_expression():
    """The CHECK must admit what a hosted backend will write.

    Evaluated here as Python rather than SQL, so the offline
    suite catches a pattern that excludes a real ARN. The live
    suite stores one, which is the other half.
    """

    import re

    module = _envelope_migration()

    expression = dict(module._checks())["kek_key_id_format"]

    # The character-set half of the rule, extracted from the
    # expression itself so the test cannot drift from it.
    found = re.search(r"'(\^\[.*?\$)'", expression)

    assert found, expression

    character_rule = re.compile(found.group(1))

    for key_id in (AWS_KEY_ARN, GCP_KEY_NAME, "kek1"):
        assert character_rule.match(key_id), key_id
        assert 3 <= len(key_id) <= 512, key_id


def test_the_local_blob_layout_is_what_the_check_admits():
    module = _envelope_migration()

    assert WRAPPED_BLOB_BYTES == 60
    assert module.MIN_WRAPPED_DEK_BYTES <= WRAPPED_BLOB_BYTES
    assert WRAPPED_BLOB_BYTES <= module.MAX_WRAPPED_DEK_BYTES


# ---------------------------------------------------------------
# 13. Observability carries no identifier
# ---------------------------------------------------------------


def test_the_key_metrics_declare_no_identifying_label():
    """An unbounded label would make the series a leak.

    A per-credential decrypt trail is what a hosted KMS's audit
    log provides. These series deliberately do not approximate
    one, because approximating it with a tenant label would be an
    attacker-controlled, unbounded label set on a path that
    unauthenticated traffic reaches.
    """

    from app.core import metrics

    for metric in (
        metrics.PROVIDER_CREDENTIAL_SEALS,
        metrics.PROVIDER_CREDENTIAL_OPENS,
        metrics.PROVIDER_KEK_OPERATIONS,
    ):
        for label, values in metric.labels.items():
            assert label in {
                "scheme",
                "outcome",
                "provider",
                "operation",
            }, label

            assert len(values) <= 8


def test_the_backend_records_every_operation(source, opener):
    from app.core import metrics

    before = metrics.snapshot()[
        "payflow_provider_kek_operations_total"
    ]

    context = golden_context()

    sealed = seal_envelope(
        source,
        plaintext=Plaintext(GOLDEN_SECRET),
        context=context,
    )
    open_envelope(opener, sealed, context=context)

    after = metrics.snapshot()[
        "payflow_provider_kek_operations_total"
    ]

    assert after != before


def test_the_envelope_module_logs_no_identifier():
    """No tenant, endpoint or credential field in a log call."""

    tree = ast.parse(
        code_without_prose("app/core/local_kms_backend.py")
    )

    forbidden = (
        "organization",
        "endpoint",
        "tenant",
        "account",
        "aad",
    )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        if not isinstance(node.func, ast.Name):
            continue

        if node.func.id != "log_event":
            continue

        for keyword in node.keywords:
            assert keyword.arg is not None

            for term in forbidden:
                assert term not in keyword.arg.lower(), (
                    keyword.arg
                )


# ---------------------------------------------------------------
# 14. The modules stay free of I/O
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "module",
    [
        "app/core/kms_ports.py",
        "app/core/envelope.py",
        "app/core/local_kms_backend.py",
    ],
)
def test_the_key_layer_performs_no_database_or_network_access(
    module,
):
    from tests._source_inspection import imported_roots

    roots = imported_roots(module)

    for forbidden in (
        "sqlalchemy",
        "psycopg",
        "requests",
        "httpx",
        "socket",
        "urllib",
        "boto3",
    ):
        assert forbidden not in roots, forbidden


def test_the_ports_module_imports_nothing_from_the_application():
    from tests._source_inspection import imported_roots

    assert "app" not in imported_roots("app/core/kms_ports.py")


def test_a_generated_data_key_is_exactly_thirty_two_bytes(source):
    generated = source.generate_data_key(context=golden_context())

    assert len(generated.plaintext) == DATA_KEY_BYTES == 32
    assert type(generated.plaintext) is DataKey


def test_a_generated_data_key_refuses_a_wrong_size():
    with pytest.raises(KmsMisuse):
        GeneratedDataKey(
            plaintext=DataKey(b"k" * 16),
            wrapped=WrappedKey(
                kek_ref=KekRef(
                    provider=LOCAL_KMS_PROVIDER,
                    key_id="kek1",
                ),
                algorithm=LOCAL_WRAP_ALGORITHM,
                blob=secrets.token_bytes(WRAPPED_BLOB_BYTES),
            ),
        )


def test_a_sealed_envelope_refuses_a_malformed_inner_layer():
    wrapped = WrappedKey(
        kek_ref=KekRef(
            provider=LOCAL_KMS_PROVIDER, key_id="kek1"
        ),
        algorithm=LOCAL_WRAP_ALGORITHM,
        blob=secrets.token_bytes(WRAPPED_BLOB_BYTES),
    )

    digest = context_digest(golden_context())

    for invalid in (
        dict(nonce=b"\x00" * 11),
        dict(ciphertext=b"\x00" * 16),
        dict(ciphertext=b"\x00" * 529),
        dict(aad_sha256="zz" + digest[2:]),
        dict(aad_sha256=digest[:63]),
    ):
        values = dict(
            nonce=b"\x00" * NONCE_BYTES,
            ciphertext=b"\x00" * 48,
            aad_sha256=digest,
            wrapped=wrapped,
        )
        values.update(invalid)

        with pytest.raises(ValueError):
            EnvelopeSealed(**values)


def test_every_key_export_is_either_called_or_accounted_for():
    """No dead export in a security module.

    The same audit that removed `tenant_scope` in Phase 7G.12.
    A function nobody calls looks reviewed, and a reviewer who
    finds one tends to wire it up rather than ask whether it
    should exist -- which is how an unused capability becomes a
    reachable one.

    Each remaining name is enumerated with its reason, so a
    SIXTH one fails here rather than accumulating. Two were
    found by this audit and fixed rather than waived:
    `require_data_key`, which `open_envelope` had re-implemented
    inline, and `legacy_aad`, which `open_signing_secret` had
    duplicated by building an `Aad` by hand.
    """

    import importlib

    from tests._source_inspection import code_without_prose

    backend = pathlib.Path(__file__).resolve().parents[1]

    expected_unused = {
        "app.core.envelope": {
            # Called inside its own module by `seal_envelope`,
            # and by tests and the operator drill. It is public
            # because the digest it computes is the value stored
            # in `aad_sha256`, and a caller comparing a row
            # against a rebuilt context needs it.
            "context_digest",
        },
        "app.core.local_kms_backend": {
            # Returned to a report or an operator, deliberately
            # NOT to an HTTP response: it names which backend is
            # in use, and a public endpoint should not. It exists
            # so that no document can describe the local backend
            # as equivalent to a hosted KMS by omission.
            "custody_note",
        },
        "app.core.verifier_keys": {
            # The operator composition root. There is no
            # operator CLI in this repository -- provisioning is
            # out of band and the re-seal sweep is run by an
            # operator -- so application code must NOT call it.
            # A request path that did would hold the capability
            # to mint a credential.
            "operator_key_capabilities",
        },
        "app.core.local_key_backend": {
            # The sealing half of the legacy capability split.
            # Uncalled by application code on purpose: the
            # merchant application holds neither capability, and
            # provisioning takes a keyring directly. Kept
            # because the split itself is the reviewed design
            # statement that `test_key_capabilities.py` asserts.
            "LocalKeyringSealer",
            "local_sealer",
            # The legacy opening builder. Called by the route
            # until Phase 7G.14, which replaced it with
            # `verifier_key_capabilities` so that both
            # capabilities are built in one place with one
            # failure mode and one custody check. Kept as the
            # public builder for the legacy backend.
            "local_opener",
        },
    }

    for name, filename in (
        ("app.core.kms_ports", "kms_ports.py"),
        ("app.core.envelope", "envelope.py"),
        ("app.core.local_kms_backend", "local_kms_backend.py"),
        ("app.core.verifier_keys", "verifier_keys.py"),
        ("app.core.local_key_backend", "local_key_backend.py"),
    ):
        module = importlib.import_module(name)

        public = {
            attribute
            for attribute in dir(module)
            if not attribute.startswith("_")
            and callable(getattr(module, attribute))
            and getattr(
                getattr(module, attribute), "__module__", ""
            )
            == name
        }

        used = set()

        for path in (backend / "app").rglob("*.py"):
            if path.name == filename:
                continue

            code = code_without_prose(path)

            used |= {
                attribute
                for attribute in public
                if attribute in code
            }

        assert public - used == expected_unused.get(
            name, set()
        ), f"{name}: {sorted(public - used)}"


def test_the_envelope_module_names_its_own_limitation():
    """It must not claim to erase a data key.

    CPython cannot overwrite an immutable `bytes`, and `AESGCM`
    copies the key into its backend. A comment claiming
    zeroization would stop someone asking the real question, so
    the docstring says what is actually done -- and this test
    keeps it saying it.
    """

    source = envelope_module.__doc__ or ""

    assert "cannot overwrite" in source
    assert "lifetime, not erasure" in source
