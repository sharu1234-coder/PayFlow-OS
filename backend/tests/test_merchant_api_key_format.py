"""Merchant API key material contract tests.

Offline. No database, no network.

The properties pinned here are the ones an attacker would attack:
the key carries enough entropy, its digest binds the secret to its
locator, parsing never guesses an environment, and the plaintext
never reaches a repr.
"""

import base64
import re

import pytest

from app.credentials.api_key_format import (
    ENCODED_SECRET_CHARS,
    ENVIRONMENT_TOKENS,
    ISSUABLE_ENVIRONMENTS,
    MAX_KEY_CHARS,
    MIN_KEY_CHARS,
    SECRET_BYTES,
    TOKEN_ENVIRONMENTS,
    ApiKeyFormatError,
    api_key_digest,
    build_key_identifier,
    generate_api_key,
    is_key_identifier,
    parse_api_key,
    verify_api_key_digest,
)


def test_generated_key_round_trips():
    material = generate_api_key("sandbox")

    parsed = parse_api_key(material.secret)

    assert parsed.environment == "sandbox"
    assert parsed.key_identifier == material.key_identifier
    assert verify_api_key_digest(
        material.secret,
        material.secret_sha256,
    )


def test_generated_keys_are_unique():
    keys = {generate_api_key("sandbox").secret for _ in range(50)}
    locators = {
        generate_api_key("sandbox").key_identifier
        for _ in range(50)
    }

    assert len(keys) == 50
    assert len(locators) == 50


def test_generated_key_has_the_expected_shape():
    material = generate_api_key("sandbox")

    assert material.secret.startswith(
        f"{material.key_identifier}_"
    )
    assert len(material.secret) == MIN_KEY_CHARS
    assert MIN_KEY_CHARS <= len(material.secret) <= MAX_KEY_CHARS

    secret_part = material.secret[
        len(material.key_identifier) + 1:
    ]

    assert len(secret_part) == ENCODED_SECRET_CHARS

    # The secret part must decode to a full 32 bytes of entropy.
    decoded = base64.urlsafe_b64decode(secret_part + "=")
    assert len(decoded) == SECRET_BYTES


def test_secret_entropy_is_not_degenerate():
    """A constant or low-entropy secret would be catastrophic."""
    decoded = [
        base64.urlsafe_b64decode(
            generate_api_key("sandbox").secret[-43:] + "="
        )
        for _ in range(20)
    ]

    assert len(set(decoded)) == 20

    for value in decoded:
        assert len(set(value)) > 8, value.hex()


def test_digest_is_hex_sha256_of_the_whole_key():
    import hashlib

    material = generate_api_key("sandbox")

    expected = hashlib.sha256(
        material.secret.encode("utf-8")
    ).hexdigest()

    assert material.secret_sha256 == expected
    assert re.fullmatch(r"[0-9a-f]{64}", material.secret_sha256)


def test_digest_binds_the_secret_to_its_locator():
    """A secret lifted onto another locator must not verify.

    Hashing the whole presented string, locator included, is what
    makes this true. Hashing only the secret part would let a
    captured secret be replayed under a different credential's
    locator.
    """

    first = generate_api_key("sandbox")
    second = generate_api_key("sandbox")

    secret_part = first.secret[len(first.key_identifier) + 1:]

    transplanted = f"{second.key_identifier}_{secret_part}"

    assert transplanted != first.secret
    assert not verify_api_key_digest(
        transplanted,
        first.secret_sha256,
    )
    assert not verify_api_key_digest(
        transplanted,
        second.secret_sha256,
    )


def test_verification_rejects_a_mutated_key():
    material = generate_api_key("sandbox")

    for index in (0, 5, 12, 30, len(material.secret) - 1):
        original = material.secret[index]
        replacement = "A" if original != "A" else "B"

        mutated = (
            material.secret[:index]
            + replacement
            + material.secret[index + 1:]
        )

        assert not verify_api_key_digest(
            mutated,
            material.secret_sha256,
        ), index


@pytest.mark.parametrize(
    "stored",
    ["", None, "a" * 63, "a" * 65, "A" * 64, 12345],
)
def test_verification_rejects_a_malformed_stored_digest(stored):
    material = generate_api_key("sandbox")

    assert not verify_api_key_digest(material.secret, stored)


def test_verification_rejects_a_malformed_presented_key():
    material = generate_api_key("sandbox")

    for candidate in ("", None, "nonsense", 42, "x" * 500):
        assert not verify_api_key_digest(
            candidate,
            material.secret_sha256,
        )


# --- Parsing never guesses -----------------------------------------


@pytest.mark.parametrize(
    "candidate",
    [
        "",
        None,
        42,
        "pf_sk_sbx_" + "0" * 16,
        "pf_sk_sbx_" + "0" * 16 + "_",
        "pf_sk_sbx_" + "0" * 16 + "_" + "A" * 42,
        "pf_sk_sbx_" + "0" * 16 + "_" + "A" * 44,
        "pf_sk_prod_" + "0" * 16 + "_" + "A" * 43,
        "pf_sk_" + "0" * 16 + "_" + "A" * 43,
        "pf_pk_sbx_" + "0" * 16 + "_" + "A" * 43,
        "PF_SK_SBX_" + "0" * 16 + "_" + "A" * 43,
        "pf_sk_sbx_" + "G" * 16 + "_" + "A" * 43,
        "pf_sk_sbx_" + "0" * 15 + "_" + "A" * 43,
        " pf_sk_sbx_" + "0" * 16 + "_" + "A" * 43,
        "pf_sk_sbx_" + "0" * 16 + "_" + "A" * 42 + "!",
        "pf_sk_sbx_" + "0" * 16 + "_" + "A" * 43 + "\n",
    ],
)
def test_parsing_rejects_malformed_keys(candidate):
    with pytest.raises(ApiKeyFormatError):
        parse_api_key(candidate)


def test_parsing_never_defaults_an_environment():
    """There is no fallback branch mapping unknown to sandbox."""
    for token in ("prod", "test", "SBX", "sandbox", ""):
        candidate = (
            f"pf_sk_{token}_" + "0" * 16 + "_" + "A" * 43
        )

        if token in TOKEN_ENVIRONMENTS:
            continue

        with pytest.raises(ApiKeyFormatError):
            parse_api_key(candidate)


def test_environment_token_mapping_is_bijective():
    assert len(ENVIRONMENT_TOKENS) == len(TOKEN_ENVIRONMENTS)

    for environment, token in ENVIRONMENT_TOKENS.items():
        assert TOKEN_ENVIRONMENTS[token] == environment


def test_live_keys_are_not_issuable_yet():
    """Live credentials await a separate readiness review."""
    assert ISSUABLE_ENVIRONMENTS == frozenset({"sandbox"})
    assert "live" in ENVIRONMENT_TOKENS

    with pytest.raises(ApiKeyFormatError):
        generate_api_key("live")


@pytest.mark.parametrize(
    "environment",
    ["", None, "production", "SANDBOX", "sbx", 1],
)
def test_generation_rejects_unknown_environments(environment):
    with pytest.raises(ApiKeyFormatError):
        generate_api_key(environment)


def test_a_live_locator_still_parses():
    """Parsing a live key must work even before issuing is enabled.

    A key minted after a future live review must not be rejected
    by the parser, and the parser must report it as live rather
    than silently treating it as sandbox.
    """

    candidate = "pf_sk_live_" + "0" * 16 + "_" + "A" * 43

    parsed = parse_api_key(candidate)

    assert parsed.environment == "live"
    assert parsed.key_identifier == "pf_sk_live_" + "0" * 16


# --- Locators ------------------------------------------------------


def test_build_key_identifier_matches_generation():
    material = generate_api_key("sandbox")

    locator_hex = material.key_identifier.rsplit("_", 1)[1]

    assert (
        build_key_identifier("sandbox", locator_hex)
        == material.key_identifier
    )


@pytest.mark.parametrize(
    "locator_hex",
    ["", None, "0" * 15, "0" * 17, "G" * 16, "0" * 8, "ABCDEF0123456789"],
)
def test_build_key_identifier_rejects_bad_locators(locator_hex):
    with pytest.raises(ApiKeyFormatError):
        build_key_identifier("sandbox", locator_hex)


def test_build_key_identifier_rejects_unknown_environments():
    with pytest.raises(ApiKeyFormatError):
        build_key_identifier("production", "0" * 16)


def test_is_key_identifier_accepts_only_locators():
    material = generate_api_key("sandbox")

    assert is_key_identifier(material.key_identifier)
    assert is_key_identifier("pf_sk_live_" + "0" * 16)

    # A full key is not a locator.
    assert not is_key_identifier(material.secret)

    for candidate in ("", None, 42, "pf_sk_sbx_", "pf_sk_sbx_xyz"):
        assert not is_key_identifier(candidate)


def test_locator_fits_the_database_column():
    from app.core.model_base import Base
    import app.models  # noqa: F401

    column = Base.metadata.tables[
        "payflow.merchant_api_credentials"
    ].columns["key_identifier"]

    longest = len("pf_sk_live_") + 16

    assert column.type.length == longest
    assert len(generate_api_key("sandbox").key_identifier) <= longest


# --- The plaintext never reaches a repr ----------------------------


def test_generated_key_repr_is_redacted():
    material = generate_api_key("sandbox")

    text = repr(material)

    assert material.secret not in text
    assert "redacted" in text

    # The locator is safe to display and is useful in logs.
    assert material.key_identifier in text


def test_generated_key_is_not_formatted_into_strings_by_default():
    material = generate_api_key("sandbox")

    assert material.secret not in f"{material}"
    assert material.secret not in str(material)
    assert material.secret not in "{!r}".format(material)


def test_generated_key_has_no_derived_equality():
    first = generate_api_key("sandbox")

    assert first == first
    assert first != generate_api_key("sandbox")


# --- Digest input bounds -------------------------------------------


def test_digest_rejects_an_oversized_input():
    with pytest.raises(ApiKeyFormatError):
        api_key_digest("x" * (MAX_KEY_CHARS + 1))


@pytest.mark.parametrize("candidate", ["", None, 42])
def test_digest_rejects_invalid_input(candidate):
    with pytest.raises(ApiKeyFormatError):
        api_key_digest(candidate)


def test_digest_is_deterministic_and_collision_free_for_unicode():
    """Non-ascii input must not collapse to one digest."""
    first = api_key_digest("ünïcode-a")
    second = api_key_digest("ünïcode-b")

    assert first != second
    assert first == api_key_digest("ünïcode-a")
