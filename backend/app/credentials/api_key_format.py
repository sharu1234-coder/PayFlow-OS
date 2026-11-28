"""Merchant API key material: generation, parsing and digests.

Pure value logic. No database access, no authorization and no
configuration lookups.

Key shape:

    pf_sk_<env>_<16 hex locator>_<43 base64url secret>

The locator is stored in the database and is safe to display. It
lets a presented key be found by index without the database ever
holding anything that can authenticate a request.

What is stored is SHA-256 over the ENTIRE presented key string,
locator included. Hashing the whole string binds the secret to its
locator, so a secret captured from one credential cannot be
replayed under another credential's locator.

Why SHA-256 and not Argon2: the secret is 256 bits of output from
secrets.token_bytes. There is no dictionary to search and no
plausible brute force, so a password-hashing work factor buys no
security here while adding a per-request CPU cost that is itself a
denial-of-service lever on an authentication path. Argon2 remains
correct for human-chosen passwords and is still used there.
"""

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass


KEY_PREFIX = "pf_sk"

SECRET_BYTES = 32
LOCATOR_HEX_CHARS = 16
ENCODED_SECRET_CHARS = 43

# Explicit, total, bidirectional. There is deliberately no default
# branch: an unrecognized environment token is an error, never a
# silent downgrade or upgrade between sandbox and live.
ENVIRONMENT_TOKENS = {
    "sandbox": "sbx",
    "live": "live",
}

TOKEN_ENVIRONMENTS = {
    token: environment
    for environment, token in ENVIRONMENT_TOKENS.items()
}

# Only sandbox credentials may exist until a separately approved
# live-readiness review. The database enforces this as well.
ISSUABLE_ENVIRONMENTS = frozenset({"sandbox"})

_LOCATOR_PATTERN = re.compile(
    r"pf_sk_(sbx|live)_([0-9a-f]{16})\Z",
    flags=re.ASCII,
)

_KEY_PATTERN = re.compile(
    r"pf_sk_(sbx|live)_([0-9a-f]{16})_([A-Za-z0-9_-]{43})\Z",
    flags=re.ASCII,
)

# Shortest legal key: "pf_sk_sbx_" + 16 + "_" + 43.
MIN_KEY_CHARS = 10 + LOCATOR_HEX_CHARS + 1 + ENCODED_SECRET_CHARS

# Longest legal key: "pf_sk_live_" + 16 + "_" + 43.
MAX_KEY_CHARS = 11 + LOCATOR_HEX_CHARS + 1 + ENCODED_SECRET_CHARS

MAX_LOCATOR_CHARS = 11 + LOCATOR_HEX_CHARS


class ApiKeyFormatError(ValueError):
    """Sanitized format failure.

    The message never contains any part of the presented key.
    """


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class GeneratedApiKey:
    """A freshly minted key, including its one-time plaintext.

    The plaintext exists only in this object and in the HTTP
    response of the request that created it. Nothing persists it,
    so re-disclosure is impossible by construction rather than by
    policy.

    repr and equality are suppressed: a derived repr would place
    the live secret into any traceback or log line that happened
    to include this object.
    """

    environment: str
    key_identifier: str
    secret: str
    secret_sha256: str

    def __repr__(self) -> str:
        return (
            "GeneratedApiKey("
            f"environment={self.environment!r}, "
            f"key_identifier={self.key_identifier!r}, "
            "secret=<redacted>"
            ")"
        )


@dataclass(frozen=True, slots=True)
class ParsedApiKey:
    """The non-secret routing information in a presented key."""

    environment: str
    key_identifier: str


def _encode_secret(raw: bytes) -> str:
    # base64url without padding, matching ENCODED_SECRET_CHARS.
    return (
        base64.urlsafe_b64encode(raw)
        .decode("ascii")
        .rstrip("=")
    )


def is_key_identifier(value) -> bool:
    """True when value is a well-formed, storable key locator."""

    return (
        type(value) is str
        and _LOCATOR_PATTERN.fullmatch(value) is not None
    )


def build_key_identifier(environment: str, locator_hex: str) -> str:
    """Compose the storable, displayable key locator."""

    token = ENVIRONMENT_TOKENS.get(environment)

    if token is None:
        raise ApiKeyFormatError("Unrecognized key environment")

    if (
        type(locator_hex) is not str
        or re.fullmatch(
            r"[0-9a-f]{16}", locator_hex, flags=re.ASCII
        )
        is None
    ):
        raise ApiKeyFormatError("Invalid key locator")

    return f"{KEY_PREFIX}_{token}_{locator_hex}"


def generate_api_key(environment: str) -> GeneratedApiKey:
    """Mint a new credential's material.

    This function reads the operating system CSPRNG. It performs no
    I/O in the sense this package forbids: nothing is persisted,
    transmitted or looked up.
    """

    if environment not in ISSUABLE_ENVIRONMENTS:
        raise ApiKeyFormatError(
            "Key environment is not issuable"
        )

    locator_hex = secrets.token_bytes(8).hex()
    key_identifier = build_key_identifier(
        environment,
        locator_hex,
    )

    secret_part = _encode_secret(
        secrets.token_bytes(SECRET_BYTES)
    )

    presented = f"{key_identifier}_{secret_part}"

    return GeneratedApiKey(
        environment=environment,
        key_identifier=key_identifier,
        secret=presented,
        secret_sha256=api_key_digest(presented),
    )


def parse_api_key(presented: str) -> ParsedApiKey:
    """Validate a presented key's shape and extract its locator.

    Parsing proves nothing about authenticity. It only establishes
    that the string is well formed and which credential row to
    look for.
    """

    if type(presented) is not str:
        raise ApiKeyFormatError("Invalid API key")

    # Bound the work before any further processing.
    if not MIN_KEY_CHARS <= len(presented) <= MAX_KEY_CHARS:
        raise ApiKeyFormatError("Invalid API key")

    match = _KEY_PATTERN.fullmatch(presented)

    if match is None:
        raise ApiKeyFormatError("Invalid API key")

    environment = TOKEN_ENVIRONMENTS.get(match.group(1))

    if environment is None:
        raise ApiKeyFormatError("Invalid API key")

    return ParsedApiKey(
        environment=environment,
        key_identifier=build_key_identifier(
            environment,
            match.group(2),
        ),
    )


def api_key_digest(presented: str) -> str:
    """SHA-256 hex digest over the whole presented key string."""

    if type(presented) is not str or not presented:
        raise ApiKeyFormatError("Invalid API key")

    if len(presented) > MAX_KEY_CHARS:
        raise ApiKeyFormatError("Invalid API key")

    return hashlib.sha256(
        presented.encode("utf-8")
    ).hexdigest()


def verify_api_key_digest(
    presented: str,
    stored_digest: str,
) -> bool:
    """Constant-time comparison of a presented key to its digest."""

    if (
        type(stored_digest) is not str
        or re.fullmatch(
            r"[0-9a-f]{64}", stored_digest, flags=re.ASCII
        )
        is None
    ):
        return False

    try:
        candidate = api_key_digest(presented)
    except ApiKeyFormatError:
        return False

    return secrets.compare_digest(candidate, stored_digest)
