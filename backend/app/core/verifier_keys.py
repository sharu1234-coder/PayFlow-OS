"""The verifier process's key capabilities, built in one place.

This is the composition root for decryption. It answers one
question -- "what may this process do with keys?" -- and it
answers it with objects that can only decrypt.

Why a single function rather than two builders called separately:

- **One failure mode.** A deployment is either able to open the
  credentials it holds or it is not. Two independent builders
  would let a process start with half a capability and discover
  the other half missing on the first delivery that needed it,
  which is a 503 attributed to the wrong cause.
- **One place to enforce custody.** The check that a
  key-encryption key is not also a legacy data-encryption key
  has to run somewhere both are visible, and that is here.
- **One place that knows the migration window is temporary.**
  The legacy capability is optional; the envelope capability is
  not. A deployment that has finished re-sealing drops the legacy
  variables and this function keeps working. A deployment that
  has not configured a KEK at all does not start serving.

What this module never does: build a sealer, build a data key
source, or return anything from which key material can be
recovered. Provisioning is an operator action with its own
identity, and the verifier process must not be able to mint a
credential whose secret it chose -- so the capability to do so is
not constructible here.
"""

from app.core.key_management import (
    KeyManagementUnavailable,
    load_provider_credential_keyring,
)
from app.core.key_ports import KeyCapabilityUnavailable
from app.core.kms_ports import KmsUnavailable
from app.core.local_key_backend import LocalKeyringOpener
from app.core.local_kms_backend import (
    LocalDataKeyOpener,
    LocalDataKeySource,
    LocalKekRing,
    assert_distinct_key_custody,
    parse_kek_ring,
)


# The key-management backends this build can construct. A
# deployment naming anything else is refused rather than silently
# falling back to the local one, which would be the single worst
# fallback this system could have: it would turn a
# misconfiguration into "encryption at rest under a key in the
# configuration file" while the deployment believed it had a KMS.
SUPPORTED_BACKENDS = frozenset({"local"})


def _legacy_keyring(settings):
    """The legacy keyring, or None when it is not configured.

    None is a valid and intended end state: once every credential
    is envelope-sealed, the legacy variables are removed and this
    process holds no key that decrypts a stored secret directly.

    Absent is distinguished from malformed. Absent means the
    deployment is past the migration window. Malformed means
    someone set the variable wrongly, and starting without the
    capability they thought they had configured would be the
    wrong answer -- so it is refused.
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

    if configured is None and active is None:
        return None

    if configured is None or active is None:
        raise KeyCapabilityUnavailable(
            "The legacy credential keyring is half configured"
        )

    try:
        return load_provider_credential_keyring(settings)

    except KeyManagementUnavailable:
        raise KeyCapabilityUnavailable(
            "The legacy credential keyring is not valid"
        ) from None


def _kek_ring(settings) -> LocalKekRing:
    """The key-encryption keyring. Required, never defaulted."""

    backend = getattr(
        settings,
        "provider_credential_kms_backend",
        None,
    )

    if backend not in SUPPORTED_BACKENDS:
        raise KmsUnavailable(
            "PROVIDER_CREDENTIAL_KMS_BACKEND names no backend "
            "this build implements"
        )

    configured = getattr(
        settings,
        "provider_credential_kek_keys",
        None,
    )

    active = getattr(
        settings,
        "provider_credential_active_kek_id",
        None,
    )

    if configured is None or active is None:
        raise KmsUnavailable(
            "Provider credential key wrapping is not configured"
        )

    reveal = getattr(configured, "get_secret_value", None)

    if reveal is None:
        raise KmsUnavailable(
            "Key-encryption keys must be a secret value"
        )

    return parse_kek_ring(reveal(), active)


def verifier_key_capabilities(settings):
    """The two open-only capabilities this process may hold.

    Returns ``(legacy_opener_or_None, data_key_opener)``.

    The envelope capability is never None. A process that cannot
    unwrap a data key cannot verify an envelope-sealed credential,
    and since that is the scheme every new credential uses, such a
    process must refuse to serve rather than answer every delivery
    with an authentication failure.

    Raises `KmsUnavailable` when the key-management service is not
    configured or not reachable, and `KeyCapabilityUnavailable`
    when the optional legacy keyring is present but unusable.
    Both are fail-closed; the route maps either to a 503.
    """

    ring = _kek_ring(settings)
    legacy = _legacy_keyring(settings)

    # Refused here, before either capability is handed out: a KEK
    # that is also a legacy data key wraps every data key under a
    # value the old configuration already exposes, so the
    # envelope layer would buy nothing while appearing to.
    assert_distinct_key_custody(ring, legacy)

    data_keys = LocalDataKeyOpener(ring)

    if legacy is None:
        return None, data_keys

    return LocalKeyringOpener(legacy), data_keys


def operator_key_capabilities(settings):
    """The capabilities the OPERATOR provisioning path may hold.

    Returns ``(legacy_keyring_or_None, data_key_source,
    data_key_opener)``.

    Separate from `verifier_key_capabilities` and never called by
    it. This one can mint data keys, which is exactly the
    authority the verifier process must not have, so the two live
    in named functions rather than in one function with a flag --
    a flag is something a request path can reach.

    Three objects, and the third is the one worth explaining. A
    re-seal must prove the row it just wrote opens before the
    transaction commits, and minting cannot verify: a
    `DataKeySource` has no unwrap, which is the capability split
    working as intended. So the operator path is handed a
    separate opener.

    The custody consequence is real and is recorded in this
    phase's report rather than smoothed over: ADR 0002 gives the
    verifier workload `Decrypt` only and the provisioning
    identity `Encrypt` only, and a re-seal needs both on the same
    key. A deployment unwilling to have any identity hold both
    must either re-seal in two passes with two identities, or
    create a short-lived migration identity that holds both and
    is removed when the window closes.

    The legacy keyring is returned because a re-seal needs it: a
    version 1 row must be opened with the key that sealed it
    before it can be sealed under a data key. It is None once the
    window is over, and `reseal_credential_version` then has
    nothing left to do.
    """

    ring = _kek_ring(settings)
    legacy = _legacy_keyring(settings)

    assert_distinct_key_custody(ring, legacy)

    return (
        legacy,
        LocalDataKeySource(ring),
        LocalDataKeyOpener(ring),
    )
