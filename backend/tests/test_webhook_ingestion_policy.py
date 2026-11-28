"""Admission policy tests.

Pure policy: no database, no network, no HTTP client, no clock.
Every rate-limit test advances a supplied timestamp rather than
sleeping, which is the reason the limiter is a pure function.
"""

import ast
import pathlib

import pytest

from tests._source_inspection import (
    code_without_prose,
    imported_roots,
)

from app.payments.webhook_contracts import MAX_EVENT_BYTES
from app.payments.webhook_ingestion_policy import (
    AUTHENTICATION_OUTCOMES,
    JSON_MEDIA_TYPE,
    MAX_WEBHOOK_BODY_BYTES,
    RATE_LIMIT_CAPACITY,
    RATE_LIMIT_REFILL_PER_SECOND,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    UNAUTHENTICATED_DETAIL,
    AdmissionDecision,
    AdmissionOutcome,
    BucketState,
    detail_for,
    is_endpoint_token_shaped,
    is_json_media_type,
    new_bucket,
    parse_content_length,
    plan_admission,
    plan_rate_limit,
    status_code_for,
)


POLICY_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "app"
    / "payments"
    / "webhook_ingestion_policy.py"
)

VALID_TOKEN = "A" * 43
VALID_SIGNATURE = "v1=" + ("a" * 64)
VALID_TIMESTAMP = "1795400000"


def admit(**overrides):
    """Admission arguments that pass, with targeted overrides."""

    arguments = {
        "endpoint_token": VALID_TOKEN,
        "content_type": JSON_MEDIA_TYPE,
        "content_length": "128",
        "signature": VALID_SIGNATURE,
        "timestamp": VALID_TIMESTAMP,
    }

    arguments.update(overrides)

    return plan_admission(**arguments)


# ---------------------------------------------------------------
# The policy stays pure
# ---------------------------------------------------------------


def test_the_policy_performs_no_io():
    """No import in this module may reach the outside world."""

    imported = imported_roots(POLICY_PATH)

    forbidden = {
        "sqlalchemy",
        "fastapi",
        "starlette",
        "requests",
        "httpx",
        "socket",
        "logging",
        "time",
        "datetime",
        "os",
        "subprocess",
        "secrets",
        "random",
    }

    assert not (imported & forbidden), imported & forbidden

    # The only first-party import permitted is the pure contracts
    # module, which supplies the shared body limit.
    assert imported <= {
        "app",
        "dataclasses",
        "enum",
        "re",
    }, imported


def test_the_policy_imports_no_service_or_api_module():
    code = code_without_prose(POLICY_PATH)

    assert "app.services" not in code
    assert "app.api" not in code
    assert "app.models" not in code
    assert "app.core" not in code


def test_the_body_limit_is_the_verifier_limit():
    """Admitting a body the verifier would refuse is wasted work."""

    assert MAX_WEBHOOK_BODY_BYTES == MAX_EVENT_BYTES


def test_the_signature_and_timestamp_headers_are_lowercase():
    # Header lookups are case-insensitive in Starlette only when
    # the key is lowercase, so these constants must be.
    assert SIGNATURE_HEADER == SIGNATURE_HEADER.lower()
    assert TIMESTAMP_HEADER == TIMESTAMP_HEADER.lower()


# ---------------------------------------------------------------
# A well-formed request is admitted
# ---------------------------------------------------------------


def test_a_well_formed_request_is_admitted():
    decision = admit()

    assert decision.outcome is AdmissionOutcome.ACCEPT
    assert decision.admitted is True
    assert decision.declared_length == 128
    assert decision.status_code == 202


def test_a_charset_parameter_is_accepted():
    decision = admit(
        content_type="application/json; charset=utf-8",
    )

    assert decision.admitted is True


def test_an_uppercase_media_type_is_accepted():
    decision = admit(content_type="APPLICATION/JSON")

    assert decision.admitted is True


def test_a_body_at_exactly_the_limit_is_admitted():
    decision = admit(
        content_length=str(MAX_WEBHOOK_BODY_BYTES),
    )

    assert decision.admitted is True


# ---------------------------------------------------------------
# Framing refusals
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "content_type",
    [
        None,
        "",
        "text/plain",
        "application/xml",
        "application/x-www-form-urlencoded",
        "multipart/form-data; boundary=x",
        # A structured suffix is a different format with
        # different parsing rules and is not accepted.
        "application/vnd.provider+json",
        "*/*",
        "application/json-patch+json",
        123,
    ],
)
def test_a_non_json_media_type_is_refused(content_type):
    decision = admit(content_type=content_type)

    assert (
        decision.outcome
        is AdmissionOutcome.UNSUPPORTED_MEDIA_TYPE
    )
    assert decision.status_code == 415


@pytest.mark.parametrize(
    "content_length",
    [
        None,
        "",
        "abc",
        "-1",
        "+5",
        " 5",
        "5 ",
        "0x10",
        "1.5",
        "5,5",
        "99999999999999999999",
        123,
    ],
)
def test_an_unusable_content_length_is_refused(content_length):
    decision = admit(content_length=content_length)

    assert decision.outcome is AdmissionOutcome.LENGTH_REQUIRED
    assert decision.status_code == 411


def test_an_oversized_declared_body_is_refused():
    decision = admit(
        content_length=str(MAX_WEBHOOK_BODY_BYTES + 1),
    )

    assert decision.outcome is AdmissionOutcome.BODY_TOO_LARGE
    assert decision.status_code == 413
    assert decision.declared_length == MAX_WEBHOOK_BODY_BYTES + 1


def test_a_zero_length_body_is_refused():
    decision = admit(content_length="0")

    assert decision.outcome is AdmissionOutcome.EMPTY_BODY
    assert decision.status_code == 400


def test_framing_is_checked_before_the_endpoint_token():
    """An oversized body is reported as such, not as a 401.

    Framing is a property of the caller's own request. Reporting
    it reveals nothing about stored state, and reporting it first
    avoids buffering a body we will refuse anyway.
    """

    decision = admit(
        endpoint_token="not-a-token",
        content_length=str(MAX_WEBHOOK_BODY_BYTES + 1),
    )

    assert decision.outcome is AdmissionOutcome.BODY_TOO_LARGE


# ---------------------------------------------------------------
# Authentication refusals are indistinguishable
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "token",
    [
        None,
        "",
        "short",
        "A" * 42,
        "A" * 44,
        "A" * 42 + "=",
        "A" * 42 + "+",
        "A" * 42 + "/",
        "A" * 42 + " ",
        "A" * 42 + "\n",
        "../../etc/passwd",
        123,
    ],
)
def test_a_malformed_endpoint_token_is_refused(token):
    decision = admit(endpoint_token=token)

    assert (
        decision.outcome
        is AdmissionOutcome.MALFORMED_ENDPOINT_TOKEN
    )
    assert decision.status_code == 401
    assert decision.detail == UNAUTHENTICATED_DETAIL


def test_a_url_safe_token_alphabet_is_accepted():
    assert is_endpoint_token_shaped("-_" + "A" * 41) is True


def test_a_missing_signature_is_refused():
    decision = admit(signature=None)

    assert decision.outcome is AdmissionOutcome.MISSING_SIGNATURE
    assert decision.status_code == 401


@pytest.mark.parametrize(
    "signature",
    [
        "",
        "v1=",
        "a" * 64,
        "v1=" + "a" * 63,
        "v1=" + "a" * 65,
        "v1=" + "A" * 64,
        "v2=" + "a" * 64,
        "V1=" + "a" * 64,
        "v1=" + "g" * 64,
        "v1=" + "a" * 64 + " ",
        " v1=" + "a" * 64,
        123,
    ],
)
def test_a_malformed_signature_is_refused(signature):
    decision = admit(signature=signature)

    assert (
        decision.outcome is AdmissionOutcome.MALFORMED_SIGNATURE
    )
    assert decision.status_code == 401


def test_a_missing_timestamp_is_refused():
    decision = admit(timestamp=None)

    assert decision.outcome is AdmissionOutcome.MISSING_TIMESTAMP
    assert decision.status_code == 401


@pytest.mark.parametrize(
    "timestamp",
    [
        "",
        "0",
        "0795400000",
        "123",
        "17954000001234",
        "1795400000.5",
        "-1795400000",
        " 1795400000",
        "1795400000 ",
        "abcdefghij",
        123,
    ],
)
def test_a_malformed_timestamp_is_refused(timestamp):
    decision = admit(timestamp=timestamp)

    assert (
        decision.outcome is AdmissionOutcome.MALFORMED_TIMESTAMP
    )
    assert decision.status_code == 401


def test_every_authentication_outcome_is_identical():
    """The decisive property: no stage is distinguishable."""

    statuses = set()
    details = set()

    for outcome in AUTHENTICATION_OUTCOMES:
        statuses.add(status_code_for(outcome))
        details.add(detail_for(outcome))

        decision = AdmissionDecision(outcome=outcome)

        assert decision.reveals_stage is False

    assert statuses == {401}
    assert details == {UNAUTHENTICATED_DETAIL}


def test_the_authentication_set_covers_every_credential_stage():
    """A new credential-stage outcome must join the uniform set."""

    assert AUTHENTICATION_OUTCOMES == frozenset({
        AdmissionOutcome.MALFORMED_ENDPOINT_TOKEN,
        AdmissionOutcome.MISSING_SIGNATURE,
        AdmissionOutcome.MALFORMED_SIGNATURE,
        AdmissionOutcome.MISSING_TIMESTAMP,
        AdmissionOutcome.MALFORMED_TIMESTAMP,
    })


def test_no_outcome_message_names_a_credential_or_secret():
    for outcome in AdmissionOutcome:
        if outcome is AdmissionOutcome.ACCEPT:
            continue

        message = detail_for(outcome).lower()

        for word in (
            "secret",
            "credential",
            "key",
            "token",
            "signature",
            "hmac",
            "endpoint",
            "revoked",
            "expired",
        ):
            assert word not in message, (outcome, word)


def test_every_outcome_has_a_status_and_a_detail():
    for outcome in AdmissionOutcome:
        assert isinstance(status_code_for(outcome), int)

        if outcome is AdmissionOutcome.ACCEPT:
            continue

        assert isinstance(detail_for(outcome), str)
        assert detail_for(outcome)


def test_the_accept_outcome_reports_202():
    """Accepted, not processed. 202 is the honest status."""

    assert status_code_for(AdmissionOutcome.ACCEPT) == 202


# ---------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------


def test_rate_limiting_precedes_every_other_check():
    """A limited client causes no digest and no row read."""

    decision = plan_admission(
        endpoint_token=None,
        content_type="text/plain",
        content_length=None,
        signature=None,
        timestamp=None,
        rate_limited=True,
        retry_after_seconds=7,
    )

    assert decision.outcome is AdmissionOutcome.RATE_LIMITED
    assert decision.status_code == 429
    assert decision.retry_after_seconds == 7


def test_retry_after_is_never_zero_when_limited():
    decision = plan_admission(
        endpoint_token=VALID_TOKEN,
        content_type=JSON_MEDIA_TYPE,
        content_length="10",
        signature=VALID_SIGNATURE,
        timestamp=VALID_TIMESTAMP,
        rate_limited=True,
        retry_after_seconds=0,
    )

    assert decision.retry_after_seconds == 1


def test_a_fresh_client_is_allowed():
    decision = plan_rate_limit(None, now=1000.0)

    assert decision.allowed is True
    assert decision.state.tokens == RATE_LIMIT_CAPACITY - 1


def test_a_burst_is_allowed_up_to_capacity():
    state = None
    now = 1000.0

    for _ in range(RATE_LIMIT_CAPACITY):
        decision = plan_rate_limit(state, now=now)

        assert decision.allowed is True

        state = decision.state

    assert state.tokens == pytest.approx(0.0)


def test_the_request_after_capacity_is_refused():
    state = None
    now = 1000.0

    for _ in range(RATE_LIMIT_CAPACITY):
        state = plan_rate_limit(state, now=now).state

    decision = plan_rate_limit(state, now=now)

    assert decision.allowed is False
    assert decision.retry_after_seconds >= 1


def test_capacity_recovers_at_the_refill_rate():
    state = None
    now = 1000.0

    for _ in range(RATE_LIMIT_CAPACITY):
        state = plan_rate_limit(state, now=now).state

    assert plan_rate_limit(state, now=now).allowed is False

    # One full token's worth of time, and exactly one request.
    later = now + (1.0 / RATE_LIMIT_REFILL_PER_SECOND)

    first = plan_rate_limit(state, now=later)

    assert first.allowed is True
    assert plan_rate_limit(first.state, now=later).allowed is False


def test_capacity_is_capped_no_matter_how_long_it_idles():
    state = BucketState(tokens=0.0, updated_at=0.0)

    decision = plan_rate_limit(state, now=10_000_000.0)

    assert decision.allowed is True
    assert decision.state.tokens <= RATE_LIMIT_CAPACITY


def test_a_clock_moving_backwards_grants_no_capacity():
    """A clock adjustment must not be a free refill."""

    state = None
    now = 1000.0

    for _ in range(RATE_LIMIT_CAPACITY):
        state = plan_rate_limit(state, now=now).state

    # Time jumps backwards by an hour.
    decision = plan_rate_limit(state, now=now - 3600.0)

    assert decision.allowed is False


def test_a_new_bucket_starts_at_capacity():
    assert new_bucket(now=5.0).tokens == float(
        RATE_LIMIT_CAPACITY
    )
    assert new_bucket(now=5.0).updated_at == 5.0


@pytest.mark.parametrize(
    "capacity,refill",
    [(0, 1.0), (-1, 1.0), (1, 0.0), (1, -1.0)],
)
def test_a_nonsensical_limit_configuration_is_refused(
    capacity,
    refill,
):
    with pytest.raises(ValueError):
        plan_rate_limit(
            None,
            now=1.0,
            capacity=capacity,
            refill_per_second=refill,
        )


def test_retry_after_rounds_up_to_whole_seconds():
    # A bucket needing 0.4 tokens at 2/second needs 0.2s, which
    # must round up to 1 rather than down to 0.
    state = BucketState(tokens=0.6, updated_at=1000.0)

    decision = plan_rate_limit(
        state,
        now=1000.0,
        capacity=10,
        refill_per_second=2.0,
    )

    assert decision.allowed is False
    assert decision.retry_after_seconds == 1


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------


@pytest.mark.parametrize(
    "value,expected",
    [
        ("0", 0),
        ("1", 1),
        ("16384", 16384),
        ("abc", None),
        (None, None),
    ],
)
def test_parse_content_length(value, expected):
    assert parse_content_length(value) == expected


def test_is_json_media_type_rejects_non_strings():
    assert is_json_media_type(None) is False
    assert is_json_media_type(b"application/json") is False
