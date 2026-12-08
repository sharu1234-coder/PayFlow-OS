"""The merchant product's offline properties.

Phase 7G.16. No database, no HTTP server, no network.

Four kinds of check live here, and the structural ones are the
reason the file exists: several of this phase's security
properties are *absences* -- no cookie read on the checkout, no
organization in a merchant API path, no secret in any listing
model -- and an absence cannot be tested by exercising a code
path. It has to be asserted against the source.
"""

import ast
import inspect
import pathlib
import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from tests._source_inspection import code_without_prose


BACKEND = pathlib.Path(__file__).resolve().parents[1]

APP = BACKEND / "app"

WEB = APP / "web"

API = APP / "api"


# ===============================================================
# A. Checkout token and expiry policy
# ===============================================================


def test_a_minted_token_is_well_formed_and_unguessable():
    from app.payments.checkout_policy import (
        CHECKOUT_TOKEN_PREFIX,
        TOKEN_CHARS,
        checkout_token_digest,
        generate_checkout_token,
        is_checkout_token,
    )

    minted = [generate_checkout_token() for _ in range(64)]

    for material in minted:
        assert material.token.startswith(
            f"{CHECKOUT_TOKEN_PREFIX}_"
        )
        assert len(material.token) == TOKEN_CHARS
        assert is_checkout_token(material.token)
        assert material.digest == checkout_token_digest(
            material.token
        )
        assert len(material.digest) == 64

    # 256 bits of CSPRNG output: sixty-four draws must all differ.
    assert len({item.token for item in minted}) == 64
    assert len({item.digest for item in minted}) == 64


def test_a_token_object_never_reprs_its_secret():
    """A traceback must not become a working checkout URL."""

    from app.payments.checkout_policy import (
        generate_checkout_token,
    )

    material = generate_checkout_token()

    assert material.token not in repr(material)
    assert "redacted" in repr(material)

    # And the same for the service's issued-session object.
    from app.services.checkout_sessions import (
        IssuedCheckoutSession,
    )

    issued = IssuedCheckoutSession(
        id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        order_id=uuid.uuid4(),
        status="open",
        created_at=datetime.now(timezone.utc),
        expires_at=datetime.now(timezone.utc),
        created_via="api",
        return_url=None,
        token="pf_cs_" + "a" * 43,
        superseded=0,
    )

    assert "pf_cs_" not in repr(issued)
    assert "redacted" in repr(issued)


@pytest.mark.parametrize(
    "candidate",
    [
        "",
        "pf_cs_",
        "pf_cs_" + "a" * 42,
        "pf_cs_" + "a" * 44,
        "pf_cs_" + "!" * 43,
        "PF_CS_" + "a" * 43,
        "pf_sk_sbx_" + "0" * 16 + "_" + "a" * 43,
        " pf_cs_" + "a" * 43,
        "pf_cs_" + "a" * 43 + " ",
        None,
        12345,
        b"pf_cs_" + b"a" * 43,
    ],
)
def test_a_mis_shaped_token_is_refused(candidate):
    from app.payments.checkout_policy import (
        CheckoutPolicyError,
        checkout_token_digest,
        is_checkout_token,
    )

    assert not is_checkout_token(candidate)

    with pytest.raises(CheckoutPolicyError):
        checkout_token_digest(candidate)


def test_the_expiry_window_is_bounded_in_both_directions():
    from app.payments.checkout_policy import (
        DEFAULT_LIFETIME_MINUTES,
        MAX_LIFETIME_MINUTES,
        MIN_LIFETIME_MINUTES,
        CheckoutPolicyError,
        plan_checkout_expiry,
    )

    now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)

    assert plan_checkout_expiry(now) == now + timedelta(
        minutes=DEFAULT_LIFETIME_MINUTES
    )

    assert plan_checkout_expiry(
        now, MIN_LIFETIME_MINUTES
    ) == now + timedelta(minutes=MIN_LIFETIME_MINUTES)

    assert plan_checkout_expiry(
        now, MAX_LIFETIME_MINUTES
    ) == now + timedelta(minutes=MAX_LIFETIME_MINUTES)

    for bad in (
        0,
        -1,
        MIN_LIFETIME_MINUTES - 1,
        MAX_LIFETIME_MINUTES + 1,
        True,
        1.5,
        "30",
        None,
    ):
        with pytest.raises(CheckoutPolicyError):
            plan_checkout_expiry(now, bad)


def test_a_naive_creation_time_is_refused():
    """One clock, and it is the database's, which is aware."""

    from app.payments.checkout_policy import (
        CheckoutPolicyError,
        plan_checkout_expiry,
    )

    with pytest.raises(CheckoutPolicyError):
        plan_checkout_expiry(datetime(2026, 11, 28, 12, 0))


# ===============================================================
# B. The return URL, which is the one attacker-controlled value
# ===============================================================


@pytest.mark.parametrize(
    "candidate",
    [
        "https://shop.example.com/thanks",
        "https://shop.example.com/thanks?order=1",
        "https://a.test/",
        "https://sub.domain.example.co.in/x/y",
    ],
)
def test_an_https_return_url_is_accepted(candidate):
    from app.payments.checkout_policy import validate_return_url

    assert (
        validate_return_url(candidate, allow_loopback=False)
        == candidate
    )


@pytest.mark.parametrize(
    "candidate",
    [
        # Plain HTTP off the loopback.
        "http://evil.test/",
        "http://192.168.1.1/",
        # Not a web scheme at all.
        "javascript:alert(1)",
        "data:text/html;base64,PHNjcmlwdD4=",
        "ftp://evil.test/",
        "file:///etc/passwd",
        "vbscript:msgbox(1)",
        # Embedded credentials: reads as the first host, resolves
        # to the second.
        "https://pay.example.com@evil.test/",
        "https://pay.example.com:x@evil.test/",
        # A fragment never reaches a server.
        "https://a.test/#frag",
        # No host.
        "https://",
        "https:///path",
        # Protocol-relative, which inherits our scheme.
        "//evil.test/",
        # Control characters that could terminate an
        # attribute. A *trailing* one is stripped, which is
        # ordinary input handling and leaves a clean URL, so
        # every case here is embedded.
        "https://a.test/\r\nX",
        "https://a\x00.test/",
        "https://a.test/\x7fx",
        "https://a.test/a\nb",
        # Over the length bound.
        "https://a.test/" + "x" * 600,
    ],
)
def test_a_dangerous_return_url_is_refused(candidate):
    """An open redirector on a payment domain is a phishing
    primitive worth more than most bugs in the payment path."""

    from app.payments.checkout_policy import (
        CheckoutPolicyError,
        validate_return_url,
    )

    with pytest.raises(CheckoutPolicyError):
        validate_return_url(candidate, allow_loopback=False)


def test_loopback_http_is_accepted_only_in_the_sandbox():
    """Integrators develop against their own machine.

    Refusing that outright pushes them towards disabling
    validation, which is worse. The allowance is an exact host
    set, so `localhost.evil.test` is not a loopback host.
    """

    from app.payments.checkout_policy import (
        CheckoutPolicyError,
        validate_return_url,
    )

    for candidate in (
        "http://localhost:3000/done",
        "http://127.0.0.1:8000/done",
    ):
        assert (
            validate_return_url(candidate, allow_loopback=True)
            == candidate
        )

        with pytest.raises(CheckoutPolicyError):
            validate_return_url(candidate, allow_loopback=False)

    for impostor in (
        "http://localhost.evil.test/",
        "http://notlocalhost/",
        "http://127.0.0.1.evil.test/",
    ):
        with pytest.raises(CheckoutPolicyError):
            validate_return_url(impostor, allow_loopback=True)


def test_an_absent_return_url_passes_through():
    from app.payments.checkout_policy import validate_return_url

    for empty in (None, "", "   "):
        assert (
            validate_return_url(empty, allow_loopback=False)
            is None
        )


# ===============================================================
# C. Money, and Indian digit grouping
# ===============================================================


@pytest.mark.parametrize(
    ("digits", "expected"),
    [
        ("0", "0"),
        ("1", "1"),
        ("99", "99"),
        ("100", "100"),
        ("999", "999"),
        ("1000", "1,000"),
        ("99999", "99,999"),
        ("100000", "1,00,000"),
        ("249900", "2,49,900"),
        ("1000000", "10,00,000"),
        ("10000000", "1,00,00,000"),
        ("123456789", "12,34,56,789"),
        ("1000000000", "1,00,00,00,000"),
        ("10000000000", "10,00,00,00,000"),
    ],
)
def test_indian_grouping_is_lakh_and_crore(digits, expected):
    """The detail no templated design gets right.

    A merchant in Chennai reading an eight-digit figure grouped
    in threes has to stop and count, and a settlement figure
    misread by a factor of ten ends in a support call.
    """

    from app.web.money import group_indian

    assert group_indian(digits) == expected


@pytest.mark.parametrize(
    ("minor", "currency", "expected"),
    [
        (249900, "INR", "₹2,499.00"),
        (24990000, "INR", "₹2,49,900.00"),
        (1, "INR", "₹0.01"),
        (0, "INR", "₹0.00"),
        (100, "INR", "₹1.00"),
        # Grouped in threes outside India.
        (24990000, "USD", "$249,900.00"),
        # No minor unit.
        (100, "JPY", "¥100"),
        # Three decimal places.
        (1234567, "KWD", "KWD 1,234.567"),
        # Unknown symbol falls back to the ISO code, which is
        # never wrong where a guessed symbol can be.
        (249900, "AED", "AED 2,499.00"),
    ],
)
def test_an_amount_renders_exactly(minor, currency, expected):
    from app.web.money import format_amount

    assert format_amount(minor, currency) == expected


def test_no_amount_is_ever_computed_as_a_float():
    """Integer arithmetic only, through the whole module.

    A float divide on a large paisa figure loses the paisa, and
    the loss is silent. Asserted structurally as well as by
    value, because a future edit could reintroduce it.
    """

    from app.web import money

    source = code_without_prose(
        pathlib.Path(money.__file__)
    )

    # Floor division and modulo, never true division. The
    # first draft of this check looked for "/ divisor",
    # which matches "// divisor" too -- it would have passed
    # whatever the code did.
    assert "// divisor" in source
    assert "% divisor" in source
    assert "float(" not in source
    assert "round(" not in source
    assert "Decimal" not in source

    # Every "/" in the module is part of a "//".
    for index, character in enumerate(source):
        if character != "/":
            continue

        assert "//" in source[index - 1 : index + 2], (
            source[max(0, index - 40) : index + 40]
        )

    # And the largest amount the platform admits round-trips
    # exactly.
    from app.payments.contracts import MAX_MINOR_UNITS

    rendered = money.format_minor_units(MAX_MINOR_UNITS, "INR")

    assert (
        int(rendered.replace(",", "").replace(".", ""))
        == MAX_MINOR_UNITS
    )


@pytest.mark.parametrize(
    ("minor", "currency"),
    [
        (-1, "INR"),
        (1.5, "INR"),
        (True, "INR"),
        ("100", "INR"),
        (100, "inr"),
        (100, "RUPEE"),
        (100, "IN"),
        (100, ""),
    ],
)
def test_a_nonsense_amount_is_refused(minor, currency):
    from app.web.money import format_minor_units

    with pytest.raises((TypeError, ValueError)):
        format_minor_units(minor, currency)


# ===============================================================
# D. Escaping is the default
# ===============================================================


HOSTILE = (
    "<script>alert('x')</script>",
    '"><img src=x onerror=alert(1)>',
    "'; DROP TABLE payments; --",
    "</title><script>x</script>",
    "&lt;already escaped&gt;",
    "‮RTL override",
)


@pytest.mark.parametrize("value", HOSTILE)
def test_every_substituted_value_is_escaped(value):
    from app.web.render import html

    rendered = str(html("<p>{}</p>", value))

    # The point is not that the word "onerror" disappears --
    # it survives as harmless text -- but that it can never
    # become an attribute, because the angle brackets that
    # would open a tag are gone.
    body = rendered[len("<p>") : -len("</p>")]

    for character in ("<", ">", '"', "'"):
        assert character not in body, (character, body)

    assert "<script" not in rendered.lower()

    # The same in attribute position, where an unescaped
    # quote would end the attribute and start another.
    attributed = str(html('<a title="{}">x</a>', value))

    inner = attributed[len('<a title="') : -len('">x</a>')]

    for character in ("<", ">", '"', "'"):
        assert character not in inner, (character, inner)


@pytest.mark.parametrize("value", HOSTILE)
def test_join_escapes_bare_strings_beside_safe_markup(value):
    from app.web.render import Markup, html, join

    rendered = str(
        join([html("<b>{}</b>", "ok"), value], " ")
    )

    assert "<b>ok</b>" in rendered
    assert "<script" not in rendered.lower()


def test_raw_is_the_only_way_to_bypass_escaping():
    """And it is called only on markup this package built.

    Named `raw` so every place that trusts a string is one grep
    away. The call sites are pinned here: a new one is a
    deliberate edit that fails this test first.
    """

    callers = {}

    for path in sorted(WEB.rglob("*.py")):
        if path.name == "render.py":
            # Where it is defined.
            continue

        code = code_without_prose(path)

        found = re.findall(r"\braw\s*\(", code)

        if found:
            callers[path.name] = len(found)

    # `raw` is defined in render.py and currently called nowhere:
    # every page composes through `html` and `join`, which escape.
    # If that changes, this test says where.
    assert callers == {}, callers


def test_a_markup_template_must_be_a_literal_string():
    """So a caller cannot pass attacker-controlled template text.

    `html(value)` with a hostile `value` as the TEMPLATE would
    place it unescaped. The type check makes the common mistake
    -- passing a variable -- fail only for non-str, so this also
    documents the real rule: the template is a literal in this
    package's source.
    """

    from app.web.render import html

    with pytest.raises(TypeError):
        html(b"<p>x</p>")

    with pytest.raises(TypeError):
        html(None)


def test_an_optional_attribute_renders_nothing_when_absent():
    from app.web.render import attribute

    assert str(attribute("title", None)) == ""
    assert str(attribute("hidden", False)) == ""
    assert str(attribute("required", True)) == " required"
    assert str(attribute("title", "x")) == ' title="x"'

    # Never the string "None".
    assert "None" not in str(attribute("title", None))


# ===============================================================
# E. The design system meets its own quality floor
# ===============================================================


def _relative_luminance(colour: str) -> float:
    value = colour.lstrip("#")

    channels = [
        int(value[index : index + 2], 16) / 255
        for index in (0, 2, 4)
    ]

    linear = [
        channel / 12.92
        if channel <= 0.04045
        else ((channel + 0.055) / 1.055) ** 2.4
        for channel in channels
    ]

    return (
        0.2126 * linear[0]
        + 0.7152 * linear[1]
        + 0.0722 * linear[2]
    )


def contrast(first: str, second: str) -> float:
    one = _relative_luminance(first)
    two = _relative_luminance(second)

    lighter, darker = max(one, two), min(one, two)

    return (lighter + 0.05) / (darker + 0.05)


#: Every foreground/background pair the pages actually use, in
#: both themes, with the ratio WCAG 2.2 requires: 4.5 for text,
#: 3.0 for a focus indicator and other non-text contrast.
CONTRAST_PAIRS = (
    ("light text on paper", "#141B2D", "#FDFDFB", 4.5),
    ("light muted on paper", "#4A5468", "#FDFDFB", 4.5),
    ("light muted on sunk", "#4A5468", "#F4F3EE", 4.5),
    ("light button label", "#FDFDFB", "#141B2D", 4.5),
    ("light paid", "#1A6B4A", "#EBF4EF", 4.5),
    ("light declined", "#A3231D", "#FBEDEC", 4.5),
    ("light pending", "#8A6A1F", "#FAF3E3", 4.5),
    ("light focus ring on paper", "#BC7A09", "#FDFDFB", 3.0),
    ("light focus ring on ink", "#BC7A09", "#141B2D", 3.0),
    ("dark text on paper", "#EDEEF2", "#11151F", 4.5),
    ("dark muted on paper", "#9AA3B5", "#11151F", 4.5),
    ("dark muted on sunk", "#9AA3B5", "#1A2030", 4.5),
    ("dark paid", "#5CC08F", "#16241E", 4.5),
    ("dark declined", "#E8827C", "#2A1917", 4.5),
    ("dark pending", "#D4A94A", "#26200F", 4.5),
    ("dark focus ring", "#E8A838", "#11151F", 3.0),
)


@pytest.mark.parametrize(
    ("label", "foreground", "background", "required"),
    CONTRAST_PAIRS,
)
def test_every_colour_pair_meets_wcag_aa(
    label,
    foreground,
    background,
    required,
):
    """Measured, not eyeballed.

    This is what picked the accent shade: the first marigold
    reached 2.64:1 against paper and a focus indicator owes a
    person 3.0.
    """

    ratio = contrast(foreground, background)

    assert ratio >= required, (
        label,
        f"{ratio:.2f} < {required}",
    )


def test_every_token_in_the_table_appears_in_the_stylesheet():
    """So the tested palette is the rendered palette."""

    from app.web.design import STYLESHEET, TOKENS

    for name, value in TOKENS.items():
        assert f"--{name}: {value};" in STYLESHEET, name


def test_the_tested_pairs_use_only_declared_tokens():
    """A pair invented for the test would prove nothing."""

    from app.web.design import STYLESHEET

    declared = set(
        re.findall(r"#[0-9A-Fa-f]{6}", STYLESHEET)
    )

    for label, foreground, background, _ in CONTRAST_PAIRS:
        assert foreground in declared, (label, foreground)
        assert background in declared, (label, background)


def test_the_stylesheet_respects_reduced_motion():
    from app.web.design import STYLESHEET

    assert "prefers-reduced-motion: no-preference" in STYLESHEET

    # The one animation is inside that query, so it does not
    # exist for someone who asked for less motion.
    animation = STYLESHEET.index("animation: pulse")
    guard = STYLESHEET.index("prefers-reduced-motion")

    assert guard < animation


def test_the_stylesheet_supports_dark_mode_from_one_token_set():
    from app.web.design import STYLESHEET

    assert "prefers-color-scheme: dark" in STYLESHEET

    # Every token is redefined in the dark block, so no colour
    # is left at its light value.
    from app.web.design import TOKENS

    dark = STYLESHEET[
        STYLESHEET.index("prefers-color-scheme: dark") :
    ]

    for name in TOKENS:
        assert f"--{name}:" in dark, name


def test_focus_is_never_removed():
    from app.web.design import STYLESHEET

    assert ":focus-visible" in STYLESHEET
    assert "outline: 2px solid" in STYLESHEET

    # The one thing a stylesheet must never say.
    assert "outline: none" not in STYLESHEET
    assert "outline:none" not in STYLESHEET
    assert "outline: 0" not in STYLESHEET


def test_the_stylesheet_loads_nothing_from_a_third_party():
    """No web font, no remote image, no @import."""

    from app.web.design import STYLESHEET

    for offender in (
        "@import",
        "http://",
        "https://",
        "fonts.googleapis",
        "fonts.gstatic",
        "url(",
    ):
        assert offender not in STYLESHEET, offender


def test_the_layout_is_responsive_to_a_small_phone():
    from app.web.design import STYLESHEET

    queries = re.findall(
        r"max-width:\s*([0-9.]+)rem", STYLESHEET
    )

    assert queries, "no responsive breakpoints at all"

    # The narrowest breakpoint must cover a 320px viewport,
    # which is 20rem at the default root size.
    assert min(float(value) for value in queries) <= 30


# ===============================================================
# F. Principals
# ===============================================================


def test_a_checkout_principal_is_built_in_exactly_one_module():
    """It is the narrowest authority in the product.

    Narrow authority is only narrow if it has one origin. This is
    the same structural check Phase 7G.15 applies to provider
    reference evidence.
    """

    builders = set()

    for path in sorted(APP.rglob("*.py")):
        code = code_without_prose(path)

        if re.search(r"CheckoutSessionPrincipal\s*\(", code):
            builders.add(
                path.relative_to(BACKEND).as_posix()
            )

    # Exactly ONE module constructs it. `payment_principals`
    # defines the class and never instantiates it, so it is
    # absent here -- which is the stronger claim: there is a
    # single place in the application where a payer's
    # authority comes into existence, and it is immediately
    # after a token digest selected exactly one row.
    assert builders == {
        "app/services/checkout_sessions.py",
    }, sorted(builders)


def test_an_api_credential_can_never_satisfy_a_forbidden_scope():
    from app.credentials.api_key_policy import (
        API_FORBIDDEN_SCOPES,
        API_GRANTABLE_SCOPES,
        MerchantApiPrincipal,
    )
    from app.services.payment_principals import (
        PrincipalDenied,
        authorize_principal,
    )

    organization = uuid.uuid4()

    # A credential that somehow holds every scope in existence.
    principal = MerchantApiPrincipal(
        organization_id=organization,
        key_identifier="pf_sk_sbx_" + "a" * 16,
        environment="sandbox",
        granted_scopes=frozenset(
            API_GRANTABLE_SCOPES | API_FORBIDDEN_SCOPES
        ),
    )

    for scope in sorted(API_FORBIDDEN_SCOPES):
        with pytest.raises(PrincipalDenied):
            authorize_principal(
                None,
                principal=principal,
                organization_id=organization,
                permission=scope,
            )

    # And the grantable ones still work, so the test is not
    # passing because everything is refused.
    for scope in sorted(API_GRANTABLE_SCOPES):
        authorize_principal(
            None,
            principal=principal,
            organization_id=organization,
            permission=scope,
        )


def test_a_principal_cannot_act_on_another_organization():
    from app.credentials.api_key_policy import (
        MerchantApiPrincipal,
    )
    from app.services.payment_principals import (
        CheckoutSessionPrincipal,
        PrincipalDenied,
        authorize_principal,
    )

    mine = uuid.uuid4()
    theirs = uuid.uuid4()
    order = uuid.uuid4()

    api = MerchantApiPrincipal(
        organization_id=mine,
        key_identifier="pf_sk_sbx_" + "a" * 16,
        environment="sandbox",
        granted_scopes=frozenset({"payments.read"}),
    )

    checkout = CheckoutSessionPrincipal(
        organization_id=mine,
        checkout_session_id=uuid.uuid4(),
        order_id=order,
    )

    for principal in (api, checkout):
        with pytest.raises(PrincipalDenied):
            authorize_principal(
                None,
                principal=principal,
                organization_id=theirs,
                permission="payments.read",
                order_id=order,
            )


def test_a_checkout_principal_without_an_order_is_refused():
    """Otherwise it would silently become tenant-wide."""

    from app.services.payment_principals import (
        CheckoutSessionPrincipal,
        PrincipalDenied,
        authorize_principal,
    )

    organization = uuid.uuid4()

    principal = CheckoutSessionPrincipal(
        organization_id=organization,
        checkout_session_id=uuid.uuid4(),
        order_id=uuid.uuid4(),
    )

    for order_id in (None, uuid.uuid4()):
        with pytest.raises(PrincipalDenied):
            authorize_principal(
                None,
                principal=principal,
                organization_id=organization,
                permission="payments.read",
                order_id=order_id,
            )

    # Its own order is permitted.
    authorize_principal(
        None,
        principal=principal,
        organization_id=organization,
        permission="payments.read",
        order_id=principal.order_id,
    )


def test_an_unrecognized_principal_raises_rather_than_denying():
    """A programming error must not look like a retryable 403."""

    from app.services.payment_principals import (
        authorize_principal,
    )

    for impostor in (
        None,
        object(),
        {"organization_id": uuid.uuid4()},
        "owner",
    ):
        with pytest.raises(TypeError):
            authorize_principal(
                None,
                principal=impostor,
                organization_id=uuid.uuid4(),
                permission="payments.read",
            )


def test_a_payer_is_recorded_as_anonymous_with_no_identifier():
    from app.services.payment_principals import (
        CheckoutSessionPrincipal,
        authorize_principal,
    )

    organization = uuid.uuid4()
    order = uuid.uuid4()

    actor = authorize_principal(
        None,
        principal=CheckoutSessionPrincipal(
            organization_id=organization,
            checkout_session_id=uuid.uuid4(),
            order_id=order,
        ),
        organization_id=organization,
        permission="payments.create",
        order_id=order,
    )

    assert actor.actor_type == "anonymous"
    assert actor.actor_id is None


def test_every_actor_type_a_principal_produces_is_in_the_schema():
    """The vocabulary is closed, so an invented type is unstorable."""

    from app.models import payment_audit as vocabulary
    from app.services.payment_principals import AuthorizedActor

    # The dataclass refuses an unrecognized type at construction.
    with pytest.raises(ValueError):
        AuthorizedActor(
            actor_type="superuser",
            actor_id=None,
            descriptor="x",
            organization_id=uuid.uuid4(),
        )

    for recognized in vocabulary.ACTOR_TYPES:
        AuthorizedActor(
            actor_type=recognized,
            actor_id=None,
            descriptor="x",
            organization_id=uuid.uuid4(),
        )


# ===============================================================
# G. Structural absences
# ===============================================================


def test_no_checkout_handler_reads_a_cookie():
    """The payer's authority is the token and nothing else.

    A merchant administrator with a dashboard session may open a
    checkout link. If these handlers consulted the cookie their
    browser attaches, a checkout page could act with whoever
    happened to be signed in.
    """

    code = code_without_prose(API / "checkout.py")

    for forbidden in (
        "Cookie",
        "require_user",
        "session_identity",
        "get_authenticated_user",
        "payflow_session",
        "require_authenticated_csrf",
    ):
        assert forbidden not in code, forbidden

    # And no handler declares a cookie parameter.
    tree = ast.parse(
        (API / "checkout.py").read_text(encoding="utf-8-sig")
    )

    for node in ast.walk(tree):
        if not isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            continue

        names = {
            argument.arg
            for argument in (
                node.args.posonlyargs
                + node.args.args
                + node.args.kwonlyargs
            )
        }

        assert "session_token" not in names, node.name
        assert "cookie" not in names, node.name


def test_no_merchant_api_route_takes_an_organization():
    """The strongest form of "the tenant comes from authorization".

    Not a comparison that could be written the wrong way round,
    but an absence of anything to compare.
    """

    tree = ast.parse(
        (API / "merchant_api.py").read_text(
            encoding="utf-8-sig"
        )
    )

    checked = 0

    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue

        if not node.name.endswith("_api"):
            continue

        checked += 1

        names = {
            argument.arg
            for argument in (
                node.args.posonlyargs
                + node.args.args
                + node.args.kwonlyargs
            )
        }

        for forbidden in (
            "organization_id",
            "organisation_id",
            "tenant_id",
            "org_id",
        ):
            assert forbidden not in names, (
                node.name,
                forbidden,
            )

    assert checked >= 6, checked

    # Nor does any route path contain one.
    from app.api.merchant_api import router

    for route in router.routes:
        assert "organization" not in route.path, route.path


def test_no_merchant_api_request_model_accepts_a_financial_fact():
    """A caller that could state a status could state success."""

    from app.api import merchant_api

    models = [
        value
        for value in vars(merchant_api).values()
        if inspect.isclass(value)
        and hasattr(value, "model_fields")
        and value.__name__.endswith("Request")
    ]

    assert len(models) >= 2, [m.__name__ for m in models]

    for model in models:
        fields = set(model.model_fields)

        for forbidden in (
            "status",
            "state",
            "provider_payment_id",
            "provider_code",
            "provider_reference",
            "attempt_id",
            "payment_id",
            "organization_id",
            "fee",
            "fee_minor_units",
            "settled",
            "paid",
            "captured",
        ):
            assert forbidden not in fields, (
                model.__name__,
                forbidden,
            )

        # And an unexpected field is a 422, never ignored.
        assert (
            model.model_config.get("extra") == "forbid"
        ), model.__name__


def test_only_the_creating_responses_carry_a_secret():
    """Display-once, asserted against every response model."""

    from app.api import merchant_api, merchant_credentials

    permitted = {
        # The checkout URL contains the session token.
        "CheckoutResponse": {"checkout_url"},
        # The API key itself.
        "IssuedCredentialResponse": {"secret"},
    }

    for module in (merchant_api, merchant_credentials):
        for name, value in vars(module).items():
            if not (
                inspect.isclass(value)
                and hasattr(value, "model_fields")
                and name.endswith("Response")
            ):
                continue

            fields = set(value.model_fields)

            allowed = permitted.get(name, set())

            for suspicious in (
                "secret",
                "token",
                "checkout_url",
                "url",
                "digest",
                "secret_sha256",
                "session_token_sha256",
                "password",
                "key",
            ):
                if suspicious in allowed:
                    continue

                assert suspicious not in fields, (
                    name,
                    suspicious,
                )


def test_no_service_selects_a_token_digest_into_a_summary():
    """A digest is still authentication material."""

    from app.services import checkout_sessions

    code = code_without_prose(
        pathlib.Path(checkout_sessions.__file__)
    )

    summary = code[
        code.index("_SUMMARY_COLUMNS") : code.index(
            "def list_checkout_sessions"
        )
    ]

    assert "session_token_sha256" not in summary

    # The dataclass has no such field either.
    assert (
        "session_token_sha256"
        not in checkout_sessions.CheckoutSessionSummary.__annotations__
    )


def test_the_web_package_renders_and_decides_nothing():
    """Pure rendering, so a page cannot become a decision point."""

    for path in sorted(WEB.rglob("*.py")):
        code = code_without_prose(path)

        for forbidden in (
            "Session",
            "db.execute",
            "db.scalar",
            "select(",
            "get_settings",
            "datetime.now",
            "time.time",
        ):
            assert forbidden not in code, (path.name, forbidden)


def test_the_security_headers_are_applied_by_every_rendering_route():
    """Per route, so one that forgets has none -- and is visible."""

    for module in ("checkout.py", "dashboard.py", "auth_pages.py"):
        code = code_without_prose(API / module)

        assert "apply_security_headers" in code, module

    from app.web.layout import SECURITY_HEADERS

    # The directives this phase depends on, by name, so a
    # relaxation is a deliberate edit.
    policy = SECURITY_HEADERS["Content-Security-Policy"]

    assert "default-src 'none'" in policy
    assert "frame-ancestors 'none'" in policy
    assert "form-action 'self'" in policy
    assert "unsafe-inline" not in policy
    assert "unsafe-eval" not in policy
    assert "*" not in policy

    assert SECURITY_HEADERS["Referrer-Policy"] == "no-referrer"
    assert SECURITY_HEADERS["X-Frame-Options"] == "DENY"
    assert SECURITY_HEADERS["Cache-Control"] == "no-store"


def test_the_only_script_touches_no_storage_and_no_cookie():
    from app.web.script import SCRIPT

    for forbidden in (
        "document.cookie",
        "localStorage",
        "sessionStorage",
        "indexedDB",
        "eval(",
        "innerHTML",
        "document.write",
        "XMLHttpRequest",
    ):
        assert forbidden not in SCRIPT, forbidden

    # It is bounded: an abandoned tab must not poll all day.
    assert "MAX_POLLS" in SCRIPT
    assert "credentials: \"omit\"" in SCRIPT


def test_the_checkout_pay_route_derives_its_idempotency_key():
    """Never supplied, which is what makes a replay safe."""

    code = code_without_prose(API / "checkout.py")

    assert "attempt_idempotency_key(" in code

    # No Idempotency-Key header anywhere on this surface: a payer
    # does not have one, and accepting one would let a replay
    # choose a fresh key and pay twice.
    assert "Idempotency-Key" not in code
    assert "idempotency_key=" in code


def test_no_rendering_module_formats_html_with_an_f_string():
    """Every page composes through the escaping primitives.

    An f-string carrying a merchant's business name into markup
    is the one mistake this package is built to prevent, so it is
    forbidden structurally rather than by review.
    """

    for path in sorted(WEB.rglob("*.py")):
        if path.name in {"design.py", "script.py"}:
            # Both hold a single literal asset and interpolate
            # nothing; `design.py` necessarily contains braces.
            continue

        tree = ast.parse(path.read_text(encoding="utf-8-sig"))

        for node in ast.walk(tree):
            if not isinstance(node, ast.JoinedStr):
                continue

            rendered = "".join(
                part.value
                for part in node.values
                if isinstance(part, ast.Constant)
                and isinstance(part.value, str)
            )

            assert "<" not in rendered, (
                path.name,
                rendered[:60],
            )


# ===============================================================
# H. Metric labels stay bounded and closed
# ===============================================================


def test_every_api_authentication_reason_has_a_metric_label():
    """A new rejection reason must not become an unlabelled series.

    The caller is told nothing -- every failure is the same opaque
    401 -- so this series is the only place the difference is
    visible to an operator.
    """

    from app.core import metrics
    from app.credentials.api_key_policy import REJECTION_REASONS

    declared = set(
        metrics.API_AUTHENTICATIONS.labels["outcome"]
    )

    assert REJECTION_REASONS <= declared, sorted(
        REJECTION_REASONS - declared
    )

    # Plus every reason the authentication service raises, read
    # from its source rather than restated.
    from app.services import merchant_api_authentication

    source = pathlib.Path(
        merchant_api_authentication.__file__
    ).read_text(encoding="utf-8")

    raised = set(
        re.findall(
            r'ApiAuthenticationError\(\s*"([a-z_]+)"',
            source,
        )
    )

    assert raised, "no reasons found; the pattern has drifted"
    assert raised <= declared, sorted(raised - declared)


def test_every_checkout_metric_value_is_declared():
    """So a typo becomes `other` rather than a new series."""

    from app.core import metrics

    for name in (
        "CHECKOUT_SESSIONS",
        "CHECKOUT_PAYMENTS",
        "API_AUTHENTICATIONS",
    ):
        metric = getattr(metrics, name)

        for label, values in metric.labels.items():
            assert values, (name, label)

            for value in values:
                assert re.fullmatch(
                    r"[a-z][a-z0-9_]{0,31}", value
                ), (name, value)

    # Every outcome passed at a call site is declared.
    for module in ("checkout.py", "dashboard.py", "merchant_api.py"):
        source = (API / module).read_text(encoding="utf-8")

        for metric_name, outcome in re.findall(
            r"metrics\.(CHECKOUT_\w+)\.increment\("
            r"[^)]*outcome=\"([a-z_]+)\"",
            source,
        ):
            declared = getattr(
                metrics, metric_name
            ).labels["outcome"]

            assert outcome in declared, (
                module,
                metric_name,
                outcome,
            )


# ===============================================================
# I. The item-8 answer is recorded, not omitted
# ===============================================================


def test_the_webhook_rotation_prerequisite_is_stated():
    """Item 8 asks for secret rotation "if the model supports it".

    It does not, and the reason is a privilege boundary rather
    than missing work. Saying so on the page is better than
    leaving a gap an operator would read as an unfinished
    product.
    """

    from app.services.merchant_overview import (
        WEBHOOK_ROTATION_PREREQUISITE,
    )

    text = WEBHOOK_ROTATION_PREREQUISITE.lower()

    assert "operator" in text
    assert "privilege" in text
    assert "key" in text

    # And the dashboard renders it.
    code = code_without_prose(API / "dashboard.py")

    assert "WEBHOOK_ROTATION_PREREQUISITE" in code


def test_a_delivery_states_whether_it_was_processed():
    """Gap G30's cluster, Phase 7G.24.

    `WebhookDeliveryRow` has carried `processed_at` since before
    this phase; the dashboard page just never rendered it, so a
    merchant could not tell a delivery that arrived and was
    applied from one that arrived and is still sitting there.
    """

    from datetime import datetime, timezone

    from app.web.dashboard_pages import webhooks_page

    now = datetime(2026, 12, 6, 9, 0, tzinfo=timezone.utc)

    body = str(
        webhooks_page(
            organization_name="Anand & Co",
            base="/dashboard/abc",
            endpoints=[],
            deliveries=[
                {
                    "event_type": "payment.succeeded",
                    "provider_object_id": "sim_pay_" + "a" * 32,
                    "status": "processed",
                    "received_at": now,
                    "processed_at": now,
                },
                {
                    "event_type": "refund.pending",
                    "provider_object_id": "sim_ref_" + "b" * 32,
                    "status": "received",
                    "received_at": now,
                    "processed_at": None,
                },
            ],
            rotation_prerequisite="operator privilege key",
        )
    )

    assert "Not yet processed" in body

    # The processed one shows a real moment, not the placeholder.
    assert body.count("Not yet processed") == 1


def test_the_overview_never_selects_a_provider_secret():
    """The merchant runtime holds no privilege on that table.

    A statement selecting from it would fail with
    insufficient_privilege rather than leak -- and there is no
    such statement, which is the point.
    """

    from app.services import merchant_overview

    code = code_without_prose(
        pathlib.Path(merchant_overview.__file__)
    )

    for forbidden in (
        "ProviderWebhookCredential",
        "provider_webhook_credentials",
        "endpoint_token_sha256",
        "ciphertext",
        "payload_sha256",
        "open_signing_secret",
    ):
        assert forbidden not in code, forbidden


def test_every_overview_statement_carries_a_tenant_predicate():
    """Two of its three tables are not under the tenant policy.

    For those the predicate is the only filter, so a missing one
    would be a cross-tenant read with nothing behind it.
    """

    from app.services.merchant_overview import (
        deliveries_statement,
        endpoints_statement,
        orders_statement,
    )

    organization = uuid.uuid4()

    statements = {
        "orders": orders_statement(
            organization,
            status="open",
            limit=10,
        ),
        "endpoints": endpoints_statement(organization),
        "deliveries": deliveries_statement(
            organization,
            limit=10,
        ),
    }

    for name, statement in statements.items():
        compiled = str(
            statement.compile(
                compile_kwargs={"literal_binds": True}
            )
        )

        assert "organization_id" in compiled, name

        # The psycopg dialect renders a UUID literal without
        # hyphens, so the bound value is matched on its hex form
        # as well as its canonical one.
        assert (
            str(organization) in compiled
            or organization.hex in compiled
        ), (name, compiled)


# ===============================================================
# J. Rendered-markup invariants
#
# Three defects reached a passing test suite and were caught by
# reading the HTML the live journey test writes out: the payments
# filters were emitted without the `.filters` wrapper the
# stylesheet lays out, a checkout session's status rendered as
# the raw stored string beside neighbours reading prose, and the
# payment heading was an h3 under an h1.
#
# None was visible to an assertion about behaviour, so these
# assert the markup itself.
# ===============================================================


def _every_page():
    """Render every dashboard and checkout page once.

    Plausible data, so each page takes its populated branch -- an
    empty page renders no table and would pass these vacuously.
    """

    from datetime import datetime, timezone

    from app.web import checkout_pages, dashboard_pages

    now = datetime(2026, 11, 28, 15, 15, tzinfo=timezone.utc)

    order = {
        "id": "11111111-1111-1111-1111-111111111111",
        "reference": "INV-2026-0914",
        "amount_minor_units": 24990000,
        "currency": "INR",
        "status": "paid",
        "derived_status": "paid",
        "created_at": now,
        "payment_count": 1,
        "pending_initiation_count": 0,
        "pending_reconciliation_count": 0,
    }

    payment = {
        "attempt_id": "33333333-3333-3333-3333-333333333333",
        "attempt_number": 1,
        "status": "succeeded",
        "provider_payment_id": "sim_pay_" + "a" * 32,
        "created_at": now,
        "transitions": [
            {
                "from_status": "created",
                "to_status": "succeeded",
                "trigger": "provider_fetch",
                "reason": "provider_reported",
                "occurred_at": now,
            }
        ],
        "currency": "INR",
        "refunded_minor_units": 50000,
        "refundable_minor_units": 24940000,
        "settled_minor_units": 50000,
        "posture": "partial",
        "pending_reconciliation_count": 0,
        "refund_nonce": "n" * 32,
        "pending_retry": None,
    }

    refund = {
        "id": "44444444-4444-4444-4444-444444444444",
        "order_id": order["id"],
        "amount_minor_units": 50000,
        "currency": "INR",
        "status": "pending",
        "reason": "requested_by_customer",
        "created_at": now,
        "completed_at": None,
    }

    session = {
        "order_id": order["id"],
        "status": "completed",
        "expired": False,
        "created_at": now,
        "expires_at": now,
        "created_via": "dashboard",
    }

    credential = {
        "id": "22222222-2222-2222-2222-222222222222",
        "key_identifier": "pf_sk_sbx_" + "0" * 16,
        "label": "Website",
        "status": "active",
        "scopes": ["payments.create", "payments.read"],
        "last_used_at": now,
        "usage_count": 7,
        "expires_at": now,
        "expired": False,
    }

    pages = {
        "payments": dashboard_pages.payments_page(
            organization_name="Anand & Co",
            base="/dashboard/abc",
            orders=[order],
            active_filter="",
            csrf_token="c" * 64,
        ),
        "order": dashboard_pages.order_page(
            organization_name="Anand & Co",
            base="/dashboard/abc",
            order=order,
            payments=[payment],
            sessions=[session],
            refunds=[refund],
            can_refund=True,
            csrf_token="c" * 64,
        ),
        "refunds": dashboard_pages.refunds_page(
            organization_name="Anand & Co",
            base="/dashboard/abc",
            refunds=[refund],
        ),
        "checkouts": dashboard_pages.checkouts_page(
            organization_name="Anand & Co",
            base="/dashboard/abc",
            sessions=[session],
        ),
        "api_keys": dashboard_pages.api_keys_page(
            organization_name="Anand & Co",
            base="/dashboard/abc",
            credentials=[credential],
            grantable_scopes=["payments.read"],
            csrf_token="c" * 64,
        ),
        "issued_key": dashboard_pages.issued_key_page(
            organization_name="Anand & Co",
            base="/dashboard/abc",
            key_identifier="pf_sk_sbx_" + "0" * 16,
            secret="pf_sk_sbx_" + "0" * 16 + "_" + "a" * 43,
            scopes=["payments.read"],
            expires_at=now,
        ),
        "webhooks": dashboard_pages.webhooks_page(
            organization_name="Anand & Co",
            base="/dashboard/abc",
            endpoints=[
                {
                    "provider_code": "sandbox_sim",
                    "provider_account_ref": "acct_x",
                    "status": "active",
                    "created_at": now,
                }
            ],
            deliveries=[
                {
                    "event_type": "payment.succeeded",
                    "provider_object_id": "sim_pay_" + "a" * 32,
                    "status": "processed",
                    "received_at": now,
                    "processed_at": now,
                }
            ],
            rotation_prerequisite="operator privilege key",
        ),
        "activity": dashboard_pages.activity_page(
            organization_name="Anand & Co",
            base="/dashboard/abc",
            events=[
                {
                    "occurred_at": now,
                    "event_type": "credential.issued",
                    "actor_type": "merchant_user",
                    "outcome": "succeeded",
                }
            ],
        ),
        "team": dashboard_pages.team_page(
            organization_name="Anand & Co",
            base="/dashboard/abc",
            can_manage=True,
            members=[
                {
                    "user_id": (
                        "55555555-5555-5555-5555-555555555555"
                    ),
                    "email": "owner@example.com",
                    "display_name": "",
                    "is_self": True,
                    "role": "owner",
                    "selectable_roles": [],
                    "revocable": False,
                },
                {
                    "user_id": (
                        "66666666-6666-6666-6666-666666666666"
                    ),
                    "email": "priya@example.com",
                    "display_name": "Priya Iyer",
                    "is_self": False,
                    "role": "developer",
                    "selectable_roles": [
                        "admin",
                        "developer",
                        "finance",
                        "viewer",
                    ],
                    "revocable": True,
                },
            ],
            pending_invitations=[
                {
                    "email": "new.hire@example.com",
                    "role": "viewer",
                    "created_at": now,
                    "expires_at": now,
                }
            ],
            invitable_roles=[
                "admin",
                "developer",
                "finance",
                "viewer",
            ],
            csrf_token="c" * 64,
        ),
        "confirm_revoke": dashboard_pages.confirm_revoke_page(
            organization_name="Anand & Co",
            base="/dashboard/abc",
            member_email="priya@example.com",
            member_id=(
                "66666666-6666-6666-6666-666666666666"
            ),
            csrf_token="c" * 64,
        ),
        "checkout_created": (
            dashboard_pages.checkout_created_page(
                organization_name="Anand & Co",
                base="/dashboard/abc",
                order_reference="INV-2026-0914",
                order_id=order["id"],
                checkout_url="https://x.test/checkout/pf_cs_a",
                expires_at=now,
                superseded=1,
            )
        ),
        "picker": dashboard_pages.organization_picker_page(
            organizations=[
                {
                    "id": "abc",
                    "name": "Anand & Co",
                    "role": "owner",
                }
            ]
        ),
        "checkout": checkout_pages.checkout_page(
            business_name="Anand & Co",
            order_reference="INV-2026-0914",
            amount_minor_units=24990000,
            currency="INR",
            expires_at=now,
            now=now,
            action_path="/checkout/x/pay",
            csrf_token="c" * 64,
        ),
        "receipt": checkout_pages.receipt_page(
            business_name="Anand & Co",
            order_reference="INV-2026-0914",
            amount_minor_units=24990000,
            currency="INR",
            state="succeeded",
            provider_reference="sim_pay_" + "a" * 32,
            completed_at=now,
            status_path="/checkout/x",
            return_url="https://shop.test/thanks",
        ),
        "expired": checkout_pages.expired_page(),
        "unavailable": checkout_pages.unavailable_page(),
    }

    return {name: str(markup) for name, markup in pages.items()}


def test_every_page_renders():
    """A sanity check on the walk below.

    If a page stopped rendering, every test in this section would
    pass by skipping it.
    """

    rendered = _every_page()

    assert len(rendered) == 16, sorted(rendered)

    for name, body in rendered.items():
        assert body.startswith("<!doctype html>"), name
        assert len(body) > 600, (name, len(body))


def test_no_page_skips_a_heading_level():
    """A skipped level breaks the outline a screen reader uses.

    The order page rendered an h3 directly under its h1 until
    this test existed.
    """

    for name, body in _every_page().items():
        levels = [
            int(value)
            for value in re.findall(r"<h([1-6])\b", body)
        ]

        if not levels:
            continue

        assert levels[0] == 1, (name, levels)

        deepest = levels[0]

        for level in levels[1:]:
            assert level <= deepest + 1, (name, levels)

            deepest = max(deepest, level)


def test_every_page_declares_the_sandbox_and_a_main_landmark():
    """A payment product may not leave anyone guessing."""

    for name, body in _every_page().items():
        assert "testbar" in body, name
        assert "Sandbox" in body, name
        assert "<main" in body, name


def test_the_payments_filters_carry_their_wrapper():
    """Otherwise the flex container never applies.

    The first draft emitted four bare links, so the stylesheet's
    `.filters` rules -- the flex row and its gaps -- matched
    nothing and the filters ran together as inline text.
    """

    body = _every_page()["payments"]

    assert '<nav class="filters"' in body
    assert 'aria-label="Filter by state"' in body

    opened = body.index('<nav class="filters"')
    closed = body.index("</nav>", opened)

    inside = body[opened:closed].count('class="filters__item"')

    assert inside == body.count('class="filters__item"'), (
        inside,
        body.count('class="filters__item"'),
    )

    assert inside >= 4, inside


def test_no_page_renders_a_raw_stored_status():
    """Every state a merchant reads is worded for a merchant.

    A table cell read "completed" beside neighbours reading
    "Paid" and "Awaiting payment" until this test existed.
    """

    from app.payments.contracts import PaymentState
    from app.web.dashboard_pages import STATE_WORDS

    stored = {item.value for item in PaymentState}

    # payment_orders.status, then checkout_sessions.status.
    stored.update({"open", "paid", "cancelled"})
    stored.update({"completed", "expired"})

    missing = sorted(stored - set(STATE_WORDS))

    assert missing == [], missing

    # And the wording is not the stored value handed back.
    for value in sorted(stored):
        assert STATE_WORDS[value] != value, value


def test_no_page_renders_an_unformatted_value():
    """The tells of something that reached a template raw."""

    for name, body in _every_page().items():
        for offender in (
            ">None<",
            "{'",
            "': '",
            "datetime.datetime",
            "UUID('",
            "<object",
            "Markup(",
            "SimpleNamespace",
        ):
            assert offender not in body, (name, offender)


def test_every_payment_state_has_a_payer_facing_sentence():
    """A payer is never shown the generic fallback for a real state.

    `STATE_PRESENTATION` had no entry for `requires_action` or
    `authorized`, so a payer on either would have read "We are
    confirming the outcome with the payment provider" -- true,
    unhelpful, and wrong for `requires_action`, where the payer
    is the one who has something left to do.
    """

    from app.payments.contracts import PaymentState
    from app.web.checkout_pages import STATE_PRESENTATION

    missing = sorted(
        item.value
        for item in PaymentState
        if item.value not in STATE_PRESENTATION
    )

    assert missing == [], missing

    for state, presentation in STATE_PRESENTATION.items():
        assert presentation["tone"] in {
            "sealed",
            "refused",
            "pending",
        }, state

        # A complete sentence, because it is read under stress.
        assert presentation["headline"].endswith("."), state
        assert presentation["detail"].endswith("."), state

        # And it is prose, not the stored token handed back. A
        # headline may legitimately contain the English word --
        # "Payment cancelled." does -- so what is forbidden is
        # the tokenised form, which is what an untranslated
        # state would look like.
        rendered = (
            presentation["headline"] + presentation["detail"]
        )

        assert "_" not in rendered, state


def test_a_declined_payer_is_told_they_were_not_charged():
    """The one sentence a declined payer actually needs.

    "Payment declined" alone leaves the only question that
    matters unanswered.
    """

    from app.web.checkout_pages import STATE_PRESENTATION

    for state in ("failed", "cancelled"):
        detail = STATE_PRESENTATION[state]["detail"].lower()

        assert "not been charged" in detail, state


# ===============================================================
# K. Fee transparency
#
# The phase brief asks to keep fees and payment states
# transparent. The platform has no fee model at all -- no column,
# no calculation, no field on any request or response -- and
# silence is the wrong answer to that clause: a payment page that
# says nothing about fees invites the assumption that something
# is being taken.
#
# These assert both halves: that the absence is stated, and that
# it is still an absence.
# ===============================================================


def test_the_payer_is_told_the_amount_is_the_whole_amount():
    """On the page where they decide, naming the figure again."""

    from datetime import datetime, timedelta, timezone

    from app.web.checkout_pages import checkout_page

    now = datetime(2026, 11, 28, 18, 0, tzinfo=timezone.utc)

    body = str(
        checkout_page(
            business_name="Anand & Co",
            order_reference="INV-2026-0914",
            amount_minor_units=24990000,
            currency="INR",
            expires_at=now + timedelta(minutes=28),
            now=now,
            action_path="/checkout/x/pay",
            csrf_token="c" * 64,
        )
    )

    assert "No fee is added" in body

    # The figure is repeated in the sentence, not referred to.
    assert "₹2,49,900.00 is the full amount" in body


def test_the_merchant_is_told_nothing_is_deducted():
    """A merchant reading an amount needs to know."""

    from datetime import datetime, timezone

    from app.web.dashboard_pages import order_page

    now = datetime(2026, 11, 28, 18, 0, tzinfo=timezone.utc)

    body = str(
        order_page(
            organization_name="Anand & Co",
            base="/dashboard/abc",
            order={
                "id": "11111111-1111-1111-1111-111111111111",
                "reference": "INV-2026-0914",
                "amount_minor_units": 24990000,
                "currency": "INR",
                "status": "paid",
                "derived_status": "paid",
                "created_at": now,
                "pending_initiation_count": 0,
            },
            payments=[],
            sessions=[],
            refunds=[],
            can_refund=False,
            csrf_token="c" * 64,
        )
    )

    assert "Fees deducted" in body
    assert "no fee model" in body


def test_there_really_is_no_fee_model():
    """The claim both surfaces make, asserted against the code.

    If a fee model is ever added, this fails -- and the two
    sentences above become false at the same moment, which is
    exactly when they should stop being shown.
    """

    from app.core.model_base import Base

    for name, table in Base.metadata.tables.items():
        for column in table.columns:
            assert "fee" not in column.name.lower(), (
                name,
                column.name,
            )

    # Nor on any API model, in either direction.
    import inspect

    from app.api import merchant_api

    for value in vars(merchant_api).values():
        if not (
            inspect.isclass(value)
            and hasattr(value, "model_fields")
        ):
            continue

        for field in value.model_fields:
            assert "fee" not in field.lower(), (
                value.__name__,
                field,
            )
