"""Minor units to something a person can read.

The platform stores an amount as an integer number of minor units
and a three-letter currency code, which is the only representation
that cannot lose a paisa. Every display is derived from that
integer; no float is constructed anywhere in this module.

Indian digit grouping
---------------------

``249900`` minor units of INR is **₹2,49,900.00**, not
``₹249,900.00``. Indian grouping puts the rightmost three digits
together and then groups in twos:

    1,00,000       one lakh
    1,00,00,000    one crore

This is not a nicety. A merchant in Chennai reading
``₹249,900.00`` has to stop and count digits, and a settlement
figure misread by a factor of ten is the kind of mistake that
ends in a support call. Getting it right is also the clearest
possible signal that this product was built for the market it
claims, which no amount of visual polish substitutes for.

Grouping is a property of the **locale**, not of the currency, and
this platform serves one market. So INR groups in the Indian
style and everything else groups in threes, which is the honest
description of what this function does rather than a general
internationalization claim it could not support.
"""

from __future__ import annotations


__all__ = [
    "CURRENCY_SYMBOLS",
    "MINOR_UNIT_EXPONENTS",
    "format_amount",
    "format_minor_units",
    "group_indian",
]


# Currencies whose minor unit is not 1/100 of the major unit. The
# platform admits only INR today -- `payment_orders` has no
# restriction, but `provider_accounts` is sandbox-only and the
# simulator quotes INR -- so this table exists to be correct for
# the day a second currency arrives rather than to be exercised
# now. JPY and KRW have no minor unit; the three-decimal dinars
# do.
MINOR_UNIT_EXPONENTS = {
    "JPY": 0,
    "KRW": 0,
    "VND": 0,
    "BHD": 3,
    "IQD": 3,
    "JOD": 3,
    "KWD": 3,
    "OMR": 3,
    "TND": 3,
}

DEFAULT_MINOR_UNIT_EXPONENT = 2

# Only for currencies whose symbol is unambiguous and widely
# rendered by system fonts. Everything else shows its ISO code,
# which is never wrong, where a guessed symbol can be.
CURRENCY_SYMBOLS = {
    "INR": "₹",
    "USD": "$",
    "EUR": "€",
    "GBP": "£",
    "JPY": "¥",
}

# Currencies displayed with Indian lakh/crore grouping.
_INDIAN_GROUPED = frozenset({"INR"})


def group_indian(digits: str) -> str:
    """Group an integer digit string in the Indian style.

    >>> group_indian("249900")
    '2,49,900'
    >>> group_indian("100")
    '100'
    >>> group_indian("10000000")
    '1,00,00,000'
    """

    if type(digits) is not str or not digits.isdigit():
        raise ValueError("A digit string is required")

    if len(digits) <= 3:
        return digits

    head, tail = digits[:-3], digits[-3:]

    # The head groups in twos, from the right.
    pairs = []

    while len(head) > 2:
        pairs.append(head[-2:])
        head = head[:-2]

    if head:
        pairs.append(head)

    return ",".join(reversed(pairs)) + "," + tail


def _group_western(digits: str) -> str:
    return f"{int(digits):,}"


def format_minor_units(
    minor_units: int,
    currency: str,
) -> str:
    """The figure alone, grouped and with its decimal part.

    No symbol and no code: callers that want one ask for it, so a
    template can place the symbol and the figure in different type
    sizes without re-parsing a combined string.

    >>> format_minor_units(249900, "INR")
    '2,49,900.00'
    >>> format_minor_units(249900, "USD")
    '2,499.00'
    """

    if type(minor_units) is not int or isinstance(
        minor_units, bool
    ):
        raise TypeError("Minor units must be an int")

    if minor_units < 0:
        raise ValueError("A payment amount is never negative")

    if (
        type(currency) is not str
        or len(currency) != 3
        or not currency.isalpha()
        or currency != currency.upper()
    ):
        raise ValueError("An ISO 4217 currency code is required")

    exponent = MINOR_UNIT_EXPONENTS.get(
        currency,
        DEFAULT_MINOR_UNIT_EXPONENT,
    )

    if exponent == 0:
        whole, fraction = str(minor_units), ""
    else:
        divisor = 10**exponent
        # Integer arithmetic throughout: a float would round a
        # large paisa figure.
        whole = str(minor_units // divisor)
        fraction = str(minor_units % divisor).rjust(
            exponent, "0"
        )

    grouped = (
        group_indian(whole)
        if currency in _INDIAN_GROUPED
        else _group_western(whole)
    )

    return grouped if not fraction else f"{grouped}.{fraction}"


def format_amount(
    minor_units: int,
    currency: str,
    *,
    symbol: bool = True,
) -> str:
    """The figure with its symbol, or with its ISO code.

    >>> format_amount(249900, "INR")
    '₹2,49,900.00'
    >>> format_amount(249900, "AED")
    'AED 2,499.00'
    """

    figure = format_minor_units(minor_units, currency)

    if not symbol:
        return f"{currency} {figure}"

    mark = CURRENCY_SYMBOLS.get(currency)

    if mark is None:
        return f"{currency} {figure}"

    return f"{mark}{figure}"
