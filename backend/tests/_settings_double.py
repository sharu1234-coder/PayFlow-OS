"""A settings double that covers every declared field.

Several tests build a stand-in for ``Settings`` to prove that
``create_app`` mounts a router under one configuration and not
under another. They were hand-built ``SimpleNamespace`` objects
carrying only the two or three fields the application happened to
read at the time.

That broke every time the application read one more field --
Phase 7G.16 added ``merchant_api_credentials_enabled`` and four
such tests failed with ``AttributeError`` rather than with a
statement about routers. The failure was in the doubles, not in
the product, and a reader had to work that out each time.

So the double is derived from ``Settings.model_fields``: every
declared field is present, with the field's own default where it
has one and a safe stand-in where it does not. Adding a field to
``Settings`` therefore cannot break a routing test, while
removing one still can -- which is the right way round, because a
test naming a field the application no longer has should fail.

Why not the real ``Settings``
-----------------------------

Because the point of these tests is to vary ``app_env`` across
``development``, ``staging`` and ``production``, and a real
``Settings`` in a nondevelopment environment has to satisfy
``validate_deployment_configuration`` -- HTTPS origins, distinct
secrets, ``sslmode=verify-full`` database URLs. Constructing all
of that to answer "is this router mounted" would make the test
about deployment validation instead.

``tests/test_payment_lifecycle_postgres.py`` uses the opposite
approach, a shim wrapping the *real* settings, because that test
needs every other value to be genuine. Both are right for what
they do.
"""

from __future__ import annotations

from types import SimpleNamespace

from pydantic_core import PydanticUndefined

from app.core.config import Settings


__all__ = ["settings_double"]


# A value for a field with no default, by annotation. Only the
# shapes `Settings` actually declares are here; an unrecognized
# one raises rather than guessing, so a new field type is a
# visible decision.
_STANDINS = {
    "str": "unused",
    "int": 0,
    "bool": False,
}


def _default_for(name: str, field) -> object:
    if field.default is not PydanticUndefined:
        return field.default

    if field.default_factory is not None:
        return field.default_factory()

    annotation = field.annotation

    text = getattr(annotation, "__name__", str(annotation))

    if text in _STANDINS:
        return _STANDINS[text]

    # Optionals, Literals, SecretStr and anything else: a
    # routing test never reads these, and `None` is the honest
    # stand-in for "not configured".
    return None


def settings_double(**overrides) -> SimpleNamespace:
    """A stand-in carrying every field ``Settings`` declares.

    >>> double = settings_double(app_env="staging")
    >>> double.app_env
    'staging'
    >>> double.merchant_api_credentials_enabled
    False

    An override naming a field that does not exist raises, so a
    test cannot silently configure nothing.
    """

    values = {
        name: _default_for(name, field)
        for name, field in Settings.model_fields.items()
    }

    unknown = set(overrides) - set(values)

    if unknown:
        raise AttributeError(
            "Settings declares no field named "
            f"{sorted(unknown)!r}"
        )

    values.update(overrides)

    return SimpleNamespace(**values)
