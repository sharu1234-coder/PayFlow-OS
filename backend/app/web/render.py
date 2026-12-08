"""Escaping-by-default markup primitives.

Every page in this application renders merchant-controlled text:
a business name, an order reference, a credential label, a return
URL. All of it reaches a payer's browser, so all of it is an
injection vector, and the defence cannot be "remember to escape"
-- that is a rule which holds until the one call site that
forgets.

So escaping is the default and raw output is a separate, named,
greppable act:

    >>> row("Merchant", "<script>alert(1)</script>")
    Markup('...&lt;script&gt;alert(1)&lt;/script&gt;...')

``html`` is ``markupsafe.Markup.format``: substituted values are
escaped unless they are already ``Markup``, and a ``Markup``
result composes into the next template without being escaped
twice. That is exactly the discipline wanted, and it is a
well-worn implementation rather than one written here.

MarkupSafe rather than a template engine
----------------------------------------

MarkupSafe 3.0.4 is already in ``requirements.lock.txt`` as a
Mako dependency, which Alembic pulls in. Using it directly adds
**no new package** to the build; it only promotes an existing
transitive dependency to a declared one, which is the honest
thing to do once application code imports it.

Jinja2 would have been the obvious alternative and is not here
for one reason: a template engine's value is letting non-Python
authors edit markup, and these pages have no such author. What it
would add is a second place for logic to live and a loader that
reads files at request time. The pages below are a few hundred
lines of Python, so the engine would be cost without its benefit.

Braces in literal markup
------------------------

``str.format`` is the substitution mechanism, so a literal ``{``
or ``}`` inside a template must be doubled. That makes inline
``<style>`` and ``<script>`` blocks unpleasant to write, which is
a useful pressure: the stylesheet is served as its own static
asset instead, under a Content-Security-Policy that permits only
``self``. Nothing in this package interpolates CSS or JavaScript.
"""

from __future__ import annotations

from markupsafe import Markup, escape


__all__ = [
    "Markup",
    "attribute",
    "escape",
    "html",
    "join",
    "raw",
]


def html(template: str, /, *args, **kwargs) -> Markup:
    """Compose markup, escaping every substituted value.

    ``template`` is trusted: it is a literal in this package's
    source. Everything substituted into it is not, and is escaped
    unless it is already ``Markup``.
    """

    if type(template) is not str:
        raise TypeError("A markup template must be a str literal")

    return Markup(template).format(*args, **kwargs)


def raw(value: str) -> Markup:
    """Mark a string as already-safe markup.

    Deliberately named so that every place trusting a string is
    one grep away. Call it only on markup this package built, never
    on anything that reached the process from outside it. A test
    asserts the call sites.
    """

    if type(value) is not str:
        raise TypeError("raw() takes a str")

    return Markup(value)


def join(parts, separator: str = "") -> Markup:
    """Concatenate rendered fragments.

    Each part is escaped unless it is ``Markup``, so a list mixing
    rendered rows and bare strings cannot leak the bare ones.
    """

    return Markup(escape(separator)).join(
        part if isinstance(part, Markup) else escape(part)
        for part in parts
    )


def attribute(name: str, value) -> Markup:
    """One HTML attribute, or nothing when the value is absent.

    ``None`` and ``False`` render as the empty string rather than
    as ``"None"``, so an optional attribute is expressed by
    passing the value through instead of by branching at the call
    site -- which is where a branch would be forgotten.
    """

    if value is None or value is False:
        return Markup("")

    if value is True:
        return html(" {}", name)

    return html(' {}="{}"', name, value)
