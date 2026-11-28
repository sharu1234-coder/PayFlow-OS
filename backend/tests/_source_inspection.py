"""Shared helper for structural checks on first-party source.

Several security tests assert that a module does not contain a
particular construct: no commit, no GRANT, no elevated-privilege
mechanism, no import of a service it must not reach.

Scanning raw file text for those strings is wrong in both
directions. Prose that explains why a construct is absent would
trip the check, and a comment claiming a construct is absent
would satisfy one. Both have happened in this repository.

So these helpers parse the module and compare only real code.
Importing this file connects to nothing and reads nothing until
a function is called with a path.

Every read uses `utf-8-sig`. Eight first-party modules in this
repository carry a UTF-8 byte-order mark, which is a pre-existing
convention here rather than a defect, and `ast.parse` refuses a
BOM with `SyntaxError: invalid non-printable character U+FEFF`.
Reading with `utf-8` therefore made any helper that walks the
whole package fail on an unrelated file.
"""

import ast
import pathlib


_DOCSTRING_OWNERS = (
    ast.Module,
    ast.ClassDef,
    ast.FunctionDef,
    ast.AsyncFunctionDef,
)


def strip_docstrings(tree: ast.AST) -> ast.AST:
    """Remove every docstring from a parsed module, in place."""

    for node in ast.walk(tree):
        if not isinstance(node, _DOCSTRING_OWNERS):
            continue

        body = getattr(node, "body", None)

        if not body:
            continue

        first = body[0]

        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            node.body = body[1:] or [ast.Pass()]

    return ast.fix_missing_locations(tree)


def code_without_prose(path) -> str:
    """Source for one module with docstrings removed.

    Comments are already absent from the unparsed output, so the
    result contains executable code and nothing else.
    """

    source = pathlib.Path(path).read_text(encoding="utf-8-sig")

    return ast.unparse(strip_docstrings(ast.parse(source)))


def imported_roots(path) -> set[str]:
    """Top-level package names a module imports."""

    tree = ast.parse(
        pathlib.Path(path).read_text(encoding="utf-8-sig")
    )

    roots: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(
                alias.name.split(".")[0] for alias in node.names
            )
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])

    return roots


def imported_modules(path) -> set[str]:
    """Fully dotted module names a module imports."""

    tree = ast.parse(
        pathlib.Path(path).read_text(encoding="utf-8-sig")
    )

    modules: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)

    return modules


def function_argument_names(path) -> dict[str, set[str]]:
    """Every function's argument names, keyed by function name."""

    tree = ast.parse(
        pathlib.Path(path).read_text(encoding="utf-8-sig")
    )

    found: dict[str, set[str]] = {}

    for node in ast.walk(tree):
        if not isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef),
        ):
            continue

        arguments = node.args

        found[node.name] = {
            argument.arg
            for argument in (
                arguments.posonlyargs
                + arguments.args
                + arguments.kwonlyargs
            )
        }

    return found


def attribute_names(path) -> set[str]:
    """Every attribute name accessed anywhere in a module."""

    tree = ast.parse(
        pathlib.Path(path).read_text(encoding="utf-8-sig")
    )

    return {
        node.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
    }
