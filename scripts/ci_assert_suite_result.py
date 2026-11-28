"""Gate the suite on an exact, recorded set of known failures.

Phase 7G.8. Restoring CI surfaced 167 pre-existing test failures
that had never run against the reviewed least-privilege database
model. They are real, they are documented in
ci/known_failures.txt with a cause per group, and they are not
fixed by this phase.

Ignoring them would make the gate useless. Letting them fail the
build would make the gate permanently red and therefore equally
useless. So the build is gated on the failing set being **exactly**
the recorded one:

  - a new failure fails the build, which is regression detection
  - a *fixed* failure also fails the build, which forces the
    baseline to shrink as the debt is paid rather than rotting

Neither direction can be satisfied by weakening a guard or
widening a privilege, because the baseline names individual
tests and nothing else.

Usage:
    ci_assert_suite_result.py REPORT.xml [BASELINE.txt]
"""

from __future__ import annotations

import pathlib
import sys
import xml.etree.ElementTree as ElementTree


REPOSITORY = pathlib.Path(__file__).resolve().parents[1]

DEFAULT_BASELINE = REPOSITORY / "ci" / "known_failures.txt"


def load_baseline(path: pathlib.Path) -> set[str]:
    if not path.exists():
        raise SystemExit(f"baseline not found: {path}")

    known = set()

    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            continue

        known.add(stripped)

    return known


def observed_failures(path: pathlib.Path) -> set[str]:
    if not path.exists():
        raise SystemExit(f"report not found: {path}")

    root = ElementTree.parse(path).getroot()

    failing = set()

    for case in root.iter("testcase"):
        if not any(
            case.findall(tag) for tag in ("failure", "error")
        ):
            continue

        module = (case.get("classname") or "").split(".")

        # pytest writes "tests.test_module" or
        # "tests.test_module.TestClass".
        parts = [part for part in module if part]

        if parts and parts[0] == "tests":
            parts = parts[1:]

        if not parts:
            continue

        path_part = f"tests/{parts[0]}.py"
        rest = "::".join([*parts[1:], case.get("name") or ""])

        failing.add(f"{path_part}::{rest}")

    return failing


def counts(path: pathlib.Path) -> dict:
    root = ElementTree.parse(path).getroot()

    suite = root if root.tag == "testsuite" else root.find(
        "testsuite"
    )

    if suite is None:
        return {}

    return {
        key: suite.get(key)
        for key in ("tests", "failures", "errors", "skipped")
    }


def main() -> int:
    if len(sys.argv) < 2:
        print(
            "usage: ci_assert_suite_result.py REPORT.xml "
            "[BASELINE.txt]"
        )
        return 2

    report = pathlib.Path(sys.argv[1])

    baseline_path = (
        pathlib.Path(sys.argv[2])
        if len(sys.argv) > 2
        else DEFAULT_BASELINE
    )

    known = load_baseline(baseline_path)
    observed = observed_failures(report)

    summary = counts(report)

    print(f"suite totals: {summary}")
    print(f"baseline entries: {len(known)}")
    print(f"observed failures: {len(observed)}")

    new = sorted(observed - known)
    fixed = sorted(known - observed)

    if new:
        print(
            f"\n{len(new)} NEW failure(s) not in the baseline "
            "— this is a regression:"
        )
        for entry in new:
            print(f"  + {entry}")

    if fixed:
        print(
            f"\n{len(fixed)} baseline entr(ies) no longer fail "
            "— remove them from the baseline:"
        )
        for entry in fixed:
            print(f"  - {entry}")

    if new or fixed:
        print("\nSUITE GATE FAILED")
        return 1

    print(
        "\nSUITE GATE PASSED: the failing set is exactly the "
        "recorded baseline"
    )

    if known:
        print(
            f"Carrying {len(known)} known pre-existing failures. "
            "See ci/known_failures.txt."
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
