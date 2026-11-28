"""The single current migration head, computed rather than pinned.

Why this exists
---------------

Before Phase 7G.12, a dozen tests each hardcoded the current head
revision. Two kinds of assertion were tangled together in that
literal:

1. "There is exactly one head." A real invariant: a second head
   means two migration branches, and an ``upgrade head`` that
   silently applies only one of them.

2. "The one head is this exact revision." Not an invariant at
   all. It changes with every migration, and keeping it correct
   meant editing between nine and twelve unrelated files each
   time. Phase 7G.10 updated nine, Phase 7G.11 updated ten, and
   Phase 7G.12 found twelve. Every one of those edits is a chance
   to update eleven files and miss the twelfth, which fails the
   suite in a way that looks like a schema problem and is not.

So the literal is gone. Tests that care about (1) assert it
directly. Tests that compare a **live database's** applied
revision against the code now call ``single_head()``, which is not
circular: one side is the migration scripts on disk, the other is
what the lab actually has applied, and a lab that is behind still
fails.

A test that genuinely pins one specific revision -- a migration's
own ``revision`` and ``down_revision``, which is what makes the
chain reviewable -- keeps its literal, and should.

Importing this module connects to nothing.
"""

from __future__ import annotations

import functools
import pathlib


BACKEND = pathlib.Path(__file__).resolve().parents[1]


@functools.lru_cache(maxsize=1)
def single_head() -> str:
    """The one head revision, or fail saying how many there are.

    Read through Alembic's own ``ScriptDirectory`` so the answer
    is the one ``alembic upgrade head`` would act on, not a
    re-implementation of its traversal.
    """

    from alembic.config import Config
    from alembic.script import ScriptDirectory

    scripts = ScriptDirectory.from_config(
        Config(str(BACKEND / "alembic.ini"))
    )

    heads = list(scripts.get_heads())

    if len(heads) != 1:
        raise AssertionError(
            f"The migration graph has {len(heads)} heads "
            f"({sorted(heads)}). Exactly one is required: a "
            "second head is a branch, and `alembic upgrade head` "
            "would refuse it or apply only part of the schema."
        )

    return heads[0]


def assert_single_head() -> str:
    """Assert the real invariant and return the head."""

    return single_head()
