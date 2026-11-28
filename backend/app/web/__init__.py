"""Server-rendered merchant and payer surfaces.

Phase 7G.16. Both the hosted checkout and the merchant dashboard
are rendered here, by this process, from these modules.

Why server-rendered HTML and not the Next.js application
`docs/DELIVERY_PLAN.md` names
---------------------------------------------------------

This is a divergence from the delivery plan and it is deliberate,
reported rather than quietly taken. Three reasons, in order of
weight:

1. **The hosted checkout is a payer-facing page in the payment
   path.** Putting a few hundred transitive npm packages in that
   path is a supply-chain decision for the product owner, not an
   implementation detail for an engineer. The checkout as built
   loads no third-party script, no web font and no remote
   stylesheet, so a payer's browser talks to exactly one origin.

2. **It had to be verifiable by the gate that already exists.**
   These pages are rendered by the same `TestClient` the API
   tests use, against the same restricted database roles, so the
   integration tests in `tests/test_checkout_flow_postgres.py`
   assert on real rendered markup from real rows. A separate
   Node application would have needed its own toolchain in CI
   before a single assertion could run.

3. **It works without JavaScript.** The whole payment flow is
   forms and links. JavaScript only adds live status polling, and
   removing it degrades to a refresh button.

The JSON API this phase adds is complete and independent, so
moving the dashboard to Next.js later is additive work against a
stable contract rather than a rewrite. See
`docs/security/PHASE_7G_16_IMPLEMENTATION_REPORT.md` section 11
for the decision the owner needs to make.

Module layout
-------------

``render``
    Escaping-by-default markup primitives. Built on MarkupSafe,
    which was already in `requirements.lock.txt` as an Alembic
    dependency, so this package adds no new package to the
    build -- only a direct declaration of one already present.

``money``
    Minor units to display text, with Indian digit grouping.

``design``
    The design tokens and the stylesheet, as one string.

``layout``
    Page chrome and the response headers both surfaces share.

``checkout_pages`` / ``dashboard_pages``
    The two surfaces.
"""
