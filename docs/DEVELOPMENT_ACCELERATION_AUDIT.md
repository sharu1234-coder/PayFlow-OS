# Development Acceleration Audit

Written before Phase 7G.20, at the product owner's request, to find where
development time was going that wasn't buying verified functionality.
Living reference — update it rather than re-deriving these findings from
scratch in a future phase.

## 1. Repeated research

The "no Redis / sliding-window-over-Postgres" rationale is independently
justified in at least four documents: `PHASE_7G_18_RATE_LIMITING_REPORT.md`
§4.1/4.3, `PHASE_7G_19_RESEARCH_AND_PLAN.md` §3.3,
`PHASE_7G_19_IMPLEMENTATION_REPORT.md`, and
`PRODUCTION_READINESS_ASSESSMENT.md`'s G29 entry. The four-provider
refund-rate-limit survey from `PHASE_7G_17A_RESEARCH_AND_TEST_PLAN.md` was
restated as a conclusion in four separate places, three of which were wrong
in the same way (Cashfree does publish a figure) — all fixed together in
commit `233c8de`, but only because someone happened to re-check all four at
once. **Going forward: state a decision once, in the readiness assessment
or a dedicated doc, and link to it from phase reports instead of
re-explaining it.**

## 2. Tests duplicated instead of parametrized

`test_surface_throttle_postgres.py` and `test_refund_throttle_postgres.py`
hand-duplicate the same test names against two tables
(`test_the_runtime_cannot_edit_a_count`,
`test_two_concurrent_workers_admit_exactly_one`, etc.). Same for
`test_surface_rate_policy.py` vs `test_refund_rate_policy.py`. Both are
parametrize-or-shared-base candidates the next time a third table needs
the same proofs — not urgent enough to refactor speculatively now.

## 3. What's actually reusable vs what still costs three touch points

`rate_scopes.py`, `surface_rate_policy.py`, and `surface_throttle.py` are
genuinely generic: a new rate-limited endpoint needs one scope constant,
one defaults entry, and one call into an existing `_enforce_*_scoped` —
no new store, no new lock code. `payment_audit.py`'s event vocabulary is
weaker: a new audited action still touches the constant, the `EVENT_TYPES`
tuple, *and* a new migration that hand-copies the whole tuple to rebuild a
CHECK constraint. (Phase 7G.20 avoided this by reusing the already-generic
`WEBHOOK_PROCESSED` event type rather than adding a new one.)

## 4. Serial work with little true dependency

Phases 7G.17 through 7G.19 were strictly serial, one author, despite
`surface_throttle.py`'s and its tests' only real dependency being on types
`refund_rate_policy.py` committed two phases earlier. Nothing here forced
the serial order except that one person was doing it. Worth remembering if
more hands are ever on this: independent surfaces can be built in
parallel once their shared types exist.

## 5. CI is deliberately expensive in one place, mechanically repetitive in another

The `database-suite` job's full downgrade/upgrade/re-measure cycle is
intentional, not waste. The ~40 near-identical `PAYFLOW_*_TEST_DB`
environment-variable lines in `backend-ci.yml`'s suite step are mechanical
and are checked for completeness by `test_ci_pipeline.py`'s
`test_every_declared_selector_is_set_in_ci` — which is also the test that
silently catches a new Postgres file's selector if someone forgets to
register it (as Phase 7G.20 itself had to, for
`PAYFLOW_REFUND_EVENT_PROCESSING_TEST_DB`).

## 6. Documentation that carries its own history inline

`PRODUCTION_READINESS_ASSESSMENT.md` keeps superseded gap text beside
current text (two "G10" entries, two "G14" entries) and gap numbers run
out of order. Not urgent, but a future pass could move superseded text to
a changelog-style trailer instead of leaving two versions of the same gap
in the reader's way.

## 7. A manual safety pattern that's been hand-rolled twice

The migration-rename safety idiom (measure the schema before, rename,
measure again, refuse on any mismatch) is implemented nearly verbatim in
two migration files four lines apart
(`b7e4c9a21f58_rename_request_throttle.py`,
`c9f1d38e7b42_rename_source_throttle.py`). Worth extracting to one shared
helper the next time a third rename migration needs it — not before, per
this project's own rule against premature abstraction.

## 8. Real friction, correctly accepted as the cost of the safety model

Every local Postgres test needs a per-session attested target
(`PAYFLOW_TEST_DB_APPROVED_TARGET` + `PAYFLOW_LAB_ATTESTED_START_EPOCH`)
that goes stale on every Postgres restart, plus one `PAYFLOW_*_TEST_DB`
selector per file. This is not a bug — it is what makes "never touch port
5432" and "never trust a stale attestation" actually enforced rather than
aspirational — but it is real, recurring per-session tax, and every phase
pays it fresh rather than there being a one-command "start and attest a
disposable lab" script in the repo. A reusable bootstrap-and-attest script
(not a bypass of the attestation itself) would remove the mechanical part
of this cost without weakening the safety property.
