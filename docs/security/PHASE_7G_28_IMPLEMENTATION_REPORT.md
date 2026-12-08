# Phase 7G.28 — Secure Dashboard Authentication Redirect

- **Phase:** 7G.28
- **Date:** 2026-12-07
- **Status: PASS for the phase scope**, confirmed by an independent
  verification run against a real, disposable PostgreSQL 18
  cluster (§9.2, §10).
- **Platform recommendation: the standing production NO-GO is
  unchanged.** Nothing here touches the reasons for it. Sandbox
  only, development only, nothing pushed, nothing deployed.

---

## 1. Starting context, verified

- Branch `feature/refund-ledger`, starting HEAD `d481dea`
  (`feat(auth): make verification emails carry a clickable link` --
  Phase 7G.27), working tree clean except the pre-existing,
  untracked `ci-artifacts/` scratch directory (left exactly as
  found; not staged, not modified, not deleted).
- Phase 7G.27's own report (§11) named exactly this gap as the next,
  smaller candidate: "`dashboard_root` still returns a bare 401 on
  an unauthenticated visit rather than redirecting to
  `/login?next=...`, which Phase 7G.26 left open because it touches
  `require_user`, shared by every dashboard route."
- No single phase-tracker file exists; each phase has its own
  report under `docs/security/PHASE_7G_*`. The most recent is
  `PHASE_7G_27_IMPLEMENTATION_REPORT.md`, with no `PHASE_7G_28_*`
  file existing before this one, so `7G.28` is the correct next
  identifier -- confirmed, not assumed.

---

## 2. Repository audit: the gap as it actually was

Traced end to end before changing anything.

- **The bug.** `app/api/dashboard.py`'s `dashboard_root` and every
  other route in that router depended on
  `app.api.organizations.require_user`, which answers a missing or
  invalid `payflow_session` cookie with a bare
  `HTTPException(401, "Authentication required")` -- a JSON error
  body with no `Location` header. A browser following a bookmark,
  a shared link, or an expired session had nowhere to go but a raw
  401 page.
- **The shared-dependency constraint.** `require_user` is not
  dashboard-only: `grep` across the backend found it imported by
  `app/api/membership_management.py`,
  `app/api/membership_revocation.py`,
  `app/api/merchant_credentials.py`,
  `app/api/payment_attempts_sandbox.py`,
  `app/api/payment_orders.py`, and `app/api/payments.py` -- every
  one of them a JSON route under `/api/v1/...`, plus
  `tests/test_payment_orders_api_contract.py`, which imports it
  directly for a dependency override. An API credential has no
  browser to redirect; changing what `require_user` does on failure
  would have broken every one of those callers' contract. This is
  exactly the constraint Phase 7G.26 and 7G.27 both left this gap
  open against.
- **`next` already existed, half the journey.** `login_form` (GET
  `/login`) and `login_submit` (POST `/login`) already accepted and
  validated a `next` query/form value via a private `_safe_next`
  helper in `app/api/auth_pages.py`, and `app/web/auth_pages.py`'s
  `login_page` already rendered it into a hidden form field. Only
  the *other* half -- a dashboard visit with no session producing a
  `next`-carrying redirect *to* `/login` in the first place -- was
  missing.
- **No existing test exercised `GET /dashboard` at all**, in any
  authentication state. `test_checkout_flow_postgres.py` and
  `test_refund_dashboard_postgres.py` both exercise
  `/dashboard/{organization_id}/...` sub-pages with a real session,
  but neither the bare `/dashboard` root nor an unauthenticated
  request to any dashboard route had coverage before this phase.
- **No database or schema involvement.** The gap is entirely in
  which exception an existing dependency raises and how that
  exception is turned into a response; `AuthToken`, `UserSession`
  and every other table are unrelated and untouched.

---

## 3. The decisions this phase had to make

### 3.1 A new dependency and a new exception, not a change to `require_user`

`require_user` must keep its exact current behavior for every JSON
caller. Rather than branch inside it on "is this a browser route"
(which a dependency cannot know about its caller) or weaken it for
everyone, this phase adds a sibling, `require_dashboard_user`
(`app/api/dashboard.py`), performing the identical check -- same
cookie, same `get_authenticated_user` call, same development-only
gate -- and differing only in what it does when there is no user.

A FastAPI dependency can only signal failure by raising, and
`HTTPException` only ever renders as a JSON error body, so there is
no way to make *only* the dashboard's copy of this check redirect
without either changing what `require_user` sends every JSON
caller, or giving the dashboard router its own exception and its
own handler. This phase does the latter:
`DashboardAuthenticationRequired` (an `Exception` subclass carrying
the visitor's intended destination) plus
`dashboard_authentication_redirect` (the handler that turns it into
a 303), registered once, in `app/main.py`, alongside the router
that is the only place able to raise it.

`require_user` itself, and every one of its other six callers, is
untouched -- confirmed by the full-suite comparison in §9.

### 3.2 Reusing, not duplicating, the existing redirect-safety check

The validation an attacker-influenced `next` value needs --
same-origin absolute path only, no `//`, no scheme before the first
`/` -- already existed as `_safe_next` in `app/api/auth_pages.py`,
written for `/login`'s own `next` parameter. Rather than write a
second copy for the dashboard's new "what page were you trying to
reach" value, that function moved to
`app/core/origin_guard.py` as `safe_redirect_path` (behavior
unchanged, now takes an explicit `default` instead of a hardcoded
`"/dashboard"`), and both `app/api/auth_pages.py` and
`app/api/dashboard.py` call the one copy. `origin_guard.py` already
holds the project's other redirect/origin-safety primitives
(`source_origin`, `trusted_origins`), so this is relocation to an
existing, correctly-themed home, not a new module.

The dashboard's own use of it is defense in depth more than a live
attack surface: the value given to `safe_redirect_path` is built
from `request.url.path` and `request.url.query`, which Starlette
has already parsed off of a request that had to match one of this
router's own `/dashboard...` patterns to be routed here at all, so
it cannot itself carry a scheme or `//` in the way a raw,
attacker-chosen string could. Validating it anyway, with the exact
same function the genuinely untrusted `/login` input goes through,
costs nothing and keeps both call sites honoring one rule instead
of two that could drift.

### 3.3 Scope: every dashboard route, not only `dashboard_root`

The brief names `dashboard_root` as the objective, but the bug is
in the dependency every route in `app/api/dashboard.py` shares. Only
redirecting the bare `/dashboard` root while leaving
`/dashboard/{id}/payments`, `/api-keys`, `/webhooks` and the rest
still answering a bare 401 would have been an inconsistent half-fix
for the identical cause, and the requirements bullet list itself
reads "unauthenticated users visiting **the dashboard**," not only
its root. All 15 routes that depended on `require_user` now depend
on `require_dashboard_user`; no route gained, lost, or changed any
other dependency, parameter, or behavior.

---

## 4. What was implemented

| File | Change |
| --- | --- |
| `app/core/origin_guard.py` | New `safe_redirect_path(value, *, default="/dashboard")`, relocated from `app/api/auth_pages.py`'s `_safe_next` with identical logic. |
| `app/api/auth_pages.py` | `_safe_next` removed; both call sites (`login_form`, `login_submit`) now call `safe_redirect_path` from `origin_guard`. Behavior unchanged. |
| `app/api/dashboard.py` | New `DashboardAuthenticationRequired` exception, `_current_path` helper, `require_dashboard_user` dependency, `dashboard_authentication_redirect` handler. All 15 routes' `Depends(require_user)` replaced with `Depends(require_dashboard_user)`. The `from app.api.organizations import require_user` import removed; `get_authenticated_user` imported directly instead. |
| `app/main.py` | Imports `DashboardAuthenticationRequired` and `dashboard_authentication_redirect` from `app.api.dashboard`; registers `api.add_exception_handler(DashboardAuthenticationRequired, dashboard_authentication_redirect)` inside the same conditional block that mounts `dashboard_router`. |
| `backend/tests/test_dashboard_authentication_redirect.py` | New file (§6). |
| `backend/tests/test_credential_trust_boundary.py` | One assertion, found by independent verification (§7.2): `test_every_credential_route_requires_a_session_and_csrf`'s structural check for the literal substring `"require_user"` now also accepts `"require_dashboard_user"`, since `dashboard.py`'s routes reach the identical session check through that sibling dependency instead. |

**Nothing else changed.** `app/api/organizations.py`'s
`require_user` is byte-identical, as are
`app/api/membership_management.py`,
`app/api/membership_revocation.py`,
`app/api/merchant_credentials.py`,
`app/api/payment_attempts_sandbox.py`, `app/api/payment_orders.py`
and `app/api/payments.py` -- every JSON route sharing `require_user`
is unaffected.

**No migration.** No schema, column, constraint, index or
privilege changed.

**No CSRF decision reopened.** Every mutation this phase's
dependency guards is a route that already carried its own CSRF
check (`_csrf_ok`) before this phase; `require_dashboard_user`
changes only how a *missing session* is reported, not anything
about a session that exists.

---

## 5. Security analysis

- **Open-redirect protection, both directions.** `safe_redirect_path`
  rejects a scheme-relative (`//evil.example`) or scheme-prefixed
  (`javascript:...`, `https://evil.example`) value in both the
  `next` a visitor is sent *to* `/login` with (pre-existing,
  `test_auth_pages.py`'s own parametrized tests) and the `next` an
  unauthenticated dashboard visit is itself built *from* (new,
  §6) -- one function, one rule, exercised at both boundaries.
- **No new session created on the redirect itself.**
  `dashboard_authentication_redirect` only builds a `Location`
  header; it reads no cookie, writes no cookie, and touches no
  database. A new test confirms no `Set-Cookie` header appears on
  the 303.
- **No information disclosure beyond what already existed.** The
  redirect's `next` value is the visitor's own requested path,
  already known to them; nothing about *why* authentication failed
  (unknown cookie vs. expired vs. revoked) is distinguishable from
  the redirect, matching the existing opaque-failure posture
  `require_user`'s own 401 already has.
- **The JSON API's failure mode is unchanged and independently
  confirmed.** `require_user` is untouched, and the full-suite
  comparison (§9) confirms every existing test asserting a bare 401
  for an unauthenticated JSON caller still passes unmodified.
- **The non-development gate is preserved exactly.**
  `require_dashboard_user` checks `app_env != "development"` first,
  raising the same 503 `require_user` always has -- deliberately
  *not* turned into a redirect, since `/login` is itself only
  reachable in development; redirecting to an unreachable page
  would be a worse failure than the 503 it would replace. A new
  test pins this.
- **Security headers unaffected.** `dashboard_authentication_redirect`
  reuses the existing `_redirect` helper, which already calls
  `apply_security_headers` on every response it builds -- the
  redirect carries the same `Cache-Control: no-store`,
  `Referrer-Policy: no-referrer` and CSP headers every other
  dashboard response does.

---

## 6. Tests added

**`backend/tests/test_dashboard_authentication_redirect.py`** (new
file, 10 tests):

- Unauthenticated `GET /dashboard` and `GET /dashboard/` both
  redirect (303) to `/login?next=/dashboard`.
- An unauthenticated sub-page visit
  (`/dashboard/{uuid}/payments?status=open`) redirects with `next`
  equal to that exact path and query string.
- The redirect carries no `Set-Cookie` header.
- Every dashboard read route (`payments`, `api-keys`, `webhooks`,
  `activity`) redirects; none answers 401.
- The full round trip: an unauthenticated visit to a sub-page
  redirects to `/login`; `GET` on that URL renders the login page
  with the original path in a hidden `next` field; `POST
  /login` with that value signs in and redirects back to the exact
  original path and query, with a session cookie set.
- A same-origin `next` built from a real dashboard path never
  contains `//` or `://`.
- An authenticated visit to `/dashboard` is never redirected to
  `/login` (renders the organization-picker empty state for a user
  with no organization membership).
- Outside development, the dependency still answers 503, not a
  redirect.

These are new coverage, not a rewrite: no existing test file was
modified except as described in §4 (the `_safe_next` relocation),
and every pre-existing test in `test_auth_pages.py` continues to
pass against the relocated `safe_redirect_path` unmodified.

---

## 7. Test results

### 7.1 Local, no database (this session)

- `pytest tests/test_credential_trust_boundary.py -q`: **55/55
  passed** (static, AST-based structural checks; no database
  dependency for these tests).
- `python -c "from app.main import app"`: clean import; confirmed
  `DashboardAuthenticationRequired in app.exception_handlers` is
  `True` once `SANDBOX_PAYMENT_ATTEMPTS_ENABLED` is set, and the
  dashboard router mounts only under that same flag, matching
  `app/main.py`'s existing conditional.

### 7.2 Independently verified, real PostgreSQL 18, disposable lab

A separate verification agent bootstrapped its own disposable
PostgreSQL 18 cluster, rebuilt to match
`.github/workflows/backend-ci.yml` exactly (scram-sha-256
authentication, every per-file `PAYFLOW_*_TEST_DB` selector
declared, the same deselection the real `database-suite` job
uses), independent of and without reusing any result from this
session.

**First pass found one real, genuine regression**, not in the
application code but in an existing test's assumption:
`tests/test_credential_trust_boundary.py::test_every_credential_route_requires_a_session_and_csrf`
is a structural (AST, prose-stripped) check that each permitted
credential-mutating module's source contains the literal substring
`"require_user"`, as proof that route sits behind an authenticated
session. `dashboard.py` no longer contains that substring --
`require_dashboard_user` does not contain `require_user` as a
contiguous substring -- because this phase deliberately renamed the
dependency it uses, for the reasons in §3.1. The security property
itself was never actually weakened (`require_dashboard_user`
independently re-implements the identical check), but the test's
specific assertion was tied to the old name. **Fixed directly**
(§4, additional row below): the assertion now accepts either
`"require_user"` or `"require_dashboard_user"`, which still fails
if either permitted module loses its session guard entirely --
confirmed by inspection that `merchant_credentials.py` must still
match on `require_user` alone, since nothing about its line of the
same loop changed.

| Check | Result |
| --- | --- |
| `tests/test_dashboard_authentication_redirect.py` | **13/13 passed** |
| `tests/test_auth_pages.py` | **26/26 passed** (unaffected by the `_safe_next` → `safe_redirect_path` relocation) |
| `tests/test_credential_trust_boundary.py` | **55/55 passed**, including the regression test, after the one-line fix described above |
| `scripts/ci_assert_suite_result.py` (full suite, exact-identity comparison against the recorded baseline) | **Baseline 99, observed 99 -- exact match, after the fix. 0 new failures, 0 fixed.** (The first pass, before the fix, measured 100 observed -- 1 new failure, exactly and only the regression above; re-run after the fix returned to the exact baseline match.) |
| `scripts/ci_negative_controls.py` | **39/39 passed** |
| `scripts/check_secrets.py` | PASS -- 440 files scanned, no findings |
| JSON API non-regression | Confirmed via `tests/test_organization_access.py`: an unauthenticated `GET /api/v1/organizations` still returns a bare 401, unaffected by `require_dashboard_user`'s introduction |
| Port safety | Disposable cluster torn down cleanly; ports 5432 (PID 8068) and 5433 (PID 7956) -- this machine's live instances -- confirmed running under their original, unchanged PIDs throughout |
| Working tree | Matched expectations exactly: `app/core/origin_guard.py`, `app/api/auth_pages.py`, `app/api/dashboard.py`, `app/main.py`, the new `tests/test_dashboard_authentication_redirect.py`, and the one-assertion fix in `tests/test_credential_trust_boundary.py` -- nothing else; `ci-artifacts/` left untouched |

One fix-and-reverify cycle was needed -- the regression above,
found on the verification agent's first pass and corrected before
its second. Unlike that one defect, no issue was found in the new
test file itself, in the `safe_redirect_path` relocation, or in the
exception-handler wiring.

---

## 8. Final gate verdict

**PASS.**

- The gap the brief named -- a bare 401 on an unauthenticated
  dashboard visit -- is closed for every route in
  `app/api/dashboard.py`, not only `dashboard_root` (§3.3), with the
  intended destination preserved through the round trip to `/login`
  and back (§6).
- The fix is isolated by construction: `app.api.organizations.require_user`,
  and every one of its six other JSON-route callers, is
  byte-identical; the full-suite comparison independently confirms
  none of them regressed (§7.2).
- Open-redirect protection is a single shared function
  (`safe_redirect_path`) applied at both the pre-existing boundary
  (`/login`'s own `next`) and the new one (the dashboard's own
  redirect-from path), rather than two rules that could drift
  (§3.2, §5).
- One real regression was found by independent verification -- a
  structural test's assumption tied to the literal dependency name
  -- and was fixed directly, narrowly, and without weakening what
  the test actually guards (§7.2). The fix was itself re-verified
  by the same independent process before this verdict.
- The full-suite, exact-identity comparison against the recorded
  baseline is **99/99, 0 new failures, 0 fixed failures.** Negative
  controls are 39/39. The secret scan is clean. The disposable
  verification cluster never touched this machine's live Postgres
  ports and was torn down cleanly.
- Nothing was pushed, merged, deployed, or run against a live
  payment provider. The production NO-GO stands, unchanged.

---

## 9. Next recommended phase (not executed)

With the dashboard's own unauthenticated-visit gap closed, a
reasonable next candidate is the dashboard overview and broader
onboarding work the product owner has previously flagged, now that
both the browser auth journey (7G.26, 7G.27) and its missing
redirect (7G.28) are closed -- re-scoped, as before, against what
each audit found already built rather than against an assumed-absent
frontend or authentication layer.

---

## 10. Change control

Git: starting HEAD `d481dea`, working tree clean except the
pre-existing, untracked `ci-artifacts/` scratch directory, left
untouched throughout. No file outside the ones listed in §4 was
touched. No migration. No push, merge, deployment, production
credential change, provider contact, or live-money transaction
occurred at any point in this phase. The production NO-GO is
unchanged.
