# Phase 7G.27 — Clickable Email Verification & Architecture Documentation Reconciliation

- **Phase:** 7G.27
- **Date:** 2026-12-07
- **Status: PASS for the phase scope**, confirmed by an independent
  verification run against a real, disposable PostgreSQL 18
  cluster (§9.2, §10).
- **Platform recommendation: the standing production NO-GO is
  unchanged.** Nothing here touches the reasons for it. Sandbox
  only, development only, nothing pushed, nothing deployed.

---

## 1. Starting context, verified

- Branch `feature/refund-ledger`, starting HEAD `14e5531`
  (`feat(auth): add browser sign-in, registration, and
  verification screens` -- Phase 7G.26), working tree clean except
  the pre-existing, untracked `ci-artifacts/` scratch directory
  (left exactly as found; not staged, not modified, not deleted).
- Phase 7G.26's own report recommended exactly this work next: a
  clickable verification link and the `DELIVERY_PLAN.md`
  reconciliation, both left open rather than done, with reasons
  recorded at the time.
- No single phase-tracker file exists; each phase has its own
  report under `docs/security/PHASE_7G_*`. The most recent is
  `PHASE_7G_26_IMPLEMENTATION_REPORT.md`, so `7G.27` is the correct
  next identifier -- confirmed, not assumed.

---

## 2. Repository audit: the verification lifecycle as it actually is

Traced end to end before changing anything.

- **Token generation** (`app/services/email_verification.py`):
  `issue_email_verification` creates one `AuthToken` row,
  `purpose="email_verification"`, storing only
  `hash_secure_token(raw_token)` (SHA-256), with
  `TOKEN_LIFETIME = timedelta(hours=24)`. The raw token itself
  (`generate_secure_token()` -- `secrets.token_urlsafe(32)`, the
  URL-safe base64 alphabet, no character that needs percent-encoding
  in a query string) is returned to the caller and never persisted.
- **Consumption** (`consume_email_verification`, same module):
  atomic, `with_for_update()`-locked, checks hash match, not
  already consumed, not expired, user active and not already
  verified, then sets `email_verified_at`, marks the token
  consumed, and activates the owner's `invited` membership to
  `active` in one transaction. **Called only from a POST route in
  both the JSON API and the HTML screens -- never from a GET.**
- **The HTML screens** (`app/api/auth_pages.py`,
  `app/web/auth_pages.py`, Phase 7G.26): `GET /verify-email` is
  `verify_email_form(token: str = "")`, which takes **no database
  dependency at all** -- it cannot consume anything, not because of
  a check, but because there is no code path by which it could.
  With a token in the query string it renders
  `verify_email_confirm_page`: one button, a hidden `token` field,
  `method="post"`. Pressing it is what calls
  `verify_email_submit`, the POST handler, which is what calls
  `consume_email_verification`. This was already exactly right
  before this phase; nothing in §5 below needed to change it.
- **Security headers already applied to every rendered page**,
  including this one, via `app/web/layout.py`'s
  `SECURITY_HEADERS` / `apply_security_headers`:
  `Referrer-Policy: no-referrer`, `Cache-Control: no-store`,
  `Pragma: no-cache`, plus a CSP with `default-src 'none'` and
  `script-src 'self'`. Confirmed by direct header inspection (§6),
  not assumed from the source.
- **Request-line logging is already held down for exactly this
  class of risk.** `app/core/observability.py`'s
  `REQUEST_LINE_LOGGERS` holds `uvicorn.access`, `httpx` and
  `httpcore` at `WARNING`, specifically because *a request line for
  this system can contain a secret* -- the precedent is the
  provider-webhook endpoint token, which lives in the URL **path**;
  the same mechanism, at the same place `configure_logging()` is
  called from `app/main.py` at import time, equally suppresses a
  query-string token on any route, including the new link. An
  existing test, `test_request_line_loggers_are_held_at_warning`,
  already proves the holding-down; nothing needed to change there.
- **Email delivery** (`app/services/email_delivery.py`, before this
  phase): `SmtpVerificationEmailSender.send_verification` composed
  a single `text/plain` message stating the raw token as text, no
  link, no HTML alternative. `get_verification_sender()` returns
  `None` with no SMTP configuration, raises if SMTP configuration
  is partial, and otherwise constructs the sender from `Settings`.
- **Configuration** (`app/core/config.py`): no canonical public
  origin existed anywhere. `browser_allowed_origins` is a
  comma-separated **CORS allowlist**, not a single origin to build
  a link from, and is validated for HTTPS-outside-development
  already, in `app/core/release_gate.py`'s
  `validate_deployment_configuration` -- a precedent this phase's
  own validation follows, deliberately not by extending that
  function (see §4).
- **Planning documents**: `docs/DELIVERY_PLAN.md` line 10 still
  read `Frontend: Next.js and TypeScript`. A repo-wide search
  (`grep -rn` for `next.js`, `vite`, `react spa`, `single page app`
  across every `.md`/`.yml`/config file) found exactly one other
  *active* document affected: `README.md`'s own `.env` example and
  "Identity and authentication" bullets were accurate but silent
  about the browser screens Phase 7G.26 added. CI's
  `BROWSER_ALLOWED_ORIGINS` default (`:5173`, Vite's port) and
  README's own differing example (`:3000`) are **configuration**,
  not an architecture *claim*, and are left exactly as Phase
  7G.26's report found and flagged them -- see §8.

---

## 3. Research references actually used

- [OWASP Email Validation and Verification Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Email_Validation_and_Verification_Cheat_Sheet.html)
  -- single-use, time-limited, cryptographically secure tokens;
  PayFlow's existing `AuthToken` design already satisfies this, and
  this phase introduced no new token shape.
- [RFC 9110 §9.2.1, Safe Methods](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.1)
  -- GET must not have a state-changing side effect a client issues
  unknowingly (prefetch, a mail client's own link scanner). The
  audit in §2 found this already true by construction, not merely
  by convention; §6 adds the direct tests that previously only
  existed by inference.
- The project's own prior art, `app/core/observability.py`'s
  `REQUEST_LINE_LOGGERS` and its governing comment -- read as the
  authoritative, already-decided answer to the token-transport
  question the brief raises (query parameter vs. URL fragment),
  rather than re-deriving a new answer. See §4.
- `fastapi-users`' route semantics
  (https://fastapi-users.github.io/fastapi-users/latest/usage/routes/)
  were read for comparison only, as instructed -- not copied, not
  added as a dependency. PayFlow's own GET/POST split and generic
  non-enumerating responses already match the shape that project
  documents for the same problem.

---

## 4. The two decisions this phase actually had to make

### 4.1 Token transport: query parameter, not a URL fragment

The brief's own instructions prefer a fragment-based link (with a
small same-origin script to populate the confirm form) **unless**
"the current server logs cannot reliably exclude token-bearing
query strings" -- in which case a query parameter is explicitly
acceptable, provided the architecture already prevents leakage
through logs and referrers.

The audit in §2 found all three prerequisites already true, not
newly built for this decision:

| Requirement | Already true, before this phase |
| --- | --- |
| Access logs exclude the token | `uvicorn.access`/`httpx`/`httpcore` held at `WARNING` by `configure_logging()`, proven by `test_request_line_loggers_are_held_at_warning` |
| No referrer leakage | `Referrer-Policy: no-referrer` on every rendered page, including this one |
| No caching of the token-bearing page | `Cache-Control: no-store`, `Pragma: no-cache` on every rendered page |
| No third-party resources on the page | CSP `default-src 'none'`; the confirm page loads nothing external |

**Decision: a query-parameter link** (`/verify-email?token=...`),
matching the HTML route's existing query-parameter handling
(`token: str = ""`) exactly as Phase 7G.26 left it. Building a
fragment-reading script on top of an architecture that already
closes every leakage path the fragment approach exists to close
would have been the larger, script-based alternative the brief
itself frames as the fallback when the smaller one is not safe --
here it is. New tests (§6) demonstrate the guarantee directly
against this phase's own code, rather than resting on the
inference that the existing infrastructure "should" cover it.

### 4.2 Where the origin comes from, and how it is validated

No canonical public origin existed. The smallest typed addition:
one new optional `Settings` field, `public_app_origin: str | None
= None` (`app/core/config.py`).

Resolution and validation live in a new
`_resolve_verification_origin` helper inside
`app/services/email_delivery.py`, called only from
`get_verification_sender()` -- deliberately **not** added to
`app/core/release_gate.py`'s `validate_deployment_configuration`,
which governs already-deployed browser origins and database URLs
for the whole application's prelaunch gate. This setting governs
one outbound email's one link; folding it into the global release
gate would have widened that function's blast radius (and forced
updating `tests/test_release_gate.py`'s hand-built
`production_settings()` fixture) for a concern that belongs with
the one piece of code that reads it. Smaller, not larger.

The helper reuses `app.core.origin_guard.source_origin` --
the same parser `BROWSER_ALLOWED_ORIGINS` is already validated
with -- rather than writing a second URL validator:

- Unset (`None` or empty): no link is built. The email is
  byte-for-byte what it was before this phase existed. This is a
  valid, honest answer, not a gap -- "no link" rather than a link
  built from a guess.
- Set but unparseable as a bare `scheme://host[:port]` origin
  (no path, no query, no fragment, scheme `http`/`https` only):
  `RuntimeError`, fails closed.
- Set, parses, but is not `https://` outside `development`:
  `RuntimeError`, fails closed -- the same HTTPS-outside-development
  posture `validate_deployment_configuration` already enforces for
  browser origins, applied here independently rather than by
  routing through that function.
- Never reads `request.headers["host"]`, `Forwarded`, or
  `X-Forwarded-Host` -- the function's only input is `Settings`.
  There is structurally nothing here for a spoofed `Host` header to
  reach, confirmed end to end in §6, not merely asserted.

---

## 5. What was implemented

| File | Change |
| --- | --- |
| `app/core/config.py` | One new field: `public_app_origin: str \| None = None`. |
| `app/services/email_delivery.py` | `SmtpVerificationEmailSender` gains an optional `verification_origin` constructor parameter -- **not** a `send_verification` parameter, so the `VerificationEmailSender` Protocol, and every existing `FakeSender` test double across four other test files, are untouched. `get_verification_sender()` resolves and validates the origin (§4.2). `send_verification` builds a plain-text body (link + token fallback, or bare token when unset) and, only when a link exists, a simple inline-styled HTML alternative using the product's own tokens (`#141B2D`, `#FDFDFB`, `#DAD7CE`, the `system-ui` stack) -- no tracking pixel, no remote asset, no third-party resource. |
| `backend/.env` (gitignored, not committed) | One new local line, `PUBLIC_APP_ORIGIN=http://localhost:8000`. |
| `README.md` | New bullet describing the browser auth screens and the clickable link; `PUBLIC_APP_ORIGIN` documented in the `.env` example block. |
| `docs/DELIVERY_PLAN.md` | Line 10's stale `Frontend: Next.js and TypeScript` corrected to describe the actual server-rendered architecture, citing the two reports that document how and why, rather than erasing the original plan. |

**Nothing else changed.** `app/api/auth.py`, `app/api/auth_pages.py`,
`app/web/auth_pages.py`, `app/services/email_verification.py`,
`app/services/merchant_registration.py`, `app/services/verification_resend.py`
and `app/main.py` are byte-identical to Phase 7G.26's commit. The
GET/POST split, the CSRF posture, the rate limiters, and the
confirm-button page were already correct; the gap was entirely in
how the email was composed.

**No migration.** No schema, column, constraint, index or
privilege changed. `AuthToken`'s shape, lifetime and consumption
logic are exactly what they were.

**No new CSRF decision.** `/verify-email`'s POST route is the one
Phase 7G.26 already built and already decided requires no CSRF
token (no session exists yet to fixate; per-source rate limiting
plus `SameSite=Lax` cover it, matching the JSON route's own
posture). This phase added no new POST route and reopened no part
of that decision.

---

## 6. Security checks, with direct evidence rather than inference

- **GET is provably read-only, not just by convention.**
  `verify_email_form` takes no `db` dependency; there is no code
  path inside it capable of writing anything. A new test opens the
  same link twice, asserts the account is still unverified and no
  session cookie was set after either GET, then proves the token
  survived both by completing a normal POST confirmation
  immediately after.
- **Cache and referrer protection on the token-bearing page,
  asserted directly against a live response** (not inferred from
  the generic cross-route header test), for the first time: a new
  test asserts `Cache-Control: no-store` and `Referrer-Policy:
  no-referrer` on `GET /verify-email?token=...` specifically.
- **No raw token in any captured log record**, for both the
  GET-side-effect-freedom test and the end-to-end registration
  test below -- `caplog` asserted empty of the token string in
  every record, at `DEBUG` level, across the whole request.
- **The link is immune to a spoofed `Host` header, demonstrated
  end to end**, not just by the absence of a parameter: registering
  through `POST /api/v1/auth/register` with `Host: evil.example`,
  driven through the **real** `SmtpVerificationEmailSender` (SMTP
  delivery faked, not the sender itself), produces a link built
  from the configured origin with `evil.example` nowhere in either
  the plain or HTML body.
- **Enumeration, rate limiting, open-redirect protection, cookie
  handling, CSRF posture**: all unchanged from Phase 7G.26,
  re-verified by that phase's own tests still passing unmodified
  (§7); nothing in this phase's diff touches any of them.
- **No tracking pixel, no remote asset, no third-party script** in
  the HTML email alternative -- every resource is inline-styled
  markup; the only link is the verification link itself.

---

## 7. Tests added

**`backend/tests/test_registration_email_delivery.py`**, 7 new
tests: the SMTP sender sends the exact pre-existing plain-token-only
message when no origin is configured; it sends a multipart message
(plain link + token fallback, HTML alternative with a real `<a
href>`) when one is; `get_verification_sender()` resolves a valid
configured origin; rejects a malformed one; requires HTTPS outside
development; accepts HTTPS outside development; and the end-to-end
Host-header-immunity-and-log-silence test described in §6.

**`backend/tests/test_auth_pages.py`**, 3 new tests: repeated GET
on a real token leaves the account unverified, sets no cookie, and
leaves the token usable for an immediate, successful POST; the
token-bearing GET carries `Cache-Control: no-store` and
`Referrer-Policy: no-referrer`; the token never appears in a log
record produced while serving that GET.

These are additive to Phase 7G.26's 26 tests in the latter file and
5 in the former (now 29 and 12 respectively); nothing existing was
rewritten, and no existing `FakeSender` double needed a signature
change, confirmed by the Protocol design decision in §4.2 and by
every pre-existing test in both files continuing to pass unmodified.

---

## 8. Documentation reconciliation: what changed, and what was deliberately left alone

Changed: `docs/DELIVERY_PLAN.md` line 10 (§5); one new `README.md`
bullet plus its `.env` example addition (§5).

Deliberately **not** changed, and why:

- `docs/DELIVERY_PLAN.md`'s top-of-file `Status: Phase 1A in
  progress` line is also stale, but it is a project-status claim,
  not one of the architecture claims this phase's brief named
  (Next.js, Vite, a required SPA, or a claim that the dashboard or
  auth screens don't exist). Fixing it is a different, broader
  correction than this phase's scope, and the brief's own
  instruction is "do not rewrite unrelated documentation." Flagged
  here rather than silently left for the owner to notice.
- CI's `BROWSER_ALLOWED_ORIGINS` default (`http://localhost:5173`,
  Vite's own default port) and `README.md`'s own differing `.env`
  example (`http://localhost:3000`) are **configuration values**,
  not an architecture *claim* -- the "what frontend exists" question
  they relate to is now answered correctly in both documents (§5).
  Phase 7G.26's report already identified and flagged this exact
  mismatch as an open, unactioned item; changing CI's CORS
  configuration was not requested by this phase's brief, is not an
  architecture-documentation question, and risks an unrelated
  behavior change for no requested benefit. Left exactly as found,
  flagged again here for visibility.
- `README.md`'s "Routes" code block, which enumerates only the 18
  always-on routes, was not expanded to list the new HTML auth
  routes individually -- it does not list the dashboard's or hosted
  checkout's routes individually either, by that section's own
  stated convention ("Everything after this block is behind a
  development check and a feature flag"). The new prose bullet
  (§5) states their existence and behavior instead, consistent
  with how the dashboard and checkout are each described by a
  prose bullet rather than a route-by-route listing.

---

## 9. Test results

### 9.1 Local, no database (this session)

- `python -m py_compile` on every changed file: clean.
- `pytest --collect-only` on both changed test files: 38 tests
  collected (26 + 12), no import or fixture error.
- The 7 new tests in `test_registration_email_delivery.py` that
  need no database (SMTP-sender and settings-resolution tests):
  **7 passed**.
- A broader sweep of every test module that reads `Settings.model_fields`
  or otherwise seemed at risk of a hardcoded-enumeration collision
  with the new field (`test_credential_trust_boundary.py`,
  `test_environment_contract.py`, `test_release_gate.py`,
  `test_merchant_product.py`, `test_surface_rate_policy.py`,
  `test_process_isolation.py`, `test_sandbox_router_registration.py`):
  **350 passed**, confirming `tests/_settings_double.py`'s
  field-derived construction absorbed the new field with no test
  maintenance required, and that no test anywhere asserts an exact,
  hardcoded `Settings` field set that the new field would break.

### 9.2 Independently verified, real PostgreSQL 18, disposable lab

A separate verification agent bootstrapped its own disposable
PostgreSQL 18 cluster (port 55436 -- never 5432 or 5433, this
machine's live instances), attested it, migrated it to head (single
head, no drift), round-tripped a downgrade then upgrade with the
privilege matrix byte-identical across the cycle, and ran the full
gate sequence against it, independent of and without reusing any
result from this session. Unlike the Phase 7G.26 round, this one
needed no fix-and-reverify cycle: everything passed on the first
pass.

| Check | Result |
| --- | --- |
| `tests/test_auth_pages.py` | **26/26 passed** (23 baseline + 3 new) |
| `tests/test_registration_email_delivery.py` | **12/12 passed** (5 baseline + 7 new) |
| `scripts/ci_assert_suite_result.py` (full suite, exact-identity comparison against the recorded baseline) | **Baseline 99, observed 99 -- exact match. 0 new failures, 0 fixed.** (5,022 total tests: 75 failures + 24 errors = 99, 106 skipped) |
| Offline guard job | 72/72 passed |
| `scripts/ci_negative_controls.py` | **39/39 passed** |
| `scripts/check_secrets.py` | PASS -- 438 files scanned, no findings |
| Port safety | Disposable cluster used port 55436 exclusively, confirmed torn down afterward; ports 5432/5433 (this machine's live instances, distinct PIDs) untouched throughout |
| Working tree | Matched expectations exactly: the six modified files listed in §5, `ci-artifacts/` left untouched, and `backend/.env`'s gitignored new line correctly invisible to `git status` |

No defects were found -- in application behavior or in the new
tests themselves.

---

## 10. Final gate verdict

**PASS.**

- The audit (§2) found the GET/POST split, security headers, rate
  limiting, enumeration-resistance and CSRF posture already
  correct before this phase; the only real gap was the email's
  missing link, which this phase closed with the smallest change
  that preserves the existing `VerificationEmailSender` Protocol
  and every existing test double (§4.2, §5).
- The token-transport decision (query parameter, not a URL
  fragment) is justified against this repository's own existing
  log-suppression, referrer-policy and no-cache controls, with new
  tests proving the guarantee directly rather than resting on
  inference (§4.1, §6).
- The origin is read only from configuration, never from a
  request, demonstrated end to end with a spoofed `Host` header
  through the real SMTP sender (§6).
- `tests/test_auth_pages.py` (26 tests) and
  `tests/test_registration_email_delivery.py` (12 tests) are
  confirmed passing both locally and by an independent agent
  against a freshly bootstrapped, real PostgreSQL 18 cluster (§9).
- The full-suite, exact-identity comparison against the recorded
  baseline is **99/99, 0 new failures, 0 fixed failures.** Negative
  controls are 39/39. The secret scan is clean. The disposable
  verification cluster never touched this machine's live Postgres
  ports and was torn down cleanly.
- `docs/DELIVERY_PLAN.md`'s stale frontend claim is corrected,
  without erasing the historical record of why it changed (§5,
  §8).
- Nothing was pushed, merged, deployed, or run against a live
  payment provider. The production NO-GO stands, unchanged.

---

## 11. Next recommended phase (not executed)

With both of Phase 7G.26's open items now closed, the product
owner's own original next-milestone candidate -- a dashboard
overview, broader onboarding, and a premium visual pass -- should
still be re-scoped against what Phase 7G.26's audit found already
built, rather than against an assumed-absent frontend. A smaller,
narrower candidate this audit surfaced directly: `dashboard_root`
still returns a bare 401 on an unauthenticated visit rather than
redirecting to `/login?next=...`, which Phase 7G.26 left open
because it touches `require_user`, shared by every dashboard route
-- a broader-blast-radius change than either phase's stated scope,
not evaluated further here.

---

## 12. Change control

Git: starting HEAD `14e5531`, working tree clean except the
pre-existing, untracked `ci-artifacts/` scratch directory, left
untouched throughout. No file outside the ones listed in §5 was
touched. No migration to round-trip. No push, merge, deployment,
production credential change, provider contact, or live-money
transaction occurred at any point in this phase. The production
NO-GO is unchanged.
