# Phase 7G.30 — Premium Merchant Team Management, Secure Invitations & End-to-End Dashboard Integration

- **Phase:** 7G.30
- **Date:** 2026-12-08
- **Status: PASS for the phase scope**, confirmed by an independent
  verification run against a real, disposable PostgreSQL 18
  cluster, including a fix-and-reverify cycle for one genuine
  regression the verification itself found (§7, §10).
- **Platform recommendation: the standing production NO-GO is
  unchanged.** Nothing here is, or claims to be, KYC/KYB approval,
  payment-processor authorization, or any other change to
  production readiness. Sandbox and development-environment only;
  nothing pushed, merged, or deployed.

---

## 1. Starting context, verified

- Branch `feature/refund-ledger`, starting HEAD `f1c82cb`
  (`feat(dashboard): redirect unauthenticated dashboard visits to
  sign-in` — Phase 7G.28). Working tree carried this phase's own
  in-progress files (tracked modifications and untracked new
  files) plus the pre-existing, untracked `ci-artifacts/` scratch
  directory, confirmed present and left untouched in content
  outside this phase's own verification runs.
- HEAD was re-confirmed, not assumed, immediately before dispatching
  independent verification and again before writing this report:
  `f1c82cb0e7f981224e1d5cf30c869b7901b94943`, unchanged throughout
  the phase.
- No `PHASE_7G_30_*` file existed before this one; `PHASE_7G_28` is
  the most recent prior report, so `7G.30` is the correct next
  identifier for this already-in-progress work (continuing a session
  that had already built most of the implementation before this
  report was written).

---

## 2. Scope

Builds a premium merchant **Team Management** dashboard screen and a
secure **organization invitation** flow (issuance, a JSON API, an
HTML landing/accept page, and acceptance), end to end:

- A merchant owner/admin can see their organization's team
  (`/dashboard/{org}/team`), invite a teammate by email and role,
  change a member's role, and revoke a member, each through the
  dashboard's existing session-authenticated, CSRF-protected HTML
  form pattern.
- The same capabilities are exposed as a JSON API
  (`app/api/invitations.py`) behind the existing bearer-session
  `require_user` dependency, independent of the dashboard.
- An invited person who follows the emailed link lands on a
  standalone page (`/invitations/accept`) that renders one of four
  honest states — no account yet, signed in as the wrong account,
  signed in as the right one (with an accept button), or a link that
  no longer works (expired, revoked, already used) — and only a
  `POST` from the correct, authenticated, CSRF-proven account can
  actually accept.

**Explicitly out of scope, not touched:** KYB/KYC, live payments,
settlements, disputes, customer-facing surfaces, analytics, a new
RBAC framework, or any redesign unrelated to team management and
invitations. The role set, permission model
(`app/services/organization_rbac.py`), and every authorization
invariant it already enforced are reused as-is, not altered.

### 2.1 What already existed vs. what this phase built

This session found, on first inspection, that the **service layer**
for invitations and membership management — issuance, acceptance,
role change, revocation, their authorization rules, and their own
direct-call test suites — had already been built in earlier phases
and was sitting unwired to any HTTP route. `ci/known_failures.txt`
already carried dozens of entries for exactly these files, which is
how this phase discovered (§7) that two of those pre-existing service
functions had never actually been exercised through a real database
connection before: their own tests had been failing for a
*documented* reason (a fixture seeding a column the runtime role
cannot write) that, as this phase's independent verification found,
was masking a second, undocumented, genuinely production-blocking
defect underneath.

What Phase 7G.30 built, concretely:

- The HTTP/API layer in front of the existing services:
  `app/api/invitations.py` (JSON) and `app/api/invitation_pages.py`
  (HTML), plus the corresponding Team-management routes added to the
  existing `app/api/dashboard.py`.
- The two new page-rendering modules: `app/web/invitation_pages.py`
  and the Team section of `app/web/dashboard_pages.py`.
- Email delivery for an issued invitation
  (`app/services/email_delivery.py`'s invitation sender), with its
  own HTML-escaping discipline for a merchant-controlled organization
  name.
- Everything in §6, §7 and §8 below.

---

## 3. Architecture decisions

- **Service-layer-first.** Both front doors — the dashboard's HTML
  routes and the JSON API — call the same service functions
  (`issue_organization_invitation`, `accept_organization_invitation`,
  `change_member_role`, `revoke_organization_member`) rather than one
  calling the other over HTTP. One authorization decision is reached
  once per action, in one place, never twice in a way that could
  disagree.
- **Dual front door, two authentication dependencies.** The JSON API
  uses the existing `require_user` (bare 401/403/404, no redirect —
  correct for a programmatic caller). The dashboard's HTML routes use
  `require_dashboard_user` (redirect-to-login-and-back, from Phase
  7G.28) — correct for a browser.
- **Router-mounting coupling, found and applied correctly.**
  `invitation_pages_router`'s `POST` handler depends on
  `require_dashboard_user`, whose `DashboardAuthenticationRequired`
  exception handler is registered only inside the
  `if settings.app_env == "development" and
  settings.sandbox_payment_attempts_enabled is True:` block in
  `app/main.py`. It is mounted inside that same block, not
  unconditionally. `invitations_router` (JSON) has no such
  dependency and is mounted unconditionally, alongside the other
  always-on organization/membership routers. Verified directly by
  recursive FastAPI route introspection in both configurations (flag
  off: only the JSON routes; flag on: JSON routes plus the dashboard
  Team routes and the HTML invitation pages), and independently
  confirmed again by the DB verification pass's full-suite router
  allowlist test (§7).
- **The invitation-accept token lives in the form's `action` query
  string, not a hidden form field.** `require_dashboard_user`'s
  redirect-to-login-and-back reconstructs `next` from nothing but
  `request.url.path` and `request.url.query`, which for a `POST` has
  no form body to read. A token carried only in the body would be
  silently dropped if a session expired between page load and
  submission, stranding the visitor on a 404 after signing back in.
  Found and fixed during this phase's own test-writing, before any
  code ran against a database — see `app/web/invitation_pages.py`'s
  and `app/api/invitation_pages.py`'s own comments at the exact
  lines, and the round-trip test in §6 that exists specifically to
  prove it.
- **Advisory-only UI permission checks.** The dashboard's own
  role-based show/hide logic for the invite/role-change/revoke
  controls (`_actor_role`, `_invitable_roles`, `_team_row_roles`,
  `_team_row_revocable` in `app/api/dashboard.py`) only decides what
  a control *looks like*. Every service function re-authorizes
  independently of what the UI chose to render, exactly like every
  other dashboard surface before this phase.
- **Self-protection invariants, confirmed by reading the code rather
  than assuming.** `change_member_role` has no explicit
  `target_user_id == actor_user_id` check because the existing role
  rules already make it impossible: an owner's own row always has
  `role == "owner"` (refused), and an admin's own row always has
  `role == "admin"` (refused by the existing admin-cannot-touch-admin
  rule). `revoke_organization_member` does carry an explicit
  `actor_user_id == target_user_id` check. Both were read in full,
  not inferred, before this phase's tests were written against them.

---

## 4. What was implemented

New files:

- `backend/app/api/invitations.py` — JSON invitation API: issue
  (`POST`), list pending (`GET`), accept (`POST`), each behind
  `require_user` and, where mutating, CSRF.
- `backend/app/api/invitation_pages.py` — the HTML landing
  (`GET /invitations/accept`) and accept (`POST`) pages.
- `backend/app/web/invitation_pages.py` — their markup, pure
  rendering, no database or service call.

Modified files:

- `backend/app/main.py` — router registration for the two new
  routers, per §3's placement rule.
- `backend/app/api/dashboard.py` — the Team section: list, invite,
  change role, confirm-revoke, revoke.
- `backend/app/web/dashboard_pages.py` — the Team page's and the
  revoke-confirmation page's markup, and the `"Team"` nav entry.
- `backend/app/web/design.py` — shared markup fragments the Team and
  invitation pages reuse.
- `backend/app/services/email_delivery.py` — the invitation email
  sender (`SmtpInvitationEmailSender`, `get_invitation_sender`),
  HTML-escaping the organization name.
- `backend/app/services/invitation_acceptance.py` — added
  `preview_invitation` (read-only lookup for the landing page) and,
  from the fix in §7, removed an `organizations` row lock the runtime
  role could never have been granted.
- `backend/app/services/invitation_issuance.py`,
  `backend/app/services/membership_revocation.py` — the same lock
  removal, §7.

---

## 5. Security analysis

- **CSRF.** Every mutating route — JSON issue/accept, and the
  dashboard's invite/change-role/confirm-revoke/revoke forms — is
  checked against `csrf_token_for_session`/`valid_csrf_token`, the
  same mechanism every other mutating route in the application
  already uses. No new CSRF primitive was introduced.
- **XSS.** A malicious `organization_name` is exercised at both
  places it is rendered into untrusted HTML: the invitation email's
  HTML body (`test_invitation_email_delivery.py`) and the invitation
  landing page itself (`test_invitation_pages.py`). Both escape
  correctly.
- **Token handling.** The raw invitation token is never logged,
  never stored (only its digest, `invitation_digest`), and never
  returned by any read endpoint (`preview_invitation`'s own docstring
  states this explicitly). It travels only in the emailed link and,
  for the `POST`, the form's `action` query string on the same
  origin.
- **Authorization is re-decided at the service layer on every path.**
  See §3's "advisory-only UI" and "self-protection invariants"
  points. No route trusts a client-supplied role, organization id, or
  membership state without the service re-checking it.
- **Multi-tenant isolation.** See §8. Isolation for the two tables
  this phase touches (`organization_invitations`,
  `organization_memberships`) is, by deliberate and pre-existing
  architectural decision, an application-layer property rather than
  a database row-level-security policy — §8 explains why, and shows
  where it is proven with two real organizations rather than one.
- **What this phase does not claim.** Internal invitation/team-
  management readiness is not KYC/KYB approval of any merchant, and
  nothing here constitutes or implies payment-processor (PA)
  authorization. No production-readiness status changes as a result
  of this phase.

---

## 6. Tests added

| File | Tests | What it proves |
| --- | --- | --- |
| `test_dashboard_team.py` (new) | 39 | HTML Team routes: list, invite, change role, confirm-revoke, revoke; session auth, CSRF on every form, the two-step revoke confirmation, and cross-organization isolation with a second real organization and an outsider owner. |
| `test_invitations_http.py` (new) | 32 | JSON API: issue, list pending, accept; CSRF, role/ownership invariants, duplicate/expired/conflict handling, and the same cross-organization isolation with a second real organization. |
| `test_invitation_pages.py` (new) | 16 | The four landing-page viewer states, the `POST`-only accept path, CSRF on it, the malicious-organization-name XSS regression, and the full anonymous round trip (click link signed out → sign in → land back on the same page with the token intact → accept) that proves the §3 token-placement fix actually works. |
| `test_invitation_email_delivery.py` (new) | 11 | The invitation email sender in isolation (no database): correct recipient/subject/body, and the HTML-escaping XSS regression. Verified passing offline in this session (no database available in the main session). |
| `test_invitation_acceptance.py` (modified) | +11 (35 total) | Added `preview_invitation` coverage: pending/malformed/unknown/expired/revoked/accepted states, and a non-mutation proof (repeated preview changes nothing, and acceptance still succeeds afterward). Given its own `preview_sandbox` fixture (§7) rather than the file's pre-existing shared one. |
| `test_merchant_product.py` (modified) | +2 pages (144 total) | Added the Team page and its revoke-confirmation page to the existing generic structural/accessibility registry (`_every_page`) — heading discipline, sandbox-bar/landmark presence, no raw stored status, no unformatted values. Verified passing in this session. |
| `test_credential_trust_boundary.py` (modified) | +0 (fixed 1 pre-existing) | Its router allowlist test needed the two new routers added — a maintenance update the test's own docstring anticipates, not a weakening of what it checks. |

Offline (no database) verification run in this session:
`test_merchant_product.py`, `test_invitation_email_delivery.py`,
`test_auth_pages.py`, `test_dashboard_authentication_redirect.py` —
**155 passed**, plus 39 errors confirmed to be exactly this session's
own `UnapprovedDatabaseTarget` guard (no `PAYFLOW_TEST_DB_APPROVED_TARGET`
declared here), not a defect.

---

## 7. Independent verification: real, disposable PostgreSQL 18

This phase's own database-backed tests cannot run in the main
session (the suite's connection guard refuses every connection
without a declared, attested target). Per the pattern established in
Phases 7G.26–7G.28, a separate verification agent bootstrapped its
own disposable PostgreSQL 18 cluster — a fresh `initdb`, scram-
sha-256 authentication, the four reviewed application roles, a fresh
database, migrated to head — on an unprotected port, independent of
and without reusing any result from this session. This machine's two
live PostgreSQL instances (port 5432, PID 8068; port 5433, PID 7956)
were confirmed unchanged before, during and after every pass.

### 7.1 First pass — one genuine, production-blocking regression found

`accept_organization_invitation`, `issue_organization_invitation` and
`revoke_organization_member` each did
`select(Organization)....with_for_update()` to "lock" the
organization row before touching invitations or memberships.
`payflow_runtime` holds **no `UPDATE` privilege on `organizations`
at all** (its `status` column is migrator/admin-managed by design),
and PostgreSQL requires `UPDATE` to take `FOR UPDATE` on a table
regardless of which columns are locked. Every call therefore
unconditionally raised `InsufficientPrivilege` — not only in tests,
in the real invite/accept/revoke endpoints this phase is the first to
wire to a live HTTP route. The bug predates this phase (it sat in
already-merged service code from earlier work) but was invisible
until this phase's verification actually drove it through a database
connection for the first time.

**Fixed** by reading the organization with a plain `SELECT` instead
of locking it, in all three functions. The invitation and membership
row locks each function already takes immediately afterward are what
actually serialize concurrent operations; nothing about the real
concurrency guarantee changed. A fourth, related defect in
`app/api/invitation_pages.py`'s `POST` handler — calling
`with db.begin():` on a session `require_dashboard_user`'s own read
had already auto-begun a transaction on, which always raises "A
transaction is already begun on this Session" — was fixed to commit
explicitly, matching the pattern the JSON accept endpoint already
used correctly.

Fixing the organization-lock bug also repaired **23 pre-existing**
`ci/known_failures.txt` entries (every `test_invitation_issuance.py`
and `test_membership_revocation.py` direct-call test whose only
blocker was this bug, as opposed to the separate, still-open
`organizations.status`-seeding privilege gap those two files also
document). Verified by cross-checking each of the 23 individually
against the file's own cause categories before removing them — see
§7.3.

### 7.2 Second pass — a shared-fixture issue in this phase's own new tests

The 11 new `preview_invitation` tests in `test_invitation_acceptance.py`
initially all failed, but not for a defect of their own: they shared
that file's pre-existing `sandbox` fixture, which seeds a
`User(is_active=False, ...)` row for *other*, already-baselined tests
— an already-documented privilege gap (`ci/known_failures.txt`
CAUSE B) none of the 11 new tests have any need to inherit, since
none of them reference an inactive user. Fixed by giving them their
own `preview_sandbox` fixture containing only what they actually use
(an owner, a recipient, an organization, a membership). 10 of the 11
now pass; the 11th is the expired-invitation case in §7.4.

Two smaller test-only bugs were found and fixed the same way:
`test_dashboard_team.py`'s fixture never created a `MerchantProfile`
row, which the dashboard's own organization resolver requires (every
request 404'd); and three assertions in `test_invitation_pages.py`
and `test_dashboard_team.py` keyed on a session token or exact HTML
text that either was never established (an unauthenticated-path test
building a CSRF token from a session that was deliberately never
created) or didn't match the template's actual HTML-escaped output
(`don&#39;t`, not `don't`).

### 7.3 Final pass — clean gate

```
suite totals: {'tests': '5144', 'failures': '55', 'errors': '24', 'skipped': '25'}
baseline entries: 79
observed failures: 79

SUITE GATE PASSED: the failing set is exactly the recorded baseline
```

**0 new, 0 fixed.** Per-file, this run:

| File | Result |
| --- | --- |
| `test_dashboard_team.py` | **39/39 passed** |
| `test_invitation_pages.py` | 15/16 passed (1 documented, §7.4) |
| `test_invitations_http.py` | 31/32 passed (1 documented, §7.4) |
| `test_invitation_acceptance.py` | 10 new passed; the 24 pre-existing errors are the unmodified, already-baselined tests still using the original `sandbox` fixture, unaffected by this phase; 1 documented (§7.4) |

`test_the_full_anonymous_round_trip` and
`test_unauthenticated_post_redirects_with_the_token_preserved`
specifically confirmed passing — the two tests proving the §3
token-placement fix actually works against a real database, not just
in review.

Also run and passing: `scripts/ci_negative_controls.py` (**39/39**),
`scripts/check_secrets.py` (**PASS**, 449 files), and the alembic
downgrade/upgrade migration cycle's privilege matrix (**byte-
identical** before and after).

One pre-existing, unrelated flaky result was observed and is recorded
here for transparency rather than acted on:
`test_refund_api_http_postgres.py::test_the_read_source_limit_fires_before_the_lookup`
(a sliding-window rate-limiter test that fires 150 real requests)
failed once under full-suite load and passed cleanly both alone and
on an immediate full-suite re-run. Nothing in this phase's diff
touches refund throttling; this is timing flakiness in a pre-existing
test, not a regression, and is not in `ci/known_failures.txt` because
it is not reproducible.

### 7.4 Residual, accepted gap — 3 entries, by design not by oversight

Three tests cannot pass against the reviewed privilege model as
currently architected, and are recorded in `ci/known_failures.txt`
rather than forced:

- `test_invitation_acceptance.py::test_preview_of_an_expired_invitation`
- `test_invitation_pages.py::test_expired_invitation_says_so`
- `test_invitations_http.py::test_reinviting_after_the_pending_invitation_expired_succeeds`

Each needs an invitation that is already expired at the moment the
test reads it. `payflow_runtime` holds `INSERT` but not `UPDATE` on
`organization_invitations.expires_at`, and no privilege at all on
`created_at` (a server-side `DEFAULT now()`); the
`expiry_after_creation` CHECK constraint (`expires_at > created_at`)
means no combination of `INSERT` values can produce a row that is
already expired at creation either. The only remedy is seeding or
backdating through the migrator identity — but every one of these
tests' fixtures runs the entire test inside one, deliberately never
committed, outer transaction with savepoints for isolation; a second
connection (any other role) cannot see a row that transaction has not
committed, so it cannot help. This is the identical structural gap
`ci/known_failures.txt` already documents as **CAUSE D** for
`test_email_verification.py`'s own expired-token test — not a new
class of problem, and not something this phase introduced. Resolving
it for good would mean redesigning this test-isolation pattern itself
(a cross-cutting change affecting every file that uses it), which is
out of this phase's scope; the three entries are recorded, named, and
their cause is written down precisely rather than hidden or forced
to pass by weakening what they check.

---

## 8. Multi-tenant isolation: application layer and row-level security

The brief requires isolation to be proven with at least two real
organizations, at both the application layer and, where it applies,
the database row-level-security layer.

- **Row-level security does not apply to these two tables, by
  existing, documented design.** Migration `e5b31d7a90c4` (tenant
  row-level security) explicitly excludes both
  `organization_invitations` and `organization_memberships` from its
  `tenant_scope` policy, for stated reasons: `organization_memberships`
  is itself one of the inputs tenant-context resolution reads before
  a context can exist (a policy on it would be circular), and an
  invitation is, by definition, accepted by a user who is not yet a
  member of anything, so no tenant context can legitimately exist at
  that moment either. This predates Phase 7G.30 and was verified by
  reading the migration directly rather than assumed; nothing in this
  phase changes it.
- **Isolation for both tables is therefore an application-layer
  property**, enforced the same way every other organization-scoped
  resource in this codebase already is: `get_accessible_organization`
  and `authorize_organization_action`, re-checked by the service
  layer on every request regardless of what the UI renders (§3).
- **Proven with two real organizations, not one, in both new HTTP
  test files.** `test_invitations_http.py` and `test_dashboard_team.py`
  each seed an "own" organization and a separate "other" organization
  with its own owner ("outsider"), and assert that the outsider's own,
  valid, authenticated session cannot issue into, list, revoke from,
  or change a role within the "own" organization's team — covering
  issuance, listing, role change, revocation and invitation acceptance
  across the tenant boundary.

---

## 9. Final gate verdict

**PASS.**

- Team management and secure invitations are implemented end to end
  — service layer (already present), HTTP/JSON API, dashboard HTML
  routes, and the standalone invitation landing/accept page — with
  one authorization decision per action reached by the service layer
  alone, never duplicated or disagreeing between the two front doors
  (§3, §5).
- Independent verification against a real, disposable PostgreSQL 18
  cluster found and this phase fixed one genuine, pre-existing,
  production-blocking defect (an impossible-to-grant `FOR UPDATE`
  lock on `organizations`, §7.1) that had been invisible until this
  phase's own tests were the first to drive these service functions
  through a real database connection. The fix also repaired 23
  pre-existing baseline failures.
- The full-suite, exact-identity comparison against the recorded
  baseline is **79/79, 0 new failures, 0 fixed failures.** Negative
  controls are 39/39. The secret scan is clean. The migration cycle's
  privilege matrix is byte-identical before and after. The disposable
  verification cluster never touched this machine's live PostgreSQL
  ports and was torn down cleanly both times it was used.
- Three residual test failures are recorded, not forced, because they
  are the identical, already-documented (CAUSE D) structural gap as
  an existing test elsewhere in the suite, not a defect in this
  phase's code (§7.4).
- Multi-tenant isolation is proven at the layer where it actually
  applies (application, not row-level security — §8, with the
  database-level reason verified by reading the migration directly)
  and with two real organizations in both new HTTP test suites.
- Nothing here is, or is described as, KYC/KYB approval or
  payment-processor authorization, and nothing changes the standing
  production-readiness status. Nothing was pushed, merged, or
  deployed.

---

## 10. Next recommended phase (not executed)

With team management and invitations closed end to end, a reasonable
next candidate is resolving the CAUSE B/CAUSE D test-harness debt
class itself (seeding inactive-user and already-expired-token/
invitation state through the migrator identity) as its own dedicated
phase — it now affects 33 and 8 pre-existing entries respectively
across multiple files, not just this phase's, and a single, reusable
fixture pattern (rather than a one-off per file) is the right scope
for fixing it properly rather than piecemeal.

---

## 11. Change control

Git: starting and ending HEAD `f1c82cb0e7f981224e1d5cf30c869b7901b94943`
(this phase's own commit follows this report), working tree carried
only the files listed in §4 plus the four new test files, the
`ci/known_failures.txt` update (§7.1, §7.4), and this report — the
pre-existing, untracked `ci-artifacts/` scratch directory was left in
place throughout, its contents refreshed only by the verification
passes described in §7. No migration was added or altered. No push,
merge, deployment, production credential change, provider contact, or
live-money transaction occurred at any point in this phase. The
production NO-GO is unchanged.
