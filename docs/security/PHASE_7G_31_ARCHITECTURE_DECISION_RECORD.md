# Phase 7G.31 — Architecture Decision Record: Database Privilege-Aware Fixture Architecture

- **Phase:** 7G.31
- **Date:** 2026-12-08
- **Decision:** Approach A — a separate, short-lived
  `payflow_migrator`-authenticated engine, used only inside test
  fixtures, creating self-contained rows per helper.
- **Status:** Implemented. Independent verification against a
  disposable PostgreSQL 18 cluster is in progress; this record
  documents the decision and the reasoning, not the verification
  result (see the Phase 7G.31 implementation report for that).

---

## 1. Problem

`ci/known_failures.txt` (post-7G.30 baseline: 79 entries) carries
two classes of test-harness defect, neither of which is an
application defect:

- **CAUSE B (33 entries).** A fixture constructs
  `User(..., is_active=False, ...)` (or, equivalently, explicitly
  sets `is_active=True` on INSERT, which needs the same column
  privilege as setting it to `False`). Migration `d4f7b1e9c250`
  grants `payflow_runtime` **neither INSERT nor UPDATE** on
  `users.is_active` at all — by design: the application never
  flips this column itself, so it was never granted the privilege
  to.
- **CAUSE D (8 entries, plus one then-misfiled entry found during
  this phase's own investigation,
  `test_invitation_issuance.py::test_expired_pending_invitation_can_be_reissued`).**
  A fixture needs an already-expired `auth_tokens`,
  `user_sessions`, or `organization_invitations` row. All three
  tables share one shape: `created_at` has **zero** application
  privilege (server-default only), `expires_at` is insertable but
  not updatable, and each carries its own
  `CheckConstraint("expires_at > created_at", name="expiry_after_creation")`.
  No combination of values `payflow_runtime` may write — at
  INSERT or UPDATE — can ever produce a row that is already
  expired at the moment it becomes visible.

Both gaps are deliberate, reviewed, and correct for the
application. The defect is entirely in the tests: they attempt the
seed through the same least-privilege identity
(`payflow_runtime`) the application itself uses, which is exactly
the identity the privilege model exists to constrain.

## 2. Non-negotiable constraints

- No new grant to `payflow_runtime` or any runtime-facing role.
- No RLS, constraint, or migration change.
- No production configuration change.
- No new dependency unless no existing tool solves the problem
  (none was needed).
- Test-only changes throughout.

## 3. Approaches considered

### Approach A — a separate privileged connection (chosen)

A dedicated, short-lived engine authenticated as
`payflow_migrator` — the same role every schema migration already
runs as, and the same role two existing files
(`tests/test_login_throttle_privileges_postgres.py`,
`tests/test_payment_order_postgres.py`) already use for exactly
this purpose, just not yet generalized into a reusable module nor
applied to the lightweight, single-connection fixture files that
account for most of CAUSE B and CAUSE D. `tests/_lab_target.py`'s
`role_url(MIGRATOR_ROLE)` already performs the full lab-attestation
check (declared target, role prefix, driver, host/port) before
returning a URL, so this approach needed no new attestation logic
either.

**Why a second `Engine`, not `SET ROLE` / `SET LOCAL ROLE` on the
existing connection (rejected as a sub-option of this approach):**
a `SET ROLE` makes "which identity is this connection" a *mutable
property of a connection object*, true only until the next `SET
ROLE` (or, with a pool, until the connection is returned and
reused by later, unrelated code, still elevated if a reset is ever
missed). A second, independent `Engine`, backed by `NullPool`
(every connection it opens is closed outright, never pooled),
makes the identity an *invariant property of the connection's
entire lifetime* instead. There is no code path through this
design in which a later request, on a different connection, could
observe or inherit the elevated identity.

**Why self-contained rows, not extending a file's existing shared
fixture:** the existing lightweight fixture pattern (one
connection, one never-committed outer transaction per test, a
nested savepoint for the test body) is intentionally fast and
leaves zero residue via rollback. A second, independent connection
cannot see an uncommitted row on the first (PostgreSQL's
READ COMMITTED isolation sees another connection's *committed*
writes made before its current statement, never an uncommitted
one, regardless of when its own transaction began). Rather than
trying to hand a shared fixture's parent row to the migrator
connection — impossible while that parent is still uncommitted —
every helper creates its own dedicated row(s) end to end: its own
user, and its own organization where one is needed. This keeps
blast radius minimal and sidesteps the visibility problem
entirely, at the cost of each helper owning slightly more setup
than a minimal "just flip one column" fix would need. One file
(`test_invitation_acceptance.py`) uses a documented hybrid: its
shared `sandbox` fixture's `inactive` user, which nothing else in
that fixture references, is swapped for the self-contained helper;
every other row in that fixture is untouched.

### Approach B — `SET LOCAL ROLE` inside the existing transaction

Rejected outright, not merely as a sub-option. `SET LOCAL ROLE`
is scoped to the current transaction, which sounds safer than
plain `SET ROLE`, but the elevated identity would still live on
the *same connection* already bound to `app.main.app`'s
`get_db` override for the rest of that test's HTTP calls in
several of the affected files (`test_merchant_login.py`,
`test_invitations_http.py`, and others issue real requests through
a `TestClient` sharing the fixture's connection). Any ordering
mistake — a request landing before the implicit role reset at
transaction end — would make an HTTP request execute with
migrator privilege. A second connection makes that class of mistake
structurally impossible rather than merely unlikely.

### Approach C — deterministic time control

Not rejected wholesale; used exactly where it fits and nowhere
else. Two CAUSE-D entries in `test_verification_resend.py`
(`test_daily_token_limit`,
`test_delivery_failure_can_be_retried_after_cooldown`) are not
about a column value fixed at row creation — they are about
`app/services/verification_resend.py` reading `datetime.now(timezone.utc)`
to evaluate its own cooldown and daily-limit windows. For those
two, moving the clock the *service* reads — by patching the
`datetime` name already bound in that one module's namespace, via
`monkeypatch.setattr`, entirely test-side — reproduces "time has
passed" without writing a single backdated column, needs no
migrator identity at all, and needs no new production clock
abstraction (the module's own `from datetime import datetime`
import is exactly what gets patched; nothing in `app/` changed).

This does not generalize to the other six-plus CAUSE-D entries.
Those need a *database row* whose `expires_at`/`created_at`
columns are already in a specific, CHECK-constrained relationship
at the moment another, unrelated piece of code (a different HTTP
request, a different service call) reads them — moving the test
process's clock cannot change what is already persisted in
PostgreSQL. Approach A is the one that generalizes across
`auth_tokens`, `user_sessions`, and `organization_invitations`.

### Approach D — disposable database/schema per test

Rejected as unneeded complexity. The attested disposable lab this
phase and every prior 7G.2x/7G.30 verification pass already runs
against is itself a disposable-database lifecycle, at the level of
an entire test *run*. Adding a second, per-test disposable
schema or database underneath that would mean a new dependency
(a migration-on-demand harness) to solve a problem Approach A
already solves with tooling already in the repository
(`tests/_lab_target.py`, the existing `payflow_migrator` role, the
existing alembic head). No new dependency was justified.

## 4. Why no "stop and ask" trigger fires

- **No production-code change.** Every edit is under `backend/tests/`.
  (The one exception considered and rejected — adding a clock
  seam to `app/services/verification_resend.py` — was rejected in
  favor of patching the already-existing module-level `datetime`
  name from the test side, so even that path needed no production
  edit.)
- **No new privilege.** `payflow_migrator` already has every
  privilege every helper uses; nothing was granted to anything.
- **No migration.** Schema is unchanged.
- **No new dependency.** Only `sqlalchemy` (already a dependency)
  and the repository's own `tests/_lab_target.py`.

## 5. Consequences

- A second, reusable module (`tests/_privileged_fixtures.py`) is
  now a second place, alongside `d4f7b1e9c250`'s own privilege
  tables, that encodes "what the application cannot write." A
  future privilege-model change that widens or narrows one of
  these columns should be cross-checked against this module's
  docstring and `tests/test_identity_privileges_postgres.py`
  together.
- Every privileged helper is a context manager with its own
  `finally`-guaranteed cleanup; a test body that raises still
  leaves no row behind (proved in
  `tests/test_privileged_fixtures_safety.py`).
- `auth_tokens` and `user_sessions` both carry
  `ForeignKey(..., ondelete="RESTRICT")` on `user_id`; every
  helper that creates a dedicated user also deletes that user's
  owned rows first, in foreign-key-safe order, including rows a
  *caller* created afterward through the application's own path
  (e.g. a reissued invitation, or a token issued against a
  `deactivatable_user()` row) — not only rows the helper itself
  wrote.
- Row-level security does not apply to `organizations`,
  `organization_memberships`, or `organization_invitations` at all
  (confirmed in Phase 7G.30, migration `e5b31d7a90c4`), so there is
  no RLS policy for this architecture to bypass; the tenant-
  isolation proof in `tests/test_privileged_fixtures_safety.py`
  instead confirms that two organizations this module creates in
  the same test are never confused with each other.
