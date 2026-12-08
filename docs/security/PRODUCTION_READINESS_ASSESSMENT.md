# PayFlow OS — Production Security and Readiness Assessment

- **Phase:** 7G.7
- **Date:** 2026-11-24
- **Scope:** assessment and documentation only. No application
  code, database schema, role or privilege was changed. No cloud
  resource was created. No payment provider was contacted. Port
  5432 was not contacted. Nothing was committed or pushed.
- **Recommendation: NO-GO for production.** See section 7.

Every finding below is classified and carries its own evidence.
Where a previous phase already proved something, this document
cites that evidence rather than re-running it; where a claim had
not been measured, it was measured for this assessment and the
measurement is named.

---

## 1. Executive security assessment

PayFlow's **security architecture is unusually strong for its
stage, and its operational readiness is not.** Those two facts
are independent, and conflating them is the main risk to a launch
decision.

What is genuinely built and verified:

- **A real process and identity split.** The merchant
  application cannot load the provider decryption key, because
  the field it would load into does not exist on its settings
  class. Three database identities each hold one capability, and
  each boundary has been measured as the role itself rather than
  inferred from an ACL. This is verified by subprocess tests and
  by live effective-privilege measurement, not by documentation.
- **Least privilege taken further than most production systems
  manage.** The credential reader holds column `SELECT` on 14 of
  15 columns of one table and nothing else in the database. The
  inbox writer holds `SELECT` on 8 and `INSERT` on 10 columns of
  one table, cannot observe processing state, and cannot modify
  or erase what it wrote.
- **A webhook path that fails closed.** Raw-body HMAC before
  JSON decode, a uniform `401` with no stage oracle, replay and
  conflict handling resolved by one atomic database decision,
  and an evidence boundary that pins
  `state_transition_authorized` to `false`.
- **The dangerous capabilities are off, structurally.** Trusted
  reference assignment raises rather than returning. No worker
  runs. No webhook can transition a payment. A prelaunch gate
  closes every non-health route outside development and has no
  bypass flag.

What is missing is almost entirely **the operational half**:

- **There is no working automated verification gate.** CI cannot
  pass as written, for two independent reasons (G1). The release
  checklist still cites a CI run from commit `d358ae4` — 62
  commits and eight days behind the current tree. Every security
  property above is verified by a suite that only ever runs on
  one developer's machine, by hand.
- **There is no production environment, and no artifact that
  could create one.** `infra/` is empty. There is no container
  image, no process supervision, no TLS configuration, and no
  secrets manager. The two-process architecture exists as two
  documented shell commands.
- **The webhook verifier refuses to run outside development by
  design.** Production webhook ingestion is therefore not
  "untested" — it is impossible until that gate is deliberately
  reviewed and changed.
- **Provider secrets remain recoverable from a backup.** A
  database dump plus a copy of the deployment configuration
  yields every tenant's signing secret, permanently. The KMS work
  that fixes this is designed and unapproved.
- **Nothing is observable.** Three modules emit log lines. There
  are no metrics, no alerts, no correlation IDs, and no assigned
  incident owner. A compromise would be discovered by its
  consequences.

One structural observation that shapes the gap register: the
project's strength is **provable boundaries**, and its weakness
is **everything that must be true of a running system over
time**. Those need different work, and the second kind has barely
started.

A final operational note that is not a security finding but
affects every one of them: **the entire 7G.6 body of work is
uncommitted** — 99 working-tree entries against `HEAD 5238479`.
It has never been through CI, exists in one place, and is not
recoverable if the machine is lost.

---

## 2. Architecture and trust boundaries

```
                          ┌─────────────────────────────┐
   browser (merchant)     │  INTERNET / UNTRUSTED       │   provider (sandbox_sim)
          │               └─────────────────────────────┘            │
          │ cookies, CSRF                                           │ HMAC-signed body
          │                                                         │
══════════╪═════════════════ TLS boundary: NOT CONFIGURED ══════════╪═══════════
          │                                                         │
    ┌─────▼──────────────────┐                        ┌─────────────▼──────────┐
    │ reverse proxy          │                        │ reverse proxy          │
    │ NOT DEPLOYED           │                        │ NOT DEPLOYED           │
    │ - TLS termination      │                        │ - path redaction (4.2) │
    │ - global rate limit    │                        │ - global rate limit    │
    └─────┬──────────────────┘                        └─────────────┬──────────┘
          │                                                         │
╔═════════▼═══════════════════════╗             ╔═══════════════════▼══════════╗
║ PROCESS 1  payflow-api          ║             ║ PROCESS 2  payflow-verifier  ║
║ app.main:app                    ║             ║ app.verifier_main:app        ║
║                                 ║             ║                              ║
║ LARGE SURFACE                   ║             ║ SMALL SURFACE                ║
║  sessions, CSRF, RBAC,          ║   no IPC    ║  one route, HMAC required    ║
║  invitations, email, orders,     ║ ◄────X────► ║  + /health/*                 ║
║  attempts, memberships           ║   by design ║                              ║
║                                 ║             ║                              ║
║ HOLDS:                          ║             ║ HOLDS:                       ║
║  DATABASE_URL (runtime)         ║             ║  verifier DB URL             ║
║  MIGRATION_DATABASE_URL         ║             ║  ingest DB URL               ║
║  CSRF_SECRET                    ║             ║  PROVIDER_CREDENTIAL_*_KEYS  ║
║  LOGIN_THROTTLE_SECRET          ║             ║                              ║
║  SMTP credentials               ║             ║ CANNOT HOLD merchant values: ║
║                                 ║             ║  no field declared for them  ║
║ CANNOT HOLD the decryption key: ║             ║                              ║
║  no field declared for it       ║             ║ REFUSES to start unless      ║
║  (verified by subprocess test)  ║             ║  APP_ENV=development  ◄──G3  ║
║                                 ║             ║                              ║
║ Prelaunch gate: outside         ║             ║ Startup refuses runtime role ║
║  development, only GET /health  ║             ║  for EITHER capability       ║
╚═════════╤═══════════════════════╝             ╚════════╤═══════════╤═════════╝
          │                                              │           │
          │ payflow_runtime                 payflow_webhook_verifier │
          │                                     (READ ONLY)          │ payflow_webhook_ingestor
          │                                              │           │
══════════╪══════════════════════════════════════════════╪═══════════╪═══════════
          │          DATABASE TRUST BOUNDARY             │           │
          │   (verified in the isolated lab only — G2)   │           │
   ┌──────▼──────────────────────────────┐   ┌───────────▼──┐  ┌─────▼──────────┐
   │ 17 tables                           │   │ 2 tables     │  │ 1 table        │
   │  table SELECT ×16, INSERT ×5        │   │ column       │  │ column SELECT  │
   │  column UPDATE on 10 (no DELETE,    │   │ SELECT only  │  │ ×8, INSERT ×10 │
   │  no TRUNCATE anywhere)              │   │ 14/15 + 8/8  │  │ no UPDATE,     │
   │                                     │   │ provisioned_ │  │ DELETE,        │
   │  NOTHING on provider_webhook_       │   │ by withheld  │  │ TRUNCATE       │
   │  credentials  ◄── the core boundary │   │              │  │                │
   │                                     │   │ NOTHING on   │  │ NOTHING on the │
   │  NO statement_timeout  ◄──G11       │   │ the inbox    │  │ credentials    │
   │  NO row-level security ◄──G10       │   └──────────────┘  └────────────────┘
   └─────────────────────────────────────┘
                                   ▲
                    provider signing secrets: AES-256-GCM,
                    key in PROCESS CONFIGURATION, not a KMS ◄── G5
                    backup + config = every secret, forever  ◄── G5
```

Boundaries that are **enforced and measured**: the two process
boundaries, the three database identities, the credential/inbox
read-write separation (verified from both sides), and the
evidence boundary between "authenticated" and "authorized to
move money".

Boundaries that are **documented but not enforced anywhere**: TLS
termination, proxy log redaction, global rate limiting, and the
production privilege model (which exists only in the lab).

Boundaries that **do not exist**: row-level tenant isolation, key
non-exportability, and any observability boundary at all.

---

## 3. Prioritized security-gap register

**P0** blocks production consideration entirely. **P1** must be
closed before a production launch. **P2** should be closed before
or shortly after launch. **D** requires a human decision before
engineering can proceed.

Complexity: **S** ≤ 1 day, **M** ≤ 1 week, **L** ≤ 1 month,
**XL** > 1 month.

### P0 — blocking

#### G1. No working automated verification gate — BLOCKED

- **Where:** `.github/workflows/backend-ci.yml`;
  `backend/tests/conftest.py`;
  `backend/tests/_db_target_guard.py`;
  `backend/alembic/versions/f1a9d4e82c73_webhook_verifier_privileges.py`
  (`check_preconditions`);
  `backend/alembic/versions/b2d5c81f4a37_webhook_ingestor_privileges.py`.
- **Evidence:** CI's `Prepare isolated PostgreSQL roles` step
  creates only `payflow_migrator` and `payflow_runtime`. Both
  privilege migrations refuse to grant unless their
  operator-managed role already exists, so
  `alembic upgrade head` **must** fail at `f1a9d4e82c73` — the
  behaviour is proved by
  `test_a_missing_role_is_refused_with_a_clear_message`.
  Independently, CI runs `python -m pytest -q` without setting
  `PAYFLOW_TEST_DB_APPROVED_TARGET`, and the session guard
  installed by `conftest.py` then refuses **every** connection:
  measured locally as `5 failed, 220 errors`, a non-zero exit.
  CI's database is on port 5432, which additionally requires
  `PAYFLOW_TEST_DB_PROTECTED_PORT_APPROVAL` to name the same
  target. `docs/RELEASE_SECURITY.md` still cites "CI tests on
  commit `d358ae4` passed" — that commit is dated 2026-11-16 and
  is **62 commits** behind `HEAD`.
- **Risk:** operational, and it undermines every other finding in
  this document. All 3,319 tests run on one machine, by hand, on
  an uncommitted tree. A regression in any verified boundary
  would be caught only if someone remembered to run the suite.
- **Remediation:** provision all four roles in CI; declare the
  approved target and the protected-port approval, or move CI's
  PostgreSQL to a non-protected port (preferred — it keeps the
  protected-port path exercised by nothing); split the suite into
  the offline run and the attested-lab run with explicit
  selectors; fail the build on any skip whose reason is a missing
  opt-in rather than a deliberate gate.
- **Dependencies:** none. **Complexity: M.** This is the single
  highest-value piece of work available.

#### G2. No production environment, provisioning or deployment artifact — NOT IMPLEMENTED

- **Where:** `infra/` (empty); `frontend/` (empty); no
  `Dockerfile`, no compose file, no unit file, no IaC — confirmed
  by a repository-wide search for deployment artifacts, which
  returns only the CI workflow. Start-up exists as documented
  shell commands in `docs/VERIFIER_OPERATIONS.md` §3.
- **Evidence:** the three-identity privilege model has been
  verified **only** in the disposable lab
  (`127.0.0.1:55434/payflow_lab_20261123`). No production
  database exists; no production role exists.
- **Risk:** a hand-built production environment is where a
  carefully proved separation gets lost — most plausibly by an
  operator placing all four role URLs in one shared environment
  block and mis-assigning one, or by granting the baseline
  broadly "to get it working".
- **Remediation:** a provisioning script that creates the four
  roles with the exact attributes, plus a **parity test** that
  measures the production matrix with
  `has_column_privilege`/`has_table_privilege` and asserts
  equality with the lab matrix recorded in
  `docs/security/WEBHOOK_INGEST_IDENTITY.md` §4 and
  `docs/PROVIDER_SECRET_ACCESS_PROPOSAL.md`. Containerize both
  processes separately so the two environments cannot be merged
  by accident.
- **Dependencies:** G1 (a parity test is worthless without a
  gate that runs it). **Complexity: L.**

#### G3. The webhook verifier cannot run outside development — BLOCKED (by design)

- **Where:** `backend/app/core/verifier_config.py`,
  `validate_verifier_configuration`: `app_env != "development"`
  raises `VerifierConfigurationError`.
- **Evidence:** subprocess tests in
  `backend/tests/test_process_isolation.py` assert the refusal.
- **Risk:** none today — this is a deliberate gate, and the
  correct state while production operation is unreviewed. It is
  listed as P0 because **production webhook ingestion is
  impossible until it is lifted**, and lifting it is a security
  review in its own right, not a configuration change.
- **Remediation:** a reviewed staging profile first: TLS, proxy
  redaction, a global rate limit, monitoring, and a real provider
  before the gate is relaxed for any non-development
  environment.
- **Dependencies:** G2, G8, G12, G13. **Complexity: M** once
  those exist. **REQUIRES HUMAN DECISION** to proceed.

#### G4. No real provider integration exists — NOT IMPLEMENTED (by design)

- **Where:** `CHECK (provider_code = 'sandbox_sim')` on
  `payflow.provider_event_inbox`
  (`ck_provider_event_inbox_sandbox_only`);
  `provider_object_id ~ '^sim_(pay|ref)_[0-9a-f]{32}$'`;
  `app/services/merchant_api_authentication.py`
  `EXPECTED_ENVIRONMENT = "sandbox"`.
- **Evidence:** the schema itself refuses any provider code but
  `sandbox_sim`.
- **Risk:** none now; it is the reason nothing here can move real
  money. Listed as P0 because "production readiness" for a
  payment platform with no provider is a category error —
  there is no revenue path to make ready.
- **Remediation:** out of scope for a security phase. Note that
  adding a provider changes the AAD surface, the event-type
  vocabulary, both `CHECK` constraints and the reference-ownership
  question simultaneously.
- **Complexity: XL. REQUIRES HUMAN DECISION** on sequencing.

#### G5. Provider secrets are recoverable from a backup — NARROWED, NOT CLOSED (Phase 7G.14)

**Updated 2026-11-25.** Genuine envelope encryption is
implemented, tested and applied: migration `a4e7c92f1b58`, ADR
0003, `docs/security/PHASE_7G_14_IMPLEMENTATION_REPORT.md`. Every
credential provisioned since then is sealed under a per-secret
data key that is stored only in wrapped form, both layers bind
the same metadata, and a restored database without the wrapping
key is **inert** -- measured, both ways, as a passing test.

What is NOT closed, and why this gap stays open: **the wrapping
key still lives in process configuration**, because no vendor has
been chosen (G26). So a backup plus a configuration snapshot
still recovers a data key and therefore a secret. The scheme, the
schema, the provider-neutral interface and the staged re-seal are
in place and a hosted backend is a new adapter with no schema
change; the custody the layer was built for does not exist yet.

Two further residuals, both recorded as tests rather than prose:

- A credential still at `envelope_version = 1` is recoverable
  from a backup plus the old configured key, exactly as before.
  Re-sealing is an operator task with a query that says when it
  is finished (`DEPLOYMENT_RUNBOOK.md`).
- Rotation now costs nothing -- a new key version wraps new data
  keys and rewrites no row -- so the reason rotation was
  indefinitely postponed is gone.

The original finding follows, unedited.

---


- **Where:** `backend/app/core/key_management.py`;
  `backend/app/core/local_key_backend.py`;
  `PROVIDER_CREDENTIAL_ENCRYPTION_KEYS` in
  `app/core/verifier_config.py`.
- **Evidence:** there is **no envelope encryption** despite the
  module docstring having claimed it — recorded in
  `docs/security/PROVIDER_SECRET_KEY_MANAGEMENT.md` §1.6. The
  configured key encrypts each signing secret directly, so key
  rotation requires re-sealing every row, and a database dump
  plus the deployment configuration recovers every secret
  offline and permanently. Those two artifacts are commonly
  stored together.
- **Risk:** **total and silent.** An attacker with a backup and
  a config snapshot can forge provider webhooks for every tenant
  indefinitely, and nothing in the system records the capability
  being used.
- **Remediation:** ADR 0002 (this phase) — KMS-backed envelope
  encryption. Requires a schema migration: `key_id` is
  `VARCHAR(64)` constrained to `^[a-z0-9][a-z0-9_-]{2,63}$`,
  which no AWS ARN or GCP resource name satisfies, and there is
  no column for a wrapped DEK.
  **Done in Phase 7G.14** — `a4e7c92f1b58` adds six columns
  including a 512-character `kek_key_id`, additively, and a
  credential seeded before the migration was re-read after it
  byte-identical.
- **Dependencies:** vendor decision (G26), which is now the
  **only** remaining dependency. **Complexity: L** — spent.

#### G6. Key loss destroys every provider credential — REQUIRES HUMAN DECISION (sharper after Phase 7G.14)

**Updated 2026-11-25.** This gap did not shrink; it became
load-bearing. Phase 7G.14 makes a backup inert without the
wrapping key, which is the property being bought -- and it is the
same sentence as "a restore without the wrapping key is
unrecoverable, not merely degraded". There is no key escrow by
design, so the deletion window and key replication are the
*entire* recovery story.

One concrete addition to the decision, measured rather than
anticipated: **a re-seal needs `GenerateDataKey` and `Decrypt` on
the same key**, so the clean "verifier decrypts, operator
encrypts" custody split of ADR 0002 D2 cannot cover the migration
window as written. Either a short-lived migration identity holds
both, or the re-seal runs in two passes with two identities. That
choice belongs in the custody decision.

The original finding follows, unedited.

---


- **Where:** no key custody, escrow or recovery procedure exists
  in any document. `docs/DATABASE_RECOVERY.md` does not mention
  key availability.
- **Evidence:** ADR 0001 names this as an accepted consequence of
  making backups inert, with mitigations listed
  (deletion protection, longest deletion window, multi-region
  replication, a DR runbook treating database restore and key
  availability as a **joint** requirement). None is implemented
  because the KMS work is unapproved — and meanwhile the
  *current* design has the mirror-image problem: the key is
  trivially copyable and trivially losable, since it lives in a
  configuration value.
- **Risk:** permanent, unrecoverable loss of every tenant's
  provider integration; every merchant must re-provision with
  every provider.
- **Remediation:** decide the custody model before the KMS
  migration, not after. Document restore + key availability as
  one procedure and drill it.
- **Dependencies:** G5, G26. **Complexity: M** (procedure), and
  it gates G5.

#### G7. No verified backup or restore — NOT IMPLEMENTED

- **Where:** `docs/DATABASE_RECOVERY.md`, status **PLANNED**;
  RPO, RTO, retention, backup region, encryption and restore-test
  frequency all "to be approved".
  `docs/LOCAL_RECOVERY_DRILL_2026-11-16.md` records one local
  drill.
- **Evidence:** the document states outright that it "is not
  evidence of recoverability".
- **Risk:** a payment platform that cannot prove a timed restore
  has no credible durability claim, and the inbox is the only
  record of provider deliveries.
- **Remediation:** automated backups with an approved RPO/RTO, a
  timed restore drill, and retention under an approved policy.
- **Dependencies:** G2. **Complexity: M.**

#### G8. Nothing is observable — NARROWED, NOT CLOSED (Phase 7G.11, stated here Phase 7G.24)

**The original finding below is stale and was never corrected
when the work landed.** Phase 7G.11 built
`app/core/observability.py` (structured JSON logs, a validated
request-correlation-ID middleware, field redaction) and
`app/core/metrics.py` (a bounded in-process counter/histogram
registry: logins, orders, attempts, transitions, refunds,
throttling, webhooks, credential operations, audit writes,
database failures, internal errors, health checks --
`app/api/health.py`'s `/diagnostics` route already exposes a full
snapshot of it). Both are wired into `app/main.py` and
`app/verifier_main.py` and used throughout the service layer.
Measured during this phase's audit, not assumed: `grep -rn
"CorrelationIdMiddleware\|configure_logging" backend/app` returns
17 files, not three.

What is still genuinely missing, and still blocked exactly the
way the original finding said: a metrics *endpoint* reachable
outside development (`/diagnostics` refuses itself and is refused
again by the release gate outside `development`, deliberately --
a diagnostic surface reachable in production is a reconnaissance
surface, and exposing it safely needs real environment separation
and authentication, which needs G2), dashboards, alerts on named
conditions, named on-call owners, and a tabletop drill.
`docs/INCIDENT_RESPONSE.md` remains **PLANNED**.

The original finding follows, unedited, as a record of what was
true in Phase 7G.7.

---

- **Where:** application logging exists in exactly three modules
  (`app/api/auth.py`, `app/api/provider_webhooks.py`,
  `app/verifier_main.py`). No metrics endpoint, no dashboards, no
  alerts. `opentelemetry-api` appears in
  `backend/requirements.lock.txt` only as a transitive
  dependency and is unused.
  `docs/INCIDENT_RESPONSE.md` is **PLANNED** with incident
  commander, security lead and database responders all "to be
  assigned" and the severity policy unapproved.
- **Evidence:** measured by repository-wide search for
  `import logging` (3 files) and for metric or tracing usage
  (none).
- **Risk:** every control in this document is preventive. With
  no detection, a bypass of any of them is invisible: repeated
  `401`s on the webhook route, a credential-read spike, an
  unexpected `provider_payment_id` write and a tenant-isolation
  failure all look identical to silence.
- **Remediation:** structured logs with request correlation IDs;
  a metrics endpoint on both processes; alerts on named
  conditions (authentication-failure rate, inbox conflict rate,
  credential-read volume, privilege-denied `42501` events,
  migration drift); named on-call owners; one tabletop drill.
- **Dependencies:** G2 for shipping and alert delivery.
  **Complexity: L.**

#### G9. The entire current body of work is uncommitted — operational

- **Evidence:** `git status` shows 99 entries against
  `HEAD 5238479`; the newest commit is dated 2026-11-20 while the
  working tree contains four further days of work, including all
  of 7G.6A–7G.6E.
- **Risk:** single point of loss, no review history for
  security-relevant changes, and CI has never seen any of it.
- **Remediation:** commit and push on a branch, with approval.
  This is the user's decision and is not taken here.
  **Complexity: S.**

### P1 — must close before launch

#### G10. Tenant isolation is application-level only; no row-level security — NARROWED (Phases 7G.12, 7G.13, 7G.15)

**Updated 2026-11-26.** Row-level security now covers eight
tables across three stages: three in `e5b31d7a90c4`, three more
in `f2c7a419e8d3`, and `payment_reference_registry` plus
`provider_accounts` in `b8f3d41c7a29`. Every tenant-owned table
in the payment domain is protected, every policy is
`tenant_scope` over `ALL` applying to `PUBLIC` with `USING` and
`WITH CHECK` identical, no application role holds `BYPASSRLS`,
and the migrator owns every protected table without
`FORCE ROW LEVEL SECURITY` so operator work stays possible.

One Phase 7G.15 property is worth naming here because it is the
first place a policy does more than filter: the ownership
trigger is `SECURITY INVOKER`, so a reference write without a
bound tenant context sees no registry claim and is **refused**.
Forgetting to bind fails closed rather than reading as empty.

The original finding follows, unedited.

---


#### G10. Tenant isolation is application-level only (original) — PARTIALLY VERIFIED

- **Where:** no `ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`
  or policy appears anywhere in `backend/alembic/` or
  `backend/app/` — measured by repository-wide search.
  Scoping is by `organization_id` predicates in
  `app/services/*` and `app/api/*`.
- **Evidence:** tenant isolation tests exist and pass (notably in
  the payment and webhook lab suites, which assert cross-tenant
  separation), so the current code paths are correct. The gap is
  structural, not a present defect.
- **Risk:** one query written without its `organization_id`
  predicate is a cross-tenant data read, and `payflow_runtime`
  holds table-level `SELECT` on 16 of the 17 tables it can
  reach, so the database will not stop it. This is the highest-likelihood serious bug class
  in the system.
- **Remediation:** either RLS with `FORCE ROW LEVEL SECURITY` on
  every tenant-scoped table and a session-scoped tenant setting,
  or a test harness that fails any ORM query against a
  tenant-scoped table that lacks an `organization_id` predicate.
  RLS is stronger; the harness is far cheaper.
- **Dependencies:** none. **Complexity: L** (RLS) / **M**
  (harness). **REQUIRES HUMAN DECISION** on which.

#### G11. `payflow_runtime` has no statement or idle timeout — NOT IMPLEMENTED

- **Where:** measured for this assessment:
  `pg_db_role_setting` in the lab contains rows for
  `payflow_webhook_verifier`
  (`default_transaction_read_only=on`, `statement_timeout=5s`,
  `idle_in_transaction_session_timeout=15s`) and
  `payflow_webhook_ingestor` (the two timeouts) — and **none for
  `payflow_runtime`**, for any database.
- **Risk:** the identity with by far the largest surface has
  unbounded query duration and unbounded idle-in-transaction
  time. The reference-assignment protocol documented in
  `docs/PAYMENT_REFERENCE_CONCURRENCY_PROTOCOL.md` depends on row
  locks, so one abandoned transaction can hold them until a
  human intervenes — a denial of service reachable from an
  authenticated merchant route.
- **Remediation:** operator `ALTER ROLE payflow_runtime SET
  statement_timeout` / `idle_in_transaction_session_timeout`,
  with a limit chosen for the merchant workload rather than
  copied from the verifier's 5 s. Assert both in the parity test.
- **Dependencies:** G2. **Complexity: S.**

#### G12. No distributed rate limiting; proxy redaction unenforced — NOT IMPLEMENTED

- **Where:** `app/payments/webhook_ingestion_policy.py`:
  `RATE_LIMIT_CAPACITY = 60`,
  `RATE_LIMIT_REFILL_PER_SECOND = 2.0`,
  `MAX_TRACKED_CLIENTS = 4096` — a pure in-process token bucket.
  `docs/VERIFIER_OPERATIONS.md` §6 carries the nginx
  configuration for both redaction and a global limit.
- **Evidence:** the limiter is in process memory, so N workers
  permit up to N × capacity; forwarded headers are deliberately
  ignored when keying the bucket, because a caller able to mint a
  new bucket per request would never be limited. The endpoint
  selector token appears in the URL path; the application's own
  logging never records it (verified — the route logs only
  outcome, status, client and an internal reason) but proxy and
  ASGI access logs record paths by default.
- **Risk:** unbounded delivery-rate amplification across
  workers, and a token-bearing access log that must then be
  treated as secret storage. A leaked selector does not
  authenticate anything, but it identifies a live endpoint.
- **Remediation:** deploy the documented proxy configuration, or
  move the limiter to a shared store — noting that a datastore
  write on the pre-authentication path is itself an
  amplification lever, which is why the proxy is the intended
  answer.
- **Dependencies:** G2. **Complexity: M.**

#### G13. No TLS, HSTS or trusted-proxy policy — NOT IMPLEMENTED

- **Where:** no TLS configuration artifact exists.
  `app/core/cookie_policy.py` sets `httponly=True`,
  `samesite="lax"` and `secure=secure_cookie_required()`, so the
  cookie half is handled; there is no HSTS header, no redirect
  policy and no statement of which proxy headers are trusted.
- **Risk:** without TLS every session cookie and every webhook
  body is readable in transit; without a trusted-proxy policy,
  client IP attribution for the rate limiter and for audit
  records is attacker-influenced.
- **Remediation:** TLS termination with HSTS, an explicit
  trusted-proxy allowlist, and a documented decision on which
  forwarded headers are honoured where.
- **Dependencies:** G2. **Complexity: M.**

#### G14. Audit coverage is identity-only — NARROWED (Phases 7G.12 and 7G.15)

**Updated 2026-11-26.** Phase 7G.12 added
`payflow.payment_audit_events` with an append-only privilege
model, and Phase 7G.15 made the payment paths write to it: a
provider-backed initiation records
`payment_attempt.created`, and an applied verified event records
`provider_webhook.processed`. Both are attributed to
`actor_type = 'provider'` rather than to the merchant user,
because the provider is what originated the fact.

A live test walks the parsed metadata of every audit row the
lifecycle writes and asserts no key name is in a forbidden set
and no value is an endpoint token, a session token or anything
key-shaped.

What is still not audited: an expiry sweep (no worker exists)
and a refund (no refund exists).

The original finding follows, unedited.

---


#### G14. Audit coverage is identity-only — PARTIALLY VERIFIED (original)

- **Where:** `payflow.audit_events`
  (`app/models/identity.py`), with append-only runtime
  privileges (`UPDATE`, `DELETE`, `TRUNCATE` revoked by
  `c7e1054a9b20`) and a pre-flush payload guard
  (`app/services/audit_integrity.py`, registered in
  `app/main.py`).
- **Evidence:** writers are `app/api/auth.py`,
  `app/api/session.py`, `email_verification`,
  `invitation_acceptance`, `invitation_issuance`,
  `login_source_throttle`, `login_throttle`,
  `membership_management`, `membership_revocation`,
  `session_auth` — **all identity-path**. No payment order,
  payment attempt, transition or webhook delivery writes an
  audit event; `app/payments/state_machine.py` mentions
  `audit_events` only in a comment.
- **Risk:** no actor attribution for financial operations. After
  an incident you can reconstruct who logged in, and not who
  created which order. The inbox row is durable delivery
  evidence, so webhooks are not unrecorded — but there is no
  single trail to reason over.
- **Remediation:** extend audit writes to order creation,
  attempt creation, every state transition and every
  reference-assignment attempt, reusing the existing append-only
  table and payload guard.
- **Dependencies:** none. **Complexity: M.**

#### G15. No structured logging or correlation IDs — CLOSED (Phase 7G.11, stated here Phase 7G.24)

**This entry was never updated when the work landed; it is
corrected now rather than left to mislead a future reader.**
`app/core/observability.py` is exactly the remediation this entry
asked for: one `configure_logging()` for both entrypoints, a
`CorrelationIdMiddleware` that mints or validates a request ID and
returns it on every response, and `redact()` applied to every
structured field before it is emitted -- all pinned by
`test_observability.py` and `test_instrumentation.py`. See G8 for
what observability still needs that this does not provide
(dashboards, alerts, a production-safe metrics endpoint).

The original finding follows, unedited.

---

- **Where:** see G8. The webhook route uses `extra={...}` fields,
  which is the right shape, but nothing configures a structured
  formatter, a request ID, or log shipping.
- **Risk:** the one well-instrumented path produces records that
  cannot be correlated across the two processes or with database
  state.
- **Remediation:** one logging configuration for both
  entrypoints; a correlation ID per request, propagated into
  `extra`; explicit redaction rules.
- **Dependencies:** G8. **Complexity: M.**

#### G16. Reference-ownership registry not built; the runtime grant is still open — CLOSED (Phase 7G.15)

**Updated 2026-11-26.** Closed, and in the database rather than
in application code: migration `b8f3d41c7a29`, ADR 0004,
`docs/security/PHASE_7G_15_IMPLEMENTATION_REPORT.md`.

Four things, together:

- `payflow.payment_reference_registry` exists, with one row per
  reference per tenant, **global** uniqueness on
  `(provider_code, provider_payment_id)` so two tenants cannot
  claim one provider reference, one reference per attempt, and a
  `claimed_at` default withheld from the INSERT grant so a claim
  cannot be backdated.
- A `BEFORE INSERT OR UPDATE OF provider_payment_id` trigger on
  `payment_attempts` refuses any reference the registry has not
  assigned to that exact attempt. It is `SECURITY INVOKER`, so
  the claim must be visible under the tenant policy -- **a
  reference write with no bound tenant context is refused.**
  `EXECUTE` is revoked from `PUBLIC`.
- `UPDATE (provider_payment_id)` is **revoked** from
  `payflow_runtime`, whose `payment_attempts` UPDATE is now
  `{status}` alone, and whose table-level INSERT is now a
  nine-column list. The registry grants no UPDATE and no DELETE,
  so a claim is permanent and ownership evidence cannot be
  erased by the application.
- The reference is therefore **write-once at creation**. There
  is no assignment operation at all, which is why
  `app/services/reference_assignment_boundary.py` stays
  fail-closed permanently rather than being enabled.

The drift detector this entry named is inverted rather than
deleted: `test_the_reference_privilege_gap_is_closed` now
asserts `42501`, so an edit that restored the write fails CI.
Four negative controls (9a-9d) apply the four grants a future
change would plausibly reach for and require the gate to refuse
each.

**Residual, reported rather than hidden:** `payflow_runtime`
still holds `INSERT` on `provider_event_inbox`, so inside the
merchant process a verified event is only as trustworthy as the
runtime identity. That identity already holds
`UPDATE (status)` on `payment_attempts`, so forging an inbox row
gains an attacker nothing they could not already do; the
privilege that decided *which provider object* a payment
reconciles against is the one that is closed. The real remedy is
a separate processor identity in a separate process, which needs
G2.

The original finding follows, unedited.

---


- **Where:** `payment_reference_registry` **does not exist** in
  any model or migration — confirmed by repository-wide search.
  `app/services/reference_assignment_boundary.py` raises
  `ReferenceAssignmentUnavailable`. `payments.assign_reference`
  is absent from `ROLE_PERMISSIONS` in
  `app/services/organization_rbac.py`.
- **Evidence:** measured for this assessment —
  `payflow_runtime` holds column `UPDATE` on 2 columns of
  `payflow.payment_attempts`, which migration
  `b2c1f20a7d31` grants as
  `UPDATE (status, provider_payment_id)`. So the **database**
  permits the merchant identity to write a provider reference
  even though the application path refuses. The existing drift
  detector `test_the_reference_privilege_gap_is_still_open`
  records this deliberately and must be inverted when the
  restricting migration lands.
- **Risk:** the ownership boundary is enforced by application
  code alone. A flaw in any merchant route that reaches an
  `UPDATE` on `payment_attempts` could set
  `provider_payment_id`, which is the field that decides which
  provider object a payment is reconciled against.
- **Remediation:** build the registry, then narrow the grant to
  `UPDATE (status)` and give the reference write its own
  identity. Four design documents already specify this.
- **Dependencies:** G4 (a real provider changes the shape).
  **Complexity: L.**

#### G17. Secrets are delivered by `.env` or raw environment — NOT IMPLEMENTED

- **Where:** `app/core/config.py` and
  `app/core/verifier_config.py` both set
  `env_file=".env"`. `.gitignore` covers `.env`, `.env.*`,
  `*.pem`, `*.key`.
- **Risk:** no rotation automation, no access audit, no
  per-environment separation enforced by anything but
  convention. Four role passwords plus the encryption keyring
  plus two session secrets are handled by hand. Note the
  mitigating structure: each process ignores the other's
  variables because the field is not declared, so a shared
  `.env` in development is safe — that property is verified, and
  it does not extend to a shared secret **store** with
  mis-scoped read access.
- **Remediation:** a secrets manager with per-workload scoping
  and an audited read path; rotation procedures for all seven
  secrets.
- **Dependencies:** G2. **Complexity: M.**

#### G18. CI's privilege baseline diverges from the lab's — PARTIALLY VERIFIED

- **Where:** `.github/workflows/backend-ci.yml` applies
  `ALTER DEFAULT PRIVILEGES … GRANT SELECT, INSERT, UPDATE,
  DELETE ON TABLES TO payflow_runtime`.
- **Evidence:** measured for this assessment — the lab has
  **no** default ACLs at all (`pg_default_acl` is empty), and
  every table `payflow_runtime` can reach in the lab is covered
  by an explicit `REVOKE ALL … FROM PUBLIC, payflow_runtime`
  followed by narrow grants in a migration. That is a genuinely
  good property: the end state does not depend on the operator's
  baseline. But the two baselines differ, so **a future table
  whose migration omits the `REVOKE` would silently receive full
  DML including `DELETE` in CI and in any environment
  provisioned the CI way, and nothing in the lab.**
- **Risk:** latent, and exactly the kind of drift that privilege
  audits miss because the lab looks correct.
- **Remediation:** delete the `ALTER DEFAULT PRIVILEGES` block
  from CI so both baselines are "grant nothing"; add a test that
  every table in the `payflow` schema is named by an explicit
  grant or revoke in some migration.
- **Dependencies:** G1. **Complexity: S.**

### P2 — close before or shortly after launch

#### G19. `payflow_runtime` holds table-level privileges — NARROWED (Phase 7G.15)

**Updated 2026-11-26.** `payment_attempts` no longer carries a
table-level `INSERT`: migration `b8f3d41c7a29` revoked it and
granted a nine-column list, so a column added to that table
later is not insertable until someone decides it should be. The
two tables the same migration created are column-scoped from the
start, for both `SELECT` and `INSERT`.

That leaves four tables with table-level `INSERT`
(`payment_orders`, `payment_idempotency_records`,
`payment_attempt_idempotency_records`, `provider_event_inbox`)
and table-level `SELECT` on most of the schema. The remediation
below is unchanged for those.

The original finding follows, unedited.

---


Measured: of the 17 tables `payflow_runtime` can reach,
**16 carry table-level `SELECT`** and 5 carry table-level
`INSERT` (`payment_orders`, `payment_attempts`,
`payment_idempotency_records`,
`payment_attempt_idempotency_records`,
`provider_event_inbox`). `payflow.audit_events` is the only
column-scoped one. Column-level `UPDATE` on 10 tables, and **no
table-level `UPDATE`, `DELETE` or `TRUNCATE` anywhere**. Unlike the two new
roles, a column added later is automatically readable and
insertable. **Risk:** a future column holding something
sensitive is granted by default. **Remediation:** either convert
the merchant role to column grants or add a test that fails when
a new column appears without a grant decision. **Complexity: M.**

#### G20. The merchant API-key path is dormant — CLOSED in Phase 7G.16

**Closed 2026-11-28.** This gap was the one marked *REQUIRES
HUMAN DECISION*, and the Phase 7G.16 brief is that decision: its
items 1 and 2 ask for merchant API-key creation, display-once
handling, hashing, rotation, revocation, and API authentication
with permission enforcement and tenant isolation.

What changed:

- `app/api/merchant_credentials.py` mounts issue, list, rotate
  and revoke behind a browser session, CSRF and the
  `credentials.manage` permission. An API key can never reach
  these routes, because `credentials.manage` is in
  `API_FORBIDDEN_SCOPES` and no key can hold it.
- `app/api/merchant_auth.py` is the one dependency that
  authenticates a presented key, and
  `app/api/merchant_api.py` is the six-route server-to-server
  API it guards.
- **The code no longer ages untested against real use.** The
  live journey test issues a key through the dashboard, uses it
  over HTTP to create an order and a checkout session, pays on
  the hosted page, and reads the outcome back — then revokes the
  key and asserts the next request is refused.

Two things the remediation note asked for and did **not** happen,
both reported rather than quietly dropped:

1. **Rate limiting is not implemented.** See G29.
2. **"Behind the release gate"** — the routes are behind the
   development environment check and their own feature flag, as
   every other sandbox surface is. The release gate already
   refuses every non-health route in staging and production, so
   there is nothing additional to gate until a production
   environment exists (G2).

One boundary tightened rather than loosened on the way:
`test_credential_trust_boundary.py` used to forbid the word
"credential" in `app/main.py` outright, which pinned two
unrelated things at once — the provider-secret boundary, which
must never move, and this gap's dormancy. It is now two tests: an
allowlist naming the one module permitted to hold each credential
capability, and a separate assertion that the provider signing
secret service is permitted **nowhere, forever**.

#### G29. No rate limiting on any merchant surface — NOT IMPLEMENTED

**Added 2026-11-28 (Phase 7G.16).** Neither the merchant API, the
hosted checkout, nor the dashboard enforces a request rate limit.

**Risk.** Not authentication: an API key's secret is 256 bits and
a checkout token likewise, so neither is brute-forcible, and
`login_throttle` already covers the password path. The exposure is
resource abuse and cost — an authenticated merchant, or a leaked
key, can create orders and checkout sessions without bound. Two
limits do exist and are enforced:
`MAX_ACTIVE_CREDENTIALS_PER_ORGANIZATION = 25`, and one open
checkout session per order.

**Raised in priority by Phase 7G.17.** The refund endpoint moves
money *out*, so an unbounded authenticated caller is no longer
only a cost problem. Two bounds contain it:
`MAX_REFUNDS_PER_ATTEMPT = 32` and the stored refundable balance,
which PostgreSQL will not let a refund exceed. Neither is a rate
limit, and both are deliberately described in
`PHASE_7G_17_IMPLEMENTATION_REPORT.md` §9 as defence in depth
rather than a substitute. This is now the largest single gap
before any live environment.

**Confirmed by Phase 7G.17A.** OWASP API4:2023, read for that
phase, asks for a limit on "how often a client can interact with
the API within a defined timeframe", "fine tuned based on the
business needs. Some API Endpoints might require stricter
policies." The refund endpoint is such an endpoint and had no
limit. With the Phase 7G.17A defect closed, this was the largest
remaining externally reachable risk on the refund surface.

**NARROWED, NOT CLOSED, by Phase 7G.18.** The refund surface now
has a rate limiter: four buckets (per account, per credential,
per payment, and one on refused requests), a sliding window over
an append-only table under the tenant policy, serialized across
workers by a transaction-scoped advisory lock, failing closed.
429 with `Retry-After`, and a throttled request reserves no
balance, opens no reservation and never reaches a provider. See
`PHASE_7G_18_RATE_LIMITING_REPORT.md`.

**G29 remains OPEN**, and the title still reads "any merchant
surface" because that is still true. What is covered is one
endpoint. What is not:

- **The rest of the merchant API.** `POST /payment-orders` and
  `POST /checkout-sessions` are unlimited. They do not move money
  out, so the exposure is cost and storage rather than funds, but
  it is the same gap.
- **The hosted checkout.** Payer-facing, unauthenticated, and
  therefore the surface where an IP or device signal would
  actually be the right identity -- which the refund limiter
  deliberately does not use.
- **The dashboard.** Session-authenticated and unlimited.
- **Global burst protection.** Not implemented, and not an
  oversight: a cross-tenant limit needs state outside the tenant
  policy, which means a shared store, which means a new
  dependency. Recorded as a decision requiring approval in
  `PHASE_7G_18_RATE_LIMITING_REPORT.md` §4.9 and §12.

Closing G29 means covering those four. The refund limiter is
built to be reused for the first three: the policy module is pure
and scope-agnostic, and only the subjects would change.

**Remediation.** The shared, durable counter store this needs
already exists in shape: `payflow.login_throttle_attempts`, added
in Phase 7G.9, is a tenant-scoped, prune-by-operator counter
table with its own privilege boundary. A second table of the same
shape keyed by credential identifier would do it, and the same
rule applies — pruning belongs to the migrator, not to a fifth
role. A reverse proxy limit is the cheaper alternative and needs
G2.

**Deliberately not done in Phase 7G.16.** An in-process counter
would reset on restart and be per-worker, which is the kind of
control that reads as protection and is not. **Dependencies:** G2
for a proxy, or one reviewed migration for the store.
**Complexity: M.**

**NARROWED FURTHER, STILL NOT CLOSED, by Phase 7G.19.** The three
of the four remaining merchant-API gaps named above that could be
covered without building a product feature are now covered:
`POST /payment-orders`, `POST /checkout-sessions`, and the hosted
checkout's three routes (the page, the status poll, and the pay
press) each carry a limiter of the same shape as the refund one —
a sliding window over an append-only table, serialized by a
transaction-scoped advisory lock, failing closed, 429 with
`Retry-After`, and a throttled request writes nothing and reaches
no provider. See `PHASE_7G_19_IMPLEMENTATION_REPORT.md`.

The hosted checkout needed a second table,
`payflow.source_throttle_attempts`, because a request carrying an
unresolvable checkout token has no tenant: `request_throttle_
attempts` (the renamed refund table) carries `organization_id
NOT NULL` under the tenant policy, and there is no value to put
in that column before a token resolves. A resolved request is
counted in the tenant-scoped table, against its session; an
unresolved one is counted in the tenant-less table, against the
caller's address. A real payer with a valid link never writes a
row to the tenant-less table — that asymmetry is what bounds the
amplification an unauthenticated counter would otherwise
introduce, and it is pinned by a permanent test.

**What is STILL not covered, and G29's title still says "any
merchant surface" because it remains true:**

- **The dashboard.** Session-authenticated and still unlimited.
  This is the fourth gap named above, and it was not covered
  because it is a product surface, not a security one: a limiter
  needs an endpoint to attach to, and the dashboard's own request
  volume (one human, clicking) is a different problem from an API
  key's. If dashboard abuse becomes a concern, the same reusable
  policy module applies; nothing here precludes it.
- **Global cross-tenant burst protection.** Still not implemented,
  for the same reason recorded in Phase 7G.18: it needs state
  outside the tenant policy, which means a shared store, which
  means a new dependency, which was explicitly declined again for
  this phase. The one exception is the hosted checkout's
  per-address bucket, which is **not** a global limit — it bounds
  one address across tenants, not all addresses together — but it
  is the first control in this system that is not tenant-scoped.
- **Carding and card-cracking the hosted checkout as an oracle.**
  Rate limiting does not address this, and this phase does not
  claim it does. One checkout session still produces at most one
  provider call (Phase 7G.16's own idempotency design), so testing
  stolen card data at volume needs many sessions, which needs an
  authenticated API key — a different attacker than the one this
  gap describes. OWASP API6:2023's own answer to this class of
  threat is device fingerprinting, human detection and non-human
  pattern analysis, none of which this system has, and none of
  which this phase built.
- **Every merchant-API read endpoint** (`GET /account`,
  `GET /payment-orders/{id}`, `GET /payments/{id}`,
  `GET /checkout-sessions/{id}`, `GET /refunds/{id}`) and
  `/health/*`. Cheap individually; unbounded in aggregate.
- **`POST /auth/register` and `POST /auth/verify-email`.** No
  throttle of any kind, and registration sends an outbound email.

**NARROWED FURTHER STILL, by Phase 7G.21.** Two of the items named
above are now covered.

The merchant API's remaining unauthenticated-ceiling routes —
`GET /account`, `GET /payment-orders/{id}`, `GET /payments/{id}`,
`GET /checkout-sessions/{id}`, `GET /refunds/{id}`, and
`POST /refunds/{id}/synchronize` (added in Phase 7G.20) — now share
one pair of tenant-scoped buckets (`merchant_read_org`,
`merchant_read_actor`) in `request_throttle_attempts`, reusing
`_enforce_tenant_scoped` unchanged. One pair across all six rather
than one per route, deliberately: the risk is aggregate read cost
and enumeration pressure across the surface, not any one route, so
a caller moving between routes must not multiply its effective
ceiling.

`POST /auth/register` and `POST /auth/verify-email` now carry a
per-client-address bucket each in `source_throttle_attempts`
(`register_source`, `verify_email_source`), reusing
`_enforce_source_scoped` — the same engine the hosted checkout's
source tier already uses. `POST /auth/resend-verification`, not
named in the 7G.19 list but found to be equally unthrottled on
inspection, got a third (`resend_verification_source`), tighter
than the other two because it sends an outbound email per admitted
request; it complements rather than replaces
`prepare_verification_resend`'s own existing per-account cooldown
and daily cap, which cannot see one address spreading requests
across many target emails. See
`PHASE_7G_21_IMPLEMENTATION_REPORT.md`.

**What is STILL not covered, and G29's title still says "any
merchant surface" because it remains true:**

- **The dashboard.** Session-authenticated and still unlimited, for
  the same product-surface reasoning Phase 7G.19 recorded.
- **Global cross-tenant burst protection.** Still not implemented,
  for the same reason recorded in Phase 7G.18 and reaffirmed in
  7G.19 and 7G.21: it needs state outside the tenant policy, a
  shared store, a new dependency, declined again each phase.
- **Carding and card-cracking the hosted checkout as an oracle.**
  Unchanged from Phase 7G.19's own description; rate limiting does
  not address it and this phase does not claim it does.
- **`/health/*`.** Unauthenticated and unlimited. Deliberately not
  closed this phase: a liveness/readiness probe that throttled
  itself would convert a database outage into an orchestrator
  killing every instance, the opposite of what Phase 7G.11 built
  these routes to avoid.

**NARROWED FURTHER, by Phase 7G.24.** Of the dashboard's two
refund actions, only one was actually a gap. Requesting a refund
already runs through `request_refund`, whose own internal throttle
(`refund_org`/`refund_actor`, Phase 7G.18) applies to every caller
regardless of channel and is keyed, for a dashboard principal, by
exactly this organization and this signed-in user's id --
Phase 7G.22 already recorded leaving the dashboard with no second
limiter over the same route as a deliberate choice, and this phase
confirmed rather than reopened it. Replaying verified refund events
for one (`synchronize_refund`) is different: the dashboard calls it
directly, bypassing the merchant API's own synchronize route and
that route's Phase 7G.21 limiter entirely, and the service function
itself enforces nothing. That route now carries a limiter of the
same shape as every other surface here -- one pair of tenant-scoped
buckets (`dashboard_refund_org`, `dashboard_refund_actor`) over
`request_throttle_attempts`, reusing `_enforce_tenant_scoped`
unchanged -- sized like the merchant-read pair on the same page
(300/minute per organization, 150/minute per signed-in user) rather
than like the refund pair, because synchronizing applies evidence
already verified and durably stored and never calls a provider,
the same reasoning Phase 7G.21 sized the API's own synchronize
route by.

A full global rate-limiting audit was run this phase covering
multi-instance behaviour, database-outage behaviour, checkout
card-testing resistance, and idempotency-key misuse. Beyond the
dashboard item above, it found no new gap: concurrent-worker
serialization, fail-closed behaviour on a limiter-table failure,
and the asymmetric tenant/tenant-less split all measured exactly
as the prior phases' reports describe. The audit's full findings
are in `PHASE_7G_24_IMPLEMENTATION_REPORT.md` §2.

**What is STILL not covered, and G29's title still says "any
merchant surface" because it remains true:**

- **The dashboard's read routes** (the order list, one order).
  Session-authenticated and still unlimited. Unlike
  synchronize, these were deliberately left alone: the threat
  this module defends against is a leaked or hijacked session
  driving unbounded financial writes, and one human reading
  their own orders is a different problem with a different
  cost, not a security gap this phase found evidence
  for.
- **Global cross-tenant burst protection.** Still not implemented,
  for the same reason recorded in every prior phase: it needs
  state outside the tenant policy, a shared store, a new
  dependency. Re-examined this phase rather than merely repeated:
  the one dependency-free alternative, a per-worker in-process
  concurrency ceiling, was considered and rejected again, for the
  reason this module's own docstring already gives -- it reports
  one number while admitting `workers × capacity`, which is "the
  kind of control that reads as protection and is not."
- **Carding and card-cracking the hosted checkout as an oracle.**
  Unchanged; rate limiting does not address it and this phase does
  not claim it does.
- **`/health/*`.** Unchanged, and correctly so.

**NARROWED FURTHER, by Phase 7G.25.** Research-first this phase
(`docs/security/PHASE_7G_25_RESEARCH_AND_PLAN.md`), reading current
Hyperswitch, Cashfree, Razorpay, Adyen and OWASP guidance before
touching code, as `docs/DELIVERY_PLAN.md` item 11 now requires
permanently. Three findings closed or narrowed real gaps; one
research question was answered without new infrastructure.

- **The dashboard's read routes are now covered.** The order list,
  one order, the refund list, the checkout list, the API-key list,
  the webhook-delivery list and the activity log share one pair of
  tenant-scoped buckets, `session_read_org`/`session_read_actor`
  (300/150 per minute, the same sizing `merchant_read` and
  `dashboard_refund` already use) -- reusing
  `_enforce_tenant_scoped` unchanged. The prior phase's own
  reasoning for leaving this open ("one human reading their own
  orders is a different problem... not a security gap this phase
  found evidence for") is superseded by this phase's explicit
  instruction to close it, not retracted as wrong.
- **Two previously undocumented bypasses of existing throttles,
  found by auditing every route in `app/api/`, not just the
  dashboard.** `app/api/payment_orders.py`'s session-authenticated
  order API (always mounted, pre-dating the merchant API's own) and
  the dashboard's `create_order_view`/`create_checkout_view` all
  called `create_payment_order_idempotent`/`create_checkout_session`
  directly, bypassing `enforce_order_create_limits`/
  `enforce_checkout_create_limits` entirely -- those are enforced
  only in `merchant_api.py`'s own route handlers, never inside the
  shared service. Fixed by calling the SAME functions from the new
  call sites, keyed by the signed-in user instead of an API
  credential, sharing the SAME organization-level bucket regardless
  of channel (order/checkout creation is a cost problem, not a
  money-moving one). No new scope, no new migration for this part.
  `app/api/payments.py`'s session-authenticated payment-initiation
  route (`initiate_payment_api`, sandbox-gated) had no limiter of
  any kind on a route that calls the provider directly; it and its
  three sibling routes (order-with-attempts read, one-attempt read,
  attempt-synchronize) now carry `session_payment_org`/
  `session_payment_actor` (30/15 per minute) and `session_read_org`/
  `session_read_actor` respectively.
- **Carding resistance, narrowed, not closed.** Razorpay's own
  published guidance and the OWASP Bot Management and Anti-
  Automation Cheat Sheet both independently name the same signal:
  repeated provider declines within a short window, counted
  regardless of which stored instrument was tried. PayFlow did not
  count declines specifically -- every existing checkout bucket
  counted requests, not outcomes. A new scope,
  `checkout_decline_org` (10-minute window, ceiling 20), is written
  by `record_payment_decline` only for a *definite* decline
  (`InitiationOutcome.DECLINED`, never an ambiguous or unresolved
  outcome) from either the hosted checkout's pay route or the
  session-authenticated one, and measured -- not written -- by
  `enforce_checkout_create_limits` and `enforce_session_payment_
  limits`, so a decline cluster against one tenant tightens new
  checkout-session creation and new session-initiated payments for
  it, the same "refusal bucket raises the ceiling's own alarm"
  shape `order_denied` already uses. This does **not** close G29's
  carding item: OWASP API6:2023's own answer (device fingerprinting,
  CAPTCHA, non-human pattern analysis) remains unbuilt, and no raw
  card data is collected or needed for this signal.
- **Global cross-tenant burst protection remains OPEN**, now with a
  structured comparison (Postgres today vs. Redis vs. edge/WAF)
  across cross-instance correctness, atomicity, DB load, storage,
  clock skew, hot-key behaviour, failover and cost, and an explicit
  disclosure that Hyperswitch -- a comparable production
  orchestrator -- ships a flat, platform-wide default (not evidence
  of *how* to build one safely on PayFlow's own stack, since its
  backing store could not be confirmed without a page-fetch tool).
  Redis and an edge/WAF layer were each evaluated and explicitly
  **not** introduced this phase: both require infrastructure this
  project has not budgeted, and an edge layer is additionally
  blocked on the same G2 hosting decision that blocks G30 below. See
  `PHASE_7G_25_RESEARCH_AND_PLAN.md` §4.2 for the full table and the
  cost disclosure for the product owner.

**What is STILL not covered, after Phase 7G.25:**

- **Global cross-tenant burst protection.** Unchanged; requires a
  product-owner infrastructure decision (§4.2 above).
- **Device-level carding detection** (fingerprinting, CAPTCHA,
  non-human pattern analysis -- OWASP API6:2023's actual answer).
  Deliberately not built, for the reason recorded every phase that
  has reached this item: "half-building one is worse than naming
  the gap."
- **`/health/*`.** Unchanged, and correctly so.
- API-key management (`merchant_credentials.py`'s create/rotate/
  revoke, and the dashboard's own forms for the same) remains
  audited and exempted: bounded by `MAX_ACTIVE_CREDENTIALS_PER_
  ORGANIZATION = 25`, session-authenticated and CSRF-protected, and
  not named in G29's remaining-items list. Recorded as a candidate
  for a future phase if evidence of abuse emerges, not a gap closed
  silently by omission.

#### G30. The hosted checkout shares an origin with the dashboard — NOT IMPLEMENTED

**Added 2026-11-28 (Phase 7G.16).** `/checkout/{token}` and
`/dashboard/...` are served by one application on one origin.

**Risk.** In production a payer-facing payment page belongs on its
own origin, so that a cross-site flaw in the merchant dashboard
cannot reach the checkout and a payer can verify the domain they
are typing into. Shared-origin hosting also means one
`Content-Security-Policy` and one cookie scope for two very
different trust levels.

**What contains it today.** The checkout handlers read no cookie
at all — asserted structurally and exercised live by opening one
checkout URL with another merchant's session attached and
comparing the rendered pages — plus `X-Frame-Options: DENY`,
`frame-ancestors 'none'`, `Referrer-Policy: no-referrer` and
`no-store` on every response.

**Remediation.** A separate origin for the checkout, which is a
deployment decision with nowhere to be deployed.
**Dependencies:** G2. **Complexity: S** once G2 exists.

**A naming note, Phase 7G.24.** The phase brief that produced the
rest of this section's updates labelled its payment-operations and
reliability audit "G30," describing payment-lifecycle
observability, webhook reliability and reconciliation visibility.
None of that is what this register's actual G30 is -- origin
separation, blocked on G2 -- and this document does not reinterpret
either one to make them match. The brief's intended scope is real
work and is recorded under G29 (the dashboard-throttling piece),
G31 (unchanged, already closed), and the new G33 below; this G30
entry is untouched and remains exactly the deployment-origin gap it
always was.

#### G31. A pending refund has no settlement path — CLOSED (Phase 7G.23)

**Added 2026-11-29 (Phase 7G.17).** `app/services/refunds.py`
exposes `settle_refund`, the runtime holds `UPDATE (status,
completed_at, failure_code)` on `payment_refunds`, and the refund
state machine is tested — but **no webhook handler calls it.**

**Risk.** A refund the provider accepts as `pending` stays
`pending` indefinitely, and its reserved balance stays held, so
that much of the payment is permanently unrefundable in the
merchant's view. The sandbox adapter resolves synchronously under
the `success` scenario, which is why this does not surface in
testing and is recorded here instead.

**What contains it today.** Nothing contains it; it is simply not
reachable yet, because the only refund path is the sandbox one
and its default scenario settles in the same call.

**Remediation.** Route `refund.*` events from
`provider_event_inbox` — which already accepts them — into
`settle_refund`. The privilege and the policy both exist, so this
is wiring. **Dependencies:** none. **Complexity: S.**

**Extended 2026-11-29 (Phase 7G.17A).** A second, related gap,
found by measurement rather than reading. An *unresolved* refund
is held per **idempotency key**, not per payment:
`_reservation` in `app/services/refunds.py` looks up
`(organization_id, operation, idempotency_key)`, so a second
request with a *different* key does not find the flagged
reservation. It opens its own, reserves again, and holds again.
Measured against the attested lab: two unresolved requests with
different keys left `refunded_minor_units` at 2,000,000 with zero
ledger rows and two reservations at `requires_reconciliation`.

This is fail-closed and defensible — each request is a distinct
instruction and each may have moved money, so each one's balance
is held. It is, however, **narrower than the message the API
published**, which claimed "No further refund will be accepted
until it is resolved". That wording was corrected in Phase
7G.17A; the behaviour was not changed, because when a refund is
refused is a money-path decision and that phase was scoped to
coverage. Pinned by
`test_a_new_key_after_an_unresolved_refund_holds_more`, so
widening the guarantee to the payment will fail a test and be
visible.

**Remediation (both halves).** Wire `refund.*` settlement as
above, and decide whether an unresolved refund should block the
payment rather than the key. **Complexity: S** for the wiring,
**S** for the block.

**NARROWED, NOT CLOSED, by Phase 7G.20.** The first half is
wired. `app/services/refund_event_processing.py` reads verified
`refund.*` events for a refund's provider reference and applies
each through `settle_refund`, the same way
`app/services/provider_event_processing.py` already did for
payments — read durable, previously verified evidence, apply it
through the existing state machine, let that machine's own
forward-only ranking decide duplicate, stale, applied or
contradictory. `POST /refunds/{refund_id}/synchronize` is the
merchant-facing entry point, gated the same way every sandbox-only
surface in this system is. A refund the provider accepts as
`pending` is no longer stuck: once a `refund.succeeded` or
`refund.failed` event is verified and stored, synchronizing
applies it, releases the held balance on failure, and writes the
refund's own audit row exactly as a synchronous settlement would.

`settle_refund` itself took no advisory lock — safe only because
nothing outside a single-threaded test had ever called it
concurrently. Two deliveries racing to settle the same refund
could each have planned "apply" from the same pre-image and each
run its audit and balance-release tail. Closed the same way the
payment side closes the equivalent gap: a transaction-scoped
advisory lock, in its own namespace, taken before every call.
Proven by a concurrency test with two real threads: exactly one
settles, the other finds it already done.

**Phase 7G.23: the stacking question is decided; a separate,
previously-undiscovered defect is fixed.**

The payment-level blocking question Phase 7G.17A and Phase 7G.20
both left open — whether an unresolved refund should refuse a
*new, distinct* refund on the same attempt, not merely a replay of
the same key — was put to the product owner with the concrete cost
of each answer in hand. **Decided: leave the behaviour unchanged.**
A distinct idempotency key still opens its own independent
reservation and proceeds independently. The reasoning recorded
with the decision: the stored-balance `CHECK` on `payment_attempts
.refunded_minor_units` bounds total exposure regardless of how many
reservations are open at once — refunds can delay, accumulate, and
go unresolved, but can never exceed the captured amount — and the
two fixes below close the actual risk the stacking created, not the
stacking itself. `test_a_new_key_after_an_unresolved_refund_holds_
more` continues to pin exactly this behaviour; widening the
guarantee remains a future, explicit choice, not a default.

Separately, this phase's audit found a defect neither Phase 7G.17A
nor Phase 7G.20 had recorded: **a reservation that reaches
`requires_reconciliation` had no path back from that state at
all.** The module's own docstring has said, since Phase 7G.17, that
a retry calls `reconcile_refund` — a read — rather than
`create_refund` again; in practice, a second request carrying the
same idempotency key was refused the moment the held reservation
was found, before that retry could ever happen. Nothing in the
application — not a same-key retry, not `synchronize_refund` (which
requires a `refund_id` a reservation at this status never gets),
not any administrative tool, because none exists — could move such
a reservation out of this state. It was also invisible: a
`requires_reconciliation` reservation has no row in `payment_
refunds`, because that row is written in phase three, which a
reservation at this status never reaches, so a merchant comparing
`refunded_minor_units` against the (empty) refunds table saw a
number with no stated explanation.

**Both halves are fixed.** `request_refund` now checks a held
reservation's fingerprint against the incoming request: a matching
fingerprint (a genuine retry) calls `provider.reconcile_refund`,
never `create_refund`, and records a resolution through the same
`_record_refund_outcome` path a fresh request uses; a mismatched
fingerprint is still refused as `idempotency_key_reused`. A new,
durable counter, `payment_attempts.pending_reconciliation_count`
(migration `c2f84a9e71b3`), tracks how many of an attempt's
reservations are currently stuck — incremented when one reaches
`requires_reconciliation`, decremented only when a retry resolves
it — and the order page now shows it ("Awaiting the provider: N
refund(s) not yet confirmed") and offers a "check again" action
against the exact stuck reservation immediately after a refund
request comes back unresolved. Verified against the real sandbox
provider: a same-key retry against a reservation the provider never
stored anything for (`unavailable_before_accept`) correctly stays
unresolved rather than inventing a resolution, opens no second
reservation, and the counter stays at exactly one. The sandbox has
no scenario that is ambiguous on first contact and answerable only
on a later retry, so the "retry resolves to success" branch is
exercised by code — the same `_record_refund_outcome` every
successful and declined refund already exercises — rather than by
an integration test; recorded as a simulator limitation, not an
application gap.

What remains is operational, not architectural, and deliberate: the
dashboard's synchronize control (Phase 7G.22) and this phase's
"check again" both require a merchant to ask — there is still no
automatic, unattended application of a verified event, per the
brief's own prohibition on unattended refund execution, not a gap.

#### G32. Refunds are unreachable from the dashboard — IMPLEMENTED

**Added 2026-11-29 (Phase 7G.17). Closed 2026-12-01 (Phase
7G.22).** The refund ledger and
`POST /api/v1/merchant/payments/{payment_id}/refunds` were
already complete; the merchant dashboard had no refund control
and no refunds list. Both now exist, as new routes in
`app/api/dashboard.py` calling the exact same services the
merchant API calls (`request_refund`, `synchronize_refund`) with
a session principal in place of an API credential — no second
refund implementation, no new authorization path, no new rate
limiter (the service's own, which authorizes, rate-limits and
audits regardless of caller, already covers the dashboard for
free).

**What shipped.** The order page now shows, per succeeded
payment, the refunded-or-reserved total, the amount a provider
has actually confirmed, and what remains refundable — three
figures, not one, because "reserved" and "settled" answer
different questions and showing only one would misstate the
other. A refund form appears exactly when there is still
something to refund and the signed-in user's role carries
`refunds.request` (owner, admin or finance); a role without it
sees a plain explanation instead of a missing button, matching
the convention the webhooks page already set for an absent
capability. A refusal — wrong amount, exhausted limit, a
provider outcome still unresolved, a role without permission —
re-renders the same order page with a stated reason rather than
losing it. A new org-wide refunds list page
(`GET /dashboard/{organization_id}/refunds`) answers "what has
this account refunded lately" without an order in hand. A
"Synchronize" action on a still-pending refund replays verified
provider events already on file, the same operation the API
exposes, through the same service.

**Idempotency on a form a browser can resubmit.** The API's
idempotency key comes from the caller; a browser form has none
to carry, so the dashboard derives one from the request *and* a
nonce the page mints on each render. A double-click or browser
retry resubmits the same nonce and safely replays; reloading the
page and submitting again states a genuinely new refund — which
two separate partial refunds for the same amount and reason are
allowed to be, and a purely content-derived key would have
wrongly collapsed into one.

**Verified**: the order page's refundable balance and refund
form against a real partial-then-full refund sequence on
PostgreSQL; a viewer role offered no form and refused even a
hand-crafted POST; a double-submission replaying to exactly one
refund row; an over-balance amount and a CSRF mismatch each
refused in place with the order still shown; cross-tenant
isolation on the one route that takes a payment-attempt
identifier directly; and the synchronize route committing
cleanly with nothing to apply. See
`docs/security/PHASE_7G_22_IMPLEMENTATION_REPORT.md`.

**What is still deliberately minimal, not hidden.** The refunds
list page has no pagination or status filter (capped at 100
rows) — the remediation note asked for "a refunds view," not a
search surface, and this is the smallest one that answers the
question. The dashboard applies no rate limit of its own on top
of the service's; that was a deliberate choice; the service's
own limiter already authorizes, rate-limits and audits regardless
of which channel calls it. Neither is a security gap.

#### G33. A stuck payment-creation reservation is invisible to the merchant — CLOSED (Phase 7G.24)

**Added and closed 2026-12-06 (Phase 7G.24).** The payment-side
mirror of G31, found while auditing payment-lifecycle
observability for this phase.

**The defect.** `initiate_provider_payment` writes a
`payment_attempts` row only once an outcome is known -- the third
of its own three-phase commit. When a provider call's outcome is
ambiguous (the sandbox's `unavailable_before_accept` scenario,
among others `choose_provider_recovery` classifies the same way),
the order's `create_payment` reservation is marked
`requires_reconciliation` and no attempt is ever written. Before
this phase, that order was indistinguishable on the dashboard --
both the order-list page and the order's own page -- from one
nobody had ever tried to pay: `OrderStatusView.derived_state` is a
pure function of `attempts`, and there were none to read.

**What did NOT need fixing.** Unlike G31's refund side before
Phase 7G.23, the recovery path here was already correct:
`payment_initiation._reserve`'s resumed branch calls
`provider.reconcile_payment`, never `create_payment`, against a
held reservation -- "retrying the same key [is] the recovery path
for a provider that answered late, instead of requiring an
operator for the common case," in the module's own words. This is
in fact the precedent Phase 7G.23's refund-retry fix copied. So
this phase changed nothing about recovery, only visibility.

**The fix.** `OrderStatusView` and `OrderRow` each gained
`pending_initiation_count`, a plain read of
`payment_attempt_idempotency_records` (status =
`requires_reconciliation`, no schema change). The order page
states plainly that a payment attempt has not been confirmed and
that retrying resolves it automatically; the order list shows the
same count per row plus a page-level total, alongside the
existing refund `pending_reconciliation_count` (Phase 7G.23) summed
the same way -- so an operator sees backlog from the list rather
than opening every order to find it. The two counts are reported
separately, never merged: a payment and a refund the provider has
not confirmed are different facts about different money.

**Verified**, on real PostgreSQL: a full order → checkout →
pay-press journey against the sandbox's `unavailable_before_accept`
scenario leaves zero `payment_attempts` rows, and both the order
page and the order list state the backlog rather than rendering
the empty-order copy. See
`PHASE_7G_24_IMPLEMENTATION_REPORT.md`.

#### G34. A webhook quarantine/triage subsystem exists with no caller — REQUIRES PRODUCT-OWNER DECISION

**Added 2026-12-06 (Phase 7G.24), found while auditing webhook
reliability.** `app/services/webhook_triage.py`,
`webhook_linked_triage.py`, `webhook_quarantine_worker_preflight.py`
and the `webhook_quarantine_audit` table are each built and tested
in isolation, but called by nothing outside their own tests -- no
HTTP route, no dashboard page, no worker. The quarantine audit
model's own docstring says so: "There is no quarantine writer...
This model does not authorize one."

**Risk.** A webhook event the triage policy would classify as
unlinkable to any local payment or refund is accepted, verified,
and then invisible: no route surfaces it, so a human only finds
one by running these functions by hand or reading raw SQL.

**Why this phase did not activate it.** The repository's own
branch history names two further, not-yet-landed phases for
exactly this surface -- a privilege preflight for whatever worker
would process the quarantine, and a security gate for activating
it at all. Wiring a route or a worker to this subsystem without
that review is precisely the kind of unrestricted admin surface
and parallel-reconciliation-implementation risk this project's
operating principles warn against. This is a product-owner
decision -- whether and how to activate a dormant subsystem that
already has its own planned review gates -- not an engineering
gap to close inline.

**Remediation.** Decide whether to proceed with the
already-scoped activation work (privilege preflight, then
security gate, then a caller), or to leave the subsystem dormant.
**Dependencies:** the two reviews named above. **Complexity: M**
once a decision is made.

#### G21. No clock-skew monitoring — NOT IMPLEMENTED

Signature acceptance uses a bounded timestamp window against the
server clock. Nothing monitors NTP health. **Risk:** clock drift
rejects valid deliveries (availability) or widens the replay
window (security). **Remediation:** alert on skew.
**Complexity: S.**

#### G22. No penetration test or independent security review — NOT IMPLEMENTED

`docs/RELEASE_SECURITY.md` lists both as required before
production approval and neither has occurred. All assurance to
date is self-assessment plus a strong test suite.
**Remediation:** external review of the webhook path, the
session/CSRF implementation and tenant isolation.
**Complexity: M** (engagement). **REQUIRES HUMAN DECISION.**

#### G23. Security scanning is pattern-based only — PARTIALLY VERIFIED

CI's `security` job runs `scripts/check_secrets.py` and
`pip-audit --no-deps -r requirements.lock.txt`. That job does not
depend on the broken test job, so it is the one gate still
functioning. There is no SAST, no SBOM, no container scanning
and no dependency-update policy. **Complexity: S–M.**

#### G24. Database-outage behaviour is undefined — PARTIALLY VERIFIED

Fail-closed is verified for the verifier (`503`, nothing
recorded, nothing half-recorded) and the pools are deliberately
small (verifier 2+2, `pool_timeout=5`,
`connect_timeout=5`). There is no retry/backoff policy, no
circuit breaker and no documented degraded mode for the merchant
application. **Complexity: M.**

#### G25. Credential-compromise response is partial — PARTIALLY VERIFIED

Revocation is immediate and needs no key operation:
`plan_verification_candidates` excludes `revoked` and `pending`
before any decryption is attempted, so revocation takes effect
without a restart. Missing: the runbook that connects detection
to revocation to tenant notification, and any drill.
**Complexity: S** (procedure).

### D — decisions required before engineering

#### G26. KMS vendor and custody model — REQUIRES HUMAN DECISION

See ADR 0002, and ADR 0003 for what is already built against a
provider-neutral interface. Lock-in, operational fit and custody
are the discriminators.

**Updated 2026-11-25 (Phase 7G.14).** Three things changed about
this decision without answering it:

1. **It is now the only thing blocking G5.** The scheme, schema,
   interface, migration, re-seal and tests exist. A hosted
   backend is a new adapter beside
   `app/core/local_kms_backend.py`: no schema change, no
   re-wrapping, no application change.
2. **The interface constrains the answer less than feared.** The
   port takes authenticated metadata as a structured context, so
   AWS's 10-pair `EncryptionContext` and GCP's raw-bytes AAD are
   both expressible from one definition. Six values are bound,
   under AWS's limit, and a test asserts the count.
3. **Cost needs re-deriving.** ADR 0002's "$3-4 a month" assumed
   a data key cache. There is deliberately no cache, because one
   removes the per-decrypt audit trail that is half the reason
   for buying a KMS. Without it, spend scales with webhook
   delivery volume rather than credential count. **Whether to add
   a bounded cache is a fourth decision**, and it trades audit
   fidelity against cost.

#### G27. Compliance scope is unassessed — REQUIRES HUMAN DECISION

No card data is stored or transmitted anywhere in the system —
the database holds provider object references and sealed
provider webhook secrets, and the schema has no card fields —
so PCI DSS scope is plausibly minimal. That is an engineering
observation, **not** a scoping determination. Indian payment
regulation (RBI payment-aggregator authorisation) and the DPDP
Act are entirely unassessed. `docs/RELEASE_SECURITY.md` and
`docs/DELIVERY_PLAN.md` are the only places compliance is
mentioned.

#### G28. Branch protection is unverified — BLOCKED

Listed as required in `docs/RELEASE_SECURITY.md`. Not checked in
this phase, which was conducted entirely offline against the
local repository.

---

## 4. Production deployment architecture proposal

Smallest architecture that preserves every boundary now verified.
Nothing here is built; this is the target for G2.

```
                     ┌───────────────────────────────┐
                     │ secrets manager               │
                     │  per-workload read scopes:    │
                     │   api      → runtime, csrf,   │
                     │              throttle, smtp   │
                     │   verifier → verifier url,    │
                     │              ingest url, KEK  │
                     │   migrate  → migrator url     │
                     └───┬───────────────┬───────────┘
                         │               │
   ┌─────────────────────▼──┐     ┌──────▼─────────────────────┐
   │ edge / reverse proxy   │     │ edge / reverse proxy       │
   │ merchant hostname      │     │ webhook hostname (separate)│
   │  TLS + HSTS            │     │  TLS                       │
   │  rate limit            │     │  rate limit 30r/s burst 60 │
   │  trusted-proxy policy  │     │  client_max_body_size 16k  │
   └─────────┬──────────────┘     │  access-log path redaction │
             │                    └──────┬─────────────────────┘
   ┌─────────▼──────────────┐     ┌──────▼─────────────────────┐
   │ payflow-api            │     │ payflow-verifier           │
   │  container, N replicas │     │  container, M replicas     │
   │  app.main:app          │     │  app.verifier_main:app     │
   │  no provider key       │     │  no merchant credentials   │
   └─────────┬──────────────┘     └──────┬─────────────┬───────┘
             │ runtime           verifier │             │ ingestor
             └──────────┬─────────────────┴─────────────┘
                        │
            ┌───────────▼────────────────────────────────┐
            │ PostgreSQL 18 (private network only)       │
            │  four roles, matrix asserted by a parity   │
            │  test on every deploy                      │
            │  statement_timeout on every role           │
            │  automated backups, approved RPO/RTO       │
            └───────────┬────────────────────────────────┘
                        │ wrapped DEKs only
            ┌───────────▼────────────────────────────────┐
            │ KMS — KEK never leaves; decrypt audited    │
            └────────────────────────────────────────────┘
```

Deliberate choices, each with its reason:

- **Separate hostnames** for merchant and webhook traffic, so
  proxy log redaction and body caps apply to exactly one of them
  and cannot be mis-scoped.
- **No internal API between the processes.** They share only the
  database. An internal API would need service authentication,
  replay protection and message-type restriction, and would put
  the merchant application back on the webhook path. This is the
  choice 7G.6D made and it still holds.
- **Migrations run as a separate job** with the migrator role,
  never by an application process. Neither application holds
  `MIGRATION_DATABASE_URL`.
- **The parity test runs on every deploy**, not once at
  provisioning. Privilege drift is silent; a deploy-time
  assertion is the only thing that catches it.
- **Replica counts differ** and scale independently: the
  verifier's load is provider-driven and the merchant's is
  user-driven.
- **Database reachable only from the private network.** No public
  endpoint, no public port.

---

## 5. KMS and envelope encryption

See `docs/architecture/decisions/0002-kms-envelope-encryption.md`
(this phase) for the decision requested, the recovery and custody
implications, and the acceptance criteria. Cost analysis is not
repeated here: it was completed in Phase 7G.6C and is in
`docs/security/PROVIDER_SECRET_KEY_MANAGEMENT.md` §5, with
verified and unverified figures marked separately. Re-check both
vendors' pricing pages before committing a budget.

---

## 6. Recommended implementation phases

Each phase has acceptance criteria that are **measurable**, in the
style this project already uses: a test or a measurement, not a
document.

### Phase 1 — Restore the verification gate (P0: G1, G18, G9)

Fix CI so the current tree can be verified by something other
than a person remembering to run pytest.

**Acceptance:**
- CI green on the current tree, with all four roles provisioned
  and both privilege migrations applying cleanly.
- The offline suite and the attested-lab suite run as separate
  CI jobs with explicit selectors; the build fails if any test
  skips for a missing opt-in rather than a deliberate gate.
- `ALTER DEFAULT PRIVILEGES` removed from CI; a test asserts
  every table in the `payflow` schema is named by an explicit
  grant or revoke in some migration.
- `docs/RELEASE_SECURITY.md` cites a CI run on the current
  commit.

### Phase 2 — Observability and audit (P0: G8; P1: G14, G15)

**Acceptance:**
- One logging configuration for both entrypoints; every request
  carries a correlation ID; a test asserts no secret-bearing
  field is ever logged, extending the existing webhook test to
  both processes.
- Audit events written for order creation, attempt creation,
  every state transition and every reference-assignment attempt,
  through the existing append-only table and payload guard.
- A metrics endpoint on both processes and alerts that fire in a
  drill on: authentication-failure rate, inbox conflict rate,
  credential-read volume, `42501` privilege denials, and
  migration-revision drift.
- Named incident commander and security lead; one tabletop drill
  recorded.

### Phase 3 — Production provisioning parity (P0: G2, G7; P1: G11, G13, G17)

**Acceptance:**
- A provisioning script creates four roles whose attributes match
  the lab exactly, verified by the attestation-style checks
  already written.
- A parity test measures the full matrix with
  `has_column_privilege`/`has_table_privilege` and asserts
  equality with the recorded lab matrix; it runs on every deploy
  and fails the deploy on any difference.
- `statement_timeout` and `idle_in_transaction_session_timeout`
  set on **all four** roles, asserted by the parity test.
- Both processes deploy as separate containers; a test asserts
  the merchant image's environment cannot satisfy
  `VerifierSettings` and vice versa.
- TLS with HSTS; a documented trusted-proxy policy.
- A timed restore drill meets an approved RPO and RTO.

### Phase 4 — Tenant isolation hardening (P1: G10)

**Acceptance:**
- Either RLS with `FORCE ROW LEVEL SECURITY` on every
  tenant-scoped table, with a test proving a session scoped to
  tenant A cannot read tenant B's rows **as the runtime role**;
  or a harness that fails any query against a tenant-scoped
  table lacking an `organization_id` predicate, with a
  deliberately broken query proving the harness catches it.

### Phase 5 — KMS envelope encryption (P0: G5, G6; D: G26)

**Acceptance:**
- The checked-in golden vector still decrypts after migration,
  proving existing credentials survive.
- KEK rotation performs no re-encryption and no AAD change.
- A KMS outage fails verification closed with `503`, nothing
  recorded, and **no static fallback key exists** — asserted by
  a test.
- A documented, drilled recovery that treats database restore and
  KMS key availability as one joint requirement.
- Decrypt calls are audited and rate-limitable.

### Phase 6 — Edge hardening (P1: G12; P2: G21)

**Acceptance:**
- The documented proxy configuration is deployed; an integration
  test shows the selector token absent from access logs.
- A global rate limit holds across replicas, demonstrated with
  more than one replica running.
- Clock-skew alerting in place.

### Phase 7 — Reference ownership (P1: G16)

**Acceptance:**
- `payment_reference_registry` built as specified in the four
  existing design documents.
- `payflow_runtime`'s grant narrowed to `UPDATE (status)`;
  `test_the_reference_privilege_gap_is_still_open` inverted to
  assert the gap is closed.
- The reference write has its own reviewed identity.

### Phase 8 — Provider integration and staging (P0: G3, G4)

**Acceptance:** out of scope for a security phase, but the
verifier's non-development gate must not be lifted until Phases
1–3 and 6 are complete, and a real provider must be integrated
in staging before production.

### Phase 9 — External assurance and compliance (P2: G22; D: G27)

**Acceptance:** independent penetration test with findings
closed; regulatory scope determined by qualified advice.

---

## 7. Production GO/NO-GO

### Recommendation: **NO-GO**

Not a close call, and not because the security work is weak.

The system **cannot** be deployed to production in any
meaningful sense today, for three independent structural
reasons, each verified rather than inferred:

1. **The merchant application serves nothing outside
   development.** `PrelaunchReleaseGate` exposes only `GET`
   health endpoints in staging and production and has no bypass
   flag.
2. **The webhook verifier refuses to start outside
   development.** `validate_verifier_configuration` raises on any
   `app_env` but `development`.
3. **No provider exists.** A `CHECK` constraint permits only
   `provider_code = 'sandbox_sim'`, and the merchant API
   credential path expects the `sandbox` environment.

So "production deployment" would mean deploying a health
endpoint. The honest statement is not that PayFlow fails a
readiness bar — it is that **PayFlow has not yet built the thing
that would be made ready**, and it has correctly refused to
pretend otherwise at three separate layers.

### What would change the recommendation

The gating set is smaller than the register suggests, because
most P1 items are deployment work that only becomes meaningful
once there is a deployment:

- **Phase 1** (G1) — without a working gate, every claim in this
  document decays from the moment it is written. This is the
  prerequisite for everything.
- **Phase 2** (G8) — a preventive-only security posture with no
  detection is not a production posture.
- **Phase 3** (G2, G7, G11, G13) — a production environment whose
  privilege matrix is asserted, not assumed, with a proven
  restore.
- **Phase 5** (G5, G6) — until envelope encryption lands, a
  backup plus a config snapshot is every tenant's provider
  secret, forever. This is the most serious *security* gap in the
  system.
- **Phase 4** (G10) — the highest-likelihood serious bug class.

Phases 6 and 7 can run in parallel with a staging rollout. Phase
8 is the business decision that makes the rest worth doing.

### What is genuinely production-grade already

Stated plainly, because a NO-GO should not imply the work is
immature:

- The process and credential isolation, verified by real
  subprocesses rather than by imported app objects.
- The three-identity database model, measured with
  effective-privilege functions from both sides of every
  boundary.
- The webhook authentication chain, including raw-body fidelity,
  uniform `401`, replay and conflict handling under real
  concurrency.
- The migration discipline: `REVOKE`-then-`GRANT` per table with
  precondition gates, reversibility proved by a downgrade cycle
  that preserves data and operator state.
- The evidence boundary between authenticated and authorized,
  which is the thing most payment systems get wrong.

### Residual risks accepted if a staging rollout proceeds

`payflow_runtime` retains `UPDATE (provider_payment_id)` on
`payment_attempts` (G16); tenant isolation is application-level
(G10); the encryption keyring lives in process configuration
(G5); rate limiting is per process (G12); and there is no audit
trail for payment operations (G14). Each is listed above with
its remediation. None should be carried into production.

---

## 8. What this assessment did not do

- It did not modify any application code, schema, role or
  privilege, create any cloud resource, contact any payment
  provider, enable any worker or transition, or deploy anything.
- It did not contact port 5432. Lab measurements were taken
  read-only against the attested disposable lab after
  independent attestation.
- It did not re-run the privilege audits completed in Phases
  7G.6B and 7G.6E, or the KMS cost analysis from 7G.6C; those are
  cited. New measurements taken for this phase are the
  `payflow_runtime` effective matrix, `pg_db_role_setting` across
  all roles, `pg_default_acl`, and the static analysis of every
  `GRANT`/`REVOKE` in the migration chain.
- It did not verify GitHub repository settings, including branch
  protection (G28).
- It did not commit or push.
