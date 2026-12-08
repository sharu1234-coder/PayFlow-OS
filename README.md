# PayFlow OS

A payment infrastructure platform under active development.

**PayFlow OS is not production ready and is not safe to use for
real money.** No payment has ever been processed by this
codebase. There is no live gateway integration, no settlement, no
refund implementation and no production deployment. The sections
below label every capability as implemented, experimental,
blocked or planned, and the labels are meant literally.

---

## Status at a glance

| Area | Status |
|---|---|
| Identity, sessions, CSRF, origin control | Implemented |
| Organizations, membership, RBAC | Implemented |
| Payment orders and attempts (sandbox only) | Experimental |
| Provider-backed payment initiation (sandbox only) | Experimental; lifecycle verified end to end on PostgreSQL 18 |
| Verified webhook inbox (ingestion and routing) | Experimental; verified events now drive payment state |
| Webhook admission policy and rate limiting | Implemented (inbound webhook path only) |
| Merchant API credentials | Implemented; issue, rotate and revoke from the dashboard, audited |
| Merchant server-to-server API | Implemented; six routes, key-authenticated, no tenant identifier in any path |
| Hosted checkout | Implemented; sandbox only, verified end to end on PostgreSQL 18 |
| Provider webhook credentials | Implemented; zero runtime privilege, verified on PostgreSQL 18 |
| Provider authentication chain | Implemented; verified end to end on PostgreSQL 18 |
| Webhook HTTP endpoint | Implemented; runs as a separate process |
| Verifier process isolation | Implemented, verified by subprocess tests |
| Key-management capability split | Implemented (local backend) |
| Provider secret access | Lab-verified via a dedicated read-only role; not approved for production |
| Test database isolation guard | Implemented |
| Attempt INSERT column pinning | Implemented, verified on PostgreSQL 18 |
| Payment lifecycle state machine | Implemented, verified on PostgreSQL 18 |
| Payment transition history | Implemented, append-only |
| Runtime grants for identity tables | Implemented, verified on PostgreSQL 18 |
| Reproducible build from migrations | Verified |
| Payment reference ownership | Implemented; write-once, enforced by a trigger and a revoked privilege |
| Refunds | Planned (nothing exists; five prerequisites listed in the Phase 7G.15 report) |
| Settlement, payouts, reconciliation | Planned (nothing exists) |
| Merchant dashboard | Implemented; payments, refunds, checkout links, API keys, webhooks, activity |
| Outbound webhooks to merchants | Planned (nothing exists; the signing scheme is documented) |
| Rate limiting on merchant surfaces | Planned (gap G29); the webhook path has its own |
| Infrastructure, deployment | Planned (empty directory) |

---

## What is implemented

These paths exist, have HTTP routes, and have tests.

**Identity and authentication**
- Registration with Argon2 password hashing (`pwdlib`).
- Email verification and verification resend, with durable
  single-use tokens.
- Browser screens for sign-in, registration, email confirmation
  and verification resend (`app/web/auth_pages.py`,
  `app/api/auth_pages.py`), calling the same service and
  rate-limiting logic as the JSON routes above. The verification
  email carries a clickable link built from a configured origin
  (`PUBLIC_APP_ORIGIN`), never from the request's `Host` header;
  a manual-paste fallback remains when it is unset.
- Login with per-account and per-source throttling.
- Opaque session cookies; only a SHA-256 digest of a session
  token is stored.
- CSRF protection using HMAC-SHA256 bound to the session token,
  plus an origin guard and an explicit cookie policy.
- A prelaunch release gate that, outside development, serves only
  health endpoints and has no bypass flag.

**Organizations and access control**
- Organizations, memberships, invitations, role changes and
  membership revocation.
- Role-based permissions with five roles over a ten-permission
  vocabulary. Permission checks resolve the organization and the
  active membership in a single query, and an unrecognized role
  grants nothing.

**Routes**

The surface registered in **every** environment is 18 routes.
Everything after this block is behind a development check and a
feature flag, and every handler re-checks its own gates:

```
POST   /api/v1/auth/register
POST   /api/v1/auth/login
POST   /api/v1/auth/logout
POST   /api/v1/auth/verify-email
POST   /api/v1/auth/resend-verification
GET    /api/v1/auth/csrf
GET    /api/v1/auth/me
GET    /api/v1/organizations
GET    /api/v1/organizations/{organization_id}
GET    /api/v1/organizations/{organization_id}/members
GET    /api/v1/organizations/{organization_id}/permissions
PATCH  /api/v1/organizations/{organization_id}/members/{member_id}/role
POST   /api/v1/organizations/{organization_id}/members/{member_id}/revoke
POST   /api/v1/organizations/{organization_id}/payment-orders
GET    /api/v1/organizations/{organization_id}/payment-orders/{order_id}
GET    /api/v1/health/live
GET    /api/v1/health/ready
GET    /api/v1/health/diagnostics
```

`/api/v1/health/diagnostics` is deliberately **not** in
`PRELAUNCH_HEALTH_PATHS`, so the release gate refuses it in
staging and production while leaving liveness and readiness
reachable.

Five further routes are registered **only** when `app_env` is
`development` and `SANDBOX_PAYMENT_ATTEMPTS_ENABLED` is true, and
are absent otherwise. Every handler re-checks both conditions, so
a router mounted by mistake still answers 404:

```
POST   /api/v1/organizations/{organization_id}/payment-orders/{order_id}/attempts
POST   /api/v1/organizations/{organization_id}/payment-orders/{order_id}/payments
GET    /api/v1/organizations/{organization_id}/payment-orders/{order_id}/payments
GET    /api/v1/organizations/{organization_id}/payment-attempts/{attempt_id}
POST   /api/v1/organizations/{organization_id}/payment-attempts/{attempt_id}/synchronize
```

None of them accepts a request body. The amount and currency
come from the stored order, the provider from the stored
activation row, the reference from the provider's own response
and the state from the provider or a verified webhook; the only
caller-supplied value is an `Idempotency-Key` header, which names
a request and decides nothing. See
`docs/PAYMENT_API_CONTRACT.md`.

### Phase 7G.16: the merchant product

Behind the same two gates, and every handler re-checks them.

**The hosted checkout** — the only unauthenticated surface in
this process. It reads no cookie, calls no session dependency and
imports neither; a payer's authority is the unguessable token in
the URL and nothing else, so a merchant administrator who happens
to be signed in cannot have their session used by a checkout
page. Tests assert the absence structurally and exercise it live.

```
GET    /checkout/{token}
POST   /checkout/{token}/pay
GET    /checkout/{token}/status
GET    /checkout/assets/payflow.css
GET    /checkout/assets/payflow.js
```

**The merchant dashboard** — session-authenticated, CSRF on every
mutation.

```
GET    /dashboard
GET    /dashboard/{organization_id}/payments
POST   /dashboard/{organization_id}/payments
GET    /dashboard/{organization_id}/payments/{order_id}
POST   /dashboard/{organization_id}/payments/{order_id}
           /attempts/{attempt_id}/refunds
POST   /dashboard/{organization_id}/payments/{order_id}
           /refunds/{refund_id}/synchronize
GET    /dashboard/{organization_id}/refunds
POST   /dashboard/{organization_id}/payments/{order_id}/checkouts
GET    /dashboard/{organization_id}/checkouts
GET    /dashboard/{organization_id}/api-keys
POST   /dashboard/{organization_id}/api-keys
POST   /dashboard/{organization_id}/api-keys/{credential_id}/rotate
POST   /dashboard/{organization_id}/api-keys/{credential_id}/revoke
GET    /dashboard/{organization_id}/webhooks
GET    /dashboard/{organization_id}/activity
```

A further eleven routes require `MERCHANT_API_CREDENTIALS_ENABLED`
as well. They are the answer to gap **G20**, which Phase 7G.7
left as a decision for the product owner.

**API-key management**, browser-session authenticated. An API key
cannot reach these: `credentials.manage` is in
`API_FORBIDDEN_SCOPES`, so no key can ever hold it.

```
GET    /api/v1/organizations/{organization_id}/api-keys
POST   /api/v1/organizations/{organization_id}/api-keys
POST   /api/v1/organizations/{organization_id}/api-keys/{credential_id}/rotate
DELETE /api/v1/organizations/{organization_id}/api-keys/{credential_id}
GET    /api/v1/organizations/{organization_id}/api-key-scopes
```

**The server-to-server API**, key-authenticated. Note that **no
path carries an organization identifier**: the tenant comes from
the credential row, so there is nothing a caller can supply that
selects an account.

```
GET    /api/v1/merchant/account
POST   /api/v1/merchant/payment-orders
GET    /api/v1/merchant/payment-orders/{order_id}
GET    /api/v1/merchant/payments/{payment_id}
POST   /api/v1/merchant/checkout-sessions
GET    /api/v1/merchant/checkout-sessions/{session_id}
```

See `docs/MERCHANT_API_REFERENCE.md` for the contract and
`examples/` for runnable integrations in `curl`, Python and Node.

The inbound webhook route runs in a **separate process**
(`app.verifier_main`) and is not part of this surface.

No route exists for refunds, for outbound webhooks to a merchant,
or for rotating a provider webhook signing secret — the last
because this application holds no database privilege on that
table and cannot load the key it is sealed under.

---

## What is experimental

These paths work against a database but are deliberately limited,
development-gated, or incomplete.

**Payment orders and attempts**
- Orders and attempts persist with tenant-qualified composite
  foreign keys, regex CHECK constraints on identifiers, and a
  partial unique index permitting only one live or successful
  attempt per order.
- Idempotency uses an `Idempotency-Key` header with durable
  reservation records and request fingerprints.
- Attempt creation locks the parent order with `SELECT ... FOR
  UPDATE` before examining its attempts.
- Attempt creation is refused unless `app_env` is `development`.
  It performs **no provider call** and emits
  `provider_code = 'sandbox'`, which is a local label, not a
  provider identity.
- Attempt creation emits an explicit SQLAlchemy Core INSERT over
  a pinned column list that omits `provider_payment_id`, so the
  creator cannot write a provider reference even by accident.
  This replaces an earlier plan to drop the keyword from an ORM
  construction, which execution against PostgreSQL 18 disproved:
  the column is a plain nullable mapped column with no default,
  so a flush names it either way and a narrowed grant would have
  refused every insert. Both facts are pinned at the wire by
  `tests/test_reference_orm_insert_sql_postgres.py`.
- The lifecycle policy in `app/payments/state_machine.py`
  defines the legal transitions, ranks states so that duplicate
  and out-of-order provider notifications are ignored rather
  than applied or treated as faults, refuses contradictions
  between terminal states, and carries a compare-and-set with
  every decision so two concurrent writers cannot both win. It
  is pure policy: no service calls it yet, so nothing
  transitions a stored attempt out of `created`.

**Verified webhook inbox**
- HMAC-SHA256 verification over the raw request bytes, performed
  before the body is parsed, with a bounded timestamp window and
  rejection of duplicate JSON keys.
- Atomic insert with `ON CONFLICT DO NOTHING` against a unique
  `(organization, provider, event_id)` identity, which is the
  replay guard.
- The verified provider identity is `sandbox_sim`, which is
  distinct from the attempt creator's `sandbox` and is never
  mapped to it.

**Webhook HTTP ingestion** (see `docs/VERIFIER_OPERATIONS.md`)
- `POST /api/v1/provider-webhooks/{endpoint_token}`, served by a
  **separate application**, `app.verifier_main`, not by the
  merchant API. Run it with
  `uvicorn app.verifier_main:app --port 8001`.
- The merchant application neither mounts nor imports the route,
  and **cannot load the provider decryption key**: the key and
  both credential database URLs are declared only on
  `VerifierSettings`, so the merchant process has no field to
  read them into. Subprocess tests start the merchant app with
  those variables deliberately set and assert it loads none.
- The verifier starts with **no merchant configuration at all** —
  no `DATABASE_URL`, no `CSRF_SECRET` — which is only possible
  because nothing it imports constructs the merchant settings.
- Three credentials, two database identities:
  `payflow_webhook_verifier` reads sealed secrets and cannot
  write; `payflow_webhook_ingestor` records the delivery and
  cannot read a secret. Both refusals are verified live, from
  each side. The verifier refuses at startup if the two are the
  same principal, or if either is the merchant runtime role.
- Startup is fail-closed. Missing or contradictory configuration
  refuses to start rather than serving a route that returns 503,
  which would look like a transport fault.
- The body is read as bytes and signed over as bytes. The route
  never decodes JSON; the decode happens inside the verifier
  after the HMAC has matched the exact received bytes.
- Content-Length is required and the stream is read under a
  running cap, so a caller that declares a small body and sends a
  large one cannot make the server buffer past the limit.
- Every authentication failure returns one identical `401`.
  Framing failures (`411`, `413`, `415`) are reported distinctly,
  because they describe the caller's own request rather than our
  stored state.
- Database work runs in a worker thread, so one slow delivery
  cannot stall the event loop.
- **It transitions no payment and assigns no reference.** No
  payment module is even loaded in the verifier's interpreter.
- The inbox write reads 8 of the table's 12 columns and writes
  10, which is exactly what migration `b2d5c81f4a37` grants. The
  read-back is an explicit projection rather than an ORM entity
  select, so the identity performing it needs no sight of
  `status`, `processed_at`, `received_at` or `signed_at` - and
  is refused all four, in a projection and in a `WHERE` clause
  alike. Both statements are captured from a recording session
  and compared against the grant in both directions. Because it
  cannot write `processed_at`, a CHECK constraint bounds the only
  status it can record to `received`: it cannot author a delivery
  already marked handled. It holds no `UPDATE`, `DELETE` or
  `TRUNCATE`, so recorded evidence is immutable.
  The success response names the six evidence facts separately,
  with `state_transition_authorized` pinned to `false`.
- Verified end to end against PostgreSQL 18.4 through the shipped
  configuration: a real sealed credential, a real HMAC over the
  bytes an HTTP client sent, and a real unique-constrained insert
  deciding replay.

**Key management capabilities**
- `SecretSealer` encrypts; `SecretOpener` decrypts. Separate
  protocols, no inheritance, neither defines the other's method.
  The verifier holds an opener, so it cannot mint a credential
  whose secret it chose; the operator path holds a sealer, which
  publishes no way to reach the keyring it wraps.
- `Plaintext` and `Ciphertext` are distinct `bytes` subclasses
  checked by exact type, so sealing a ciphertext — or raw,
  un-wrapped bytes — raises instead of silently double-sealing.
- `KeyRef` is an identifier and can hold nothing else: a frozen
  dataclass whose `__slots__` are two strings.
- The local AES-256-GCM backend is an adapter over the existing
  keyring, so the stored format is unchanged. A frozen
  byte-level vector, sealed by the pre-refactor code path, is
  checked in and must still decrypt.

**Credentials** (see `docs/CREDENTIAL_TRUST_BOUNDARIES.md`)
- Merchant API credentials: organization-scoped keys, stored only
  as a SHA-256 digest of the whole presented key, with database-
  enforced scopes, mandatory bounded expiry, revocation and
  tenant-qualified rotation lineage. Disabled by default via
  `MERCHANT_API_CREDENTIALS_ENABLED`.
- Provider webhook credentials: provider-account-scoped signing
  secrets sealed with AES-256-GCM, bound by AEAD additional data
  to tenant, provider account, endpoint, credential and version,
  with a pending/active/retired/revoked rotation lifecycle.
- The runtime database role is granted **no privilege** on the
  provider credential table. No merchant user can read, write,
  rotate or select one, and the provisioning interface cannot
  express a user at all.
- No HTTP route exposes either credential kind. The webhook
  route reaches the verification chain only; a test asserts that
  no module under `app/api/` imports the provisioning service
  that can mint, rotate or revoke a secret.

This has been executed and verified against a real server. On a
disposable PostgreSQL 18.4 cluster migrated to head, 105 tests
confirm that `payflow_runtime` holds zero privileges of any kind
on `provider_webhook_credentials`; that the column-level INSERT
and UPDATE grants on the merchant credential table are exactly
the lists the services use and no more; that the partial unique
indexes, tenant-qualified composite foreign keys and CHECK
constraints reject cross-tenant and incoherent rows; and that
the provider provisioning and secret-resolution services fail
with `permission denied` when called with a real endpoint, a
real selector token and a real keyring. The runtime role is
non-superuser, so those denials are meaningful.

---

## The database privilege model

A database built only from the migrations could not previously
run the application: `payflow_runtime` held no privilege at all
on the identity and audit layer, whose grants existed only in a
hand-configured development database.

Migration `d4f7b1e9c250` closed that gap and has been executed
and verified against PostgreSQL 18.4. Every privilege in it was
derived from the SQL the application actually emits, captured at
the wire with each statement rolled back.

A database built from `alembic upgrade head` on an empty cluster
produces a privilege matrix identical to an incrementally
migrated one, for the identity grants and for the verifier
grants alike. Upgrade, downgrade and re-upgrade are exactly
idempotent, and each downgrade returns its tables to zero
privileges without dropping a row or an operator-managed role.

One ordering consequence, since it is easy to trip over: the
verifier role is a cluster-level object that migrations
deliberately do not create, so `alembic upgrade head` on a **new
cluster** fails with a clear precondition error until an operator
has created it. Role provisioning is a prerequisite of the
migration step, not an optional extra.

`audit_events` is append-only *and* unreadable: INSERT on the
six columns it writes, SELECT on only the two columns
`RETURNING` reads back, no UPDATE and no DELETE.
`payment_attempt_transitions` is append-only in the same way,
with `id` and `occurred_at` withheld from the INSERT grant so
history cannot be backdated. `webhook_quarantine_audit` receives
nothing, because no application code path touches it, and
`provider_webhook_credentials` still receives nothing at all.

Nothing in the privilege model is configured by hand beyond
creating the database and schema, granting CONNECT and USAGE,
and creating the verifier role described next. See
`docs/DEPLOYMENT_RUNBOOK.md` for the properties to re-confirm
after any migration that touches privileges.

**The third role.** Reading a sealed provider signing secret is
not a privilege the application role may hold, so it belongs to a
separate account that does nothing else. Migration
`f1a9d4e82c73` grants `payflow_webhook_verifier` column-level
`SELECT` on 14 columns of `provider_webhook_credentials` and 8 of
`provider_webhook_endpoints`, and nothing anywhere else. A
whole-database sweep confirms exactly two tables are reachable.

The column lists come from the SQL the resolver actually emits.
`provisioned_by` is withheld, so the verifier is not told which
workflow issued a credential, and `SELECT *` is refused because
the star expands to it. There is no table-wide SELECT, so a
column added by a future migration is not granted by default.

Four independent controls sit behind the grant, and a secret read
needs all of them to fail:

1. The role is `NOSUPERUSER NOINHERIT`, a member of no role in
   either direction, with no `TEMP` and no `CREATE`.
2. `default_transaction_read_only=on` is set on the role, so a
   write fails on the transaction mode even where privilege
   exists. A `statement_timeout` and connection limit bound the
   blast radius further.
3. The application refuses a verifier URL whose role is the
   runtime or migration account, and opens only `READ ONLY`
   transactions.
4. The role, its password and `CONNECT`/`USAGE` are
   operator-managed and absent from this repository, so applying
   migrations alone cannot read a secret. The migration itself
   creates no role and refuses to grant unless the role already
   exists with the expected attributes and no memberships.

No migration in the chain creates a function, so there is no
`SECURITY DEFINER` surface to bypass any of this; the live check
confirms zero functions are executable by the verifier.

Verified in the lab, including downgrade and re-upgrade. **Not
approved for production.** See
`docs/PROVIDER_SECRET_ACCESS_PROPOSAL.md`.

---

## What is blocked

**Assigning a reference to an existing attempt** - no longer
blocked, and no longer possible. See
`docs/architecture/decisions/0004-reference-ownership-and-provider-backed-initiation.md`.

All four prerequisites that blocked this now exist, and the
outcome is narrower than the design they were for. A provider
reference is written **once**, in the INSERT that creates the
attempt, against a claim in `payment_reference_registry` that a
database trigger checks, and no identity in this system holds
`UPDATE (provider_payment_id)`. An attempt row only exists once
a provider outcome is in hand, so there is never an attempt that
needs a reference added later.

`app/services/reference_assignment_boundary.py` therefore still
raises `ReferenceAssignmentUnavailable` for every input, and
always will: the operation it guarded is not one this schema can
perform.

The second, independent property is unchanged:
`payflow_runtime` holds no privilege of any kind on
`provider_webhook_credentials`, verified against a real server.
The application role cannot reach a signing secret, and the
verifier role described below cannot reach a payment table.

**Provider-driven payment transitions** - no longer blocked.

They are still refused unless an operator sets
`PAYMENT_TRANSITIONS_ENABLED`, and enabling it still grants no
principal. What changed is that two triggers now have a source
of authority that is not a caller:

- `provider_fetch` - the provider answered our call directly,
  inside the initiation path.
- `provider_event` - a durable, previously verified webhook
  delivery says so, and the state machine decides whether the
  state it names is reachable. A contradiction between two
  terminal states is refused, not applied and not dropped.

An expiry sweep still has no worker, and none was started.
Merchant cancellation is unchanged.

---

## What is planned

Nothing listed here exists in any form.

- Refunds. There is no model, table, service or route. Five
  prerequisites are listed in the Phase 7G.15 report §9.
- Outbound webhooks to a merchant's server. A merchant polls
  the API instead; the signing scheme they will verify is
  documented in `docs/MERCHANT_API_REFERENCE.md` §5 so it
  can be planned against.
- Rate limiting on the merchant API, the dashboard or the
  hosted checkout. Gap G29.
- A separate origin for the hosted checkout. Gap G30.
  The adapter contract and the webhook vocabulary both
  mention them, so a refund delivery is durable evidence
  with no consumer; the five concrete prerequisites are
  listed in
  `docs/security/PHASE_7G_15_IMPLEMENTATION_REPORT.md` §9.
- Settlement, payouts and reconciliation.
- A merchant dashboard. `frontend/` is an empty directory.
- Deployment and infrastructure. `infra/` is an empty directory.
- Observability: structured logging, metrics, tracing.

---

## Architecture

```
backend/
  app/
    api/           HTTP routing, request validation, commit
    core/          config, database, security primitives,
                   key management, release gate, origin guard
    credentials/   pure credential policy (no I/O)
    models/        SQLAlchemy declarative models
    payments/      pure payment, webhook and lifecycle
                   policy, including the state machine
                   (no I/O)
    services/      persistence and authorization
  alembic/         migrations
  tests/
docs/              design records and phase gates
scripts/           check_secrets.py
```

The layering rule is enforced by convention and by tests:

- `app/payments/` and `app/credentials/` are **pure**. They
  perform no database, network or filesystem access and make no
  authorization lookups. They take snapshots and return
  decisions.
- `app/services/` owns persistence and authorization. Services
  never commit; the caller owns the transaction so that one
  request is one atomic unit.
- `app/api/` owns HTTP concerns and is the only layer that
  commits.

Two database roles run the application: `payflow_migrator` for
DDL and `payflow_runtime` for DML.

A third, read-only `payflow_webhook_verifier` role holds
column-level `SELECT` on the two provider credential tables and
nothing else in the database, so reading a sealed signing secret
never becomes an ability of the general application role. Its
migration is `f1a9d4e82c73`; it has been applied and verified in
the isolated lab only, and production privilege changes remain
unapproved. See `docs/PROVIDER_SECRET_ACCESS_PROPOSAL.md`.

A fourth role, `payflow_webhook_ingestor`, records the delivery.
It holds `SELECT` on 8 columns and `INSERT` on 10 columns of
`provider_event_inbox`, and nothing anywhere else — not even
`status` or `processed_at` for reading, so the identity that
records a delivery cannot observe whether it was processed, and
not `UPDATE`, `DELETE` or `TRUNCATE`, so recorded evidence is
immutable. Its migration is `b2d5c81f4a37`; it has been applied
and verified in the isolated lab only. `payflow_runtime` is now
refused for ingestion in every environment, so the verifier does
not start if it is configured. See
`docs/security/WEBHOOK_INGEST_IDENTITY.md`.

Neither privilege migration creates a role or sets a password:
both refuse to grant unless the operator-managed role already
exists with the expected attributes and no memberships, so a
deployment that applies migrations alone fails closed. Ordering
is in `docs/DEPLOYMENT_RUNBOOK.md`.

Runtime privileges are granted explicitly per table, and per
column where a table holds security-relevant state. Audit tables have UPDATE, DELETE and
TRUNCATE revoked from the runtime role. All tables live in the
`payflow` schema.

Downgrades that would discard financial or audit history refuse
to run rather than dropping data.

---

## Running locally

Requires Python 3.12 and PostgreSQL 18.

```bash
cd backend
python -m venv .venv
.venv/Scripts/activate        # Windows
# source .venv/bin/activate   # Linux and macOS
pip install -r requirements.txt
```

Create `backend/.env`:

```
APP_ENV=development
DATABASE_URL=postgresql+psycopg://payflow_runtime:...@host:port/db
MIGRATION_DATABASE_URL=postgresql+psycopg://payflow_migrator:...@host:port/db
CSRF_SECRET=<32+ bytes>
LOGIN_THROTTLE_SECRET=<32+ bytes, different from CSRF_SECRET>
BROWSER_ALLOWED_ORIGINS=http://localhost:3000
SANDBOX_PAYMENT_ATTEMPTS_ENABLED=false
MERCHANT_API_CREDENTIALS_ENABLED=false
```

Optionally, set `PUBLIC_APP_ORIGIN` to the origin merchants reach
this application at (for example `https://app.payflow.example` in
a real deployment; `http://localhost:8000` locally) to turn the
verification email's token into a clickable link. Leave it unset
to keep sending the bare token only, exactly as before this
setting existed. Outside development it must be HTTPS; a
malformed value fails closed rather than guessing.

Outside `development`, the release gate additionally requires
`sslmode=verify-full`, distinct runtime and migration roles, a
non-administrative runtime role, HTTPS non-local origins and
independent secrets. It refuses to start otherwise.

```bash
.venv/Scripts/python -m alembic upgrade head
.venv/Scripts/python -m uvicorn app.main:app --reload
```

To enable provider credential encryption, generate a 32-byte key
and set both fields. Without them, provider credential sealing
fails closed; there is no fallback key.

```
PROVIDER_CREDENTIAL_ENCRYPTION_KEYS=k1:<43 base64url chars>
PROVIDER_CREDENTIAL_ACTIVE_KEY_ID=k1
```

---

## Tests

The suite has 121 test files and 3,319 tests.

Running the suite with no database declared is safe. A session
guard refuses every connection attempt before a socket is
opened, so no test can reach a database by accident:

```bash
cd backend
.venv/Scripts/python -m pytest
```

The measured result of that run is:

```
2604 passed, 490 skipped, 5 failed, 220 errors
```

All 225 failures and errors have the same single cause,
`UnapprovedDatabaseTarget`, raised by the guard in tests that
need a PostgreSQL server. There are no other failures, and only
20 of the 121 files are affected.

Against the attested disposable lab, the database-backed suites
give **481 passed, 0 failed**, with 27 errors confined to
`tests/test_payment_order_postgres.py`. That file is hardwired to
the protected development database `payflow_db` on port 5432, so
its own fixture refuses the lab. It is blocked rather than
failing, and its guard has not been weakened to make it run.

To run database-backed tests, declare the one approved target:

```
PAYFLOW_TEST_DB_APPROVED_TARGET=127.0.0.1:55432/<database>
```

Every component must match exactly, and only the IPv4 loopback
address is accepted. Port 5432 is treated as protected: reaching
it additionally requires
`PAYFLOW_TEST_DB_PROTECTED_PORT_APPROVAL` to name the same
target, so one stray variable cannot expose it.

This guard is a floor, not a replacement. The per-file opt-in
selectors still apply on top of it, and the concurrency tests
additionally require an isolated, disposable PostgreSQL instance
whose version, port and postmaster start time are attested by
environment variable. They must never be pointed at a database
holding real data.

Secret scanning:

```bash
python scripts/check_secrets.py
```

---

## Security notes

- No secret is stored in a form that can authenticate a request.
  Session tokens, API keys and endpoint selectors are stored as
  SHA-256 digests; provider signing secrets are stored as
  AES-256-GCM ciphertext bound to their identity.
- One-time disclosure is enforced by construction, not by policy:
  a plaintext credential exists only in the response of the
  request that created it, because nothing persists it.
- Authentication failures are reported with a single opaque
  error. Unknown identifier, wrong secret, expired, revoked and
  insufficient scope are deliberately indistinguishable to a
  caller.
- Decryption failures are indistinguishable between a wrong key, a
  tampered ciphertext and a misbound AAD, because distinguishing
  them is an oracle.
- Objects holding secret material suppress `repr` and derived
  equality, so a traceback or log line cannot disclose them and a
  comparison cannot become an oracle.
- Tenant isolation is enforced by composite foreign keys that
  include `organization_id`, so a cross-tenant link is
  unrepresentable rather than merely incorrect.
- No `SECURITY DEFINER` function, broad role grant or elevated
  privilege exists anywhere in the repository. Tests assert this.

### Reporting

This project is pre-release and has no production deployment. If
you find a security issue, please open an issue describing the
class of problem without a working exploit.

---

## Documentation

| Document | Subject |
|---|---|
| `docs/MERCHANT_API_REFERENCE.md` | The merchant API contract: auth, idempotency, error codes, sandbox scenarios |
| `docs/HOSTED_CHECKOUT.md` | Why the checkout surface is shaped as it is, and its residual risks |
| `examples/` | Runnable integrations in `curl`, Python and Node; standard library only |
| `docs/CREDENTIAL_TRUST_BOUNDARIES.md` | The two credential domains, the privilege matrix, key management |
| `docs/PROVIDER_PRINCIPAL_CHAIN.md` | The five-step provider authentication chain and what is still missing |
| `docs/PROVIDER_SECRET_ACCESS_PROPOSAL.md` | The narrowest privilege that lets verification reach a sealed secret; lab-verified, not approved for production |
| `docs/security/PROVIDER_SECRET_KEY_MANAGEMENT.md` | Key isolation, the nine-scenario threat model, KMS comparison and migration plan |
| `docs/security/WEBHOOK_INGEST_IDENTITY.md` | The dedicated inbox-write role: per-column justification, applied SQL and verified matrix |
| `docs/VERIFIER_OPERATIONS.md` | Running the two processes: credential ownership, startup, health, proxy and rotation |
| `docs/architecture/decisions/0001-provider-secret-key-management.md` | ADR: isolated verifier service plus KMS envelope encryption |
| `docs/PAYMENT_ORCHESTRATION_ARCHITECTURE.md` | The payment state model, transitions and concurrency rules |
| `docs/DEPLOYMENT_RUNBOOK.md` | Deployment, rollback, and the database privilege model to re-confirm |
| `docs/PAYMENT_REFERENCE_TRUSTED_WRITER_INTEGRATION.md` | Why the reference writer is blocked |
| `docs/PAYMENT_REFERENCE_OWNERSHIP_BOUNDARY_DESIGN.md` | Reference ownership design |
| `docs/PAYMENT_REFERENCE_CONCURRENCY_PROTOCOL.md` | Lock ordering and contention |
| `docs/PAYMENT_REFERENCE_ENFORCEMENT_DECISION.md` | Enforcement decision record |
| `docs/PAYMENT_REFERENCE_INTEGRATION_GATE.md` | Integration gate |
| `docs/PAYMENT_REFERENCE_TRUSTED_WRITER_GATE.md` | Trusted writer gate |

Design records state what is proven and what is not. Where
something is unverified, the document says so.

---

## License

No license has been chosen yet. All rights reserved.
