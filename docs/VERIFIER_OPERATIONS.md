# Running PayFlow as two processes

Since Phase 7G.6D, PayFlow runs as **two independently
configured applications**. This document is how to start them,
what each may know, and how they fail.

Local development needs no cloud account and no paid service.

---

## 1. Why two processes

The merchant application is where the attack surface is: session
handling, RBAC, order creation, email flows, every authenticated
route. The webhook verifier's surface is one route whose input
must already carry a valid HMAC.

Before the split, both lived in one process, so that process held
the merchant database credentials, the credential-read database
credentials, **and** the provider decryption key at once. A
single remote-code-execution flaw in any merchant route yielded
every tenant's provider signing secret. No amount of further
database-privilege narrowing could change that, because the
process held the key.

Now each holds only what it needs, and neither can be handed the
other's configuration: the settings classes do not declare each
other's fields, so there is no field for the value to load into.

---

## 2. Credential and key ownership

| Secret | `payflow-api` | `payflow-webhook-verifier` |
|---|---|---|
| `DATABASE_URL` (`payflow_runtime`) | **owns** | never |
| `MIGRATION_DATABASE_URL` | **owns** | never |
| `CSRF_SECRET` | **owns** | never |
| `LOGIN_THROTTLE_SECRET` | **owns** | never |
| SMTP credentials | **owns** | never |
| `PROVIDER_CREDENTIAL_ENCRYPTION_KEYS` | **never** | owns |
| `PROVIDER_CREDENTIAL_ACTIVE_KEY_ID` | **never** | owns |
| `PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL` | **never** | owns |
| `PROVIDER_WEBHOOK_INGEST_DATABASE_URL` | **never** | owns |

"Never" is enforced, not advised. `Settings` in
`app/core/config.py` does not declare the verifier's five
variables, and `VerifierSettings` in
`app/core/verifier_config.py` does not declare the merchant's.
pydantic-settings reads an environment variable only into a
declared field, so each process ignores the other's values even
when they are present in its environment.
`tests/test_process_isolation.py` starts the merchant process
with the verifier variables deliberately set and asserts it loads
none of them.

### Database identities

| Role | Used by | Privileges |
|---|---|---|
| `payflow_runtime` | merchant app | the application schema |
| `payflow_migrator` | migrations only | owner |
| `payflow_webhook_verifier` | verifier, credential read | column `SELECT` on 2 credential tables; `READ ONLY`; nothing else in the database |
| `payflow_webhook_ingestor` | verifier, inbox insert | `SELECT` on 8 columns, `INSERT` on 10, of `provider_event_inbox`; nothing else in the database |

Each capability has its own principal. The verifier refuses, at
startup, a configuration where the credential-read and
inbox-write roles are the **same** principal, and refuses
`payflow_runtime` for **either** of them.

That last refusal is absolute and does not depend on
`APP_ENV`. Before Phase 7G.6E, `payflow_runtime` was the only
role holding inbox `SELECT` and `INSERT`, so a deployment had to
use it for ingestion and the limitation was disclosed. Migration
`b2d5c81f4a37` ended that by granting the dedicated role, so the
merchant identity is now refused outright — in development too,
because a convenient fallback is how an interim becomes
permanent. A verifier configured that way does not start.

The two roles are provisioned by an operator, out of band,
because a password must never enter the repository. The exact
SQL, the per-column justification and the verified matrix are in
`docs/security/WEBHOOK_INGEST_IDENTITY.md`; the ordering is in
`docs/DEPLOYMENT_RUNBOOK.md`.

For scale, what the dedicated role is **not** granted:
`payflow_runtime` holds table-level `SELECT` and `INSERT` on the
inbox — all twelve columns for both — so four more readable
columns (`signed_at`, `status`, `received_at`, `processed_at`)
and two more writable ones (`received_at`, `processed_at`).
Because it can write `processed_at`, it could record a delivery
already marked `processed`, evidence no worker produced. The
dedicated role cannot: the CHECK bounds it to `received`.

---

## 3. Starting both locally

Two terminals, two `.env`-independent variable sets. The
verifier's variables may live in the same `.env` during
development; the merchant process will ignore them.

**Terminal 1 — merchant application, port 8000**

```bash
cd backend
APP_ENV=development \
DATABASE_URL='postgresql+psycopg://payflow_runtime:...@127.0.0.1:5432/payflow_db' \
MIGRATION_DATABASE_URL='postgresql+psycopg://payflow_migrator:...@127.0.0.1:5432/payflow_db' \
CSRF_SECRET='...' \
LOGIN_THROTTLE_SECRET='...' \
.venv/Scripts/python -m uvicorn app.main:app --port 8000
```

**Terminal 2 — webhook verifier, port 8001**

```bash
cd backend
APP_ENV=development \
PROVIDER_WEBHOOK_INGESTION_ENABLED=true \
SANDBOX_PAYMENT_ATTEMPTS_ENABLED=true \
PROVIDER_CREDENTIAL_ENCRYPTION_KEYS='k1:<43 base64url chars>' \
PROVIDER_CREDENTIAL_ACTIVE_KEY_ID=k1 \
PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL='postgresql+psycopg://payflow_webhook_verifier:...@127.0.0.1:5432/payflow_db' \
PROVIDER_WEBHOOK_INGEST_DATABASE_URL='postgresql+psycopg://payflow_webhook_ingestor:...@127.0.0.1:5432/payflow_db' \
.venv/Scripts/python -m uvicorn app.verifier_main:app --port 8001
```

Generate a development key with:

```bash
python -c "import base64,secrets;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('='))"
```

Use a **different** key per environment. A production ciphertext
is then undecryptable in development as a matter of key material,
not convention.

The verifier runs only when `APP_ENV=development`. Staging and
production operation of this process has not been reviewed and is
refused at startup.

---

## 4. Health and readiness

| Process | Path | Checks |
|---|---|---|
| merchant | `/api/v1/health/live` | process is up |
| merchant | `/api/v1/health/ready` | opens a database connection |
| verifier | `/api/v1/health/live` | process is up; **touches no database** |
| verifier | `/api/v1/health/ready` | configuration present and coherent; **opens no connection** |

The verifier's readiness check deliberately does not connect.
Its two pools are small (2 + 2 connections each), so a readiness
probe that connected could be used to exhaust them. It reports
role **names** only — never a connection string, a password or
any part of a key — and a test asserts that.

Correct configuration is validated at **startup**, not per
request. A verifier that cannot resolve a credential, cannot
record a delivery, or cannot decrypt does not start. The
alternative — starting and returning 503 — looks like a transport
fault and hides a deployment mistake.

---

## 5. Independent restart and failure behaviour

**Restarting the merchant app** does not interrupt webhook
ingestion. This is a real availability improvement: a merchant
deploy no longer drops provider deliveries.

**Restarting the verifier** does not affect the merchant app. It
drops in-flight deliveries, which providers retry. The verifier
holds no state of its own: the inbox row is the only durable
record, and it is written in one transaction.

**When the verifier is unavailable** — not running, misconfigured,
or unable to reach the database — providers receive a connection
failure or `503` and retry on their own schedule. Nothing is
recorded, and nothing is half-recorded. The merchant application
and payment processing are entirely unaffected, because no
merchant path depends on the verifier.

**Fail-closed is not negotiable.** The verifier must never accept
an unverified delivery, never record one as authenticated, and
never fall back to another identity or a default key when its own
configuration is missing. Every failure mode above returns an
error and records nothing.

**Graceful shutdown.** Send `SIGTERM`; uvicorn stops accepting
connections and lets in-flight requests finish. A delivery
interrupted mid-transaction is rolled back, never partially
committed, because `_record_delivery` owns the whole transaction
outcome. Allow a drain period slightly longer than the verifier's
5-second statement timeout. Deliveries lost to a shutdown are
retried by the provider, so no drain is strictly required for
correctness.

---

## 6. Reverse proxy requirements

Two things the application cannot enforce for itself.

### 6.1 Redact the endpoint token from access logs

The endpoint selector appears in the URL path:

```
POST /api/v1/provider-webhooks/<43-character token>
```

The application's own logging never records it, and a test
asserts that. But proxies and ASGI servers log request paths by
default. Either redact the path component or treat those logs as
secret-bearing.

nginx:

```nginx
location ~ ^/api/v1/provider-webhooks/ {
    access_log /var/log/nginx/webhook.log redacted;
    proxy_pass http://127.0.0.1:8001;
}

log_format redacted '$remote_addr - [$time_local] '
                    '"$request_method /api/v1/provider-webhooks/[redacted] '
                    '$server_protocol" $status $body_bytes_sent';
```

Also disable uvicorn's own access log for this service
(`--no-access-log`) or route it through a redacting formatter.

A leaked token does not by itself authenticate anything — a valid
signature is still required — but it identifies a live endpoint
and is an input to the credential lookup.

### 6.2 Rate limit at the proxy

The route's token bucket is in process memory, so a deployment
with N workers permits up to N × capacity. Forwarded headers are
deliberately **ignored** when keying the bucket: a caller that
could mint a new bucket per request would never be limited at
all. The proxy is therefore the place where a global limit
belongs.

```nginx
limit_req_zone $binary_remote_addr zone=webhooks:10m rate=30r/s;

location ~ ^/api/v1/provider-webhooks/ {
    limit_req zone=webhooks burst=60 nodelay;
    client_max_body_size 16k;   # matches the application cap
    proxy_pass http://127.0.0.1:8001;
}
```

Set `client_max_body_size` to 16 KiB so an oversized body is
refused before it reaches the application at all.

---

## 7. Secret rotation and revocation

### Provider signing secrets

Unchanged by the split, and no key operation is involved.

- **Rotation** provisions a new `pending` version, the provider
  confirms it, activation promotes it and retires the previous
  one with a bounded `verification_grace_until`. Both verify
  during the overlap, newest first.
- **Revocation** is immediate and has **no grace window** — a
  known-bad secret must stop verifying at once.
  `plan_verification_candidates` excludes `revoked` and `pending`
  before any decryption is attempted, so revocation takes effect
  without touching a key and without restarting anything.
- Both are **operator** actions using the migration role, out of
  band. The verifier cannot provision, rotate or revoke: the
  capability it holds is a `SecretOpener`, which has no `seal`
  method.

### The encryption key

- Add the new key to `PROVIDER_CREDENTIAL_ENCRYPTION_KEYS`
  alongside the old one and restart the verifier. Both are then
  loaded, so existing credentials keep opening.
- Point `PROVIDER_CREDENTIAL_ACTIVE_KEY_ID` at the new key so new
  credentials seal under it.
- **There is no envelope encryption today**, so the old key
  cannot be retired until every credential has been re-sealed.
  Each row records its `key_id`, so the remaining set is a query.
  Making key rotation cheap is the purpose of the KMS work in
  `docs/architecture/decisions/0001-provider-secret-key-management.md`,
  which is not approved.
- Only the verifier process needs the restart. The merchant
  application does not hold the key and is unaffected.

### Database role passwords

Each of the four roles can be rotated independently, and
restarting one process does not require restarting the other.

---

## 8. What the verifier cannot do

Enforced structurally and verified by test, not by convention:

- It mounts one state-changing route, and `/api/v1/health/*`.
- It imports no payment service. A process-isolation test
  asserts no payment module is loaded in its interpreter.
- It issues no SQL of its own; every write goes through the
  audited inbox service.
- It reads no cookie and consults no user.
- It cannot transition a payment, assign `provider_payment_id`,
  or write transition history. The database refuses the
  credential-read role these operations outright, which is
  verified live.
- Its success response pins `state_transition_authorized` to
  `false`. Recording authenticated evidence is not authority to
  move money.
