# PayFlow OS ? Deployment and Rollback

## Status
PLANNED ? production infrastructure has not been approved or
validated. This procedure must be tested in staging first.

## Runbook owner
Release manager: to be assigned.
Migration reviewer: to be assigned.
Security reviewer: to be assigned.

## Pre-deployment
1. Confirm the intended repository, commit SHA and environment.
2. Confirm successful GitHub CI for the exact commit.
3. Review the source diff and all database migrations.
4. Verify APP_ENV is explicitly set.
5. Verify runtime and migration database roles are distinct.
6. Verify TLS, secrets management and network restrictions.
7. Check recent backup status and restore readiness.
8. Confirm alerts, log retention and incident contacts.
9. Obtain release authorization.

The runtime application must not use migration credentials.

### Database privilege model

The runtime role's privileges come entirely from the migration
chain. Nothing is configured by hand beyond creating the
database, creating the `payflow` schema, and granting CONNECT on
the database and USAGE on the schema.

Verified on PostgreSQL 18.4 in the isolated lab: a database
built from `alembic upgrade head` on an empty cluster yields a
privilege matrix byte-for-byte identical to one migrated
incrementally, and the full real-database test suite passes
against it. A deployment therefore needs the repository and
nothing else.

Properties to re-confirm after any migration that touches
privileges:

1. `payflow_runtime` holds no privilege of any kind on
   `provider_webhook_credentials`.
2. `payflow_runtime` holds nothing on
   `webhook_quarantine_audit`, which belongs to the dormant
   quarantine worker.
3. `audit_events` is append-only and unreadable: INSERT on its
   six written columns, SELECT on only `id` and `created_at`,
   and no UPDATE or DELETE.
4. `payment_attempt_transitions` is append-only: SELECT plus
   INSERT on seven columns, with `id` and `occurred_at`
   withheld so history cannot be backdated.
5. No identity table holds DELETE, TRUNCATE, REFERENCES or
   TRIGGER.
6. `payflow_runtime` is not a superuser and holds no role
   membership, or every privilege restriction above is vacuous.
7. `payflow_webhook_ingestor` reaches exactly two tables:
   `provider_event_inbox` (8-column SELECT, 10-column INSERT)
   and `payment_audit_events` (10-column INSERT and **no
   SELECT at all**). A third table, or any read on the audit
   trail, is a regression. Phase 7G.12 added the second; the
   migration refuses to run if the first has already moved.
8. Row-level security is enabled, with exactly one policy
   each, on **all six** tenant-owned payment tables:
   `payment_orders`, `payment_attempts`,
   `payment_attempt_transitions`, `payment_audit_events`,
   `payment_idempotency_records` and
   `payment_attempt_idempotency_records`. None of them forces it
   on the owner, and no application role holds `BYPASSRLS` or
   owns one of them.
9. The tenant-qualified composite foreign keys exist:
   `payment_attempts (organization_id, order_id,
   amount_minor_units, currency)` -> `payment_orders`, and
   `payment_attempt_transitions (organization_id, attempt_id)`
   -> `payment_attempts`. Row-level security does **not**
   constrain a foreign-key check, so these are what keep the
   payment graph inside one tenant. Migration `f2c7a419e8d3`
   refuses to run without them.

`scripts/ci_privilege_matrix.py` asserts items 7 to 9 as well,
so a deployment that runs the gate gets them checked without a
manual step.

### Tenant context and row-level security

Operators need three facts about this, because all three are
surprising the first time they matter.

**The schema owner is exempt, on purpose.** `payflow_migrator`
owns these tables, and PostgreSQL exempts a table's owner from
its policies unless `FORCE ROW LEVEL SECURITY` is set. It is
deliberately not set, so operator work -- migrations, retention
pruning, incident inspection -- is cross-tenant as it has to be.
Anyone investigating a tenant's data should connect as the
migrator and will see everything; connecting as `payflow_runtime`
and seeing nothing is the policy working, not an outage.

**A read with no tenant context returns no rows rather than an
error.** On a write the policy raises; on a read it filters. So a
query run by hand as `payflow_runtime` will come back empty until
a context is bound:

    SELECT set_config('payflow.tenant_id', '<organization uuid>', true);

That must be issued inside the same transaction as the query,
because the setting is transaction-local. That is also what makes
a pooled connection unable to carry one request's tenant into the
next.

**The application binds it only after authorizing.** Four places
do it, listed in `app/core/tenant_context.py`, each immediately
after server-side state established the tenant. If a future
change binds a context from a request-supplied identifier, the
policy still runs but stops protecting anything, and
`tests/test_tenant_context.py` fails rather than letting that
pass quietly.

Stage two of the rollout (migration `f2c7a419e8d3`, Phase
7G.13) completed the payment domain, so the gap recorded here
previously is closed. Coverage is now measured against the
catalog rather than against a list: every table in the schema
with a NOT NULL `organization_id` whose name begins `payment`
must carry a policy, and a table added later without one fails
`test_every_tenant_owned_payment_table_is_protected`.

Two operator-facing consequences of stage two:

**A hand-run query against the payment tables now returns
nothing** until a context is bound, for the same reason as the
audit trail. Connect as `payflow_migrator` for cross-tenant
investigation, or bind a context first.

**`payflow_runtime` can still assign a provider reference, but
only inside one tenant.** Gap G16 is unchanged as a privilege and
narrowed in effect: `UPDATE (provider_payment_id, status)` on
`payment_attempts` still succeeds for the bound tenant and
affects zero rows for any other. Do not read the zero as the gap
being closed; it is not.

Known gap, recorded rather than implied: 18 of the repository's
live PostgreSQL suites cannot run and have not been running, so
the live coverage for reference ownership, attempt concurrency,
webhook triage and the quarantine worker is currently absent.
See `docs/security/PHASE_7G_13_IMPLEMENTATION_REPORT.md` §7.


`backend/tests/test_identity_privileges_postgres.py` asserts all
six against a live server, in both the positive and the negative
direction.

Known gap, deliberately recorded rather than implied: the runtime
role still holds `UPDATE (provider_payment_id, status)` on
`payment_attempts`, so reference ownership is enforced in
application code and not yet by privilege. This is one of the two
remaining reference-ownership prerequisites.
`test_the_reference_privilege_gap_is_still_open` asserts the gap
as it actually is and will fail when the restricting migration
lands, at which point it must be inverted.

### Provider webhook ingestion

Disabled by default. Enabling it requires **both** of:

- `APP_ENV=development`
- `PROVIDER_WEBHOOK_INGESTION_ENABLED=true`

Mounting the route records authenticated delivery evidence in the
verified inbox. It transitions no payment, assigns no reference
and starts no worker.

Signature verification additionally needs a path to the sealed
signing secret. `payflow_runtime` holds no privilege on
`provider_webhook_credentials` and never will, so that path is a
separate read-only account, `payflow_webhook_verifier`, granted
column-level `SELECT` by migration `f1a9d4e82c73` and nothing
else anywhere.

Recording the delivery needs a second, separate account:
`payflow_webhook_ingestor`, granted column `SELECT` on 8 and
`INSERT` on 10 columns of `provider_event_inbox` by migration
`b2d5c81f4a37` and nothing else anywhere. It is a different
principal from the credential reader on purpose - the identity
that can read a sealed secret must not be able to write, and the
identity that writes must not be able to read a secret.

Both are verified in the isolated lab and **not approved for
production**; see `docs/PROVIDER_SECRET_ACCESS_PROPOSAL.md` and
`docs/security/WEBHOOK_INGEST_IDENTITY.md`.

### Ordering: the roles come before the migrations

Neither `f1a9d4e82c73` nor `b2d5c81f4a37` creates a role or sets
a password. Each refuses to grant unless its role already exists
with the expected attributes and no role memberships. On a new
cluster, `alembic upgrade head` therefore **fails with a clear
precondition error** until the operator steps below have run.
This is deliberate, but it means the order is not optional:

1. Create the credential-read role, as an operator, with a
   securely generated password that never enters source control,
   a terminal transcript or a log:

   ```sql
   CREATE ROLE payflow_webhook_verifier
       LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
       NOINHERIT NOREPLICATION NOBYPASSRLS
       CONNECTION LIMIT 4
       PASSWORD :'generated';

   ALTER ROLE payflow_webhook_verifier
       SET default_transaction_read_only = on;
   ALTER ROLE payflow_webhook_verifier
       SET statement_timeout = '5s';
   ALTER ROLE payflow_webhook_verifier
       SET idle_in_transaction_session_timeout = '15s';

   GRANT CONNECT ON DATABASE <database>
       TO payflow_webhook_verifier;
   GRANT USAGE ON SCHEMA payflow
       TO payflow_webhook_verifier;
   ```

   Grant the role no membership of any kind, and do not grant it
   `CREATE` on the schema or `TEMP` on the database.

2. Create the inbox-write role the same way, with a **separately
   generated** password. Note the one deliberate difference:
   this role is **not** read-only, because it must insert.

   ```sql
   CREATE ROLE payflow_webhook_ingestor
       LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
       NOINHERIT NOREPLICATION NOBYPASSRLS
       CONNECTION LIMIT 4
       PASSWORD :'generated';

   ALTER ROLE payflow_webhook_ingestor
       SET statement_timeout = '5s';
   ALTER ROLE payflow_webhook_ingestor
       SET idle_in_transaction_session_timeout = '15s';

   GRANT CONNECT ON DATABASE <database>
       TO payflow_webhook_ingestor;
   GRANT USAGE ON SCHEMA payflow
       TO payflow_webhook_ingestor;
   ```

   Do **not** set `default_transaction_read_only` on this one.
   `b2d5c81f4a37` refuses to grant an `INSERT` to a role that
   could never use it, so a copy-paste from step 1 fails the
   migration rather than failing the first live delivery.

   Grant this role no membership either, and no `CREATE` and no
   `TEMP`.

3. `alembic upgrade head`.

4. Configure `PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL` with the
   first account and `PROVIDER_WEBHOOK_INGEST_DATABASE_URL` with
   the second. The verifier refuses to start if either names the
   runtime or migration account, or if the two name the same
   principal. `payflow_runtime` is refused for ingestion in
   **every** environment, including development. Leave the
   runtime `DATABASE_URL` unchanged, and never put it on the
   verifier process.

5. Keep key material in configuration or a KMS, **never** in
   the database. Ciphertext without the key is not a secret; the
   separation is what makes a read of the credential table
   survivable.

6. Configure the **key-wrapping** settings, which are mandatory
   since Phase 7G.14. A verifier without them refuses to start,
   deliberately: every credential provisioned since that phase is
   envelope-sealed, so a process that cannot unwrap a data key
   would answer every delivery with an authentication failure --
   which looks like a provider problem rather than a
   configuration one.

       PROVIDER_CREDENTIAL_KMS_BACKEND    local
       PROVIDER_CREDENTIAL_KEK_KEYS       kek_id:base64url32[,...]
       PROVIDER_CREDENTIAL_ACTIVE_KEK_ID  kek_id

   The verifier **builds these at startup and refuses if they
   cannot be used**, not merely if they are absent. A key that
   is not valid base64url, an active identifier that is not
   loaded, and an unrecognised backend each stop the process
   from starting -- which is the intended behaviour: a verifier
   that starts and then answers every delivery with 503 looks
   like a transport fault and hides the configuration mistake.

   `local` is the only backend this build implements, and a value
   it does not recognise is **refused rather than defaulted**. A
   default would mean a deployment that mis-spelled its intended
   backend fell back to keys in its own configuration file while
   believing it had a key-management service.

   A key-encryption key must not also be one of the legacy
   `PROVIDER_CREDENTIAL_ENCRYPTION_KEYS`. Startup compares them
   by material, not by identifier, and refuses -- because if they
   were the same bytes, every wrapped data key would open with a
   value the old variable already exposes and the envelope layer
   would buy nothing while appearing to.

7. The **legacy** keys are optional and are meant to become
   absent:

       PROVIDER_CREDENTIAL_ENCRYPTION_KEYS
       PROVIDER_CREDENTIAL_ACTIVE_KEY_ID

   Both set, or neither. Setting one and not the other is refused,
   because starting without the capability the operator believes
   they configured is the wrong answer to a typo. Keep them for
   as long as any credential still has `envelope_version = 1`:

       SELECT envelope_version, count(*)
       FROM payflow.provider_webhook_credentials
       GROUP BY envelope_version;

   When that query returns only `2`, remove both variables. The
   verifier then holds no key that decrypts a stored secret
   directly, which is the end state.

### Re-sealing existing credentials

A credential sealed before Phase 7G.14 keeps working unchanged.
Re-sealing moves it to the envelope scheme and is what actually
closes gap G5 for that row, so it is an operator task with a
measurable finish line, not a background nicety.

Run as the **migration role**. `payflow_runtime` holds nothing on
this table and `payflow_webhook_verifier` holds `SELECT` only, so
neither can perform a re-seal even by calling the function.

`reseal_credential_version` takes three key capabilities, and the
count is the point:

- the legacy keyring, to open the row as it stands,
- a data key source, to mint the key that replaces it,
- a data key opener, to **prove the rewritten row opens before
  the transaction commits**.

That third one is why an in-place re-seal is safe against live
credentials: the row is re-read from the database and opened, and
the recovered bytes are compared with the original. If anything
disagrees the call raises, the caller rolls back, and the legacy
ciphertext is still there. The old bytes are only overwritten
inside a transaction that has already demonstrated the new bytes
work.

It is idempotent -- a row already envelope-sealed returns False
and is untouched -- so the whole set can be swept repeatedly
without tracking which rows are done.

**One custody decision is required before a hosted deployment.**
A re-seal needs `GenerateDataKey` and `Decrypt` on the same key,
while ADR 0002 gives the verifier `Decrypt` only and the
provisioning identity `Encrypt` only. Either create a
short-lived migration identity holding both and remove it when
the window closes, or re-seal in two passes with two identities.
Do not resolve this by granting the verifier `GenerateDataKey`.

What a re-seal does **not** change: the signing secret, so the
provider keeps verifying with it; the authenticated binding, so
`aad_sha256` is identical and that is asserted rather than
assumed; and the row's identity, version, status and lifecycle
timestamps. Exactly nine columns move.

### After a re-seal, a backup is inert

Worth confirming once in a drill, because it is the property
being bought. Take a dump, restore it somewhere without the
key-wrapping configuration, and confirm the credential cannot be
opened. It cannot, and the same is true with only the legacy
configured key.

The mirror image is the risk: **a restore without the
key-encryption key is unrecoverable, not merely degraded.** There
is no key escrow, by design, so the deletion window and
replication of the key are the entire recovery story. Treat
database restore and key availability as one joint requirement --
a restore drill that does not decrypt at least one credential
from the restored rows has not been tested. See ADR 0002 D3,
which is still an open decision.

Verifier properties to re-confirm after any privilege migration:

1. Exactly two tables in the whole database are reachable by
   `payflow_webhook_verifier`, with column `SELECT` only and no
   table-level privilege.
2. `provisioned_by` is refused, and so is `SELECT *`.
3. `payflow_runtime` still holds nothing on
   `provider_webhook_credentials` -- including the six
   envelope columns added by `a4e7c92f1b58`. A phase that adds
   columns to this table is exactly when that gate gets widened
   by accident, so four CI negative controls apply the plausible
   grants and require the gate to refuse them.
4. `payflow_webhook_verifier` holds no `INSERT` and no `UPDATE`
   on it. A verifier that can write a credential can mint one.
4. The role has no membership in either direction, no `TEMP`, no
   `CREATE`, and is not a superuser.
5. No function in any schema is executable by it.
6. A write fails even on a table it can read, because the
   transaction is read-only.

`backend/tests/test_webhook_verifier_privileges_postgres.py`
asserts all six against a live server. Use effective-privilege
functions (`has_column_privilege` and friends), not `relacl`:
column grants live in `pg_attribute.attacl`, so the credential
table's `relacl` shows only its owner and tells you nothing.

Ingestor properties to re-confirm after any privilege migration:

1. Exactly one table in the whole database is reachable by
   `payflow_webhook_ingestor` - measured by table privilege *or*
   column privilege, so a column grant without a table grant
   cannot hide.
2. 8 readable columns and 10 writable, with no table-level
   privilege of any kind.
3. `signed_at`, `status`, `received_at` and `processed_at` are
   refused for reading, in a projection and in a `WHERE` clause
   alike. `received_at` and `processed_at` are refused for
   writing.
4. `UPDATE`, `DELETE` and `TRUNCATE` are refused, so recorded
   delivery evidence is immutable.
5. An insert claiming `processed` or `quarantined` is refused by
   the CHECK, so this role cannot record an already-handled
   delivery.
6. It cannot read either credential table, and the credential
   role cannot read the inbox.
7. No function, no sequence, no `CREATE` anywhere, no membership.

`backend/tests/test_webhook_ingest_privileges_postgres.py`
asserts all seven against a live server, along with real
delivery, duplicate, conflict and concurrency behaviour.

Two operational requirements that the application cannot enforce
for itself:

1. **The endpoint selector token is in the URL path.** The
   application's own logging never records it, but reverse-proxy
   and ASGI access logs record request paths by default. Suppress
   the path component for `/api/v1/provider-webhooks/*`, or treat
   those logs as secret-bearing. A leaked token does not by
   itself authenticate anything - a signature is still required -
   but it identifies a live endpoint.
2. **Rate limiting is per process.** The route's token bucket
   lives in process memory, so a deployment with N workers
   permits up to N x capacity. A shared limiter would need a
   datastore write on the pre-authentication path, which is
   itself an amplification lever, so the intended answer is a
   limit at the proxy. Forwarded headers are deliberately ignored
   when keying the bucket, because a caller that could mint a new
   bucket per request would never be limited at all.

## Procedure
1. Prepare an isolated staging deployment.
2. Verify the deployment is configured to fail closed.
3. Verify health probes and observability.
4. Validate migration scripts against staging data.
   Build a throwaway database from the migration chain
   alone and compare its privilege matrix with staging's;
   a difference means something was configured by hand.
5. Review expected locks, operation duration and failure modes.
6. Run migrations using the dedicated migration role.
7. Start application processes using the restricted runtime role.
8. Run smoke tests without real payment transactions.
9. Confirm the production API release gate remains locked.

Do not enable live payment handling by changing APP_ENV.
PayFlow's release gate requires a separate, reviewed activation
change after all launch conditions are satisfied.

## Rollback
Classify the failed deployment before acting:
- Application-only regression: restore the last known-good
  application image or immutable deployment revision.
- Additive database migration: consider a compatible application
  rollback only after confirming schema compatibility.
- Destructive or incompatible migration: use a reviewed
  forward-fix or formal disaster-recovery procedure.

Never assume `alembic downgrade` is safe or reversible.
Never restore a database backup into production without an
explicit incident and data-loss impact assessment.

## Post-deployment
1. Verify health and critical authorization paths.
2. Verify no unexpected tenant data access.
3. Monitor error rate, latency, database health and audit logs.
4. Record deployment SHA, migration revision and operator.
5. Obtain operational acceptance.

## Evidence and sign-off
Record:
- Release and rollback plan identifiers.
- Tested build artifact and immutable SHA.
- CI run and staging validation evidence.
- Migration approval and backup evidence.
- Change approval and post-release monitoring result.

## Open blockers
- Provider secret access is verified in the isolated lab only and
  is **not approved for production**. No production role may be
  created and no production grant applied.
- The encryption keyring still lives in application
  configuration, and — established in Phase 7G.6C — webhook
  verification runs **in the merchant application process**. One
  process holds the runtime database credentials, the verifier
  database credentials and the key material, so a single RCE in
  any merchant route yields every tenant's provider signing
  secret. No further database-privilege narrowing addresses this.
  A database backup plus a configuration backup is also a full
  offline recovery path. Analysis, threat model and the
  recommended target architecture are in
  `docs/security/PROVIDER_SECRET_KEY_MANAGEMENT.md` and
  `docs/architecture/decisions/0001-provider-secret-key-management.md`.
  Neither is approved or implemented.
- Reference ownership remains open by privilege: the runtime role
  can still write `provider_payment_id`.
- No production hosting and networking verification.
- No completed staging deployment rehearsal.
- No proven production backup and rollback drill.
- No production alerting validation.
- No approved change-control process.

Production launch approval: NOT GRANTED.

## Activating a tenant for provider-backed payments (Phase 7G.15)

A tenant cannot initiate a payment until an operator has
activated it. This is deliberate: `payflow_runtime` holds
`SELECT` on `payflow.provider_accounts` and nothing else, so the
merchant application can discover an activation and cannot
create one. A tenant choosing its own provider account — or its
own simulator scenario — would be choosing whether its payments
succeed.

Run as the migrator identity, against the target database,
inside a transaction you review before committing.

```sql
BEGIN;

INSERT INTO payflow.provider_accounts (
    organization_id,
    provider_code,
    provider_account_ref,
    environment,
    status,
    payment_scenario,
    refund_scenario
) VALUES (
    '<organization uuid>',
    'sandbox_sim',
    '<provider account reference>',
    'sandbox',
    'active',
    'success',
    'success'
);

-- Review before committing. One account per provider per
-- tenant is a primary key, so a second INSERT for the same
-- pair is refused rather than creating an ambiguity.
SELECT organization_id, provider_code, provider_account_ref,
       environment, status, payment_scenario
  FROM payflow.provider_accounts
 WHERE organization_id = '<organization uuid>';

COMMIT;
```

`environment` is `CHECK (environment = 'sandbox')`. There is no
value that names a live environment, so this statement cannot
activate one.

**Consistency obligation.** The account triple here must match
the `provider_webhook_endpoints` row for the same tenant, or an
initiated payment and the webhook that reports on it will name
different provider accounts. Nothing enforces this yet; a
foreign key from the endpoint table would, and it is named as a
pending narrowing in ADR 0004 §D4. Verify it by hand:

```sql
SELECT a.organization_id,
       a.provider_account_ref AS account,
       e.provider_account_ref AS endpoint
  FROM payflow.provider_accounts a
  FULL JOIN payflow.provider_webhook_endpoints e
    ON e.organization_id = a.organization_id
   AND e.provider_code = a.provider_code
 WHERE a.provider_account_ref IS DISTINCT FROM
       e.provider_account_ref;
```

Any row returned is a misconfiguration. An empty result is the
expected state.

### Suspending a tenant

```sql
UPDATE payflow.provider_accounts
   SET status = 'suspended', suspended_at = now()
 WHERE organization_id = '<organization uuid>'
   AND provider_code = 'sandbox_sim';
```

A suspended account refuses a new initiation with `503` and
spends no idempotency key, because resolution happens before the
reservation is claimed. It does **not** affect payments already
made: a status read and a replay of a completed key keep working,
which is what a merchant reading its own history needs.

### An unresolved provider outcome

A reservation at `requires_reconciliation` means a provider call
happened and nobody knows what it did. **The order stays blocked
on purpose**, including against a different idempotency key.

```sql
SELECT organization_id, order_id, idempotency_key, created_at
  FROM payflow.payment_attempt_idempotency_records
 WHERE status = 'requires_reconciliation'
 ORDER BY created_at;
```

Any row here needs a human. Two things to know before touching
one:

1. **Retrying the same idempotency key is safe and is the first
   thing to try.** It reconciles rather than creating, so it can
   find a payment the provider made and record it, and it cannot
   make a second one.
2. **Marking it `failed` is a decision, not a cleanup.** It
   asserts that no money moved. Do it only against the
   provider's own records, never because the row is
   inconvenient, and never in bulk. There is no authenticated
   operator identity for this yet, which is recorded as an open
   decision in `PHASE_7G_15_IMPLEMENTATION_REPORT.md` §11.

### Verifying reference ownership

Every stored reference must have exactly one claim, and every
claim exactly one attempt. Both queries must return no rows.

```sql
-- An attempt holding a reference nothing claims.
SELECT a.id, a.provider_payment_id
  FROM payflow.payment_attempts a
  LEFT JOIN payflow.payment_reference_registry r
    ON r.organization_id = a.organization_id
   AND r.provider_code = a.provider_code
   AND r.provider_payment_id = a.provider_payment_id
   AND r.state = 'claimed'
 WHERE a.provider_payment_id IS NOT NULL
   AND r.owner_attempt_id IS DISTINCT FROM a.id;

-- A claim whose owning attempt does not carry it.
SELECT r.provider_payment_id, r.owner_attempt_id
  FROM payflow.payment_reference_registry r
  LEFT JOIN payflow.payment_attempts a
    ON a.id = r.owner_attempt_id
 WHERE r.state = 'claimed'
   AND a.provider_payment_id IS DISTINCT FROM
       r.provider_payment_id;
```

The trigger makes the first case unstorable through any
application path, so a row returned here means someone wrote to
this schema as the migrator.

---

## Hosted checkout and merchant API keys (Phase 7G.16)

### Activating a merchant for the API

Issuing an API key is a **merchant** action, not an operator one:
an owner or admin does it from the dashboard under **API keys**.
Nothing here needs an operator, and that is deliberate — an
operator who had to mint merchant keys would be an operator
holding every merchant's credentials.

What an operator does have to do first is activate the tenant's
provider account, which Phase 7G.15's procedure above already
covers. Without an active `provider_accounts` row the merchant
can create orders and checkout links but no payment can be
initiated.

### Reading a tenant's checkout sessions

```sql
-- As payflow_migrator. Never returns a usable URL: only the
-- digest is stored, and a digest cannot be turned back into a
-- token.
SELECT id, order_id, status, created_via,
       created_at, expires_at, completed_at, attempt_id
FROM payflow.checkout_sessions
WHERE organization_id = :organization_id
ORDER BY created_at DESC
LIMIT 50;
```

### A session stuck open

An `open` session past its `expires_at` is **dead in effect**:
`resolve_checkout_session` refuses it, the merchant's dashboard
shows it as expired, and it cannot take a payment. The row still
says `open` because marking it would be a write on a read path,
which a crawler following a stale link could then trigger.

Nothing needs doing. If a merchant asks why their list shows
old open sessions, that is the answer. If the volume ever
matters:

```sql
-- As payflow_migrator ONLY. payflow_runtime holds no UPDATE on
-- any column that could do this, which is the point.
UPDATE payflow.checkout_sessions
SET status = 'expired'
WHERE status = 'open'
  AND expires_at < now() - interval '7 days';
```

Do **not** add a sweeper under a new database role. Pruning and
sweeping belong to the migrator/operator process, which is the
rule this schema already applies to login-throttle attempts.

### A payment completed but its session stayed open

This is a known, contained failure: the payment commits first and
closing the session is a separate retryable write, so a failure
there leaves `status = 'open'` with the payment intact.

Detect it:

```promql
increase(payflow_database_failures_total{operation="checkout_close"}[1h]) > 0
```

Confirm the payment is fine — the **order** is the authority, not
the session:

```sql
SELECT o.id, o.status,
       a.id AS attempt, a.status AS attempt_status,
       a.provider_payment_id,
       s.id AS session, s.status AS session_status
FROM payflow.payment_orders o
LEFT JOIN payflow.payment_attempts a ON a.order_id = o.id
LEFT JOIN payflow.checkout_sessions s ON s.order_id = o.id
WHERE o.organization_id = :organization_id
  AND o.id = :order_id;
```

If the attempt is `succeeded` and the order is `paid`, the payer
was charged once and correctly. The session row may be closed by
hand with the `UPDATE` above — but there is no need, and a second
POST to that checkout would replay the derived idempotency key
and produce no second payment.

### Rotating a webhook signing secret

Unchanged, and still an operator procedure: see
`docs/VERIFIER_OPERATIONS.md`. The merchant dashboard does not
offer it, and the page says why. This application holds **no
database privilege of any kind** on
`payflow.provider_webhook_credentials` and cannot load the key
those secrets are sealed under.

### What this phase did NOT give an operator

- **No way to extend a checkout session.** No identity holds
  `UPDATE (expires_at)`. A merchant creates a new session.
- **No way to read a checkout URL after creation.** Only its
  SHA-256 is stored.
- **No way to read an API key.** Likewise.
- **No rate limit to tune.** There is none; see gap G29.
