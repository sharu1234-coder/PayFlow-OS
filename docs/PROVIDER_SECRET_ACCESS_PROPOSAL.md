# Proposal: runtime access to provider signing secrets

**Status: CONDITIONALLY APPROVED for the isolated lab, and
verified there (Phase 7G.6B). NOT approved for production.**

The mechanism below is implemented as migration `f1a9d4e82c73`
and has been applied and verified against PostgreSQL 18.4 in the
attested disposable lab at `127.0.0.1:55434`. With it applied,
provider webhook authentication works end to end through the
shipped configuration.

`payflow_runtime` still holds **zero** privileges on
`payflow.provider_webhook_credentials`. That is re-measured after
every step of the verification, including after downgrade and
re-upgrade.

Two things remain operator-managed and are therefore **not** in
the repository: the role itself and its password, and `CONNECT` /
schema `USAGE`. A deployment that applies migrations alone gets
the column grants but cannot connect or reach the schema, so it
fails closed. See §7 for the verified results and §8 for what is
still not approved.

This document exists because provider signature verification
cannot work without *some* path to the sealed signing secret, and
every such path is a security-relevant database change. It states
the narrowest mechanism found, its blast radius, the alternatives
rejected, and how it would be verified.

**Before this was applied**, the webhook route answered every
delivery with `401 Unauthenticated webhook`, because step 3 of
the verification chain — opening the sealed secret — had no
privilege to read the ciphertext. That remains the behaviour
wherever the verifier connection is not configured.

---

## 1. The problem

Verifying a provider webhook signature requires the provider's
signing secret. The secret is stored sealed (AES-GCM) in
`payflow.provider_webhook_credentials`. Opening it requires two
things that are deliberately held apart:

| Half | Where it lives | Status |
|---|---|---|
| The encryption key | Application configuration / KMS | Configurable today |
| The sealed ciphertext | `provider_webhook_credentials` | **No role can read it but `payflow_migrator`** |

`payflow_runtime` — the database account behind every
merchant-facing route, every identity write and every payment
write — holds no privilege of any kind on that table. That is not
an omission. It means a SQL injection, an ORM misuse or a logic
flaw anywhere in the entire authenticated application surface
cannot reach a signing secret, because the connection it would
run on has no privilege to read one.

So the question is not "how do we read the table". It is "how do
we read the table **without** handing that ability to the whole
application".

---

## 2. Proposed mechanism: a dedicated read-only verifier role

One additional database role, used by one additional connection
pool, holding exactly one privilege: `SELECT` on the columns the
verification chain actually reads, and nothing else anywhere in
the database.

### 2.1 Exact SQL

Role creation is an operator step, not a migration, because it
requires a password that must never enter the repository:

```sql
-- Operator step, run once per deployment, out of band.
-- NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOINHERIT and no role
-- memberships: this account can do nothing except what is
-- granted to it explicitly below.
CREATE ROLE payflow_webhook_verifier
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS
    PASSWORD :'verifier_password';

-- Belt and braces: every session this role opens is read-only by
-- default, independently of what the application asks for.
ALTER ROLE payflow_webhook_verifier
    SET default_transaction_read_only = on;

-- It may also be given a conservative statement timeout, since
-- credential resolution is one short indexed read.
ALTER ROLE payflow_webhook_verifier
    SET statement_timeout = '5s';

GRANT CONNECT ON DATABASE payflow TO payflow_webhook_verifier;
GRANT USAGE ON SCHEMA payflow TO payflow_webhook_verifier;
```

The grants themselves would be a reviewed migration:

```sql
-- Start from nothing, so the end state does not depend on
-- whatever the role happened to hold before.
REVOKE ALL PRIVILEGES ON TABLE payflow.provider_webhook_credentials
    FROM payflow_webhook_verifier;
REVOKE ALL PRIVILEGES ON TABLE payflow.provider_webhook_endpoints
    FROM payflow_webhook_verifier;

-- Endpoint selection (step 1). The whole row is read: the token
-- digest selects it, and the organization and provider account
-- come from it. The table holds no secret -- only a digest of the
-- selector token, from which no working URL can be recovered.
GRANT SELECT (
    id,
    organization_id,
    provider_code,
    provider_account_ref,
    endpoint_token_sha256,
    status,
    created_at,
    disabled_at
) ON TABLE payflow.provider_webhook_endpoints
  TO payflow_webhook_verifier;

-- Credential selection and secret opening (steps 2 and 3).
-- 14 of the 15 columns. provisioned_by is deliberately absent:
-- the verifier does not need to know which workflow issued a
-- credential, so it is not told.
GRANT SELECT (
    id,
    organization_id,
    endpoint_id,
    version,
    status,
    key_id,
    nonce,
    ciphertext,
    aad_sha256,
    created_at,
    activated_at,
    retired_at,
    revoked_at,
    verification_grace_until
) ON TABLE payflow.provider_webhook_credentials
  TO payflow_webhook_verifier;
```

That is the complete proposal. No `INSERT`, no `UPDATE`, no
`DELETE`, no `TRUNCATE`, no `REFERENCES`, no `TRIGGER`, on these
or any other table. No `CREATE` on the schema. No function
execution privileges. No role memberships.

### 2.2 The column list is derived, not guessed

The 14 columns are exactly the ones `_resolve_versions` in
`app/services/provider_webhook_credentials.py` names in its
`SELECT`. The 15th, `provisioned_by`, is read by nothing on the
verification path. If a future change widened that query, the
verifier would fail with `insufficient_privilege` rather than
silently gaining data — a narrower grant fails loudly, which is
the behaviour we want.

### 2.3 Application-side controls already implemented

`app/services/webhook_verifier_session.py` is in the repository
now and enforces three properties on top of whatever the database
grants:

1. **Fail closed.** With no verifier connection configured there
   is no engine and no session; every caller gets
   `ProviderSecretAccessUnavailable`. Absence of configuration is
   never read as permission. This is the current state.
2. **A distinct role is required.** A verifier URL whose username
   is `payflow_runtime`, `payflow_migrator`, `postgres`, `root`,
   or the username of either configured application URL, is
   **refused**. Pointing this pool at the migration account would
   silently restore full access and defeat the separation, so
   that configuration cannot be loaded.
3. **Read-only transactions.** Every transaction on this engine
   is PostgreSQL `READ ONLY`. A write would need both a mistaken
   `GRANT` *and* a changed transaction mode to succeed.

The module has no commit path, takes no actor or permission
argument, and imports no RBAC service. 32 tests cover these
properties.

---

## 3. Blast radius

### 3.1 What an attacker gains if the verifier role is compromised

Read access to every tenant's **sealed** provider signing secret,
plus the endpoint metadata. Specifically:

- They get ciphertext, not secrets. The AEAD key is **not** in
  the database. Opening a secret additionally requires the
  application's configured encryption key, which lives in process
  configuration (and should live in a KMS before production).
- The additional authenticated data binds each ciphertext to its
  tenant, provider account, endpoint, credential id and version.
  A ciphertext moved between any of those will not open. This is
  already tested against real cryptography.
- They cannot write, so they cannot plant a credential, cannot
  revoke one, and cannot rotate one.
- They cannot read anything else in the database: no users, no
  sessions, no payments, no audit events, no merchant API
  credentials.

So compromise of this role alone yields encrypted blobs. Full
compromise requires the role **and** the encryption key —
deliberately two different systems.

### 3.2 What an attacker gains if `payflow_runtime` is compromised

**Unchanged by this proposal: still nothing on the credential
table.** This is the central point. Today's property is preserved
exactly.

### 3.3 Residual risks this proposal does not remove

1. **The encryption key is in application configuration.** The
   verifier role and the key are separate systems only if they
   are deployed as separate systems. Running the webhook
   verification path in the same process as the key material
   means a process-memory compromise reaches both. Moving sealing
   and opening behind a KMS or HSM is the next hardening step and
   is out of scope here.
2. **The endpoint selector token appears in the URL.** It is
   therefore in reverse-proxy and ASGI access logs by default.
   The application's own logging never records it, but the
   deployment must suppress the path component for this route or
   treat those logs as secret-bearing. This is a deployment
   requirement, recorded in the runbook.
3. **Per-process rate limiting.** The route's limiter is in
   process memory, so a multi-worker deployment permits up to
   `workers x capacity`. A shared limiter needs a datastore on
   the pre-authentication path, which is itself an amplification
   lever. The intended answer is a limit at the proxy.

---

## 4. Alternatives considered and rejected

| Alternative | Why rejected |
|---|---|
| `GRANT SELECT` on the table to `payflow_runtime` | Hands every merchant-facing route, identity write and payment write the ability to read every tenant's provider secrets. This is the thing the current design exists to prevent. |
| Column-level `GRANT SELECT` to `payflow_runtime` | Narrower, but the grantee is still the whole application surface. The column list is not the risk; the identity of the grantee is. |
| `SECURITY DEFINER` function returning the secret | Moves the privilege into a function any role could call, making the application's own call-site discipline the only boundary. Also an explicitly prohibited mechanism in this project, and the credential migration has a test asserting it is absent. |
| HMAC inside the database (`pgcrypto`) | Requires the decryption key in the database, which collapses the two-system separation that makes ciphertext-only exposure survivable. |
| Row-level security on the existing role | RLS filters rows, not the fundamental grant. `payflow_runtime` would still hold `SELECT` on the table, and an RLS policy is application-defined state rather than a privilege. |
| An application feature flag, no privilege change | A flag can be flipped by any code path; a privilege cannot. This is the reasoning already recorded in the credential migration and it has not changed. |

---

## 5. How it would be verified before being trusted

In the isolated lab, against real PostgreSQL, and reported with
exact counts:

1. The observed privilege matrix for `payflow_webhook_verifier`
   equals the proposal exactly — neither narrower nor wider.
2. `payflow_runtime` still has **zero** privileges on
   `provider_webhook_credentials` after the change.
3. The verifier role is refused `INSERT`, `UPDATE`, `DELETE` and
   `TRUNCATE` on both credential tables.
4. The verifier role is refused `SELECT` on `provisioned_by`.
5. The verifier role is refused all access to a list of unrelated
   tables (users, sessions, payments, audit events, merchant
   credentials).
6. The verifier role cannot read or write any payment table, and
   cannot reach `payment_attempt_transitions`.
7. A write attempted inside a verifier transaction fails on the
   read-only transaction mode even when privilege is present.
8. A full end-to-end signed delivery authenticates and is
   recorded once, with the attempt status and transition history
   unchanged.
9. Downgrade returns the verifier role to zero and a re-upgrade
   reproduces a byte-identical matrix.

---

## 6. Decision taken

Conditionally approved for the isolated lab on 2026-11-23, with a
mandatory pre-grant effective-privilege audit and the migration
preconditions in §7.1. All three parts were completed:

- **A.** `payflow_webhook_verifier` created in the lab by
  operator script, with a generated password that is held outside
  the repository and never printed. **Done.**
- **B.** Column-level `SELECT` applied as migration
  `f1a9d4e82c73`. **Done.**
- **C.** `PROVIDER_WEBHOOK_VERIFIER_DATABASE_URL` configured for
  the lab and the §5 verification run. **Done.**

None of this changed `payflow_runtime`'s privileges, enabled a
worker, added a payment-state transition path, opened the
reference-assignment boundary, or contacted an external gateway.
Provider-driven state transitions remain separately gated behind
`PAYMENT_TRANSITIONS_ENABLED`, which has no route and no
principal.

---

## 7. Verified results (lab, PostgreSQL 18.4)

### 7.1 Migration preconditions

`f1a9d4e82c73` refuses to grant unless the operator-managed role
already exists, has every expected attribute, and is a member of
no role, directly or transitively. It creates no role and sets no
password. The gate was exercised against the live catalogue with
throwaway probe roles: a missing role, an `INHERIT` role (the
realistic mistake, since `INHERIT` is PostgreSQL's default) and a
role with a membership were each refused with a specific message;
a correctly constrained role was accepted. 4/4.

### 7.2 Effective privilege matrix

Measured with `has_table_privilege`, `has_column_privilege`,
`has_schema_privilege` and `has_database_privilege`, which account
for direct grants, grants to `PUBLIC` and grants reachable
through role membership — not by reading `relacl`. That
distinction matters here: column grants live in
`pg_attribute.attacl`, so the credential table's `relacl` still
shows only its owner and a reviewer looking there alone would see
nothing at all.

| Object | `payflow_webhook_verifier` |
|---|---|
| `provider_webhook_credentials` | column `SELECT` × 14; no table-level privilege |
| `provider_webhook_endpoints` | column `SELECT` × 8; no table-level privilege |
| every other table in the database | nothing |
| database | `CONNECT` only — no `TEMP`, no `CREATE` |
| schema `payflow` | `USAGE` only — no `CREATE` |
| functions | none executable, in any schema |
| role memberships | none, in either direction |
| default ACLs | none |

A whole-database sweep confirms exactly **two** tables are
reachable. `provisioned_by` is refused, and so is `SELECT *`,
because the star expands to every column.

### 7.3 The PUBLIC baseline, reported rather than silently fixed

`PUBLIC` holds nothing on this database: `datacl` is explicitly
set, so PostgreSQL's default `CONNECT` and `TEMP` grants to
`PUBLIC` are already absent, and `PUBLIC` has no `USAGE` on the
`public` schema or on `payflow`.

The one privilege the verifier holds that is **not** in this
proposal is `USAGE` on `pg_catalog` and `information_schema`,
granted to `PUBLIC` by PostgreSQL itself in every database. It is
reported here rather than removed:

- It exposes metadata — table, column and ACL names — not row
  data. The verifier cannot read `pg_authid` or `pg_shadow`, so
  no password hash is reachable.
- It is held identically by `payflow_runtime` and
  `payflow_migrator`; it is not something this role gains.
- Revoking it is a database-wide change that breaks ordinary
  clients, including the driver's own type introspection. The
  narrowest safe correction is therefore **no privilege change**,
  with the compensating controls already in place:
  `default_transaction_read_only=on`, `statement_timeout=5s`,
  `idle_in_transaction_session_timeout=15s` and a connection
  limit, all set on the role.

### 7.4 Defense in depth behind the grant

`default_transaction_read_only` is set on the role, so every
session is read-only regardless of what a client asks for. A
write attempted against a table the verifier *can* read fails on
the transaction mode, which is the case that distinguishes the
two controls — a refusal on an unreadable table would not.

### 7.5 Reversibility

`alembic downgrade -1` removes exactly the migration-managed
grants: both tables return to zero columns and zero table-level
privileges. It does **not** drop the role and does not discard
the operator-granted `CONNECT` or schema `USAGE`, and no row is
deleted. A re-upgrade reproduces a state identical to the
verified one, field for field.

### 7.6 Reproducibility

A throwaway database built in the same cluster, with only the
database, the schema and `CONNECT`/`USAGE` configured by hand,
then migrated from base, produced a verifier privilege matrix
identical to the incrementally migrated database and the same 20
tables.

The honest caveat: because the migration now has an
operator-managed precondition, `alembic upgrade head` on a
**new cluster** fails until the role exists. That is deliberate —
the authorization required the preconditions to fail clearly
rather than be invented — but it means role provisioning is now a
documented prerequisite of the migration step, not an optional
extra. The deployment runbook records the ordering.

### 7.7 There is no SECURITY DEFINER surface

No migration in the chain creates any function. The repository
contains exactly one `SECURITY DEFINER` function, for the dormant
quarantine worker, and it is deliberately held in
`backend/tests/fixtures/` outside the chain, so it is never
applied. Even its own definition revokes `EXECUTE` from `PUBLIC`
immediately and pins `search_path = pg_catalog, pg_temp`. The
live check confirms zero functions are executable by the
verifier.

---

## 8. Still not approved

- Production role creation, grants or deployment.
- Any broad credential access for `payflow_runtime`.
- Provider-driven payment-state transitions.
- Trusted reference assignment, and any change to
  `payment_attempts` privileges.
- Worker activation and real gateway calls.

## 9. Phase 7G.15 note on section 8

Section 8's list is the approval state as of the phase that
wrote it. Two of its entries have since been actioned under
later instruction, and are recorded here so the list is not read
as a current prohibition:

- **"any change to `payment_attempts` privileges"** — Phase
  7G.15 narrowed them: the table-level `INSERT` became a
  nine-column list and `UPDATE (provider_payment_id)` was
  revoked. Both are narrowings, measured in the attested lab,
  and the privilege gate's drift detector was inverted to assert
  the new state.
- **"trusted reference assignment"** — not implemented, and now
  permanently not implementable. A provider reference is written
  once, in the INSERT that creates the attempt, so there is no
  assignment operation for a trusted writer to perform.
  `app/services/reference_assignment_boundary.py` stays
  fail-closed.

Unchanged and still not approved: production role creation,
grants or deployment; any broad credential access for
`payflow_runtime` (it still holds nothing on
`provider_webhook_credentials`); worker activation; and real
gateway calls.
