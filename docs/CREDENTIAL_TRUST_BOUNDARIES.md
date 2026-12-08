# PayFlow OS - Credential Trust Boundaries

Phase: 7G.5A

Status: IMPLEMENTED, NOT ENABLED

Merchant API credentials: disabled by configuration default.

Provider webhook credentials: no runtime database privilege.

HTTP surface: none. No route, no worker, no provider call.

Trusted reference writer: REMAINS DISABLED.

## 1. Two credential kinds, two tables, one rule

PayFlow holds two kinds of credential that look superficially
similar and must never be confused.

| | Merchant API credential | Provider webhook credential |
|---|---|---|
| Held by | the merchant | the payment provider |
| Proves | this merchant's server called us | this provider signed this body |
| Scoped to | an organization | a provider account under an organization |
| Readable by a merchant user | yes, metadata only | never, in any form |
| Stored as | SHA-256 digest | AES-256-GCM ciphertext |
| Recoverable from the database | no | only with the key-encryption key |
| Managed through | RBAC `credentials.manage` | out-of-band operator action |
| Rotation cutover | merchant-controlled | provider-confirmed |

The rule that follows from the table: a credential in one domain
is never evidence in the other. A merchant proving it holds its
own API key says nothing about what a provider did.

## 2. Why there is no shared credential table

A single table with a `purpose` column was considered and
rejected.

With one table, "may a merchant read this row?" becomes a
value-dependent question. Every present and future query would
have to remember to ask it, and the one query that forgets a
`WHERE purpose = ...` clause leaks a provider signing secret to
the tenant it authenticates against.

With separate tables the boundary is a schema fact. A missing
WHERE clause cannot cross it, and the database privilege system
can express "the application may not read this at all", which it
cannot express for a subset of rows.

A test asserts that no credential table carries a `purpose`,
`kind` or `credential_type` column, that the merchant table has
no ciphertext column, and that the provider table has no
merchant-presentable digest column.

## 3. The four tables

    payflow.merchant_api_credentials
    payflow.merchant_api_credential_scopes
    payflow.provider_webhook_endpoints
    payflow.provider_webhook_credentials

### 3.1 merchant_api_credentials

One row per issued merchant API key.

Stored: `key_identifier` (the public locator, safe to display),
`secret_sha256`, `environment`, `status`, `created_by_user_id`,
`created_at`, `expires_at`, `revoked_at`, `revoked_by_user_id`,
`rotates_credential_id`, `last_used_at`, `usage_count`, `label`.

Not stored: the key. Nothing persists it, so re-disclosure is
impossible by construction rather than by policy.

Key shape:

    pf_sk_<env>_<16 hex locator>_<43 base64url secret>

The stored digest is SHA-256 over the **entire** presented string,
locator included. That binds the secret to its locator, so a
secret captured from one credential cannot be replayed under
another credential's locator. A test transplants a secret onto a
second locator and asserts it verifies against neither row.

SHA-256 rather than Argon2 is deliberate. The secret is 256 bits
of `secrets.token_bytes` output: there is no dictionary to search
and no feasible brute force, so a password-hashing work factor
buys no security while adding per-request CPU cost on an
authentication path, which is itself a denial-of-service lever.
Argon2 remains correct for human-chosen passwords and is still
used for them.

### 3.2 merchant_api_credential_scopes

A child table rather than a JSON array, so that scope validity
and scope uniqueness are database invariants. An unrecognized
scope string cannot be stored at all, which means a corrupted or
hand-edited row cannot widen a credential's authority.

The scope set is immutable once issued: the migration grants no
UPDATE and no DELETE on this table. Changing scopes means issuing
a new credential.

### 3.3 provider_webhook_endpoints

One row per (organization, provider, provider account). Holds no
secret.

The inbound webhook URL carries an unguessable 256-bit selector
token. Only `sha256(token)` is stored, so reading this table does
not yield a working URL. The selector is a random token rather
than the organization's UUID for two reasons: inbound URLs cannot
be enumerated, and an organization's internal identifier is never
published to a third party.

The endpoint is separated from the credential versions below so
that the URL a provider calls stays stable across a secret
rotation.

### 3.4 provider_webhook_credentials

One row per sealed version of a provider signing secret.

The secret is AES-256-GCM ciphertext. The additional
authenticated data binds six values:

    domain prefix
    organization_id
    provider_code
    provider_account_ref
    endpoint_id
    credential_id
    version

A ciphertext moved to any other tenant, provider account,
endpoint, credential or version number cannot be opened. This is
the protection against an attacker with database write access: it
stops them pointing a known-good secret at a tenant they control.
A test performs exactly that relocation and asserts it fails.

The AAD is rebuilt from the endpoint row at open time, never read
back from the stored `aad_sha256` column. Trusting the stored
digest would reduce the binding to a self-attestation. The stored
digest is diagnostic only: it lets an operator distinguish a
misbinding from a corrupt ciphertext without holding a key, and
it is never an authorization input.

Fields are separated by `\x1f`, which no validated field may
contain, so the data is unambiguous: no combination of field
values can produce the same byte string as a different
combination. A test asserts distinctness across a field matrix.

## 4. The privilege matrix is the gate

    merchant_api_credentials        SELECT, column INSERT,
                                    column UPDATE
    merchant_api_credential_scopes  SELECT, column INSERT
    provider_webhook_endpoints      SELECT
    provider_webhook_credentials    NOTHING

`payflow_runtime` is granted no privilege of any kind on the
provider credential table. Every statement that reads or writes it
fails with `insufficient_privilege` under the application's own
database account.

This is deliberately a database privilege rather than an
application feature flag. Any code path can flip a flag. No code
path can grant itself a privilege. Enabling runtime access
requires a separate, separately reviewed migration that grants
SELECT on specific columns and nothing more.

No credential table grants DELETE or TRUNCATE to the runtime role.

### 4.1 Column-level grants require pinned SQL

A column-level `GRANT INSERT (...)` is only safe if the emitted
column list is known exactly. Phase 7G.4E.3C established why: the
attempt creator's ORM flush included `provider_payment_id`
because the attribute was present in instance state, which would
have broken a column-restricted grant that looked correct on
paper.

Phase 7G.15 acted on that. `payment_attempts` now carries a
column-level `INSERT` grant naming nine columns, and both of its
writers emit explicit Core statements over pinned column lists
for exactly this reason -- the lesson was transferred rather than
left as a warning about one table.

The credential services therefore use explicit SQLAlchemy Core
statements with pinned column lists instead of ORM object
mutation. A test compiles each statement, extracts its column
list from the generated SQL, and asserts it equals the grant in
the migration. A further test asserts every column omitted from
the INSERT is either nullable or has a server default, so an
omitted column cannot fail at runtime.

The migration's grant step is verified by executing it against a
recorder and comparing the full list of rendered statements
against the expected matrix, rather than by scanning source text,
because the statements are built across several source lines.

## 5. Scopes are narrower than human permissions

Grantable to an API credential:

    organizations.read
    payments.read
    payments.create
    refunds.request
    reports.read

Never grantable:

    organizations.manage
    members.read
    members.manage
    credentials.manage
    billing.manage

`credentials.manage` is excluded because a key that can mint keys
makes key theft self-escalating and unbounded. The membership and
billing permissions are excluded because a stolen integration key
must not be able to rewrite who has access to the tenant or move
money between billing destinations.

The forbidden set is written out explicitly rather than derived as
a complement. A test asserts the two sets partition the RBAC
vocabulary exactly, so adding a new permission without deciding
whether a key may hold it fails the build instead of silently
widening keys.

A grant is additionally capped at creation by the creating user's
own permissions: a user cannot create a credential more powerful
than the user. The stored set is then authoritative for the
credential's lifetime, because an integration must not lose
authority when an unrelated staff member's role changes.

Expiry is mandatory, bounded to 365 days, and defaults to 90.

`payments.assign_reference` does not exist in any vocabulary. A
test asserts its absence from the grantable set, the forbidden
set, `ALL_PERMISSIONS` and every role.

## 6. Rotation

### 6.1 Merchant credentials

`rotate_credential` issues a replacement carrying the same scopes
and records the lineage in `rotates_credential_id`. The
predecessor stays active.

Cutover is the merchant's to make. Revoking the old key at the
moment of rotation would break every running integration, so the
caller is expected to prompt for revocation once traffic has
moved. The lineage column is what lets a dashboard do that.

The rotation link is a tenant-qualified composite foreign key on
`(organization_id, rotates_credential_id)` referencing
`(organization_id, id)`. A reference to `id` alone would permit a
rotation chain that crosses tenants.

### 6.2 Provider credentials

    pending -> active -> retired -> (end of grace)
    any state -> revoked

A new version is provisioned as `pending` and delivered to the
provider out of band. **It verifies nothing while pending**,
because accepting a secret the provider has not confirmed would
widen the set of keys that can authenticate an event for no
benefit.

When the provider confirms, activation promotes the pending
version and retires the previous one with a bounded grace window
(60 seconds to 7 days, default 24 hours). During that window both
versions verify, which is what makes rotation safe for events
already in flight. After it, only the active version verifies.

`revoked` never verifies, with no grace, because revocation is
for a compromised secret and a window would keep a known-bad key
working for exactly as long as the window lasts.

Partial unique indexes enforce at most one `active` and at most
one `pending` version per endpoint. Two unconfirmed secrets at
once would make it ambiguous which one the provider holds, and an
operator resolving that ambiguity by guessing is how a rotation
becomes an outage.

Activation refuses to promote a version older than the current
active one, which would reinstate a secret already rotated past.

## 7. What a merchant user cannot do

No merchant user can read, write, rotate or select a provider
webhook credential. Four independent mechanisms enforce this, and
each is tested:

1. No RBAC permission names provider credentials. A test asserts
   no permission string contains `signing`, `provider_credential`
   or `webhook_credential`.
2. The provisioning service's interface cannot express a user.
   There is no `actor_user_id`, no `principal`, no `role` and no
   `permission` parameter on any public function. A test inspects
   every public function's signature against a forbidden-name
   list.
3. The provisioning module never imports the RBAC or organization
   access services. A test asserts those names are absent from
   its source.
4. The runtime role holds no privilege on the table, so even a
   hypothetical code path would fail at the database.

There is additionally no ORM relationship from any model to the
provider credential models, so no eager load, `selectinload` or
serializer traversal can reach them from an organization or user
object. A test walks every mapper's relationships to confirm it.

Model `__repr__` is redacted on all four models, so a stray log
line or traceback cannot print ciphertext, a nonce, a key
identifier or a stored digest.

## 8. Key management

`app/core/key_management.py` is the only approved place where
secret material is encrypted or decrypted.

- Key material is loaded once from trusted configuration and is
  never returned by any public method. Sealing and opening are
  methods on the keyring, so the raw bytes never leave the object.
- A keyring may hold several keys at once, so a key rotation can
  open secrets sealed under a previous key while sealing new
  secrets under the active one. A version whose key is no longer
  loaded is skipped rather than fatal.
- `SealedSecret` suppresses both `repr` and derived equality: a
  repr could reach a log, and a derived `__eq__` on secret bytes
  could become a comparison oracle.
- Decryption failure is one sanitized error. A wrong key, a
  tampered ciphertext and a misbound AAD are deliberately
  indistinguishable, because distinguishing them is an oracle. A
  test asserts all three produce an identical message.
- No exception message carries key material or any part of the
  raw configuration string. A test asserts this for the duplicate
  key path, which is the one most likely to be written carelessly.
- Nonces are fresh 96-bit random values per message. Credential
  sealing volume is far below the birthday bound for random GCM
  nonces under one key.
- Absent or malformed configuration fails closed. There is
  deliberately **no development fallback key**, because a
  fallback key turns encryption at rest into obfuscation at rest.
  A test asserts no source file defines one.

Configuration format, both fields required:

    PROVIDER_CREDENTIAL_ENCRYPTION_KEYS=id:base64url32bytes,...
    PROVIDER_CREDENTIAL_ACTIVE_KEY_ID=id

The keys field is a `SecretStr`, so it does not print in a
settings repr. A test asserts the annotation.

## 9. What is NOT proven

Stated plainly, because the privilege design above is only as
good as its verification.

1. **The migration has never been executed.** It renders
   correctly to SQL in Alembic offline mode and its DDL has been
   inspected, but no PostgreSQL server has run it. Column-level
   grants, partial unique indexes, the self-referencing composite
   foreign key and the CHECK constraints are unverified against a
   live server.
2. **No privilege denial has been observed.** That
   `payflow_runtime` cannot read the provider credential table is
   a property of the migration's grant statements, not an
   observed `insufficient_privilege` error. It needs a real
   PostgreSQL test in the isolated lab.
3. **No service function has run against a database.** The
   merchant credential services, the authentication path and the
   DB-bound half of the verification chain have no execution
   evidence. Only the pure policy layer and the injectable half
   of the chain are exercised.
4. **No HTTP integration exists.** There is no route, so there is
   no evidence about header handling, raw-body capture before
   parsing, or error shaping.
5. **The provider principal is not established.** See
   `PROVIDER_PRINCIPAL_CHAIN.md` section 5.

## 10. Branch hazard introduced by this phase

`tests/fixtures/b6e2d40c9a51_dormant_quarantine_function.py` is a
deliberately unapplied migration whose `down_revision` is
`a7c4e91d2b30`. The credential foundation `c3a8f17d6b24` now also
descends from `a7c4e91d2b30`.

Both are correct today, because the dormant file is not in
`alembic/versions` and so is not part of the chain. Moving it
into the chain unchanged would create two heads from the same
revision and `alembic upgrade head` would fail.

When that function is activated, its `down_revision` must be
re-pointed to the then-current head. A test fails the moment the
file enters `alembic/versions` without that change, so the
requirement cannot be lost.

## 11. Decision

Merchant API credentials are implemented and disabled by
configuration default.

Provider webhook credentials are implemented and hold no runtime
database privilege.

No HTTP route, worker, migration execution, privilege grant on a
live server, financial mutation, gateway operation, commit or Git
push is approved by this phase.

The trusted reference assignment service remains disabled.

Production reference enforcement remains NO-GO.
