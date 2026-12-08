# PayFlow OS ? Payment Orchestration Architecture

## Status

Phase 2A.2: provider-independent contract foundation.

No live gateway integration, provider credentials, payment API
route, durable payment record or transaction execution exists.

Production launch approval: NOT GRANTED.

## Payment boundary

PayFlow orchestrates supported payment providers on behalf
of merchants. It is not designed to hold customer funds or
store raw card credentials.

Payment providers are accessed only through reviewed adapters.

## Domain contracts

- `Money`: positive integer minor units plus currency code
- `CreatePaymentCommand`: organization, reference, amount, key
- `FetchPaymentCommand`: organization and provider payment ID
- `CreateRefundCommand`: organization, payment, amount, key
- `PaymentResult`: normalized payment state and provider ID
- `RefundResult`: normalized refund state and provider ID
- `ProviderError`: sanitized error category with retry policy
- `PaymentProvider`: provider adapter interface

The currency format check is syntactic only. A later service
must enforce allowed currencies and provider-specific limits.

## Trust boundaries

Organization identity must be derived from authenticated
tenant access, never trusted from an unverified client field.

Adapters must be selected using server-controlled merchant
configuration and scoped provider credentials.

A provider payment identifier must never be used alone to
authorize access to another organization's payment.

Provider credentials, raw card details and unredacted provider
error responses must not be persisted in application records.

## Internal idempotency

Later orchestration services must atomically persist a key
scoped by organization and operation, plus a canonical request
fingerprint.

- Same key and same request: return the original result
- Same key and different request: reject as a conflict
- Concurrent requests: guarantee only one creation attempt
- Uncertain provider outcome: reconcile before retrying

Provider-specific idempotency headers and their constraints
must be implemented in each adapter. A PayFlow key by itself
does not make an external operation idempotent.

## Payment state model

Provider statuses will be normalized to:

- created
- requires_action
- processing
- authorized
- succeeded
- failed
- cancelled

Refunds have separate pending, succeeded and failed states.

Allowed transitions are now implemented, as pure policy in
`app/payments/state_machine.py` with a database-backed service
in `app/services/payment_transitions.py`.

States are ranked so that forward movement is the only legal
direction. The ranking is what lets the three awkward cases be
handled without special-casing:

- A notification naming the current state is an ignored
  duplicate.
- One naming a lower rank is ignored as stale, which is what an
  out-of-order provider delivery looks like.
- `succeeded`, `failed` and `cancelled` share the top rank, so a
  move between two of them is neither stale nor duplicate. It is
  a contradiction and is raised, never silently dropped.

The same eighteen ordered pairs are enforced twice: by the
policy, and by a CHECK constraint on
`payment_attempt_transitions`. Both are generated from one
definition, and a test fails if they drift.

Concurrency uses no caller-supplied flag. The parent order is
locked before the attempt, the same order every other writer
takes them in, and each decision carries a compare-and-set whose
predicate names the state it was planned against. A writer whose
predicate no longer matches is told to re-plan rather than retry.
A two-thread test against real PostgreSQL confirms that two
writers racing for the same attempt produce exactly one
transition and one history row.

Expiry is recorded as the reason `attempt_expired` on a move to
`failed`. There is deliberately no `expired` status, because the
attempt status CHECK constraint defines none; adding one would
be a schema and compatibility change requiring its own review.

Capture, partial refunds and refund totals remain unimplemented.

Provider-driven and swept transitions are gated: they have no
authenticated caller, since a trusted provider principal and a
worker both remain absent. Merchant cancellation is the only
reachable trigger, and it is authorized through the existing
RBAC path.

## Webhooks and reconciliation

Raw-body signature verification, durable event deduplication, a
bounded timestamp window and out-of-order handling are built. An
HTTP route exists, disabled by default. Provider reconciliation
is not built.

An authenticated webhook alone is not proof that a repeated
event is a new transaction.

### The evidence boundary

Six facts are kept separate, because collapsing any two of them
is how a webhook handler becomes a vulnerability:

| Fact | Established by |
|---|---|
| Request received | The route accepted the bytes |
| Payload structurally valid | The verifier's JSON decode, *after* the HMAC matched |
| Signature verified | HMAC-SHA256 over the exact received bytes |
| Provider account authenticated | A named, non-revoked credential version verified |
| Event accepted into the inbox | A unique-constrained insert on `(organization, provider, event_id)` |
| State transition authorized | **Nothing. Always false.** |

The success response names all six, and the last is a literal
`false` that no code path can set. Recording that a provider said
something is not permission to act on it.

The route and the state machine are deliberately not connected.
A provider-driven transition needs `PAYMENT_TRANSITIONS_ENABLED`,
which opens no route and grants no principal, so the two halves
cannot be joined by configuration alone.

### Ordering, and why it matters

The body is never parsed before the signature is checked.
Verification is over the raw bytes; the decode happens inside the
verifier once the HMAC has already matched. Parsing first and
then signing or comparing a reserialized form would mean
verifying a signature over bytes the provider never sent.

Admission ordering is: rate limit, then framing (media type,
length, size), then credential-shaped checks, then verification.
A rate-limited caller causes no digest to be computed and no row
to be read.

### Replay versus processing

`replayed` means *already recorded*, never *already processed*.
The inbox is the replay guard and the only writer on this path.
The guard is tenant-scoped, so two provider accounts numbering
their events independently cannot collide - otherwise one tenant
could suppress another's deliveries by using its identifiers
first.

A provider legitimately re-signs a retry with a current
timestamp, so a fresh signature does not make an old event new.
A reused event ID carrying *different* content is a conflict and
is refused, because one identifier must never mean two things.

## Explicit exclusions for Phase 2A.2

- No HTTP API endpoints
- No database migrations
- No gateway SDK or network calls
- No gateway keys
- No real transactions
- No webhook activation
- No live payment state changes

The production prelaunch release gate remains unchanged.

## Phase 7G.15: the flow, connected

The modules this document describes are now wired together and
the lifecycle is proven end to end against real PostgreSQL. The
API surface is specified in `docs/PAYMENT_API_CONTRACT.md`; the
decisions are in ADR 0004; the evidence is in
`docs/security/PHASE_7G_15_IMPLEMENTATION_REPORT.md`.

The three pieces that were missing:

1. **Provider-backed initiation**
   (`app/services/payment_initiation.py`). Reserves, calls the
   adapter with no transaction open, then records the claim, the
   attempt and the provider's answer in one transaction.
2. **Database-enforced reference ownership**
   (`payment_reference_registry` plus a BEFORE trigger on
   `payment_attempts`). A reference is write-once and no
   identity can change it.
3. **A consumer for the inbox**
   (`app/services/provider_event_processing.py`). Applies
   verified deliveries to payment state, keyed by the reference,
   replay-protected by the append-only transition history.

Two provenances are recorded distinctly and never interchanged:
a synchronous provider answer is trigger `provider_fetch`, a
delivered webhook is trigger `provider_event`.

Still out of scope here: refunds (five concrete prerequisites,
report §9), a real provider (G4), and any non-development
environment (G2, G3).
