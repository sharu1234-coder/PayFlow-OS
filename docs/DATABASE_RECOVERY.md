# PayFlow OS ? Database Backup and Recovery

## Status
PLANNED ? production backup automation, retention and restoration
have not yet been verified. This document is not evidence of
recoverability.

## Runbook owner
Database operations owner: to be assigned before launch.
Security reviewer: to be assigned before launch.

## Recovery objectives
- Recovery Point Objective (RPO): to be approved.
- Recovery Time Objective (RTO): to be approved.
- Backup retention period: to be approved.
- Backup storage region and encryption: to be approved.
- Restore testing frequency: to be approved.

Do not claim that any recovery target is achievable until a
timed restoration drill has demonstrated it.

## Backup strategy
1. Use encrypted, access-controlled, offsite backup storage.
2. Keep database runtime credentials separate from privileged
   backup and migration credentials.
3. Monitor backup success, age, storage capacity and failures.
4. Preserve the ability to reconstruct required database roles,
   extensions, ownership and grants.
5. Record PostgreSQL major version and schema migration revision.
6. Do not place real database dumps in Git or CI artifacts.

Logical backups created by pg_dump are useful for data export and
isolated restoration. They are NOT point-in-time recovery backups.

Production PITR requires an appropriate base backup and continuous
WAL archiving, or an independently verified managed service
offering equivalent recovery capabilities.

Reference:
https://www.postgresql.org/docs/18/continuous-archiving.html

## Safe restore drill
A restore drill must use a disposable, isolated database that is
not connected to production applications, workers or webhooks.

Before running a drill:
- Confirm the exact source and target database identifiers.
- Confirm the target contains no valuable data.
- Confirm available storage and appropriate access controls.
- Confirm that the archive can be inspected with pg_restore --list.
- Use no production notification, payment or email delivery paths.

A local logical-backup example, for future supervised use:

```powershell
$backupDir = Join-Path $HOME "PayFlowLocalBackups"
New-Item -ItemType Directory -Force -Path $backupDir | Out-Null

$archive = Join-Path $backupDir "payflow-local.dump"

pg_dump -h localhost -p 5432 -U payflow_migrator `
    -d payflow_db -n payflow -Fc -f $archive

if ($LASTEXITCODE -ne 0) {
    throw "Backup failed."
}

pg_restore --list $archive | Out-Null

if ($LASTEXITCODE -ne 0) {
    throw "Backup archive inspection failed."
}
```

The example requires suitable PostgreSQL permissions and the
client tools on PATH. It does not perform a restore.

For a full restore drill:
1. Provision a new isolated database.
2. Restore into that database using reviewed role and grant rules.
3. Run integrity checks, row-count comparisons and application
   read-only tests.
4. Verify migration revision and expected access restrictions.
5. Record duration, data consistency and any missing objects.
6. Destroy the disposable environment after approved cleanup.

Never restore over payflow_db during a test.

## Key availability is part of the restore (Phase 7G.14)

Added because this document did not mention keys at all, which
Phase 7G.7 recorded as a defect: a restore drill would report
success while producing a database whose provider credentials
cannot be opened.

Since Phase 7G.14 that is not a theoretical gap. Provider webhook
signing secrets are envelope-encrypted: each secret is sealed
under a data key, and that data key is stored **only in wrapped
form**. Unwrapping it requires the key-encryption key, which is
not in the database, not in the dump, and not derivable from
either.

**A restored database without the key-encryption key is inert,
not degraded.** Every byte of every credential is present and
opens nothing. That is the property the envelope layer exists to
buy -- a stolen backup is useless -- and it is the same sentence
as the recovery risk.

### What a restore drill must now include

A restore that does not decrypt has not been tested.

1. Restore the database as the drill below describes.
2. Confirm the restored `payflow.provider_webhook_credentials`
   rows carry the expected scheme markers:

       SELECT envelope_version, count(*)
       FROM payflow.provider_webhook_credentials
       GROUP BY envelope_version;

3. **Decrypt at least one credential from the restored rows**,
   using the key-wrapping configuration the recovered
   environment will actually run with -- not a copy kept beside
   the dump, which would prove nothing about the real recovery
   path.
4. Record the time from "dump in hand" to "a credential
   decrypted", not to "database accepting connections". The
   second number is not a recovery.

### The residual, stated plainly

A credential still at `envelope_version = 1` was sealed directly
under a key in process configuration. Those rows **are**
recoverable from a dump plus a configuration snapshot, which is
gap G5 for exactly those rows. Re-sealing is an operator task
with a finish line; see `docs/DEPLOYMENT_RUNBOOK.md`. Until that
query returns only `2`, the backup of this database must be
handled, stored and access-audited as a secret.

### What is NOT decided, and therefore not protected

There is **no key escrow**, by design -- key material that can be
exported is key material that can be stolen. The consequence is
that the deletion window and replication of the key are the
*entire* recovery story, and neither exists yet:

- **Key deletion protection:** undecided. ADR 0002 D3 recommends
  it with the longest available deletion window. Nothing
  implements it, because there is no key-management service yet.
- **Multi-region key replication:** undecided, same reason. A
  single-region key makes regional failure equivalent to total
  credential loss.
- **Recovery custody:** undecided. Who may restore, who may
  approve a restore, and who holds the second approval for a
  key-policy change are all open in ADR 0002 D2.
- **Tenant re-provisioning path:** not written. This is the
  residual procedure for the case where the key is genuinely
  gone: every merchant must rotate their provider webhook
  secret. Knowing roughly how long that takes is the difference
  between a bad week and an existential incident.

Until those are decided, the honest statement is that this
platform can make a backup inert and cannot yet guarantee it can
recover from losing the key that makes it readable. Both halves
belong in the same sentence.

## Evidence and sign-off
Capture:
- Backup job identity and completion time.
- Backup object identifier and integrity evidence.
- Restore environment identifier.
- Restore duration and validation results.
- RPO/RTO measured against approved targets.
- Reviewer identity and approval date.

Do not put secrets or customer data in evidence reports.

## Open blockers
- No verified production backup schedule.
- No verified offsite retention and encryption controls.
- Local isolated logical restore drill completed on 2026-11-16; see [local recovery evidence](LOCAL_RECOVERY_DRILL_2026-11-16.md). Independent-host and production restore drills remain unverified.
- No approved RPO or RTO.
- No verified production PITR mechanism.

Production launch approval: NOT GRANTED.
