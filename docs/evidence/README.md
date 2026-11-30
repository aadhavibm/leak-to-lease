# Verification evidence

[verification.json](verification.json) records the current test counts and
scoped live checks. It contains no credentials, machine names or absolute local
paths. It distinguishes an executed check from an external prerequisite that
was unavailable.

## Current checks

- 321 offline Python tests passed. The normal run skips three opt-in live tests.
- All three live tests were executed separately: database lifecycle, actual
  stdio MCP transport, and TLS/AppRole maximum-TTL/outage recovery.
- A fresh clean build passed 97 Java tests across the ten-project reactor;
  five Node timezone cases also passed.
- The six-service replay accepted the original credential, verified application
  reads and a new visit, rotated the root credential, observed MySQL error 1045
  for the original value, and verified application work again. Actual customer
  and gateway missing-owner requests returned 404 before and after rotation.
- With 45-second maximum database leases and 105 seconds of traffic, each data
  service completed 191 operations and used three different database users.
  The run recorded no normal-rollover failures. After a 25-second Vault pause,
  readiness/new work failed closed and recovered without restarting services.
- A fresh synthetic-only local-parser check measured two findings before
  sanitization and none afterward. This was not a Vault Radar scan.
- Exact owner-approved destination templates and proof endpoints are required
  before either credential-using tool can access Vault. Missing, malformed,
  aliased and changed destinations were rejected in both backend profiles.
- Both installed MySQL connector implementations rejected wrong certificate
  identities, untrusted CAs and a peer advertising no TLS.
- The new in-memory Hikari/SQL regressions cover late old-credential logins
  arriving after rollover and enforce one acquisition timeout across retries.
- The exact Java properties whitespace/escaped-key false-clean cases now
  produce findings; Radar hashes are omitted rather than relabelled; reset
  credentials round-trip through quarantine or fail before external changes.

Timed acceptance was rerun with host idle sleep prevented. Earlier attempts
affected by host suspension were not counted as passes.

## Historical Vault Radar reports

[radar-before.json](radar-before.json) is NDJSON with two sanitized historical
findings: the shared configuration and PetClinic README. Its line numbers are
historical, not current remediation instructions. Hostnames, personal paths and
credential/file hashes were removed.

[radar-after.json](radar-after.json) is empty, the scanner's historical
zero-findings output. These files do not establish that the current tree is
clean or that a credential is rejected by MySQL.

The fresh Radar rerun could not authenticate because private HCP configuration
was unavailable. The earlier expired Bob key was privately renewed and its
previous-revision workflow passed. This snapshot records backend validation
before publication; a fresh public-revision Bob test is recorded separately
on the [draft skill PR](https://github.com/ibm-self-serve-assets/building-blocks/pull/264).
The backend's direct, real stdio MCP workflow was executed successfully here.
