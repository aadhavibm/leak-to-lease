# Verification evidence

[verification.json](verification.json) records the published baseline's test counts
and scoped live checks, before the readiness fixes described below. It contains
no credentials, machine names or absolute local
paths. It distinguishes an executed check from an external prerequisite that
was unavailable.

## Local 2026-12-01 audit

Source: `fix/readiness-audit` at
`72ddb2dd5860cd94b0c15846b53793934f9b9bba`, plus the unpublished scanner fixes
in this working tree. At fetch time that branch was one commit ahead of `main`
with no commits missing from `main`.

- 405 offline Python tests passed; the three opt-in live tests were skipped,
  not counted as passes.
- Maven verify passed all 108 Java tests with no errors, failures or skips,
  and built all ten reactor projects. Five Node timezone cases passed.
- Eleven new scope/control-operator regressions failed before their fixes.
  Six additional cases preserve supported quoted/escaped literal separators.
- Symbolic-link inputs now fail with exit 2 before either scanner is invoked.
  Adjacent shell credential assignments cannot be hidden behind a sanitized
  reference; multi-credential lines remain unsupported findings.
- Dependency consistency, shell syntax and whitespace checks passed. The final
  wheel imported outside the checkout and exposed all seven tools through
  actual stdio MCP. Both credential-using tools rejected missing destination
  approval during that preflight; it did not authenticate to MySQL or Vault.
- The version 0.1.3 archive at collection candidate
  `42dedfb6620ed7ed32c9af42d320758231925e87` matched all three skill source files,
  had valid CRCs and no traversal/symlink entries, and pinned the backend
  revision above. The collection was inspected, not changed.
- A deliberately local-only parser scan of `targets` returned exit 1 with
  four findings: three static values across the two reference source files
  and one unsupported GenAI default. No finding was suppressed or remediated
  by this audit; the reference tree is not claimed clean.
- After explicit approval, two live tests passed separately on fresh owned
  databases: direct lifecycle and actual stdio MCP. The stdio test checked
  the same temporary-file scan scope before and after remediation, all three
  roles' SQL work and ACTIVE leases, ACCEPTED before rotation and REJECTED/1045
  afterward, with no protected values in captured output.
- The complete six-service replay also passed: real gateway/application work
  before and after rotation, ACTIVE service leases and 1045 rejection of both
  quarantined references. Its successful result does not itself constitute
  a whole-tree clean scan or a Bob orchestration run.
- Tests ran with host idle sleep prevented, on a newly created dedicated Colima
  VM. Each replay removed its own containers/processes; the dedicated VM was
  then deleted. The two pre-existing stopped VM profiles remained unchanged.

The timed TLS/AppRole outage/maximum-TTL test, authenticated Radar and complete
Bob orchestration were not rerun. Their historical acceptance below does not
validate these unpublished changes. Publish a new backend pin and rerun the
remaining approved acceptance checks before updating the collection's pin or
claiming it includes these fixes.
Operator approvals and stage ordering remain skill/operator responsibilities,
not backend workflow enforcement. No license terms were changed; public reuse
permission and collection publication remain separate blockers.

No root CI workflow or dependency lock was present in the audited checkout.
The source pin does not freeze transitive dependencies; automated execution
of the documented checks and a reviewed dependency-pinning policy remain
reproducibility work, not guarantees established by this audit.

## Readiness-fix revalidation

- 388 offline Python tests passed; three opt-in live tests were skipped.
- Maven verify built the ten-project reactor and passed 108 Java tests.
- Five Node timezone cases passed.
- New regressions first failed against the published baseline, then passed for
  Docker attached flags, Compose environment-list findings, shared format/
  fingerprint semantics, failed proactive rotation, stalled Customers response/
  body cancellation and rejection of caller-supplied visit IDs. Additional cases
  cover whole-argument Docker quoting, safe references, unsupported expressions,
  detection-only Radar invocation, and Vets caching without implicit production.
- All three live tests and the six-service replay were rerun on fresh owned
  resources after these edits. TLS/AppRole traffic completed 197 operations per
  service across 105 seconds and 45-second maximum leases, with three pool users
  per role and zero normal-rollover failures. Expiry refusal, outage recovery
  without restart, application work after rotation and MySQL `1045` proof passed.
- Authenticated Bob no-tool preflight passed. Complete Bob orchestration must be
  rerun against the exact published pin; preflight alone is not workflow evidence.
- Authenticated Radar was not rerun. A fake Radar CLI verifies that the gate
  always requests `--skip-activeness` and reports detection-only behavior.

## Published baseline checks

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
