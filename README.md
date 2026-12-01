# Leak to Lease

**A Python MCP server that lets IBM Bob shut down a leaked database password without breaking the app, then prove the old password no longer works.**

🏆 **1st place overall, solo entry, at IBM's Virtual Bobathon.** 46 teams and 98 participants. [IBM's winner announcement](https://lnkd.in/p/gGgmWNZT)

**[▶ Watch the demo](./demo.mp4)**

---

## The problem

Deleting a leaked password from a file doesn't revoke it. Rotating it right away breaks every service that still uses it. So leaked database passwords often stay valid long after someone finds them.

Leak to Lease joins the fix into one approved workflow:

1. **Quarantine** the leaked password into Vault, so the file holds a reference instead of the value
2. **Move** each service to its own short-lived Vault database login (a lease)
3. **Rotate** the original credential
4. **Prove** it's dead with a real login attempt, before and after rotation

The demo runs on Spring PetClinic. Its Customers, Vets, and Visits services each reach MySQL through their own Vault role. Config Server, Discovery, and Gateway complete the six-service app.

## How it works

```mermaid
flowchart LR
    Finding[Approved finding: file and line] --> Bob[IBM Bob]
    Bob -->|MCP calls| MCP[lease-mcp]
    MCP -->|quarantine reference| KV[Vault KV]
    MCP --> DBE[Vault database engine]
    DBE -->|leased database users| MySQL[(MySQL)]
    App[Customers / Vets / Visits] -->|role-scoped authentication| DBE
    App --> MySQL
    MCP -->|test original credential| MySQL
```

`lease-mcp` is a Python MCP server that gives IBM Bob the tools for this job. The backend reads credential values and handles authentication. The agent works with locations, fingerprints, and quarantine IDs, so credentials don't need to be pasted into chat or tool arguments. (This boundary doesn't stop an agent that has separate file-reading permissions from reading a source file.)

### MCP tools

| Tool | What it does |
|---|---|
| `quarantine_secret` | Validates a selected source line, stores its value in Vault KV, sanitizes the line, and returns a reference |
| `enable_db_engine` | Enables or validates the database secrets-engine mount |
| `configure_mysql_connection` | Configures the approved MySQL connection using a quarantine reference |
| `create_dynamic_role` | Configures a database role, its grants, and lease durations |
| `rotate_root` | Requests rotation for the selected Vault-managed database connection |
| `lookup_lease` | Returns lease status and remaining lifetime |
| `prove_dead` | Tests the quarantined value against the selected database account |

The approved workflow requires an **accepted baseline** first. Only MySQL error **1045** counts as rejection; an unreachable database is reported as **INCONCLUSIVE**, never as success.

The tools do not enforce operator approvals, baseline history, consumer migration
or phase ordering. The skill and operator must gate each stage; attaching the
backend alone is not authorization to rotate a credential.

## Design decisions (and failures testing caught)

- **Check before rotating.** The original credential must be verified as accepted first, so parsing the wrong value can't fake a rejection.
- **Parse, don't execute.** Supported literal values are parsed, not evaluated. Escaped dollar/backtick tests compare extraction with Bash's literal semantics.
- **Never lose the source.** Source bytes and file modes are preserved, concurrent changes are detected, and safe recovery metadata is kept if Vault storage succeeds but source replacement fails.
- **Separate service roles.** Each service gets its own login; default DML grants cover `petclinic.*`, not isolated per-service tables. Schema and data are seeded as an explicit administrator step, not by the application's data users.
- **Recover from expired leases.** Credentials are reacquired after a terminal lease state instead of retrying an operation that refuses the empty state.
- **Retire old connections, including late arrivals.** Every borrow checks the physical connection's credential generation. A stale connection is evicted and reacquired within the original timeout budget; existing borrowed transactions can finish.
- **Admin credentials stay out of services.** Generated administrative credentials are never passed to the Java service processes.
- **Failures stay visible.** When cleanup fails, the original failure and the retained-log location are preserved.
- **Startup bugs caught along the way:** Config Server's generic route could answer `/actuator/health` without being a health check, so its configuration endpoint is checked instead; the endpoint actually imported by the active profiles is validated; Eureka's case-sensitive `defaultZone` key is set explicitly; and the replay creates its own verification visit, because the bundled visit rows belong to other pets.

## Testing

Published backend pin `72ddb2dd5860cd94b0c15846b53793934f9b9bba` recorded
**388 Python tests passed (3 opt-in live tests skipped),
108 Java tests passed, and 5 Node timezone cases passed.**
The audit regressions include native properties key/delimiter
semantics, scanner hash isolation, reset-to-quarantine quoting, late
old-credential connection creation during rollover, and missing-owner 404s.
Readiness fixes also cover attached Docker environment flags, Compose list
findings, scanner/quarantine fingerprint agreement, failed proactive rotation,
bounded Customers reads and rejection of visit IDs on creation. Whole-argument
Docker quoting, detection-only Radar invocation, and Vets cache/profile isolation
have focused regressions.
Admin builds but has no tests.

The local 2026-12-01 audit of that pin plus the scanner fixes passes **405
offline Python tests (3 live tests skipped)**, **108 Java tests** and **5 Node
timezone cases**. Shell syntax, dependency consistency, wheel import outside
the checkout and actual seven-tool stdio MCP preflight also pass. The new
regressions cover linked scan inputs, adjacent shell command assignments, and
preserving quoted/escaped literal separators. After separate disposable-resource
approval, the direct lifecycle test, real stdio workflow and full six-service
replay also passed. Both workflows observed ACCEPTED before rotation and
REJECTED/MySQL 1045 afterward; the application replay verified real work before
and after rotation. All newly owned resources were removed. The timed TLS/AppRole
test was not rerun. These changes have not been published as a new backend pin
or accepted through fresh Bob orchestration.

```bash
VAULT_ADDR=http://127.0.0.1:1 VAULT_TOKEN=offline-test-only \
  lease-mcp/.venv/bin/python -m pytest lease-mcp/tests -q
(
  cd targets/spring-petclinic-microservices
  ./mvnw -B verify -Dmaven.gitcommitid.skip=true -Dspring.profiles.active=native \
    "-Dspring.cloud.config.server.native.search-locations=file:$PWD/../spring-petclinic-microservices-config"
)
node --test targets/spring-petclinic-microservices/spring-petclinic-api-gateway/src/test/javascript/dates.test.mjs
```

**Live tests (opt-in).** Two exercise the direct lifecycle and the real stdio MCP transport, each against its own disposable database:

```bash
lease-mcp/.venv/bin/python scripts/demo.py --allow-disposable-changes --integration-tests
```

The third checks TLS/AppRole authentication, short maximum-TTL pool rollover, expired-lease readiness, and a Vault outage and recovery. It needs caller-owned TLS resources and a specific owned Vault PID, so a normal `pytest` run doesn't enable it.

At the published pin, all three were rerun separately against fresh owned resources after the readiness
fixes above, together with the complete six-service replay. The TLS run used
45-second maximum database leases and 105 seconds of traffic:
**197 successful operations per service**, three observed database users per pool,
and no normal-rollover failures. During a
**25-second Vault pause**, readiness and new work failed closed, then recovered
without restarting any service. These are backend acceptance results, not a
claim that Bob orchestrated this revision; that requires a separate complete run
against its exact published pin.

In the earlier baseline, both Python and C-extension MySQL clients also
rejected untrusted certificates and wrong hostnames; a separate protocol check
verified rejection of a peer without TLS before authentication. Those historical
transport probes do not validate subsequent source edits. A skipped test is
never counted as passed.

The baseline six-service replay also verified real customer and gateway missing-owner
404 responses before and after rotation.

### Scanner gate

`scripts/ci-vault-radar-gate.sh` uses the backend parser offline. If HCP scanner configuration is present, it requires real Vault Radar and never silently falls back. Exit 0 means no findings, 1 means findings, and 2 means a scan or configuration error. Reports contain locations, statuses, and optional fingerprints, never matched values.

The Radar gate always passes `--skip-activeness` and prints `Activeness: skipped`.
It detects values without probing the services associated with findings; detection
does not prove that a credential works. Any active scanner probe needs separate
operator approval outside this gate. The approved MySQL `prove_dead` baseline and
post-rotation probe establish acceptance/rejection independently.

Only the local parser emits credential SHA-256 fingerprints. Radar's vendor
hashes are omitted, not relabelled as compatible `expected_fingerprint` values.
Single-line Java properties support whitespace delimiters and escaped keys;
continued properties fail with exit 2 rather than being silently skipped.
Scanner and quarantine format selection is shared and case-insensitive, including
`.conf` properties and `.env` files.

Safe empty-default references are distinguished from nonempty defaults. The intentional demo password stays a finding until a replay copy is sanitized. A clean scan is not proof of database rejection; that's what `prove_dead` is for.

The local fallback scans YAML, properties, `.conf`, `.env` and `.sh` files, plus credential assignments in `docker`/`export` command lines in Markdown. It does not scan arbitrary prose, images, audio, video or Git history. Use a broader approved scanner for those surfaces; a local result is not a Radar cloud result.

The local directory traversal excludes `.git`, `.venv`, `target` and
`node_modules`. Scan targets and non-excluded entries must not be symlinks:
both scanner modes fail with exit `2` rather than follow linked files outside
the approved scope or silently skip linked directories. Separately approve
resolved sources if they also need scanning. Keep external writers paused;
this preflight is not a filesystem sandbox or a snapshot of concurrent edits.

Docker `-e KEY=...`, `--env KEY=...`, `-eKEY=...` and `--env=KEY=...`
assignments support scanning and reference quarantine, including whole-argument
single/double quoting such as `-e "KEY=..."` and `--env='KEY=...'`.
Scanner and quarantine decode the same literal bytes without executing commands;
unsupported credential expressions remain findings, not clean results. YAML/Compose
environment-list credentials are reported as `UNSUPPORTED_CREDENTIAL_VALUE`
findings, never as clean; automatic quarantine of these list entries is not
supported. They require a separately reviewed remediation, not a bypass of the
scan gate.

Credential assignments following adjacent `;`, `&&` or `||` separators are
detected too. Multiple credential assignments on one line remain unsupported
for automatic quarantine and stay findings, even when an earlier assignment
is already a reference.

Scanning the tracked demo tree intentionally reports its two starting password locations and upstream GenAI example/default values. Do not expect that entire tree to be clean or suppress those findings. Run before/after checks on the explicitly approved remediation copies; unrelated findings remain unresolved.

## Quick start

Run from the repository root. You need:

- Python 3.10 or later (verified with 3.10)
- JDK 21, with `JAVA_HOME` set and its `bin` directory on `PATH`
- Docker and Docker Compose
- On the tested macOS setup, Colima, for a dedicated disposable Docker daemon
- Network access for dependencies and container images on first run

**1. Install and build**

```bash
python3 -m venv lease-mcp/.venv
lease-mcp/.venv/bin/python -m pip install -e './lease-mcp[test]'
(
  cd targets/spring-petclinic-microservices
  ./mvnw -B package -DskipTests -Dmaven.gitcommitid.skip=true
)
```

**2. Run the demo in a new disposable environment.** Don't use a shared Docker daemon. The replay uses host MySQL port **3307**, not 3306.

```bash
export DEMO_PROFILE="ltl-demo-$(python3 -c 'import uuid; print(uuid.uuid4().hex[:8])')"
colima start "$DEMO_PROFILE" --cpu 2 --memory 4 --disk 20 --activate=false
export DOCKER_CONTEXT="colima-$DEMO_PROFILE"
export LEASE_MCP_DISPOSABLE_DOCKER_CONTEXT="$DOCKER_CONTEXT"
lease-mcp/.venv/bin/python scripts/demo.py --allow-disposable-changes
```

The `--allow-disposable-changes` flag approves new disposable schemas, Vault configuration, role creation, root rotation, and cleanup of that run's resources. It does **not** approve changes to an existing database.

The replay copies the demo sources before quarantine, starts the six Java services, checks their database-backed routes, verifies service leases, rotates the root credential, and checks the application again. It removes its own containers and Java processes afterward. Failed runs keep private diagnostic logs outside the checkout and report cleanup failures explicitly.

The optional reset tool shell-quotes its single README credential assignment,
so supported literal quotes, spaces and backslashes survive later quarantine.
Missing or ambiguous assignment markers stop reinjection before schema seeding.
Empty values, control characters and references are rejected before Docker calls.

On success, the output includes:

```text
Before rotation: ACCEPTED
After rotation: REJECTED (MySQL error 1045)
```

> The fake password in the two demo sources is intentional: it's the demo's starting state. Never reuse it anywhere.

Keep the machine awake during timed tests. When you're done, delete only the VM you created:

```bash
colima delete "$DEMO_PROFILE" --force
```

### Using the backend with Bob

[`.bob/mcp.json`](.bob/mcp.json) runs the project's virtual environment. Configure Vault authentication privately in the backend environment, and never put tokens in that file or in chat. Restart the MCP connection after changing its environment.

Before a tool can use a quarantined value, the operator must also set exact approved destinations in the ignored `lease-mcp/.env` or the backend process environment:

```dotenv
LEASE_MCP_MYSQL_APPROVED_CONNECTION_URLS=["{{username}}:{{password}}@tcp(mysql:3306)/petclinic"]
LEASE_MCP_MYSQL_APPROVED_PROOF_ENDPOINTS=[{"host":"127.0.0.1","port":3307}]
```

These example addresses apply only to the disposable replay: Vault reaches the container as `mysql:3306`, while the host-side proof uses `127.0.0.1:3307`. Use the reviewed addresses for your own infrastructure. No destinations are implicitly approved, including the tool's default port 3306. Aliases, other ports and changed connection options require their own exact approval. Missing/invalid settings or an unapproved destination fail before Vault access or credential retrieval. The replay supplies only its own fixed destinations after its explicit approval flag.

When MySQL TLS is configured, proof certificate verification uses the approved proof hostname/IP, which must match a certificate SAN. `LEASE_MCP_MYSQL_SERVER_NAME` applies to the Vault plugin, not a different hostname for the Python proof. Destination approval is additional to TLS and scoped Vault permissions; it does not replace them.

## Bob skill status

The canonical skill instructions are maintained separately in
[draft collection PR #264](https://github.com/ibm-self-serve-assets/building-blocks/pull/264).
That candidate pins the published backend revision above; installing the skill
does not install this backend or approve infrastructure changes. This checkout
is not itself an installed Bob skill.

New backend changes require a new published pin and fresh skill/workflow
validation before the collection's acceptance results can apply to them.
Collection publication and permission to reuse this backend are separate
requirements; the viewing-only terms below remain unchanged.

## Validation scope

This is a prototype on the documented MySQL/Vault setup, not a load-tested or arbitrary-database system. The recorded lease-expiry readiness checks belong to the TLS/AppRole acceptance configuration; the normal replay checks overall service health. Cached responses and transactions borrowed before expiry are not forcibly cancelled.

Vets caching is enabled outside the `test` profile, with cache names under
`spring.cache`; `petclinic.vault` configures only the managed Vault pool.
The `production` profile is never activated implicitly by enabling caching:
operators must explicitly select it and satisfy its TLS/workload-authentication
requirements. Lease-traffic probes must disable caching to prove new SQL work.

## Credits

Built by **Aadhav Manimurugan** · [GitHub](https://github.com/aadhavm10) · [LinkedIn](https://www.linkedin.com/in/aadhav-/)

Based on [Spring PetClinic Microservices](https://github.com/spring-petclinic/spring-petclinic-microservices) and its configuration repository. Their Apache 2.0 licenses are kept in [the application](targets/spring-petclinic-microservices/LICENSE) and [the configuration](targets/spring-petclinic-microservices-config/LICENSE).

## License

The Leak to Lease code is shared for viewing only; no license is granted for reuse. Spring PetClinic keeps its own Apache 2.0 license.
