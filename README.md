# DSE Foundation 0.9.0

DSE seals a binary file into an encrypted local capsule. The optional PostgreSQL catalog (Atlas) records which version is current. A local operator can restore any sealed version by ID. Existing 0.1.0 capsules can be committed directly.

Version 0.3.0 adds a FastAPI service with scoped application credentials, authenticated uploads, conditional version commits, metadata reads, and verified downloads.

## Upgrade from 0.8.x

Apply migrations 009 and 010 in order once as the database administrator before starting the updated API and worker. Keep the existing catalog volume, store and keyring. On a fresh Compose volume all ten migrations run during database initialization.

```powershell
Get-Content -Raw migrations/009_discord_replicas.sql | docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U dse_owner -d dse
Get-Content -Raw migrations/010_upload_expiry.sql | docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U dse_owner -d dse
```

In Bash, use the same Compose command with `< migrations/009_discord_replicas.sql` and then with `< migrations/010_upload_expiry.sql`.

## Optional Discord replica

DSE supports one explicitly configured private channel as a fallback for small committed versions. The operator creates each copy through the CLI. DSE keeps the catalog and primary storage on your own infrastructure. Use a private text channel you administer and a dedicated Discord bot with View Channel, Send Messages, Attach Files and Read Message History. Use the [Discord application documentation](https://docs.discord.com/developers/resources/message) and review the [Developer Policy](https://support-dev.discord.com/hc/en-us/articles/8563934450327-Discord-Developer-Policy) before enabling the integration.

Merge this into the existing API configuration. Set the named environment variable from your secret store for the CLI and the API process. Replace the example IDs with the private channel ID and bot user ID.

```json
{
  "discord_replica": {
    "channel_id": "123456789012345678",
    "bot_id": "234567890123456789",
    "token_env": "DSE_DISCORD_BOT_TOKEN"
  }
}
```

Install the `api` extra on the server or the `discord` extra for CLI-only use. Use a principal with read and write access to the committed version's namespace.

```powershell
python -m dse.discord_replica --principal local-app --object $objectId --version $versionId
```

A single attachment contains an AES-256-GCM encrypted bundle. The manifest, key envelope and ciphertext chunks are all inside it. The attachment including metadata and encryption overhead can be at most 8 MiB. The catalog stores the message and attachment IDs and SHA-256. On each fallback read, DSE obtains a fresh signed attachment URL from the approved bot's message. The bot token is sent only to the Discord API. DSE checks the downloaded digest, authenticates the outer bundle and verifies the DCF content against the committed manifest before serving it. Discord can still observe when uploads occur and the attachment size.

The command records a reservation before posting and saves the Discord message ID before attempting verification. Run the same command if verification was interrupted. If the message creation response was lost before the ID was saved, locate the original bot message in the private channel and rerun with `--message-id ID`. The command checks the bot, channel and exact reserved bytes before adopting it. A pending reservation with no recoverable message requires operator review. A definite rate-limit rejection includes Discord's retry delay when available and releases the reservation.

Local copies are tried first. Removing `discord_replica` from the configuration and restarting the API disables fallback. Keep local backups and the tenant keyring. An expired permission, deleted Discord message or provider outage can make the remote copy unavailable. Primary verification and the local replica repair command remain scoped to local storage. Live Discord testing requires a permitted bot, channel and network route.

## Optional upload expiry

Set `"upload_idle_hours": 24` in the service configuration to expire abandoned OPEN upload sessions after 24 hours without a newly accepted chunk. The worker checks once per minute. The allowed range is 1 to 720 hours. The worker records EXPIRED and removes encrypted staging rows in the same transaction. READY sessions continue through publication. Repeating an expired session's creation request returns the existing receipt. Use a new idempotency key to open a fresh session. Existing sessions start their expiry clock at migration 010. Omitting this setting keeps explicit cancellation as the expiration mechanism.

## Resumable uploads

Version 0.8.0 lets a client upload fixed-size chunks in any order, reconnect, and send only missing chunks. The API acknowledges a chunk after PostgreSQL commits its authenticated ciphertext. A separate worker streams the staged chunks into a DCF capsule on the storage host. The original seal and commit routes are still available.

**Upgrade from 0.7.x.** Apply migration 008 once as the database administrator before starting the updated API and worker. Preserve the existing database volume, store and keyring. From the new release directory with Compose running:

```bash
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U dse_owner -d dse < migrations/008_uploads.sql
```

For PowerShell, use `Get-Content -Raw migrations/008_uploads.sql | docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U dse_owner -d dse`. A fresh Compose volume applies migrations 001 through 010 automatically. Run the API and `python -m dse.worker` with the same configuration, keyring and absolute storage path.

| Request | Behavior |
|---|---|
| `POST /v1/uploads?total_bytes=N` | Supply a stable UUIDv7 `Idempotency-Key`, optional hexadecimal `Upload-SHA256`, and `If-None-Match: *` for a new object. Optional `namespace` defaults to `default`. The response includes session, object and version IDs and a session URL in `Location`. |
| `POST /v1/uploads?total_bytes=N&object_id=ID` | Supply the same creation headers except use `If-Match: "parent-version-uuid"`. Publication checks the original parent even after a worker restart. |
| `GET /v1/uploads/ID` | Returns state, total bytes, chunk count, indices currently staged, attempts, error code and committed ordinal. The session belongs to the creating application principal. |
| `PUT /v1/uploads/ID/chunks/INDEX` | Send octet-stream bytes. Indices start at zero. Each chunk is exactly 4 MiB except the final chunk. Matching retries while open return 204. Conflicting bytes at an accepted index return 409. Empty objects have zero chunks. |
| `POST /v1/uploads/ID/complete` | Missing chunks return 409. A complete upload enters READY and returns 202. Poll the session for COMMITTED or FAILED. Repeating completion returns its current state. |
| `DELETE /v1/uploads/ID` | Cancels an OPEN session and releases its staging rows. Repeated cancellation is safe. |

**Try a resumable transfer.** Install the API and test extras from the setup below. Set `DSE_API_TOKEN` as in the authentication example. Generate a request key once with `python -c "from dse.dcf import uuid7; print(uuid7())"` and set `DSE_UPLOAD_KEY` to that value. Keep the key with the input file until publication succeeds. Run the following Python example again with the same file and key after an interruption.

```python
import hashlib
import os
from pathlib import Path
import httpx

source = Path("README.md")
chunk_bytes = 4 * 1024 * 1024
with source.open("rb") as stream:
    checksum = hashlib.file_digest(stream, "sha256").hexdigest()
headers = {"Authorization": "Bearer " + os.environ["DSE_API_TOKEN"]}
with httpx.Client(base_url="http://127.0.0.1:8000", headers=headers, timeout=60) as api:
    response = api.post("/v1/uploads", params={"total_bytes": source.stat().st_size},
                        headers={"Idempotency-Key": os.environ["DSE_UPLOAD_KEY"],
                                 "If-None-Match": "*", "Upload-SHA256": checksum})
    response.raise_for_status()
    url, session = response.headers["location"], response.json()
    if session["state"] == "OPEN":
        received = set(session["received"])
        with source.open("rb") as stream:
            for index in range(session["chunk_count"]):
                if index in received:
                    continue
                stream.seek(index * chunk_bytes)
                api.put(f"{url}/chunks/{index}", content=stream.read(chunk_bytes),
                        headers={"Content-Type": "application/octet-stream"}).raise_for_status()
        api.post(url + "/complete").raise_for_status()
    status = api.get(url)
    status.raise_for_status()
    print(url, status.json())
```

A COMMITTED status includes the IDs for the existing version content and verify routes. CHECKSUM_MISMATCH means the assembled bytes differed from the digest supplied at creation. VERSION_CONFLICT means another commit changed the parent. Both end the session. Use a new key for a corrected upload.

**Capacity and recovery.** The default per-upload cap is 64 MiB. Each principal can have eight OPEN or READY sessions. PostgreSQL stores encrypted staging data, so budget for active uploads, WAL and backups as well as the final filesystem copy. The service deletes staging rows on commit, cancellation or terminal failure. PostgreSQL manages space reuse through vacuum. Set the worker idle expiry above or cancel abandoned OPEN sessions explicitly. Keep the tenant keyring available throughout a session.

The worker holds a session row lock during verification and commit. Other workers skip the locked session. If the process exits, PostgreSQL rolls back and releases the lock when its connection closes. A retry can adopt a fully verified capsule whose signed manifest identifies the same session. The version, head, outbox event, session receipt and staging cleanup commit together. Recoverable storage errors back off and can be retried up to five attempts. An OS crash can leave filesystem staging directories, and a stale parent can leave a sealed candidate. The inventory command reports these for operator review.

## Repair a damaged primary

Version 0.7.0 adds on-demand primary repair from an approved, registered local replica. Apply migration 007 once to a 0.6.x catalog. Fresh volumes apply migrations 001 through 010.

```powershell
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U dse_owner -d dse -f /docker-entrypoint-initdb.d/007_repairs.sql
$repairId = & $python -c "from dse.dcf import uuid7; print(uuid7())"
& $python -m dse.repair --principal local-app --object $upload.object_id --version $upload.version_id --repair-id $repairId
```

Use the same DSE_API_CONFIG, database environment, approved replica roots and keyrings as the API. The configured identity needs read and write permission for the namespace. Keep the repair ID and reuse the identical command after interruption or a database recording failure.

Repair first verifies a replica against the committed manifest, then copies and verifies a private staging capsule. It preserves damaged files under the tenant store's .repair-{repair_id}/originals directory before replacing primary files. File replacements are atomic on the local filesystem. A process lock serializes repairs for a version and prevents concurrent reuse of a repair ID. The OS releases the lock when its owning process exits.

The journal records planned changes and completion. A retry finishes missing replacements and checks the complete primary before recording success. A completed repair ID can be replayed while the primary still verifies. If later damage occurs, use a new repair ID. Reusing an ID for another version or identity fails. A missing primary directory can be reconstructed.

The result includes PRIMARY_VERIFIED and repaired_files, counting the journal's files requiring replacement. PostgreSQL retains an idempotent repair event. A final verification failure prevents successful completion. If every approved replica is unhealthy, repair stops before replacing primary files.

Concurrent downloads can use the existing replica fallback while repair is incomplete. Object/version identity, catalog heads and ciphertext format stay stable throughout repair. Verification observations are historical records, so run verification again to obtain a new primary-health observation after repair.

Retain the evidence and journals until an operator has reviewed them. Inventory labels these directories REPAIR_EVIDENCE. Crashes can leave staging files. Evidence preservation and staging require additional disk space. Structural directory damage and symbolic links require operator intervention. This milestone exposes a local operator CLI, with automatic repair scheduling and an API repair workflow still pending. Windows power-loss durability is unqualified.

## Verified local replicas and download fallback

Version 0.6.0 adds approved local replica roots, verified ciphertext copying and API download fallback. Apply migration 006 once to a 0.5.x catalog. Fresh volumes apply migrations 001 through 010.

```powershell
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U dse_owner -d dse -f /docker-entrypoint-initdb.d/006_replicas.sql
```

Add replica_roots to the API configuration. Paths resolve relative to the configuration file, following the same rules as store and temporary.

```json
{
  "replica_roots": ["replica-disk"]
}
```

Merge that member into the existing configuration containing store, temporary and principals, then restart the API. Each root must be separate from the primary store, temporary directory and other replica roots. Put a root on a separately mounted disk when protection against primary-disk failure is needed. Two directories on one disk share that disk's failure risk.

After committing a version, copy it to an approved destination with the same application identity and environment used by the API.

```powershell
& $python -m dse.replicas --principal local-app --object $upload.object_id --version $upload.version_id --destination .dse-demo/replica-disk
```

The command requires read and write permission for the namespace. It copies the signed manifest, wrapped-key envelope and encrypted chunks. It preserves the object/version IDs, manifest bytes and ciphertext bytes. The development keyring is excluded. Copies are staged, verified in full, flushed, then published and registered in PostgreSQL.

Repeating the command verifies the existing destination and refreshes its registration. An unhealthy existing destination is rejected. If publication succeeded but database registration failed, retrying verifies and registers the published copy. Interruption can leave a .replica-stage- directory, which inventory reports as staging.

Downloads first try the catalog's primary placement on this server, then registered replicas under currently approved roots. Every candidate is checked against the catalog manifest digest, signature and authenticated ciphertext before plaintext is served. Removing a root from replica_roots and restarting the API excludes it from fallback even if the database registration exists. Registering a path in PostgreSQL alone does not approve that filesystem location.

Primary verification and reconciliation continue reporting primary health. A working fallback copy does not turn a missing primary into VERIFIED. Replica health scheduling, external storage adapters and independent-host replication are later work. On-demand primary repair is available through the operator CLI. Replica roots use the same server-held keys and host permissions as the primary store.

## Verify and reconcile local storage

Version 0.5.0 adds on-demand reconciliation and persisted verification evidence. Apply migration 005 once to a 0.4.x catalog. Fresh Compose volumes apply migrations 001 through 010.

```powershell
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U dse_owner -d dse -f /docker-entrypoint-initdb.d/005_verification.sql
```

Using the API configuration and database environment described below, check committed versions accessible to one configured application identity.

```powershell
& $python -m dse.reconcile --principal local-app --max-versions 1000 --inventory
```

The command emits newline-delimited JSON. Each committed version produces a verification observation, persisted in dse.verification_events. The final scan summary gives the checked count and a cursor. When truncated is true, continue with --after-object and --after-version from that summary. The page order uses the object/version UUID pair. Only namespaces permitted for read access are selected.

| State | Observation |
|---|---|
| VERIFIED | Local signature, catalog manifest digest, ciphertext hashes and AEAD checks passed |
| MISSING | A required manifest, envelope or ciphertext file was absent |
| CORRUPT | The capsule failed parsing, signature, catalog-digest or cryptographic checks |
| UNAVAILABLE | The catalog placement belongs to another storage root, or local I/O failed |

The CLI returns 0 when all checked committed versions verify, 2 when any checked committed version is unhealthy, and 1 when configuration, permissions or catalog access prevents completion. A truncated scan only describes the checked portion. Store observations and cursors when running successive batches.

The optional inventory inspects up to 1000 entries in the tenant's local store. STAGING_DIRECTORY identifies a staging directory that may still be active. UNCOMMITTED_AT_CHECK identifies a signed candidate with no catalog commit at lookup time. UNRECOGNIZED_DIRECTORY identifies a directory whose identity could not be verified. These findings are advisory and do not change the CLI's health exit code. The inventory summary reports truncation.

Use the authenticated API to verify one committed version.

```powershell
$check = Invoke-RestMethod "$versionUrl/verify" -Method Post -Headers $auth
$check
```

This endpoint requires read permission for the version's namespace and uses the API transfer limit. It returns HTTP 200 with the observation state, including MISSING or CORRUPT, plus an event ID. An unknown version returns 404. Failure to record the observation returns a storage error.

Reconciliation preserves payloads, version heads and queued operations. It records observations and leaves repair decisions to the operator. The observations reflect the files and configured keys at check time. Concurrent commits can appear in a later scan. Full re-scans are needed to cover versions committed behind a prior cursor. There is no automatic deletion, replica repair or recurring verification scheduler in this milestone.

## Durable commit operations

Version 0.4.0 adds a PostgreSQL commit queue, expiring worker leases, bounded retries, operation status and a transactional event outbox. Existing 0.3.x databases need migrations 004 through 010 once in numerical order.

```powershell
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U dse_owner -d dse -f /docker-entrypoint-initdb.d/004_operations.sql
```

After sealing an upload through the API, enqueue its commit using a UUIDv7 Idempotency-Key and the original version precondition. These variables use the upload and authentication examples in the API section below.

```powershell
$jobHeaders = $auth.Clone()
$jobHeaders['Idempotency-Key'] = & $python -c "from dse.dcf import uuid7; print(uuid7())"
$jobHeaders['If-None-Match'] = '*'
$operation = Invoke-RestMethod "$versionUrl/commit-operations" -Method Post -Headers $jobHeaders
$status = Invoke-RestMethod "$base/v1/operations/$($operation.operation_id)" -Headers $auth
$status
```

Keep the Idempotency-Key with the sealed object/version IDs and precondition. Repeating an identical enqueue returns the same operation ID. Reusing that key with different inputs returns HTTP 409. For an update, replace If-None-Match with If-Match containing the quoted parent version UUID.

In a separate terminal, configure the same DSE_API_CONFIG, PostgreSQL connection environment and keyrings as the API, then start the worker.

```powershell
& $python -m dse.worker
# Alternatively, process at most one eligible operation and exit.
& $python -m dse.worker --once
```

Poll GET /v1/operations/{operation_id} until state is SUCCEEDED or FAILED. The response includes attempts, a stable error_code and, on success, the object/version/ordinal result. An operation belongs to its submitting principal. Another application identity cannot query it, including another identity in the same tenant.

Workers claim operations with PostgreSQL row locking. The default lease is 300 seconds, configurable with --lease-seconds between 5 and 3600. A stopped worker's operation becomes claimable after that lease expires. The current lease token is checked again inside the publication transaction. A stale worker cannot publish or change another worker's result.

Version publication, operation success and the version.committed outbox event commit together. If the connection drops before COMMIT, they roll back together. If the transaction committed and the response was lost, the persisted operation result is available when the client polls. Independent workers can claim different jobs. Each worker handles one job at a time and cycles through the configured principals.

Transient storage/database failures retry with exponential backoff and a maximum of five claims. Permanent errors include POLICY_DENIED, VERSION_CONFLICT, CAPSULE_MISSING and INTEGRITY_FAILURE. An exhausted operation becomes FAILED with RETRY_EXHAUSTED. Failed operations retain their records. Submitting a new operation key creates a new attempt at the requested action.

The worker reloads configuration between polling passes and checks current write/namespace permission before publication. Keep API and worker permissions synchronized when revoking credentials. Removing an identity entirely leaves its queued work unclaimed until an operator restores or handles that identity.

The outbox records new version commits after migration 004, including synchronous CLI/API commits. Historical versions receive no backfill. External event delivery and consumer checkpoints are a later milestone.

This queue commits already sealed local capsules. The upload-session workflow above also covers interrupted chunk reception and finalization. Keep workers on the same storage host with the same absolute ciphertext path as the API. Set the lease long enough for full capsule verification on that host.

## Run the authenticated local API

Complete the keyring and PostgreSQL provisioning steps below first. A fresh database applies migrations 001 through 010. For an existing database, apply each missing migration once in numerical order.

```powershell
$python = '.\.venv\Scripts\python.exe'
& $python -m pip install -e ".[api,test]"
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U dse_owner -d dse -f /docker-entrypoint-initdb.d/003_reads.sql
```

Skip the migration command when a fresh volume already applied 003. Use your existing provisioned keyring and PostgreSQL login. Generate a random application token and save its digest in the server configuration.

```powershell
$credential = & $python -c "import secrets,hashlib,json; t=secrets.token_urlsafe(32); print(json.dumps(dict(token=t,token_sha256=hashlib.sha256(t.encode()).hexdigest())))" | ConvertFrom-Json
$apiConfig = @{
    store = 'api-objects'
    temporary = 'api-temporary'
    max_upload_bytes = 67108864
    max_active_transfers = 2
    principals = @(@{
        id = 'local-app'
        token_sha256 = $credential.token_sha256
        keyring = 'developer.keys'
        database_env = 'DSE_LOCAL_DSN'
        actions = @('read', 'write')
        namespaces = @('default')
    })
}
$apiConfig | ConvertTo-Json -Depth 5 | Set-Content .dse-demo/api.json -Encoding utf8NoBOM
$env:DSE_LOCAL_DSN = 'host=127.0.0.1 port=55432 dbname=dse user=dse_local'
$env:DSE_API_CONFIG = (Resolve-Path .dse-demo/api.json).Path
# Supply this login's password using PGPASSWORD or a protected libpq password file.
& $python -m uvicorn dse.api:create_app --factory --host 127.0.0.1 --port 8000 --workers 1
```

Use PowerShell 7 for the utf8NoBOM encoding above. Paths in api.json resolve relative to the configuration file. Preserve the token in a password manager for the client. The server stores its SHA-256 digest. Each principal has explicit actions and namespaces. Missing permissions deny access. Removing a credential from the configuration and restarting the service revokes it. Give every additional tenant its own keyring and provisioned PostgreSQL login, referenced through its own environment variable. Readiness authenticates and validates the configured database binding.

Run requests from another PowerShell session with the application token available as DSE_API_TOKEN.

```powershell
$base = 'http://127.0.0.1:8000'
$auth = @{ Authorization = "Bearer $env:DSE_API_TOKEN" }
$upload = Invoke-RestMethod "$base/v1/objects?namespace=default" -Method Post -Headers $auth -ContentType 'application/octet-stream' -InFile README.md
$versionUrl = "$base/v1/objects/$($upload.object_id)/versions/$($upload.version_id)"
$commitHeaders = $auth.Clone()
$commitHeaders['If-None-Match'] = '*'
$receipt = Invoke-RestMethod "$versionUrl/commit" -Method Post -Headers $commitHeaders
$meta = Invoke-RestMethod "$base/v1/objects/$($upload.object_id)" -Headers $auth
Invoke-WebRequest "$versionUrl/content" -Headers $auth -OutFile .dse-demo/api-restored.md
(Get-FileHash README.md).Hash -eq (Get-FileHash .dse-demo/api-restored.md).Hash
```

The upload response has state SEALED. Persist its object_id and version_id before committing. The synchronous commit response has state COMMITTED and a strong ETag containing the version UUID. Repeat the identical commit and precondition after a lost response to receive the original ordinal. A new POST upload creates another sealed object. For resumable transfers, use the upload-session routes above.

For an update, PUT raw bytes to /v1/objects/{object_id}. Then commit the returned candidate using If-Match set to the previous quoted version UUID. Two candidates using the same parent produce one successful commit and one HTTP 412. A missing precondition returns 428. A download can only resolve a committed version through the authenticated tenant's catalog binding. Ciphertext and the signed manifest are verified before serving plaintext. Corruption returns a storage error.

| Method | Path | Result |
|---|---|---|
| POST | /v1/objects?namespace=default | Seal a new object |
| PUT | /v1/objects/{object_id} | Seal an update candidate |
| POST | /v1/objects/{object_id}/versions/{version_id}/commit | Conditionally publish a sealed version |
| POST | /v1/objects/{object_id}/versions/{version_id}/commit-operations | Queue an idempotent durable commit |
| GET | /v1/operations/{operation_id} | Poll an owned operation |
| GET | /v1/objects/{object_id} | Current metadata and ETag |
| GET | /v1/objects/{object_id}/versions/{version_id}/content | Verified content |
| POST | /v1/objects/{object_id}/versions/{version_id}/verify | Persist a verification observation |
| GET | /health/live | Public liveness |
| GET | /health/ready | Authenticated database binding check |
| GET | /docs | OpenAPI documentation |

The service uses a new store with tenant subdirectories. Keep its private temporary directory on encrypted local storage with restrictive OS permissions. Uploads and downloads spool plaintext there and clean up after normal completion or handled failures. Abrupt termination can leave temporary files. Windows directories inherit ACLs. Configure the parent directory's ACLs for the service account before use.

This milestone uses bootstrap application credentials and server-held development keyrings. OIDC, OPA, capability tickets, managed keys, background reconciliation, and the full single-request upload contract remain on the roadmap. Run one API worker so the configured transfer limit applies to the instance. Keep the loopback binding for local use. Remote access requires HTTPS and proxy request-body, timeout, and connection limits. Downloads verify a complete version before serving it, so latency and temporary disk use grow with object size.

## Run the first round trip on Windows

Use Python 3.12 or newer. Run the following in PowerShell from the directory containing this README. Install Node.js 22 or newer to run the independent manifest test. Docker is optional for the capsule workflow.

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e .
$python = '.\.venv\Scripts\python.exe'
New-Item -ItemType Directory -Path .dse-demo -Force | Out-Null
$key = '.dse-demo\developer.keys'
$store = '.dse-demo\objects'
& $python -m dse --keyring $key init
$sealed = & $python -m dse --keyring $key seal README.md --store $store | ConvertFrom-Json
& $python -m dse --keyring $key verify --store $store --object $sealed.object_id --version $sealed.version_id
& $python -m dse --keyring $key restore .dse-demo\restored.md --store $store --object $sealed.object_id --version $sealed.version_id
(Get-FileHash README.md).Hash -eq (Get-FileHash .dse-demo\restored.md).Hash
```

The last line should print `True`. Run `init` once per keyring. To seal a second version, supply the existing ID with `seal <file> --store $store --object $sealed.object_id`. Save both returned IDs. Restore takes an explicit version and a fresh destination filename. The keyring contains the signing key and the key that unwraps version encryption keys. Use a private OS account directory, keep the keys outside the ciphertext store, and make a separate protected backup before relying on recovery. Losing the keyring makes encrypted files unrecoverable. Windows uses inherited directory ACLs.

## Verify development changes

```powershell
& $python -m unittest discover -s tests -v
```

Tests exercise fresh CLI processes, zero-length and multi-chunk inputs, immutable versions, signature checks, wrong keys, corruption, failure before publication, and preserving an existing output. Node independently serializes the unsigned manifest and verifies the Ed25519 signature. With Node missing, unittest reports that check as skipped.

## Start the PostgreSQL development catalog

Use Docker Desktop in Linux-container mode. On a fresh volume Compose applies migrations 001 through 010. It binds PostgreSQL to loopback port 55432. Set DSE_PG_PORT before startup to select another port and use that port in PGPORT below.

```powershell
$env:DSE_PG_PASSWORD = [System.Net.NetworkCredential]::new('', (Read-Host 'Development database password' -AsSecureString)).Password
docker compose up -d --wait postgres
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U dse_owner -d dse -f /checks/catalog.sql
```

For an existing 0.1.0 volume, use the original DSE_PG_PASSWORD, then apply migration 002 **once** after startup. PostgreSQL only runs its initialization scripts when the volume is new.

```powershell
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U dse_owner -d dse -f /docker-entrypoint-initdb.d/002_commit.sql
```

The catalog check above rolls back its changes. It exercises read filtering, cross-tenant write rejection, and historical version privileges.

## Commit a sealed version to Atlas

Run the local round trip above first, or use your existing keyring, store and IDs. Install the database driver. Provision a dedicated PostgreSQL login, binding it to the keyring's public tenant and signer IDs. Run the provisioning script once per new login. The password prompt sets its password without placing it in SQL history.

```powershell
& $python -m pip install -e ".[catalog]"
$identity = & $python -m dse --keyring $key identity | ConvertFrom-Json
docker compose exec -T postgres psql -X -U dse_owner -d dse -v login=dse_local -v "tenant=$($identity.tenant)" -v "signer=$($identity.signer_id)" -f /checks/provision_client.psql
docker compose exec postgres psql -X -U dse_owner -d dse -c '\password dse_local'
$env:PGHOST = '127.0.0.1'
$env:PGPORT = '55432'
$env:PGDATABASE = 'dse'
$env:PGUSER = 'dse_local'
$env:PGPASSWORD = [System.Net.NetworkCredential]::new('', (Read-Host 'dse_local password' -AsSecureString)).Password
$target = @('--store', $store, '--object', $sealed.object_id, '--version', $sealed.version_id)
& $python -m dse --keyring $key commit @target --expect none
& $python -m dse --keyring $key head --object $sealed.object_id
```

`commit` verifies the local manifest, wrapped key, and ciphertext before opening the database transaction. The first commit returns ordinal 1. For an update, read the current head, seal the edited file with the same object ID and namespace, then commit the new version with the observed head as `--expect`. A stale writer exits with code 3. Inspect the winning version before deciding whether to resubmit your own change.

Keep the seal result before starting a commit. After interruption, repeat the **same** commit command with the original parent and store. An exact replay returns the original ordinal even after a later update. One transaction writes the version, commit event and local placement, then advances the head. Losing candidates stay on disk and can still be restored by ID. If sealing stopped before the CLI printed the IDs, a fully published version directory contains them in its manifest. A directory starting with `.stage-` is incomplete.

This release assumes one trusted storage host and a stable absolute store path. PostgreSQL authenticates the login, binds it to a tenant, and allows the client role to execute only the catalog functions. The trusted CLI verifies capsule signatures and bytes. A holder of the database credentials can invoke the functions directly and supply its own metadata for that tenant. Restrict those credentials to the operator. Retire its binding before dropping or reusing a login name. Back up both the store and the keyring separately from the catalog.

## Run PostgreSQL acceptance tests

Use a disposable, migrated database and its provisioning administrator. The test creates a temporary login and a uniquely named tenant, then retains the test tenant and its committed records for inspection. These settings use the Compose instance above.

```powershell
$env:DSE_TEST_ADMIN_DSN = "host=127.0.0.1 port=55432 dbname=dse user=dse_owner"
$env:PGPASSWORD = $env:DSE_PG_PASSWORD
try {
    & $python -m unittest discover -s tests -v
} finally {
    Remove-Item Env:DSE_TEST_ADMIN_DSN, Env:PGPASSWORD -ErrorAction SilentlyContinue
}
docker compose stop
```

The tests disconnect a writer before COMMIT, race two CLI writers against the same parent, replay an older request, and check the committed row counts and final head. With the api/test extras installed, they also exercise authenticated API transfers, namespace permissions, cross-tenant denial, upload limits and corruption handling against PostgreSQL. Running the default suite without DSE_TEST_ADMIN_DSN skips the live database tests.

Version 0.2.1 was verified on Windows against an isolated PostgreSQL 18.1 instance. Both migrations and the catalog isolation SQL completed successfully. The full 16-test suite completed with the live acceptance test enabled. This verification used portable PostgreSQL. The Compose configuration uses PostgreSQL 18.7 and its container execution remains unverified here.

Version 0.3.0 passed all 21 tests on Windows with PostgreSQL 18.1, FastAPI 0.165.0, Starlette 1.10.0 and Uvicorn 0.54.0. This included migration 003, the existing CLI concurrency/retry checks, the authenticated API workflow against real PostgreSQL, and a download through a Uvicorn server started from the environment-configured app factory. The API suite also checks cross-tenant denial, read-only permissions, namespace denial, streamed upload limits, corruption, stale commits and plaintext cleanup after a failed response send. Docker Compose configuration validated, and container execution is pending.

Version 0.4.0 passed all 25 tests against PostgreSQL 18.1 on Windows after applying migration 004 to the existing 0.3.0 catalog. The new cases cover durable request replay after recreating the API, execution through the worker CLI, competing lease claims, transient retry scheduling, permission revocation, corruption, retry exhaustion, stale-worker fencing, and rollback of a completion transaction before COMMIT. Recovery tests check that the outbox contains exactly one event for the recovered version. Lease expiry is advanced through the disposable test administrator to keep the suite fast.

Version 0.5.0 passed all 28 tests against PostgreSQL 18.1 on Windows after applying migration 005 to the existing 0.4.0 catalog. Tests exercised the reconciliation CLI, persisted health observations, missing and corrupt chunks, detection of another storage root, pagination, namespace filtering, preservation of uncommitted candidates and active staging files, and the authenticated verify endpoint including cross-tenant denial. Compose configuration validated. Container execution is pending.

The live test removes its temporary login binding before dropping the login. Its uniquely named tenant and committed records remain available for inspection in the disposable test database.

## Storage and format

- `dse/dcf.py` defines UUIDv7 IDs, canonical serialization, SHA-256 Merkle computation and chunk authentication data. The local canonical profile permits ASCII member names, Unicode string values, arrays, objects and safe integers. The machine-readable profile is in `schemas/dcf-1-local.schema.json`.
- `dse/capsule.py` processes 4 MiB plaintext chunks under a fresh per-version AES-256-GCM key. A nonce combines a fresh 4-byte prefix and an 8-byte big-endian index. AAD binds the tenant, logical object, version, index, plaintext size and compression profile. All UUIDs use their 16-byte network representation. This milestone uses the uncompressed profile.
- `dse/local.py` writes ciphertext and rereads it to confirm the SHA-256 digest. Each Merkle leaf hashes byte 0x00, the 8-byte index and the binary ciphertext digest. Each parent hashes byte 0x01 and its two children. An odd last node carries to the next level. The empty root hashes zero bytes.
- Each version directory contains a signed manifest, a wrapped-key envelope, and ciphertext chunks. The manifest embeds no storage paths. The development envelope uses AES key wrap. A keyring is the local root of trust. The default limit is 4,096 chunks (16 GiB); tests cover up to 8 MiB plus 13 bytes.
- Sealing publishes a completed staging directory by same-volume rename. Restore writes plaintext to a temporary file in the destination directory, verifies all chunks, and publishes only upon success. Use a private restore directory. An abrupt process kill can leave a staging directory or a temporary plaintext file. The current release has no startup reconciliation. POSIX restore requires a filesystem supporting hard links. Directory fsync runs on POSIX; Windows power-loss durability has not been qualified.

Managed keys, identity federation, automatic filesystem cleanup and replica repair, and additional storage providers are future milestones.

Version 0.6.0 passed all 32 tests on Linux against PostgreSQL 18.6, including a fresh application of migrations 001 through 006. Replica tests covered byte-identical copying, CLI configuration, repeated registration, interrupted copying, retry after catalog registration failure, removal of approved roots, read-only permission denial, and API download fallback after primary loss. Damaged replicas produced a storage error. The test database was stopped after verification. Container execution and this release on Windows remain unverified.

Version 0.7.0 passed 37 tests on Linux against PostgreSQL 18.6, including fresh migrations 001 through 007, repair interruption/resumption, evidence preservation, concurrent API downloads during repair, complete-primary reconstruction, permission denial, lock contention, and retry after a database audit failure. Windows and Docker execution remain unverified.

Version 0.8.0 passed 48 tests on Linux with PostgreSQL 18.6. Tests cover interrupted HTTP bodies over loopback, restart after a worker process exits before database commit, competing writers, duplicate and conflicting chunks, optional whole-file SHA-256, revoked permission, stale parents, cancellation, bounds, corruption, and cleanup failure. Migration 008 also retained both existing versions in a populated 0.7 test catalog. Windows and Docker execution of this release remain unverified.

Version 0.9.0 passed 58 tests on Linux with PostgreSQL 18.6. The suite exercised Discord transport with a simulated API and CDN and restored a version through the normal download route after local loss. It also covered corrupt attachment rejection, a lost create response, concurrent operator requests, rate-limit rejection, and expiry through the worker. The upgrade retained committed versions and an open upload with staged ciphertext. Live Discord, Windows and Docker execution need separate verification.
