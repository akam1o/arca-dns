# API Reference (Controller)

English | [日本語](api.ja.md)

The source of truth for the Controller API is `api/openapi.yaml` (OpenAPI 3.0). This document is a practical, human-friendly guide with common workflows and HTTP details.

## Base URL

- API base: `http://<controller-host>:8080/api/v1`; unauthenticated health/readiness/status endpoints are on `http://<controller-host>:8080`
- Observability base: `http://<controller-host>:9053` for Prometheus metrics and historical health/readiness/status aliases. Metrics require `Authorization: Bearer <observability.auth_token>` when `observability.auth_token` is configured.

## Authentication

If API auth is enabled in the controller config, include an API key header on *protected* endpoints:

```http
X-API-Key: <api-key>
```

API keys must be assigned explicit roles with `api.auth.api_key_roles`. `admin` keys can access the management API; `agent` keys can list zone summaries, read signed artifacts and optionally report their own status. `api.auth.allow_implicit_admin_roles` exists only for legacy migration from configs that omitted roles.

Health/readiness/status endpoints (`/health`, `/ready`, `/status`) do not require auth. Health/readiness/status are served on the API listener. Metrics are served on the observability listener and require `Authorization: Bearer <observability.auth_token>` when `observability.auth_token` is configured.

## Node inventory (opt-in)

Enable authentication and configure `api.nodes` as in the controller example.
Each entry needs a unique `id`, a `site`, and a dedicated `principal` matching
an agent-role API key name. IDs and sites match `^[a-z0-9][a-z0-9_-]{0,62}$`.
Labels are optional. On the agent set `controller.node_id` and the corresponding
`controller.api_key`. Use HTTPS or a trusted loopback tunnel.

- `PUT /nodes/:id/status` accepts only the assigned agent key (204). Reports
  run every 10 seconds independently of synchronization. Failed samples are discarded.
- `GET /nodes` requires admin. `state` is `unknown` until first receipt, `recent`
  for 30 seconds, then `stale`. The last report remains visible. Treat stale values
  as historical. `report.is_stale` describes the agent's sync freshness separately.
  Inspect `last_health_check` for the age of the sampled health results.
- Reports are self-reported. When `api.assignment_dir` is set, reports are
  persisted under `.nodes` in that directory so controllers sharing it agree
  on reports and preserve previous observations across failover. Without that
  directory they are process-local and a controller restart resets them.
  Configuration retains identities. No routing decision uses reports.
  `data_valid` and `bgp_announced` can be null when unavailable. SOA serials and
  prefix maps are omitted independently above 128 entries. The zone count includes
  tracked zones with failures. See OpenAPI for all fields.

### Site assignments

By default agents sync all zones. Enabling `api.assignment_dir` switches **all
agent credentials** to site-based access. Legacy agents lose list access (403)
and can eventually withdraw routes. Upgrade binaries first, provision authenticated
nodes and plan the switch within your offline budget. Use HTTPS or protected
loopback transport and a dedicated, backed-up directory. Controllers sharing the
directory serialize updates with file locks and reload assignments on read:

```sh
install -d -m 0700 -o arca-dns -g arca-dns /var/lib/arca-dns/assignments
```

Set `api.assignment_dir` to this path and restart. Initialize every configured
site with its complete set, including explicit removals for previously managed
zones. Use a private admin header file and a `BASE` URL ending in `/api/v1`.

```sh
url="$BASE/sites/east/assignment"
curl -fsSi -X PUT -H @/root/admin.hdr -H 'If-None-Match: *' \
  -H 'Content-Type: application/json' -d '{"zones":["example.org."],"remove":[]}' "$url"
curl -fsSi -H @/root/admin.hdr "$url"
```

Set each agent's `controller.site` to its configured site alongside `node_id`.
Require `sync.verify_checksums`, `sync.verify_signatures` and a matching signing
key; keep `controller.allow_plaintext_api_key` false. Restart one agent at a time.
Old global checkpoints cannot bootstrap site mode. Verify a recent `/nodes`
report with matching `report.assignment_revision`, expected SOAs and routes.
The revision identifies the last completed zone reconciliation, not a pinned
version of zone contents. Assigned sites fetch the published data unless
selected for a [record rollout](#record-rollouts).

For updates replace `If-None-Match: *` with `If-Match: "REVISION"` using the
current quoted ETag (412 on mismatch). Both arrays are required; use unique
lowercase absolute names. Move a name from `zones` to `remove` to stop serving
it (409 for omission). Removals persist until reassignment, even if omitted in
later requests. The stored JSON is limited to 1 MiB. Use only the API to edit it.
Unassign everywhere and verify convergence before deleting a source zone.
Agents reject incomplete plans, defer deletions on download failures and
recheck the revision before removal. Updates across sites are independent.
Disconnected nodes may continue serving their last verified data within the
offline window. Keep identical coverage on sites advertising a shared Anycast
address; test partial assignments on isolated paths.

### Record rollouts

With site assignments and controller signing enabled, an admin can stage one
record batch at a time globally across controllers sharing `api.assignment_dir`.
Use synchronized clocks and a canary site with at most 128 assigned zones. Enable a positive
`sync.max_offline_duration` so each agent reports data validity and its deadline.
Use `BASE` and the private header file above. Read the current zone ETag first.

```sh
zone="$BASE/zones/example.org."
curl -fsSi -H @/root/admin.hdr "$zone"
# Set PUBLISHED to the returned version without quotes.
curl -fsSi -H @/root/admin.hdr -H "If-Match: \"$PUBLISHED\"" \
  -H 'Content-Type: application/json' \
  -d '{"site":"east","changes":{"create":[{"name":"stage","type":"A","ttl":60,"value":"192.0.2.81"}]}}' \
  "$zone/rollout"
curl -fsSi -H @/root/admin.hdr "$zone/rollout"
```

`changes` uses the record batch format (1–1000 operations). Only agents at
the chosen site receive the signed candidate. Other sites and admin reads
retain the published zone. Ordinary writes to that zone and changes to the
canary assignment are blocked. Keep the test site isolated or withdraw its
routes first if different answers on the same Anycast address are unsafe.
Check DNS directly at both sites. `ready` checks agent reports, not record
semantics, external forwarding or resolver caches.

Each canary node must report the candidate serial and matching assignment
twice within 30 seconds, with healthy DNS, successful sync and valid data.
The second health check must follow receipt of the first report. With shared
`api.assignment_dir`, observations are persisted and survive controller
failover; without it a restart resets observations. Promotion is manual and
rechecks readiness (409 if blocked). Set `CANDIDATE` to the rollout version
without quotes and choose one action:

```sh
action=promote  # or rollback, even when the canary is unreachable
curl -fsSi -X POST -H @/root/admin.hdr -H "If-Match: \"$CANDIDATE\"" \
  "$zone/rollout/$action"
```

Both actions sign a new published version above the candidate serial.
Rollback restores the original records during staging. After promotion use a
new change to reverse the update. Verify the resulting serial and DNS at each
site; disconnected sites converge after reconnect. A stale candidate ETag
returns 412. Protect and back up `api.assignment_dir/.rollout` (32 MiB limit)
and `.nodes` with the backend. Avoid key rotation and out-of-band writes during staging.
Candidates are not automatically re-signed; finish before `expires` or roll
back. After a publication error inspect the published version and rollout
before retrying. An already advanced serial can return 409 on cleanup.

### Node maintenance (opt-in)

Use one agent per ID. Configure node reporting first.
Use HTTPS or a secured loopback tunnel; keep `allow_plaintext_api_key: false`.
The policy is delivered in `X-Arca-Node-Policy` on successful status responses.
Preserve this header at reverse proxies. Controllers sharing `api.maintenance_dir`
serialize writes with a file lock and read the latest policy on each request.
Protect both persistent directories from untrusted writers and use separate
paths even on a shared host.

1. On the controller, run `install -d -m 0700 -o arca-dns -g arca-dns /var/lib/arca-dns/maintenance`,
   set `api.maintenance_dir` to that directory and restart the controller.
2. Initialize each node with `enabled:false` using the request below. On each
   routing-enabled agent run `install -d -m 0700 /var/lib/arca-agent-maintenance`,
   set `controller.maintenance_dir` to this path and restart one agent at a time.
   A missing local policy blocks advertisements until the first valid instruction.
   Invalid local files fail startup after withdrawal. Check recovery before
   updating another node.
3. Verify another site can serve the traffic. Use an admin header file readable
   only by the operator. Set `BASE` to the controller URL including `/api/v1`.

```sh
curl -fsS -X PUT -H @/root/admin.hdr -H 'Content-Type: application/json' \
  -d '{"enabled":true}' "$BASE/nodes/dns-01/maintenance"
curl -fsS -H @/root/admin.hdr "$BASE/nodes"
```

HTTP 202 records intent. Wait for `requested_policy` to match the returned
revision and `maintenance_confirmed:true`, then verify withdrawal at the peer.
Confirmation requires a recent matching agent acknowledgement and withdrawn
route state. It reflects agent observations, not external forwarding. No
automatic last-site protection is provided. Identical PUTs retain the revision.
Delivery and acknowledgement normally take two 10-second reporting cycles.
Disconnected agents keep their last persisted policy, including across restarts.
DNS checks and sync continue during maintenance. Use `enabled:false` to resume
normal routing after fresh checks and recovery thresholds. Confirm `applied_policy`
matches and check the expected prefixes. Back up both stores; do not point
controllers behind a load balancer at independent stores.

### Controller high availability

Run two or more controllers with identical configuration and keys against
shared persistent storage:

- A shared database backend (`postgres`, `mysql` or `etcd`). SQLite files are
  not a shared multi-writer database. Backend compare-and-swap keeps one
  authoritative zone result when controllers race; SOA serials never regress.
- Shared `storage.artifact_directory` and `dnssec.key_directory` on a
  filesystem supporting advisory locks. Per-zone file locks serialize signing,
  artifact publication, pruning and key generation across controllers.
  Provision the DNSSEC master key before starting both controllers (or provide
  the same `ARCA_DNS_MASTER_KEY` value); do not rely on concurrent auto-generation.
- Shared `api.assignment_dir` and `api.maintenance_dir` when enabled. They hold
  assignments, `.rollout`, `.nodes` node reports and maintenance policies with
  file-locked read-modify-write operations. On NFS mounts use
  `lookupcache=none,actimeo=0` (or an equivalent setting) so state written by
  one controller is immediately visible to the other.
- Synchronized clocks and the same API keys, artifact signature key and DNSSEC
  configuration. Place a load balancer or reverse proxy in front of the
  controllers; any controller can serve zone, artifact, assignment, rollout and
  status requests.

The DNSSEC freshness scheduler uses `<dnssec.key_directory>/.scheduler-leader.lock`.
Only the leader runs scheduled re-signing; a standby acquires the lock and runs
the scheduler after the leader exits or its process dies. A failed signing
attempt leaves no published zone change, and a failed zone update removes its
uncommitted artifact. Rollout promotion and cleanup are serialized through
`.rollout.lock`, so a failover does not apply a second mutation or lose the
staged candidate.

## Data Model (Zone)

`Zone` JSON fields (see `pkg/model/zone.go`):

- `name` (string): zone FQDN (typically ends with a trailing dot, e.g. `example.com.`).
- `version` (string): unique version identifier (format `v{ULID}`), also used as `ETag`.
- `soa` (object): SOA fields (`mname`, `rname`, `serial`, `refresh`, `retry`, `expire`, `minimum`).
- `records` (array): resource records; each record has `name`, `type`, `ttl`, `value` (`id`/`priority` may appear depending on backend/type).
- `dnssec` (object, optional): DNSSEC configuration and signature expiration (when enabled).
- `created_at`, `updated_at` (RFC3339 timestamps).

Supported record types include: `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `PTR`, `SRV`, `CAA`.

## Error Response Format

Most API errors are returned as JSON:

```json
{
  "code": "INVALID_INPUT",
  "message": "Zone validation failed",
  "details": { "zone": "example.com." }
}
```

Error `code` values are defined in `pkg/model/errors.go` (e.g. `NOT_FOUND`, `ALREADY_EXISTS`, `INVALID_INPUT`, `CONFLICT`, `UNAUTHORIZED`, `RATE_LIMIT_EXCEEDED`).

## Concurrency Control (ETag / If-Match)

- Successful `POST /zones`, `GET /zones/:name`, and `PUT /zones/:name` return a zone resource `ETag` (`ETag: "<zone.version>"`).
- `PUT /zones/:name` and `DELETE /zones/:name` require `If-Match` with the zone resource ETag; if the zone was updated concurrently, the API returns `409 Conflict`.
- `GET /zones/:name` supports `If-None-Match` with the zone resource ETag and returns `304 Not Modified` when unchanged.

For signed artifacts:
- `GET /zones/:name/signed` and `GET /zones/:name/signed/metadata` return a signed artifact `ETag`, not the zone resource ETag.
- The signed artifact `ETag` is the full SHA256 (hex) of the signed zone file body, quoted as an HTTP ETag.
- Send the signed artifact ETag in `If-None-Match` for signed artifact conditional requests.
- `X-Zone-Hash` is the same SHA256 value without quotes.
- `X-Zone-Hash8` is the first 8 characters of `X-Zone-Hash` (short form).
- Quoted or unquoted ETag values are accepted in conditional request headers.

## Endpoints

### Health / Status / Metrics

- API listener (`:8080`): `GET /health`, `GET /ready`, and `GET /status` do not require auth.
- Observability listener (`:9053`): `GET /metrics` requires `Authorization: Bearer <observability.auth_token>` when `observability.auth_token` is configured.
- The observability listener also keeps historical `/health`, `/ready`, `/status`, and `/api/v1/*` aliases for compatibility. The health/readiness/status aliases do not require auth; metrics aliases follow the same observability token behavior.

### Zones (JSON mode)

- `GET /zones?limit=<n>&offset=<n>`: list zones (paginated). Add `fields=summary` to return only `name` and `version`.
- `POST /zones`: create a zone
- `GET /zones/:name`: get a zone
- `PUT /zones/:name`: update a zone (requires `If-Match`)
- `DELETE /zones/:name`: delete a zone (requires `If-Match`)

Notes:
- `PUT` requires the JSON body `name` to match the `:name` path parameter.
- When DNSSEC is enabled on the controller, create/update signs the zone synchronously before the backend write. If signing fails, the request fails with `500 Failed to sign zone` and the zone is not saved.

#### Record Operations (How to “hit” records)

Record changes are managed through record-specific endpoints. `PUT /zones/:name` updates SOA metadata and preserves existing records.

Endpoints:

- `GET /zones/:name/records`: list records for a zone
- `POST /zones/:name/records`: create a record
- `POST /zones/:name/records/batch`: apply multiple create/update/delete operations atomically
- `PUT /zones/:name/records/:id`: replace a record
- `DELETE /zones/:name/records/:id`: delete a record

Mutating record requests require `If-Match` with the current zone `ETag`; this uses the same optimistic locking model as zone updates.
The batch endpoint applies deletes first, then updates, then creates, and persists the zone only after the final record set validates.

Record fields:

- `name` (string): record name, relative to the zone origin (examples: `"@"`, `"www"`, `"mail.sub"`). The API currently checks only “non-empty”; keep it DNS-like.
- `type` (string): one of the supported types (see below).
- `ttl` (number): must be `> 0` and `<= 2147483647`.
- `value` (string): format depends on `type` (validated; see below).
- `id` (string, optional): backend-specific when stored; if a backend does not provide one, the API returns a deterministic ID derived from the record content for record CRUD.

#### Record Value Formats (Validation Rules)

The controller validates `record.value` based on `record.type` (see `pkg/model/validation.go`):

- `A`: IPv4 (example: `"192.0.2.1"`)
- `AAAA`: IPv6 (example: `"2001:db8::1"`)
- `CNAME`, `NS`, `PTR`: domain name (example: `"target.example.com."`)
- `MX`: `"priority domain"` (example: `"10 mail.example.com."`)
- `SRV`: `"priority weight port target"` (example: `"10 5 443 svc.example.com."`)
- `TXT`: any string up to 65279 bytes, including an empty string (example: `"v=spf1 -all"`)
- `CAA`: `"flags tag value"` (example: `"0 issue letsencrypt.org"`)

Domain targets without a trailing dot are interpreted relative to the zone origin unless they already end with the zone origin. For external targets, use an FQDN with a trailing dot in `value`.

### Zones (Raw BIND mode)

- `POST /zones/raw`: create a zone by uploading a BIND zone file.

Supported content types:
- `text/plain`: request body is the zone file; supply `origin=<zone>` query parameter unless the file includes `$ORIGIN`.
- `multipart/form-data`: upload file field name `zonefile`; origin may be provided by form field `origin` or inferred from `<filename>.zone` when present.

Unsupported/rejected features (API returns `400`):
- `$GENERATE` directive
- `$INCLUDE` directive (disabled by default for security)
- unknown RR types (including DNSSEC record types in raw uploads)

### Zone Artifacts (for agents)

- `GET /zones/:name/signed`: download the signed zone file (BIND format)
  - Response headers include `ETag`, `X-Zone-Serial`, `X-Zone-Hash`, optional `X-Zone-Signature`, optional `X-Zone-Signature-Key-ID`, and `Content-Disposition`.
  - If signing service is unavailable, the controller falls back to an unsigned generated zone file.

### DNSSEC

- `GET /zones/:name/ds` (alias: `GET /zones/:name/dnssec/ds`): DS records (plain text; one per line)
  - Returns `503` if signing service is not available.
  - Response headers include `X-Zone-Name`, `X-Zone-Version`.

## Examples (curl)

Set helpers:

```bash
BASE="http://localhost:8080/api/v1"
API_KEY="your-api-key" # only if auth is enabled
AUTH=(-H "X-API-Key: ${API_KEY}")
```

Create a zone (JSON):

```bash
curl -i -X POST "${BASE}/zones" \
  "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d '{
    "name":"example.com.",
    "soa":{"mname":"ns1.example.com.","rname":"admin.example.com.","refresh":3600,"retry":1800,"expire":604800,"minimum":86400},
    "records":[
      {"name":"@","type":"NS","ttl":3600,"value":"ns1.example.com."},
      {"name":"@","type":"A","ttl":300,"value":"192.0.2.1"}
    ]
  }'
```

List zones:

```bash
curl -s "${BASE}/zones?limit=100&offset=0" "${AUTH[@]}"
```

Update zone SOA metadata with optimistic locking:

```bash
etag="$(curl -sI "${BASE}/zones/example.com." "${AUTH[@]}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X PUT "${BASE}/zones/example.com." \
  "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d '{
    "name":"example.com.",
    "soa":{"mname":"ns1.example.com.","rname":"admin.example.com.","serial":0,"refresh":3600,"retry":1800,"expire":604800,"minimum":86400}
  }'
```

List records:

```bash
curl -s "${BASE}/zones/example.com./records" "${AUTH[@]}"
```

Add one record (example: `www A`):

```bash
etag="$(curl -sI "${BASE}/zones/example.com." "${AUTH[@]}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X POST "${BASE}/zones/example.com./records" \
  "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d '{"name":"www","type":"A","ttl":300,"value":"192.0.2.2"}'
```

Apply multiple record changes atomically:

```bash
records_json="$(curl -s "${BASE}/zones/example.com./records" "${AUTH[@]}")"
root_id="$(printf '%s' "${records_json}" | jq -r '.records[] | select(.name=="@" and .type=="A") | .id')"
old_id="$(printf '%s' "${records_json}" | jq -r '.records[] | select(.name=="old" and .type=="A") | .id')"
etag="$(curl -sI "${BASE}/zones/example.com." "${AUTH[@]}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X POST "${BASE}/zones/example.com./records/batch" \
  "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d "{
    \"create\": [
      {\"name\":\"api\",\"type\":\"AAAA\",\"ttl\":300,\"value\":\"2001:db8::1\"}
    ],
    \"update\": [
      {\"id\":\"${root_id}\",\"name\":\"@\",\"type\":\"A\",\"ttl\":300,\"value\":\"192.0.2.9\"}
    ],
    \"delete\": [
      {\"id\":\"${old_id}\"}
    ]
  }"
```

Update a record:

```bash
record_id="$(curl -s "${BASE}/zones/example.com./records" "${AUTH[@]}" | jq -r '.records[] | select(.name=="www" and .type=="A") | .id')"
etag="$(curl -sI "${BASE}/zones/example.com." "${AUTH[@]}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X PUT "${BASE}/zones/example.com./records/${record_id}" \
  "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d '{"name":"www","type":"A","ttl":300,"value":"192.0.2.3"}'
```

Delete a record:

```bash
record_id="$(curl -s "${BASE}/zones/example.com./records" "${AUTH[@]}" | jq -r '.records[] | select(.name=="www" and .type=="A") | .id')"
etag="$(curl -sI "${BASE}/zones/example.com." "${AUTH[@]}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X DELETE "${BASE}/zones/example.com./records/${record_id}" \
  "${AUTH[@]}" \
  -H "If-Match: ${etag}"
```

Create a zone (raw text/plain):

```bash
curl -i -X POST "${BASE}/zones/raw?origin=example.com." \
  "${AUTH[@]}" \
  -H 'Content-Type: text/plain' \
  --data-binary @example.com.zone
```

Create a zone (raw multipart/form-data):

```bash
curl -i -X POST "${BASE}/zones/raw" \
  "${AUTH[@]}" \
  -F "zonefile=@example.com.zone;filename=example.com.zone"
```

Fetch a signed zone with conditional request:

```bash
etag="$(curl -sI "${BASE}/zones/example.com./signed" "${AUTH[@]}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"
curl -i "${BASE}/zones/example.com./signed" "${AUTH[@]}" -H "If-None-Match: ${etag}"
```

Get DS records:

```bash
curl -i "${BASE}/zones/example.com./ds" "${AUTH[@]}"
```
