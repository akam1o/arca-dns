# arca-dns Operations Guide

English | [日本語](operations.ja.md)

## Day-2 Operations

This guide covers common operational tasks for maintaining arca-dns in production.

## Monitoring

### Health Checks

**Controller**:
```bash
# Liveness check
curl http://controller:8080/health

# Readiness check (includes backend connectivity)
curl http://controller:8080/ready

# Full status
curl http://controller:8080/status
```

**Agent**:
```bash
# Liveness check
curl http://localhost:9090/health

# Readiness check (requires successful sync)
curl http://localhost:9090/ready

# Full status with zone states
curl http://localhost:9090/status
```

The agent status server binds to `127.0.0.1:9090` by default because `/status`
includes zone sync and BGP state. Expose `metrics.listen` remotely only behind
network filtering, a tunnel, or another authenticated control plane.
Controller observability health/readiness/status aliases are unauthenticated.
Controller `/metrics` requires `Authorization: Bearer <observability.auth_token>`
when `observability.auth_token` is configured; non-loopback `observability.listen`
requires that token during config validation.

### Prometheus Metrics

**Controller metrics** (`http://controller:9053/metrics`):
- `api_requests_total`: API request count by method, path, status
- `api_request_duration_seconds`: API latency histogram
- `zones_total`: Current number of zones
- `arca_dns_zone_soa_serial{zone="..."}`: Current SOA serial per zone at scrape time
- `dnssec_signing_duration_seconds`: DNSSEC signing latency
- `backend_operations_total`: Backend operation count by type, status

**Agent metrics** (`http://localhost:9090/metrics`):
- `dns_queries_total`: DNS query count by type, rcode
- `dns_query_duration_seconds`: Query latency histogram
- `dns_udp_queries_total`, `dns_tcp_queries_total`: Transport breakdown
- `dns_queries_per_second`: Current QPS gauge
- `arca_dns_agent_sync_has_success`: Whether the agent has ever synced successfully (1/0)
- `arca_dns_agent_sync_stale`: Whether sync is currently stale (1/0)
- `arca_dns_agent_sync_verified_rollbacks`: Number of failed zones with verified rollback (`verified_rollbacks` in `/status`). Alert on `arca_dns_agent_sync_failed_zones > 0` even if routing remains healthy.
- `arca_dns_agent_dns_healthy`: Local DNS checks, independent of sync (1/0)
- `arca_dns_agent_health_check_status{type="data"}`: Offline routing deadline check (1/0, opt-in)
- `arca_dns_agent_rrsig_expiration_timestamp_seconds`: Earliest tracked signature expiry; omitted if none. Example PromQL alert: `arca_dns_agent_rrsig_expiration_timestamp_seconds - time() < 86400`
- `arca_dns_agent_data_deadline_timestamp_seconds`: Offline advertising deadline; omitted when offline routing is disabled
- `arca_dns_agent_zone_soa_serial{zone="..."}`: Applied SOA serial per zone
- `arca_dns_agent_sync_last_success_timestamp_seconds`: Last successful sync time (unix timestamp; 0 if none)
- `arca_dns_agent_health_status`: Overall health status (1/0)
- `arca_dns_agent_health_check_status{type=...}`: Per-check health status (1/0)
- `arca_dns_agent_bgp_enabled`: Whether BGP control is enabled (1/0)
- `arca_dns_agent_bgp_routes_announced`: Whether routes are currently announced (1=announced, 0=withdrawn, -1=unknown)
- `arca_dns_agent_bgp_last_change_timestamp_seconds`: Last successful route state change (unix timestamp; omitted if never)
- `arca_dns_agent_frr_daemon_up{daemon="bgpd|bfdd|zebra"}`: FRR daemon reachable through its local VTY socket (1/0)
- `arca_dns_agent_bgp_peer_established{peer="...",asn="..."}`: BGP neighbor session state (1/0)
- `arca_dns_agent_bfd_peer_up{peer="..."}`: BFD session state (1/0)

Ready-to-use Prometheus rules, a Grafana dashboard and alert tests are in
[`deployments/monitoring`](../deployments/monitoring/README.md).

With the [offline routing policy](architecture.md#failure-scenarios), alert on
`arca_dns_agent_sync_stale == 1` independently of overall health. `/status`
reports `dns_healthy`, `is_stale` and, when enabled, `data_valid` and
`data_deadline`. `/ready` checks sync readiness only. Using it to remove
nodes from traffic would defeat the offline policy.

### Offline restart

To allow recovery after an agent restart during a controller outage, merge
the following into a working NSD configuration. Keep the controller artifact
verification keys configured. This feature is disabled by default.

```yaml
sync:
  max_staleness: 5m
  max_offline_duration: 1h
  verify_checksums: true
  verify_signatures: true
  restore_on_start: true
```

1. Keep `nsd.zone_directory` on persistent storage with a single agent writer.
   Keep the host clock synchronized. Start the agent online and confirm a full
   sync created `.arca-dns-checkpoint.json` alongside the managed zone index.
   The file contains authenticated metadata, not a copy of the zone files.
2. On restart the agent withdraws managed routes before checking the controller.
   If the initial list request exhausts retries on a transport outage or HTTP
   5xx, it checks the controller identity, checkpoint authentication, zone index,
   files, artifact signatures and deadlines. It validates all zones, reloads
   services and checks each authoritative SOA serial before publishing state.
   The normal DNS checks still gate advertising. HTTP 403 does not trigger recovery.
3. Confirm `offline_restored: true` in `/status` or
   `arca_dns_agent_offline_restored == 1`. `/ready` remains 503 until a clean
   online sync. The original sync times and RRSIG expirations still apply.
   Verify SOA serials and routes on the receiving peer, then reconnect the
   controller and confirm `offline_restored` returns to false.

Recovery requires the entire checkpoint, including in per-prefix mode. A missing
or invalid zone, retired verification key, increased offline limit or expired
checkpoint requires online reconciliation. Updates invalidate the checkpoint
before file replacement or deletion. A crash during an update can therefore
require an online restart. Never restore an older directory snapshot to bypass
these checks. The agent withdraws managed FRR networks on startup and waits for
a valid sync or checkpoint before advertising. See the
[production readiness and routing migration guide](production-readiness.md)
for the supported matrix, pre-1.0 BIRD migration/rollback and recommended
physical-host acceptance checklist.

### Per-prefix routing

Use FRR with an externally managed `/etc/frr/frr.conf`. Restrict BGP export to
the intended prefixes and leave managed `network` statements absent at boot.
The agent adds or removes each `network <prefix>` under the configured local AS
address-family. Verify the mapping on the receiving peer.

On a drained node, merge these settings into `agent.yaml`:

```yaml
sync:
  max_staleness: 5m
  max_offline_duration: 1h
routing:
  backend: frr
  enabled: true
  local_as: 64511
  socket_path: /run/frr/bgpd.vty
  command_timeout: 5s
  prefix_policies:
    - prefix: 192.0.2.53/32
      required_zones: [a.example.]
    - prefix: 192.0.2.54/32
      required_zones: [b.example.]
```

List all required zones for each prefix. Unlisted zones do not gate routing
after initial sync. Check `/status` → `bgp_prefixes` or
`arca_dns_agent_bgp_prefix_announced{prefix="192.0.2.53/32"}` for the agent's
last commanded state. `bgp_announced` is true only when all are enabled.
Aggregate health and `/ready` still report sync failures. Verify actual route
receipt upstream before returning the node to service.

### Testing BGP route changes

Run the unit tests for the FRR route driver and health-to-routing state machine:

```sh
go test ./internal/agent/frr ./internal/agent/routing
```

For a live change, use a disposable FRR host or staging site: drain the node,
apply the configuration, verify `/status` prefix state, then check the receiving
peer with `vtysh -c "show bgp ipv4 unicast"` and `vtysh -c "show bgp ipv6 unicast"`.
Do not test against a production VTY socket without draining the node.

### Log Monitoring

**Key log patterns**:
```bash
# Controller: Zone updates
journalctl -u arca-dns-controller | grep "zone_updated"

# Controller: DNSSEC signing
journalctl -u arca-dns-controller | grep "dnssec_signed"

# Agent: Zone sync failures
journalctl -u arca-dns-agent | grep "sync_failed"

# Agent: BGP route changes
journalctl -u arca-dns-agent | grep "route_"

# Agent: Health failures
journalctl -u arca-dns-agent | grep "health_check_failed"
```

## Zone Management

### Adding a New Zone

```bash
# Via API (JSON format)
curl -X POST http://controller:8080/api/v1/zones \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "example.com.",
    "soa": {
      "mname": "ns1.example.com.",
      "rname": "admin.example.com.",
      "refresh": 3600,
      "retry": 600,
      "expire": 604800,
      "minimum": 300
    },
    "records": [
      {"name": "@", "type": "NS", "ttl": 3600, "value": "ns1.example.com."},
      {"name": "@", "type": "A", "ttl": 300, "value": "192.0.2.1"},
      {"name": "www", "type": "A", "ttl": 300, "value": "192.0.2.1"}
    ]
  }'

# Via API (Raw BIND format)
curl -X POST http://controller:8080/api/v1/zones/raw \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: text/plain" \
  --data-binary @example.com.zone
```

### Updating a Zone

```bash
# Update SOA metadata. Existing records are preserved by this endpoint.
etag="$(curl -sI http://controller:8080/api/v1/zones/example.com. \
  -H "X-API-Key: your-api-key" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -X PUT http://controller:8080/api/v1/zones/example.com. \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json" \
  -H "If-Match: ${etag}" \
  -d '{
    "name": "example.com.",
    "soa": {
      "mname": "ns1.example.com.",
      "rname": "admin.example.com.",
      "refresh": 3600,
      "retry": 600,
      "expire": 604800,
      "minimum": 300
    }
  }'

# Update a specific record through the record CRUD endpoint.
record_id="$(curl -s http://controller:8080/api/v1/zones/example.com./records \
  -H "X-API-Key: your-api-key" | jq -r '.records[] | select(.name=="www" and .type=="A") | .id')"
etag="$(curl -sI http://controller:8080/api/v1/zones/example.com. \
  -H "X-API-Key: your-api-key" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -X PUT "http://controller:8080/api/v1/zones/example.com./records/${record_id}" \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json" \
  -H "If-Match: ${etag}" \
  -d '{"name": "www", "type": "A", "ttl": 300, "value": "192.0.2.100"}'
```

### Deleting a Zone

```bash
etag="$(curl -sI http://controller:8080/api/v1/zones/example.com. \
  -H "X-API-Key: your-api-key" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -X DELETE http://controller:8080/api/v1/zones/example.com. \
  -H "X-API-Key: your-api-key" \
  -H "If-Match: ${etag}"
```

### Viewing Zone Status

```bash
# List all zones
curl http://controller:8080/api/v1/zones \
  -H "X-API-Key: your-api-key"

# Get specific zone
curl http://controller:8080/api/v1/zones/example.com. \
  -H "X-API-Key: your-api-key"

# Get signed zone (what agents fetch)
curl http://controller:8080/api/v1/zones/example.com./signed \
  -H "X-API-Key: your-api-key"
```

## DNSSEC Operations

### Generating Keys for a Zone

```bash
# Keys are auto-generated on first zone creation if DNSSEC enabled
# Manual generation:
arca-dns-controller dnssec generate-keys --zone example.com.
```

### Exporting DS Records

```bash
# BIND format (for parent zone file)
arca-dns-controller dnssec export-ds --zone example.com. --format bind

# JSON format (for API submission)
arca-dns-controller dnssec export-ds --zone example.com. --format json

# Output:
# example.com. IN DS 12345 13 2 ABC123...
```

### Key Rotation

Scheduled key rollover is available when `dnssec.rollover_enabled` and
`dnssec.scheduler_enabled` are true. The leader-elected scheduler advances
ZSK rollovers automatically and pauses KSK rollovers in `await_ds` until the
operator confirms the new parent DS:

```bash
# Inspect phase, published key tags and completion timestamps
arca-dns-controller dnssec rollover status --zone example.com.

# Export the new KSK DS during await_ds
arca-dns-controller dnssec export-ds --zone example.com. --key-tag <new-tag>

# After the parent publishes the new DS (keeping the old DS), confirm it
arca-dns-controller dnssec rollover confirm-ds --zone example.com.
```

See [DNSSEC Management](dnssec.md#key-rotation) for rollover phases, crash
recovery (`needs_resign`), `dnssec rollover start/complete`, and chain
verification with `dnssec verify-zone`. The immediate
`generate-keys --rotate --activate-now` command remains available only as an
emergency procedure because it activates new keys without a double-signature
window.

### Verifying DNSSEC

```bash
# Check DNSKEY records
dig +dnssec DNSKEY example.com. @agent-ip

# Verify DS at parent
dig +dnssec DS example.com. @parent-ns

# Full chain validation
delv example.com. @agent-ip

# Validation with unbound-host
unbound-host -C /etc/unbound/unbound.conf -v example.com

# Verify parent DS -> DNSKEY -> all RRSIGs from a downloaded signed artifact
curl -sS -H "X-API-Key: ${API_KEY}" \
  "http://controller:8080/api/v1/zones/example.com./signed" > example.com.signed
arca-dns-controller dnssec verify-zone \
  --zone example.com. --signed-file example.com.signed --ds-file ds.txt
```

## Backup and Recovery

### Controller Backup

**SQLite Backend** (default):
```bash
# Backup database file
cp /var/lib/arca-dns/arca-dns.db arca_dns_backup_$(date +%Y%m%d).db

# Backup DNSSEC keys (encrypted)
tar -czf keys_backup_$(date +%Y%m%d).tar.gz \
  /var/lib/arca-dns/keys/ \
  /etc/arca-dns/master.key
```

**PostgreSQL Backend**:
```bash
# Backup database
pg_dump -U dns_user arca_dns > arca_dns_backup_$(date +%Y%m%d).sql

# Backup DNSSEC keys (encrypted)
tar -czf keys_backup_$(date +%Y%m%d).tar.gz \
  /var/lib/arca-dns/keys/ \
  /etc/arca-dns/master.key
```

**MySQL Backend**:
```bash
# Backup database
mysqldump -u dns_user -p arca_dns > arca_dns_backup_$(date +%Y%m%d).sql

# Backup DNSSEC keys (encrypted)
tar -czf keys_backup_$(date +%Y%m%d).tar.gz \
  /var/lib/arca-dns/keys/ \
  /etc/arca-dns/master.key
```

**Git Backend**:
```bash
# Clone repository (full backup)
git clone /var/lib/arca-dns/repo arca_dns_backup_$(date +%Y%m%d)

# Backup keys separately
tar -czf keys_backup_$(date +%Y%m%d).tar.gz \
  /var/lib/arca-dns/keys/ \
  /etc/arca-dns/master.key
```

**etcd Backend**:
```bash
# Snapshot etcd
etcdctl snapshot save arca_dns_backup_$(date +%Y%m%d).db

# Backup keys
tar -czf keys_backup_$(date +%Y%m%d).tar.gz \
  /var/lib/arca-dns/keys/ \
  /etc/arca-dns/master.key
```

### Controller Recovery

**SQLite Backend** (default):
```bash
# Restore database file
cp arca_dns_backup_20241228.db /var/lib/arca-dns/arca-dns.db

# Restore keys
tar -xzf keys_backup_20241228.tar.gz -C /
sudo chown -R arca-dns:arca-dns /var/lib/arca-dns/keys
sudo chmod 700 /var/lib/arca-dns/keys

# Restart controller
sudo systemctl restart arca-dns-controller
```

**PostgreSQL Backend**:
```bash
# Restore database
psql -U dns_user arca_dns < arca_dns_backup_20241228.sql

# Restore keys
tar -xzf keys_backup_20241228.tar.gz -C /
sudo chown -R arca-dns:arca-dns /var/lib/arca-dns/keys
sudo chmod 700 /var/lib/arca-dns/keys

# Restart controller
sudo systemctl restart arca-dns-controller
```

**MySQL Backend**:
```bash
# Restore database
mysql -u dns_user -p arca_dns < arca_dns_backup_20241228.sql

# Restore keys
tar -xzf keys_backup_20241228.tar.gz -C /
sudo chown -R arca-dns:arca-dns /var/lib/arca-dns/keys
sudo chmod 700 /var/lib/arca-dns/keys

# Restart controller
sudo systemctl restart arca-dns-controller
```

### Agent Recovery

**Automatic**: Agents are stateless and re-sync from controller on restart.

**Manual zone restoration**:
```bash
# If controller is down, restore from backup
cp /backup/zones/*.zone.signed /var/lib/nsd/zones/
nsd-control reload
```

## Troubleshooting

### Controller Issues

**Issue**: API not responding
```bash
# Check service status
systemctl status arca-dns-controller

# Check logs
journalctl -u arca-dns-controller -n 100

# Check port binding
netstat -tlnp | grep -E '8080|9053'

# Test backend connectivity
# SQLite:
ls -la /var/lib/arca-dns/arca-dns.db

# PostgreSQL:
psql -U dns_user -h localhost -c "SELECT 1"

# MySQL:
mysql -u dns_user -p -h localhost -e "SELECT 1"

# Git:
ls -la /var/lib/arca-dns/repo/.git
```

**Issue**: DNSSEC signing failures
```bash
# Check keys exist
ls -la /var/lib/arca-dns/keys/

# Check master key
echo $ARCA_DNS_DNSSEC_MASTER_KEY_B64

# Check key permissions
stat /var/lib/arca-dns/keys/

# Check logs for specific error
journalctl -u arca-dns-controller | grep "dnssec_error"
```

### Agent Issues

**Issue**: Zone sync failing
```bash
# Check controller connectivity
curl -I http://controller:8080/health

# Check API key
curl -H "X-API-Key: your-key" https://controller:8080/api/v1/zones

# Check sync status
curl http://localhost:9090/status | jq '.zones'

# Force sync
systemctl restart arca-dns-agent
```

**Issue**: BGP routes not announced
```bash
# Check health status
curl http://localhost:9090/status | jq '.health'

# Check FRR status
vtysh -c "show bgp summary"
vtysh -c "show bgp ipv4 unicast"
vtysh -c "show bgp ipv6 unicast"

# Check NSD status
nsd-control status

# Check Unbound status
unbound-control status

# View agent logs
journalctl -u arca-dns-agent | grep -E '(health|bgp|route)'
```

**Issue**: High DNS latency
```bash
# Check DNSTap metrics
curl http://localhost:9090/metrics | grep dns_query_duration

# Test NSD directly
dig @127.0.0.1 -p 5353 example.com +dnssec

# Test Unbound directly
dig @127.0.0.1 example.com

# Check system load
top
iostat -x 1 10

# Check DNS query rate
tcpdump -i any -c 1000 'port 53' | wc -l
```

### Common Error Patterns

| Error | Cause | Solution |
|-------|-------|----------|
| `backend connection failed` | DB/Git/etcd unreachable | Check backend service, credentials |
| `zone sync stale` | Controller unreachable >5min | Check network, controller status |
| `dnssec verification failed` | Invalid signature | Re-sign zone, check keys |
| `health check failed: nsd` | NSD crashed/not responding | Restart NSD, check config |
| `route not announced` | Health checks failing | Fix DNS issues, wait for recovery |
| `master key not found` | Missing ARCA_DNS_DNSSEC_MASTER_KEY_B64 (and no `_masterkey` file) | Set env var or enable auto-generate |

## Performance Tuning

### Controller Optimization

**MySQL backend**:
```sql
# Add indexes for common queries
CREATE INDEX idx_zone_name ON zones(name);
CREATE INDEX idx_updated_at ON zones(updated_at);

# Tune connection pool
SET GLOBAL max_connections = 200;
```

**API rate limits**:
```yaml
# Adjust in controller.yaml
api:
  rate_limit:
    read_rps: 200   # Increase for high-traffic
    write_rps: 20
    burst: 50
```

### Agent Optimization

**Zone sync interval**:
```yaml
# Reduce sync interval for faster updates (uses more bandwidth)
sync:
  sync_interval: 10s  # Default: 30s
```

**Health check frequency**:
```yaml
# Adjust based on failover requirements
health:
  check_interval: 5s  # Default: 10s
```

**DNSTap sampling**:
```yaml
# Reduce log volume
dnstap:
  sample_rate: 10000  # Log 1/10000 queries (default: 1/1000)
```

### NSD Tuning

```bash
# /etc/nsd/nsd.conf
server:
    server-count: 8          # Match CPU cores
    tcp-count: 250           # Concurrent TCP connections
    tcp-query-count: 50      # Queries per TCP connection
    tcp-timeout: 30          # TCP connection timeout
    ipv4-edns-size: 1232     # ECMP-safe
    ipv6-edns-size: 1232
```

### Unbound Tuning

Keep `do-not-query-localhost: no`, `edns-buffer-size: 1232` and the generated
stub-zone include configured as described in
[NSD + Unbound cache setup](deployment.md#nsd--unbound-cache-setup). Tune caches
after those correctness settings:

```bash
# /etc/unbound/unbound.conf
server:
    num-threads: 8           # Match CPU cores
    msg-cache-size: 256m     # Message cache
    rrset-cache-size: 512m   # RRset cache
    outgoing-range: 8192     # Concurrent queries
    num-queries-per-thread: 4096
    jostle-timeout: 200      # Drop slow queries
```

## Security Maintenance

### API Key Rotation

```bash
# Rotate an admin key
NEW_ADMIN_KEY=$(openssl rand -hex 32)
NEW_ADMIN_HASH=$(printf '%s' "$NEW_ADMIN_KEY" | sha256sum | cut -d' ' -f1)

# Update controller config.
# Replace <...> placeholders with the generated hash values.
# Add the new admin key while keeping the old admin and agent keys.
# Do not distribute admin keys to agents.
api:
  auth:
    api_keys:
      old_admin: "sha256:<OLD_ADMIN_HASH>"
      new_admin: "sha256:<NEW_ADMIN_HASH>"
      agent: "sha256:<CURRENT_AGENT_HASH>"
    api_key_roles:
      old_admin: "admin"
      new_admin: "admin"
      agent: "agent"

# Restart controller so the new key is loaded
systemctl restart arca-dns-controller

# Test the new admin key
curl -H "X-API-Key: $NEW_ADMIN_KEY" https://controller:8080/api/v1/zones

# Remove old_admin from config after migration
```

```bash
# Rotate an agent key separately
NEW_AGENT_KEY=$(openssl rand -hex 32)
NEW_AGENT_HASH=$(printf '%s' "$NEW_AGENT_KEY" | sha256sum | cut -d' ' -f1)

# Update controller config.
# Replace <...> placeholders with the generated hash values.
# Keep an admin key and mark both agent keys with the agent role.
api:
  auth:
    api_keys:
      admin: "sha256:<CURRENT_ADMIN_HASH>"
      old_agent: "sha256:<OLD_AGENT_HASH>"
      new_agent: "sha256:<NEW_AGENT_HASH>"
    api_key_roles:
      admin: "admin"
      old_agent: "agent"
      new_agent: "agent"

# Restart controller, then update agents with NEW_AGENT_KEY
systemctl restart arca-dns-controller

# Test the new agent key against the agent sync view
curl -H "X-API-Key: $NEW_AGENT_KEY" \
  "https://controller:8080/api/v1/zones?fields=summary"

# Remove old_agent from config after all agents are updated
```

### Master Key Rotation

```bash
# Generate new master key
openssl rand -hex 32 > /etc/arca-dns/master.key.new

# Re-encrypt all DNSSEC keys with new master key
arca-dns-controller dnssec reencrypt-keys \
  --old-key-file /etc/arca-dns/master.key \
  --new-key-file /etc/arca-dns/master.key.new

# Replace old key
mv /etc/arca-dns/master.key /etc/arca-dns/master.key.old
mv /etc/arca-dns/master.key.new /etc/arca-dns/master.key

# Restart controller
systemctl restart arca-dns-controller
```

### Certificate Renewal

```bash
# Let's Encrypt example (reverse proxy / ingress termination)
certbot renew

# Reload reverse proxy / ingress (example)
systemctl reload nginx
```

## Scaling

### Adding More Agents

```bash
# Deploy new agent to additional site
# Follow deployment guide for agent setup

# Agent auto-discovers and syncs zones
# BGP routes announced automatically when healthy

# Verify the agent key can read the controller sync view
curl -H "X-API-Key: $ARCA_DNS_AGENT_API_KEY" \
  "https://controller:8080/api/v1/zones?fields=summary"
```

### Scaling Controller (Active-Passive)

```bash
# Setup secondary controller with same config
# Point to same backend (MySQL/etcd)

# Use load balancer with health checks
# Or DNS failover

# Only one controller should run scheduler
# Set scheduler_enabled: false on standby
```

## Monitoring Alerts

### Recommended Prometheus Alerts

Use the maintained rules in
[`deployments/monitoring/prometheus/arca-dns-rules.yaml`](../deployments/monitoring/prometheus/arca-dns-rules.yaml),
the scrape example in the same directory and the
[Grafana dashboard](../deployments/monitoring/grafana/arca-dns-dashboard.json).
They cover sync staleness, SOA divergence, signature and offline deadlines,
DNS health, FRR daemon loss and BGP/BFD peer loss. Validate changes with:

```sh
promtool check rules deployments/monitoring/prometheus/arca-dns-rules.yaml
cd deployments/monitoring/prometheus && promtool test rules arca-dns-rules.test.yaml
```

## Next Steps

- [Architecture](architecture.md): System design details
- [Deployment](deployment.md): Deployment procedures
- [API Reference](api.md): API documentation
