# arca-dns Architecture

English | [日本語](architecture.ja.md)

## Overview

arca-dns is a BGP Anycast DNS system with split control/data plane architecture designed for high availability, security, and operational simplicity.

## System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Control Plane                            │
│                                                               │
│  ┌──────────────────────────────────────────────────────┐   │
│  │          arca-dns-controller                          │   │
│  │                                                        │   │
│  │  ┌──────────┐  ┌──────────┐  ┌───────────────────┐  │   │
│  │  │ REST API │  │  DNSSEC   │  │ Backend Storage   │  │   │
│  │  │          │  │  Signing  │  │(SQLite/PG/MySQL/..)│  │   │
│  │  └────┬─────┘  └─────┬────┘  └─────────┬─────────┘  │   │
│  │       │              │                  │             │   │
│  │       └──────────────┴──────────────────┘             │   │
│  └──────────────────────────────────────────────────────┘   │
└────────────────────────────┬─────────────────────────────────┘
                             │ HTTPS + ETag
                             │ (Zone Sync)
        ┌────────────────────┴────────────────────┐
        │                                          │
┌───────▼──────────────────┐          ┌───────────▼─────────────┐
│   Data Plane (Site 1)    │          │  Data Plane (Site N)    │
│                           │          │                          │
│  arca-dns-agent           │          │  arca-dns-agent          │
│  ├─ Zone Sync             │          │  ├─ Zone Sync            │
│  ├─ NSD (Authoritative)   │          │  ├─ NSD (Authoritative)  │
│  ├─ Unbound (Recursive)   │          │  ├─ Unbound (Recursive)  │
│  ├─ FRR (BGP Control)    │          │  ├─ FRR (BGP Control)   │
│  └─ DNSTap Observability  │          │  └─ DNSTap Observability │
│           │               │          │           │              │
│           ▼               │          │           ▼              │
│    ┌──────────────┐       │          │    ┌──────────────┐     │
│    │ BGP Routers  │       │          │    │ BGP Routers  │     │
│    └──────────────┘       │          │    └──────────────┘     │
└───────────────────────────┘          └──────────────────────────┘
```

## Component Breakdown

### Control Plane: arca-dns-controller

**Purpose**: Centralized zone management, DNSSEC signing, and API server.

**Key Components**:
1. **REST API** (`internal/controller/api/`)
   - Zone CRUD operations (JSON + Raw BIND format)
   - Signed zone artifact distribution
   - DNSSEC key management endpoints
   - Health/metrics endpoints

2. **DNSSEC Signing** (`pkg/dnssec/`)
   - KSK/ZSK key management with encrypted storage
   - Automatic zone signing with NSEC3
   - Background re-signing scheduler
   - DS record export for parent zones

3. **Backend Storage** (`pkg/backend/`)
   - Pluggable storage: SQLite (default), PostgreSQL, MySQL, Git, etcd
   - Capability-based interfaces (ZoneStore, TransactionalStore, RevisionStore, WatchableStore)
   - Controller runtime requires the stricter `ControllerStore` contract (`ZoneStore` + optimistic conditional delete)
   - Transaction support (SQLite, PostgreSQL, MySQL), versioning (Git), watch (etcd)
   - Runtime controller configuration uses file-backed SQLite; `:memory:` remains for disposable local tests and migration helpers

**Data Flow**:
```
User → REST API → Validation → Backend Storage
                       ↓
                 DNSSEC Signing
                       ↓
              Artifact Generation
                       ↓
              Agent Distribution
```

### Data Plane: arca-dns-agent

**Purpose**: Autonomous DNS serving with health-based BGP route control.

**Key Components**:
1. **Zone Sync** (`internal/agent/sync/`)
   - Polls controller for zone updates (ETag conditional fetch)
   - Atomic file writes with backup versions
   - Checksum verification
   - Graceful degradation (serves stale zones if controller unreachable)

2. **Plugin Interfaces** (`internal/agent/plugin/`)
   - `AuthoritativeServer`: Interface for authoritative DNS (NSD, Knot DNS)
   - `Resolver`: Interface for recursive DNS (Unbound)
   - Noop implementations for disabled components
   - Enables swapping DNS server implementations without changing agent core

3. **NSD Controller** (`internal/agent/nsd/`)
   - Authoritative DNS server orchestration
   - Zone file generation and validation
   - Atomic reload (checkzone before reload)
   - Implements `AuthoritativeServer` plugin interface via adapter

4. **Unbound Controller** (`internal/agent/unbound/`)
   - Recursive caching resolver orchestration
   - Per-zone stub-zone files for local NSD, with config validation, reload and cache flush on zone changes
   - Startup validation of effective EDNS buffer size (1232) and loopback query permission
   - Implements `Resolver` plugin interface via adapter

5. **FRR BGP Control** (`internal/agent/frr/` and `internal/agent/routing/`)
   - Health-driven route announcement/withdrawal through FRR `network` statements
   - State machine with debounce (prevents flapping)
   - Graceful degradation (latency vs hard failure)

6. **DNSTap Observability** (`internal/agent/dnstap/`)
   - Binary query logging via Unix socket
   - Prometheus metrics export
   - Sampled logging (configurable rate)
   - Query aggregation by type/rcode/transport

**Data Flow**:
```
Controller → Zone Sync → File Manager → NSD/Unbound
                                            ↓
                              Health Checker (5 layers)
                                            ↓
                              Health Engine → State Machine
                                            ↓
                              Route Manager → FRR
                                            ↓
                              BGP Route Announcement
```

## Key Design Decisions

### 1. Control/Data Plane Separation

**Rationale**:
- Controller can be single-instance (simpler ops)
- Agents are autonomous (survive controller outages)
- Scales horizontally (add agents without controller changes)

**Trade-offs**:
- Higher latency for zone updates (poll-based)
- More complex agent logic (autonomy requires smarts)
- ✅ Better reliability and operational simplicity

### 2. Central DNSSEC Signing

**Rationale**:
- Agents don't need access to signing keys (security)
- Uniform signatures across all anycast sites
- Simpler key rotation (one place)

**Trade-offs**:
- Controller must sign before distribution
- Cannot sign per-site (but not needed for anycast)
- ✅ Better security and consistency

### 3. Poll-Based Zone Sync with ETag

**Rationale**:
- No persistent connections (simpler networking)
- HTTP caching semantics (304 Not Modified)
- Agents control sync timing (no push surprises)

**Trade-offs**:
- Updates not instant (30s default interval)
- More HTTP requests (but mostly 304s)
- ✅ Better operational simplicity and bandwidth efficiency

### 4. EDNS Buffer 1232

**Rationale**:
- Prevents UDP fragmentation
- ECMP safe (fragments may take different paths)
- RFC 8899 recommendation

**Implementation**: Enforced in Unbound config, validated in health checks.

### 5. Health-Based BGP Control

**Rationale**:
- Bad DNS is worse than no DNS (fail fast)
- Graceful degradation (latency vs total failure)
- Prevents partial outages from affecting users

**State Machine**:
```
Healthy → [3 failures] → Unhealthy (routes withdrawn)
Unhealthy → [3 successes] → Recovering → [30s + 3 more] → Healthy
Degraded: High latency but functional (routes stay up)
```

## Data Model

### Zone Structure
```go
type Zone struct {
    Name        string          // example.com.
    Version     string          // v01ARZ3NDEKTSV4RRFFQ69G5FAV
    SOA         SOARecord
    Records     []Record        // A, AAAA, MX, TXT, etc.
    DNSSEC      DNSSECConfig    // KSK/ZSK IDs, NSEC3 params
    UpdatedAt   time.Time
}
```

### Version System
- Version (ETag): `v{ULID}` (controller-issued)
- Hash: First 8 chars of SHA256(normalized zone content), exposed as `X-Zone-Hash`
- Used for: ETag, conditional GET, artifact filenames, rollback

### Artifact Structure
```
/var/lib/arca-dns/artifacts/
├── example.com/
│   ├── v01ARZ3NDEKTSV4RRFFQ69G5FAV.zone.signed  # BIND format
│   ├── v01ARZ3NDEKTSV4RRFFQ69G5FAV.json         # Metadata (optional)
│   └── latest -> v01ARZ3NDEKTSV4RRFFQ69G5FAV.zone.signed
```

## Security Model

### Controller Security
1. **API Authentication**: API key-based
2. **Rate Limiting**: Per-client, separate read/write limits
3. **Input Validation**: Size limits, format checks
4. **Audit Logging**: All API requests logged with request ID
5. **DNSSEC Keys**: Encrypted at rest (AES-256-GCM)

### Agent Security
1. **TLS**: Optional mutual TLS to the controller endpoint (typically a reverse proxy / ingress)
2. **Least Privilege**: Read-only API access
3. **File Permissions**: Restrictive permissions on zone files
4. **Key Isolation**: Signing keys never leave controller

### Network Security
1. **Anycast**: Multiple sites, DDoS mitigation
2. **BGP Security**: Route filtering, prefix validation
3. **DNS Security**: DNSSEC, query rate limiting, EDNS buffer limits

## Observability

### Metrics (Prometheus)
**Controller**:
- API request rate/latency
- Zone count, update frequency
- Backend storage operations
- DNSSEC signing operations

**Agent**:
- Zone sync status, staleness
- Health check results (5 layers)
- BGP route status
- DNS query metrics (via DNSTap)

### Logging (Structured)
**Controller**:
- API audit logs
- Zone updates
- DNSSEC operations
- Backend errors

**Agent**:
- Zone sync events
- Health state transitions
- BGP route changes
- DNS queries (sampled)

### Tracing (Optional)
- OpenTelemetry support
- Request ID propagation
- Cross-component correlation

## Operational Workflows

### Zone Update Flow
```
1. User creates/updates zone via API
2. Controller validates and stores zone
3. Controller signs zone with DNSSEC
4. Controller generates signed artifact
5. Agents poll controller (30s interval)
6. Agents fetch if ETag changed
7. Agents verify checksum
8. Agents write zone atomically
9. Agents reload NSD
10. Agents verify health
11. If healthy, BGP routes stay up
```

### Failure Scenarios

**Controller failure or network partition**:

By default, exceeding `sync.max_staleness` (5 minutes) fails the routing
health check. Local DNS can still answer after the agent withdraws routes.
To allow longer outages, set `sync.max_offline_duration` above `max_staleness`
on one site first. For example:

```yaml
sync:
  max_staleness: 5m
  max_offline_duration: 1h
```

Both timers start at the last complete sync. After 5 minutes, the sync check
fails and `/ready` returns 503. Staleness alone does not trigger withdrawal
until the 1-hour limit or the earliest tracked RRSIG expiry, whichever comes
first. Normal health check intervals and withdrawal thresholds still apply.
Local DNS failures remain routing failures. A failed update still blocks
routing unless the agent verifies a successful rollback as described below.
After a restart the agent needs a successful sync with at least one zone or
a [verified offline checkpoint](operations.md#offline-restart).

If a post-apply hook fails, the agent can keep advertising after restoring
the previous file and reloading the services. It compares the restored bytes
with the SHA-256 digest recorded at the last successful apply and queries NSD
directly for the previous authoritative SOA serial. Both checks must pass for
every failed zone. Identical old and new serials cannot establish which version
is live, so the failure still blocks routing. Verification happens at rollback
time. Neither rollback nor a single-zone refresh extends the offline deadline.
The sync check and `/ready` continue to report the failed update.

With this option enabled, the agent parses each changed zone before applying
it. An expired RRSIG or parse error rejects the update. By default all zones share one
routing decision, including when several signatures cover the same records.
Unsigned zones use the time limit alone. This check evaluates expiration;
it does not verify DNSSEC chains. Set the option to `0s` or omit it to
restore the original policy.

**Independent Anycast prefixes**:

With `routing.prefix_policies`, each prefix uses its own FRR `network`
statement and failure/recovery thresholds. BGP sessions stay enabled. The agent
starts by withdrawing these networks and requires a complete sync or verified checkpoint.
After that, each required zone has its own offline limit, measured from its
last successful check during a periodic sync, and its own RRSIG deadline.
Missing zones, unverified failures and expired data affect only policies that
require that zone. A shared DNS probe failure affects all prefixes.
See [configuration and migration](operations.md#per-prefix-routing).

**NSD Crash**:
- Health checks detect failure
- State machine waits for 3 consecutive failures
- BGP routes withdrawn
- Auto-recovery when NSD restarts

**DNSSEC Key Rotation**:
- Generate new KSK/ZSK
- Publish DNSKEY records (old + new)
- Wait TTL + propagation time
- Update DS records at parent
- Remove old keys

## Performance Characteristics

### Controller
- **API Latency**: <50ms (p95) for zone CRUD
- **Signing Latency**: ~100ms per zone (ECDSA P-256)
- **Throughput**: 1000+ zones (limited by backend)
- **Backend**: SQLite (1k+ zones), PostgreSQL (10k+ zones), MySQL (10k+ zones), Git (100s zones), etcd (1k+ zones)

### Agent
- **Sync Latency**: 30s default (configurable)
- **Reload Time**: <1s for NSD, <2s for Unbound
- **BGP Convergence**: 30s (debounce) + network propagation
- **Query Capacity**: 50k+ QPS per agent (NSD limit)

### Scaling
- **Horizontal**: Add agents (no controller changes)
- **Geographic**: Deploy agents globally (anycast)
- **Backend**: SQLite by default; PostgreSQL/MySQL for 10k+ zones; Git for <100 zones

## Technology Stack

**Language**: Go (see [go.mod](../go.mod) for the minimum version)

**Dependencies**:
- `miekg/dns`: DNS protocol library
- `gin-gonic/gin`: HTTP framework
- `modernc.org/sqlite`: SQLite backend (pure Go, no CGO)
- `github.com/lib/pq`: PostgreSQL backend
- `go-git/go-git`: Git backend
- `go.etcd.io/etcd/client/v3`: etcd backend
- `go.uber.org/zap`: Structured logging
- `github.com/dnstap/golang-dnstap`: DNSTap protocol

**External Services**:
- NSD (authoritative DNS)
- Unbound (recursive DNS)
- FRR (BGP daemon)
- Prometheus (metrics)
- SQLite/PostgreSQL/MySQL/etcd/Git (storage)

## Future Enhancements

1. **Push-based sync**: WebSocket or gRPC streaming
2. **Multi-controller**: Active-active with etcd coordination
3. **DNS-over-HTTPS/TLS**: DoH/DoT support
4. **Advanced RBAC**: Per-zone permissions
5. **Geo-steering**: DNS responses based on client location
6. **Query analytics**: Machine learning for anomaly detection
