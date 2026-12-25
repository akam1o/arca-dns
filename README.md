# arca-dns

[![Tests](https://github.com/akam1o/arca-dns/actions/workflows/test.yml/badge.svg)](https://github.com/akam1o/arca-dns/actions/workflows/test.yml)
[![Lint](https://github.com/akam1o/arca-dns/actions/workflows/lint.yml/badge.svg)](https://github.com/akam1o/arca-dns/actions/workflows/lint.yml)
[![Build](https://github.com/akam1o/arca-dns/actions/workflows/build.yml/badge.svg)](https://github.com/akam1o/arca-dns/actions/workflows/build.yml)

English | [日本語](README.ja.md)

arca-dns is a high-availability, scalable authoritative DNS system with BGP Anycast + ECMP and a split control/data plane architecture.

## Upgrading to 1.0.0

BIRD support has been removed; FRR is the only routing backend.

- Before upgrading an agent, migrate it to FRR using the
  [pre-1.0 migration and rollback guide](docs/production-readiness.md#pre-10-bird-migration-and-rollback).
  The v1.0.0 agent rejects the legacy `bird:` configuration block and
  `routing.backend: bird`. Use `routing.backend: frr`, `routing.local_as`,
  `routing.socket_path` and `routing.prefix_policies`.
- Packages now depend on FRR instead of `bird`/`bird2`. Remove the legacy BIRD
  package after confirming FRR survives a reboot and receiver convergence.
- The `bird_config` field in `/status` and the
  `arca_dns_agent_bird_config_*` Prometheus metrics were removed. Use the FRR
  daemon, BGP peer and BFD metrics instead.
- `guard-routes` and the Ansible role support FRR only; remove BIRD-specific
  variables (`arca_bird_config`, `arca_bfd_interface`, `PROTOCOLS`) and use
  `arca_frr_config` with `arca_routing_backend: frr`.
- The Kubernetes `agent-bird` overlay was removed. Use the FRR agent manifests.

## Upgrading to 0.12.0

Existing single-controller and HA configurations need no changes; scheduled
DNSSEC key rollover is opt-in and disabled by default.

- To enable scheduled rollover, set `dnssec.rollover_enabled: true` with
  `scheduler_enabled: true` and configure `rollover_publish_wait`,
  `rollover_retire_wait`, `zsk_rollover_interval` and
  `ksk_rollover_interval` (see `configs/controller.example.yaml`). The first
  scheduler run records a baseline completion time for existing zones, so
  enabling the option does not immediately rotate every zone.
- Rollover state is stored in `<dnssec.key_directory>/<zone>/rollover.json`
  next to `active.json` and the key files. Keep that directory shared and
  writable on every controller; include `rollover.json` in backups. Only the
  leader-elected scheduler advances rollovers and recovers interrupted ones.
- KSK rollover pauses in `await_ds`. Export the new KSK DS with
  `arca-dns-controller dnssec export-ds --zone <zone> --key-tag <tag>`, publish
  it at the parent while retaining the old DS, then run
  `arca-dns-controller dnssec rollover confirm-ds --zone <zone>` on any
  controller sharing the key directory. Use `dnssec rollover status` to inspect
  the phase and published key tags.
- The new `arca-dns-controller dnssec verify-zone` command validates the chain
  from parent DS records through the DNSKEY RRset and every signed RRset. See
  the [DNSSEC guide](docs/dnssec.md) for the rollover phases and manual
  recovery procedures.
- Reproducible DNS query load and signed-update propagation tools are in
  [`deployments/loadtest`](deployments/loadtest/README.md).

## Upgrading to 0.11.0

Single-controller configurations need no changes. To run two or more
controllers against shared storage:

- Use a shared database backend (`postgres`, `mysql` or `etcd`); SQLite files
  are not a shared multi-writer database.
- Mount `storage.artifact_directory` and `dnssec.key_directory` on shared
  storage at the same paths on every controller. Provision the DNSSEC master
  key before starting the controllers (or provide the same
  `ARCA_DNS_DNSSEC_MASTER_KEY_B64`). Per-zone file locks serialize signing,
  artifact publication and key generation.
- When `api.assignment_dir` / `api.maintenance_dir` are enabled, share those
  directories as well. Assignments, `.rollout`, `.nodes` node reports and
  maintenance policies are file-locked and reloaded from disk. On NFS mounts
  use `lookupcache=none,actimeo=0` (or equivalent) so updates are immediately
  visible to every controller.
- Use identical API keys, artifact signature keys and DNSSEC settings, keep
  clocks synchronized, and place a load balancer or reverse proxy in front of
  the controllers. Only the controller holding
  `<dnssec.key_directory>/.scheduler-leader.lock` runs the signature freshness
  scheduler; a standby takes over after failover.
- Keep shared directories writable by the controller service (under
  `/var/lib/arca-dns` or with a systemd `ReadWritePaths` override). See the
  [HA guide](docs/api.md#controller-high-availability) for consistency details.

## Upgrading to 0.10.0

Routing configuration is unchanged. Upgrade the controller and agents normally.

- Kubernetes edge agents must mount `/run/frr` as a directory instead of only
  `/run/frr/bgpd.vty`, and include the FRR VTY group GID in
  `supplementalGroups`. This lets the agent reconnect after `bgpd` recreates
  its VTY socket and read `bgpd.vty`, `bfdd.vty` and `zebra.vty` for the new
  daemon and peer metrics. Keep other files in `/run/frr` inaccessible to the
  agent account.
- Systemd agents now query the FRR VTY sockets in the directory of
  `routing.socket_path` for metrics. Ensure the agent can traverse `/run/frr`
  and access `bgpd.vty`, `bfdd.vty` and `zebra.vty` when using the published
  Prometheus rules.
- BIRD agents now restore their managed static protocols after a BIRD restart;
  no configuration change is required.
- Optional monitoring assets are in
  [`deployments/monitoring`](deployments/monitoring/README.md): Prometheus
  rules, a Grafana dashboard and a scrape example.
- While route state cannot be confirmed, `/status` reports
  `bgp_control_status: "unknown"` and `bgp_announced: null`, and
  `arca_dns_agent_bgp_routes_announced` is `-1`.

## Upgrading to 0.9.0

FRRouting (FRR) is the default for new deployments. Routing remains opt-in.
Existing `bird.enabled: true` configurations continue to select BIRD, which
is deprecated and planned for removal. To migrate, drain one node at a time,
verify withdrawal at the peer, stop the old agent and BIRD, and configure
FRR peers, explicit export filters and a matching local route for each VIP.
Remove `bird`, set `routing` as below and update the [host guard](deployments/route-guard/README.md)
and [Pod mounts](deployments/kubernetes/agent/README.md) before restarting.
Verify DNS and peer receipt before proceeding. FRR control uses the default
VRF and dedicated runtime `network` statements. Never persist these statements
in startup config or save running config while advertising.

## Overview

arca-dns is designed for large-scale DNS deployments with the following features:

- **Split Architecture**: Separate control plane (management/signing) and data plane (distribution/routing)
- **BGP Anycast + ECMP**: Horizontal scaling with equal-cost multi-path routing
- **DNSSEC**: Central signing with automated key management
- **Pluggable Backends**: SQLite (default), PostgreSQL, MySQL, Git, or etcd for zone storage
- **High Performance**: Designed for high-throughput deployments
- **Observability**: DNSTap binary logging and Prometheus metrics

## Architecture

### Control Plane: `arca-dns-controller`
- REST API for zone management (JSON and raw BIND formats)
- Central DNSSEC signing (KSK/ZSK management)
- Pluggable storage backends (SQLite, PostgreSQL, MySQL, Git, etcd)
- Zone versioning and artifact distribution

### Data Plane: `arca-dns-agent`
- Zone synchronization from controller
- DNS server orchestration via plugin interfaces (NSD, Unbound)
- Health-based BGP route control via FRR or BIRD
- DNSTap logging and Prometheus metrics
- Automatic failover and recovery

## Quick Start

This project is operated as a split control/data plane:
- **Control plane (controller)**: Kubernetes / Docker Compose / packages
- **Data plane (agent)**: packages on edge nodes (recommended)

## Deploy

### Control Plane (Controller)

The controller is a standard HTTP API service; TLS is typically terminated by an ingress/reverse proxy.

**Kubernetes (recommended backend: etcd)**:
- Manifests are under `deployments/kubernetes/controller/` (base + overlays).
- Apply:
  - `kubectl apply -k deployments/kubernetes/controller/base` (external/HA etcd)
  - `kubectl apply -k deployments/kubernetes/controller/overlays/demo-etcd` (demo-only; includes single-node etcd)
- Replace in manifests:
  - `deployments/kubernetes/controller/base/controller-secret.yaml` (`dnssec-master-key-b64`)
  - `deployments/kubernetes/controller/base/controller.yaml` (API keys, etcd endpoints)
  - (Optional) `deployments/kubernetes/controller/examples/ingress.yaml` (ingress host/class; TLS at ingress)

**Docker Compose (Controller + MySQL example)**:
- Example compose file: `deployments/compose/controller-mysql/docker-compose.yaml`
- Run:
  ```bash
  export ARCA_DNS_API_KEY="$(openssl rand -hex 32)"
  export ARCA_DNS_API_KEY_HASH="sha256:$(printf '%s' "$ARCA_DNS_API_KEY" | sha256sum | awk '{print $1}')"
  export ARCA_DNS_AGENT_API_KEY="$(openssl rand -hex 32)"
  export ARCA_DNS_AGENT_API_KEY_HASH="sha256:$(printf '%s' "$ARCA_DNS_AGENT_API_KEY" | sha256sum | awk '{print $1}')"
  export ARCA_DNS_DNSSEC_MASTER_KEY_B64="$(openssl rand -base64 32)"
  export ARCA_DNS_API_ARTIFACT_SIGNATURE_KEY="$(openssl rand -base64 32)"

  docker compose -f deployments/compose/controller-mysql/docker-compose.yaml --project-directory . up -d
  ```

**DEB/RPM packages**:
- Packaging assets live under `packaging/` and are built via `.goreleaser.yaml`.
- See `docs/packaging.md` for how to build/install packages and `docs/deployment.md` for operational setup.

### Data Plane (Agent)

The agent controls host DNS and routing daemons from systemd or a Kubernetes DaemonSet.

**DEB/RPM packages (recommended)**:
1. Install NSD, Unbound and FRR (`frr`, enable `bgpd`), or BIRD (`bird2` on Debian/Ubuntu).
2. Install `arca-dns` package (agent + controller binaries).
3. Configure `/etc/arca-dns/agent.yaml` (based on `configs/agent.example.yaml`).
4. Start service: `systemctl enable --now arca-dns-agent`

See `docs/deployment.md` and `docs/operations.md` for day-2 operations.

## Development

### Install Development Tools

```bash
make install-tools
```

### Makefile Targets

```bash
make help          # Show available targets
make install-tools # Install development tools (golangci-lint)
make deps          # Download dependencies (go mod download/tidy)
make build         # Build controller + agent binaries
make test          # Run tests (-race + coverage.out)
make test-coverage # Generate coverage.html
make lint          # Run linters
make fmt           # Format code
make vet           # Run go vet
make run-controller CONTROLLER_RUN_CONFIG=/path/to/controller.yaml # Build + run controller
make run-agent AGENT_RUN_CONFIG=/path/to/agent.yaml                # Build + run agent
make docker-build  # Build Docker images
make clean         # Remove build artifacts
```

### Packaging (DEB/RPM)

See `docs/packaging.md`.

### Run Tests

```bash
make test
```

### Run Linter

```bash
make lint
```

### Code Coverage

```bash
make test-coverage
```

## Configuration

See `configs/controller.example.yaml` and `configs/agent.example.yaml`, plus `docs/deployment.md` / `docs/operations.md`.

### Controller Configuration Example

```yaml
api:
  listen: "0.0.0.0:8080"
  # Generate with: openssl rand -base64 32
  artifact_signature_key: "REPLACE_WITH_SHARED_SIGNATURE_KEY"
  artifact_signature_key_id: "primary"
  # TLS is typically terminated by a reverse proxy / ingress.
  auth:
    enabled: true
    allow_implicit_admin_roles: false
    api_keys:
      admin: "sha256:REPLACE_WITH_SHA256_HEX"
      agent: "sha256:REPLACE_WITH_AGENT_SHA256_HEX"
    api_key_roles:
      admin: "admin"
      agent: "agent"

observability:
  # Prometheus /metrics endpoint. /health, /ready, and /status are on the API listener.
  # Bind to 0.0.0.0 only with observability.auth_token and network controls.
  listen: "127.0.0.1:9053"

backend:
  type: "sqlite"  # Options: sqlite, postgres, mysql, git, etcd

dnssec:
  enabled: true
  algorithm: 13  # ECDSA-P256
  key_directory: "/var/lib/arca-dns/keys"
```

### Agent Configuration Example

```yaml
controller:
  # Prefer https:// for non-loopback controllers.
  # Non-loopback http:// with api_key requires allow_plaintext_api_key: true.
  url: "http://localhost:8080"
  api_key: "REPLACE_WITH_RAW_AGENT_API_KEY"
  max_response_bytes: 67108864

sync:
  max_offline_duration: "1h"
  sync_interval: "30s"
  verify_signatures: true
  controller_signature_keys:
    primary: "REPLACE_WITH_SHARED_SIGNATURE_KEY"

nsd:
  enabled: true
  config_path: "/etc/nsd/nsd.conf"
  zone_config_path: "/etc/nsd/arca-dns-zones.conf" # include this from nsd.conf
  zone_directory: "/var/lib/nsd/zones"

unbound:
  enabled: true
  config_path: "/etc/unbound/unbound.conf"
  edns_buffer_size: 1232  # ECMP fragment prevention

routing:
  backend: frr
  enabled: true
  local_as: 65001
  socket_path: /run/frr/bgpd.vty
  prefix_policies:
    - prefix: 192.0.2.53/32
      required_zones: ["example.com."]

dnstap:
  enabled: false
  socket_path: "/var/run/dnstap.sock"
  socket_mode: "0660"
  socket_group: "arca-dns" # add the DNS daemon user to this shared group

health:
  check_interval: "10s"
  failure_threshold: 3
  recovery_threshold: 5
  nsd_server: "127.0.0.1:5353"
  unbound_server: "127.0.0.1:53"
  test_zone: "example.com."
  test_record: "www"
```

### Local Build / Run (dev)

Prerequisites:
- Go (see `go.mod`)

Build:
```bash
make build
```

Run controller:
```bash
# Replace API key placeholders and configure a DNSSEC master key first.
./bin/arca-dns-controller serve --config configs/controller.example.yaml
```

Run agent (install the enabled DNS and routing daemons on the host):
```bash
./bin/arca-dns-agent daemon --config configs/agent.example.yaml
```

## API Documentation

API documentation is available in OpenAPI format: [api/openapi.yaml](api/openapi.yaml)
Contributing guide: [docs/contributing.md](docs/contributing.md)

### Zone Management Examples

**Create Zone (JSON)**:
```bash
curl -X POST http://localhost:8080/api/v1/zones \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your-api-key" \
  -d '{
    "name": "example.com",
    "soa": {
      "mname": "ns1.example.com",
      "rname": "admin.example.com",
      "refresh": 3600,
      "retry": 1800,
      "expire": 604800,
      "minimum": 86400
    },
    "records": [
      {"name": "@", "type": "NS", "ttl": 3600, "value": "ns1.example.com."},
      {"name": "@", "type": "NS", "ttl": 3600, "value": "ns2.example.com."},
      {"name": "@", "type": "A", "ttl": 300, "value": "203.0.113.1"}
    ]
  }'
```

**Create Zone (Raw BIND)**:
```bash
curl -X POST http://localhost:8080/api/v1/zones/raw \
  -H "Content-Type: text/plain" \
  -H "X-API-Key: your-api-key" \
  --data-binary @example.com.zone
```

**Add 1 record (record CRUD via ETag / If-Match)**:

```bash
BASE="http://localhost:8080/api/v1"
API_KEY="your-api-key" # only if auth is enabled

etag="$(curl -sI "${BASE}/zones/example.com." -H "X-API-Key: ${API_KEY}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X POST "${BASE}/zones/example.com./records" \
  -H "X-API-Key: ${API_KEY}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d '{"name":"www","type":"A","ttl":300,"value":"203.0.113.2"}'
```

**Apply multiple record changes atomically**:

```bash
etag="$(curl -sI "${BASE}/zones/example.com." -H "X-API-Key: ${API_KEY}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"
old_id="$(curl -s "${BASE}/zones/example.com./records" -H "X-API-Key: ${API_KEY}" | jq -r '.records[] | select(.name=="old" and .type=="A") | .id')"

curl -i -X POST "${BASE}/zones/example.com./records/batch" \
  -H "X-API-Key: ${API_KEY}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d "{
    \"create\": [
      {\"name\":\"api\",\"type\":\"AAAA\",\"ttl\":300,\"value\":\"2001:db8::1\"}
    ],
    \"delete\": [
      {\"id\":\"${old_id}\"}
    ]
  }"
```

**Update or delete a record**:

```bash
record_id="$(curl -s "${BASE}/zones/example.com./records" -H "X-API-Key: ${API_KEY}" | jq -r '.records[] | select(.name=="www" and .type=="A") | .id')"
etag="$(curl -sI "${BASE}/zones/example.com." -H "X-API-Key: ${API_KEY}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X PUT "${BASE}/zones/example.com./records/${record_id}" \
  -H "X-API-Key: ${API_KEY}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d '{"name":"www","type":"A","ttl":300,"value":"203.0.113.3"}'

etag="$(curl -sI "${BASE}/zones/example.com." -H "X-API-Key: ${API_KEY}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"
record_id="$(curl -s "${BASE}/zones/example.com./records" -H "X-API-Key: ${API_KEY}" | jq -r '.records[] | select(.name=="www" and .type=="A") | .id')"

curl -i -X DELETE "${BASE}/zones/example.com./records/${record_id}" \
  -H "X-API-Key: ${API_KEY}" \
  -H "If-Match: ${etag}"
```

See `docs/api.md` for record value formats and more examples.

## Project Structure

```
arca-dns/
├── cmd/
│   ├── arca-dns-controller/    # Controller main
│   └── arca-dns-agent/          # Agent main
├── pkg/
│   ├── config/                  # Configuration structures
│   ├── model/                   # Domain models
│   ├── backend/                 # Storage backends
│   ├── dnssec/                  # DNSSEC signing
│   ├── parser/                  # Zone file parsing
│   └── protocol/                # API protocols
├── internal/
│   ├── agent/
│   │   ├── bird/                # BIRD BGP control
│   │   ├── nsd/                 # NSD orchestration
│   │   ├── dnstap/              # DNSTap logging
│   │   └── sync/                # Zone synchronization
│   └── controller/
│       ├── api/                 # API handlers
│       └── service/             # Business logic
├── api/                         # OpenAPI specifications
├── configs/                     # Example configurations
├── deployments/                 # Docker/K8s manifests
└── test/                        # Integration tests
```

## Documentation

- [Architecture](docs/architecture.md)
- [Deployment Guide](docs/deployment.md)
- [API Reference](docs/api.md)
- [Operations Guide](docs/operations.md)
- [DNSSEC Management](docs/dnssec.md)
- [Packaging](docs/packaging.md)

## Contributing

Contributions are welcome! See [docs/contributing.md](docs/contributing.md).

## Contact

For inquiries, open an issue on [GitHub Issues](https://github.com/akam1o/arca-dns/issues). For security reports, use [GitHub Security Advisories](https://github.com/akam1o/arca-dns/security/advisories).

## License

Apache License 2.0

## Roadmap

Roadmap is tracked via GitHub issues/milestones.

## Support

For issues and questions, please use the [GitHub issue tracker](https://github.com/akam1o/arca-dns/issues).
