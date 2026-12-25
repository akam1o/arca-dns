# arca-dns

[![Tests](https://github.com/akam1o/arca-dns/actions/workflows/test.yml/badge.svg)](https://github.com/akam1o/arca-dns/actions/workflows/test.yml)
[![Lint](https://github.com/akam1o/arca-dns/actions/workflows/lint.yml/badge.svg)](https://github.com/akam1o/arca-dns/actions/workflows/lint.yml)
[![Build](https://github.com/akam1o/arca-dns/actions/workflows/build.yml/badge.svg)](https://github.com/akam1o/arca-dns/actions/workflows/build.yml)

English | [日本語](README.ja.md)

arca-dns is a high-availability, scalable authoritative DNS system with BGP Anycast + ECMP and a split control/data plane architecture.

[Quick start](#quick-start) · [Documentation](#documentation) · [Upgrade guide](docs/upgrade.md)

## Overview

arca-dns is designed for large-scale DNS deployments with the following features:

- **Split Architecture**: Separate control plane (management/signing) and data plane (distribution/routing)
- **BGP Anycast + ECMP**: Horizontal scaling with equal-cost multi-path routing
- **DNSSEC**: Central signing with scheduled key rollover, chain verification and key management
- **Pluggable Backends**: SQLite (default), PostgreSQL, MySQL, Git, or etcd for zone storage
- **High Performance**: NSD authoritative serving plus an Unbound recursive cache layer (enabled by default) for high-throughput deployments
- **Observability**: DNSTap binary logging and Prometheus metrics

## Architecture

### Control Plane: `arca-dns-controller`
- REST API for zone management (JSON and raw BIND formats)
- Central DNSSEC signing (KSK/ZSK management)
- Pluggable storage backends (SQLite, PostgreSQL, MySQL, Git, etcd)
- Zone versioning and artifact distribution

### Data Plane: `arca-dns-agent`
- Zone synchronization from controller
- Default two-tier DNS architecture: authoritative NSD behind a caching Unbound resolver
- DNS server orchestration via plugin interfaces (NSD, Unbound)
- Health-based BGP route control via FRR
- DNSTap logging and Prometheus metrics
- Automatic failover and recovery

## Quick Start

Start the controller and MySQL with Docker Compose to test the management API. To serve DNS queries, [deploy an agent](docs/deployment.md) separately.

Run from the repository root on a test host with Docker Compose v2, OpenSSL, awk and curl. The example publishes port 8080 on all interfaces, so restrict external access.

```bash
export ARCA_DNS_API_KEY="$(openssl rand -hex 32)"
export ARCA_DNS_API_KEY_HASH="sha256:$(printf '%s' "$ARCA_DNS_API_KEY" | openssl dgst -sha256 | awk '{print $NF}')"
export ARCA_DNS_AGENT_API_KEY="$(openssl rand -hex 32)"
export ARCA_DNS_AGENT_API_KEY_HASH="sha256:$(printf '%s' "$ARCA_DNS_AGENT_API_KEY" | openssl dgst -sha256 | awk '{print $NF}')"
export ARCA_DNS_DNSSEC_MASTER_KEY_B64="$(openssl rand -base64 32)"
export ARCA_DNS_API_ARTIFACT_SIGNATURE_KEY="$(openssl rand -base64 32)"
export ARCA_DNS_OBSERVABILITY_AUTH_TOKEN="$(openssl rand -base64 32)"

docker compose -f deployments/compose/controller-mysql/docker-compose.yaml --project-directory . up -d
```

Once startup completes, check the API in the same shell. HTTP 200 from `/ready` confirms database connectivity.

```bash
curl -fsS http://localhost:8080/ready
curl -fsS -H "X-API-Key: $ARCA_DNS_API_KEY" http://localhost:8080/api/v1/zones
```

Stop without deleting data volumes. Save the secrets securely and reuse them on restart. Losing the DNSSEC master key makes stored private keys unreadable.

```bash
docker compose -f deployments/compose/controller-mysql/docker-compose.yaml --project-directory . down
```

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

**DEB/RPM packages**:
- Packaging assets live under `packaging/` and are built via `.goreleaser.yaml`.
- See `docs/packaging.md` for how to build/install packages and `docs/deployment.md` for operational setup.

### Data Plane (Agent)

The agent controls host DNS and routing daemons from systemd or a Kubernetes DaemonSet.

**DEB/RPM packages (recommended)**:
1. Install NSD, Unbound and FRR (`frr`, enable `bgpd`).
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
  stub_zone:
    directory: "/etc/unbound/arca-dns" # include-toplevel "/etc/unbound/arca-dns/*.conf"
    nsd_address: "127.0.0.1"
    nsd_port: 5353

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

When Unbound caching is enabled, NSD listens on `127.0.0.1@5353` and Unbound on
53. Set `server.do-not-query-localhost: no` and
`include-toplevel: "/etc/unbound/arca-dns/*.conf"` in `unbound.conf`; see
[NSD + Unbound cache setup](docs/deployment.md#nsd--unbound-cache-setup).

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
  -H "X-API-Key: $ARCA_DNS_API_KEY" \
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
  -H "X-API-Key: $ARCA_DNS_API_KEY" \
  --data-binary @example.com.zone
```

**Add 1 record (record CRUD via ETag / If-Match)**:

```bash
BASE="http://localhost:8080/api/v1"
API_KEY="$ARCA_DNS_API_KEY"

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
│   │   ├── frr/                 # FRR BGP control
│   │   ├── routing/             # Health-to-routing state machine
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

- [Upgrade guide](docs/upgrade.md)
- [Architecture](docs/architecture.md)
- [Deployment Guide](docs/deployment.md)
- [API Reference](docs/api.md)
- [Operations Guide](docs/operations.md)
- [DNSSEC Management](docs/dnssec.md)
- [Production Readiness and Routing Migration](docs/production-readiness.md)
- [Load and Propagation Tests](deployments/loadtest/README.md)
- [Packaging](docs/packaging.md)
- [Roadmap](ROADMAP.md)

## Contributing

Contributions are welcome! See [docs/contributing.md](docs/contributing.md).

## Contact

For inquiries, open an issue on [GitHub Issues](https://github.com/akam1o/arca-dns/issues). For security reports, use [GitHub Security Advisories](https://github.com/akam1o/arca-dns/security/advisories).

## License

Apache License 2.0

## Roadmap

See [ROADMAP.md](ROADMAP.md) for shipped milestones and future plans.

## Support

For issues and questions, please use the [GitHub issue tracker](https://github.com/akam1o/arca-dns/issues).
