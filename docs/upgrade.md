# arca-dns upgrade guide

English | [日本語](upgrade.ja.md)

If you are skipping releases, review each version after your current one in chronological order.

[0.9.0](#upgrading-to-090) · [0.10.0](#upgrading-to-0100) · [0.11.0](#upgrading-to-0110) · [0.12.0](#upgrading-to-0120) · [1.0.0](#upgrading-to-100) · [1.0.1](#upgrading-to-101)

## Upgrading to 1.0.1

This patch fixes the Unbound caching setup; configurations that do not enable
`unbound` need no changes.

- Generated stub-zone files now live in a dedicated directory
  (`unbound.stub_zone.directory`, default `<unbound.config_path dir>/arca-dns`,
  normally `/etc/unbound/arca-dns`). Add this include to `unbound.conf` (or an
  included file):
  ```conf
  include-toplevel: "/etc/unbound/arca-dns/*.conf"
  ```
  Remove old `stub-zone-*.conf` files from the parent directory after
  upgrading. The agent creates the new directory at startup if missing; ensure
  it is readable by the Unbound service user (on SELinux hosts, apply the
  normal Unbound config context, for example `restorecon -R /etc/unbound/arca-dns`).
- For a loopback `unbound.stub_zone.nsd_address` (default `127.0.0.1`), set
  `server.do-not-query-localhost: no` in `unbound.conf`; otherwise Unbound
  rejects the local stub target. Also keep `server.edns-buffer-size: 1232`.
  The agent now validates both effective settings with `unbound-checkconf -o`
  at startup and exits with a clear error if they are missing or wrong.
- Generated per-zone files now include `local-zone: "<zone>" transparent`,
  `domain-insecure: "<zone>"` and `stub-prime: no` so built-in local zones
  (such as `test.`) and undelegated local zones do not return NXDOMAIN or
  SERVFAIL. RRSIGs are still returned to clients. See
  [NSD + Unbound cache setup](deployment.md#nsd--unbound-cache-setup).

## Upgrading to 1.0.0

BIRD support has been removed; FRR is the only routing backend.

- Before upgrading an agent, migrate it to FRR using the
  [pre-1.0 migration and rollback guide](production-readiness.md#pre-10-bird-migration-and-rollback).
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
  the [DNSSEC guide](dnssec.md) for the rollover phases and manual
  recovery procedures.
- Reproducible DNS query load and signed-update propagation tools are in
  [`deployments/loadtest`](../deployments/loadtest/README.md).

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
  [HA guide](api.md#controller-high-availability) for consistency details.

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
- Historical note: BIRD agents restored their managed static protocols after a
  BIRD restart. BIRD was removed in 1.0.0.
- Optional monitoring assets are in
  [`deployments/monitoring`](../deployments/monitoring/README.md): Prometheus
  rules, a Grafana dashboard and a scrape example.
- While route state cannot be confirmed, `/status` reports
  `bgp_control_status: "unknown"` and `bgp_announced: null`, and
  `arca_dns_agent_bgp_routes_announced` is `-1`.

## Upgrading to 0.9.0

Routing remains opt-in.
At 0.9.0, FRRouting (FRR) became the default for new deployments while
existing `bird.enabled: true` configurations still selected BIRD. BIRD was
later removed in 1.0.0; see the 1.0.0 notes above and the
[pre-1.0 migration guide](production-readiness.md#pre-10-bird-migration-and-rollback).
FRR control uses the default VRF and dedicated runtime `network` statements.
Never persist these statements in startup config or save running config while
advertising.
