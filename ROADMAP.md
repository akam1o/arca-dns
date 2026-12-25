# arca-dns roadmap

English | [日本語](ROADMAP.ja.md)

**Manage zones centrally and let each site serve DNS independently.** The
controller manages zones, signs them with DNSSEC and distributes artifacts.
Each site initiates outbound HTTPS connections for synchronization. Local DNS
checks and verified data determine whether the site can continue advertising
routes during a controller outage.

## Shipped in [v1.0.0](https://github.com/akam1o/arca-dns/releases/tag/v1.0.0)

- **BIRD retirement and FRR-only routing:** the deprecated BIRD backend was
  removed. Agents reject legacy `bird` configuration, packages depend on FRR,
  and `guard-routes`, Ansible and Kubernetes manifests use FRR only. The
  `bird_config` status field and BIRD configuration metrics were removed.
  See the [upgrade notes](docs/upgrade.md#upgrading-to-100) and the
  [pre-1.0 migration and rollback guide](docs/production-readiness.md#pre-10-bird-migration-and-rollback).
- **FRR outage validation:** independent `bgpd`, `bfdd` and `zebra` SIGKILL
  recovery was verified on Debian 13 (FRR 10.3) and AlmaLinux 10.3 (FRR 10.6.1,
  SELinux enforcing) with receiver IPv4/IPv6 withdrawal and local DNS
  continuity.
- **Production readiness matrix and migration:** the supported OS, routing
  daemon and deployment matrix is published in the
  [production-readiness guide](docs/production-readiness.md), together with
  tested BIRD-to-FRR migration/rollback steps, offline reboot and
  corrupt-checkpoint recovery, Ansible zero-change replay and a recommended
  operator acceptance checklist for physical hardware.
- **Unbound cache setup fix (v1.0.1):** generated stub-zone files moved to a
  dedicated included directory, generated configs add `local-zone transparent`,
  `domain-insecure` and `stub-prime: no`, and startup validates effective
  `edns-buffer-size` and `do-not-query-localhost` settings. See the
  [1.0.1 upgrade notes](docs/upgrade.md#upgrading-to-101).

### Validation coverage

| Environment | Verified | Still open |
| --- | --- | --- |
| Two controllers + PostgreSQL 17 + NFSv4 (DNSSEC rollover) | Scheduled ZSK/KSK rollover, dual-KSK signing, `await_ds` gate, per-key DS export, `verify-zone`, `confirm-ds` completion, `needs_resign` recovery after controller restart and scheduler leadership takeover | |
| Load/propagation lab (3 zones, 12 records) | UDP 15,091.8 QPS p99 2.579 ms; TCP 8,559.3 QPS p99 4.163 ms; NSD ~101 MB RSS and ~18% of one vCPU; signed-update propagation p50 3.99 s, max 4.04 s to two agents | |
| Two controllers + PostgreSQL 17 + NFSv4 | Shared assignments, node reports, maintenance, rollout promotion, scheduler failover and SIGKILL during 8002-record zone signing; SOA serials and signed artifacts matched | |
| Two controllers + etcd v3.6.7 / MariaDB (MySQL) | Shared zone update CAS, assignment CAS, node/maintenance state and split-report canary promotion | |
| Load-balanced controllers (HAProxy) | Concurrent updates, rollout promotion while one backend stopped, peer convergence after restart | |
| Debian 13 and AlmaLinux 10.3 VMs | Offline restart, package upgrades, BIRD compatibility and repeatable Ansible runs; v0.12.0 FRR upgrade, Ansible `changed=0`, offline reboot and corrupt-checkpoint rejection/resync | |
| FRR 10.3 and 10.6.1 on systemd | IPv4/IPv6 BGP and BFD; independent `bgpd`, `bfdd` and `zebra` SIGKILL recovery on both Debian 13 and AlmaLinux 10.3 with receiver withdrawal and local DNS continuity | |
| BIRD to FRR migration/rollback | Debian 13 and AlmaLinux 10.3 sites migrated to FRR with IPv4/IPv6 BGP and BFD, rolled back to BIRD, and migrated again; procedure published in the [production-readiness guide](docs/production-readiness.md) | |
| BIRD removal (v1.0.0) | Candidate agent rejected legacy BIRD YAML, kept FRR IPv4/IPv6 BFD routing and DNS healthy, and removed `bird_config`/BIRD config metrics on Debian 13 and AlmaLinux 10.3 | |
| Unbound cache setup (v1.0.1) | Generated stub files included from a dedicated directory; loopback `do-not-query-localhost: no`, effective EDNS 1232 and transparent local-zone validated on Debian 13 (cache hits and update flush) and AlmaLinux 10.3 SELinux | |
| [Two-node K3s lab](deployments/lab/README.md#v0100-routing-reliability-and-observability-lab) | Live FRR daemon restart and socket replacement recovery without Pod replacement; BFD loss and convergence with BIRD sites | |
| Dual-stack Anycast / Monitoring / IPv6 | Dual-stack UDP/TCP Anycast, per-family withdrawal, BFD loss/convergence; live alerts and promtool tests; end-to-end IPv6 DNS | |
