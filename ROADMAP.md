# arca-dns roadmap

English | [日本語](ROADMAP.ja.md)

**Manage zones centrally and let each site serve DNS independently.** The
controller manages zones, signs them with DNSSEC and distributes artifacts.
Each site initiates outbound HTTPS connections for synchronization. Local DNS
checks and verified data determine whether the site can continue advertising
routes during a controller outage.

## Shipped in [v0.12.0](https://github.com/akam1o/arca-dns/releases/tag/v0.12.0)

- **Scheduled DNSSEC key rollover:** zones can roll ZSK and KSK on a schedule
  with a durable `rollover.json` state machine, double signatures from the
  published key set, a KSK `await_ds` confirmation gate and automatic old-key
  cleanup. Only the leader-elected scheduler advances rollovers, and a persisted
  `needs_resign` flag lets a restarted or failed-over controller re-sign and
  resume an interrupted transition. See the [upgrade notes](README.md#upgrading-to-0120)
  and the [DNSSEC guide](docs/dnssec.md).
- **Chain-of-trust verification:** `dnssec verify-zone` validates parent DS
  records through the DNSKEY RRset and every signed RRset, including zones
  publishing two KSKs during rollover. The CLI also exposes rollover status,
  start, DS confirmation and per-key DS export.
- **Reproducible capacity measurements:** `deployments/loadtest/` provides
  dependency-free DNS query load and signed-update propagation tools. The lab
  published zone/record counts, QPS, latency percentiles, resource use and
  per-agent propagation times in the
  [v0.12 lab results](deployments/lab/README.md#v0120-dnssec-rollover-chain-verification-and-load-lab).

### Validation coverage

| Environment | Verified | Still open |
| --- | --- | --- |
| Two controllers + PostgreSQL 17 + NFSv4 (DNSSEC rollover) | Scheduled ZSK/KSK rollover, dual-KSK signing, `await_ds` gate, per-key DS export, `verify-zone`, `confirm-ds` completion, `needs_resign` recovery after controller restart and scheduler leadership takeover | |
| Load/propagation lab (3 zones, 12 records) | UDP 15,091.8 QPS p99 2.579 ms; TCP 8,559.3 QPS p99 4.163 ms; NSD ~101 MB RSS and ~18% of one vCPU; signed-update propagation p50 3.99 s, max 4.04 s to two agents | |
| Two controllers + PostgreSQL 17 + NFSv4 | Shared assignments, node reports, maintenance, rollout promotion, scheduler failover and SIGKILL during 8002-record zone signing; SOA serials and signed artifacts matched | |
| Two controllers + etcd v3.6.7 / MariaDB (MySQL) | Shared zone update CAS, assignment CAS, node/maintenance state and split-report canary promotion | |
| Load-balanced controllers (HAProxy) | Concurrent updates, rollout promotion while one backend stopped, peer convergence after restart | |
| Debian 13 and AlmaLinux 10.3 VMs | Offline restart, package upgrades, BIRD compatibility and repeatable Ansible runs; v0.12.0 FRR upgrade, Ansible `changed=0`, offline reboot and corrupt-checkpoint rejection/resync | Physical host installation and recovery (deferred to v1.0.0) |
| FRR 10.3 and 10.6.1 on systemd | IPv4/IPv6 BGP and BFD; independent `bgpd`, `bfdd` and `zebra` SIGKILL recovery on both Debian 13 and AlmaLinux 10.3 with receiver withdrawal and local DNS continuity | |
| BIRD to FRR migration/rollback | Debian 13 and AlmaLinux 10.3 sites migrated to FRR with IPv4/IPv6 BGP and BFD, rolled back to BIRD, and migrated again; procedure published in the [production-readiness guide](docs/production-readiness.md) | |
| [Two-node K3s lab](deployments/lab/README.md#v0100-routing-reliability-and-observability-lab) | Live FRR daemon restart and socket replacement recovery without Pod replacement; BFD loss and convergence with BIRD sites | |
| Dual-stack Anycast / Monitoring / IPv6 | Dual-stack UDP/TCP Anycast, per-family withdrawal, BFD loss/convergence; live alerts and promtool tests; end-to-end IPv6 DNS | |

## Proposed milestones

Versions indicate priorities. Dates and scope remain open.

### v1.0.0 — Production readiness and BIRD retirement

BIRD is deprecated. Remove it only after FRR passes the outage tests across
supported deployment methods and operators have a tested migration and rollback
procedure. Publish the supported OS, routing daemon and deployment matrix.
Before production readiness, install and upgrade a physical host, repeat
Ansible with zero changes, then reboot offline. Verify the expected serials
and routes with valid state and no advertisement with corrupt or missing state.
See the [production readiness and routing migration guide](docs/production-readiness.md)
for the supported matrix, migration/rollback procedure and physical-host checklist.
