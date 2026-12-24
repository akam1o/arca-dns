# arca-dns roadmap

English | [日本語](ROADMAP.ja.md)

**Manage zones centrally and let each site serve DNS independently.** The
controller manages zones, signs them with DNSSEC and distributes artifacts.
Each site initiates outbound HTTPS connections for synchronization. Local DNS
checks and verified data determine whether the site can continue advertising
routes during a controller outage.

## Shipped in [v0.11.0](https://github.com/akam1o/arca-dns/releases/tag/v0.11.0)

- **Controller high availability:** multiple controllers share a PostgreSQL,
  MySQL or etcd backend and shared artifact/key storage. POSIX file locks
  serialize signing, artifact publication, key generation, assignments, node
  reports, rollout promotion and maintenance writes. Node reports persist under
  `api.assignment_dir/.nodes` and `.rollout` state is shared across
  controllers. See the [upgrade notes](README.md#upgrading-to-0110).
- **Scheduler leadership:** only the controller holding
  `.scheduler-leader.lock` in the shared key directory runs scheduled
  re-signing; a standby takes over after the leader exits or crashes.
- **Failover validation:** zone updates, signing and canary promotion were
  failed over between two controllers with one authoritative result per
  update, non-regressing SOA serials and matching assignment/rollout state on
  both controllers.

### Validation coverage

| Environment | Verified | Still open |
| --- | --- | --- |
| Two controllers + PostgreSQL 17 + NFSv4 | Shared assignments, node reports, maintenance, rollout promotion, scheduler failover and SIGKILL during 8002-record zone signing; SOA serials and signed artifacts matched | |
| Two controllers + etcd v3.6.7 / MariaDB (MySQL) | Shared zone update CAS, assignment CAS, node/maintenance state and split-report canary promotion | |
| Load-balanced controllers (HAProxy) | Concurrent updates, rollout promotion while one backend stopped, peer convergence after restart | |
| Debian 13 and AlmaLinux 10.3 VMs | Offline restart, package upgrades, BIRD compatibility and repeatable Ansible runs | Physical host installation and recovery (deferred to v1.0.0) |
| FRR 10.3 and 10.6.1 on systemd | IPv4/IPv6 BGP and BFD; independent `bgpd`, `bfdd` and `zebra` restart recovery on Debian | Independent daemon restart test on AlmaLinux |
| [Two-node K3s lab](deployments/lab/README.md#v0100-routing-reliability-and-observability-lab) | Live FRR daemon restart and socket replacement recovery without Pod replacement; BFD loss and convergence with BIRD sites | |
| Dual-stack Anycast / Monitoring / IPv6 | Dual-stack UDP/TCP Anycast, per-family withdrawal, BFD loss/convergence; live alerts and promtool tests; end-to-end IPv6 DNS | |

## Proposed milestones

Versions indicate priorities. Dates and scope remain open.

### v0.12.0 — DNSSEC operations and capacity planning

Exercise scheduled key rollover and recovery from an interrupted rollover.
Validate the chain of trust throughout. Publish reproducible load tests with
zone counts, query rates, latency percentiles, resource use and propagation
times for signed updates.

### v1.0.0 — Production readiness and BIRD retirement

BIRD is deprecated. Remove it only after FRR passes the outage tests across
supported deployment methods and operators have a tested migration and rollback
procedure. Publish the supported OS, routing daemon and deployment matrix.
Before production readiness, install and upgrade a physical host, repeat
Ansible with zero changes, then reboot offline. Verify the expected serials
and routes with valid state and no advertisement with corrupt or missing state.
