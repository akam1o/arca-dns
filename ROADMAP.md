# arca-dns roadmap

English | [日本語](ROADMAP.ja.md)

**Manage zones centrally and let each site serve DNS independently.** The
controller manages zones, signs them with DNSSEC and distributes artifacts.
Each site initiates outbound HTTPS connections for synchronization. Local DNS
checks and verified data determine whether the site can continue advertising
routes during a controller outage.

## Shipped in [v0.10.0](https://github.com/akam1o/arca-dns/releases/tag/v0.10.0)

- **Routing reliability:** FRR daemons (`bgpd`, `bfdd`, `zebra`) can be
  restarted independently on systemd and K3s. The Kubernetes agent mounts
  `/run/frr` as a directory, reconnects after VTY socket replacement without
  Pod replacement and restores its managed routes. BIRD agents also restore
  managed static protocols after a BIRD restart. See the
  [upgrade notes](README.md#upgrading-to-0100).
- **Dual-stack Anycast:** IPv4 and IPv6 VIPs work over UDP and TCP through an
  ECMP router. Per-prefix policies withdraw each address family separately;
  loss and convergence were measured with and without BFD.
- **Observability:** the agent reports offline deadline, per-zone SOA serial
  and FRR daemon/BGP/BFD metrics. `deployments/monitoring/` publishes
  Prometheus rules, a Grafana dashboard, a scrape example and promtool alert
  tests for stale sync, SOA divergence, deadlines, DNS failures and routing
  loss.
- **Outage validation:** combined controller-outage tests verified stale-sync
  alerts, continued advertising within the offline window, single-site DNS
  withdrawal, offline deadline expiry and convergence after reconnect.

### Validation coverage

| Environment | Verified | Still open |
| --- | --- | --- |
| Debian 13 and AlmaLinux 10.3 VMs | Offline restart, package upgrades, BIRD compatibility and repeatable Ansible runs | Physical host installation and recovery (deferred to v1.0.0) |
| FRR 10.3 and 10.6.1 on systemd | IPv4/IPv6 BGP and BFD; independent `bgpd`, `bfdd` and `zebra` restart recovery on Debian | Independent daemon restart test on AlmaLinux |
| [Two-node K3s lab](deployments/lab/README.md#v0100-routing-reliability-and-observability-lab) | Live FRR daemon restart and socket replacement recovery without Pod replacement; BFD loss and convergence with BIRD sites | |
| Dual-stack Anycast | IPv4 and IPv6 VIP queries over UDP/TCP through ECMP, per-family withdrawal, BFD loss/convergence | |
| Monitoring | Live DNS, BGP/BFD and stale-sync alerts; promtool firing/clearing tests for all 15 rules | |
| IPv6 | End-to-end Anycast DNS over UDP and TCP | |

## Proposed milestones

Versions indicate priorities. Dates and scope remain open.

### v0.11.0 — Controller high availability

Run two controllers against shared database and artifact storage. Fail over
during a zone update, signing and canary promotion. Verify that each update
has one authoritative result, SOA serials never regress and both controllers
agree on assignments and rollout state.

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
