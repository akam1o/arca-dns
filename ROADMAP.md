# arca-dns roadmap

English | [日本語](ROADMAP.ja.md)

**Manage zones centrally and let each site serve DNS independently.** The
controller manages zones, signs them with DNSSEC and distributes artifacts.
Each site initiates outbound HTTPS connections for synchronization. Local DNS
checks and verified data determine whether the site can continue advertising
routes during a controller outage.

## Shipped in [v0.9.0](https://github.com/akam1o/arca-dns/releases/tag/v0.9.0)

- **Routing:** FRRouting (FRR) is the default backend. Routing remains opt-in.
  Existing `bird.enabled: true` configurations retain BIRD. See the
  [upgrade notes](README.md#upgrading-to-090).
- **Offline operation:** agents can restore verified zones after a restart,
  roll back failed updates and control each prefix according to its required
  zones. `sync.max_offline_duration` bounds offline advertising. DNSSEC
  signature expiry can shorten that window.
- **Site management:** the [controller API](docs/api.md) supports node reports,
  maintenance, signed site assignments and record rollouts to a canary site
  with manual promotion or rollback.
- **Deployment:** the [Ansible role](deployments/ansible/README.md) supports
  rolling DEB/RPM upgrades, optional BFD and receiving-router checks.
  The [DaemonSet](deployments/kubernetes/agent/README.md) runs the agent
  alongside host DNS and routing daemons. A [host guard](deployments/route-guard/README.md)
  and watchdogs cover agent crashes and hangs.

### Validation coverage

| Environment | Verified | Still open |
| --- | --- | --- |
| Debian 13 and AlmaLinux 10.3 VMs | Offline restart, published package upgrades, BIRD compatibility and repeatable Ansible runs | Physical host installation and recovery (deferred to v1.0.0) |
| FRR 10.3 and 10.6.1 on systemd | IPv4 BGP and BFD with FRR and BIRD receivers; withdrawal after agent SIGKILL on Debian | Independent daemon failures and recovery |
| [Two-node K3s lab](deployments/lab/README.md#two-node-k3s-forwarding-and-abrupt-loss) | IPv4 Anycast, ECMP, BFD and node loss with BIRD; FRR manifests rendered and tested | Live FRR tests on Kubernetes |
| IPv6 | Selective withdrawal of an FRR `network` statement | End-to-end Anycast DNS over UDP and TCP |

## Proposed milestones

Versions indicate priorities. Dates and scope remain open.

### v0.10.0 — Routing reliability and observability

| Priority | Work | Completion criteria |
| --- | --- | --- |
| P0 | FRR on K3s and systemd | Restart `bgpd`, `bfdd` and `zebra` separately. Recover from VTY socket replacement without manual Pod replacement. Compare agent status with peer routes and DNS answers throughout. |
| P0 | Dual-stack Anycast | Query one IPv4 and one IPv6 VIP over UDP and TCP through an ECMP router. Fail each address family separately and verify that the other keeps serving. Measure loss and convergence with and without BFD. |
| P1 | Monitoring | Publish Prometheus rules, Grafana dashboards and alert examples. Trigger and clear alerts for stale sync, SOA divergence, approaching signature and offline deadlines, DNS failures and BGP/BFD loss. |

Physical host installation, upgrades and offline reboot verification are
deferred to v1.0.0 production readiness; VM tests cover routing, DNS and sync
failure behaviour for this milestone.

**Combined outage test:** disconnect both sites from the controller beyond
`max_staleness`. Confirm that a sync alert fires while healthy sites keep
advertising within the offline window. Stop DNS at one site and verify that
only its paths disappear. Test expiry of required zone data separately, then
reconnect and verify that both sites converge before resuming advertisements.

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
