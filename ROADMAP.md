# arca-dns roadmap

English | [日本語](ROADMAP.ja.md)

**Manage zones centrally and let each site serve DNS independently.** Operators
should be able to choose VMs, bare metal, or Kubernetes for each point of
presence (PoP). A site should need only outbound HTTPS to the controller for
zone synchronization. DNS queries and local routing decisions must continue
without a live connection to the control plane.

## Starting point

The [current architecture](docs/architecture.md) already separates the
controller (zone management, DNSSEC signing, artifact distribution) from the
agent (zone synchronization, local DNS checks, BIRD control). The controller
has Kubernetes manifests and a Compose example. Hosts can use the existing
[DEB/RPM packages and systemd units](docs/packaging.md).

The priorities below describe planned work, in order, without release dates.
Each milestone includes a test for completion. For installation instructions,
see the [deployment guide](docs/deployment.md).

## P0 — Keep healthy sites online during controller outages

**In progress:** [bounded offline routing](docs/architecture.md#failure-scenarios)
is available through `sync.max_offline_duration`. The agent supports verified
rollback and [per-prefix routing](docs/operations.md#per-prefix-routing).
CI checks route isolation with two BIRD peers. A full two-site outage test
with the controller, DNS servers and BGP peers together remains open.

Separate three signals in agent metrics, status responses, and routing decisions:

| Signal | What the agent checks |
| --- | --- |
| Serving health | Can the local DNS service return the expected answers? |
| Sync health | When did the last successful sync occur? Which updates failed? |
| Data validity | Are the active zones verified and within their serving limits, including DNSSEC signature lifetimes? |

Define the following behavior for sites where the agent controls BGP:

| Event | Expected behavior |
| --- | --- |
| Controller unreachable or sync exceeds `max_staleness` | Alert on sync health. Keep serving and advertising while serving health and data validity pass. |
| New artifact fails verification or reload | Keep or restore the last successfully applied version. Report the failed update. |
| Local DNS checks repeatedly fail | Withdraw routes after the failure threshold. Require the recovery threshold before advertising again. |
| DNSSEC signatures approach expiry | Alert before expiry. Define which zones are required for each advertised prefix and withdraw an affected prefix if required data expires. |

Document the policy and its migration path for existing deployments. Include
unsigned zones, maximum offline duration, and the impact of multiple zones
sharing one Anycast address.

**Done when:** disconnect two sites from the controller for longer than
`max_staleness`. Verify DNS answers, sync alerts, and continued advertisements
at both sites. Stop DNS at one site and verify that only its routes disappear.
Test expiry separately with a controlled clock.

## P1 — Make VM and bare-metal deployments reproducible

**In progress:** [offline restart](docs/operations.md#offline-restart) is opt-in.
Automated tests cover recovery, rejection of invalid state and reconnection.
The [VM lab](deployments/lab/README.md) verified offline guest reboots on Debian
13 and AlmaLinux 10.3, upgrades from v0.8.2 to a development snapshot, and
route expiry and deletion reconciliation across two sites sharing a controller.
The lab also verified IPv4 Anycast forwarding through a Linux ECMP router,
single-site NSD outages and sequential package updates with the same application
code. Bare-metal testing remains open.

- Publish a tested OS and package matrix for DEB/RPM + systemd. Document
  permissions, persistent paths, and NSD, optional Unbound, and BIRD setup.
- Persist the last verified and successfully applied zone versions and the
  metadata needed to restore them. Commit state atomically and record deletions
  so a restart cannot bring back a removed zone.
- On startup, validate local state and check DNS answers before advertising.
  With no valid local state and no controller, keep routes withdrawn.
- Keep one agent binary, configuration schema, and HTTPS API across deployment
  methods. Leave process supervision and host provisioning to deployment tools.

**Done when:** install and upgrade an agent on both a VM and a bare-metal
host. Reboot each with the controller offline, verify the expected zone serials
and routes, then reconnect and verify convergence. Repeat with missing or
corrupt state and confirm that the node stays out of rotation.

## P2 — Manage sites and automate host deployment

- [Node inventory](docs/api.md#node-inventory-opt-in) is available with
  configured IDs and labels. Two VM sites verified reporting of SOA serials,
  sync time, DNS health, data validity and route state, including stale reports.
- [Site assignments](docs/api.md#site-assignments) are opt-in. Two VM sites
  verified selective distribution and explicit removal after reconnect.
- [Per-node maintenance](docs/api.md#node-maintenance-opt-in) is implemented.
  Two VM sites verified continued service and recovery during withdrawal.
- [Record rollouts](docs/api.md#record-rollouts) support one canary site,
  manual promotion and rollback. Two VMs verified that DNS failures and
  stale observations block promotion.
- The [Ansible role](deployments/ansible/README.md) manages packages, configuration,
  services and rolling upgrades. Both upgrades and [clean installations](deployments/lab/README.md#clean-ansible-installation)
  on three VMs converged with zero changes on replay. Physical hosts remain untested.

**Done when:** provision two sites, run the role again with no changes, and
deploy a zone update to one site. Verify that a failed canary stops rollout,
that rollback restores the expected DNS answers, and that draining one node
leaves its peers serving.

## P3 — Add Kubernetes as an agent deployment option

Verified the [DaemonSet](deployments/kubernetes/agent/README.md) with a systemd
site on one controller, including offline replacement, withdrawal and refusal
to advertise without a checkpoint. A separate [two-node K3s handoff](deployments/kubernetes/agent/handoff.md)
verified zone updates and DNS answers while the Kubernetes API was down.

- Provide a DaemonSet example using the same agent and configuration as host
  deployments. Document host networking, port 53 ownership, BIRD socket
  access, minimum privileges, and node-local persistence.
- Define route withdrawal on pod termination and recovery after rescheduling.
  Keep the Kubernetes API out of the zone synchronization and DNS query paths.

**Done when:** operate a Kubernetes site and a systemd site against one
controller. Run the same outage and recovery tests at both sites, then replace
an agent pod and verify that it advertises only after local validation succeeds.
