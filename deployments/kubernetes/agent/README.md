# Kubernetes edge agent

[日本語](README.ja.md)

Run one agent per dedicated Linux edge node. Host NSD owns UDP/TCP 53;
host FRR owns peering. The Pod uses host networking for local DNS probes
and loopback metrics. Keep port 9090 free. No Service, RBAC, cluster DNS or
API token is needed for synchronization or queries. Scheduling and replacing
Pods still requires Kubernetes. Use a trusted namespace permitting hostNetwork
and hostPath, and restrict who can modify the workload or select edge nodes.
Both control sockets grant administrative access even on read-only mounts.

## Prepare each node

1. Use the [agent YAML](../../../configs/agent.example.yaml) with a dedicated
   node ID, API key, site, trusted signature keys and bounded offline policy.
   Initialize assignments and maintenance on the controller if enabled.
   Use HTTPS or a secured local tunnel. Enable NSD, DNS health checks,
   signature verification, metrics on `127.0.0.1:9090` and routing prefix policies.
   Disable Unbound and dnstap. Prepare FRR filters and local routes as in the
   [upgrade notes](../../../README.md#upgrading-to-090). For BIRD use
   `kubectl kustomize ../agent-bird` and disabled-at-boot Static protocols.
   For guarded BIRD deployments apply the same socket patch to the guarded
   or watchdog overlay before deployment.
2. Stop and disable any systemd agent before transferring ownership. Back up
   state. Place the completed YAML at `/etc/arca-edge/agent.yaml` (root:65532,
   0640, parent root-only). Set `nsd.zone_config_path` to
   `/etc/nsd/arca/arca-dns-zones.conf` and include that file in host NSD.
   Prepare `/etc/nsd/arca` and `/var/lib/nsd/zones` (0755) and
   `/var/lib/arca-agent-maintenance` (0700) owned by 65532:65532, including
   existing agent files. Preserve the managed include, checkpoint, hidden
   files and policy. Create an empty include only on a fresh install.
   NSD must read the zones at the same path and traverse parent directories.
3. Start NSD with local control at `/run/nsd/nsd.ctl`, FRR at
   `/run/frr/bgpd.vty` (BIRD: `/run/bird/bird.ctl`). The FRR volume mounts
   `/run/frr` as a directory so the agent reconnects when `bgpd` recreates its
   VTY socket; keep other files there inaccessible to the agent account.
   Replace `supplementalGroups` with the socket GIDs
   (`stat -c %g`); use homogeneous nodes or disjoint selectors per GID pair.
   Restrict directory contents to these daemons. Verify host security policy
   allows access. The agent runs without capabilities, with a read-only root.

## Build and operate

Use a clean build context with a verified Linux agent binary for the node
architecture. The general sync-only agent image lacks NSD tools.

```sh
# From this directory, on a Linux build host with the package installed:
ctx=$(mktemp -d)
cp Dockerfile /usr/bin/arca-dns-agent "$ctx/"
docker build -t localhost/arca-dns-edge:local "$ctx"
# Import into each node runtime or replace image with a published digest.
kubectl apply --dry-run=server -f daemonset.yaml
kubectl apply -f daemonset.yaml
kubectl label node "$NODE" arca-dns.io/edge=true
kubectl get pods -l app=arca-dns-agent -o wide
```

Use immutable image references for upgrades. Apply changes, then replace
one Pod at a time (`OnDelete`), including after atomic config replacement.
Check another site is serving. For a planned drain, request maintenance
and verify withdrawal at the peer. SIGTERM initiates route withdrawal;
allow time for all protocols (up to 10s each plus shutdown overhead;
increase the 60s grace if necessary). Force deletion, SIGKILL or socket
failure can leave the host advertising. Fence the node or withdraw its
routes and verify withdrawal before proceeding. The optional
[host guard](../../route-guard/README.md) handles process death, including SIGKILL.
For a stalled agent that still holds the lock, add the
[route loop watchdog](../../route-guard/README.md#optional-route-loop-watchdog).
A replacement
clears old announcements and checks local health and required zones.
Release maintenance when healthy. Check `/ready`, `/status`, signed SOA,
UDP/TCP answers and peer receipt before touching the next node. Offline
recovery can serve while `/ready` returns 503; never use it as liveness.
Restarting `bgpd`, `bfdd` or `zebra` does not require replacing the Pod: the
agent reconnects to the recreated VTY socket and restores its managed network
statements on the next healthy cycle. Replace the Pod when a mounted directory
is recreated or its configuration changes. New nodes need their own config and
initial sync. State stays on its node.

## Planned handoff between nodes

Use the [handoff runbook](handoff.md) to add a fresh node, verify both
advertisements and drain the source. `check_handoff.py` checks a snapshot of
controller reports; it never changes labels, policies or routes.

## Mixed-site test (2026-12-24)

Starting from the [clean lab](../../lab/README.md#clean-ansible-installation),
we moved the Debian agent to single-node K3s v1.37.4+k3s1 and retained
AlmaLinux systemd and one Debian controller (`0.8.3-next.8`). Use
`check-vm.sh online pod` on Debian and `check-vm.sh online` on EL.
Stop the lab controller, restart the EL agent, remove the Debian edge
label and wait for Pod deletion. The peer lost `192.0.2.53/32` while BGP
stayed Established. Restore the label. Both `offline` checks passed; the
replacement announced about four seconds after checkpoint verification.
Repeat with the checkpoint moved aside while the Pod is absent:
`check-vm.sh rejected pod` confirmed no route. Restart the controller and
repeat online checks. Adding then deleting a temporary A record produced
matching signed files, SOA `2026122403` and working UDP/TCP on both sites.
