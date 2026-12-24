# Planned edge node handoff

[日本語](handoff.ja.md)

Each selected node runs its own DaemonSet Pod. Bring up a second node in
the same site before retiring the first. A cordon or Pod deletion alone
does not move a DaemonSet workload. If the old host is unreachable, fence
it and check the actual routes. This procedure requires both nodes online.

Prepare the [edge prerequisites](README.md) on the target without the edge
label. Give it a unique node ID and API key in the controller inventory.
Use the same site, required zones and prefix policies. Start with empty
state. Never copy credentials, checkpoint or maintenance state from the
source. Initialize [maintenance](../../../docs/api.md#node-maintenance-opt-in)
**enabled** for the target before labeling it. Leave the source serving.
Check that other sites can sustain the load.

## Check each phase

Freeze zone, policy and inventory changes except the planned maintenance
operations. From this directory, set `BASE` to the trusted controller API
ending in `/api/v1`. Read `REVISION` from `GET /sites/:site/assignment`
and the expected serials from the published zones. Use a protected header
file. Replace the example values; repeat `--soa` and `--prefix` for the
complete sets. Run under Bash with Python 3.11+ and synchronized clocks.

```bash
set -o pipefail
check() {
  curl -fsS -H @/root/admin.hdr "$BASE/nodes" |
    python3 check_handoff.py "$1" deb-new edge-new --site deb \
      --revision "$REVISION" --soa lab.test.=2026122403 --prefix 192.0.2.53/32
}
```

Each check reads one snapshot. It requires recent reports and health checks
under 30 seconds old, matching applied policies, valid online data, the
specified assignment and complete SOA and prefix maps. Missing detail
(including maps omitted above 128 entries) blocks the check. It cannot
verify signatures or peer receipt. At **every** step, verify the signed
files, authoritative UDP/TCP answers and routes at the receiving peers.
Wait for two matching observations with distinct report timestamps before
proceeding. Stop on any error.

| Step | Source | Target | Command |
|---|---|---|---|
| `kubectl label node "$NEW" arca-dns.io/edge=true`, wait for sync | advertising | held, DNS ready | `check prepare` |
| Release target maintenance | advertising | advertising | `check overlap` |
| Enable source maintenance | held, DNS ready | advertising | `check drained` |

Only after the last check remove the source label:
`kubectl label node "$OLD" arca-dns.io/edge-`. Wait for the old Pod to
disappear. Recheck target DNS and peer receipt. Keep the source held until
retirement. Before draining, a failed target can be put back on hold.
After draining, restore the old label if necessary and reverse the procedure
with swapped node IDs and fresh expectations. Never remove the last verified
advertisement. Emergency recovery requires independent peer checks.

## Lab evidence

On 2026-12-24 we used two Debian 13 K3s v1.37.4+k3s1 nodes and an AlmaLinux
systemd site with one controller. Each node had its own loopback BGP peer.
The fresh worker started disconnected with no checkpoint: `check-vm.sh
rejected pod` verified no route. After connection `held pod` verified DNS
and no advertisement. The overlap check correctly failed before release.
During the drain, 64 UDP queries, 64 TCP queries and 64 peer route checks
passed at the target. After source removal we stopped the K3s server,
added and removed a temporary A record on the DNS controller and observed
serials `2026122404` and `2026122405` on the worker and systemd site.
The worker container ID stayed unchanged. This tests local peers and direct
queries, without a shared external Anycast path.

A [separate forwarding test](../../lab/README.md#two-node-k3s-forwarding-and-abrupt-loss)
measured DNS failures and route convergence through a common virtual router
during maintenance and worker VM pauses, with and without BFD.
