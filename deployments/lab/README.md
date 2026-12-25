# Offline restart lab

Use **fresh disposable guests only**. The setup script replaces NSD, BIRD and
arca-dns configuration and changes service startup settings. It requires root.
Each VM runs its own controller, agent, NSD and two BIRD processes. The
controller API is unauthenticated on loopback; do not share the VM with
untrusted users or forward its ports. Unbound is installed but inactive.

| Guest hostname | Tested OS (amd64) | NSD | BIRD | DNS endpoint |
|---|---|---|---|---|
| `arca-dns-lab-deb` | Debian 13 | 4.12.0 | 2.17.6 | `127.0.0.1:5353` |
| `arca-dns-lab-rpm` | AlmaLinux 10.3, SELinux enforcing | 4.15.4 | 3.4.1 | `127.0.0.1:53` |

Use 2 vCPUs, 2 GiB RAM, 10 GiB persistent disk and a synchronized clock.
Build the snapshot with GoReleaser as described in [packaging](../../docs/packaging.md).
Copy the matching package and both scripts to the VM. On Debian, mask the DNS
services before installation to prevent package defaults from listening on the LAN:

```sh
systemctl mask nsd unbound bird
apt-get update
apt-get install -y bind9-dnsutils curl openssl python3 ./arca-dns*.deb
```

On AlmaLinux:

```sh
dnf install -y epel-release
dnf install -y bind-utils curl-minimal openssl python3 ./arca-dns*.rpm
```

Run `bash configure-vm.sh` once. After convergence run `bash check-vm.sh online`.
The script checks the controller's ability to read a signed artifact, database
ownership, readiness, DNS answers (UDP and TCP), presence of an SOA RRSIG and
the receiver's BGP table. BIRD peers use `127.0.0.1` and `127.0.0.2` on TCP 1179.
The test prefix is a blackhole route without a kernel protocol. An `unreachable`
next hop on the receiver is expected. This checks receipt, not packet forwarding.

## Clean Ansible installation

This is an independent alternative to the single-guest bootstrap above.
Use three fresh cloud guests: `arca-clean-ctrl` and `arca-clean-deb` on
Debian 13, `arca-clean-rpm` on AlmaLinux 10.3 (SELinux enforcing). Do **not**
run `configure-vm.sh` on them. The test uses only loopback listeners and
dedicated lab credentials. Keep the ECMP overlay down.

1. Verify that `arca-dns`, `nsd`, `unbound` and `bird2` (EL: `bird`) are
   absent with `dpkg-query -W` or `rpm -q`. Install the
   [Ansible prerequisites](../ansible/README.md), `bind9-dnsutils` on the
   Debian agent and `epel-release` and `bind-utils` on EL. Mask `nsd`,
   `unbound` and `bird` on the dedicated controller before deployment.
2. Use the shared-controller topology below, with a new admin credential,
   per-node API keys and artifact key. Encrypt each arca-dns YAML file using
   `ansible-vault encrypt`. Configure the two agents for distinct sites,
   maintenance, bounded offline recovery and `lab.test.`. Use the NSD and
   BIRD main configurations from `configure-vm.sh` as separate inputs,
   substituting the DNS ports in the table. Set `arca_expected_prefixes`
   to `["192.0.2.53/32"]`.
3. Run `site.yml --limit arca_controllers` with the lab inventory and Vault
   credentials. Establish loopback SSH forwarding, create the signed zone,
   assign `lab.test.` to both sites and initialize both maintenance policies
   with `enabled:false`. Run `site.yml --limit arca_agents`.
4. On each agent install the isolated `receiver.conf` and `arca-lab-receiver.service`
   from `configure-vm.sh`, enable and start the receiver, and install
   `check-vm.sh` as `/usr/local/sbin/arca-lab-check`. Add
   `arca_verify_argv: [/usr/local/sbin/arca-lab-check, online]` to the agent
   group. Repeat the full play and require zero changes on each host.
5. Disconnect the forwards and reboot both lab agents. After recovery
   thresholds, run `arca-lab-check offline` as root on each guest, then
   reconnect and rerun the full play. Verify both reports are recent and
   that the signed files have identical hashes.

On 2026-12-24 both agents restored the verified checkpoint before advertising.
The peer received the route, SOA serial `2026122401` and its RRSIG were present,
and UDP and TCP returned `192.0.2.80`. The offline readiness probe returned
503 as expected. Reconnection returned both sites to online operation.

## Reboot with no controller

1. Run `systemctl disable --now arca-dns-controller` and record the `last_sync`
   and `data_deadline` fields from `curl -fsS 127.0.0.1:9090/status`. Confirm
   `/var/lib/nsd/zones/.arca-dns-checkpoint.json` exists. Run `systemctl reboot`.
2. After login run `bash check-vm.sh offline`. Check that the boot ID changed,
   the original SOA serial and timestamps were preserved, and `/ready` is 503.
   The offline window is one hour from the last successful sync.
3. For the negative test stop `arca-dns-agent`, move the checkpoint out of the
   zone directory and optionally replace it with malformed JSON. Start the agent
   and run `bash check-vm.sh rejected`. The route must be absent even if NSD
   still answers locally. Never restore the old checkpoint manually.
4. Run `systemctl enable --now arca-dns-controller`. Allow two sync intervals,
   then run `bash check-vm.sh online`. Check for a new checkpoint and HTTP 200.

The 2026-12-24 Proxmox run used the `0.8.3-next` snapshot with the systemd
ownership fix. Both guests passed the reboot and reconnection checks. The
Debian guest exercised a missing checkpoint and AlmaLinux a corrupt one.
Physical host reboot and external Anycast forwarding were outside that lab's scope.

## Upgrade and shared controller follow-up

On disposable guests with snapshots, we staged the published v0.8.2 packages
over existing lab state with the agent stopped. We ran the old controller and
recorded the SHA-256 of the signed response and both edited YAML files. Stop the
controller before upgrading with `dpkg --force-confold -i ./new.deb` or
`rpm -U ./new.rpm`. Compare the YAML hashes before starting either service.
With the original RPM the operator file moved to `.rpmsave`. With the corrected
RPM the new example went to `.rpmnew`. Both corrected packages preserved the
configuration and signed response hashes and passed the online check. This
exercise did not cover live upgrades or databases initialized by v0.8.2.

For the three-VM test, run a dedicated controller on a third guest with the
agent, NSD, Unbound and BIRD disabled. Use the same SQLite and DNSSEC settings
as the local lab, enable API authentication with distinct admin and agent keys,
and create `lab.test.` using the admin key. On each site:

1. Disable and stop the local controller. Pin the remote SSH host key, use a
   dedicated forwarding account and restrict each site key to the API destination.
   Supervise `ssh -NT -o ExitOnForwardFailure=yes -L 127.0.0.1:18080:127.0.0.1:8080 user@controller`
   with systemd. On AlmaLinux we used a user unit with lingering enabled.
2. Set `controller.url` to `http://127.0.0.1:18080`, set the agent API key and
   replace `sync.controller_signature_keys.primary` with the shared controller's
   artifact key. Restart the agent. Run `bash check-vm.sh online` and compare
   both zone hashes with the controller's signed download.
3. For an accelerated expiry test set `max_offline_duration: 40s`, restart
   both agents and wait for online checks to pass. Stop the remote controller,
   restart the agents and run `bash check-vm.sh offline` before expiry. After
   the deadline and health thresholds, run `bash check-vm.sh expired`. Both
   peers lost the route with BGP still established; withdrawal was logged
   about 2–3 seconds after the deadline. Restart the controller and verify online.
4. Create a second zone `retire.test.` on the controller. Verify both SOAs,
   disconnect one tunnel, then delete the second zone with its current ETag.
   The connected site returned REFUSED while the disconnected site still
   served its SOA. Reconnect and verify REFUSED on both. Restore the one-hour
   window, restart the agents, resync and repeat the offline reboot test,
   keeping the shared controller stopped until both sites have been checked.
   Both guests preserved their deadlines and returned REFUSED for the deleted
   zone after reboot. Restart the shared controller and check both sites online.

## IPv4 Anycast forwarding and rolling updates

Run `ecmp.sh` as root on the disposable shared-controller lab only. It restarts
NSD, BIRD and the agent. Use the hostnames above and `arca-dns-lab-ctrl`.
Install `wireguard-tools` and `iproute2` (`iproute` on AlmaLinux), `nftables`
on both sites, and BIRD 2 and `bind9-dnsutils` on the Debian controller.
Reserve `198.18.0.0/30`, `198.18.1.0/30`, `198.18.2.0/30` and `192.0.2.53/32`
for this test. Require direct IPv4 connectivity from controller to sites
on UDP 51953. Use fresh guests without other firewall rules or routing services.

The controller guest hosts two network namespaces. `arca-client` sends DNS
queries over a veth pair to `arca-edge`, where BIRD learns the same /32 over
two eBGP sessions. Only that namespace enables IP forwarding, L4 ECMP hashing
and BIRD kernel export. Each encrypted link carries one next hop. Site nftables
rules restrict the test addresses to the corresponding WireGuard interface.
NSD returns `site1` (Debian) or `site2` (AlmaLinux) in EDNS NSID.

1. On each guest run `bash ecmp.sh key` once. Exchange the printed public keys
   over the management connection. Private keys stay in `/run/arca-ecmp`.
2. On each DNS site run `bash ecmp.sh site "$CTRL_PUBLIC_KEY"`. On the controller:

   ```bash
   bash ecmp.sh edge "$DEB_PUBLIC_KEY" "$DEB_IP" "$RPM_PUBLIC_KEY" "$RPM_IP"
   bash ecmp.sh check both  # after BGP and health checks converge
   ```

3. Stop NSD on Debian. After withdrawal run `bash ecmp.sh check site2` on the
   controller. Start NSD again and require `check both` before repeating on
   AlmaLinux with `check site1`. Always restore NSD. Each check verifies the
   kernel next hops and 32 authoritative A answers per transport, including
   the expected NSIDs. The split varies with source ports.
4. For a rolling update run `bash ecmp.sh monitor` on the controller in a
   separate terminal. Stop only `arca-dns-agent` on one site. Require the
   other site to pass the single-site check before installing the new package.
   Verify the configuration checksum, start the agent, then require both
   `check-vm.sh online` on the updated site and `ecmp.sh check both` on the
   controller before touching its peer. If a check fails, stop the rollout.
   Remove `/run/arca-ecmp/monitor` on the controller to finish sampling
   (also bounded to 3,000 pairs). Any failed probe fails the monitor.
5. Run `bash ecmp.sh clean` on all three guests, including after failures,
   before reboot. Verify the sites with `bash check-vm.sh online`.

On 2026-12-24 each NSD outage left one working path after convergence.
Both sites resumed serving after recovery. During a separate rolling update
from `0.8.3~next` to `0.8.3~next.1` (same application code, different snapshot
version), 353 UDP and 353 TCP probes returned correct authoritative answers.
This measures sampled availability during planned maintenance. It does not
establish zero loss during unexpected failures, compatibility between different
application revisions, or behavior on a physical router.

### Two-node K3s forwarding and abrupt loss

Use the [planned handoff](../kubernetes/agent/handoff.md) nodes in the same
site. In this topology `arca-clean-ctrl` hosts the DNS controller, client
and common router, `arca-clean-deb` is `site1` and `arca-clean-edge` is
`site2`. Use only isolated disposable guests. Install the overlay dependencies
above, Python 3 and `procps`. Ensure the VIP and test prefixes do not overlap
the Pod and Service networks. Keep the K3s API and management connections
separate from the overlay.

1. Provision host files and local peers as for the DaemonSet. Stop and
   disable both systemd agents. Set up the `key`, `site` and `edge` steps
   above **before** creating Pods: restarting NSD and BIRD can replace socket
   directories. For these guest names `ecmp.sh` leaves agent startup to K3s.
   Start the route guards and deploy the DaemonSet. Verify both nodes are
   serving and run `bash ecmp.sh check both`.
2. On the controller guest run `python3 sample_ecmp.py 60 > /root/samples.log`.
   The sampler issues independent, single-attempt UDP and TCP queries about
   every 200 ms with a one-second dig timeout. It samples kernel next hops
   about every 50 ms. UTC `paths` lines print on change; DNS results print
   after sampling, timestamped at query start. Require authoritative answers
   with the expected address and NSID. Exit 1 indicates a failed sample;
   inspect the counts and timestamps. Verify the baseline and final routing
   states separately with `ecmp.sh check`.
3. During the planned run hold `site2`, check `site1`, then release `site2`
   and check `both`. In a separate run pause only the disposable worker VM
   from the hypervisor with the other path healthy. Record synchronized UTC
   times before and after the pause command. Verify single-path forwarding
   after convergence. Always resume the VM, including on failure. Check
   both peers, controller reports and signed DNS again.
4. Delete the DaemonSet, wait for Pod termination and run `ecmp.sh clean`
   on all guests. Repeat with `ECMP_BFD=on` on **both** `site` invocations
   and `edge`. BGP uses a 9s hold timer, 3s keepalive and graceful restart
   disabled. The optional BFD session uses 200 ms and multiplier 3 on test
   links. Require both sessions Up using `ip netns exec arca-edge birdc
   -s /run/arca-ecmp/bird.ctl show bfd sessions`. Clean up as above.

#### Observations (2026-12-24)

Debian 13, BIRD 2.17.6, K3s v1.37.4+k3s1, one run per scenario. The client
queried `192.0.2.53` through the common router. Counts include the healthy
part of each run. The planned run lasted 46 seconds; each pause run lasted
21 seconds. Loss means a failed DNS probe, including timeouts.

| Scenario | UDP failures | TCP failures | First site1-only route after pause command returned |
|---|---:|---:|---:|
| Maintenance and release | 0/223 | 0/223 | n/a |
| Worker pause, BGP only | 19/102 | 11/102 | 6.135 s |
| Worker pause, BGP with BFD | 2/102 | 1/102 | 0.592 s |

The pause commands themselves took 0.645 and 0.649 s respectively. These
are sampled times across synchronized hypervisor and router clocks; the
exact instant the guest froze is unknown. BIRD reported `Hold timer expired`
and `BFD session down` respectively. After each withdrawal all 32 UDP and
32 TCP verification queries reached site1. On resume, check guest clock
sync and allow for BGP error backoff: BFD was already Up while BGP was
still Idle. Require both next hops and both NSIDs before another drain.
VM pause simulates loss of all guest processing. These samples do not
establish physical router performance or a production timer recommendation.

## Node status checks

Configure [node reporting](../../docs/api.md#node-inventory-opt-in) with a
separate agent key per guest. On the controller use a root-only header file
containing `X-API-Key: <admin key>` and run:

```sh
curl -fsS -H @/root/admin.hdr http://127.0.0.1:8080/api/v1/nodes | python3 -m json.tool
```

In the three-guest lab both agents reported the same `lab.test.` serial.
Stopping the Debian SSH tunnel for over 30 seconds changed only its state to
`stale`; local DNS and routing remained healthy. Restarting the tunnel restored
`recent`. Stopping NSD on AlmaLinux left reports `recent` with `dns_healthy`
and `bgp_announced` both false. Start NSD again and check both nodes. A site
key must receive HTTP 403 for listing nodes or reporting for the other site.

## Site assignments

With the ECMP overlay removed, follow [site assignments](../../docs/api.md#site-assignments)
to assign `lab.test.` to both sites. Create a second zone `canary.test.` and
assign it only to `a`. On 2026-12-24 Debian answered authoritative SOA while
AlmaLinux returned REFUSED. Site `b` received 403 for the unassigned artifact,
metadata, other node's assignment and global summary. Omission returned 409;
a stale ETag returned 412. After assigning both sites, signed file hashes matched.

Disconnect `b` and restart its agent, explicitly remove `canary.test.` at `b`,
then restart the controller. Verify offline DNS and BGP before reconnecting.
After reconnect, only `a` should answer for the canary. Remove it explicitly
at `a`, check both reports against their assignment revisions, then delete
the test zone. Both sites retained `lab.test.` and resumed normal reporting.

## Signed record rollout

Keep the overlay down and assign `lab.test.` to both sites. Follow the
[rollout API](../../docs/api.md#record-rollouts) using a temporary `stage`
A record. Query `stage.lab.test.` with `dig +norecurse +dnssec` at
`127.0.0.1` on each guest (Debian port 5353, AlmaLinux port 53).

On 2026-12-24 only the Debian canary answered `192.0.2.81` with an RRSIG.
Restarting the controller retained the candidate. Stopping Debian NSD and
waiting for its failed report blocked promotion (409). Rollback, then NSD
restart, restored NXDOMAIN at both sites with a higher serial. A healthy
AlmaLinux canary was promoted and both signed file hashes matched.

With two healthy reports required, promote `192.0.2.83` from Debian, then
stage an update to `192.0.2.84` in AlmaLinux. Disconnect its controller
tunnel after it applies the change. Wait for `stale`, verify promotion
returns 409 and roll back. The isolated agent may still serve `.84` until
reconnect. Require `.83` at both sites before deleting the temporary record
with its current ID and the published ETag. Run `arca-lab-check online` at
each site and verify identical signed files and SOAs.

## Maintenance with ECMP

Enable [node maintenance](../../docs/api.md#node-maintenance-opt-in) before
setting up the temporary ECMP overlay. Initialize both nodes with `enabled:false`.
Verify `ecmp.sh check both`, request maintenance for the Debian site, wait for
`maintenance_confirmed:true` and run `bash ecmp.sh check site2`. Verify the
Debian NSD still answers locally and the `edge` session is established. Disconnect
its controller tunnel and restart the agent. Check that offline recovery
retains the withdrawal. Restart the controller and verify the request persists
while the confirmation resets until a matching report arrives.

Stop Debian NSD, request `enabled:false`, restore the tunnel and verify that
the release was applied but the route is still absent. Start NSD and wait for
`check both` before draining AlmaLinux. Verify `check site1`, release AlmaLinux
and require `check both` before cleanup. On 2026-12-24 each single-site check
returned 32 UDP and 32 TCP answers from the remaining site. These checks sample
traffic after convergence.

## v0.10.0 routing reliability and observability lab

On 2026-12-24/25 we created five fresh Debian 13 and AlmaLinux 10.3 guests
on Proxmox `pve01` (`192.168.1.11`, VM IDs 140–144) and built a local
`0.9.1-next` snapshot from the `feature/v0.10-reliability` branch:

| VM | Address | Role |
| --- | --- | --- |
| 140 `arca-v10-ctrl` | `192.168.1.217` | controller, Prometheus, host FRR receiver (AS 64513, BFD) |
| 141 `arca-v10-deb` | `192.168.1.193` | Debian 13, systemd FRR 10.3 then BIRD 2.17.6 site1 |
| 142 `arca-v10-rpm` | `192.168.1.74` | AlmaLinux 10.3 SELinux enforcing, systemd FRR 10.6.1 then BIRD 3.4.1 site2 |
| 143 `arca-v10-k3s1` | `192.168.1.198` | Debian 13, K3s v1.37.4+k3s1 server, host NSD 4.12.0 and FRR 10.3 |
| 144 `arca-v10-k3s2` | `192.168.1.179` | Debian 13, K3s v1.37.4+k3s1 agent, host NSD 4.12.0 and FRR 10.3 |

The controller used authenticated API keys per node, node reporting,
three zones (`lab.test.`, `v4.test.`, `v6.test.`), per-prefix policies
requiring the shared zone plus the family-specific zone, and Prometheus
scraping the controller and all four agents with bearer tokens. The
Kubernetes agent used the updated `/run/frr` directory mount with the
host NSD and FRR VTY group GIDs.

### Systemd FRR daemon restarts

On `arca-v10-deb` we stopped `bgpd`, `bfdd` and `zebra` separately while
comparing local `/status`, `/metrics`, DNS and the receiver's BGP table:

- `bgpd` SIGKILL: the VTY socket inode changed; agent reported
  `bgp_control_status: unknown` and `bgp_announced: null` while the daemon
  was down, then returned to `active` and restored both `network`
  statements. The receiver lost and regained the site's IPv4 and IPv6 paths;
  local NSD kept answering `192.0.2.80`.
- `bfdd` SIGKILL: `frr_daemon_up{daemon="bfdd"}` became 0, BFD and BGP peer
  metrics became 0, the receiver withdrew both paths and recovered in about
  7 seconds; BFD returned up with BGP.
- `zebra` SIGKILL: the zebra metric became 0, then the BGP peer metric went
  to 0 and the receiver dropped both paths for about 5–6 seconds after the
  daemon returned; BFD recovered. The agent's managed network statements
  remained in bgpd.

### K3s FRR recovery and alerts

On `arca-v10-k3s1` we restarted `bgpd` through `watchfrr.sh`. The Pod name,
UID and container ID stayed unchanged with `restartCount: 0`, the VTY socket
inode changed from 2958 to 3118, and the receiver lost and regained that
node's IPv4 and IPv6 paths in about 6 seconds. Local UDP DNS continued
returning `192.0.2.80` throughout. Stopping `frr` for 45 seconds on the same
node produced firing alerts for `ArcaDNSFRRDaemonDown` (`bgpd`, `bfdd`,
`zebra`), `ArcaDNSBGPPeerDown`, `ArcaDNSBFDPeerDown` and
`ArcaDNSBGPControlUnknown`; starting `frr` cleared all of them and restored
the routes.

### Dual-stack Anycast through ECMP

The sites were switched to BIRD with separate IPv4 and IPv6 BGP sessions over
WireGuard and per-prefix static protocols. `ecmp.sh check both` verified
IPv4 `192.0.2.53` and IPv6 `2001:db8::53` over UDP and TCP (32 queries each,
both site NSIDs). Deleting `v6.test.` withdrew only `2001:db8::53/128` on
both sites while IPv4 kept answering; recreating it restored IPv6. Deleting
`v4.test.` withdrew only IPv4 while IPv6 answered 8/8 NOERROR with both
site NSIDs; recreating it restored IPv4.

Restarting BIRD on `arca-v10-deb` while the overlay was up left its static
protocols disabled at boot; the agent detected the disabled state and
re-enabled `lab_dns` and `lab_dns6` within about 3 seconds without restarting
the agent, and both edge next hops returned. This also fixed the BIRD
protocol-state parsing for real control-socket replies with numeric line
codes and header rows.

With `sample_ecmp.py` running for 25 seconds on the controller and pausing
VM 142 for about 6 seconds from Proxmox:

| Scenario | v4/udp failures | v4/tcp failures | v6/udp failures | v6/tcp failures | First single-path route |
| --- | ---: | ---: | ---: | ---: | --- |
| BGP only | 12/119 | 14/119 | 6/119 | 11/119 | 15:58:12.5 v4, 15:58:13.3 v6 (~6–7 s after suspend start) |
| BGP with BFD | 2/119 | 0/119 | 0/119 | 1/119 | 15:58:55.7 (~0.5 s after suspend command returned) |

BFD sessions were Up for both IPv4 and IPv6 neighbors. After resume, BFD
returned Up in about 4 seconds but BIRD's BGP error backoff kept the sessions
Idle for about 53–57 seconds before both paths returned; this is BIRD's own
retry behaviour, not the agent.

### Monitoring

`promtool check rules` accepted 15 rules and
`promtool test rules arca-dns-rules.test.yaml` passed firing and clearing
cases for all 15 alerts (controller down/latency, sync staleness/failures,
SOA divergence, signature/offline deadlines, expired offline data, DNS
health, FRR daemons, BGP peers/sessions/routes and BFD peers). In the live
lab, Prometheus scraped the controller and all four agents successfully.
Stopping NSD on `arca-v10-deb` fired `ArcaDNSDNSUnhealthy` and
`ArcaDNSBGPRouteWithdrawn` (and made `ArcaDNSHealthCheckFailing` pending);
starting NSD cleared them. The FRR stop test above also verified live
BGP/BFD alert firing and clearing. Stopping the controller for 151 seconds
fired `ArcaDNSControllerDown` and `ArcaDNSSyncStale` on all four agents
while `ecmp.sh check both` still passed (both sites kept advertising within
the offline budget); starting the controller cleared all alerts. The
longer 5-minute alerts (SOA divergence, health check failure) and deadline
thresholds were covered by the promtool firing/clearing tests.

### Combined outage and offline expiry

With both sites healthy and the ECMP overlay up, we stopped the controller
for 3 minutes 3 seconds. `ArcaDNSControllerDown` and `ArcaDNSSyncStale`
fired on all four agents while `ecmp.sh check both` continued to pass.
Stopping NSD on `arca-v10-deb` withdrew only site1's IPv4 and IPv6 paths:
the edge had only site2 next hops and `ecmp.sh check site2` passed 32 UDP
and 32 TCP queries per family with the site2 NSID; the site1 agent reported
both prefixes false and `dns_healthy:false` while site2 stayed announced.
Starting NSD again while the controller was still down restored both sites
and `ecmp.sh check both` passed with `is_stale:true` on both. Starting the
controller cleared the alerts and returned both sites to `is_stale:false`.

For the required-zone deadline test we set `max_offline_duration: 40s` on
both sites, restarted them online, then stopped the controller. After the
deadline both agents reported `data_valid:false` and withdrew both prefixes
(`bgp_prefixes` false), the edge had no IPv4 or IPv6 route, and
`ArcaDNSOfflineDeadlineApproaching` fired (`ArcaDNSOfflineDataExpired` was
pending at the 30-second threshold). Starting the controller restored
`data_valid:true`, both prefixes and both edge paths; both sites reported
identical `lab.test.zone` SHA-256 hashes
(`402d43ef…f465fdc`) and `is_stale:false`. We then restored the one-hour
offline window and restarted both agents; alerts cleared and
`ecmp.sh check both` passed.

## v0.11.0 controller high-availability lab

On 2026-12-24 we added two fresh Debian 13 guests on Proxmox `pve01`
(`192.168.1.11`, VM IDs 145–146): `arca-v11-ctrl1` (`192.168.1.183`) and
`arca-v11-ctrl2` (`192.168.1.115`). Both ran the `0.10.1-next` snapshot built
from `feature/v0.11-controller-ha` with identical controller YAML, API keys,
artifact signature key and DNSSEC master key. PostgreSQL 17 on ctrl1 served
the shared zone database; ctrl1 exported NFSv4 at `/var/lib/arca-dns/shared`
with `artifacts`, `keys`, `assignments` and `maintenance` subdirectories shared
by both controllers. Both controllers ran as the `arca-dns` service user and
the shared mount lived under `/var/lib/arca-dns` so the packaged
`ProtectSystem=strict` unit could write it.

The lab found two shared-filesystem requirements: Linux NFSv4 `flock()` was
client-local (both controllers acquired the scheduler lock), so the controller
uses POSIX `fcntl` record locks for signing, key generation, scheduler
leadership and control-state writes; and the NFS client cached negative
directory lookups, so the client mount used `lookupcache=none,actimeo=0` to
make state written by one controller immediately visible to the other. Both
requirements are documented in `docs/api.md` and `docs/deployment.md`.

Verified against the two controllers:

- Zone create on ctrl1 was immediately readable from ctrl2, and both served
  byte-identical signed artifacts. Two concurrent zone updates with the same
  ETag produced one 200 and one 409, serial `2026122401 -> 2026122402`, one
  shared artifact per committed version (the losing controller removed its
  uncommitted artifact).
- Assignments and maintenance policies written on one controller were read
  and acknowledged by the other. Concurrent assignment updates with the same
  ETag produced one 200 and one 412; both agreed on the new revision. A node
  report sent to ctrl2 returned ctrl1's maintenance policy in
  `X-Arca-Node-Policy`, and ctrl1 listed the same recent report.
- A rollout staged on ctrl1 was visible on ctrl2. Two canary reports split
  between controllers made `ready:true` on both; promotion on ctrl2 produced
  serial `2026122404` and both controllers agreed with the rollout cleared.
  For a second rollout we stopped ctrl2, promoted via ctrl1 (serial
  `2026122405 -> 2026122406`), restarted ctrl2 and verified it saw the same
  zone, assignment revision and no active rollout.
- The scheduler leader was ctrl1. Stopping ctrl1 at 17:33:29 caused ctrl2 to
  log `Acquired scheduler leadership` within a second; at 17:34:16 ctrl2
  re-signed `ha.test.` (serial `2026122406 -> 2026122407`). Restarting ctrl1
  left ctrl2 as leader and both controllers agreed on the new serial/version.
- We created an 8002-record `big.test.` zone on ctrl1, started an update on
  ctrl1 and SIGKILLed its controller process during signing. ctrl2 still saw
  the unchanged serial `2026122401` and version (no partial state). Retrying
  the update on ctrl2 succeeded with serial `2026122402`; ctrl1 restarted and
  agreed on the version/serial, and both served an identical 4,297,843-byte
  signed artifact (SHA-256 `712844a0…f6de7d5`).

We also placed HAProxy on ctrl1 (`:18080`, `/ready` health checks to both
controllers) and repeated the API/rollout flow through the load balancer.
Concurrent updates through the load balancer still produced one 200 and one
409; a rollout staged and made ready through the load balancer was promoted
while ctrl2 was stopped, and after ctrl2 restarted it agreed on the published
zone and had no active rollout. We also switched both controllers to the
etcd backend (`etcd` v3.6.7, prefix `/arca-dns-ha`) and to MariaDB (MySQL
backend) and repeated the shared create/update, assignment CAS,
maintenance/node-report and split-report canary promotion checks
successfully on both; the lab was then restored to the PostgreSQL
configuration. DNSSEC master key auto-generation now takes a shared key
directory lock, with a concurrent unit test verifying both callers obtain the
same generated key.

## v0.12.0 DNSSEC rollover, chain verification and load lab

On 2026-12-25 we built a `0.11.1-next` snapshot from
`feature/v0.12-dnssec-ops` and installed it on both v0.11 controllers
(`arca-v11-ctrl1` `192.168.1.183`, `arca-v11-ctrl2` `192.168.1.115`). Both
used the shared PostgreSQL 17 database and NFSv4 key/artifact directories,
with `rollover_enabled: true`, a 5-second scheduler interval, 5-second publish
wait, 10-second retire wait, 15-second ZSK interval and 25-second KSK interval
to exercise the state machine quickly.

Verified on the HA controller pair:

- Creating `roll.lab.test.` initialized baseline completion timestamps for
  both roles without immediately rolling existing zones. The next scheduler
  run on the leader started a ZSK rollover (`21251 -> 50887`), persisted
  `pre_publish` with both ZSK tags published, and re-signed the zone.
- After the publish wait the rollover advanced to `activate` and activated
  `50887`; after the retire wait it completed, re-signed with only `50887`
  and removed the old ZSK key files. The completion timestamp was recorded.
- A KSK rollover (`2487 -> 21987`) published both KSK tags and signed the
  DNSKEY RRset with both. After the publish wait it paused in `await_ds`.
  `dnssec export-ds --key-tag 21987` exported the new DS, and
  `dnssec verify-zone` verified the dual-KSK signed artifact with that DS
  (`DNSSEC chain valid for roll.lab.test.`). `dnssec rollover confirm-ds`
  advanced it to `double_sign`; after the retire wait it completed, activated
  `21987`, re-signed with only the new KSK and removed the old key files.
- For interrupted-rollover recovery we stopped both controllers, advanced a
  KSK rollover through `confirm-ds` and `complete` to persist
  `needs_resign: true` with the new KSK active, then restarted both. ctrl1
  reacquired scheduler leadership, re-signed `roll.lab.test.` with the new
  active key set, cleared `needs_resign` and resumed scheduled rollovers.
  The persisted state file is `{key_directory}/roll.lab.test./rollover.json`.

For capacity and signed-update propagation measurements we used the existing
v0.10 lab (`arca-v10-ctrl` `192.168.1.217`, `arca-v10-deb` `192.168.1.193`
and `arca-v10-rpm` `192.168.1.74`; each VM 2 vCPU / 2 GB RAM). The controller
served 3 zones with 12 total records. We ran the tools from
`deployments/loadtest/` on `arca-v10-ctrl` against NSD on `arca-v10-rpm`
(`www.lab.test. A`, expected `192.0.2.80`, authoritative answer required,
16 concurrent workers, 20 seconds per transport, 0 errors):

| Transport | Queries | QPS | p50 ms | p95 ms | p99 ms | max ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| UDP | 302,051 | 15,091.8 | 0.861 | 1.958 | 2.579 | 7.316 |
| TCP | 171,313 | 8,559.3 | 1.629 | 3.245 | 4.163 | 10.357 |

During the load run NSD used about 101 MB RSS, 3 threads and about 18% of one
vCPU (1-second `/proc` samples, ~16–22 CPU ticks/s summed across NSD
processes); the controller process RSS was about 43 MB. To reach NSD from the
load client during the test its lab-only `nsd.conf` listen address was changed
from loopback to `0.0.0.0`; the original configuration was restored
afterwards.

Signed-update propagation was measured with `propagation.py` updating the
`lab.test.` SOA metadata through the controller API and polling SOA serials on
both agents (`192.168.1.193:5353`, `192.168.1.74:53`). Five iterations with a
1-second gap all succeeded (serials `2026122501` through `2026122505`):
controller commit latency p50 6.532 ms / max 7.859 ms; per-agent propagation
min 2,623.111 ms, p50 3,985.868 ms, p95/max 4,036.177 ms. Both agents observed
every new serial on the same poll within a few hundred microseconds of each
other. NSD listen addresses used for this test were also restored to their
original loopback configuration.

## v1.0.0 FRR readiness, migration and offline-state lab

On 2026-12-25 we used the v0.10 lab VMs (`arca-v10-deb` `192.168.1.193`
Debian 13, `arca-v10-rpm` `192.168.1.74` AlmaLinux 10.3 SELinux enforcing,
and FRR receiver `arca-v10-ctrl` `192.168.1.217`) to validate FRR readiness
against the released `0.12.0` packages. Both sites were migrated from legacy
BIRD to FRR 10.3 / FRR 10.6.1 with IPv4/IPv6 BGP and BFD toward the receiver.
The final lab state leaves the two agents on `0.12.0` with FRR enabled; the
original BIRD configuration files are preserved in `/root/arca-lab/` and the
BIRD agent YAML backups remain there for rollback.

### FRR daemon outages on Debian and AlmaLinux

With both sites advertising `192.0.2.53/32` and `2001:db8::53/128` over
FRR/BFD, we SIGKILLed `bgpd`, `bfdd` and `zebra` independently on each host
and polled the receiver BGP table, BFD, agent `/status`, FRR metrics and local
NSD:

| Site | Daemon | Receiver IPv4+IPv6 withdrawn | `frr_daemon_up` zero | Local DNS throughout | Recovery |
| --- | --- | --- | --- | --- | ---: |
| Debian 13 | `bgpd` | Yes | Yes | Yes | 10.81 s |
| Debian 13 | `bfdd` | Yes | Yes | Yes | 8.31 s |
| Debian 13 | `zebra` | Yes | Yes | Yes | 12.58 s |
| AlmaLinux 10.3 | `bgpd` | Yes | Yes | Yes | 12.56 s |
| AlmaLinux 10.3 | `bfdd` | Yes | Yes | Yes | 8.32 s |
| AlmaLinux 10.3 | `zebra` | Yes | Yes | Yes | 16.86 s |

Every case restored both IPv4 and IPv6 paths and BFD after recovery while
local NSD kept answering `www.lab.test. A 192.0.2.80`. This closes the
AlmaLinux independent-daemon restart gap from the v0.10 lab; the K3s host-FRR
checks remain recorded in the v0.10 section above.

### Ansible upgrade with FRR management

Using ansible-core 2.21.7 and the released `0.12.0` DEB/RPM assets, we ran
`deployments/ansible/site.yml` against the two agents with
`arca_config_remote: true`, `arca_routing_backend: frr`, `arca_frr_config`,
both expected prefixes and bearer-token status checks. The first run upgraded
from `0.9.1-next` and converged package/config state (`ok=21 changed=5` on
both hosts, no failures). Replaying the same playbook reported
`ok=21 changed=0` on both hosts, with `/ready` 200 and both prefixes true.

### BIRD to FRR migration and rollback

On both Debian and AlmaLinux we first switched the agent from legacy BIRD to
FRR, confirmed IPv4/IPv6 receiver paths and BFD, then rolled back to a BIRD
configuration with direct BGP/BFD (IPv4 path restored, agent
`routing_backend: bird`, `/ready` 200 and local DNS healthy), and migrated
again to FRR with both IPv4/IPv6 paths and BFD restored. The original BIRD
files were restored afterward. The tested procedure, preconditions and
rollback steps are published in
[docs/production-readiness.md](../../docs/production-readiness.md) and
[docs/production-readiness.ja.md](../../docs/production-readiness.ja.md).

### Offline reboot and corrupt checkpoint on 0.12.0

With the controller stopped, we rebooted the Debian agent. After the boot ID
changed, the agent restored the verified checkpoint, reported
`data_valid: true`, `is_stale: true`, `bgp_announced: true`, kept answering
local DNS and advertising both prefixes to the receiver, and returned `/ready`
503 as expected. Restarting the controller returned `/ready` 200 and
`is_stale: false`.

On the AlmaLinux agent, with the controller stopped, we stopped the agent,
moved the valid checkpoint out of `/var/lib/nsd/zones/`, replaced
`.arca-dns-checkpoint.json` with malformed JSON and started the agent. The
agent reported `data_valid: false`, `bgp_announced: false`, both prefixes
false and `/ready` 503; the receiver dropped both AlmaLinux paths while local
NSD still answered `192.0.2.80`. Restarting the controller resynchronized the
agent, restored both receiver paths, returned `/ready` 200 and wrote a new
valid checkpoint. Physical-host hardware acceptance is left to the operator;
the production-readiness guide provides a recommended checklist.

### BIRD removal candidate check

After removing the BIRD backend in the v1.0.0 branch, we built a
`0.12.1-next` snapshot and upgraded the two FRR lab agents (Debian 13 and
AlmaLinux 10.3) to it. Both stayed on FRR with IPv4/IPv6 prefixes, BFD and
local DNS healthy; `/status` no longer exposes `bird_config` and `/metrics`
contains no `arca_dns_agent_bird_config_*` series. Passing each agent's saved
legacy BIRD YAML to `arca-dns-agent check-config` failed with
`BIRD support was removed in v1.0.0; migrate to routing.backend=frr`, confirming
the upgrade guard rejects unmigrated configurations. Replaying the Ansible
playbook with the same candidate packages and FRR management reported
`changed=0` on both hosts.

### Unbound cache configuration verification

While reviewing the NSD + Unbound cache setup we enabled Unbound on
`arca-v10-deb` (Debian 13, NSD 127.0.0.1:5353, Unbound 127.0.0.1:53) with a
`1.0.1-next` snapshot built from the fix branch. The test found and
fixed four configuration gaps:

- generated stub-zone files were written next to `unbound.conf` but not
  included by the distribution defaults; they now live in a dedicated
  directory (`unbound.stub_zone.directory`, default `<config_dir>/arca-dns`)
  and are included with `include-toplevel: "/etc/unbound/arca-dns/*.conf"`;
- Debian AppArmor denies directory listing of `/etc/unbound` for wildcard
  includes, so the dedicated subdirectory is also required on that platform;
- `do-not-query-localhost: no` is required for a loopback `stub-addr`;
- generated stub files now add `local-zone: "<zone>" transparent` and
  `domain-insecure: "<zone>"` so built-in local zones such as `test.` and
  undelegated local zones do not return NXDOMAIN/SERVFAIL, plus explicit
  `stub-prime: no`.

The agent validates effective `edns-buffer-size: 1232` and (for loopback NSD)
`do-not-query-localhost: no` with `unbound-checkconf -o` at startup. After
applying the configuration, all three `lab.test.`/`v4.test.`/`v6.test.` stub
files were generated, `/status` reported `dns_healthy: true` including the
full-path check through Unbound, `/ready` returned 200, and repeated queries
to Unbound incremented `total.num.cachehits` (16 -> 17). Updating
`www.lab.test. A` from `192.0.2.80` to `192.0.2.81` through the controller API
made the new value visible through Unbound within about 2.5 seconds; reverting
the record restored `192.0.2.80` within the same interval, confirming
`flush_zone` after reload. On `arca-v10-rpm` (AlmaLinux 10.3, SELinux
enforcing) the same generated stub file and include layout was accepted by
`unbound-checkconf` and served `192.0.2.80` from NSD on 127.0.0.1:53.
