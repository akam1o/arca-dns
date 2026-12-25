# Production readiness and routing migration

English | [日本語](production-readiness.ja.md)

This guide collects the v1.0.0 readiness checks: supported platforms, FRR
outage validation, the pre-1.0 BIRD migration and rollback procedure, and the
recommended operator acceptance checklist for physical hosts. Physical-host
validation is an operator responsibility, not a release gate for arca-dns.
BIRD was removed in v1.0.0; FRR is the only routing backend. The migration and
rollback procedure below is preserved for operators upgrading from 0.12.x or
earlier: migrate sites to FRR before installing v1.0.0. The v1.0.0 agent rejects
the legacy `bird` configuration block and requires `routing.backend: frr`.

## Supported matrix

| Platform | Deployment | Routing | Status | Validation |
| --- | --- | --- | --- | --- |
| Debian 13 amd64 | DEB + systemd | FRR 10.3 | Supported | FRR upgrade through v0.12.0 and v1.0.0 candidate, Ansible zero-change replay, independent `bgpd`/`bfdd`/`zebra` SIGKILL recovery, offline reboot with valid state |
| AlmaLinux 10.3 x86_64 (SELinux enforcing) | RPM + systemd | FRR 10.6.1 | Supported | FRR upgrade through v0.12.0 and v1.0.0 candidate, Ansible zero-change replay, independent `bgpd`/`bfdd`/`zebra` SIGKILL recovery, corrupt-checkpoint rejection and resync |
| Debian 13 | K3s agent Pod with host NSD and FRR | FRR 10.3 | Supported with host integration mounts | Host `bgpd` restart without Pod replacement; full FRR stop alert firing/clearing (see the [v0.10 lab](../deployments/lab/README.md#v0100-routing-reliability-and-observability-lab)) |
| Agent container / Docker Compose | Container | Sync-only by default; host routing only with mounted host binaries and sockets | Supported for sync-only; host routing requires integration | No native FRR daemon in the image |
| Debian 13 / AlmaLinux 10.3 (pre-1.0) | DEB/RPM + systemd | BIRD 2.17.6 / 3.4.1 | Removed in v1.0.0 | Migrate to FRR before upgrading; BIRD-to-FRR migration and rollback tested on both sites |
| Physical host | DEB/RPM + systemd | FRR | Supported; operator acceptance | Recommended checklist below; hardware/NIC/driver validation is the operator's responsibility |

Unsupported or untested combinations should be treated as operator extensions:
other OS versions, container-native routing, and BIRD (removed in v1.0.0). The Ansible role requires Debian or RedHat OS families, systemd
and Python 3.

## FRR outage validation

On 2026-12-25 the v0.10 lab VMs (`arca-v10-deb` Debian 13 FRR 10.3 and
`arca-v10-rpm` AlmaLinux 10.3 FRR 10.6.1, SELinux enforcing) were upgraded to
v0.12.0 and switched from BIRD to FRR. Each agent advertised
`192.0.2.53/32` and `2001:db8::53/128` to the FRR receiver on
`arca-v10-ctrl` (AS 64513) with BFD. We SIGKILLed `bgpd`, `bfdd` and `zebra`
separately on each site and checked the receiver BGP table, BFD, agent
`/status`, FRR metrics and local NSD:

| Site | Daemon | Receiver paths withdrawn | `frr_daemon_up` zero | Local DNS throughout | Recovery |
| --- | --- | --- | --- | --- | --- |
| Debian 13 | `bgpd` | IPv4 + IPv6 | Yes | Yes | 10.81 s |
| Debian 13 | `bfdd` | IPv4 + IPv6 | Yes | Yes | 8.31 s |
| Debian 13 | `zebra` | IPv4 + IPv6 | Yes | Yes | 12.58 s |
| AlmaLinux 10.3 | `bgpd` | IPv4 + IPv6 | Yes | Yes | 12.56 s |
| AlmaLinux 10.3 | `bfdd` | IPv4 + IPv6 | Yes | Yes | 8.32 s |
| AlmaLinux 10.3 | `zebra` | IPv4 + IPv6 | Yes | Yes | 16.86 s |

In every case the agent kept serving DNS locally, the receiver withdrew the
site's IPv4 and IPv6 paths while the daemon was unavailable, and both paths
plus BFD returned after recovery. The K3s host-FRR checks above cover the
Kubernetes deployment method.

The v1.0.0 candidate (BIRD removed) was then installed on both agents: they
kept FRR IPv4/IPv6 routing, BFD and DNS healthy, rejected the saved legacy BIRD
YAML with `BIRD support was removed in v1.0.0`, and no longer exposed
`bird_config` or `arca_dns_agent_bird_config_*`. Ansible replay reported
`changed=0` on both hosts.

## Pre-1.0 BIRD migration and rollback

On a 0.12.x or earlier deployment, migrate one site at a time while the other
site continues serving DNS and advertising the anycast prefixes. Keep the
receiver's export filters and peer configuration under review; never run BIRD
and FRR advertising the same prefixes from one site at the same time. Complete
the migration before upgrading the agent to v1.0.0.

### Prepare

1. Back up `/etc/arca-dns/agent.yaml`, the BIRD configuration
   (`/etc/bird/bird.conf` or `/etc/bird.conf`), and the enabled state of the
   `bird` and `frr` units.
2. Install FRR and write a complete `/etc/frr/frr.conf` with the site's AS,
   receiver peer, IPv4/IPv6 address families, export route-maps/prefix-lists
   and BFD profile. Leave managed `network` statements out of the boot
   configuration; the agent adds them while healthy. Validate it:
   ```bash
   sudo vtysh -C -f /etc/frr/frr.conf
   ```
   Enable the required daemons in `/etc/frr/daemons` (`bgpd=yes`, and
   `bfdd=yes` when BFD is used).
3. Prepare the agent YAML with a `routing` block instead of the legacy `bird`
   block. Example for a site using FRR and BFD:
   ```yaml
   routing:
     backend: frr
     enabled: true
     local_as: 64511
     socket_path: /run/frr/bgpd.vty
     command_timeout: 5s
     prefix_policies:
       - prefix: 192.0.2.53/32
         required_zones: [lab.test., v4.test.]
       - prefix: 2001:db8::53/128
         required_zones: [lab.test., v6.test.]
     state_machine:
       failure_threshold: 2
       recovery_threshold: 2
       min_state_duration: 1s
   ```
   Remove the legacy `bird` block; v1.0.0 rejects it. On pre-1.0 packages also
   set `bird.enabled: false` so BIRD does not conflict with FRR.
   Validate with `arca-dns-agent check-config /etc/arca-dns/agent.yaml`.

### Switch the site

1. Stop the agent and withdraw the site's routes:
   ```bash
   sudo systemctl stop arca-dns-agent
   sudo systemctl stop bird
   ```
   Confirm the receiver no longer has the site's IPv4/IPv6 paths while the
   other site still serves queries.
2. Disable and stop BIRD, enable and start FRR, install the FRR agent YAML,
   then start the agent:
   ```bash
   sudo systemctl disable --now bird
   sudo systemctl enable --now frr
   sudo install -o root -g arca-dns -m 0640 /root/agent-frr.yaml /etc/arca-dns/agent.yaml
   sudo systemctl start arca-dns-agent
   ```
3. Verify `/status` reports `routing_backend: frr`,
   `bgp_control_status: active`, all expected `bgp_prefixes: true`, and
   `health: true`; `/ready` returns 200. Check the receiver has the site's IPv4
   and IPv6 paths and BFD is up, then run a UDP and TCP DNS query. Repeat for
   the next site.

### Roll back to BIRD (pre-1.0 packages only)

If the receiver does not recover the site, or validation fails on a pre-1.0
deployment, roll back the same site before continuing. After upgrading to
v1.0.0, keep the package backup needed for a downgrade or finish the migration
before removing BIRD:

1. Stop the agent, stop/disable FRR, restore the saved BIRD configuration and
   the saved BIRD agent YAML, then enable and start BIRD and the agent:
   ```bash
   sudo systemctl stop arca-dns-agent
   sudo systemctl disable --now frr
   sudo install -o root -g bird -m 0640 /root/bird.conf.backup /etc/bird/bird.conf
   sudo install -o root -g arca-dns -m 0640 /root/agent-bird.yaml /etc/arca-dns/agent.yaml
   sudo systemctl enable --now bird
   sudo systemctl start arca-dns-agent
   ```
2. Verify `routing_backend: bird`, expected prefixes, `/ready` 200, local DNS,
   and receiver paths (and BFD if the receiver requires it). If the receiver
   uses BFD, the restored BIRD configuration must include its BFD protocol and
   `bfd on`; do not switch a BFD-dependent receiver to a BIRD configuration
   without BFD.
3. After the rollback window, remove or disable the unused daemon package only
   after confirming the chosen backend survives a reboot and receiver
   convergence.

The lab exercised both directions on Debian 13 and AlmaLinux 10.3 with a
direct FRR receiver: BIRD advertised IPv4 with BFD, migration restored FRR
IPv4/IPv6 paths and BFD, and rollback restored the BIRD site and local DNS.
The original BIRD files were restored after the exercise.

## Physical-host acceptance checklist (recommended)

Product-level behavior is validated on the supported Debian 13 and AlmaLinux
10.3 VM configurations. Hardware-specific items such as NIC drivers, offloads,
firmware, boot order and out-of-band console belong to the operator's
environment acceptance and are not a v1.0.0 release gate. Use this checklist
when accepting a physical host; run it on a staging host with out-of-band
console access and a known-good backup.

1. **Install:** install the signed DEB/RPM from a trusted manifest, verify the
   package digest and version, apply the controller/agent YAML, enable NSD,
   FRR and the agent, and check `/ready`, DNS over UDP/TCP, SOA serial,
   DNSSEC signatures and receiver IPv4/IPv6 paths.
2. **Upgrade and Ansible convergence:** upgrade from the previous release,
   compare YAML and signed-artifact hashes, run the Ansible playbook and
   require `changed=0` on every host on replay.
3. **Offline reboot:** stop the controller, confirm the checkpoint exists and
   record `last_sync`/`data_deadline`, reboot the host, and verify the boot ID
   changed, DNS and routes restored from verified state, and `/ready` returns
   503 while offline. Reconnect the controller and verify online sync.
4. **Corrupt/missing state:** stop the agent and controller, remove or corrupt
   the checkpoint in `/var/lib/nsd/zones/.arca-dns-checkpoint.json`, start the
   agent and verify no BGP advertisement even if NSD answers locally. Restart
   the controller, resync and verify a new valid checkpoint.
5. **FRR failure and routing:** repeat independent `bgpd`/`bfdd`/`zebra`
   failures on the physical NIC, verify receiver withdrawal/recovery, local
   DNS continuity and metrics; if upgrading a pre-1.0 BIRD host, test
   migration/rollback before upgrading.
6. **Record evidence:** host model/NIC, OS/kernel, package version/digest,
   commands, timestamps, serials, hashes and receiver paths in the operator's
   change record.
