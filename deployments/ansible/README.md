# Rolling systemd deployment

English | [日本語](README.ja.md)

`site.yml` runs `roles/arca_dns` on one controller, then on agents in
inventory order with `serial: 1`. A failure stops the deployment. Use separate
hosts for each process, on VMs or bare metal. The playbook assumes installed
Linux, SSH with verified host keys, Python 3, sudo, systemd, synchronized
clocks and access to trusted distribution repositories. Debian needs
`python3-apt` and `xz-utils`; EL needs `python3-dnf` and repositories providing
NSD, Unbound and FRR (including EPEL where applicable). On Debian, a missing
dependency triggers an APT index refresh before installing the local DEB.
The role suppresses startup of new dependency packages and disables their
boot units until configured. Existing services keep their current policy
unless explicitly managed. Provision firewall,
network, database and TLS separately.

## Prepare

1. Run from this directory with `ansible-core` 2.19–2.21. Copy
   `inventory.example.yml` outside the repository. Replace addresses, user,
   package paths and lowercase SHA-256 digests from a trusted release manifest.
   Use a distinct package version for every build. Both binaries must support
   `check-config FILE`. The role verifies the archive on the target, checks
   package name, then verifies installed version and architecture. Local RPMs
   use the pinned digest with repository access disabled for that transaction;
   dependencies install separately with normal repository verification.
2. Prepare complete per-host YAML from the [controller](../../configs/controller.example.yaml)
   and [agent](../../configs/agent.example.yaml) examples. Replace placeholders,
   assign a dedicated key to each node and use matching artifact keys.
   `arca_config` points to a local file, optionally encrypted with Ansible Vault.
   Keep credentials out of inventory and source control. With
   `arca_config_remote: true`, all configuration sources are already-decrypted
   files on the target, separate from their destinations. Packages always come
   from the Ansible control host.
3. `arca_assignments` and `arca_maintenance` create the default state
   directories shown in the examples. Enable the corresponding settings in
   YAML separately. On first deployment run the controller alone, create
   zones and initialize [assignments and maintenance](../../docs/api.md#site-assignments)
   before deploying agents. Take backups before upgrades.
4. Existing daemon configurations are left alone by default. To manage NSD or
   routing, supply `arca_nsd_config` and/or `arca_frr_config` on the agent. The role
   checks syntax and starts the requested services. Use the standard NSD zone
   directory `/var/lib/nsd/zones`, enable local `nsd-control` and include
   `/etc/nsd/arca-dns-zones.conf`. Keep managed `network` statements absent
   from the boot FRR configuration and define explicit export filters. Review
   bind addresses and peer settings before enabling services. Unbound is
   operator-managed. Avoid simultaneous configuration writers.

## Run

```sh
ansible-playbook -i inventory.example.yml site.yml --syntax-check
ansible-playbook -i /srv/arca/hosts.yml site.yml --ask-vault-pass --limit arca_controllers
# Initialize zones and optional policies here.
ansible-playbook -i /srv/arca/hosts.yml site.yml --ask-vault-pass --limit arca_agents
# Rolling upgrade or convergence check:
ansible-playbook -i /srv/arca/hosts.yml site.yml --ask-vault-pass
```

Omit `--ask-vault-pass` for target-local files. Each host must return
`{"status":"ready"}` from `arca_ready_url` (loopback ports 8080/9090 by
default). Enable agent metrics. For per-prefix routing, set
`arca_expected_prefixes` to the expected advertised list; use an encrypted
`arca_status_token` variable if `/status` requires Bearer authentication.
With maintenance active, withdrawn prefixes cannot pass that check.
`arca_verify_argv` optionally runs a trusted command as root on the target
without a shell. Require exit 0 for your UDP/TCP DNS and external route
checks; keep credentials out of arguments and output. Set `arca_retries`
and `arca_delay` (seconds) to cover recovery thresholds.

The package is installed before validation. `check-config` runs the normal
configuration loader without launching daemons; it cannot verify live
connectivity. An invalid replacement leaves the previous file intact.
On failure inspect that host, fix the input and rerun. There is no automatic
package rollback or traffic drain. The root-only cache under
`/var/cache/arca-dns-deploy` records the package/config fingerprint after
successful checks. First adoption or cache removal triggers a restart.
Repeat the play and require `changed=0` on each host.

## Optional receiving router checks and BFD

See `east` and `routers` in [the inventory](inventory.example.yml). Set
`arca_expected_prefixes` and a per-agent `arca_routing_peers` list. Each `host`
is an inventory alias with Python 3. The peer backend is independent of the
agent backend. FRR (default) runs `vtysh` show commands without sudo, checking
the default VRF for an Established `neighbor` and valid non-stale paths
from that peer. VTY access grants administrative privileges; use a trusted account.

`arca_routing_backend` must be `frr`. Match the agent YAML.
Supplying `arca_frr_config` installs a complete integrated config after
`vtysh -C -f` validation and enables bgpd. Keep the agent's networks out
of the file. For `arca_frr_bfd: true`, use a control-host file with
`! ARCA_BFD_PROFILE` at top level and `! ARCA_BFD_PEER 192.0.2.1` inside
`router bgp` for each neighbor. The role adds a profile, enables bfdd
and checks BFD on listed peers. It does not disable bfdd on removal.

Before advancing, each peer must report Established with that neighbor
and an accepted unicast route for **every** expected prefix on that session.
An alternate path from another node cannot satisfy this check. The route
need not be best. Keep `arca_verify_argv` for DNS and forwarding checks:
these observations cover the routing table only. Unreachable peers,
unsupported output and exhausted retries stop the play.

For single-hop BFD on FRR peers, set `arca_frr_bfd: true` and place
`! ARCA_BFD_PROFILE` at top level and `! ARCA_BFD_PEER 192.0.2.1` inside
`router bgp` for each neighbor in the control-host FRR config. The role adds
the profile, enables bfdd and checks BFD on listed peers. It does not disable
bfdd on removal. Choose integer timers for your link:
`arca_bfd_interval_ms` (10–60000, default 200) and `arca_bfd_multiplier`
(1–255, default 3). Test jitter and allow time for BGP reconnection.

## Verification

On 2026-12-24 the [Proxmox lab](../lab/README.md) upgraded a Debian controller
and existing Debian 13 and AlmaLinux 10.3 agents to `0.8.3-next.8` with
ansible-core 2.21.7. The agents used `arca_expected_prefixes: ["192.0.2.53/32"]`
and `arca_verify_argv: [/usr/local/sbin/arca-lab-check, online]`.
Reapplying with NSD/routing management enabled changed zero tasks on all three.
A wrong digest stopped at the controller. Invalid YAML settings left the
Debian agent file and PID intact, and an absent expected prefix stopped the
agent play before AlmaLinux.

A [separate clean install](../lab/README.md#clean-ansible-installation)
verified the same package on three new cloud guests, with Vault-encrypted
inputs, offline agent reboots and zero changes on replay.

On 2026-12-25 the same lab upgraded Debian 13 and AlmaLinux 10.3 agents from
`0.9.1-next` to the released `0.12.0` packages with FRR management
(`arca_routing_backend: frr`, `arca_frr_config`, `arca_config_remote: true`)
and verified both expected IPv4/IPv6 prefixes after the play. The first run
changed package/config state and the second run reported `changed=0` on both
hosts. Replaying the same play against the v1.0.0 candidate with BIRD removed
also reported `changed=0` on both hosts. Physical-host hardware acceptance is the operator's responsibility; see
the recommended
[operator acceptance checklist](../../docs/production-readiness.md#physical-host-acceptance-checklist-recommended).
