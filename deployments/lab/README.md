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
Installing a rebuilt snapshot over the same version was tested. A cross-version
upgrade, physical host reboot and external Anycast forwarding remain untested.
