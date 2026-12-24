# Optional host guard for BIRD Static protocols

[日本語](README.ja.md)

SIGKILL leaves host BIRD running. On dedicated Linux nodes with prefix
policies, `daemon --route-lock` holds an exclusive local file lock while
controlling BIRD. The kernel releases it on exit. Every two seconds after
the previous check finishes, the host timer runs `guard-routes`. If the lock
is busy it exits without contacting BIRD. Otherwise it holds the lock while
checking and disabling the named Static protocols, including when the
controller or Kubernetes API is unavailable. The guard never enables routes.
The agent waits up to five seconds for the lock before failing startup.

## Install on one drained node at a time

1. Check peer withdrawal and another site's DNS. Stop the old agent. Install
   a trusted `/usr/bin/arca-dns-agent` supporting both commands on the host
   and use the same version in the edge image. Use the standard BIRD socket
   `/run/bird/bird.ctl` or adapt `--socket` in the unit. Only the host guard
   needs its own list of protocol names; it reads no agent credentials.
2. Run as root from this directory. Replace `lab_dns` with **all** dedicated
   `bird.prefix_policies[].protocol` names, space separated. Keep them disabled
   at boot. Never share them with other controllers or change their type
   while the guard is active.

   ```sh
   # First install only. Never replace the inode while either process runs.
   if [ ! -e /etc/arca-dns-route.lock ]; then
     install -o root -g bird -m 0440 /dev/null /etc/arca-dns-route.lock
   fi
   echo 'PROTOCOLS="lab_dns"' > /etc/arca-route-guard.conf
   install -m 0644 arca-route-guard.{service,timer} /etc/systemd/system/
   ```

3. Choose exactly one owner:
   - systemd: `install -Dm0644 agent.conf /etc/systemd/system/arca-dns-agent.service.d/guard.conf`,
     `systemctl daemon-reload`, then `systemctl restart arca-dns-agent`.
   - Kubernetes: use the [edge prerequisites](../kubernetes/agent/README.md)
     and `kubectl apply -k ../kubernetes/agent-guarded` with your image
     digest and socket groups. Replace existing Pods individually (`OnDelete`).
     The overlay mounts the existing lock read-only. Use the same local
     filesystem inode on host and Pod; avoid NFS and projected volumes.
4. Run `systemctl daemon-reload`, check `lslocks` for the agent's exclusive
   lock, then `systemctl enable --now arca-route-guard.timer`. Verify
   `systemctl show arca-route-guard.service -p Result` and peer state.
   Release maintenance and check DNS and expected routes. Enabling the
   timer alongside an unmodified agent would withdraw healthy routes.
   Before reverting, drain, stop the agent, disable and stop the timer
   and wait for the oneshot to finish. Restore the previous unit or Pod.

Restrict lock access to trusted processes. Monitor the timer, service failures
and actual peer routes. A hung process retaining the lock, a broken socket,
missing lock, host failure or an incomplete list still requires external
fencing unless a supervisor can terminate the stalled process. The interval
is not a withdrawal deadline. Drain and explicitly
withdraw removed protocols before changing policies or the guard list.

## Optional route loop watchdog

Install the guard first. A process that stops making progress can keep its
lock indefinitely. These opt-in supervisors terminate and restart the agent
so the host guard or the next agent can clear stale routes. Upgrade the
binary and image before enabling either option. Keep one site serving while
testing the other.

The agent records progress after processing a health signal for **all**
configured prefixes. Maintenance, failed DNS checks and offline recovery
still count as progress. The watchdog detects stalls in this path; it does
not assess controller connectivity, route correctness or BIRD command
success. Keep monitoring peer receipt, data expiry and DNS separately.

- **systemd:** install `watchdog.conf` alongside `guard.conf` in
  `/etc/systemd/system/arca-dns-agent.service.d/`, reload systemd and restart
  the agent. The sample uses `WatchdogSec=60s`, `WatchdogSignal=SIGKILL` and
  the packaged `Restart=on-failure`. Every third of the timeout the agent
  notifies systemd only for a new cycle completed within half the timeout.
  Verify `systemctl show arca-dns-agent -p WatchdogTimestamp -p NRestarts`
  across several intervals. Set the timeout to at least three health
  intervals (minimum 3s), allowing ample time for startup, local checks
  and sequential BIRD operations. A short budget can cause restart loops.
- **Kubernetes:** apply `kubectl apply -k ../kubernetes/agent-watchdog`
  with the correct image and groups, replacing Pods individually. This
  includes the lock overlay. Requires probe-level termination grace support
  (stable in Kubernetes 1.28). The loopback `GET /live/routes` probe exists
  only for prefix control. It returns 503 before the first completed cycle
  or after a gap exceeding the longer of 30 seconds and three health intervals,
  otherwise 200. Startup allows about two minutes. Three consecutive failed
  liveness probes at five-second intervals trigger restart with a five-second
  grace period. Normal Pod deletion retains its separate grace period.
  Keep port 9090 exclusive. `/ready` may remain 503 during offline service.

If the host, supervisor or BIRD socket fails, or a process cannot be killed,
isolate the node externally. To revert, remove only `watchdog.conf` and
reload/restart, or reapply the guarded overlay and replace the Pod.

## Lab verification

2026-12-24: in the [mixed-site lab](../kubernetes/agent/README.md#mixed-site-test-2026-12-24)
we delayed systemd restart on AlmaLinux and temporarily blocked replacement
config access on Debian K3s to observe SIGKILL separately from startup
withdrawal. Each peer lost `192.0.2.53/32` while its BGP session remained
Established. Eight consecutive manual checks during normal operation kept
the route. Repeat with `check-vm.sh offline` (append `pod` on Debian)
after restoring config access and restarting agents with the controller down.

With the optional watchdog, we also suspended the agent with `SIGSTOP`
at one site at a time. On AlmaLinux the 60s systemd watchdog killed the
agent and the peer lost the route about 42s after suspension. On Debian
K3s with the controller stopped, the peer lost the route after about 18s.
Both BGP sessions stayed Established. The replacement container restored
the checkpoint and advertised about four seconds later, with `/live/routes`
200, `/ready` 503 and valid signed DNS over UDP and TCP. These observations
depend on the last notification and probe timing.
