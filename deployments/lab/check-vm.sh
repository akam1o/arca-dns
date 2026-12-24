#!/bin/bash
# Read-only assertions for the loopback lab. Run as root in the guest.
set -euo pipefail
case "$(hostname -s)" in
  arca-dns-lab-deb|arca-clean-deb|arca-clean-edge) port=5353 ;;
  arca-dns-lab-rpm|arca-clean-rpm) port=53 ;;
  *) exit 1 ;;
esac
mode=${1:?expected online, held, offline, expired or rejected}
cat /proc/sys/kernel/random/boot_id
config=/etc/arca-dns/agent.yaml
if [[ ${2:-systemd} == pod ]]; then
  if systemctl is-active --quiet arca-dns-agent; then exit 1; fi
  config=/etc/arca-edge/agent.yaml
  test -f "$config"
  k3s crictl ps --name '^agent$' -q | grep -E '^[a-f0-9]+$'
else
  systemctl is-active --quiet arca-dns-agent
fi
if grep -q '127\.0\.0\.1:18080' "$config"; then
  if systemctl is-active --quiet arca-dns-controller; then exit 1; fi
  if [[ $mode == online || $mode == held ]]; then
    curl -fsS -o /dev/null http://127.0.0.1:18080/health
    sha256sum /var/lib/nsd/zones/lab.test.zone
  fi
elif [[ $mode == online || $mode == held ]]; then
  test "$(stat -c %U /var/lib/arca-dns/arca-dns.db)" = arca-dns
  systemctl is-active --quiet arca-dns-controller
  curl -fsS -o /dev/null http://127.0.0.1:8080/api/v1/zones/lab.test./signed
else
  if systemctl is-active --quiet arca-dns-controller; then exit 1; fi
fi
ready=$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:9090/ready)
curl -fsS http://127.0.0.1:9090/status | python3 -c '
import json, sys
mode, ready = sys.argv[1:]
s = json.load(sys.stdin)
print(mode, ready, s["last_sync"], s["data_deadline"], s["bgp_prefixes"])
assert mode in ("online", "held", "offline", "expired", "rejected")
serving = mode in ("online", "held", "offline")
assert ready == ("200" if mode in ("online", "held") else "503")
assert s["offline_restored"] == (mode in ("offline", "expired"))
assert s["bgp_prefixes"]["192.0.2.53/32"] == (serving and mode != "held")
assert s["data_valid"] == serving
assert s["health"] == serving
if mode == "expired":
    from datetime import datetime, timezone
    assert datetime.fromisoformat(s["data_deadline"].replace("Z", "+00:00")) <= datetime.now(timezone.utc)
if mode in ("online", "held"):
    assert not s["is_stale"] and s["failed_zones"] == 0
' "$mode" "$ready"
receiver=(birdc -s /run/arca-lab-receiver/bird.ctl)
"${receiver[@]}" show protocols lab_sender | grep Established
routes=$("${receiver[@]}" show route protocol lab_sender)
if [[ $mode == rejected || $mode == expired || $mode == held ]]; then
  [[ $routes != *192.0.2.53/32* ]]
else
  grep -F '192.0.2.53/32' <<<"$routes"
fi
if [[ $mode == online || $mode == offline || $mode == held ]]; then
  soa=$(dig +norecurse +dnssec +noall +comments +answer -p "$port" @127.0.0.1 lab.test SOA)
  grep -Eq 'flags:.* aa[ ;]' <<<"$soa"
  grep -F 'ns1.lab.test.' <<<"$soa"
  grep -Eq 'RRSIG[[:space:]]+SOA' <<<"$soa"
  dig +short -p "$port" @127.0.0.1 www.lab.test A | grep -Fx '192.0.2.80'
  dig +tcp +short -p "$port" @127.0.0.1 www.lab.test A | grep -Fx '192.0.2.80'
fi
