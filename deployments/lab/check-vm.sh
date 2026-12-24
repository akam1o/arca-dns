#!/bin/bash
# Read-only assertions for the loopback lab. Run as root in the guest.
set -euo pipefail
case "$(hostname -s)" in
  arca-dns-lab-deb) port=5353 ;;
  arca-dns-lab-rpm) port=53 ;;
  *) exit 1 ;;
esac
mode=${1:?expected online, offline or rejected}
cat /proc/sys/kernel/random/boot_id
systemctl is-active --quiet arca-dns-agent
test "$(stat -c %U /var/lib/arca-dns/arca-dns.db)" = arca-dns
if [[ $mode == online ]]; then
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
assert mode in ("online", "offline", "rejected")
assert ready == ("200" if mode == "online" else "503")
assert s["offline_restored"] == (mode == "offline")
assert s["bgp_prefixes"]["192.0.2.53/32"] == (mode != "rejected")
assert s["data_valid"] == (mode != "rejected")
assert s["health"] == (mode != "rejected")
' "$mode" "$ready"
receiver=(birdc -s /run/arca-lab-receiver/bird.ctl)
"${receiver[@]}" show protocols lab_sender | grep Established
routes=$("${receiver[@]}" show route protocol lab_sender)
if [[ $mode == rejected ]]; then
  [[ $routes != *192.0.2.53/32* ]]
else
  grep -F '192.0.2.53/32' <<<"$routes"
  dig +short -p "$port" @127.0.0.1 lab.test SOA | grep 'ns1.lab.test.'
  dig +short -p "$port" @127.0.0.1 www.lab.test A | grep -Fx '192.0.2.80'
  dig +tcp +short -p "$port" @127.0.0.1 www.lab.test A | grep -Fx '192.0.2.80'
  dig +dnssec +noall +answer -p "$port" @127.0.0.1 lab.test SOA | grep -q RRSIG
fi
