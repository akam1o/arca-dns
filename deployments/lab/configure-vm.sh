#!/bin/bash
# Only for disposable arca-dns lab guests. Replaces the guest's service configs.
set -euo pipefail
case "$(hostname -s)" in
  arca-dns-lab-deb|arca-dns-lab-rpm) ;;
  *) echo "Refusing to configure a non-lab host" >&2; exit 1 ;;
esac
test "$(id -u)" = 0
test -x /usr/bin/arca-dns-agent
test ! -e /var/lib/arca-dns/arca-dns.db
umask 027
dns_port=5353
if [[ -f /etc/redhat-release ]]; then
  dns_port=53
fi
install -d -m 0755 /var/lib/nsd/zones
chgrp nsd /var/lib/nsd
chmod g+rx /var/lib/nsd
install -d -g bird -m 0750 /etc/bird
install -m 0644 /dev/null /etc/nsd/arca-dns-zones.conf
cat >/etc/nsd/nsd.conf <<EOF
server:
  ip-address: 127.0.0.1@$dns_port
  zonesdir: "/var/lib/nsd/zones"
  username: nsd
  chroot: ""
  pidfile: ""
remote-control:
  control-enable: yes
  control-interface: /run/nsd/nsd.ctl
include: "/etc/nsd/arca-dns-zones.conf"
EOF
chgrp nsd /etc/nsd/nsd.conf
nsd-checkconf /etc/nsd/nsd.conf
cat >/etc/bird/bird.conf <<'EOF'
router id 192.0.2.1;
protocol device {}
protocol static lab_dns { disabled; ipv4; route 192.0.2.53/32 blackhole; }
protocol bgp lab_peer {
  local 127.0.0.1 port 1179 as 64511;
  neighbor 127.0.0.2 port 1179 as 64512;
  strict bind on;
  multihop 2;
  connect retry time 1;
  connect delay time 1;
  ipv4 { import none; export where source = RTS_STATIC && net = 192.0.2.53/32; };
}
EOF
cat >/etc/bird/receiver.conf <<'EOF'
router id 192.0.2.2;
protocol device {}
protocol bgp lab_sender {
  local 127.0.0.2 port 1179 as 64512;
  neighbor 127.0.0.1 port 1179 as 64511;
  strict bind on;
  multihop 2;
  connect retry time 1;
  connect delay time 1;
  ipv4 { import all; export none; };
}
EOF
chgrp bird /etc/bird/{bird,receiver}.conf
if [[ -f /etc/redhat-release ]]; then
  install -m 0640 -g bird /etc/bird/bird.conf /etc/bird.conf
  restorecon -R /var/lib/nsd /etc/nsd /run/nsd
fi
cat >/etc/systemd/system/arca-lab-receiver.service <<'EOF'
[Unit]
Description=Isolated loopback BGP receiver
After=bird.service
Requires=bird.service
[Service]
User=bird
RuntimeDirectory=arca-lab-receiver
ExecStart=/usr/sbin/bird -f -c /etc/bird/receiver.conf -s /run/arca-lab-receiver/bird.ctl -P /run/arca-lab-receiver/bird.pid
[Install]
WantedBy=multi-user.target
EOF
secret=$(openssl rand -hex 32)
cat >/etc/arca-dns/controller.yaml <<EOF
api:
  listen: 127.0.0.1:8080
  artifact_signature_key: "$secret"
  artifact_signature_key_id: primary
  auth:
    enabled: false
backend:
  type: sqlite
  sqlite:
    dsn: file:/var/lib/arca-dns/arca-dns.db
dnssec:
  enabled: true
  master_key_auto_generate: true
EOF
cat >/etc/arca-dns/agent.yaml <<EOF
controller:
  url: http://127.0.0.1:8080
  timeout: 2s
  retry_attempts: 1
  retry_delay: 100ms
sync:
  sync_interval: 5s
  jitter: 0s
  max_staleness: 15s
  max_offline_duration: 1h
  restore_on_start: true
  verify_checksums: true
  verify_signatures: true
  controller_signature_keys:
    primary: "$secret"
nsd:
  enabled: true
  zone_directory: /var/lib/nsd/zones
unbound:
  enabled: false
dnstap:
  enabled: false
metrics:
  enabled: true
  listen: 127.0.0.1:9090
health:
  check_interval: 2s
  nsd_server: 127.0.0.1:$dns_port
  test_zone: lab.test.
  test_record: www
bird:
  enabled: true
  socket_path: /run/bird/bird.ctl
  prefix_policies:
    - prefix: 192.0.2.53/32
      protocol: lab_dns
      required_zones: [lab.test.]
  state_machine:
    failure_threshold: 2
    recovery_threshold: 2
    min_state_duration: 1s
EOF
chown root:arca-dns /etc/arca-dns/{controller,agent}.yaml
chmod 0640 /etc/arca-dns/{controller,agent}.yaml
systemctl unmask bird nsd
systemctl daemon-reload
systemctl enable nsd bird arca-lab-receiver arca-dns-agent arca-dns-controller
systemctl restart nsd bird arca-lab-receiver arca-dns-controller
curl --retry 10 --retry-connrefused --retry-delay 1 -fsS http://127.0.0.1:8080/health
curl --fail-with-body -sS http://127.0.0.1:8080/api/v1/zones -H 'Content-Type: application/json' -d '{
  "name":"lab.test.",
  "soa":{"mname":"ns1.lab.test.","rname":"admin.lab.test.","refresh":3600,"retry":1800,"expire":604800,"minimum":300},
  "records":[
    {"name":"@","type":"NS","ttl":300,"value":"ns1.lab.test."},
    {"name":"ns1","type":"A","ttl":300,"value":"192.0.2.53"},
    {"name":"www","type":"A","ttl":300,"value":"192.0.2.80"}
  ]}'
systemctl restart arca-dns-agent
