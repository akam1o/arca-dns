#!/bin/bash
# Temporary overlay for the disposable three-guest lab. Run as root.
set -euo pipefail
pod=false
case $(hostname -s) in
  arca-dns-lab-deb|arca-v10-deb) id=1; conf=/etc/bird/bird.conf ;;
  arca-dns-lab-rpm|arca-v10-rpm) id=2; conf=/etc/bird.conf ;;
  arca-dns-lab-ctrl|arca-clean-ctrl|arca-v10-ctrl) id=0 ;;
  arca-clean-deb) id=1; conf=/etc/bird/bird.conf; pod=true ;;
  arca-clean-edge) id=2; conf=/etc/bird/bird.conf; pod=true ;;
  *) exit 1 ;;
esac
test "$(id -u)" = 0
dir=/run/arca-ecmp
edge() { ip netns exec arca-edge "$@"; }
client() { ip netns exec arca-client "$@"; }
vip=192.0.2.53
vip6=2001:db8::53
# Use matching timers on both ends. Enable BFD only on the test links.
timers='hold time 9; keepalive time 3; graceful restart off;'
case ${ECMP_BFD:-off} in
  on) timers+=' bfd on;' ;;
  off) ;;
  *) echo "ECMP_BFD must be on or off" >&2; exit 1 ;;
esac
add_bfd() {
  if [[ ${ECMP_BFD:-off} == on ]]; then
    echo 'protocol bfd lab_bfd { interface "arca*" { interval 200 ms; multiplier 3; }; }' >>"$1"
  fi
}
require_stopped_pod() {
  if $pod; then
    if systemctl is-active --quiet arca-dns-agent || pgrep -x arca-dns-agent >/dev/null; then
      echo "Stop the agent before changing host sockets" >&2
      exit 1
    fi
  fi
}
query() {
  local family=$1 transport=$2 addr=$vip ans
  if [[ $family == v6 ]]; then addr=$vip6; fi
  ans=$(client dig +tries=1 +time=1 +nsid +norecurse "$transport" "@$addr" www.lab.test. A) || return 1
  grep -Eq 'flags:.* aa[ ;]' <<<"$ans" || return 1
  grep -Eq '^www\.lab\.test\..*IN[[:space:]]+A[[:space:]]+192\.0\.2\.80$' <<<"$ans" || return 1
  grep '^; NSID:' <<<"$ans" | grep -oE 'site[12]'
}
case ${1:-} in
  key)
    for iface in arca1 arca2; do
      if ip link show "$iface" &>/dev/null; then exit 1; fi
    done
    if [[ $id == 0 ]]; then
      if ip netns list | grep -Eq '^arca-(edge|client)( |$)'; then exit 1; fi
    else
      if nft list table ip arca_ecmp &>/dev/null; then exit 1; fi
      for unit in nsd bird; do
        test ! -e "/etc/$unit/arca-ecmp.conf"
        test ! -e "/run/systemd/system/$unit.service.d/arca-ecmp.conf"
      done
    fi
    umask 077
    mkdir "$dir"
    wg genkey >"$dir/key"
    wg pubkey <"$dir/key"
    exit ;;
esac
test -s "$dir/key"
case $1 in
  edge)
    test "$id" = 0
    test "$#" = 5
    ip netns add arca-edge
    ip netns add arca-client
    edge ip link set lo up
    client ip link set lo up
    edge ip link add downstream type veth peer name upstream netns arca-client
    edge ip addr add 198.18.0.1/30 dev downstream
    edge ip link set downstream up
    client ip addr add 198.18.0.2/30 dev upstream
    client ip link set upstream up
    edge ip -6 addr add fd18:0::1/64 dev downstream nodad
    client ip -6 addr add fd18:0::2/64 dev upstream nodad
    client ip route add "$vip/32" via 198.18.0.1
    client ip -6 route add "$vip6/128" via fd18:0::1
    edge sysctl -q -w net.ipv4.ip_forward=1 net.ipv4.fib_multipath_hash_policy=1 net.ipv6.conf.all.forwarding=1
    edge sysctl -q -w net.ipv6.fib_multipath_hash_policy=1 || true
    cat >"$dir/bird.conf" <<'EOF'
router id 198.18.0.1;
protocol device {}
protocol kernel kernel4 {
  merge paths on;
  ipv4 { import none; export where source = RTS_BGP && net = 192.0.2.53/32; };
}
protocol kernel kernel6 {
  merge paths on;
  ipv6 { import none; export where source = RTS_BGP && net = 2001:db8::53/128; };
}
EOF
    add_bfd "$dir/bird.conf"
    shift
    for n in 1 2; do
      # The UDP socket stays in the guest; plaintext lives only in arca-edge.
      ip link add "arca$n" type wireguard
      wg set "arca$n" private-key "$dir/key" peer "$1" endpoint "$2:51953" \
        allowed-ips "198.18.$n.2/32,fd18:$n::2/128,$vip/32,$vip6/128" persistent-keepalive 5
      ip link set "arca$n" netns arca-edge
      edge ip addr add "198.18.$n.1/30" dev "arca$n"
      edge ip -6 addr add "fd18:$n::1/64" dev "arca$n" nodad
      edge ip link set "arca$n" up
      cat >>"$dir/bird.conf" <<EOF
protocol bgp site$n {
  local 198.18.$n.1 port 1179 as 64513;
  neighbor 198.18.$n.2 port 1179 as 64511;
  $timers
  strict bind on;
  connect retry time 1;
  connect delay time 1;
  ipv4 { import where net = $vip/32; export none; };
}
protocol bgp site${n}_v6 {
  local fd18:$n::1 port 1179 as 64513;
  neighbor fd18:$n::2 port 1179 as 64511;
  $timers
  strict bind on;
  connect retry time 1;
  connect delay time 1;
  ipv6 { import where net = $vip6/128; export none; };
}
EOF
      shift 2
    done
    edge bird -c "$dir/bird.conf" -s "$dir/bird.ctl" -P "$dir/bird.pid"
    ;;
  site)
    test "$id" != 0
    test "$#" = 2
    require_stopped_pod
    nft -f - <<EOF
create table ip arca_ecmp
add chain ip arca_ecmp ingress { type filter hook input priority -100; policy accept; }
add rule ip arca_ecmp ingress iifname != "arca$id" ip daddr { $vip, 198.18.$id.2 } drop
create table ip6 arca_ecmp
add chain ip6 arca_ecmp ingress { type filter hook input priority -100; policy accept; }
add rule ip6 arca_ecmp ingress iifname != "arca$id" ip6 daddr { $vip6, fd18:$id::2 } drop
EOF
    ip link add "arca$id" type wireguard
    wg set "arca$id" private-key "$dir/key" listen-port 51953 peer "$2" \
      allowed-ips "198.18.$id.1/32,fd18:$id::1/128,198.18.0.2/32,fd18:0::2/128"
    ip addr add "198.18.$id.2/30" dev "arca$id"
    ip -6 addr add "fd18:$id::2/64" dev "arca$id" nodad
    ip addr add "$vip/32" dev "arca$id"
    ip -6 addr add "$vip6/128" dev "arca$id" nodad
    ip link set "arca$id" up
    ip route add 198.18.0.2/32 dev "arca$id"
    ip -6 route add fd18:0::2/128 dev "arca$id"
    # Runtime bind mounts leave the packaged configuration intact on reboot.
    install -m 0640 -g nsd /etc/nsd/nsd.conf /etc/nsd/arca-ecmp.conf
    sed -i "/^server:/a\\  ip-address: $vip@53\\n  ip-address: $vip6@53\\n  nsid: ascii_site$id" /etc/nsd/arca-ecmp.conf
    nsd-checkconf /etc/nsd/arca-ecmp.conf
    install -m 0640 -g bird "$conf" /etc/bird/arca-ecmp.conf
    add_bfd /etc/bird/arca-ecmp.conf
    cat >>/etc/bird/arca-ecmp.conf <<EOF
protocol bgp edge {
  local 198.18.$id.2 port 1179 as 64511;
  neighbor 198.18.$id.1 port 1179 as 64513;
  $timers
  strict bind on;
  connect retry time 1;
  connect delay time 1;
  ipv4 { import none; export where source = RTS_STATIC && net = $vip/32; };
}
protocol bgp edge_v6 {
  local fd18:$id::2 port 1179 as 64511;
  neighbor fd18:$id::1 port 1179 as 64513;
  $timers
  strict bind on;
  connect retry time 1;
  connect delay time 1;
  ipv6 { import none; export where source = RTS_STATIC && net = $vip6/128; };
}
EOF
    bird -p -c /etc/bird/arca-ecmp.conf
    for unit in nsd bird; do
      target=/etc/nsd/nsd.conf
      if [[ $unit == bird ]]; then target=$conf; fi
      mkdir -p "/run/systemd/system/$unit.service.d"
      printf '[Service]\nBindReadOnlyPaths=/etc/%s/arca-ecmp.conf:%s\n' "$unit" "$target" \
        >"/run/systemd/system/$unit.service.d/arca-ecmp.conf"
    done
    systemctl daemon-reload
    systemctl restart nsd bird
    if systemctl cat arca-lab-receiver.service &>/dev/null; then
      systemctl restart arca-lab-receiver
    fi
    if ! $pod; then systemctl restart arca-dns-agent; fi
    ;;
  check)
    test "$id" = 0
    edge birdc -s "$dir/bird.ctl" show route
    routes=$(edge ip route show "$vip/32")
    routes6=$(edge ip -6 route show "$vip6/128")
    echo "$routes"
    echo "$routes6"
    case ${2:-both} in
      both)
        for n in 1 2; do
          grep -Fq "nexthop via 198.18.$n.2 dev arca$n weight 1" <<<"$routes"
          grep -Fq "nexthop via fd18:$n::2 dev arca$n weight 1" <<<"$routes6"
        done ;;
      site1|site2)
        grep -Fq "$vip via 198.18.${2#site}.2 dev arca${2#site} proto bird" <<<"$routes"
        grep -Fq "$vip6 via fd18:${2#site}::2 dev arca${2#site} proto bird" <<<"$routes6" ;;
      *) exit 1 ;;
    esac
    for family in v4 v6; do
      for transport in +notcp +tcp; do
        echo "$family $transport"
        for ((i=0; i<32; i++)); do
          query "$family" "$transport"
        done | sort | uniq -c | tee "$dir/counts"
        case ${2:-both} in
          both) test "$(wc -l <"$dir/counts")" = 2 ;;
          site1|site2) grep -Eq "^[[:space:]]*32 $2$" "$dir/counts" ;;
          *) exit 1 ;;
        esac
      done
    done
    ;;
  monitor)
    test "$id" = 0
    touch "$dir/monitor"
    for ((i=0; i<3000; i++)); do
      [[ -e $dir/monitor ]] || break
      for family in v4 v6; do
        for transport in +notcp +tcp; do
          if site=$(query "$family" "$transport"); then
            echo "$family $transport $site"
          else
            echo "$family $transport failed"
          fi
        done
      done
      sleep 0.1
    done | sort | uniq -c | tee "$dir/results"
    test -s "$dir/results"
    if grep -q failed "$dir/results"; then exit 1; fi
    ;;
  clean)
    if [[ $id == 0 ]]; then
      if [[ -S $dir/bird.ctl ]]; then edge birdc -s "$dir/bird.ctl" down; fi
      for ns in arca-client arca-edge; do
        if ip netns list | grep -Eq "^$ns( |$)"; then ip netns del "$ns"; fi
      done
      for iface in arca1 arca2; do
        if ip link show "$iface" &>/dev/null; then ip link del "$iface"; fi
      done
    else
      require_stopped_pod
      rm -f /run/systemd/system/{nsd,bird}.service.d/arca-ecmp.conf
      systemctl daemon-reload
      systemctl restart nsd bird
      if systemctl cat arca-lab-receiver.service &>/dev/null; then
        systemctl restart arca-lab-receiver
      fi
      if ! $pod; then systemctl restart arca-dns-agent; fi
      if ip link show "arca$id" &>/dev/null; then ip link del "arca$id"; fi
      if nft list table ip arca_ecmp &>/dev/null; then nft delete table ip arca_ecmp; fi
      if nft list table ip6 arca_ecmp &>/dev/null; then nft delete table ip6 arca_ecmp; fi
      rm -f /etc/{nsd,bird}/arca-ecmp.conf
    fi
    rm -f "$dir"/{key,bird.conf,bird.pid,bird.ctl,counts,agent.sha,monitor,results}
    rmdir "$dir"
    ;;
  *) exit 1 ;;
esac
