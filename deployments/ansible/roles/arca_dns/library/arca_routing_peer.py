#!/usr/bin/python
"""Verify the receiving router's BGP session and accepted routes."""

import ipaddress
import json
import re
import subprocess

from ansible.module_utils.basic import AnsibleModule


def verify_frr(query, neighbor, prefixes, bfd):
    address = str(ipaddress.ip_address(neighbor))
    if "%" in address or not prefixes:
        raise ValueError("require an unscoped neighbor and expected prefixes")
    if bfd:
        sessions = query("bfdd", "show bfd peers json")
        if not any(s.get("vrf") == "default" and s.get("peer") == address
                   and s.get("status") == "up" for s in sessions):
            raise ValueError(f"BFD not Up for {address}")
    checked = set()
    for prefix in prefixes:
        network = ipaddress.ip_network(prefix)
        show = f"show bgp ipv{network.version} unicast"
        if show not in checked:
            summary = query("bgpd", f"{show} summary json")
            if summary["peers"].get(address, {}).get("state") != "Established":
                raise ValueError(f"expected Established with {address}")
            checked.add(show)
        route = query("bgpd", f"{show} {network} json")
        if route.get("prefix") != str(network) or not any(
                path.get("valid") is True and not path.get("stale")
                and path.get("peer", {}).get("peerId") == address
                for path in route.get("paths", [])):
            raise ValueError(f"missing valid route {network} from {address}")


def verify_bird(query, protocol, neighbor, prefixes, bfd):
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", protocol):
        raise ValueError("invalid BIRD protocol identifier")
    address = ipaddress.ip_address(neighbor)
    networks = [ipaddress.ip_network(prefix) for prefix in prefixes]
    if not networks:
        raise ValueError("no expected prefixes")
    state = query("show protocols all " + protocol)
    peer = re.search(r"(?m)^\s*Neighbor address:\s*(\S+)", state)
    if (not re.search(rf"(?m)^{protocol}\s+BGP\s+\S+\s+up\s", state)
            or not re.search(r"(?m)^\s*BGP state:\s*Established\s*$", state)
            or not peer or ipaddress.ip_address(peer[1]) != address):
        raise ValueError(f"{protocol}: expected Established with {address}")
    if bfd:
        sessions = query("show bfd sessions")
        if not re.search(rf"(?m)^{re.escape(str(address))}\s+\S+\s+Up\s", sessions):
            raise ValueError(f"{protocol}: BFD not Up for {address}")
    for network in networks:
        routes = query(f"show route {network} protocol {protocol}")
        # A backup path need not have BIRD's best-route asterisk.
        if not re.search(rf"(?m)^{re.escape(str(network))}\s+unicast\s+\[{protocol}\s", routes):
            raise ValueError(f"{protocol}: missing unicast route {network}")


def main():
    module = AnsibleModule(argument_spec={
        "backend": dict(choices=["frr", "bird"], default="frr"),
        "socket": dict(type="path", default="/run/bird/bird.ctl"),
        "protocol": dict(type="str", default=""),
        "neighbor": dict(type="str", required=True),
        "prefixes": dict(type="list", elements="str", required=True),
        "bfd": dict(type="bool", required=True),
    }, supports_check_mode=True)
    socket = module.params.pop("socket")
    backend = module.params.pop("backend")
    protocol = module.params.pop("protocol")
    binary = module.get_bin_path("birdc" if backend == "bird" else "vtysh",
                                 required=True, opt_dirs=["/usr/sbin"])

    def run(*args):
        return subprocess.run([binary, *args], timeout=5,
                              capture_output=True, text=True, check=True).stdout

    try:
        if backend == "bird":
            verify_bird(lambda cmd: run("-r", "-s", socket, cmd), protocol, **module.params)
        else:
            verify_frr(lambda daemon, cmd: json.loads(run("-d", daemon, "-c", cmd)), **module.params)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError) as exc:
        module.fail_json(msg=str(exc))
    module.exit_json(changed=False)


if __name__ == "__main__":
    main()
