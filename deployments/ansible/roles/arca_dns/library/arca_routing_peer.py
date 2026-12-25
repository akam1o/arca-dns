#!/usr/bin/python
"""Verify the receiving router's BGP session and accepted routes."""

import ipaddress
import json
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


def main():
    module = AnsibleModule(argument_spec={
        "neighbor": dict(type="str", required=True),
        "prefixes": dict(type="list", elements="str", required=True),
        "bfd": dict(type="bool", required=True),
    }, supports_check_mode=True)
    binary = module.get_bin_path("vtysh", required=True, opt_dirs=["/usr/sbin"])

    def run(*args):
        return subprocess.run([binary, *args], timeout=5,
                              capture_output=True, text=True, check=True).stdout

    try:
        verify_frr(lambda daemon, cmd: json.loads(run("-d", daemon, "-c", cmd)), **module.params)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError) as exc:
        module.fail_json(msg=str(exc))
    module.exit_json(changed=False)


if __name__ == "__main__":
    main()
