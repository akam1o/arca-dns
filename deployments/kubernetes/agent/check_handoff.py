"""Read one authenticated GET /nodes response from stdin. Never changes state."""

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def check(nodes, source, target, phase, site, revision, serials, prefixes, now):
    if source == target or not site or not revision or not serials or not prefixes:
        raise ValueError("require distinct nodes and explicit deployment expectations")
    held = {"prepare": target, "overlap": None, "drained": source}[phase]
    received = []
    for name in (source, target):
        matches = [node for node in nodes if node["id"] == name]
        if len(matches) != 1:
            raise ValueError(f"{name}: missing or duplicate node")
        node = matches[0]
        if node["site"] != site or node["state"] != "recent" or not node["report"]:
            raise ValueError(f"{name}: wrong site or no recent report")
        report = node["report"]
        received.append(timestamp(node["received_at"]))
        for value in (node["received_at"], report["last_health_check"]):
            if not timedelta(0) <= now - timestamp(value) < timedelta(seconds=30):
                raise ValueError(f"{name}: stale or future observation")
        synced = timestamp(report["last_sync"])
        if (report["is_stale"] is not False or report["offline_restored"] is not False
                or report["data_valid"] is not True or report["dns_healthy"] is not True
                or report["failed_zones"] != 0 or timestamp(report["data_deadline"]) <= now
                or synced.year == 1 or synced > now):
            raise ValueError(f"{name}: unhealthy or offline data")
        if (report["assignment_revision"] != revision or report["soa_serials"] != serials
                or report["zone_count"] != len(serials)):
            raise ValueError(f"{name}: assignment or SOA mismatch")
        policy = node["requested_policy"]
        action = "hold" if name == held else "serve"
        if (not policy.startswith(f"{name}:{action}:") or report["applied_policy"] != policy
                or node["maintenance_confirmed"] is not (name == held)):
            raise ValueError(f"{name}: {action} policy not confirmed")
        advertise = name != held
        routes = report["bgp_prefixes"]
        if (report["bgp_control_status"] != "active" or report["bgp_announced"] is not advertise
                or set(routes) != set(prefixes) or any(v is not advertise for v in routes.values())):
            raise ValueError(f"{name}: unexpected prefix state")
    return received


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["prepare", "overlap", "drained"])
    parser.add_argument("source")
    parser.add_argument("target")
    parser.add_argument("--site", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--soa", action="append", required=True, metavar="ZONE=SERIAL")
    parser.add_argument("--prefix", action="append", required=True)
    args = parser.parse_args()
    try:
        serials = {}
        for pair in args.soa:
            zone, serial = pair.split("=")
            if not zone.endswith(".") or zone in serials or not 0 <= int(serial) < 2**32:
                raise ValueError("invalid or duplicate zone expectation")
            serials[zone] = int(serial)
        received = check(json.load(sys.stdin)["nodes"], args.source, args.target, args.phase,
                         args.site, args.revision, serials, args.prefix, datetime.now(timezone.utc))
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError) as exc:
        parser.error(str(exc))
    print(f"{args.phase}: source={received[0].isoformat()} target={received[1].isoformat()}")
    print("Reports match; verify DNS and peer routes independently")


if __name__ == "__main__":
    main()
