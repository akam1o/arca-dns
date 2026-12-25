#!/usr/bin/env python3
"""Measure signed-update propagation from controller commit to agent DNS."""

import argparse
import datetime
import json
import sys
import time
import urllib.error
import urllib.request

import dnsclient


def api_request(url, api_key, method="GET", body=None, etag=None):
    headers = {"X-API-Key": api_key, "Content-Type": "application/json"}
    if etag:
        headers["If-Match"] = etag
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=10) as resp:
        payload = resp.read()
        return resp.status, resp.headers.get("ETag"), (json.loads(payload) if payload else None)


def serial_after(serial, base):
    """Serial arithmetic comparison (RFC 1982) for serial >= base."""
    return ((serial - base) & 0xFFFFFFFF) < 0x80000000


def poll_agent(agent, zone, qtype, expected_serial, deadline, timeout):
    host, port = agent.rsplit(":", 1)
    port = int(port)
    last_error = None
    while time.monotonic() < deadline:
        try:
            _, response = dnsclient.query_udp(host, port, zone, "SOA", timeout, rd=False)
        except Exception as exc:  # noqa: BLE001
            last_error = str(exc)
            time.sleep(0.05)
            continue
        try:
            serial = dnsclient.extract_soa_serial(response)
        except Exception as exc:  # noqa: BLE001
            last_error = str(exc)
            time.sleep(0.05)
            continue
        if serial_after(serial, expected_serial):
            return serial
        last_error = f"serial {serial} < {expected_serial}"
        time.sleep(0.05)
    raise TimeoutError(last_error or "propagation timeout")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controller", required=True, help="Controller API base ending in /api/v1")
    parser.add_argument("--api-key", required=True)
    parser.add_argument("--zone", required=True)
    parser.add_argument("--agents", required=True, help="Comma-separated agent DNS host:port list")
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--query-timeout", type=float, default=1.0)
    args = parser.parse_args()
    agents = [a.strip() for a in args.agents.split(",") if a.strip()]
    if not agents:
        parser.error("at least one agent is required")
    zone = args.zone if args.zone.endswith(".") else args.zone + "."
    url = f"{args.controller.rstrip('/')}/zones/{zone}"
    results = []
    for iteration in range(args.iterations):
        _, etag, zone_data = api_request(url, args.api_key)
        if zone_data is None:
            raise RuntimeError("zone response missing")
        soa = zone_data["soa"]
        body = {"name": zone, "soa": {
            "mname": soa["mname"], "rname": soa["rname"], "serial": 0,
            "refresh": soa["refresh"] + 1, "retry": soa["retry"],
            "expire": soa["expire"], "minimum": soa["minimum"],
        }}
        start = time.perf_counter()
        _, _, updated = api_request(url, args.api_key, "PUT", body, etag)
        commit_ms = (time.perf_counter() - start) * 1000.0
        committed = time.monotonic()
        serial = updated["soa"]["serial"]
        entry = {
            "iteration": iteration + 1,
            "serial": serial,
            "version": updated["version"],
            "controller_commit_ms": round(commit_ms, 3),
            "agents": {},
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        }
        for agent in agents:
            try:
                poll_agent(agent, zone, "SOA", serial, time.monotonic() + args.timeout, args.query_timeout)
                entry["agents"][agent] = round((time.monotonic() - committed) * 1000.0, 3)
            except Exception as exc:  # noqa: BLE001
                entry["agents"][agent] = {"error": str(exc)}
        results.append(entry)
        if args.interval > 0 and iteration + 1 < args.iterations:
            time.sleep(args.interval)
    all_latencies = [v for r in results for v in r["agents"].values() if isinstance(v, (int, float))]
    failed = [r for r in results if any(not isinstance(v, (int, float)) for v in r["agents"].values())]
    summary = {
        "zone": zone,
        "agents": agents,
        "iterations": len(results),
        "failed_iterations": len(failed),
        "propagation_ms": dnsclient.percentiles(all_latencies),
        "controller_commit_ms": dnsclient.percentiles([r["controller_commit_ms"] for r in results]),
        "results": results,
    }
    print(json.dumps(summary, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
