#!/usr/bin/env python3
"""Run reproducible UDP/TCP DNS load against one authoritative endpoint."""

import argparse
import concurrent.futures
import datetime
import json
import sys
import threading
import time

import dnsclient


def run_transport(args, transport):
    stop = threading.Event()
    latencies = []
    errors = []
    lock = threading.Lock()
    success = 0
    total = 0

    def worker():
        nonlocal success, total
        local_latencies = []
        local_errors = []
        local_success = 0
        local_total = 0
        while not stop.is_set():
            if args.count and local_total >= args.count:
                break
            try:
                if transport == "udp":
                    elapsed, response = dnsclient.query_udp(args.server, args.port, args.qname, args.qtype, args.timeout, args.rd)
                else:
                    elapsed, response = dnsclient.query_tcp(args.server, args.port, args.qname, args.qtype, args.timeout, args.rd)
                if args.require_aa and not response["aa"]:
                    raise ValueError("response is not authoritative (AA unset)")
                if args.expected:
                    expected_type = 28 if ":" in args.expected else 1
                    if args.expected not in dnsclient.extract_addresses(response, expected_type):
                        raise ValueError("expected address missing")
                elif not response["answers"]:
                    raise ValueError("empty answer")
                local_latencies.append(elapsed)
                local_success += 1
            except Exception as exc:  # noqa: BLE001 - report query failures
                local_errors.append(str(exc))
            local_total += 1
        with lock:
            latencies.extend(local_latencies)
            errors.extend(local_errors)
            success += local_success
            total += local_total

    started = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        futures = [pool.submit(worker) for _ in range(args.concurrency)]
        if args.count:
            while any(not f.done() for f in futures):
                time.sleep(0.05)
        else:
            time.sleep(args.duration)
            stop.set()
        for future in futures:
            future.result()
    elapsed = max(time.monotonic() - started, 1e-9)
    return {
        "transport": transport,
        "server": f"{args.server}:{args.port}",
        "qname": args.qname,
        "qtype": args.qtype.upper(),
        "concurrency": args.concurrency,
        "total": total,
        "success": success,
        "errors": len(errors),
        "error_samples": errors[:5],
        "elapsed_seconds": round(elapsed, 3),
        "qps": round(total / elapsed, 1),
        "latency_ms": dnsclient.percentiles(latencies),
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, help="DNS server address")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--qname", default="www.lab.test.")
    parser.add_argument("--qtype", default="A")
    parser.add_argument("--expected", default="", help="Expected A/AAAA answer")
    parser.add_argument("--transport", choices=["udp", "tcp", "both"], default="both")
    parser.add_argument("--duration", type=float, default=10.0)
    parser.add_argument("--count", type=int, default=0, help="Total queries per transport (overrides duration)")
    parser.add_argument("--concurrency", type=int, default=16)
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("--require-aa", action="store_true")
    parser.add_argument("--rd", action="store_true", help="Set recursion desired")
    args = parser.parse_args()
    if args.count <= 0 and args.duration <= 0:
        parser.error("duration must be positive")
    transports = ["udp", "tcp"] if args.transport == "both" else [args.transport]
    results = [run_transport(args, transport) for transport in transports]
    print(json.dumps(results, indent=2))
    return 0 if all(r["errors"] == 0 and r["total"] > 0 for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
