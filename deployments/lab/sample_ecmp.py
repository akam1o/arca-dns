#!/usr/bin/env python3
"""Sample both DNS transports independently while recording router changes."""

import argparse
import collections
import concurrent.futures
import datetime
import re
import socket
import subprocess
import sys
import time


def stamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


def probe(transport):
    started = stamp()
    cmd = ["ip", "netns", "exec", "arca-client", "dig", "+tries=1", "+time=1", "+ignore",
           "+nsid", "+norecurse", "+noauthority", "+noadditional",
           "+tcp" if transport == "tcp" else "+notcp",
           "@192.0.2.53", "www.lab.test.", "A"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=2)
    except subprocess.TimeoutExpired:
        return started, transport, "failed"
    answer = result.stdout
    site = re.search(r'^; NSID: .*?"(site[12])"', answer, re.M)
    if (result.returncode or not site or "status: NOERROR," not in answer
            or not re.search(r"^;; flags: qr aa; QUERY: 1, ANSWER: 1,", answer, re.M)
            or not re.search(r"^www\.lab\.test\.\s+\d+\s+IN\s+A\s+192\.0\.2\.80$", answer, re.M)):
        return started, transport, "failed"
    return started, transport, site[1]


def paths():
    route = subprocess.check_output(
        ["ip", "-n", "arca-edge", "route", "show", "192.0.2.53/32"], text=True, timeout=2)
    return "+".join(sorted(re.findall(r"via 198\.18\.([12])\.2 dev arca\1\b", route))) or "none"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seconds", type=int, choices=range(1, 301), metavar="SECONDS")
    args = parser.parse_args()
    if socket.gethostname().split(".")[0] not in ("arca-clean-ctrl", "arca-dns-lab-ctrl"):
        parser.error("run on the disposable controller guest only")
    previous = None
    futures = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        end = time.monotonic() + args.seconds
        next_pair = 0
        while time.monotonic() < end:
            current = paths()
            if current != previous:
                print(stamp(), "paths", current, flush=True)
                previous = current
            if time.monotonic() >= next_pair:
                next_pair = time.monotonic() + 0.2
                futures.extend(pool.submit(probe, mode) for mode in ("udp", "tcp"))
            time.sleep(0.05)
    counts = collections.Counter()
    for started, transport, result in sorted(f.result() for f in futures):
        print(started, transport, result)
        counts[transport, result] += 1
    for mode in ("udp", "tcp"):
        print("total", mode, *(f"{key}={counts[mode, key]}" for key in ("site1", "site2", "failed")))
    return int(not futures or any(counts[mode, "failed"] for mode in ("udp", "tcp")))


if __name__ == "__main__":
    sys.exit(main())
