# Load and propagation tests

[日本語](README.ja.md)

Dependency-free tools for reproducible DNS capacity and signed-update
propagation measurements. Run them from a dedicated client host, not on the
controller or agent being measured.

## DNS query load

`dns_load.py` sends authoritative UDP and/or TCP queries concurrently and
prints JSON with query counts, QPS, error samples and latency percentiles.

```sh
python3 dns_load.py \
  --server 192.0.2.53 --port 53 \
  --qname www.lab.test. --qtype A --expected 192.0.2.80 \
  --transport both --duration 30 --concurrency 32 --require-aa
```

Use one client process per CPU core for higher load, or vary `--concurrency`.
Collect server resource use while the test runs, for example on the NSD host:

```sh
pid=$(pidstat -u -r -p "$(pgrep -x nsd)" 1 30 > /tmp/nsd-resource.txt)
```

Or sample `/proc/<pid>/status` and `/proc/<pid>/stat` once per second and
record RSS, CPU time and thread count alongside the JSON result.

## Signed-update propagation

`propagation.py` updates a zone SOA metadata field through the controller API
and polls SOA serials on each agent until the new serial is visible:

```sh
python3 propagation.py \
  --controller http://192.0.2.10:8080/api/v1 \
  --api-key "$ADMIN_API_KEY" \
  --zone lab.test. \
  --agents 192.0.2.11:5353,192.0.2.12:53 \
  --iterations 10 --interval 1
```

The output includes controller commit latency and per-agent propagation
milliseconds with p50/p95/p99 summaries.

## Suggested matrix

Record the following in your lab notes:

- zone count and total record count;
- query rate, concurrency, transport (UDP/TCP) and latency p50/p95/p99/max;
- controller, NSD and agent CPU/RSS during the run;
- signed update propagation time per agent (and SOA serial/hash equality);
- hardware/VM vCPU, RAM and network topology.

Keep the client and server clocks synchronized for propagation measurements
and discard warm-up samples when comparing runs.
