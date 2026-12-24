# Monitoring

[日本語](README.ja.md)

Example Prometheus rules, a Grafana dashboard and scrape configuration for
arca-dns. Treat the thresholds as starting points and tune them to your sync
interval, offline budget and DNSSEC lifetime.

| File | Purpose |
| --- | --- |
| `prometheus/arca-dns-rules.yaml` | Alert rules for sync, SOA divergence, signature/offline deadlines, DNS health, FRR daemons and BGP/BFD sessions |
| `prometheus/arca-dns-rules.test.yaml` | Promtool unit tests for alert firing and clearing |
| `prometheus/scrape.example.yaml` | Scrape jobs for controller `:9053` and agent `:9090` |
| `grafana/arca-dns-dashboard.json` | Dashboard panels for sync, serials, deadlines, routing and API latency |

## Metrics used by the alerts

Agent (`http://<agent>:9090/metrics`, optional Bearer token from
`metrics.auth_token`):

- `arca_dns_agent_sync_stale`, `arca_dns_agent_sync_failed_zones`,
  `arca_dns_agent_sync_last_success_timestamp_seconds`
- `arca_dns_agent_zone_soa_serial{zone="..."}` and
  `arca_dns_zone_soa_serial{zone="..."}` on the controller
- `arca_dns_agent_rrsig_expiration_timestamp_seconds`,
  `arca_dns_agent_data_deadline_timestamp_seconds`
- `arca_dns_agent_dns_healthy`, `arca_dns_agent_health_status`
- `arca_dns_agent_bgp_control_status`, `arca_dns_agent_bgp_enabled`,
  `arca_dns_agent_bgp_routes_announced`, `arca_dns_agent_bgp_prefix_announced`
- `arca_dns_agent_frr_daemon_up{daemon="bgpd|bfdd|zebra"}`,
  `arca_dns_agent_bgp_peer_established{peer="...",asn="..."}`,
  `arca_dns_agent_bfd_peer_up{peer="..."}`

FRR daemon and peer metrics are queried through the local VTY sockets
(`bgpd.vty`, `bfdd.vty`, `zebra.vty` in the directory of
`routing.socket_path`). The Kubernetes DaemonSet mounts `/run/frr` read-only
for this purpose; the agent account needs the FRR VTY group GID and permission
to traverse `/run/frr`.

The controller exposes `arca_dns_zone_soa_serial` at scrape time from the
configured backend. The SOA divergence alert compares it with the applied
serial reported by each agent.

## Validate rules

```sh
promtool check rules deployments/monitoring/prometheus/arca-dns-rules.yaml
cd deployments/monitoring/prometheus
promtool test rules arca-dns-rules.test.yaml
```

Load the scrape example (or merge its jobs into your configuration), place the
rule file in `rule_files`, and import the dashboard JSON into Grafana. Replace
the placeholder targets and tokens.

## Alert verification

With a controller and two agents scraped by Prometheus, verify both firing and
recovery for:

- stale sync: stop the controller tunnel or controller beyond `max_staleness`
  while the agent remains within its offline budget;
- SOA divergence: hold one agent's zone update or stop its sync after a zone
  change, then reconnect;
- signature and offline deadlines: use a short `max_offline_duration` or a
  short-lived signing configuration in a disposable lab;
- DNS failure: stop NSD on one agent;
- BGP/BFD loss: restart or stop the relevant FRR daemon, or pause the peer
  link, then restore it.

The lab runbook in `../lab/README.md` describes the disposable VM topology.
