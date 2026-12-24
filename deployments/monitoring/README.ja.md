# 監視

[English](README.md)

arca-dns 向けの Prometheus ルール、Grafana ダッシュボード、スクレイプ設定の例です。
しきい値は目安です。同期間隔、オフライン許容時間、DNSSEC の有効期間に合わせて調整してください。

| ファイル | 用途 |
| --- | --- |
| `prometheus/arca-dns-rules.yaml` | 同期、SOA 不一致、署名・オフライン期限、DNS 障害、FRR デーモン、BGP・BFD 断のアラート |
| `prometheus/arca-dns-rules.test.yaml` | アラートの発報・解除を確認する promtool 単体テスト |
| `prometheus/scrape.example.yaml` | controller `:9053` と agent `:9090` のスクレイプ設定例 |
| `grafana/arca-dns-dashboard.json` | 同期、シリアル、期限、経路制御、API レイテンシのパネル |

## アラートが参照するメトリクス

Agent（`http://<agent>:9090/metrics`、`metrics.auth_token` 設定時は Bearer 認証）:

- `arca_dns_agent_sync_stale`、`arca_dns_agent_sync_failed_zones`、
  `arca_dns_agent_sync_last_success_timestamp_seconds`
- `arca_dns_agent_zone_soa_serial{zone="..."}` と controller の
  `arca_dns_zone_soa_serial{zone="..."}`
- `arca_dns_agent_rrsig_expiration_timestamp_seconds`、
  `arca_dns_agent_data_deadline_timestamp_seconds`
- `arca_dns_agent_dns_healthy`、`arca_dns_agent_health_status`
- `arca_dns_agent_bgp_control_status`、`arca_dns_agent_bgp_enabled`、
  `arca_dns_agent_bgp_routes_announced`、`arca_dns_agent_bgp_prefix_announced`
- `arca_dns_agent_frr_daemon_up{daemon="bgpd|bfdd|zebra"}`、
  `arca_dns_agent_bgp_peer_established{peer="...",asn="..."}`、
  `arca_dns_agent_bfd_peer_up{peer="..."}`

FRR のデーモン・ピア状態は、`routing.socket_path` と同じディレクトリにある
`bgpd.vty`・`bfdd.vty`・`zebra.vty` から取得します。Kubernetes の DaemonSet は
`/run/frr` を読み取り専用でマウントします。Agent アカウントには FRR の VTY グループ
GID と `/run/frr` を辿る権限が必要です。

controller はスクレイプ時に backend から `arca_dns_zone_soa_serial` を生成します。
SOA 不一致アラートは、これを各 Agent が報告する適用済みシリアルと比較します。

## ルール検証

```sh
promtool check rules deployments/monitoring/prometheus/arca-dns-rules.yaml
cd deployments/monitoring/prometheus
promtool test rules arca-dns-rules.test.yaml
```

スクレイプ例を既存設定へ取り込むか読み込み、ルールファイルを `rule_files` に追加し、
ダッシュボード JSON を Grafana に取り込みます。対象アドレスとトークンは置き換えてください。

## アラートの確認

controller と 2 台の Agent を Prometheus でスクレイプした状態で、次が発報・解除することを確認します。

- 同期 stale: オフライン許容時間内に、controller のトンネルまたは controller を
  `max_staleness` を超えて停止する
- SOA 不一致: ゾーン更新後に片側 Agent の同期を止めるか更新を保留し、再接続する
- 署名・オフライン期限: 使い捨てラボで `max_offline_duration` や署名期限を短くする
- DNS 障害: 片側 Agent の NSD を停止する
- BGP・BFD 断: 対象の FRR デーモンを再起動・停止するか対向リンクを一時停止し、復旧させる

使い捨て VM の構成は [ラボ手順](../lab/README.md) を参照してください。
