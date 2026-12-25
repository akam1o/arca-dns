# arca-dns 運用ガイド

[English](operations.md) | 日本語

## Day-2 運用

このガイドは、本番環境で arca-dns を運用するための一般的な作業をまとめます。

## 監視

### ヘルスチェック

**Controller**:
```bash
# Liveness check
curl http://controller:8080/health

# Readiness check (includes backend connectivity)
curl http://controller:8080/ready

# Full status
curl http://controller:8080/status
```

**Agent**:
```bash
# Liveness check
curl http://localhost:9090/health

# Readiness check (requires successful sync)
curl http://localhost:9090/ready

# Full status with zone states
curl http://localhost:9090/status
```

agent の status server はデフォルトで `127.0.0.1:9090` に bind します。
`/status` には zone 同期状態と BGP 状態が含まれるため、`metrics.listen`
をリモート公開する場合は firewall、tunnel、または認証済みの control plane
の背後に置いてください。
controller の observability health/readiness/status alias は認証不要です。
controller `/metrics` は、`observability.auth_token` を設定している場合
`Authorization: Bearer <observability.auth_token>` が必要です。
loopback 以外の `observability.listen` は config validation でこの token が必須です。

### Prometheus メトリクス

**Controller metrics**（`http://controller:9053/metrics`）:
- `api_requests_total`: method/path/status 別の API リクエスト数
- `api_request_duration_seconds`: API レイテンシのヒストグラム
- `zones_total`: 現在のゾーン数
- `arca_dns_zone_soa_serial{zone="..."}`: スクレイプ時のゾーン別 SOA シリアル
- `dnssec_signing_duration_seconds`: DNSSEC 署名のレイテンシ
- `backend_operations_total`: backend 操作数（type/status 別）

**Agent metrics**（`http://localhost:9090/metrics`）:
- `dns_queries_total`: type/rcode 別のクエリ数
- `dns_query_duration_seconds`: クエリレイテンシのヒストグラム
- `dns_udp_queries_total`, `dns_tcp_queries_total`: transport 別
- `dns_queries_per_second`: 現在の QPS gauge
- `arca_dns_agent_sync_has_success`: これまでに同期成功したことがあるか（1/0）
- `arca_dns_agent_sync_stale`: 同期が stale かどうか（1/0）
- `arca_dns_agent_sync_verified_rollbacks`: 同期失敗中のゾーンのうち復元を確認できた数（`/status` の `verified_rollbacks`）。経路広告の継続中も `arca_dns_agent_sync_failed_zones > 0` を監視します。
- `arca_dns_agent_dns_healthy`: 同期状態から独立したローカル DNS チェックの結果（1/0）
- `arca_dns_agent_health_check_status{type="data"}`: オフライン時の経路広告期限チェック（1/0、有効化時のみ）
- `arca_dns_agent_rrsig_expiration_timestamp_seconds`: 追跡中の最も早い署名期限（なければ省略）。残り 24 時間未満を通知する PromQL 例: `arca_dns_agent_rrsig_expiration_timestamp_seconds - time() < 86400`
- `arca_dns_agent_data_deadline_timestamp_seconds`: オフライン時の経路広告期限（オフライン制御無効時は省略）
- `arca_dns_agent_zone_soa_serial{zone="..."}`: ゾーン別の適用済み SOA シリアル
- `arca_dns_agent_sync_last_success_timestamp_seconds`: 最終同期成功時刻（unix; 無ければ 0）
- `arca_dns_agent_health_status`: 全体ヘルス（1/0）
- `arca_dns_agent_health_check_status{type=...}`: チェック種別ごとのヘルス（1/0）
- `arca_dns_agent_bgp_enabled`: BGP 制御が有効か（1/0）
- `arca_dns_agent_bgp_routes_announced`: 現在 announce 中か（1=announce, 0=撤回, -1=不明）
- `arca_dns_agent_bgp_last_change_timestamp_seconds`: 最終ルート状態変更時刻（unix; 無ければ省略）
- `arca_dns_agent_frr_daemon_up{daemon="bgpd|bfdd|zebra"}`: ローカル VTY ソケットで応答する FRR デーモン（1/0）
- `arca_dns_agent_bgp_peer_established{peer="...",asn="..."}`: BGP 対向セッション状態（1/0）
- `arca_dns_agent_bfd_peer_up{peer="..."}`: BFD セッション状態（1/0）

Prometheus ルール、Grafana ダッシュボード、アラート単体テストは
[`deployments/monitoring`](../deployments/monitoring/README.ja.md) にあります。

[通信断時の経路広告継続](architecture.ja.md#障害シナリオ)を有効にした場合は、
全体ヘルスとは別に `arca_dns_agent_sync_stale == 1` を監視します。`/status` には
`dns_healthy`、`is_stale`、機能有効時には `data_valid` と `data_deadline` が表示されます。
`/ready` は同期状態だけを判定します。通信断時も配信を続けるには、トラフィックの
振り分けからノードを除外する判定に `/ready` を使わないでください。

### オフライン再起動

コントローラとの通信断中にエージェントを再起動して配信を再開するには、稼働中の
NSD 構成に以下を追加します。配布ファイルの署名検証鍵も引き続き必要です。
既定では無効です。

```yaml
sync:
  max_staleness: 5m
  max_offline_duration: 1h
  verify_checksums: true
  verify_signatures: true
  restore_on_start: true
```

1. `nsd.zone_directory` を永続化し、書き込みを行うエージェントは 1 台に限定します。
   ホストの時刻を同期し、オンラインで全体同期を完了させます。管理一覧と同じ場所に
   `.arca-dns-checkpoint.json` が作成されたことを確認します。保存されるのは認証付きの
   メタデータです。ゾーン本体も同じディレクトリに保持してください。
2. 再起動時は管理対象の経路を撤回してからコントローラへの同期を試みます。ゾーン一覧の
   最初のリクエストが通信障害や HTTP 5xx で再試行後も失敗した場合、接続先、保存情報の
   認証、管理一覧、ゾーンファイル、配布署名、有効期限を確認します。全ゾーンの検証、
   サービス再読み込み、各 SOA シリアルの権威応答確認に成功してから復旧状態を反映します。
   広告には通常の DNS チェックも必要です。HTTP 403 では復旧を開始しません。
3. `/status` の `offline_restored: true` または `arca_dns_agent_offline_restored == 1`
   を確認します。オンラインで全体同期に成功するまで `/ready` は 503 です。
   元の同期時刻と RRSIG 期限は変わりません。SOA シリアルと上流での経路受信を確認し、
   再接続後に `offline_restored` が false に戻ることを確認します。

プレフィックス単位の制御でも、起動時は全ゾーンの検証成功が必要です。ゾーンの欠損・
破損、検証鍵の廃止、オフライン上限の延長、期限切れの場合はオンライン同期が必要です。
ファイルの置き換えや削除の前に復旧情報を無効化するため、更新中に停止した場合も
オンライン同期が必要になることがあります。古いディレクトリのバックアップを復旧に
使わないでください。エージェントは起動時に管理対象の FRR 経路を撤回し、正常な同期または
検証済みチェックポイントを得るまで広告しません。対応マトリクス、1.0 以前からの
BIRD→FRR の移行・切り戻し、物理ホスト受入チェックリストは
[本番運用に向けた整備と経路制御の移行](production-readiness.ja.md)を参照してください。

### プレフィックス単位の経路制御

手動管理の `/etc/frr/frr.conf` で、意図したプレフィックスだけを BGP export 対象にし、
agent 管理の `network` statement は起動時設定に含めません。エージェントは設定した
local AS の address-family に `network <prefix>` を追加・削除します。設定した
プレフィックスとの対応は受信側で検証してください。

対象ノードを配信から外し、以下を `agent.yaml` に反映します。

```yaml
sync:
  max_staleness: 5m
  max_offline_duration: 1h
routing:
  backend: frr
  enabled: true
  local_as: 64511
  socket_path: /run/frr/bgpd.vty
  command_timeout: 5s
  prefix_policies:
    - prefix: 192.0.2.53/32
      required_zones: [a.example.]
    - prefix: 192.0.2.54/32
      required_zones: [b.example.]
```

各経路に必要なゾーンはすべて列挙します。初回同期後、未指定のゾーンは経路判定に
影響しません。`/status` の `bgp_prefixes` と
`arca_dns_agent_bgp_prefix_announced{prefix="192.0.2.53/32"}` はエージェントが
最後に制御した状態を示します。`bgp_announced` は全経路が有効な場合のみ真です。
全体ヘルスと `/ready` は引き続き同期障害を報告します。配信に戻す前に上流で実際の
経路受信を確認してください。

### BGP 経路変更の試験

FRR 経路ドライバーとヘルス連動状態機械の単体テストを実行します。

```sh
go test ./internal/agent/frr ./internal/agent/routing
```

実環境で変更する場合は、使い捨ての FRR ホストまたは staging サイトでノードを配信から
外し、設定を適用して `/status` のプレフィックス状態を確認した後、受信側で
`vtysh -c "show bgp ipv4 unicast"` と `vtysh -c "show bgp ipv6 unicast"` を確認します。
配信から外さずに本番 VTY socket で試験しないでください。

### ログ監視

**よく見るログパターン**:
```bash
# Controller: Zone updates
journalctl -u arca-dns-controller | grep "zone_updated"

# Controller: DNSSEC signing
journalctl -u arca-dns-controller | grep "dnssec_signed"

# Agent: Zone sync failures
journalctl -u arca-dns-agent | grep "sync_failed"

# Agent: BGP route changes
journalctl -u arca-dns-agent | grep "route_"

# Agent: Health failures
journalctl -u arca-dns-agent | grep "health_check_failed"
```

## ゾーン管理

### ゾーンを追加する

```bash
# Via API (JSON format)
curl -X POST http://controller:8080/api/v1/zones \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "example.com.",
    "soa": {
      "mname": "ns1.example.com.",
      "rname": "admin.example.com.",
      "refresh": 3600,
      "retry": 600,
      "expire": 604800,
      "minimum": 300
    },
    "records": [
      {"name": "@", "type": "NS", "ttl": 3600, "value": "ns1.example.com."},
      {"name": "@", "type": "A", "ttl": 300, "value": "192.0.2.1"},
      {"name": "www", "type": "A", "ttl": 300, "value": "192.0.2.1"}
    ]
  }'

# Via API (Raw BIND format)
curl -X POST http://controller:8080/api/v1/zones/raw \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: text/plain" \
  --data-binary @example.com.zone
```

### ゾーンを更新する

```bash
# SOA メタデータを更新する。このエンドポイントでは既存 records は保持されます。
etag="$(curl -sI http://controller:8080/api/v1/zones/example.com. \
  -H "X-API-Key: your-api-key" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -X PUT http://controller:8080/api/v1/zones/example.com. \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json" \
  -H "If-Match: ${etag}" \
  -d '{
    "name": "example.com.",
    "soa": {
      "mname": "ns1.example.com.",
      "rname": "admin.example.com.",
      "refresh": 3600,
      "retry": 600,
      "expire": 604800,
      "minimum": 300
    }
  }'

# 特定の record は record CRUD エンドポイントで更新する。
record_id="$(curl -s http://controller:8080/api/v1/zones/example.com./records \
  -H "X-API-Key: your-api-key" | jq -r '.records[] | select(.name=="www" and .type=="A") | .id')"
etag="$(curl -sI http://controller:8080/api/v1/zones/example.com. \
  -H "X-API-Key: your-api-key" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -X PUT "http://controller:8080/api/v1/zones/example.com./records/${record_id}" \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json" \
  -H "If-Match: ${etag}" \
  -d '{"name": "www", "type": "A", "ttl": 300, "value": "192.0.2.100"}'
```

### ゾーンを削除する

```bash
etag="$(curl -sI http://controller:8080/api/v1/zones/example.com. \
  -H "X-API-Key: your-api-key" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -X DELETE http://controller:8080/api/v1/zones/example.com. \
  -H "X-API-Key: your-api-key" \
  -H "If-Match: ${etag}"
```

### ゾーン状態を確認する

```bash
# List all zones
curl http://controller:8080/api/v1/zones \
  -H "X-API-Key: your-api-key"

# Get specific zone
curl http://controller:8080/api/v1/zones/example.com. \
  -H "X-API-Key: your-api-key"

# Get signed zone (what agents fetch)
curl http://controller:8080/api/v1/zones/example.com./signed \
  -H "X-API-Key: your-api-key"
```

## DNSSEC 運用

### ゾーンの鍵を生成する

```bash
# Keys are auto-generated on first zone creation if DNSSEC enabled
# Manual generation:
arca-dns-controller dnssec generate-keys --zone example.com.
```

### DS レコードをエクスポートする

```bash
# BIND format (for parent zone file)
arca-dns-controller dnssec export-ds --zone example.com. --format bind

# JSON format (for API submission)
arca-dns-controller dnssec export-ds --zone example.com. --format json

# Output:
# example.com. IN DS 12345 13 2 ABC123...
```

### 鍵ローテーション

`dnssec.rollover_enabled` と `dnssec.scheduler_enabled` を有効にすると、
スケジュールされた鍵ロールオーバーを利用できます。leader に選出された scheduler が
ZSK ロールオーバーを自動で進め、KSK ロールオーバーは `await_ds` で停止して
運用者が親ゾーンの新 DS を確認するまで待機します。

```bash
# フェーズ、公開中の鍵タグ、完了時刻を確認する
arca-dns-controller dnssec rollover status --zone example.com.

# await_ds 中に新しい KSK の DS を出力する
arca-dns-controller dnssec export-ds --zone example.com. --key-tag <new-tag>

# 親ゾーンが新 DS を公開した後（旧 DS は維持）、確認する
arca-dns-controller dnssec rollover confirm-ds --zone example.com.
```

ロールオーバーのフェーズ、中断復旧（`needs_resign`）、`dnssec rollover start/complete`、
`dnssec verify-zone` によるチェーン検証は
[DNSSEC 管理](dnssec.ja.md#鍵ローテーション)を参照してください。
`generate-keys --rotate --activate-now` は二重署名期間を設けずに新しい鍵を即時
有効化するため、緊急時手順としてのみ残しています。

### DNSSEC を検証する

```bash
# Check DNSKEY records
dig +dnssec DNSKEY example.com. @agent-ip

# Verify DS at parent
dig +dnssec DS example.com. @parent-ns

# Full chain validation
delv example.com. @agent-ip

# Validation with unbound-host
unbound-host -C /etc/unbound/unbound.conf -v example.com

# ダウンロードした署名済み成果物で親 DS → DNSKEY → 全 RRSIG を検証する
curl -sS -H "X-API-Key: ${API_KEY}" \
  "http://controller:8080/api/v1/zones/example.com./signed" > example.com.signed
arca-dns-controller dnssec verify-zone \
  --zone example.com. --signed-file example.com.signed --ds-file ds.txt
```

## バックアップと復旧

### Controller のバックアップ

**SQLite Backend**（既定）:
```bash
# Backup database file
cp /var/lib/arca-dns/arca-dns.db arca_dns_backup_$(date +%Y%m%d).db

# Backup DNSSEC keys (encrypted)
tar -czf keys_backup_$(date +%Y%m%d).tar.gz \
  /var/lib/arca-dns/keys/ \
  /etc/arca-dns/master.key
```

**PostgreSQL Backend**:
```bash
# Backup database
pg_dump -U dns_user arca_dns > arca_dns_backup_$(date +%Y%m%d).sql

# Backup DNSSEC keys (encrypted)
tar -czf keys_backup_$(date +%Y%m%d).tar.gz \
  /var/lib/arca-dns/keys/ \
  /etc/arca-dns/master.key
```

**MySQL Backend**:
```bash
# Backup database
mysqldump -u dns_user -p arca_dns > arca_dns_backup_$(date +%Y%m%d).sql

# Backup DNSSEC keys (encrypted)
tar -czf keys_backup_$(date +%Y%m%d).tar.gz \
  /var/lib/arca-dns/keys/ \
  /etc/arca-dns/master.key
```

**Git Backend**:
```bash
# Clone repository (full backup)
git clone /var/lib/arca-dns/repo arca_dns_backup_$(date +%Y%m%d)

# Backup keys separately
tar -czf keys_backup_$(date +%Y%m%d).tar.gz \
  /var/lib/arca-dns/keys/ \
  /etc/arca-dns/master.key
```

**etcd Backend**:
```bash
# Snapshot etcd
etcdctl snapshot save arca_dns_backup_$(date +%Y%m%d).db

# Backup keys
tar -czf keys_backup_$(date +%Y%m%d).tar.gz \
  /var/lib/arca-dns/keys/ \
  /etc/arca-dns/master.key
```

### Controller の復旧

**SQLite Backend**（既定）:
```bash
# Restore database file
cp arca_dns_backup_20241228.db /var/lib/arca-dns/arca-dns.db

# Restore keys
tar -xzf keys_backup_20241228.tar.gz -C /
sudo chown -R arca-dns:arca-dns /var/lib/arca-dns/keys
sudo chmod 700 /var/lib/arca-dns/keys

# Restart controller
sudo systemctl restart arca-dns-controller
```

**PostgreSQL Backend**:
```bash
# Restore database
psql -U dns_user arca_dns < arca_dns_backup_20241228.sql

# Restore keys
tar -xzf keys_backup_20241228.tar.gz -C /
sudo chown -R arca-dns:arca-dns /var/lib/arca-dns/keys
sudo chmod 700 /var/lib/arca-dns/keys

# Restart controller
sudo systemctl restart arca-dns-controller
```

**MySQL Backend**:
```bash
# Restore database
mysql -u dns_user -p arca_dns < arca_dns_backup_20241228.sql

# Restore keys
tar -xzf keys_backup_20241228.tar.gz -C /
sudo chown -R arca-dns:arca-dns /var/lib/arca-dns/keys
sudo chmod 700 /var/lib/arca-dns/keys

# Restart controller
sudo systemctl restart arca-dns-controller
```

### Agent の復旧

**自動**: agent は stateless で、再起動時に controller から再同期します。

**手動でゾーンを復元**:
```bash
# If controller is down, restore from backup
cp /backup/zones/*.zone.signed /var/lib/nsd/zones/
nsd-control reload
```

## トラブルシューティング

### Controller の問題

**症状**: API が応答しない
```bash
# Check service status
systemctl status arca-dns-controller

# Check logs
journalctl -u arca-dns-controller -n 100

# Check port binding
netstat -tlnp | grep -E '8080|9053'

# Test backend connectivity
# SQLite:
ls -la /var/lib/arca-dns/arca-dns.db

# PostgreSQL:
psql -U dns_user -h localhost -c "SELECT 1"

# MySQL:
mysql -u dns_user -p -h localhost -e "SELECT 1"

# Git:
ls -la /var/lib/arca-dns/repo/.git
```

**症状**: DNSSEC 署名に失敗する
```bash
# Check keys exist
ls -la /var/lib/arca-dns/keys/

# Check master key
echo $ARCA_DNS_DNSSEC_MASTER_KEY_B64

# Check key permissions
stat /var/lib/arca-dns/keys/

# Check logs for specific error
journalctl -u arca-dns-controller | grep "dnssec_error"
```

### Agent の問題

**症状**: ゾーン同期が失敗する
```bash
# Check controller connectivity
curl -I http://controller:8080/health

# Check API key
curl -H "X-API-Key: your-key" https://controller:8080/api/v1/zones

# Check sync status
curl http://localhost:9090/status | jq '.zones'

# Force sync
systemctl restart arca-dns-agent
```

**症状**: BGP ルートが announce されない
```bash
# Check health status
curl http://localhost:9090/status | jq '.health'

# Check FRR status
vtysh -c "show bgp summary"
vtysh -c "show bgp ipv4 unicast"
vtysh -c "show bgp ipv6 unicast"

# Check NSD status
nsd-control status

# Check Unbound status
unbound-control status

# View agent logs
journalctl -u arca-dns-agent | grep -E '(health|bgp|route)'
```

**症状**: DNS レイテンシが高い
```bash
# Check DNSTap metrics
curl http://localhost:9090/metrics | grep dns_query_duration

# Test NSD directly
dig @127.0.0.1 -p 5353 example.com +dnssec

# Test Unbound directly
dig @127.0.0.1 example.com

# Check system load
top
iostat -x 1 10

# Check DNS query rate
tcpdump -i any -c 1000 'port 53' | wc -l
```

### 代表的なエラーパターン

| Error | Cause | Solution |
|-------|-------|----------|
| `backend connection failed` | DB/Git/etcd に到達不能 | backend サービス/認証情報を確認 |
| `zone sync stale` | controller 到達不能が 5 分超 | ネットワーク、controller 状態を確認 |
| `dnssec verification failed` | 署名が無効 | 再署名、鍵を確認 |
| `health check failed: nsd` | NSD がクラッシュ/応答なし | NSD 再起動、設定確認 |
| `route not announced` | ヘルスチェック不合格 | DNS 側を修正し回復を待つ |
| `master key not found` | `ARCA_DNS_DNSSEC_MASTER_KEY_B64` が無く `_masterkey` も無い | env 設定または自動生成を有効化 |

## 性能チューニング

### Controller 最適化

**MySQL backend**:
```sql
# Add indexes for common queries
CREATE INDEX idx_zone_name ON zones(name);
CREATE INDEX idx_updated_at ON zones(updated_at);

# Tune connection pool
SET GLOBAL max_connections = 200;
```

**API rate limits**:
```yaml
# Adjust in controller.yaml
api:
  rate_limit:
    read_rps: 200   # Increase for high-traffic
    write_rps: 20
    burst: 50
```

### Agent 最適化

**ゾーン同期間隔**:
```yaml
# Reduce sync interval for faster updates (uses more bandwidth)
sync:
  sync_interval: 10s  # Default: 30s
```

**ヘルスチェック頻度**:
```yaml
# Adjust based on failover requirements
health:
  check_interval: 5s  # Default: 10s
```

**DNSTap サンプリング**:
```yaml
# Reduce log volume
dnstap:
  sample_rate: 10000  # Log 1/10000 queries (default: 1/1000)
```

### NSD チューニング

```bash
# /etc/nsd/nsd.conf
server:
    server-count: 8          # Match CPU cores
    tcp-count: 250           # Concurrent TCP connections
    tcp-query-count: 50      # Queries per TCP connection
    tcp-timeout: 30          # TCP connection timeout
    ipv4-edns-size: 1232     # ECMP-safe
    ipv6-edns-size: 1232
```

### Unbound チューニング

`do-not-query-localhost: no`、`edns-buffer-size: 1232`、生成 stub-zone の
include 設定を[NSD + Unbound キャッシュ構成](deployment.ja.md#nsd--unbound-キャッシュ構成)に
従って維持してください。キャッシュの調整はその後に適用します。

```bash
# /etc/unbound/unbound.conf
server:
    num-threads: 8           # Match CPU cores
    msg-cache-size: 256m     # Message cache
    rrset-cache-size: 512m   # RRset cache
    outgoing-range: 8192     # Concurrent queries
    num-queries-per-thread: 4096
    jostle-timeout: 200      # Drop slow queries
```

## セキュリティメンテナンス

### API キーのローテーション

```bash
# admin key をローテーション
NEW_ADMIN_KEY=$(openssl rand -hex 32)
NEW_ADMIN_HASH=$(printf '%s' "$NEW_ADMIN_KEY" | sha256sum | cut -d' ' -f1)

# controller config を更新
# <...> placeholder を生成した hash 値に置き換えてください。
# 既存の admin key と agent key を残したまま、新しい admin key を追加します。
# admin key を agent に配布しないでください。
api:
  auth:
    api_keys:
      old_admin: "sha256:<OLD_ADMIN_HASH>"
      new_admin: "sha256:<NEW_ADMIN_HASH>"
      agent: "sha256:<CURRENT_AGENT_HASH>"
    api_key_roles:
      old_admin: "admin"
      new_admin: "admin"
      agent: "agent"

# 新しい key を読み込むため controller を restart
systemctl restart arca-dns-controller

# 新しい admin key を確認
curl -H "X-API-Key: $NEW_ADMIN_KEY" https://controller:8080/api/v1/zones

# 移行後に old_admin を config から削除
```

```bash
# agent key は別にローテーション
NEW_AGENT_KEY=$(openssl rand -hex 32)
NEW_AGENT_HASH=$(printf '%s' "$NEW_AGENT_KEY" | sha256sum | cut -d' ' -f1)

# controller config を更新
# <...> placeholder を生成した hash 値に置き換えてください。
# admin key を残し、agent key は両方 agent role にします。
api:
  auth:
    api_keys:
      admin: "sha256:<CURRENT_ADMIN_HASH>"
      old_agent: "sha256:<OLD_AGENT_HASH>"
      new_agent: "sha256:<NEW_AGENT_HASH>"
    api_key_roles:
      admin: "admin"
      old_agent: "agent"
      new_agent: "agent"

# controller を restart してから、agent に NEW_AGENT_KEY を設定
systemctl restart arca-dns-controller

# 新しい agent key を同期用 view で確認
curl -H "X-API-Key: $NEW_AGENT_KEY" \
  "https://controller:8080/api/v1/zones?fields=summary"

# 全 agent の更新後に old_agent を config から削除
```

### マスターキーのローテーション

```bash
# Generate new master key
openssl rand -hex 32 > /etc/arca-dns/master.key.new

# Re-encrypt all DNSSEC keys with new master key
arca-dns-controller dnssec reencrypt-keys \
  --old-key-file /etc/arca-dns/master.key \
  --new-key-file /etc/arca-dns/master.key.new

# Replace old key
mv /etc/arca-dns/master.key /etc/arca-dns/master.key.old
mv /etc/arca-dns/master.key.new /etc/arca-dns/master.key

# Restart controller
systemctl restart arca-dns-controller
```

### 証明書更新

```bash
# Let's Encrypt example (reverse proxy / ingress termination)
certbot renew

# Reload reverse proxy / ingress (example)
systemctl reload nginx
```

## スケーリング

### agent を追加する

```bash
# Deploy new agent to additional site
# Follow deployment guide for agent setup

# Agent auto-discovers and syncs zones
# BGP routes announced automatically when healthy

# agent key で controller の同期用 view を読めることを確認
curl -H "X-API-Key: $ARCA_DNS_AGENT_API_KEY" \
  "https://controller:8080/api/v1/zones?fields=summary"
```

### controller のスケール（Active-Passive）

```bash
# Setup secondary controller with same config
# Point to same backend (MySQL/etcd)

# Use load balancer with health checks
# Or DNS failover

# Only one controller should run scheduler
# Set scheduler_enabled: false on standby
```

## 監視アラート

### 推奨 Prometheus アラート

同期の stale、SOA 不一致、署名・オフライン期限、DNS 障害、FRR デーモン停止、
BGP・BFD 対向断を扱うルールを
[`deployments/monitoring/prometheus/arca-dns-rules.yaml`](../deployments/monitoring/prometheus/arca-dns-rules.yaml)
に公開しています。スクレイプ設定例と
[Grafana ダッシュボード](../deployments/monitoring/grafana/arca-dns-dashboard.json)
も同じディレクトリにあります。変更時は次で検証します。

```sh
promtool check rules deployments/monitoring/prometheus/arca-dns-rules.yaml
cd deployments/monitoring/prometheus && promtool test rules arca-dns-rules.test.yaml
```
