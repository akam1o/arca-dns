# arca-dns

[![Tests](https://github.com/akam1o/arca-dns/actions/workflows/test.yml/badge.svg)](https://github.com/akam1o/arca-dns/actions/workflows/test.yml)
[![Lint](https://github.com/akam1o/arca-dns/actions/workflows/lint.yml/badge.svg)](https://github.com/akam1o/arca-dns/actions/workflows/lint.yml)
[![Build](https://github.com/akam1o/arca-dns/actions/workflows/build.yml/badge.svg)](https://github.com/akam1o/arca-dns/actions/workflows/build.yml)

[English](README.md) | 日本語

arca-dns は、BGP Anycast + ECMP とコントロール/データプレーン分離アーキテクチャを採用した、高可用・スケーラブルな権威 DNS システムです。

## 1.0.0 への更新時の注意点

BIRD サポートを廃止し、経路制御 backend は FRR のみになりました。

- Agent を更新する前に、[1.0 以前の BIRD 移行・切り戻しガイド](docs/production-readiness.ja.md#10-以前の-bird-移行と切り戻し)に従って
  FRR へ移行してください。v1.0.0 の Agent は旧 `bird:` 設定ブロックと
  `routing.backend: bird` を拒否します。`routing.backend: frr`、`routing.local_as`、
  `routing.socket_path`、`routing.prefix_policies` を使用します。
- パッケージの依存は `bird`/`bird2` から FRR に変わりました。FRR が再起動と
  receiver 収束を乗り越えることを確認してから、旧 BIRD パッケージを削除してください。
- `/status` の `bird_config` フィールドと `arca_dns_agent_bird_config_*` Prometheus
  メトリクスを削除しました。FRR デーモン、BGP peer、BFD メトリクスを使用してください。
- `guard-routes` と Ansible role は FRR のみに対応します。BIRD 固有の変数
  （`arca_bird_config`、`arca_bfd_interface`、`PROTOCOLS`）を削除し、
  `arca_frr_config` と `arca_routing_backend: frr` を使用してください。
- Kubernetes の `agent-bird` overlay を削除しました。FRR 用 Agent manifest を使用してください。

## 0.12.0 への更新時の注意点

既存の単一 controller・HA 構成の変更は不要です。スケジュールされた DNSSEC
鍵ロールオーバーはオプトインで、デフォルトでは無効です。

- スケジュールロールオーバーを有効にするには、`dnssec.scheduler_enabled: true`
  と `dnssec.rollover_enabled: true` を設定し、`rollover_publish_wait`、
  `rollover_retire_wait`、`zsk_rollover_interval`、`ksk_rollover_interval` を
  指定します（`configs/controller.example.yaml` を参照）。初回の scheduler
  実行時に既存ゾーンの完了時刻ベースラインを記録するため、有効化しても全ゾーンが
  即座にローテーションされることはありません。
- ロールオーバー状態は `<dnssec.key_directory>/<zone>/rollover.json` に
  `active.json` や鍵ファイルと並んで保存されます。全 controller で鍵ディレクトリを
  共有・書き込み可能にし、バックアップ対象に `rollover.json` を含めてください。
  ロールオーバーの進行と中断復旧は leader に選出された scheduler だけが行います。
- KSK ロールオーバーは `await_ds` で停止します。新しい KSK の DS を
  `arca-dns-controller dnssec export-ds --zone <zone> --key-tag <tag>` で出力し、
  旧 DS を残したまま親ゾーンへ公開した後、鍵ディレクトリを共有する任意の controller
  で `arca-dns-controller dnssec rollover confirm-ds --zone <zone>` を実行します。
  フェーズと公開中の鍵タグは `dnssec rollover status` で確認できます。
- 新しい `arca-dns-controller dnssec verify-zone` は、親 DS から DNSKEY RRset、
  全署名 RRset までの信頼の連鎖を検証します。フェーズや手動復旧手順は
  [DNSSEC ガイド](docs/dnssec.ja.md)を参照してください。
- DNS クエリ負荷と署名済み更新反映時間の再現可能な計測ツールを
  [`deployments/loadtest`](deployments/loadtest/README.ja.md) に追加しました。

## 0.11.0 への更新時の注意点

単一 controller の構成は変更不要です。2 台以上の controller を共有ストレージで
運用する場合:

- 共有データベース backend（`postgres`・`mysql`・`etcd`）を使います。SQLite
  ファイルは複数書き込みの共有データベースにはできません。
- `storage.artifact_directory` と `dnssec.key_directory` を各 controller の同じ
  パスに共有マウントします。DNSSEC マスターキーは起動前に配置するか、同じ
  `ARCA_DNS_DNSSEC_MASTER_KEY_B64` を渡します。ゾーン単位のファイルロックで
  署名、成果物公開、鍵生成を直列化します。
- `api.assignment_dir` / `api.maintenance_dir` を有効にしている場合はこれらの
  ディレクトリも共有します。割り当て、`.rollout`、`.nodes` のノード報告、
  メンテナンス指示はファイルロック付きで読み書きされます。NFS では
  `lookupcache=none,actimeo=0` 相当の設定を使い、更新が各 controller から直ちに
  見えるようにします。
- API キー、成果物署名鍵、DNSSEC 設定を一致させ、時計を同期し、controller の前段に
  ロードバランサーまたはリバースプロキシを置きます。
  `<dnssec.key_directory>/.scheduler-leader.lock` を保持する controller だけが
  定期再署名スケジューラを実行し、待機側はフェイルオーバー後に引き継ぎます。
- 共有ディレクトリは controller サービスから書き込み可能にします（`/var/lib/arca-dns`
  配下か systemd の `ReadWritePaths` 追加）。整合性の詳細は
  [HA ガイド](docs/api.ja.md#controller-の高可用化)を参照してください。

## 0.10.0 への更新時の注意点

経路制御の設定は変わりません。controller と agent を通常の手順で更新してください。

- Kubernetes のエッジ Agent は `/run/frr/bgpd.vty` 単体ではなく `/run/frr`
  ディレクトリをマウントし、FRR の VTY グループ GID を `supplementalGroups`
  に追加します。`bgpd` が VTY ソケットを再作成しても再接続でき、新しい
  デーモン・ピアメトリクスのために `bgpd.vty`・`bfdd.vty`・`zebra.vty` を
  読めるようになります。`/run/frr` 内の他のファイルは Agent アカウントから
  読めないようにしてください。
- systemd Agent はメトリクス取得のため `routing.socket_path` と同じディレクトリの
  FRR VTY ソケットを参照します。公開 Prometheus ルールを使う場合は、Agent が
  `/run/frr` を辿り `bgpd.vty`・`bfdd.vty`・`zebra.vty` にアクセスできるように
  してください。
- 履歴: BIRD Agent は BIRD 再起動後に管理対象の static protocol を復元していました。
  BIRD は 1.0.0 で廃止されました。
- 任意の監視資産を
  [`deployments/monitoring`](deployments/monitoring/README.ja.md) に追加しました。
  Prometheus ルール、Grafana ダッシュボード、スクレイプ例があります。
- 経路状態を確認できない間、`/status` は `bgp_control_status: "unknown"` と
  `bgp_announced: null` を返し、`arca_dns_agent_bgp_routes_announced` は `-1` に
  なります。

## 0.9.0 への更新時の注意点

0.9.0 では新規導入の既定が FRRouting（FRR）になりました。経路制御は明示的に有効化します。
当時は既存の `bird.enabled: true` が BIRD を選択できましたが、BIRD は 1.0.0 で廃止されました。
1.0.0 への更新前に[1.0 以前の移行ガイド](docs/production-readiness.ja.md#10-以前の-bird-移行と切り戻し)を参照してください。
Agent はデフォルト VRF の専用 `network` 文を実行時に操作します。起動設定に記述せず、
広告中の running-config を保存しないでください。

## 概要

arca-dns は、大規模な DNS デプロイメント向けに以下の機能を提供します。

- **分割アーキテクチャ**: コントロールプレーン（管理/署名）とデータプレーン（配布/ルーティング）を分離
- **BGP Anycast + ECMP**: 等コストマルチパス（ECMP）による水平スケーリング
- **DNSSEC**: 中央署名、定期鍵ロールオーバー、チェーン検証、鍵管理
- **差し替え可能なバックエンド**: ゾーン格納に SQLite（既定）/ PostgreSQL / MySQL / Git / etcd を利用可能
- **高性能**: 高スループットな運用を想定
- **可観測性**: DNSTap のバイナリログと Prometheus メトリクス

## アーキテクチャ

### コントロールプレーン: `arca-dns-controller`
- ゾーン管理用 REST API（JSON および生 BIND 形式）
- 中央 DNSSEC 署名（KSK/ZSK 管理）
- 差し替え可能なストレージバックエンド（SQLite / PostgreSQL / MySQL / Git / etcd）
- ゾーンのバージョニングとアーティファクト配布

### データプレーン: `arca-dns-agent`
- コントローラからのゾーン同期
- プラグインインターフェイスによる DNS サーバーオーケストレーション（NSD / Unbound）
- FRR によるヘルスチェック付き BGP 経路制御
- DNSTap ロギングと Prometheus メトリクス
- 自動フェイルオーバーと復旧

## クイックスタート

本プロジェクトは、コントロール/データプレーンを分離して運用します。
- **コントロールプレーン（controller）**: Kubernetes / Docker Compose / パッケージ
- **データプレーン（agent）**: エッジノード向けパッケージ（推奨）

## デプロイ

### コントロールプレーン（Controller）

コントローラは標準的な HTTP API サービスです。TLS は通常、ingress/reverse proxy 側で終端します。

**Kubernetes（推奨バックエンド: etcd）**:
- マニフェストは `deployments/kubernetes/controller/` 配下（base + overlays）にあります。
- 適用:
  - `kubectl apply -k deployments/kubernetes/controller/base`（外部/HA 構成の etcd）
  - `kubectl apply -k deployments/kubernetes/controller/overlays/demo-etcd`（デモ用途のみ; 単一ノード etcd を同梱）
- マニフェスト内の置き換え:
  - `deployments/kubernetes/controller/base/controller-secret.yaml`（`dnssec-master-key-b64`）
  - `deployments/kubernetes/controller/base/controller.yaml`（API キー、etcd エンドポイントなど）
  - （任意）`deployments/kubernetes/controller/examples/ingress.yaml`（ingress host/class; TLS は ingress で終端）

**Docker Compose（Controller + MySQL 例）**:
- 例の compose ファイル: `deployments/compose/controller-mysql/docker-compose.yaml`
- 起動:
  ```bash
  export ARCA_DNS_API_KEY="$(openssl rand -hex 32)"
  export ARCA_DNS_API_KEY_HASH="sha256:$(printf '%s' "$ARCA_DNS_API_KEY" | sha256sum | awk '{print $1}')"
  export ARCA_DNS_AGENT_API_KEY="$(openssl rand -hex 32)"
  export ARCA_DNS_AGENT_API_KEY_HASH="sha256:$(printf '%s' "$ARCA_DNS_AGENT_API_KEY" | sha256sum | awk '{print $1}')"
  export ARCA_DNS_DNSSEC_MASTER_KEY_B64="$(openssl rand -base64 32)"
  export ARCA_DNS_API_ARTIFACT_SIGNATURE_KEY="$(openssl rand -base64 32)"

  docker compose -f deployments/compose/controller-mysql/docker-compose.yaml --project-directory . up -d
  ```

**DEB/RPM パッケージ**:
- パッケージング資産は `packaging/` 配下にあり、`.goreleaser.yaml` でビルドします。
- パッケージのビルド/インストールは `docs/packaging.ja.md`、運用セットアップは `docs/deployment.ja.md` を参照してください。

### データプレーン（Agent）

エージェントは systemd または Kubernetes DaemonSet からホストの DNS と経路制御デーモンを操作します。

**DEB/RPM パッケージ（推奨）**:
1. NSD、Unbound と FRR（`frr`、`bgpd` を有効化）を導入します。
2. `arca-dns` パッケージ（agent + controller バイナリ同梱）をインストール。
3. `/etc/arca-dns/agent.yaml` を設定（`configs/agent.example.yaml` をベースにする）。
4. サービス起動: `systemctl enable --now arca-dns-agent`

運用（day-2）については `docs/deployment.ja.md` と `docs/operations.ja.md` を参照してください。

## 開発

### 開発ツールのインストール

```bash
make install-tools
```

### Makefile ターゲット

```bash
make help          # 利用可能なターゲットを表示
make install-tools # 開発ツールをインストール（golangci-lint）
make deps          # 依存関係を取得（go mod download/tidy）
make build         # controller + agent バイナリをビルド
make test          # テスト実行（-race + coverage.out）
make test-coverage # coverage.html を生成
make lint          # Lint 実行
make fmt           # フォーマット
make vet           # go vet 実行
make run-controller CONTROLLER_RUN_CONFIG=/path/to/controller.yaml # ビルドして controller を実行
make run-agent AGENT_RUN_CONFIG=/path/to/agent.yaml                # ビルドして agent を実行
make docker-build  # Docker イメージをビルド
make clean         # ビルド成果物を削除
```

### パッケージング（DEB/RPM）

`docs/packaging.ja.md` を参照してください。

### テストの実行

```bash
make test
```

### Lint の実行

```bash
make lint
```

### カバレッジ

```bash
make test-coverage
```

## 設定

`configs/controller.example.yaml` と `configs/agent.example.yaml`、および `docs/deployment.ja.md` / `docs/operations.ja.md` を参照してください。

### Controller 設定例

```yaml
api:
  listen: "0.0.0.0:8080"
  # TLS は通常 reverse proxy / ingress で終端します。
  auth:
    enabled: true
    api_keys:
      admin: "sha256:REPLACE_WITH_SHA256_HEX"
      agent: "sha256:REPLACE_WITH_AGENT_SHA256_HEX"
    api_key_roles:
      admin: "admin"
      agent: "agent"

observability:
  # Prometheus /metrics endpoint です。/health, /ready, /status は API listener で提供されます。
  # 0.0.0.0 に bind する場合は observability.auth_token と network control を使ってください。
  listen: "127.0.0.1:9053"

backend:
  type: "sqlite"  # 選択肢: sqlite, postgres, mysql, git, etcd

dnssec:
  enabled: true
  algorithm: 13  # ECDSA-P256
  key_directory: "/var/lib/arca-dns/keys"
```

### Agent 設定例

```yaml
controller:
  # loopback 以外の controller では https:// を推奨します。
  # loopback 以外の http:// で api_key を使う場合は allow_plaintext_api_key: true が必要です。
  url: "http://localhost:8080"
  api_key: "REPLACE_WITH_RAW_AGENT_API_KEY"
  max_response_bytes: 67108864

sync:
  max_offline_duration: "1h"
  sync_interval: "30s"
  verify_signatures: true
  # 共有 HMAC secret。api.artifact_signature_key と一致させてください。
  controller_signature_key: "REPLACE_WITH_SHARED_SIGNATURE_KEY"

nsd:
  enabled: true
  config_path: "/etc/nsd/nsd.conf"
  zone_config_path: "/etc/nsd/arca-dns-zones.conf" # nsd.conf から include してください
  zone_directory: "/var/lib/nsd/zones"

unbound:
  enabled: true
  config_path: "/etc/unbound/unbound.conf"
  edns_buffer_size: 1232  # ECMP によるフラグメントを抑制

routing:
  backend: frr
  enabled: true
  local_as: 65001
  socket_path: /run/frr/bgpd.vty
  prefix_policies:
    - prefix: 192.0.2.53/32
      required_zones: ["example.com."]

dnstap:
  enabled: false
  socket_path: "/var/run/dnstap.sock"
  socket_mode: "0660"
  socket_group: "arca-dns" # DNS daemon user をこの共有 group に追加してください

health:
  check_interval: "10s"
  failure_threshold: 3
  recovery_threshold: 5
  nsd_server: "127.0.0.1:5353"
  unbound_server: "127.0.0.1:53"
  test_zone: "example.com."
  test_record: "www"
```

### ローカルでのビルド/実行（dev）

前提:
- Go（`go.mod` 参照）

ビルド:
```bash
make build
```

controller の起動:
```bash
# 先に API キー placeholder を置き換え、DNSSEC マスターキーを設定してください。
./bin/arca-dns-controller serve --config configs/controller.example.yaml
```

Agent の起動（有効化した DNS・経路制御デーモンをホストに導入してください）:
```bash
./bin/arca-dns-agent daemon --config configs/agent.example.yaml
```

## API ドキュメント

API ドキュメント（OpenAPI）: [api/openapi.yaml](api/openapi.yaml)  
コントリビューションガイド: [docs/contributing.ja.md](docs/contributing.ja.md)

### ゾーン管理の例

**ゾーンの作成（JSON）**:
```bash
curl -X POST http://localhost:8080/api/v1/zones \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your-api-key" \
  -d '{
    "name": "example.com",
    "soa": {
      "mname": "ns1.example.com",
      "rname": "admin.example.com",
      "refresh": 3600,
      "retry": 1800,
      "expire": 604800,
      "minimum": 86400
    },
    "records": [
      {"name": "@", "type": "NS", "ttl": 3600, "value": "ns1.example.com."},
      {"name": "@", "type": "NS", "ttl": 3600, "value": "ns2.example.com."},
      {"name": "@", "type": "A", "ttl": 300, "value": "203.0.113.1"}
    ]
  }'
```

**ゾーンの作成（Raw BIND）**:
```bash
curl -X POST http://localhost:8080/api/v1/zones/raw \
  -H "Content-Type: text/plain" \
  -H "X-API-Key: your-api-key" \
  --data-binary @example.com.zone
```

**レコードを 1 件追加（ETag / If-Match による更新）**:

```bash
BASE="http://localhost:8080/api/v1"
API_KEY="your-api-key" # 認証を有効にしている場合のみ

etag="$(curl -sI "${BASE}/zones/example.com." -H "X-API-Key: ${API_KEY}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X POST "${BASE}/zones/example.com./records" \
  -H "X-API-Key: ${API_KEY}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d '{"name":"www","type":"A","ttl":300,"value":"203.0.113.2"}'
```

**複数のレコード変更を原子的に適用**:

```bash
etag="$(curl -sI "${BASE}/zones/example.com." -H "X-API-Key: ${API_KEY}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"
old_id="$(curl -s "${BASE}/zones/example.com./records" -H "X-API-Key: ${API_KEY}" | jq -r '.records[] | select(.name=="old" and .type=="A") | .id')"

curl -i -X POST "${BASE}/zones/example.com./records/batch" \
  -H "X-API-Key: ${API_KEY}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d "{
    \"create\": [
      {\"name\":\"api\",\"type\":\"AAAA\",\"ttl\":300,\"value\":\"2001:db8::1\"}
    ],
    \"delete\": [
      {\"id\":\"${old_id}\"}
    ]
  }"
```

**レコードを更新または削除**:

```bash
record_id="$(curl -s "${BASE}/zones/example.com./records" -H "X-API-Key: ${API_KEY}" | jq -r '.records[] | select(.name=="www" and .type=="A") | .id')"
etag="$(curl -sI "${BASE}/zones/example.com." -H "X-API-Key: ${API_KEY}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X PUT "${BASE}/zones/example.com./records/${record_id}" \
  -H "X-API-Key: ${API_KEY}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d '{"name":"www","type":"A","ttl":300,"value":"203.0.113.3"}'

etag="$(curl -sI "${BASE}/zones/example.com." -H "X-API-Key: ${API_KEY}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"
record_id="$(curl -s "${BASE}/zones/example.com./records" -H "X-API-Key: ${API_KEY}" | jq -r '.records[] | select(.name=="www" and .type=="A") | .id')"

curl -i -X DELETE "${BASE}/zones/example.com./records/${record_id}" \
  -H "X-API-Key: ${API_KEY}" \
  -H "If-Match: ${etag}"
```

レコード値の形式など、より詳しい例は `docs/api.ja.md` を参照してください。

## プロジェクト構成

```
arca-dns/
├── cmd/
│   ├── arca-dns-controller/    # Controller main
│   └── arca-dns-agent/          # Agent main
├── pkg/
│   ├── config/                  # Configuration structures
│   ├── model/                   # Domain models
│   ├── backend/                 # Storage backends
│   ├── dnssec/                  # DNSSEC signing
│   ├── parser/                  # Zone file parsing
│   └── protocol/                # API protocols
├── internal/
│   ├── agent/
│   │   ├── frr/                 # FRR BGP control
│   │   ├── routing/             # Health-to-routing state machine
│   │   ├── nsd/                 # NSD orchestration
│   │   ├── dnstap/              # DNSTap logging
│   │   └── sync/                # Zone synchronization
│   └── controller/
│       ├── api/                 # API handlers
│       └── service/             # Business logic
├── api/                         # OpenAPI specifications
├── configs/                     # Example configurations
├── deployments/                 # Docker/K8s manifests
└── test/                        # Integration tests
```

## ドキュメント

- [アーキテクチャ](docs/architecture.ja.md)
- [デプロイガイド](docs/deployment.ja.md)
- [API リファレンス](docs/api.ja.md)
- [運用ガイド](docs/operations.ja.md)
- [DNSSEC 管理](docs/dnssec.ja.md)
- [本番運用に向けた整備と経路制御の移行](docs/production-readiness.ja.md)
- [負荷・反映時間テスト](deployments/loadtest/README.ja.md)
- [パッケージング](docs/packaging.ja.md)
- [ロードマップ](ROADMAP.ja.md)

## コントリビュート

コントリビューション歓迎です！詳細は [docs/contributing.md](docs/contributing.md) を参照してください。

## 連絡先

問い合わせは [GitHub Issues](https://github.com/akam1o/arca-dns/issues) にて受け付けています。セキュリティ報告は [GitHub Security Advisories](https://github.com/akam1o/arca-dns/security/advisories) を利用してください。

## ライセンス

Apache License 2.0

## ロードマップ

提供済み機能と今後の計画は [ROADMAP.ja.md](ROADMAP.ja.md) を参照してください。

## サポート

質問や不具合報告は、[GitHub issue tracker](https://github.com/akam1o/arca-dns/issues) を利用してください。
