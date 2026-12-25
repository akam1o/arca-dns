# arca-dns

[![Tests](https://github.com/akam1o/arca-dns/actions/workflows/test.yml/badge.svg)](https://github.com/akam1o/arca-dns/actions/workflows/test.yml)
[![Lint](https://github.com/akam1o/arca-dns/actions/workflows/lint.yml/badge.svg)](https://github.com/akam1o/arca-dns/actions/workflows/lint.yml)
[![Build](https://github.com/akam1o/arca-dns/actions/workflows/build.yml/badge.svg)](https://github.com/akam1o/arca-dns/actions/workflows/build.yml)

[English](README.md) | 日本語

arca-dns は、BGP Anycast + ECMP とコントロール/データプレーン分離アーキテクチャを採用した、高可用・スケーラブルな権威 DNS システムです。

[クイックスタート](#クイックスタート) · [ドキュメント](#ドキュメント) · [アップグレードガイド](docs/upgrade.ja.md)

## 概要

arca-dns は、大規模な DNS デプロイメント向けに以下の機能を提供します。

- **分割アーキテクチャ**: コントロールプレーン（管理/署名）とデータプレーン（配布/ルーティング）を分離
- **BGP Anycast + ECMP**: 等コストマルチパス（ECMP）による水平スケーリング
- **DNSSEC**: 中央署名、定期鍵ロールオーバー、チェーン検証、鍵管理
- **差し替え可能なバックエンド**: ゾーン格納に SQLite（既定）/ PostgreSQL / MySQL / Git / etcd を利用可能
- **高性能**: 権威 NSD とキャッシュ用 Unbound の2段構成（既定で有効）による高スループット運用
- **可観測性**: DNSTap のバイナリログと Prometheus メトリクス

## アーキテクチャ

### コントロールプレーン: `arca-dns-controller`
- ゾーン管理用 REST API（JSON および生 BIND 形式）
- 中央 DNSSEC 署名（KSK/ZSK 管理）
- 差し替え可能なストレージバックエンド（SQLite / PostgreSQL / MySQL / Git / etcd）
- ゾーンのバージョニングとアーティファクト配布

### データプレーン: `arca-dns-agent`
- コントローラからのゾーン同期
- 権威 NSD の前段にキャッシュ用 Unbound を置く2段構成（既定）
- プラグインインターフェイスによる DNS サーバーオーケストレーション（NSD / Unbound）
- FRR によるヘルスチェック付き BGP 経路制御
- DNSTap ロギングと Prometheus メトリクス
- 自動フェイルオーバーと復旧

## クイックスタート

Docker Compose でコントローラと MySQL を起動し、管理 API を確認します。DNS クエリに応答するには、別途[エージェントの導入](docs/deployment.ja.md)が必要です。

検証用のホストで、リポジトリのルートから実行してください。Docker Compose v2、OpenSSL、awk、curl を使用します。サンプルはポート 8080 を全インターフェイスに公開するため、外部からのアクセスを制限してください。

```bash
export ARCA_DNS_API_KEY="$(openssl rand -hex 32)"
export ARCA_DNS_API_KEY_HASH="sha256:$(printf '%s' "$ARCA_DNS_API_KEY" | openssl dgst -sha256 | awk '{print $NF}')"
export ARCA_DNS_AGENT_API_KEY="$(openssl rand -hex 32)"
export ARCA_DNS_AGENT_API_KEY_HASH="sha256:$(printf '%s' "$ARCA_DNS_AGENT_API_KEY" | openssl dgst -sha256 | awk '{print $NF}')"
export ARCA_DNS_DNSSEC_MASTER_KEY_B64="$(openssl rand -base64 32)"
export ARCA_DNS_API_ARTIFACT_SIGNATURE_KEY="$(openssl rand -base64 32)"
export ARCA_DNS_OBSERVABILITY_AUTH_TOKEN="$(openssl rand -base64 32)"

docker compose -f deployments/compose/controller-mysql/docker-compose.yaml --project-directory . up -d
```

起動後、同じシェルで確認します。`/ready` が HTTP 200 を返すと、データベースに接続できています。

```bash
curl -fsS http://localhost:8080/ready
curl -fsS -H "X-API-Key: $ARCA_DNS_API_KEY" http://localhost:8080/api/v1/zones
```

データを残して停止するには、次のコマンドを使います。再起動時は同じシークレットを使用してください。特に DNSSEC マスターキーを失うと、保存済みの秘密鍵を復号できません。

```bash
docker compose -f deployments/compose/controller-mysql/docker-compose.yaml --project-directory . down
```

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
  stub_zone:
    directory: "/etc/unbound/arca-dns" # include-toplevel "/etc/unbound/arca-dns/*.conf"
    nsd_address: "127.0.0.1"
    nsd_port: 5353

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

Unbound キャッシュを有効にする場合、NSD は `127.0.0.1@5353`、Unbound は 53 で
待ち受けます。`unbound.conf` に `server.do-not-query-localhost: no` と
`include-toplevel: "/etc/unbound/arca-dns/*.conf"` を設定してください。詳細は
[NSD + Unbound キャッシュ構成](docs/deployment.ja.md#nsd--unbound-キャッシュ構成)を
参照してください。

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
  -H "X-API-Key: $ARCA_DNS_API_KEY" \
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
  -H "X-API-Key: $ARCA_DNS_API_KEY" \
  --data-binary @example.com.zone
```

**レコードを 1 件追加（ETag / If-Match による更新）**:

```bash
BASE="http://localhost:8080/api/v1"
API_KEY="$ARCA_DNS_API_KEY"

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

- [アップグレードガイド](docs/upgrade.ja.md)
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

コントリビューション歓迎です！詳細は [docs/contributing.ja.md](docs/contributing.ja.md) を参照してください。

## 連絡先

問い合わせは [GitHub Issues](https://github.com/akam1o/arca-dns/issues) にて受け付けています。セキュリティ報告は [GitHub Security Advisories](https://github.com/akam1o/arca-dns/security/advisories) を利用してください。

## ライセンス

Apache License 2.0

## ロードマップ

提供済み機能と今後の計画は [ROADMAP.ja.md](ROADMAP.ja.md) を参照してください。

## サポート

質問や不具合報告は、[GitHub issue tracker](https://github.com/akam1o/arca-dns/issues) を利用してください。
