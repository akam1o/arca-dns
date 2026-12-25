# arca-dns デプロイガイド

[English](deployment.md) | 日本語

## 概要

arca-dns は control plane と data plane を分けてデプロイします。

- **Controller**（`arca-dns-controller`）: REST API、ゾーン管理、DNSSEC 署名、署名済みゾーン配布
- **Agent**（`arca-dns-agent`）: 署名済みゾーンを同期し、エッジノード上の NSD/Unbound/FRR を制御

推奨する本番トポロジ:

- controller は中枢で 1 台または 1 Pod 稼働させる
- agent は BGP ピアリングが終端する各エッジノードで稼働させる
- controller の TLS は ingress、ロードバランサ、またはリバースプロキシで終端する
- agent は controller の `https://<controller>/api/v1/*` に接続し、DNS ゾーンファイルをローカルに反映する

## デプロイ方式の選び方

VM・ベアメタルでは [Ansible ロール](../deployments/ansible/README.ja.md) で
Controller から順にパッケージを更新し、設定検証と Agent ごとの復帰確認を行えます。

| 方式 | 主な用途 | 備考 |
| --- | --- | --- |
| DEB/RPM + systemd | agent、本番 VM/ベアメタル | NSD/Unbound/FRR をホスト上で制御しやすい |
| Controller コンテナ | controller の軽量運用 | image は distroless nonroot。`/var/lib/arca-dns` の書き込み権限に注意 |
| Docker Compose | ローカル検証、単一ホスト検証 | `deployments/compose/controller-mysql/` は controller + MySQL の例 |
| Kubernetes | controller のクラスタ運用 | agent は通常クラスタ外のエッジノードで動かす |

agent container image には `arca-dns-agent` のみが含まれ、既定では同期専用 mode で動きます。NSD/Unbound/FRR/DNSTap 連携は無効化され、zone は `/var/lib/arca-dns/zones` に書き込まれ、status listener は `0.0.0.0:9090` に bind します。container でホスト連携を有効化する場合は、対応するホスト側 binary、socket、config、書き込み可能な data path を mount してください。本番の edge node では通常、DEB/RPM + systemd の方が適しています。

## 共通の前提条件

### Controller

- backend を 1 つ選ぶ: `sqlite`（既定）、`postgres`, `mysql`, `git`, `etcd`
- controller 設定では file-backed SQLite を使う。`:memory:` はテストや migrate helper による使い捨てのローカル検証だけに限定する
- `storage.artifact_directory` と `dnssec.key_directory` が書き込み可能であること
- DNSSEC 有効時は `dnssec.key_directory` が書き込み可能で、DNSSEC マスターキーを設定済みであること
- API 認証を有効にする場合、少なくとも 1 つの API キーハッシュが必要

### Agent

- NSD、Unbound、FRR がエッジノードにインストール済みであること
  - Debian/Ubuntu: FRR パッケージは `frr`
  - EL/RHEL: FRR パッケージは `frr`（必要に応じて EPEL）
- `nsd.zone_directory` が agent から書き込み可能であること
- `nsd.conf` から agent 管理の NSD zone file を include すること:
  `include: "/etc/nsd/arca-dns-zones.conf"`
- NSD/Unbound/FRR の reload/control コマンドを agent 実行ユーザーが実行できること
- 対応プラットフォーム一覧と 1.0 以前からの BIRD→FRR 移行・切り戻し手順は[本番運用に向けた整備と経路制御の移行](production-readiness.ja.md)を参照すること
- DNS 53/TCP+UDP をエッジノードから公開できること
- BGP セッション用の到達性、local ASN、neighbor ASN、source IP が決まっていること

### 既定ポート

| Component | Port | 内容 |
| --- | --- | --- |
| controller | `8080` | 管理 API、health、readiness、status |
| controller | `9053` | Prometheus metrics、過去互換の health/readiness/status alias |
| agent | `9090` | status、health、readiness、metrics |
| DNS | `53/tcp`, `53/udp` | エッジノードの DNS サービス |

## シークレットと認証

### API キー

controller の既定は `api.auth.enabled: true` です。認証が有効な場合、`api.auth.api_keys` に `sha256:<64 hex>` 形式のハッシュが 1 つ以上必要で、各 key には明示的な `api.auth.api_key_roles` entry が必要です。
controller の observability listener は既定で `127.0.0.1:9053` に bind します。health/readiness/status alias は認証不要です。metrics は `observability.auth_token` を設定している場合に token を使い、loopback 以外の observability listener では config validation でこの token が必須です。

```bash
ADMIN_API_KEY="$(openssl rand -hex 32)"
ADMIN_API_KEY_HASH="sha256:$(printf '%s' "$ADMIN_API_KEY" | openssl dgst -sha256 | awk '{print $NF}')"
AGENT_API_KEY="$(openssl rand -hex 32)"
AGENT_API_KEY_HASH="sha256:$(printf '%s' "$AGENT_API_KEY" | openssl dgst -sha256 | awk '{print $NF}')"
SHARED_SIGNATURE_KEY="$(openssl rand -base64 32)"

printf 'raw admin api key: %s\n' "$ADMIN_API_KEY"
printf 'admin hash: %s\n' "$ADMIN_API_KEY_HASH"
printf 'raw agent api key: %s\n' "$AGENT_API_KEY"
printf 'agent hash: %s\n' "$AGENT_API_KEY_HASH"
```

controller にはハッシュを設定します。

```yaml
api:
  # 生成例: openssl rand -base64 32
  artifact_signature_key: "REPLACE_WITH_SHARED_SIGNATURE_KEY"
  artifact_signature_key_id: "primary"
  auth:
    enabled: true
    allow_implicit_admin_roles: false
    api_keys:
      admin: "sha256:REPLACE_WITH_SHA256_HEX"
      agent: "sha256:REPLACE_WITH_AGENT_SHA256_HEX"
    api_key_roles:
      admin: "admin"
      agent: "agent"
```

agent には生の API キーを設定します。

```yaml
controller:
  url: "https://controller.example.com"
  api_key: "REPLACE_WITH_RAW_AGENT_API_KEY"

sync:
  verify_signatures: true
  controller_signature_keys:
    primary: "REPLACE_WITH_SHARED_SIGNATURE_KEY"
```

環境変数だけで controller の API キーを渡す場合は、次の形式を使えます。suffix は小文字化され、principal 名になります。

```bash
export ARCA_DNS_API_AUTH_API_KEYS_ADMIN="$ADMIN_API_KEY_HASH"
export ARCA_DNS_API_AUTH_API_KEYS_AGENT="$AGENT_API_KEY_HASH"
export ARCA_DNS_API_AUTH_API_KEY_ROLES_AGENT="agent"
export ARCA_DNS_API_ARTIFACT_SIGNATURE_KEY="$SHARED_SIGNATURE_KEY"
```

### DNSSEC マスターキー

`dnssec.enabled: true` の場合、controller は DNSSEC 秘密鍵を 32 バイトの AES-256 マスターキーで at-rest 暗号化します。

読み込み優先順位:

1. `ARCA_DNS_DNSSEC_MASTER_KEY_B64`
2. `dnssec.key_directory/_masterkey`
3. `/etc/arca-dns/master.key`
4. 自動生成（`dnssec.master_key_auto_generate: true` の場合のみ）

本番では自動生成を避け、環境変数、Kubernetes Secret、または root のみ読めるファイルで管理してください。

```bash
openssl rand -base64 32 | sudo tee /etc/arca-dns/master.key >/dev/null
sudo chmod 600 /etc/arca-dns/master.key
```

`dnssec.key_directory` を DNSSEC key directory の canonical な設定として使用してください。`storage.key_directory` は非推奨の互換 alias として残しています。両方を設定する場合は、同じディレクトリ（例: `/var/lib/arca-dns/keys`）を指定してください。

## Backend の準備

### SQLite

SQLite は既定 backend で、初回起動時にスキーマが自動作成されます。小規模環境や単一 controller では最も簡単です。

本番では DSN を相対パスのままにせず、永続ディレクトリ配下に置くことを推奨します。

```yaml
backend:
  type: "sqlite"
  sqlite:
    dsn: "file:/var/lib/arca-dns/arca-dns.db"
```

### MySQL

MySQL backend は controller 起動時にスキーマを自動投入しません。controller を起動する前に SQL を適用してください。

schema ファイルはリポジトリの `migrations/` 配下にあります。DEB/RPM パッケージは同じファイルを `/usr/share/arca-dns/migrations/` にインストールします。

```bash
mysql -h mysql.example.com -u dns_user -p arca_dns \
  < migrations/mysql/000001_initial_schema.up.sql
# パッケージインストール時:
# mysql -h mysql.example.com -u dns_user -p arca_dns \
#   < /usr/share/arca-dns/migrations/mysql/000001_initial_schema.up.sql
```

設定例:

```yaml
backend:
  type: "mysql"
  mysql:
    dsn: "dns_user:dnspassword@tcp(mysql.example.com:3306)/arca_dns?parseTime=true"
```

### PostgreSQL

PostgreSQL backend も controller 起動前に SQL の適用が必要です。PostgreSQL の schema ファイルは番号順に適用してください。既存環境で `000001_initial_schema.up.sql` を適用済みの場合は、未適用の新しい `*.up.sql` だけを適用してください。

schema ファイルはリポジトリの `migrations/` 配下にあります。DEB/RPM パッケージは同じファイルを `/usr/share/arca-dns/migrations/` にインストールします。

```bash
export ARCA_POSTGRES_DSN="postgres://user:pass@postgres.example.com:5432/arca_dns?sslmode=require"
psql "$ARCA_POSTGRES_DSN" -f migrations/postgres/000001_initial_schema.up.sql
psql "$ARCA_POSTGRES_DSN" -f migrations/postgres/000002_widen_soa_intervals.up.sql

# パッケージインストール時:
# psql "$ARCA_POSTGRES_DSN" -f /usr/share/arca-dns/migrations/postgres/000001_initial_schema.up.sql
# psql "$ARCA_POSTGRES_DSN" -f /usr/share/arca-dns/migrations/postgres/000002_widen_soa_intervals.up.sql
```

設定例:

```yaml
backend:
  type: "postgres"
  postgres:
    dsn: "postgres://user:pass@postgres.example.com:5432/arca_dns?sslmode=require"
```

### etcd

Kubernetes では etcd backend が扱いやすい選択肢です。production では単一ノード etcd ではなく、外部の冗長化された etcd を使ってください。

```yaml
backend:
  type: "etcd"
  etcd:
    endpoints:
      - "https://etcd-1.example.com:2379"
      - "https://etcd-2.example.com:2379"
      - "https://etcd-3.example.com:2379"
    prefix: "/arca-dns"
    dial_timeout: "5s"
    request_timeout: "10s"
```

### Git

Git backend はゾーンを Git repository に保存します。監査性は高い一方、ゾーン数や更新頻度が大きい環境では SQL/etcd backend を優先してください。

```yaml
backend:
  type: "git"
  git:
    repository_path: "/var/lib/arca-dns/git"
    remote_url: "git@example.com:infra/arca-dns-zones.git"
    branch: "main"
    author: "arca-dns-controller"
    email: "noreply@arca-dns"
    auto_push: false
    auto_pull: false
    pull_interval: "1m"
```

### Controller の高可用化

2 台の Controller で PostgreSQL・MySQL・etcd backend と、両ホストの同じパスに
マウントした共有ファイルシステムを共有できます。

- `storage.artifact_directory` と `dnssec.key_directory`（advisory lock が動作する
  共有ファイルシステム。DNSSEC マスターキーは事前に配置するか、両 Controller に
  同じ `ARCA_DNS_MASTER_KEY` を渡します）
- 機能有効時は `api.assignment_dir` と `api.maintenance_dir` も共有します
  （割り当て、`.rollout`、`.nodes`、メンテナンス指示を保持）。NFS では
  `lookupcache=none,actimeo=0` を指定し、更新が各 Controller から直ちに見えるようにします

API キー、成果物署名鍵、DNSSEC 設定を一致させ、時計を同期し、Controller の前段に
ロードバランサーやリバースプロキシを置きます。Controller は署名、割り当て、
ノード報告、先行配布の本展開、メンテナンス書き込みをファイルロックで直列化し、
DNSSEC スケジューラは鍵ディレクトリの `.scheduler-leader.lock` を保持する
Controller だけで動作します。整合性の保証は
[Controller の高可用化](api.ja.md#controller-の高可用化)を参照してください。

## DEB/RPM + systemd

### 1. パッケージをインストール

```bash
# Debian/Ubuntu
sudo apt-get install frr nsd unbound arca-dns

# EL/RHEL 系
sudo dnf install frr nsd unbound arca-dns

```

パッケージは次のファイルを配置します。

- `/usr/bin/arca-dns-controller`
- `/usr/bin/arca-dns-agent`
- `/etc/arca-dns/controller.yaml`
- `/etc/arca-dns/agent.yaml`
- `/usr/lib/systemd/system/arca-dns-controller.service`
- `/usr/lib/systemd/system/arca-dns-agent.service`
- `/usr/lib/sysusers.d/arca-dns.conf`

`tmpfiles.d` により次のディレクトリも作成されます。

- `/etc/arca-dns`
- `/var/lib/arca-dns`
- `/var/lib/arca-dns/keys`
- `/var/lib/arca-dns/artifacts`
- `/var/log/arca-dns`

### 2. controller を設定

`/etc/arca-dns/controller.yaml` を編集します。

最低限、次を確認してください。

- `api.auth.api_keys` の placeholder を実際の `sha256:<64 hex>` に置き換える
- `backend.type` と backend 固有設定を決める
- DNSSEC 有効時は `/etc/arca-dns/master.key` または `ARCA_DNS_DNSSEC_MASTER_KEY_B64` を設定する
- `storage.artifact_directory` と `dnssec.key_directory` が service から書き込み可能であることを確認する

パッケージ版 controller は `arca-dns` service user で起動します。agent は NSD/Unbound/FRR の制御のため root を維持しますが、systemd unit で sandboxing され、設定済みの DNS、FRR、state、log、runtime path のみを書き込み可能にしています。path を変更する場合は、権限または systemd drop-in も合わせて調整してください。

### 3. agent を設定

`/etc/arca-dns/agent.yaml` を編集します。

最低限、次を設定します。

- `controller.url`: controller の URL
- `controller.api_key`: 生の API キー
- `controller.allow_plaintext_api_key`: 信頼済みの loopback 以外の HTTP transport で API キーを使う場合だけ `true`
- `nsd.enabled`, `nsd.zone_directory`, `nsd.control_path`
- `unbound.enabled`（既定 true）、`unbound.control_path`
- `routing.backend`（`frr`）、`routing.enabled`、`routing.local_as`、`routing.socket_path`、`routing.prefix_policies`
- `health.nsd_server`, `health.unbound_server`, `health.test_zone`, `health.test_record`

`health.test_record` が相対名の場合は、提供する zone を `health.test_zone`
に設定してください。たとえば `test_zone: "example.com."` と
`test_record: "www"` を指定します。`health.test_record` の末尾に `.` を
付けるのは、絶対 DNS 名を直接問い合わせたい場合だけです。

DNSTap を有効にする場合は、`dnstap.socket_mode` を `0660` のままにし、
`dnstap.socket_group` には DNS daemon user（`nsd`, `unbound`、または環境に
合わせた user）が所属する共有 group を設定するか、パッケージ版 agent の
primary group を使ってください。パッケージ版 agent は primary group
`arca-dns` で起動するため、DNS daemon user を `arca-dns` group に追加する
構成を標準とします。

### NSD + Unbound キャッシュ構成

agent は既定で NSD と Unbound を有効にします（`nsd.enabled: true`、
`unbound.enabled: true`）。NSD が署名済みゾーンを権威配信し、Unbound がその前段で
高スループットなキャッシュを担う2段構成です。NSD を 5353 などのローカルポート、
Unbound を 53 で待ち受け、`/etc/unbound/unbound.conf`（または include 先）に
必要な設定を追加します。

```conf
server:
    interface: 127.0.0.1
    port: 53
    access-control: 127.0.0.0/8 allow
    # unbound.stub_zone.nsd_address が loopback の場合は必須。
    do-not-query-localhost: no
    edns-buffer-size: 1232

# agent が生成する stub-zone ファイルを読み込む。
# ディレクトリは unbound.stub_zone.directory で変更可能（未指定時は
# <config_path のディレクトリ>/arca-dns）。
include-toplevel: "/etc/unbound/arca-dns/*.conf"

remote-control:
    control-enable: yes
    control-interface: /run/unbound.ctl
```

NSD は `127.0.0.1@5353` で待ち受け、agent 管理の zone ファイルを include し、
agent 側の設定とポートを揃えます。

```conf
server:
    ip-address: 127.0.0.1@5353
include: "/etc/nsd/arca-dns-zones.conf"
```

```yaml
unbound:
  enabled: true
  config_path: "/etc/unbound/unbound.conf"
  stub_zone:
    directory: "/etc/unbound/arca-dns"
    nsd_address: "127.0.0.1"
    nsd_port: 5353
health:
  nsd_server: "127.0.0.1:5353"
  unbound_server: "127.0.0.1:53"
```

Unbound を reload する前に一度ディレクトリを作成してください
（`install -d -m 0755 /etc/unbound/arca-dns`）。agent も起動時に無ければ作成します。
ゾーン適用時に agent は `stub-zone-<zone>.conf` を書き出し、`local-zone` の
`transparent`、`domain-insecure`、NSD を指す `stub-zone` を含めて設定検証・
Unbound の reload・対象ゾーンのキャッシュ flush を行います。`domain-insecure` は
ローカル配信や未委任ゾーンでの検証失敗を防ぎ、RRSIG 自体はクライアントへ返します。
起動時に `unbound-checkconf -o` で実効 `edns-buffer-size`（1232）と、loopback の
NSD 宛先では `do-not-query-localhost: no` を検証します。SELinux 環境では生成
ディレクトリが Unbound 設定の通常コンテキストになるよう
`restorecon -R /etc/unbound/arca-dns` などを必要に応じて実行してください。
ディレクトリは Unbound サービスユーザーから読める必要があります。

FRR が経路制御 backend です。peer、export filter、BFD profile は `/etc/frr/frr.conf` に置き、起動時設定には agent 管理の `network` statement を入れません。設定例は [agent 設定例](../configs/agent.example.yaml)と[1.0 以前からの移行ガイド](production-readiness.ja.md#10-以前の-bird-移行と切り戻し)を参照してください。

```yaml
routing:
  backend: frr
  enabled: true
  local_as: 65001
  socket_path: /run/frr/bgpd.vty
  command_timeout: 5s
  prefix_policies:
    - prefix: "192.0.2.53/32"
      required_zones: ["example.com."]
  state_machine:
    failure_threshold: 3
    recovery_threshold: 3
    min_state_duration: 30s
```

### 4. systemd service を起動

controller と agent を同じノードで必ず両方起動する必要はありません。通常、controller ノードでは controller service、エッジノードでは agent service を起動します。

```bash
sudo systemctl enable --now arca-dns-controller
sudo systemctl status arca-dns-controller

sudo systemctl enable --now arca-dns-agent
sudo systemctl status arca-dns-agent
```

ログ確認:

```bash
journalctl -u arca-dns-controller -f
journalctl -u arca-dns-agent -f
```

## Docker Compose

Compose 例は `deployments/compose/controller-mysql/docker-compose.yaml` にあります。これは controller + MySQL の検証用構成です。

事前に API キーと DNSSEC マスターキーを環境変数へ設定します。

```bash
export ARCA_DNS_API_KEY="$(openssl rand -hex 32)"
export ARCA_DNS_API_KEY_HASH="sha256:$(printf '%s' "$ARCA_DNS_API_KEY" | openssl dgst -sha256 | awk '{print $NF}')"
export ARCA_DNS_AGENT_API_KEY="$(openssl rand -hex 32)"
export ARCA_DNS_AGENT_API_KEY_HASH="sha256:$(printf '%s' "$ARCA_DNS_AGENT_API_KEY" | openssl dgst -sha256 | awk '{print $NF}')"
export ARCA_DNS_DNSSEC_MASTER_KEY_B64="$(openssl rand -base64 32)"
export ARCA_DNS_API_ARTIFACT_SIGNATURE_KEY="$(openssl rand -base64 32)"
export ARCA_DNS_OBSERVABILITY_AUTH_TOKEN="$(openssl rand -base64 32)"
```

起動:

```bash
docker compose \
  -f deployments/compose/controller-mysql/docker-compose.yaml \
  --project-directory . \
  up -d
```

Compose 例は MySQL 初期化時に `migrations/mysql/000001_initial_schema.up.sql` を読み込みます。既存の `mysql_data` volume がある場合、MySQL の `/docker-entrypoint-initdb.d` は再実行されません。スキーマを入れ直す検証では volume を作り直してください。

**注意:** `down -v` は MySQL のデータとコントローラの鍵・成果物を削除します。通常の停止には `down` を使用してください。

```bash
docker compose \
  -f deployments/compose/controller-mysql/docker-compose.yaml \
  --project-directory . \
  down -v
```

controller 確認:

```bash
curl http://localhost:8080/health
curl http://localhost:8080/ready
curl -H "X-API-Key: $ARCA_DNS_API_KEY" http://localhost:8080/api/v1/zones
```

agent は通常、NSD/Unbound/FRR を制御するエッジノードの OS 上で動かし、`controller.url` を Compose ホストに向けます。

## Kubernetes

専用の DNS・BGP ノードでは [Agent DaemonSet](../deployments/kubernetes/agent/README.ja.md)
を使用でき、systemd 拠点と共存できます。以下は Controller の設定例です。

Kustomize entrypoint:

- Base（外部/HA etcd）: `deployments/kubernetes/controller/base`
- Demo（単一ノード etcd 同梱）: `deployments/kubernetes/controller/overlays/demo-etcd`

### 1. Secret を置き換える

`deployments/kubernetes/controller/base/controller-secret.yaml` の `api-key-hash`、`agent-api-key-hash`、`dnssec-master-key-b64`、`artifact-signature-key` を置き換えます。

```bash
openssl rand -base64 32
```

### 2. controller 設定を置き換える

`deployments/kubernetes/controller/base/controller.yaml` を編集します。

- `backend.etcd.endpoints`
- `backend.etcd.prefix`
- `storage.*`
- `dnssec.*`

Deployment は `api-key-hash` を `ARCA_DNS_API_AUTH_API_KEYS_ADMIN`、`agent-api-key-hash` を `ARCA_DNS_API_AUTH_API_KEYS_AGENT` として読み込むため、Secret の値が ConfigMap の placeholder hash を上書きします。demo overlay を使う場合も、適用前に placeholder 値を置き換えるか上書きしてください。

### 3. PVC を確認する

`deployments/kubernetes/controller/base/controller-pvc.yaml` は `10Gi` の `ReadWriteOnce` PVC を作成します。storage class や容量はクラスタに合わせて変更してください。

controller Pod は `/var/lib/arca-dns` を PVC に mount し、Pod security context で `fsGroup: 65532` を設定しています。これは distroless nonroot image が key/artifact directory に書き込めるようにするためです。

### 4. デプロイする

外部/HA etcd:

```bash
kubectl apply -k deployments/kubernetes/controller/base
```

デモ用単一ノード etcd:

```bash
kubectl apply -k deployments/kubernetes/controller/overlays/demo-etcd
```

### 5. 確認する

```bash
kubectl get deploy,po,svc,pvc
kubectl logs deploy/arca-dns-controller
kubectl port-forward svc/arca-dns-controller 8080:8080
curl http://localhost:8080/health
curl http://localhost:8080/ready
```

Ingress 例は `deployments/kubernetes/controller/examples/ingress.yaml` にあります。TLS は ingress controller または外部 LB で終端してください。

### 6. Ingress rate limiting を追加する

`api.rate_limit` は各 controller process 内の process-local な制限です。controller replica を複数動かす場合は、controller 側の制限を defense in depth として残しつつ、全 replica の手前にある ingress controller、load balancer、または共有 reverse proxy で外部 API quota を適用してください。

NGINX ingress 例には、controller service に転送する前に HTTP `429` を返す rate-limit annotation を入れています。想定する API traffic と automation client に合わせて `nginx.ingress.kubernetes.io/limit-rps` と `nginx.ingress.kubernetes.io/limit-burst-multiplier` を調整してください。

## Agent のデプロイ詳細

agent は controller から次の API を利用します。

- `GET /api/v1/zones?fields=summary`
- `GET /api/v1/zones/:name/signed`

controller の API 認証が有効な場合、agent は `X-API-Key` header に `controller.api_key` を付与します。`agent` role の API キーを使ってください。この role は zone summary 一覧と signed artifact 読み取りに制限されます。loopback 以外の `http://` controller URL は、`controller.api_key` 設定時に `controller.allow_plaintext_api_key` を明示的に有効化しない限り拒否されます。remote controller では HTTPS を優先してください。

zone 同期では次を行います。

- controller の zone 一覧を取得
- ETag を使って変更済み zone のみ取得
- checksum header を検証
- `nsd.zone_directory` に atomic write
- 既存ファイルを `*.backup.<timestamp>` として保持
- NSD/Unbound reload hook を実行
- controller から削除された zone をローカルから削除

agent の HTTP endpoint:

| Endpoint | 内容 |
| --- | --- |
| `GET /health` | liveness |
| `GET /ready` | 初回同期済み、かつ sync が stale でないこと |
| `GET /status` | 同期状態、health、BGP announce 状態 |
| `GET /metrics` | Prometheus metrics |

controller の health/readiness/status endpoint は API address
（提供 manifest では `0.0.0.0:8080`）で listen します。Prometheus metrics は
分離された `observability.listen` で listen します。組み込みの既定は
`127.0.0.1:9053` です。Kubernetes 例も loopback 限定のままにし、
base Service では observability port を公開しません。Service scraping 用に
公開する場合は、`observability.auth_token` を設定し、cluster network control
で保護してください。

agent の status server はデフォルトで `127.0.0.1:9090` を listen します。
`metrics.listen` をリモートアドレスに変更する場合は、network control
または認証付き proxy の背後に置いてください。

## デプロイ後の確認

controller:

```bash
curl http://controller:8080/health
curl http://controller:8080/ready
curl http://controller:8080/status
```

agent:

```bash
curl http://localhost:9090/health
curl http://localhost:9090/ready
curl http://localhost:9090/status
curl http://localhost:9090/metrics
```

DNS:

```bash
dig @<agent-ip> example.com SOA +dnssec
dig @<agent-ip> example.com DNSKEY +dnssec
```

FRR（既定）:

```bash
vtysh -c "show bgp summary"
vtysh -c "show bgp ipv4 unicast"
vtysh -c "show bfd peers"
```

## ロールアウトとバックアップ

- controller backend を変更する前に、backend native のバックアップを取得する
- SQL backend は DB dump、Git backend は repository backup、etcd は snapshot を使う
- DNSSEC key directory と master key は必ず一緒にバックアップする
- agent は複数台を少しずつ更新し、`/ready`, `/status`, BGP announce 状態を確認する
- controller の backend を移行する場合は `arca-dns-controller migrate` を使える。現時点の migrate command は `sqlite`（既定）、`postgres`, `mysql`, `git`, `etcd` を対象にしている

## よくある問題

| 症状 | 主な原因 | 対応 |
| --- | --- | --- |
| controller が `api.auth.api_keys` または `api.auth.api_key_roles` で起動しない | placeholder のまま、API キー未設定、または明示 role がない | `sha256:<64 hex>` と `api_key_roles.<name>` を設定する |
| controller が master key エラーで起動しない | DNSSEC 有効だが master key がない | `ARCA_DNS_DNSSEC_MASTER_KEY_B64` または `/etc/arca-dns/master.key` を設定する |
| MySQL/PostgreSQL で table not found | SQL スキーマ未適用 | `migrations/<backend>/` 配下の backend schema を、必要な `*.up.sql` も含めて番号順に適用してから起動する |
| container が `/var/lib/arca-dns` に書けない | distroless nonroot image の UID と volume 権限が合っていない | volume を UID/GID `65532` で書けるようにする。Kubernetes base は `fsGroup: 65532` を設定済み |
| agent container が NSD/Unbound/FRR を reload できない | image にホスト DNS/BGP 制御ツールが含まれない | 必要なホスト binary/socket/config を mount するか、それらの連携を無効化する |
| agent `/ready` が 503 | 初回同期未完了、または sync stale | controller URL/API key、zone 一覧、agent ログを確認する |
| BGP が announce されない | health check 失敗、FRR VTY socket 権限、peer/export policy 不足 | `curl :9090/status`, `vtysh -c "show bgp summary"`, agent ログを確認する |

## 次のステップ

- [運用ガイド](operations.ja.md): Day-2 運用
- [API リファレンス](api.ja.md): API ドキュメント
- [DNSSEC 管理](dnssec.ja.md): DNSSEC 鍵、DS、ローテーション
- [アーキテクチャ](architecture.ja.md): システム設計
