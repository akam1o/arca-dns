# API リファレンス（Controller）

[English](api.md) | 日本語

Controller API の source of truth は `api/openapi.yaml`（OpenAPI 3.0）です。本ドキュメントは、一般的なワークフローと HTTP の要点に焦点を当てた、人が読みやすいガイドです。

## Base URL

- API base: `http://<controller-host>:8080/api/v1`。認証不要の health/readiness/status endpoint は `http://<controller-host>:8080`
- Observability base: `http://<controller-host>:9053`。Prometheus metrics と過去互換の health/readiness/status alias を提供します。`observability.auth_token` を設定している場合、metrics には `Authorization: Bearer <observability.auth_token>` が必要です。

## 認証

controller 設定で API 認証を有効にしている場合、*保護された* エンドポイントには API キーのヘッダを付与してください。

```http
X-API-Key: <api-key>
```

API キーには `api.auth.api_key_roles` で明示的な role を割り当てます。`admin` は管理 API を利用でき、`agent` はゾーン概要と署名済みファイルの取得、設定時は自ノードの状態報告ができます。`api.auth.allow_implicit_admin_roles` は role を省略していた既存設定の移行時にのみ使います。

Health/readiness/status endpoint（`/health`, `/ready`, `/status`）は認証不要です。Health/readiness/status は API listener で提供されます。metrics は observability listener で提供され、`observability.auth_token` を設定している場合は `Authorization: Bearer <observability.auth_token>` が必要です。

## ノード一覧（任意）

認証を有効にし、Controller の設定例に従って `api.nodes` に一意の `id`、拠点 `site`、
専用の agent ロールのキー名 `principal` を登録します。ID と拠点名は
`^[a-z0-9][a-z0-9_-]{0,62}$` に従います。`labels` は任意です。Agent に
`controller.node_id` と対応する `controller.api_key` を設定し、HTTPS または
信頼できるループバックトンネル経由で接続します。

- `PUT /nodes/:id/status` は割り当てた Agent キーのみ使用できます（成功時 204）。
  同期と独立して 10 秒ごとに報告し、失敗した報告は再送しません。
- `GET /nodes` は管理者専用です。`state` は初回受信まで `unknown`、受信から
  30 秒未満は `recent`、以降は `stale` です。古い報告は最後の観測値として残ります。
  `report.is_stale` は Agent の同期の鮮度、`last_health_check` はヘルスチェック時刻です。
- 報告は各 Agent の自己申告で、経路判断には使いません。`api.assignment_dir` を
  設定している場合は同じディレクトリの `.nodes` に保存され、共有する Controller 間で
  報告と直前の観測値が引き継がれます。未設定時はプロセス内のみに保持され、再起動で
  リセットされます。設定上の ID は残ります。`data_valid` と `bgp_announced` は取得
  できない場合に null になります。SOA シリアルとプレフィックスの内訳はそれぞれ 128 件を
  超えると省略されます。ゾーン数には同期失敗中の管理対象も含みます。

### 拠点別のゾーン割り当て

既定では全ゾーンを同期します。`api.assignment_dir` を設定すると、**全 Agent のキー**
に拠点別の制限がかかります。旧 Agent は一覧取得が 403 になり、期限切れで経路を
撤回する可能性があります。先にバイナリを更新して認証付きノードを登録し、
オフライン許容時間内に切り替えてください。HTTPS または保護されたループバック通信を
使い、専用の保存先を作ってバックアップします。同じディレクトリを共有する Controller は
ファイルロックで更新を直列化し、読み取り時にディスクから最新の割り当てを読み込みます。

```sh
install -d -m 0700 -o arca-dns -g arca-dns /var/lib/arca-dns/assignments
```

このパスを `api.assignment_dir` に設定して再起動します。各拠点の配布対象をすべて
登録し、以前の管理対象から外す名前も明示します。管理者だけが読めるヘッダーファイルを
使い、`BASE` は `/api/v1` までの URL とします。

```sh
url="$BASE/sites/east/assignment"
curl -fsSi -X PUT -H @/root/admin.hdr -H 'If-None-Match: *' \
  -H 'Content-Type: application/json' -d '{"zones":["example.org."],"remove":[]}' "$url"
curl -fsSi -H @/root/admin.hdr "$url"
```

Agent の `controller.node_id` に対応する `controller.site` を指定します。
`sync.verify_checksums` と `sync.verify_signatures` を有効にし、対応する署名鍵を設定して
`controller.allow_plaintext_api_key` は false にします。1 台ずつ再起動してください。
全ゾーン同期時のチェックポイントは拠点別同期に流用できません。`/nodes` の新しい報告で
`report.assignment_revision` と登録した版の一致、SOA、経路を確認します。この版は
最後に同期を完了した割り当てを示します。[先行配布](#レコードの先行配布)の対象拠点を
除き、各配布先は公開中のゾーンを取得します。

更新時は `If-None-Match: *` を最新 ETag の `If-Match: "REVISION"` に置き換えます
（不一致は 412）。両方の配列が必須です。末尾にドットを付けた小文字の名前を重複なく
指定し、解除時は `zones` から `remove` に移します（単なる省略は 409）。解除指示は
以後の更新で省略しても再割り当てまで残ります。保存する JSON の上限は 1 MiB です。
変更には API を使用してください。元ゾーンを削除する前に全拠点で解除完了を確認します。
Agent は不完全な一覧を拒否し、取得失敗時には削除を保留して、削除直前にも版を再確認します。
拠点ごとの更新は独立しており、通信断中は期限内の配信が続く場合があります。
同じ Anycast アドレスを広告する拠点は配布対象を揃え、部分配布の試験は経路を隔離して行います。

### レコードの先行配布

拠点別配布と Controller の署名を有効にすると、管理者がレコードの一括変更を
1 拠点で試せます。`api.assignment_dir` を共有する Controller 全体で同時に 1 件までです。
各ホストの時計を同期し、
先行拠点の割り当ては 128 ゾーン以内にします。Agent の `sync.max_offline_duration` に
正の値を設定してデータの有効性と期限を報告させます。上記の `BASE` と管理者専用
ヘッダーファイルを使い、公開中のゾーンの ETag を取得します。

```sh
zone="$BASE/zones/example.org."
curl -fsSi -H @/root/admin.hdr "$zone"
# PUBLISHED に取得した版を引用符なしで設定
curl -fsSi -H @/root/admin.hdr -H "If-Match: \"$PUBLISHED\"" \
  -H 'Content-Type: application/json' \
  -d '{"site":"east","changes":{"create":[{"name":"stage","type":"A","ttl":60,"value":"192.0.2.81"}]}}' \
  "$zone/rollout"
curl -fsSi -H @/root/admin.hdr "$zone/rollout"
```

`changes` はレコード一括変更と同じ形式で、1～1000 操作を指定します。署名済み候補版は
選択した拠点の Agent に配布され、他拠点と管理 API では公開版を維持します。対象ゾーンの
通常更新と先行拠点の割り当て変更は停止します。同一 Anycast 宛てに異なる応答を返せない場合は、
先に経路を隔離または撤回してください。両拠点で DNS 応答を直接確認します。`ready` の
判定範囲は Agent の報告です。レコードの内容、外部経路、キャッシュは別途確認してください。

先行拠点の全ノードから 30 秒以内に 2 回、候補の SOA シリアルと割り当ての版が一致し、
DNS・同期・データが正常な報告を受け取る必要があります。2 回目の正常性確認は
初回報告の受信後に行う必要があります。`api.assignment_dir` を共有していれば観測値は
保存され Controller の切り替え後も引き継がれます。未共有の場合は再起動後に再度報告を
待ちます。全体展開は手動で、実行時にも条件を再確認します（未達なら 409）。
`CANDIDATE` には候補版の `version` を引用符なしで設定し、操作を一つ選びます。

```sh
action=promote  # または rollback。通信断中も差し戻し可能
curl -fsSi -X POST -H @/root/admin.hdr -H "If-Match: \"$CANDIDATE\"" \
  "$zone/rollout/$action"
```

どちらも候補版より大きな SOA シリアルで再署名します。`rollback` は先行配布中に元の
レコードへ戻す操作です。全体展開後に戻す場合は逆の変更を新たに登録します。各拠点で
シリアルと応答を確認してください。通信断中の拠点は再接続後に反映されます。古い候補の
ETag は 412 になります。`api.assignment_dir/.rollout`（上限 32 MiB）と `.nodes` を
保護し、バックエンドと一緒にバックアップします。先行配布中は鍵の切り替えや外部からの直接更新を
避けます。候補版は自動再署名されません。`expires` までに完了し、期限を過ぎた場合は
差し戻してください。公開処理でエラーが出たら公開版と候補版を確認してから再試行します。
既にシリアルが進んでいる場合は候補版の後処理時に 409 が返ることがあります。

### ノードのメンテナンス（任意）

ID ごとに 1 台の Agent で使用します。先にノード報告を設定し、
HTTPS または保護されたループバックトンネルを使い、`allow_plaintext_api_key: false`
を維持します。プロキシでは報告成功時の応答ヘッダー `X-Arca-Node-Policy` を通します。
`api.maintenance_dir` を共有する Controller はファイルロックで書き込みを直列化し、
各リクエストで最新の指示を読み込みます。同居時も永続化ディレクトリは分け、
第三者による書き込みを禁止してください。

1. Controller で `install -d -m 0700 -o arca-dns -g arca-dns /var/lib/arca-dns/maintenance`
   を実行し、このパスを `api.maintenance_dir` に設定して再起動します。
2. 下記の PUT に `enabled:false` を指定し、各ノードの初期状態を登録します。
   BIRD を有効化した Agent で `install -d -m 0700 /var/lib/arca-agent-maintenance`
   を実行し、このパスを `controller.maintenance_dir` に設定します。1 台ずつ再起動し、
   復帰を確認します。ローカルに指示がなければ初回受信まで広告を抑止し、保存ファイルが
   壊れている場合は撤回後に起動を中止します。
3. 他拠点で配信できることを確認します。`BASE` は `/api/v1` を含む URL とし、
   管理者のヘッダーファイルは管理者だけが読めるようにします。

```sh
curl -fsS -X PUT -H @/root/admin.hdr -H 'Content-Type: application/json' \
  -d '{"enabled":true}' "$BASE/nodes/dns-01/maintenance"
curl -fsS -H @/root/admin.hdr "$BASE/nodes"
```

HTTP 202 は指示の保存を示します。一覧の `requested_policy` が返された値と一致し、
`maintenance_confirmed:true` になるまで待ち、対向ルーターでも撤回を確認します。
確認には同じ指示を適用した Agent からの新しい撤回報告が必要です。最後の 1 拠点を
自動保護する機能はありません。同じ PUT の再送では指示の版は変わりません。
指示の受信と確認には通常 10 秒周期の報告が 2 回必要です。通信断や再起動時は
最後に保存した指示を維持します。撤回中も DNS の確認と同期は継続します。
`enabled:false` で解除すると、新しい正常性確認と復帰条件に従って広告を再開します。
`report.applied_policy` の一致と実際の広告を確認してください。両側の保存先を
バックアップし、独立した保存先を持つ Controller 間で負荷分散しないでください。

### Controller の高可用化

同じ設定と鍵を持つ 2 台以上の Controller を、共有の永続ストレージで運用します。

- 共有データベース backend（`postgres`・`mysql`・`etcd`）を使います。SQLite ファイルは
  複数書き込みの共有データベースにはできません。Controller が競合した場合も backend の
  compare-and-swap により更新は 1 つに確定し、SOA シリアルは逆行しません。
- `storage.artifact_directory` と `dnssec.key_directory` を、advisory lock を扱える
  共有ファイルシステム上に置きます。ゾーン単位のファイルロックで署名、成果物の公開・
  削除、鍵生成を Controller 間で直列化します。DNSSEC マスターキーは両 Controller の
  起動前に用意するか、同じ `ARCA_DNS_MASTER_KEY` を渡します。同時自動生成に依存しません。
- 有効時は `api.assignment_dir` と `api.maintenance_dir` も共有します。割り当て、
  `.rollout`、`.nodes` のノード報告、メンテナンス指示をファイルロック付きで更新します。
  NFS では `lookupcache=none,actimeo=0` 相当の設定を使い、片方の Controller が書いた
  状態がもう片方から直ちに見えるようにします。
- 時計を同期し、API キー、成果物署名鍵、DNSSEC 設定を一致させます。Controller の前段に
  ロードバランサーやリバースプロキシを置くと、どの Controller でもゾーン・成果物・
  割り当て・先行配布・状態 API を処理できます。

DNSSEC 署名の定期確認スケジューラは
`<dnssec.key_directory>/.scheduler-leader.lock` を使用します。リーダーだけが定期再署名を
実行し、待機側はリーダーの終了またはプロセス障害後にロックを取得して引き継ぎます。
署名途中の失敗では公開ゾーンを変更せず、更新失敗時は未確定の成果物を削除します。
先行配布の本展開と後処理は `.rollout.lock` で直列化され、切り替え中でも二重適用や
候補版の消失は起きません。

## データモデル（Zone）

`Zone` の JSON フィールド（`pkg/model/zone.go` 参照）:

- `name`（string）: ゾーン FQDN（通常は末尾にドットを付ける。例: `example.com.`）
- `version`（string）: 一意なバージョン識別子（`v{ULID}` 形式）。`ETag` としても使用
- `soa`（object）: SOA（`mname`, `rname`, `serial`, `refresh`, `retry`, `expire`, `minimum`）
- `records`（array）: RR。各レコードは `name`, `type`, `ttl`, `value`（backend/type により `id` / `priority` が付くことがあります）
- `dnssec`（object, optional）: DNSSEC 設定と署名の有効期限（有効時）
- `created_at`, `updated_at`（RFC3339 timestamps）

対応 RR type: `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `PTR`, `SRV`, `CAA`

## エラー応答形式

多くの API エラーは JSON で返されます。

```json
{
  "code": "INVALID_INPUT",
  "message": "Zone validation failed",
  "details": { "zone": "example.com." }
}
```

`code` は `pkg/model/errors.go` に定義されています（例: `NOT_FOUND`, `ALREADY_EXISTS`, `INVALID_INPUT`, `CONFLICT`, `UNAUTHORIZED`, `RATE_LIMIT_EXCEEDED`）。

## 同時更新制御（ETag / If-Match）

- `POST /zones`, `GET /zones/:name`, `PUT /zones/:name` の成功レスポンスには zone resource `ETag`（`ETag: "<zone.version>"`）が含まれます。
- `PUT /zones/:name` と `DELETE /zones/:name` は、zone resource ETag を `If-Match` に指定する必要があります。並行更新があると `409 Conflict` を返します。
- `GET /zones/:name` は zone resource ETag による `If-None-Match` をサポートし、変更が無い場合は `304 Not Modified` を返します。

署名済みアーティファクトについて:
- `GET /zones/:name/signed` と `GET /zones/:name/signed/metadata` は、zone resource ETag ではなく signed artifact `ETag` を返します。
- signed artifact `ETag` は署名済みゾーンファイル本文の SHA256（hex）全体を HTTP ETag として引用符付きで返したものです。
- 署名済みアーティファクトの条件付きリクエストでは、この signed artifact ETag を `If-None-Match` に指定してください。
- `X-Zone-Hash` は同じ SHA256 値を引用符なしで返します。
- `X-Zone-Hash8` は `X-Zone-Hash` の先頭 8 文字（短縮）
- 条件付きリクエストヘッダでは、引用符付き/なしのどちらの ETag 値も受理します。

## エンドポイント

### Health / Status / Metrics

- API listener（`:8080`）: `GET /health`, `GET /ready`, `GET /status` は認証不要
- Observability listener（`:9053`）: `GET /metrics` は `observability.auth_token` を設定している場合、`Authorization: Bearer <observability.auth_token>` が必要
- Observability listener には過去互換の `/health`, `/ready`, `/status`, `/api/v1/*` alias も残しています。health/readiness/status alias は認証不要で、metrics alias は同じ observability token の挙動に従います。

### Zones（JSON モード）

- `GET /zones?limit=<n>&offset=<n>`: ゾーン一覧（ページング）。`fields=summary` を付けると `name` と `version` のみを返します。
- `POST /zones`: ゾーン作成
- `GET /zones/:name`: ゾーン取得
- `PUT /zones/:name`: ゾーン更新（`If-Match` 必須）
- `DELETE /zones/:name`: ゾーン削除（`If-Match` 必須）

Notes:
- `PUT` では JSON ボディ内の `name` がパスパラメータ `:name` と一致している必要があります。
- DNSSEC が有効な controller では、作成/更新の backend 書き込み前に同期的に署名します。署名に失敗した場合、リクエストは `500 Failed to sign zone` で失敗し、zone は保存されません。

#### レコード操作（records をどう更新するか）

レコード変更は record 専用エンドポイントで行います。`PUT /zones/:name` は SOA メタデータを更新し、既存レコードは保持します。

エンドポイント:

- `GET /zones/:name/records`: ゾーンのレコード一覧
- `POST /zones/:name/records`: レコード作成
- `POST /zones/:name/records/batch`: 複数の作成/更新/削除を原子的に適用
- `PUT /zones/:name/records/:id`: レコード置換
- `DELETE /zones/:name/records/:id`: レコード削除

レコードを変更するリクエストでは、現在のゾーン `ETag` を `If-Match` に指定する必要があります。これはゾーン更新と同じ楽観ロックです。
batch endpoint は削除、更新、作成の順で適用し、最終的なレコード集合が検証を通ってから 1 回だけ保存します。

レコードフィールド:

- `name`（string）: ゾーン origin からの相対名（例: `"@"`, `"www"`, `"mail.sub"`）。現在は「非空」のみをチェックしますが、DNS らしい値にしてください。
- `type`（string）: 対応 type のいずれか（後述）
- `ttl`（number）: `> 0` かつ `<= 2147483647`
- `value`（string）: `type` に依存（検証あり。後述）
- `id`（string, optional）: backend が保持する場合は backend 依存です。backend が ID を返さない場合、API は record CRUD 用にレコード内容から決定的な ID を返します。

#### レコード value の形式（検証ルール）

controller は `record.type` に応じて `record.value` を検証します（`pkg/model/validation.go` 参照）。

- `A`: IPv4（例: `"192.0.2.1"`）
- `AAAA`: IPv6（例: `"2001:db8::1"`）
- `CNAME`, `NS`, `PTR`: ドメイン名（例: `"target.example.com."`）
- `MX`: `"priority domain"`（例: `"10 mail.example.com."`）
- `SRV`: `"priority weight port target"`（例: `"10 5 443 svc.example.com."`）
- `TXT`: 空文字列を含む 0〜65279 bytes の任意文字列（例: `"v=spf1 -all"`）
- `CAA`: `"flags tag value"`（例: `"0 issue letsencrypt.org"`）

末尾ドットのないドメインターゲットは、既に zone origin で終わっている場合を除き、zone origin からの相対名として解釈されます。外部ターゲットを指定する場合は、`value` で末尾ドット付き FQDN を使ってください。

### Zones（Raw BIND モード）

- `POST /zones/raw`: BIND ゾーンファイルをアップロードしてゾーン作成

対応 Content-Type:
- `text/plain`: リクエストボディがゾーンファイル。ファイルに `$ORIGIN` が無い場合は `origin=<zone>` を query に指定します。
- `multipart/form-data`: `zonefile` フィールドとしてファイルをアップロード。origin はフォームフィールド `origin` で指定するか、`<filename>.zone` から推定される場合があります。

非対応/拒否される機能（`400`）:
- `$GENERATE` directive
- `$INCLUDE` directive（セキュリティ上の理由で既定無効）
- 未知の RR type（Raw アップロードにおける DNSSEC RR type も含む）

### Zone Artifacts（agent 向け）

- `GET /zones/:name/signed`: 署名済みゾーンファイル（BIND 形式）をダウンロード
  - レスポンスヘッダに `ETag`, `X-Zone-Serial`, `X-Zone-Hash`, 任意の `X-Zone-Signature`, 任意の `X-Zone-Signature-Key-ID`, `Content-Disposition` を含みます。
  - 署名サービスが利用できない場合、controller は未署名の生成ゾーンへフォールバックします。

### DNSSEC

- `GET /zones/:name/ds`（alias: `GET /zones/:name/dnssec/ds`）: DS レコード（plain text; 1 行 1 レコード）
  - 署名サービスが利用できない場合は `503`
  - レスポンスヘッダに `X-Zone-Name`, `X-Zone-Version` を含みます。

## 例（curl）

共通変数:

```bash
BASE="http://localhost:8080/api/v1"
API_KEY="your-api-key" # 認証を有効にしている場合のみ
AUTH=(-H "X-API-Key: ${API_KEY}")
```

ゾーン作成（JSON）:

```bash
curl -i -X POST "${BASE}/zones" \
  "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d '{
    "name":"example.com.",
    "soa":{"mname":"ns1.example.com.","rname":"admin.example.com.","refresh":3600,"retry":1800,"expire":604800,"minimum":86400},
    "records":[
      {"name":"@","type":"NS","ttl":3600,"value":"ns1.example.com."},
      {"name":"@","type":"A","ttl":300,"value":"192.0.2.1"}
    ]
  }'
```

ゾーン一覧:

```bash
curl -s "${BASE}/zones?limit=100&offset=0" "${AUTH[@]}"
```

楽観ロック付きの SOA メタデータ更新:

```bash
etag="$(curl -sI "${BASE}/zones/example.com." "${AUTH[@]}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X PUT "${BASE}/zones/example.com." \
  "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d '{
    "name":"example.com.",
    "soa":{"mname":"ns1.example.com.","rname":"admin.example.com.","serial":0,"refresh":3600,"retry":1800,"expire":604800,"minimum":86400}
  }'
```

レコード一覧:

```bash
curl -s "${BASE}/zones/example.com./records" "${AUTH[@]}"
```

レコード 1 件追加（例: `www A`）:

```bash
etag="$(curl -sI "${BASE}/zones/example.com." "${AUTH[@]}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X POST "${BASE}/zones/example.com./records" \
  "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d '{"name":"www","type":"A","ttl":300,"value":"192.0.2.2"}'
```

複数レコード変更を原子的に適用:

```bash
records_json="$(curl -s "${BASE}/zones/example.com./records" "${AUTH[@]}")"
root_id="$(printf '%s' "${records_json}" | jq -r '.records[] | select(.name=="@" and .type=="A") | .id')"
old_id="$(printf '%s' "${records_json}" | jq -r '.records[] | select(.name=="old" and .type=="A") | .id')"
etag="$(curl -sI "${BASE}/zones/example.com." "${AUTH[@]}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X POST "${BASE}/zones/example.com./records/batch" \
  "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d "{
    \"create\": [
      {\"name\":\"api\",\"type\":\"AAAA\",\"ttl\":300,\"value\":\"2001:db8::1\"}
    ],
    \"update\": [
      {\"id\":\"${root_id}\",\"name\":\"@\",\"type\":\"A\",\"ttl\":300,\"value\":\"192.0.2.9\"}
    ],
    \"delete\": [
      {\"id\":\"${old_id}\"}
    ]
  }"
```

レコード更新:

```bash
record_id="$(curl -s "${BASE}/zones/example.com./records" "${AUTH[@]}" | jq -r '.records[] | select(.name=="www" and .type=="A") | .id')"
etag="$(curl -sI "${BASE}/zones/example.com." "${AUTH[@]}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X PUT "${BASE}/zones/example.com./records/${record_id}" \
  "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -H "If-Match: ${etag}" \
  -d '{"name":"www","type":"A","ttl":300,"value":"192.0.2.3"}'
```

レコード削除:

```bash
record_id="$(curl -s "${BASE}/zones/example.com./records" "${AUTH[@]}" | jq -r '.records[] | select(.name=="www" and .type=="A") | .id')"
etag="$(curl -sI "${BASE}/zones/example.com." "${AUTH[@]}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

curl -i -X DELETE "${BASE}/zones/example.com./records/${record_id}" \
  "${AUTH[@]}" \
  -H "If-Match: ${etag}"
```

条件付きリクエストで署名済みゾーンを取得:

```bash
etag="$(curl -sI "${BASE}/zones/example.com./signed" "${AUTH[@]}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"
curl -i "${BASE}/zones/example.com./signed" "${AUTH[@]}" -H "If-None-Match: ${etag}"
```
