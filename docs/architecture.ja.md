# arca-dns アーキテクチャ

[English](architecture.md) | 日本語

## 概要

arca-dns は、BGP Anycast とコントロール/データプレーン分離アーキテクチャを採用した DNS システムです。高可用性・セキュリティ・運用容易性を重視して設計されています。

## システム構成

```
┌─────────────────────────────────────────────────────────────┐
│                     Control Plane                            │
│                                                               │
│  ┌──────────────────────────────────────────────────────┐   │
│  │          arca-dns-controller                          │   │
│  │                                                        │   │
│  │  ┌──────────┐  ┌──────────┐  ┌───────────────────┐  │   │
│  │  │ REST API │  │  DNSSEC   │  │ Backend Storage   │  │   │
│  │  │          │  │  Signing  │  │(SQLite/PG/MySQL/..)│  │   │
│  │  └────┬─────┘  └─────┬────┘  └─────────┬─────────┘  │   │
│  │       │              │                  │             │   │
│  │       └──────────────┴──────────────────┘             │   │
│  └──────────────────────────────────────────────────────┘   │
└────────────────────────────┬─────────────────────────────────┘
                             │ HTTPS + ETag
                             │ (Zone Sync)
        ┌────────────────────┴────────────────────┐
        │                                          │
┌───────▼──────────────────┐          ┌───────────▼─────────────┐
│   Data Plane (Site 1)    │          │  Data Plane (Site N)    │
│                           │          │                          │
│  arca-dns-agent           │          │  arca-dns-agent          │
│  ├─ Zone Sync             │          │  ├─ Zone Sync            │
│  ├─ NSD (Authoritative)   │          │  ├─ NSD (Authoritative)  │
│  ├─ Unbound (Recursive)   │          │  ├─ Unbound (Recursive)  │
│  ├─ FRR (BGP Control)    │          │  ├─ FRR (BGP Control)   │
│  └─ DNSTap Observability  │          │  └─ DNSTap Observability │
│           │               │          │           │              │
│           ▼               │          │           ▼              │
│    ┌──────────────┐       │          │    ┌──────────────┐     │
│    │ BGP Routers  │       │          │    │ BGP Routers  │     │
│    └──────────────┘       │          │    └──────────────┘     │
└───────────────────────────┘          └──────────────────────────┘
```

## コンポーネント内訳

### Control Plane: arca-dns-controller

**目的**: ゾーン管理の集中化、DNSSEC 署名、API サーバ。

**主要コンポーネント**:
1. **REST API**（`internal/controller/api/`）
   - ゾーン CRUD（JSON + Raw BIND）
   - 署名済みゾーンアーティファクト配布
   - DNSSEC 鍵管理エンドポイント
   - health/metrics エンドポイント

2. **DNSSEC 署名**（`pkg/dnssec/`）
   - 暗号化ストレージを伴う KSK/ZSK 管理
   - NSEC3 による自動署名
   - バックグラウンド再署名スケジューラ
   - 親ゾーン向け DS レコードのエクスポート

3. **Backend Storage**（`pkg/backend/`）
   - 差し替え可能なストレージ: SQLite（既定）/ PostgreSQL / MySQL / Git / etcd
   - capability ベースのインターフェイス（ZoneStore, TransactionalStore, RevisionStore, WatchableStore）
   - controller runtime では、より厳しい `ControllerStore` 契約（`ZoneStore` + optimistic conditional delete）を必須とする
   - トランザクション（SQLite, PostgreSQL, MySQL）、バージョニング（Git）、watch（etcd）
   - runtime controller 設定では file-backed SQLite を使い、`:memory:` は使い捨てのローカルテストや migrate helper に限定する

**データフロー**:
```
User → REST API → Validation → Backend Storage
                       ↓
                 DNSSEC Signing
                       ↓
              Artifact Generation
                       ↓
              Agent Distribution
```

### Data Plane: arca-dns-agent

**目的**: 自律的に DNS を提供し、ヘルス状態に基づいて BGP 経路を制御する。

**主要コンポーネント**:
1. **Zone Sync**（`internal/agent/sync/`）
   - controller からのゾーン同期（ETag / conditional GET）
   - チェックサム検証と整合性チェック
   - 原子的なファイル更新（tmp + rename）
   - バージョン履歴とロールバック支援

2. **プラグインインターフェイス**（`internal/agent/plugin/`）
   - `AuthoritativeServer`: 権威 DNS インターフェイス（NSD, Knot DNS）
   - `Resolver`: リカーシブ DNS インターフェイス（Unbound）
   - 無効時用の Noop 実装あり
   - DNS サーバー実装を agent コアを変更せずに差し替え可能

3. **NSD オーケストレーション**（`internal/agent/nsd/`）
   - 権威 DNS（NSD）の制御
   - ゾーンファイル配置と `nsd-control` による reload
   - `nsd-checkzone` を用いた事前検証
   - アダプタ経由で `AuthoritativeServer` プラグインインターフェイスを実装

4. **Unbound オーケストレーション**（`internal/agent/unbound/`）
   - キャッシュ用 recursive resolver（Unbound）の制御
   - ローカル NSD 向けゾーン別 stub-zone ファイルと、ゾーン変更時の設定検証・reload・キャッシュ flush
   - 起動時の実効 EDNS バッファサイズ（1232）と loopback 宛先許可の検証
   - アダプタ経由で `Resolver` プラグインインターフェイスを実装

5. **FRR BGP 制御**（`internal/agent/frr/`、`internal/agent/routing/`）
   - FRR の `network` statement によるヘルス連動の経路 announce/withdraw
   - debounce を備えた状態機械（フラップ抑止）
   - 段階的劣化（レイテンシ悪化 vs ハード障害）

6. **DNSTap 可観測性**（`internal/agent/dnstap/`）
   - Unix socket 経由のバイナリクエリログ
   - Prometheus メトリクスの export
   - サンプリングログ（レート設定可能）
   - type/rcode/transport 別の集計

**データフロー**:
```
Controller → Zone Sync → File Manager → NSD/Unbound
                                            ↓
                              Health Checker (5 layers)
                                            ↓
                              Health Engine → State Machine
                                            ↓
                              Route Manager → FRR
                                            ↓
                              BGP Route Announcement
```

## 主要な設計判断

### 1. Control/Data Plane の分離

**狙い**:
- controller は単一インスタンスでも成立（運用がシンプル）
- agent は自律（controller 障害でも動作継続）
- 水平スケール（agent を足すだけで拡張）

**トレードオフ**:
- ゾーン更新は即時反映ではない（ポーリング）
- agent 側がやや複雑（自律性のため）
- ✅ 結果として信頼性と運用容易性が高い

### 2. DNSSEC 署名の集中化

**狙い**:
- agent が署名鍵へアクセスしない（セキュリティ）
- 全 Anycast site で一貫した署名
- 鍵ローテーションが一箇所で完結

**トレードオフ**:
- 配布前に controller が署名する必要
- site ごとの署名はできない（Anycast では通常不要）
- ✅ セキュリティと一貫性が高い

### 3. ETag によるポーリング同期

**狙い**:
- 常時接続を不要にする（ネットワークが簡単）
- HTTP キャッシュセマンティクス（304 Not Modified）
- agent が同期タイミングを制御（push の予期せぬ更新がない）

**トレードオフ**:
- 即時反映ではない（既定 30s）
- HTTP リクエスト数が増える（大半は 304）
- ✅ シンプルで帯域効率が良い

### 4. EDNS バッファ 1232

**狙い**:
- UDP フラグメントを抑止
- ECMP 安全（フラグメントが別経路に分散しうる）
- RFC 8899 推奨

**実装**: Unbound 設定で強制し、ヘルスチェックでも検証します。

### 5. ヘルスに基づく BGP 制御

**狙い**:
- 「壊れた DNS」は「DNS が無い」より悪い（速やかに withdraw）
- 段階的劣化（レイテンシ悪化 vs 全断）
- 部分障害が利用者影響に波及するのを防ぐ

**状態機械**:
```
Healthy → [3 failures] → Unhealthy (routes withdrawn)
Unhealthy → [3 successes] → Recovering → [30s + 3 more] → Healthy
Degraded: High latency but functional (routes stay up)
```

## データモデル

### Zone 構造
```go
type Zone struct {
    Name        string          // example.com.
    Version     string          // v01ARZ3NDEKTSV4RRFFQ69G5FAV
    SOA         SOARecord
    Records     []Record        // A, AAAA, MX, TXT, etc.
    DNSSEC      DNSSECConfig    // KSK/ZSK IDs, NSEC3 params
    UpdatedAt   time.Time
}
```

### バージョンシステム
- Version（ETag）: `v{ULID}`（controller 発行）
- Hash: SHA256（正規化ゾーン内容）の先頭 8 文字。`X-Zone-Hash` として公開
- 用途: ETag、conditional GET、アーティファクトファイル名、ロールバック

### アーティファクト構成
```
/var/lib/arca-dns/artifacts/
├── example.com/
│   ├── v01ARZ3NDEKTSV4RRFFQ69G5FAV.zone.signed  # BIND format
│   ├── v01ARZ3NDEKTSV4RRFFQ69G5FAV.json         # Metadata (optional)
│   └── latest -> v01ARZ3NDEKTSV4RRFFQ69G5FAV.zone.signed
```

## セキュリティモデル

### Controller のセキュリティ
1. **API 認証**: API キー
2. **レート制限**: クライアント単位（read/write 別）
3. **入力バリデーション**: サイズ制限、形式チェック
4. **監査ログ**: すべての API リクエストに request ID を付けて記録
5. **DNSSEC 鍵**: at-rest 暗号化（AES-256-GCM）

### Agent のセキュリティ
1. **TLS**: controller への mTLS（任意。通常は reverse proxy / ingress 側で終端）
2. **最小権限**: 読み取り中心の API アクセス
3. **ファイル権限**: ゾーンファイルに対する厳格な権限
4. **鍵の分離**: 署名鍵は controller から出ない

### ネットワークセキュリティ
1. **Anycast**: 複数 site による耐障害・DDoS 緩和
2. **BGP セキュリティ**: フィルタリング、prefix 検証
3. **DNS セキュリティ**: DNSSEC、クエリレート制限、EDNS 制限

## 可観測性

### メトリクス（Prometheus）
**Controller**:
- API レート/レイテンシ
- ゾーン数、更新頻度
- backend 操作
- DNSSEC 署名操作

**Agent**:
- ゾーン同期状態、staleness
- ヘルスチェック結果（5 レイヤ）
- BGP ルート状態
- DNS クエリメトリクス（DNSTap）

### ログ（構造化）
**Controller**:
- API 監査ログ
- ゾーン更新
- DNSSEC 操作
- backend エラー

**Agent**:
- ゾーン同期イベント
- ヘルス状態遷移
- BGP ルート変更
- DNS クエリ（サンプリング）

### トレーシング（任意）
- OpenTelemetry
- request ID 伝播
- コンポーネント間相関

## 運用ワークフロー

### ゾーン更新フロー
```
1. ユーザが API でゾーン作成/更新
2. controller が検証して保存
3. controller が DNSSEC 署名
4. controller が署名済みアーティファクトを生成
5. agent がポーリング（既定 30s）
6. ETag 変更時のみ取得
7. agent がチェックサムを検証
8. agent が原子的にゾーンを書き込み
9. agent が NSD を reload
10. agent がヘルス検証
11. healthy なら BGP 経路は維持
```

### 障害シナリオ

**コントローラ障害・ネットワーク分断**:

既定では `sync.max_staleness`（5 分）を超えると経路制御用のヘルスチェックが失敗します。
経路撤回後もローカルの DNS サービスは応答できます。より長い通信断を許容する場合は、
まず 1 拠点で `sync.max_offline_duration` を `max_staleness` より長く設定します。

```yaml
sync:
  max_staleness: 5m
  max_offline_duration: 1h
```

どちらも最後に全体の同期が成功した時点から計測します。5 分を超えると同期チェックは
失敗し、`/ready` は 503 を返します。同期遅延だけでは、1 時間の上限または最も早い
RRSIG の有効期限のうち、先に到達する時点まで経路撤回の判定に入りません。
通常のチェック間隔と撤回しきい値は引き続き適用されます。ローカル DNS の障害は
経路撤回の判定対象です。再起動後は 1 ゾーン以上を含む同期の成功、または
[オフライン復旧](operations.ja.md#オフライン再起動)の検証成功が必要です。

ゾーン適用後の処理に失敗した場合、旧ファイルの復元とサービスの再読み込みに成功し、
復元を確認できた場合に限り経路広告を継続できます。復元時に、ファイルの SHA-256 が
前回の適用成功時の値と一致すること、NSD に直接問い合わせた権威応答の SOA シリアルが
旧版と一致することを確認します。失敗した全ゾーンで両方の確認が必要です。
新旧のシリアルが同じ場合は配信中の版を区別できないため、経路撤回の判定対象です。
復元や単一ゾーンの同期ではオフライン期限を延長しません。同期チェックと `/ready` は
引き続き更新失敗を報告します。

この設定を有効にすると、変更されたゾーンを適用前に解析し、期限切れの RRSIG や
構文エラーを検出した更新を拒否します。既定では全ゾーンで経路判定を共有し、同じレコードに
複数の署名がある場合も最も早い期限を使います。未署名ゾーンは時間上限のみを使います。
ここでは署名の期限を確認し、DNSSEC の信頼の連鎖の検証は行いません。
既定の動作に戻すには `0s` を指定するか設定を省略します。

**Anycast プレフィックスごとの判定**:

`routing.prefix_policies` では BGP セッションを維持し、プレフィックスごとに専用の
FRR `network` statement と独立した障害・復旧カウンターを使います。起動時に対象経路を
撤回し、全体同期またはオフライン復旧の成功を待ちます。その後は必須ゾーンごとに、
定期同期で最後に確認できた時点からのオフライン上限と RRSIG の期限を判定します。
ゾーンの欠落、復元未確認の同期失敗、期限切れはそのゾーンを必須とする経路だけに、
共通の DNS 応答確認の失敗は全経路に影響します。
[設定と移行手順](operations.ja.md#プレフィックス単位の経路制御)を参照してください。

**NSD クラッシュ**:
- ヘルスチェックが検知
- 連続 3 回失敗で状態遷移
- BGP 経路を withdraw
- NSD 復旧時に自動回復

**DNSSEC 鍵ローテーション**:
- 新しい KSK/ZSK を生成
- DNSKEY（旧+新）を公開
- TTL + 伝播を待つ
- 親ゾーンの DS を更新
- 旧鍵を削除

## 性能特性

### Controller
- **API レイテンシ**: ゾーン CRUD で p95 < 50ms
- **署名レイテンシ**: ゾーンあたり ~100ms（ECDSA P-256）
- **スループット**: 1000+ ゾーン（backend 依存）
- **backend**: SQLite（1k+ ゾーン）、PostgreSQL（10k+）、MySQL（10k+）、Git（100s）、etcd（1k+）

### Agent
- **同期レイテンシ**: 既定 30s（設定可能）
- **reload**: NSD < 1s、Unbound < 2s
- **BGP 収束**: debounce 30s + ネットワーク伝播
- **処理能力**: agent あたり 50k+ QPS（NSD 依存）

### スケーリング
- **水平**: agent を追加（controller 変更不要）
- **地理分散**: agent をグローバルに配置（anycast）
- **backend**: SQLite が既定。PostgreSQL/MySQL は 10k+、Git は <100 目安

## 技術スタック

**言語**: Go（必要なバージョンは [go.mod](../go.mod) を参照）

**Dependencies**:
- `miekg/dns`: DNS プロトコルライブラリ
- `gin-gonic/gin`: HTTP framework
- `modernc.org/sqlite`: SQLite backend（pure Go、CGO 不要）
- `github.com/lib/pq`: PostgreSQL backend
- `go-git/go-git`: Git backend
- `go.etcd.io/etcd/client/v3`: etcd backend
- `go.uber.org/zap`: 構造化ロギング
- `github.com/dnstap/golang-dnstap`: DNSTap プロトコル

**External Services**:
- NSD（権威 DNS）
- Unbound（recursive DNS）
- FRR（BGP daemon）
- Prometheus（metrics）
- SQLite / PostgreSQL / MySQL / etcd / Git（storage）

## 今後の拡張

1. **Push 型同期**: WebSocket / gRPC streaming
2. **Multi-controller**: etcd 協調による active-active
3. **DNS-over-HTTPS/TLS**: DoH/DoT
4. **高度な RBAC**: ゾーン単位の権限
5. **Geo-steering**: クライアント地域に応じた応答
6. **クエリアナリティクス**: 異常検知など
