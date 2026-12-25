# DNSSEC 鍵管理ガイド

[English](dnssec.md) | 日本語

このドキュメントは、arca-dns の DNSSEC 鍵を管理する方法（鍵生成、ローテーション、バックアップ/復旧）を説明します。

## 目次

- [概要](#概要)
- [マスターキー管理](#マスターキー管理)
- [ゾーン鍵の生成](#ゾーン鍵の生成)
- [DS レコードのエクスポート](#ds-レコードのエクスポート)
- [鍵ローテーション](#鍵ローテーション)
- [バックアップと復旧](#バックアップと復旧)
- [セキュリティ考慮事項](#セキュリティ考慮事項)
- [トラブルシューティング](#トラブルシューティング)

## 概要

arca-dns は controller による中央署名方式で DNSSEC を実装しています。

- **KSK（Key Signing Key）**: DNSKEY RRset を署名
- **ZSK（Zone Signing Key）**: ゾーン内のその他 RRset を署名
- **アルゴリズム**: 既定は ECDSA-P256-SHA256（algorithm 13）。RSA-SHA256（algorithm 8）もサポート
- **マスターキー**: at-rest の秘密鍵暗号化に使う AES-256 キー

すべての秘密鍵は AES-256-GCM で暗号化され、AAD（Authenticated Additional Data）によりメタデータ改ざんを検出します。

## マスターキー管理

### 本番環境

本番では、環境変数でマスターキーを渡すことを推奨します。

```bash
# Generate a random 32-byte master key
python3 -c "import os, base64; print(base64.b64encode(os.urandom(32)).decode())"
# Output: e.g., Q0TV7fRu9QMZKg810KOiokVTJrJDSVPqgaOBxHKNX5U=

# Set environment variable
export ARCA_DNS_DNSSEC_MASTER_KEY_B64="Q0TV7fRu9QMZKg810KOiokVTJrJDSVPqgaOBxHKNX5U="
```

マスターキーは安全に保管してください。
- **Kubernetes**: Secret に保存し Pod spec から参照
- **Systemd**: 権限を絞った `EnvironmentFile=` を利用
- **Docker**: `-e` や Docker secrets で渡す
- **Vault/KMS**: 将来的な拡張（M7+）

### 開発環境

開発用途では、初回起動時に controller がマスターキーを自動生成できます。

```yaml
# config.yaml
dnssec:
  enabled: true
  key_directory: /tmp/arca-dns-keys
```

マスターキーは `/tmp/arca-dns-keys/_masterkey` に 0600 権限で保存されます。

**⚠️ 注意**: 自動生成は本番では推奨しません。

### マスターキーの優先順位

controller は次の優先順位でマスターキーを読み込みます。

1. **環境変数**: `ARCA_DNS_DNSSEC_MASTER_KEY_B64`
2. **ファイル**: `{key_directory}/_masterkey`
3. **自動生成**: `AllowAutoGenerate` が true の場合のみ（dev mode）

## ゾーン鍵の生成

### 自動生成

API でゾーンを作成/更新すると、controller は署名前に KSK/ZSK が存在することを保証し、必要に応じて生成します。

### 手動生成

ゾーンの鍵を事前生成する例です。

```go
package main

import (
	"fmt"
	"os"
	"github.com/akam1o/arca-dns/pkg/dnssec"
)

func main() {
	// Load master key
	masterKeyB64, _ := os.ReadFile("/var/lib/arca-dns/keys/_masterkey")
	masterKey, _ := dnssec.ParseMasterKeyB64(string(masterKeyB64))

	// Create key manager
	km, _ := dnssec.NewKeyManager(dnssec.KeyManagerOptions{
		KeyDirectory: "/var/lib/arca-dns/keys",
		MasterKey:    masterKey,
		Algorithm:    13, // ECDSA-P256
	})

	// Generate keys for zone
	ksk, zsk, err := km.EnsureZoneKeys("example.com")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Generated KSK: key tag %d\n", ksk.ID.KeyTag)
	fmt.Printf("Generated ZSK: key tag %d\n", zsk.ID.KeyTag)
}
```

### 鍵の保存形式

鍵はゾーンごとのディレクトリに保存されます。

```
{key_directory}/
└── example.com/
    ├── active.json                        # Current active key tags
    ├── Kexample.com.+013+12345.key        # KSK public key (BIND format)
    ├── Kexample.com.+013+12345.private.enc # KSK private key (encrypted)
    ├── Kexample.com.+013+54321.key        # ZSK public key (BIND format)
    └── Kexample.com.+013+54321.private.enc # ZSK private key (encrypted)
```

**ファイル権限**:
- 公開鍵（`.key`）: 0644
- 秘密鍵（`.private.enc`）: 0600
- ディレクトリ: 0700
- マスターキー: 0600

## DS レコードのエクスポート

KSK 生成後、DNSSEC のチェーンを確立するため、親ゾーンに DS レコードを登録する必要があります。

### DS レコードの出力

```bash
# Export in BIND format (default)
arca-dns-controller dnssec export-ds example.com

# Export in JSON format
arca-dns-controller dnssec export-ds example.com --format json

# Use SHA-384 digest (default is SHA-256)
arca-dns-controller dnssec export-ds example.com --digest 4

# Use custom config file
arca-dns-controller dnssec export-ds example.com --config /etc/arca-dns/controller.yaml
```

### 出力例

**BIND format**:
```
example.com. 3600 IN DS 12345 13 2 A1B2C3D4E5F6...
```

**JSON format**:
```json
{
  "name": "example.com.",
  "ttl": 3600,
  "class": "IN",
  "type": "DS",
  "key_tag": 12345,
  "algorithm": 13,
  "digest_type": 2,
  "digest": "A1B2C3D4E5F6..."
}
```

### 親ゾーンへ登録

1. 上記の方法で DS レコードを出力する
2. レジストラまたは親ゾーン運用者へ DS を提出する
3. 親ゾーンが DS を公開するのを待つ
4. DNSSEC チェーンを検証する: `dig +dnssec example.com SOA`

## 鍵ローテーション

DNSSEC 鍵のローテーションは、セキュリティ上のベストプラクティスとして定期的に実施するべきです。
controller はスケジュールされたロールオーバーを、二重署名と永続状態付きで実行します。
controller が再起動・フェイルオーバーしても、処理途中で active key が切り替わらず、
保存済みの状態から再開します。

### スケジュールされたロールオーバー

controller 設定でロールオーバーを有効にします。

```yaml
dnssec:
  scheduler_enabled: true
  scheduler_check_interval: "1h"
  rollover_enabled: true
  rollover_publish_wait: "24h"   # 新しい鍵を公開してからの待ち時間
  rollover_retire_wait: "48h"    # activate / DS 確認後の二重署名期間
  zsk_rollover_interval: "2160h" # 90 日。0 でスケジュール ZSK ロールオーバーを無効化
  ksk_rollover_interval: "8760h" # 365 日。0 でスケジュール KSK ロールオーバーを無効化
```

ロールオーバー処理は leader に選出された controller の scheduler だけで実行されます。
状態はゾーンごとに `{key_directory}/<zone>/rollover.json` へ保存され、ロールオーバー中は
zone 署名の鍵セットに公開中の全鍵が含まれます。

**ZSK ロールオーバーのフェーズ**:

1. `pre_publish`: 新しい ZSK を生成し、DNSKEY RRset に公開して、全署名を旧 ZSK と
   新 ZSK の両方で行います。ゾーンは再署名されます。
2. `activate`: `rollover_publish_wait` 経過後、`active.json` で新しい ZSK を active に
   します。移行中は両方の ZSK で署名を続けます。
3. 完了: `rollover_retire_wait` 経過後、新 ZSK だけを公開し、ゾーンを再署名して
   旧鍵ファイルを削除します。

**KSK ロールオーバーのフェーズ**:

1. `pre_publish`: 新しい KSK を生成し、両方の KSK を DNSKEY RRset に公開して
   DNSKEY RRset の署名に使います。ゾーンは再署名されます。
2. `await_ds`: `rollover_publish_wait` 経過後、運用者が親ゾーンへ新 DS を公開して
   確認するまで停止します。
3. `double_sign`: `dnssec rollover confirm-ds` 後も両方の KSK で署名を続けます。
   `rollover_retire_wait` 経過後、新 KSK だけを公開し、ゾーンを再署名して
   旧鍵ファイルを削除します。

`await_ds` 中に新しい KSK の DS を出力します。

```bash
arca-dns-controller dnssec rollover status --zone example.com.
arca-dns-controller dnssec export-ds --zone example.com. --key-tag <new-tag> > new-ds.txt
```

親ゾーンが新 DS を公開し（旧 DS もまだ存在する状態で）、ロールオーバーを確認・完了します。

```bash
arca-dns-controller dnssec rollover confirm-ds --zone example.com.
```

`dnssec rollover status`、`start --role ksk|zsk`、`confirm-ds`、`complete` は
共有鍵ディレクトリを読み書きします。同じ鍵ディレクトリをマウントした任意の controller
から実行できます。`start` はスケジュール外のロールオーバーを開始する場合にのみ使い、
署名とフェーズ遷移は leader scheduler が行います。

controller が状態変更を保存した後、ゾーンの再署名前に停止した場合、
`rollover.json` の `needs_resign: true` が残ります。次回 scheduler 実行時に、
現在公開中の鍵セットでゾーンを再署名してフラグを解除してから状態機械を進めます。
状態と鍵操作は共有鍵ディレクトリのロックで保護されるため、2 台の controller が
同じロールオーバーを二重に進めることはありません。

親 DS から DNSKEY RRset、全署名 RRset までの信頼の連鎖を検証します。

```bash
curl -sS -H "X-API-Key: $API_KEY" \
  "https://controller/api/v1/zones/example.com./signed" > example.com.signed
arca-dns-controller dnssec verify-zone \
  --zone example.com. --signed-file example.com.signed --ds-file new-ds.txt
```

検証器は、指定した DS のいずれかが DNSKEY と一致すること、DNSKEY RRset がその
DS に紐づく KSK で署名されていること、全 RRset が公開鍵による有効な RRSIG を持つ
ことを確認します。KSK ロールオーバー中で両方の KSK を含む署名済みゾーンは旧 DS でも
新 DS でも検証に成功し、完了後は新 DS でのみ成功します。

### KSK ローテーション（緊急時手順）

⚠️ **重要**: KSK ローテーションは親ゾーンとの調整が必要です。
通常は上記のスケジュールされたロールオーバーを使ってください。scheduler を待てず
即時にローテーションする必要がある場合に限り、即時ローテーション CLI を使えます。
ただし新しい鍵を即 active にし、両方の鍵セットを公開する段階を経ません。

1. **制御された maintenance window に入る**（Day 0 前）
   - DNSSEC scheduler を無効化するか、再署名可能な controller instance を停止する。
   - 対象ゾーンの zone/record 書き込みを止める。
   - 既存の signed artifact は維持し、DS 公開待ちの間は artifact storage を削除しない。

2. **新しい鍵ペアを生成して active にする**（Day 0）
   ```bash
   arca-dns-controller dnssec generate-keys --zone example.com. --rotate --activate-now
   ```

3. **新しい DS レコードを出力**
   ```bash
   arca-dns-controller dnssec export-ds --zone example.com. > new-ds.txt
   ```

4. **親ゾーンへ新 DS を提出**（Day 0）
   - レジストラへ提出し、両方が有効な間は旧 DS も維持する。

5. **親ゾーンの伝播を待つ**（Day 0 + parent TTL）
   - `dig +dnssec example.com DS` で検証する。

6. **active key で再署名を発生させる**
   ```bash
   BASE="https://controller/api/v1"
   API_KEY="your-api-key"

   zone_json="$(curl -s "${BASE}/zones/example.com." -H "X-API-Key: ${API_KEY}")"
   etag="$(curl -sI "${BASE}/zones/example.com." -H "X-API-Key: ${API_KEY}" | awk -F': ' 'tolower($1)=="etag"{print $2}' | tr -d '\r')"

   printf '%s' "${zone_json}" | jq '{name: .name, soa: .soa}' |
     curl -X PUT "${BASE}/zones/example.com." \
       -H "X-API-Key: ${API_KEY}" \
       -H "Content-Type: application/json" \
       -H "If-Match: ${etag}" \
       --data-binary @-
   ```
   `PUT /zones/:name` は records を保持します。ここでは、すでに rotate 済みの鍵で再署名するために zone version を進める目的で使います。

7. **親ゾーンから旧 DS を削除**（Day 0 + 3× parent TTL）
   - 旧署名の期限切れ後、inactive な鍵ファイルを削除します。
     ```bash
     arca-dns-controller dnssec remove-old-keys --zone example.com.
     ```

### ZSK ローテーション（緊急時手順）

ZSK ローテーションは親ゾーンとの調整が不要です。通常はスケジュールされた
ロールオーバーを使います。即時 CLI の `--rotate --activate-now` は KSK と ZSK を
同時に rotate します。

1. **新しい鍵を生成して active にする**
   ```bash
   arca-dns-controller dnssec generate-keys --zone example.com. --rotate --activate-now
   ```

2. **再署名を発生させる** - 上記の `PUT /zones/:name` を使います。

3. **旧署名の期限切れを待つ**（Day 0 + 2× max TTL）

4. **inactive な鍵ファイルを削除**
   ```bash
   arca-dns-controller dnssec remove-old-keys --zone example.com.
   ```

## バックアップと復旧

### バックアップ手順

**バックアップ対象（重要）**:
1. マスターキー: `{key_directory}/_masterkey`
2. 全ゾーンの鍵ファイル: `{key_directory}/*/*.key` と `{key_directory}/*/*.private.enc`
3. active 鍵の追跡: `{key_directory}/*/active.json`
4. ロールオーバー状態: `{key_directory}/*/rollover.json`（進行中のロールオーバーと `needs_resign` 復旧状態を保持）

**バックアップスクリプト例**:
```bash
#!/bin/bash
KEY_DIR="/var/lib/arca-dns/keys"
BACKUP_DIR="/backup/arca-dns-keys-$(date +%Y%m%d-%H%M%S)"

mkdir -p "$BACKUP_DIR"
cp -r "$KEY_DIR" "$BACKUP_DIR/"
chmod 700 "$BACKUP_DIR"

# Encrypt backup (recommended)
tar czf - "$BACKUP_DIR" | \
  openssl enc -aes-256-cbc -salt -pbkdf2 -out "$BACKUP_DIR.tar.gz.enc"

# Securely delete unencrypted backup
rm -rf "$BACKUP_DIR"
```

**バックアップ頻度**:
- マスターキー: 生成直後に確実に保存し、その後は月次
- ゾーン鍵: 鍵生成/ローテーションごと
- フルバックアップ: 日次

### 復旧手順

**シナリオ 1: 鍵ファイルを失ったがバックアップがある**

1. controller を停止
2. バックアップから鍵ファイルを復元
3. ファイル権限を確認（秘密鍵 0600、ディレクトリ 0700）
4. controller を起動
5. DNSSEC 署名を検証: `dig +dnssec example.com SOA`

**シナリオ 2: マスターキーを失ったがバックアップがある**

1. controller を停止
2. `_masterkey` を 0600 で復元
3. 環境変数方式なら env を設定
4. controller を起動

**シナリオ 3: 鍵の完全喪失**

マスターキーとすべてのバックアップを失うと:

1. 新しいマスターキーを生成
2. 全ゾーンの KSK/ZSK を新規生成
3. 全ゾーンの DS レコードを新規出力
4. 親ゾーンへ新 DS を提出
5. **⚠️ 親ゾーンが新 DS を公開するまで DNSSEC は破綻します**

## セキュリティ考慮事項

### 暗号化

- 秘密鍵は **AES-256-GCM** で暗号化
- AAD により zone/algorithm/key_tag/role の改ざんを検出
- nonce 長を検証し、panic を誘発する入力を排除
- すべての書き込みは原子的（tmp + rename）で破損を防止

### 鍵保管

- マスターキー: 秘密情報。バージョン管理にコミットしない
- 秘密鍵: at-rest 暗号化 + 厳格な権限
- 公開鍵: 共有可能（DNS 応答に含まれる）

### アクセス制御

- 鍵ディレクトリへのアクセスを制限（chmod 700）
- マスターキーは controller プロセス以外に読ませない
- dev/staging/prod で別マスターキーを使う

### 監視

以下を監視してください。
- マスターキー読み込み失敗
- 鍵の復号失敗
- 鍵ファイル欠損
- 権限エラー

## トラブルシューティング

### "Master key not found"

**原因**: 環境変数/ファイルにマスターキーが無く、自動生成も無効。

**対処**:
```bash
# Option 1: Set environment variable
export ARCA_DNS_DNSSEC_MASTER_KEY_B64="<your-key-here>"

# Option 2: Create master key file
python3 -c "import os, base64; print(base64.b64encode(os.urandom(32)).decode())" \
  > /var/lib/arca-dns/keys/_masterkey
chmod 600 /var/lib/arca-dns/keys/_masterkey
```

### "Decryption failed"

**原因**: マスターキー違い、または鍵ファイル破損。

**対処**:
1. マスターキーが正しいか確認
2. ファイル整合性を確認
3. 破損しているならバックアップから復元

### "Invalid nonce length"

**原因**: 暗号化済み鍵ファイルの破損。

**対処**:
1. バックアップから復元
2. バックアップが無ければ鍵を再生成し、親ゾーンの DS を更新

### Permission Errors

**原因**: ファイル権限が不正。

**対処**:
```bash
# Fix permissions
chmod 700 /var/lib/arca-dns/keys
chmod 700 /var/lib/arca-dns/keys/*
chmod 644 /var/lib/arca-dns/keys/*/*.key
chmod 600 /var/lib/arca-dns/keys/*/*.private.enc
chmod 600 /var/lib/arca-dns/keys/_masterkey
```

### DNSSEC Validation Failures

**症状**: `dig +dnssec` が SERVFAIL や BOGUS になる。

**調査手順**:
1. 親ゾーンに DS が公開されているか: `dig example.com DS`
2. DNSKEY を確認: `dig example.com DNSKEY +dnssec`
3. RRSIG を確認: `dig example.com SOA +dnssec`
4. チェーン検証: `delv example.com SOA`

## 追加リソース

- [RFC 4033](https://tools.ietf.org/html/rfc4033) - DNS Security Introduction
- [RFC 4034](https://tools.ietf.org/html/rfc4034) - Resource Records for DNSSEC
- [RFC 4035](https://tools.ietf.org/html/rfc4035) - Protocol Modifications for DNSSEC
- [RFC 5155](https://tools.ietf.org/html/rfc5155) - DNS Security (DNSSEC) Hashed Authenticated Denial of Existence
- [RFC 6781](https://tools.ietf.org/html/rfc6781) - DNSSEC Operational Practices

---

**Version**: M4.1  
**Last Updated**: 2025-12-28
