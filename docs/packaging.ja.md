# Packaging（DEB/RPM）

[English](packaging.md) | 日本語

arca-dns は以下向けに DEB / RPM パッケージをビルドできます。
- EL9（RPM）
- Debian（DEB）
- Ubuntu（DEB）

このリポジトリは **GoReleaser + nfpm** を用いて、Linux `amd64` / `arm64` 向けのパッケージを生成します。

## 前提条件

Debian 13 と AlmaLinux 10.3 での検証手順は
[オフライン再起動の検証環境](../deployments/lab/README.md)を参照してください。
同居構成では root で動くエージェントがコントローラの DB・鍵・配布ファイルの
所有者を変更しないよう、共有ディレクトリは同梱の tmpfiles で作成します。

更新前に `/etc/arca-dns` と永続データをバックアップします。Debian では
`dpkg --force-confold -i ./package.deb` で編集済み設定を保持できます。
`config|noreplace` を指定した RPM では編集済み YAML を保持し、新しい既定値は
`.rpmnew` に保存される場合があります。旧版からの移行時は `.rpmsave` も確認し、
ローカルで差分を確認してからサービスを再起動し、署名済みゾーンの取得を確認します。

- Go ツールチェーン
- ローカルに GoReleaser をインストール
  - https://goreleaser.com/install/

## ローカルでパッケージをビルド

リポジトリのルートから実行します。

```bash
goreleaser release --snapshot --clean
```

成果物は `dist/` 配下に出力されます。
- `*.deb`
- `*.rpm`

## インストールされるファイル

- バイナリ:
  - `/usr/bin/arca-dns-controller`
  - `/usr/bin/arca-dns-agent`
- 設定:
  - `/etc/arca-dns/controller.yaml`
  - `/etc/arca-dns/agent.yaml`
- systemd ユニット:
  - `/usr/lib/systemd/system/arca-dns-controller.service`
  - `/usr/lib/systemd/system/arca-dns-agent.service`
- tmpfiles による state/log ディレクトリ:
  - `/var/lib/arca-dns/{keys,artifacts}`
  - `/var/log/arca-dns`

## 実行時依存（ランタイム）

agent ノードでは、ホスト側に以下がインストールされている想定です。

- Debian/Ubuntu（DEB）: `bird2`, `nsd`, `unbound`
- EL9（RPM）: `bird`, `nsd`, `unbound`

## サービスを有効化

```bash
sudo systemctl enable --now arca-dns-controller
sudo systemctl enable --now arca-dns-agent
```

