# systemd ホストのローリング更新

[English](README.md) | 日本語

`site.yml` は `roles/arca_dns` を Controller 1 台、次にインベントリ順の Agent
各 1 台に適用します。失敗時は後続ホストへの展開を停止します。VM・ベアメタルともに
Controller と Agent は別ホストに配置します。Linux、ホスト鍵を確認済みの SSH、
Python 3、sudo、systemd、時刻同期、信頼できるパッケージリポジトリを準備します。
Debian は `python3-apt` と `xz-utils`、EL は `python3-dnf` と NSD・Unbound・BIRD
を提供するリポジトリ（必要に応じて EPEL）が必要です。Debian では依存パッケージが
不足している場合に APT の一覧を更新します。新たに導入する依存サービスはインストール中の
起動を抑止し、設定するまで自動起動も無効にします。既存のサービスは明示的に管理対象に
指定した場合だけ起動設定を変更します。ネットワーク、ファイアウォール、
外部 DB、TLS は別途構築します。

## 準備

1. `ansible-core` 2.19～2.21 を用意し、このディレクトリから実行します。
   `inventory.example.yml` をリポジトリ外にコピーし、アドレス、ユーザー、
   パッケージのパス、信頼できる配布元で確認した SHA-256（小文字）を指定します。
   ビルドごとに異なる版を付け、両バイナリが `check-config FILE` に対応したものを
   使用します。対象ホストでハッシュとパッケージ名を確認し、導入後に版とアーキテクチャを
   照合します。ローカル RPM の導入時は外部リポジトリを無効化し、固定したハッシュを
   使用します。依存パッケージは通常のリポジトリ検証で個別に導入します。
2. [Controller](../../configs/controller.example.yaml) と [Agent](../../configs/agent.example.yaml)
   の例を基に、プレースホルダーを置換してホスト別に完全な YAML を作成します。
   Agent ごとに専用 API キーを発行し、署名検証鍵を揃えます。`arca_config` は
   Ansible 実行元のファイルです。Ansible Vault で暗号化でき、認証情報をインベントリや
   Git に含める必要はありません。`arca_config_remote: true` の場合、すべての設定元に
   対象ホスト上の復号済みファイルを指定します。配置先とは別のパスにしてください。
   パッケージは常に実行元から転送します。
3. `arca_assignments` と `arca_maintenance` は設定例に対応する保存先を作成します。
   機能自体は YAML で有効化します。初回は Controller だけを導入し、ゾーンと
   [割り当て・メンテナンス指示](../../docs/api.ja.md#拠点別のゾーン割り当て)を初期化してから
   Agent を展開します。更新前にはバックアップを取ります。
4. NSD と BIRD の設定を管理する場合に限り、Agent に `arca_nsd_config` と
   `arca_bird_config` を必要に応じて指定します。構文検証後に対象サービスを起動します。
   NSD では `/var/lib/nsd/zones`、ローカルの `nsd-control`、および
   `include: "/etc/nsd/arca-dns-zones.conf"` を使用します。BIRD は広告対象の
   プロトコルを **起動時無効** にし、明示的な経路フィルターを設定してください。
   待受アドレスとピア設定を事前に確認します。Unbound は別途管理します。

## 実行

```sh
ansible-playbook -i inventory.example.yml site.yml --syntax-check
ansible-playbook -i /srv/arca/hosts.yml site.yml --ask-vault-pass --limit arca_controllers
# ここでゾーンと必要なポリシーを初期化
ansible-playbook -i /srv/arca/hosts.yml site.yml --ask-vault-pass --limit arca_agents
# ローリング更新・再実行
ansible-playbook -i /srv/arca/hosts.yml site.yml --ask-vault-pass
```

対象ホスト上の設定ファイルを使う場合は `--ask-vault-pass` を省略できます。
`arca_ready_url`（既定はループバックの 8080 / 9090 番）から `{"status":"ready"}`
が返るまで待ちます。Agent ではメトリクスを有効にしてください。プレフィックス単位の
BGP 制御では `arca_expected_prefixes` に広告を確認したい経路を指定します。
`/status` の認証が必要なら `arca_status_token` を暗号化した変数で渡します。
メンテナンスで撤回中の経路を指定すると確認は成功しません。`arca_verify_argv` には
UDP/TCP の DNS 応答や対向ルーターの受信経路を確認するコマンドを配列で指定できます。
対象ホストで root としてシェルを介さず実行し、終了コード 0 を要求します。引数と出力に
機密情報を含めないでください。`arca_retries` と `arca_delay`（秒）は復帰条件に合わせます。

パッケージ導入後に `check-config` で通常の読み込み・検証処理を実行します。
サービスは起動せず、実際の接続確認は起動後に行います。設定が不正なら既存ファイルを
維持します。失敗時は対象を確認して修正し、再実行します。パッケージの自動切り戻しや
経路の自動撤回は行いません。確認成功後にパッケージと設定の識別情報を root 専用の
`/var/cache/arca-dns-deploy` に保存します。初回適用とキャッシュ削除後には再起動が
発生します。再実行して全ホストで `changed=0` を確認してください。

## 検証

2026-12-24 に [Proxmox 検証環境](../lab/README.md) で ansible-core 2.21.7 を使い、
既存の Debian Controller、Debian 13・AlmaLinux 10.3 Agent を `0.8.3-next.8` に更新しました。
Agent では `arca_expected_prefixes: ["192.0.2.53/32"]` と
`arca_verify_argv: [/usr/local/sbin/arca-lab-check, online]` を指定しました。
NSD・BIRD 管理を含めて全 3 台で再実行時の変更は 0 件でした。ハッシュ不一致で
Controller から先に進まず、不正設定では Debian Agent の設定と PID を維持し、
期待経路がない場合は AlmaLinux の更新前に停止しました。

別途、[新規 VM 3 台への導入](../lab/README.md#clean-ansible-installation)で
Vault 暗号化済み設定の配布、通信断中の Agent の OS 再起動、再実行時の変更 0 件を
確認しました。物理機は未検証です。
