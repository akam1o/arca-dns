# arca-dns アップグレードガイド

[English](upgrade.md) | 日本語

複数のバージョンをまたぐ場合は、現在のバージョンより後の変更を古い順に確認してください。

[0.9.0](#090-への更新時の注意点) · [0.10.0](#0100-への更新時の注意点) · [0.11.0](#0110-への更新時の注意点) · [0.12.0](#0120-への更新時の注意点) · [1.0.0](#100-への更新時の注意点) · [1.0.1](#101-への更新時の注意点)

## 1.0.1 への更新時の注意点

Unbound キャッシュ構成の修正です。`unbound` を有効にしていない構成では変更不要です。

- 生成する stub-zone ファイルを専用ディレクトリへ移しました
  （`unbound.stub_zone.directory`、未指定時は `<unbound.config_path のディレクトリ>/arca-dns`、
  通常は `/etc/unbound/arca-dns`）。`unbound.conf`（または include 先）に次を追加します。
  ```conf
  include-toplevel: "/etc/unbound/arca-dns/*.conf"
  ```
  更新後、親ディレクトリに残った旧 `stub-zone-*.conf` は削除してください。
  agent は起動時に新しいディレクトリを自動作成しますが、Unbound サービスユーザーが
  読める必要があります。SELinux 環境では通常の Unbound 設定コンテキストを適用します
  （例: `restorecon -R /etc/unbound/arca-dns`）。
- `unbound.stub_zone.nsd_address` が loopback（既定 `127.0.0.1`）の場合は
  `unbound.conf` に `server.do-not-query-localhost: no` を設定してください。
  未設定だと Unbound がローカル stub 宛先への問い合わせを拒否します。
  `server.edns-buffer-size: 1232` も維持してください。agent は起動時に
  `unbound-checkconf -o` で実効値を検証し、不足・不一致時は明確なエラーで停止します。
- 生成するゾーン別ファイルに `local-zone: "<zone>" transparent`、
  `domain-insecure: "<zone>"`、`stub-prime: no` を追加しました。`.test` などの
  組み込み local-zone や未委任のローカルゾーンで NXDOMAIN/SERVFAIL にならず、
  RRSIG はクライアントへ返されます。詳細は
  [NSD + Unbound キャッシュ構成](deployment.ja.md#nsd--unbound-キャッシュ構成)を参照してください。

## 1.0.0 への更新時の注意点

BIRD サポートを廃止し、経路制御 backend は FRR のみになりました。

- Agent を更新する前に、[1.0 以前の BIRD 移行・切り戻しガイド](production-readiness.ja.md#10-以前の-bird-移行と切り戻し)に従って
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
  [DNSSEC ガイド](dnssec.ja.md)を参照してください。
- DNS クエリ負荷と署名済み更新反映時間の再現可能な計測ツールを
  [`deployments/loadtest`](../deployments/loadtest/README.ja.md) に追加しました。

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
  [HA ガイド](api.ja.md#controller-の高可用化)を参照してください。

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
  [`deployments/monitoring`](../deployments/monitoring/README.ja.md) に追加しました。
  Prometheus ルール、Grafana ダッシュボード、スクレイプ例があります。
- 経路状態を確認できない間、`/status` は `bgp_control_status: "unknown"` と
  `bgp_announced: null` を返し、`arca_dns_agent_bgp_routes_announced` は `-1` に
  なります。

## 0.9.0 への更新時の注意点

0.9.0 では新規導入の既定が FRRouting（FRR）になりました。経路制御は明示的に有効化します。
当時は既存の `bird.enabled: true` が BIRD を選択できましたが、BIRD は 1.0.0 で廃止されました。
1.0.0 への更新前に[1.0 以前の移行ガイド](production-readiness.ja.md#10-以前の-bird-移行と切り戻し)を参照してください。
Agent はデフォルト VRF の専用 `network` 文を実行時に操作します。起動設定に記述せず、
広告中の running-config を保存しないでください。
