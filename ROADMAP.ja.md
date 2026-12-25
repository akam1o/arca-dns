# arca-dns ロードマップ

[English](ROADMAP.md) | 日本語

**ゾーンは中央で管理し、DNS は各拠点で自律的に配信します。**
コントローラはゾーン管理、DNSSEC 署名、成果物の配布を担います。同期には各拠点から
コントローラへの HTTPS 接続を使います。通信断の間も、各拠点はローカル DNS の
応答と検証済みデータの有効性に基づいて経路広告の継続を判断します。

## [v1.0.0](https://github.com/akam1o/arca-dns/releases/tag/v1.0.0) で提供済みの機能

- **BIRD の廃止と FRR 専用化：** 非推奨だった BIRD backend を削除しました。
  Agent は旧 `bird` 設定を拒否し、パッケージは FRR に依存します。`guard-routes`、
  Ansible、Kubernetes manifest も FRR のみに対応し、`bird_config` ステータスと
  BIRD 設定メトリクスを削除しました。
  [更新時の注意点](docs/upgrade.ja.md#100-への更新時の注意点)と
  [1.0 以前の移行・切り戻しガイド](docs/production-readiness.ja.md#10-以前の-bird-移行と切り戻し)を参照してください。
- **FRR 障害検証：** Debian 13（FRR 10.3）と AlmaLinux 10.3（FRR 10.6.1、
  SELinux enforcing）で `bgpd`・`bfdd`・`zebra` の個別 SIGKILL 復旧を確認し、
  receiver の IPv4/IPv6 経路撤回とローカル DNS の継続を検証しました。
- **本番運用マトリクスと移行手順：** 対応 OS・経路制御デーモン・導入方式の
  マトリクス、検証済みの BIRD→FRR 移行・切り戻し手順、オフライン再起動・破損
  チェックポイント復旧、Ansible 再実行時の変更 0 件、物理ハードウェア向けの
  推奨受入チェックリストを
  [本番運用に向けた整備と経路制御の移行](docs/production-readiness.ja.md)に公開しました。
- **Unbound キャッシュ構成の修正（v1.0.1）：** 生成 stub-zone ファイルを専用の
  include ディレクトリへ移動し、`local-zone transparent`・`domain-insecure`・
  `stub-prime: no` を追加しました。起動時に実効 `edns-buffer-size` と
  `do-not-query-localhost` を検証します。
  [1.0.1 更新時の注意点](docs/upgrade.ja.md#101-への更新時の注意点)を参照してください。

### 検証範囲

| 環境 | 確認済み | 残る検証 |
| --- | --- | --- |
| 2 controller + PostgreSQL 17 + NFSv4（DNSSEC ロールオーバー） | 定期 ZSK/KSK ロールオーバー、二重 KSK 署名、`await_ds` ゲート、鍵タグ指定 DS 出力、`verify-zone`、`confirm-ds` 完了、controller 再起動・scheduler リーダー引き継ぎ後の `needs_resign` 復旧 | |
| 負荷・反映時間ラボ（3 ゾーン・12 レコード） | UDP 15,091.8 QPS・p99 2.579 ms、TCP 8,559.3 QPS・p99 4.163 ms、NSD 約 101 MB RSS・1 vCPU の約 18%、署名済み更新反映 p50 3.99 秒・最大 4.04 秒（2 agent） | |
| 2 controller + PostgreSQL 17 + NFSv4 | 割り当て・ノード報告・メンテナンス・先行配布の共有、スケジューラ引き継ぎ、8002 レコードの署名中 SIGKILL、SOA シリアルと署名成果物の一致 | |
| 2 controller + etcd v3.6.7 / MariaDB（MySQL） | 共有ゾーン更新 CAS、割り当て CAS、ノード・メンテナンス状態、分割報告からの canary promote | |
| HAProxy 経由の controller | 並行更新、片系停止中の先行配布本展開、復帰後の収束 | |
| Debian 13・AlmaLinux 10.3 の VM | オフライン再起動、パッケージ更新、BIRD 互換性、Ansible 再実行時の変更なし、v0.12.0 への FRR 更新、Ansible `changed=0`、オフライン再起動、破損チェックポイント拒否と再同期 | |
| systemd 上の FRR 10.3・10.6.1 | IPv4/IPv6 BGP と BFD、Debian 13・AlmaLinux 10.3 両方での `bgpd`・`bfdd`・`zebra` 個別 SIGKILL 復旧、receiver の経路撤回とローカル DNS 継続 | |
| BIRD→FRR 移行・切り戻し | Debian 13・AlmaLinux 10.3 サイトを IPv4/IPv6 BGP・BFD 付き FRR へ移行し、BIRD へ切り戻し、再度 FRR へ移行。手順は[本番運用に向けた整備](docs/production-readiness.ja.md)に公開 | |
| BIRD 廃止（v1.0.0） | 候補版 agent が旧 BIRD YAML を拒否し、Debian 13・AlmaLinux 10.3 で FRR の IPv4/IPv6 BFD 経路と DNS を維持、`bird_config` と BIRD 設定メトリクスを削除 | |
| Unbound キャッシュ構成（v1.0.1） | 専用ディレクトリの stub ファイル include、loopback 向け `do-not-query-localhost: no`、実効 EDNS 1232、transparent local-zone を Debian 13（キャッシュヒットと更新 flush）・AlmaLinux 10.3 SELinux で検証 | |
| [K3s 2 ノード](deployments/lab/README.md#v0100-routing-reliability-and-observability-lab) | FRR デーモン再起動とソケット再作成からの Pod 交換なし復旧、BIRD サイトでの BFD 損失・収束 | |
| デュアルスタック Anycast / 監視 / IPv6 | デュアルスタック UDP・TCP Anycast、片系撤回、BFD 損失・収束、実環境アラートと promtool テスト、IPv6 DNS 実通信 | |
