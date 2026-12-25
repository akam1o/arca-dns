# arca-dns ロードマップ

[English](ROADMAP.md) | 日本語

**ゾーンは中央で管理し、DNS は各拠点で自律的に配信します。**
コントローラはゾーン管理、DNSSEC 署名、成果物の配布を担います。同期には各拠点から
コントローラへの HTTPS 接続を使います。通信断の間も、各拠点はローカル DNS の
応答と検証済みデータの有効性に基づいて経路広告の継続を判断します。

## [v0.12.0](https://github.com/akam1o/arca-dns/releases/tag/v0.12.0) で提供済みの機能

- **DNSSEC 鍵の定期ロールオーバー：** ZSK と KSK をスケジュールに従って
  ロールオーバーできます。`rollover.json` に永続化した状態機械、公開中全鍵による
  二重署名、KSK の `await_ds` 確認ゲート、完了後の旧鍵削除を備えます。進行と中断
  復旧は leader に選出された scheduler だけが行い、`needs_resign` を保存して
  再起動・フェイルオーバー後に再署名して途中から再開します。
  [更新時の注意点](README.ja.md#0120-への更新時の注意点)と
  [DNSSEC ガイド](docs/dnssec.ja.md)を参照してください。
- **信頼の連鎖の検証：** `dnssec verify-zone` は親 DS レコードから DNSKEY RRset、
  全署名 RRset までを検証し、ロールオーバー中に 2 つの KSK を公開するゾーンにも
  対応します。CLI ではロールオーバー状態確認、開始、DS 確認、鍵タグ指定の DS 出力も
  利用できます。
- **再現可能な性能計測：** `deployments/loadtest/` に依存パッケージ不要の DNS 負荷
  生成と署名済み更新反映時間の計測ツールを追加しました。ラボのゾーン・レコード数、
  QPS、レイテンシ、リソース使用量、agent ごとの反映時間は
  [v0.12 ラボ結果](deployments/lab/README.md#v0120-dnssec-rollover-chain-verification-and-load-lab)
  に記録しています。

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
| [K3s 2 ノード](deployments/lab/README.md#v0100-routing-reliability-and-observability-lab) | FRR デーモン再起動とソケット再作成からの Pod 交換なし復旧、BIRD サイトでの BFD 損失・収束 | |
| デュアルスタック Anycast / 監視 / IPv6 | デュアルスタック UDP・TCP Anycast、片系撤回、BFD 損失・収束、実環境アラートと promtool テスト、IPv6 DNS 実通信 | |

## 今後の計画案

バージョンは優先順位の目安です。リリース時期と対象範囲は未確定です。

### v1.0.0 — 本番運用に向けた整備と BIRD の廃止

サポート対象の全構成で FRR が障害試験に合格し、移行と切り戻しの手順を検証できた
段階で BIRD を廃止します。v1.0.0 の経路制御 backend は FRR のみで、旧 `bird` 設定は
拒否されるため更新前に移行が必要です。対応 OS、経路制御デーモン、導入方式の一覧を
公開します。対応する VM 構成でオフライン再起動と破損・欠損状態の扱いを検証し、
Ansible 再実行で変更がないことを確認します。物理ホストのハードウェア受入（NIC・
ドライバ・ファームウェア・ブート）はリリース条件ではなく運用者の責任とします。
対応マトリクス、1.0 以前の移行・切り戻し手順、推奨する運用者向け受入チェックリストは
[本番運用に向けた整備と経路制御の移行](docs/production-readiness.ja.md)を参照してください。
