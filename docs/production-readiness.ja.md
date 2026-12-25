# 本番運用に向けた整備と経路制御の移行

[English](production-readiness.md) | 日本語

この文書は v1.0.0 の準備チェックをまとめたものです。対応プラットフォーム、
FRR の障害検証、1.0 以前の BIRD から FRR への移行・切り戻し手順、物理ホストでの推奨受入項目を
扱います。物理ホストの検証は運用者の受入作業であり、arca-dns のリリース条件では
ありません。BIRD は v1.0.0 で廃止され、経路制御 backend は FRR のみです。下記の移行・切り戻し手順は
0.12.x 以前から更新する運用者のために残しています。v1.0.0 へ更新する前に各サイトを
FRR へ移行してください。v1.0.0 の agent は旧 `bird` 設定ブロックを拒否し、
`routing.backend: frr` を要求します。

## 対応マトリクス

| プラットフォーム | 導入方式 | 経路制御 | 状態 | 検証 |
| --- | --- | --- | --- | --- |
| Debian 13 amd64 | DEB + systemd | FRR 10.3 | 対応 | v0.12.0 と v1.0.0 候補版への FRR 更新、Ansible 再実行で変更なし、`bgpd`/`bfdd`/`zebra` 個別 SIGKILL 復旧、正常状態でのオフライン再起動 |
| AlmaLinux 10.3 x86_64（SELinux enforcing） | RPM + systemd | FRR 10.6.1 | 対応 | v0.12.0 と v1.0.0 候補版への FRR 更新、Ansible 再実行で変更なし、`bgpd`/`bfdd`/`zebra` 個別 SIGKILL 復旧、破損チェックポイント拒否と再同期 |
| Debian 13 | K3s Agent Pod + ホスト NSD/FRR | FRR 10.3 | ホスト連携マウント付きで対応 | Pod 交換なしのホスト `bgpd` 再起動、FRR 停止・復旧アラート（[v0.10 ラボ](../deployments/lab/README.md#v0100-routing-reliability-and-observability-lab)参照） |
| Agent コンテナ / Docker Compose | コンテナ | 既定は同期専用。ホスト経路制御はホスト binary/socket のマウント時のみ | 同期専用は対応。ホスト経路制御は追加連携が必要 | image に FRR は含まれない |
| Debian 13 / AlmaLinux 10.3（1.0 以前） | DEB/RPM + systemd | BIRD 2.17.6 / 3.4.1 | v1.0.0 で廃止 | 更新前に FRR へ移行。両サイトで BIRD→FRR 移行と切り戻しを検証 |
| 物理ホスト | DEB/RPM + systemd | FRR | 対応（運用者受入） | 下記チェックリストを推奨。ハードウェア・NIC・ドライバ検証は運用者の責任 |

表以外の OS バージョン、コンテナ内での経路制御、BIRD（v1.0.0 で廃止）は
運用者の拡張として扱ってください。Ansible role は Debian/RedHat 系、systemd、
Python 3 を前提とします。

## FRR の障害検証

2026-12-25 に v0.10 ラボの VM（`arca-v10-deb` Debian 13 FRR 10.3、`arca-v10-rpm`
AlmaLinux 10.3 FRR 10.6.1・SELinux enforcing）を v0.12.0 へ更新し、BIRD から
FRR へ切り替えました。各 agent は `192.0.2.53/32` と `2001:db8::53/128` を
`arca-v10-ctrl` の FRR receiver（AS 64513、BFD）へ広告しました。各サイトで
`bgpd`・`bfdd`・`zebra` を個別に SIGKILL し、receiver の BGP テーブル、BFD、
agent の `/status`、FRR メトリクス、ローカル NSD を確認しました。

| サイト | デーモン | receiver の経路撤回 | `frr_daemon_up` が 0 | ローカル DNS | 復旧時間 |
| --- | --- | --- | --- | --- | --- |
| Debian 13 | `bgpd` | IPv4 + IPv6 | はい | 継続 | 10.81 秒 |
| Debian 13 | `bfdd` | IPv4 + IPv6 | はい | 継続 | 8.31 秒 |
| Debian 13 | `zebra` | IPv4 + IPv6 | はい | 継続 | 12.58 秒 |
| AlmaLinux 10.3 | `bgpd` | IPv4 + IPv6 | はい | 継続 | 12.56 秒 |
| AlmaLinux 10.3 | `bfdd` | IPv4 + IPv6 | はい | 継続 | 8.32 秒 |
| AlmaLinux 10.3 | `zebra` | IPv4 + IPv6 | はい | 継続 | 16.86 秒 |

すべてのケースでローカル DNS は応答を続け、デーモン停止中は receiver が対象サイトの
IPv4・IPv6 経路を撤回し、復旧後に両経路と BFD が戻りました。Kubernetes 導入方式は
上記の K3s ホスト FRR 検証で確認しています。

その後、BIRD を削除した v1.0.0 候補版を両 Agent に導入しました。FRR の IPv4/IPv6 経路、
BFD、DNS は正常を維持し、保存済みの旧 BIRD YAML は
`BIRD support was removed in v1.0.0` で拒否され、`bird_config` と
`arca_dns_agent_bird_config_*` は公開されなくなりました。Ansible の再実行は両ホストで
`changed=0` でした。

## 1.0 以前の BIRD 移行と切り戻し

0.12.x 以前の構成では、もう一方のサイトが DNS 応答と anycast 広告を継続している間に
1 サイトずつ移行します。receiver の export filter と peer 設定を確認し、同じサイトから
BIRD と FRR が同時に同じプレフィックスを広告しないでください。agent を v1.0.0 へ
更新する前に移行を完了してください。

### 準備

1. `/etc/arca-dns/agent.yaml`、BIRD 設定（`/etc/bird/bird.conf` または
   `/etc/bird.conf`）、`bird`/`frr` unit の有効状態をバックアップします。
2. FRR を導入し、サイトの AS、receiver peer、IPv4/IPv6 address-family、
   export route-map/prefix-list、BFD profile を含む完全な `/etc/frr/frr.conf` を
   作成します。起動時設定には agent が管理する `network` statement を入れません。
   構文を検証します。
   ```bash
   sudo vtysh -C -f /etc/frr/frr.conf
   ```
   `/etc/frr/daemons` で必要なデーモンを有効にします（`bgpd=yes`、BFD 使用時は
   `bfdd=yes`）。
3. agent YAML を、レガシー `bird` block ではなく `routing` block にします。
   FRR と BFD を使う例:
   ```yaml
   routing:
     backend: frr
     enabled: true
     local_as: 64511
     socket_path: /run/frr/bgpd.vty
     command_timeout: 5s
     prefix_policies:
       - prefix: 192.0.2.53/32
         required_zones: [lab.test., v4.test.]
       - prefix: 2001:db8::53/128
         required_zones: [lab.test., v6.test.]
     state_machine:
       failure_threshold: 2
       recovery_threshold: 2
       min_state_duration: 1s
   ```
   BIRD と競合しないよう `bird.enabled` を削除するか `false` にします。
   `arca-dns-agent check-config /etc/arca-dns/agent.yaml` で検証します。

### サイトの切り替え

1. agent を停止し、サイトの経路を撤回します。
   ```bash
   sudo systemctl stop arca-dns-agent
   sudo systemctl stop bird
   ```
   receiver から対象サイトの IPv4/IPv6 経路が消え、もう一方のサイトが応答を
   続けることを確認します。
2. BIRD を無効化・停止し、FRR を有効化・起動し、FRR 用 agent YAML を配置して
   agent を起動します。
   ```bash
   sudo systemctl disable --now bird
   sudo systemctl enable --now frr
   sudo install -o root -g arca-dns -m 0640 /root/agent-frr.yaml /etc/arca-dns/agent.yaml
   sudo systemctl start arca-dns-agent
   ```
3. `/status` が `routing_backend: frr`、`bgp_control_status: active`、
   期待する `bgp_prefixes` がすべて `true`、`health: true`、`/ready` が 200 で
   あることを確認します。receiver に対象サイトの IPv4/IPv6 経路と BFD up があり、
   UDP/TCP の DNS 問い合わせが成功することを確認してから次のサイトへ進みます。

### BIRD への切り戻し（1.0 以前のパッケージのみ）

receiver が経路を復旧しない、または検証に失敗した場合は、次のサイトへ進む前に
同じサイトを切り戻します。v1.0.0 へ更新後は、切り戻しに必要なパッケージの
バックアップを保持するか、BIRD を削除する前に移行を完了してください。

1. agent を停止し、FRR を停止・無効化し、保存した BIRD 設定と BIRD 用 agent YAML を
   戻して BIRD と agent を起動します。
   ```bash
   sudo systemctl stop arca-dns-agent
   sudo systemctl disable --now frr
   sudo install -o root -g bird -m 0640 /root/bird.conf.backup /etc/bird/bird.conf
   sudo install -o root -g arca-dns -m 0640 /root/agent-bird.yaml /etc/arca-dns/agent.yaml
   sudo systemctl enable --now bird
   sudo systemctl start arca-dns-agent
   ```
2. `routing_backend: bird`、期待する prefix、`/ready` 200、ローカル DNS、
   receiver の経路（receiver が BFD を要求する場合は BFD も）を確認します。
   receiver が BFD を使う場合、復元する BIRD 設定に BFD protocol と `bfd on` が
   必要です。BFD なしの BIRD 設定へそのまま切り替えないでください。
3. 切り戻し期間後、選択した backend が再起動と receiver 収束を乗り越えることを
   確認してから、不要なデーモンのパッケージを削除または無効化します。

ラボでは Debian 13 と AlmaLinux 10.3 の両方で直接 FRR receiver に対して両方向を
検証しました。BIRD は BFD 付きで IPv4 を広告し、移行後は FRR の IPv4/IPv6 経路と
BFD が復旧し、切り戻し後は BIRD サイトとローカル DNS が復旧しました。検証後は
元の BIRD 設定ファイルへ戻しています。

## 物理ホストでの受入チェックリスト（推奨）

プロダクトとしての動作は対応する Debian 13・AlmaLinux 10.3 の VM 構成で検証済みです。
NIC ドライバ、offload、ファームウェア、ブート順序、out-of-band console などの
ハードウェア固有項目は運用者の環境受入に属し、v1.0.0 のリリース条件ではありません。
物理ホストを受け入れる際は、out-of-band console と正常なバックアップを用意した
staging ホストでこのチェックリストを実施してください。

1. **導入:** 信頼できる manifest の署名済み DEB/RPM を導入し、パッケージ digest と
   version を確認します。controller/agent YAML を適用し、NSD・FRR・agent を有効化
   して `/ready`、UDP/TCP DNS、SOA シリアル、DNSSEC 署名、receiver の IPv4/IPv6
   経路を確認します。
2. **更新と Ansible 収束:** 前リリースから更新し、YAML と署名成果物のハッシュを比較
   します。Ansible playbook を再実行し、全ホストで `changed=0` を確認します。
3. **オフライン再起動:** controller を停止し、チェックポイントの存在と
   `last_sync`/`data_deadline` を記録してホストを再起動します。boot ID が変わり、
   検証済み状態から DNS と経路が復旧し、オフライン中は `/ready` が 503 であることを
   確認します。controller を再接続し、オンライン同期を確認します。
4. **破損・欠損状態:** agent と controller を停止し、
   `/var/lib/nsd/zones/.arca-dns-checkpoint.json` を削除または破損させて agent を
   起動します。ローカル NSD が応答しても BGP 広告がないことを確認します。
   controller を再起動して再同期し、新しい正常なチェックポイントを確認します。
5. **FRR 障害と経路:** 物理 NIC 上で `bgpd`/`bfdd`/`zebra` の個別障害を再試験し、
   receiver の撤回・復旧、ローカル DNS 継続、メトリクスを確認します。BIRD が残って
   いる場合は移行・切り戻しも試験します。
6. **証跡:** ホスト機種/NIC、OS/kernel、パッケージ版/digest、コマンド、時刻、
   シリアル、ハッシュ、receiver 経路を運用者の変更記録に残します。
