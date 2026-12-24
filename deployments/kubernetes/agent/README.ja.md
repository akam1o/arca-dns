# Kubernetes 拠点の Agent

[English・ビルドコマンド・試験手順](README.md)

専用 Linux ノードごとに Agent を 1 Pod 配置します。UDP/TCP 53 はホストの NSD、
BGP はホストの FRR が担当します。Pod は `hostNetwork` で DNS の正常性を確認し、
`127.0.0.1:9090` を使用します。同期・DNS 応答は Kubernetes API やクラスタ DNS に
依存しません。Pod の配置・交換には Kubernetes が必要です。`hostPath` と
`hostNetwork` を許可する専用の名前空間を使い、変更権限とノード選択を制限します。
読み取り専用マウントでも制御ソケットからデーモンの設定を操作できます。

## ノードの準備

1. [設定例](../../../configs/agent.example.yaml)からノード固有の ID、API キー、
   拠点、署名検証鍵、オフライン期限を設定します。必要な割り当てとメンテナンス指示を
   初期化します。HTTPS または保護されたトンネルで接続します。NSD、DNS 監視、
   署名検証、メトリクス、プレフィックス別制御を有効にし、Unbound と dnstap は
   無効にします。FRR には広告フィルターとローカル経路を準備します。BIRD 継続時は
   `../agent-bird` のソケット変更を適用し、専用 Static を起動時無効にします。
   監視付き構成にも同じ変更が必要です。
2. systemd Agent を停止・無効化してバックアップを取ります。設定ファイルは
   `/etc/arca-edge/agent.yaml`（root:65532、0640、親ディレクトリは root 専用）に置きます。
   `nsd.zone_config_path` とホスト NSD の include には同じ
   `/etc/nsd/arca/arca-dns-zones.conf` を指定します。`/etc/nsd/arca` と
   `/var/lib/nsd/zones` は 0755、`/var/lib/arca-agent-maintenance` は 0700 とし、
   中の Agent 管理ファイルを含め所有者を 65532:65532 にします。チェックポイント、
   隠しファイル、指示、include を維持し、新設時だけ空の include を作成します。
   NSD から同じパスでゾーンを読めるようにします。
3. `/run/nsd/nsd.ctl` と `/run/frr/bgpd.vty`（BIRD は `/run/bird/bird.ctl`）を用意し、`stat -c %g` で確認した
   GID を `supplementalGroups` に指定します。FRR 用ボリュームは `/run/frr` ディレクトリを
   マウントし、`bgpd` が VTY ソケットを再作成しても Agent が再接続できるようにします。
   同ディレクトリ内の他のファイルは Agent アカウントから読めないようにします。
   GID が異なる場合はノード選択が重複しない
   ように DaemonSet を分けます。ホストのアクセス制御も確認します。Pod は非 root、
   capability なし、ルートファイルシステムは読み取り専用です。
4. [ビルド手順](README.md#build-and-operate)に従い、検証済みの Linux バイナリと
   専用 Dockerfile でイメージを作成し、各ノードに取り込むかレジストリのダイジェストを
   指定します。通常の同期専用イメージには NSD ツールがありません。

## 更新と復旧

他拠点の配信を確認し、計画停止時はメンテナンス指示と対向での撤回を確認します。
`OnDelete` のため、設定ファイルの置換やイメージ変更後に Pod を 1 台ずつ削除します。
SIGTERM で経路を撤回します。終了猶予は初期値 60 秒で、プロトコルごとに最大 10 秒と
その他の終了処理を見込んで延長します。強制削除・SIGKILL・ソケット障害では広告が
残り得ます。ノードを隔離するか経路を撤回し、対向で確認してください。
SIGKILL などのプロセス終了時には、任意の[ホスト側の経路撤回処理](../../route-guard/README.ja.md)
を利用できます。
ロックを保持したまま停止する場合には、[経路制御の監視](../../route-guard/README.ja.md#経路制御の停止を監視する任意)
を追加して kubelet にコンテナを再起動させることもできます。

新 Pod は以前の広告を解除し、必須ゾーンとローカルの正常性を確認します。復旧後に
メンテナンスを解除し、`/ready`、`/status`、署名付き SOA、UDP/TCP、対向での受信を
確認して次に進みます。オフライン配信中の `/ready` は 503 になるため、生存判定には
使いません。`bgpd`・`bfdd`・`zebra` を再起動しても Pod の交換は不要です。Agent は
再作成された VTY ソケットへ再接続し、次の正常サイクルで管理対象の network 文を復元します。
マウント先ディレクトリが再作成された場合や設定を変更した場合は Pod を交換します。
状態はノードに残り、別ノードでは専用の設定と初回同期が必要です。

## ノード間の計画切り替え

[切り替え手順](handoff.ja.md)に従い、新規ノードを追加し、両方の広告を確認してから
旧ノードを撤回します。`check_handoff.py` は Controller の報告を読み取るだけで、
ラベル、指示、経路を変更しません。
