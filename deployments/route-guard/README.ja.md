# Agent 強制終了時の経路撤回（任意）

[英語版・インストールコマンド](README.md)

Linux ホストで FRR または BIRD のプレフィックス別制御を使う場合、Agent が SIGKILL で
終了した際に残る広告をホスト側で撤回できます。`daemon --route-lock` が
排他ロックを保持し、プロセス終了時にカーネルが解放します。ホストの systemd は
前回の確認終了から 2 秒後に `guard-routes` を実行します。ロック中はデーモンに
接続せず、取得できれば保持したまま指定された経路だけを撤回します。
再起動した Agent はロックを最大 5 秒待ち、取得できなければ起動に失敗します。
再広告は Agent が正常性を確認した後に行います。

## 導入

1. 他拠点の DNS 応答を確認し、対象ノードの広告を撤回して旧 Agent を停止します。
   ホストの `/usr/bin/arca-dns-agent` と Pod の両方に対応版を用意します。
2. [導入コマンド](README.md#install-on-one-drained-node-at-a-time)に従い、
   `/etc/arca-dns-route.lock`（root:frrvty、0440）を初回だけ作成します。
   ホストと Pod は同じローカルファイルを使います。稼働中は置換・削除を禁止し、
   ロックへのアクセスを信頼できるプロセスに限定します。
3. `/etc/arca-route-guard.conf` に `ROUTE_ARGS="--backend frr --local-as 65001 192.0.2.53/32"`
   の形式で実際の AS と全対象経路を指定します。BIRD の場合はロックのグループと
   ユニットの `SupplementaryGroups` を `bird` に変更し、代わりに `PROTOCOLS` に `bird.prefix_policies` の
   専用 Static 名をすべて空白区切りで指定します。例の `lab_dns` は試験用です。
   すべて起動時無効とし、他用途と共用しないでください。標準ソケットは
   `/run/bird/bird.ctl` です。監視側に Agent の認証情報は不要です。
4. systemd は `agent.conf` をドロップインとして適用します。Kubernetes は
   `kubectl apply -k ../kubernetes/agent-guarded` を使い、イメージと GID を調整し、
   Pod を 1 台ずつ入れ替えます。`lslocks` で Agent がロックを保持していることを
   確認してからホストの `arca-route-guard.timer` を有効化します。未対応の Agent と
   組み合わせると正常な広告も撤回されます。解除時は経路撤回後に Agent とタイマーを
   停止し、監視処理の終了を確認してから以前の設定に戻してください。

タイマー、サービスの失敗、対向ルーターの受信経路を監視してください。2 秒は確認間隔です。
ロックを保持したままのハング、ホスト障害、ソケット障害、ロックファイル消失、
指定漏れには別途ノード隔離などの対策が必要です。プロトコルを削除・変更するときは
事前に対象の広告を明示的に撤回してください。

## 経路制御の停止を監視する（任意）

Agent がロックを保持したまま停止すると、ホストの撤回処理は実行できません。
対応版の Agent と上記の撤回処理を導入した後、以下を追加すると、systemd または
kubelet が停止を検出して Agent を終了・再起動します。ロックの解放後にホストの
監視処理または次の Agent が以前の広告を解除します。導入は 1 拠点ずつ進めます。

全プレフィックスについて正常性チェックの結果を処理し終えた時刻を記録します。
DNS 異常、メンテナンス、オフライン配信中も処理が進めば監視は成功します。
対向の受信経路、データの期限、DNS 応答、BIRD コマンドの成否は別途監視してください。

- **systemd:** `watchdog.conf` を `guard.conf` と同じ
  `/etc/systemd/system/arca-dns-agent.service.d/` に置き、`systemctl daemon-reload`
  と `systemctl restart arca-dns-agent` を実行します。例では 60 秒の期限に対して
  20 秒ごとに、直近 30 秒以内に新しい処理が完了した場合だけ systemd に通知します。
  期限を過ぎると SIGKILL と既存の `Restart=on-failure` で復旧します。
  `systemctl show arca-dns-agent -p WatchdogTimestamp -p NRestarts` で確認できます。
  期限はチェック間隔の 3 倍以上（最低 3 秒）とし、起動処理や複数経路の制御時間にも
  余裕を持たせてください。短すぎると再起動を繰り返します。
- **Kubernetes:** イメージと GID を調整し、`kubectl apply -k ../kubernetes/agent-watchdog`
  を適用して Pod を順次交換します。ロック用の設定も含みます。プローブ別の終了猶予
  （Kubernetes 1.28 で安定版）が必要です。プレフィックス別制御時のみ提供する
  `GET /live/routes` は初回処理完了前、または最終処理から 30 秒とチェック間隔の
  3 倍の長い方を超えた場合に 503、それ以外は 200 を返します。起動には約 2 分を
  許容し、起動後は 5 秒間隔で 3 回連続失敗すると終了猶予 5 秒で再起動します。
  通常の Pod 削除時の猶予は維持します。9090 番ポートは専用にし、オフライン中に
  503 を返す `/ready` は生存判定に使用しません。

ホスト、監視プロセス、BIRD ソケットの障害や、強制終了できないプロセスには
外部からの隔離が必要です。監視だけを解除するには `watchdog.conf` を削除して
再読み込み・再起動するか、`agent-guarded` を再適用して Pod を交換します。

2026-12-24 に 1 拠点ずつ `SIGSTOP` で Agent を停止させました。対向で経路が消えるまで
AlmaLinux の systemd では約 42 秒、Controller 停止中の Debian K3s では約 18 秒でした。
いずれも BGP セッションは維持されました。K3s では保存データの検証から約 4 秒後に
再広告し、`/live/routes` が 200、`/ready` が 503 の状態で署名付き SOA と UDP・TCP の
応答を確認しました。所要時間は最後の通知やプローブのタイミングにより変わります。
