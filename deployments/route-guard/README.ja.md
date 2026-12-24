# Agent 強制終了時の経路撤回（任意）

[英語版・インストールコマンド](README.md)

Linux ホストで BIRD のプレフィックス別制御を使う場合、Agent が SIGKILL で
終了した際に残る広告をホスト側で撤回できます。`daemon --route-lock` が
排他ロックを保持し、プロセス終了時にカーネルが解放します。ホストの systemd は
前回の確認終了から 2 秒後に `guard-routes` を実行します。ロック中は BIRD に
接続せず、取得できれば保持したまま指定された Static プロトコルだけを無効化します。
再起動した Agent はロックを最大 5 秒待ち、取得できなければ起動に失敗します。
再広告は Agent が正常性を確認した後に行います。

## 導入

1. 他拠点の DNS 応答を確認し、対象ノードの広告を撤回して旧 Agent を停止します。
   ホストの `/usr/bin/arca-dns-agent` と Pod の両方に対応版を用意します。
2. [導入コマンド](README.md#install-on-one-drained-node-at-a-time)に従い、
   `/etc/arca-dns-route.lock`（root:bird、0440）を初回だけ作成します。
   ホストと Pod は同じローカルファイルを使います。稼働中は置換・削除を禁止し、
   ロックへのアクセスを信頼できるプロセスに限定します。
3. `/etc/arca-route-guard.conf` の `PROTOCOLS` に `bird.prefix_policies` の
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
