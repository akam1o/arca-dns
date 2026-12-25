# 負荷・反映時間テスト

[English](README.md)

依存パッケージ不要の DNS 容量・署名更新反映時間の計測ツールです。計測対象の
controller や agent ではなく、専用のクライアントホストから実行してください。

## DNS クエリ負荷

`dns_load.py` は UDP/TCP の権威クエリを並列送信し、件数、QPS、エラー例、
レイテンシのパーセンタイルを JSON で出力します。

```sh
python3 dns_load.py \
  --server 192.0.2.53 --port 53 \
  --qname www.lab.test. --qtype A --expected 192.0.2.80 \
  --transport both --duration 30 --concurrency 32 --require-aa
```

より高い負荷ではクライアントプロセスを CPU コア数分起動するか、`--concurrency` を
調整します。計測中は NSD ホストでリソース使用量も取得します。

```sh
pidstat -u -r -p "$(pgrep -x nsd)" 1 30 > /tmp/nsd-resource.txt
```

`/proc/<pid>/status` と `/proc/<pid>/stat` を 1 秒ごとに記録し、RSS・CPU 時間・
スレッド数を JSON 結果と並べて残す方法でも構いません。

## 署名済み更新の反映時間

`propagation.py` は controller API でゾーンの SOA メタデータを更新し、各 agent の
SOA シリアルが新しい値になるまでの時間を計測します。

```sh
python3 propagation.py \
  --controller http://192.0.2.10:8080/api/v1 \
  --api-key "$ADMIN_API_KEY" \
  --zone lab.test. \
  --agents 192.0.2.11:5353,192.0.2.12:53 \
  --iterations 10 --interval 1
```

controller の更新確定時間と、agent ごとの反映時間の p50/p95/p99 を JSON で出力します。

## 記録する項目

- ゾーン数とレコード総数
- クエリレート、同時実行数、トランスポート（UDP/TCP）、レイテンシ
  p50/p95/p99/max
- 計測中の controller・NSD・agent の CPU/RSS
- agent ごとの署名済み更新反映時間（SOA シリアル・ハッシュの一致も確認）
- VM の vCPU、RAM、ネットワーク構成

反映時間の比較ではクライアントとサーバーの時計を同期し、ウォームアップを除いて
同じ条件で比較してください。
