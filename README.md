# php-ebpf-tracer

PHP の DTrace/USDT プローブを eBPF から拾って、リクエスト単位の分散トレースを
OTLP で送信する自動計装エージェントです。PHP 側にはエクステントションもコード変更も
不要です。`--enable-dtrace` 付きでビルドされた PHP なら関数単位まで、公式 Docker
イメージのような dtrace なしの PHP でもリクエスト・SQL・memcached・HTTP の単位で
トレースできます。ホストの PHP も、コンテナ (Kubernetes) の PHP も対象にできます。

```
  php (--enable-dtrace)                 kernel                    php-ebpf-tracer (Go)
 ┌──────────────────────┐   uprobe   ┌──────────────┐  ringbuf  ┌────────────────────┐
 │ php:request__startup │───────────▶│              │           │ event.Decode       │
 │ php:function__entry  │───────────▶│ php_tracer   │──────────▶│ pipeline.Aggregator│
 │ php:function__return │───────────▶│ .bpf.o       │  16 MiB   │  (閾値判定)         │
 │ php:request__shutdown│───────────▶│ shadow stack │           │ otelexport         │
 └──────────────────────┘            └──────────────┘           └─────────┬──────────┘
                                                                          │ OTLP
                                                                          ▼
                                                              Collector / Jaeger / …
```

## できること

- **自動計装**: `request__startup` / `request__shutdown` / `function__entry` /
  `function__return` の 4 プローブに libbpf の USDT サポートでアタッチします。
- **カーネル内でスパン化**: プロセス (tgid,tid) ごとのシャドウスタックで
  entry/return を突き合わせ、**完成したスパンだけ**を ring buffer に流します。
  entry/return をそのまま転送する場合に比べてレコード数が半分になります。
- **テールサンプリング**: `request__shutdown - request__startup` の差分が
  `-min-duration` 以上のリクエストだけを OTLP で送信します。遅いリクエストの
  スパンはすべて残り、速いリクエストは 1 バイトも送信されません。
- **MySQL クエリ** (`-trace-mysql`): mysqlnd に uprobe を張り、mysqli / PDO の
  クエリを、それを発行した PHP 関数の子スパンとして送ります。
- **memcached コマンド** (`-trace-memcached`): libmemcached に uprobe を張り、
  memcached 拡張 (pecl memcached) のコマンドをキー・ペイロード長付きのスパンとして送ります。
- **HTTP リクエスト** (`-trace-curl`): libcurl に uprobe を張り、curl 拡張 (`curl_exec`,
  `curl_multi_exec`、それを使う Guzzle や Laravel の HTTP クライアント) のリクエストを、
  メソッド・URL・ステータス付きのスパンとして送ります。
- **リクエストのパス**: `$_SERVER` を作る PHP の関数に uprobe を張り、`REQUEST_URI` から
  リクエストスパンの名前を `GET /todos/3/toggle` のように付けます (`-request-uri`、既定で有効)。
- **dtrace なしの PHP にも対応**: USDT プローブのない PHP (公式 Docker イメージなど) では
  `php_request_startup` / `php_request_shutdown` に uprobe を張ってリクエストスパンを作ります
  ([dtrace なしの PHP (uprobe モード)](#dtrace-なしの-php-uprobe-モード))。
- **コンテナ / Kubernetes**: `-discover-exe php-fpm*` のように実行ファイル名で PHP プロセスを
  見つけ、コンテナ内のバイナリやライブラリにも `/proc/<pid>/root` 経由でアタッチします。
  リクエストのリソースには `container.id` と `k8s.pod.uid` を付けます
  ([コンテナと Kubernetes](#コンテナと-kubernetes))。
- **ID はカーネルで採番**: trace id / span id を BPF 側で生成し、Go 側は
  そのまま OTel スパンに載せます。

## 動作要件

| 項目 | 要件 |
| --- | --- |
| OS | Linux (macOS では後述の Docker 経由で動かします) |
| カーネル | 5.8 以上 (BPF ring buffer)。BTF は不要です |
| 権限 | root。capability で絞るなら [コンテナと Kubernetes](#コンテナと-kubernetes) を参照 |
| PHP | 関数スパンには `./configure --enable-dtrace` でビルドされたもの。それ以外の PHP はリクエスト単位 ([uprobe モード](#dtrace-なしの-php-uprobe-モード)) |
| 環境変数 | PHP プロセス側に **`USE_ZEND_DTRACE=1`** (関数プローブに必須) |

### PHP 側で必要な 2 つの準備

**1. `--enable-dtrace` 付きビルド**

ディストリビューション配布の PHP は基本的に `--enable-dtrace` が無効なので、
`docker/php.Dockerfile` でソースからビルドしています。手元の PHP に
プローブがあるかは次のコマンドで確認できます。

```sh
readelf -n "$(which php)" | grep -c 'Provider: php'   # 0 なら未対応
```

**2. `USE_ZEND_DTRACE=1`**

`php:function__entry` / `php:function__return` は、PHP が起動時に
`zend_execute_ex` を dtrace 版に差し替えたときだけ発火します。その差し替えは
起動時の環境変数 `USE_ZEND_DTRACE=1` でのみ有効になります
(php-src `Zend/zend.c`)。

```sh
USE_ZEND_DTRACE=1 php-fpm     # あるいは systemd unit / Dockerfile の ENV で
```

`request__startup` / `request__shutdown` はこの変数なしでも発火するので、
`-trace-functions=false` でリクエストスパンだけ取る運用なら不要です。
なお、この変数を有効にすると (トレースしていないときも) 全関数呼び出しが
ラッパー経由になるため、PHP 側に一定のオーバーヘッドが乗ります。

## クイックスタート (Docker Compose)

PHP (dtrace 有効) + トレーサ + 負荷生成 + Jaeger が一式立ち上がります。

```sh
docker compose up --build     # PHP のビルドに数分かかります
open http://localhost:16686   # Service: php-demo
```

デモアプリのエンドポイントは `/fast` (数百 µs)、`/slow` (約 250 ms)、
`/random` (0-400 ms)、`/error` (例外)。デフォルトの閾値は 100 ms なので、
Jaeger には `/slow` と遅い `/random` だけが現れます。

PHP バイナリは named volume 経由で共有し、PHP プロセスもトレーサも
**同じ inode** を参照するようにしています。uprobe は inode に対して張られるため、
コンテナごとに overlayfs のコピーを持つと probe が当たりません。

## インストール (リリースバイナリ)

GitHub Releases の `php-ebpf-tracer-<version>-linux-amd64.tar.gz` は、
libbpf / libelf / zlib / zstd / musl まで静的リンクした単一バイナリです。BPF
プログラムも埋め込んであるので、展開したバイナリだけでどのディストリビューションでも動きます。

```sh
tar -xzf php-ebpf-tracer-v0.1.0-linux-amd64.tar.gz
sudo ./php-ebpf-tracer-v0.1.0-linux-amd64/php-ebpf-tracer -binary "$(which php-fpm)" ...
```

アーカイブは `SHA256SUMS` で照合できるほか、このリポジトリの GitHub Actions で
ビルドされたことを署名付きの build provenance で確認できます
([GitHub CLI](https://cli.github.com/) が必要)。

```sh
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify php-ebpf-tracer-v0.1.0-linux-amd64.tar.gz --repo egmc/php-ebpf-tracer
```

provenance は v0.1.0 より後のリリースから付きます。

## 手動ビルド (Linux)

BPF オブジェクトはビルド時にバイナリへ埋め込まれます (`internal/bpfobj`)。そのため
Go 部分も `go build` ではなく `make` でビルドしてください。

```sh
# 必要: clang, llvm, libbpf >= 1.5 (ヘッダ + ライブラリ), libelf, zlib, Go 1.26+
make                                    # build/php-ebpf-tracer
sudo ./build/php-ebpf-tracer \
    -binary "$(which php)" \
    -service-name my-php-app \
    -min-duration 100ms \
    -otlp-endpoint localhost:4317
```

システムに libbpf を入れずにビルドする場合は、git submodule の libbpf (v1.8-dev, 2bbc483)
をビルドして静的リンクする `LIBBPF_BUNDLED=1` を指定します。

```sh
# 必要: clang, llvm, libelf, zlib, Go 1.26+ (libbpf は不要)
git submodule update --init             # 未取得なら make が自動で実行します
make LIBBPF_BUNDLED=1                   # build/libbpf に libbpf.a を作ってから全体をビルド
```

リリースと同じ静的バイナリは Docker (buildx) で作れます。Alpine (musl) のコンテナで
テストまで実行し、`dist/` にアーカイブを出力します。リリースは amd64 だけですが、
arm64 もビルドできます (ホストと異なるアーキテクチャは QEMU で動くので時間がかかります)。

```sh
make release                            # linux/amd64
make release PLATFORMS=linux/arm64      # arm64 を作る場合
```

開発中に BPF プログラムだけ差し替えたいときは `-bpf-object path/to/php_tracer.bpf.o`
で埋め込み版の代わりにファイルを読み込めます。

Collector を立てずに中身を確認したいときは `-otlp-protocol stdout` を使います。

```sh
sudo ./build/php-ebpf-tracer -binary "$(which php)" -min-duration 0 -otlp-protocol stdout
```

## 認証付きで送る (Grafana Tempo / Grafana Cloud)

Basic 認証のパスワード (トークン) は `ps` に出ないよう環境変数でだけ渡します。
Grafana Cloud の場合、ユーザーはスタックの Instance ID、パスワードは
`traces:write` スコープを持つ Access Policy トークンです。

```sh
export PHP_TRACER_OTLP_BASIC_AUTH_USER=123456
export PHP_TRACER_OTLP_BASIC_AUTH_PASSWORD=glc_xxxxxxxx

# OTLP/HTTP (Grafana Cloud の OTLP gateway)。パスは /v1/traces まで書く
sudo -E ./build/php-ebpf-tracer -binary "$(which php)" \
    -otlp-protocol http \
    -otlp-endpoint https://otlp-gateway-prod-ap-northeast-0.grafana.net/otlp/v1/traces

# OTLP/gRPC (Tempo へ直接)。host:port のときは -otlp-insecure=false で TLS を有効に
sudo -E ./build/php-ebpf-tracer -binary "$(which php)" \
    -otlp-protocol grpc \
    -otlp-endpoint tempo-prod-10-prod-ap-northeast-0.grafana.net:443 \
    -otlp-insecure=false
```

Basic 認証以外 (Bearer トークン、マルチテナントの `X-Scope-OrgID` など) は
`-otlp-header` で渡せます。こちらも `ps` に出したくなければ
`OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer%20xxx` のように環境変数で
渡してください (`-otlp-header` / Basic 認証を指定すると環境変数のヘッダは
上書きされます)。

### Grafana ダッシュボード

`examples/grafana/` に、Tempo の TraceQL metrics で集計するダッシュボードがあります
(リクエストのレートとレイテンシ、時間のかかる PHP 関数とクラス、MySQL クエリ、遅いトレースの一覧)。
gcx で、フォルダと一緒に作成できます。

```sh
gcx resources push -p examples/grafana
```

テールサンプリングのため、件数やレイテンシは `-min-duration` 以上で送信された
リクエストの統計です。

## 主なオプション

すべてのフラグは環境変数 `PHP_TRACER_<フラグ名>` でも指定できます。フラグ名は大文字にして
`-` を `_` にします (`-trace-curl` → `PHP_TRACER_TRACE_CURL=true`)。複数指定できるフラグは
カンマ区切りです (`PHP_TRACER_DISCOVER_EXE=php-fpm*,php`)。コマンドラインの指定が優先です。
`-service-name` は `OTEL_SERVICE_NAME` も見ます (`PHP_TRACER_SERVICE_NAME` が優先)。

| フラグ | 既定値 | 説明 |
| --- | --- | --- |
| `-binary` | `/usr/local/bin/php` (`-discover-exe` 指定時はなし) | トレースする PHP の実行ファイル (`php`, `php-fpm`) か `libphp.so`。起動時にアタッチする。複数指定可 |
| `-discover-exe` | (なし) | 実行ファイル名がこのパターン (`php-fpm*` など) に一致するプロセスもトレースする。コンテナ内のプロセスも対象。カンマ区切りか複数指定 ([コンテナと Kubernetes](#コンテナと-kubernetes)) |
| `-pid` | `-1` | 特定プロセスだけを対象にする (ホスト側の PID)。`-1` で全プロセス |
| `-attach-mode` | `auto` | USDT プローブの張り方。`global` (バイナリごとに一括) / `scan` (プロセスごと) / `auto` (global を試して失敗したらプロセスごと) |
| `-scan-interval` | `3s` | 新しい PHP プロセス・バイナリ・ライブラリを探す間隔 |
| `-min-duration` | `100ms` | **送信判定の閾値**。`request__shutdown - request__startup` がこれ以上のものだけ送る。`0` で全送信 |
| `-min-span` | `0` | これより短い関数スパンをバッファに積む前に捨てる (子は生存する祖先に付け替え)。捨てたスパンは `-max-spans` に数えない |
| `-max-depth` | `32` (`-include-path` 指定時は `128`) | この深さより深い呼び出しはスパンにしない。深さは `-include-path` の対象外の呼び出しも含めて数える。カーネルが追跡できるのは 128 までで、それより大きくしても効果はない |
| `-bpf-min-func` | `0` | カーネル側で短い関数スパンを捨てる。安価だが子スパンが root 直下に付け替わる |
| `-include-path` | (なし = 全ファイル) | このディレクトリ以下のファイルで定義された関数だけをスパンにする。カーネル側で前方一致判定。カンマ区切りか複数指定 (最大 8 件) |
| `-max-spans` | `5000` | 1 リクエストあたりのスパン数上限 |
| `-export-queue-size` | `4 × -max-spans` (最低 2048) | OTLP エクスポータが送信待ちで抱えられるスパン数。溢れた分は SDK が捨てる |
| `-trace-functions` | `true` | `false` にすると関数プローブを張らず、リクエストスパンだけにする |
| `-trace-mysql` | `false` | mysqlnd 経由の MySQL クエリをスパンにする ([MySQL クエリ](#mysql-クエリ)) |
| `-mysqlnd` | (自動検出) | mysqlnd.so のパス。mysqlnd が PHP に静的リンクされているならその実行ファイル。省略時はトレース中のプロセスが読み込んでいるものを使う |
| `-mysql-raw-query` | `false` | SQL をそのまま送る。既定では文字列・数値リテラルを `?` に置き換える |
| `-trace-memcached` | `false` | memcached 拡張のコマンドをスパンにする ([memcached コマンド](#memcached-コマンド)) |
| `-libmemcached` | (自動検出) | memcached 拡張がリンクしている libmemcached.so のパス。省略時はトレース中のプロセスが読み込んでいるものを使う |
| `-trace-curl` | `false` | curl 拡張の HTTP リクエストをスパンにする ([HTTP リクエスト (curl)](#http-リクエスト-curl)) |
| `-libcurl` | (自動検出) | curl 拡張がリンクしている libcurl.so のパス。省略時はトレース中のプロセスが読み込んでいるものを使う |
| `-curl-raw-url` | `false` | URL のクエリの値をそのまま送る。既定では `REDACTED` に置き換える |
| `-request-uri` | `true` | リクエストスパンの名前とパスを `REQUEST_URI` から取る ([リクエストスパンの名前](#リクエストスパンの名前)) |
| `-request-raw-query` | `false` | リクエストのクエリの値をそのまま送る。既定では `REDACTED` に置き換える |
| `-otlp-protocol` | `grpc` | `grpc` / `http` / `stdout` |
| `-otlp-endpoint` | (空) | `host:port` か `https://host/path` 形式の URL。URL なら TLS はスキームで決まり、http ではパスがそのまま使われる。空なら `OTEL_EXPORTER_OTLP_*` 環境変数に従う |
| `-otlp-insecure` | `true` | `host:port` 指定時に TLS を使わない。リモートに送るときは `-otlp-insecure=false` |
| `-otlp-header` | (なし) | 追加ヘッダ `key=value`。複数指定可 |
| `-otlp-basic-auth-user` | (空) | Basic 認証のユーザー (`PHP_TRACER_OTLP_BASIC_AUTH_USER`)。パスワードは環境変数 `PHP_TRACER_OTLP_BASIC_AUTH_PASSWORD` からのみ読む |
| `-service-name` | `php` | `service.name` |
| `-resource-attribute` | (なし) | 追加のリソース属性 `key=value`。複数指定可 |
| `-container-attributes` | `true` | コンテナで動くプロセスのリクエストに `container.id` と `k8s.pod.uid` を付ける (cgroup から読む) |
| `-max-request-age` | `1m` | `request__shutdown` が来ないリクエストのバッファを捨てるまでの時間 |

## 対象ファイルの絞り込み

`-include-path` を指定すると、そのディレクトリ以下のファイルで定義された関数だけが
スパンになります。vendor 配下のフレームワークやライブラリを除いて、アプリのコードだけを
見たい場合に使います。

```sh
php-ebpf-tracer \
  -include-path /var/www/app/app \
  -include-path /var/www/app/routes
# 同じ指定: -include-path /var/www/app/app,/var/www/app/routes
```

- 判定は関数を定義したファイルのパスに対する前方一致で、**カーネル内で**行います。
  対象外の関数は ring buffer にも Go 側のバッファにも載りません。
- 末尾に `/` がなければ補います。`/var/www/app` が `/var/www/app2/` に一致することは
  ありません。
- 対象外の関数から呼ばれた関数は、スパンになっている最も近い祖先 (なければ root) の
  子になります。フレームワーク経由で呼ばれるコントローラも root 直下などに正しくぶら下がります。
- `-max-depth` と `php.call.depth` は、対象外の関数も含めた実際の呼び出しの深さで数えます。
  フレームワークはアプリのコードを深い位置から呼ぶため (Laravel のコントローラのアクションは
  深さ 40 前後)、`-include-path` を指定したときの `-max-depth` の既定値は、カーネルが追跡できる
  上限の 128 になります。対象外のフレームはスパンにならないので、上限を上げてもスパンはほとんど
  増えません。
- 対象外の関数でも USDT プローブ自体は発火するので、プローブのオーバーヘッドは変わりません。
  減るのは ring buffer に書くレコードと、Go 側の処理量です。
- パスは最大 8 件、長さは 127 バイトまでです。カーネルはパスを 127 バイトまでしか
  読まないため、それより深いパスは判定できません。

## MySQL クエリ

`-trace-mysql` を指定すると、mysqli / PDO (pdo_mysql) が mysqlnd 経由で発行した
クエリを、発行元の PHP 関数の子スパン (span kind `CLIENT`) として送ります。

```sh
sudo ./build/php-ebpf-tracer -binary /usr/sbin/php-fpm8.5 -trace-mysql
```

mysqlnd には USDT がなく、ディストリビューションのパッケージはシンボルも
落としてありますが、メソッドテーブル (`mysqlnd_mysqlnd_conn_data_methods`,
`mysqlnd_mysqlnd_command_methods`) は公開シンボルです。アタッチ時にテーブルの
該当スロットを `R_*_RELATIVE` 再配置から読み、関数のファイルオフセットに
uprobe を張ります。

| 計測区間 | 対象 |
| --- | --- |
| `conn_data::query` の入口〜戻り | `mysqli_query`, `PDO::query` / `exec`, エミュレートされた prepare |
| `command::stmt_execute` の入口〜`query_read_result_set_header` の戻り | ネイティブの prepared statement の実行 |

- どちらも結果ヘッダの受信までで、行の fetch は含みません。
- ネイティブ prepare の SQL は `command::stmt_prepare` で取り、同じ接続で
  初めて見る statement id の execute に結び付けます (サーバが返す id は
  プローブからは見えないため)。prepare 自体はスパンにしません。
- 属性は OTel の DB 規約に従い `db.system.name` (と旧名の `db.system`) =
  `mysql`, `db.query.text`, `db.operation.name` を付けます。スパン名は
  `SELECT` などの操作名です。mysqlnd が失敗を返したクエリはステータスが Error に
  なります。
- SQL はカーネルで先頭 1023 バイトまでコピーし、切れた場合は
  `php.db.query.truncated=true` を付けます。
- クエリスパンは `-min-span` の対象外ですが、`-max-spans` には数えます。
- 対応しているのはメソッドテーブルの並びを `mysqlnd_structs.h` で確認済みの mysqlnd
  (PHP 8.1〜8.5) だけです。テーブルの並びは PHP 8.1/8.2 と 8.3〜8.5 の 2 通りで
  (8.3 で `COM_SHUTDOWN` のメソッドが削除された)、プローブする関数の引数は同じです。
  動作確認は PHP 8.5 (Ubuntu 26.04) と PHP 8.1 (Ubuntu 22.04) で行っています。
  テーブルのサイズが違う場合は起動時にエラーになります。

## memcached コマンド

`-trace-memcached` を指定すると、memcached 拡張 (pecl memcached) のコマンドを、
発行元の PHP 関数の子スパン (span kind `CLIENT`) として送ります。セッションハンドラ
(`session.save_handler=memcached`) の読み書きとロックも含みます。

```sh
sudo ./build/php-ebpf-tracer -binary /usr/sbin/php-fpm8.1 -trace-memcached
```

memcached 拡張は libmemcached の上に作られていて、libmemcached の API は公開
シンボルです。起動時に libmemcached.so (`/usr/lib/*-linux-gnu/libmemcached.so.*` など)
を探し、以下の関数のファイルオフセットに uprobe を張ります。見つからない、または
複数ある場合は `-libmemcached` でパスを指定してください。

| 計測区間 | 対象 |
| --- | --- |
| `memcached_{set,add,replace,append,prepend,cas}` (と `*_by_key`) の入口〜戻り | `set`, `add`, `setMulti` など。`setMulti` はキーごとに 1 スパン |
| `memcached_{delete,touch,increment,decrement}` (と `*_by_key`, `*_with_initial`) の入口〜戻り | `delete`, `touch`, `increment` など |
| `memcached_mget` (と `_by_key`) の入口〜結果がなくなった `memcached_fetch_result` の戻り | `get`, `getMulti`, `getByKey` |
| `memcached_get` (と `_by_key`) の入口〜戻り | セッションの読み込み |

付ける属性:

| 属性 | 内容 |
| --- | --- |
| `db.system.name` / `db.system` | `memcached` |
| `db.operation.name` | コマンド (`get`, `set`, `delete` など)。スパン名は `memcached get` のように付ける |
| `php.memcached.key` | キー。`getMulti` は先頭のキー。255 バイトを超えた分は切り、`php.memcached.key.truncated=true` を付ける |
| `php.memcached.value_length` | ペイロードのバイト数。格納系は送信した値、`get` は受け取った値の合計 |
| `php.memcached.key_count` / `php.memcached.hits` | `get` のみ。要求したキーの数と、値が返ったキーの数 |
| `db.operation.batch.size` | 2 つ以上のキーを要求した `get` のみ |
| `db.response.status_code` | libmemcached の戻り値 (`SUCCESS`, `NOTFOUND`, `NOTSTORED` など) |

- ペイロード長は memcached 拡張がシリアライズ・圧縮した後の、実際にサーバとやりとりした
  バイト数です。
- `NOTFOUND` (ミス)、`NOTSTORED` (`add` の重複など)、`DATA_EXISTS` (`cas` の競合) は
  エラーにしません。それ以外の失敗 (`TIMEOUT`, `CONNECTION_FAILURE` など) は
  ステータスが Error になります。
- 格納が失敗すると memcached 拡張は `memcached.store_retry_count` 回まで再試行するので、
  そのぶんスパンが増えます (実際にサーバへ送った回数です)。
- `getDelayed` のように結果を取り出さない `get` は、次のコマンドかリクエストの終わりで、
  mget が戻った時点までのスパンとして送ります。
- キーはそのまま送ります。キーに個人情報を含めている場合は注意してください。
- memcached のスパンは `-min-span` の対象外ですが、`-max-spans` には数えます。
- 動作確認は x86_64 の libmemcached 1.0.18 (Ubuntu 22.04 の libmemcached11) と
  memcached 拡張 3.1.5 で行っています。

## HTTP リクエスト (curl)

`-trace-curl` を指定すると、curl 拡張が libcurl で送った HTTP リクエストを、発行元の
PHP 関数の子スパン (span kind `CLIENT`) として送ります。Guzzle や Laravel の HTTP
クライアント (`Http::get`, `Http::pool`) も curl 拡張を使うので対象になります。

```sh
sudo ./build/php-ebpf-tracer -binary /usr/sbin/php-fpm8.1 -trace-curl
```

libcurl の API は公開シンボルなので、起動時に libcurl.so (`/usr/lib/*-linux-gnu/libcurl.so.*` など)
を探して uprobe を張ります。Debian / Ubuntu の libcurl-gnutls は curl 拡張が使わないので
対象外です。見つからない、または複数ある場合は `-libcurl` でパスを指定してください。

| 計測区間 | 対象 |
| --- | --- |
| `curl_easy_perform` の入口〜戻り | `curl_exec`、Guzzle の同期リクエスト |
| `curl_multi_add_handle` の入口〜そのハンドルの完了を返した `curl_multi_info_read` の戻り | `curl_multi_exec`、Guzzle の非同期リクエスト、`Http::pool` |

URL とメソッドは `curl_easy_setopt` (`CURLOPT_URL`, `CURLOPT_CUSTOMREQUEST`, `CURLOPT_POST`,
`CURLOPT_NOBODY` など) からハンドルごとに覚えておき、libcurl と同じ規則でメソッドを決めます。

付ける属性 (OTel の HTTP クライアントの規約):

| 属性 | 内容 |
| --- | --- |
| `http.request.method` | メソッド。規約にないもの (`PROPFIND` など) は `_OTHER` にし、`http.request.method_original` に元の値を入れる |
| `url.full` | URL。認証情報は常に `REDACTED` に置き換え、クエリの値も既定で置き換える (`-curl-raw-url` で無効) |
| `url.scheme` / `server.address` / `server.port` | URL から。スキームのない URL は libcurl と同じく http とみなす |
| `http.response.status_code` | レスポンスのステータス (下記の条件のとき) |
| `error.type` | 失敗したとき。libcurl のエラー (`CURLE_OPERATION_TIMEDOUT` など) か、400 以上のステータス |
| `php.curl.multi` | `curl_multi_exec` 経由のとき `true` |
| `php.http.url.truncated` | URL が 511 バイトを超えて切れたとき `true` |

- スパン名は `GET api.example.com` のように、メソッドに宛先のホストを付けます
  (規約はメソッドだけですが、トレース上で宛先がわかるようにしています)。
- libcurl のエラーと 400 以上のステータスはステータスが Error になります。
- **ステータスは PHP が `curl_getinfo` で読んだときだけ取れます。** レスポンスのステータスは
  libcurl の内部構造にしかなく、公開 API で取れるのは `curl_easy_getinfo` だけだからです。
  Laravel の HTTP クライアントは毎回読むので取れますが、素の Guzzle は `on_stats` オプションを
  渡すかエラーになったときしか読まず、成功したリクエストにはステータスが付きません。
  読まれなかったリクエストは、ハンドルの再利用・`curl_reset`・解放のときに送ります。
- `curl_multi_exec` のリクエストは、PHP が `curl_multi_info_read` で完了を受け取った時点を
  終わりとするので、実際の完了より少し遅くなります。
- HTTP のスパンは `-min-span` の対象外ですが、`-max-spans` には数えます。
- `file_get_contents('https://...')` などの PHP のストリームは libcurl を使わないので対象外です。
- 動作確認は x86_64 の libcurl 7.81.0 (Ubuntu 22.04 の libcurl4)、PHP 8.1、Guzzle 7、
  Laravel 10 で行っています。

## リクエストスパンの名前

リクエストスパンの名前は `GET /todos/3/toggle` のように、メソッドとクライアントが要求した
パス (クエリを除く) にします。

`request__startup` / `request__shutdown` が渡す URI は、php-fpm ではスクリプト名
(`SCRIPT_NAME`) です。Laravel や WordPress のようにすべてのリクエストを `index.php` で
受けるアプリでは常に `/index.php` になり、どのリクエストか区別できません。mod_php でも、
`.htaccess` の `RewriteRule` で `index.php` に渡すと内部リダイレクトになるので同じです。

そこで、PHP が `$_SERVER` を作るときに変数を 1 つずつ登録する `php_register_variable_ex`
に uprobe を張り、Web サーバが渡した `REQUEST_URI` を読みます。PHP が拡張向けに公開している
関数なので、strip されたバイナリでも `-binary` の実行ファイルから見つかります。
見つからないバイナリでは警告を出し、従来どおり SAPI の URI を使います。

| 属性 | 内容 |
| --- | --- |
| `url.path` | クライアントが要求したパス |
| `url.query` | クエリ。値は既定で `REDACTED` に置き換える (`-request-raw-query` で無効) |
| `php.sapi.request_uri` | SAPI の URI (php-fpm ではスクリプト名) |
| `php.request_uri.truncated` | `REQUEST_URI` が 511 バイトを超えて切れたとき `true` |

- **`$_SERVER` を使わないスクリプトでは取れません。** PHP の既定 (`auto_globals_jit`) では、
  スクリプトが `$_SERVER` を使ったときだけ作られるためです。Laravel や WordPress は必ず使います。
  取れなかったリクエストは従来どおり SAPI の URI (`/index.php` など) を名前にします。
- `$_GET` / `$_POST` / `$_COOKIE` も同じ関数で登録されるので、クライアントが `REQUEST_URI` という
  名前のパラメータを送ることができます。`$_GET` と urlencoded の `$_POST` はスタック上の配列に
  登録されるので無視し、それ以外は最後の値を使います。リクエストのパラメータは起動時に、
  `$_SERVER` はスクリプトが使うときに登録されるので、`$_SERVER` があれば必ずその値になります。
- パスごとにスパン名が変わるので、`/todos/3` と `/todos/4` は別の名前になります。スパン名で
  集計する機能 (Tempo の span metrics など) では種類が増えます。
- 読む値は `zval` と `zend_string` のレイアウトに依存します (PHP 7.0 以降変わっていません)。
  動作確認は x86_64 の PHP 8.1 (php-fpm、Ubuntu 22.04) で行っています。

## 送信判定 (テールサンプリング) の仕組み

1. `request__startup` でカーネルが trace id / root span id を採番し、
   per-request state を `requests` ハッシュマップに作ります。
2. 関数スパンはリクエストが終わるまで **Go 側のメモリにバッファ**されます
   (`-max-spans` 件まで)。この時点ではまだ何も送信しません。
3. `request__shutdown` で `ts_end - ts_start` を計算し、`-min-duration` 未満なら
   バッファごと破棄します。閾値以上なら木構造を組み立てて OTLP に流します。

閾値未満のリクエストではエクスポータもシリアライズも一切走らないため、
高スループットなアプリでも送信側のコストは遅いリクエストの分だけで済みます。

## アタッチ方式 (global と scan)

uprobe はプロセスではなくファイル (inode) に張られるので、トレーサは PHP バイナリと
ライブラリをファイルごとに 1 回だけアタッチし、それを実行する全プロセス (後から起動する
ものも含む) が対象になります。

PHP バイナリが PIE (`Type: DYN`) の場合、**カーネル 5.15 未満では USDT プローブを
pid を指定せずに一括アタッチできません** (libbpf が BPF cookie なしでは
プロセスのロードベースを解決できないため)。`-attach-mode auto` が既定で、
まず一括アタッチを試し、拒否されたバイナリだけ 1 プロセスずつアタッチします。

`-scan-interval` ごとに `/proc` を走査し、対象のプロセス (`-binary` を実行しているか、
`-discover-exe` に名前が一致するもの) を探します。新しいプロセスが読み込んでいる
PHP バイナリとライブラリ (`/proc/<pid>/maps`) のうち未知のものをアタッチし、
プロセスごとのアタッチが必要なものは張り、消えたプロセスの link は破棄します。
ファイルは inode 番号・サイズ・更新時刻で区別するので、同じファイルに二重に
アタッチすることはありません。デバイス番号は使いません。コンテナの overlayfs は
コンテナごとに別のデバイスを見せますが、uprobe はその下の共通のファイルに張られるため、
同じイメージの Pod が複数あってもアタッチは 1 回です。コンテナから使う場合はホストの `/proc` が見える
必要があるため、`pid: host` (compose)、`--pid=host`、`hostPID: true` (Kubernetes) を
付けてください。

プロセスごとのアタッチの弱点はスキャン間隔より短命なプロセスを取りこぼすことです。
php-fpm や `php -S` のような常駐プロセスなら問題になりません。
短命な CLI プロセスを確実に拾いたい場合はカーネル 5.15 以上を使うか、
PHP を non-PIE でビルドしてください。

## dtrace なしの PHP (uprobe モード)

USDT プローブのない PHP (`--enable-dtrace` なしのビルド。公式 Docker イメージ `php:*` も
これです) には、プローブの代わりに `php_request_startup` / `php_request_shutdown` に
uprobe を張ってリクエストスパンを作ります。どちらを使うかはバイナリごとに自動で決まり、
ログの `attached PHP binary ... probes=usdt|uprobe` で確認できます。

- リクエストのメソッド・スクリプト・URI は、USDT プローブが渡すのと同じ
  `SG(request_info)` を `sapi_globals` から読みます。`sapi_globals` の位置は BPF cookie で
  渡すので、カーネル 5.15 以上が必要です (それ未満ではこの 3 つが空になり、名前は
  `REQUEST_URI` のプローブで付きます)。ZTS ビルドでは `sapi_globals` がスレッドごとなので
  読めません。
- MySQL・memcached・HTTP (curl) のスパン、リクエストのパスは USDT のときと同じです。
  公式イメージは `strip` されていますが、使う関数とテーブルは公開シンボルなので見つかります。
  mysqlnd は PHP 本体に組み込まれています。
- **関数スパンは出ません**。PHP 7 以降の VM はユーザー関数の呼び出しで C の関数を
  呼ばないため、`--enable-dtrace` と `USE_ZEND_DTRACE=1` が必要です。

## コンテナと Kubernetes

`-discover-exe` を使うと、トレーサ 1 つでノード上のコンテナの PHP をまとめて
トレースできます。各コンテナの PHP バイナリと、それが読み込んでいる libcurl などは
`/proc/<pid>/root/...` 経由で読み、そのファイルにアタッチします。

```sh
sudo ./build/php-ebpf-tracer -discover-exe 'php-fpm*,php' -trace-mysql -trace-curl \
    -otlp-endpoint collector:4317
```

リクエストのリソースには、プロセスの cgroup から読んだ `container.id` と
(Kubernetes では) `k8s.pod.uid` を付けます (`-container-attributes`)。トレーサは
Kubernetes API を使わないので、Pod 名・namespace・Deployment・ラベルは OpenTelemetry
Collector の `k8sattributes` プロセッサで付けてください。`service.name` も Collector で
Pod のラベルなどから決めます。設定例は `deploy/kubernetes/otel-collector.yaml` にあります。
php-fpm は起動時にプロセスタイトルを書き換えるときに環境変数の領域を消すため、
トレーサが PHP プロセスの `OTEL_SERVICE_NAME` を読むことはできません。

`deploy/kubernetes/daemonset.yaml` が DaemonSet のマニフェストです。イメージは
`docker/release.Dockerfile` の `image` ターゲットで、タグを打つと CI が
`ghcr.io/egmc/php-ebpf-tracer:<tag>` に push します。

```sh
docker buildx build -f docker/release.Dockerfile --target image -t php-ebpf-tracer .
```

必要な権限:

| 設定 | 理由 |
| --- | --- |
| `hostPID: true` | ほかの Pod のプロセスを `/proc` で見つけるため |
| `CAP_BPF` | BPF プログラムとマップのロード |
| `CAP_PERFMON` | uprobe・USDT のアタッチ |
| `CAP_SYS_ADMIN` | 全プロセス向け (pid=-1) の uprobe。Ubuntu 22.04 (カーネル 5.15) では `CAP_PERFMON` だけでは `perf_event_open` が拒否された |
| `CAP_SYS_PTRACE` | ほかのユーザーのプロセスの `/proc/<pid>/maps`、`/proc/<pid>/root` を読むため |
| `CAP_DAC_READ_SEARCH` | ほかのコンテナの PHP バイナリ・ライブラリを読むため |
| `CAP_SYS_RESOURCE` | カーネル 5.11 未満で memlock の上限を外すため |
| `seccompProfile: Unconfined` | コンテナランタイムの既定の seccomp プロファイルが `bpf()` や `perf_event_open()` を拒否することがあるため |

## 設計メモ

**シャドウスタック** — `function__entry` は `frames[depth]` に開始時刻と span id を
積むだけ、`function__return` がそれを取り出して 1 レコードを ring buffer に書きます。
関数名・クラス名・行番号は return 側のプローブ引数からそのまま読めるので、
entry 側で文字列をコピーするのは、関数名が `main` かどうかと `-include-path` を判定するときだけです。
`-include-path` の指定がなければ、ベリファイアがその判定コードごと取り除きます。
対象外のフレームには祖先の span id を引き継がせておくので、子のスパンは
`frames[depth-1]` を見るだけで正しい親を得られます。

**壊れた木の修復** — `zend_bailout` (fatal error / `exit()`) で巻き戻された場合や
`-min-span` でスパンを落とした場合、子スパンは親を失います。
`pipeline.Request.finalize` が生存している最も近い祖先 (なければ root) に
付け替えるので、木が分断されることはありません。

**送信キュー** — 1 リクエスト分のスパンは OTel SDK の BatchSpanProcessor に一度に渡され、
キューに入りきらない分は SDK が黙って捨てます。キューは `-export-queue-size` で広げてあり、
さらに root スパンを最初に積むので、溢れても失われるのは後ろの関数スパンだけで、
リクエストスパンは残ります。

**時刻** — BPF 側は `bpf_ktime_get_ns()` (CLOCK_MONOTONIC) です。
起動時に一度だけ CLOCK_MONOTONIC と CLOCK_REALTIME の差分を取り、その
オフセットで壁時計に変換します (`internal/monoclock`)。オフセットを取り直さない
ことで、NTP がずれてもトレース間で時刻が飛ばないようにしています。

**CO-RE 不使用** — カーネル構造体を一切参照していないので BTF なしの
カーネル (Docker Desktop の LinuxKit など) でもそのままロードできます。

## 制限事項

- 関数スパンの対象は **PHP のユーザーランド関数のみ**です。`function__entry` は内部関数
  (`usleep` 等) では発火しません。
- `main` (スクリプトのトップレベルのコード) はスパンにしません。エントリスクリプトは
  リクエストスパンが表しており、それ以外はほぼオートローダによるクラスファイルの
  `include` / `require` だからです。その中から呼ばれた関数は、最も近い祖先の子になります。
- `bpf_get_current_pid_tgid()` は初期 PID 名前空間の PID を返します。
  コンテナ内の PID とは一致しません。`-pid` に渡すのもホスト側の PID です。
- SIGKILL されたプロセスのカーネル側 state は `-max-request-age` の
  スイープで回収されます。
- 関数プローブは呼び出しごとに発火するため、深い再帰や大量の関数呼び出しを行う
  アプリでは `-max-depth` / `-bpf-min-func` でイベント量を絞ってください。

## リポジトリ構成

```
bpf/php_tracer.h        BPF と Go で共有するレコードのワイヤフォーマット定義
bpf/php_tracer.bpf.c    USDT プローブ + シャドウスタック + ring buffer
internal/event/         ring buffer レコードのデコード (cgo なし)
internal/bpfobj/        ビルドした BPF オブジェクトの埋め込み (make がコピーする)
internal/bpftracer/     libbpfgo でのロード・アタッチ・ポーリング
internal/pipeline/      リクエスト単位のバッファリングと閾値判定
internal/otelexport/    OTel スパン組み立てと OTLP 送信
internal/mysqlnd/       mysqlnd のメソッドテーブルから uprobe の位置を求める (cgo なし)
internal/elfsym/        共有ライブラリの公開シンボルから uprobe の位置を求める (cgo なし)
internal/libmemcached/  memcached のプローブを張る libmemcached の関数
internal/libcurl/       HTTP のプローブを張る libcurl の関数
internal/requesturi/    REQUEST_URI のプローブを張る PHP の関数
internal/phpbin/        PHP バイナリの USDT プローブの有無と uprobe モードで張る関数 (cgo なし)
internal/procfs/        /proc からプロセスの実行ファイル・マップ・コンテナを読む (cgo なし)
internal/targets/       トレースするプロセスを見つけ、バイナリとライブラリをファイルごとにアタッチする (cgo なし)
internal/procattr/      プロセスのリソース属性 (container.id, k8s.pod.uid) (cgo なし)
internal/monoclock/     CLOCK_MONOTONIC → 壁時計の変換
cmd/php-ebpf-tracer/    CLI
docker/                 PHP (dtrace 有効) とトレーサのイメージ、静的リリースビルドとコンテナイメージ (release.Dockerfile)
deploy/kubernetes/      DaemonSet のマニフェストと OpenTelemetry Collector の設定例
scripts/dist.sh         リリースアーカイブの作成 (サードパーティのライセンスと libelf のソースを同梱)
LICENSES/               BPF プログラムのライセンス本文と Apache-2.0
examples/               デモアプリと負荷生成スクリプト
```

## トラブルシューティング

**関数スパンが 1 つも出ない (`spans_buffered=0`)**
PHP プロセスに `USE_ZEND_DTRACE=1` が渡っていません。リクエストスパンだけが
出ている場合はほぼこれです。

**`attach ... : operation not supported`**
PIE バイナリ + カーネル 5.15 未満です。`-attach-mode scan` が自動で使われますが、
コンテナから使う場合は `--pid=host` が必要です。

**`load BPF object: ... permission denied` + verifier のログ**
カーネルの verifier がプログラムを拒否しています。ログの末尾に理由が出ます。
`-max-depth` を下げても変わらない場合は BPF プログラム側の修正が必要です。

**`spans_dropped_cap` が増える**
1 リクエストの関数呼び出しが `-max-spans` を超えています。`-max-depth` を
下げるか `-max-spans` を上げてください。

**動作確認のワンライナー**

```sh
# トレーサの統計 (30 秒ごと)
docker compose logs -f tracer | grep msg=stats

# Jaeger に届いているか
curl -s 'http://localhost:16686/api/services'
```

## ライセンス

- Go のコード、ドキュメントなど: [Apache License 2.0](LICENSE)
- BPF プログラム (`bpf/`): `GPL-2.0-only OR BSD-2-Clause` のデュアルライセンス
  ([GPL-2.0](LICENSES/GPL-2.0-only.txt), [BSD-2-Clause](LICENSES/BSD-2-Clause.txt))。
  カーネルに対しては GPL 互換の `Dual BSD/GPL` を宣言しています。

リリースバイナリにはサードパーティのライブラリが静的リンクされています。
各ライセンスはアーカイブ内の `THIRD_PARTY_LICENSES/` に同梱しています。

| コンポーネント | ライセンス |
| --- | --- |
| Go 標準ライブラリと Go モジュール (OpenTelemetry, libbpfgo, gRPC など) | Apache-2.0 / BSD-3-Clause / MIT |
| libbpf | BSD-2-Clause (`LGPL-2.1 OR BSD-2-Clause` から選択) |
| libelf (elfutils) | LGPL-3.0-or-later (`LGPL-3.0-or-later OR GPL-2.0-or-later` から選択) |
| zlib | Zlib |
| zstd | BSD-3-Clause (`BSD-3-Clause OR GPL-2.0-only` から選択) |
| musl | MIT |

libelf は LGPL に従い、ビルドに使った elfutils のソースと Alpine のパッチを
リリースの `sources/` に添付しています。本プロジェクトのソースとビルド手順
(`make release`) も公開しているので、別の libelf と再リンクできます。
