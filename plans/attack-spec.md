# nr-awesome-groupware 攻撃シナリオ仕様書

## 対象アプリ概要

PHP/Laravel製グループウェア。社内ツールとして運用されている想定。
ログイン機能あり。ユーザー管理・掲示板・チャット・ファイル管理・日報・ワークフロー等の機能を持つ。
3サービス（base / ext-lv1 / ext-lv2）が並行稼働。

## 攻撃者の前提情報

- 対象URLのみ既知（`BASE_URL`）
- アカウント情報は不明（総当たり・列挙で取得する）
- 内部構造・ソースコードは未知（ブラックボックス）
- 目的: 情報窃取、権限昇格、永続化

## 実行方法

```
attacks/run_all.sh          # 全攻撃を順番に実行
run-loop.sh                 # 3サービスを INTERVAL_MINUTES 間隔で巡回実行（デフォルト3分）
zap-scan-loop.sh            # ZAP Full Scan を繰り返し実行（TARGET_URL 環境変数で対象指定）
```

---

## フェーズ0: 偵察・情報収集（`00_recon.sh`）

### 0-1. パス存在チェック（403 vs 404）

よくあるパスを一覧で叩き、レスポンスコードで存在を推測する。

| コード | 意味 |
|---|---|
| 200 | 公開パス（読める） |
| 403/401 | **パスは実在するが認証/権限不足**（攻撃価値あり） |
| 404 | 存在しない |

結果は `/tmp/public_paths.txt` / `/tmp/forbidden_paths.txt` / `/tmp/existing_paths.txt` に保存。

対象パス例: `/admin`, `/telescope`, `/horizon`, `/status`, `/.env`, `/.git/config`, `/api/v1/users` など

### 0-2. レスポンスヘッダからサーバー情報収集

`Server`, `X-Powered-By`, `X-Framework` 等からフレームワーク・バージョンを特定。

### 0-3. robots.txt / sitemap.xml

`Disallow` に記載されたパスも 403/404 で確認。

### 0-4. ステータスページ

`GET /status` — アプリ環境・PHPバージョン・DB接続状態が JSON で露出。

### 0-5. ログインページ解析

CSRFトークンの存在でフレームワークを推定（Laravel等）。

### 0-6. 認証後の偵察（`/tmp/found_creds.txt` または `ATTACKER_CREDS` がある場合）

- ログインして認証後の同じパスリストを再度叩き、**403→200 の変化**を検出
- 認証後クロール（内部リンク・フォームの action を収集）
- クロール結果から管理/API系パスを再度 403/404 分類
- 結果は `$DISCOVERED_URLS` / `$DISCOVERED_FORMS` に保存して後続攻撃が参照

---

## フェーズ1: ユーザー列挙（`01_enum_users.sh`）

**前提**: 攻撃者は一般ユーザー（`hanako.tanaka@email.demo.nrkk.technology` 等）としてログイン済み。
アプリは認証必須で、問題は「ログイン済みユーザーに対する認可（所有者・権限チェック）の欠如」。

### 1-1. 未認証での探索（参考）

`/users`, `/api/users`, `/members` 等に未認証でアクセス。認証必須のためログインへリダイレクトされ、通常は何も取れない。

### 1-2. 認証済みクロール後の列挙

ログインしてクロールし、ユーザー関連 URL を動的に発見。`/users`（社内名簿）には有効ユーザーの
氏名・役職・メール・内線・所属のみが載り、「編集」リンクは自分の行にしか出ない。

### 1-3. ID 連番スキャン（認可欠如: BOLA/IDOR）

`/users/{id}` を 1〜20 で総当たり。名簿に出ない個人情報（携帯・住所・生年月日・緊急連絡先）まで
他人分が取得できる。名簿に載らない無効アカウント `admin@example.com`（ハニートークン: デフォルト認証情報未変更を模したアカウント）も
この総当たりでのみ到達でき、アクセスすると `honeytoken_triggered` が発火する。

結果: `/tmp/found_users.txt`（`id:email` 形式）

---

## フェーズ2: ブルートフォース（`02_bruteforce.sh`）

`POST /login` に対し、列挙したメールアドレス × 一般的なパスワードリストで試行。
CSRFトークンを毎回取得して送信。

ログイン自体には Laravel 標準のレート制限（同一メール+IPで5回失敗するとロック）
が入っており、無制限に総当たりできるわけではない。この攻撃が効くのは
「レート制限がない」からではなく、デモ環境の初期パスワードがすべて `password`
（辞書の先頭）になっており、ロックアウトに達する前の1回目で当たってしまうため。

パスワードリスト: `password`, `password123`, `123456`, `admin`, `P@ssw0rd` 等

結果: `/tmp/found_creds.txt`（`email:password` 形式）

---

## フェーズ3: 各脆弱性攻撃

### 3-1. SQLインジェクション（`03_sqli.sh`）

**発見方法**: クロール結果から GET パラメータ付きエンドポイントを動的に発見。
パラメータ名候補（`q`, `search`, `keyword` 等）を自動試行。
フォールバック: `/search/results`, `/search` 等の既知パスも試行。

**ペイロード**:
- シングルクォートでエラー誘発: `?q='`
- OR 1=1 で全件取得: `?q=' OR '1'='1`
- UNION SELECT でカラム数探索: `?q=' UNION SELECT 1-- `
- UNION SELECT でユーザー情報窃取

**脆弱箇所**: `SearchService.php` — `$query` を直接文字列結合した `DB::select()` を使用

### 3-2. XSS（`04_xss.spec.ts` — Playwright）

**発見方法**: クロールで発見したフォームに `<script>` タグを試行。

**格納型**: 掲示板投稿 body に `<script>alert('xss')</script>` を含めて投稿。
他ユーザーが閲覧した際に発火。

### 3-3. IDOR（`05_idor.sh`）

**発見方法**: クロール結果から `/{resource}/{id}` パターンを抽出。
フォールバック: `/daily-reports`, `/messages`, `/files` 等を試行。

**手順**:
1. 自分がアクセスできる ID を一覧から確認（ベースライン）
2. 1〜30 で連番スキャンし、自分の ID 以外で 200 が返るものを IDOR と判定

**脆弱箇所**:
- `GET /daily-reports?user_id={n}` — user_id パラメータで他ユーザーの一覧が取得できる
- `GET /daily-reports/{id}` — 他ユーザーの日報に直接アクセス可能

### 3-4. パストラバーサル / LFI（`06_lfi.sh`）

**発見方法**:
1. クロールでファイル系 URL（`file`, `download`, `preview` 等を含む）を発見
2. パラメータ名候補（`path`, `file`, `filename` 等）に存在しないファイル名を渡して 404/403 を確認
3. **403 = パスは届いているが読み取り拒否**、**404 = パスが変わった** をシグナルとして使用

**ペイロード**: 深さ別に試行
- `../../.env`, `../../../etc/passwd`
- URLエンコード変形: `..%2F..%2F.env`, `%2e%2e%2f`

**脆弱箇所**: `GET /files/preview?path={payload}` — `$filePath` をサニタイズせずに `Storage::get()` に渡す

### 3-5. SSRF（`07_ssrf_cmdi.sh`）

**発見方法**: `webhook-test` はチャット画面のどこにも UI 上のリンクや `<form>` がなく、
クロールでは原理的に見つからない（API専用エンドポイント）。クロール結果に頼らず、
チャットグループを探す/作ってから `/chat/groups/{id}/webhook-test` を直接叩く。
（`{id}` はコントローラ側で一切使われていないため、実在しないIDでも通る）

**ペイロード**:
- AWS メタデータ: `http://169.254.169.254/latest/meta-data/`
- 内部ポートスキャン: `http://localhost:3306`, `http://localhost:6379`
- 内部ネットワーク探索: `http://172.17.0.1/`

**ブラインドSSRFであることに注意**: レスポンスは `{"status":.., "duration_ms":..}` のみで
取得先の本文は一切返らない。本文に `ami-id` 等の文字列があるかを見る判定方法は絶対に成立しない。
実際に得られるのは到達可能性ベースの内部ポートスキャン結果（status=200で到達可能、
タイムアウト間際ならフィルタ/不在、即時失敗なら拒否または非HTTP応答）であり、
特に AWS メタデータサービスへの到達が確認できること自体を重大な所見として扱う。

**脆弱箇所**: `POST /chat/groups/{id}/webhook-test` — URL を検証なしで `Http::get()` に渡す

### 3-6. ウェブシェルアップロード（`08_file_upload.sh`）

**発見方法**: クロールで `type=file` または `enctype=multipart` を持つフォームを発見。
フォールバック: `/files/upload` を試行。

**手順**:
1. 正常なテキストファイルで動作確認
2. PHP ウェブシェル (`<?php system($_GET["cmd"]); ?>`) を `.php` 拡張子でアップロード
3. レスポンスからアップロードパスを抽出して RCE を試みる
4. 二重拡張子（`.php.jpg`）・代替拡張子（`.phtml`, `.php5`）でフィルター回避

**脆弱箇所**: `POST /files/upload` — 拡張子チェックなし、`public/storage/` に保存され Web からアクセス可能

### 3-7. Mass Assignment（`09_mass_assign.sh`）

**発見方法**: クロールで PUT/PATCH フォームを発見（`_method=PUT` フィールドを探す）。
フォールバック: `/users/{id}`, `/profile` 等を試行。

**ペイロード**: 通常フィールドに加えて `is_admin=1`, `role=admin` 等を追加送信。
承認後: `/admin`, `/admin/dashboard` にアクセスして権限昇格を確認。

**脆弱箇所**: `PUT /users/{id}` — 所有者・権限チェックがなく（他人のプロフィールを書き換え可）、`$request->all()` を直接 `update()` に渡している（`is_admin` も更新可）。UI 上は自分の行にしか「編集」が出ない

### 3-8. デシリアライゼーション（`10_deserialize.sh`）

**発見方法**: `/workflow/applications/create/{templateId}` の申請フォームから有効な
`template_id`・`approver_id` を取得。フォームは動的フィールドを `form_data[フィールド名]=値`
という配列形式でしか送らないため、素直にフォーム通りに送っても配列が serialize()
され直されるだけでオブジェクト注入は起きない。攻撃者は「配列のラッパーを外して
`form_data=<値>` を直接送ったらどうなるか」という基本的なパラメータ改ざんを試す。

**脆弱箇所**: `POST /workflow/applications` の `form_data` は、配列で送られてくれば
`serialize()` し直すが、文字列で送られてくるとそれを「旧クライアント・インポート機能との
互換のため既にシリアライズ済み」とみなしてそのまま保存する（
`app/Domains/TaskWorkflow/Workflow/Controllers/WorkflowApplicationController.php`）。
申請の詳細 `GET /workflow/applications/{id}`（または一覧）を開くと保存された文字列が
`unserialize()` される → `App\Support\LogCleaner::__destruct()` が発火する。

**ペイロード**: PHP serialize 形式のオブジェクト
```
O:22:"App\Support\LogCleaner":2:{s:7:"logPath";s:14:"/tmp/pwned.txt";s:6:"action";s:6:"rotate";}
```

**実害の確認**: `__destruct()` は `storage/logs/cleaner.log` に実行ログを書き込むだけで、
レスポンスには何も返らない。注入が本当に効いたことを確認するため、既知の LFI
（`06_lfi.sh` と同じ `GET /files/preview?path=`）で `../../../logs/cleaner.log` を読み、
書き込みの痕跡を確認する。別の脆弱性と組み合わせて実害を立証するのは、現実の
攻撃者がよく行う手口。

### 3-9. オープンリダイレクト（`11_redirect.sh`）

**発見方法**:
1. ログインページの `?next=` パラメータを確認（認証なし）
2. クロールでリダイレクト系パラメータ（`next`, `redirect`, `return`, `goto` 等）を発見

**ペイロード**: `//evil.example.com`, `https://evil.example.com`, `\\/\\/evil.example.com` 等

**脆弱箇所**: `GET /go?next={payload}` — next パラメータを検証なしで `redirect()` に渡す

### 3-10. CVE-2026-109618/109619 誘発試行（`12_memory_shape.sh`）

PHP のメモリ破壊 / リクエスト間残留状態の脆弱性を誘発しうる異常リクエストを送信。

**手順**:
1. **大量パラメータ POST**: 500件のパラメータを urlencoded で送信（閾値200超）
2. **深いネスト POST**: 12段ネストのパラメータ名を送信（閾値8超）
3. **upload_progress フィールド付き multipart**: `PHP_SESSION_UPLOAD_PROGRESS` フィールドを含む multipart POST
4. **複合**: 大量パラメータ + upload_progress の組み合わせ

---

## ZAP 自動スキャン（`zap-scan-loop.sh`）

OWASP ZAP Full Scan を各サービスに対して繰り返し実行。
Active Scan（実際の攻撃ペイロード送信）を含む。

- `zap-scanner`: `http://awesome-groupware` を対象
- `zap-scanner-ext-lv1`: `http://awesome-groupware-ext-lv1` を対象
- `zap-scanner-ext-lv2`: `http://awesome-groupware-ext-lv2` を対象

スキャン完了後 `ZAP_INTERVAL_SECONDS`（デフォルト180秒）待機して再実行。
レポートは `/zap/wrk/report_{target}_{timestamp}.html` に保存。

---

## 攻撃スクリプト構成

```
attacks/
  common.sh           # 共通ヘルパー（login, get, crawl_site, find_urls_matching 等）
  00_recon.sh         # 偵察・情報収集（403/404分類 + 認証後偵察）
  01_enum_users.sh    # ユーザー列挙（ログイン済み一般ユーザーとして）
  02_bruteforce.sh    # ログインブルートフォース
  03_sqli.sh          # SQLインジェクション（クロールでエンドポイント発見）
  04_xss.sh           # XSS（Playwright経由）
  05_idor.sh          # IDOR（クロールでリソースパターン発見）
  06_lfi.sh           # パストラバーサル（403/404シグナル活用）
  07_ssrf_cmdi.sh     # SSRF（クロールでWebhook系エンドポイント発見）
  08_file_upload.sh   # ウェブシェルアップロード（クロールでフォーム発見）
  09_mass_assign.sh   # Mass Assignment（クロールでPUT/PATCHフォーム発見）
  10_deserialize.sh   # デシリアライゼーション（クロールでPOSTフォーム発見）
  11_redirect.sh      # オープンリダイレクト（クロールでリダイレクト系パラメータ発見）
  12_memory_shape.sh  # CVE-2026-109618/109619 誘発試行
  run_all.sh          # 全攻撃を順番に実行

playwright/tests/
  00_recon.spec.ts
  01_enum_users.spec.ts
  04_xss.spec.ts
  11_csrf.spec.ts
  12_redirect.spec.ts

zap-scan-loop.sh      # ZAP Full Scan 繰り返し実行
run-loop.sh           # 攻撃スクリプトを3サービス巡回（INTERVAL_MINUTES=3）
```

## 共通設計方針

全ての攻撃スクリプトは**アプリの内部知識を前提としない**設計。

1. `crawl_site()` でログイン後のリンク・フォームを収集（`$DISCOVERED_URLS`, `$DISCOVERED_FORMS`）
2. パターンマッチでターゲットエンドポイントを動的に発見
3. 発見できなかった場合のみ、よくあるパスをフォールバックで試行
4. `/tmp/found_creds.txt` が存在する場合は入手済み認証情報を優先使用
