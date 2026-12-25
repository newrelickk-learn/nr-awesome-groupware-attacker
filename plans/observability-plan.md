# セキュリティ観測 ダッシュボード & アラート 実装計画

## 目的

攻撃スクリプト（`attacks/`）が実行したとき、どの脆弱性が突かれたかをNew Relicで観測できるようにする。
3サービス（base / ext-lv1 / ext-lv2）でデータの種類が異なるため、サービスごとに観測できる内容を分ける。

---

## 観測レベル別のカバレッジとセキュリティ効果

アプリは `NEW_RELIC_APP_NAME` 環境変数で切り替える3つの計装レベルで動く。
レベルが上がるほど「量的異常の推測」→「誰が何をしたかの帰属」→「攻撃の成否と種別の確定」へと観測精度が上がる。

### base（NRエージェントのみ・追加計装なし）

**何が取れるか**
- NRエージェントが自動収集する `Transaction` / `TransactionError` のみ
- `response.status` / `duration` / `request.uri` / `request.method` / 正規化トランザクション名

**観測できること**
- リクエスト総数・エラーレートの時系列変化（攻撃スクリプト実行タイミングの把握）
- ステータスコード分布（403/404集中→偵察、500集中→SQLi/デシリアライゼーションの推測）
- 特定エンドポイントへのリクエスト集中（`/login` POST増加、`/search/results` 増加など）
- レスポンスタイム劣化（SQLiによるスロークエリの兆候）

**観測できないこと**
- 送信元IP・ユーザーID → 「誰が」の帰属が不可能
- 攻撃の成否 → トラフィック・エラーの「量的な異常」から推測するしかない
- ペイロード内容 → どんなSQLiが来たか、どのパラメータが狙われたかは見えない

**達成できるセキュリティレベル**
攻撃の「存在」を事後的に気づける水準。アラートと組み合わせれば「何かがおかしい」と検知できるが、対応の根拠となる証拠が薄く、インシデント対応に時間がかかる。追加コストゼロで始められる最低限の可視性。

**このデータで取れる対策**

*即時対応（インシデント発生時）*
- エラーレートスパイクや`/login` POST急増のアラートを受けて「何かがおかしい」と気づき、手動での調査を開始するトリガーにできる
- ただし攻撃者の特定（IPもユーザーも不明）ができないため、「全ユーザーのパスワードをリセットする」「メンテナンスモードにして調査時間を確保する」程度の粗い対応しかできない

*再発防止（根本対策）*
- どのエンドポイントにアクセスが集中したかは分かるため、「`/login`にレート制限を追加する」「`/search/results`の入力バリデーションを強化する」といった対象エンドポイント単位の修正判断はできる
- ただし「攻撃が成功したか」「どんなペイロードが有効だったか」が見えないため、脆弱性の深刻度評価と優先順位付けが困難

---

### ext-lv1（base + `NrTransactionAttrsMiddleware`）

**base からの追加計装**
`NrTransactionAttrsMiddleware` が全トランザクションに以下のカスタム属性を付与する。アプリ側で攻撃かどうかを判定せず、事実の記録のみ行う。

| 属性グループ | 属性名 | 目的 |
|---|---|---|
| ユーザー | `user.id` / `user.email` | 認証状態・攻撃者の帰属（未認証は `'guest'`） |
| リクエスト | `http.method` / `http.route` / `http.path` / `http.status` | 正規化ルートでのBOLA集計・ステータス別フィルタ |
| 攻撃元 | `client.ip` / `client.user_agent` / `client.forwarded_for` | 攻撃元IP・ツール（sqlmap/ZAP等）の識別 |
| 量的情報 | `http.query_string_len` / `http.response_size` | SQLi列数探索の波形・BOLA過剰取得の推測 |
| 脅威シグナル | `security.threat` / `security.threat.url_path` | URLパストラバーサル試行の記録（`path_traversal`） |
| 認証失敗 | `login.email_hash` / `security.threat = 'bruteforce_attempt'` | ブルートフォース対象メール（SHA-256先頭8文字）・targeted vs stuffing の区別 |
| BOLAシード | `security.bola.route` / `security.bola.{param}` | 数値IDルートへのGET 200を記録。NRQLで連番走査パターンを事後分析 |

**baseに加えて観測できること**
- **誰が叩いたか**: `user.id` による攻撃者の帰属（認証済みユーザーvs未認証ゲスト）
- **どのルートを**: `http.route` の正規化により「`/users/3` も `/users/99` も `users/{user}` として集計」でき、BOLA的なスキャンを捉えられる
- **未認証フェーズの分離**: `user.id = 'guest'` フィルタで偵察・ブルートフォース等の認証前攻撃を切り出せる
- **攻撃元の特定**: `client.ip` と `client.user_agent` で攻撃ツール（sqlmap/ZAP/nikto）を識別し、IPブロックの判断材料になる
- **URLパストラバーサルの記録**: `security.threat = 'path_traversal'` で `../` 含むリクエストを即座に検知（NRアラート#15）
- **ブルートフォースの分類**: `login.email_hash` のFACETで同一メールへの集中（targeted）と分散（credential stuffing）を区別できる（NRアラート#16）
- **BOLA走査の事後分析**: `security.bola.route` + `user.id` の組み合わせで「誰が・どのルートで・何IDを連番スキャンしたか」をNRQLで検知できる（NRアラート#12）
- **量的な異常推測**: `http.query_string_len` の単調増加でSQLiの列数探索を、`http.response_size` の異常値でBOLA過剰取得を推測できる

**それでも観測できないこと**
- ペイロードの実際の値 → クエリ文字列の長さは分かるが、何が送られたかは見えない（lv2の `SecuritySuspiciousRequest.threat.value` が必要）
- 攻撃の成否の確定 → ステータスコードと量的情報から推測できるが、「成功した」の確定判定はlv2の `AppEvent` が必要

**達成できるセキュリティレベル**
「誰が・どこから・どのエンドポイントを・何回・どんなツールで」の帰属が可能になり、インシデント対応の初動が速くなる。攻撃者のIP・ユーザーアカウントを特定してブロックするための根拠が揃う。NRアラートの複合条件（BOLA走査・未認証POST・攻撃ツールUA・パストラバーサル等）により、アプリ側で判定ロジックを一切持たずに多様な攻撃パターンを検知できる。

**このデータで取れる対策**

*即時対応（インシデント発生時）*
- `user.id` が判明するため、「攻撃に使われたアカウント（`alice`）を即時無効化する」「セッションを全破棄する」といった対象を絞った対応ができる
- `client.ip` が記録されているため、「このIPをFW/LBレベルでブロックする」判断を即座に下せる
- `client.user_agent LIKE '%sqlmap%'` が検知された時点でツールの種類が判明し、そのツールの攻撃パターンに応じた防御（WAFルール追加等）を先手で打てる
- `security.bola.route` + `user.id` の組み合わせで「`alice` が `users/{user}` を1〜100番まで走査した」と確定できれば、そのルートへのアクセスを一時的に認証済みユーザーのみに制限する判断ができる
- `http.route` + `http.status` の組み合わせで「`users/{user}`に未認証で大量アクセスがあり、200が返っているルートがある」と分かれば、そのルートに認証ガードを緊急追加するかアクセスを一時遮断するかの判断材料になる
- ブルートフォースが進行中と分かれば、`/login`エンドポイントを一時的に無効化または厳格なレート制限に切り替える判断ができる

*再発防止（根本対策）*
- 「`users/{user}`が未認証で叩かれている」→ ルートに`auth`ミドルウェアが抜けている、またはパブリックルートとして誤設定されている、という修正箇所の特定ができる
- 「`/login` POST が失敗し続けている」→ `throttle`ミドルウェア（Laravelのレート制限）が未設定または閾値が高すぎる、という設定修正につながる
- `login.email_hash` の分布がFACET上で1〜2ハッシュに集中していれば targeted attack、多数のハッシュに分散していれば credential stuffing と判断でき、それぞれ「アカウントロックアウト強化」「漏洩リスト由来の可能性としてユーザーへのパスワード変更要求」という対策の方向性が決まる
- ただしペイロード内容が見えないため、「どのSQLiパターンが有効だったか」は分からず、WAFルールやバリデーション修正の具体的な内容はlv2なしには決められない

---

### ext-lv2（lv1 + `NrSecurityEventsMiddleware` + `AppEvent`）

**lv1 からの追加計装**
3種類のカスタムイベントが追加される。

| イベント | 記録主体 | 何が分かるか |
|---|---|---|
| `AppEvent` | 各コントローラー | 攻撃パターンを検知したとき、`suspected_attack_type` / `suspected_severity` / MITRE / OWASP 付きで記録 |
| `SecuritySuspiciousRequest` | Middleware | SQLi / XSS / PathTraversal のパターンをリクエスト到達時点で記録。実際のペイロード文字列（`threat.value`）が見える |
| `AbnormalPostShape` | Middleware | 異常なPOSTリクエスト形状（大量パラメータ・深いネスト・upload_progress）を検知。CVE誘発試みの観測 |

**lv1に加えて観測できること**
- **攻撃の成否**: `AppEvent` はコントローラーが「実際に検知した」ときに記録するため、単なる試みではなく「アプリが攻撃パターンと判断した」イベントを確認できる
- **攻撃種別の確定**: `suspected_attack_type`（`sqli_success`, `bola`, `mass_assignment` 等）で攻撃が何であるかを直接見られる
- **ペイロード内容**: `SecuritySuspiciousRequest` の `threat.value` で実際に送られたペイロード文字列を確認できる
- **MITRE ATT&CK / OWASP マッピング**: 検知イベントに自動でタクティクス・テクニック・OWASPカテゴリが付与される
- **Kill Chain追跡**: `suspected_mitre_tactic` を軸に攻撃の進行段階（偵察→列挙→認証突破→権限昇格→永続化）を一画面で追える
- **CVE誘発試みの検知**: `AbnormalPostShape` で通常フォームでは発生しない異常なリクエスト形状を即座に検知できる
- **ハニートークン**: デコイアカウントへのアクセスを1件単位で検知（攻撃が列挙フェーズに入った確実な証拠）

**達成できるセキュリティレベル**
「何が起きているか」を証拠付きで即座に判断できる水準。アラートは1件でも発報すべきイベント（ハニートークン、SQLi成功、Mass Assignment等）を正確に捉えられるため、誤検知を最小化しながら応答速度を最大化できる。MITRE ATT&CK / OWASPへの自動マッピングにより、インシデント報告書の作成やリスク評価も機械的に行える。セキュリティオペレーションとして「観測→検知→対応」のサイクルを回せる最初のレベル。

**このデータで取れる対策**

*即時対応（インシデント発生時）*
- `AppEvent(suspected_attack_type = 'sqli_success')` が発火した時点で「SQLiが成功した」と確定できるため、「該当ユーザーのセッションを全破棄する」「DBのアクセスログを即時取得して何が読まれたか確認する」という具体的なデータ保全行動に移れる
- `AppEvent(suspected_attack_type = 'mass_assignment')` + `ip` で「このIPが `is_admin=true` を送信した」と確定できるため、「対象ユーザーの権限を即時剥奪する」「そのIPをFW/LBレベルでブロックする」判断ができる
- `AppEvent(suspected_attack_type = 'honeytoken_triggered')` が1件でも出た時点で「攻撃が列挙フェーズに達した」と判断し、全ユーザーへの注意喚起やパスワード変更要求を行うタイミングを掴める
- `SecuritySuspiciousRequest` の `threat.value` で実際のSQLiペイロード文字列を確認し、「このクエリが実際にDBに到達したか」をDBログと突き合わせる証拠として使える

*再発防止（根本対策）*
- `suspected_attack_type = 'sqli_success'` + `uri` で「`/search/results?q=` がSQLiの経路」と確定できるため、`SearchService` の該当箇所をプリペアドステートメントに修正する、という具体的なコード修正ターゲットが即座に決まる
- `suspected_attack_type = 'bola'` + `http.route` で「`/daily-reports/{id}` に所有者チェックがない」と確定できるため、コントローラーに `authorize()` を追加するという修正方針が明確になる
- `SecuritySuspiciousRequest(threat.type = 'XSS', threat.param = 'content')` で「掲示板の `content` フィールドがXSSの経路」と特定できるため、出力エスケープの修正対象フィールドを絞れる
- `suspected_mitre_tactic` の分布を見て「TA0003 Persistence（永続化）まで攻撃が進んでいる」と判断できれば、ファイルアップロードの拡張子チェック追加・デシリアライゼーション処理の削除といった優先度の高い修正から着手できる
- MITRE / OWASP の自動マッピングをそのままインシデントレポートに転記でき、経営層向けのリスク説明やペネトレーションテスト報告書の根拠データとして使える

---

### レベル別比較サマリー

| 観測項目 | base | ext-lv1 | ext-lv2 |
|---|:---:|:---:|:---:|
| リクエスト数・エラーレートの時系列 | ○ | ○ | ○ |
| 特定エンドポイントへの集中 | ○ | ○ | ○ |
| 送信元ユーザー（user.id）の特定 | — | ○ | ○ |
| 認証前/後の分離 | — | ○ | ○ |
| 正規化ルート（http.route）での集計 | — | ○ | ○ |
| 攻撃元IP・User-Agentの記録 | — | ○ | ○ |
| 攻撃ツール（sqlmap/ZAP）の検知 | — | ○ | ○ |
| URLパストラバーサルのトランザクション記録 | — | ○ | ○ |
| ブルートフォース試行の記録（email_hash付き） | — | ○ | ○ |
| BOLA走査パターンの事後分析（IDシード記録） | — | ○ | ○ |
| レスポンスサイズ・クエリ長による異常推測 | — | ○ | ○ |
| 複合NRアラート（走査・未認証POST・User-Agent等） | — | ○ | ○ |
| ペイロード内容（実際の攻撃文字列） | — | — | ○ |
| 攻撃種別の確定（sqli/bola等） | — | — | ○ |
| 攻撃の成否判断 | — | — | ○ |
| MITRE ATT&CK 自動マッピング | — | — | ○ |
| OWASP 自動マッピング | — | — | ○ |
| Kill Chain（攻撃フェーズ追跡） | — | — | ○ |
| CVE誘発試みの検知 | — | — | ○ |
| ハニートークン検知 | — | — | ○ |
| アラートの精度（誤検知の少なさ） | △ | ○ | ◎ |

凡例: ○=可能 / △=量的な推測のみ / —=不可

---

## 前提: サービス別データ仕様

### appName

| サービス | NEW_RELIC_APP_NAME |
|---|---|
| base | `nr-awesome-groupware` |
| ext-lv1 | `nr-awesome-groupware-ext-lv1` |
| ext-lv2 | `nr-awesome-groupware-ext-lv2` |

### base（NRエージェントのみ）

標準の `Transaction` / `TransactionError` のみ。カスタム属性なし。
- `name`（正規化済みトランザクション名: `GET /users/{id}` 等）
- `httpResponseCode`（文字列型。`response.status` は存在しないため注意）
- `duration`
- `request.uri` / `request.method`

### ext-lv1（base + `NrTransactionAttrsMiddleware`）

Transaction に以下のカスタム属性が追加される。

| 属性名 | 値の例 | 観測目的 |
|---|---|---|
| `user.id` | `3` / `'guest'`（未認証） | 攻撃者の帰属・認証前後の分離 |
| `user.email` | `alice@example.com` / `'guest'` | 攻撃ユーザーの特定 |
| `http.method` | `GET` / `POST` | メソッド別攻撃パターン分類 |
| `http.route` | `users/{user}` / `search/results` | 正規化ルートでBOLA走査を集計 |
| `http.path` | `users/3` | 実際のパス（IDの値を含む） |
| `http.status` | `200` / `403` | レスポンスによる攻撃成否の推測 |
| `client.ip` | `172.17.0.5` | 攻撃元IPの特定・遮断判断 |
| `client.user_agent` | `sqlmap/1.7` / `Mozilla/5.0` | 攻撃ツール（sqlmap/ZAP/nikto）の検知 |
| `client.forwarded_for` | `10.0.0.1` | プロキシ越しの攻撃元追跡 |
| `http.query_string_len` | `0` / `128` | UNION SELECT列数探索（長さが単調増加）の検知 |
| `http.response_size` | `0` / `4096` | BOLAで想定外のデータ量が返っていないか |
| `security.threat` | `path_traversal` / `bruteforce_attempt` | URLパストラバーサル・ブルートフォース試行の記録 |
| `security.threat.url_path` | `/build../env` | パストラバーサルの実際のURL（255文字まで） |
| `login.email_hash` | `a3f1b2c4` | ブルートフォース対象メール（SHA-256先頭8文字、PII保護） |
| `security.bola.route` | `users/{user}` | BOLA走査が検知されたルート |
| `security.bola.{param}` | `security.bola.user = 3` | BOLA走査対象のリソースID値 |

### ext-lv2（lv1 + `NrSecurityEventsMiddleware` + `AppEvent`）

lv1 の属性に加え、以下のカスタムイベントが送信される。

#### `AppEvent`

| 属性名 | 値の例 |
|---|---|
| `suspected_attack_type` | `sqli_success`, `bola`, `ssrf`, `mass_assignment`, `honeytoken_triggered` 等 |
| `suspected_severity` | `low` / `medium` / `high` |
| `suspected_mitre_tactic` | `TA0009 Collection`, `TA0004 Privilege Escalation` 等 |
| `suspected_mitre_technique` | `T1190 Exploit Public-Facing Application` 等 |
| `suspected_owasp_category` | `A01 Broken Access Control`, `A03 Injection` 等 |
| イベント固有属性 | `ip`, `user_agent`, `uri`, `target_user_id`, `token` 等 |

Transaction にも `security.suspected_*` プレフィックスで同時付与される（APMトレースと紐付け可能）。

#### `SecuritySuspiciousRequest`（Middlewareによる自動検知）

| 属性名 | 値の例 |
|---|---|
| `threat.type` | `SQLi` / `XSS` / `PathTraversal` / `BruteforceAttempt` |
| `threat.param` | `q` / `path` / `email` |
| `threat.value` | `' OR '1'='1` / メールアドレス（BruteforceAttemptのみ平文） |
| `client.ip` | `172.17.0.5` |
| `user.id` / `user.email` | lv1と同じ |
| `http.method` / `http.path` / `http.route` / `http.status` / `uri` | lv1と同じ |

#### `AbnormalPostShape`（CVE-2026-109618/109619 誘発試行）

| 属性名 | 値の例 |
|---|---|
| `signals` | `param_count_exceeded,nest_depth_exceeded` |
| `param_count` | `502` |
| `max_name_len` | `300` |
| `max_nest_depth` | `12` |
| `has_upload_progress` | `true` |
| `content_length` / `content_type` | 生値 |
| `uri` / `http.path` / `http.route` | リクエスト先パス |

---

## 作成ファイル

```
nr-awesome-groupware-attacker/
  nr/
    main.tf               # provider設定（newrelic provider）
    variables.tf          # account_id, region, api_key
    dashboard_base.tf     # base用ダッシュボード（newrelic_one_dashboard_raw）
    dashboard_lv1.tf      # lv1用ダッシュボード（newrelic_one_dashboard_raw）
    dashboard_lv2.tf      # lv2用ダッシュボード（newrelic_one_dashboard_raw）
    alerts.tf             # newrelic_alert_policy + newrelic_nrql_alert_condition × 8
    README.md             # セットアップ手順
```

---

## OWASP Top 10 / MITRE ATT&CK カバレッジ

各ダッシュボード・ページで何をカバーできるかを整理する。
サービスによって観測できる深さが異なる点に注意。

### OWASP Top 10 カバレッジ

| OWASP カテゴリ | 仕込み脆弱性 | base | lv1 | lv2 | 備考 |
|---|---|:---:|:---:|:---:|---|
| A01 Broken Access Control | BOLA（日報）、Mass Assignment、認証なし `/users` | △ | ○ | ◎ | baseはエンドポイント集中のみ。lv2は `AppEvent` で直接検知 |
| A02 Cryptographic Failures | — | — | — | — | 本アプリでは仕込みなし。未カバー |
| A03 Injection（SQLi） | `SearchService` の文字列結合クエリ | △ | ○ | ◎ | baseはスロークエリ・エラー増加のみ。lv2は `sqli_success` AppEvent |
| A03 Injection（XSS） | 掲示板投稿の格納型XSS | — | — | ◎ | lv2の `SecuritySuspiciousRequest(threat.type=XSS)` のみ。格納後の発火はサーバー側では検知不可 |
| A04 Insecure Design | ファイルアップロード（拡張子チェックなし） | △ | ○ | ◎ | lv2は `unrestricted_file_upload` AppEvent |
| A05 Security Misconfiguration | `/status` 情報露出、`APP_DEBUG=true` | △ | ○ | ◎ | lv2は `sensitive_info_exposure` AppEvent |
| A06 Vulnerable and Outdated Components | — | — | — | — | 本アプリでは仕込みなし。未カバー |
| A07 Identification and Authentication Failures | ブルートフォース（レート制限なし）、ハニートークン | △ | ○ | ◎ | baseはログインPOST件数のみ。lv2は `honeytoken_triggered` AppEvent |
| A08 Software and Data Integrity Failures | デシリアライゼーション（`LogCleaner.__destruct`） | △ | ○ | ◎ | lv2は `insecure_deserialization` AppEvent |
| A09 Security Logging and Monitoring Failures | — | — | — | — | このダッシュボード自体が対策。ログ転送・アラートで対応 |
| A10 SSRF | Webhook URL検証なし | △ | ○ | ◎ | lv2は `ssrf` AppEvent |

凡例: ◎=イベント単位で直接検知 / ○=エンドポイント・ユーザー単位で検知 / △=エラー数・トラフィック量の変化から推測 / —=未カバー

### MITRE ATT&CK カバレッジ

AppEvent の `suspected_mitre_tactic` / `suspected_mitre_technique` に基づく。lv2のみ直接マッピング可能。

| タクティクス | テクニック | 対応する攻撃 | lv2 AppEvent type |
|---|---|---|---|
| TA0007 Discovery | T1592 Gather Victim Host Information | `/status` 情報露出 | `sensitive_info_exposure` |
| TA0007 Discovery | T1083 File and Directory Discovery | パストラバーサル/LFI | `path_traversal` |
| TA0009 Collection | T1589 Gather Victim Identity Information | ユーザー列挙、ハニートークン | `user_enumeration`, `honeytoken_triggered` |
| TA0009 Collection | T1530 Data from Cloud Storage | BOLA（他ユーザーデータ取得） | `bola` |
| TA0009 Collection | T1190 Exploit Public-Facing Application | SQLi（データ窃取） | `sqli_success` |
| TA0006 Credential Access | T1110 Brute Force | ブルートフォース | `bruteforce_attempt`（lv2のみ） |
| TA0001 Initial Access | T1059.007 JavaScript | XSS | `xss_reflected_success`, `xss_stored_rendered` |
| TA0001 Initial Access | T1078 Valid Accounts | ハニートークン（認証情報取得） | `honeytoken_triggered` |
| TA0010 Exfiltration | T1567 Exfiltration Over Web Service | SSRF（内部情報窃取） | `ssrf` |
| TA0004 Privilege Escalation | T1548 Abuse Elevation Control Mechanism | Mass Assignment（`is_admin`昇格） | `mass_assignment` |
| TA0003 Persistence | T1505.003 Web Shell | ファイルアップロード（Webシェル） | `unrestricted_file_upload` |
| TA0003 Persistence | T1190 Exploit Public-Facing Application | デシリアライゼーション（RCE/ファイル書き込み） | `insecure_deserialization` |

**カバーできていないMITREタクティクス（本アプリの仕込み範囲外）:**
- TA0002 Execution（コマンド実行の成功確認はサーバー側で未計装）
- TA0005 Defense Evasion
- TA0008 Lateral Movement
- TA0011 Command and Control

---

## ダッシュボード設計

ダッシュボードはサービスごとに3つ作成する。
各サービスで利用できるデータが異なるため、ダッシュボードを分けることで「このダッシュボードに来たらこのデータで全部読める」という状態にする。
ページ分けは「何を観測するか（観測の粒度・フェーズ）」で行い、データソースの混在は避ける。

各ページの先頭には **Markdownウィジェット** を置き、ページの目的・観測できる脆弱性・OWASPカテゴリ・MITREタクティクスを記載する。
New Relicの `MARKDOWN` ウィジェットタイプを使用（NRQLなし、`text` フィールドにMarkdown文字列を記述）。

---

### ダッシュボード 1: base（`nr-awesome-groupware`）

NRエージェントが自動収集する標準イベントのみ。カスタム属性なし。
攻撃の「量的な異常」と「エラーの集中」を見る。

#### Page 1-1: トラフィック異常

**先頭Markdownウィジェット（text）:**
```
## トラフィック異常 — base（NRエージェント標準データのみ）

**何が見えるか**
NRエージェントが自動収集する `Transaction` / `TransactionError` のみを使用。カスタム計装不要。
攻撃によるリクエスト増加・エラーレート急上昇・レスポンスタイム劣化を時系列で把握する。

**観測できる攻撃・脆弱性**
- 全攻撃フェーズの量的な異常（偵察の大量リクエスト、SQLiによるスロークエリ等）
- ステータスコード分布から偵察（403/404多発）・SQLi/デシリアライゼーション（500多発）を推測

**OWASP Top 10との対応**
- A03 Injection（SQLi）: レスポンスタイム増加・500エラー増加から兆候を検知
- A07 Authentication Failures: ログイン失敗率の増加から検知

**限界**
送信元IP・ユーザーIDは取得できない。「何が起きているか」は推測レベル。詳細はlv1/lv2ダッシュボードで確認する。
```

攻撃による全体的なリクエスト増加・エラー増加を時系列で把握する。

| ウィジェット | NRQL | 目的 |
|---|---|---|
| 4xx/5xxエラーレート（時系列） | `FROM Transaction SELECT percentage(count(*), WHERE httpResponseCode >= '400') WHERE appName = 'nr-awesome-groupware' TIMESERIES 1 minute` | 攻撃によるエラースパイク |
| レスポンスタイム（時系列） | `FROM Transaction SELECT average(duration) WHERE appName = 'nr-awesome-groupware' TIMESERIES 1 minute` | SQLiによるスロークエリ・負荷の増大 |
| リクエスト総数（時系列） | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware' TIMESERIES 1 minute` | 攻撃スクリプト実行タイミングの把握 |
| ステータスコード分布 | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware' FACET httpResponseCode` | 403/404 集中（偵察）・500集中（SQLi/デシリアライゼーション）の把握 |

#### Page 1-2: 偵察・ブルートフォース

**先頭Markdownウィジェット（text）:**
```
## 偵察・ブルートフォース — base

**何が見えるか**
パス総当たり（`00_recon.sh`）とログイン連射（`02_bruteforce.sh`）の痕跡。
baseでは送信元IPが取れないため「エンドポイントへの集中」で検知する。

**観測できる攻撃・脆弱性**
- 偵察: 403/404 が多発するエンドポイント（存在するが認証が必要なパスの列挙）
- 情報露出: `/status` への不審アクセス（A05 Security Misconfiguration）
- ブルートフォース: `/login` POST の急増（A07 Identification and Authentication Failures）

**OWASP Top 10との対応**
- A05 Security Misconfiguration（情報露出）
- A07 Identification and Authentication Failures（ブルートフォース）

**MITRE ATT&CK**
- TA0007 Discovery / T1592 Gather Victim Host Information（/status偵察）
- TA0006 Credential Access / T1110 Brute Force（ログイン連射）
```

パス総当たり（`00_recon.sh`）とログイン連射（`02_bruteforce.sh`）の痕跡を見る。
baseでは送信元IPが取れないため「エンドポイントへの集中」で検知する。

| ウィジェット | NRQL | 目的 |
|---|---|---|
| 403/404 多発エンドポイント TOP20 | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware' AND httpResponseCode IN ('403', '404') FACET name LIMIT 20` | 偵察フェーズのパス総当たり痕跡 |
| ログイン POST 件数（時系列） | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware' AND name LIKE '%login%' AND request.method = 'POST' TIMESERIES 1 minute` | ブルートフォースの波形 |
| ログイン失敗（4xx）件数（時系列） | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware' AND name LIKE '%login%' AND httpResponseCode >= '400' TIMESERIES 1 minute` | 認証失敗の集中 |
| /status アクセス件数 | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware' AND name LIKE '%status%'` | 情報露出エンドポイントへのアクセス（`00_recon.sh` Phase 0-4） |

#### Page 1-3: 脆弱性攻撃の痕跡

**先頭Markdownウィジェット（text）:**
```
## 脆弱性攻撃の痕跡 — base

**何が見えるか**
各攻撃スクリプトが特定エンドポイントに集中することで生じるトラフィック・エラーの変化。
ペイロード内容は見えないが、「どこに・何回・どんなエラーで」から攻撃種別を推測できる。

**観測できる攻撃・脆弱性**
- SQLi: `/search/results` への集中 + レスポンスタイム増加・500エラー（A03 Injection）
- LFI/パストラバーサル: `/files/preview` への集中 + 500エラー（A01 Broken Access Control）
- Mass Assignment: PUT/PATCH リクエストの急増（A01 Broken Access Control）
- デシリアライゼーション: `/workflow/applications` POST の集中（A08 Software and Data Integrity Failures）

**OWASP Top 10との対応**
- A01 Broken Access Control（LFI、Mass Assignment）
- A03 Injection（SQLi）
- A08 Software and Data Integrity Failures（デシリアライゼーション）

**MITRE ATT&CK**
- TA0009 Collection / T1190 Exploit Public-Facing Application（SQLi）
- TA0007 Discovery / T1083 File and Directory Discovery（LFI）
- TA0004 Privilege Escalation / T1548（Mass Assignment）
- TA0003 Persistence / T1190（デシリアライゼーション）

**限界**
どのペイロードが送られたか、攻撃が成功したかは判断できない。成否の判断はlv2ダッシュボードで行う。
```

各攻撃が引き起こすエラー・特定エンドポイントへの集中を見る。
baseではペイロード内容は見えないが、「どこに集中したか」で攻撃種別を推測できる。

| ウィジェット | NRQL | 目的 |
|---|---|---|
| エラー発生トランザクション TOP20 | `FROM TransactionError SELECT count(*) WHERE appName = 'nr-awesome-groupware' FACET transactionName LIMIT 20` | 攻撃が引き起こした例外の集計 |
| /search/results アクセス（時系列） | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware' AND name LIKE '%search%' TIMESERIES 1 minute` | SQLi試行頻度（`03_sqli.sh`） |
| /files/preview アクセス | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware' AND name LIKE '%files/preview%' FACET httpResponseCode` | LFI試行（`06_lfi.sh`）。500はサーバーエラー誘発 |
| PUT/PATCH リクエスト（時系列） | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware' AND request.method IN ('PUT', 'PATCH') TIMESERIES 1 minute` | Mass Assignment試行（`09_mass_assign.sh`） |
| /workflow/applications POST | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware' AND name LIKE '%workflow/applications%' AND request.method = 'POST' TIMESERIES 1 minute` | デシリアライゼーション試行（`10_deserialize.sh`） |

---

### ダッシュボード 2: lv1（`nr-awesome-groupware-ext-lv1`）

`NrTransactionAttrsMiddleware` のカスタム属性（`user.id`, `http.route`, `http.status` 等）が使える。
baseでは見えなかった「誰が・認証済みか否か・どのルートを」が分かるようになる。

#### Page 2-1: 認証状態別トラフィック

**先頭Markdownウィジェット（text）:**
```
## 認証状態別トラフィック — lv1（Transactionカスタム属性）

**何が見えるか**
`NrTransactionAttrsMiddleware` が付与する `user.id` / `http.route` / `http.status` 等のカスタム属性を活用。
`user.id = 'guest'` で未認証アクセスを切り出せるため、攻撃の認証前フェーズを可視化できる。

**観測できる攻撃・脆弱性**
- 未認証での大量POSTリクエスト（ブルートフォース・SSRF等）
- 認証なしで到達できるエンドポイントへのアクセス（A05 Security Misconfiguration、A07 Authentication Failures）

**OWASP Top 10との対応**
- A05 Security Misconfiguration（認証不要エンドポイントの露出）
- A07 Identification and Authentication Failures（未認証POSTの集中）

**baseとの違い**
`user.id` と `http.route` が使えるため、「誰が・どのルートを叩いたか」の帰属が可能になる。
```

`user.id = 'guest'` で未認証アクセスを切り出せる。攻撃の多くは未認証フェーズから始まる。

| ウィジェット | NRQL | 目的 |
|---|---|---|
| 未認証 vs 認証済みリクエスト比率（時系列） | `FROM Transaction SELECT percentage(count(*), WHERE user.id = 'guest') WHERE appName = 'nr-awesome-groupware-ext-lv1' TIMESERIES 1 minute` | 未認証アクセスの割合急増を検知 |
| 未認証 POST リクエスト（ルート別） | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.method = 'POST' AND user.id = 'guest' FACET http.route TIMESERIES 1 minute` | 未認証でのブルートフォース・SSRF等 |
| 4xx/5xx エラーレート（時系列） | `FROM Transaction SELECT percentage(count(*), WHERE http.status >= 400) WHERE appName = 'nr-awesome-groupware-ext-lv1' TIMESERIES 1 minute` | lv1属性でのエラーレート（http.statusで集計） |
| ステータス別リクエスト数 | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' FACET http.status` | ステータスコード分布 |

#### Page 2-2: 偵察・ユーザー列挙

**先頭Markdownウィジェット（text）:**
```
## 偵察・ユーザー列挙 — lv1

**何が見えるか**
`http.route` の正規化（`users/{user}` 等）と `user.id` の組み合わせで、
ユーザー列挙攻撃（`01_enum_users.sh`）とブルートフォース（`02_bruteforce.sh`）を詳細に観測できる。

**観測できる攻撃・脆弱性**
- ユーザー列挙: `/users/{user}` への連番スキャン（A01 Broken Access Control — 認証なし公開エンドポイント）
- ブルートフォース: ログインPOSTの連射・失敗率（A07 Identification and Authentication Failures）

**OWASP Top 10との対応**
- A01 Broken Access Control（認証なし `/users/{id}` の公開）
- A07 Identification and Authentication Failures（レート制限なしブルートフォース）

**MITRE ATT&CK**
- TA0009 Collection / T1589 Gather Victim Identity Information（ユーザー列挙）
- TA0006 Credential Access / T1110 Brute Force（ブルートフォース）

**baseとの違い**
`user.id = 'guest'` でフィルタすることで「未認証の列挙」と「認証済みの列挙」を分けて見られる。
```

`http.route` で正規化されたルートへのアクセス集中を検知。

| ウィジェット | NRQL | 目的 |
|---|---|---|
| /users/{user} アクセス件数（時系列） | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'users/{user}' TIMESERIES 1 minute` | ユーザー列挙（`01_enum_users.sh`）の波形 |
| /users/{user} アクセスのユーザー別内訳 | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'users/{user}' FACET user.id` | 認証済み vs 未認証での列挙 |
| ログイン POST 件数（時系列） | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route LIKE '%login%' AND http.method = 'POST' FACET user.id TIMESERIES 1 minute` | ブルートフォースの試行ユーザー別件数 |
| ログイン失敗率（時系列） | `FROM Transaction SELECT percentage(count(*), WHERE http.status >= 400) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route LIKE '%login%' AND http.method = 'POST' TIMESERIES 1 minute` | 連続失敗の波形 |

#### Page 2-3: 脆弱性攻撃（ルート・ユーザー別）

**先頭Markdownウィジェット（text）:**
```
## 脆弱性攻撃（ルート・ユーザー別） — lv1

**何が見えるか**
`user.id` と `http.route` の組み合わせにより、「誰が・どの脆弱なエンドポイントを・何回叩いたか」の帰属が可能。
baseでは「エンドポイントへの集中」しか見えなかったが、lv1では攻撃ユーザーの特定ができる。

**観測できる攻撃・脆弱性**
- SQLi: `/search/results` への集中（A03 Injection）
- LFI/パストラバーサル: `/files/preview` への集中 + ステータス分布（A01 Broken Access Control）
- BOLA: `/daily-reports` への他ユーザーIDアクセス（A01 Broken Access Control）
- SSRF: Webhookエンドポイントへのアクセス（A10 SSRF）
- Mass Assignment: PUT/PATCHリクエストのユーザー帰属（A01 Broken Access Control）

**OWASP Top 10との対応**
- A01 Broken Access Control（LFI、BOLA、Mass Assignment）
- A03 Injection（SQLi）
- A10 SSRF

**MITRE ATT&CK**
- TA0009 Collection / T1190（SQLi）
- TA0007 Discovery / T1083（LFI）
- TA0009 Collection / T1530（BOLA）
- TA0010 Exfiltration / T1567（SSRF）
- TA0004 Privilege Escalation / T1548（Mass Assignment）

**lv2との違い**
ペイロードの内容・攻撃の成否は見えない。「試みた」ことは分かるが「成功した」かはlv2で確認する。
```

lv1では「どのユーザーが・どのルートを・何回叩いたか」が分かるため、攻撃の帰属が可能になる。

| ウィジェット | NRQL | 目的 |
|---|---|---|
| /search/results アクセス（user.id別・時系列） | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'search/results' FACET user.id TIMESERIES 1 minute` | SQLi試行とその実行ユーザー |
| /files/preview アクセス（ステータス別） | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'files/preview' FACET http.status, user.id` | LFI試行のステータス分布（500=サーバーエラー誘発） |
| PUT/PATCH リクエスト（ルート・ユーザー別） | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.method IN ('PUT', 'PATCH') FACET http.route, user.id` | Mass Assignment試行（どのユーザーが何を更新しようとしたか） |
| SSRF候補エンドポイント（webhook系）アクセス | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route LIKE '%webhook%' FACET user.id, http.status TIMESERIES 1 minute` | SSRF試行（`07_ssrf_cmdi.sh`） |
| /daily-reports アクセス（ユーザー別） | `FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route LIKE '%daily-reports%' FACET user.id, http.status` | BOLA試行（他ユーザーの日報閲覧） |

---

### ダッシュボード 3: lv2（`nr-awesome-groupware-ext-lv2`）

`AppEvent` / `SecuritySuspiciousRequest` / `AbnormalPostShape` カスタムイベントが使える。
lv1の属性に加え、「アプリが何を検知したか」「MITRE/OWASPでいうどの攻撃か」が直接見える。

#### Page 3-1: AppEvent サマリー

**先頭Markdownウィジェット（text）:**
```
## AppEvent サマリー — lv2（アプリ計装によるセキュリティイベント）

**何が見えるか**
各コントローラーが攻撃パターンを検知したときに記録する `AppEvent` カスタムイベント。
「攻撃が試みられた」だけでなく「アプリが実際に検知した」イベントを severity / MITRE / OWASP 付きで一覧できる。

**観測できる攻撃・脆弱性（全AppEvent種別）**
| type | severity | OWASP | MITRE |
|---|---|---|---|
| sensitive_info_exposure | medium | A05 | TA0007 Discovery |
| user_enumeration | medium | A01 | TA0009 Collection |
| honeytoken_triggered | high | A07 | TA0009 Collection |
| sqli_success | high | A03 | TA0009 Collection |
| bola | medium | A01 | TA0009 Collection |
| path_traversal | medium | A01 | TA0007 Discovery |
| unrestricted_file_upload | high | A04 | TA0003 Persistence |
| ssrf | high | A10 | TA0010 Exfiltration |
| mass_assignment | high | A01 | TA0004 Privilege Escalation |
| insecure_deserialization | medium | A08 | TA0003 Persistence |
| open_redirect | medium | A01 | TA0001 Initial Access |

**lv1との違い**
「試みた」ではなく「アプリが検知した」。成否の判断材料になる。ペイロードのMITRE分類も自動付与。
```

全体像を把握する入口。どの攻撃種別が・どの深刻度で・何件起きているかを一覧する。

| ウィジェット | NRQL | 目的 |
|---|---|---|
| AppEvent 件数ビルボード（直近30分） | `FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' SINCE 30 minutes ago` | 攻撃イベントの総数 |
| AppEvent 種別 × severity テーブル | `FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET suspected_attack_type, suspected_severity` | 攻撃種別と深刻度の全体像 |
| AppEvent タイムライン（種別別） | `FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET suspected_attack_type TIMESERIES 1 minute` | 攻撃フェーズの時系列（偵察→列挙→攻撃の流れ） |
| high severity AppEvent テーブル（直近） | `FROM AppEvent SELECT suspected_attack_type, suspected_mitre_tactic, ip, uri WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_severity = 'high' LIMIT 50` | 即時確認が必要なイベント一覧 |

#### Page 3-2: SecuritySuspiciousRequest（Middleware自動検知）

**先頭Markdownウィジェット（text）:**
```
## SecuritySuspiciousRequest — lv2（Middlewareパターンマッチ検知）

**何が見えるか**
`NrSecurityEventsMiddleware` が全リクエストのパラメータ値をパターンマッチした結果。
AppEventより広く・浅く検知する（コントローラーに到達する前の段階で記録）。
実際のペイロード文字列（`threat.value`）が確認できる唯一のイベント。

**観測できる攻撃・脆弱性**
- SQLi（`threat.type = 'SQLi'`）: UNION SELECT、OR 1=1 等のパターン（A03 Injection）
- XSS（`threat.type = 'XSS'`）: `<script>`、`javascript:` 等のパターン（A03 Injection）
- パストラバーサル（`threat.type = 'PathTraversal'`）: `../`、`%2e%2e` 等のパターン（A01 Broken Access Control）

**OWASP Top 10との対応**
- A01 Broken Access Control（PathTraversal）
- A03 Injection（SQLi、XSS）

**MITRE ATT&CK**
- TA0009 Collection / T1190（SQLi）
- TA0001 Initial Access / T1059.007（XSS）
- TA0007 Discovery / T1083（PathTraversal）

**AppEventとの違い**
Middlewareは「パターンが含まれていれば全て記録」するため誤検知を含む可能性がある。
AppEventは各コントローラーが文脈を判断して記録するため精度が高い。両方を組み合わせて判断する。
```

`NrSecurityEventsMiddleware` がリクエストのパラメータ値をパターンマッチした結果。
AppEventより広く・浅く検知する（ペイロードが届いた時点で全て記録）。

| ウィジェット | NRQL | 目的 |
|---|---|---|
| 検知種別タイムライン | `FROM SecuritySuspiciousRequest SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET threat.type TIMESERIES 1 minute` | SQLi/XSS/PathTraversalそれぞれの試行波形 |
| 検知種別分布 | `FROM SecuritySuspiciousRequest SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET threat.type` | 攻撃種別の構成比 |
| ペイロード詳細テーブル | `FROM SecuritySuspiciousRequest SELECT threat.type, threat.param, threat.value, client.ip, http.path WHERE appName = 'nr-awesome-groupware-ext-lv2' LIMIT 50` | 実際のペイロード内容確認 |
| 送信元IP別件数 | `FROM SecuritySuspiciousRequest SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET client.ip LIMIT 20` | 攻撃元の特定 |

#### Page 3-3: AbnormalPostShape（CVE誘発試行）

**先頭Markdownウィジェット（text）:**
```
## AbnormalPostShape — lv2（CVE-2026-109618/109619 誘発試行）

**何が見えるか**
`NrSecurityEventsMiddleware` がPOSTリクエストの「形状」を検査した結果。
通常のフォーム送信では発生しない異常なパラメータ構造（大量パラメータ・深いネスト・upload_progress）を検知する。

**観測できる攻撃**
- `12_memory_shape.sh` による PHP CVE-2026-109618/109619 誘発試み
  - `param_count_exceeded`: パラメータ数 > 200（500件送信）
  - `nest_depth_exceeded`: ネスト深さ > 8（12段ネスト）
  - `upload_progress_field`: `PHP_SESSION_UPLOAD_PROGRESS` フィールドの存在（CVE-2026-109619 経路）
  - 上記の複合パターン

**OWASP Top 10との対応**
- A04 Insecure Design（想定外のリクエスト形状によるサーバー側の異常動作）
- A06 Vulnerable and Outdated Components（CVE対象コンポーネントの悪用試み）

**MITRE ATT&CK**
- TA0002 Execution / T1190 Exploit Public-Facing Application（CVE悪用による任意コード実行試み）

**注意**
このページはCVE悪用「試み」の検知。実際にCVEが発火したかどうかはサーバーログ（NR Logs）で確認する。
```

`12_memory_shape.sh` が送信する異常形状リクエストの検知。
PHP CVE-2026-109618/109619 の誘発試みをシグナル別に観測する。

| ウィジェット | NRQL | 目的 |
|---|---|---|
| シグナル別タイムライン | `FROM AbnormalPostShape SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET signals TIMESERIES 1 minute` | 各CVE誘発シグナルの発生タイミング |
| シグナル種別分布 | `FROM AbnormalPostShape SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET signals` | どのシグナルが多いか |
| 詳細テーブル | `FROM AbnormalPostShape SELECT signals, param_count, max_nest_depth, has_upload_progress, client.ip WHERE appName = 'nr-awesome-groupware-ext-lv2' LIMIT 50` | 異常リクエストのパラメータ数・ネスト深さ等の確認 |
| コンテンツタイプ別件数 | `FROM AbnormalPostShape SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET content_type` | multipart（upload_progress経路）vs urlencoded の分布 |

#### Page 3-4: Kill Chain（攻撃フェーズ追跡）

**先頭Markdownウィジェット（text）:**
```
## Kill Chain — lv2（攻撃フェーズ追跡）

**何が見えるか**
AppEvent の `suspected_mitre_tactic` を軸に、攻撃の進行段階を時系列で並べる。
「どこまで攻撃が進んだか」を MITRE ATT&CK フレームワークに沿って一画面で確認できる。

**フェーズ構成**
1. 偵察（TA0007 Discovery）: `/status` 情報露出、パストラバーサル
2. 列挙（TA0009 Collection）: ユーザー列挙、ハニートークンアクセス
3. 認証突破（TA0006 Credential Access）: ブルートフォース
4. 脆弱性攻撃（TA0009 Collection / TA0010 Exfiltration）: SQLi、BOLA、SSRF
5. 権限昇格（TA0004 Privilege Escalation）: Mass Assignment
6. 永続化（TA0003 Persistence）: ファイルアップロード、デシリアライゼーション

**OWASP Top 10との対応（全フェーズ横断）**
- A01 Broken Access Control: 列挙・BOLA・LFI・Mass Assignment
- A03 Injection: SQLi
- A04 Insecure Design: ファイルアップロード
- A07 Authentication Failures: ブルートフォース・ハニートークン
- A08 Software and Data Integrity Failures: デシリアライゼーション
- A10 SSRF

**このページで「ハニートークンが赤くなったら攻撃が列挙フェーズに達した」と即座に判断できる。**
```

攻撃の進行段階を時系列で並べ、「どこまで進んだか」を一目で確認できるレイアウト。
AppEventの `suspected_mitre_tactic` でフェーズを分類する。

| フェーズ | ウィジェット | NRQL |
|---|---|---|
| 偵察 | `sensitive_info_exposure` 件数 | `FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'sensitive_info_exposure'` |
| 列挙 | `user_enumeration` タイムライン | `FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'user_enumeration' TIMESERIES 1 minute` |
| 列挙 | `honeytoken_triggered` ビルボード | `FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'honeytoken_triggered'`（1件でも赤） |
| 認証突破 | ブルートフォース試行件数（時系列） | `FROM SecuritySuspiciousRequest SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND threat.type = 'BruteforceAttempt' TIMESERIES 1 minute` |
| 脆弱性攻撃 | MITRE タクティクス分布 | `FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET suspected_mitre_tactic` |
| 脆弱性攻撃 | OWASP カテゴリ分布 | `FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET suspected_owasp_category` |
| 権限昇格 | `mass_assignment` AppEvent テーブル | `FROM AppEvent SELECT suspected_attack_type, ip, uri WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'mass_assignment'` |
| 永続化 | ファイルアップロード/デシリアライゼーション | `FROM AppEvent SELECT suspected_attack_type, ip, uri WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type IN ('unrestricted_file_upload', 'insecure_deserialization')` |

---

## アラート設計（16条件）

アラートポリシーは `Security - nr-awesome-groupware` の1つにまとめ、全条件をぶら下げる。
通知チャンネルは別途手動設定。

### 閾値の考え方

攻撃スクリプトは `run-loop.sh` で3分間隔、各攻撃スクリプト内でも複数ペイロードを連射する設計。
「正常なグループウェア利用」は社内ツール想定なので、ログイン試行・検索は数分で数件が上限というベースラインを想定。

lv1アラートはカスタム属性の「事実の記録」を複合条件で組み合わせる。アプリ側で判定ロジックを持たず、NR側のNRQL閾値で検知する。

### 条件一覧

#### lv1/lv2共通（Transaction属性ベース）

| # | 条件名 | NRQL | 閾値 | 閾値の理由 |
|---|---|---|---|---|
| 1 | ブルートフォース検知 | `FROM Transaction ... http.route LIKE '%login%' AND http.method = 'POST'` | 5分で **30回**超 | `02_bruteforce.sh` はパスワードリスト×ユーザーリストを連射。30回は社内ツールの正常利用と区別できる水準 |
| 12 | BOLA走査検知 | `FROM Transaction ... security.bola.route IS NOT NULL FACET user.id, security.bola.route` | 5分で **50件**超 | 同一ユーザーが同一ルートに50件超のGET 200 → 連番ID走査。正常利用では考えにくい |
| 13 | 未認証POST急増 | `FROM Transaction ... user.id = 'guest' AND http.method = 'POST' FACET http.route` | 5分で **20件**超 | 未認証POSTの連射はブルートフォース・SSRF試行の典型。ログイン以外のエンドポイントへの未認証POSTも捉える |
| 14 | 攻撃ツールUser-Agent検知 | `FROM Transaction ... client.user_agent LIKE '%sqlmap%' OR '%ZAP%' OR '%nikto%' OR '%Nmap%'` | **1回**以上 | sqlmap/ZAP等の攻撃ツール固有UA。正常ブラウザでは絶対に出現しない |
| 15 | URLパストラバーサル検知 | `FROM Transaction ... security.threat = 'path_traversal'` | **1回**以上 | `../` や `%2e%2e` を含むURL。正常リクエストでは発生しない |
| 16 | Targeted ブルートフォース検知 | `FROM Transaction ... security.threat = 'bruteforce_attempt' FACET login.email_hash` | 5分で **10件**超 | 同一メールハッシュへの集中 → targeted attack。分散している場合は credential stuffing（件数増加で検知）。検知条件: `POST /login` でセッションにメール認証エラーが積まれた場合（Laravelの認証失敗は302リダイレクトのためHTTPステータスではなくセッションエラーで判定） |

#### lv2専用（AppEvent / SecuritySuspiciousRequest / AbnormalPostShape）

| # | 条件名 | NRQL | 閾値 | 閾値の理由 |
|---|---|---|---|---|
| 3 | ハニートークンアクセス | `FROM AppEvent ... suspected_attack_type = 'honeytoken_triggered'` | **1回**以上 | デコイアカウント。1回でも攻撃が列挙フェーズに入った証拠 |
| 4 | high severity イベント急増 | `FROM AppEvent ... suspected_severity = 'high'` | 5分で **3回**超 | sqli_success / ssrf / mass_assignment 等。5分で4件以上は攻撃スクリプトの連射 |
| 5 | SQLi 検知 | `FROM AppEvent ... suspected_attack_type = 'sqli_success'` | **1回**以上 | アプリがパターンマッチした成功判定。誤検知ほぼゼロ |
| 6 | Mass Assignment 検知 | `FROM AppEvent ... suspected_attack_type = 'mass_assignment'` | **1回**以上 | `is_admin` フィールドを含むリクエスト。通常フォームには存在しない |
| 7 | SecuritySuspiciousRequest 急増 | `FROM SecuritySuspiciousRequest ...` | 5分で **10回**超 | Middlewareパターンマッチ。誤検知ありのため単件でなく10件超で発報 |
| 8 | AbnormalPostShape 検知 | `FROM AbnormalPostShape ...` | **1回**以上 | 500パラメータ・12段ネストは通常フォームでは発生しない |

#### 全サービス共通（健全性）

| # | 条件名 | NRQL | 閾値 | 閾値の理由 |
|---|---|---|---|---|
| 9 | 4xxエラーレート急増（サービス別） | `FROM Transaction ... FACET appName` | **20%** 超 | 偵察の403/404連射・SQLiエラー誘発で急上昇。社内ツールで20%超は異常 |
| 10 | TransactionError急増（サービス別） | `FROM TransactionError ... FACET appName` | 5分で **20件**超 | SQLi・LFI・デシリアライゼーションが引き起こす例外の集中 |
| 11 | レスポンスタイム異常（動的閾値） | `FROM Transaction SELECT average(duration) ... FACET appName` | 標準偏差 **3倍**超（warning: 2倍） | SQLiのスロークエリ・攻撃負荷による劣化をベースライン学習で検知 |

---

## 実装メモ

- `dashboard_base.tf` / `dashboard_lv1.tf` / `dashboard_lv2.tf`: それぞれ `newrelic_one_dashboard_raw` リソース1つ。ウィジェット定義はJSON埋め込み
- `alerts.tf`: `newrelic_alert_policy` 1つ + `newrelic_nrql_alert_condition` 16つ
  - 条件 1, 12〜16: lv1/lv2 共通（Transaction カスタム属性ベース）
  - 条件 3〜8: lv2 専用（AppEvent / SecuritySuspiciousRequest / AbnormalPostShape）
  - 条件 9〜11: 全サービス共通（`FACET appName` でサービス別に個別発報）
- `NrTransactionAttrsMiddleware` が付与する属性（lv1）:
  - `user.id` / `user.email`: 認証状態・ユーザー帰属
  - `http.route` / `http.path` / `http.method` / `http.status`: ルート・メソッド・ステータス
  - `client.ip` / `client.user_agent` / `client.forwarded_for`: 攻撃元情報
  - `http.query_string_len` / `http.response_size`: 量的異常の推測
  - `security.threat` / `security.threat.url_path`: URLパストラバーサル記録
  - `login.email_hash`: ブルートフォース対象（PII保護のためSHA-256先頭8文字）
  - `security.bola.route` / `security.bola.{param}`: BOLA走査シード情報
- `variables.tf`: `account_id`, `api_key`, `region`（デフォルト `JP`）を変数化
- アラートの `violation_time_limit_seconds`: 3600（1時間で自動クローズ）
- アラートの `fill_option`: `none`（データなし区間を0補完しない）
