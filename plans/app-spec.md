# nr-awesome-groupware アプリ仕込み仕様書

アプリ側に仕込んだ脆弱性・計装・ログの一覧。
New Relic で何が検知できるか、どのレイヤーに仕込んであるかを記載する。

---

## 構成概要

```
nr-awesome-groupware（Laravelアプリ）
  app/Http/Middleware/
    NewRelicTransactionNameMiddleware.php  # 全リクエスト（base/lv1/lv2）
    AuditUserAccessMiddleware.php          # /users/{id} ルートのみ（base/lv1/lv2）
  bootstrap/app.php                        # 例外ハンドリング（base/lv1/lv2）
  app/Domains/                             # 各ドメインコントローラー（base/lv1/lv2）

nr-php-security-extension
  packages/nr-security-events/
    NrSecurityEventsMiddleware.php         # lv2 のみ（web グループ全体）
    AppEvent.php                           # lv2 のみ（各コントローラーから呼び出し）
```

**base**: NR エージェントのみ。アプリ計装なし（`NewRelicTransactionNameMiddleware` と例外ハンドリングのみ）
**lv1**: base + Transaction カスタム属性
**lv2**: lv1 + `NrSecurityEventsMiddleware`（パターン検知）+ `AppEvent`（ビジネスロジック計装）

---

## 1. 脆弱性の仕込み

### 1-1. SQLインジェクション

**場所**: `app/Domains/DataManagement/Search/Services/SearchService.php`

```php
DB::select("SELECT id, title, body FROM bulletin_posts WHERE title LIKE '%{$query}%'");
```

`$query` を文字列結合で直接 SQL に埋め込んでいる。プレースホルダー未使用。
対象テーブル: `bulletin_posts`, `tasks`, `daily_reports`, `contacts`

**エンドポイント**: `GET /search/results?q={payload}`

---

### 1-2. IDOR（日報）

**場所**: `app/Domains/DailyReport/Controllers/DailyReportController.php`

```php
// index(): user_id パラメータで表示対象ユーザーを切り替え
$targetUserId = $request->input('user_id', Auth::id());
$reports = DailyReport::where('user_id', $targetUserId)->...

// show(): 所有者チェックなし（誰でも閲覧可能）
$report = DailyReport::findOrFail($id);  // 403 チェックなし
```

**エンドポイント**:
- `GET /daily-reports?user_id={other_user_id}`
- `GET /daily-reports/{id}` （他ユーザーのIDを直接指定）

---

### 1-3. パストラバーサル / LFI

**場所**: `app/Domains/FileManagement/Controllers/FileController.php`

```php
public function previewFile(Request $request) {
    $filePath = $request->query('path');
    // $filePath のサニタイズなし
    return Storage::disk('public')->get($filePath);
}
```

**エンドポイント**: `GET /files/preview?path={traversal_payload}`

---

### 1-4. SSRF

**場所**: `app/Domains/Communication/Chat/Controllers/ChatController.php`

```php
public function testWebhook(Request $request) {
    $url = $request->input('url');
    $response = Http::timeout(5)->get($url);  // URL の検証なし
}
```

**エンドポイント**: `POST /chat/groups/{id}/webhook-test`
**備考**: CSRF 検証除外済み（`bootstrap/app.php` の `validateCsrfTokens(except: [...])` に含まれる）

---

### 1-5. 安全でないファイルアップロード

**場所**: `app/Domains/FileManagement/Controllers/FileController.php`

拡張子・MIMEタイプのチェックなし。アップロードファイルは `public/storage/` 以下に保存され、Web から直接アクセス可能。

**エンドポイント**: `POST /files/upload`

---

### 1-6. Mass Assignment（権限昇格）

**場所**: `app/Domains/OrganizationUser/Controllers/UserController.php`

```php
public function update(Request $request, User $user) {
    $user->update($request->all());  // fillable 保護なし
}
```

`User` モデルの `fillable` に `is_admin` が含まれており、リクエストに `is_admin=1` を含めると管理者に昇格できる。

**エンドポイント**: `PUT /users/{id}`
**備考**: CSRF 検証除外済み（`bootstrap/app.php` の `validateCsrfTokens(except: ['users/*'])` に含まれる）

---

### 1-7. 安全でないデシリアライゼーション

**場所**: `app/Domains/TaskWorkflow/Workflow/Controllers/WorkflowApplicationController.php`

```php
// store(): form_data を serialize して保存
$serializedFormData = serialize($validated['form_data'] ?? []);

// show(): unserialize で復元（ガジェットチェーンが発火する）
$application->form_data = @unserialize($rawFormData) ?: [];
```

**ガジェット**: `app/Support/LogCleaner.php` — `__destruct()` でファイル書き込み

```php
class LogCleaner {
    public function __destruct() {
        if ($this->action === 'rotate') {
            file_put_contents(storage_path('logs/cleaner.log'), ...);
        }
    }
}
```

**エンドポイント**: `POST /workflow/applications`（store）→ `GET /workflow/applications/{id}`（show で発火）

---

### 1-8. オープンリダイレクト

**場所**: `app/Domains/SystemAdministration/Controllers/LinkController.php`

```php
public function redirect(Request $request) {
    $next = $request->input('next', '/dashboard');
    return redirect($next);  // 外部URLの検証なし
}
```

**エンドポイント**: `GET /go?next={payload}`

---

### 1-9. 情報露出（ステータスページ）

**場所**: `app/Domains/SystemAdministration/Controllers/StatusController.php`

認証なしで `GET /status` にアクセスするとアプリ環境・PHPバージョン・DB接続状態が JSON で返る。
`APP_DEBUG=true` の場合はさらに PHP 拡張一覧・メモリ制限等が露出。

---

### 1-10. ユーザー列挙（認証なし）

**場所**: `routes/web.php`

`GET /users` と `GET /users/{id}` が認証なしでアクセス可能。

**ハニートークン**: `backup_admin@example.com` というアカウントが存在。
`AuditUserAccessMiddleware` がこのユーザーへのアクセスを検知する。

---

### 1-11. ブルートフォース（レート制限なし）

`POST /login` にレート制限がない。Laravel 標準の throttle ミドルウェアが未適用。

---

## 2. New Relic 計装

### 2-1. トランザクション名の正規化（全サービス）

**場所**: `app/Http/Middleware/NewRelicTransactionNameMiddleware.php`（全リクエストに適用）

- `GET /bulletin/posts/123` → `GET /bulletin/posts/{id}` のようにパス形式で命名
- 数値ID・UUIDを `{id}` に正規化してグループ化
- 4xx/5xx レスポンスを全て `newrelic_notice_error()` で NR に送信

**NR で確認**: `FROM Transaction SELECT *`, `FROM TransactionError SELECT *`

---

### 2-2. 例外の NR 送信（全サービス）

**場所**: `bootstrap/app.php`

`withExceptions()` の `report()` コールバックで全ての `Throwable` を `newrelic_notice_error()` に渡す。
`HttpException`（404/403 等）は `NewRelicTransactionNameMiddleware` 側でカバー。

---

### 2-3. ユーザーアクセス監査（全サービス）

**場所**: `app/Http/Middleware/AuditUserAccessMiddleware.php`（`/users/{id}` ルートに適用）

- `user_enumeration` AppEvent（medium）: `/users/{id}` へのアクセス全件
- `honeytoken_triggered` AppEvent（high）: `backup_admin@example.com` へのアクセス

---

### 2-4. 攻撃パターン検出 Middleware（lv2 のみ）

**場所**: `nr-php-security-extension/packages/nr-security-events/src/NrSecurityEventsMiddleware.php`

全 web リクエストのパラメータ値をパターンマッチで検査し、`SecuritySuspiciousRequest` カスタムイベントを送信。

| 検知タイプ | パターン例 |
|---|---|
| SQLi | `UNION SELECT`, `OR 1=1`, `--`, `xp_` 等 |
| XSS | `<script>`, `javascript:`, `onerror=` 等 |
| PathTraversal | `../`, `%2e%2e%2f` 等 |

加えて、POST リクエストの形状チェック（CVE-2026-109618/109619 誘発試行の検知）:

| 検知シグナル | 条件 |
|---|---|
| `param_count_exceeded` | パラメータ数 > 200 |
| `name_length_exceeded` | パラメータ名長 > 256 |
| `nest_depth_exceeded` | ネスト深さ > 8 |
| `upload_progress_field` | `PHP_SESSION_UPLOAD_PROGRESS` フィールドの存在 |

`AbnormalPostShape` カスタムイベントとして送信。

**NR で確認**: `FROM SecuritySuspiciousRequest SELECT *`, `FROM AbnormalPostShape SELECT *`

---

### 2-5. ドメイン別 AppEvent 計装（lv2 のみ）

各コントローラーが攻撃・異常を検知した際に `AppEvent::record()` で `AppEvent` カスタムイベントを送信。

| AppEvent type | severity | 場所 | トリガー |
|---|---|---|---|
| `sensitive_info_exposure` | medium | `StatusController` | `GET /status` アクセス |
| `user_enumeration` | medium | `AuditUserAccessMiddleware` | `/users/{id}` アクセス |
| `honeytoken_triggered` | high | `AuditUserAccessMiddleware` | `backup_admin` へのアクセス |
| `sqli_success` | high | `SearchService` | 検索クエリが SQLi パターンにマッチ |
| `idor` | medium | `DailyReportController` | 他ユーザーの日報参照 |
| `path_traversal` | medium | `FileController` | `previewFile` のパスが LFI パターンにマッチ |
| `unrestricted_file_upload` | high | `FileController` | ファイルアップロード（拡張子問わず記録） |
| `ssrf` | high | `ChatController` | webhook URL が SSRF パターンにマッチ |
| `mass_assignment` | high | `UserController` | `is_admin` フィールドがリクエストに含まれる |
| `insecure_deserialization` | medium | `WorkflowApplicationController` | `form_data` に `O:` 形式のシリアライズデータ |
| `open_redirect` | medium | `LinkController` | `next` パラメータが外部URL パターンにマッチ |

各 AppEvent には MITRE ATT&CK タクティクス・テクニックと OWASP カテゴリが自動付与される。
Transaction 属性にも同時記録されるため APM トレースと紐付け可能。

**NR で確認**: `FROM AppEvent SELECT * SINCE 30 minutes ago`

---

### 2-6. ビジネスロジック Info ログ（全サービス）

各ドメインコントローラーの状態変化アクションに `Log::info()` を追加。
Laravel のログチャンネル経由で `storage/logs/laravel.log` に出力。NR Logs に転送済み。

| ドメイン | ログメッセージ例 | 主なコンテキスト |
|---|---|---|
| workflow | `[workflow] application created` | status(draft/pending), template_id |
| workflow | `[workflow] application approved/rejected` | applicant_id, template_name |
| facility | `[facility] reservation created` | facility_id, start_at, end_at |
| facility | `[facility] reservation conflict` | 競合した時間帯 |
| facility | `[facility] reservation cancelled` | reservation_id |
| search | `[search] search executed` | query, result_count, domain |
| search | `[search] search no results` | query, domain |
| chat | `[chat] group created` | group_id, member_count |
| chat | `[chat] message sent` | group_id, has_file |
| chat | `[chat] webhook tested` | url_host, status, duration_ms |
| bulletin | `[bulletin] post created/updated/deleted` | post_id, category_id |
| bulletin | `[bulletin] comment created/deleted` | comment_id, post_id |
| messaging | `[messaging] message sent/replied/deleted` | message_id, recipient_id |
| daily_report | `[daily_report] report created/updated/deleted` | report_id, report_date |
| file | `[file] file uploaded` | file_id, original_name, size, mime_type |
| file | `[file] file version uploaded / deleted` | file_id |

**NR で確認**: `FROM Log SELECT message, level, context WHERE message LIKE '[%]%' SINCE 30 minutes ago`

---

## 3. 参照

- `nr-php-security-extension/packages/nr-security-events/` — AppEvent / NrSecurityEventsMiddleware の実装
- `app/Support/LogCleaner.php` — デシリアライゼーションガジェット
- `bootstrap/app.php` — Middleware 登録・例外ハンドリング
- `routes/web.php` — ルート定義（認証なしルートの確認）
