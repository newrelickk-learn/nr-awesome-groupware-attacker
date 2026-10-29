resource "newrelic_one_dashboard_raw" "security_lv2" {
  name = "Security Instrumentation lv2"
  account_id = var.account_id

  variables = jsonencode([{
    name         = "appName"
    display_name = "App Name"
    default_values = ["nr-awesome-groupware-ext-lv2"]
    nrql_query = {
      account_ids = [var.account_id]
      query       = "FROM Transaction SELECT uniques(appName) SINCE 1 day ago"
    }
    type             = "NRQL"
    is_multi_selection = false
    replacement_strategy = "DEFAULT"
  }])

  page {
    name = "トラフィック異常"

    widget {
      title  = ""
      row    = 1
      column = 1
      width  = 12
      height = 3
      visualization_id = "viz.markdown"
      configuration = jsonencode({
        text = <<-MD
          ## トラフィック異常 — base（NRエージェント標準データのみ）

          **何が見えるか**
          NRエージェントが自動収集する `Transaction` / `TransactionError` のみを使用。カスタム計装不要。
          攻撃によるリクエスト増加・エラーレート急上昇・レスポンスタイム劣化を時系列で把握する。

          **観測できる攻撃・脆弱性**
          - 全攻撃フェーズの量的な異常（偵察の大量リクエスト、SQLiによるスロークエリ等）
          - ステータスコード分布から偵察（403/404多発）・SQLi/デシリアライゼーション（500多発）を推測

          **OWASP Top 10との対応**
          - A03 Injection（SQLi）: レスポンスタイム増加・500エラー増加から兆候を検知
          - A07 Identification and Authentication Failures: ログイン失敗率の増加から検知

          **限界**
          送信元IP・ユーザーIDは取得できない。「何が起きているか」は推測レベル。詳細はlv1/lv2ダッシュボードで確認する。
        MD
      })
    }

    widget {
      title  = "4xx/5xxエラーレート（時系列）"
      row    = 4
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT percentage(count(*), WHERE response.statusCode >= 400) WHERE appName = '{{appName}}' TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "レスポンスタイム（時系列）"
      row    = 4
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT average(duration) WHERE appName = '{{appName}}' TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "リクエスト総数（時系列）"
      row    = 7
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "ステータスコード分布"
      row    = 7
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.bar"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' FACET response.statusCode"
        }]
      })
    }
  }

  page {
    name = "偵察・ブルートフォース"

    widget {
      title  = ""
      row    = 1
      column = 1
      width  = 12
      height = 3
      visualization_id = "viz.markdown"
      configuration = jsonencode({
        text = <<-MD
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
        MD
      })
    }

    widget {
      title  = "403/404 多発エンドポイント TOP20"
      row    = 4
      column = 1
      width  = 12
      height = 4
      visualization_id = "viz.table"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND response.statusCode IN (403, 404) FACET name LIMIT 20"
        }]
      })
    }

    widget {
      title  = "ログイン POST 件数（時系列）"
      row    = 8
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND name LIKE 'POST %login%' TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "ログイン失敗（4xx）件数（時系列）"
      row    = 8
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND name LIKE 'POST %login%' AND response.statusCode >= 400 TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "/status アクセス件数"
      row    = 11
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.billboard"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND name LIKE '%status%'"
        }]
      })
    }
  }

  page {
    name = "脆弱性攻撃の痕跡"

    widget {
      title  = ""
      row    = 1
      column = 1
      width  = 12
      height = 3
      visualization_id = "viz.markdown"
      configuration = jsonencode({
        text = <<-MD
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
        MD
      })
    }

    widget {
      title  = "エラー発生トランザクション TOP20"
      row    = 4
      column = 1
      width  = 12
      height = 4
      visualization_id = "viz.table"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM TransactionError SELECT count(*) WHERE appName = '{{appName}}' FACET transactionName LIMIT 20"
        }]
      })
    }

    widget {
      title  = "/search/results アクセス（時系列）"
      row    = 8
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND name LIKE '%search%' TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "/files/preview アクセス（ステータス別）"
      row    = 8
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.bar"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND name LIKE '%files/preview%' FACET response.statusCode"
        }]
      })
    }

    widget {
      title  = "PUT/PATCH リクエスト（時系列）"
      row    = 11
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND (name LIKE 'PUT %' OR name LIKE 'PATCH %') TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "/workflow/applications POST（時系列）"
      row    = 11
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND name LIKE 'POST %workflow/applications%' TIMESERIES 1 minute"
        }]
      })
    }
  }

  page {
    name = "認証状態別トラフィック"

    widget {
      title  = ""
      row    = 1
      column = 1
      width  = 12
      height = 3
      visualization_id = "viz.markdown"
      configuration = jsonencode({
        text = <<-MD
          ## 認証状態別トラフィック — lv1（Transactionカスタム属性）

          **何が見えるか**
          `NrTransactionAttrsMiddleware` が付与する `user.id` / `http.route` / `response.statusCode` 等のカスタム属性を活用。
          `user.id = 'guest'` で未認証アクセスを切り出せるため、攻撃の認証前フェーズを可視化できる。

          **観測できる攻撃・脆弱性**
          - 未認証での大量POSTリクエスト（ブルートフォース・SSRF等）
          - 認証なしで到達できるエンドポイントへのアクセス（A05 Security Misconfiguration、A07 Authentication Failures）

          **OWASP Top 10との対応**
          - A05 Security Misconfiguration（認証不要エンドポイントの露出）
          - A07 Identification and Authentication Failures（未認証POSTの集中）

          **baseとの違い**
          `user.id` と `http.route` が使えるため、「誰が・どのルートを叩いたか」の帰属が可能になる。
        MD
      })
    }

    widget {
      title  = "未認証 vs 認証済みリクエスト比率（時系列）"
      row    = 4
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT percentage(count(*), WHERE user.id = 'guest') WHERE appName = '{{appName}}' TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "4xx/5xx エラーレート（時系列）"
      row    = 4
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT percentage(count(*), WHERE response.statusCode >= 400) WHERE appName = '{{appName}}' TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "未認証 POST リクエスト（ルート別・時系列）"
      row    = 7
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND http.method = 'POST' AND user.id = 'guest' FACET http.route TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "ステータス別リクエスト数"
      row    = 7
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.bar"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' FACET response.statusCode"
        }]
      })
    }
  }

  page {
    name = "偵察・ユーザー列挙"

    widget {
      title  = ""
      row    = 1
      column = 1
      width  = 12
      height = 3
      visualization_id = "viz.markdown"
      configuration = jsonencode({
        text = <<-MD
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
        MD
      })
    }

    widget {
      title  = "/users/{user} アクセス件数（時系列）"
      row    = 4
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND http.route = 'users/{user}' TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "/users/{user} アクセスのユーザー別内訳"
      row    = 4
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.bar"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND http.route = 'users/{user}' FACET user.id"
        }]
      })
    }

    widget {
      title  = "ログイン POST 件数（時系列）"
      row    = 7
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND http.route LIKE '%login%' AND http.method = 'POST' FACET user.id TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "ログイン失敗率（時系列）"
      row    = 7
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT percentage(count(*), WHERE response.statusCode >= 400) WHERE appName = '{{appName}}' AND http.route LIKE '%login%' AND http.method = 'POST' TIMESERIES 1 minute"
        }]
      })
    }
  }

  page {
    name = "脆弱性攻撃（ルート・ユーザー別）"

    widget {
      title  = ""
      row    = 1
      column = 1
      width  = 12
      height = 3
      visualization_id = "viz.markdown"
      configuration = jsonencode({
        text = <<-MD
          ## 脆弱性攻撃（ルート・ユーザー別） — lv1

          **何が見えるか**
          `user.id` と `http.route` の組み合わせにより、「誰が・どの脆弱なエンドポイントを・何回叩いたか」の帰属が可能。
          baseでは「エンドポイントへの集中」しか見えなかったが、lv1では攻撃ユーザーの特定ができる。

          **観測できる攻撃・脆弱性**
          - SQLi: `/search/results` への集中（A03 Injection）
          - LFI/パストラバーサル: `/files/preview` への集中 + ステータス分布（A01 Broken Access Control）
          - IDOR: `/daily-reports` への他ユーザーIDアクセス（A01 Broken Access Control）
          - SSRF: Webhookエンドポイントへのアクセス（A10 SSRF）
          - Mass Assignment: PUT/PATCHリクエストのユーザー帰属（A01 Broken Access Control）

          **OWASP Top 10との対応**
          - A01 Broken Access Control（LFI、IDOR、Mass Assignment）
          - A03 Injection（SQLi）
          - A10 SSRF

          **MITRE ATT&CK**
          - TA0009 Collection / T1190（SQLi）、T1530（IDOR）
          - TA0007 Discovery / T1083（LFI）
          - TA0010 Exfiltration / T1567（SSRF）
          - TA0004 Privilege Escalation / T1548（Mass Assignment）

          **lv2との違い**
          ペイロードの内容・攻撃の成否は見えない。「試みた」ことは分かるが「成功した」かはlv2で確認する。
        MD
      })
    }

    widget {
      title  = "/search/results アクセス（user.id別・時系列）"
      row    = 4
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND http.route = 'search/results' FACET user.id TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "/files/preview アクセス（ステータス × ユーザー別）"
      row    = 4
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.bar"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND http.route = 'files/preview' FACET response.statusCode, user.id"
        }]
      })
    }

    widget {
      title  = "PUT/PATCH リクエスト（ルート・ユーザー別）"
      row    = 7
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.table"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND http.method IN ('PUT', 'PATCH') FACET http.route, user.id"
        }]
      })
    }

    widget {
      title  = "Webhook エンドポイントアクセス（SSRF観測・時系列）"
      row    = 7
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND http.route LIKE '%webhook%' FACET user.id, response.statusCode TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "/daily-reports アクセス（IDOR観測・ユーザー別）"
      row    = 10
      column = 1
      width  = 12
      height = 3
      visualization_id = "viz.table"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND http.route LIKE '%daily-reports%' FACET user.id, response.statusCode"
        }]
      })
    }
  }

  page {
    name = "AppEvent サマリー"

    widget {
      title  = ""
      row    = 1
      column = 1
      width  = 12
      height = 4
      visualization_id = "viz.markdown"
      configuration = jsonencode({
        text = <<-MD
          ## AppEvent サマリー — lv2（アプリ計装によるセキュリティイベント）

          **何が見えるか**
          各コントローラーが攻撃パターンを検知したときに記録する `AppEvent` カスタムイベント。
          「攻撃が試みられた」だけでなく「アプリが実際に検知した」イベントを severity / MITRE / OWASP 付きで一覧できる。

          | type | severity | OWASP | MITRE |
          |---|---|---|---|
          | sensitive_info_exposure | medium | A05 Security Misconfiguration | TA0007 Discovery |
          | user_enumeration | medium | A01 Broken Access Control | TA0009 Collection |
          | honeytoken_triggered | high | A07 Authentication Failures | TA0009 Collection |
          | sqli_success | high | A03 Injection | TA0009 Collection |
          | idor | medium | A01 Broken Access Control | TA0009 Collection |
          | path_traversal | medium | A01 Broken Access Control | TA0007 Discovery |
          | unrestricted_file_upload | high | A04 Insecure Design | TA0003 Persistence |
          | ssrf | high | A10 SSRF | TA0010 Exfiltration |
          | mass_assignment | high | A01 Broken Access Control | TA0004 Privilege Escalation |
          | insecure_deserialization | medium | A08 Software and Data Integrity Failures | TA0003 Persistence |
          | open_redirect | medium | A01 Broken Access Control | TA0001 Initial Access |

          **lv1との違い**
          「試みた」ではなく「アプリが検知した」。成否の判断材料になる。ペイロードのMITRE分類も自動付与。
        MD
      })
    }

    widget {
      title  = "AppEvent 件数（直近30分）"
      row    = 5
      column = 1
      width  = 3
      height = 3
      visualization_id = "viz.billboard"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT count(*) WHERE appName = '{{appName}}' SINCE 30 minutes ago"
        }]
      })
    }

    widget {
      title  = "AppEvent 種別 × severity"
      row    = 5
      column = 4
      width  = 9
      height = 3
      visualization_id = "viz.table"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT count(*) WHERE appName = '{{appName}}' FACET suspected_attack_type, suspected_severity"
        }]
      })
    }

    widget {
      title  = "AppEvent タイムライン（種別別）"
      row    = 8
      column = 1
      width  = 12
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT count(*) WHERE appName = '{{appName}}' FACET suspected_attack_type TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "high severity AppEvent（直近）"
      row    = 11
      column = 1
      width  = 12
      height = 4
      visualization_id = "viz.table"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT suspected_attack_type, suspected_severity, suspected_mitre_tactic, ip, uri WHERE appName = '{{appName}}' AND suspected_severity = 'high' LIMIT 50"
        }]
      })
    }
  }

  page {
    name = "SecuritySuspiciousRequest"

    widget {
      title  = ""
      row    = 1
      column = 1
      width  = 12
      height = 3
      visualization_id = "viz.markdown"
      configuration = jsonencode({
        text = <<-MD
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
        MD
      })
    }

    widget {
      title  = "検知種別タイムライン"
      row    = 4
      column = 1
      width  = 8
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM SecuritySuspiciousRequest SELECT count(*) WHERE appName = '{{appName}}' FACET threat.type TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "検知種別分布"
      row    = 4
      column = 9
      width  = 4
      height = 3
      visualization_id = "viz.pie"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM SecuritySuspiciousRequest SELECT count(*) WHERE appName = '{{appName}}' FACET threat.type"
        }]
      })
    }

    widget {
      title  = "送信元IP別件数"
      row    = 7
      column = 1
      width  = 4
      height = 4
      visualization_id = "viz.bar"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM SecuritySuspiciousRequest SELECT count(*) WHERE appName = '{{appName}}' FACET client.ip LIMIT 20"
        }]
      })
    }

    widget {
      title  = "ペイロード詳細テーブル"
      row    = 7
      column = 5
      width  = 8
      height = 4
      visualization_id = "viz.table"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM SecuritySuspiciousRequest SELECT threat.type, threat.param, threat.value, client.ip, http.path WHERE appName = '{{appName}}' LIMIT 50"
        }]
      })
    }
  }

  page {
    name = "AbnormalPostShape"

    widget {
      title  = ""
      row    = 1
      column = 1
      width  = 12
      height = 3
      visualization_id = "viz.markdown"
      configuration = jsonencode({
        text = <<-MD
          ## AbnormalPostShape — lv2（CVE-2026-109618/109619 誘発試行）

          **何が見えるか**
          `NrSecurityEventsMiddleware` がPOSTリクエストの「形状」を検査した結果。
          通常のフォーム送信では発生しない異常なパラメータ構造（大量パラメータ・深いネスト・upload_progress）を検知する。

          **観測できる攻撃**
          `12_memory_shape.sh` による PHP CVE-2026-109618/109619 誘発試み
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
        MD
      })
    }

    widget {
      title  = "シグナル別タイムライン"
      row    = 4
      column = 1
      width  = 8
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AbnormalPostShape SELECT count(*) WHERE appName = '{{appName}}' FACET signals TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "シグナル種別分布"
      row    = 4
      column = 9
      width  = 4
      height = 3
      visualization_id = "viz.pie"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AbnormalPostShape SELECT count(*) WHERE appName = '{{appName}}' FACET signals"
        }]
      })
    }

    widget {
      title  = "コンテンツタイプ別件数"
      row    = 7
      column = 1
      width  = 4
      height = 3
      visualization_id = "viz.bar"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AbnormalPostShape SELECT count(*) WHERE appName = '{{appName}}' FACET content_type"
        }]
      })
    }

    widget {
      title  = "詳細テーブル"
      row    = 7
      column = 5
      width  = 8
      height = 3
      visualization_id = "viz.table"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AbnormalPostShape SELECT signals, param_count, max_nest_depth, has_upload_progress, client.ip WHERE appName = '{{appName}}' LIMIT 50"
        }]
      })
    }
  }

  page {
    name = "Kill Chain"

    widget {
      title  = ""
      row    = 1
      column = 1
      width  = 12
      height = 4
      visualization_id = "viz.markdown"
      configuration = jsonencode({
        text = <<-MD
          ## Kill Chain — lv2（攻撃フェーズ追跡）

          **何が見えるか**
          AppEvent の `suspected_mitre_tactic` を軸に、攻撃の進行段階を時系列で並べる。
          「どこまで攻撃が進んだか」を MITRE ATT&CK フレームワークに沿って一画面で確認できる。

          **フェーズ構成**
          1. 偵察（TA0007 Discovery）: `/status` 情報露出、パストラバーサル
          2. 列挙（TA0009 Collection）: ユーザー列挙、ハニートークンアクセス
          3. 認証突破（TA0006 Credential Access）: ブルートフォース
          4. 脆弱性攻撃（TA0009 Collection / TA0010 Exfiltration）: SQLi、IDOR、SSRF
          5. 権限昇格（TA0004 Privilege Escalation）: Mass Assignment
          6. 永続化（TA0003 Persistence）: ファイルアップロード、デシリアライゼーション

          **OWASP Top 10との対応（全フェーズ横断）**
          A01 Broken Access Control / A03 Injection / A04 Insecure Design / A07 Authentication Failures / A08 Software and Data Integrity Failures / A10 SSRF

          **ハニートークンが赤くなったら攻撃が列挙フェーズに達した確実なシグナル。**
        MD
      })
    }

    widget {
      title  = "【偵察】sensitive_info_exposure 件数"
      row    = 5
      column = 1
      width  = 3
      height = 3
      visualization_id = "viz.billboard"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT count(*) WHERE appName = '{{appName}}' AND suspected_attack_type = 'sensitive_info_exposure'"
        }]
        thresholds = [
          { alertSeverity = "WARNING", value = 1 }
        ]
      })
    }

    widget {
      title  = "【列挙】honeytoken_triggered 件数"
      row    = 5
      column = 4
      width  = 3
      height = 3
      visualization_id = "viz.billboard"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT count(*) WHERE appName = '{{appName}}' AND suspected_attack_type = 'honeytoken_triggered'"
        }]
        thresholds = [
          { alertSeverity = "CRITICAL", value = 1 }
        ]
      })
    }

    widget {
      title  = "【権限昇格】mass_assignment 件数"
      row    = 5
      column = 7
      width  = 3
      height = 3
      visualization_id = "viz.billboard"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT count(*) WHERE appName = '{{appName}}' AND suspected_attack_type = 'mass_assignment'"
        }]
        thresholds = [
          { alertSeverity = "CRITICAL", value = 1 }
        ]
      })
    }

    widget {
      title  = "【永続化】ファイルアップロード/デシリアライゼーション 件数"
      row    = 5
      column = 10
      width  = 3
      height = 3
      visualization_id = "viz.billboard"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT count(*) WHERE appName = '{{appName}}' AND suspected_attack_type IN ('unrestricted_file_upload', 'insecure_deserialization')"
        }]
        thresholds = [
          { alertSeverity = "CRITICAL", value = 1 }
        ]
      })
    }

    widget {
      title  = "【列挙】user_enumeration タイムライン"
      row    = 8
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT count(*) WHERE appName = '{{appName}}' AND suspected_attack_type = 'user_enumeration' TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "【認証突破】ログイン失敗件数（時系列）"
      row    = 8
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.line"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM SecuritySuspiciousRequest SELECT count(*) WHERE appName = '{{appName}}' AND threat.type = 'BruteforceAttempt' TIMESERIES 1 minute"
        }]
      })
    }

    widget {
      title  = "MITRE ATT&CK タクティクス分布"
      row    = 11
      column = 1
      width  = 6
      height = 3
      visualization_id = "viz.bar"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT count(*) WHERE appName = '{{appName}}' FACET suspected_mitre_tactic"
        }]
      })
    }

    widget {
      title  = "OWASP カテゴリ分布"
      row    = 11
      column = 7
      width  = 6
      height = 3
      visualization_id = "viz.bar"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT count(*) WHERE appName = '{{appName}}' FACET suspected_owasp_category"
        }]
      })
    }

    widget {
      title  = "【脆弱性攻撃】high severity AppEvent テーブル"
      row    = 14
      column = 1
      width  = 12
      height = 4
      visualization_id = "viz.table"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT suspected_attack_type, suspected_mitre_technique, suspected_owasp_category, ip, uri WHERE appName = '{{appName}}' AND suspected_severity = 'high' LIMIT 20"
        }]
      })
    }

    widget {
      title  = "【永続化】ファイルアップロード/デシリアライゼーション 詳細"
      row    = 18
      column = 1
      width  = 12
      height = 3
      visualization_id = "viz.table"
      configuration = jsonencode({
        nrqlQueries = [{
          accountIds = [var.account_id]
          query      = "FROM AppEvent SELECT suspected_attack_type, ip, uri WHERE appName = '{{appName}}' AND suspected_attack_type IN ('unrestricted_file_upload', 'insecure_deserialization')"
        }]
      })
    }
  }
}
