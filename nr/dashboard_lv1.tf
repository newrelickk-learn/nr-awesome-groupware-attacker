resource "newrelic_one_dashboard_raw" "security_lv1" {
  name = "Security Instrumentation lv1"
  account_id = var.account_id

  variables = jsonencode([{
    name         = "appName"
    display_name = "App Name"
    default_values = ["nr-awesome-groupware-ext-lv1"]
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
}
