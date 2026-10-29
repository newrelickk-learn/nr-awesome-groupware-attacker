resource "newrelic_one_dashboard" "security_base" {
  name       = "Basic"
  account_id = var.account_id

  variable {
    name                 = "appName"
    title                = "App Name"
    type                 = "nrql"
    default_values       = ["nr-awesome-groupware"]
    replacement_strategy = "default"
    nrql_query {
      account_ids = [var.account_id]
      query       = "FROM Transaction SELECT uniques(appName) SINCE 1 day ago"
    }
  }

  page {
    name = "トラフィック異常"

    widget_markdown {
      title  = ""
      column = 1
      row    = 1
      width  = 12
      height = 3
      text   = <<-MD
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
    }

    widget_line {
      title  = "4xx/5xxエラーレート（時系列）"
      column = 1
      row    = 4
      width  = 6
      height = 3
      nrql_query {
        account_id = var.account_id
        query      = "FROM Transaction SELECT percentage(count(*), WHERE response.statusCode >= 400) WHERE appName = '{{appName}}' TIMESERIES 1 minute"
      }
    }

    widget_line {
      title  = "レスポンスタイム（時系列）"
      column = 7
      row    = 4
      width  = 6
      height = 3
      nrql_query {
        account_id = var.account_id
        query      = "FROM Transaction SELECT average(duration) WHERE appName = '{{appName}}' TIMESERIES 1 minute"
      }
    }

    widget_line {
      title  = "リクエスト総数（時系列）"
      column = 1
      row    = 7
      width  = 6
      height = 3
      nrql_query {
        account_id = var.account_id
        query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' TIMESERIES 1 minute"
      }
    }

    widget_bar {
      title  = "ステータスコード分布"
      column = 7
      row    = 7
      width  = 6
      height = 3
      nrql_query {
        account_id = var.account_id
        query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' FACET response.statusCode"
      }
    }
  }

  page {
    name = "偵察・ブルートフォース"

    widget_markdown {
      title  = ""
      column = 1
      row    = 1
      width  = 12
      height = 3
      text   = <<-MD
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
    }

    widget_table {
      title  = "403/404 多発エンドポイント TOP20"
      column = 1
      row    = 4
      width  = 12
      height = 4
      nrql_query {
        account_id = var.account_id
        query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND response.statusCode IN (403, 404) FACET name LIMIT 20"
      }
    }

    widget_line {
      title  = "ログイン POST 件数（時系列）"
      column = 1
      row    = 8
      width  = 6
      height = 3
      nrql_query {
        account_id = var.account_id
        query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND name LIKE 'POST %login%' TIMESERIES 1 minute"
      }
    }

    widget_line {
      title  = "ログイン失敗（4xx）件数（時系列）"
      column = 7
      row    = 8
      width  = 6
      height = 3
      nrql_query {
        account_id = var.account_id
        query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND name LIKE 'POST %login%' AND response.statusCode >= 400 TIMESERIES 1 minute"
      }
    }

    widget_billboard {
      title  = "/status アクセス件数"
      column = 1
      row    = 11
      width  = 6
      height = 3
      nrql_query {
        account_id = var.account_id
        query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND name LIKE '%status%'"
      }
    }
  }

  page {
    name = "脆弱性攻撃の痕跡"

    widget_markdown {
      title  = ""
      column = 1
      row    = 1
      width  = 12
      height = 3
      text   = <<-MD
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
    }

    widget_table {
      title  = "エラー発生トランザクション TOP20"
      column = 1
      row    = 4
      width  = 12
      height = 4
      nrql_query {
        account_id = var.account_id
        query      = "FROM TransactionError SELECT count(*) WHERE appName = '{{appName}}' FACET transactionName LIMIT 20"
      }
    }

    widget_line {
      title  = "/search/results アクセス（時系列）"
      column = 1
      row    = 8
      width  = 6
      height = 3
      nrql_query {
        account_id = var.account_id
        query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND name LIKE '%search%' TIMESERIES 1 minute"
      }
    }

    widget_bar {
      title  = "/files/preview アクセス（ステータス別）"
      column = 7
      row    = 8
      width  = 6
      height = 3
      nrql_query {
        account_id = var.account_id
        query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND name LIKE '%files/preview%' FACET response.statusCode"
      }
    }

    widget_line {
      title  = "PUT/PATCH リクエスト（時系列）"
      column = 1
      row    = 11
      width  = 6
      height = 3
      nrql_query {
        account_id = var.account_id
        query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND (name LIKE 'PUT %' OR name LIKE 'PATCH %') TIMESERIES 1 minute"
      }
    }

    widget_line {
      title  = "/workflow/applications POST（時系列）"
      column = 7
      row    = 11
      width  = 6
      height = 3
      nrql_query {
        account_id = var.account_id
        query      = "FROM Transaction SELECT count(*) WHERE appName = '{{appName}}' AND name LIKE 'POST %workflow/applications%' TIMESERIES 1 minute"
      }
    }
  }
}
