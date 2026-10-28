resource "newrelic_one_dashboard_raw" "security_lv1" {
  name = "Security - nr-awesome-groupware-ext-lv1"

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
          query      = "FROM Transaction SELECT percentage(count(*), WHERE user.id = 'guest') WHERE appName = 'nr-awesome-groupware-ext-lv1' TIMESERIES 1 minute"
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
          query      = "FROM Transaction SELECT percentage(count(*), WHERE response.statusCode >= 400) WHERE appName = 'nr-awesome-groupware-ext-lv1' TIMESERIES 1 minute"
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
          query      = "FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.method = 'POST' AND user.id = 'guest' FACET http.route TIMESERIES 1 minute"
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
          query      = "FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' FACET response.statusCode"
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
          query      = "FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'users/{user}' TIMESERIES 1 minute"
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
          query      = "FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'users/{user}' FACET user.id"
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
          query      = "FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route LIKE '%login%' AND http.method = 'POST' FACET user.id TIMESERIES 1 minute"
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
          query      = "FROM Transaction SELECT percentage(count(*), WHERE response.statusCode >= 400) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route LIKE '%login%' AND http.method = 'POST' TIMESERIES 1 minute"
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
          query      = "FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'search/results' FACET user.id TIMESERIES 1 minute"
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
          query      = "FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'files/preview' FACET response.statusCode, user.id"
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
          query      = "FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.method IN ('PUT', 'PATCH') FACET http.route, user.id"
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
          query      = "FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route LIKE '%webhook%' FACET user.id, response.statusCode TIMESERIES 1 minute"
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
          query      = "FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route LIKE '%daily-reports%' FACET user.id, response.statusCode"
        }]
      })
    }
  }
}
