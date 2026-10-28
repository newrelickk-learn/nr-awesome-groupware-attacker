resource "newrelic_one_dashboard_raw" "security_lv2" {
  name = "Security - nr-awesome-groupware-ext-lv2"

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
          query      = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' SINCE 30 minutes ago"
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
          query      = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET suspected_attack_type, suspected_severity"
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
          query      = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET suspected_attack_type TIMESERIES 1 minute"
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
          query      = "FROM AppEvent SELECT suspected_attack_type, suspected_severity, suspected_mitre_tactic, ip, uri WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_severity = 'high' LIMIT 50"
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
          query      = "FROM SecuritySuspiciousRequest SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET threat.type TIMESERIES 1 minute"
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
          query      = "FROM SecuritySuspiciousRequest SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET threat.type"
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
          query      = "FROM SecuritySuspiciousRequest SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET client.ip LIMIT 20"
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
          query      = "FROM SecuritySuspiciousRequest SELECT threat.type, threat.param, threat.value, client.ip, http.path WHERE appName = 'nr-awesome-groupware-ext-lv2' LIMIT 50"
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
          query      = "FROM AbnormalPostShape SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET signals TIMESERIES 1 minute"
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
          query      = "FROM AbnormalPostShape SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET signals"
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
          query      = "FROM AbnormalPostShape SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET content_type"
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
          query      = "FROM AbnormalPostShape SELECT signals, param_count, max_nest_depth, has_upload_progress, client.ip WHERE appName = 'nr-awesome-groupware-ext-lv2' LIMIT 50"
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
          query      = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'sensitive_info_exposure'"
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
          query      = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'honeytoken_triggered'"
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
          query      = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'mass_assignment'"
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
          query      = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type IN ('unrestricted_file_upload', 'insecure_deserialization')"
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
          query      = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'user_enumeration' TIMESERIES 1 minute"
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
          query      = "FROM Transaction SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND http.route LIKE '%login%' AND http.method = 'POST' AND response.statusCode >= 400 TIMESERIES 1 minute"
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
          query      = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET suspected_mitre_tactic"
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
          query      = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET suspected_owasp_category"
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
          query      = "FROM AppEvent SELECT suspected_attack_type, suspected_mitre_technique, suspected_owasp_category, ip, uri WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_severity = 'high' LIMIT 20"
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
          query      = "FROM AppEvent SELECT suspected_attack_type, ip, uri WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type IN ('unrestricted_file_upload', 'insecure_deserialization')"
        }]
      })
    }
  }
}
