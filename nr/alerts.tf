resource "newrelic_alert_policy" "security" {
  name                = "Security - nr-awesome-groupware"
  incident_preference = "PER_CONDITION_AND_TARGET"
}

# 1. ブルートフォース検知（lv1/lv2）
# 02_bruteforce.sh はパスワードリスト×ユーザーリストを連射するため1分あたり数十回に達する。
# 社内グループウェアの正常ログイン試行は5分で数件程度。30回は誤検知しにくい水準。
resource "newrelic_nrql_alert_condition" "bruteforce" {
  policy_id = newrelic_alert_policy.security.id

  name    = "ブルートフォース検知（lv1/lv2）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM Transaction SELECT count(*) WHERE appName IN ('nr-awesome-groupware-ext-lv1', 'nr-awesome-groupware-ext-lv2') AND http.route LIKE '%login%' AND http.method = 'POST'"
  }

  critical {
    operator              = "above"
    threshold             = 30
    threshold_duration    = 300
    threshold_occurrences = "all"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}


# 3. ハニートークンアクセス（lv2）
# admin@example.com は実運用で誰もアクセスしないデコイアカウント（デフォルト認証情報未変更を模したハニートークン）。
# 1回でも検知したら攻撃者がユーザー列挙フェーズに入った確実な証拠。
resource "newrelic_nrql_alert_condition" "honeytoken" {
  policy_id = newrelic_alert_policy.security.id

  name    = "ハニートークンアクセス（lv2）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'honeytoken_triggered'"
  }

  critical {
    operator              = "above"
    threshold             = 0
    threshold_duration    = 300
    threshold_occurrences = "at_least_once"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# 4. high severity イベント急増（lv2）
# sqli_success、ssrf、mass_assignment、unrestricted_file_upload 等が high。
# 1〜2件は誤検知もありうるが、5分で4件以上なら攻撃スクリプトの連射と判断できる。
resource "newrelic_nrql_alert_condition" "high_severity_spike" {
  policy_id = newrelic_alert_policy.security.id

  name    = "high severity イベント急増（lv2）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_severity = 'high'"
  }

  critical {
    operator              = "above"
    threshold             = 3
    threshold_duration    = 300
    threshold_occurrences = "all"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# 5. SQLi 検知（lv2）
# SQLiが1件でも成功したことを意味する（AppEvent は実際にパターンマッチしたときのみ記録）。
# 正常利用での誤検知はほぼゼロ。
resource "newrelic_nrql_alert_condition" "sqli" {
  policy_id = newrelic_alert_policy.security.id

  name    = "SQLi 検知（lv2）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'sqli_success'"
  }

  critical {
    operator              = "above"
    threshold             = 0
    threshold_duration    = 300
    threshold_occurrences = "at_least_once"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# 6. Mass Assignment 検知（lv2）
# is_admin フィールドが含まれるリクエストのみ記録される。
# 通常フォームに is_admin が存在しないため誤検知なし。
resource "newrelic_nrql_alert_condition" "mass_assignment" {
  policy_id = newrelic_alert_policy.security.id

  name    = "Mass Assignment 検知（lv2）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM AppEvent SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'mass_assignment'"
  }

  critical {
    operator              = "above"
    threshold             = 0
    threshold_duration    = 300
    threshold_occurrences = "at_least_once"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# 7. SecuritySuspiciousRequest 急増（lv2）
# ZAPスキャンや攻撃スクリプトの連射で数十〜数百件/分に達する。
# Middleware検知はパターンマッチなので誤検知もある程度あるため、10件超で発報。
resource "newrelic_nrql_alert_condition" "suspicious_request_spike" {
  policy_id = newrelic_alert_policy.security.id

  name    = "SecuritySuspiciousRequest 急増（lv2）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM SecuritySuspiciousRequest SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2'"
  }

  critical {
    operator              = "above"
    threshold             = 10
    threshold_duration    = 300
    threshold_occurrences = "all"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# 8. AbnormalPostShape 検知（lv2）
# 12_memory_shape.sh による意図的な異常リクエスト。
# 500パラメータ送信や12段ネストは通常のフォーム送信では発生しない。1件でも即発報。
resource "newrelic_nrql_alert_condition" "abnormal_post_shape" {
  policy_id = newrelic_alert_policy.security.id

  name    = "AbnormalPostShape 検知（lv2）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM AbnormalPostShape SELECT count(*) WHERE appName = 'nr-awesome-groupware-ext-lv2'"
  }

  critical {
    operator              = "above"
    threshold             = 0
    threshold_duration    = 300
    threshold_occurrences = "at_least_once"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# ---- lv1属性を使った複合アラート（NrTransactionAttrsMiddleware が付与する属性） ------

# 12. IDOR走査検知（lv1/lv2）
# 同一ユーザーが5分間に50件超の数値IDルートへのGET 200を記録した場合。
# security.idor.route + user.id の組み合わせで「誰が・どのリソースを連番スキャンしたか」を検知。
# 正常なグループウェア利用で50件/5分を超えることは考えにくい。
resource "newrelic_nrql_alert_condition" "idor_scan" {
  policy_id = newrelic_alert_policy.security.id

  name    = "IDOR走査検知（lv1/lv2）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM Transaction SELECT count(*) WHERE appName IN ('nr-awesome-groupware-ext-lv1', 'nr-awesome-groupware-ext-lv2') AND security.idor.route IS NOT NULL FACET user.id, security.idor.route"
  }

  critical {
    operator              = "above"
    threshold             = 50
    threshold_duration    = 300
    threshold_occurrences = "all"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# 13. 未認証でのPOST急増（lv1/lv2）
# user.id = 'guest' かつ http.method = 'POST' が5分で20件超。
# 未認証のPOST連射はブルートフォース・SSRF・CSRF試行の典型パターン。
# ログインエンドポイント以外（webhook、API等）への未認証POSTも捉える。
resource "newrelic_nrql_alert_condition" "unauthenticated_post_spike" {
  policy_id = newrelic_alert_policy.security.id

  name    = "未認証POSTリクエスト急増（lv1/lv2）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM Transaction SELECT count(*) WHERE appName IN ('nr-awesome-groupware-ext-lv1', 'nr-awesome-groupware-ext-lv2') AND user.id = 'guest' AND http.method = 'POST' FACET http.route"
  }

  critical {
    operator              = "above"
    threshold             = 20
    threshold_duration    = 300
    threshold_occurrences = "all"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# 14. 攻撃ツールのUser-Agent検知（lv1/lv2）
# sqlmap / OWASP ZAP / nikto / curl 等の攻撃ツール固有のUser-Agentを検知。
# client.user_agent 属性（lv1以上で記録）を使った複合検知。1件でも即発報。
resource "newrelic_nrql_alert_condition" "attack_tool_useragent" {
  policy_id = newrelic_alert_policy.security.id

  name    = "攻撃ツールUser-Agent検知（lv1/lv2）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM Transaction SELECT count(*) WHERE appName IN ('nr-awesome-groupware-ext-lv1', 'nr-awesome-groupware-ext-lv2') AND (client.user_agent LIKE '%sqlmap%' OR client.user_agent LIKE '%ZAP%' OR client.user_agent LIKE '%nikto%' OR client.user_agent LIKE '%Nmap%')"
  }

  critical {
    operator              = "above"
    threshold             = 0
    threshold_duration    = 300
    threshold_occurrences = "at_least_once"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# 15. URLパストラバーサル検知（lv1/lv2）
# security.threat = 'path_traversal' はNrTransactionAttrsMiddlewareがURLパスを検査して付与。
# ../ や %2e%2e が含まれるリクエストを1件でも検知したら即発報。
resource "newrelic_nrql_alert_condition" "path_traversal_lv1" {
  policy_id = newrelic_alert_policy.security.id

  name    = "URLパストラバーサル検知（lv1/lv2）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM Transaction SELECT count(*) WHERE appName IN ('nr-awesome-groupware-ext-lv1', 'nr-awesome-groupware-ext-lv2') AND security.threat = 'path_traversal'"
  }

  critical {
    operator              = "above"
    threshold             = 0
    threshold_duration    = 300
    threshold_occurrences = "at_least_once"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# 16. ブルートフォース: 同一メールハッシュへの集中（targeted）vs 分散（credential stuffing）（lv1/lv2）
# login.email_hash（SHA-256先頭8文字）が同一ハッシュに集中 → targeted attack。
# 多数のハッシュに分散 → credential stuffing。
# 5分で同一ハッシュに10件超を targeted として検知。
resource "newrelic_nrql_alert_condition" "targeted_bruteforce" {
  policy_id = newrelic_alert_policy.security.id

  name    = "Targeted ブルートフォース検知（lv1/lv2）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM Transaction SELECT count(*) WHERE appName IN ('nr-awesome-groupware-ext-lv1', 'nr-awesome-groupware-ext-lv2') AND security.threat = 'bruteforce_attempt' AND login.email_hash IS NOT NULL FACET login.email_hash"
  }

  critical {
    operator              = "above"
    threshold             = 10
    threshold_duration    = 300
    threshold_occurrences = "all"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# ---- 全サービス共通: 基本的な健全性アラート --------------------------------
# 攻撃有無に関わらず全サービスで常時監視する。
# appName FACET で3サービスを1条件でカバーし、サービスごとに個別インシデントを開く。

# 9. 4xxエラーレート急増（全サービス・サービス別）
# 既存の条件2（全体集計）に加え、サービス別にFACETして個別発報する。
# 20%は偵察・SQLiで容易に超える水準。通常の社内グループウェアでは考えにくい。
resource "newrelic_nrql_alert_condition" "error_rate_per_app" {
  policy_id = newrelic_alert_policy.security.id

  name    = "4xxエラーレート急増（サービス別）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM Transaction SELECT percentage(count(*), WHERE response.statusCode >= 400) WHERE appName IN ('nr-awesome-groupware', 'nr-awesome-groupware-ext-lv1', 'nr-awesome-groupware-ext-lv2') FACET appName"
  }

  critical {
    operator              = "above"
    threshold             = 20
    threshold_duration    = 300
    threshold_occurrences = "all"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# 10. TransactionError 急増（全サービス・サービス別）
# SQLi・デシリアライゼーション・LFI等が引き起こす例外の集中を検知。
# 5分で20件超は攻撃スクリプトの連射レベル。通常運用では数件以下が想定。
resource "newrelic_nrql_alert_condition" "transaction_error_spike" {
  policy_id = newrelic_alert_policy.security.id

  name    = "TransactionError 急増（サービス別）"
  type    = "static"
  enabled = true

  nrql {
    query = "FROM TransactionError SELECT count(*) WHERE appName IN ('nr-awesome-groupware', 'nr-awesome-groupware-ext-lv1', 'nr-awesome-groupware-ext-lv2') FACET appName"
  }

  critical {
    operator              = "above"
    threshold             = 20
    threshold_duration    = 300
    threshold_occurrences = "all"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}

# 11. レスポンスタイム異常（全サービス・動的閾値）
# SQLiによるスロークエリや攻撃負荷によるレスポンスタイム劣化を検知。
# 動的閾値（baseline）で通常の変動幅を学習し、それを超えた逸脱を検知する。
# 静的閾値では誤検知しやすいため、過去7日間の挙動から自動的に基準を設定する。
resource "newrelic_nrql_alert_condition" "response_time_anomaly" {
  policy_id = newrelic_alert_policy.security.id

  name    = "レスポンスタイム異常（サービス別・動的閾値）"
  type    = "baseline"
  enabled = true

  baseline_direction = "upper_only"

  nrql {
    query = "FROM Transaction SELECT average(duration) WHERE appName IN ('nr-awesome-groupware', 'nr-awesome-groupware-ext-lv1', 'nr-awesome-groupware-ext-lv2') FACET appName"
  }

  critical {
    operator              = "above"
    # 標準偏差3倍超 = 通常変動の外側。SQLiのスロークエリは数倍〜数十倍の遅延を引き起こす
    threshold             = 3
    threshold_duration    = 300
    threshold_occurrences = "all"
  }

  warning {
    operator              = "above"
    # 標準偏差2倍超で警告。軽微な負荷増大や一時的なスロークエリを早期検知
    threshold             = 2
    threshold_duration    = 300
    threshold_occurrences = "all"
  }

  fill_option                  = "none"
  aggregation_window           = 60
  violation_time_limit_seconds = 3600
}
