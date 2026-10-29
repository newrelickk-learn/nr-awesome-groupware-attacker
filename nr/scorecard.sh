#!/usr/bin/env bash
# セキュリティ観測スコアカード作成スクリプト
#
# 使い方:
#   ./scorecard.sh
#   NEW_RELIC_API_KEY=NRAK-xxx ./scorecard.sh
#
# 前提:
#   - FACET entity.guid が必須（スコアカードルールはエンティティ単位でスコアリング）
#   - SELECT は if() または latest() のみ使用可能
#   - scope は ORGANIZATION のみサポート（ACCOUNT 不可）
#   - スコアカード作成 → ルール作成 → スコアカードにルール紐付け の3ステップ

set -euo pipefail

API_KEY="${NEW_RELIC_API_KEY:?NEW_RELIC_API_KEY is required}"
ACCOUNT_ID="${NEW_RELIC_ACCOUNT_ID:?NEW_RELIC_ACCOUNT_ID is required}"
ORG_ID="${NEW_RELIC_ORG_ID:?NEW_RELIC_ORG_ID is required}"
ENDPOINT="https://api.jp.newrelic.com/graphql"

nerdgraph() {
  local query="$1"
  curl -s "$ENDPOINT" \
    -H 'Content-Type: application/json' \
    -H "API-Key: $API_KEY" \
    --data-raw "{\"query\": $query}"
}

# ---- スコアカード作成 ----------------------------------------
create_scorecard() {
  local name="$1"
  local description="$2"
  local result
  result=$(nerdgraph "\"mutation { entityManagementCreateScorecard( scorecardEntity: { name: \\\"$name\\\" description: \\\"$description\\\" scope: { id: \\\"$ORG_ID\\\" type: ORGANIZATION } } ) { entity { id name } } }\"")
  local id
  id=$(echo "$result" | jq -r '.data.entityManagementCreateScorecard.entity.id // empty')
  if [ -z "$id" ]; then
    echo "ERROR: failed to create scorecard '$name'" >&2
    echo "$result" | jq . >&2
    exit 1
  fi
  echo "$id"
}

# ---- ルール作成 -----------------------------------------------
# NRQLの制約:
#   - SELECT: if() または latest() のみ
#   - FACET entity.guid 必須
#   - if(条件, 1, 0) AS 'score' で合否を返す
create_rule() {
  local name="$1"
  local description="$2"
  local nrql="$3"
  local result
  result=$(curl -s "$ENDPOINT" \
    -H 'Content-Type: application/json' \
    -H "API-Key: $API_KEY" \
    -d "$(jq -n \
      --arg name "$name" \
      --arg desc "$description" \
      --arg query "$nrql" \
      --arg org "$ORG_ID" \
      --argjson acct "$ACCOUNT_ID" \
      '{query: "mutation($name:String! $desc:String $query:String! $org:ID! $acct:Int!) { entityManagementCreateScorecardRule( scorecardRuleEntity: { name: $name description: $desc enabled: true runInterval: 60 nrqlEngine: { accounts: [$acct] query: $query } scope: { id: $org type: ORGANIZATION } } ) { entity { id name } } }", variables: {name: $name, desc: $desc, query: $query, org: $org, acct: $acct}}'
    )")
  local id
  id=$(echo "$result" | jq -r '.data.entityManagementCreateScorecardRule.entity.id // empty')
  if [ -z "$id" ]; then
    echo "ERROR: failed to create rule '$name'" >&2
    echo "$result" | jq . >&2
    exit 1
  fi
  echo "$id"
}

# ---- スコアカードのコレクションID取得 -----------------------
get_rules_collection_id() {
  local scorecard_id="$1"
  curl -s "$ENDPOINT" \
    -H 'Content-Type: application/json' \
    -H "API-Key: $API_KEY" \
    -d "$(jq -n --arg id "$scorecard_id" \
      '{query: "query($id:ID!) { actor { entityManagement { entity(id: $id) { ... on EntityManagementScorecardEntity { rules { id } } } } } }", variables: {id: $id}}'
    )" | jq -r '.data.actor.entityManagement.entity.rules.id'
}

# ---- ルールをスコアカードに紐付け ----------------------------
# collectionId = スコアカードの rules.id（コレクションID）
# { id } 選択フィールドは不要（戻り値は [ID] スカラー）
add_rule_to_scorecard() {
  local collection_id="$1"
  local rule_id="$2"
  curl -s "$ENDPOINT" \
    -H 'Content-Type: application/json' \
    -H "API-Key: $API_KEY" \
    -d "$(jq -n \
      --arg cid "$collection_id" \
      --argjson ids "[\"$rule_id\"]" \
      '{query: "mutation($cid:ID! $ids:[ID!]!) { entityManagementAddCollectionMembers(collectionId: $cid ids: $ids) }", variables: {cid: $cid, ids: $ids}}'
    )" > /dev/null
}

# ヘルパー: ルール作成 + スコアカード紐付けを1コマンドで
# $1 = スコアカードの rules.id（コレクションID）
add_rule() {
  local collection_id="$1"
  local name="$2"
  local description="$3"
  local nrql="$4"
  local rule_id
  rule_id=$(create_rule "$name" "$description" "$nrql")
  add_rule_to_scorecard "$collection_id" "$rule_id"
  echo "  [rule] $name ($rule_id)"
}

# ==============================================================
# ダッシュボード 1: base
# NRエージェント標準データのみ。エラーレート・レスポンスタイム・
# ブルートフォース・脆弱性攻撃の痕跡をスコアリング。
# ==============================================================

echo ""
echo "=== Creating scorecard: base ==="
SC_BASE=$(create_scorecard \
  "Security Score - base (nr-awesome-groupware)" \
  "NRエージェント標準データのみで観測できるセキュリティ指標。カスタム計装なし。攻撃の量的異常をスコアリング。")
echo "scorecard id: $SC_BASE"
SC_BASE_COLL=$(get_rules_collection_id "$SC_BASE")
echo "collection id: $SC_BASE_COLL"

# Page 1-1: トラフィック異常
# 4xxエラーレートが20%未満なら正常（1）、超えたら異常（0）
# 理由: 偵察の403/404連射・SQLiのエラー誘発で急上昇する
add_rule "$SC_BASE_COLL" \
  "4xxエラーレート < 20%" \
  "攻撃（偵察・SQLi等）によるエラーレートスパイクを検知。20%超で異常 [OWASP A03/A07]" \
  "FROM Transaction SELECT if(percentage(count(*), WHERE response.statusCode >= 400) < 20, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware' FACET entity.guid SINCE 5 minutes ago"

# 平均レスポンスタイムが2秒未満なら正常
# 理由: SQLiによるスロークエリで増大する
add_rule "$SC_BASE_COLL" \
  "平均レスポンスタイム < 2s" \
  "SQLiによるスロークエリ・負荷増大を検知。2秒超で異常 [OWASP A03]" \
  "FROM Transaction SELECT if(average(duration) < 2, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware' FACET entity.guid SINCE 5 minutes ago"

# Page 1-2: 偵察・ブルートフォース
# ログインPOSTが5分で30件未満なら正常
# 理由: 02_bruteforce.sh はパスワードリスト×ユーザーリストを連射する
add_rule "$SC_BASE_COLL" \
  "ログインPOST < 30件/5分" \
  "ブルートフォース攻撃（02_bruteforce.sh）を検知。5分で30件超で異常 [OWASP A07 / MITRE T1110]" \
  "FROM Transaction SELECT if(count(*) < 30, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware' AND name LIKE '%POST /login%' FACET entity.guid SINCE 5 minutes ago"

# /statusアクセスが0件なら正常
# 理由: 実運用で /status を叩く理由はなく、1件でも偵察の証拠
add_rule "$SC_BASE_COLL" \
  "/statusアクセス = 0件/5分" \
  "情報露出エンドポイントへの偵察（00_recon.sh）を検知。1件以上で異常 [OWASP A05 / MITRE T1592]" \
  "FROM Transaction SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware' AND name LIKE '%status%' FACET entity.guid SINCE 5 minutes ago"

# Page 1-3: 脆弱性攻撃の痕跡
# TransactionErrorが5分で10件未満なら正常
# 理由: SQLi・デシリアライゼーションが引き起こす例外が集中する
add_rule "$SC_BASE_COLL" \
  "TransactionError < 10件/5分" \
  "SQLi・デシリアライゼーション等が引き起こす例外を検知。10件超で異常 [OWASP A03/A08]" \
  "FROM TransactionError SELECT if(count(*) < 10, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware' FACET entity.guid SINCE 5 minutes ago"

# ==============================================================
# ダッシュボード 2: lv1
# Transactionカスタム属性（user.id, http.route等）を使った観測。
# 未認証アクセス・ユーザー列挙・脆弱性別エンドポイント集中をスコアリング。
# ==============================================================

echo ""
echo "=== Creating scorecard: lv1 ==="
SC_LV1=$(create_scorecard \
  "Security Score - lv1 (nr-awesome-groupware-ext-lv1)" \
  "Transactionカスタム属性（user.id, http.route等）を使った観測。未認証アクセス・ユーザー列挙を検知。")
echo "scorecard id: $SC_LV1"
SC_LV1_COLL=$(get_rules_collection_id "$SC_LV1")
echo "collection id: $SC_LV1_COLL"

# Page 2-1: 認証状態別トラフィック
# 未認証リクエスト比率が50%未満なら正常
# 理由: 攻撃の多くは未認証フェーズから始まる
add_rule "$SC_LV1_COLL" \
  "未認証リクエスト比率 < 50%" \
  "攻撃の認証前フェーズを検知。50%超で偵察・ブルートフォースが疑われる [OWASP A07]" \
  "FROM Transaction SELECT if(percentage(count(*), WHERE user.id = 'guest') < 50, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv1' FACET entity.guid SINCE 5 minutes ago"

# 4xxエラーレートが20%未満なら正常
add_rule "$SC_LV1_COLL" \
  "4xxエラーレート < 20%" \
  "偵察・SQLiによるエラーレートスパイクを検知。20%超で異常 [OWASP A03/A07]" \
  "FROM Transaction SELECT if(percentage(count(*), WHERE response.statusCode >= 400) < 20, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv1' FACET entity.guid SINCE 5 minutes ago"

# Page 2-2: 偵察・ユーザー列挙
# /users/{user}アクセスが5分で20件未満なら正常
# 理由: 01_enum_users.sh はIDを1〜20で連番スキャンする
add_rule "$SC_LV1_COLL" \
  "/users/{user}アクセス < 20件/5分" \
  "ユーザー列挙（01_enum_users.sh）の連番スキャンを検知。20件超で異常 [OWASP A01 / MITRE T1589]" \
  "FROM Transaction SELECT if(count(*) < 20, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'users/{user}' FACET entity.guid SINCE 5 minutes ago"

# ブルートフォース試行が5分で30件未満なら正常
# 理由: Laravelの認証失敗は302リダイレクトのためステータスコードで判定不可。
#        security.threat = 'bruteforce_attempt'（セッションエラーベース）の件数で判定する
add_rule "$SC_LV1_COLL" \
  "bruteforce_attempt < 30件/5分" \
  "ブルートフォースによる連続認証失敗を検知。5分で30件超で異常 [OWASP A07 / MITRE T1110]" \
  "FROM Transaction SELECT if(count(*) < 30, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv1' AND security.threat = 'bruteforce_attempt' FACET entity.guid SINCE 5 minutes ago"

# Page 2-3: 脆弱性攻撃
# /search/resultsアクセスが5分で10件未満なら正常
# 理由: 03_sqli.sh は複数ペイロードを連射する
add_rule "$SC_LV1_COLL" \
  "/search/resultsアクセス < 10件/5分" \
  "SQLi試行（03_sqli.sh）の集中を検知。10件超で異常 [OWASP A03 / MITRE T1190]" \
  "FROM Transaction SELECT if(count(*) < 10, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'search/results' FACET entity.guid SINCE 5 minutes ago"

# /files/previewの500エラーが0件なら正常
# 理由: パストラバーサル成功時にサーバーエラーが発生する
add_rule "$SC_LV1_COLL" \
  "/files/preview 500エラー = 0件/5分" \
  "パストラバーサル（06_lfi.sh）によるサーバーエラーを検知。1件以上で異常 [OWASP A01 / MITRE T1083]" \
  "FROM Transaction SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'files/preview' AND response.statusCode = 500 FACET entity.guid SINCE 5 minutes ago"

# ==============================================================
# ダッシュボード 3: lv2
# AppEvent・SecuritySuspiciousRequest・AbnormalPostShapeを使った
# 詳細観測。攻撃の検知・MITRE/OWASPマッピング済み。
# ==============================================================

echo ""
echo "=== Creating scorecard: lv2 ==="
SC_LV2=$(create_scorecard \
  "Security Score - lv2 (nr-awesome-groupware-ext-lv2)" \
  "AppEvent・SecuritySuspiciousRequest・AbnormalPostShapeを使った詳細観測。攻撃の種別・MITRE/OWASPマッピング済み。")
echo "scorecard id: $SC_LV2"
SC_LV2_COLL=$(get_rules_collection_id "$SC_LV2")
echo "collection id: $SC_LV2_COLL"

# Page 3-1: AppEvent サマリー
# high severity AppEventが5分で0件なら正常
# 理由: sqli_success・ssrf・mass_assignment・unrestricted_file_uploadがhigh
add_rule "$SC_LV2_COLL" \
  "high severity AppEvent = 0件/5分" \
  "sqli_success・ssrf・mass_assignment等のhigh severityイベントを検知。1件以上で異常 [OWASP A01/A03/A10]" \
  "FROM AppEvent SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_severity = 'high' FACET entity.guid SINCE 5 minutes ago"

# honeytoken_triggeredが直近1時間で0件なら正常
# 理由: backup_admin@example.comは実運用で誰もアクセスしない
add_rule "$SC_LV2_COLL" \
  "honeytoken_triggered = 0件/1時間" \
  "デコイアカウントへのアクセスを検知。1件でも攻撃者が列挙フェーズに達した確実なシグナル [OWASP A07 / MITRE T1078]" \
  "FROM AppEvent SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'honeytoken_triggered' FACET entity.guid SINCE 1 hour ago"

# sqli_successが直近1時間で0件なら正常
add_rule "$SC_LV2_COLL" \
  "sqli_success = 0件/1時間" \
  "SQLインジェクション成功を検知（A03 Injection）。1件以上で即異常 [MITRE T1190]" \
  "FROM AppEvent SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'sqli_success' FACET entity.guid SINCE 1 hour ago"

# mass_assignmentが直近1時間で0件なら正常
add_rule "$SC_LV2_COLL" \
  "mass_assignment = 0件/1時間" \
  "is_adminフィールドを含む権限昇格試行を検知（A01 Broken Access Control）。1件以上で異常 [MITRE T1548]" \
  "FROM AppEvent SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'mass_assignment' FACET entity.guid SINCE 1 hour ago"

# Page 3-2: SecuritySuspiciousRequest
# 5分で10件未満なら正常
# 理由: Middlewareのパターンマッチは誤検知もあるため10件超で判断
add_rule "$SC_LV2_COLL" \
  "SecuritySuspiciousRequest < 10件/5分" \
  "Middleware自動検知のSQLi/XSS/PathTraversal試行を検知。10件超で攻撃連射と判断 [OWASP A01/A03]" \
  "FROM SecuritySuspiciousRequest SELECT if(count(*) < 10, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET entity.guid SINCE 5 minutes ago"

# Page 3-3: AbnormalPostShape
# 5分で0件なら正常
# 理由: 500パラメータ送信・12段ネストは通常のフォーム送信では発生しない
add_rule "$SC_LV2_COLL" \
  "AbnormalPostShape = 0件/5分" \
  "CVE-2026-109618/109619誘発試行（12_memory_shape.sh）を検知。1件以上で異常 [OWASP A04/A06]" \
  "FROM AbnormalPostShape SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET entity.guid SINCE 5 minutes ago"

# Page 3-4: Kill Chain — 永続化
add_rule "$SC_LV2_COLL" \
  "永続化試行 = 0件/1時間" \
  "ファイルアップロード・デシリアライゼーションによる永続化試行を検知（A04/A08）。1件以上で異常 [MITRE T1505/T1190]" \
  "FROM AppEvent SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type IN ('unrestricted_file_upload', 'insecure_deserialization') FACET entity.guid SINCE 1 hour ago"

# ==============================================================
echo ""
echo "=== Done ==="
echo "base scorecard: $SC_BASE"
echo "lv1  scorecard: $SC_LV1"
echo "lv2  scorecard: $SC_LV2"
echo ""
echo "New Relic URL:"
echo "  https://one.eu.newrelic.com/nr1-core/service-architecture-intelligence/scorecards"
