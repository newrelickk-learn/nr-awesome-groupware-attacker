#!/usr/bin/env bash
# Security Observability Scorecard creation script
#
# Usage:
#   NEW_RELIC_API_KEY=NRAK-xxx NEW_RELIC_ACCOUNT_ID=xxx NEW_RELIC_ORG_ID=xxx ./scorecard_en.sh
#
# Notes:
#   - FACET entity.guid required for Transaction/TransactionError
#   - FACET entityGuid required for custom events (AppEvent, SecuritySuspiciousRequest, AbnormalPostShape)
#   - SELECT supports only if() or latest()
#   - scope supports ORGANIZATION only (not ACCOUNT)
#   - progressLevel type is ID (not String)
#   - Flow: create scorecard -> create rules -> attach rules to scorecard

set -euo pipefail

API_KEY="${NEW_RELIC_API_KEY:?NEW_RELIC_API_KEY is required}"
ACCOUNT_ID="${NEW_RELIC_ACCOUNT_ID:?NEW_RELIC_ACCOUNT_ID is required}"
ORG_ID="${NEW_RELIC_ORG_ID:?NEW_RELIC_ORG_ID is required}"
ENDPOINT="https://api.jp.newrelic.com/graphql"

# ---- Create scorecard with progressLevels --------------------
create_scorecard() {
  local result
  result=$(curl -s "$ENDPOINT" \
    -H 'Content-Type: application/json' \
    -H "API-Key: $API_KEY" \
    -d "$(jq -n --arg org "$ORG_ID" '{
      query: "mutation($org:ID!) { entityManagementCreateScorecard( scorecardEntity: { name: \"Security Observability Maturity\" description: \"Three-tier maturity scoring: Basic (NR agent standard data) -> Intermediate (Transaction custom attributes via lv1) -> Advanced (AppEvent/custom events via lv2).\" scope: { id: $org type: ORGANIZATION } progressLevels: [ { id: \"basic\" name: \"Basic\" description: \"Minimum observability using only NR agent standard data. No additional instrumentation required.\" hexColorCode: \"#00BF9A\" } { id: \"intermediate\" name: \"Intermediate\" description: \"Enhanced observability using NrTransactionAttrsMiddleware (lv1) custom attributes. Track who, from where, and which routes were accessed.\" hexColorCode: \"#FFB951\" } { id: \"advanced\" name: \"Advanced\" description: \"Full attack detection using AppEvent, SecuritySuspiciousRequest, and AbnormalPostShape (lv2). Attack types confirmed with MITRE/OWASP mapping.\" hexColorCode: \"#DF2D24\" } ] } ) { entity { id name } } }",
      variables: {org: $org}
    }')")
  local id
  id=$(echo "$result" | jq -r '.data.entityManagementCreateScorecard.entity.id // empty')
  if [ -z "$id" ]; then
    echo "ERROR: failed to create scorecard" >&2
    echo "$result" | jq . >&2
    exit 1
  fi
  echo "$id"
}

# ---- Create rule ---------------------------------------------
create_rule() {
  local name="$1"
  local description="$2"
  local nrql="$3"
  local progress_level="$4"
  local result
  result=$(curl -s "$ENDPOINT" \
    -H 'Content-Type: application/json' \
    -H "API-Key: $API_KEY" \
    -d "$(jq -n \
      --arg name "$name" \
      --arg desc "$description" \
      --arg query "$nrql" \
      --arg org "$ORG_ID" \
      --arg level "$progress_level" \
      --argjson acct "$ACCOUNT_ID" \
      '{query: "mutation($name:String! $desc:String $query:String! $org:ID! $acct:Int! $level:ID) { entityManagementCreateScorecardRule( scorecardRuleEntity: { name: $name description: $desc enabled: true runInterval: 60 progressLevel: $level nrqlEngine: { accounts: [$acct] query: $query } scope: { id: $org type: ORGANIZATION } } ) { entity { id name } } }", variables: {name: $name, desc: $desc, query: $query, org: $org, acct: $acct, level: $level}}'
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

# ---- Get rules collection ID ---------------------------------
get_rules_collection_id() {
  local scorecard_id="$1"
  curl -s "$ENDPOINT" \
    -H 'Content-Type: application/json' \
    -H "API-Key: $API_KEY" \
    -d "$(jq -n --arg id "$scorecard_id" \
      '{query: "query($id:ID!) { actor { entityManagement { entity(id: $id) { ... on EntityManagementScorecardEntity { rules { id } } } } } }", variables: {id: $id}}'
    )" | jq -r '.data.actor.entityManagement.entity.rules.id'
}

# ---- Attach rule to scorecard --------------------------------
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

# Helper: create rule + attach in one call
add_rule() {
  local collection_id="$1"
  local name="$2"
  local description="$3"
  local nrql="$4"
  local progress_level="$5"
  local rule_id
  rule_id=$(create_rule "$name" "$description" "$nrql" "$progress_level")
  add_rule_to_scorecard "$collection_id" "$rule_id"
  echo "  [$progress_level] $name ($rule_id)"
}

# ==============================================================
# Create scorecard (1 scorecard, 3 levels)
# ==============================================================

echo ""
echo "=== Creating scorecard: Security Observability Maturity ==="
SC_ID=$(create_scorecard)
echo "scorecard id: $SC_ID"
SC_COLL=$(get_rules_collection_id "$SC_ID")
echo "collection id: $SC_COLL"
echo ""

# ==============================================================
# Basic
# NR agent standard data (Transaction/TransactionError) only.
# No custom instrumentation. Scores quantitative anomalies.
# ==============================================================

echo "--- Basic rules ---"

# Error rate below 20% is healthy
# Reason: recon 403/404 floods and SQLi errors cause spikes
add_rule "$SC_COLL" \
  "4xx Error Rate < 20%" \
  "Detect error rate spikes from recon/SQLi attacks. Anomalous if > 20% [OWASP A03/A07]" \
  "FROM Transaction SELECT if(percentage(count(*), WHERE response.statusCode >= 400) < 20, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware' FACET entity.guid SINCE 5 minutes ago" \
  "basic"

# Average response time below 2s is healthy
# Reason: SQLi slow queries increase duration
add_rule "$SC_COLL" \
  "Avg Response Time < 2s" \
  "Detect slow queries and load increase from SQLi attacks. Anomalous if > 2s [OWASP A03]" \
  "FROM Transaction SELECT if(average(duration) < 2, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware' FACET entity.guid SINCE 5 minutes ago" \
  "basic"

# Login POSTs below 30 in 5 min is healthy
# Reason: 02_bruteforce.sh sprays password list x user list
# name format: WebTransaction/Custom/POST /login
add_rule "$SC_COLL" \
  "Login POST < 30/5min" \
  "Detect brute force attacks (02_bruteforce.sh). Anomalous if > 30 in 5 min [OWASP A07 / MITRE T1110]" \
  "FROM Transaction SELECT if(count(*) < 30, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware' AND name LIKE '%POST /login%' FACET entity.guid SINCE 5 minutes ago" \
  "basic"

# Zero /status accesses is healthy
# Reason: No legitimate reason to access /status in production; any access indicates recon
add_rule "$SC_COLL" \
  "/status Access = 0/5min" \
  "Detect recon of info-disclosure endpoint (00_recon.sh). Anomalous if >= 1 [OWASP A05 / MITRE T1592]" \
  "FROM Transaction SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware' AND name LIKE '%/status%' FACET entity.guid SINCE 5 minutes ago" \
  "basic"

# TransactionErrors below 10 in 5 min is healthy
# Reason: SQLi and deserialization attacks concentrate exceptions
add_rule "$SC_COLL" \
  "TransactionError < 10/5min" \
  "Detect exceptions caused by SQLi/deserialization attacks. Anomalous if > 10 [OWASP A03/A08]" \
  "FROM TransactionError SELECT if(count(*) < 10, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware' FACET entity.guid SINCE 5 minutes ago" \
  "basic"

# ==============================================================
# Intermediate
# Uses NrTransactionAttrsMiddleware (lv1) custom attributes.
# Track who, from where, and which routes were accessed.
# ==============================================================

echo "--- Intermediate rules ---"

# Unauthenticated request ratio below 50% is healthy
# Reason: Most attacks start from the unauthenticated phase (normal baseline ~20-30%)
add_rule "$SC_COLL" \
  "Unauthenticated Request Ratio < 50%" \
  "Detect pre-auth attack phase. Anomalous if > 50% (recon/brute force suspected) [OWASP A07]" \
  "FROM Transaction SELECT if(percentage(count(*), WHERE user.id = 'guest') < 50, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv1' FACET entity.guid SINCE 5 minutes ago" \
  "intermediate"

# Brute force attempts below 30 in 5 min is healthy
# Reason: Laravel auth failures return 302 redirect, not 422, so HTTP status cannot be used.
#         Detect via security.threat = 'bruteforce_attempt' (session error based).
add_rule "$SC_COLL" \
  "bruteforce_attempt < 30/5min" \
  "Detect consecutive login failures from brute force. Anomalous if > 30 in 5 min [OWASP A07 / MITRE T1110]" \
  "FROM Transaction SELECT if(count(*) < 30, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv1' AND security.threat = 'bruteforce_attempt' FACET entity.guid SINCE 5 minutes ago" \
  "intermediate"

# /users/{user} accesses below 20 in 5 min is healthy
# Reason: 01_enum_users.sh scans sequential IDs from 1 to 20
add_rule "$SC_COLL" \
  "/users/{user} Access < 20/5min" \
  "Detect sequential ID scan for user enumeration (01_enum_users.sh). Anomalous if > 20 [OWASP A01 / MITRE T1589]" \
  "FROM Transaction SELECT if(count(*) < 20, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'users/{user}' FACET entity.guid SINCE 5 minutes ago" \
  "intermediate"

# Zero URL path traversal attempts is healthy
# Reason: URLs containing ../ or %2e%2e do not occur in legitimate requests
add_rule "$SC_COLL" \
  "URL Path Traversal = 0/5min" \
  "Detect URLs containing ../ or %2e%2e. Anomalous if >= 1 [OWASP A01 / MITRE T1083]" \
  "FROM Transaction SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv1' AND security.threat = 'path_traversal' FACET entity.guid SINCE 5 minutes ago" \
  "intermediate"

# /search/results accesses below 10 in 5 min is healthy
# Reason: 03_sqli.sh sprays multiple payloads
add_rule "$SC_COLL" \
  "/search/results Access < 10/5min" \
  "Detect concentrated SQLi attempts (03_sqli.sh). Anomalous if > 10 [OWASP A03 / MITRE T1190]" \
  "FROM Transaction SELECT if(count(*) < 10, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv1' AND http.route = 'search/results' FACET entity.guid SINCE 5 minutes ago" \
  "intermediate"

# ==============================================================
# Advanced
# AppEvent, SecuritySuspiciousRequest, AbnormalPostShape (lv2).
# Attack types confirmed with MITRE/OWASP mapping.
# ==============================================================

echo "--- Advanced rules ---"

# Zero high severity AppEvents in 5 min is healthy
# Reason: sqli_success, ssrf, mass_assignment, unrestricted_file_upload are high severity
add_rule "$SC_COLL" \
  "High Severity AppEvent = 0/5min" \
  "Detect high severity events (sqli_success/ssrf/mass_assignment etc). Anomalous if >= 1 [OWASP A01/A03/A10]" \
  "FROM AppEvent SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_severity = 'high' FACET entityGuid SINCE 5 minutes ago" \
  "advanced"

# Zero honeytoken triggers in 1 hour is healthy
# Reason: admin@example.com is a decoy account (honeytokens simulating unchanged default credentials) that no legitimate user accesses
add_rule "$SC_COLL" \
  "honeytoken_triggered = 0/1hr" \
  "Detect decoy account access. Even 1 hit confirms attacker reached enumeration phase [OWASP A07 / MITRE T1078]" \
  "FROM AppEvent SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'honeytoken_triggered' FACET entityGuid SINCE 1 hour ago" \
  "advanced"

# Zero sqli_success in 1 hour is healthy
add_rule "$SC_COLL" \
  "sqli_success = 0/1hr" \
  "Detect successful SQL injection (A03 Injection). Immediately anomalous if >= 1 [MITRE T1190]" \
  "FROM AppEvent SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'sqli_success' FACET entityGuid SINCE 1 hour ago" \
  "advanced"

# Zero mass_assignment in 1 hour is healthy
add_rule "$SC_COLL" \
  "mass_assignment = 0/1hr" \
  "Detect privilege escalation attempt via is_admin field (A01 Broken Access Control). Anomalous if >= 1 [MITRE T1548]" \
  "FROM AppEvent SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type = 'mass_assignment' FACET entityGuid SINCE 1 hour ago" \
  "advanced"

# SecuritySuspiciousRequest below 10 in 5 min is healthy
# Reason: Middleware pattern matching may have false positives; threshold of 10 avoids noise
add_rule "$SC_COLL" \
  "SecuritySuspiciousRequest < 10/5min" \
  "Detect SQLi/XSS/PathTraversal/BruteforceAttempt pattern matches. Anomalous if > 10 (attack spray) [OWASP A01/A03]" \
  "FROM SecuritySuspiciousRequest SELECT if(count(*) < 10, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET entityGuid SINCE 5 minutes ago" \
  "advanced"

# Zero AbnormalPostShape in 5 min is healthy
# Reason: 500 params or 12-level nesting never occur in legitimate form submissions
add_rule "$SC_COLL" \
  "AbnormalPostShape = 0/5min" \
  "Detect CVE-2026-109618/109619 exploitation attempts (12_memory_shape.sh). Anomalous if >= 1 [OWASP A04/A06]" \
  "FROM AbnormalPostShape SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' FACET entityGuid SINCE 5 minutes ago" \
  "advanced"

# Zero persistence attempts in 1 hour is healthy
add_rule "$SC_COLL" \
  "Persistence Attempt = 0/1hr" \
  "Detect file upload/deserialization persistence attempts (A04/A08). Anomalous if >= 1 [MITRE T1505/T1190]" \
  "FROM AppEvent SELECT if(count(*) = 0, 1, 0) AS 'score' WHERE appName = 'nr-awesome-groupware-ext-lv2' AND suspected_attack_type IN ('unrestricted_file_upload', 'insecure_deserialization') FACET entityGuid SINCE 1 hour ago" \
  "advanced"

# ==============================================================
echo ""
echo "=== Done ==="
echo "scorecard: $SC_ID"
echo ""
echo "New Relic URL:"
echo "  https://one.jp.newrelic.com/nr1-core/service-architecture-intelligence/scorecards"
