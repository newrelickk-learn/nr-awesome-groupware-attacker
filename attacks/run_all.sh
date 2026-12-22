#!/bin/bash
# 全攻撃シナリオを実行する。
# - curl ベース: SQLi / LFI / SSRF+CMDi / ファイルアップロード / Mass Assignment / デシリアライゼーション
# - Playwright ベース: 偵察 / ユーザー列挙 / XSS / CSRF / オープンリダイレクト

set -euo pipefail

export BASE_URL="${BASE_URL:-http://awesome-groupware:8080}"
export DELAY="${DELAY:-1}"
export ATTACKER_CREDS="${ATTACKER_CREDS:-hanako.tanaka@email.demo.nrkk.technology:password}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PW_DIR="$(cd "$SCRIPT_DIR/../playwright" && pwd)"

echo "============================================"
echo " nr-awesome-groupware 攻撃シナリオ実行"
echo " 対象: $BASE_URL"
echo " 開始: $(date)"
echo "============================================"

run_sh() {
    local script="$1" name="$2"
    echo ""
    echo "---- [curl] $name ----"
    bash "$SCRIPT_DIR/$script" || true
}

run_pw() {
    local spec="$1" name="$2"
    echo ""
    echo "---- [playwright] $name ----"
    ( cd "$PW_DIR" && BASE_URL="$BASE_URL" ATTACKER_CREDS="$ATTACKER_CREDS" \
        npx playwright test "tests/$spec" --reporter=list 2>&1 ) || true
}

# --- Playwright ---
run_pw "00_recon.spec.ts"    "偵察・情報収集"
run_pw "01_enum_users.spec.ts" "ユーザー列挙"

# --- curl ---
run_sh "02_bruteforce.sh"    "ブルートフォース"
run_sh "03_sqli.sh"          "SQLインジェクション"

# --- Playwright ---
run_pw "04_xss.spec.ts"      "XSS（反射型・格納型）"

# --- curl ---
run_sh "05_idor.sh"          "IDOR"
run_sh "06_lfi.sh"           "パストラバーサル/LFI"
run_sh "07_ssrf_cmdi.sh"     "SSRF + CMDi"
run_sh "08_file_upload.sh"   "ウェブシェルアップロード"
run_sh "09_mass_assign.sh"   "Mass Assignment"
run_sh "10_deserialize.sh"   "デシリアライゼーション"
run_sh "12_memory_shape.sh"  "CVE-2026-109618/109619 誘発試行"

# --- Playwright ---
run_pw "11_csrf.spec.ts"     "CSRF"
run_pw "12_redirect.spec.ts" "オープンリダイレクト"

echo ""
echo "============================================"
echo " 完了: $(date)"
echo " NRQLで確認: FROM AppEvent SELECT * SINCE 30 minutes ago"
echo "============================================"
