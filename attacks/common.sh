#!/bin/bash
# 共通設定・ヘルパー関数

BASE_URL="${BASE_URL:-http://localhost:8080}"
COOKIE_JAR="/tmp/attacker_cookies.txt"
DELAY="${DELAY:-0.5}"  # リクエスト間の待機秒数

# ログ出力
log()  { echo -e "\033[0;36m[*] $*\033[0m"; }
ok()   { echo -e "\033[0;32m[+] $*\033[0m"; }
warn() { echo -e "\033[0;33m[!] $*\033[0m"; }
err()  { echo -e "\033[0;31m[-] $*\033[0m"; }

# ログインしてセッションクッキーを取得
# 引数: email password
login() {
    local email="$1"
    local password="$2"

    local csrf
    csrf=$(curl -s -c "$COOKIE_JAR" -b "$COOKIE_JAR" "$BASE_URL/login" \
        | grep -oP 'name="_token" value="\K[^"]+' | head -1)

    local status
    status=$(curl -s -o /dev/null -w "%{http_code}" \
        -c "$COOKIE_JAR" -b "$COOKIE_JAR" \
        -X POST "$BASE_URL/login" \
        -d "email=${email}&password=${password}&_token=${csrf}" \
        -L)

    echo "$status"
}

# 認証済みGETリクエスト
get() {
    curl -s -c "$COOKIE_JAR" -b "$COOKIE_JAR" "$BASE_URL$1"
}

# 認証済みPOSTリクエスト（CSRFトークン自動取得）
post() {
    local url="$1"
    shift
    curl -s -c "$COOKIE_JAR" -b "$COOKIE_JAR" \
        -X POST "$BASE_URL$url" "$@"
}

# CSRFトークン取得
get_csrf() {
    local page="$1"
    curl -s -c "$COOKIE_JAR" -b "$COOKIE_JAR" "$BASE_URL$page" \
        | grep -oP 'name="_token" value="\K[^"]+' | head -1
}

sleep_delay() {
    sleep "$DELAY"
}
