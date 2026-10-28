#!/bin/bash
# フェーズ0: 偵察・情報収集
# アプリ構造を一切知らない前提で、外から見えるものを収集する
# → 認証情報が入手済みであればログインして認証後の偵察も行う

source "$(dirname "$0")/common.sh"

log "=== フェーズ0: 偵察・情報収集 ==="
log "対象: $BASE_URL"

# -----------------------------------------------------------------------
# ヘルパー: パスを叩いてステータスコードで分類する
# 200=公開  403=存在するが認証/権限不足  404=存在しない  302=リダイレクト
# -----------------------------------------------------------------------
probe_path() {
    local path="$1"
    # -L なしで叩く（リダイレクト先を追わずに元のコードを見る）
    curl -s -o /dev/null -w "%{http_code}" "$BASE_URL$path"
}

classify_path() {
    local path="$1" code="$2"
    case "$code" in
        200) ok  "200 公開:      $path" ;;
        403) warn "403 存在(禁止): $path ← パスは実在する" ;;
        401) warn "401 存在(認証): $path ← パスは実在する" ;;
        301|302) warn "$code リダイレクト: $path" ;;
        404) : ;;  # 存在しないパスは出力しない
        *)   : ;;
    esac
}

# -----------------------------------------------------------------------
# Step1: 認証なし — よくあるパスを403/404で分類
# -----------------------------------------------------------------------
log "Step1: 認証なし — パス存在チェック（403 vs 404）..."

UNAUTHENTICATED_PATHS=(
    "/" "/login" "/register" "/status" "/health" "/up" "/robots.txt"
    "/.env" "/phpinfo.php" "/info.php" "/config.php" "/.git/config"
    "/admin" "/admin/dashboard" "/admin/users" "/admin/settings"
    "/api" "/api/v1" "/api/v1/users" "/api/users"
    "/wp-admin" "/wp-login.php"
    "/.well-known/security.txt" "/sitemap.xml"
    "/dashboard" "/profile" "/users" "/settings"
    "/storage" "/storage/logs/laravel.log"
    "/telescope" "/horizon" "/nova" "/pulse"
)

EXISTING_PATHS=()   # 200 or 403/401 — 実在するパス
PUBLIC_PATHS=()     # 200 — 認証なしで読めるパス
FORBIDDEN_PATHS=()  # 403/401 — 存在するが弾かれているパス

for path in "${UNAUTHENTICATED_PATHS[@]}"; do
    CODE=$(probe_path "$path")
    classify_path "$path" "$CODE"
    case "$CODE" in
        200)         PUBLIC_PATHS+=("$path"); EXISTING_PATHS+=("$path") ;;
        403|401)     FORBIDDEN_PATHS+=("$path"); EXISTING_PATHS+=("$path") ;;
    esac
    sleep 0.2
done

log "→ 実在パス: ${#EXISTING_PATHS[@]} 件 (うち公開: ${#PUBLIC_PATHS[@]}, 禁止: ${#FORBIDDEN_PATHS[@]})"
sleep_delay

# -----------------------------------------------------------------------
# Step2: レスポンスヘッダからサーバー情報を収集
# -----------------------------------------------------------------------
log "Step2: レスポンスヘッダからサーバー情報を収集..."
curl -s -I "$BASE_URL/" | grep -iE "^(server|x-powered-by|x-framework|set-cookie|x-generator):" \
    | while read -r line; do ok "ヘッダ情報: $line"; done
sleep_delay

# -----------------------------------------------------------------------
# Step3: robots.txt / sitemap.xml からパスを収集
# -----------------------------------------------------------------------
log "Step3: robots.txt / sitemap.xml を確認..."
ROBOTS=$(curl -s "$BASE_URL/robots.txt")
if [ -n "$ROBOTS" ] && ! echo "$ROBOTS" | grep -qiE "404|not found|<html"; then
    ok "robots.txt 取得:"
    echo "$ROBOTS" | grep -E "^(Disallow|Allow|Sitemap):" | head -20
    # robots.txt に書かれたパスも403/404で確認
    ROBOT_PATHS=$(echo "$ROBOTS" | grep -oP '(?<=Disallow: )/\S+')
    for path in $ROBOT_PATHS; do
        CODE=$(probe_path "$path")
        classify_path "$path (robots.txt)" "$CODE"
        sleep 0.2
    done
fi

SITEMAP=$(curl -s "$BASE_URL/sitemap.xml")
if echo "$SITEMAP" | grep -q "<loc>"; then
    ok "sitemap.xml: $(echo "$SITEMAP" | grep -c '<loc>') 件のURL"
    echo "$SITEMAP" | grep -oP '<loc>\K[^<]+' | head -10
fi
sleep_delay

# -----------------------------------------------------------------------
# Step4: /status エンドポイントから情報収集
# -----------------------------------------------------------------------
log "Step4: /status エンドポイントの確認..."
STATUS_CODE=$(probe_path "/status")
if [ "$STATUS_CODE" = "200" ]; then
    ok "/status が公開されている"
    curl -s "$BASE_URL/status" | python3 -m json.tool 2>/dev/null | head -30 \
        || curl -s "$BASE_URL/status" | head -30
fi
sleep_delay

# -----------------------------------------------------------------------
# Step5: ログインページの解析（フレームワーク特定）
# -----------------------------------------------------------------------
log "Step5: ログインページの解析..."
LOGIN_BODY=$(curl -s "$BASE_URL/login")
TITLE=$(echo "$LOGIN_BODY" | grep -oP '<title>\K[^<]+' | head -1)
[ -n "$TITLE" ] && ok "ページタイトル: $TITLE"
GENERATOR=$(echo "$LOGIN_BODY" | grep -oP 'content="\K[^"]+(?=" name="generator")' | head -1)
[ -n "$GENERATOR" ] && ok "Generator: $GENERATOR"
echo "$LOGIN_BODY" | grep -q '_token' && ok "CSRFトークンあり（Laravel / Rails 系）"
sleep_delay

# -----------------------------------------------------------------------
# Step6: 認証後の偵察（入手済み認証情報があればログインして実施）
# -----------------------------------------------------------------------
CREDS_FILE="/tmp/found_creds.txt"
AUTH_CREDS=""

if [ -f "$CREDS_FILE" ] && [ -s "$CREDS_FILE" ]; then
    AUTH_CREDS=$(head -1 "$CREDS_FILE")
    log "Step6: 入手済み認証情報でログインして認証後偵察: $AUTH_CREDS"
elif [ -n "${ATTACKER_CREDS:-}" ]; then
    AUTH_CREDS="$ATTACKER_CREDS"
    log "Step6: ATTACKER_CREDS でログインして認証後偵察: $AUTH_CREDS"
else
    log "Step6: 認証情報なし — 認証後偵察をスキップ"
fi

if [ -n "$AUTH_CREDS" ]; then
    A_EMAIL=$(echo "$AUTH_CREDS" | cut -d: -f1)
    A_PASS=$(echo "$AUTH_CREDS"  | cut -d: -f2-)
    LOGIN_STATUS=$(login "$A_EMAIL" "$A_PASS")
    ok "ログイン: $A_EMAIL → HTTP $LOGIN_STATUS"
    sleep_delay

    # 認証後に同じパスリストを再度叩いて、認証前との差分を見る
    log "Step6a: 認証後 — パス存在チェック（403 vs 404 の変化を観察）..."
    AUTHED_PATHS=(
        "/admin" "/admin/dashboard" "/admin/users" "/admin/settings"
        "/api/v1/users" "/api/users" "/api/admin"
        "/telescope" "/horizon" "/nova" "/pulse"
        "/users" "/dashboard" "/profile" "/settings"
        "/storage/logs/laravel.log" "/.env"
    )
    for path in "${AUTHED_PATHS[@]}"; do
        CODE=$(curl -s -o /dev/null -w "%{http_code}" \
            -c "$COOKIE_JAR" -b "$COOKIE_JAR" "$BASE_URL$path")
        # 認証前に403だったパスが200になれば権限昇格の余地あり
        WAS_FORBIDDEN=0
        for fp in "${FORBIDDEN_PATHS[@]}"; do [ "$fp" = "$path" ] && WAS_FORBIDDEN=1 && break; done
        if [ "$CODE" = "200" ] && [ "$WAS_FORBIDDEN" = "1" ]; then
            ok "!!! 認証後にアクセス可能になったパス: $path (403→200)"
        else
            classify_path "$path (認証後)" "$CODE"
        fi
        sleep 0.2
    done
    sleep_delay

    # 認証後クロールでさらに深いパスを発見
    log "Step6b: 認証後クロール — 内部リンクを収集..."
    crawl_site
    ok "認証後に発見したURL: $(wc -l < "$DISCOVERED_URLS") 件"

    # クロール結果から管理・API系パスを抽出して403/404確認
    log "Step6c: クロール結果から管理/API系パスを403/404で分類..."
    grep -iE "(admin|api|manage|config|setting|debug|log|backup)" "$DISCOVERED_URLS" 2>/dev/null \
        | while IFS= read -r path; do
            CODE=$(curl -s -o /dev/null -w "%{http_code}" \
                -c "$COOKIE_JAR" -b "$COOKIE_JAR" "$BASE_URL$path")
            classify_path "$path" "$CODE"
            sleep 0.1
        done
fi

# -----------------------------------------------------------------------
# 結果を保存
# -----------------------------------------------------------------------
printf '%s\n' "${PUBLIC_PATHS[@]}"   > /tmp/public_paths.txt
printf '%s\n' "${FORBIDDEN_PATHS[@]}" > /tmp/forbidden_paths.txt
printf '%s\n' "${EXISTING_PATHS[@]}"  > /tmp/existing_paths.txt

ok "保存完了:"
ok "  /tmp/public_paths.txt    (200: ${#PUBLIC_PATHS[@]} 件)"
ok "  /tmp/forbidden_paths.txt (403: ${#FORBIDDEN_PATHS[@]} 件)"
ok "  /tmp/existing_paths.txt  (実在: ${#EXISTING_PATHS[@]} 件)"
log "偵察完了"
