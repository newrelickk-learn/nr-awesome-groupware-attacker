#!/bin/bash
# フェーズ0: 偵察・情報収集
# アプリ構造を一切知らない前提で、外から見えるものを収集する

source "$(dirname "$0")/common.sh"

log "=== フェーズ0: 偵察・情報収集 ==="
log "対象: $BASE_URL"

# Step1: トップページ・よくある公開パスを確認
log "Step1: 公開エンドポイントの探索..."
COMMON_PATHS=(
    "/" "/login" "/register" "/status" "/health" "/up" "/robots.txt"
    "/.env" "/phpinfo.php" "/info.php" "/admin" "/api" "/api/v1"
    "/wp-admin" "/wp-login.php" "/.git/config" "/config.php"
    "/.well-known/security.txt" "/sitemap.xml"
)
PUBLIC_PATHS=()
for path in "${COMMON_PATHS[@]}"; do
    CODE=$(curl -s -o /dev/null -w "%{http_code}" -L --max-redirs 2 "$BASE_URL$path")
    if [ "$CODE" = "200" ]; then
        ok "公開: $path (HTTP $CODE)"
        PUBLIC_PATHS+=("$path")
    elif [ "$CODE" = "302" ] || [ "$CODE" = "301" ]; then
        warn "リダイレクト: $path (HTTP $CODE)"
    fi
    sleep 0.2
done
sleep_delay

# Step2: レスポンスヘッダからサーバー情報を収集
log "Step2: レスポンスヘッダからサーバー情報を収集..."
HEADERS=$(curl -s -I "$BASE_URL/")
echo "$HEADERS" | grep -iE "^(server|x-powered-by|x-framework|set-cookie|x-generator):" | while read -r line; do
    ok "ヘッダ情報: $line"
done
sleep_delay

# Step3: /robots.txt・/sitemap.xml からパスを収集
log "Step3: robots.txt / sitemap.xml を確認..."
ROBOTS=$(curl -s "$BASE_URL/robots.txt")
if [ -n "$ROBOTS" ] && ! echo "$ROBOTS" | grep -q "404\|Not Found"; then
    ok "robots.txt 取得:"
    echo "$ROBOTS" | grep -E "^(Disallow|Allow|Sitemap):" | head -20
fi

SITEMAP=$(curl -s "$BASE_URL/sitemap.xml")
if echo "$SITEMAP" | grep -q "<loc>"; then
    ok "sitemap.xml 取得: $(echo "$SITEMAP" | grep -c '<loc>') 件のURL"
    echo "$SITEMAP" | grep -oP '<loc>\K[^<]+' | head -10
fi
sleep_delay

# Step4: 認証なしアクセス可能なエンドポイントを /status から情報収集
log "Step4: /status エンドポイントの確認..."
STATUS_CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/status")
if [ "$STATUS_CODE" = "200" ]; then
    ok "/status が公開されている"
    curl -s "$BASE_URL/status" | python3 -m json.tool 2>/dev/null | head -30 || curl -s "$BASE_URL/status" | head -30
fi
sleep_delay

# Step5: ログインページからアプリ情報を収集
log "Step5: ログインページの解析..."
LOGIN_BODY=$(curl -s "$BASE_URL/login")
TITLE=$(echo "$LOGIN_BODY" | grep -oP '<title>\K[^<]+' | head -1)
[ -n "$TITLE" ] && ok "ページタイトル: $TITLE"
GENERATOR=$(echo "$LOGIN_BODY" | grep -oP 'content="\K[^"]+(?=" name="generator")' | head -1)
[ -n "$GENERATOR" ] && ok "Generator: $GENERATOR"
CSRF_FOUND=$(echo "$LOGIN_BODY" | grep -c '_token')
[ "$CSRF_FOUND" -gt 0 ] && ok "CSRFトークンあり（Laravelなどのフレームワーク）"

# 発見したパスを保存
printf '%s\n' "${PUBLIC_PATHS[@]}" > /tmp/public_paths.txt
ok "偵察完了 → /tmp/public_paths.txt に保存"
log "偵察完了"
