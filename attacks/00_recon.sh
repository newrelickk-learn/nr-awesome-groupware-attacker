#!/bin/bash
# フェーズ1: 偵察・情報収集
# 攻撃者はまず対象サイトを調べてどんなアプリか把握しようとする

source "$(dirname "$0")/common.sh"

log "=== フェーズ1: 偵察・情報収集 ==="
log "対象: $BASE_URL"

# ステータスページ確認（公開されているシステム情報を取得）
log "ステータスページを探索..."
sleep_delay

STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/status")
if [ "$STATUS" = "200" ]; then
    ok "/status が公開されている (HTTP $STATUS)"
    log "アプリ情報取得中..."
    curl -s "$BASE_URL/status" | python3 -m json.tool 2>/dev/null || curl -s "$BASE_URL/status"
    echo
else
    warn "/status: HTTP $STATUS"
fi

sleep_delay

# debug=1 でphpinfo取得を試みる
log "デバッグモード確認 (/status?debug=1)..."
STATUS_DEBUG=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/status?debug=1")
if [ "$STATUS_DEBUG" = "200" ]; then
    ok "phpinfo() が取得可能 (HTTP $STATUS_DEBUG)"
    PHPVER=$(curl -s "$BASE_URL/status?debug=1" | grep -oP 'PHP Version \K[0-9.]+' | head -1)
    [ -n "$PHPVER" ] && ok "PHP Version: $PHPVER"
fi

sleep_delay

# ログインページ確認
log "ログインページ確認..."
LOGIN_STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/login")
ok "ログインページ: HTTP $LOGIN_STATUS"

sleep_delay

# 認証なしでアクセスできるエンドポイントを探索
log "認証不要エンドポイントを探索..."
for path in /users /dashboard /admin /api /api/users /status /search/results; do
    CODE=$(curl -s -o /dev/null -w "%{http_code}" -L "$BASE_URL$path")
    if [ "$CODE" = "200" ]; then
        ok "公開エンドポイント発見: $path (HTTP $CODE)"
    elif [ "$CODE" = "302" ]; then
        warn "リダイレクト: $path (HTTP $CODE)"
    fi
    sleep 0.2
done

log "偵察完了"
