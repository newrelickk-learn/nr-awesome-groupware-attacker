#!/bin/bash
# ZAP Full Scan を複数ターゲットに対して巡回実行するラッパー。
# TARGET_URLS 環境変数にスペース区切りで複数URLを指定する
# （後方互換のため TARGET_URL（単数）も受け付ける）。
# 1ターゲットのスキャンが終わるたびに ZAP_INTERVAL_SECONDS 秒待って次へ進む。

set -euo pipefail

TARGET_URLS="${TARGET_URLS:-${TARGET_URL:-}}"
: "${TARGET_URLS:?TARGET_URLS (or TARGET_URL) is required}"
ZAP_INTERVAL_SECONDS="${ZAP_INTERVAL_SECONDS:-180}"
SCAN_EMAIL="${SCAN_EMAIL:-hanako.tanaka@email.demo.nrkk.technology}"
SCAN_PASSWORD="${SCAN_PASSWORD:-qwerty}"
SCAN_MAX_MINS="${SCAN_MAX_MINS:-10}"

read -r -a TARGETS <<< "$TARGET_URLS"

wait_for_target() {
    local target_url="$1"
    local i=0
    until curl -sf --max-time 3 "$target_url" -o /dev/null 2>/dev/null; do
        i=$(( i + 1 ))
        if [ "$i" -ge 20 ]; then
            echo "[$(date -Iseconds)] WARNING: $target_url が60秒以内に応答しなかった。スキャンをスキップ。"
            return 1
        fi
        sleep 3
    done
    return 0
}

cleanup_zap() {
    pkill -f "zap.jar" 2>/dev/null || true
    rm -rf /home/zap/.ZAP/session 2>/dev/null || true
    sleep 3
}

run_unauthenticated_scan() {
    local target_url="$1"
    local safe_name report_path
    safe_name="$(echo "$target_url" | sed 's|http://||; s|[^a-zA-Z0-9_-]|_|g')"
    report_path="/zap/wrk/report_${safe_name}_$(date +%Y%m%dT%H%M%S).html"

    cleanup_zap
    wait_for_target "$target_url" || return

    echo "[$(date -Iseconds)] 未認証スキャン 開始: $target_url"
    zap-full-scan.py \
        -t "$target_url" \
        -r "$report_path" \
        -m 2 \
        -c /zap/wrk/rules.tsv \
        || true
    echo "[$(date -Iseconds)] 未認証スキャン 完了: $target_url"
}

run_authenticated_scan() {
    local target_url="$1"

    cleanup_zap
    wait_for_target "$target_url" || return

    TARGET_URL="$target_url" \
    SCAN_EMAIL="$SCAN_EMAIL" \
    SCAN_PASSWORD="$SCAN_PASSWORD" \
    SCAN_MAX_MINS="$SCAN_MAX_MINS" \
    bash /zap-hook-scan.sh
}

# 起動時にどのターゲットから始めるかをランダムにずらす（attackerのrun-loop.shと同じ考え方）
START_INDEX=$(( RANDOM % ${#TARGETS[@]} ))

# 認証済みスキャンを2ラウンドに1回実行する（未認証→認証済み→未認証→...）
round=0
i=$START_INDEX
while true; do
    if [ $(( round % 2 )) -eq 0 ]; then
        run_unauthenticated_scan "${TARGETS[$i]}"
    else
        run_authenticated_scan "${TARGETS[$i]}"
    fi

    i=$(( (i + 1) % ${#TARGETS[@]} ))
    # 全ターゲットを一周したらroundを進める
    if [ "$i" -eq "$START_INDEX" ]; then
        round=$(( round + 1 ))
    fi

    echo "[$(date -Iseconds)] ${ZAP_INTERVAL_SECONDS}秒待機..."
    sleep "$ZAP_INTERVAL_SECONDS"
done
