#!/bin/bash
# ZAP Full Scan を複数ターゲットに対して巡回実行するラッパー。
# TARGET_URLS 環境変数にスペース区切りで複数URLを指定する
# （後方互換のため TARGET_URL（単数）も受け付ける）。
# 1ターゲットのスキャンが終わるたびに ZAP_INTERVAL_SECONDS 秒待って次へ進む。

set -euo pipefail

TARGET_URLS="${TARGET_URLS:-${TARGET_URL:-}}"
: "${TARGET_URLS:?TARGET_URLS (or TARGET_URL) is required}"
ZAP_INTERVAL_SECONDS="${ZAP_INTERVAL_SECONDS:-180}"

read -r -a TARGETS <<< "$TARGET_URLS"

run_scan() {
    local target_url="$1"
    local safe_name report_path
    safe_name="$(echo "$target_url" | sed 's|http://||; s|[^a-zA-Z0-9_-]|_|g')"
    report_path="/zap/wrk/report_${safe_name}_$(date +%Y%m%dT%H%M%S).html"

    # 残留ZAPプロセスをクリーンアップしてからスキャン開始
    pkill -f "zap.jar" 2>/dev/null || true
    sleep 3

    echo "[$(date -Iseconds)] ZAP Full Scan 開始: $target_url"
    zap-full-scan.py \
        -t "$target_url" \
        -r "$report_path" \
        -m 2 \
        -I \
        -d \
        || true
    echo "[$(date -Iseconds)] ZAP Full Scan 完了: $target_url"
}

# 起動時にどのターゲットから始めるかをランダムにずらす（attackerのrun-loop.shと同じ考え方）
START_INDEX=$(( RANDOM % ${#TARGETS[@]} ))

i=$START_INDEX
while true; do
    run_scan "${TARGETS[$i]}"
    i=$(( (i + 1) % ${#TARGETS[@]} ))

    echo "[$(date -Iseconds)] ${ZAP_INTERVAL_SECONDS}秒待機..."
    sleep "$ZAP_INTERVAL_SECONDS"
done
