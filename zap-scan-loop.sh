#!/bin/bash
# ZAP Full Scan を3サービスに対して巡回実行する。
# 1サービスあたり ZAP_INTERVAL_MINUTES 分間隔（デフォルト3分）。

set -euo pipefail

ZAP_INTERVAL_SEC=$(( ${ZAP_INTERVAL_MINUTES:-3} * 60 ))

TARGETS=(
    "http://awesome-groupware"
    "http://awesome-groupware-ext-lv1"
    "http://awesome-groupware-ext-lv2"
)

run_zap_scan() {
    local target="$1"
    local safe_name
    safe_name="$(echo "$target" | sed 's|http://||; s|[^a-zA-Z0-9_-]|_|g')"
    local report_path="/zap/wrk/report_${safe_name}_$(date +%Y%m%dT%H%M%S).html"

    echo "[$(date -Iseconds)] ZAP Full Scan 開始: $target"
    zap-full-scan.py \
        -t "$target" \
        -r "$report_path" \
        -m 2 \
        -I \
        -s \
        || true
    echo "[$(date -Iseconds)] ZAP Full Scan 完了: $target (レポート: $report_path)"
}

START_INDEX=$(( RANDOM % ${#TARGETS[@]} ))

i=$START_INDEX
while true; do
    run_zap_scan "${TARGETS[$i]}"
    i=$(( (i + 1) % ${#TARGETS[@]} ))
    sleep "$ZAP_INTERVAL_SEC"
done
