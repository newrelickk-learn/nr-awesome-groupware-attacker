#!/bin/bash
# ZAP Full Scan を繰り返し実行するラッパー。
# TARGET_URL 環境変数で対象を指定する。
# スキャン完了後 ZAP_INTERVAL_SECONDS 秒待って再実行する。

set -euo pipefail

TARGET_URL="${TARGET_URL:?TARGET_URL is required}"
ZAP_INTERVAL_SECONDS="${ZAP_INTERVAL_SECONDS:-180}"

while true; do
    safe_name="$(echo "$TARGET_URL" | sed 's|http://||; s|[^a-zA-Z0-9_-]|_|g')"
    report_path="/zap/wrk/report_${safe_name}_$(date +%Y%m%dT%H%M%S).html"

    echo "[$(date -Iseconds)] ZAP Full Scan 開始: $TARGET_URL"
    zap-full-scan.py \
        -t "$TARGET_URL" \
        -r "$report_path" \
        -m 2 \
        -I \
        -s \
        || true
    echo "[$(date -Iseconds)] ZAP Full Scan 完了: $TARGET_URL"

    echo "[$(date -Iseconds)] ${ZAP_INTERVAL_SECONDS}秒待機..."
    sleep "$ZAP_INTERVAL_SECONDS"
done
