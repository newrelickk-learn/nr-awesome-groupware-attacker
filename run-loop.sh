#!/bin/bash
# 攻撃シナリオを3サービスに対して巡回実行する。
# 1サービスあたり INTERVAL_MINUTES 分間隔（デフォルト60分）。
# 3サービスで合計3時間サイクル。

set -euo pipefail

INTERVAL_SEC=$(( ${INTERVAL_MINUTES:-60} * 60 ))

TARGETS=(
    "http://awesome-groupware:8080"
    "http://awesome-groupware-ext-lv1:8080"
    "http://awesome-groupware-ext-lv2:8080"
)

run_attack() {
    local target="$1"
    echo "[$(date -Iseconds)] 攻撃開始: $target"
    BASE_URL="$target" bash /app/attacks/run_all.sh || true
    echo "[$(date -Iseconds)] 攻撃完了: $target"
}

# 起動時にどのサービスから始めるかをランダムにずらす（全コンテナが同時に動くのを避ける）
START_INDEX=$(( RANDOM % ${#TARGETS[@]} ))

i=$START_INDEX
while true; do
    run_attack "${TARGETS[$i]}"
    i=$(( (i + 1) % ${#TARGETS[@]} ))
    sleep "$INTERVAL_SEC"
done
