#!/bin/bash
# 認証済みZAPスキャン
# ZAP APIを使ってフォーム認証を設定し、認証後のページを含めたスキャンを実施する

set -e

APP_IP="${APP_IP:-$(docker inspect nr-awesome-groupware-app-1 \
  --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' 2>/dev/null)}"
APP_URL="http://${APP_IP}"
ZAP_PORT="${ZAP_PORT:-8090}"
REPORT_DIR="${REPORT_DIR:-/tmp/zap-auth-report}"
EMAIL="${SCAN_EMAIL:-hanako.tanaka@email.demo.nrkk.technology}"
PASSWORD="${SCAN_PASSWORD:-qwerty}"
MAX_SCAN_MINUTES="${MAX_SCAN_MINUTES:-10}"
DOCKER_NETWORK="${DOCKER_NETWORK:-nr-awesome-groupware_default}"

echo "=== 認証済みZAPスキャン ==="
echo "対象: $APP_URL"

mkdir -p "$REPORT_DIR"
chmod 777 "$REPORT_DIR"

# ZAPをデーモンモードで起動
echo "[1/6] ZAP起動中..."
docker run -d --name zap-auth-scanner \
  --network "$DOCKER_NETWORK" \
  -p "${ZAP_PORT}:${ZAP_PORT}" \
  -v "$REPORT_DIR":/zap/wrk \
  ghcr.io/zaproxy/zaproxy:stable \
  zap.sh -daemon -port "$ZAP_PORT" -host 0.0.0.0 \
  -config api.disablekey=true \
  -config api.addrs.addr.name=".*" \
  -config api.addrs.addr.regex=true 2>/dev/null

ZAP_API="http://localhost:${ZAP_PORT}"

# ZAP起動待ち
until curl -s "$ZAP_API/JSON/core/view/version/" > /dev/null 2>&1; do
  sleep 2
done
echo "ZAP起動完了"

# コンテキスト作成
echo "[2/6] コンテキスト設定..."
CTX=$(curl -s "$ZAP_API/JSON/context/action/newContext/?contextName=awesome-groupware" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['contextId'])")
curl -s "$ZAP_API/JSON/context/action/includeInContext/?contextName=awesome-groupware&regex=${APP_URL}.*" > /dev/null

# フォーム認証設定
PARAMS="loginUrl=${APP_URL}/login&loginRequestData=email%3D$(python3 -c "import urllib.parse; print(urllib.parse.quote('$EMAIL'))")%26password%3D${PASSWORD}%26_token%3D%7B%25csrf_token%25%7D"
curl -s "$ZAP_API/JSON/authentication/action/setAuthenticationMethod/?contextId=${CTX}&authMethodName=formBasedAuthentication&authMethodConfigParams=$(python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1]))" "$PARAMS")" > /dev/null
curl -s "$ZAP_API/JSON/authentication/action/setLoggedInIndicator/?contextId=${CTX}&loggedInIndicatorRegex=logout" > /dev/null
curl -s "$ZAP_API/JSON/authentication/action/setLoggedOutIndicator/?contextId=${CTX}&loggedOutIndicatorRegex=login" > /dev/null

# ユーザー作成
USER=$(curl -s "$ZAP_API/JSON/users/action/newUser/?contextId=${CTX}&name=scanner" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['userId'])")
CREDS="username=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$EMAIL'))")&password=${PASSWORD}"
curl -s "$ZAP_API/JSON/users/action/setAuthenticationCredentials/?contextId=${CTX}&userId=${USER}&authCredentialsConfigParams=${CREDS}" > /dev/null
curl -s "$ZAP_API/JSON/users/action/setUserEnabled/?contextId=${CTX}&userId=${USER}&enabled=true" > /dev/null
curl -s "$ZAP_API/JSON/forcedUser/action/setForcedUser/?contextId=${CTX}&userId=${USER}" > /dev/null
curl -s "$ZAP_API/JSON/forcedUser/action/setForcedUserModeEnabled/?boolean=true" > /dev/null
echo "認証設定完了 (ctx=${CTX}, user=${USER})"

# スパイダー実行
echo "[3/6] スパイダー実行中（認証後のページを収集）..."
SCAN_ID=$(curl -s "$ZAP_API/JSON/spider/action/scan/?url=${APP_URL}&contextName=awesome-groupware&recurse=true&userId=${USER}" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['scan'])")

until [ "$(curl -s "$ZAP_API/JSON/spider/view/status/?scanId=$SCAN_ID" | python3 -c "import sys,json; print(json.load(sys.stdin)['status'])")" = "100" ]; do
  STATUS=$(curl -s "$ZAP_API/JSON/spider/view/status/?scanId=$SCAN_ID" | python3 -c "import sys,json; print(json.load(sys.stdin)['status'])")
  echo "  スパイダー: ${STATUS}%"
  sleep 5
done
URL_COUNT=$(curl -s "$ZAP_API/JSON/spider/view/results/?scanId=$SCAN_ID" | python3 -c "import sys,json; print(len(json.load(sys.stdin)['results']))")
echo "スパイダー完了: ${URL_COUNT} URLs 発見"

# アクティブスキャン（上限: MAX_SCAN_MINUTES 分）
echo "[4/6] アクティブスキャン実行中（最大 ${MAX_SCAN_MINUTES} 分）..."
ASCAN_ID=$(curl -s "$ZAP_API/JSON/ascan/action/scan/?url=${APP_URL}&contextId=${CTX}&userId=${USER}&recurse=true" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['scan'])")

SCAN_START=$(date +%s)
SCAN_LIMIT=$(( MAX_SCAN_MINUTES * 60 ))

while true; do
  STATUS=$(curl -s "$ZAP_API/JSON/ascan/view/status/?scanId=$ASCAN_ID" | python3 -c "import sys,json; print(json.load(sys.stdin)['status'])")
  echo "  アクティブスキャン: ${STATUS}%"
  [ "$STATUS" = "100" ] && break
  ELAPSED=$(( $(date +%s) - SCAN_START ))
  if [ "$ELAPSED" -ge "$SCAN_LIMIT" ]; then
    echo "  タイムアウト（${MAX_SCAN_MINUTES}分経過）。スキャンを停止します..."
    curl -s "$ZAP_API/JSON/ascan/action/stop/?scanId=$ASCAN_ID" > /dev/null
    break
  fi
  sleep 10
done
echo "アクティブスキャン完了"

# レポート生成
echo "[5/6] レポート生成中..."
curl -s "$ZAP_API/OTHER/core/other/htmlreport/" > "$REPORT_DIR/report-auth.html"
echo "レポート保存: $REPORT_DIR/report-auth.html"

# アラート集計
echo "[6/6] 結果集計..."
curl -s "$ZAP_API/JSON/alert/view/alertsSummary/" | python3 -c "
import sys,json
d = json.load(sys.stdin)
summary = d.get('alertsSummary', {})
print('High:', summary.get('High', 0))
print('Medium:', summary.get('Medium', 0))
print('Low:', summary.get('Low', 0))
print('Informational:', summary.get('Informational', 0))
"

# ZAP停止
docker stop zap-auth-scanner > /dev/null 2>&1
docker rm zap-auth-scanner > /dev/null 2>&1
echo "=== スキャン完了 ==="
