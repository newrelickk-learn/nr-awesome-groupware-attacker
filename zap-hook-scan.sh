#!/bin/bash
# 認証済みZAPスキャン（hookアプローチ）
# zap-full-scan.py + --hook でログイン後のページを含めてスキャンする。
# hookがZAPコンテナ内からターゲットにログインしてCookieをreplacerに設定する。
# zap-scan-loop.sh から呼ばれることを想定しているが単独でも動作する。
#
# 環境変数:
#   TARGET_URL    スキャン対象URL（必須）
#   SCAN_EMAIL    ログインに使うメールアドレス（デフォルト: hanako.tanaka@...）
#   SCAN_PASSWORD ログインパスワード（デフォルト: qwerty）
#   REPORT_PATH   レポート出力先（デフォルト: /zap/wrk/report_auth_<timestamp>.html）
#   SCAN_MAX_MINS スキャン全体の上限時間（分）（デフォルト: 10）
#                 スパイダーに MAX/2、アクティブスキャンに MAX 分を割り当てる

set -euo pipefail

TARGET_URL="${TARGET_URL:?TARGET_URL is required}"
EMAIL="${SCAN_EMAIL:-hanako.tanaka@email.demo.nrkk.technology}"
PASSWORD="${SCAN_PASSWORD:-qwerty}"
SCAN_MAX_MINS="${SCAN_MAX_MINS:-10}"
SPIDER_MINS=$(( SCAN_MAX_MINS / 2 ))
TIMESTAMP=$(date +%Y%m%dT%H%M%S)
REPORT_PATH="${REPORT_PATH:-/zap/wrk/report_auth_${TIMESTAMP}.html}"

# hookスクリプトを /tmp に生成（/zap/wrk はzapユーザー所有でも書き込める）
HOOK_PATH="/tmp/zap_auth_hook_$$.py"
cat > "$HOOK_PATH" << HOOKEOF
import requests, re

def zap_started(zap, target):
    login_url = target.rstrip('/') + '/login'
    email    = '${EMAIL}'
    password = '${PASSWORD}'

    s = requests.Session()
    r = s.get(login_url, verify=False, timeout=10)
    token = re.search(r'name="_token" value="([^"]+)"', r.text)
    if not token:
        print('[hook] CSRFトークン取得失敗')
        return

    r2 = s.post(login_url, data={
        'email':    email,
        'password': password,
        '_token':   token.group(1),
    }, allow_redirects=False, timeout=10)

    print(f'[hook] ログイン結果: HTTP {r2.status_code}')
    if r2.status_code not in (301, 302):
        print('[hook] ログイン失敗 - 認証なしでスキャン続行')
        return

    all_cookies = s.cookies.get_dict()
    print(f'[hook] 取得Cookie: {list(all_cookies.keys())}')
    cookie_str = '; '.join([f'{k}={v}' for k, v in all_cookies.items()])

    zap.replacer.add_rule(
        description='auth-cookie',
        enabled=True,
        matchtype='REQ_HEADER',
        matchregex=False,
        matchstring='Cookie',
        replacement=cookie_str
    )
    print('[hook] Cookie replacer設定完了')
HOOKEOF

echo "[$(date -Iseconds)] 認証済みZAP Scan 開始: $TARGET_URL (上限: ${SCAN_MAX_MINS}分, スパイダー: ${SPIDER_MINS}分)"
zap-full-scan.py \
    -t "$TARGET_URL" \
    -r "$REPORT_PATH" \
    -m "$SPIDER_MINS" \
    -T "$SCAN_MAX_MINS" \
    -c /zap/wrk/rules.tsv \
    --hook "$HOOK_PATH" \
    -z "-config spider.maxDepth=10 -config ascan.maxScanDurationInMins=${SCAN_MAX_MINS}" \
    || true

rm -f "$HOOK_PATH"
echo "[$(date -Iseconds)] 認証済みZAP Scan 完了: $TARGET_URL -> $REPORT_PATH"
