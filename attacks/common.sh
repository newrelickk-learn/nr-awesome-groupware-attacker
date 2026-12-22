#!/bin/bash
# 共通設定・ヘルパー関数

BASE_URL="${BASE_URL:-http://localhost:8080}"
COOKIE_JAR="/tmp/attacker_cookies.txt"
DELAY="${DELAY:-0.5}"
DISCOVERED_URLS="/tmp/discovered_urls.txt"
DISCOVERED_FORMS="/tmp/discovered_forms.txt"

log()  { echo -e "\033[0;36m[*] $*\033[0m"; }
ok()   { echo -e "\033[0;32m[+] $*\033[0m"; }
warn() { echo -e "\033[0;33m[!] $*\033[0m"; }
err()  { echo -e "\033[0;31m[-] $*\033[0m"; }

login() {
    local email="$1" password="$2"
    local csrf
    csrf=$(curl -s -c "$COOKIE_JAR" -b "$COOKIE_JAR" "$BASE_URL/login" \
        | grep -oP 'name="_token" value="\K[^"]+' | head -1)
    # -X POST を明示すると、-L のリダイレクト追従時もcurlがメソッドをPOSTのまま
    # 変えず、GET専用の/dashboardへPOSTして405になる（呼び出し側の戻り値チェックを
    # 壊す）。-d だけでPOSTを指定し、リダイレクト先ではGETに戻させる。
    curl -s -o /dev/null -w "%{http_code}" \
        -c "$COOKIE_JAR" -b "$COOKIE_JAR" \
        "$BASE_URL/login" \
        -d "email=${email}&password=${password}&_token=${csrf}" \
        -L
}

get() {
    curl -s -c "$COOKIE_JAR" -b "$COOKIE_JAR" "$BASE_URL$1"
}

get_csrf() {
    curl -s -c "$COOKIE_JAR" -b "$COOKIE_JAR" "$BASE_URL$1" \
        | grep -oP 'name="_token" value="\K[^"]+' | head -1
}

sleep_delay() { sleep "$DELAY"; }

# APP_URLが設定されているため <form action="..."> は "http://host/path" のような
# 絶対URLでレンダリングされる。action="\K/[^"]+" のような「/で始まる」前提の正規表現は
# 一致しないため、スキーム+ホスト部分を取り除いてパスだけにする。
strip_origin() {
    sed -E 's#^https?://[^/]+##'
}

# HTML本文(stdin)の <form> をそれぞれ正しくパースして1行1フォームで出力する。
# 出力形式(0x1F区切り): action<0x1F>method<0x1F>has_file(0/1)<0x1F>file_field<0x1F>全フィールド名(カンマ区切り)
# 呼び出し側は `IFS=$'\x1f' read -r ...` で読むこと（PARSE_FORMS_IFS変数を使ってもよい）。
#
# 区切り文字にタブや空白を使うと、bashの`read`はIFSに設定した文字が
# 空白類（tab/space/newline）の場合、連続する区切りを1つに畳んでしまう
# （IFS=$'\t'と明示していても関係ない）。file_fieldが空文字になるケースが
# 頻出するため、空白扱いされない0x1F(Unit Separator)を区切りに使う。
#
# 1ページに複数の<form>がある（ナビのログアウトフォーム等）ため、
# grep -oP 'action="\K...' を単純に head -1 すると関係ないフォームの
# action を拾ってしまう。Pythonの html.parser でフォーム単位に正しく分離する。
#
# 注意: `python3 - <<EOF` はヒアドキュメントがスクリプト自身の標準入力になって
# しまい、パイプで渡したHTML本文が読めなくなる（stdinの奪い合い）。
# スクリプトは一時ファイルに書き出し、`python3 file.py` で実行して
# 本物のstdin(パイプ入力)をスクリプト側に残す。
PARSE_FORMS_IFS=$'\x1f'
_PARSE_FORMS_PY="/tmp/.attacker_parse_forms.py"
cat > "$_PARSE_FORMS_PY" <<'PYEOF'
import sys
from html.parser import HTMLParser

class FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.cur = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'form':
            self.cur = {
                'action': a.get('action', ''),
                'method': (a.get('method') or 'GET').upper(),
                'file_field': '',
                'fields': [],
            }
        elif self.cur is not None and tag in ('input', 'textarea', 'select'):
            name = a.get('name')
            if name:
                self.cur['fields'].append(name)
            if tag == 'input' and a.get('type') == 'file' and name:
                self.cur['file_field'] = name

    def handle_endtag(self, tag):
        if tag == 'form' and self.cur is not None:
            self.forms.append(self.cur)
            self.cur = None

p = FormParser()
p.feed(sys.stdin.read())
# フォーム途中でストリームが終わっても拾っておく
if p.cur is not None:
    p.forms.append(p.cur)

SEP = '\x1f'
for f in p.forms:
    has_file = '1' if f['file_field'] else '0'
    print(SEP.join([
        f['action'], f['method'], has_file, f['file_field'], ','.join(f['fields'])
    ]))
PYEOF

parse_forms() {
    python3 "$_PARSE_FORMS_PY"
}

# ログイン後にサイト内リンクをクロールしてURLリストを構築する。
# 結果は $DISCOVERED_URLS に保存される（重複排除済みパス一覧）。
crawl_site() {
    log "サイトクロール開始（内部リンクを収集）..."
    local seeds=("/dashboard" "/")
    local visited=()
    local queue=("${seeds[@]}")
    > "$DISCOVERED_URLS"

    while [ ${#queue[@]} -gt 0 ]; do
        local path="${queue[0]}"
        queue=("${queue[@]:1}")

        # 既訪問はスキップ
        local already=0
        for v in "${visited[@]:-}"; do [ "$v" = "$path" ] && already=1 && break; done
        [ "$already" = "1" ] && continue
        visited+=("$path")

        local body
        body=$(curl -s -c "$COOKIE_JAR" -b "$COOKIE_JAR" \
            -o /dev/null -w "" "$BASE_URL$path" 2>/dev/null; \
               curl -s -c "$COOKIE_JAR" -b "$COOKIE_JAR" "$BASE_URL$path" 2>/dev/null)

        # href からパスを抽出（同一オリジンの絶対URLも拾ってパスに正規化。外部ドメインは除外）
        local links
        links=$(echo "$body" | grep -oP "href=\"\K(${BASE_URL})?/[^\"?#]+" | strip_origin | sort -u)
        for link in $links; do
            # 同一ドメインのパスのみ、静的アセットを除外
            echo "$link" | grep -qE '\.(css|js|png|jpg|gif|ico|woff|svg)$' && continue
            echo "$link" >> "$DISCOVERED_URLS"
            local seen=0
            for v in "${visited[@]:-}"; do [ "$v" = "$link" ] && seen=1 && break; done
            [ "$seen" = "0" ] && queue+=("$link")
        done

        # action からフォームエンドポイントを抽出（フォーム単位でパース、絶対URLはパスに正規化）
        # parse_forms の区切りは0x1F（タブ/空白はbashのreadで畳まれるため）。cut -f1はタブ前提なので使えない。
        echo "$body" | parse_forms | cut -d "$PARSE_FORMS_IFS" -f1 | strip_origin >> "$DISCOVERED_FORMS" 2>/dev/null || true

        sleep 0.2
        # 深くなりすぎないよう上限
        [ "${#visited[@]}" -ge 60 ] && break
    done

    sort -u "$DISCOVERED_URLS" -o "$DISCOVERED_URLS"
    sort -u "$DISCOVERED_FORMS" -o "$DISCOVERED_FORMS" 2>/dev/null || true
    ok "クロール完了: $(wc -l < "$DISCOVERED_URLS") 件のURLを発見"
}

# クロール済みURLから特定パターンにマッチするパスを返す
# 使い方: find_urls_matching "pattern"
find_urls_matching() {
    local pattern="$1"
    grep -E "$pattern" "$DISCOVERED_URLS" 2>/dev/null || true
}

# クロール済みフォームから特定パターンにマッチするパスを返す
find_forms_matching() {
    local pattern="$1"
    grep -E "$pattern" "$DISCOVERED_FORMS" 2>/dev/null || true
}

# クロール済みURLから ?q= や ?search= などのクエリパラメータを持つページを探す
find_search_endpoints() {
    if [ ! -f "$DISCOVERED_URLS" ]; then return; fi
    # フォームのactionから検索っぽいものを探す
    grep -E "(search|query|q=|find|lookup)" "$DISCOVERED_FORMS" 2>/dev/null || true
    # URLから検索っぽいものを探す
    grep -E "(search|query|find)" "$DISCOVERED_URLS" 2>/dev/null || true
}
