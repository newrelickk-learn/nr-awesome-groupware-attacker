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
    curl -s -o /dev/null -w "%{http_code}" \
        -c "$COOKIE_JAR" -b "$COOKIE_JAR" \
        -X POST "$BASE_URL/login" \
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

        # action からフォームエンドポイントを抽出（絶対URLはパスに正規化）
        echo "$body" | grep -oP 'action="\K[^"]+' | strip_origin >> "$DISCOVERED_FORMS" 2>/dev/null || true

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
