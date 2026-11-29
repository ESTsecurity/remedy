#!/bin/bash
# `ab-net.sh` 가 읽어 들이는 견주기 도구 — 같은 점검을 두 번 돌릴 때 달라지는 것(버전 · 시각 · 회차 · 걸린 시간 · A/B
# 폴더)을 가리고, 종료 코드 · 화면 · 결과 JSON 을 견준다.
#
# 이용 조건(화면의 `이용 조건` ~ `약관 동의:` 덩이와 결과의 `terms_version`)도 가린다 — 판정이 아니고 판마다 바뀔 수 있다
# (1.18.0 에 점검 대상에 Apache 를 더해 그 문구가 바뀌었다). 문구 자체는 크레이트 시험과 코드 검토가 본다.
#
# remedy-net 의 진행 줄(crates/remedy-net/src/scan/run.rs 의 progress — `점검 중 — ` · `checking — `)은 줄째 뺀다 — API 횟수 ·
# 받은 양과 줄 수가 회차마다 달라지고 판정을 담지 않는다(Windows 의 Invoke-AbNet.ps1 과 같은 규칙 · 판정 줄과 요약 줄은 그대로 견준다).
SAME=0
DIFF=0
mask() {
    sed -E -e '/^이용 조건$/,/^약관 동의:/d' -e '/^Terms of use$/,/^Consent:/d' -e '/^(점검 중|checking) — /d' \
        -e 's/"terms_version": *"[^"]*"/"terms_version": "TV"/g' \
        -e 's/1\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?/V/g' \
        -e 's/[0-9]{8}T[0-9]{6}Z(-[0-9]+)?/T/g' \
        -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:.]+Z?/T/g' \
        -e 's/run-[0-9]+-[0-9a-f]+-[0-9a-f]+/RUN/g' \
        -e 's/remedy-net-(url|image|container)-[^ ",/]*\.json/R.json/g' \
        -e 's#/tmp/remedy-net-ab/(out-)?[a-z]+-[ab]-#/W/X-#g' \
        -e 's#/w/(out-)?[a-z]+-[ab]-#/W/X-#g' \
        -e 's/"[a-z_]*(ms|seconds|elapsed)[a-z_]*": *[0-9.]+/"D": 0/g' \
        -e 's/"run_id": *"[^"]*"/"run_id": "R"/g' \
        -e 's/[0-9]+(\.[0-9]+)? ?(ms|s|초)\b/D/g' "$@"
}
compare() { # 이름, A 앞머리, B 앞머리, A 결과 폴더, B 결과 폴더
    local name=$1 a=$2 b=$3 ao=$4 bo=$5 ra rb sd jd
    ra=$(cat "$a.rc" 2>/dev/null)
    rb=$(cat "$b.rc" 2>/dev/null)
    local tag=${name// /-}
    diff <(mask "$a.txt") <(mask "$b.txt") | grep '^[<>]' > "$RES/diff-screen-$tag.txt"
    diff <(find "$ao" -name '*.json' -exec cat {} + 2>/dev/null | mask | tr ',' '\n') \
        <(find "$bo" -name '*.json' -exec cat {} + 2>/dev/null | mask | tr ',' '\n') | grep '^[<>]' \
        > "$RES/diff-json-$tag.txt"
    sd=$(wc -l < "$RES/diff-screen-$tag.txt")
    jd=$(wc -l < "$RES/diff-json-$tag.txt")
    if [ -n "$ra" ] && [ "$ra" = "$rb" ] && [ "$sd" = 0 ] && [ "$jd" = 0 ]; then
        SAME=$((SAME + 1))
        r=same
    else
        DIFF=$((DIFF + 1))
        r=DIFFERENT
    fi
    printf '%-34s A=%s B=%s screen-diff=%s json-diff=%s %s\n' "$name" "$ra" "$rb" "$sd" "$jd" "$r" | tee -a "$SUM"
}
