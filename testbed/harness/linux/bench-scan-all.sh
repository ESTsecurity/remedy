#!/bin/bash
# 룰 규모 시험대(리눅스) — 합성 룰 N 개 꾸러미로 메뉴 첫 화면 · 찾기 · 빠른/정밀 검사 · 요약 · 결과 파일 · 꾸러미 크기 ·
# 서명 확인 시간을 한 번에 잰다(목표 remedy_룰규모_장기운영 기준 S1 · 처음은 remedy_전체검사_운영기반 기준 6 의 '모두
# 검사만' 벤치였다). Windows 짝은 `host/Invoke-ScanAllBench.ps1`, 러너에서는 `.github/workflows/scale.yml` 이 부른다.
#
# 호스트(WSL · 러너)에서, 저장소 루트:
#
#   bash testbed/harness/linux/bench-scan-all.sh [--sizes "current 50 200 500 1000"] [--runs 3] [--out <폴더>]
#        [--cargo-home <WSL 에서 본 CARGO_HOME>]                          짓고 잰다(WSL)
#   bash testbed/harness/linux/bench-scan-all.sh --build-only [--runner] [--sizes …] --out <폴더>
#                                                                         꾸러미만 짓는다 → <폴더>/pkgs/<크기>/
#   bash testbed/harness/linux/bench-scan-all.sh --pkgs <폴더>/pkgs [--sizes …] [--runs 3] --out <폴더>
#                                                                         지은 꾸러미로 재기만 한다
#
# # 꾸러미 — 크기마다 하나 · 같은 일회용 키 · 같은 빌드
#
# - `current` — 이 트리의 리눅스 룰 그대로(`xtask threats --dirs linux`).
# - 수 N — 룰 N 개(데이터 룰은 세지 않는다). 디스크 전체를 걷는 룰(`%FIXED_DISKS%`)과 데이터 룰은 지금 수 그대로 한 번씩
#   넣고(2026-12-12 결정 — 새로 느는 룰은 대부분 제품 설치 자리를 보는 점검 룰이다), 나머지 N − (디스크 룰 수) 개는 그 밖의
#   룰(점검 · 탐지 전용 · 치료 · 원격)을 차례로 복제해 채운다 — 구성 비율이 지금과 같고, 한 룰의 비용(검사 범위 · 술어 ·
#   YARA)은 실제 룰의 것이다. 복제본은 id 앞에 `bNNNN-`, 이름 끝에 ` #N` 을 달고, 더한 날(`added`)을 하루 한 건 꼴로 편다
#   (새로 추가된 항목이 지금처럼 몇 개만 선다).
#
# 원격 점검 룰이 들므로 동반 프로그램 `remedy-net` 도 같은 키로 서명해 넣는다(`menu-verify.sh` 와 같은 차례). **측정용
# 룰이다** — `plugins/` · 릴리스에 넣지 않는다. 개인키는 짓는 컨테이너와 함께 버린다(그 키는 이 개발 빌드 밖에서 아무것도
# 증명하지 않는다).
#
# # 잰다 — 꾸러미마다(metrics.txt 의 `<크기>_<칸>` · 회차는 `<크기>-<검사>-<회>_<칸>`)
#
# - 꾸러미 크기 · 파일 수
# - 첫 화면까지(`start`) — 띄워 고르는 화면에서 그만두기까지 · 서명 확인 N 개와 화면 그리기 · 첫 화면의 번호 줄 수
# - 빠른 검사(`quick`) · 정밀 검사(`full` — 검사 줄이 둘일 때) — 시간 · 종료 코드 · 최대 메모리(VmHWM) · 화면 줄 · 요약 줄
#   (머리줄부터 첫 빈 줄까지) · 요약 + 다음 할 일 줄(머리줄부터 그 뒤 첫 물음까지) · 요약이 덮는 항목 수 · 그 회차가 남긴
#   결과 파일의 크기 · 수
# - 찾기(`find`) — 묶음 · 찾기 화면이면 낱말 `php`(제품 이름)로 찾아 결과의 마지막 항목을 고르기까지 넣은 키 수(그 항목의
#   동작 화면이 섰는지 본다) · 목록 화면이면 마지막 항목 번호를 고르는 키 수
# - 첫 화면 꼴 — `menu-keys-verify.sh`(80x24 pty)의 첫 화면 방향키 · 배너 첫 줄 칸과 배너 줄 수(판 5 · 한 줄 1)
#
# 회차는 차례대로 돈다 — 새 러너에서 처음 도는 빠른 검사(`quick-1`)가 그 러너의 첫 회차다. 판정은 **'끝까지 돌았는가'**
# 다 — 검사가 모두 0 · 2 · 6 으로 끝나고, 요약 머리줄의 항목 수가 고르는 화면의 그 검사 줄 수와 같으며, 요약이 그 항목
# 전부를 덮고, 찾기가 마지막 항목을 골랐다. 시간 · 줄 수의 한도는 잰 값을 보고 목표 파일이 정한다.
#
# # 자리
#
# 짓기는 `rust:1.96-bookworm` 컨테이너다 — WSL 에서는 호스트의 툴체인 · 레지스트리를 읽기 전용으로 붙이고(사내망에서는
# 컨테이너의 rustup 이 받지 못할 수 있다), `--runner` 면 이미지의 툴체인으로 짓고 crate 를 받는다. 재기는 네트워크 없는
# 깨끗한 `debian:12` 컨테이너다 — 짓는 컨테이너의 툴체인 · target 을 디스크 전체 룰이 걷지 않게. 찾는 것은 거의 없다.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
TC=1.96.0-x86_64-unknown-linux-gnu
SIZES="current 50 200 500 1000"
RUNS=3
OUT=""
PKGS=""
CARGO_HOME_ARG=""
RUNNER=0
BUILD_ONLY=0
MODE=""
# 찾기 키 수를 재는 낱말 — 제품 이름(받은 사람이 치는 꼴). 지금 룰에서 PHP 룰이 가장 많다.
QUERY=php
SIGNED_AT=2026-12-12T00:00:00Z
HEAD_RE='^(빠른 검사 결과|정밀 검사 결과|모두 검사한 결과) — 항목 [0-9]+개'
while [ $# -gt 0 ]; do
    case "$1" in
        --sizes) SIZES=$2; shift 2 ;;
        --runs) RUNS=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --pkgs) PKGS=$2; shift 2 ;;
        --cargo-home) CARGO_HOME_ARG=$2; shift 2 ;;
        --runner) RUNNER=1; shift ;;
        --build-only) BUILD_ONLY=1; shift ;;
        --inside-build) MODE=build; shift ;;
        --inside-measure) MODE=measure; shift ;;
        *) echo "모르는 인자: $1" >&2; exit 2 ;;
    esac
done
for s in $SIZES; do
    case "$s" in
        current) ;;
        '' | *[!0-9]*) echo "크기는 current 나 수다: $s" >&2; exit 2 ;;
    esac
done
case "$RUNS" in '' | *[!0-9]* | 0) echo "--runs 는 1 이상의 수다: $RUNS" >&2; exit 2 ;; esac

# ── 짓는 컨테이너 안 ─────────────────────────────────────────────────
inside_build() {
    cd /repo || return 9
    export CARGO_TARGET_DIR=/tmp/remedy-bookworm
    local w=/tmp/bench-build
    rm -rf "$w"; mkdir -p "$w"
    export REMEDY_SIGN_PASSWORD=bench-scan-all-ephemeral
    cargo build -q --locked -p xtask || { echo "error=xtask 를 짓지 못했다"; return 2; }
    local xt="$CARGO_TARGET_DIR/debug/xtask"
    "$xt" sign keygen --public-key "$w/pub.key" --secret-key "$w/sec.key" >/dev/null \
        || { echo "error=키쌍을 만들지 못했다"; return 2; }
    local anchor
    anchor=$(sed -n 2p "$w/pub.key")
    # 본체와 동반 프로그램을 따로 짓는다 — 한 번에 지으면 두 패키지의 기능이 합쳐져 본체가 배포본과 달라질 수 있다.
    REMEDY_TRUST_ANCHOR="$anchor" cargo build -q --release --locked -p remedy-cli \
        || { echo "error=앵커 박은 remedy 빌드가 실패했다"; return 3; }
    REMEDY_TRUST_ANCHOR="$anchor" cargo build -q --release --locked -p remedy-net \
        || { echo "error=앵커 박은 remedy-net 빌드가 실패했다"; return 3; }
    mkdir -p "$w/companion/remedy-net"
    cp "$CARGO_TARGET_DIR/release/remedy-net" "$w/companion/remedy-net/" || return 3
    "$xt" sign companion --dir "$w/companion/remedy-net" --secret-key "$w/sec.key" --signed-at "$SIGNED_AT" \
        >/dev/null || { echo "error=동반 프로그램을 서명하지 못했다"; return 3; }

    # 룰 셋 갈래 — 데이터 · 디스크 전체(지금 수 그대로) · 그 밖(복제해 채운다). 주석 줄의 표지는 세지 않는다.
    local t y data=() disk=() pool=()
    for t in $("$xt" threats --dirs linux); do
        t=$(realpath "$t"); y="$t/plugin.yaml"
        if grep -q '^kind: data' "$y"; then
            data+=("$t")
        elif grep -v -E '^[[:space:]]*#' "$y" | grep -q -i '%FIXED_DISKS%'; then
            disk+=("$t")
        else
            pool+=("$t")
        fi
    done
    [ ${#pool[@]} -gt 0 ] || { echo "error=복제할 룰이 없다 — xtask threats --dirs linux 를 볼 것"; return 4; }
    echo "pool=${#pool[@]}"
    echo "disk=${#disk[@]}"
    echo "data=${#data[@]}"
    echo "pool_names=$(for t in "${pool[@]}"; do basename "$t"; done | tr '\n' ' ')"
    echo "disk_names=$(for t in "${disk[@]}"; do basename "$t"; done | tr '\n' ' ')"
    # 복제본의 더한 날은 지금 룰의 가장 새 날부터 하루씩 거슬러 간다.
    local base
    base=$(for t in "${pool[@]}" "${disk[@]}"; do
        sed -n -E 's/^added: *"?([0-9]{4}-[0-9]{2}-[0-9]{2}).*/\1/p' "$t/plugin.yaml"
    done | sort | tail -n 1)
    [ -n "$base" ] || base=2026-12-01

    # 원본 그대로 한 벌을 넣는다 — 부르는 build_pkg 의 dirs · plugins 에 더한다.
    put() {
        local id
        id=$(basename "$1")
        cp -a "$1" "$2/r/$id" || return 4
        rm -f "$2/r/$id/MANIFEST" "$2/r/$id/MANIFEST.minisig"
        dirs+=(--dir "r/$id")
        plugins+=(--plugin "r/$id")
    }

    # 꾸러미 하나 — 크기(current · 수). 경로는 짧은 상대 경로로 넘긴다(인자 수천 개).
    build_pkg() {
        local name=$1 root="$w/$1" i k id dst y day fill n t dirs=() plugins=()
        mkdir -p "$root/r"
        if [ "$name" = current ]; then
            for t in "${pool[@]}" "${disk[@]}" "${data[@]}"; do put "$t" "$root" || return 4; done
            n=$(( ${#pool[@]} + ${#disk[@]} ))
        else
            n=$name
            fill=$(( n - ${#disk[@]} ))
            [ "$fill" -ge 1 ] || { echo "error=크기 $n 이 디스크 전체 룰 수(${#disk[@]})보다 크지 않다"; return 4; }
            for t in "${disk[@]}" "${data[@]}"; do put "$t" "$root" || return 4; done
            for ((i = 1; i <= fill; i++)); do
                k=$(( (i - 1) % ${#pool[@]} ))
                id=$(printf 'b%04d' "$i")
                dst="$root/r/$id"
                y="$dst/plugin.yaml"
                cp -a "${pool[$k]}" "$dst" || return 4
                rm -f "$dst/MANIFEST" "$dst/MANIFEST.minisig"
                sed -i -E "s/^id: (.*)$/id: $id-\1/" "$y"
                sed -i -E "/^name:/,/^[a-z_]+:/ s/^(  (ko|en): \")(.*)\"$/\1\3 #$i\"/" "$y"
                # 더한 날은 이미 적힌 룰만 바꾼다 — 새로 적으면 min_core 가 1.25.0 아래인 룰이 린트 오류로 '입력 오류' 가
                # 된다(2026-12-12 첫 회차). 날짜가 하루 한 건 꼴이라 새로 추가된 항목은 그래도 넷 이하다.
                day=$(date -u -d "$base -$((fill - i)) days" +%F)
                sed -i -E "s/^added:.*/added: \"$day\"/" "$y"
                dirs+=(--dir "r/$id")
                plugins+=(--plugin "r/$id")
            done
        fi
        (cd "$root" && "$xt" sign plugin "${dirs[@]}" --secret-key "$w/sec.key" --signed-at "$SIGNED_AT" >/dev/null) \
            || { echo "error=$name 을 서명하지 못했다"; return 5; }
        rm -rf "/out/pkgs/$name"
        (cd "$root" && "$xt" package "${plugins[@]}" --bin "$CARGO_TARGET_DIR/release/remedy" \
            --companion "$w/companion/remedy-net" --out "/out/pkgs/$name" --public-key "$w/pub.key" >/dev/null) \
            || { echo "error=$name 꾸러미를 짓지 못했다"; return 5; }
        rm -rf "$root"
        # 룰 수 · 꾸러미 크기는 재는 쪽이 받은 꾸러미에서 센다(--pkgs 로 재기만 할 때도 나오게).
        echo "${name}_built=$n"
    }

    local s
    mkdir -p /out/pkgs
    for s in $SIZES; do build_pkg "$s" || return $?; done
    chmod -R a+rwX /out
}

# ── 재는 컨테이너 안 ─────────────────────────────────────────────────

# 가장 나중에 뜬 remedy 프로세스 — `pgrep` 이 없는 이미지에서도 돌게 /proc 를 직접 본다.
remedy_pid() {
    local d last=""
    for d in /proc/[0-9]*; do
        [ "$(cat "$d/comm" 2>/dev/null)" = remedy ] && last=${d#/proc/}
    done
    echo "$last"
}

# 보통 파일의 크기 합 · 수 — 폴더 항목의 크기(ext4 · overlay 에서 4 KiB)는 세지 않는다(Windows 짝과 같은 뜻).
bytes() { find "$1" -type f -printf '%s\n' 2>/dev/null | awk '{ t += $1 } END { print t + 0 }'; }
files() { find "$1" -type f 2>/dev/null | wc -l; }

# 한 번 띄운다 — 이름 · 입력 · 시한(초). 걸린 시간(초)과 remedy 의 최대 메모리(VmHWM · KiB — 한 번도 보지 못한 짧은 회차는
# '-')를 잰다. 끝 시각은 `script` 가 돌아온 곧바로 적는다 — 메모리를 읽는 0.2초 폴링에 묶이지 않게. 화면은 파일로 받으므로
# 고르는 화면은 줄 입력 꼴이다(첫 화면 꼴은 menu-keys-verify.sh 가 pty 로 잰다).
run_menu() {
    local name=$1 input=$2 limit=$3 out="/out/$1.txt" t0 t1 pid v hwm=0 bg
    t0=$(date +%s.%N)
    # `script` 의 표준 출력은 pty 가 되돌린 키 메아리뿐이라 버린다(화면은 $out 에 받는다).
    (printf '%b' "$input" | REMEDY_LANG=ko LANG=ko_KR.UTF-8 timeout "$limit" script -q -e -c "./remedy > $out 2>&1" \
        /dev/null >/dev/null
     echo $? >"/tmp/$name.exit"
     date +%s.%N >"/tmp/$name.t1") &
    bg=$!
    while kill -0 "$bg" 2>/dev/null; do
        pid=$(remedy_pid)
        if [ -n "$pid" ]; then
            v=$(awk '/^VmHWM:/{print $2}' "/proc/$pid/status" 2>/dev/null)
            [ -n "$v" ] && [ "$v" -gt "$hwm" ] && hwm=$v
        fi
        sleep 0.2
    done
    t1=$(cat "/tmp/$name.t1")
    echo "${name}_secs=$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.2f", b - a }')"
    echo "${name}_exit=$(cat "/tmp/$name.exit")"
    echo "${name}_hwm_kib=$([ "$hwm" -gt 0 ] && echo "$hwm" || echo -)"
    echo "${name}_lines=$(wc -l <"$out")"
}

# 검사 한 회차 — 이름 · 입력. 요약이 덮는 항목 수 = 줄로 적힌 룰 + 수 줄('나머지 N개' · '항목 N개')의 N. '빼 둔 항목 N개'
# 는 돌리지 않은 룰이라 세지 않는다. 룰 줄은 두 칸 들임 + 줄표(` — `)만 센다 — 그 밑 네 칸 줄(꼭 할 일)과 룰이 많을 때
# 요약 끝의 두 칸 줄 `결과 폴더 : …`(줄표가 없다)은 룰 줄이 아니다.
# 요약 + 다음 할 일 줄 = 머리줄부터 `0. 메뉴로 돌아가기` 줄까지(그 줄이 없으면 다시 선 고르는 화면 앞까지)에서 물음 줄
# (`번호를 고르십시오` · `Enter 를 누르면` — stderr)을 뺀 수다. 물음을 빼야 stdout 만 따로 받는 Windows 짝과 같은 값이 된다.
scan_run() {
    local name=$1 f="/out/$1.txt" b0 f0 sum n listed rest after
    b0=$(bytes out); f0=$(files out)
    run_menu "$name" "$2" 7200
    n=$(grep -m 1 -E "$HEAD_RE" "$f" | sed -n -E 's/.* — 항목 ([0-9]+)개.*/\1/p')
    sum=$(awk -v re="$HEAD_RE" '$0 ~ re { f = 1; print; next } f && /^[[:space:]]*$/ { exit } f { print }' "$f")
    listed=$(printf '%s\n' "$sum" | tail -n +2 | grep -E '^  [^ ].* (—|-) ' \
        | grep -c -v -E '^  ((나머지|항목) [0-9]+개|빼 둔 항목 [0-9]+개) (—|-) ')
    rest=$(printf '%s\n' "$sum" | sed -n -E 's/^  (나머지|항목) ([0-9]+)개 (—|-) .*/\2/p' | head -n 1)
    after=$(awk -v re="$HEAD_RE" '
        $0 ~ re { f = 1 }
        !f { next }
        c > 0 && /^(ESTsecurity |무엇을 검사할까요)/ { exit }
        /번호를 고르십시오|Enter 를 누르면/ { next }
        { c++; if (/^ +0\. 메뉴로 돌아가기/) exit }
        END { print c + 0 }' "$f")
    echo "${name}_items=${n:-0}"
    echo "${name}_covered=$((listed + ${rest:-0}))"
    echo "${name}_listed=$listed"
    echo "${name}_summary_lines=$(printf '%s\n' "$sum" | grep -c .)"
    echo "${name}_after_lines=${after:-0}"
    echo "${name}_out_bytes=$(( $(bytes out) - b0 ))"
    echo "${name}_out_files=$(( $(files out) - f0 ))"
}

# 찾기 — 묶음 · 찾기 화면이면 낱말로 찾아 결과의 마지막 항목을, 목록 화면이면 마지막 번호를 고른다. 넣은 키 수 = 친 글자 +
# Enter. 찾기 결과는 쪽 없이 한 목록이다(머리줄 '찾은 항목 — m개' · guided.rs 의 pick_from). 머리줄이 '… m개 가운데 a~b'
# 이면(쪽을 넘기는 옛 엔진) 쪽마다 20개이고 앞쪽들은 꽉 차 '다음 쪽 보기' 가 21 번이다. find_ok 는 고른 화면의 이름이
# 마지막 목록의 마지막 항목과 같아야(한 목록이면 항목 수도 m 이어야) 1 이다 — 아무 동작 화면이나 받으면 셈이 틀려도
# 통과했다. 찾은 수를 읽지 못해도 0 이다.
find_run() {
    local s=$1 f="/out/$1-start-1.txt" sno last m pages pos keys input p hit head tail_n want got
    sno=$(sed -n -E 's/^ +([0-9]+)\. 이름 · 제품 · CVE 로 찾기.*/\1/p' "$f" | head -n 1)
    if [ -z "$sno" ]; then
        last=$(sed -n -E 's/^ +([0-9]+)\. .*/\1/p' "$f" | grep -v -x 0 | tail -n 1)
        keys=$(( ${#last} + 1 ))
        run_menu "$s-find" "${last}\n0\n0\n" 600 >/dev/null
        echo "${s}_find_screen=list"
        hit=$(grep -c -E '^ +1\. (검사만 하기|원격 점검하기) ' "/out/$s-find.txt")
        echo "${s}_find_keys=$keys"
        echo "${s}_find_ok=$([ "$hit" -gt 0 ] && echo 1 || echo 0)"
        return
    fi
    run_menu "$s-find-probe" "${sno}\n${QUERY}\n0\n0\n" 600 >/dev/null
    head=$(grep -m 1 -E '^ *찾은 항목 — [0-9]+개' "/out/$s-find-probe.txt")
    m=$(printf '%s\n' "$head" | sed -n -E 's/^ *찾은 항목 — ([0-9]+)개.*/\1/p')
    if [ -z "$m" ]; then
        echo "${s}_find_screen=search"
        echo "${s}_find_ok=0"
        return
    fi
    pages=1
    case "$head" in *' 가운데 '*) pages=$(( (m + 19) / 20 )) ;; esac
    pos=$(( m - 20 * (pages - 1) ))
    input="${sno}\n${QUERY}\n"
    keys=$(( ${#sno} + 1 + ${#QUERY} + 1 ))
    for ((p = 1; p < pages; p++)); do input+="21\n"; keys=$((keys + 3)); done
    input+="${pos}\n"
    keys=$((keys + ${#pos} + 1))
    run_menu "$s-find" "${input}0\n0\n0\n" 600 >/dev/null
    echo "${s}_find_screen=search"
    echo "${s}_find_matches=$m"
    echo "${s}_find_pages=$pages"
    echo "${s}_find_keys=$keys"
    # 마지막 머리줄 뒤의 항목 줄(다음 쪽 · 돌아가기 줄 빼고) — 그 수와 마지막 줄. 고른 화면 머리에는 꼬리표([네트워크
    # 사용] 등)가 없어 '같거나 그 이름 + 꼬리표' 로 견준다(앞머리만 보면 #28 이 #286 과 맞는다).
    tail_n=$(awk '/^ *찾은 항목 — [0-9]+개/ { n = 0 } /무엇을 할까요\?$/ { exit }
        /^ +[0-9]+\. / && !/^ +[0-9]+\. (다음 쪽 보기|돌아가기)$/ { n++; a = $0 } END { print n "\t" a }' "/out/$s-find.txt")
    want=$(printf '%s\n' "${tail_n#*$'\t'}" | sed -E 's/^ +[0-9]+\. //')
    got=$(sed -n -E 's/^(.*) — 무엇을 할까요\?$/\1/p' "/out/$s-find.txt" | head -n 1)
    hit=0
    if [ -n "$got" ] && [ "$pages" -gt 1 -o "${tail_n%%$'\t'*}" = "$m" ]; then
        case "$want" in "$got" | "$got ["*) hit=1 ;; esac
    fi
    echo "${s}_find_ok=$hit"
}

inside_measure() {
    local s r d two
    for s in $SIZES; do
        d=/tmp/w/$s
        rm -rf "$d"; mkdir -p /tmp/w
        cp -a "/pkgs/$s" "$d" || { echo "error=꾸러미가 없다: $s"; return 6; }
        cd "$d" || return 6
        # 꾸러미 — 룰 수(데이터 룰 빼고) · 보통 파일의 크기 합 · 수.
        echo "${s}_rules=$(for y in plugins/*/plugin.yaml; do grep -q '^kind: data' "$y" || echo x; done | wc -l)"
        echo "${s}_pkg_bytes=$(bytes .)"
        echo "${s}_pkg_files=$(files .)"
        # 0 = 고르는 화면에서 그만두기 — 서명 확인 N 개 · 화면 그리기까지의 시간이다.
        for ((r = 1; r <= RUNS; r++)); do run_menu "$s-start-$r" '0\n' 600; done
        two=0
        grep -q -E '^ +2\. 정밀 검사 ' "/out/$s-start-1.txt" && two=1
        echo "${s}_scan_lines=$((two + 1))"
        echo "${s}_menu_rows=$(grep -c -E '^ +[0-9]+\. ' "/out/$s-start-1.txt")"
        # 검사마다 기대하는 항목 수 — 고르는 화면의 그 검사 줄에 적힌 수(판정이 요약 머리줄의 수와 견준다).
        echo "${s}_expect_quick=$(sed -n -E 's/^ +1\. (빠른 검사 \(권장 · 항목 ([0-9]+)개|([0-9]+)개 모두 검사만 하기).*/\2\3/p' \
            "/out/$s-start-1.txt" | head -n 1)"
        echo "${s}_expect_full=$(sed -n -E 's/^ +2\. 정밀 검사 \(항목 ([0-9]+)개.*/\1/p' "/out/$s-start-1.txt" | head -n 1)"
        # 1 = 빠른 검사(검사 줄이 하나면 모두 검사만) · 2 = 정밀 검사 · 빈 줄 = 작업 뒤 화면에서 돌아가기 · 0 = 그만두기.
        for ((r = 1; r <= RUNS; r++)); do scan_run "$s-quick-$r" '1\n\n0\n'; done
        if [ "$two" = 1 ]; then
            for ((r = 1; r <= RUNS; r++)); do scan_run "$s-full-$r" '2\n\n0\n'; done
        fi
        find_run "$s"
        cd / && rm -rf "$d"
    done
    chmod -R a+rwX /out
}

if [ "$MODE" = build ]; then inside_build; exit $?; fi
if [ "$MODE" = measure ]; then inside_measure; exit $?; fi

# ── 호스트 ──────────────────────────────────────────────────────────
[ -n "$OUT" ] || OUT="$REPO/testbed/harness/results/linux-bench-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
built=0
if [ -z "$PKGS" ]; then
    mounts=(-v "$REPO:/repo" -v "$OUT:/out")
    if [ "$RUNNER" = 0 ]; then
        . "$HERE/lab-config.sh"
        CARGO_HOME_WSL=$(lab_need "$CARGO_HOME_ARG" --cargo-home host wsl.cargo_home) || exit 2
        mounts+=(-v "$CARGO_HOME_WSL/registry:/usr/local/cargo/registry"
                 -v remedy-bookworm-target:/tmp/remedy-bookworm
                 -v "$HOME/.rustup/toolchains/$TC:/usr/local/rustup/toolchains/$TC:ro")
    fi
    # 툴체인 파일(rust-toolchain.toml)의 타깃 · 구성 요소를 받으러 가지 않게 이미지의 툴체인을 바로 쓴다.
    docker run --rm "${mounts[@]}" -e RUSTUP_TOOLCHAIN="$TC" rust:1.96-bookworm \
        bash /repo/testbed/harness/linux/bench-scan-all.sh --inside-build --sizes "$SIZES" | tee "$OUT/build.txt"
    grep -q '^error=' "$OUT/build.txt" && exit 1
    for s in $SIZES; do
        [ -x "$OUT/pkgs/$s/remedy" ] || { echo "꾸러미가 없다: $OUT/pkgs/$s" >&2; exit 1; }
    done
    PKGS="$OUT/pkgs"
    built=1
    [ "$BUILD_ONLY" = 1 ] && exit 0
fi
PKGS=$(cd "$PKGS" && pwd)
docker image inspect debian:12 >/dev/null 2>&1 || docker pull -q debian:12 >/dev/null || exit 2

: >"$OUT/run.txt"
: >"$OUT/keys.txt"
for s in $SIZES; do
    docker run --rm --network none -v "$REPO:/repo:ro" -v "$PKGS:/pkgs:ro" -v "$OUT:/out" debian:12 \
        bash /repo/testbed/harness/linux/bench-scan-all.sh --inside-measure --sizes "$s" --runs "$RUNS" \
        | tee -a "$OUT/run.txt"
    # 첫 화면 꼴 — 메뉴 키 하네스를 그대로 부르고 첫 화면의 두 칸만 옮긴다(묶음 · 찾기 화면에서는 그 하네스의 `3` 이 찾기
    # 줄로 들어가 뒤 칸의 뜻이 달라진다). 배너 줄 수는 첫 화면을 다 그린 자리(첫 `ESC[nA`)까지의 판 바탕색 줄이다.
    mk="$OUT/menu-keys-$s"
    bash "$HERE/menu-keys-verify.sh" --pkg "$PKGS/$s" --out "$mk" >"$mk.txt" 2>&1
    ts="$mk/ts-80x24.txt"
    redraw=$(LC_ALL=C grep -a -b -o -E $'\x1b\\[[0-9]+A' "$ts" 2>/dev/null | head -n 1 | cut -d: -f1)
    banner=0
    [ -n "$redraw" ] && banner=$(head -c "$redraw" "$ts" | LC_ALL=C grep -a -c $'\x1b\\[48;5;234m')
    {
        echo "${s}_first_arrow=$(awk -F'\t' '$1 == "룰 고르기(첫 화면)" { print $2 }' "$mk/checks.tsv" 2>/dev/null)"
        echo "${s}_banner_top=$(awk -F'\t' '$1 == "배너 첫 줄이 보인다(첫 화면)" { print $2 }' "$mk/checks.tsv" 2>/dev/null)"
        echo "${s}_banner_rows=$banner"
    } | tee -a "$OUT/keys.txt"
done
grep -h -E '^[A-Za-z0-9_-]+=' "$OUT/build.txt" "$OUT/run.txt" "$OUT/keys.txt" 2>/dev/null >"$OUT/metrics.txt"

v() { sed -n "s/^$1=//p" "$OUT/metrics.txt" | head -n 1; }
# 가운데 값 — 수 여럿에서.
median() { tr ' ' '\n' | grep -v '^$' | sort -n | awk '{ a[NR] = $1 } END { if (NR) print a[int((NR + 1) / 2)]; else print "-" }'; }
# 끝까지 돌았는가 — 검사가 모두 0 · 2 · 6 으로 끝나고, 요약 머리줄의 항목 수가 고르는 화면의 그 검사 줄 수와 같으며(0 이
# 아니다 — 머리줄을 못 찾으면 실패), 요약이 그 항목 전부를 덮고, 찾기가 마지막 항목을 골랐다(find_run — 셈이 화면과
# 어긋나면 찾기 키가 틀린 값이 된다).
ok=1
echo "크기 | 룰 | 꾸러미 MB | 첫 화면 s | 빠른 1회 s | 빠른 2회~ s | 정밀 1회 s | 정밀 2회~ s | 요약 줄 | 요약+다음 줄 | 찾기 키 | 방향키 · 배너" \
    | tee "$OUT/table.txt"
for s in $SIZES; do
    for kind in quick full; do
        for ((r = 1; r <= RUNS; r++)); do
            e=$(v "$s-$kind-${r}_exit")
            if [ -z "$e" ]; then [ "$kind" = quick ] && ok=0; continue; fi
            case "$e" in 0 | 2 | 6) ;; *) ok=0 ;; esac
            items=$(v "$s-$kind-${r}_items")
            [ "${items:-0}" -gt 0 ] || ok=0
            [ "$items" = "$(v "${s}_expect_$kind")" ] || ok=0
            [ "$(v "$s-$kind-${r}_covered")" = "$items" ] || ok=0
        done
    done
    [ "$(v "${s}_find_ok")" = 1 ] || ok=0
    starts=$(for ((r = 1; r <= RUNS; r++)); do v "$s-start-${r}_secs"; done | tr '\n' ' ')
    warm_q=$(for ((r = 2; r <= RUNS; r++)); do v "$s-quick-${r}_secs"; done | tr '\n' ' ')
    warm_f=$(for ((r = 2; r <= RUNS; r++)); do v "$s-full-${r}_secs"; done | tr '\n' ' ')
    printf '%s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s · %s(%s)\n' "$s" "$(v "${s}_rules")" \
        "$(awk -v b="$(v "${s}_pkg_bytes")" 'BEGIN { printf "%.1f", b / 1048576 }')" \
        "$(printf '%s' "$starts" | median)" "$(v "$s-quick-1_secs")" "$(printf '%s' "$warm_q" | median)" \
        "$(v "$s-full-1_secs")" "$(printf '%s' "$warm_f" | median)" "$(v "$s-quick-1_summary_lines")" \
        "$(v "$s-quick-1_after_lines")" "$(v "${s}_find_keys")" "$(v "${s}_first_arrow")" "$(v "${s}_banner_top")" \
        "$(v "${s}_banner_rows")" | tee -a "$OUT/table.txt"
done
# 이 회차가 지은 꾸러미는 지운다(룰 수천 개 · 수십 MB) — 받은 꾸러미(--pkgs)는 그대로 둔다.
[ "$built" = 1 ] && rm -rf "$OUT/pkgs"
echo "결과: $OUT"
[ "$ok" = 1 ]
