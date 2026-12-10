#!/bin/bash
# 하네스 표: WSL · docker(네트워크 없는 컨테이너 · `script` 의 pty) | 메뉴의 고르는 화면이 정한 창(기본 80칸 × 24줄)에서 방향키 화면으로 뜨는가 — 룰 고르기 · 동작 고르기 · 돌아온 룰 고르기 · 첫 화면의 배너 첫 줄이 창 안에 남는가(엔진 1.35.1 부터)
# 메뉴의 **고르는 화면이 방향키 화면인가**를 진짜 터미널(pty)의 정한 창 크기에서 잰다 — 목표
# remedy_첫인상_README_메뉴_배너 기준 F1.
#
# 호스트(WSL)에서, 저장소 루트:
#
#   bash testbed/harness/linux/menu-keys-verify.sh --pkg <꾸러미 폴더> [--cols 80] [--rows 24] [--out <결과 폴더>]
#
# `--pkg` 는 `remedy` 와 `plugins/` 가 든 꾸러미 폴더다(공개본을 푼 `remedy-linux-x64/` · 메뉴 하네스가 지은 꾸러미).
# 그 폴더를 읽기 전용으로 붙여 컨테이너 안에 복사해 띄운다 — 꾸러미에 아무것도 쓰지 않는다.
#
# # 왜 따로 재나
#
# 메뉴는 표준 입력과 출력이 모두 터미널이고 목록이 창에 다 들어갈 때만 방향키 화면이다(`term.rs` 의 `choose` ·
# `fits` — 창 폭 이상인 줄이 하나라도 있으면 줄 입력으로 떨어진다). 다른 메뉴 하네스(`menu-verify.sh` ·
# `guest/Verify-Menu.ps1`)는 화면을 파일로 받아 **늘 줄 입력 화면**만 본다 — 그래서 룰 이름이 길어져 룰 고르기만
# 줄 입력으로 떨어진 것(2026-11-23 'CVE 를 모두 넣는다' 뒤 nginx2root 115칸)을 아무 하네스도 보지 못했다.
#
# # 어떻게 재나
#
# `script` 가 준 pty 에서 `stty cols <칸> rows <줄>` 로 창을 정하고 메뉴를 띄운다. 키를 시간차를 두고 넣는다 —
# `3` Enter(셋째 줄의 룰을 고른다 → 동작 고르기 화면) · `0` Enter(뒤로 → 룰 고르기) · `0` Enter(그만두기) ·
# Enter(창 붙잡기를 푼다). 두 화면 모두 같은 키로 지나간다(줄 입력은 번호 + Enter · 방향키 화면은 숫자를 치고 Enter).
# 기록(typescript)에서 화면마다 처음 선 표지를 차례대로 센다 — 방향키 화면은 고르는 동안 커서를 숨기고(`ESC[?25l`),
# 줄 입력 화면은 `번호를 고르십시오 (0-N):` 를 묻는다. 기대는 세 화면 모두 방향키다. 컨테이너는 root 라 권한 묻기
# 화면이 서지 않는다(Windows 짝은 관리자가 아니면 그 화면을 `2` 로 지나간다).
#
# **실검체는 없다.** 메뉴를 띄우고 고르기만 한다 — 검사 · 치료를 하지 않는다. 컨테이너는 네트워크가 없다.
set -u

PKG=""
COLS=80
ROWS=24
OUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --pkg) PKG=$2; shift 2 ;;
        --cols) COLS=$2; shift 2 ;;
        --rows) ROWS=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        *) echo "모르는 인자: $1" >&2; exit 2 ;;
    esac
done

[ -n "$PKG" ] && [ -x "$PKG/remedy" ] && [ -d "$PKG/plugins" ] \
    || { echo "--pkg <remedy 와 plugins/ 가 든 꾸러미 폴더> 가 필요하다: ${PKG:-없음}" >&2; exit 2; }
command -v docker >/dev/null || { echo "docker 가 없다" >&2; exit 2; }
docker image inspect debian:12 >/dev/null 2>&1 || { echo "debian:12 이미지가 없다 — docker pull debian:12" >&2; exit 2; }
PKG=$(cd "$PKG" && pwd)
[ -n "$OUT" ] || OUT="$(pwd)/testbed/harness/results/menu-keys-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
: >"$OUT/checks.tsv"

check() { # 이름 · 1|0 · 메모
    if [ "$2" = 1 ]; then printf '  OK   %-40s %s\n' "$1" "$3"
    else printf '  실패 %-40s %s\n' "$1" "$3"; fi
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$OUT/checks.tsv"
}

ts="ts-${COLS}x${ROWS}.txt"
# 키를 넣는 쪽 — 화면이 그려질 틈을 둔다. 줄 입력 화면은 미리 넣은 줄을 차례로 읽지만, 방향키 화면은 원시 모드를
# 켠 뒤의 바이트만 키로 읽으므로 시간차가 필요하다.
keys='sleep 3; printf "3\r"; sleep 3; printf "0\r"; sleep 3; printf "0\r"; sleep 2; printf "\r"; sleep 2'
docker run --rm --pull=never --network none -v "$PKG:/pkg:ro" -v "$OUT:/o" debian:12 sh -c "
    cp -r /pkg /tmp/p && cd /tmp/p || exit 97
    ( $keys ) | script -q -e -c 'stty cols $COLS rows $ROWS; REMEDY_LANG=ko LANG=ko_KR.UTF-8 TERM=xterm-256color ./remedy' /o/$ts >/dev/null 2>&1
    echo \$? >/o/rc-${COLS}x${ROWS}.txt
    chmod -R a+rX /o" </dev/null >"$OUT/docker-${COLS}x${ROWS}.log" 2>&1

[ -s "$OUT/$ts" ] || { check "기록" 0 "pty 기록이 비었다 — $OUT/docker-${COLS}x${ROWS}.log"; exit 1; }
# 화면마다 처음 선 표지 — 방향키(커서 숨김) · 줄(번호를 고르십시오). 방향키 화면은 다시 그릴 때 커서 숨김을 되풀이하지
# 않고, 줄 입력 화면은 한 번 묻는다(넣은 키가 모두 맞는 번호다).
# 줄 입력 표지는 그 화면의 물음 `번호를 고르십시오 (0-N):` 이다 — 방향키 화면이 범위 밖 번호에 내는 `0-2 사이의
# 번호를 고르십시오.` 와 가른다.
seq=$(LC_ALL=C grep -a -o -E $'\x1b\\[\\?25l|번호를 고르십시오 \\([0-9]+-[0-9]+\\)' "$OUT/$ts" \
    | sed -e $'s/^\x1b.*/방향키/' -e 's/^번호를 고르십시오 .*/줄/' | tr '\n' ' ')
printf '%s\n' "$seq" >"$OUT/modes-${COLS}x${ROWS}.txt"
read -r -a m <<<"$seq"
names=("룰 고르기(첫 화면)" "동작 고르기" "룰 고르기(돌아온 화면)")
[ "${#m[@]}" = 3 ] && a=1 || a=0
check "화면 셋을 지났다" "$a" "창 ${COLS}x${ROWS} · 표지 ${#m[@]}개: ${seq:-없음}"
for i in 0 1 2; do
    [ "${m[$i]:-없음}" = 방향키 ] && a=1 || a=0
    check "${names[$i]}" "$a" "창 ${COLS}x${ROWS} · ${m[$i]:-표지 없음}"
done

# **배너 첫 줄이 창 안에 남는가**(2026-12-10) — 첫 화면은 메뉴 위에 배너(판 다섯 줄 · 좁으면 한 줄)를 낸다. 메뉴는 창
# 높이 − 2 안에서 넘겨 보이는데 그 셈에 배너가 없어, 배너 + 메뉴가 창보다 높으면 배너 윗줄이 위로 밀려 올라갔다(80x24 ·
# 80x30 모두). 첫 화면을 다 그린 자리 — 첫 키로 다시 그리는 `ESC[<n>A` 앞 — 까지 엔진이 쓴 줄바꿈이 창 줄 수 − 1 을 넘지
# 않아야 배너 첫 줄이 남는다(빈 창의 맨 윗줄에서 시작해도, 바닥에서 시작해 밀려 올라가도 같다). 기록의 첫 줄은 `script`
# 의 머리 줄('Script started on …')이라 세지 않는다. 배너는 판 바탕색(`ESC[48;5;234m`)으로 알아본다.
# 고친 엔진(BANNER_SINCE 이상)만 센다 — 룰만 바뀐 출시가 싣는 옛 Latest 는 재지 않고 그렇게 적는다(합에 들지 않는다).
BANNER_SINCE=1.35.1
ver=$("$PKG/remedy" --version 2>/dev/null | grep -m1 -oE '[0-9]+\.[0-9]+\.[0-9]+')
redraw=$(LC_ALL=C grep -a -b -o -E $'\x1b\\[[0-9]+A' "$OUT/$ts" | head -n 1 | cut -d: -f1)
if [ -z "$ver" ]; then
    check "배너 첫 줄이 보인다(첫 화면)" 0 "꾸러미 엔진의 버전 줄을 읽지 못했다"
elif [ "$(printf '%s\n' "$BANNER_SINCE" "$ver" | sort -V | head -n 1)" != "$BANNER_SINCE" ]; then
    printf '  해당 없음 %-34s %s\n' "배너 첫 줄이 보인다(첫 화면)" "엔진 $ver 은 고치기 전($BANNER_SINCE 아래) — 재지 않는다"
elif [ -z "$redraw" ]; then
    check "배너 첫 줄이 보인다(첫 화면)" 0 "창 ${COLS}x${ROWS} · 첫 화면을 다시 그린 자리(ESC[nA)를 찾지 못했다"
else
    lf=$(head -c "$redraw" "$OUT/$ts" | tr -cd '\n' | wc -c)
    if head -n 1 "$OUT/$ts" | LC_ALL=C grep -a -q '^Script started on'; then lf=$((lf - 1)); fi
    banner=$(head -c "$redraw" "$OUT/$ts" | LC_ALL=C grep -a -c $'\x1b\\[48;5;234m')
    keep=$((ROWS - 1))
    if [ "$banner" -eq 0 ]; then
        check "배너 첫 줄이 보인다(첫 화면)" 0 "창 ${COLS}x${ROWS} · 첫 화면에 배너가 없다"
    elif [ "$lf" -le "$keep" ]; then
        check "배너 첫 줄이 보인다(첫 화면)" 1 "창 ${COLS}x${ROWS} · 첫 화면 줄바꿈 $lf ≤ $keep"
    else
        check "배너 첫 줄이 보인다(첫 화면)" 0 "창 ${COLS}x${ROWS} · 첫 화면 줄바꿈 $lf > $keep — 맨 윗줄 $((lf - keep))줄이 밀려 올라간다"
    fi
fi

pass=$(awk -F'\t' '$2 == 1' "$OUT/checks.tsv" | wc -l)
total=$(wc -l <"$OUT/checks.tsv")
echo "── 합: $pass / $total ──"
[ "$pass" = "$total" ]
