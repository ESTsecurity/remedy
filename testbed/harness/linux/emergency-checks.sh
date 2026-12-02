#!/bin/bash
# 긴급 출시의 출시 전 필수 점검 — 리눅스 몫(docs/긴급-대응.md).
# 이미지: debian:12 ubuntu:24.04
#
# 호스트(WSL)에서, 저장소 루트:
#
#   bash testbed/harness/linux/emergency-checks.sh --new <정식 remedy-linux-x64.tar.gz> \
#        --prev <지난 공개본 remedy-linux-x64.tar.gz> --out <결과 폴더> --harness <새 룰의 하네스 스크립트 | none> \
#        --rule-dirs <기대 룰 폴더 목록 — bash ci/batch.sh rule-dirs <태그> linux> \
#        [--harness <또 하나> …] [--expect <정상 설치 기대값 표>]
#
# 묶어 낸 출시(2026-11-21 · `ci/batch.sh`)는 그 묶음의 바뀐 룰마다 하네스를 하나씩 준다 — `--harness` 를 되풀이한다. 하나면
# 결과는 전처럼 `<결과>/harness/` 이고, 여럿이면 `<결과>/harness-<하네스 이름>/` 이다.
#
# `--new` 는 태그의 배포 잡이 올린 **초안을 내려받은 그 파일**이다 — 공개할 파일을 잰다. 같은 폴더에 받은 `SHA256SUMS` 가
# 있으면 그 줄로 체크섬도 잰다. `--prev` 는 지금 Latest 인 공개본이다(룰만 바뀐 출시의 배포 잡이 실행 파일을 받은 그
# 공개본 — 잡 기록의 '지난 공개본 … 의 실행 파일을 받았다' · 평소에는 Latest 와 같다). `--harness` 는 새 룰의 하네스
# (`testbed/harness/linux/<룰>-verify.sh` — `--bin` · `--plugins` · `--out` 을 받는 꼴)이고 정식 파일의 정적 실행 파일과
# **배포 키로 서명된** 룰로 돌린다. 리눅스 룰이 아니어서 돌릴 것이 없으면 `none` 을 **적는다** — 빠뜨린 것과 가른다.
# 호스트에 docker 와 debian:12 · ubuntu:24.04 이미지가 있어야 한다. 망은 쓰지 않는다.
#
# # 무엇을 재나
#
#   1  새 룰 하네스 — 그 하네스가 정한 칸이 모두 통과
#   2  정식 파일 — 체크섬(받은 `SHA256SUMS`), 엔진 · 동반 프로그램의 버전, 꾸러미에 든 룰 전부의 서명(`plugin verify`),
#      동반 프로그램이 판정 기준을 알아보는가(`url` · `image` · `container` 도움말의 기준 줄), 엔진 버전이 지난
#      공개본과 같으면 **실행 파일 둘이 지난 공개본과 같은 바이트인가**(룰만 바뀐 출시는 그 파일을 그대로 싣는다),
#      **꾸러미의 룰 폴더 = 기대 목록(`--rule-dirs` — 그 태그 트리에서 리눅스를 보는 룰) = 서명을 확인한 폴더**인가(이름
#      집합으로 견준다 · 기대가 비면 실패), **서명을 뗀 룰 사본을 쓰지 않는가**(`scan --plugin` → 종료 5 · 서명이 없다는
#      사유 · 결과 폴더 없음 — network: · kind: data 밖의 첫 룰을 컨테이너 안에서 복사해 MANIFEST · 서명을 지운다 · 명령줄
#      룰의 서명 관문은 엔진 1.29.0 부터라 그 전 엔진을 실은 꾸러미에서는 이 칸이 실패한다 — 엔진 판으로 가르지 않는다)
#   3  기존 동작 — 깨끗한 컨테이너(Debian 12 · Ubuntu 24.04)에서 지난 공개본과 이 파일의 메뉴 '모두 검사' 를 돌려
#      **종료 코드가 같아야 한다**. 다르면 그 바뀜을 새 룰 · 고친 룰이나 거둔 룰(지난 공개본에만 있는 룰)이 설명하고 그
#      바탕의 룰마다 판정(아래)이 통과했을 때만 알림 줄(`3 모두 검사 · <바탕> · 합친 코드가 바뀌었다(…)`)로 지나고, 그 밖은
#      `3 모두 검사 실패 · …` 줄과 함께 실패다(종료 코드를 받지 못한 쪽이 있어도). 화면은 버전 · 시각 · 회차 · 기계 이름을
#      가린 뒤의 차이를 남긴다 — 차이가 새 룰의 줄(메뉴 항목 · 번호 밀림 · 그 룰의 검사 덩어리 · 요약 한 줄)뿐인지 사람이
#      본다(`<결과>/scan-all/*.diff`).
#      **룰마다**(2026-12-01) — 합친 종료 코드는 바탕의 6(CWPdoor — CWP 가 없는 기계는 설계상 6)이 새 룰의 6 을 덮으므로,
#      같은 두 바탕에서 새 파일의 리눅스 룰(network: · kind: data 는 뺀다)마다 scan 한다. 지난 공개본과 견줘 폴더가 같은
#      룰(MANIFEST · 서명 · RELEASE.md 는 빼고 견준다 — `ci/batch.sh` 의 changed_rules 와 같은 잣대)은 지난 공개본과 **같은 종료
#      코드**여야 하고(룰만 바뀐 출시는 실행 파일이 같은 바이트다 — 2), 새 룰 · 고친 룰은 정상 설치 기대값 표(`--expect` · 기본은
#      이 트리의 `testbed/harness/baseline/clean-install.tsv`)로 판정한다(`clean-install.sh --judge` · 표에 없는 0 아닌 종료는
#      실패). 결과는 `<결과>/rules3/`(화면 · 종료 코드 · table.tsv · judge.tsv)다
#
# 결과 폴더에 단계마다 기록과 `summary.txt` 를 남긴다. 종료 코드: 0 = 1 · 2 · 3 의 기계 판정이 모두 통과, 1 = 하나라도
# 실패. 3 의 화면 차이는 판정하지 않는다 — `summary.txt` 의 줄 수와 diff 를 보고 정한다.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)

NEW=""
PREV=""
OUT=""
HARNESSES=()
EXPECT="$(cd "$HERE/.." && pwd)/baseline/clean-install.tsv"
RULE_DIRS=""
while [ $# -gt 0 ]; do
    case "$1" in
        --new) NEW=$2; shift 2 ;;
        --prev) PREV=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --harness) HARNESSES+=("$2"); shift 2 ;;
        --expect) EXPECT=$2; shift 2 ;;
        --rule-dirs) RULE_DIRS=$2; shift 2 ;;
        *) echo "모르는 인자: $1" >&2; exit 2 ;;
    esac
done
[ -s "$RULE_DIRS" ] || { echo "--rule-dirs <기대 룰 폴더 목록> 가 필요하다 — bash ci/batch.sh rule-dirs <태그> linux" >&2; exit 2; }
[ -f "$EXPECT" ] || { echo "정상 설치 기대값 표가 없다: $EXPECT" >&2; exit 2; }
[ -f "$HERE/clean-install.sh" ] || { echo "판정 스크립트가 없다: $HERE/clean-install.sh" >&2; exit 2; }
[ -f "$NEW" ] || { echo "--new <정식 tar.gz> 가 필요하다" >&2; exit 2; }
[ -f "$PREV" ] || { echo "--prev <지난 공개본 tar.gz> 가 필요하다" >&2; exit 2; }
[ -n "$OUT" ] || { echo "--out <결과 폴더> 가 필요하다" >&2; exit 2; }
[ ${#HARNESSES[@]} -gt 0 ] || { echo "--harness <새 룰의 하네스 | none> 가 필요하다 — 리눅스 룰이 아니면 none 을 적는다" >&2; exit 2; }
if [ "${HARNESSES[0]}" = none ]; then
    [ ${#HARNESSES[@]} = 1 ] || { echo "--harness none 은 혼자 쓴다" >&2; exit 2; }
else
    for h in "${HARNESSES[@]}"; do
        [ -f "$h" ] || { echo "--harness 가 없다: $h" >&2; exit 2; }
    done
fi
command -v docker >/dev/null || { echo "docker 가 없다" >&2; exit 2; }
for base in debian:12 ubuntu:24.04; do
    docker image inspect "$base" >/dev/null 2>&1 || { echo "$base 이미지가 없다 — docker pull $base" >&2; exit 2; }
done
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
SUM=$OUT/summary.txt
: >"$SUM"
note() { echo "$*" | tee -a "$SUM"; }

# 결과 폴더는 회차마다 새로 — 앞 회차의 컨테이너가 붙잡은 폴더를 지우고 다시 쓰면 도중에 사라질 수 있다.
W=$(mktemp -d /tmp/remedy-emergency.XXXXXX)
cleanup() { rm -rf "$W"; }
trap cleanup EXIT
mkdir -p "$W/new" "$W/prev"
tar -xzf "$NEW" -C "$W/new" --strip-components=1 || { echo "--new 를 풀지 못했다" >&2; exit 2; }
tar -xzf "$PREV" -C "$W/prev" --strip-components=1 || { echo "--prev 를 풀지 못했다" >&2; exit 2; }
fail=0
note "시작 $(date '+%Y-%m-%d %H:%M:%S') · 새 파일 $("$W/new/remedy" --version 2>/dev/null | grep -m1 -E '[0-9]+\.[0-9]+\.[0-9]+') · 지난 공개본 $("$W/prev/remedy" --version 2>/dev/null | grep -m1 -E '[0-9]+\.[0-9]+\.[0-9]+')"

# ── 1. 새 룰 하네스 ─────────────────────────────────────────────────────────────
if [ "${HARNESSES[0]}" != none ]; then
    for h in "${HARNESSES[@]}"; do
        if [ ${#HARNESSES[@]} = 1 ]; then d=harness; else d="harness-$(basename "$h" .sh)"; fi
        t0=$(date +%s)
        bash "$h" --bin "$W/new/remedy" --plugins "$W/new/plugins" --out "$OUT/$d" >"$OUT/$d.log" 2>&1
        rc=$?
        [ "$rc" = 0 ] || fail=1
        note "1 새 룰 하네스($(basename "$h")) · 종료 $rc · $(tail -n 1 "$OUT/$d/verdict.txt" 2>/dev/null) · $(( $(date +%s) - t0 ))초"
    done
else
    note "1 새 룰 하네스 · 건너뜀(--harness none — 리눅스 룰이 아니다)"
fi

# ── 2. 정식 파일 — 체크섬 · 버전 · 서명 · 판정 기준 ────────────────────────────────────
sums="$(dirname "$NEW")/SHA256SUMS"
if [ -f "$sums" ]; then
    (cd "$(dirname "$NEW")" && grep " $(basename "$NEW")\$" SHA256SUMS | sha256sum -c -) >"$OUT/checksum.log" 2>&1
    rc=$?
    [ "$rc" = 0 ] || fail=1
    note "2 체크섬 · 종료 $rc · $(tail -n 1 "$OUT/checksum.log")"
else
    note "2 체크섬 · 받은 폴더에 SHA256SUMS 가 없다 — 받은 대로 손으로 잰다(docs/긴급-대응.md)"
fi
t0=$(date +%s)
docker run --rm --pull=never --network none -e REMEDY_LANG=en -v "$W/new:/p:ro" ubuntu:24.04 sh -c '
cd /p
./remedy --version 2>/dev/null | head -1
./remedy-net/remedy-net --version 2>&1 | head -1
bad=0
for d in plugins/*/; do ./remedy plugin verify --dir "$d" >/dev/null 2>&1; r=$?; echo "$d verify exit=$r"; [ "$r" = 0 ] || bad=1; done
# 서명을 뗀 룰 사본 — network: · kind: data 밖의 첫 룰을 복사해 MANIFEST · 서명을 지우고 scan --plugin 이 쓰지 않는지 한 줄로
# 남긴다(종료 · 사유 문장 · 결과 폴더). 판정은 바깥에서 한다 — bad 는 건드리지 않는다.
u=-
for y in plugins/*/plugin.yaml; do
  grep -qE "^(network:|kind: data)" "$y" && continue
  u=${y#plugins/}; u=${u%/plugin.yaml}; break
done
if [ "$u" = - ]; then
  echo "unsigned rule=- exit=- says=no out=none"
else
  mkdir -p /tmp/unsigned && cp -r "plugins/$u" "/tmp/unsigned/$u" && rm -f "/tmp/unsigned/$u/MANIFEST" "/tmp/unsigned/$u/MANIFEST.minisig"
  timeout 120 ./remedy scan --plugin "/tmp/unsigned/$u/plugin.yaml" --out-dir /tmp/unsigned-out >/tmp/unsigned.txt 2>&1; r=$?
  says=no; grep -qF -e "서명이 없어 쓰지 않았습니다" -e "is not signed, so it was not used" /tmp/unsigned.txt && says=yes
  made=none; [ -e /tmp/unsigned-out ] && made=made
  echo "unsigned rule=$u exit=$r says=$says out=$made"
fi
for c in url image container; do
  out=$(./remedy-net/remedy-net "$c" --help 2>&1); r=$?
  echo "$out" | grep "Criteria:"
  echo "$c help exit=$r"
  [ "$r" = 0 ] || bad=1
done
exit $bad' >"$OUT/package.log" 2>&1
rc=$?
[ "$rc" = 0 ] || fail=1
rules=$(grep -c 'verify exit=' "$OUT/package.log")
note "2 정식 파일 · 종료 $rc · 룰 서명 $(grep -c 'verify exit=0' "$OUT/package.log")/$rules · $(( $(date +%s) - t0 ))초"
# 룰 폴더 — 꾸러미(plugins/ 아래 폴더) · 기대(--rule-dirs · 첫 줄의 UTF-8 BOM · CR 과 빈 줄을 뗀다 — UTF-16 으로 쓴 목록은
# 이름이 어긋나 '다르다' 로 멈춘다) · 서명 확인(package.log 의 'plugins/<id>/ verify exit=0')이 같은 이름 집합이고 기대가 비지
# 않아야 같다. 수만 견주지 않는다 — 하나 빠지고 하나 는 꾸러미가 같은 수로 지나가지 않게.
lines_of() { [ -z "$1" ] && echo 0 || printf '%s\n' "$1" | wc -l | tr -d ' '; }
names_or_dash() { local s; s=$(printf '%s\n' "$1" | sed '/^$/d' | tr '\n' ' '); s=${s% }; echo "${s:--}"; }
d_exp=$(tr -d '\r' <"$RULE_DIRS" | sed '1s/^\xEF\xBB\xBF//; s/[[:space:]]*$//; /^$/d' | LC_ALL=C sort -u)
d_pkg=$(for p in "$W/new/plugins"/*/; do [ -d "$p" ] && basename "$p"; done | LC_ALL=C sort -u)
d_ver=$(sed -n 's#^plugins/\([^/]*\)/ verify exit=0$#\1#p' "$OUT/package.log" | LC_ALL=C sort -u)
d_miss=$(LC_ALL=C comm -23 <(printf '%s\n' "$d_exp") <(printf '%s\n' "$d_pkg") | sed '/^$/d')
d_extra=$(LC_ALL=C comm -13 <(printf '%s\n' "$d_exp") <(printf '%s\n' "$d_pkg") | sed '/^$/d')
d_unv=$(LC_ALL=C comm -23 <(printf '%s\n%s\n' "$d_exp" "$d_pkg" | sed '/^$/d' | LC_ALL=C sort -u) <(printf '%s\n' "$d_ver") | sed '/^$/d')
d_head="2 룰 폴더 · 기대 $(lines_of "$d_exp") · 꾸러미 $(lines_of "$d_pkg") · 서명 확인 $(lines_of "$d_ver")"
if [ -n "$d_exp" ] && [ -z "$d_miss$d_extra$d_unv" ]; then
    note "$d_head — 같다"
else
    fail=1
    note "$d_head — 다르다(꾸러미에 없다: $(names_or_dash "$d_miss") · 기대에 없다: $(names_or_dash "$d_extra") · 서명 확인 못 함: $(names_or_dash "$d_unv"))"
fi
# 서명 없는 룰 — 서명을 뗀 사본을 scan --plugin 이 쓰지 않아야 한다: 종료 5 · 서명이 없다는 사유 · 결과 폴더 없음(5 만 보면
# 관리자 문의 5 와 가려지지 않는다 — ci/release.sh 의 gate_refuses 와 같은 세 조건).
u_line=$(grep -m1 '^unsigned rule=' "$OUT/package.log")
u_rule=$(sed -n 's/^unsigned rule=\([^ ]*\) .*/\1/p' <<<"$u_line")
u_rc=$(sed -n 's/.* exit=\([^ ]*\) .*/\1/p' <<<"$u_line")
u_says=$(sed -n 's/.* says=\([^ ]*\) .*/\1/p' <<<"$u_line")
u_out=$(sed -n 's/.* out=\([^ ]*\)$/\1/p' <<<"$u_line")
u_what="종료 ${u_rc:-없음} · 사유 $([ "$u_says" = yes ] && echo 있음 || echo 없음) · 결과 폴더 $([ "$u_out" = none ] && echo 없음 || echo 생김)"
if [ -z "$u_rule" ]; then
    fail=1
    note "2 서명 없는 룰 · 컨테이너가 그 줄을 남기지 않았다($OUT/package.log) — 실패"
elif [ "$u_rule" = - ]; then
    fail=1
    note "2 서명 없는 룰 · 고를 룰이 없다(network: · kind: data 밖의 룰) — 실패"
elif [ "$u_rc" = 5 ] && [ "$u_says" = yes ] && [ "$u_out" = none ]; then
    note "2 서명 없는 룰 · $u_rule 의 서명을 뗀 사본 · $u_what — 통과"
else
    fail=1
    note "2 서명 없는 룰 · $u_rule 의 서명을 뗀 사본 — 실패($u_what)"
fi
# 룰만 바뀐 출시는 지난 공개본의 실행 파일을 그대로 싣는다(.github/workflows/release.yml) — 바이트를 먼저 견준다. 둘 다
# 같으면 통과다. 다르면 버전 줄로 까닭을 가른다 — 두 줄을 다 읽었고 엔진 버전이 다를 때만(엔진이 바뀐 출시와 견줄 때)
# 견주지 않고 그렇게 적는다. 버전 줄이 같거나 어느 한쪽을 읽지 못했으면 실패다(읽지 못한 것을 다른 것으로 치지 않는다).
same=0
cmp -s "$W/new/remedy" "$W/prev/remedy" && same=$((same + 1))
cmp -s "$W/new/remedy-net/remedy-net" "$W/prev/remedy-net/remedy-net" && same=$((same + 1))
vnew=$("$W/new/remedy" --version 2>/dev/null | sed -n 1p)
vprev=$("$W/prev/remedy" --version 2>/dev/null | sed -n 1p)
if [ "$same" = 2 ]; then
    note "2 실행 파일 · 지난 공개본과 같은 바이트 2/2"
elif [ -n "$vnew" ] && [ -n "$vprev" ] && [ "$vnew" != "$vprev" ]; then
    note "2 실행 파일 · 엔진 버전이 지난 공개본과 달라 견주지 않는다($vprev → $vnew)"
else
    fail=1
    note "2 실행 파일 · 지난 공개본과 같은 바이트 $same/2 — 실패(${vprev:-버전 줄을 읽지 못함} → ${vnew:-버전 줄을 읽지 못함})"
fi
# 메뉴의 고르는 화면이 80칸 × 24줄에서 방향키 화면인가(menu-keys-verify.sh · 목표 remedy_첫인상 F1). 1.29.1 까지의 엔진은 창보다
# 넓은 룰 줄이 하나라도 있으면 줄 입력으로 떨어진다(2026-12-02 고침) — 룰만 바뀐 출시는 지금 Latest 의 실행 파일을 실어, 그
# 엔진이 고치기 전이면 재지 않고 그렇게 적는다. 고친 뒤의 엔진(MENU_KEYS_SINCE 이상)이면 실패를 센다.
MENU_KEYS_SINCE=1.29.2
vn=$(printf '%s\n' "$vnew" | grep -m1 -oE '[0-9]+\.[0-9]+\.[0-9]+')
if [ -z "$vn" ]; then
    fail=1
    note "2 메뉴 방향키 · 새 파일의 버전 줄을 읽지 못했다 — 실패"
elif [ "$(printf '%s\n' "$MENU_KEYS_SINCE" "$vn" | sort -V | head -n 1)" != "$MENU_KEYS_SINCE" ]; then
    note "2 메뉴 방향키 · 엔진 $vn 은 고치기 전($MENU_KEYS_SINCE 아래) — 재지 않는다"
elif bash "$HERE/menu-keys-verify.sh" --pkg "$W/new" --out "$OUT/menu-keys" >"$OUT/menu-keys.log" 2>&1; then
    note "2 메뉴 방향키 · 80x24 · $(tail -n 1 "$OUT/menu-keys.log") — 통과"
else
    fail=1
    note "2 메뉴 방향키 · 80x24 · $(tail -n 1 "$OUT/menu-keys.log") — 실패($OUT/menu-keys/)"
fi

# ── 3. 기존 동작 — 지난 공개본과 '모두 검사' ─────────────────────────────────────────
mask() {
    sed -E -e 's/1\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?/V/g' \
        -e 's/[0-9]{8}T[0-9]{6}Z(-[0-9a-f]+)?/T/g' \
        -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:.]+( UTC|Z)?/T/g' \
        -e 's/run-[0-9]+-[0-9a-f]+-[0-9a-f]+/RUN/g' \
        -e 's/[0-9]+(\.[0-9]+)? ?(ms|s|초)\b/D/g' \
        -e 's/실행 기계  : [^ ]+/실행 기계  : H/' "$1"
}
mkdir -p "$OUT/scan-all"
t0=$(date +%s)
# 바탕마다 합친 종료 코드(지난 공개본 · 새 파일) — 판정은 룰마다 걸음 뒤에 한다(그 바뀜을 룰마다가 설명하는가).
declare -A ALL_RP=() ALL_RN=()
for img in debian:12 ubuntu:24.04; do
    t=$(echo "$img" | tr ':/.' '___')
    for side in prev new; do
        # 이 기계를 보는 룰 전부를 도는 줄을 고른다 — 고르는 화면을 먼저 한 번 띄워(0 = 그만두기) 읽는다. 2번이 정밀
        # 검사면 그 줄이다(엔진 1.21.0 · 맨 위가 1 빠른 검사 · 2 정밀 검사). 아니면 1번(모두 검사만 하기)이다. 끝나면
        # 메뉴로 돌아오므로 빈 줄 · 0(그만두기)으로 닫는다.
        docker run --rm --pull=never --network none -v "$W/$side:/p:ro" -v "$OUT/scan-all:/out" "$img" sh -c \
            "cp -r /p /tmp/p && cd /tmp/p && printf '0\n' | LANG=C.UTF-8 REMEDY_LANG=ko timeout 60 script -q -e -c './remedy > /tmp/chooser.txt 2>&1' /dev/null; k=1; grep -q -E '^ +2\. 정밀 검사 \(' /tmp/chooser.txt && k=2; echo \$k > /out/$t-$side.key; { printf \"\$k\n\n0\n\"; sleep 8; } | LANG=C.UTF-8 REMEDY_LANG=ko timeout 300 script -q -e -c './remedy > /out/$t-$side.txt 2>&1' /dev/null; echo \$? > /out/$t-$side.rc; chmod a+r /out/$t-$side.*" \
            </dev/null >/dev/null 2>&1
    done
    rp=$(cat "$OUT/scan-all/$t-prev.rc" 2>/dev/null || echo 없음)
    rn=$(cat "$OUT/scan-all/$t-new.rc" 2>/dev/null || echo 없음)
    kp=$(cat "$OUT/scan-all/$t-prev.key" 2>/dev/null || echo '?')
    kn=$(cat "$OUT/scan-all/$t-new.key" 2>/dev/null || echo '?')
    diff <(mask "$OUT/scan-all/$t-prev.txt") <(mask "$OUT/scan-all/$t-new.txt") >"$OUT/scan-all/$t.diff"
    ALL_RP[$img]=$rp
    ALL_RN[$img]=$rn
    note "3 모두 검사 · $img · 지난 공개본 $rp(${kp}번) · 새 파일 $rn(${kn}번) · 화면 차이 $(grep -c '^[<>]' "$OUT/scan-all/$t.diff")줄"
done
note "3 모두 검사 · $(( $(date +%s) - t0 ))초 — 화면 차이는 $OUT/scan-all/*.diff 를 보고 새 룰의 줄뿐인지 정한다"

# ── 3. 룰마다 — 그대로인 룰은 지난 공개본과 같은 종료 코드 · 새 룰 · 고친 룰은 정상 설치 기대값 표 ─────────────────
# 그 꾸러미의 리눅스 룰 id(network: · kind: data 를 빼고 platforms 에 linux 가 든 것 — clean-install.sh 와 같은 잣대).
linux_rules() {
    local y
    for y in "$1"/plugins/*/plugin.yaml; do
        [ -f "$y" ] || continue
        grep -qE '^(network:|kind: data)' "$y" && continue
        awk '/^platforms:/ { p = 1; if ($0 ~ /linux/) f = 1; next }
             p && /^[[:space:]]+-/ { if ($0 ~ /linux/) f = 1; next }
             { p = 0 }
             END { exit !f }' "$y" || continue
        basename "$(dirname "$y")"
    done
}
# 바탕 하나 · 쪽 하나(prev | new)에서 룰마다 scan — 컨테이너 하나 · 망 없음. 화면은 <t>-<쪽>-<룰>.txt, 종료 코드는 <t>-<쪽>.rc
# 의 '<룰> <코드>' 줄이다(scan 줄에 파이프를 두지 않는다 — 종료 코드가 파이프 끝의 것이 되지 않게).
scan_rules() { # 바탕 · 쪽 · 룰…
    local img=$1 side=$2 t
    shift 2
    t=$(echo "$img" | tr ':/.' '___')
    # shellcheck disable=SC2016
    docker run --rm --pull=never --network none -e RULES="$*" -e T="$t" -e SIDE="$side" -v "$W/$side:/p:ro" \
        -v "$OUT/rules3:/out" "$img" sh -c '
cp -r /p /tmp/p && cd /tmp/p || exit 1
: >"/out/$T-$SIDE.rc"
for id in $RULES; do
  [ -f "plugins/$id/plugin.yaml" ] || continue
  LANG=C.UTF-8 REMEDY_LANG=ko timeout 300 ./remedy scan --plugin "plugins/$id/plugin.yaml" --out-dir "/tmp/o/$id" >"/out/$T-$SIDE-$id.txt" 2>&1
  echo "$id $?" >>"/out/$T-$SIDE.rc"
done
chmod a+r /out/* 2>/dev/null' </dev/null >/dev/null 2>&1
}
rc_of() { awk -v id="$3" '$1 == id { v = $2 } END { print v }' "$OUT/rules3/$1-$2.rc" 2>/dev/null; } # 꼬리 · 쪽 · 룰
verdict_of() { # 화면 → `검사 완료 :` 뒤 | 마지막 빈칸 아닌 줄(clean-install.sh 와 같은 꼴)
    awk '/^검사 완료 :/ { v = $0; sub(/^검사 완료 :[[:space:]]*/, "", v) }
         NF { last = $0; sub(/^[[:space:]]+/, "", last); sub(/[[:space:]]+$/, "", last) }
         END { printf "%s | %s\n", (v == "" ? "-" : v), (last == "" ? "-" : last) }' "$1" 2>/dev/null | tr '\t\r' '  '
}
# 이 회차의 종료 코드만 읽는다 — 같은 --out 을 다시 쓰는 회차(같은 태그의 다시 하기)에서 컨테이너가 rc 를 비우기 전에 실패해도
# 지난 회차의 rc 로 견주지 않게 폴더를 비우고 짓는다.
rm -rf "$OUT/rules3"
mkdir -p "$OUT/rules3"
t0=$(date +%s)
mapfile -t ALL3 < <(linux_rules "$W/new")
mapfile -t PREV3 < <(linux_rules "$W/prev")
# 새 파일에서 리눅스 룰을 하나도 고르지 못하면(꾸러미 꼴 · platforms 적는 법이 바뀌었다) 룰마다를 재지 못한 것이다 — 통과로 두지 않는다.
if [ ${#ALL3[@]} = 0 ]; then
    fail=1
    note "3 어긋남 · 새 파일에서 리눅스 룰을 하나도 고르지 못했다 — 룰마다를 재지 못했다"
fi
# 바탕마다 룰마다의 어긋남이 있었나(모두 검사의 판정이 읽는다).
declare -A MIS3=()
SAME3=()
CHG3=()
for id in "${ALL3[@]}"; do
    if [ -d "$W/prev/plugins/$id" ] &&
        diff -rq -x MANIFEST -x MANIFEST.minisig -x RELEASE.md "$W/prev/plugins/$id" "$W/new/plugins/$id" >/dev/null 2>&1; then
        SAME3+=("$id")
    else
        CHG3+=("$id")
    fi
done
printf 'rule\timage\texit\tverdict\n' >"$OUT/rules3/table.tsv"
for img in debian:12 ubuntu:24.04; do
    t=$(echo "$img" | tr ':/.' '___')
    [ ${#SAME3[@]} = 0 ] || scan_rules "$img" prev "${SAME3[@]}"
    [ ${#ALL3[@]} = 0 ] || scan_rules "$img" new "${ALL3[@]}"
    same=0
    for id in "${ALL3[@]}"; do
        rn=$(rc_of "$t" new "$id")
        if [ -z "$rn" ]; then
            fail=1
            MIS3[$img]=1
            note "3 어긋남 · $img · $id · 새 파일의 종료 코드를 받지 못했다"
            continue
        fi
        case " ${CHG3[*]} " in
            *" $id "*)
                printf '%s\t%s\t%s\t%s\n' "$id" "$img" "$rn" "$(verdict_of "$OUT/rules3/$t-new-$id.txt")" >>"$OUT/rules3/table.tsv"
                continue ;;
        esac
        rp=$(rc_of "$t" prev "$id")
        if [ "$rp" = "$rn" ]; then
            same=$((same + 1))
        else
            fail=1
            MIS3[$img]=1
            note "3 어긋남 · $img · $id · 지난 공개본 ${rp:-없음} · 새 파일 $rn"
        fi
    done
    note "3 룰마다 · $img · 그대로 ${#SAME3[@]}(같은 종료 $same) · 새 룰 · 고친 룰 ${#CHG3[@]}"
done
jrc=0
if [ ${#CHG3[@]} -gt 0 ]; then
    jout=$(bash "$HERE/clean-install.sh" --judge "$OUT/rules3/table.tsv" --rules "$(IFS=,; echo "${CHG3[*]}")" \
        --images debian:12,ubuntu:24.04 --expect "$EXPECT" --mode pr --out "$OUT/rules3" 2>&1) || jrc=$?
    while IFS= read -r l; do note "$l"; done < <(printf '%s\n' "$jout" | sed -n 's/^  실패 /3 표 실패 · /p; s/^  알림 /3 표 알림 · /p')
    note "3 룰마다 표 · 새 룰 · 고친 룰 ${CHG3[*]} · 종료 $jrc · $(printf '%s\n' "$jout" | sed '/^[[:space:]]*$/d' | tail -n 1)"
    [ "$jrc" = 0 ] || fail=1
else
    note "3 룰마다 표 · 새 룰 · 고친 룰 없음"
fi
gone=$(comm -23 <(printf '%s\n' "${PREV3[@]}" | LC_ALL=C sort) <(printf '%s\n' "${ALL3[@]}" | LC_ALL=C sort) | tr '\n' ' ')
[ -z "${gone// /}" ] || note "3 룰마다 · 지난 공개본에만 있는 룰(새 파일에 없다 — 적기만): $gone"
note "3 룰마다 · $(( $(date +%s) - t0 ))초 — 화면 · 종료 코드는 $OUT/rules3/"

# ── 3. 모두 검사의 판정 — 룰마다 뒤에 ──────────────────────────────────────────────────────────────
# 합친 종료 코드는 지난 공개본과 같아야 한다. 다르면 새 룰 · 고친 룰이나 거둔 룰(지난 공개본에만 있는 룰)이 있고 그 바탕의
# 룰마다 판정(그대로인 룰은 지난 공개본과 같은 종료 · 새 룰 · 고친 룰은 표)이 통과했을 때만 그 룰들이 설명하는 바뀜으로 보고
# 알림만 남긴다 — 메뉴의 합침 차례(crates/remedy-cli 의 all_scans_code)를 여기서 다시 짜지 않는다. 종료 코드를 받지 못한 쪽이
# 있거나 지난 공개본을 재지 못했거나(엔진 종료 코드 0 ~ 7 밖 — 124 시한 · 125 ~ 127 실행 실패 · 128 이상 신호) 새 파일의 값이
# scan 의 판정 값(0 · 2 · 3 · 6) 밖이거나 설명할 룰이 없거나 룰마다가 실패한 바뀜은 실패다. 지난 공개본의 값은 0 ~ 7 안이면
# 판정 값 밖(4 · 5 · 7)이어도 된다 — 그 값을 내던 룰을 고치거나 거두는 출시가 바로 그 값을 바꾼다.
why3=""
[ ${#CHG3[@]} = 0 ] || why3="새 룰 · 고친 룰 ${CHG3[*]}"
[ -z "${gone// /}" ] || why3+="${why3:+ / }거둔 룰 ${gone% }"
num='^[0-9]+$'
for img in debian:12 ubuntu:24.04; do
    rp=${ALL_RP[$img]}
    rn=${ALL_RN[$img]}
    [ "$rp" != "$rn" ] || [[ ! $rn =~ $num ]] || continue
    if [[ ! $rn =~ $num ]]; then
        why="새 파일의 종료 코드를 받지 못했다"
    elif [[ ! $rp =~ $num ]]; then
        why="지난 공개본의 종료 코드를 받지 못했다"
    elif [ "$rp" -gt 7 ]; then
        why="지난 공개본의 모두 검사를 재지 못했다(종료 $rp — 엔진 종료 코드 0 ~ 7 밖: 124 시한 · 125 ~ 127 실행 실패 · 128 이상 신호)"
    elif [[ ! " 0 2 3 6 " =~ " $rn " ]]; then
        why="새 파일의 0 · 2 · 3 · 6 밖 종료 코드는 룰이 설명하지 못한다"
    elif [ -z "$why3" ]; then
        why="새 룰 · 고친 룰 · 거둔 룰이 없는데 바뀌었다"
    elif [ "$jrc" != 0 ] || [ -n "${MIS3[$img]:-}" ] || [ ${#ALL3[@]} = 0 ]; then
        why="룰마다 판정이 실패해 바뀜을 설명하지 못한다($why3)"
    else
        note "3 모두 검사 · $img · 합친 코드가 바뀌었다($why3 이 설명 — 룰마다 판정 통과)"
        continue
    fi
    fail=1
    note "3 모두 검사 실패 · $img · 지난 공개본 $rp · 새 파일 $rn · $why"
done

note "끝 $(date '+%Y-%m-%d %H:%M:%S') · 기계 판정 $([ "$fail" = 0 ] && echo 통과 || echo 실패)"
exit "$fail"
