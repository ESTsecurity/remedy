#!/bin/bash
# 출시의 리눅스 rc 묶음 — 지난 공개본(A)과 이번 판(B)을 나란히 재는 단계들(docs/개발-안내.md "출시 검증" · 단계 수는 하네스
# 머리 줄로 찾는 새 룰 하네스만큼 늘어 글자로 적지 않는다 — 결과의 summary.txt 가 센다).
#
# 호스트(WSL · 기본 사용자)에서, 저장소 루트:
#
#   bash testbed/harness/linux/rc-bundle.sh --new <이번 판 remedy-linux-x64.tar.gz> \
#        --prev <지난 공개본 remedy-linux-x64.tar.gz> --out <결과 폴더> [--inputs <입력 폴더>] \
#        [--engine-bin <엔진 하네스용 remedy>]
#
# `--new` 는 rc(평소 경로) 또는 공개한 판(긴급 경로의 미룬 검증)을 **내려받은 그 파일**이고, `--prev` 는 지금 Latest 의
# 앞 공개본이다. 단계마다 내려받은 실행 파일을 일회용 컨테이너에서 돌린다 — engine 단계만 다르다(아래 *engine 단계의
# 실행 파일*). `--inputs` 는 시료를 두는
# 폴더다(기본 `testbed/harness/results/rc-inputs` — 커밋하지 않는 자리): `jars/` 는 log4j 하네스가 Maven Central 에서
# 받고(없는 것만), `images/` 는 원격 A/B 가 읽는 이미지 tar 여덟을 `rc/save-images.sh` 가 만든다(없는 것만). Windows 랩
# 묶음(`host/Invoke-RcBundle.ps1`)도 같은 폴더를 읽으므로 **리눅스를 먼저** 돌린다.
#
# 망이 든다 — 설치 경우의 apt · dnf · yum · apk 와 처음 받는 jar · 이미지. 하네스 이미지(OpenSSH · Apache)는 처음 한 번
# 짓는다. 그 밖의 이미지(이 파일 · rc/ 단계와 도는 하네스 머리 줄의 `# 이미지:`)는 미리 받아 둔다(없으면 단계를 돌기 전에
# 멈추고 `docker pull` 할 것을 적는다). **Windows 랩 묶음과 겹쳐 돌리지
# 않는다**(메모리가 모자라 링커 · WSL 이 죽은 일이 있다). 끝나면 root 로 WSL 페이지 캐시를 비운다:
# `wsl -u root -e sh -c 'echo 3 > /proc/sys/vm/drop_caches'`.
#
# # 단계
#
#   하네스    engine(invoke-linux-verify) · cwpdoor(메뉴 Ctrl+C 포함) · ebury · log4j · openssh · apache · java4shell · nginx ·
#             php2611(PHP 11월 보안 업데이트) · tomcat ·
#             net-apache(remedy-net 의 이미지 · 컨테이너 Apache — `net-apache-verify.sh` · 코어 1.18.0) — B 의 정적 실행
#             파일과 B 꾸러미의 **배포 키로 서명된** 룰 · 판정 기준으로(engine 은 아래). 새 룰에 하네스가 생기면 여기에 한
#             줄 더한다
#   A/B       ab-installs(실제 설치 21) · ab-changed(패키지와 다른 실행 파일) · ab-outside(선언 밖 · 도는 프로세스) ·
#             stale(지워진 옛 파일) · sources(systemd 유닛) · init(SysV · OpenRC · Upstart · Apache 설정) ·
#             sudo-ab(실제 sudo 로 동반 프로그램 띄우기) · net-ab(remedy-net url · image · container)
#   그 밖     centos7(glibc 2.17 에서 정적 실행 파일 · 메뉴 없이 원격 점검 → 6) · net-no-criteria(판정 기준 폴더가 없으면
#             약관 전에 4) · menu-keys(메뉴의 고르는 화면 셋이 80칸 × 24줄에서 방향키 화면인가 — B 만 · 정한 값 ·
#             1.29.2 아래 엔진이면 해당 없음)
#
# # engine 단계의 실행 파일
#
# 엔진 하네스(`verify-linux.sh`)는 하네스의 룰(서명 없음)을 명령줄로 준다. 배포 키 앵커가 박힌 B 의 실행 파일은 엔진
# 1.29.0 부터 명령줄로도 서명 없는 룰 폴더를 쓰지 않으므로, 이 단계만 **B 와 같은 엔진 판의 앵커 없는 musl 개발 빌드**로
# 돈다(PR CI 의 리눅스 룰 하네스와 같은 빌드). `--engine-bin` 이 없으면 지금 트리를 `musl-dev-build.sh` 로 짓는다 — 엔진
# 출시의 rc 는 그 커밋에서 돈다(망이 든다 — 그 스크립트가 musl-tools 를 apt 로 깐다). 러너(`deferred-linux.yml`)는 B 가
# 싣는 엔진 판의 `v<엔진 버전>` 태그에서 지어 넘긴다 — 룰만 바뀐 출시를 이 PC 에서 돌 때(러너가 돌지 못한 날)도 그 태그의
# 트리에서 `musl-dev-build.sh` 로 지어 준다. 그 실행 파일의 판이 B 의 판과 다르면 다른 엔진을 재게 되므로 단계를 돌기 전에
# 멈춘다(2) — 이 확인은 판 문자열만 본다(같은 판 번호의 다른 커밋은 가르지 못한다). 지은 시간은 summary.txt 의 둘째 줄이 적는다.
#
# # 판정
#
# 하네스는 제 종료 코드(0 = 칸 모두 통과). A/B 는 단계의 summary.txt 의 `A=코드 B=코드` 짝이 **모두 같아야** 하고 빈 칸
# (코드가 숫자가 아닌 짝 · ab-installs 의 결과 JSON 이 A · B 어느 쪽이든 0바이트인 `(A NB · B NB)`) · 준비 실패(`setup=failed`) ·
# 컨테이너 실패(`docker=1` 이상)가 없어야 한다. 더 보는 칸이 있는 단계 둘 — sudo-ab 는 결과 폴더의 소유자 · 권한 트리 차이
# (`tree-diff=` 가 0 아닌 수면 다름 · `none` 은 트리를 재지 않는 경우라 세지 않는다 · 2026-12-21)와 c8 의 중단 기록 둘,
# net-ab 는 화면 · JSON 차이(`same N · different 0` 이 아니면 다름). 그 밖의 화면 · JSON 차이(`screen-diff` · `json-diff`)는
# 판정하지 않는다 — 새 룰의 줄(메뉴 번호 밀림 등)뿐인지 사람이 본다(`host/ab-pairs.py` 가 짝 파일의 남은 차이를 모은다).
# 결과 폴더의 `summary.txt` 가 단계마다 `통과 · 다름 · 실패` 를 적는다. 종료 코드: 0 = 모두 통과 · 1 = 실패나 다름이 있다(다름은 의도한 변경인지 본다 —
# 룰만 바꾼 출시라면 다름도 실패다 · 다만 remedy-net 기준 데이터 룰을 고친 출시의 net-ab 는 그 값이 바꾼 차이만 의도한
# 변경이다 — docs/개발-안내.md "출시 검증") · 2 = 인자 · 준비가 모자라 시작하지 않았다.
set -u

NEW=""
PREV=""
OUT=""
INPUTS=""
ENGINE_BIN=""
while [ $# -gt 0 ]; do
    case "$1" in
        --new) NEW=$2; shift 2 ;;
        --prev) PREV=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --inputs) INPUTS=$2; shift 2 ;;
        --engine-bin) ENGINE_BIN=$2; shift 2 ;;
        *) echo "모르는 인자: $1" >&2; exit 2 ;;
    esac
done
[ -f "$NEW" ] || { echo "--new <이번 판 tar.gz> 가 필요하다" >&2; exit 2; }
[ -f "$PREV" ] || { echo "--prev <지난 공개본 tar.gz> 가 필요하다" >&2; exit 2; }
[ -n "$OUT" ] || { echo "--out <결과 폴더> 가 필요하다" >&2; exit 2; }
[ -z "$ENGINE_BIN" ] || [ -x "$ENGINE_BIN" ] || { echo "--engine-bin 이 실행 파일이 아니다: $ENGINE_BIN" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
[ -n "$INPUTS" ] || INPUTS="$REPO/testbed/harness/results/rc-inputs"
NEW=$(cd "$(dirname "$NEW")" && pwd)/$(basename "$NEW")
PREV=$(cd "$(dirname "$PREV")" && pwd)/$(basename "$PREV")
[ -z "$ENGINE_BIN" ] || ENGINE_BIN=$(cd "$(dirname "$ENGINE_BIN")" && pwd)/$(basename "$ENGINE_BIN")

command -v docker >/dev/null || { echo "docker 가 없다" >&2; exit 2; }
# rc/ 단계와 이 파일이 --pull=never 로 쓰는 이미지.
NEED="debian:12 ubuntu:24.04 alpine:3.22 centos:7 almalinux:8 rockylinux:8 rockylinux:9 oraclelinux:8 oraclelinux:9
amazonlinux:2 amazonlinux:2023 opensuse/leap:15.6 registry.access.redhat.com/ubi9/ubi:latest php:8.3.35-cli php:8.3.36-cli
php:8.3.36-fpm php:8.2-apache node:22.18.0-bookworm-slim node:22.23.4-bookworm-slim tomcat:9.0-jdk11 docker:dind
httpd:2.4.65 httpd:2.4.71 eclipse-temurin:17-jre eclipse-temurin:21-jre eclipse-temurin:25-jre amazoncorretto:21
amazoncorretto:17"
missing=""
for i in $NEED; do docker image inspect "$i" >/dev/null 2>&1 || missing="$missing $i"; done
# 이 묶음이 도는 하네스가 머리 10줄의 `# 이미지:` 에 적은 이미지도 시작할 때 본다(2026-11-23) — 하네스는 제 이미지를 그 단계에서야
# 확인해, 없으면 앞 단계가 다 돈 뒤 0초에 종료 2(준비 실패)로 멈췄다(php2611 · `php:8.2.35-apache`). 아래 단계의 손으로 적은
# 하네스(단계를 더하면 이 목록에도)와 머리 40줄에 `# rc 묶음:` 줄을 단 하네스만 센다.
rc_harnesses() {
    local h
    for h in invoke-linux cwpdoor ebury log4j openssh apache java4shell nginx php-2026-11 net-apache menu-keys; do
        echo "$HERE/$h-verify.sh"
    done
    for h in "$HERE"/*.sh; do
        if sed -n '1,40p' "$h" | grep -q '^# rc 묶음: '; then echo "$h"; fi
    done
}
for i in $(rc_harnesses | while read -r h; do [ -f "$h" ] && sed -n '1,10{s/^# 이미지: //p}' "$h"; done |
    tr ' ' '\n' | sed '/^$/d' | sort -u); do
    case " $(echo $NEED) $missing " in *" $i "*) continue ;; esac
    docker image inspect "$i" >/dev/null 2>&1 || missing="$missing $i"
done
# `RC_PULL=1` 이면 없는 이미지를 받고 잇는다 — 빈 자리에서 도는 러너(`.github/workflows/deferred-linux.yml`)의 길이다.
if [ -n "$missing" ] && [ "${RC_PULL:-}" = 1 ]; then
    for i in $missing; do
        docker pull -q "$i" >/dev/null || { echo "$i 를 받지 못했다" >&2; exit 2; }
        echo "받음 $i"
    done
    missing=""
fi
if [ -n "$missing" ]; then
    echo "이미지가 없다 — 받고 다시 돌린다:" >&2
    for i in $missing; do echo "  docker pull $i" >&2; done
    exit 2
fi

mkdir -p "$OUT" "$INPUTS/jars"
OUT=$(cd "$OUT" && pwd)
INPUTS=$(cd "$INPUTS" && pwd)
SUM=$OUT/summary.txt
: >"$SUM"
note() { echo "$*" | tee -a "$SUM"; }
FAILED=""
DIFFERS=""

IMAGES="$INPUTS/images"
TARS="node-22.23.4 alpine-3.22 ubuntu-24.04 oraclelinux-9 php-8.3.36-cli php-8.2-apache php-8.3.35-cli node-22.18.0"
for t in $TARS; do
    [ -s "$IMAGES/$t.tar" ] && continue
    echo "이미지 tar 를 만든다: $IMAGES"
    bash "$HERE/rc/save-images.sh" "$IMAGES" >"$OUT/save-images.log" 2>&1 || {
        echo "이미지 tar 를 만들지 못했다 — $OUT/save-images.log" >&2
        exit 2
    }
    break
done

# B 를 한 번 풀어 둔다 — 하네스와 폴더를 받는 A/B 가 쓴다. 컨테이너가 root 로 쓰지 않는 자리다.
X=$(mktemp -d /tmp/remedy-rc.XXXXXX)
cleanup() { rm -rf "$X" "$X.engine"; }
trap cleanup EXIT
tar -xzf "$NEW" -C "$X" --strip-components=1 || { echo "--new 를 풀지 못했다" >&2; exit 2; }
mkdir -p "$X.prev" && tar -xzf "$PREV" -C "$X.prev" --strip-components=1 || { rm -rf "$X.prev"; echo "--prev 를 풀지 못했다" >&2; exit 2; }
PREV_VERSION=$("$X.prev/remedy" --version 2>/dev/null | head -1)
rm -rf "$X.prev"

# engine 단계의 실행 파일(머리말 *engine 단계의 실행 파일*) — 판은 `verify-linux.sh` 와 같은 꼴로 읽는다.
engine_version() {
    "$1" --version 2>/dev/null | sed -nE 's/.* ([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?) \(remedy\).*/\1/p' | head -1
}
if [ -n "$ENGINE_BIN" ]; then
    ENGINE_FROM="--engine-bin"
else
    t0=$(date +%s)
    bash "$HERE/musl-dev-build.sh" "$X.engine" >"$OUT/engine-build.log" 2>&1 ||
        { echo "엔진 하네스용 개발 빌드를 짓지 못했다 — $OUT/engine-build.log" >&2; exit 2; }
    ENGINE_BIN=$X.engine/remedy
    ENGINE_FROM="지금 트리를 지음 $(( $(date +%s) - t0 ))초"
fi
NEW_ENGINE=$(engine_version "$X/remedy")
BIN_ENGINE=$(engine_version "$ENGINE_BIN")
if [ -z "$NEW_ENGINE" ] || [ "$NEW_ENGINE" != "$BIN_ENGINE" ]; then
    echo "엔진 하네스 실행 파일의 판(${BIN_ENGINE:-읽지 못함})이 이번 판(${NEW_ENGINE:-읽지 못함})과 다르다 —" \
        "그 판의 v 태그에서 지어 --engine-bin 으로 준다" >&2
    exit 2
fi
note "시작 $(date '+%Y-%m-%d %H:%M:%S') · 이번 판 $("$X/remedy" --version 2>/dev/null | head -1) · 지난 공개본 $PREV_VERSION"
note "엔진 하네스 실행 파일 $BIN_ENGINE · 앵커 없는 개발 빌드 · $ENGINE_FROM"

# 단계 하나: 이름 · 판정 함수 · 명령… — 기록은 <결과>/<이름>.log, 자세한 결과는 <결과>/<이름>/
step() {
    local name=$1 judge=$2 t0 rc verdict memo
    shift 2
    t0=$(date +%s)
    (cd "$REPO" && "$@") >"$OUT/$name.log" 2>&1
    rc=$?
    memo=$("$judge" "$name" "$rc")
    case $? in
        0) verdict=통과 ;;
        3) verdict=다름; DIFFERS="$DIFFERS $name" ;;
        *) verdict=실패; FAILED="$FAILED $name" ;;
    esac
    note "$name $verdict exit=$rc $(( $(date +%s) - t0 ))s $(date +%H:%M:%S) $memo"
}
# 하네스: 제 종료 코드. 기록의 마지막 `통과 N · 실패 M` 줄을 메모로 남긴다.
by_exit() {
    grep -oE '통과 [0-9]+ · 실패 [0-9]+.*' "$OUT/$1.log" 2>/dev/null | tail -1
    [ "$2" = 0 ]
}
# A/B: 단계의 summary.txt 에서 종료 코드 짝(`A=코드 B=코드`)을 견준다.
# 0 = 모두 같다 · 3 = 다른 짝이 있다 · 1 = 잰 것이 없다 · 빈 칸이 있다 · 준비나 컨테이너가 실패했다
# 빈 칸은 코드가 숫자가 아닌 짝과, 결과 JSON 의 크기 칸(ab-installs 의 `(A NB · B NB)` — 2026-12-21 전의 꼴은 B 만 `(NB)`)이
# 어느 쪽이든 0 인 것이다 — 한쪽이라도 비면 JSON 을 견주지 못한 것이다(amazonlinux:2023 이 1.39.0 ~ 1.39.2 의 rc 에서 양쪽 0바이트였다).
by_pairs() {
    local s="$OUT/$1/summary.txt" all pairs blank empty differ setup dock
    [ -s "$s" ] || { echo "summary.txt 가 없다"; return 1; }
    all=$(grep -oE '(^|[ |])A=[^ |]* B=[^ |]*' "$s" | sed -E 's/^[ |]//')
    pairs=$(printf '%s\n' "$all" | grep -c .)
    blank=$(printf '%s\n' "$all" | grep . | grep -vcE '^A=-?[0-9]+ B=-?[0-9]+$')
    empty=$(grep -oE '\((A [0-9]+B · B [0-9]+B|[0-9]+B)\)' "$s" | grep -cE '(\(|A |B )0B')
    blank=$((blank + empty))
    differ=$(printf '%s\n' "$all" | grep -E '^A=-?[0-9]+ B=-?[0-9]+$' | sed -E 's/^A=(-?[0-9]+) B=(-?[0-9]+)$/\1 \2/' |
        awk '$1 != $2' | wc -l)
    setup=$(grep -c 'setup=failed' "$s")
    dock=$(grep -cE 'docker=[1-9]' "$s")
    echo "짝 $pairs · 다름 $differ · 빈 칸 $blank$([ "$empty" = 0 ] || echo "(결과 JSON 0바이트 $empty)") ·" \
        "준비 실패 $setup · 컨테이너 실패 $dock"
    [ "$pairs" -gt 0 ] && [ "$blank" = 0 ] && [ "$setup" = 0 ] && [ "$dock" = 0 ] || return 1
    [ "$differ" = 0 ] || return 3
}
# sudo-ab: 종료 코드 짝에 더해 c8 의 중단 기록 둘(없으면 실패)과 결과 폴더 트리 차이(`tree-diff=` 가 0 이 아닌 경우가 있으면
# 다름 · 2026-12-21 — 그 전에는 보지 않아 소유자 · 권한이 바뀌어도 통과했다. `none` 은 트리가 없는 경우라 세지 않는다).
by_sudo() {
    local memo rc c8 tree
    memo=$(by_pairs "$1" "$2")
    rc=$?
    c8=$(grep '^c8 interrupted' "$OUT/$1/summary.txt" 2>/dev/null | grep -o '"interrupted": *true' | wc -l)
    tree=$(grep -oE 'tree-diff=[0-9]+' "$OUT/$1/summary.txt" 2>/dev/null | grep -vc '=0$')
    echo "$memo · c8 중단 기록 $c8/2 · 트리 다름 $tree"
    [ "$c8" = 2 ] || return 1
    [ "$rc" = 0 ] && [ "$tree" != 0 ] && return 3
    return "$rc"
}
by_net() {
    local memo rc
    memo=$(by_pairs "$1" "$2")
    rc=$?
    grep -q '^same [0-9]* · different 0$' "$OUT/$1/summary.txt" || { echo "$memo · 화면이나 JSON 이 다른 경우가 있다"; [ "$rc" = 1 ] && return 1; return 3; }
    echo "$memo"
    return "$rc"
}
by_centos7() { grep -q '^scan exit 6$' "$OUT/$1.log" && grep -q '^result file ok$' "$OUT/$1.log"; }
by_no_criteria() { grep -q '^url exit 4$' "$OUT/$1.log" && grep -q '^no result folder$' "$OUT/$1.log"; }

L=testbed/harness/linux
step engine by_exit bash $L/invoke-linux-verify.sh --bin "$ENGINE_BIN" --tag rc-engine
step cwpdoor by_exit bash $L/cwpdoor-verify.sh --bin "$X/remedy" --plugins "$X/plugins" --menu-ctrlc --out "$OUT/cwpdoor"
step ebury by_exit bash $L/ebury-verify.sh --bin "$X/remedy" --plugins "$X/plugins" --out "$OUT/ebury"
step log4j by_exit bash $L/log4j-verify.sh --bin "$X/remedy" --plugins "$X/plugins" --jars "$INPUTS/jars" --out "$OUT/log4j"
step openssh by_exit bash $L/openssh-verify.sh --bin "$X/remedy" --plugins "$X/plugins" --out "$OUT/openssh"
step apache by_exit bash $L/apache-verify.sh --bin "$X/remedy" --plugins "$X/plugins" --out "$OUT/apache"
step java4shell by_exit bash $L/java4shell-verify.sh --bin "$X/remedy" --plugins "$X/plugins" --out "$OUT/java4shell"
step nginx by_exit bash $L/nginx-verify.sh --bin "$X/remedy" --plugins "$X/plugins" --out "$OUT/nginx"
step php2611 by_exit bash $L/php-2026-11-verify.sh --bin "$X/remedy" --plugins "$X/plugins" --out "$OUT/php2611"
# 메뉴의 고르는 화면 셋이 80칸 × 24줄에서 방향키 화면인가(menu-keys-verify.sh · 목표 remedy_첫인상 F1) — B 만 정한 값으로 잰다.
# 1.29.1 까지의 엔진은 그 창에서 룰 고르기가 줄 입력이라(2026-12-02 고침) A/B 가 아니다. B 가 고치기 전 엔진이면(룰만 바뀐
# 출시의 미룬 검증이 싣는 옛 Latest) 재지 않고 그렇게 적는다 — 통과로도 실패로도 세지 않는다.
MENU_KEYS_SINCE=1.29.2
by_keys() { tail -n 1 "$OUT/$1.log" 2>/dev/null; [ "$2" = 0 ]; }
if [ "$(printf '%s\n' "$MENU_KEYS_SINCE" "$NEW_ENGINE" | sort -V | head -n 1)" = "$MENU_KEYS_SINCE" ]; then
    step menu-keys by_keys bash $L/menu-keys-verify.sh --pkg "$X" --out "$OUT/menu-keys"
else
    note "menu-keys 해당 없음 · 엔진 $NEW_ENGINE 은 고치기 전($MENU_KEYS_SINCE 아래) — 재지 않는다"
fi
# 머리 줄로 찾는 새 룰 하네스(2026-11-21) — 새 룰 PR 이 이 스크립트를 고치지 않게(셋이 함께 지으면 이 자리가 부딪혔다), 하네스
# 머리 40줄 안의 `# rc 묶음: <단계 이름>` 줄을 읽어 손으로 적은 하네스 뒤에 이름순으로 돈다. 표준 인자(`--bin` · `--plugins` ·
# `--out`)를 받는 하네스여야 한다. 손으로 적은 단계와 이름이 같으면 두 번 돌지 않는다.
for h in "$L"/*.sh; do
    stage=$(sed -n '1,40s/^# rc 묶음: *\([a-z0-9][a-z0-9-]*\).*/\1/p' "$h" | head -1)
    [ -n "$stage" ] || continue
    case " cwpdoor ebury log4j openssh apache java4shell nginx php2611 engine " in *" $stage "*) continue ;; esac
    step "$stage" by_exit bash "$h" --bin "$X/remedy" --plugins "$X/plugins" --out "$OUT/$stage"
done
# apache 단계가 지은 하네스 이미지를 쓴다 — 그 뒤에 둔다. tar 는 Windows 묶음도 읽는다(`apache-images`).
step net-apache by_exit bash $L/net-apache-verify.sh --bin "$X/remedy-net/remedy-net" \
    --criteria "$X/plugins/remedy-net-criteria" --images "$INPUTS/apache-images" --out "$OUT/net-apache"
step tomcat by_exit bash $L/rc/tomcat.sh "$X" "$INPUTS/jars" "$OUT/tomcat"
step ab-installs by_pairs bash $L/rc/ab-installs.sh "$PREV" "$NEW" "$OUT/ab-installs"
step ab-changed by_pairs env OL_IMAGE=oraclelinux:8 bash $L/rc/ab-changed.sh "$PREV" "$X" "$OUT/ab-changed"
step ab-outside by_pairs bash $L/rc/ab-outside.sh "$PREV" "$NEW" "$OUT/ab-outside"
step stale by_pairs bash $L/rc/ab-stale.sh "$PREV" "$X" "$OUT/stale"
step sources by_pairs bash $L/rc/ab-sources.sh "$PREV" "$X" "$OUT/sources"
step init by_pairs bash $L/rc/ab-init.sh "$PREV" "$X" "$OUT/init"
step sudo-ab by_sudo bash $L/rc/ab-sudo.sh "$PREV" "$NEW" "$OUT/sudo-ab"
# CentOS 7(glibc 2.17): 정적 실행 파일이 돈다 · 메뉴 없는 원격 점검은 동반 프로그램을 거쳐 6
step centos7 by_centos7 docker run --rm --pull=never -v "$X:/p:ro" centos:7 sh -c \
    'cd /tmp && /p/remedy-net/remedy-net --version | grep -m1 -E "[0-9]+\.[0-9]+"; cp -r /p /tmp/p && cd /tmp/p && ./remedy scan --plugin plugins/php2shell-url-check/plugin.yaml --out-dir /tmp/o --url http://127.0.0.1:9/ --consent y; echo "scan exit $?"; ls /tmp/o/remedy-net-url-*.json > /dev/null && echo "result file ok"'
step net-ab by_net bash $L/rc/ab-net.sh "$PREV" "$NEW" "$IMAGES" "$OUT/net-ab"
# 판정 기준 폴더가 없는 꾸러미 — 동반 프로그램이 약관 전에 4 로 거절해야 한다
step net-no-criteria by_no_criteria docker run --rm --pull=never -v "$X:/p:ro" debian:12 sh -c \
    'cp -r /p /tmp/p && rm -rf /tmp/p/plugins/remedy-net-criteria && cd /tmp/p && ./remedy-net/remedy-net url --url http://127.0.0.1:9/ --consent y --out-dir /tmp/o; echo "url exit $?"; [ -e /tmp/o ] && echo "result folder exists" || echo "no result folder"'

if [ -z "$FAILED$DIFFERS" ]; then
    note "끝 $(date '+%Y-%m-%d %H:%M:%S') · 모두 통과"
    exit 0
fi
note "끝 $(date '+%Y-%m-%d %H:%M:%S') ·${FAILED:+ 실패:$FAILED}${DIFFERS:+ · 다름:$DIFFERS}"
note "다름은 그 단계의 summary.txt 에서 A 와 B 가 다른 줄을 보고 의도한 변경인지 정한다"
exit 1
