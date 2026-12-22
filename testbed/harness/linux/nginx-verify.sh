#!/bin/bash
# 룰: nginx2root-check-linux — 묶어 낸 출시(ci/batch.sh)가 바뀐 룰의 필수 점검 ① 로 이 하네스를 찾는다(--bin · --plugins · --out)
# 이미지: debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75 ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b rockylinux@sha256:d7be1c094cc5845ee815d4632fe377514ee6ebcf8efaed6892889657e5ddaaa6 alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
# nginx2root 점검 룰(nginx2root-check-linux)을 배포판 컨테이너에서 잰다.
#
# 호스트(WSL)에서, 저장소 루트:
#
#   bash testbed/harness/linux/nginx-verify.sh --bin <remedy> --plugins <nginx2root-check-linux 가 든 폴더> \
#        [--out <결과 폴더>]
#
# `--bin` 은 **musl 정적** remedy 다(Alpine 에서도 돈다 — 개발 빌드는 `musl-dev-build.sh`). `--plugins` 는
# `nginx2root-check-linux/` 를 담은 폴더다(저장소의 `plugins/` 나 내려받아 푼 꾸러미의 `plugins/`). 처음 한 번은 배포판
# 저장소에 닿아야 한다 — nginx 를 깐 이미지와 rpmbuild 를 깐 이미지를 지어 두고(`remedy-harness/nginx:*`), 다음부터는 그
# 이미지를 쓴다. 바탕 이미지는 미리 받아 둔다(머리의 `# 이미지:` 줄).
#
# # 무해한가
#
# **실검체는 없다.** 이미지는 배포판 저장소의 nginx 를 그대로 깐 것이다. 그 밖의 경우는 **자리 채우기**다 — dpkg · apk 는
# 패키지 기록의 판 줄만 바꾸고, RPM 은 이름 · 판 · 공급사만 있는 빈 rpm 을 지어 넣고, 직접 빌드는 서버 판 문자열
# (`nginx/<판>`)만 담은 작은 파일이다. 도는 프로세스가 필요한 경우는 `sleep` 을 nginx 이름으로 복사해 띄운다(nginx 를 띄우지
# 않는다). 경우마다 네트워크 없는 일회용 컨테이너에서 remedy 가 읽기만 한다(RPM 은 컨테이너 넷이 나눠서 넣고 재고 지우기를
# 되풀이한다).
#
# # 무엇을 고정하나
#
# 바탕 이미지는 다이제스트로, 판정 칸(D · E · R)은 판 문자열로 고정한다. 깐 그대로의 칸(B 의 앞 넷)만 그날의 배포판 저장소가
# 주는 판이다 — 그 판이 고친 판 이상인지 A 가 배포판 자신의 비교로 먼저 재고, 깐 판을 `installed-<이미지>.txt` 와 그 칸의 메모에
# 남긴다. 고친 판과 바로 앞 판의 근거(공지 번호 · 연 주소)는 룰의 `RELEASE.md` 에 있다.
#
# # 무엇을 재나
#
#   A  이미지 5 — 깐 nginx 가 그 배포판의 고친 판 이상(Debian 12 · Ubuntu 24.04 · Rocky 9 · Alpine 3.22) · rpmbuild 이미지에
#      nginx 없음
#   B  패키지 13 — 배포판 넷 깐 그대로 0 · nginx.org 꼴 1.31.8 2 · 1.31.9 0 · stable 1.30.7 0 · 1.30.6 2 · Alpine 1.31.9-r0 꼴
#      0 · Alpine 의 고친 꼴 1.30.7-r0 0 · Debian 1.31.9 꼴 0 · 1.29.x 2(고친 판 없는 갈래) · 옛 0.7.x 꼴 2
#   D  dpkg 36 — 고친 판과 바로 앞 판: Debian 10 ~ 13 · unstable · Ubuntu 14.04 ~ 26.10(ESM 포함) · 지원이 끝난 Debian 9 이하와
#      중간 릴리스 2 · 고친 판을 모르는 꼴(PPA · backports · 개발 중인 Ubuntu) 6 — PPA 라도 상류의 고친 판 이상이면 0
#   E  apk 7 — 고친 판과 바로 앞 판: Alpine 3.21 · 3.22/3.23 · nginx.org 의 Alpine 꼴 · mainline 의 영향 판 1.31.8
#   R  rpm 102 — 고친 판과 바로 앞 판: RHEL(부 판 · 모듈 스트림마다) · Rocky · AlmaLinux · Oracle · SUSE · Amazon · Fedora ·
#      nginx.org · 지원이 끝난 스트림과 배포판 2 · 고친 판을 모르는 꼴(CentOS Stream · 모르는 공급사 · 새 스트림) 6
#   X  직접 빌드 10 — 1.31.8 2 · 1.31.9 0 · stable 1.30.7 0 · 1.30.6 2 · 판 없음 6 · /usr/sbin 의 1.26.3(패키지 아님) 2 ·
#      OpenResty(판 문자열이 다른 꼴) 6 · 1.9.4 2(메일 프록시는 0.5.33 부터) · Alpine 패키지가 있어도 다른 자리의 직접
#      빌드 2(Alpine 의 파일 기록에는 깐 패키지가 적히지 않아 /usr/sbin/nginx 는 패키지가 없을 때만 직접 빌드로 본다 — B 의
#      Alpine 1.31.9 꼴이 그것을 잰다) · /usr/bin 의 1.31.8 2
#   P  프로세스 · 서비스 5 — 자리 밖에서 도는 nginx 6 · 자리 밖을 띄우는 서비스 6 · 지워진 실행 파일로 도는 nginx 6 ·
#      자리 안에서 도는 고친 판 0 · /usr/bin 에서 도는 고친 판 0(Fedora 의 자리 — 0.1.2 는 6 이었다)
#   F  목록 밖 패키지 1 — Debian 의 nginx 패키지 이름을 nginx-plus 로 바꾼 꼴(NGINX Plus 처럼 다른 이름의 패키지가
#      /usr/sbin/nginx 를 깐 기계) 6 — 0.1.0 은 0 이었다. RPM 쪽은 재지 않는다(빈 rpm 은 파일을 담지 않는다)
#   N  nginx 없음 2 — Debian · Alpine 0
#   S  화면 8 — 취약 줄의 CVE 문구(머리 줄 빼고) · 확인 필요 까닭(판 없음 · 자리 밖 — 괄호의 영향 쪽과 고친 쪽 · 목록 밖
#      패키지의 까닭 줄) · 미해소 경고 0 · 옛 문구('1.31.9 아래면' · '1.31.9 또는 1.30.7 이상으로 올리') 0 · 배포판 패키지에는
#      목록 밖 패키지 줄이 서지 않는다 · 직접 빌드 취약 줄의 올릴 버전(stable 갈래는 1.30.7 이상) · 고친 판을 모르는 패키지의
#      까닭 · 지원이 끝난 줄의 할 일
#
# 준비 셸이 실패하면(판 줄을 바꾸지 못함 등) 그 경우의 종료 코드를 97 로 적는다 — 기대와 달라 실패로 센다. 판 줄을 바꾸는
# 셸은 바꾼 뒤 그 판이 실제로 읽히는지 확인한다(sed 는 맞는 줄이 없어도 0 이다).
set -u

BIN=""
PLUGINS=""
OUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --bin) BIN=$2; shift 2 ;;
        --plugins) PLUGINS=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        *) echo "모르는 인자: $1" >&2; exit 2 ;;
    esac
done

RULE=nginx2root-check-linux
[ -n "$BIN" ] && [ -x "$BIN" ] || { echo "--bin <remedy 실행 파일 · musl 정적> 이 필요하다" >&2; exit 2; }
[ -f "$PLUGINS/$RULE/plugin.yaml" ] || { echo "--plugins 에 $RULE 이 없다: $PLUGINS" >&2; exit 2; }
command -v docker >/dev/null || { echo "docker 가 없다" >&2; exit 2; }
# 바탕 이미지 — 머리의 `# 이미지:` 줄에서 읽는다(값을 두 곳에 적지 않는다).
BASES=$(sed -n '1,10{s/^# 이미지: //p}' "$0")
base_of() { tr ' ' '\n' <<<"$BASES" | grep "^$1@"; }
DEBIAN12=$(base_of debian)
UBUNTU2404=$(base_of ubuntu)
ROCKY9=$(base_of rockylinux)
ALPINE322=$(base_of alpine)
for base in "$DEBIAN12" "$UBUNTU2404" "$ROCKY9" "$ALPINE322"; do
    docker image inspect "$base" >/dev/null 2>&1 || { echo "${base:-바탕} 이미지가 없다 — docker pull $base" >&2; exit 2; }
done
[ -n "$OUT" ] || OUT="$(pwd)/testbed/harness/results/nginx-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
: >"$OUT/checks.tsv"

check() { # 이름 · 1|0 · 메모
    if [ "$2" = 1 ]; then printf '  OK   %-58s %s\n' "$1" "$3"
    else printf '  실패 %-58s %s\n' "$1" "$3"; fi
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$OUT/checks.tsv"
}

# ── 이미지 — 배포판의 nginx 를 깐다(망이 필요한 것은 여기뿐) ─────────────────────────────────────────
# 꼬리표에 바탕 다이제스트의 앞자리를 붙인다 — 바탕을 바꾸면 새로 짓고, 고친 판이 나오기 전에 지어 둔 옛 이미지를 쓰지 않는다.
IMG=remedy-harness/nginx
tag_of() { local d=${2#*sha256:}; printf '%s-%s' "$1" "${d:0:12}"; }
prepare() { # 꼬리표 · 바탕 이미지 · 설치 명령
    local tag=$1 base=$2 install=$3 name
    docker image inspect "$IMG:$tag" >/dev/null 2>&1 && return 0
    name="remedy-nginx-prep-$tag"
    docker rm -f "$name" >/dev/null 2>&1
    docker run --name "$name" "$base" sh -c "$install" >"$OUT/prepare-$tag.log" 2>&1 \
        && docker commit "$name" "$IMG:$tag" >/dev/null
    local rc=$?
    docker rm -f "$name" >/dev/null 2>&1
    return $rc
}
prepare_again() { # prepare 와 같은 인자 — 미러가 잠깐 막히면 20초 뒤 한 번 더
    prepare "$@" && return 0
    cp "$OUT/prepare-$1.log" "$OUT/prepare-$1.try1.log" 2>/dev/null
    sleep 20
    prepare "$@"
}
DEB12=$(tag_of debian12 "$DEBIAN12")
UB2404=$(tag_of ubuntu2404 "$UBUNTU2404")
RK9=$(tag_of rocky9 "$ROCKY9")
RPMB=$(tag_of rocky9-rpmbuild "$ROCKY9")
ALP322=$(tag_of alpine322 "$ALPINE322")
DEB='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends nginx >/dev/null && dpkg-query -W nginx'
echo "── 이미지 ──"
prepare_again "$DEB12" "$DEBIAN12" "$DEB" || { echo "debian12 이미지를 짓지 못했다" >&2; exit 9; }
prepare_again "$UB2404" "$UBUNTU2404" "$DEB" || { echo "ubuntu2404 이미지를 짓지 못했다" >&2; exit 9; }
prepare_again "$RK9" "$ROCKY9" 'dnf -y -q install nginx >/dev/null && rpm -q nginx' || { echo "rocky9 이미지를 짓지 못했다" >&2; exit 9; }
prepare_again "$RPMB" "$ROCKY9" 'dnf -y -q install rpm-build >/dev/null && command -v rpmbuild' || { echo "rocky9-rpmbuild 이미지를 짓지 못했다" >&2; exit 9; }
prepare_again "$ALP322" "$ALPINE322" 'apk add --no-cache -q nginx && apk info -v nginx' || { echo "alpine322 이미지를 짓지 못했다" >&2; exit 9; }

# 깐 판을 재고 기록에 남긴다 — 그 배포판의 고친 판 이상인지(배포판 자신의 비교로). 아래면 '깐 그대로 0' 을 잴 수 없다.
in_image() { docker run --rm --network none "$IMG:$1" sh -c "$2" 2>/dev/null; }
V_DEB12=$(in_image "$DEB12" "dpkg-query -W -f='\${Version}' nginx"); printf '%s\n' "$V_DEB12" >"$OUT/installed-debian12.txt"
[ -n "$V_DEB12" ] && in_image "$DEB12" "dpkg --compare-versions '$V_DEB12' ge '1.22.1-9+deb12u11'" && a=1 || a=0
check "A1 Debian 12 의 nginx 가 고친 판 이상" "$a" "$V_DEB12 ≥ 1.22.1-9+deb12u11"
V_UB2404=$(in_image "$UB2404" "dpkg-query -W -f='\${Version}' nginx"); printf '%s\n' "$V_UB2404" >"$OUT/installed-ubuntu2404.txt"
[ -n "$V_UB2404" ] && in_image "$UB2404" "dpkg --compare-versions '$V_UB2404' ge '1.24.0-2ubuntu7.20'" && a=1 || a=0
check "A2 Ubuntu 24.04 의 nginx 가 고친 판 이상" "$a" "$V_UB2404 ≥ 1.24.0-2ubuntu7.20"
V_RK9=$(in_image "$RK9" "rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}' nginx-core"); printf '%s\n' "$V_RK9" >"$OUT/installed-rocky9.txt"
r=$(in_image "$RK9" "rpm --eval '%{lua: print(rpm.vercmp(\"${V_RK9#*:}\", \"1.20.1-32.el9_9.2.rocky.0.1\"))}'")
case "$V_RK9/$r" in 2:*/0 | 2:*/1) a=1 ;; *) a=0 ;; esac
check "A3 Rocky 9 의 nginx-core 가 고친 판 이상" "$a" "$V_RK9 ≥ 2:1.20.1-32.el9_9.2.rocky.0.1"
V_ALP322=$(in_image "$ALP322" "sed -n '/^P:nginx\$/,/^\$/ s/^V://p' /lib/apk/db/installed"); printf '%s\n' "$V_ALP322" >"$OUT/installed-alpine322.txt"
case "$(in_image "$ALP322" "apk version -t '$V_ALP322' '1.28.3-r8'")" in '>' | '=') a=1 ;; *) a=0 ;; esac
check "A4 Alpine 3.22 의 nginx 가 고친 판 이상" "$a" "$V_ALP322 ≥ 1.28.3-r8"
v=$(in_image "$RPMB" "command -v rpmbuild >/dev/null && rpm -qa --qf '%{NAME}\n' | grep -c '^nginx'")
[ "$v" = 0 ] && a=1 || a=0
check "A5 rpmbuild 이미지에 nginx 패키지가 없다" "$a" "nginx 로 시작하는 rpm ${v:-?}개"

# ── 경우 — 네트워크 없는 일회용 컨테이너 · 판 줄과 파일만 바꾼다 ─────────────────────────────────────
W=$(mktemp -d /tmp/remedy-nginx-verify.XXXXXX)
cleanup() { # 컨테이너가 root 로 쓴 결과는 컨테이너로 지운다
    docker run --rm -v "$W:/w" "$ALPINE322" rm -rf /w/b /w/res >/dev/null 2>&1
    rm -rf "$W"
}
trap cleanup EXIT
mkdir -p "$W/b/plugins" "$W/res"
cp "$BIN" "$W/b/remedy"
cp -r "$PLUGINS/$RULE" "$W/b/plugins/"

: >"$OUT/cases.tsv"
keep_case() { # 이름 · 기대 · 메모 — /o 에 남은 결과를 읽어 적는다
    local name=$1 want=$2 note=$3 d="$W/res/$1" rc
    rc=$(cat "$d/rc" 2>/dev/null || echo 99)
    printf '%s\t%s\t%s\t%s\n' "$name" "$want" "$rc" "$note" >>"$OUT/cases.tsv"
    check "$name" "$([ "$rc" = "$want" ] && echo 1 || echo 0)" "기대 $want · 종료 $rc · $note"
    mkdir -p "$OUT/cases/$name"
    cp "$d/screen.txt" "$d/rc" "$d/setup.log" "$OUT/cases/$name/" 2>/dev/null
    find "$d/out" -name '*.json' -exec cp {} "$OUT/cases/$name/" \; 2>/dev/null
}
# 경우끼리는 섞이는 것이 없어 몇 개씩 함께 돌린다. 판정과 기록은 `settle` 이 적은 차례로 한다.
JOBS=4
NAMES=() WANTS=() NOTES=()
settle() {
    local i
    wait
    for i in "${!NAMES[@]}"; do keep_case "${NAMES[$i]}" "${WANTS[$i]}" "${NOTES[$i]}"; done
    NAMES=() WANTS=() NOTES=()
}
run_case() { # 이름 · 이미지 꼬리표 또는 바탕 이미지 · 기대 종료 코드 · 준비 셸 · 메모
    local name=$1 image=$2 want=$3 setup=$4 note=$5 d="$W/res/$1"
    case "$image" in */*|*:*) ;; *) image="$IMG:$image" ;; esac
    mkdir -p "$d"
    NAMES+=("$name") WANTS+=("$want") NOTES+=("$note")
    while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n; done
    docker run --rm --pull=never --network none --cap-add SYS_PTRACE -v "$W/b:/b:ro" -v "$d:/o" "$image" sh -c \
        "{ $setup
         } || { echo 97 >/o/rc; chmod -R a+rX /o; exit 0; }
         REMEDY_LANG=ko LANG=C.UTF-8 /b/remedy scan --plugin /b/plugins/$RULE/plugin.yaml \
             --out-dir /o/out >/o/screen.txt 2>&1; echo \$? >/o/rc; chmod -R a+rX /o" </dev/null >"$d/setup.log" 2>&1 &
}

# 패키지 기록의 판 줄을 바꾸는 셸 한 줄 — nginx 의 실행 파일 패키지 칸 모두에서. 바꾼 뒤 그 판이 읽히는지 본다.
deb_set() { printf "sed -i -E '/^Package: nginx(-core|-full|-light|-extras)?\$/,/^\$/ s/^Version: .*/Version: %s/' /var/lib/dpkg/status && [ \"\$(dpkg-query -W -f='\${Version}' nginx)\" = '%s' ]" "$1" "$1"; }
apk_set() { printf "sed -i '/^P:nginx\$/,/^\$/ s/^V:.*/V:%s/' /lib/apk/db/installed && [ \"\$(sed -n '/^P:nginx\$/,/^\$/ s/^V://p' /lib/apk/db/installed)\" = '%s' ]" "$1" "$1"; }
# 직접 빌드 자리 채우기 — 판 문자열만 담은 파일(실행 파일이 아니다).
src_put() { printf "mkdir -p %s && printf 'x\\\\000%s\\\\000x' >%s/nginx && [ -s %s/nginx ]" "$1" "$2" "$1" "$1"; }
# Debian 의 nginx 패키지를 다른 이름(nginx-plus)으로 — 패키지 기록의 이름 줄과 dpkg 의 패키지별 파일(.md5sums 등)의 이름.
# remedy 는 .md5sums 의 파일 이름으로 파일의 패키지를 적는다(remedy-collect 의 owner.rs).
deb_rename() { printf "sed -i 's/^Package: nginx\$/Package: %s/' /var/lib/dpkg/status && for f in /var/lib/dpkg/info/nginx.*; do mv \"\$f\" \"/var/lib/dpkg/info/%s.\${f##*.}\"; done && grep -q ' usr/sbin/nginx\$' /var/lib/dpkg/info/%s.md5sums && dpkg-query -W %s >/dev/null" "$1" "$1" "$1" "$1"; }

# 그 실행 파일로 도는 프로세스가 있는지 — 뜨지 않았으면 준비 실패(97)다(기대가 0 인 칸은 뜨지 않아도 통과한다).
runs() { printf "ls -l /proc/[0-9]*/exe 2>/dev/null | grep -q -- '-> %s\$'" "$1"; }

echo "── B. 패키지 ──"
run_case b01-deb12-default "$DEB12" 0 ":" "깐 그대로 — $V_DEB12"
run_case b02-u2404-default "$UB2404" 0 ":" "깐 그대로 — $V_UB2404"
run_case b03-rocky9-default "$RK9" 0 ":" "깐 그대로 — $V_RK9"
run_case b04-alpine-default "$ALP322" 0 ":" "깐 그대로 — $V_ALP322"
run_case b05-nginxorg-1318 "$DEB12" 2 "$(deb_set 1.31.8-1~bookworm)" "nginx.org 꼴 1.31.8-1~bookworm"
run_case b06-nginxorg-1319 "$DEB12" 0 "$(deb_set 1.31.9-1~bookworm)" "nginx.org 꼴 1.31.9-1~bookworm"
run_case b07-debian-1319 "$DEB12" 0 "$(deb_set 1.31.9-1)" "Debian 꼴 1.31.9-1"
run_case b08-alpine-1319 "$ALP322" 0 "$(apk_set 1.31.9-r0)" "Alpine 꼴 1.31.9-r0"
run_case b09-deb-old "$DEB12" 2 "$(deb_set 0.7.67-3)" "옛 0.7.67 — 메일 프록시 결함은 0.5.33 부터"
run_case b10-nginxorg-1307 "$DEB12" 0 "$(deb_set 1.30.7-1~bookworm)" "nginx.org stable 꼴 1.30.7 — 고친 판"
run_case b11-nginxorg-1306 "$DEB12" 2 "$(deb_set 1.30.6-1~bookworm)" "stable 1.30.6 — 고친 판 하나 아래"
run_case b12-alpine-1307 "$ALP322" 0 "$(apk_set 1.30.7-r0)" "Alpine edge · 3.24 의 고친 꼴 1.30.7-r0"
run_case b13-deb-129 "$DEB12" 2 "$(deb_set 1.29.5-1)" "1.29.x — 고친 판이 없는 갈래"

settle
echo "── D. dpkg — 고친 판과 바로 앞 판 ──"
# 이름|기대|판|메모
while IFS='|' read -r n w v m; do
    run_case "$n" "$DEB12" "$w" "$(deb_set "$v")" "$v — $m"
done <<'ROWS'
d01-deb12-prev|2|1.22.1-9+deb12u10|Debian 12 · DLA-4918-1 바로 앞
d02-deb12-fixed|0|1.22.1-9+deb12u11|Debian 12 · DLA-4918-1
d03-deb12-first|2|1.22.1-9|Debian 12 의 첫 판
d04-deb13-prev|2|1.26.3-3+deb13u10|Debian 13 · DSA-6642-1 바로 앞
d05-deb13-fixed|0|1.26.3-3+deb13u11|Debian 13 · DSA-6642-1
d06-sid-prev|2|1.30.6-3|Debian unstable 의 고친 판 바로 앞
d07-sid-fixed|0|1.30.6-4|Debian unstable · testing 의 고친 판
d08-deb11-last|2|1.18.0-6.1+deb11u8|Debian 11 — 공개 저장소의 마지막 판(지원 끝)
d09-deb11-elts|0|1.18.0-6.1+deb11u10|Debian 11 — 연장 지원(ELTS)의 고친 판
d10-deb10-elts|0|1.14.2-2+deb10u10|Debian 10 — 연장 지원(ELTS)의 고친 판
d11-u2204-prev|2|1.18.0-6ubuntu14.22|Ubuntu 22.04 · USN-9159-1 바로 앞
d12-u2204-fixed|0|1.18.0-6ubuntu14.23|Ubuntu 22.04 · USN-9159-1
d13-u2404-prev|2|1.24.0-2ubuntu7.19|Ubuntu 24.04 · USN-9159-1 바로 앞
d14-u2404-fixed|0|1.24.0-2ubuntu7.20|Ubuntu 24.04 · USN-9159-1
d15-u2604-prev|2|1.28.3-2ubuntu1.12|Ubuntu 26.04 · USN-9159-1 바로 앞
d16-u2604-fixed|0|1.28.3-2ubuntu1.13|Ubuntu 26.04 · USN-9159-1
d17-u2610-prev|2|1.30.4-7ubuntu1.1|Ubuntu 26.10 · USN-9159-1 바로 앞
d18-u2610-fixed|0|1.30.4-7ubuntu1.2|Ubuntu 26.10 · USN-9159-1
d19-u2004-public|2|1.18.0-0ubuntu1.7|Ubuntu 20.04 — 공개 저장소의 마지막 판(ESM 없음)
d20-u2004-esm|0|1.18.0-0ubuntu1.7+esm5|Ubuntu 20.04 ESM · USN-9159-1
d21-u1804-esm-prev|2|1.14.0-0ubuntu1.11+esm5|Ubuntu 18.04 ESM · USN-9159-1 바로 앞
d22-u1804-esm|0|1.14.0-0ubuntu1.11+esm6|Ubuntu 18.04 ESM · USN-9159-1
d23-u1604-esm-prev|2|1.10.3-0ubuntu0.16.04.5+esm10|Ubuntu 16.04 ESM · USN-9159-1 바로 앞
d24-u1604-esm|0|1.10.3-0ubuntu0.16.04.5+esm11|Ubuntu 16.04 ESM · USN-9159-1
d25-u1404-esm-prev|2|1.4.6-1ubuntu3.9+esm9|Ubuntu 14.04 ESM · USN-9159-1 바로 앞
d26-u1404-esm|0|1.4.6-1ubuntu3.9+esm10|Ubuntu 14.04 ESM · USN-9159-1
d27-u2510-last|2|1.28.0-6ubuntu1.8|Ubuntu 25.10 — 지원 끝(고친 판 없음)
d28-u2704-devel|6|1.30.6-8ubuntu1|개발 중인 Ubuntu — 추적기에 줄이 없다
d29-ppa|6|1.26.2-1+ubuntu22.04.1+deb.sury.org+1|배포판 밖 저장소(PPA) — 고친 판을 모른다
d30-bpo|6|1.30.6-4~bpo13+1|Debian backports 꼴 — 고친 판을 모른다
d31-deb10-elts-prev|2|1.14.2-2+deb10u9|Debian 10 — 연장 지원(ELTS)의 고친 판 바로 앞
d32-deb9-last|2|1.10.3-1+deb9u10|Debian 9 — 지원 끝(연장 지원에도 고친 판이 없다)
d33-deb7-last|2|1.2.1-2.2+wheezy4+deb7u1|Debian 7 — 지원 끝 · 옛 개정 꼴
d34-ppa-fixed|0|1.30.7-1+ubuntu24.04.1+deb.sury.org+1|배포판 밖 저장소라도 상류의 고친 판 이상
d35-u1210-last|2|1.2.1-2.2ubuntu0.2|Ubuntu 12.10 의 마지막 판 — 지원 끝 · 앞 개정에 점이 있는 꼴
d36-u2404-longer|0|1.24.0-2ubuntu7.20.1|Ubuntu 24.04 — 고친 판 뒤에 숫자가 하나 더 붙은 꼴
ROWS

settle
echo "── E. apk — 고친 판과 바로 앞 판 ──"
while IFS='|' read -r n w v m; do
    run_case "$n" "$ALP322" "$w" "$(apk_set "$v")" "$v — $m"
done <<'ROWS'
e01-alp321-prev|2|1.26.3-r3|Alpine 3.21 의 고친 판 바로 앞
e02-alp321-fixed|0|1.26.3-r4|Alpine 3.21 의 고친 판
e03-alp322-prev|2|1.28.3-r7|Alpine 3.22 · 3.23 의 고친 판 바로 앞
e04-alp322-fixed|0|1.28.3-r8|Alpine 3.22 · 3.23 의 고친 판
e05-alp320-last|2|1.26.3-r0|Alpine 3.20 의 마지막 판(지원 끝)
e06-nginxorg-1283|2|1.28.3-r1|nginx.org 의 Alpine 꼴 — 1.28.x 는 상류에 고친 판이 없다
e07-nginxorg-1318|2|1.31.8-r1|nginx.org 의 Alpine 꼴 — mainline 의 고친 판 하나 아래
ROWS

settle
echo "── R. rpm — 고친 판과 바로 앞 판 ──"
# 이름|기대|공급사|패키지|에포크|판|릴리스|메모 — 빈 rpm(이름 · 판 · 공급사만)을 지어 넣고 재고 지운다. 넣은 뒤 공급사 · 판이 그대로
# 읽히는지 본다(아니면 97).
cat >"$W/b/rpm-rows.txt" <<'ROWS'
r01-rhel103-prev|2|RH|nginx-core|2|1.26.3|16.el10_3.1|RHEL 10.3 · RHSA-2026:100744 바로 앞
r02-rhel103-fixed|0|RH|nginx-core|2|1.26.3|16.el10_3.3|RHEL 10.3 · RHSA-2026:100744
r03-rhel102-prev|2|RH|nginx-core|2|1.26.3|6.el10_2.8|RHEL 10.2 · RHSA-2026:100804 바로 앞
r04-rhel102-fixed|0|RH|nginx-core|2|1.26.3|6.el10_2.9|RHEL 10.2 · RHSA-2026:100804
r05-rhel101-last|2|RH|nginx-core|2|1.26.3|2.el10_1.2|RHEL 10.1 의 마지막 판 — 본류와 견준다
r06-rhel100-prev|2|RH|nginx-core|2|1.26.3|1.el10_0.9|RHEL 10.0 · RHSA-2026:100768 바로 앞
r07-rhel100-fixed|0|RH|nginx-core|2|1.26.3|1.el10_0.10|RHEL 10.0 · RHSA-2026:100768
r08-rhel99-prev|2|RH|nginx-core|2|1.20.1|32.el9_9.1|RHEL 9.9 · RHSA-2026:100748 바로 앞
r09-rhel99-fixed|0|RH|nginx-core|2|1.20.1|32.el9_9.2|RHEL 9.9 · RHSA-2026:100748
r10-rhel98-prev|2|RH|nginx-core|2|1.20.1|28.el9_8.7|RHEL 9.8 · RHSA-2026:100753 바로 앞
r11-rhel98-fixed|0|RH|nginx-core|2|1.20.1|28.el9_8.8|RHEL 9.8 · RHSA-2026:100753
r12-rhel97-last|2|RH|nginx-core|2|1.20.1|24.el9_7.3|RHEL 9.7 의 마지막 판 — 본류와 견준다
r13-rhel96-prev|2|RH|nginx-core|2|1.20.1|22.el9_6.7|RHEL 9.6 · RHSA-2026:100814 바로 앞
r14-rhel96-fixed|0|RH|nginx-core|2|1.20.1|22.el9_6.8|RHEL 9.6 · RHSA-2026:100814
r15-rhel94-prev|2|RH|nginx-core|1|1.20.1|16.el9_4.7|RHEL 9.4 · RHSA-2026:100822 바로 앞
r16-rhel94-fixed|0|RH|nginx-core|1|1.20.1|16.el9_4.8|RHEL 9.4 · RHSA-2026:100822
r17-rhel92-prev|2|RH|nginx-core|1|1.20.1|14.el9_2.7|RHEL 9.2 · RHSA-2026:100769 바로 앞
r18-rhel92-fixed|0|RH|nginx-core|1|1.20.1|14.el9_2.8|RHEL 9.2 · RHSA-2026:100769
r19-rhel99-126-prev|2|RH|nginx-core|2|1.26.3|10.module+el9.9.0+25249+8b47ea83.1|RHEL 9.9 nginx:1.26 · RHSA-2026:100745 바로 앞
r20-rhel99-126-fixed|0|RH|nginx-core|2|1.26.3|10.module+el9.9.0+25360+9b756829.4|RHEL 9.9 nginx:1.26 · RHSA-2026:100745
r21-rhel98-126-prev|2|RH|nginx-core|2|1.26.3|9.module+el9.8.0+25246+e156b854.5|RHEL 9.8 nginx:1.26 · RHSA-2026:100751 바로 앞
r22-rhel98-126-fixed|0|RH|nginx-core|2|1.26.3|9.module+el9.8.0+25375+bc5d6e7a.6|RHEL 9.8 nginx:1.26 · RHSA-2026:100751
r23-rhel96-126-prev|2|RH|nginx-core|2|1.26.3|1.module+el9.6.0+24296+87cb744c.3|RHEL 9.6 nginx:1.26 · RHSA-2026:100757 바로 앞
r24-rhel96-126-fixed|0|RH|nginx-core|2|1.26.3|1.module+el9.6.0+25380+29da9a4e.5|RHEL 9.6 nginx:1.26 · RHSA-2026:100757
r25-rhel99-124-prev|2|RH|nginx-core|1|1.24.0|9.module+el9.9.0+25250+16ab46e3.1|RHEL 9.9 nginx:1.24 · RHSA-2026:100746 바로 앞
r26-rhel99-124-fixed|0|RH|nginx-core|1|1.24.0|9.module+el9.9.0+25361+10e8035d.4|RHEL 9.9 nginx:1.24 · RHSA-2026:100746
r27-rhel98-124-prev|2|RH|nginx-core|1|1.24.0|7.module+el9.8.0+25264+0c16c726.6|RHEL 9.8 nginx:1.24 · RHSA-2026:100750 바로 앞
r28-rhel98-124-fixed|0|RH|nginx-core|1|1.24.0|7.module+el9.8.0+25374+40bd8b35.7|RHEL 9.8 nginx:1.24 · RHSA-2026:100750
r29-rhel96-124-prev|2|RH|nginx-core|1|1.24.0|4.module+el9.6.0+24297+b3b39a7f.3|RHEL 9.6 nginx:1.24 · RHSA-2026:100756 바로 앞
r30-rhel96-124-fixed|0|RH|nginx-core|1|1.24.0|4.module+el9.6.0+25376+6e355f8f.4|RHEL 9.6 nginx:1.24 · RHSA-2026:100756
r31-rhel94-124-prev|2|RH|nginx-core|1|1.24.0|1.module+el9.4.0+24298+389e3815.5|RHEL 9.4 nginx:1.24 · RHSA-2026:100755 바로 앞
r32-rhel94-124-fixed|0|RH|nginx-core|1|1.24.0|1.module+el9.4.0+25370+afae48b9.6|RHEL 9.4 nginx:1.24 · RHSA-2026:100755
r33-rhel8-124-prev|2|RH|nginx|1|1.24.0|3.module+el8.10.0+25265+69171071.6|RHEL 8 nginx:1.24 · RHSA-2026:100747 바로 앞
r34-rhel8-124-fixed|0|RH|nginx|1|1.24.0|3.module+el8.10.0+25364+53b7037a.9|RHEL 8 nginx:1.24 · RHSA-2026:100747
r35-rhel8-new-stream|6|RH|nginx|1|1.28.1|1.module+el8.10.0+30000+aaaaaaaa|이 룰이 모르는 새 모듈 스트림
r36-rocky10-prev|2|RK|nginx-core|2|1.26.3|16.el10_3.1|Rocky 10 · RLSA-2026:100744 바로 앞
r37-rocky10-fixed|0|RK|nginx-core|2|1.26.3|16.el10_3.3|Rocky 10 · RLSA-2026:100744
r38-rocky9-prev|2|RK|nginx-core|2|1.20.1|32.el9_9.1.rocky.0.1|Rocky 9 · RLSA-2026:100748 바로 앞
r39-rocky9-fixed|0|RK|nginx-core|2|1.20.1|32.el9_9.2.rocky.0.1|Rocky 9 · RLSA-2026:100748
r40-rocky9-126-prev|2|RK|nginx-core|2|1.26.3|10.module+el9.9.0+40427+6a1991db.1|Rocky 9 nginx:1.26 · RLSA-2026:100745 바로 앞
r41-rocky9-126-fixed|0|RK|nginx-core|2|1.26.3|10.module+el9.9.0+40471+ba1db702.4|Rocky 9 nginx:1.26 · RLSA-2026:100745
r42-rocky9-124-prev|2|RK|nginx-core|1|1.24.0|9.module+el9.9.0+40426+33f86305.1.rocky.0.1|Rocky 9 nginx:1.24 · RLSA-2026:100746 바로 앞
r43-rocky9-124-fixed|0|RK|nginx-core|1|1.24.0|9.module+el9.9.0+40470+521cb987.4.rocky.0.1|Rocky 9 nginx:1.24 · RLSA-2026:100746
r44-rocky8-124-prev|2|RK8|nginx|1|1.24.0|3.module+el8.10.0+40424+5b12c67a.6|Rocky 8 nginx:1.24 · RLSA-2026:100747 바로 앞
r45-rocky8-124-fixed|0|RK8|nginx|1|1.24.0|3.module+el8.10.0+40469+da1f451a.9|Rocky 8 nginx:1.24 · RLSA-2026:100747
r46-rocky8-114|2|RK8|nginx|1|1.14.1|9.module+el8.4.0+542+81547229|Rocky 8 의 기본 스트림 1.14 — 지원 끝
r47-rocky9-122|2|RK|nginx-core|1|1.22.1|8.module+el9.7.0+40008+ca1c123e.1|Rocky 9 nginx:1.22 — 지원 끝
r48-alma10-two|2|AL|nginx-core|2|1.26.3|16.el10_3.1.alma.2|AlmaLinux 10 · ALSA-2026:A024 — 둘만 고침
r49-alma10-fixed|0|AL|nginx-core|2|1.26.3|16.el10_3.1.alma.3|AlmaLinux 10 — 다섯을 고친 첫 판
r50-alma10-alsa|0|AL|nginx-core|2|1.26.3|16.el10_3.3.alma.1|AlmaLinux 10 · ALSA-2026:100744
r51-kitten-fixed|0|AL|nginx-core|2|1.26.3|17.el10|AlmaLinux Kitten 10 의 고친 판
r52-kitten-two|2|AL|nginx-core|2|1.26.3|17.el10.alma.1|AlmaLinux Kitten 10 — 둘만 고친 판
r53-alma9-two|2|AL|nginx-core|2|1.20.1|32.el9_9.1.alma.3|AlmaLinux 9 · ALSA-2026:A025 — 둘만 고침
r54-alma9-fixed|0|AL|nginx-core|2|1.20.1|32.el9_9.1.alma.4|AlmaLinux 9 — 다섯을 고친 첫 판
r55-alma9-126-two|2|AL|nginx-core|2|1.26.3|10.module_el9.9.0+353+b9638fe8.1.alma.1|AlmaLinux 9 nginx:1.26 · ALSA-2026:A023 — 둘만 고침
r56-alma9-126-fixed|0|AL|nginx-core|2|1.26.3|10.module_el9.9.0+357+ccfac862.1.alma.2|AlmaLinux 9 nginx:1.26 — 다섯을 고친 첫 판
r57-alma9-124-two|2|AL|nginx-core|1|1.24.0|9.module_el9.9.0+354+846d6c6e.1.alma.3|AlmaLinux 9 nginx:1.24 · ALSA-2026:A022 — 둘만 고침
r58-alma9-124-fixed|0|AL|nginx-core|1|1.24.0|9.module_el9.9.0+356+d723c317.1.alma.4|AlmaLinux 9 nginx:1.24 — 다섯을 고친 첫 판
r59-alma8-124-two|2|AL|nginx|1|1.24.0|3.module_el8.10.0+4367+1e93d4ff.6.alma.3|AlmaLinux 8 nginx:1.24 · ALSA-2026:A020 — 둘만 고침
r60-alma8-124-fixed|0|AL|nginx|1|1.24.0|3.module_el8.10.0+4373+4291aaad.6.alma.4|AlmaLinux 8 nginx:1.24 — 다섯을 고친 첫 판
r61-oracle10-prev|2|OR|nginx-core|2|1.26.3|16.0.1.el10_3.1|Oracle 10 · ELSA-2026-100744 바로 앞
r62-oracle10-fixed|0|OR|nginx-core|2|1.26.3|16.0.1.el10_3.3|Oracle 10 · ELSA-2026-100744
r63-oracle9-prev|2|OR|nginx-core|2|1.20.1|32.0.1.el9_9.1|Oracle 9 · ELSA-2026-500651 바로 앞
r64-oracle9-fixed|0|OR|nginx-core|2|1.20.1|32.0.2.el9_9.1|Oracle 9 · ELSA-2026-500651
r65-oracle9-126-prev|2|OR|nginx-core|2|1.26.3|10.0.1.module+el9.9.0+91128+8b47ea83.1|Oracle 9 nginx:1.26 — 하나도 고치지 않은 마지막 판
r66-oracle9-126-four|2|OR|nginx-core|2|1.26.3|10.0.2.module+el9.9.0+91132+a75313dd.1|Oracle 9 nginx:1.26 · ELSA-2026-500648 — 넷만 고침
r67-oracle9-126-fixed|0|OR|nginx-core|2|1.26.3|10.0.1.module+el9.9.0+91137+c38d8bf2.4|Oracle 9 nginx:1.26 · ELSA-2026-100745
r68-oracle9-126-late|0|OR|nginx-core|2|1.26.3|10.0.3.module+el9.9.0+91156+6491fb89.4|Oracle 9 nginx:1.26 · ELSA-2026-500695
r69-oracle9-124-prev|2|OR|nginx-core|1|1.24.0|9.0.1.module+el9.9.0+91129+59d38373.1|Oracle 9 nginx:1.24 — 고치기 전 마지막 판
r70-oracle9-124-fixed|0|OR|nginx-core|1|1.24.0|9.0.1.module+el9.9.0+91138+64785057.4|Oracle 9 nginx:1.24 · ELSA-2026-100746
r71-oracle8-124-prev|2|OR|nginx|1|1.24.0|3.0.1.module+el8.10.0+91116+653b4aa5.6|Oracle 8 nginx:1.24 — 고치기 전 마지막 판
r72-oracle8-124-fixed|0|OR|nginx|1|1.24.0|3.0.1.module+el8.10.0+91139+474ccf3e.9|Oracle 8 nginx:1.24 · ELSA-2026-100747
r73-sle15sp5-prev|2|SU|nginx||1.21.5|150400.3.25.1|SLE 15 SP4 · SP5 · SUSE-SU-2026:5414-1 바로 앞
r74-sle15sp5-fixed|0|SU|nginx||1.21.5|150400.3.28.1|SLE 15 SP4 · SP5 · SUSE-SU-2026:5414-1
r75-sle15sp7-prev|2|SU|nginx||1.21.5|150600.10.27.1|SLE 15 SP6 · SP7 · SUSE-SU-2026:5415-1 바로 앞
r76-sle15sp7-fixed|0|SU|nginx||1.21.5|150600.10.30.1|SLE 15 SP6 · SP7 · SUSE-SU-2026:5415-1
r77-sle160-prev|2|SU|nginx||1.27.2|160000.7.1|SLE · Leap 16.0 · SUSE-SU-2026:24927-1 바로 앞
r78-sle160-fixed|0|SU|nginx||1.27.2|160000.8.1|SLE · Leap 16.0 · SUSE-SU-2026:24927-1
r79-sle161-prev|2|SU|nginx||1.27.2|160100.2.1|SLE · Leap 16.1 · SUSE-SU-2026:24956-1 바로 앞
r80-sle161-fixed|0|SU|nginx||1.27.2|160100.3.1|SLE · Leap 16.1 · SUSE-SU-2026:24956-1
r81-sle15sp3|2|SU|nginx||1.19.8|150300.3.12.1|SLE 15 SP3 — 지원 끝(LTSS 까지)
r82-tw-prev|2|TW|nginx||1.31.8|1.1|Tumbleweed — 상류 1.31.8
r83-tw-fixed|0|TW|nginx||1.31.9|1.1|Tumbleweed — 상류 1.31.9
r84-fedora-prev|2|FE|nginx-core|2|1.30.6|2.fc44|Fedora 44 · FEDORA-2026-ca670457c3 바로 앞
r85-fedora-fixed|0|FE|nginx-core|2|1.30.7|2.fc44|Fedora 44 · FEDORA-2026-ca670457c3
r86-epel7|2|FE|nginx|1|1.20.1|10.el7|EPEL 7 의 마지막 판 — 지원 끝
r87-al2023-prev|2|AM|nginx-core|1|1.30.6|1.amzn2023.0.1|Amazon Linux 2023 · ALAS2023-2026-3494 바로 앞
r88-al2023-fixed|0|AM|nginx-core|1|1.30.7|1.amzn2023.0.1|Amazon Linux 2023 · ALAS2023-2026-3494
r89-nginxorg-prev|2|NG|nginx|2|1.30.6|1.el9.ngx|nginx.org 의 RHEL 9 꼴 — 에포크가 배포판의 고친 판보다 높게 견줘지는 1.30.6
r90-nginxorg-fixed|0|NG|nginx|2|1.30.7|1.el9.ngx|nginx.org 의 RHEL 9 꼴 1.30.7
r91-centos-stream9|6|CS|nginx-core|2|1.20.1|33.el9|CentOS Stream 9 — CVE 공지를 내지 않는다
r92-centos-stream10|6|KO|nginx-core|2|1.26.3|17.el10|CentOS Stream 10 — CVE 공지를 내지 않는다
r93-centos8|2|CS|nginx|1|1.14.1|9.module_el8.0.0+184+e34fea82|CentOS 8 — 지원 끝
r94-other-vendor|6|XX|nginx-core|2|1.20.1|32.el9_9.2|모르는 공급사의 재빌드 — 판이 같아도 고침을 모른다
r95-sle15-old|2|SU|nginx||1.16.1|6.13.1|SLE 15 — 개정에 앞머리가 없는 옛 판 · 지원 끝
r96-centos-stream8|2|CS|nginx|1|1.24.0|1.module_el8+834+8508b655|CentOS Stream 8 의 마지막 판 — 지원 끝
r97-oracle8-114|2|OR|nginx|1|1.14.1|8.0.1.module+el8+5196+7b096858|Oracle 8 nginx:1.14 — 지원 끝 · el8 뒤가 더하기인 꼴
r98-epel6|2|FE|nginx||1.10.3|1.el6|EPEL 6 의 마지막 판 — 지원 끝
r99-kitten-alma2|0|AL|nginx-core|2|1.26.3|17.el10.alma.2|AlmaLinux Kitten 10 — 다섯을 고친 첫 판
r100-amzn1-last|2|A1|nginx|1|1.18.0|1.45.amzn1|Amazon Linux 1 의 마지막 판 — 지원 끝
r101-leap152-last|2|TW|nginx||1.16.1|lp152.2.3.1|openSUSE Leap 15.2 의 마지막 판 — 지원 끝
r102-leap423-last|2|TW|nginx||1.14.2|2.7.1|openSUSE Leap 42.3 의 마지막 판 — 지원 끝 · 개정이 세 마디인 꼴
ROWS
cat >"$W/b/rpm-loop.sh" <<'LOOP'
vendor_of() {
    case $1 in
        RH) echo "Red Hat, Inc." ;;
        RK) echo "Rocky Enterprise Software Foundation" ;;
        RK8) echo "Rocky" ;;
        AL) echo "AlmaLinux" ;;
        OR) echo "Oracle America" ;;
        SU) echo "SUSE LLC <https://www.suse.com/>" ;;
        TW) echo "openSUSE" ;;
        FE) echo "Fedora Project" ;;
        AM) echo "Amazon Linux" ;;
        A1) echo "Amazon.com" ;;
        NG) echo "NGINX Packaging <nginx-packaging@f5.com>" ;;
        CS) echo "CentOS" ;;
        KO) echo "Koji" ;;
        *) echo "Example Rebuild" ;;
    esac
}
put() { # 공급사 · 패키지 · 에포크 · 판 · 릴리스
    top=/tmp/rb
    rm -rf "$top" && mkdir -p "$top/SPECS" || return 1
    {
        echo "Name: $2"
        [ -z "$3" ] || echo "Epoch: $3"
        printf '%s\n' "Version: $4" "Release: $5" "Summary: placeholder" "License: MIT" "Vendor: $1" "BuildArch: noarch" \
            "%description" "placeholder" "%files"
    } >"$top/SPECS/p.spec"
    rpmbuild -bb --define "_topdir $top" "$top/SPECS/p.spec" >"$top/build.log" 2>&1 || { cat "$top/build.log"; return 1; }
    rpm -i --nodeps "$top"/RPMS/noarch/*.rpm || return 1
    [ "$(rpm -q --qf '%{VENDOR}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}' "$2")" = "$1|${3:-0}:$4-$5" ]
}
while IFS='|' read -r n w ven pkg ep ver rel m; do
    d=/r/$n
    mkdir -p "$d"
    if put "$(vendor_of "$ven")" "$pkg" "$ep" "$ver" "$rel" >"$d/setup.log" 2>&1; then
        REMEDY_LANG=ko LANG=C.UTF-8 /b/remedy scan --plugin "/b/plugins/$1/plugin.yaml" --out-dir "$d/out" >"$d/screen.txt" 2>&1 </dev/null
        echo $? >"$d/rc"
    else
        echo 97 >"$d/rc"
    fi
    # 지우지 못하면 다음 경우가 섞인다 — 거기서 멈춘다(남은 경우는 결과가 없어 99 로 실패한다).
    rpm -e --nodeps "$pkg" >>"$d/setup.log" 2>&1 || break
    [ "$(rpm -qa 'nginx*' | wc -l)" = 0 ] || break
done < <(awk -v n="$2" -v k="$3" 'NR % n == k' /b/rpm-rows.txt)
chmod -R a+rX /r
LOOP
for k in $(seq 0 $((JOBS - 1))); do
    docker run --rm --pull=never --network none -v "$W/b:/b:ro" -v "$W/res:/r" "$IMG:$RPMB" \
        bash /b/rpm-loop.sh "$RULE" "$JOBS" "$k" </dev/null >"$OUT/rpm-loop-$k.log" 2>&1 &
done
wait
while IFS='|' read -r n w ven pkg ep ver rel m; do
    keep_case "$n" "$w" "${ep:+$ep:}$ver-$rel — $m"
done <"$W/b/rpm-rows.txt"

echo "── X. 직접 빌드 ──"
run_case x01-src-1318 "$DEBIAN12" 2 "$(src_put /usr/local/nginx/sbin nginx/1.31.8)" "/usr/local/nginx/sbin/nginx 1.31.8"
run_case x02-src-1319 "$DEBIAN12" 0 "$(src_put /usr/local/nginx/sbin nginx/1.31.9)" "1.31.9 — 고친 판"
run_case x03-src-noversion "$DEBIAN12" 6 "$(src_put /opt/nginx/sbin no-version-here)" "/opt/nginx/sbin/nginx 판 문자열 없음"
run_case x04-usrsbin-nopkg "$ALPINE322" 2 "$(src_put /usr/sbin nginx/1.26.3)" "/usr/sbin/nginx 1.26.3 — 패키지가 깔지 않음"
run_case x05-openresty "$DEBIAN12" 6 "$(src_put /usr/local/openresty/nginx/sbin openresty/1.27.1.2)" "OpenResty — nginx/ 판 문자열이 없다"
run_case x06-src-194 "$DEBIAN12" 2 "$(src_put /usr/local/nginx/sbin nginx/1.9.4)" "1.9.4 — HTTP/2 전이지만 메일 프록시 결함 범위"
run_case x08-src-1307 "$DEBIAN12" 0 "$(src_put /usr/local/nginx/sbin nginx/1.30.7)" "stable 1.30.7 — 고친 판"
run_case x09-src-1306 "$DEBIAN12" 2 "$(src_put /usr/local/nginx/sbin nginx/1.30.6)" "stable 1.30.6"
run_case x10-usrbin-1318 "$DEBIAN12" 2 "$(src_put /usr/bin nginx/1.31.8)" "/usr/bin/nginx 1.31.8 — 패키지가 깔지 않음"
# Alpine 의 파일 기록에는 깐 패키지가 적히지 않는다 — 패키지가 있으면 /usr/sbin/nginx 는 직접 빌드로 보지 않지만(b08),
# 다른 자리의 직접 빌드는 그대로 본다.
run_case x07-alpine-pkg-plus-src "$ALP322" 2 "$(apk_set 1.31.9-r0) && $(src_put /opt/nginx/sbin nginx/1.26.0)" \
    "Alpine 패키지 1.31.9-r0 꼴 + /opt/nginx/sbin/nginx 1.26.0"

settle
echo "── P. 프로세스 · 서비스 ──"
run_case p01-outside-running "$DEBIAN12" 6 \
    "mkdir -p /srv/app && cp /bin/sleep /srv/app/nginx && (/srv/app/nginx 600 &) && sleep 1" "자리 밖(/srv/app/nginx)에서 돈다"
run_case p02-outside-service "$DEBIAN12" 6 \
    "mkdir -p /etc/systemd/system && printf '[Service]\nExecStart=/srv/app/nginx -g daemon\\\\ off;\n' >/etc/systemd/system/nginx-alt.service" \
    "자리 밖을 띄우는 서비스(유닛 파일)"
run_case p03-stale-deleted "$DEBIAN12" 6 \
    "mkdir -p /usr/local/nginx/sbin && cp /bin/sleep /usr/local/nginx/sbin/nginx && (/usr/local/nginx/sbin/nginx 600 &) && sleep 1 && rm /usr/local/nginx/sbin/nginx" \
    "지워진 실행 파일로 돈다"
run_case p04-running-fixed "$DEBIAN12" 0 \
    "mkdir -p /usr/local/nginx/sbin && cp /bin/sleep /usr/local/nginx/sbin/nginx && printf 'nginx/1.31.9\\\\000' >>/usr/local/nginx/sbin/nginx && (/usr/local/nginx/sbin/nginx 600 &) && sleep 1 && $(runs /usr/local/nginx/sbin/nginx)" \
    "자리 안에서 도는 1.31.9"
run_case p05-usrbin-running-fixed "$DEBIAN12" 0 \
    "cp /bin/sleep /usr/bin/nginx && printf 'nginx/1.31.9\\\\000' >>/usr/bin/nginx && (/usr/bin/nginx 600 &) && sleep 1 && $(runs /usr/bin/nginx)" \
    "/usr/bin 에서 도는 1.31.9 — Fedora 의 자리"

settle
echo "── F. 목록 밖 패키지 ──"
run_case f01-foreign-deb "$DEB12" 6 "$(deb_rename nginx-plus)" "nginx-plus 패키지가 깐 /usr/sbin/nginx — 판정하지 않고 알린다"

settle
echo "── N. nginx 없음 ──"
run_case n01-none-debian "$DEBIAN12" 0 ":" "nginx 없음"
run_case n02-none-alpine "$ALPINE322" 0 ":" "nginx 없음"

settle
echo "── S. 화면 ──"
s=$OUT/cases/d01-deb12-prev/screen.txt
# 머리 줄(룰 이름)에도 CVE 가 있어 그 줄을 빼고 취약 줄의 문구를 본다.
grep -v "$RULE [0-9]" "$s" 2>/dev/null | grep -q 'nginx2root(CVE-2026-123007 외 넷)의 영향 버전' && a=1 || a=0
check "S1 취약 줄의 CVE 문구" "$a" "d01 화면(머리 줄 빼고)"
# 까닭 괄호는 영향 쪽과 고친 쪽을 다 본다. 목록 밖 패키지는 라벨에도 같은 낱말이 있어 까닭에만 있는 문구를 본다.
hit='1.30.7 아래이거나 1.31.0 ~ 1.31.8'
fix='1.31.9 이상은 고친 버전'
grep -q '버전을 읽지 못했습니다' "$OUT/cases/x03-src-noversion/screen.txt" 2>/dev/null \
    && grep -q "$hit" "$OUT/cases/x03-src-noversion/screen.txt" 2>/dev/null \
    && grep -q "$fix" "$OUT/cases/x03-src-noversion/screen.txt" 2>/dev/null \
    && grep -q '이 룰이 보는 자리' "$OUT/cases/p01-outside-running/screen.txt" 2>/dev/null \
    && grep -q "$hit" "$OUT/cases/p01-outside-running/screen.txt" 2>/dev/null \
    && grep -q "$fix" "$OUT/cases/p01-outside-running/screen.txt" 2>/dev/null \
    && grep -q '이 룰이 판정하지 않습니다' "$OUT/cases/f01-foreign-deb/screen.txt" 2>/dev/null && a=1 || a=0
check "S2 확인 필요 까닭 — 판 없음 · 자리 밖 · 목록 밖 패키지" "$a" "x03 · p01 의 영향 · 고친 판 괄호 · f01 의 까닭 줄"
n=$(cat "$OUT"/cases/*/screen.txt 2>/dev/null | grep -c '해소되지 않았습니다' || true)
[ "$n" = 0 ] && a=1 || a=0
check "S3 미해소 경고 0" "$a" "모든 경우의 화면에서 $n 줄"
n=$(cat "$OUT"/cases/*/screen.txt 2>/dev/null | grep -c -e '1.31.9 아래면' -e '1.31.9 또는 1.30.7 이상으로 올리' || true)
[ "$n" = 0 ] && a=1 || a=0
check "S4 옛 문구('1.31.9 아래면' · '1.31.9 또는 1.30.7 이상') 0" "$a" "모든 경우의 화면에서 $n 줄"
# 이상 없음(0)의 화면은 맞은 줄을 적지 않아 결과 파일(scan.json)에서 본다 — 같은 찾기가 f01 에서는 맞아야 한다.
n=$(cat "$OUT"/cases/b0[1-3]-*/scan.json 2>/dev/null | grep -c 'foreign_pkg_nginx#' || true)
k=$(cat "$OUT"/cases/f01-*/scan.json 2>/dev/null | grep -c 'foreign_pkg_nginx#' || true)
[ "$n" = 0 ] && [ "$k" -gt 0 ] && a=1 || a=0
check "S5 배포판 패키지에 목록 밖 패키지 줄 없음" "$a" "b01 ~ b03 결과에서 $n 줄 · f01 에서 $k 줄"
up='stable 갈래(1.30.x)는 1.30.7 이상으로 올리십시오'
grep -q "$up" "$OUT/cases/x01-src-1318/screen.txt" 2>/dev/null \
    && grep -q "$up" "$OUT/cases/x04-usrsbin-nopkg/screen.txt" 2>/dev/null && a=1 || a=0
check "S6 직접 빌드 취약 줄의 올릴 버전(stable 갈래)" "$a" "x01 · x04 화면"
why='이 패키지를 낸 곳이 고친 버전을 이 룰이 알지 못합니다 — 그곳의 보안 공지'
grep -q "$why" "$OUT/cases/d29-ppa/screen.txt" 2>/dev/null \
    && grep -q "$why" "$OUT/cases/r91-centos-stream9/screen.txt" 2>/dev/null && a=1 || a=0
check "S7 고친 판을 모르는 패키지의 까닭" "$a" "d29 · r91 화면"
eol='지원 중인 버전으로 옮기십시오'
grep -q "$eol" "$OUT/cases/d08-deb11-last/screen.txt" 2>/dev/null \
    && grep -q "$eol" "$OUT/cases/r46-rocky8-114/screen.txt" 2>/dev/null && a=1 || a=0
check "S8 지원이 끝난 패키지의 할 일" "$a" "d08 · r46 화면"

pass=$(awk -F'\t' '$2 == 1' "$OUT/checks.tsv" | wc -l)
total=$(wc -l <"$OUT/checks.tsv")
echo "── 합: $pass / $total ──"
[ "$pass" = "$total" ]
