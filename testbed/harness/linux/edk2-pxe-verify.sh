#!/bin/bash
# rc 묶음: edk2-pxe
# 룰: edk2-pxe-check-linux — 묶어 낸 출시(ci/batch.sh)가 바뀐 룰의 필수 점검 ① 로 이 하네스를 찾는다(--bin · --plugins · --out)
# 이미지: debian:12 ubuntu:24.04 rockylinux:9 almalinux@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375
# 하네스 표: WSL · docker(경우마다 네트워크 없는 컨테이너) | EDK II PXE 리눅스 점검의 판정 — 서버 펌웨어(DMI 주입 · Supermicro 표) · 가상 머신 펌웨어(OVMF) 패키지의 판 · 공급사 · RHEL EUS · Amazon Linux 갈래
# EDK II PXE 점검 룰(edk2-pxe-check-linux — CVE-2026-97631 · 서버 펌웨어 · 가상 머신 펌웨어 OVMF 패키지)을 배포판 컨테이너에서 잰다.
#
# 호스트(WSL)에서, 저장소 루트:
#
#   bash testbed/harness/linux/edk2-pxe-verify.sh --bin <remedy> --plugins <edk2-pxe-check-linux 가 든 폴더> \
#        [--out <결과 폴더>]
#
# `--bin` 은 **musl 정적** remedy 다(개발 빌드는 `musl-dev-build.sh`). `--plugins` 는 `edk2-pxe-check-linux/` 를 담은
# 폴더다(저장소의 `plugins/` 나 내려받아 푼 꾸러미의 `plugins/`). 처음 한 번은 배포판 저장소에 닿아야 한다 — OVMF 를 깐
# 이미지와 rpmbuild 를 깐 이미지를 지어 두고(`remedy-harness/edk2pxe:*`), 다음부터는 그 이미지를 쓴다. 바탕 이미지는 미리
# 받아 둔다(머리의 `# 이미지:` 줄 — 출시 전 필수 점검의 러너가 그 줄대로 받는다).
#
# # 무해한가
#
# **실검체는 없다.** 이 결함은 네트워크 부팅 중인 펌웨어의 것이라 컨테이너에서 재현하지 않는다 — 룰은 패키지 기록만 본다.
# Debian 12 · Ubuntu 24.04 · AlmaLinux 10 은 배포판 저장소의 OVMF 패키지를 그대로 깐다. 그 밖의 경우는 **자리 채우기**다 —
# rpmbuild 로 지은 빈 rpm(이름 · 판 · 공급사만 있다)을 넣는다. 경우마다 네트워크 없는 일회용 컨테이너에서 remedy 가 읽기만 한다.
#
# 서버 펌웨어(3차)는 **DMI 를 주입한다** — 경우마다 호스트의 빈 폴더에 `dmi/id/<칸>` 파일 일곱을 적어 컨테이너의
# `/sys/class` 위에 읽기 전용으로 붙인다(`/sys/class/dmi/id` 자리는 WSL2 에 없어 그 자리에는 붙지 않는다 · 2026-12-03 실측).
# 그래서 이 기계 · 러너의 실제 펌웨어와 상관없이 같은 값을 읽는다. 패키지 경우(B · R)는 고친 Supermicro 펌웨어
# (X12DPi-NT6 · 2.7 — 공지의 고친 판 그대로)를 주입해 1 · 2차처럼 패키지 판정만 잰다 — 3차의 룰은 펌웨어를 가르지 못하면 6 이다.
#
# # 상류를 고정한다
#
# 배포판이 고친 패키지를 내면 '깐 그대로' 칸의 판이 오른다. Debian · Ubuntu 는 1차가 판과 상관없이 확인 필요(6)라 뒤집히지
# 않는다. AlmaLinux 10 은 바탕을 다이제스트로 고정하고(10.3 · 정상 설치 표 · PHP 11월 하네스와 같은 이미지) 저장소의 가장 새
# 판을 깐다 — 고친 판(20260221-7.el10_3.2.alma.1) 이상으로만 오르므로 0 이 뒤집히지 않는다(A1 이 그 판을 잰다). 취약 판 ·
# RHEL · Amazon Linux 의 판은 빈 rpm 이라 저장소가 바뀌어도 그대로다.
#
# # 무엇을 재나
#
# A 깐 판 2칸 · B 깐 그대로 4칸 · R 빈 rpm 38칸(1차 20 · 2차 18 — RHEL · AlmaLinux · Rocky 8 · Oracle Linux 8 · 9 · 10 과 그
# KVM 저장소의 에포크 줄 · 이 룰이 모르는 에포크 줄) · F 서버 펌웨어 19칸(종료 코드) · S 화면 10칸(확인 필요의 까닭 · 펌웨어 정보) · 합 73칸.
# 준비 셸이 실패하면(빈 rpm 을 넣지 못함 등) 그 경우의 종료 코드를 97 로 적는다 — 기대와 달라 실패로 센다.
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

RULE=edk2-pxe-check-linux
[ -n "$BIN" ] && [ -x "$BIN" ] || { echo "--bin <remedy 실행 파일 · musl 정적> 이 필요하다" >&2; exit 2; }
[ -f "$PLUGINS/$RULE/plugin.yaml" ] || { echo "--plugins 에 $RULE 이 없다: $PLUGINS" >&2; exit 2; }
command -v docker >/dev/null || { echo "docker 가 없다" >&2; exit 2; }
# AlmaLinux 10.3 바탕(머리의 `# 이미지:` 줄과 같은 값).
ALMA10=almalinux@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375
for base in debian:12 ubuntu:24.04 rockylinux:9 "$ALMA10"; do
    docker image inspect "$base" >/dev/null 2>&1 || { echo "$base 이미지가 없다 — docker pull $base" >&2; exit 2; }
done
[ -n "$OUT" ] || OUT="$(pwd)/testbed/harness/results/edk2pxe-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
: >"$OUT/checks.tsv"

check() { # 이름 · 1|0 · 메모
    if [ "$2" = 1 ]; then printf '  OK   %-46s %s\n' "$1" "$3"
    else printf '  실패 %-46s %s\n' "$1" "$3"; fi
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$OUT/checks.tsv"
}

# ── 이미지 — 배포판의 OVMF 와 rpmbuild 를 깐다(망이 필요한 것은 여기뿐) ─────────────────────────────
IMG=remedy-harness/edk2pxe
prepare() { # 꼬리표 · 바탕 이미지 · 설치 명령
    local tag=$1 base=$2 install=$3 name
    docker image inspect "$IMG:$tag" >/dev/null 2>&1 && return 0
    name="remedy-edk2pxe-prep-$tag"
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
DEB='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends'
ALMA10_ID=alma10-${ALMA10##*:}
ALMA10_ID=${ALMA10_ID:0:19}
prepare_again debian12-ovmf debian:12 "$DEB ovmf >/dev/null && dpkg-query -W ovmf" \
    || { echo "debian12-ovmf 이미지를 짓지 못했다(Debian 미러)" >&2; exit 9; }
prepare_again ubuntu2404-ovmf ubuntu:24.04 "$DEB ovmf >/dev/null && dpkg-query -W ovmf" \
    || { echo "ubuntu2404-ovmf 이미지를 짓지 못했다(Ubuntu 미러)" >&2; exit 9; }
prepare_again "$ALMA10_ID-ovmf" "$ALMA10" 'dnf -y -q install edk2-ovmf >/dev/null && rpm -q edk2-ovmf' \
    || { echo "$ALMA10_ID-ovmf 이미지를 짓지 못했다(AlmaLinux 10 미러)" >&2; exit 9; }
prepare_again rocky9-rpmbuild rockylinux:9 'dnf -y -q install rpm-build >/dev/null && command -v rpmbuild' \
    || { echo "rocky9-rpmbuild 이미지를 짓지 못했다(Rocky 9 미러)" >&2; exit 9; }

# 깐 판을 잰다 — 고친 판 이상인지(배포판 자신의 비교로).
in_image() { docker run --rm --network none "$IMG:$1" sh -c "$2" 2>/dev/null; }
v=$(in_image "$ALMA10_ID-ovmf" "rpm -q --qf '%{EPOCH}|%{VERSION}-%{RELEASE}|%{VENDOR}' edk2-ovmf"); printf '%s' "$v" >"$OUT/installed-alma10.txt"
IFS='|' read -r ep vr vend <<<"$v"
a=0
if [ "$ep" = '(none)' ] && [ "$vend" = AlmaLinux ] \
    && in_image "$ALMA10_ID-ovmf" "rpm --eval '%{lua: print(rpm.vercmp(\"$vr\", \"20260221-7.el10_3.2\"))}'" | grep -qx '[01]'; then
    a=1
fi
check "A1 AlmaLinux 10.3 의 edk2-ovmf 가 고친 판 이상" "$a" "$v"
v=$(in_image rocky9-rpmbuild "command -v rpmbuild >/dev/null && rpm -qa --qf '%{NAME}\n' | grep -c -E '^(edk2|qemu-ovmf|qemu-uefi)'")
[ "$v" = 0 ] && a=1 || a=0
check "A2 rocky9-rpmbuild 에 rpmbuild 가 있고 OVMF 패키지는 없다" "$a" "OVMF 이름의 rpm ${v:-?}개"

# ── 경우 — 네트워크 없는 일회용 컨테이너 · 패키지 기록만 바꾼다 ─────────────────────────────────────
W=$(mktemp -d /tmp/remedy-edk2pxe-verify.XXXXXX)
cleanup() { # 컨테이너가 root 로 쓴 결과는 컨테이너로 지운다
    docker run --rm -v "$W:/w" debian:12 rm -rf /w/b /w/res >/dev/null 2>&1
    rm -rf "$W"
}
trap cleanup EXIT
mkdir -p "$W/b/plugins" "$W/res"
cp "$BIN" "$W/b/remedy"
cp -r "$PLUGINS/$RULE" "$W/b/plugins/"
# 자리 채우기 rpm 을 지어 넣는다 — `sh /b/rpm-put.sh <이름> <판> <릴리스> <공급사> [<에포크>]`. 이름 · 판 · 공급사(와 에포크)만
# 있는 빈 rpm 이다. 넣은 뒤 공급사 · 판(에포크가 있으면 `에포크:판-릴리스`)이 그대로 읽히는지 본다. 에포크는 Oracle KVM 저장소의
# 자체 판 줄(8 은 1 · 9 는 30)을 흉내 낸다(2차 · 2026-12-02).
cat >"$W/b/rpm-put.sh" <<'RPM'
set -e
name=$1
ver=$2
rel=$3
vendor=$4
epoch=${5:-}
top=/tmp/rb-$name
rm -rf "$top"
mkdir -p "$top/SPECS"
{
    echo "Name: $name"
    [ -z "$epoch" ] || echo "Epoch: $epoch"
    echo "Version: $ver"
    echo "Release: $rel"
    echo "Summary: placeholder"
    echo "License: MIT"
    echo "Vendor: $vendor"
    echo "BuildArch: noarch"
    echo "%description"
    echo "placeholder"
    echo "%files"
} >"$top/SPECS/p.spec"
rpmbuild -bb --define "_topdir $top" "$top/SPECS/p.spec" >"$top/build.log" 2>&1 || { cat "$top/build.log"; exit 1; }
rpm -i --nodeps "$top"/RPMS/noarch/"$name"-"$ver"-*.noarch.rpm
if [ -z "$epoch" ]; then
    [ "$(rpm -q --qf '%{VENDOR}|%{VERSION}-%{RELEASE}' "$name")" = "$vendor|$ver-$rel" ]
else
    [ "$(rpm -q --qf '%{VENDOR}|%{EPOCH}:%{VERSION}-%{RELEASE}' "$name")" = "$vendor|$epoch:$ver-$rel" ]
fi
RPM

# 주입할 펌웨어 — `공급사|판|날짜|보드 공급사|보드|시스템 공급사|제품`(DMI 의 bios_vendor · bios_version · bios_date ·
# board_vendor · board_name · sys_vendor · product_name). `none` 이면 DMI 가 없는 `/sys/class`(컨테이너 · WSL2 와 같은 0건).
# 패키지 경우의 바탕은 공지의 고친 판 그대로인 Supermicro 보드다(공급사 · 날짜 꼴은 공개 하드웨어 기록의 H11DSi 와 같다).
SMC_FIXED='American Megatrends Inc.|2.7|07/12/2025|Supermicro|X12DPi-NT6|Supermicro|Super Server'
fw_class() { # 이름 · 주입 값 — 붙일 `/sys/class` 폴더를 짓고 그 경로를 낸다
    local d="$W/fw/$1/class" bv ver date brv brn sv pn
    mkdir -p "$d"
    if [ "$2" != none ]; then
        mkdir -p "$d/dmi/id"
        IFS='|' read -r bv ver date brv brn sv pn <<<"$2"
        printf '%s\n' "$bv" >"$d/dmi/id/bios_vendor"
        printf '%s\n' "$ver" >"$d/dmi/id/bios_version"
        printf '%s\n' "$date" >"$d/dmi/id/bios_date"
        printf '%s\n' "$brv" >"$d/dmi/id/board_vendor"
        printf '%s\n' "$brn" >"$d/dmi/id/board_name"
        printf '%s\n' "$sv" >"$d/dmi/id/sys_vendor"
        printf '%s\n' "$pn" >"$d/dmi/id/product_name"
    fi
    printf '%s' "$d"
}

: >"$OUT/cases.tsv"
run_case() { # 이름 · 이미지 꼬리표 또는 바탕 이미지 · 기대 종료 코드 · 준비 셸 · 메모 · [주입할 펌웨어 — 없으면 SMC_FIXED]
    local name=$1 image=$2 want=$3 setup=$4 note=$5 d="$W/res/$1" class
    case "$image" in */*|*:*) ;; *) image="$IMG:$image" ;; esac
    mkdir -p "$d"
    class=$(fw_class "$name" "${6:-$SMC_FIXED}")
    docker run --rm --pull=never --network none -v "$W/b:/b:ro" -v "$d:/o" -v "$class:/sys/class:ro" "$image" sh -c \
        "{ $setup
         } || { echo 97 >/o/rc; chmod -R a+rX /o; exit 0; }
         REMEDY_LANG=ko LANG=C.UTF-8 /b/remedy scan --plugin /b/plugins/$RULE/plugin.yaml \
             --out-dir /o/out >/o/screen.txt 2>&1; echo \$? >/o/rc; chmod -R a+rX /o" </dev/null >"$d/setup.log" 2>&1
    local rc
    rc=$(cat "$d/rc" 2>/dev/null || echo 99)
    printf '%s\t%s\t%s\t%s\n' "$name" "$want" "$rc" "$note" >>"$OUT/cases.tsv"
    check "$name" "$([ "$rc" = "$want" ] && echo 1 || echo 0)" "기대 $want · 종료 $rc · $note"
    mkdir -p "$OUT/cases/$name"
    cp "$d/screen.txt" "$d/rc" "$d/setup.log" "$OUT/cases/$name/" 2>/dev/null
    find "$d/out" -name '*.json' -exec cp {} "$OUT/cases/$name/" \; 2>/dev/null
}

echo "── B. 깐 그대로 ──"
run_case b01-debian12-ovmf debian12-ovmf 6 ":" "Debian 12 의 ovmf — 배포판 고친 패키지 없음(2026-12-02 · vulnerable)"
run_case b02-ubuntu2404-ovmf ubuntu2404-ovmf 6 ":" "Ubuntu 24.04 의 ovmf — 배포판 고친 패키지 없음(Needs evaluation)"
run_case b03-alma10-ovmf "$ALMA10_ID-ovmf" 0 ":" "AlmaLinux 10.3 의 edk2-ovmf — ALSA-2026:100687 이상(A1)"
run_case b04-debian12-none debian:12 0 ":" "OVMF 패키지 없음"

echo "── R. 빈 rpm — 판 · 공급사 ──"
RH="'Red Hat, Inc.'"
AL="'Amazon Linux'"
RK="'Rocky Enterprise Software Foundation'"
OR="'Oracle America'"
put() { printf 'sh /b/rpm-put.sh %s %s %s %s %s' "$1" "$2" "$3" "$4" "${5:-}"; }
run_case r01-rhel9-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20241117 9.el9 "$RH")" "RHEL 9 의 고치기 전 판 20241117-9.el9"
run_case r02-rhel9-fixed rocky9-rpmbuild 0 "$(put edk2-ovmf 20241117 9.el9_9.2 "$RH")" "RHSA-2026:100717 의 판 20241117-9.el9_9.2"
run_case r03-rhel9-aarch64-vuln rocky9-rpmbuild 2 "$(put edk2-aarch64 20241117 9.el9_9.1 "$RH")" "edk2-aarch64 20241117-9.el9_9.1 — 고친 판 아래"
run_case r04-rhel9-eus96 rocky9-rpmbuild 6 "$(put edk2-ovmf 20241117 3.el9_6.2 "$RH")" "RHEL 9.6 EUS 꼴(el9_6) — 고친 패키지 공지 없음"
run_case r05-rhel10-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20260221 7.el10_3.1 "$RH")" "RHEL 10.3 의 20260221-7.el10_3.1 — 고친 판 아래"
run_case r06-rhel10-fixed rocky9-rpmbuild 0 "$(put edk2-ovmf 20260221 7.el10_3.2 "$RH")" "RHSA-2026:100687 의 판 20260221-7.el10_3.2"
run_case r07-rhel10-2-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20251114 5.el10_2.2 "$RH")" "RHEL 10.2 EUS 의 20251114-5.el10_2.2 — 고친 판 아래"
run_case r08-rhel10-2-fixed rocky9-rpmbuild 0 "$(put edk2-ovmf 20251114 5.el10_2.3 "$RH")" "RHSA-2026:96240 의 판 20251114-5.el10_2.3"
run_case r09-rhel10-0-eus rocky9-rpmbuild 6 "$(put edk2-ovmf 20241117 2.el10_0.1 "$RH")" "RHEL 10.0 EUS 꼴(el10_0) — 고친 패키지 공지 없음"
run_case r10-rhel8 rocky9-rpmbuild 2 "$(put edk2-ovmf 20220126gitbb1bba3d77 13.el8 "$RH")" "RHEL 8 의 13.el8 — RHSA-2026:105069 아래(2차 · 1차는 공지 없음 6)"
run_case r11-rocky9-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20241117 9.el9 "$RK")" "Rocky 9.9 의 고치기 전 판(실측 저장소에 있다)"
run_case r12-alma9-el9-8 rocky9-rpmbuild 2 "$(put edk2-ovmf 20241117 5.el9_8 AlmaLinux)" "AlmaLinux 의 el9_8 꼴 — 재빌드는 EUS 가 없어 견준다"
run_case r13-alma10-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20260221 7.el10.alma.1 AlmaLinux)" "AlmaLinux 10.3 의 처음 판 20260221-7.el10.alma.1(실측 저장소에 있다)"
run_case r14-al2-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20240813 307.amzn2 "$AL")" "Amazon Linux 2 의 20240813-307.amzn2 — ALAS2-2026-4047 아래"
run_case r15-al2-fixed rocky9-rpmbuild 0 "$(put edk2-ovmf 20240813 315.amzn2 "$AL")" "ALAS2-2026-4047 의 판 20240813-315.amzn2"
run_case r16-al2-old rocky9-rpmbuild 2 "$(put edk2-ovmf 20200801stable 1.amzn2.0.8 "$AL")" "Amazon Linux 2 의 옛 갈래 20200801stable-1.amzn2.0.8"
run_case r17-al2023 rocky9-rpmbuild 0 "$(put edk2-ovmf 20260508 2.amzn2023 "$AL")" "Amazon Linux 2023 — ALAS 가 Not Affected"
run_case r18-centos-stream rocky9-rpmbuild 6 "$(put edk2-ovmf 20241117 10.el9 CentOS)" "CentOS Stream 9 — 공급사가 다르다"
run_case r19-fedora rocky9-rpmbuild 6 "$(put edk2-ovmf 20261117 1.fc45 "'Fedora Project'")" "Fedora 45 — 고친 패키지 공지를 받지 못했다"
run_case r20-suse rocky9-rpmbuild 6 "$(put qemu-ovmf-x86_64 202308 150600.5.28.1 "'SUSE LLC <https://www.suse.com/>'")" "openSUSE Leap 15.6 의 qemu-ovmf-x86_64 — Affected"

echo "── R. 2차 — RHEL · AlmaLinux · Rocky 8 · Oracle Linux 8 · 9 · 10(판은 2026-12-02 21:18 이미지 저장소의 실측) ──"
run_case r21-rhel8-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20220126gitbb1bba3d77 13.el8_10.10 "$RH")" "RHEL 8.10 의 13.el8_10.10 — RHSA-2026:105069 아래"
run_case r22-rhel8-fixed rocky9-rpmbuild 0 "$(put edk2-ovmf 20220126gitbb1bba3d77 13.el8_10.12 "$RH")" "RHSA-2026:105069 의 판 13.el8_10.12"
run_case r23-rhel8-eus88 rocky9-rpmbuild 6 "$(put edk2-ovmf 20220126gitbb1bba3d77 6.el8_8.4 "$RH")" "RHEL 8.8 EUS 꼴(el8_8) — 고친 패키지 공지 없음"
run_case r24-rocky8-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20220126gitbb1bba3d77 13.el8_10.10 Rocky)" "Rocky 8.10(공급사 Rocky)의 13.el8_10.10 — 실측 저장소에 있다"
run_case r25-alma8-fixed rocky9-rpmbuild 0 "$(put edk2-ovmf 20220126gitbb1bba3d77 13.el8_10.12 AlmaLinux)" "AlmaLinux 8.10 이 까는 13.el8_10.12(실측)"
run_case r26-ol8-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20220126gitbb1bba3d77 13.el8_10.10 "$OR")" "Oracle Linux 8.10 이 까는 13.el8_10.10(실측) — ELSA-2026-105069 아래"
run_case r27-ol8-fixed rocky9-rpmbuild 0 "$(put edk2-ovmf 20220126gitbb1bba3d77 13.el8_10.12 "$OR")" "ELSA-2026-105069 의 판 13.el8_10.12"
run_case r28-ol8-kvm-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20260522 1.el8 "$OR" 1)" "Oracle 8 KVM 저장소의 1:20260522-1.el8 — 에포크가 높아도 ELSA-2026-500676 아래"
run_case r29-ol8-kvm-fixed rocky9-rpmbuild 0 "$(put edk2-ovmf 20261104 1.el8 "$OR" 1)" "ELSA-2026-500676 의 판 1:20261104-1.el8"
run_case r30-ol9-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20241117 9.0.1.el9 "$OR")" "Oracle 9 의 20241117-9.0.1.el9 — RHEL 의 고친 판보다 높게 읽히는 함정(실측 저장소에 있다)"
run_case r31-ol9-fixed rocky9-rpmbuild 0 "$(put edk2-ovmf 20241117 9.0.1.el9_9.2 "$OR")" "Oracle Linux 9.9 가 까는 ELSA-2026-100717 의 판(실측)"
run_case r32-ol9-kvm-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20260522 1.el9 "$OR" 30)" "Oracle 9 KVM 저장소의 30:20260522-1.el9 — ELSA-2026-500677 아래"
run_case r33-ol9-kvm-fixed rocky9-rpmbuild 0 "$(put edk2-ovmf 20261104 1.el9 "$OR" 30)" "ELSA-2026-500677 의 판 30:20261104-1.el9"
run_case r34-ol10-vuln rocky9-rpmbuild 2 "$(put edk2-ovmf 20260221 7.el10_3.1 "$OR")" "Oracle 10 의 20260221-7.el10_3.1(실측 저장소 · .0.1 없음) — ELSA-2026-100687 아래"
run_case r35-ol10-fixed rocky9-rpmbuild 0 "$(put edk2-ovmf 20260221 7.0.1.el10_3.2 "$OR")" "Oracle Linux 10.2 가 까는 ELSA-2026-100687 의 판(실측)"
run_case r36-ol10-2-fixed rocky9-rpmbuild 0 "$(put edk2-ovmf 20251114 5.0.1.el10_2.3 "$OR")" "ELSA-2026-96240 의 판 20251114-5.0.1.el10_2.3(10.2 줄)"
run_case r37-ol7 rocky9-rpmbuild 6 "$(put edk2-ovmf 20180508gitee3198e672e2 5.el7 "$OR")" "Oracle Linux 7 꼴 — 고친 패키지 공지 없음"
run_case r38-ol10-epoch rocky9-rpmbuild 6 "$(put edk2-ovmf 20260522 1.el10 "$OR" 30)" "Oracle 10 의 에포크 줄(이 룰이 모르는 줄) — 에포크가 높아 RHEL 줄로는 늘 '고침' 이라 확인 필요"

echo "── F. 서버 펌웨어 — DMI 주입(3차 · Supermicro 공지 2026년 10월의 표) ──"
# 판정 칸은 종료 코드로, 확인 필요 줄은 화면에 그 까닭(또는 펌웨어 정보)이 있는지로 잰다 — 6 은 까닭이 넷이라 코드만으로 가르지 못한다.
screen_has() { # 검사 이름 · 경우 · 화면에서 찾을 글 · 메모
    local a=0
    grep -qF -- "$3" "$OUT/cases/$2/screen.txt" 2>/dev/null && a=1
    check "$1" "$a" "$4"
}
smc() { printf 'American Megatrends Inc.|%s|07/12/2025|Supermicro|%s|Supermicro|Super Server' "$2" "$1"; } # 보드 · 판
run_case f01-smc-vuln debian:12 2 ":" "X12DPi-NT6 의 2.6 — 공지의 고친 판 2.7 아래" "$(smc X12DPi-NT6 2.6)"
run_case f02-smc-fixed debian:12 0 ":" "X12DPi-NT6 의 2.7 — 고친 판 그대로" "$(smc X12DPi-NT6 2.7)"
run_case f03-smc-later debian:12 0 ":" "X12DPi-NT6 의 2.7a — 고친 판 다음(글자 꼬리)" "$(smc X12DPi-NT6 2.7a)"
run_case f04-smc-tail-vuln debian:12 2 ":" "X13SAE-F 의 5.3 — 고친 판 5.3a 아래(글자 꼬리를 판으로 읽는다)" "$(smc X13SAE-F 5.3)"
run_case f05-smc-tail-fixed debian:12 0 ":" "X13SAE-F 의 5.3a — 고친 판 그대로" "$(smc X13SAE-F 5.3a)"
run_case f06-smc-case debian:12 2 ":" "H11DSi 의 3.0(공개 하드웨어 기록의 값) — 공지 H11DSI/-NT 의 3.7a 아래 · 대소문자" "$(smc H11DSi 3.0)"
run_case f07-smc-combined debian:12 2 ":" "묶은 이름 그대로 X13SAN-H/-E/-L/-C 의 5.2 — 고친 판 5.3a 아래" "$(smc 'X13SAN-H/-E/-L/-C' 5.2)"
run_case f08-smc-paren debian:12 2 ":" "괄호를 펼친 X14SBI-F 의 1.9 — 공지 X14SBI-(T)F 의 2.0 아래" "$(smc X14SBI-F 1.9)"
run_case f09-smc-series debian:12 2 ":" "X12SPM Series 의 X12SPM-TF · 2.6 — 고친 판 2.7 아래" "$(smc X12SPM-TF 2.6)"
run_case f10-smc-request debian:12 6 ":" "X11SSH-F 의 2.5(공개 하드웨어 기록의 값) — 공지 By request" "$(smc X11SSH-F 2.5)"
run_case f11-smc-range-vuln debian:12 2 ":" "H12DSG-O-CPU 의 3.6 — 고친 판 3.7(Milan) · 3.8(Rome) 둘 다 아래" "$(smc H12DSG-O-CPU 3.6)"
run_case f12-smc-range-mid debian:12 6 ":" "H12DSG-O-CPU 의 3.7 — 고친 판이 CPU 에 따라 갈린다" "$(smc H12DSG-O-CPU 3.7)"
run_case f13-smc-u6-mid debian:12 6 ":" "X12DPG-U6 의 2.4a — 공지 'v 2.4.a' 를 어느 꼴로 읽느냐에 따라 갈린다" "$(smc X12DPG-U6 2.4a)"
run_case f14-smc-format debian:12 6 ":" "X12DPi-NT6 의 2.7A — 판 꼴(소문자 꼬리)이 아니면 견주지 않는다" "$(smc X12DPi-NT6 2.7A)"
run_case f15-smc-unlisted debian:12 6 ":" "표에 없는 Supermicro 보드 X10DRi" "$(smc X10DRi 3.4)"
run_case f16-dell debian:12 6 ":" "고친 판 표가 없는 제조사(Dell)" 'Dell Inc.|1.9.2|03/15/2024|Dell Inc.|0NWDTH|Dell Inc.|PowerEdge R650'
run_case f17-ovmf-guest debian:12 6 ":" "QEMU + OVMF 가상 머신(2026-12-03 실측의 공급사 · 판 · 시스템)" \
    'EFI Development Kit II / OVMF|0.0.0|02/06/2015|||QEMU|Standard PC (Q35 + ICH9, 2009)'
run_case f18-no-dmi debian:12 6 ":" "DMI 가 없는 자리(컨테이너 · WSL2 와 같은 0건)" none
run_case f19-smc-vuln-ovmf debian12-ovmf 2 ":" "취약 Supermicro BIOS + Debian 의 ovmf(확인 필요) — 취약이 앞선다" "$(smc X12DPi-NT6 2.6)"
screen_has "S01 취약의 뜻 줄" f01-smc-vuln "고친 버전보다 낮습니다" "smc_vuln 의 label"
screen_has "S02 By request 의 까닭" f10-smc-request "By request" "smc_request"
screen_has "S03 CPU 로 갈리는 판의 까닭" f12-smc-range-mid "견주지 못합니다" "표 밖과 같은 줄"
screen_has "S04 꼴이 다른 공지 판의 까닭" f13-smc-u6-mid "견주지 못합니다" "표 밖과 같은 줄"
screen_has "S05 판 꼴이 다른 BIOS 의 까닭" f14-smc-format "견주지 못합니다" "표 밖과 같은 줄"
screen_has "S06 표에 없는 보드의 까닭" f15-smc-unlisted "견주지 못합니다" "표 밖"
screen_has "S07 표 없는 제조사의 까닭" f16-dell "견주지 못합니다" "표 밖"
screen_has "S08 표 없는 제조사의 펌웨어 정보" f16-dell "PowerEdge R650" "6 + 펌웨어 정보(2026-12-03 결정)"
screen_has "S09 가상 머신의 까닭" f17-ovmf-guest "하이퍼바이저" "edk2_guest — 호스트에서 점검"
screen_has "S10 펌웨어를 못 읽은 까닭" f18-no-dmi "읽지 못했습니다" "not fw"

pass=$(awk -F'\t' '$2 == 1' "$OUT/checks.tsv" | wc -l)
total=$(wc -l <"$OUT/checks.tsv")
echo "── 합: $pass / $total ──"
[ "$pass" = "$total" ]
