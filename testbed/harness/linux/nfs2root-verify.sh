#!/bin/bash
# 룰: nfs2root-check — 묶어 낸 출시(ci/batch.sh)가 바뀐 룰의 필수 점검 ① 로 이 하네스를 찾는다(--bin · --plugins · --out)
# 이미지: debian:13 debian:12 ubuntu:24.04 fedora:44 almalinux:9 alpine:3.22
# rc 묶음: nfs2root
# 하네스 표: WSL · docker(경우마다 네트워크 없는 컨테이너) · python3 | NFS2ROOT 점검의 판정 575칸 — 지금 도는 커널과 이은 커널 패키지의 판 · 배포판마다의 고친 첫 판과 바로 앞 판(표 길 437칸) · NFS 서버 패키지 · 배포판 갈래
# NFS2ROOT 점검 룰(nfs2root-check)을 배포판 컨테이너에서 잰다(2026-11-26 · 0.1.0 — 이 룰의 첫 하네스 · 0.2.0 에서 stretch ·
# Ubuntu 24.04 HWE · RHEL 8.10 칸을 더했다 · 0.3.0 에서 지금 도는 커널로 판정하는 룰을 두 길로 잰다 · 0.4.0 에서 배포판마다의
# 고친 첫 버전과 바로 앞 버전을 재는 표 길을 더했다 · 0.5.0 에서 Ubuntu 14.04 ~ 24.04 의 지원 중인 갈래를 표에 더했다).
#
# 호스트(WSL · 러너)에서, 저장소 루트:
#
#   bash testbed/harness/linux/nfs2root-verify.sh --bin <remedy> --plugins <nfs2root-check 가 든 폴더> \
#        [--out <결과 폴더>]
#
# `--bin` 은 **musl 정적** remedy 다(Alpine 에서도 돌고, 주입 길의 evaluate 는 호스트에서 돈다 — 개발 빌드는
# `musl-dev-build.sh`). `--plugins` 는 `nfs2root-check/` 를 담은 폴더다(저장소의 `plugins/` 나 내려받아 푼 꾸러미의
# `plugins/`). 호스트에 python3 이 있어야 한다(주입 길). 처음 한 번은 배포판 저장소에 닿아야 한다 — NFS 서버 패키지를 깐
# 이미지를 지어 두고, 다음부터는 그 이미지를 쓴다.
#
# # 무해한가
#
# **실검체는 없다.** 커널 모듈 · nfsd 는 싣지도 띄우지도 않는다. 이미지는 배포판 저장소의 NFS 서버 패키지
# (nfs-kernel-server · nfs-utils)를 그대로 깐 것이고, Debian 13 하나는 저장소의 커널(linux-image-amd64)도 실제로 깐다.
# 그 밖의 커널은 패키지 기록의 **자리 채우기**다 — dpkg 는 `/var/lib/dpkg/status` 에 문단을 더하고, apk 는
# `/lib/apk/db/installed` 에 P: · V: 칸을 더하며, rpm 은 rpmbuild 로 지은 파일 없는 빈 패키지(이름 · 판 · 개정 · 공급사 ·
# epoch 만)를 넣는다 — RHEL 칸은 AlmaLinux 9 이미지에 공급사를 'Red Hat, Inc.' 로 적은 빈 패키지다. 룰은 그 기록만 읽는다.
# 경우마다 네트워크 없는 일회용 컨테이너에서 remedy 가 읽기만 하고, 주입 길은 그 결과 파일의 `kernel` 배열만 호스트에서
# 갈아 끼운다.
#
# # 세 길 (룰이 지금 도는 커널 `kernel` 과 이은 패키지로 판정한다)
#
# docker 로는 지금 도는 커널을 꾸미지 못한다 — 컨테이너는 호스트(WSL · 러너)의 커널을 함께 쓴다. 그래서 나눠 잰다.
#
# - **(가) scan 실물 길 `가-*`** — 컨테이너 안에서 `remedy scan`. 호스트 커널은 컨테이너의 패키지 기록과 이어지지 않으므로
#   문이 열린 칸은 모두 6(잇지 못함)이다 — 0.2.0 의 0 칸 · 2 칸이 컨테이너에서 0 · 2 를 내지 않는지 본다. 자리 채우기 칸
#   `가-T*` 는 dpkg 에 `linux-image-<호스트 release>` 기록을 넣어 실제 수집에서 '이어짐' 을 세운다 — 호스트의 build 에
#   `Debian <판>` 이 없고 signature 가 그 판이 아니므로, 이은 판이 영향 판이면 2(판정식이 먼저) · 고친 판 · 3.16 아래 ·
#   공지 없는 판이면 6 이다.
# - **(나) evaluate 주입 길** — 컨테이너에서 `remedy collect` → 호스트에서 `python3 -I -X utf8` 로 결과 파일의 `kernel` 배열만
#   갈아 끼움 → 호스트에서 `remedy evaluate`. 룰 머리 주석의 판정 표 행마다 칸을 둔다. 칸 id 는 0.2.0 그대로이고, 두 판이 함께
#   깔린 칸은 a(영향 판으로 돎) · b(고친 판으로 돎)로 나눴다.
# - **(다) 표 길 `표-*`** — 배포판마다의 고친 첫 버전(0)과 바로 앞 버전(2), 고친 버전이 아직 없거나 가르지 못하는 갈래(6)를 잰다(0.4.0). 고친 버전의
#   근거는 룰 폴더의 RELEASE.md 표이고, 앞 버전과 그 밖의 버전은 배포판 저장소에 실제로 있던 것이다(PTF 칸의 끝 번호만 꾸몄다).
#   배포판마다 컨테이너 하나에 표의 커널 기록을 모두 더해 collect 를 한 번 하고, 줄마다 지금 도는 커널만 갈아 끼워 evaluate
#   한다 — 다른 버전 수십 개가 함께 깔려 있어도 지금 도는 커널 하나로 판정하는지도 함께 잰다.
# - **V1 — 두 길의 대조** — 자리 채우기 칸(`가-TD*` · `가-TU*`)의 같은 컨테이너에서 collect 도 받아 호스트 커널 그대로를 주입한
#   evaluate 가 scan 과 종료 코드 · 감지 id 가 같아야 한다 — 주입 길이 손으로 지은 `kernel` 기록으로 실제 수집과 같은 판정을
#   내는가. Debian 칸(TD)은 호스트 build 를 견주는 빌드 대조를, Ubuntu 칸(TU)은 signature 대조를 탄다.
#
# **전제** — 어긋나면 종료 98 로 멈춘다(러너 이미지가 바뀌어 칸이 조용히 뜻을 잃지 않게).
#   P-a  자리 채우기 칸 밖의 (가) 칸에는 호스트 커널과 이어지는 기록(룰의 run_linked 와 같은 셋 — dpkg 이름 여섯 꼴 · dpkg ·
#        apk · rpm 의 판이 release_noarch 이거나 `:release_noarch` 로 끝남)이 없고, 자리 채우기 칸에는 있다
#   P-b  호스트 build 에 ` Debian ` · `-Alpine` 이 없다
#   P-c  호스트 release 가 숫자로 시작한다(판을 가르는 줄의 이름 `^linux-image-[0-9]`)
#   P-d  호스트 signature 에 자리 채우기 Ubuntu 칸의 `Ubuntu <판>-` 이 없다
# dpkg 는 패키지 이름을 소문자로 읽는다 — WSL 의 release(`…-WSL2`)로 지은 자리 채우기 이름을 `dpkg-query` 는 찾지 못한다.
# 이 하네스는 그 기록을 dpkg 도구로 읽지 않는다(수집기도 P-a 도 파일의 원문을 대소문자 그대로 견준다 — 리눅스의 equals 는
# 대소문자를 가린다). 러너(ubuntu-24.04)의 release 는 `<판>-<ABI>-azure` 꼴의 소문자다.
#
# # 무엇을 재나 (판정 표는 룰 머리 주석)
#
#   P    전제 5 — P1(Debian 13 에 실제로 깐 커널이 설치 상태이고 Debian 의 고친 판 6.12.117-1 이상 — dpkg 자신이 견준다) · P-a ~ P-d
#   가   scan 실물 42 — 문이 닫힘 D6 · R2 0 · 대상 없음 N1 0(화면에 '점검 대상이 이 기계에 없습니다') · 문이 열린 0.2.0 칸
#        D1 ~ D11(D6 밖) · U1 ~ U7 · F1 ~ F5 · R1 · R3 ~ R8 · A1 · A2 모두 6 · 자리 채우기 TD2 2 · TD1 6 · TU1 6 · TU2 6 ·
#        TU3 ~ TU6(지원이 끝난 Ubuntu 계열)은 호스트 커널의 이름이 Ubuntu 의 갈래면 2(러너의 `-azure`) · 아니면 6(WSL)
#   나   주입 87 — 판정 표의 행마다(번호는 아래 `나` 의 묶음 번호이고, 룰 머리 표의 행 차례가 아니다. 1 D6 · R2 · D6b · L3c / 2 K3 · K4 / 3 D2 · D3a · D4 · D8 · D10 · D11 · D13 · U1 · U3 · U4 · U5 · U6 ·
#        U7a · U7b · F2 · F3a · F5a · F7b · R1 · R3 · R6 · R7 · R8a · R9 · R12b · L2 · L4 · L5 / 4 D1 · D3b · D5 · D9b · U2 · F1 · F3b · F5b · F6 · R4 ·
#        R5 · R8b · R10 · R11 · R12a · F7a · L9a · L9b · L9c / 5a B2 / 5b B1 · B3 · B4 · B5 · B6 · B7 · B7e / 6 D9a · D12 · D14 · U8 · F4 · C1 · C2 ·
#        C3 · C4 / 7 L3a · L3b / 8 A2 · A3 / 9 A1 · A4 / 10 A5 · A6 · A7 · A8 · D7 · K1 · K2 · K5 · L6 · L7 · L8)
#        D6b · L3c 는 문이 닫힌 기계에서 넷째 · 셋째 확인 필요 줄이 서지 않는지, B5 · B6 은 빌드 대조의 끝 글자(` (` · `-`)가
#        앞자리가 같은 판을 맞다고 보지 않는지, B7 · B7e 는 판으로만 이은 dpkg 커널(B7e 는 epoch 가 붙은 판)도 넷째 줄을 받는지,
#        A7 · A8 은 apk 커널 없이 Alpine 꼴 커널로 돌 때 잇지 못함 줄이 서는지 본다
#   다   표 437 — Debian · Ubuntu(26.04 와 26.10 · 24.04 · 22.04 · 20.04 · 18.04 · 16.04 · 14.04) · RHEL · AlmaLinux · Rocky · Oracle · Amazon · SUSE 상자 열넷
#   S    화면 · 결과 3 — S1 2 칸의 감지 줄 아래 '지금 도는' 영향 판 문구(Debian 가-TD2 · 상류 F2 · 지원 끝 U4 · Ubuntu
#        표-u26.04-앞 · RHEL R3 · 다시 짓는 배포판 R1 · Amazon L2 · SUSE L5 · Alpine A2) · S2 확인 필요 까닭 넷(결과 파일 — 잇지 못함 까닭은 완화 문장까지 · 이은 칸에는 잇지 못함 까닭이
#        없다) · S3 대상이 있는 0 칸의 화면에 '점검 대상이 이 기계에 없습니다' 가 없다
#   V1   두 길의 대조 1(자리 채우기 8칸)
#
# 칸마다 종료 코드와 함께 결과 파일(scan 은 `--out-dir` 의 scan.json · 주입은 evaluate 의 s.json)에 든 감지 id 를 본다 —
# `!id` 는 없어야 할 id 다. 경우의 준비(기록 더하기 · rpm 짓기 · collect · 주입)가 실패하면 그 칸은 종료 98 로 실패다 —
# 준비 실패를 통과로 세지 않는다.
#
# 엔진이 1.28.0 아래면(이 룰의 min_core · `kernel` subject 가 1.28.0 부터 — 그 아래 엔진은 이 룰을 읽지 못한다) 칸마다
# `건너뜀 — 엔진 <판> < 1.28.0` 을 적고 판정하지 않는다(엔진 하네스 verify-linux.sh 의 K 절과 같은 꼴).
set -u

BIN=""
PLUGINS=""
OUT=""
RULE=nfs2root-check
TAB=$(printf '\t')
while [ $# -gt 0 ]; do
    case "$1" in
        --bin) BIN=$2; shift 2 ;;
        --plugins) PLUGINS=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        *) echo "모르는 인자: $1" >&2; exit 2 ;;
    esac
done

[ -n "$BIN" ] && [ -x "$BIN" ] || { echo "--bin <remedy 실행 파일 · musl 정적> 이 필요하다" >&2; exit 2; }
[ -f "$PLUGINS/$RULE/plugin.yaml" ] || { echo "--plugins 에 $RULE 이 없다: $PLUGINS" >&2; exit 2; }

# 이 룰의 칸을 판정하는가 — `kernel` subject 는 엔진 1.28.0 부터다.
KERNEL_SINCE=1.28.0
ENGINE="$("$BIN" --version 2>&1 \
    | sed -nE 's/.* ([0-9]+\.[0-9]+\.[0-9]+)(-[0-9A-Za-z.]+)? \(remedy\).*/\1/p' | head -1)"
[ -n "$ENGINE" ] || { echo "엔진 버전을 읽지 못했다(--version) — 칸을 판정할지 정할 수 없다" >&2; exit 2; }
if [ "$(printf '%s\n%s\n' "$KERNEL_SINCE" "$ENGINE" | sort -V | head -1)" = "$KERNEL_SINCE" ]; then
    JUDGE=1; JUDGE_WHY="판정 — 엔진 $ENGINE ≥ $KERNEL_SINCE"
else
    JUDGE=0; JUDGE_WHY="건너뜀 — 엔진 $ENGINE < $KERNEL_SINCE"
fi
if [ "$JUDGE" = 1 ]; then
    command -v docker >/dev/null || { echo "docker 가 없다" >&2; exit 2; }
    command -v python3 >/dev/null || { echo "python3 이 없다 — 주입 길이 호스트에서 결과 파일을 고친다" >&2; exit 2; }
    for base in debian:13 debian:12 ubuntu:24.04 fedora:44 almalinux:9 alpine:3.22; do
        docker image inspect "$base" >/dev/null 2>&1 || { echo "$base 이미지가 없다 — docker pull $base" >&2; exit 2; }
    done
fi
[ -n "$OUT" ] || OUT="$(pwd)/testbed/harness/results/nfs2root-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
: >"$OUT/checks.tsv"
: >"$OUT/cases.tsv"
echo "엔진 $ENGINE · 칸 $JUDGE_WHY"

check() { # 이름 · 1|0 · 메모
    if [ "$2" = 1 ]; then printf '  OK   %-44s %s\n' "$1" "$3"
    else printf '  실패 %-44s %s\n' "$1" "$3"; fi
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$OUT/checks.tsv"
}
SKIPPED=0
skip() {
    local n
    for n in "$@"; do
        SKIPPED=$((SKIPPED + 1))
        printf '  건너뜀 %-42s %s\n' "$n" "엔진 $ENGINE < $KERNEL_SINCE"
    done
}
# 칸 수까지 본다 — 경우를 짓다 멈추면 남은 경우가 조용히 사라지고 "실패 0" 이 남는다.
EXPECTED=575 # P 5 · 가 42 · 나 87 · 다 437 · S 3 · V 1
verdict() {
    local pass fail
    pass=$(awk -F"$TAB" '$2 == 1' "$OUT/checks.tsv" | wc -l)
    fail=$(awk -F"$TAB" '$2 != 1' "$OUT/checks.tsv" | wc -l)
    echo
    echo "통과 $pass · 실패 $fail  (전체 $((pass + fail)) / 기대 $EXPECTED)$(
        [ "$SKIPPED" -gt 0 ] && echo " · 건너뜀 $SKIPPED — 엔진 $ENGINE < $KERNEL_SINCE")" | tee "$OUT/verdict.txt"
    [ "$fail" = 0 ] && [ "$((pass + fail + SKIPPED))" = "$EXPECTED" ]
}
# 전제가 어긋났다 — 칸이 뜻을 잃었으므로 더 재지 않고 멈춘다.
stop98() {
    echo "전제 $1 이 어긋나 멈춘다(종료 98) — 칸의 기대값이 이 호스트에서 뜻을 잃는다" | tee -a "$OUT/verdict.txt"
    exit 98
}

# release_noarch 를 엔진과 따로 셈한다(verify-linux.sh 의 K1 과 같은 규칙) — 끝의 `+<변형>`(비지 않은 영숫자 · `_` · `-`)을
# 떼고, 남은 것이 닫힌 목록의 `.<아키텍처>` 로 끝나고 그 앞이 비지 않았으면 그 앞을, 아니면 원문 그대로.
noarch_of() {
    local r="$1" b="$1" v a
    case "$r" in
        *+*) v="${r##*+}"
             case "$v" in ''|*[!A-Za-z0-9_-]*) ;; *) b="${r%+*}" ;; esac ;;
    esac
    for a in x86_64 aarch64 ppc64le s390x i686 armv7hl riscv64; do
        case "$b" in ?*."$a") printf '%s' "${b%."$a"}"; return ;; esac
    done
    printf '%s' "$r"
}

# 주입할 커널 — `release|build|release_noarch|signature`(`[]` 는 빈 배열 · `denied` 는 빈 배열에 거부 한 건 — 수집기가
# osrelease 를 읽지 못했을 때의 꼴로, `/proc` 이 없는 chroot 가 이 꼴이다). build 는 배포판의 `uname -v`
# 꼴이다 — Debian 은 `Debian <패키지 판> (` · Alpine 은 `-Alpine`. signature 는 Ubuntu 의 `/proc/version_signature` 꼴이다.
k_deb() { printf '%s|#1 SMP PREEMPT_DYNAMIC Debian %s (2026-11-20)|%s|' "$2" "$1" "$2"; } # 패키지 판 · ABI
k_ub() { # ABI · 패키지 판 · 상류 판 — signature 의 꼬리는 release 의 갈래(`-generic` · `-aws` …)다
    local f=${1#*-}
    printf '%s|#50-Ubuntu SMP PREEMPT_DYNAMIC Fri Nov 20 2026|%s|Ubuntu %s-%s %s' "$1" "$1" "$2" "${f#*-}" "$3"
}
k_rpm() { printf '%s|#1 SMP PREEMPT_DYNAMIC Fri Nov 20 2026|%s|' "$1" "$(noarch_of "$1")"; } # release
k_apk() { printf '%s|#1-Alpine SMP PREEMPT_DYNAMIC 2026-11-20 10:00:00|%s|' "$1" "$1"; }   # release
k_raw() { printf '%s|%s|%s|' "$1" "$2" "$1"; } # release · build — 직접 지은 커널 · WSL · Proxmox
k_suse() { printf '%s|#1 SMP PREEMPT_DYNAMIC Fri Nov 20 10:00:00 UTC 2026 (3d1a2b3)|%s|' "$1" "$1"; } # release

# ── 이미지 — 배포판의 NFS 서버 패키지를 깐다(망이 필요한 것은 여기뿐) ───────────────────────────────
IMG=remedy-harness/nfs2root
prepare() { # 꼬리표 · 바탕 이미지 · 설치 명령
    local tag=$1 base=$2 install=$3 name
    docker image inspect "$IMG:$tag" >/dev/null 2>&1 && return 0
    name="remedy-nfs2root-prep-$tag"
    docker rm -f "$name" >/dev/null 2>&1
    docker run --name "$name" "$base" sh -c "$install" >"$OUT/prepare-$tag.log" 2>&1 \
        && docker commit "$name" "$IMG:$tag" >/dev/null
    local rc=$?
    docker rm -f "$name" >/dev/null 2>&1
    return $rc
}
KREL="" KVER="" KSIG="" KNOARCH="" kv="" kn=""
if [ "$JUDGE" = 1 ]; then
    APT='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends'
    echo "── 이미지 ──"
    prepare debian13-nfs debian:13 "$APT nfs-kernel-server >/dev/null && dpkg-query -W nfs-kernel-server" \
        || { echo "debian13-nfs 이미지를 짓지 못했다 — $OUT/prepare-debian13-nfs.log" >&2; exit 9; }
    # 커널은 실제로 깐다(D1) — 컨테이너에서 initramfs 훅이 실패하면 dpkg 가 설치 상태로 두지 않으므로 전제 P1 이 잡는다.
    prepare debian13-kernel "$IMG:debian13-nfs" "$APT linux-image-amd64 >/dev/null && dpkg-query -W 'linux-image-*'" \
        || { echo "debian13-kernel 이미지를 짓지 못했다 — $OUT/prepare-debian13-kernel.log" >&2; exit 9; }
    prepare debian12-nfs debian:12 "$APT nfs-kernel-server >/dev/null && dpkg-query -W nfs-kernel-server" \
        || { echo "debian12-nfs 이미지를 짓지 못했다 — $OUT/prepare-debian12-nfs.log" >&2; exit 9; }
    prepare ubuntu2404-nfs ubuntu:24.04 "$APT nfs-kernel-server >/dev/null && dpkg-query -W nfs-kernel-server" \
        || { echo "ubuntu2404-nfs 이미지를 짓지 못했다 — $OUT/prepare-ubuntu2404-nfs.log" >&2; exit 9; }
    prepare fedora44-nfs fedora:44 'dnf -y -q install nfs-utils rpm-build >/dev/null && rpm -q nfs-utils rpm-build' \
        || { echo "fedora44-nfs 이미지를 짓지 못했다 — $OUT/prepare-fedora44-nfs.log" >&2; exit 9; }
    prepare alma9-nfs almalinux:9 'dnf -y -q install nfs-utils rpm-build >/dev/null && rpm -q nfs-utils rpm-build' \
        || { echo "alma9-nfs 이미지를 짓지 못했다 — $OUT/prepare-alma9-nfs.log" >&2; exit 9; }
    prepare alpine322-nfs alpine:3.22 'apk add --no-cache -q nfs-utils && apk info -e nfs-utils' \
        || { echo "alpine322-nfs 이미지를 짓지 못했다 — $OUT/prepare-alpine322-nfs.log" >&2; exit 9; }

    echo "── P. 전제 ──"
    # 깐 커널이 설치 상태이고 Debian 의 고친 판 이상인가 — dpkg 자신이 견준다. 아니면 주입 길의 D1 · D3b 가 '고친 기계' 가
    # 아니다(그 칸의 지금 도는 커널은 이 패키지의 이름 · 판으로 짓는다).
    p=$(docker run --rm --network none "$IMG:debian13-kernel" sh -c \
        "dpkg-query -W -f='\${db:Status-Abbrev}|\${Package}|\${Version}\n' 'linux-image-[0-9]*'" 2>/dev/null)
    printf '%s\n' "$p" >"$OUT/installed-debian13-kernel.txt"
    kv=$(printf '%s\n' "$p" | awk -F'|' '$1 ~ /^ii/ { print $3 }' | head -1)
    kn=$(printf '%s\n' "$p" | awk -F'|' '$1 ~ /^ii/ { print $2 }' | head -1)
    a=0
    [ -n "$kv" ] && docker run --rm --network none "$IMG:debian13-kernel" dpkg --compare-versions "$kv" ge 6.12.117-1 && a=1
    check "P1 Debian 13 의 깐 커널이 고친 판 이상" "$a" "$(printf '%s' "$p" | tr '\n' ' ')≥ 6.12.117-1"

    # 호스트 커널 — 컨테이너는 이것을 함께 쓴다. 엔진이 읽는 자리(`/proc/sys/kernel` 의 osrelease · version 과
    # `/proc/version_signature`)를 컨테이너 안에서 읽는다.
    hk=$(docker run --rm --pull=never --network none alpine:3.22 sh -c \
        'cat /proc/sys/kernel/osrelease; cat /proc/sys/kernel/version; cat /proc/version_signature 2>/dev/null || echo' 2>/dev/null)
    KREL=$(printf '%s\n' "$hk" | sed -n 1p)
    KVER=$(printf '%s\n' "$hk" | sed -n 2p)
    KSIG=$(printf '%s\n' "$hk" | sed -n 3p)
    KNOARCH=$(noarch_of "$KREL")
    printf 'release\t%s\nbuild\t%s\nsignature\t%s\nrelease_noarch\t%s\n' "$KREL" "$KVER" "$KSIG" "$KNOARCH" >"$OUT/host-kernel.tsv"
    a=1; case "$KVER" in *" Debian "*|*-Alpine*|"") a=0 ;; esac
    check "P-b 호스트 build 에 Debian · Alpine 표지가 없다" "$a" "build $KVER"
    [ "$a" = 1 ] || stop98 P-b
    a=0; case "$KREL" in [0-9]*) a=1 ;; esac
    check "P-c 호스트 release 가 숫자로 시작한다" "$a" "release $KREL · release_noarch $KNOARCH"
    [ "$a" = 1 ] || stop98 P-c
    # 자리 채우기 Ubuntu 칸(가-TU*)의 판 — 아래 칸과 같은 값이다.
    TU_VERSIONS="7.1.0-10.10 3.13.0-170.220 6.17.0-42.42+1 6.14.0-37.37~24.04.1 6.2.0-39.40~22.04.1 6.17.0-41.41"
    a=1; hit=""
    for v in $TU_VERSIONS; do case "$KSIG" in *"Ubuntu $v-"*) a=0; hit="$hit $v" ;; esac; done
    check "P-d 호스트 signature 에 자리 채우기 판이 없다" "$a" "signature ${KSIG:-(없음)}${hit:+ · 든 판:$hit}"
    [ "$a" = 1 ] || stop98 P-d

    # ── 경우 — 네트워크 없는 일회용 컨테이너 · 패키지 기록만 바꾼다 ─────────────────────────────────
    W=$(mktemp -d /tmp/remedy-nfs2root-verify.XXXXXX)
    cleanup() { # 컨테이너가 root 로 쓴 결과는 컨테이너로 지운다
        docker run --rm -v "$W:/w" alpine:3.22 rm -rf /w/b /w/res >/dev/null 2>&1
        rm -rf "$W"
    }
    trap cleanup EXIT
    mkdir -p "$W/b/plugins" "$W/res"
    cp "$BIN" "$W/b/remedy"
    cp -r "$PLUGINS/$RULE" "$W/b/plugins/"

    # dpkg 의 커널 기록 한 문단 — `sh /b/deb-add.sh <패키지> <판> [소스]`(앞에 빈 줄을 두어 앞 문단과 끊는다).
    cat >"$W/b/deb-add.sh" <<'DEB'
printf '\nPackage: %s\nStatus: install ok installed\nPriority: optional\nSection: kernel\nInstalled-Size: 1\nMaintainer: placeholder\nArchitecture: amd64\nSource: %s\nVersion: %s\nDescription: placeholder\n' \
    "$1" "${3:-linux-signed-amd64}" "$2" >>/var/lib/dpkg/status
grep -qxF "Package: $1" /var/lib/dpkg/status && echo "dpkg 기록: $1 $2"
DEB
    # apk 의 커널 기록 한 칸 — `sh /b/apk-add.sh <패키지> <판>`.
    cat >"$W/b/apk-add.sh" <<'APK'
printf '\nP:%s\nV:%s\nA:x86_64\nS:1\nI:1\nT:placeholder\nL:GPL-2.0-only\no:%s\n' "$1" "$2" "$1" >>/lib/apk/db/installed
grep -qx "P:$1" /lib/apk/db/installed && echo "apk 기록: $1 $2"
APK
    # rpm 의 빈 커널 패키지(파일 없음) — `sh /b/rpm-add.sh <패키지> <판> <개정> [공급사] [epoch]`(공급사 · epoch 를 주지 않으면
    # 그 칸을 적지 않는다 — Fedora 칸). `rpm -i` 라 같은 이름의 다른 판과 함께 깔린다(커널처럼 — 깔린 것보다 낮은 판도
    # `--oldpackage` 로 깔린다).
    cat >"$W/b/rpm-add.sh" <<'RPM'
set -e
mkdir -p /tmp/rb/SPECS
spec="/tmp/rb/SPECS/$1-$2-$3.spec"
{
  echo "Name: $1"
  [ -z "${5:-}" ] || echo "Epoch: $5"
  echo "Version: $2"
  echo "Release: $3"
  echo "Summary: placeholder"
  echo "License: GPL-2.0-only"
  [ -z "${4:-}" ] || echo "Vendor: $4"
  echo "BuildArch: noarch"
  echo "%description"
  echo "placeholder"
  echo "%files"
} >"$spec"
rpmbuild -bb --define "_topdir /tmp/rb" "$spec" >/dev/null 2>&1
rpm -i --oldpackage --nodeps --noscripts "/tmp/rb/RPMS/noarch/$1-$2-$3.noarch.rpm"
rpm -q --qf '%{NAME}-%{EPOCH}:%{VERSION}-%{RELEASE} vendor=%{VENDOR}\n' "$1-$2-$3"
RPM
    # 호스트 커널과 이어지는 기록이 있나(전제 P-a) — 룰의 run_linked 와 같은 셋: dpkg 이름 여섯 꼴 · 판(dpkg 의 Version · apk 의
    # V: · rpm 의 `판-개정`)이 release_noarch 와 같거나 `:release_noarch` 로 끝남(rpm 은 epoch 를 빼고 묻는다 — 붙어도
    # `판-개정` 이 같다). 있으면 그 줄을 적고 1. `sh /b/linked.sh <release> <release_noarch>`
    cat >"$W/b/linked.sh" <<'LNK'
r=$1 n=$2 hit=0
if [ -f /var/lib/dpkg/status ]; then
    for p in "linux-image-$r" "linux-image-$r-unsigned" "linux-image-unsigned-$r" \
             "proxmox-kernel-$r" "proxmox-kernel-$r-signed" "pve-kernel-$r"; do
        grep -qxF "Package: $p" /var/lib/dpkg/status && { echo "dpkg $p"; hit=1; }
    done
fi
for db in /var/lib/dpkg/status:Version: /lib/apk/db/installed:V:; do
    f=${db%%:*} k=${db#*:}
    [ -f "$f" ] || continue
    awk -v k="$k" -v n="$n" -v f="$f" '
        { v = "" }
        k == "Version:" && $1 == k { v = $2 }
        k == "V:" && index($0, k) == 1 { v = substr($0, 3) }
        v != "" && (v == n || substr(v, length(v) - length(n)) == ":" n) { print f " 판 " v; m = 1 }
        END { exit !m }' "$f" && hit=1
done
if command -v rpm >/dev/null 2>&1; then
    rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' 2>/dev/null \
        | awk -v n="$n" '$2 == n { print "rpm " $0; f = 1 } END { exit !f }' && hit=1
fi
exit $hit
LNK
    # 컨테이너 한 번 — `sh /b/box.sh <scan | collect | both> <P-a 를 볼까: 1 | -> <룰> <release> <release_noarch>`.
    # 준비 셸은 /o/setup.sh 다. 결과(종료 코드 rc · crc, 화면, scan 의 결과 폴더, collect.json)는 /o 에 남긴다.
    cat >"$W/b/box.sh" <<'BOX'
mode=$1 pa=$2 rule=$3
if ! sh /o/setup.sh >/o/setup.log 2>&1; then
    echo 98 >/o/rc; echo 98 >/o/crc; chmod -R a+rX /o; exit 0
fi
if [ "$pa" != - ]; then sh /b/linked.sh "$4" "$5" >/o/linked.txt 2>&1; echo $? >/o/linked.rc; fi
if [ "$mode" != collect ]; then
    REMEDY_LANG=ko LANG=C.UTF-8 /b/remedy scan --plugin "$rule" --out-dir /o/out >/o/screen.txt 2>&1
    echo $? >/o/rc
fi
if [ "$mode" != scan ]; then
    REMEDY_LANG=ko LANG=C.UTF-8 /b/remedy collect --plugin "$rule" --out /o/collect.json >/o/collect.log 2>&1
    echo $? >/o/crc
fi
chmod -R a+rX /o
BOX
    # 결과 파일의 `kernel` 배열만 갈아 끼운다 — `inject.py <collect.json> <내놓을 파일> <커널>`. collect 가 kernel 을 한 건
    # 담지 않았으면(엔진 · 수집이 어긋남) 준비 실패다.
    cat >"$W/b/inject.py" <<'PY'
import json
import sys

src, dst, spec = sys.argv[1:4]
with open(src, encoding="utf-8") as f:
    d = json.load(f)
if len(d.get("kernel") or []) != 1:
    sys.exit("collect 의 kernel 이 한 건이 아니다: %r" % (d.get("kernel"),))
if spec == "[]":
    d["kernel"] = []
elif spec == "denied":
    d["kernel"] = []
    d["scope"]["denied_dirs"] = d["scope"].get("denied_dirs", 0) + 1
    d["scope"]["denied_paths"] = d["scope"].get("denied_paths", []) + ["/proc/sys/kernel/osrelease"]
else:
    r, b, n, s = spec.split("|")
    d["kernel"] = [{"release": r, "build": b, "release_noarch": n, "signature": s}]
with open(dst, "w", encoding="utf-8") as f:
    json.dump(d, f, ensure_ascii=False, indent=2)
print("kernel:", json.dumps(d["kernel"], ensure_ascii=False), "· 거부", d["scope"].get("denied_dirs"))
PY
fi

# 결과 파일에 든 낱말 — 감지 id 와 확인 필요 까닭은 결과 파일(scan.json · s.json)에서 찾는다(화면이 아니라). id 는 증거의
# `"rule": "<id>"` 로 본다 — `verdict_rules` 는 판정식의 id 를 늘 다 적고, collect 의 결과 파일은 깔린 패키지를 다 적는다.
has_rule() { grep -qF -- "\"rule\": \"$2\"" "$1" 2>/dev/null; }
rule_ids() { grep -o '"rule": "[^"]*"' "$1" 2>/dev/null | sort -u | sed 's/"rule": //; s/"//g' | tr '\n' ' '; }
json_has() { # 경우 · 글 — (가) 칸은 scan.json · (나) 칸은 s.json
    grep -qF -- "$2" "$OUT/cases/$1/scan.json" "$OUT/cases/$1/s.json" 2>/dev/null
}

# 컨테이너 한 번을 돌려 그 결과를 $OUT/cases/<칸> 으로 옮긴다.
box() { # 칸 · 이미지 꼬리표 또는 바탕 이미지 · 준비 셸 · 할 일(scan | collect | both) · P-a 를 볼까(1 | -)
    local name=$1 image=$2 d="$W/res/$1"
    case "$image" in */*|*:*) ;; *) image="$IMG:$image" ;; esac
    rm -rf "$OUT/cases/$name" # 앞 회차의 결과를 이번 것으로 읽지 않는다
    mkdir -p "$d" "$OUT/cases/$name"
    printf '%s\n' "$3" >"$d/setup.sh"
    docker run --rm --pull=never --network none -v "$W/b:/b:ro" -v "$d:/o" "$image" \
        sh /b/box.sh "$4" "$5" "/b/plugins/$RULE/plugin.yaml" "$KREL" "$KNOARCH" </dev/null >/dev/null 2>&1
    for f in setup.sh setup.log rc crc screen.txt collect.log linked.txt linked.rc; do
        [ -f "$d/$f" ] && cp "$d/$f" "$OUT/cases/$name/"
    done
    find "$d/out" -name '*.json' -exec cp {} "$OUT/cases/$name/" \; 2>/dev/null
}

# collect 결과의 `kernel` 을 갈아 끼우고 호스트에서 evaluate — 종료 코드는 <결과 폴더>/rc(준비 실패는 98).
inject() { # collect.json · 결과 폴더 · 커널
    local o=$2
    mkdir -p "$o"
    rm -f "$o/s.json"
    if ! python3 -I -X utf8 "$W/b/inject.py" "$1" "$o/a.json" "$3" >"$o/inject.log" 2>&1; then
        echo 98 >"$o/rc"; return
    fi
    REMEDY_LANG=ko LANG=C.UTF-8 "$W/b/remedy" evaluate --artifacts "$o/a.json" --plugin "$W/b/plugins/$RULE/plugin.yaml" \
        --out "$o/s.json" >"$o/screen.txt" 2>&1 </dev/null
    echo $? >"$o/rc"
}

# 칸의 판정 — 종료 코드 · id(`!id` 는 없어야) · 화면 글.
judge() { # 칸 · 기대 · 결과 json · id · 메모 · 화면 글(빈칸이면 보지 않음)
    local name=$1 want=$2 d="$OUT/cases/$1" rc id miss="" smiss=""
    rc=$(cat "$d/rc" 2>/dev/null || echo 99)
    for id in $4; do
        case "$id" in
            !*) has_rule "$3" "${id#!}" && miss="$miss $id" ;;
            *) has_rule "$3" "$id" || miss="$miss $id" ;;
        esac
    done
    [ -n "$6" ] && ! grep -qF -- "$6" "$d/screen.txt" 2>/dev/null && smiss=1
    printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$want" "$rc" "${miss# }" "$5" >>"$OUT/cases.tsv"
    check "$name" "$([ "$rc" = "$want" ] && [ -z "$miss" ] && [ -z "$smiss" ] && echo 1 || echo 0)" \
        "기대 $want · 종료 $rc${miss:+ · 결과 파일과 어긋난 id:$miss}${smiss:+ · 화면에 없는 글: $6} · $5"
}

# (가) scan 실물 칸 — 자리 채우기 칸(T*)은 이음이 있어야 하고(P-a 의 대조), V1 을 위해 collect 도 받는다.
ga_case() { # 칸 · 이미지 · 기대 · 준비 셸 · id · 메모 · [화면에 있어야 할 글]
    local name="가-$1" mode=scan
    [ "$JUDGE" = 1 ] || { skip "$name"; return; }
    case "$1" in T*) mode=both ;; esac
    box "$name" "$2" "$4" "$mode" 1
    judge "$name" "$3" "$OUT/cases/$name/scan.json" "$5" "$6" "${7:-}"
}

# (나) 주입 칸 — 컨테이너에서 collect 하고 호스트에서 kernel 을 갈아 끼워 evaluate.
na_case() { # 칸 · 이미지 · 기대 · 준비 셸 · 커널 · id · 메모 · [화면에 있어야 할 글]
    local name=$1
    [ "$JUDGE" = 1 ] || { skip "$name"; return; }
    box "$name" "$2" "$4" collect -
    if [ "$(cat "$OUT/cases/$name/crc" 2>/dev/null)" = 0 ]; then
        inject "$W/res/$name/collect.json" "$OUT/cases/$name" "$5"
    else
        echo 98 >"$OUT/cases/$name/rc"
    fi
    judge "$name" "$3" "$OUT/cases/$name/s.json" "$6" "$7" "${8:-}"
}

# (다) 표 길 — 상자(컨테이너) 하나에 줄의 커널 기록을 모두 더해 collect 를 한 번 하고, 줄마다 그 커널로 돈 것으로 evaluate 한다.
# 줄(표준 입력) — `칸|기대|꼴(deb · ub · rpm · suse)|패키지|버전|공급사|도는 release|선 줄|메모`. 선 줄이 비면 상자의 갈래와
# 기대로 정한다. rpm 의 버전은 `[epoch:]버전-개정` 이다.
tbl() { # 상자 · 이미지 · 갈래(debian | ubuntu | rhel | rebuild | amazon | suse) · 줄 앞에 할 준비(`:` 은 없음)
    local box="표-$1" image=$2 fam=$3 setup=$4 rows n want kind pkg ver vendor rel ids note k v e name
    rows=$(cat)
    if [ "$JUDGE" != 1 ]; then
        while IFS='|' read -r n _; do skip "$n"; done <<<"$rows"
        return
    fi
    while IFS='|' read -r n want kind pkg ver vendor rel ids note; do
        case "$kind" in
            deb|ub) setup="$setup && sh /b/deb-add.sh $pkg $ver" ;;
            *) e=""; v=$ver; case "$ver" in *:*) e=${ver%%:*}; v=${ver#*:} ;; esac
               setup="$setup && sh /b/rpm-add.sh $pkg ${v%%-*} ${v#*-} '$vendor' $e" ;;
        esac
    done <<<"$rows"
    box "$box" "$image" "$setup" collect -
    while IFS='|' read -r n want kind pkg ver vendor rel ids note; do
        name=$n
        case "$kind" in
            deb) k=$(k_deb "$ver" "$rel") ;;
            ub) k=$(k_ub "$rel" "$ver" "${ver%%-*}") ;;
            suse) k=$(k_suse "$rel") ;;
            *) k=$(k_rpm "$rel") ;;
        esac
        if [ -z "$ids" ]; then
            case "$fam$want" in
                debian0) ids="debian_fixed !debian_vulnerable run_deb_build_ok" ;;
                suse0) ids="suse_kernel run_suse_fixed !run_suse_vulnerable !run_linked" ;;
                suse2) ids="suse_kernel run_suse_vulnerable !run_suse_fixed !run_linked" ;;
                *0) ids="${fam}_known !${fam}_vulnerable" ;;
                *2) ids="${fam}_vulnerable" ;;
            esac
        fi
        if [ "$(cat "$OUT/cases/$box/crc" 2>/dev/null)" = 0 ]; then
            inject "$W/res/$box/collect.json" "$OUT/cases/$name" "$k"
        else
            mkdir -p "$OUT/cases/$name"; echo 98 >"$OUT/cases/$name/rc"
        fi
        judge "$name" "$want" "$OUT/cases/$name/s.json" "nfs_server $ids" "$pkg $ver${note:+ · $note}" ""
    done <<<"$rows"
}

# ── 경우의 기록(0.2.0 의 칸 그대로) ──────────────────────────────────────────────────────────────
DEB13_VULN='sh /b/deb-add.sh linux-image-6.12.116+deb13-amd64 6.12.116-1'
DEB13_FIX='sh /b/deb-add.sh linux-image-6.12.118+deb13-amd64 6.12.118-1'
DEB12_61='sh /b/deb-add.sh linux-image-6.1.0-56-amd64 6.1.192-2'
DEB12_612='sh /b/deb-add.sh linux-image-6.12.117+deb12-amd64 6.12.117-1~deb12u1 linux-signed-amd64'
DEB_510='sh /b/deb-add.sh linux-image-5.10.0-40-amd64 5.10.262-1'
DEB_419='sh /b/deb-add.sh linux-image-4.19.0-27-amd64 4.19.316-1'
DEB_49='sh /b/deb-add.sh linux-image-4.9.0-19-amd64 4.9.320-3'
PMX="$DEB13_FIX && sh /b/deb-add.sh proxmox-kernel-6.14.8-2-pve-signed 6.14.8-2 proxmox-kernel-signed-6.14"
UB68='sh /b/deb-add.sh linux-image-6.8.0-151-generic 6.8.0-151.151 linux-signed'
UB313='sh /b/deb-add.sh linux-image-3.13.0-170-generic 3.13.0-170.220 linux-signed'
# 24.04 HWE — 6.14 · 6.17 은 Ubuntu 가 'Ignored (end of life)' 로 적었다(2) · 지원 중인 7.0 은 6.
HWE617='sh /b/deb-add.sh linux-image-6.17.0-42-generic 6.17.0-42.42+1 linux-signed-hwe-6.17'
HWE614='sh /b/deb-add.sh linux-image-6.14.0-37-generic 6.14.0-37.37~24.04.1 linux-signed-hwe-6.14'
HWE70='sh /b/deb-add.sh linux-image-7.0.0-44-generic 7.0.0-44.44~24.04.1 linux-signed-hwe-7.0'
UB617='sh /b/deb-add.sh linux-image-6.17.0-41-generic 6.17.0-41.41 linux-signed'
F_FIX='sh /b/rpm-add.sh kernel-core 7.3.4 300.fc45'
F_OLD='sh /b/rpm-add.sh kernel-core 7.3.1 300.fc45'
F_EOL='sh /b/rpm-add.sh kernel-core 7.2.15 200.fc43'
F_RC0='sh /b/rpm-add.sh kernel-core 7.4.0 0.rc0.20261020git1a2b3c4.1.fc46'
F_16K='sh /b/rpm-add.sh kernel-16k-core 7.2.15 200.fc43'
ALMA_K='sh /b/rpm-add.sh kernel-core 5.14.0 741.27.1.el9_9 AlmaLinux'
ALMA_NONFS="$ALMA_K && rpm -e --nodeps --noscripts nfs-utils"
# Red Hat 칸 — AlmaLinux 9 이미지(nfs-utils)에 공급사를 'Red Hat, Inc.' 로 적은 빈 커널 패키지(룰은 패키지 기록만 읽는다).
CENT9='sh /b/rpm-add.sh kernel-core 5.14.0 765.el9 CentOS'
RH8_OLD="sh /b/rpm-add.sh kernel-core 4.18.0 553.189.1.el8_10 'Red Hat, Inc.'"
RH8_FIX="sh /b/rpm-add.sh kernel-core 4.18.0 553.190.1.el8_10 'Red Hat, Inc.'"
RH8_ALMA='sh /b/rpm-add.sh kernel-core 4.18.0 553.190.1.el8_10 AlmaLinux'
RH8_RT="sh /b/rpm-add.sh kernel-rt-core 4.18.0 553.84.1.rt7.425.el8_10 'Red Hat, Inc.'"
RH9="sh /b/rpm-add.sh kernel-core 5.14.0 741.27.1.el9_9 'Red Hat, Inc.'"
SUSE_V="'SUSE LLC <https://www.suse.com/>'"
SUSE_NFS="rpm -e --nodeps --noscripts nfs-utils && sh /b/rpm-add.sh nfs-kernel-server 2.6.4 150700.1.1 $SUSE_V"
APK_FIX='sh /b/apk-add.sh linux-lts 6.12.119-r0'
APK_OLD='sh /b/apk-add.sh linux-lts 6.12.116-r0'
NONE_MSG='점검 대상이 이 기계에 없습니다'

# ── (가) scan 실물 길 ────────────────────────────────────────────────────────────────────────
echo "── 가. scan 실물 — 문이 닫힘 · 대상 없음 ──"
ga_case D6 debian:13 0 "$DEB13_VULN" "run !nfs_server !run_linked" "Debian 13 · 취약 판 커널 기록 · nfs-kernel-server 없음"
ga_case R2 alma9-nfs 0 "$ALMA_NONFS" "run !nfs_server !run_linked" "AlmaLinux 9 커널 · nfs-utils 없음"
ga_case N1 alpine:3.22 0 "rm -rf /lib/apk/db && ! ls -d /var/lib/dpkg /var/lib/rpm /usr/lib/sysimage/rpm /lib/apk/db 2>/dev/null" \
    "!nfs_server" "패키지 DB 자리(dpkg · rpm 둘 · apk)가 하나도 없음 — 바탕 alpine 에서 /lib/apk/db 를 지움" "$NONE_MSG"

echo "── 가. scan 실물 — 문이 열림 · 호스트 커널과 잇지 못함(모두 6) ──"
NOLINK="run nfs_server !run_linked"
ga_case D1 debian13-kernel 6 ":" "$NOLINK !debian_fixed" "Debian 13 실물 — 저장소의 nfs-kernel-server + linux-image-amd64"
ga_case D2 debian13-nfs 6 "$DEB13_VULN" "$NOLINK !debian_vulnerable" "Debian 13 · 커널 기록 6.12.116-1"
ga_case D3 debian13-kernel 6 "$DEB13_VULN" "$NOLINK" "Debian 13 · 6.12.116-1 과 깐 고친 판이 함께"
ga_case D4 debian12-nfs 6 "$DEB12_61" "$NOLINK !debian_vulnerable" "Debian 12 · 6.1.192-2"
ga_case D5 debian12-nfs 6 "$DEB12_612" "$NOLINK !debian_fixed" "Debian 12 · linux-6.12 의 고친 판 6.12.117-1~deb12u1"
ga_case D7 debian13-nfs 6 ":" "$NOLINK" "nfs-kernel-server 만 · 커널 패키지 없음(바탕 컨테이너)"
ga_case D8 debian12-nfs 6 "$DEB_510" "$NOLINK" "bullseye 꼴 5.10.262-1"
ga_case D9 debian13-nfs 6 "$PMX" "$NOLINK !proxmox_kernel" "Debian 13 · 고친 판 6.12.118-1 과 proxmox-kernel-6.14.8-2-pve-signed"
ga_case D10 debian12-nfs 6 "$DEB_419" "$NOLINK" "buster 꼴 4.19.316-1"
ga_case D11 debian12-nfs 6 "$DEB_49" "$NOLINK" "stretch 꼴 4.9.320-3"
ga_case U1 ubuntu2404-nfs 6 "$UB68" "$NOLINK !dpkg_backport" "Ubuntu 24.04 · 6.8.0-151.151"
ga_case U2 ubuntu2404-nfs 6 "$UB313" "$NOLINK !pre316" "Ubuntu 14.04 꼴 3.13.0-170.220"
ga_case U3 ubuntu2404-nfs 6 "$HWE617" "$NOLINK !ubuntu_eol" "Ubuntu 24.04 HWE 6.17 · 6.17.0-42.42+1"
ga_case U4 ubuntu2404-nfs 6 "$HWE614" "$NOLINK !ubuntu_eol" "Ubuntu 24.04 HWE 6.14 · 6.14.0-37.37~24.04.1"
ga_case U5 ubuntu2404-nfs 6 "$HWE70" "$NOLINK" "Ubuntu 24.04 HWE 7.0 · 7.0.0-44.44~24.04.1"
ga_case U6 ubuntu2404-nfs 6 "$UB617" "$NOLINK" "25.10 꼴 6.17.0-41.41"
ga_case U7 ubuntu2404-nfs 6 "$HWE617 && $HWE70" "$NOLINK" "HWE 6.17 과 HWE 7.0 이 함께"
ga_case F1 fedora44-nfs 6 "$F_FIX" "$NOLINK !upstream_fixed" "kernel-core 7.3.4-300.fc45"
ga_case F2 fedora44-nfs 6 "$F_EOL" "$NOLINK !upstream_vulnerable" "kernel-core 7.2.15-200.fc43"
ga_case F3 fedora44-nfs 6 "$F_OLD && $F_FIX" "$NOLINK" "7.3.1-300.fc45 와 7.3.4-300.fc45 가 함께"
ga_case F4 fedora44-nfs 6 "$F_RC0" "$NOLINK" "rawhide 병합 창 7.4.0-0.rc0"
ga_case F5 fedora44-nfs 6 "$F_16K && $F_FIX" "$NOLINK" "kernel-16k-core 7.2.15 와 kernel-core 7.3.4 가 함께"
ga_case R1 alma9-nfs 6 "$ALMA_K" "$NOLINK !rebuild_vulnerable" "AlmaLinux 9 · kernel-core 5.14.0-741.27.1.el9_9"
ga_case R3 alma9-nfs 6 "$RH8_OLD" "$NOLINK !rhel_vulnerable" "RHEL 8.10 · 553.189.1 · Red Hat"
ga_case R4 alma9-nfs 6 "$RH8_FIX" "$NOLINK !rhel_known" "RHEL 8.10 · 553.190.1 · Red Hat"
ga_case R5 alma9-nfs 6 "$RH8_ALMA" "$NOLINK" "RHEL 8.10 의 판 · 공급사 AlmaLinux"
ga_case R6 alma9-nfs 6 "$RH8_RT" "$NOLINK" "RHEL 8.10 · kernel-rt-core · Red Hat"
ga_case R7 alma9-nfs 6 "$RH9" "$NOLINK" "RHEL 9 · Red Hat"
ga_case R8 alma9-nfs 6 "$RH8_OLD && $RH8_FIX" "$NOLINK" "RHEL 8.10 · 553.189.1 과 553.190.1 이 함께"
ga_case A1 alpine322-nfs 6 "$APK_FIX" "$NOLINK apk_kernel !run_apk_fixed" "linux-lts 6.12.119-r0 · 호스트 build 에 -Alpine 없음"
ga_case A2 alpine322-nfs 6 "$APK_OLD" "$NOLINK apk_kernel !run_apk_vulnerable" "linux-lts 6.12.116-r0 · 호스트 build 에 -Alpine 없음"

echo "── 가. scan 실물 — 자리 채우기: dpkg 에 linux-image-<호스트 release> ──"
# 이은 판이 영향 판 · 지원이 끝난 갈래면 판정식이 먼저라 2, 고친 판 · 3.16 아래면 호스트의 build · signature 가 그 판이 아니라
# 6(넷째 확인 필요 줄), 룰이 모르는 갈래면 6(첫째 줄). 이름의 꼬리가 호스트의 것이라(러너는 `-azure`) Ubuntu 의 갈래를 가르는 표는
# 여기서 재지 않는다 — 표 길이 잰다. 버전은 어느 꼬리로도 표에 들지 않는 것만 쓴다. 지원이 끝난 계열은 Ubuntu 가 낸 갈래의
# 이름이라야 2 다 — 러너(`-azure`)에서는 2, 이름이 Ubuntu 의 갈래가 아닌 호스트(WSL)에서는 6 이다.
TP="linux-image-$KREL"
case "$KREL" in
    *-azure | *-generic | *-aws | *-gcp) TU_EOL=2 TU_ID='ubuntu_eol' ;;
    *) TU_EOL=6 TU_ID='dpkg_backport !ubuntu_eol' ;;
esac
ga_case TD2 debian13-nfs 2 "sh /b/deb-add.sh $TP 6.12.116-1" "nfs_server run_linked run_named debian_vulnerable !run_deb_build_ok" \
    "Debian 꼴 영향 판 6.12.116-1 · 호스트 build 에 Debian 없음"
ga_case TD1 debian13-nfs 6 "sh /b/deb-add.sh $TP 6.12.118-1" "nfs_server run_named debian_fixed !run_deb_build_ok" \
    "Debian 꼴 고친 판 6.12.118-1 · 호스트 build 에 Debian 없음"
ga_case TU1 ubuntu2404-nfs 6 "sh /b/deb-add.sh $TP 7.1.0-10.10 linux-signed" "nfs_server run_named dpkg_backport !run_ub_sig_ok" \
    "Ubuntu 꼴 7.1.0-10.10 — 룰이 모르는 갈래"
ga_case TU2 ubuntu2404-nfs 6 "sh /b/deb-add.sh $TP 3.13.0-170.220 linux-signed" "nfs_server run_named pre316 !run_ub_sig_ok" \
    "Ubuntu 꼴 3.13.0-170.220 — 3.16 아래지만 호스트 signature 가 그 판이 아님"
ga_case TU3 ubuntu2404-nfs $TU_EOL "sh /b/deb-add.sh $TP 6.17.0-42.42+1 linux-signed-hwe-6.17" "nfs_server run_named $TU_ID !run_ub_sig_ok" \
    "Ubuntu 꼴 HWE 6.17 · 6.17.0-42.42+1 — 지원 끝"
ga_case TU4 ubuntu2404-nfs $TU_EOL "sh /b/deb-add.sh $TP 6.14.0-37.37~24.04.1 linux-signed-hwe-6.14" "nfs_server run_named $TU_ID !run_ub_sig_ok" \
    "Ubuntu 꼴 HWE 6.14 · 6.14.0-37.37~24.04.1 — 지원 끝"
ga_case TU5 ubuntu2404-nfs $TU_EOL "sh /b/deb-add.sh $TP 6.2.0-39.40~22.04.1 linux-signed-hwe-6.2" "nfs_server run_named $TU_ID !run_ub_sig_ok" \
    "Ubuntu 꼴 22.04 HWE 6.2 · 6.2.0-39.40~22.04.1 — 지원 끝"
ga_case TU6 ubuntu2404-nfs $TU_EOL "sh /b/deb-add.sh $TP 6.17.0-41.41 linux-signed" "nfs_server run_named $TU_ID !run_ub_sig_ok" \
    "Ubuntu 꼴 6.17.0-41.41 — 25.10 · 지원 끝"

# 전제 P-a — 자리 채우기 칸 밖에는 이음이 없고(우연한 이음을 막는다), 자리 채우기 칸에는 있다(대조 — 그 칸이 이음을 잰다).
if [ "$JUDGE" = 1 ]; then
    pa_bad=""; pa_out=0; pa_in=0
    for d in "$OUT"/cases/가-*; do
        n=$(basename "$d")
        [ "$(cat "$d/rc" 2>/dev/null)" = 98 ] && continue # 준비 실패는 그 칸의 실패다
        lr=$(cat "$d/linked.rc" 2>/dev/null || echo 없음)
        case "$n" in
            가-T*) pa_in=$((pa_in + 1)); [ "$lr" = 1 ] || pa_bad="$pa_bad $n(이음 없음 · $lr)" ;;
            *) pa_out=$((pa_out + 1))
               [ "$lr" = 0 ] || pa_bad="$pa_bad $n($(tr '\n' ' ' <"$d/linked.txt" 2>/dev/null)· $lr)" ;;
        esac
    done
    check "P-a 자리 채우기 칸 밖에는 호스트 커널과 이음이 없다" "$([ -z "$pa_bad" ] && [ "$pa_out" -gt 0 ] && [ "$pa_in" -gt 0 ] && echo 1 || echo 0)" \
        "이음이 없어야 할 칸 ${pa_out} · 대조(자리 채우기 — 이음이 있어야 할 칸) ${pa_in} · 호스트 linux-image-$KREL · 판 $KNOARCH${pa_bad:+ · 어긋남:$pa_bad}"
    [ -z "$pa_bad" ] || { verdict; stop98 P-a; }
else
    skip "P-a 자리 채우기 칸 밖에는 호스트 커널과 이음이 없다"
fi

# ── (나) evaluate 주입 길 — 판정 표의 행마다 ───────────────────────────────────────────────────
# Debian 13 에 실제로 깐 커널(P1)로 도는 칸(D1 · D3b) — 이름 linux-image-<ABI> · build 에 그 패키지 판.
K_D13_REAL=$(k_deb "$kv" "${kn#linux-image-}")
K_D13_VULN=$(k_deb 6.12.116-1 6.12.116+deb13-amd64)
K_D13_FIX=$(k_deb 6.12.118-1 6.12.118+deb13-amd64)
K_HWE617=$(k_ub 6.17.0-42-generic 6.17.0-42.42+1 6.17.9)
K_HWE70=$(k_ub 7.0.0-44-generic 7.0.0-44.44~24.04.1 7.0.5)
K_UB313=$(k_ub 3.13.0-170-generic 3.13.0-170.220 3.13.11-ckt39)
K_RH8_OLD=$(k_rpm 4.18.0-553.189.1.el8_10.x86_64)
K_RH8_FIX=$(k_rpm 4.18.0-553.190.1.el8_10.x86_64)
K_F_FIX=$(k_rpm 7.3.4-300.fc45.x86_64)
K_ALMA=$(k_rpm 5.14.0-741.27.1.el9_9.x86_64)
PLAIN_BUILD='#1 SMP PREEMPT_DYNAMIC Fri Nov 20 2026'

echo "── 나. 주입 — 1 문이 닫힘 · 2 kernel 기록을 읽지 못함 ──"
na_case D6 debian:13 0 "$DEB13_VULN" "$K_D13_VULN" "run_linked debian_vulnerable !nfs_server" "문 닫힘 · 이은 영향 판으로 돎"
na_case R2 alma9-nfs 0 "$ALMA_NONFS" "$K_ALMA" "run_linked rebuild_vulnerable !nfs_server" "문 닫힘 · 이은 AlmaLinux 커널로 돎"
# 문이 닫힌 기계에서는 넷째(이은 판으로 돌지 않음) · 셋째(가르지 못함) 확인 필요 줄도 서지 않는다.
na_case D6b debian:13 0 "$DEB13_VULN" "$(k_raw 6.12.116+deb13-amd64 "$PLAIN_BUILD")" "run_named !nfs_server !run_deb_build_ok" \
    "문 닫힘 · 같은 이름으로 이었는데 build 가 Debian 빌드가 아님"
na_case L3c ubuntu:24.04 0 "sh /b/deb-add.sh linux-image-unsigned-6.8.0-49-generic 6.8.0-49.49 linux" \
    "$(k_ub 6.8.0-49-generic 6.8.0-49.49 6.8.12)" "run_linked !nfs_server !run_named" "문 닫힘 · 서명하지 않은 linux-image-unsigned-* 로 돎"
na_case K3 debian13-nfs 6 "$DEB13_FIX" denied "nfs_server !run" "kernel 을 읽지 못함 — 빈 배열 + 거부(/proc 없는 chroot 꼴)"
na_case K4 debian:13 6 "$DEB13_FIX" denied "!nfs_server !run" "kernel 을 읽지 못함 · 문 닫힘 — 거부라 문이 닫혀도 6"

echo "── 나. 주입 — 3 이은 영향 판(고친 판이 함께 깔려도 2) ──"
na_case D2 debian13-nfs 2 "$DEB13_VULN" "$K_D13_VULN" "nfs_server run_linked debian_vulnerable run_deb_build_ok" "Debian 13 영향 판 6.12.116-1 로 돎"
na_case D3a debian13-kernel 2 "$DEB13_VULN" "$K_D13_VULN" "nfs_server debian_vulnerable !debian_fixed" "영향 판과 깐 고친 판이 함께 · 영향 판으로 돎"
na_case D4 debian12-nfs 2 "$DEB12_61" "$(k_deb 6.1.192-2 6.1.0-56-amd64)" "nfs_server debian_vulnerable run_deb_build_ok" \
    "bookworm 6.1.192-2 로 돎 — 고친 버전 6.1.192-3 의 바로 앞"
na_case D13 debian12-nfs 2 "sh /b/deb-add.sh linux-image-6.1.0-rpi8-rpi-v8 1:6.1.73-1+rpt1 linux" "$(k_deb 1:6.1.73-1+rpt1 6.1.0-rpi8-rpi-v8)" \
    "nfs_server debian_vulnerable run_deb_build_ok" "Raspberry Pi 꼴 — epoch 가 붙은 1:6.1.73-1+rpt1 로 돎"
na_case D8 debian12-nfs 2 "$DEB_510" "$(k_deb 5.10.262-1 5.10.0-40-amd64)" "nfs_server debian_vulnerable run_deb_build_ok" "bullseye 꼴 5.10.262-1 로 돎"
na_case D10 debian12-nfs 2 "$DEB_419" "$(k_deb 4.19.316-1 4.19.0-27-amd64)" "nfs_server debian_vulnerable run_deb_build_ok" "buster 꼴 4.19.316-1 로 돎"
na_case D11 debian12-nfs 2 "$DEB_49" "$(k_deb 4.9.320-3 4.9.0-19-amd64)" "nfs_server debian_vulnerable run_deb_build_ok" "stretch 꼴 4.9.320-3 으로 돎"
na_case U3 ubuntu2404-nfs 2 "$HWE617" "$(k_ub 6.17.0-42-generic 6.17.0-42.42 6.17.9)" "nfs_server ubuntu_eol !run_ub_sig_ok" \
    "HWE 6.17 · signature 6.17.0-42.42(패키지는 +1) — 빌드 대조가 서지 않아도 판정식이 먼저"
na_case U4 ubuntu2404-nfs 2 "$HWE614" "$(k_ub 6.14.0-37-generic 6.14.0-37.37~24.04.1 6.14.11)" "nfs_server ubuntu_eol run_ub_sig_ok" \
    "HWE 6.14 · 6.14.0-37.37~24.04.1 로 돎"
na_case U6 ubuntu2404-nfs 2 "$UB617" "$(k_ub 6.17.0-41-generic 6.17.0-41.41 6.17.8)" "nfs_server ubuntu_eol run_ub_sig_ok" "25.10 의 6.17.0-41.41 로 돎 — 지원 끝"
na_case U7a ubuntu2404-nfs 2 "$HWE617 && $HWE70" "$K_HWE617" "nfs_server ubuntu_eol run_ub_sig_ok" \
    "HWE 6.17 과 7.0 이 함께 · 6.17 로 돎"
na_case U7b ubuntu2404-nfs 2 "$HWE617 && $HWE70" "$K_HWE70" "nfs_server ubuntu_known ubuntu_vulnerable run_ub_sig_ok !ubuntu_eol" \
    "HWE 6.17 과 7.0 이 함께 · 고친 버전보다 낮은 7.0 으로 돎"
na_case U1 ubuntu2404-nfs 2 "$UB68" "$(k_ub 6.8.0-151-generic 6.8.0-151.151 6.8.12)" "nfs_server ubuntu_known ubuntu_vulnerable run_ub_sig_ok" \
    "Ubuntu 24.04 · 6.8.0-151.151 로 돎 — 고친 버전 6.8.0-163.163 아래"
na_case U5 ubuntu2404-nfs 2 "$HWE70" "$K_HWE70" "nfs_server ubuntu_known ubuntu_vulnerable run_ub_sig_ok" \
    "24.04 HWE 7.0 · 7.0.0-44.44~24.04.1 로 돎 — 고친 버전 7.0.0-56.56~24.04.1 아래"
na_case F2 fedora44-nfs 2 "$F_EOL && sh /b/rpm-add.sh kernel-modules 7.2.15 200.fc43" "$(k_rpm 7.2.15-200.fc43.x86_64)" \
    "nfs_server run_linked upstream_vulnerable" "Fedora 7.2.15(kernel-core · kernel-modules)로 돎"
na_case F3a fedora44-nfs 2 "$F_OLD && $F_FIX" "$(k_rpm 7.3.1-300.fc45.x86_64)" "nfs_server upstream_vulnerable !upstream_fixed" \
    "7.3.1 과 7.3.4 가 함께 · 7.3.1 로 돎"
na_case F5a fedora44-nfs 2 "$F_16K && $F_FIX" "$(k_rpm 7.2.15-200.fc43.aarch64+16k)" "nfs_server upstream_vulnerable !upstream_fixed" \
    "kernel-16k-core 7.2.15 와 kernel-core 7.3.4 가 함께 · 16k 로 돎(release 꼬리 .aarch64+16k)"
na_case R1 alma9-nfs 2 "$ALMA_K" "$K_ALMA" "nfs_server run_linked rebuild_vulnerable !rhel_known" "AlmaLinux 9 · 5.14.0-741.27.1.el9_9 로 돎"
na_case R3 alma9-nfs 2 "$RH8_OLD" "$K_RH8_OLD" "nfs_server run_linked rhel_vulnerable" "RHEL 8.10 · 553.189.1 로 돎"
na_case R6 alma9-nfs 2 "$RH8_RT" "$(k_rpm 4.18.0-553.84.1.rt7.425.el8_10.x86_64)" "nfs_server rhel_vulnerable" "RHEL 8.10 kernel-rt-core · 553.84.1.rt7.425 로 돎"
na_case R7 alma9-nfs 2 "$RH9" "$K_ALMA" "nfs_server rhel_vulnerable !rebuild_known" "RHEL 9.9 · Red Hat 의 741.27.1 로 돎"
na_case R9 alma9-nfs 2 "sh /b/rpm-add.sh kernel-rt-core 5.14.0 503.23.1.el9_5 'Red Hat, Inc.'" "$(k_rpm 5.14.0-503.23.1.el9_5.x86_64+rt)" \
    "nfs_server run_linked rhel_vulnerable" "RHEL 9.5 kernel-rt-core · 지원이 끝난 부 버전 · release 꼬리 .x86_64+rt"
na_case R8a alma9-nfs 2 "$RH8_OLD && $RH8_FIX" "$K_RH8_OLD" "nfs_server rhel_vulnerable" "553.189.1 과 553.190.1 이 함께 · 189.1 로 돎"
na_case R12b alma9-nfs 2 "sh /b/rpm-add.sh kernel-kvm-core 5.14.0 741.28.1.el9_9 AlmaLinux" "$(k_rpm 5.14.0-741.28.1.el9_9.ppc64le+kvm)" \
    "nfs_server run_linked rebuild_vulnerable" "AlmaLinux 9 ppc64le 의 kernel-kvm 만 · 고친 버전의 바로 앞으로 돎"
na_case F7b fedora44-nfs 2 "sh /b/rpm-add.sh kernel-uki-virt 6.19.10 300.fc44" "$(k_rpm 6.19.10-300.fc44.x86_64)" \
    "nfs_server run_linked upstream_vulnerable !upstream_fixed" "Fedora 의 kernel-uki-virt 만 깔린 가상 머신 · 영향 버전으로 돎"
na_case L2 alma9-nfs 2 "sh /b/rpm-add.sh kernel 6.1.190 237.442.amzn2023 'Amazon Linux' 1" "$(k_rpm 6.1.190-237.442.amzn2023.x86_64)" \
    "nfs_server run_linked amazon_vulnerable" "Amazon Linux 2023 · epoch 1 이 붙은 rpm 판(1:6.1.190-237.442.amzn2023)으로 이음"
na_case L4 alma9-nfs 2 "sh /b/rpm-add.sh kernel 3.10.0 1160.el7 'Red Hat, Inc.'" "$(k_rpm 3.10.0-1160.el7.x86_64)" \
    "nfs_server rhel_vulnerable !pre316" "RHEL 7 · 3.10 — 3.16 아래지만 결함이 든 코드를 옮겨 와 Red Hat 이 영향으로 적었다"
# SUSE 의 NFS 서버 패키지는 rpm 의 nfs-kernel-server 다 — 이미지의 nfs-utils 를 지우고 그것으로 바꾼다. release 가 rpm 판에서 끝
# 숫자를 뺀 꼴이라 잇지 못하고, 지금 도는 커널의 release 로 가른다.
na_case L5 alma9-nfs 2 "$SUSE_NFS && sh /b/rpm-add.sh kernel-default 6.4.0 150700.53.78.1 $SUSE_V" "$(k_suse 6.4.0-150700.53.78-default)" \
    "nfs_server suse_kernel run_suse_vulnerable !run_linked" "SUSE 15 SP7 · 6.4.0-150700.53.78-default 로 돎"

echo "── 나. 주입 — 4 이은 고친 판 · 3.16 아래(옛 영향 판이 함께 깔려도 0) ──"
na_case D1 debian13-kernel 0 ":" "$K_D13_REAL" "nfs_server debian_fixed run_deb_build_ok" "Debian 13 실물 — 깐 고친 판(${kn:-?} ${kv:-?})으로 돎"
na_case D3b debian13-kernel 0 "$DEB13_VULN" "$K_D13_REAL" "nfs_server debian_fixed !debian_vulnerable" "영향 판과 깐 고친 판이 함께 · 고친 판으로 돎"
na_case D5 debian12-nfs 0 "$DEB12_612" "$(k_deb 6.12.117-1~deb12u1 6.12.117+deb12-amd64)" "nfs_server debian_fixed run_deb_build_ok" \
    "bookworm 의 linux-6.12 고친 판 6.12.117-1~deb12u1 로 돎"
na_case D9b debian13-nfs 0 "$PMX" "$K_D13_FIX" "nfs_server debian_fixed !proxmox_kernel" "Debian 고친 판 6.12.118-1 로 돎 · Proxmox 커널이 함께"
na_case U2 ubuntu2404-nfs 0 "$UB313" "$K_UB313" "nfs_server pre316 run_ub_sig_ok" "Ubuntu 14.04 꼴 3.13.0-170.220 로 돎 — 3.16 아래"
na_case F1 fedora44-nfs 0 "$F_FIX && sh /b/rpm-add.sh kernel-modules 7.3.4 300.fc45" "$K_F_FIX" "nfs_server run_linked upstream_fixed" \
    "Fedora 7.3.4(kernel-core · kernel-modules)로 돎"
na_case F3b fedora44-nfs 0 "$F_OLD && $F_FIX" "$K_F_FIX" "nfs_server upstream_fixed !upstream_vulnerable" "7.3.1 과 7.3.4 가 함께 · 7.3.4 로 돎"
na_case F5b fedora44-nfs 0 "$F_16K && $F_FIX" "$K_F_FIX" "nfs_server upstream_fixed !upstream_vulnerable" \
    "kernel-16k-core 7.2.15 와 kernel-core 7.3.4 가 함께 · 7.3.4 로 돎"
na_case F6 fedora44-nfs 0 "sh /b/rpm-add.sh kernel-core 3.14.4 200.fc20 && $F_EOL" "$(k_rpm 3.14.4-200.fc20.x86_64)" \
    "nfs_server run_linked pre316 !upstream_vulnerable" "Fedora 3.14.4-200.fc20 으로 돎 — 3.16 아래 · 영향 판 7.2.15 가 함께"
na_case R4 alma9-nfs 0 "$RH8_FIX" "$K_RH8_FIX" "nfs_server run_linked rhel_known !rhel_vulnerable" "RHEL 8.10 · RHSA-2026:103817 의 고친 판 553.190.1 로 돎"
na_case R5 alma9-nfs 0 "$RH8_ALMA" "$K_RH8_FIX" "nfs_server rebuild_known !rebuild_vulnerable !rhel_known" "AlmaLinux 8 · 553.190.1 로 돎"
na_case R12a alma9-nfs 0 "sh /b/rpm-add.sh kernel-kvm-core 5.14.0 741.29.1.el9_9 AlmaLinux" "$(k_rpm 5.14.0-741.29.1.el9_9.ppc64le+kvm)" \
    "nfs_server run_linked rebuild_known !rebuild_vulnerable" "AlmaLinux 9 ppc64le 의 kernel-kvm 만 · 고친 버전으로 돎"
na_case F7a fedora44-nfs 0 "sh /b/rpm-add.sh kernel-uki-virt 7.3.10 200.fc44" "$(k_rpm 7.3.10-200.fc44.x86_64)" \
    "nfs_server run_linked upstream_fixed !upstream_vulnerable" "Fedora 의 kernel-uki-virt 만 깔린 가상 머신 · 고친 버전으로 돎"
na_case R11 alma9-nfs 0 "sh /b/rpm-add.sh kernel-uki-virt 5.14.0 741.29.1.el9_9 'Red Hat, Inc.'" "$(k_rpm 5.14.0-741.29.1.el9_9.x86_64)" \
    "nfs_server run_linked rhel_known !rhel_vulnerable" "RHEL 9.9 kernel-uki-virt 만 깔린 가상 머신 · 고친 버전으로 돎"
# SUSE 의 커널은 이름마다 하나씩만 깔고 잰다 — 표 길의 상자에는 kernel-default 가 늘 함께 있다.
na_case L9a alma9-nfs 0 "$SUSE_NFS && sh /b/rpm-add.sh kernel-rt 6.4.0 150700.7.89.1 $SUSE_V" "$(k_suse 6.4.0-150700.7.89-rt)" \
    "nfs_server suse_kernel run_suse_fixed !run_suse_vulnerable" "SUSE 15 SP7 kernel-rt 만 · 고친 버전으로 돎"
na_case L9b alma9-nfs 0 "$SUSE_NFS && sh /b/rpm-add.sh kernel-azure 6.12.0 160000.42.1 $SUSE_V" "$(k_suse 6.12.0-160000.42-azure)" \
    "nfs_server suse_kernel run_suse_fixed !run_suse_vulnerable" "SUSE 16.0 kernel-azure 만 · 고친 버전으로 돎"
na_case L9c alma9-nfs 0 "$SUSE_NFS && sh /b/rpm-add.sh kernel-nvidia64kb 6.12.0 160100.9.1 $SUSE_V" "$(k_suse 6.12.0-160100.9-nvidia64kb)" \
    "nfs_server suse_kernel run_suse_fixed !run_suse_vulnerable" "SUSE 16.1 kernel-nvidia64kb 만 · 고친 버전으로 돎"
na_case R10 alma9-nfs 0 "sh /b/rpm-add.sh kernel-rt-64k-core 6.12.0 264.22.1.el10_3 'Rocky Enterprise Software Foundation'" \
    "$(k_rpm 6.12.0-264.22.1.el10_3.aarch64+rt_64k)" "nfs_server run_linked rebuild_known !rebuild_vulnerable" "Rocky 10 kernel-rt-64k-core · release 꼬리 .aarch64+rt_64k"
na_case R8b alma9-nfs 0 "$RH8_OLD && $RH8_FIX" "$K_RH8_FIX" "nfs_server rhel_known !rhel_vulnerable" "553.189.1 과 553.190.1 이 함께 · 190.1 로 돎"

echo "── 나. 주입 — 5 dpkg 로 이었는데 빌드가 그 판이 아님 ──"
na_case B2 debian13-nfs 2 "$DEB13_VULN" "$(k_deb 6.12.110-1 6.12.116+deb13-amd64)" "nfs_server debian_vulnerable !run_deb_build_ok" \
    "5a — 이은 패키지가 영향 판 6.12.116-1 · build 는 6.12.110-1 — 판정식이 먼저라 2"
na_case B1 debian13-nfs 6 "$DEB13_FIX" "$(k_deb 6.12.116-1 6.12.118+deb13-amd64)" "nfs_server debian_fixed !run_deb_build_ok" \
    "5b — 이은 패키지가 고친 판 6.12.118-1 · build 는 옛 판 6.12.116-1(다시 시작하지 않음)"
na_case B4 debian13-nfs 6 "$DEB13_FIX" "$(k_raw 6.12.118+deb13-amd64 "$PLAIN_BUILD")" "nfs_server debian_fixed !run_deb_build_ok" \
    "5b — 이은 패키지가 고친 판 · build 가 Debian 빌드가 아님"
na_case B3 ubuntu2404-nfs 6 "$UB313" "$(k_ub 3.13.0-170-generic 3.13.0-170.219 3.13.11-ckt39)" "nfs_server pre316 !run_ub_sig_ok" \
    "5b — 이은 패키지가 3.13.0-170.220 · signature 는 3.13.0-170.219"
# 빌드 대조의 끝 글자 — 패키지 판이 도는 빌드의 판의 앞자리일 때(…-1 과 …-10 · 170.22 와 170.220) 맞다고 보지 않는다.
na_case B5 debian13-nfs 6 "$DEB13_FIX" "$(k_deb 6.12.118-10 6.12.118+deb13-amd64)" "nfs_server debian_fixed !run_deb_build_ok" \
    "5b — 이은 패키지가 고친 판 6.12.118-1 · build 는 6.12.118-10(앞자리가 같은 다른 판)"
na_case B6 ubuntu2404-nfs 6 "sh /b/deb-add.sh linux-image-3.13.0-170-generic 3.13.0-170.22 linux-signed" \
    "$K_UB313" "nfs_server pre316 !run_ub_sig_ok" "5b — 이은 패키지가 3.13.0-170.22 · signature 는 3.13.0-170.220(앞자리가 같은 다른 판)"
# 이름이 아니라 판으로만 이은 dpkg 커널 — release 가 패키지의 판 문자열과 같다(아는 배포판에는 없는 꼴). 빌드 대조 줄은
# 이름(`linux-image-<release>`)이나 판으로 이은 dpkg 패키지를 받는다 — 판으로만 이으면 견줄 이름이 없어 빌드와 상관없이 6 이다.
# B7e 는 판에 epoch 가 붙어 `:<release_noarch>` 로 끝나는 꼴이다(판 잇기의 둘째 갈래).
na_case B7 debian13-nfs 6 "$DEB13_FIX" "$(k_deb 6.12.116-1 6.12.118-1)" "nfs_server run_linked debian_fixed run_dpkg_ver !run_named" \
    "5b — linux-image-6.12.118+deb13-amd64 를 판 6.12.118-1 로만 이음(release 6.12.118-1) · 고친 판 · build 는 옛 판 6.12.116-1"
na_case B7e debian13-nfs 6 "sh /b/deb-add.sh linux-image-6.12.118+deb13-amd64 1:6.12.118-1" "$(k_deb 6.12.116-1 6.12.118-1)" \
    "nfs_server run_linked debian_fixed run_dpkg_ver !run_named" \
    "5b — linux-image-6.12.118+deb13-amd64 를 epoch 가 붙은 판 1:6.12.118-1 로만 이음(release 6.12.118-1) · 고친 판 · build 는 옛 판 6.12.116-1"

echo "── 나. 주입 — 6 룰이 고친 버전을 모르는 갈래 ──"
na_case D12 debian13-nfs 6 "sh /b/deb-add.sh linux-image-6.16.12+deb13-amd64 6.16.12-1~bpo13+1" "$(k_deb 6.16.12-1~bpo13+1 6.16.12+deb13-amd64)" \
    "nfs_server debian_unknown !debian_fixed !debian_vulnerable" "Debian 13 의 옛 백포트 6.16.12-1~bpo13+1 로 돎"
na_case D14 debian12-nfs 6 "sh /b/deb-add.sh linux-image-6.1.0-rpi9-rpi-v8 1:6.1.192-3+rpt1 linux" "$(k_deb 1:6.1.192-3+rpt1 6.1.0-rpi9-rpi-v8)" \
    "nfs_server debian_unknown !debian_fixed" "Raspberry Pi 꼴 1:6.1.192-3+rpt1 — 개정을 따로 매겨 Debian 의 고침이 들었는지 모른다"
na_case D9a debian13-nfs 6 "$PMX" "$(k_raw 6.14.8-2-pve '#1 SMP PREEMPT_DYNAMIC PMX 6.14.8-2 (2026-11-20)')" \
    "nfs_server run_linked proxmox_kernel !debian_fixed" "Proxmox 커널 6.14.8-2-pve 로 돎 · Debian 고친 판이 함께"
na_case U8 ubuntu2404-nfs 6 "sh /b/deb-add.sh linux-image-6.14.0-1015-nvidia 6.14.0-1015.15 linux-signed-nvidia-6.14" \
    "$(k_ub 6.14.0-1015-nvidia 6.14.0-1015.15 6.14.11)" "nfs_server dpkg_backport !ubuntu_eol" "24.04 의 nvidia-6.14 — Ubuntu 의 추적기에 줄이 없다"
na_case F4 fedora44-nfs 6 "$F_RC0" "$(k_rpm 7.4.0-0.rc0.20261020git1a2b3c4.1.fc46.x86_64)" "nfs_server fedora_rc0" "rawhide 병합 창 7.4.0-0.rc0 으로 돎"
# RHEL 의 꼬리(`.el9_9`)가 아닌 것은 번호 체계가 다르다 — 고치지 않은 765.el9 · 284.el10 이 RHEL 의 고친 번호보다 높다.
na_case C1 alma9-nfs 6 "$CENT9" "$(k_rpm 5.14.0-765.el9.x86_64)" "nfs_server run_linked rpm_backport !rebuild_known !rhel_known" "CentOS Stream 9 · 5.14.0-765.el9 로 돎"
na_case C2 alma9-nfs 6 "sh /b/rpm-add.sh kernel-core 6.12.0 284.el10 AlmaLinux" "$(k_rpm 6.12.0-284.el10.x86_64)" \
    "nfs_server rpm_backport !rebuild_known" "AlmaLinux Kitten 10 · 6.12.0-284.el10 로 돎"
na_case C3 alma9-nfs 6 "sh /b/rpm-add.sh kernel-core 6.12.0 265.33.el10nv 'Red Hat, Inc.'" "$(k_rpm 6.12.0-265.33.el10nv.aarch64)" \
    "nfs_server rpm_backport !rhel_known" "RHEL 10 의 NVIDIA 용 커널 265.33.el10nv 로 돎"
na_case C4 alma9-nfs 6 "sh /b/rpm-add.sh kernel 3.10.0 1160.119.1.el7 CentOS" "$(k_rpm 3.10.0-1160.119.1.el7.x86_64)" \
    "nfs_server rpm_backport !pre316 !rhel_known" "CentOS 7 · 3.10.0-1160.119.1.el7 로 돎"

echo "── 나. 주입 — 7 이었지만 가르지 못함 ──"
na_case L3a ubuntu2404-nfs 6 "sh /b/deb-add.sh linux-image-unsigned-6.8.0-49-generic 6.8.0-49.49 linux" \
    "$(k_ub 6.8.0-49-generic 6.8.0-49.49 6.8.12)" "nfs_server run_linked !run_named !dpkg_backport" "Ubuntu 의 서명하지 않은 linux-image-unsigned-* 로 돎"
na_case L3b debian13-nfs 6 "sh /b/deb-add.sh linux-image-6.12.118+deb13-amd64-unsigned 6.12.118-1 linux" "$K_D13_FIX" \
    "nfs_server run_linked !run_named !debian_fixed" "Debian 의 서명하지 않은 linux-image-*-unsigned 로 돎"

echo "── 나. 주입 — 8 · 9 Alpine(지금 도는 커널의 release) ──"
na_case A2 alpine322-nfs 2 "$APK_OLD" "$(k_apk 6.12.116-0-lts)" "nfs_server apk_kernel run_apk_vulnerable" "linux-lts 6.12.116-r0 · 6.12.116-0-lts 로 돎"
na_case A3 alpine322-nfs 2 "$APK_FIX" "$(k_apk 6.12.116-0-lts)" "nfs_server apk_kernel run_apk_vulnerable !run_apk_fixed" \
    "linux-lts 를 6.12.119-r0 으로 제자리 올림 · 옛 6.12.116-0-lts 로 돎"
na_case A1 alpine322-nfs 0 "$APK_FIX" "$(k_apk 6.12.119-0-lts)" "nfs_server apk_kernel run_apk_fixed" "linux-lts 6.12.119-r0 · 6.12.119-0-lts 로 돎"
na_case A4 alpine322-nfs 0 "$APK_OLD" "$(k_apk 6.12.119-0-lts)" "nfs_server apk_kernel run_apk_fixed !run_apk_vulnerable" \
    "깔린 linux-lts 는 6.12.116-r0 · 고친 6.12.119-0-lts 로 돎"

echo "── 나. 주입 — 10 잇지 못함 ──"
na_case A5 alpine322-nfs 6 "$APK_FIX" "$K_D13_FIX" "nfs_server apk_kernel !run_apk_fixed !run_linked" "Alpine 이미지 컨테이너 · Debian 호스트 커널"
na_case A6 alpine322-nfs 6 "sh /b/apk-add.sh linux-lts 3.14.70-r0" "$(k_apk 3.14.70-0-lts)" \
    "nfs_server apk_kernel !run_apk_vulnerable !run_apk_fixed" "Alpine 3.14.70-0-lts — 3.16 아래는 release 정규식에서 뺐다"
# 반대 방향 — apk 커널이 없는 기계(Debian 이미지)가 Alpine 꼴 커널로 돈다(Alpine 호스트 위의 컨테이너). Alpine 의 판정은 apk
# 커널이 깔린 기계에서만 쓴다.
na_case A7 debian13-nfs 6 ":" "$(k_apk 6.12.116-0-lts)" "nfs_server run_apk_vulnerable !apk_kernel !run_linked" \
    "Debian 이미지 · 커널 패키지 없음 · Alpine 꼴 영향 판 6.12.116-0-lts 로 돎"
na_case A8 debian13-nfs 6 ":" "$(k_apk 6.12.119-0-lts)" "nfs_server run_apk_fixed !apk_kernel !run_linked" \
    "Debian 이미지 · 커널 패키지 없음 · Alpine 꼴 고친 판 6.12.119-0-lts 로 돎"
na_case D7 debian13-nfs 6 ":" "$K_D13_FIX" "nfs_server run !run_linked" "nfs-kernel-server 만 · 커널 패키지 없음(컨테이너)"
na_case K5 debian13-nfs 6 "$DEB13_FIX" "[]" "nfs_server !run !run_linked" "kernel 배열이 빈 목록(거부 없음)"
na_case K1 debian13-nfs 6 "$DEB13_FIX" "$(k_raw 6.12.200-custom "$PLAIN_BUILD")" "nfs_server run !run_linked !debian_fixed" \
    "직접 지은 커널 6.12.200-custom 으로 돎 · 아는 고친 커널이 함께"
na_case K2 debian13-nfs 6 "$DEB13_FIX" "$(k_raw 5.15.167.4-microsoft-standard-WSL2 '#1 SMP Tue Nov 5 00:21:55 UTC 2024')" \
    "nfs_server run !run_linked" "WSL 커널 release · 아는 고친 커널이 함께"
na_case L6 alma9-nfs 6 "$SUSE_NFS && sh /b/rpm-add.sh kernel-default 7.2.15 1.1 'openSUSE'" "$(k_suse 7.2.15-1-default)" \
    "nfs_server suse_kernel !run_linked !run_suse_vulnerable !run_suse_fixed" "openSUSE Tumbleweed 7.2.15-1-default 로 돎 — 룰이 모르는 갈래"
# SUSE 의 판정은 SUSE 커널 패키지가 깔린 기계에서만 쓴다 — 컨테이너에서 보이는 SUSE 호스트의 커널은 6 이다.
na_case L7 alma9-nfs 6 "$SUSE_NFS" "$(k_suse 6.4.0-150700.53.97-default)" "nfs_server run_suse_fixed !suse_kernel !run_linked" \
    "커널 패키지 없음 · SUSE 15 SP7 의 고친 버전으로 돎(SUSE 호스트 위의 컨테이너)"
na_case L8 alma9-nfs 6 "$SUSE_NFS" "$(k_suse 6.4.0-150700.53.78-default)" "nfs_server run_suse_vulnerable !suse_kernel !run_linked" \
    "커널 패키지 없음 · SUSE 15 SP7 의 영향 버전으로 돎(SUSE 호스트 위의 컨테이너)"

echo "── 다. 표 — 배포판마다의 고친 첫 버전(0)과 바로 앞 버전(2) ──"
tbl debian debian13-nfs debian : <<'ROWS'
표-d12-6.1-고침|0|deb|linux-image-6.1.0-57-amd64|6.1.192-3||6.1.0-57-amd64||DLA-4942-1
표-d12-6.1-앞|2|deb|linux-image-6.1.0-56-amd64|6.1.192-2||6.1.0-56-amd64||
표-d12-6.12-고침|0|deb|linux-image-6.12.117+deb12-amd64|6.12.117-1~deb12u1||6.12.117+deb12-amd64||DLA-4927-1
표-d12-6.12-앞|2|deb|linux-image-6.12.115+deb12-amd64|6.12.115-2~deb12u1||6.12.115+deb12-amd64||
표-d12-bpo-6.12-앞|2|deb|linux-image-6.12.95+deb12-amd64|6.12.95-1~bpo12+1||6.12.95+deb12-amd64||지원이 끝난 갈래
표-d13-6.12-고침|0|deb|linux-image-6.12.117+deb13-amd64|6.12.117-1||6.12.117+deb13-amd64||DSA-6628-1
표-d13-6.12-앞|2|deb|linux-image-6.12.116+deb13-amd64|6.12.116-1||6.12.116+deb13-amd64||
표-d13-bpo-고침|0|deb|linux-image-7.3.4+deb13-amd64|7.3.4-1~bpo13+1||7.3.4+deb13-amd64||변경 기록(추적기는 백포트를 세지 않음)
표-d13-bpo-앞|2|deb|linux-image-7.2.12+deb13-amd64|7.2.12-1~bpo13+1||7.2.12+deb13-amd64||
표-d-sid-forky-고침|0|deb|linux-image-7.3.3+deb14-amd64|7.3.3-1||7.3.3+deb14-amd64||추적기
표-d-sid-forky-앞|2|deb|linux-image-7.2.15+deb14-amd64|7.2.15-1||7.2.15+deb14-amd64||
표-d11e-5.10-고침|0|deb|linux-image-5.10.0-48-amd64|5.10.275-1||5.10.0-48-amd64||ELA-1906-1
표-d11e-5.10-앞|2|deb|linux-image-5.10.0-47-amd64|5.10.272-1||5.10.0-47-amd64||
표-d11e-6.1-고침|0|deb|linux-image-6.1.0-0.deb11.57-amd64|6.1.192-3~deb11u1||6.1.0-0.deb11.57-amd64||ELA-1924-1
표-d11e-6.1-앞|2|deb|linux-image-6.1.0-0.deb11.54-amd64|6.1.190-1~deb11u1||6.1.0-0.deb11.54-amd64||
표-d10e-6.1-고침|0|deb|linux-image-6.1.0-0.deb10.57-amd64|6.1.192-3~deb10u1||6.1.0-0.deb10.57-amd64||ELA-1924-1
표-d10e-6.1-앞|2|deb|linux-image-6.1.0-0.deb10.54-amd64|6.1.190-1~deb10u1||6.1.0-0.deb10.54-amd64||
표-d9e-6.1-고침|0|deb|linux-image-6.1.0-0.deb9.57-amd64|6.1.192-3~deb9u1||6.1.0-0.deb9.57-amd64||ELA-1924-1
표-d9e-6.1-앞|2|deb|linux-image-6.1.0-0.deb9.54-amd64|6.1.190-1~deb9u1||6.1.0-0.deb9.54-amd64||
표-d10e-5.10-앞|2|deb|linux-image-5.10.0-0.deb10.46-amd64|5.10.262-1~deb10u1||5.10.0-0.deb10.46-amd64||지원이 끝난 갈래
표-d9e-5.10-앞|2|deb|linux-image-5.10.0-0.deb9.46-amd64|5.10.262-1~deb9u1||5.10.0-0.deb9.46-amd64||지원이 끝난 갈래
표-d10-4.19-앞|2|deb|linux-image-4.19.0-27-amd64|4.19.316-1||4.19.0-27-amd64||지원이 끝난 갈래
표-d9-4.9-앞|2|deb|linux-image-4.9.0-19-amd64|4.9.320-3||4.9.0-19-amd64||지원이 끝난 갈래
표-d9e-4.19-앞|2|deb|linux-image-4.19.0-0.deb9.27-amd64|4.19.316-1~deb9u1||4.19.0-0.deb9.27-amd64||지원이 끝난 갈래
ROWS
tbl ubuntu26 ubuntu2404-nfs ubuntu : <<'ROWS'
표-u26.04-고침|0|ub|linux-image-7.0.0-48-generic|7.0.0-48.48||7.0.0-48-generic||USN-9766-1
표-u26.04-앞|2|ub|linux-image-7.0.0-44-generic|7.0.0-44.44||7.0.0-44-generic||
표-u26.04-aws-고침|0|ub|linux-image-7.0.0-1021-aws|7.0.0-1021.22||7.0.0-1021-aws||USN-9766-1
표-u26.04-aws-앞|2|ub|linux-image-7.0.0-1018-aws|7.0.0-1018.19||7.0.0-1018-aws||
표-u26.04-azure-고침|0|ub|linux-image-7.0.0-1024-azure|7.0.0-1024.25||7.0.0-1024-azure||USN-9766-1
표-u26.04-azure-앞|2|ub|linux-image-7.0.0-1021-azure|7.0.0-1021.22||7.0.0-1021-azure||
표-u26.04-azure-fde-고침|0|ub|linux-image-7.0.0-1023-azure-fde|7.0.0-1023.23||7.0.0-1023-azure-fde||USN-9766-1
표-u26.04-azure-fde-앞|2|ub|linux-image-7.0.0-1020-azure-fde|7.0.0-1020.20||7.0.0-1020-azure-fde||
표-u26.04-gcp-고침|0|ub|linux-image-7.0.0-1021-gcp|7.0.0-1021.23||7.0.0-1021-gcp||USN-9766-1
표-u26.04-gcp-앞|2|ub|linux-image-7.0.0-1018-gcp|7.0.0-1018.20||7.0.0-1018-gcp||
표-u26.04-gke-고침|0|ub|linux-image-7.0.0-1014-gke|7.0.0-1014.15||7.0.0-1014-gke||USN-9766-1
표-u26.04-gke-앞|2|ub|linux-image-7.0.0-1011-gke|7.0.0-1011.12||7.0.0-1011-gke||
표-u26.04-ibm-고침|0|ub|linux-image-7.0.0-1022-ibm|7.0.0-1022.22||7.0.0-1022-ibm||USN-9766-1
표-u26.04-ibm-앞|2|ub|linux-image-7.0.0-1019-ibm|7.0.0-1019.19||7.0.0-1019-ibm||
표-u26.04-oem-7.0-고침|0|ub|linux-image-7.0.0-1022-oem|7.0.0-1022.22||7.0.0-1022-oem||USN-9766-1
표-u26.04-oem-7.0-앞|2|ub|linux-image-7.0.0-1019-oem|7.0.0-1019.19||7.0.0-1019-oem||
표-u26.04-oem-7.3-고침|0|ub|linux-image-7.3.0-1007-oem|7.3.0-1007.7||7.3.0-1007-oem||추적기
표-u26.04-oem-7.3-앞|2|ub|linux-image-7.3.0-1004-oem|7.3.0-1004.4||7.3.0-1004-oem||
표-u26.10-고침|0|ub|linux-image-7.3.0-15-generic|7.3.0-15.15||7.3.0-15-generic||USN-9765-1
표-u26.10-앞|2|ub|linux-image-7.3.0-11-generic|7.3.0-11.12||7.3.0-11-generic||
표-u26.10-aws-고침|0|ub|linux-image-7.3.0-1009-aws|7.3.0-1009.9||7.3.0-1009-aws||USN-9765-1
표-u26.10-aws-앞|2|ub|linux-image-7.3.0-1005-aws|7.3.0-1005.5||7.3.0-1005-aws||
표-u26.10-azure-고침|0|ub|linux-image-7.3.0-1008-azure|7.3.0-1008.8||7.3.0-1008-azure||USN-9765-1
표-u26.10-azure-앞|2|ub|linux-image-7.3.0-1005-azure|7.3.0-1005.5||7.3.0-1005-azure||
표-u26.10-oracle-고침|0|ub|linux-image-7.3.0-1008-oracle|7.3.0-1008.8||7.3.0-1008-oracle||USN-9765-1
표-u26.10-oracle-앞|2|ub|linux-image-7.3.0-1005-oracle|7.3.0-1005.5||7.3.0-1005-oracle||
표-u26.10-gcp-고침|0|ub|linux-image-7.3.0-1008-gcp|7.3.0-1008.8||7.3.0-1008-gcp||추적기
표-u26.10-gcp-앞|2|ub|linux-image-7.3.0-1005-gcp|7.3.0-1005.5||7.3.0-1005-gcp||
표-u26.04-oracle-고침|0|ub|linux-image-7.0.0-1021-oracle|7.0.0-1021.25||7.0.0-1021-oracle||USN-9897-1
표-u26.04-oracle-앞|2|ub|linux-image-7.0.0-1017-oracle|7.0.0-1017.21||7.0.0-1017-oracle||
표-u26.10-raspi-고침|0|ub|linux-image-7.3.0-1009-raspi|7.3.0-1009.9||7.3.0-1009-raspi||USN-9894-1
표-u26.10-raspi-앞|2|ub|linux-image-7.3.0-1004-raspi|7.3.0-1004.4||7.3.0-1004-raspi||
표-u26.04-vmware-고침|0|ub|linux-image-7.0.0-1011-vmware|7.0.0-1011.11||7.0.0-1011-vmware||USN-9897-1
표-u26.04-vmware-앞|2|ub|linux-image-7.0.0-1007-vmware|7.0.0-1007.7||7.0.0-1007-vmware||
ROWS
tbl ubuntu24 ubuntu2404-nfs ubuntu : <<'ROWS'
표-u24.04-aws-7.0-고침|0|ub|linux-image-7.0.0-1021-aws|7.0.0-1021.22~24.04.1||7.0.0-1021-aws||USN-9766-1
표-u24.04-aws-7.0-앞|2|ub|linux-image-7.0.0-1018-aws|7.0.0-1018.19~24.04.1||7.0.0-1018-aws||
표-u24.04-azure-fde-7.0-고침|0|ub|linux-image-7.0.0-1023-azure-fde|7.0.0-1023.23~24.04.1||7.0.0-1023-azure-fde||USN-9766-1
표-u24.04-azure-fde-7.0-앞|2|ub|linux-image-7.0.0-1020-azure-fde|7.0.0-1020.20~24.04.1||7.0.0-1020-azure-fde||
표-u24.04-gcp-7.0-고침|0|ub|linux-image-7.0.0-1021-gcp|7.0.0-1021.23~24.04.1||7.0.0-1021-gcp||USN-9766-1
표-u24.04-gcp-7.0-앞|2|ub|linux-image-7.0.0-1018-gcp|7.0.0-1018.20~24.04.1||7.0.0-1018-gcp||
표-u24.04-oracle-7.0-고침|0|ub|linux-image-7.0.0-1020-oracle|7.0.0-1020.24~24.04.1||7.0.0-1020-oracle||USN-9766-1
표-u24.04-oracle-7.0-앞|2|ub|linux-image-7.0.0-1017-oracle|7.0.0-1017.21~24.04.1||7.0.0-1017-oracle||
표-u22.04-hwe-5.19|2|ub|linux-image-5.19.0-50-generic|5.19.0-50.50||5.19.0-50-generic|ubuntu_eol !ubuntu_vulnerable|지원이 끝난 계열
표-u22.04-hwe-6.2|2|ub|linux-image-6.2.0-39-generic|6.2.0-39.40~22.04.1||6.2.0-39-generic|ubuntu_eol !ubuntu_vulnerable|지원이 끝난 계열
표-u22.04-hwe-6.5|2|ub|linux-image-6.5.0-45-generic|6.5.0-45.45~22.04.1||6.5.0-45-generic|ubuntu_eol !ubuntu_vulnerable|지원이 끝난 계열
표-u24.04-hwe-6.11|2|ub|linux-image-6.11.0-29-generic|6.11.0-29.29~24.04.1||6.11.0-29-generic|ubuntu_eol !ubuntu_vulnerable|지원이 끝난 계열
표-tuxedo-6.5|6|ub|linux-image-6.5.0-10043-tuxedo|6.5.0-10043.47||6.5.0-10043-tuxedo|dpkg_backport !ubuntu_eol|같은 번호 꼴로 Ubuntu 가 아닌 곳이 지은 커널
표-u22.04-lowlatency-64k|2|ub|linux-image-6.5.0-45-lowlatency-64k|6.5.0-45.45.1~22.04.1||6.5.0-45-lowlatency-64k|ubuntu_eol !ubuntu_vulnerable|지원이 끝난 계열
표-tuxedo-6.17|6|ub|linux-image-6.17.0-124040-tuxedo|6.17.0-124040.40~24.04.1tux1||6.17.0-124040-tuxedo|dpkg_backport !ubuntu_eol|Ubuntu 가 아닌 곳이 다시 지은 커널
표-u24.04-고침|0|ub|linux-image-6.8.0-163-generic|6.8.0-163.163||6.8.0-163-generic||USN-9900-1
표-u24.04-앞|2|ub|linux-image-6.8.0-155-generic|6.8.0-155.155||6.8.0-155-generic||
표-u24.04-hwe-7.0-고침|0|ub|linux-image-7.0.0-56-generic|7.0.0-56.56~24.04.1||7.0.0-56-generic||USN-9898-1
표-u24.04-hwe-7.0-앞|2|ub|linux-image-7.0.0-44-generic|7.0.0-44.44~24.04.1||7.0.0-44-generic||
표-u24.04-aws-고침|0|ub|linux-image-6.8.0-1076-aws|6.8.0-1076.82||6.8.0-1076-aws||USN-9900-1
표-u24.04-aws-앞|2|ub|linux-image-6.8.0-1073-aws|6.8.0-1073.79||6.8.0-1073-aws||
표-u24.04-azure-고침|0|ub|linux-image-6.8.0-1078-azure|6.8.0-1078.87||6.8.0-1078-azure||USN-9900-1
표-u24.04-azure-앞|2|ub|linux-image-6.8.0-1077-azure|6.8.0-1077.86||6.8.0-1077-azure||
표-u24.04-azure-7.0-고침|0|ub|linux-image-7.0.0-1027-azure|7.0.0-1027.28~24.04.1||7.0.0-1027-azure||USN-9899-1
표-u24.04-azure-7.0-앞|2|ub|linux-image-7.0.0-1020-azure|7.0.0-1020.21~24.04.2||7.0.0-1020-azure||
표-u24.04-azure-fde-고침|0|ub|linux-image-6.8.0-1076-azure-fde|6.8.0-1076.83||6.8.0-1076-azure-fde||USN-9900-1
표-u24.04-azure-fde-앞|2|ub|linux-image-6.8.0-1075-azure-fde|6.8.0-1075.82||6.8.0-1075-azure-fde||
표-u24.04-fips-고침|0|ub|linux-image-6.8.0-163-fips|6.8.0-163.163+fips1||6.8.0-163-fips||USN-9901-1 · Pro(공지대로)
표-u24.04-fips-앞|2|ub|linux-image-6.8.0-155-fips|6.8.0-155.155+fips1||6.8.0-155-fips||
표-u24.04-aws-fips-고침|0|ub|linux-image-6.8.0-1076-aws-fips|6.8.0-1076.82+fips1||6.8.0-1076-aws-fips||USN-9901-1 · Pro(공지대로)
표-u24.04-aws-fips-앞|2|ub|linux-image-6.8.0-1073-aws-fips|6.8.0-1073.79+fips1||6.8.0-1073-aws-fips||
표-u24.04-azure-fips-고침|0|ub|linux-image-6.8.0-1078-azure-fips|6.8.0-1078.87+fips1||6.8.0-1078-azure-fips||USN-9900-1 · Pro(공지대로)
표-u24.04-azure-fips-앞|2|ub|linux-image-6.8.0-1077-azure-fips|6.8.0-1077.86+fips1||6.8.0-1077-azure-fips||
표-u24.04-gcp-fips-고침|0|ub|linux-image-6.8.0-1081-gcp-fips|6.8.0-1081.88+fips1||6.8.0-1081-gcp-fips||USN-9900-1 · Pro(공지대로)
표-u24.04-gcp-fips-앞|2|ub|linux-image-6.8.0-1077-gcp-fips|6.8.0-1077.85+fips1||6.8.0-1077-gcp-fips||
표-u24.04-gcp-고침|0|ub|linux-image-6.8.0-1081-gcp|6.8.0-1081.88||6.8.0-1081-gcp||USN-9900-1
표-u24.04-gcp-앞|2|ub|linux-image-6.8.0-1077-gcp|6.8.0-1077.85||6.8.0-1077-gcp||
표-u24.04-gke-고침|0|ub|linux-image-6.8.0-1075-gke|6.8.0-1075.85||6.8.0-1075-gke||USN-9900-1
표-u24.04-gke-앞|2|ub|linux-image-6.8.0-1072-gke|6.8.0-1072.82||6.8.0-1072-gke||
표-u24.04-gkeop-고침|0|ub|linux-image-6.8.0-1060-gkeop|6.8.0-1060.64||6.8.0-1060-gkeop||USN-9900-1
표-u24.04-gkeop-앞|2|ub|linux-image-6.8.0-1057-gkeop|6.8.0-1057.61||6.8.0-1057-gkeop||
표-u24.04-ibm-고침|0|ub|linux-image-6.8.0-1076-ibm|6.8.0-1076.77||6.8.0-1076-ibm||USN-9901-1
표-u24.04-ibm-앞|2|ub|linux-image-6.8.0-1073-ibm|6.8.0-1073.74||6.8.0-1073-ibm||
표-u24.04-lowlatency-고침|0|ub|linux-image-6.8.0-163-lowlatency|6.8.0-163.163.1||6.8.0-163-lowlatency||USN-9900-1
표-u24.04-lowlatency-앞|2|ub|linux-image-6.8.0-155-lowlatency|6.8.0-155.155.1||6.8.0-155-lowlatency||
표-u24.04-nvidia-고침|0|ub|linux-image-6.8.0-1073-nvidia|6.8.0-1073.78||6.8.0-1073-nvidia||USN-9900-1
표-u24.04-nvidia-앞|2|ub|linux-image-6.8.0-1070-nvidia|6.8.0-1070.74||6.8.0-1070-nvidia||
표-u24.04-nvidia-lowlatency-고침|0|ub|linux-image-6.8.0-1073-nvidia-lowlatency|6.8.0-1073.78.1||6.8.0-1073-nvidia-lowlatency||USN-9900-1
표-u24.04-nvidia-lowlatency-앞|2|ub|linux-image-6.8.0-1070-nvidia-lowlatency|6.8.0-1070.74.1||6.8.0-1070-nvidia-lowlatency||
표-u24.04-nvidia-tegra-고침|0|ub|linux-image-6.8.0-1043-nvidia-tegra|6.8.0-1043.44||6.8.0-1043-nvidia-tegra||USN-9922-1
표-u24.04-nvidia-tegra-앞|2|ub|linux-image-6.8.0-1042-nvidia-tegra|6.8.0-1042.43||6.8.0-1042-nvidia-tegra||
표-u24.04-oracle-고침|0|ub|linux-image-6.8.0-1074-oracle|6.8.0-1074.78||6.8.0-1074-oracle||USN-9901-1
표-u24.04-oracle-앞|2|ub|linux-image-6.8.0-1071-oracle|6.8.0-1071.75||6.8.0-1071-oracle||
표-u24.04-realtime-고침|0|ub|linux-image-6.8.1-1069-realtime|6.8.1-1069.70||6.8.1-1069-realtime||USN-9903-1 · Pro(공지대로)
표-u24.04-realtime-앞|2|ub|linux-image-6.8.1-1065-realtime|6.8.1-1065.66||6.8.1-1065-realtime||
표-u24.04-vmware-고침|0|ub|linux-image-6.8.0-1015-vmware|6.8.0-1015.15||6.8.0-1015-vmware||USN-9904-1
표-u24.04-vmware-앞|2|ub|linux-image-6.8.0-1011-vmware|6.8.0-1011.11||6.8.0-1011-vmware||
표-u24.04-xilinx-고침|0|ub|linux-image-6.8.0-1047-xilinx|6.8.0-1047.48||6.8.0-1047-xilinx||USN-9905-1
표-u24.04-xilinx-앞|2|ub|linux-image-6.8.0-1036-xilinx|6.8.0-1036.37||6.8.0-1036-xilinx||
표-u24.04-raspi|6|ub|linux-image-6.8.0-1068-raspi|6.8.0-1068.72||6.8.0-1068-raspi|dpkg_backport !ubuntu_known|고친 버전이 아직 없는 갈래
표-u24.04-raspi-realtime|6|ub|linux-image-6.8.0-2056-raspi-realtime|6.8.0-2056.58||6.8.0-2056-raspi-realtime|dpkg_backport !ubuntu_known|고친 버전이 아직 없는 갈래 — realtime 의 번호로 견주지 않는다
표-u24.04-azure-nvidia|6|ub|linux-image-6.8.0-1039-azure-nvidia|6.8.0-1039.42||6.8.0-1039-azure-nvidia|dpkg_backport !ubuntu_known|고친 버전이 아직 없는 갈래 — nvidia 의 번호로 견주지 않는다
표-u24.04-riscv|6|ub|linux-image-6.8.0-60-generic|6.8.0-60.63.1||6.8.0-60-generic|dpkg_backport !ubuntu_known|riscv — generic 과 이름이 같고 버전의 꼴이 다르다
표-u24.04-riscv-7.0|6|ub|linux-image-7.0.0-43-generic|7.0.0-43.43.1~24.04.2||7.0.0-43-generic|dpkg_backport !ubuntu_known|riscv — HWE 7.0 과 이름이 같고 버전의 꼴이 다르다
ROWS
tbl ubuntu22 ubuntu2404-nfs ubuntu : <<'ROWS'
표-u22.04-고침|0|ub|linux-image-5.15.0-217-generic|5.15.0-217.227||5.15.0-217-generic||USN-9907-1
표-u22.04-앞|2|ub|linux-image-5.15.0-208-generic|5.15.0-208.218||5.15.0-208-generic||
표-u22.04-hwe-6.8-고침|0|ub|linux-image-6.8.0-163-generic|6.8.0-163.163~22.04.1||6.8.0-163-generic||USN-9902-1
표-u22.04-hwe-6.8-앞|2|ub|linux-image-6.8.0-149-generic|6.8.0-149.149~22.04.1||6.8.0-149-generic||
표-u22.04-aws-6.8-고침|0|ub|linux-image-6.8.0-1076-aws|6.8.0-1076.82~22.04.1||6.8.0-1076-aws||USN-9901-1
표-u22.04-aws-6.8-앞|2|ub|linux-image-6.8.0-1073-aws|6.8.0-1073.79~22.04.1||6.8.0-1073-aws||
표-u22.04-azure-고침|0|ub|linux-image-5.15.0-1133-azure|5.15.0-1133.142||5.15.0-1133-azure||USN-9907-1
표-u22.04-azure-앞|2|ub|linux-image-5.15.0-1130-azure|5.15.0-1130.139||5.15.0-1130-azure||
표-u22.04-azure-6.8-고침|0|ub|linux-image-6.8.0-1078-azure|6.8.0-1078.87~22.04.1||6.8.0-1078-azure||USN-9900-1
표-u22.04-azure-6.8-앞|2|ub|linux-image-6.8.0-1077-azure|6.8.0-1077.86~22.04.1||6.8.0-1077-azure||
표-u22.04-azure-fde-고침|0|ub|linux-image-5.15.0-1130-azure-fde|5.15.0-1130.139||5.15.0-1130-azure-fde||추적기
표-u22.04-azure-fde-앞|2|ub|linux-image-5.15.0-1129-azure-fde|5.15.0-1129.138||5.15.0-1129-azure-fde||
표-u22.04-azure-fde-6.8-고침|0|ub|linux-image-6.8.0-1076-azure-fde|6.8.0-1076.83~22.04.1||6.8.0-1076-azure-fde||USN-9900-1
표-u22.04-azure-fde-6.8-앞|2|ub|linux-image-6.8.0-1075-azure-fde|6.8.0-1075.82~22.04.1||6.8.0-1075-azure-fde||
표-u22.04-fips-고침|0|ub|linux-image-5.15.0-217-fips|5.15.0-217.227+fips1||5.15.0-217-fips||USN-9907-1 · Pro(공지대로)
표-u22.04-fips-앞|2|ub|linux-image-5.15.0-208-fips|5.15.0-208.218+fips1||5.15.0-208-fips||
표-u22.04-aws-fips-고침|0|ub|linux-image-5.15.0-1127-aws-fips|5.15.0-1127.134+fips1||5.15.0-1127-aws-fips||USN-9907-1 · Pro(공지대로)
표-u22.04-aws-fips-앞|2|ub|linux-image-5.15.0-1124-aws-fips|5.15.0-1124.131+fips1||5.15.0-1124-aws-fips||
표-u22.04-azure-fips-고침|0|ub|linux-image-5.15.0-1133-azure-fips|5.15.0-1133.142+fips1||5.15.0-1133-azure-fips||USN-9907-1 · Pro(공지대로)
표-u22.04-azure-fips-앞|2|ub|linux-image-5.15.0-1130-azure-fips|5.15.0-1130.139+fips1||5.15.0-1130-azure-fips||
표-u22.04-gcp-fips-고침|0|ub|linux-image-5.15.0-1128-gcp-fips|5.15.0-1128.138+fips1||5.15.0-1128-gcp-fips||USN-9907-1 · Pro(공지대로)
표-u22.04-gcp-fips-앞|2|ub|linux-image-5.15.0-1125-gcp-fips|5.15.0-1125.135+fips1||5.15.0-1125-gcp-fips||
표-u22.04-gcp-고침|0|ub|linux-image-5.15.0-1128-gcp|5.15.0-1128.138||5.15.0-1128-gcp||USN-9907-1
표-u22.04-gcp-앞|2|ub|linux-image-5.15.0-1125-gcp|5.15.0-1125.135||5.15.0-1125-gcp||
표-u22.04-gcp-6.8-고침|0|ub|linux-image-6.8.0-1081-gcp|6.8.0-1081.88~22.04.1||6.8.0-1081-gcp||USN-9900-1
표-u22.04-gcp-6.8-앞|2|ub|linux-image-6.8.0-1077-gcp|6.8.0-1077.85~22.04.1||6.8.0-1077-gcp||
표-u22.04-gke-고침|0|ub|linux-image-5.15.0-1123-gke|5.15.0-1123.129||5.15.0-1123-gke||추적기
표-u22.04-gke-앞|2|ub|linux-image-5.15.0-1120-gke|5.15.0-1120.126||5.15.0-1120-gke||
표-u22.04-gkeop-고침|0|ub|linux-image-5.15.0-1112-gkeop|5.15.0-1112.120||5.15.0-1112-gkeop||USN-9907-1
표-u22.04-gkeop-앞|2|ub|linux-image-5.15.0-1107-gkeop|5.15.0-1107.115||5.15.0-1107-gkeop||
표-u22.04-ibm-고침|0|ub|linux-image-5.15.0-1121-ibm|5.15.0-1121.125||5.15.0-1121-ibm||USN-9907-1
표-u22.04-ibm-앞|2|ub|linux-image-5.15.0-1118-ibm|5.15.0-1118.122||5.15.0-1118-ibm||
표-u22.04-ibm-6.8-고침|0|ub|linux-image-6.8.0-1076-ibm|6.8.0-1076.77~22.04.1||6.8.0-1076-ibm||USN-9901-1
표-u22.04-ibm-6.8-앞|2|ub|linux-image-6.8.0-1073-ibm|6.8.0-1073.74~22.04.1||6.8.0-1073-ibm||
표-u22.04-intel-iot-realtime-고침|0|ub|linux-image-5.15.0-1117-intel-iot-realtime|5.15.0-1117.121||5.15.0-1117-intel-iot-realtime||USN-9909-1 · Pro(공지대로)
표-u22.04-intel-iot-realtime-앞|2|ub|linux-image-5.15.0-1113-intel-iot-realtime|5.15.0-1113.117||5.15.0-1113-intel-iot-realtime||
표-u22.04-lowlatency-hwe-6.8-고침|0|ub|linux-image-6.8.0-163-lowlatency|6.8.0-163.163.1~22.04.1||6.8.0-163-lowlatency||USN-9902-1
표-u22.04-lowlatency-hwe-6.8-앞|2|ub|linux-image-6.8.0-149-lowlatency|6.8.0-149.149.1~22.04.1||6.8.0-149-lowlatency||
표-u22.04-nvidia-고침|0|ub|linux-image-5.15.0-1121-nvidia|5.15.0-1121.122||5.15.0-1121-nvidia||USN-9907-1
표-u22.04-nvidia-앞|2|ub|linux-image-5.15.0-1118-nvidia|5.15.0-1118.119||5.15.0-1118-nvidia||
표-u22.04-nvidia-6.8-고침|0|ub|linux-image-6.8.0-1073-nvidia|6.8.0-1073.77~22.04.1||6.8.0-1073-nvidia||USN-9906-1
표-u22.04-nvidia-6.8-앞|2|ub|linux-image-6.8.0-1070-nvidia|6.8.0-1070.74~22.04.1||6.8.0-1070-nvidia||
표-u22.04-nvidia-tegra-고침|0|ub|linux-image-5.15.0-1079-nvidia-tegra|5.15.0-1079.81||5.15.0-1079-nvidia-tegra||USN-9910-1
표-u22.04-nvidia-tegra-앞|2|ub|linux-image-5.15.0-1076-nvidia-tegra|5.15.0-1076.78||5.15.0-1076-nvidia-tegra||
표-u22.04-nvidia-tegra-igx-고침|0|ub|linux-image-5.15.0-1067-nvidia-tegra-igx|5.15.0-1067.67||5.15.0-1067-nvidia-tegra-igx||USN-9911-1
표-u22.04-nvidia-tegra-igx-앞|2|ub|linux-image-5.15.0-1064-nvidia-tegra-igx|5.15.0-1064.64||5.15.0-1064-nvidia-tegra-igx||
표-u22.04-oracle-고침|0|ub|linux-image-5.15.0-1126-oracle|5.15.0-1126.132||5.15.0-1126-oracle||USN-9907-1
표-u22.04-oracle-앞|2|ub|linux-image-5.15.0-1121-oracle|5.15.0-1121.127||5.15.0-1121-oracle||
표-u22.04-oracle-6.8-고침|0|ub|linux-image-6.8.0-1074-oracle|6.8.0-1074.78~22.04.1||6.8.0-1074-oracle||USN-9900-1
표-u22.04-oracle-6.8-앞|2|ub|linux-image-6.8.0-1071-oracle|6.8.0-1071.75~22.04.1||6.8.0-1071-oracle||
표-u22.04-realtime-고침|0|ub|linux-image-5.15.0-1125-realtime|5.15.0-1125.134||5.15.0-1125-realtime||USN-9909-1 · Pro(공지대로)
표-u22.04-realtime-앞|2|ub|linux-image-5.15.0-1120-realtime|5.15.0-1120.129||5.15.0-1120-realtime||
표-u22.04-realtime-6.8-고침|0|ub|linux-image-6.8.1-1069-realtime|6.8.1-1069.70~22.04.1||6.8.1-1069-realtime||USN-9904-1 · Pro(공지대로)
표-u22.04-realtime-6.8-앞|2|ub|linux-image-6.8.1-1065-realtime|6.8.1-1065.66~22.04.1||6.8.1-1065-realtime||
표-u22.04-xilinx-zynqmp-고침|0|ub|linux-image-5.15.0-1087-xilinx-zynqmp|5.15.0-1087.91||5.15.0-1087-xilinx-zynqmp||USN-9912-1
표-u22.04-xilinx-zynqmp-앞|2|ub|linux-image-5.15.0-1080-xilinx-zynqmp|5.15.0-1080.84||5.15.0-1080-xilinx-zynqmp||
표-u22.04-aws|6|ub|linux-image-5.15.0-1127-aws|5.15.0-1127.134||5.15.0-1127-aws|dpkg_backport !ubuntu_known|고친 커널이 저장소에 있지만 추적기가 아직 needed 인 갈래
표-u22.04-lowlatency|6|ub|linux-image-5.15.0-205-lowlatency|5.15.0-205.215||5.15.0-205-lowlatency|dpkg_backport !ubuntu_known|고친 커널이 저장소에 있지만 추적기가 아직 needed 인 갈래
표-u22.04-riscv|6|ub|linux-image-5.15.0-1028-generic|5.15.0-1028.32||5.15.0-1028-generic|dpkg_backport !ubuntu_known|riscv — generic 과 이름이 같고 번호가 네 자리다
표-u22.04-azure-fde-옛꼴|2|ub|linux-image-5.15.0-1037-azure-fde|5.15.0-1037.44.1||5.15.0-1037-azure-fde||숫자가 하나 더 붙던 옛 버전의 꼴
ROWS
tbl ubuntu20 ubuntu2404-nfs ubuntu : <<'ROWS'
표-u20.04-고침|0|ub|linux-image-5.4.0-259-generic|5.4.0-259.279||5.4.0-259-generic||USN-9914-1 · Pro(공지대로)
표-u20.04-앞|2|ub|linux-image-5.4.0-249-generic|5.4.0-249.269||5.4.0-249-generic||
표-u20.04-hwe-5.15-고침|0|ub|linux-image-5.15.0-217-generic|5.15.0-217.227~20.04.1||5.15.0-217-generic||추적기 · Pro(공지대로)
표-u20.04-hwe-5.15-앞|2|ub|linux-image-5.15.0-208-generic|5.15.0-208.218~20.04.1||5.15.0-208-generic||
표-u20.04-kvm-고침|0|ub|linux-image-5.4.0-1161-kvm|5.4.0-1161.170||5.4.0-1161-kvm||USN-9915-1 · Pro(공지대로)
표-u20.04-kvm-앞|2|ub|linux-image-5.4.0-1158-kvm|5.4.0-1158.167||5.4.0-1158-kvm||
표-u20.04-aws-고침|0|ub|linux-image-5.4.0-1174-aws|5.4.0-1174.185||5.4.0-1174-aws||USN-9915-1 · Pro(공지대로)
표-u20.04-aws-앞|2|ub|linux-image-5.4.0-1171-aws|5.4.0-1171.182||5.4.0-1171-aws||
표-u20.04-azure-고침|0|ub|linux-image-5.4.0-1179-azure|5.4.0-1179.185||5.4.0-1179-azure||USN-9915-1 · Pro(공지대로)
표-u20.04-azure-앞|2|ub|linux-image-5.4.0-1176-azure|5.4.0-1176.182||5.4.0-1176-azure||
표-u20.04-azure-5.15-고침|0|ub|linux-image-5.15.0-1133-azure|5.15.0-1133.142~20.04.1||5.15.0-1133-azure||USN-9907-1 · Pro(공지대로)
표-u20.04-azure-5.15-앞|2|ub|linux-image-5.15.0-1130-azure|5.15.0-1130.139~20.04.1||5.15.0-1130-azure||
표-u20.04-azure-fde-5.15-고침|0|ub|linux-image-5.15.0-1130-azure-fde|5.15.0-1130.139~20.04.1||5.15.0-1130-azure-fde||USN-9909-1 · Pro(공지대로)
표-u20.04-azure-fde-5.15-앞|2|ub|linux-image-5.15.0-1126-azure-fde|5.15.0-1126.135~20.04.1||5.15.0-1126-azure-fde||
표-u20.04-bluefield-고침|0|ub|linux-image-5.4.0-1133-bluefield|5.4.0-1133.140||5.4.0-1133-bluefield||USN-9914-1 · Pro(공지대로)
표-u20.04-bluefield-앞|2|ub|linux-image-5.4.0-1130-bluefield|5.4.0-1130.137||5.4.0-1130-bluefield||
표-u20.04-fips-고침|0|ub|linux-image-5.4.0-1147-fips|5.4.0-1147.157||5.4.0-1147-fips||USN-9915-1 · Pro(공지대로)
표-u20.04-fips-앞|2|ub|linux-image-5.4.0-1145-fips|5.4.0-1145.155||5.4.0-1145-fips||
표-u20.04-aws-fips-고침|0|ub|linux-image-5.4.0-1174-aws-fips|5.4.0-1174.185+fips1||5.4.0-1174-aws-fips||USN-9914-1 · Pro(공지대로)
표-u20.04-aws-fips-앞|2|ub|linux-image-5.4.0-1171-aws-fips|5.4.0-1171.182+fips1||5.4.0-1171-aws-fips||
표-u20.04-gcp-fips-고침|0|ub|linux-image-5.4.0-1177-gcp-fips|5.4.0-1177.187+fips1||5.4.0-1177-gcp-fips||USN-9914-1 · Pro(공지대로)
표-u20.04-gcp-fips-앞|2|ub|linux-image-5.4.0-1174-gcp-fips|5.4.0-1174.184+fips1||5.4.0-1174-gcp-fips||
표-u20.04-gcp-고침|0|ub|linux-image-5.4.0-1177-gcp|5.4.0-1177.187||5.4.0-1177-gcp||USN-9914-1 · Pro(공지대로)
표-u20.04-gcp-앞|2|ub|linux-image-5.4.0-1174-gcp|5.4.0-1174.184||5.4.0-1174-gcp||
표-u20.04-gcp-5.15-고침|0|ub|linux-image-5.15.0-1128-gcp|5.15.0-1128.138~20.04.1||5.15.0-1128-gcp||추적기 · Pro(공지대로)
표-u20.04-gcp-5.15-앞|2|ub|linux-image-5.15.0-1125-gcp|5.15.0-1125.135~20.04.1||5.15.0-1125-gcp||
표-u20.04-ibm-고침|0|ub|linux-image-5.4.0-1120-ibm|5.4.0-1120.125||5.4.0-1120-ibm||USN-9915-1 · Pro(공지대로)
표-u20.04-ibm-앞|2|ub|linux-image-5.4.0-1117-ibm|5.4.0-1117.122||5.4.0-1117-ibm||
표-u20.04-ibm-5.15-고침|0|ub|linux-image-5.15.0-1121-ibm|5.15.0-1121.125~20.04.1||5.15.0-1121-ibm||USN-9907-1 · Pro(공지대로)
표-u20.04-ibm-5.15-앞|2|ub|linux-image-5.15.0-1118-ibm|5.15.0-1118.122~20.04.1||5.15.0-1118-ibm||
표-u20.04-iot-고침|0|ub|linux-image-5.4.0-1078-iot|5.4.0-1078.81||5.4.0-1078-iot||USN-9914-1 · Pro(공지대로)
표-u20.04-iot-앞|2|ub|linux-image-5.4.0-1075-iot|5.4.0-1075.78||5.4.0-1075-iot||
표-u20.04-lowlatency-hwe-5.15-고침|0|ub|linux-image-5.15.0-205-lowlatency|5.15.0-205.215~20.04.1||5.15.0-205-lowlatency||USN-9907-1 · Pro(공지대로)
표-u20.04-lowlatency-hwe-5.15-앞|2|ub|linux-image-5.15.0-202-lowlatency|5.15.0-202.212~20.04.1||5.15.0-202-lowlatency||
표-u20.04-nvidia-tegra-5.15-고침|0|ub|linux-image-5.15.0-1079-nvidia-tegra|5.15.0-1079.81~20.04.1||5.15.0-1079-nvidia-tegra||USN-9910-1 · Pro(공지대로)
표-u20.04-nvidia-tegra-5.15-앞|2|ub|linux-image-5.15.0-1076-nvidia-tegra|5.15.0-1076.78~20.04.1||5.15.0-1076-nvidia-tegra||
표-u20.04-oracle-고침|0|ub|linux-image-5.4.0-1172-oracle|5.4.0-1172.182||5.4.0-1172-oracle||USN-9915-1 · Pro(공지대로)
표-u20.04-oracle-앞|2|ub|linux-image-5.4.0-1169-oracle|5.4.0-1169.179||5.4.0-1169-oracle||
표-u20.04-oracle-5.15-고침|0|ub|linux-image-5.15.0-1126-oracle|5.15.0-1126.132~20.04.1||5.15.0-1126-oracle||USN-9907-1 · Pro(공지대로)
표-u20.04-oracle-5.15-앞|2|ub|linux-image-5.15.0-1121-oracle|5.15.0-1121.127~20.04.1||5.15.0-1121-oracle||
표-u20.04-raspi-고침|0|ub|linux-image-5.4.0-1156-raspi|5.4.0-1156.169||5.4.0-1156-raspi||USN-9915-1 · Pro(공지대로)
표-u20.04-raspi-앞|2|ub|linux-image-5.4.0-1153-raspi|5.4.0-1153.166||5.4.0-1153-raspi||
표-u20.04-xilinx-zynqmp-고침|0|ub|linux-image-5.4.0-1092-xilinx-zynqmp|5.4.0-1092.96||5.4.0-1092-xilinx-zynqmp||USN-9914-1 · Pro(공지대로)
표-u20.04-xilinx-zynqmp-앞|2|ub|linux-image-5.4.0-1089-xilinx-zynqmp|5.4.0-1089.93||5.4.0-1089-xilinx-zynqmp||
표-u20.04-aws-5.15|6|ub|linux-image-5.15.0-1127-aws|5.15.0-1127.134~20.04.1||5.15.0-1127-aws|dpkg_backport !ubuntu_known|고친 커널이 저장소에 있지만 추적기가 아직 needed 인 갈래
표-u20.04-azure-fips|6|ub|linux-image-5.4.0-1176-azure-fips|5.4.0-1176.182+fips1||5.4.0-1176-azure-fips|dpkg_backport !ubuntu_known|고친 버전이 아직 없는 갈래
표-u20.04-azure-fde-옛꼴|2|ub|linux-image-5.15.0-1111-azure-fde|5.15.0-1111.120~20.04.1.1||5.15.0-1111-azure-fde||숫자가 하나 더 붙던 옛 버전의 꼴
ROWS
tbl ubuntu18 ubuntu2404-nfs ubuntu : <<'ROWS'
표-u18.04-고침|0|ub|linux-image-4.15.0-275-generic|4.15.0-275.287||4.15.0-275-generic||USN-9917-1 · Pro(공지대로)
표-u18.04-앞|2|ub|linux-image-4.15.0-265-generic|4.15.0-265.277||4.15.0-265-generic||
표-u18.04-hwe-5.4-고침|0|ub|linux-image-5.4.0-259-generic|5.4.0-259.279~18.04.1||5.4.0-259-generic||USN-9915-1 · Pro(공지대로)
표-u18.04-hwe-5.4-앞|2|ub|linux-image-5.4.0-249-generic|5.4.0-249.269~18.04.1||5.4.0-249-generic||
표-u18.04-kvm-고침|0|ub|linux-image-4.15.0-1187-kvm|4.15.0-1187.193||4.15.0-1187-kvm||USN-9917-1 · Pro(공지대로)
표-u18.04-kvm-앞|2|ub|linux-image-4.15.0-1184-kvm|4.15.0-1184.189||4.15.0-1184-kvm||
표-u18.04-aws-고침|0|ub|linux-image-4.15.0-1203-aws|4.15.0-1203.216||4.15.0-1203-aws||USN-9917-1 · Pro(공지대로)
표-u18.04-aws-앞|2|ub|linux-image-4.15.0-1202-aws|4.15.0-1202.215||4.15.0-1202-aws||
표-u18.04-aws-5.4-고침|0|ub|linux-image-5.4.0-1174-aws|5.4.0-1174.185~18.04.1||5.4.0-1174-aws||USN-9914-1 · Pro(공지대로)
표-u18.04-aws-5.4-앞|2|ub|linux-image-5.4.0-1171-aws|5.4.0-1171.182~18.04.1||5.4.0-1171-aws||
표-u18.04-azure-4.15-고침|0|ub|linux-image-4.15.0-1216-azure|4.15.0-1216.231||4.15.0-1216-azure||USN-9917-1 · Pro(공지대로)
표-u18.04-azure-4.15-앞|2|ub|linux-image-4.15.0-1212-azure|4.15.0-1212.227||4.15.0-1212-azure||
표-u18.04-azure-5.4-고침|0|ub|linux-image-5.4.0-1179-azure|5.4.0-1179.185~18.04.1||5.4.0-1179-azure||USN-9914-1 · Pro(공지대로)
표-u18.04-azure-5.4-앞|2|ub|linux-image-5.4.0-1176-azure|5.4.0-1176.182~18.04.1||5.4.0-1176-azure||
표-u18.04-fips-고침|0|ub|linux-image-4.15.0-1161-fips|4.15.0-1161.173||4.15.0-1161-fips||USN-9917-1 · Pro(공지대로)
표-u18.04-fips-앞|2|ub|linux-image-4.15.0-1157-fips|4.15.0-1157.169||4.15.0-1157-fips||
표-u18.04-aws-fips-고침|0|ub|linux-image-4.15.0-2143-aws-fips|4.15.0-2143.149||4.15.0-2143-aws-fips||USN-9918-1 · Pro(공지대로)
표-u18.04-aws-fips-앞|2|ub|linux-image-4.15.0-2139-aws-fips|4.15.0-2139.145||4.15.0-2139-aws-fips||
표-u18.04-azure-fips-고침|0|ub|linux-image-4.15.0-2123-azure-fips|4.15.0-2123.129||4.15.0-2123-azure-fips||USN-9919-1 · Pro(공지대로)
표-u18.04-azure-fips-앞|2|ub|linux-image-4.15.0-2120-azure-fips|4.15.0-2120.126||4.15.0-2120-azure-fips||
표-u18.04-gcp-fips-고침|0|ub|linux-image-4.15.0-2106-gcp-fips|4.15.0-2106.112||4.15.0-2106-gcp-fips||USN-9917-1 · Pro(공지대로)
표-u18.04-gcp-fips-앞|2|ub|linux-image-4.15.0-2103-gcp-fips|4.15.0-2103.109||4.15.0-2103-gcp-fips||
표-u18.04-gcp-4.15-고침|0|ub|linux-image-4.15.0-1198-gcp|4.15.0-1198.215||4.15.0-1198-gcp||USN-9917-1 · Pro(공지대로)
표-u18.04-gcp-4.15-앞|2|ub|linux-image-4.15.0-1195-gcp|4.15.0-1195.212||4.15.0-1195-gcp||
표-u18.04-gcp-5.4-고침|0|ub|linux-image-5.4.0-1177-gcp|5.4.0-1177.187~18.04.1||5.4.0-1177-gcp||USN-9915-1 · Pro(공지대로)
표-u18.04-gcp-5.4-앞|2|ub|linux-image-5.4.0-1174-gcp|5.4.0-1174.184~18.04.1||5.4.0-1174-gcp||
표-u18.04-ibm-5.4-고침|0|ub|linux-image-5.4.0-1120-ibm|5.4.0-1120.125~18.04.1||5.4.0-1120-ibm||USN-9915-1 · Pro(공지대로)
표-u18.04-ibm-5.4-앞|2|ub|linux-image-5.4.0-1117-ibm|5.4.0-1117.122~18.04.1||5.4.0-1117-ibm||
표-u18.04-oracle-고침|0|ub|linux-image-4.15.0-1167-oracle|4.15.0-1167.179||4.15.0-1167-oracle||USN-9917-1 · Pro(공지대로)
표-u18.04-oracle-앞|2|ub|linux-image-4.15.0-1164-oracle|4.15.0-1164.175||4.15.0-1164-oracle||
표-u18.04-oracle-5.4-고침|0|ub|linux-image-5.4.0-1172-oracle|5.4.0-1172.182~18.04.1||5.4.0-1172-oracle||USN-9914-1 · Pro(공지대로)
표-u18.04-oracle-5.4-앞|2|ub|linux-image-5.4.0-1169-oracle|5.4.0-1169.179~18.04.1||5.4.0-1169-oracle||
표-u18.04-raspi-5.4-고침|0|ub|linux-image-5.4.0-1156-raspi|5.4.0-1156.169~18.04.1||5.4.0-1156-raspi||USN-9914-1 · Pro(공지대로)
표-u18.04-raspi-5.4-앞|2|ub|linux-image-5.4.0-1153-raspi|5.4.0-1153.166~18.04.1||5.4.0-1153-raspi||
ROWS
tbl ubuntu16 ubuntu2404-nfs ubuntu : <<'ROWS'
표-u16.04-고침|0|ub|linux-image-4.4.0-300-generic|4.4.0-300.334||4.4.0-300-generic||USN-9920-1 · Pro(공지대로)
표-u16.04-앞|2|ub|linux-image-4.4.0-295-generic|4.4.0-295.329||4.4.0-295-generic||
표-u16.04-hwe-고침|0|ub|linux-image-4.15.0-275-generic|4.15.0-275.287~16.04.2||4.15.0-275-generic||USN-9917-1 · Pro(공지대로)
표-u16.04-hwe-앞|2|ub|linux-image-4.15.0-265-generic|4.15.0-265.277~16.04.1||4.15.0-265-generic||
표-u16.04-kvm-고침|0|ub|linux-image-4.4.0-1170-kvm|4.4.0-1170.181||4.4.0-1170-kvm||USN-9920-1 · Pro(공지대로)
표-u16.04-kvm-앞|2|ub|linux-image-4.4.0-1167-kvm|4.4.0-1167.178||4.4.0-1167-kvm||
표-u16.04-aws-고침|0|ub|linux-image-4.4.0-1207-aws|4.4.0-1207.222||4.4.0-1207-aws||USN-9920-1 · Pro(공지대로)
표-u16.04-aws-앞|6|ub|linux-image-4.4.0-1204-aws|4.4.0-1204.219||4.4.0-1204-aws|dpkg_backport !ubuntu_known|고치지 않은 버전이지만 14.04 aws 의 고친 버전(4.4.0-1169.175)과 이름 · 꼴이 같아 가르지 못한다
표-u16.04-aws-hwe-고침|0|ub|linux-image-4.15.0-1203-aws|4.15.0-1203.216~16.04.1||4.15.0-1203-aws||USN-9917-1 · Pro(공지대로)
표-u16.04-aws-hwe-앞|2|ub|linux-image-4.15.0-1202-aws|4.15.0-1202.215~16.04.1||4.15.0-1202-aws||
표-u16.04-azure-고침|0|ub|linux-image-4.15.0-1216-azure|4.15.0-1216.231~16.04.1||4.15.0-1216-azure||USN-9917-1 · Pro(공지대로)
표-u16.04-azure-앞|2|ub|linux-image-4.15.0-1212-azure|4.15.0-1212.227~16.04.1||4.15.0-1212-azure||
표-u16.04-fips-고침|0|ub|linux-image-4.4.0-1139-fips|4.4.0-1139.146||4.4.0-1139-fips||USN-9920-1 · Pro(공지대로)
표-u16.04-fips-앞|2|ub|linux-image-4.4.0-1136-fips|4.4.0-1136.143||4.4.0-1136-fips||
표-u16.04-gcp-고침|0|ub|linux-image-4.15.0-1198-gcp|4.15.0-1198.215~16.04.1||4.15.0-1198-gcp||USN-9917-1 · Pro(공지대로)
표-u16.04-gcp-앞|2|ub|linux-image-4.15.0-1195-gcp|4.15.0-1195.212~16.04.1||4.15.0-1195-gcp||
표-u16.04-oracle-고침|0|ub|linux-image-4.15.0-1167-oracle|4.15.0-1167.179~16.04.1||4.15.0-1167-oracle||USN-9917-1 · Pro(공지대로)
표-u16.04-oracle-앞|2|ub|linux-image-4.15.0-1164-oracle|4.15.0-1164.175~16.04.1||4.15.0-1164-oracle||
표-u16.04-fips-서명|2|ub|linux-image-4.4.0-1010-fips|4.4.0-1010.13+signed2||4.4.0-1010-fips||서명 표시가 붙은 옛 버전의 꼴
ROWS
tbl ubuntu14 ubuntu2404-nfs ubuntu : <<'ROWS'
표-u14.04-lts-xenial-고침|0|ub|linux-image-4.4.0-300-generic|4.4.0-300.334~14.04.1||4.4.0-300-generic||USN-9920-1 · Pro(공지대로)
표-u14.04-lts-xenial-앞|2|ub|linux-image-4.4.0-295-generic|4.4.0-295.329~14.04.1||4.4.0-295-generic||
표-u14.04-aws-고침|6|ub|linux-image-4.4.0-1169-aws|4.4.0-1169.175||4.4.0-1169-aws|dpkg_backport !ubuntu_known|고친 버전이지만 고치지 않은 16.04 aws(4.4.0-1204.219)와 이름 · 꼴이 같아 가르지 못한다
표-u14.04-aws-앞|2|ub|linux-image-4.4.0-1166-aws|4.4.0-1166.172||4.4.0-1166-aws||
표-u14.04-azure-고침|0|ub|linux-image-4.15.0-1215-azure|4.15.0-1215.230~14.04.1||4.15.0-1215-azure||USN-9919-1 · Pro(공지대로)
표-u14.04-azure-앞|2|ub|linux-image-4.15.0-1212-azure|4.15.0-1212.227~14.04.1||4.15.0-1212-azure||
ROWS
tbl rhel alma9-nfs rhel : <<'ROWS'
표-rhel10.3-고침|0|rpm|kernel-core|6.12.0-264.22.1.el10_3|Red Hat, Inc.|6.12.0-264.22.1.el10_3.x86_64||RHSA-2026:105695
표-rhel10.3-앞|2|rpm|kernel-core|6.12.0-264.21.1.el10_3|Red Hat, Inc.|6.12.0-264.21.1.el10_3.x86_64||
표-rhel10.2-eus-고침|0|rpm|kernel-core|6.12.0-211.78.1.el10_2|Red Hat, Inc.|6.12.0-211.78.1.el10_2.x86_64||RHSA-2026:104044
표-rhel10.2-eus-앞|2|rpm|kernel-core|6.12.0-211.76.1.el10_2|Red Hat, Inc.|6.12.0-211.76.1.el10_2.x86_64||
표-rhel10.0-eus-고침|0|rpm|kernel-core|6.12.0-55.121.1.el10_0|Red Hat, Inc.|6.12.0-55.121.1.el10_0.x86_64||RHSA-2026:104032
표-rhel10.0-eus-앞|2|rpm|kernel-core|6.12.0-55.119.1.el10_0|Red Hat, Inc.|6.12.0-55.119.1.el10_0.x86_64||
표-rhel9.9-고침|0|rpm|kernel-core|5.14.0-741.29.1.el9_9|Red Hat, Inc.|5.14.0-741.29.1.el9_9.x86_64||RHSA-2026:105696
표-rhel9.9-앞|2|rpm|kernel-core|5.14.0-741.28.1.el9_9|Red Hat, Inc.|5.14.0-741.28.1.el9_9.x86_64||
표-rhel9.8-eus-고침|0|rpm|kernel-core|5.14.0-687.69.2.el9_8|Red Hat, Inc.|5.14.0-687.69.2.el9_8.x86_64||RHSA-2026:104951
표-rhel9.8-eus-앞|2|rpm|kernel-core|5.14.0-687.69.1.el9_8|Red Hat, Inc.|5.14.0-687.69.1.el9_8.x86_64||
표-rhel9.6-eus-고침|0|rpm|kernel-core|5.14.0-570.161.1.el9_6|Red Hat, Inc.|5.14.0-570.161.1.el9_6.x86_64||RHSA-2026:104959
표-rhel9.6-eus-앞|2|rpm|kernel-core|5.14.0-570.159.1.el9_6|Red Hat, Inc.|5.14.0-570.159.1.el9_6.x86_64||
표-rhel9.4-e4s-고침|0|rpm|kernel-core|5.14.0-427.166.1.el9_4|Red Hat, Inc.|5.14.0-427.166.1.el9_4.x86_64||RHSA-2026:104677
표-rhel9.4-e4s-앞|2|rpm|kernel-core|5.14.0-427.164.1.el9_4|Red Hat, Inc.|5.14.0-427.164.1.el9_4.x86_64||
표-rhel9.2-e4s-고침|0|rpm|kernel-core|5.14.0-284.206.1.el9_2|Red Hat, Inc.|5.14.0-284.206.1.el9_2.x86_64||RHSA-2026:104738
표-rhel9.2-e4s-앞|2|rpm|kernel-core|5.14.0-284.204.1.el9_2|Red Hat, Inc.|5.14.0-284.204.1.el9_2.x86_64||
표-rhel9.2-e4s-rt-고침|0|rpm|kernel-rt-core|5.14.0-284.206.1.rt14.491.el9_2|Red Hat, Inc.|5.14.0-284.206.1.rt14.491.el9_2.x86_64||RHSA-2026:104737
표-rhel9.2-e4s-rt-앞|2|rpm|kernel-rt-core|5.14.0-284.204.1.rt14.489.el9_2|Red Hat, Inc.|5.14.0-284.204.1.rt14.489.el9_2.x86_64||
표-rhel8.10-고침|0|rpm|kernel-core|4.18.0-553.190.1.el8_10|Red Hat, Inc.|4.18.0-553.190.1.el8_10.x86_64||RHSA-2026:103817
표-rhel8.10-앞|2|rpm|kernel-core|4.18.0-553.189.1.el8_10|Red Hat, Inc.|4.18.0-553.189.1.el8_10.x86_64||
표-rhel8.10-rt-고침|0|rpm|kernel-rt-core|4.18.0-553.190.1.rt7.531.el8_10|Red Hat, Inc.|4.18.0-553.190.1.rt7.531.el8_10.x86_64||RHSA-2026:103838
표-rhel8.10-rt-앞|2|rpm|kernel-rt-core|4.18.0-553.189.1.rt7.530.el8_10|Red Hat, Inc.|4.18.0-553.189.1.rt7.530.el8_10.x86_64||
표-rhel8.8-tus-e4s-고침|0|rpm|kernel-core|4.18.0-477.182.1.el8_8|Red Hat, Inc.|4.18.0-477.182.1.el8_8.x86_64||RHSA-2026:104958
표-rhel8.8-tus-e4s-앞|2|rpm|kernel-core|4.18.0-477.181.1.el8_8|Red Hat, Inc.|4.18.0-477.181.1.el8_8.x86_64||
표-rhel8.6-aus-고침|0|rpm|kernel-core|4.18.0-372.230.1.el8_6|Red Hat, Inc.|4.18.0-372.230.1.el8_6.x86_64||RHSA-2026:104030
표-rhel8.6-aus-앞|2|rpm|kernel-core|4.18.0-372.228.1.el8_6|Red Hat, Inc.|4.18.0-372.228.1.el8_6.x86_64||
표-rhel8.4-aus-고침|0|rpm|kernel-core|4.18.0-305.222.1.el8_4|Red Hat, Inc.|4.18.0-305.222.1.el8_4.x86_64||RHSA-2026:104853
표-rhel8.4-aus-앞|2|rpm|kernel-core|4.18.0-305.220.1.el8_4|Red Hat, Inc.|4.18.0-305.220.1.el8_4.x86_64||
표-rhel7-els-고침|0|rpm|kernel|3.10.0-1160.172.1.el7|Red Hat, Inc.|3.10.0-1160.172.1.el7.x86_64||RHSA-2026:107000
표-rhel7-els-앞|2|rpm|kernel|3.10.0-1160.170.1.el7|Red Hat, Inc.|3.10.0-1160.170.1.el7.x86_64||
표-rhel7-els-rt-고침|0|rpm|kernel-rt|3.10.0-1160.172.1.rt56.1324.el7|Red Hat, Inc.|3.10.0-1160.172.1.rt56.1324.el7.x86_64||RHSA-2026:107001
표-rhel7-els-rt-앞|2|rpm|kernel-rt|3.10.0-1160.170.1.rt56.1322.el7|Red Hat, Inc.|3.10.0-1160.170.1.rt56.1322.el7.x86_64||
표-rhel9.0-e4s-앞|2|rpm|kernel-core|5.14.0-70.180.1.el9_0|Red Hat, Inc.|5.14.0-70.180.1.el9_0.x86_64||지원이 끝난 갈래
표-rhel8.2-aus-앞|2|rpm|kernel-core|4.18.0-193.195.1.el8_2|Red Hat, Inc.|4.18.0-193.195.1.el8_2.x86_64||지원이 끝난 갈래
표-rhel9.7-앞|2|rpm|kernel-core|5.14.0-611.55.1.el9_7|Red Hat, Inc.|5.14.0-611.55.1.el9_7.x86_64||지원이 끝난 갈래
표-rhel10.1-앞|2|rpm|kernel-core|6.12.0-124.56.1.el10_1|Red Hat, Inc.|6.12.0-124.56.1.el10_1.x86_64||지원이 끝난 갈래
표-rhel9.8-70.1|2|rpm|kernel-core|5.14.0-687.70.1.el9_8|Red Hat, Inc.|5.14.0-687.70.1.el9_8.x86_64||번호는 고친 69.2 보다 높지만 고침이 없다
표-rhel9.0-rt-앞|2|rpm|kernel-rt-core|5.14.0-70.180.1.rt21.252.el9_0|Red Hat, Inc.|5.14.0-70.180.1.rt21.252.el9_0.x86_64||지원이 끝난 갈래
표-rhel8.2-rt-앞|2|rpm|kernel-rt-core|4.18.0-193.128.1.rt13.179.el8_2|Red Hat, Inc.|4.18.0-193.128.1.rt13.179.el8_2.x86_64||연장 지원이 없는 부 버전의 실시간 커널
표-rhel8.8-rt-앞|2|rpm|kernel-rt-core|4.18.0-477.27.1.rt7.290.el8_8|Red Hat, Inc.|4.18.0-477.27.1.rt7.290.el8_8.x86_64||고친 실시간 커널이 나오지 않은 부 버전
표-rhel8.0-앞|2|rpm|kernel-core|4.18.0-80.11.2.el8_0|Red Hat, Inc.|4.18.0-80.11.2.el8_0.x86_64||지원이 끝난 부 버전
표-rhel6|0|rpm|kernel|2.6.32-754.70.1.el6|Red Hat, Inc.|2.6.32-754.70.1.el6.x86_64|rhel6 !rhel_vulnerable|Red Hat 이 영향 없음으로 적었다
ROWS
tbl alma alma9-nfs rebuild : <<'ROWS'
표-alma8-고침|0|rpm|kernel-core|4.18.0-553.190.1.el8_10|AlmaLinux|4.18.0-553.190.1.el8_10.x86_64||ALSA-2026:103817
표-alma8-앞|2|rpm|kernel-core|4.18.0-553.189.1.el8_10|AlmaLinux|4.18.0-553.189.1.el8_10.x86_64||
표-alma8-rt-고침|0|rpm|kernel-rt-core|4.18.0-553.190.1.rt7.531.el8_10|AlmaLinux|4.18.0-553.190.1.rt7.531.el8_10.x86_64||ALSA-2026:103838
표-alma8-rt-앞|2|rpm|kernel-rt-core|4.18.0-553.189.1.rt7.530.el8_10|AlmaLinux|4.18.0-553.189.1.rt7.530.el8_10.x86_64||
표-alma9-고침|0|rpm|kernel-core|5.14.0-741.29.1.el9_9|AlmaLinux|5.14.0-741.29.1.el9_9.x86_64||ALSA-2026:105696
표-alma9-앞|2|rpm|kernel-core|5.14.0-741.28.1.el9_9|AlmaLinux|5.14.0-741.28.1.el9_9.x86_64||
표-alma10-고침|0|rpm|kernel-core|6.12.0-264.22.1.el10_3|AlmaLinux|6.12.0-264.22.1.el10_3.x86_64||ALSA-2026:105695
표-alma10-앞|2|rpm|kernel-core|6.12.0-264.21.1.el10_3|AlmaLinux|6.12.0-264.21.1.el10_3.x86_64||
표-alma9.2-rt-앞|2|rpm|kernel-rt-core|5.14.0-284.30.1.rt14.315.el9_2|AlmaLinux|5.14.0-284.30.1.rt14.315.el9_2.x86_64||지원이 끝난 부 버전의 실시간 커널
ROWS
tbl rocky alma9-nfs rebuild : <<'ROWS'
표-rocky8-고침|0|rpm|kernel-core|4.18.0-553.190.1.el8_10|Rocky|4.18.0-553.190.1.el8_10.x86_64||RLSA-2026:103817
표-rocky8-앞|2|rpm|kernel-core|4.18.0-553.189.1.el8_10|Rocky|4.18.0-553.189.1.el8_10.x86_64||
표-rocky8-rt-고침|0|rpm|kernel-rt-core|4.18.0-553.190.1.rt7.531.el8_10|Rocky|4.18.0-553.190.1.rt7.531.el8_10.x86_64||RLSA-2026:103838
표-rocky8-rt-앞|2|rpm|kernel-rt-core|4.18.0-553.189.1.rt7.530.el8_10|Rocky|4.18.0-553.189.1.rt7.530.el8_10.x86_64||
표-rocky8-security-고침|0|rpm|kernel-core|4.18.0-553.189.1.el8_10.0.2|Rocky|4.18.0-553.189.1.el8_10.0.2.x86_64||공지보다 먼저 낸 임시 수정판
표-rocky8-security-앞|2|rpm|kernel-core|4.18.0-553.187.1.el8_10.0.1|Rocky|4.18.0-553.187.1.el8_10.0.1.x86_64||
표-rocky9-고침|0|rpm|kernel-core|5.14.0-741.29.1.el9_9|Rocky Enterprise Software Foundation|5.14.0-741.29.1.el9_9.x86_64||RLSA-2026:105696
표-rocky9-앞|2|rpm|kernel-core|5.14.0-741.28.1.el9_9|Rocky Enterprise Software Foundation|5.14.0-741.28.1.el9_9.x86_64||
표-rocky9-security-고침|0|rpm|kernel-core|5.14.0-741.27.1.el9_9.0.1|Rocky Enterprise Software Foundation|5.14.0-741.27.1.el9_9.0.1.x86_64||공지보다 먼저 낸 임시 수정판
표-rocky9-security-앞|2|rpm|kernel-core|5.14.0-741.26.1.el9_9.0.1|Rocky Enterprise Software Foundation|5.14.0-741.26.1.el9_9.0.1.x86_64||
표-rocky10-고침|0|rpm|kernel-core|6.12.0-264.22.1.el10_3|Rocky Enterprise Software Foundation|6.12.0-264.22.1.el10_3.x86_64||RLSA-2026:105695
표-rocky10-앞|2|rpm|kernel-core|6.12.0-264.21.1.el10_3|Rocky Enterprise Software Foundation|6.12.0-264.21.1.el10_3.x86_64||
표-rocky10-security-고침|0|rpm|kernel-core|6.12.0-264.20.1.el10_3.0.2|Rocky Enterprise Software Foundation|6.12.0-264.20.1.el10_3.0.2.x86_64||공지보다 먼저 낸 임시 수정판
표-rocky10-security-앞|2|rpm|kernel-core|6.12.0-264.20.1.el10_3.0.1|Rocky Enterprise Software Foundation|6.12.0-264.20.1.el10_3.0.1.x86_64||
표-rocky9.0-rt-앞|2|rpm|kernel-rt-core|5.14.0-70.30.1.rt21.102.el9|Rocky Enterprise Software Foundation|5.14.0-70.30.1.rt21.102.el9.x86_64||지원이 끝난 부 버전의 실시간 커널 — 꼬리에 부 버전이 없다
표-rocky9-security-28|0|rpm|kernel-core|5.14.0-741.28.1.el9_9.0.1|Rocky Enterprise Software Foundation|5.14.0-741.28.1.el9_9.0.1.x86_64||같은 숫자의 정규 741.28.1.el9_9 는 영향 버전이다
표-rocky10-security-21|0|rpm|kernel-core|6.12.0-264.21.1.el10_3.0.1|Rocky Enterprise Software Foundation|6.12.0-264.21.1.el10_3.0.1.x86_64||같은 숫자의 정규 264.21.1.el10_3 은 영향 버전이다
ROWS
tbl oracle alma9-nfs rebuild : <<'ROWS'
표-ol8-rhck-고침|0|rpm|kernel-core|4.18.0-553.190.1.el8_10|Oracle America|4.18.0-553.190.1.el8_10.x86_64||ELSA-2026-103817
표-ol8-rhck-앞|2|rpm|kernel-core|4.18.0-553.189.1.el8_10|Oracle America|4.18.0-553.189.1.el8_10.x86_64||
표-ol9-rhck-고침|0|rpm|kernel-core|5.14.0-741.29.1.el9_9|Oracle America|5.14.0-741.29.1.el9_9.x86_64||ELSA-2026-105696
표-ol9-rhck-앞|2|rpm|kernel-core|5.14.0-741.28.1.el9_9|Oracle America|5.14.0-741.28.1.el9_9.x86_64||
표-ol9-modrhck-고침|0|rpm|kernel-core|5.14.0-741.29.1.0.1.el9_9|Oracle America|5.14.0-741.29.1.0.1.el9_9.x86_64||ELBA-2026-105696-1
표-ol9-modrhck-앞|2|rpm|kernel-core|5.14.0-741.28.1.0.1.el9_9|Oracle America|5.14.0-741.28.1.0.1.el9_9.x86_64||
표-ol10-rhck-고침|0|rpm|kernel-core|6.12.0-264.22.1.el10_3|Oracle America|6.12.0-264.22.1.el10_3.x86_64||ELSA-2026-105695
표-ol10-rhck-앞|2|rpm|kernel-core|6.12.0-264.21.1.el10_3|Oracle America|6.12.0-264.21.1.el10_3.x86_64||
표-ol7-uek6-고침|0|rpm|kernel-uek|5.4.17-2136.361.4.5.el7uek|Oracle America|5.4.17-2136.361.4.5.el7uek.x86_64||ELSA-2026-500699
표-ol7-uek6-앞|2|rpm|kernel-uek|5.4.17-2136.361.4.4.el7uek|Oracle America|5.4.17-2136.361.4.4.el7uek.x86_64||
표-ol8-uek6-고침|0|rpm|kernel-uek|5.4.17-2136.361.4.5.el8uek|Oracle America|5.4.17-2136.361.4.5.el8uek.x86_64||ELSA-2026-500699
표-ol8-uek6-앞|2|rpm|kernel-uek|5.4.17-2136.361.4.4.el8uek|Oracle America|5.4.17-2136.361.4.4.el8uek.x86_64||
표-ol8-uek7-고침|0|rpm|kernel-uek-core|5.15.0-326.224.5.3.el8uek|Oracle America|5.15.0-326.224.5.3.el8uek.x86_64||ELSA-2026-500698
표-ol8-uek7-앞|2|rpm|kernel-uek-core|5.15.0-326.224.5.2.el8uek|Oracle America|5.15.0-326.224.5.2.el8uek.x86_64||
표-ol9-uek7-고침|0|rpm|kernel-uek-core|5.15.0-326.224.5.3.el9uek|Oracle America|5.15.0-326.224.5.3.el9uek.x86_64||ELSA-2026-500698
표-ol9-uek7-앞|2|rpm|kernel-uek-core|5.15.0-326.224.5.2.el9uek|Oracle America|5.15.0-326.224.5.2.el9uek.x86_64||
표-ol9-uek8-고침|0|rpm|kernel-uek-core|6.12.0-208.112.5.4.el9uek|Oracle America|6.12.0-208.112.5.4.el9uek.x86_64||ELSA-2026-500697
표-ol9-uek8-앞|2|rpm|kernel-uek-core|6.12.0-208.112.5.3.el9uek|Oracle America|6.12.0-208.112.5.3.el9uek.x86_64||
표-ol10-uek8-고침|0|rpm|kernel-uek-core|6.12.0-208.112.5.4.el10uek|Oracle America|6.12.0-208.112.5.4.el10uek.x86_64||ELSA-2026-500697
표-ol10-uek8-앞|2|rpm|kernel-uek-core|6.12.0-208.112.5.3.el10uek|Oracle America|6.12.0-208.112.5.3.el10uek.x86_64||
표-ol8.0-앞|2|rpm|kernel-core|4.18.0-80.11.2.el8_0|Oracle America|4.18.0-80.11.2.el8_0.x86_64||지원이 끝난 부 버전
ROWS
tbl amazon alma9-nfs amazon : <<'ROWS'
표-al2023-6.1-고침|0|rpm|kernel|1:6.1.190-237.446.amzn2023|Amazon Linux|6.1.190-237.446.amzn2023.x86_64||ALAS2023-2026-3540
표-al2023-6.1-앞|2|rpm|kernel|1:6.1.190-237.442.amzn2023|Amazon Linux|6.1.190-237.442.amzn2023.x86_64||
표-al2023-6.12-고침|0|rpm|kernel6.12|1:6.12.115-140.213.amzn2023|Amazon Linux|6.12.115-140.213.amzn2023.x86_64||ALAS2023-2026-3539
표-al2023-6.12-앞|2|rpm|kernel6.12|1:6.12.115-140.210.amzn2023|Amazon Linux|6.12.115-140.210.amzn2023.x86_64||
표-al2023-6.18-고침|0|rpm|kernel6.18|1:6.18.62-127.179.amzn2023|Amazon Linux|6.18.62-127.179.amzn2023.x86_64||ALAS2023-2026-3538
표-al2023-6.18-앞|2|rpm|kernel6.18|1:6.18.56-126.188.amzn2023|Amazon Linux|6.18.56-126.188.amzn2023.x86_64||
표-al2-4.14-고침|0|rpm|kernel|4.14.355-287.771.amzn2|Amazon Linux|4.14.355-287.771.amzn2.x86_64||ALAS2-2026-4166
표-al2-4.14-앞|2|rpm|kernel|4.14.355-287.769.amzn2|Amazon Linux|4.14.355-287.769.amzn2.x86_64||
표-al2-5.4-고침|0|rpm|kernel|5.4.302-229.521.amzn2|Amazon Linux|5.4.302-229.521.amzn2.x86_64||ALAS2KERNEL-5.4-2026-139
표-al2-5.4-앞|2|rpm|kernel|5.4.302-229.517.amzn2|Amazon Linux|5.4.302-229.517.amzn2.x86_64||
표-al2-5.10-고침|0|rpm|kernel|5.10.273-275.1137.amzn2|Amazon Linux|5.10.273-275.1137.amzn2.x86_64||ALAS2KERNEL-5.10-2026-140
표-al2-5.10-앞|2|rpm|kernel|5.10.273-275.1133.amzn2|Amazon Linux|5.10.273-275.1133.amzn2.x86_64||
표-al2-5.15-고침|0|rpm|kernel|5.15.224-160.267.amzn2|Amazon Linux|5.15.224-160.267.amzn2.x86_64||ALAS2KERNEL-5.15-2026-123
표-al2-5.15-앞|2|rpm|kernel|5.15.224-160.263.amzn2|Amazon Linux|5.15.224-160.263.amzn2.x86_64||
표-al2023-6.1-epoch없음|2|rpm|kernel|6.1.141-165.249.amzn2023|Amazon Linux|6.1.141-165.249.amzn2023.x86_64||epoch 가 붙기 전의 마지막 버전
표-al2023-6.12-epoch없음|2|rpm|kernel6.12|6.12.35-55.103.amzn2023|Amazon Linux|6.12.35-55.103.amzn2023.x86_64||epoch 가 붙기 전의 마지막 버전
ROWS
tbl suse alma9-nfs suse "$SUSE_NFS" <<'ROWS'
표-sles15sp7-default-고침|0|suse|kernel-default|6.4.0-150700.53.97.1|SUSE LLC <https://www.suse.com/>|6.4.0-150700.53.97-default||SUSE-SU-2026:5762-1
표-sles15sp7-default-앞|2|suse|kernel-default|6.4.0-150700.53.90.1|SUSE LLC <https://www.suse.com/>|6.4.0-150700.53.90-default||
표-sles15sp7-rt-고침|0|suse|kernel-rt|6.4.0-150700.7.89.1|SUSE LLC <https://www.suse.com/>|6.4.0-150700.7.89-rt||SUSE-SU-2026:5707-1
표-sles15sp7-rt-앞|2|suse|kernel-rt|6.4.0-150700.7.84.1|SUSE LLC <https://www.suse.com/>|6.4.0-150700.7.84-rt||
표-sles15sp6-ltss-default-고침|0|suse|kernel-default|6.4.0-150600.23.149.1|SUSE LLC <https://www.suse.com/>|6.4.0-150600.23.149-default||SUSE-SU-2026:5704-1
표-sles15sp6-ltss-default-앞|2|suse|kernel-default|6.4.0-150600.23.146.1|SUSE LLC <https://www.suse.com/>|6.4.0-150600.23.146-default||
표-sles15sp5-ltss-default-고침|0|suse|kernel-default|5.14.21-150500.55.203.2|SUSE LLC <https://www.suse.com/>|5.14.21-150500.55.203-default||SUSE-SU-2026:5706-1
표-sles15sp5-ltss-default-앞|2|suse|kernel-default|5.14.21-150500.55.198.1|SUSE LLC <https://www.suse.com/>|5.14.21-150500.55.198-default||
표-slemicro5.5-rt-고침|0|suse|kernel-rt|5.14.21-150500.13.175.1|SUSE LLC <https://www.suse.com/>|5.14.21-150500.13.175-rt||SUSE-SU-2026:5709-1
표-slemicro5.5-rt-앞|2|suse|kernel-rt|5.14.21-150500.13.170.1|SUSE LLC <https://www.suse.com/>|5.14.21-150500.13.170-rt||
표-sles15sp4-ltss-default-고침|0|suse|kernel-default|5.14.21-150400.24.252.1|SUSE LLC <https://www.suse.com/>|5.14.21-150400.24.252-default||SUSE-SU-2026:5755-1
표-sles15sp4-ltss-default-앞|2|suse|kernel-default|5.14.21-150400.24.249.1|SUSE LLC <https://www.suse.com/>|5.14.21-150400.24.249-default||
표-slemicro5.4-rt-고침|0|suse|kernel-rt|5.14.21-150400.15.198.2|SUSE LLC <https://www.suse.com/>|5.14.21-150400.15.198-rt||SUSE-SU-2026:5705-1
표-slemicro5.4-rt-앞|2|suse|kernel-rt|5.14.21-150400.15.195.1|SUSE LLC <https://www.suse.com/>|5.14.21-150400.15.195-rt||
표-sles12sp5-ltss-default-고침|0|suse|kernel-default|4.12.14-122.344.1|SUSE LLC <https://www.suse.com/>|4.12.14-122.344-default||SUSE-SU-2026:5757-1
표-sles12sp5-ltss-default-앞|2|suse|kernel-default|4.12.14-122.339.1|SUSE LLC <https://www.suse.com/>|4.12.14-122.339-default||
표-sles16.0-고침|0|suse|kernel-default|6.12.0-160000.42.1|SUSE LLC <https://www.suse.com/>|6.12.0-160000.42-default||SUSE-SU-2026:25295-1
표-sles16.0-앞|2|suse|kernel-default|6.12.0-160000.41.1|SUSE LLC <https://www.suse.com/>|6.12.0-160000.41-default||
표-slmicro6.2-rt-고침|0|suse|kernel-rt|6.12.0-160000.42.1|SUSE LLC <https://www.suse.com/>|6.12.0-160000.42-rt||SUSE-SU-2026:24978-1
표-slmicro6.2-rt-앞|2|suse|kernel-rt|6.12.0-160000.41.1|SUSE LLC <https://www.suse.com/>|6.12.0-160000.41-rt||
표-leap16.0-azure-고침|0|suse|kernel-azure|6.12.0-160000.42.1|SUSE LLC <https://www.suse.com/>|6.12.0-160000.42-azure||openSUSE-Leap-16.0-2241
표-leap16.0-azure-앞|2|suse|kernel-azure|6.12.0-160000.41.1|SUSE LLC <https://www.suse.com/>|6.12.0-160000.41-azure||
표-sles16.1-고침|0|suse|kernel-default|6.12.0-160100.10.1|SUSE LLC <https://www.suse.com/>|6.12.0-160100.10-default||SUSE-SU-2026:25773-1
표-sles16.1-앞|2|suse|kernel-default|6.12.0-160100.9.1|SUSE LLC <https://www.suse.com/>|6.12.0-160100.9-default||
표-leap16.1-azure-고침|0|suse|kernel-azure|6.12.0-160100.10.1|SUSE LLC <https://www.suse.com/>|6.12.0-160100.10-azure||openSUSE-Leap-16.1-235
표-leap16.1-azure-앞|2|suse|kernel-azure|6.12.0-160100.9.1|SUSE LLC <https://www.suse.com/>|6.12.0-160100.9-azure||
표-sles16.1-nvidia64kb-고침|0|suse|kernel-nvidia64kb|6.12.0-160100.9.1|SUSE LLC <https://www.suse.com/>|6.12.0-160100.9-nvidia64kb||SUSE-SU-2026:25755-1 · openSUSE-Leap-16.1-267
표-sles16.1-nvidia64kb-앞|2|suse|kernel-nvidia64kb|6.12.0-160100.8.1|SUSE LLC <https://www.suse.com/>|6.12.0-160100.8-nvidia64kb||
표-slmicro6.0-6.1-default-고침|0|suse|kernel-default|6.4.0-159998.58.1|SUSE LLC <https://www.suse.com/>|6.4.0-159998.58-default||SUSE-SU-2026:25093-1 · SUSE-SU-2026:24996-1
표-slmicro6.0-6.1-default-앞|2|suse|kernel-default|6.4.0-159998.56.1|SUSE LLC <https://www.suse.com/>|6.4.0-159998.56-default||
표-slmicro6.0-6.1-rt-고침|0|suse|kernel-rt|6.4.0-159998.57.1|SUSE LLC <https://www.suse.com/>|6.4.0-159998.57-rt||SUSE-SU-2026:25094-1 · SUSE-SU-2026:24997-1
표-slmicro6.0-6.1-rt-앞|2|suse|kernel-rt|6.4.0-159998.55.1|SUSE LLC <https://www.suse.com/>|6.4.0-159998.55-rt||
표-leap15.6-앞|2|suse|kernel-default|6.4.0-150600.23.103.1|SUSE LLC <https://www.suse.com/>|6.4.0-150600.23.103-default||지원이 끝난 갈래
표-slemicro5.3-앞|2|suse|kernel-default|5.14.21-150400.24.246.1|SUSE LLC <https://www.suse.com/>|5.14.21-150400.24.246-default||고친 커널이 나오지 않은 제품
표-sles15sp3-ltss-앞|2|suse|kernel-default|5.3.18-150300.59.229.3|SUSE LLC <https://www.suse.com/>|5.3.18-150300.59.229-default||고친 버전이 없는 갈래
표-sles15sp2-ltss-앞|2|suse|kernel-default|5.3.18-150200.24.245.1|SUSE LLC <https://www.suse.com/>|5.3.18-150200.24.245-default||고친 버전이 없는 갈래
표-sles15sp1-ltss-앞|2|suse|kernel-default|4.12.14-150100.197.168.1|SUSE LLC <https://www.suse.com/>|4.12.14-150100.197.168-default||고친 버전이 없는 갈래
표-sles15sp7-첫버전|2|suse|kernel-default|6.4.0-150700.51.1|SUSE LLC <https://www.suse.com/>|6.4.0-150700.51-default||번호가 한 칸 짧은 첫 버전
표-sles15sp7-azure-첫버전|2|suse|kernel-azure|6.4.0-150700.18.9|SUSE LLC <https://www.suse.com/>|6.4.0-150700.18-azure||번호가 한 칸 짧은 첫 버전
표-sles12sp5-첫버전|2|suse|kernel-default|4.12.14-120.1|SUSE LLC <https://www.suse.com/>|4.12.14-120-default||번호가 한 칸 짧은 첫 버전
표-slmicro6.0-첫버전|2|suse|kernel-default|6.4.0-17.1|SUSE LLC <https://www.suse.com/>|6.4.0-17-default||서비스 팩 숫자가 없던 때의 번호
표-sles15sp6-azure|6|suse|kernel-azure|6.4.0-150600.8.58.1|SUSE LLC <https://www.suse.com/>|6.4.0-150600.8.58-azure|suse_kernel !run_suse_vulnerable !run_suse_fixed !run_linked|SUSE 의 표에 없는 갈래
표-sles12sp5-rt|6|suse|kernel-rt|4.12.14-10.203.1|SUSE LLC <https://www.suse.com/>|4.12.14-10.203-rt|suse_kernel !run_suse_vulnerable !run_suse_fixed !run_linked|SUSE 의 표에 없는 갈래
표-sles15sp7-ptf|6|suse|kernel-default|6.4.0-150700.53.90.1.PTF.1234567|SUSE LLC <https://www.suse.com/>|6.4.0-150700.53.90.1.PTF.1234567-default|suse_kernel !run_suse_vulnerable !run_suse_fixed !run_linked|지원 요청으로 받은 개별 커널 — 번호로 가르지 못한다
ROWS
echo "── S. 화면 · 결과 ──"
if [ "$JUDGE" = 1 ]; then
    # 찾은 줄 **바로 아래 줄**이 그 문구다(코어 1.13.0 의 `label`).
    screen_under() { # 경우 · 찾은 줄에 든 글 · 바로 아래 줄에 든 글
        awk -v a="$2" -v b="$3" 'hit && index($0, b) { ok = 1 } { hit = index($0, a) > 0 } END { exit !ok }' \
            "$OUT/cases/$1/screen.txt" 2>/dev/null && echo 1 || echo 0
    }
    # 영향 판 줄은 판정식이 서는 줄이라 그 커널로 돈다 — 문구 머리가 '지금 도는' 이다(고친 판 · 공지 없음 줄은 빌드가 다를 때
    # 틀린 말이 되어 그대로 둔다).
    s1d=$(screen_under 가-TD2 "$TP" '지금 도는 Debian 커널 — CVE-2026-99362 의 영향 버전이고 Debian 의 고친 버전(6.1.192-3 · 6.12.117-1 · 7.3.3-1')
    s1f=$(screen_under F2 'kernel-core' '지금 도는 커널 — CVE-2026-99362 의 영향 버전이고 상류의 고친 버전(6.12.117 · 6.18.61 · 7.3.2 등)이 아닙니다')
    s1u=$(screen_under U4 'linux-image-6.14.0-37-generic' '지금 도는 Ubuntu 커널(5.19 · 6.2 · 6.5 · 6.11 · 6.14 · 6.17) — 지원이 끝나 CVE-2026-99362 를 고치지 않습니다')
    s1v=$(screen_under 표-u26.04-앞 'linux-image-7.0.0-44-generic' '지금 도는 Ubuntu 커널 — CVE-2026-99362 의 영향 버전이고 이 커널 갈래의 고친 버전보다 낮습니다')
    s1r=$(screen_under R3 'kernel-core' '지금 도는 RHEL 커널 — CVE-2026-99362 의 영향 버전이고 Red Hat 의 고친 버전보다 낮습니다')
    s1c=$(screen_under R1 'kernel-core' '지금 도는 AlmaLinux · Rocky Linux · Oracle Linux 커널 — CVE-2026-99362 의 영향 버전이고 고친 버전보다 낮습니다')
    s1m=$(screen_under L2 'kernel' '지금 도는 Amazon Linux 커널 — CVE-2026-99362 의 영향 버전이고 이 갈래의 고친 버전보다 낮습니다')
    s1s=$(screen_under L5 '6.4.0-150700.53.78-default' '지금 도는 SUSE 커널 — CVE-2026-99362 의 영향 버전이고 SUSE 의 고친 버전보다 낮거나 고치지 않는 갈래(15 SP1 ~ SP3)입니다')
    s1a=$(screen_under A2 '6.12.116-0-lts' '지금 도는 Alpine 커널 — CVE-2026-99362 의 영향 버전이고 상류의 고친 버전(6.12.117 · 6.18.61 · 7.3.2 등)이 아닙니다')
    check "S1 2 칸의 감지 줄 아래 '지금 도는' 영향 판 문구" "$([ "$s1d$s1f$s1u$s1v$s1r$s1c$s1m$s1s$s1a" = 111111111 ] && echo 1 || echo 0)" \
        "Debian 가-TD2 $s1d · 상류 F2 $s1f · Ubuntu 지원 끝 U4 $s1u · Ubuntu 표-u26.04-앞 $s1v · RHEL R3 $s1r · AlmaLinux R1 $s1c · Amazon L2 $s1m · SUSE L5 $s1s · Alpine A2 $s1a"
    W1='지금 도는 커널은 배포판이 CVE-2026-99362 를 고친 커널을 아직 내지 않았거나, 그 고친 버전을 이 룰이 알지 못하는 갈래입니다'
    W2='이 룰이 지금 도는 커널(uname -r)을 깔린 커널 패키지와 잇지 못했습니다'
    W3='지금 도는 커널의 패키지가 이 룰이 가르지 못하는 커널 패키지입니다'
    W4='지금 도는 커널이 같은 이름으로 깔린 커널 패키지의 버전으로 지어진 것이 아닙니다'
    # 잇지 못함 줄만 서는 칸(SUSE · WSL · 직접 지은 커널)에도 완화 할 일이 화면에 남는다 — 모르는 갈래 줄(W1)이 서지 않는 칸이다.
    W2T='그 전에는 tcp/2049 를 믿는 기계에만 열어 두십시오'
    s2=""
    for c in D12 표-u24.04-raspi U8 C1 F4 D9a; do json_has "$c" "$W1" || s2="$s2 모르는갈래:$c"; done
    for c in D7 K2 L6 L7 L8 가-D2 가-A1; do
        { json_has "$c" "$W2" && json_has "$c" "$W2T" && ! json_has "$c" "$W1"; } || s2="$s2 잇지못함:$c"
    done
    # 이은 칸에는 잇지 못함 까닭이 붙지 않는다(이음 셋에서 이름이 빠지면 이은 기계에 틀린 지시가 붙는다).
    for c in D12 D9a 표-u24.04-raspi C1 L3a L3b B1 B3 B4; do json_has "$c" "$W2" && s2="$s2 잇지못함이붙음:$c"; done
    for c in L3a L3b; do json_has "$c" "$W3" || s2="$s2 가르지못함:$c"; done
    for c in B1 B3 B4 가-TD1 가-TU2; do json_has "$c" "$W4" || s2="$s2 빌드:$c"; done
    check "S2 확인 필요 까닭 넷(결과 파일)" "$([ -z "$s2" ] && echo 1 || echo 0)" \
        "모르는 갈래 D12 · 표-u24.04-raspi · U8 · C1 · F4 · D9a / 잇지 못함 D7 · K2 · L6 · L7 · L8 · 가-D2 · 가-A1(완화 문장까지) / 잇지 못함이 없음 D12 · D9a · 표-u24.04-raspi · C1 · L3a · L3b · B1 · B3 · B4 / 가르지 못함 L3a · L3b / 이은 판으로 돌지 않음 B1 · B3 · B4 · 가-TD1 · 가-TU2${s2:+ — 어긋난 곳:$s2}"
    # 대상이 있는 0 칸에는 '대상 없음' 안내가 나오지 않는다(화면이 있어야 잰다 — 없으면 실패).
    s3=1; s3n=""
    for c in 가-D6 가-R2 D1 D5 U2 F1 A1 표-sles15sp7-default-고침; do
        if [ ! -s "$OUT/cases/$c/screen.txt" ] || grep -qF -- "$NONE_MSG" "$OUT/cases/$c/screen.txt"; then s3=0; s3n="$s3n $c"; fi
    done
    check "S3 대상이 있는 0 칸에 '대상 없음' 안내 없음" "$s3" "가-D6 · 가-R2 · D1 · D5 · U2 · F1 · A1 · 표-sles15sp7-default-고침${s3n:+ — 어긋남:$s3n}"

    # V1 — 자리 채우기 칸을 두 길로: 같은 컨테이너의 collect 에 호스트 커널(위 P 의 값 그대로)을 주입한 evaluate 가 scan 과
    # 종료 코드 · 감지 id 가 같아야 한다. TD 는 호스트 build 를, TU 는 호스트 signature 를 견주는 대조를 탄다.
    v1_bad=""; v1_n=0
    for c in TD1 TD2 TU1 TU2 TU3 TU4 TU5 TU6; do
        n="가-$c"; d="$OUT/cases/$n"
        if [ "$(cat "$d/crc" 2>/dev/null)" = 0 ]; then
            inject "$W/res/$n/collect.json" "$d/v1" "$KREL|$KVER|$KNOARCH|$KSIG"
        else
            mkdir -p "$d/v1"; echo 98 >"$d/v1/rc"
        fi
        ra=$(cat "$d/rc" 2>/dev/null || echo 99); rb=$(cat "$d/v1/rc" 2>/dev/null || echo 99)
        ia=$(rule_ids "$d/scan.json"); ib=$(rule_ids "$d/v1/s.json")
        v1_n=$((v1_n + 1))
        if [ "$ra" != "$rb" ] || [ "$ia" != "$ib" ] || [ -z "$ia" ] || [ "$ra" = 98 ] || [ "$ra" = 99 ]; then
            v1_bad="$v1_bad $c(scan $ra [$ia] · 주입 $rb [$ib])"
        fi
        printf '%s\tscan %s\t주입 %s\t%s\n' "$c" "$ra" "$rb" "$ia" >>"$OUT/v1.tsv"
    done
    check "V1 자리 채우기 칸 — 주입 길이 scan 과 같다" "$([ -z "$v1_bad" ] && [ "$v1_n" = 8 ] && echo 1 || echo 0)" \
        "가-TD1 · 가-TD2 · 가-TU1 ~ 가-TU6 ${v1_n}칸 · 종료 코드 · 감지 id 가 같음 · 호스트 build ${KVER} · signature ${KSIG:-(없음)}${v1_bad:+ — 어긋남:$v1_bad}"
else
    skip "S1 2 칸의 감지 줄 아래 '지금 도는' 영향 판 문구" "S2 확인 필요 까닭 넷(결과 파일)" \
        "S3 대상이 있는 0 칸에 '대상 없음' 안내 없음" "V1 자리 채우기 칸 — 주입 길이 scan 과 같다"
fi

# 전제 칸 P1 · P-b ~ P-d 도 엔진 판에 따라 건너뛴다(P-a 는 위에서).
[ "$JUDGE" = 1 ] || skip "P1 Debian 13 의 깐 커널이 고친 판 이상" "P-b 호스트 build 에 Debian · Alpine 표지가 없다" \
    "P-c 호스트 release 가 숫자로 시작한다" "P-d 호스트 signature 에 자리 채우기 판이 없다"

verdict
