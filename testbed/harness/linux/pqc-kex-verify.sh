#!/bin/bash
# rc 묶음: pqc-kex
# 룰: pqc-kex-check-linux — 묶어 낸 출시(ci/batch.sh)가 바뀐 룰의 필수 점검 ① 로 이 하네스를 찾는다(--bin · --plugins · --out)
# 이미지: debian:12 debian:13 ubuntu:24.04 rockylinux:9 almalinux:10 amazonlinux:2023 alpine:3.22
# 하네스 표: WSL · docker(이미지를 지을 때만 망 · 경우마다 네트워크 없는 컨테이너) | 양자 내성(PQC) 키 교환 점검의 판정 — 깐 그대로의 배포판 7 은 그 안에서 nginx 에 PQC 그룹만 제시한 연결과 sshd -T 로 잰 정답과 견주고, 시스템 암호 정책 · sshd 설정 · 라이브러리 판 갈래는 자리 채우기로
# 양자 내성 암호(PQC) 키 교환 점검 룰(pqc-kex-check-linux)을 배포판 컨테이너에서 잰다.
#
# 호스트(WSL)에서, 저장소 루트:
#
#   bash testbed/harness/linux/pqc-kex-verify.sh --bin <remedy> --plugins <pqc-kex-check-linux 가 든 폴더> [--out <결과 폴더>]
#
# `--bin` 은 **musl 정적** remedy 다(Alpine 에서도 돈다 — 개발 빌드는 `musl-dev-build.sh`). 처음 한 번은 배포판 저장소에
# 닿아야 한다 — openssl · openssh-server · nginx 를 깐 이미지를 지어 두고(`remedy-harness/pqc:*`), 다음부터는 그 이미지를 쓴다.
#
# # 무해한가
#
# **실검체는 없다.** 이미지는 배포판 저장소의 패키지를 그대로 깐 것이다. 그 밖의 경우는 **자리 채우기**다 — 패키지 기록의
# 판 줄 · 이름 줄만 바꾸거나, 설정 파일 한 줄을 쓰거나, 한쪽 서버 패키지를 지운다. 경우마다 네트워크 없는 일회용
# 컨테이너에서 remedy 가 읽기만 한다. 정답을 재는 `fixtures/pqc-kex/truth.sh` 는 루프백에 TLS 서버 하나를 잠깐 띄운다.
#
# # 무엇을 재나
#
#   A  깐 그대로 7 — Debian 12 · 13 · Ubuntu 24.04 · Rocky 9 · AlmaLinux 10 · Amazon Linux 2023 · Alpine 3.22 에 nginx 와
#      openssh-server 를 깐 기계. 기대 종료 코드는 그 컨테이너에서 잰 정답이다(nginx 에 X25519MLKEM768 하나만 제시해 붙지
#      못하거나 sshd -T 의 키 교환에 mlkem · sntrup 이 없으면 2 · 둘 다 되면 0) — 배포판이 판 · 정책을 고쳐도 칸이 뒤집히지
#      않는다. 정답을 재지 못한 칸(서버가 뜨지 않음)은 실패로 센다
#   T  TLS 만 8 — Rocky 9 깐 그대로(정답) · 정책을 FUTURE 로 6 · 정책 파일을 ML-KEM 이 든 보통 파일로 0(정답도 pq) ·
#      ML-KEM 없는 보통 파일로 2 · OpenSSL 라이브러리 기록이 없다 6 · 옛 libssl1.1 이 함께 깔렸다 0 · Alpine 의 libssl3 3.3.7
#      2 · 서버 없는 debian:12 0
#   S  SSH 만 10 — Rocky 9 깐 그대로(정답) · Rocky 9 에 PQC 가 든 목록 줄을 더해 6 · PQC 없는 목록 줄 2(정답도 nopq) · `+`
#      줄 0(정답도 pq) · `-` 로 PQC 를 빼는 줄 6 · PQC 가 든 줄과 없는 줄 6 · 8.8 2 · 판을 읽지 못함 6 · AlmaLinux 10 깐
#      그대로(정답) · 주석 줄 0
#   R  화면 8 — 미적용 줄의 '양자 내성 키 교환 미적용' 문구 · 확인 필요 까닭(정책 · 줄이 함께 · 빼는 줄 · 라이브러리 없음) ·
#      미해소 경고 0 · 0 칸에는 미적용 문구가 서지 않는다 · 판정 낱말(`terms: adoption` · 코어 1.32.0) — 2 칸의 결과 줄과
#      판정 칸(미적용 N건) · 0 칸의 결과 줄 · 6 칸의 결과 줄 · 어느 칸의 화면에도 '취약' 이 없다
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

RULE=pqc-kex-check-linux
HERE=$(cd "$(dirname "$0")" && pwd)
[ -n "$BIN" ] && [ -x "$BIN" ] || { echo "--bin <remedy 실행 파일 · musl 정적> 이 필요하다" >&2; exit 2; }
[ -f "$PLUGINS/$RULE/plugin.yaml" ] || { echo "--plugins 에 $RULE 이 없다: $PLUGINS" >&2; exit 2; }
[ -f "$HERE/fixtures/pqc-kex/truth.sh" ] || { echo "정답 스크립트가 없다: $HERE/fixtures/pqc-kex/truth.sh" >&2; exit 2; }
command -v docker >/dev/null || { echo "docker 가 없다" >&2; exit 2; }
for base in debian:12 debian:13 ubuntu:24.04 rockylinux:9 almalinux:10 amazonlinux:2023 alpine:3.22; do
    docker image inspect "$base" >/dev/null 2>&1 || { echo "$base 이미지가 없다 — docker pull $base" >&2; exit 2; }
done
[ -n "$OUT" ] || OUT="$(pwd)/testbed/harness/results/pqc-kex-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
: >"$OUT/checks.tsv"

check() { # 이름 · 1|0 · 메모
    if [ "$2" = 1 ]; then printf '  OK   %-58s %s\n' "$1" "$3"
    else printf '  실패 %-58s %s\n' "$1" "$3"; fi
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$OUT/checks.tsv"
}

# ── 이미지 — 배포판의 openssl · openssh-server · nginx 를 깐다(망이 필요한 것은 여기뿐) ─────────────────────
IMG=remedy-harness/pqc
prepare() { # 꼬리표 · 바탕 이미지 · 설치 명령
    local tag=$1 base=$2 install=$3 name
    docker image inspect "$IMG:$tag" >/dev/null 2>&1 && return 0
    name="remedy-pqc-prep-$tag"
    docker rm -f "$name" >/dev/null 2>&1
    docker run --name "$name" "$base" sh -c "$install" >"$OUT/prepare-$tag.log" 2>&1 \
        && docker commit "$name" "$IMG:$tag" >/dev/null
    local rc=$?
    docker rm -f "$name" >/dev/null 2>&1
    return $rc
}
DEB='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssl openssh-server nginx >/dev/null && dpkg-query -W openssh-server nginx'
echo "── 이미지 ──"
prepare debian12 debian:12 "$DEB" || { echo "debian12 이미지를 짓지 못했다" >&2; exit 9; }
prepare debian13 debian:13 "$DEB" || { echo "debian13 이미지를 짓지 못했다" >&2; exit 9; }
prepare ubuntu2404 ubuntu:24.04 "$DEB" || { echo "ubuntu2404 이미지를 짓지 못했다" >&2; exit 9; }
prepare rocky9 rockylinux:9 'dnf -y -q install openssl openssh-server nginx crypto-policies-scripts >/dev/null && rpm -q openssh-server nginx' \
    || { echo "rocky9 이미지를 짓지 못했다" >&2; exit 9; }
prepare alma10 almalinux:10 'dnf -y -q install openssl openssh-server nginx >/dev/null && rpm -q openssh-server nginx' \
    || { echo "alma10 이미지를 짓지 못했다" >&2; exit 9; }
prepare al2023 amazonlinux:2023 'dnf -y -q --releasever=latest install openssl openssh-server nginx >/dev/null && rpm -q openssh-server nginx' \
    || { echo "al2023 이미지를 짓지 못했다" >&2; exit 9; }
prepare alpine322 alpine:3.22 'apk add --no-cache -q openssl openssh-server nginx && apk info -v openssh-server nginx' \
    || { echo "alpine322 이미지를 짓지 못했다" >&2; exit 9; }

# ── 경우 — 네트워크 없는 일회용 컨테이너 ───────────────────────────────────────────────────────
W=$(mktemp -d /tmp/remedy-pqc-verify.XXXXXX)
cleanup() { # 컨테이너가 root 로 쓴 결과는 컨테이너로 지운다
    docker run --rm -v "$W:/w" alpine:3.22 rm -rf /w/b /w/res >/dev/null 2>&1
    rm -rf "$W"
}
trap cleanup EXIT
mkdir -p "$W/b/plugins" "$W/res"
cp "$BIN" "$W/b/remedy"
cp "$HERE/fixtures/pqc-kex/truth.sh" "$W/b/truth.sh"
cp -r "$PLUGINS/$RULE" "$W/b/plugins/"

# 정답에서 기대 종료 코드 — 잰 쪽 가운데 하나라도 nopq 면 2 · 잰 쪽이 모두 pq(또는 그 서버 없음)면 0 · 재지 못했으면 97.
want_from_truth() {
    case "$1" in
        *broken*|"") echo 97 ;;
        *nopq*) echo 2 ;;
        *) echo 0 ;;
    esac
}

: >"$OUT/cases.tsv"
run_case() { # 이름 · 이미지 꼬리표 또는 바탕 이미지 · 기대 종료 코드(truth 면 정답) · 준비 셸 · 메모
    local name=$1 image=$2 want=$3 setup=$4 note=$5 d="$W/res/$1"
    case "$image" in */*|*:*) ;; *) image="$IMG:$image" ;; esac
    mkdir -p "$d"
    docker run --rm --pull=never --network none -v "$W/b:/b:ro" -v "$d:/o" "$image" sh -c \
        "{ $setup
         } || { echo 97 >/o/rc; chmod -R a+rX /o; exit 0; }
         REMEDY_LANG=ko LANG=C.UTF-8 /b/remedy scan --plugin /b/plugins/$RULE/plugin.yaml \
             --out-dir /o/out >/o/screen.txt 2>&1; echo \$? >/o/rc
         sh /b/truth.sh >/o/truth 2>/dev/null; chmod -R a+rX /o" </dev/null >"$d/setup.log" 2>&1
    local rc truth
    rc=$(cat "$d/rc" 2>/dev/null || echo 99)
    truth=$(cat "$d/truth" 2>/dev/null)
    [ "$want" = truth ] && want=$(want_from_truth "$truth")
    printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$want" "$rc" "$truth" "$note" >>"$OUT/cases.tsv"
    check "$name" "$([ "$rc" = "$want" ] && echo 1 || echo 0)" "기대 $want · 종료 $rc · 정답 ${truth:-없음} · $note"
    mkdir -p "$OUT/cases/$name"
    cp "$d/screen.txt" "$d/rc" "$d/truth" "$d/setup.log" "$OUT/cases/$name/" 2>/dev/null
    find "$d/out" -name '*.json' -exec cp {} "$OUT/cases/$name/" \; 2>/dev/null
}
truth_of() { cat "$OUT/cases/$1/truth" 2>/dev/null; }

# 한쪽 서버만 남기는 준비 — 패키지를 지운다(망 없이 · 설정 파일은 남는다).
DEB_NO_NGINX='dpkg -r --force-depends $(dpkg-query -W -f="\${Package}\n" "nginx*" "libnginx*" 2>/dev/null) >/dev/null 2>&1; ! dpkg-query -W -f="\${Status}\n" nginx 2>/dev/null | grep -q "ok installed"'
DEB_NO_SSHD='dpkg -r --force-depends openssh-server openssh-sftp-server >/dev/null 2>&1; ! dpkg-query -W -f="\${Status}\n" openssh-server 2>/dev/null | grep -q "ok installed"'
RPM_NO_NGINX='rpm -e --nodeps $(rpm -qa "nginx*") >/dev/null 2>&1; ! rpm -q nginx >/dev/null 2>&1'
RPM_NO_SSHD='rpm -e --nodeps openssh-server >/dev/null 2>&1; ! rpm -q openssh-server >/dev/null 2>&1'
# dpkg 기록의 그 패키지 판 줄을 바꾼다 — 패키지 · 판
deb_ver() { echo "sed -i '/^Package: $1\$/,/^\$/ s/^Version: .*/Version: $2/' /var/lib/dpkg/status && [ \"\$(dpkg-query -W -f='\${Version}' $1)\" = '$2' ]"; }
# sshd 설정 조각 하나를 쓴다 — 파일 이름 · 줄
sshd_conf() { echo "mkdir -p /etc/ssh/sshd_config.d && printf '%s\n' '$2' >/etc/ssh/sshd_config.d/$1"; }

echo "── A 깐 그대로 — 정답(그 컨테이너에서 잰 연결 · sshd -T)과 견준다 ──"
run_case a01-debian12 debian12 truth ':' "Debian 12 — OpenSSL 3.0 · OpenSSH 9.2"
run_case a02-debian13 debian13 truth ':' "Debian 13 — OpenSSL 3.5 · OpenSSH 10.0"
run_case a03-ubuntu2404 ubuntu2404 truth ':' "Ubuntu 24.04 — OpenSSL 3.0 · OpenSSH 9.6"
run_case a04-rocky9 rocky9 truth ':' "Rocky 9 — OpenSSL 3.5 · 정책 DEFAULT 에 ML-KEM 없음"
run_case a05-alma10 alma10 truth ':' "AlmaLinux 10 — 정책 DEFAULT 에 ML-KEM"
run_case a06-al2023 al2023 truth ':' "Amazon Linux 2023 — OpenSSL 3.5 · 정책에 ML-KEM 없음"
run_case a07-alpine322 alpine322 truth ':' "Alpine 3.22 — OpenSSL 3.5 · OpenSSH 10.0"
n=0
for c in a01-debian12 a02-debian13 a03-ubuntu2404 a04-rocky9 a05-alma10 a06-al2023 a07-alpine322; do
    case "$(truth_of $c)" in "tls="*pq*" ssh="*pq*) ;; *) n=$((n + 1)) ;; esac
    case "$(truth_of $c)" in *none*|*broken*) n=$((n + 1)) ;; esac
done
[ "$n" = 0 ] && a=1 || a=0
check "A8 정답을 두 쪽 모두 쟀다(서버 없음 · 재지 못함 0)" "$a" "깐 그대로 7 칸에서 $n 칸"
n2=$(awk -F'\t' '$1 ~ /^a0/ && $2 == 2' "$OUT/cases.tsv" | wc -l)
n0=$(awk -F'\t' '$1 ~ /^a0/ && $2 == 0' "$OUT/cases.tsv" | wc -l)
[ "$n2" -ge 1 ] && [ "$n0" -ge 1 ] && a=1 || a=0
check "A9 깐 그대로에 미적용 · 해당 없음 정답이 둘 다 있다" "$a" "정답 2 가 $n2 칸 · 0 이 $n0 칸"

echo "── T TLS 만 ──"
run_case t01-rocky9-tls rocky9 truth "$RPM_NO_SSHD" "Rocky 9 의 nginx 만 — 정책 DEFAULT 원본(링크)을 읽는다"
run_case t02-rocky9-future rocky9 6 "$RPM_NO_SSHD; update-crypto-policies --set FUTURE >/dev/null 2>&1; [ -L /etc/crypto-policies/back-ends/opensslcnf.config ] && grep -qx FUTURE /etc/crypto-policies/config" \
    "정책 FUTURE(DEFAULT 가 아닌 미리 지은 정책)"
run_case t03-rocky9-file-pq rocky9 0 "$RPM_NO_SSHD; rm -f /etc/crypto-policies/back-ends/opensslcnf.config && sed 's/^Groups = .*/Groups = X25519MLKEM768:X25519:secp256r1/' /usr/share/crypto-policies/DEFAULT/opensslcnf.txt >/etc/crypto-policies/back-ends/opensslcnf.config && grep -q '^Groups = X25519MLKEM768' /etc/crypto-policies/back-ends/opensslcnf.config" \
    "정책 파일이 ML-KEM 이 든 보통 파일"
case "$(truth_of t03-rocky9-file-pq)" in "tls=pq "*) a=1 ;; *) a=0 ;; esac
check "T3b ML-KEM 을 든 정책 파일이면 실제로 PQC 로 붙는다" "$a" "정답 $(truth_of t03-rocky9-file-pq)"
run_case t04-rocky9-file-nopq rocky9 2 "$RPM_NO_SSHD; rm -f /etc/crypto-policies/back-ends/opensslcnf.config && sed 's/^Groups = .*/Groups = X25519:secp256r1/' /usr/share/crypto-policies/DEFAULT/opensslcnf.txt >/etc/crypto-policies/back-ends/opensslcnf.config && grep -q '^Groups = X25519:secp256r1' /etc/crypto-policies/back-ends/opensslcnf.config" \
    "정책 파일이 ML-KEM 없는 보통 파일"
run_case t05-deb13-nolib debian13 6 "$DEB_NO_SSHD; sed -i 's/^Package: libssl3t64\$/Package: libother-tls/' /var/lib/dpkg/status && grep -q '^Package: libother-tls\$' /var/lib/dpkg/status" \
    "OpenSSL 라이브러리 기록이 없다"
run_case t06-deb13-compat debian13 0 "$DEB_NO_SSHD; printf '\nPackage: libssl1.1\nStatus: install ok installed\nPriority: optional\nArchitecture: amd64\nMaintainer: placeholder\nSource: openssl\nVersion: 1.1.1w-0+deb11u1\nDescription: placeholder\n' >>/var/lib/dpkg/status && [ \"\$(dpkg-query -W -f='\${Version}' libssl1.1)\" = 1.1.1w-0+deb11u1 ]" \
    "옛 libssl1.1 이 3.5 와 함께 깔렸다"
run_case t07-alpine-ssl33 alpine322 2 "apk del -q openssh-server >/dev/null 2>&1; sed -i '/^P:libssl3\$/,/^\$/ s/^V:.*/V:3.3.7-r2/' /lib/apk/db/installed && sed -n '/^P:libssl3\$/,/^\$/ s/^V://p' /lib/apk/db/installed | grep -qx 3.3.7-r2" \
    "Alpine 의 libssl3 3.3.7(3.21 의 판)"
run_case t08-debian12-bare debian:12 0 ':' "서버 없음(libssl3 3.0 만)"

echo "── S SSH 만 ──"
run_case s01-rocky9-ssh rocky9 truth "$RPM_NO_NGINX" "Rocky 9 의 sshd 만 — 정책 DEFAULT 원본(링크)을 읽는다"
run_case s02-rocky9-ssh-pqline rocky9 6 "$RPM_NO_NGINX; $(sshd_conf 01-pq.conf 'KexAlgorithms mlkem768x25519-sha256,curve25519-sha256')" \
    "정책(PQC 없음)에 PQC 가 든 목록 줄을 더했다"
run_case s03-deb13-nopq debian13 2 "$DEB_NO_NGINX; $(sshd_conf 99-hard.conf 'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256')" \
    "PQC 없는 목록 줄"
case "$(truth_of s03-deb13-nopq)" in *"ssh=nopq") a=1 ;; *) a=0 ;; esac
check "S3b PQC 없는 목록 줄이면 sshd -T 에도 PQC 가 없다" "$a" "정답 $(truth_of s03-deb13-nopq)"
run_case s04-deb13-plus debian13 0 "$DEB_NO_NGINX; $(sshd_conf 99-plus.conf 'KexAlgorithms +diffie-hellman-group14-sha256')" \
    "기본 목록에 더하는 줄(+)"
case "$(truth_of s04-deb13-plus)" in *"ssh=pq") a=1 ;; *) a=0 ;; esac
check "S4b 더하는 줄이면 sshd -T 에 PQC 가 남는다" "$a" "정답 $(truth_of s04-deb13-plus)"
run_case s05-deb13-minus debian13 6 "$DEB_NO_NGINX; $(sshd_conf 99-minus.conf 'KexAlgorithms -mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com')" \
    "PQC 를 빼는 줄(-)"
run_case s06-deb13-mixed debian13 6 "$DEB_NO_NGINX; $(sshd_conf 10-pq.conf 'KexAlgorithms mlkem768x25519-sha256,curve25519-sha256'); $(sshd_conf 20-nopq.conf 'KexAlgorithms curve25519-sha256')" \
    "PQC 가 든 줄과 없는 줄"
run_case s07-deb12-ssh88 debian12 2 "$DEB_NO_NGINX; $(deb_ver openssh-server '1:8.8p1-1')" "openssh-server 8.8(기본 목록에 sntrup 이 든 8.9 의 바로 앞)"
run_case s08-deb12-sshver debian12 6 "$DEB_NO_NGINX; $(deb_ver openssh-server '1:x')" "openssh-server 판을 읽지 못함"
run_case s09-alma10-ssh alma10 truth "$RPM_NO_NGINX" "AlmaLinux 10 의 sshd 만 — 정책 DEFAULT 에 mlkem"
run_case s10-deb13-comment debian13 0 "$DEB_NO_NGINX; $(sshd_conf 99-comment.conf '# KexAlgorithms curve25519-sha256')" "주석 줄"

echo "── R 화면 ──"
hit='양자 내성 키 교환 미적용'
n=0
for c in t04-rocky9-file-nopq t07-alpine-ssl33 s03-deb13-nopq s07-deb12-ssh88; do
    grep -q "$hit" "$OUT/cases/$c/screen.txt" 2>/dev/null || n=$((n + 1))
done
[ "$n" = 0 ] && a=1 || a=0
check "R1 미적용 줄의 '$hit' 문구" "$a" "t04 · t07 · s03 · s07 가운데 $n 칸에 없다"
grep -q '시스템 암호 정책이 DEFAULT 가 아닙니다' "$OUT/cases/t02-rocky9-future/screen.txt" 2>/dev/null \
    && grep -q '먼저 읽히는 줄이 이깁니다' "$OUT/cases/s06-deb13-mixed/screen.txt" 2>/dev/null \
    && grep -q '기본 목록에서 빼는 줄' "$OUT/cases/s05-deb13-minus/screen.txt" 2>/dev/null \
    && grep -q '라이브러리 패키지를 찾지 못했습니다' "$OUT/cases/t05-deb13-nolib/screen.txt" 2>/dev/null && a=1 || a=0
check "R2 확인 필요 까닭 — 정책 · 줄이 함께 · 빼는 줄 · 라이브러리 없음" "$a" "t02 · s06 · s05 · t05 화면"
n=$(cat "$OUT"/cases/*/screen.txt 2>/dev/null | grep -c '미해소' || true)
[ "$n" = 0 ] && a=1 || a=0
check "R3 미해소 경고 0" "$a" "모든 경우의 화면에서 $n 줄"
n=0
for c in t03-rocky9-file-pq t06-deb13-compat t08-debian12-bare s04-deb13-plus s10-deb13-comment; do
    grep -q "$hit" "$OUT/cases/$c/screen.txt" 2>/dev/null && n=$((n + 1))
done
[ "$n" = 0 ] && a=1 || a=0
check "R4 0 칸에는 미적용 문구가 서지 않는다" "$a" "0 칸 다섯 가운데 $n 칸"

# 화면의 판정 낱말(terms: adoption) — 결과 줄 · 판정 칸이 적용 · 미적용으로 말하고, '취약' 은 어느 화면에도 없다
n=0
for c in t04-rocky9-file-nopq t07-alpine-ssl33 s03-deb13-nopq s07-deb12-ssh88; do
    f="$OUT/cases/$c/screen.txt"
    { grep -q '미적용 항목이 있습니다\.' "$f" && grep -q '미적용 [0-9][0-9]*건' "$f"; } 2>/dev/null || n=$((n + 1))
done
[ "$n" = 0 ] && a=1 || a=0
check "R5 2 칸의 결과 줄 · 판정 칸이 미적용으로 말한다" "$a" "t04 · t07 · s03 · s07 가운데 $n 칸에 없다"
n=0
for c in t03-rocky9-file-pq t06-deb13-compat t08-debian12-bare s04-deb13-plus s10-deb13-comment; do
    grep -q '미적용 항목을 찾지 못했습니다\.' "$OUT/cases/$c/screen.txt" 2>/dev/null || n=$((n + 1))
done
[ "$n" = 0 ] && a=1 || a=0
check "R6 0 칸의 결과 줄이 '미적용 항목을 찾지 못했습니다'" "$a" "0 칸 다섯 가운데 $n 칸에 없다"
n=0
for c in t02-rocky9-future t05-deb13-nolib s02-rocky9-ssh-pqline s05-deb13-minus s06-deb13-mixed s08-deb12-sshver; do
    grep -qE "적용 여부를 가릴 근거가 없습니다|'미적용 항목이 없다' 를 말할 수 없습니다" "$OUT/cases/$c/screen.txt" 2>/dev/null \
        || n=$((n + 1))
done
[ "$n" = 0 ] && a=1 || a=0
check "R7 6 칸의 결과 줄이 적용 여부로 말한다" "$a" "6 칸 여섯 가운데 $n 칸에 없다"
n=$(cat "$OUT"/cases/*/screen.txt 2>/dev/null | grep -c '취약' || true)
[ "$n" = 0 ] && a=1 || a=0
check "R8 어느 칸의 화면에도 '취약' 이 없다" "$a" "모든 경우의 화면에서 $n 줄"

pass=$(awk -F'\t' '$2 == 1' "$OUT/checks.tsv" | wc -l)
total=$(wc -l <"$OUT/checks.tsv")
echo "── 합: $pass / $total ──"
[ "$pass" = "$total" ]
