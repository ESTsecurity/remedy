#!/bin/bash
# 룰: php-2026-11-check-linux — 묶어 낸 출시(ci/batch.sh)가 바뀐 룰의 필수 점검 ① 로 이 하네스를 찾는다(--bin · --plugins · --out)
# 이미지: debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75 ubuntu@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b ubuntu@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db rockylinux/rockylinux@sha256:e8a49c5403b687db05d4d67333fa45808fbe74f36e683cec7abb1f7d0f2338c6 rockylinux@sha256:d7be1c094cc5845ee815d4632fe377514ee6ebcf8efaed6892889657e5ddaaa6 oraclelinux@sha256:0066326b08e6bf0cf06f748e4d8bfc552eaa665a40aa9647fe579652746241a0 almalinux@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047 almalinux@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375 quay.io/centos/centos:stream9 alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f php:8.3.36-cli php:8.3.36-fpm php:8.2.35-apache
# PHP 11월 보안 업데이트 점검 룰(php-2026-11-check-linux)을 배포판 · 공식 이미지 컨테이너에서 잰다.
#
# 호스트(WSL)에서, 저장소 루트:
#
#   bash testbed/harness/linux/php-2026-11-verify.sh --bin <remedy> --plugins <php-2026-11-check-linux 가 든 폴더> \
#        [--out <결과 폴더>]
#
# `--bin` 은 **musl 정적** remedy 다(Alpine 에서도 돈다 — 개발 빌드는 `musl-dev-build.sh`). `--plugins` 는
# `php-2026-11-check-linux/` 를 담은 폴더다(저장소의 `plugins/` 나 내려받아 푼 꾸러미의 `plugins/`). 처음 한 번은 배포판
# 저장소(AlmaLinux 10 은 그 미러와 vault.almalinux.org 의 10.2)에 닿아야 한다 — PHP 를 깐 이미지를 지어
# 두고(`remedy-harness/php2611:*`), 다음부터는 그 이미지를 쓴다. 바탕 이미지는 미리 받아 둔다(머리의 `# 이미지:` 줄 — 출시 전
# 필수 점검의 러너가 그 줄대로 받는다 · 차례는 Debian 12 · Ubuntu 22.04 · 24.04 · 26.04 · Rocky 8 · 9 · Oracle 9 ·
# AlmaLinux 9 · 10 · CentOS Stream 9 · Alpine 3.22 · 공식 이미지 셋).
#
# # 무엇을 고정하나
#
# 상류나 배포판이 고친 판을 내면 '깐 그대로' 칸의 기대 판정이 뒤집힌다 — 러너는 매번 빈 자리라 그날의 저장소로 짓는다(2026-11-21
# 러너 33/37 · Debian 12 의 php8.2 와 `php:8.2-apache` 가 8.2.36 으로 올라갔다). 그래서 바탕 이미지는 다이제스트로 고정하고
# (CentOS Stream 9 만 꼬리표다 — quay.io 는 꼬리표가 떠난 다이제스트를 며칠 만에 지워 받을 수 없게 된다. 그 두 칸의 기대는 바탕의
# 날짜에 매이지 않는다),
# - 취약해야 하는 칸은 옛 판으로 고정한다 — Debian 12 는 snapshot.debian.org 의 2026-11-18 자리(고친 판이 나오기 전 ·
#   8.2.35-1~deb12u1), 공식 Apache 이미지는 꼬리표 `8.2.35-apache`, Alpine 의 깐 그대로 칸(b04)은 판 줄을 8.3.36-r0 으로 채운다
#   (Alpine 저장소는 옛 판을 두지 않는다).
# - 고친 판이어야 하는 칸(0.2.0 — Ubuntu 셋 · Rocky 둘 · Oracle 9 · AlmaLinux 9)은 그날의 저장소가 주는 판을 깔고, 그 판이 고친
#   첫 판 이상인지 A 가 배포판 자신의 비교로 먼저 잰다. 깐 판은 `installed-<이미지>.txt` 와 그 칸의 메모에 남는다. 판이 더
#   올라가도 답은 그대로다. CentOS Stream 9 는 고친 판을 룰이 모르는 곳이라 판과 상관없이 6 이다 — A 는 계열과 공급사만 본다.
# - 배포판마다의 고친 첫 판과 바로 앞 판(D · E · R)은 판 문자열로 고정한다 — 근거(공지 번호 · 소스 확인)는 룰의 `RELEASE.md` 에 있다.
#
# AlmaLinux 10(2026-12-02 · EL10 바탕 칸)은 세 가지로 고정한다:
# - 바탕은 2026-12-01 의 것으로(almalinux:10 = 10.3 · almalinux-release 10.3-15.el10 · 정상 설치 표와 같은 이미지).
#   올리면 공개본 1.25.3 의 음성 회차(n03 · b18 6 · F1 — 그때 이름은 D1 — 실패)를 다시 잰다.
# - 취약 판은 vault 10.2 의 NEVRA(php-cli-8.3.36-1.el10_2)로.
# - 고친 판은 AppStream 의 가장 새 판으로 — 8.3 갈래가 올라가도 0 은 뒤집히지 않고, A6 가 8.3 갈래 · 8.3.37 이상 · epoch 없음 ·
#   공급사 AlmaLinux 를 단언한다.
#
# # 무해한가
#
# **실검체는 없다.** 이미지는 배포판 저장소의 PHP 와 공식 Docker 이미지를 그대로 쓴다. 그 밖의 경우는 **자리 채우기**다 —
# dpkg · apk 는 패키지 기록의 판 줄만 바꾸거나 기록 파일(`.md5sums`)을 지우고, RPM 은 rpmbuild 로 지은 빈 rpm(이름 · 판 ·
# 공급사 — 0.1.4)을 넣고, 직접 빌드는 판 문자열(`X-Powered-By: PHP/<판>`)만 담은 작은 파일이다. 도는 프로세스가 필요한 경우는
# `sleep` 을 PHP 이름으로 복사해 띄운다. 네트워크 없는 일회용 컨테이너에서 remedy 가 읽기만 한다 — 경우마다 하나씩이고, D · R 은
# 컨테이너 넷이 줄을 나눠 맡아 넣고 재고 지우기를 되풀이한다.
#
# # 무엇을 재나
#
#   A  이미지 13 — 취약 칸의 판이 고친 판 아래다(Debian 12 의 8.2(2026-11-18 스냅숏) · vault 10.2 의 php-cli 가
#      8.3.36-1.el10_2) · 고친 칸의 판이 그 배포판의 고친 첫 판 이상이다(Ubuntu 22.04 · 24.04 · 26.04 · Rocky 8 의 php:7.4 · Rocky 9 ·
#      Oracle 9 · AlmaLinux 9 · AlmaLinux 10.3 의 8.3.37 이상) · CentOS Stream 9 의 php-cli 가 8.0 이고 공급사가 CentOS 다 ·
#      Alpine 3.22 는 php83 칸이 있다(b04 가 그 판 줄을 채울 자리 — 깐 판은 기록만 한다) · rpmbuild 이미지에 rpmbuild 가 있고 PHP
#      패키지는 없다(0.1.4 — 빈 rpm 을 짓는 자리)
#   B  패키지 27 — 깐 그대로: Debian 12(스냅숏) 2 · Ubuntu 24.04 0 · Rocky 9 0 · Ubuntu 22.04 0(0.3.0) · 26.04 6(0.2.0 — 고침을 확인하지
#      못한 CVE 가 남은 고친 판) · Rocky 8 php:7.4 0 · Oracle 9 0 · AlmaLinux 9 0 · CentOS Stream 9 6(고친 판을 모르는 곳) ·
#      Alpine 판 줄 8.3.36-r0 2 · Debian 의 8.2.36 꼴 0 · 8.1 꼴(지원 끝) 2 · Alpine 8.3.37-r0
#      0 · 8.3.36-r1 2 · 한 자리 이름 `php8` 8.0.30-r0(지원 끝 · Alpine 3.16 의 이름 꼴 · 0.1.1) 2 · epoch 붙은 판 줄(0.1.4 —
#      고친 판과 견주지 못한다) 1:8.2.35 6 · 1:8.1.31(지원 끝이 앞선다) 2 · 8.2.36 꼴 + php8.2-cli 의 .md5sums 지움(0.1.4 —
#      /usr/bin/php8.2 가 패키지 기록에 없다) 6 · 빈 rpm php-cli(0.1.4) 8.2.35-1.el9 2 · 8.2.36-1.el9 0 · epoch 붙은
#      1:8.2.35-1.el9 6 · 합친 bin 의 메아리(0.1.4 — 고친 php-fpm 8.2.36 이 깐 /usr/bin/php-fpm 의 /usr/sbin 사본 · 거꾸로
#      /usr/sbin/php-fpm 의 /usr/bin 사본) 둘 다 0 · AlmaLinux 10 의 저장소 php-cli(EL10 의 패키지 DB — 헤더마다 SOURCERPM 이
#      두 번 든다) 10.3 AppStream 0 · 10.2 vault 8.3.36-1.el10_2 2 · 한 기계의 두 패키지(0.2.0) — 고친 RHEL 8.0 + Remi 8.1 6 ·
#      고치지 않은 RHEL 8.0 + Remi 8.1 2
#   D  dpkg 51(0.2.0) — 고친 첫 판과 바로 앞 판: Ubuntu 14.04 ~ 26.10(ESM 포함) · Debian 9 ~ 13 · unstable(9 ~ 11 은 연장 지원
#      ELTS) · 지원이 끝난 중간 릴리스 2 · 다시 지은 꼬리(`build1` · `+b1`) · 고친 판을 모르는 곳(deb.sury.org ·
#      PPA · Freexian 의 PHP LTS)의 8.1 이하 6
#   E  apk 10(0.2.0) — 고친 첫 판과 바로 앞 판: php82 · php84 · php85 · edge 의 php81 · 고친 판이 없는 가지의 php81 · php7 2
#   R  rpm 123(0.2.0) — 고친 첫 판과 바로 앞 판: RHEL(부 판 · 모듈 스트림마다) · Rocky · AlmaLinux(자체 수정판까지) · Oracle ·
#      SUSE · Amazon · 지원이 끝난 스트림과 배포판 2 · 고친 판을 모르는 곳(CentOS Stream 9 · Remi · SUSE Liberty Linux · 모르는 공급사 ·
#      공급사 없음)의 8.1 이하 6
#   O  공식 이미지 3 — php:8.3.36-cli · php:8.3.36-fpm · php:8.2.35-apache 모두 2
#   X  직접 빌드 17 — /usr/local/php 의 8.4.27 2 · 8.4.28 0 · 판 없음 6 · /opt/php 의 7.4.33(지원 끝) 2 · /usr/local/bin 의 8.5.13
#      0 · 8.5.12 2 · 판마다 하위 폴더(/opt/php/8.3/bin — 룰이 내용을 담지 않는 자리) 6 · 정식 출시 전 버전(0.1.1) — 시험판
#      8.6.0RC7 6 · 개발 빌드 8.6.0-dev 6 · 영향 판의 시험판 8.5.12RC1 2 · 실행 파일 둘의 섞임(0.1.1 — 파일마다 가린다) —
#      8.4.28 + /opt/php 의 8.6.0RC7 6 · 8.4.28 + 판 없음 6 · 판 붙은 이름(0.1.4 — 이 점검이 버전을 읽지 않는 이름) —
#      /usr/local/bin/php8.3 8.3.37 6 · 어느 패키지도 깔지 않은 /usr/bin/php8.3 6 · 갈린 sbin(Rocky 9)의 어느 패키지도 깔지
#      않은 /usr/bin/php-fpm(0.1.4) 6 · 점 없는 판 이름 /usr/local/bin/php83 8.3.36 6 · 어느 패키지도 깔지 않은 Apache 모듈
#      /usr/lib/apache2/modules/libphp7.so 7.4.33(apxs 로 지은 PHP 7 · 0.1.4) 6
#   P  프로세스 · 서비스 3 — 자리 밖에서 도는 PHP 6 · 자리 밖을 띄우는 서비스 6 · 지워진 실행 파일로 도는 PHP 6
#   N  PHP 없음 3 — Debian · Alpine · AlmaLinux 10.3 바탕 0
#   S  화면 8 — 취약 줄의 올릴 버전 문구 · 버전 못 읽음 까닭 · 해소되지 않은 선언의 경고 0 · 내부 낱말(판 · 갈래) 0 · 판 붙은 이름 · epoch ·
#      /usr/bin/php-fpm 의 확인 필요 까닭 · Ubuntu 와 RHEL 연장 지원의 남은 CVE(0.2.0) · 고친 버전을 모르는 곳의 까닭(0.2.0 —
#      epoch 가 붙은 deb.sury.org 의 8.1 이하에 epoch 까닭이 겹치지 않는다) · 배포판의 고친 버전과 지원 끝의 할 일(0.2.0)
#   F  결과 파일 1 — EL10 패키지 DB 를 끝까지 읽었다(PHP 없는 AlmaLinux 바탕의 0 은 DB 를 못 찾아도 0 이다 — 그 바탕에서 소유
#      대조가 맞은 파일이 있고, b18 · b19 의 /usr/bin/php 가 php-cli 의 것이며 기록과 같다)
#
# 합 259칸.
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

RULE=php-2026-11-check-linux
[ -n "$BIN" ] && [ -x "$BIN" ] || { echo "--bin <remedy 실행 파일 · musl 정적> 이 필요하다" >&2; exit 2; }
[ -f "$PLUGINS/$RULE/plugin.yaml" ] || { echo "--plugins 에 $RULE 이 없다: $PLUGINS" >&2; exit 2; }
command -v docker >/dev/null || { echo "docker 가 없다" >&2; exit 2; }
# 바탕 이미지 — 머리의 `# 이미지:` 줄에서 그 차례대로 읽는다(값을 두 곳에 적지 않는다).
BASES=$(sed -n '1,10{s/^# 이미지: //p}' "$0")
read -r DEBIAN12 UBUNTU2204 UBUNTU2404 UBUNTU2604 ROCKY8 ROCKY9 ORACLE9 ALMA9 ALMA10 STREAM9 ALPINE322 \
    PHP_CLI PHP_FPM PHP_APACHE <<<"$BASES"
for base in $BASES; do
    docker image inspect "$base" >/dev/null 2>&1 || { echo "$base 이미지가 없다 — docker pull $base" >&2; exit 2; }
done
[ -n "$PHP_APACHE" ] || { echo "머리의 '# 이미지:' 줄에 바탕이 모자란다" >&2; exit 2; }
[ -n "$OUT" ] || OUT="$(pwd)/testbed/harness/results/php2611-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
: >"$OUT/checks.tsv"

check() { # 이름 · 1|0 · 메모
    if [ "$2" = 1 ]; then printf '  OK   %-58s %s\n' "$1" "$3"
    else printf '  실패 %-58s %s\n' "$1" "$3"; fi
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$OUT/checks.tsv"
}

# ── 이미지 — 배포판의 PHP 를 깐다(망이 필요한 것은 여기뿐) ─────────────────────────────────────────
# 꼬리표에 바탕 다이제스트의 앞자리를 붙인다 — 바탕을 바꾸면 새로 짓는다. 바탕이 그대로인데 고친 첫 판(A 의 문턱)만 오르면
# 꼬리표에 그 판도 넣어, 그 판이 나오기 전에 지어 둔 옛 이미지를 쓰지 않는다(Ubuntu 22.04 — u2.31).
IMG=remedy-harness/php2611
JOBS=4
tag_of() { # 이름 · 바탕 — 다이제스트가 없는 바탕은 받아 둔 이미지의 ID 를 쓴다
    local d=${2#*sha256:}
    [ "$d" != "$2" ] || { d=$(docker image inspect -f '{{.Id}}' "$2"); d=${d#sha256:}; }
    printf '%s-%s' "$1" "${d:0:12}"
}
prepare() { # 꼬리표 · 바탕 이미지 · 설치 명령
    local tag=$1 base=$2 install=$3 name
    docker image inspect "$IMG:$tag" >/dev/null 2>&1 && return 0
    name="remedy-php2611-prep-$tag"
    docker rm -f "$name" >/dev/null 2>&1
    docker run --name "$name" "$base" sh -c "$install" >"$OUT/prepare-$tag.log" 2>&1 \
        && docker commit "$name" "$IMG:$tag" >/dev/null
    local rc=$?
    docker rm -f "$name" >/dev/null 2>&1
    return $rc
}
# 미러와 vault(서버 하나)는 흔들릴 수 있어 실패하면 20초 쉬고 한 번 더 짓는다(첫 기록은 .try1 로 둔다). 몇 개씩 함께 짓고,
# 끝내 짓지 못한 것은 `prepare-failed.txt` 에 남아 아래에서 멈춘다.
: >"$OUT/prepare-failed.txt"
prepare_again() { # prepare 와 같은 인자
    while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n; done
    {
        prepare "$@" || {
            cp "$OUT/prepare-$1.log" "$OUT/prepare-$1.try1.log" 2>/dev/null
            sleep 20
            prepare "$@"
        } || printf '%s\n' "$1" >>"$OUT/prepare-failed.txt"
    } &
}
DEB='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends'
# Debian 12 는 고친 판이 나오기 전 날짜의 스냅숏에서 — 꼬리표에 날짜도 넣어 지금 저장소로 지은 옛 이미지와 섞이지 않게 한다.
SNAP=20261118T000000Z
DEB_SNAP="rm -f /etc/apt/sources.list.d/debian.sources && printf '%s\n' \
'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/$SNAP bookworm main' \
'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/$SNAP bookworm-updates main' \
'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/$SNAP bookworm-security main' \
>/etc/apt/sources.list && apt-get update -qq -o Acquire::Retries=3 \
&& DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends"
# AlmaLinux 10 의 취약 판은 vault 의 10.2 에서 깐다(AppStream 은 끄고 · 서명 확인은 켠 채 바탕에 든 AlmaLinux 10 키로).
ALMA_VAULT=https://vault.almalinux.org/10.2/AppStream/x86_64/os/
ALMA_KEY=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10
DEB12=$(tag_of "debian12-snap${SNAP%%T*}" "$DEBIAN12")
UB2204=$(tag_of ubuntu2204-u2.31 "$UBUNTU2204")
UB2404=$(tag_of ubuntu2404 "$UBUNTU2404")
UB2604=$(tag_of ubuntu2604 "$UBUNTU2604")
RK8=$(tag_of rocky8-php74 "$ROCKY8")
RK9=$(tag_of rocky9 "$ROCKY9")
RPMB=$(tag_of rocky9-rpmbuild "$ROCKY9")
ORA9=$(tag_of oracle9 "$ORACLE9")
AL9=$(tag_of alma9 "$ALMA9")
CS9=$(tag_of stream9 "$STREAM9")
ALP322=$(tag_of alpine322 "$ALPINE322")
ALMA10_ID=$(tag_of alma10 "$ALMA10")
RPM_CLI='dnf -y -q install php-cli >/dev/null && rpm -q php-cli'
echo "── 이미지 ──"
prepare_again "$DEB12" "$DEBIAN12" "$DEB_SNAP php8.2-cli php8.2-fpm >/dev/null && dpkg-query -W php8.2-cli"
prepare_again "$UB2204" "$UBUNTU2204" "$DEB php8.1-cli >/dev/null && dpkg-query -W php8.1-cli"
prepare_again "$UB2404" "$UBUNTU2404" "$DEB php8.3-cli >/dev/null && dpkg-query -W php8.3-cli"
prepare_again "$UB2604" "$UBUNTU2604" "$DEB php8.5-cli >/dev/null && dpkg-query -W php8.5-cli"
prepare_again "$RK8" "$ROCKY8" "dnf -y -q module enable php:7.4 >/dev/null && $RPM_CLI"
prepare_again "$RK9" "$ROCKY9" "$RPM_CLI"
prepare_again "$RPMB" "$ROCKY9" 'dnf -y -q install rpm-build >/dev/null && rpm -q rpm-build'
prepare_again "$ORA9" "$ORACLE9" "$RPM_CLI"
prepare_again "$AL9" "$ALMA9" "$RPM_CLI"
prepare_again "$CS9" "$STREAM9" "$RPM_CLI"
prepare_again "$ALP322" "$ALPINE322" 'apk add --no-cache -q php83 && apk info -v php83'
prepare_again "$ALMA10_ID" "$ALMA10" "$RPM_CLI"
prepare_again "$ALMA10_ID-php8336" "$ALMA10" "dnf -y -q --disablerepo=appstream --repofrompath=alma102,$ALMA_VAULT \
--setopt=alma102.gpgcheck=1 --setopt=alma102.gpgkey=$ALMA_KEY install php-cli-8.3.36-1.el10_2 >/dev/null && rpm -q php-cli"
wait
[ ! -s "$OUT/prepare-failed.txt" ] || { echo "이미지를 짓지 못했다(기록 prepare-<이름>.log): $(tr '\n' ' ' <"$OUT/prepare-failed.txt")" >&2; exit 9; }

# 깐 판을 재고 기록에 남긴다 — 배포판 자신의 비교로.
in_image() { docker run --rm --network none "$IMG:$1" sh -c "$2" 2>/dev/null; }
deb_ver() { in_image "$1" "dpkg-query -W -f='\${Version}' $2"; }
deb_is() { [ -n "$2" ] && in_image "$1" "dpkg --compare-versions '$2' $3 '$4'"; } # 이미지 · 판 · 견줌(lt · ge) · 기준
rpm_ver() { in_image "$1" "rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}|%{VENDOR}' php-cli"; }
rpm_ge() { # 이미지 · 판(에포크 0) · 기준
    case "$2" in 0:*) ;; *) return 1 ;; esac
    case "$(in_image "$1" "rpm --eval '%{lua: print(rpm.vercmp(\"${2#0:}\", \"$3\"))}'")" in 0 | 1) return 0 ;; esac
    return 1
}
V_DEB12=$(deb_ver "$DEB12" php8.2-cli); printf '%s\n' "$V_DEB12" >"$OUT/installed-debian12.txt"
deb_is "$DEB12" "$V_DEB12" lt 8.2.36 && a=1 || a=0
check "A1 Debian 12 의 php8.2 가 8.2.36 아래" "$a" "$V_DEB12 · 스냅숏 $SNAP"
V_UB2404=$(deb_ver "$UB2404" php8.3-cli); printf '%s\n' "$V_UB2404" >"$OUT/installed-ubuntu2404.txt"
deb_is "$UB2404" "$V_UB2404" ge 8.3.6-0ubuntu0.24.04.14 && a=1 || a=0
check "A2 Ubuntu 24.04 의 php8.3 이 고친 첫 판 이상" "$a" "$V_UB2404 ≥ 8.3.6-0ubuntu0.24.04.14"
V_RK9=$(rpm_ver "$RK9"); printf '%s\n' "$V_RK9" >"$OUT/installed-rocky9.txt"
rpm_ge "$RK9" "${V_RK9%%|*}" 8.0.30-8.el9_9.1.0.1 && [ "${V_RK9#*|}" = "Rocky Enterprise Software Foundation" ] && a=1 || a=0
check "A3 Rocky 9 의 php 가 고친 첫 판 이상" "$a" "$V_RK9 ≥ 8.0.30-8.el9_9.1.0.1"
v=$(in_image "$ALP322" "sed -n '/^P:php83\$/,/^\$/ s/^V://p' /lib/apk/db/installed"); printf '%s\n' "$v" >"$OUT/installed-alpine322.txt"
[ -n "$v" ] && a=1 || a=0
check "A4 Alpine 3.22 에 php83 칸이 있다(b04 가 판 줄을 채운다)" "$a" "깐 판 ${v:-없음}"
v=$(in_image "$RPMB" "command -v rpmbuild >/dev/null && rpm -qa --qf '%{NAME}\n' | grep -c '^php'")
[ "$v" = 0 ] && a=1 || a=0
check "A5 rpmbuild 이미지에 rpmbuild 가 있고 PHP 패키지는 없다" "$a" "PHP 이름의 rpm ${v:-?}개"
v=$(in_image "$ALMA10_ID" "rpm -q --qf '%{EPOCH}|%{VERSION}|%{RELEASE}|%{VENDOR}' php-cli"); printf '%s\n' "$v" >"$OUT/installed-alma10.txt"
IFS='|' read -r ep ver rel vend <<<"$v"
a=0
case "$ver" in 8.3.*)
    [ "$(printf '%s\n' 8.3.37 "$ver" | sort -V | head -1)" = 8.3.37 ] && [ "$ep" = '(none)' ] && [ "$vend" = AlmaLinux ] && a=1 ;;
esac
check "A6 AlmaLinux 10.3 의 php-cli 가 8.3.37 이상(8.3 · epoch 없음)" "$a" "$v"
v=$(in_image "$ALMA10_ID-php8336" "rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}|%{VENDOR}' php-cli")
printf '%s\n' "$v" >"$OUT/installed-alma10-php8336.txt"
[ "$v" = 'php-cli-8.3.36-1.el10_2|AlmaLinux' ] && a=1 || a=0
check "A7 AlmaLinux 10.2 vault 의 php-cli 가 8.3.36-1.el10_2" "$a" "$v"
V_UB2204=$(deb_ver "$UB2204" php8.1-cli); printf '%s\n' "$V_UB2204" >"$OUT/installed-ubuntu2204.txt"
deb_is "$UB2204" "$V_UB2204" ge 8.1.2-1ubuntu2.31 && a=1 || a=0
check "A8 Ubuntu 22.04 의 php8.1 이 공지의 판 이상" "$a" "$V_UB2204 ≥ 8.1.2-1ubuntu2.31"
V_UB2604=$(deb_ver "$UB2604" php8.5-cli); printf '%s\n' "$V_UB2604" >"$OUT/installed-ubuntu2604.txt"
deb_is "$UB2604" "$V_UB2604" ge 8.5.4-0ubuntu1.8 && a=1 || a=0
check "A9 Ubuntu 26.04 의 php8.5 가 공지의 판 이상" "$a" "$V_UB2604 ≥ 8.5.4-0ubuntu1.8"
V_RK8=$(rpm_ver "$RK8"); printf '%s\n' "$V_RK8" >"$OUT/installed-rocky8.txt"
rpm_ge "$RK8" "${V_RK8%%|*}" 7.4.33-8.module+el8.10.0+40472+363a2c29.0.1 && [ "${V_RK8#*|}" = Rocky ] && a=1 || a=0
check "A10 Rocky 8 의 php:7.4 가 고친 첫 판 이상" "$a" "$V_RK8 ≥ 7.4.33-8.module+el8.10.0+40472+363a2c29.0.1"
V_ORA9=$(rpm_ver "$ORA9"); printf '%s\n' "$V_ORA9" >"$OUT/installed-oracle9.txt"
rpm_ge "$ORA9" "${V_ORA9%%|*}" 8.0.30-8.el9_9.2 && [ "${V_ORA9#*|}" = "Oracle America" ] && a=1 || a=0
check "A11 Oracle 9 의 php 가 고친 첫 판 이상" "$a" "$V_ORA9 ≥ 8.0.30-8.el9_9.2"
V_AL9=$(rpm_ver "$AL9"); printf '%s\n' "$V_AL9" >"$OUT/installed-alma9.txt"
rpm_ge "$AL9" "${V_AL9%%|*}" 8.0.30-8.el9_8.1.alma.1 && [ "${V_AL9#*|}" = AlmaLinux ] && a=1 || a=0
check "A12 AlmaLinux 9 의 php 가 고친 첫 판 이상" "$a" "$V_AL9 ≥ 8.0.30-8.el9_8.1.alma.1"
V_CS9=$(rpm_ver "$CS9"); printf '%s\n' "$V_CS9" >"$OUT/installed-stream9.txt"
case "$V_CS9" in "0:8.0."*".el9|CentOS") a=1 ;; *) a=0 ;; esac
check "A13 CentOS Stream 9 의 php 가 8.0 · 공급사 CentOS" "$a" "$V_CS9"

# ── 경우 — 네트워크 없는 일회용 컨테이너 · 판 줄과 파일만 바꾼다 ─────────────────────────────────────
W=$(mktemp -d /tmp/remedy-php2611-verify.XXXXXX)
cleanup() { # 컨테이너가 root 로 쓴 결과는 컨테이너로 지운다
    docker run --rm -v "$W:/w" "$ALPINE322" rm -rf /w/b /w/res >/dev/null 2>&1
    rm -rf "$W"
}
trap cleanup EXIT
mkdir -p "$W/b/plugins" "$W/res"
cp "$BIN" "$W/b/remedy"
cp -r "$PLUGINS/$RULE" "$W/b/plugins/"
# 자리 채우기 rpm 을 지어 넣는다(0.1.4) — `sh /b/rpm-put.sh <이름> <[epoch:]판> <릴리스> <공급사> [담을 파일 …]`. 담을 파일은 글자
# 한 줄이고, 파일이 없으면 이름 · 판 · 공급사만 있는 빈 rpm 이다. 공급사가 빈 글자면 공급사 줄 없이 짓는다(0.2.0). 넣은 뒤
# 공급사 · 판 · epoch 와 파일의 소유가 읽히는지 본다.
cat >"$W/b/rpm-put.sh" <<'RPM'
set -e
name=$1
ver=$2
rel=$3
vendor=$4
shift 4
epoch=""
case "$ver" in *:*) epoch=${ver%%:*}; ver=${ver#*:} ;; esac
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
    [ -z "$vendor" ] || echo "Vendor: $vendor"
    echo "BuildArch: noarch"
    echo "%description"
    echo "placeholder"
    echo "%install"
    for f in "$@"; do
        echo "mkdir -p %{buildroot}$(dirname "$f")"
        echo "echo remedy-harness placeholder >%{buildroot}$f"
    done
    echo "%files"
    for f in "$@"; do
        echo "$f"
    done
} >"$top/SPECS/p.spec"
rpmbuild -bb --define "_topdir $top" "$top/SPECS/p.spec" >"$top/build.log" 2>&1 || { cat "$top/build.log"; exit 1; }
rpm -i --nodeps "$top"/RPMS/noarch/"$name"-"$ver"-*.noarch.rpm
[ "$(rpm -q --qf '%{VENDOR}|%{VERSION}-%{RELEASE}' "$name")" = "${vendor:-(none)}|$ver-$rel" ]
[ -z "$epoch" ] || [ "$(rpm -q --qf '%{EPOCH}' "$name")" = "$epoch" ]
for f in "$@"; do
    [ "$(rpm -qf --qf '%{NAME}' "$f")" = "$name" ]
done
RPM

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

# 패키지 기록의 판 줄을 바꾸는 셸 한 줄 — 그 갈래의 런타임 패키지 칸 모두에서. 바꾼 뒤 그 판이 읽히는지 본다.
deb_set() { # 갈래(8.2) · 판
    printf "sed -i -E '/^Package: php%s-(cli|cgi|fpm)\$/,/^\$/ s/^Version: .*/Version: %s/' /var/lib/dpkg/status && [ \"\$(dpkg-query -W -f='\${Version}' php%s-cli)\" = '%s' ]" "$1" "$2" "$1" "$2"
}
apk_set() { printf "sed -i '/^P:php83\$/,/^\$/ s/^V:.*/V:%s/' /lib/apk/db/installed && [ \"\$(sed -n '/^P:php83\$/,/^\$/ s/^V://p' /lib/apk/db/installed)\" = '%s' ]" "$1" "$1"; }
# php83 칸을 다른 이름 · 판으로 — 옛 Alpine 의 한 자리 이름(`php8` · `php7`) 꼴.
apk_rename() { # 이름 · 판
    printf "sed -i '/^P:php83\$/,/^\$/ s/^V:.*/V:%s/' /lib/apk/db/installed && sed -i 's/^P:php83\$/P:%s/' /lib/apk/db/installed && [ \"\$(sed -n '/^P:%s\$/,/^\$/ s/^V://p' /lib/apk/db/installed)\" = '%s' ]" "$2" "$1" "$1" "$2"
}
# 직접 빌드 자리 채우기 — 판 문자열만 담은 파일(실행 파일이 아니다).
bin_put() { # 폴더 · 이름 · 담을 글자
    printf "mkdir -p %s && printf 'x\\\\000%s\\\\000x' >%s/%s && [ -s %s/%s ]" "$1" "$3" "$1" "$2" "$1" "$2"
}

echo "── B. 패키지 ──"
run_case b01-deb12-default "$DEB12" 2 ":" "깐 그대로(2026-11-18 스냅숏) — $V_DEB12"
run_case b02-u2404-default "$UB2404" 0 ":" "깐 그대로 — $V_UB2404(0.1.4 는 2 였다)"
run_case b03-rocky9-default "$RK9" 0 ":" "깐 그대로 — ${V_RK9%%|*}(0.1.4 는 2 였다)"
run_case b04-alpine-default "$ALP322" 2 "$(apk_set 8.3.36-r0)" "Alpine 판 줄 8.3.36-r0(고친 판 전 · 저장소에 옛 판이 없어 채운다)"
run_case b05-deb-8236 "$DEB12" 0 "$(deb_set 8.2 8.2.36-1~deb12u1)" "Debian 꼴 8.2.36 — 고친 판"
run_case b06-deb-eol81 "$DEB12" 2 "$(deb_set 8.2 8.1.31-1)" "8.1 꼴 — 지원 끝 · 고친 판 없음"
run_case b07-alpine-8337 "$ALP322" 0 "$(apk_set 8.3.37-r0)" "Alpine 꼴 8.3.37-r0 — 고친 판"
run_case b08-alpine-8336 "$ALP322" 2 "$(apk_set 8.3.36-r1)" "Alpine 꼴 8.3.36-r1"
run_case b09-alpine-php8-eol "$ALP322" 2 "$(apk_rename php8 8.0.30-r0)" "Alpine 한 자리 이름 php8 8.0.30-r0 — 지원 끝"
run_case b10-deb-epoch "$DEB12" 6 "$(deb_set 8.2 1:8.2.35-1~deb12u1)" "판 줄 1:8.2.35-1~deb12u1 — epoch 가 붙어 고친 판과 견주지 못한다(0.1.4)"
run_case b11-deb-epoch-eol "$DEB12" 2 "$(deb_set 8.2 1:8.1.31-1)" "판 줄 1:8.1.31-1 — epoch 가 붙어도 지원 끝(8.1)의 2 가 앞선다(0.1.4)"
run_case b12-deb-fixed-no-md5sums "$DEB12" 6 \
    "$(deb_set 8.2 8.2.36-1~deb12u1) && rm -f /var/lib/dpkg/info/php8.2-cli.md5sums /var/lib/dpkg/info/php8.2-cli:*.md5sums && ! ls /var/lib/dpkg/info/php8.2-cli*.md5sums >/dev/null 2>&1" \
    "고친 판 8.2.36 · php8.2-cli 의 .md5sums 를 지움 — /usr/bin/php8.2 가 패키지 기록에 없다(0.1.4)"
# 빈 rpm — RPM 줄의 대조 둘과 epoch(0.1.4 · 8.2 이상은 공급사를 보지 않는다 — 상류 판으로 센다).
RH="'Red Hat, Inc.'"
REMI="'Remi'\\''s RPM repository <https://rpms.remirepo.net/>'"
run_case b13-rpm-8235 "$RPMB" 2 "sh /b/rpm-put.sh php-cli 8.2.35 1.el9 $RH" "빈 rpm php-cli 8.2.35-1.el9 — 고친 판 아래(RPM 줄의 대조 · 0.1.4)"
run_case b14-rpm-8236 "$RPMB" 0 "sh /b/rpm-put.sh php-cli 8.2.36 1.el9 $RH" "빈 rpm php-cli 8.2.36-1.el9 — 고친 판(상류 번호를 따르는 RPM · 0.1.4)"
run_case b15-rpm-epoch "$RPMB" 6 "sh /b/rpm-put.sh php-cli 1:8.2.35 1.el9 $RH" \
    "빈 rpm php-cli 1:8.2.35-1.el9 — epoch 가 붙어 고친 판과 견주지 못한다(0.1.4)"
# 합친 bin 의 메아리 — 패키지가 적은 파일이 다른 bin 자리에 한 번 더 온다(사본으로 흉내 · 0 갈래 'RPM 계열 합친 bin' 의 칸).
run_case b16-rpm-merged-bin-echo "$RPMB" 0 \
    "sh /b/rpm-put.sh php-fpm 8.2.36 1.el9 $RH /usr/bin/php-fpm && cp /usr/bin/php-fpm /usr/sbin/php-fpm" \
    "고친 php-fpm 이 깐 /usr/bin/php-fpm 의 메아리 /usr/sbin/php-fpm(합친 bin · 0.1.2) — 세지 않는다"
run_case b17-rpm-sbin-record-echo "$RPMB" 0 \
    "sh /b/rpm-put.sh php-fpm 8.2.36 1.el9 $RH /usr/sbin/php-fpm && cp /usr/sbin/php-fpm /usr/bin/php-fpm" \
    "고친 php-fpm 이 /usr/sbin/php-fpm 으로 적은 파일의 메아리 /usr/bin/php-fpm(옛 꼴 기록 · 0.1.4) — 세지 않는다"
# AlmaLinux 10 의 저장소 php-cli — EL10 의 rpm 은 헤더마다 SOURCERPM 을 두 번 적어, 공개본 1.25.3 의 소유 대조는 DB 전체를 버리고
# 다 보지 못함(6)이었다(#166 · 엔진 1.25.4 에서 고침). 소유를 실제로 읽었는지는 F1 이 결과 파일로 본다.
run_case b18-alma10-default "$ALMA10_ID" 0 ":" \
    "AlmaLinux 10.3 의 AppStream php-cli(ALSA-2026:102300 · 8.3.37-1.el10_3 이상) — EL10 패키지 DB 의 소유 대조"
run_case b19-alma10-8336 "$ALMA10_ID-php8336" 2 ":" "AlmaLinux 10.2 vault 의 php-cli 8.3.36-1.el10_2"
run_case b20-u2204-default "$UB2204" 0 ":" "깐 그대로 — $V_UB2204(0.1.4 는 2 · 0.2.0 은 6 이었다)"
run_case b21-u2604-default "$UB2604" 6 ":" "깐 그대로 — $V_UB2604(0.1.4 는 2 였다)"
run_case b22-rocky8-default "$RK8" 0 ":" "깐 그대로 — ${V_RK8%%|*}(0.1.4 는 2 였다)"
run_case b23-oracle9-default "$ORA9" 0 ":" "깐 그대로 — ${V_ORA9%%|*}(0.1.4 는 2 였다)"
run_case b24-alma9-default "$AL9" 0 ":" "깐 그대로 — ${V_AL9%%|*}(0.1.4 는 2 였다)"
run_case b25-stream9-default "$CS9" 6 ":" "깐 그대로 — ${V_CS9%%|*}(CVE 공지를 내지 않는 곳 · 0.1.4 는 2 였다)"
run_case b26-two-fixed-unknown "$RPMB" 6 \
    "sh /b/rpm-put.sh php-cli 8.0.30 8.el9_9.2 $RH && sh /b/rpm-put.sh php81-php-cli 8.1.34 9.el9.remi $REMI" \
    "고친 RHEL 의 8.0 과 Remi 의 8.1 이 함께 — 고친 판이 모르는 판을 가리지 않는다"
run_case b27-two-vuln-unknown "$RPMB" 2 \
    "sh /b/rpm-put.sh php-cli 8.0.30 8.el9_8.1 $RH && sh /b/rpm-put.sh php81-php-cli 8.1.34 9.el9.remi $REMI" \
    "고치지 않은 RHEL 의 8.0 과 Remi 의 8.1 이 함께 — 취약이 앞선다"

settle
echo "── D. dpkg — 고친 첫 판과 바로 앞 판 ──"
# 이름|기대|패키지|판|메모 — PHP 없는 바탕의 패키지 기록에 칸 하나를 덧붙이고 재고 되돌린다. 덧붙인 뒤 그 판이 읽히는지 본다(아니면 97).
cat >"$W/b/deb-rows.txt" <<'ROWS'
d01-u2604-prev|2|php8.5-cli|8.5.4-0ubuntu1.6|Ubuntu 26.04 · USN-9185-2 바로 앞(한 건이 빠졌던 첫 고침)
d02-u2604-fixed|6|php8.5-cli|8.5.4-0ubuntu1.8|Ubuntu 26.04 · USN-9185-2 — 한 건의 고침을 확인하지 못함
d03-u2610-prev|2|php8.5-fpm|8.5.9-0ubuntu2.2|Ubuntu 26.10 · USN-9185-2 바로 앞(한 건이 빠졌던 첫 고침)
d04-u2610-fixed|6|php8.5-fpm|8.5.9-0ubuntu2.4|Ubuntu 26.10 · USN-9185-2 — 한 건의 고침을 확인하지 못함
d05-u2610-devel|2|php8.5-cli|8.5.9-0ubuntu1|Ubuntu 26.10 의 개발 때 판 — 고치기 전
d06-u2704-devel|6|php8.5-cli|8.5.9-0ubuntu3|개발 중인 Ubuntu 27.04 — 26.10 과 같은 고침이 든 판
d07-u2404-prev|2|php8.3-cli|8.3.6-0ubuntu0.24.04.13|Ubuntu 24.04 · USN-9185-1 바로 앞
d08-u2404-fixed|0|php8.3-cli|8.3.6-0ubuntu0.24.04.14|Ubuntu 24.04 · USN-9185-1
d09-u2404-first|2|php8.3-cli|8.3.6-0maysync1|Ubuntu 24.04 의 첫 판
d10-u2410-last|2|php8.3-cli|8.3.11-0ubuntu0.24.10.5|Ubuntu 24.10 의 마지막 판 — 지원 끝 · 24.04 의 고친 판보다 높게 견줘진다
d11-u2510-last|2|php8.4-cli|8.4.11-1ubuntu1.2|Ubuntu 25.10 의 마지막 판 — 지원 끝
d12-u2204-prev|2|php8.1-cli|8.1.2-1ubuntu2.28|Ubuntu 22.04 · USN-9185-1 바로 앞
d13-u2204-notice|2|php8.1-cli|8.1.2-1ubuntu2.29|Ubuntu 22.04 · USN-9185-1 — 한 건(CVE-2026-129289)이 남은 판
d14-u2204-transitional|2|libapache2-mod-php7.4|8.1.2-1ubuntu2.30|Ubuntu 22.04 의 전환용 빈 패키지 — 이름은 7.4 인데 판은 8.1 · USN-9924-1 바로 앞
d15-u2304-last|2|php8.1-fpm|8.1.12-1ubuntu4.3|Ubuntu 23.04 의 마지막 판 — 지원 끝 · 22.04 의 판보다 높게 견줘진다
d16-u2004-public|2|php7.4-cli|7.4.3-4ubuntu2.29|Ubuntu 20.04 — 공개 저장소의 마지막 판(ESM 없음)
d17-u2004-esm-prev|2|php7.4-cli|7.4.3-4ubuntu2.29+esm5|Ubuntu 20.04 ESM · USN-9185-1 바로 앞
d18-u2004-esm|6|php7.4-cli|7.4.3-4ubuntu2.29+esm6|Ubuntu 20.04 ESM · USN-9185-1 — 소스를 볼 수 없음
d19-u2104-last|2|php7.4-cli|7.4.16-1ubuntu2.3|Ubuntu 21.04 의 마지막 판 — 지원 끝 · 20.04 의 판보다 높게 견줘진다
d20-u1804-esm-prev|2|php7.2-fpm|7.2.24-0ubuntu0.18.04.17+esm14|Ubuntu 18.04 ESM · USN-9185-1 바로 앞
d21-u1804-esm|6|php7.2-fpm|7.2.24-0ubuntu0.18.04.17+esm15|Ubuntu 18.04 ESM · USN-9185-1 — 소스를 볼 수 없음
d22-u1904-last|2|php7.2-cli|7.2.24-0ubuntu0.19.04.2|Ubuntu 19.04 의 마지막 판 — 지원 끝 · 상류 번호가 18.04 와 같다
d23-u1604-esm-prev|2|php7.0-cgi|7.0.33-0ubuntu0.16.04.16+esm22|Ubuntu 16.04 ESM · USN-9185-1 바로 앞
d24-u1604-esm|6|php7.0-cgi|7.0.33-0ubuntu0.16.04.16+esm23|Ubuntu 16.04 ESM · USN-9185-1 — 소스를 볼 수 없음
d25-u1404-esm-prev|2|libapache2-mod-php5|5.5.9+dfsg-1ubuntu4.29+esm18|Ubuntu 14.04 ESM · USN-9185-1 바로 앞
d26-u1404-esm|6|libapache2-mod-php5|5.5.9+dfsg-1ubuntu4.29+esm19|Ubuntu 14.04 ESM · USN-9185-1 — 소스를 볼 수 없음
d27-u1204-last|2|libapache2-mod-php5|5.3.10-1ubuntu3.48|Ubuntu 12.04 의 마지막 판 — 지원 끝
d28-deb13-prev|2|php8.4-cli|8.4.27-1~deb13u1|Debian 13 — 고친 판 바로 앞
d29-deb13-fixed|0|php8.4-cli|8.4.28-1~deb13u1|Debian 13 의 고친 판
d30-sid-prev|2|php8.4-cli|8.4.27-1|Debian unstable — 고친 판 바로 앞
d31-sid-fixed|0|php8.4-cli|8.4.28-2|Debian unstable 의 고친 판
d32-deb11-last|2|php7.4-fpm|7.4.33-1+deb11u12|Debian 11 — 공개 저장소의 마지막 판(지원 끝)
d33-deb11-elts-prev|2|php7.4-fpm|7.4.33-1+deb11u14|Debian 11 — 연장 지원(ELTS) ELA-1891-1 바로 앞
d34-deb11-elts|0|php7.4-fpm|7.4.33-1+deb11u15|Debian 11 — 연장 지원(ELTS) ELA-1891-1
d35-deb10-elts-prev|2|php7.3-cli|7.3.31-1~deb10u16|Debian 10 — 연장 지원(ELTS) ELA-1892-1 바로 앞
d36-deb10-elts|0|php7.3-cli|7.3.31-1~deb10u17|Debian 10 — 연장 지원(ELTS) ELA-1892-1
d37-deb9-elts-prev|2|libapache2-mod-php7.0|7.0.33-0+deb9u26|Debian 9 — 연장 지원(ELTS) ELA-1893-1 바로 앞
d38-deb9-elts|0|libapache2-mod-php7.0|7.0.33-0+deb9u27|Debian 9 — 연장 지원(ELTS) ELA-1893-1
d39-deb8-last|2|php5-cli|5.6.40+dfsg-0+deb8u23|Debian 8 의 마지막 판 — 연장 지원도 끝
d40-sid-old81|2|php8.1-cli|8.1.12-1+b1|Debian unstable 에 있던 8.1 — 고친 판 없음 · 다시 지은 꼬리(+b1)
d41-sury-81|6|php8.1-fpm|8.1.34-20+debsuryorg12.1+1|deb.sury.org 의 8.1 — 고친 판을 모른다
d42-sury-74-epoch|6|php7.4-cli|1:7.4.33-43+debsuryorg12.1+1|deb.sury.org 의 7.4 — epoch 가 붙은 꼴
d43-sury-73-old|6|php7.3-cli|7.3.33-35+0~20261021.144+debian11~1.gbpecf76f|deb.sury.org 의 옛 꼴 — Debian 10 의 고친 판보다 높게 견줘진다
d44-sury-83-prev|2|php8.3-cli|8.3.36-1+debsuryorg12.1+1|deb.sury.org 의 8.3 — 상류의 고친 판 아래
d45-sury-83-fixed|0|php8.3-cli|8.3.38-1+debsuryorg12.1+1|deb.sury.org 의 8.3 — 상류의 고친 판 이상
d46-ppa-74|6|php7.4-cli|1:7.4.33-37+ubuntu22.04.1+deb.sury.org+1|배포판 밖 저장소(PPA)의 7.4 — 고친 판을 모른다
d47-freexian-lts|6|php7.4-cli|1:7.4.30-1+freexian11.1+php+1|Freexian 의 PHP LTS — 고친 판을 모른다(구독 저장소)
d48-u2110-build1|2|php8.0-cli|8.0.8-1build1|Ubuntu 21.10 이 처음 낸 판 — 지원 끝 · Ubuntu 자신의 다시 지은 꼴(build1)
d49-u2204-esm-shape|0|php8.1-cli|8.1.2-1ubuntu2.31+esm1|Ubuntu 22.04 가 ESM 으로 넘어간 뒤의 꼴 — 아직 나온 적 없는 판(꼴만 본다)
d50-deb11-elts-rebuild|0|php7.4-fpm|7.4.33-1+deb11u15+b1|Debian 11 ELTS 의 고친 판을 다시 지은 꼴(+b1) — 아직 나온 적 없는 판(꼴만 본다)
d51-u2204-fixed|0|php8.1-fpm|8.1.2-1ubuntu2.31|Ubuntu 22.04 · USN-9924-1 — 남은 한 건까지 고친 판
ROWS
cat >"$W/b/deb-loop.sh" <<'LOOP'
st=/var/lib/dpkg/status
cp "$st" /tmp/status.orig
while IFS='|' read -r n w pkg ver m; do
    d=/r/$n
    mkdir -p "$d"
    printf 'Package: %s\nStatus: install ok installed\nPriority: optional\nSection: php\nMaintainer: placeholder <root@localhost>\nArchitecture: amd64\nVersion: %s\nDescription: placeholder\n\n' \
        "$pkg" "$ver" >>"$st"
    if [ "$(dpkg-query -W -f='${Version}' "$pkg" 2>"$d/setup.log")" = "$ver" ]; then
        REMEDY_LANG=ko LANG=C.UTF-8 /b/remedy scan --plugin "/b/plugins/$1/plugin.yaml" --out-dir "$d/out" >"$d/screen.txt" 2>&1 </dev/null
        echo $? >"$d/rc"
    else
        echo 97 >"$d/rc"
    fi
    # 되돌리지 못하면 다음 경우가 섞인다 — 거기서 멈춘다(남은 경우는 결과가 없어 99 로 실패한다).
    cp /tmp/status.orig "$st" || break
done < <(awk -v n="$2" -v k="$3" 'NR % n == k' /b/deb-rows.txt)
chmod -R a+rX /r
LOOP
for k in $(seq 0 $((JOBS - 1))); do
    docker run --rm --pull=never --network none -v "$W/b:/b:ro" -v "$W/res:/r" "$DEBIAN12" \
        bash /b/deb-loop.sh "$RULE" "$JOBS" "$k" </dev/null >"$OUT/deb-loop-$k.log" 2>&1 &
done
wait
while IFS='|' read -r n w pkg ver m; do
    keep_case "$n" "$w" "$pkg $ver — $m"
done <"$W/b/deb-rows.txt"

echo "── E. apk — 고친 첫 판과 바로 앞 판 ──"
while IFS='|' read -r n w pkg ver m; do
    run_case "$n" "$ALP322" "$w" "$(apk_rename "$pkg" "$ver")" "$pkg $ver — $m"
done <<'ROWS'
e01-edge-php81-prev|2|php81|8.1.34-r7|Alpine edge 의 php81 — 고친 판 바로 앞
e02-edge-php81-fixed|0|php81|8.1.34-r8|Alpine edge 의 php81 — 옛 계열에 고침을 넣은 첫 판(0.1.4 는 2 였다)
e03-alp319-php81|2|php81|8.1.34-r0|Alpine 3.19 의 php81 마지막 판 — 지원 끝
e04-php82-prev|2|php82|8.2.35-r0|Alpine 의 php82 — 고친 판 바로 앞
e05-php82-fixed|0|php82|8.2.36-r0|Alpine 의 php82 — 고친 판
e06-php84-prev|2|php84|8.4.27-r1|Alpine 의 php84 — 고친 판 바로 앞
e07-php84-fixed|0|php84|8.4.28-r0|Alpine 의 php84 — 고친 판
e08-php85-prev|2|php85|8.5.12-r1|Alpine 의 php85 — 고친 판 바로 앞
e09-php85-fixed|0|php85|8.5.13-r0|Alpine 의 php85 — 고친 판
e10-alp315-php7|2|php7|7.4.33-r1|Alpine 3.15 의 php7 마지막 판 — 지원 끝
ROWS

settle
echo "── R. rpm — 고친 첫 판과 바로 앞 판 ──"
# 이름|기대|공급사|패키지|판|릴리스|메모 — 빈 rpm(이름 · 판 · 공급사만)을 지어 넣고 재고 지운다(`rpm-put.sh` 가 넣은 뒤 공급사 · 판이
# 그대로 읽히는지 본다 — 아니면 97).
cat >"$W/b/rpm-rows.txt" <<'ROWS'
r001-rhel99-prev|2|RH|php-cli|8.0.30|8.el9_8.1|RHEL 9.9 · RHSA-2026:102297 · 9.8 · RHSA-2026:103492 바로 앞
r002-rhel99-fixed|0|RH|php-cli|8.0.30|8.el9_9.2|RHEL 9.9 · RHSA-2026:102297
r003-rhel98-fixed|0|RH|php-cli|8.0.30|8.el9_8.2|RHEL 9.8 · RHSA-2026:103492
r004-rhel97-last|2|RH|php-cli|8.0.30|5.el9_7|RHEL 9.7 의 마지막 판 — 9.6 의 고친 판보다 높게 견줘진다
r005-rhel96-prev|2|RH|php-cli|8.0.30|3.el9_6.2|RHEL 9.6 · RHSA-2026:103495 바로 앞
r006-rhel96-fixed|0|RH|php-cli|8.0.30|3.el9_6.3|RHEL 9.6 · RHSA-2026:103495
r007-rhel95-last|2|RH|php-cli|8.0.30|1.el9_2|RHEL 9.3 ~ 9.5 의 마지막 판
r008-rhel94-prev|2|RH|php-cli|8.0.30|1.el9_4.2|RHEL 9.4 · RHSA-2026:102855 바로 앞
r009-rhel94-fixed|6|RH|php-cli|8.0.30|1.el9_4.3|RHEL 9.4 · RHSA-2026:102855 — CVE 하나의 상태가 없다
r010-rhel92-prev|2|RH|php-cli|8.0.30|1.el9_2.2|RHEL 9.2 · RHSA-2026:102847 바로 앞
r011-rhel92-fixed|6|RH|php-cli|8.0.30|1.el9_2.3|RHEL 9.2 · RHSA-2026:102847 — CVE 하나의 상태가 없다
r012-rhel91-last|2|RH|php-cli|8.0.27|1.el9_1|RHEL 9.1 의 마지막 판
r013-rhel90-last|2|RH|php-cli|8.0.13|2.el9_0.1|RHEL 9.0 의 마지막 판
r014-rhel9-nominor|2|RH|php-cli|8.0.30|2.el9|RHEL 9 의 부 판 꼬리가 없는 판 — 9.4 의 고친 판보다 높게 견줘진다
r015-rhel9-81|2|RH|php-cli|8.1.32|1.module+el9.5.0+23047+aadb97d2|RHEL 9 php:8.1 — 지원 끝 · 8.0 의 고친 판보다 높게 견줘진다
r016-rhel810-prev|2|RH|php-cli|7.4.33|8.module+el8.10.0+25117+30337cca|RHEL 8.10 php:7.4 · RHSA-2026:100991 바로 앞
r017-rhel810-fixed|0|RH|php-cli|7.4.33|9.module+el8.10.0+25371+681fa571|RHEL 8.10 php:7.4 · RHSA-2026:100991
r018-rhel810-later|0|RH|php-cli|7.4.33|10.module+el8.10.0+25613+e54aa3a7|RHEL 8.10 php:7.4 — 12월의 판(개정이 두 자리)
r019-rhel88-prev|2|RH|php-cli|7.4.33|1.module+el8.8.0+25148+55cf9df9.2|RHEL 8.8 php:7.4 · RHSA-2026:102713 바로 앞
r020-rhel88-fixed|6|RH|php-cli|7.4.33|1.module+el8.8.0+25407+f18f08e0.3|RHEL 8.8 php:7.4 · RHSA-2026:102713 — CVE 하나의 상태가 없다
r021-rhel86-prev|2|RH|php-cli|7.4.19|4.module+el8.6.0+25157+c2ff122e.3|RHEL 8.6 php:7.4 · RHSA-2026:102823 바로 앞
r022-rhel86-fixed|6|RH|php-cli|7.4.19|4.module+el8.6.0+25408+6cada03c.4|RHEL 8.6 php:7.4 · RHSA-2026:102823 — CVE 하나의 상태가 없다
r023-rhel84-prev|2|RH|php-cli|7.4.6|5.module+el8.4.0+25156+e0c98721.3|RHEL 8.4 php:7.4 · RHSA-2026:103276 바로 앞
r024-rhel84-fixed|6|RH|php-cli|7.4.6|5.module+el8.4.0+25409+c1873b4e.4|RHEL 8.4 php:7.4 · RHSA-2026:103276 — CVE 하나의 상태가 없다
r025-rhel87-last|2|RH|php-cli|7.4.30|1.module+el8.7.0+15886+8e29b882|RHEL 8.7 php:7.4 의 마지막 판 — 8.6 의 고친 판보다 높게 견줘진다
r026-rhel85-last|2|RH|php-cli|7.4.19|1.module+el8.5.0+11143+cc873159|RHEL 8.5 php:7.4 의 마지막 판 — 8.4 의 고친 판보다 높게 견줘진다
r027-rhel8-80|2|RH|php-cli|8.0.30|1.module+el8.8.0+20302+42d2b711|RHEL 8 php:8.0 — 지원 끝
r028-rhel8-73|2|RH|php-cli|7.3.20|1.module+el8.2.0+7373+b272fdef|RHEL 8 php:7.3 — 지원 끝
r029-rhel8-72|2|RH|php-cli|7.2.24|1.module+el8.2.0+4601+7c76a223|RHEL 8 php:7.2 — 지원 끝
r030-rhel7-partial|2|RH|php-cli|5.4.16|48.el7_9.2|RHEL 7 연장 지원 · RHSA-2026:101337 — 한 건이 남은 판
r031-rhel7-fixed|0|RH|php-cli|5.4.16|48.el7_9.3|RHEL 7 연장 지원 · RHSA-2026:103525
r032-rhel6-last|2|RH|php-cli|5.3.3|50.el6_10|RHEL 6 의 마지막 판
r033-rhscl-73|2|RH|rh-php73-php-cli|7.3.33|1.el7|RHEL 7 의 소프트웨어 컬렉션 — 지원 끝
r034-rhel9-82-prev|2|RH|php-fpm|8.2.35|1.module+el9.8.0+25111+a1450321|RHEL 9 php:8.2 — 고친 판 바로 앞
r035-rhel9-82-fixed|0|RH|php-fpm|8.2.36|1.module+el9.9.0+25365+396707ba|RHEL 9.9 php:8.2 의 고친 판
r036-rhel10-prev|2|RH|php-cli|8.3.36|1.el10_2|RHEL 10 — 고친 판 바로 앞
r037-rhel10-fixed|0|RH|php-cli|8.3.37|1.el10_3|RHEL 10.3 의 고친 판
r038-rhel10-84-prev|2|RH|php8.4-cli|8.4.27|2.el10_3.1|RHEL 10 의 php8.4 — 고친 판 바로 앞
r039-rhel10-84-fixed|0|RH|php8.4-cli|8.4.28|1.el10_3|RHEL 10.3 의 php8.4 — 고친 판
r040-rhel-hum-fixed|0|RH|php-cli|8.5.13|0.1.hum1|Red Hat Hardened Images — 개정이 0.1 로 시작하는 고친 판
r041-rocky9-prev|2|RK|php-cli|8.0.30|8.el9_8.1|Rocky 9 — 고친 첫 판 바로 앞
r042-rocky9-early|0|RK|php-cli|8.0.30|8.el9_9.1.0.1|Rocky 9 의 임시 수정판 — 고친 첫 판
r043-rocky9-fixed|0|RK|php-cli|8.0.30|8.el9_9.2|Rocky 9 · RLSA-2026:102297
r044-rocky9-81|2|RK|php-cli|8.1.32|1.module+el9.7.0+40003+454ed3c4|Rocky 9 php:8.1 — 지원 끝
r045-rocky8-prev|2|RK8|php-cli|7.4.33|8.module+el8.10.0+40393+c071e357|Rocky 8 php:7.4 — 고친 첫 판 바로 앞
r046-rocky8-early|0|RK8|php-cli|7.4.33|8.module+el8.10.0+40472+363a2c29.0.1|Rocky 8 php:7.4 의 임시 수정판 — 고친 첫 판
r047-rocky8-fixed|0|RK8|php-cli|7.4.33|9.module+el8.10.0+40479+a65e1b9e|Rocky 8 php:7.4 · RLSA-2026:100991
r048-rocky8-72|2|RK8|php-cli|7.2.24|1.module+el8.4.0+413+c9202dda|Rocky 8 의 기본 스트림 7.2 — 지원 끝
r049-rocky8-80|2|RK8|php-cli|8.0.30|1.module+el8.10.0+1605+02e07af7|Rocky 8 php:8.0 — 지원 끝
r050-rocky8-82-prev|2|RK8|php-cli|8.2.35|1.module+el8.10.0+40394+d21b33fb|Rocky 8 php:8.2 — 고친 첫 판 바로 앞
r051-rocky8-82-early|0|RK8|php-cli|8.2.35|1.module+el8.10.0+40473+6f592aac.0.1|Rocky 8 php:8.2 의 임시 수정판
r052-rocky9-82-prev|2|RK|php-cli|8.2.35|1.module+el9.8.0+40395+2f706e64|Rocky 9 php:8.2 — 고친 첫 판 바로 앞
r053-rocky9-82-early|0|RK|php-cli|8.2.35|1.module+el9.9.0+40474+554e1069.0.1|Rocky 9 php:8.2 의 임시 수정판
r054-rocky9-83-prev|2|RK|php-cli|8.3.36|1.module+el9.8.0+40396+4e680bb7|Rocky 9 php:8.3 — 고친 첫 판 바로 앞
r055-rocky9-83-early|0|RK|php-cli|8.3.36|1.module+el9.9.0+40475+972eba12.0.1|Rocky 9 php:8.3 의 임시 수정판
r056-rocky9-84-prev|2|RK|php-cli|8.4.27|1.module+el9.9.0+40418+929a11b6|Rocky 9 php:8.4 — 고친 첫 판 바로 앞
r057-rocky9-84-early|0|RK|php-cli|8.4.27|1.module+el9.9.0+40476+dc5d3092.0.1|Rocky 9 php:8.4 의 임시 수정판
r058-rocky10-prev|2|RK|php-cli|8.3.36|1.el10_2|Rocky 10 — 고친 첫 판 바로 앞
r059-rocky10-early|0|RK|php-cli|8.3.36|1.el10_3.0.1|Rocky 10 의 임시 수정판
r060-rocky10-84-prev|2|RK|php8.4-cli|8.4.27|2.el10_3.1|Rocky 10 의 php8.4 — 고친 첫 판 바로 앞
r061-rocky10-84-early|0|RK|php8.4-cli|8.4.27|2.el10_3.1.0.1|Rocky 10 의 php8.4 — 임시 수정판
r062-alma9-october|2|AL|php-cli|8.0.30|8.el9_8.alma.1|AlmaLinux 9 의 10월 자체 수정판 — 11월 고침 없음
r063-alma9-prev|2|AL|php-cli|8.0.30|8.el9_8.1|AlmaLinux 9 — 고친 첫 판 바로 앞
r064-alma9-early|0|AL|php-cli|8.0.30|8.el9_8.1.alma.1|AlmaLinux 9 의 자체 수정판 — 고친 첫 판
r065-alma9-fixed|0|AL|php-cli|8.0.30|8.el9_9.2|AlmaLinux 9 · ALSA-2026:102297
r066-alma8-prev|2|AL|php-cli|7.4.33|8.module_el8.10.0+4321+cf5fd4bb|AlmaLinux 8 php:7.4 — 고친 첫 판 바로 앞
r067-alma8-early|0|AL|php-cli|7.4.33|8.module_el8.10.0+4379+4cffe92b.alma.1|AlmaLinux 8 php:7.4 의 자체 수정판 — 고친 첫 판
r068-alma8-fixed|0|AL|php-cli|7.4.33|9.module_el8.10.0+4385+9e3d9df0|AlmaLinux 8 php:7.4 · ALSA-2026:100991
r069-alma8-72|2|AL|php-cli|7.2.24|1.module_el8.10.0+4315+7b734bf3.alma.1|AlmaLinux 8 php:7.2 — 지원 끝(10월 자체 수정판)
r070-alma8-73|2|AL|php-cli|7.3.20|1.module_el8.10.0+4316+90ea5fe5.alma.1|AlmaLinux 8 php:7.3 — 지원 끝(10월 자체 수정판)
r071-alma8-80|2|AL|php-cli|8.0.30|1.module_el8.10.0+4319+26f10322.alma.1|AlmaLinux 8 php:8.0 — 지원 끝(10월 자체 수정판)
r072-alma9-81|2|AL|php-cli|8.1.32|1.module_el9.8.0+326+528679fc.alma.1|AlmaLinux 9 php:8.1 — 지원 끝(10월 자체 수정판)
r073-alma8-82-october|2|AL|php-cli|8.2.33|1.module_el8.10.0+4320+c30d6dbb.alma.1|AlmaLinux 8 php:8.2 의 10월 자체 수정판 — 11월 고침 없음
r074-alma8-82-prev|2|AL|php-cli|8.2.35|1.module_el8.10.0+4323+fc907035|AlmaLinux 8 php:8.2 — 고친 첫 판 바로 앞
r075-alma8-82-early|0|AL|php-cli|8.2.35|1.module_el8.10.0+4381+cf144917.alma.1|AlmaLinux 8 php:8.2 의 자체 수정판
r076-alma9-82-prev|2|AL|php-cli|8.2.35|1.module_el9.8.0+329+e5668d75|AlmaLinux 9 php:8.2 — 고친 첫 판 바로 앞
r077-alma9-82-early|0|AL|php-cli|8.2.35|1.module_el9.9.0+360+bfa5da00.alma.1|AlmaLinux 9 php:8.2 의 자체 수정판
r078-alma9-83-prev|2|AL|php-cli|8.3.36|1.module_el9.8.0+330+fdc30075|AlmaLinux 9 php:8.3 — 고친 첫 판 바로 앞
r079-alma9-83-early|0|AL|php-cli|8.3.36|1.module_el9.9.0+361+ab310fe6.alma.1|AlmaLinux 9 php:8.3 의 자체 수정판
r080-alma9-84-prev|2|AL|php-cli|8.4.27|1.module_el9.9.0+340+d5af24ac|AlmaLinux 9 php:8.4 — 고친 첫 판 바로 앞
r081-alma9-84-early|0|AL|php-cli|8.4.27|1.module_el9.9.0+362+e3c29387.alma.1|AlmaLinux 9 php:8.4 의 자체 수정판
r082-alma10-early|0|AL|php-cli|8.3.36|1.el10_2.alma.1|AlmaLinux 10 의 자체 수정판(바로 앞 판은 b19)
r083-alma10-84-prev|2|AL|php8.4-cli|8.4.27|2.el10_3.1|AlmaLinux 10 의 php8.4 — 고친 첫 판 바로 앞
r084-alma10-84-early|0|AL|php8.4-cli|8.4.27|2.el10_3.1.alma.1|AlmaLinux 10 의 php8.4 — 자체 수정판
r085-kitten-fixed|0|AL|php-cli|8.3.37|1.el10|AlmaLinux Kitten 10 의 고친 판
r086-oracle9-prev|2|OR|php-cli|8.0.30|8.el9_8.1|Oracle 9 · ELSA-2026-102297 바로 앞
r087-oracle9-fixed|0|OR|php-cli|8.0.30|8.el9_9.2|Oracle 9 · ELSA-2026-102297
r088-oracle8-prev|2|OR|php-cli|7.4.33|8.module+el8.10.0+91080+9785160d|Oracle 8 php:7.4 · ELSA-2026-100991 바로 앞
r089-oracle8-fixed|0|OR|php-cli|7.4.33|9.module+el8.10.0+91140+a813a6fa|Oracle 8 php:7.4 · ELSA-2026-100991
r090-oracle8-80|2|OR|php-cli|8.0.30|1.module+el8.8.0+21196+6feda386|Oracle 8 php:8.0 — 지원 끝
r091-oracle9-81|2|OR|php-cli|8.1.32|1.module+el9.5.0+90557+5e9037e7|Oracle 9 php:8.1 — 지원 끝
r092-oracle7-prev|2|OR|php-cli|5.4.16|48.0.1.el7|Oracle 7 연장 지원 — RHEL 7 의 고친 판보다 높게 견줘진다
r093-oracle7-one|2|OR|php-cli|5.4.16|48.0.3.el7|Oracle 7 연장 지원 · ELSA-2026-103525 — 한 건만 고침
r094-stream9-prev|6|CS|php-cli|8.0.30|9.el9|CentOS Stream 9 — CVE 공지를 내지 않는다
r095-stream9-82|2|CS|php-cli|8.2.35|1.module_el9+1447+c2e1e9ab|CentOS Stream 9 php:8.2 — 상류의 고친 판 아래
r096-stream10-prev|2|KO|php-cli|8.3.36|1.el10|CentOS Stream 10 — 상류의 고친 판 아래(공급사 칸이 Koji)
r097-stream10-fixed|0|CS|php-cli|8.3.37|1.el10|CentOS Stream 10 — 상류의 고친 판
r098-stream8-last|2|CS|php-cli|7.4.33|1.module_el8+782+1d7d8122|CentOS Stream 8 의 마지막 판 — 지원 끝
r099-centos8-last|2|CS|php-cli|7.4.19|1.module_el8.5.0+815+1c4fd2e5|CentOS 8 의 마지막 판 — 지원 끝
r100-centos7-last|2|CS|php-cli|5.4.16|48.el7|CentOS 7 의 마지막 판 — 지원 끝
r101-sle15-php8-prev|2|SU|php8-cli|8.0.30|150400.4.80.1|SLE 15 SP4 · SP5 의 php8 — SUSE-SU-2026:5389-1 바로 앞
r102-sle15-php8-fixed|0|SU|php8-cli|8.0.30|150400.4.83.1|SLE 15 SP4 · SP5 의 php8 · SUSE-SU-2026:5389-1
r103-sle15-php7-prev|2|SU|apache2-mod_php7|7.4.33|150400.4.81.1|SLE 15 의 php7 — SUSE-SU-2026:5399-1 바로 앞
r104-sle15-php7-fixed|0|SU|apache2-mod_php7|7.4.33|150400.4.84.1|SLE 15 의 php7 · SUSE-SU-2026:5399-1
r105-leap156-php7|2|SU|php7-cli|7.4.33|150400.4.55.1|openSUSE Leap 15.6 의 php7 마지막 판 — 지원 끝
r106-sle15-sp3-php7|2|SU|php7|7.4.33|150200.3.76.1|SLE 15 SP3 의 마지막 판 — 지원 끝
r107-sle12-php74|2|SU|php74|7.4.33|1.74.1|SLE 12 의 php74 마지막 판 — 고친 판 없음
r108-al2023-81|2|AM|php8.1-cli|8.1.34|1.amzn2023.0.1|Amazon Linux 2023 의 php8.1 — 고친 판 없음
r109-al2023-84-prev|2|AM|php8.4-cli|8.4.27|1.amzn2023.0.1|Amazon Linux 2023 의 php8.4 — 고친 판 바로 앞
r110-al2023-84-fixed|0|AM|php8.4-cli|8.4.28|1.amzn2023.0.1|Amazon Linux 2023 의 php8.4 — 고친 판
r111-al2-54|2|AM|php-cli|5.4.16|46.amzn2.0.8|Amazon Linux 2 의 5.4 — 고친 판 없음
r112-al2-74|2|AM|php-cli|7.4.33|1.amzn2|Amazon Linux 2 Extras 의 7.4 — 고친 판 없음
r113-fedora-old|2|FE|php-cli|8.1.27|1.fc37|지원이 끝난 Fedora 의 8.1
r114-remi-81|6|RE|php81-php-cli|8.1.34|9.el9.remi|Remi 의 8.1 — 고친 판을 모른다
r115-remi-83-prev|2|RE|php83-php-cli|8.3.36|1.el9.remi|Remi 의 8.3 — 상류의 고친 판 아래
r116-remi-83-fixed|0|RE|php83-php-cli|8.3.38|1.el9.remi|Remi 의 8.3 — 상류의 고친 판 이상
r117-other-vendor|6|XX|php-cli|8.0.30|8.el9_9.2|모르는 공급사의 재빌드 — 판이 같아도 고침을 모른다
r118-no-vendor|6|NO|php-cli|8.0.30|8.el9_9.2|공급사 칸이 빈 rpm — 고친 판을 모른다
r119-sle15sp6-82-prev|2|SU|php8-cli|8.2.35|150600.3.39.1|SLE 15 SP6 의 php8(8.2) — 고친 판 바로 앞 · 같은 이름인 SP4 의 8.0 고친 판보다 높게 견줘진다
r120-sle15sp6-82-fixed|0|SU|php8-cli|8.2.36|150600.3.46.1|SLE 15 SP6 의 php8(8.2) · SUSE-SU-2026:5390-1
r121-obs-80|6|OB|php8-cli|8.0.30|150600.3.6|openSUSE 빌드 서비스의 개발 저장소 — 고친 판을 모른다 · SUSE 의 고친 판보다 높게 견줘진다
r122-liberty8-74|6|SU|php-cli|7.4.33|9.module+el8.10.0+25371+681fa571|SUSE Liberty Linux 8 php:7.4 — RHEL 계열의 꼴에 공급사가 SUSE(고친 판을 모른다)
r123-opensuse-vendor-php7|2|OS|php7-cli|7.4.33|150400.4.55.1|공급사 칸이 openSUSE 인 php7 — 고친 판 아래
ROWS
cat >"$W/b/rpm-loop.sh" <<'LOOP'
vendor_of() {
    case $1 in
        RH) echo "Red Hat, Inc." ;;
        RK) echo "Rocky Enterprise Software Foundation" ;;
        RK8) echo "Rocky" ;;
        AL) echo "AlmaLinux" ;;
        OR) echo "Oracle America" ;;
        OB) echo "obs://build.opensuse.org/devel:languages:php" ;;
        SU) echo "SUSE LLC <https://www.suse.com/>" ;;
        OS) echo "openSUSE" ;;
        FE) echo "Fedora Project" ;;
        AM) echo "Amazon Linux" ;;
        CS) echo "CentOS" ;;
        KO) echo "Koji" ;;
        RE) echo "Remi's RPM repository <https://rpms.remirepo.net/>" ;;
        NO) ;;
        *) echo "Example Rebuild" ;;
    esac
}
while IFS='|' read -r n w ven pkg ver rel m; do
    d=/r/$n
    mkdir -p "$d"
    if sh /b/rpm-put.sh "$pkg" "$ver" "$rel" "$(vendor_of "$ven")" >"$d/setup.log" 2>&1; then
        REMEDY_LANG=ko LANG=C.UTF-8 /b/remedy scan --plugin "/b/plugins/$1/plugin.yaml" --out-dir "$d/out" >"$d/screen.txt" 2>&1 </dev/null
        echo $? >"$d/rc"
    else
        echo 97 >"$d/rc"
    fi
    # 지우지 못하면 다음 경우가 섞인다 — 거기서 멈춘다(남은 경우는 결과가 없어 99 로 실패한다).
    rpm -e --nodeps "$pkg" >>"$d/setup.log" 2>&1 || break
    [ "$(rpm -qa --qf '%{NAME}\n' | grep -cE '^(rh-)?php|^apache2-mod_php')" = 0 ] || break
done < <(awk -v n="$2" -v k="$3" 'NR % n == k' /b/rpm-rows.txt)
chmod -R a+rX /r
LOOP
for k in $(seq 0 $((JOBS - 1))); do
    docker run --rm --pull=never --network none -v "$W/b:/b:ro" -v "$W/res:/r" "$IMG:$RPMB" \
        bash /b/rpm-loop.sh "$RULE" "$JOBS" "$k" </dev/null >"$OUT/rpm-loop-$k.log" 2>&1 &
done
wait
while IFS='|' read -r n w ven pkg ver rel m; do
    keep_case "$n" "$w" "$pkg $ver-$rel — $m"
done <"$W/b/rpm-rows.txt"

echo "── O. 공식 이미지 ──"
run_case o01-official-cli "$PHP_CLI" 2 ":" "php:8.3.36-cli — /usr/local/bin/php"
run_case o02-official-fpm "$PHP_FPM" 2 ":" "php:8.3.36-fpm — /usr/local/sbin/php-fpm"
run_case o03-official-apache "$PHP_APACHE" 2 ":" "php:8.2.35-apache — libphp.so"

settle
echo "── X. 직접 빌드 ──"
run_case x01-src-8427 "$DEBIAN12" 2 "$(bin_put /usr/local/php/bin php 'X-Powered-By: PHP/8.4.27')" "/usr/local/php/bin/php 8.4.27"
run_case x02-src-8428 "$DEBIAN12" 0 "$(bin_put /usr/local/php/bin php 'X-Powered-By: PHP/8.4.28')" "8.4.28 — 고친 판"
run_case x03-src-noversion "$DEBIAN12" 6 "$(bin_put /usr/local/php/bin php no-version-here)" "판 문자열 없음"
run_case x04-src-eol74 "$DEBIAN12" 2 "$(bin_put /opt/php/sbin php-fpm 'X-Powered-By: PHP/7.4.33')" "/opt/php/sbin/php-fpm 7.4.33 — 지원 끝"
run_case x05-local-8513 "$DEBIAN12" 0 "$(bin_put /usr/local/bin php 'X-Powered-By: PHP/8.5.13')" "/usr/local/bin/php 8.5.13 — 고친 판"
run_case x06-local-8512 "$DEBIAN12" 2 "$(bin_put /usr/local/bin php 'X-Powered-By: PHP/8.5.12')" "/usr/local/bin/php 8.5.12"
run_case x07-src-subdir "$DEBIAN12" 6 "$(bin_put /opt/php/8.3/bin php 'X-Powered-By: PHP/8.3.36')" \
    "/opt/php/8.3/bin/php 8.3.36 — 판마다 하위 폴더(내용을 담지 않아 판을 읽지 못함 · 다 보지 못함)"
# 정식 출시 전 버전(0.1.1) — 판 뒤가 글자나 -dev 면 정식 판으로 세지 않는다. 영향 판의 시험판은 그대로 취약이다.
run_case x08-local-rc "$DEBIAN12" 6 "$(bin_put /usr/local/bin php 'X-Powered-By: PHP/8.6.0RC7')" "/usr/local/bin/php 8.6.0RC7 — 시험판"
run_case x09-local-dev "$DEBIAN12" 6 "$(bin_put /usr/local/bin php 'X-Powered-By: PHP/8.6.0-dev')" "/usr/local/bin/php 8.6.0-dev — 개발 빌드"
run_case x10-local-rc-affected "$DEBIAN12" 2 "$(bin_put /usr/local/bin php 'X-Powered-By: PHP/8.5.12RC1')" "/usr/local/bin/php 8.5.12RC1 — 영향 판의 시험판"
# 실행 파일 둘의 섞임(0.1.1) — 판을 읽은 고친 판이 다른 실행 파일의 판 없음을 가리지 않는다.
run_case x11-mixed-rc "$DEBIAN12" 6 \
    "$(bin_put /usr/local/php/bin php 'X-Powered-By: PHP/8.4.28') && $(bin_put /opt/php/bin php 'X-Powered-By: PHP/8.6.0RC7')" \
    "8.4.28 + /opt/php/bin/php 8.6.0RC7"
run_case x12-mixed-noversion "$DEBIAN12" 6 \
    "$(bin_put /usr/local/php/bin php 'X-Powered-By: PHP/8.4.28') && $(bin_put /opt/php/bin php no-version-here)" \
    "8.4.28 + /opt/php/bin/php 판 없음"
run_case x13-local-named "$DEBIAN12" 6 "$(bin_put /usr/local/bin php8.3 'X-Powered-By: PHP/8.3.37')" \
    "/usr/local/bin/php8.3 8.3.37 — 판 붙은 이름(패키지 밖 · 이 점검이 버전을 읽지 않는 이름 · 0.1.4)"
run_case x14-usrbin-named-unowned "$DEBIAN12" 6 "$(bin_put /usr/bin php8.3 'X-Powered-By: PHP/8.3.37')" "어느 패키지도 깔지 않은 /usr/bin/php8.3(0.1.4)"
run_case x15-rocky-bin-fpm-unowned "$ROCKY9" 6 "$(bin_put /usr/bin php-fpm 'X-Powered-By: PHP/8.3.37')" \
    "갈린 sbin(Rocky 9)의 어느 패키지도 깔지 않은 /usr/bin/php-fpm(0.1.4)"
run_case x16-local-named-nodot "$DEBIAN12" 6 "$(bin_put /usr/local/bin php83 'X-Powered-By: PHP/8.3.36')" \
    "/usr/local/bin/php83 8.3.36 — 점 없는 판 이름(패키지 밖 · 0.1.4)"
run_case x17-apache-module-named "$DEBIAN12" 6 "$(bin_put /usr/lib/apache2/modules libphp7.so 'X-Powered-By: PHP/7.4.33')" \
    "어느 패키지도 깔지 않은 /usr/lib/apache2/modules/libphp7.so 7.4.33 — apxs 로 지은 PHP 7 의 모듈 자리(0.1.4)"

settle
echo "── P. 프로세스 · 서비스 ──"
run_case p01-outside-running "$DEBIAN12" 6 \
    "mkdir -p /srv/app && cp /bin/sleep /srv/app/php-fpm8.3 && (/srv/app/php-fpm8.3 600 &) && sleep 1" "자리 밖(/srv/app/php-fpm8.3)에서 돈다"
run_case p02-outside-service "$DEBIAN12" 6 \
    "mkdir -p /etc/systemd/system && printf '[Service]\nExecStart=/srv/app/php-fpm --nodaemonize\n' >/etc/systemd/system/php-alt.service" \
    "자리 밖을 띄우는 서비스(유닛 파일)"
run_case p03-stale-deleted "$DEBIAN12" 6 \
    "mkdir -p /usr/local/sbin && cp /bin/sleep /usr/local/sbin/php-fpm && (/usr/local/sbin/php-fpm 600 &) && sleep 1 && rm /usr/local/sbin/php-fpm" \
    "지워진 실행 파일로 돈다"

settle
echo "── N. PHP 없음 ──"
run_case n01-none-debian "$DEBIAN12" 0 ":" "PHP 없음"
run_case n02-none-alpine "$ALPINE322" 0 ":" "PHP 없음"
run_case n03-none-alma10 "$ALMA10" 0 ":" "PHP 없음 — AlmaLinux 10.3 바탕(다이제스트 · 소유 대조가 DB 전체를 읽는다)"

settle
echo "── S. 화면 ──"
grep -q '8.2 계열은 8.2.36 이상으로 올리십시오' "$OUT/cases/b01-deb12-default/screen.txt" 2>/dev/null \
    && grep -q '고친 버전(8.5.13 · 8.4.28 · 8.3.37 · 8.2.36) 이상으로 올리십시오' "$OUT/cases/o01-official-cli/screen.txt" \
        2>/dev/null && a=1 || a=0
check "S1 취약 줄의 올릴 버전 문구" "$a" "b01 · o01 화면"
grep -q '버전을 읽지 못했습니다' "$OUT/cases/x03-src-noversion/screen.txt" 2>/dev/null \
    && grep -q '이 점검이 보는 자리 밖에서 PHP 가 실행 중입니다' "$OUT/cases/p01-outside-running/screen.txt" 2>/dev/null && a=1 || a=0
check "S2 확인 필요 까닭 — 버전 없음 · 자리 밖" "$a" "x03 · p01 화면"
n=$(cat "$OUT"/cases/*/screen.txt 2>/dev/null | grep -c '해소되지 않았습니다' || true)
[ "$n" = 0 ] && a=1 || a=0
check "S3 해소되지 않은 선언의 경고 0" "$a" "모든 경우의 화면에서 $n 줄"
# 고객 화면의 낱말 — 룰 문구에 내부 낱말('영향 판' · '고친 판' · '판을' · '갈래')이 없다(배포판 · 판정 · 판단은 센다 밖).
n=$(cat "$OUT"/cases/*/screen.txt 2>/dev/null | grep -c -e '영향 판' -e '고친 판' -e '판을 ' -e '갈래' || true)
[ "$n" = 0 ] && a=1 || a=0
check "S4 화면에 내부 낱말(판 · 갈래) 0" "$a" "모든 경우의 화면에서 $n 줄"
grep -q '패키지 기록에 없는 PHP 실행 파일 · 모듈이 있습니다' "$OUT/cases/x13-local-named/screen.txt" 2>/dev/null \
    && grep -q '견주지 못하는 번호(epoch' "$OUT/cases/b10-deb-epoch/screen.txt" 2>/dev/null \
    && grep -q '어느 패키지도 깔지 않은 /usr/bin/php-fpm 이 있습니다' "$OUT/cases/x15-rocky-bin-fpm-unowned/screen.txt" \
        2>/dev/null && a=1 || a=0
check "S5 확인 필요 까닭 — 판 붙은 이름 · epoch · /usr/bin/php-fpm" "$a" "x13 · b10 · x15 화면"
# 배포판이 고침을 냈지만 남은 CVE 가 있는 것(0.2.0) — 까닭이 그 CVE 와 확인할 곳을 적는다.
screen_of() { cat "$OUT"/cases/$1/screen.txt 2>/dev/null; } # 경우 이름(글롭)
screen_of b21-u2604-default | grep -q 'CVE-2026-48841(.*Ubuntu 의 보안 공지에서' \
    && screen_of d18-u2004-esm | grep -q 'CVE-2026-129289(.*Ubuntu Pro(ESM)의 패키지 소스가 공개되지 않아' \
    && screen_of 'r*-rhel94-fixed' | grep -q 'CVE-2026-127960 의 상태가 없어' && a=1 || a=0
check "S6 확인 필요 까닭 — Ubuntu 와 RHEL 연장 지원의 남은 CVE" "$a" "b21 · d18 · rhel94-fixed 화면"
why='이 패키지를 낸 곳이 고친 버전을 이 점검이 알지 못합니다 — 그곳의 보안 공지나 패키지 변경 기록'
n=$(screen_of d42-sury-74-epoch | grep -c '견주지 못하는 번호(epoch' || true)
screen_of d42-sury-74-epoch | grep -q "$why" && screen_of b25-stream9-default | grep -q "$why" \
    && screen_of 'r*-remi-81' | grep -q "$why" && [ "$n" = 0 ] && a=1 || a=0
check "S7 고친 버전을 모르는 곳의 까닭" "$a" "d42 · b25 · remi-81 화면 · d42 의 epoch 까닭 $n 줄"
screen_of d07-u2404-prev | grep -q '24.04 는 8.3.6-0ubuntu0.24.04.14' \
    && screen_of d13-u2204-notice | grep -q '22.04 는 8.1.2-1ubuntu2.31' \
    && screen_of 'r*-rhel99-prev' | grep -q '9.9 는 8.0.30-8.el9_9.2' \
    && screen_of 'r*-rocky8-72' | grep -q '지원되는 계열(8.2 이상)의 고친 버전으로 옮기십시오' \
    && screen_of 'r*-rhel7-partial' | grep -q '7 의 연장 지원은 5.4.16-48.el7_9.3' \
    && ! screen_of 'r*-rhel7-partial' | grep -q '지원이 끝났거나 고친 패키지가 없는' && a=1 || a=0
check "S8 취약 줄의 할 일 — 배포판의 고친 버전 · 지원 끝" "$a" "d07 · d13 · rhel99-prev · rocky8-72 · rhel7-partial 화면(한 줄만 선다)"

echo "── F. 결과 파일 ──"
# EL10 패키지 DB 를 끝까지 읽었다 — 읽기 실패 · 상한은 잘림(6)이지만 DB 를 아예 찾지 못하면 잘림도 소유도 없어, PHP 없는
# 바탕(n03)은 그 꼴이어도 0 이다. 그래서 n03 에서 소유 대조가 맞은 파일이 하나 이상인지 보고, b18 · b19 는 /usr/bin/php 의
# 레코드 한 덩이(차례: path · size · mtime · sha256 · package · package_match)에 php-cli 와 same 이 함께 있는지 본다.
php_same() { # 경우 이름
    local blk
    blk=$(grep -m1 -A6 '"path": "/usr/bin/php",' "$OUT/cases/$1/artifacts.json" 2>/dev/null)
    printf '%s\n' "$blk" | grep -q '"package": "php-cli"' && printf '%s\n' "$blk" | grep -q '"package_match": "same"' \
        && echo 맞음 || echo 아님
}
n=$(grep -c '"package_match": "same"' "$OUT/cases/n03-none-alma10/artifacts.json" 2>/dev/null)
r18=$(php_same b18-alma10-default)
r19=$(php_same b19-alma10-8336)
[ "${n:-0}" -ge 1 ] && [ "$r18" = 맞음 ] && [ "$r19" = 맞음 ] && a=1 || a=0
check "F1 EL10 패키지 DB 를 끝까지 읽었다(소유 대조)" "$a" \
    "n03 의 same ${n:-0}개 · b18 /usr/bin/php 의 php-cli · same $r18 · b19 $r19"

# 칸 수까지 본다 — 줄 표가 잘리거나 기록이 안 써지면 남은 칸이 조용히 사라지고 '실패 0' 이 남는다.
EXPECTED=259 # A 13 · B 27 · D 51 · E 10 · R 123 · O 3 · X 17 · P 3 · N 3 · S 8 · F 1
pass=$(awk -F'\t' '$2 == 1' "$OUT/checks.tsv" | wc -l)
total=$(wc -l <"$OUT/checks.tsv")
[ "$total" = "$EXPECTED" ] || echo "칸 수 $total — 기대 $EXPECTED 와 다르다(경우를 짓다 멈췄거나, 칸을 더하고 EXPECTED 를 고치지 않았다)"
echo "── 합: $pass / $EXPECTED ──"
[ "$pass" = "$EXPECTED" ] && [ "$total" = "$EXPECTED" ]
