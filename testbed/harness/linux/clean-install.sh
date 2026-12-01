#!/bin/bash
# 하네스 표: WSL · 러너 · docker(이미지를 지을 때만 망 · scan 은 네트워크 없는 컨테이너) | 정상 설치 표 — systemd · cron · dbus 를 깐 리눅스 이미지 7 에서 꾸러미의 리눅스 룰마다 scan 종료 코드(K1)
# 정상 설치 표 — 대상 제품을 깔지 않은 깨끗한 리눅스 기계에서, 공개 꾸러미의 리눅스 룰이 저마다 어떤 종료 코드를 내는가.
#
# 호스트(WSL · GitHub 호스팅 리눅스 러너 — 이 PC 의 설정 파일을 읽지 않아 어디서나 같게 돈다)에서, 저장소 루트:
#
#   bash testbed/harness/linux/clean-install.sh --package <remedy-linux-x64.tar.gz> --out <결과 폴더> \
#        [--images <이름,…>] [--rules <룰 id,…>]
#
# `--package` 는 공식 리눅스 꾸러미 그대로다(앵커를 박은 musl 정적 실행 파일 + 서명된 룰) — 짓지 않는다. 옆에 `SHA256SUMS`
# 가 있으면 그 줄과 맞아야 한다. `--out` 은 없거나 빈 폴더여야 한다(회차를 섞지 않는다). `--images` · `--rules` 를 주지
# 않으면 아래 이미지 표 전부 × 꾸러미의 리눅스 룰 전부다.
#
# # 무엇을 재나
#
# 이미지 7(아래 표 — 공식 바탕 이미지를 다이제스트로 고정) 위에 systemd · cron(배포판 이름 cron/cronie) · dbus 를 깔고 켠
# (enable — 링크가 선다) 꼴을 짓는다. 대상 제품(Apache · PHP · Java · Node · nginx · sshd 의 영향 제품 등)은 깔지 않는다 —
# 룰이 훑는 자리를 다른 정상 패키지가 채운 깨끗한 기계다. 그 위에서 꾸러미의 리눅스 룰(`network:` · `kind: data` 룰은
# 뺀다)마다 `scan` 의 종료 코드 · 판정 줄 · 주의 줄을 표로 남긴다. 기대 표와 견주는 관문이 아니라 측정이다.
#
# # 무해한가
#
# **`scan` 만 부른다** — run · apply · resume · 치료 · 메뉴는 부르지 않는다(치료 룰도 scan 만). 실검체 · 대상 제품은 없다.
# 망은 이미지를 지을 때만 쓰고, scan 은 짝(룰 × 이미지)마다 새로 만든 `--network none` 일회용 컨테이너에서 돈다.
# 꾸러미는 묶음 마운트로 붙이지 않고 컨테이너 안 /tmp 에 흘려 넣는다(`docker cp -`) — 묶음 마운트의 파일 시스템(PC 의 9p ·
# 러너의 ext4)이 달라 디스크 전체 룰(%FIXED_DISKS%)의 화면이 갈리지 않게 한다. 호스트에는 tar 를 풀지 않고 임시 폴더도 없다.
#
# # 이미지
#
# 꼬리표는 `remedy-harness/clean:<이름>-<sha256("<고정>|<설치 줄>") 앞 12자>` — 있으면 다시 쓰고, 설치 줄을 바꾸면 새로
# 짓는다. 바탕 · 설치 줄은 아래 IMAGES 표 한 자리에 둔다. 설치 패키지는 배포판 저장소를 따라 움직이므로(Amazon Linux 2023 만
# 바탕의 릴리스에 묶인다) 회차마다 images.tsv · images/<이름>.packages.txt 로 깐 판을 남긴다. 지은 이미지는 지우지 않는다.
#
# # 결과(--out)
#
#   table.tsv          rule · rule_version · image · base · exit · secs · verdict · notes · dir (머리 1줄 + 룰 × 이미지 줄)
#   images.tsv         image · base · tag · image_id · built|reused · build_secs · systemd · cron · dbus · packages ·
#                      links_etc_systemd · links_total
#   images/            <이름>.build.log · <이름>.packages.txt · <이름>.links.txt
#   pairs/<이름>/<룰>/ screen.txt · rc · out/*.json · logs/(scan 이 쓴 /var/lib/remedy/logs) · harness.log(docker 오류가 있을 때)
#   summary.txt        시각 · 체크섬 · 판 줄 · 수 · 이미지별 종료 코드 분포 · 0 이 아닌 짝
#
# exit 칸은 scan 의 종료 코드(0 없음 · 2 발견 · 3 부분 실패 · 4 사용법 · 5 안전 가드 · 6 관측 불완전 · 7 내부 오류) ·
# timeout(짝마다 900초) · none(짓지 못한 이미지 · 컨테이너를 만들지 못함 · 꾸러미를 넣지 못함 · 종료 코드를 받지 못함)이다.
# verdict 는 화면의 `검사 완료 :` 뒤와 마지막 빈칸 아닌 줄, notes 는 들여 쓴 `주의:` 줄과 `- ` 줄이다(400자에서 자른다).
#
# 종료 코드 — 0 모든 짝이 0 · 2 · 3 · 6 가운데 하나로 재어졌다 · 1 하나라도 none · timeout · 1 · 4 · 5 · 7 이거나 이미지를
# 짓지 못했다(재고 목록을 남기지 못한 것도) · 2 입력 · 준비 모자람(아무것도 짓거나 쓰지 않는다).
set -u

PAIR_TIMEOUT=900
LABEL=remedy.clean-install
REPO=remedy-harness/clean

# 이름 · 고정(공식 이미지@index 다이제스트 — 2026-12-01 조회) · 설치 줄. 꼬리표는 차례로 debian:12 · ubuntu:24.04 ·
# ubuntu:22.04 · rockylinux:9(9.9.20261112 — 옛 `rockylinux:9` 꼬리표가 2023년 이미지인 기계가 있어 늘 다이제스트로) ·
# amazonlinux:2023 · opensuse/leap:15.6 · almalinux:10(10.3).
IMAGES='debian12 debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75 APT
ubuntu2404 ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b APT
ubuntu2204 ubuntu@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb APT
rocky9 rockylinux@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4 DNF
al2023 amazonlinux@sha256:edd3297df7d444ab9a7896b763d5305d4bab57d2fb3943e831c1713b97d32d9d DNF
leap156 opensuse/leap@sha256:79be7751205ea84559990fb76b1bec71e38d6fad41c70a4f6c921b803b58f421 ZYP
alma10 almalinux@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375 DNF'

# 설치 줄 — 컨테이너의 sh 가 편다(호스트가 펴지 않게 작은따옴표). 권장 · 약한 의존은 기본값(켬)으로 둔다 — 관리자의
# 보통 설치에 가깝고 정상 패키지가 룰의 자리를 더 많이 채운다. 패키지 스크립트(preset)가 이미 켜도 enable 을 부르고 상태를
# 단언한다. EL 계열은 `dbus.service` 가 dbus-broker 의 별칭 링크라 `enable dbus` 가 종료 1 이다 — dbus-broker 를 켠다.
# Debian · Ubuntu · Leap 의 dbus 는 static 이다. AL2023 은 `--releasever=latest` 를 주지 않는다(고정한 바탕의 저장소로).
# shellcheck disable=SC2016
APT='set -e; apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv cron dbus >/dev/null; systemctl enable cron dbus; test "$(systemctl is-enabled cron)" = enabled; test "$(systemctl is-enabled dbus)" = static; test -L /etc/systemd/system/multi-user.target.wants/cron.service; apt-get clean'
# shellcheck disable=SC2016
DNF='set -e; dnf -y -q install systemd cronie dbus >/dev/null; systemctl enable crond dbus-broker; test "$(systemctl is-enabled crond)" = enabled; test "$(systemctl is-enabled dbus-broker)" = enabled; test -L /etc/systemd/system/multi-user.target.wants/crond.service; test -L /etc/systemd/system/dbus.service; dnf clean all >/dev/null'
# shellcheck disable=SC2016
ZYP='set -e; zypper -n -q install systemd cron dbus-1 >/dev/null; systemctl enable cron dbus; test "$(systemctl is-enabled cron)" = enabled; test "$(systemctl is-enabled dbus)" = static; test -L /etc/systemd/system/multi-user.target.wants/cron.service; zypper -n clean -a >/dev/null'

# 짝 하나 — 컨테이너 안(root)에서 scan 한 번. $1 = 꾸러미의 맨 위 폴더 · $2 = 룰 id.
# shellcheck disable=SC2016
INNER='mkdir -p /tmp/remedy-o && "/tmp/$1/remedy" scan --plugin "/tmp/$1/plugins/$2/plugin.yaml" --out-dir /tmp/remedy-o/out >/tmp/remedy-o/screen.txt 2>&1; echo $? >/tmp/remedy-o/rc'

PKG=""
OUT=""
SEL_IMAGES=""
SEL_RULES=""
while [ $# -gt 0 ]; do
    case "$1" in
        --package | --out | --images | --rules)
            [ $# -ge 2 ] || { echo "$1 에 값이 없다" >&2; exit 2; }
            case "$1" in
                --package) PKG=$2 ;;
                --out) OUT=$2 ;;
                --images) SEL_IMAGES=$2 ;;
                --rules) SEL_RULES=$2 ;;
            esac
            shift 2 ;;
        *) echo "모르는 인자: $1" >&2; exit 2 ;;
    esac
done

# ── 입력 확인 — 여기서 멈추면 아무것도 짓거나 쓰지 않는다 ─────────────────────────────────────────
[ -n "$PKG" ] && [ -f "$PKG" ] || { echo "--package <remedy-linux-x64.tar.gz> 가 필요하다: ${PKG:-없음}" >&2; exit 2; }
[ -n "$OUT" ] || { echo "--out <결과 폴더> 가 필요하다" >&2; exit 2; }
if [ -e "$OUT" ]; then
    [ -d "$OUT" ] || { echo "--out 이 폴더가 아니다: $OUT" >&2; exit 2; }
    [ -z "$(ls -A "$OUT" 2>/dev/null)" ] || { echo "--out 이 비어 있지 않다(회차를 섞지 않는다): $OUT" >&2; exit 2; }
fi
command -v docker >/dev/null || { echo "docker 가 없다" >&2; exit 2; }
docker info >/dev/null 2>&1 || { echo "docker 엔진에 닿지 못했다" >&2; exit 2; }

PKG="$(cd "$(dirname "$PKG")" && pwd)/$(basename "$PKG")"
HASH=$(sha256sum "$PKG" | cut -d' ' -f1)
SUMS="$(dirname "$PKG")/SHA256SUMS"
if [ -f "$SUMS" ]; then
    want=$(awk -v n="$(basename "$PKG")" '{ sub(/\r$/, ""); f = $2; sub(/^\*/, "", f) } f == n { print $1 }' "$SUMS")
    [ -n "$want" ] || { echo "SHA256SUMS 에 $(basename "$PKG") 의 줄이 없다: $SUMS" >&2; exit 2; }
    [ "$want" = "$HASH" ] || { echo "SHA256SUMS 와 맞지 않는다: $HASH ≠ $want" >&2; exit 2; }
    SUMNOTE="SHA256SUMS 일치"
else
    SUMNOTE="옆에 SHA256SUMS 없음 — 대조하지 않음"
fi

ENTRIES=$(tar -tzf "$PKG" 2>/dev/null) || { echo "꾸러미를 읽지 못했다: $PKG" >&2; exit 2; }
TOP=${ENTRIES%%/*}
printf '%s\n' "$ENTRIES" | grep -qxF "$TOP/remedy" || { echo "꾸러미에 $TOP/remedy 가 없다" >&2; exit 2; }
RULES_VERSION=$(tar -xzOf "$PKG" "$TOP/plugins/RULES-VERSION" 2>/dev/null | tr -d '\r\n')

# 이 기계를 보는 룰 — `network:` · `kind: data` 를 빼고 platforms 에 linux 가 든 것(인라인 · 블록 목록 모두).
is_linux() {
    awk '/^platforms:/ { p = 1; if ($0 ~ /linux/) f = 1; next }
         p && /^[[:space:]]+-/ { if ($0 ~ /linux/) f = 1; next }
         { p = 0 }
         END { exit !f }'
}
declare -A RVER
ALL_RULES=()
for e in $(printf '%s\n' "$ENTRIES" | grep -E "^$TOP/plugins/[^/]+/plugin\.yaml$" | LC_ALL=C sort); do
    y=$(tar -xzOf "$PKG" "$e") || { echo "꾸러미에서 $e 를 읽지 못했다" >&2; exit 2; }
    printf '%s\n' "$y" | grep -qE '^(network:|kind: data)' && continue
    printf '%s\n' "$y" | is_linux || continue
    id=${e#"$TOP/plugins/"}
    id=${id%/plugin.yaml}
    ALL_RULES+=("$id")
    RVER[$id]=$(printf '%s\n' "$y" | sed -n "s/^version:[[:space:]]*//p" | head -n 1 | tr -d "\"'\r")
done

RULES=()
if [ -n "$SEL_RULES" ]; then
    IFS=, read -ra want_rules <<<"$SEL_RULES"
    for r in "${want_rules[@]}"; do
        [ -n "${RVER[$r]+x}" ] || { echo "꾸러미의 리눅스 룰이 아니다: $r (있는 것: ${ALL_RULES[*]})" >&2; exit 2; }
        RULES+=("$r")
    done
else
    RULES=("${ALL_RULES[@]}")
fi
[ "${#RULES[@]}" -gt 0 ] || { echo "고른 룰이 0개다" >&2; exit 2; }

declare -A PIN KIND
ALL_IMAGES=()
while read -r name pin kind; do
    ALL_IMAGES+=("$name")
    PIN[$name]=$pin
    KIND[$name]=$kind
done <<<"$IMAGES"
IMGS=()
if [ -n "$SEL_IMAGES" ]; then
    IFS=, read -ra want_images <<<"$SEL_IMAGES"
    for n in "${want_images[@]}"; do
        [ -n "${PIN[$n]+x}" ] || { echo "모르는 이미지: $n (있는 것: ${ALL_IMAGES[*]})" >&2; exit 2; }
        IMGS+=("$n")
    done
else
    IMGS=("${ALL_IMAGES[@]}")
fi
[ "${#IMGS[@]}" -gt 0 ] || { echo "고른 이미지가 0개다" >&2; exit 2; }

# ── 준비 ───────────────────────────────────────────────────────────────────────────────────────
mkdir -p "$OUT/images" "$OUT/pairs" || { echo "--out 을 만들지 못했다: $OUT" >&2; exit 2; }
OUT=$(cd "$OUT" && pwd)
RUN="$(date +%Y%m%d%H%M%S)-$$"
cleanup() { # 이 회차가 만든 컨테이너(짓는 것 · 재고 · 짝)를 지운다 — 이미지는 남긴다
    local ids
    ids=$(docker ps -aq --filter "label=$LABEL=$RUN" 2>/dev/null)
    [ -z "$ids" ] || echo "$ids" | xargs docker rm -f >/dev/null 2>&1
}
trap cleanup EXIT
trap 'exit 130' INT TERM
T_START=$(date '+%Y-%m-%d %H:%M:%S %z')
fail=0
echo "정상 설치 표 · 회차 $RUN · 룰 ${#RULES[@]} · 이미지 ${#IMGS[@]} · $(basename "$PKG") $HASH ($SUMNOTE)"

tabclean() { tr '\t\r' '  '; }

# ── 이미지 — 짓거나 다시 쓰고, 바탕 겹이 앞머리인지 · 깐 판 · 링크를 남긴다 ───────────────────────
build_image() { # 이름 · 고정 · 설치 줄 · 꼬리표 → BUILD_STATE · BUILD_SECS
    local name=$1 pin=$2 install=$3 tag=$4 log="$OUT/images/$1.build.log" c rc t0 bl tl
    BUILD_STATE=reused
    BUILD_SECS=0
    if docker image inspect "$tag" >/dev/null 2>&1; then
        echo "다시 씀: $tag" >"$log"
    else
        BUILD_STATE=built
        t0=$(date +%s)
        {
            echo "바탕 $pin"
            echo "설치: $install"
            docker image inspect "$pin" >/dev/null 2>&1 || docker pull -q "$pin"
        } >"$log" 2>&1 || { echo "바탕을 받지 못했다" >>"$log"; return 1; }
        c="remedy-clean-build-$name-$$"
        docker rm -f "$c" >/dev/null 2>&1
        docker run --name "$c" --label "$LABEL=$RUN" "$pin" sh -c "$install" >>"$log" 2>&1 \
            && docker commit --change 'CMD ["/bin/sh"]' "$c" "$tag" >>"$log" 2>&1
        rc=$?
        docker rm -f "$c" >/dev/null 2>&1
        BUILD_SECS=$(($(date +%s) - t0))
        [ "$rc" = 0 ] || { echo "설치 · commit 실패(종료 $rc)" >>"$log"; return 1; }
    fi
    # 다이제스트 고정 확인 — 바탕의 겹 전부가 이 이미지 겹의 앞머리다.
    if bl=$(docker image inspect -f '{{range .RootFS.Layers}}{{.}} {{end}}' "$pin" 2>/dev/null); then
        tl=$(docker image inspect -f '{{range .RootFS.Layers}}{{.}} {{end}}' "$tag")
        case "$tl" in
            "$bl"?*) echo "바탕 겹 $(wc -w <<<"$bl")개가 이 이미지 겹 $(wc -w <<<"$tl")개의 앞머리다 — $pin" >>"$log" ;;
            *) echo "바탕 겹이 이 이미지의 앞머리가 아니다 — $pin" >>"$log"; return 1 ;;
        esac
    else
        echo "바탕 $pin 이 이 기계에 없어 겹 대조를 건너뛴다(다시 쓴 이미지)" >>"$log"
    fi
}

inventory() { # 이름 · 꼬리표 · 설치 종류 — 깐 패키지와 링크(al2023 에는 find 가 없어 밖에서 센다)
    local name=$1 tag=$2 kind=$3 c rc=0 ps
    case $kind in
        # shellcheck disable=SC2016
        APT) docker run --rm --network none "$tag" dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\n' \
                 2>>"$OUT/images/$name.build.log" | awk -F'\t' '$1 ~ /^ii/ { print $2 "\t" $3 }' ;;
        *) docker run --rm --network none "$tag" rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}.%{ARCH}\n' \
               2>>"$OUT/images/$name.build.log" ;;
    esac | LC_ALL=C sort >"$OUT/images/$name.packages.txt"
    [ -s "$OUT/images/$name.packages.txt" ] || rc=1
    c=$(docker create --network none --label "$LABEL=$RUN" "$tag") || return 1
    docker export "$c" | tar -tvf - 2>>"$OUT/images/$name.build.log" | awk '$1 ~ /^l/' |
        sed -E 's/^([^ ]+ +){5}//' | LC_ALL=C sort >"$OUT/images/$name.links.txt"
    ps=("${PIPESTATUS[@]}")
    [ "${ps[0]}" = 0 ] && [ "${ps[1]}" = 0 ] || rc=1
    docker rm -f "$c" >/dev/null 2>&1
    return $rc
}

pkgver() { # 패키지 목록 · 이름… → 이름=판(쉼표) 또는 -
    local f=$1
    shift
    awk -F'\t' -v names=" $* " 'index(names, " " $1 " ") { printf "%s%s=%s", (n++ ? "," : ""), $1, $2 }
        END { if (!n) printf "-" }' "$f"
}

declare -A TAG BUILT
printf 'image\tbase\ttag\timage_id\tstate\tbuild_secs\tsystemd\tcron\tdbus\tpackages\tlinks_etc_systemd\tlinks_total\n' \
    >"$OUT/images.tsv"
T_BUILD=$(date +%s)
for name in "${IMGS[@]}"; do
    pin=${PIN[$name]}
    kind=${KIND[$name]}
    install=${!kind}
    TAG[$name]="$REPO:$name-$(printf '%s|%s' "$pin" "$install" | sha256sum | cut -c1-12)"
    if build_image "$name" "$pin" "$install" "${TAG[$name]}"; then
        BUILT[$name]=1
        if ! inventory "$name" "${TAG[$name]}" "${KIND[$name]}"; then
            fail=1
            echo "  $name 의 재고 목록을 남기지 못했다 — images/$name.build.log" | tee -a "$OUT/images/$name.build.log"
        fi
        p="$OUT/images/$name.packages.txt"
        l="$OUT/images/$name.links.txt"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$pin" "${TAG[$name]}" \
            "$(docker image inspect -f '{{.Id}}' "${TAG[$name]}")" "$BUILD_STATE" "$BUILD_SECS" \
            "$(pkgver "$p" systemd)" "$(pkgver "$p" cron cronie)" "$(pkgver "$p" dbus dbus-1 dbus-broker dbus-daemon)" \
            "$(wc -l <"$p" | tr -d ' ')" "$(grep -c '^etc/systemd/' "$l")" "$(wc -l <"$l" | tr -d ' ')" >>"$OUT/images.tsv"
        echo "  이미지 $name · $BUILD_STATE · ${BUILD_SECS}초 · ${TAG[$name]}"
    else
        BUILT[$name]=0
        fail=1
        printf '%s\t%s\t%s\t-\tfailed\t%s\t-\t-\t-\t-\t-\t-\n' "$name" "$pin" "${TAG[$name]}" "$BUILD_SECS" >>"$OUT/images.tsv"
        echo "  이미지 $name 을 짓지 못했다 — images/$name.build.log"
    fi
done
T_BUILD=$(($(date +%s) - T_BUILD))

# ── 판 줄 — 지은 첫 이미지에서 `remedy --version` ──────────────────────────────────────────────────
ENGINE="-"
for name in "${IMGS[@]}"; do
    [ "${BUILT[$name]}" = 1 ] || continue
    if c=$(docker create --network none --label "$LABEL=$RUN" -e REMEDY_LANG=ko -e LANG=C.UTF-8 "${TAG[$name]}" \
        "/tmp/$TOP/remedy" --version 2>/dev/null); then
        if gzip -dc "$PKG" | docker cp - "$c:/tmp" >/dev/null 2>&1; then
            ENGINE=$(docker start -a "$c" 2>&1 | grep -v -e '^알림:' -e '^[[:space:]]*$' | awk '{ printf "%s%s", (NR > 1 ? " · " : ""), $0 }')
        fi
        docker rm -f "$c" >/dev/null 2>&1
    fi
    break
done
echo "  판 줄: $ENGINE"

# ── 짝 — 룰 × 이미지, 짝마다 새 `--network none` 컨테이너에서 scan 한 번 ─────────────────────────────
verdict_of() { # 화면 → `검사 완료 :` 뒤 | 마지막 빈칸 아닌 줄
    awk '/^검사 완료 :/ { v = $0; sub(/^검사 완료 :[[:space:]]*/, "", v) }
         NF { last = $0; sub(/^[[:space:]]+/, "", last); sub(/[[:space:]]+$/, "", last) }
         END { printf "%s | %s\n", (v == "" ? "-" : v), (last == "" ? "-" : last) }' "$1" | tabclean
}
notes_of() { # 화면 → 들여 쓴 `주의:` · `- ` 줄을 ` / ` 로(400자)
    local s LC_ALL=C.UTF-8
    s=$(awk '/^[[:space:]]+(주의:|- )/ { t = $0; sub(/^[[:space:]]+/, "", t); o = o (o == "" ? "" : " / ") t }
             END { print (o == "" ? "-" : o) }' "$1" | tabclean)
    printf '%s\n' "${s:0:400}"
}

run_pair() { # 이름 · 룰 → PAIR_EXIT · PAIR_WHY
    local name=$1 rule=$2 d="$OUT/pairs/$1/$2" cid rc ps
    mkdir -p "$d"
    PAIR_EXIT=none
    PAIR_WHY="종료 코드를 받지 못했다 — harness.log"
    if ! cid=$(docker create --network none --user 0 --label "$LABEL=$RUN" -e REMEDY_LANG=ko -e LANG=C.UTF-8 \
        "${TAG[$name]}" sh -c "$INNER" sh "$TOP" "$rule" 2>>"$d/harness.log"); then
        PAIR_WHY="컨테이너를 만들지 못했다 — harness.log"
        return
    fi
    gzip -dc "$PKG" | docker cp - "$cid:/tmp" 2>>"$d/harness.log"
    ps=("${PIPESTATUS[@]}")
    if [ "${ps[0]}" = 0 ] && [ "${ps[1]}" = 0 ]; then
        timeout "$PAIR_TIMEOUT" docker start -a "$cid" >>"$d/harness.log" 2>&1
        rc=$?
        if [ "$rc" = 124 ]; then
            docker kill "$cid" >/dev/null 2>&1
            PAIR_EXIT=timeout
            PAIR_WHY="${PAIR_TIMEOUT}초 안에 끝나지 않았다"
        fi
        docker cp "$cid:/tmp/remedy-o/." "$d/" 2>>"$d/harness.log"
        mkdir -p "$d/logs"
        docker cp "$cid:/var/lib/remedy/logs/." "$d/logs/" >/dev/null 2>&1
    else
        PAIR_WHY="꾸러미를 넣지 못했다 — harness.log"
    fi
    docker rm -f "$cid" >/dev/null 2>&1
    if [ "$PAIR_EXIT" != timeout ] && [ -s "$d/rc" ]; then
        rc=$(tr -dc '0-9' <"$d/rc")
        [ -z "$rc" ] || PAIR_EXIT=$rc
    fi
    [ -s "$d/harness.log" ] || rm -f "$d/harness.log"
}

printf 'rule\trule_version\timage\tbase\texit\tsecs\tverdict\tnotes\tdir\n' >"$OUT/table.tsv"
T_SCAN=$(date +%s)
for name in "${IMGS[@]}"; do
    for rule in "${RULES[@]}"; do
        if [ "${BUILT[$name]}" != 1 ]; then
            printf '%s\t%s\t%s\t%s\tnone\t-\t-\t이미지를 짓지 못했다 — images/%s.build.log\t-\n' \
                "$rule" "${RVER[$rule]}" "$name" "${PIN[$name]}" "$name" >>"$OUT/table.tsv"
            continue
        fi
        t0=$(date +%s%N)
        run_pair "$name" "$rule"
        t1=$(date +%s%N)
        secs=$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.1f", (b - a) / 1e9 }')
        d="$OUT/pairs/$name/$rule"
        if [ -s "$d/screen.txt" ]; then
            verdict=$(verdict_of "$d/screen.txt")
            notes=$(notes_of "$d/screen.txt")
        else
            verdict="-"
            notes=$PAIR_WHY
        fi
        [ "$PAIR_EXIT" = none ] || [ "$PAIR_EXIT" = timeout ] || [ -s "$d/screen.txt" ] || notes="화면이 비었다"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$rule" "${RVER[$rule]}" "$name" "${PIN[$name]}" "$PAIR_EXIT" \
            "$secs" "$verdict" "$notes" "pairs/$name/$rule" >>"$OUT/table.tsv"
        printf '  %-10s %-26s %-7s %5ss  %s\n' "$name" "$rule" "$PAIR_EXIT" "$secs" "$verdict"
    done
done
T_SCAN=$(($(date +%s) - T_SCAN))

# ── 요약 ──────────────────────────────────────────────────────────────────────────────────────────
rows=$(($(wc -l <"$OUT/table.tsv") - 1))
bad=$(awk -F'\t' 'NR > 1 && $5 !~ /^(0|2|3|6)$/' "$OUT/table.tsv" | wc -l | tr -d ' ')
[ "$bad" = 0 ] || fail=1
{
    echo "시작 $T_START · 끝 $(date '+%Y-%m-%d %H:%M:%S %z') · 회차 $RUN"
    echo "꾸러미 $(basename "$PKG") · sha256 $HASH · $SUMNOTE"
    echo "판 줄: $ENGINE · 꾸러미 RULES-VERSION ${RULES_VERSION:--}"
    echo "룰 ${#RULES[@]}: ${RULES[*]}"
    echo "이미지 ${#IMGS[@]}: ${IMGS[*]}"
    echo "행 $rows(룰 × 이미지 $((${#RULES[@]} * ${#IMGS[@]}))) · 0 · 2 · 3 · 6 밖의 짝 $bad · 짓기 ${T_BUILD}초 · scan ${T_SCAN}초"
    echo
    echo "이미지별 종료 코드:"
    for name in "${IMGS[@]}"; do
        printf '  %-10s %s\n' "$name" "$(awk -F'\t' -v n="$name" 'NR > 1 && $3 == n { c[$5]++ }
            END { for (k in c) printf "%s×%d ", k, c[k] }' "$OUT/table.tsv" | tr ' ' '\n' | LC_ALL=C sort | tr '\n' ' ')"
    done
    echo
    echo "0 이 아닌 짝 $(awk -F'\t' 'NR > 1 && $5 != "0"' "$OUT/table.tsv" | wc -l | tr -d ' '):"
    awk -F'\t' 'NR > 1 && $5 != "0" { printf "  %-26s %-10s %-7s %s\n", $1, $3, $5, $7 }' "$OUT/table.tsv"
    echo
    echo "기계 판정 $([ "$fail" = 0 ] && echo '모든 짝이 0 · 2 · 3 · 6 으로 재어졌다' || echo '재지 못한 짝 · 이미지가 있다')"
} >"$OUT/summary.txt"
echo
cat "$OUT/summary.txt"
echo
cat "$OUT/table.tsv"
exit "$fail"
