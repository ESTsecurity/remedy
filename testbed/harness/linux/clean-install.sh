#!/bin/bash
# 하네스 표: WSL · 러너 · docker(이미지를 지을 때만 망 · scan 은 네트워크 없는 컨테이너) | 정상 설치 표와 게이트 — systemd · cron · dbus 를 깐 리눅스 이미지 7 에서 룰마다 scan 종료 코드를 재고 기대값 표로 판정한다(K1 · K2)
# 정상 설치 표 — 대상 제품을 깔지 않은 깨끗한 리눅스 기계에서, 꾸러미의 리눅스 룰이 저마다 어떤 종료 코드를 내는가. 그리고
# 그 종료 코드가 기대값 표(`testbed/harness/baseline/clean-install.tsv`)와 맞는가 — PR CI 의 정상 설치 게이트 · 매일 미룬 검증 ·
# 출시 전 필수 점검 ③ 이 이 판정을 쓴다.
#
# 호스트(WSL · GitHub 호스팅 리눅스 러너 — 이 PC 의 설정 파일을 읽지 않아 어디서나 같게 돈다)에서, 저장소 루트:
#
#   bash testbed/harness/linux/clean-install.sh --package <remedy-linux-x64.tar.gz> --out <결과 폴더> \
#        [--images <이름,…>] [--rules <룰 id,…>] [--expect <표> | none] [--mode pr | strict] [--must-fail <룰 id,…>]
#   bash testbed/harness/linux/clean-install.sh --bin <remedy> --plugins <폴더>[,<폴더>…] --out <결과 폴더> [위와 같은 인자]
#   bash testbed/harness/linux/clean-install.sh --judge <결과 표> --rules <룰 id,…> --images <이름,…> \
#        [--expect <표>] [--mode pr | strict] [--must-fail <룰 id,…>] [--out <폴더>]
#   bash testbed/harness/linux/clean-install.sh --check-table [--expect <표>]
#   bash testbed/harness/linux/clean-install.sh --selftest
#
# `--package` 는 공식 리눅스 꾸러미 그대로다(앵커를 박은 musl 정적 실행 파일 + 서명된 룰) — 짓지 않는다. 옆에 `SHA256SUMS`
# 가 있으면 그 줄과 맞아야 한다. `--bin` · `--plugins` 는 개발 꾸러미다 — 앵커 없는 개발 빌드(서명 없는 룰을 그대로 읽는다 ·
# `musl-dev-build.sh` · PR CI 의 musl 개발 빌드)와 룰 폴더들(쉼표 — 같은 id 가 두 폴더에 있으면 멈춘다)에서 `--rules` 의
# 룰(없으면 폴더들의 룰 전부)만 담아 `<결과>/package/remedy-linux-x64.tar.gz` 를 짓고 그것으로 잰다. `--out` 은 없거나 빈
# 폴더여야 한다(회차를 섞지 않는다). `--images` · `--rules` 를 주지 않으면 아래 이미지 표 전부 × 꾸러미의 리눅스 룰 전부다.
#
# # 무엇을 재나
#
# 이미지 7(아래 표 — 공식 바탕 이미지를 다이제스트로 고정) 위에 systemd · cron(배포판 이름 cron/cronie) · dbus 를 깔고 켠
# (enable — 링크가 선다) 꼴을 짓는다. 대상 제품(Apache · PHP · Java · Node · nginx · sshd 의 영향 제품 등)은 깔지 않는다 —
# 룰이 훑는 자리를 다른 정상 패키지가 채운 깨끗한 기계다. 그 위에서 꾸러미의 리눅스 룰(`network:` · `kind: data` 룰은
# 뺀다)마다 `scan` 의 종료 코드 · 판정 줄 · 주의 줄을 표로 남기고, 기대값 표로 판정한다(아래).
#
# # 판정 — 기대값 표
#
# `--expect` 의 기본은 저장소의 표 `testbed/harness/baseline/clean-install.tsv` 다(`none` 이면 재기만 한다 — 차례 3 의 꼴).
# 줄은 `rule<탭>image<탭>exit<탭>why` 이고 표에 없는 짝의 기대값은 0 이다. 표는 짓기 전에 검사한다 — 머리 줄 · 칸 4 · exit 는
# 2 나 6 만(1 · 3 · 4 · 5 · 7 은 면제하지 못한다) · why 가 비지 않는다 · 짝이 겹치지 않는다 · image 는 아래 이미지 표의 이름이나
# TABLE_EXTRA_IMAGES 의 이름 하나 · 룰은 저장소의 `plugins/<룰>/plugin.yaml` 이 있다(시험 픽스처는 표로 면제하지 못한다). 어기면 종료 2.
# 기대 짝(고른 룰 × 고른 이미지)마다 결과 줄이 정확히 하나여야 하고 고르지 않은 짝이 없어야 한다. 그 뒤 짝마다:
#
#   받은 값 = 기대값                                   통과 — 다만 표가 면제한 2 · 6 인데 notes 에 'YARA 규칙 N개를
#                                                      평가하지 못했습니다' 가 있으면 알림(링크 미평가는 설계 6 이 아니다)
#   받은 0 · 기대 2 나 6(표의 줄이 낡았다)             `--mode pr` 이면 알림 · strict(기본 — 매일 · 공식 회차)면 실패
#   그 밖 — 표에 없는 0 아닌 값 · none · timeout       실패
#   `--must-fail` 의 룰(음성 픽스처)                   모든 이미지에서 정확히 6 이어야 '잡혔다' — 아니면 실패
#
# 판정 줄은 `  실패 …`(결과 표에 notes 칸이 있으면 줄 끝에 그 까닭) · `  알림 …` · `  자가 시험 …` · 실패가 있으면 할 일을
# 적은 `  안내 …` 이고 끝 줄은 `판정 <통과|실패> · 짝 N · …` 다(필수 점검 ③ · CI 가 그 꼴을 읽는다). `--judge` 는 docker 없이
# 결과 표를 판정만 한다 — 머리 줄의 칸 이름(rule · image · exit · 있으면 verdict · notes)으로 읽어 table.tsv 도, 필수 점검 ③ ·
# Windows 러너 걸음이 쓰는 표도 받는다. `--check-table` 은 기대값 표만 검사한다(docker 없음 — PR CI 가 PR 마다 · 룰을 지운 PR ·
# 표만 고친 PR 도). `--selftest` 는 판정을 합성 표로 시험한다(망 · docker 없음).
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
# 설치 줄이 한 번 실패하면(배포판 저장소 · 망의 흔들림) 한 번 더 짓는다.
#
# `--images` 에는 필수 점검 ③ 의 맨 바탕 둘(`debian:12` · `ubuntu:24.04` — 아래 BARE_IMAGES)도 줄 수 있다. 짓지 않고 그
# 꼬리표 그대로 잰다(없으면 받는다 · 받은 다이제스트는 images/<이름>.build.log). PR CI 가 바뀐 룰을 ③ 이 출시 때 같은 표로
# 판정하는 바탕에서 병합 전에 잰다. `--images` 를 주지 않은 기본(이미지 7)에는 들지 않는다. 파일 · 폴더 이름에서는 `:` · `.` 를
# `_` 로 바꾼다(`debian_12`).
#
# # 결과(--out)
#
#   table.tsv          rule · rule_version · image · base · exit · secs · verdict · notes · dir (머리 1줄 + 룰 × 이미지 줄)
#   images.tsv         image · base · tag · image_id · built|reused · build_secs · systemd · cron · dbus · packages ·
#                      links_etc_systemd · links_total
#   images/            <이름>.build.log · <이름>.packages.txt · <이름>.links.txt
#   pairs/<이름>/<룰>/ screen.txt · rc · out/*.json · logs/(scan 이 쓴 /var/lib/remedy/logs) · harness.log(docker 오류가 있을 때)
#                      (state 칸 — 지은 이미지 built · reused, 맨 바탕 pulled · reused)
#   summary.txt        시각 · 체크섬 · 판 줄 · 수 · 이미지별 종료 코드 분포 · 0 이 아닌 짝 · 판정의 실패 · 알림 줄과 끝 줄
#   judge.tsv          rule · image · exit · expect · result(통과 · 실패 · 알림 · 잡힘 · 결과 없음 · 겹침 · 고르지 않음)
#   package/           remedy-linux-x64.tar.gz(`--bin` · `--plugins` 로 지은 개발 꾸러미)
#
# exit 칸은 scan 의 종료 코드(0 없음 · 2 발견 · 3 부분 실패 · 4 사용법 · 5 안전 가드 · 6 관측 불완전 · 7 내부 오류) ·
# timeout(짝마다 900초) · none(짓지 못한 이미지 · 컨테이너를 만들지 못함 · 꾸러미를 넣지 못함 · 종료 코드를 받지 못함)이다.
# verdict 는 화면의 `검사 완료 :` 뒤와 마지막 빈칸 아닌 줄, notes 는 들여 쓴 `주의:` 줄과 `- ` 줄이다(`YARA 규칙 N개를
# 평가하지 못했습니다` 줄을 맨 앞에 · 400자에서 자른다).
#
# 종료 코드 — 0 재기와 판정이 모두 통과(`--expect none` 이면 모든 짝이 0 · 2 · 3 · 6 가운데 하나로 재어졌다) · 1 하나라도
# none · timeout · 1 · 4 · 5 · 7 이거나 이미지를 짓지 못했다(재고 목록을 남기지 못한 것도) · 판정이 실패했다 · 2 입력 · 준비 ·
# 기대값 표가 틀렸다(아무것도 짓거나 쓰지 않는다).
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

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
SELF="$HERE/$(basename "$0")"

# 필수 점검 ③ 의 맨 바탕(emergency-checks.sh 의 debian:12 · ubuntu:24.04) — `--images` 로 고르면 짓지 않고 그 꼬리표 그대로
# 잰다(둘 다 dpkg 계열이라 재고는 APT 꼴). 표의 image 칸이 받는 이름은 위 이미지 표의 이름에 이 둘과 PR CI 의 Windows
# 러너(ci.yml 의 `runs-on: windows-2025`)를 더한 것이다. 그 바탕 · 러너를 바꾸면 이 줄도 함께 바꾼다.
BARE_IMAGES="debian:12 ubuntu:24.04"
TABLE_EXTRA_IMAGES="$BARE_IMAGES windows-2025"
table_images() { printf '%s\n' "$IMAGES" | awk '{ printf "%s ", $1 }'; echo "$TABLE_EXTRA_IMAGES"; }
# 파일 · 폴더 이름 — `debian:12` 의 `:` · `.` 를 `_` 로(emergency-checks.sh 의 rules3 이름과 같은 꼴). 이미지 7 의 이름은 그대로다.
slug() { printf '%s' "$1" | tr ':/.' '___'; }

# 이 회차가 만든 임시 파일 · 폴더(기대값 표의 줄 · 개발 꾸러미를 묶는 자리) — 끝에 지운다.
TMPS=()
rm_tmps() { [ ${#TMPS[@]} = 0 ] || rm -rf "${TMPS[@]}"; }
trap rm_tmps EXIT

tabclean() { tr '\t\r' '  '; }
# 화면 → 들여 쓴 `주의:` · `- ` 줄을 ` / ` 로(400자). 'YARA 규칙 N개를 평가하지 못했습니다' 줄을 맨 앞에 두고 나머지를 잇는다 —
# 엔진이 그 앞에 찍는 줄(`선언한 것 N건이 해소되지 않았습니다:` 아래 줄들)이 길어도 그 줄이 잘리지 않아 판정의 YARA 미평가
# 알림(judge)이 선다.
notes_of() {
    local s LC_ALL=C.UTF-8
    s=$(awk '/^[[:space:]]+(주의:|- )/ {
                 t = $0; sub(/^[[:space:]]+/, "", t)
                 if (t ~ /YARA 규칙 [0-9]+개를 평가하지 못했습니다/) y = y (y == "" ? "" : " / ") t
                 else o = o (o == "" ? "" : " / ") t
             }
             END { s = (y != "" && o != "") ? y " / " o : y o; print (s == "" ? "-" : s) }' "$1" | tabclean)
    printf '%s\n' "${s:0:400}"
}

# ── 판정 ──────────────────────────────────────────────────────────────────────────────────────────
# 기대값 표를 검사해 그 줄(rule · image · exit)을 $2 에 쓴다 — 어긋난 줄을 stderr 에 적고 1(부른 쪽이 종료 2 로 멈춘다).
# 룰 id 는 꼴(영숫자 · `-` · `_`)을 먼저 본다 — `../` 로 저장소의 다른 자리(시험 픽스처)를 `plugins/` 아래처럼 보이게 하지 못한다.
check_table() { # 표 · 쓸 파일
    local f=$1 rows=$2 errs r
    [ -f "$f" ] || { echo "기대값 표가 없다: $f" >&2; return 1; }
    : >"$rows"
    errs=$(awk -F'\t' -v imgs="$(table_images)" -v rows="$rows" '
        BEGIN { n = split(imgs, I, " "); for (i = 1; i <= n; i++) known[I[i]] = 1 }
        { sub(/\r$/, "") }
        /^#/ || /^[[:space:]]*$/ { next }
        !hdr { hdr = 1; if ($0 != "rule\timage\texit\twhy") print NR "행: 머리 줄이 rule<탭>image<탭>exit<탭>why 가 아니다"; next }
        NF != 4 { print NR "행: 칸이 4개가 아니다(" NF "개) — 칸은 탭으로 가른다"; next }
        $1 !~ /^[A-Za-z0-9][A-Za-z0-9_-]*$/ { print NR "행: 룰 id 의 꼴이 아니다: " $1; next }
        $3 != "2" && $3 != "6" { print NR "행: exit 는 2 나 6 만 받는다(1 · 3 · 4 · 5 · 7 은 면제하지 못한다 · 0 은 적지 않는다): " $3; next }
        $4 ~ /^[[:space:]]*$/ { print NR "행: why 가 비었다"; next }
        $2 ~ /[[:space:]]/ { print NR "행: image 칸에 빈칸이 있다(이름 하나만 — 이미지마다 줄을 따로 단다): " $2; next }
        !($2 in known) { print NR "행: 모르는 이미지: " $2; next }
        seen[$1 SUBSEP $2]++ { print NR "행: 겹친 줄: " $1 " · " $2; next }
        { print $1 "\t" $2 "\t" $3 >rows }
        END { if (!hdr) print "머리 줄이 없다" }' "$f")
    for r in $(cut -f1 "$rows" | LC_ALL=C sort -u); do
        [ -f "$ROOT/plugins/$r/plugin.yaml" ] ||
            errs+="${errs:+$'\n'}룰이 저장소에 없다(plugins/$r/plugin.yaml — 시험 픽스처는 표로 면제하지 못한다): $r"
    done
    [ -n "$errs" ] || return 0
    echo "기대값 표가 틀렸다 — $f:" >&2
    printf '%s\n' "$errs" | sed 's/^/  /' >&2
    return 1
}

# 판정 — 결과 표 · 기대 룰(쉼표) · 기대 이미지(쉼표) · 표의 줄(check_table 이 쓴 파일) · 모드 · 음성 픽스처(쉼표 · 비면
# 없음) · 끝 줄에 적을 표 이름 · judge.tsv 를 쓸 폴더(비면 쓰지 않는다). 판정 줄과 끝 줄을 stdout 에 — 0 통과 · 1 실패 ·
# 2 결과 표의 머리 줄에 rule · image · exit 칸이 없다. 통과한 짝은 줄을 내지 않는다(judge.tsv 에는 모든 짝이 든다).
# 안내 줄 — 룰의 0 아닌 종료가 실패면 까닭으로 갈 길(표 줄 · 룰 고침), 도구 쪽 실패(자가 시험 · none · 결과 줄)면 룰 탓이 아님.
judge() {
    awk -F'\t' -v rules="$2" -v images="$3" -v mode="$5" -v must="$6" -v label="$7" -v tsv="${8:+$8/judge.tsv}" '
        function put(r, im, x, e, res) { if (tsv != "") print r "\t" im "\t" x "\t" e "\t" res >tsv }
        BEGIN {
            nr = split(rules, R, ","); ni = split(images, I, ",")
            for (i = 1; i <= nr; i++) for (j = 1; j <= ni; j++) want[R[i] SUBSEP I[j]] = 1
            nm = split(must, M, ","); for (i = 1; i <= nm; i++) neg[M[i]] = 1
        }
        { sub(/\r$/, "") }
        FILENAME == ARGV[1] { expect[$1 SUBSEP $2] = $3; next }
        FNR == 1 {
            for (i = 1; i <= NF; i++) col[$i] = i
            if (!("rule" in col) || !("image" in col) || !("exit" in col)) { badhdr = 1; exit }
            next
        }
        !NF { next }
        {
            k = $(col["rule"]) SUBSEP $(col["image"])
            n[k]++; got[k] = $(col["exit"]); vd[k] = ("verdict" in col) ? $(col["verdict"]) : "-"
            nt[k] = ("notes" in col) ? $(col["notes"]) : "-"
            if (!(k in want) && n[k] == 1) { nx++; xr[nx] = $(col["rule"]); xi[nx] = $(col["image"]) }
        }
        END {
            if (badhdr) { print "결과 표의 머리 줄에 rule · image · exit 칸이 없다"; exit 2 }
            if (tsv != "") print "rule\timage\texit\texpect\tresult" >tsv
            for (i = 1; i <= nr; i++) for (j = 1; j <= ni; j++) {
                r = R[i]; im = I[j]; k = r SUBSEP im; N++
                e = (k in expect) ? expect[k] "" : "0"
                if (!(k in n)) { F++; G++; print "  실패 " r " · " im " · 결과 줄 없음"; put(r, im, "-", e, "결과 없음"); continue }
                if (n[k] > 1) { F++; G++; print "  실패 " r " · " im " · 결과 줄 겹침(" n[k] "줄)"; put(r, im, "-", e, "겹침"); continue }
                x = got[k] ""
                why = (nt[k] == "" || nt[k] == "-") ? "" : " · " nt[k]
                if (r in neg) {
                    T++
                    if (x == "6") { S++; print "  자가 시험 " r " · " im " · 종료 6 — 잡혔다"; put(r, im, x, "6", "잡힘") }
                    else { F++; G++; print "  실패 자가 시험 " r " · " im " · 종료 " x " — 음성 픽스처가 6 으로 잡히지 않았다"; put(r, im, x, "6", "실패") }
                    continue
                }
                if (x == e) {
                    if (e != "0" && nt[k] ~ /YARA 규칙 [0-9]+개를 평가하지 못했습니다/) {
                        A++; put(r, im, x, e, "알림")
                        print "  알림 " r " · " im " · 종료 " x "(표가 면제) — 까닭에 YARA 미평가가 있다(링크 미평가는 설계 6 이 아니다 — sha256 가드)" why
                        continue
                    }
                    P++; put(r, im, x, e, "통과"); continue
                }
                if (x == "0" && (e == "2" || e == "6")) {
                    if (mode == "pr") { A++; print "  알림 " r " · " im " · 종료 0(기대 " e ") — 표의 줄이 낡았다"; put(r, im, x, e, "알림") }
                    else { F++; print "  실패 " r " · " im " · 종료 0(기대 " e ") — 표의 줄이 낡았다(strict)"; put(r, im, x, e, "실패") }
                    continue
                }
                F++; if (x ~ /^[0-9]+$/) RF++; else if (x == "none") G++
                print "  실패 " r " · " im " · 종료 " x "(기대 " e ") — " vd[k] why; put(r, im, x, e, "실패")
            }
            for (i = 1; i <= nx; i++) { F++; G++; print "  실패 고르지 않은 짝 " xr[i] " · " xi[i]; put(xr[i], xi[i], "-", "-", "고르지 않음") }
            if (RF) print "  안내 룰의 0 아닌 종료 — 까닭이 \"검사할 경로 … 존재하지 않아\"(선언한 자리가 없다 · 설계)면 " \
                "testbed/harness/baseline/clean-install.tsv 에 줄을 달고, \"YARA 규칙 N개를 평가하지 못했습니다\" 면 룰을 고친다(sha256 " \
                "가드) — docs/긴급-대응.md *깨끗한 칸* · *YARA 경로식과 링크*"
            if (G) print "  안내 자가 시험 · none · 결과 줄의 실패는 룰 탓이 아니다 — 잡을 다시 돌리고, 같으면 승인 담당에게 알려 " \
                "도구 PR(픽스처 · 이미지)로 고친다(룰 PR 에서 고치지 않는다). 엔진(crates/)을 고친 PR 이면 그 엔진 변경이 원인일 수 " \
                "있다(음성 픽스처의 6 은 엔진이 링크 본문을 담지 않는 데서 온다)"
            printf "판정 %s · 짝 %d · 통과 %d · 실패 %d · 알림 %d · 자가 시험 %d/%d(기대값 표 %s · %s)\n",
                (F ? "실패" : "통과"), N, P, F, A, S, T, label, mode
            exit (F ? 1 : 0)
        }' "$4" "$1"
}

# 쉼표 목록 $1 의 id 가 모두 쉼표 목록 $2 에 있는가(음성 픽스처는 고른 룰이어야 한다).
must_in() {
    local m
    for m in ${1//,/ }; do
        case ",$2," in *",$m,"*) ;; *) echo "--must-fail 의 룰이 고른 룰(--rules)에 없다: $m" >&2; return 1 ;; esac
    done
}

# 판정만 합성 표로 시험한다 — 임시 저장소 뿌리(plugins/r1 · r2 · 시험 픽스처 자리)에서 표 검사와 짝 판정의 갈래마다.
selftest() {
    local pass=0 bad=0 d
    t() { if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "통과  $1"; else bad=$((bad + 1)); echo "실패  $1 — '$2'(기대 '$3')"; fi; }
    d=$(mktemp -d)
    TMPS+=("$d")
    mkdir -p "$d/plugins/r1" "$d/plugins/r2" "$d/testbed/fixtures/clean-install/remedy-lab-clean-link-neg"
    touch "$d/plugins/r1/plugin.yaml" "$d/plugins/r2/plugin.yaml" "$d/testbed/fixtures/clean-install/remedy-lab-clean-link-neg/plugin.yaml"
    # 줄 짓기 — 결과는 '룰:이미지:종료' · 표는 '룰:이미지:종료:까닭' 토큰마다 한 줄.
    rs() { local x; for x in "$@"; do IFS=: read -r a b c <<<"$x"; printf '%s\t%s\t%s\tv\n' "$a" "$b" "$c"; done; }
    es() { local x; for x in "$@"; do IFS=: read -r a b c w <<<"$x"; printf '%s\t%s\t%s\t%s\n' "$a" "$b" "$c" "$w"; done; }
    # 표(머리 뒤 줄) · 결과(머리 뒤 줄) · 모드 · 음성 픽스처 · 룰 · 이미지 → 종료 코드(표가 틀리면 2) · 판정 줄은 out.txt
    jt() {
        printf 'rule\timage\texit\twhy\n%s' "$1" >"$d/expect.tsv"
        printf 'rule\timage\texit\tverdict\n%s' "$2" >"$d/res.tsv"
        local rc=0
        (ROOT=$d; check_table "$d/expect.tsv" "$d/rows.tsv") 2>"$d/err.txt" || { echo 2; return 0; }
        judge "$d/res.tsv" "${5:-r1,r2}" "${6:-debian12,alma10}" "$d/rows.tsv" "${3:-pr}" "${4:-}" 표 "" >"$d/out.txt" || rc=$?
        echo "$rc"
    }
    c() { grep -c -- "$1" "$d/out.txt" || true; }
    local z1 z2
    z1=$(rs r1:debian12:0 r1:alma10:0)
    z2=$(rs r2:debian12:0 r2:alma10:0)
    t "모두 0 · 빈 표 — 통과" "$(jt '' "$z1"$'\n'"$z2"$'\n')" 0
    t "끝 줄의 꼴" "$(tail -n 1 "$d/out.txt")" "판정 통과 · 짝 4 · 통과 4 · 실패 0 · 알림 0 · 자가 시험 0/0(기대값 표 표 · pr)"
    t "표에 없는 6 — 실패(pr 에서도)" "$(jt '' "$(rs r1:debian12:6 r1:alma10:0)"$'\n'"$z2"$'\n')" 1
    t "표에 없는 6 — 실패 줄" "$(c '^  실패 r1 · debian12 · 종료 6(기대 0) — v$')" 1
    t "표에 있는 6 — 통과" "$(jt "$(es 'r1:debian12:6:설계')"$'\n' "$(rs r1:debian12:6 r1:alma10:0)"$'\n'"$z2"$'\n')" 0
    t "표에 있는 2 와 받은 6 — 실패" "$(jt "$(es 'r1:debian12:2:영향 판')"$'\n' "$(rs r1:debian12:6 r1:alma10:0)"$'\n'"$z2"$'\n')" 1
    t "낡은 줄(기대 6 · 받은 0) — pr 은 알림으로 지난다" "$(jt "$(es 'r1:debian12:6:설계')"$'\n' "$z1"$'\n'"$z2"$'\n' pr)" 0
    t "낡은 줄 — 알림 줄" "$(c '^  알림 r1 · debian12 · 종료 0(기대 6) — 표의 줄이 낡았다$')" 1
    t "낡은 줄 — strict 는 실패" "$(jt "$(es 'r1:debian12:6:설계')"$'\n' "$z1"$'\n'"$z2"$'\n' strict)" 1
    local x
    for x in 3 7 none timeout 1 4 5; do
        t "받은 $x — 실패" "$(jt '' "$(rs r1:debian12:"$x" r1:alma10:0)"$'\n'"$z2"$'\n')" 1
    done
    t "음성 픽스처 — 모든 이미지가 6 이면 잡혔다" "$(jt '' "$z1"$'\n'"$(rs n1:debian12:6 n1:alma10:6)"$'\n' pr n1 r1,n1)" 0
    t "음성 픽스처 — 끝 줄의 자가 시험 2/2" "$(tail -n 1 "$d/out.txt" | grep -c '자가 시험 2/2(')" 1
    t "음성 픽스처 — 한 이미지가 0 이면 실패" "$(jt '' "$z1"$'\n'"$(rs n1:debian12:6 n1:alma10:0)"$'\n' pr n1 r1,n1)" 1
    t "음성 픽스처 — 실패 줄" "$(c '^  실패 자가 시험 n1 · alma10 · 종료 0 — ')" 1
    t "음성 픽스처 — 한 이미지가 7 이면 실패" "$(jt '' "$z1"$'\n'"$(rs n1:debian12:6 n1:alma10:7)"$'\n' pr n1 r1,n1)" 1
    t "음성 픽스처 — 결과 줄이 없으면 실패" "$(jt '' "$z1"$'\n'"$(rs n1:debian12:6)"$'\n' pr n1 r1,n1)" 1
    t "짝이 빠지면 실패" "$(jt '' "$z1"$'\n'"$(rs r2:debian12:0)"$'\n')" 1
    t "짝이 빠짐 — 실패 줄" "$(c '^  실패 r2 · alma10 · 결과 줄 없음$')" 1
    t "짝이 겹치면 실패" "$(jt '' "$z1"$'\n'"$z2"$'\n'"$(rs r2:alma10:0)"$'\n')" 1
    t "고르지 않은 짝이 있으면 실패" "$(jt '' "$z1"$'\n'"$z2"$'\n'"$(rs r9:debian12:0)"$'\n')" 1
    t "고르지 않은 짝 — 실패 줄" "$(c '^  실패 고르지 않은 짝 r9 · debian12$')" 1
    t "표의 exit 7 — 종료 2" "$(jt "$(es 'r1:debian12:7:x')"$'\n' "$z1"$'\n')" 2
    t "표의 exit 0 — 종료 2" "$(jt "$(es 'r1:debian12:0:x')"$'\n' "$z1"$'\n')" 2
    t "표에 시험 픽스처 줄 — 종료 2" "$(jt "$(es 'remedy-lab-clean-link-neg:debian12:6:x')"$'\n' "$z1"$'\n')" 2
    t "표의 룰 id 에 ../ — 종료 2" \
        "$(jt "$(printf '../testbed/fixtures/clean-install/remedy-lab-clean-link-neg\tdebian12\t6\tx')"$'\n' "$z1"$'\n')" 2
    t "표의 모르는 이미지 — 종료 2" "$(jt "$(es 'r1:debian11:6:x')"$'\n' "$z1"$'\n')" 2
    t "표의 why 빈칸 — 종료 2" "$(jt "$(printf 'r1\tdebian12\t6\t ')"$'\n' "$z1"$'\n')" 2
    t "표의 겹친 줄 — 종료 2" "$(jt "$(es 'r1:debian12:6:a' 'r1:debian12:6:b')"$'\n' "$z1"$'\n')" 2
    t "표의 칸 셋 — 종료 2" "$(jt "$(printf 'r1\tdebian12\t6')"$'\n' "$z1"$'\n')" 2
    t "표의 image 칸에 이름 둘(빈칸으로 이음) — 종료 2" "$(jt "$(es 'r1:debian12 ubuntu2404:6:x')"$'\n' "$z1"$'\n')" 2
    t "표의 image 칸에 이름 둘 — 그 까닭" "$(grep -c 'image 칸에 빈칸이 있다' "$d/err.txt")" 1
    t "표의 ③ 바탕 · Windows 러너 이름은 받는다" \
        "$(jt "$(printf 'r1\tdebian:12\t6\tx\nr2\twindows-2025\t6\tx')"$'\n' "$z1"$'\n'"$z2"$'\n')" 0
    printf 'rule\timage\texit\n' >"$d/bad-head.tsv"
    t "표의 머리 줄이 다르면 틀렸다" "$( (ROOT=$d; check_table "$d/bad-head.tsv" "$d/rows.tsv") 2>/dev/null; echo $?)" 1
    printf 'rule\timage\texit\r\nr1\tdebian12\t0\r\nr1\talma10\t0\r\n' >"$d/crlf.tsv"
    printf 'rule\timage\texit\twhy\n' >"$d/empty.tsv"
    t "결과 표 — verdict 칸 없음 · CRLF 도 읽는다" "$(judge "$d/crlf.tsv" r1 debian12,alma10 "$d/empty.tsv" pr '' 표 '' >/dev/null; echo $?)" 0
    printf 'rule\timage\n' >"$d/nocol.tsv"
    t "결과 표에 exit 칸이 없으면 종료 2" "$(judge "$d/nocol.tsv" r1 debian12 "$d/empty.tsv" pr '' 표 '' >/dev/null; echo $?)" 2
    # 인자 — 스크립트를 그대로 부른다(저장소 뿌리 · 머리 줄만 있는 표).
    printf 'rule\timage\texit\tverdict\n%s\n%s\n' "$z1" "$z2" >"$d/res.tsv"
    a() { bash "$SELF" --judge "$d/res.tsv" --expect "$d/empty.tsv" "$@" 2>"$d/err.txt" >"$d/out.txt"; echo $?; }
    t "인자 — --judge 가 판정만 한다" "$(a --rules r1,r2 --images debian12,alma10 --out "$d/j")" 0
    t "인자 — --out 에 judge.tsv(머리 + 짝 4)" "$(wc -l <"$d/j/judge.tsv" | tr -d ' ')" 5
    t "인자 — --must-fail 이 고른 룰에 없으면 2" "$(a --rules r1,r2 --images debian12,alma10 --must-fail n1)" 2
    t "인자 — 그 까닭" "$(grep -c '고른 룰(--rules)에 없다: n1' "$d/err.txt")" 1
    t "인자 — --judge 에 --expect none 은 2" "$(a --rules r1 --images debian12 --expect none)" 2
    t "인자 — 모르는 --mode 는 2" "$(a --rules r1 --images debian12 --mode loose)" 2
    t "인자 — --judge 의 모르는 이미지는 2" "$(a --rules r1 --images debian11)" 2
    t "인자 — --rules 의 겹친 룰은 2" "$(a --rules r1,r1 --images debian12)" 2
    # notes 칸 — 실패 줄 끝에 까닭 · 표가 면제한 6 의 까닭이 YARA 미평가면 알림 · 안내 줄.
    nj() { # 결과 줄(notes 칸까지) · 표(머리 뒤 줄) → 종료 코드 · 판정 줄은 out.txt
        local rc=0
        printf 'rule\timage\texit\tverdict\tnotes\n%s\n' "$1" >"$d/n.tsv"
        printf 'rule\timage\texit\twhy\n%s' "$2" >"$d/ne.tsv"
        (ROOT=$d; check_table "$d/ne.tsv" "$d/nrows.tsv") 2>/dev/null || { echo 2; return 0; }
        judge "$d/n.tsv" r1 debian12 "$d/nrows.tsv" pr '' 표 '' >"$d/out.txt" || rc=$?
        echo "$rc"
    }
    t "notes — 표에 없는 6 은 실패" "$(nj "$(printf 'r1\tdebian12\t6\tv\t주의: 검사할 경로 1개가 없다')" '')" 1
    t "notes — 실패 줄 끝에 그 까닭" "$(c '^  실패 r1 · debian12 · 종료 6(기대 0) — v · 주의: 검사할 경로 1개가 없다$')" 1
    t "notes — 룰 실패의 안내 줄" "$(c '^  안내 룰의 0 아닌 종료 — ')" 1
    t "notes — 도구 실패가 없으면 그 안내는 없다" "$(c '^  안내 자가 시험 ')" 0
    t "notes — 표가 면제한 6 의 까닭이 YARA 미평가면 알림(통과)" \
        "$(nj "$(printf 'r1\tdebian12\t6\tv\t- YARA 규칙 1개를 평가하지 못했습니다')" "$(es 'r1:debian12:6:설계')"$'\n')" 0
    t "notes — 그 알림 줄" "$(c '^  알림 r1 · debian12 · 종료 6(표가 면제) — 까닭에 YARA 미평가가 있다')" 1
    t "notes — 표가 면제한 6 의 다른 까닭은 통과(줄 없음)" \
        "$(nj "$(printf 'r1\tdebian12\t6\tv\t주의: 검사할 경로 1개가 없다')" "$(es 'r1:debian12:6:설계')"$'\n'; grep -c '^  ' "$d/out.txt")" "0"$'\n'"0"
    # notes_of — 엔진이 앞에 찍는 해소 못 한 줄이 길어도 YARA 미평가 줄이 남는다(400자 상한 그대로).
    local i nt
    {
        echo "검사 시작"
        echo "  주의: 선언한 것 6건이 해소되지 않았습니다:"
        for i in 1 2 3 4 5 6; do
            echo "     - '/usr/lib/systemd/system/remedy-lab-unit-$i.service' 를 담지 못했습니다 — 크기가 상한(8 MiB)을 넘어 읽지 않았습니다"
        done
        echo "검사 완료 : 다 보지 못함"
        echo "  - YARA 규칙 1개를 평가하지 못했습니다: rules/link.yar:remedy_lab_clean_link_marker"
    } >"$d/screen.txt"
    nt=$(notes_of "$d/screen.txt")
    t "notes_of — 해소 못 한 줄 여섯 뒤의 YARA 미평가 줄이 남는다" "$(grep -c '^- YARA 규칙 1개를 평가하지 못했습니다' <<<"$nt")" 1
    t "notes_of — 400자 이하 · 해소 못 한 줄은 그 뒤에" \
        "$(LC_ALL=C.UTF-8; [ ${#nt} -le 400 ] && grep -q ' / 주의: 선언한 것 6건이 해소되지 않았습니다: / ' <<<"$nt" && echo 예 ||
            echo "아니오(${#nt}자)")" 예
    t "도구 실패(none · 자가 시험)의 안내 줄" "$(jt '' "$(rs r1:debian12:none r1:alma10:0)"$'\n'"$z2"$'\n' >/dev/null; c '^  안내 자가 시험 ')" 1
    t "맨 바탕 이름 — 판정이 받는다" \
        "$(printf 'rule\timage\texit\nr1\tdebian:12\t0\nr1\tubuntu:24.04\t0\n' >"$d/bare.tsv"
          bash "$SELF" --judge "$d/bare.tsv" --expect "$d/empty.tsv" --rules r1 --images debian:12,ubuntu:24.04 >/dev/null 2>&1; echo $?)" 0
    t "파일 이름 — 맨 바탕의 : · . 는 _" "$(slug debian:12) $(slug ubuntu:24.04) $(slug debian12)" "debian_12 ubuntu_24_04 debian12"
    # --check-table — 저장소의 표 · 머리 줄만 · 저장소에 없는 룰 · 빈칸으로 가른 줄.
    ct() { bash "$SELF" --check-table "$@" >"$d/out.txt" 2>"$d/err.txt"; echo $?; }
    t "표만 — 저장소의 표가 지난다" "$(ct)" 0
    t "표만 — 머리 줄만 있는 표가 지난다" "$(ct --expect "$d/empty.tsv")" 0
    printf 'rule\timage\texit\twhy\nno-such-rule-x\tdebian12\t6\tx\n' >"$d/gone.tsv"
    t "표만 — 저장소에 없는 룰(지운 룰 · 틀린 id)은 2" "$(ct --expect "$d/gone.tsv")" 2
    t "표만 — 그 까닭" "$(grep -c '룰이 저장소에 없다.*no-such-rule-x' "$d/err.txt")" 1
    printf 'rule\timage\texit\twhy\nr1 debian12 6 x\n' >"$d/space.tsv"
    t "표만 — 빈칸으로 가른 줄은 2 · 탭 안내" "$(ct --expect "$d/space.tsv"; grep -c '칸은 탭으로 가른다' "$d/err.txt")" "2"$'\n'"1"
    t "표만 — --expect none 은 2" "$(ct --expect none)" 2
    echo "--- 통과 $pass · 실패 $bad"
    [ "$bad" = 0 ]
}

# ── 인자 ──────────────────────────────────────────────────────────────────────────────────────────
PKG=""
BIN=""
PLUGIN_DIRS=""
OUT=""
SEL_IMAGES=""
SEL_RULES=""
EXPECT="$ROOT/testbed/harness/baseline/clean-install.tsv"
MODE=strict
MUST=""
JUDGE=""
SELFTEST=0
CHECK_TABLE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --package | --bin | --plugins | --out | --images | --rules | --expect | --mode | --must-fail | --judge)
            [ $# -ge 2 ] || { echo "$1 에 값이 없다" >&2; exit 2; }
            case "$1" in
                --package) PKG=$2 ;;
                --bin) BIN=$2 ;;
                --plugins) PLUGIN_DIRS=$2 ;;
                --out) OUT=$2 ;;
                --images) SEL_IMAGES=$2 ;;
                --rules) SEL_RULES=$2 ;;
                --expect) EXPECT=$2 ;;
                --mode) MODE=$2 ;;
                --must-fail) MUST=$2 ;;
                --judge) JUDGE=$2 ;;
            esac
            shift 2 ;;
        --selftest) SELFTEST=1; shift ;;
        --check-table) CHECK_TABLE=1; shift ;;
        *) echo "모르는 인자: $1" >&2; exit 2 ;;
    esac
done
if [ "$SELFTEST" = 1 ]; then
    selftest
    exit $?
fi
# 표만 — docker 없이 기대값 표를 검사한다(PR CI 가 PR 마다 — 룰을 지우며 줄을 남긴 PR · 표에 틀린 룰 id 를 더한 PR 도 잡는다).
if [ "$CHECK_TABLE" = 1 ]; then
    [ "$EXPECT" != none ] || { echo "--check-table 에는 기대값 표가 필요하다(--expect none 은 받지 않는다)" >&2; exit 2; }
    rows=$(mktemp) || exit 2
    TMPS+=("$rows")
    check_table "$EXPECT" "$rows" || exit 2
    echo "기대값 표 통과 · ${EXPECT#"$ROOT/"} · 줄 $(wc -l <"$rows" | tr -d ' ') · 룰 $(cut -f1 "$rows" | LC_ALL=C sort -u | grep -c . || true)"
    exit 0
fi

# ── 입력 확인 — 여기서 멈추면 아무것도 짓거나 쓰지 않는다 ─────────────────────────────────────────
case "$MODE" in pr | strict) ;; *) echo "--mode 는 pr 이나 strict 다: $MODE" >&2; exit 2 ;; esac
for sel in "$SEL_RULES" "$SEL_IMAGES"; do
    if [ -n "$sel" ] && [ -n "$(tr ',' '\n' <<<"$sel" | sort | uniq -d)" ]; then
        echo "--rules · --images 에 같은 이름이 두 번 있다(짝이 겹친다): $sel" >&2
        exit 2
    fi
done
ROWS=""
# 끝 줄 · 출력에 적을 기대값 표의 이름(docker 라벨 LABEL 과 다른 변수 — 라벨 키는 늘 remedy.clean-install 이다).
TABLE_LABEL=none
if [ "$EXPECT" != none ]; then
    ROWS=$(mktemp) || exit 2
    TMPS+=("$ROWS")
    check_table "$EXPECT" "$ROWS" || exit 2
    TABLE_LABEL=${EXPECT#"$ROOT/"}
elif [ -n "$MUST" ]; then
    echo "--must-fail 는 판정과 함께 쓴다(--expect none 이 아니어야 한다)" >&2
    exit 2
fi

# 판정만 — docker 를 부르지 않는다(필수 점검 ③ · Windows 러너 걸음).
if [ -n "$JUDGE" ]; then
    [ -z "$PKG$BIN$PLUGIN_DIRS" ] || { echo "--judge 는 --package · --bin · --plugins 와 함께 쓰지 않는다" >&2; exit 2; }
    [ "$EXPECT" != none ] || { echo "--judge 에는 기대값 표가 필요하다(--expect none 은 받지 않는다)" >&2; exit 2; }
    [ -s "$JUDGE" ] || { echo "--judge 의 결과 표가 없거나 비었다: $JUDGE" >&2; exit 2; }
    [ -n "$SEL_RULES" ] && [ -n "$SEL_IMAGES" ] || { echo "--judge 에는 --rules 와 --images 가 필요하다" >&2; exit 2; }
    for n in ${SEL_IMAGES//,/ }; do
        case " $(table_images) " in *" $n "*) ;; *) echo "모르는 이미지: $n (있는 것: $(table_images))" >&2; exit 2 ;; esac
    done
    must_in "$MUST" "$SEL_RULES" || exit 2
    if [ -n "$OUT" ]; then mkdir -p "$OUT" || exit 2; fi
    jrc=0
    jout=$(judge "$JUDGE" "$SEL_RULES" "$SEL_IMAGES" "$ROWS" "$MODE" "$MUST" "$TABLE_LABEL" "$OUT") || jrc=$?
    printf '%s\n' "$jout"
    [ -z "$OUT" ] || printf '%s\n' "$jout" >>"$OUT/summary.txt"
    exit "$jrc"
fi

if [ -n "$BIN" ] || [ -n "$PLUGIN_DIRS" ]; then
    [ -z "$PKG" ] || { echo "--package 와 --bin · --plugins 는 함께 쓰지 않는다" >&2; exit 2; }
    [ -n "$BIN" ] && [ -f "$BIN" ] || { echo "--bin <remedy> 가 필요하다: ${BIN:-없음}" >&2; exit 2; }
    [ -n "$PLUGIN_DIRS" ] || { echo "--plugins <폴더>[,<폴더>…] 가 필요하다" >&2; exit 2; }
else
    [ -n "$PKG" ] && [ -f "$PKG" ] ||
        { echo "--package <remedy-linux-x64.tar.gz>(또는 --bin · --plugins)가 필요하다: ${PKG:-없음}" >&2; exit 2; }
fi
[ -n "$OUT" ] || { echo "--out <결과 폴더> 가 필요하다" >&2; exit 2; }
if [ -e "$OUT" ]; then
    [ -d "$OUT" ] || { echo "--out 이 폴더가 아니다: $OUT" >&2; exit 2; }
    [ -z "$(ls -A "$OUT" 2>/dev/null)" ] || { echo "--out 이 비어 있지 않다(회차를 섞지 않는다): $OUT" >&2; exit 2; }
fi
command -v docker >/dev/null || { echo "docker 가 없다" >&2; exit 2; }
# docker info 가 아니라 version — info 는 CLI 플러그인을 묻고, Docker Desktop 의 docker-agent 가 그때마다 끝나지 않는
# 세션 버스 둘을 띄워 WSL 세션 · wslhost 를 붙잡는다(2026-12-04 526개 쌓임 · version 은 0개)
docker version --format '{{.Server.Version}}' >/dev/null 2>&1 || { echo "docker 엔진에 닿지 못했다" >&2; exit 2; }

# 개발 꾸러미 — 맨 위 remedy-linux-x64/ 에 remedy 와 고른 룰 폴더만 담아 임시 폴더에 묶는다(--out 을 만든 뒤 그 안
# package/ 로 옮긴다). 같은 id 가 두 폴더에 있으면 어느 쪽을 쟀는지 흐려지므로 멈춘다.
dev_package() {
    local dir y id stage tmp pdirs=() ids=()
    local -A from=()
    IFS=, read -ra pdirs <<<"$PLUGIN_DIRS"
    for dir in "${pdirs[@]}"; do
        [ -d "$dir" ] || { echo "--plugins 의 폴더가 없다: $dir" >&2; return 1; }
        for y in "$dir"/*/plugin.yaml; do
            [ -f "$y" ] || continue
            id=$(basename "$(dirname "$y")")
            [ -z "${from[$id]+x}" ] || { echo "같은 룰 id 가 두 폴더에 있다: $id (${from[$id]} · $dir)" >&2; return 1; }
            from[$id]=$dir
        done
    done
    if [ -n "$SEL_RULES" ]; then
        IFS=, read -ra ids <<<"$SEL_RULES"
        for id in "${ids[@]}"; do
            [ -n "${from[$id]+x}" ] || { echo "--plugins 의 폴더에 없는 룰이다: $id" >&2; return 1; }
        done
    else
        ids=("${!from[@]}")
    fi
    tmp=$(mktemp -d) || return 1
    TMPS+=("$tmp")
    stage="$tmp/remedy-linux-x64"
    mkdir -p "$stage/plugins" && cp "$BIN" "$stage/remedy" && chmod 755 "$stage/remedy" || return 1
    for id in "${ids[@]}"; do cp -R "${from[$id]}/$id" "$stage/plugins/$id" || return 1; done
    tar -czf "$tmp/remedy-linux-x64.tar.gz" -C "$tmp" remedy-linux-x64 || return 1
    rm -rf "$stage"
    PKG="$tmp/remedy-linux-x64.tar.gz"
}
if [ -n "$BIN" ]; then dev_package || exit 2; fi

PKG="$(cd "$(dirname "$PKG")" && pwd)/$(basename "$PKG")"
HASH=$(sha256sum "$PKG" | cut -d' ' -f1)
SUMS="$(dirname "$PKG")/SHA256SUMS"
if [ -f "$SUMS" ]; then
    want=$(awk -v n="$(basename "$PKG")" '{ sub(/\r$/, ""); f = $2; sub(/^\*/, "", f) } f == n { print $1 }' "$SUMS")
    [ -n "$want" ] || { echo "SHA256SUMS 에 $(basename "$PKG") 의 줄이 없다: $SUMS" >&2; exit 2; }
    [ "$want" = "$HASH" ] || { echo "SHA256SUMS 와 맞지 않는다: $HASH ≠ $want" >&2; exit 2; }
    SUMNOTE="SHA256SUMS 일치"
elif [ -n "$BIN" ]; then
    SUMNOTE="개발 꾸러미(--bin · --plugins) — 체크섬 대조 없음"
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
must_in "$MUST" "$(IFS=,; echo "${RULES[*]}")" || exit 2

declare -A PIN KIND
ALL_IMAGES=()
while read -r name pin kind; do
    ALL_IMAGES+=("$name")
    PIN[$name]=$pin
    KIND[$name]=$kind
done <<<"$IMAGES"
# 맨 바탕(③) — 고를 때만 · 고정은 꼬리표 그대로.
for name in $BARE_IMAGES; do
    PIN[$name]=$name
    KIND[$name]=BARE
done
IMGS=()
if [ -n "$SEL_IMAGES" ]; then
    IFS=, read -ra want_images <<<"$SEL_IMAGES"
    for n in "${want_images[@]}"; do
        [ -n "${PIN[$n]+x}" ] || { echo "모르는 이미지: $n (있는 것: ${ALL_IMAGES[*]} $BARE_IMAGES)" >&2; exit 2; }
        IMGS+=("$n")
    done
else
    IMGS=("${ALL_IMAGES[@]}")
fi
[ "${#IMGS[@]}" -gt 0 ] || { echo "고른 이미지가 0개다" >&2; exit 2; }

# ── 준비 ───────────────────────────────────────────────────────────────────────────────────────
mkdir -p "$OUT/images" "$OUT/pairs" || { echo "--out 을 만들지 못했다: $OUT" >&2; exit 2; }
OUT=$(cd "$OUT" && pwd)
if [ -n "$BIN" ]; then
    mkdir -p "$OUT/package" && mv "$PKG" "$OUT/package/" || { echo "개발 꾸러미를 --out 으로 옮기지 못했다" >&2; exit 2; }
    PKG="$OUT/package/$(basename "$PKG")"
fi
RUN="$(date +%Y%m%d%H%M%S)-$$"
cleanup() { # 이 회차가 만든 컨테이너(짓는 것 · 재고 · 짝)를 지운다 — 이미지는 남긴다
    local ids
    ids=$(docker ps -aq --filter "label=$LABEL=$RUN" 2>/dev/null)
    [ -z "$ids" ] || echo "$ids" | xargs docker rm -f >/dev/null 2>&1
    rm_tmps
}
trap cleanup EXIT
trap 'exit 130' INT TERM
T_START=$(date '+%Y-%m-%d %H:%M:%S %z')
fail=0
echo "정상 설치 표 · 회차 $RUN · 룰 ${#RULES[@]} · 이미지 ${#IMGS[@]} · $(basename "$PKG") $HASH ($SUMNOTE)"
echo "기대값 표: $TABLE_LABEL · 판정 $MODE${MUST:+ · 음성 픽스처 $MUST}"

# ── 이미지 — 짓거나 다시 쓰고, 바탕 겹이 앞머리인지 · 깐 판 · 링크를 남긴다 ───────────────────────
build_image() { # 이름 · 고정 · 설치 줄 · 꼬리표 → BUILD_STATE · BUILD_SECS
    local name=$1 pin=$2 install=$3 tag=$4 log="$OUT/images/$1.build.log" c rc t0 bl tl try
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
        # 설치 줄은 배포판 저장소 · 망을 탄다 — 한 번 실패하면 한 번 더 짓는다(두 번 모두 실패면 짓지 못한 이미지).
        for try in 1 2; do
            docker rm -f "$c" >/dev/null 2>&1
            docker run --name "$c" --label "$LABEL=$RUN" "$pin" sh -c "$install" >>"$log" 2>&1 \
                && docker commit --change 'CMD ["/bin/sh"]' "$c" "$tag" >>"$log" 2>&1
            rc=$?
            [ "$rc" != 0 ] || break
            echo "설치 · commit 실패(종료 $rc · 시도 $try)" >>"$log"
            # 저장소가 잠깐 흔들린 것이면 곧바로 다시 지어도 같은 자리에서 실패한다 — 조금 쉬고 다시 짓는다.
            [ "$try" = 2 ] || sleep 20
        done
        docker rm -f "$c" >/dev/null 2>&1
        BUILD_SECS=$(($(date +%s) - t0))
        [ "$rc" = 0 ] || return 1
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

# 맨 바탕(③) — 짓지 않는다. 없으면 받고, 받은 다이제스트를 기록에 남긴다. 이름 → BUILD_STATE · BUILD_SECS.
bare_image() {
    local name=$1 log t0
    log="$OUT/images/$(slug "$1").build.log"
    BUILD_STATE=reused
    BUILD_SECS=0
    echo "맨 바탕(필수 점검 ③) $name — 짓지 않고 그 꼬리표 그대로 잰다" >"$log"
    if ! docker image inspect "$name" >/dev/null 2>&1; then
        BUILD_STATE=pulled
        t0=$(date +%s)
        docker pull -q "$name" >>"$log" 2>&1 || { echo "받지 못했다" >>"$log"; return 1; }
        BUILD_SECS=$(($(date +%s) - t0))
    fi
    echo "다이제스트 $(docker image inspect -f '{{join .RepoDigests " "}}' "$name" 2>/dev/null)" >>"$log"
}

inventory() { # 이름 · 꼬리표 · 설치 종류 — 깐 패키지와 링크(al2023 에는 find 가 없어 밖에서 센다)
    local name c rc=0 ps tag=$2 kind=$3
    name=$(slug "$1")
    case $kind in
        # shellcheck disable=SC2016
        APT | BARE) docker run --rm --network none "$tag" dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\n' \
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
    s=$(slug "$name")
    if [ "$kind" = BARE ]; then
        TAG[$name]=$name
        bare_image "$name"
    else
        install=${!kind}
        TAG[$name]="$REPO:$name-$(printf '%s|%s' "$pin" "$install" | sha256sum | cut -c1-12)"
        build_image "$name" "$pin" "$install" "${TAG[$name]}"
    fi
    # shellcheck disable=SC2181
    if [ $? = 0 ]; then
        BUILT[$name]=1
        if ! inventory "$name" "${TAG[$name]}" "${KIND[$name]}"; then
            fail=1
            echo "  $name 의 재고 목록을 남기지 못했다 — images/$s.build.log" | tee -a "$OUT/images/$s.build.log"
        fi
        p="$OUT/images/$s.packages.txt"
        l="$OUT/images/$s.links.txt"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$pin" "${TAG[$name]}" \
            "$(docker image inspect -f '{{.Id}}' "${TAG[$name]}")" "$BUILD_STATE" "$BUILD_SECS" \
            "$(pkgver "$p" systemd)" "$(pkgver "$p" cron cronie)" "$(pkgver "$p" dbus dbus-1 dbus-broker dbus-daemon)" \
            "$(wc -l <"$p" | tr -d ' ')" "$(grep -c '^etc/systemd/' "$l")" "$(wc -l <"$l" | tr -d ' ')" >>"$OUT/images.tsv"
        echo "  이미지 $name · $BUILD_STATE · ${BUILD_SECS}초 · ${TAG[$name]}"
    else
        BUILT[$name]=0
        fail=1
        printf '%s\t%s\t%s\t-\tfailed\t%s\t-\t-\t-\t-\t-\t-\n' "$name" "$pin" "${TAG[$name]}" "$BUILD_SECS" >>"$OUT/images.tsv"
        echo "  이미지 $name 을 짓지 못했다 — images/$s.build.log"
        # 결과 폴더는 러너와 함께 사라진다 — 망 · 저장소 탓인지 바탕을 받지 못한 탓인지 가르게 짓기 기록의 끝을 여기에 남긴다.
        tail -n 12 "$OUT/images/$s.build.log" 2>/dev/null | sed 's/^/    | /' || true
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

run_pair() { # 이름 · 룰 → PAIR_EXIT · PAIR_WHY
    local name=$1 rule=$2 d cid rc ps
    d="$OUT/pairs/$(slug "$1")/$2"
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
    s=$(slug "$name")
    for rule in "${RULES[@]}"; do
        if [ "${BUILT[$name]}" != 1 ]; then
            printf '%s\t%s\t%s\t%s\tnone\t-\t-\t이미지를 짓지 못했다 — images/%s.build.log\t-\n' \
                "$rule" "${RVER[$rule]}" "$name" "${PIN[$name]}" "$s" >>"$OUT/table.tsv"
            continue
        fi
        t0=$(date +%s%N)
        run_pair "$name" "$rule"
        t1=$(date +%s%N)
        secs=$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.1f", (b - a) / 1e9 }')
        d="$OUT/pairs/$s/$rule"
        if [ -s "$d/screen.txt" ]; then
            verdict=$(verdict_of "$d/screen.txt")
            notes=$(notes_of "$d/screen.txt")
        else
            verdict="-"
            notes=$PAIR_WHY
        fi
        [ "$PAIR_EXIT" = none ] || [ "$PAIR_EXIT" = timeout ] || [ -s "$d/screen.txt" ] || notes="화면이 비었다"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$rule" "${RVER[$rule]}" "$name" "${PIN[$name]}" "$PAIR_EXIT" \
            "$secs" "$verdict" "$notes" "pairs/$s/$rule" >>"$OUT/table.tsv"
        printf '  %-10s %-26s %-7s %5ss  %s\n' "$name" "$rule" "$PAIR_EXIT" "$secs" "$verdict"
    done
done
T_SCAN=$(($(date +%s) - T_SCAN))

# ── 요약 ──────────────────────────────────────────────────────────────────────────────────────────
rows=$(($(wc -l <"$OUT/table.tsv") - 1))
bad=$(awk -F'\t' 'NR > 1 && $5 !~ /^(0|2|3|6)$/' "$OUT/table.tsv" | wc -l | tr -d ' ')
[ "$bad" = 0 ] || fail=1
measured=$fail
# 판정 — 기대 짝은 고른 룰 × 고른 이미지(짓지 못한 이미지의 짝은 none 으로 표에 있다).
jout=""
if [ "$EXPECT" != none ]; then
    jrc=0
    jout=$(judge "$OUT/table.tsv" "$(IFS=,; echo "${RULES[*]}")" "$(IFS=,; echo "${IMGS[*]}")" "$ROWS" "$MODE" "$MUST" \
        "$TABLE_LABEL" "$OUT") || jrc=$?
    [ "$jrc" = 0 ] || fail=1
fi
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
    echo "기계 판정 $([ "$measured" = 0 ] && echo '모든 짝이 0 · 2 · 3 · 6 으로 재어졌다' || echo '재지 못한 짝 · 이미지가 있다')"
    if [ -n "$jout" ]; then
        echo
        echo "기대값 표 판정:"
        printf '%s\n' "$jout"
    fi
} >"$OUT/summary.txt"
echo
cat "$OUT/summary.txt"
echo
cat "$OUT/table.tsv"
if [ -n "$jout" ]; then
    echo
    printf '%s\n' "$jout"
fi
exit "$fail"
