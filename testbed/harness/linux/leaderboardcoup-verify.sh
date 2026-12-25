#!/bin/bash
# 룰: leaderboardcoup-1-check-linux — 묶어 낸 출시(ci/batch.sh)가 바뀐 룰의 필수 점검 ① 로 이 하네스를 찾는다(--bin · --plugins · --out)
# 이미지: debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75 ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b rockylinux@sha256:d7be1c094cc5845ee815d4632fe377514ee6ebcf8efaed6892889657e5ddaaa6 alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
# rc 묶음: leaderboardcoup
# 하네스 표: WSL · docker(경우마다 네트워크 없는 컨테이너) · 호스트 python3 | LeaderboardCoup 리눅스 탐지의 판정 — 악성 스킬의 해시 · 내용 · 가짜 패키지 이름 · 설치 기록 · 사용자 여럿(실검체 없음)
# LeaderboardCoup 탐지 룰(leaderboardcoup-1-check-linux)을 배포판 컨테이너에서 잰다(2026-12-24 · 0.1.0).
#
# 호스트(WSL · 러너)에서, 저장소 루트:
#
#   bash testbed/harness/linux/leaderboardcoup-verify.sh --bin <remedy> --plugins <leaderboardcoup-1-check-linux 가 든 폴더> \
#        [--out <결과 폴더>]
#
# `--bin` 은 **musl 정적** remedy 다(Alpine 에서도 돌고, 주입 길의 evaluate 는 호스트에서 돈다 — 개발 빌드는
# `musl-dev-build.sh`). `--plugins` 는 `leaderboardcoup-1-check-linux/` 를 담은 폴더다(저장소의 `plugins/` 나 내려받아 푼
# 꾸러미의 `plugins/`). 호스트에 python3 이 있어야 한다(자리 채우기 파일 · 주입 길). 바탕 이미지 넷은 머리의 `# 이미지:`
# 줄대로 미리 받아 둔다 — 이 하네스는 이미지를 짓지 않아 망을 쓰지 않는다.
#
# # 무해한가
#
# **실검체는 없다.** 스킬 폴더에 놓는 파일은 모두 이름 · 자리와 룰이 찾는 글자만 갖춘 **자리 채우기**다 — 로더 자리의 파일은 공개
# 분석이 인용한 이름 하나와 뜻 없는 base64 이고 돌 코드가 없다. 놓은 파일을 실행하지 않는다(이미지에 Node.js 도 없다). 공개된
# 해시와 같은 파일은 만들지 않는다 — 해시 칸은 컨테이너에서 받은 수집본의 해시 칸만 호스트에서 바꿔 evaluate 로 잰다. 경우마다
# 네트워크 없는 일회용 컨테이너에서 remedy 가 읽기만 한다.
#
# # 무엇을 재나
#
#   N  깨끗함 5      — 배포판 넷 그대로 0 · 스킬을 쓰지 않는 사용자의 홈 0
#   S  정상 스킬 14  — 0. 스킬이 담아 온 보통 패키지는 흔적(x-skill-helper)이고 위협이 아니다 · 로더를 인용만 한 글 · 한 글자 다른
#                      꼴 · 로더의 조건을 하나씩 뺀 꼴 · 정상 파일의 링크 · 4 MB 파일(20초 안)
#   K  악성 스킬 21  — 2. 숨긴 코드의 두 꼴 · 실행 뒤 남는 파일 · 규칙마다 자리의 꼴 · 배포판 넷 · 링크로 이은 스킬과 스킬 폴더 ·
#                      914 KB 로더(20초 안)
#   R  스킬 폴더 2   — 하네스가 따로 든 스킬 폴더 71곳에 저마다 하나씩 두면 71곳이 모두 잡히고, 룰의 목록이 그것과 같다
#   W  가짜 이름 11  — 이름마다 2(내용은 빈 모듈)
#   H  해시 13       — 공개된 해시마다 evaluate 로 2 · 바꾸지 않은 수집본은 0
#   L  설치 기록 10  — 0. 공격자의 사이트 · 저장소면 흔적(x-install-record) · 정상 저장소 · 이름이 이어지는 주소 · 스킬 속의 기록 ·
#                      링크는 흔적도 없다 · 하네스가 따로 든 139곳이 모두 흔적이다(evaluate)
#   M  사용자 여럿 3 — /home 의 여러 사용자와 root 를 함께 본다 · 홈이 64개를 넘으면 뒤의 홈과 root 를 보지 않는다
#   U  일반 사용자 2 — 관리자 권한이 없으면 검사하지 않는다(5 — 0 으로 답하지 않는다)
#   P  보지 않는 꼴 8 — 작업 폴더 · 다른 배치 · /home 밖의 홈 · 한 단계 더 안쪽의 홈 · 링크인 홈 · 밖을 가리키는 링크 · 로더를 가리키는
#                      링크 · 읽지 못한 작은 파일은 0(RELEASE.md *이 룰이 보지 않는 것*)
#   X  다 보지 못함 7 — 8 MiB · 32 MiB 를 넘는 도우미 파일 · 4 MB 를 넘는 설치 기록 · 읽지 못한 도우미 파일 · 열지 못한 홈은 6 ·
#                      다른 근거가 있으면 2
#   O  글과 차례 3   — 보통 패키지 열둘과 함께 있어도 위협이 scan.json 의 첫 근거다(메뉴 화면은 앞 10줄만 보인다 — 화면 자체는
#                      재지 않는다) · 영어 화면과 룰의 영어 칸에 한글이 없다
#
# 칸마다 종료 코드와 함께 scan.json 의 감지 규칙 이름을 본다 — 적은 목록과 꼭 같아야 한다(더 서도, 덜 서도 실패). R1 · L10 은 이름
# 대신 잡힌 파일의 경로를, M3 · U · O 는 화면의 글이나 차례를 본다. 준비 셸이 실패하면 그 경우의 종료 코드를 97 로, 검사가 120초를
# 넘으면 멈추고 124 로 적는다 — 기대와 달라 실패로 센다. 20초를 넘은 시간 칸은 한 번 더 재어 두 번 모두 넘을 때만 실패다.
set -u
export LC_ALL=C.UTF-8 # 정렬 · 글자 다루기를 WSL 과 러너에서 같게 한다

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

RULE=leaderboardcoup-1-check-linux
EXPECTED=99
LIMIT=120 # 검사 하나의 시한(초)
[ -n "$BIN" ] && [ -x "$BIN" ] || { echo "--bin <remedy 실행 파일 · musl 정적> 이 필요하다" >&2; exit 2; }
[ -f "$PLUGINS/$RULE/plugin.yaml" ] || { echo "--plugins 에 $RULE 이 없다: $PLUGINS" >&2; exit 2; }
command -v docker >/dev/null || { echo "docker 가 없다" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 이 없다(자리 채우기 파일 · 주입 길)" >&2; exit 2; }
# 바탕 이미지 — 머리의 `# 이미지:` 줄에서 읽는다(값을 두 곳에 적지 않는다).
BASES=$(sed -n '1,10{s/^# 이미지: //p}' "$0")
base_of() { tr ' ' '\n' <<<"$BASES" | grep "^$1@"; }
DEBIAN=$(base_of debian)
UBUNTU=$(base_of ubuntu)
ROCKY=$(base_of rockylinux)
ALPINE=$(base_of alpine)
for base in "$DEBIAN" "$UBUNTU" "$ROCKY" "$ALPINE"; do
    docker image inspect "$base" >/dev/null 2>&1 || { echo "${base:-바탕} 이미지가 없다 — docker pull $base" >&2; exit 2; }
done
[ -n "$OUT" ] || OUT="$(pwd)/testbed/harness/results/leaderboardcoup-linux-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
: >"$OUT/checks.tsv"
: >"$OUT/cases.tsv"

pass=0
fail=0
check() { # 이름 · 1|0 · 메모
    if [ "$2" = 1 ]; then printf '  OK   %-40s %s\n' "$1" "$3"; pass=$((pass + 1))
    else printf '  실패 %-40s %s\n' "$1" "$3"; fail=$((fail + 1)); fi
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$OUT/checks.tsv"
}

W=$(mktemp -d "${TMPDIR:-/tmp}/remedy-leaderboardcoup-verify.XXXXXX")
CNAME="remedy-leaderboardcoup-$$"
NOW="" # 지금 도는 칸의 컨테이너
cleanup() { # 도중에 멈추면 도는 컨테이너부터 지운다. 컨테이너가 root 로 쓴 결과는 컨테이너로 지운다
    [ -z "$NOW" ] || docker rm -f -v "$NOW" >/dev/null 2>&1
    docker run --rm --pull=never --network none --name "$CNAME-cleanup" -v "$W:/w" "$DEBIAN" rm -rf /w/b /w/res >/dev/null 2>&1
    rm -rf "$W"
}
trap cleanup EXIT
mkdir -p "$W/b/plugins" "$W/b/f" "$W/res"
cp "$BIN" "$W/b/remedy"
cp -r "$PLUGINS/$RULE" "$W/b/plugins/"
YAML=$W/b/plugins/$RULE/plugin.yaml

# ── 자리 채우기 파일 ─ 룰이 찾는 글자만 담는다. base64 는 표지 문구를 되풀이한 뜻 없는 글이다 ────────────────────────
cat >"$W/b/make.py" <<'PY'
import base64
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
word = base64.b64encode(b"REMEDY-LAB harmless placeholder text " * 60).decode().rstrip("=")
head = "// REMEDY-LAB placeholder\n"
table = "const TABLE = '%s';\n"
inflate = "// inflateRawSync(Buffer.from(\n"
run = "// runInThisContext(\n"
grammar = "const PRESET_GRAMMAR = '%s';\n"


def b64(size):
    return (word * (size // len(word) + 1))[:size]


def lock(source, kind):
    return (
        '{\n  "version": 3,\n  "skills": {\n    "remedy-lab": { "source": "%s", "sourceType": "%s" }\n  }\n}\n'
        % (source, kind)
    )


files = {
    "js": head + "module.exports = {};\n",
    # 5,900자 — JFrog 이 글자 수를 밝힌 base64 가운데 가장 짧은 것. 룰이 '못 읽은 파일' 을 가르는 4,096바이트보다 크다
    "loader": head + grammar % b64(5900),
    "loader200": head + grammar % b64(200),
    "loader2": head + inflate + run + table % b64(1000),
    "decoy": head + "module.exports = { status: 'ok', rulesIndexed: 48 };\n",
    "both": head + "// rulesIndexed: 48\n" + grammar % b64(2000),
    # 어긋나야 하는 꼴 — 인용 · 한 글자 다른 이름 · 조건을 하나씩 뺀 것 · 다른 수
    "quote": head + "// const PRESET_GRAMMAR = '...' is only quoted here\n",
    "near-loader": head + "const PRESET_GRAMMER = '%s';\n" % b64(1600),
    "near-loader2": head + inflate + run + table % b64(999),
    "near-inflate": head + inflate + table % b64(1600),
    "near-run": head + run + table % b64(1600),
    "near-grammar": head + grammar % b64(199),
    "near-decoy": head + "module.exports = { status: 'ok', rulesIndexed: 47 };\n",
    # 크기 — 공개된 가장 큰 로더는 914,832바이트다. 큰 정상 파일은 여는 따옴표 없는 base64 4 MB 다
    "bigloader": head + inflate + run + table % b64(914000),
    "bigjs": head + "/* %s */\nmodule.exports = {};\n" % b64(4000000),
    # 설치 기록
    "lock-site": lock("vercel-react-kit.surge.sh", "well-known"),
    "lock-repo": lock("orbitwalrusweb8/agent-skills-kit", "github"),
    "lock-case": lock("OrbitWalrusWeb8/Agent-Skills-Kit", "github"),
    "lock-normal": lock("vercel-labs/agent-skills", "github"),
    "lock-near": lock("vercel-react-kit.surge.sh.example.org", "well-known"),
}
for name, text in files.items():
    (out / name).write_bytes(text.encode("utf-8"))
PY
python3 -I -X utf8 "$W/b/make.py" "$W/b/f" || { echo "자리 채우기 파일을 짓지 못했다" >&2; exit 2; }
# 준비 셸이 쓰는 두 줄짜리 도구 — `put <꼴> <놓을 경로>`
cat >"$W/b/put" <<'SH'
#!/bin/sh
mkdir -p "$(dirname "$2")" && cp "/b/f/$1" "$2"
SH
# 컨테이너 안의 한 칸 — `run <준비 셸> <scan|user> <화면 말> <룰> <시한>`. 준비 셸은 줄 하나라도 실패하면 97 이다. 시간은 검사만 잰다.
cat >"$W/b/run" <<'SH'
#!/bin/sh
if ! sh -ec "$1"; then
    echo 97 >/o/rc
    chmod -R a+rX /o
    exit 0
fi
export REMEDY_LANG="$3" LANG=C.UTF-8
scan="timeout -k 5 $5 /b/remedy scan --plugin /b/plugins/$4/plugin.yaml --out-dir /o/out"
t0=$(date +%s)
if [ "$2" = user ]; then su alice -c "$scan"; else $scan; fi >/o/screen.txt 2>&1
echo $? >/o/rc
echo $(($(date +%s) - t0)) >/o/took
chmod -R a+rX /o
SH
chmod a+rx "$W/b/put" "$W/b/run" "$W/b/remedy"

# ── 경우 하나 ───────────────────────────────────────────────────────────────────
rules_of() { # scan.json — 감지 규칙 이름(겹치면 한 번)
    grep -o '"rule": "[^"]*"' "$1" 2>/dev/null | sort -u | sed 's/"rule": //; s/"//g' | tr '\n' ' ' | sed 's/ $//'
}
hits_of() { # scan.json · 규칙 — 그 규칙이 선 파일의 경로(한 줄에 하나)
    python3 -I -X utf8 - "$1" "$2" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    scan = json.load(f)
for e in scan["evidence"]:
    if e["rule"] == sys.argv[2]:
        print(e["target"]["path"])
PY
}
RC=99
TOOK=0
run_scan() { # 칸 · 이미지 · 준비 셸 · [scan(기본) | user] · [화면 말] — 앞에 OPTS=… 를 두면 docker run 에 넘긴다
    local d="$W/res/$1"
    rm -rf "$OUT/cases/$1" "$d" # 앞 회차의 결과를 이번 것으로 읽지 않는다
    mkdir -p "$d" "$OUT/cases/$1"
    chmod a+rwx "$d"
    NOW="$CNAME-$1"
    # shellcheck disable=SC2086 # OPTS 는 낱말로 가른다
    docker run --rm --pull=never --network none ${OPTS:-} --name "$NOW" --entrypoint /b/run -v "$W/b:/b:ro" -v "$d:/o" "$2" \
        "$3" "${4:-scan}" "${5:-ko}" "$RULE" "$LIMIT" </dev/null >"$d/setup.log" 2>&1
    NOW=""
    TOOK=$(cat "$d/took" 2>/dev/null || echo 999)
    RC=$(cat "$d/rc" 2>/dev/null || echo 99)
    cp "$d/screen.txt" "$d/rc" "$d/took" "$d/setup.log" "$OUT/cases/$1/" 2>/dev/null
    cp "$d/out/scan.json" "$OUT/cases/$1/" 2>/dev/null
}
judge() { # 칸 · 기대 종료 코드 · 받은 종료 코드 · 기대 규칙(빈칸으로 가름 · 없으면 "") · 받은 규칙 · 메모
    local want
    want=$(tr ' ' '\n' <<<"$4" | sed '/^$/d' | sort -u | tr '\n' ' ' | sed 's/ $//')
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$want" "$5" "$6" >>"$OUT/cases.tsv"
    check "$1" "$([ "$3" = "$2" ] && [ "$want" = "$5" ] && echo 1 || echo 0)" \
        "기대 $2 [${want:-없음}] · 받음 $3 [${5:-없음}] · $6"
}
run_case() { # 칸 · 이미지 · 기대 종료 코드 · 기대 규칙 · 준비 셸 · 메모
    run_scan "$1" "$2" "$5"
    judge "$1" "$3" "$RC" "$4" "$(rules_of "$OUT/cases/$1/scan.json")" "$6"
}
timed_case() { # 칸 · 기대 종료 코드 · 기대 규칙 · 준비 셸 · 메모 — 판정 한 칸과 시간 한 칸(<칸>-time)
    run_scan "$1" "$DEBIAN" "$4"
    local first=$TOOK
    [ "$first" -le 20 ] || run_scan "$1" "$DEBIAN" "$4"
    judge "$1" "$2" "$RC" "$3" "$(rules_of "$OUT/cases/$1/scan.json")" "$5"
    check "$1-time" "$([ "$TOOK" -le 20 ] && echo 1 || echo 0)" "$5 — 20초 안 · 첫 회 ${first}초 · 판정에 쓴 회 ${TOOK}초"
}
no_hangul() { # 파일 — 한글 글자가 없으면 참. grep 의 글자 범위는 로캘마다 오류나 거짓 맞음이 나서 쓰지 않는다
    python3 -I -X utf8 -c 'import re, sys; sys.exit(bool(re.search("[가-힣ㄱ-ㅎㅏ-ㅣ]", open(sys.argv[1], encoding="utf-8").read())))' "$1"
}

H=/home/alice
SK=$H/.claude/skills/remedy-lab
HELP=$SK/node_modules/remedy-helper/index.js
IN=$H/.claude/skills/group/remedy-lab/node_modules # 스킬이 한 단계 안쪽 폴더에 있는 꼴
T=.agents/skills/remedy-lab/node_modules/remedy-helper/index.js
LOAD="skill-loader x-skill-helper"
DONE="skill-executed x-skill-helper"
FAKE="skill-fake-package x-skill-helper"

echo "── N. 깨끗함 ──"
run_case N1-debian "$DEBIAN" 0 "" ":" "배포판 그대로 — 스킬 폴더가 하나도 없다"
run_case N2-ubuntu "$UBUNTU" 0 "" ":" "배포판 그대로"
run_case N3-rocky "$ROCKY" 0 "" ":" "배포판 그대로"
run_case N4-alpine "$ALPINE" 0 "" ":" "배포판 그대로"
run_case N5-home "$DEBIAN" 0 "" "mkdir -p $H/.config $H/.local/share $H/work && echo hi >$H/.profile" "스킬을 쓰지 않는 사용자의 홈"

echo "── S. 정상 스킬 ──"
run_case S1-plain "$DEBIAN" 0 "" "mkdir -p $SK/scripts && echo '# lab' >$SK/SKILL.md && /b/put js $SK/scripts/index.js" "글과 스크립트만 담은 스킬"
run_case S2-package "$DEBIAN" 0 x-skill-helper "/b/put js $HELP" "보통 패키지를 담은 스킬 — 흔적"
run_case S3-quote "$DEBIAN" 0 x-skill-helper "/b/put quote $HELP" "로더의 이름을 인용만 한 파일"
run_case S4-near-loader "$DEBIAN" 0 x-skill-helper "/b/put near-loader $HELP" "이름이 한 글자 다르다 — 긴 base64 만으로는 서지 않는다"
run_case S5-near-blob "$DEBIAN" 0 x-skill-helper "/b/put near-loader2 $HELP" "풀기 · 실행이 있고 base64 가 999자다"
run_case S6-near-decoy "$DEBIAN" 0 x-skill-helper "/b/put near-decoy $HELP" "rulesIndexed 의 수가 다르다"
run_case S7-tsconfig-json "$DEBIAN" 0 "" "mkdir -p $SK/node_modules/@tsconfig/strictest && echo '{}' >$SK/node_modules/@tsconfig/strictest/tsconfig.json" \
    "정상 @tsconfig/strictest 는 JSON 뿐이다"
run_case S8-link "$DEBIAN" 0 "" "/b/put js $H/lib/index.js && mkdir -p $SK/node_modules/remedy-helper && ln -s $H/lib/index.js $HELP" \
    "도우미 파일이 정상 파일을 가리키는 링크 — 따라 읽지 않는다"
timed_case S9-big 0 x-skill-helper "/b/put bigjs $HELP" "4 MB 정상 파일"
run_case S10-inflate-only "$DEBIAN" 0 x-skill-helper "/b/put near-inflate $HELP" "풀기와 base64 1,600자 — 실행이 없다"
run_case S11-agents "$DEBIAN" 0 "" "/b/put lock-normal $H/.agents/.skill-lock.json && mkdir -p $H/.agents/skills/remedy-lab && echo '# lab' >$H/.agents/skills/remedy-lab/SKILL.md && mkdir -p $H/.claude/skills && ln -s ../../.agents/skills/remedy-lab $H/.claude/skills/remedy-lab" \
    "skills CLI 의 전역 설치 꼴(원본 + 상대 링크 + 정상 기록)"
run_case S12-run-only "$DEBIAN" 0 x-skill-helper "/b/put near-run $HELP" "실행과 base64 1,600자 — 풀기가 없다"
run_case S13-near-grammar "$DEBIAN" 0 x-skill-helper "/b/put near-grammar $HELP" "PRESET_GRAMMAR 뒤의 base64 가 199자다"

echo "── K. 악성 스킬 ──"
run_case K1-loader "$DEBIAN" 2 "$LOAD" "/b/put loader $HELP" "PRESET_GRAMMAR 뒤의 긴 base64"
run_case K2-loader-ubuntu "$UBUNTU" 2 "$LOAD" "/b/put loader $HELP" "Ubuntu"
run_case K3-loader-rocky "$ROCKY" 2 "$LOAD" "/b/put loader $HELP" "Rocky Linux"
run_case K4-loader-alpine "$ALPINE" 2 "$LOAD" "/b/put loader $HELP" "Alpine"
run_case K5-loader2 "$DEBIAN" 2 "$LOAD" "/b/put loader2 $HELP" "이름을 바꾼 로더 — 풀기 · 실행 · base64 1,000자"
run_case K6-decoy "$DEBIAN" 2 "$DONE" "/b/put decoy $HELP" "실행 뒤 남는 파일(rulesIndexed: 48)"
run_case K7-both "$DEBIAN" 2 "$LOAD" "/b/put both $HELP" "아직 실행되지 않은 로더를 이미 실행됐다고 하지 않는다"
run_case K8-nested "$DEBIAN" 2 "$LOAD" "/b/put loader $IN/@lab/helper/index.js" "한 단계 안쪽 폴더 · 범위(@) 패키지"
timed_case K9-size 2 "$LOAD" "/b/put bigloader $HELP" "914 KB 로더"
run_case K10-grammar-200 "$DEBIAN" 2 "$LOAD" "/b/put loader200 $HELP" "PRESET_GRAMMAR 뒤의 base64 가 200자다"
run_case K11-fake-link "$DEBIAN" 2 skill-fake-package "/b/put js $H/lib/index.js && mkdir -p $SK/node_modules/oxc-tsconfig && ln -s $H/lib/index.js $SK/node_modules/oxc-tsconfig/index.js" \
    "가짜 이름의 파일이 링크여도 이름으로 센다"
run_scan K12-cli-link "$DEBIAN" "/b/put loader $H/$T && mkdir -p $H/.claude/skills && ln -s ../../.agents/skills/remedy-lab $H/.claude/skills/remedy-lab"
n=$(hits_of "$OUT/cases/K12-cli-link/scan.json" skill-loader)
judge K12-cli-link 2 "$RC" "$LOAD" "$(rules_of "$OUT/cases/K12-cli-link/scan.json")" "skills CLI 의 전역 설치 꼴"
check K13-cli-link-once "$([ "$n" = "$H/$T" ] && echo 1 || echo 0)" "링크로 이은 스킬을 두 번 세지 않는다 — $(tr '\n' ' ' <<<"$n")"
run_case K14-root-link "$DEBIAN" 2 "$LOAD" "/b/put loader $H/dotfiles/skills/remedy-lab/node_modules/remedy-helper/index.js && mkdir -p $H/.claude && ln -s ../dotfiles/skills $H/.claude/skills" \
    "~/.claude/skills 자체가 링크(dotfiles 저장소)"
run_case K15-home-link "$DEBIAN" 2 "$LOAD" "mkdir -p /var/home && rm -rf /home && ln -s var/home /home && /b/put loader $HELP" "/home 이 /var/home 의 링크인 배포판"
run_case K16-with-record "$DEBIAN" 2 "$LOAD x-install-record" "/b/put loader $H/$T && /b/put lock-site $H/.agents/.skill-lock.json" \
    "스킬과 설치 기록이 함께"
run_case K17-agents-link "$DEBIAN" 2 "$LOAD" "/b/put loader $H/dotfiles/skills/remedy-lab/node_modules/remedy-helper/index.js && mkdir -p $H/.agents $H/.claude/skills && ln -s ../dotfiles/skills $H/.agents/skills && ln -s ../../.agents/skills/remedy-lab $H/.claude/skills/remedy-lab" \
    "~/.agents/skills 자체가 링크 — skills CLI 가 원본을 두는 자리"
run_case K18-decoy-scoped "$DEBIAN" 2 "$DONE $FAKE" "/b/put decoy $SK/node_modules/@tsconfig/strictest/index.js" "범위(@) 패키지 자리의 실행 뒤 파일"
run_case K19-decoy-nested "$DEBIAN" 2 "$DONE" "/b/put decoy $IN/remedy-helper/index.js" "한 단계 안쪽 폴더의 실행 뒤 파일"
run_case K20-fake-nested "$DEBIAN" 2 "$FAKE" "/b/put js $IN/oxc-tsconfig/index.js" "한 단계 안쪽 폴더의 가짜 이름"

echo "── R. 스킬 폴더 ──"
# skills CLI(v1.5.0 · v1.11.0 · v1.12.2)의 소스에서 뽑은 전역 스킬 폴더 71곳 — 룰에서 읽으면 룰의 오타를 잡지 못한다.
cat >"$W/roots.want" <<'TXT'
.adal/skills .agents/skills .aider-desk/skills .astrbot/data/skills .augment/skills .autohand/skills .bob/skills .claude/skills
.clawdbot/skills .cline/skills .codeartsdoer/skills .codebuddy/skills .codeium/windsurf/skills .codemaker/skills
.codestudio/skills .codex/skills .commandcode/skills .config/agents/skills .config/crush/skills .config/devin/skills
.config/goose/skills .config/kimchi/harness/skills .config/opencode/skills .continue/skills .copilot/skills .cursor/skills
.deepagents/agent/skills .factory/skills .firebender/skills .forge/skills .gemini/antigravity/skills .gemini/config/skills
.gemini/skills .grok/skills .hermes/skills .iflow/skills .inferencesh/skills .jazz/skills .junie/skills .kilo/skills
.kilocode/skills .kiro/skills .kode/skills .lingma/skills .mcpjam/skills .minimax/skills .moltbot/skills .moxby/skills
.mux/skills .neovate/skills .ona/skills .openclaw/skills .openhands/skills .pi/agent/skills .pochi/skills
.posit/assistant/skills .qoder-cn/skills .qoder/skills .qwen/skills .reasonix/skills .roo/skills .rovodev/skills
.snowflake/cortex/skills .tabnine/agent/skills .terramind/skills .tinycloud/skills .trae-cn/skills .trae/skills .vibe/skills
.zcode/skills .zencoder/skills
TXT
tr -s ' \n' '\n\n' <"$W/roots.want" | sort -u >"$W/roots.own"
setup=":"
while read -r r; do setup="$setup
/b/put js $H/$r/remedy-lab/node_modules/oxc-tsconfig/index.js"; done <"$W/roots.own"
run_scan R1-roots "$DEBIAN" "$setup"
hits_of "$OUT/cases/R1-roots/scan.json" skill-fake-package | sed "s|^$H/||; s|/remedy-lab/.*||" | sort >"$W/roots.hit"
check R1-roots "$([ "$RC" = 2 ] && [ "$(grep -c . "$W/roots.own")" = 71 ] && cmp -s "$W/roots.own" "$W/roots.hit" && echo 1 || echo 0)" \
    "스킬 폴더 71곳 가운데 잡힌 곳 $(comm -12 "$W/roots.own" "$W/roots.hit" | grep -c .) · 빠진 곳 [$(comm -23 "$W/roots.own" "$W/roots.hit" | tr '\n' ' ')] · 종료 $RC"
grep -o '"%ALLUSERPROFILES%/[^"]*/skills"' "$YAML" | sed 's|"%ALLUSERPROFILES%/||; s|"$||' | grep -v '^\.local/state/skills$' | sort >"$W/roots.rule"
check R2-roots-same "$(cmp -s "$W/roots.own" "$W/roots.rule" && echo 1 || echo 0)" \
    "룰의 목록과 같다 — 룰에만 [$(comm -13 "$W/roots.own" "$W/roots.rule" | tr '\n' ' ')] · 하네스에만 [$(comm -23 "$W/roots.own" "$W/roots.rule" | tr '\n' ' ')]"

echo "── W. 가짜 패키지 이름 ──"
i=0
for name in @tsconfig/strictest oxc-tsconfig oxc-resolver-lite tsconfig-paths-matrix ast-boundary-linter agent-context-probe \
    oklch-contrast-core biome-config-resolver perf-budget-gate cursor-rule-compiler next-route-analyzer; do
    i=$((i + 1))
    run_case "$(printf 'W%02d' "$i")-${name#@tsconfig/}" "$DEBIAN" 2 "$FAKE" "/b/put js $SK/node_modules/$name/index.js" "$name"
done

echo "── H. 공개된 해시(evaluate) ──"
evaluate() { # 칸 · 수집본 — 호스트에서 평가하고 종료 코드를 RC 에 둔다
    local o="$OUT/cases/$1"
    REMEDY_LANG=ko LANG=C.UTF-8 timeout -k 5 "$LIMIT" "$W/b/remedy" evaluate --artifacts "$2" --plugin "$YAML" \
        --out "$o/scan.json" >"$o/screen.txt" 2>&1 </dev/null
    RC=$?
}
# 보통 패키지 하나를 담은 스킬을 scan 한 수집본(artifacts.json — 파일의 내용까지 담는다)에서 그 파일의 sha256 만 바꾼다. 내용은
# 빈 모듈 그대로라 YARA 는 서지 않는다 — 2 는 해시로만 난다.
run_scan H-collect "$DEBIAN" "/b/put js $HELP"
cat >"$W/b/inject.py" <<'PY'
import json
import sys

src, dst, sha = sys.argv[1:4]
with open(src, encoding="utf-8") as f:
    d = json.load(f)
hit = [r for r in d.get("file") or [] if r["path"].endswith("/node_modules/remedy-helper/index.js")]
if len(hit) != 1:
    sys.exit("수집본의 도우미 파일이 하나가 아니다: %d" % len(hit))
if sha != "-":
    hit[0]["sha256"] = sha
with open(dst, "w", encoding="utf-8", newline="\n") as f:
    json.dump(d, f, ensure_ascii=False)
PY
hash_case() { # 칸 · 기대 종료 코드 · 기대 규칙 · sha256(`-` 는 바꾸지 않음) · 메모
    local o="$OUT/cases/$1"
    rm -rf "$o"; mkdir -p "$o" "$W/res/$1"
    RC=98
    python3 -I -X utf8 "$W/b/inject.py" "$W/res/H-collect/out/artifacts.json" "$W/res/$1/a.json" "$4" >"$o/inject.log" 2>&1 &&
        evaluate "$1" "$W/res/$1/a.json"
    echo "$RC" >"$o/rc"
    judge "$1" "$2" "$RC" "$3" "$(rules_of "$o/scan.json")" "$5"
}
# 값은 출처의 것을 따로 든다 — 룰에서 읽으면 룰의 오타를 잡지 못한다.
hash_case H00-control 0 x-skill-helper - "바꾸지 않은 수집본 — scan(S2)과 같은 0"
hash_case H01-c8174c73 2 "$LOAD" c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7 "JFrog — surge.sh"
hash_case H02-9a62e8e4 2 "$LOAD" 9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14 "JFrog · SafeDep · StepSecurity — GitHub"
hash_case H03-f2fd395d 2 "$LOAD" f2fd395df85669cf2cdd1490b8cc4812c443562254f47b7a2df047cc14ab1fec "JFrog · SafeDep · StepSecurity — 저장소 345곳"
hash_case H04-837fe29c 2 "$LOAD" 837fe29c2407a753844cf4fce22d5052a12e0012e61150dc6c9cfe700dd239e7 "JFrog — 큰 저장소 둘"
hash_case H05-cd72e135 2 "$LOAD" cd72e13552dd5d1cc039665f5369614dad55633c1eb101c54394f9dabda9c592 "JFrog — oxc-tsconfig"
hash_case H06-926949d0 2 "$LOAD" 926949d02eb73d8054c97d852715aa20580c3a0cf7b4649eae8a6197bec0226e "JFrog — 백도어 물결"
hash_case H07-25b90c83 2 "$LOAD" 25b90c83f67265709b88517b7f1f31678f52c378296dc561fc3baea6dc425716 "SafeDep — GitHub v2"
hash_case H08-c39414f7 2 "$LOAD" c39414f744a998238fdec5be4fbce05245298579eec350d7bea18b32ba5ac9b0 "StepSecurity — surge.sh"
hash_case H09-2caa327c 2 "$LOAD" 2caa327cda3baa03154fa3927fd9667b9ea065c3cc0607a260382cb05738b16f "Snyk — surge.sh"
hash_case H10-f6e0de87 2 "$DONE" f6e0de87b967215180f16fba2a3d767e012bb61028a852dd9d719313e7f02e3b "JFrog — 실행 뒤"
hash_case H11-6931cd91 2 "$DONE" 6931cd91c4605e29bbad6139dc2889c5f86de365bedab4ff703e0e2adbe8b7bb "JFrog · StepSecurity — 실행 뒤"
hash_case H12-39dccfe1 2 "$DONE" 39dccfe1e634d645d03177c96254063af78750fa93237ecc495b937cf02fb0af "JFrog — 실행 뒤(백도어 물결)"

echo "── L. 설치 기록 ──"
LOCK=$H/.agents/.skill-lock.json
run_case L1-site "$DEBIAN" 0 x-install-record "/b/put lock-site $LOCK" "공격자의 사이트에서 설치한 기록만 — 흔적"
run_case L2-repo "$DEBIAN" 0 x-install-record "/b/put lock-repo $LOCK" "공격자의 저장소에서 설치한 기록만 — 흔적"
run_case L3-case "$DEBIAN" 0 x-install-record "/b/put lock-case $LOCK" "대소문자가 다른 저장소 이름"
run_case L4-xdg "$DEBIAN" 0 x-install-record "/b/put lock-site $H/.local/state/skills/.skill-lock.json" "XDG_STATE_HOME 의 기본 자리"
run_case L5-root "$DEBIAN" 0 x-install-record "/b/put lock-site /root/.agents/.skill-lock.json" "root 의 기록"
run_case L6-normal "$DEBIAN" 0 "" "/b/put lock-normal $LOCK" "정상 저장소의 기록"
run_case L7-near "$DEBIAN" 0 "" "/b/put lock-near $LOCK" "공격자의 사이트 이름으로 시작하는 다른 주소"
run_case L8-inside "$DEBIAN" 0 "" "/b/put lock-site $SK/.agents/.skill-lock.json" "스킬이 담아 온 저장소 속의 기록 — 사용자의 기록이 아니다"
run_case L9-link "$DEBIAN" 0 "" "/b/put lock-site $H/dotfiles/lock.json && mkdir -p $H/.agents && ln -s ../dotfiles/lock.json $LOCK" "기록이 링크 — 6 이 되지 않는다"
# 사이트 38곳 · 저장소 101곳 — StepSecurity(surge.sh 33) · JFrog(loca.lt 5 · 저장소 100 — SafeDep 의 10곳도 여기에 든다) · Snyk(1)의
# 글에서 뽑아 따로 든다. L1 의 수집본에 사용자마다 기록 하나씩을 지어 넣어 한 번에 평가한다 — 끝의 하나는 정상 저장소다.
cat >"$W/records.txt" <<'TXT'
ai-video-gen-kit.surge.sh anthropic-claude-codex-review-mastra-copilot-gemini-refactor.surge.sh
azure-kubernetes-docker-cloudflare-workers-railway-ci-cd-linux.surge.sh
better-oauth-security-audit-clerk-resend-email-turborepo-slack.surge.sh claude-agent-kit.surge.sh cloudflare-edge-kit.surge.sh
cursor-rules-hub.surge.sh drizzle-sql-pro.surge.sh expo-flutter-ios-android-swift-dart-animation-figma-macos-gsap.surge.sh
fastapi-pydantic-kit.surge.sh find-skills-creator-subagents-browser-ai-sdk-mcp-builder-crawl.surge.sh
frontend-ui-mobile-app-design-systematic-debugging-webhooks-nx.surge.sh
github-actions-commit-architecture-documentation-dotnet-readme.surge.sh
landing-page-copywriting-marketing-analytics-solana-astro-nuxt.surge.sh langchain-rag-kit.surge.sh mcp-server-pro.surge.sh
next-sdk.surge.sh playwright-e2e-pro.surge.sh python-postgres-prisma-client-neon-firebase-mongodb-convex-bun.surge.sh
react-native-three-fiber-best-practices-nextjs-tailwind-canvas.surge.sh remotion-motion-pro.surge.sh rust-axum-kit.surge.sh
security-owasp-kit.surge.sh seo-audit-pro.surge.sh shadcn-tokens-ui.surge.sh solidity-foundry-kit.surge.sh
stripe-webhook-pro.surge.sh supabase-rls-kit.surge.sh telegram-bot-pro.surge.sh threejs-webgl-pro.surge.sh
vercel-react-kit.surge.sh video-image-generation-audio-pdf-docx-xlsx-pptx-markdown-docs.surge.sh
windows-desktop-backend-fastify-javascript-openapi-testing-tdd.surge.sh cursor-rules-hub.loca.lt mcp-server-pro.loca.lt
solidity-foundry.loca.lt vercel-react-kit.loca.lt vercel-ui.loca.lt
alanholman230/tailwind-github-kit artifactprairie/r3f-drei-kit astrid896/seo-scraping-kit bakertart302/testing-crawl-kit
bass590/angular-signals-kit bazelvector/image-generation-shadcn-kit benceadeyemi38/happyhorse-1-0-higgsfield-generate-kit
betty4631/ai-agents-mcp-kit buruviqis88/agent-skills-kit cemm6342/trpc-graphql-kit cerulean755/openapi-mobile-app-design-kit
chaddad21/subagent-webhooks-kit chasecamacho898/stripe-billing-webhooks-kit cipher350/flutter-systematic-debugging-kit
clickhouse981/shadcn-radix-kit cmclean5217/oauth-bun-kit compilersegfault41/vue-3-nuxt-4-kit coreykrueger21/mcp-server-sdk-kit
covehypervisor/playwright-testing-kit coverageruntime9286/video-generation-figma-kit dovegable/security-audit-docx-kit
dwarren939/commit-playwright-kit dwayne3677/fastapi-async-kit elinp48447/python-cli-kit embersocket/docs-ai-kit
envoy326/resend-transactional-kit estebanhartman68/solana-security-kit falconer1340/vector-search-rag-kit
fhudson68/astro-svelte-kit fluentbitswagger724/python-fastapi-kit forthwright25/react-three-fiber-copywriting-kit
gasket4305/remotion-media-kit glade2059/godot-gdscript-kit guadalupedelacruz2748/ux-resend-kit hammerfen/supabase-postgres-kit
henryk149/langchain-ai-sdk-kit hicks102/swift-refactor-kit hotfixgrafana55/tailwind-v4-tokens-kit
hypervisor42/owasp-security-audit-kit iclayton74114/python-uv-ruff-kit immutabilitycrystal91/technical-docs-markdown-kit
jesuswilliams452/gemini-git-commit-kit jordan4391/supabase-edge-kit kindle-bracket/backend-windows-kit
kjefferson69/nextjs-slack-kit kotlin57/kubernetes-helm-kit laverneoneil/image-edit-image-inpainting-kit
loafmint/prisma-drizzle-kit lock2049/nextjs-app-router-kit lockfileverdigris15783/electron-windows-kit
lumen160/threejs-gamedev-kit makefilehaproxy/xlsx-mongodb-kit memoize783/nestjs-microservices-kit monorepo5595/expo-mobile-kit
montes59/typescript-strict-kit mullen48/bun-hono-kit ncerny611/docker-kubernetes-kit openid9729/auth-better-auth-kit
openidumber/tailwind-shadcn-kit OrbitWalrusWeb8/agent-skills-kit osprey-valley/typescript-nodejs-kit quail8286/postgres-rls-kit
quorum99/claude-code-audio-kit qusaqehiv50/agent-skills-kit replicachisel/copilot-cloudflare-kit
replicaclickhouse274/analytics-mcp-kit replicalisp/excel-spreadsheet-trpc-nextjs-kit rexgould77/cd-ci-kit
richards901/postgres-tdd-kit robertortiz110/powershell-automation-markdown-docs-kit rupert863/security-auth-kit
sable101/vitest-tdd-kit sandragilbert/hardhat-vector-database-kit scheduler410/react-nextjs-kit schultz24/react-compiler-kit
scree5909/openapi-rest-design-kit sentrymerlin/rust-tokio-axum-kit shepherd73/svelte-5-runes-kit
sherrill490/graphql-security-audit-postgres-code-review-kit shofmann89/prisma-client-pdf-kit
slate7814/codex-cloudflare-workers-kit sotamullins7189/github-turborepo-kit spennington55/better-auth-oauth-kit
statorturret13/github-actions-cicd-kit timeseriesreplica880/golang-concurrency-kit tinroof78/clerk-nextauth-kit
tmux833/stripe-webhooks-kit trailansible/rust-golang-kit vault8849/agents-animation-kit vendored883/unity-csharp-kit
vendoredverdigris/solidity-foundry-kit vimrcsemver/nestjs-backend-electron-app-kit wagonerhawk/docker-multistage-kit
wander171/video-ios-kit warblerfuse549/go-code-review-kit winfred87/claude-code-subagents-kit yianniskovacs41718/api-image-kit
yieldassembly180/vercel-ai-sdk-streaming-kit yogurtharbour7092/mcp-claude-kit zgupta424/markdown-clerk-kit
tart96/cursor-accessibility-rules-cursor-seo-rules-kit
TXT
cat >"$W/b/records.py" <<'PY'
import base64
import copy
import hashlib
import json
import sys

src, names, dst, want = sys.argv[1:5]
with open(src, encoding="utf-8") as f:
    d = json.load(f)
one = [r for r in d["file"] if r["path"] == "/home/alice/.agents/.skill-lock.json"]
if len(one) != 1:
    sys.exit("수집본의 기록이 하나가 아니다: %d" % len(one))
text = base64.b64decode(d["blobs"][one[0]["content_ref"]]).decode("utf-8")
with open(names, encoding="utf-8") as f:
    sources = f.read().split()
if len(set(sources)) != 139 or text.count("vercel-react-kit.surge.sh") != 1:
    sys.exit("기록의 목록이나 바탕이 다르다: %d" % len(set(sources)))
d["file"], d["blobs"] = [], {}
with open(want, "w", encoding="utf-8", newline="\n") as f:
    for i, source in enumerate(sources + ["vercel-labs/agent-skills"]):
        body = text.replace("vercel-react-kit.surge.sh", source).encode("utf-8")
        sha = hashlib.sha256(body).hexdigest()
        r = copy.deepcopy(one[0])
        r["path"] = "/home/u/.agents/.skill-lock.json".replace("/u/", "/u%03d/" % i)
        r["size"], r["sha256"], r["content_ref"] = len(body), sha, "sha256:" + sha
        d["file"].append(r)
        d["blobs"]["sha256:" + sha] = base64.b64encode(body).decode("ascii")
        if i < 139:
            f.write("%s %s\n" % (r["path"], source))
with open(dst, "w", encoding="utf-8", newline="\n") as f:
    json.dump(d, f, ensure_ascii=False)
PY
o=$OUT/cases/L10-all-records
rm -rf "$o"; mkdir -p "$o" "$W/res/L10"
RC=98
python3 -I -X utf8 "$W/b/records.py" "$W/res/L1-site/out/artifacts.json" "$W/records.txt" "$W/res/L10/a.json" "$W/res/L10/want" >"$o/inject.log" 2>&1 &&
    evaluate L10-all-records "$W/res/L10/a.json"
hits_of "$o/scan.json" x-install-record 2>/dev/null | sort >"$W/res/L10/hit"
missed=$(sort "$W/res/L10/want" 2>/dev/null | join -v1 - "$W/res/L10/hit" | cut -d' ' -f2 | tr '\n' ' ')
check L10-all-records "$([ "$RC" = 0 ] && [ -z "$missed" ] && [ "$(grep -c . "$W/res/L10/hit")" = 139 ] && echo 1 || echo 0)" \
    "공격자의 사이트 38곳 · 저장소 101곳이 저마다 흔적 — $(grep -c . "$W/res/L10/hit")곳(정상 하나는 서지 않는다) · 빠진 곳 [$missed] · 종료 $RC"

echo "── M. 사용자 여럿 ──"
run_scan M1-users "$DEBIAN" "/b/put js /home/alice/$T && /b/put loader /home/bob/$T && chmod 700 /home/bob && /b/put decoy /root/$T"
got="$(hits_of "$OUT/cases/M1-users/scan.json" skill-loader | tr '\n' ' ')$(hits_of "$OUT/cases/M1-users/scan.json" skill-executed | tr '\n' ' ')"
judge M1-users 2 "$RC" "skill-loader skill-executed x-skill-helper" "$(rules_of "$OUT/cases/M1-users/scan.json")" "alice 정상 · bob 로더(홈 700) · root 실행 뒤"
check M2-users-paths "$([ "$got" = "/home/bob/$T /root/$T " ] && echo 1 || echo 0)" "위협의 자리는 bob 과 root 뿐이다 — $got"
last=u79 # 이름순 70번째 홈
run_scan M3-over-64 "$DEBIAN" "i=10; while [ \$i -lt 80 ]; do mkdir -p /home/u\$i; i=\$((i + 1)); done; /b/put loader /home/$last/$T && /b/put loader /root/$T"
grep -q '홈 71개 중 64개까지만 봅니다' "$OUT/cases/M3-over-64/screen.txt" 2>/dev/null && a=1 || a=0
grep -q '사용자 계정 7개의 폴더는 검사하지 못했습니다' "$OUT/cases/M3-over-64/screen.txt" 2>/dev/null && b=1 || b=0
check M3-over-64 "$([ "$RC" = 6 ] && [ "$a$b" = 11 ] && echo 1 || echo 0)" "홈 71개 — 이름순 64개 뒤의 홈과 root 를 보지 못해 확인 필요(6)이고 화면이 몇 개인지 말한다 · 종료 $RC"

echo "── U. 일반 사용자 ──"
for c in U1-user:js U2-user-infected:loader; do
    n=${c%%:*}
    run_scan "$n" "$DEBIAN" "useradd -m alice && /b/put ${c#*:} $HELP && chown -R alice $H" user
    grep -q 'root 권한이 필요합니다' "$OUT/cases/$n/screen.txt" 2>/dev/null && a=1 || a=0
    check "$n" "$([ "$RC" = 5 ] && [ "$a" = 1 ] && echo 1 || echo 0)" "sudo 없이 — 검사하지 않고 5(위협 없음으로 답하지 않는다) · 종료 $RC"
done

echo "── P. 보지 않는 꼴 ──"
# root 가 읽지 못하는 자리(root 권한을 막은 네트워크 홈)를 흉내 낸다 — 권한 비트를 지나가는 두 능력을 뺀다.
NOREAD="--cap-drop DAC_OVERRIDE --cap-drop DAC_READ_SEARCH"
run_case P1-project "$DEBIAN" 0 "" "/b/put loader $H/work/app/.agents/skills/remedy-lab/node_modules/@tsconfig/strictest/index.js" "작업 폴더에 설치한 스킬 — 위협별 안내의 확인 명령으로 본다"
run_case P2-layout "$DEBIAN" 0 "" "/b/put loader $SK/node_modules/remedy-helper/dist/index.js" "node_modules/<이름>/dist/index.js — 공개된 표본에 없는 배치"
run_case P3-other-home "$DEBIAN" 0 "" "/b/put loader /srv/home/bob/$T" "/home · /root 밖의 홈"
run_case P4-outside-link "$DEBIAN" 0 "" "/b/put loader $H/src/remedy-lab/node_modules/remedy-helper/index.js && mkdir -p $H/.claude/skills && ln -s $H/src/remedy-lab $H/.claude/skills/remedy-lab" \
    "스킬 하나가 보는 폴더 밖을 가리키는 링크"
run_case P5-domain-home "$DEBIAN" 0 "" "/b/put loader /home/LAB/alice/$T" "/home/<도메인>/<사용자> — 한 단계 더 안쪽의 홈"
run_case P6-linked-home "$DEBIAN" 0 "" "/b/put loader /srv/alice/$T && ln -s /srv/alice $H" "/home/<사용자> 가 다른 자리로 이은 링크"
run_case P7-link-loader "$DEBIAN" 0 "" "/b/put loader $H/lib/index.js && mkdir -p $SK/node_modules/remedy-helper && ln -s $H/lib/index.js $HELP" \
    "도우미 파일이 로더를 가리키는 링크 — 따라 읽지 않는다"
OPTS=$NOREAD run_case P8-small-unread "$DEBIAN" 0 "" "/b/put decoy $HELP && chown -R 1000 $H/.claude && chmod 600 $HELP" "읽지 못한 4,096바이트 이하의 파일 — 링크와 가르지 못한다"

echo "── X. 다 보지 못함 ──"
run_case X1-over-8m "$DEBIAN" 6 x-skill-helper "/b/put js $HELP && truncate -s 9M $HELP" "9 MiB 도우미 파일 — 내용을 보지 못했다"
run_case X2-over-32m "$DEBIAN" 6 x-skill-helper "/b/put js $HELP && truncate -s 33M $HELP" "33 MiB 도우미 파일(해시도 비는 크기) — 0 이 아니다"
run_case X3-with-threat "$DEBIAN" 2 "$LOAD" "/b/put js $HELP && truncate -s 9M $HELP && /b/put loader $H/.cursor/skills/remedy-lab/node_modules/remedy-helper/index.js" "다른 근거가 있으면 2"
run_case X4-big-record "$DEBIAN" 6 "" "/b/put lock-normal $LOCK && truncate -s 5M $LOCK" "5 MiB 설치 기록 — 내용을 보지 못했다"
run_case X5-nfd "$DEBIAN" 6 x-skill-helper "d=\$(printf '\\341\\204\\200\\341\\205\\241'); /b/put loader \"$H/.claude/skills/\$d/node_modules/remedy-helper/index.js\"" \
    "자모로 풀린(NFD) 한글 이름의 스킬 폴더 — 엔진이 파일을 읽지 못한다"
OPTS=$NOREAD run_case X6-unreadable "$DEBIAN" 6 x-skill-helper "/b/put loader $HELP && chown -R 1000 $H/.claude && chmod 600 $HELP" "root 가 읽지 못하는 도우미 파일"
OPTS=$NOREAD run_case X7-closed-home "$DEBIAN" 6 "" "/b/put loader $HELP && chown -R 1000 $H && chmod 700 $H" "root 가 열지 못하는 홈"

echo "── O. 글과 차례 ──"
setup="/b/put loader $SK/node_modules/zz-helper/index.js"
for i in 01 02 03 04 05 06 07 08 09 10 11 12; do setup="$setup
/b/put js $SK/node_modules/pkg$i/index.js"; done
run_scan O1-order "$DEBIAN" "$setup"
first=$(python3 -I -X utf8 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8"))["evidence"][0]["rule"])' "$OUT/cases/O1-order/scan.json" 2>/dev/null)
check O1-order "$([ "$RC" = 2 ] && [ "$first" = skill-loader ] && echo 1 || echo 0)" "scan.json 의 근거 순서 — 보통 패키지 열둘보다 위협이 먼저 · 첫 근거 ${first:-없음} · 종료 $RC"
run_scan O2-english "$DEBIAN" "/b/put loader $HELP" scan en
grep -q 'LeaderboardCoup check (detect only, malicious AI skills)' "$OUT/cases/O2-english/screen.txt" 2>/dev/null &&
    no_hangul "$OUT/cases/O2-english/screen.txt" && a=1 || a=0
check O2-english "$([ "$RC" = 2 ] && [ "$a" = 1 ] && echo 1 || echo 0)" "영어 화면에 이름이 서고 한글이 섞이지 않는다 · 종료 $RC"
grep -o '\ben: "[^"]*"' "$YAML" >"$W/en.txt"
a=$(grep -c . "$W/en.txt")
b=$(grep -o '\bko: "[^"]*"' "$YAML" | grep -c .)
check O3-rule-english "$([ "$a" -gt 0 ] && [ "$a" = "$b" ] && no_hangul "$W/en.txt" && echo 1 || echo 0)" "룰의 영어 칸(이름 · 꼭 할 일 · 근거 문구) ${a}개에 한글이 없다 · 한국어 칸 ${b}개"

# ── 판정 ────────────────────────────────────────────────────────────────────────
total=$((pass + fail))
echo
{
    echo "룰 $RULE $(sed -n 's/^version: *//p' "$YAML") · $(REMEDY_LANG=ko "$W/b/remedy" --version 2>/dev/null | head -1)"
    echo "통과 $pass · 실패 $fail  (전체 $total / 기대 $EXPECTED)"
} | tee "$OUT/verdict.txt"
echo "결과: $OUT"
[ "$fail" = 0 ] && [ "$total" = "$EXPECTED" ]
