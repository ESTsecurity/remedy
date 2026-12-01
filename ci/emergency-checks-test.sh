#!/bin/bash
# 필수 점검 리눅스 몫(testbed/harness/linux/emergency-checks.sh)의 음성 회차 — 일부러 실패하는 하네스(①)와 룰 한 파일에 한 줄을
# 더한 꾸러미(②)를 주고 멈추는지 본다(2026-11-22 · 목표 remedy_하루30건 기준 7 (가) — 게이트마다 일부러 깨뜨린 입력). ③ 룰마다
# (2026-12-01 · 목표 remedy_하루30건_후속 K2)는 바탕의 6 이 새 룰의 6 을 덮는 꼴을 일부러 세운다(C). ② 의 룰 폴더 대조는 룰
# 폴더 하나를 뺀 꾸러미로 잰다(E · 2026-12-02 · 같은 목표 K6 (라)).
#
# 기대 룰 폴더(--rule-dirs)는 Latest 꾸러미의 룰 폴더 목록이다(꾸러미를 받는 회차는 늘 준다 — D 는 그 목록에서 거둔 룰을 뺀다).
# ② 의 새 두 칸을 회차마다 본다 — '2 룰 폴더 · … — 같다 | 다르다(…)' 와 '2 서명 없는 룰 · … — 통과'(서명을 뗀 룰 사본을
# scan --plugin 이 종료 5 · 사유 · 결과 폴더 없음으로 거부한다 — 리눅스의 음성 칸).
#
#   bash ci/emergency-checks-test.sh <지금 Latest 의 remedy-linux-x64.tar.gz>
#
# 저장소 루트에서 · docker 가 드는 곳(CI 의 리눅스 잡)에서 부른다. 이미지 debian:12 · ubuntu:24.04 가 없으면 받는다. 회차마다
# 깨뜨린 칸만 실패하고 나머지 칸은 지나야 한다 — 그래야 종료 1 이 그 칸 때문이다(점검의 요약 줄을 칸마다 견준다):
#   A  ① 종료 1 하네스 · 꾸러미는 그대로(--new = --prev)  → 종료 1 · ① 종료 1 · ② 지남(룰 폴더 같다 · 서명 없는 룰 통과) ·
#                                                           ③ 두 이미지가 같은 종료 코드 · ③ 룰마다 어긋남 0 · 두 이미지 모두
#                                                           그대로인 룰이 있다
#   B  ① none · 데이터 룰 한 파일을 바꾼 꾸러미           → 종료 1 · ② 룰 서명 하나 모자람 · 룰 폴더 다르다(서명 확인 못 함:
#                                                           그 데이터 룰) · 서명 없는 룰 통과 · 체크섬 · 실행 파일 지남 ·
#                                                           ③ 같음 · ③ 룰마다 어긋남 0
#   C  ① none · 지난 공개본에서 룰 R 하나만 뺀 꾸러미(새 파일은 Latest 그대로 · 기대값 표는 머리 줄만)
#                                                        → 종료 1 · ② 지남 · ③ 모두 검사는 두 이미지가 같은 종료 코드(바탕에
#                                                           남은 다른 6 이 새 룰 R 의 6 을 덮는다 — 그 전제가 섰는가) ·
#                                                           ③ 룰마다 '표 실패 · R' 이 두 이미지에 · 어긋남 0
#      R 은 A 가 잰 Latest 의 룰마다 종료 코드에서 고른다 — 두 바탕 모두 6 인 리눅스 룰(이름 차례로 첫째 · 2026-12-01 에는
#      cwpdoor-1-check · cwpdoor-2-clean 둘). 그런 룰이 둘보다 적은 출시(cwpdoor 를 고치거나 거둠 · '선언한 자리 없음' 의 코드를
#      바꾸는 엔진)가 공개되면 덮는 꼴을 세우지 못한다 — PR 실행이면 실패로 세고(그 PR 에서 C 를 고친다), PR 이 아닌 실행(main
#      push · 손 실행)은 ::warning:: 과 함께 C 를 건너뛰고 A · B 의 결과로 끝난다(main 의 CI 를 빨갛게 해 공개 확인 h 가 다음 묶음을
#      막지 않게 · 그 실행은 C 가 갈음하던 것을 갈음하지 못했다고 적는다). A 가 룰마다 종료 코드를 남기지 못했거나 그 값이
#      scan 의 판정 값(0 · 2 · 3 · 6) 밖이면(7 · 124 …) 전제를 셈하지 않고 늘 실패다 — 이벤트와 상관없이.
#   D  ① none · Latest 에서 어느 바탕에서든 0 이 아닌 리눅스 룰을 모두 뺀 꾸러미(지난 공개본은 Latest 그대로 — 룰을 거두는 출시)
#                                                        → 종료 0 · ② 지남 · ③ 모두 검사의 합친 코드가 두 바탕에서 바뀌었고(A 의
#                                                           합친 코드 → 0) 거둔 룰이 설명하는 알림 줄 · 실패 줄 0 · 룰마다 어긋남 0
#      전제는 C 의 R 고르기와 같은 자리에서 본다 — 0 이 아닌 룰이 하나 이상이고 A 의 모두 검사 합친 코드가 두 바탕 모두 0 이
#      아니다(빼면 합친 코드가 0 으로 바뀌는 꼴 — 남는 룰은 두 바탕 모두 0). 모자라면 C 와 같은 꼴로 건너뛰거나(PR 이 아닌 실행)
#      실패로 센다(PR 실행). 기대 룰 폴더는 거둔 룰을 뺀 목록이다(그 태그 트리에 그 룰이 없다) — ② 룰 폴더 같다.
#   E  ① none · Latest 에서 두 바탕 모두 0 인 리눅스 룰 R0 하나만 뺀 꾸러미(지난 공개본은 Latest 그대로 · 기대 룰 폴더는 Latest
#      목록 그대로 — 그 태그 트리에는 R0 가 있는데 꾸러미에서 빠졌다)
#                                                        → 종료 1 · ② 룰 폴더 다르다(꾸러미에 없다: R0) · 정식 파일 · 체크섬 ·
#                                                           실행 파일 · 서명 없는 룰 지남 · ③ 두 이미지가 같은 종료 코드 ·
#                                                           어긋남 0 · 모두 검사 실패 0 · R0 는 '지난 공개본에만 있는 룰' 로
#                                                           적기만(③ 만으로는 지나가던 꼴 — 이 회차가 메우는 빈자리)
#      R0 는 A 가 잰 Latest 의 룰마다 종료 코드에서 두 바탕 모두 0 인 리눅스 룰의 이름 차례로 첫째다. 없으면 C 와 같은 꼴로
#      건너뛰거나(PR 이 아닌 실행) 실패로 센다(PR 실행).
# B 가 바꾸는 룰은 데이터 룰(kind: data — 판정 기준)이다. 메뉴는 데이터 룰을 검사 항목에 올리지 않아(crates/remedy-cli/src/guided.rs
# '쓸 수 있는 것만 남긴다') 서명이 깨져도 '모두 검사'(③)가 도는 룰은 그대로다 — ③ 의 종료 코드가 그 바꿈에 흔들리지 않는다.
# 꾸러미는 새로 묶고 SHA256SUMS 도 새로 지어, ② 에서 실패하는 칸이 룰 서명 하나뿐이게 한다.
set -euo pipefail
LATEST_TAR=${1:?지금 Latest 의 remedy-linux-x64.tar.gz}
[ -f "$LATEST_TAR" ] || { echo "없다: $LATEST_TAR" >&2; exit 2; }
CHECKS=testbed/harness/linux/emergency-checks.sh
[ -f "$CHECKS" ] || { echo "저장소 루트에서 부를 것($CHECKS)" >&2; exit 2; }
for i in debian:12 ubuntu:24.04; do docker image inspect "$i" >/dev/null 2>&1 || docker pull -q "$i" >/dev/null; done

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
# 기대 룰 폴더 — Latest 꾸러미의 룰 폴더(plugin.yaml 이 있는 폴더). 비면 회차가 대조를 재지 못한다.
tar -tzf "$LATEST_TAR" | sed -n 's#^[^/]*/plugins/\([^/]*\)/plugin\.yaml$#\1#p' | LC_ALL=C sort -u >"$W/rule-dirs.txt"
[ -s "$W/rule-dirs.txt" ] || { echo "Latest 꾸러미에서 룰 폴더를 하나도 읽지 못했다 — 기대 룰 폴더 목록을 짓지 못했다" >&2; exit 1; }
echo "기대 룰 폴더 $(wc -l <"$W/rule-dirs.txt")개(Latest 꾸러미)"
PASS=0
BAD=0
t() { if [ "$2" = "$3" ]; then PASS=$((PASS + 1)); echo "통과  $1"; else BAD=$((BAD + 1)); echo "실패  $1 — '$2'(기대 '$3')"; fi; }
# 돈 회차(요약 덤프) · 건너뛴 회차(끝 줄).
RAN=(a b)
SKIPPED=()
# 회차의 전제가 모자라다 — PR 실행이면 실패로 세고, PR 이 아닌 실행(main push · 손 실행)은 경고와 함께 그 회차를 건너뛴다.
short() { # 회차 · 까닭
    if [ "${GITHUB_EVENT_NAME:-}" = pull_request ]; then
        BAD=$((BAD + 1))
        echo "실패  $1 의 전제 — $2"
    else
        echo "::warning::$1 를 건너뛴다 — $2 · 이 실행은 $1 가 갈음하던 것을 갈음하지 못했다"
        SKIPPED+=("$1")
    fi
}
# ③ 줄 가운데 지난 공개본과 새 파일의 종료 코드가 같고 그 값이 있는 이미지 수(둘이어야 한다).
same3() {
    local n=0 line p q
    while IFS= read -r line; do
        p=$(sed -E 's/.* · 지난 공개본 ([^(]+)\(.*/\1/' <<<"$line")
        q=$(sed -E 's/.* · 새 파일 ([^(]+)\(.*/\1/' <<<"$line")
        if [ "$p" = "$q" ] && [ "$p" != 없음 ]; then n=$((n + 1)); fi
    done < <(grep -E '^3 모두 검사 · (debian|ubuntu)[^ ]* · 지난 공개본 ' "$1" || true)
    echo "$n"
}
# ③ 룰마다의 바탕 줄 수.
rows3() { grep -cE '^3 룰마다 · (debian:12|ubuntu:24\.04) · ' "$1" || true; }
# ③ 룰마다 줄 가운데 그대로인 룰이 하나 이상이고 모두 지난 공개본과 같은 종료 코드인 바탕 수(둘이어야 한다 — 재지 못한 채
# '어긋남 0' 으로 지나가지 않게).
kept3() {
    grep -E '^3 룰마다 · (debian:12|ubuntu:24\.04) · ' "$1" | sed -nE 's/.* · 그대로 ([0-9]+)\(같은 종료 ([0-9]+)\).*/\1 \2/p' |
        awk '$1 > 0 && $1 == $2' | wc -l | tr -d ' '
}
# 점검을 돌려 종료 코드를 낸다 — 기록은 <폴더>.log · 요약은 <폴더>/summary.txt. 기대 룰 폴더는 Latest 목록을 늘 주고, 회차가
# 인자에 --rule-dirs 를 다시 주면 그것이 이긴다(점검은 마지막 값을 쓴다).
checks() { # 결과 폴더 · 점검 인자…
    local out=$1 rc=0
    shift
    bash "$CHECKS" --out "$out" --rule-dirs "$W/rule-dirs.txt" "$@" >"$out.log" 2>&1 || rc=$?
    echo "$rc"
}
# ② 의 새 두 칸 — 룰 폴더가 같다는 줄 수 · 서명 없는 룰 칸이 통과한 줄 수.
dirs_same() { grep -cE '^2 룰 폴더 · 기대 [0-9]+ · 꾸러미 [0-9]+ · 서명 확인 [0-9]+ — 같다$' "$1" || true; }
unsigned_ok() { grep -cE '^2 서명 없는 룰 · [^ ]+ 의 서명을 뗀 사본 · 종료 5 · 사유 있음 · 결과 폴더 없음 — 통과$' "$1" || true; }
# 룰 폴더가 다르다는 줄 가운데 그 꼬리(꾸러미에 없다 … 서명 확인 못 함 …)가 정확히 맞는 줄 수.
dirs_differ() { grep -E '^2 룰 폴더 · .* — 다르다\(' "$1" | grep -cF "— 다르다($2)" || true; }

# ── A — 일부러 실패하는 하네스 · 꾸러미는 그대로 ────────────────────────────────────────────────
# 점검이 주는 꼴(--bin · --plugins · --out)을 받아 판정 줄을 남기고 종료 1.
printf '%s\n' '#!/bin/bash' 'out=""' 'while [ $# -gt 0 ]; do [ "$1" = --out ] && out=$2; shift; done' \
    'mkdir -p "$out" && echo "판정 0/1 · 실패 1(음성 회차)" >"$out/verdict.txt"' 'exit 1' >"$W/fail-verify.sh"
mkdir -p "$W/a"
cp "$LATEST_TAR" "$W/a/remedy-linux-x64.tar.gz"
(cd "$W/a" && sha256sum remedy-linux-x64.tar.gz >SHA256SUMS)
rc=$(checks "$W/out-a" --new "$W/a/remedy-linux-x64.tar.gz" --prev "$LATEST_TAR" --harness "$W/fail-verify.sh")
S="$W/out-a/summary.txt"
t "A 점검이 종료 1 로 멈춘다" "$rc" 1
t "A ① 하네스가 종료 1" "$(grep -c '^1 새 룰 하네스(fail-verify.sh) · 종료 1 ' "$S" || true)" 1
t "A ② 체크섬은 지난다" "$(grep -c '^2 체크섬 · 종료 0 ' "$S" || true)" 1
t "A ② 정식 파일은 지난다" "$(grep -c '^2 정식 파일 · 종료 0 ' "$S" || true)" 1
t "A ② 실행 파일이 지난 공개본과 같은 바이트" "$(grep -c '^2 실행 파일 · 지난 공개본과 같은 바이트 2/2' "$S" || true)" 1
t "A ② 룰 폴더 — 기대 · 꾸러미 · 서명 확인이 같다" "$(dirs_same "$S")" 1
t "A ② 서명 없는 룰 — 서명을 뗀 사본을 종료 5 · 사유 · 결과 폴더 없음으로 거부" "$(unsigned_ok "$S")" 1
t "A ③ 두 이미지가 같은 종료 코드" "$(same3 "$S")" 2
t "A ③ 룰마다 — 어긋남 0" "$(grep -c '^3 어긋남 ' "$S" || true)" 0
t "A ③ 룰마다 — 두 이미지의 줄" "$(rows3 "$S")" 2
t "A ③ 룰마다 — 두 이미지 모두 그대로인 룰을 쟀고 지난 공개본과 같다" "$(kept3 "$S")" 2
t "A ③ 룰마다 — 새 룰 · 고친 룰 없음" "$(grep -c '^3 룰마다 표 · 새 룰 · 고친 룰 없음$' "$S" || true)" 1

# ── B — 데이터 룰 한 파일에 한 줄을 더한 꾸러미 ─────────────────────────────────────────────────
mkdir -p "$W/b/x"
tar -xzf "$LATEST_TAR" -C "$W/b/x"
top=$(ls "$W/b/x")
rule=""
for y in "$W/b/x/$top"/plugins/*/plugin.yaml; do
    if grep -qE '^kind:[[:space:]]*data' "$y"; then rule=$y; break; fi
done
[ -n "$rule" ] || { echo "꾸러미에 데이터 룰(kind: data)이 없다 — 바꿀 룰을 고르지 못했다" >&2; exit 1; }
printf '# 음성 회차 — 서명 뒤에 더한 줄\n' >>"$rule"
echo "B 가 바꾼 파일: ${rule#"$W/b/x/$top/"}"
BID=$(basename "$(dirname "$rule")")
(cd "$W/b/x" && tar -czf "$W/b/remedy-linux-x64.tar.gz" "$top")
(cd "$W/b" && sha256sum remedy-linux-x64.tar.gz >SHA256SUMS)
rc=$(checks "$W/out-b" --new "$W/b/remedy-linux-x64.tar.gz" --prev "$LATEST_TAR" --harness none)
S="$W/out-b/summary.txt"
sig=$(sed -nE 's/^2 정식 파일 · 종료 1 · 룰 서명 ([0-9]+)\/([0-9]+) .*/\1 \2/p' "$S")
read -r okn alln <<<"${sig:-x x}"
t "B 점검이 종료 1 로 멈춘다" "$rc" 1
t "B ② 정식 파일이 종료 1 · 룰 서명 하나 모자람" "$([ "$okn" != x ] && [ $((alln - okn)) = 1 ] && echo 예 || echo "아니오(${sig:-줄 없음})")" 예
t "B ② 체크섬은 지난다(새로 지은 SHA256SUMS)" "$(grep -c '^2 체크섬 · 종료 0 ' "$S" || true)" 1
t "B ② 실행 파일이 지난 공개본과 같은 바이트" "$(grep -c '^2 실행 파일 · 지난 공개본과 같은 바이트 2/2' "$S" || true)" 1
t "B ② 룰 폴더 — 서명이 깨진 $BID 를 '서명 확인 못 함' 으로 센다" \
    "$(dirs_differ "$S" "꾸러미에 없다: - · 기대에 없다: - · 서명 확인 못 함: $BID")" 1
t "B ② 서명 없는 룰 — 거부" "$(unsigned_ok "$S")" 1
t "B ③ 두 이미지가 같은 종료 코드(데이터 룰은 검사 항목이 아니다)" "$(same3 "$S")" 2
t "B ③ 룰마다 — 어긋남 0" "$(grep -c '^3 어긋남 ' "$S" || true)" 0
t "B ③ 룰마다 — 두 이미지의 줄" "$(rows3 "$S")" 2
t "B ③ 룰마다 — 두 이미지 모두 그대로인 룰을 쟀고 지난 공개본과 같다" "$(kept3 "$S")" 2

# ── C — 바탕의 6 이 새 룰의 6 을 덮는 꼴: 지난 공개본에서 두 바탕 모두 6 인 룰 R 을 뺀다 ───────────────────────
# 새 파일(Latest 그대로)에는 R 이 있어 '새 룰' 이 되고, 깨끗한 바탕에서 6 이다. 기대값 표는 머리 줄만 준다 — 그 6 은 표에 없는
# 0 아닌 종료라 ③ 룰마다가 실패로 세야 한다. 메뉴 '모두 검사' 의 합친 종료 코드는 두 쪽 모두 6(지난 공개본은 남은 다른 6)이라
# 같다 — 룰마다가 없으면 지나가던 꼴이다. 그 전제(같다)가 서지 않으면 이 회차는 그 꼴을 재지 못한다.
# R 은 A 가 잰 새 쪽(Latest) 룰마다 종료 코드(<결과>/rules3/<바탕>-new.rc 의 '<룰> <코드>')에서 고른다 — 룰 id 를 박지 않는다.
round_c() {
    local R3=${SIX[0]} top rc S
    echo "C 가 뺄 룰: $R3 (두 바탕 모두 6 인 룰: ${SIX[*]})"
    mkdir -p "$W/c/x" "$W/c/new"
    tar -xzf "$LATEST_TAR" -C "$W/c/x"
    top=$(ls "$W/c/x")
    if [ ! -d "$W/c/x/$top/plugins/$R3" ]; then
        BAD=$((BAD + 1))
        echo "실패  C — Latest 꾸러미에 $R3 폴더가 없다 — C 의 꼴을 세우지 못했다"
        return 0
    fi
    rm -rf "$W/c/x/$top/plugins/$R3"
    (cd "$W/c/x" && tar -czf "$W/c/prev.tar.gz" "$top")
    cp "$LATEST_TAR" "$W/c/new/remedy-linux-x64.tar.gz"
    (cd "$W/c/new" && sha256sum remedy-linux-x64.tar.gz >SHA256SUMS)
    printf 'rule\timage\texit\twhy\n' >"$W/c/expect.tsv"
    RAN+=(c)
    rc=$(checks "$W/out-c" --new "$W/c/new/remedy-linux-x64.tar.gz" --prev "$W/c/prev.tar.gz" --harness none --expect "$W/c/expect.tsv")
    S="$W/out-c/summary.txt"
    t "C 점검이 종료 1 로 멈춘다" "$rc" 1
    t "C ② 체크섬은 지난다" "$(grep -c '^2 체크섬 · 종료 0 ' "$S" || true)" 1
    t "C ② 정식 파일은 지난다" "$(grep -c '^2 정식 파일 · 종료 0 ' "$S" || true)" 1
    t "C ② 실행 파일이 지난 공개본과 같은 바이트" "$(grep -c '^2 실행 파일 · 지난 공개본과 같은 바이트 2/2' "$S" || true)" 1
    t "C ② 룰 폴더 — 같다(새 파일은 Latest 그대로)" "$(dirs_same "$S")" 1
    t "C ② 서명 없는 룰 — 거부" "$(unsigned_ok "$S")" 1
    t "C ③ 모두 검사는 두 이미지가 같은 종료 코드(바탕의 6 이 새 룰의 6 을 덮는 꼴이 섰다)" "$(same3 "$S")" 2
    t "C ③ 룰마다 — 새 룰 $R3 의 표 실패가 두 이미지에" "$(grep -c "^3 표 실패 · $R3 · " "$S" || true)" 2
    t "C ③ 룰마다 — 어긋남 0(그대로인 룰은 지난 공개본과 같다)" "$(grep -c '^3 어긋남 ' "$S" || true)" 0
    t "C ③ 룰마다 — 두 이미지 모두 그대로인 룰을 쟀다" "$(kept3 "$S")" 2
}

# ── D — 룰을 거두는 출시: Latest 에서 어느 바탕에서든 0 이 아닌 룰(NZ)을 모두 뺀 꾸러미 ─────────────────────────────
# 지난 공개본(Latest)의 합친 코드는 A 가 잰 값(0 이 아니다)이고, 새 파일에서는 남은 룰이 두 바탕 모두 0 이라 합친 코드가 0 으로
# 바뀐다. 바뀜을 거둔 룰이 설명하고 남은 룰은 룰마다 지난 공개본과 같으므로 ③ 은 알림 줄만 남기고 지나야 한다 — 바꾸기 전의 ③ 은
# 같은 입력에 실패였다. 한 바탕에서만 0 이 아닌 룰도 뺀다 — 남기면 그 바탕의 합친 코드가 0 으로 바뀌지 않아 D 가 서지 않는다.
round_d() {
    local top r rc S
    echo "D 가 뺄 룰: ${NZ[*]} (어느 바탕에서든 0 이 아닌 리눅스 룰 전부 · A 의 합친 코드 debian:12 $AD · ubuntu:24.04 $AU)"
    mkdir -p "$W/d/x"
    tar -xzf "$LATEST_TAR" -C "$W/d/x"
    top=$(ls "$W/d/x")
    for r in "${NZ[@]}"; do rm -rf "$W/d/x/$top/plugins/$r"; done
    (cd "$W/d/x" && tar -czf "$W/d/remedy-linux-x64.tar.gz" "$top")
    (cd "$W/d" && sha256sum remedy-linux-x64.tar.gz >SHA256SUMS)
    # 룰을 거두는 출시의 태그 트리에는 그 룰이 없다 — 기대 룰 폴더에서도 뺀다.
    LC_ALL=C comm -23 "$W/rule-dirs.txt" <(printf '%s\n' "${NZ[@]}" | LC_ALL=C sort -u) >"$W/d/rule-dirs.txt"
    RAN+=(d)
    rc=$(checks "$W/out-d" --new "$W/d/remedy-linux-x64.tar.gz" --prev "$LATEST_TAR" --harness none --rule-dirs "$W/d/rule-dirs.txt")
    S="$W/out-d/summary.txt"
    t "D 점검이 종료 0 으로 지난다(거둔 룰이 합친 코드의 바뀜을 설명한다)" "$rc" 0
    t "D ② 체크섬은 지난다" "$(grep -c '^2 체크섬 · 종료 0 ' "$S" || true)" 1
    t "D ② 정식 파일은 지난다" "$(grep -c '^2 정식 파일 · 종료 0 ' "$S" || true)" 1
    t "D ② 실행 파일이 지난 공개본과 같은 바이트" "$(grep -c '^2 실행 파일 · 지난 공개본과 같은 바이트 2/2' "$S" || true)" 1
    t "D ② 룰 폴더 — 거둔 룰을 뺀 기대와 같다" "$(dirs_same "$S")" 1
    t "D ② 서명 없는 룰 — 거부" "$(unsigned_ok "$S")" 1
    t "D ③ 모두 검사 — 두 이미지에서 합친 코드가 A 의 값 → 0(debian:12 $AD · ubuntu:24.04 $AU)" \
        "$(grep -cE "^3 모두 검사 · (debian:12 · 지난 공개본 $AD|ubuntu:24\.04 · 지난 공개본 $AU)\(.* · 새 파일 0\(" "$S" || true)" 2
    t "D ③ 모두 검사 — 거둔 룰이 설명하는 알림 줄이 두 이미지에" \
        "$(grep -cE "^3 모두 검사 · (debian:12|ubuntu:24\.04) · 합친 코드가 바뀌었다\(거둔 룰 ${NZ[*]} 이 설명 — 룰마다 판정 통과\)$" "$S" || true)" 2
    t "D ③ 모두 검사 — 실패 줄 0" "$(grep -c '^3 모두 검사 실패 ' "$S" || true)" 0
    t "D ③ 룰마다 — 어긋남 0" "$(grep -c '^3 어긋남 ' "$S" || true)" 0
    t "D ③ 룰마다 — 거둔 룰을 적었다" "$(grep -c "^3 룰마다 · 지난 공개본에만 있는 룰(새 파일에 없다 — 적기만): ${NZ[*]} \$" "$S" || true)" 1
    t "D ③ 룰마다 — 두 이미지 모두 그대로인 룰을 쟀고 지난 공개본과 같다" "$(kept3 "$S")" 2
}

# ── E — 룰 폴더 하나가 빠진 꾸러미: Latest 에서 두 바탕 모두 0 인 룰 R0 만 뺀다(기대 룰 폴더는 Latest 그대로) ──────────────
# 태그 트리는 R0 를 그 OS 의 룰로 적는데 꾸러미에 없다. ③ 은 지난 공개본에만 있는 룰을 적기만 하고, R0 가 두 바탕 모두 0 이라
# 합친 코드도 그대로라 ③ 만으로는 지나간다 — ② 의 룰 폴더 대조가 멈춰야 한다.
round_e() {
    local R0=${ZERO[0]} top rc S
    echo "E 가 뺄 룰: $R0 (두 바탕 모두 0 인 리눅스 룰: ${ZERO[*]})"
    mkdir -p "$W/e/x"
    tar -xzf "$LATEST_TAR" -C "$W/e/x"
    top=$(ls "$W/e/x")
    if [ ! -d "$W/e/x/$top/plugins/$R0" ]; then
        BAD=$((BAD + 1))
        echo "실패  E — Latest 꾸러미에 $R0 폴더가 없다 — E 의 꼴을 세우지 못했다"
        return 0
    fi
    rm -rf "$W/e/x/$top/plugins/$R0"
    (cd "$W/e/x" && tar -czf "$W/e/remedy-linux-x64.tar.gz" "$top")
    (cd "$W/e" && sha256sum remedy-linux-x64.tar.gz >SHA256SUMS)
    RAN+=(e)
    rc=$(checks "$W/out-e" --new "$W/e/remedy-linux-x64.tar.gz" --prev "$LATEST_TAR" --harness none)
    S="$W/out-e/summary.txt"
    t "E 점검이 종료 1 로 멈춘다" "$rc" 1
    t "E ② 룰 폴더 — 꾸러미에 없는 $R0 로 다르다" \
        "$(dirs_differ "$S" "꾸러미에 없다: $R0 · 기대에 없다: - · 서명 확인 못 함: $R0")" 1
    t "E ② 정식 파일은 지난다(남은 룰의 서명은 모두 맞다)" "$(grep -c '^2 정식 파일 · 종료 0 ' "$S" || true)" 1
    t "E ② 체크섬은 지난다" "$(grep -c '^2 체크섬 · 종료 0 ' "$S" || true)" 1
    t "E ② 실행 파일이 지난 공개본과 같은 바이트" "$(grep -c '^2 실행 파일 · 지난 공개본과 같은 바이트 2/2' "$S" || true)" 1
    t "E ② 서명 없는 룰 — 거부" "$(unsigned_ok "$S")" 1
    t "E ③ 두 이미지가 같은 종료 코드(R0 는 두 바탕 모두 0)" "$(same3 "$S")" 2
    t "E ③ 모두 검사 — 실패 줄 0" "$(grep -c '^3 모두 검사 실패 ' "$S" || true)" 0
    t "E ③ 룰마다 — 어긋남 0" "$(grep -c '^3 어긋남 ' "$S" || true)" 0
    t "E ③ 룰마다 — 두 이미지 모두 그대로인 룰을 쟀고 지난 공개본과 같다" "$(kept3 "$S")" 2
    t "E ③ 룰마다 — 빠진 $R0 는 적기만 한다(③ 만으로는 지나가던 꼴)" \
        "$(grep -c "^3 룰마다 · 지난 공개본에만 있는 룰(새 파일에 없다 — 적기만): $R0 \$" "$S" || true)" 1
}

RC_D="$W/out-a/rules3/debian_12-new.rc"
RC_U="$W/out-a/rules3/ubuntu_24_04-new.rc"
code_of() { awk -v c="$2" '$2 == c { print $1 }' "$1" | LC_ALL=C sort; } # rc 파일 · 종료 코드 → 그 코드의 룰
# A 의 룰마다 종료 코드 가운데 scan 의 판정 값(0 · 2 · 3 · 6) 밖인 줄(7 · 124 · 빈 칸 …) — '<룰> <바탕> 값 <코드>, '.
odd_of() { awk -v img="$2" '$2 !~ /^(0|2|3|6)$/ { printf "%s %s 값 %s, ", $1, img, ($2 == "" ? "없음" : $2) }' "$1"; }
# A 의 모두 검사 합친 코드(새 파일 쪽 — A 는 두 쪽이 같은 꾸러미다) · 바탕 하나.
all_of() { sed -nE "s/^3 모두 검사 · $1 · 지난 공개본 .* · 새 파일 ([^(]*)\(.*/\1/p" "$W/out-a/summary.txt" | head -n 1; }
# C · D · E 의 전제를 A 의 룰마다 종료 코드(모두 판정 값 안)에서 셈해 회차를 세우거나 건너뛴다.
rounds_cde() {
    mapfile -t SIX < <(LC_ALL=C comm -12 <(code_of "$RC_D" 6) <(code_of "$RC_U" 6))
    mapfile -t ZERO < <(LC_ALL=C comm -12 <(code_of "$RC_D" 0) <(code_of "$RC_U" 0))
    # 어느 바탕에서든 0 이 아닌 룰 — D 가 모두 뺀다(남는 룰은 두 바탕 모두 0 이라 합친 코드가 0 으로 바뀐다).
    mapfile -t NZ < <(awk '$2 != 0 { print $1 }' "$RC_D" "$RC_U" | LC_ALL=C sort -u)
    AD=$(all_of debian:12)
    AU=$(all_of ubuntu:24.04)
    if [ ${#SIX[@]} -ge 2 ]; then
        round_c
    else
        short C "Latest 에 두 바탕 모두 6 인 리눅스 룰 ${#SIX[@]}개(${SIX[*]:-없음}) — 바탕의 6 이 새 룰의 6 을 덮는 꼴은 둘이 든다"
    fi
    if [ ${#NZ[@]} -ge 1 ] && [[ $AD =~ ^[1-9][0-9]*$ ]] && [[ $AU =~ ^[1-9][0-9]*$ ]]; then
        round_d
    else
        short D "Latest 에 0 이 아닌 리눅스 룰 ${#NZ[@]}개(${NZ[*]:-없음}) · A 의 합친 코드 debian:12 ${AD:-없음} · ubuntu:24.04 ${AU:-없음} — 빼면 합친 코드가 0 으로 바뀌는 꼴은 0 이 아닌 룰과 두 바탕 모두 0 이 아닌 합친 코드가 든다"
    fi
    if [ ${#ZERO[@]} -ge 1 ]; then
        round_e
    else
        short E "Latest 에 두 바탕 모두 0 인 리눅스 룰이 없다 — 빼도 ③ 의 합친 코드가 그대로인 룰이 든다"
    fi
}
if [ ! -s "$RC_D" ] || [ ! -s "$RC_U" ]; then
    BAD=$((BAD + 1))
    echo "실패  C · D · E 의 전제 — A 가 룰마다 종료 코드를 남기지 못했다(rules3/<바탕>-new.rc) — C · D · E 를 세우지 못했다"
else
    # 판정 값 밖의 값은 전제 모자람(PR 이 아닌 실행은 경고로 건너뜀)이 아니다 — A 가 잰 것이 틀렸으니 이벤트와 상관없이 실패.
    odd=$(odd_of "$RC_D" debian:12; odd_of "$RC_U" ubuntu:24.04)
    if [ -n "$odd" ]; then
        BAD=$((BAD + 1))
        echo "실패  C · D · E 의 전제 — A 가 룰마다 종료 코드를 제대로 남기지 못했다(${odd%, }) — 판정 값(0 · 2 · 3 · 6) 밖 · C · D · E 를 세우지 못했다"
    else
        rounds_cde
    fi
fi

if [ "$BAD" != 0 ]; then
    for r in "${RAN[@]}"; do
        echo "── 회차 ${r^^} 의 요약"
        sed 's/^/    /' "$W/out-$r/summary.txt" 2>/dev/null || tail -n 20 "$W/out-$r.log" || true
    done
fi
[ ${#SKIPPED[@]} = 0 ] ||
    echo "건너뜀 ${SKIPPED[*]} — 전제가 모자랐다(위 ::warning::) · 이 실행은 그 회차가 갈음하던 것을 갈음하지 못했다 — 나머지 회차의 결과로 끝난다"
echo "--- 통과 $PASS · 실패 $BAD${SKIPPED[*]:+ · 건너뜀 ${SKIPPED[*]}}"
[ "$BAD" = 0 ]
