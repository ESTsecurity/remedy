#!/usr/bin/env bash
#
# 배포 잡(`.github/workflows/release.yml`)의 두 OS 가 함께 쓰는 단계 — 키 · 서명 · 검증.
#
#   ci/release.sh pubkey                         공개키를 준비하고 REMEDY_TRUST_ANCHOR 를 잡의 환경에
#   ci/release.sh sign <플러그인 폴더>…            그 키로 서명한다(서명 시각은 이 커밋의 시각) — 폴더를 다 받아 키를 한 번만 푼다
#   ci/release.sh sign-companion <remedy-net 폴더> 동반 프로그램의 폴더를 같은 키로 서명한다
#   ci/release.sh verify <remedy> <플러그인 폴더>… 룰마다 — 박힌 앵커로 확인하고, 서명 뒤 고친 사본을 거부하는가
#   ci/release.sh verify-engine <remedy> <플러그인 폴더>  잡마다 한 번 — 링크된 엔진이 도는가 · 다른 키의 서명을 거부하는가
#   ci/release.sh verify-gate <remedy> <플러그인 폴더>    (이번 실행이 지은 엔진) 명령줄로 준 룰 폴더도 서명을 확인하는가
#   ci/release.sh verify-companion <remedy>      꾸러미에서 본체가 동반 프로그램을 띄우는가 · 바뀐 것은 안 띄우는가
#   ci/release.sh engine-version <실행 파일>…     실행 파일의 버전 줄이 이 출시가 싣는 엔진 버전(`ENGINE_VERSION` · 없으면 Cargo.toml)인가
#   ci/release.sh readme <README.txt>            꾸러미의 안내문이 앵커 판인가
#   ci/release.sh lint <remedy 실행 파일>         싣는 실행 파일로 이 OS 의 룰(target/rule-dirs.txt)을 모두 lint 한다
#   ci/release.sh rules-version                  꾸러미에 넣을 룰 버전 파일을 작업 폴더에 쓴다(`RULES_VERSION` · 없으면 초안의 이름)
#   ci/release.sh fetch-prev <태그> <받을 폴더>    (룰만 바뀐 출시) 지난 공개본의 꾸러미를 받아 체크섬을 재고 실행 파일을 꺼낸다
#   ci/release.sh handover <지은 폴더>            (Windows 첫 걸음) 지은 실행 파일 둘을 코드서명에 넘긴다 — 초안에 unsigned-*
#   ci/release.sh fetch-signed <받을 폴더>        (Windows 둘째 걸음) 넘긴 것과 서명본을 받아 서명만 더했는지 잰다
#   ci/release.sh clear-handover                 (Windows 둘째 걸음) 초안에서 넘긴 파일 넷을 지운다
#
# # 키는 어디서 오는가
#
# 배포 태그(`v*` · `rules-*`)의 실행 — 태그 push 와, `v*` 태그에서 다시 부른 둘째 걸음(`workflow_dispatch`) — 은
# Environment `release` 의 비밀로 서명하고 저장소 변수의 공개키를 박는다. PR 의 시험 실행은 그 자리에서 만든
# **일회용 키**로 같은 차례를 돈다 — 비밀을 쓰지 않고, 아무것도 올리지 않는다.
#
# # 코드서명에 넘기는 파일
#
# 엔진이 바뀐 출시(`v*`)의 Windows 실행 파일 코드서명은 잡 밖(서명하는 기계)에서 한다(`.github/workflows/release.yml`
# 첫머리). 넘기는 자리는 그 태그의 **초안**이다 — Actions 산출물은 공개 저장소에서 로그인한 누구나 받는다. 이름은
# `unsigned-<실행 파일>` · `signed-<실행 파일>` 이고 서명하는 쪽(`testbed/harness/host/Invoke-ReleaseCodeSign.ps1`)도 같은
# 이름을 쓴다. 룰만 바뀐 출시(`rules-*`)는 넘기지 않는다 — 지난 공개본의 서명된 실행 파일을 그대로 싣는다(`fetch-prev`).
#
# 비밀은 `sign` 한 단계에만 들어오고 개인키 파일은 그 단계가 끝나면 지운다. 키 파일은
# 저장소 밖(`$RUNNER_TEMP`)에 둔다 — 작업 트리에 두면 꾸러미나 올리는 파일에 섞일 수 있다.
set -euo pipefail

base=${RUNNER_TEMP:?RUNNER_TEMP 가 없다 — 잡 안에서 부를 것}
command -v cygpath >/dev/null 2>&1 && base=$(cygpath -u "$base")
KEYS="$base/remedy-keys"
SIGN_KEY="$KEYS/sign.key"
SIGN_PUB="$KEYS/sign.pub"

# 배포 실행인가 — 태그 push · `v*` 태그에서 다시 부른 둘째 걸음. PR 의 시험 실행이 아니다. 룰만 바뀐 출시(`rules-*`)는
# push 한 번으로 끝나 둘째 걸음이 없다.
tagged() {
    case "${GITHUB_EVENT_NAME:-}" in
    push) return 0 ;;
    workflow_dispatch) [[ "${GITHUB_REF:-}" == refs/tags/v* ]] ;;
    *) return 1 ;;
    esac
}

# 코드서명에 넘기는 실행 파일 — 이름은 서명하는 쪽 스크립트와 같아야 한다.
CODESIGN_BINS=(remedy.exe remedy-net.exe)

# 일회용 키쌍 <이름>.pub · <이름>.key · <이름>.pass — 시험 실행의 키와 반대 확인의 '다른 키'.
throwaway() {
    local pass
    # keygen 은 있는 키를 덮어쓰지 않는다 — 일회용이라 앞 것을 먼저 치운다.
    rm -f "$KEYS/$1.pub" "$KEYS/$1.key" "$KEYS/$1.pass"
    pass=$(openssl rand -hex 16)
    printf '%s' "$pass" >"$KEYS/$1.pass"
    REMEDY_SIGN_PASSWORD=$pass cargo xtask sign keygen \
        --public-key "$KEYS/$1.pub" --secret-key "$KEYS/$1.key" >/dev/null
}

pubkey() {
    mkdir -p "$KEYS"
    if tagged; then
        if [ -z "${ANCHOR:-}" ]; then
            echo "::error::저장소 변수 REMEDY_TRUST_ANCHOR 가 비었다"
            exit 1
        fi
        printf 'untrusted comment: minisign public key\n%s\n' "$ANCHOR" >"$SIGN_PUB"
    else
        throwaway sign
    fi
    local anchor
    anchor=$(sed -n 2p "$SIGN_PUB" | tr -d '\r')
    {
        echo "REMEDY_TRUST_ANCHOR=$anchor"
        echo "RELEASE_PUBKEY=$SIGN_PUB"
    } >>"${GITHUB_ENV:?}"
    echo "앵커(공개키): $anchor"
}

# 폴더들을 서명한다 — <무엇>은 `cargo xtask sign` 의 하위 명령(plugin · companion)이다. 폴더를 다 넘겨 **키를 한 번만
# 푼다** — 암호로 잠근 키를 푸는 데 한 번에 2 ~ 5초가 들어, 룰마다 부르면 그 시간이 룰 수만큼 든다(2026-11-21 실측 —
# 룰 14개 45초 · `xtask/src/sign.rs` 의 `sign_plugin`).
sign_as() {
    local what=${1:?plugin|companion}
    shift
    if [ $# -eq 0 ]; then
        echo "::error::서명할 폴더가 없다"
        exit 1
    fi
    local at d args=()
    for d in "$@"; do args+=(--dir "$d"); done
    at=$(date -u -d "@$(git log -1 --format=%ct)" +%Y-%m-%dT%H:%M:%SZ)
    if tagged; then
        if [ -z "${SECRET_KEY:-}" ] || [ -z "${SECRET_PASSWORD:-}" ]; then
            echo "::error::서명 비밀이 없다 — Environment release 에서 도는 잡인가"
            exit 1
        fi
        trap 'rm -f "$SIGN_KEY"' EXIT
        printf '%s\n' "$SECRET_KEY" >"$SIGN_KEY"
        REMEDY_SIGN_PASSWORD=$SECRET_PASSWORD cargo xtask sign "$what" \
            "${args[@]}" --secret-key "$SIGN_KEY" --signed-at "$at"
    else
        REMEDY_SIGN_PASSWORD=$(cat "$KEYS/sign.pass") cargo xtask sign "$what" \
            "${args[@]}" --secret-key "$SIGN_KEY" --signed-at "$at"
    fi
    echo "서명: $what $# 폴더"
}

sign() { sign_as plugin "$@"; }

# 동반 프로그램(remedy-net)의 폴더 — 본체가 띄우기 전에 확인하는 서명이다. 룰과 같은 키 · 같은 형식.
sign_companion() { sign_as companion "${1:?remedy-net 폴더}"; }

# 거부해야 하는 것을 **거부(종료 5)** 로 끝내는가. 종료 코드까지 댄다 — 앵커가 없을 때의
# 4 처럼 다른 이유로 실패해도 '거부했다' 로 보이면 이 확인은 아무것도 재지 않는다.
expect_rejected() {
    local exe=$1 dir=$2 what=$3 rc=0
    "$exe" plugin verify --dir "$dir" >/dev/null 2>&1 || rc=$?
    if [ "$rc" -ne 5 ]; then
        echo "::error::$what: 종료 $rc — 5(거부)여야 한다"
        exit 1
    fi
    echo "$what: 거부했다(종료 5)"
}

# 룰마다 — 꾸러미의 그 폴더가 박힌 앵커로 확인되는가, 서명 뒤 고친 사본을 거부하는가. 룰마다 달라질 수 있는 사실(서명 ·
# 파일 목록 · 서명 주석)은 여기서 잰다. 확인한 수를 적는다 — 목록이 비어 아무것도 재지 않고 지나는 일이 없게.
verify() {
    local exe=${1:?remedy 실행 파일}
    shift
    if [ $# -eq 0 ]; then
        echo "::error::확인할 룰 폴더가 없다"
        exit 1
    fi
    local dir name n=0
    for dir in "$@"; do
        name=$(basename "$dir")

        # 1) 박힌 앵커로 확인한다 — --public-key 를 주지 않는다.
        "$exe" plugin verify --dir "$dir"

        # 2) 반대 확인 — 폴더 이름은 그대로 두고 자리만 옮긴 사본으로.
        rm -rf "$KEYS/tampered"
        mkdir -p "$KEYS/tampered"
        cp -R "$dir" "$KEYS/tampered/$name"
        printf '\n# changed after signing\n' >>"$KEYS/tampered/$name/plugin.yaml"
        expect_rejected "$exe" "$KEYS/tampered/$name" "서명 뒤 고친 룰($name)"
        n=$((n + 1))
    done
    echo "룰 ${n}개: 박힌 앵커로 확인 · 고친 사본 거부"
}

# 잡마다 한 번 — 엔진의 성질이라 룰마다 달라지지 않는 것: 링크된 엔진이 도는가 · 다른 키의 서명을 거부하는가. 엔진의
# 서명 확인(`plugin verify`)은 룰의 내용을 해석하지 않고 폴더의 파일을 바이트로만 본다 — 그래서 대표 룰 하나로 잰다.
# 룰마다 되풀이하면 일회용 키를 만들고 그 키로 서명하는 데 룰당 5 ~ 11초가 든다(2026-11-21 실측 — 확인 걸음의 95% 이상).
verify_engine() {
    local exe=${1:?remedy 실행 파일} dir=${2:?대표 룰 폴더}
    local name
    name=$(basename "$dir")

    # 1) 링크된 엔진이 도는가(yara-x 포함).
    "$exe" selftest | tee "$KEYS/selftest.txt"
    tr -d '\r' <"$KEYS/selftest.txt" | grep -qx 'selftest OK'

    # 2) 다른 키로 서명한 사본을 거부하는가.
    rm -rf "$KEYS/other"
    mkdir -p "$KEYS/other"
    throwaway other
    cp -R "$dir" "$KEYS/other/$name"
    REMEDY_SIGN_PASSWORD=$(cat "$KEYS/other.pass") cargo xtask sign plugin \
        --dir "$KEYS/other/$name" --secret-key "$KEYS/other.key" \
        --signed-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >/dev/null
    expect_rejected "$exe" "$KEYS/other/$name" "다른 키로 서명한 룰($name)"
}

# 명령줄로 준 룰 폴더를 `scan --plugin` 이 쓰지 않는가 — 종료 5 · 그 사유 문장(ko · en 가운데 하나) · 결과 폴더 없음을 모두
# 댄다. 5 만 보면 관리자 문의 5(권한 없음)와 가려지지 않는다 — 사유 문장까지 대야 그 5 가 서명 확인의 것이다. 출력은 변수로
# 받아 고른다(`tr | grep -q` 는 grep 이 먼저 끝나면 pipefail 아래에서 '없다' 로 읽힐 수 있다).
gate_refuses() {
    local exe=$1 dir=$2 what=$3 ko=$4 en=$5 out="$KEYS/gate-out" rc=0 text
    rm -rf "$out"
    "$exe" scan --plugin "$dir/plugin.yaml" --out-dir "$out" >"$KEYS/gate.txt" 2>&1 || rc=$?
    text=$(tr -d '\r' <"$KEYS/gate.txt")
    if [ "$rc" -ne 5 ]; then
        tail -n 4 <<<"$text"
        echo "::error::$what: scan --plugin 이 종료 $rc — 5(쓰지 않음)여야 한다"
        exit 1
    fi
    if ! grep -qF -e "$ko" -e "$en" <<<"$text"; then
        tail -n 4 <<<"$text"
        echo "::error::$what: 종료 5 의 사유가 서명 확인의 것이 아니다('$ko' · '$en' 이 없다)"
        exit 1
    fi
    if [ -e "$out" ]; then
        echo "::error::$what: 쓰지 않았는데 결과 폴더가 생겼다"
        exit 1
    fi
    echo "$what: 쓰지 않았다(종료 5 · 사유 · 결과 폴더 없음)"
}

# 이번 실행이 지은 엔진(엔진 출시의 둘째 걸음이면 그 서명본)에서 한 번 — 배포 빌드는 명령줄로 준 룰 폴더도 박힌 앵커로
# 확인하고, 서명 뒤 바뀐 폴더 · 서명이 없는 폴더는 쓰지 않는다. 박힌 앵커를 명령줄의 길에 넘기는 배선까지 재는 자리는
# 여기다 — `cargo test` 의 시험 빌드에는 앵커가 없다. 그 판정은 관리자 문보다 앞이라 리눅스 러너도 sudo 없이 잰다.
# 룰만 바뀐 출시는 부르지 않는다 — 싣는 엔진이 지난 공개본의 것이다(`.github/workflows/release.yml` 의 기준 5(b)).
verify_gate() {
    local exe=${1:?remedy 실행 파일} dir=${2:?대표 룰 폴더}
    local name
    name=$(basename "$dir")
    rm -rf "$KEYS/gate"
    mkdir -p "$KEYS/gate/tampered" "$KEYS/gate/unsigned"
    cp -R "$dir" "$KEYS/gate/tampered/$name"
    printf '\n# changed after signing\n' >>"$KEYS/gate/tampered/$name/plugin.yaml"
    cp -R "$dir" "$KEYS/gate/unsigned/$name"
    rm -f "$KEYS/gate/unsigned/$name/MANIFEST" "$KEYS/gate/unsigned/$name/MANIFEST.minisig"
    gate_refuses "$exe" "$KEYS/gate/tampered/$name" "명령줄 — 서명 뒤 고친 룰($name)" \
        '서명한 것과 달라 쓰지 않았습니다' 'differs from what was signed, so it was not used'
    gate_refuses "$exe" "$KEYS/gate/unsigned/$name" "명령줄 — 서명 없는 룰($name)" \
        '서명이 없어 쓰지 않았습니다' 'is not signed, so it was not used'
}

# 꾸러미 안의 서명된 웹 주소 점검 룰 폴더를 NET_RULE 에 둔다 — `plugins/` 아래 `network: url` 을 적은 첫 룰(이름순 ·
# 지금은 php2shell-url-check). 아래 주소가 http 라 url 룰로 고정한다 — kex 룰은 http 주소를 약관 전에 4 로 거절하므로,
# 이름순으로 kex 룰이 앞서면 띄워 보기가 멈춘다. 배포 빌드는 명령줄로 준 룰도 서명을 확인하고 서명이 없거나 바뀐 룰
# 폴더를 종료 5 로 쓰지 않으므로, 동반 프로그램을 띄워 보는 룰은 그 자리에서 만들지 않고 꾸러미의 것을 폴더째 쓴다.
# 없으면 멈춘다.
find_net_rule() {
    local f
    NET_RULE=
    for f in "${1:?꾸러미 폴더}"/plugins/*/plugin.yaml; do
        if [ -f "$f" ] && tr -d '\r' <"$f" | grep -qE '^network:[[:space:]]*url[[:space:]]*(#.*)?$'; then
            NET_RULE=$(dirname "$f")
            return 0
        fi
    done
    echo "::error::$1/plugins 에 웹 주소 점검 룰(network: url)이 없다 — 동반 프로그램을 띄워 볼 서명된 룰이 있어야 한다"
    exit 1
}

# 네트워크 점검 룰 하나로 본체를 띄워 종료 코드를 받는다 — 주소는 이 기계의 닫힌 포트다(밖으로 나가는
# 요청이 없다 · 넷째 인자가 없으면 url 룰의 꼴). 룰은 꾸러미 안의 서명된 룰 폴더다(`find_net_rule`). 여기서 재는 것은
# **동반 프로그램의 서명**이다.
net_check() {
    local exe=$1 rule=$2 out=$3 url=${4:-http://127.0.0.1:9/} rc=0
    rm -rf "$out"
    "$exe" scan --plugin "$rule/plugin.yaml" --out-dir "$out" \
        --url "$url" --consent y >"$KEYS/net.txt" 2>&1 || rc=$?
    tr -d '\r' <"$KEYS/net.txt" | tail -n 6
    return "$rc"
}

# 받는 사람이 푸는 그 폴더에서 — 본체가 **서명이 맞는 동반 프로그램을 띄우고, 다른 것은 띄우지 않는가.**
verify_companion() {
    local exe=${1:?꾸러미 안의 remedy 실행 파일}
    local pkg name rc rule
    pkg=$(dirname "$exe")
    name=$(basename "$exe")
    find_net_rule "$pkg"
    rule=$(basename "$NET_RULE")

    # 1) 띄운다 — 닫힌 포트라 '연결 거부 → 확인 필요(6)' 가 정상이다. 6 은 동반 프로그램이 낸 코드를
    #    본체가 그대로 돌려준 것이다(띄우지 못했으면 5 다). 결과 파일도 그 프로그램이 쓴다.
    rc=0
    net_check "$exe" "$NET_RULE" "$KEYS/netout" || rc=$?
    if [ "$rc" -ne 6 ]; then
        echo "::error::네트워크 점검: 종료 $rc — 6(확인 필요)이어야 한다"
        exit 1
    fi
    if ! ls "$KEYS/netout"/remedy-net-url-*.json >/dev/null 2>&1; then
        echo "::error::동반 프로그램이 결과 파일을 쓰지 않았다"
        exit 1
    fi
    echo "동반 프로그램: 띄웠다(종료 6 · 결과 파일)"

    # 1b) 꾸러미의 `network: kex` 룰마다 — 본체 → 룰 → kex 를 같은 닫힌 포트의 `호스트:포트`(TLS) 꼴로 띄운다. 연결
    #     거부라 '다 보지 못해 → 확인 필요(6)' 가 정상이다(`net-kex-verify.sh` 의 닫힌 포트 칸 · `kex_e2e.rs`). 없으면 건너뛴다.
    local f kr kexes=0
    for f in "$pkg"/plugins/*/plugin.yaml; do
        [ -f "$f" ] && tr -d '\r' <"$f" | grep -qE '^network:[[:space:]]*kex[[:space:]]*(#.*)?$' || continue
        kexes=$((kexes + 1))
        kr=$(basename "$(dirname "$f")")
        rc=0
        net_check "$exe" "$(dirname "$f")" "$KEYS/netout-kex-$kr" 127.0.0.1:9 || rc=$?
        if [ "$rc" -ne 6 ]; then
            echo "::error::키 교환 점검($kr): 종료 $rc — 6(확인 필요)이어야 한다"
            exit 1
        fi
        if ! ls "$KEYS/netout-kex-$kr"/remedy-net-kex-*.json >/dev/null 2>&1; then
            echo "::error::키 교환 점검($kr): 동반 프로그램이 결과 파일을 쓰지 않았다"
            exit 1
        fi
        echo "동반 프로그램 kex($kr): 띄웠다(종료 6 · 결과 파일)"
    done
    [ "$kexes" -gt 0 ] || echo "동반 프로그램 kex: 꾸러미에 network: kex 룰이 없다 — 건너뜀"

    # 2) 반대 확인 — 꾸러미의 사본에서 동반 프로그램만 바꾼다. 띄우지 않고 5 로 끝나야 한다. 룰 폴더는 서명 그대로
    #    옮기고, 그 사본을 본체가 받는지(`plugin verify` 0) 먼저 본다 — 5 가 동반 프로그램 쪽에서만 나오게.
    local case
    for case in tampered otherkey absent; do
        rm -rf "$KEYS/pkg-$case"
        mkdir -p "$KEYS/pkg-$case/plugins"
        cp "$exe" "$KEYS/pkg-$case/$name"
        cp -R "$pkg/remedy-net" "$KEYS/pkg-$case/remedy-net"
        cp -R "$NET_RULE" "$KEYS/pkg-$case/plugins/$rule"
    done
    printf 'x' >>"$KEYS/pkg-tampered/remedy-net/$(ls "$pkg/remedy-net" | grep -E '^remedy-net(\.exe)?$')"
    throwaway other
    REMEDY_SIGN_PASSWORD=$(cat "$KEYS/other.pass") cargo xtask sign companion \
        --dir "$KEYS/pkg-otherkey/remedy-net" --secret-key "$KEYS/other.key" \
        --signed-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >/dev/null
    rm -rf "$KEYS/pkg-absent/remedy-net"
    for case in tampered otherkey absent; do
        rc=0
        "$KEYS/pkg-$case/$name" plugin verify --dir "$KEYS/pkg-$case/plugins/$rule" \
            >"$KEYS/net-rule.txt" 2>&1 || rc=$?
        if [ "$rc" -ne 0 ]; then
            tr -d '\r' <"$KEYS/net-rule.txt" | tail -n 4
            echo "::error::동반 프로그램($case): 옮긴 룰 폴더($rule)의 plugin verify 가 종료 $rc — 0 이어야 아래 5 가 동반 프로그램 쪽의 것이다"
            exit 1
        fi
        rc=0
        net_check "$KEYS/pkg-$case/$name" "$KEYS/pkg-$case/plugins/$rule" "$KEYS/netout-$case" >/dev/null || rc=$?
        if [ "$rc" -ne 5 ]; then
            echo "::error::동반 프로그램($case): 종료 $rc — 5(띄우지 않음)여야 한다"
            exit 1
        fi
        if [ -e "$KEYS/netout-$case" ]; then
            echo "::error::동반 프로그램($case): 띄우지 않았는데 결과 폴더가 생겼다"
            exit 1
        fi
        echo "동반 프로그램($case): 띄우지 않았다(종료 5)"
    done
}

readme() {
    local f=${1:?README.txt}
    if ! grep -qF '이 실행 파일에는 룰 서명을 확인하는 ESTsecurity 공개키가 들어 있습니다.' "$f"; then
        echo "::error::$f 가 앵커 판 문구가 아니다"
        exit 1
    fi
    if grep -qF '신뢰 앵커가 박혀 있지 않습니다' "$f"; then
        echo "::error::$f 가 앵커가 없다고 적는다"
        exit 1
    fi
    echo "README: 앵커 판"
}

# 실행 파일의 버전 줄(`<제품> <버전> (remedy)` · `(remedy-net)`)이 이 출시가 싣는 엔진 버전인가. 기대값은 버전 검사가 낸
# `ENGINE_VERSION`(룰만 바뀐 출시는 Latest 의 엔진 — main 의 Cargo.toml 이 앞서 있을 수 있다)이고, 없으면(시험 실행 · 엔진
# 출시의 둘째 걸음) 이 커밋의 Cargo.toml 이다. 어긋나면 README 의 '프로그램' 줄 · Release 제목과 실행 파일이 다른 버전이다.
engine_version() {
    local want exe line
    if [ $# -eq 0 ]; then
        echo "::error::버전 줄을 볼 실행 파일이 없다"
        exit 1
    fi
    want=${ENGINE_VERSION:-}
    [ -n "$want" ] || want=$(grep -m1 -E '^\s*version' Cargo.toml | cut -d'"' -f2)
    for exe in "$@"; do
        line=$("$exe" --version | tr -d '\r' | sed -n 1p)
        case "$line" in
        *" $want ("*) echo "$(basename "$exe"): $line" ;;
        *)
            echo "::error::$(basename "$exe") 의 버전이 이 커밋의 엔진 버전 $want 이 아니다: $line"
            exit 1
            ;;
        esac
    done
}

# 싣는 실행 파일로 이 OS 의 룰을 모두 lint 한다(2026-11-21) — 룰만 바뀐 출시는 지난 공개본의 엔진을 싣는데 main 의 엔진은
# 앞서 있을 수 있다. 그 엔진이 모르는 칸(매니페스트는 모르는 칸을 거부한다) · 그보다 높은 `min_core` 를 쓴 룰은 여기서
# 멈춘다(`remedy_sdk::validate` — 린트는 그 결과를 그대로 담는다). 경고는 실패가 아니다. 목록은 'rule list' 걸음의 파일이다.
lint() {
    local exe=${1:?remedy 실행 파일} d rc=0 files=()
    while IFS= read -r d; do
        [ -n "$d" ] && files+=("$d/plugin.yaml")
    done <target/rule-dirs.txt
    if [ ${#files[@]} -eq 0 ]; then
        echo "::error::lint 할 룰이 없다(target/rule-dirs.txt)"
        exit 1
    fi
    # 아래 grep 이 한국어 낱말('오류')을 읽는다 — 러너의 로케일과 무관하게 한국어로 고정한다.
    REMEDY_LANG=ko "$exe" plugin lint "${files[@]}" >"$base/lint.txt" 2>&1 || rc=$?
    tr -d '\r' <"$base/lint.txt" | tail -n 2
    if [ "$rc" != 0 ]; then
        tr -d '\r' <"$base/lint.txt" | grep -E '^/|^[^ ]|오류' | head -40
        echo "::error::싣는 엔진($("$exe" --version | tr -d '\r' | sed -n 1p))이 읽지 못하는 룰이 있다(종료 $rc) — 그 룰은 그 엔진을 낸 뒤의 출시로"
        exit 1
    fi
    echo "lint: 룰 ${#files[@]}개 · 싣는 엔진으로 오류 0"
}

# 꾸러미에 넣을 룰 버전 파일(`plugins/RULES-VERSION`)을 작업 폴더에 쓴다 — 2026-11-21 부터 저장소에 두지 않고 출시 때
# 정한다. 값은 버전 검사가 낸 `RULES_VERSION` 이고, 없으면(엔진 출시의 둘째 걸음 — draft 잡을 건너뛴다) 첫 걸음이 만든
# 초안의 이름('Program <엔진> · Rules <룰>' — 2026-12-06 전에 지은 초안의 '프로그램 <엔진> · 룰 <룰>' 도)에서 읽는다.
rules_version() {
    local v=${RULES_VERSION:-} name
    if [ -z "$v" ]; then
        name=$(gh release view "${GITHUB_REF_NAME:?}" --repo "${GITHUB_REPOSITORY:?}" --json name --jq .name 2>/dev/null || true)
        v=$(sed -nE \
            -e 's/^Program [0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)? · Rules ([0-9]{4}\.[0-9]{2}\.[0-9]{2}(\.[0-9]+)?)(-rc\.[0-9]+)?$/\2/p' \
            -e 's/^프로그램 [0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)? · 룰 ([0-9]{4}\.[0-9]{2}\.[0-9]{2}(\.[0-9]+)?)(-rc\.[0-9]+)?$/\2/p' <<<"$name")
    fi
    if ! [[ "$v" =~ ^[0-9]{4}\.[0-9]{2}\.[0-9]{2}(\.[0-9]+)?$ ]]; then
        echo "::error::룰 버전을 얻지 못했다('$v') — 버전 검사의 출력(rules)이나 초안의 이름에 있어야 한다"
        exit 1
    fi
    printf '%s\n' "$v" >plugins/RULES-VERSION
    echo "룰 버전: $v"
}

# (룰만 바뀐 출시) 지난 공개본의 꾸러미를 받아 체크섬을 재고 실행 파일 둘을 꺼낸다 — 엔진을 다시 짓지 않고, Windows 는
# 코드서명된 그 파일을 그대로 싣는다. <태그>는 버전 검사가 견준 지금 Latest 다(`ci/version-check.sh` 가 낸 `prev` ·
# 2026-11-21 부터 — 전에는 첫 부모 역사에서 가장 가까운 정식 태그였다).
#
# <받을 폴더>에 실행 파일 둘을 나란히 두고(`BIN_DIR` 로 쓰는 꼴), 그 아래 `package/` 에 꾸러미를 푼 그대로 둔다.
# 받은 파일은 여기서 실행하지 않는다 — 읽기만 한다.
fetch_prev() {
    local tag=${1:?지난 공개본의 태그} dir=${2:?받을 폴더}
    local got="$base/prev-release" asset inner state
    case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) asset=remedy-windows-x64.zip inner=remedy-windows-x64 ;;
    *) asset=remedy-linux-x64.tar.gz inner=remedy-linux-x64 ;;
    esac
    # 정식 태그의 꼴만 — 시험판 · 사선이 든 이름(태그 룰셋 밖)은 받지 않는다(`ci/version-check.sh` 가 고르는 꼴과 같다).
    if ! [[ "$tag" =~ ^(v[0-9]+\.[0-9]+\.[0-9]+|rules-[0-9]{4}\.[0-9]{2}\.[0-9]{2}(\.[0-9]+)?)$ ]]; then
        echo "::error::$tag 는 정식 태그(v<엔진 버전> · rules-<룰 버전>)의 꼴이 아니다 — 지난 정식 공개본에서 받는다"
        exit 1
    fi
    # 공개된 정식 · **불변** Release 만 — 초안 · 시험판의 실행 파일은 싣지 않고(잡의 토큰은 초안도 받는다), 공개 뒤
    # 자산을 바꿀 수 있는 Release 도 믿지 않는다. 받은 SHA256SUMS 는 같은 Release 의 것이라 받는 도중의 손상만 잡는다 —
    # 자산이 공개 그대로라는 것은 불변 설정이 보증한다(저장소 설정 · 2026-11-21 에 켜져 있다).
    state=$(gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json isDraft,isPrerelease,isImmutable \
        --jq '"\(.isDraft) \(.isPrerelease) \(.isImmutable)"' 2>/dev/null || echo none)
    if [ "$state" != "false false true" ]; then
        echo "::error::$tag 는 공개된 정식 · 불변 Release 가 아니다(초안 · 시험판 · 불변: $state) — 그 실행 파일은 싣지 않는다"
        exit 1
    fi
    rm -rf "$got" "$dir"
    mkdir -p "$got" "$dir/package"
    gh release download "$tag" --repo "$GITHUB_REPOSITORY" --dir "$got" --pattern "$asset" --pattern SHA256SUMS
    (cd "$got" && grep " $asset\$" SHA256SUMS | sha256sum -c -)
    case "$asset" in
    *.zip) 7z x -o"$got/x" "$got/$asset" >/dev/null ;;
    *) mkdir -p "$got/x" && tar -xzf "$got/$asset" -C "$got/x" ;;
    esac
    cp -Rp "$got/x/$inner/." "$dir/package/"
    case "$asset" in
    *.zip) cp -p "$dir/package/remedy.exe" "$dir/package/remedy-net/remedy-net.exe" "$dir/" ;;
    *) cp -p "$dir/package/remedy" "$dir/package/remedy-net/remedy-net" "$dir/" ;;
    esac
    (cd "$dir" && sha256sum remedy* | tr -d '\r')
    echo "지난 공개본 $tag 의 실행 파일을 받았다 — $dir"
}

# 공개된 Release 에는 손대지 않는다 — 넘기고 받는 자리는 그 태그의 초안뿐이다.
draft_only() {
    local state
    tagged || { echo "::error::코드서명에 넘기고 받는 것은 배포 태그의 실행에서만 한다"; exit 1; }
    state=$(gh release view "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" --json isDraft --jq .isDraft 2>/dev/null || echo none)
    if [ "$state" != true ]; then
        echo "::error::$GITHUB_REF_NAME 의 초안이 없다($state) — 공개된 Release 는 건드리지 않는다"
        exit 1
    fi
}

# 이름을 먼저 다 받고 고른다 — `gh … | grep -q` 는 grep 이 먼저 끝나면 pipefail 아래에서 '없다' 로 읽힐 수 있다.
has_asset() {
    local names
    names=$(gh release view "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" --json assets --jq '.assets[].name' | tr -d '\r')
    grep -qxF "$1" <<<"$names"
}

# (Windows 첫 걸음의 끝) 지은 실행 파일 둘을 초안에 넘긴다. 첫 걸음을 다시 돌렸으면 앞 회차의 서명본(signed-*)을
# 먼저 지운다 — 남겨 두면 둘째 걸음이 새로 지은 것과 견주어 멈추지만, 어느 쪽이 낡았는지 헷갈리게 한다.
handover() {
    local dir=${1:?지은 폴더} out="$base/handover" b
    draft_only
    rm -rf "$out"
    mkdir -p "$out"
    for b in "${CODESIGN_BINS[@]}"; do
        cp "$dir/$b" "$out/unsigned-$b"
        if has_asset "signed-$b"; then
            gh release delete-asset "$GITHUB_REF_NAME" "signed-$b" --repo "$GITHUB_REPOSITORY" --yes
        fi
    done
    (cd "$out" && sha256sum unsigned-*)
    gh release upload "$GITHUB_REF_NAME" "$out"/unsigned-* --repo "$GITHUB_REPOSITORY" --clobber
    echo "코드서명에 넘겼다 — 다음: 서명하는 기계에서 testbed/harness/host/Invoke-ReleaseCodeSign.ps1 -Tag $GITHUB_REF_NAME"
}

# (Windows 둘째 걸음의 시작) 넘긴 것과 서명본을 받아, 서명본이 넘긴 그 파일에 서명만 더한 것인지 바이트로 잰다
# (`cargo xtask codesign`). 맞으면 서명본을 <받을 폴더>/<실행 파일> 에 두고 다음 단계에 BIN_DIR 로 알린다. 서명이
# 유효한지 · 우리 것인지는 다음 단계(OS 의 확인)가 본다.
fetch_signed() {
    local dir=${1:?받을 폴더} got="$base/codesign-fetched" b
    local pats=()
    draft_only
    rm -rf "$got" "$dir"
    mkdir -p "$got" "$dir"
    for b in "${CODESIGN_BINS[@]}"; do pats+=(--pattern "unsigned-$b" --pattern "signed-$b"); done
    gh release download "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" --dir "$got" "${pats[@]}"
    for b in "${CODESIGN_BINS[@]}"; do
        if [ ! -f "$got/unsigned-$b" ] || [ ! -f "$got/signed-$b" ]; then
            echo "::error::초안에 unsigned-$b · signed-$b 가 함께 있어야 한다 — 코드서명 걸음(Invoke-ReleaseCodeSign.ps1)을 먼저"
            exit 1
        fi
        cargo xtask codesign "$got/unsigned-$b" "$got/signed-$b"
        cp "$got/signed-$b" "$dir/$b"
    done
    (cd "$dir" && sha256sum "${CODESIGN_BINS[@]}")
    echo "BIN_DIR=$dir" >>"${GITHUB_ENV:?}"
}

# (Windows 둘째 걸음의 끝) 넘긴 파일 넷을 초안에서 지운다 — 공개할 초안에는 자산 셋만 남는다(체크섬 잡이 잰다).
clear_handover() {
    local b
    draft_only
    for b in "${CODESIGN_BINS[@]}"; do
        gh release delete-asset "$GITHUB_REF_NAME" "unsigned-$b" --repo "$GITHUB_REPOSITORY" --yes
        gh release delete-asset "$GITHUB_REF_NAME" "signed-$b" --repo "$GITHUB_REPOSITORY" --yes
    done
    echo "코드서명에 넘긴 파일 넷을 초안에서 지웠다"
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case "$cmd" in
pubkey) pubkey ;;
sign) sign "$@" ;;
sign-companion) sign_companion "$@" ;;
verify) verify "$@" ;;
verify-engine) verify_engine "$@" ;;
verify-gate) verify_gate "$@" ;;
verify-companion) verify_companion "$@" ;;
engine-version) engine_version "$@" ;;
readme) readme "$@" ;;
lint) lint "$@" ;;
rules-version) rules_version "$@" ;;
fetch-prev) fetch_prev "$@" ;;
handover) handover "$@" ;;
fetch-signed) fetch_signed "$@" ;;
clear-handover) clear_handover ;;
*)
    echo "쓰는 법: ci/release.sh pubkey | sign <폴더>… | sign-companion <폴더> | verify <remedy> <폴더>… | verify-engine <remedy> <폴더> | verify-gate <remedy> <폴더> | verify-companion <remedy> | engine-version <실행 파일>… | readme <README.txt> | lint <remedy> | rules-version | fetch-prev <태그> <받을 폴더> | handover <지은 폴더> | fetch-signed <받을 폴더> | clear-handover" >&2
    exit 2
    ;;
esac
