#!/bin/bash
# 리눅스 콘솔 재캡처 두 벌(한국어 · 영어)을 차례로 — `capture-console.sh` 를 그 머리말의 컨테이너 명령으로 두 번 돌린다.
#
# 호스트(WSL)에서, 저장소 루트:
#
#   bash testbed/harness/linux/console-recapture.sh [<스탬프>] [--cargo-home <Windows 쪽 CARGO_HOME 의 WSL 경로>]
#
# 결과는 `testbed/harness/results/console-<스탬프>-linux.txt` · `console-<스탬프>-en-linux.txt`(스탬프 기본: 지금
# `YYYYMMDD-HHMM`). 그 다음은 `cargo xtask console-diff <두 파일>` 로 기준선과 견주고, 의도한 줄만 달라졌으면 기준선을
# 갈아 끼운다(`docs/개발-안내.md` "출시 검증" · 긴급 경로의 미룬 검증).
#
# 붙이는 것은 머리말과 같다 — 저장소는 읽기 전용 · Windows 쪽 cargo 레지스트리(`--cargo-home` 또는 `.cargo/host.yml` 의
# `wsl.cargo_home` — 없으면 멈춘다) · 이름 있는 타깃 볼륨 `remedy-bookworm-target` · WSL 의 rustup 툴체인(읽기 전용 —
# 컨테이너의 rustup 은 사내망에서 받지 못할 수 있다). 두 벌은 차례로 돈다(같은 볼륨을 쓴다).
#
# 종료 코드: 0 = 두 벌 모두 끝까지 받았고 자기 점검이 기대한 그대로 · 1 = 하나라도 아니다 · 2 = 인자 · 준비가 모자라거나,
# 엔진 출시 중인데 `cargo deny check` 가 실패했거나 cargo-deny 가 없다.
#
# deny 먼저(2026-12-19) — 시작에 WSL 에서 저장소 뿌리의 `cargo deny check` 를 돌린다(`~/.cargo/bin` 을 PATH 앞에 붙여 찾는다 —
# `wsl -e bash <파일>` 은 로그인 셸이 아니다). 규칙은 `host/Invoke-ConsoleRecapture.ps1` 머리말과 같다 — `Cargo.toml` 의 버전에
# `v<버전>` 태그가 아직 없으면 엔진 출시 중으로 보고 실패 · 도구 없음에 멈추고(종료 2 — 권고면 의존 올림부터 하고 그 트리로 다시
# 부른다), 태그가 있으면 경고를 내고 이어 간다(실패면 deny 의 오류 줄과 경고 한 줄 · 도구가 없으면 경고 한 줄). 통과면 `cargo deny check: 통과` 한 줄 — 캡처와 종료 코드는 그대로다.
#
# 룰 버전 줄 — 저장소에는 `plugins/RULES-VERSION` 이 없다(2026-11-21 부터 배포 잡이 꾸러미에 써 넣는다). 지은 꾸러미가 그 파일을
# 실어야 화면 머리말이 공개본처럼 룰 버전을 적으므로, 부르기 전에 저장소 뿌리의 그 자리(커밋하지 않는다 · `.gitignore`)에 공개한
# (또는 낼) 룰 버전 한 줄을 쓰고 끝나면 지운다. 없으면 그 줄이 빠진 캡처가 되어 기준선과 어긋난다 — 멈춘다(종료 2).
# 끝나면 무거운 일 뒤의 규칙대로 WSL 캐시를 비운다(root): `wsl -u root -e sh -c 'echo 3 > /proc/sys/vm/drop_caches'`.
set -u
STAMP=""
CARGO_HOME_WIN=""
while [ $# -gt 0 ]; do
    case "$1" in
        --cargo-home) CARGO_HOME_WIN=$2; shift 2 ;;
        -*) echo "모르는 인자: $1" >&2; exit 2 ;;
        *) STAMP=$1; shift ;;
    esac
done
[ -n "$STAMP" ] || STAMP=$(date +%Y%m%d-%H%M)
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
. "$HERE/lab-config.sh"
CARGO_HOME_WIN=$(lab_need "$CARGO_HOME_WIN" --cargo-home host wsl.cargo_home) || exit 2
[ -d "$CARGO_HOME_WIN/registry" ] || { echo "cargo 레지스트리가 없다: $CARGO_HOME_WIN/registry" >&2; exit 2; }
CHANNEL=$(sed -n 's/^channel *= *"\([0-9.]*\)".*/\1/p' "$REPO/rust-toolchain.toml")
[ -n "$CHANNEL" ] || { echo "rust-toolchain.toml 에서 판을 읽지 못했다" >&2; exit 2; }
TC="$CHANNEL-x86_64-unknown-linux-gnu"
IMAGE="rust:${CHANNEL%.*}-bookworm"
[ -d "$HOME/.rustup/toolchains/$TC" ] || { echo "WSL 툴체인이 없다: ~/.rustup/toolchains/$TC" >&2; exit 2; }
# docker info 가 아니라 version — info 는 세션 버스를 남긴다(clean-install.sh 의 엔진 확인 참고)
docker version --format '{{.Server.Version}}' >/dev/null 2>&1 || { echo "docker 가 돌지 않는다" >&2; exit 2; }
docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "$IMAGE 이미지가 없다 — docker pull $IMAGE" >&2; exit 2; }
[ -f "$REPO/plugins/RULES-VERSION" ] || {
    echo "plugins/RULES-VERSION 이 없다 — 공개한(또는 낼) 룰 버전 한 줄을 써 두고 다시 부른다(커밋하지 않는 자리 · 끝나면 지운다)" >&2
    exit 2
}
echo "룰 버전: $(tr -d '\r\n' <"$REPO/plugins/RULES-VERSION")"
# deny 먼저 — 머리말의 '종료 코드' 2 와 그 아래 단락
CARGO_VERSION=$(sed -n 's/^version *= *"\([^"]*\)".*/\1/p' "$REPO/Cargo.toml" | head -n 1)
# Windows 의 git 으로 만든 worktree(.git 의 gitdir 이 D:/…)는 WSL 의 git 이 읽지 못한다(2026-12-19 실측 · 종료 128) —
# 그때는 Windows 의 git 으로 묻는다. 둘 다 못 읽으면 엔진 출시 중으로 본다(멈추는 쪽)
V_TAG=""
if [ -n "$CARGO_VERSION" ]; then
    V_TAG=$(git -C "$REPO" tag --list "v$CARGO_VERSION" 2>/dev/null) ||
        V_TAG=$(git.exe -C "$(wslpath -w "$REPO")" tag --list "v$CARGO_VERSION" 2>/dev/null) || V_TAG=""
fi
ENGINE_RELEASE=1
[ -n "$V_TAG" ] && ENGINE_RELEASE=0
DENY_PATH="$HOME/.cargo/bin:$PATH"
if ! (PATH=$DENY_PATH; command -v cargo-deny) >/dev/null 2>&1; then
    if [ "$ENGINE_RELEASE" = 1 ]; then
        echo "cargo-deny 가 없다 — 엔진 출시 중(Cargo.toml $CARGO_VERSION · v$CARGO_VERSION 태그 없음)이라 재캡처 전에 cargo deny check 를 본다. cargo install cargo-deny --locked 뒤 다시 부른다" >&2
        exit 2
    fi
    echo "경고: cargo-deny 가 없어 cargo deny check 를 돌리지 못했다 — 엔진 출시 중이 아니라 이어 간다"
else
    # -L error — 실패 때 오류만 보인다(경고까지면 중복 크레이트 경고로 약 3,000줄 · 종료 코드는 같다)
    deny_out=$(cd "$REPO" && PATH=$DENY_PATH cargo deny -L error check 2>&1)
    deny_rc=$?
    if [ "$deny_rc" = 0 ]; then
        echo "cargo deny check: 통과"
    else
        printf '%s\n' "$deny_out"
        if [ "$ENGINE_RELEASE" = 1 ]; then
            echo "cargo deny check 실패(종료 $deny_rc) — 엔진 출시 중(Cargo.toml $CARGO_VERSION)이다. 권고면 의존 올림부터 하고 그 트리로 다시 부른다(docs/개발-안내.md '출시 검증' 1)" >&2
            exit 2
        fi
        echo "경고: cargo deny check 실패(종료 $deny_rc) — 엔진 출시 중이 아니라 이어 간다. 다음 엔진 출시 전에 고친다"
    fi
fi
OUT="$REPO/testbed/harness/results"
mkdir -p "$OUT"
bad=0

cap() {
    local name=$1 t0 rc
    shift
    t0=$(date +%s)
    echo "== $name  $(date +%H:%M:%S)"
    docker run --rm --pull=never --cap-add SYS_ADMIN "$@" \
        -v "$REPO:/repo:ro" \
        -v "$CARGO_HOME_WIN/registry:/usr/local/cargo/registry" \
        -v remedy-bookworm-target:/tmp/remedy-bookworm \
        -v "$HOME/.rustup/toolchains/$TC:/usr/local/rustup/toolchains/$TC:ro" \
        -e CARGO_TARGET_DIR=/tmp/remedy-bookworm \
        "$IMAGE" bash /repo/testbed/harness/linux/capture-console.sh \
        >"$OUT/$name" 2>"$OUT/$name.stderr"
    rc=$?
    echo "   종료 $rc · $(( $(date +%s) - t0 ))초 · $(stat -c %s "$OUT/$name") 바이트"
    # 캡처는 끝에 자기 점검 한 줄을 stderr 로도 낸다 — 절 수와 종료 코드가 기대한 그대로인가.
    local self
    self=$(grep -h '자기 점검:' "$OUT/$name" "$OUT/$name.stderr" 2>/dev/null | tail -1)
    echo "   ${self:-자기 점검 줄 없음}"
    if [ "$rc" != 0 ] || ! echo "$self" | grep -q '기대한 그대로'; then bad=1; fi
}

cap "console-$STAMP-linux.txt"
cap "console-$STAMP-en-linux.txt" -e CAPTURE_LANG=en
echo "== 타깃 볼륨 (MB)"
docker run --rm --pull=never -v remedy-bookworm-target:/v "$IMAGE" du -sm /v/debug /v/release 2>/dev/null
echo "== 다음: cargo xtask console-diff testbed/harness/results/console-$STAMP-linux.txt testbed/harness/results/console-$STAMP-en-linux.txt"
exit "$bad"
