#!/bin/bash
# rc 묶음: net-kex
# 룰: pqc-kex-remote-check — 묶어 낸 출시(ci/batch.sh)가 바뀐 룰의 필수 점검 ① 로 이 하네스를 찾는다(--bin · --plugins · --out)
# 이미지: alpine:3.22 alpine@sha256:2dea97a48e36f00d50cb2bb9dda99384da355affd1e2041e85dcf20321d9cc83
# 하네스 표: WSL · docker(이미지를 지을 때만 망 · 서버는 네트워크 없는 컨테이너 · 클라이언트는 그 망 이름공간) | remedy-net kex 의 원격 키 교환 판정 — 망 없는 OpenSSL s_server · OpenSSH sshd 에 같은 망 이름공간의 일회용 컨테이너에서 kex 를 붙여 TLS(그룹 순서 · 묶음 · TLS 1.2 전용 · HRR · 닫힌 포트) · SSH(기본 · sntrup · 고전 · nistp256 하이브리드 · SSH 아닌 서버)의 적용 · 미적용 · 확인 필요와 화면 낱말
# remedy-net kex(코어 1.33.0)가 서버의 양자 내성 암호(PQC) 키 교환을 바깥에서 재는 판정을, 망 없는 서버에 붙여 잰다.
#
# 호스트(WSL)에서, 저장소 루트:
#
#   bash testbed/harness/linux/net-kex-verify.sh --bin <remedy-net 또는 remedy> [--plugins <폴더>] [--out <결과 폴더>]
#
# `--bin` 은 musl 정적 remedy-net 이다(Alpine 컨테이너에서 띄운다 — 개발 빌드는 `musl-dev-build.sh --net` 의
# `<결과 폴더>/remedy-net`). remedy 를 주면 그 옆의 `remedy-net/remedy-net`(꾸러미 · rc 묶음)이나 `remedy-net` 을 찾는다.
# `--plugins` 는 rc 묶음의 표준 인자라 받기만 한다 — kex 는 판정 기준 폴더를 읽지 않는다. 처음 한 번은 Alpine 저장소에
# 닿아야 한다 — openssl · openssh-server 를 깐 이미지를 지어 두고(`remedy-harness/net-kex:*`), 다음부터는 그 이미지를 쓴다.
#
# remedy-net 이 1.33.0 보다 낮으면 재지 않고 '해당 없음' 을 적고 0 으로 끝난다 — 병합 뒤 · v1.33.0 공개 전에 낸 룰만 바뀐
# 출시의 미룬 검증(rc-bundle.sh)은 지난 공개본 엔진으로 이 하네스를 돈다(선례는 rc-bundle.sh 의 menu-keys).
#
# # 무해한가
#
# **실검체는 없다.** 서버는 Alpine 저장소의 OpenSSL `s_server`(일회용 자체 서명 인증서) · OpenSSH `sshd`(일회용 호스트 키)와
# busybox `nc` 다. 서버는 네트워크 없는 일회용 컨테이너이고, kex 는 그 망 이름공간(루프백)의 일회용 컨테이너에서 붙는다 —
# 바깥으로 나가는 연결은 없다. kex 는 핸드셰이크를 끝내지 않고 서버의 첫 응답만 읽는다.
#
# # 무엇을 재나
#
#   T  TLS 8 — 그룹 순서의 맨 앞이 X25519MLKEM768(443) 0 · OpenSSL 3.5 기본(8443 · `호스트:포트` 꼴) 0 · 고전 그룹만 2 ·
#      X25519 를 앞에 둔 묶음(PQC 는 받는다 — 지원 줄) 2 · TLS 1.2 전용 2 · secp384r1 만(HRR) 2 · 닫힌 포트 6 · TLS 주소에
#      SSH 서버 6
#   S  SSH 7 — OpenSSH 10.0 기본(mlkem768x25519) 0 · sntrup761x25519 0 · 고전만 2 · mlkem768nistp256 을 받지만 기준
#      클라이언트와는 고전(OpenSSH 10.6 · 지원 줄) 2 · SSH 가 아닌 서버 6 · 닫힌 포트 6 · `--ask` 로 물어 받은 주소 0
#   R  화면 8 — 결과 줄(0 · 2 · 답을 받은 6 · 다 보지 못한 6) · 지원 줄은 받는 칸에만 · 알고리즘 이름 · TLS 한계 줄과
#      SSH 기준 줄은 그 규약 칸에만 · 어느 칸의 화면에도 '취약' 이 없다
#
# 칸마다 기대 종료 코드 · 결과 파일의 `verdict` · `pq_supported` · 화면의 근거 글을 본다. 서버는 칸마다 새로 띄운다(sshd 의
# PerSourcePenalties 벌점이 칸 사이에 쌓이지 않게).
#
# 종료 코드: 0 = 칸 모두 통과(또는 해당 없음) · 1 = 하나라도 어긋남 · 2 = 인자 · 준비가 모자라다 · 9 = 이미지를 짓지 못했다.
set -u

BIN=""
OUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --bin) BIN=${2-}; shift; [ $# -gt 0 ] && shift ;;
        --plugins) shift; [ $# -gt 0 ] && shift ;;
        --out) OUT=${2-}; shift; [ $# -gt 0 ] && shift ;;
        *) echo "모르는 인자: $1" >&2; exit 2 ;;
    esac
done
[ -n "$BIN" ] && [ -f "$BIN" ] || { echo "--bin <remedy-net 또는 remedy · musl 정적> 이 필요하다" >&2; exit 2; }

# remedy-net 찾기 — 그것 자체 · 꾸러미 배치(rc 묶음) · musl-dev-build.sh --net 의 결과 폴더 차례.
D=$(dirname "$BIN")
if [ "$(basename "$BIN")" = remedy-net ]; then NET=$BIN
elif [ -f "$D/remedy-net/remedy-net" ]; then NET=$D/remedy-net/remedy-net
elif [ -f "$D/remedy-net" ]; then NET=$D/remedy-net
else echo "remedy-net 을 찾지 못했다 — $D/remedy-net/remedy-net · $D/remedy-net" >&2; exit 2
fi
[ -x "$NET" ] || { echo "실행할 수 없다: $NET" >&2; exit 2; }

[ -n "$OUT" ] || OUT="$(pwd)/testbed/harness/results/net-kex-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

# 판 관문 — kex 는 1.33.0 부터다. 판을 읽지 못하면 무엇을 재는지 모르므로 멈춘다.
KEX_SINCE=1.33.0
VER=$("$NET" --version 2>/dev/null | sed -n 's/.* \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\) (remedy-net).*/\1/p' | head -n 1)
[ -n "$VER" ] || { echo "remedy-net 의 판을 읽지 못했다: $NET" >&2; exit 2; }
if [ "$(printf '%s\n' "$KEX_SINCE" "$VER" | sort -V | head -n 1)" != "$KEX_SINCE" ]; then
    echo "해당 없음 · remedy-net $VER < $KEX_SINCE" | tee "$OUT/verdict.txt"
    exit 0
fi

# docker info 가 아니라 version — info 는 세션 버스를 남긴다(clean-install.sh 의 엔진 확인 참고)
docker version --format '{{.Server.Version}}' >/dev/null 2>&1 || { echo "docker 가 돌지 않는다" >&2; exit 2; }
EDGE=alpine@sha256:2dea97a48e36f00d50cb2bb9dda99384da355affd1e2041e85dcf20321d9cc83
for base in alpine:3.22 "$EDGE"; do
    docker image inspect "$base" >/dev/null 2>&1 || { echo "$base 이미지가 없다 — docker pull $base" >&2; exit 2; }
done
: >"$OUT/checks.tsv"
pass=0
fail=0
check() { # 이름 · 1|0 · 메모
    if [ "$2" = 1 ]; then pass=$((pass + 1)); printf '  OK   %-24s %s\n' "$1" "$3"
    else fail=$((fail + 1)); printf '  실패 %-24s %s\n' "$1" "$3"; fi
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$OUT/checks.tsv"
}

# ── 이미지 — Alpine 의 openssl · openssh-server 를 깐다(망이 필요한 것은 여기뿐) ─────────────────────────────
# pqc-kex-verify.sh 의 remedy-harness/pqc 와 함께 쓰지 않는다 — 두 하네스의 설치 명령이 갈려도 서로를 흔들지 않게.
IMG=remedy-harness/net-kex
INSTALL='apk add --no-cache -q openssl openssh-server && apk info -v openssl openssh-server'
prepare() { # 꼬리표 · 바탕 이미지
    local tag=$1 base=$2 name=remedy-net-kex-prep-$1 rc
    docker image inspect "$IMG:$tag" >/dev/null 2>&1 && return 0
    docker rm -f -v "$name" >/dev/null 2>&1
    docker run --name "$name" "$base" sh -c "$INSTALL" >"$OUT/prepare-$tag.log" 2>&1 \
        && docker commit "$name" "$IMG:$tag" >/dev/null
    rc=$?
    docker rm -f -v "$name" >/dev/null 2>&1
    return $rc
}
echo "── 이미지 ──"
prepare alpine322 alpine:3.22 || { echo "alpine322 이미지를 짓지 못했다 — $OUT/prepare-alpine322.log" >&2; exit 9; }
prepare edge "$EDGE" || { echo "edge 이미지를 짓지 못했다 — $OUT/prepare-edge.log" >&2; exit 9; }
# s04 의 전제 — edge 의 sshd(OpenSSH 10.6)가 mlkem768nistp256-sha256 을 받는다. 못 받으면 그 칸이 다른 까닭으로 갈린다.
docker run --rm --network none --entrypoint sh "$IMG:edge" -c \
    'ssh-keygen -A >/dev/null 2>&1 && mkdir -p /run/sshd && /usr/sbin/sshd -T -o KexAlgorithms=mlkem768nistp256-sha256 >/dev/null' \
    || { echo "edge 이미지의 sshd 가 mlkem768nistp256-sha256 을 받지 않는다" >&2; exit 9; }

# ── 칸 — 망 없는 서버 하나에 같은 망 이름공간의 일회용 컨테이너에서 kex 하나 ─────────────────────────────
W=$(mktemp -d /tmp/remedy-net-kex-verify.XXXXXX)
SRV=remedy-net-kex-srv
cleanup() {
    docker rm -f -v "$SRV" >/dev/null 2>&1
    rm -rf "$W"
}
trap cleanup EXIT
mkdir -p "$W/u"
cp "$NET" "$W/u/remedy-net"

# -www 가 꼭 있어야 한다 — docker -d 의 표준 입력이 비어 있어, 없으면 s_server 가 연결마다 곧바로 닫는다.
TLS_SRV='openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /tmp/k.pem -out /tmp/c.pem -days 1 -subj /CN=remedy-harness >/dev/null 2>&1 && exec openssl s_server -cert /tmp/c.pem -key /tmp/k.pem -www'
SSHD='ssh-keygen -A >/dev/null 2>&1 && mkdir -p /run/sshd && exec /usr/sbin/sshd -D -e'
NOT_SSH="printf '220 mail.example ESMTP\r\n' | nc -l -p 22 >/dev/null & sleep 0.3; echo LISTENING; wait"

serve() { # 이미지 · 준비 표지 · 명령
    docker rm -f -v "$SRV" >/dev/null 2>&1
    docker run -d --network none --name "$SRV" --entrypoint sh "$1" -c "$3" >/dev/null || return 1
    for _ in $(seq 1 40); do
        docker logs "$SRV" 2>&1 | grep -qF "$2" && return 0
        sleep 0.5
    done
    return 1
}

# 칸 하나 — 기대 종료 코드 · 결과 파일의 verdict · pq_supported · 화면의 근거 글. 주소가 --ask 면 물어서 받는다.
cell() { # 칸 · 종료 · verdict · pq_supported · 근거 글 · 이미지 · 준비 표지 · 서버 명령 · 주소
    local name=$1 want=$2 verdict=$3 pq=$4 why=$5 image=$6 ready=$7 cmd=$8 addr=$9 got j ok=1 memo
    if ! serve "$image" "$ready" "$cmd"; then
        docker logs "$SRV" >"$OUT/$name.server.log" 2>&1
        docker rm -f -v "$SRV" >/dev/null 2>&1
        check "$name" 0 "서버가 뜨지 않았다 — $OUT/$name.server.log"
        return
    fi
    # 이 사용자로 돌려야 결과 폴더(남이 못 읽는 꼴)를 읽는다.
    set -- docker run --rm --pull=never --user "$(id -u):$(id -g)" --network "container:$SRV" -v "$W/u:/u" \
        -e LANG=C.UTF-8 -e REMEDY_LANG=ko
    if [ "$addr" = --ask ]; then
        printf 'ssh://127.0.0.1\n\n' | "$@" -i alpine:3.22 /u/remedy-net kex --ask --consent y \
            --out-dir "/u/out-$name" >"$OUT/$name.txt" 2>&1
    else
        "$@" alpine:3.22 /u/remedy-net kex --url "$addr" --consent y --out-dir "/u/out-$name" >"$OUT/$name.txt" 2>&1
    fi
    got=$?
    docker logs "$SRV" >"$OUT/$name.server.log" 2>&1
    docker rm -f -v "$SRV" >/dev/null 2>&1
    memo="종료 $got"
    [ "$got" = "$want" ] || { ok=0; memo="$memo(기대 $want)"; }
    j=$(ls "$W/u/out-$name"/remedy-net-kex-*.json 2>/dev/null | head -n 1)
    if [ -n "$j" ]; then
        cp "$j" "$OUT/$name.json"
        grep -qF "\"verdict\": \"$verdict\"" "$j" || { ok=0; memo="$memo · verdict 가 $verdict 가 아니다"; }
        grep -qF "\"pq_supported\": $pq" "$j" || { ok=0; memo="$memo · pq_supported 가 $pq 가 아니다"; }
    else
        ok=0
        memo="$memo · 결과 파일이 없다"
    fi
    grep -qF -- "$why" "$OUT/$name.txt" || { ok=0; memo="$memo · 화면에 '$why' 가 없다"; }
    check "$name" "$ok" "$memo"
}
tls_cell() { # 칸 · 종료 · verdict · pq_supported · 근거 글 · 주소 · s_server 옵션
    cell "$1" "$2" "$3" "$4" "$5" "$IMG:alpine322" ACCEPT "$TLS_SRV $7" "$6"
}
ssh_cell() { # 칸 · 종료 · verdict · pq_supported · 근거 글 · 주소 · 이미지 꼬리표 · sshd 옵션
    cell "$1" "$2" "$3" "$4" "$5" "$IMG:$7" 'Server listening' "$SSHD $8" "$6"
}

echo "── TLS ──"
tls_cell t01-pq-first 0 applied true '키 교환에 X25519MLKEM768 을 골랐습니다' https://127.0.0.1 \
    '-accept 443 -groups X25519MLKEM768:X25519'
tls_cell t02-openssl-default 0 applied true '키 교환에 X25519MLKEM768 을 골랐습니다' 127.0.0.1:8443 '-accept 8443'
tls_cell t03-classic 2 not_applied false 'X25519 를 골랐고, X25519MLKEM768 만 제시한 연결은 경보 40' \
    https://127.0.0.1:8443 '-accept 8443 -groups X25519:secp256r1'
tls_cell t04-pq-supported 2 not_applied true 'X25519MLKEM768 대신 X25519 를 골랐습니다' https://127.0.0.1 \
    '-accept 443 -groups X25519/X25519MLKEM768'
tls_cell t05-tls12 2 not_applied false 'TLS 1.2 이하로 답했습니다' https://127.0.0.1 '-accept 443 -tls1_2'
tls_cell t06-hrr 2 not_applied false 'secp384r1 를 골랐고' https://127.0.0.1 '-accept 443 -groups secp384r1'
tls_cell t07-closed 6 review_required null '연결을 거부했습니다' 127.0.0.1:9 '-accept 443 -groups X25519MLKEM768:X25519'
cell t08-ssh-on-tls 6 review_required null 'SSH 서버가 답했습니다' "$IMG:alpine322" 'Server listening' "$SSHD -p 22" \
    127.0.0.1:22

echo "── SSH ──"
ssh_cell s01-default 0 applied true 'mlkem768x25519-sha256 으로 키를 교환합니다' ssh://127.0.0.1 alpine322 '-p 22'
ssh_cell s02-sntrup 0 applied true 'sntrup761x25519-sha512@openssh.com 으로 키를 교환합니다' ssh://127.0.0.1:2222 alpine322 \
    '-p 2222 -o KexAlgorithms=sntrup761x25519-sha512@openssh.com,curve25519-sha256'
ssh_cell s03-classic 2 not_applied false 'PQC 가 아닌 curve25519-sha256 으로' ssh://127.0.0.1 alpine322 \
    '-p 22 -o KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256'
ssh_cell s04-nistp-supported 2 not_applied true 'PQC 키 교환(mlkem768nistp256-sha256)을 지원합니다' ssh://127.0.0.1 edge \
    '-p 22 -o KexAlgorithms=mlkem768nistp256-sha256,curve25519-sha256'
cell s05-not-ssh 6 review_required null 'SSH 서버가 아닐 수 있습니다' "$IMG:alpine322" LISTENING "$NOT_SSH" ssh://127.0.0.1
ssh_cell s06-closed 6 review_required null '연결을 거부했습니다' ssh://127.0.0.1:2223 alpine322 '-p 22'
ssh_cell a01-ask 0 applied true 'mlkem768x25519-sha256 으로 키를 교환합니다' --ask alpine322 '-p 22'

# ── 화면 — 결과 줄 · 지원 줄 · 한계 줄이 적용 · 미적용으로 말하고, '취약' 은 어느 화면에도 없다 ─────────────────
echo "── 화면 ──"
TLS="t01-pq-first t02-openssl-default t03-classic t04-pq-supported t05-tls12 t06-hrr t07-closed t08-ssh-on-tls"
SSH="s01-default s02-sntrup s03-classic s04-nistp-supported s05-not-ssh s06-closed a01-ask"
SUPPORTED="t04-pq-supported s04-nistp-supported"
missing() { # 낱말 · 칸... — 그 낱말이 없는 칸
    local word=$1 c
    shift
    for c in "$@"; do grep -qF -- "$word" "$OUT/$c.txt" 2>/dev/null || printf ' %s' "$c"; done
}
present() { # 낱말 · 칸... — 그 낱말이 있는 칸
    local word=$1 c
    shift
    for c in "$@"; do grep -qF -- "$word" "$OUT/$c.txt" 2>/dev/null && printf ' %s' "$c"; done
}
every() { # 이름 · 낱말 · 칸... — 칸마다 그 낱말이 있다
    local name=$1 word=$2 m
    shift 2
    m=$(missing "$word" "$@")
    if [ -z "$m" ]; then check "$name" 1 "'$word' — $# 칸"; else check "$name" 0 "'$word' 가 없다:$m"; fi
}
only() { # 이름 · 낱말 · 설 칸(공백으로 띄운 목록) · 서지 않을 칸(같은 꼴) — 앞 칸마다 있고 뒤 칸에는 없다
    local m p
    m=$(missing "$2" $3)
    p=$(present "$2" $4)
    if [ -z "$m$p" ]; then check "$1" 1 "'$2' — 그 칸에만"
    else check "$1" 0 "'$2' 가 없다:${m:- -} · 있으면 안 되는 칸:${p:- -}"; fi
}
every R1 '미적용 항목을 찾지 못했습니다.' t01-pq-first t02-openssl-default s01-default s02-sntrup a01-ask
every R2 '미적용 항목이 있습니다.' t03-classic t04-pq-supported t05-tls12 t06-hrr s03-classic s04-nistp-supported
every R3 '적용 여부를 가릴 근거가 없습니다' t08-ssh-on-tls s05-not-ssh
every R3b '다 보지 못해' t07-closed s06-closed
# 지원 줄 — 받는 칸(t04 · s04)에만 서고, 그 밖의 칸에는 없다
others=$(for c in $TLS $SSH; do case " $SUPPORTED " in *" $c "*) ;; *) echo "$c" ;; esac; done)
only R4 '지원합니다' "$SUPPORTED" "$others"
m="$(missing 'mlkem768x25519-sha256' s01-default)$(missing 'sntrup761x25519-sha512@openssh.com' s02-sntrup)"
if [ -z "$m" ]; then check R5 1 "알고리즘 이름 — s01 · s02"; else check R5 0 "알고리즘 이름이 없다:$m"; fi
# 한계 줄은 대상에 그 규약이 있을 때만 선다. 약관(4번)도 'TLS 종단' 을 말하므로 한계 줄에만 있는 꼬리까지 본다.
only R6 '가장 가까운 TLS 종단(CDN' "$TLS" "$SSH"
only R7 '(OpenSSH 10.x 기본 목록)가 그 서버와' "$SSH" "$TLS"
p=$(present '취약' $TLS $SSH)
if [ -z "$p" ]; then check R8 1 "'취약' 이 없다 — 15 칸"; else check R8 0 "'취약' 이 있다:$p"; fi

echo "통과 $pass · 실패 $fail" >"$OUT/verdict.txt"
echo "통과 $pass · 실패 $fail"
[ "$fail" = 0 ] || exit 1
