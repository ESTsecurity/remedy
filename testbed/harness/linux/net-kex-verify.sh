#!/bin/bash
# rc 묶음: net-kex
# 룰: pqc-kex-remote-check — 묶어 낸 출시(ci/batch.sh)가 바뀐 룰의 필수 점검 ① 로 이 하네스를 찾는다(--bin · --plugins · --out)
# 이미지: alpine:3.22 alpine@sha256:2dea97a48e36f00d50cb2bb9dda99384da355affd1e2041e85dcf20321d9cc83
# 하네스 표: WSL · docker(이미지를 지을 때만 망 · 서버는 네트워크 없는 컨테이너 · 클라이언트는 그 망 이름공간 · 빈 주소 칸은 바깥 경로 없는 --internal 망) | remedy-net kex 의 원격 키 교환 판정 — 망 없는 OpenSSL s_server · OpenSSH sshd 에 같은 망 이름공간의 일회용 컨테이너에서 kex 를 붙여 TLS(그룹 순서 · 묶음 · TLS 1.2 전용 · HRR · 닫힌 포트) · SSH(기본 · sntrup · 고전 · nistp256 하이브리드 · SSH 아닌 서버)의 적용 · 미적용 · 확인 필요와 화면 낱말, 코어 1.34.0 의 대역 · 목록 파일(127/8 대역 · 접힌 화면 · 결과 표 CSV · 빈 IP 의 서비스 없음과 같은 IP 건너뛰기)
# remedy-net kex(코어 1.33.0)가 서버의 양자 내성 암호(PQC) 키 교환을 바깥에서 재는 판정을, 망 없는 서버에 붙여 잰다. 코어
# 1.34.0 의 대역 · 목록 파일(`10.0.0.0/24` · `ssh://10.0.0.0/24` · `@목록`)도 잰다.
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
# 출시의 미룬 검증(rc-bundle.sh)은 지난 공개본 엔진으로 이 하네스를 돈다(선례는 rc-bundle.sh 의 menu-keys). 같은 까닭으로
# 1.34.0 보다 낮으면 L 칸(대역 · 목록)만 '해당 없음' 으로 적고 T · S · R 칸은 잰다 — 룰만 바뀐 출시의 필수 점검이 지금
# Latest 로 이 하네스를 돈다.
#
# # 무해한가
#
# **실검체는 없다.** 서버는 Alpine 저장소의 OpenSSL `s_server`(일회용 자체 서명 인증서) · OpenSSH `sshd`(일회용 호스트 키)와
# busybox `nc` 다. 서버는 네트워크 없는 일회용 컨테이너이고, kex 는 그 망 이름공간(루프백)의 일회용 컨테이너에서 붙는다 —
# 바깥으로 나가는 연결은 없다. kex 는 핸드셰이크를 끝내지 않고 서버의 첫 응답만 읽는다. L1 ~ L7 의 대역은 루프백
# (127.0.0.0/29 · /28)이다. 빈 주소 칸(L8 ~ L11)만 docker 의 `--internal` 사용자 망(172.16/12 의 고정 /28 · 바깥 경로 없음)을
# 만들어 서버 · 닫힌 주소 컨테이너와 kex 를 그 망에 붙이고 그 /29 를 펼친다. 끝에(중간에 멈춰도 trap 으로) 컨테이너와 망을
# 지운다.
#
# # 무엇을 재나
#
#   T  TLS 8 — 그룹 순서의 맨 앞이 X25519MLKEM768(443) 0 · OpenSSL 3.5 기본(8443 · `호스트:포트` 꼴) 0 · 고전 그룹만 2 ·
#      X25519 를 앞에 둔 묶음(PQC 는 받는다 — 지원 줄) 2 · TLS 1.2 전용 2 · secp384r1 만(HRR) 2 · 닫힌 포트 6 · TLS 주소에
#      SSH 서버 6
#   S  SSH 7 — OpenSSH 10.0 기본(mlkem768x25519) 0 · sntrup761x25519 0 · 고전만 2 · mlkem768nistp256 을 받지만 기준
#      클라이언트와는 고전(OpenSSH 10.6 · 지원 줄) 2 · SSH 가 아닌 서버 6 · 닫힌 포트 6 · `--ask` 로 물어 받은 주소 0
#   R  화면 9 — 결과 줄(0 · 2 · 답을 받은 6 · 다 보지 못한 6) · 지원 줄은 받는 칸에만 · 알고리즘 이름 · TLS 한계 줄과
#      SSH 기준 줄은 그 규약 칸에만 · 어느 칸의 화면에도 '취약' 이 없다
#   L  대역 · 목록 11(코어 1.34.0) — 한 컨테이너의 루프백에 127.0.0.1:443 · 127.0.0.2:443 의 s_server 와 127.0.0.3:22 의 sshd
#      를 띄운다(나머지 주소 · 포트는 RST).
#      L1 ~ L4  127.0.0.0/29 + ssh://127.0.0.0/29(대상 12 — .1 TLS 적용 · .2 TLS 미적용 · .3 SSH 적용 · 나머지 9 닫힘):
#               종료 2 · 셈 줄 · 대상마다 판정 · 약관 앞의 펼친 요약 · 결과 표(BOM · CRLF · 서비스 없음 뺀 3행) · 결과 파일의
#               출처 · 요약 · 연결 수(TLS 적용 1 + 미적용 2 + 닫힘 4 + SSH 6 = 13)
#      L5       모두 적용인 대역(127.0.0.0/29 TLS — 닫힌 4 와 함께) 0 — 서비스 없음은 판정에 들지 않는다
#      L6       목록 파일(BOM · CRLF · 주석 · 빈 줄 · 대역 줄) — 같은 판정 · 출처 목록/대역 · 결과에 목록 파일 경로가 없다
#      L7       127.0.0.0/28 + ssh://(대상 28) — 접힌 화면(진행 한 줄씩 · 요약 표 · 셈 줄 · 대상 덩이 없음)
#      L8 ~ L11 --internal 망의 /29(.9 TLS 적용 · .10 닫힌 컨테이너 · .11 ~ .14 빈 IP)에 443 · 22: 종료 0 · 빈 IP 는 서비스 없음
#               (응답 없음이 보통 · ARP 실패가 시한 안에 오면 닫힘 — 둘 다 받는다) · 빈 IP 의 SSH 는 연결 0 · 닫힌 컨테이너는
#               SSH 도 연결 · 연결 수 8 · 걸린 시간(연결 맺기 3초 — 10초면 48초를 넘는다) · 응답 없음이면 한계 줄
#      iptables DROP 은 재지 않는다 — 이미지에 iptables 가 없고 깔려면 망이 필요하다. 응답 없음은 빈 IP 의 시간 초과가 잰다.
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
# L8 ~ L11 의 --internal 망과 그 컨테이너 — 이름이 고정이라 지난 회차가 남긴 것도 같은 이름으로 지운다.
LAN=remedy-net-kex-lan
LAN_SRV=remedy-net-kex-lan-srv
LAN_RST=remedy-net-kex-lan-rst
cleanup() {
    docker rm -f -v "$SRV" "$LAN_SRV" "$LAN_RST" >/dev/null 2>&1
    docker network rm "$LAN" >/dev/null 2>&1
    rm -rf "$W"
}
trap cleanup EXIT
mkdir -p "$W/u"
cp "$NET" "$W/u/remedy-net"

# -www 가 꼭 있어야 한다 — docker -d 의 표준 입력이 비어 있어, 없으면 s_server 가 연결마다 곧바로 닫는다.
TLS_CERT='openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /tmp/k.pem -out /tmp/c.pem -days 1 -subj /CN=remedy-harness >/dev/null 2>&1'
S_SERVER='openssl s_server -cert /tmp/c.pem -key /tmp/k.pem -www'
TLS_SRV="$TLS_CERT && exec $S_SERVER"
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

# ── 대역 · 목록(코어 1.34.0) — 출처 · 서비스 없음 · 접힌 화면 · 결과 표 ─────────────────────────────────────────────
PQ=X25519MLKEM768:X25519
CLASSIC=X25519:secp256r1
ok=1
memo=""
miss() { ok=0; memo="$memo · $*"; }
has() { grep -qF -- "$1" "$2" 2>/dev/null; } # 낱말 · 파일

# 결과 파일의 대상마다 한 줄 — 주소 · 규약 · 출처 · 대역 · 서비스 없음 · 판정 · 연결(exchanges) 수(탭으로 띄운다). 결과
# 파일은 두 칸씩 들인 꼴이라 들임으로 칸을 가른다 — 대상의 칸은 여섯 칸, 연결의 칸은 열 칸 들인다.
targets() { # 결과 파일
    awk '
    function val(s) { sub(/^[^:]*: /, "", s); sub(/,$/, "", s); gsub(/"/, "", s); return s }
    function out() { if (a != "") print a "\t" p "\t" o "\t" r "\t" n "\t" v "\t" x; a = "" }
    /^  "targets": \[/ { t = 1; next }
    t && /^  \]/ { out(); t = 0; next }
    !t { next }
    /^      "id": / { out(); p = o = r = n = v = ""; x = 0; next }
    /^      "address": / { a = val($0) }
    /^      "protocol": / { p = val($0) }
    /^      "origin": / { o = val($0) }
    /^      "range": / { r = val($0) }
    /^      "no_service": / { n = val($0) }
    /^      "verdict": / { v = val($0) }
    /^          "offer": / { x++ }
    ' "$1" 2>/dev/null
}
# 대상마다 '주소 규약 출처 결과' — 결과는 판정, 서비스 없음이면 'no_service:<갈래>'. 차례와 상관없이 견주려고 정렬한다.
sig() { # 결과 파일
    targets "$1" | awk -F'\t' '{ print $1, $2, $3, ($5 == "null" ? $6 : "no_service:" $5) }' | sort
}
num() { # 결과 파일 · 칸 — 그 칸의 첫 숫자 값
    sed -n "s/^ *\"$2\": \([0-9][0-9]*\),\{0,1\}\$/\1/p" "$1" 2>/dev/null | head -n 1
}
summary() { # 결과 파일 — 요약의 일곱 칸(대상 · 적용 · 미적용 · 확인 필요 · 서비스 없음 · 닫힘 · 응답 없음)
    local k s=""
    for k in targets applied not_applied review_required no_service closed no_answer; do s="$s $(num "$1" "$k")"; done
    echo "${s# }"
}
lines() { echo $(( $(wc -l <"$1") )); } # 파일의 줄 수

# kex 한 번 — 화면은 $OUT/<칸>.txt, 결과 파일 · 결과 표는 $OUT/<칸>.json · .csv 로 옮긴다. 망 인자는 낱말로 가른다.
kex_run() { # 칸 · docker 망 인자 · kex 인자...
    local name=$1 net=$2 rc x
    shift 2
    # shellcheck disable=SC2086
    docker run --rm --pull=never --user "$(id -u):$(id -g)" $net -v "$W/u:/u" -e LANG=C.UTF-8 -e REMEDY_LANG=ko \
        alpine:3.22 /u/remedy-net kex "$@" --consent y --out-dir "/u/out-$name" >"$OUT/$name.txt" 2>&1
    rc=$?
    for x in json csv; do
        rm -f "$OUT/$name.$x"
        cp "$(ls "$W/u/out-$name"/remedy-net-kex-*."$x" 2>/dev/null | head -n 1)" "$OUT/$name.$x" 2>/dev/null
    done
    return $rc
}

# 루프백 서버 셋 — 127.0.0.1:443 · 127.0.0.2:443 의 s_server(그룹은 인자)와 127.0.0.3:22 의 sshd 를 망 없는 컨테이너 하나에.
# 망 없는 컨테이너의 lo 는 127.0.0.0/8 을 받아 다른 주소 · 포트는 곧바로 RST 다(2026-12-06 WSL 에서 잼 — .1 ~ .3 에 닿았다).
serve_lo() { # .1 의 그룹 · .2 의 그룹
    local l
    docker rm -f -v "$SRV" >/dev/null 2>&1
    docker run -d --network none --name "$SRV" --entrypoint sh "$IMG:alpine322" -c \
        "$TLS_CERT && { $S_SERVER -accept 127.0.0.1:443 -groups $1 & $S_SERVER -accept 127.0.0.2:443 -groups $2 & $SSHD -o ListenAddress=127.0.0.3:22; }" \
        >/dev/null || return 1
    for _ in $(seq 1 40); do
        l=$(docker logs "$SRV" 2>&1)
        [ "$(printf '%s\n' "$l" | grep -c ACCEPT)" -ge 2 ] && printf '%s\n' "$l" | grep -qF 'Server listening' && return 0
        sleep 0.5
    done
    return 1
}
# 루프백 칸 하나 — 서버 셋을 띄우고 kex 를 그 망 이름공간에서 돌린 뒤 서버를 지운다. 서버가 뜨지 않으면 99.
lo_run() { # 칸 · .1 의 그룹 · .2 의 그룹 · kex 인자...
    local name=$1 g1=$2 g2=$3 rc
    shift 3
    if serve_lo "$g1" "$g2"; then
        kex_run "$name" "--network container:$SRV" "$@"
        rc=$?
    else
        rc=99
    fi
    docker logs "$SRV" >"$OUT/$name.server.log" 2>&1
    docker rm -f -v "$SRV" >/dev/null 2>&1
    return $rc
}
# 칸 하나를 시작한다 — 종료 코드와 서버가 떴는지.
begin() { # 종료 · 기대 종료 · 칸 파일 머리
    ok=1
    memo="종료 $1"
    [ "$1" = 99 ] && miss "서버가 뜨지 않았다 — $3.server.log"
    [ "$1" = "$2" ] || miss "기대 종료 $2"
    has '취약' "$3.txt" && miss "화면에 '취약' 이 있다"
}
# 루프백 서버 셋의 기대 — 대역 .1 ~ .N 의 TLS 443 · SSH 22(규약마다 빼면 그 규약을 펼치지 않은 칸).
lo_expect() { # 마지막 호스트 번호 · .2 의 TLS 결과 · tls|ssh|both
    local i v
    if [ "$3" != ssh ]; then
        for i in $(seq 1 "$1"); do
            case $i in 1) v=applied ;; 2) v=$2 ;; *) v=no_service:closed ;; esac
            echo "127.0.0.$i:443 tls range $v"
        done
    fi
    if [ "$3" != tls ]; then
        for i in $(seq 1 "$1"); do
            case $i in 3) v=applied ;; *) v=no_service:closed ;; esac
            echo "127.0.0.$i:22 ssh range $v"
        done
    fi
}

range_cells() {
    local rc f n c e first terms cr
    echo "── 대역 · 목록 ──"
    # ① 127.0.0.0/29 + ssh://127.0.0.0/29 — 대상 12
    lo_run l1-range "$PQ" "$CLASSIC" --url 127.0.0.0/29 --url ssh://127.0.0.0/29
    rc=$?
    f=$OUT/l1-range
    begin "$rc" 2 "$f"
    has '대상 12개: 적용 2 · 미적용 1 · 서비스 없음 9(닫힘 9)' "$f.txt" || miss "셈 줄이 없다"
    has '미적용 항목이 있습니다.' "$f.txt" || miss "결과 줄이 없다"
    has '다 보지 못해' "$f.txt" && miss "'다 보지 못해' 가 있다"
    [ "$(sig "$f.json")" = "$(lo_expect 6 not_applied both | sort)" ] || miss "대상마다 판정이 기대와 다르다 — $f.json"
    check L1-range-verdict "$ok" "$memo"

    ok=1
    memo="펼친 요약이 약관 앞"
    terms=$(grep -nxF '이용 조건' "$f.txt" | head -n 1 | cut -d: -f1)
    for e in '  대역 127.0.0.0/29 (TLS 443): 6개 · 127.0.0.1 ~ 127.0.0.6' \
        '  대역 127.0.0.0/29 (SSH 22): 6개 · 127.0.0.1 ~ 127.0.0.6' '  합계: 대상 12개'; do
        first=$(grep -nF -- "$e" "$f.txt" | head -n 1 | cut -d: -f1)
        [ -n "$first" ] && [ -n "$terms" ] && [ "$first" -lt "$terms" ] || miss "'$e' 가 약관 앞에 없다"
    done
    check L2-range-preview "$ok" "$memo"

    ok=1
    memo="결과 표"
    c=$f.csv
    if [ -f "$c" ]; then
        [ "$(head -c 3 "$c" | od -An -tx1 | tr -d ' \n')" = efbbbf ] || miss "UTF-8 BOM 이 없다"
        n=$(lines "$c")
        cr=$(( $(tr -cd '\r' <"$c" | wc -c) ))
        memo="$memo ${n}줄 · CR $cr"
        [ "$n" = 4 ] && [ "$cr" = 4 ] || miss "기대 4줄 · CR 4(머리 + 서비스 있는 3)"
        [ "$(grep -cF '"대역 127.0.0.0/29"' "$c")" = 3 ] || miss "출처 칸 '대역 127.0.0.0/29' 가 3행이 아니다"
        has '서비스 없음' "$c" && miss "서비스 없음 행이 있다"
    else
        miss "결과 표가 없다"
    fi
    check L3-range-csv "$ok" "$memo"

    ok=1
    n=$(num "$f.json" connections)
    memo="요약 $(summary "$f.json") · 연결 ${n:-?}"
    [ "$(grep -cF '"origin": "range"' "$f.json" 2>/dev/null)" = 12 ] || miss "출처 range 가 12가 아니다"
    [ "$(grep -cF '"range": "127.0.0.0/29"' "$f.json" 2>/dev/null)" = 12 ] || miss "대역 칸이 12가 아니다"
    [ "$(summary "$f.json")" = "12 2 1 0 9 9 0" ] || miss "기대 요약 12 2 1 0 9 9 0"
    # 연결 수 = TLS 적용 1 + 미적용 2(보통 꼴 · PQC 만) + 닫힘 4 + SSH 6(닫힘도 한 번 — RST 는 IP 를 멈추지 않는다)
    [ "$n" = 13 ] || miss "기대 연결 13"
    check L4-range-json "$ok" "$memo"

    # ② 모두 적용인 대역 — 닫힌 주소는 서비스 없음이라 판정에 들지 않는다
    lo_run l5-all-applied "$PQ" "$PQ" --url 127.0.0.0/29
    rc=$?
    f=$OUT/l5-all-applied
    begin "$rc" 0 "$f"
    has '미적용 항목을 찾지 못했습니다.' "$f.txt" || miss "결과 줄이 없다"
    has '대상 6개: 적용 2 · 서비스 없음 4(닫힘 4)' "$f.txt" || miss "셈 줄이 없다"
    has '다 보지 못해' "$f.txt" && miss "'다 보지 못해' 가 있다"
    [ "$(sig "$f.json")" = "$(lo_expect 6 applied tls | sort)" ] || miss "대상마다 판정이 기대와 다르다 — $f.json"
    check L5-all-applied "$ok" "$memo"

    # ③ 목록 파일 — UTF-8 BOM · CRLF · 주석(줄 첫머리 · 줄 끝) · 빈 줄 · 앞뒤 공백 · 대역 줄
    printf '\357\273\277# alice 의 서버\r\n127.0.0.1\r\n\r\n  127.0.0.2:443   # 고전\r\nssh://127.0.0.0/29\r\n' >"$W/u/hosts.txt"
    lo_run l6-list "$PQ" "$CLASSIC" --url @/u/hosts.txt
    rc=$?
    f=$OUT/l6-list
    begin "$rc" 2 "$f"
    has '  목록 1: 8개 · 127.0.0.1:443 ~ 127.0.0.6:22' "$f.txt" || miss "펼친 요약이 없다"
    has '대상 8개: 적용 2 · 미적용 1 · 서비스 없음 5(닫힘 5)' "$f.txt" || miss "셈 줄이 없다"
    e=$( (echo "127.0.0.1:443 tls list applied"; echo "127.0.0.2:443 tls list not_applied"; lo_expect 6 - ssh) | sort)
    [ "$(sig "$f.json")" = "$e" ] || miss "대상마다 판정 · 출처가 기대와 다르다 — $f.json"
    [ "$(grep -cF '"목록"' "$f.csv" 2>/dev/null)" = 2 ] || miss "결과 표의 출처 '목록' 이 2행이 아니다"
    grep -qF 'hosts.txt' "$f.json" "$f.csv" 2>/dev/null && miss "결과에 목록 파일 경로가 있다"
    check L6-list "$ok" "$memo"

    # ④ 127.0.0.0/28 + ssh:// — 대상 28 이라 접힌다
    lo_run l7-fold "$PQ" "$CLASSIC" --url 127.0.0.0/28 --url ssh://127.0.0.0/28
    rc=$?
    f=$OUT/l7-fold
    begin "$rc" 2 "$f"
    has '대상이 20개를 넘어 대상마다 한 줄로 적습니다' "$f.txt" || miss "접기 문장이 없다"
    n=$(grep -cE '^\[[0-9]+/28\] 127\.0\.0\.[0-9]+:(443 \(TLS\)|22 \(SSH\)) ' "$f.txt")
    [ "$n" = 28 ] || miss "진행 줄 $n(기대 28)"
    has '[2/28] 127.0.0.2:443 (TLS) 미적용' "$f.txt" || miss "미적용 진행 줄이 없다"
    has '살펴볼 대상 — 미적용 · 확인 필요' "$f.txt" || miss "요약 표 머리가 없다"
    grep -qE '^  2 +127\.0\.0\.2:443 +TLS +미적용 +X25519$' "$f.txt" || miss "요약 표의 미적용 행이 없다"
    has '대상 28개: 적용 2 · 미적용 1 · 서비스 없음 25(닫힘 25)' "$f.txt" || miss "셈 줄이 없다"
    grep -qE '^  할 일:' "$f.txt" && miss "대상 덩이(할 일 줄)가 있다"
    [ "$(num "$f.json" connections)" = 29 ] || miss "연결 $(num "$f.json" connections)(기대 29 = 1 + 2 + 12 + 14)"
    [ -f "$f.csv" ] && [ "$(lines "$f.csv")" = 4 ] || miss "결과 표가 4줄이 아니다"
    check L7-fold "$ok" "$memo"
}

# ⑤ 빈 IP — docker --internal 망(바깥 경로 없음)의 /29 에 .9 TLS 적용 서버 · .10 열린 포트 없는 컨테이너 · .11 ~ .14 빈 IP.
# kex 는 .3 에서 붙는다. 망 게이트웨이(.1)는 대역 밖이다.
lan_cells() {
    local p="" s rc t0 ms f=$OUT/l8-lan i row sk silent
    docker rm -f -v "$LAN_SRV" "$LAN_RST" >/dev/null 2>&1
    docker network rm "$LAN" >/dev/null 2>&1
    # 고정 /28 — 이 기계의 다른 망과 겹치면 다음 후보.
    for s in 172.30.254 172.29.254 172.28.254; do
        docker network create --internal --subnet "$s.0/28" "$LAN" >>"$f.network.log" 2>&1 && { p=$s; break; }
    done
    rc=98
    if [ -n "$p" ] \
        && docker run -d --pull=never --network "$LAN" --ip "$p.9" --name "$LAN_SRV" --entrypoint sh "$IMG:alpine322" \
            -c "$TLS_SRV -accept 443 -groups $PQ" >/dev/null 2>>"$f.network.log" \
        && docker run -d --pull=never --network "$LAN" --ip "$p.10" --name "$LAN_RST" alpine:3.22 sleep 600 \
            >/dev/null 2>>"$f.network.log"; then
        for _ in $(seq 1 40); do
            docker logs "$LAN_SRV" 2>&1 | grep -qF ACCEPT && { rc=0; break; }
            sleep 0.5
        done
    fi
    if [ "$rc" = 0 ]; then
        t0=$(date +%s%N)
        kex_run l8-lan "--network $LAN --ip $p.3" --url "$p.8/29" --url "ssh://$p.8/29"
        rc=$?
        ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    fi
    docker logs "$LAN_SRV" >"$f.server.log" 2>&1
    docker rm -f -v "$LAN_SRV" "$LAN_RST" >/dev/null 2>&1
    docker network rm "$LAN" >/dev/null 2>&1
    if [ "$rc" = 98 ]; then
        for i in L8-lan-verdict L9-lan-empty L10-lan-time L11-lan-limit; do
            check "$i" 0 "망 · 서버를 띄우지 못했다 — $f.network.log · $f.server.log"
        done
        return
    fi

    begin "$rc" 0 "$f"
    has '미적용 항목을 찾지 못했습니다.' "$f.txt" || miss "결과 줄이 없다"
    for row in "$p.9:443 tls range applied" "$p.9:22 ssh range no_service:closed" \
        "$p.10:443 tls range no_service:closed" "$p.10:22 ssh range no_service:closed"; do
        sig "$f.json" | grep -qxF -- "$row" || miss "'$row' 가 아니다"
    done
    s=$(summary "$f.json")
    [ "${s% * *}" = "12 1 0 0 11" ] || miss "요약 $s(기대 12 1 0 0 11 · 닫힘 · 응답 없음은 갈래를 단정하지 않는다)"
    [ -f "$f.csv" ] && [ "$(lines "$f.csv")" = 2 ] || miss "결과 표가 2줄(머리 + .9:443)이 아니다"
    check L8-lan-verdict "$ok" "$memo · 망 $p.0/28"

    # 빈 IP 의 TLS 는 연결 하나에 서비스 없음(응답 없음이 보통 · 시한 안의 ARP 실패면 닫힘), 그 IP 의 SSH 는 연결 0.
    # 닫힌 컨테이너(.10)는 RST 뒤에도 SSH 를 연결한다.
    ok=1
    memo="빈 IP 넷"
    for i in 11 12 13 14; do
        row=$(targets "$f.json" | awk -F'\t' -v a="$p.$i:443" '$1 == a { print $5, $7 }')
        case "$row" in "no_answer 1" | "closed 1") ;; *) miss ".$i:443 이 '${row:-없음}'(기대 서비스 없음 · 연결 1)" ;; esac
        row=$(targets "$f.json" | awk -F'\t' -v a="$p.$i:22" '$1 == a { print $5, $7 }')
        case "$row" in "no_answer 0" | "closed 0") ;; *) miss ".$i:22 가 '${row:-없음}'(기대 서비스 없음 · 연결 0)" ;; esac
    done
    row=$(targets "$f.json" | awk -F'\t' -v a="$p.10:22" '$1 == a { print $7 }')
    [ "$row" = 1 ] || miss ".10:22 의 연결 ${row:-없음}(기대 1 — RST 는 IP 를 멈추지 않는다)"
    sk=$(grep -cE '같은 IP 가 앞선 연결에 답하지 않아|같은 IP 에 앞선 연결이 닿지 못해' "$f.txt")
    [ "$sk" = 4 ] || miss "건너뛴 까닭 줄 $sk(기대 4)"
    # 연결 수 = .9 TLS 1 + .9 SSH 1(닫힘) + .10 둘 + 빈 IP 의 TLS 넷(SSH 는 0)
    [ "$(num "$f.json" connections)" = 8 ] || miss "연결 $(num "$f.json" connections)(기대 8)"
    check L9-lan-empty "$ok" "$memo"

    # 걸린 시간 — 연결 8 이 2초 간격이고 빈 IP 넷은 연결 맺기 3초에서 끝난다(2026-12-06 WSL 18.8초). 연결 맺기를 10초
    # 기다리면 빈 IP 넷만 40초라 48초를 넘는다 — 그 사이의 30초로 가른다.
    ok=1
    memo="${ms} ms"
    [ "$ms" -le 30000 ] || miss "30,000 ms 를 넘었다(빈 IP 의 연결 맺기가 3초에서 끝나지 않았다)"
    check L10-lan-time "$ok" "$memo"

    ok=1
    silent=$(num "$f.json" no_answer)
    memo="응답 없음 ${silent:-?}"
    if [ "${silent:-0}" -gt 0 ]; then
        has '응답하지 않은 대역 주소는 서버가 없거나 방화벽 · 보안 장비가 막았을 수 있어' "$f.txt" || miss "한계 줄이 없다"
    else
        has '응답하지 않은 대역 주소는' "$f.txt" && miss "응답 없음이 없는데 한계 줄이 있다"
    fi
    check L11-lan-limit "$ok" "$memo"
}

RANGE_SINCE=1.34.0
na=""
if [ "$(printf '%s\n' "$RANGE_SINCE" "$VER" | sort -V | head -n 1)" != "$RANGE_SINCE" ]; then
    na=" · L 칸 해당 없음(remedy-net $VER < $RANGE_SINCE)"
    echo "── 대역 · 목록 — 해당 없음 · remedy-net $VER < $RANGE_SINCE ──"
else
    range_cells
    lan_cells
fi

echo "통과 $pass · 실패 $fail$na" >"$OUT/verdict.txt"
echo "통과 $pass · 실패 $fail$na"
[ "$fail" = 0 ] || exit 1
