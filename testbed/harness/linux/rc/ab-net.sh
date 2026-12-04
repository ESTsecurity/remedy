#!/bin/bash
# rc 묶음 — 동반 프로그램 remedy-net 의 A/B(`rc-bundle.sh` · 안쪽은 `ab-net-inside.sh` · 견주기는 `ab-net-mask.sh`).
#
#   bash testbed/harness/linux/rc/ab-net.sh <A tar.gz> <B tar.gz> <이미지 tar 폴더> <결과 폴더>
#
# 지난 공개본(A)과 이번 판(B)을 나란히:
#   url       - 루프백 모의 서버(`net-mock.py`)가 헤더 판 넷을 알린다 — 두 실행 파일 모두 여기(WSL)에서 돈다
#   image     - 저장한 tar 를 debian:12 컨테이너 하나에 복사해 잰다(overlay 루트 — 로컬 파일 시스템. /mnt/d 같은
#               9p 경로는 설계대로 거부된다)
#   container - docker:dind(진짜 리눅스 엔진) 안에서 저장한 tar 로 띄운 컨테이너 둘
# image · container 는 제품마다(`--runtime php` · `node`) 견준다 — 1.18.0 의 기본(all)은 Apache 도 본다(ab-net-inside.sh).
# url 은 PHP 만 견준다 — 1.19.0 의 url 기본(all)은 Apache 도 보고, 그 앞의 판은 url 에 `--runtime` 이 없다(PHP 만 본다).
# 그래서 `url --help` 가 `--runtime` 을 아는 판에만 `--runtime php` 를 준다.
# 경우마다 종료 코드와 화면 · 결과 JSON(진행 줄을 빼고 버전 · 시각 · 회차 · 경로를 가린 뒤)이 같아야 한다. 이미지 tar 는
# `save-images.sh` 가 만든다. 망은 쓰지 않는다(dind 는 tar 로 싣는다).
#
# summary.txt: 경우마다 `이름 A=코드 B=코드 screen-diff=… json-diff=… same|DIFFERENT`, 끝 줄 `same N · different M`.
set -u
A_TGZ=${1:?A tar.gz}
B_TGZ=${2:?B tar.gz}
IMG=${3:?images dir}
RES=${4:?result folder}
HERE=$(cd "$(dirname "$0")" && pwd)
W=/tmp/remedy-net-ab
DIND=remedy-net-ab-dind
rm -rf "$W"
mkdir -p "$W/a" "$W/b" "$RES"
tar -xzf "$A_TGZ" -C "$W/a" --strip-components=1 || { echo "A 를 풀지 못했다"; exit 9; }
tar -xzf "$B_TGZ" -C "$W/b" --strip-components=1 || { echo "B 를 풀지 못했다"; exit 9; }
cp "$HERE/ab-net-inside.sh" "$W/"
SUM=$RES/summary.txt
: > "$SUM"
note() { echo "$*" | tee -a "$SUM"; }
note "A: $("$W/a/remedy-net/remedy-net" --version 2>/dev/null | grep -m1 -E '[0-9]+\.[0-9]+')"
note "B: $("$W/b/remedy-net/remedy-net" --version 2>/dev/null | grep -m1 -E '[0-9]+\.[0-9]+')"
. "$HERE/ab-net-mask.sh"

# ── url ─────────────────────────────────────────────────────────────
url_rt() { "$W/$1/remedy-net/remedy-net" url --help 2>/dev/null | grep -q -- '--runtime' && echo "--runtime php"; }
declare -A RT=([a]="$(url_rt a)" [b]="$(url_rt b)")
note "url: A ${RT[a]:-(기본 · PHP 만)} · B ${RT[b]:-(기본 · PHP 만)}"
port=18360
# 도중에 끝나도(set -u · Ctrl+C · TERM · HUP) 모의 서버를 남기지 않는다 — EXIT trap 하나가 세 신호에서도 돈다(2026-12-04 잼:
# 묶음 전체 INT · TERM · HUP 모두 뒤의 자식을 치웠다). 뒤에서 띄운 서버는 SIGINT 를 무시하므로 Ctrl+C 만으로는 끝나지 않는다.
mock=
trap '[ -z "$mock" ] || kill "$mock" 2>/dev/null' EXIT
for v in 8.3.38 8.3.2 8.2.35-1~deb12u1 8.2.32-1~deb12u1; do
    port=$((port + 1))
    # 그 포트에 리스너가 이미 있으면 멈춘다 — 앞 회차가 남긴 서버가 대신 답하지 않게(리눅스는 둘째 서버가 바인드에 실패하고
    # 앞 서버가 답한다 · 2026-12-04 Windows 짝에서 9일 남은 서버를 끝냈다)
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        note "url $v: 포트 $port 에 리스너가 이미 있다 — 멈춘다"
        exit 9
    fi
    python3 -I -X utf8 "$HERE/net-mock.py" "$port" "$v" &
    mock=$!
    sleep 0.5
    for s in a b; do
        o="$W/out-url-$s-$port"
        # RT 는 비었거나 옵션 둘이라 따옴표를 씌우지 않는다.
        LANG=C.UTF-8 REMEDY_LANG=ko "$W/$s/remedy-net/remedy-net" url ${RT[$s]} --url "http://127.0.0.1:$port/" \
            --consent y --out-dir "$o" > "$W/url-$s-$port.txt" 2>&1
        echo $? > "$W/url-$s-$port.rc"
    done
    kill "$mock" 2>/dev/null
    wait "$mock" 2>/dev/null
    mock=
    compare "url $v" "$W/url-a-$port" "$W/url-b-$port" "$W/out-url-a-$port" "$W/out-url-b-$port"
done

# ── image ───────────────────────────────────────────────────────────
docker run --rm --pull=never -v "$W:/w" -v "$IMG:/in:ro" debian:12 bash /w/ab-net-inside.sh images
for t in "$IMG"/*.tar; do
    n=$(basename "$t" .tar)
    for r in php node; do
        compare "image $n $r" "$W/image-a-$n-$r" "$W/image-b-$n-$r" "$W/out-image-a-$n-$r" "$W/out-image-b-$n-$r"
    done
done

# ── container ───────────────────────────────────────────────────────
# -v: docker:dind 는 /var/lib/docker 를 이름 없는 볼륨으로 잡는다 — 빼면 돌 때마다 그 볼륨(약 1 GB)이 남는다
docker rm -f -v "$DIND" > /dev/null 2>&1
docker run -d --privileged --name "$DIND" -v "$W:/w" -v "$IMG:/in:ro" docker:dind > /dev/null \
    || { note "dind 가 뜨지 않았다"; exit 9; }
for _ in $(seq 1 60); do docker exec "$DIND" docker info > /dev/null 2>&1 && break; sleep 1; done
docker exec "$DIND" sh /w/ab-net-inside.sh containers
for n in php node; do
    for r in php node; do
        compare "container $n $r" "$W/container-a-$n-$r" "$W/container-b-$n-$r" "$W/out-container-a-$n-$r" \
            "$W/out-container-b-$n-$r"
    done
done
docker rm -f -v "$DIND" > /dev/null 2>&1

cp -r "$W"/*.txt "$W"/*.rc "$RES/" 2>/dev/null
# 컨테이너가 root 로 쓴 결과는 컨테이너로 지운다
docker run --rm -v /tmp:/t alpine:3.22 rm -rf /t/remedy-net-ab
note "same $SAME · different $DIFF"
