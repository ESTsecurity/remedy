#!/bin/bash
# 룰: catdv-check-linux — 묶어 낸 출시(ci/batch.sh)가 바뀐 룰의 필수 점검 ① 로 이 하네스를 찾는다(--bin · --plugins · --out)
# 이미지: debian:12
# rc 묶음: catdv
# 하네스 표: WSL · docker(경우마다 네트워크 없는 컨테이너) | CatDV Server 리눅스 점검의 판정 — 설치 폴더의 버전 경계 · 버전을 읽지 못한 꼴 · 복사본과 남은 폴더 · 다른 폴더의 서비스와 도는 서버 · 링크인 설치 폴더
# CatDV Server 점검 룰(catdv-check-linux)을 설치 모양마다 잰다.
#
# 호스트(WSL)에서, 저장소 루트:
#
#   bash testbed/harness/linux/catdv-verify.sh --bin <remedy> --plugins <catdv-check-linux 가 든 폴더> [--out <결과 폴더>] \
#        [--tgz <제조사 묶음이 든 폴더>]
#
# `--bin` 은 **musl 정적** remedy 다(`musl-dev-build.sh` 또는 내려받아 푼 배포본의 것). 저장소의 룰은 서명이 없어 **개발
# 빌드**로, 배포본의 룰은 **공개한 실행 파일**로 잰다.
#
# `--tgz` 를 주면 그 폴더의 `CatDVServer10.8.0.tgz` · `CatDVServer10.8.1.tgz`(제조사 다운로드 페이지 · 각 47 MB)를 제조사의
# 설치 스크립트로 깔아 R 칸 셋을 더 잰다. 받는 데 오래 걸려(제조사 서버가 연결 하나에 45 KB/s 쯤이다) PR CI 와 출시 점검은
# 이 칸을 돌지 않는다 — 잰 기록은 룰의 RELEASE.md 에 있다.
#
# # 무해한가
#
# 악용하는 것이 없다. 룰이 읽는 것은 버전이 적힌 글자다. 자리 채우기는 **실제 설치본의 모양**(2026-12-28 실측 — 폴더 ·
# `lib/server.jar` · `Release Notes.html` 의 제목과 첫 버전 줄)만 맞춘 작은 파일이고, 도는 서버 자리에는 `sleep` 을 부르는 셸을
# 같은 명령줄 꼴로 띄운다. 경우마다 네트워크 없는 일회용 컨테이너에서 remedy 가 읽기만 한다.
#
# # 무엇을 재나
#
#   V  버전 14 — 10.8.0 · 10.7.9 · 10.6.0 · 9.3.3 · 7.4.3(버전이 다음 줄) · 10.8.0p9 · 10.8(두 칸) · 10.8.0 CRLF **2** ·
#      10.8.1 · 10.8.1p5 · 10.8.2 · 10.8.10 · 10.10.0 · 11.0.0 **0**
#   U  버전을 읽지 못함 5 — 파일 없음 · 제목 없음 · 빈 파일 · 모르는 꼴(10.8.1b2) · 첫 줄에 버전이 없고 뒤에 옛 버전 **6**
#   C  복사본 · 남은 폴더 6 — 고친 설치본 + 옆의 옛 복사본 · 안쪽의 옛 복사본 · 복사본과 푼 설치 파일만 · 서버 본체 없이 남은
#      폴더 **0** · 옛 설치본 + 옆의 고친 복사본 **2** · 버전 없는 설치본 + 옆의 고친 복사본 **6**
#   P  서비스 · 프로세스 10 — 기본 폴더의 서비스 · 도는 서버(10.8.1) **0** · (10.8.0) **2** · 다른 폴더의 서비스(제어 스크립트 ·
#      launchServer) · 다른 폴더에서 도는 launchServer · 설치본 없이 도는 서버 **6** · 이름만 같은 launchServer · 서버 이름을 찾는 grep **0** · 다른 폴더의 서버와 고친 설치본 **6**
#   L  링크 2 — 설치 폴더가 다른 폴더를 가리키는 링크(10.8.0 · 10.8.1)
#   N  CatDV 없음 1 — **0**
#   화면 7 — 찾은 줄 아래의 CVE 문구 · 까닭 넷 · CatDV 없는 기계에 경고 0 · 복사본이 화면에 없다
#   R  (`--tgz`) 제조사 스크립트로 깐 10.8.0 **2** · 10.8.1 **0** · 10.8.0 위에 10.8.1 을 덮어 깐 것 **0**
#
# 종료 코드: 0 = 전부 통과 · 1 = 하나라도 실패 · 2 = 인자 · 이미지가 모자라 시작하지 않았다.
set -u
RULE=catdv-check-linux
BIN=""
PLUGINS=""
OUT=""
TGZ=""
while [ $# -gt 0 ]; do
    case $1 in
        --bin) BIN=$2; shift 2 ;;
        --plugins) PLUGINS=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --tgz) TGZ=$2; shift 2 ;;
        *) echo "모르는 인자: $1" >&2; exit 2 ;;
    esac
done
[ -n "$BIN" ] && [ -f "$BIN" ] || { echo "--bin <remedy> 가 필요하다" >&2; exit 2; }
[ -n "$PLUGINS" ] && [ -d "$PLUGINS/$RULE" ] || { echo "--plugins <$RULE 가 든 폴더> 가 필요하다" >&2; exit 2; }
command -v docker >/dev/null || { echo "docker 가 없다" >&2; exit 2; }
IMAGE=debian:12
docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "$IMAGE 이미지가 없다 — docker pull $IMAGE" >&2; exit 2; }
if [ -n "$TGZ" ]; then
    for v in 10.8.0 10.8.1; do
        [ -f "$TGZ/CatDVServer$v.tgz" ] || { echo "없다: $TGZ/CatDVServer$v.tgz" >&2; exit 2; }
    done
fi
[ -n "$OUT" ] || OUT="$(pwd)/testbed/harness/results/catdv-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
TAB=$(printf '\t')
: >"$OUT/checks.tsv"

check() { # 이름 · 1|0 · 메모
    if [ "$2" = 1 ]; then printf '  OK   %-46s %s\n' "$1" "$3"
    else printf '  실패 %-46s %s\n' "$1" "$3"; fi
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$OUT/checks.tsv"
}

W=$(mktemp -d /tmp/remedy-catdv.XXXXXX)
cleanup() { # 컨테이너가 root 로 쓴 결과는 컨테이너로 지운다
    docker run --rm --network none -v "$W:/w" "$IMAGE" rm -rf /w/b /w/cases >/dev/null 2>&1
    rm -rf "$W"
}
trap cleanup EXIT
mkdir -p "$W/b/plugins" "$W/cases"
cp "$BIN" "$W/b/remedy"
cp -r "$PLUGINS/$RULE" "$W/b/plugins/"

# 설치본 하나를 세운다 — `sh /b/place.sh <폴더> <첫 버전 줄의 꼴> [<버전>]`. 스크립트 파일로 두는 까닭: 준비 셸에 적으면 그
# 셸의 명령줄이 프로세스 수집에 기록된다.
#   dt      `<dt> 10.8.1 (4th Dec 2026)</dt>` — 9.3.3 부터의 꼴
#   next    `<dt>` 다음 줄에 버전 — 7.4.3 의 꼴
#   crlf    dt 를 CRLF 로
#   none    `Release Notes.html` 이 없다 · empty 빈 파일 · notitle 제목이 없다 · blank 첫 `<dt>` 에 버전이 없다
#   nobody  dt 와 같되 서버 본체(`lib/server.jar`)가 없다
cat >"$W/b/place.sh" <<'PLACE'
set -e
dir=$1
form=$2
version=${3:-}
notes="$dir/Release Notes.html"
mkdir -p "$dir/lib"
printf '#!/bin/bash\nsleep 300\n' >"$dir/launchServer"
printf '#!/bin/bash\nsleep 300\n' >"$dir/catdvserver-ctrl.sh"
chmod +x "$dir/launchServer" "$dir/catdvserver-ctrl.sh"
[ "$form" = nobody ] || printf 'REMEDY-LAB placeholder server.jar\n' >"$dir/lib/server.jar"
head='<html>\n<head><title>CatDV Server</title></head>\n<body>\n<h1>Release Notes</h1>\n<ul>\n<li>placeholder</li>\n</ul>\n\n'
title='<h2>Version History</h2>\n<dl>\n'
tail='<dd>\n<ul>\n<li>placeholder</li>\n</ul>\n</dd>\n<dt> 7.4.0 (19th November 2018)</dt>\n<dd>placeholder</dd>\n</dl>\n</body>\n</html>\n'
case "$form" in
    dt | nobody) printf "$head$title\n<dt> %s (1st Dec 2026)</dt>\n$tail" "$version" >"$notes" ;;
    crlf) printf "$head$title\n<dt> %s (1st Dec 2026)</dt>\n$tail" "$version" | sed 's/$/\r/' >"$notes" ;;
    next) printf "$head$title<dt>\n%s (1st April 2019)\n$tail" "$version" >"$notes" ;;
    notitle) printf "$head<dl>\n\n<dt> %s (1st Dec 2026)</dt>\n$tail" "$version" >"$notes" ;;
    blank) printf "$head$title\n<dt> Unreleased</dt>\n$tail" >"$notes" ;;
    empty) : >"$notes" ;;
    none) ;;
    *) echo "모르는 꼴: $form" >&2; exit 1 ;;
esac
echo "placed $dir $form $version"
PLACE

# 도는 서버의 꼴 — 실제 서버의 명령줄(`/usr/bin/java -cp lib/server.jar:… squarebox.catdv.server.CatDVServer`)로 sleep 을 띄운다.
cat >"$W/b/java.sh" <<'JAVA'
cd "$1" || exit 1
exec -a /usr/bin/java sh -c 'sleep 300; :' java -cp lib/server.jar:lib/h2.jar -Djava.awt.headless=true -Xmx4000m squarebox.catdv.server.CatDVServer
JAVA

# 서비스 — 제조사 유닛의 꼴. `sh /b/unit.sh <이름> <ExecStart>`
cat >"$W/b/unit.sh" <<'UNIT'
set -e
mkdir -p /usr/lib/systemd/system /etc/systemd/system/multi-user.target.wants
printf '[Unit]\nDescription=CatDV Server\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=%s\n\n[Install]\nWantedBy=multi-user.target\n' "$2" \
    >"/usr/lib/systemd/system/$1.service"
ln -sf "/usr/lib/systemd/system/$1.service" "/etc/systemd/system/multi-user.target.wants/$1.service"
UNIT

: >"$OUT/cases.tsv"
run_case() { # 이름 · 기대 종료 코드 · 메모 · 준비 셸 · [docker 인자…]
    local name=$1 want=$2 note=$3 setup=$4 d="$W/cases/$1"
    shift 4
    mkdir -p "$d"
    docker run --rm --pull=never --network none -v "$W/b:/b:ro" -v "$d:/o" "$@" --entrypoint bash "$IMAGE" -c \
        "set -e
         $setup
         set +e
         REMEDY_LANG=ko LANG=C.UTF-8 /b/remedy scan --plugin /b/plugins/$RULE/plugin.yaml \
             --out-dir /o/out >/o/screen.txt 2>&1; echo \$? >/o/rc; chmod -R a+rX /o" \
        </dev/null >"$d/setup.log" 2>&1
    local rc
    rc=$(cat "$d/rc" 2>/dev/null)
    printf '%s\t%s\t%s\t%s\n' "$name" "${rc:-?}" "$want" "$note" >>"$OUT/cases.tsv"
    mkdir -p "$OUT/cases/$name"
    cp "$d/screen.txt" "$d/rc" "$d/setup.log" "$OUT/cases/$name/" 2>/dev/null
    find "$d/out" -name '*.json' -exec cp {} "$OUT/cases/$name/" \; 2>/dev/null
    check "$name" "$([ "${rc:-?}" = "$want" ] && echo 1 || echo 0)" "종료 ${rc:-?} (기대 $want) · $note"
}
D=/usr/local/catdvServer
P="sh /b/place.sh"

echo "── V. 버전 ──"
run_case v01-10.8.0 2 "10.8.0" "$P $D dt 10.8.0"
run_case v02-10.7.9 2 "10.7.9" "$P $D dt 10.7.9"
run_case v03-9.3.3 2 "9.3.3" "$P $D dt 9.3.3"
run_case v04-7.4.3-next-line 2 "7.4.3 — 버전이 다음 줄에 있는 옛 꼴" "$P $D next 7.4.3"
run_case v05-10.8.0p9 2 "10.8.0p9 — 고치기 전 버전의 패치 빌드" "$P $D dt 10.8.0p9"
run_case v06-10.8 2 "10.8 — 두 칸" "$P $D dt 10.8"
run_case v07-10.8.0-crlf 2 "10.8.0 — CRLF" "$P $D crlf 10.8.0"
run_case v08-10.8.1 0 "10.8.1 — 고친 버전(뒤에 옛 버전 줄이 있다)" "$P $D dt 10.8.1"
run_case v09-10.8.1p5 0 "10.8.1p5 — 고친 버전의 패치 빌드" "$P $D dt 10.8.1p5"
run_case v10-10.8.2 0 "10.8.2" "$P $D dt 10.8.2"
run_case v11-10.8.10 0 "10.8.10 — 글자로 견주면 10.8.2 보다 앞이다" "$P $D dt 10.8.10"
run_case v12-10.10.0 0 "10.10.0 — 글자로 견주면 10.8.1 보다 앞이다" "$P $D dt 10.10.0"
run_case v13-11.0.0 0 "11.0.0" "$P $D dt 11.0.0"
run_case v14-10.6.0 2 "10.6.0" "$P $D dt 10.6.0"

echo "── U. 버전을 읽지 못함 ──"
run_case u01-no-notes 6 "Release Notes.html 이 없다" "$P $D none"
run_case u02-no-title 6 "Version History 제목이 없다" "$P $D notitle 10.8.0"
run_case u03-empty 6 "빈 파일" "$P $D empty"
run_case u04-odd-version 6 "모르는 꼴 10.8.1b2" "$P $D dt 10.8.1b2"
run_case u05-blank-first 6 "첫 줄에 버전이 없고 뒤에 옛 버전이 있다" "$P $D blank"

echo "── C. 복사본 · 남은 폴더 ──"
run_case c01-fixed-old-copy-beside 0 "10.8.1 + 옆의 옛 복사본 둘" \
    "$P $D dt 10.8.1; $P $D.bak dt 10.7.9; $P /usr/local/catdvServer-old dt 10.8.0"
run_case c02-fixed-old-copy-inside 0 "10.8.1 + 설치 폴더 안의 옛 복사본" \
    "$P $D dt 10.8.1; $P $D/backup/catdvServer dt 10.8.0; $P $D/lib/old dt 9.3.3"
run_case c03-copies-only 0 "복사본과 푼 설치 파일만 있고 설치본은 없다" \
    "$P /opt/backup/catdvServer dt 10.7.9; $P /root/CatDVServer10.8.0/catdvServer dt 10.8.0; $P $D.bak dt 10.8.0"
run_case c04-leftover-folder 0 "서버 본체 없이 옛 Release Notes.html 만 남은 폴더" "$P $D nobody 10.7.9"
run_case c05-old-fixed-copy-beside 2 "10.8.0 + 옆의 고친 복사본" "$P $D dt 10.8.0; $P $D.new dt 10.8.1"
run_case c06-unknown-fixed-copy-beside 6 "버전 없는 설치본 + 옆의 고친 복사본" "$P $D none; $P $D.new dt 10.8.1"

echo "── P. 서비스 · 프로세스 ──"
run_case p01-service-default-fixed 0 "기본 폴더의 서비스 · 10.8.1" \
    "$P $D dt 10.8.1; sh /b/unit.sh catdvserver '$D/catdvserver-ctrl.sh start'"
run_case p02-running-default-fixed 0 "기본 폴더에서 도는 서버 · 10.8.1" \
    "$P $D dt 10.8.1; /bin/bash $D/launchServer & bash /b/java.sh $D & sleep 1"
run_case p03-running-default-old 2 "기본 폴더에서 도는 서버 · 10.8.0" \
    "$P $D dt 10.8.0; /bin/bash $D/launchServer & bash /b/java.sh $D & sleep 1"
run_case p04-service-elsewhere 6 "다른 폴더의 서비스" \
    "$P /opt/catdvServer dt 10.8.0; sh /b/unit.sh catdvserver '/opt/catdvServer/catdvserver-ctrl.sh start'"
run_case p05-launcher-elsewhere 6 "다른 폴더에서 도는 launchServer" \
    "$P /opt/catdvServer dt 10.8.0; /bin/bash /opt/catdvServer/launchServer & sleep 1"
run_case p06-running-no-install 6 "설치본 없이 도는 서버(컨테이너 안의 서버가 호스트에 보이는 꼴)" \
    "mkdir -p /srv/x; bash /b/java.sh /srv/x & sleep 1"
run_case p07-other-launchserver 0 "이름만 같은 다른 제품의 launchServer" \
    "mkdir -p /opt/game; printf '#!/bin/bash\nsleep 300\n' >/opt/game/launchServer; chmod +x /opt/game/launchServer; /bin/bash /opt/game/launchServer & sleep 1"
run_case p08-grep-name 0 "서버 이름을 인자로 쓴 다른 프로그램" \
    "bash -c 'exec -a grep sh -c \"sleep 300; :\" grep -r squarebox.catdv.server.CatDVServer' & sleep 1"
run_case p09-elsewhere-and-fixed 6 "고친 설치본 + 다른 폴더에서 도는 서버" \
    "$P $D dt 10.8.1; $P /opt/catdvServer dt 10.8.0; /bin/bash /opt/catdvServer/launchServer & sleep 1"

run_case p10-launcher-service-elsewhere 6 "다른 폴더의 launchServer 를 바로 띄우는 서비스" \
    "$P /opt/catdvServer dt 10.8.0; sh /b/unit.sh catdvserver '/opt/catdvServer/launchServer'"

echo "── L. 링크 ──"
run_case l01-link-old 2 "설치 폴더가 링크 · 10.8.0" "$P /opt/catdv/10 dt 10.8.0; ln -s /opt/catdv/10 $D"
run_case l02-link-fixed 0 "설치 폴더가 링크 · 10.8.1" "$P /opt/catdv/10 dt 10.8.1; ln -s /opt/catdv/10 $D"

echo "── N. 없음 ──"
run_case n01-no-catdv 0 "CatDV 없는 Debian 12" ":"

EXPECTED=45 # V 14 · U 5 · C 6 · P 10 · L 2 · N 1 · 화면 7
if [ -n "$TGZ" ]; then
    echo "── R. 제조사 설치 스크립트로 깐 설치본 ──"
    EXPECTED=$((EXPECTED + 3))
    TGZ=$(cd "$TGZ" && pwd)
    # 설치 스크립트는 sudo · systemctl 로 유닛을 놓는다 — 컨테이너에는 둘이 없어 그대로 부르는 대역만 둔다.
    cat >"$W/b/real.sh" <<'REAL'
set -e
printf '#!/bin/sh\nexec "$@"\n' >/usr/bin/sudo
printf '#!/bin/sh\nexit 0\n' >/usr/bin/systemctl
chmod +x /usr/bin/sudo /usr/bin/systemctl
mkdir -p /usr/lib/systemd/system
for v in "$@"; do
    mkdir -p "/root/x$v"
    tar xzf "/tgz/CatDVServer$v.tgz" -C "/root/x$v"
    sh "/root/x$v/CatDVServer$v/install_headless.sh"
done
REAL
    run_case r01-real-10.8.0 2 "제조사 10.8.0" "bash /b/real.sh 10.8.0" -v "$TGZ:/tgz:ro"
    run_case r02-real-10.8.1 0 "제조사 10.8.1" "bash /b/real.sh 10.8.1" -v "$TGZ:/tgz:ro"
    run_case r03-real-upgrade 0 "제조사 10.8.0 위에 10.8.1 을 덮어 깐 것" "bash /b/real.sh 10.8.0 10.8.1" -v "$TGZ:/tgz:ro"
fi

echo "── 화면 ──"
screen_has() { # 경우 · 글자 — 기록이 없으면 `?`(경우 이름을 잘못 적으면 "없다" 가 조용히 통과로 읽힌다)
    [ -f "$OUT/cases/$1/screen.txt" ] || { echo '?'; return; }
    grep -qF "$2" "$OUT/cases/$1/screen.txt" && echo 1 || echo 0
}
absent() { [ "$(screen_has "$1" "$2")" = 0 ] && echo 1 || echo 0; }
check "S1 찾은 줄의 CVE 문구 (v01)" \
    "$(screen_has v01-10.8.0 'CVE-2026-156441 · CVE-2026-156442 의 영향을 받는 버전입니다 — 10.8.1 이상으로 올리고')" "찾은 줄"
check "S2 버전을 읽지 못한 까닭 (u02)" "$(screen_has u02-no-title 'Release Notes.html 에서 버전을 읽지 못했습니다')" "주의 줄"
check "S3 파일이 없는 까닭 (u01)" "$(screen_has u01-no-notes '버전이 적힌 Release Notes.html 이 없습니다')" "주의 줄"
check "S4 다른 폴더의 까닭 (p04)" "$(screen_has p04-service-elsewhere '/usr/local/catdvServer 밖의 CatDV Server(위 경로)가')" "주의 줄"
check "S5 설치본 없이 도는 까닭 (p06)" "$(screen_has p06-running-no-install '다른 폴더나 컨테이너 안의 서버이므로')" "주의 줄"
check "S6 CatDV 없는 기계에 경고가 없다 (n01)" "$(absent n01-no-catdv 'CatDV Server 의 버전')" "주의 줄 0"
check "S7 복사본이 화면에 없다 (c05)" "$(absent c05-old-fixed-copy-beside 'catdvServer.new')" "찾은 줄 0"

# 칸 수까지 본다 — 경우를 짓다 멈추면 남은 경우가 조용히 사라지고 "실패 0" 이 남는다.
pass=$(awk -F"$TAB" '$2 == 1' "$OUT/checks.tsv" | wc -l)
fail=$(awk -F"$TAB" '$2 != 1' "$OUT/checks.tsv" | wc -l)
echo
echo "통과 $pass · 실패 $fail  (전체 $((pass + fail)) / 기대 $EXPECTED)" | tee "$OUT/verdict.txt"
[ "$fail" = 0 ] && [ "$((pass + fail))" = "$EXPECTED" ]
