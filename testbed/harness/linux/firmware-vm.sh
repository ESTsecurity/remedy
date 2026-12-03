#!/bin/bash
# UEFI 가상 머신(QEMU + OVMF) 안에서 엔진이 이 기계의 펌웨어를 읽는가 — 엔진 하네스 FW4 · FW5 의 입력을 짓는다(코어 1.31.0).
#
# 컨테이너는 `/sys/firmware` 가 가려져(Docker 기본) efivars 를 읽는 갈래가 돌지 않는다. 진짜 efivars 는 UEFI 로 부팅한
# 기계에만 있어, 여기서 OVMF 가상 머신을 두 번 띄운다 — 판정은 부른 쪽(`verify-linux.sh`)이 한다. 읽기만 하고, 가상
# 머신의 변수 저장소는 매번 OVMF 의 빈 사본에서 시작한다.
#
#   첫 부팅  커널 없이 — OVMF 가 부팅 항목(`BootOrder` · `Boot####`)을 만들어 변수 저장소에 쓴다. 첫 항목을 시도한 줄
#            (`failed to load Boot0001`)이 보이면 끈다
#   둘째 부팅 `-kernel` 로 — OVMF 는 커널을 먼저 띄우고 부팅 항목을 다시 짓지 않아, 첫 부팅이 쓴 항목이 그대로 보인다
#            (2026-12-03 실측 — 첫 부팅 없이 띄우면 UiApp 하나뿐이다). initramfs 의 init 이 efivarfs 를 붙이고
#            `remedy collect` · `scan` 을 돌려 결과를 직렬 콘솔로 낸다
#
# 두 갈래를 띄운다 — `nic`(virtio 네트워크 카드 하나 · 켜진 PXE 항목이 생긴다)와 `nonic`(네트워크 카드 없음).
#
# # 쓰는 법 (컨테이너 안)
#
#     firmware-vm.sh --bin <remedy> --rule <룰 yaml> --out <폴더> [--install]
#
# `--install` 은 없는 도구를 apt 로 깐다 — **컨테이너 안에서만**(`/.dockerenv` · `/run/.containerenv`). 컨테이너 밖에서는
# 깔지 않고 전제 없음으로 끝낸다.
#
# # 종료 코드
#
#   0   두 갈래 모두 게스트가 끝 표지까지 왔다(판정은 부른 쪽)
#   98  전제가 없다 — 마지막 줄이 무엇이 없는지 말한다(부른 쪽은 못 잼으로 적는다)
#   1   게스트가 끝 표지까지 오지 못했다 — `<갈래>.serial2.txt` 를 본다
#
# # 남기는 것 (`--out` 아래 · 갈래마다)
#
#   <갈래>.artifacts.json  게스트의 `remedy collect` 결과
#   <갈래>.dmi.txt         게스트가 `cat` 으로 읽은 DMI 칸 일곱(`이름=값` · 없으면 `이름` 만)
#   <갈래>.rc.txt          `collect=<종료>` · `scan=<종료>`
#   <갈래>.screen.txt      게스트의 `remedy scan` 화면
#   <갈래>.serial1.txt · <갈래>.serial2.txt  두 부팅의 직렬 출력(원문)

set -u

BIN=""; RULE=""; OUT=""; INSTALL=0
while [ $# -gt 0 ]; do
    case "$1" in
        --bin)     BIN="${2:-}"; shift 2 ;;
        --rule)    RULE="${2:-}"; shift 2 ;;
        --out)     OUT="${2:-}"; shift 2 ;;
        --install) INSTALL=1; shift ;;
        *) echo "모르는 인자: $1"; exit 2 ;;
    esac
done
[ -n "$BIN" ] && [ -x "$BIN" ] || { echo "--bin <remedy 경로> 가 필요하다."; exit 2; }
[ -n "$RULE" ] && [ -f "$RULE" ] || { echo "--rule <룰 yaml> 이 필요하다."; exit 2; }
[ -n "$OUT" ] || { echo "--out <폴더> 가 필요하다."; exit 2; }
mkdir -p "$OUT"

CODE=/usr/share/OVMF/OVMF_CODE_4M.fd
VARS=/usr/share/OVMF/OVMF_VARS_4M.fd
WORK="$(mktemp -d /tmp/remedy-fw-vm.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

in_container() { [ -e /.dockerenv ] || [ -e /run/.containerenv ]; }
static_busybox() { [ -x /bin/busybox ] && ! ldd /bin/busybox > /dev/null 2>&1; }
kernel_image() { ls /boot/vmlinuz-* 2> /dev/null | sort -V | tail -1; }
have_all() {
    command -v qemu-system-x86_64 > /dev/null 2>&1 && [ -f "$CODE" ] && [ -f "$VARS" ] && static_busybox \
        && command -v cpio > /dev/null 2>&1 && [ -n "$(kernel_image)" ]
}

# ── 전제 ─────────────────────────────────────────────────────────────
if ! have_all && [ "$INSTALL" = 1 ]; then
    if ! in_container; then
        echo "전제 없음: 컨테이너 밖이라 도구를 깔지 않는다(qemu · OVMF · 커널 · 정적 busybox)"; exit 98
    fi
    command -v apt-get > /dev/null 2>&1 || { echo "전제 없음: apt-get 이 없는 이미지다"; exit 98; }
    echo "도구를 깐다(apt) — qemu-system-x86 · ovmf · linux-image-amd64 · busybox-static · cpio"
    export DEBIAN_FRONTEND=noninteractive
    if ! { apt-get update -qq && apt-get install -y -qq --no-install-recommends \
            qemu-system-x86 ovmf linux-image-amd64 busybox-static cpio; } > "$OUT/apt.log" 2>&1; then
        echo "전제 없음: apt 로 깔지 못했다 — $OUT/apt.log 의 끝:"
        tail -3 "$OUT/apt.log" | sed 's/^/    /'
        echo "전제 없음: apt 실패"; exit 98
    fi
fi
have_all || { echo "전제 없음: qemu-system-x86_64 · $CODE · 정적 /bin/busybox · cpio · /boot/vmlinuz-* 가운데 없는 것이 있다"; exit 98; }

K="$(kernel_image)"
V="${K#/boot/vmlinuz-}"
MOD="$(find "/lib/modules/$V" -name 'efivarfs.ko*' 2> /dev/null | head -1)"
if [ -z "$MOD" ] && ! grep -q 'efivarfs' "/lib/modules/$V/modules.builtin" 2> /dev/null; then
    echo "전제 없음: 커널 $V 에 efivarfs 모듈이 없다"; exit 98
fi

# ── initramfs ────────────────────────────────────────────────────────
I="$WORK/root"
mkdir -p "$I/bin" "$I/proc" "$I/sys" "$I/dev" "$I/tmp" "$I/root" "$I/fw" "$I/lib/modules"
cp /bin/busybox "$I/bin/busybox"
cp "$BIN" "$I/fw/remedy"
cp "$RULE" "$I/fw/rule.yaml"
# 동적 실행 파일이면 그 라이브러리와 로더를 같은 자리에 싣는다(정적이면 ldd 가 경로를 내지 않는다).
for l in $(ldd "$BIN" 2> /dev/null | grep -o '/[^ ]*' | sort -u); do
    mkdir -p "$I$(dirname "$l")" && cp -L "$l" "$I$l"
done
case "$MOD" in
    *.ko)    cp "$MOD" "$I/lib/modules/efivarfs.ko" ;;
    *.ko.xz) xz -dc "$MOD" > "$I/lib/modules/efivarfs.ko" ;;
    *.ko.zst) zstd -qdc "$MOD" > "$I/lib/modules/efivarfs.ko" ;;
esac
cat > "$I/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2> /dev/null
if [ -d /sys/firmware/efi ]; then
    [ -e /lib/modules/efivarfs.ko ] && insmod /lib/modules/efivarfs.ko 2> /dev/null
    mount -t efivarfs efivarfs /sys/firmware/efi/efivars
fi
export HOME=/root PATH=/bin REMEDY_LANG=ko
echo "== FW BEGIN"
for f in bios_vendor bios_version bios_date board_vendor board_name sys_vendor product_name; do
    if [ -e "/sys/class/dmi/id/$f" ]; then echo "FWDMI| $f=$(cat "/sys/class/dmi/id/$f")"; else echo "FWDMI| $f"; fi
done
/fw/remedy collect --plugin /fw/rule.yaml --out /tmp/a.json > /tmp/c.log 2>&1
echo "FWRC| collect=$?"
/fw/remedy scan --plugin /fw/rule.yaml --out-dir /tmp/s > /tmp/s.log 2>&1
echo "FWRC| scan=$?"
[ -f /tmp/a.json ] && sed 's/^/FWJSON| /' /tmp/a.json
sed 's/^/FWLOG| /' /tmp/c.log
sed 's/^/FWSCREEN| /' /tmp/s.log
echo "== FW END"
poweroff -f
INIT
chmod 755 "$I/init"
(cd "$I" && find . | cpio -o -H newc 2> /dev/null | gzip) > "$WORK/initrd.gz" \
    || { echo "initramfs 를 짓지 못했다"; exit 1; }

ACC=tcg
[ -w /dev/kvm ] && ACC=kvm
echo "가상 머신 — 커널 $V · 가속 $ACC · 실행 파일 $(ldd "$BIN" > /dev/null 2>&1 && echo 동적 || echo 정적)"

# ── 두 갈래 ──────────────────────────────────────────────────────────
run_case() {
    local name="$1"; shift
    local vars="$WORK/$name.vars.fd" s1="$OUT/$name.serial1.txt" s2="$OUT/$name.serial2.txt" t pid
    cp "$VARS" "$vars"
    local q=(qemu-system-x86_64 -machine "q35,accel=$ACC" -m 1024 -nographic -no-reboot
             -drive "if=pflash,format=raw,readonly=on,file=$CODE" -drive "if=pflash,format=raw,file=$vars" "$@")
    # 첫 부팅 — 부팅 항목을 지은 뒤 첫 항목을 시도하면 끈다(SIGTERM — QEMU 가 변수 저장소를 닫고 나간다). 직렬 기록을
    # 먼저 만든다 — 뒤에서 띄운 쪽이 파일을 열기 전에 아래 grep 이 돌면 '없는 파일' 줄이 선다(2026-12-03 잼).
    : > "$s1"
    "${q[@]}" < /dev/null > "$s1" 2>&1 &
    pid=$!
    for t in $(seq 1 180); do
        grep -aq 'failed to load Boot0001' "$s1" && break
        kill -0 "$pid" 2> /dev/null || break
        sleep 1
    done
    sleep 2
    kill -TERM "$pid" 2> /dev/null
    wait "$pid" 2> /dev/null
    grep -aq 'failed to load Boot0001' "$s1" || { echo "  $name: 첫 부팅이 부팅 항목을 시도하지 않았다(${t}초)"; return 1; }
    # 둘째 부팅 — 커널을 실어 게스트 안에서 엔진을 돌린다.
    timeout 600 "${q[@]}" -kernel "$K" -initrd "$WORK/initrd.gz" \
        -append "console=ttyS0 quiet loglevel=0 panic=-1" < /dev/null > "$s2" 2>&1
    tr -d '\r' < "$s2" > "$WORK/$name.s2"
    sed -n 's/^FWJSON| //p'   "$WORK/$name.s2" > "$OUT/$name.artifacts.json"
    sed -n 's/^FWDMI| //p'    "$WORK/$name.s2" > "$OUT/$name.dmi.txt"
    sed -n 's/^FWRC| //p'     "$WORK/$name.s2" > "$OUT/$name.rc.txt"
    sed -n 's/^FWSCREEN| //p' "$WORK/$name.s2" > "$OUT/$name.screen.txt"
    grep -q '== FW END' "$WORK/$name.s2" || { echo "  $name: 게스트가 끝 표지까지 오지 못했다 — $s2"; return 1; }
    echo "  $name: $(tr '\n' ' ' < "$OUT/$name.rc.txt")"
}

rc=0
run_case nic -netdev user,id=n0 -device virtio-net-pci,netdev=n0 || rc=1
run_case nonic -nic none || rc=1
exit "$rc"
