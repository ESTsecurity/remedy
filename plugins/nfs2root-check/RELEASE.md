# nfs2root-check — 릴리스 기록

**버전 0.3.0** · 대상: 리눅스 커널 NFS 서버(nfsd)의 인증 전 원격 root 'NFS2ROOT'(CVE-2026-99362) — 리눅스 · **점검**(바꾸지
않는다) · 코어 1.28.0 이상(`kernel`)

## 0 을 내는 갈래

0 은 문이 닫혔거나, 지금 도는 커널이 아는 고친 판과 이어졌을 때만 난다(0.3.0 — Alpine 은 지금 도는 커널의 release 로 본다).
잇지 못하면 늘 확인 필요(6)다.

| 갈래 | 근거 | 하네스 칸 |
|---|---|---|
| NFS 서버 패키지(dpkg `nfs-kernel-server` · rpm `nfs-utils` · `nfs-kernel-server` · apk `nfs-utils`)가 없다 — 커널 판과 상관없이. 단 지금 도는 커널을 읽었을 때만이다 — `/proc` 이 없는 chroot 처럼 `kernel` 을 읽지 못하면 엔진이 거부로 세어 문이 닫혀도 6 이다(0.3.0 · 0.2.0 은 0) | 1차 카드(NFS 서버 패키지가 깔린 기계만 판정) · CVE 기록(cveawg · 2026-11-23 갱신)의 영향 경로는 nfsd 가 tcp 로 받은 NFSv4.1 RPC 다 · Red Hat VEX — 기본 설정은 nfsd 를 돌리지 않고 NFSv4.1 · 4.2 를 내보내도록 설정한 서버만 노출된다 | `D6` · `R2` |
| 지금 도는 커널과 같은 이름의 Debian 꼴 커널 패키지(`linux-image-<release>`)가 Debian 의 고친 판 이상(trixie 6.12.117-1 · bookworm 의 linux-6.12 6.12.117-1~deb12u1 · sid 7.3.3-1 갈래)이고, `build` 의 `Debian <판> (` 이 그 판이다 — 옛 영향 판이 함께 깔려 있어도 | Debian 보안 추적기 CVE-2026-99362(2026-11-26 17:56 — trixie · forky · sid fixed) · DLA-4927-1(bookworm linux-6.12) · Debian 커널의 `uname -v` 는 `Debian <패키지 판> (날짜)` 를 담는다(salsa 의 linux `debian/rules.real`) | `D1` · `D3b` · `D5` · `D9b` |
| 지금 도는 커널과 판으로 이은 Fedora 커널 패키지(`release_noarch` = rpm 의 `판-개정`)가 상류의 고친 판 이상 — 옛 영향 판이 함께 깔려 있어도 | CVE 기록(kernel.org CVE 팀 · cveawg · 2026-11-26 17:56) — 갈래마다 고친 판 5.10.275 · 5.15.226 · 6.1.193 · 6.6.163 · 6.12.117 · 6.18.61 · 7.3.2 · 7.4-rc1 · Fedora 는 상류 판 번호를 그대로 싣는다(dl.fedoraproject.org 목록) | `F1` · `F3b` · `F5b` |
| Alpine — apk 커널이 깔렸고 지금 도는 커널(`build` 에 `-Alpine`)의 release(`<판>-<번호>-<변형>` · `6.12.119-0-lts`)가 상류의 고친 판 이상 — 깔린 apk 판과 상관없이 | CVE 기록(위와 같은 고친 판) · Alpine aports 의 linux-lts — 상류 판 번호를 그대로 싣고, release 는 그 판 뒤에 `-<번호>-<변형>` 을, build 는 `-Alpine` 을 붙인다 | `A1` · `A4` |
| 지금 도는 커널과 판으로 이은 RHEL 8.10 의 Red Hat 커널(rpm 의 공급사 `Red Hat, Inc.` · 판 `4.18.0-*.el8_10`)이 RHSA-2026:103817 의 고친 판(0:4.18.0-553.190.1.el8_10) 이상(0.2.0) — 옛 영향 판이 함께 깔려 있어도(0.3.0) | RHSA-2026:103817(2026-11-26 · Critical · access.redhat.com/errata · 2026-11-26 22:59 KST 확인) — 고친 CVE 넷에 CVE-2026-99362 가 들고 고친 판은 kernel · kernel-core 4.18.0-553.190.1.el8_10(ELS 8.10 도 같은 판) · epoch 0 은 같은 패키지의 지난 RHSA-2026:102218(`kernel-0:4.18.0-553.189.1.el8_10` — 보안 데이터 API) | `R4` · `R8b` |
| 지금 도는 커널과 이은 커널 패키지가 3.16 아래 — Ubuntu 꼴(dpkg)은 `signature` 의 `Ubuntu <판>-` 이 그 판이고, Fedora 도 든다(Debian 꼴 · Red Hat · 그 밖의 rpm 은 함께 서는 확인 필요 줄로 6 · Alpine 은 0.3.0 부터 잇지 못함으로 6) | CVE 기록 — 3.16 아래는 영향 없음(도입 커밋 47ee52986472 는 v3.16 의 조상) · Ubuntu CVE 페이지 — 14.04 trusty Not affected | `U2` · `F6` |
| 패키지 DB 자리(dpkg · rpm · apk) 넷이 모두 없다 — *점검 대상이 이 기계에 없습니다* 안내 · Arch 등 | 판정할 패키지 기록이 없다 — 엔진이 pacman 의 패키지 기록을 읽지 않는다 | `N1` |

## 린트 경고

| 자리 | 까닭 |
|---|---|
| `detect[0].where` | `run`(지금 도는 커널)의 조건이 `release exists` 하나뿐이다 — `kernel` 은 리눅스에서 늘 한 건이라 증거 그룹이 갈리지 않는다(부모가 둘 넘게 매치될 때만 갈린다). 점검 룰 작성 안내(`docs/plugin-guide/24-check-plugins.md` 의 *실행 중 커널로 판정하는 법*)가 이 경고를 그대로 두라고 한다 |

## 0.3.0 — 3차 (2026-11-28)

평소 경로의 3차다 — 엔진 1.28.0 이 지금 도는 커널(`kernel` — `uname -r` · `uname -v` 와 같은 값 · `/proc/version_signature`)을
룰에 주게 된 뒤 낸다(`min_core: "1.28.0"` — 그 아래 엔진은 모르는 subject 를 거부해 이 버전을 읽지 못한다). 깔린 커널 패키지는
다음 부팅의 커널이라, 0.2.0 까지는 고친 커널을 깔고 다시 시작하지 않은 기계를 가르지 못했다 — 두 판이 깔리면 6 이었고, Alpine
에서 커널을 제자리로 올린 기계 · 이름 모를 커널로 도는 기계는 틀린 0 이었다. 0.3.0 은 지금 도는 커널과 이은 패키지 하나로 판정한다.
판 줄(공지 · 고친 판)은 0.2.0 그대로다 — 이 차수는 판정의 바탕(깔린 패키지 → 지금 도는 커널)만 바꾸고 공급사 자료를 다시 받지
않았다. 아래 0.2.0 · 0.1.0 의 *판정* 가운데 이 절이 적지 않은 줄은 그대로다.

### 바뀐 판정

| 무엇 | 0.2.0 | 0.3.0 |
|---|---|---|
| 지금 도는 커널을 읽지 못했다(`/proc` 이 없는 chroot 등) | 판대로(문이 닫히면 0) | 6 — 문이 닫혀도 |
| 지금 도는 커널이 이은 영향 판 — 고친 판이 함께 깔렸다(고친 커널을 깔고 다시 시작하지 않음) | 6 | 취약(2) |
| 지금 도는 커널이 이은 고친 판 · 3.16 아래(Ubuntu 꼴 · Fedora — 위 *0 을 내는 갈래*) — 옛 영향 판이 함께 깔렸다 | 6 — 3.16 아래로 돌고 함께 깔린 영향 판이 2 갈래(Fedora · Debian · HWE 6.14 · 6.17 · RHEL 8.10)면 2(Ubuntu 꼴 영향 판이면 6) | 0 |
| `linux-image-<release>` 와 이은 Debian · Ubuntu 꼴 패키지가 영향 판인데 지금 도는 빌드가 그 판이 아니다 | 2 | 2 그대로 — 같은 이름의 옛 빌드도 영향 판이다 |
| 같은 이름으로 이은 패키지가 고친 판 · 3.16 아래인데 지금 도는 빌드가 그 판이 아니다(같은 이름에 새 판을 깔고 다시 시작하지 않음 · Debian 의 binNMU · Debian 꼴 개정을 쓰는 파생(`+rpt1` 등)) · Kali 등 Debian 꼴이 아닌 dpkg 파생의 3.16 아래 — 견줄 빌드 꼴이 없어 빌드와 상관없이 | 0 | 6 |
| dpkg 커널 패키지를 이름이 아니라 판으로만 이었고(`Version` 이 지금 도는 커널의 `release_noarch` — 아는 배포판에는 없는 꼴) 고친 판 · 3.16 아래다 — 빌드와 상관없이 | 0 | 6 — 빌드 대조 줄이 이름(`linux-image-<release>`)이나 판으로 이은 dpkg 패키지를 받는다(둘째 고침) |
| 이었지만 판을 가르지 못하는 패키지로 돈다(서명하지 않은 `linux-image-unsigned-*` · `linux-image-*-unsigned`) | 판대로(함께 깔린 아는 커널로 — 0 도 났다) | 6 |
| Alpine — 깔린 apk 커널은 고친 판인데 지금 도는 커널의 release 가 영향 판(제자리로 올리고 다시 시작하지 않음) | 0(틀린 0) | 취약(2) |
| Alpine — 깔린 apk 커널은 영향 판인데 지금 도는 커널의 release 가 고친 판 | 2 | 0 |
| Alpine — 3.16 아래 커널(apk) | 0 | 6 — release 는 판 연산자로 견주지 못해 3.16 아래를 따로 빼고 잇지 못함으로 둔다 |
| 지금 도는 커널의 패키지를 찾지 못했다 — 컨테이너 · WSL · 직접 지었거나 지운 커널 · Alpine 이미지의 컨테이너 | 아는 커널 패키지가 없으면 6 · 아는 고친 커널이 함께 깔렸으면 0(틀린 0) | 6 |
| SUSE 커널 | 6(공지 없음) | 6(잇지 못함 — release `6.4.0-150700.53.78-default` 와 rpm 판 `6.4.0-150700.53.78.1` 의 꼴이 다르다) |

- **잇는 법** — dpkg 는 이름(`linux-image-<release>` · 서명하지 않은 판의 두 이름 · Proxmox 의 `proxmox-kernel-<release>[-signed]` ·
  `pve-kernel-<release>`), rpm 은 판(엔진이 release 끝의 `.<아키텍처>` · `+<변형>` 을 뗀 `release_noarch` 가 `판-개정` 이나
  `<epoch>:판-개정` 과 같다 — 같은 판의 kernel · kernel-core · kernel-modules 가 함께 이어진다), Alpine 은 잇지 않고 release 를
  정규식으로 견준다(apk 판 `6.12.119-r0` 과 release `6.12.119-0-lts` 는 꼴이 다르고, release 는 판 꼴이 아니라 판 연산자가 '판을
  읽지 못함'으로 6 을 낸다). 판을 가르는 줄은 `linux-image-<release>` · Proxmox 이름 · rpm 판으로 잇는다 — dpkg 도 판
  (`release_noarch`)으로 이으면 판 분류가 선다(아는 배포판에 없는 꼴 · 위 표의 판으로만 이은 행 — 빌드 대조 줄로 6). 서명하지
  않은 판의 이름은 '이은 것'으로만 세어 가르지 못함 줄로 6 이다.
- **빌드 대조는 확인 필요 줄로 둔다** — dpkg 는 같은 이름(ABI)에 판이 바뀌므로 그 판으로 지금 도는지도 견준다: Debian 꼴 개정은
  `build` 에 `Debian <판> (`, Ubuntu 꼴 개정은 `signature` 에 `Ubuntu <판>-` 가 들어야 한다. 판정식(require)에 넣으면 빌드 대조가
  서지 않는 Ubuntu · rpm 의 영향 판이 0 이 되므로 넣지 않고, 같은 이름으로 이었는데 빌드가 맞지 않으면 확인 필요(6)로 낸다. 이은
  패키지가 영향 판이면 판정식이 먼저 서 2 다 — 같은 이름의 옛 빌드도 영향 판이다. 이름이 아니라 판(`Version` 이
  `release_noarch`)으로만 이은 dpkg 패키지도 이 줄이 받는다(`run_dpkg_ver` · 둘째 고침) — 두 대조는 이름으로 이은 패키지의 판만
  견주므로 이 꼴은 빌드와 상관없이 6 이다. 이 줄의 까닭 문구는 '같은 이름으로 깔린' 그대로라 그 꼴에는 꼭 맞지 않는다(아는
  배포판에 없는 꼴이라, 이름으로 이은 꼴의 화면을 바꾸지 않으려 문구를 두었다).
- **영향 판 줄의 문구 머리는 '지금 도는'** 이다(둘째 고침) — `debian_vulnerable` · `upstream_vulnerable` · `ubuntu_hwe_eol` ·
  `rhel8_vulnerable` 은 판정식이 서는 줄이라 그 커널로 돈다(Alpine 의 `run_apk_vulnerable` 과 같은 꼴). 고친 판 · 공지 없음 · 그
  밖의 줄은 빌드가 다를 때 틀린 말이 되어 그대로 둔다.
- **확인 필요 줄은 넷이다** — 공지 없는 갈래(문구 앞에 '지금 도는 커널') · 잇지 못함(SUSE · WSL · 직접 지었거나 지운 커널 ·
  컨테이너 — 컨테이너면 그 커널을 띄운 호스트에서 점검 · 그 밖에는 커널을 낸 곳(배포판 · WSL 은 Microsoft)의 공지 확인 · 고친
  커널을 깔았으면 다시 시작 · 그 전에는 tcp/2049 를 믿는 기계에만) · 이었지만 가르지 못함 · 이은 판으로 돌지 않음. 잇지 못함
  줄의 문구는 반증 검토에서 고쳤다 — WSL 에 따를 수 없는 일(그 커널을 띄운 기계 — Windows 에서는 이 룰이 돌지 않는다)을 시켰고,
  SUSE 화면에서 0.2.0 의 완화 문장(tcp/2049)이 빠졌다. 0.2.0 의 '함께 깔림' · '커널 패키지 없음' 두 줄은 지웠다(지금 도는 커널
  하나로 보므로 함께 깔림이 없고, 커널 패키지 없음은 잇지 못함 줄이 받는다). 0.2.0 *다음 차수 후보* 의 'RHEL 8 의 옛 부 판 커널이
  고친 8.10 커널과 함께' 줄은 고친 8.10 커널로 돌 때만 풀렸다(0) — 옛 부 판으로 돌면 6 은 맞지만 까닭 줄이 아직 공지 없음
  문구다(아래 *다음 차수 후보*).
- **nfsd 는 그대로 보지 않는다** — nfsd 를 실었는지 · 켠 NFS 판 · 2049 수신은 판정에 넣지 않는다(판으로 판정하는 룰의 정책 ·
  `docs/긴급-대응.md`). NFS 서버 패키지 없이 nfsd 가 도는 기계는 0.2.0 처럼 0 이다.

### 못 보는 것

- **거짓 0 이 나는 길은 넷이다**(3차 반증 검토로 셋을 셌고, 셋째 고침에서 dpkg 저널 꼴을 더했다 — 판이 그 판대로 서거나 문이 닫힌
  것으로 읽힌다 · 반증 검토의 넷째였던 '판으로만 이은 dpkg 커널' 은 둘째 고침에서 빌드 대조 줄로 6 이 됐다 — 위 *바뀐 판정*):
  - **손수 다시 지은 커널** — rpm 의 같은 이름 · 판 · 개정(NVR), Debian 꼴 deb 의 같은 이름 · 판 · `build`(`Debian <판> (`),
    Alpine 의 같은 release · `build`(`-Alpine`)로 지으면 이음과 분류가 그 판대로 서서, 고치지 않은 코드를 고친 판으로 지었으면 0 이다.
  - **NFS 서버 패키지가 설치를 마치지 못한 dpkg 상태**(`half-configured` · `unpacked` · `half-installed` — apt 가 도중에 끊긴 기계) —
    엔진(1.28.0)의 수집기가 dpkg 의 상태 칸이 `installed` · `triggers-*` 인 패키지만 담아, 서버 파일(`rpc.nfsd` · `exportfs`)이 디스크에
    있는데도 문이 닫힌 것으로 읽혀 0 이다. 같은 debian13-nfs 컨테이너에서 `nfs-kernel-server` 의 Status 줄만 바꿔 쟀다 —
    `installed` 6 · `half-configured` · `unpacked` · `half-installed` 0(1.28.0 musl 개발 빌드). 패키지 문을 쓰는 다른 점검에도 같다(엔진 몫 ·
    *다음 차수 후보*).
  - **dpkg 가 끊겨 NFS 서버 패키지의 설치가 저널(`/var/lib/dpkg/updates/`)에만 적힌 기계** — `dpkg -l` 은 저널을 합쳐 읽어 `ii`
    인데, 엔진(1.28.0)의 수집기는 `/var/lib/dpkg/status` 만 읽어 문이 닫힌 것으로 읽혀 0 이다(apt 가 설정까지 마친 뒤 저널을 status
    파일에 합치기 전에 끊긴 꼴). 같은 컨테이너에서 status 파일의 그 문단을 저널(`updates/0000`)로 옮겨 쟀다 — `ii` · scan 0 이고,
    `dpkg --configure -a` 가 저널을 합친 뒤 6 이다. 반대로 저널에 `half-installed` 가 남고 status 파일은 옛 `installed` 이면
    `dpkg -l` 은 `iHR` 인데 scan 은 6 이다(거짓 0 은 아니다). 엔진 몫이다(*다음 차수 후보*).
  - **NFS 서버 패키지 없이 도는 nfsd** — 위 *nfsd 는 그대로 보지 않는다* 의 정책 갈래다(1차 카드 — 문이 닫힌 것으로 본다).
- **위협별 안내의 할 일은 dpkg 두 꼴에 한 순서다**(셋째 고침) — 먼저 `dpkg --configure -a`, 그 뒤에도 `dpkg -l nfs-kernel-server` 가
  `iH` 면 `apt-get install --reinstall nfs-kernel-server`, `ii` 인지 본 뒤 다시 점검. 같은 debian13-nfs 컨테이너에서 다섯 꼴(status
  파일의 `iU` · `iF` · `iHR` · 저널의 `iHR` · 저널의 `ii`)마다 그 순서를 따라 모두 `ii` · scan 6 이 됐다 — `iU` · `iF` · 저널의 `ii`
  는 첫 명령으로 풀렸고, `iHR` 둘은 첫 명령이 종료 0 인데 상태가 그대로라(저널의 `iHR` 은 이때 저널이 합쳐져 scan 이 6 → 0 이 된다)
  다시 깔기까지 해야 풀렸다(다시 깔기는 네트워크를 연 일회 컨테이너 한 번 · 2026-11-28). 저널이 남은 `iHR` 에서 다시 깔기를 먼저
  돌리면 apt 가 *dpkg was interrupted, you must manually run 'dpkg --configure -a'* 로 종료 100 을 내 거부한다 — 그래서
  `dpkg --configure -a` 가 먼저다
  (둘째 고침의 상태마다 나눈 할 일은 status 파일만 바꿔 재어 이 거부를 보지 못했다). 다시 깔기는 이미지에 든 apt 목록(2026-11-26)
  으로 쟀다 — 목록이 낡은 기계는 `apt-get update` 가 먼저 필요할 수 있다.
- **livepatch 로 고친 옛 커널** — release 가 그대로라 판대로 2 · 6 이다(완화 · 보정을 판정에 넣지 않는다).
- **nfsd 적재 · 켠 NFS 판(`/proc/fs/nfsd/versions`) · 2049 수신 · 엔진이 도는 네트워크 이름공간(netns) 밖의 nfsd**.
- **판과 빌드 문자열이 어긋나는 dpkg 커널**(Debian 의 binNMU `+b1` · Debian 꼴 개정을 쓰는 파생판) — 고친 판으로 돌아도 6 이다(소음 —
  거짓 0 은 아니다).

### 게이트

| 게이트 | 무엇 | 결과 | 근거 |
|---|---|---|---|
| 린트 | 개발 빌드 1.28.0 의 `remedy plugin lint` | 오류 0 · 경고 1(위 *린트 경고*) | 2026-11-28 19:23(셋째 고침 뒤) |
| G1 | 청정 환경 무해성 | 판정 0 · 파괴 동작 0 · 이 룰의 알림 0(`cargo xtask g1` 2026-11-28 18:16 · 둘째 고침 뒤 — 룰 23개 · 스냅샷 30개 · 짝 370) | 청정 코퍼스에 `kernel` 배열이 든 스냅샷(`docker-debian12-kernel` — WSL2 위 bookworm 컨테이너라 WSL2 커널)이 들었다 · 리눅스 스냅샷에 NFS 서버 패키지가 든 것이 없어 판정 갈래는 하네스가 잰다 |
| G9 | 룰의 검체 오탐(YARA) | 해당 없음 | 이 룰에는 YARA 규칙이 없다(`rules/` 없음 · `subjects: [package, kernel]`) |
| 하네스 | `testbed/harness/linux/nfs2root-verify.sh` | 118/118(2026-11-28 19:22 · 셋째 고침 뒤 · 개발 빌드 1.28.0(musl) · 이 PC 의 docker · WSL2 커널 · 183초) — 전제 5 · (가) scan 실물 42 · (나) 주입 67 · 화면 · 결과 3 · 두 길의 대조 1. 셋째 고침은 룰의 주석과 글만 고치고 칸 B7e(epoch 가 붙은 판으로만 이은 dpkg 커널)를 더했다 — 118칸의 결과 파일 109개에 둘째 고침의 룰과 셋째 고침의 룰을 evaluate 하면 종료 코드 · 감지 id · 화면이 모두 같고, `run_dpkg_ver` 의 판 잇기에서 epoch 갈래(`:<release_noarch>` 로 끝남)를 뺀 변이 룰은 B7e 하나만 6 → 0 으로 바꾼다(dpkg 판 잇기의 그 갈래를 재는 칸이 앞에는 없었다 — `run_linked` 의 그 갈래를 빼면 종료 코드는 그대로이고 B7e 와 L2(Amazon Linux 의 epoch 가 붙은 rpm)의 감지 id 가 바뀐다). 둘째 고침의 117/117 은 18:13 · 192초다. 둘째 고침의 칸(B7 · S1 의 머리 넷)을 더한 하네스를 고치기 전의 룰로 돌면 B7(종료 0) · S1(Debian · 상류 · HWE · RHEL 8.10 머리) 둘이 실패했다(115/117 · 178초). 117칸의 결과 파일 108개에 변이 룰을 evaluate 해 — 넷째 확인 필요 줄에서 `run_dpkg_ver` 를 빼면 B7 이 6 → 0, `run_dpkg_ver` 의 `manager: dpkg` 를 빼면 rpm 의 0 칸 여섯(F1 · F3b · F5b · F6 · R4 · R8b)이 6, 영향 판 라벨 넷의 머리를 하나씩 되돌리면 S1 의 그 대조가 실패한다. 고치기 전 · 뒤의 룰을 같은 결과 파일 108개에 넣으면 종료 코드 · 감지 id 가 바뀐 칸은 B7 하나이고, 그 밖의 화면은 영향 판 라벨의 머리 줄만 바뀐다(17칸). 앞 고침(반증 검토 고침)의 116/116 은 17:11 · 193초다. 반증 검토 전의 109/109(15:51)에서 변이 셋(가르지 못함 줄을 뺌 · `debian_vulnerable` 의 잇기를 뺌 · 빌드 대조 줄을 뺌)이 각각 3 · 7 · 6칸을 실패로 바꿨다. 반증 검토가 더한 칸은 116칸의 결과 파일에 변이 룰을 evaluate 해 쟀다 — 넷째 · 셋째 확인 필요 줄의 문 조건을 빼면 D6b · L3c, 잇지 못함 줄의 `apk_kernel` 을 빼면 A7 · A8, 판정식의 `apk_kernel` 을 빼면 A7, 빌드 대조의 끝 글자(` (` · `-`)를 빼면 B5 · B6, rpm 의 `nfs-kernel-server` 를 빼면 L5, `pre316` 의 판 잇기를 빼면 F6 의 종료 코드가 바뀌고, 이음 셋에서 Proxmox 이름을 빼면 D9a 의 감지 id 에서 `run_linked` 가 빠진다. 잇지 못함 줄의 문구를 고치기 전의 룰 · 고치기 전의 하네스로 돈 실행은 S2(새 문구 · 완화 문장)와 F6(하네스의 rpm 깔기 순서 — 준비 실패 98) 둘이 실패했다(114/116 — 하네스의 깔기 순서를 고친 뒤 옛 룰로 다시 돌리지는 않았다) | docker 는 지금 도는 커널을 꾸미지 못해 두 길로 잰다 — (가) 는 호스트 커널과 잇지 못하는 컨테이너의 실제 scan, (나) 는 컨테이너가 모은 결과 파일의 `kernel` 만 갈아 끼운 evaluate |
| 랩 실커널 | 랩 VM(Debian 12 · 커널 패키지 6.1.0-53 · 6.1.0-50 이 함께 깔림)에서 다시 시작 전후의 scan | 8칸(2026-11-28 16:13 ~ 16:24 · 개발 빌드 1.28.0(musl)) — 문이 닫히면 0.3.0 · 시험판 모두 0. 문이 열리면 0.3.0 은 두 커널 모두 6(Debian 6.1 갈래는 고친 판 공지가 없어 공지 없음 줄). 시험판(6.1.176-1 을 영향 판 · 6.1.187-1 을 고친 판으로 더한 사본)은 6.1.0-50 으로 다시 시작하면 2 · 6.1.0-53 으로 다시 시작한 뒤 0 이고, 2 의 화면은 지금 도는 커널의 패키지 하나만 적는다. 다시 시작마다 boot_id 가 바뀌고 `uname -r` 이 기대한 커널이었다 | 하네스를 더한 둘째 커밋의 룰로 쟀다 — 그 뒤 커밋은 까닭 문구 · 라벨 머리 · 주석과 판으로만 이은 dpkg 꼴의 넷째 줄만 바꿨고, 하네스의 결과 파일에 고치기 전 · 뒤의 룰을 넣으면 이름으로 이은 꼴의 종료 코드는 그대로다. 문은 패키지만 깔고 서비스는 막아 nfsd 모듈 0 · tcp/2049 듣기 0 인 채로 쟀다 — 이 룰은 nfsd 를 보지 않는다. 끝에 랩을 스냅숏으로 되돌렸다 |

| 칸 | 기계 | 기대 |
|---|---|---|
| P1 | 전제 — Debian 13 이미지에 저장소에서 실제로 깐 커널 패키지가 설치 상태이고 Debian 의 고친 판 6.12.117-1 이상(dpkg 가 견줌 — 가-D1 · 가-D3 · D1 · D3a · D3b 의 바탕) | 어긋나면 실패 |
| P-a ~ P-d | 전제 — 자리 채우기 칸 밖에는 호스트 커널과 이어지는 기록(`run_linked` 의 셋 — dpkg 이름 여섯 꼴 · dpkg · apk · rpm 의 판)이 없음(자리 채우기 칸에는 있음) · 호스트 build 에 ` Debian ` · `-Alpine` 없음 · release 가 숫자로 시작 · signature 에 자리 채우기 판 없음 | 어긋나면 종료 98 |
| 가-D6 · 가-R2 · 가-N1 | scan 실물 — NFS 서버 패키지 없음 · 패키지 DB 자리 없음 | 0 |
| 가-D1 ~ 가-A2 | scan 실물 — 0.2.0 의 문이 열린 31칸(0 칸 · 2 칸 포함) · 호스트 커널과 잇지 못함 | 6 |
| 가-TD2 · 가-TU3 · 가-TU4 | 자리 채우기(dpkg 에 `linux-image-<호스트 release>`) — 이은 판이 영향 판(Debian 6.12.116-1 · HWE 6.17 · 6.14) | 2 |
| 가-TD1 · 가-TU1 · 가-TU2 · 가-TU5 · 가-TU6 | 자리 채우기 — 이은 판이 고친 판 · 3.16 아래인데 호스트의 build · signature 가 그 판이 아님 · 공지 없는 판 | 6 |
| 나 67칸 | 주입 — 룰 머리 주석의 판정 표 행마다. 0.2.0 의 두 판이 함께 깔린 칸은 a(영향 판으로 돎) · b(고친 판으로 돎)로 나눔 | 0 열일곱 · 2 열여섯 · 6 서른넷 |
| K3 · K4 | 지금 도는 커널을 읽지 못함 — `kernel` 이 빈 배열이고 거부 한 건(수집기가 osrelease 를 읽지 못했을 때의 꼴 · `/proc` 이 없는 chroot). K4 는 문이 닫힘 | 6 · 6 |
| D6b · L3c | 문이 닫힘 — 같은 이름으로 이었는데 build 가 Debian 빌드가 아님(D6b) · 서명하지 않은 `linux-image-unsigned-*` 로 돎(L3c). 넷째 · 셋째 확인 필요 줄이 서지 않는다 | 0 · 0 |
| B2 · B1 · B4 · B3 · B5 · B6 | 같은 이름으로 이었는데 빌드가 그 판이 아님 — 이은 판이 영향 판(B2) · 고친 판(B1 옛 빌드 · B4 Debian 빌드 아님 · B5 앞자리가 같은 빌드 6.12.118-10) · 3.16 아래(B3 signature 다름 · B6 앞자리가 같은 signature 170.220 에 패키지 170.22) | 2 · 6 · 6 · 6 · 6 · 6 |
| B7 · B7e | 판으로만 이은 dpkg 커널 — `linux-image-6.12.118+deb13-amd64`(고친 판 6.12.118-1)를 release `6.12.118-1` 이 판으로만 잇고 build 는 옛 판 6.12.116-1(둘째 고침). B7e 는 같은 패키지의 판에 epoch 가 붙은 `1:6.12.118-1` 이라 `:<release_noarch>` 로 끝나는 잇기로만 잇는다(셋째 고침 — `run_dpkg_ver` 의 epoch 갈래를 재는 칸 · rpm 의 epoch 잇기는 L2) | 6 · 6 |
| S1 | 2 칸의 감지 줄 아래 영향 판 문구의 머리가 '지금 도는' — Debian 가-TD2 · 상류 F2 · HWE U4 · RHEL 8.10 R3 · Alpine A2(둘째 고침에 앞 넷을 더함) | 다섯 다 |
| F6 | Fedora 3.14.4-200.fc20 으로 돎 — 3.16 아래 · 영향 판 7.2.15-200.fc43 이 함께 | 0 |
| A7 · A8 | apk 커널이 없는 기계(Debian 이미지)가 Alpine 꼴 커널(영향 판 6.12.116-0-lts · 고친 판 6.12.119-0-lts)로 돎 — Alpine 의 판정은 apk 커널이 깔린 기계에서만 쓴다 | 6 · 6 |
| L5 | SUSE — NFS 서버 패키지가 rpm 의 `nfs-kernel-server`(이미지의 `nfs-utils` 를 지움) · release 와 rpm 판의 꼴이 다름 | 6 |
| V1 | 자리 채우기 칸 여덟(TD 둘 — 호스트 build 를 견주는 빌드 대조 · TU 여섯 — signature 대조) — 같은 컨테이너의 collect 에 호스트 커널을 주입한 evaluate 가 scan 과 종료 코드 · 감지 id 가 같음 | 같음 |

### 다음 차수 후보

| 범위 | 까닭 | 필요한 것 |
|---|---|---|
| SUSE 의 커널 잇기 — 파일 소유로 잇기(지금 도는 release 의 `/boot` · `/usr/lib/modules/<release>` 를 깐 패키지) | release(`6.4.0-150700.53.78-default`)와 rpm 판(`6.4.0-150700.53.78.1`)의 꼴이 달라 이름 · 판으로 잇지 못해 지금 6 이다(SLES · Leap · Tumbleweed) — 공지가 나와도 이 줄 없이는 0 을 내지 못한다 | 엔진 몫(파일 소유로 잇는 칸) · 평소 경로 |
| 설치를 마치지 못한 dpkg 상태 · 저널에만 적힌 dpkg 설치의 패키지 | 수집기가 `unpacked` · `half-configured` · `half-installed` 의 패키지를 담지 않고, `/var/lib/dpkg/status` 만 읽어 dpkg 가 끊겨 저널(`/var/lib/dpkg/updates/`)에만 적힌 설치를 보지 못해 NFS 서버 패키지가 그 상태면 0 이다(위 *못 보는 것*) | 엔진 몫 — 파일이 디스크에 있는 상태를 설치로 세는 수집기 · 수집기가 `updates/` 의 숫자 이름 저널을 status 위에 합쳐 읽기 · 그 상태의 단위 시험 |
| 점검 룰 작성 안내(`docs/plugin-guide/24-check-plugins.md`)의 kernel 예제 — 판으로 이은 dpkg 커널 | 예제의 셋째 확인 필요 줄이 이름으로 이은 판(`run_named`)만 받아, 예제를 베끼면 판으로만 이은 dpkg 커널(이 룰의 `run_dpkg_ver`)의 고친 판이 빌드와 상관없이 0 이다(아는 배포판에 없는 꼴) | 엔진 몫 — 예제의 셋째 줄을 `run_named` 와 판으로 이은 dpkg 패키지를 함께 받는 꼴로 |
| RHEL 8 의 옛 부 판 커널(`.el8_9` 등)로 돌고 고친 8.10 커널이 함께 깔림 | `rhel_other` 로 6 은 맞지만 까닭 줄이 '배포판이 고친 커널을 아직 내지 않은 갈래' 다 — 고친 커널이 그 기계에 있고 할 일은 다시 시작이다(0.2.0 후보의 남은 몫 · 3차 반증 검토에서 쟀다) | 부 판 `.el8_*` 를 RHEL 8 쪽 까닭으로 옮길지의 결정 |
| Ubuntu USN · RHEL 9 · 10 의 RHSA · ALSA · RLSA · ELSA · ALAS · SUSE-SU · Debian 6.1 의 DSA · DLA | 2026-11-26 22:52 ~ 23:07 KST 에 공지가 없다(3차는 다시 재지 않았다) — Ubuntu 의 고친 판 줄은 같은 이름에 판만 바꾼 업로드를 가려야 하므로 `signature` 대조가 함께 든다 | 공지가 나오면 그 배포판의 고친 판 줄 · 하네스 칸 |
| AlmaLinux · Rocky · Oracle 8 의 RHSA-2026:103817 다시 짓기 | 같은 판 문자열(4.18.0-553.190.1.el8_10)로 곧 나올 것으로 본다(추론) · 이 룰은 공급사로 갈라 지금 6 | 그 배포판의 공지 · 그 rpm 의 공급사 문자열 · 하네스 칸 |
| RHEL 8 kernel-rt · EUS 8.6 · 8.8 | RHSA-2026:103817 에 들지 않았다 — 지금 6 | 그 스트림의 RHSA |
| CentOS Stream 9 의 고친 판 5.14.0-769.el9 | 미러에 오른 것을 3차에 다시 재지 않았다 — 지금 6 | 미러에 오른 뒤 그 판 줄(공급사 · 판 꼴) · 하네스 칸 |
| openSUSE Tumbleweed · SUSE SLES 16 · Leap 16 · SL Micro 6.2 | 0.2.0 표와 같다 — 그리고 위 SUSE 잇기 줄이 먼저다 | 0.2.0 표 · SUSE 잇기 |
| Fedora 의 고친 판 | Bodhi 를 받지 못했다 — Fedora 는 상류 판 기준으로만 본다 | Bodhi 의 이 CVE 갱신 |
| 판 번호로는 고친 판 이상인 Amazon 커널(`kernel6.18` 6.18.62 등) | Amazon 은 같은 상류 판 안에서 release 만 올려 고치기도 한다 — 판 번호만으로 양호라 하지 못한다 · 지금 6(이어지지만 공지 없음) | 공급사 공지 |
| Debian ELTS stretch 의 백포트 커널 · Ubuntu 25.04 · 25.10 의 6.14 · 6.17 · 꼬리 없는 Ubuntu 24.04 의 OEM · nvidia · 일부 클라우드 6.14 · 6.17 | 0.2.0 표와 같다 — 판정은 지금 도는 커널의 그 줄로 선다 | 0.2.0 표 |
| Kali · Raspberry Pi OS · Freexian ELTS 의 bullseye · buster · 직접 지은 deb 의 커널 | 판 꼴 · `build` 꼴을 재지 않았다 — Debian 꼴 개정이 아닌 파생(Kali `1kali1` 등)은 고친 판으로 돌면 공지 없음 줄(`dpkg_backport`)로 6 이고 이은 판으로 돌지 않음 줄도 함께 선다. 3.16 아래로 돌면 이은 판으로 돌지 않음 줄로 6 이다 | 그 배포판의 패키지 이름 · 판 꼴 · `build` 꼴 |
| Debian 의 binNMU(`+b1`) 커널 | `build` 의 `Debian <판> (` 이 패키지 판(`…+b1`)과 어긋나 고친 판으로 돌아도 6 이다(추론 — 실물을 재지 않았다) | binNMU 커널의 `uname -v` 실측 · 대조 꼴 |
| RHEL 8 BDB rpmdb 위의 공급사 칸 · Ubuntu HWE 의 다른 판 꼴(armhf · ppc64el · 클라우드 · riscv) | 0.2.0 표와 같다 | ubi8 이미지의 칸 · U 칸 |
| Arch Linux | 엔진이 pacman 의 패키지 기록을 읽지 않는다 | 엔진 몫 |
| 이름을 모르는 커널로 돈다(직접 지은 커널 등) | 잇지 못해 6 이다 — 아는 고친 커널이 함께 깔려도(0.2.0 의 틀린 0 을 막았다) | 그 제품의 패키지 이름 · 판 꼴 |

## 0.2.0 — 2차 (2026-11-27)

긴급 경로의 2차다(코어 그대로 · `docs/긴급-대응.md` *2 · 3차*). 1차 뒤에 나온 고친 공지와 공급사가 고치지 않는다고 밝힌 판을
판정에 더하고, 1차 기록의 공급사 근거를 바로잡는다. 공급사 자료는 2026-11-26 22:52 ~ 23:07 KST 에 다시 쟀다 — 1차 뒤 이 CVE 를
고친 공지는 RHEL 8 의 RHSA-2026:103817 하나다(Ubuntu USN · Debian DSA · DLA · ALSA · RLSA · ELSA · ALAS · SUSE-SU · Alpine secfixes
0건 · Fedora Bodhi 는 이번에도 받지 못했다). 아래 0.1.0 의 *판정* 가운데 이 절이 적지 않은 줄은 그대로다.

### 바뀐 판정

| 무엇 | 0.1.0 | 0.2.0 |
|---|---|---|
| RHEL 8.10 의 Red Hat 커널(rpm 의 공급사 `Red Hat, Inc.` · 판 `4.18.0-*.el8_10`)이 모두 RHSA-2026:103817 의 고친 판(0:4.18.0-553.190.1.el8_10) 아래 | 6 | 취약(2) |
| 같은 커널이 모두 그 고친 판 이상 | 6 | 0 |
| 그 고친 판과 그 아래가 함께 깔렸다 | 6 | 6(다시 시작 확인) |
| 그 밖의 Red Hat 커널 — RHEL 9 · 10 · 6 · 7 · EUS 8.6 · 8.8(`.el8_6` · `.el8_8`) · RHEL 8 의 kernel-rt | 6 | 6 그대로 |
| AlmaLinux · Rocky · Oracle 8 의 커널(같은 판 문자열 · 공급사가 다르다) | 6 | 6 그대로 — 그 배포판의 공지가 아직 없다 |
| Ubuntu 24.04 HWE 6.14 · 6.17 — `~24.04.N` 꼬리의 6.14 · 6.17(같은 꼴의 aws · azure · azure-fde · gcp · oracle 갈래 포함)과 꼬리 없는 24.04 의 6.17 판 `6.17.0-42.42` · `6.17.0-42.42+1` · `6.17.0-44.44` | 6 | 취약(2) |
| 같은 상류 판의 Ubuntu 25.04 · 25.10 커널(`6.14.0-37.37` · `6.17.0-41.41` 꼴) · 꼬리 없는 24.04 의 OEM · nvidia · 일부 클라우드 6.14 · 6.17 · 24.04 HWE 7.0 | 6 | 6 그대로 |

- **RHEL 8.10** — Red Hat 이 2026-11-26 에 RHSA-2026:103817(Critical)을 냈다. 고친 CVE 넷 가운데 CVE-2026-99362 가 있고 고친 판은
  kernel · kernel-core 4.18.0-553.190.1.el8_10 이다(x86_64 · aarch64 · ppc64le · s390x · ELS 8.10 채널도 같은 판). kernel-rt 와 EUS
  8.6 · 8.8 은 그 공지에 들지 않았다. 그 판의 CSAF 는 아직 없어(404 · 22:59 · 23:04) epoch 를 1차 출처로 받지 못했다 — 같은 패키지의
  지난 RHSA-2026:102218 이 `kernel-0:4.18.0-553.189.1.el8_10` 이고 AlmaLinux errata 도 RHEL 8 kernel 의 epoch 를 0 으로 적어 0 으로
  견준다. 그래서 판 정규식은 **epoch 가 없는 기록만** 받는다 — 수집기는 epoch 가 0 이면 판에 붙이지 않으므로 영향 판(epoch 0 ·
  1차 출처)은 그대로 2 · 0 으로 갈리고, 뜻밖에 epoch 가 붙은 Red Hat 커널은 *확인 필요*(6)로 간다(고친 빌드의 epoch 가 무엇이든
  거짓 양호가 나지 않는다 · 2차 반증 검토). Red Hat 의 VEX(rev 3 · 11:24Z)와 보안 데이터 API 의 CVE 기록은 23:00 에도 RHEL 8 kernel 을 Affected 로 적는다 — errata
  페이지와 Bugzilla 2576719 의 공지 링크(22:46 KST)가 앞서고, 두 자료에는 아직 오르지 않은 것으로 본다.
- **AlmaLinux · Rocky · Oracle** — RHEL 의 판 문자열을 그대로 다시 짓는다. 그 배포판의 공지(같은 번호의 ALSA · RLSA · ELSA)가
  23:04 ~ 23:05 에 아직 없어, 이 룰은 rpm 의 공급사(vendor)로 Red Hat 이 지은 커널만 그 공지로 가린다.
- **Ubuntu 24.04 HWE 6.14 · 6.17** — Ubuntu CVE 페이지가 noble 의 linux-hwe-6.14 · linux-hwe-6.17 을 `ignored` 로, 까닭을 'end of
  life, was needs-triage' 로 적었다(같은 까닭으로 aws · azure · azure-fde · gcp · oracle · oem · realtime 의 6.14 · 6.17 과
  azure-nvidia-6.14 · nvidia-6.17 · riscv 의 6.14 · 6.17 도). 공급사가 고치지 않는다고 밝힌 판이라 Debian 의 지원이 끝난 5.10 · 4.19 · 4.9 와 같이 취약(2)이다(1차 *다음 차수
  후보* 의 '정책상 2 후보'). HWE 메타 `linux-image-generic-hwe-24.04` 는 이미 7.0(7.0.0-44.44~24.04.1)을 가리키고, 7.0 은 Ubuntu
  표에서 needed 라 6 이다. 룰은 os-release 를 보지 않으므로 릴리스를 판 꼴로 가른다 — 24.04 의 6.14 · 6.17 은 `~24.04.N` 꼬리이거나
  24.04 에만 있는 ABI 42 · 44(6.17 의 지금 Security 판은 바이너리 `6.17.0-42.42+1` · armhf · ppc64el 은 `6.17.0-42.42` · `-proposed` 는
  `6.17.0-44.44`)이고, 25.04 · 25.10 의 같은 상류 판은 꼬리가 없다(25.10 의 6.17 은 41 에서 끝났다).

### 공급사 표 — 2차에 바뀐 줄 (2026-11-26 22:52 ~ 23:07 KST 확인)

| 배포판 · 공급사 | 고친 패키지 · 공지 | 이 룰 | 출처 |
|---|---|---|---|
| RHEL 8(8.10 · ELS 8.10) | kernel · kernel-core 4.18.0-553.190.1.el8_10 · RHSA-2026:103817(2026-11-26 · Critical) · kernel-rt 는 들지 않았다 | 0 / 고친 판 아래는 취약(2) | access.redhat.com/errata |
| RHEL 8 kernel-rt · EUS 8.6 · 8.8 · RHEL 9 · 10 · 6 · 7 | 없음 — 11-22 뒤의 커널 공지 20건에 이 CVE 가 없다. RHEL 10 의 최신은 RHSA-2026:103494(0:6.12.0-264.21.1.el10_3 · 2026-11-25 · CVE 7개 · 이 CVE 없음 — 0.1.0 표가 최신으로 적은 102253 의 다음 공지이고 1차에 보지 못했다) · RHEL 9 의 최신은 RHSA-2026:102590 그대로 | 확인 필요(6) | access.redhat.com 보안 데이터 API |
| AlmaLinux · Rocky · Oracle(RHCK · UEK) | 없음 — RHSA-2026:103817 을 다시 지은 ALSA · RLSA · ELSA 가 아직 없다 · Rocky 의 새 RLSA-2026:103494(Rocky 10)에도 이 CVE 없음 | 확인 필요(6) | errata.almalinux.org · apollo.build.resf.org · yum.oracle.com |
| CentOS Stream 9 | 고친 빌드 kernel-5.14.0-769.el9(Stream koji · 11-26 14:04 KST 완료 · 변경 기록의 '{CVE-2026-99362}' · MR !9248 병합) — 미러 BaseOS 는 5.14.0-765.el9 까지라 아직 받을 수 없다 · 공지는 내지 않는다 | 확인 필요(6) — 이번엔 줄 없음(*다음 차수 후보*) | gitlab.com/redhat · kojihub.stream.centos.org · mirror.stream.centos.org |
| Amazon Linux 2 · 2023 | 없음 — ALAS 0건 · CVE 페이지 404 · updateinfo 에 없음. 지금 판: AL2 core 0:4.14.355-287.769.amzn2 · kernel-5.4 0:5.4.302-229.517.amzn2 · 5.10 0:5.10.273-275.1133.amzn2 · 5.15 0:5.15.224-160.263.amzn2(ALAS2KERNEL-5.15-2026-121) · AL2023 kernel 1:6.1.190-237.442.amzn2023 · kernel6.12 1:6.12.115-140.210.amzn2023 · kernel6.18 1:6.18.62-127.179.amzn2023. **백포트 근거(2차에 잼)** — AL2023 updateinfo 에 같은 상류 판에서 release 만 올려 CVE 를 고친 공지가 셋이다(kernel6.18 6.18.56-125.164 → 126.188 · ALAS2023-2026-3390 · kernel 6.1.189-236.399 → 236.400 · ALAS2023-2026-3365 · kernel 6.1.190-237.431 → 237.442 · ALAS2023-2026-3455) — Amazon 은 상류 안정 판을 따라 올리기도 하고 같은 판 안에서 고치기도 한다 | 확인 필요(6) | explore.alas.aws.amazon.com · cdn.amazonlinux.com 의 repodata |
| SUSE SLES 15 SP6-LTSS · SP7 · SLE Micro · Leap 15.6 | 없음 — 1차와 같다(CVE 페이지가 1차 사본과 바이트까지 같다 · VEX 는 2026-11-23 뒤 고쳐지지 않았다 · SUSE-SU 0건). **백포트 근거** — 지난 커널 CVE-2026-31431 의 고친 판이 고정된 바탕 판에 SUSE 개정만 붙인 꼴이다(SLES 15 SP7 `kernel-default >= 6.4.0-150700.53.78.1` · SLES 16.0 `>= 6.12.0-160000.37.1` · SP6-LTSS · Leap 15.6 `>= 6.4.0-150600.23.100.1` — 1차 17:59 에 쟀고 2차 23:06 에 다시 확인) · SUSE 커널 소스의 `rpm/config.sh` 도 SLE 갈래마다 바탕 판을 6.4 · 6.12 로 고정한다 | 확인 필요(6) | suse.com/security · ftp.suse.com 의 CSAF VEX · github.com/SUSE/kernel-source |
| openSUSE Tumbleweed | 없음(SUSE 공지 · VEX 에 줄 없음) — 지금 7.3.5-1.1. SUSE 커널 소스의 stable 가지(openSUSE:Factory 대상 · 바탕 7.3)가 상류 7.3.2 패치로 고침을 싣는다 | 확인 필요(6)(*다음 차수 후보*) | github.com/SUSE/kernel-source · download.opensuse.org |
| Ubuntu 24.04 HWE 6.14 · 6.17 | 없음 — Ubuntu CVE 페이지 `ignored` 'end of life, was needs-triage' · 6.17 의 마지막 Security 판 6.17.0-42.42(2026-08-05) · 6.14 는 6.14.0-37.37~24.04.1(2025-12-10) | 취약(2) | ubuntu.com/security · api.launchpad.net |

그 밖의 줄(Debian · Ubuntu 의 다른 갈래 · Fedora · Alpine)은 0.1.0 표와 같다 — 2차에 다시 받아 판정에 닿는 것이 바뀌지 않았다
(Ubuntu CVE 기록의 갱신 시각은 11-25 그대로 · 26.04 · 26.10 의 작업 중 판 7.0.0-45.45 · 7.3.0-12.13 은 Launchpad 에 아직 없다 ·
Debian 의 새 DSA · DLA 없음).

### 1차 기록 바로잡기

0.1.0 은 SUSE 를 *지난 보안 갱신 이력을 재지 못해 백포트로 본다* 고 적었다 — 틀린 줄이다. 1차 조사가 이미 지난 커널 CVE-2026-31431
의 고친 판(위 표)으로 SUSE 가 백포트한다는 것을 쟀다. Amazon 은 1차에 재지 않았고 2차에 쟀다(위 표). 0.1.0 절의 그 세 줄(*판정* ·
*배포판마다 견주는 판* · *다음 차수 후보*)은 그 자리에서 `(2차에서 바로잡음 — …)` 꼴로 고쳤다. 두 배포판의 판정은 그대로 확인
필요(6)다 — 고친 패키지 공지가 없다.

### 게이트

| 게이트 | 무엇 | 결과 | 근거 |
|---|---|---|---|
| G1 | 청정 환경 무해성 | 판정 0 · 파괴 동작 0 · 이 룰의 알림 0(`cargo xtask g1` 2026-11-26 23:19 — 룰 23개 · 스냅샷 29개 · 짝 357) | 0.1.0 과 같다 — 청정 코퍼스의 리눅스 스냅샷에 커널 패키지 · NFS 서버 패키지가 든 것이 없어 판정 갈래는 하네스가 잰다 |
| G9 | 룰의 검체 오탐(YARA) | 해당 없음 | 이 룰에는 YARA 규칙이 없다(`rules/` 없음 · `subjects: [package]`) |
| 하네스 | `testbed/harness/linux/nfs2root-verify.sh` | 38/38(2026-11-26 23:45 · 반증 검토 고침 뒤 · 개발 빌드 1.26.0 · 이 PC 의 docker) — 0.1.0 의 26칸 + 아래 새 칸 12 | 경우마다 패키지 기록을 세운 컨테이너 |

| 새 칸 | 기계 | 기대 |
|---|---|---|
| D11 | stretch 꼴 4.9.320-3 + `nfs-kernel-server` | 2 |
| U3 | Ubuntu 24.04 HWE 6.17 — `linux-image-6.17.0-42-generic` 6.17.0-42.42+1 + `nfs-kernel-server` | 2 |
| U4 | Ubuntu 24.04 HWE 6.14 — `linux-image-6.14.0-37-generic` 6.14.0-37.37~24.04.1 + `nfs-kernel-server` | 2 |
| U5 | Ubuntu 24.04 HWE 7.0 — 7.0.0-44.44~24.04.1 + `nfs-kernel-server` | 6 |
| U6 | 25.10 꼴 6.17.0-41.41 + `nfs-kernel-server` | 6 |
| U7 | HWE 6.17 의 6.17.0-42.42+1 과 HWE 7.0 의 7.0.0-44.44~24.04.1 이 함께 | 6 |
| R3 | RHEL 8.10 — Red Hat 의 `kernel-core` 4.18.0-553.189.1.el8_10 + `nfs-utils` | 2 |
| R4 | RHEL 8.10 — Red Hat 의 `kernel-core` 4.18.0-553.190.1.el8_10 + `nfs-utils` | 0 |
| R5 | R4 와 같은 판 · 공급사 AlmaLinux | 6 |
| R6 | RHEL 8.10 — Red Hat 의 `kernel-rt-core` 4.18.0-553.84.1.rt7.425.el8_10 | 6 |
| R7 | RHEL 9 — Red Hat 의 `kernel-core` 5.14.0-741.27.1.el9_9 | 6 |
| R8 | RHEL 8.10 — Red Hat 의 553.189.1 과 553.190.1 이 함께 | 6(다시 시작 확인) |

### 다음 차수 후보

| 범위 | 까닭 | 필요한 것 |
|---|---|---|
| 실행 중인 커널 판 · nfsd 적재 · 켠 NFS 판(`/proc/fs/nfsd/versions`) · 2049 수신 | 엔진(1.26.0)이 룰에 주지 않는다 — 1 · 2차는 룰만으로(카드) | 엔진 몫 · 평소 경로 |
| Ubuntu USN · RHEL 9 · 10 의 RHSA · ALSA · RLSA · ELSA · ALAS · SUSE-SU · Debian 6.1 의 DSA · DLA | 2026-11-26 22:52 ~ 23:07 KST 에 공지가 없다(RHEL 8 의 RHSA-2026:103817 만 나왔다 — 이 차수가 더했다) | 공지가 나오면 그 배포판의 고친 판 줄 · 하네스 칸 |
| AlmaLinux · Rocky · Oracle 8 의 RHSA-2026:103817 다시 짓기 | 같은 판 문자열(4.18.0-553.190.1.el8_10)로 곧 나올 것으로 본다(추론) — 23:04 ~ 23:05 에 셋 다 없었다 · 이 룰은 공급사로 갈라 지금 6 | 그 배포판의 공지 · 그 rpm 의 공급사 문자열 · 하네스 칸 |
| RHEL 8 kernel-rt · EUS 8.6 · 8.8 | RHSA-2026:103817 에 들지 않았다 — 지금 6 | 그 스트림의 RHSA |
| CentOS Stream 9 의 고친 판 5.14.0-769.el9 | Stream koji 에 지어졌지만 미러에 아직 없다(765.el9 까지 · 22:56) — 깔 수 있는 기계가 없어 이번엔 줄을 두지 않았다 · 지금 6 | 미러에 오른 뒤 그 판 줄(공급사 · 판 꼴) · 하네스 칸 |
| openSUSE Tumbleweed | 상류 7.3.y 를 따르는 듯하다(추론 — SUSE 커널 소스의 stable 가지가 openSUSE:Factory 를 대상으로 상류 7.3.2 패치로 고침을 싣는다 · SUSE 문서로 확인하지 않았다) — 이 룰은 개정 꼴로 Tumbleweed 와 SLES 를 가르지 않아 지금 6 | Tumbleweed 가 그 가지에서 지어진다는 SUSE 쪽 근거 · Tumbleweed 를 가르는 판 꼴 |
| SUSE SLES 16 · Leap 16 · SL Micro 6.2 의 Not affected | SUSE 가 까닭을 적지 않았다(VEX 에 justification 칸 없음) · SL-16.0 · 16.1 의 커널 소스에서 고침 패치(이름 preflight · 커밋 35ff1a7a7e38)를 찾지 못했다(23:02 — 이름이 다른 패치일 가능성은 지우지 못한다) — 지금은 다른 SUSE 커널과 같이 6 | SUSE 의 까닭 · 그 커널 판을 가리는 줄 |
| Fedora 의 고친 판 | Bodhi 를 이번에도 받지 못했다(22:57 · 봇 확인) — Fedora 는 상류 판 기준으로만 본다 | Bodhi 의 이 CVE 갱신 |
| 판 번호로는 고친 판 이상인 Amazon 커널(`kernel6.18` 6.18.62 등) | Amazon 은 같은 상류 판 안에서 release 만 올려 고치기도 한다(2차에 잼 — 위 표) — 판 번호만으로 양호라 하지 못한다 · 이 CVE 를 적은 공지가 없다 — 지금 6 | 공급사 공지 |
| Debian ELTS stretch 의 백포트 커널 | ELTS stretch-lts 에 linux-6.1 6.1.190-1~deb9u1(`linux-image-6.1.0-0.deb9.54-amd64`) · linux-5.10 5.10.262-1~deb9u1 · linux-4.19 4.19.316-1~deb9u1 이 있다 — ELTS 의 CVE 표에 그 줄이 없다(공급사가 상태를 적지 않았다). 이 룰은 Debian 꼴로 보아 6.1 은 6, 5.10 · 4.19 는 지원이 끝난 갈래의 줄로 2 다(룰을 읽어 — 하네스 칸 없음) | ELTS 의 그 소스 상태 · 하네스 칸 |
| Ubuntu 25.04 · 25.10 의 6.14 · 6.17 | 지원이 끝났지만(25.04 2026-01-15 · 25.10 2026-07-09) Ubuntu CVE 페이지에 그 릴리스 줄이 없다 — 고치지 않는다고 밝힌 판이 아니라 지금 6 | 공급사의 표시 · 지원이 끝난 릴리스를 2 로 볼지의 결정 |
| 꼬리 없는 Ubuntu 24.04 의 OEM · nvidia · 일부 클라우드 6.14 · 6.17(`6.17.0-1033.33` 꼴) | OEM · nvidia-6.17 은 Ubuntu 가 같은 까닭(end of life)으로 `ignored` 로 적었지만 판에 24.04 꼬리가 없어 판 문자열로 가르지 않았다 · nvidia-6.14 · vmware-6.17 은 CVE 페이지에 줄이 없다 — 지금 6 | 그 갈래를 가리는 판 꼴 |
| Kali · Raspberry Pi OS · Freexian ELTS 의 bullseye · buster · 직접 지은 deb 의 커널 판 꼴 | 판 꼴을 재지 않았다 | 그 배포판의 패키지 이름 · 판 꼴 |
| RHEL 8 의 옛 부 판 커널(`.el8` · `.el8_9` 등 — EUS 8.6 · 8.8 빼고)이 고친 8.10 커널과 함께 | rhel_other 가 잡아 6 은 맞지만 까닭 줄이 '고친 커널을 아직 내지 않았습니다' 다 — 실제 할 일은 다시 시작 확인(2차 반증 검토) | 부 판을 RHEL 8 쪽으로 옮길지의 결정 |
| RHEL 8 BDB rpmdb 위의 공급사 칸 · Ubuntu HWE 의 다른 판 꼴(armhf · ppc64el 의 `6.17.0-42.42` · `44.44` · 클라우드 `6.17.0-1020.20~24.04.1+1` · riscv `6.14.0-37.37.1~24.04.1`) | 판 정규식은 읽어 확인했다 — 하네스 칸은 AlmaLinux 9 의 sqlite rpmdb · U3 · U4 의 두 꼴뿐이다 | ubi8 이미지의 칸 · U 칸 |
| Arch Linux | 엔진이 pacman 의 패키지 기록을 읽지 않는다 · 추적기에 이 CVE 가 없다(404 · 2026-11-26 17:55 KST) | 엔진 몫 |
| 이름을 모르는 커널 패키지(직접 지은 커널 등) | 커널 패키지로 읽지 않는다 — 아는 이름의 커널이 하나도 없으면 확인 필요(6), 아는 이름의 고친 커널과 함께면 0 | 그 제품의 패키지 이름 · 판 꼴 |

## 0.1.0 — 1차 (2026-11-26)

긴급 경로의 1차다(코어 그대로 · `docs/긴급-대응.md`). 범위는 *1차 범위* 의 취약점 줄 가운데 패키지 기록 — **깔린 커널
패키지의 판** 과 **NFS 서버 패키지가 있는가** 둘만 본다(1차 카드). 실행 중인 커널 · nfsd 적재 · 켠 NFS 판 · 2049 수신은
엔진 몫이라 다음 차수다(평소 경로).

### 판정

| 무엇 | 결과 |
|---|---|
| NFS 서버 패키지가 없다 | 0 — nfsd 를 띄울 수 없다(1차 카드) |
| 깔린 커널 패키지가 모두 영향 판이고 고친 판이 없다 — Debian 의 고친 판이 있는 갈래(6.12 · 7.x)와 고친 판 없이 지원이 끝난 bullseye 5.10 · buster 4.19 · stretch 4.9 · 상류 판을 따르는 Fedora · Alpine | 취약(2) |
| 영향 판과 고친 판이 함께 깔렸다 | 확인 필요(6) — 지금 어느 커널로 도는지 이 룰은 모른다 |
| 배포판이 고친 판을 아직 내지 않은 백포트 커널(Ubuntu · RHEL 계열 · Debian 12 의 기본 6.1) | 확인 필요(6) |
| Amazon · SUSE 커널 — 지난 보안 갱신 이력을 재지 못해 백포트로 본다(2차에서 바로잡음 — SUSE 는 1차 조사가 이미 지난 커널 CVE-2026-31431 의 고친 판으로 백포트를 쟀다 · Amazon 은 2차에 AL2023 공지로 쟀다 · 둘 다 같은 상류 판에 개정만 올려 고친다 · 판정은 그대로) | 확인 필요(6) — 모르면 6 |
| Proxmox 커널(dpkg `proxmox-kernel-*` · `pve-kernel-*`) · Fedora rawhide 병합 창 빌드(revision `0.rc0.*.fc*`) | 확인 필요(6) |
| NFS 서버 패키지는 있는데 아는 이름의 커널 패키지를 찾지 못했다(커널 없는 컨테이너 · 이름을 모르는 커널만 깔림) | 확인 필요(6) |
| 깔린 아는 이름의 커널이 모두 고친 판 · Ubuntu · Fedora · Alpine 의 3.16 아래(이름을 모르는 커널이 함께 깔려도) | 0 |

- **실행 중인 커널은 보지 않는다** — 엔진(1.26.0)이 실행 중인 커널 판을 룰에 주지 않는다. 고친 커널을 깔고 다시 시작하지
  않은 기계는 커널이 둘 깔려 확인 필요(6)로 나오고, 그 까닭 줄이 확인하는 법과 다시 시작을 알린다.
- **판으로만 판정한다** — nfsd 를 실었는지 · NFSv4.1 · 4.2 를 켰는지 · 2049 를 듣는지는 판정에 넣지 않는다. 끄는 법은
  위협별 안내의 *꼭 할 일* 이다.
- **배포판마다 견주는 판이 다르다** — Debian 은 추적기의 고친 판과, Fedora · Alpine 은 상류의 고친 판과 견준다. 같은 상류 판에
  개정만 올려 고치는 배포판(Ubuntu · RHEL 계열)과 지난 보안 갱신 이력을 재지 못해 백포트로 보는 배포판(Amazon · SUSE —
  모르면 6 · 2차에서 바로잡음 — SUSE 는 1차에 이미 쟀고 Amazon 은 2차에 쟀다 · 둘 다 같은 상류 판에 개정만 올려 고친다)은
  상류 판 번호로 가리지 못해, 고친 패키지 공지가 나올 때까지
  확인 필요(6)다 — 공지가 나오면 다음 차수에서 그 배포판 줄을 더해 0 으로 가린다.

### 영향 판 · 고친 판 (1차 출처 · 2026-11-26 17:55 ~ 18:10 KST 확인)

| 상류 갈래 | 고친 판 | 고침 커밋 |
|---|---|---|
| mainline | 7.4-rc1 | 35ff1a7a7e38 |
| stable 7.3 | 7.3.2 | ed98b0c57e5e |
| longterm 6.18 | 6.18.61 | 37fc2ec21163 |
| longterm 6.12 | 6.12.117 | 1a5a227bca6a |
| longterm 6.6 | 6.6.163 | cd303eb29cf3 |
| longterm 6.1 | 6.1.193 | fa85acf074f0 |
| longterm 5.15 | 5.15.226 | 6a26c5473bb1 |
| longterm 5.10 | 5.10.275 | aff12e327620 |
| 7.2 · 그 밖의 3.16 이후 갈래(5.4 · 4.19 등) | 없음 — 고친 판 없이 지원이 끝났다(7.2 의 마지막 판 7.2.15) | — |
| 3.16 아래 | 영향 없음 | — |

출처: CVE 기록(kernel.org CVE 팀 · CVE Services `cveawg.mitre.org/api/cve/CVE-2026-99362` · 2026-11-19 공개 · 11-23 갱신) ·
상류 커밋(GitHub 의 torvalds/linux · gregkh/linux 거울 — git.kernel.org 는 봇 확인에 막혀 받지 못했다) · kernel.org
releases.json · OpenSec 분석(2026-11-25 — 고친 판 넷만 적고, 고침 커밋으로 든 두 해시는 mainline 의 조상이 아니다 · mainline 의
고침은 35ff1a7a7e38). CVSS 3.1 9.8(CNA). CISA KEV 에 없다(catalog 2026.11.25) · 실제 공격을 알린 1차 보고를 찾지 못했다.

| 배포판 · 공급사 | 고친 패키지 · 공지 | 이 룰 | 출처 |
|---|---|---|---|
| Debian 13 trixie · forky · sid | trixie 6.12.117-1(본 저장소 — 이 CVE 를 적은 DSA 는 없다 · DSA-6628-1 · DSA-6652-1 에 없음) · sid 7.3.3-1 | 0 / 고친 판 아래는 취약(2) | security-tracker.debian.org |
| Debian 12 bookworm — linux-6.12 | 6.12.117-1~deb12u1 · DLA-4927-1 | 0 / 고친 판 아래는 취약(2) | security-tracker.debian.org |
| Debian 12 bookworm — 기본 linux(6.1) | 없음(6.1.192-2 vulnerable) | 확인 필요(6) | security-tracker.debian.org |
| Debian 11 bullseye(5.10) · 10 buster(4.19) · 9 stretch(4.9) | 없음 — Freexian ELTS 추적기 '(unfixed) end-of-life'(bullseye 5.10.272-1 vulnerable) · Debian 보안 추적기의 CVE 표에는 bullseye 줄이 없다 | 취약(2) | deb.freexian.com 의 ELTS 추적기 |
| Ubuntu 16.04 · 18.04 · 20.04 · 22.04 · 24.04 · 26.04 · 26.10 | 없음 — USN 없음 · Vulnerable | 확인 필요(6) | ubuntu.com/security |
| Ubuntu 14.04 trusty | Not affected | 0 | ubuntu.com/security |
| RHEL 6 ~ 10 · AlmaLinux · Rocky · Oracle(RHCK · UEK7 · UEK8) · CentOS Stream 9 · 10 | 없음 — Red Hat VEX known_affected · 최신 커널 RHSA-2026:102590 · 102253 · 102218(같은 번호의 ALSA · RLSA)에 이 CVE 없음 · Oracle 은 ELSA-2026-102218(OL8) · ELSA-2026-100662(OL9) · ELSA-2026-98608(OL10) · UEK ELSA-2026-500643 · 500644 에 이 CVE 없음(yum.oracle.com updateinfo · 2026-11-26 18:03) · CentOS Stream MR !9248 · !4132 병합 전 | 확인 필요(6) | access.redhat.com · errata.almalinux.org · errata.rockylinux.org · yum.oracle.com · gitlab.com/redhat |
| Amazon Linux 2 · 2023 | 없음 — ALAS 0건 · CVE 페이지 404 | 확인 필요(6) | alas.aws.amazon.com |
| SUSE SLES 15 SP6-LTSS · SP7 · SLE Micro 5.4 ~ 6.1 · Leap 15.6 · SLES 15 SP6 일반판(SUSE 지원 종료 칸) · Tumbleweed | 없음 — Affected · 전체 Pending · SUSE-SU 없음(Tumbleweed 는 SUSE 페이지에 줄이 없다) | 확인 필요(6) | suse.com/security |
| Fedora 43 · 44 · 45 | 받지 못함(Bodhi 봇 차단) — 상류 판 그대로(7.3.5-100.fc43 · 7.3.5-200.fc44 · 7.3.4-300.fc45) | 상류 판 기준 0 | dl.fedoraproject.org |
| Alpine 3.21 ~ edge | 추적기 상태 없음(커널 secfixes 를 추적하지 않는다) — 상류 판 그대로(3.22 6.12.119-r0 · 3.24 6.18.65-r0 · edge 7.3.6-r0) | 상류 판 기준 0 | security.alpinelinux.org · gitlab.alpinelinux.org |

### 게이트

| 게이트 | 무엇 | 결과 | 근거 |
|---|---|---|---|
| G1 | 청정 환경 무해성 | 리눅스 스냅샷 19 · 판정 0 · 파괴 동작 0 · 알림 0(`cargo xtask g1` 2026-11-26 18:27 — 룰 23개 · 스냅샷 29개 · 짝 357) | 청정 코퍼스의 리눅스 스냅샷 19개에 커널 패키지 · NFS 서버 패키지가 든 것이 없어 이 룰의 판정 갈래(커널 판)는 G1 로 재지 못한다 — 판정 갈래는 하네스가 잰다 |
| G9 | 룰의 검체 오탐(YARA) | 해당 없음 | 이 룰에는 YARA 규칙이 없다(`rules/` 없음 · `subjects: [package]`) |
| 하네스 | `testbed/harness/linux/nfs2root-verify.sh` | 26/26(2026-11-26 18:54 · 개발 빌드 1.26.0 · 이 PC 의 docker) — 아래 표의 25칸 + 준비 칸 P1(D1 에 깐 커널이 6.12.117-1 이상인가) | 경우마다 패키지 기록을 세운 컨테이너 · D1 만 저장소의 패키지를 실제로 깐다 |

| 칸 | 기계 | 기대 |
|---|---|---|
| D1 | Debian 13 — 저장소의 `nfs-kernel-server` 와 `linux-image-amd64` 를 실제로 깐다(지금 trixie-security 6.12.118) | 0 |
| D2 | Debian 13 — 커널 기록 한 줄이 6.12.116-1 + `nfs-kernel-server` | 2 |
| D3 | Debian 13 — 6.12.116-1 과 6.12.118-1 이 함께 | 6(다시 시작 확인) |
| D4 | Debian 12 — 6.1.192-2 + `nfs-kernel-server` | 6(Debian 고친 판 없음) |
| D5 | Debian 12 — linux-6.12 의 6.12.117-1~deb12u1 만 + `nfs-kernel-server` | 0 |
| D6 | Debian 13 — 취약 판 커널 기록 · `nfs-kernel-server` 없음 | 0 |
| D7 | `nfs-kernel-server` 는 있고 커널 패키지 없음(바탕 컨테이너) | 6 |
| D8 | bullseye 꼴 5.10.262-1 + `nfs-kernel-server` | 2 |
| D9 | Proxmox 커널 + 고친 Debian 커널 + `nfs-kernel-server` | 6 |
| D10 | buster 꼴 4.19 + `nfs-kernel-server` | 2 |
| U1 | Ubuntu 24.04 — 6.8.0-151.151 + `nfs-kernel-server` | 6 |
| U2 | Ubuntu 꼴 3.13.0-170.220(영향 밖) + `nfs-kernel-server` | 0 |
| F1 | Fedora — `kernel-core` 7.3.4-300.fc45 + `nfs-utils` | 0 |
| F2 | Fedora — `kernel-core` 7.2.15-200.fc43 + `nfs-utils` | 2 |
| F3 | Fedora — 7.3.1 과 7.3.4 의 fc45 가 함께 | 6 |
| F4 | Fedora rawhide 병합 창 빌드(revision `0.rc0.*.fc*`) + `nfs-utils` | 6 |
| F5 | Fedora — `kernel-16k-core` 영향 판 + 고친 `kernel-core` + `nfs-utils` | 6 |
| R1 | AlmaLinux 9 — `kernel-core` 5.14.0-741.27.1.el9_9 + `nfs-utils` | 6 |
| R2 | AlmaLinux 9 — 같은 커널 · `nfs-utils` 없음 | 0 |
| A1 | Alpine 3.22 — `linux-lts` 6.12.119-r0 + `nfs-utils` | 0 |
| A2 | Alpine 3.22 — `linux-lts` 6.12.116-r0 + `nfs-utils` | 2 |
| N1 | 패키지 DB 자리(dpkg · rpm · apk)가 모두 없다 | 0 + *점검 대상이 이 기계에 없습니다* 안내 |
| S1 | 화면 — 2 칸의 감지 줄에 CVE 번호와 고친 판 문구 | 있음 |
| S2 | 결과 파일 — 6 칸의 확인 필요 까닭(다시 시작 · 배포판 공지 · 커널 패키지 없음 셋) | 있음 |
| S3 | 화면 — 대상이 있는 0 칸에 *점검 대상이 이 기계에 없습니다* 안내 | 없음 |

### 다음 차수 후보

| 범위 | 까닭 | 필요한 것 |
|---|---|---|
| 실행 중인 커널 판 · nfsd 적재 · 켠 NFS 판(`/proc/fs/nfsd/versions`) · 2049 수신 | 엔진(1.26.0)이 룰에 주지 않는다 — 1차는 룰만으로(카드) | 엔진 몫 · 평소 경로 |
| Ubuntu USN · RHSA(ALSA · RLSA · ELSA) · ALAS · SUSE-SU · Debian 6.1 의 DSA · DLA | 2026-11-26 17:55 ~ 18:05 KST 에 공지가 없다(받아 보니 0건 — Fedora Bodhi 만 받지 못함 · 위 표) | 공지가 나오면 그 배포판의 고친 판 줄 · 하네스 칸 |
| SUSE SLES 16 · Leap 16 · SL Micro 6.2 의 Not affected | SUSE 가 까닭을 적지 않았다 — 지금은 다른 SUSE 커널과 같이 확인 필요(6) | SUSE 의 까닭 · 그 커널 판을 가리는 줄 |
| Fedora 의 고친 판 | Bodhi 를 받지 못했다(2026-11-26 17:56 KST · 봇 차단) — Fedora 는 상류 판 기준으로만 본다 | Bodhi 의 이 CVE 갱신 |
| 판 번호로는 고친 판 이상인 Amazon 커널(`kernel6.18` 6.18.62 등) | 지난 보안 갱신 이력을 재지 못해 백포트로 본다(모르면 6) · 공급사가 이 CVE 를 적은 공지가 없다 — 지금은 확인 필요(6) | 공급사 공지 |
| Amazon · SUSE(Tumbleweed 포함) 커널의 지난 보안 갱신 이력 | 재지 않음(2026-11-26) — 지금은 백포트로 보고 확인 필요(6)(2차에서 바로잡음 — SUSE 는 1차 조사가 이미 CVE-2026-31431 의 고친 판으로 쟀다 · Amazon 은 2차에 쟀다 · Tumbleweed 는 0.2.0 의 *다음 차수 후보*) | 지난 커널 공지와 그 판 번호 |
| Ubuntu 24.04 HWE 6.14 · 6.17 | Ubuntu 가 'Ignored end of life' 로 적었다 — 지금은 6 · 정책상 2 후보 | 지원이 끝난 HWE 를 2 로 볼지의 결정 |
| Kali · Raspberry Pi OS · Freexian ELTS · 직접 지은 deb 의 커널 판 꼴 | 판 꼴을 재지 않았다 | 그 배포판의 패키지 이름 · 판 꼴 |
| Arch Linux | 엔진이 pacman 의 패키지 기록을 읽지 않는다 · 추적기에 이 CVE 가 없다(404 · 2026-11-26 17:55 KST) | 엔진 몫 |
| 이름을 모르는 커널 패키지(직접 지은 커널 등) | 커널 패키지로 읽지 않는다 — 아는 이름의 커널이 하나도 없으면 확인 필요(6), 아는 이름의 고친 커널과 함께면 0 | 그 제품의 패키지 이름 · 판 꼴 |
