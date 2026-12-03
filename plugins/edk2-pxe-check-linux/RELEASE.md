# edk2-pxe-check-linux — 릴리스 기록

**버전 0.3.0** · 대상: EDK II PXE 네트워크 부팅 드라이버의 원격 코드 실행(CVE-2026-97631) — 리눅스 서버 자신의 펌웨어
(BIOS · UEFI)와 가상 머신 펌웨어(OVMF) 패키지 · **점검**(바꾸지 않는다) · 코어 1.31.0 이상

## 0 을 내는 갈래

**0 은 서버 펌웨어가 Supermicro 표의 보드이고 고친 판 이상일 때만 나온다**(0.3.0) — 그 밖의 펌웨어 · 펌웨어를 읽지 못한
기계는 아래 패키지 갈래와 상관없이 확인 필요(6)다. 아래 패키지 갈래는 그 펌웨어 위에서의 0 이다.

| 갈래 | 근거 | 하네스 칸 |
|---|---|---|
| 서버 펌웨어 — 보드 공급사 `Supermicro` 이고 보드 이름이 공지 표의 고친 판이 하나인 보드이며 BIOS 판(숫자.숫자 + 소문자 하나)이 그 판 이상 | Supermicro 보안 공지 *"PXE Network Boot Buffer Overflow in EDK II Vulnerability, October 2026"*(2026-12-03 받은 표 282행 — 아래 0.3.0) | `f02-smc-fixed` · `f03-smc-later` · `f05-smc-tail-fixed` · B · R 의 0 칸(바탕 펌웨어 X12DPi-NT6 · 2.7) |
| RHEL 8 의 `edk2-ovmf` · `edk2-aarch64` 가 20220126gitbb1bba3d77-13.el8_10.12 이상 · AlmaLinux · Rocky 8 이 같은 판 이상 | RHSA-2026:105069(2026-11-30 · RHEL 8 · ELS 8.10) · 실측(AlmaLinux 8.10 · Rocky 8.10 저장소의 같은 판 · 공급사 `AlmaLinux` · `Rocky`) | `r22-rhel8-fixed` · `r25-alma8-fixed` |
| Oracle Linux 8 이 20220126gitbb1bba3d77-13.el8_10.12 이상 · 9 가 20241117-9.0.1.el9_9.2 이상 · 10 이 20260221-7.0.1.el10_3.2 이상(10.2 줄은 20251114-5.0.1.el10_2.3 이상) | ELSA-2026-105069(2026-12-01) · ELSA-2026-100717(11-19) · ELSA-2026-100687(11-23) · ELSA-2026-96240(11-09) | `r27-ol8-fixed` · `r31-ol9-fixed` · `r35-ol10-fixed` · `r36-ol10-2-fixed` |
| Oracle KVM 저장소의 자체 판 — 8 이 1:20261104-1.el8 이상 · 9 가 30:20261104-1.el9 이상 | ELSA-2026-500676 · 500677(2026-11-25) | `r29-ol8-kvm-fixed` · `r33-ol9-kvm-fixed` |
| RHEL 9 의 `edk2-ovmf` · `edk2-aarch64` 가 20241117-9.el9_9.2 이상 | RHSA-2026:100717(2026-11-19 · RHEL 9 · CVE-2026-97631) | `r02-rhel9-fixed` |
| RHEL 10 이 20260221-7.el10_3.2 이상 · RHEL 10.2 EUS(`el10_2`)가 20251114-5.el10_2.3 이상 | RHSA-2026:100687(2026-11-19 · RHEL 10) · RHSA-2026:96240(2026-11-09 · 10.2 EUS) | `r06-rhel10-fixed` · `r08-rhel10-2-fixed` |
| AlmaLinux · Rocky 가 같은 버전 이상(AlmaLinux 10 은 끝에 `.alma.1`) | ALSA-2026:100717 · ALSA-2026:100687(같은 판 — 10 은 `20260221-7.el10_3.2.alma.1`) · 실측(Rocky 9.9 · AlmaLinux 9.9 저장소의 20241117-9.el9_9.2) | `b03-alma10-ovmf` |
| Amazon Linux 2 가 20240813-315.amzn2 이상 | ALAS2-2026-4047(2026-10-30 · Fixed) | `r15-al2-fixed` |
| Amazon Linux 2023 의 `edk2-ovmf` | ALAS 의 CVE-2026-97631 페이지 — Amazon Linux 2023 *Not Affected* | `r17-al2023` |
| OVMF 패키지가 없다 | 공지의 영향 제품(가상 머신 펌웨어 패키지)이 없다 — 서버 펌웨어는 위 첫 줄이 본다 | `b04-debian12-none` |

## 이 룰이 보지 않는 것

- **네트워크 부팅이 켜졌는가** — 판정은 펌웨어 판으로만 한다. 근거 줄에 부팅 항목의 네트워크 부팅 유무(`no` 만 *없다*)가 보인다
- **Supermicro 밖 제조사의 고친 판** — 1차 출처의 표가 없어 판으로 가르지 않는다(확인 필요). BMC(IPMI · Redfish) · 네트워크
  카드의 옵션 ROM 의 판은 운영체제 밖이라 엔진이 읽지 않는다
- 패키지 밖 OVMF 파일(직접 빌드 · 하이퍼바이저 제품이 함께 싣는 펌웨어 · 컨테이너 안) · Alpine 의 `ovmf`
- 떠 있는 가상 머신이 옛 펌웨어를 실었는가(패키지를 올린 뒤 가상 머신을 다시 켜야 새 펌웨어를 싣는다)
- Windows(Hyper-V 2세대 가상 머신 펌웨어 · 서버 펌웨어)

## 린트 경고

| 자리 | 까닭 |
|---|---|
| `detect[18].where` | `fw`(펌웨어를 읽었는가)의 조건이 `vendor exists` 하나뿐이다 — 관찰 대상 `firmware` 는 리눅스에서 많아야 한 건(DMI 가 없으면 0건)이라 증거 그룹이 갈리지 않는다(부모가 둘 넘게 매치될 때만 갈린다) · 점검 전용이라 치료 계획이 없다. NFS2ROOT 점검 룰의 `run`(지금 도는 커널)과 같은 까닭이다 |

## 0.3.0 — 3차 (2026-12-03)

서버 자신의 펌웨어를 판정에 더했다(코어 1.31.0 의 관찰 대상 `firmware` — 이 기계의 DMI 와 UEFI 부팅 항목). 펌웨어는 1차 출처의
제조사 고친 판 표가 있는 곳만 0 · 2 로 가르고, 나머지는 펌웨어 정보를 보이며 확인 필요로 낸다 — 가상 머신 안의 EDK II
(OVMF)는 판으로 가르지 않고 호스트 점검을 안내한다(범위 카드 2026-12-03 13:3x). 차수를 받은 때 2026-12-03 13:25 KST(지원 이슈 #212).

### 판정 — 바뀐 줄

| 무엇 | 0.2.0 | 0.3.0 | 하네스 칸 |
|---|---|---|---|
| Supermicro 보드(보드 공급사 `Supermicro`)의 BIOS 가 공지 표의 그 보드의 고친 판 아래 | 0(보지 않음) | 취약(2) | `f01` · `f04` · `f06` ~ `f09` · `f11` · `f19` |
| Supermicro 표의 보드가 고친 판 이상(판 꼴 `숫자.숫자` + 소문자 하나) | 0 | 0(OVMF 패키지도 0 일 때) | `f02` · `f03` · `f05` · B · R 의 0 칸 모두(바탕 펌웨어) |
| Supermicro 표에서 고친 BIOS 를 요청해 받는(By request) 보드 | 0 | 확인 필요(6) | `f10` |
| 고친 판이 CPU 에 따라 갈리는 셋(H12DSG-O-CPU · H12DSG-Q-CPU6 · H12SSG-ANP6 — `3.7 (Milan)/3.8 (Rome)`)과 판 꼴이 다른 X12DPG-U6(`v 2.4.a`)의 그 사이 판 | 0 | 확인 필요(6) — 아래 판 미만만 취약 | `f12` · `f13` |
| 표에 없는 Supermicro 보드 · 판 꼴이 다른 BIOS(대문자 꼬리 등) · 고친 판 표가 없는 제조사 | 0 | 확인 필요(6) | `f14` · `f15` · `f16` |
| 하이퍼바이저가 준 EDK II 펌웨어(OVMF · AAVMF)로 떠 있는 가상 머신 | 0 | 확인 필요(6) — 호스트에서 점검 | `f17` |
| 펌웨어를 읽지 못함(DMI 가 없는 자리 — 컨테이너 · WSL2) | 0 | 확인 필요(6) | `f18` |

**0.2.0 의 0 갈래가 거의 모두 6 이 된다** — 0 은 Supermicro 표의 보드가 고친 판 이상이고 OVMF 패키지도 0 인 기계에서만
나온다. 확인 필요의 근거 줄에 펌웨어(공급사 · 판 · 날짜 · 보드 · 네트워크 부팅 유무)가 보인다.

### Supermicro 표 (2026-12-03 22:27 KST 받음 — 브라우저의 표 원문 · 282행)

- 공지: *"PXE Network Boot Buffer Overflow in EDK II Vulnerability, October 2026"* — 표 30개(Intel · Ampere 28 · AMD 1 · Client 1) ·
  고친 판 198행 · *By request* 84행. 날짜는 제목의 2026년 10월뿐이다.
- 고친 판 칸 — 앞머리 `v `(Intel · Ampere 표)를 떼어 견준다(`v 5.3a` → `5.3a`). 판 37가지 · 글자 꼬리가 많다(`5.3a` · `1.5c` ·
  `2.4b`). 한 판이 아닌 칸 넷은 *판정 — 바뀐 줄* 의 그 줄로 둔다.
- 보드 칸 — 묶은 이름을 펼친다(`X13SAN-H/-E/-L/-C` → `X13SAN-H` · `-E` · `-L` · `-C` · 괄호 `X14SBI-(T)F` → `X14SBI-TF` ·
  `X14SBI-F`). 펼치는 규칙으로 읽히지 않는 넷(`B2SS1/2(-H)-MTF` · `A3SPI-4C/8C-LN6PF/HLN4F` · `A3SSV-8C/16C/24C-SPLN10F` ·
  `M11SDV-4/8C(T)-LN4F`)은 손으로 펼쳤다. 공지 칸 그대로도 함께 견준다. `X12SPM Series` 는 `X12SPM-` 로 시작하는 보드다.
  펼친 이름이 두 고친 판에 걸리는 경우는 0 이다. AMD 표는 `H12 – H12DSG-O-CPU – EPYC …` 의 가운데 칸이 보드다.
- 이름 비교는 대소문자를 가리지 않는다(공지 `H11DSI` · DMI `H11DSi`).

### Supermicro 기계의 DMI 꼴 (공개 하드웨어 기록 linux-hardware.org · 2026-12-03 22:3x KST)

| 보드 | 보드 공급사 · 보드 이름 | 시스템 | BIOS 공급사 · 판 · 날짜 |
|---|---|---|---|
| H11DSi(probe 5abe8b0013 · dmidecode) | `Supermicro` · `H11DSi` | `Supermicro` · `Super Server` | `American Megatrends Inc.` · `3.0` · 07/12/2024 |
| X11SSH-F(probe 76c081cfe4 · dmidecode) | `Supermicro` · `X11SSH-F` | `Supermicro` · `SYS-5019S-ML` | `American Megatrends Inc.` · `2.5` · 11/26/2020 |
| 목록의 보드 이름(dmidecode 없음) | `X9SRH-7F/7TF` · `X9SRE/X9SRE-3F/X9SRi/X9SRi-3F`(묶은 이름 그대로) · `X11DPi-NT` · `X11DPi-NTA`(시스템 제품 `X11DPi-N(T)`) | | |

판에 앞머리 `v` 가 없다 · 보드 이름은 구체 변형과 묶은 이름 두 꼴이 다 있다 — 그래서 펼친 이름과 공지 칸 그대로를 함께 견준다.
`X11DPi-NTA` 처럼 공지 칸에 없는 변형은 표에 없는 보드(6)다 — 틀린 0 이 아니다.

### 게이트

| 게이트 | 무엇 | 결과 | 근거 |
|---|---|---|---|
| G1 | 청정 환경 무해성 | (커밋 전 검사 — PR 본문의 *잰 것*) | `cargo xtask g1` |
| G9 | 룰의 검체 오탐(YARA) | **해당 없음** | 이 룰에는 YARA 가 없다 |
| 하네스 | `testbed/harness/linux/edk2-pxe-verify.sh` | 73/73(PR 전 · 개발 빌드 1.31.0 · 2026-12-03 23:29 KST) — PR CI 가 러너에서 다시 돈다 | 칸 73 — A 2 · B 4 · R 38 · F 19 · S 10 |
| 린트 | `remedy plugin lint` | 오류 0 · 경고 1 — `fw` 의 조건이 하나뿐(그룹 폭증 경고 · firmware 는 늘 한 건 · NFS2ROOT 의 `run` 과 같다) | 코어 1.31.0 |

하네스의 펌웨어는 주입이다 — 경우마다 `dmi/id/<칸>` 파일 일곱을 적은 폴더를 컨테이너의 `/sys/class` 위에 붙인다(그 자리
`/sys/class/dmi/id` 에는 WSL2 에 없어 붙지 않는다 · 2026-12-03 실측). 패키지 칸(B · R)은 고친 Supermicro 펌웨어(X12DPi-NT6 ·
2.7)를 바탕으로 주입해 1 · 2차처럼 패키지 판정만 잰다.

### 다음 차수 후보

| 범위 | 까닭 | 필요한 것 |
|---|---|---|
| Supermicro 밖 서버 제조사의 고친 판 표 | HPE · AMD 공지를 받지 못했고 Dell · Lenovo 는 이 CVE 의 공지를 찾지 못했다(2026-12-02) | 제조사마다의 1차 출처 표 |
| 네트워크 부팅을 판정에 쓰기(`network_boot` `no` 면 낮추기 등) | 펌웨어 판으로만 가른다 — 부팅 항목은 근거로 보이기만 한다 | 판정 정책 카드 |
| Debian · Ubuntu · SUSE · Fedora 의 고친 패키지 · RHEL EUS 갈래 · CentOS Stream | 0.2.0 의 후보 그대로(3차 범위 밖) | 배포판마다의 공지 |
| Windows(서버 펌웨어 · Hyper-V) | 엔진의 Windows 갈래가 없다 | 엔진 다음 차수 |

## 0.2.0 — 2차 (2026-12-02)

1차의 *다음 차수 후보* 셋째 · 넷째 줄 가운데 고친 패키지 공지가 나온 갈래를 더했다(룰만 · 범위 카드 2026-12-02 21:1x — RHEL 8 ·
Oracle · AlmaLinux · Rocky 8). 차수를 받은 때 2026-12-02 21:13 KST(지원 이슈 #212).

### 판정 — 바뀐 줄

| 무엇 | 0.1.0 | 0.2.0 | 하네스 칸 |
|---|---|---|---|
| RHEL 8(`el8` · `el8_10` — EUS 갈래 `el8_2` · `el8_4` · `el8_6` · `el8_8` 밖)이 20220126gitbb1bba3d77-13.el8_10.12 아래 | 확인 필요(6) | 취약(2) | `r10-rhel8` · `r21-rhel8-vuln` |
| RHEL 8 의 EUS 갈래(8.2 · 8.4 · 8.6 · 8.8) | 확인 필요(6) | 확인 필요(6) — 그 갈래를 다룬 공지가 없다 | `r23-rhel8-eus88` |
| AlmaLinux · Rocky 8 이 같은 고친 판 아래(재빌드는 EUS 가 없어 모든 `el8` 를 견준다) | 확인 필요(6) | 취약(2) | `r24-rocky8-vuln` |
| Oracle Linux 8 · 9 · 10 이 그 ELSA 의 판 아래(아래 *Oracle 의 판 꼴*) | 확인 필요(6) | 취약(2) | `r26-ol8-vuln` · `r28-ol8-kvm-vuln` · `r30-ol9-vuln` · `r32-ol9-kvm-vuln` · `r34-ol10-vuln` |
| Oracle Linux 의 8 · 9 · 10 이 아닌 판 · 이 룰이 모르는 Oracle 에포크 줄(8 의 1 · 9 의 30 이 아닌 것 · 10 의 에포크 줄) | 확인 필요(6) | 확인 필요(6) | `r37-ol7` · `r38-ol10-epoch` |

### Oracle 의 판 꼴 (2026-12-02 21:18 KST 이미지에 깔아 잼)

- **9 · 10 은 판 끝에 `.0.1`** — Oracle 이 RHEL 판을 다시 지으며 단다(`20241117-9.0.1.el9_9.2`). RHEL 의 고친 판(`9.el9_9.2`)과
  견주면 Oracle 의 고치기 전 판 `20241117-9.0.1.el9` 가 더 높게 읽힌다(`0` 이 `el` 보다 높다) — Oracle 자신의 고친 판과 견준다.
  10 저장소에는 `.0.1` 없는 `20260221-7.el10_3.1` 도 있다(고치기 전 — 견주면 낮다). 8 은 RHEL 과 같은 판을 쓴다.
- **KVM 저장소(기본 꺼짐)의 자체 판은 에포크가 붙는다** — 8 의 `ol8_kvm_appstream` 은 `1:20210616-3.el8` ~ `1:20261104-1.el8`,
  9 의 `ol9_kvm_utils` 는 `30:20220628-1.el9` ~ `30:20261104-1.el9`. RHEL 줄(에포크 없음)의 고친 판과 섞어 견주면 에포크가
  높아 모두 '고침' 이다 — 에포크로 갈라 각 줄의 고친 판(ELSA-2026-500676 · 500677 의 `20261104-1`)과 견준다.
- **공급사 이름** — Oracle `Oracle America` · Rocky 8 `Rocky`(9 · 10 은 `Rocky Enterprise Software Foundation`) · AlmaLinux 8
  `AlmaLinux`.

| 이미지 | 기본 저장소의 판 · 깔리는 판 | 공급사 |
|---|---|---|
| oraclelinux:8(8.10) | `ol8_appstream` 20180508git… ~ 20220126gitbb1bba3d77-13.el8_10.10 — 깔리는 판 13.el8_10.10(ELSA-2026-105069 의 판은 아직 미러에 없다) | `Oracle America` |
| oraclelinux:9(9.9) | `ol9_appstream` 20220126git…-3.el9 ~ 20241117-9.0.1.el9_9.2 — 깔리는 판 20241117-9.0.1.el9_9.2 | `Oracle America` |
| oraclelinux:10(10.2) | `ol10_appstream` 20241117-2.0.1.el10 ~ 20260221-7.0.1.el10_3.2 — 깔리는 판 20260221-7.0.1.el10_3.2 | `Oracle America` |
| almalinux:8(8.10) | 20220126gitbb1bba3d77-13.el8_10 ~ 13.el8_10.12 — 깔리는 판 13.el8_10.12 | `AlmaLinux` |
| rockylinux/rockylinux:8(8.10) | 같은 판들 — 깔리는 판 13.el8_10.12 | `Rocky` |

### 1차 출처 다시 재기 (2026-12-02 21:1x KST — 이 룰이 견주는 자리 모두)

| 출처 | 1차 뒤 바뀐 것 |
|---|---|
| Red Hat | RHSA-2026:105069(2026-11-30 · RHEL 8 · ELS 8.10 · `20220126gitbb1bba3d77-13.el8_10.12`) — 새로. CVE 페이지의 제품마다 표는 이번에도 받지 못했다(EUS 갈래는 공지 없음으로 둔다) |
| Oracle | CVE 페이지 — OL8 ELSA-2026-105069(12-01) · 500676(11-25) · OL9 ELSA-2026-100717(11-19) · 500677(11-25) · OL10 ELSA-2026-100687(11-23) · 96240(11-09) — 판은 ELSA 페이지마다(위 판정) |
| AlmaLinux · Rocky | 오류 공지 페이지를 받지 못함(AlmaLinux 404 · Rocky 빈 화면 · 21:1x) — 판은 이미지 저장소로 쟀다 |
| Debian · Ubuntu · SUSE | 그대로 — bookworm · trixie · forky vulnerable(sid 2026.11+ds-1 fixed) · 모든 릴리스 *Needs evaluation* · `ovmf` 모든 제품 *Affected* |
| Amazon | 그대로 — AL2 ALAS2-2026-4047 Fixed · AL2023 *Not Affected* |
| Fedora | 받지 못함(Bodhi 자동 접근 막힘 · 21:1x) |
| TianoCore | GHSA 는 그대로 *"Not patched currently"* · edk2-stable202611(2026-11-23) 의 릴리스 글은 이 고침을 적지 않는다 |
| 서버 제조사 | Supermicro 보안 공지(*"PXE Network Boot Buffer Overflow in EDK II Vulnerability, October 2026"* — 보드마다의 고친 BIOS 버전 · 일부 *"By request"*)를 읽었다. HPE 공지(빈 응답) · AMD 공지(시간 초과)는 받지 못함 · Dell · Lenovo 는 이 CVE 의 공지를 찾지 못했다 |

### 게이트

| 게이트 | 무엇 | 결과 | 근거 |
|---|---|---|---|
| G1 | 청정 환경 무해성 | (커밋 전 검사 — PR 본문의 *잰 것*) | `cargo xtask g1` |
| G9 | 룰의 검체 오탐(YARA) | **해당 없음** | 이 룰에는 YARA 가 없다 |
| 하네스 | `testbed/harness/linux/edk2-pxe-verify.sh` | 44/44(PR 전 · 개발 빌드 1.30.0 · 2026-12-02 21:3x KST) — PR CI 가 러너에서 다시 돈다 | 칸 44 — A 2 · B 4 · R 38(2차 18 더함) |

하네스 머리에 `# rc 묶음: edk2-pxe` 를 달았다 — 1차는 그 줄이 없어 rc 묶음(미룬 검증)이 이 하네스를 돌지 않았다.

### 다음 차수 후보

| 범위 | 까닭 | 필요한 것 |
|---|---|---|
| 서버 펌웨어(BIOS · UEFI)의 판 · 네트워크 부팅 항목 | 엔진이 펌웨어 판(DMI)과 부팅 항목(efivars)을 읽지 못한다. 제조사 공지는 Supermicro(보드마다)만 읽혔다 | 엔진의 관측(평소 경로) · 제조사마다의 고친 판 표 |
| Debian · Ubuntu · SUSE · Fedora 의 고친 패키지 | 2026-12-02 21시에도 공지가 없다(Fedora 는 받지 못함) | 배포판마다의 공지(DSA · USN · SUSE-SU · FEDORA) |
| RHEL EUS 갈래(8.2 · 8.4 · 8.6 · 8.8 · 9.2 · 9.4 · 9.6 · 9.8 · 10.0) | 그 갈래를 다룬 RHSA 가 없다(Red Hat CVE 페이지의 표를 받지 못함) | Red Hat 의 릴리스마다 상태 |
| CentOS Stream | 판 꼴이 RHEL 과 다를 수 있어 재지 않았다 | CentOS Stream 의 판 |
| Alpine 의 `ovmf` · 하이퍼바이저 제품이 싣는 펌웨어 · Windows(Hyper-V) | 범위 밖 | 각 공급사의 공지 |

## 0.1.0 — 1차 (2026-12-02)

긴급 경로의 1차다(코어 그대로 · `docs/긴급-대응.md` 상황 S1). 범위는 지금 엔진이 볼 수 있는 것 — 리눅스의 패키지 기록에
든 가상 머신 펌웨어(OVMF) 패키지. 서버 펌웨어는 엔진이 읽지 못해 안내만 한다(*다음 차수 후보*).

### 판정

| 무엇 | 결과 | 하네스 칸 |
|---|---|---|
| RHEL 9(`el9` — EUS 갈래 `el9_2` · `el9_4` · `el9_6` · `el9_8` 밖)의 `edk2-ovmf` · `edk2-aarch64` 가 20241117-9.el9_9.2 아래 | 취약(2) | `r01-rhel9-vuln` · `r03-rhel9-aarch64-vuln` |
| RHEL 10(`el10` — `el10_0` · `el10_2` 밖)이 20260221-7.el10_3.2 아래 · RHEL 10.2 EUS(`el10_2`)가 20251114-5.el10_2.3 아래 | 취약(2) | `r05-rhel10-vuln` · `r07-rhel10-2-vuln` |
| AlmaLinux · Rocky 9 · 10 이 같은 고친 버전 아래(재빌드는 EUS 가 없어 `el9_N` 도 견준다) | 취약(2) | `r11-rocky9-vuln` · `r12-alma9-el9-8` · `r13-alma10-vuln` |
| Amazon Linux 2(`amzn2`)가 20240813-315.amzn2 아래(옛 갈래 `20200801stable` 도) | 취약(2) | `r14-al2-vuln` · `r16-al2-old` |
| Debian · Ubuntu(`ovmf` · `ovmf-ia32` · `qemu-efi-aarch64`) · SUSE(`qemu-ovmf-x86_64` · `qemu-uefi-aarch64`) · Fedora · CentOS Stream · Oracle 등 위 공급사가 아닌 OVMF 패키지 | 확인 필요(6) | `b01-debian12-ovmf` · `b02-ubuntu2404-ovmf` · `r18-centos-stream` · `r19-fedora` · `r20-suse` |
| RHEL · AlmaLinux · Rocky 의 9 · 10 이 아닌 판(8 등) · RHEL 의 EUS 갈래(9.2 · 9.4 · 9.6 · 9.8 · 10.0) · Amazon Linux 의 2 · 2023 이 아닌 판 | 확인 필요(6) | `r10-rhel8` · `r04-rhel9-eus96` · `r09-rhel10-0-eus` |
| 위 고친 버전 이상 · Amazon Linux 2023 · OVMF 패키지 없음 | 0 | 위 *0 을 내는 갈래* |

### 영향 판 · 고친 판 (1차 출처 · 2026-12-02 07:58 ~ 08:05 KST 확인)

| 출처 | 적힌 것 |
|---|---|
| TianoCore GHSA-99cj-7hg9-mp4m(2026-10-22) | *"Pre-boot RCE in EDK II PXE driver"* · NetworkPkg/UefiPxeBcDxe · CVSS 4.0 9.5 · 고친 PR #13302 |
| Debian 추적기 | 소스 `edk2` — bookworm 2022.11-6+deb12u2 · trixie 2025.02-8+deb13u1(`<no-dsa>`) · forky 2026.08+ds-3 vulnerable · sid 2026.11+ds-1 fixed(고친 커밋 셋 — edk2-stable202611) |
| Ubuntu | `edk2` — 16.04 ~ 26.10 모두 *Needs evaluation* |
| Red Hat | RHSA-2026:100717 · 100687 · 96240(위 판정 표) · CVE 페이지는 릴리스마다의 표를 받지 못했다(RHEL 8 은 공지 없음으로 둔다) |
| SUSE | `ovmf` — 모든 제품 *Affected* · Pending |
| Amazon | ALAS2-2026-4047(AL2 Fixed · 20240813-315.amzn2) · Amazon Linux 2023 *Not Affected* |
| Fedora | Bodhi 를 받지 못함(자동 접근 막힘 · 08:0x) — 확인 필요로 둔다 |

### 배포판 · 공급사 — 따르는가 · 백포트인가 (2026-12-02 08:00 ~ 08:03 KST 이미지에 깔아 잼)

| 이미지 | 깐 판 · 공급사 | 꼴 |
|---|---|---|
| debian:12 · debian:13 | `ovmf` 2022.11-6+deb12u2 · 2025.02-8+deb13u1(소스 `edk2`) | 백포트(`+debNuM`) |
| ubuntu:24.04 · ubuntu:22.04 | `ovmf` 2024.02-2ubuntu0.10 · 2022.02-3ubuntu0.22.04.7 | 백포트(`ubuntu0.N`) |
| almalinux:9 · rockylinux/rockylinux:9 | `edk2-ovmf` 20241117-9.el9_9.2 · 공급사 `AlmaLinux` · `Rocky Enterprise Software Foundation`(저장소에 고치기 전 20241117-9.el9 도 있다) | 백포트(RHEL 과 같은 판) |
| almalinux:10(10.3) | `edk2-ovmf` 20260221-7.el10_3.2.alma.1 · `AlmaLinux`(저장소에 20260221-7.el10.alma.1 도 있다) | 백포트 |
| amazonlinux:2 · amazonlinux:2023 | `edk2-ovmf` 20240813-315.amzn2 · 20260508-2.amzn2023 · `Amazon Linux` | 백포트 |
| fedora:latest(45) | `edk2-ovmf` 20261117-1.fc45 · `Fedora Project` | 공지를 받지 못해 가르지 않았다 |
| opensuse/leap:15.6 | `qemu-ovmf-x86_64` 202308-150600.5.28.1 · `SUSE LLC <https://www.suse.com/>`(소스 `ovmf`) | 백포트 |

### 게이트

| 게이트 | 무엇 | 결과 | 근거 |
|---|---|---|---|
| G1 | 청정 환경 무해성 | (커밋 전 검사 — PR 본문의 *잰 것*) | `cargo xtask g1` |
| G9 | 룰의 검체 오탐(YARA) | **해당 없음** | 이 룰에는 YARA 가 없다 — 패키지 기록만 본다 |
| 하네스 | `testbed/harness/linux/edk2-pxe-verify.sh` | 26/26(PR 전 · 개발 빌드 1.29.1 · 2026-12-02 08:10 KST) — PR CI 가 러너에서 다시 돈다 | 칸 26 — A 2 · B 4 · R 20 |

### 다음 차수 후보

| 범위 | 까닭 | 필요한 것 |
|---|---|---|
| 서버 펌웨어(BIOS · UEFI)의 판 · 네트워크 부팅 항목 | 엔진이 펌웨어 판(DMI)과 부팅 항목(efivars)을 읽지 못한다 · 제조사의 고친 펌웨어가 아직 없다 | 엔진의 관측(평소 경로) · 제조사 공지 |
| Debian · Ubuntu · SUSE · Fedora 의 고친 패키지 | 2026-12-02 에 공지가 없다(받지 못함 아님 — Fedora 만 받지 못함) | 배포판마다의 공지(DSA · USN · SUSE-SU · FEDORA) |
| RHEL 8 · RHEL EUS 갈래(9.2 · 9.4 · 9.6 · 9.8 · 10.0) | 그 갈래를 다룬 RHSA 가 없다(Red Hat CVE 페이지의 표를 받지 못함) | Red Hat 의 릴리스마다 상태 |
| Oracle Linux · CentOS Stream | 판 꼴이 RHEL 과 다를 수 있어 재지 않았다 | ELSA · CentOS Stream 의 판 |
| Alpine 의 `ovmf` · 하이퍼바이저 제품이 싣는 펌웨어 · Windows(Hyper-V) | 1차 범위 밖 | 각 공급사의 공지 |
