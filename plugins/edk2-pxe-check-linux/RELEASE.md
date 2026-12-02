# edk2-pxe-check-linux — 릴리스 기록

**버전 0.2.0** · 대상: EDK II PXE 네트워크 부팅 드라이버의 원격 코드 실행(CVE-2026-97631) — 리눅스의 가상 머신 펌웨어
(OVMF) 패키지 · **점검**(바꾸지 않는다)

## 0 을 내는 갈래

| 갈래 | 근거 | 하네스 칸 |
|---|---|---|
| RHEL 8 의 `edk2-ovmf` · `edk2-aarch64` 가 20220126gitbb1bba3d77-13.el8_10.12 이상 · AlmaLinux · Rocky 8 이 같은 판 이상 | RHSA-2026:105069(2026-11-30 · RHEL 8 · ELS 8.10) · 실측(AlmaLinux 8.10 · Rocky 8.10 저장소의 같은 판 · 공급사 `AlmaLinux` · `Rocky`) | `r22-rhel8-fixed` · `r25-alma8-fixed` |
| Oracle Linux 8 이 20220126gitbb1bba3d77-13.el8_10.12 이상 · 9 가 20241117-9.0.1.el9_9.2 이상 · 10 이 20260221-7.0.1.el10_3.2 이상(10.2 줄은 20251114-5.0.1.el10_2.3 이상) | ELSA-2026-105069(2026-12-01) · ELSA-2026-100717(11-19) · ELSA-2026-100687(11-23) · ELSA-2026-96240(11-09) | `r27-ol8-fixed` · `r31-ol9-fixed` · `r35-ol10-fixed` · `r36-ol10-2-fixed` |
| Oracle KVM 저장소의 자체 판 — 8 이 1:20261104-1.el8 이상 · 9 가 30:20261104-1.el9 이상 | ELSA-2026-500676 · 500677(2026-11-25) | `r29-ol8-kvm-fixed` · `r33-ol9-kvm-fixed` |
| RHEL 9 의 `edk2-ovmf` · `edk2-aarch64` 가 20241117-9.el9_9.2 이상 | RHSA-2026:100717(2026-11-19 · RHEL 9 · CVE-2026-97631) | `r02-rhel9-fixed` |
| RHEL 10 이 20260221-7.el10_3.2 이상 · RHEL 10.2 EUS(`el10_2`)가 20251114-5.el10_2.3 이상 | RHSA-2026:100687(2026-11-19 · RHEL 10) · RHSA-2026:96240(2026-11-09 · 10.2 EUS) | `r06-rhel10-fixed` · `r08-rhel10-2-fixed` |
| AlmaLinux · Rocky 가 같은 버전 이상(AlmaLinux 10 은 끝에 `.alma.1`) | ALSA-2026:100717 · ALSA-2026:100687(같은 판 — 10 은 `20260221-7.el10_3.2.alma.1`) · 실측(Rocky 9.9 · AlmaLinux 9.9 저장소의 20241117-9.el9_9.2) | `b03-alma10-ovmf` |
| Amazon Linux 2 가 20240813-315.amzn2 이상 | ALAS2-2026-4047(2026-10-30 · Fixed) | `r15-al2-fixed` |
| Amazon Linux 2023 의 `edk2-ovmf` | ALAS 의 CVE-2026-97631 페이지 — Amazon Linux 2023 *Not Affected* | `r17-al2023` |
| OVMF 패키지가 없다 | 공지의 영향 제품(가상 머신 펌웨어 패키지)이 없다 — 서버 펌웨어는 *이 룰이 보지 않는 것* | `b04-debian12-none` |

## 이 룰이 보지 않는 것

- **서버 자신의 펌웨어(BIOS · UEFI)** — 엔진이 펌웨어의 판과 네트워크 부팅 설정을 읽지 못한다(관측 대상이 없다 — 코어 작업
  T3). 제조사의 고친 펌웨어도 아직 없다(분석 글 · 2026-12-02). 종료 0 은 가상 머신 펌웨어 패키지에 대한 결과다 — 위협별
  안내가 *못 보는 것* 에 그렇게 적고, *꼭 할 일* 로 네트워크 부팅 끄기 · 설치망 분리를 안내한다
- 패키지 밖 OVMF 파일(직접 빌드 · 하이퍼바이저 제품이 함께 싣는 펌웨어 · 컨테이너 안) · Alpine 의 `ovmf`
- 떠 있는 가상 머신이 옛 펌웨어를 실었는가(패키지를 올린 뒤 가상 머신을 다시 켜야 새 펌웨어를 싣는다)
- Windows(Hyper-V 2세대 가상 머신 펌웨어 · 서버 펌웨어)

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
