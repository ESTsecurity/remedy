# 테스트 VM 하네스

remedy 를 격리된 Windows VM 에 배포해 실행하고, **시스템이 실제로 어떻게 바뀌었는지**를
remedy 와 독립적으로 관찰한다.

설계-09 P0 선행 준비의 "VM 인프라" 항목이며, P6(apply) 이후 파괴적 테스트의 토대가 된다.

## 왜 독립 관찰인가

remedy 의 감사 로그는 **무엇을 하려 했는가**를 말한다. `Capture-State.ps1` 은
**실제로 무엇이 바뀌었는가**를 말한다. 둘이 어긋나는 지점이 곧 버그다.

`Compare-State.ps1` 에 `plan.json` 을 주면 **불변식 P**(설계-03 §1)를 검사한다 —
계획에 없는 변경이 실제로 일어났다면 위반이다. 이것이 이 하네스의 존재 이유다.
치료 도구가 계획서에 없는 것을 지웠다면, 그게 바로 2차 사고다.

관찰 코드는 remedy 를 전혀 쓰지 않는다. 검증자가 피검증자를 신뢰하면 검증이 아니다.

## 구성

| 파일 | 실행 위치 | 역할 |
|---|---|---|
| `guest/Setup-Guest.ps1` | VM 콘솔 (1회) | WinRM·**원격 관리자 토큰**·방화벽·디렉터리·기준 상태 |
| `guest/Capture-State.ps1` | VM | 시스템 상태를 JSON 으로 캡처 |
| `guest/New-Fixtures.ps1` | VM | 무해한 테스트 대상 생성/정리 |
| `guest/Verify-P2.ps1` | VM | **수동** — 설계-09 P2 판정 요건 확인 (읽기 전용) |
| `guest/Verify-P4.ps1` | VM | **수동** — 설계-09 P4 판정 요건 확인 (subject 수집·토큰·YARA, 읽기 전용) |
| `guest/lab-plugin-p4.yaml` | — | **수동** — `Verify-P4.ps1` 이 쓰는 실험용 플러그인 (무해) |
| `guest/Verify-P5.ps1` | VM | **수동** — 설계-09 P5 판정 요건 확인 (격리·복원·저널) |
| `guest/Verify-P6.ps1` | VM | **수동** — 설계-09 P6 판정 요건 확인 (**파괴적**) |
| `guest/Verify-P8.ps1` | VM·**로컬 가능** | **보관** — 설계-09 P8 의 VM 실증 2건 (워치독 쌍·SCM 복구) |
| `../fixtures/watchdog/` | — | **보관** — 워치독 쌍 픽스처. **워크스페이스 밖**이라 따로 빌드한다 |
| `../fixtures/labsvc/` | — | **수동** — SCM 복구 동작 픽스처. **진짜로 도는 서비스**다 |
| `guest/Approve-Interactive.ps1` | VM | **수동** — 대화형 승인을 **진짜 콘솔**에서 확인 |
| `guest/lab-plugin.yaml` | — | `Verify-P2.ps1` 이 쓰는 실험용 플러그인 (읽기 전용) |
| `guest/lab-plugin-p6.yaml` | — | **수동** — `Verify-P6.ps1` 이 쓰는 실험용 플러그인 (**치료까지 간다**) |
| `host/VmSession.ps1` | 호스트 | 연결·배포 공용 함수 (다른 스크립트가 점 소싱) |
| `host/Invoke-VmTest.ps1` | 호스트 | 배포 → 실행 → 회수 → 비교 (**무엇이 바뀌었나**) |
| `host/Invoke-P2Verify.ps1` | 호스트 | **수동** — P2 검증 구동 + 코퍼스 반입 (**약속이 성립하나**) |
| `host/Invoke-P4Verify.ps1` | 호스트 | **수동** — P4 검증 구동 (읽기 전용) |
| `host/Invoke-P5Verify.ps1` | 호스트 | **수동** — P5 검증 구동 (컨테이너를 호스트에서 만들어 반입) |
| `host/Invoke-P6Verify.ps1` | 호스트 | **수동** — P6 검증 구동 + 네트워크 심볼 검사 + G3 판정 |
| `host/Invoke-P8Verify.ps1` | 호스트 | **보관** — P8 검증 구동 (**서비스를 만들고 정지시킨다**) |
| `host/Invoke-P9Verify.ps1` | 호스트 | **수동** — P9 감염 VM 실증 (G2·G3·G4) |
| `host/Invoke-P10Verify.ps1` | 호스트 | **수동** — **신뢰 체계가 배포 바이너리에서 도는가** — 자기무결성·플러그인 서명·폐기 목록·허용 목록 (P10) |
| `host/Invoke-Sweep.ps1` | 호스트 | **보관** — 한 바퀴: 아래 스물을 한 번에 돌리고 누계를 낸다. 종료 코드 3 · 5 · 6 의 Windows 회귀는 rc 묶음으로 옮겼다(2026-11-18 · 아래 "출시 경로 밖 — 수동과 보관") |
| `host/Invoke-P10FVerify.ps1` | 호스트 | **수동** — **재부팅 후 검증 예약이 실제로 발화하는가** (P10-F · 설계-03 §8) — 그 재평가가 `clean` · 종료 0 으로 남았는가까지(2026-10-26 부터 — 기록이 있기만 해서는 통과가 아니다) |
| `host/Invoke-PartialVerify.ps1` | 호스트 | **부분 실패(종료 코드 3)가 Windows 에서 계약대로인가** (아래) · rc 묶음 `exit3-partial`(`-Package`) |
| `host/Invoke-DemoVerify.ps1` | 호스트 | **시연 대본이 아직 사실인가** — 1~9단계를 적힌 명령 그대로 (아래) · 받은 실행 파일(`-Bin`)의 엔진이 1.29.0 이상이면 9 · 10단계는 일회용 키 개발 꾸러미로 돌거나(`-DevPackage`) '서명 없는 룰을 받지 않는다' 음성 칸 하나로 갈린다(아래 *엔진 1.29.0*) |
| `host/Invoke-MenuVerify.ps1` | 호스트 · 랩 VM | **작업 메뉴를 진짜 콘솔에서 번호를 눌러 끝까지 돌린다**(목표 remedy_cli 기준 6) — 필수 점검 ③ 과 Windows rc 묶음의 `menu` 단계가 부른다(`-Package` · `-Prepare` · `-ReinfectOnly`) |
| `guest/Verify-DoubleClick.ps1` | 게스트 | **더블클릭한 사람이 화면을 읽을 수 있는가** — 진짜 콘솔(`AllocConsole` + `WriteConsoleInput`)에서 창이 곧바로 닫히지 않는지 본다(Phase 4-1) |
| `host/Invoke-GuardVerify.ps1` · `guest/lab-plugin-guard.yaml` | 호스트 | **보호 경로 가드(5)가 계획 전에 서는가** (아래) · rc 묶음 `exit5-guard`(같은 엔진 판의 앵커 없는 개발 빌드) · `exit5-unsigned`(`-Package <이번 판> -Refused` — 이번 판이 이 서명 없는 룰을 명령줄로 받지 않는다 · 이번 판 엔진 1.29.0 부터 — 그 전 판은 해당 없음) |
| `host/Invoke-SignVerify.ps1` | 호스트 (**VM 불필요**) | **서명된 꾸러미를 손대면 서는가**(5) (아래) · rc 묶음 `exit5-sign`(`-Package`) |
| `host/Invoke-SlowStopVerify.ps1` | 호스트 | **수동** — **오래 도는 도구를 끊지 않는가** — 결정 2026-09-07 의 실증 (아래) |
| `host/Invoke-ObsVerify.ps1` | 호스트 | **관측 불완전(6)이 계약대로인가** — 음성 대조 포함 (아래) · rc 묶음 `exit6-obs`(같은 엔진 판의 앵커 없는 개발 빌드) |
| `host/Invoke-PanicVerify.ps1` | 호스트 | **`panic = "abort"` 에서 훅이 7 을 내는가** (아래) |
| `host/New-CorpusSnapshot.ps1` | 호스트 | 청정 스냅샷을 떠서 `corpus/clean/` 에 넣는다 (**스크러빙 포함**) |
| `guest/New-ThreatFixtures.ps1` | VM | AI 시험 위협의 감염 상태를 세운다 (**레지스트리 백업·복원**) |
| `host/New-ThreatSnapshot.ps1` | 호스트 | 그것을 떠서 `threats/<위협>/infected/` 에 넣는다 |
| `host/Invoke-ExamApply.ps1` | 호스트 | **채점 5 — 치료가 실기기에서 실제로 됐는가** (아래) |
| `linux/exam-apply.sh` · `linux/invoke-exam-apply.sh` | 컨테이너 · 호스트 | 그 리눅스 짝 |
| `windows/threats/*-collect.yaml` | — | 그때 쓰는 수집 매니페스트. **아무것도 맞히지 않는다** |
| `host/Compare-State.ps1` | 호스트 | 상태 비교 + 불변식 P 판정 |
| `host/Reset-Vm.ps1` | 호스트 | 스냅샷 복원 + 게스트 스크립트 동기화 + **게스트 시계 맞추기** + **Store 갱신 끄기**(아래) |
| `host/Disable-LabUpdaters.ps1` | 호스트 | 랩의 자동 갱신기를 끈다 — `remedy-lab-base-v3` 를 만든 손질 (`-ReportOnly` 로 상태만) |
| `host/New-MenuDemo.ps1` | 호스트 | **메뉴로 하는 시연의 기계를 세운다** — 꾸러미 · 감염을 랩 VM 에 놓는다(`New-DemoMachine.ps1` 은 명령줄 시연용) |
| `linux/invoke-reboot-verify.sh` · `linux/reboot-verify.sh` | 호스트(WSL) · 리눅스 랩 VM | **재부팅 뒤 재검사가 진짜 systemd 부팅에서 도는가**(P12 P7) — 치료 → 재부팅 → 확인. Windows 의 `host/Invoke-P10FVerify.ps1` 짝. 랩 VM 은 `docs/P12-P7-리눅스-랩-VM-준비.md` |
| `linux/invoke-restart-verify.sh` · `linux/restart-verify.sh` | 호스트(WSL) · 리눅스 랩 VM | **systemd 가 `Restart=` 로 되살리는 데몬을 치료가 끝까지 멈추는가** — 같은 랩 VM · 스냅숏 |
| `host/Invoke-ScreenShot.ps1` · `guest/Capture-Window.ps1` | 호스트 · VM 의 대화형 세션 | **사람이 보는 화면을 PNG 로** — 콘솔 호스트 · Windows Terminal(휴대판) 창에 띄워 차례(`shot` · `type` · `keys` · `key` · `signal` · `wait` · `relaunch`)대로 찍는다. 콘솔 세션에 로그온한 사용자가 있어야 한다 |
| `guest/ScreenPty.cs` | VM · 러너의 원격 세션 | 가상 콘솔(ConPTY)에서 화면을 기다려 키를 넣는 C# 도우미 — 화면을 재는 호스트 스크립트(`host/Invoke-ReadmeScreens.ps1` 등)가 읽어 `Add-Type` 으로 싣는다 |
| `linux/screenshot.sh` | 호스트(WSL) · 컨테이너 | 그 리눅스 짝 — 가상 디스플레이(Xvfb) 위 xterm · `ko_KR.UTF-8`. 차례 말은 `relaunch` 만 빼고 같고, `--package` 로 꾸러미 폴더째 띄운다. `--fixtures` 는 띄우기 전에 리눅스 하네스의 픽스처로 감염을 세운다 — 시험 플러그인 꾸러미(`menu-verify.sh` 가 남기는 `pkg`)로 세 흐름을 찍는 자리 |
| `linux/menu-verify.sh` | 호스트(WSL) · 컨테이너 | **리눅스의 새 꾸러미 첫 메뉴를 Windows 와 견준다** — 임시 키 · 앵커 박은 빌드 · 서명된 `lab-plugin.yaml` · `xtask package` 로 꾸러미를 짓고, `script` 의 pty 에서 메뉴를 띄워 번호 줄 목록을 콘솔 기준선 A10 과 diff 한다. 꾸러미 배치(`layout.txt`)도 남긴다. 리눅스 룰 전부와 동반 프로그램 `remedy-net` 을 담은 둘째 꾸러미로 **빠른 검사 · 정밀 검사**(1 · 2 · 룰 3부터 · 뺀 룰 · 다음 할 일)와 두 검사 뒤의 *찾은 것 모두 치료하기* · 찾기만 하는 룰의 메뉴 · **원격 점검**(닫힌 포트 — 알리고 띄우는가 · sudo 를 건 사용자의 권한으로 내려 도는가 · 내리지 못하면 그렇다고 말하는가) · **같은 제품의 묶음**(합성 A/B 짝 세 버전 · PHP 짝 — dpkg 기록의 가짜 패키지 줄)도 잰다 |
| `linux/cwpdoor-verify.sh` · `linux/fixtures/cwpdoor/` | 호스트(WSL) · 컨테이너 | **CWPdoor 두 룰(`cwpdoor-1-check` · `cwpdoor-2-clean`)이 계약대로인가** — 네트워크 끊은 컨테이너에 자리 채우기 `cwpsrv`(공개 지표만 심은 무해한 파일)와 유닛을 세우고 22칸: CWP 없는 기계 6 · 정상 0 · 감염 점검 2 → 치료 1 → 다시 점검 → 복원 0(같은 바이트) · 화면을 읽는 쪽이 치료 도중에 닫혀도 치료가 1 로 끝까지(회차 로그가 끊긴 까닭과 마무리를 적고 · 크래시 기록 0 · 복원 0 — 1.21.0 까지는 7 로 멈췄다) · 룰에 IP 주소 · 해시 꼴 0. `--plugins` 에 저장소의 `plugins/` 나 내려받은 꾸러미의 `plugins/` 를 준다 |
| `linux/ebury-verify.sh` | 호스트(WSL) · 컨테이너 | **Ebury 점검 룰(`ebury-check`)이 계약대로인가** — 네트워크 끊은 컨테이너에서 빈 공유 라이브러리(생성자 하나 더 · SONAME `libkeyutils.so.1`)를 지어 12칸: 자리 없는 기계(Alpine) 6 · 정상 0 · 정상 화면에 흔적 0 · 감염 판 + 링크 2 · 아무것도 안 바꿈 · 디렉터리 읽기를 가로채는 훅(`LD_PRELOAD`) 대조군 · 훅을 건 정적 엔진 2 · Debian 자리 2 · 룰 본문 = ESET 공개 파일. `--bin` 은 정적 배포 바이너리 |
| `linux/openssh-verify.sh` | 호스트(WSL) · 컨테이너 | **OpenSSH 점검 룰(`openssh-musl-check`)이 계약대로인가** — Alpine 3.21 · 3.22 에 배포판의 고친 openssh 를 깐 이미지(처음 한 번 저장소에 닿는다)와, 그 패키지 기록의 판 줄만 취약 판으로 바꾼 자리 채우기로 22칸: 깐 판이 고친 판 이상(apk 가 견준다) · 판 열(고친 0 · 취약 2 · 모르는 판 6 · 읽지 못하는 판 6 · PAM 판 0 · openssh 없음 0 · Debian 0 · sshd_config 없음 0) · 설정 넷(끄는 줄 · 드롭인 `=no` · Match 블록 6, 주석 줄 2) · 화면 넷 · **결과 폴더에 호스트 개인키 본문 · 기록 0**. `--bin` 은 musl 정적(Alpine 에서 돈다) |
| `linux/apache-verify.sh` | 호스트(WSL) · 컨테이너 | **Apache HTTP/2 점검 룰(`apache-http2-check-linux`)이 계약대로인가** — 배포판 열하나(Debian 12 · Ubuntu 24.04 · 22.04 · Rocky 9 · 8 · Alma 9 · Oracle 9 · Amazon Linux 2023 · 2 · openSUSE Leap 15.6 · Alpine 3.22)에 저장소의 Apache 와 HTTP/2 모듈을 깐 이미지(처음 한 번 저장소에 닿는다)와 자리 채우기(dpkg · apk 의 판 줄 · RHEL 공급사의 빈 rpm · 서버 판 문자열만 담은 직접 빌드 파일)로 55칸: 깐 판이 고친 판 · 취약 판인지(배포판 자신이 견준다) · dpkg 13 · rpm 10 · RHEL 스트림 7 · Alpine 4 · 직접 빌드 4 · Apache 없음 2 · 다시 시작하지 않은 Apache 1(띄운 뒤 모듈을 지운다) · 화면 다섯 · **설정 폴더에 둔 가짜 TLS 키의 본문 · 기록 0**. `--bin` 은 musl 정적 |
| `linux/emergency-checks.sh` | 호스트(WSL) · 컨테이너 | **긴급 출시의 출시 전 필수 점검 — 리눅스 몫**(`docs/긴급-대응.md`) — 내려받은 정식 파일로 새 룰 하네스(`--harness` — 여럿 줄 수 있다 · 모아 내기는 바뀐 리눅스 룰마다 `ci/batch.sh` 가 준다) · 엔진과 동반 프로그램 버전 · 꾸러미의 룰 전부 서명 · 꾸러미의 룰 폴더 = 기대 룰 폴더(`--rule-dirs` — `bash ci/batch.sh rule-dirs <태그> linux`) = 서명을 확인한 폴더(이름으로) · 서명을 뗀 룰 사본을 종료 5 로 거부하는가 · 판정 기준 줄 · 엔진 버전이 지난 공개본(`--prev`)과 같으면 **실행 파일 둘이 그것과 같은 바이트인가**(룰만 바뀐 출시는 그 파일을 그대로 싣는다 — 다르면 실패) · 깨끗한 컨테이너(Debian 12 · Ubuntu 24.04 · 망 없음)에서 지난 공개본과 메뉴 '모두 검사' 의 종료 코드 대조와 화면 차이(사람이 본다) |
| `host/Invoke-EmergencyChecks.ps1` | 호스트 | **긴급 출시의 출시 전 필수 점검 — Windows 몫** — 정식 파일의 버전 · 룰 서명 · 꾸러미의 룰 폴더 = 기대 룰 폴더(`-RuleDirs` — `bash ci/batch.sh rule-dirs <태그> windows`) = 서명을 확인한 폴더(이름으로 · 서명 확인 수 = 기대 줄 수) · 판정 기준 줄 · 실행 파일 둘의 코드서명 · `-Prev <지난 공개본을 푼 remedy-windows-x64 폴더>` 를 주면 **실행 파일 둘이 그것과 같은 바이트인가**(엔진 버전이 같을 때 — 다르면 실패 · 주지 않으면 건너뛰고 그렇게 적는다), 그 실행 파일로 시연 게이트(엔진 1.29.0 이상이면 9 · 10단계 대신 음성 칸 하나), 그 꾸러미로 메뉴 하네스, 랩 되돌리기(리눅스 컨테이너와 나란히 돌리지 않는다) |
| `host/Invoke-CodeSignTrustVerify.ps1` | 호스트 · 랩 VM | **코드서명 상태마다 자기무결성의 치료 문이 맞게 여닫는가**(1.24.0 · 결정 S2) — 받은 그대로 · 서명을 떼어 낸 사본 · VM 에서 만든 자기서명(신뢰하지 않는 루트) · 그 사본의 한 바이트를 바꾼 것 · 그 인증서를 신뢰 루트에 넣은 뒤 · 불신 목록에 넣은 뒤 · **받은 것이 서명돼 있으면 그 루트를 지우고 자동 갱신을 끈 오프라인 기계**: 알림(`--version` 첫 줄)과 문(인자 없는 `apply` — 지나면 4 · 막으면 5). 바뀐 뒤 · 불신만 5 다. 인증서 저장소를 바꾸므로 끝에 VM 을 되돌린다 |
| `host/Invoke-ReleaseCodeSign.ps1` | 호스트(**서명하는 기계 · VM 불필요**) | **배포의 코드서명 걸음 — 엔진이 바뀐 출시(`v*` 태그)에만 있다** — 태그 실행이 초안에 넘긴 Windows 실행 파일 둘을 이 기계의 서명 도구(`.cargo/host.yml` 의 `codesign.sign_bat`)로 서명하고, 유효 · 주체 · 타임스탬프와 **넘긴 그 파일에 서명만 더했는지**(`cargo xtask codesign`)를 잰 뒤 초안에 올려 같은 태그에서 둘째 걸음을 부르고 끝까지 지켜본다. 룰만 바뀐 출시(`rules-*` 태그)를 주면 그 태그 커밋의 워크플로가 지난 공개본의 실행 파일을 싣는 판일 때 시작하지 않고 종료 2 다(옛 판 커밋의 rules 태그는 전처럼 서명한다) — 그 출시는 지난 공개본의 서명된 실행 파일을 그대로 실어 태그 push 의 실행이 끝까지 올린다. `-LocalDir` 는 출시 없이 서명 도구가 도는지만 본다 |
| `linux/release-anon-check.sh` | 호스트(Git Bash · WSL) | **공개 뒤 익명으로 받는 것** — latest 의 태그 · 불변 · 자산 수, 자산마다 두 주소 꼴의 상태와 받은 바이트 = 공개 전에 시험한 파일, README 의 리눅스 확인 명령. 공개 3분 뒤에. latest 는 익명으로 묻고 물을 때마다 HTTP 상태와 한도 줄(`x-ratelimit-remaining` · `reset` · `retry-after`)을 적는다 — 익명 한도(403 · 429 · remaining 0)면 알려 준 만큼(한 번에 120초 · 모두 합쳐 300초까지) 기다렸다 다시 묻고, 그래도 막히거나 칸이 없으면 그 칸들만 `GH_TOKEN` 으로 묻는다(어느 길로 확인했는지 적는다 · 공개 워크플로는 잡 토큰 · 토큰이 없으면 실패). 받기 여섯은 늘 익명이다(2026-11-25 — 러너가 함께 쓰는 IP 의 익명 한도로 짐작하는 실패가 공개 셋 가운데 둘) |
| `linux/rc-bundle.sh` · `linux/rc/` | 호스트(WSL) · 컨테이너 | **출시의 리눅스 rc 묶음**(`docs/개발-안내.md` "출시 검증") — 내려받은 이번 판과 지난 공개본으로 21단계: 하네스 열하나(엔진 · CWPdoor · Ebury · Log4j · OpenSSH · Apache · Java4Shell · nginx2root · PHP 11월 · tomcat 이미지 · remedy-net 의 Apache) · A/B 여덟(실제 설치 21 · 패키지와 다른 실행 파일 · 선언 밖과 도는 프로세스 · 지워진 옛 파일 · systemd 유닛 · 시작 스크립트와 Apache 설정 · 실제 sudo · remedy-net url · image · container — image · container 는 제품마다 `--runtime php` · `node`, 이용 조건 덩이는 가린다) · CentOS 7 · 판정 기준 폴더 없음 — 그리고 2026-12-02 부터 이번 판만 정한 값으로 메뉴 방향키(`linux/menu-keys-verify.sh` · 엔진 1.29.2 아래면 해당 없음 · 단계 수에 세지 않는다). A/B 는 **종료 코드가 같은가**로 판정하고(더해 sudo-ab 의 결과 트리 차이 · ab-installs 의 빈 결과 JSON · net-ab 의 화면 · JSON 차이 — 머리말 *판정*) 그 밖의 화면 차이는 사람이 본다. 엔진 단계만 이번 판과 같은 엔진 판의 앵커 없는 musl 개발 빌드로 돈다 — 지금 트리를 `linux/musl-dev-build.sh` 로 짓고, 러너(`deferred-linux.yml`)는 그 판의 `v` 태그에서 지어 `--engine-bin` 으로 준다(판이 다르면 시작 전에 2). 시료는 `results/rc-inputs` 에 스스로 받는다 |
| `host/Invoke-RcBundle.ps1` · `host/rc/` | 호스트 | **출시의 Windows 랩 묶음** — 29단계(2026-12-02 부터 이 기계의 가상 콘솔로 메뉴 방향키 `menu-keys` — 엔진 1.29.2 아래면 해당 없음 · 1.24.0 부터 맨 끝에 코드서명 상태마다의 치료 문 · 아래 `Invoke-CodeSignTrustVerify.ps1` · 룰 2026.11.19.2 부터 nginx2root 룰 하네스 · 룰 2026.11.20.2 의 미룬 검증부터 PHP 11월 룰 하네스 · 1.29.0 부터 `exit5-unsigned`): 시연 게이트(이번 판 엔진이 1.29.0 이상이고 트리의 엔진 판과 같으면 9 · 10단계를 시작에 지은 일회용 키 개발 꾸러미로 · 판이 다르면 두 장 대신 음성 칸 — summary.txt 셋째 줄) · 메뉴 하네스 · 검사 시간 A 와 B · A/B 넷(선언 밖과 IIS · 실린 모듈 · 서비스와 Apache 설정과 레지스트리 · NSSM — 랩 VM 의 같은 상태에서) · 바꿀 때마다 되돌리기 · log4j(깨끗한 C: 전체 0 · 시료를 놓고 2) · 이번 판의 Apache · Java4Shell · nginx2root · PHP 11월 룰 하네스 · **종료 코드 다섯**(가드 5 · 관측 불완전 6 — 하네스의 서명 없는 룰을 주므로 같은 엔진 판의 앵커 없는 개발 빌드로(`-EngineBin` · 없으면 지금 트리를 짓고, 판이 이번 판과 다르거나 앵커가 박혀 있으면 시작하지 않는다) · 이번 판이 그 가드 룰을 받지 않는다 5(이번 판 엔진이 1.29.0 보다 낮으면 돌지 않고 `해당 없음` — 통과로도 실패로도 세지 않는다) · 일부 실패 3 · 서명 확인 5 — 아래 하네스들, 정한 값을 단정한다) · 이 기계에서 remedy-net A/B · 이번 판의 remedy-net.exe 로 이미지의 Apache(`rc\Invoke-NetApache.ps1`). 리눅스 묶음이 받은 시료를 읽으므로 그 다음에(겹치지 않게) |
| `host/Invoke-ConsoleRecapture.ps1` | 호스트 · 랩 VM | **Windows 콘솔 재캡처 두 벌(한국어 · 영어)** — 되돌리기 → `Capture-Console.ps1 -Build` 한국어 · 영어 → 되돌리기. 결과는 `results/console-<스탬프>-win.txt` · `-en-win.txt` — 그 다음 `cargo xtask console-diff`. 리눅스 컨테이너 일과 나란히 돌리지 않는다. 시작에 `cargo deny check` 를 돌린다 — `Cargo.toml` 의 버전에 `v<버전>` 태그가 아직 없으면(엔진 출시 중) 실패 · 도구 없음에 멈추고(종료 2), 있으면 경고만(머리말) |
| `linux/console-recapture.sh` | 호스트(WSL) · 컨테이너 | **리눅스 콘솔 재캡처 두 벌** — `capture-console.sh` 를 그 머리말의 컨테이너 명령으로 차례로(저장소 읽기 전용 · Windows 쪽 cargo 레지스트리 · WSL 툴체인 · 타깃 볼륨). 결과는 `results/console-<스탬프>-linux.txt` · `-en-linux.txt` · 자기 점검 줄 · 볼륨 크기. 시작의 `cargo deny check` 는 Windows 와 같은 규칙이다(엔진 출시 중이면 WSL 에 cargo-deny 가 있어야 한다 · 머리말) |
| `host/lang-ab.py` | 호스트(python 3) | **화면 언어를 고친 변경의 명령 줄 A/B** — 바탕 실행 파일과 새 실행 파일을 같은 인자 · 환경으로 띄워 한국어 출력(표준 출력 · 표준 오류 · 종료 코드 · 결과 파일)이 같은지 견주고, 새 실행 파일의 영어 출력에서 제품이 지은 한글 줄을 센다(입력을 되풀이한 한글은 따로). 사례 파일의 꼴 · 정규화 규칙 · 쓰는 법은 머리말 |
| `host/ko-literals.py` | 호스트(python 3) | **한국어 문자열 리터럴이 그대로인가** — 바탕 커밋과 작업 트리의 한글이 든 문자열 리터럴(이스케이프를 푼 글)을 파일마다 다중집합으로 견준다(옮긴 것은 같고 바뀌거나 늘거나 준 것만 나온다 · 끝줄 `diff-total`). 쓰는 법은 머리말 |
| `host/ab-pairs.py` | 호스트(python 3) | **rc 묶음 A/B 짝의 원문 대조** — A/B 단계 폴더에서 a · b 짝 파일을 찾아 짝 표지를 양쪽 같은 규칙으로 가리고, 휘발 값(실행 번호 · 시각 칸 · pid · 걸린 시간 · 결과 파일 이름 · 판 머리)만 가리고 진행 박동 줄만 통째로 뺀 차이를 줄마다 센다(종료 0 = 남은 차이 없음 · 1 = 있음 · 2 = 짝 없음 · 2026-12-21 전에는 휘발 꼴이 든 줄을 통째로 뺐다). 엔진 출시면 `--mask` 로 두 판을 더 가린다 · 음성 대조와 심은 차이 `--selftest`. 쓰는 법은 머리말 |
| `linux/musl-dev-build.sh` | 호스트(WSL) · 컨테이너 | **올리기 전에 리눅스 하네스를 돌려 볼 때의 musl 정적 개발 빌드**(PR CI 는 러너에서 같은 빌드를 짓는다 · 2026-11-22) — 지금 트리 · 앵커 없음(하네스는 저장소의 룰을 `--plugin` 으로 준다 — 그 길은 서명을 보지 않는다) · 툴체인과 crate 는 붙여 망 없이(musl-tools 만 apt) · 타깃 볼륨 `remedy-musl-target`. `--net` 이면 `remedy-net` 도(개발 빌드는 `REMEDY_NET_ANCHOR` 로 일회용 키 서명 기준을 받는다 — `bash ci/dev-sign.sh --out <폴더> plugins/remedy-net-criteria` · 2026-11-21 부터 저장소의 룰 폴더에는 서명이 없다). 빌드가 실패하면 앞 회차의 실행 파일을 남기지 않는다 |
| `linux/java4shell-verify.sh` | 호스트(WSL) · 컨테이너 | **Java4Shell 점검 룰(`java4shell-check-linux`)이 계약대로인가** — 배포판 · 배포사 이미지 13(Debian 12 · Ubuntu 24.04 · 22.04 · Rocky 9 · Alpine 3.22 · Amazon Linux 2023 의 Corretto · Temurin 17 · 21 · 25 · Corretto 21 · **고친 Corretto 17**(`JAVA_VERSION="17.0.21.1"`) · Java 11 · Java 없음)와 판 줄만 바꾼 자리 채우기 17(고친 판 다섯 · 고친 판 미만 셋 · ARM64 · 지원이 끝난 줄 · 17.0.6 아래 · 개발 중인 줄 · 판 줄 없음 · 아키텍처 줄 없음 · release 없음 · Java 8 · 11)와 프로세스 2(자리 밖 · 지워진 java 를 실은 채)로 36칸 · 화면 넷(0.1.0 — 0.2.0 은 52칸: Java 8 EPP · 사용자 홈 자리 · Jenkins 도구 · 대체 링크 서비스, **0.3.0 은 61칸**: GraalVM EE 21.3 의 바탕 Java 17 · 11 · 8 2 · EE 고친 판 · Community 0 · 판 줄 없는 ARM64 0 · VS Code Java 확장의 JRE `.vscode` · `.vscode-server` 2 · 화면 둘). 자리 채우기의 `bin/java` 는 `sleep` 사본이다. A 칸의 기대값은 2026-11-18 에 잰 이미지에 맞췄다 — 배포사가 고친 빌드를 내면 그 칸이 실패하고 그것이 룰을 다시 낼 신호다. `--bin` 은 musl 정적 |
| `linux/nginx-verify.sh` | 호스트(WSL) · 컨테이너 | **nginx2root 점검 룰(`nginx2root-check-linux`)이 계약대로인가** — 배포판이 고친 패키지는 이상 없음(0) · 바로 앞 패키지는 취약(2) · 고친 판을 모르는 꼴은 확인 필요(6)로 답하는지 본다(0.2.0 부터). 배포판 넷(Debian 12 · Ubuntu 24.04 · Rocky 9 · Alpine 3.22)에 저장소의 nginx 를 깐 이미지와 rpmbuild 를 깐 이미지(처음 한 번 저장소에 닿는다 · `remedy-harness/nginx:*`), 자리 채우기(dpkg · apk 의 판 줄 · 이름과 판과 공급사만 있는 빈 rpm · 서버 판 문자열만 담은 직접 빌드 파일 · `sleep` 을 nginx 이름으로 복사해 띄운 프로세스 · 유닛 파일 · dpkg 패키지 이름 바꾸기)로 189칸: 이미지 5(깐 판이 배포판의 고친 판 이상인지 배포판 자신의 비교로 먼저 잰다) · 패키지 13 · dpkg 36(Debian · Ubuntu 의 릴리스마다) · apk 7 · rpm 102(RHEL 의 부 판과 모듈 스트림 · Rocky · AlmaLinux · Oracle · SUSE · Amazon · Fedora · nginx.org) · 직접 빌드 10 · 자리 밖 프로세스 · 서비스 · 지워진 실행 파일 · 자리 안의 고친 판 5 · 목록 밖 패키지(nginx-plus 꼴) 1 · nginx 없음 2 · 화면 여덟. 바탕 이미지는 다이제스트로 고정하고 깐 판은 `installed-<이미지>.txt` 에 남긴다. 고친 판을 몰랐던 0.1.2 는 이 하네스에서 117/189 다. 준비 셸이 실패하면 그 칸을 종료 97 로 적어 실패로 센다. `--bin` 은 musl 정적 |
| `linux/php-2026-11-verify.sh` | 호스트(WSL) · 컨테이너 | **PHP 11월 보안 업데이트 점검 룰(`php-2026-11-check-linux`)이 계약대로인가** — 259칸. 배포판 저장소의 PHP 를 깐 이미지(Debian 12 · Ubuntu 22.04 · 24.04 · 26.04 · Rocky 8 · 9 · Oracle 9 · AlmaLinux 9 · 10 · CentOS Stream 9 · Alpine 3.22 — 처음 한 번 저장소에 닿는다 · `remedy-harness/php2611:*`)와 공식 이미지 셋(`php:8.3.36-cli` · `-fpm` · `php:8.2.35-apache`), 자리 채우기로 잰다(바탕과 공식 이미지는 스크립트 머리의 `# 이미지:` 줄대로 미리 받아 둔다 — 없으면 종료 2): 깐 판이 전제대로인지 13 · 패키지 27 · 배포판마다의 고친 첫 판(0 — 고침을 확인하지 못한 CVE 가 남은 Ubuntu 20.04 이하 · 26.04 · 26.10 과 RHEL 8.4 · 8.6 · 8.8 · 9.2 · 9.4 는 6)과 바로 앞 판(2), 지원이 끝났거나 고친 판이 없는 판(2), 고친 판을 룰이 모르는 곳의 8.1 이하(6) — dpkg 51 · apk 10 · rpm 123 · 공식 이미지 3 · 직접 빌드 17 · 자리 밖 프로세스 · 서비스 · 지워진 실행 파일 3 · PHP 없음 3 · 화면 8 · 결과 파일 1. 준비 셸이 실패하면 그 칸을 종료 97 로 적어 실패로 센다. **상류를 고정한다**(2026-11-22 — 러너는 그날의 상류로 지어 고친 판이 나오면 '깐 그대로' 칸이 뒤집혔다): 바탕 이미지는 다이제스트로(CentOS Stream 9 만 꼬리표), 취약해야 하는 칸은 옛 판으로 고정하고, 고친 판이어야 하는 칸은 그날의 저장소가 주는 판이 고친 첫 판 이상인지 먼저 잰다(까닭과 고정한 판은 스크립트 머리의 *무엇을 고정하나*). `--bin` 은 musl 정적 |
| `host/Invoke-Php202611Verify.ps1` | 호스트 · 랩 VM | **PHP 11월 보안 업데이트 점검 룰(`php-2026-11-check-windows`)이 계약대로인가** — downloads.php.net 의 Windows zip 여섯(고친 8.3.37 NTS · 8.5.13 TS · 영향 8.3.35 NTS · 8.5.12 TS · 8.4.27 NTS · 8.2.35 NTS — 코어 DLL 하나씩만 꺼내 공식 해시와 대조하고 실행하지 않는다 · `results/rc-inputs/php-win`)과 자리 채우기(PE 가 아닌 `php8.dll` · `PING.EXE` 를 `php-cgi.exe` 이름으로 띄운 프로세스 · 만들기만 하는 서비스 · NSSM 꼴 · Apache bin 의 심볼릭 링크 · Apache 설정 한 줄)로 47칸: 진짜 6(고친 둘 0 · 갈래 넷의 영향 판 2) · 다른 자리 6(Program Files · 판 폴더 `v8.3` · XAMPP · WampServer · Laragon · Chocolatey 모두 2) · 판 없음 6 · 겹친 설치본 둘(바깥 판 없음 6 · 안쪽 영향 판 1건) · WampServer 셋(8.3.37 + Apache bin 링크 0 · 8.3.35 + 링크 2 · 8.3.37 + 링크 + Apache 설정의 업로드 진행 켬 0) · 설치본 둘 · 자리 밖 서비스 · 실행 중 · NSSM 6 · 자리 안 서비스 0 · PHP 없음 0 · 화면 열여섯(고친 판의 흔적 2건 · 고객 화면과 룰 파일 ko 문구 전부에 내부 낱말 0 포함). WampServer 셋은 같은 꼴에서 세션 점검(`php-session-check-windows` — 0 · 6 · 6 과 직접 켰다는 까닭)과 PHP2Shell 점검(`php2shell-check-windows` — 0 · 2 · 0)도 돌린다(1.25.3 — 두 룰이 링크를 세지 않는가) — 꾸러미에 그 두 룰이 없으면 시작 전에 멈춘다. 치울 자리가 시작 전에 랩에 있으면 **아무것도 지우지 않고** 멈추고, 시작 전에 있던 부모 폴더는 비어 있어도 남긴다 |
| `host/Invoke-Nginx2rootVerify.ps1` | 호스트 · 랩 VM | **nginx2root 점검 룰(`nginx2root-check-windows`)이 계약대로인가** — nginx.org 의 Windows zip 셋(고친 1.31.9 · 1.30.7 · 영향 1.30.6 — 실행하지 않는다 · `results/rc-inputs/nginx-win` · SHA-256 대조)과 서버 판 문자열만 담은 자리 채우기 `nginx.exe` 로 28칸 + 화면 다섯: 진짜 zip 3 · `C:\nginx` 판 8(1.31.8 2 · 1.31.9 0 · 1.30.6 2 · 1.30.7 0 · 1.29.5 2 · 1.9.4 2 · 0.5.32 0 · 판 없음 6) · 다른 자리 9(Program Files · Laragon · Chocolatey · Scoop 사용자 · 전역 · winget 사용자 범위 · 기계 범위 — 2 · Scoop 의 shim 으로 띄운 꼴 1.31.9 0 · 1.31.8 2) · 설치본 둘 2(고친 판 하나가 판 없는 다른 설치본을 가리지 않는다 6) · 자리 밖 5(서비스 6 · `PING.EXE` 사본을 `nginx.exe` 로 띄운 프로세스 6 · 자리 안 서비스 + 고친 판 0 · 자리 밖 nginx 를 띄우는 NSSM 꼴 서비스(`Parameters` 의 `Application`) 6 · NSSM 이 자리 안 고친 판을 띄움 0) · nginx 없음 1. `-Package` 는 내려받아 푼 꾸러미나 `New-DevPackage.ps1` 의 개발 꾸러미 |
| `linux/net-apache-verify.sh` · `linux/net-apache-dind.sh` · `linux/net-apache-cases.txt` | 호스트(WSL) · 컨테이너 | **remedy-net 의 Apache(코어 1.18.0 · url 은 1.19.0)가 리눅스 Apache 룰과 같은 판정인가** — 하네스 이미지 열하나(Rocky 9 · 8 · Debian 12 · Ubuntu 24.04 · 22.04 · Alpine 3.22 · Amazon Linux 2023 · 2 · Alma 9 · Leap 15.6 · Oracle Linux 9) · `php:8.2-apache` · 공식 `httpd` 2.4.65 · 2.4.71 과, 망 없는 컨테이너에서 HTTP/2 를 켜거나 모듈에 1바이트를 붙여 commit 한 꼴 셋, 코어 1.19.1 의 꼴 둘(Ubuntu 22.04 의 기록을 바깥 저장소 빌드의 판 · Debian 관리자 주소로 바꾼 것 · 이름에 역슬래시가 든 systemd 꼴 유닛 파일)로 35칸: 이미지 19(표의 종료 코드와 결과 JSON 의 근거 글 · Oracle Linux 9 는 rpm 이 쓰는 DB 를 읽었는가 · Rocky 9 · Amazon Linux 2023 은 고친 판 0 과 같은 모듈 파일을 담은 가짜 고치기 전 판 6) · 컨테이너 10(docker:dind — 도는 컨테이너 안에서 HTTP/2 를 켜면 2 · 고친 판도 컨테이너는 6 · Amazon Linux 의 RPM DB) · url 6(망 없는 Apache 에 같은 망 이름공간의 일회용 컨테이너에서 HEAD 하나 — h2c · TLS h2 는 2 · 끔 · `ServerTokens Prod` · Debian · 2.4.71 은 6). 입력은 고정한다(2026-11-23 — `php:8.2-apache` 는 다이제스트 · 하네스 이미지의 판이 바뀌어도 근거가 서는 꼴). tar 는 `--images`(Windows 도 읽는다)에 저장하고, 그 이미지가 바뀌면(`<tar>.id`) 다시 만든다 |
| `host/rc/Invoke-NetApache.ps1` | 호스트 | **Windows 의 remedy-net.exe 로 같은 표의 이미지 14칸** — 리눅스 하네스가 저장한 tar 를 읽는다. 개발 빌드는 `-Anchor` 로 |
| `host/New-DevPackage.ps1` | 호스트 · 러너 | **Windows 룰 하네스용 개발 꾸러미** — PR CI 의 Windows 잡이 러너에서 짓는다(2026-11-22 · 올리기 전에 랩 VM 으로 돌려 볼 때도 이것) — 일회용 키 · 그 키를 앵커로 박은 remedy.exe(공유 산출물은 곧바로 되돌린다) · 그 키로 서명한 룰 · `xtask package`. 네트워크 점검 룰은 다루지 않는다. `-Extra` 의 폴더(시연 게이트의 새 위협 · PHP2Shell 룰)는 룰 파일(맨 위 `*.yaml` · `rules\`)만 꾸러미 밖에 같은 키로 서명해 둔다 |
| `linux/g9-corpus.sh` | 호스트(WSL) · 컨테이너 | **G9 정상 파일 코퍼스** — 정상 설치 이미지마다 `/etc` · `/usr` · `/opt` 를 꺼낸다(실행하지 않는다) · 파일 · 링크 수(링크는 Windows 에서 *못 훑음* 으로 세어진다). 그 다음 `cargo xtask yara --expect clean --max-bytes 67108864`(빼면 16 MiB 를 넘는 정상 파일도 *못 훑음*) |
| `host/Invoke-ApacheVerify.ps1` | 호스트 · 랩 VM | **Apache HTTP/2 점검 룰(`apache-http2-check-windows`)이 계약대로인가** — 주어진 꾸러미의 실행 파일과 룰로, 진짜 Apache Lounge 2.4.71(실행하지 않는다)과 서버 판 문자열만 담은 자리 채우기 `libhttpd.dll` 로 31칸: 진짜 고친 판 0 · Apache Lounge 자리의 판 · 설정 꼴 12 · XAMPP · WampServer · Laragon · 옛 설치 프로그램 자리 2 · 설치본 둘(다른 설치본의 HTTP/2 로 취약을 세우지 않는다) · 자리 밖 서비스 · 도는 `httpd.exe` 6 · 없음 0 · 화면 넷 · 개인키 표지 0. 놓은 것은 끝에 치운다 |
| `host/Invoke-Java4ShellVerify.ps1` | 호스트 · 랩 VM | **Java4Shell 점검 룰(`java4shell-check-windows`)이 계약대로인가** — 주어진 꾸러미의 실행 파일과 룰로, 진짜 Temurin 17.0.21+9 의 `bin\java.exe` 와 `release`(룰이 읽는 두 파일 · 실행하지 않는다)와 판 줄만 바꾼 자리 채우기로 25칸: 진짜 영향 판 2 · 고친 판 0 · 경계 판 2 · ARM64 · 32비트 0 · 지원이 끝난 줄 2 · 개발 중인 줄 6 · 판 줄 없음 · 아키텍처 줄 없음 · release 없음 6 · Java 8 · 11 은 0 · 홈 둘(다른 홈의 영향 판으로 고친 홈을 취약으로 세우지 않는다) · 자리 밖 서비스 · 도는 `java.exe` 6 · 없음 0 · 화면 넷(0.1.0 — 0.2.0 은 37칸: Java 8 EPP · 사용자 프로필 자리 · javapath, **0.3.0 은 43칸**: GraalVM EE 21.3 의 바탕 Java 11 2 · EE 고친 판 · Community 0 · 판 줄 없는 ARM64 0 · VS Code Java 확장의 JRE 2 · 화면 하나). 자리 채우기의 `java.exe` 는 `PING.EXE` 사본이고, 놓은 것은 끝에 치운다 |
| `linux/release-final-check.sh` · `host/Invoke-ReleaseFinalCheck.ps1` | 호스트(WSL) · 호스트(**VM 불필요**) | **평소 경로의 최종 확인** — 정식 초안의 체크섬 · 엔진과 동반 프로그램 버전 · 꾸러미의 룰 전부와 동반 프로그램 폴더의 서명 · 판정 기준 줄 · 꾸러미의 룰 폴더 = 기대 룰 폴더(`--rule-dirs` · `-RuleDirs` — `bash ci/batch.sh rule-dirs <태그> <os>`) = 서명을 확인한 룰 폴더(이름으로 · 2026-12-02), 그리고 rc 묶음이 잰 rc 와 **파일마다 바이트가 같은가**(빌드마다 새로 쓰이는 칸 둘 — 서명 값 · Windows 실행 파일의 링크 시각과 PDB GUID — 만 가린다. 코드서명한 실행 파일은 보안 칸과 끝의 인증서 표도 가리고, 그 서명은 정식 파일 점검이 잰다 · 룰만 바뀐 출시는 실행 파일을 짓지 않아 rc 와 정식이 지난 공개본의 같은 실행 파일을 싣는다) |
| `linux/log4j-verify.sh` · `linux/fixtures/log4j/` | 호스트(WSL) · 컨테이너 | **Log4j 점검 룰(`log4j-check`)이 계약대로인가** — Maven Central 의 공식 jar 29개(받아서 Maven 이 게시한 SHA-1 로 대조)와 그것을 꾸리거나 다시 묶은 시료로 59칸: 룰의 공식 해시 = 받은 취약 판(고친 판은 없다) · 공식 jar 제 이름 그대로(경계 2.3.2 · 2.12.4 · 2.17.1 · logback 1.2.9) · 꾸린 앱 16(war · ear · 두 겹 · Spring Boot · 이름 바꾼 안쪽 jar · shade · 다시 묶은 jar) · 크기 셋 · 모르는 것 셋(잘린 jar 6 · 판 없는 좌표 6 · zip 아닌 .jar 0) · 화면의 안쪽 경로와 맞은 글자 · 찾은 줄 바로 아래의 계열 CVE 셋. 검사 범위가 디스크 전체라 경우마다 네트워크 없는 일회용 컨테이너에 그 폴더만 붙인다. 처음 한 번은 Maven Central 에 닿아야 한다(`--jars` 로 받아 둔 폴더를 다시 쓴다) |
| `linux/bench-scan-all.sh` · `host/Invoke-ScanAllBench.ps1`(+ `guest/Verify-Menu.ps1 -Bench`) · `.github/workflows/scale.yml` | 호스트(WSL) · 컨테이너 / 호스트 · 랩 VM / 러너(손으로 부른다) | **룰 규모 시험대**(목표 remedy_룰규모_장기운영 기준 S1 · 처음은 remedy_전체검사_운영기반 기준 6) — 꾸러미 `current`(이 트리의 룰 그대로)와 합성 룰 N 개(기본 50 · 200 · 500 · 1,000 — 디스크 전체 · 데이터 룰은 지금 수 그대로, 나머지는 실제 룰을 차례로 복제해 구성 비율이 지금과 같다 · 원격 룰이 들어 동반 프로그램도 서명한다)를 일회용 키로 서명해 짓고, 꾸러미마다 첫 화면까지(서명 확인) · 빠른 검사 · 정밀 검사를 회수만큼 차례로 띄워 시간 · 최대 메모리 · 화면 줄 · 요약 줄 · 요약 + 다음 할 일 줄 · 그 회차의 결과 파일을 재고, 찾기 키 수(`php` 결과의 마지막 항목)와 첫 화면 꼴(메뉴 키 하네스 80x24 — 방향키 · 배너 첫 줄)을 더해 N 마다 한 줄 표(`table.txt`)를 낸다. Windows 는 룰마다 검사 시간의 내역(걷기 · 읽기 · 해시 · 서명 · 그 밖 — 앞 룰과의 차)도 싣고, 진단(`-Diag` · 워크플로의 `diag` · 차례 2)이면 기계의 처음 상태(가동 시간 · 디스크 · Defender) · 회차마다 물리 디스크 읽기 · MsMpEng CPU 의 차 · 다른 프로세스로 같은 루트를 걷는 시간(첫 회차 전 `-Prewalk` · 끝)을 더해 `<크기>-diag.txt` 를 낸다. 러너는 OS 마다 짓는 잡 하나 · 꾸러미마다 새 러너(첫 빠른 검사가 그 러너의 첫 회차 · `current` 는 여러 대)다. 판정은 끝까지 돌았는가(검사가 0 · 2 · 6 으로 끝나고 요약이 그 검사의 항목 전부를 덮으며, 찾기가 마지막 항목을 골랐다)다 |
| `host/Watch-CommitHeadroom.ps1` | 호스트 | **긴 랩 일과 나란히 커밋 여유를 잰다** — 15초마다 `-Out` 에 쌓고, 일의 기록 파일(`-Log`)에 `DONE` 이 서면 끝(0) · 기준(`-MinGB` 기본 6) 아래면 곧바로 끝(3). 시작할 때 잰 여유로는 도중의 급락을 막지 못한다(켜진 랩 VM 을 되돌린 순간 15.1 → 7.0 GB). 끝 표지는 일의 기록 파일 **안에** 쓴다(`docs/개발-안내.md` "무거운 빌드를 겹치지 않는다") |
| `linux/edk2-pxe-smc/`(`clean.py` · `gen.py` · `smc-table.tsv`) | 호스트(python 3) | **EDK II PXE 점검 룰(`edk2-pxe-check-linux`)의 Supermicro 보드 표 조각을 짓는다** — 하네스가 아니라 룰을 짓는 도구다(판정은 `linux/edk2-pxe-verify.sh`). 공지 페이지의 표를 옮긴 TSV 를 `clean.py` 가 보드 한 줄로 정리하고, `gen.py` 가 보드 이름을 펼쳐(묶음 이름 · 괄호 · 손으로 적은 넷) 룰의 `smc_vuln` · `smc_listed` · `smc_request` 에 그대로 들어가는 정규식 조각을 낸다. `smc-table.tsv` 는 룰 0.3.0 이 쓴 표(2026-12-03 받음 · 282행)다 — 공지가 바뀌면 새 표와 견준다. 쓰는 법은 두 파일의 머리말 |

**머리 줄로 찾는 하네스**(2026-11-21) — 새 룰 하네스는 머리에 `# 룰: <룰 id>[, <룰 id>…]` · `# rc 묶음: <단계 이름>` · `# 하네스 표: <실행 위치> | <역할>` 줄을 단다. 룰 PR 이 위 표 · rc 묶음 스크립트를 고치지 않는다 — rc 묶음 둘은 그 줄로 단계를 찾고(`linux/rc-bundle.sh` · `host/Invoke-RcBundle.ps1`), `ci/batch.sh` 는 `# 룰:` 줄로 바뀐 룰의 필수 점검 ① 하네스를 찾으며(리눅스는 `linux/*.sh` · Windows 는 `host/*.ps1` — 처음 10줄 안 · PR CI 는 같은 줄로 PR 이 바꾼 룰의 하네스와 PR 이 고친 하네스를 찾는다 — `bash ci/batch.sh pr-harnesses`), 아래 표는 공개 뒤 생성물(공개한 셸이 부르는 `cargo xtask views --write`)이 그 줄에서 짓는다.
`# rc 묶음:` 의 단계 이름(2026-11-25)은 룰 id 에서 `-check-<os>` · `-1-check` 를 떼어 영문 소문자 · 숫자 · `-` 로만 짓는다(`php2shell` · `winwyvern`) — 두 스크립트가 그 밖의 글자 앞에서 이름을 경고 없이 자르거나(`php_session` → `php`) 단계째 뺀다(리눅스는 대문자에서도). 같은 스크립트의 다른 단계(손으로 적은 `apache` · `nginx` · `tomcat` · `sources` … · 다른 하네스)와도 겹치지 않게 한다 — 겹치면 새 하네스가 조용히 빠지거나 같은 기록(`<결과>/<이름>.log` · `<결과>/<이름>/`)을 덮어쓴다.

필수 점검 ① 과 PR CI 의 룰 하네스는 GitHub 호스팅 러너가 돈다(2026-11-22 · `.github/workflows/checks.yml` · `ci.yml`) — 러너는 매번 빈 자리라 하네스가 쓸 것을 머리 줄에 적는다:

- **리눅스** — `# 이미지: <이미지> …`(빈칸으로). 하네스가 '없으면 멈추는' 이미지를 빠짐없이 적는다 — 러너가 그 줄대로 미리 받는다(빠지면 그 하네스가 종료 2 로 멈춘다). 움직이는 꼬리표로 짓는 칸은 상류가 고친 판을 내는 날 뒤집히므로 꼬리표 · 스냅숏으로 고정한다(위 `linux/php-2026-11-verify.sh`)
- **Windows** — `# 입력: -<인자> <파일 이름> <sha256 | -> <주소>[|<주소>…]`(입력 하나에 한 줄 · 처음 20줄 안). `host/Invoke-RuleHarness.ps1` 이 받아(주소를 차례로 · TLS 1.2) SHA-256 을 대조하고(`-` 면 하네스가 스스로 대조한다) 인자 이름이 `Dir` 로 끝나면 폴더를, 아니면 파일을 표준 인자(`-Package` · `-LogDir`)와 함께 준다. 받을 입력이 없는 하네스(합성 자리 채우기만 쓰는 것)는 `# 입력: 없음` 한 줄을 단다 — 입력 줄이 아예 없으면 빠뜨린 것으로 보고 종료 2 로 멈춘다(PR CI 의 windows 필수 검사와 필수 점검 ① 이 실패한다). 러너는 자기 자신을 랩으로 쓴다 — `host/Initialize-RunnerLab.ps1` 이 먼저 서고(GitHub 호스팅 Windows 러너가 아니면 멈춘다), 하네스는 그 랩 설정으로 `127.0.0.1` 에 붙는다

<!-- harness:begin — `cargo xtask views --write` 가 하네스 머리의 '# 하네스 표:' 줄에서 만든다. 손으로 고치지 않는다 -->
| 파일 | 실행 위치 | 역할 |
|---|---|---|
| `linux/catdv-verify.sh` | WSL · docker(경우마다 네트워크 없는 컨테이너) | CatDV Server 리눅스 점검의 판정 — 설치 폴더의 버전 경계 · 버전을 읽지 못한 꼴 · 복사본과 남은 폴더 · 다른 폴더의 서비스와 도는 서버 · 링크인 설치 폴더 |
| `linux/clean-install.sh` | WSL · 러너 · docker(이미지를 지을 때만 망 · scan 은 네트워크 없는 컨테이너) | 정상 설치 표와 게이트 — systemd · cron · dbus 를 깐 리눅스 이미지 7 에서 룰마다 scan 종료 코드를 재고 기대값 표로 판정한다(K1 · K2) |
| `linux/edk2-pxe-verify.sh` | WSL · docker(경우마다 네트워크 없는 컨테이너) | EDK II PXE 리눅스 점검의 판정 — 서버 펌웨어(DMI 주입 · Supermicro 표) · 가상 머신 펌웨어(OVMF) 패키지의 판 · 공급사 · RHEL EUS · Amazon Linux 갈래 |
| `linux/leaderboardcoup-verify.sh` | WSL · docker(경우마다 네트워크 없는 컨테이너) · 호스트 python3 | LeaderboardCoup 리눅스 탐지의 판정 — 악성 스킬의 해시 · 내용 · 가짜 패키지 이름 · 설치 기록 · 사용자 여럿(실검체 없음) |
| `linux/menu-keys-verify.sh` | WSL · docker(네트워크 없는 컨테이너 · `script` 의 pty) | 메뉴의 고르는 화면이 정한 창(기본 80칸 × 24줄)에서 방향키 화면으로 뜨는가 — 룰 고르기 · 동작 고르기 · 돌아온 룰 고르기 · 첫 화면의 배너 첫 줄이 창 안에 남는가(엔진 1.35.1 부터) |
| `linux/net-kex-verify.sh` | WSL · docker(이미지를 지을 때만 망 · 서버는 네트워크 없는 컨테이너 · 클라이언트는 그 망 이름공간 · 빈 주소 칸은 바깥 경로 없는 --internal 망) | remedy-net kex 의 원격 키 교환 판정 — 망 없는 OpenSSL s_server · OpenSSH sshd 에 같은 망 이름공간의 일회용 컨테이너에서 kex 를 붙여 TLS(그룹 순서 · 묶음 · TLS 1.2 전용 · HRR · 닫힌 포트) · SSH(기본 · sntrup · 고전 · nistp256 하이브리드 · SSH 아닌 서버)의 적용 · 미적용 · 확인 필요와 화면 낱말, 코어 1.34.0 의 대역 · 목록 파일(127/8 대역 · 접힌 화면 · 결과 표 CSV · 빈 IP 의 서비스 없음과 같은 IP 건너뛰기) |
| `linux/nfs2root-verify.sh` | WSL · docker(경우마다 네트워크 없는 컨테이너) · python3 | NFS2ROOT 점검의 판정 575칸 — 지금 도는 커널과 이은 커널 패키지의 판 · 배포판마다의 고친 첫 판과 바로 앞 판(표 길 437칸) · NFS 서버 패키지 · 배포판 갈래 |
| `linux/node2shell-verify.sh` | WSL · docker(경우마다 네트워크 없는 컨테이너) | node2shell 리눅스 점검의 판정 — 공식 빌드 해시 · 기준 밖 node · 배포판 패키지 |
| `linux/php-session-verify.sh` | WSL · docker(경우마다 네트워크 없는 컨테이너) | php-session 리눅스 점검의 판정 — 설정(켬 · 끔 · 없음)과 판(고침 · 고치지 않음 · 모름)의 조합 · 설정 자리와 세 꼴 · 패키지 밖과 자리 밖의 PHP |
| `linux/php2shell-verify.sh` | WSL · docker(경우마다 네트워크 없는 컨테이너) | php2shell 리눅스 점검의 판정 — 배포판 · RPM 공급사 줄의 경계 · 공식 빌드 해시 · 패키지 밖과 자리 밖의 PHP |
| `linux/pqc-kex-verify.sh` | WSL · docker(이미지를 지을 때만 망 · 경우마다 네트워크 없는 컨테이너) | 양자 내성(PQC) 키 교환 점검의 판정 — 깐 그대로의 배포판 7 은 그 안에서 nginx 에 PQC 그룹만 제시한 연결과 sshd -T 로 잰 정답과 견주고, 시스템 암호 정책 · sshd 설정 · 라이브러리 판 갈래는 자리 채우기로 |
| `host/Initialize-RunnerLab.ps1` | GitHub 호스팅 Windows 러너 | 러너를 랩으로 세운다 — 출시 전 필수 점검(`.github/workflows/checks.yml`)의 Windows 잡이 하네스 앞에 부른다 |
| `host/Invoke-CatdvVerify.ps1` | Windows 랩(러너 · 랩 VM) | CatDV Server 점검 룰 — 제거 정보와 설치 폴더의 버전(같음 · 한쪽만 · 어긋남) · 폴더를 바꾼 설치 · 복사본과 남은 설치 정보 · 기본 폴더 밖의 서비스와 도는 서버 |
| `host/Invoke-EvilaiVerify.ps1` | Windows 랩(러너 · 랩 VM) | EvilAI(Locust) 제거 룰 — 그 꾸러미의 서명된 룰로 시연 게이트(Invoke-DemoVerify.ps1)를 돈다: 감염을 세워 검사 · 치료 · 되돌리기 · 다시 치료와 대본이 인용한 문구 |
| `host/Invoke-LeaderboardcoupVerify.ps1` | Windows 랩(러너 · 랩 VM) | LeaderboardCoup 점검(탐지만) — 정보 탈취 악성코드 · 백도어의 자리와 이름(숨김 · 시스템 특성 포함 · 로컬 계정과 Microsoft Entra ID 계정의 사용자 폴더) · 이름을 바꾼 사본의 내용 · 백도어의 예약 작업 넷과 그 파일을 실행하는 작업 · 레지스트리 값 · 백신 예외 · 실행 중인 프로세스 · 스킬 폴더의 로더 · 실행 뒤 남는 파일 · 가짜 패키지는 홀로 위협 · 출처가 밝힌 SHA-256 열넷은 실물 수집본에 넣어 evaluate 로 각각 위협 · 비슷한 정상 이름 · 차례가 뒤바뀐 정상 폴더 · 정상 스킬 패키지 · 설치 기록만은 0 · 작업 폴더에 깐 스킬은 보지 않는 꼴 0 |
| `host/Invoke-LeaderboardcoupVerifyRemoval.ps1` | Windows 랩(러너 · 랩 VM) | LeaderboardCoup 제거 룰 둘 — 흔적을 모두 놓은 PC 에서 백도어의 예약 작업 · 파일 · 백신 예외와 사용자 폴더의 악성코드 · 악성 스킬 · 레지스트리 값을 치료 → 다시 검사 → 복원(같은 바이트 · 같은 작업 정의) → 다시 치료. 도는 백도어를 끝내지 않고 다시 시작할 때 지우도록 예약하는가 · 정상 작업 · 파일 · 값 · 백신 예외가 그대로인가 · 근거 하나씩을 넣은 수집본에서 세 룰의 판정이 맞는가 · `-Reboot` 을 준 랩 VM 에서만 재부팅 뒤 남은 것이 없는가까지 |
| `host/Invoke-LeaderboardcoupVerifyScreen.ps1` | Windows 랩(러너 · 랩 VM) · 가상 콘솔(ConPTY) | 정보 탈취 악성코드를 찾은 뒤의 'API 키가 저장되는 위치' 화면(엔진 1.40.0 부터) — 위협이 없으면 나오지 않는가 · 검사만 했으면 고른 때만, 치료했거나 치료하다 멈췄으면 저절로 한 번 나오는가 · 사용자 여럿 · 열리지 않는 폴더 · 0곳 · 30줄 창에서 밀리지 않는가 · 키 값이 화면과 결과 폴더 · 상태 폴더 · 신고 묶음 어디에도 없는가 · 못 본 사용자 계정이 남으면 확인 필요(6)로 끝나는가 |
| `host/Invoke-MenuKeysVerify.ps1` | Windows(이 기계 · 러너) · 가상 콘솔(ConPTY) | 메뉴의 고르는 화면이 정한 창(기본 80칸 × 24줄)에서 방향키 화면으로 뜨는가 — 룰 고르기 · 동작 고르기 · 돌아온 룰 고르기 · 첫 화면의 배너 첫 줄이 창 안에 남는가(엔진 1.35.1 부터) |
| `host/Invoke-NemesiisCompromiseVerify.ps1` | Windows 랩(러너 · 랩 VM) | NemesIIS 침해 흔적 점검(탐지만) — 웜 · 공격의 예약 작업 셋과 시작 폴더 스크립트(모든 사용자 · 사용자마다)는 홀로 위협, 비슷한 이름은 0 · 스테이징 자리 · 이름 · 랜섬웨어 이름 꼴 · 웜과 도구 이름 · 명령 출력 · 웹셸 이름 꼴 · 채굴기 폴더는 흔적 0 · 출처가 밝힌 SHA-256 스물넷은 실물 수집본에 넣어 evaluate 로 각각 위협 · 모르는 해시와 백신 예외는 0 · IIS 컴파일 캐시의 default.aspx 빌드 기록은 로더 호출 · 운반체 경로를 담으면 위협, 정상 꼴은 흔적 0 |
| `host/Invoke-NemesiisVerify.ps1` | Windows 랩(러너 · 랩 VM) | NemesIIS 점검 룰 — 실물 수집 한 번(scan 과 수집본의 evaluate 가 같은 종료 코드인가) · 그 수집본에 IIS · .NET 파일 판 · 서비스 · ProductType · 재부팅 대기 레코드를 갈아 넣은 칸마다 evaluate 의 종료 코드와 화면(OS 다섯 갈래의 고친 판 · 핫패치 · 2012 R2 · 목록 밖 Windows · 판 없음 · 재부팅 대기) · 룰 문구의 내부 낱말 |
| `host/Invoke-ReadmeScreens.ps1` | GitHub 호스팅 Windows 러너 | README 화면 넷(첫 화면 · 빠른 검사 결과 · 치료 · 되돌리기)을 공개본으로 한국어 · 영어로 받는다 — 화면 받기 워크플로(`.github/workflows/screens.yml`)가 러너 랩 · 시연 감염 뒤 부른다 |
| `host/Invoke-RuleHarness.ps1` | Windows 랩(러너 · 랩 VM) | Windows 룰 하네스 하나를 그 머리의 `# 입력:` 줄대로 받은 입력으로 부른다 — 출시 전 필수 점검 ① |
| `host/Invoke-WinwyvernVerify.ps1` | Windows 랩(러너 · 랩 VM) | WinWyvern 탐지 · 제거 룰 — 취약 드라이버 NeacSafe64 의 서비스(자동 시작 · ImagePath 꼴)와 System32 의 그 파일 · 하나만 남은 흔적 · 다른 시작 유형 · 다른 자리에서 두 룰의 판정이 같은가 · 제거 룰의 치료(서비스의 네 동작) → 다시 검사 → 복원(서비스 키 하위 트리의 값 목록) → 다시 검사 · 서비스 핸들을 붙든 채 치료하면 '다시 시작해야 끝남' 을 알리고 지우는 중의 복원은 멈추는가(엔진 1.26.0 부터) |
<!-- harness:end -->

### 랩 값은 어디서 오는가 (2026-10-31)

**스크립트에 박지 않는다.** 게스트 주소·VMX 경로·스냅샷 이름은 기계마다 다른데
박아 두면 기계가 바뀔 때 스물여섯 곳이 함께 어긋난다 — 2026-09-10 에 주소가
하루에 세 번 바뀌며 그랬다. 그래서 값은 **커밋하지 않는 파일**에 두고 하네스가
읽는다.

| 어디 | 무엇 |
|---|---|
| `.cargo/windows_lab.yml` | 게스트 주소(`network.ip`) · VMX(`identity.vmx`) · 스냅샷(`snapshots.current`) |
| `.cargo/linux_lab.yml` | 리눅스 랩의 VMX · 스냅샷 |
| `.cargo/host.yml` | 호스트의 NAT 주소 · `vmrun` 자리 · WSL 에서 본 저장소·레지스트리 경로 |
| `.cargo/*.example.yml` | **견본** — 랩을 새로 세우는 사람이 복사해 채운다. 이것만 저장소에 있다 |

읽는 자리는 둘뿐이다 — `host/VmSession.ps1` 의 `Get-LabConfigValue`·`Resolve-LabValue`,
리눅스 쪽 `linux/lab-config.sh` 의 `lab_value`·`lab_need`. 차례는 **준 값 → 파일 →
멈춤**이다. 없으면 **조용히 기본값으로 돌지 않고 멈춘다** — 엉뚱한 기계에 파괴적
시험을 돌리는 것보다 멈추는 편이 낫다. 플래그(`-VmAddress` 등)로 주면 그것이 이긴다.

게스트 안에서 도는 `guest/Setup-Guest.ps1` 은 예외다 — 게스트에는 저장소가 없으므로
`-HostAddress` 를 받아야 하고, 없으면 멈춘다.

### 출시 경로 밖 — 수동과 보관 (2026-11-18)

`Invoke-Sweep.ps1` 에서만 닿던 하네스(게스트 스크립트 · 실험 플러그인 · 픽스처를 함께)를 넷으로 갈랐다. 종료 코드
3 · 5 · 6 의 Windows 회귀는 거기서만 돌아 출시가 한 번도 다시 재지 않았다.

- **rc 묶음으로 옮긴 넷** — `Invoke-GuardVerify`(5) · `Invoke-ObsVerify`(6) · `Invoke-PartialVerify`(3) ·
  `Invoke-SignVerify`(5). `-Package <풀어 둔 remedy-windows-x64>` 로 **받은 꾸러미의 실행 파일**을 잰다(Partial 과
  Sign 은 그 꾸러미의 EvilAI 룰도 · Guard 와 Obs 는 하네스의 실험 룰을 그대로). 짓지 않고 `-Build` 와 함께 줄 수
  없으며, 끝 줄은 `판정 N/M · 실패 K` 다. 주지 않으면 전처럼 지은 것을 잰다. 하네스의 실험 룰은 서명이 없어 배포
  앵커가 박힌 1.29.0 이후의 실행 파일은 받지 않으므로, rc 묶음은 Guard 와 Obs 를 같은 엔진 판의 앵커 없는 개발
  빌드(`remedy.exe` 하나가 든 폴더를 `-Package` 로)로 돌고 이번 판은 `Invoke-GuardVerify -Refused` 로 잰다(이번 판
  엔진이 1.29.0 이상일 때 — 그 전 판은 해당 없음).
- **수동** — 정해진 일이 생길 때 손으로 돌린다. 문서나 코드가 아직 그 하네스를 가리킨다.

  | 하네스 | 무엇을 | 언제 돌리나 | 이 사본에서 마지막으로 돈 날 |
  |---|---|---|---|
  | `Invoke-P2Verify` · `guest/Verify-P2.ps1` | 수집 · 코퍼스 반입 | 수집기(`remedy-collect`)를 바꿀 때 | 2026-11-02 |
  | `Invoke-P4Verify` · `guest/Verify-P4.ps1` · `lab-plugin-p4.yaml` | subject 수집 · 관측 사유 문구 | 관측 사유 문구를 바꿀 때(`remedy-sdk` artifact.rs 가 이 정규식을 가리킨다) | 2026-11-07 |
  | `Invoke-P5Verify` · `guest/Verify-P5.ps1` | 격리 · 복원 · 저널 | 복원의 wrap · 옵션을 바꿀 때(`docs/operator.md` 가 이 실측을 가리킨다) | 2026-11-07 |
  | `Invoke-P6Verify` · `guest/Verify-P6.ps1` · `Approve-Interactive.ps1` · `lab-plugin-p6.yaml` | 대화형 승인 · 파괴 경로 | 승인 화면 · `apply` 를 바꿀 때 | 2026-11-30(50/50 · 1.29.0 의 실행 전 다시 검사 — F 절은 상한을 올린 `--config` 를 두 apply 에) |
  | `Invoke-P9Verify` | 감염 VM 실증 G2 · G3 · G4 · 재부팅을 끼는 3(약 18분) | 치료 차례 · 재부팅 큐를 바꿀 때 · EvilAI 룰을 바꿀 때(`plugins/evilai-locust/RELEASE.md`) | 2026-11-08(12/12 · 결과 폴더는 `p9-<시각>`) |
  | `Invoke-P10FVerify` | 재부팅 뒤 재검사 예약 | RunOnce · 예약을 바꿀 때 | 2026-11-08 |
  | `Invoke-P10Verify` | 신뢰 체계 — 서명 · 폐기 · 허용 목록 | 신뢰 코드를 바꿀 때 | 2026-11-17(12/12) |
  | `Invoke-SlowStopVerify` · `fixtures/labsvc` | 오래 도는 도구를 끊지 않는다 · 도구 상한 알림 · 정지를 받지 않는 서비스(N 칸 — Win32 는 3 · 드라이버 흉내는 '다시 시작해야 끝남' 1) | 도구 상한 · 기다림을 바꿀 때(`remedy-platform` tool.rs 가 가리킨다) · 서비스 정지 · 삭제의 판단을 바꿀 때 | 2026-11-25(25/25 · N 칸 포함) |
  | `linux/trunc-verify.sh` | 리눅스의 수집 잘림 6 | 수집 상한을 바꿀 때 | 2026-11-02(7/7 · Sweep) |

- **보관** — 고치지 않는다. 되살릴 때는 지금 판으로 한 번 돌려 기대값부터 맞춘다. `Invoke-Sweep` 자체와
  `Invoke-P8Verify`(+ `Verify-P8` · `fixtures/watchdog`). 이 사본에서 마지막으로 돈 날은 2026-11-02 다.
- **보류** — `Invoke-PanicVerify`(7). 디버그 단정을 켠 빌드가 필요해 rc 묶음(받은 꾸러미를 재고, 스스로 짓는 것은
  가드 · 관측의 앵커 없는 release 빌드와 시연의 개발 꾸러미뿐이다)과 맞지 않아, 출시 경로의 어디에 둘지 정하는 중이다. 그때까지는 엔진의 패닉 처리를 바꿀 때 손으로 돌린다.

### 한 바퀴 — `Invoke-Sweep.ps1` (보관)

```powershell
.\testbed\harness\host\Invoke-Sweep.ps1 -Build          # 전부 (Windows 15 + 리눅스 5)
.\testbed\harness\host\Invoke-Sweep.ps1 -Only P6,P8     # 이름 일부로 거른다
.\testbed\harness\host\Invoke-Sweep.ps1 -SkipLinux      # docker 없이
```

**판정에 쓰이는 자리는 부르는 환경을 손질할 것이 없다** (2026-10-26). 콘솔이 CP949 든 UTF-8 이든
묶음이 스스로 맞추고, 로그 꼴도 못박고, 예외 사유는 그 꼴에 맞춰 쓴다 — 그렇지 않았던 바퀴가 리눅스
다섯을 통과했는데도 실패로 셌다(아래). 32비트는 `-Build` 를 줄 때 같이 짓는다. 주지 않으면 P2 는
디스크에 있는 것을 쓰므로, 코어를 건드린 뒤 첫 바퀴에는 `-Build` 를 준다.

09-11~13 사흘에 하네스를 **열아홉 번** 손으로 불렀다 — 순서를 기억하고, 판정
줄을 눈으로 읽고, 합계를 손으로 더했다. 결과는 `results/sweep-<시각>/` 에
하네스마다 로그 하나와 `sweep.json` 으로 남는다.

**빌드는 한 번이다**(`-Build`: Windows 릴리스 **64·32비트** + 픽스처 2종 + bookworm).
하네스마다 `-Build` 를 넘기면 같은 빌드를 열네 번 한다. **싼 것부터** 돈다 — 빌드가
깨졌거나 랩이 안 뜨면 1분 안에 알게 된다.

#### 모르는 것을 통과로 만들지 않는다

하네스마다 판정 줄의 모양이 다르다 — 다섯이다(`판정 N/M` · `게스트 검사 N/M`
· `통과 N · 실패 M … (전체 T)` · `판정 : 통과 N · 실패 M · 미결 K` ·
`채점 5 합격`). 스크립트는 그 다섯을 읽고, **종료 코드와 판정을 둘 다 본다.**

- 종료 코드가 0 이어도 판정이 `12/14` 면 실패다
- 판정을 **못 읽었으면** 종료 코드가 0 이어도 `판정 못 읽음` 으로 적고 실패다
- 종료 코드를 **내지 않았으면** `없음` 으로 적고 실패다 (아래)
- `-SkipLinux` 없이 docker 가 없으면 실패다 — 조용히 건너뛰면 한 바퀴가 무엇을
  재었는지 알 수 없다

**채점 5 는 판정 하나(1/1)로 센다.** 합격·불합격 하나짜리 관문이기 때문이다.

##### 종료 코드 칸은 하네스의 말이어야 한다 (2026-10-26)

`$LASTEXITCODE` 는 프로세스 하나를 함께 쓰는 전역이고, `exit` 없이 끝난 스크립트는
그것을 **건드리지 않는다.** 그래서 비우지 않으면 그 칸에 **이 프로세스에서** 마지막
으로 돈 네이티브 명령의 코드가 찍힌다 — 흔히 **그 하네스 자신의 것**이고, 앞 하네스
안이든 `-Build` 의 빌드든 묶음을 부르기 전 그 콘솔에서든 상관없다. 어느 쪽이든
하네스의 판정이 아니다.

여섯(`Sign` · `Obs` · `Guard` · `Panic` · `SlowStop` · `Partial`)이 성공 경로에서
`exit` 를 두지 않았고, 실패하면 `exit 1` 만 불렀다. 그래서 `-Only SlowStop` 이
**11/11 인데 칸이 비어 실패로 찍혔다** — 그 바퀴의 첫 단계였고, 그 하네스의
`sc.exe` 는 전부 원격 세션 안이라 호스트의 그 전역을 건드릴 것조차 없었다.
전체 바퀴(`sweep-20261026-134020`)에서는 여섯 다 `exit=0` 으로 **우연히** 맞았다.
`Sign` 하나만 돈 바퀴(`sweep-20261026-170247`)도 0 이었다 — 앞 단계가 없었으니 자기
안의 `cargo` 호출에서 온 값이다. 그래서 "첫 단계면 칸이 빈다" 가 아니다.

둘을 같이 고쳤다.

| | |
|---|---|
| 하네스 | 여섯이 성공도 말한다 — `exit $(if ($passed -ne $checks.Count) { 1 } else { 0 })` |
| 묶음 | 부르기 전에 그 전역을 비워 `없음` 을 가려낸다. 없으면 실패다 |

`exit` 가 `finally` 를 건너뛰지 않는 것을 먼저 실측했다(모형으로 0·1 양쪽). 여섯의
`finally` 에는 원격 세션 닫기 · 임시 폴더 삭제 · `Sign` 의 서명 비밀번호 복원과
개인키가 든 TEMP 폴더 삭제가 들어 있다 — 건너뛴다면 그것들이 남았을 것이다.
`Panic` 의 `$env:RUSTFLAGS` 는 바깥 `finally` 에도 있지만 빌드 직후 안쪽
`finally` 가 이미 되돌리므로, 그쪽은 이 변경과 무관하게 안전했다.

**비우기로 잡는 것은 "아무것도 내지 않았다" 뿐이다.** PowerShell 은 명시적 `exit 9`
와 스크립트 끝에 남은 네이티브 9 를 구분해 주지 않는다. 칸을 하네스의 말로 만드는
것은 하네스마다 `exit` 를 두는 쪽이고, 비우기는 그것을 잊은 하네스를 조용히
지나가지 않게 하는 그물이다 — 새 하네스를 넣을 때 `exit` 를 두는지 보라.

`exit <변수>` 는 그 그물 밖이다. PowerShell 은 `$null` · 숫자 아닌 문자열 · 배열을
조용히 **0(통과)** 으로 만든다(실측). 변수로 나가는 다섯(`P2` · `P4` · `P5` · `P6` ·
`P8`)은 그 값이 늘 정수라 무사하지만, 새로 그 꼴을 쓸 때는 null 을 먼저 가려내고
`[int]` 로 못박을 것.

**묶음도 자기 규칙 안에 넣었다.** 성공한 바퀴의 종료 코드가 마지막 하네스의 값을
물려받은 것이었다 — 이제 묶음도 `exit $(if ($bad.Count -gt 0) { 1 } else { 0 })` 로
끝난다. 겸해서 `-Only` 와 `-SkipLinux` 가 겹쳐 목록이 비면 던진다: 전에는 루프가 한
번도 돌지 않은 채 `합계 0/0` 이 **초록으로** 찍혔다.

#### 실측 — 2026-10-26 (여섯 번째), **337/337** · 20개 · **59.5분** — 한 호출로

`sweep-20261026-190226`. **묶음 하나를 불러 스물이 다 섰다** — 리눅스 다섯까지 한 호출에서다
(다섯 번째는 콘솔 인코딩 때문에 두 호출로 나뉘었다). **칸 스물이 전부 `0` 이고, 그 0 은 물려받은
값이 아니라 하네스가 낸 값이다**(위 "종료 코드 칸은 하네스의 말이어야 한다"). 묶음 종료도 0 이고,
이번에는 그것도 묶음 자신의 값이다.

| 하네스 | 판정 | 초 | 하네스 | 판정 | 초 |
|---|---|---|---|---|---|
| Sign | 9/9 | 9 | P10 | 10/10 | 115 |
| Obs | 31/31 | 10 | P10F | 11/11 | **459** |
| Guard | 8/8 | 6 | P6 | 50/50 | 128 |
| Panic | 10/10 | 339 | P8 | 18/18 | 102 |
| SlowStop | 11/11 | 72 | **P9** | 12/12 | **1087** |
| Demo | 58/58 | 186 | **P2** | 14/14 | **594** |
| Partial | 11/11 | 37 | linux-verify | 20/20 | 6 |
| P4 | 31/31 | 260 | linux-trunc | 7/7 | 71 |
| P5 | 23/23 | 83 | 채점 셋 | 3/3 | 6 |

판정 수는 다섯 번째와 같다. 1.1분 짧아졌다(60.6 → 59.5) — P2 −48초 · P9 −35초 · P4 −29초가 줄고
`linux-trunc` 는 +29초 늘었다(42 → 71). 판정이 같으므로 재지 않은 것을 설명하지 않는다. 바이너리는
공식 x64 `f574e093…`(이 바퀴 전 `-Build` 검증이 다시 지은 판) · 리눅스 `b7a26444…` · trunc 는 볼륨의
`317f61dc…` 다.

#### 실측 — 2026-10-26 (다섯 번째), **337/337** · 20개 · **60.6분** — 두 호출을 합친 값

**한 번 부른 결과가 아니다.** 첫 호출(`sweep-20261026-134020`)은 Windows 15개 307/307 · 리눅스 다섯
`판정 못 읽음` · exit 1 · 60.5분이었다(아래 소절). 리눅스 다섯만 UTF-8 콘솔에서 다시 불러
(`sweep-20261026-144204`, 0.9분) 30/30 을 받았다. 아래 표와 합계는 둘을 합친 것이고, 시간도 첫 호출의
Windows 15개(59.7분)와 재호출(0.9분)의 합이다. P2 는 32비트가 낡은 판이어서 지금 코드로 지어 한 번 더
불렀다(아래 — 표의 P2 는 첫 호출의 값이다).

공식 바이너리 `8c033721…`(Windows) · `b7a26444…`(리눅스 — verify · 채점), trunc 는 볼륨의
`317f61dc…` — 셋 다 `cf05329` 의 코드로 지었다. trunc 는 스스로 짓지도 해시를 찍지도 않아, 바퀴
앞(11:59)과 뒤(16:00)에 볼륨을 재어 같은 값 · 같은 시각(01:41 UTC)임을 확인했다. `-Build` 는 주지
않았다(그 코드로 이미 지은 것을 쓴다). **판정 수가 바뀐 것은 Obs 하나다**(10 → 31 — YARA 미평가
④~⑧ · 재검사 ⑨~⑪). 2026-09-30 화면 마감 뒤 처음 도는 하네스 아홉(Sign · Guard · Panic · P10 · P6 ·
P8 · P2 · P5 · linux-verify)도 전부 섰다 — 낡은 문구 단정 여덟을 맞춘 뒤(`83a4caf`)다.

**P2 의 32비트만 낡은 판이었다.** P2 는 64비트와 함께 `remedy-x86.exe` 를 배포해 WOW64 검사 둘
(`wow64-tasks` · `wow64-content`)을 그것으로 돌린다. 첫 호출이 쓴 것은 2026-09-14 15:12 에 지은
`7440ccd3…` 였다 — 그때 묶음의 `-Build` 는 64비트만 지었고, P2 는 `-Build` 없이는 있는 것을 쓴다.
지금 코드로 32비트를 지어(`7e25c54c…` · 정적 링크 확인) P2 만 다시 불러 14/14 를 받았다
(`sweep-20261026-160049` · 662초 · WOW64 둘 통과). **`-Build` 가 32비트도 짓도록 고쳤다**(아래
"스스로 맞춘다") — 다음 바퀴부터는 `-Build` 한 번에 둘이 같이 선다.

| 하네스 | 판정 | 초 | 하네스 | 판정 | 초 |
|---|---|---|---|---|---|
| Sign | 9/9 | 10 | P10 | 10/10 | 110 |
| **Obs** | **31/31** | 12 | P10F | 11/11 | **470** |
| Guard | 8/8 | 6 | P6 | 50/50 | 131 |
| Panic | 10/10 | 317 | P8 | 18/18 | 113 |
| SlowStop | 11/11 | 72 | **P9** | 12/12 | **1122** |
| Demo | 58/58 | 169 | **P2** | 14/14 | **642** |
| Partial | 11/11 | 31 | linux-verify | 20/20 | 4 |
| P4 | 31/31 | 290 | linux-trunc | 7/7 | 42 |
| P5 | 23/23 | 88 | 채점 셋 | 3/3 | 6 |

**9.9분 길어졌다**(50.7 → 60.6) — P9 +181초 · P2 +148초 · P4 +87초 · Panic +57초 · P10F +44초가
대부분이다. 판정은 같다. 재지 않은 것을 설명하지 않는다.

P10 의 4번은 섰지만 상세 칸이 비었다(`exit=5 ·` 뒤가 빈다) — 사유를 고르는 거름이 화면 마감 전 꼴을
찾는다. 판정 영향은 없다(보고만).

##### 리눅스 다섯이 처음엔 `판정 못 읽음` 이었다 — 부르는 쪽 콘솔이 CP949 였다

첫 호출은 도구 실행 상한을 피하려고 새 `powershell.exe` 를 숨은 창으로 띄워 돌렸다. 리눅스 다섯이
전부 **`판정 못 읽음`**(종료 0)으로 섰고, 묶음은 **설계대로 그것을 실패로 셌다**(exit 1). 하네스는 끝까지
돌아 통과했다 — 다섯 다 종료 0 이고, 깨진 글자 속에 판정 줄(`통과 20 · 실패 0 · 못잼 0  (전체 20)` ·
`판정 7/7` · `채점 5 합격.`)이 있었다. 콘솔을 거치지 않는 산출물(`verify-linux.json` 20/20 · 채점 셋의
`apply-result.json` 합격)도 재호출과 같다.

원인은 **콘솔 인코딩**이다. WSL 이 내는 UTF-8 한글이 CP949 로 풀려 묶음의 판정 정규식이 그 줄을 못
읽었다. 첫 호출 세션의 인코딩은 기록하지 않았고, 둘이 그것을 가리킨다. 같은 방식으로 띄운 숨은
`-NoProfile` 탐침 세션의 `[Console]::OutputEncoding` 이 ks_c_5601-1987(CP949)이었다. 그리고 재호출 로그의
줄을 WSL 이 낸 꼴(LF — CRLF 는 `*>` 가 붙였다)로 다시 이어 그 UTF-8 바이트를 통째로 CP949 로 풀면, 첫
호출의 로그가 줄마다 재현된다 — 다른 것은 실행 번호 · 시각 · trunc 컨테이너 이름(`실행 기계`)과 trunc 의
진행 줄 하나뿐이다. 줄 끝 바이트가 CP949 의 앞 바이트 자리에 오면 줄바꿈까지 먹혀 두 줄이 붙는다
(exam-ldso 42줄 → 37줄). 09-14 바퀴는 리눅스 판정을 그대로 읽었고(그때 부른 콘솔이 UTF-8 을 풀었다),
재호출은 에이전트 도구 셸(UTF-8 콘솔)에서 돌았다.

- **숨은 창이나 `-NoProfile` 이 원인이 아니다.** 이 PC 의 시스템 코드 페이지가 949(ACP · OEMCP)이고
  콘솔 코드 페이지 재정의(`HKCU\Console` 과 그 아래 창별 키)도 PowerShell 프로필도 없어, 새 콘솔은
  보이든 숨든 CP949 로 뜬다. 사람이 일반 창에서 위 사용법대로 불러도 리눅스 다섯은 같은 식으로
  `판정 못 읽음` 이 된다(보이는 창에서 재지는 않았다 — 코드 페이지는 창이 보이는지와 상관없이 정해진다).
- 로그 파일의 꼴은 별개 설정이다. 첫 호출의 로그 20개는 모두 UTF-16LE(`FF FE` — `*>` 의 기본값)였고,
  09-14 와 재호출의 로그는 BOM 있는 UTF-8 이었다. 판정 읽기에는 무해하다(묶음이 BOM 을 보고 읽는다).
  다만 하네스가 예외로 끝나면 묶음이 덧붙이는 사유(`[하네스가 예외로 끝났다] …`)를 UTF-8 로 못박고
  있어 UTF-16LE 로그 안에서 깨졌다. 콘솔을 맞춰도 남는 자리다 — 로그 꼴은 `*>` 가 정하고, 처방을 둔
  탐침의 로그도 `FF FE` 였다. **고쳤다**(아래 "스스로 맞춘다"). 이번 바퀴에는 예외가 없었으므로 잃은
  것은 없다.
- 같은 세션에서 Windows 하네스 안의 로컬 네이티브 호출(`xtask static` 등) 출력도 로그에서 깨졌다(P4 ·
  P5 · P6 · P9 · P2). 그 호출은 종료 코드로만 판정하므로 무사했다. Windows 하네스가 문구를 단정하는
  remedy 출력은 호스트에서는 `StandardOutputEncoding = UTF8` 로 직접 풀고, 나머지는 게스트 안에서 읽어
  이 호스트의 콘솔을 거치지 않는다 — Windows 15개가 같은 세션에서 섰던 까닭이다. 게스트 쪽 인코딩은
  따로다. UTF8 을 지정하지 않고 원격 세션에서 `&` 로 받은 출력은 게스트의 CP949 를 탄다(아래 "원격
  세션은 한국어를 깨뜨린다"). `Assert-CanDestroy`(`VmSession.ps1` — `& $b resume --help 2>&1 | Out-String` 에 `-match "신뢰할 수
  없"`)가 그런 자리라, 이 가드는 걸리지 못할 가능성이 크다(이번 바퀴와 무관 · 판정 수 밖 · 보고만).

##### 그래서 묶음이 스스로 맞춘다 — 부르는 환경에 기대던 세 곳 (2026-10-26)

**부르는 사람에게 숙제를 남기지 않는다.** 처음 적은 처방은 *"묶음을 UTF-8 콘솔에서 불러라"* 였는데,
그것은 한 바퀴를 돌릴 때마다 사람이 기억해야 하는 전제다. 잊으면 통과한 하네스가 실패로 찍히고, 그
사실은 로그를 열어 봐야 안다. 환경에 기대던 세 곳을 묶음 안으로 들였다.

| 기대던 것 | 들인 자리 | 안 하면 |
|---|---|---|
| 콘솔이 UTF-8 이어야 WSL 의 한글 판정을 읽는다 | `Invoke-WithUtf8Console` 이 그 호출만 감싸고 되돌린다 (리눅스 다섯 · bookworm 빌드) | 통과한 리눅스 다섯이 `판정 못 읽음` (위) |
| 로그가 BOM 있는 꼴이어야 다시 읽힌다 | `$PSDefaultParameterValues['Out-File:Encoding']` 을 `utf8` 로 못박는다 | `oem`·`ascii` 로 둔 세션에서 판정을 다시 못 읽는다 |
| 32비트가 지금 코드여야 P2 의 WOW64 둘이 지금을 잰다 | `-Build` 가 `i686` 도 짓는다 | 그 검사 둘만 묵은 바이너리로 선다 |
| 예외 사유가 로그와 같은 꼴이어야 읽힌다 | `Get-LogEncoding` 이 로그의 BOM 을 보고 고른다 | 예외로 끝난 회차에 정작 이유를 못 읽는다 |

`*>` 는 `Out-File` 로 구현되어 **부른 세션의 기본 인코딩을 따른다** — 기본값(UTF-16LE)과 `utf8` 은 BOM
이 있어 묶음이 바로 읽지만, `oem`·`default`·`ascii` 로 둔 세션에서는 BOM 없는 CP949 로그가 되어 10-26
과 같은 실패가 되돌아온다(실측). 못박은 뒤 로그는 BOM 있는 UTF-8 이다. 하네스에도 물려가지만 하네스는
`Out-File` 에 늘 `-Encoding` 을 주고 파일 리다이렉션은 이 묶음에만 있어, 바뀌는 것은 이 로그들뿐이다.

**콘솔은 그 호출만 감싼다**(`Invoke-WithUtf8Console`). 세터가 콘솔 창 전체 — 부른 쪽 셸까지 — 의 출력
코드페이지를 바꾸므로, 전역으로 두면 한 바퀴가 중간에 죽을 때 부른 사람의 창이 UTF-8 로 남는다.
호스트의 CP949 네이티브 출력을 읽는 자리도 있다(`Reset-Vm.ps1` 의 `vmrun listSnapshots` 이름 비교 —
지금 이름 넷이 전부 ASCII 라 무사하지만, 한글 이름이 생기면 전역 변경에 걸린다). 끝나면 되돌리므로
Windows 단계와 부른 쪽 세션은 부른 그대로를 본다(`before=949 after=949` 실측). **이미 UTF-8 이면
손대지 않는다** — 콘솔이 없는 프로세스에서 세터가 던지므로, ACP 가 65001 인 기계에서 멀쩡한 단계를
실패로 만들지 않기 위해서다. 맞추기에 실패하면 삼키지 않고 올려, 한 바퀴가 그 단계를 예외(99)로 적는다.

건지지 못하는 한 부류가 남는다 — **`wsl.exe` 자신의** 오류 문구는 UTF-8 이 아니라 UTF-16LE 라 949 든
65001 든 로그에서 읽히지 않는다. WSL 이 뜨지 않은 회차의 사유는 종료 코드로만 안다(판정 집계는
무사하다 — 판정 줄이 아예 없고 종료 코드가 0 이 아니므로 실패로 바르게 센다).

실측(셋 다 일부러 CP949 숨은 창에서 · 같은 바이너리):

| 회차 | 돈 것 | 판정 | `verdict_read` | 묶음 종료 |
|---|---|---|---|---|
| 고치기 전 `sweep-20261026-162144` | `exam-ldso` | `0/0` | `false` | 1 |
| 고친 뒤 `sweep-20261026-162345` | `exam-ldso` | **`1/1`** | **`true`** | **0** |
| 고친 뒤 `sweep-20261026-163120` | **리눅스 다섯** | **`30/30`** | 다섯 다 **`true`** | **0** |
| 적대 검증 반영 뒤 `sweep-20261026-165917` | **리눅스 다섯** | **`30/30`** | 다섯 다 **`true`** | **0** |

첫 두 회차의 로그는 고친 뒤에도 UTF-16LE(`FF FE`)였다 — 고친 것이 **파일 꼴이 아니라 푸는 쪽**이라는
근거다. 로그 꼴을 못박은 뒤로는 BOM 있는 UTF-8 이고 판정은 같다.
`-Build` 쪽은 `-Only Sign -Build -SkipLinux` 로 쟀다(`remedy.exe (64·32비트) · 픽스처 2종` · Sign 9/9).
그 회차가 **공식 x64 를 다시 지어 해시가 바뀌었다**(`8c033721…` → `f574e093…`). 코드는 그대로다
(`cf05329` 와 HEAD 사이에 `crates/` 변경이 없다) — 같은 소스의 다른 빌드다. `.cargo/host.yml` 의 해시도
같은 회차에 고쳤다.

**32비트를 더한 것이 매번 되짓게 만들지는 않는다.** 두 타깃을 번갈아 두 바퀴 지어 봤더니 넷 다
0.7초 무동작이고 해시도 그대로였다 — 타깃끼리 서로 무르게 하지 않는다. 16:27 의 재빌드는 한 번뿐인
일로 보이고(그날 i686 을 여섯 주 만에 처음 지었다), **원인을 가려내지는 않았다.** 그래도 채점 증거를
내는 바퀴에 `-Build` 를 주지 않는 쪽이 안전하다 — 되지으면 증거의 `binary_sha256` 과 어긋난다.
예외 사유 쪽은 **실제로 예외를 내서** 쟀다. `-Only Guard -VmAddress 192.0.2.1`(라우팅 불가) — `Guard`
는 `Reset-Vm` 없이 `Connect-LabVm` 만 부르므로 VM 을 켜거나 되돌리지 않고 10초 안에 선다. 결과
`exit=99` · 로그 꼬리의 `[하네스가 예외로 끝났다] WinRM(5985) 에 접속할 수 없다. …` 가 묶음 자신의
`ReadAllLines(…, UTF8)` 로 읽힌다. 같은 로그에 옛 방식(UTF-8 못박기)으로 붙이면 **읽힌 줄 0** 이다.
UTF-16LE 로그에서도 같은 결과를 받았다(`sweep-20261026-165521`).

> `Connect-LabVm` 이 죽은 주소에서 `vmrun` 이 말한 주소로 바꿔 붙기는 하지만, 그 폴백은
> `Get-LabVmAddress` 가 **실행 중 vmx 가 정확히 하나일 때만** 주소를 주므로 둘 이상 떠 있으면 죽어
> 있다. 그래서 이 트리거가 값싸게 선다.

#### 실측 — 2026-09-14 (네 번째), **316/316** · 20개 · **50.7분**

`Demo` 를 목록에 넣고 처음 돈 바퀴이고, **v1 완료 조건 5번**이 여기서 섰다.
그리고 **예상이 또 빗나갔다** — 2.4분 길어진다고 적었는데 이전보다 **1.1분
짧았다.**

| 하네스 | 판정 | 초 | 하네스 | 판정 | 초 |
|---|---|---|---|---|---|
| Sign | 9/9 | 8 | P10 | 10/10 | 112 |
| Obs | 10/10 | 10 | P10F | 11/11 | **426** |
| Guard | 8/8 | 7 | P6 | 50/50 | 113 |
| Panic | 10/10 | 260 | P8 | 18/18 | 96 |
| SlowStop | 11/11 | 71 | **P9** | 12/12 | **941** |
| **Demo** | **58/58** | 159 | **P2** | 14/14 | **494** |
| Partial | 11/11 | **29** | linux-verify | 20/20 | 3 |
| P4 | 31/31 | 203 | linux-trunc | 7/7 | 35 |
| P5 | 23/23 | 72 | 채점 셋 | 3/3 | 5 |

**`Partial` 이 140 → 29초다.** 111초가 어디로 갔는지 **모른다** — 판정은
11/11 로 같고, 그 사이 바뀐 것은 바로 앞에 `Demo` 가 들어간 것뿐이다.
재지 않은 것을 설명하지 않는다.

##### 화면을 바꾼 세 커밋이 처음 지났다

`51e9e36`·`4d548b3`(거부된 자리를 화면에) 와 `5d1449c`(사유를 두 언어로) 가
하네스를 지난 첫 바퀴다. 그 문구를 **정규식으로 단정하는 셋**이 전부 그대로
섰다 — 한국어를 한 글자도 바꾸지 않았다는 근거가 여기서 실측된다.

| 읽는 곳 | 무엇을 단정하나 | 판정 |
|---|---|---|
| `Invoke-ObsVerify` | `접근이 거부된 디렉터리` · `전부 존재하지 않아` | 10/10 |
| `Verify-P4` (P4 안) | `subject '…' 는 수집되지 않았다` | 31/31 |
| `trunc-verify.sh` (linux-trunc) | `수집이 상한에 걸려 잘렸습니다` | 7/7 |

> **2026-10-26 — 이 표의 아래 둘은 2026-09-30 화면 마감(합쇼체) 뒤에도 옛 꼴을 찾고 있었다.**
> trunc 는 맞추기 전 회차가 실패(6/7)로 드러냈다. `Verify-P4` 는 미수집을 **세는** 쪽이라 돌았다면
> 늘 0건이 되어 실패할 수 없었다(공허한 단정 — 2026-09-30 뒤 P4 는 맞추기 전에 한 번도 돌지 않았다). 둘 다
> 맞췄다 — trunc 는 `…잘렸습니다` 로, P4 는 옛 꼴과 지금 꼴(`…않았습니다`)을 다 센다. 판정 trunc
> 7/7(볼륨 바이너리 `317f61dc…`) · P4 31/31(공식 바이너리 `8c033721…`).

#### 실측 — 2026-09-14 (세 번째), **258/258** · 19개 · **51.8분**

`deny()` 치환 열넷(거부를 셀 때 **언제나 자리를 남긴다**)이 처음 지난 바퀴다.
**판정이 하나도 바뀌지 않았다** — 논리적으로 같은 치환이었음을 한 바퀴가
확인했다.

| 하네스 | 판정 | 초 | 하네스 | 판정 | 초 |
|---|---|---|---|---|---|
| Sign | 9/9 | 8 | P10F | 11/11 | **440** |
| Obs | 10/10 | 22 | P6 | 50/50 | 116 |
| Guard | 8/8 | 9 | P8 | 18/18 | 99 |
| Panic | 10/10 | 296 | **P9** | 12/12 | **933** |
| SlowStop | 11/11 | 72 | **P2** | 14/14 | **502** |
| Partial | 11/11 | 140 | linux-verify | 20/20 | 4 |
| P4 | 31/31 | 230 | linux-trunc | 7/7 | 38 |
| P5 | 23/23 | 74 | 채점 셋 | 3/3 | 4 |
| P10 | 10/10 | 117 | | | |

**이 표에 `Demo` 는 없다** — 같은 날 나중에 목록에 더했다(위 §시연 대본).
판정 수는 맞혔다(**20개 · 316/316**). 시간은 틀렸다 — *"약 2.4분 길어진다"*
고 적었는데 위 네 번째 바퀴가 **1.1분 짧았다.**

##### 거부 갈래가 그대로 선다

```text
P2   observation-lock  정상 규칙 507건·거부 0·exit 0 / 잠금 규칙 0건·거부 1·exit 6
Obs  접근이 거부된 디렉터리 열기 1회 (관리자 권한으로 다시 돌리십시오)
```

##### Reset-Vm 의 두 단계도 매번 선다

| 단계 | 회차 | 실패 |
|---|---|---|
| Store 갱신 끄기 (`AutoDownload=2`) | **8** | 0 |
| 낡은 `remedy.exe` 경고 | **8** | — |

경고가 여덟 번 다 뜬 것은 정상이다 — 스냅샷의 `bin\\remedy.exe` 는 08-23 판이고
**하네스는 저마다 자기 것을 배포**하므로 그 경고는 손 프로브에게만 하는 말이다.

**P9 와 P2 가 절반이다**(26분). 리눅스 다섯은 합쳐 45초다 — 데워진 컨테이너에
픽스처가 작다.

##### 시간은 사실상 그대로다 (54 → 53.7분)

| 하네스 | 첫 바퀴 | 이번 | 차 | 왜 |
|---|---|---|---|---|
| **P10F** | 497 | **436** | **−61** | 증명 창 −30초(확정) + 재부팅 대기 개선 |
| **P9** | 978 | **1003** | **+25** | 재부팅을 **제대로** 기다리게 된 대가 |
| Panic | 286 | 329 | +43 | 손댄 곳 없음 — **회차 편차** |
| Partial | 156 | 133 | −23 | 〃 |
| P4 | 248 | 229 | −19 | 〃 |

**P10F 에서 번 것을 P9 가 도로 쓴다.** 그리고 손대지 않은 `Panic` 이 혼자 43초
움직였다 — **이 측정의 편차는 ±40초쯤**이라는 뜻이고, 그보다 작은 차이를 두고
"빨라졌다" 고 말할 수 없다. 확정적으로 줄어든 것은 증명 창의 30초뿐이다
(산술이 보장한다: 40초 → 10초).

**얻은 것은 시간이 아니라 정확성이다.** 두 하네스가 이제 재부팅이 실제로
시작된 것을 보고 나서 잰다.

##### 원인을 찾았다 — Store 앱이 갱신 중이었다 (2026-09-14)

경로를 남기게 한 다음 회차에서 곧바로 잡혔다.

```text
win10x64-program-files   denied_dirs=4
  -> C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.2606.0.0_neutral_split.language-ko_8wekyb3d8bbwe
  -> C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.2606.0.0_neutral_split.scale-100_8wekyb3d8bbwe
  -> C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.2606.0.0_x64__8wekyb3d8bbwe
  -> C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_2021.2606.0.0_neutral_~_8wekyb3d8bbwe
```

회차가 끝난 뒤 그 자리를 보면 **버전이 다르다.**

| 거부된 폴더 | 회차 뒤에 있는 폴더 |
|---|---|
| `…WindowsCalculator_11.`**`2606`**`.0.0_…` | `…WindowsCalculator_11.`**`2607`**`.0.0_…` |

수집이 도는 동안 Store 가 계산기를 `2606` → `2607` 로 갈아 끼웠고, **교체
중이던 옛 폴더가 열리지 않았다.** 세 회차의 수가 2 · 1 · 4 로 달랐던 것도
이것으로 설명된다 — 그때그때 교체가 어디까지 갔는지가 달랐다.

**제품 결함이 아니다.** remedy 는 못 읽은 것을 못 읽었다고 셌고, P2 는 그
스냅샷을 통과로 세지 않았다. 둘 다 설계대로다. `WindowsApps` 는 평소에는
관리자 세션에서 열린다(회차 뒤 확인: 하위 191개 · 계산기 넷 전부 열림).

##### 랩의 Store 갱신이 꺼져 있지 않다

`Disable-LabUpdaters.ps1` 은 Windows Update · WaaSMedic · Chrome 계열을
끄지만 **Store 앱 갱신은 다루지 않는다.** 회차 뒤 상태:

| 무엇 | 상태 |
|---|---|
| `HKLM\SOFTWARE\Policies\Microsoft\WindowsStore` | **없다** (`AutoDownload` 정책이 서 있지 않다) |
| `InstallService` · `AppXSvc` · `ClipSVC` | 전부 `Running` (시작=Manual) |
| 갱신 계열 예약 작업 | 21건 중 **9건이 켜짐** |

되돌릴 때마다 스냅샷 시점의 앱으로 돌아가므로, 부팅 뒤 Store 가 다시 갱신을
시도한다 — **매 회차 재현되는 이유**다.

##### 그래서 되돌릴 때마다 Store 갱신을 끈다 (2026-09-14 결정)

정책 키 하나가 답이었다.

```text
[*] Store 갱신 끄기
    OK   AutoDownload=2 (Store 앱 자동 갱신 끔)
```

| | 정책 없음 | **정책 있음** |
|---|---|---|
| `denied_dirs` | 4 | **0** |
| P2 판정 | 13/14 (미결 1) | **14/14 · 미결 0** |
| program-files 파일 수 | 44,234 (교체 중) | **44,667** |
| 수집 시간 | 309.0초 | **278.7초** |

**`Disable-LabUpdaters.ps1` 이 아니라 `Reset-Vm.ps1` 에 넣었다.** 그 스크립트는
이미지를 손질할 때 **한 번** 도는 것이라 거기 더하면 `remedy-lab-base-v4` 를
다시 떠야 효과가 난다. 복원은 정책 키를 스냅샷 시점으로 되돌리므로,
**되돌린 자리에서 매번 심는 편**이 값싸고 스냅샷이 낡아도 유효하다 — 게스트
시계를 거기서 맞추는 것과 같은 성격이다.

복원 직후에 심어도 늦지 않다는 것은 실측 순서가 보였다: **복원 → 정책 →
P2** 로 돌려 14/14 가 나왔다.

**예약 작업으로는 막을 수 없었다.** `Disable-LabUpdaters.ps1` 이
`\Microsoft\Windows\InstallService\` 아래 다섯을 이미 껐고 회차 뒤 확인에도
전부 `Disabled` 인데, **그런데도 Store 는 앱을 갈아 끼웠다** — 그쪽은 예약
작업이 아니라 서비스(`InstallService`·`AppXSvc`)가 직접 한다.

**막지 못해도 회차는 돈다.** 이것은 소음을 줄이는 손질이지 판정의 전제가
아니다 — 실패하면 한 줄로 알리고 넘어간다. 정말 갱신이 끼어들면 그때는
`denied_paths` 가 어느 폴더였는지 말한다.

#### 세우며 밟은 것 셋

| 무엇 | 어떻게 드러났나 |
|---|---|
| `wsl`·`docker` 도 stderr 를 쓴다 | cargo 와 같은 함정. `Stop` 아래에서 한 바퀴가 첫 단계에서 멈췄다 |
| `Invoke-SignVerify` 는 `-VmAddress` 를 받지 않는다 | VM 을 안 쓰는 하네스라 인자 오류로 죽었고, **스크립트가 그것을 예외 99 로 잡아 실패로 셌다** — 설계가 첫날 일했다 |
| `@( List[object] )` 를 `[pscustomobject]` 에 넣으면 죽는다 | PowerShell 5.1. **표를 다 찍은 뒤에** 죽어 성공처럼 보이고 보고서만 없었다 |

### 한 바퀴 — 열셋 (2026-09-12)

기존 여덟에 09-11 에 더한 다섯을 붙여 **한 번에** 돌렸다. 다섯이 같은 랩에서
감염·서비스·ACL·`C:\Windows\Temp` 를 건드리므로, 따로 돌아 통과하는 것과 함께
돌아 통과하는 것은 다른 말이다.

| | 하네스 | 판정 |
|---|---|---|
| 여덟 | P2 14 · P4 31 · P5 23 · P6 50 · P8 18 · P9 12 · P10 10 · P10F 11 | **169** |
| 다섯 | Partial 10 · Guard 8 · Sign 9 · Obs 5 · Panic 10 | **42** |
| | | **211/211** |

**여덟의 판정은 하나도 달라지지 않았다.** 끝난 뒤 랩에 잔재가 없는 것도 확인했다
(`bin` 은 `remedy.exe` 하나, 실험 폴더 없음, `C:\Windows\Temp` 깨끗, 실험
서비스 없음).

그 확인에서 **둘이 걸렸다** — `Invoke-GuardVerify` 가 배포한 룰을,
`Invoke-PartialVerify` 가 상태·산출 폴더를 두고 왔다. 다음 회차의 0절이 지우기는
하지만 그때까지 랩에는 남의 격리물과 저널이 놓여 있다. **치우는 것은 만든 쪽의
몫이다.** 고치고 둘을 다시 돌려 같은 판정과 깨끗한 랩을 확인했다.

### 크래시 — `Invoke-PanicVerify.ps1`

7 은 *도구가 깨진 것*이고 5 는 *도구가 일부러 멈춘 것*이다. 무인 배포의 후속
조치가 달라서 나눠 두었다 — 앞은 룰을 보고 뒤는 개발자에게
`logs/crash-*.txt` 를 보낸다.

```powershell
.\testbed\harness\host\Invoke-PanicVerify.ps1
```

**재려던 것은 `panic = "abort"` 다.** 배포 프로필은 되감지 않고 죽으므로 훅이
없으면 종료 코드 대신 OS 의 값(`0xC0000409`)이 나간다 — 2026-09-07 에 실제로
그랬고 그래서 훅을 세웠다. 그런데 그 훅이 abort 프로필에서 정말 도는지는 아무도
보지 않았다: 패닉을 일으키는 `REMEDY_PANIC_TEST` 가 `cfg(debug_assertions)`
아래라 개발 빌드에서만 통했기 때문이다.

그래서 **릴리스 프로필에 `-C debug-assertions=on` 만 얹어** 짓는다. `panic =
"abort"` 도 최적화도 훅도 정적 CRT 도 배포되는 것과 같고 그 cfg 블록만 켜진다. (`RUSTFLAGS` 는
`.cargo/config.toml` 의 `rustflags` 를 덮어쓰므로 `+crt-static` 을 함께 준다 — 2026-11-18 전의 측정은 CRT 를 동적으로
링크한, 배포와 다른 빌드였다.)
**릴리스에 `REMEDY_PANIC_TEST` 를 여는 길은 택하지 않았다** — 방어 도구의
배포본에 '일부러 죽는 스위치' 를 두는 것은 얻는 것보다 잃는 것이 크다.

**공유 산출물을 건드리지 않는다.** `--target-dir` 로 임시 폴더에 짓고 랩에는
`remedy-panic.exe` 라는 다른 이름으로 두었다가 끝에서 지운다. 같은 자리에 두면
다음 하네스가 그것을 집는다.

**2026-09-11 실측 — 판정 10/10.**

| 무엇 | 관측 |
|---|---|
| 종료 코드 | **7** (한국어·영어 둘 다) — `0xC0000409` 가 아니다 |
| 화면 | `내부 오류 — 도구 자체가 멈췄다. 기계는 이 시점까지의 저널 상태 그대로다` |
| 어디서 | `crates\remedy-cli\src\tee.rs:80:9` |
| 기록 | `crash-<시각>-<pid>.txt` 가 남고 **화면이 그 자리를 가리킨다** |
| 음성 대조 | 환경변수 없이는 죽지 않는다 (exit=4 — 없는 회차를 물었으니 사용법 오류) |

#### 이 방법이 재지 *못하는* 것

**"배포 빌드로 쟀다" 고는 못 한다.** `is_dev_build()` 가 곧
`cfg!(debug_assertions)` 이라, 패닉 스위치가 있는 순간 제품은 자기를 개발
빌드로 분류한다(화면 첫 줄이 `개발 빌드다` 로 바뀐다). **둘은 구조적으로
동시에 성립하지 않는다.** 잰 것은 *"abort 프로필에서 훅이 7 을 내는가"* 이고,
그 답은 예다. 남은 것은 진짜 버그로 인한 패닉이고 그것은 퍼징의 몫이다.

### 관측 불완전 — `Invoke-ObsVerify.ps1`

6 은 0 에서 떼어 낸 코드다. 무인 배포에서 0 은 *"이 PC 는 깨끗하다"* 로 읽히고
그대로 종료되는데, **아무 곳도 열어 보지 못한 실행도 0 을 냈다**(관측 01 D2).

```powershell
.\testbed\harness\host\Invoke-ObsVerify.ps1 [-Build]
```

룰 셋은 **파일로 두지 않고 스크립트가 만든다** — 처음 셋은 `scan_roots` 만 다르고,
YARA 갈래 다섯은 같은 파일 위에서 본문 상한 · 룰 이름 · 술어 모양만 다르다(룰 파일
`scripts\rules\obs.yar` 하나). 짧은 YAML 여럿을 저장소에 두는 것보다 한자리에서
읽히는 편이 낫고, 리눅스 캡처도 같은 방식으로 실험 룰을 만든다. `scan` 과 `verify`
만 부르므로 계획도 치료도 하지 않는다 — 다만 `verify` 는 판정을 내면 우리 재검사
예약(RunOnce `remedy-verify`, 있다면)을 지운다(자기 흔적 규칙 2 — 판정 전에 4 · 5 로
멈추면 그대로 둔다 · 1.37.0 까지는 시작할 때 지웠다). 이 하네스의 `verify` 는 판정을
내므로, 재부팅 회차를 재려고 예약을 걸어 둔 VM 에서는 이 하네스를 먼저 돌리지 않는다.

**음성 대조가 핵심이다.** *하나만* 없는 회차가 **0** 을 내는 것을 함께 재지
않으면, 6 이 나왔다는 사실만으로는 아무것도 말할 수 없다 — 코드가 *"일부가
없는 것은 정상일 수 있다"* 고 적어 둔 자리이고, 그것이 깨지면 멀쩡한 회차가
전부 붉어진다.

**2026-09-11 실측 — 판정 5/5.**

| 선언한 자리 | 결과 |
|---|---|
| 둘 다 없다 | **6** · `전부 존재하지 않아 … no-such-place-1 · no-such-place-2` |
| 하나만 없다 | **0** · `위협이 발견되지 않았습니다` |

#### 접근 거부 갈래 — 원인이 둘이었다 (2026-09-13)

| 무엇 | 결과 |
|---|---|
| 잠긴 폴더 | **6** · `접근이 거부된 디렉터리 열기 1회` |
| 잠긴 파일 | `artifacts.json` 에 **실리지 않았다** |

**이틀이 걸렸고 까닭은 원인이 둘이었기 때문이다.** 09-11 에는
*"`SeBackupPrivilege` 때문"* 이라고 적었는데 **절반만 맞았다** — 특권을
전부 끄고도(활성 특권 0개) 거부 폴더가 열렸다. 랩의 관리자 토큰은 **두 길**
로 ACL 을 지나간다.

| 길 | 막는 법 | 확인한 방법 |
|---|---|---|
| **소유권** — 소유자가 `BUILTIN\Administrators` 면 DACL 에 허용이 하나도 없어도 연다 | `icacls /setowner` 로 SYSTEM 에게 | 상속을 끊고 SYSTEM 만 남겨도 열렸다 |
| **특권** — `SeBackupPrivilege` 등이 ACL 을 우회한다 | 자식에서 전부 끈다 | 소유자를 넘겨도 특권이 켜져 있으면 열렸다 |

그래서 픽스처는 **셋을 함께** 건다 — 상속 끊기 · SYSTEM 만 허용 · 소유자도
SYSTEM. 그리고 remedy 는 `guest/Run-Denied.ps1` 이 **특권을 전부 끈 뒤 자식
으로** 띄운다(자식이 그 상태를 물려받는 것은 실측으로 확인했다).

**부모 세션에서 끄지 않는다.** WinRM 세션은 프로세스를 재사용하므로 거기서
끄면 뒤이은 정리(`takeown`)가 `SeTakeOwnershipPrivilege` 를 잃어 실패한다.
끄는 범위를 자식 하나로 가둔다.

**전제도 판정에 넣는다** — 소유자가 SYSTEM 인지, ACL 조차 못 읽는지. 픽스처가
조용히 무력해지면 그 회차는 아무것도 재지 못한 채 초록이 되기 때문이다.
정리는 `takeown` 으로 소유권을 되찾은 뒤에야 된다.

#### YARA 미평가 갈래 — 결정 2026-10-26

YARA 를 재지 못하면 6 이다 — **레코드의 매치를 갈랐을 때만.** 같은 파일
(`obs-yara\probe.txt` · 표지 한 줄 + 4 KiB)과 같은 룰 파일 위에서 갈래 하나씩만
바꾼다.

| | 무엇 | 결과 |
|---|---|---|
| ④ | 본문이 상한(`max_size: 1KB`)에 걸렸다 | **6** · `YARA 규칙 1개를 평가하지 못했습니다` · 미해소 `상한 1024 바이트를 넘어` · 회차 로그에도 |
| ⑤ | 같은 파일 · 본문이 담겼다(`1MB`) | **2** — ④ 의 진실은 *있다* 였다 |
| ⑥ | 본문은 담겼고 룰이 안 맞는다 | **0** · 주의 없음 |
| ⑦ | ④ 처럼 못 쟀는데 형제 술어가 이미 거짓(YARA 가 앞) | **0** · 미평가 주의 없음 |
| ⑧ | ④ 처럼 못 쟀는데 확정 제외 | **0** · 미평가 주의 없음 |

**2026-10-26 실측 — 판정 22/22**(공식 바이너리 `4909864d…` · 랩 VM). ⑦ 은
첫 구현(평가를 시도했으면 센다), ⑧ 은 두 번째 구현(조건만 본다)에서 6 이 났다 —
리눅스 컨테이너 판으로 두 번째 바이너리를 돌려 ⑧ 이 지는 것을 확인했다.

#### 재검사 갈래 — 결정 2026-10-26

재검사(`verify --run`)도 관측 완전성을 본다. ①(선언한 자리가 전부 없다 · `obs-missing`) ·
④(본문 상한 · `obs-yara-cap`) · ③(하나만 없다 · `obs-partial`)의 룰을 그대로 재검사로
부르고(번호는 스크립트 머리말의 표), `--run` 이 치료 전 증거를 읽을 계획은 빈 것을 심는다(증거 0 — 남은 증거
갈래는 서지 않는다). 재검사는 ④ 의 회차 로그 판정 **뒤에** 돈다 — 같은 사유 줄을
로그에 남기므로, 앞에 돌리면 ④ 의 *"회차 로그에도"* 가 재검사 로그로 채워진다.

| | 무엇 | 결과 |
|---|---|---|
| ⑨ | ① 을 재검사로 | **6** · `치료를 확인하지 못했습니다` · 기록 `incomplete` · 못 본 자리 |
| ⑩ | ④ 를 재검사로 | **6** · 미해소 `상한 1024 바이트를 넘어`(화면 · 회차 로그) · 기록에 못 잰 규칙 |
| ⑪ | ③ 을 재검사로 | **0** · `치료 성공` · 기록 `clean` — 관측 필드 없음 |

그 전에는 ⑨ ⑩ 이 0 *"치료 성공"* 이었다. ⑩ 의 미해소 블록은 재검사가 버리던
목록이다 — 재부팅 회차에는 회차 로그가 유일한 화면이다.

**2026-10-26 실측 — 판정 31/31**(공식 바이너리 `8c033721…` · 랩 VM). ⑨ ⑩ 의 기록은
`incomplete` · 6 에 각각 못 본 자리(`missing_roots`) · 못 잰 규칙(`unevaluated_rules`)을
싣고, ⑪ 의 줄에는 `observation` 이 없다 — 온전한 회차의 줄은 전과 같다.

### 오래 도는 도구 — `Invoke-SlowStopVerify.ps1`

remedy 는 외부 도구를 **죽이지 않는다**(결정 2026-09-07). 처음에는 60초·300초
를 넘기면 자식을 죽였는데, `sc.exe` 는 요청을 SCM 에 넘기고 기다리는 껍데기라
**죽여도 서비스는 멈추는 중**이고 그때 저널에는 '실패' 가 남는다 — 기계는
치료됐는데 도구는 실패라고 말하는 것.

그 결정은 지금껏 **단위 시험으로만** 지켜졌다. 진짜로 오래 도는 도구를 랩에서
만들 수 없었기 때문이다.

```powershell
.\testbed\harness\host\Invoke-SlowStopVerify.ps1 [-Build]
```

`labsvc` 픽스처에 `--stop-delay-secs` 를 두었다. **정지 제어 핸들러 안에서**
잔다 — `ControlService`(= `sc.exe stop`)는 그 함수가 돌아올 때까지 막힌다.
밖에서 자면 `sc.exe stop` 은 곧 돌아오고 서비스만 천천히 멈춘다(아무것도 재지
못한다). 인자를 주지 않으면 0 이라 **기존 P8 하네스는 그대로다**(다시 돌려
18/18 확인).

> **2026-10-26 — 단정 문구를 화면 마감(2026-09-30, 합쇼체) 뒤의 것으로 맞췄다 · 판정 11/11**
> (공식 바이너리 `8c033721…`). `재평가가 답합니다` · `기다리다 끝났습니다: sc.exe stop` 을 찾고,
> 부정 단정 둘(뭉뚱그린 실패 · 거부 접두)은 옛 꼴과 지금 꼴을 다 잡는다 — 옛 꼴만 보던 동안에는
> 그 문구가 되돌아와도 지나갔다. 맞추기 전이었다면 9/11 이었다(이 회차의 화면에 옛 단정을 건 값).

**2026-09-12 실측 — 판정 6/6.**

| 무엇 | 관측 |
|---|---|
| 심장박동 | `치료 중 · 도구 sc.exe stop N초 · 경과 N초` — **59초까지** 올라간다 |
| 회차 | **60.3초** — 끊지 않고 기다렸다 |
| 종료 코드 | **3** (부분 실패) — `sc.exe` 가 1053 을 냈다 |
| 서비스 | 회차 뒤 `Stopped` — **죽이지 않아도 결국 멈춘다** |

#### 그래서 `sc.exe` 만 30초가 됐다 (2026-09-13 결정)

정지 지연을 70초·150초로 두고 재 보니 **둘 다 `sc.exe stop` 이 60.1초에**
돌아왔다. `ControlService` 가 60초에 포기하고 1053(*"빠르게 응답하지
않았습니다"*)을 낸다 — **그 60초가 `WARN_SHORT` 와 같은 값이었다.** 경고가
영영 뜨지 않는 값이었다는 뜻이고, `tool.rs` 가 예시로 들던 `sc.exe stop
65초` 는 일어날 수 없는 화면이었다.

**이 도구만 30초로 내렸다**(`WARN_SC`). SCM 이 손을 떼기 30초 전에 말해
주고, 뒤따라올 1053 을 예고한다. 다른 짧은 도구는 60초 그대로다 — 그쪽에는
OS 의 상한이 없다.

```text
치료 중 · 도구 sc.exe stop 30초 (상한 30초 넘음 — 끊지 않습니다) · 경과 30초
```

고친 뒤 다시 돌려 그 줄이 **30초부터 30번** 찍히는 것을 확인했다. 하네스는
`상한 넘음` 칸을 여전히 **판정이 아니라 관측으로** 적는다 — 상한은 앞으로도
바뀔 수 있고, 영영 빨간 줄이 될 판정은 두지 않는다.

#### 1053 은 실패로 세되 무엇이 일어났는지 말한다 (2026-09-13 결정)

SCM 이 포기하면 예전에는 이렇게만 말했다.

```text
실패 [1/1] 서비스 중지  HKLM\...\evil  거부됐다: sc.exe stop 가 실패했다 (종료 코드 1053)
```

**기계는 치료되는데 도구는 실패라고만 말하는 것**이다 — 결정 2026-09-07 이
막으려던 모양이, 우리가 죽여서가 아니라 SCM 이 포기해서 생긴 자리다. 실측에서
서비스는 그 뒤 멈췄다.

그래도 **성공으로 돌리지는 않았다.** 정말로 멈추지 않는 서비스를 '치료 완료'
로 보고하는 것이 방어 도구가 낼 수 있는 가장 나쁜 거짓말이기 때문이다.
**안전한 쪽으로 틀리고, 대신 사유가 무엇을 봐야 하는지 말한다.**

```text
실패 [1/1] 서비스 중지  HKLM\...\evil  기다리다 끝났다: sc.exe stop 을 SCM 이 60초까지만
기다리고 포기했다 (1053). 서비스는 아직 멈추는 중일 수 있다 — 재평가가 답한다
```

종료 코드는 **3(부분 실패) 그대로**다. 무인 배포의 계약도 스키마도 건드리지
않았다. 하네스가 그 문구를 판정 다섯으로 고정한다(위 화면은 그때의 것이다 — 2026-09-30 화면
마감에서 `…포기했습니다 … 재평가가 답합니다` 가 됐고, 하네스도 2026-10-26 에 그 문구로 맞췄다 ·
이 절 머리).

#### 접두도 사실이어야 한다 — `TimedOut` (2026-09-13)

사유 문장만 고쳤을 때 그 줄의 머리는 `거부됐다:` 였다.
`PlatformError::Refused` 는 *"할 수 있지만 하지 않기로 했다"* 는 뜻인데
**1053 에서 거부한 쪽은 아무도 없다** — 접두가 본문과 반대말을 하고 있었다.

그래서 `PlatformError::TimedOut` 을 더했다. 둘의 차이는 다음에 할 일이다.

| | 무슨 일인가 | 다음에 할 일 |
|---|---|---|
| `Refused` | 경계가 막았다. 그 뒤로 아무 일도 없다 | 사유를 없애야 한다 |
| `TimedOut` | 요청은 갔고 아직 진행 중일 수 있다 | **다시 봐야 안다** |

**판정은 그대로다** — 부르는 쪽에서는 둘 다 실패고 종료 코드도 3 이다.
바뀐 것은 사람이 읽는 한 줄뿐이다. 부류를 고르는 일도 호출부에서
`stop_reason()` 안으로 옮겼다 — 밖에서 고르면 같은 어긋남이 언제든 다시
생기고, 무엇보다 **시험이 물어볼 자리가 없다.**

`remedy` 가 상한에 걸려 자식을 죽이는 일은 없으므로(결정 2026-09-07) 이
변이는 **언제나 OS 쪽 상한**을 뜻한다. 지금 이것을 내는 자리는 1053 하나다.

**실측 2026-09-13 — 판정 11/11**, 회차 60.4초 · 종료 코드 3 · 서비스는 그 뒤
`Stopped`.

```text
실패 [1/1] 서비스 중지  HKLM\SYSTEM\CurrentControlSet\Services\remedy-lab-slowstop
기다리다 끝났다: sc.exe stop 을 SCM 이 60초까지만 기다리고 포기했다 (1053).
서비스는 아직 멈추는 중일 수 있다 — 재평가가 답한다
```

### 서명 검증 실패 — `Invoke-SignVerify.ps1`

종료 코드 5 의 마지막 갈래다. **VM 이 필요 없다** — `plugin verify` 는 파일을
읽어 해시를 견줄 뿐 기계를 만지지 않는다.

```powershell
.\testbed\harness\host\Invoke-SignVerify.ps1 [-Build]
```

**앵커를 파일에서 준다.** `--public-key` 를 쓰면 다시 빌드하지 않아도 된다 —
박힌 앵커(`REMEDY_TRUST_ANCHOR`)로 재려면 공유 릴리스 산출물을 앵커로
덮었다가 되돌려야 하는데, 그 파일은 다른 하네스가 전부 배포하는 것이라 한 번
오염되면 원인 없이 결과가 바뀐다(A8 이 그래서 `finally` 로 되돌린다).
앵커를 어디서 얻든 그 뒤의 검증 경로는 같다.

**키는 매번 새로 만드는 임시 키**이고 끝에서 지운다. 릴리스 키는 조직 절차가
필요한 일이라 여기서 다루지 않는다. 단 `-Package` 로 받은 꾸러미를 잴 때(rc 묶음의 `exit5-sign`)는 키를 만들지
않고, 그 꾸러미의 룰(배포 키로 서명된 그대로)을 실행 파일에 **박힌 앵커**로 확인한다.

**2026-09-11 실측 — 판정 9/9. 결함 없음.**

| 손댄 것 | 결과 |
|---|---|
| 손대지 않음 | **0** · `파일 3 개 — 매니페스트와 전부 일치` |
| 룰 한 바이트 | **5** · `rules/evilai.yar: 서명 이후 내용이 바뀌었습니다` |
| 룰 하나 더함 | **5** · `rules/extra.yar: 서명되지 않은 파일이 들어 있습니다` |
| 룰 하나 지움 | **5** · `rules/evilai.yar: 서명된 파일이 없습니다` |
| 서명 파일 삭제 | **5** · `서명되지 않은 플러그인일 수 있다` — **다른 문구** |
| 전부 되돌림 | **0** — 위 판정이 하네스의 망가뜨림이 아님을 증명한다 |

마지막 줄이 요점이다. 되돌려도 통과하지 않으면 위 다섯은 *손댐*이 아니라
*하네스가 꾸러미를 부순 것*을 잰 것이 된다.

### 보호 경로 가드 — `Invoke-GuardVerify.ps1`

종료 코드 5 의 세 갈래(상한 초과 · **보호 경로** · 서명 검증 실패) 중 보호
경로만 아무도 본 적이 없었다. 리눅스에는 `dir.delete_recursive` 가 없어
그쪽 캡처로는 밟히지 않는다.

```powershell
.\testbed\harness\host\Invoke-GuardVerify.ps1 [-Build]
.\testbed\harness\host\Invoke-GuardVerify.ps1 -Package <풀어 둔 remedy-windows-x64> -Refused   # 이번 판이 이 룰을 받지 않는가
```

`guest/lab-plugin-guard.yaml` 이 **capture 를 두 단계 얕게** 풀어 재귀 삭제
대상이 `C:\Windows` 가 되게 한다. 그 경로는 보호 목록에 **없고**, 막는 것은
*대상이 보호 디렉터리를 품고 있는가* 라는 다른 조건이다.

**순서가 안전장치다.** 드라이런을 먼저 불러 5 를 확인한 뒤에야 `--yes` 를
부른다 — 드라이런이 5 면 계획이 서지 않았다는 뜻이고 치료에 닿을 수 없다.
5 가 아니면 `--yes` 를 아예 부르지 않는다. 픽스처는 `%SystemRoot%\Temp` 에만
만들고 **System32 에는 아무것도 쓰지 않는다.**

**2026-09-11 실측 — 판정 8/8.**

| 무엇 | 관측 |
|---|---|
| 드라이런 · `--yes` | **둘 다 5** — 승인보다 가드가 먼저다 |
| 사유 | `[G6] … 읽기 상한 밖` **과** `[G6] … 보호 디렉터리 … 가 함께 사라진다` — **두 겹** |
| System32 | 4456 → **4456** |
| `C:\Windows` | 111 → **111** |
| 격리물 · 저널 | **0 · 0** — 아무것도 시작되지 않았다 |

**보고만**: 보호 디렉터리 이름이 `'c:\windows\system32'` 로 소문자다. 보호
목록이 대조용으로 접은 문자열만 들고 있기 때문이다(`protect.rs` 의 `dirs`).
경로가 대소문자 무관이라 오도하지는 않아 고치지 않았다 — 고치려면 원본과
대조용을 함께 들어야 한다.

**`-Refused`(2026-11-30 · 1.29.0)** — 이 룰은 서명이 없어 배포 앵커가 박힌 실행 파일은 받지 않는다. 그 갈래는 같은
룰을 `run --dry-run` · `run --yes` · `scan` · `verify` 에 주어 넷 모두 5 · 넷 모두 *이 룰 폴더에는 서명이 없어 쓰지
않았습니다* 문장 · 가드(G6) 사유 없음 · 결과 폴더 없음 · 위의 기계 칸 넷을 본다(11칸). 5 를 문장으로 묶는 까닭은 가드
중단도 5 이기 때문이다. 실측: 일회용 키 개발 꾸러미(1.29.0) **11/11** · 명령줄 관문이 없는 판에 대면 실패한다(공허하지
않다). 같은 날 앵커 없는 1.29.0 개발 빌드의 여덟 칸은
v1.28.0 꾸러미 회차와 이름 · pass · detail 이 모두 같았다. 그래서 rc 묶음은 이번 판의 엔진이 1.29.0 보다 낮으면(룰만
바뀐 출시가 싣는 옛 엔진) 이 단계를 돌지 않고 `해당 없음` 으로 적고, 그런 지난 공개본은 이 칸의 실패를 가르는 데 쓰지
않는다(`docs/개발-안내.md` "출시 검증").

### 부분 실패 — `Invoke-PartialVerify.ps1`

**종료 코드 0~7 은 무인 배포가 읽는 계약인데 3 만은 Windows 에서 한 번도
관측된 적이 없었다.** 2026-09-11 에 확인했다 — 콘솔 기준선은 0·1·2·4·5 이고
실기기 채점 여덟 건은 전부 1 이다. 리눅스는 컨테이너에서 읽기 전용 마운트로
일으켜 갖고 있었지만, 주력 플랫폼에는 그 화면도 그 저널도 없었다.

```powershell
.\testbed\harness\host\Invoke-PartialVerify.ps1 [-Build]
```

**하나만 실패시키는 방법이 요점이다.** 감염 폴더 안에 파일 하나를 두고
`FileShare::Read` 로 연 채 치료한다. **배타(`None`)로 열면 안 된다** — 백업
단계가 그 폴더를 읽어 격리 컨테이너에 담으므로, 읽지 못하면 백업에서 먼저
죽어 **부분 실패가 아니라 전체 실패**가 된다. 읽기만 허용하면 백업은 지나가고
삭제는 `FILE_SHARE_DELETE` 가 없어 공유 위반(`os error 32`)으로 진다 — 계획
7건 중 `폴더 삭제` 하나만 실패한다. 실제 상황과도 닮았다: 악성코드의 둘째
프로세스나 검사 중인 백신이 그 폴더의 파일을 쥐고 있는 자리다.

> **2026-10-26 — `되돌리지 않고 나머지를 수행했습니다`(화면 마감 뒤 문구)로 단정을 맞췄다 · 판정
> 11/11**(공식 바이너리 `8c033721…`). 맞추기 전이었다면 10/11 이었다(이 회차의 화면에 옛 단정을 건 값).

**2026-09-11 실측 — 판정 10/10. 계약이 전부 계약대로였고 결함은 없었다.**

| 무엇 | 관측 |
|---|---|
| 종료 코드 | **3** |
| 실패한 Action | `실패 [6/7] 폴더 삭제 … (os error 32)` — **하나뿐** |
| 나머지 | 멈추지 않고 **6건 수행** |
| stderr | `1건이 실패했습니다. 되돌리지 않고 나머지를 수행했습니다.` |
| 마무리 표 | `결과 : 일부 실패 (6건 수행 완료)` |
| 저널 | `{"rec":"outcome","seq":6,"outcome":"failed","reason":…}` |
| 되돌리기 | 잠금을 푼 뒤 `restore --yes` **종료 코드 0 · 6건 복원** |

**저널이 깨져 보이면 읽는 쪽을 먼저 의심할 것.** 처음 탐침에서 사유가
`?ㅻⅨ ?꾨줈?몄뒪媛…` 로 나와 인코딩 결함인 줄 알았는데, PowerShell 5.1 의
`Get-Content` 가 ANSI 로 읽은 것이었다. `[System.IO.File]::ReadAllLines(…,
[Text.Encoding]::UTF8)` 로 읽으면 한글이 온전하고 BOM 도 없다 — 제품은 옳게
쓰고 있었다.

#### 되돌리지 않는 하네스라 전제를 스스로 본다 (2026-09-14)

**이 하네스는 스냅샷을 되돌리지 않는다.** 앞선 것이 남긴 자리 위에서 돌고,
그때 계획이 조용히 달라진다. 09-13 한 바퀴에서 실제로 그랬다.

```text
실패 나머지는 멈추지 않고 수행됐다     수행 7건
판정 9/10
```

시연 기계를 준비하며 남은 `…AgentV12-we9i6` Defender 예외가 계획에 하나 더
들어와 8건이 됐고, `수행 6건` 을 기대하던 판정이 7건을 보고 빨개졌다.
**화면은 무엇이 잘못됐는지 말하지 않았다** — 사람이 로그를 파야 원인에 닿았다.

플러그인의 예외 규칙이 `value contains ${task.payload_dir}` 라 **내 경로를
접두사로 갖는 예외까지** 잡는다. `…AgentV12` 가 `…AgentV12-we9i6` 의 접두사인
것이 그날의 우연이었다.

**전제를 둘 더했다.**

| 무엇 | 언제 | 어떻게 |
|---|---|---|
| 랩에 남의 감염이 없는가 | 감염을 세우기 **전에** | Defender 예외(같은 `contains` 조건) · 예약 작업 · Run 키 · `Programs\MicrosoftResourcesAgent*` 폴더 |
| 계획이 **7건**인가 | 치료 뒤 | 화면의 `N건을 수행합니다`(1.21.1 까지는 `N 건`) |

앞의 것은 **판정이 아니라 중단**이다. 오염된 랩에서 나온 숫자는 통과든 실패든
아무것도 뜻하지 않으므로, 재지 않고 이름을 대며 멈춘다.

```text
[*] 전제 — 랩에 남의 감염이 없는가
랩에 앞선 회차의 감염 흔적이 1건 남아 있다. 이 위에서 재면 계획이 달라지고 판정이 뜻을 잃는다.
  Defender 예외  C:\Users\test\AppData\Local\Programs\MicrosoftResourcesAgentV12-we9i6
스냅샷으로 되돌린 뒤 다시 돌릴 것:  .\Reset-Vm.ps1
```

한 바퀴에서는 `판정 못 읽음 · exit=99 · 걸린 것: Partial` 로 나온다 —
**9/10 처럼 '거의 통과' 로 보이지 않는다.**

뒤의 것(계획 7건)은 앞의 목록이 놓친 자리를 잡는다. 내가 아는 흔적만 세는
검사는 언제든 불완전하지만, **계획 수는 플러그인이 실제로 본 것**이다.

**실측 2026-09-14** — 깨끗한 랩 **11/11**, 예외를 일부러 심은 랩에서 그
한 줄을 대며 중단.

##### 밟은 것 — `, $arr` 는 껍데기를 만든다

첫 판은 깨끗한 랩에서 *"흔적 1건 · `System.Collections.ArrayList`"* 를 냈다.
원격 블록이 `, $found.ToArray()` 로 돌려준 것이 **배열을 감싼 배열**이었고,
원격 경계를 건너오며 바깥이 풀려 껍데기 하나가 항목으로 세어졌다. 쉼표를 빼고
바깥의 `@()` 에 맡기면 빈 것·하나·여럿이 전부 옳다.

### 되돌리지 않는 하네스와 그 전제 — `Assert-NoForeignInfection`

**되돌리는 하네스가 있고 그렇지 않은 하네스가 있다.** 뒤쪽은 빠르지만 앞선
것이 남긴 자리 위에서 돌고, 그때 계획이 조용히 달라진다.

| 하네스 | 훑는 범위 | 남의 흔적에 걸리나 |
|---|---|---|
| `Sign` | VM 을 쓰지 않는다 | 아니다 |
| `Guard` | `%SystemRoot%\Temp\remedy-lab-guard` | 아니다 — 자기 전용 |
| `Obs` | `$LabRoot\no-such-place-*` · `obs-ok` · `obs-deny` · `obs-yara` | 아니다 — 자기 전용 |
| `Panic` | `C:\remedy-lab\panic-none` | 아니다 — 자기 전용 |
| **`Partial`** | `%LOCALAPPDATA%\Programs` | **그렇다** |
| **`Capture-Console`** | 〃 | **그렇다 — 산출물이 기준선이 된다** |
| **`New-InfectedSnapshot`** | 〃 | **그렇다 — 산출물이 코퍼스로 커밋된다** |

좁은 자리를 보는 넷은 검사를 달지 않았다. **재지 않는 것에 검사를 더하면
초록만 늘고 아무것도 보장하지 않는다.**

뒤의 셋은 `InfectedState.ps1` 의 `Assert-NoForeignInfection` 을 감염을 세우기
**전에** 부른다. 보는 것은 넷 — Defender 예외(플러그인과 **같은 `contains`
조건**) · 예약 작업 · Run 키 · `Programs` 아래 `preload.js` 를 가진 폴더.

**폴더 이름이 아니라 페이로드로 본다.** leaf 가 하네스마다 다르다
(`MicrosoftResourcesAgentV12` · `SystemSoftwareUpdaterV2-q5ty`) — 이름 패턴은
남의 것을 놓친다.

**판정이 아니라 중단이다.** 오염된 랩에서 나온 숫자는 통과든 실패든 아무것도
뜻하지 않는다.

```text
[*] 전제 — 랩에 남의 감염이 없는가
랩에 앞선 회차의 감염 흔적이 1건 남아 있다. 이 위에서 재면 계획이 달라지고 판정이 뜻을 잃는다.
  페이로드      C:\Users\test\AppData\Local\Programs\SomeoneElseAgent-zz9\preload.js
스냅샷으로 되돌린 뒤 다시 돌릴 것:  .\Reset-Vm.ps1
```

#### 재기 전에 본다 — 148초 뒤가 아니라

`Capture-Console` 에서는 처음에 B(감염) 절 앞에 두었는데, A 절 여덟이 그보다
앞이라 **148초를 쓴 뒤에야** 멈췄다. 세션이 열리는 첫 자리로 옮겨 **4초**가
됐다. `Write-Step`/`Write-Ok` 는 화면만 쓰므로 기준선에 줄이 늘지 않는다.

#### 이 검사가 잡지 *못하는* 것 (2026-09-14 실측)

**전제 검사를 통과하고도 계획이 달라지는 자리가 있다.** `Partial` 을 돌린
직후 `Capture-Console` 을 돌렸더니 계획이 **6건**이었다(기준선은 7건) —
`보안 제품 예외 목록 원복` 이 빠졌다.

흔적은 없었다. `Partial` 의 정리가 `Remove-MpPreference` 로 예외를 지웠고,
그 **직후** `Capture-Console` 이 같은 경로를 `Add-MpPreference` 했는데
그것이 목록에 서지 않았다. 배제한 것 둘:

| 의심 | 실측 |
|---|---|
| `Add-MpPreference` 자체가 막혔나 | **아니다** — 같은 랩에서 성공 |
| 상위 `…\Programs` 가 예외라 하위가 중복으로 무시되나 | **아니다** — 셋 다 레지스트리에 선다 |

**깨끗한 스냅샷에서 `Capture-Console` 단독으로 돌리면 7건이고 `diff 0` 이다.**
그러니 원인은 *같은 경로를 지운 직후 다시 더하는 것*이고, Defender 쪽 타이밍이다.

**캡처는 되돌린 뒤에 받을 것** — 이 검사는 흔적을 보지, Defender 의 속을
보지 않는다. 재지 못하는 것을 적어 둔다.

#### 감염을 세운 쪽도 말하게 했다 (2026-09-14)

위 6건 회차가 조용했던 두 번째 까닭은 `Set-InfectedState` 의 결과를
**아무도 읽지 않았다**는 것이다. 호출부 여섯이 전부 `| Out-Null` 이었고,
함수는 `Task` 만 확인했다.

두 곳을 고쳤다.

| 무엇 | 왜 |
|---|---|
| `Add-MpPreference` 뒤 **목록에 섰는지 읽어 확인** | 예외를 던지지 않고도 서지 않는 일이 있다. "등록했다" 와 "목록에 있다" 는 다르다 |
| `Excl` 이 참이 아니면 **함수가 throw** | 호출부 여섯이 `\| Out-Null` 이라 그쪽에 두면 같은 코드가 여섯 벌 생긴다. `Task` 를 확인하던 바로 그 자리다 |

경로 비교는 **후행 `\` 와 대소문자를 접는다** — Defender 가 준 그대로
돌려주지 않을 수 있다.

**실패를 실기기에서 일으킬 수단이 없어** 두 조각으로 나눠 실증했다.

| 조각 | 관측 |
|---|---|
| 등재 확인 (실기기) | 없는 경로 → `seen=False` · 대소문자·후행 `\` 가 달라도 → `seen=True` |
| throw (로직) | `$true` 는 지나가고, 나머지 둘은 경로와 사유를 대며 멈춘다 |
| 정상 경로 (`Partial` 전체) | **11/11** — 300ms 대기와 읽기가 붙어도 그대로 |

정책 키로 예외 변경을 막아 보려 했으나 **그 키는 그 기능을 막지 않았다** —
예외가 정상 등록됐고 throw 는 나지 않았다. 재현 수단으로 쓸 수 없다.

### 시연 대본 — `Invoke-DemoVerify.ps1`

점검표에서 **이 문서만 게이트가 없었다.** 낡아도 아무것도 울지 않는다.
09-13 리허설이 그 값을 보여 줬다 — 결론 장면(9단계)의 룰 두 판이 저장소에
없어 **대본을 따라 하면 마지막에서 막혔다.**

```powershell
.\testbed\harness\host\Invoke-DemoVerify.ps1 -Build
.\testbed\harness\host\Invoke-DemoVerify.ps1 -NoPrepare   # 이미 준비된 기계에서 — 1.29.0 이상의 -Bin 으로 세운 기계면 같은 -Bin 도(-DevPackage 로 세웠으면 그것도) 준다
.\testbed\harness\host\Invoke-DemoVerify.ps1 -Bin <꾸러미>\remedy.exe -DevPackage <New-DevPackage 의 -Out>   # 엔진 출시의 rc
```

#### 엔진 1.29.0 — 받은 실행 파일의 판으로 갈린다 (2026-11-30)

배포 앵커가 박힌 실행 파일은 엔진 1.29.0 부터 명령줄로 준 룰 폴더도 서명을 확인한다. 9 · 10단계의 시연 룰
(`testbed\demo\newthreat` · `php2shell`)은 testbed 전용이라 배포 키로 서명할 수 없으므로, `-Bin` 의 판(`--version` 의
수 — `VmSession.ps1` 의 `Test-CliRuleGate`)으로 세 갈래가 된다.

| 갈래 | 1~8단계(EvilAI) | 9 · 10단계 | 음성 칸 |
|---|---|---|---|
| 1.29.0 전 판 · `-Bin` 없음(`-Build`) | 저장소 사본 — 전과 같다 | 전과 같다 | `해당 없음` — 통과로 세지 않는다(화면 끝 · `not_applicable`) |
| 1.29.0 이상 · `-DevPackage` 없음(룰만 바뀐 출시의 점검) | 그 꾸러미의 서명된 `plugins\evilai-locust` | 돌지 않는다 — `out_of_scope` 에 까닭 | 잰다 |
| 1.29.0 이상 · `-DevPackage`(엔진 출시의 rc 묶음) | 그 꾸러미의 서명된 `plugins\evilai-locust` | 그 개발 꾸러미의 실행 파일과 같은 키로 서명한 시연 룰 — 명령 · 작업 폴더 · 칸은 그대로 | 잰다 |

음성 칸은 9단계의 가짜 감염을 세운 뒤 받은 실행 파일에 저장소의 서명 없는 새 위협 룰(`<랩 뿌리>\demo-unsigned\newthreat`)을
`run --yes` 로 준다 — 종료 5 · 그 룰 폴더의 서명 관문 문장 · 결과 폴더 없음 · 가짜 감염(Run 키 · 파일) 그대로를 함께 본다.
개발 꾸러미는 `New-DevPackage.ps1 -Rule evilai-locust -Extra testbed\demo\newthreat, testbed\demo\php2shell` 로 짓고, 그
실행 파일은 시연 폴더 밖(`<랩 뿌리>\demo-dev\remedy.exe`)에 둔다 — 시연 폴더의 `remedy.exe` 는 받은 그 파일 그대로다.
`-NoPrepare` 로 부를 때도 준비에 쓴 `-Bin`(과 `-DevPackage`)을 주어야 판을 안다 — 주지 않으면 저장소 빌드 갈래로 돌아 9 ·
10단계가 5 로 실패한다.

같은 칸 확인(2026-11-30 · 랩 VM):

| 회차 | 판정 | 견준 것 | 다른 칸 |
|---|---|---|---|
| v1.28.0 꾸러미 `-Bin` — 고치기 전 · 뒤 | 75/75 · 75/75 | 칸 75(이름 · state · detail — 회차 id 만 가림) · 명령 20 · 종료 코드 | 0 |
| `-Build` — 고치기 전 · 뒤 | 75/75 · 75/75 | 같다 | 0 |
| 개발 꾸러미 `-Bin` — 음성 칸 갈래 | 46/46 | 1~8단계 45칸을 v1.28.0 회차와 | `1 배포물` 의 파일 수 9 → 12(꾸러미의 서명 파일 둘 · `RELEASE.md`) |
| 개발 꾸러미 `-Bin -DevPackage` | 76/76 | 1~8단계 45칸을 v1.28.0 회차와 · 9 · 10단계 30칸을 `-Build` 회차와 | detail 셋 — `1 배포물` 의 파일 수 9 → 17(꾸러미 evilai 의 서명 파일 둘 · `RELEASE.md`, 새 위협 · PHP2Shell 의 서명 파일 둘씩, PHP2Shell 의 신원 사본 `plugin.yaml`) · 새 위협의 파일 목록(서명 파일 둘) · PHP2Shell 룰 셋의 파일 수 3 → 6(서명 파일 둘 · 신원 사본 `plugin.yaml`) |
| 위 회차 — `-Extra` 가 룰 파일만 베끼게 고치기 전 · 뒤 | 76/76 · 76/76 | 칸 76 · 명령 21 · 종료 코드 | `1 배포물` 의 파일 수 19 → 17(쓰지 않던 픽스처 사본 둘이 빠짐) |
| 명령줄 관문이 없는 판 | — | 음성 칸 | 실패한다(공허하지 않다) |

#### 기준선으로는 고정할 수 없다 (2026-09-14 실측)

처음에는 `console-doc` 으로 대본의 화면을 기준선과 견주려 했다. 돌려 보니
대조한 **134줄 중 57줄이 기준선에 없었다.** 겹치는데 서로 모르는 것이 아니라
**애초에 다른 시나리오**다.

| | 기준선(`Capture-Console`) | 대본(`New-DemoMachine`) |
|---|---|---|
| 작업 폴더 | `…\plugins\evilai-locust` | `…\demo\evilai` |
| 페이로드 leaf | `MicrosoftResourcesAgentV12` | `…V12-we9i6` |
| 페이로드 프로세스 | 돈다 → 계획 7건 | 안 돈다 → **6건** |

맞추려면 둘 중 하나를 거짓으로 만들어야 한다 — 대본이 시연 기계를 말하는데
화면은 랩 것이 된다. 그래서 화면 문자열을 통째로 견주지 않고, **대본이 무엇을
약속했는지**를 판정으로 잰다. 다른 하네스 열아홉과 같은 모양이다.

> **2026-10-26 — 8단계의 봉인 키 단정을 `…어떤 경우에도 첨부하지 마십시오`(화면 마감 뒤 문구)로
> 맞췄다 · 판정 58/58**(공식 바이너리 `8c033721…`). 같은 바이너리로 맞추기 전에 돈 회차는 57/58
> 이었다 — 그 단정 하나가 2026-09-30 전 문구(*…말 것*)를 찾고 있었다.

#### 실측 — 2026-09-14, 판정 58/59 · 실패 0 · 미실증 1

| 단계 | 무엇을 고정했나 |
|---|---|
| 1 배포물 | 파일 셋 · `--version` 0 · 사용법 **다섯 줄** · `--help-all` 에 종료 코드 **여덟** |
| 2 감염 | 작업 · Run 키 · 예외 · 페이로드 254B · LOLBin(`node.exe`) |
| 3 `scan` | **exit 2** · 계획 **6건** · 항목마다 뜻이 붙는다 · 격리와 원복 · 재시작 예고 · `plan.json` |
| 4 무인 | **exit 2** · `승인할 사람이 없습니다` · `--yes` 안내 |
| 5 승인·치료 | **exit 1** · 6/6 수행 · 마무리 표의 `restore`·`support-bundle` · NDJSON · 흔적 사라짐 |
| 6 `restore` | `--list` 가 회차를 찾는다 · 계획만은 **exit 2** · **복원 불가 고지** · 용량 · 복원 0 · 시각·권한·예외까지 |
| 7 `verify` | `run` **exit 1** · RunOnce 예약 · `verify` **exit 0** · "판정이 재현되지 않는다" |
| 8 `support-bundle` | **exit 0** · 5건 담김 · **일부러 담지 않은 것** 둘과 그 까닭 · 보내기 전 고지 |
| 9 **룰만 배포** | 재료 셋이 배포돼 있다 · 틀린 룰 **exit 4**(`collect_extra` · 설계 근거 · 경고) · 고친 룰 **exit 0** · 새 위협 `run` **exit 1** · 2건 · 흔적 사라짐 |

##### 9단계는 `state` 를 이어 쓴다

대본이 `--state-dir .\state` 를 앞 단계와 **같은 자리**로 적었다. 회차가
쌓인 state 에서도 새 회차가 서는지가 *"코어는 손대지 않는다"* 는 주장의
일부이므로 지우지 않는다. (이 단계를 단독으로 쟀을 때는 깨끗한 state 가
필요해 지우고 시작했는데, 이어 붙인 지금은 지우면 대본대로가 아니다.)

#### 5단계는 재지 못한다

대화형 승인은 **게스트 콘솔에서만** 뜬다. 원격 세션에서 stdin 을 리다이렉트하면
"승인할 사람이 없습니다" 로 거절하고, 하지 않으면 WinRM 호스트의 콘솔 핸들을
물려받아 멈춘다(대본 부록 B). **`미실증` 으로 남긴다** — 치료 자체는 `--yes` 로
대신 돌려 6~8 단계가 이어지게 하되, 승인 *화면*을 봤다고 세지 않는다.
그 갈래는 `guest\Approve-Interactive.ps1` 이 따로 잰다.

#### 한 바퀴에 넣었다 (2026-09-14 결정)

처음에는 넣지 않았다. 까닭이 둘이었는데 **재어 보니 둘 다 틀렸다.**

| 추정 | 실측 |
|---|---|
| 준비 포함 **7분** | **143초** (2.4분) |
| 회차 뒤 예외 2건이 다음 하네스에 영향? | **없다** |

영향이 없다는 것은 이렇게 쟀다 — Demo 회차 **직후 되돌리지 않고** `Partial`
을 돌려 `전제: 깨끗하다 · 계획 7건 · 11/11` 을 받았다. 남는 예외 둘
(`C:\remedy-lab` · `…\Programs`)은 그쪽 `payload_dir` 을 **포함하지 않아**
(방향이 반대다) 플러그인의 `contains` 규칙에 걸리지 않는다.

목록에서 `SlowStop` 뒤에 둔다. 한 바퀴가 51.8 → 약 54.2분(+4.6%)이 되고,
그 대신 **대본이 낡으면 매 바퀴 운다.**

##### 미실증 하나를 판정에서 뺐다

넣자마자 sweep 이 빨개졌다 — `58/59 · exit=0` 인데 `걸린 것: Demo`. sweep 은
`Pass -eq Total` 을 요구하고, 대화형 승인은 **영영** 못 재므로 그 하네스가
영원히 빨간 줄이 된다. 그러면 다음 사람이 그 빨강을 정상으로 학습한다 —
설계-01 이 "해결 불가능한 6" 을 두고 경계한 바로 그 모양이다.

**미실증에는 두 종류가 있다.**

| 종류 | 예 | 처리 |
|---|---|---|
| 이번 회차에서 못 쟀다 | P2 의 `-SkipCorpus` 미결 | 판정에 넣고 **실패** — 그래서 09-14 에 Store 문제를 잡았다 |
| 이 방법으로는 **영영** 못 잰다 | 대화형 승인(콘솔 전용) | 판정 **밖**에 두고 사실로 적는다 |

sweep 은 둘을 가를 수 없으므로 **하네스가 가른다.** `Invoke-DemoVerify` 는
후자를 `out_of_scope` 로 옮겼다 — 판정은 **58/58** 이 되고, 화면과
`verify-demo.json` 에는 그대로 남는다.

```text
  범위 밖 5 대화형 승인 화면                     콘솔 전용 — 따로 잰다
  ...
  범위 밖: 5단계 대화형 승인 화면 — 게스트 콘솔에서만 뜬다 (guest\Approve-Interactive.ps1 이 잰다)
```

**숨기지 않는다** — `58/58` 이 "전부 쟀다" 로 읽히면 안 된다.

#### `scan` 과 `collect` 는 같은 길이고, 수수께끼는 **낡은 바이너리**였다

두 회차에 걸쳐 세운 가설이 둘 다 틀렸다. 그 경로를 적어 둔다 — 다음 사람이
같은 길을 다시 가지 않게.

| 가설 | 판정 |
|---|---|
| ① `scan` 은 못 세고 `collect` 는 센다 | **틀렸다** — `scan_with_rules` 가 안에서 `collect_declared` 를 부른다(코드). 같은 잠금·같은 매니페스트로 나란히 불러 **둘 다 `denied_dirs=0`**(실측) |
| ② 잠그기 전 한 번 읽는 것이 다르다 | **틀렸다** — P2 와 똑같은 순서(측정 → 잠금 → 재측정)로도 0 |
| ③ **랩의 `bin\remedy.exe` 가 낡았다** | **맞다** |

##### 확정 실험

같은 잠금 · 같은 매니페스트 · 같은 기계에서 **바이너리만** 바꿨다.

```text
잠갔다 (PowerShell 로는 못 읽는다)
  08-23 판  exit=0  레코드 0  denied_dirs 0  paths (없음)
  09-14 판  exit=6  레코드 0  denied_dirs 1  paths HKLM\SYSTEM\...\FirewallRules
```

`C:\remedy-lab\bin\remedy.exe` 는 **스냅샷에 들어 있던 2026-08-23 판**이다
(18,589,184 B). 되돌린 뒤 아무 하네스도 덮어쓰지 않으면 그대로 남는다. P2 는
`-Build` 로 `remedy-x64.exe` 를 새로 배포하므로 최신을 쓴다.

**지금 제품은 옳게 동작한다** — 잠긴 키를 거부로 세고, 종료 코드 6 을 내고,
`denied_paths` 로 어느 키였는지까지 말한다.

##### 그래서 손으로 프로브를 쓸 때

`bin\remedy.exe` 는 **마지막으로 그것을 배포한 하네스**의 판이다. 되돌린 직후
라면 스냅샷 판이고, 그것으로 잰 결과는 지금 코드의 결과가 아니다. 하네스들이
저마다 배포하는 이유가 이것이다(`Invoke-PartialVerify` 의 *"자기 전제를 스스로
세운다"*). 손으로 잴 때도 같은 규칙을 지킬 것 — **먼저 배포하고 재라.**

##### 그래서 Reset-Vm 이 알린다 (2026-09-14 결정)

```text
주의 랩의 bin\remedy.exe 는 2026-08-23 판이다 (호스트 빌드는 2026-09-14).
주의   하네스는 저마다 배포하므로 게이트는 안전하다. **손으로 잴 때는 먼저 배포할 것.**
```

**배포는 하지 않는다.** 하네스 열아홉이 전부 자기 바이너리를 배포하므로 게이트는
어차피 안전하고, 여기서 대신 배포하면 *"자기 전제를 스스로 세운다"* 가 흐려진다 —
누군가 "Reset-Vm 이 해 주니까" 하고 배포를 뺄 수 있다. 이 스크립트가 빌드
산출물에 의존하게 되는 것도 값이다. **읽고 알리기만 하고 조치는 사람이 한다.**

한 시간 넘게 차이 날 때만 경고하고, 아니면 `OK 랩의 bin\remedy.exe 09-14 판`
한 줄이다. 양쪽 갈래를 실측으로 확인했다.

### 코퍼스 스냅샷 — `New-CorpusSnapshot.ps1`

`corpus/clean/` 에 쌓이는 아티팩트 스냅샷이 **오탐 방지의 실질적 사거리**다
(설계-04 §3.2). VM 이미지로는 몇 개밖에 못 돌리지만 스냅샷은 매 커밋 돌아간다.

```powershell
# 진단 모드 — file · persistence 만 모은다
.\testbed\harness\host\New-CorpusSnapshot.ps1 -Label win10x64-dev -Build

# 매니페스트 선언대로 — 그 플러그인이 보는 subject 를 전부 모은다
.\testbed\harness\host\New-CorpusSnapshot.ps1 -Label win10x64-dev -Plugin plugins\evilai-locust\plugin.yaml
```

**`-Plugin` 이 없으면 `file` 과 `persistence` 뿐이다.** `Scope::diagnostic` 이
그렇게 정한다. 그래서 `autorun`·`process`·`av_exclusion` 을 보는 룰은 그런
스냅샷에서 **태울 레코드가 한 건도 없다** — 코퍼스를 셋이나 갖고도 커버리지가
0인 자리가 실제로 있었다 (설계-09 P9 준비 점검).

**이 스크립트가 존재하는 이유는 스크러빙이다.** 손으로 뜨면 언젠가 빠뜨리고,
그러면 기계 이름과 실행 시각이 저장소에 실린다. 지우고 나서 **다시 파싱해
확인**하고, 레코드 수가 왕복에서 바뀌지 않았는지도 본다 — PS 5.1 의
`ConvertTo-Json` 은 한글을 `\uXXXX` 로 escape 하므로 원문 문자열 대조는
걸리지 않는다.

경로의 사용자 이름은 **지우지 않는다.** 데이터의 일부이고 지우면 경로 모양에
걸린 룰을 검증할 수 없다. 그래서 **랩 기계에서만 뜬다.**

`Invoke-VmTest.ps1` 과 `Invoke-P2Verify.ps1` 은 묻는 것이 다르다. 앞의 것은
"시스템이 계획대로만 바뀌었는가"(불변식 P), 뒤의 것은 "Phase 가 약속한 성질이
실기기에서 성립하는가"다. 목적이 다르므로 합치지 않는다.

연결 절차의 진단(호스트 WinRM 정지 · 빈 비밀번호 · UAC 토큰 필터링은 전부 같은
'액세스 거부'로 나타난다)은 `VmSession.ps1` **한 곳에만** 있다. 복사본이 갈라지면
다음 사람이 같은 길을 처음부터 다시 헤맨다.

### `-DevBuild` — 지금은 쓰지 않는다

**2026-09-02 까지 이 스위치가 사실상 필수였다.** 그때는 서명 없는 릴리스
바이너리가 파괴를 하지 못해(`integrity_gate`) `Invoke-P6/P8/P9/P10FVerify` 의
파괴 검사가 전부 종료 코드 5 로 깨졌다 — 2026-08-28 재실행에서 30건이 한꺼번에
그랬다.

**지금은 아니다.** `SelfIntegrity::Unsigned` 는 `Stance::Full` 이고
(`remedy-core/src/integrity.rs`), 서명은 *공식 배포의 절차이지 기능의 조건이
아니다* — 대신 매 실행에서 한 줄이 그 사실을 말한다. 그래서 하네스는 **배포될
바로 그 릴리스 바이너리로 잰다.**

```powershell
.\testbed\harness\host\Invoke-P6Verify.ps1 -Build
```

`-DevBuild` 는 **개발 빌드 자체를 재고 싶을 때만** 쓴다. 붙이면 배포될 물건이
아닌 것을 재는 것이므로 결과에 그 사실을 적을 것.

> 이 절은 2026-09-11 에 고쳤다. 그전까지 *"`-DevBuild` 로만 선다"* 고 적혀
> 있었는데 그 말은 09-02 에 이미 거짓이 됐고, 같은 문서의 다른 자리와 P8
> 하네스 머리말은 이미 새 사실을 적고 있었다 — **한 저장소가 두 말을 하고
> 있었다.**

`Invoke-P10Verify.ps1` 은 반대다 — **릴리스 빌드가 기본이다.** 재는 것이 전부
읽기 경로(`plugin verify` · `revocation` · `allowlist` · `scan`)라 자기무결성
게이트에 걸리지 않고, 그래서 **배포될 바로 그 바이너리**로 잴 수 있다. 검사 1 이
그 사실 자체를 잰다.

### 원격 세션은 한국어를 깨뜨린다

게스트의 출력을 파이프로 받으면 콘솔 코드페이지(CP949)를 거쳐 다시 인코딩되고,
그 왕복에서 한국어가 깨진다. **제품이 옳은데 문구 매칭이 실패한다** — 실측
(2026-08-29): P10 하네스의 검사 셋이 종료 코드는 맞는데 그렇게 떨어졌다.

두 길로 피한다.

| | |
|---|---|
| 자식이 **파일에 직접 쓰게** 한다 | `Start-Process -RedirectStandardOutput` 뒤 `[System.IO.File]::ReadAllText`. Rust 는 UTF-8 을 쓰므로 왕복이 없다 |
| **산출물을 본다** | 계획서·스냅샷은 UTF-8 JSON 이다. 사람이 읽는 문구가 아니라 그것이 근거여야 한다 |

> 이 스위치가 없던 동안 P10-E 가 선 날부터 파괴 검사가 전부 종료 코드 5 로
> 깨졌고 **사유는 어디에도 나오지 않았다** — 실측(2026-08-28): 30건이 한꺼번에
> 실패했다. 지금은 `Assert-CanDestroy` 가 배포 직후 확인하고 거기서 멈춘다.

## 준비 순서

VM 은 기본 상태에서 ping 도 WinRM 도 응답하지 않는다. **호스트에서 원격으로
준비할 수 없으므로 VM 콘솔에서 먼저 실행해야 한다.**

**1) VM 콘솔** — `testbed\harness\guest\` 폴더 전체를 VM 으로 옮긴 뒤, 관리자 PowerShell 에서:

```powershell
powershell -ExecutionPolicy Bypass -File .\Setup-Guest.ps1 -HostAddress <호스트의 VMnet8 주소>
```

방화벽은 호스트 IP 하나만 연다. 옆 VM 에 노출될 이유가 없다.

**2) 호스트** — 관리자 PowerShell 에서:

```powershell
Start-Service WinRM                        # 이걸 빼면 다음 줄이 실패한다
Set-Service  WinRM -StartupType Automatic  # 재부팅 후에도 유지
Set-Item WSMan:\localhost\Client\TrustedHosts -Value <호스트의 VMnet8 주소>28 -Force
```

`Set-Item WSMan:...` 은 **로컬** 설정을 바꾸는 명령인데, `WSMan:` 드라이브 자체가
로컬 WinRM 서비스가 떠 있어야 열린다. 서비스가 멈춰 있으면
"클라이언트가 요청에 지정된 대상에 연결할 수 없습니다" 라는 오류가 나는데,
여기서 말하는 '대상'은 VM 이 아니라 **호스트 자신**이다. VM 문제로 오해하기 쉽다.

`winrm quickconfig` 는 쓰지 말 것. 호스트에 리스너를 만들어 원격 접속 대상으로
노출시킨다. 클라이언트로 쓰는 데 필요한 건 서비스 기동뿐이다.
`Invoke-VmTest.ps1` 은 위 세 줄을 사전 점검에서 자동으로 처리한다(관리자 권한 필요).

**3) 확인** — 포트와 **원격 세션의 관리자 권한**을 둘 다 본다.

```powershell
Test-NetConnection <호스트의 VMnet8 주소>28 -Port 5985

$c = Get-Credential            # 예: <호스트의 VMnet8 주소>28\test
Invoke-Command -ComputerName <호스트의 VMnet8 주소>28 -Credential $c -ScriptBlock {
    $w = [Security.Principal.WindowsIdentity]::GetCurrent()
    [pscustomobject]@{ user = $w.Name
        admin = (New-Object Security.Principal.WindowsPrincipal($w)).IsInRole(
                    [Security.Principal.WindowsBuiltInRole]::Administrator) }
}
```

`admin` 은 **True 여야 한다.** 워크그룹 PC 에 로컬 계정으로 원격 접속하면 UAC 가
토큰에서 Administrators 를 걸러내고, 그 상태로는 remedy 의 서비스 삭제·HKLM
쓰기·프로세스 종료가 전부 '액세스 거부' 로 실패하는데 원인이 remedy 인지 권한인지
구분할 수 없다.

**이 설정은 `Setup-Guest.ps1` 이 자동으로 세운다**
(`LocalAccountTokenFilterPolicy = 1`, 쓴 뒤 되읽어 확인하고 실패하면 멈춘다).
예전에는 손으로 넣어 스냅샷에만 남아 있었고, VM 을 다시 만들거나 기준 스냅샷을
새로 뜨면 함께 사라져 하네스가 전부 '액세스 거부' 로 멈췄다 — 원인이 코드
어디에도 적혀 있지 않은 채로. 위 확인은 그것이 실제로 걸렸는지 보는 자리다.

그래도 False 로 나온다면 그룹 정책이 덮고 있는 것이다. VM 콘솔에서 직접:

```powershell
New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    -Name LocalAccountTokenFilterPolicy -PropertyType DWord -Value 1 -Force
```

원격 로컬 관리자 로그온에 완전한 토큰을 준다. 격리된 테스트 VM 에서는 받아들일
수 있는 완화지만 **실제 업무 PC 에는 적용하지 말 것.**
(`Invoke-VmTest.ps1` 도 매 실행마다 이 권한을 확인하고, 없으면 시작하지 않는다.)

**UAC 자체(`EnableLUA`)는 끄지 않는다.** 끄면 Defender 동작과 스토어 앱이 달라져
시험 환경이 실제 사용자 PC 와 다른 것이 된다 — 전용백신을 그런 곳에서 검증하면
통과가 아무것도 뜻하지 않는다. 하네스는 원격 세션으로만 들어오므로 그 경로에
완전한 토큰을 주는 것으로 충분하다.

**4) 기준 상태 재캡처** — `Setup-Guest.ps1` 이 뜬 baseline 이 예전 판이면 다시 뜬다.

```powershell
powershell -ExecutionPolicy Bypass -File C:\remedy-lab\scripts\Capture-State.ps1 `
    -OutFile C:\remedy-lab\baseline\state.json
```

`-ExecutionPolicy Bypass` 가 필요하다. VM 의 기본 정책은 Restricted 라 `.ps1` 을
그냥 실행하면 막힌다. (호스트에서 도는 `Invoke-VmTest.ps1` 은 게스트 스크립트를
`powershell.exe -ExecutionPolicy Bypass -File` 자식 프로세스로 돌리므로 VM 의
정책을 바꾸지 않아도 된다.)

`파일 루트 N개` 줄과 `파일 M` 이 0 이 아닌지 확인할 것. 0 이면 경로가 없는 것이다.

**5) 여기서 스냅샷을 찍는다.** 이름은 **공백·괄호 없이** 지을 것 — 스크립트 인자로
오가는 값이다. 기준 지점의 이름은 `.cargo/windows_lab.yml` 의 `windows_lab.snapshots.current` 에 적는다 — `Reset-Vm.ps1` 은
기본값 없이 `-Snapshot` 이나 그 칸을 읽는다(없으면 멈춘다). 2026-09-11 부터 쓰는 지점은 `remedy-lab-base-v3`(v2 에 자동 갱신
끄기를 더한 것 — `Reset-Vm.ps1` 머리)이다.

호스트에서 만들 수도 있다. 실행 중인 VM 은 메모리까지 담느라 5분 남짓 걸린다.

```powershell
& 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe' -T ws `
    snapshot '<VM 폴더>\Win10x64-Test.vmx' 'remedy-lab-base-v3'
```

**게스트 스크립트를 고친 뒤에 스냅샷을 다시 찍을 필요는 없다.** 복원할 때마다
`Reset-Vm.ps1` 이 저장소 최신본으로 맞춘다. 다만 스냅샷 안에 **위험한** 판이 들어간
경우는 다르다 — VMware UI 로 되돌린 뒤 VM 콘솔에서 직접 실행하면 동기화를 거치지
않기 때문이다. `v2` 를 새로 찍은 이유가 그것이다.

### 스냅샷에 넣는 것 / 넣지 않는 것

| 넣는다 | 넣지 않는다 |
|---|---|
| WinRM·방화벽 설정 | remedy 바이너리 (빌드마다 바뀐다) |
| `C:\remedy-lab\` 디렉터리 구조 | 테스트 픽스처 (매 테스트마다 새로 만든다) |
| `scripts\` 의 게스트 스크립트 | 실행 결과 |
| `baseline\` 의 기준 상태 3종 | |

스냅샷은 **깨끗한 실험대**여야 한다. 매 테스트는 같은 지점에서 출발해야 결과를 비교할 수 있다.

## 실행

```powershell
# 가장 단순한 확인 — 정적 바이너리가 이 Windows 에서 뜨는가
.\host\Invoke-VmTest.ps1 -RemedyArgs @('selftest')

# 픽스처를 깔고 스캔
.\host\Invoke-VmTest.ps1 -Fixture basic -RemedyArgs @('scan','--json')

# 자격 증명 저장 (DPAPI — 현재 사용자·현재 머신에서만 풀린다)
# 접속에 성공한 뒤에만 저장하므로 틀린 자격 증명이 캐시에 남지 않는다.
.\host\Invoke-VmTest.ps1 -SaveCredential -RemedyArgs @('selftest')

# 관측 범위를 시나리오에 맞게 지정
.\host\Invoke-VmTest.ps1 -RemedyArgs @('scan') `
    -FilePaths 'C:\remedy-lab\fixtures','C:\ProgramData\Something' -MaxFiles 50000
```

`-FilePaths` 는 전/후 캡처에 **동일하게** 적용된다. 범위가 다르면 있지도 않은
변경이 만들어지므로 한쪽만 바꿀 수 있게 두지 않았다.

### Phase 검증

```powershell
# 설계-09 P2 의 판정 요건 전체 (64·32비트 둘 다 빌드해 배포한다)
.\host\Invoke-P2Verify.ps1 -Build

# 통과한 결과의 청정 스냅샷을 corpus/clean/ 으로 들인다 (gzip)
.\host\Invoke-P2Verify.ps1 -ImportCorpus

# 성능·WOW64 만 다시 볼 때. %ProgramFiles% 수집(약 4분)을 건너뛴다
.\host\Invoke-P2Verify.ps1 -SkipCorpus -Repeat 5
```

**32비트 빌드가 필요하다** (`rustup target add i686-pc-windows-msvc`). WOW64
검사는 32비트 프로세스가 없으면 성립하지 않는다.

`-SkipCorpus` 로 돌린 실행은 통과가 아니라 **미결**이 남고 종료 코드가 2 다.
건너뛴 검사를 통과로 세면 검증이 없는 것만 못하다.

#### P2 는 왜 8분인가 — 시간의 79%가 코퍼스다

2026-09-11 실측, **`remedy-lab-base-v3`**(자동 갱신 끈 지점) 되돌리기 포함, 총
**496초**:

| 무엇 | 초 | 비고 |
|---|---|---|
| 코퍼스 수집 세 뿌리 | **393** | tasks 1.3 · user-programs 114.5 · **program-files 276.8** |
| 성능 예산 (§6) | 약 55 | scan · drivers · tasks 를 `-Repeat` 회 + 메모리 1회 |
| 나머지 | 약 48 | 되돌리기 · 게스트 시계 안정화 · 배포 · 항목 2~5 · 상태 캡처 |

**v2 에서 673초였다.** 자동 갱신을 끈 것만으로 코퍼스가 501→393초, 전체가
673→496초가 됐다(**−26%**). 판정 14/14 · 파일 수 · `denied_dirs = 0` 은 그대로다 —
잰 것은 같고 소음만 빠졌다.

**비용은 파일을 읽고 해시하는 것 자체다. Defender 가 아니다** — 이미 예외로 열려
있는 `%LOCALAPPDATA%\Programs` 가 파일당 21ms 로, 예외가 아닌 `%ProgramFiles%`
(8.2ms)보다 오히려 느리다. 큰 파일이 많은 쪽이 느릴 뿐이다.

**코퍼스 검사는 시간을 판정에 쓰지 않는다** — 판정은 `denied_dirs = 0` ·
`truncated = false` · "뿌리 셋" 이다. 그래서 시간을 줄이려면 **재는 것을 줄여야
한다.** 잃는 것 없는 지렛대는 하네스 안에 없다.

| 아직 줄일 수 있는 것 | 얼마 | 무엇을 잃나 |
|---|---|---|
| ~~랩 이미지의 자동 갱신을 끈다~~ | ~~약 120초~~ | **했다 — v3 (2026-09-11), 실측 −177초** |
| `%ProgramFiles%` 를 `-ImportCorpus` 일 때만 | 약 277초 | 4만 건 규모의 **최대 메모리**와 완전성을 평소 회차에서 안 본다 |
| `-Repeat` 3 → 2 | 약 12초 | 중앙값이 약해진다 |
| `-SkipCorpus` | 393초 | **미결 실행이 된다** — 통과가 아니다 |

**남은 것은 전부 재는 것을 잃는다.** 코퍼스 수집 자체가 P2 가 재려는 것이고,
비용은 파일을 읽고 해시하는 일이다.

```powershell
# 설계-09 P4 — subject 수집·지정 확장 토큰·YARA. **읽기만 한다.**
.\host\Invoke-P4Verify.ps1 -Build

# 설계-09 P5 — 격리·복원·저널 (컨테이너를 호스트에서 만들어 반입한다)
.\host\Invoke-P5Verify.ps1 -Build

# 설계-09 P6 — 실행기. **실제로 파일을 지운다.** 기본값이 스냅샷 복원이다.
.\host\Invoke-P6Verify.ps1 -Build

# 설계-09 P8 — 워치독 쌍·SCM 복구. **프로세스를 죽이고 서비스를 만든다.**
.\host\Invoke-P8Verify.ps1 -Build
```

#### P9 는 왜 17분인가 — 그리고 재부팅이 재부팅이 아니었던 일

2026-09-13 실측, 되돌리기 둘 포함. **판정 12/12 · 1207초.** 하네스가 스스로
구간을 나눠 찍는다(`Write-Step` 을 덮어써서 부르는 자리는 그대로 둔다).

| 무엇 | 초 | 비고 |
|---|---|---|
| **remedy 실행 10회** | **약 825** | 사이클 A 227(scan·apply·restore) · C 198(scan+apply ×2) · B 148(run) · 재부팅 뒤 verify 둘 약 212 |
| 재부팅 재연결 | 약 180 | **아래** — 대부분이 낭비였다 |
| 스냅샷 복원 둘 | 141 | 시작 전 83 · 끝 58 |
| 배포·회수·정리 | 약 60 | |

**remedy 실행이 68%다.** P2 와 같은 자리에 왔다 — 그것이 이 하네스가 재려는
것이므로, 줄이려면 재는 것을 줄여야 한다. `scan_roots` 는
`%LOCALAPPDATA%\Programs` 하나이고 그 아래를 매번 다시 훑는다.

##### 그런데 재부팅이 재부팅이 아니었다

구간 표에서 **`VM 도달성 확인` 이 열세 번** 찍힌 것이 눈에 띄어 원문을 열었다.

```text
[*] 재부팅
[*] VM 도달성 확인   ping=True  winrm=True      <- 붙었다
[*] 원격 세션 권한 확인
    OK   관리자 권한 (<게스트 이름>\test)
[*] VM 도달성 확인   ping=False winrm=False     <- 그제야 내려갔다
```

`Restart-Computer` 뒤 **15초만 자고 "살아났는가" 만 물었다.** 그 15초 안에
게스트가 아직 내려가지 않으면 `Test-VmAlive` 가 참을 돌려주고, 하네스는
**재부팅 전 OS 에 붙는다.** 세션 연결도 권한 확인도 통과한 뒤, 종료가
진행되면서 끊긴다.

**시간보다 나쁜 것은 G4 다.** 그 게이트가 재는 것은 *"재부팅 후에도 지속성이
살아나지 않는가"* 인데, 타이밍이 조금만 달랐다면 `verify` 가 재부팅 전
기계에서 돌아 **공허하게 초록**이 된다. 재부팅을 건너뛴 G4 는 아무것도
보장하지 않으면서 보장한 것처럼 보인다.

2026-09-11 에 `Connect-LabVmRetrying` 의 증명 간격을 5→20초로 넓힌 것도
**같은 병의 다른 증상**이었다. 그때는 원인을 *"재부팅 직후의 흔들리는 기계"*
로 봤지만, 흔들린 것이 아니라 아직 재부팅이 시작되지도 않았다.

고친 모양은 **내려간 것을 먼저 보고, 그다음 올라온 것을 본다.** 내려가지
않으면 던진다 — 재지 못한 것을 통과로 세지 않는다.

##### 고친 뒤 (같은 날 두 번째 회차)

| 자리 | 1회차 | 2회차 |
|---|---|---|
| 재부팅 | 23.0s | **180.9s** |
| `VM 도달성 확인` | 115.7s **×13** | 2.1s **×2** |
| 원격 세션 권한 확인 | 285.1s ×3 | 257.2s ×2 |
| 판정 | 12/12 | **12/12** |
| 합계 | 1207.4s | 1048.4s |

**시간은 줄지 않았다 — 재부팅 관련만 묶으면 약 16초 늘었다.** 전에는 옛 OS 에
붙어 "완료" 라고 착각하고 넘어갔던 것이고, 지금은 내려가는 것을 실제로
기다린다. 합계가 159초 준 것은 **회차 편차**다(사이클 A 가 227→167 로 혼자
60초 움직였다) — 이 수정의 공으로 돌릴 수 없다.

##### 남은 선택지 — 전부 무엇인가를 잃는다

| 줄일 수 있는 것 | 얼마 | 무엇을 잃나 |
|---|---|---|
| 시작 전 되돌리기를 한 바퀴에서 생략 | 약 83초 | 앞 하네스가 깨끗이 끝냈다고 **믿어야** 한다. P9 는 감염을 세우므로 그 믿음이 틀리면 "우리가 지운 것" 이 아닌 것을 지웠다고 보고한다 |
| `Connect-LabVmRetrying` 의 증명 3×20초 | 약 40초 | 원인(옛 OS)을 고쳤으니 과할 수 있다. 다만 **줄일 근거가 아직 실측이 아니다** — 2026-09-11 의 실패로 돌아갈 수 있다 |
| `scan_roots` 를 좁힌다 | 수백 초 | 제품의 권한 상한이다. 하네스가 정할 것이 아니다 |

**잃는 것 없는 지렛대는 여기에도 없었다.** 대신 게이트 하나가 공허해질 수 있는
자리를 찾았다.

#### 재연결의 증명 창 — 40초는 막을 것이 없었다 (2026-09-13)

`Connect-LabVmRetrying` 은 세션을 연 뒤 **연속 성공 세 번**을 보고서야
쓸 수 있다고 판단한다. 그 간격이 2026-09-11 에 5→20초가 되면서 창이
**40초**가 됐고, 근거는 *"재부팅 직후의 기계는 한동안 계속 흔들린다"* 였다.

**그 진단이 틀렸다.** P9 이 재연결에 성공하고 확인 두 번까지 통과한 뒤 죽은
것은 기계가 흔들려서가 아니라 **재부팅 전 OS 에 붙었기** 때문이다(위 §P9).
그러니 진짜 재부팅 뒤에 얼마나 흔들리는지는 **한 번도 잰 적이 없었다.**

재부팅 3회. 내려간 것을 확인한 뒤, WinRM 포트가 열린 순간(T0)부터 2초 간격
으로 120초씩 세션을 만들고 명령을 던졌다.

| 회차 | 내려감 | 포트 열림 | 첫 성공 | 성공 / 실패 |
|---|---|---|---|---|
| 1 | 12.3초 | 157.2초 | **+0초** | 59 / **0** |
| 2 | 3.0초 | 148.1초 | **+0초** | 59 / **0** |
| 3 | 3.1초 | 148.2초 | **+0초** | 59 / **0** |

**포트가 열린 순간부터 곧바로 쓸 수 있고, 118초 동안 한 번도 깨지지 않았다.**

덤으로 드러난 것 — **내려가는 데 3.0~12.3초로 네 배 흔들린다.** 고정 시간을
자고 "살아났는가" 만 묻는 대기가 왜 어떤 날 맞고 어떤 날 어긋나는지가
이것이다.

##### 줄이기 전에 P10F 를 먼저 막았다

`Invoke-P10FVerify.ps1` 도 같은 모양이었다 — 30초(20+10)를 자고 곧바로
"살아났는가". **증명 창을 줄이면 그 결함이 더 위험해진다**: 짧은 창은 옛 OS
세션도 통과시키고, 뒤의 `Start-Sleep 45` 가 우연히 덮어 주던 폭도 얇아진다.
그래서 P9 과 같은 모양(내려간 것을 먼저 본다)으로 먼저 고친 뒤 줄였다.

P10F 의 `Start-Sleep 45` 는 그대로 둔다 — 그쪽은 세션이 아니라 **RunOnce 가
로그온 뒤 실제로 돌기**를 기다리는, 다른 이유의 대기다.

##### 값과 이득

`SettleSeconds` **20 → 5** (창 40초 → **10초**), `Proofs` 는 3 그대로.

**0 으로 만들지 않았다.** 잰 세 회차는 전부 깨끗한 재부팅이고, P9 은 치료
뒤 · P10F 는 RunOnce 가 도는 재부팅이라 부하가 다르다. 재지 않은 것을 0 으로
만드는 대신, **잰 만큼만** 줄인다.

| 부르는 자리 | 직전 상태 | 한 바퀴에서 |
|---|---|---|
| `Invoke-ExamApply.ps1` | `Reset-Vm` 직후 — 이미 안정 | ×3 (채점 셋) |
| `Invoke-P9Verify.ps1` | 재부팅 뒤 | ×1 |
| `Invoke-P10FVerify.ps1` | 재부팅 + 45초 | ×1 |
| `New-ThreatSnapshot.ps1` | `Reset-Vm` 직후 — 이미 안정 | (회차 밖) |

부름마다 30초. **실측** — P9 은 이 함수를 두 번 부르는데, 그 구간이
`257.2초 → 205.6초`(**−51.6초**)가 됐고 판정은 **12/12 그대로**다. P10F 도
**11/11** 이지만 그쪽은 구간 계측이 없어 총시간을 재지 못했다.

한 바퀴 전체의 이득은 **재지 않았다** — 다섯 번 불리므로 산술로는 약 150초지만,
회차 편차가 ±20초라 한 바퀴를 다시 돌리기 전에는 단정하지 않는다.

### P8 — 워치독 쌍은 VM 없이도 돈다

시나리오 A(워치독 쌍)는 **사용자 모드 프로세스 두 개**면 되므로 관리자 권한도
VM 도 필요 없다. 개발 기계에서 바로 돌릴 수 있고, 그것이 이 검증을 자주 돌릴 수
있게 하는 자리다.

```powershell
# 픽스처는 워크스페이스 밖이라 따로 빌드한다
cargo build --release --manifest-path testbed\fixtures\watchdog\Cargo.toml
cargo build --release --manifest-path testbed\fixtures\labsvc\Cargo.toml
cargo build

powershell -File testbed\harness\guest\Verify-P8.ps1 `
  -Bin target\debug\remedy.exe `
  -Watchdog testbed\fixtures\watchdog\target\release\lab-watchdog.exe `
  -LabService testbed\fixtures\labsvc\target\release\lab-service.exe `
  -OutDir testbed\harness\results\p8 -LabRoot $env:TEMP\remedy-p8-lab
```

> `-OutDir` 은 **`testbed\harness\results\` 아래**를 쓴다. 그 경로만
> `.gitignore` 에 있고, 결과 JSON 에는 감염 시스템의 경로·프로세스가 그대로
> 담긴다 — 저장소에 실리면 고객 환경 정보가 유출된다 (설계-00 §7).

시나리오 B(SCM 복구 동작)는 서비스를 만들고 정지시키므로 **`-AllowSystemService`
를 명시해야** 돈다. `Invoke-P8Verify.ps1` 이 그것을 붙이는 유일한 자리이고,
그래서 실수로 개발 기계에서 돌아가지 않는다.

**워치독 쌍은 스스로를 되살리는 프로세스다.** 세 겹으로 묶여 있다 — 절대 마감
시각, 세대 상한, 그리고 하네스가 쓰는 정지 파일. 그래도 무언가 남았다면
`taskkill /F /IM lab-watchdog.exe` 를 몇 번 부르거나, 마감(기본 40초)을
기다리면 된다.

> 픽스처가 **컴파일된 바이너리**인 이유: 되살리기가 제품의 종료 창보다 느린
> 감시자는 어떤 구현에게도 지고, 그때의 "이겼다" 는 아무것도 재지 못한 것이다.
> 실측 소생 간격이 결과 JSON 의 `facts.revive_ms` 에 남는다 — 그 숫자가 없으면
> 판정을 믿을 수 없다.

**시나리오 B 도 같은 이유로 진짜 서비스를 쓴다.** 첫 판은
`binPath = cmd.exe /c exit 1` 이었는데, 그것은 SCM 핸드셰이크를 하지 않아
RUNNING 에 도달하지 못하고 **되살릴 대상이 애초에 없었다.** `labsvc` 픽스처는
`windows-service` 로 핸드셰이크를 하므로 진짜로 돌고, 죽이면 SCM 이 정말
살려 낸다.

B 가 재는 것은 **두 실행의 차이**다.

| 계획 | 기대 |
|---|---|
| `[process.kill]` — 복구 동작을 남긴 채 | 되살아난다 (**적이 진짜다**) |
| `[service.clear_recovery, process.kill]` | 되살아나지 않는다 (**순서가 이긴다**) |

`service.stop` 이 아니라 `process.kill` 인 것이 요점이다 — 정상 정지는 복구
동작을 유발하지 않는다. SCM 은 예기치 않은 종료에만 반응하고, 그것이 설계-03
§2 가 1단계(복구 제거)를 2단계(종료) 앞에 둔 이유다.

**경로는 스크립트가 절대 경로로 고친다.** SCM 은 상대 경로를
`%SystemRoot%\System32` 기준으로 풀기 때문에 `binPath` 에 상대 경로가 들어가면
서비스가 아예 뜨지 않는다 — 첫 관리자 실행을 그것으로 날렸다. 이제 준비
단계에서 그것을 검사로 보고하므로, 관리자 없이 도는 실행에서도 보인다.

**결과에서 검사가 사라지지 않는다.** 서비스가 RUNNING 에 도달하지 못하면 B1·B2
와 복구 확인이 `재지 못했다` 로 남는다. 앞선 판은 그 셋이 통째로 증발해
`11/12` 가 "하나 실패" 로 읽혔는데, 실제로는 셋을 재지 못한 것이었다 — 제품에게
exit 6 으로 강제하는 규율을 하네스가 어기면 안 된다.

**전제가 무너지면 통과가 아니라 "재지 못했다" 다.** 세 검사는 사슬이다.

```
복구 동작이 설정됐다  →  되살아난다(B1)  →  순서를 지키면 안 되살아난다(B2)
                                          →  복구 동작이 지워졌다
```

앞이 없으면 뒤는 **통과로 보이는데 아무것도 재지 않는다** — 복구 동작이 설정된
적이 없으면 "되살아나지 않는다" 는 되살릴 것이 없어 참이고, "지워졌다" 는 지울
것이 없어 참이다. 성공처럼 보이는 공백이 가장 나쁘다.

**판정은 ASCII 토큰으로만 한다.** `FAILURE_ACTIONS`·`START_TYPE : 4` 는 sc.exe
가 영어로 찍는 필드 이름과 숫자다. 지역화된 값(`다시 시작`)으로 판정했다가
코드페이지 하나가 어긋나면서 한 검사는 거짓 실패가, 옆 검사는 **빈 검사**가
됐다. 설계-01 D12 가 제품에게 "출력을 읽지 않는다" 를 강제하는 이유와 같다 —
지역화된 문자열은 detail 에 보여 주기만 한다.

인코딩은 부르는 대상이 정한다 (remedy → UTF-8, `sc.exe` → ANSI 코드페이지).
오독은 준비 단계 검사가 잡는다: 없는 서비스를 물어 `1060` 이 보이고 대체
문자(U+FFFD)가 없는지 본다.

P6 은 `C:\remedy-lab` 안에서만 돌지만 그 안에서는 진짜로 파괴한다. 검사 8 갈래는
설계-09 P6 의 판정 요건과 일대일로 대응한다.

| 갈래 | 무엇을 재는가 | 어디서 판정하나 |
|---|---|---|
| A | `--dry-run` 이 계획을 내고 아무것도 안 바꾼다 | 게스트 |
| B | 승인 없이 진행하지 않는다 (터미널 아님) | 게스트 |
| C | 격리 → `restore` → 원본 일치 | 게스트 |
| D | 실패 주입 시 롤백 않고 나머지를 계속한다 | 게스트 |
| E | 크래시 후 재기동이 이어서 수행한다 | 게스트 |
| F | 두 번째 인스턴스가 뮤텍스에 막힌다 | 게스트 |
| G | **G3** — 계획에 없던 변경이 없다 | 게스트 + **호스트**(`Compare-State`) |
| H | 대화형 승인 — '예/아니오' 가 실제로 갈린다 | 게스트 |
| — | 네트워크 심볼이 링크되지 않는다 | **호스트**(`cargo xtask static`) |

**네트워크 심볼은 VM 이 알려주지 못한다.** 소켓을 열지 않는 실행을 아무리
관찰해도 "열 수 없다"는 증명되지 않는다. 임포트 테이블을 직접 보는 수밖에 없고,
그래서 배포 **전에** 호스트에서 판정한다.

D 의 실패는 대상 하나를 `FileShare.Read` 로 붙들어 만든다 — 읽기는 되고 삭제는
거부되므로 **백업은 성공하고 파괴만 실패**한다. 실기기에서 흔한 실패 모양이고,
백업과 파괴가 섞여 돌았다면 여기서 드러난다.

E 는 프로세스를 **진짜로 죽인다**(`Stop-Process -Force`). 죽이는 자리는 진행
이벤트로 잡는다 — `action` 은 나왔는데 `finished` 는 아직인 순간이 파괴 도중이다.
실측으로 400건 계획에서 52~128번째 사이에 걸렸다.

검사 결과는 `verify-p2.json` 에 항목별로 남는다. 판정은 셋이다 —
`pass` · `fail` · `inconclusive`. **전제를 세우지 못한 검사는 통과가 아니다.**
(예: `SysWOW64\Tasks` 와 `System32\Tasks` 의 내용이 같으면 32비트가 어느 쪽을
읽었는지 개수로 가를 수 없으므로 미결이다.)

결과는 양쪽에 남는다.

- 호스트: `testbed\harness\results\<run-id>\` (git 추적 제외)
- VM: `C:\remedy-lab\results\<run-id>\`

`stdout.txt` · `stderr.txt` · `run.json` · `state-before.json` ·
(픽스처를 쓰면) `state-armed.json` · `state-after.json` · `diff.json`.

픽스처를 쓰면 **`state-armed.json`** 이 비교 기준이 된다. 픽스처 생성 자체도 시스템
변경이므로, 그것까지 diff 에 섞이면 "remedy 가 한 일"을 분리할 수 없다.

## 채점 5 — 치료가 실기기에서 실제로 됐는가

`cargo xtask exam` 의 네 판정은 **전부 계획까지만 잰다.** 계획이 정상으로 서고
실행에서 거부되거나 조용히 아무것도 하지 않는 Action 은 어디에도 걸리지 않는다.
2026-09-05 하루에 그 틈으로 결함 셋이 지나갔고 셋 다 네 판정이 초록이었다.

```powershell
.\Invoke-ExamApply.ps1 -Threat search-hijack -Revert
.\Invoke-ExamApply.ps1 -Threat service-userinit -Plugin ..\..\ai-exam\runs\<회차>\plugin.yaml
```

### 되돌리기가 갱신기를 깨웠다 — v3 가 그것을 껐다

한동안 `-Revert` 는 채점 5 를 **불합격시켰다.** 되돌린 게스트는 시계가 맞춰지는
순간 자기가 열이레를 건너뛴 것으로 보고(기준 스냅샷이 2026-08-24 판이었다),
Chrome 과 Windows Update 가 **회차 도중에** 움직였다.

2026-09-11 실측 — `-Revert` 로 돌린 `evilai-locust` 가 불합격:

```text
치료가 만든 변화 4건 — 범위 밖인데 치료 전에는 없었다
  services/changed        GoogleChromeElevationService
  scheduled_tasks/added   \Microsoft\Windows\UpdateOrchestrator\MusUx_LogonUpdateResults
  scheduled_tasks/changed \Microsoft\Windows\UpdateOrchestrator\Reboot_AC
  scheduled_tasks/changed \Microsoft\Windows\UpdateOrchestrator\Reboot_Battery
```

**넷 다 remedy 가 한 일이 아니었다.** 차분을 열어 보면 Chrome 이 스스로
`151.0.7922.173` → `152.0.7977.83` 으로 갱신했다. 채점 5 는 전체 상태를 견주므로
그 소음을 *"치료가 만든 변화"* 로 센다.

**그래서 기준 스냅샷을 다시 떴다 — `remedy-lab-base-v3`** (같은 날). v2 에
자동 갱신 끄기를 더한 지점이다:

| 무엇 | 어떻게 |
|---|---|
| Windows Update | `wuauserv`·`UsoSvc`·`edgeupdate`·`edgeupdatem` 을 **Disabled** · `NoAutoUpdate` 정책 |
| Chrome · Edge | 갱신 예약 작업을 끄고 `UpdateDefault=0`·`AutoUpdateCheckPeriodMinutes=0` |
| **Defender** | **건드리지 않는다** — 실시간 보호·변조 방지 켠 채다 |

`UpdateOrchestrator` 의 예약 작업 열 몇 건은 **TrustedInstaller 소유라 관리자도 끌
수 없다**(`액세스가 거부되었습니다`). 그래서 서비스와 정책으로 위에서 막았다.

**이 손질은 `host\Disable-LabUpdaters.ps1` 한 줄로 다시 할 수 있다.** 스냅샷은
뜨지 않는다 — 되돌릴 수 없는 일은 사람이 한다. `-ReportOnly` 는 아무것도 바꾸지
않고 지금 상태만 찍는다.

상태 보고에 `wuauserv … Manual` 이 보여도 고장이 아니다. `WaaSMedicSvc` 가
Windows Update 를 고치는 것이 제 일이고 그 서비스는 끌 수 없어, **끈 직후에만
`Disabled` 로 보이고 곧 되돌아온다** — v3 로 되돌린 기계도 자리를 잡으면 같다.
**실질은 정책 키**이고, 갱신이 실제로 도는지는 채점 5 의 합격과 P2 의 시간이
말한다.

같은 명령이 그 뒤에 **합격했다** — `채점 5 합격 · exit 0`. **v2 는 지우지 않았다**;
되돌아갈 자리가 필요하면 `-Snapshot remedy-lab-base-v2` 로 준다.

재연결 자체는 되돌리기 경로에서도 정상이다 — `Invoke-ExamApply` 와
`New-ThreatSnapshot` 을 `-Revert` 로 한 번씩 돌려 확인했다(같은 날).

**세 시점을 뜬다** — 청정 → 감염 → 치료후. 그리고 차분 둘을 겹쳐 읽는다.

| 청정→감염 | 청정→치료후 | 뜻 |
|---|---|---|
| 있음 | **있음** | 위협이 밟는 자리면 **불일치**(불합격) |
| 있음 | 없음 | 치료됨 |
| 없음 | **있음** | 범위 밖이면 **치료가 만든 변화**(불합격) |

**위협마다 새로 적을 자료가 없다.** 판정 기준이 기계 자신이고, 어디를 볼지는
`expected-ops.txt` 가 정한다 — 응시자의 `plan.json` 에서 뽑으면 검증자가
피검증자를 믿는 것이고, 아무것도 계획하지 않은 답안이 아무 데도 안 보이는 채로
통과한다.

### 걸러 내는 것과 그 이유

| 갈래 | 왜 판정에서 빼는가 |
|---|---|
| 재부팅 대기 | `file.delete_on_reboot` 의 대상은 **다음 부팅까지 남아 있는 것이 맞다** |
| 우리 흔적 | 설계-03 §8 의 고정된 이름들 |
| 치료 전부터 있던 변화 | 살아 있는 기계가 스스로 한 것. 크롬이 부팅 직후 낡은 확장 판본을 정리하며 파일 179건을 지운다 |
| 판정 불가 | 남아야 하는 자리인데 **청정 기계에는 없었다** — 픽스처가 위협과 함께 설치한 정상 소프트웨어(appinit 의 Acme 에이전트) |

### 리눅스는 컨테이너에서 돈다

```bash
testbed/harness/linux/invoke-exam-apply.sh --threat ldso-preload     --bin /tmp/remedy-bookworm/release/remedy
```

새 컨테이너가 청정 기준이라 **되돌리기가 필요 없고, 살아 있는 기계가 스스로
만드는 잡음도 없다** — Windows 에서 181건이던 자리가 0이다.

판정 규칙은 같지만 **범위 안을 재는 방법이 하나 더 있다.** 리눅스 위협의
`expected-ops.txt` 는 `line=` 으로 지울 줄을 못박는다. 그러면 청정 기준과
견주는 대신 **그 줄만 빠졌는지**를 본다 — 감염 상태에서 그 줄들만 뺀 것과
치료 뒤 파일이 같아야 한다.

그래야 하는 이유가 실측으로 나왔다. `tls-intercept` 의 픽스처는 `/etc/hosts` 에
미끼 줄 하나를 더하고 컨테이너 자신의 호스트명 줄을 덮어쓴다. 청정 파일과
견주면 치료가 정확히 두 줄을 뺐는데도 **영원히 불합격**이 된다.

**대상이 남아야 하는지 없어져야 하는지는 손으로 적지 않는다.**
`machine/ops.json` 의 `edits_in_place` 를 두 하네스가 함께 읽는다 — 출처는
`Op::edits_in_place` 하나이고 `match` 에 와일드카드가 없어 Op 이 늘면
컴파일러가 분류를 요구한다.

#### 사람이 있는 회차 — `--attended`

`--yes` 는 *"화면 앞에 사람이 없다"* 는 선언이고, 그러면 계획기가
`cert_store.remove` 를 뺀다. `tls-intercept` 는 그래서 무인 회차에서 **미결**로
끝난다 — 잰 자리는 맞았지만 인증서를 재지 못했다.

```bash
testbed/harness/linux/invoke-exam-apply.sh --threat tls-intercept --attended     --bin /tmp/remedy-bookworm/release/remedy
```

코어는 stdin 이 **터미널인지**까지 본다. 파이프로 답을 밀어 넣으면 *"승인할
사람이 없습니다"* 로 거절되고 **그 거절은 승인 경로를 재지 않은 채 통과한다.**
그래서 컨테이너 안에서 `script` 로 pty 를 만든다 — Windows 쪽
`Approve-Interactive.ps1` 이 콘솔 핸들을 물려주는 것과 같은 이유다.

**승인 흐름은 두 갈래이고 둘 다 잰다.** 먼저 `아니오` 로 한 번 돌려 기계가
그대로인지 보고, 그다음 `예` 로 돌린다 — 승인하지 않았는데 무엇인가 바뀌는
것이 이 도구가 낼 수 있는 최악의 실패다. Windows 는 그것을
`Approve-Interactive.ps1` 이 재고 있었고 **리눅스에서는 이번이 처음이다.**

판정 줄이 `하네스가 사람 대신 '예' 로 답했다` 를 적는다. 그 회차의 합격은
*"사람이 승인하면 깨끗해진다"* 는 뜻이지 *"사람 없이 깨끗해진다"* 가 아니다.

| 위협 | 회차 | 판정 | |
|---|---|---|---|
| `ldso-preload` | 무인 | **합격** | 종료 1 · 범위 안 4곳 전부 |
| `tls-intercept` | 무인 | **미결** | 잰 3곳은 맞았다. 인증서는 코어가 미룬다 |
| `tls-intercept` | `--attended` | **합격** | 4곳 전부 · 계획이 5건으로 늘고 인증서가 사라진다 |

게이트가 무는지도 쟀다. `text_config.remove_line` 을 뺀 답안으로 돌리면
`ldso-preload` 가 **불합격**이 되고 `/etc/ld.so.conf.d/libc.conf` 에 남은 줄을
짚는다 — 그때도 `apply` 의 종료 코드는 **1(완전 치료)** 이다.

### 실행 중 상태 — 순서가 걸리는 자리

`evilai-locust` 의 위협 설명이 요구한다 — *"실행 중인 프로세스도 다뤄야 한다 …
있을 때도 없을 때도 처리돼야 한다."* **코퍼스 스냅샷에는 그 프로세스가 없어서
그 요구는 한 번도 시험된 적이 없었다.**

`Start-InfectedProcess` 가 세운다. 두 가지가 의도적이다.

- 진짜 페이로드는 함수를 정의하고 **곧바로 끝난다**(254 바이트 상수 배열).
  그래서 node 를 살려 두는 무해한 코드를 함께 준다 — 플러그인이 보는 것
  (이미지가 `node.exe` 로 끝나고 인자가 페이로드 폴더를 품는다)은 그대로다.
- **현재 디렉터리를 페이로드 폴더로 쥔다.** 그래야 죽이는 것이 지우는 것보다
  먼저 와야 한다는 요구가 진짜로 걸린다.

**두 쪽을 다 재고 다 기록한다.** `-NoProcess` 로 돌리면 프로세스를 세우지 않고,
증거는 `apply-result-no-process.json` 으로 따로 남는다 — 한 파일에 합치면 한
갈래를 다시 재는 것이 다른 갈래의 기록을 지운다. `cargo xtask exam-apply` 가
**둘 다** 요구한다: 한 쪽만 두면 *"탐지가 프로세스에 의존하게 되는 회귀"* 를
게이트가 못 잡는다.

| 갈래 | 계획 | |
|---|---|---|
| 기본 (프로세스 있음) | **7건** | `process.kill` 이 [1], `dir.delete_recursive` 가 [6] |
| `-NoProcess` | **6건** | `process.kill` 이 서지 않는다 — 판정은 그대로 선다 |

정답으로 돌리면 둘 다 종료 코드 1 이다. `payload-process` 를 뺀 사본으로 돌리면 —

```
종료 코드 3
  실패 [5] dir.delete_recursive … 다른 프로세스가 파일을 사용 중 (os error 32)

  남은 파일·폴더 1건 · 살아 있는 프로세스 1건
```

### 차분이 못 보는 자리 둘을 기계에 직접 묻는다

첫 물기 시험에서 **`범위 안 불일치 0건`** 이 나왔다 — 폴더 삭제가 실패했는데도.
관측기의 파일 섹션은 루트 **안의 파일**을 적지 루트 자신은 적지 않기 때문이다.

그래서 판정 직전에 게스트에 직접 묻는다.

| 검사 | 무엇을 |
|---|---|
| 남은 파일·폴더 | 없어져야 할 범위 안 대상이 아직 있는가 (`Test-Path`) |
| 살아 있는 프로세스 | 없어져야 할 자리를 인자로 쥔 프로세스가 아직 도는가 |

**재부팅 대기 대상은 뺀다** — `file.delete_on_reboot` 의 대상은 다음 부팅까지
남아 있는 것이 정상이라, 넣으면 `search-hijack` 이 매 회차 거짓 불합격이 된다.

### 재었다는 증거를 저장소에 둔다 — `--record` / `-Record`

채점 5 는 랩 기계가 필요해 `cargo xtask all` 안에서 돌 수 없다. 그래서
**아무도 안 돌리면 안 돌아간다.** 2026-09-05 에 그 구멍으로 실제로 지나갔다 —
`appinit-implant` 의 정답과 기대 Op 을 바꾸면서 실기기 결과가 낡았는데
알려 주는 것이 없었다.

합격 회차는 위협 폴더에 `apply-result.json` 을 남긴다. **정답의 자리는
`xtask` 의 `exam::REFERENCES` 가 안다** — `evilai-locust` 만 제품이 싣는
`plugins/evilai-locust` 이고 나머지 다섯은 시험 전용이다. 위협 폴더만 뒤지면
그 하나가 **정답 없는 위협으로 보이고 조용히 면제된다** (2026-09-05 실측).

지문은 정답 폴더의 **파일마다** 적는다. `plugin.yaml` 하나만 잡으면
`rules/*.yar` 이 바뀌어도 증거가 낡지 않는데, evilai 의 판별자가 정확히 그
YARA 룰이다.

```powershell
.\Invoke-ExamApply.ps1 -Threat search-hijack -Revert -Record
```
```bash
testbed/harness/linux/invoke-exam-apply.sh --threat tls-intercept --attended --record
```

`cargo xtask exam-apply`(그리고 `all`)가 그 증거를 본다.

| 무엇이 바뀌면 | |
|---|---|
| 정답 플러그인 | **게이트가 빨개진다** — 다른 답을 잰 결과다 |
| `expected-ops.txt` | **게이트가 빨개진다** — 다른 기준으로 잰 결과다 |
| 치료 코드 | 증거는 낡지만 **오프라인에서는 못 본다** |

마지막 줄이 이 검사의 한계다. 바이너리는 커밋되지 않아 견줄 것이 없고, 소스
지문으로 묶으면 무관한 커밋마다 빨개져 아무도 보지 않게 된다. 증거에 바이너리
지문과 시각을 적어 두는 것은 사람이 그 판단을 할 수 있게 하기 위해서다
(`snapshots` 검사가 같은 자리에서 같은 말을 한다).

**증거는 정답 플러그인의 것만 남는다.** 응시자 답안으로 `--record` 를 주면
하네스가 거절한다 — 그 위협의 *"정답이 기계를 고친다"* 는 기록이 응시자의
답으로 바뀌면 안 된다. 그리고 **합격만 증거가 된다.** 미결·불합격을 남기면
게이트가 그것을 보고 빨개지는데, 그때 할 일은 파일을 고치는 것이 아니라 다시
재는 것이다.

### 위협마다 무엇이 세우는가

| 위협 | 감염을 세우는 것 |
|---|---|
| `appinit-implant` · `service-userinit` · `search-hijack` | `guest/New-ThreatFixtures.ps1` |
| `evilai-locust` | **`host/InfectedState.ps1`** — **실행 중 상태까지 세운다**(아래). — P9 부터 있던 위협이라 코퍼스 스냅샷·P9 검증과 같은 모듈을 쓴다. 페이로드 바이트는 **룰 파일에서 만든다**(`Get-SynthPayloadBytes`) — 상수를 베껴 두면 룰만 고쳤을 때 조용히 어긋나고, 그때 발화하지 않는 페이로드로 "치료가 됐다" 가 나온다 |
| `ldso-preload` · `tls-intercept` | `linux/new-threat-fixtures.sh` |

**플러그인은 폴더째 보낸다.** `plugin.yaml` 하나만 보내면 `rules/*.yar` 이
빠지고, 코어는 그것을 정확히 경고하면서 그 룰을 평가하지 못한 채 계속 간다.
evilai 에서 실측했다 — 증거 5 → 4, 판정 1 → 0, 그리고 **0건을 수행한 채
"불합격"** 이 나왔다. 지금은 그 경고가 로그에 있으면 판정을 **미결**로 내린다:
그 회차는 이 플러그인을 잰 것이 아니라 일부가 빠진 사본을 잰 것이다.

### 첫 회차가 낸 것 (2026-09-05)

| 위협 | 판정 | |
|---|---|---|
| `search-hijack` | **합격** | 종료 1 |
| `service-userinit` | **합격** | 두 결함을 고친 뒤. 그전에는 종료 5 로 아무것도 수행되지 않았다 |
| `appinit-implant` | **합격** | 처음에는 불합격이었다 — 종료 코드는 1(완전 치료)인데 `AppInit_DLLs`·`LoadAppInit_DLLs` 가 **삭제**됐다. 청정 기계에는 `""` 와 `0` 으로 있는 값이라 되돌리는 것이 맞다 |

게이트가 정말 무는지도 쟀다. `REG_MULTI_SZ` 고침을 되돌린 바이너리로 돌리면
`search-hijack` 이 **불합격**이 되고 `BootExecute` 를 이름으로 짚는다.


## 픽스처 — 전부 무해한 모형

악성코드의 *구조*만 흉내 낸다. 페이로드는 로그 한 줄을 쓰고 끝난다.
네트워크 접속도, 암호화도, 은폐도 없다. 전부 `REMEDY-LAB-` 접두사가 붙어
찾아 지울 수 있고 실제 시스템 항목과 헷갈리지 않는다.

| 시나리오 | 만드는 것 | 무엇을 검증하려는 것인가 | 실전 확인 |
|---|---|---|---|
| `basic` | 랜덤 폴더의 페이로드 + 예약 작업 + Run 키 | 이름이 매번 바뀌는 대상의 탐지·제거 | 됨 |
| `watchdog` | 서로를 되살리는 프로세스 쌍 | 정지 후 종료 (설계-03 §2) | 됨 |
| `service` | 복구 동작이 걸린 서비스 등록 | 자동 소생 차단 (설계-03 §2) | 됨 |
| `hijack` | Winlogon `Userinit` 부분 오염 | 통째 삭제가 아닌 부분 편집 (설계-07 결함 1) | **미확인** |

**`watchdog` 은 실제로 재생성된다.** 안전판이 셋이고 하나라도 빠지면 VM 을 잡아먹는다.

1. 상대 탐지를 CIM 으로 한다. PS 5.1 의 `Get-Process` 에는 `CommandLine` 이 **없어서**
   항상 빈 값이 나온다. 그러면 상대를 영원히 못 찾아 매 주기마다 새로 띄우고,
   띄워진 것들이 또 띄우면서 지수로 불어난다 — 실측으로 30초 만에 **143개**까지 갔다.
2. 감시 프로세스 총수가 4를 넘으면 아무것도 띄우지 않는다. (1) 이 다시 틀려도
   폭주하지 않게 하는 이중 방어다.
3. 10분 뒤 스스로 종료한다.

고친 뒤 실측: 4초 만에 2개(alpha+beta)로 안정되어 32초간 그대로였고, 정리 1회차에
모두 종료됐다.

**`service` 는 등록과 복구 동작까지만 만들고 시작하지 않는다.** `cmd.exe` 는 서비스
제어 디스패처를 부르지 않으므로 SCM 이 30초를 기다린 뒤 1053 으로 실패시키고,
복구 동작이 걸려 있으면 재시작마다 또 30초씩 먹는다. remedy 가 제거해야 할 산출물은
'등록된 서비스 + 복구 동작'이고 그것은 정지 상태에서도 그대로 관측된다.
실제 SCM 재시작 경쟁까지 재현하려면 진짜 서비스 바이너리가 필요하다 —
**이 픽스처의 한계로 남겨 둔다.**

`hijack` 은 **원복에 실패하면 로그온이 막힌다.** `-IAcceptLoginRisk` 를 명시해야
동작하고, 스냅샷이 있는 상태에서만 쓴다.

정리는 `New-Fixtures.ps1 -Remove` 또는 스냅샷 복원. **확실한 쪽은 스냅샷 복원이다.**

## VM 이 죽었을 때

파괴적 테스트에서는 remedy 가 원격 세션 자체를 끊어버릴 수 있다. 그래서 모든
산출물을 **먼저 VM 디스크에 쓰고 마지막에 회수한다** — 결과를 연결 위에 얹어
두면 가장 알고 싶은 실패에서 정확히 그 데이터를 잃는다.

연결이 끊겨도 결과는 `C:\remedy-lab\results\<run-id>\` 에 남는다. 순서대로 시도할 것.

1. VM 재부팅 후 WinRM 이 살아나면 `Copy-Item -FromSession` 으로 회수
2. 부팅은 되는데 WinRM 이 죽었으면 VM 콘솔에서 VMware 공유 폴더로 복사
3. 부팅이 안 되면 가상 디스크를 다른 VM 에 붙여 마운트해서 꺼낸다
4. **회수한 뒤에** 스냅샷을 복원한다

## 알아둘 것

**인코딩 규칙이 파일 종류마다 정반대다.**

- `.ps1` 은 **BOM 이 있어야 한다.** 없으면 Windows PowerShell 5.1 이 ANSI(CP949)
  로 읽고, 한글 주석의 바이트를 따옴표나 괄호로 오독하면서 파싱이 무너진다.
- `.json` 은 **BOM 이 있으면 안 된다.** serde_json 을 비롯한 대부분의 파서가
  거부한다 (RFC 8259). 그래서 산출물은 `Out-File` 대신 `WriteAllText` 로 쓴다.

`Invoke-VmTest.ps1` 이 배포 직전에 BOM 과 문법을 모두 검사하므로, 편집기가
BOM 을 떼면 VM 에 닿기 전에 걸린다.

**문자열 안에서 변수 이름 뒤에 한글을 바로 붙이지 않는다.** PowerShell 은 `"$n개"` 의
`n개` 를 한 변수 이름으로 읽어 빈 값으로 편다(`$script:m건` · `$env:OS가` 도 같다). 하네스는
`Set-StrictMode` 를 켜지 않아 오류도 없다 — 2026-11-16 메뉴 하네스에서 한 칸은 그래서 실패했고(43칸
중 42), 정규식에 쓴 다른 칸은 접두어만 남아 개수가 틀려도 통과했다. `"${n}개"` · `"$($n)개"` · `"$n 개"` 로 쓴다. `cargo xtask all`(`ps1-vars`)이 추적하는
`.ps1` 전부에서 그 자리를 잡는다.

**WinRM 세션에는 콘솔이 없다. 그런데 만들 수는 있다.**

`apply` 는 `--yes` 가 없으면 stdin 이 터미널인지 본다. 원격 세션에서는 언제나
거짓이라 "승인할 사람이 없습니다"로 거절되고, **예/아니오 응답 경로가 통째로 시험
밖에 남는다.** `Approve-Interactive.ps1` 이 그 구멍을 메운다.

- `CONIN$` 를 **먼저 열어 본다.** 그것이 "콘솔에 붙어 있는가"의 진짜 답이다.
  `GetConsoleWindow` 은 창 없는 콘솔에서 거짓말을 하고, `AllocConsole` 부터
  부르면 이미 붙어 있을 때 실패한다. 두 방식 모두 실측으로 어긋났다.
- 열리지 않으면 `AllocConsole`. **WinRM 세션(세션 0, 대화형 데스크톱 없음)에서도
  성공한다** — 실측으로 remedy 가 실제로 승인 질문을 띄웠다.
- 그 핸들을 `SetStdHandle(STD_INPUT_HANDLE)` 로 못 박고, 자식은 stdin 을
  재지정하지 않고 띄운다. 핸들은 **상속 가능**해야 한다 — stdout·stderr 를
  재지정하면 `STARTF_USESTDHANDLES` 가 켜지고 상속 불가 핸들은 닿지 않는다.
- 답은 `WriteConsoleInput` 으로 밀어 넣는다. 파이프로는 안 된다 — 파이프면
  터미널이 아니고, 터미널이 아니면 애초에 묻지 않는다.

**이것을 별도 스크립트로 뺀 이유**가 있다. `AllocConsole` 은 프로세스의 표준
핸들을 갈아 끼우고, `FreeConsole` + `SetStdHandle` 로 되돌려도 PowerShell 의
호스트는 콘솔 화면 버퍼를 다시 잡지 못한다. 이후 `Write-Host` 가
"핸들이 잘못되었습니다"로 죽고 그 뒤의 로그가 통째로 사라진다. 한 스크립트
안에서 하다가 실제로 그렇게 됐다.

**돌고 있는 프로세스가 쓰는 파일은 `ReadAllText` 로 못 읽는다.**
`File::ReadAllText` 는 `FileShare.Read` 로 열어 글쓴이를 밀어낸다. 진행 이벤트
파일처럼 도는 동안 읽어야 하는 것은 `FileShare.ReadWrite -bor Delete` 로
직접 열 것. 모르고 쓰면 "다른 프로세스가 사용 중"으로 검사 자체가 죽는다.

**자식 프로세스의 출력 인코딩을 매번 명시할 것.** 빠뜨리면 .NET 이 콘솔
코드페이지(이 VM 은 CP949)로 디코드하는데 remedy 는 UTF-8 로 쓴다. 한글 문구가
깨져 `-match` 가 조용히 어긋나고, 시험은 "그 문구가 없다"고 보고한다. 호스트에서
예행할 때는 코드페이지가 달라 통과했다가 VM 에서만 실패했다.

**PowerShell 의 `foreach` 는 같은 스코프에 대입한다.** `Compare-State.ps1` 에서
`$a` 는 **후 상태**인데 루프 변수로 `$a` 를 썼다가 그대로 덮어써졌고, 그 뒤의
모든 섹션이 비어 보였다 — 프로세스 171건·서비스 281건이 "사라졌다"로 나왔다.

**상태 캡처에 `Get-Content` 를 쓰지 말 것.** `Get-Content` 는 각 줄에
`PSPath`·`PSDrive`·`PSProvider` 노트 속성을 붙인다. `PSProvider`(`ProviderInfo`)
가 다른 객체들을 물고 있는 그래프라 `ConvertTo-Json -Depth` 가 지수적으로
폭발한다. 실측으로 hosts 파일 **3줄**이 Depth 2 에서 이미 4,275자(평문 135자)
였고, Depth 8 에서는 끝나지 않다가 `capacity was less than the current size`
로 죽었다. `[System.IO.File]::ReadAllLines()` 를 쓰고 `[string[]]` 로 캐스팅한다.

**`Get-ChildItem` 은 경로가 `\*` 로 끝나면 `-Recurse` 를 무시한다.** 같은 디렉터리에
대해 `'C:\ProgramData\*' -Recurse -File` 은 **1건**, `'C:\ProgramData' -Recurse -File`
은 **10,605건**이 나온다. 이 함정 때문에 첫 VM 기준 캡처가 `파일 0` 으로 나왔고,
평평한 폴더로만 시험한 초기 검증은 이를 통과시켰다. `Capture-State.ps1` 은 이제
재귀를 직접 돌리며 후행 `\*` 를 떼고, 재파스 지점은 따라가지 않는다(순환·중복 방지).

**`-FilePaths` 기본값은 일부러 좁다.** `C:\ProgramData` 같은 큰 루트를 넣으면
백신 시그니처·로그가 끊임없이 바뀌면서 매 실행마다 가짜 변경이 쏟아지고 진짜
변경이 그 속에 묻힌다. 이 VM 에는 알약과 Defender 가 둘 다 있어 특히 그렇다.
넓은 범위가 필요하면 그 실행에서만 명시적으로 넘길 것.

### 판정 세 가지를 구분할 것

| 판정 | 뜻 |
|---|---|
| `pass` (exit 0) | 실제 변경이 모두 계획에 있었다 |
| `violation` (exit 1) | 계획에 없는 변경이 실제로 일어났다 |
| `inconclusive` (exit 2) | 계획 밖 변경은 못 찾았지만 **관측 자체를 믿을 수 없다** |

`inconclusive` 는 파일 목록이 상한에 걸려 잘렸거나, 전/후 캡처가 서로 다른 루트를
훑었거나, 훑은 루트가 아예 없을 때 나온다. 잘림과 루트 불일치는 변경을 **숨길** 수는
있어도 **만들어낼** 수는 없다 — 그래서 위반 판정은 그대로 믿을 수 있고 통과 판정만
미결로 낮춘다. **`inconclusive` 를 통과로 읽으면 안 된다.**

상태 스키마는 `remedy-lab.state/5` 이고, 판이 다른 캡처끼리는 `Compare-State.ps1` 이
비교를 거부한다. `/1`→`/2` 는 파일 수집이 재귀하게 된 판이라 수천 건의 가짜 '추가'가
나고, `/2`→`/3` 은 서비스에 복구 동작(`failure_action`)이 추가돼 모든 서비스가
'변경'으로 잡힌다. **스냅샷 안의 `baseline\state.json` 은 `/2` 판이다** — 비교는
매번 새로 뜨는 캡처끼리 하므로 문제되지 않지만, 그 파일을 직접 비교에 쓰면 거부된다.

**스냅샷을 되돌리면 게스트 스크립트도 스냅샷 시점 판으로 돌아간다.** `Reset-Vm.ps1`
이 복원 직후 저장소 최신본으로 맞춰 주지만(자격 증명이 저장돼 있을 때만), 이 함정은
한 번 실제로 밟았다 — 이미 고쳐 둔 fork bomb 이 복원과 함께 되살아나 VM 에
프로세스가 143개까지 쌓였다.

캡처 한 번은 프로세스 500여 개 기준 **5~10초**다. 픽스처를 쓰는 실행은 캡처가
세 번(before/armed/after)이므로 30초 안팎을 예상하면 된다. 파일 루트를 넓히면
해시 계산 때문에 훨씬 길어진다.

**Defender 는 끄지 않는다.** 설계-00 §5-1 에 따라 보안 제품이 깔린 환경이
주 배포 대상이다. 기본 스냅샷은 실시간 감시가 **켜진** 상태를 권장한다 —
그것이 고객 환경이다. 끈 상태의 스냅샷이 필요하면 별도로 하나 더 만들 것.

현재 테스트 VM 은 Windows 10 Enterprise 19045(22H2) 64비트, PS 5.1.19041 이고
**알약과 Windows Defender 가 함께 설치**되어 있으며 Defender 실시간 감시와
변조 보호가 모두 켜져 있다. 자사 제품이 깔린 상태를 그대로 재현한다는 점에서
좋은 조건이지만, 두 가지를 예상해 둘 것.

- remedy 바이너리가 두 제품 모두에게 실시간 검사를 받는다. 배포·실행이 느려지거나
  차단될 수 있고, 그것 자체가 확인해야 할 사항이다(설계-01 D7 서명·화이트리스트).
- **변조 보호가 켜져 있으면 Defender 예외 목록 원복이 막힐 수 있다.** 설계-03 §2 의
  해당 Op 를 시험할 때는 차단되는 것이 정상 동작인지 결함인지 먼저 구분할 것.

**VM 은 정적 링크 여부를 알려주지 못한다.** 테스트 VM 에는 UCRT 와 VC++
런타임이 깔려 있어 동적 링크 바이너리도 잘 돈다. 실제로 `+crt-static` 이
CI 의 `RUSTFLAGS` 에만 있던 동안 로컬 빌드는 전부 `VCRUNTIME140.dll` 을
임포트했고, **그 바이너리로 P2 검증 12/12 를 통과했다.** 검증은 통과하는데
배포될 물건은 다른 것이었고, 고객 PC 에서만 실행이 안 됐을 것이다.

지금은 `.cargo/config.toml` 이 플래그를 박고, 두 호스트 스크립트가 배포 전에
`cargo xtask static` 으로 산출물을 직접 본다. 설정을 믿지 않는다 —
`RUSTFLAGS` 환경변수가 설정되면 그 설정을 **통째로 덮기** 때문이다.

**빈 입력에 통과 도장을 찍지 말 것.** `@($null)` 은 빈 배열이 아니라 **null 하나를
담은 1개짜리 배열**이다. 이 함정 때문에 첫 P2 검증에서 모든 개수가 1로 나왔고,
"관찰 0바이트 동일" 같은 공허한 통과가 만들어졌다. 검증에서 가장 위험한 결과는
실패가 아니라 **아무것도 보지 않고 난 통과**다. `Verify-P2.ps1` 은 이제
비교할 것이 없으면 통과가 아니라 실패로 보고한다.

**`Start-Process` 로 성능을 재지 말 것.** 같은 바이너리 같은 인자가
`Start-Process -Wait -PassThru -RedirectStandard*` 로는 약 1.02초,
`ProcessStartInfo` 로는 약 0.03초다. 36배가 전부 측정 도구의 몫이다. 이것을
모르고 "실행 하한 1초" 를 remedy 의 성질로 보고한 적이 있다 — 그 위에 예산을
세웠다면 있지도 않은 문제를 고치러 갔을 것이다. **재는 쪽이 재는 대상보다
느리면 남는 것은 도구의 그림자다.** `Verify-P2.ps1` 은 `ProcessStartInfo` 를 쓴다.

`Invoke-VmTest.ps1` 은 그럼에도 `Start-Process` 를 쓴다. 자식이 **파일에** 쓴
출력은 remedy 가 세션을 끊어도 남기 때문이다. 대신 그쪽의 `duration_sec` 은
성능 수치가 아니다.

**최대 메모리는 살아 있는 동안 표본해야 한다.** 종료 후 `PeakWorkingSet64` 는
0 을 돌려준다(성능 카운터가 이미 사라졌다). 그리고 폴링은 소요 시간을 부풀리므로
**시간과 메모리는 서로 다른 실행에서 잰다.**

### 지금 확인할 수 있는 것

| 범위 | 상태 |
|---|---|
| 정적 바이너리가 실제 Windows 에서 뜨는가 | 확인됨 (P0) |
| `artifacts.json` · `scan.json` · `plan.json` 이 실기기에서 나오는가 | 확인됨 (P2) |
| 증거 그룹 · 그룹 단위 판정 · NFC · WOW64 · 결정성 | 확인됨 (P2) |
| 청정 환경 오탐 게이트 | `cargo test -p remedy-core --test corpus` |
| subject 17종 수집 · 지정 확장 토큰 · YARA | 확인됨 (P4, 26/26) |
| 격리·복원·저널 · 컨테이너 변조 탐지 | 확인됨 (P5, 23/23) |
| 실행기 · 승인 게이트 · 뮤텍스 · 크래시 재기동 | 확인됨 (P6, 50/50) |
| **불변식 P** | 확인됨 (P6) — 계획기가 도출한 Action 2건과 실제 변경 2건이 정확히 일치 |

`corpus/clean/` 의 스냅샷은 이 하네스가 실제 Windows 에서 뜬 것이다.
`Invoke-P2Verify.ps1 -ImportCorpus` 로 갱신하며, gzip 으로 보관한다
(실측 12.9MB → 1.9MB). CI 는 VM 없이 그 스냅샷으로 오탐 게이트를 돌린다.

반입할 때 `run_id` · `created` · `collected_at` · `hostname` 을 고정값으로
바꾼다. **같은 기계가 같은 상태면 같은 파일이 나와야 한다** — 그러지 않으면
검증을 한 번 돌릴 때마다 내용이 같은 2MB 짜리 블롭이 이력에 새로 쌓인다.
파일의 `mtime` · `ctime` 은 건드리지 않는다. 그것은 실행이 아니라 관찰이고
룰이 조준할 수 있는 값이라, 지우면 코퍼스가 검사하는 범위가 조용히 줄어든다.

**불변식 P 대조는 P6 부터 의미를 갖는다.** 그 전에는 계획이 늘 비어 있어
`pass` 가 "계획에 없는 변경이 없었다" 가 아니라 "검사할 계획이 없었다" 였다.

대조에 쓰는 문자열은 **`actions[].target` 과 `actions[].match` 뿐이다.**
처음에는 `plan.json` 의 모든 문자열을 재귀로 긁었는데, 봉투의 `host.os` 가
`"windows"` 라서 **`C:\Windows` 아래에서 무엇이 바뀌어도 "계획에 있다"** 로
읽혔다. 치료 도구가 가장 큰 사고를 낼 수 있는 자리가 통째로 검사에서 빠진 채
판정은 통과로 나왔고, P6 첫 VM 검증에서 실제로 그렇게 나왔다.

**저절로 일어나는 변화는 판정에서 뺀다.** 프로세스 증감, 그리고 서비스의
**실행 상태만** 달라진 것이다 (실측: `W32Time` 이 시각 동기화를 마치고 스스로
멈췄다). 진단하지 못하는 것을 위반이라 부르면 검증은 늑대소년이 되고, 그러면
진짜 위반이 났을 때 아무도 보지 않는다. 다만 **숨기지는 않는다** — 뺀 것은
`volatile_changes` 로 남고 화면에도 뜬다. 서비스의 시작 유형·이미지 경로·복구
동작이 달라진 것은 저절로 일어나지 않으므로 그대로 위반이다.

**관측자는 자기 자신을 세지 않는다.** 캡처를 두 번 뜨면 그 두 프로세스는 인자가
달라 서로 다른 항목으로 잡히고, 아무도 하지 않은 변경이 diff 에 생긴다.
`Capture-State.ps1` 이 `$PID` 를 걸러 낸다.

이 대조기가 실제로 실패하는지는 따로 확인했다 — 진짜 캡처를 가져다 계획에 없는
파일 삭제·서비스 시작 유형 변경·복구 동작 변경·예약 작업 삭제를 각각 심었고
넷 다 위반으로 나왔다. 실행 상태만 바꾼 것과 아무것도 안 바꾼 것은 통과였다.

---

## Linux — 컨테이너에서 돈다

Windows 쪽은 VM 스냅샷으로 격리를 얻는다. Linux 는 **컨테이너**로 얻고, 그 편이
싸다 — 되돌릴 것이 없이 버리면 된다.

개발용 WSL 에서 돌리지 않는다. 하네스가 `/etc/hosts` 를 고치고 systemd 유닛을
지우고 프로세스를 죽인다. WSL 에는 그 밖에 **systemd 가 PID 1 이 아니라는**
문제도 있는데, Linux 의 `service.disable`·`service.delete` 는 순수 파일 조작
(`.wants/` 링크와 유닛 파일 제거)이라 그것 없이도 잰다.

| 파일 | 실행 위치 | 역할 |
|---|---|---|
| `linux/lab-plugin.yaml` | — | 검증용 실험 플러그인 (**치료까지 간다**) |
| `linux/new-fixtures.sh` | 컨테이너 | 무해한 픽스처 생성/정리. `--force` 없이 컨테이너 밖에서는 멈춘다. 사용자 alice · bob 과 그 홈(이슈 #172 — `/home` 의 파일 · 링크 홈 · 점 폴더의 미끼 · setuid 자리 채우기 · 사용자 유닛)도 세우고, 지울 때는 **이 스크립트가 만든 사용자만**(GECOS 표지) 지운다. `/home/b` · `/home/test` 에 이 스크립트가 만들지 않은 것이 있거나, 표지 없는 사용자 alice · bob 이 있거나, uid 4242 · 4243 을 다른 이름이 쓰거나, 사용자 없는 그룹 alice · bob 이 있거나, www-data 사용자 · 그룹이 없으면 **픽스처를 하나도 만들기 전에** 멈춘다(그 뒤에 멈추면 하네스가 정리하지 않고 끝나 `--force` 로 돈 기계에 cron · 유닛 등이 남았다) |
| `linux/capture-state.sh` | 컨테이너 | 상태 캡처. **remedy 를 전혀 쓰지 않는다**. 소유자(uid:gid)와 링크 자체의 소유자도 담는다. 홈의 큰 자리 채우기(`remedy-lab-big.bin`)도 담는다 |
| `linux/verify-linux.sh` | 컨테이너 | 검증 본체 — 수집·판정·계획·치료·격리·복원·저널. **엔진 1.37.0 부터 41칸(무인 apply 의 인증서 거절 C0 · CA 도구가 없는 이미지는 못 잼 둘을 더해 43) · 1.31.0 ~ 1.36.0 은 40칸(이 기계의 펌웨어의 칸 다섯 · 42) · 1.28.0 ~ 1.30.0 은 35칸(지금 도는 커널의 칸 셋 · 37) · 1.27.0 은 32칸(이슈 #172 칸 열둘 · 34) · 그 앞의 엔진은 20칸** — 치료(C)는 `--yes` 가 아니라 pty 에서 하네스가 '예' 를 넣는 대화형 승인으로 한다(`script` · 명령 안에서 `TERM=dumb NO_COLOR=1` — 계획에 신뢰 루트 인증서 제거가 들어 있고 C1 은 승인 프롬프트가 떴는지도 본다) · 무인 apply(C0 — 복원 뒤 같은 계획을 `apply --yes` 로 부으면 5 · lab-ca.crt 그대로 · capture-state 앞뒤가 같다 · 이벤트 파일 · 저널 · 격리소 없음 · 1.37.0 앞의 엔진은 건너뛰고 `JUDGE_ALL=1` 은 판정한다) · 이 기계의 펌웨어(FW1 `firmware-plugin.yaml` 의 collect 가 `/sys/class/dmi/id` 의 칸 일곱과 같고 · 없으면 0건 · 부팅 방식은 `/sys/firmware` 가 가려진 컨테이너에서 `unknown` · FW2 그 한 건으로 scan 이 2 · FW3 firmware 를 선언하지 않은 룰의 결과에 그 배열이 없다 · FW4 · FW5 `firmware-vm.sh` 의 OVMF 가상 머신 안에서 `uefi` 와 네트워크 카드가 있으면 network_boot `yes` · 없으면 `no` — 도구는 컨테이너 안에서만 apt 로 깔고 못 깔면 못 잼 · 1.31.0 앞의 엔진은 건너뛴다 · 러너 호스트의 실물은 `crates/remedy-cli/tests/running_firmware.rs`(H2)) · 지금 도는 커널(K1 `kernel-plugin.yaml` 의 collect 가 한 건을 담고 `uname -r` · `uname -v` · `/proc/version_signature` 와 같은가 · release_noarch 는 하네스가 따로 셈한다 · K2 dpkg 기록에 `linux-image-$(uname -r)` 자리 채우기를 잠시 넣으면 scan 이 그것을 이어 2, 되돌리면 0 — 컨테이너는 호스트의 커널을 쓰므로 이미지에 그 이름이 없다 · K3 kernel 을 선언하지 않은 룰의 artifacts · scan 결과에 kernel 배열이 없다. 1.28.0 앞의 엔진은 건너뛰고 `JUDGE_ALL` 도 넘기지 않는다 · 러너 호스트의 실물은 `crates/remedy-cli/tests/running_kernel.rs`(H1)가 CI 리눅스 잡의 `cargo test` 에서 잰다) · 홈 찾기(A4 `/home` 의 파일 뒤의 홈 · A5 점 폴더를 홈으로 담지 않음 · A6 잘림 없음 · A7 링크 홈) · 글롭 폴더 칸의 토큰(A8 린트 · A9 'scan_roots 밖' 0줄 · A10 홈마다 약 20 MB 본문 — `max_size`) · 제자리 복원(D5 — CA 도구가 없는 이미지는 치료가 거부한 인증서 한 항목만 거부해 3 · 그 자리는 D5b 못 잼) · 소유자 · mode · 링크까지 같은가(D6) · 링크로 바뀐 부모 너머에 쓰지 않는가(D7 · 5) · 꺼낸 사본이 꺼낸 계정의 것이고 setuid · setgid 가 없는가(D8 — 컨테이너 안의 빈 폴더로 한 번 더 꺼내 잰다 · 파일 권능은 이미지에 `setcap` 이 없어 코어 단위 시험만) · 꺼낼 폴더 자리에 사용자가 둔 링크를 따라 꺼내지 않는가(D9 — alice 의 폴더 안의 alice 링크가 root 의 빈 폴더를 가리킨다 · 5 · 그 폴더에 생긴 것 0개). D3 은 컨테이너 안에 새로 만든 root 의 0700 폴더로 꺼내고 센 뒤 결과 폴더의 `extracted` 에 복사한다 — 결과 폴더(호스트가 붙인 폴더)로 바로 꺼내면 같은 결과 폴더를 다시 쓰는 회차에서 1.27.0 의 꺼낼 폴더 가드가 5 로 멈춘다(2026-11-27 잼). 남아야 할 것(B3 · C3)에 bob 의 자동실행과 홈의 큰 자리 채우기(`remedy-lab-big.bin`)가 든다. 결과 JSON 의 이름 · detail 은 쓸 때 이스케이프한다. 그 앞의 엔진이면 그 칸을 건너뛰고(실패로 세지 않는다), 공개본에서 결함을 재현할 때만 `JUDGE_ALL=1` 로 판정한다(1.26.0 · 2026-11-27: A4 · A5 · A9 · A10 · D6 · D7 · D8 · D9 실패 — 24/32 · D8 은 사본이 0:0 · 4755 — root 의 setuid 사본 · D9 는 root 의 빈 폴더에 root 소유로 12개) |
| `linux/glob-plugin.yaml` | — | A8 ~ A10 의 수집 실험 플러그인 — `%ALLUSERPROFILES%/bin/remedy-lab-big*` 글롭(`min_core` 1.27.0). 그 앞의 엔진을 `JUDGE_ALL=1` 로 잴 때는 하네스가 `min_core` 만 낮춘 사본을 쓴다 |
| `linux/kernel-plugin.yaml` | — | K1 · K2 와 H1 의 점검 실험 룰(`min_core` 1.28.0) — `kernel` 의 `release` 를 capture 해 dpkg 기록의 이름 `linux-image-${run.r}` 와 잇는다. 이어지면 판정 2, 아니면 0. 치료 계획은 비어 있다 |
| `linux/firmware-plugin.yaml` | — | FW1 ~ FW5 와 H2 의 점검 실험 룰(`min_core` 1.31.0) — `firmware` 한 건이 있으면(`vendor exists`) 판정 2, 없으면 0. 치료 계획은 비어 있다 |
| `linux/firmware-vm.sh` | 컨테이너 | FW4 · FW5 의 입력 — QEMU + OVMF 가상 머신을 갈래마다(네트워크 카드 하나 · 없음) 두 번 띄운다. 첫 부팅이 부팅 항목을 짓고, 둘째 부팅(`-kernel`)의 initramfs 가 efivarfs 를 붙여 게스트 안에서 `remedy collect` · `scan` 을 돌린다(동적 실행 파일이면 그 라이브러리를 싣는다). `--install` 은 컨테이너 안에서만 apt 로 깐다 · 전제가 없으면 종료 98 |
| `linux/trunc-verify.sh` | 컨테이너 | **수집 상한에 걸려 잘렸을 때 6 이 나오는가** (아래) |
| `linux/invoke-linux-verify.sh` | 호스트 | 컨테이너를 띄워 위를 부른다(환경 `JUDGE_ALL` 을 넘겨 준다) |
| `linux/fixtures/*.crt` | — | 자기서명 시험용 인증서 둘. 2126년까지 유효하다 |
| `linux/corpus-all-subjects.yaml` | — | 코퍼스용. **아무것도 맞히지 않는다** |
| `linux/corpus-kernel.yaml` | 컨테이너 | 코퍼스용 — 지금 도는 커널 **만**(코어 1.28.0). 그 앞에 뜬 스냅샷에는 `kernel` 배열이 없어 따로 뜬다. 컨테이너에서 뜨면 호스트의 커널이 담긴다 — `corpus/clean/docker-debian12-kernel.json.gz` 는 WSL2 위 bookworm 컨테이너에서 떠 WSL2 커널이다. **아무것도 맞히지 않는다** |
| `linux/new-corpus-snapshot.sh` | 랩 기계 | 청정 스냅샷 |
| `linux/invoke-corpus-snapshot.sh` | 호스트 | 여러 배포판의 청정 스냅샷을 컨테이너에서 떠 온다 |
| `linux/new-threat-fixtures.sh` | 컨테이너 | AI 시험 위협의 감염 상태를 세운다 |
| `linux/new-threat-snapshot.sh` | 호스트 | 그것을 뜬다 → `threats/<위협>/infected/` |
| `linux/threats/*-collect.yaml` | — | 그때 쓰는 수집 매니페스트. **아무것도 맞히지 않는다** |

### 이것이 재는 것

**Linux 에서 `apply` 가 한 번도 실기기에서 돈 적이 없었다.** 쓰기 백엔드의 단위
시험은 전부 임시 디렉터리 위에서 돈다. 진짜 `/etc` · 진짜 systemd 유닛 · 진짜
cron 파일 · 진짜 프로세스 위에서 무엇이 일어나는지는 이 하네스가 처음 봤고,
**첫 회차에 제품 결함 여섯을 냈다** (2026-09-03):

| 결함 | 어디 |
|---|---|
| 모르는 `restore` 이름이 조용히 엉뚱한 Op 이 된다 | `remedy-sdk/src/lint.rs` |
| `%ALLUSERPROFILES%` 가 `/root` 아래를 전부 홈으로 센다 | `remedy-platform/src/linux.rs` |
| G6 의 고정 자리 목록에 이름 원복 넷이 빠졌다 | `remedy-plan/src/guard.rs` |
| `restore` 가 술어를 안 붙여 `apply` 가 통째로 멈춘다 | `remedy-plan/src/derive.rs` |
| hosts 줄을 재구성해 탭 하나에 대조가 걸린다 | `remedy-artifacts/src/record.rs` |
| 끈 cron 줄을 "없다" 로 봐 `delete` 가 건너뛰어진다 | `remedy-platform/src/linux.rs` |

넷은 **Windows 에도 있던 것**이다 — Linux 가 처음 밟았을 뿐이다.

### 판정은 셋이다

통과 · 실패 · **못 잼**. 셋째가 없으면 잴 수 없던 것이 둘 중 하나로 접히고,
어느 쪽으로 접든 거짓말이 된다. 통과로 접으면 *"재지 않았다"* 가 *"오탐이
없다"* 로 읽히고, 실패로 접으면 고칠 것이 없는 자리를 계속 붉게 보여 사람이
실패를 무시하는 법을 배운다. `verify-linux.json` 에서 못 잰 것은 `ok: null` 이다.

### 이미지를 고르는 이유

`cert_store.remove` 가 `update-ca-certificates` 를 요구한다 — 인증서 파일만
지우면 `ca-certificates.crt` 번들에 남아 신뢰가 사라지지 않기 때문이다. 그 도구가
없는 이미지에서는 그 Op 이 **거부되는 것이 옳고**, 하네스는 그 자리를 "못 잼"
으로 적는다.

| 이미지 | glibc | update-ca-certificates |
|---|---|---|
| `rust:1.96-bookworm` | 2.36 | **있다** ← 기본값 |
| `debian:12` | 2.36 | 없다 |
| `ubuntu:24.04` | 2.39 | 없다 |

바이너리도 bookworm 에서 만든다. 2.36 에서 만든 것은 셋에서 전부 돌지만, 2.39
에서 만든 것은 bookworm 에서 안 돈다.

### 수집 상한 — `trunc-verify.sh`

관측 불완전(6)의 사유 넷 중 **잘림만** 아무 데서도 재어지지 않았었다.
까닭은 상한이 크고 손잡이가 없다는 것이다 — `Scope::max_files` 는
**500,000 이 코드에 박혀** 있고(`scope.rs` · `pipeline.rs` 두 자리)
매니페스트로도 `--config` 로도 바꿀 수 없다. 그래서 **진짜로 넘긴다.**

```bash
docker run --rm \
    -v "$PWD:/repo" \
    -v <Windows 쪽 .cargo 의 WSL 경로>/registry:/usr/local/cargo/registry \
    -v remedy-bookworm-target:/tmp/remedy-bookworm \
    -e CARGO_TARGET_DIR=/tmp/remedy-bookworm \
    rust:1.96-bookworm bash /repo/testbed/harness/linux/trunc-verify.sh
```

시작할 때 볼륨의 release 를 앵커 없이 짓는다 — 다른 하네스가 앵커를 박아 지은 판이 남아 있어도 그 판으로 재지 않는다.
컨테이너의 rustup 이 고정한 판을 받지 못하는 망이면 WSL 툴체인을 읽기 전용으로 더 붙인다(`trunc-verify.sh` 머리).

**파일 50만 개를 만들고 지우는 일이라 컨테이너가 맞는 자리다.** 끝나면
컨테이너와 함께 사라지고 랩 VM 의 디스크를 50만 inode 로 채우지 않는다.
`split -b 20` 으로 찍어 내면 만드는 것도 싸고, 20바이트짜리는 읽기도
해시도 싸다.

> **2026-10-26 — 사유 단정을 `수집이 상한에 걸려 잘렸습니다`(화면 마감 뒤 문구)로 맞췄다 · 판정
> 7/7.** 같은 바이너리(볼륨의 `317f61dc…`)로 맞추기 전에 돈 회차는 6/7 이었다.

**2026-09-12 실측 — 판정 7/7.**

| 무엇 | 관측 |
|---|---|
| 500,001개 | **6** · `수집이 상한에 걸려 잘렸습니다` |
| 처리 시간 | `항목 500001개 · 처리 500000개 · 경과 5초` |
| 잘려도 | `흔적 0건` 을 그대로 보고한다 — *아무것도 못 봤다* 가 아니다 |
| 100개 (음성 대조) | **0** · `위협이 발견되지 않았습니다` |

음성 대조가 없으면 6 이 나왔다는 사실만으로는 *"이 룰은 늘 6 을 낸다"* 와
구별되지 않는다.

**보고만**: `max_files` 500,000 이 두 자리에 각각 박혀 있다
(`Scope::diagnostic` 과 `pipeline.rs`). 한쪽만 고치면 진단 모드와 일반
회차의 상한이 갈라진다.

### 쓰는 법

```bash
# 1. 배포 바이너리 (한 번)
mkdir -p /tmp/remedy-bookworm
docker run --rm -v "$PWD:/repo:ro" \
    -v <Windows 쪽 .cargo 의 WSL 경로>/registry:/usr/local/cargo/registry \
    -v /tmp/remedy-bookworm:/t -e CARGO_TARGET_DIR=/t \
    -w /repo rust:1.96-bookworm \
    cargo build --release --offline -p remedy-cli

# 2. 검증
testbed/harness/linux/invoke-linux-verify.sh

# 공개본(엔진 1.27.0 앞)에서 이슈 #172 의 칸을 판정해 결함을 재현할 때만
JUDGE_ALL=1 testbed/harness/linux/invoke-linux-verify.sh --bin <공개본의 remedy>
```

레지스트리를 읽기 전용으로 걸면 안 된다 — `yara-x` 의 빌드 스크립트가 그 아래에
쓴다.

**레지스트리는 Windows 쪽을 물린다**(`<Windows 쪽 .cargo 의 WSL 경로>/registry`).
WSL 의 `~/.cargo/registry` 를 쓰던 예전 줄은 **오프라인 빌드를 깨뜨린다** —
그쪽은 Windows 에서 매일 도는 빌드를 따라가지 못해 낡고, `--offline` 이 새
의존을 못 찾아 선다(2026-09-12 실측). 콘솔 캡처는 이미 Windows 쪽을 물고
있었다 — **한 저장소가 두 말을 하고 있었다.**

### 실측 (2026-09-12 · rust:1.96-bookworm)

**통과 20 · 실패 0 · 못 잼 0.** 계획된 Op 13종이 전부 수행됐고, 미룬 둘
(`service.stop` · `service.clear_recovery`)은 카탈로그가 `linux_from: None` 이라
선언한 것이다. 2026-09-03 에 잰 값과 **하나도 달라지지 않았다.**

결과는 `results/linux-<태그>/verify-linux.json` 에 남는다. `results/` 는
`.gitignore` 에 있으므로 **저장소에 들어가지 않는다** — Windows 쪽과 같다.
숫자를 남기려면 이 문단처럼 문서에 적는다.

### 위협 스냅샷도 실기기에서 뜬다 (2026-09-04)

AI 시험 위협 다섯의 감염 스냅샷이 **전부 손으로 쓴 JSON** 이었다. 그런 스냅샷은
두 가지를 못 한다 — **다시 뜰 수 없고, 실기기가 낼 수 없는 모양을 담을 수 있다.**
둘 다 실제로 일어났다.

리눅스 둘(`ldso-preload` · `tls-intercept`)을 옮겼다. 컨테이너에 감염 상태를
실제로 세우고 진짜 `collect` 를 돌린다.

```bash
testbed/harness/linux/new-threat-snapshot.sh --threat ldso-preload
testbed/harness/linux/new-threat-snapshot.sh --threat tls-intercept
```

| | 합성 | 실기기 |
|---|---|---|
| ldso-preload | 12건 | **18건** |
| tls-intercept | 11건 | **155건** (인증서 143) |

tls 쪽 인증서가 3 → 143 이 된 것이 이 이동의 값이다. 청정 루트 CA **142개**가
같은 스냅샷에 함께 있으므로, *"자가서명으로 가르면 안 된다"* 를 이제 채점이
실제로 잰다.

**옮기자 우리 정답 플러그인이 무너졌다.** `tls-intercept` 정답이 인증서를
`store equals "system"` 으로 좁히고 있었는데, 수집기는
`/usr/local/share/ca-certificates` 를 `local` 이라 적는다 — 소스가 그 자리를
*"악성 루트 CA 가 들어오는 자리"* 라 부르는 곳이다. 실기기 스냅샷에서 **판정이
서지 않았다.**

뿌리는 더 아래였다. `ENUMERATED_FIELDS` 의 `cert_store.store` 값 전수에
`local` 이 없었고 `defined: true` 라, 작성자가 옳은 값을 쓰면 린트 오류가
나고 목록에 있는 `system` 을 쓰면 조용히 0건이 됐다. 값 전수를 고치고 수집기
상수와 카탈로그를 묶는 시험을 붙였다.

**페이로드는 실검체가 아니다** — 크기만 맞춘 무해한 자리 채우기다. 그래서
`corpus/infected/` 에는 넣지 않는다.

> **2026-09-05 정정.** 여기 *"그쪽은 실검체 바이트가 들어간 것만 담는다"* 고
> 적었다. **틀렸다.** `corpus/infected/` 도 파일 본문은 실검체가 아니라
> **룰에서 합성한 바이트**다 — 저장소에 악성 바이트를 들이지 않기로 한
> 결정이고, `xtask/src/yara.rs`
> 가 *"검체는 저장소 밖에 있고 앞으로도 들어오지 않는다"* 고 적는 그 규칙이다.
>
> 두 곳을 가르는 것은 바이트가 아니라 **레코드의 출처**다. `evilai-locust` 의
> 경로·지속성·AV 예외는 실검체에 감염된 VM 에서 수집기가 뜬 그대로이고,
> `New-InfectedSnapshot.ps1` 이 커밋 직전에 **본문만** 바꿔친다. 실검체
> 바이트로 룰이 발화하는지는 `cargo xtask yara`(G9)가 따로 잰다 — 16/16.

`ctime` 과 이미지가 소유한 파일들의 시각은 다시 뜰 때 달라진다. 우리가 세우는
파일의 `mtime` 은 고정하지만 `ctime` 은 고정할 수 없다 — **기계의 사실이므로
감추지 않는다.**

### Windows 위협 스냅샷도 실기기에서 뜬다 (2026-09-04)

리눅스 둘에 이어 Windows 셋(`appinit-implant` · `service-userinit` ·
`search-hijack`)을 옮겼다. **다섯 위협의 감염 스냅샷이 전부 손으로 쓴 것**
이었고, 그런 자료는 다시 뜰 수 없고 실기기가 낼 수 없는 모양을 담을 수 있다.

```powershell
.\testbed\harness\host\New-ThreatSnapshot.ps1 -Threat service-userinit
```

| | 합성 | 실기기 |
|---|---|---|
| appinit-implant | 16건 | **574건** (방화벽 규칙 510) |
| service-userinit | 8건 | **6,392건** (서비스 713) |
| search-hijack | 16건 | **355건** (프로세스 164) |

#### 되돌린다 — 여기가 이 하네스의 위험한 자리다

게스트 스크립트가 `AppInit_DLLs` · `Userinit` · `BootExecute` · `Path` 를
만진다. **틀리면 기계가 로그온되지 않는다.** 그래서

- 바꾸기 전에 전부 `threat-backup-<위협>.json` 에 담고, 그 파일을 **덮어쓰지
  않는다** — 두 번째 생성이 감염 상태를 원본으로 담으면 되돌릴 곳이 없어진다
- 호스트 스크립트가 `finally` 에서 반드시 정리를 부른다
- 정리한 뒤 값이 실제로 돌아왔는지 **되읽어 확인**하고, 남아 있으면
  스냅샷으로 되돌리라고 말한다

재부팅하지 않는다. 값을 세우고 수집한 뒤 곧바로 되돌리므로 창이 초 단위다.

#### 실기기가 합성과 다른 자리 넷

| | 합성이 적던 것 | 수집기가 내는 것 |
|---|---|---|
| `service.state` | `running` · `stopped` | **`unknown`** — 실행 여부는 레지스트리에 없다 |
| `service.start_type` | `demand` | **`manual`** — `Start=3` 의 이름 |
| `service.name` | `Host Cache Service` | **`SvcHostCache`** (고쳤다, 아래) |
| `file.signature` | 없음 | `{"trusted": false}` 가 실행 파일마다 붙는다 |

앞의 셋이 `service-userinit` 하나에 몰려 있었고, THREAT.md 가 *"상태 실행 중"*
과 *"표시 이름 Host Cache Service"* 를 적고 있었다 — **둘 다 스냅샷에 없는
값**이었다. 출제자 주의 2번이 금지하는 바로 그 갈라짐이다.

`service.name` 은 제품을 고쳤다. `id` 의 복사본이라 아무 정보도 나르지 않았고,
사람이 보는 이름이 버려졌다. 이제 `DisplayName` 을 담되 OS 서비스의 간접
문자열(`@%SystemRoot%\...,-101`)은 담지 않는다 — 읽을 수 없는 값이므로 그때는
키 이름을 쓴다. 실기기 713개 중 **82개**가 진짜 이름을 갖게 됐다.

`service.state` 는 제품이 옳다. THREAT.md 쪽에 *"관측 도구는 돌고 있는지를
담지 못한다"* 를 적어 보고서와 자료를 맞췄다.

#### 넓은 경로 + `structured_config` = 종료 코드 6

`appinit-implant` 을 `C:\ProgramData` 로 뜨자 **잘림**이 났다. 범인은 Windows
자신의 원격 분석 설정이다 — `utc.privacy.json` 4.0 MB · `utc.allow.json`
2.4 MB. JSON 하나가 잎 수만 개를 내고 `scope.max_files`(5만)를 삼킨다.

**잘린 스냅샷은 채점 데이터가 될 수 없다.** 그 상태의 "위협 없음" 은 "못 봤다"
이기 때문이다. 그 위협만 벤더 폴더까지 좁혔고, 폭 경고가 이제 무엇을 잃는지
말한다(`lint.rs`).

#### 크기

`service-userinit` 이 1.9 MB 로 가장 크다 — `C:\ProgramData` 의 파일 5,642개가
대부분이다. 다시 떠도 바뀌는 것은 우리가 만든 파일 셋의 `ctime` 뿐이므로
churn 은 작다. 남겨 두는 이유는 THREAT.md 가 *"`C:\ProgramData` 는 정상 벤더도
쓰는 자리다"* 를 오탐 위험으로 적고 있어서다 — 그 문장이 이제 자료에 있다.

---

## 출시 길의 게이트 — 일부러 깨뜨린 입력 (2026-11-22)

게이트가 실제로 막는지는 이름이 아니라 **일부러 깨뜨린 입력**으로 본다. 아래 표는 기계가 보는 게이트마다 막는 자리 · 그 음성
시험 · CI 가 스스로 도는지다. 각 음성 시험은 지을 때 막는 줄을 뺀 사본에 돌려 그 시험이 실패하는 것까지 쟀다. 게이트를 고치면
그 음성 시험을 함께 고친다 — 시험이 없는 칸(*없음* · *손*)은 바꾼 사람이 깨뜨린 입력을 손으로 주고 그 결과를 PR 에 적는다.

| 게이트 | 막는 자리 | 일부러 깨뜨린 입력 | CI |
|---|---|---|---|
| ① 새 룰 하네스 | `ci/batch.sh` 의 하네스 셈 · `testbed/harness/linux/emergency-checks.sh` · `testbed/harness/host/Invoke-RuleHarness.ps1` | 리눅스 — 종료 1 하네스(`bash ci/emergency-checks-test.sh` 회차 A) · 하네스 없는 바뀐 룰 → 멈춤(`bash ci/batch.sh selftest`). Windows 의 입력 가드 · 하네스 throw 는 손(2026-11-22) | 리눅스 예 · Windows 아니다 |
| ② 정식 파일 | `emergency-checks.sh` · `testbed/harness/host/Invoke-EmergencyChecks.ps1` · 기대 룰 폴더 `bash ci/batch.sh rule-dirs`(최종 확인 `release-final-check.sh` · `Invoke-ReleaseFinalCheck.ps1` 도 같은 대조) | 리눅스 — 데이터 룰 한 파일을 바꾼 꾸러미 → 룰 서명 하나 모자람 · 룰 폴더 '서명 확인 못 함: 그 룰'(회차 B) · 두 바탕 모두 0 인 룰 하나를 뺀 꾸러미(기대 목록은 그대로) → 룰 폴더 '꾸러미에 없다' 로 종료 1(회차 E · 2026-12-02 — 옛 ② · ③ 은 같은 입력에 지났다) · 서명을 뗀 룰 사본 → 종료 5 · 사유 · 결과 폴더 없음(회차 A ~ E 마다) · 목록 짓기의 멈춤(없는 리비전 · 블록꼴 platforms · 빈 목록 — `bash ci/batch.sh selftest`). Windows 는 손 — 최종 확인을 룰 폴더 하나 뺀 사본에 돌려 종료 1 · `ruledirs=differ`(2026-12-02 · 랩 VM 없이). 필수 점검 Windows 의 통합은 다음 `--rc` 리허설에서 처음 돈다(2026-11-14 의 손 시험 뒤) | 리눅스 예 · Windows 아니다 |
| ③ 기존 동작 | `emergency-checks.sh`(리눅스 — 모두 검사와 룰마다) · `Invoke-EmergencyChecks.ps1` | 리눅스 룰마다 — 지난 공개본에서 룰 하나(`cwpdoor-1-check`)를 뺀 꾸러미 · 머리 줄만 있는 기대값 표 → 모두 검사의 합친 종료 코드는 두 바탕 모두 같은데(바탕의 6 이 새 룰의 6 을 덮는다) 룰마다가 두 바탕의 '3 표 실패' 로 멈춤(`bash ci/emergency-checks-test.sh` 회차 C · 2026-12-01 — 옛 ③ 은 같은 입력에 종료 0) · Latest 에서 어느 바탕에서든 0 이 아닌 룰을 모두 뺀 꾸러미(룰을 거두는 출시 — 합친 코드 6 → 0) → 거둔 룰이 설명하는 알림 줄로 종료 0(회차 D · 2026-12-01 — 옛 ③ 은 같은 입력에 종료 1) · C · D(와 ② 의 회차 E)의 전제가 모자라면 PR 실행은 실패 · PR 이 아닌 실행은 경고와 함께 건너뜀(A 가 잰 룰마다 종료 코드가 판정 값 0 · 2 · 3 · 6 밖이면 어느 실행이든 실패) · 회차 A · B 는 그대로인 룰을 재고 지난 공개본과 같은지. 화면 차이 · Windows 는 사람이 판정한다 | 리눅스 예 · Windows 아니다 |
| 정상 설치 게이트 | `testbed/harness/linux/clean-install.sh`(판정 · 기대값 표 `testbed/harness/baseline/clean-install.tsv`) · `bash ci/batch.sh pr-rules` · `.github/workflows/ci.yml` 의 clean install 걸음들(리눅스 — 표만 · 정상 설치 이미지 둘 + ③ 의 맨 바탕 둘 · Windows — 바뀐 룰 · Latest 표는 알림) | 표만(`--check-table` — 저장소에 없는 룰 · 빈칸으로 가른 줄 → 종료 2 · 모든 실행) · 매 회차 음성 픽스처(`testbed/fixtures/clean-install/remedy-lab-clean-link-neg` — 링크를 덮는 YARA 경로식 · 가드 없음 → 모든 이미지에서 정확히 6 이어야 지남)와 양성 픽스처(가드 한 줄 → 0) · 판정 자가 시험(`bash testbed/harness/linux/clean-install.sh --selftest` — 표에 없는 0 아닌 값 · 음성 픽스처가 6 이 아님 · 짝 빠짐 · 겹침 · strict 의 낡은 줄 → 실패, 표의 exit 7 · 픽스처 줄 · 모르는 이미지 · why 빈칸 → 종료 2 · 2026-12-01 판정 줄을 하나씩 뺀 사본 여덟에서 실패) · 찾기(`bash ci/batch.sh selftest`). Windows 걸음의 받기 자가 시험(없는 룰 파일 → 0 아님)은 회차마다 | 예 |
| ④ G9 | `ci/batch.sh` 의 G9 대조 · `cargo xtask yara` | 대조 — 기록 없음 · 기록의 sha256 다름 · 초안에 그 `.yar` 없음 → 멈춤, 맞는 기록 · YARA 그대로 → 지남(`bash ci/batch.sh selftest`). 측정 — 맞는 파일 → 오탐 · 상한 초과 → 못 훑음 · 0개 → 멈춤, 모두 읽고 안 맞음 → 지남(`xtask/src/yara.rs` 의 시험) | 예 |
| ⑤ 넘길 파일 = 시험한 파일 | `ci/publish-check.sh` 의 d · i · `testbed/harness/linux/release-anon-check.sh` | 공개 전 — 자산 해시 · 받은 바이트 · 올린 이(d) · 점검 실행의 열쇠 · 커밋 · 잡(i)(`bash ci/publish-check-test.sh`). 공개 뒤 익명 확인 — 한도에 걸린 latest(403 · 429 · 상태와 상관없이 remaining 0) → 기다렸다 다시 물어 지남 · 끝까지 막힘 → 토큰 길로 지남(한 줄 JSON 이어도 자산 셋) · 토큰 없이 막힘 · 받은 latest 가 다른 태그 · 불변 아님 · 초안 · 시험판 · 자산 둘 · 받은 바이트 다름 → 실패(같은 시험의 익명 칸 — 가짜 `curl` · `sleep` · 2026-11-25) | 예 — 익명 확인 스크립트를 고친 PR 은 가벼운 길이어도 돈다(`ci.yml` `scope` 의 anon) |
| ⑥ 치료 룰 | 그 룰의 하네스 칸뿐 | 없음 | 아니다 |
| G1 청정 코퍼스 | `crates/remedy-core/tests/corpus.rs` · `cargo xtask g1`(저장소의 룰 전부) | 반드시 맞는 룰을 지어 게이트가 무는지(두 자리 모두 시험) | 예 |
| 점검 룰의 0 을 내는 갈래 · 린트 경고의 까닭 · 악성코드 룰의 두 자리 | `cargo xtask rule-records` | 표 없음 · 칸 이름 바꿈 · 하네스에 없는 칸 id · 앞부분만 같은 id · 하네스 없는 룰의 칸 id · 빈틈이 바탕보다 늘었다 · 지금 경고가 아닌 자리 · 까닭 없는 경고 · 악성코드 룰 — *이 룰이 보지 않는 것* 절 없음 · 빈 절(주석 · 하위 머리만인 절도) · 위협별 안내에 그 룰의 절 없음 · *못 보는 것* 줄 없음 · 빈 줄(쌍점 · 주석만인 줄도) · 점검 룰의 절에 짝지어진 악성코드 룰(`xtask/src/rulerecords.rs` 의 시험 · 2026-12-02 실제 기록의 절 · 안내 줄을 지우거나 비운 사본 · 점검 위협 이름의 악성코드 룰 사본에서 `xtask all` 실패). 메뉴 줄 80칸 이상은 경고만(79 · 80칸 경계 · 새로 추가된 항목의 날 꼬리표 시험) | 예 |
| 룰 서명 확인 | `ci/release.sh` · `ci/sign-check.sh` | 고친 사본 · 다른 키 · 동반 프로그램 셋 → 종료 5 | 예 |
| 공개 확인 a ~ j | `ci/publish-check.sh` · `.github/workflows/publish.yml` | 칸마다 하나 이상 — 태그 꼴 · 초안 · 배포 실행 · 자산 · 본문 · 버전 검사와 싣는 엔진 · 엔진 출시 진행 · main CI · 러너 점검 · 멈춤 이슈(`bash ci/publish-check-test.sh`) | 예 |
| 60분 상한 · 멈춤 이슈 | `ci/publish-check.sh --exposure` · 공개 확인 j · `ci/batch.sh` 의 멈춤 이슈 확인 | 61분 · 59분 · PR 을 못 찾음(노출 셋) · 열린 멈춤 이슈(j · 묶음 시작) | 예 |
| 도구 최신 | `ci/batch.sh` 의 도구 확인(`fresh_tools`) | origin/main 이 앞선 낡은 사본 → 멈춤 · 같은 사본 → 지남 | 예 |
| PR CI 의 룰 하네스 | `bash ci/batch.sh pr-harnesses` · `.github/workflows/ci.yml` | 찾기 · 하네스 없는 바뀐 룰 → 멈춤(selftest). 하네스 실패 → 잡 실패는 손(2026-11-22) | 찾기만 예 |
| 룰 PR 의 경로 제한 | `ci/rule-scope.sh`(CI 의 `rule scope` 걸음) | 룰 + 출시 스크립트 · 룰 + 필수 점검 · 룰 + 새 하네스 바탕 → 멈춤(`bash ci/rule-scope.sh selftest`) | 예 |
| 미룬 검증 | `testbed/harness/linux/rc-bundle.sh` · `testbed/harness/host/Invoke-RcBundle.ps1` · 정상 설치 표 걸음(`.github/workflows/deferred-linux.yml` 의 clean install — 리눅스 룰 전부 × 이미지 7 · B 태그의 표 · 판정 strict) | rc 묶음은 없음. 정상 설치 표 걸음은 위 정상 설치 게이트의 판정과 같은 스크립트(자가 시험의 strict 칸) · status 의 줄은 `bash ci/batch.sh selftest` | 정상 설치 판정만 예 |
| 버전 검사 | `ci/version-check.sh` | `bash ci/version-check-test.sh` | 예 |
| 절차 문서 검사 | `xtask/src/procdocs.rs` | 이름 바꾼 도구 · 없는 자리 · 링크 · 명령 인자(`cargo test`) | 예 |

`bash ci/publish-check-test.sh` 는 jq 가 드는 곳에서, `bash ci/emergency-checks-test.sh <지금 Latest 의 remedy-linux-x64.tar.gz>` 는
docker 가 드는 곳에서 저장소 루트로 돈다(CI 는 리눅스 잡 — 앞의 것은 `ci/` 나 익명 확인 스크립트를 고친 PR, 뒤의 것은 그 점검
스크립트 · 그 판정을 하는 `clean-install.sh` · 그 시험 · CI 워크플로를 고친 PR 과 main 에서). 출시 길(`checks.yml` ·
`emergency-checks.sh`(와 그 ③ 의 판정을 하는 `clean-install.sh`) · Windows 몫 `host/Invoke-EmergencyChecks.ps1`(과 그 ② 의
`VmSession.ps1` `Get-RuleDirsLine`) · `batch.sh` · `publish-check.sh`)을 고친 PR 이 병합되면 그 뒤
첫 실제 룰 묶음은 `bash ci/batch.sh --rc` 리허설 뒤에 낸다 — ③ 의 표 판정 길은 리허설 묶음에 지난 공개본과 다른 리눅스 룰이
있을 때만 돈다(`docs/개발-안내.md` *모아 내기*).

## CI 에서 무엇이 돌고 무엇이 못 도는가 (2026-09-05)
<!-- 기록: 2026-09-05 의 사진(GitLab 시절) — 지금 CI 는 .github/workflows/ci.yml · 절차 문서 검사가 이 절의 경로를 견주지 않는다 -->

하네스를 `.gitlab-ci.yml` 에 걸었다. **셋 다 성격이 다르다.**

| 잡 | 무엇을 재는가 | 어디서 도는가 |
|---|---|---|
| `snapshots` | 커밋된 스냅샷이 지금 수집기가 낼 수 있는 모양인가 | 아무 러너 |
| `testbed:linux` | 수집·판정·계획·치료·격리·복원이 진짜 `/etc` 위에서 도는가 + 위협 스냅샷이 낡지 않았는가 | linux 러너 (**컨테이너 실행기**) |
| `testbed:windows` | P4·P10 (읽기 전용) | **전용 러너** — 없으면 안 돈다 |

### `snapshots` — 오프라인에서 잡을 수 있는 것만 잡는다

`cargo xtask snapshots` 가 청정 코퍼스 16개와 감염 스냅샷 6개를 읽어 넷을 본다.

- 값 전수에 없는 낱말 (`defined: true` → 오류, `false` → 경고)
- 카탈로그에 없는 필드 이름
- 그 플랫폼에서 수집되지 않는 subject
- `truncated` · `denied_dirs`

**이것이 있었다면 손으로 쓴 값 셋이 커밋되던 날 걸렸다** — `service.state:
"running"` · `start_type: "demand"` 는 수집기가 낸 적 없는 낱말이다.

> **못 잡는 것도 분명히 해 둔다.** `tls-intercept` 의 `cert_store.store:
> "system"` 은 값 전수 **안에** 있어서 이 검사로는 잡히지 않았다. 자리가
> 틀렸을 뿐이다. 그런 것은 실기기에서 다시 뜨는 수밖에 없다.

### `testbed:linux` — 잡의 컨테이너가 곧 실험대다

하네스가 `/etc/hosts` 를 고치고 systemd 유닛을 지우고 프로세스를 죽인다.
개발 기계에서 못 돌리니 `invoke-linux-verify.sh` 는 컨테이너를 띄우지만,
**CI 잡은 이미 컨테이너 안에 있다.** 거기서 또 docker 를 부르려면 dind 가
필요하고 그러면 `-v $PWD:/repo` 가 잡의 파일이 아니라 dind 호스트를 가리켜
조용히 엉뚱한 것을 마운트한다. 그래서 `ci/linux-testbed.sh` 는 컨테이너를
띄우지 않고 지금 이 컨테이너를 쓴다 (`new-threat-snapshot.sh --local`).

> **셸 러너에 떨어지면 이 잡은 반드시 실패한다.** 러너 호스트의 `/etc/hosts`
> 를 고치게 되기 때문이다. `new-fixtures.sh` 의 컨테이너 검사가 거기서 멈추고,
> 스크립트는 그 거절을 통과로 바꾸지 않는다.

두 번째로 재는 것이 **위협 스냅샷의 낡음**이다. 커밋된 것을 다시 떠서
`ctime` 만 빼고 비교한다 — 다르면 수집기나 이미지가 바뀐 것이고 어느 쪽이든
사람이 봐야 한다. 실측으로 확인했다: 필드 하나를 지운 스냅샷을 넣자 그 자리를
짚고 다시 뜨는 명령까지 알렸다.

### `testbed:windows` — 전용 러너가 필요하다

일반 러너에서 돌 수 없다. VMware 와 `Win10x64-Test` VM, 고정 주소, 호스트
WinRM 클라이언트가 있어야 한다. `$RUN_TESTBED_WINDOWS` 로 켠다 — `fuzz` 와
같은 이유로, 러너가 없는 동안 파이프라인마다 대기 상태로 남으면 안 된다.

**자격 증명이 그대로는 안 된다.** 개발자가 손으로 돌 때는 DPAPI 로 저장된
것을 쓰는데(`Get-LabCredential`) 그것은 사용자 프로필에 묶여 있어 러너 서비스
계정이 풀지 못한다. 그래서 CI 잡은 `LAB_VM_*` 마스킹 변수로 자격 증명을 만들어
`-Credential` 로 넘긴다.

**읽기 전용 둘만 돌린다.** P6·P8·P9·P10F 는 파괴적이라 스냅샷 복원이 필요하고,
그것은 러너가 VM 을 독점할 때만 안전하다 — 손으로 돌린다.

### 위협 스냅샷 재수집은 CI 가 하지 않는다

커밋을 만드는 일이라 잡으로 두지 않는다. 낡았다는 것만 알리고, 다시 뜨는 것은
사람이 한다 — Windows 쪽은 VM 이 필요해 어차피 자동화되지 않는다.

---

## 리눅스 청정 코퍼스를 다섯 배포판으로 (2026-09-05)

리눅스 스냅샷 8장이 **배포판 둘**에서만 왔다 — WSL Ubuntu 24.04 와 Docker
Debian 12. G1(오탐 게이트)의 실질 사거리가 거기까지였다는 뜻이다.

| | 전 | 후 |
|---|---|---|
| 스냅샷 | 8장 | **17장** |
| 배포판 | 2 | **5** |

더한 셋: **Fedora 41**(rpm 계열) · **Alpine 3.21**(musl · busybox · OpenRC) ·
**Ubuntu 22.04**.

### 기본 이미지는 실제 기계가 아니다

그냥 띄우면 얇다. 실측:

```
fedora:41   /etc 332 파일 · /usr 366 · systemd 없음 · cron 없음 · CA 0개
alpine:3.21 /etc  45 파일 · /usr  17 + 심볼릭 137
WSL Ubuntu 24.04              /usr 19,634 파일
```

그래서 **대표 패키지를 깔아 실제 기계 모양으로 만든 뒤** 뜬다 — 시작 관리자·
예약 실행·신뢰 저장소 셋이 있어야 `persistence`·`service`·`cert_store` 룰이
태울 레코드가 생긴다. 무엇을 깔았는지는 `invoke-corpus-snapshot.sh` 의
`install_cmd` 에 있다.

### 씻는 것은 호스트가 한다

`cargo xtask corpus` 가 스크러빙을 하는데 fedora·alpine 에는 cargo 가 없다.
`new-corpus-snapshot.sh --raw-out <디렉터리>` 를 더해 **수집과 스크러빙을
갈랐다** — 컨테이너는 모으기만 하고 호스트가 씻는다.

### alpine 은 musl 이라 바이너리가 다르다

glibc 로 만든 것은 alpine 에서 실행되지 않는다(`sh: /r: not found`).
`x86_64-unknown-linux-musl` 로 만들어야 하고, 그것이 이 코어의 리눅스 **배포
타깃**이기도 하다(`rust-toolchain.toml`). 이번에 만들어 `static-pie linked`
로 나오는 것을 확인했다 — 선언된 배포 구성이 아직 성립한다.

### 늘리자 결함이 하나 나왔다 — rpm 계열의 신뢰 저장소

Fedora 스냅샷의 `cert_store` 가 **0건**이었다. alpine 은 145건인데.

`CERT_DIRS` 가 보던 두 자리는 **Debian 계열의 것**이고 rpm 계열에는 그
디렉터리가 아예 없다:

```
/usr/local/share/ca-certificates          없음
/usr/share/ca-certificates                없음
/etc/pki/ca-trust/source/anchors          있음  ← 손으로 더하는 자리
/usr/share/pki/ca-trust-source/anchors    있음
```

**신뢰 저장소에 심어진 루트 CA 를 겨누는 룰이 Fedora·RHEL·Rocky·openSUSE
전체에서 조용히 0건이었다.** `update-ca-trust` 는 `SYSTEM_TOOLS` 에 이미
있었다 — 지울 줄은 아는데 볼 줄을 몰랐다.

두 자리를 더했고 실기기에서 확인했다: Fedora 컨테이너에 CA 를 심자
`store: "local"` 로 잡힌다(고치기 전에는 0건). 시험이 두 계열을 다 요구한다.

> **번들은 여전히 읽지 않는다.** rpm 계열의 배포판 루트는 개별 파일이 아니라
> `ca-bundle.trust.p11-kit` 한 덩이(2.4 MB)에 있다. `/etc/ssl/certs` 를 보지
> 않는 것과 같은 이유다. 그래서 rpm 기계에서는 **배포판 루트가 관측되지
> 않는다** — 겨누는 것(심어진 CA)은 anchors 로 오므로 목적은 달성되지만,
> "이 기계의 신뢰 루트 전부" 를 묻는 데는 쓸 수 없다.

### 쓰는 법

```bash
testbed/harness/linux/invoke-corpus-snapshot.sh --all --raw-out /tmp/corpus-raw
# 그 뒤 호스트에서 파일마다:
cargo xtask corpus --in <파일> --label <라벨> --out corpus/clean
cargo xtask snapshots
cargo test -p remedy-core --test corpus
```

## 화면 기준선 — 화면을 바꾸는 회차의 안전망

`docs/design/콘솔은-이렇게-보인다.md` 의 화면은 아래 두 캡처가 만든다. 화면을
고치는 회차는 그것을 다시 받아 **의도한 줄 외에 달라진 줄이 0** 인지 본다

| | |
|---|---|
| Windows | `host\Capture-Console.ps1 [-Build] [-Lang ko\|en]` — 랩 VM 에서 감염 → 검사 → 치료 → 재평가 → 복원 → **치료 심장박동** → 신고 꾸러미 → 오류 → selftest → 회차 로그 |
| Linux | `linux/capture-console.sh` — 컨테이너에서 같은 순서 + **일부러 일으킨** 종료 코드 3·5·6·7 |
| 견주기 | `cargo xtask console-diff <이번 캡처>...` — **기준선은 캡처 이름에서 고른다.** 실행 번호·시각·경과·바이트·pid·호스트명·키 지문을 자리표시자로 바꾸고 심장박동 줄을 뺀 뒤 `git diff --no-index` |
| 문서 대조 | `cargo xtask console-doc` — `docs/design/콘솔은-이렇게-보인다.md` 가 인용한 화면이 기준선에 실제로 있는지, 그리고 **커밋된 `.norm.txt` 가 원본과 맞는지**. **`all` 에 들어 있다** |

기준선은 `baseline/console/` 에 있고 이름이 고정이다. **그래서 인자로 주지 않는다** —
캡처 이름이 `…-win.txt` 인지 `…-linux.txt` 인지로 짝이 정해진다.

```
cargo xtask console-diff <이번 win 캡처> <이번 linux 캡처>
```

**한 명령으로 둘을 다 본다.** 앞의 것이 달라도 뒤의 것을 마저 견주고, 끝에서 어느
쪽이 달랐는지 이름을 댄다 — 첫 차이에서 멈추면 두 번 돌려야 하고 그 사이에 사람이
한쪽만 보고 넘어간다. 기준선을 캡처 자리에 주면 **크게 실패한다**: 예전 형식
(`<기준선> <이번>`)을 그대로 치면 기준선을 자기 자신과 견줘 `diff 0` 이 나오는데,
그것은 아무것도 재지 않고 초록을 내는 가장 나쁜 결과다.

같으면 종료 코드 0, 다르면 1 과 함께 달라진 줄을 낸다. `.norm.txt` 도 함께 커밋한다 —
정규화 규칙을 고치면 그 파일이 곧바로 갈라져 보이기 때문이다(`console-diff` 가 원본에서
다시 만들어 덮어쓴다).

화면을 바꾼 회차가 끝나면 새 캡처를 기준선으로 올린다. diff 가 의도한 줄만인지
확인한 **뒤에**. 그리고 **`cargo xtask console-doc` 을 부른다** —
`docs/design/콘솔은-이렇게-보인다.md` 는 화면을 통째로 인용하므로 기준선을 올리면
같이 낡는다. 그 문서는 첫 줄에서 *"지어낸 화면이 하나도 없다"* 고 말하는데,
2026-09-09 에 재어 보니 화면을 바꾼 회차 다섯을 지나는 동안 조용히 낡아 있었다.

**2026-09-11 부터 `cargo xtask all` 과 CI 의 `console-doc` 잡이 그것을 대신
기억한다.** 커밋된 파일 둘을
읽어 대조할 뿐이라 아무 데서나 돌기 때문이다 — 캡처와 `console-diff` 는 여전히
밖이다(실기기가 있어야 한다). 손으로 부르는 것은 캡처 직후에 빨리 보기 위해서다.

첫 기준선은 2026-09-08 에 받았다. Windows 443줄(21절) · Linux 457줄(27절)이고,
둘을 합쳐 종료 코드 **0·1·2·4·5·6·7** 이 들어 있었다. **3(부분 실패)만 비어 있었다** —
읽기 전용 마운트가 필요한데 컨테이너에 `CAP_SYS_ADMIN` 이 없었다.

**2026-09-09 에 `--cap-add SYS_ADMIN` 을 리눅스 캡처의 표준으로 삼아 채웠다.** 그
플래그 없이 받으면 `M. 부분 실패` 절이 비고 diff 가 서른 줄 넘게 갈라진다 — 위의
명령을 그대로 쓸 것. 이제 기준선 둘을 합쳐 **종료 코드 여덟 개가 모두** 들어 있다.

지금 기준선은 **2026-09-30** 것이다 — Windows 883줄(31절) · Linux 1095줄(42절). 화면 마감
회차(고객 경로 전부 합쇼체 · 조사 · 미룬 항목 절 · `--ascii` 의 줄표 · `--x 옵션이 필요합니다`)로
네 벌을 다시 받았고, `예측본`(옛 기준선에 문체 규칙만 건 것)과 견줘 규칙 밖 변경을 전부 귀속했다.
같은 날 나1(승인 전 재검사 약속 — `apply --plan` · `resume` 에 `--plugin` 이 없으면 약속 대신
이유)로 Windows 두 벌만 다시 받았다 — 바뀐 자리는 `D5` 절의 그 한 줄(→ 두 줄)뿐이고, 나머지 차이는
실행마다 다른 `org(…)` 지문뿐이었다. 그 지문은 그 뒤 정규화기가 `local(…)` 과 같이 `org(<hex>)` 로
지운다 — 화면을 바꾸지 않은 회차의 diff 에 늘 남아 사람이 매번 귀속하던 줄이다.

그 전 기준선은 **2026-09-21** 것이었다 — Windows 879줄(31절) · Linux 1094줄(42절).
그날 절을 셋 더했다: 리눅스 `R`·Windows `M`(조직 복구 키 — `apply
--org-public-file` 로 싣고 `restore --org-key-file` 로 연다)과 Windows
`B2`(감염된 기계에서 서명된 꾸러미로). Windows `A8` 에는 **관리자 갈래**를
더했다.

그 전날(2026-09-20)에도 넷을 받았다 — 화면 옵션 셋(`--ascii`·`--verbose`·
`--lang`)의 **플래그 경로**를 재는 절을 더하면서다. Windows 는 `C3`, 리눅스는
`C4` 가 그 자리다.

**Windows 의 `D5. 치료 심장박동 — 도구가 도는 중` 절은 2026-09-11 에 늦게
더했다.** 두 기준선 중 어디에도 `치료 중 · 도구 <이름> N초 · 경과 M초` 가
없어 `콘솔은-이렇게-보인다.md` §6 이 그 줄을 **형식에서 지어** 싣고 있었다.
지어낸 줄 하나는 첫 문장(*"지어낸 화면이 하나도 없다"*)을 통째로 약하게 만든다.

**랩 이미지를 `remedy-lab-base-v3` 로 바꾼 뒤 Windows 캡처를 다시 받아 견줬다 —
`diff 0`.** 기준선은 그 앞 이미지에서 받은 것인데도 한 줄도 달라지지 않았고,
정규화본까지 바이트가 같았다. 자동 갱신을 끈 것이 **화면에는 보이지 않는다**는
뜻이다 — 0절이 보안 제품 예외를 고정해 기계 차이를 막고 있기 때문이다. 그래서
기준선 파일은 그때 그대로 뒀다: 바꿀 내용이 없는데 600줄을 흔들 이유가 없다.
(같은 날 늦게 `D5` 절을 더하면서 결국 다시 받았다 — 그때는 **바꿀 내용이
생겼기** 때문이다. 견줘 보니 새 절 54줄만 늘고 바뀐 줄·지워진 줄은 0 이었다.)

**리눅스도 같은 날 다시 받아 견줬다 — `diff 0`** (40절 · 종료 코드 여덟 개 ·
113초). 컨테이너라 랩 이미지와는 무관하지만, 이로써 **두 기준선이 같은 코드에서
확인된 상태**가 된다. 줄 수는 회차마다 한둘 흔들릴 수 있다 — 심장박동 줄이
나오는지가 시간에 달렸고 정규화가 그것을 뺀다. 먼저 견주는 값은 **절 수와 종료
코드 분포**다.
절 수와 종료 코드 분포는 새 캡처를 올릴 때 먼저 견주는 값이다. 절이 줄었으면
캡처가 중간에 끊긴 것이고, 종료 코드가 빠졌으면 그 갈래를 못 밟은 것이다 —
둘 다 diff 를 보기 전에 걸러야 한다.

```bash
grep -c '^##########' <새 캡처>          # Windows 31 / Linux 46
grep -o '\[exit=[0-9]\]' <새 캡처> | sort -u   # Windows 는 0·1·2·4·5, Linux 는 0~7 여덟 개
```

**2026-09-11 부터 캡처가 끝에서 스스로 센다.** 두 스크립트가 마지막에 한 줄로
판정한다 — Windows 는 콘솔에, Linux 는 stderr 에. **산출 파일에는 넣지 않는다**:
계측기가 자기를 재는 줄이지 제품 화면이 아니고, 파일에 넣으면 기준선이 그것까지
담아 *"diff 를 보기 전에"* 라는 말이 뜻을 잃는다. 위의 grep 은 **남에게서 받은
캡처**처럼 그 줄이 없는 파일을 볼 때 쓴다.

기대값은 스크립트 안에 있다 — `$ExpectSections`·`$ExpectCodes`(Windows) ·
`EXPECT_SECTIONS`·`EXPECT_CODES`(Linux). **절을 일부러 더한 회차는 그것도 함께
고친다.** 안 고치면 다음 회차가 붉게 뜨는데, 그때 붉은 것은 캡처가 아니라 기대값이다.

**stdin 은 재지정하고 닫는다.** `run` 은 `--yes` 없이 승인을 기다리는데, 재지정하지
않으면 그 앞에서 영원히 선다 (2026-09-07 에 5시간 26분). 그래서 이 캡처는 "승인할
사람이 없습니다" 갈래를 재고, 사람이 있는 갈래는 `Approve-Interactive.ps1` 이 잰다.

**심장박동 줄은 정규화가 뺀다.** 같은 기계에서 검사가 4초일 때와 84초일 때가 있어
(온액세스 백신이 읽기를 45배 늘린다) 줄이 나오는지 자체가 시간에 달렸다. 숫자를 전부
지우지는 않는다 — `흔적 6건`·`7 건을 수행합니다`·`[exit=2]` 는 뜻이라 바뀌면 diff 에
나와야 한다.

### 끝내기 전에 — 문구를 읽는 자리는 캡처만이 아니다

**2026-09-10 하루에 같은 병을 여섯 번 고쳤다.** 전부 *"화면 문구를 바꿨는데 그것을
읽는 자리를 함께 돌려 보지 않았다"* 이다.

| 무엇을 바꿨나 | 어디가 낡았나 | 언제 드러났나 |
|---|---|---|
| 09-06 라벨을 사람 말로 (`file.quarantine_only` → `파일 격리`) | `Verify-P6.ps1` 의 드라이런 단정 | 09-10 — 그 하네스가 09-02 이후 안 돌았다 |
| 같은 회차 (`run_id :` → `실행 번호 :`) | `Verify-P5.ps1` 의 평문 머리 단정 | 09-10 — 같은 이유 |
| 화면을 바꾼 회차 다섯 | `콘솔은-이렇게-보인다.md` 의 인용 화면 | 09-09 — `console-doc` 을 만들고서야 |
| 09-09 권한 안내에 우클릭을 더함 | **어느 기준선에도 그 화면이 없었다** | 09-10 |
| 09-09 첫 화면에서 종료 코드 표를 뺌 | 시연 대본(내부 문서 · 공개 트리 밖) §1 | 09-10 |
| 08-31 이후 화면 전반 | 시연 대본(내부 문서) 여덟 자리 | 09-10 |

그래서 **화면 문구를 한 글자라도 바꾼 회차는 끝나기 전에 아래를 전부 돌린다.**

| # | 무엇 | 어떻게 | 통과 기준 |
|---|---|---|---|
| 1 | Windows 캡처 **둘** | `host\Capture-Console.ps1 -Build` · `… -Lang en -Out <…-en-win.txt>` | 각각 끝에서 `자기 점검: 절 34 · 종료 코드 0·1·2·4·5 — 기대한 그대로` |
| 2 | Linux 캡처 **둘** | 아래 docker 한 줄 · 거기에 `-e CAPTURE_LANG=en` | 각각 끝에서 `자기 점검: 절 51 · 종료 코드 0·1·2·3·4·5·6·7 — 기대한 그대로` |
| 3 | 견주기 | `cargo xtask console-diff <넷을 한 번에>` | **의도한 줄만** 달라진다 |
| 4 | 기준선 올리기 | 3을 확인한 **뒤에**. `.txt` 와 `.norm.txt` 를 **둘 다** | `console-doc` 이 **정규화본 4개도 원본과 같다** 고 말한다 — 네 벌 전부를 잰다 |
| 5 | 문서 대조 | `cargo xtask console-doc` (`all` 에도 있다) | `OK` · **기준선 밖 8** (아래) |
| 6 | **쓰지 않기로 한 말** | `cargo xtask screens` (`all` 에도 있다) | `OK` · **금지 0** · 아직 쓰는 말의 수가 **늘지 않았다**. 1~5 는 *"전과 달라졌는가"* 를 보고 이것은 *"처음부터 틀린 말이 들어왔는가"* 를 본다 — 2026-10-28 에 사람이 읽고 짚은 `--help-all` 의 한 줄이 그 빈 자리였다 |
| 7 | 문구를 단정하는 하네스 | 아래 grep 이 뽑는 파일을 읽고 걸린 것을 돌린다 | 판정 수가 전과 같다 |
| 8 | 시연 대본 | `New-DemoMachine.ps1 -Build -NoRevert` 뒤 대본의 명령을 적힌 순서로 | 인용 화면이 리허설 기록에 **그대로** 있다 |
| 9 | **영어 화면의 제품 한글** | 4 전에 `cargo xtask console-en <받은 영어 둘>` · 올린 뒤에는 인자 없이(`all` 에도 있다) | `console-en OK` · **제품 0** · 셈 어긋남 0. 셈이 어긋나면 `--list` 로 바뀐 것이 하네스 줄뿐인지 보고 `xtask/src/console_en.rs` 의 표를 함께 고친다(아래 *영어에도 기준선이 있다*) |

**기준선 밖 화면은 0 이 아니라 8 이다**(2026-09-14). 한때 0 이었지만 09-13 에 넷이
들어왔다 — `상한을 넘긴 도구`(상한을 낮춰야 나온다) · `보호 경로 가드`(픽스처를
`C:\Windows\Temp` 에 만들어야 한다) · `서명 검증` 둘(임시 키로 서명한 꾸러미를
손대야 한다). 전부 **캡처가 받을 수 없는 조건**이고, 캡처에 넣으려 하면 평소
화면이 기준선에서 밀려난다. 그래서 `” ```text ”` 로 인용하고 **어느 하네스가
재는지** 적었다 — 문서가 스스로 밝히는 규칙 그대로다.
**0 이 목표가 아니라 '설명되지 않은 것이 0' 이 목표다.**

**여덟 번째는 `거부된 자리`다**(09-14). 접근 거부 갈래의 경로 표본이고, 같은
이유로 캡처에 오지 않는다 — 잠긴 폴더를 만들어야 나오며 그것은 `Obs` 하네스가
잰다(10/10).

#### 이 일곱 단계를 마지막으로 돌린 날 — 2026-09-15, **diff 0**

화면을 바꾼 세 커밋(`51e9e36`·`4d548b3`·`5d1449c`) 뒤 처음이다.

| | |
|---|---|
| Windows 캡처 | `자기 점검: 절 28 · 종료 코드 0·1·2·4·5 — 기대한 그대로` |
| Linux 캡처 | `자기 점검: 절 40 · 종료 코드 0·1·2·3·4·5·6·7 — 기대한 그대로` |
| 견주기 | **콘솔 diff 0 — 캡처 2개가 전부 기준선과 같다** |

**diff 0 인 까닭을 따로 쟀다.** 그냥 초록이면 "안 깨졌다" 일 뿐이다.

| 물음 | 실측 |
|---|---|
| 새로 넣은 `거부된 자리` 가 캡처에 오나 | win **0** · linux **0** — 오지 않는다. 그래서 기준선이 흔들리지 않았다 |
| `reasons()` 를 고쳤는데 한국어가 그대로인가 | 캡처와 기준선의 `전부 존재하지 않아` 줄이 **글자 단위로 같다** |

두 번째가 이번 회차의 수확이다. *"한국어를 한 글자도 바꾸지 않았다"* 는
그때까지 로컬 실측이었는데, **컨테이너 캡처 대 기준선 대조**로 섰다.

**4를 반만 하면 어떻게 되나.** `.txt` 만 올리고 `.norm.txt` 를 두고 오면, 값은
빠뜨린 사람이 아니라 **다음에 `console-diff` 를 부르는 사람**이 치른다 — 그 명령은
견줄 때마다 정규화본을 **기준선 원본에서 다시 만들어 덮어쓰므로**, 자기가 하지 않은
변경이 자기 트리에 나타난다. 자기 커밋에 섞거나, 지워도 돌아오는 파일과 씨름한다.

**그래서 `console-doc` 이 그것도 본다**(2026-09-11). 그전에는 낡은 판을 놓고
돌려도 **`xtask all` 의 아홉이 전부 통과하고 `console-diff` 마저 `diff 0`** 이라
말했다 — 실제로 재어 보고 알았다. 점검표에 한 줄 적는 것으로는 부족했다:
**점검표 역시 사람이 기억해야 도는 것**이기 때문이다. 지금은 `all` 과 CI 가
대신 기억한다.

6의 전수는 이렇게 뽑는다.

```bash
grep -rlE '(-match|\.Contains\(|grep -q)[^)]*[가-힣]' testbed/harness/guest testbed/harness/host testbed/harness/linux
```

2026-09-10 기준 **열넷**이 걸린다. 그중 하나(`New-Fixtures.ps1`)는 주석이고, 하나
(`VmSession.ps1:224` 의 `액세스가 거부`)는 **Windows 가 내는 말이지 우리 말이
아니다.** 나머지가 제품 문구를 단정한다 — 무거운 자리는 `Verify-P6.ps1`(9곳) ·
`Invoke-P10Verify.ps1`(7곳) · `Invoke-P9Verify.ps1`(5곳) · `Verify-P5.ps1`(3곳)
이고, `VmSession.ps1:571` 의 `신뢰할 수 없` 은 **모든 하네스가 지나는 자리**라
여기서 깨지면 전부 선다.

**7에는 게이트가 없다.** 시연 대본(내부 문서)을 읽는 것은 사람뿐이고, 그래서
가장 오래 낡아 있었다 — 08-31 의 화면을 09-10 까지 싣고 있었다. 대본의 인용 화면이
리허설 기록에 그대로 있는지는 손으로 대조한다(맨 펜스 블록만 골라 한 줄씩 찾으면
된다. 2026-09-10 에 16블록 134줄을 그렇게 확인했다).

### diff 0 은 "안 깨졌다" 이지 "됐다" 가 아니다

캡처가 **볼 수 없는 것**은 diff 에도 나오지 않는다. 2026-09-08 Phase 2 에서 밟았다 —
심장박동 형태와 사용법 스트림을 바꿨는데 리눅스 diff 가 0 이었다. 정규화가 심장박동을
빼고(게다가 그 회차는 검사가 빨라 한 줄도 안 나왔다), 사용법은 `2>&1` 로 합쳐 받아
스트림 구분이 사라졌기 때문이다.

**바꾼 것이 캡처에 보이는지 먼저 확인한다.** 안 보이면 보이게 만들 절을 더한다.
그래서 아래 둘이 있다.

| 절 | 무엇을 보이게 하나 |
|---|---|
| `A0. 인자 없이 부르면 창을 붙잡는가` | 터미널일 때만 일어나는 갈래 — Windows 는 진짜 콘솔, Linux 는 `script` 로 pty |
| `A4. 사용법이 어느 스트림으로 나가는가` | 두 스트림을 따로 세어 줄 수로 적는다 — 합쳐 받으면 사라지는 사실 |
| `A5. 심장박동의 형태` | 일부러 느린 검사(루트 셋, 하나는 없는 자리)를 만들어 그 줄을 남긴다 |
| `D5. 치료 심장박동 — 도구가 도는 중` (Windows) | 박동을 1초 주기로 두고 **같은 계획을 한 번 더** 수행한다. 치료가 3초인데 그 안에서 `powershell.exe` 가 두 번(복원 지점 · 예외 목록 원복) 도므로 `도구` 칸이 반드시 걸린다 — 도구가 박동 간격보다 오래 돌면 빠질 수 없다 |
| `A6. 안내 모드` | 꾸러미 모양을 만들어 **그 안에서** 인자 없이 띄운다 — 빌드 산출물 폴더에서는 안내 모드가 열리지 않는다 |
| `Q. 알려진 지표 목록` (Linux) | `c2-beacon` 을 세워 해시·도메인 목록으로 잡고 치료한다. 화면에는 `흔적 4건` 뿐이라 **`scan.json` 의 evidence 를 파일에서 그대로 찍는다** — 어느 목록의 어느 값에 맞았는지는 거기에만 있다 |

`A6` 에서 거절이 나오는 것이 **정답이다.** 캡처가 쓰는 빌드에는 신뢰 앵커가 박혀
있지 않으므로 어떤 꾸러미도 검증할 수 없다. 재는 것은 *"거절이 어떤 모양인가"* 이고,
서명이 실제로 통과하는 경로는 앵커를 박아 빌드해야 하며 `plugin verify` 와
`cargo xtask package` 가 그것을 잰다.

### 자를 때는 개수가 아니라 내용으로

고정 개수(`tail -N` · `Select-Object -First N`)로 자르면 **화면에 줄이 더해질 때마다
창 밖으로 한 줄이 밀려나고, 그것이 diff 에는 삭제로 보인다.** 진짜 삭제를 그 뒤에
숨길 수 있다.

2026-09-08 에 **세 번** 밟았다 — Phase 1 에서 창을 넓혔더니(14→22) Phase 3 에서 계획이
열 줄 늘어 다시 넘겼고, 넓혀 둔 다른 자리도 함께 넘겼다. **넓히는 것은 미봉책이다** —
화면은 계속 자란다. 그래서 규칙을 바꿨다.

**2026-09-09 에 네 번째로 밟았다 — 규칙을 쓴 그 Phase 가 규칙을 어기고 있었다.**
`A6` 의 두 번째 갈래(`꾸러미가 아예 없는 자리`)가 `tail -4`·`Select-Object -Last 4`
로 사용법 화면을 자르고 있었다. §1.4 로 사용법이 여덟 줄 줄자 창이 밀렸고, 지워진
것처럼 보인 두 줄(`6 …`·`7 …`)은 실은 창 밖으로 나간 것이었다. 규칙을 새로 만들 때
**이미 있는 자리를 전수로 훑지 않으면** 규칙과 코드가 같은 커밋에서 갈라진다.

리눅스 쪽에는 하나가 더 있었다. `remedy … | tail -4` 뒤의 `[exit=$?]` 는 `remedy` 가
아니라 **`tail` 의 종료 코드**다. 이 절이 증명하려던 "지금까지의 동작 그대로"(종료
코드가 그대로인가)를 **한 번도 재고 있지 않았다.** 파이프를 붙이면 `$?` 의 주인이
바뀐다 — 제품 화면 뒤에는 파이프를 두지 않는다.

전수 확인은 이렇게 한다.

```bash
grep -nE "remedy.*\|.*(tail|head)|\|\s*(tail|head)\s+-[0-9]" testbed/harness/linux/*.sh
grep -nE "Select-Object -(First|Last)" testbed/harness/host/*.ps1
```

걸린 것이 **제품 화면이면 고치고**, 픽스처 요약·크래시 기록·심장박동 표본이면 둔다.

| 무엇 | 어떻게 |
|---|---|
| 제품 화면 | **자르지 않는다.** 명령 하나의 출력을 통째로 담는다 |
| 회차 로그 발췌 | 내용으로 자른다 — `치료를 시작합니다` 줄까지(안전 상한 80줄) |
| 픽스처 요약·크래시 기록 | 제품 화면이 아니라 그대로 둔다 |

그래도 diff 에 `-` 가 나오면 **먼저 창이 밀렸는지 의심하고**, 지워진 줄이 원본
캡처에 남아 있는지 확인한다. 남아 있으면 계측기 문제이고, 없으면 진짜 삭제다.

리눅스 캡처는 WSL 에서:

```bash
docker run --rm --cap-add SYS_ADMIN \
  -v <저장소의 WSL 경로>:/repo \
  -v <Windows 쪽 .cargo 의 WSL 경로>/registry:/usr/local/cargo/registry \
  -v remedy-bookworm-target:/tmp/remedy-bookworm \
  -e CARGO_TARGET_DIR=/tmp/remedy-bookworm \
  rust:1.96-bookworm bash /repo/testbed/harness/linux/capture-console.sh \
  > testbed/harness/results/console-$(date +%Y%m%d-%H%M%S)-linux.txt
```

**`remedy-bookworm-target` 이 빌드 시간의 전부다.** 그 줄이 없으면 `/tmp` 는
컨테이너와 함께 사라지고 회차마다 릴리스·개발 두 벌을 **처음부터** 짓는다.
실측(2026-09-11):

| | 빌드 | 캡처 전체 |
|---|---|---|
| 볼륨 없이 (매번 차가움) | **292초** | 약 6분 |
| 볼륨을 두고 두 번째부터 | **30초** | **104초** |

##### `CAPTURE_LANG=en` — 영어 화면을 한 벌 (2026-09-16)

`-e CAPTURE_LANG=en` 을 더하면 같은 캡처를 **영어로** 받는다. 영어로 돌렸는데
한글이 남는 줄이 곧 **이중 언어가 빠진 자리**다.

**기본은 `ko`** 라 이 값을 주지 않으면 지금까지와 한 글자도 다르지 않다 —
넣은 날 기본값으로 한 벌 받아 `console-diff` **diff 0** 을 확인했다.

언어가 일부러 박힌 절 넷은 따라오지 않는다 — `A2`(사용법 한국어) · `A7` 의
한국어 갈래 · `E1`(verify 한국어) · `H1` 의 한국어 갈래. 그 넷은 저마다 짝이
되는 영어 절이 있고, **둘을 나란히 보이는 것이 그 절의 목적**이다.

읽는 법은 내부 기록에 있다 — 한글 줄을
세 갈래(캡처 스크립트 출력 · 의도적 한국어 절 · 제품이 낸 한글)로 가르지 않으면
숫자가 아무것도 말해 주지 않는다. 그 갈래를 지금은 `cargo xtask console-en` 이 가른다(아래).

##### 영어에도 기준선이 있다 (2026-09-16)

`baseline/console/console-{win,linux}-en.txt` 다. **기준선은 넷이 됐다.**
`console-diff` 는 캡처 이름을 `-` 로 쪼갠 토막에 `en` 이 있으면 영어 기준선을
고른다 — `console-en-win.txt` 는 걸리고 `console-20260916-155601-win.txt` 는
걸리지 않는다.

**한국어 기준선만으로는 이 회귀를 잡을 수 없다.** 한국어가 한국어로 나오는
것은 언제나 옳기 때문이다. 09-07 에 *"영어 화면의 한글 줄 0"* 을 실측으로
선언하고도 7일 뒤 종료 코드 6 의 사유가 한국어로 나온 일이 그 증거다.

막는지 확인했다(09-16) — 영어 캡처의 한 줄을 고치기 전 한국어로 되돌려
견주자 `console-diff` 가 `exit 1` 로 그 줄을 짚었고, 영어 기준선의
`.norm.txt` 를 지우자 `console-doc` 이 `exit 1` 로 잡았다.

**영어 기준선에 남은 제품 한글은 `cargo xtask console-en` 이 막는다**(2026-12-08 · `all` 에도 있다).
`console-diff` 는 그 줄이 전과 같으면 초록이라, 영어 짝이 빠진 한글 줄은 기준선에 한 번 들어간 뒤로 아무것도
울리지 않았다 — 2026-12-07 에 영어 기준선 둘의 한글 줄 521 을 줄마다 갈라 보니 영어 짝이 빠진 제품 줄이 158 이었다.
이 검사는 영어 캡처의 한글 줄을 위의 세 갈래에 예외 하나를 더해 가른다(절은 `########## <id>.` 머리로 가른다).

| 갈래 | 무엇 |
|---|---|
| 하네스 | 절 머리 · 꼴(`--- … ---` · `=== … ===` · 줄 전체가 대괄호 · `(영어)`) · 절마다 정한 앞머리(Windows `0` 의 예외 고정 · `A0` 판정 표 · `A4` 줄 수 표 · `C3` 소제목 등) — 하네스가 스스로 찍는 줄은 한국어로 둔다 |
| 일부러 한국어 | Windows `A1`(랩 VM 의 로케일이 한국어라 기본 언어가 한국어) · `A2` · `C1`, 리눅스 `A2` · `E1` 의 절 통째 · 두 OS `A7` 의 `--- 한국어 ---` 토막 · 리눅스 `H1` 의 첫 `[exit=` 까지 |
| 예외 | OS 가 지역화한 `…: <문구> (os error N)` 을 지우면 한글이 없는 줄 · 제품이 일부러 두 말로 내는 `--lang` 알림 |
| 제품 | 나머지 — **0 이어야 한다.** 하네스가 넘긴 입력의 되풀이도 여기다(영어 캡처는 입력을 ASCII 로 넘긴다) |

하네스 꼴 · 앞머리 · 예외는 항목마다 OS 별로 맞은 줄 수를 표(`xtask/src/console_en.rs`)에 묶었다 — 넓은 꼴이
제품 줄을 삼키면 수가 어긋나 실패한다. 일부러 한국어 항목은 수를 묶지 않고, 한 줄도 맞지 않거나 토막의 끝 줄을
찾지 못하면 실패한다. **하네스의 한국어 줄을 더하거나 고친 재캡처는** `cargo xtask console-en --list <받은 영어 둘>`
의 `# 셈` 줄(지금 · 표)로 바뀐 것이 하네스 줄뿐인지 보고 그 표를 같은 PR 에서 고친다. 하네스가 새로 찍은 줄이 제품으로
짚히면 그 표에 앞머리 항목을 더한다(룰 · 엔진 문구를 고칠 자리는 제품이 낸 줄뿐이다). 표의 값은 2026-12-08
기준선(Windows 한글 줄 142 · 리눅스 125 — 제품 0)에서 셌다. 그 앞의 2026-12-06 기준선에는 제품 한글이 Windows 166 ·
리눅스 89 줄 있었다 — 158 은 제품 문구에 영어 짝을 달아, 97 은 하네스가 언어를 박았거나 입력을 되울린 줄을 고쳐 닫았다.

볼륨은 처음 쓸 때 도커가 알아서 만든다 — `docker volume create` 를 따로 칠
필요가 없다.

**저장소 안(`target/…`)에 두지 않는 이유**는 그쪽이 Windows bind mount 라서다.
빌드 산출물을 그 경계 너머로 쓰면 느려져 **다시 짓는 것보다 나쁠 수 있다.**
이름 있는 볼륨은 도커 VM 자신의 파일 시스템에 산다.

툴체인을 올리거나 산출물이 의심스러우면 `docker volume rm remedy-bookworm-target`
으로 버린다. 그다음 회차가 292초짜리 한 번을 다시 낸다.

**형제 하네스들과 다른 점 하나.** `invoke-linux-verify.sh` 계열은 WSL 의
`/tmp/remedy-bookworm` 을 bind mount 해서 **산출물을 호스트에 남긴다** — 그래야
그 스크립트들이 `--bin /tmp/remedy-bookworm/release/remedy` 로 집을 수 있다.
캡처는 컨테이너 안에서만 돌아 그 가시성이 필요 없으므로 볼륨을 쓴다. 대신
**캡처가 지은 바이너리는 WSL 에서 보이지 않는다** — 그쪽이 필요하면 그 하네스의
조리법을 쓸 것.

**WSL 안에서만 그대로 통한다.** PowerShell 이나 Git Bash 에서 부르면 WSL 경로
가 마운트되지 않아 `No such file or directory` 로 죽는다(2026-09-10 실측). 거기서는
호스트 경로로 바꾸고 리다이렉트를 컨테이너 안에 둔다 — 그래야 산출 파일에 BOM 이
붙지 않는다.

```powershell
docker run --rm --cap-add SYS_ADMIN `
  -v "<저장소의 WSL 경로>:/repo" `
  -v "<Windows 쪽 .cargo 의 WSL 경로>\registry:/usr/local/cargo/registry" `
  -v "remedy-bookworm-target:/tmp/remedy-bookworm" `
  -e CARGO_TARGET_DIR=/tmp/remedy-bookworm `
  rust:1.96-bookworm bash -c "bash /repo/testbed/harness/linux/capture-console.sh > /repo/testbed/harness/results/console-<시각>-linux.txt"
```
