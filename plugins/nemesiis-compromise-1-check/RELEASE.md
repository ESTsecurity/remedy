# nemesiis-compromise-1-check — 릴리스 기록

**버전 0.1.0** · 대상: NemesIIS(IIS · 클래식 ASP.NET 원격 코드 실행 CVE-2026-142748 · CVE-2026-105519)를 악용한 침입이 서버에
남기는 흔적 — 확산 웜(NemesIIS Autohunt)의 예약 작업 · 공격자가 놓은 웹셸 · 로더 · 채굴기 · 권한 상승 도구 · 랜섬웨어 ·
Windows · **탐지만**(바꾸지 않는다). 패치 적용은 점검 룰 `nemesiis-check` 가 본다.

## 0 을 내는 갈래

| 갈래 | 근거 | 하네스 칸 |
|---|---|---|
| 아래 근거가 하나도 없다(정상 Edge 예약 작업 · System32 의 svchost.exe 가 있는 기계) | 출처들이 밝힌 지속성 · 해시가 없다 — 이 룰이 볼 위협이 없다 | `N1` · `R1` |
| 이름이 비슷한 예약 작업(`WinDefUpdate` · 16진 다섯 자리 `MicrosoftEdgeUpdateTask1a2b3`) | Microsoft 는 이름 `WinDefUpd` · `WinDefUpdBoot` 를, NCSC 는 'vier hexadecimale tekens'(16진 넷)를 적었다 — 그 밖의 이름은 출처가 밝힌 꼴이 아니다 | `T4` · `T5` |
| 시작 폴더의 다른 이름 스크립트 | NCSC · Huntress 는 이름 `MicrosoftEdgeUpdate.cmd` 를 적었다 | `S3` |
| 경로 · 이름만 맞는 파일(스테이징 이름 · 랜섬웨어 이름 꼴 · 웜과 도구 이름 · 명령 출력 · 웹셸 이름 꼴 · 채굴기 폴더) | 결정(2026-12-16 카드 — 문서 기본값): 경로 · 이름만 맞는 파일은 흔적이다. 다시 지은 파일 · 같은 이름의 정상 파일을 위협으로 세지 않는다(*이 룰이 보지 않는 것*) | `F1` · `F2` · `F3` · `F4` · `F5` · `F6` · `F7` · `F9` |
| 출처에 없는 해시 | 해시가 출처의 SHA-256 과 다르다 | `H25` |
| `C:\ProgramData\netsvc` 백신 예외만 | 되살리는 지속성이 아니다 — 흔적(Huntress 는 채굴기 폴더로 적었다) | `H26` |

## 0.1.0 — 1차 (2026-12-16)

긴급 경로의 차수다(악성코드 탐지 룰 · 건마다 승인 — 지원 이슈 #311 에 2026-12-16 20:04 접수 · 승인 jhpark844). 같은 위협의
점검 룰 `nemesiis-check` 1차(rules-2026.12.16) 다음이다. `added: "2026-12-16"` · 코어 1.35.0(`must_do`).

### 판정

독립 근거마다 홀로 위협이다(docs/긴급-대응.md '사람의 자리' 의 악성코드 판정식 — 되살리는 지속성과 1차 출처가 SHA-256 을 밝힌
페이로드 파일은 홀로 2). 흔적 규칙은 판정식에 넣지 않는다.

| 근거 | 결과 | 출처(원문 대조 2026-12-16) |
|---|---|---|
| 예약 작업 `WinDefUpd` · `WinDefUpdBoot` | 위협(2) | Microsoft 보안 블로그 12-15 갱신 웜 절 — *"create SYSTEM scheduled tasks named WinDefUpd and WinDefUpdBoot, triggered every 30 minutes and at logon"* |
| 예약 작업 `MicrosoftEdgeUpdateTask` + 16진 4자 | 위협(2) | NCSC-NL 경보(네덜란드어 판) IoC 목록 'Scheduled task' — *"MicrosoftEdgeUpdateTask<4hex> Waarbij <4hex> bestaat uit vier hexadecimale tekens."* · Huntress 블로그 |
| 시작 폴더(모든 사용자 · 사람 계정마다 · SYSTEM · NetworkService · LocalService)의 `MicrosoftEdgeUpdate.cmd` | 위협(2) | NCSC-NL IoC 목록 'Startup folder' — *"%STARTUP%\MicrosoftEdgeUpdate.cmd"* · Huntress 블로그 |
| 웹셸 SHA-256 하나 | 위협(2) | Huntress IoC CSV(KISA 보안공지 2690 의 가이드 §9 가 별첨) — 'ancient aspx webshell' |
| 그 밖의 공격 파일 SHA-256 스물셋 | 위협(2) | 아래 표 |
| 경로 · 이름만 맞는 파일 · `netsvc` 백신 예외 | 흔적(0) | 아래 *이 룰이 보지 않는 것* |

| SHA-256(앞 8자) | 무엇 | 출처 |
|---|---|---|
| 3915ffe2 | iis.exe / iisadmin.exe.exe 로더 | Microsoft IOC 표 |
| 9a58148e | 로더 | Microsoft IOC 표 |
| 02c28d2d · 31ded54b | 웜 | Microsoft IOC 표 |
| 0c1abd84 | Weaxor 랜섬웨어(System32 의 svchost.<5자>.exe) | ThreatDown IOC 표 |
| 9a8e9d58 | godpotato-net4.exe(권한 상승) | Huntress CSV |
| a50d9954 · f004643f · 65fd3e98 | svchost malware · nw.exe · nms_stage.exe | Huntress CSV |
| 9b37d451 · 3759c835 · 29034afd · 30f1d696 · 0d3f7618 | 채굴기 드로퍼 · 설치 스크립트 · 채굴기 · 설정 | Huntress CSV(셋 — 29034afd · 30f1d696 · 0d3f7618 — 은 CSV info 가 비고 같은 CSV 의 주소 줄로 이어진다) |
| 1a7e72ba · 1e2d3265 · 802d0178 · 90a17fd4 · 92e0ef10 | 스크립트(recovery-stage.ps1 · Administrator_svc.ps1 · 1.ps1 · Invoke-ConPtyShell.ps1 · 내려받기 스크립트) | Huntress CSV |
| 904f2ba6 · 5ca0e85c · 7ae476e5 · a07b4c8c | EfsRuntime.cs.gz · 내려받기 서버의 파일 · 에이전트 · 역할 미상 | Huntress CSV |

전체 값은 `plugin.yaml` 의 `payload` · `webshell` 규칙이다(하네스가 출처의 값을 따로 들고 하나씩 잰다 — H01 ~ H24).

- **자리는 출처가 밝힌 꼴만 본다** — Windows\Temp 바로 아래(실행 파일 · DLL · 스크립트 · 텍스트 · 설정 · 압축 파일) · ProgramData 바로
  아래(실행 파일 · DLL · 스크립트 · 설정 · 압축 파일 — 확장자 꼴마다의 글롭 뿌리 · 맨 `*` 는 린트가 막는다) · ProgramData\netsvc 와
  `C:\inetpub\wwwroot`(하위 폴더까지) · System32 의 `svchost.*.exe` · 시작 폴더(모든 사용자 · 사람 계정마다 — `%ALLUSERPROFILES%`
  는 S-1-5-21 계정만 64개까지 편다 · 그래서 공격 코드가 도는 SYSTEM · NetworkService · LocalService 의 시작 폴더를 따로 적었다). Windows\Temp · System32 는 어느 기계에나
  있어 깨끗한 기계가 '선언한 자리가 전부 없다'(6)로 끝나지 않고 0 이다(N1 · R1).
- **정상 Windows 이름은 넣지 않았다** — 출처 목록의 `dllhost.exe` · `HOSTNAME.EXE` · `ROUTE.EXE` 는 공격이 악용한 정상 도구다.
- **뺀 값** — 반박 검증에서 원문과 글자가 다른 것(NCSC 'Run/RunOnce' 의 대소문자 · ThreatDown virtualPath 전체 문자열의 따옴표와
  반복 수 · ThreatDown 의 `hxxp` 꼴 주소 · Huntress 의 굽은 따옴표 꼴 · Huntress AES IV 의 백틱), 출처가 귀속을 확정하지 않은 것
  (Huntress 블로그 'Possible Pikabot' 의 해시 둘 · 예약 작업 `UpdateIntegrity`), 무엇의 해시인지 출처가 엇갈리는 것(9bafd615),
  이 룰이 보지 않는 자리의 것(Huntress 블로그 DeviceHealth 단계 — 무작위 이름의 ProgramData 하위 폴더 · 메모리의 DLL),
  엔진이 견주지 못하는 해시(ESET 의 SHA-1 · MD5).

### 이 룰이 보지 않는 것 — 종료 0 이 뜻하는 것

종료 0 은 '이 룰이 보는 꼴이 없다' 이지 '침해가 없다' 가 아니다. 아래 꼴은 흔적으로만 보이거나 보지 않는다.

- **경로 · 이름만 맞는 파일은 흔적(0)이다** — Windows\Temp 의 `gp.exe` · `svchost.exe` · ProgramData 의 `b.bat` · `pwsh.exe`(NCSC
  스테이징 자리) · System32 의 `svchost.<5자>.exe`(ThreatDown 의 랜섬웨어 이름 꼴) · `iis.exe` · `iisadmin.exe(.exe)` · `dll.exe`
  (Microsoft) · `sihosts.exe`(ESET) · `nw.exe`(NCSC) · `GodPotato-NET4.exe` · `netsvc.exe` · `nm-helper.exe` · `m15.dll` ·
  `nms_stage.exe` · `netsrv.exe` · `FinalNimAgent.exe` · `recovery-stage.ps1` · `Administrator_svc.ps1` · `Invoke-ConPtyShell.ps1` ·
  `EfsRuntime.cs.gz` · `tesst.json`(Huntress) · Windows\Temp 의 `o_<6자>.txt`(Huntress — 로더의 명령 출력) · 웹 루트의
  `_vti_<16진 6자>.aspx`(Huntress 블로그 — 키를 건 웹셸) · ProgramData\netsvc 의 파일과 그 백신 예외(Huntress — 채굴기). 다시 지어
  해시가 다른 같은 이름의 파일도 이 꼴이다. 흔적의 경로는 결과 폴더의 `scan.json` 에 있다.
- **흔적도 서지 않는 꼴** — 출처의 흔한 이름(`1.ps1` · 확장자 없는 `f` · `x` — 같은 이름의 정상 파일이 흔해 넣지 않았다) · Windows\Temp
  의 `KB<숫자>.tmp`(Huntress 블로그 — whoami 출력 · `*.tmp` 는 업데이트 설치 관리자의 임시 파일과 겹쳐 보지 않는다) · 시작 폴더의
  `<16진 8자>_svc.cmd`(Huntress 블로그 — 지속성) · 사용자 `%TEMP%\EdgeComponentStaging\`(Huntress 블로그 — Python 백도어) ·
  파일이 지워지고 비어 남은 `C:\ProgramData\netsvc` 폴더.
- **IIS 앱 풀 가상 계정(S-1-5-82)의 프로필 · 64개를 넘는 사람 계정의 프로필** — 그 시작 폴더 · `%TEMP%` 는 보지 않는다.
- **IIS 임시 컴파일 커시(Temporary ASP.NET Files)의 컴파일 로더** — 웹셸 파일 대신 메모리 · `.compiled` 로 도는 로더(ThreatDown ·
  NCSC). 다음 차수 후보다(YARA · G9 코퍼스).
- **기본 웹 루트(`C:\inetpub\wwwroot`) 밖의 사이트 · Windows\Temp · ProgramData 의 하위 폴더** — 웜 · 로더의 설치 자리는 출처가
  밝히지 않았다.
- **악성 IIS 모듈 · 웹셸의 내용** — 출처가 이름 · 해시를 밝히지 않았다(NCSC 는 `applicationhost.config` 의 모르는 모듈을 사람이
  보라고 적었다 — 꼭 할 일).
- **네트워크 지표 · 기록** — 주소 · User-Agent · IIS 로그 · 이벤트 로그(지운 로그 포함) · 메모리에서만 도는 코드 · 다른 서버로의
  측면 이동. 꼭 할 일로 넘긴다.
- **이 룰이 보는 자리가 아닌 예약 작업 · 지속성** — 랜섬웨어 단계의 `\Microsoft\Windows\DeviceHealth\` 작업(Huntress — 만들고 곧
  지운다) 등.

### 게이트

- `remedy plugin lint` — 오류 0 · 경고 0.
- 하네스 `testbed/harness/host/Invoke-NemesiisCompromiseVerify.ps1` — 랩 VM(Windows 10 22H2 · Defender 실시간 감시 켜짐) 개발
  빌드로 47/47(2026-12-16 22:19 · 37초 — 독립 검토 뒤 SYSTEM 프로필 시작 폴더 S4 · 이름 흔적 F9 를 더한 회차). 예약 작업은 `schtasks` 로 SYSTEM 에 만들고 동작은 `cmd.exe /c exit` · 파일은 PE 가 아닌
  자리 채우기다. 해시 칸은 실검체 없이 만들 수 없어 랩의 실물 수집본에 파일 레코드를 넣어 evaluate 로 잰다(H01 ~ H26).
  판정식 변이 넷(웜 작업을 판정식에서 빼기 · Edge 작업의 16진 자리를 넷~다섯으로 넓히기 · 해시 하나의 끝 글자 바꾸기 · 스테이징 이름
  흔적을 판정식에 넣기)을 모두 칸이 잡았다(T1 · T2 / T5 / H02 / F1 · F2 — 네 회차 모두 치우기 칸 통과).
- G1(청정 코퍼스) — 판정 0 · 파괴 0(룰 27개 · 스냅샷 30개 · 짝 430 — 스냅샷의 정상 Edge 예약 작업이 이 룰에 맞지 않는다).
- G9 — 해당 없음(YARA 없음 · 컴파일 로더는 다음 차수).

### 다음 차수 후보

| 무엇 | 까닭 | 필요한 것 |
|---|---|---|
| Temporary ASP.NET Files 의 컴파일 로더(`.compiled` · App_Web DLL) | 1차 출처(ThreatDown · NCSC)의 문자열을 YARA 로 걸어야 하는데, 실물의 바이트(따옴표 꼴)는 그림으로만 안다 | 랩에 IIS 를 깔고 페이지를 컴파일한 정상 코퍼스(G9) · Defender 가 그 문자열을 잡는지 |
| 기본 밖 웹 루트 · 사이트 자리 | 출처가 기본 자리만 밝혔다 | IIS 설정(`applicationHost.config`)의 사이트 경로를 따라가는 길 |
| 악성 IIS 모듈 | 출처가 모듈 이름 · DLL 해시를 밝히지 않았다 | 공개 출처의 모듈 지표 |
| 치료(지속성 지우기 · 파일 격리) | 1차는 탐지만(S3) | 치료 방식 결정 · 랩의 재부팅 뒤 확인 |
| DeviceHealth 단계(예약 작업 · ProgramData 의 무작위 폴더) | 폴더 이름이 무작위라 ProgramData 전체를 걸어야 한다 · 정상 작업 겹침 미측정 | 걷기 비용 · 정상 기계 측정 |
| 흔적도 서지 않는 꼴(`KB<숫자>.tmp` · `<16진 8자>_svc.cmd` · EdgeComponentStaging · 비어 남은 netsvc 폴더) | 정상 파일 겹침 미측정 · 빈 폴더는 `dir` subject 로 받을 수 있다(코어 1.30.0) | 정상 기계의 `*.tmp` · 시작 폴더 측정 |
| IIS 앱 풀 가상 계정의 프로필 | `%ALLUSERPROFILES%` 가 S-1-5-21 만 편다 | 앱 풀 프로필을 펴는 토큰(엔진) 또는 `C:\Users` 아래 고정 자리 |
