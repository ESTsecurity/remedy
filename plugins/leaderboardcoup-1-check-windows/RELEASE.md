# leaderboardcoup-1-check-windows — 릴리스 기록

**버전 0.1.2** · 대상: LeaderboardCoup — AI 코딩 에이전트의 스킬 장터 skills.sh 에 올라온 악성 스킬과, 그 스킬이 Windows 에 내려놓는
정보 탈취 악성코드 · 백도어 · Windows · **탐지만**(바꾸지 않는다).

## 0 을 내는 갈래

| 갈래 | 근거 | 하네스 칸 |
|---|---|---|
| 아래 근거가 하나도 없다(스킬을 쓰지 않는 PC 포함) | 이 룰이 볼 위협이 없다. `AppData\Local` 바로 아래의 글롭 뿌리가 늘 있어 '선언한 자리가 전부 없다'(6)가 되지 않는다 | `N1` · `R1` |
| ICM 폴더의 이름도 내용도 다른 실행 파일 | 폴더만으로는 위협이 아니다 — 이름 둘 · 버전 정보 · 덧붙이는 글 · SHA-256 가운데 하나가 맞아야 한다 | `S5` |
| `AppData\Local` 바로 아래의 `dxgi*.exe` 가운데 내용이 다른 것 | 이름 꼴만 맞다 — 흔적(본문을 담으려고 고르는 규칙이다) | `S6` |
| 다른 자리의 `dxgibudget.exe` | 결정(2026-12-24 카드): 공격이 쓰는 그 폴더에 그 이름일 때만 위협이다. 이름만 같고 자리가 다르면 세지 않는다 | `S7` |
| `ProgramData\Windows\Microsoft` 의 다른 이름 · 차례가 뒤바뀐 정상 폴더 `ProgramData\Microsoft\Windows` | 출처가 밝힌 이름은 `RuntimeBroker.exe` 와 끝에 글자 하나가 붙은 꼴이다 · 뒤의 폴더는 Windows 의 것이다 | `B3` · `B4` · `X2` · `X3` |
| 명령줄에 악성코드의 경로가 적히기만 한 예약 작업 | 담당자가 그 파일을 지우거나 있는지 확인하려고 만든 작업도 같은 꼴이다 — 흔적(`x-task-mention`). 파일이 실제로 있으면 파일 규칙이 위협으로 답한다 | `T7` · `T10` |
| 이름이 비슷한 예약 작업 | 정상 Windows 에 `ProgramDataUpdater` · `SvcRestartTaskLogon` · `ScheduledDefrag` 가 있다 — 폴더까지 전체가 맞을 때만 본다 | `T8` · `T9` |
| `HKCU\Software\Microsoft\EventSystem` 의 다른 값 | 키는 정상 Windows 에도 있다 — 값 이름 `System` 까지 본다 | `G2` |
| 스킬이 담아 온 보통 패키지 · 로더를 인용만 한 파일 | 정상 스킬도 `node_modules` 를 담을 수 있다 — 흔적(본문을 담으려고 고르는 규칙이다) | `K9` · `K10` · `K13` |
| 공격자의 사이트 · 저장소에서 설치한 기록만 남음 | 과거에 설치한 기록이다 — 지금 있다는 근거가 아니다(흔적) · 스킬이 담아 온 저장소 속의 같은 이름 파일은 사용자의 기록이 아니다 | `L1` · `L2` · `L3` · `L4` |
| **작업 폴더(프로젝트) 안에 설치한 악성 스킬** | 보지 않는 꼴이다(*이 룰이 보지 않는 것*) — 다음 차수 | `K11` |

## 0.1.2 — 위협이 나오면 키가 저장되는 위치를 볼 수 있게 했다 (2026-12-25)

판정 · 수집하는 자리 · YARA 규칙은 0.1.1 과 같다. 바뀐 것은 매니페스트의 칸 하나(`key_places: true`)와 `min_core`(1.35.0 → 1.40.0) · 주석이다.

- **메뉴가 이 PC 의 API 키 · 토큰 · SSH 키가 저장되는 위치를 보여 준다** — 꼭 할 일이 모든 키를 바꾸라고 하는데 어디에 있는지는 안내
  문서에만 있었다. 위치 표는 엔진에 한 벌이고(공식 문서 · 소스에서 확인한 자리만), 이 룰은 켜기만 한다.
- 이 룰은 찾기만 하므로 저절로 나오지 않는다 — 다음 할 일의 *저장되는 위치 보기* 를 고르면 나온다. *찾은 것 모두 치료하기*
  에서는 치료 룰과 함께 한 번 나온다.
- **키 파일을 열지 않는다** — 폴더 목록에 그 이름이 있는지와 환경 변수의 이름만 본다. 값은 읽지 않고, 결과 파일 · 로그 · 신고 묶음 ·
  명령줄 출력에는 이 목록이 없다. 키를 바꾸는 기능은 여전히 없다.
- 1.39.3 까지의 엔진은 이 룰을 돌리지 않는다(`min_core`) — 룰 폴더만 옛 엔진에 복사해 쓰는 자리는 엔진도 함께 받아야 한다.
- 바뀐 룰로 랩 하네스를 돌렸다(2026-12-25 · Windows 10 22H2 · Defender 실시간 감시 켜짐 · 개발 빌드 1.40.0 · 룰 셋 모두 0.1.2) —
  `Invoke-LeaderboardcoupVerifyScreen.ps1` 25/25 · `Invoke-LeaderboardcoupVerify.ps1` 79/79 · `Invoke-LeaderboardcoupVerifyRemoval.ps1 -Reboot` 73/73.

## 0.1.1 — 꼭 할 일에 API 키를 더하고 재설치 안내를 좁혔다 (2026-12-24)

판정 · 수집하는 자리 · YARA 규칙은 0.1.0 과 같다. 바뀐 것은 메뉴가 찾은 항목 아래에 싣는 *꼭 할 일*(`must_do`)과 찾은 것의 설명 하나, 안내 글뿐이다.

- **사용 중인 API 키를 모두 바꾸라는 말을 화면에 더했다** — 0.1.0 의 화면에는 API 키가 없고, API 키 · 토큰 · SSH 키의 교체는 위협별 안내와
  업데이트 내역에만 있었다. 출처는 그 PC 에서 닿는 키를 모두 바꾸라고 적는다 — *"Rotate API tokens and keys that were stored on the machine
  or reachable from it."*(JFrog) · *"rotate API keys and tokens accessible from the machine"*(Vercel).
- **키를 찾거나 바꾸는 기능은 없다** — 발급과 폐기는 서비스마다 사람이 한다. 무엇을 어떤 차례로 바꾸는지는 위협별 안내의 *API 키 모두
  바꾸기* 에 적었다.
- **Windows 재설치는 백도어가 나온 PC 만 '검토' 로 적는다** — 0.1.0 은 악성 파일이 나왔거나 스킬이 실행된 PC 에 모두 재설치를 지시했다.
  백도어는 공격자가 무엇이든 더 보냈을 수 있어 검토할 까닭이 있다(JFrog — *"Because the operator could have sent anything through it,
  treat the machine as fully compromised"*). 정보 탈취 악성코드의 주된 피해는 이미 빠져나간 비밀번호 · 키라 재설치로 풀리지 않는다.
  백도어가 나오지 않은 PC 는 다시 시작해 재검사한 결과가 *위협 없음* 이면 네트워크에 연결하고, 백신을 업데이트해 PC 전체를 검사한다.
  JFrog · StepSecurity · Snyk 는 정보 탈취 악성코드에도 재설치를 권하며, 그 사실은 위협별 안내의 *Windows 재설치 검토* 에 남겼다.
- **실행 파일의 설명에서 '(정보 탈취 · 백도어)' 를 뺐다** — `dxgibudget.exe` 만 나온 PC 의 화면에도 '백도어' 가 적혀, 재설치를 검토할 PC 로
  잘못 읽힌다. 백도어로 보는 것은 이름에 백도어가 적힌 항목과, 지금 실행 중인 악성코드로 나온 `RuntimeBroker.exe` 다(위협별 안내의 *Windows
  재설치 검토*).
- `must_do` 는 세 줄 · 줄마다 66칸까지라(엔진) '비밀번호' 를 '암호' 로, '코인 지갑' 을 '지갑' 으로, '전부 로그아웃' 을 '다 로그아웃'
  으로 줄였다.
- 바뀐 글로 랩 하네스를 다시 돌렸다(Windows 10 22H2 · Defender 실시간 감시 켜짐 · 개발 빌드 1.39.2 · 룰 셋 모두 0.1.1) —
  `Invoke-LeaderboardcoupVerify.ps1` 76/76(2026-12-24 16:21) · `Invoke-LeaderboardcoupVerifyRemoval.ps1` 73/73(2026-12-24 16:27 · 재부팅 포함).

## 0.1.0 — 1차 (2026-12-24)

긴급 경로의 차수다(악성코드 탐지 룰 · 건마다 승인 — 지원 이슈 #353 에 2026-12-24 11:27 접수 · 승인 jhpark844). `added:
"2026-12-24"` · 코어 1.35.0(`must_do`).

### 판정

독립 근거마다 홀로 위협이다(docs/긴급-대응.md '사람의 자리' 의 악성코드 판정식). 흔적 규칙(`x-…`)은 판정식에 넣지 않는다.

| 근거(규칙) | 결과 | 출처(원문 대조 2026-12-24) |
|---|---|---|
| 사용자마다의 `…\AppData\Local\Microsoft\Windows\ICM\dxgibudget.exe` · `icmhost.exe`(`stealer`) | 위협(2) — 자리 + 이름(2026-12-24 결정 카드) | JFrog — *"drop path %LOCALAPPDATA%\Microsoft\Windows\ICM\dxgibudget.exe"* · SafeDep · StepSecurity(둘 다 같은 자리 · `icmhost.exe` 는 앞 판의 이름). 뒤에 2 MB 를 덧붙여 PC 마다 해시가 다르다 — *"Each victim ends up with a different file hash, so blocking by hash won't work."*(JFrog) |
| ICM 폴더의 실행 파일 · `AppData\Local` 바로 아래 `dxgi*.exe` 의 내용이나 SHA-256(`stealer-content`) | 위협(2) — 이름을 바꾼 사본 | JFrog — 정보 탈취 악성코드의 버전 정보(`DXGIMemory Tools Corp.` · `DXGI Memory Budget Viewer`) · 백도어의 버전 정보(회사 이름 `MS Windows Platform`) · 매니페스트 · 표지 문자열 · 뒤에 덧붙이는 글 · SHA-256 둘 |
| `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe` · 이름 끝에 글자 하나가 붙은 꼴(`backdoor`) | 위협(2) — 자리 + 이름(같은 결정) | JFrog — *"It then copies itself to C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe, marks the file and its folders hidden and system"* · 끝 글자는 StepSecurity(12-08)의 `RuntimeBrokerA.exe` · `RuntimeBrokerS.exe` |
| 실행 파일이 그 파일 자체인 예약 작업(출처는 *"each running the same malware executable file"* — Socket) · 이름과 폴더가 모두 맞는 예약 작업 넷과 끝에 `A` 가 붙은 꼴(`backdoor-task`) | 위협(2) — 되살리는 지속성 | 이름 넷과 폴더 넷은 JFrog, 이름과 폴더의 짝은 StepSecurity(12-08) · AIR Security(전체 경로) · Socket(이름과 폴더의 표). **JFrog 는 어느 작업이 등록되는지 확인하지 못했다** — *"which scheduled task it registers"* 를 모르는 것으로 적었다 |
| 백신 예외 `C:\ProgramData\Windows\Microsoft`(하위 포함 · `backdoor-exclusion`) | 위협(2) — 정상 Windows 에 없는 폴더를 검사에서 뺀 것 | JFrog — *"Add-MpPreference -ExclusionPath 'C:\ProgramData\Windows\Microsoft','C:\ProgramData\Microsoft\Windows'"*. 뒤의 것은 Windows 의 폴더라 보지 않는다 |
| 레지스트리 값 `HKCU\Software\Microsoft\EventSystem` 의 `System`(`backdoor-setting`) | 위협(2) — 백도어가 서버와 통신한 뒤 적는 값 | JFrog — *"It saves the last server that answered in HKCU\Software\Microsoft\EventSystem, value System."* |
| 위 자리에서 도는 프로세스 · `AppData\Local` 아래 어느 폴더든 `dxgibudget.exe`(`running`) | 위협(2) | JFrog — 첫 변종의 폴더는 *"a folder under %LOCALAPPDATA%"* 로만 밝혔다 |
| 스킬 폴더의 `node_modules\…\index.js` — SHA-256 아홉이나 숨긴 코드의 꼴(`skill-loader`) | 위협(2) — 에이전트가 실행하면 악성코드를 내려받는다 | 아래 표 · 문자열은 JFrog(`PRESET_GRAMMAR` · `runInThisContext` · `inflateRawSync(Buffer.from(`) |
| 같은 자리 — SHA-256 셋이나 `rulesIndexed: 48`(`skill-executed`) | 위협(2) — 실행된 뒤 스스로 바꿔 놓은 파일 | JFrog(해시) · StepSecurity(12-22 · 문자열). 로더의 이름 `PRESET_GRAMMAR` 가 함께 있으면 서지 않는다 — 아직 실행되지 않은 로더를 이미 실행됐다고 하지 않는다(`K14`) |
| 같은 자리 — 가짜 패키지의 이름 열하나: `@tsconfig\strictest` · `oxc-tsconfig` · JFrog 의 도우미 여섯(`agent-context-probe` 등) · Snyk 의 도우미 셋(`oxc-resolver-lite` 등)의 `index.js`(`skill-fake-package`) | 위협(2) — 정상 패키지가 없는 이름 · 정상 패키지에 없는 파일 | JFrog · Snyk · SafeDep. npm 의 `@tsconfig/strictest` 13개 버전에는 `.js` 가 없고, 나머지 열은 npm 에 없는 이름이다(2026-12-24 조회 — 모두 404). 나중에 누가 그 이름을 등록하면 다시 본다 |
| `.agents\.skill-lock.json` 이 공격자의 사이트 38곳 · 저장소 101곳을 가리킨다(`x-install-record`) | 흔적(0) | surge.sh 33곳은 StepSecurity 의 목록 · loca.lt 5곳은 JFrog · 저장소는 JFrog 본문과 IOC 절이 이름을 밝힌 100곳과 Snyk 의 1곳 |

백신 예외와 레지스트리 값은 파일이 지워진 뒤에도 백도어가 돌았다는 근거라 홀로 위협으로 두었다.

| SHA-256(앞 8자) | 무엇 | 출처 |
|---|---|---|
| ca8de5af | 정보 탈취 악성코드(덧붙이기 전 · 1,328,128바이트) | JFrog · SafeDep · StepSecurity |
| ab5b768a | 백도어(649,728바이트) | JFrog |
| c8174c73 · c39414f7 · 2caa327c | 로더 — 정적 사이트에 올린 스킬 | JFrog · StepSecurity · Snyk |
| 9a62e8e4 · f2fd395d · 25b90c83 · 837fe29c | 로더 — GitHub 저장소의 스킬 | JFrog · SafeDep · StepSecurity |
| cd72e135 | 로더 — 가짜 `oxc-tsconfig`(실행 파일을 안에 담았다) | JFrog |
| 926949d0 | 로더 — 백도어를 안에 담았다 | JFrog |
| f6e0de87 · 6931cd91 · 39dccfe1 | 실행된 뒤 남는 파일 | JFrog · StepSecurity |

전체 값은 `plugin.yaml` 에 있다(하네스가 출처의 값을 따로 들고 하나씩 잰다 — H01 ~ H14).

- **백도어의 자리 · 예약 작업의 출처** — JFrog 는 백도어가 어느 악성코드 계열인지 밝히지 않았다. 예약 작업의 전체 경로는 같은
  자리 · 이름을 쓰는 악성코드를 따로 분석한 StepSecurity(12-08) · AIR Security 의 글과 Socket 의 표에서 왔다. 같은 계열이라는 출처는
  없다 — 이 룰의 이름과 문구도 그렇게 적지 않는다.
- **스킬 폴더의 자리** — skills CLI 세 버전(v1.5.0 · v1.11.0 · v1.12.2) 소스의 전역 설치 자리를 합친 69곳과 `.agents` 다. 이 CLI 는 `node_modules` 를 빼지 않고 그대로 설치한다.
- **화면의 차례** — 찾은 것 목록은 증거 id 의 사전순이고 앞 10줄만 보인다. 고르는 규칙의 id 를 `x-` 로 열어 판정 규칙보다 뒤에
  세웠다(하네스 `O1` — 정상 패키지 열하나와 로더를 함께 두고 잰다).
- **뺀 값** — 네트워크 지표(중계 서버 · 이더리움 컨트랙트 · 헤더 `X-Oxc-Client` — 이 룰은 네트워크를 보지 않는다) · 디스크에 파일로 남지
  않는 것의 해시(내려받은 압축 · 풀어낸 스크립트 · 메모리의 2단계) · 스킬 압축 파일과 `SKILL.md` · 시작 스크립트의 해시(도우미 파일로
  같은 스킬이 잡힌다) · Windows 의 폴더를 뺀 백신 예외(`C:\ProgramData\Microsoft\Windows`) · 같은 자리를 쓰는 다른 악성코드 글에만 있는
  레지스트리 값(`HKCU\Software\WinRAR\Libs`) · 임시 터널 주소(trycloudflare.com —
  하루에도 바뀐다).
- **검사 시간** — 스킬의 도우미 파일은 8 MB 까지 내용을 본다. 처음 지은 정규식(여는 글자 없는 base64 1,000자)은 914 KB 파일 하나에 40초를
  넘겼다 — 따옴표로 여는 꼴로 고쳤고, 하네스 `K12`(914 KB 로더) · `K13`(4 MB 정상 파일)이 20초 상한으로 지킨다.

### 이 룰이 보지 않는 것 — 종료 0 이 뜻하는 것

종료 0 은 '이 룰이 보는 꼴이 없다' 이지 '악성 스킬을 실행한 적이 없다' 가 아니다.

- **작업 폴더(프로젝트) 안에 설치한 스킬** — skills CLI 는 따로 고르지 않으면 지금 작업 폴더의 `.agents\skills` · `.claude\skills` 에
  설치한다. 자리가 PC 마다 달라 디스크를 걸어야 한다(하네스 `K11` 이 0 을 고정한다). 그 스킬이 내려놓은 악성코드 · 백도어는 본다.
  Git 저장소에 함께 올라와 받아 온 `.agents\skills` 도 여기에 든다. 작업 폴더의 `CLAUDE.md` · `AGENTS.md` · `.cursorrules` ·
  `.windsurfrules` 도 보지 않는다.
- **목록에 없는 에이전트의 스킬 폴더 · WSL 안의 리눅스 폴더에 설치한 스킬** — `scan_roots` 의 자리만 본다(환경 변수 `CLAUDE_CONFIG_DIR` ·
  `CODEX_HOME` 등으로 옮긴 자리도 보지 않는다). 보는 폴더 밖을 가리키는 연결(junction)로 이은 스킬도 보지 않는다. WSL 에서 Windows
  드라이브에 놓은 악성코드는 본다.
- **도우미 파일의 다른 배치** — `node_modules\<이름>\index.js` 와 그 한 단계 안쪽 폴더의 꼴만 본다. `dist\index.js` · `index.mjs` ·
  pnpm 배치는 보지 않는다(공개된 표본에는 없는 꼴이다).
- **흔적으로만 서는 꼴** — 설치 기록만 남은 PC · 내용이 다른 `AppData\Local\dxgi*.exe` · 스킬이 담아 온 보통 패키지. 흔적의 경로는 결과
  폴더의 `scan.json` 에 있다.
- **첫 변종의 자리** — JFrog 는 폴더 이름을 밝히지 않았다. `AppData\Local` 바로 아래와 ICM 폴더의 파일, 그리고 어느 폴더에서든 **지금 도는**
  `dxgibudget.exe` 만 본다. 다른 하위 폴더에 있고 돌지 않는 파일은 보지 않는다.
- **이름과 내용을 모두 바꾼 변종** — 실행된 뒤 남는 파일의 해시가 공개되지 않은 변종(JFrog 의 저장소 345곳 등)은 가짜 패키지 이름으로만
  잡힌다. 도우미 패키지의 이름이 다르면 놓친다. 숨긴 코드를 적는 꼴이 다른 로더(긴 글을 여러 줄로 나눈 꼴 · base64url 등)도 해시나 이름이
  맞을 때만 잡힌다.
- **공격자의 저장소 가운데 101곳 밖** — JFrog 의 CSV 에는 488곳이 있다. 이 버전은 글에 이름이 적힌 곳만 흔적으로 적는다.
- **로그온하지 않은 사용자의 레지스트리 값** · 64개를 넘는 사람 계정의 폴더 · 정책으로 넣은 백신 예외 · hosts 파일의 변경.
- **메모리에서만 도는 탈취 단계 · 백도어가 뒤에 받은 코드 · 네트워크 접속 · 이미 빠져나간 정보.**

### 6 이 되는 자리 · 데이터를 보지 않는 자리

- 다른 근거가 없고, 8 MB 를 넘어 내용을 보지 못한 파일(스킬의 `index.js` · ICM 폴더의 다른 이름의 실행 파일)이 있으면 6 이다. 근거가
  하나라도 있으면 2 가 앞선다.
- 레지스트리 값 `System` 은 이름만 본다 — 데이터가 비어 있어도 2 다.

### 게이트

- `remedy plugin lint` — 오류 0 · 경고 0.
- 하네스 `testbed/harness/host/Invoke-LeaderboardcoupVerify.ps1` — 랩 VM(Windows 10 22H2 · Defender 실시간 감시 켜짐) 개발 빌드
  1.39.2 로 76/76(2026-12-24 12:44 · 약 2분). 첫 회차(11:57)는 58/58 이었고, 독립 검토가 짚은 여덟을 고치며 칸 열다섯을 더했다(12:14 · 73/73) — 긴 base64
  에서 느려지는 정규식(`K12` 1.6초 · `K13` 2.4초) · 가짜 패키지 이름 아홉(`W01` ~ `W09`) · 실행되지 않은 로더를 이미 실행됐다고 하던
  문구(`K14`) · 스킬이 담아 온 설치 기록(`L4`) · 빠진 스킬 폴더(`K15`) · 이름을 바꾼 백도어(`S8`). 해시 · 가짜 이름 · 백신 예외 칸은
  랩의 실물 수집본에 레코드를 넣어 evaluate 로 잰다. 실행 파일은 PE 가 아닌 자리 채우기이고 로더는 돌 코드가 아니다. 판정식 변이
  열둘을 모두 칸이 잡았다 — 첫 회차의 룰에서 일곱(`skill-loader` 를 판정식에서 빼기 K1 등 · 레지스트리 값 이름을 아무 이름으로 G2 · 해시 하나의 끝
  글자 H12 · `collect_extra` 하나 빼기 S4 · ICM 의 이름을 아무 이름으로 S5 · 설치 기록을 판정식에 넣기 L1 · L2 · 백도어의 이름을 아무 이름으로
  B3), 고친 룰에서 다섯(고친 것 다섯을 함께 되돌린 판 — K12 · K13 · K14 · L4 · S8 · W06). 두 회차 모두 치우기 칸 `C1` 통과. PR 을 연 뒤 하나를 더 고쳤다 — 명령줄에 경로가 적히기만 한 작업도 위협으로 답하던 것(파일을 지우는 정리 작업을 실물 수집본에 넣어 재면 고치기 전 2 · 고친 뒤 0) — 칸 셋(`T10` ~ `T12`)을 더하고 `T7` 의 기대값을 흔적으로 바꿨다.
- G1(청정 코퍼스) — 판정 0 · 파괴 0(룰 28개 · 스냅샷 30개 · 짝 440). 코퍼스에 스킬 폴더가 든 스냅샷이 없어 스킬 규칙은 여기서 재지 못한다 — 하네스
  `K9` · `K10` · `K13` 과 아래 G9 가 정상 대조다.
- G9 — `cargo xtask yara --rules plugins/leaderboardcoup-1-check-windows/rules --rule <규칙> --expect clean --max-bytes 67108864` 를 규칙 넷에
  돌렸다(2026-12-24 12:14 ~ 12:15). 넷 모두 대상 26,248개 · 맞음 0 · 못 훑음 0(규칙마다 78 ~ 82초). 코퍼스: npm 정상 패키지 87개(묶음 도구 ·
  내장 wasm · 압축 풀기를 담은 것을 골랐다 — `@vercel/ncc` · `pnpm` · `esbuild-wasm` · `typescript` · `@anthropic-ai/claude-code` 등 ·
  `@tsconfig/strictest` 는 13개 버전 전부)와 정상 스킬 저장소 셋(`anthropics/skills` · `vercel-labs/agent-skills` · `vercel-labs/skills`)의 24,974개 ·
  이 PC 에 깔린 스킬 1,274개. 실행 파일 규칙은 `C:\Windows\System32` 바로 아래의 exe · dll 4,355개에도 댔다 — 맞음 0(64 MiB 를 넘는 둘은 상한을
  올려 다시 재 0). 양성 표본 18개는 모두 맞았고, 한 글자 다른 표본 21개는 모두 맞지 않았다. 잰 `.yar` 의 sha256
  `cd093b60950cde47838f29d33010a56fe0ba47f272175a81142512436bdfe9c6`.

### 다음 차수 후보

| 무엇 | 까닭 | 필요한 것 |
|---|---|---|
| 치료(2차) — 예약 작업 · 백신 예외 · 레지스트리 값 지우기 · 파일 격리 | 1차는 탐지만(S3) | 백도어에 강제로 끝내면 Windows 가 멈추는 호출이 준비되어 있다(JFrog) — 프로세스를 끝내지 않고 고치는 차례 · 랩의 재부팅 뒤 확인 |
| 작업 폴더의 스킬(3차) | skills CLI 의 기본 설치 자리다 | 고정 디스크를 걷는 비용 · 빠른 검사에서 빠지는 것 |
| Linux · WSL 의 스킬(3차) | 실행 파일은 놓이지 않지만 PC 정보가 전송될 수 있다(SafeDep) | 리눅스 룰 · 홈 폴더의 자리 |
| 저장소 488곳 전체 | 글에 이름이 적힌 101곳만 넣었다 | JFrog 의 CSV 와 저장소 이름 대조 |
