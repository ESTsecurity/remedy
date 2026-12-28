# nemesiis-compromise-1-check — 릴리스 기록

**버전 0.2.1** · 대상: NemesIIS(IIS · 클래식 ASP.NET 원격 코드 실행 CVE-2026-142748 · CVE-2026-105519)를 악용한 침입이 서버에
남기는 흔적 — 확산 웜(NemesIIS Autohunt)의 예약 작업 · 공격자가 놓은 웹셸 · 로더 · 채굴기 · 권한 상승 도구 · 랜섬웨어 · IIS
임시 컴파일 캐시에 컴파일해 둔 로더의 빌드 기록 · Windows · **탐지만**(바꾸지 않는다). 패치 적용은 점검 룰 `nemesiis-check` 가 본다.

## 0 을 내는 갈래

| 갈래 | 근거 | 하네스 칸 |
|---|---|---|
| 아래 근거가 하나도 없다(정상 Edge 예약 작업 · System32 의 svchost.exe 가 있는 기계) | 출처들이 밝힌 지속성 · 해시가 없다 — 이 룰이 볼 위협이 없다 | `N1` · `R1` |
| 이름이 비슷한 예약 작업(`WinDefUpdate` · 16진 다섯 자리 `MicrosoftEdgeUpdateTask1a2b3`) | Microsoft 는 이름 `WinDefUpd` · `WinDefUpdBoot` 를, NCSC 는 'vier hexadecimale tekens'(16진 넷)를 적었다 — 그 밖의 이름은 출처가 밝힌 꼴이 아니다 | `T4` · `T5` |
| 시작 폴더의 다른 이름 스크립트 | NCSC · Huntress 는 이름 `MicrosoftEdgeUpdate.cmd` 를 적었다 | `S3` |
| 경로 · 이름만 맞는 파일(스테이징 이름 · 랜섬웨어 이름 꼴 · 웜과 도구 이름 · 명령 출력 · 스테이징 기록 · 랜섬웨어 단계 표지 · 웹셸 이름 꼴 · 채굴기 폴더) | 결정(2026-12-16 카드 — 문서 기본값 · 2026-12-17 카드로 이름 셋을 같은 꼴로 더함): 경로 · 이름만 맞는 파일은 흔적이다. 다시 지은 파일 · 같은 이름의 정상 파일을 위협으로 세지 않는다(*이 룰이 보지 않는 것*) | `F1` · `F2` · `F3` · `F4` · `F5` · `F6` · `F7` · `F9` · `F10` · `F11` · `F12` |
| 출처에 없는 해시 | 해시가 출처의 SHA-256 과 다르다 | `H25` |
| `C:\ProgramData\netsvc` 백신 예외만 | 되살리는 지속성이 아니다 — 흔적(Huntress 는 채굴기 폴더로 적었다) | `H26` |
| `default.aspx` 의 정상 빌드 기록 · WinSxS 없이 `aspnet_webadmin` 만 담은 빌드 기록 | 정상 빌드 기록은 앱 안의 가상 경로와 해시만 담는다(랩에서 IIS 로 컴파일한 정상 빌드 기록 11개 — G9) — 로더 호출 · WinSxS 운반체 경로가 없으면 YARA 가 맞지 않는다. 본문을 담으려고 고르는 규칙(`x-default-build-record`)의 흔적으로만 선다 | `L4` · `L5` |
| `default.aspx` 밖의 페이지의 빌드 기록(로더 호출을 담아도) | 공개된 표본 둘과 Huntress 의 운반체가 모두 WinSxS 의 `default.aspx` 다. 엔진이 본문을 담으려면 경로로 고르는 규칙이 있어야 하고 그 규칙이 정상 빌드 기록마다 흔적이 되어, 그 이름으로 좁혔다(2026-12-17 결정 카드) — *이 룰이 보지 않는 것* | `L6` |

## 0.2.1 — 설명을 코어 1.40.0 에 맞춘다 (2026-12-28)

찾는 조건 · 규칙 · 판정은 0.2.0 그대로다 — `plugin.yaml` 에서 바뀐 것은 `version` 과 주석 두 줄뿐이고 `rules/` 는 0줄이다. 코어가
사용자 폴더를 보는 법이 바뀌어 낡은 설명을 고쳤다.

| 무엇 | 코어 1.39.2 까지(0.2.0 을 낸 때) | 지금 |
|---|---|---|
| Entra ID 계정(`S-1-12-1-`)의 시작 폴더 | 보지 않는다 | 본다(1.39.3) |
| 사람 계정이 64개를 넘는다 | 나머지를 보지 않고 0 | 나머지를 보지 않고, 찾은 것이 없으면 6(1.40.0) — 화면이 못 본 계정의 수를 적는다 |
| 모르는 종류의 Windows 계정이 있다 | 보지 않고 0 | 찾은 것이 없으면 6(1.40.0) |

폴더가 지워지고 목록에만 남은 계정과, 이미 보는 폴더를 가리키는 모르는 종류의 계정은 못 본 계정으로 세지 않는다(1.40.0).

IIS 앱 풀 가상 계정(S-1-5-82)의 프로필은 지금도 보지 않는다 — 아래 *이 룰이 보지 않는 것* 그대로다.

### 게이트 (0.2.1)

- `remedy plugin lint` — 오류 0 · 경고 0.
- 하네스 `testbed/harness/host/Invoke-NemesiisCompromiseVerify.ps1` — 랩 VM(Windows 10 22H2 · Defender 실시간 감시 켜짐) · 코어 1.40.0 개발 빌드로
  57/57(2026-12-28 10:55 ~ 10:57). 칸과 기대는 0.2.0 과 같다.
- G1(청정 코퍼스) — `cargo xtask g1` 이 판정 0 · 파괴 0(룰 31 · 스냅샷 30 · 짝 480).
- G9 — 0.2.0 그대로다. `rules/` 의 바이트가 0.2.0 과 같다.
- 룰 대조 — 주석을 뺀 `plugin.yaml` 이 0.2.0 과 `version` 한 줄만 다르다.

## 0.2.0 — 2차 (2026-12-17 · 위협의 3차)

긴급 경로의 차수다(악성코드 탐지 룰 · 건마다 승인 — 지원 이슈 #311 에 2026-12-17 09:49 접수 · 승인 jhpark844). 판정이 넓어져
마이너를 올렸다. 코어 1.35.0 그대로(`collect_extra` 의 `ref` · YARA 는 그 전부터 있다).

### 바뀐 것

| 근거 | 결과 | 출처(원문 대조 2026-12-17) |
|---|---|---|
| IIS 임시 컴파일 캐시(두 Framework 의 `v4.0.30319` · `v2.0.50727` 아래 `Temporary ASP.NET Files` · 하위 폴더까지)의 `default.aspx.<16진>.compiled` 가 빌드 기록의 뿌리 요소 `<preserve` 와 함께 `Reflection.Assembly.Load` 를 담거나, WinSxS 경로와 `aspnet_webadmin` 을 함께 담는다(`rules/nemesiis.yar` 의 `nemesiis_compiled_loader`) | 위협(2) — 컴파일해 둔 로더가 그 페이지의 요청마다 다시 실린다. 패치는 이 파일을 지우지 않는다 | ThreatDown 본문 — *"Inspect Temporary ASP.NET Files for anomalous .compiled files referencing WinSxS/…/default.aspx or Reflection.Assembly.Load"* · 운반체 문자열은 Huntress YARA(2026-12-09 · `NemesIIS_VB_CodeDOM_Breakout_CVE_2026_142748`)의 `/Windows/WinSxS/` · `\\Windows\\WinSxS\\` · `aspnet_webadmin` |
| `default.aspx` 의 빌드 기록 자체 | 흔적(0) — 위 YARA 가 볼 본문을 담으려고 고르는 규칙(`x-default-build-record`). 정상 사이트도 `default.aspx` 페이지 수만큼 흔적이 선다(랩의 정상 사이트 넷) | 엔진의 `collect_extra` `ref` 는 경로로 고른 규칙을 가리켜야 본문이 담긴다(YARA 로만 고른 규칙을 가리키면 순환이라 담기지 않는다 — `plugins/evilai-locust/plugin.yaml` 의 주석과 같은 사정) |
| Windows\Temp 의 `nemesis_url-main_<PID>.txt` · ProgramData 의 `DeviceHealth_marker_<16진 10자>.txt` · `FileEncryptor20.dll` | 흔적(0) — 이름만 맞음 | Huntress 블로그(12-15 판) IoC 표 — *"C:\Windows\Temp\nemesis_url-main_[PID].txt"* · *"C:\ProgramData\DeviceHealth_marker_[10 hex characters].txt"* · *"`FileEncryptor20.dll` \| .NET assembly"* |

- **판정 근거가 홀로 2 인 까닭** — 정상 빌드 기록은 앱 안의 가상 경로(`/default.aspx` · `/cb/default.aspx.cs` 등)와 해시만 담는다(랩에서
  IIS · ASP.NET 4.8 로 컴파일한 정상 빌드 기록 11개 — UTF-8 BOM 의 XML · 167 ~ 441바이트(App_Code 167 · 페이지 · 처리기 · 웹 서비스 287 ~ 441) · 뿌리
  `<preserve resultType="…" …>` — 페이지 · 컨트롤 3 여덟 · 처리기 · 웹 서비스 2 둘 · App_Code 6 하나). 코드
  호출이나 WinSxS 경로가 빌드 기록에 들 자리가 없다 — ThreatDown 은 이 수법이 웹셸 대신 컴파일해 둔 메모리 로더로 남고 패치가
  지우지 않는다고 적었다.
- **따옴표 꼴 · 줄 구분자는 조건에 넣지 않았다** — ThreatDown 의 그림 둘이 갈린다(빌드 기록은 굽은 따옴표 · 디컴파일한 DLL 은 곧은 따옴표와
  `\u2028`). 넣은 문자열에는 따옴표가 없다.
- **본문 상한** — 빌드 기록은 수백 바이트다(`ref` 의 상한은 8 MiB 고정 — `max_size` 칸이 없다). 이 자리의 DLL 도 해시해 위 SHA-256 과
  견준다(`*.dll` 은 1차부터 `file_names` 에 있다 — 큰 사이트에서는 검사 시간이 는다 · 미측정).
- **화면의 차례** — 메뉴의 찾은 것 목록은 증거 id 의 사전순이고 앞 10줄만 보인다(나머지는 '그 외 N건'). 정상 서버마다 여럿 서는 고르는
  규칙의 id 를 `x-` 로 열어 판정 규칙(마지막이 `worm-task`)보다 뒤에 세웠다 — 정상 빌드 기록이 10개 넘어도 위협 줄이 접히지 않고, 로더가
  맞은 파일의 줄(같은 경로의 줄은 앞의 것 하나로 합친다)도 `loader-compiled` 의 문구로 선다. 하네스 L7(정상 빌드 기록 열하나 + 로더 빌드
  기록)이 `scan.json` 의 증거 차례로 잰다. 판정 규칙의 증거를 먼저 세우는 길은 엔진의 몫이다(*다음 차수 후보*).
- **뺀 값(3차)** — 자리를 밝히지 않은 흔한 이름(Microsoft 의 `sh.aspx` — Office Web Apps 웹 루트에 쓰려다 만 웹셸 · `srv.exe`) · 정상 컴파일과
  같은 이름 꼴(`App_Web_*.dll` — Microsoft · NCSC 가 *"Legitimate ASP.NET compilation can also match"* · *"dit gedrag kan ook voorkomen bij
  legitieme ASP.NET-compilatie"* 로 밝혔다) · 사용자 파일 쪽 값(Huntress 의 `.sorry` 확장자 · 흔한 이름 `README.md`) · 공개 PoC 의 표지
  (Huntress YARA 의 `NEMESIIS-R` · `X-NemesIIS` — 실제 공격 산출물의 근거가 아니다) · 그림으로만 공개된 값(ThreatDown 의 DLL 전체 경로 ·
  클래스 이름 · VBC 임시 파일 · 랜섬웨어 MD5 · SHA-1 — 엔진은 MD5 · SHA-1 을 견주지 못한다) · 네트워크 지표(주소 · 헤더 `X-P`).
- **1차 기록 바로잡기** — 0.1.0 의 뺀 값 'ThreatDown 의 `hxxp` 꼴 주소' 는 ThreatDown 원문의 어느 판(12-15 · 12-16 웹 기록 보관 사본 · 2026-12-17
  지금)에도 `hxxp` 라는 글자가 없다 — 그 주소는 글에 끼운 제3자 게시물 인용 안에 `http://…[.]…` 꼴로만 있다(네트워크 지표라 이 룰이
  보지 않는 값이다). 0.1.0 *이 룰이 보지 않는 것* 의 컴파일 로더 출처 '(ThreatDown · NCSC)' 에서 `.compiled` 는 ThreatDown 만 밝혔다 —
  NCSC 는 `App_Web_*.dll` 이 생기는 행위와 두 Framework 의 자리를 밝혔다.

### 1차 출처를 다시 잼(2026-12-17 10:00 ~ 10:26 KST — 출처마다 작업자 하나 · 반박 검증자 하나)

| 출처 | 앞 차수(2026-12-16) 뒤에 바뀐 것 |
|---|---|
| Microsoft 보안 블로그 | 2026-12-16 21:30Z 갱신 — 헌팅 쿼리 하나('Find devices that are potentially exploitable')만 더했다. IOC 표 · 해시 · 예약 작업 · 탐지 이름은 그대로(웹 기록 보관 사본과 줄마다 견줌) |
| NCSC-NL 경보(네덜란드어 판 IoC 목록 · Hunting Guide) | 없다 — 표시 갱신은 그대로 15 dec 2026 17:30 · IoC 목록에 새 값이 없다 |
| ThreatDown | 없다 — 본문 바이트가 12-15 웹 기록 보관 사본부터 같다 |
| ESET Research · KISA · Huntress(블로그 · CSV · YARA · Sigma) | 없다 — 위 이름 셋 · 컴파일 로더 문자열은 앞 차수 전(12-09 ~ 12-15)부터 있던 값이다 |
| MSRC(두 CVE) | 없다 — 개정 2.1 · 2.2 그대로(`plugins/nemesiis-check/RELEASE.md`) |

### 이 룰이 보지 않는 것 — 0.1.0 에서 바뀐 것

- **컴파일 로더 가운데 보지 않는 꼴** — 컴파일된 로더 DLL(`App_Web_*.dll` — 안쪽 바이트 꼴은 그림으로만 공개됐다) · `default.aspx` 밖의
  페이지를 운반체로 쓴 빌드 기록(L6) · `compilation tempDirectory` 로 다른 자리에 둔 임시 컴파일 폴더 · 다시 컴파일되어 지워진 빌드
  기록 · 메모리에서만 도는 코드.
- **흔적도 서지 않는 꼴** — 위 *뺀 값(3차)* 의 이름 · 확장자와 0.1.0 의 목록.
- 그 밖은 0.1.0 의 *이 룰이 보지 않는 것* 그대로다(Temporary ASP.NET Files 줄은 이 절로 바뀌었다).

### 게이트

- `remedy plugin lint` — 오류 0 · 경고 0.
- 하네스 `testbed/harness/host/Invoke-NemesiisCompromiseVerify.ps1` — 랩 VM(Windows 10 22H2 · Defender 실시간 감시 켜짐) 개발 빌드로
  57/57(2026-12-17 11:33 · 34초 — 빌드 기록 칸 L1 ~ L7 · 이름 칸 F10 ~ F12 를 더하고, 독립 검토 뒤 증거 차례 칸 L7 을 더하고 R1 의
  바탕을 scan 이 남긴 수집본으로 바꾼 회차 · L7 은 증거 13개 가운데 `loader-compiled` 가 첫 자리. 첫 회차 10:50 은 56/56). 빌드 기록은 랩의 정상 빌드 기록과 같은 꼴의
  XML 에 virtualPath 만 바꾼 무해한 파일이다(로더 코드가 아니다 — Defender 가 건드리지 않았다). 판정식 변이 셋을 모두 칸이 잡았다 —
  판정식에서 `loader-compiled` 빼기(L1 · L2 · L3 이 0) · 고르는 경로를 아무 `.compiled` 로 넓히기(L6 이 2) · `collect_extra` 빼기(본문이
  없어 L1 ~ L5 가 6 — 이 꼴은 `remedy plugin lint` 도 오류로 막는다). 세 회차 모두 치우기 칸 C1 통과(변이는 56칸 판에서 쟀다 —
  고르는 규칙의 id 를 바꾸기 전).
- G9 — `cargo xtask yara --rules plugins/nemesiis-compromise-1-check/rules --rule nemesiis_compiled_loader --expect clean --max-bytes 67108864`
  (292초) — 대상 30,027개 · 맞음 0 · 못 훑음 616(모두 `C:\Windows\System32` — 64 MiB 넘는 드라이버 52 · 접근 거부 564: 이벤트 로그 476 ·
  wbem 66 · 그 밖 22). 코퍼스: 랩에 IIS · ASP.NET 4.8 을 깔고 정상 페이지 아홉(C# · VB 인라인 · 코드 비하인드 · 마스터 · 사용자 컨트롤 ·
  App_Code · 처리기 · 웹 서비스 · debug 앱 — VB 페이지 하나는 정상 용도로 `Shared Sub New` · `HttpContext.Current.Response` ·
  `Request.Headers(` · `Convert.FromBase64String` 을 쓴다)을 컴파일한 임시 컴파일 폴더와 웹 루트 54개(빌드 기록 11 · DLL 9 · 생성 소스 ·
  컴파일러 입력) · 정상 꼴의 빌드 기록 표본 둘 · 이 PC 의 WinSxS `aspnet_webadmin` 구성요소 120폴더 759개(운반체의 정상 원본) ·
  `C:\Windows\Microsoft.NET` 2,520개 · `C:\Windows\System32`(나머지 26,692개 — 대상 수에서 앞의 수를 뺀 값). 양성 표본 둘(하네스의 L1 · L2 와 같은 바이트) 2/2. 잰 `.yar` 의
  sha256 `37cbce01e6868933ce3708edf2619d3e5c0ebd2aac64948c6e467172b627e130`.

### 다음 차수 후보

| 무엇 | 까닭 | 필요한 것 |
|---|---|---|
| 컴파일된 로더 DLL(`App_Web_*.dll`) | 안쪽 바이트 꼴(클래스 이름 · 사용자 문자열)은 ThreatDown 의 그림으로만 공개됐다 | 글로 공개된 DLL 지표 · 정상 App_Web DLL 코퍼스(이번 G9 의 랩 DLL 9개가 시작점) |
| `default.aspx` 밖의 운반체 · 모든 빌드 기록 | 고르는 규칙이 정상 빌드 기록마다 흔적이 된다 | 흔적 없이 본문을 담는 길(엔진 · S5) |
| 화면의 찾은 것 차례 | 메뉴 목록이 증거 id 사전순이라 판정 규칙의 줄이 흔적 줄 뒤에 설 수 있다(이번에는 고르는 규칙의 id 로 피했다 · 1차의 흔적 규칙들도 판정 규칙보다 앞에 선다) | 판정식이 짚는 규칙의 증거를 먼저 세우는 길(엔진 · S5) |
| `compilation tempDirectory` 로 옮긴 임시 컴파일 폴더 | 자리가 서버마다 다르다 | `web.config` · `machine.config` 의 값을 따라가는 길(엔진) |
| 웜 바이너리(NemesIIS Autohunt) | 문자열이 ESET 의 그림으로만 공개됐다 | 글로 공개된 웜 지표 |
| 기본 밖 웹 루트 · 사이트 자리 | 출처가 기본 자리만 밝혔다 | IIS 설정(`applicationHost.config`)의 사이트 경로를 따라가는 길 |
| 악성 IIS 모듈 | 출처가 모듈 이름 · DLL 해시를 밝히지 않았다(2026-12-17 다시 봄 — 여섯 출처 모두 그대로) | 공개 출처의 모듈 지표 |
| 치료(지속성 지우기 · 파일 격리) | 탐지만(S3) · NCSC 는 Temporary ASP.NET Files · Windows\Temp 의 파일을 지우기 전에 보존하라고 적었다 | 치료 방식 결정 · 보존 길 · 랩의 재부팅 뒤 확인 |
| DeviceHealth 단계(예약 작업 · ProgramData 의 무작위 폴더) | 폴더 이름이 무작위라 ProgramData 전체를 걸어야 한다 · 표지 파일 이름은 이번에 흔적으로 더했다 | 걷기 비용 · 정상 기계 측정 |
| 흔적도 서지 않는 꼴(`KB<숫자>.tmp` · `<16진 8자>_svc.cmd` · EdgeComponentStaging · 비어 남은 netsvc 폴더) | 정상 파일 겹침 미측정 · 빈 폴더는 `dir` subject 로 받을 수 있다(코어 1.30.0) | 정상 기계의 `*.tmp` · 시작 폴더 측정 |
| IIS 앱 풀 가상 계정의 프로필 | `%ALLUSERPROFILES%` 가 사람 계정만 편다(S-1-5-21 · S-1-12-1) | 앱 풀 프로필을 펴는 토큰(엔진) 또는 `C:\Users` 아래 고정 자리 |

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
  는 사람 계정만 64개까지 편다(S-1-5-21 · 코어 1.39.3 부터 Entra ID 의 S-1-12-1 도) · 그래서 공격 코드가 도는 SYSTEM · NetworkService · LocalService 의 시작 폴더를 따로 적었다). Windows\Temp · System32 는 어느 기계에나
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
- **IIS 앱 풀 가상 계정(S-1-5-82)의 프로필 · 64개를 넘는 사람 계정의 프로필** — 그 시작 폴더 · `%TEMP%` 는 보지 않는다. 64개를 넘으면
  코어 1.40.0 부터 0 이 아니라 6 이다.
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
| IIS 앱 풀 가상 계정의 프로필 | `%ALLUSERPROFILES%` 가 사람 계정만 편다(S-1-5-21 · S-1-12-1) | 앱 풀 프로필을 펴는 토큰(엔진) 또는 `C:\Users` 아래 고정 자리 |
