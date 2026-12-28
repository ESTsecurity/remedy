# catdv-check-linux — 릴리스 기록

**버전 0.1.0** · 대상: Quantum CatDV Server(옛 이름 Square Box CatDV)의 결함 둘(CVE-2026-156441 · CVE-2026-156442) — 리눅스 ·
**점검**(바꾸지 않는다)

## 0 을 내는 갈래

| 갈래 | 근거 | 하네스 칸 |
|---|---|---|
| `/usr/local/catdvServer` 의 버전이 10.8.1 이상(10.8.1 의 패치 빌드 포함) | Quantum 공지 *Permanent Remediation Fix 10.8.1* · CVE 기록 둘의 *before 10.8.1*(그 밖은 `unaffected`) | `v08-10.8.1` · `v09-10.8.1p5` · `v10-10.8.2` · `v11-10.8.10` · `v12-10.10.0` · `v13-11.0.0` · `l02-link-fixed` · `p01-service-default-fixed` · `p02-running-default-fixed` · `r02-real-10.8.1` · `r03-real-upgrade` |
| CatDV Server 가 없다 | 공지의 영향 제품이 없다 | `n01-no-catdv` |
| 서버 본체(`lib/server.jar`) 없이 남은 폴더 | 실행 스크립트 `launchServer` 가 띄우는 것이 `lib/server.jar` 다(10.8.0 · 10.8.1 의 묶음 실측) — 그 파일이 없으면 돌 서버가 없다 | `c04-leftover-folder` |
| 돌지 않는 설치 폴더의 복사본(옆 · 안쪽 · 다른 폴더) — 설치본이 없거나 고친 버전일 때 | 서버 매뉴얼 *"Before doing so, you should make a backup copy of the installation directory"* — 권장하는 백업이다. 제조사의 서비스와 제어 스크립트는 `/usr/local/catdvServer` 만 띄운다(`CATDV_DIR` 실측) | `c01-fixed-old-copy-beside` · `c02-fixed-old-copy-inside` · `c03-copies-only` |
| 이름만 같은 다른 제품의 `launchServer` · 서버 이름을 인자로 쓴 다른 프로그램 | 제조사 서버의 명령줄 실측 — `/bin/bash /usr/local/catdvServer/launchServer` 와 `/usr/bin/java -cp lib/server.jar:… squarebox.catdv.server.CatDVServer` | `p07-other-launchserver` · `p08-grep-name` |

## 0.1.0 — 1차 (2026-12-28)

긴급 경로의 1차다(공개 공지에 근거한 취약점 점검 — 모아 낸다). 요청 받은 시각 2026-12-28 15:41 KST. `added: "2026-12-28"`.
Windows 룰 `catdv-check-windows` 와 같은 출시로 낸다. 코어 1.35.0(`must_do`)이 필요하다 — 이 출시가 싣는 엔진은 1.40.0 이다.

### 판정

| 무엇 | 결과 |
|---|---|
| `/usr/local/catdvServer` 에 서버 본체가 있고 `Release Notes.html` 의 첫 버전이 10.8.1 미만 | 취약(2) |
| 서버 본체는 있는데 `Release Notes.html` 이 없거나 첫 버전 줄을 읽지 못했다 | 확인 필요(6) |
| 위에서 취약이 아닌데 `/usr/local/catdvServer` 밖의 `catdvserver-ctrl.sh` · `launchServer` 가 서비스로 등록됐거나 돈다 | 확인 필요(6) — 그 버전은 보지 않았다 |
| 서버(`squarebox.catdv.server.CatDVServer`)가 도는데 `/usr/local/catdvServer` 에 서버 본체가 없다 | 확인 필요(6) — 다른 폴더나 컨테이너 안의 서버다 |
| 10.8.1 이상 · CatDV Server 없음 | 0 |

- **버전은 `Release Notes.html` 의 첫 버전 줄** — 제조사의 리눅스판은 패키지가 아니라 묶음 파일이라 배포판의 패키지 목록에 없다.
  설치 스크립트가 묶음의 `catdvServer` 폴더를 `/usr/local` 에 그대로 복사하고, 그 안의 `Release Notes.html` 이 *Version History*
  제목 바로 아래 첫 줄에 그 설치본의 버전을 적는다. `lib/server.jar` 의 목록(MANIFEST)에는 버전이 없다.
- **패치 빌드는 앞 세 칸으로** — 10.8.0p9 · 10.8.1p5 묶음의 그 줄은 패치 표지 없이 `10.8.0` · `10.8.1` 이다. 표지가 적혀도
  앞 세 칸으로 가른다(고친 버전이 10.8.1 이므로 결과가 같다).
- **베타 같은 모르는 꼴(`10.8.1b2`)은 6** — 고쳤는지 말할 근거가 없다.
- **YARA 로 읽는다** — `.html` 은 엔진의 설정 수집 대상이 아니다. 버전 대소 비교를 옮긴 정규식은 생성기로 짓고, 실제 버전과 경계
  값 715가지로 스스로 검사했다(어긋남 0). Windows 룰과 같은 바이트다.

### 고친 버전 (1차 출처 — 2026-12-28 15:46 KST 에 열어 잼)

| 출처 | 적힌 것 |
|---|---|
| [Quantum 보안 공지](https://www.quantum.com/en/service-support/security-bulletins/december-2026-zero-day-catdv-vulnerability) | 영향 버전 *All* · *Permanent Remediation Fix* 10.8.1(2026-12-07) · 임시 조치 *"Temporarily take the CatDV Server offline until CatDV Server 10.8.1 can be installed."* · 상태 Interim |
| [CVE-2026-156441](https://www.cve.org/CVERecord?id=CVE-2026-156441) · [CVE-2026-156442](https://www.cve.org/CVERecord?id=CVE-2026-156442) | 영향 0 ~ 10.8.1 미만 · 그 밖은 `unaffected` |
| [릴리스 노트](https://www.squarebox.com/download/ServerReleaseNotes.html) | 10.8.1(2026-12-04) *"Mandatory critical security fix release. All users should upgrade to this version ASAP."* |
| CISA KEV | 두 CVE 모두 2026-12-23 등재 |

### 제조사 묶음으로 잰 것 (2026-12-28)

| 버전 | `Release Notes.html` 의 첫 버전 줄 | 어떻게 쟀나 |
|---|---|---|
| 10.8.1 | `<dt> 10.8.1 (4th Dec 2026)</dt>` | 제조사 설치 스크립트로 깔고 서버까지 띄움(컨테이너) |
| 10.8.0 | `<dt> 10.8.0 (18th Aug 2026)</dt>` | 〃 |
| 10.8.1p5 · 10.8.0p9 | 10.8.1 · 10.8.0(패치 표지 없음) | 묶음의 그 파일 |
| 10.7.9 · 10.6.0 · 9.3.3 | 자기 버전 · 같은 꼴 | 〃 |
| 7.4.3 | `<dt>` 다음 줄에 `7.4.3 (1st April 2019)` | 〃 |

- 서비스 유닛은 `ExecStart=/usr/local/catdvServer/catdvserver-ctrl.sh start` 다. 서버는 설치 폴더로 옮겨 간 뒤 상대 경로로
  뜨므로(`java -cp lib/server.jar:…`) 명령줄에 설치 폴더가 없다 — 그래서 자리 밖은 `launchServer` 와 서비스의 경로로 보고, 서버
  프로세스는 도는지만 본다.
- 10.8.0 위에 10.8.1 의 설치 스크립트를 돌리면 `Release Notes.html` 도 새것이 된다. 스크립트는 도는 서버를 다시 시작하지
  않는다 — 그래서 찾은 줄에 다시 시작을 적었다.

### 게이트

- `remedy plugin lint` — 오류 0 · 경고 0.
- G1(청정 코퍼스) — 판정 0 · 파괴 동작 0(코퍼스에 CatDV Server 가 없어 이 룰의 뿌리 규칙은 시험하지 못한다).
- G9(YARA 둘 — `catdv_version_readable` · `catdv_version_affected`) — 제조사 10.8.0 · 10.8.1 묶음(파일 109개씩)에서 맞은 파일은
  `Release Notes.html` 뿐이다(`affected` 는 10.8.0 의 그 파일만). 정상 배포판 둘(Debian 12 · Ubuntu 22.04)의 파일 12,726개와 Windows
  System32 의 파일 26,650개에서 맞음 0. 못 훑음은 배포판 1,645개(링크 수와 같다) · System32 616개(권한 없음 557 · 64 MiB 상한
  초과 52 · 다른 프로그램이 쓰는 중 7)다.
- 하네스 `testbed/harness/linux/catdv-verify.sh` — 코어 1.40.0 개발 빌드로 48/48(제조사 묶음의 설치 스크립트로 깐 세 칸 포함 — 10.8.0 2 ·
  10.8.1 0 · 10.8.0 위에 10.8.1 0). 묶음을 주지 않으면 45칸이다.
- 변이 — 룰을 한 자리씩 망가뜨린 사본 22개를 하네스가 모두 잡았다(버전 경계 · 첫 줄만 보기 · 복사본 자리 · 서비스와 프로세스 조건 · 까닭
  넷).
- 독립 검토(1차 출처 · 판정식 전수 계산 · 하네스 · 공개 글 — 관점 넷 · 지적마다 다시 확인) — 판정식을 바꿀 지적은 없었고, 글과 하네스를
  고쳤다: Windows 에서 폴더를 바꿔 설치한 서버의 답을 안내가 거꾸로 적음 · 올리기 전 백업이 할 일에 없음 · 판정 표의 줄 둘 · 두 룰의
  *보지 않는 것*(Windows 에서 바꾼 폴더를 옛 복사본으로 되돌리면 0 인 한계 포함) · 칸 수가 모자라도 rc 묶음이 통과로 읽는 하네스의 끝줄 · 칸 일곱을 더함.

### 이 룰이 보지 않는 것

- 컨테이너 안의 파일 · macOS 의 CatDV Server. 호스트의 프로세스 목록에 보이는 컨테이너 안의 서버는 6 으로 알린다(호스트에 설치본이
  있으면 알리지 않는다).
- 따로 설치한 Tomcat 에 올린 CatDV 웹 파일(`catdv.war`)의 버전.
- `lib/server.jar` 만 손으로 바꾼 설치본 — 매뉴얼은 파일을 바꿔 올리는 길도 적는다(*"replacing the files in the server
  installation directory, especially lib/server.jar but possibly others"*). `Release Notes.html` 이 옛 버전 그대로면 2 로 답한다.
- 올린 뒤 다시 시작했는지 · 침해 흔적(만들어진 관리자 계정 · 쓰인 파일).
- `/usr/local/catdvServer` 가 아닌 폴더에 있고 돌지도 않고 서비스도 아닌 설치본.
- 셸로 감싼 유닛(`ExecStart=/bin/bash <폴더>/launchServer`)이나 init.d 스크립트로 등록한 다른 폴더의 서버 — 엔진은 `ExecStart` 의 첫
  낱말만 서비스의 경로로 본다. 돌고 있을 때만 알린다. 제조사의 유닛은 `catdvserver-ctrl.sh` 를 바로 적는다.

### 다음 차수 후보

| 후보 | 왜 이번에 안 했나 |
|---|---|
| 침해 흔적 점검 | 제조사가 지표(파일 · 주소)를 공개하지 않았다 — 나오면 정한다 |
| 다른 폴더에 설치한 서버의 버전 | 서비스 경로에서 설치 폴더를 얻어 그 파일을 읽는 길이 엔진에 없다 |
