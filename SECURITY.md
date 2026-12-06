# Security Policy

**English** · [한국어](#보안-취약점-신고)

remedy is a tool that deletes files and terminates processes. A vulnerability in it becomes an **arbitrary
destruction capability**, so the reporting path must be clearer than for other products.

## What to report

- Signature verification bypass — any path that loads an unsigned or tampered plugin
- Guard bypass — any path that makes a protected path or protected process a destruction target
- Integrity or confidentiality problems in the quarantine container
- Parser vulnerabilities — `plugin.yaml` · `plan.json` · `artifacts.json` · the quarantine container ·
  collected artifact sources (task XML, cron lines, etc.)
- Privilege escalation, arbitrary code execution
- Any path where an action not in the plan happens during the `apply` step

What official builds guarantee from 1.29.0 — a path that breaks any of these is also in scope.

- On every command-line and menu path, only rule folders whose signature is verified are used (an unsigned or modified
  folder exits with code 5)
- On Windows, system tools are invoked only by their full path in the system folder, and DLLs are loaded only from
  `System32`
- `apply` · `resume` re-check the plan against this machine's protected list and limits before acting, no matter who
  made the plan

## How to report

**Do not open a public issue.** For the items above, the reproduction steps are themselves the attack.

- Users inside your organization: send it directly to your security team
- External: `security@estsecurity.com`

Files that must not be attached to public issues (bug report · false-positive report · threat support request) — support
bundles · result files · samples · `artifacts.json` — go through the same path. **Include the issue number** so the
receiving side can match it.

If possible, send the following as well; it speeds up the response.

- The output of `remedy support-bundle`
- The `plugin.yaml` · `plan.json` used to reproduce
- The program version and the rules version (the two lines of `remedy --version`) and the build target

## Handling

We reply within 3 business days of receipt. Once confirmed, we respond in this order.

1. Issue a signed revocation list that blocks the affected versions — the receiving side imports it with
   `remedy revocation import --file <list>` (remedy does not fetch the list itself)
2. Ship a fixed build + raise `min_plugin_version`
3. Promote the regression-prevention condition to a release gate (a G item)

## Out of scope

- **Not detecting or removing kernel-mode rootkits** is not a vulnerability but a stated non-goal
  (`docs/design/설계-00-위협모델과-범위.md` §2)
- Losing a race against active malware is also a non-goal — bypassing it with safe mode or boot media is the designed
  response

---

## 보안 취약점 신고

[English](#security-policy) · **한국어**

remedy는 파일을 삭제하고 프로세스를 종료하는 도구다. 이 도구의 취약점은 곧
**임의 파괴 능력**이 되므로, 다른 제품보다 신고 경로가 명확해야 한다.

### 신고 대상

- 서명 검증 우회 — 미서명·변조 플러그인이 로드되는 경로
- 가드 우회 — 보호 경로·보호 프로세스가 파괴 대상이 되는 경로
- 격리 컨테이너의 무결성·기밀성 문제
- 파서 취약점 — `plugin.yaml` · `plan.json` · `artifacts.json` · 격리 컨테이너 ·
  수집한 아티팩트 원본(작업 XML, cron 라인 등)
- 권한 상승, 임의 코드 실행
- 계획에 없는 동작이 `apply` 단계에서 발생하는 경로

1.29.0 부터 배포본이 지키는 것 — 아래가 지켜지지 않는 경로도 위 신고 대상이다.

- 명령줄과 메뉴의 모든 길에서 서명이 확인된 룰 폴더만 쓴다(서명이 없거나 바뀐 폴더는 종료 5)
- Windows 의 시스템 도구는 시스템 폴더의 전체 경로로만 부르고, DLL 은 `System32` 에서만 싣는다
- `apply` · `resume` 은 계획을 누가 만들었든 수행 전에 이 기계의 보호 목록과 상한으로 다시 검사한다

### 신고 방법

**공개 이슈로 올리지 말 것.** 위 항목은 재현 방법이 곧 공격 수단이다.

- 조직 안에서 쓰는 사람: 보안 담당 조직에 직접 전달
- 외부: `security@estsecurity.com`

공개 이슈(버그 신고 · 오탐 신고 · 위협 지원 요청)에 붙이지 않는 파일 — 신고 묶음 · 결과 파일 · 검체 ·
`artifacts.json` — 도 같은 경로로 보낸다. 받는 쪽이 이슈와 맞출 수 있게 **이슈 번호를 적는다.**

가능하면 아래를 함께 보내 주면 대응이 빨라진다.

- `remedy support-bundle` 산출물
- 재현에 사용한 `plugin.yaml` · `plan.json`
- 프로그램 버전과 룰 버전 (`remedy --version` 의 두 줄) 과 빌드 타깃

### 처리

접수 후 영업일 기준 3일 안에 회신한다. 확인되면 다음 순서로 대응한다.

1. 서명한 폐기 목록을 내 영향 버전을 막는다 — 받는 쪽이 `remedy revocation import --file <목록>`
   으로 반입한다(remedy 는 목록을 받아 오지 않는다)
2. 수정본 배포 + `min_plugin_version` 상향
3. 재발 방지 조건을 출시 게이트(G 항목)로 승격

### 범위 밖

- **커널 모드 루트킷을 탐지·제거하지 못하는 것**은 취약점이 아니라 명시된
  비목표다 (`docs/design/설계-00-위협모델과-범위.md` §2)
- 활성 악성코드와의 경쟁에서 지는 것 역시 비목표다 — 안전 모드·부팅 미디어로
  회피하는 것이 설계된 대응이다
