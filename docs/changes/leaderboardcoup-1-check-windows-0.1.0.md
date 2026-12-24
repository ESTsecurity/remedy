---
section: rules
rules: [leaderboardcoup-1-check-windows]
---
* **LeaderboardCoup 점검 항목 추가 — skills.sh 의 악성 스킬과 정보 탈취 악성코드 · 백도어(탐지만)** (Windows)\
  AI 코딩 에이전트(Claude Code · Cursor · Codex 등)에서 skills.sh 의 스킬을 쓴 PC 를 점검합니다. 사용자 폴더에 설치된 악성 스킬과, 에이전트가 그 스킬을 실행했을 때 설치되는 정보 탈취 악성코드 · 백도어(예약 작업 · 백신 예외 등 포함)를 찾습니다. 아무것도 바꾸지 않습니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 찾으면 PC 를 네트워크에서 끊고, 다른 기기에서 비밀번호를 바꾸고 모든 세션을 로그아웃하십시오. 암호화폐는 다른 기기에서 만든 새 지갑으로 옮기고, API 키 · 토큰 · SSH 키를 교체합니다. 악성 파일이나 이미 실행된 악성 스킬이 나왔으면 Windows 를 재설치하십시오.
* 작업 폴더(프로젝트) 안에 설치한 스킬은 보지 않습니다. 스킬 설치 도구는 따로 고르지 않으면 작업 폴더에 설치하므로, *위협 없음* 이어도 작업 폴더의 `.agents\skills` · `.claude\skills` 를 직접 확인하십시오. 확인하는 방법은 아래 안내에 있습니다.
* 공격자의 사이트 · 저장소에서 스킬을 설치한 기록만 남은 PC 는 흔적으로 적고 위협으로 세지 않습니다.
* 이 위협을 분석한 SafeDep 은 확인된 피해자가 없으며, skills.sh 에 표시된 설치 수는 감염됐다는 근거가 아니라고 밝혔습니다.
* 고르는 화면의 *새로 추가된 항목* 에 보입니다. 꼭 할 일과 자세한 내용은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#leaderboardcoup 에 있습니다.

</details>
<!-- en -->
* **Added the LeaderboardCoup check - malicious skills.sh skills, infostealer and backdoor (detect only)** (Windows)\
  Checks PCs where an AI coding agent (Claude Code, Cursor, Codex and others) used skills from skills.sh. It finds malicious skills installed in user folders, and the infostealer and backdoor (including its scheduled tasks and antivirus exclusions) that are installed when an agent runs such a skill. It changes nothing.

<details><summary><b>Notes and details</b></summary>

* If found, disconnect the PC from the network, then change passwords and sign out of all sessions on another device. Move crypto to a new wallet created on another device, and replace API keys, tokens and SSH keys. If malware files or a malicious skill that has already run were found, reinstall Windows.
* Skills installed inside a project folder are not checked. The skills installer uses the project folder unless you choose otherwise, so even with *No threat was found*, check `.agents\skills` and `.claude\skills` in your project folders yourself. The guide below explains how.
* A PC that only has a record of installing a skill from an attacker site or repository is listed as a trace and not counted as a threat.
* SafeDep, which analyzed this threat, has not confirmed any victims and says the install counts shown on skills.sh are not evidence of infection.
* It appears under *Newly added* in the selection screen. What to do and the details are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#leaderboardcoup (in Korean).

</details>
