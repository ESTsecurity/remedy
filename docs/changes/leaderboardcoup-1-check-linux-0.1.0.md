---
section: rules
rules: [leaderboardcoup-1-check-linux]
---
* **LeaderboardCoup 점검 항목을 Linux 에 추가 — skills.sh 의 악성 스킬(탐지만)** (Linux)\
  AI 코딩 에이전트(Claude Code · Cursor · Codex 등)에서 skills.sh 의 스킬을 쓴 Linux 컴퓨터(WSL 포함)를 점검합니다. 사용자 폴더에 설치된 악성 스킬을 찾습니다. 아무것도 바꾸지 않습니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* Windows 드라이브를 연결하지 않은 Linux 에서는 악성 스킬이 실행돼도 실행 파일이 설치되지 않고, 파일이나 비밀번호를 훔치지 않습니다(JFrog). 다만 컴퓨터 이름 · 사용자 이름 같은 정보가 공격자에게 전송됐을 수 있습니다(JFrog · SafeDep).
* WSL 이거나 Windows 드라이브를 연결한 컴퓨터에서 찾으면 네트워크를 끊고, 그 Windows 에서도 remedy 로 *LeaderboardCoup 점검* 을 실행하십시오. Windows 용 파일(`remedy-windows-x64.zip`)이 없으면 다른 기기에서 받아 USB 메모리로 옮기십시오. 그 Windows 드라이브에 악성코드가 놓였을 수 있습니다(SafeDep). 스킬이 실행됐으면 Windows 에서 찾지 못해도 아래 안내의 *꼭 할 일* 을 하십시오.
* 회사 컴퓨터이면 지우기 전에 담당자에게 알리십시오. 화면에 나오는 것은 스킬 안의 파일이므로, 그 파일만 지우지 말고 악성 스킬을 폴더째 모든 에이전트의 스킬 폴더에서 지우십시오.
* 작업 폴더(프로젝트) 안에 설치한 스킬은 보지 않습니다. 스킬 설치 도구는 따로 고르지 않으면 작업 폴더에 설치하므로, *위협 없음* 이어도 작업 폴더의 `.agents/skills` · `.claude/skills` 를 직접 확인하십시오. 확인하는 명령은 아래 안내에 있습니다.
* `/home` 바로 아래의 사용자 폴더와 `/root` 를 봅니다. `/home/<도메인>/<사용자>` 처럼 한 단계 더 안쪽에 둔 폴더와, 다른 자리로 이은 링크인 사용자 폴더, 다른 자리에 둔 사용자 폴더는 보지 않습니다.
* 공격자의 사이트 · 저장소에서 스킬을 설치한 기록만 남은 컴퓨터는 흔적으로 적고 위협으로 세지 않습니다.
* 이 위협을 분석한 SafeDep 은 확인된 피해자가 없으며, skills.sh 에 표시된 설치 수는 감염됐다는 근거가 아니라고 밝혔습니다.
* 고르는 화면의 *새로 추가된 항목* 에 보입니다. 꼭 할 일과 자세한 내용은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#leaderboardcoup 에 있습니다.

</details>
<!-- en -->
* **Added the LeaderboardCoup check for Linux - malicious skills.sh skills (detect only)** (Linux)\
  Checks Linux computers (including WSL) where an AI coding agent (Claude Code, Cursor, Codex and others) used skills from skills.sh. It finds malicious skills installed in user folders. It changes nothing.

<details><summary><b>Notes and details</b></summary>

* On Linux without a Windows drive mounted, a malicious skill installs no executable and steals no files or passwords even when it runs (JFrog). Details such as the host name and user name may still have been sent to the attacker (JFrog, SafeDep).
* If one is found on WSL or on a computer with a Windows drive mounted, disconnect it from the network and run the *LeaderboardCoup check* with remedy on that Windows as well. If you do not have the Windows file (`remedy-windows-x64.zip`), download it on another device and copy it over with a USB drive. Malware may have been placed on that Windows drive (SafeDep). If the skill has run, follow the steps in the guide below even if nothing is found on Windows.
* On a company computer, tell your contact before deleting anything. The screen shows a file inside the skill, so do not delete just that file; delete the whole folder of the malicious skill from the skill folder of every agent.
* Skills installed inside a project folder are not checked. The skills installer uses the project folder unless you choose otherwise, so even with *No threat was found*, check `.agents/skills` and `.claude/skills` in your project folders yourself. The guide below has the command.
* It looks at the user folders directly under `/home` and at `/root`. User folders one level deeper (such as `/home/<domain>/<user>`), user folders that are links to another place, and user folders kept elsewhere are not checked.
* A computer that only has a record of installing a skill from an attacker site or repository is listed as a trace and not counted as a threat.
* SafeDep, which analyzed this threat, has not confirmed any victims and says the install counts shown on skills.sh are not evidence of infection.
* It appears under *Recently added* in the selection screen. What to do and the details are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#leaderboardcoup (in Korean).

</details>
