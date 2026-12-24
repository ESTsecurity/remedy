---
section: rules
rules: [leaderboardcoup-3-clean-windows]
---
* **LeaderboardCoup 악성코드 · 악성 스킬 제거 항목 추가** (Windows)\
  사용자 폴더에 설치된 정보 탈취 악성코드와, 악성 스킬이 담아 온 악성 파일, 백도어가 남긴 레지스트리 값을 지웁니다(복원할 수 있습니다). 실행 중인 파일은 PC 를 다시 시작할 때 지웁니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* PC 를 네트워크에서 끊고, 회사 PC 이면 치료하기 전에 담당자에게 알리십시오.
* **치료하기 전에** *LeaderboardCoup 점검* 으로 검사해, 악성 스킬의 경로와 *이미 실행된 악성 스킬* 이 있는지를 적어 두십시오. 치료한 뒤에는 화면에 나오지 않습니다.
* 스킬의 악성 파일만 지우고 설명서 등 나머지 파일은 남깁니다. 남은 설명서를 에이전트가 다시 따를 수 있으므로, 적어 둔 악성 스킬은 *위협 없음* 이 나와도 폴더째 모든 에이전트의 스킬 폴더와 작업 폴더에서 지우십시오.
* 치료하기 전에 작업을 저장하고, 치료가 끝나면 '다시 시작' 한 뒤 한 번 더 검사하십시오.
* 이미 빠져나간 정보는 되돌릴 수 없습니다. 다른 기기에서 비밀번호를 바꾸고 모든 세션을 로그아웃하고, 암호화폐는 새 지갑으로 옮기고, API 키 · 토큰 · SSH 키를 교체하십시오. 악성 파일이나 이미 실행된 악성 스킬이 나왔거나 스킬이 실행됐는지 확인하지 못했으면 Windows 를 재설치하십시오. 재설치를 마칠 때까지 이 PC 를 네트워크에 다시 연결하지 말고, 바꾼 비밀번호로 이 PC 에서 로그인하지 마십시오.
* 복원하면 그 치료에서 지운 것이 모두 돌아옵니다(악성 파일도 함께입니다). 지운 것이 전부 정상일 때만, PC 를 다시 시작한 뒤 복원하십시오. 복원은 Windows 를 재설치하기 전에만 할 수 있습니다.
* 작업 폴더(프로젝트) 안에 설치한 스킬과 로그온하지 않은 사용자의 레지스트리 값은 지우지 않습니다.
* 꼭 할 일과 자세한 내용은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#leaderboardcoup 에 있습니다.

</details>
<!-- en -->
* **Added LeaderboardCoup infostealer and malicious skill removal** (Windows)\
  Removes the infostealer installed in user folders, the malicious files shipped with malicious skills, and the registry value the backdoor leaves (can be restored). A file that is running is deleted when the PC restarts.

<details><summary><b>Notes and details</b></summary>

* Disconnect the PC from the network. On a company PC, tell your contact before treating.
* **Before treating**, run the *LeaderboardCoup check* and write down the paths of the malicious skills and whether a malicious skill *has already run*. After treating, the screen no longer shows them.
* Only the malicious files of a skill are removed; its description and other files stay. An agent may follow that description again, so delete the whole folder of each malicious skill you wrote down from the skill folders of every agent and from your project folders, even if no threat is found.
* Save your work before treating, then restart the PC and scan once more.
* Information that has already leaked cannot be taken back. On another device, change passwords, sign out of all sessions, move crypto to a new wallet, and replace API keys, tokens and SSH keys. If malware files or a malicious skill that has already run were found, or you cannot tell whether a skill has run, reinstall Windows. Until Windows is reinstalled, do not reconnect this PC to the network and do not sign in on it with the new passwords.
* Restoring brings back everything that treatment removed, malicious files included. Restore only if all of it was normal, and only after restarting the PC. Restoring is possible only before Windows is reinstalled.
* Skills installed inside a project folder, and registry values of users who are not signed in, are not removed.
* What to do and the details are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#leaderboardcoup (in Korean).

</details>
