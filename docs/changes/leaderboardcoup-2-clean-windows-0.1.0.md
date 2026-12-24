---
section: rules
rules: [leaderboardcoup-2-clean-windows]
---
* **LeaderboardCoup 백도어 제거 항목 추가 — 예약 작업 · 파일 · 백신 예외** (Windows)\
  skills.sh 의 악성 스킬이 설치하는 백도어의 예약 작업과 파일을 지우고, 백도어가 넣은 백신 예외를 되돌립니다(복원할 수 있습니다). 실행 중인 백도어는 강제로 끝내지 않고, 파일을 PC 를 다시 시작할 때 지웁니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* PC 를 네트워크에서 끊고, 회사 PC 이면 치료하기 전에 담당자에게 알리십시오.
* 치료하기 전에 작업을 저장하고, 치료가 끝나면 **'종료' 가 아니라 '다시 시작'** 을 고르십시오. 다시 시작한 뒤 한 번 더 검사합니다. 다시 시작하기 전에 검사하면 *위협 발견* 이 그대로 나올 수 있습니다.
* 작업 관리자로 백도어를 끝내지 마십시오 — 강제로 끝내면 Windows 가 멈추는 기능이 준비되어 있습니다(JFrog).
* 이 치료는 Windows 를 재설치할 때까지의 조치입니다. 비밀번호 · 세션 · API 키 · 암호화폐 지갑을 다른 기기에서 바꾸고 Windows 를 재설치하십시오. 재설치를 마칠 때까지 이 PC 를 네트워크에 다시 연결하지 말고, 바꾼 비밀번호로 이 PC 에서 로그인하지 마십시오.
* 복원하면 그 치료에서 지운 것이 모두 돌아옵니다(백도어의 예약 작업과 백신 예외도 함께입니다). 지운 것이 전부 정상일 때만, PC 를 다시 시작한 뒤 복원하십시오. 일부만 정상이라고 판단되면 복원하지 말고 담당자에게 알리십시오. 복원은 Windows 를 재설치하기 전에만 할 수 있습니다.
* 정보 탈취 악성코드와 악성 스킬은 *LeaderboardCoup 악성코드 · 악성 스킬 제거* 항목이 지웁니다. 꼭 할 일과 자세한 내용은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#leaderboardcoup 에 있습니다.

</details>
<!-- en -->
* **Added LeaderboardCoup backdoor removal - scheduled tasks, file and antivirus exclusions** (Windows)\
  Removes the scheduled tasks and the file of the backdoor that malicious skills.sh skills install, and takes back the antivirus exclusions it added (can be restored). A running backdoor is not ended by force; its file is deleted when the PC restarts.

<details><summary><b>Notes and details</b></summary>

* Disconnect the PC from the network. On a company PC, tell your contact before treating.
* Save your work before treating, then choose **Restart, not Shut down**. Scan once more after the restart. A scan before the restart may still say that a threat was found.
* Do not end the backdoor in Task Manager - it has code prepared that makes Windows crash if it is ended by force (JFrog).
* This treatment is a stopgap until Windows is reinstalled. Change passwords, sessions, API keys and crypto wallets on another device, then reinstall Windows. Until Windows is reinstalled, do not reconnect this PC to the network and do not sign in on it with the new passwords.
* Restoring brings back everything that treatment removed, including the backdoor's scheduled tasks and antivirus exclusions. Restore only if all of it was normal, and only after restarting the PC. If only some of it was normal, do not restore; tell your contact. Restoring is possible only before Windows is reinstalled.
* The infostealer and the malicious skills are removed by *LeaderboardCoup Infostealer and Skill Removal*. What to do and the details are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#leaderboardcoup (in Korean).

</details>
