---
section: rules
rules: [leaderboardcoup-1-check-windows]
---
* **위협이 나오면 이 PC 의 API 키 · 토큰 · SSH 키가 저장되는 위치를 볼 수 있음 — 프로그램 1.40.0 이상에서 돌기** (Windows)\
  메뉴에서 검사해 위협이 나오면 다음 할 일 화면에 *저장되는 위치 보기* 줄이 생깁니다. 고르면 바꿀 키를 찾을 위치를 보여 드립니다. 찾는 것과 판정은 그대로입니다. 이 항목은 이제 프로그램 1.40.0 이상에서 돌고 내려받는 파일에 그 프로그램이 함께 들어 있습니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 파일이 있는지와 환경 변수의 이름만 봅니다. 키 파일은 열지 않으며, 지우거나 바꾸지도 않습니다. 키 값은 화면에도 결과 파일에도 남지 않습니다.
* 목록에 없는 것도, 이 PC 에서 쓰던 키는 모두 바꾸십시오. Windows 자격 증명 관리자에 저장된 로그인 · 작업 폴더의 `.env` · WSL 안의 키는 목록에 나오지 않습니다.
* 목록은 화면에만 나오고 파일로 남지 않습니다. 치료하고 나면 이 항목에서는 다시 볼 수 없으므로 나온 자리에서 바로 사진으로 찍어 두십시오. 목록이 창보다 길면 나누어 보여 드리므로 화면마다 찍어 두십시오.
* 위협이 나오지 않으면 이 줄도 나오지 않습니다. 명령줄로 실행할 때도 나오지 않습니다.
* 전에 받은 프로그램에 룰 폴더만 복사해 쓰시면 이 룰이 실행되지 않으므로, 프로그램과 룰을 함께 받으십시오.
* 보는 위치는 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#leaderboardcoup 의 *키가 저장되는 위치* 에, 바꾸는 차례는 *API 키 모두 바꾸기* 에 있습니다.

</details>
<!-- en -->
* **When a threat is found, you can see where API keys, tokens and SSH keys are stored on the PC — runs on program 1.40.0 or later** (Windows)\
  If a scan from the menu finds a threat, the next-steps screen has a *See where they are stored* line. Choose it to see where to look for the keys to replace. What it finds and how it decides are unchanged. This item now runs on program 1.40.0 or later, which is included in the download.

<details><summary><b>Notes and details</b></summary>

* It only looks at whether a file exists and at the names of environment variables. It does not open, delete or change key files. Key values are never shown or written to the results.
* Replace every key you used on this PC, even if it is not listed. Sign-ins kept in Windows Credential Manager, `.env` files in project folders and keys inside WSL are not listed.
* The list is only shown on the screen and is not saved to a file. After you treat the PC, you cannot see it from this item again, so take a photo of it right away. A long list is shown one page at a time, so take a photo of each page.
* The line does not appear if no threat is found, or when you run remedy from the command line.
* If you copy only the rule folders into an older program, this rule does not run. Download the program and the rules together.
* The places it looks at and the order to follow are in the guide at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#leaderboardcoup (in Korean).

</details>
