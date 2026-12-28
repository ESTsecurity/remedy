---
section: rules
rules: [leaderboardcoup-1-check-linux]
---
* **LeaderboardCoup 점검의 설명을 지금 프로그램에 맞춤 — 검사 결과는 그대로** (Linux)\
  룰 파일에 적어 둔 설명이 예전 프로그램의 동작을 적고 있어 고쳤습니다. 찾는 조건과 판정은 바뀌지 않았으므로 프로그램 1.40.0 으로 이미 점검한 컴퓨터는 다시 점검하지 않으셔도 됩니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 사용자 폴더가 `/root` 까지 더해 64개를 넘어 다 보지 못한 컴퓨터는 프로그램 1.40.0 부터 *위협 없음* 대신 *확인 필요* 로 알립니다. 이런 컴퓨터를 1.39.3 이하로 점검하셨으면 *위협 없음* 이 나왔더라도 프로그램 1.40.0 이상으로 다시 점검하십시오.

</details>
<!-- en -->
* **Updated the description of the LeaderboardCoup check to match the current program - scan results are unchanged** (Linux)\
  The description in the rule file still explained how earlier versions of the program worked. What the check looks for and how it decides have not changed, so computers already checked with program 1.40.0 do not need to be checked again.

<details><summary><b>Notes and details</b></summary>

* Since program 1.40.0, a computer with more than 64 user folders (counting `/root`), where not all of them can be checked, is reported as *Review needed* instead of *No threat was found*. If such a computer was checked with program 1.39.3 or earlier, check it again with program 1.40.0 or later, even if no threat was found.

</details>
