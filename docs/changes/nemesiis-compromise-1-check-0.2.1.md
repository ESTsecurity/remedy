---
section: rules
rules: [nemesiis-compromise-1-check]
---
* **NemesIIS 침해 흔적 점검의 설명을 지금 프로그램에 맞춤 — 검사 결과는 그대로** (Windows)\
  룰 파일에 적어 둔 설명이 예전 프로그램의 동작을 적고 있어 고쳤습니다. 찾는 조건과 판정은 바뀌지 않았으므로 프로그램 1.40.0 으로 이미 점검한 서버는 다시 점검하지 않으셔도 됩니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 이 점검은 프로그램 1.39.3 부터 Microsoft Entra ID 계정의 시작 폴더도 봅니다. 사용자 폴더가 64개를 넘어 다 보지 못한 서버는 프로그램 1.40.0 부터 *위협 없음* 대신 *확인 필요* 로 알립니다. 1.39.2 이하로 점검한 서버에 Microsoft Entra ID 계정이 있거나 1.39.3 이하로 점검한 서버에 사용자 폴더가 64개를 넘게 있으면, *위협 없음* 이 나왔더라도 프로그램 1.40.0 이상으로 다시 점검하십시오.
* 업데이트가 적용됐는지 보는 *NemesIIS 점검* 이 취약한 곳을 찾지 못한 IIS 서버는 2026-12-08 Windows 누적 업데이트가 고친 다른 IIS 결함(CVE-2026-128008 · CVE-2026-128142 등)도 고쳐진 상태입니다. 자세한 내용은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nemesiis 에 있습니다.

</details>
<!-- en -->
* **Updated the description of the NemesIIS compromise check to match the current program - scan results are unchanged** (Windows)\
  The description in the rule file still explained how earlier versions of the program worked. What the check looks for and how it decides have not changed, so servers already checked with program 1.40.0 do not need to be checked again.

<details><summary><b>Notes and details</b></summary>

* Since program 1.39.3 this check also covers the Startup folders of Microsoft Entra ID accounts. Since program 1.40.0, a server with more than 64 user folders, where not all of them can be checked, is reported as *Review needed* instead of *No threat was found*. If a server with Microsoft Entra ID accounts was checked with program 1.39.2 or earlier, or a server with more than 64 user folders was checked with 1.39.3 or earlier, check it again with program 1.40.0 or later, even if no threat was found.
* If *NemesIIS check*, which looks for the missing updates, finds no vulnerability on an IIS server, the other IIS flaws fixed by the 2026-12-08 Windows cumulative update (such as CVE-2026-128008 and CVE-2026-128142) are fixed as well. Details: https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nemesiis (in Korean).

</details>
