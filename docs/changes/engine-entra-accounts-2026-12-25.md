---
section: 프로그램
---
* **Microsoft Entra ID 계정의 사용자 폴더와 시작 프로그램도 검사 · 치료함 — 이 계정으로 로그인하는 PC 는 다시 검사 권장** (Windows)\
  Microsoft Entra ID(옛 Azure AD) 계정으로 Windows 에 로그인하는 PC 에서, 그 계정의 사용자 폴더와 시작 프로그램 레지스트리 항목(Run · RunOnce)도 로컬 계정 · 회사 도메인 계정과 똑같이 봅니다. 1.39.2 까지는 그 계정의 사용자 폴더를 검사하지 않은 채 *위협 없음* · *취약한 곳을 찾지 못했습니다* · *치료 완료* 로 끝날 수 있었습니다. 이 계정을 쓰는 PC 는 전에 그런 결과가 나왔더라도 이 버전으로 다시 검사하십시오.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 사용자 폴더를 보는 Windows 룰에 모두 해당합니다 — LeaderboardCoup · EvilAI(Locust) · NemesIIS 침해 흔적 · Java4Shell · nginx2root · Node2Shell. 룰은 그대로이고 프로그램만 바뀌었습니다.
* 시작 프로그램 항목은 EvilAI(Locust) 제거가 봅니다. 다른 사용자의 항목은 전과 같이 그 사용자가 로그온해 있을 때만 봅니다.
* 이 계정인지는 그 PC 를 쓰는 사람의 계정으로 로그인한 채 명령 프롬프트(관리자 권한 없이)에서 `whoami /user` 를 실행해 보실 수 있습니다. SID 가 `S-1-12-1-` 로 시작하면 해당합니다. `S-1-5-21-` 로 시작하는 로컬 계정과 회사 도메인 계정은 전부터 검사했습니다.
* 사용자 폴더는 전과 같이 PC 한 대에서 64개까지 봅니다. 64개가 넘으면 로컬 계정과 회사 도메인 계정의 폴더부터 봅니다.

</details>
<!-- en -->
* **User folders and startup entries of Microsoft Entra ID accounts are now scanned and treated — rescan any PC that signs in with one of these accounts** (Windows)\
  On PCs that sign in to Windows with a Microsoft Entra ID (formerly Azure AD) account, the user folder and the startup registry entries (Run and RunOnce) of that account are now covered in the same way as those of local and company domain accounts. Up to 1.39.2, a run could end with *No threat was found*, *No vulnerability was found* or a completed treatment, without having looked at the user folder of such an account. If a PC uses one of these accounts, scan it again with this version even if it had one of those results before.

<details><summary><b>Notes and details</b></summary>

* This applies to every Windows rule that looks at user folders: LeaderboardCoup, EvilAI (Locust), NemesIIS compromise check, Java4Shell, nginx2root and Node2Shell. The rules are unchanged; only the program changed.
* Startup entries are used by EvilAI (Locust) Removal. As before, entries of other users are covered only while those users are signed in.
* To see whether an account is one of these, sign in as the person who uses the PC and run `whoami /user` in a normal (not elevated) command prompt. It is one if the SID starts with `S-1-12-1-`. Local and company domain accounts, whose SID starts with `S-1-5-21-`, were already covered.
* As before, up to 64 user folders are scanned on one PC. If there are more than 64, the folders of local and company domain accounts come first.

</details>
