---
section: rules
rules: [catdv-check-linux, catdv-check-windows]
---
* **CatDV Server 점검 항목 추가 — 12월 긴급 보안 업데이트(CVE-2026-156441 · CVE-2026-156442)** (Windows · Linux)\
  설치된 Quantum CatDV Server(옛 이름 Square Box CatDV)가 고친 버전 10.8.1 이상인지 봅니다. 10.8.1 미만이면 *취약* 입니다. 아무것도 바꾸지 않습니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* *취약* 이면 CatDV Server 를 끄고, 데이터베이스와 설치 폴더를 백업한 뒤 10.8.1 이상을 설치하고 다시 시작하십시오. 바로 올릴 수 없으면 올릴 때까지 꺼 두십시오 — 제조사가 안내한 임시 조치입니다.
* 버전을 읽지 못했거나, 버전을 알 수 없는 다른 폴더의 CatDV Server 가 돌고 있으면 *확인 필요* 입니다. Windows 에서 폴더를 바꿔 설치한 서버는 프로그램 목록(제거 정보)의 버전으로 판정합니다. 올리기 전에 만들어 둔 설치 폴더의 복사본은 *취약* 으로 세지 않습니다.
* 컨테이너 안의 CatDV Server 와 macOS 는 보지 못합니다. 침해 흔적도 보지 않습니다 — 모르는 관리자 계정과 실행 파일이 있는지, 서버 로그에 이상이 없는지 따로 확인하십시오.
* 고르는 화면의 *새로 추가된 항목* 에 보입니다. 꼭 할 일과 자세한 내용은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#catdv 에 있습니다.

</details>
<!-- en -->
* **Added the CatDV Server check - December emergency security update (CVE-2026-156441, CVE-2026-156442)** (Windows, Linux)\
  Checks whether the installed Quantum CatDV Server (formerly Square Box CatDV) is the fixed version 10.8.1 or later. Below 10.8.1 it shows as *vulnerable*. It changes nothing.

<details><summary><b>Notes and details</b></summary>

* If it is *vulnerable*, stop CatDV Server, back up the database and the installation folder, install 10.8.1 or later and start it again. If you cannot upgrade right away, keep it off until you do - this is the workaround the vendor gives.
* It shows as *Review needed* if the version cannot be read, or if a CatDV Server whose version is not known is running from another folder. On Windows, a server installed in a different folder is judged by the version in the list of programs (uninstall entry). A copy of the installation folder made before an upgrade is not counted as *vulnerable*.
* CatDV Server inside containers and on macOS is not checked. Signs of compromise are not checked either - look separately for unknown administrator accounts and programs, and for anything unusual in the server log.
* It appears under *Newly added* in the selection screen. What to do and the details are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#catdv (in Korean).

</details>
