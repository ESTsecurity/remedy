---
section: rules
rules: [nemesiis-compromise-1-check]
---
* **NemesIIS 침해 흔적 점검 항목 추가 — IIS · ASP.NET 서버(탐지만)** (Windows)\
  NemesIIS(CVE-2026-142748 · CVE-2026-105519)를 악용한 침입이 남기는 확산 웜 · 공격의 예약 작업과 시작 폴더 스크립트, 공격에 쓰인 것으로 공개된 파일(웹셸 · 로더 · 웜 · 채굴기 · 랜섬웨어 등 — 공개된 해시와 같은 파일)을 찾습니다. 아무것도 바꾸지 않습니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 찾으면 서버를 끄지 말고 네트워크에서 떼어 낸 뒤 담당자에게 알리고, IIS 로그를 보존한 다음 machineKey 와 서버의 비밀번호 · 클라우드 키를 바꾸십시오.
* 공격이 쓰던 자리 · 이름과 같기만 한 파일은 흔적으로 적고 위협으로 세지 않습니다. *위협 없음* 이어도 패치 전에 외부에서 닿던 서버는 침해 여부를 따로 점검하십시오.
* 패치 적용 여부는 NemesIIS 점검 항목이 봅니다 — 패치는 이미 들어온 침입을 지우지 않습니다.
* 고르는 화면의 *새로 추가된 항목* 에 보입니다. 꼭 할 일과 자세한 내용은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nemesiis-compromise 에 있습니다.

</details>
<!-- en -->
* **Added the NemesIIS compromise check - IIS and ASP.NET servers (detect only)** (Windows)\
  Finds what intrusions exploiting NemesIIS (CVE-2026-142748, CVE-2026-105519) leave behind: scheduled tasks and Startup-folder scripts of the spreading worm and the attacks, and files published as used in the attacks (web shell, loader, worm, miner, ransomware and others - files matching a published hash). It changes nothing.

<details><summary><b>Notes and details</b></summary>

* If found, keep the server on, cut it off the network and tell your contact, preserve the IIS logs, then change the machineKey, server passwords and cloud keys.
* Files that only match a place and name the attacks used are listed as traces and not counted as threats. Even with *No threat was found*, check separately for compromise a server that was reachable from outside before patching.
* Whether the patches are applied is checked by the NemesIIS check item - patching does not remove an intrusion that already happened.
* It appears under *Newly added* in the selection screen. What to do and the details are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nemesiis-compromise (in Korean).

</details>
