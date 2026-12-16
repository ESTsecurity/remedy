---
section: rules
rules: [nemesiis-check]
---
* **NemesIIS 점검 항목 추가 — IIS · ASP.NET 12월 보안 업데이트(CVE-2026-142748 · CVE-2026-105519)** (Windows)\
  IIS 가 있는 Windows 에서 2026-12-08 .NET Framework 보안 업데이트와 2026-12-10 IIS 긴급 업데이트가 적용됐는지 ASP.NET · IIS 파일의 버전으로 봅니다. 두 업데이트를 모두 설치하고 서버를 재부팅해야 적용됩니다. 아무것도 바꾸지 않습니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 설치하고 재부팅하지 않은 서버는 *취약* 으로 나옵니다 — IIS 를 다시 시작하거나 앱 풀을 재활용하는 것으로는 적용되지 않습니다. 파일은 고친 버전인데 Windows 가 재부팅을 기다리고 있으면 *확인 필요* 입니다.
* Windows Server 2012 · 2012 R2 는 고친 업데이트가 없어 *취약* 입니다. 재부팅 없는 핫패치로 IIS 업데이트를 받은 기계는 *취약* 으로 보일 수 있으므로 Windows 업데이트 기록에서 KB5143588 · KB5143587 을 확인하십시오.
* 침해 흔적은 보지 않습니다 — 패치 전에 외부에서 닿던 서버는 2026-12-08 부터의 흔적을 따로 점검하십시오.
* 고르는 화면의 *새로 추가된 항목* 에 보입니다. 꼭 할 일과 자세한 내용은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nemesiis 에 있습니다.

</details>
<!-- en -->
* **Added the NemesIIS check - IIS and ASP.NET December security updates (CVE-2026-142748, CVE-2026-105519)** (Windows)\
  On Windows with IIS, checks from the versions of the ASP.NET and IIS files whether the December 8, 2026 .NET Framework security update and the December 10, 2026 IIS emergency update are applied. Both updates must be installed and the server restarted for them to take effect. It changes nothing.

<details><summary><b>Notes and details</b></summary>

* A server that installed the updates but has not restarted shows as *vulnerable* - restarting IIS or recycling application pools does not apply them. If the files are the fixed versions but Windows is waiting for a restart, it shows as *Review needed*.
* Windows Server 2012 and 2012 R2 have no fixed update and show as *vulnerable*. A machine that received the IIS update as a hotpatch (no restart) may show as *vulnerable*; check the Windows update history for KB5143588 or KB5143587.
* Signs of compromise are not checked - for a server that was reachable from outside before patching, check separately for traces since December 8, 2026.
* It appears under *Newly added* in the selection screen. What to do and the details are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nemesiis (in Korean).

</details>
