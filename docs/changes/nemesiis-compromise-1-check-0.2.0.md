---
section: rules
rules: [nemesiis-compromise-1-check]
---
* **NemesIIS 침해 흔적 점검 — IIS 컴파일 캐시에 넣은 로더 찾기 추가** (Windows)\
  IIS 의 임시 컴파일 폴더(Temporary ASP.NET Files)에서 공격이 주입한 로더를 컴파일한 빌드 기록 파일을 찾아 위협으로 알립니다. 공격 사례의 기록 · 표지 파일 · 랜섬웨어 모듈과 같은 이름의 파일도 흔적으로 찾습니다. 아무것도 바꾸지 않습니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 찾으면 서버를 끄지 말고 네트워크에서 떼어 낸 뒤 담당자에게 알리십시오. 임시 컴파일 폴더의 파일은 지우기 전에 보존하십시오.
* 정상 사이트의 default.aspx 페이지도 빌드 기록을 남깁니다. 이 파일은 내용을 검사한 뒤 흔적으로만 적으므로, IIS 서버에서는 화면의 흔적 수가 늘 수 있습니다.
* 컴파일된 DLL 자체, default.aspx 밖의 페이지를 거친 공격, 임시 컴파일 폴더를 다른 자리로 옮긴 서버는 보지 못합니다. 자세한 내용은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nemesiis-compromise 에 있습니다.

</details>
<!-- en -->
* **NemesIIS compromise check - added finding a loader put in the IIS compilation cache** (Windows)\
  Finds, in the IIS temporary compilation folder (Temporary ASP.NET Files), build record files of a loader compiled from code an attack injected, and reports them as threats. It also finds, as traces, files named like the records, marker files and ransomware module of the attack cases. It changes nothing.

<details><summary><b>Notes and details</b></summary>

* If found, keep the server on, cut it off the network and tell your contact. Preserve the files in the temporary compilation folder before deleting anything.
* The default.aspx page of a normal site also leaves a build record. Such a file is listed only as a trace after its content is checked, so on an IIS server the trace count on the screen can go up.
* It does not see the compiled DLL itself, attacks through a page other than default.aspx, or servers that moved the temporary compilation folder elsewhere. Details are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nemesiis-compromise (in Korean).

</details>
