---
section: rules
rules: [leaderboardcoup-1-check-windows]
---
* **꼭 할 일에 사용 중인 API 키를 모두 바꾸는 것을 추가하고, Windows 재설치 안내를 백도어가 나온 PC 로 좁힘** (Windows)\
  화면의 *꼭 할 일* 이 비밀번호와 함께 이 PC 에서 쓰던 API 키를 모두 바꾸라고 알립니다. Windows 재설치는 백도어가 나온 PC 에서 검토하라고 알립니다. 찾는 것과 판정은 그대로입니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 이 PC 에 저장했거나 이 PC 에서 쓴 API 키 · 토큰 · SSH 키가 모두 대상입니다. 빠져나갔다는 증거가 없어도 다른 기기에서 새로 발급하고 옛 키는 폐기하십시오. remedy 는 키를 찾거나 바꾸지 않습니다.
* 백도어(파일 · 예약 작업 · 백신 예외 · 레지스트리 값 가운데 하나라도)가 나온 PC 는 치료하고 다시 시작해 재검사한 뒤, 네트워크에 연결하기 전에 Windows 재설치를 검토하십시오. 회사 PC 이면 담당자와 상의하십시오.
* 백도어가 나오지 않은 PC 는 치료하고 다시 시작해 재검사에서 나오지 않으면 네트워크에 연결하고, 백신을 업데이트해 PC 전체를 검사하십시오.
* 새 키와 바꾼 비밀번호는 재검사에서 나오지 않을 때까지, 백도어가 나왔으면 재설치 여부를 정할 때까지(재설치하기로 했으면 마칠 때까지) 이 PC 에서 쓰지 마십시오.
* 확인할 자리와 바꾸는 차례는 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#leaderboardcoup 의 *API 키 모두 바꾸기* 와 *Windows 재설치 검토* 에 있습니다.
* 이전 버전에서 위협이 나왔는데 API 키를 바꾸지 않았다면 지금 바꾸십시오. 이 변경 때문에 다시 점검할 필요는 없습니다.

</details>
<!-- en -->
* **Added replacing every API key in use to what you must do, and limited the Windows reinstall advice to PCs with the backdoor** (Windows)\
  *Must do* on the screen now says to replace every API key used on the PC along with passwords. It says to consider reinstalling Windows only when the backdoor is found. What it finds and how it decides are unchanged.

<details><summary><b>Notes and details</b></summary>

* This covers every API key, token and SSH key stored on the PC or used from it. Even without evidence that a key leaked, issue a new one on another device and revoke the old one. remedy does not find or replace keys.
* If the backdoor was found (any one of its file, scheduled task, antivirus exclusion or registry value), treat the PC, restart it and scan again. Then consider reinstalling Windows before you reconnect the PC to the network. On a company PC, decide together with your administrator.
* If the backdoor was not found, treat the PC, restart it and scan again. If nothing is found, reconnect it, update your antivirus and run a full scan.
* Do not use the new keys and passwords on this PC until the new scan finds nothing or, if the backdoor was found, until you have decided not to reinstall or have finished reinstalling.
* Where to look and the order to follow are in the guide at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#leaderboardcoup (in Korean).
* If an earlier version found a threat and you have not replaced the API keys, replace them now. You do not need to scan again because of this change.

</details>
