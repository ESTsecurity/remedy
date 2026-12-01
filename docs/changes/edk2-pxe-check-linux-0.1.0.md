---
section: rules
rules: [edk2-pxe-check-linux]
---
* **EDK II PXE 점검 항목 추가 — CVE-2026-97631**\
  EDK II 를 바탕으로 한 UEFI 펌웨어의 네트워크 부팅(PXE) 드라이버에서 원격 코드 실행 취약점(CVE-2026-97631)이 알려졌습니다. 리눅스 가상화 서버에 깔린 가상 머신 펌웨어 패키지(OVMF)가 고치기 전 버전인지 봅니다. 아무것도 바꾸지 않습니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* *취약* 이면 배포판의 고친 패키지로 올리고 가상 머신을 다시 켭니다(RHEL · AlmaLinux · Rocky 9 · 10 · Amazon Linux 2).
* Debian · Ubuntu · SUSE · Fedora 는 배포판이 고친 패키지를 아직 내지 않아 *확인 필요* 로 나옵니다 — 고친 패키지가 나오면 다음 버전에서 견줍니다.
* **서버 자신의 펌웨어는 이 항목이 보지 않습니다** — *취약한 곳을 찾지 못했습니다* 는 서버 펌웨어가 안전하다는 뜻이 아닙니다. 제조사가 고친 펌웨어를 낼 때까지 쓰지 않는 네트워크 부팅을 끄고, 네트워크 부팅을 쓰는 설치망은 다른 망과 떼어 두십시오.
* 고르는 화면의 *새로 추가된 항목* 에 보입니다. 꼭 할 일과 자세한 내용은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#edk2-pxe 에 있습니다.

</details>
