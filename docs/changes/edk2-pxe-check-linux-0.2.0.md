---
section: rules
rules: [edk2-pxe-check-linux]
---
* **RHEL · AlmaLinux · Rocky 8 과 Oracle Linux 8 · 9 · 10 판정 추가** (Linux)\
  전에는 확인 필요로 알리던 RHEL · AlmaLinux · Rocky 8 과 Oracle Linux 8 · 9 · 10 의 가상 머신 펌웨어(OVMF) 패키지를 배포판이 낸 고친 버전(RHSA-2026:105069 · Oracle 의 ELSA)과 견줘 취약한지 판정합니다. Oracle Linux 의 KVM 저장소에서 받은 펌웨어 패키지도 그 고친 버전과 견줍니다.

<details>
<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 서버 자신의 펌웨어(BIOS · UEFI)는 이 도구가 읽지 못합니다 — 제조사가 낸 고친 펌웨어로 올리십시오(Supermicro 는 보드마다의 고친 BIOS 버전을 보안 공지에 적었습니다). 자세한 할 일은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#edk2-pxe 에 있습니다.
* Debian · Ubuntu · SUSE · Fedora 는 배포판의 고친 패키지 공지가 아직 없어 전과 같이 확인 필요입니다.

</details>
