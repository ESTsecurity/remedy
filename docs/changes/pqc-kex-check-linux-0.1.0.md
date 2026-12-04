---
section: rules
rules: [pqc-kex-check-linux]
---
* **양자 내성 암호(PQC) 키 교환 점검 항목 추가 — TLS · SSH**\
  리눅스 서버의 TLS(OpenSSL)와 SSH(OpenSSH)가 양자 내성 하이브리드 키 교환(ML-KEM 등)을 쓸 수 있는지 판과 설정으로 봅니다. 쓰지 못하면 지금 오가는 암호문을 저장해 두었다가 양자 컴퓨터로 나중에 해독하는 공격에 노출됩니다. 아무것도 바꾸지 않습니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* **범위는 키 교환뿐입니다** — 공개 인증서는 아직 PQC 서명으로 발급되지 않아 인증서는 보지 않습니다.
* *취약* 이면 OpenSSL 3.5 이상 · OpenSSH 10 이상으로 올립니다. RHEL 9 계열 · Amazon Linux 2023 은 OpenSSL 3.5 가 깔려 있어도 시스템 암호 정책(DEFAULT)이 ML-KEM 을 빼 *취약* 으로 나옵니다.
* 실제로 접속해 보는 점검(주소에 PQC 그룹만 제시)과 Windows 는 다음 버전에서 더합니다.
* 고르는 화면의 *새로 추가된 항목* 에 보입니다. 꼭 할 일과 자세한 내용은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#pqc-kex 에 있습니다.

</details>
