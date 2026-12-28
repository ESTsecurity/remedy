---
section: rules
rules: [nfs2root-check]
---
* **Ubuntu 의 고친 커널로 도는 서버를 확인 필요로 알리던 것을 바로잡음 — 새 버전으로 다시 점검** (Linux)\
  Ubuntu 가 2026-12-23 에 NFS2ROOT(CVE-2026-99362)의 보안 공지를 추가로 냈습니다. 이제 Ubuntu 24.04 · 22.04 의 기본 · HWE · 클라우드 등의 커널, 26.04 의 oracle · vmware 와 26.10 의 raspi 커널, Ubuntu Pro 로 나오는 20.04 이하의 커널 · FIPS 커널 · 실시간 커널을 Ubuntu 가 고친 버전과 견주어 *취약* 과 *문제없음* 으로 가립니다. 커널을 올리고 다시 시작했는데도 *확인 필요* 로 나왔던 Ubuntu 서버는 이 버전으로 다시 점검하십시오.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 이전 버전에서 *확인 필요* 였던 Ubuntu 서버가 *취약* 으로 바뀔 수 있습니다. 지금 도는 커널이 고친 버전보다 낮다는 뜻입니다. 커널을 올린 뒤 다시 시작하십시오. 고친 커널을 이미 깔았다면 다시 시작하면 됩니다.
* Ubuntu 20.04 이하의 고친 커널은 Ubuntu Pro 로만 나옵니다(16.04 와 14.04 는 Legacy 추가 구독이 있어야 합니다). 20.04 이하에서 이를 쓰지 않는 서버는 대부분 *취약* 으로, 20.04 의 aws 5.15 커널 등 일부는 *확인 필요* 로 나옵니다. 어느 쪽이든 지원 중인 Ubuntu 로 옮기십시오. 그때까지는 tcp/2049 를 믿는 기계에만 열어 두십시오.
* Ubuntu 22.04 의 aws · kvm · lowlatency 5.15 커널은 고친 버전이 저장소에 있지만 Ubuntu 의 공지가 아직 없어, 올린 뒤에도 *확인 필요* 로 나옵니다. 그래도 커널을 올리고 다시 시작하십시오. 고친 번호는 아래 안내에 있습니다.
* Ubuntu 22.04 · 24.04 의 raspi 커널, 26.04 의 nvidia · raspi · 실시간 커널 등은 고친 버전이 아직 나오지 않아 전과 같이 *확인 필요* 입니다.
* Ubuntu 의 Livepatch 를 켜 둔 서버도 커널 버전대로 판정하므로 *취약* 으로 나올 수 있습니다. 2026-12-28 까지 나온 Livepatch 공지에서는 이 취약점을 찾지 못했습니다. 고친 커널로 올리고 다시 시작하십시오.
* 배포판마다의 고친 버전과 꼭 할 일은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nfs2root 에 있습니다.

</details>
<!-- en -->
* **Most servers running a fixed Ubuntu kernel are no longer reported as Review needed - please check again with this version** (Linux)\
  On 2026-12-23 Ubuntu published more security notices for NFS2ROOT (CVE-2026-99362). The generic, HWE, cloud and other kernels of Ubuntu 24.04 and 22.04, the oracle and vmware kernels of 26.04, the raspi kernel of 26.10, and the kernels that come with Ubuntu Pro (20.04 or older, FIPS and real-time kernels) are now compared with the version in which Ubuntu fixed the flaw, and reported as vulnerable or not affected. If you upgraded the kernel and restarted but an Ubuntu server was still reported as *Review needed*, check it again with this version.

<details><summary><b>Notes and details</b></summary>

* An Ubuntu server that was *Review needed* before can now be reported as vulnerable. It means the running kernel is older than the fixed version. Upgrade the kernel and restart. If the fixed kernel is already installed, restarting is enough.
* Fixed kernels for Ubuntu 20.04 or older come only with Ubuntu Pro (16.04 and 14.04 also need the Legacy add-on). On those releases, most servers without it are reported as vulnerable, and some, such as those with the aws 5.15 kernel of 20.04, as *Review needed*. Move them to a supported Ubuntu release either way. Until then, keep tcp/2049 open only to machines you trust.
* For the aws, kvm and lowlatency 5.15 kernels of Ubuntu 22.04, a fixed version is in the repository, but Ubuntu has not published a notice yet, so they are still reported as *Review needed* after the upgrade. Upgrade the kernel and restart anyway. The fixed versions are in the guide below.
* The raspi kernels of Ubuntu 22.04 and 24.04, the nvidia, raspi and real-time kernels of 26.04, and a few others have no fixed version yet and are still reported as *Review needed*.
* Servers that use Ubuntu Livepatch are also judged by their kernel version and can be reported as vulnerable. We found no Livepatch notice for this flaw as of 2026-12-28. Upgrade to the fixed kernel and restart.
* The fixed version for each distribution and the steps to take are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nfs2root (in Korean).

</details>
