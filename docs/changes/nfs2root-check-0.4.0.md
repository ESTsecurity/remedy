---
section: rules
rules: [nfs2root-check]
---
* **배포판이 고친 커널로 도는 서버를 확인 필요로 알리던 것을 바로잡음 — 새 버전으로 다시 점검** (Linux)\
  배포판은 커널 버전 번호를 그대로 두고 고친 코드를 넣는 경우가 많습니다. 이전 버전은 Debian 13 · RHEL 8.10 · Fedora · Alpine 등 일부의 고친 커널만 알아보았고, 다른 배포판은 고친 커널도 *확인 필요* 로 알렸습니다. 이제 RHEL 과 그 연장 지원 · AlmaLinux · Rocky Linux · Oracle Linux · Amazon Linux · SUSE · Ubuntu 26.04 와 26.10 · Debian 12 의 커널을 그 배포판이 고친 버전과 견주어 *취약* 과 *문제없음* 으로 가립니다. Debian 11 연장 지원(ELTS)의 고친 커널을 *취약* 으로 알리던 것도 바로잡았습니다. 커널을 올리고 다시 시작했는데도 *확인 필요* 나 *취약* 으로 나왔던 서버는 이 버전으로 다시 점검하십시오.
* **지원이 끝난 Ubuntu 커널은 취약으로 알림** (Linux)\
  Ubuntu 의 5.19 · 6.2 · 6.5 · 6.11 · 6.14 · 6.17 커널과 Ubuntu 25.10 에는 고친 커널이 나오지 않습니다. 이전 버전은 24.04 의 6.14 · 6.17 일부만 *취약* 으로 알리고 나머지는 *확인 필요* 로 알렸습니다. 이제 이 커널들을 *취약* 으로 알립니다(Ubuntu 의 CVE 추적기에 줄이 없는 nvidia · vmware 커널 등 일부는 *확인 필요*). 지원 중인 커널이나 릴리스로 옮기십시오.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 이전 버전에서 *확인 필요* 였던 서버가 *취약* 으로 바뀔 수 있습니다. 그 배포판이 고친 커널을 냈고 지금 도는 커널이 그보다 낮다는 뜻입니다. 커널을 올린 뒤 다시 시작하십시오.
* 라이브 패치(kpatch 등)로 고친 커널은 버전이 그대로라 *취약* 이나 *확인 필요* 로 나옵니다. 적용된 라이브 패치 패키지의 변경 기록이나 공지에 CVE-2026-99362 가 있으면 고친 것입니다.
* Ubuntu 24.04 와 22.04 의 지원 중인 커널(6.8 · 5.15 · HWE 7.0 등)은 대부분 고친 버전이 업데이트 저장소에 있지만 보안 공지가 아직 나오지 않아, 클라우드 커널 일부를 빼고는 *확인 필요* 로 나옵니다. Ubuntu 26.04 의 oracle · vmware · nvidia · raspi 등과 26.10 의 raspi · realtime 등도 *확인 필요* 입니다. raspi · nvidia · realtime 커널의 상당수는 고친 버전이 아직 나오지 않았습니다.
* 배포판마다의 고친 버전과 꼭 할 일은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nfs2root 에 있습니다.

</details>
<!-- en -->
* **Servers running a kernel their distribution has fixed are no longer reported as Review needed - please check again with this version** (Linux)\
  Distributions often add a fix without changing the kernel version number. Earlier versions recognized the fixed kernels of only some distributions, such as Debian 13, RHEL 8.10, Fedora and Alpine, and reported the others as *Review needed* even when the kernel was fixed. Kernels of RHEL and its extended support, AlmaLinux, Rocky Linux, Oracle Linux, Amazon Linux, SUSE, Ubuntu 26.04 and 26.10, and Debian 12 are now compared with the version that distribution fixed, and reported as vulnerable or not affected. The fixed kernel of Debian 11 extended support (ELTS) is also no longer reported as vulnerable. If you upgraded the kernel and restarted but the server was still reported as *Review needed* or vulnerable, check it again with this version.
* **Ubuntu kernels that are no longer supported are reported as vulnerable** (Linux)\
  No fixed kernel will be released for the Ubuntu 5.19, 6.2, 6.5, 6.11, 6.14 and 6.17 kernels or for Ubuntu 25.10. Earlier versions reported only some 6.14 and 6.17 kernels of Ubuntu 24.04 as vulnerable and the rest as *Review needed*. These kernels are now reported as vulnerable (a few without an entry in the Ubuntu CVE tracker, such as some nvidia and vmware kernels, stay *Review needed*). Move to a supported kernel or release.

<details><summary><b>Notes and details</b></summary>

* A server that was *Review needed* before can now be reported as vulnerable. It means the distribution has released a fixed kernel and the running kernel is older. Upgrade the kernel and restart.
* A kernel fixed by a live patch (such as kpatch) keeps its version and is reported as vulnerable or *Review needed*. If the changelog or the advisory of the applied live patch package lists CVE-2026-99362, the kernel is fixed.
* For most supported kernels of Ubuntu 24.04 and 22.04 (6.8, 5.15, HWE 7.0 and others), fixed versions are in the updates repository but the security notice has not been published yet, so they are reported as *Review needed*, except for some cloud kernels. The oracle, vmware, nvidia, raspi and some other kernels of Ubuntu 26.04 and the raspi, realtime and some other kernels of 26.10 are also *Review needed*. Many of the raspi, nvidia and realtime kernels do not have a fixed version yet.
* The fixed version for each distribution and the steps to take are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nfs2root (in Korean).

</details>
