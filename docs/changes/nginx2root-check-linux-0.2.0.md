---
section: rules
rules: [nginx2root-check-linux]
---
* **배포판이 고친 nginx 패키지를 취약으로 알리던 것을 바로잡음 — 새 버전으로 다시 점검** (Linux)\
  배포판은 버전 번호를 그대로 두고 고친 코드를 넣는 경우가 많은데, 이전 버전은 번호만 견주어 이미 고친 패키지도 *취약* 으로 알렸습니다. 이제 Debian · Ubuntu · RHEL · Rocky Linux · AlmaLinux · Oracle Linux · SUSE · Alpine 의 패키지를 그 배포판이 고친 버전과 견줍니다. 배포판의 보안 업데이트를 적용하고도 *취약* 으로 나왔던 서버는 이 버전으로 다시 점검하십시오.
* **고친 버전을 알지 못하는 nginx 패키지는 확인 필요로 알림** (Linux)\
  배포판 밖의 저장소(PPA) · Debian backports · CentOS Stream 9 · 10 처럼 고친 버전을 이 점검이 알지 못하는 패키지는 버전 번호가 영향 범위이면 *취약* 대신 *확인 필요* 로 알립니다. 그 패키지를 낸 곳의 보안 공지나 패키지 변경 기록에서 확인하십시오.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 배포판이 고친 버전보다 낮은 패키지와, 지원이 끝나 고친 패키지가 없는 배포판의 영향 버전은 전과 같이 *취약* 입니다. nginx.org 의 패키지와 직접 빌드를 견주는 버전(1.30.7 · 1.31.9)도 그대로입니다.
* 올린 뒤에는 nginx 를 다시 시작하십시오 — 설정을 다시 읽는 것(reload)으로는 실행 파일이 바뀌지 않습니다.
* `/usr/bin` 의 nginx 도 봅니다. 패키지 없이 이 자리에 둔 영향 버전은 이제 *취약* 으로 나옵니다. Fedora 는 nginx 를 이 자리에 두어, 이전 버전은 돌고 있는 고친 nginx 를 *확인 필요* 로 알렸습니다.
* 배포판마다의 고친 버전과 꼭 할 일은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nginx2root 에 있습니다.

</details>
<!-- en -->
* **Fixed distribution nginx packages are no longer reported as vulnerable - please check again with this version** (Linux)\
  Distributions often add a fix without changing the version number. Earlier versions compared only that number, so a package that was already fixed was still reported as vulnerable. Packages from Debian, Ubuntu, RHEL, Rocky Linux, AlmaLinux, Oracle Linux, SUSE and Alpine are now compared with the version that distribution fixed. If a server was reported as vulnerable after you applied the distribution's security update, check it again with this version.
* **nginx packages whose fixed version is not known are reported as Review needed** (Linux)\
  For packages whose fixed version this check does not know, such as those from a third-party repository (PPA), Debian backports or CentOS Stream 9 and 10, a version number in the affected range is now reported as *Review needed* instead of vulnerable. Check the security advisories of the package's publisher or the package changelog.

<details><summary><b>Notes and details</b></summary>

* Packages older than the version the distribution fixed, and affected versions on releases that are no longer supported and have no fixed package, are still reported as vulnerable. The versions that nginx.org packages and self-built nginx are compared with (1.30.7 and 1.31.9) are also unchanged.
* Restart nginx after upgrading. Reloading the configuration does not replace the running executable.
* `/usr/bin` is now covered as well. An affected version placed there without a package is now reported as vulnerable. Fedora installs nginx there, and earlier versions reported a running, already fixed nginx as *Review needed*.
* The fixed version for each distribution and the steps to take are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#nginx2root (in Korean).

</details>
