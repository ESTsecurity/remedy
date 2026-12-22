---
section: rules
rules: [php-2026-11-check-linux]
---
* **배포판이 고친 PHP 패키지를 취약으로 알리던 것을 바로잡음 — 새 버전으로 다시 점검** (Linux)\
  배포판은 버전 번호를 그대로 두고 고친 코드를 넣는 경우가 많은데, 이전 버전은 번호만 견주어 이미 고친 패키지도 *취약* 으로 알렸습니다. 이제 Ubuntu · RHEL · Rocky Linux · AlmaLinux · Oracle Linux · SUSE · Debian 연장 지원(ELTS)의 패키지를 그 배포판이 고친 버전과 견줍니다. 배포판의 보안 업데이트를 적용하고도 *취약* 으로 나왔던 서버는 이 버전으로 다시 점검하십시오.
* **고침을 다 확인하지 못한 PHP 패키지는 확인 필요로 알림** (Linux)\
  배포판이 고침을 냈지만 결함 하나의 고침을 확인하지 못한 패키지(Ubuntu 26.04 · 26.10 · 22.04 이하 · RHEL 연장 지원 8.4 · 8.6 · 8.8 · 9.2 · 9.4)와, 고친 버전을 이 점검이 알지 못하는 8.1 이하의 패키지(deb.sury.org · Remi · CentOS Stream 9 등)는 *취약* 대신 *확인 필요* 로 알립니다. 화면이 무엇을 확인하고 무엇을 할지 알려 드립니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 배포판이 고친 버전보다 낮은 패키지와, 지원이 끝났거나 고친 패키지가 없는 배포판 · 모듈 스트림의 8.1 이하는 전과 같이 *취약* 입니다. 공식 Docker 이미지와 직접 빌드를 견주는 버전(8.5.13 · 8.4.28 · 8.3.37 · 8.2.36)도 그대로입니다.
* 올린 뒤에는 PHP 를 쓰는 웹 서버와 PHP-FPM 을 다시 시작하십시오.
* Rocky Linux 와 AlmaLinux 가 보안 공지보다 먼저 낸 패키지도 고침이 든 것이면 고친 것으로 봅니다.
* 배포판마다의 고친 버전과 꼭 할 일은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#php-2026-11 에 있습니다.

</details>
<!-- en -->
* **Fixed distribution PHP packages are no longer reported as vulnerable - please check again with this version** (Linux)\
  Distributions often add a fix without changing the version number. Earlier versions compared only that number, so a package that was already fixed was still reported as vulnerable. Packages from Ubuntu, RHEL, Rocky Linux, AlmaLinux, Oracle Linux, SUSE and the Debian extended support (ELTS) are now compared with the version that distribution fixed. If a server was reported as vulnerable after you applied the distribution's security update, check it again with this version.
* **PHP packages whose fixes could not all be confirmed are reported as Review needed** (Linux)\
  Two kinds of packages are now reported as *Review needed* instead of vulnerable: packages for which the distribution released fixes but the fix for one flaw could not be confirmed (Ubuntu 26.04, 26.10 and 22.04 or older, and the RHEL extended-support releases 8.4, 8.6, 8.8, 9.2 and 9.4), and packages of PHP 8.1 or older whose fixed version this check does not know (such as those from deb.sury.org, Remi or CentOS Stream 9). The screen explains what to check and what to do.

<details><summary><b>Notes and details</b></summary>

* Packages older than the version the distribution fixed, and PHP 8.1 or older on releases or module streams that are no longer supported or have no fixed package, are still reported as vulnerable. The versions that official Docker images and self-built PHP are compared with (8.5.13, 8.4.28, 8.3.37 and 8.2.36) are also unchanged.
* Restart PHP-FPM and the web servers that use PHP after upgrading.
* Packages that Rocky Linux and AlmaLinux released ahead of their security advisories are treated as fixed if they contain the fixes.
* The fixed version for each distribution and the steps to take are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#php-2026-11 (in Korean).

</details>
