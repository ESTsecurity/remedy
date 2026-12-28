---
section: rules
rules: [php-2026-11-check-linux]
---
* **Ubuntu 22.04 의 고친 PHP 패키지를 문제없음으로 알림 — 새 버전으로 다시 점검** (Linux)\
  Ubuntu 가 2026-12-24 에 22.04 의 새 PHP 패키지 `8.1.2-1ubuntu2.31` 을 냈습니다. 이 점검의 이전 버전은 PHP-FPM 의 결함 하나(CVE-2026-129289)를 고쳤는지 확인하지 못해 *확인 필요* 로 알렸는데, 새 패키지는 그 결함까지 고쳤습니다. 이제 이 패키지 버전 이상이면 취약한 곳이 없다고 알리고, 그보다 낮으면 *취약* 으로 알립니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 이전 버전에서 *확인 필요* 였던 Ubuntu 22.04 서버가 *취약* 으로 바뀔 수 있습니다. 새 패키지가 아직 적용되지 않았다는 뜻입니다. Ubuntu 의 보안 업데이트로 PHP 를 올리고, PHP 를 쓰는 웹 서버와 PHP-FPM 을 다시 시작한 뒤 다시 점검하십시오.
* Ubuntu 26.04 · 26.10 과 20.04 이하(Ubuntu Pro), RHEL 연장 지원 일부는 배포판이 고친 PHP 패키지로 올려도 결함 하나의 고침을 확인하지 못해 전과 같이 *확인 필요* 로 나옵니다. 그보다 낮은 패키지는 *취약* 입니다.
* 배포판마다의 고친 버전과 꼭 할 일은 https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#php-2026-11 에 있습니다.

</details>
<!-- en -->
* **The fixed PHP package of Ubuntu 22.04 is no longer reported as Review needed - please check again with this version** (Linux)\
  On 2026-12-24 Ubuntu released a new PHP package for 22.04, `8.1.2-1ubuntu2.31`. It also fixes the PHP-FPM flaw (CVE-2026-129289) that earlier versions of this check could not confirm as fixed, which is why they reported *Review needed*. That package version or later is now reported as not vulnerable, and older packages are reported as vulnerable.

<details><summary><b>Notes and details</b></summary>

* An Ubuntu 22.04 server that was *Review needed* before can now be reported as vulnerable. It means the new package has not been applied yet. Upgrade PHP with Ubuntu's security updates, restart PHP-FPM and the web servers that use PHP, and check again.
* On Ubuntu 26.04 and 26.10, Ubuntu 20.04 or older (Ubuntu Pro) and some RHEL extended-support releases, even the fixed PHP packages are still reported as *Review needed*, because the fix for one flaw could not be confirmed. Older packages are reported as vulnerable.
* The fixed version for each distribution and the steps to take are at https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%9C%84%ED%98%91%EB%B3%84-%EC%95%88%EB%82%B4.md#php-2026-11 (in Korean).

</details>
