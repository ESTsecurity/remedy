# 다루는 위협 — 전체 목록

<!-- `cargo xtask views --write` 가 룰 매니페스트 · docs/위협별-안내.md 의 '안내 표' 줄에서 짓는다. 손으로 고치지 않는다 -->

<a id="threats"></a>

## 다루는 위협

| 룰 | 하는 일 | Windows | Linux | 참고 |
|---|---|---|---|---|
| Apache HTTP/2 점검 (CVE-2026-119618) | 찾기만 합니다 | `apache-http2-check-windows` 0.1.2 | `apache-http2-check-linux` 0.1.3 | [httpd.apache.org](https://httpd.apache.org/security/vulnerabilities_24.html) |
| CatDV Server 점검 (CVE-2026-156441 · CVE-2026-156442) | 찾기만 합니다 | `catdv-check-windows` 0.1.0 | `catdv-check-linux` 0.1.0 | [www.quantum.com](https://www.quantum.com/en/service-support/security-bulletins/december-2026-zero-day-catdv-vulnerability) |
| EvilAI(Locust) 제거 | 찾아서 치료합니다 (복원할 수 있습니다) | `evilai-locust` 0.2.1 | — | [www.virustotal.com](https://www.virustotal.com/gui/search/engines%3Ameadowlocust) |
| Java4Shell 점검 (CVE-2026-114938) | 찾기만 합니다 | `java4shell-check-windows` 0.3.1 | `java4shell-check-linux` 0.3.1 | [openjdk.org](https://openjdk.org/groups/vulnerability/advisories/2026-11-17) |
| LeaderboardCoup 점검 (탐지만 · skills.sh 악성 스킬) | 찾기만 합니다 | `leaderboardcoup-1-check-windows` 0.1.2 | `leaderboardcoup-1-check-linux` 0.1.1 | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| LeaderboardCoup 백도어 제거 | 찾아서 치료합니다 (복원할 수 있습니다) | `leaderboardcoup-2-clean-windows` 0.1.2 | — | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| LeaderboardCoup 악성코드 · 악성 스킬 제거 | 찾아서 치료합니다 (복원할 수 있습니다) | `leaderboardcoup-3-clean-windows` 0.1.2 | — | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| Log4j 점검 (CVE-2021-44228 등) | 찾기만 합니다 | `log4j-check` 0.2.2 | `log4j-check` 0.2.2 | [logging.apache.org](https://logging.apache.org/security.html) |
| NemesIIS 점검 (CVE-2026-142748 · CVE-2026-105519) | 찾기만 합니다 | `nemesiis-check` 0.1.0 | — | [msrc.microsoft.com](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) |
| NemesIIS 침해 흔적 점검 (탐지만 · CVE-2026-142748 · CVE-2026-105519) | 찾기만 합니다 | `nemesiis-compromise-1-check` 0.2.1 | — | [www.microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) |
| nginx2root 점검 (CVE-2026-123007 · CVE-2026-123634 · CVE-2026-123633 · CVE-2026-121810 · CVE-2026-113425) | 찾기만 합니다 | `nginx2root-check-windows` 0.1.1 | `nginx2root-check-linux` 0.2.0 | [xint.io](https://xint.io/ko/blog/nginx2root-remote-code-execution) |
| Node2Shell 점검 (CVE-2026-111497) | 찾기만 합니다 | `node2shell-check-windows` 0.4.1 | `node2shell-check-linux` 0.6.2 | [nodejs.org](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases) |
| PHP 11월 보안 업데이트 점검 (CVE-2026-129474 등 18건) | 찾기만 합니다 | `php-2026-11-check-windows` 0.1.0 | `php-2026-11-check-linux` 0.3.0 | [www.php.net](https://www.php.net/archive/2026.php) |
| PHP 세션 업로드 진행 설정 점검 (CVE-2026-115560) | 찾기만 합니다 | `php-session-check-windows` 0.5.1 | `php-session-check-linux` 0.6.3 | [www.php.net](https://www.php.net/archive/2026.php) |
| PHP2Shell 점검 (CVE-2026-109618 · 109619) | 찾기만 합니다 | `php2shell-check-windows` 0.4.3 | `php2shell-check-linux` 0.6.6 | [www.php.net](https://www.php.net/archive/2026.php) |
| PHP2Shell · Apache HTTP/2 원격 점검 (웹서버 응답 헤더) | 적어 주신 주소의 서버를 바깥에서 봅니다 (네트워크 사용) | `php2shell-url-check` 0.2.0 | `php2shell-url-check` 0.2.0 | [www.php.net](https://www.php.net/archive/2026.php) |
| 양자 내성 암호(PQC) 키 교환 원격 점검 | 적어 주신 주소의 서버를 바깥에서 봅니다 (네트워크 사용) | `pqc-kex-remote-check` 0.2.0 | `pqc-kex-remote-check` 0.2.0 | [openssl-library.org](https://openssl-library.org/news/openssl-3.5-notes/) |
| WinWyvern 점검 (탐지만 · CVE-2025-45737) | 찾기만 합니다 | `winwyvern-1-check` 0.1.1 | — | [asec.ahnlab.com](https://asec.ahnlab.com/ko/96707/) |
| WinWyvern 제거 (CVE-2025-45737) | 찾아서 치료합니다 (복원할 수 있습니다) | `winwyvern-2-clean` 0.2.1 | — | [asec.ahnlab.com](https://asec.ahnlab.com/ko/96707/) |
| CWPdoor 점검 (탐지만) | 찾기만 합니다 | — | `cwpdoor-1-check` 0.1.3 | [blog.xlab.qianxin.com](https://blog.xlab.qianxin.com/cwpdoor-the-invisible-backdoor-living-inside-control-web-panel/) |
| CWPdoor 제거 | 찾아서 치료합니다 (복원할 수 있습니다) | — | `cwpdoor-2-clean` 0.1.3 | [blog.xlab.qianxin.com](https://blog.xlab.qianxin.com/cwpdoor-the-invisible-backdoor-living-inside-control-web-panel/) |
| Ebury 점검 (탐지만) | 찾기만 합니다 | — | `ebury-check` 0.2.1 | [www.welivesecurity.com](https://www.welivesecurity.com/en/eset-research/ebury-alive-unseen-400k-linux-servers-compromised-cryptotheft-financial-gain/) |
| EDK II PXE 점검 — 서버 펌웨어 · 가상 머신 펌웨어 OVMF (CVE-2026-97631) | 찾기만 합니다 | — | `edk2-pxe-check-linux` 0.3.0 | [github.com](https://github.com/tianocore/edk2/security/advisories/GHSA-99cj-7hg9-mp4m) |
| NFS2ROOT 점검 (CVE-2026-99362) | 찾기만 합니다 | — | `nfs2root-check` 0.5.0 | [opensec.in](https://opensec.in/blog/nfs2root-cve-2026-99362) |
| OpenSSH 점검 (CVE-2026-123158 · Alpine) | 찾기만 합니다 | — | `openssh-musl-check` 0.1.2 | [github.com](https://github.com/advisories/GHSA-4fcc-vm97-gx3x) |
| 양자 내성 암호(PQC) 키 교환 점검 (TLS · SSH) | 찾기만 합니다 | — | `pqc-kex-check-linux` 0.1.2 | [openssl-library.org](https://openssl-library.org/news/openssl-3.5-notes/) |

<a id="guide"></a>

## 위협별 안내

| 위협 | OS | 안내 |
|---|---|---|
| CWPdoor (Control Web Panel) | Linux | [치료 뒤 할 일](위협별-안내.md#cwpdoor) |
| Ebury (sshd) | Linux | [찾았을 때 할 일](위협별-안내.md#ebury) |
| EvilAI(Locust) | Windows | [치료 뒤 할 일](위협별-안내.md#evilai-locust) |
| WinWyvern (NeacSafe64 취약 드라이버) | Windows | [치료 뒤 할 일](위협별-안내.md#winwyvern) |
| NemesIIS 침해 흔적 (IIS · ASP.NET) | Windows | [찾았을 때 할 일](위협별-안내.md#nemesiis-compromise) |
| LeaderboardCoup (skills.sh 악성 스킬) | Windows · Linux | [치료 뒤 할 일](위협별-안내.md#leaderboardcoup) |
| Log4j | Windows · Linux | [점검 결과 읽기](위협별-안내.md#log4j) |
| Java — Java4Shell | Windows · Linux | [점검 결과 읽기](위협별-안내.md#java4shell) |
| OpenSSH (Alpine) | Linux | [점검 결과 읽기](위협별-안내.md#openssh-musl) |
| Apache HTTP/2 | Windows · Linux | [점검 결과 읽기](위협별-안내.md#apache-http2) |
| nginx — nginx2root | Windows · Linux | [점검 결과 읽기](위협별-안내.md#nginx2root) |
| Node.js — Node2Shell | Windows · Linux | [점검 결과 읽기](위협별-안내.md#node2shell) |
| PHP — 11월 보안 업데이트 18건 | Windows · Linux | [점검 결과 읽기](위협별-안내.md#php-2026-11) |
| PHP — PHP2Shell · 세션 업로드 진행 설정 | Windows · Linux | [점검 결과 읽기](위협별-안내.md#php2shell) |
| Linux 커널 NFS 서버 — NFS2ROOT | Linux | [점검 결과 읽기](위협별-안내.md#nfs2root) |
| EDK II PXE — 서버 · 가상 머신 펌웨어 | Linux | [점검 결과 읽기](위협별-안내.md#edk2-pxe) |
| 양자 내성 암호(PQC) — TLS · SSH 키 교환 | Linux | [점검 결과 읽기](위협별-안내.md#pqc-kex) |
| NemesIIS — IIS · ASP.NET 12월 보안 업데이트 | Windows | [점검 결과 읽기](위협별-안내.md#nemesiis) |
| CatDV Server — 12월 긴급 보안 업데이트 | Windows · Linux | [점검 결과 읽기](위협별-안내.md#catdv) |
| 원격 점검 — 웹서버 응답 헤더 | Windows · Linux | [쓰는 법 · 한계](위협별-안내.md#url-check) |
| 원격 점검 — 서버 키 교환(PQC) | Windows · Linux | [쓰는 법 · 한계](위협별-안내.md#pqc-kex-remote) |
| 이미지 파일 · 컨테이너 | Windows · Linux | [쓰는 법](위협별-안내.md#image-container) |
