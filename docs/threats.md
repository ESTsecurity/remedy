# Threats covered — full list

<!-- `cargo xtask views --write` 가 룰 매니페스트 · docs/위협별-안내.md 의 '안내 표' 줄에서 짓는다. 손으로 고치지 않는다 -->

<a id="threats"></a>

## Threats covered

| Rule | What it does | Windows | Linux | Reference |
|---|---|---|---|---|
| Apache HTTP/2 check (CVE-2026-119618) | Finds only | `apache-http2-check-windows` 0.1.2 | `apache-http2-check-linux` 0.1.3 | [httpd.apache.org](https://httpd.apache.org/security/vulnerabilities_24.html) |
| CatDV Server check (CVE-2026-156441, CVE-2026-156442) | Finds only | `catdv-check-windows` 0.1.0 | `catdv-check-linux` 0.1.0 | [www.quantum.com](https://www.quantum.com/en/service-support/security-bulletins/december-2026-zero-day-catdv-vulnerability) |
| EvilAI (Locust) Removal | Finds and removes it (can be restored) | `evilai-locust` 0.2.1 | — | [www.virustotal.com](https://www.virustotal.com/gui/search/engines%3Ameadowlocust) |
| Java4Shell check (CVE-2026-114938) | Finds only | `java4shell-check-windows` 0.3.1 | `java4shell-check-linux` 0.3.1 | [openjdk.org](https://openjdk.org/groups/vulnerability/advisories/2026-11-17) |
| LeaderboardCoup check (detect only, malicious AI skills) | Finds only | `leaderboardcoup-1-check-windows` 0.1.2 | `leaderboardcoup-1-check-linux` 0.1.1 | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| LeaderboardCoup Backdoor Removal | Finds and removes it (can be restored) | `leaderboardcoup-2-clean-windows` 0.1.2 | — | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| LeaderboardCoup Infostealer and Skill Removal | Finds and removes it (can be restored) | `leaderboardcoup-3-clean-windows` 0.1.2 | — | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| Log4j check (CVE-2021-44228 and related) | Finds only | `log4j-check` 0.2.2 | `log4j-check` 0.2.2 | [logging.apache.org](https://logging.apache.org/security.html) |
| NemesIIS check (CVE-2026-142748, CVE-2026-105519) | Finds only | `nemesiis-check` 0.1.0 | — | [msrc.microsoft.com](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) |
| NemesIIS compromise check (detect only, CVE-2026-142748, CVE-2026-105519) | Finds only | `nemesiis-compromise-1-check` 0.2.1 | — | [www.microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) |
| nginx2root check (CVE-2026-123007, CVE-2026-123634, CVE-2026-123633, CVE-2026-121810, CVE-2026-113425) | Finds only | `nginx2root-check-windows` 0.1.1 | `nginx2root-check-linux` 0.2.0 | [xint.io](https://xint.io/ko/blog/nginx2root-remote-code-execution) |
| Node2Shell check (CVE-2026-111497) | Finds only | `node2shell-check-windows` 0.4.1 | `node2shell-check-linux` 0.6.2 | [nodejs.org](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases) |
| PHP November security update check (CVE-2026-129474 and 17 more) | Finds only | `php-2026-11-check-windows` 0.1.0 | `php-2026-11-check-linux` 0.3.0 | [www.php.net](https://www.php.net/archive/2026.php) |
| PHP session upload progress setting check (CVE-2026-115560) | Finds only | `php-session-check-windows` 0.5.1 | `php-session-check-linux` 0.6.3 | [www.php.net](https://www.php.net/archive/2026.php) |
| PHP2Shell check (CVE-2026-109618, 109619) | Finds only | `php2shell-check-windows` 0.4.3 | `php2shell-check-linux` 0.6.6 | [www.php.net](https://www.php.net/archive/2026.php) |
| PHP2Shell · Apache HTTP/2 remote check (web server headers) | Checks the server at the address you enter, from outside (uses the network) | `php2shell-url-check` 0.2.0 | `php2shell-url-check` 0.2.0 | [www.php.net](https://www.php.net/archive/2026.php) |
| Post-quantum (PQC) key exchange remote check | Checks the server at the address you enter, from outside (uses the network) | `pqc-kex-remote-check` 0.2.0 | `pqc-kex-remote-check` 0.2.0 | [openssl-library.org](https://openssl-library.org/news/openssl-3.5-notes/) |
| WinWyvern check (detect only, CVE-2025-45737) | Finds only | `winwyvern-1-check` 0.1.1 | — | [asec.ahnlab.com](https://asec.ahnlab.com/ko/96707/) |
| WinWyvern Removal (CVE-2025-45737) | Finds and removes it (can be restored) | `winwyvern-2-clean` 0.2.1 | — | [asec.ahnlab.com](https://asec.ahnlab.com/ko/96707/) |
| CWPdoor check (detect only) | Finds only | — | `cwpdoor-1-check` 0.1.3 | [blog.xlab.qianxin.com](https://blog.xlab.qianxin.com/cwpdoor-the-invisible-backdoor-living-inside-control-web-panel/) |
| CWPdoor Removal | Finds and removes it (can be restored) | — | `cwpdoor-2-clean` 0.1.3 | [blog.xlab.qianxin.com](https://blog.xlab.qianxin.com/cwpdoor-the-invisible-backdoor-living-inside-control-web-panel/) |
| Ebury check (detect only) | Finds only | — | `ebury-check` 0.2.1 | [www.welivesecurity.com](https://www.welivesecurity.com/en/eset-research/ebury-alive-unseen-400k-linux-servers-compromised-cryptotheft-financial-gain/) |
| EDK II PXE check - server firmware and OVMF VM firmware (CVE-2026-97631) | Finds only | — | `edk2-pxe-check-linux` 0.3.0 | [github.com](https://github.com/tianocore/edk2/security/advisories/GHSA-99cj-7hg9-mp4m) |
| NFS2ROOT check (CVE-2026-99362) | Finds only | — | `nfs2root-check` 0.5.0 | [opensec.in](https://opensec.in/blog/nfs2root-cve-2026-99362) |
| OpenSSH check (CVE-2026-123158, Alpine) | Finds only | — | `openssh-musl-check` 0.1.2 | [github.com](https://github.com/advisories/GHSA-4fcc-vm97-gx3x) |
| Post-quantum (PQC) key exchange check (TLS, SSH) | Finds only | — | `pqc-kex-check-linux` 0.1.2 | [openssl-library.org](https://openssl-library.org/news/openssl-3.5-notes/) |

<a id="guide"></a>

## Per-threat guidance

| Threat | OS | Guide |
|---|---|---|
| CWPdoor (Control Web Panel) | Linux | [Guide (Korean)](위협별-안내.md#cwpdoor) |
| Ebury (sshd) | Linux | [Guide (Korean)](위협별-안내.md#ebury) |
| EvilAI(Locust) | Windows | [Guide (Korean)](위협별-안내.md#evilai-locust) |
| WinWyvern (vulnerable NeacSafe64 driver) | Windows | [Guide (Korean)](위협별-안내.md#winwyvern) |
| NemesIIS compromise (IIS and ASP.NET) | Windows | [Guide (Korean)](위협별-안내.md#nemesiis-compromise) |
| LeaderboardCoup (malicious skills.sh skills) | Windows · Linux | [Guide (Korean)](위협별-안내.md#leaderboardcoup) |
| Log4j | Windows · Linux | [Guide (Korean)](위협별-안내.md#log4j) |
| Java — Java4Shell | Windows · Linux | [Guide (Korean)](위협별-안내.md#java4shell) |
| OpenSSH (Alpine) | Linux | [Guide (Korean)](위협별-안내.md#openssh-musl) |
| Apache HTTP/2 | Windows · Linux | [Guide (Korean)](위협별-안내.md#apache-http2) |
| nginx — nginx2root | Windows · Linux | [Guide (Korean)](위협별-안내.md#nginx2root) |
| Node.js — Node2Shell | Windows · Linux | [Guide (Korean)](위협별-안내.md#node2shell) |
| PHP — November security updates (18 CVEs) | Windows · Linux | [Guide (Korean)](위협별-안내.md#php-2026-11) |
| PHP — PHP2Shell · session upload progress setting | Windows · Linux | [Guide (Korean)](위협별-안내.md#php2shell) |
| Linux kernel NFS server — NFS2ROOT | Linux | [Guide (Korean)](위협별-안내.md#nfs2root) |
| EDK II PXE — server · VM firmware | Linux | [Guide (Korean)](위협별-안내.md#edk2-pxe) |
| Post-quantum cryptography (PQC) — TLS · SSH key exchange | Linux | [Guide (Korean)](위협별-안내.md#pqc-kex) |
| NemesIIS - IIS and ASP.NET December security updates | Windows | [Guide (Korean)](위협별-안내.md#nemesiis) |
| CatDV Server - December emergency security update | Windows · Linux | [Guide (Korean)](위협별-안내.md#catdv) |
| Remote check — web server response headers | Windows · Linux | [Guide (Korean)](위협별-안내.md#url-check) |
| Remote check — server key exchange (PQC) | Windows · Linux | [Guide (Korean)](위협별-안내.md#pqc-kex-remote) |
| Image files · containers | Windows · Linux | [Guide (Korean)](위협별-안내.md#image-container) |
