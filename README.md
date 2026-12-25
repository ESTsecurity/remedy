# remedy — ESTsecurity Dedicated Cleaner

![ESTsecurity remedy — multi-platform malware hunting and remediation tool](docs/images/readme-banner.png)

**English** · [한국어](README.ko.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

[![CI](https://github.com/ESTsecurity/remedy/actions/workflows/ci.yml/badge.svg)](https://github.com/ESTsecurity/remedy/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/ESTsecurity/remedy?label=latest&display_name=release)](https://github.com/ESTsecurity/remedy/releases/latest)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20x64-informational)
![License](https://img.shields.io/badge/license-proprietary-lightgrey)

A dedicated cleaner that runs without installation to **find, treat and undo** specific threats on Windows and Linux.

![The first screen, where you choose what to scan](docs/images/screens/en/menu.svg)

- **Shows you before it changes anything** — a scan changes nothing; a treatment lists every change and starts only
  after you approve.
- **Can be undone** — removed files are kept in quarantine and come back with *Undo a treatment*.
- **Does not communicate** — the scan and treatment program has no network code, so it works on isolated networks. Only
  the *remote checks* use the network, through the separate `remedy-net`, and you are told before you pick one.
- **Uses signed rules only** — the program checks every rule's signature with the public key built into it.

## Quick start

1. **Download** the one file for where you will use it from the
   [latest release](https://github.com/ESTsecurity/remedy/releases/latest) — it holds the program and all the rules for
   that OS. Checking it first is recommended ([Verify the download](#verify-the-download)).

   | Where | File |
   |---|---|
   | Windows 10 · 11 · Server 2016 or later (x64) | `remedy-windows-x64.zip` |
   | Linux x86_64 — RHEL family · Debian · Ubuntu · Alpine | `remedy-linux-x64.tar.gz` |

2. **Run** it on a local disk of each PC or server (for example `C:\remedy` · `/root/remedy`).
   - **Windows** — unpack the zip with *Extract All* and double-click `remedy.exe`. If it opens without administrator
     rights, pick **1. Reopen as administrator** and click [Yes] in the User Account Control window.
   - **Linux**

     ```sh
     tar -xzf remedy-linux-x64.tar.gz && cd remedy-linux-x64
     sudo ./remedy
     ```

3. **Pick 1. Quick scan.** If it finds something to treat, the same screen offers **Treat everything found**. To include
   whole disks, pick **2. Full scan** (it can take a long time).

![Quick scan results and next steps](docs/images/screens/en/scan.svg)

> Quarantined files and treatment records stay in the `state` folder next to the program — if you delete that folder
> after a treatment, it can no longer be undone.

The screens are in Korean on a Korean system and in English everywhere else; start it with `--lang en` or `--lang ko` to
choose.

## Treat and undo

A treatment lists everything it will change and starts only after you approve:

![Treat everything found — the changes, shown before you approve](docs/images/screens/en/treat.svg)

*Undo a treatment* puts back what the treatment removed:

![Undo a treatment — the result](docs/images/screens/en/restore.svg)

*The screens on this page are the latest release's own output on a test machine with a harmless demo infection,
captured again at every release.*

<a id="다루는-위협"></a>

## Threats covered

> 한국어: [다루는 위협](README.ko.md#다루는-위협)

<!-- threats:begin — `cargo xtask threats --write` 가 룰에서 만든다. 손으로 고치지 않는다 -->
| Rule | What it does | Windows | Linux | Reference |
|---|---|---|---|---|
| Apache HTTP/2 check (CVE-2026-119618) | Finds only | `apache-http2-check-windows` 0.1.2 | `apache-http2-check-linux` 0.1.3 | [httpd.apache.org](https://httpd.apache.org/security/vulnerabilities_24.html) |
| EvilAI (Locust) Removal | Finds and removes it (can be restored) | `evilai-locust` 0.2.1 | — | [www.virustotal.com](https://www.virustotal.com/gui/search/engines%3Ameadowlocust) |
| Java4Shell check (CVE-2026-114938) | Finds only | `java4shell-check-windows` 0.3.1 | `java4shell-check-linux` 0.3.1 | [openjdk.org](https://openjdk.org/groups/vulnerability/advisories/2026-11-17) |
| LeaderboardCoup check (detect only, malicious AI skills) | Finds only | `leaderboardcoup-1-check-windows` 0.1.2 | `leaderboardcoup-1-check-linux` 0.1.0 | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| LeaderboardCoup Backdoor Removal | Finds and removes it (can be restored) | `leaderboardcoup-2-clean-windows` 0.1.2 | — | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| LeaderboardCoup Infostealer and Skill Removal | Finds and removes it (can be restored) | `leaderboardcoup-3-clean-windows` 0.1.2 | — | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| Log4j check (CVE-2021-44228 and related) | Finds only | `log4j-check` 0.2.2 | `log4j-check` 0.2.2 | [logging.apache.org](https://logging.apache.org/security.html) |
| NemesIIS check (CVE-2026-142748, CVE-2026-105519) | Finds only | `nemesiis-check` 0.1.0 | — | [msrc.microsoft.com](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) |
| NemesIIS compromise check (detect only, CVE-2026-142748, CVE-2026-105519) | Finds only | `nemesiis-compromise-1-check` 0.2.0 | — | [www.microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) |
| nginx2root check (CVE-2026-123007, CVE-2026-123634, CVE-2026-123633, CVE-2026-121810, CVE-2026-113425) | Finds only | `nginx2root-check-windows` 0.1.1 | `nginx2root-check-linux` 0.2.0 | [xint.io](https://xint.io/ko/blog/nginx2root-remote-code-execution) |
| Node2Shell check (CVE-2026-111497) | Finds only | `node2shell-check-windows` 0.4.1 | `node2shell-check-linux` 0.6.2 | [nodejs.org](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases) |
| PHP November security update check (CVE-2026-129474 and 17 more) | Finds only | `php-2026-11-check-windows` 0.1.0 | `php-2026-11-check-linux` 0.2.0 | [www.php.net](https://www.php.net/archive/2026.php) |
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
| NFS2ROOT check (CVE-2026-99362) | Finds only | — | `nfs2root-check` 0.4.0 | [opensec.in](https://opensec.in/blog/nfs2root-cve-2026-99362) |
| OpenSSH check (CVE-2026-123158, Alpine) | Finds only | — | `openssh-musl-check` 0.1.2 | [github.com](https://github.com/advisories/GHSA-4fcc-vm97-gx3x) |
| Post-quantum (PQC) key exchange check (TLS, SSH) | Finds only | — | `pqc-kex-check-linux` 0.1.2 | [openssl-library.org](https://openssl-library.org/news/openssl-3.5-notes/) |
<!-- threats:end -->

<a id="위협별-안내"></a>

## Per-threat guidance

> 한국어: [위협별 안내](README.ko.md#위협별-안내)

What a treatment changes, what you must do and what this tool cannot see differ by threat — they are in
[`docs/위협별-안내.md`](docs/위협별-안내.md) (Korean). When you run it from the menu, the program also shows what you must
do right under the item it found (not in the output of a command-line run). On a machine without internet access, the
same steps are in `plugins/<rule>/RELEASE.md` in the downloaded folder.

<!-- guide:begin — `cargo xtask views --write` 가 docs/위협별-안내.md 의 '안내 표' 줄에서 만든다. 손으로 고치지 않는다 -->
| Threat | OS | Guide |
|---|---|---|
| CWPdoor (Control Web Panel) | Linux | [Guide (Korean)](docs/위협별-안내.md#cwpdoor) |
| Ebury (sshd) | Linux | [Guide (Korean)](docs/위협별-안내.md#ebury) |
| EvilAI(Locust) | Windows | [Guide (Korean)](docs/위협별-안내.md#evilai-locust) |
| WinWyvern (vulnerable NeacSafe64 driver) | Windows | [Guide (Korean)](docs/위협별-안내.md#winwyvern) |
| NemesIIS compromise (IIS and ASP.NET) | Windows | [Guide (Korean)](docs/위협별-안내.md#nemesiis-compromise) |
| LeaderboardCoup (malicious skills.sh skills) | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#leaderboardcoup) |
| Log4j | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#log4j) |
| Java — Java4Shell | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#java4shell) |
| OpenSSH (Alpine) | Linux | [Guide (Korean)](docs/위협별-안내.md#openssh-musl) |
| Apache HTTP/2 | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#apache-http2) |
| nginx — nginx2root | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#nginx2root) |
| Node.js — Node2Shell | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#node2shell) |
| PHP — November security updates (18 CVEs) | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#php-2026-11) |
| PHP — PHP2Shell · session upload progress setting | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#php2shell) |
| Linux kernel NFS server — NFS2ROOT | Linux | [Guide (Korean)](docs/위협별-안내.md#nfs2root) |
| EDK II PXE — server · VM firmware | Linux | [Guide (Korean)](docs/위협별-안내.md#edk2-pxe) |
| Post-quantum cryptography (PQC) — TLS · SSH key exchange | Linux | [Guide (Korean)](docs/위협별-안내.md#pqc-kex) |
| NemesIIS - IIS and ASP.NET December security updates | Windows | [Guide (Korean)](docs/위협별-안내.md#nemesiis) |
| Remote check — web server response headers | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#url-check) |
| Remote check — server key exchange (PQC) | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#pqc-kex-remote) |
| Image files · containers | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#image-container) |
<!-- guide:end -->

## More

<details>
<summary><b>Reading the result line</b></summary>

When a task ends, a result line and **Next** point to where to go on with a menu number. In an item's menu, `0` goes back
to the screen where you choose what to scan, and `0` on that screen quits. Records, program information and the commands
for operators and rule authors are under **More** at the end of the menu.

| Result line | Meaning · what to do |
|---|---|
| No threat was found. | No threat known to that item is on this machine. |
| Threat found, treated | Treated. If you judge it a false positive, undo it with *Undo a treatment*. |
| Threat found, not treated. | You only scanned, or you did not approve. |
| Partial failure | The *failed* lines just above say what could not be done and why — fix the cause, then scan and treat again. |
| Vulnerable. | The check found a vulnerable version — update the listed program to the fixed version and restart the service. |
| Some items are not applied. | A check that looks at whether something is applied found a place where it is not — follow the guidance for the items listed above (fixed version · setting). |
| Review needed | An installation or setting with no basis for a verdict — the *note* lines above say what to check. |
| … not everything could be seen … | Not every place could be checked — the reason is in the *note* lines above. |
| not applicable | The product that item looks at is not on this machine (summary of a quick or full scan). |

</details>

<a id="verify-the-download"></a>

<details>
<summary><b>Verify the download</b></summary>

Put the downloaded file and `SHA256SUMS` from the same release in one folder and check them **before running**.

- **Windows** — in PowerShell, go to the download folder (`cd $HOME\Downloads`) and enter the line below. `True` means it
  is the same file.

  ```powershell
  (Get-FileHash remedy-windows-x64.zip).Hash -eq (Select-String windows SHA256SUMS).Line.Split(' ')[0]
  ```

- **Linux** — `OK` means it is the same file.

  ```sh
  curl -LO https://github.com/ESTsecurity/remedy/releases/latest/download/remedy-linux-x64.tar.gz
  curl -LO https://github.com/ESTsecurity/remedy/releases/latest/download/SHA256SUMS
  grep linux SHA256SUMS | sha256sum -c
  ```

If you get `False` or `FAILED`, **do not run it** — delete it and download again. There are two versions, the **program
version** and the **rules version** (a date); both appear at the top of the screen when it runs.

</details>

<details>
<summary><b>Requirements · what it does not do</b></summary>

- **Administrator rights** — administrator on Windows, root (`sudo`) on Linux. The *remote check* and the image file
  check do not need them.
- **The download folder must be writable** — results (`out`) and treatment records (`state`) are kept in that folder.
  Quick and full scans keep result files only for items that found something or need review.
- It is not a real-time monitor or resident program — you start it when you need it. It has no graphical interface (GUI).
- It covers only the threats in *Threats covered* above. There are no files for 32-bit Windows or ARM Linux.
- **The Windows program is code-signed (Authenticode)** — it checks itself when it starts; on an offline machine without
  the root certificates it only tells you that it could not check. Rules are signed and the program checks that
  signature — a rule folder with a missing or changed signature is not used (exit code 5).
- The program looks for Windows system tools and DLLs only in the system folder, and before it carries out an approved
  treatment plan it checks the plan again against this machine's protection list and limits.

</details>

<details>
<summary><b>Unattended deployment · exit codes</b></summary>

With arguments it runs without the menu (add `--yes` to skip the approval question) and reports the result as an exit
code. An unknown option is not run and ends with 4.

```powershell
.\remedy.exe run --plugin .\plugins\evilai-locust\plugin.yaml --yes
```

```sh
sudo ./remedy run --plugin ./plugins/cwpdoor-2-clean/plugin.yaml --yes
```

| Exit code | Meaning |
|---|---|
| 0 | No threat |
| 1 | Found · treated |
| 2 | Found · not treated (*vulnerable* for check items) |
| 3 | Partial failure |
| 4 | Usage · input error |
| 5 | Stopped by a safety guard (no rights · a rule folder whose signature could not be verified, and so on) |
| 6 | Incomplete observation — cannot declare "no threat" (*review needed* for check items) |
| 7 | Internal error |

For programs that call remedy, what each command's exit codes mean, the result files, `--events` and what may change
between versions are in the [integration contract](docs/연동-계약.md) (Korean).

On Windows, after a treatment, restarting and signing in with an administrator account runs one more scan
automatically. Undo · rescan · reporting · checking a rule's signature (`plugin verify`) · in-house rules are in the
[operator guide](docs/operator.md) (Korean).

</details>

## Documentation

The documents are in Korean.

| Who | Where |
|---|---|
| People who **use** it | [Operator guide](docs/operator.md) (deployment · running · undo · reporting) · [Per-threat guidance](docs/위협별-안내.md) · [Update history](docs/업데이트-내역.md) · [How the screens look](docs/design/콘솔은-이렇게-보인다.md) |
| People who **make** it | **Publishing a rule for a new threat, even the first time** — [one-page *first time* guide](docs/긴급-대응.md#처음-하는-사람--한-장) · [Overall picture](docs/remedy-전체-그림.md) · [Writing rules](docs/plugin-guide/README.md) · [Changing the core · release](docs/개발-안내.md) · [Handling issues](docs/이슈-처리.md) |

## Support · reporting

- **Bugs · false positives · requests to support a threat** — open an [issue](https://github.com/ESTsecurity/remedy/issues/new/choose)
  with the matching form. **Issues are public** — mask user names and host names, and do not attach files to issues.
- **Files** — send the report bundle made with *Collect what to attach to a report* in the menu and the result files,
  with the issue number, to the contact at the organization that gave you this tool, or to `security@estsecurity.com` if
  you downloaded it from GitHub yourself. **A report bundle contains paths, host names and user names unmasked** — do
  not post it anywhere public.
- **Security vulnerabilities** — do not open a public issue; use the reporting path in [`SECURITY.md`](SECURITY.md).
- **Contributions** — this is proprietary software maintained by ESTsecurity, so outside contributions (pull requests)
  are not accepted.

## License

Copyright ESTsecurity. All rights reserved. — proprietary license ([`LICENSE`](LICENSE)). The repository is public, but it
is not open source.
