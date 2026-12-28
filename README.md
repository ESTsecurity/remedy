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
| Product · kind | What it does | Windows | Linux |
|---|---|---|---|
| Malware treatment | Finds and removes it (can be restored) | 4 | 1 |
| Malware detection | Finds only | 3 | 3 |
| Remote checks of a web server address | Checks the server at the address you enter, from outside (uses the network) | 1 | 1 |
| Server key exchange (PQC) remote check | Checks the server at the address you enter, from outside (uses the network) | 1 | 1 |
| Apache HTTP Server | Finds only | 1 | 1 |
| CatDV Server | Finds only | 1 | 1 |
| EDK II | Finds only | — | 1 |
| Java | Finds only | 1 | 1 |
| Linux kernel | Finds only | — | 1 |
| Log4j | Finds only | 1 | 1 |
| Microsoft IIS | Finds only | 1 | — |
| nginx | Finds only | 1 | 1 |
| Node.js | Finds only | 1 | 1 |
| OpenSSH | Finds only | — | 1 |
| OpenSSL · OpenSSH | Finds only | — | 1 |
| PHP | Finds only | 3 | 3 |

Each rule's name, version and reference: [full list](docs/threats.md)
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
| CatDV Server - December emergency security update | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#catdv) |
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
