# remedy — ESTsecurity 专杀工具

![ESTsecurity remedy — 多平台恶意软件查找与清除工具](docs/images/readme-banner.png)

[English](README.md) · [한국어](README.ko.md) · **简体中文** · [日本語](README.ja.md)

[![CI](https://github.com/ESTsecurity/remedy/actions/workflows/ci.yml/badge.svg)](https://github.com/ESTsecurity/remedy/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/ESTsecurity/remedy?label=latest&display_name=release)](https://github.com/ESTsecurity/remedy/releases/latest)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20x64-informational)
![License](https://img.shields.io/badge/license-proprietary-lightgrey)

无需安装即可运行，用于**查找、清除并可撤销**特定威胁的专杀工具。支持 Windows 和 Linux。

![选择扫描项目的第一个界面](docs/images/screens/en/menu.svg)

- **先展示，后更改** — 扫描不会更改任何内容。清除前会列出所有将要更改的内容，经您批准后才开始。
- **可以撤销** — 删除的文件会先隔离保存，可通过菜单中的 *Undo a treatment* 恢复。
- **不进行网络通信** — 扫描与清除程序不含网络功能，可直接在隔离网络中使用。只有*远程检查*项目通过单独附带的 `remedy-net` 使用网络，选择前会告知您。
- **只使用已签名的规则** — 程序使用内置的公钥验证所有规则的签名。

## 快速开始

1. **下载** — 从[最新版本](https://github.com/ESTsecurity/remedy/releases/latest)下载适合使用环境的一个文件。一个文件包含程序及该操作系统的全部规则。建议运行前先校验（[校验下载的文件](#校验下载的文件)）。

   | 使用环境 | 文件 |
   |---|---|
   | Windows 10 · 11 · Server 2016 及以上 (x64) | `remedy-windows-x64.zip` |
   | Linux x86_64 — RHEL 系列 · Debian · Ubuntu · Alpine | `remedy-linux-x64.tar.gz` |

2. **运行** — 请在每台 PC 或服务器的本地磁盘上解压并运行（例如 `C:\remedy` · `/root/remedy`）。
   - **Windows** — 用“全部解压缩”解压 zip，然后双击 `remedy.exe`。如果没有以管理员权限打开，请在第一个界面选择 **1. Reopen as administrator**，并在“用户帐户控制”窗口中点击 [是]。
   - **Linux**

     ```sh
     tar -xzf remedy-linux-x64.tar.gz && cd remedy-linux-x64
     sudo ./remedy
     ```

3. **选择 1. Quick scan。** 如果发现需要清除的内容，同一界面会提供 **Treat everything found**，可一次全部清除。如需扫描整个磁盘，请选择 **2. Full scan**（可能需要较长时间）。

![快速扫描结果与后续操作](docs/images/screens/en/scan.svg)

> 隔离的文件和清除记录保存在程序所在文件夹的 `state` 中 — 清除后如果删除该文件夹，将无法撤销。

程序在韩语系统上显示韩语界面，在其他系统上显示英语界面。如需指定，请加上 `--lang en` 或 `--lang ko` 启动。

## 清除与撤销

清除前会列出所有将要更改的内容，经您批准后才开始：

![Treat everything found — 批准前列出的更改](docs/images/screens/en/treat.svg)

*Undo a treatment* 会把清除时删除的内容恢复原位：

![Undo a treatment — 结果](docs/images/screens/en/restore.svg)

*本页的界面是最新版本在测试机（无害的演示感染）上的实际输出，每次发布时都会重新获取。*

## 涵盖的威胁

<!-- threats:begin — `cargo xtask threats --write` 가 룰에서 만든다. 손으로 고치지 않는다 -->
| 规则 | 作用 | Windows | Linux | 参考 |
|---|---|---|---|---|
| Apache HTTP/2 check (CVE-2026-119618) | 仅查找 | `apache-http2-check-windows` 0.1.2 | `apache-http2-check-linux` 0.1.3 | [httpd.apache.org](https://httpd.apache.org/security/vulnerabilities_24.html) |
| EvilAI (Locust) Removal | 查找并清除（可恢复） | `evilai-locust` 0.2.1 | — | [www.virustotal.com](https://www.virustotal.com/gui/search/engines%3Ameadowlocust) |
| Java4Shell check (CVE-2026-114938) | 仅查找 | `java4shell-check-windows` 0.3.1 | `java4shell-check-linux` 0.3.1 | [openjdk.org](https://openjdk.org/groups/vulnerability/advisories/2026-11-17) |
| LeaderboardCoup check (detect only, malicious AI skills) | 仅查找 | `leaderboardcoup-1-check-windows` 0.1.1 | `leaderboardcoup-1-check-linux` 0.1.0 | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| LeaderboardCoup Backdoor Removal | 查找并清除（可恢复） | `leaderboardcoup-2-clean-windows` 0.1.1 | — | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| LeaderboardCoup Infostealer and Skill Removal | 查找并清除（可恢复） | `leaderboardcoup-3-clean-windows` 0.1.1 | — | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| Log4j check (CVE-2021-44228 and related) | 仅查找 | `log4j-check` 0.2.2 | `log4j-check` 0.2.2 | [logging.apache.org](https://logging.apache.org/security.html) |
| NemesIIS check (CVE-2026-142748, CVE-2026-105519) | 仅查找 | `nemesiis-check` 0.1.0 | — | [msrc.microsoft.com](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) |
| NemesIIS compromise check (detect only, CVE-2026-142748, CVE-2026-105519) | 仅查找 | `nemesiis-compromise-1-check` 0.2.0 | — | [www.microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) |
| nginx2root check (CVE-2026-123007, CVE-2026-123634, CVE-2026-123633, CVE-2026-121810, CVE-2026-113425) | 仅查找 | `nginx2root-check-windows` 0.1.1 | `nginx2root-check-linux` 0.2.0 | [xint.io](https://xint.io/ko/blog/nginx2root-remote-code-execution) |
| Node2Shell check (CVE-2026-111497) | 仅查找 | `node2shell-check-windows` 0.4.1 | `node2shell-check-linux` 0.6.2 | [nodejs.org](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases) |
| PHP November security update check (CVE-2026-129474 and 17 more) | 仅查找 | `php-2026-11-check-windows` 0.1.0 | `php-2026-11-check-linux` 0.2.0 | [www.php.net](https://www.php.net/archive/2026.php) |
| PHP session upload progress setting check (CVE-2026-115560) | 仅查找 | `php-session-check-windows` 0.5.1 | `php-session-check-linux` 0.6.3 | [www.php.net](https://www.php.net/archive/2026.php) |
| PHP2Shell check (CVE-2026-109618, 109619) | 仅查找 | `php2shell-check-windows` 0.4.3 | `php2shell-check-linux` 0.6.6 | [www.php.net](https://www.php.net/archive/2026.php) |
| PHP2Shell · Apache HTTP/2 remote check (web server headers) | 从外部检查您输入的地址上的服务器（使用网络） | `php2shell-url-check` 0.2.0 | `php2shell-url-check` 0.2.0 | [www.php.net](https://www.php.net/archive/2026.php) |
| Post-quantum (PQC) key exchange remote check | 从外部检查您输入的地址上的服务器（使用网络） | `pqc-kex-remote-check` 0.2.0 | `pqc-kex-remote-check` 0.2.0 | [openssl-library.org](https://openssl-library.org/news/openssl-3.5-notes/) |
| WinWyvern check (detect only, CVE-2025-45737) | 仅查找 | `winwyvern-1-check` 0.1.1 | — | [asec.ahnlab.com](https://asec.ahnlab.com/ko/96707/) |
| WinWyvern Removal (CVE-2025-45737) | 查找并清除（可恢复） | `winwyvern-2-clean` 0.2.1 | — | [asec.ahnlab.com](https://asec.ahnlab.com/ko/96707/) |
| CWPdoor check (detect only) | 仅查找 | — | `cwpdoor-1-check` 0.1.3 | [blog.xlab.qianxin.com](https://blog.xlab.qianxin.com/cwpdoor-the-invisible-backdoor-living-inside-control-web-panel/) |
| CWPdoor Removal | 查找并清除（可恢复） | — | `cwpdoor-2-clean` 0.1.3 | [blog.xlab.qianxin.com](https://blog.xlab.qianxin.com/cwpdoor-the-invisible-backdoor-living-inside-control-web-panel/) |
| Ebury check (detect only) | 仅查找 | — | `ebury-check` 0.2.1 | [www.welivesecurity.com](https://www.welivesecurity.com/en/eset-research/ebury-alive-unseen-400k-linux-servers-compromised-cryptotheft-financial-gain/) |
| EDK II PXE check - server firmware and OVMF VM firmware (CVE-2026-97631) | 仅查找 | — | `edk2-pxe-check-linux` 0.3.0 | [github.com](https://github.com/tianocore/edk2/security/advisories/GHSA-99cj-7hg9-mp4m) |
| NFS2ROOT check (CVE-2026-99362) | 仅查找 | — | `nfs2root-check` 0.4.0 | [opensec.in](https://opensec.in/blog/nfs2root-cve-2026-99362) |
| OpenSSH check (CVE-2026-123158, Alpine) | 仅查找 | — | `openssh-musl-check` 0.1.2 | [github.com](https://github.com/advisories/GHSA-4fcc-vm97-gx3x) |
| Post-quantum (PQC) key exchange check (TLS, SSH) | 仅查找 | — | `pqc-kex-check-linux` 0.1.2 | [openssl-library.org](https://openssl-library.org/news/openssl-3.5-notes/) |
<!-- threats:end -->

## 各威胁指南

清除会更改什么、必须做的事以及本工具无法检查的内容因威胁而异 — 见 [`docs/위협별-안내.md`](docs/위협별-안내.md)（韩语）。通过菜单运行时，对于有必须做的事的威胁，程序也会在发现的项目正下方显示（命令行运行的输出中不显示）。在无法访问互联网的环境中，下载文件夹中的 `plugins/<规则>/RELEASE.md` 有相同的步骤。

<!-- guide:begin — `cargo xtask views --write` 가 docs/위협별-안내.md 의 '안내 표' 줄에서 만든다. 손으로 고치지 않는다 -->
| 威胁 | OS | 指南 |
|---|---|---|
| CWPdoor (Control Web Panel) | Linux | [指南（韩语）](docs/위협별-안내.md#cwpdoor) |
| Ebury (sshd) | Linux | [指南（韩语）](docs/위협별-안내.md#ebury) |
| EvilAI(Locust) | Windows | [指南（韩语）](docs/위협별-안내.md#evilai-locust) |
| WinWyvern (vulnerable NeacSafe64 driver) | Windows | [指南（韩语）](docs/위협별-안내.md#winwyvern) |
| NemesIIS compromise (IIS and ASP.NET) | Windows | [指南（韩语）](docs/위협별-안내.md#nemesiis-compromise) |
| LeaderboardCoup (malicious skills.sh skills) | Windows · Linux | [指南（韩语）](docs/위협별-안내.md#leaderboardcoup) |
| Log4j | Windows · Linux | [指南（韩语）](docs/위협별-안내.md#log4j) |
| Java — Java4Shell | Windows · Linux | [指南（韩语）](docs/위협별-안내.md#java4shell) |
| OpenSSH (Alpine) | Linux | [指南（韩语）](docs/위협별-안내.md#openssh-musl) |
| Apache HTTP/2 | Windows · Linux | [指南（韩语）](docs/위협별-안내.md#apache-http2) |
| nginx — nginx2root | Windows · Linux | [指南（韩语）](docs/위협별-안내.md#nginx2root) |
| Node.js — Node2Shell | Windows · Linux | [指南（韩语）](docs/위협별-안내.md#node2shell) |
| PHP — November security updates (18 CVEs) | Windows · Linux | [指南（韩语）](docs/위협별-안내.md#php-2026-11) |
| PHP — PHP2Shell · session upload progress setting | Windows · Linux | [指南（韩语）](docs/위협별-안내.md#php2shell) |
| Linux kernel NFS server — NFS2ROOT | Linux | [指南（韩语）](docs/위협별-안내.md#nfs2root) |
| EDK II PXE — server · VM firmware | Linux | [指南（韩语）](docs/위협별-안내.md#edk2-pxe) |
| Post-quantum cryptography (PQC) — TLS · SSH key exchange | Linux | [指南（韩语）](docs/위협별-안내.md#pqc-kex) |
| NemesIIS - IIS and ASP.NET December security updates | Windows | [指南（韩语）](docs/위협별-안내.md#nemesiis) |
| Remote check — web server response headers | Windows · Linux | [指南（韩语）](docs/위협별-안내.md#url-check) |
| Remote check — server key exchange (PQC) | Windows · Linux | [指南（韩语）](docs/위협별-안내.md#pqc-kex-remote) |
| Image files · containers | Windows · Linux | [指南（韩语）](docs/위협별-안내.md#image-container) |
<!-- guide:end -->

## 更多

<details>
<summary><b>阅读结果行</b></summary>

任务结束后，结果行和 **Next** 会用菜单编号告诉您接下来去哪里。在所选项目的菜单中，`0` 返回选择扫描项目的界面，该界面中的 `0` 为退出。记录、程序信息以及运维人员和规则编写者使用的命令位于菜单末尾的 **More** 中。

| 结果行 | 含义 · 要做的事 |
|---|---|
| No threat was found. | 本机上没有该项目已知的威胁。 |
| Threat found, treated | 已清除。如果判断为误报，请通过 *Undo a treatment* 撤销。 |
| Threat found, not treated. | 只进行了扫描，或者您没有批准。 |
| Partial failure | 正上方的 *failed* 行说明了哪些操作未能完成及其原因 — 解决原因后重新扫描并清除。 |
| Vulnerable. | 检查项目发现了存在漏洞的版本 — 请将所列程序升级到已修复的版本，并重启服务。 |
| Some items are not applied. | 检查是否已应用的检查项目发现了未应用的位置 — 请按照上方所列项目的指南（已修复的版本 · 设置）操作。 |
| Review needed | 没有判定依据的安装或设置 — 上方的 *note* 行说明需要确认什么。 |
| … not everything could be seen … | 未能检查所有应检查的位置 — 原因见上方的 *note* 行。 |
| not applicable | 该项目检查的产品不在本机上（快速扫描 · 全面扫描的摘要）。 |

</details>

<a id="校验下载的文件"></a>

<details>
<summary><b>校验下载的文件</b></summary>

请将下载的文件和同一版本中的 `SHA256SUMS` 放在同一个文件夹中，并在**运行前**校验。

- **Windows** — 在 PowerShell 中进入下载文件夹（`cd $HOME\Downloads`），输入下面一行。结果为 `True` 即为同一文件。

  ```powershell
  (Get-FileHash remedy-windows-x64.zip).Hash -eq (Select-String windows SHA256SUMS).Line.Split(' ')[0]
  ```

- **Linux** — 结果为 `OK` 即为同一文件。

  ```sh
  curl -LO https://github.com/ESTsecurity/remedy/releases/latest/download/remedy-linux-x64.tar.gz
  curl -LO https://github.com/ESTsecurity/remedy/releases/latest/download/SHA256SUMS
  grep linux SHA256SUMS | sha256sum -c
  ```

如果出现 `False` 或 `FAILED`，**请勿运行**，删除后重新下载。版本有两个：**程序版本**和**规则版本**（日期）。运行时两者都会显示在界面顶部。

</details>

<details>
<summary><b>系统要求 · 不做的事</b></summary>

- **管理员权限** — Windows 需要管理员权限，Linux 需要 root（`sudo`）。*远程检查*和镜像文件检查不需要权限。
- **下载文件夹必须可写** — 结果（`out`）和清除记录（`state`）保存在该文件夹中。快速扫描和全面扫描只保留有发现或需要确认的项目的结果文件。
- 不是实时监控或常驻程序 — 是在需要时启动使用的工具。没有图形界面（GUI）。
- 只处理上方*涵盖的威胁*表中的威胁。不提供 32 位 Windows 和 ARM Linux 版本。
- **Windows 程序带有代码签名（Authenticode）** — 程序启动时会自行校验；在没有根证书的离线计算机上，只会提示无法校验。规则已签名，程序会验证该签名 — 签名缺失或被更改的规则文件夹不会被使用（退出代码 5）。
- 程序只在系统文件夹中查找 Windows 系统工具和 DLL，并在执行已批准的清除计划之前，再次根据本机的保护列表和上限检查该计划。

</details>

<details>
<summary><b>无人值守部署 · 退出代码</b></summary>

带参数运行时不显示菜单（如不希望询问批准，请加上 `--yes`），并以退出代码报告结果。未知选项不会执行，并以 4 结束。

```powershell
.\remedy.exe run --plugin .\plugins\evilai-locust\plugin.yaml --yes
```

```sh
sudo ./remedy run --plugin ./plugins/cwpdoor-2-clean/plugin.yaml --yes
```

| 退出代码 | 含义 |
|---|---|
| 0 | 无威胁 |
| 1 | 发现 · 已清除 |
| 2 | 发现 · 未清除（检查项目为*存在漏洞*） |
| 3 | 部分失败 |
| 4 | 用法 · 输入错误 |
| 5 | 被安全保护中止（无权限 · 无法验证签名的规则文件夹等） |
| 6 | 观测不完整 — 无法断定“无威胁”（检查项目为*需要确认*） |
| 7 | 内部错误 |

从程序调用时的约定（各命令的退出代码 · 结果文件 · `--events` · 版本之间会变化的内容）见[集成约定](docs/연동-계약.md)（韩语）。

在 Windows 上，清除后重启并以管理员帐户登录时，会自动再扫描一次。撤销 · 重新扫描 · 报告 · 规则签名验证（`plugin verify`）· 内部规则见[运维指南](docs/operator.md)（韩语）。

</details>

## 文档

文档为韩语。

| 对象 | 位置 |
|---|---|
| **使用**的人 | [运维指南](docs/operator.md)（部署 · 运行 · 撤销 · 报告） · [各威胁指南](docs/위협별-안내.md) · [更新记录](docs/업데이트-내역.md) · [界面说明](docs/design/콘솔은-이렇게-보인다.md) |
| **开发**的人 | **收到威胁后发布规则的人（即使是第一次）** — [“第一次”一页指南](docs/긴급-대응.md#처음-하는-사람--한-장) · [整体结构](docs/remedy-전체-그림.md) · [编写规则](docs/plugin-guide/README.md) · [修改核心 · 发布](docs/개발-안내.md) · [处理 Issue](docs/이슈-처리.md) |

## 支持 · 报告

- **错误 · 误报 · 威胁支持请求** — 请在 [Issues](https://github.com/ESTsecurity/remedy/issues/new/choose) 中选择相应的模板提交。**Issue 是公开的** — 请隐去用户名和主机名，并且不要在 Issue 中附加文件。
- **文件** — 用菜单中的 *Collect what to attach to a report* 生成的报告包和结果文件，请注明 Issue 编号，发送给向您提供本工具的组织的负责人；如果您直接从 GitHub 下载，请发送至 `security@estsecurity.com`。**报告包中的路径、主机名和用户名未经隐去** — 请勿发布到公开场所。
- **安全漏洞** — 请不要提交公开 Issue，请通过 [`SECURITY.md`](SECURITY.md) 中的报告途径发送。
- **贡献** — 本软件是由 ESTsecurity 维护的专有软件，不接受外部贡献（Pull Request）。

## 许可

Copyright ESTsecurity. All rights reserved. — 专有许可（[`LICENSE`](LICENSE)）。仓库是公开的，但不是开源软件。
