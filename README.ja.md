# remedy — ESTsecurity 専用駆除ツール

![ESTsecurity remedy — マルチプラットフォーム対応のマルウェア検出・駆除ツール](docs/images/readme-banner.png)

[English](README.md) · [한국어](README.ko.md) · [简体中文](README.zh-CN.md) · **日本語**

[![CI](https://github.com/ESTsecurity/remedy/actions/workflows/ci.yml/badge.svg)](https://github.com/ESTsecurity/remedy/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/ESTsecurity/remedy?label=latest&display_name=release)](https://github.com/ESTsecurity/remedy/releases/latest)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20x64-informational)
![License](https://img.shields.io/badge/license-proprietary-lightgrey)

インストール不要で実行でき、特定の脅威を**検出・駆除し、元に戻せる**専用駆除ツールです。Windows と Linux で使えます。

![スキャンする項目を選ぶ最初の画面](docs/images/screens/en/menu.svg)

- **変更する前にお見せします** — スキャンは何も変更しません。駆除は変更する内容をすべて表示し、承認を得てから始めます。
- **元に戻せます** — 削除したファイルは隔離して保管し、メニューの *Undo a treatment* で元に戻せます。
- **通信しません** — スキャン・駆除のプログラムにはネットワーク機能がないため、閉域網でもそのまま使えます。ネットワークを使うのは*リモートチェック*の項目だけで、別に同梱した `remedy-net` が担当し、選ぶ前にお知らせします。
- **署名されたルールだけを使います** — プログラムに組み込まれた公開鍵で、すべてのルールの署名を確認します。

## クイックスタート

1. **ダウンロード** — [最新リリース](https://github.com/ESTsecurity/remedy/releases/latest)から、使う環境に合ったファイルを 1 つダウンロードします。1 つのファイルに、プログラムとその OS のルールがすべて入っています。実行する前の確認をお勧めします（[ダウンロードしたファイルの確認](#ダウンロードしたファイルの確認)）。

   | 使う環境 | ファイル |
   |---|---|
   | Windows 10 · 11 · Server 2016 以降 (x64) | `remedy-windows-x64.zip` |
   | Linux x86_64 — RHEL 系 · Debian · Ubuntu · Alpine | `remedy-linux-x64.tar.gz` |

2. **実行** — PC・サーバーごとに、そのマシンのローカルディスクに展開して実行します（例: `C:\remedy` · `/root/remedy`）。
   - **Windows** — zip を「すべて展開」で展開し、`remedy.exe` をダブルクリックします。管理者権限なしで開いた場合は、最初の画面で **1. Reopen as administrator** を選び、ユーザーアカウント制御の画面で [はい] を押します。
   - **Linux**

     ```sh
     tar -xzf remedy-linux-x64.tar.gz && cd remedy-linux-x64
     sudo ./remedy
     ```

3. **1. Quick scan を選びます。** 駆除するものが見つかると、同じ画面の **Treat everything found** でまとめて駆除できます。ディスク全体まで調べるには **2. Full scan** です（時間がかかることがあります）。

![クイックスキャンの結果と次にすること](docs/images/screens/en/scan.svg)

> 隔離したファイルと駆除の記録はプログラムのフォルダーの `state` に残ります — 駆除後にそのフォルダーを削除すると、元に戻せなくなります。

プログラムは韓国語のシステムでは韓国語の画面を、それ以外では英語の画面を表示します。指定するには `--lang en` または `--lang ko` を付けて起動します。

## 駆除と元に戻す

駆除は変更する内容をすべて表示し、承認を得てから始めます：

![Treat everything found — 承認の前に表示する変更](docs/images/screens/en/treat.svg)

*Undo a treatment* は、駆除で削除したものを元の場所に戻します：

![Undo a treatment — 結果](docs/images/screens/en/restore.svg)

*このページの画面は、最新リリースがテスト用マシン（無害なデモ感染）で実際に出した画面で、リリースのたびに取り直します。*

## 対応する脅威

<!-- threats:begin — `cargo xtask threats --write` 가 룰에서 만든다. 손으로 고치지 않는다 -->
| ルール | 動作 | Windows | Linux | 参考 |
|---|---|---|---|---|
| Apache HTTP/2 check (CVE-2026-119618) | 検出のみ | `apache-http2-check-windows` 0.1.2 | `apache-http2-check-linux` 0.1.3 | [httpd.apache.org](https://httpd.apache.org/security/vulnerabilities_24.html) |
| EvilAI (Locust) Removal | 検出して駆除します（復元できます） | `evilai-locust` 0.2.1 | — | [www.virustotal.com](https://www.virustotal.com/gui/search/engines%3Ameadowlocust) |
| Java4Shell check (CVE-2026-114938) | 検出のみ | `java4shell-check-windows` 0.3.1 | `java4shell-check-linux` 0.3.1 | [openjdk.org](https://openjdk.org/groups/vulnerability/advisories/2026-11-17) |
| LeaderboardCoup check (detect only, malicious AI skills) | 検出のみ | `leaderboardcoup-1-check-windows` 0.1.2 | `leaderboardcoup-1-check-linux` 0.1.0 | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| LeaderboardCoup Backdoor Removal | 検出して駆除します（復元できます） | `leaderboardcoup-2-clean-windows` 0.1.2 | — | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| LeaderboardCoup Infostealer and Skill Removal | 検出して駆除します（復元できます） | `leaderboardcoup-3-clean-windows` 0.1.2 | — | [research.jfrog.com](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) |
| Log4j check (CVE-2021-44228 and related) | 検出のみ | `log4j-check` 0.2.2 | `log4j-check` 0.2.2 | [logging.apache.org](https://logging.apache.org/security.html) |
| NemesIIS check (CVE-2026-142748, CVE-2026-105519) | 検出のみ | `nemesiis-check` 0.1.0 | — | [msrc.microsoft.com](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) |
| NemesIIS compromise check (detect only, CVE-2026-142748, CVE-2026-105519) | 検出のみ | `nemesiis-compromise-1-check` 0.2.0 | — | [www.microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) |
| nginx2root check (CVE-2026-123007, CVE-2026-123634, CVE-2026-123633, CVE-2026-121810, CVE-2026-113425) | 検出のみ | `nginx2root-check-windows` 0.1.1 | `nginx2root-check-linux` 0.2.0 | [xint.io](https://xint.io/ko/blog/nginx2root-remote-code-execution) |
| Node2Shell check (CVE-2026-111497) | 検出のみ | `node2shell-check-windows` 0.4.1 | `node2shell-check-linux` 0.6.2 | [nodejs.org](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases) |
| PHP November security update check (CVE-2026-129474 and 17 more) | 検出のみ | `php-2026-11-check-windows` 0.1.0 | `php-2026-11-check-linux` 0.2.0 | [www.php.net](https://www.php.net/archive/2026.php) |
| PHP session upload progress setting check (CVE-2026-115560) | 検出のみ | `php-session-check-windows` 0.5.1 | `php-session-check-linux` 0.6.3 | [www.php.net](https://www.php.net/archive/2026.php) |
| PHP2Shell check (CVE-2026-109618, 109619) | 検出のみ | `php2shell-check-windows` 0.4.3 | `php2shell-check-linux` 0.6.6 | [www.php.net](https://www.php.net/archive/2026.php) |
| PHP2Shell · Apache HTTP/2 remote check (web server headers) | 入力したアドレスのサーバーを外部から確認します（ネットワークを使用） | `php2shell-url-check` 0.2.0 | `php2shell-url-check` 0.2.0 | [www.php.net](https://www.php.net/archive/2026.php) |
| Post-quantum (PQC) key exchange remote check | 入力したアドレスのサーバーを外部から確認します（ネットワークを使用） | `pqc-kex-remote-check` 0.2.0 | `pqc-kex-remote-check` 0.2.0 | [openssl-library.org](https://openssl-library.org/news/openssl-3.5-notes/) |
| WinWyvern check (detect only, CVE-2025-45737) | 検出のみ | `winwyvern-1-check` 0.1.1 | — | [asec.ahnlab.com](https://asec.ahnlab.com/ko/96707/) |
| WinWyvern Removal (CVE-2025-45737) | 検出して駆除します（復元できます） | `winwyvern-2-clean` 0.2.1 | — | [asec.ahnlab.com](https://asec.ahnlab.com/ko/96707/) |
| CWPdoor check (detect only) | 検出のみ | — | `cwpdoor-1-check` 0.1.3 | [blog.xlab.qianxin.com](https://blog.xlab.qianxin.com/cwpdoor-the-invisible-backdoor-living-inside-control-web-panel/) |
| CWPdoor Removal | 検出して駆除します（復元できます） | — | `cwpdoor-2-clean` 0.1.3 | [blog.xlab.qianxin.com](https://blog.xlab.qianxin.com/cwpdoor-the-invisible-backdoor-living-inside-control-web-panel/) |
| Ebury check (detect only) | 検出のみ | — | `ebury-check` 0.2.1 | [www.welivesecurity.com](https://www.welivesecurity.com/en/eset-research/ebury-alive-unseen-400k-linux-servers-compromised-cryptotheft-financial-gain/) |
| EDK II PXE check - server firmware and OVMF VM firmware (CVE-2026-97631) | 検出のみ | — | `edk2-pxe-check-linux` 0.3.0 | [github.com](https://github.com/tianocore/edk2/security/advisories/GHSA-99cj-7hg9-mp4m) |
| NFS2ROOT check (CVE-2026-99362) | 検出のみ | — | `nfs2root-check` 0.4.0 | [opensec.in](https://opensec.in/blog/nfs2root-cve-2026-99362) |
| OpenSSH check (CVE-2026-123158, Alpine) | 検出のみ | — | `openssh-musl-check` 0.1.2 | [github.com](https://github.com/advisories/GHSA-4fcc-vm97-gx3x) |
| Post-quantum (PQC) key exchange check (TLS, SSH) | 検出のみ | — | `pqc-kex-check-linux` 0.1.2 | [openssl-library.org](https://openssl-library.org/news/openssl-3.5-notes/) |
<!-- threats:end -->

## 脅威別ガイド

駆除で変わること・必ず行うこと・このツールが確認できないことは脅威ごとに異なります — [`docs/위협별-안내.md`](docs/위협별-안내.md)（韓国語）にあります。メニューから実行すると、必ず行うことがある脅威は、見つけた項目のすぐ下にも表示します（コマンドラインで実行した出力には表示されません）。インターネットにつながらない環境では、ダウンロードしたフォルダーの `plugins/<ルール>/RELEASE.md` に同じ手順があります。

<!-- guide:begin — `cargo xtask views --write` 가 docs/위협별-안내.md 의 '안내 표' 줄에서 만든다. 손으로 고치지 않는다 -->
| 脅威 | OS | ガイド |
|---|---|---|
| CWPdoor (Control Web Panel) | Linux | [ガイド（韓国語）](docs/위협별-안내.md#cwpdoor) |
| Ebury (sshd) | Linux | [ガイド（韓国語）](docs/위협별-안내.md#ebury) |
| EvilAI(Locust) | Windows | [ガイド（韓国語）](docs/위협별-안내.md#evilai-locust) |
| WinWyvern (vulnerable NeacSafe64 driver) | Windows | [ガイド（韓国語）](docs/위협별-안내.md#winwyvern) |
| NemesIIS compromise (IIS and ASP.NET) | Windows | [ガイド（韓国語）](docs/위협별-안내.md#nemesiis-compromise) |
| LeaderboardCoup (malicious skills.sh skills) | Windows · Linux | [ガイド（韓国語）](docs/위협별-안내.md#leaderboardcoup) |
| Log4j | Windows · Linux | [ガイド（韓国語）](docs/위협별-안내.md#log4j) |
| Java — Java4Shell | Windows · Linux | [ガイド（韓国語）](docs/위협별-안내.md#java4shell) |
| OpenSSH (Alpine) | Linux | [ガイド（韓国語）](docs/위협별-안내.md#openssh-musl) |
| Apache HTTP/2 | Windows · Linux | [ガイド（韓国語）](docs/위협별-안내.md#apache-http2) |
| nginx — nginx2root | Windows · Linux | [ガイド（韓国語）](docs/위협별-안내.md#nginx2root) |
| Node.js — Node2Shell | Windows · Linux | [ガイド（韓国語）](docs/위협별-안내.md#node2shell) |
| PHP — November security updates (18 CVEs) | Windows · Linux | [ガイド（韓国語）](docs/위협별-안내.md#php-2026-11) |
| PHP — PHP2Shell · session upload progress setting | Windows · Linux | [ガイド（韓国語）](docs/위협별-안내.md#php2shell) |
| Linux kernel NFS server — NFS2ROOT | Linux | [ガイド（韓国語）](docs/위협별-안내.md#nfs2root) |
| EDK II PXE — server · VM firmware | Linux | [ガイド（韓国語）](docs/위협별-안내.md#edk2-pxe) |
| Post-quantum cryptography (PQC) — TLS · SSH key exchange | Linux | [ガイド（韓国語）](docs/위협별-안내.md#pqc-kex) |
| NemesIIS - IIS and ASP.NET December security updates | Windows | [ガイド（韓国語）](docs/위협별-안내.md#nemesiis) |
| Remote check — web server response headers | Windows · Linux | [ガイド（韓国語）](docs/위협별-안내.md#url-check) |
| Remote check — server key exchange (PQC) | Windows · Linux | [ガイド（韓国語）](docs/위협별-안내.md#pqc-kex-remote) |
| Image files · containers | Windows · Linux | [ガイド（韓国語）](docs/위협별-안내.md#image-container) |
<!-- guide:end -->

## さらに詳しく

<details>
<summary><b>結果の行の読み方</b></summary>

作業が終わると、結果の行と **Next** がメニュー番号で次の行き先を示します。選んだ項目のメニューでは `0` でスキャンする項目を選ぶ画面に戻り、その画面の `0` で終了します。記録・プログラム情報・運用者とルール作成者向けのコマンドは、メニューの最後の **More** にあります。

| 結果の行 | 意味・すること |
|---|---|
| No threat was found. | その項目が知っている脅威は、このマシンにありません。 |
| Threat found, treated | 駆除しました。誤検知と判断した場合は *Undo a treatment* で元に戻します。 |
| Threat found, not treated. | スキャンだけを行ったか、承認しませんでした。 |
| Partial failure | すぐ上の *failed* の行に、何がなぜできなかったかがあります — 原因を解消してから、もう一度スキャンして駆除します。 |
| Vulnerable. | チェック項目が脆弱なバージョンを見つけました — 記載されたプログラムを修正版に更新し、サービスを再起動します。 |
| Some items are not applied. | 適用の有無を見るチェック項目が、適用されていない箇所を見つけました — 上に記載された項目の案内（修正版・設定）に従います。 |
| Review needed | 判定の根拠がないインストールや設定です — 上の *note* の行に、何を確認するかがあります。 |
| … not everything could be seen … | 見るべき場所をすべて確認できませんでした — 理由は上の *note* の行にあります。 |
| not applicable | その項目が対象とする製品が、このマシンにありません（クイック・フルスキャンの要約）。 |

</details>

<a id="ダウンロードしたファイルの確認"></a>

<details>
<summary><b>ダウンロードしたファイルの確認</b></summary>

ダウンロードしたファイルと、同じリリースの `SHA256SUMS` を 1 つのフォルダーに置き、**実行する前に**確認します。

- **Windows** — PowerShell でダウンロードフォルダーに移動し（`cd $HOME\Downloads`）、次の 1 行を入力します。`True` なら同じファイルです。

  ```powershell
  (Get-FileHash remedy-windows-x64.zip).Hash -eq (Select-String windows SHA256SUMS).Line.Split(' ')[0]
  ```

- **Linux** — `OK` なら同じファイルです。

  ```sh
  curl -LO https://github.com/ESTsecurity/remedy/releases/latest/download/remedy-linux-x64.tar.gz
  curl -LO https://github.com/ESTsecurity/remedy/releases/latest/download/SHA256SUMS
  grep linux SHA256SUMS | sha256sum -c
  ```

`False` や `FAILED` が出た場合は**実行せず**、削除してもう一度ダウンロードしてください。バージョンは 2 つあります — **プログラムのバージョン**と**ルールのバージョン**（日付）。実行すると、画面の一番上に両方が表示されます。

</details>

<details>
<summary><b>動作要件・行わないこと</b></summary>

- **管理者権限** — Windows は管理者、Linux は root（`sudo`）。*リモートチェック*とイメージファイルのチェックは、権限がなくても使えます。
- **ダウンロードしたフォルダーに書き込めること** — 結果（`out`）と駆除の記録（`state`）をそのフォルダーに残します。クイック・フルスキャンは、見つかった項目と確認が必要な項目の結果ファイルだけを残します。
- リアルタイム監視・常駐プログラムではありません — 必要なときに起動して使うツールです。グラフィカルな画面（GUI）はありません。
- 上の*対応する脅威*の表にある脅威だけを扱います。32 ビット Windows・ARM Linux 用のファイルは提供しません。
- **Windows のプログラムはコード署名（Authenticode）されています** — 起動時に自ら確認し、ルート証明書を持たないオフラインのマシンでは、確認できなかったことを知らせるだけです。ルールは署名されており、プログラムがその署名を確認します — 署名がない、または変更されたルールフォルダーは使いません（終了コード 5）。
- プログラムは Windows のシステムツールと DLL をシステムフォルダーでのみ探し、承認された駆除計画を実行する前に、このマシンの保護リストと上限でその計画をもう一度確認します。

</details>

<details>
<summary><b>無人展開・終了コード</b></summary>

引数を渡すとメニューなしで動き（承認を求めないようにするには `--yes`）、結果を終了コードで知らせます。不明なオプションは実行せず、4 で終了します。

```powershell
.\remedy.exe run --plugin .\plugins\evilai-locust\plugin.yaml --yes
```

```sh
sudo ./remedy run --plugin ./plugins/cwpdoor-2-clean/plugin.yaml --yes
```

| 終了コード | 意味 |
|---|---|
| 0 | 脅威なし |
| 1 | 検出・駆除完了 |
| 2 | 検出・駆除せず（チェック項目では*脆弱*） |
| 3 | 一部失敗 |
| 4 | 使い方・入力の誤り |
| 5 | 安全ガードによる中止（権限なし・署名を確認できなかったルールフォルダーなど） |
| 6 | 観測が不完全 — 「脅威なし」と言えない（チェック項目では*確認が必要*） |
| 7 | 内部エラー |

プログラムから呼び出すときの約束（コマンドごとの終了コード・結果ファイル・`--events`・バージョン間で変わるもの）は[連携の約束](docs/연동-계약.md)（韓国語）にあります。

Windows では、駆除後に再起動して管理者アカウントでサインインすると、自動でもう一度スキャンします。元に戻す・再スキャン・報告・ルールの署名確認（`plugin verify`）・社内ルールは[運用者ガイド](docs/operator.md)（韓国語）にあります。

</details>

## ドキュメント

ドキュメントは韓国語です。

| 対象 | 場所 |
|---|---|
| **使う**人 | [運用者ガイド](docs/operator.md)（配布・実行・元に戻す・報告） · [脅威別ガイド](docs/위협별-안내.md) · [更新履歴](docs/업데이트-내역.md) · [画面の見え方](docs/design/콘솔은-이렇게-보인다.md) |
| **作る**人 | **脅威を受けてルールを公開する人（初めてでも）** — [「初めての人」の 1 ページ](docs/긴급-대응.md#처음-하는-사람--한-장) · [全体像](docs/remedy-전체-그림.md) · [ルールを書く](docs/plugin-guide/README.md) · [コアの修正・リリース](docs/개발-안내.md) · [Issue の処理](docs/이슈-처리.md) |

## サポート・報告

- **バグ・誤検知・脅威への対応依頼** — [Issues](https://github.com/ESTsecurity/remedy/issues/new/choose) から該当するテンプレートを選んで投稿してください。**Issue は誰でも見られます** — ユーザー名・ホスト名は伏せて書き、Issue にファイルを添付しないでください。
- **ファイル** — メニューの *Collect what to attach to a report* で作成した報告パッケージと結果ファイルは、Issue 番号を書き添えて、このツールを配布した組織の担当者へ、GitHub から直接ダウンロードした場合は `security@estsecurity.com` へ送ってください。**報告パッケージには、パス・ホスト名・ユーザー名が伏せられずに含まれています** — 公開の場所に載せないでください。
- **セキュリティ脆弱性** — 公開の Issue にはせず、[`SECURITY.md`](SECURITY.md) の報告経路で送ってください。
- **貢献** — ESTsecurity が管理するプロプライエタリソフトウェアのため、外部からの貢献（Pull Request）は受け付けていません。

## ライセンス

Copyright ESTsecurity. All rights reserved. — プロプライエタリライセンスです（[`LICENSE`](LICENSE)）。リポジトリは公開されていますが、オープンソースではありません。
