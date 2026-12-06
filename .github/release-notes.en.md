<!--
  GitHub Release 본문의 영어 틀(2026-12-06) — 본문은 이 틀로 지은 영어 본문이 먼저 서고, 그 아래 접기
  `<details><summary><b>한국어</b></summary>` 안에 한국어 틀(.github/release-notes.md)로 지은 한국어 본문이 그대로 든다.
  자리 표시 · 줄바꿈 규칙 · 1. 의 빠른 검사 · 정밀 검사 문단의 조건은 한국어 틀 머리와 같다 — 두 틀은 절 · 문단의 차례가 같다.
  한쪽을 고치면 다른 쪽도 같은 PR 에서 고친다. 낱말은 README.md(영어)와 화면의 영어 메뉴(crates/remedy-cli/src/guided.rs)와 같게.
  이 영어 본문에는 한글이 없어야 한다(bash ci/release-notes-test.sh 가 지금 위협 표로 본다).
  이 안내 덩어리는 본문에 들어가지 않는다.
-->
## 1. Run

Download the file for your operating system from **Assets**.

| Operating system | File | How to run |
| :--- | :--- | :--- |
| **Windows** 10 · 11 · Server 2016 or later (64-bit) | `remedy-windows-x64.zip` | Unpack it with *Extract All*, then right-click `remedy.exe` and run it as administrator. If it opens without administrator rights, pick **1. Reopen as administrator** on the first screen. |
| **Linux** x86_64 (RHEL family · Debian · Ubuntu · Alpine) | `remedy-linux-x64.tar.gz` | Unpack it with `tar -xzf remedy-linux-x64.tar.gz && cd remedy-linux-x64`, then run `sudo ./remedy`. |

* **1. Quick scan** scans every item except those that look at whole disks and the remote checks. If it finds a threat it can treat, **Treat everything found** treats it all at once (vulnerable versions · settings are not changed — you are told what to do). To scan whole disks, pick **2. Full scan** (it can take a long time).
* **If a *Windows protected your PC* window appears when you run it,** Windows SmartScreen has blocked it. If it is the file you downloaded from this page (see 4. below), click *More info* → *Run anyway*.
* **Unpack and run it on a local disk of the PC or server you scan** (for example `C:\remedy` · `/root/remedy`). Quarantined files and treatment records are kept in the `state` folder inside the unpacked folder. If you delete that folder, the records and the quarantined files are deleted with it, and a treatment can no longer be undone.
* **It scans as-is on isolated networks.** The scan and treatment program has no network code; the *remote check*, which checks a server address you enter over the network, is done by `remedy-net`. To leave out network features entirely, delete the `remedy-net` folder in the unpacked folder.
  *Every scan and treatment still works, except the remote check and the image file · container checks run outside the menu.*
* How to use it is in `README.txt` in the unpacked folder (in Korean).
  *If you are using it for the first time, see [the guide on the repository's front page]({{REPO_URL}}).*
* The *Source code* and *Release attestation* (`.json`) files are for development and verification — you do not need to download them to run the program.

---

## 2. Changes {{SINCE}}

{{CHANGES}}

Changes in earlier versions are in the [release list]({{HISTORY_URL}}).

---

## 3. What it scans and treats

{{SUMMARY}}

<details>
<summary><b>Rule versions and reference links by operating system</b></summary>

{{TABLE}}

</details>

---

## 4. Verify the download (recommended)

You can check that the downloaded file was not changed or damaged on the way, as follows.

* Download `SHA256SUMS` from **Assets** into the same folder, and run the command below in that folder (in PowerShell, first go to the folder with the downloaded file, for example `cd $HOME\Downloads`).

<details>
<summary><b>Commands to verify the download (SHA-256)</b></summary>

* **Linux**
  ```bash
  grep linux SHA256SUMS | sha256sum -c
  ```
  `remedy-linux-x64.tar.gz: OK` means it is the same file (on a system set to another language, `OK` is translated).
* **Windows** (PowerShell)
  ```powershell
  (Get-FileHash remedy-windows-x64.zip).Hash -eq (Select-String windows SHA256SUMS).Line.Split(' ')[0]
  ```
  `True` means it is the same file.

If you get `FAILED` (translated on a system set to another language) or `False`, do not run it — delete it and download it again.

</details>
