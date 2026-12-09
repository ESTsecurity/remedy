---
section: 프로그램
---
* **메뉴의 검사 요약을 결과별로 모으고, 다음 할 일을 그 자리에서 번호로 고르기**\
  메뉴(인자 없이 실행)에서 빠른 · 정밀 검사를 마치면 요약 제목에 결과별 수(찾음 · 확인 필요)를 적고, 찾은 항목과 확인이 필요한 항목을 위에 모아 보여 드립니다. 치료할 수 있는 항목이 무언가를 찾았으면 그 화면에서 *찾은 것 모두 치료하기*(그런 항목이 둘 이상이면 항목 하나만 치료하기도)를, 디스크 전체 항목을 뺀 빠른 검사 뒤에는 *정밀 검사* 를 번호로 고르실 수 있습니다. 치료를 마치면 *해야 할 일* 의 치료가 유지됐는지 다시 보기와 *필요하면* 의 치료 전으로 복원하기 · 신고에 붙일 것 모으기를 번호로 고르실 수 있습니다. 0 이나 Enter 를 누르시면 메뉴로 돌아갑니다.

<details>
<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 이제 *다음 할 일* 화면이 웹 문서나 룰 폴더의 `RELEASE.md` 로 보내지 않습니다 — 할 일은 화면에서 번호로 고르시면 됩니다. 위협별 안내 문서는 그대로 있습니다.
* 치료가 일부만 됐으면 까닭을 해결한 뒤 다시 검사하기 · 신고에 붙일 것 모으기를 고르실 수 있습니다.
* 찾은 것이 없거나 해당 없는 항목은 이름 대신 수 한 줄로, 빼 둔 항목은 까닭마다 수 한 줄로 줄여 보여 드립니다.
* 찾기만 하는 항목에는 아무것도 바꾸지 않았다는 것을, 위협이 없는 항목에는 *위협 없음* 이 그 항목이 아는 유형을 찾지 못했다는 뜻임을 함께 적습니다.
* 결과 줄의 색은 이제 줄 끝의 결과 문장으로 정합니다 — 색이 나오지 않는 터미널에서도 같은 문장으로 구별하실 수 있습니다. *검사 완료* 줄은 0건이면 색 · ✓ 를 붙이지 않고 판정은 아래 결과 줄이 말합니다(전에는 확인이 필요한 결과에서도 초록 ✓ 가 붙었습니다). 영어 화면의 *Note:* 줄도 주의색으로 보입니다. 명령줄로 실행하신 터미널 화면도 같고, 파이프 · 기록 파일의 글자는 그대로입니다.
* 새 화면은 메뉴로 실행하실 때만 나옵니다 — 명령줄로 실행하신 검사 · 치료(`scan` · `run` 등)의 종료 코드와 `scan.json` 은 1.34.0 과 같고, 한국어로 실행하신 출력과 결과 파일도 같습니다(색 · ✓ 는 위 줄). 영어로 실행하시면 아래 *영어로 나오는 화면 넓힘* 대로 글이 영어로 나옵니다. 터미널이 아닌 곳(파이프 · 무인 실행)에서는 지금처럼 묻지 않습니다.

</details>

* **영어로 나오는 화면 넓힘 — 도움말 전체 · 룰 점검 · 서명 확인 · 검사 결과의 주의 줄**\
  `--lang en` 이나 한국어가 아닌 로케일로 실행하시면 `--help-all` 의 전체 도움말, 룰 점검(`plugin lint`) · 서명 확인(`plugin verify`) · 폐기 · 허용 목록 화면, 검사 결과의 주의 줄(버전을 견주지 못함 · YARA 를 평가하지 못함 등), 수집 · 계획 완료 줄, 드문 오류 · 거절 문구(복원 열쇠 안내 · 무인 실행의 이동식 매체 거절 등), 동반 프로그램 remedy-net 이 판정 기준 파일을 읽지 못했을 때의 사유까지 영어로 나옵니다. 한국어 화면은 그대로입니다.

<details>
<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 출력의 낱말을 읽는 스크립트는 `--lang ko`(또는 `REMEDY_LANG=ko`)로 언어를 고정하십시오.
* `scan.json` 의 사유는 지금처럼 한국어로 남습니다. 영어로 실행하시면 계획 파일(`plan.json`)의 부작용 메모 · 미룸 사유 일부와 `--events` 의 알림 글이 영어로 적힙니다.
* 이미 영어였던 몇 줄의 낱말도 맞췄습니다(`available:` → `Options:` · `network check` → `remote check`).

</details>

* **룰 작성 — 꼭 할 일 칸 `must_do`(코어 1.35.0)**\
  `plugin.yaml` 에 찾았거나 치료한 뒤 꼭 할 일을 적는 칸을 더했습니다 — 줄마다 한국어 · 영어를 함께 적어 1 ~ 3줄까지 두고, 한 줄은 66칸(한글 33자) 안입니다. 넘거나 한 언어가 비면 `plugin lint` 가 알립니다. 메뉴의 검사 · 치료 뒤 화면이 그 항목 아래에 *꼭 할 일:* 로 보여 드리고, 적지 않은 룰은 그 줄이 나오지 않습니다. 이것을 쓰는 룰은 `min_core: "1.35.0"` 이상을 요구하므로 이전 버전에서는 돌지 않습니다. 지금 공개된 룰 가운데 이것을 쓰는 룰은 없습니다.
* **그 밖의 고침**\
  동반 프로그램의 화면 하나를 고치고 의존 라이브러리 둘을 올렸습니다.
  * 동반 프로그램 remedy-net 이 주소를 묻는 화면도 ASCII 모드(`--ascii`)에서 `—` · `·` 를 `-` · `|` 로 바꿔 보여 드립니다(이용 조건 · 결과 화면과 같게).
  * 의존 라이브러리 serde_json 을 1.0.157 로 올렸습니다(RustSec 권고 RUSTSEC-2026-0649 를 고친 버전 — remedy 는 그 권고의 기능을 쓰지 않습니다). serde 는 배포처가 거둬들인 버전 대신 1.0.230 을 씁니다.
<!-- en -->
* **Menu scan summary grouped by result, with next steps chosen by number on the same screen**\
  When a quick or full scan from the menu (run without arguments) finishes, the summary title shows the count for each result (found · needs review), and the items that were found or need review are listed at the top. If a treating item found something, you can pick *Treat everything found* on that screen (or treat only one item, when two or more found something), and after a quick scan that left out whole-disk items, *Full scan* — each by number. Once a treatment completes, you can pick *Re-check that the treatment held* under *To do*, and *Undo a treatment* · *Collect what to attach to a report* under *If needed*, by number. Press 0 or Enter to go back to the menu.

<details>
<summary><b>Notes and details</b></summary>

* The **Next** screen no longer sends you to a web page or to a rule folder's `RELEASE.md` — pick what to do by number on the screen. The per-threat guidance document is still available.
* If only part of a treatment succeeded, you can pick scanning again once the cause is fixed, or collecting what to attach to a report.
* Items with nothing found or not applicable are shown as one count line instead of by name, and left-out items as one count line per reason.
* Detection-only items now say that nothing was changed, and items with no threat say that *No threat* means the item's known shapes were not found.
* The color of a result line now follows the result sentence at its end, so you can tell results apart by the same sentence even in a terminal without color. The *Scan done* line no longer gets a color or ✓ when the count is 0 — the result line below gives the verdict (before, a green ✓ showed even when the result needed review). *Note:* lines on English screens now show in the warning color. This applies to command-line runs in a terminal as well; text in pipes and log files is unchanged.
* The new screens appear only when you run from the menu — scans and treatments run from the command line (`scan` · `run` and others) keep the same exit codes and `scan.json` as 1.34.0, and run in Korean they also keep the same output and result files (colors and ✓ aside, as above). Run in English, their text is now in English as described under *More screens in English* below. Outside a terminal (pipes, unattended runs) nothing is asked, as before.

</details>

* **More screens in English — the full help, rule checks, signature checks and the notes of scan results**\
  When you run remedy with `--lang en` or a non-Korean locale, the full help of `--help-all`, rule checks (`plugin lint`), signature checks (`plugin verify`), the revocation and allow list screens, the notes of scan results (a version that could not be compared, YARA not evaluated, and so on), the collect and plan completion lines, rarely seen error and refusal messages (such as the restore key hint and the refusal of removable media in unattended runs), and the reasons the companion program remedy-net gives when it cannot read its criteria files are now shown in English. The Korean screens are unchanged.

<details>
<summary><b>Notes and details</b></summary>

* Scripts that read the wording of the output should pin the language with `--lang ko` (or `REMEDY_LANG=ko`).
* The reasons in `scan.json` stay in Korean, as before. Run in English, some side-effect notes and deferral reasons in the plan file (`plan.json`) and the notices of `--events` are written in English.
* A few lines that were already in English got matching words (`available:` → `Options:` · `network check` → `remote check`).

</details>

* **Rule authoring — new *Must do* field `must_do` (core 1.35.0)**\
  `plugin.yaml` gains a field for what the user must do after the rule finds or treats something — 1 to 3 lines, each written in both Korean and English and within 66 columns (non-ASCII characters count as 2). `plugin lint` reports a line that is too wide or missing a language. The screens after a scan or treatment from the menu show it under the item as *Must do:*; rules without it show no such line. Rules that use it require `min_core: "1.35.0"` or later and do not run on earlier versions. No published rule uses it yet.
* **Other fixes**\
  This release fixes one screen of the companion program and updates two libraries.
  * The address prompt of the companion program remedy-net now also shows `—` · `·` as `-` · `|` in ASCII mode (`--ascii`), as its terms-of-use and result screens do.
  * The serde_json library is updated to 1.0.157, which fixes RustSec advisory RUSTSEC-2026-0649 (remedy does not use the affected feature). serde now uses 1.0.230 instead of a version its publisher withdrew.
