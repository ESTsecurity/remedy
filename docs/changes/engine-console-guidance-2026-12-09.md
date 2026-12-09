---
section: 프로그램
---
* **메뉴의 검사 결과를 결과별로 모으고, 다음 할 일을 그 자리에서 번호로 고르기**\
  메뉴(인자 없이 실행)에서 검사를 마치면 요약 제목에 결과별 수(찾음 · 확인 필요)를 적고, 찾은 항목과 확인이 필요한 항목을 위로 모아 보여 드립니다. 찾은 것이 있으면 그 화면에서 *찾은 것 모두 치료하기* · 항목 하나만 치료하기 · *정밀 검사* 를 번호로 고르실 수 있고, 치료 뒤에는 *해야 할 일*(치료가 유지됐는지 다시 보기)과 *필요하면*(치료 전으로 복원하기 · 신고에 붙일 것 모으기)을 번호로 고르실 수 있습니다. 0 이나 Enter 를 누르시면 메뉴로 돌아갑니다.

<details>
<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 다음 할 일 화면이 웹 문서나 룰 폴더의 `RELEASE.md` 를 읽으시라고 보내지 않습니다 — 할 일은 화면에서 고르시면 됩니다. 위협별 안내 문서는 그대로 있습니다.
* 찾기만 하는 항목은 바꾼 것이 없다는 것을, 위협이 없는 항목은 그 항목이 아는 유형을 찾지 못했다는 뜻임을 함께 적습니다.
* 결과 줄의 색은 줄 끝의 결과 문장으로 정합니다 — 색이 나오지 않는 터미널에서도 같은 문장으로 구별하실 수 있습니다. 확인이 필요한 결과에서도 *검사 완료* 줄에 초록 ✓ 가 붙던 것을 바로잡았습니다.
* 명령줄로 실행하신 검사 · 치료(`scan` · `run` 등)의 출력과 종료 코드, 결과 파일은 1.34.0 과 같습니다. 터미널이 아닌 곳(파이프 · 무인 실행)에서는 지금처럼 묻지 않습니다.

</details>

* **영어로 나오는 화면 넓힘 — 도움말 전체 · 룰 점검 · 서명 확인 · remedy-net 안내**\
  `--lang en` 이나 한국어가 아닌 로케일로 실행하시면 `--help-all` 의 전체 도움말, 룰 점검(`plugin lint`) · 서명 확인(`plugin verify`) · 폐기 · 허용 목록, 판정 사유, 동반 프로그램 remedy-net 의 안내와 오류 문구까지 영어로 나옵니다. 한국어 화면은 그대로입니다.
* **룰 작성 — 꼭 할 일 칸 `must_do`(코어 1.35.0)**\
  `plugin.yaml` 에 찾았거나 치료한 뒤 꼭 할 일을 한국어 · 영어 한 줄씩(1 ~ 3줄) 적는 칸을 더했습니다. 메뉴의 검사 · 치료 뒤 화면이 그 항목 아래에 *꼭 할 일:* 로 보여 드리고, 적지 않은 룰은 그 줄이 나오지 않습니다. 이 칸을 쓰는 룰은 `min_core` 를 1.35.0 이상으로 적습니다.
* **그 밖의 고침**\
  동반 프로그램의 화면 하나와 의존 라이브러리 둘을 고쳤습니다.
  * 동반 프로그램 remedy-net 이 주소를 묻는 화면도 ASCII 모드(`--ascii`)에서 `—` · `·` 를 `-` · `|` 로 바꿔 보여 드립니다(약관 · 결과 화면과 같게).
  * 의존 라이브러리 serde_json 을 1.0.157 로 올렸습니다(RustSec 권고 RUSTSEC-2026-0649 를 고친 판 — remedy 는 그 권고의 기능을 쓰지 않습니다). serde 는 배포처가 거둔 판 대신 1.0.230 을 씁니다.
<!-- en -->
* **Scan results grouped by result, and next steps picked by number right there**\
  When a scan from the menu (run without arguments) finishes, the summary title counts each result (found · needs review) and lists the items that were found or need review first. If something was found, you can pick *Treat everything found*, treating one item, or *Full scan* by number on that screen; after a treatment you can pick *To do* (re-check that the treatment held) and *If needed* (undo a treatment · collect what to attach to a report) by number. Press 0 or Enter to go back to the menu.

<details>
<summary><b>Notes and details</b></summary>

* The next-steps screen no longer sends you to a web page or to the `RELEASE.md` of a rule folder — pick what to do on the screen. The per-threat guidance document is still there.
* An item that only detects says that nothing was changed, and an item with no threat says that it did not find the kinds it knows.
* The colour of a result line follows the result sentence at its end, so terminals without colour tell results apart by the same sentence. The *Scan done* line no longer shows a green ✓ when the result needs review.
* Scans and treatments run from the command line (`scan` · `run` and others) keep the same output, exit codes and result files as 1.34.0. Outside a terminal (pipes, unattended runs) nothing is asked, as before.

</details>

* **More screens in English — the full help, rule checks, signature checks and remedy-net messages**\
  Run with `--lang en` or a non-Korean locale, the full help of `--help-all`, rule checks (`plugin lint`), signature checks (`plugin verify`), the revocation and allow lists, verdict reasons, and the messages and errors of the companion program remedy-net are shown in English. The Korean screens are unchanged.
* **Rule authoring — a must-do field `must_do` (core 1.35.0)**\
  `plugin.yaml` gains a field for what a person must do after the rule found or treated something, one line each in Korean and English (1 to 3 lines). The screens after a scan or treatment from the menu show it under the item as *Must do:*; rules without it show no such line. Rules that use it set `min_core` to 1.35.0 or later.
* **Other fixes**\
  One screen of the companion program and two libraries were fixed.
  * The address prompt of the companion program remedy-net now also folds `—` · `·` into `-` · `|` in ASCII mode (`--ascii`), like its terms and result screens.
  * The serde_json library is updated to 1.0.157, the release that fixes RustSec advisory RUSTSEC-2026-0649 (remedy does not use the affected feature). serde moves to 1.0.230 in place of a release its publisher withdrew.
