---
section: 프로그램
---
* **다른 프로그램에서 부를 때의 약속 — 연동 계약 문서와 검사 항목 목록 파일**\
  다른 프로그램이 remedy 를 명령으로 부를 때 기댈 수 있는 것(종료 코드 · 명령과 옵션 · 진행 기록 `--events` · 결과 파일과 그 형식 · 검사 항목 목록)과 기댈 수 없는 것을 [연동 계약](https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%97%B0%EB%8F%99-%EA%B3%84%EC%95%BD.md) 문서에 모았습니다. 받으신 파일의 `plugins` 폴더에는 그 파일에 든 검사 항목의 목록 `INDEX.json`(id · 버전 · OS · 종류)을 함께 담습니다. 화면 · 판정 · 결과 파일은 그대로이고, 종료 코드는 아래 두 경우만 바뀝니다.
* **되돌리기(restore)에 --dry-run 을 주면 되돌리지 않고 사용법 오류(4)로 멈춤**\
  `restore` 는 `--dry-run` 을 받지 않습니다. 이 옵션을 주시면 아무것도 쓰지 않고 사용법 오류(종료 코드 4)로 멈춥니다 — 전에는 이 옵션을 읽지 않아 `--yes` 와 함께 주시면 실제로 되돌렸습니다. 되돌릴 목록만 보시려면 `--yes` 없이 부르시면 됩니다 — 아무것도 쓰지 않고 목록을 보여 드립니다.
* **--plugin 을 두 번 이상 주면 사용법 오류(4)로 멈춤**\
  명령줄에서 `--plugin` 을 두 번 이상 주시면 검사 · 치료를 시작하지 않고 사용법 오류(종료 코드 4)로 멈춥니다 — 전에는 마지막에 준 검사 항목 하나만 돌았습니다. 검사 항목마다 따로 실행하십시오. 메뉴의 여러 항목 검사는 그대로입니다.
<!-- en -->
* **Calling remedy from another program — an integration contract and a list of check items**\
  What another program can rely on when it runs remedy as a command (exit codes, commands and options, the `--events` progress record, result files and their format, the list of check items) and what it cannot rely on are now gathered in the [integration contract](https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%97%B0%EB%8F%99-%EA%B3%84%EC%95%BD.md) (in Korean). The `plugins` folder in the download now also holds `INDEX.json`, a list of the check items in it (id, version, OS, kind). Screens, verdicts and result files are unchanged; exit codes change only in the two cases below.
* **--dry-run on restore now stops with a usage error (4) without restoring**\
  `restore` does not take `--dry-run`. If you give it, nothing is written and it stops with a usage error (exit code 4); before, the option was not read, and together with `--yes` it actually restored. To see only the list of what would be restored, run it without `--yes`; nothing is written and the list is shown.
* **Giving --plugin more than once now stops with a usage error (4)**\
  If `--plugin` is given more than once on the command line, no scan or treatment is started and it stops with a usage error (exit code 4); before, only the last check item given was run. Run each check item separately. Scanning several items from the menu is unchanged.
