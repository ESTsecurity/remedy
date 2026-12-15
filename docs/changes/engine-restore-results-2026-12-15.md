---
section: 프로그램
---
* **되돌리기(restore)의 결과를 항목마다 진행 기록(--events)으로 받음**\
  `restore --yes` 에 `--events <파일>` 을 주시면 항목을 되돌릴 때마다 그 결과(`done` 되돌림 · `failed` 실패)를, 끝나면 요약을 그 파일에 한 줄씩 남깁니다 — 전에는 `--events` 를 받고도 아무것도 쓰지 않아, 항목마다의 결과를 화면에서만 보실 수 있었습니다. 줄마다의 칸과 읽는 규칙은 [연동 계약](https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%97%B0%EB%8F%99-%EA%B3%84%EC%95%BD.md) 문서에 있습니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* `--events` 에는 상태 폴더 밖의 새 파일 경로를 주십시오. 진행 기록 파일은 열 때 비우므로, 상태 폴더 안의 경로나 되돌릴 격리물 · `--passphrase-file` · `--org-key-file` 의 파일 · 되돌릴 자리와 같은 파일을 주시면 그 파일을 건드리지 않고 사용법 오류(종료 코드 4)로 멈춥니다.
* 이 파일은 되돌리기에 들어갈 때 엽니다. 미리 보기(`--yes` 없이 부른 restore) · `--list` 와, 되돌리기에 들어가기 전에 멈춘 경우(보호 대상이라 막음 · 사용법 오류 등)에는 파일을 만들지도 비우지도 않습니다. 들어간 뒤 쓰기 직전에 멈추면(같은 상태 폴더를 다른 작업이 쓰는 중 등) 시작 줄 하나만 남고, 이때 되돌린 항목은 없습니다. 까닭은 종료 코드(`--status-file` 을 주셨으면 그 파일의 원인)로 확인하시면 됩니다.
* 끝 요약 줄의 실패 수가 0 이면 종료 코드 0, 아니면 3 입니다. 항목 안의 속성(소유자 · 시각 등) 가운데 되살리지 못한 것은 지금처럼 화면의 '복원 불가' 줄에만 있고, 그 항목은 되돌린 것(`done`)으로 남습니다.

</details>

* **치료의 진행 기록(--events)에 격리 항목 번호를 실음**\
  `run` · `apply` · `resume` 의 진행 기록에서, 격리소에 담은 치료 항목의 결과 줄마다 그 항목 번호(`entry`)를 함께 남깁니다. 이 번호를 `restore --run <작업 번호> --entry <항목 번호>` 에 주시면 그 항목만 되돌리실 수 있습니다 — 전에는 항목 번호를 미리 보기 화면에서만 확인하실 수 있었습니다. 이어서 한 작업(`resume`)도 처음 시도에서 담은 항목의 번호를 그대로 싣습니다.
* **되돌리기(restore)에 격리소에 없는 항목 번호를 주시면 사용법 오류(4)로 멈춤**\
  `--entry` 로 고르신 항목 가운데 그 작업의 격리소에 없는 번호가 하나라도 있으면 아무것도 되돌리지 않고 종료 코드 4 로 멈춥니다 — 전에는 없는 번호를 건너뛰고 나머지만 되돌려, 고르신 항목을 모두 되돌린 것으로 보일 수 있었습니다. 항목 번호는 미리 보기 화면의 대괄호 안이나 치료의 진행 기록에서 확인하시면 됩니다.
<!-- en -->
* **restore reports each item's result in the progress file (--events)**\
  If you give `--events <file>` to `restore --yes`, the result of each item (`done` restored, `failed` failed) is written to that file as each item is restored, then a summary at the end, one line each; before, `restore` accepted `--events` but wrote nothing, so per-item results could only be seen on screen. The fields of each line and how to read them are in the [integration contract](https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%97%B0%EB%8F%99-%EA%B3%84%EC%95%BD.md) (in Korean).

<details><summary><b>Notes and details</b></summary>

* Give `--events` a new file path outside the state folder. The progress file is emptied when it is opened, so if you give a path inside the state folder, or the same file as the quarantine being restored, the file of `--passphrase-file` or `--org-key-file`, or a place being restored, that file is left untouched and it stops with a usage error (exit code 4).
* The file is opened when restoring begins. For a preview (restore without `--yes`), `--list`, or a call that stops before restoring begins (a protected target, a usage error and so on), the file is neither created nor emptied. If it stops after restoring begins but before writing (for example, another task is using the same state folder), only the start line is left and no item was restored. Find out why from the exit code (or from the reason in the `--status-file` file, if you gave one).
* If the failed count in the summary line is 0, the exit code is 0; otherwise it is 3. Attributes of an item that could not be brought back (owner, times and so on) are still shown only in the "not restorable" lines on screen, and that item remains restored (`done`).

</details>

* **The treatment progress file (--events) carries the quarantine entry id**\
  In the progress file of `run`, `apply` and `resume`, each result line of a treated item kept in the quarantine now carries its entry id (`entry`). Give it to `restore --run <run id> --entry <entry id>` to restore only that item; before, the entry id could only be found on the preview screen. A resumed run (`resume`) carries the ids of the items kept by the first attempt.
* **restore stops with a usage error (4) when given an entry id that is not in the quarantine**\
  If any entry chosen with `--entry` is not in that run's quarantine, nothing is restored and it stops with exit code 4; before, the missing ids were skipped and the rest were restored, so it could look as if every chosen item had been restored. Entry ids are shown in brackets on the preview screen and in the treatment progress file.
