---
section: 프로그램
---
* **--status-file 로 종료 코드와 그 원인을 파일에 남김**\
  명령줄에 `--status-file <파일>` 을 주시면 그 호출이 어떻게 끝났는지를 그 파일에 JSON 한 줄로 남깁니다 — 종료 코드와 그 이름(`code` · `name`), 원인(`reason` — 예: 명령줄이 틀림 `bad_arguments` · 관리자 권한이 필요함 `privilege_required` · 다 보지 못함 `not_all_seen`), 원인 안의 갈래(`detail` — 있을 때), 그 호출이 다룬 작업 번호(`run_id` — 있을 때)가 들어 있습니다. 무인으로 부르실 때 화면이나 표준 오류의 문구를 읽지 않고도 종료 코드 4 · 5 · 6 의 까닭을 가르실 수 있습니다. 이 옵션을 주지 않으신 호출의 화면 · 종료 코드 · 결과 파일은 그대로입니다. 원인마다의 뜻과 읽는 규칙은 [연동 계약](https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%97%B0%EB%8F%99-%EA%B3%84%EC%95%BD.md) 문서에 있습니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 이 파일은 시작할 때 지우고, 끝날 때 결과 파일과 `--events` 파일을 다 쓴 뒤 마지막으로 씁니다. 강제로 종료되면 파일이 남지 않으므로, 파일이 없으면 끝나지 않은 것으로 보시고 종료 코드로 판단하시면 됩니다.
* 이번 버전보다 앞선 프로그램은 이 옵션을 모릅니다 — 사용법 오류(종료 코드 4)로 멈추거나 파일을 남기지 않을 수 있으므로 `--version` 으로 버전을 먼저 확인하시면 됩니다.
* `--status-file` 에 다른 옵션에 준 것과 같은 파일(예: `--events` 의 파일)이나 `--out-dir` 폴더 바로 안의 경로(결과 파일을 쓰는 자리), 보통 파일이 아닌 자리(링크 · 폴더 · 장치)를 주시면 아무 파일도 건드리지 않고 사용법 오류(종료 코드 4)로 멈춥니다. 상태 폴더 안의 경로도 주지 마십시오 — 그 파일을 지우고 덮어씁니다.
* 치료가 이 PC 를 바꾸기 시작한 뒤 상태 폴더에 쓰지 못해 멈추면 원인을 `treatment_interrupted` 로 따로 알려 드립니다 — 이때는 이 PC 가 바뀌었을 수 있으므로 `resume --run <작업 번호>` 로 이어서 하시거나 `restore --run <작업 번호>` 로 되돌리시면 됩니다.

</details>

* **작업 기록을 쓰던 중 예기치 않게 멈추어도 오류 기록을 남기고 종료 코드 7 로 끝남**\
  프로그램이 작업 기록을 쓰던 중에 예기치 않게 멈추면, 드물게 오류 기록(`logs/crash-*.txt`)과 종료 코드 7 없이 끝나거나 멈춘 채 남을 수 있었습니다. 이제 그 경우에도 오류 기록을 남기고 종료 코드 7 로 끝납니다.
<!-- en -->
* **--status-file records the exit code and its reason in a file**\
  If you give `--status-file <file>` on the command line, the program writes how that call ended to the file as one line of JSON: the exit code and its name (`code`, `name`), the reason (`reason`, for example `bad_arguments` for a wrong command line, `privilege_required` when administrator rights are needed, `not_all_seen` when not everything could be checked), a finer word within the reason (`detail`, when there is one) and the run id that the call worked on (`run_id`, when there is one). When you call it unattended, you can tell why it ended with exit code 4, 5 or 6 without reading the screen or standard error. Calls without this option keep the same screen, exit codes and result files. What each reason means and how to read the file are in the [integration contract](https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%97%B0%EB%8F%99-%EA%B3%84%EC%95%BD.md) (in Korean).

<details><summary><b>Notes and details</b></summary>

* The file is deleted at the start and written last, at the end, after the result files and the `--events` file. If the program is ended by force, no file is left; when there is no file, treat the call as not finished and go by the exit code.
* Versions before this one do not know this option and may stop with a usage error (exit code 4) or leave no file; check the version with `--version` first.
* If you give `--status-file` the same file as another option (for example the `--events` file), a path directly inside the `--out-dir` folder (where the result files are written) or a place that is not a plain file (a link, folder or device), nothing is touched and it stops with a usage error (exit code 4). Do not give a path inside the state folder either; that file would be deleted and overwritten.
* If a treatment stops because the state folder could not be written after it started changing this PC, the reason is `treatment_interrupted`. This PC may have been changed, so continue with `resume --run <run id>` or undo with `restore --run <run id>`.

</details>

* **An unexpected stop while writing the run log still leaves a crash record and ends with exit code 7**\
  If the program stopped unexpectedly while writing the log of a run, in rare cases it could end without the crash record (`logs/crash-*.txt`) and exit code 7, or hang. It now leaves the crash record and ends with exit code 7 in that case too.
