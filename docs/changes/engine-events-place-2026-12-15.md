---
section: 프로그램
---
* **치료의 진행 기록(--events)에 상태 폴더 안이나 쓰고 있는 파일의 경로를 주시면 사용법 오류(4)로 멈춤**\
  진행 기록 파일은 열 때 비웁니다. 그래서 `run` · `apply` · `resume` 에 주신 `--events` 의 경로가 상태 폴더 안이나 검사 항목 폴더 안이거나, 명령줄에 주신 다른 파일(`--passphrase-file` · `--plan` · `--plugin` 등) · 결과 폴더의 결과 파일(`plan.json` 등) · 치료할 대상 파일과 같으면 이 PC 를 바꾸지 않고 그 파일도 건드리지 않은 채 종료 코드 4 로 멈춥니다 — 전에는 그 파일을 비웠습니다. 결과 폴더 안의 다른 이름(예: `out\run.ndjson`)은 지금처럼 쓰시면 됩니다.
<!-- en -->
* **The treatment progress file (--events) stops with a usage error (4) for a path inside the state folder or a file in use**\
  The progress file is emptied when it is opened. So if the `--events` path given to `run`, `apply` or `resume` is inside the state folder or the check item folder, or is the same as another file given on the command line (`--passphrase-file`, `--plan`, `--plugin` and so on), a result file in the result folder (`plan.json` and so on) or a file to be treated, this PC is not changed, that file is left untouched and it stops with exit code 4; before, that file was emptied. Other names inside the result folder (for example `out\run.ndjson`) work as before.
