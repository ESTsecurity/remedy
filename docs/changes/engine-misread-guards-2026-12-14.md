---
section: 프로그램
---
* **값을 하나 받는 옵션을 두 번 주면 사용법 오류(4)로 멈춤**\
  명령줄에서 `--state-dir` · `--out-dir` · `--run` · `--plan` 처럼 값을 하나 받는 옵션을 두 번 주시면(같은 값이어도) 검사 · 치료 · 복원을 시작하지 않고 사용법 오류(종료 코드 4)로 멈춥니다 — 전에는 마지막에 준 값이 쓰였습니다. 여러 번 줄 수 있는 `--url` · `--entry` 와 `--yes` · `--dry-run` 같은 스위치는 그대로입니다.
* **다른 OS 용 검사 항목은 이 PC 에서 돌리지 않고 사용법 오류(4)로 멈춤**\
  `scan` · `run` · `verify` 에 준 검사 항목과 `apply` · `resume` 이 `--plugin` 으로 여는 검사 항목이 이 PC 의 OS 용이 아니면(`plugin.yaml` 의 `platforms`) 검사 · 치료를 시작하지 않고 사용법 오류(종료 코드 4)로 멈춥니다 — 전에는 그대로 돌아, 이 PC 에 맞지 않는 결과(위협 없음 · 다 보지 못함 등)로 끝날 수 있었습니다. Releases 에서 받으신 파일은 OS 마다 그 OS 의 검사 항목만 담고 있어 그대로 쓰시면 됩니다. 이 PC 가 아니라 적어 주신 서버를 보는 *원격 점검* 은 그대로입니다.
* **작업 번호(--run)의 모양이 맞지 않으면 사용법 오류(4)로 멈춤**\
  `restore` · `verify` 의 `--run` 에 영문자 · 숫자 · `-` · `_` 로 된 1~64자가 아닌 값(`..` 이 든 값이나 절대 경로 등)을 주시면 아무것도 읽거나 쓰지 않고 사용법 오류(종료 코드 4)로 멈춥니다 — `resume` 과 같은 규칙입니다. 전에는 그 값을 그대로 경로로 써서 상태 폴더 밖의 파일을 읽거나 쓸 수 있었습니다. 프로그램이 정한 작업 번호는 모두 이 모양이라 그대로 쓰시면 됩니다. 격리소의 파일을 복사하거나 이름을 바꾸셨다면 그 파일을 `restore --container <파일>` 로 되돌리시면 됩니다.
* **resume 을 --run 없이 --events 와 함께 부르면, 이어서 할 작업이 둘 이상일 때 사용법 오류(4)로 멈춤**\
  진행 기록 `--events` 의 파일은 작업 하나의 기록만 담습니다. `--run` 없이 부른 `resume` 에 `--events` 를 주셨는데 이어서 할 작업이 둘 이상이면 아무것도 잇지 않고 사용법 오류(종료 코드 4)로 멈춥니다 — 전에는 작업마다 그 파일을 새로 써서, 멈춘 결과 아래에 앞 작업의 끝 기록이 남을 수 있었습니다. 작업마다 `resume --run <작업 번호>` 로 따로 부르시면 됩니다. 이어서 할 작업이 하나이거나 `--events` 를 주지 않으신 경우는 그대로입니다.
* **치료 유지 확인(verify)이 판정 전에 멈추면 재부팅 뒤 재평가 예약을 그대로 둠**\
  *치료가 유지됐는지 다시 보기*(`verify`)는 이제 판정을 낸 뒤에만, 치료할 때 걸어 둔 재부팅 뒤 재평가 예약을 지웁니다. 옵션이 틀렸거나 검사 항목을 열 수 없는 등 판정 전에 멈추면(종료 코드 4 · 5) 예약을 그대로 두어, 재부팅 뒤 한 번 다시 확인합니다 — 전에는 이때도 예약을 지웠습니다. 종료 코드는 그대로입니다.
* **Releases 에서 받으신 프로그램의 scan · run · verify · plan 은 --public-key 를 받지 않음**\
  이 명령들은 검사 항목과 폐기 · 허용 목록의 서명을 프로그램에 들어 있는 공개키로만 확인합니다. `--public-key` 를 주시면 아무것도 하지 않고 사용법 오류(종료 코드 4)로 멈춥니다 — 전에는 준 공개키로 상태 폴더의 폐기 · 허용 목록을 확인했습니다. 검사 항목 폴더의 서명을 확인하는 `plugin verify --public-key` 는 그대로입니다.
<!-- en -->
* **An option that takes one value, given twice, stops with a usage error (4)**\
  If you give an option that takes one value, such as `--state-dir`, `--out-dir`, `--run` or `--plan`, twice on the command line (even with the same value), nothing is scanned, treated or restored and it stops with a usage error (exit code 4); before, the last value given was used. `--url` and `--entry`, which can be repeated, and switches such as `--yes` and `--dry-run` work as before.
* **A check item for another OS does not run on this PC and stops with a usage error (4)**\
  If the check item given to `scan`, `run` or `verify`, or opened by `apply` or `resume` with `--plugin`, is not made for this PC's OS (`platforms` in `plugin.yaml`), nothing is scanned or treated and it stops with a usage error (exit code 4); before, it ran anyway and could end with a result that does not fit this PC (no threat, not everything could be checked, and so on). The files you download from Releases hold only the check items for their own OS, so you can use them as they are. The *remote check*, which looks at the server you enter rather than this PC, works as before.
* **A run id (--run) of the wrong shape stops with a usage error (4)**\
  If you give `restore` or `verify` a `--run` value that is not 1 to 64 letters, digits, `-` or `_` (for example a value with `..` or an absolute path), nothing is read or written and it stops with a usage error (exit code 4), the same rule as `resume`. Before, the value was used as a path as given, so files outside the state folder could be read or written. Run ids made by the program all have this shape, so you can use them as they are. If you copied or renamed a file in the quarantine, undo it with `restore --container <file>`.
* **resume without --run but with --events stops with a usage error (4) when two or more runs are unfinished**\
  The `--events` progress file holds the events of one run only. If you give `--events` to `resume` without `--run` while two or more runs are unfinished, nothing is resumed and it stops with a usage error (exit code 4); before, the file was written anew for each run, so the end record of an earlier run could remain under a stopped result. Resume each run separately with `resume --run <run id>`. With one unfinished run, or without `--events`, nothing changes.
* **When the treatment re-check (verify) stops before a verdict, the re-evaluation scheduled after reboot is kept**\
  *Re-check that the treatment held* (`verify`) now clears the re-evaluation that the treatment scheduled after reboot only after it reaches a verdict. If it stops before a verdict (exit code 4 or 5), for example because of a wrong option or a check item that cannot be opened, the scheduled re-evaluation is kept and checks once more after reboot; before, it was cleared in that case too. Exit codes are unchanged.
* **scan, run, verify and plan in the program downloaded from Releases do not accept --public-key**\
  These commands check the signatures of check items and of the revocation and allow lists only with the public key built into the program. If you give `--public-key`, nothing is done and it stops with a usage error (exit code 4); before, the revocation and allow lists in the state folder were checked with the given key. `plugin verify --public-key`, which checks the signature of a check item folder, works as before.
