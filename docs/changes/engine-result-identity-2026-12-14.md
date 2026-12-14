---
section: 프로그램
---
* **결과 파일에 그 결과를 낸 검사 항목과 OS 버전을 담음**\
  `scan` · `run` 이 `--out-dir` 에 남기는 결과 파일(`artifacts.json` · `scan.json` · `plan.json`)과 `verify --out` 의 파일에, 그 결과를 낸 검사 항목의 id · 버전과 그 검사 항목 폴더의 서명된 목록 파일(`MANIFEST`)의 SHA-256 을 담습니다(`plugins`). Releases 에서 받으신 프로그램은 서명한 키의 ID(`signer`)도 함께 담습니다. `host.version` 에는 이 PC 의 OS 버전을 담습니다(읽지 못하면 비어 있습니다) — 전에는 두 칸이 늘 비어 있었습니다. 칸마다의 뜻은 [연동 계약](https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%97%B0%EB%8F%99-%EA%B3%84%EC%95%BD.md) 문서에 있습니다.
* **치료 전으로 복원하기 화면에 그 치료를 한 검사 항목 표시**\
  *치료 전으로 복원하기*(`restore`) 화면의 머리에 그 치료를 한 검사 항목의 id 를 `검사 항목` 줄로 보여 드립니다. 이번 버전부터 치료한 작업에 나오며, 이전 버전에서 치료한 작업의 화면은 그대로입니다.
* **run --out-dir 이 치료를 마치면 치료 결과 파일 result.json 을 남김**\
  `run --out-dir` 이 치료를 마치면(종료 코드 1 · 3) 그 폴더에 `result.json` 을 남깁니다 — 항목마다의 결과와 종료 코드 이름(`exit_code`), 파일 항목에는 치료 전에 격리소에 담은 그 파일의 SHA-256(`sha256`)이 들어 있습니다. `scan` · `run` 은 결과 파일을 새로 쓰기 바로 앞에 같은 폴더의 지난 `result.json` 을 지우므로, 그 폴더의 `result.json` 은 늘 옆의 `plan.json` 과 같은 작업의 것입니다. `run` 의 화면과 종료 코드는 그대로이고, `apply` · `resume` 은 이 파일을 쓰지 않습니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 파일 항목의 `sha256` 은 지운 파일만이 아니라 치료가 고쳐 쓰고 남기는 파일(바로 가기 · 예약 작업 · 서비스 유닛 파일 등)의 치료 전 해시도 담습니다. 다른 보안 제품의 지표로 쓰실 때는 `op` 가 지우는 항목(`file.delete` 등)만 고르십시오.
* `result.json` 을 쓰지 못해도 치료와 종료 코드는 그대로이며 주의 한 줄을 보여 드립니다. 같은 폴더에 `result.json` 이라는 이름의 폴더처럼 지울 수 없는 것이 있으면 결과 파일을 쓰지 않고 아무것도 바꾸지 않은 채 사용법 오류(종료 코드 4)로 멈춥니다.
* `result.json` 에는 다른 결과 파일처럼 이 PC 의 이름과 격리소 경로가 들어 있습니다 — 공유하시기 전에 확인하십시오.

</details>
<!-- en -->
* **Result files carry the check item that produced them and the OS version**\
  The result files that `scan` and `run` leave in `--out-dir` (`artifacts.json`, `scan.json`, `plan.json`) and the file written by `verify --out` now carry, in `plugins`, the id and version of the check item that produced them and the SHA-256 of that check item folder's signed list file (`MANIFEST`). The program downloaded from Releases also carries the ID of the signing key (`signer`). `host.version` now carries this PC's OS version (empty if it cannot be read); before, both were always empty. What each field means is in the [integration contract](https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%97%B0%EB%8F%99-%EA%B3%84%EC%95%BD.md) (in Korean).
* **The Undo a treatment screen shows the check item that made the treatment**\
  The header of the *Undo a treatment* (`restore`) screen now shows the id of the check item that made the treatment on a `Check item` line. It appears for runs treated with this version; the screen for runs treated with earlier versions is unchanged.
* **run --out-dir leaves the treatment result file result.json when the treatment finishes**\
  When `run --out-dir` finishes a treatment (exit code 1 or 3), it leaves `result.json` in that folder with the result of each item, the exit code name (`exit_code`) and, for file items, the SHA-256 (`sha256`) of the file as it was put in the quarantine before treatment. `scan` and `run` delete an earlier `result.json` in the same folder just before writing new result files, so a `result.json` there always belongs to the same run as the `plan.json` next to it. The screen and exit codes of `run` are unchanged, and `apply` and `resume` do not write this file.

<details><summary><b>Notes and details</b></summary>

* The `sha256` of a file item covers not only deleted files but also files that the treatment rewrites and keeps (shortcuts, scheduled tasks, service unit files and so on), as they were before treatment. When you use it as an indicator in another security product, pick only the items whose `op` deletes (`file.delete` and so on).
* If `result.json` cannot be written, the treatment and the exit code stand and a one-line note is shown. If the same folder holds something named `result.json` that cannot be deleted, such as a folder, no result files are written, nothing is changed and it stops with a usage error (exit code 4).
* Like the other result files, `result.json` holds this PC's name and the quarantine path; check it before sharing.

</details>
