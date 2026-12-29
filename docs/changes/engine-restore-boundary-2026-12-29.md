---
section: 프로그램
---
* **보안 취약점 수정 — 출처를 모르는 격리 파일이나 치료 계획으로 시스템의 보호 대상을 바꿀 수 있던 문제를 막음, 새 버전 사용 권장**\
  다른 사람이 만든 격리 파일(`.rq`)을 제자리로 복원하거나 다른 사람이 만든 치료 계획을 실행하면, 시스템 폴더 보호가 적용되지 않는 경우가 있었습니다. 이제 복원과 치료 모두 실제로 바뀌는 자리를 기준으로 보호 대상을 확인하고, 확인할 수 없는 자리는 바꾸지 않습니다.

* **제자리 복원은 이 컴퓨터에서 치료한 것만**\
  격리 파일을 원래 자리로 되돌리려면 치료할 때 남긴 기록이 이 컴퓨터에 있어야 합니다. 이 컴퓨터에서 치료한 결과를 되돌리는 보통의 복원은 그대로입니다. 다른 컴퓨터에서 받은 격리 파일은 `--extract-to` 로 새 폴더에 꺼내십시오.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 출처를 모르는 격리 파일과 치료 계획은 복원하거나 실행하지 마십시오.
* 1.40.0 까지는 보호 대상인 파일만 치료 기록을 확인했습니다. 이제 파일 · 레지스트리 · 예약 작업 · 서비스 등 모든 항목을 확인합니다.
* `--container` 로 복원하실 때는 치료할 때 쓴 `--state-dir` 를 함께 주십시오. 메뉴에서 치료하셨으면 받은 폴더 안의 `state` 폴더입니다.
* 상태 폴더에는 치료 기록뿐 아니라 격리한 파일과 그것을 여는 열쇠도 있습니다. 되돌릴 일이 남아 있으면 지우지 마십시오.
* 보호 대상이거나 치료 기록이 없어 복원이 멈추면 종료 코드는 5 이고, 까닭이 그 항목 아래에 나옵니다. 치료 기록 파일을 읽지 못하면 4 입니다. 두 경우 모두 아무것도 바꾸지 않은 상태입니다.
* 이 컴퓨터에서 검사하고 치료할 때 이름만으로 자리를 확인할 수 없는 대상은 그 항목만 미루고, 까닭과 함께 화면에 표시합니다. 나머지는 그대로 치료합니다. 다른 곳에서 받은 치료 계획에 그런 대상이 있으면 계획 전체를 실행하지 않습니다.
* 탐지 룰과 탐지 결과는 바뀌지 않습니다.

</details>
<!-- en -->
* **Security fix — protected system locations could be changed through a quarantine file or a treatment plan from an unknown source; updating is recommended**\
  When restoring a quarantine file (`.rq`) made by someone else to its original place, or running a treatment plan made by someone else, the protection of system folders did not apply in some cases. Restores and treatments now check protection against the place that would actually be changed, and leave alone any place that cannot be checked.

* **Only items treated on this computer are restored in place**\
  Putting a quarantined item back in its original place now requires the record written on this computer during treatment. Ordinary restores of what was treated on this computer work as before. For a quarantine file received from another computer, use `--extract-to` to take the contents out into a new folder.

<details><summary><b>Notes and details</b></summary>

* Do not restore quarantine files or run treatment plans from an unknown source.
* Up to 1.40.0, only protected files were checked against the treatment record. Now every item is checked, including files, registry entries, scheduled tasks and services.
* When restoring with `--container`, also give the `--state-dir` used for the treatment. If you treated from the menu, it is the `state` folder inside the downloaded folder.
* The state folder holds the quarantined files and the key that opens them as well as the treatment record. Do not delete it while you may still need to undo a treatment.
* When a restore stops because an item is protected or has no treatment record, the exit code is 5 and the reason is shown under the item. If the treatment record cannot be read, it is 4. Nothing has been changed in either case.
* When you check and treat this computer, a target whose place cannot be determined from its name is put off on its own and shown with the reason. Everything else is treated as usual. If a treatment plan received from elsewhere contains such a target, the whole plan is not run.
* Detection rules and detection results are unchanged.

</details>
