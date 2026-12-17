---
section: 프로그램
---
* **진행 기록(--events)을 보통 파일 자리에만 쓰고, 같은 파일의 다른 이름도 알아봄**\
  `--events` 에 폴더 · 장치 · 링크나 다른 이름(하드 링크)도 가진 파일을 주시면 이제 그 파일을 비우지 않고, 이 PC 를 바꾸지 않은 채 사용법 오류(종료 코드 4)로 멈춥니다. 그 치료 · 되돌리기가 읽거나 쓰는 파일을 공유 경로(`\\localhost\C$\…`)나 bind mount 처럼 다른 이름으로 가리키셔도 같은 파일로 알아보고 멈춥니다 — 전에는 경로의 글자만 견주었습니다. `--status-file` 도 같은 방법으로 상태 폴더 안 · 결과 폴더 바로 안을 알아봅니다.
* **진행 기록을 쓰지 못하면 그 뒤의 줄은 쓰지 않고 표준 오류에 알림**\
  디스크가 가득 차는 등으로 진행 기록 한 줄을 쓰지 못하면, 반쯤 쓴 그 줄을 지우고 표준 오류에 알림 한 줄을 낸 뒤 그 뒤의 줄은 쓰지 않습니다 — 전에는 쓰지 못한 줄만 건너뛰어 기록 중간이 빠질 수 있었습니다. 치료 · 되돌리기와 종료 코드는 그대로입니다. 다른 프로그램에서 무인으로 치료하실 때는 `--status-file` 을 함께 주시면 결과를 상태 파일로 가르실 수 있습니다. 읽는 규칙은 [연동 계약](https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%97%B0%EB%8F%99-%EA%B3%84%EC%95%BD.md) 문서에 있습니다.
<!-- en -->
* **The progress record (--events) is written only to a plain file place, and other names of the same file are recognized**\
  If you give `--events` a folder, a device, a link, or a file that also has other names (hard links), the file is no longer emptied; the run stops with a usage error (exit code 4) without changing this PC. A file that the treatment or restore reads or writes is now recognized and refused even when you name it another way, such as a share path (`\\localhost\C$\…`) or a bind mount; before, only the text of the paths was compared. `--status-file` uses the same check for the state folder and directly inside the result folder.
* **When a progress record line cannot be written, later lines are not written and a note goes to standard error**\
  If a progress record line cannot be written (for example, the disk is full), the half-written line is removed, one note goes to standard error, and no later lines are written; before, only the failed line was skipped, so lines could go missing in the middle. The treatment or restore and the exit code stay the same. When another program runs treatment unattended, also give `--status-file` so the result can be told from the status file. The reading rules are in the [integration contract](https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%97%B0%EB%8F%99-%EA%B3%84%EC%95%BD.md).
