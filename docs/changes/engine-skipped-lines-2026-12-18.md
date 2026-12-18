---
section: 프로그램
---
* **진행 기록(--events)의 건너뜀 줄을 건너뛴 대상마다 한 줄로 맞춤**\
  치료가 보호 대상이라 끝내지 않은 프로세스를 알리는 `skipped` 줄이 이제 대상마다 한 줄입니다 — 전에는 다시 시도할 횟수를 정한 치료 계획에서 같은 프로세스의 줄이 시도마다 다시 나왔고, 함께 끝내도록 한 하위 프로세스 가운데 보호 대상은 줄이 없었습니다. 치료 결과와 종료 코드는 그대로입니다. 읽는 규칙은 [연동 계약](https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%97%B0%EB%8F%99-%EA%B3%84%EC%95%BD.md) 문서에 있습니다.
<!-- en -->
* **The skipped lines in the progress record (--events) are now one per skipped target**\
  A `skipped` line, which reports a process that treatment did not terminate because it is protected, now appears once per target; before, a treatment plan that set a retry count repeated the line for the same process on every attempt, and a protected process among the child processes to be terminated with it had no line. The treatment result and the exit code stay the same. The reading rules are in the [integration contract](https://github.com/ESTsecurity/remedy/blob/main/docs/%EC%97%B0%EB%8F%99-%EA%B3%84%EC%95%BD.md) (in Korean).
