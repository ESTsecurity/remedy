<!-- 설계-09 §4의 공통 완료 조건을 PR 단위로 확인한다. Checks design-09 §4's common completion conditions per PR. -->

## What / 무엇을

<!-- One paragraph, including why it is needed. / 한 문단. 왜 필요한지까지. -->

## Related design / 관련 설계

<!-- The design document and section it is based on, e.g. 설계-03 §2. / 근거가 된 설계 문서와 절. 예: 설계-03 §2 -->

## Checks / 확인

- [ ] **CI green / CI 초록** — every job active at the time / 그 시점에 활성인 작업 전부
- [ ] **No regression / 회귀 없음** — earlier phases' verification still passes / 이전 Phase 검증이 여전히 통과
- [ ] **Guard reverse check / 가드 역검증** — I **deliberately violated** each guard or invariant this change adds, **saw it fail**, and kept that case as a test / 이 변경으로 추가한 가드·불변식을 **일부러 위반해 실패하는 것을 확인**했고, 그 케이스를 테스트로 남겼다
      <!-- If no guard was added, write "n/a / 해당 없음". Do not leave it blank. / 추가한 가드가 없으면 "해당 없음" 이라고 적을 것. 빈칸으로 두지 말 것 -->
- [ ] **Docs in sync / 문서 동기화** — the implementation and the design documents agree. If I found a design error, **I fixed the document first** / 구현과 설계 문서가 일치한다. 설계 오류를 발견했다면 **문서를 먼저 고쳤다**
- [ ] **Traceability / 추적성** — `cargo xtask trace` passes / 통과

## If you touched destructive actions / 파괴 동작을 건드렸다면

- [ ] For a new Op, I set its undo class · required backup · risk class (설계-03 §2) / 새 Op 를 추가했다면 되돌림 등급·필수 백업·위험 등급을 정했다 (설계-03 §2)
- [ ] For an undoable Op, I checked the apply → restore round trip / 되돌림 가능 Op 는 apply → restore 왕복을 확인했다
- [ ] I checked what the protected list and limits catch / 보호 목록·상한에 걸리는 것을 확인했다
- [ ] 0 destructive Actions on the clean corpus (G1) / 청정 코퍼스에서 파괴 Action 0건 (G1)

## What remains / 남는 것

<!-- What this PR does not do and why. Write "none / 없음" explicitly if so. / 이 PR 에서 하지 않은 것과 그 이유. "없음" 도 명시할 것. -->
