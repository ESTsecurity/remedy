---
section: 프로그램
---
* **메뉴 첫 화면의 배너를 창 안에 맞추기 — 목록과 함께 들지 않으면 한 줄로**\
  첫 화면의 로고 배너와 목록이 창에 함께 들어가지 않으면 배너를 한 줄로 줄여, 배너 윗줄이 창 위로 밀려 보이지 않던 일을 고쳤습니다. 예를 들어 Windows 기본 콘솔(120×30)에서 관리자로 연 첫 화면과 리눅스 80×24 창에서는 한 줄 배너가, 창이 넉넉하면 로고 배너가 보입니다. 항목 · 번호 · 결과 파일 · 종료 코드는 그대로입니다(창이 낮아 목록을 넘겨 보이는 화면에서는 목록이 조금 덜 보입니다).
* **그 밖의 고침**\
  YARA 룰을 실행하는 구성 요소가 쓰는 의존 라이브러리 ecdsa 를 배포처가 거둬들인 0.17.0 대신 0.17.1 로 올렸습니다.
<!-- en -->
* **First-screen banner kept inside the window — one line when it does not fit with the list**\
  When the logo banner and the list on the first screen do not fit in the window together, the banner now takes a single line, so its top is no longer pushed out of view. For example, the first screen opened as administrator in the default Windows console (120×30) and an 80×24 Linux window show the one-line banner; a taller window shows the logo banner. Items, numbers, result files and exit codes are unchanged (in a short window where the list scrolls, slightly less of the list is shown).
* **Other fixes**\
  The ecdsa library, used by the component that runs YARA rules, is updated to 0.17.1 instead of 0.17.0, which its publisher withdrew.
