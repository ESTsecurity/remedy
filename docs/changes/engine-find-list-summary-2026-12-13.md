---
section: 프로그램
---
* **항목이 많을 때 — 찾기 결과를 한 목록으로 · 검사 요약을 짧게**\
  검사 항목이 20개를 넘어 '이름 · 제품 · CVE 로 찾기' 를 쓰실 때, 찾은 항목을 20개씩 쪽으로 넘기지 않고 한 목록으로 보여 드립니다. 방향키 화면에서는 목록을 위아래로 넘겨 보실 수 있고, 번호를 치시면 그 항목으로 바로 갑니다. 시험용 항목 300개에서 찾은 항목 가운데 마지막 항목을 고르는 데 누르는 키가 Windows 21번에서 10번으로(찾은 100개), Linux 18번에서 9번으로(찾은 73개) 줄었습니다. 검사(빠른 · 정밀 · 모두 검사)의 요약에서는 찾음 · 확인 필요로 적힌 항목마다 적던 결과 폴더 줄을 요약 끝 한 줄(그 폴더들이 든 폴더)로 모아, 시험용 항목 300개의 빠른 검사 요약이 Windows 104줄에서 55줄로, Linux 42줄에서 24줄로 줄었습니다. 판정 · 결과 파일 · 종료 코드는 그대로이고, 항목이 20개 이하일 때의 화면도 그대로입니다.
<!-- en -->
* **When there are many items — search results in one list · a shorter scan summary**\
  When you have more than 20 items and use 'Search by name · product · CVE', the matches are now shown as one list instead of pages of 20. On the arrow-key screen you can scroll through the list, and typing a number goes straight to that item. With 300 test items, picking the last match took 10 key presses instead of 21 on Windows (100 matches) and 9 instead of 18 on Linux (73 matches). In the scan summary (quick, full and scan-all), the result-folder line under each item listed as found or needing review is now a single line at the end (the folder that holds them), so the quick scan summary for 300 test items went from 104 lines to 55 on Windows and from 42 to 24 on Linux. Verdicts, result files and exit codes are unchanged, and so are the screens when there are 20 or fewer items.
