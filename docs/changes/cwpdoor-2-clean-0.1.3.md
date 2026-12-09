---
section: rules
rules: [cwpdoor-2-clean]
---
* **찾거나 치료하면 메뉴 화면에 꼭 할 일 보여 드리기 — 프로그램 1.35.0 이상에서 돌기** (Linux)\
  메뉴에서 이 항목이 CWPdoor 를 찾거나 치료하면 그 아래 *꼭 할 일:* 에 공급사의 최신 CWP 패널을 다시 설치해 켜기 · 패널 자격 증명을 모두 바꾸기 · 패널을 켠 뒤 `ss -axp | grep integrity` 가 아무것도 내지 않는지 보기를 보여 드립니다. 판정과 치료는 그대로이며, 이 항목은 이제 프로그램 1.35.0 이상에서 돌고 내려받는 파일에 그 프로그램이 함께 들어 있습니다.
<!-- en -->
* **Must-do steps on the menu screen when found or treated — requires Program 1.35.0 or later** (Linux)\
  When this item finds or treats CWPdoor from the menu, the screen shows *Must do:* under the item — reinstall the latest CWP panel from the vendor and start it; change all panel credentials; and then check that `ss -axp | grep integrity` prints nothing. The verdict and the treatment are unchanged; this item now requires Program 1.35.0 or later, which comes in the same download.
