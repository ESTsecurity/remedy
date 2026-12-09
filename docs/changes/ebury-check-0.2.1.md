---
section: rules
rules: [ebury-check]
---
* **찾으면 메뉴 화면에 꼭 할 일 보여 드리기 — 프로그램 1.35.0 이상에서 돌기** (Linux)\
  메뉴에서 검사해 Ebury 를 찾으면 그 항목 아래 *꼭 할 일:* 에 SSH 가 아닌 콘솔에서 `keyutils-libs` 나 `libkeyutils1` 을 다시 설치하기 · 다시 점검한 뒤 재부팅하기 · 이 서버를 오간 자격 증명을 모두 바꾸기를 보여 드립니다. 판정은 그대로이며, 이 항목은 이제 프로그램 1.35.0 이상에서 돌고 내려받는 파일에 그 프로그램이 함께 들어 있습니다.
<!-- en -->
* **Must-do steps on the menu screen when found — requires Program 1.35.0 or later** (Linux)\
  When a scan from the menu finds Ebury, the screen shows *Must do:* under the item — from a console (not SSH), reinstall `keyutils-libs` or `libkeyutils1`; check again, then reboot; and change every credential used on this server, inbound or outbound. The verdict is unchanged; this item now requires Program 1.35.0 or later, which comes in the same download.
