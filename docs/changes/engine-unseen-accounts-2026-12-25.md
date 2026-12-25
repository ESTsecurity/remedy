---
section: 프로그램
---
* **검사하지 못한 사용자 폴더가 있으면 *위협 없음* 이나 *취약한 곳 없음* 대신 *확인 필요* 로 알림**\
  사용자 폴더를 보는 항목은 컴퓨터 한 대에서 64개까지 검사합니다. 전에는 64개를 넘은 폴더를 보지 않고도 *위협 없음* 이나 *취약한 곳을 찾지 못했습니다* 로 끝났습니다. 이제는 *확인 필요*(종료 코드 6)로 끝내고, 검사하지 못한 폴더의 수와 앞의 5개를 알려 드립니다. 위협이나 취약한 곳을 찾았을 때의 결과는 그대로입니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 결과 줄에는 *관측이 불완전해 '위협 없음' 을 말할 수 없습니다.* 라고 나옵니다. 취약점 점검 항목에는 *다 보지 못해 '취약하지 않다' 를 말할 수 없습니다.* 라고 나옵니다.
* 사용자 폴더가 64개 이하(Linux 는 `/root` 까지 더한 수)인 보통의 컴퓨터에서는 결과가 바뀌지 않습니다. 폴더가 이미 지워진 계정은 세지 않습니다.
* Windows 에서는 remedy 가 알지 못하는 종류의 계정에 사용자 폴더가 있을 때도 *확인 필요* 로 알려 드립니다.
* Linux 에서는 `/home` 바로 아래의 사용자 폴더와 `/root` 를 더해 64개까지 봅니다. `/home` 의 목록을 읽지 못한 때도 *확인 필요* 로 알려 드립니다.
* 검사하지 못한 폴더는 따로 확인하십시오. 전체 목록은 결과 폴더의 `scan.json` 안 `unseen_accounts` 에 있습니다.
* 검사하지 못한 폴더가 있으면 메뉴의 *치료가 유지됐는지 다시 보기* 와 다시 시작한 뒤의 자동 검사에는 *치료를 확인하지 못했습니다* 라고 나옵니다. 치료에 실패했다는 뜻은 아닙니다.
* 자동으로 검사하도록 설정해 두셨으면 종료 코드가 0 에서 6 으로 바뀔 수 있습니다.

</details>

* **여러 사용자의 계정이 함께 감염된 PC 에서 치료가 안전장치로 멈출 수 있던 문제를 고침** (Windows)\
  시작 프로그램처럼 사용자마다 따로 있는 같은 레지스트리 자리를 한 자리로 셉니다. 한 번에 지우는 자리의 상한은 그대로입니다.

* **이름이 긴 레지스트리 값도 Windows 가 허용하는 길이까지 읽음** (Windows)\
  레지스트리를 보는 모든 항목에 해당합니다.
<!-- en -->
* **If a user folder could not be scanned, the result is now *Review needed* instead of *No threat was found* or *No vulnerability was found***\
  Items that look at user folders scan up to 64 of them on one computer. Before, a run could end with *No threat was found* or *No vulnerability was found* without looking at the folders past 64. Now it ends with *Review needed* (exit code 6) and shows how many folders it could not scan and the first 5 of them. The result when a threat or a vulnerability is found is unchanged.

<details><summary><b>Notes and details</b></summary>

* The result line says *Observation incomplete: cannot declare 'no threat'.* For vulnerability checks it says *Observation incomplete: cannot declare 'not vulnerable'.*
* On an ordinary computer with 64 user folders or fewer (on Linux, including `/root`), results do not change. Accounts whose folder has already been deleted are not counted.
* On Windows, it also says *Review needed* when an account of a kind remedy does not know has a user folder.
* On Linux, it looks at up to 64 folders in total: the user folders directly under `/home`, plus `/root` itself. It also says *Review needed* when the list of `/home` cannot be read.
* Check the folders it could not scan separately. The full list is in `unseen_accounts` in `scan.json` in the results folder.
* If some folders could not be scanned, *Re-check that the treatment held* in the menu and the automatic check after a restart say *The treatment could not be confirmed.* This does not mean the treatment failed.
* If you run remedy automatically, the exit code can change from 0 to 6.

</details>

* **Fixed a problem where a safety limit could stop treatment on PCs where several accounts are infected** (Windows)\
  The same registry location of each user, such as startup entries, is now counted as one location. The limit on how many locations one treatment can change is unchanged.

* **Registry values with long names are now read up to the length Windows allows** (Windows)\
  This applies to every item that looks at the registry.
