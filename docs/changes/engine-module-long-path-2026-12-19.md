---
section: 프로그램
---
* **긴 경로의 모듈을 실은 프로그램도 모듈 목록을 읽음** (Windows)\
  다른 프로그램에 실린 모듈 가운데 경로가 긴 것(영문 글자로 255자를 넘음 — 한국어 Windows 에서는 한글 한 글자를 두 자로 셉니다)이 하나라도 있으면 그 프로그램의 모듈 목록을 통째로 읽지 못하던 것을 고쳤습니다. 이제 그런 프로그램의 모듈도 모두 읽어, Windows 의 PHP · Node.js 점검이 정해 둔 자리 밖의 PHP 가 실려 있으면 *확인 필요* 로 알립니다. 전에는 모듈 목록을 읽지 못해 *확인 필요* 로 알리던 Apache 도 이제 실린 PHP 로 판정합니다. 보안 제품처럼 목록을 내주지 않는 프로그램은 전처럼 읽지 못한 것으로 적습니다.
<!-- en -->
* **Module lists are now read for programs that load a module from a long path** (Windows)\
  When any module loaded into another program had a long path (more than 255 characters in English letters; on Korean Windows each Korean character counts as two), the whole module list of that program could not be read; this is fixed. The modules of such programs are now all read, so the Windows PHP and Node.js checks report a PHP outside the expected locations loaded into them as *Review needed*. Apache servers that were previously reported as *Review needed* because their module list could not be read are now judged by the PHP they actually load. Programs that refuse to give their module list, such as security products, are still recorded as unreadable.
