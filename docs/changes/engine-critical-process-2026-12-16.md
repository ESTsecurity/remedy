---
section: 프로그램
---
* **치료가 끝내지 않는 중요한 시스템 프로세스를 검사 단계와 같은 기준으로 가림**\
  치료는 끝내면 PC 가 멈추는 중요한 시스템 프로세스(예: `lsass.exe` · `csrss.exe`)를 끝내지 않습니다. 이제 치료 단계도 검사 단계와 같은 기준으로, 그 실행 파일이 이 PC 의 Windows 시스템 폴더(`System32`)에 있는 그 파일일 때만 그 프로세스로 봅니다 — 같은 이름을 쓴 다른 자리의 프로그램은 치료 대상이면 끝냅니다. 리눅스에서는 제자리의 `systemd` · `init` 도 끝내지 않습니다.
<!-- en -->
* **Treatment identifies the critical system processes it never terminates by the same rule as the scan**\
  Treatment never terminates critical system processes whose termination would stop the PC (for example `lsass.exe` or `csrss.exe`). The treatment step now uses the same rule as the scan step and treats a process as one of them only when its executable is that file in this PC's Windows system folder (`System32`); a program elsewhere that uses the same name is terminated if it is a treatment target. On Linux, `systemd` and `init` in their own places are not terminated either.
