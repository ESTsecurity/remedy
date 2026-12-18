---
section: 프로그램
---
* **검사와 치료가 프로세스의 실행 파일 경로를 같은 곳에서 읽음** (Windows)\
  이제 검사와 치료 모두 프로세스의 실행 파일 경로를 Windows 가 그 프로세스를 만들 때 기록한 이름으로 읽습니다 — 전에는 치료 단계가 프로세스를 열어 경로를 물었으므로, 관리자 권한으로도 열 수 없는 서비스 프로세스는 검사가 찾고도 치료가 찾지 못할 수 있었습니다. 끝내면 PC 가 멈추는 중요한 시스템 프로세스를 가리는 판정도 같은 경로를 씁니다. 공유 폴더(`\\server\share\…`)에서 실행한 프로세스도 그 경로로 보입니다.

<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>

* 실행 중에 자기 파일 이름을 바꾸는 프로그램(자기 갱신 등)은 처음 실행한 때의 경로로 보입니다.
* 명령줄 · 인자는 전과 같이 그 프로세스 안에 적힌 값으로 읽습니다.

</details>
<!-- en -->
* **Scan and treatment read a process's executable path from the same place** (Windows)\
  Scan and treatment now both read a process's executable path from the name Windows recorded when it created the process; before, the treatment step opened the process to ask for its path, so a service process that cannot be opened even with administrator rights could be found by the scan but not by the treatment. The check that identifies critical system processes, whose termination would stop the PC, uses the same path. A process started from a shared folder (`\\server\share\…`) is also shown with that path.

<details><summary><b>Notes and details</b></summary>

* A program that renames its own file while it runs (for example, to update itself) is shown with the path it was started from.
* The command line and arguments are still read from the values written inside that process.

</details>
