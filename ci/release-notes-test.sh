#!/bin/bash
# ci/release-notes.sh 의 시험 — 저장소 밖 임시 폴더에 그 스크립트가 읽는 파일을 옮겨, 두 종류(룰만 · 엔진)의 본문이 지어지는지와
# 멈춤 장치마다 멈추는지 본다.
#
#   bash ci/release-notes-test.sh      (저장소 루트에서)
#
# 위협 표는 배포 잡과 같은 `cargo xtask threats --print`(지금 트리의 룰 매니페스트 — 표 머리 · '하는 일' 문구가 스크립트의 칸
# 읽기 · `job_name` 과 어긋나면 여기서 깨진다)를 `--table` 로, 영어 표(`--lang en`)를 `--table-en` 으로 주고, 바뀐 내용은 두
# 종류의 칸 본문을 두 말로 `--changes` · `--changes-en` 으로 준다(배포 잡은 `cargo xtask changes [--lang en]` 으로 짓는다).
# README 의 표는 하루 한 번 짓는 생성물이라 하루 늦을 수 있어 쓰지 않는다 — 룰 폴더를 지우거나 이름을 바꾼 PR 에서 옛 줄
# 때문에 잘못 멈췄다(2026-11-21 반박 검토). 버전은 가짜 값(룰 2099.01.01 · 엔진
# 9.9.9)이고 지금 Latest 는 `--prev` 와 그 Release 이름 `--prev-name` 으로 준다. 망을 쓰지 않는다 — cargo 는 그 표를 짓는 데만
# 쓴다. Git Bash · 리눅스에서 돈다.
#
# 2절은 머리의 버전 줄(프로그램 · 룰 칸마다 지난 공개본 → 이 출시)과 짧은 꼴(첫 화면은 칸마다 제목 줄 · 그 아래 알아두실 점 접기와
# 자세한 내용 접기)을 기대 본문과 바이트로 견준다 — 기대 본문은 아래 *.exp 다.
#
# 본문은 영어 본문 + 접어 둔 한국어 본문이다(2026-12-06). 본문마다 (1) 한국어 접기 안쪽이 **옛 스크립트**(아래 OLD — 영어 본문을
# 더하기 전의 마지막 ci/release-notes.sh)가 같은 입력 · 지금 한국어 틀로 지은 본문과 바이트까지 같고, (2) 영어 본문의 2절이 영어
# 기대 본문(*.en.exp — 짧은 꼴의 가장자리 셋은 한국어 경우에서 알아두실 점 summary · 접기 이름만 영어로 바꿔 짓는다)과 같고,
# (3) 영어 본문의 2절 밖(틀 · 지금 위협 표의 영어 이름 · 묶음)에 한글이 없는지 본다. 한국어 본문의 짓기를 일부러 바꾸면 OLD 를 그
# 커밋으로 옮긴다(옛 스크립트는 git 에서 읽는다 — 얕은 사본이면 멈춘다 · CI 의 리눅스 잡은 역사 전체를 받는다).
#
# 종료 코드: 0 = 모든 경우가 기대대로 · 1 = 하나라도 아니다 · 2 = 저장소 루트에서 부르지 않았다.
set -u
export LC_ALL=C.UTF-8
OLD=7998a35e2b7d809c96ae750eed0b48f039972917
for f in ci/release-notes.sh .github/release-notes.md .github/release-notes.en.md README.md Cargo.toml; do
    [ -f "$f" ] || { echo "$f 가 없다 — 저장소 루트에서 부를 것" >&2; exit 2; }
done
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
BASE="$W/base"
mkdir -p "$BASE/ci" "$BASE/.github"
cp ci/release-notes.sh "$BASE/ci/"
if ! git show "$OLD:ci/release-notes.sh" >"$BASE/ci/release-notes.old.sh" 2>/dev/null || [ ! -s "$BASE/ci/release-notes.old.sh" ]; then
    echo "옛 스크립트($OLD:ci/release-notes.sh)를 읽지 못했다 — git fetch --unshallow 뒤 다시" >&2
    exit 2
fi
cp .github/release-notes.md .github/release-notes.en.md "$BASE/.github/"
cp Cargo.toml "$BASE/"
cp -r plugins "$BASE/plugins"
if ! cargo xtask threats --print 2>/dev/null | tr -d '\r' | sed '/^$/d' >"$BASE/table.md" || [ ! -s "$BASE/table.md" ]; then
    echo "위협 표를 짓지 못했다 — cargo xtask threats --print" >&2
    exit 2
fi
if ! cargo xtask threats --print --lang en 2>/dev/null | tr -d '\r' | sed '/^$/d' >"$BASE/table-en.md" || [ ! -s "$BASE/table-en.md" ]; then
    echo "영어 위협 표를 짓지 못했다 — cargo xtask threats --print --lang en" >&2
    exit 2
fi

# 두 종류의 칸 본문 — 엔진(위협 소제목 · 프로그램 · 접는 블록 둘)과 룰만(위협 소제목 · 그 밖). 줄 끝의 \ 는 칸 규칙의 항목 안
# 줄바꿈이다(칸마다 둘 — 본문에 그대로 옮겨지는지 render 가 센다).
printf '%s\n' \
    '### 프로그램' \
    '' \
    '* **검사 엔진의 구성 요소 업데이트**\' \
    '  구성 요소를 보안 고침이 든 버전으로 올렸습니다.' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 화면 · 결과 파일 · 종료 코드는 이전 버전과 같습니다.' \
    '' \
    '</details>' \
    '' \
    '### 시험 점검' \
    '' \
    '* **시험 항목 탐지** (Windows)\' \
    '  시험 문장입니다.' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 판정 기준은 이전 버전과 같습니다.' \
    '' \
    '</details>' >"$BASE/engine.md"
printf '%s\n' \
    '### 시험 점검' \
    '' \
    '* **시험 항목 점검** (Linux)\' \
    '  시험 문장입니다.' \
    '' \
    '### 그 밖' \
    '' \
    '* **릴리스 이름의 꼴 정리**\' \
    '  시험 문장입니다.' >"$BASE/rules.md"
# 두 칸 본문의 영어 짝 — `cargo xtask changes --lang en` 의 꼴(소제목은 위협 표의 영어 이름 · Program · Other · 알아두실 점 접기의
# 여는 줄은 영어로 정한 꼴).
printf '%s\n' \
    '### Program' \
    '' \
    '* **Scan engine component update**\' \
    '  Components were updated to versions with security fixes.' \
    '' \
    '<details>' \
    '<summary><b>Notes and details</b></summary>' \
    '' \
    '* Screens · result files · exit codes are the same as the previous version.' \
    '' \
    '</details>' \
    '' \
    '### Test check' \
    '' \
    '* **Test item detection** (Windows)\' \
    '  Test sentence.' \
    '' \
    '<details>' \
    '<summary><b>Notes and details</b></summary>' \
    '' \
    '* The verdict criteria are the same as the previous version.' \
    '' \
    '</details>' >"$BASE/engine.en.md"
printf '%s\n' \
    '### Test check' \
    '' \
    '* **Test item check** (Linux)\' \
    '  Test sentence.' \
    '' \
    '### Other' \
    '' \
    '* **Release name format cleanup**\' \
    '  Test sentence.' >"$BASE/rules.en.md"
# 짧은 꼴의 가장자리 — 한 칸에 항목 둘(알아두실 점은 제 항목의 제목과 함께 알아두실 점 접기로 · 나머지는 자세한 내용 접기로) ·
# 다른 꼴의 접기(펴지 않고 남긴다) · 제목뿐인 칸(접기가 없다) · 문단과 코드 블록 안의 '* '(제목이 아니다).
printf '%s\n' \
    '### 프로그램' \
    '' \
    '* **A** (Linux)\' \
    '  설명 A.' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 A' \
    '' \
    '</details>' \
    '' \
    '* **B**\' \
    '  설명 B.' \
    '  * 하위 B' \
    '' \
    '<details><summary><b>Windows 에서</b></summary>' \
    '' \
    '* 다른 꼴' \
    '' \
    '</details>' \
    '' \
    '### 시험 점검' \
    '' \
    '* **제목만** (Linux)' \
    '' \
    '### 그 밖' \
    '' \
    '설명 문단입니다.' \
    '' \
    '```text' \
    '* 코드 안의 별표' \
    '```' \
    '' \
    '* **C**' >"$BASE/edge.md"
# 알아두실 점 접기의 한 줄 꼴(`<details><summary>…</summary>` — 룰 조각의 꼴)과 닫는 줄의 꼴 — 들여 쓴 닫는 줄 · 끝 공백이 붙은
# 닫는 줄은 펴고, 글과 같은 줄에서 닫는 접기는 펴지 않고 원문 그대로 둔다(여는 줄만 지우면 짝이 어긋나 태그를 민 뒤에야 멈춘다).
printf '%s\n' \
    '### 프로그램' \
    '' \
    '* **A** (Linux)\' \
    '  설명 A.' \
    '' \
    '<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 A' \
    '' \
    '  </details>' \
    '' \
    '### 시험 점검' \
    '' \
    '* **B**\' \
    '  설명 B.' \
    '' \
    '<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 B' \
    '' \
    '</details> ' \
    '' \
    '### 그 밖' \
    '' \
    '* **C**' \
    '' \
    '<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 C</details>' >"$BASE/close.md"
# 알아두실 점 접기를 어디에 두나 — 한 칸에 알아두실 점이 있는 조각 둘(둘 다 알아두실 점 접기에 제 제목과 하위 줄로, 원문 차례) ·
# 알아두실 점만 있고 설명이 없는 칸(알아두실 점 접기만) · 설명만 있는 칸(자세한 내용 접기만) · 같은 줄에서 닫는 접기(펴지 않고
# 자세한 내용 접기에 원문 그대로 · 알아두실 점 접기에 없다) · 앞에 꼭대기 항목이 없는 접기(딸릴 제목이 없어 펴지 않는다) ·
# 항목 여럿 뒤의 접기 하나(어느 항목의 것인지 몰라 제목 없이 원문 그대로 · 공개한 엔진 조각의 꼴 — 그 뒤 항목 하나의 접기는 제
# 제목과) · 한 항목 뒤의 접기 둘(제목 한 번 · 뒤 덩이는 빈 줄 하나를 두고 같은 들여쓰기로 잇는다) · 빈 접기 · 문단 뒤의 접기 · 코드
# 블록 안의 접기(항목 아래 들인 블록 · 들이지 않은 블록) · 다른 꼴 접기 안의 접기(넷 다 펴지 않는다) · 들인 코드 블록이나 다른 꼴
# 접기 뒤의 접기(그 안의 들이지 않은 줄이 목록을 끝내지 않아 제 제목과) · 설명 줄 바로 뒤의 접기(옮긴 뒤의 빈 줄을 남긴다) · 옮긴
# 접기 뒤의 들이지 않은 문단(잇기와 목록을 끊어 그 뒤 접기는 자세한 내용 접기에 원문 그대로) · 항목 여럿 뒤의 접기 둘(제목 없이 ·
# 뒤 덩이도 들이지 않고 빈 줄 하나 뒤에 — 빈 줄이 없으면 뒤 문단이 앞 항목에 붙는다) · 한 줄에서 닫고 다시 여는 줄
# (`</details><details>`)로 닫히는 접기와 글을 사이에 두고 닫고 다시 여는 줄로 닫히는 접기(둘 다 펴지 않고 원문 그대로 — 줄
# 끝의 순 증감으로만 세면 뒤의 다른 꼴 접기까지 옮겼다) · 안쪽 접기만 한 줄에서 닫고 다시 열고 바깥은 혼자 닫는 줄로 닫히는
# 접기 · 한 줄 안쪽 접기를 담은 접기(둘 다 제 제목과 — 가드가 지금 깊이 · 닫기 뒤의 여는 태그를 함께 보는지 잡는다).
printf '%s\n' \
    '### 시험 점검' \
    '' \
    '* **A** (Linux)\' \
    '  설명 A.' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 A1' \
    '* 알 A2' \
    '' \
    '</details>' \
    '' \
    '* **B**\' \
    '  설명 B.' \
    '' \
    '<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 B' \
    '' \
    '</details>' \
    '' \
    '### 프로그램' \
    '' \
    '* **C** (Windows)' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 C' \
    '' \
    '</details>' \
    '' \
    '### 그 밖' \
    '' \
    '* **D**' \
    '  * 하위 D' \
    '' \
    '### 다른 점검' \
    '' \
    '* **E**' \
    '' \
    '<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 E</details>' \
    '' \
    '* **F**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 F' \
    '' \
    '</details>' \
    '' \
    '### 앞 항목 없음' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 G' \
    '' \
    '</details>' \
    '' \
    '* **G**' \
    '' \
    '### 항목 여럿' \
    '' \
    '* **H1**' \
    '  설명 H1.' \
    '* **H2**' \
    '  설명 H2.' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 H' \
    '  * 알 H 하위' \
    '' \
    '</details>' \
    '' \
    '* **H3**' \
    '' \
    '<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 H3' \
    '' \
    '</details>' \
    '' \
    '### 알아두실 점 둘' \
    '' \
    '* **I**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 I1' \
    '' \
    '</details>' \
    '' \
    '<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 I2' \
    '' \
    '</details>' \
    '' \
    '### 빈 알아두실 점' \
    '' \
    '* **J**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '</details>' \
    '' \
    '### 문단 뒤 접기' \
    '' \
    '* **K**' \
    '' \
    '문단 L 입니다.' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 L' \
    '' \
    '</details>' \
    '' \
    '### 코드 안의 접기' \
    '' \
    '* **M**' \
    '  설명 M.' \
    '' \
    '  ```text' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '* 들인 코드 안의 접기' \
    '</details>' \
    '  ```' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 M' \
    '' \
    '</details>' \
    '' \
    '```text' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '* 코드 안의 접기' \
    '</details>' \
    '```' \
    '' \
    '### 다른 꼴 접기 뒤' \
    '' \
    '* **Q**' \
    '' \
    '<details><summary><b>Windows 에서</b></summary>' \
    '' \
    '* 다른 꼴 Q' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 Q' \
    '' \
    '</details>' \
    '' \
    '### 접기 안의 접기' \
    '' \
    '* **N**' \
    '' \
    '<details><summary><b>Windows 에서</b></summary>' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 N' \
    '' \
    '</details>' \
    '' \
    '</details>' \
    '' \
    '### 빈 줄 없는 접기' \
    '' \
    '* **O**' \
    '  설명 O.' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 O' \
    '' \
    '</details>' \
    '' \
    '* **P**' \
    '' \
    '### 옮긴 접기 뒤 문단' \
    '' \
    '* **X**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 X' \
    '' \
    '</details>' \
    '' \
    '문단 X 입니다.' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 X 뒤' \
    '' \
    '</details>' \
    '' \
    '### 항목 여럿 뒤 접기 둘' \
    '' \
    '* **R1**' \
    '* **R2**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 R' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '문단 R 입니다.' \
    '' \
    '</details>' \
    '' \
    '### 닫고 다시 여는 줄' \
    '' \
    '* **Y**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 Y' \
    '' \
    '</details><details>' \
    '<summary><b>Windows 에서</b></summary>' \
    '' \
    '* 다른 꼴 Y' \
    '' \
    '</details>' \
    '' \
    '### 닫고 글 뒤 다시 여는 줄' \
    '' \
    '* **Z**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 Z' \
    '' \
    '</details> 사이 <details>' \
    '<summary><b>Windows 에서</b></summary>' \
    '' \
    '* 다른 꼴 Z' \
    '' \
    '</details>' \
    '' \
    '### 안쪽 접기만 닫고 다시 여는 줄' \
    '' \
    '* **U**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 U' \
    '' \
    '<details>' \
    '<summary><b>안쪽 하나</b></summary>' \
    '' \
    '안쪽 U1 입니다.' \
    '' \
    '</details><details>' \
    '<summary><b>안쪽 둘</b></summary>' \
    '' \
    '안쪽 U2 입니다.' \
    '' \
    '</details>' \
    '' \
    '</details>' \
    '' \
    '### 한 줄 안쪽 접기' \
    '' \
    '* **T**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 T' \
    '' \
    '<details><summary><b>한 줄</b></summary>한 줄 T 입니다.</details>' \
    '' \
    '</details>' >"$BASE/notes.md"

# 기대 2절 본문(머리 줄 · '지난 버전의 변경 내용은' 줄 사이 — 틀의 앞뒤 빈 줄은 뺀다).
printf '%s\n' \
    '### 프로그램' \
    '' \
    '* **검사 엔진의 구성 요소 업데이트**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **검사 엔진의 구성 요소 업데이트**' \
    '  * 화면 · 결과 파일 · 종료 코드는 이전 버전과 같습니다.' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **검사 엔진의 구성 요소 업데이트**\' \
    '  구성 요소를 보안 고침이 든 버전으로 올렸습니다.' \
    '' \
    '</details>' \
    '' \
    '### 시험 점검' \
    '' \
    '* **시험 항목 탐지** (Windows)' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **시험 항목 탐지** (Windows)' \
    '  * 판정 기준은 이전 버전과 같습니다.' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **시험 항목 탐지** (Windows)\' \
    '  시험 문장입니다.' \
    '' \
    '</details>' >"$BASE/engine.exp"
printf '%s\n' \
    '### 시험 점검' \
    '' \
    '* **시험 항목 점검** (Linux)' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **시험 항목 점검** (Linux)\' \
    '  시험 문장입니다.' \
    '' \
    '</details>' \
    '' \
    '### 그 밖' \
    '' \
    '* **릴리스 이름의 꼴 정리**' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **릴리스 이름의 꼴 정리**\' \
    '  시험 문장입니다.' \
    '' \
    '</details>' >"$BASE/rules.exp"
printf '%s\n' \
    '### 프로그램' \
    '' \
    '* **A** (Linux)' \
    '* **B**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **A** (Linux)' \
    '  * 알 A' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **A** (Linux)\' \
    '  설명 A.' \
    '' \
    '* **B**\' \
    '  설명 B.' \
    '  * 하위 B' \
    '' \
    '<details><summary><b>Windows 에서</b></summary>' \
    '' \
    '* 다른 꼴' \
    '' \
    '</details>' \
    '' \
    '</details>' \
    '' \
    '### 시험 점검' \
    '' \
    '* **제목만** (Linux)' \
    '' \
    '### 그 밖' \
    '' \
    '* **C**' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '설명 문단입니다.' \
    '' \
    '```text' \
    '* 코드 안의 별표' \
    '```' \
    '' \
    '* **C**' \
    '' \
    '</details>' >"$BASE/edge.exp"
printf '%s\n' \
    '### 프로그램' \
    '' \
    '* **A** (Linux)' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **A** (Linux)' \
    '  * 알 A' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **A** (Linux)\' \
    '  설명 A.' \
    '' \
    '</details>' \
    '' \
    '### 시험 점검' \
    '' \
    '* **B**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **B**' \
    '  * 알 B' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **B**\' \
    '  설명 B.' \
    '' \
    '</details>' \
    '' \
    '### 그 밖' \
    '' \
    '* **C**' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **C**' \
    '' \
    '<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 C</details>' \
    '' \
    '</details>' >"$BASE/close.exp"
printf '%s\n' \
    '### 시험 점검' \
    '' \
    '* **A** (Linux)' \
    '* **B**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **A** (Linux)' \
    '  * 알 A1' \
    '  * 알 A2' \
    '' \
    '* **B**' \
    '  * 알 B' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **A** (Linux)\' \
    '  설명 A.' \
    '' \
    '* **B**\' \
    '  설명 B.' \
    '' \
    '</details>' \
    '' \
    '### 프로그램' \
    '' \
    '* **C** (Windows)' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **C** (Windows)' \
    '  * 알 C' \
    '' \
    '</details>' \
    '' \
    '### 그 밖' \
    '' \
    '* **D**' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **D**' \
    '  * 하위 D' \
    '' \
    '</details>' \
    '' \
    '### 다른 점검' \
    '' \
    '* **E**' \
    '* **F**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **F**' \
    '  * 알 F' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **E**' \
    '' \
    '<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 E</details>' \
    '' \
    '* **F**' \
    '' \
    '</details>' \
    '' \
    '### 앞 항목 없음' \
    '' \
    '* **G**' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 G' \
    '' \
    '</details>' \
    '' \
    '* **G**' \
    '' \
    '</details>' \
    '' \
    '### 항목 여럿' \
    '' \
    '* **H1**' \
    '* **H2**' \
    '* **H3**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* 알 H' \
    '  * 알 H 하위' \
    '' \
    '* **H3**' \
    '  * 알 H3' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **H1**' \
    '  설명 H1.' \
    '* **H2**' \
    '  설명 H2.' \
    '' \
    '* **H3**' \
    '' \
    '</details>' \
    '' \
    '### 알아두실 점 둘' \
    '' \
    '* **I**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **I**' \
    '  * 알 I1' \
    '' \
    '  * 알 I2' \
    '' \
    '</details>' \
    '' \
    '### 빈 알아두실 점' \
    '' \
    '* **J**' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **J**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '</details>' \
    '' \
    '</details>' \
    '' \
    '### 문단 뒤 접기' \
    '' \
    '* **K**' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **K**' \
    '' \
    '문단 L 입니다.' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 L' \
    '' \
    '</details>' \
    '' \
    '</details>' \
    '' \
    '### 코드 안의 접기' \
    '' \
    '* **M**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **M**' \
    '  * 알 M' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **M**' \
    '  설명 M.' \
    '' \
    '  ```text' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '* 들인 코드 안의 접기' \
    '</details>' \
    '  ```' \
    '' \
    '```text' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '* 코드 안의 접기' \
    '</details>' \
    '```' \
    '' \
    '</details>' \
    '' \
    '### 다른 꼴 접기 뒤' \
    '' \
    '* **Q**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **Q**' \
    '  * 알 Q' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **Q**' \
    '' \
    '<details><summary><b>Windows 에서</b></summary>' \
    '' \
    '* 다른 꼴 Q' \
    '' \
    '</details>' \
    '' \
    '</details>' \
    '' \
    '### 접기 안의 접기' \
    '' \
    '* **N**' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **N**' \
    '' \
    '<details><summary><b>Windows 에서</b></summary>' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 N' \
    '' \
    '</details>' \
    '' \
    '</details>' \
    '' \
    '</details>' \
    '' \
    '### 빈 줄 없는 접기' \
    '' \
    '* **O**' \
    '* **P**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **O**' \
    '  * 알 O' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **O**' \
    '  설명 O.' \
    '' \
    '* **P**' \
    '' \
    '</details>' \
    '' \
    '### 옮긴 접기 뒤 문단' \
    '' \
    '* **X**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **X**' \
    '  * 알 X' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **X**' \
    '' \
    '문단 X 입니다.' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 X 뒤' \
    '' \
    '</details>' \
    '' \
    '</details>' \
    '' \
    '### 항목 여럿 뒤 접기 둘' \
    '' \
    '* **R1**' \
    '* **R2**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* 알 R' \
    '' \
    '문단 R 입니다.' \
    '' \
    '</details>' \
    '' \
    '### 닫고 다시 여는 줄' \
    '' \
    '* **Y**' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **Y**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 Y' \
    '' \
    '</details><details>' \
    '<summary><b>Windows 에서</b></summary>' \
    '' \
    '* 다른 꼴 Y' \
    '' \
    '</details>' \
    '' \
    '</details>' \
    '' \
    '### 닫고 글 뒤 다시 여는 줄' \
    '' \
    '* **Z**' \
    '' \
    '<details>' \
    '<summary><b>자세한 내용 보기</b></summary>' \
    '' \
    '* **Z**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>' \
    '' \
    '* 알 Z' \
    '' \
    '</details> 사이 <details>' \
    '<summary><b>Windows 에서</b></summary>' \
    '' \
    '* 다른 꼴 Z' \
    '' \
    '</details>' \
    '' \
    '</details>' \
    '' \
    '### 안쪽 접기만 닫고 다시 여는 줄' \
    '' \
    '* **U**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **U**' \
    '  * 알 U' \
    '' \
    '  <details>' \
    '  <summary><b>안쪽 하나</b></summary>' \
    '' \
    '  안쪽 U1 입니다.' \
    '' \
    '  </details><details>' \
    '  <summary><b>안쪽 둘</b></summary>' \
    '' \
    '  안쪽 U2 입니다.' \
    '' \
    '  </details>' \
    '' \
    '</details>' \
    '' \
    '### 한 줄 안쪽 접기' \
    '' \
    '* **T**' \
    '' \
    '<details>' \
    '<summary><b>알아두실 점</b></summary>' \
    '' \
    '* **T**' \
    '  * 알 T' \
    '' \
    '  <details><summary><b>한 줄</b></summary>한 줄 T 입니다.</details>' \
    '' \
    '</details>' >"$BASE/notes.exp"

# 영어 2절의 기대 본문 — 제목 줄 · Notes 접기(조각의 알아 둘 점) · Details 접기(그 밖의 원문 그대로).
printf '%s\n' \
    '### Program' \
    '' \
    '* **Scan engine component update**' \
    '' \
    '<details>' \
    '<summary><b>Notes</b></summary>' \
    '' \
    '* **Scan engine component update**' \
    '  * Screens · result files · exit codes are the same as the previous version.' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>Details</b></summary>' \
    '' \
    '* **Scan engine component update**\' \
    '  Components were updated to versions with security fixes.' \
    '' \
    '</details>' \
    '' \
    '### Test check' \
    '' \
    '* **Test item detection** (Windows)' \
    '' \
    '<details>' \
    '<summary><b>Notes</b></summary>' \
    '' \
    '* **Test item detection** (Windows)' \
    '  * The verdict criteria are the same as the previous version.' \
    '' \
    '</details>' \
    '' \
    '<details>' \
    '<summary><b>Details</b></summary>' \
    '' \
    '* **Test item detection** (Windows)\' \
    '  Test sentence.' \
    '' \
    '</details>' >"$BASE/engine.en.exp"
printf '%s\n' \
    '### Test check' \
    '' \
    '* **Test item check** (Linux)' \
    '' \
    '<details>' \
    '<summary><b>Details</b></summary>' \
    '' \
    '* **Test item check** (Linux)\' \
    '  Test sentence.' \
    '' \
    '</details>' \
    '' \
    '### Other' \
    '' \
    '* **Release name format cleanup**' \
    '' \
    '<details>' \
    '<summary><b>Details</b></summary>' \
    '' \
    '* **Release name format cleanup**\' \
    '  Test sentence.' \
    '' \
    '</details>' >"$BASE/rules.en.exp"
# 짧은 꼴의 가장자리 셋의 영어 — 입력은 알아두실 점 접기의 summary 만, 기대는 그것과 두 접기의 이름만 영어로 바꾼다. 영어 2절이
# 한국어와 같은 규칙으로 접기를 옮기는지(정한 꼴을 영어 summary 로 알아보는지) 본다 — 글은 한국어 그대로라 한글 확인은 2절 밖만.
to_en_in() { sed 's|<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>|<summary><b>Notes and details</b></summary>|g'; }
to_en_exp() {
    to_en_in | sed -e 's|^<summary><b>알아두실 점</b></summary>$|<summary><b>Notes</b></summary>|' \
        -e 's|^<summary><b>자세한 내용 보기</b></summary>$|<summary><b>Details</b></summary>|'
}
for c in edge close notes; do
    to_en_in <"$BASE/$c.md" >"$BASE/$c.en.md"
    to_en_exp <"$BASE/$c.exp" >"$BASE/$c.en.exp"
done

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "  OK   $1"; }
ng() { fail=$((fail + 1)); echo "  FAIL $1"; }

# 2절의 본문 — 머리 줄 다음부터 '지난 버전의 변경 내용은'(영어 'Changes in earlier versions are in') 줄 앞까지(앞뒤 빈 줄 하나씩은
# 틀의 것이라 뗀다). 한 말의 본문에 쓴다.
section2() { sed -n '/^## 2\. /,/^지난 버전의 변경 내용은 /p' | sed '1d;$d' | sed '1{/^$/d};${/^$/d}'; }
section2_en() { sed -n '/^## 2\. /,/^Changes in earlier versions are in /p' | sed '1d;$d' | sed '1{/^$/d};${/^$/d}'; }
# 본문을 두 말로 — 한국어는 접기의 여는 줄 · 빈 줄 다음부터 끝의 빈 줄 · 닫는 줄 앞까지(옛 본문과 바이트로 견준다), 영어는 그
# 가름줄(--- · 빈 줄) 앞까지.
KO_FOLD='<details><summary><b>한국어</b></summary>'
ko_part() { sed -n "\\|^$KO_FOLD\$|,\$p" "$1" | sed '1,2d' | sed '$d' | sed '$d'; }
en_part() { sed "\\|^$KO_FOLD\$|,\$d" "$1" | sed '$d' | sed '$d'; }
# 본문의 뼈대 — 영어 본문이 먼저(첫 줄 '## 1. Run') · 한국어 접기는 하나 · 그 앞에 가름줄과 빈 줄 · 그 뒤에 빈 줄 · 끝은 접기를
# 닫는 줄.
layout_ok() {
    [ "$(head -1 "$1")" = '## 1. Run' ] && [ "$(grep -cxF "$KO_FOLD" "$1")" = 1 ] &&
        [ "$(grep -B2 -xF "$KO_FOLD" "$1" | head -2 | tr '\n' '|')" = '---||' ] &&
        [ "$(grep -A1 -xF "$KO_FOLD" "$1" | tail -1)" = '' ] && [ "$(tail -1 "$1")" = '</details>' ]
}
HANGUL='[가-힣ㄱ-ㅎㅏ-ㅣ]'

# 두 종류 태그(rc 꼬리 포함) 모두 종료 0 · 본문의 뼈대 · 한국어 본문 = 옛 스크립트의 본문(바이트) · 두 말마다 버전 줄 · 소제목 ·
# 2절 본문 · 방식 칸 · 항목 안 줄바꿈(줄 끝의 \ 하나 — 접기 안의 원문에 칸마다 둘 · 첫 화면의 제목 줄은 뗀다 · 틀과 표에는 없다) ·
# 릴리스 목록 주소 · 남은 자리 없음 · 영어 본문의 2절 밖에 한글 없음.
render() { # 태그 · 버전 줄(한국어 ERE) · 버전 줄(영어 ERE) · 한 말의 소제목 수 · 바뀐 내용(조각 이름 — <이름>.md · <이름>.en.md ·
    #        기대 <이름>.exp · <이름>.en.exp) · 스크립트 인자…
    local tag=$1 since=$2 since_en=$3 h3=$4 c=$5 f="$W/render.md" old="$W/render-old.md" ko en code why=""
    shift 5
    (cd "$BASE" && bash ci/release-notes.sh "$tag" --table table.md --table-en table-en.md --changes "$c.md" --changes-en "$c.en.md" "$@" >"$f" 2>"$W/render.err")
    code=$?
    (cd "$BASE" && bash ci/release-notes.old.sh "$tag" --table table.md --changes "$c.md" "$@" >"$old" 2>/dev/null) || why+=" 옛 스크립트 실패"
    ko=$(ko_part "$f")
    en=$(en_part "$f")
    [ "$code" = 0 ] || why+=" 종료 $code"
    layout_ok "$f" || why+=" 뼈대"
    cmp -s <(ko_part "$f") "$old" || why+=" 한국어 본문이 옛 본문과 다르다"
    grep -qE "$since" <<<"$ko" || why+=" 한국어 버전 줄"
    grep -qE "$since_en" <<<"$en" || why+=" 영어 버전 줄"
    [ "$(grep -c '^### ' <<<"$ko")" = "$h3" ] && [ "$(grep -c '^### ' <<<"$en")" = "$h3" ] || why+=" 소제목 수"
    [ "$(section2 <<<"$ko")" = "$(cat "$BASE/$c.exp")" ] || why+=" 한국어 2절"
    [ "$(section2_en <<<"$en")" = "$(cat "$BASE/$c.en.exp")" ] || why+=" 영어 2절"
    grep -qE '^\| [^|]+ \| 방식 \| Windows \| Linux \| [^|]+ \|$' <<<"$ko" || why+=" 방식 칸"
    grep -qxF '| Rule | Type | Windows | Linux | Reference |' <<<"$en" || why+=" Type 칸"
    for part in "$ko" "$en"; do
        [ "$(grep -c '[\]$' <<<"$part")" = 2 ] && ! grep -q '[\][\]$' <<<"$part" || why+=" 줄 끝의 \\"
        grep -qF '(https://github.com/ESTsecurity/remedy/releases)' <<<"$part" || why+=" 릴리스 목록 주소"
    done
    ! grep -q '{{' "$f" || why+=" 남은 자리"
    ! sed '/^## 2\. /,/^Changes in earlier versions are in /d' <<<"$en" | grep -q "$HANGUL" || why+=" 영어 본문에 한글"
    if [ -z "$why" ]; then
        ok "본문 $tag · $c — 종료 0 · $(grep -m1 '^## 2\.' <<<"$en") · 한국어 = 옛 본문 · 소제목 $h3 × 2"
    else
        ng "본문 $tag · $c —$why · $(grep -m1 '::error::' "$W/render.err" | cut -c1-150)"
        [ "$code" != 0 ] || {
            diff <(section2 <<<"$ko") "$BASE/$c.exp" | head -6 | sed 's/^/       ko /'
            diff <(section2_en <<<"$en") "$BASE/$c.en.exp" | head -6 | sed 's/^/       en /'
            diff <(ko_part "$f") "$old" | head -6 | sed 's/^/       old /'
        }
    fi
}
P='프로그램 1.25.3 · 룰 2026.11.21'
K_R='^## 2\. 변경 내용 \(프로그램 1\.25\.3 그대로 · 룰 2026\.11\.21 → 2099\.01\.01\)$'
E_R='^## 2\. Changes \(Program 1\.25\.3 unchanged · Rules 2026\.11\.21 → 2099\.01\.01\)$'
render rules-2099.01.01 "$K_R" "$E_R" 2 rules --prev rules-2026.11.21 --prev-name "$P" --engine 1.25.3
# --engine 이 없는 룰 태그는 지난 공개본의 엔진이다(Cargo.toml 이 아니다 — 룰만 바뀐 출시가 싣는 것은 Latest 의 엔진).
render rules-2099.01.01-rc.1 "$K_R" "$E_R" 2 rules --prev rules-2026.11.21 --prev-name "$P"
render v9.9.9 '^## 2\. 변경 내용 \(프로그램 1\.25\.3 → 9\.9\.9 · 룰 2099\.01\.01 그대로\)$' \
    '^## 2\. Changes \(Program 1\.25\.3 → 9\.9\.9 · Rules 2099\.01\.01 unchanged\)$' 2 engine \
    --prev rules-2099.01.01 --prev-name '프로그램 1.25.3 · 룰 2099.01.01' --engine 9.9.9 --rules 2099.01.01
K_V='^## 2\. 변경 내용 \(프로그램 1\.25\.3 → 9\.9\.9 · 룰 2026\.11\.21 → 2099\.01\.01\)$'
E_V='^## 2\. Changes \(Program 1\.25\.3 → 9\.9\.9 · Rules 2026\.11\.21 → 2099\.01\.01\)$'
render v9.9.9-rc.1 "$K_V" "$E_V" 2 engine --prev v1.25.3 --prev-name "$P" --engine 9.9.9 --rules 2099.01.01
render rules-2099.01.01 "$K_R" "$E_R" 3 edge --prev rules-2026.11.21 --prev-name "$P" --engine 1.25.3
render rules-2099.01.01 "$K_R" "$E_R" 3 close --prev rules-2026.11.21 --prev-name "$P" --engine 1.25.3
render rules-2099.01.01 "$K_R" "$E_R" 19 notes --prev rules-2026.11.21 --prev-name "$P" --engine 1.25.3
# 지난 공개본의 이름이 새 꼴 'Program <엔진> · Rules <룰>'(2026-12-06 부터)이어도 버전 줄의 지난 값이 같다 — --engine 이 없는
# 룰 태그는 그 이름의 엔진을 싣는다.
PN='Program 1.25.3 · Rules 2026.11.21'
render rules-2099.01.01 "$K_R" "$E_R" 2 rules --prev rules-2026.11.21 --prev-name "$PN"
render v9.9.9-rc.1 "$K_V" "$E_V" 2 engine --prev v1.25.3 --prev-name "$PN" --engine 9.9.9 --rules 2099.01.01

# v 태그의 룰 버전 — --rules 가 없으면 주석 태그 메시지의 첫 줄에서 읽는다. 새 꼴(engine-tag 가 2026-12-06 부터 짓는다)과
# 바꿀 수 없는 지난 태그의 옛 꼴 둘 다 · 두 꼴을 섞은 메시지는 읽지 않는다(룰 버전이 없다고 멈춘다).
vtag() { # 이름 · 태그 메시지 · 기대(버전 줄의 정규식 | stop)
    local d="$W/vtag-$1" out code
    rm -rf "$d"
    cp -r "$BASE" "$d"
    (
        cd "$d" || exit 1
        g() { git -c user.email=t@t -c user.name=t -c commit.gpgsign=false -c tag.gpgsign=false -c core.hooksPath=.no-hooks "$@"; }
        g -c init.defaultBranch=main init -q . && g add -A && g commit -qm v && g tag -a v9.9.9 -m "$2"
    ) || { ng "v 태그 메시지 $1 — 준비 실패"; return; }
    out=$(cd "$d" && bash ci/release-notes.sh v9.9.9 --prev v1.25.3 --prev-name "$P" --engine 9.9.9 --table table.md \
        --table-en table-en.md --changes engine.md --changes-en engine.en.md 2>&1)
    code=$?
    if [ "$3" = stop ]; then
        if [ "$code" = 2 ] && grep -qF '룰 버전이 없다' <<<"$out"; then ok "v 태그 메시지 $1 — 읽지 않고 멈춘다"; else ng "v 태그 메시지 $1 — 종료 $code"; fi
    elif [ "$code" = 0 ] && grep -qE "$3" <<<"$out"; then
        ok "v 태그 메시지 $1 — $(grep -m1 '^## 2\.' <<<"$out")"
    else
        ng "v 태그 메시지 $1 — 종료 $code · $(grep -m1 -e '^## 2\.' -e '::error::' <<<"$out" | cut -c1-150)"
    fi
    rm -rf "$d"
}
vtag new 'Program 9.9.9 · Rules 2099.01.01' '^## 2\. 변경 내용 \(프로그램 1\.25\.3 → 9\.9\.9 · 룰 2026\.11\.21 → 2099\.01\.01\)$'
vtag old '프로그램 9.9.9 · 룰 2099.01.01' '^## 2\. 변경 내용 \(프로그램 1\.25\.3 → 9\.9\.9 · 룰 2026\.11\.21 → 2099\.01\.01\)$'
vtag mixed 'Program 9.9.9 · 룰 2099.01.01' stop

# 멈춤 장치 — 사본을 하나씩 깨뜨려 종료 1(값이 모자라면 2)과 그 까닭이 나오는지.
guard() { # 이름 · 기대 종료 코드 · 기대 낱말 · 사본을 고치는 셸 · 스크립트 인자…
    local name=$1 want_code=$2 want=$3 edit=$4 d="$W/$1" out code
    shift 4
    rm -rf "$d"
    cp -r "$BASE" "$d"
    (cd "$d" && eval "$edit") || { ng "$name — 준비 실패"; return; }
    out=$(cd "$d" && bash ci/release-notes.sh "$@" 2>&1 >/dev/null)
    code=$?
    if [ "$code" = "$want_code" ] && grep -qF -- "$want" <<<"$out"; then ok "멈춤 $name — 종료 $code"; else ng "멈춤 $name — 종료 $code · $(cut -c1-150 <<<"$out")"; fi
    rm -rf "$d"
}
R=(rules-2099.01.01 --prev rules-2026.11.21 --prev-name "$P" --engine 1.25.3 --table table.md --table-en table-en.md)
C=(--changes rules.md --changes-en rules.en.md)
add_line() { printf '\n%s\n' "$1" >>rules.md; }
add_line_en() { printf '\n%s\n' "$1" >>rules.en.md; }
FENCE='```'
guard no-changes 1 "조각이 없다" ": > rules.md" "${R[@]}" "${C[@]}"
guard unknown-job 1 "모르는 문구" "sed -i '0,/| 찾기만 합니다 |/s//| 찾습니다 |/' table.md" "${R[@]}" "${C[@]}"
guard head-swapped 1 "위협 표의 머리가" "sed -i 's/^| 룰 | 하는 일 | Windows | Linux | \(.*\)|\$/| 룰 | 하는 일 | Linux | Windows | \1|/' table.md" "${R[@]}" "${C[@]}"
guard no-table 1 "위협 표를 짓지 못했다" ": > table.md" "${R[@]}" "${C[@]}"
guard open-fence 1 "닫히지 않은 코드 블록" "add_line '$FENCE'" "${R[@]}" "${C[@]}"
guard details-mismatch 1 "짝이 맞지 않는다" "add_line '<details>'" "${R[@]}" "${C[@]}"
# 닫히지 않은 알아두실 점 접기 — 펴지 않으므로 마지막 확인이 짝을 본다(펴며 여는 줄을 지우면 짝이 맞아 보였다).
guard notes-unclosed 1 "짝이 맞지 않는다" "add_line '<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>'" "${R[@]}" "${C[@]}"
guard relative-link 1 "상대 링크" "add_line '* 자세한 것은 [안내](docs/a.md) 에 있습니다.'" "${R[@]}" "${C[@]}"
guard leftover-slot 1 "채우지 못한 자리" "printf '\n{{FOO}}\n' >> .github/release-notes.md" "${R[@]}" "${C[@]}"
guard v-without-rules 2 "룰 버전이 없다" ":" v9.9.9 --prev v1.25.3 --engine 9.9.9 --table table.md --table-en table-en.md --changes engine.md --changes-en engine.en.md
guard rules-mismatch 2 "다르다" ":" rules-2099.01.01 --rules 2099.01.02 --prev rules-2026.11.21 --table table.md --table-en table-en.md "${C[@]}"
# 지난 공개본의 이름 — 버전 줄의 지난 값을 그 이름에서 읽는다(뒤의 --prev-name 이 R 의 것을 덮는다).
guard prev-name-form 2 "'Program <엔진> · Rules <룰>'(옛 꼴 '프로그램 <엔진> · 룰 <룰>') 꼴이 아니다" ":" "${R[@]}" --prev-name v1.25.3 "${C[@]}"
guard prev-name-mismatch 2 "그 이름의 버전이 다르다" ":" "${R[@]}" --prev-name '프로그램 1.25.3 · 룰 2026.11.20' "${C[@]}"
guard prev-name-mismatch-new 2 "그 이름의 버전이 다르다" ":" "${R[@]}" --prev-name 'Program 1.25.3 · Rules 2026.11.20' "${C[@]}"
# 한 칸뿐 · 두 꼴을 섞은 이름은 받지 않는다.
guard prev-name-engine-only 2 "꼴이 아니다" ":" "${R[@]}" --prev-name 'Program 1.25.3' "${C[@]}"
guard prev-name-rules-only 2 "꼴이 아니다" ":" "${R[@]}" --prev-name 'Rules 2026.11.21' "${C[@]}"
guard prev-name-mixed 2 "꼴이 아니다" ":" "${R[@]}" --prev-name 'Program 1.25.3 · 룰 2026.11.21' "${C[@]}"
# 영어 본문(2026-12-06) — 영어 칸이 없다 · 두 말의 칸 수가 다르다 · 파일로 주는 값을 한 말만 줬다 · 영어 표가 없거나 머리 ·
# 문구 · 룰의 차례 · 줄 수가 한국어 표와 다르다 · 영어 틀이 없거나 자리가 남았다 · 영어 칸의 접기 짝 · 상대 링크.
guard no-changes-en 1 "영어 칸을 모으지 못했다" ": > rules.en.md" "${R[@]}" "${C[@]}"
guard changes-count-en 1 "칸 수가 한국어 2 · 영어 1" "sed -i '/^### Other\$/,\$d' rules.en.md" "${R[@]}" "${C[@]}"
guard changes-pair 2 "--changes 와 --changes-en 은 함께 준다" ":" "${R[@]}" --changes rules.md
guard table-pair 2 "--table 과 --table-en 은 함께 준다" ":" rules-2099.01.01 --prev rules-2026.11.21 --prev-name "$P" --table table.md "${C[@]}"
guard no-table-en 1 "영어 위협 표를 짓지 못했다" ": > table-en.md" "${R[@]}" "${C[@]}"
guard unknown-job-en 1 "모르는 문구" "sed -i '0,/| Finds only |/s//| Finds |/' table-en.md" "${R[@]}" "${C[@]}"
guard head-swapped-en 1 "위협 표의 머리가" "sed -i 's/^| Rule | What it does | Windows | Linux | \(.*\)|\$/| Rule | What it does | Linux | Windows | \1|/' table-en.md" "${R[@]}" "${C[@]}"
guard table-order-en 1 "와 다르다 — 두 표는 같은 룰에서 같은 차례로" "sed -i '3{h;d};4G' table-en.md" "${R[@]}" "${C[@]}"
guard table-short-en 1 "영어 위협 표의 줄이" "sed -i '\$d' table-en.md" "${R[@]}" "${C[@]}"
guard no-template-en 2 "release-notes.en.md 가 없다" "rm .github/release-notes.en.md" "${R[@]}" "${C[@]}"
guard leftover-slot-en 1 "채우지 못한 자리" "printf '\n{{FOO}}\n' >> .github/release-notes.en.md" "${R[@]}" "${C[@]}"
guard details-mismatch-en 1 "짝이 맞지 않는다" "add_line_en '<details>'" "${R[@]}" "${C[@]}"
# 두 말의 어긋남이 합쳐 세면 서로 지워지는 경우 — 짝은 말마다 센다.
guard open-fence-both 1 "en 본문에 닫히지 않은 코드 블록" "add_line '$FENCE'; add_line_en '$FENCE'" "${R[@]}" "${C[@]}"
guard details-cancel 1 "en 본문의 <details>" "add_line '<details>'; add_line_en '</details>'" "${R[@]}" "${C[@]}"
guard relative-link-en 1 "상대 링크" "add_line_en '* See [the guide](docs/a.md).'" "${R[@]}" "${C[@]}"

# 머리의 다섯째 칸 이름만 바뀌면 멈추지 않고 그 이름을 옮긴다(칸 차례가 그대로면 판정이 같다).
d="$W/head-renamed"
cp -r "$BASE" "$d"
sed -i 's/^| 룰 | 하는 일 | Windows | Linux | [^|]* |$/| 룰 | 하는 일 | Windows | Linux | 출처 |/' "$d/table.md"
out=$(cd "$d" && bash ci/release-notes.sh "${R[@]}" "${C[@]}" 2>&1)
if [ $? = 0 ] && grep -qx '| 룰 | 방식 | Windows | Linux | 출처 |' <<<"$out"; then ok "머리 다섯째 칸 이름만 바뀜 — 종료 0 · 그 이름을 옮긴다"; else ng "머리 다섯째 칸 이름만 바뀜"; fi

# 묶음 · 방식을 룰 매니페스트로 가르는 두 경우 — 서버 키 교환 원격 점검(network: kex)은 README 표의 '하는 일' 이 url 과 같은
# 문구라도(xtask threats) 방식 · 묶음을 따로 두고, 적용 · 미적용으로 말하는 점검(terms: adoption · network 아님)은 '취약' 묶음에
# 두지 않는다. url 룰의 방식 · 묶음은 그대로다. 룰은 사본에만 둔 가짜 매니페스트다(이 스크립트는 그 줄만 grep 한다).
d="$W/kinds"
cp -r "$BASE" "$d"
mkdir -p "$d/plugins/zz-url-remote" "$d/plugins/zz-kex-remote" "$d/plugins/zz-adoption-linux"
printf '%s\n' 'kind: check' 'network: url' >"$d/plugins/zz-url-remote/plugin.yaml"
printf '%s\n' 'kind: check' 'network: kex' 'terms: adoption' >"$d/plugins/zz-kex-remote/plugin.yaml"
printf '%s\n' 'kind: check' 'terms: adoption   # 주석' >"$d/plugins/zz-adoption-linux/plugin.yaml"
NET='적어 주신 주소의 서버를 바깥에서 봅니다 (네트워크 사용)'
printf '%s\n' \
    "| 시험 웹서버 원격 점검 | $NET | \`zz-url-remote\` 0.1.0 | \`zz-url-remote\` 0.1.0 | — |" \
    "| 시험 키 교환 원격 점검 | $NET | \`zz-kex-remote\` 0.1.0 | \`zz-kex-remote\` 0.1.0 | — |" \
    '| 시험 적용 점검 | 찾기만 합니다 | — | `zz-adoption-linux` 0.1.0 | — |' >>"$d/table.md"
NET_EN='Checks the server at the address you enter, from outside (uses the network)'
printf '%s\n' \
    "| Test web server remote check | $NET_EN | \`zz-url-remote\` 0.1.0 | \`zz-url-remote\` 0.1.0 | — |" \
    "| Test key exchange remote check | $NET_EN | \`zz-kex-remote\` 0.1.0 | \`zz-kex-remote\` 0.1.0 | — |" \
    '| Test adoption check | Finds only | — | `zz-adoption-linux` 0.1.0 | — |' >>"$d/table-en.md"
out=$(cd "$d" && bash ci/release-notes.sh "${R[@]}" "${C[@]}" 2>&1)
code=$?
# 3절의 묶음 하나 — 그 머리 줄 다음의 들인 줄들(다음 묶음의 머리 앞까지).
group() { awk -v t="$1" '$0 == t { on = 1; next } on && /^  / { print; next } { on = 0 }' <<<"$out"; }
G_URL='* **웹서버 주소 대상 네트워크 기반 점검** (네트워크 사용)'
G_KEX='* **서버 키 교환(PQC) 원격 점검** (네트워크 사용 · 적용 · 미적용 확인)'
G_ADO='* **보안 설정 적용 점검** (적용 · 미적용 확인만 진행)'
G_VUL='* **취약한 버전 · 설정 검사** (취약한 버전 · 설정 탐지만 진행)'
GE_URL='* **Remote checks of a web server address** (uses the network)'
GE_KEX='* **Server key exchange (PQC) remote check** (uses the network · checks only whether it is applied)'
GE_ADO='* **Security setting checks** (checks only whether it is applied)'
GE_VUL='* **Vulnerable version · setting checks** (detects vulnerable versions · settings only)'
if [ "$code" = 0 ] &&
    grep -qxF '| Test web server remote check | Remote check of a web server address | `zz-url-remote` 0.1.0 | `zz-url-remote` 0.1.0 | — |' <<<"$out" &&
    grep -qxF '| Test key exchange remote check | Server key exchange (PQC) remote check | `zz-kex-remote` 0.1.0 | `zz-kex-remote` 0.1.0 | — |' <<<"$out" &&
    grep -qxF '| Test adoption check | Scan | — | `zz-adoption-linux` 0.1.0 | — |' <<<"$out" &&
    group "$GE_KEX" | grep -qE '^  \* \*\*Windows · Linux:\*\* (.* · )?Test key exchange remote check( · .*)?$' &&
    group "$GE_URL" | grep -qE '^  \* \*\*Windows · Linux:\*\* (.* · )?Test web server remote check$' &&
    group "$GE_ADO" | grep -qE '^  \* \*\*Linux:\*\* (.* · )?Test adoption check$' &&
    ! group "$GE_VUL" | grep -qF 'Test adoption check'; then
    ok "묶음 · 방식(영어) — url · kex · terms: adoption 이 한국어와 같은 묶음에 영어 이름으로"
else
    ng "묶음 · 방식(영어) — 종료 $code · $(grep -m1 '::error::' <<<"$out" | cut -c1-150)"
    sed -n '/^## 3\. What/,/^<details>/p' <<<"$out" | sed 's/^/       /'
fi
if [ "$code" = 0 ] &&
    grep -qxF '| 시험 웹서버 원격 점검 | 웹서버 주소 대상 네트워크 기반 점검 | `zz-url-remote` 0.1.0 | `zz-url-remote` 0.1.0 | — |' <<<"$out" &&
    grep -qxF '| 시험 키 교환 원격 점검 | 서버 키 교환(PQC) 원격 점검 | `zz-kex-remote` 0.1.0 | `zz-kex-remote` 0.1.0 | — |' <<<"$out" &&
    grep -qxF '| 시험 적용 점검 | 검사 | — | `zz-adoption-linux` 0.1.0 | — |' <<<"$out" &&
    group "$G_KEX" | grep -qE '^  \* \*\*Windows · Linux:\*\* (.* · )?시험 키 교환 원격 점검( · .*)?$' &&
    group "$G_URL" | grep -qE '^  \* \*\*Windows · Linux:\*\* (.* · )?시험 웹서버 원격 점검$' &&
    ! group "$G_URL" | grep -qF '시험 키 교환' &&
    group "$G_ADO" | grep -qE '^  \* \*\*Linux:\*\* (.* · )?시험 적용 점검$' &&
    ! group "$G_VUL" | grep -qF '시험 적용 점검' &&
    [ "$(grep -nxF -e "$G_URL" -e "$G_KEX" <<<"$out" | cut -d: -f2- | tr '\n' '|')" = "$G_URL|$G_KEX|" ]; then
    ok "묶음 · 방식 — url 그대로 · kex 는 서버 키 교환 원격 점검 · terms: adoption 은 보안 설정 적용 점검"
else
    ng "묶음 · 방식 — 종료 $code · $(grep -m1 '::error::' <<<"$out" | cut -c1-150)"
    sed -n '/^## 3\./,/^<details>/p' <<<"$out" | sed 's/^/       /'
fi

# 값의 꼴 — 따옴표를 치고 뒤에 주석을 단 kex 도 kex 로 읽고, 모르는 network 값은 url 묶음으로 조용히 넣지 않고 멈춘다.
d="$W/kinds-form"
cp -r "$BASE" "$d"
mkdir -p "$d/plugins/zz-kex-quoted" "$d/plugins/zz-net-unknown"
printf '%s\n' 'kind: check' 'network: "kex"   # 주석' 'terms: adoption' >"$d/plugins/zz-kex-quoted/plugin.yaml"
printf '%s\n' \
    "| 시험 따옴표 키 교환 | $NET | \`zz-kex-quoted\` 0.1.0 | \`zz-kex-quoted\` 0.1.0 | — |" >>"$d/table.md"
printf '%s\n' \
    "| Test quoted key exchange | $NET_EN | \`zz-kex-quoted\` 0.1.0 | \`zz-kex-quoted\` 0.1.0 | — |" >>"$d/table-en.md"
out=$(cd "$d" && bash ci/release-notes.sh "${R[@]}" "${C[@]}" 2>&1)
code=$?
if [ "$code" = 0 ] &&
    grep -qxF '| 시험 따옴표 키 교환 | 서버 키 교환(PQC) 원격 점검 | `zz-kex-quoted` 0.1.0 | `zz-kex-quoted` 0.1.0 | — |' <<<"$out" &&
    group "$G_KEX" | grep -qE '^  \* \*\*Windows · Linux:\*\* (.* · )?시험 따옴표 키 교환( · .*)?$'; then
    ok "값의 꼴 — 따옴표 · 주석이 붙은 network: \"kex\" 도 서버 키 교환 원격 점검"
else
    ng "값의 꼴 — 따옴표 kex · 종료 $code · $(grep -m1 '::error::' <<<"$out" | cut -c1-150)"
fi
printf '%s\n' 'kind: check' 'network: dns' >"$d/plugins/zz-net-unknown/plugin.yaml"
printf '%s\n' \
    "| 시험 모르는 원격 점검 | $NET | \`zz-net-unknown\` 0.1.0 | \`zz-net-unknown\` 0.1.0 | — |" >>"$d/table.md"
out=$(cd "$d" && bash ci/release-notes.sh "${R[@]}" "${C[@]}" 2>&1)
code=$?
if [ "$code" != 0 ] && grep -qF "줄의 룰(zz-net-unknown)이 모르는 network 값을 적었다" <<<"$out"; then
    ok "값의 꼴 — 모르는 network 값은 종료 $code 로 멈춘다"
else
    ng "값의 꼴 — 모르는 network 값 · 종료 $code"
fi

echo "합: 통과 $pass · 실패 $fail"
[ "$fail" = 0 ]
