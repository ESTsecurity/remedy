#!/bin/bash
# 배포 본문 — 틀 둘(영어 .github/release-notes.en.md · 한국어 .github/release-notes.md)을 이 태그의 값으로 채워 stdout 에
# 쓴다. 배포 워크플로(리눅스 잡 — 도구를 지은 뒤 초안의 본문을 바꾼다)와 로컬 미리 보기가 같은 스크립트를 쓴다.
#
#   bash ci/release-notes.sh <태그> [--prev <Latest 의 태그> [--prev-name '<그 Release 이름>']] [--engine <싣는 엔진>]
#                            [--rules <룰 버전>] [--changes <파일> --changes-en <파일>] [--table <파일> --table-en <파일>]
#
# 본문의 꼴(2026-12-06 · 목표 remedy_언어통일_콘솔안내 D4) — 영어 본문(1 ~ 4 절)이 먼저 서고, `---` 아래 접기
# `<details><summary><b>한국어</b></summary>` 안에 한국어 본문(1 ~ 4 절)이 든다. 한국어 본문은 그 전의 이 스크립트가 낸
# 본문과 바이트까지 같다(같은 입력이면 — `bash ci/release-notes-test.sh` 가 옛 스크립트와 견준다). 두 본문은 같은 조각 ·
# 같은 위협 표에서 짓고, 영어는 조각의 영어 칸(`<!-- en -->` 아래 · docs/changes/README.md)과 위협 표의 영어 이름을 쓴다.
#
# 저장소 루트에서 — 태그는 v<엔진 버전>[-rc.N] · rules-<룰 버전>[-rc.N]. 값은 배포 잡이 버전 검사의 출력으로 준다:
#   --prev       지금 Latest(주지 않으면 gh 로 그 태그와 이름을 읽는다) — 바뀐 내용의 기준
#   --prev-name  그 Release 의 이름 `Program <엔진> · Rules <룰>`(옛 꼴 `프로그램 <엔진> · 룰 <룰>` 도 받는다 · 주지 않으면 gh
#                로 읽는다 — 배포 잡은 GH_TOKEN 으로) — 버전 줄의 지난 값. git 만으로는 rules 태그가 실은 엔진을 알 수 없다
#   --engine     이 출시가 싣는 엔진(v 태그는 기본 Cargo.toml · rules 태그는 기본 지난 공개본의 엔진 — 룰만 바뀐 출시는
#                Latest 의 엔진을 그대로 싣고, main 의 Cargo.toml 은 앞서 있을 수 있다)
#   --rules      룰 버전(rules 태그는 이름에서 · v 태그는 주석 태그의 메시지에서 — 없으면 이 인자)
#   --changes    바뀐 내용(기본 `cargo xtask changes --since <prev>` — 시험이 파일로 준다) · --changes-en 은 영어(기본
#                `… --lang en`). 둘은 함께 준다
#   --table      위협 표(기본 `cargo xtask threats --print` — 태그 나무의 매니페스트에서 · 시험이 파일로 준다) · --table-en 은
#                영어(기본 `… --lang en`). 둘은 함께 준다
#
# 채우는 것(두 틀 모두 — 값은 그 틀의 말로):
#   {{CHANGES}}              이 태그가 지금 Latest 뒤에 새로 실은 업데이트 내역 조각(docs/changes/)을 모은 칸의 짧은 꼴 —
#                            첫 화면은 칸마다 꼭대기 항목의 제목 줄, 그 아래 알아두실 점 접기와 자세한 내용 접기(그 밖의
#                            원문 그대로). 어느 접기를 옮겨 어느 항목의 제목 아래 두는지는 아래 '바뀐 내용의 짧은 꼴(brief)'
#                            블록에만 적는다.
#                            조각이 없으면 멈춘다(바뀐 내용이 빠진 본문을 올리지 않는다).
#                            2026-11-21 부터 — 전에는 업데이트 내역 파일의 칸 · 2026-11-28 부터 짧은 꼴 — 전에는 원문 그대로라
#                            v1.27.0 의 2절이 본문의 66% 였다
#   {{SINCE}}                (프로그램 <칸> · 룰 <칸>) — 칸마다 지난 공개본의 값과 같으면 `<값> 그대로`, 다르면 `<지난 값> →
#                            <이번 값>`(예: `(프로그램 1.26.0 → 1.27.0 · 룰 2026.11.27 그대로)`). 차례는 Release 이름과 같다.
#                            영어는 `(Program 1.26.0 → 1.27.0 · Rules 2026.11.27 unchanged)`.
#                            2026-11-28 부터 — 전에는 태그 종류마다 한 칸(`룰 X` → `프로그램 Y`)이라 종류가 다른 두 출시 사이에서
#                            서로 다른 것을 견줬다
#   {{TABLE}}                위협 표를 본문의 꼴로 — 정렬 표시와 '하는 일' 칸을 '방식'(영어 'Type') 칸으로(머리 · 값). Windows ·
#                            Linux 칸의 차례가 다르거나 모르는 '하는 일' 문구면 멈춘다(아래 job_name — 그 문구는
#                            xtask/src/threats.rs 가 짓는다). 영어 표의 줄 · 룰은 한국어 표와 같은 차례여야 한다.
#                            한국어 표의 몸 줄(머리 두 줄 빼고)이 LIMIT(25)을 넘으면 묶음 꼴(목표 S5 — 룰이 늘어도 표가 길어지지
#                            않게) — 전체 목록 쪽(main 의 docs/threats.ko.md · 영어는 docs/threats.md · 절대 주소)으로 가는 링크 한
#                            줄 · 빈 줄 · 제품 · 종류로 묶은 표(칸은 OS 마다의 룰 수 — 룰마다 센다 · 묶음 줄이 LIMIT 을 넘으면
#                            '그 밖 N개' 로 접는다 · 아래 grouped_out)이고, 그 접기의 제목도 '제품 · 종류별 룰 수'(영어 'Rule counts
#                            by product · kind')로 바꿔 넣는다(틀은 그대로 · 아래 FOLD_*). 종류 여섯 · 열쇠 · 줄 차례 · 접기는
#                            xtask/src/threats.rs 의 README 묶음 표와 같다. 줄마다의 확인은 두 꼴 모두 같고, 줄에 선 룰마다
#                            매니페스트의 product 꼴(아래 product_of)도 두 꼴 모두 본다. LIMIT 이하면 그 전과 바이트까지 같다
#   {{SUMMARY}}              그 표의 줄마다 룰 매니페스트로 가른 묶음 — 악성코드 치료(remediate) · 악성코드 검사(그 밖) ·
#                            취약한 버전 · 설정 검사(kind: check) · 보안 설정 적용 점검(terms: adoption) · 네트워크 기반 점검
#                            (network: url) · 서버 키 교환 원격 점검(network: kex). 묶음 안에서는 OS 로 다시 묶는다(룰 이름을
#                            잇는다). 묶음 꼴에서는 묶음마다 한 줄 '<머리> — Windows N개 · Linux M개'(영어 'Windows N · Linux M' ·
#                            0 인 OS 는 뺀다 · 이름을 잇지 않는다 · 룰마다 그 룰의 매니페스트로 가려 센다)
#   {{REPO_URL}} · {{HISTORY_URL}}(릴리스 목록 — 업데이트 내역 파일은 하루 한 번 갈아 끼워 하루 늦을 수 있다)
#
# 다 채운 뒤 채우지 못한 자리 · 닫히지 않은 코드 블록 · 짝이 맞지 않는 <details> · 상대 링크가 있으면 멈춘다 — 2026-11-18
# 에 손으로 다듬은 본문이 확인 명령 중간에서 끊긴 채 공개된 일이 있었다. 조각의 꼴은 PR 에서 `cargo xtask fragments` 가
# 먼저 본다. 이 스크립트 · 틀을 고치면 `bash ci/release-notes-test.sh` — 두 종류의 본문과 멈춤 장치를 저장소 밖 사본에서
# 본다(PR 의 CI 도 돌린다).
set -euo pipefail
# 로캘을 배포 잡(ubuntu · C.UTF-8)과 같게 맞춘다 — 로캘이 비어 있는 Git Bash 에서는 [[:space:]] 가 바이트 0xA0 을 공백으로
# 봐, 아래 trim 이 '참고' 의 '고'(EA B3 A0)처럼 그 바이트로 끝나는 글자를 잘랐다(2026-11-20 미리 보기). 태그 전 미리 보기가
# 배포 잡과 같은 본문을 내야 한다.
export LC_ALL=C.UTF-8

tag="" prev="" prev_name="" engine="" rules="" changes_file="" changes_en_file="" table_file="" table_en_file=""
while [ $# -gt 0 ]; do
    case "$1" in
        --prev) prev=$2; shift 2 ;;
        --prev-name) prev_name=$2; shift 2 ;;
        --engine) engine=$2; shift 2 ;;
        --rules) rules=$2; shift 2 ;;
        --changes) changes_file=$2; shift 2 ;;
        --changes-en) changes_en_file=$2; shift 2 ;;
        --table) table_file=$2; shift 2 ;;
        --table-en) table_en_file=$2; shift 2 ;;
        -*) echo "모르는 인자: $1" >&2; exit 2 ;;
        *) [ -z "$tag" ] || { echo "태그는 하나만: $1" >&2; exit 2; }; tag=$1; shift ;;
    esac
done
[ -n "$tag" ] || { echo "쓰는 법: bash ci/release-notes.sh <태그> [--prev <태그> [--prev-name <이름>]] [--engine <X.Y.Z>] [--rules <룰 버전>]" >&2; exit 2; }
# 파일로 주는 값은 두 말을 함께 준다 — 한쪽만 주면 다른 쪽은 cargo 로 지어 서로 다른 나무를 섞을 수 있다.
if { [ -n "$changes_file" ] && [ -z "$changes_en_file" ]; } || { [ -z "$changes_file" ] && [ -n "$changes_en_file" ]; }; then
    echo "::error::--changes 와 --changes-en 은 함께 준다" >&2
    exit 2
fi
if { [ -n "$table_file" ] && [ -z "$table_en_file" ]; } || { [ -z "$table_file" ] && [ -n "$table_en_file" ]; }; then
    echo "::error::--table 과 --table-en 은 함께 준다" >&2
    exit 2
fi
tpl=.github/release-notes.md
tpl_en=.github/release-notes.en.md
for f in "$tpl" "$tpl_en" Cargo.toml; do
    [ -f "$f" ] || { echo "::error::$f 가 없다 — 저장소 루트에서 부를 것" >&2; exit 2; }
done
repo=${GITHUB_REPOSITORY:-ESTsecurity/remedy}

# Release 이름 · 주석 태그 메시지 'Program <엔진> · Rules <룰>' 의 칸 하나(1 = 엔진 · 2 = 룰) — 그 꼴이 아니면 빈 값. 2026-12-06
# 까지의 꼴 '프로그램 <엔진> · 룰 <룰>' 도 받는다(지난 Release 이름 · 바꿀 수 없는 지난 v 태그 메시지 · 두 꼴을 섞은 줄은 빈 값).
name_part() {
    sed -nE -e "s/^Program ([0-9]+\\.[0-9]+\\.[0-9]+) · Rules ([0-9.]+)\$/\\$2/p" \
        -e "s/^프로그램 ([0-9]+\\.[0-9]+\\.[0-9]+) · 룰 ([0-9.]+)\$/\\$2/p" <<<"$1"
}

case "$tag" in
    rules-*)
        name=${tag#rules-}
        name=${name%-rc.*}
        [ -z "$rules" ] || [ "$rules" = "$name" ] || { echo "::error::--rules $rules 이 태그 $tag 와 다르다" >&2; exit 2; }
        rules=$name
        ;;
    v*)
        [ -n "$engine" ] || engine=$(grep -m1 -E '^\s*version' Cargo.toml | cut -d'"' -f2)
        if [ -z "$rules" ]; then
            subject=$(git for-each-ref --format='%(contents:subject)' "refs/tags/$tag" 2>/dev/null || true)
            rules=$(name_part "$subject" 2)
        fi
        [ -n "$rules" ] || { echo "::error::v 태그 $tag 의 룰 버전이 없다 — 주석 태그의 메시지 첫 줄이나 --rules" >&2; exit 2; }
        ;;
    *) echo "::error::태그 $tag 는 v<엔진 버전> 도 rules-<룰 버전> 도 아니다" >&2; exit 2 ;;
esac
if [ -z "$prev" ]; then
    got=$(gh release view --repo "$repo" --json tagName,name --jq '.tagName + "\t" + .name' 2>/dev/null) ||
        { echo "::error::지금 Latest 를 읽지 못했다 — gh 로그인 · GH_TOKEN 을 보거나 --prev · --prev-name 을 준다" >&2; exit 2; }
    prev=${got%%$'\t'*}
    prev_name=${got#*$'\t'}
elif [ -z "$prev_name" ]; then
    prev_name=$(gh release view "$prev" --repo "$repo" --json name --jq .name 2>/dev/null) ||
        { echo "::error::지난 공개본 $prev 의 Release 이름을 읽지 못했다 — gh 로그인 · GH_TOKEN 을 보거나 --prev-name 을 준다" >&2; exit 2; }
fi
# 버전 줄의 지난 값 — 그 Release 의 이름에서(version-check.sh 가 견준 것과 같은 Release).
prev_engine=$(name_part "$prev_name" 1)
prev_rules=$(name_part "$prev_name" 2)
if [ -z "$prev_engine" ] || [ -z "$prev_rules" ]; then
    echo "::error::지난 공개본 $prev 의 이름 '$prev_name' 이 'Program <엔진> · Rules <룰>'(옛 꼴 '프로그램 <엔진> · 룰 <룰>') 꼴이 아니다" >&2
    exit 2
fi
case "$prev" in
    "v$prev_engine" | "rules-$prev_rules") ;;
    *) echo "::error::지난 공개본 $prev 와 그 이름의 버전이 다르다('$prev_name')" >&2; exit 2 ;;
esac
[ -n "$engine" ] || engine=$prev_engine

# ── 바뀐 내용의 짧은 꼴(brief) ──────────────────────────────────────────────────────────────────────
# ### 칸마다 첫 화면에는 꼭대기 항목(들여 쓰지 않은 · <details> 밖 · 코드 블록 밖의 '* ' 줄)의 제목 줄만 끝의 \ 하나를 떼고
# 두고, 그 아래에 접기를 둘까지 이 차례로 둔다(2026-11-28). 이 규칙은 여기에만 적는다 — 스크립트 머리 · 조각 안내 · 개발
# 안내 · 틀 머리는 이 블록을 가리킨다. 이 블록의 낱말:
#   꼭대기 접기       <details> 밖 · 코드 블록 밖에서 여는 접기.
#   정한 꼴           꼭대기 접기 가운데 들이지 않은 여는 줄이 `<details>` 와 NOTE_SUMMARY(조각 안내의 꼴) 두 줄이거나 그 둘을
#                     이은 한 줄로, 바이트까지 같은 것(끝에 공백이 붙어도 아니다 — 아래 note_open).
#   빈 줄             길이 0 인 줄. 공백뿐인 줄은 빈 줄이 아니라 들인 글 줄이다.
#   알아두실 점       정한 꼴의 접기 가운데 그 접기만 닫는 줄(앞뒤 공백만 둔 `</details>` · 아래 note_closes_alone)로 닫히고,
#                     안쪽이 비지 않은 것을 원문 차례대로 옮긴다. 닫는 줄을 찾다가 지금 깊이만큼의 `</details>` 와 그 뒤의
#                     `<details>` 를 함께 담은 줄(한 줄에서 닫고 다시 여는 줄 · 글이나 인라인 코드 안이라도)을 만나면 닫히는지
#                     가리지 못해 옮기지 않는다. 덩이 사이는 빈 줄이다. 어디에 두나(아래 note_add):
#                     - 옮긴 접기 바로 뒤(사이에 빈 줄뿐)면 그 사이에 항목이 없어도 옮기고, 앞 덩이에 빈 줄 하나를 두고 같은
#                       들여쓰기로 잇는다.
#                     - 아니면 칸의 처음 · 앞의 정한 꼴 접기(옮겼든 말든) · 세는 구간을 끊는 줄 가운데 마지막 것 뒤로 이 접기
#                       앞의 꼭대기 항목을 센다. 하나면 그 제목 줄 아래 두 칸 들이고, 여럿이면 제목 없이 원문 그대로, 없으면
#                       옮기지 않는다(자세한 내용 접기에 원문 그대로).
#                     - 세는 구간을 끊는 줄(아래 list_ends)은 <details> 밖 · 코드 블록 밖에서 들이지 않은 글 줄 가운데 '* '
#                       항목 줄도 접기 줄(`<details>` · `</details>` 를 담은 줄)도 아닌 것 — 문단 · 코드 블록을 여는 줄 ·
#                       '- ' 목록 줄 등이다. 앞에 공백 · 탭이 하나라도 있는 줄 · 접기 줄 · 접기 안이나 코드 블록 안의 줄은
#                       끊지 않는다.
#                     - 같은 칸에 조각이 여럿 들면 앞 조각의 항목도 센다 — 조각의 경계는 이 본문에 없다.
#                     고객이 할 일이 긴 설명 뒤로 밀리지 않게 한다(v1.27.0 은 한 접기 안에서 설명 뒤였다).
#   자세한 내용 보기  칸의 원문에서 위로 옮긴 접기(여는 줄 · summary · 안쪽 · 닫는 줄)만 뺀 나머지 그대로 — 제목 줄 · 줄 끝의 \ ·
#                     하위 줄 · 다른 꼴의 접기 · 펴지 못한 접기도. 남는 것이 제목 줄과 빈 줄뿐이면 두지 않는다.
# 낱말로 골라 올리거나 문장을 자르지 않는다 — 첫 화면에 둘 것은 조각을 쓰는 사람이 꼭대기 항목으로 적는다
# (docs/changes/README.md). 조각의 꼴과 업데이트 내역 파일은 그대로다(cargo xtask changes · views 는 원문을 낸다).
# 영어 2절(조각의 영어 칸 · 2026-12-06)은 같은 규칙에 정한 꼴의 summary 만 NOTE_SUMMARY_EN 으로, 두 접기의 이름은 Notes ·
# Details 로 짓는다(아래 brief_in). 두 summary 줄은 xtask/src/fragments.rs 의 같은 이름 상수와 바이트까지 같다 — 조각의 영어
# 칸이 한국어 칸과 같은 자리에 정한 꼴의 접기를 두는지는 PR 의 `cargo xtask fragments` 가 본다.
NOTE_SUMMARY='<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>'
NOTE_SUMMARY_EN='<summary><b>Notes and details</b></summary>'

# $1 안에 $2 가 든 수 — REPLY 에(줄마다 부르므로 하위 셸을 띄우지 않는다).
count_of() {
    local t=${1//"$2"/}
    REPLY=$(((${#1} - ${#t}) / ${#2}))
}

# 정한 꼴의 접기가 칸의 $1 번째 줄(여는 줄 다음)부터 그 접기만 닫는 줄 — 앞뒤 공백만 둔 `</details>` — 로 닫히는가(옮겨도
# 되는가 · 닫는 줄의 차례는 REPLY 에). 깊이와 코드 블록은 brief_keep 과 같게 센다. 같은 줄에서 글과 함께 닫거나 닫히지 않으면
# 1 — 그 접기는 옮기지 않고 원문 그대로 둔다. 닫는 줄을 알아보지 못한 채 옮기면 짝이 어긋나고, 그 멈춤은 태그를 민 뒤의 본문
# 짓기에서야 드러난다(2026-11-28 반박 검토에서 찾았다 — PR 의 `cargo xtask fragments` 는 개수만 센다). 칸의 줄은
# brief_section 의 body 다. 깊이는 줄 끝의 순 증감이라 한 줄에서 닫고 다시 여는 줄(`</details><details>`)을 지나쳐 다음 접기의
# 닫는 줄을 이 접기의 것으로 보고 다른 접기까지 옮겼다(2026-11-28 다시 보기) — 그 줄에서 닫힐 수 있고(`</details>` 가 지금
# 깊이만큼 있다) 그 뒤에 `<details>` 를 함께 담으면 1. 닫히는지 가리지 못하는 줄(`<details>a</details><details>`)도 1 이다 —
# 옮기지 않는 쪽은 짝이 어긋나지 않는다.
note_closes_alone() {
    local k l depth=1 fence=0
    for ((k = $1; k < ${#body[@]}; k++)); do
        l=${body[k]}
        if [ "$fence" = 0 ]; then
            count_of "$l" '</details>'
            [ "$REPLY" -lt "$depth" ] || [[ $l != *'</details>'*'<details>'* ]] || return 1
            depth=$((depth - REPLY))
            count_of "$l" '<details>'
            depth=$((depth + REPLY))
            if [ "$depth" -le 0 ]; then
                REPLY=$k
                [[ $l =~ ^[[:space:]]*'</details>'[[:space:]]*$ ]]
                return
            fi
        fi
        [[ ! $l =~ ^[[:space:]]*\`\`\` ]] || fence=$((1 - fence))
    done
    return 1
}

# 칸의 꼭대기 줄 body[$1] 이 정한 꼴의 알아두실 점 접기를 여는가(여는 줄이 <details> · <summary> 두 줄이거나 한 줄) — 열면
# 안쪽 첫 줄의 차례를 REPLY 에.
note_open() {
    if [ "${body[$1]}" = '<details>' ] && [ "${body[$1+1]-}" = "$b_summary" ]; then
        REPLY=$(($1 + 2))
    elif [ "${body[$1]}" = "<details>$b_summary" ]; then
        REPLY=$(($1 + 1))
    else
        return 1
    fi
}

# 칸의 꼭대기 줄 body[$1] 이 옮길 수 있는 알아두실 점 접기를 여는가 — 정한 꼴이고 · 그 접기만 닫는 줄로 닫히고 · note_add 가
# 받으면 알아두실 점 접기에 더하고 REPLY 에 닫는 줄의 차례를 둔다. 아니면 1 — 그 줄은 자세한 내용 접기에 원문 그대로 남는다.
# 정한 꼴의 접기는 옮기든 말든 항목을 세는 구간(b_n)을 끝낸다.
brief_note() {
    local from end n=$b_n
    note_open "$1" || return 1
    from=$REPLY
    b_n=0
    note_closes_alone "$from" || return 1
    end=$REPLY
    note_add "$from" "$end" "$n" || return 1
    REPLY=$end
}

# 알아두실 점 접기의 한 덩이 — body[$1] ~ body[$2 - 1](앞뒤의 빈 줄은 뗀다). 어디에 두는지는 위 '바뀐 내용의 짧은 꼴(brief)'
# 블록의 '알아두실 점'.
# $3 은 세는 구간에서 이 접기 앞의 꼭대기 항목 수다. 옮긴 접기 바로 뒤(b_cont)면 $3 을 보지 않고 빈 줄 하나를 두고 잇는다 — 빈 줄
# 없이 이으면 두 접기의 문단이 한 문단으로 붙고, 제목 없는 덩이에서는 뒤 문단이 앞 항목의 줄이 된다(2026-11-28 다시 보기).
# 항목이 둘 이상이면 어느 항목의 것인지 몰라 제목 없이 둔다 — 공개한 엔진 조각은 항목 여럿 뒤에 접기 하나라, 마지막 항목의 제목
# 아래 두면 v1.27.0 의 '꺼낸 폴더의 사본' 경고가 관계없는 항목에 딸렸다(2026-11-28 검토). 잇지 않는데 항목이 없거나, 안쪽이
# 비었으면 1.
note_add() {
    local k=$1 e=$2
    while [ "$k" -lt "$e" ] && [ -z "${body[k]}" ]; do k=$((k + 1)); done
    while [ "$e" -gt "$k" ] && [ -z "${body[e-1]}" ]; do e=$((e - 1)); done
    [ "$k" -lt "$e" ] || return 1
    if [ "$b_cont" = 1 ]; then b_notes+=(''); else note_head "$3" || return 1; fi
    for (( ; k < e; k++)); do
        if [ -n "${body[k]}" ]; then b_notes+=("$b_ind${body[k]}"); else b_notes+=(''); fi
    done
    b_cont=1
}

# 새 덩이의 머리 — 앞 덩이와 빈 줄로 띄우고, 꼭대기 항목 수 $1 이 하나면 그 제목 줄과 두 칸 들여쓰기(b_ind). 없으면 1.
note_head() {
    [ "$1" -gt 0 ] || return 1
    [ ${#b_notes[@]} = 0 ] || b_notes+=('')
    b_ind=''
    if [ "$1" = 1 ]; then b_notes+=("$b_top") b_ind='  '; fi
}

# 꼭대기에서 목록을 끝내는 글 줄인가 — 접기 밖 · 코드 밖에서 들이지 않았고 접기 줄이 아니다(문단 · 코드 블록을 여는 줄이
# 그렇다 — 빈 줄 · 항목 줄은 부르는 쪽이 먼저 거른다). 그 뒤의 알아두실 점 접기는 앞 항목에 딸리지 않는다 — 같은 칸의 앞
# 조각이 끝난 자리일 수 있다.
list_ends() {
    [ "$b_fence" = 0 ] && [ "$b_depth" = 0 ] && [[ $1 != [[:space:]]* && $1 != *'<details>'* && $1 != *'</details>'* ]]
}

# 칸의 그 밖의 줄 — 자세한 내용 접기에 원문 그대로 둔다. <details> 깊이와 코드 블록을 따라가며, 꼭대기 항목의 제목 줄(끝의 \ 는
# 뗀다)은 첫 화면에도 두고 뒤의 알아두실 점이 딸릴 항목(b_top)으로 삼아 센다(b_n). 제목 아닌 글이 한 줄이라도 있으면 b_other ·
# 빈 줄이 아닌 줄은 앞의 옮긴 접기와 잇기를 끊는다(b_cont).
brief_keep() {
    local line=$1
    if [ "$b_fence" = 0 ] && [ "$b_depth" = 0 ] && [[ $line == '* '* ]]; then
        b_top=${line%\\}
        b_titles+=("$b_top")
        b_n=$((b_n + 1))
    elif [ -n "$line" ]; then
        b_other=1
        if list_ends "$line"; then b_n=0; fi
    fi
    [ -z "$line" ] || b_cont=0
    if [ "$b_fence" = 0 ]; then
        count_of "$line" '<details>'
        b_depth=$((b_depth + REPLY))
        count_of "$line" '</details>'
        b_depth=$((b_depth - REPLY))
    fi
    [[ ! $line =~ ^[[:space:]]*\`\`\` ]] || b_fence=$((1 - b_fence))
    b_fold+=("$line")
}

# 접기 하나 — 이름 · 안쪽 줄들. 앞에 낸 줄(제목 · 앞 접기)이 있으면 빈 줄 하나를 사이에 둔다(b_gap).
brief_fold() {
    [ "$b_gap" = 0 ] || printf '\n'
    b_gap=1
    printf '%s\n' '<details>' "<summary><b>$1</b></summary>" ''
    shift
    printf '%s\n' "$@" '' '</details>'
}

# 칸 하나를 낸다 — 머리 · 빈 줄 · 제목 줄들 · (있으면) 알아두실 점 접기 · (제목 아닌 글이 있으면) 자세한 내용 접기.
brief_print() {
    while [ ${#b_fold[@]} -gt 0 ] && [ -z "${b_fold[${#b_fold[@]}-1]}" ]; do unset 'b_fold[${#b_fold[@]}-1]'; done
    printf '%s\n' "$1" ''
    b_gap=0
    if [ ${#b_titles[@]} -gt 0 ]; then
        printf '%s\n' "${b_titles[@]}"
        b_gap=1
    fi
    [ ${#b_notes[@]} = 0 ] || brief_fold "$b_notes_name" "${b_notes[@]}"
    [ "$b_other" = 0 ] || brief_fold "$b_details_name" "${b_fold[@]}"
}

# 칸 하나 — 머리 줄 · 그 칸의 줄들. 상태는 b_* 에 칸마다 새로 둔다. 옮긴 접기 뒤의 빈 줄이 앞의 빈 줄과 겹치면 하나만(b_skip).
brief_section() {
    local head=$1 line j
    shift
    local -a body=("$@")
    b_titles=() b_notes=() b_fold=()
    b_depth=0 b_fence=0 b_other=0 b_skip=0 b_top='' b_n=0 b_cont=0 b_ind=''
    for ((j = 0; j < ${#body[@]}; j++)); do
        line=${body[j]}
        # 앞의 빈 줄은 뗀다(뒤의 빈 줄은 brief_print 가).
        if [ ${#b_fold[@]} = 0 ] && [ -z "$line" ]; then continue; fi
        if [ "$b_skip" = 1 ]; then
            b_skip=0
            if [ -z "$line" ] && [ -z "${b_fold[${#b_fold[@]}-1]}" ]; then continue; fi
        fi
        if [ "$b_fence" = 0 ] && [ "$b_depth" = 0 ] && brief_note "$j"; then
            j=$REPLY b_skip=1
            continue
        fi
        brief_keep "$line"
    done
    brief_print "$head"
}

# 바뀐 내용 전체 — 첫 ### 앞의 줄은 그대로 옮기고(모으는 쪽은 늘 ### 로 연다), 칸 사이는 빈 줄 하나. 칸의 차례와 이름은
# cargo xtask changes 가 정한 그대로다.
brief() {
    local -a lines=()
    local line i=0 s n first=1
    while IFS= read -r line || [ -n "$line" ]; do lines+=("$line"); done
    n=${#lines[@]}
    while [ "$i" -lt "$n" ] && [[ ${lines[i]} != '### '* ]]; do printf '%s\n' "${lines[i]}"; i=$((i + 1)); done
    while [ "$i" -lt "$n" ]; do
        s=$((i + 1))
        i=$s
        while [ "$i" -lt "$n" ] && [[ ${lines[i]} != '### '* ]]; do i=$((i + 1)); done
        [ "$first" = 1 ] || printf '\n'
        first=0
        brief_section "${lines[s-1]}" "${lines[@]:s:i-s}"
    done
}

# 그 말($1 — ko · en)의 짧은 꼴 — 정한 꼴의 summary 와 두 접기의 이름만 다르다.
brief_in() {
    if [ "$1" = en ]; then
        b_summary=$NOTE_SUMMARY_EN b_notes_name='Notes' b_details_name='Details'
    else
        b_summary=$NOTE_SUMMARY b_notes_name='알아두실 점' b_details_name='자세한 내용 보기'
    fi
    brief
}

# ── 바뀐 내용 — Latest 뒤에 새로 든 조각 ─────────────────────────────────────────────────────────────
if [ -n "$changes_file" ]; then
    changes=$(tr -d '\r' <"$changes_file" | sed '/./,$!d')
    changes_en=$(tr -d '\r' <"$changes_en_file" | sed '/./,$!d')
else
    changes=$(cargo xtask changes --since "$prev" 2>/dev/null | tr -d '\r' | sed '/./,$!d') || changes=""
    changes_en=""
    [ -z "$changes" ] ||
        changes_en=$(cargo xtask changes --since "$prev" --lang en 2>/dev/null | tr -d '\r' | sed '/./,$!d') || changes_en=""
fi
if [ -z "$changes" ]; then
    echo "::error::$prev 뒤에 더한 업데이트 내역 조각이 없다 — 이 출시에서 바뀐 것을 docs/changes/ 에 먼저 적는다(cargo xtask changes --since $prev)" >&2
    exit 1
fi
if [ -z "$changes_en" ]; then
    echo "::error::$prev 뒤에 더한 조각의 영어 칸을 모으지 못했다 — 조각마다 '<!-- en -->' 아래 영어 본문이 있는지 본다(cargo xtask changes --since $prev --lang en · cargo xtask fragments)" >&2
    exit 1
fi
# 두 말의 칸 수 — 같은 조각을 같은 차례로 모으므로 같다. 다르면 두 말의 2절이 다른 출시를 말한다.
n_ko=$(grep -c '^### ' <<<"$changes" || true)
n_en=$(grep -c '^### ' <<<"$changes_en" || true)
if [ "$n_ko" != "$n_en" ]; then
    echo "::error::바뀐 내용의 칸 수가 한국어 $n_ko · 영어 $n_en 이다 — 같은 조각에서 지은 두 말이 아니다" >&2
    exit 1
fi
changes=$(brief_in ko <<<"$changes")
changes_en=$(brief_in en <<<"$changes_en")
# 머리의 칸 하나 — 지난 공개본의 값과 같으면 '<값> 그대로'(영어 '<값> unchanged'), 다르면 '<지난 값> → <이번 값>'. 차례는
# Release 이름과 같다.
pair() { if [ "$2" = "$3" ]; then printf '%s %s %s' "$1" "$3" "$4"; else printf '%s %s → %s' "$1" "$2" "$3"; fi; }
since="($(pair 프로그램 "$prev_engine" "$engine" 그대로) · $(pair 룰 "$prev_rules" "$rules" 그대로))"
since_en="($(pair Program "$prev_engine" "$engine" unchanged) · $(pair Rules "$prev_rules" "$rules" unchanged))"

# ── 위협 표와 묶음 — 태그 나무의 매니페스트 ──────────────────────────────────────────────────────────
# 본문 표가 넘지 않는 몸 줄 수(머리 두 줄 빼고 · 목표 S5) — xtask/src/threats.rs 의 LIMIT 과 같은 수다. 한국어 표의 몸 줄이 이 수
# 이하면 룰마다의 표, 넘으면 묶음 꼴(아래 group_add · grouped_out). 묶음 꼴은 그 파일의 README 묶음 표(groups · grouped_table ·
# fold)와 같은 규칙이다 — 종류 여섯(c1 ~ c6 · 판정 차례는 아래 class_of = KindRow::of) · 열쇠(product 가 있으면 소문자 product,
# 없으면 종류) · 셈은 룰마다(두 OS 의 룰은 양쪽에) · 제품 줄의 표시 이름은 폴더 이름순 처음 룰의 product · 줄 차례(종류 줄 c 차례
# 먼저, 제품 줄은 소문자 이름의 바이트 차례 · 같으면 폴더 이름순 처음 나온 차례) · 접기(LIMIT - 1 줄 + '그 밖 N개'). 다른 것은
# 하나다 — 열쇠의 둘째 칸이 xtask 는 하는 일(Does), 여기는 본문 표의 '방식'(종류 줄도 종류 + 방식)이라 한 제품이 kex · url 원격
# 점검을 다 가지면 여기서만 두 줄이다(지금 그런 룰은 없다). 한쪽을 바꾸면 다른 쪽도 같은 PR 에서 고친다.
LIMIT=25
repo_url="${GITHUB_SERVER_URL:-https://github.com}/$repo"
# README 의 '하는 일'(그 말의 문장 · xtask threats 가 짓는다) → 본문 표의 '방식'(이름 · 이슈 #120). $1 은 말(ko · en).
job_name() {
    case "$1|$2" in
        'ko|찾기만 합니다') printf '%s' '검사' ;;
        'ko|찾아서 치료합니다 (복원할 수 있습니다)') printf '%s' '악성코드 치료' ;;
        'ko|적어 주신 주소의 서버를 바깥에서 봅니다 (네트워크 사용)') printf '%s' '웹서버 주소 대상 네트워크 기반 점검' ;;
        'en|Finds only') printf '%s' 'Scan' ;;
        'en|Finds and removes it (can be restored)') printf '%s' 'Malware treatment' ;;
        'en|Checks the server at the address you enter, from outside (uses the network)') printf '%s' 'Remote check of a web server address' ;;
        *) return 1 ;;
    esac
}
# 그 말의 낱말 — 표 머리의 '방식' 칸 · 서버 키 교환 룰의 방식(README 표의 '하는 일' 은 url 과 같은 문구라 매니페스트로 가른다) ·
# 묶음 꼴의 표 머리.
declare -A word=(
    [ko.type]='방식' [en.type]='Type'
    [ko.kex]='서버 키 교환(PQC) 원격 점검' [en.kex]='Server key exchange (PQC) remote check'
    [ko.head]='| 제품 · 종류 | 방식 | Windows | Linux |' [en.head]='| Product · kind | Type | Windows | Linux |'
)
# 묶음의 머리 — 차례(c)마다. 낱말은 README 영어 · 화면의 영어 메뉴와 같게(scan · treat · check).
titles_ko=(
    ''
    '**악성코드 치료 항목** (치료하기 전 원본을 보관해서 복원 가능)'
    '**악성코드 검사 항목** (치료가 아닌 탐지만 진행)'
    '**취약한 버전 · 설정 검사** (취약한 버전 · 설정 탐지만 진행)'
    '**보안 설정 적용 점검** (적용 · 미적용 확인만 진행)'
    '**웹서버 주소 대상 네트워크 기반 점검** (네트워크 사용)'
    '**서버 키 교환(PQC) 원격 점검** (네트워크 사용 · 적용 · 미적용 확인)'
)
titles_en=(
    ''
    '**Malware treatment** (the original is kept before treatment, so it can be restored)'
    '**Malware detection** (detects only, does not treat)'
    '**Vulnerable version · setting checks** (detects vulnerable versions · settings only)'
    '**Security setting checks** (checks only whether it is applied)'
    '**Remote checks of a web server address** (uses the network)'
    '**Server key exchange (PQC) remote check** (uses the network · checks only whether it is applied)'
)
# 묶음 꼴의 표에서 product 를 적지 않은 룰이 서는 줄의 이름 — 묶음(c)마다(차례는 titles 와 같다).
short_ko=('' '악성코드 치료' '악성코드 검사' '취약한 버전 · 설정 검사' '보안 설정 적용 점검'
    '웹서버 주소 대상 네트워크 기반 점검' '서버 키 교환(PQC) 원격 점검')
short_en=('' 'Malware treatment' 'Malware detection' 'Vulnerable version · setting checks' 'Security setting checks'
    'Remote checks of a web server address' 'Server key exchange (PQC) remote check')
trim() {
    local s=$1
    s=${s#"${s%%[![:space:]]*}"}
    s=${s%"${s##*[![:space:]]}"}
    printf '%s' "$s"
}

# 룰 폴더마다 한 번만 읽는다(두 말의 표가 같은 룰을 다시 부른다) — product 값(rule_seen) · 묶음 c(class_of).
declare -A r_p=() r_c=()

# 룰 폴더($1)의 묶음 c(1 ~ 6)를 REPLY 에 — 판정 차례는 xtask/src/threats.rs 의 KindRow::of 와 같다(network 가 먼저 · 서버 키 교환
# 룰은 terms: adoption 도 적으므로 이 차례라야 c6). $2 는 그 룰이 선 줄의 이름(멈출 때의 안내). 매니페스트가 있는지는 부르는 쪽이
# 먼저 본다.
# 서버 키 교환(network: kex)은 웹서버만이 아니라 SSH 서버도 본다 — README 표의 '하는 일' 은 url 과 같은 문구라(xtask/src/threats.rs
# 가 network 룰에 한 문구를 적는다) 방식 · 묶음을 매니페스트로 가른다. 적용 · 미적용으로 말하는 점검(terms: adoption)은 '취약'
# 묶음에 두지 않는다(공개 글의 문체 — docs/이슈-처리.md). 값은 따옴표를 쳐도 · 뒤에 주석이 붙어도 읽는다. 모르는 network 값은
# url 묶음으로 조용히 넣지 않고 멈춘다(job_name 과 같은 꼴).
class_of() {
    local y="plugins/$1/plugin.yaml"
    if [ -n "${r_c[$1]+set}" ]; then
        REPLY=${r_c[$1]}
        return 0
    fi
    if grep -q '^network:' "$y"; then
        if grep -qE "^network:[[:space:]]*[\"']?kex([\"'[:space:]#]|$)" "$y"; then REPLY=6
        elif grep -qE "^network:[[:space:]]*[\"']?url([\"'[:space:]#]|$)" "$y"; then REPLY=5
        else
            echo "::error::위협 표 '$2' 줄의 룰($1)이 모르는 network 값을 적었다 — ci/release-notes.sh 의 묶음(titles)에 더한다" >&2
            exit 1
        fi
    elif grep -qE "^terms:[[:space:]]*[\"']?adoption([\"'[:space:]#]|$)" "$y"; then REPLY=4
    elif grep -q '^remediate:' "$y"; then REPLY=1
    elif grep -qE '^kind:[[:space:]]*check' "$y"; then REPLY=3
    else REPLY=2
    fi
    r_c[$1]=$REPLY
}

# 매니페스트($1)의 product 값을 REPLY 에(없거나 비거나 YAML 의 null 이면 빈 값). 읽는 꼴은 최상위 키 한 줄의 셋뿐이다 —
# 'product: 값' · 'product: "값"' · "product: '값'"(앞뒤 공백 · 뒤 주석 · CRLF 는 된다 · 따옴표 안의 ' #' 는 값이다). 그 밖의 꼴
# (콜론 앞 공백 · 따옴표 친 키 · 콜론 뒤 공백 없음 · 블록 표지 | > · 흐름 · 앵커 · 별칭 · 태그 표지 · 작은따옴표 안의 '' · 큰따옴표
# 안의 역슬래시 · 값 안의 탭 · 다음 줄로 이어지는 값 · 닫는 따옴표 뒤의 글 · 빈 따옴표 · 최상위 product 둘)은 YAML 이 다르게 읽을 수
# 있어 묶음 꼴의 열쇠 · 표시 이름이 xtask 와 갈린다 — 그 매니페스트 경로와 함께 멈춘다. 들여 쓴 product 는 다른 키 아래의 것이라
# 보지 않는다. 룰마다의 표(LIMIT 이하)에서도 부른다 — 꼴이 이상한 product 가 묶음 꼴로 넘어간 뒤의 태그에서 처음 걸리지 않고 PR 의
# `bash ci/release-notes-test.sh` 에서 걸리게.
product_of() {
    local y=$1 l v rest why='' i at=-1
    local -a ml
    local re_spaced='^product[[:space:]]+:' re_quoted=$'^["\']product["\']' re_blank='^[[:space:]]*(#.*)?$'
    local re_tail='^([[:space:]]*|[[:space:]]+#.*)$' re_qval=$'^product:[[:space:]]*["\']'
    mapfile -t ml <"$y"
    # 최상위 줄(들이지 않은 줄) 가운데 product 키 — 바른 꼴은 처음 것의 자리(at), 그 밖의 꼴은 까닭(why · 처음 것).
    for ((i = 0; i < ${#ml[@]}; i++)); do
        case ${ml[i]} in
            p* | \"* | \'*) ;;
            *) continue ;;
        esac
        l=${ml[i]%$'\r'}
        if [[ $l == product:* ]]; then
            if [ "$at" -lt 0 ]; then at=$i; elif [ -z "$why" ]; then why='최상위 product 가 둘'; fi
        elif [ -z "$why" ] && [[ $l =~ $re_spaced ]]; then
            why='콜론 앞의 공백'
        elif [ -z "$why" ] && [[ $l =~ $re_quoted ]]; then
            why='따옴표 친 키'
        fi
    done
    v=''
    if [ -z "$why" ] && [ "$at" -ge 0 ]; then
        l=${ml[at]%$'\r'}
        v=${l#product:}
        [[ -z $v || $v == [[:space:]]* ]] || why='콜론 뒤에 공백이 없다'
        v=${v#"${v%%[![:space:]]*}"}
        rest=''
        case $v in
            '' | '#'*) v='' ;;
            '"'*)
                v=${v:1}
                if [[ $v != *'"'* ]]; then
                    why='닫는 큰따옴표가 없다'
                else
                    rest=${v#*'"'} v=${v%%'"'*}
                    if [[ $v == *\\* ]]; then why='큰따옴표 안의 역슬래시'; fi
                fi
                ;;
            "'"*)
                v=${v:1}
                if [[ $v != *"'"* ]]; then
                    why='닫는 작은따옴표가 없다'
                else
                    rest=${v#*"'"} v=${v%%"'"*}
                    if [[ $rest == "'"* ]]; then why="작은따옴표 안의 ''"; fi
                fi
                ;;
            [\|\>]*) why='블록 표지(| · >)' ;;
            [\[\]\{\}\&\*\!\%\@\`,]* | [-?:] | [-?:][[:space:]]*) why='흐름 · 앵커 · 별칭 · 태그 표지' ;;
            *)
                v=${v%%[[:space:]]#*}
                v=${v%"${v##*[![:space:]]}"}
                if [[ $v == *': '* || $v == *: ]]; then why="값 안의 ': '"; fi
                case $v in '~' | null | Null | NULL) v='' ;; esac
                ;;
        esac
        if [ -n "$why" ]; then :
        elif [[ $l =~ $re_qval ]] && [[ $v != *[![:space:]]* ]]; then why='빈 따옴표'
        elif ! [[ $rest =~ $re_tail ]]; then why='닫는 따옴표 뒤의 글'
        elif [[ $v == *$'\t'* ]]; then why='값 안의 탭'
        fi
        # 다음 줄(빈 줄 · 주석 줄은 건너뛴다)이 들여 쓴 줄이면 값이 그 줄로 이어진다(여러 줄 값 · 아래 키).
        for ((i = at + 1; i < ${#ml[@]}; i++)); do
            l=${ml[i]%$'\r'}
            [[ $l =~ $re_blank ]] && continue
            if [ -z "$why" ] && [[ $l == [[:space:]]* ]]; then why='다음 줄로 이어지는 값'; fi
            break
        done
    fi
    if [ -n "$why" ]; then
        echo "::error::$y 의 product 를 읽지 못한다($why) — 최상위 키 한 줄의 'product: 값' · 'product: \"값\"' · \"product: '값'\" 꼴로 적는다(ci/release-notes.sh 의 product_of)" >&2
        exit 1
    fi
    REPLY=$v
}

# 줄에 선 룰 폴더($1)를 처음 볼 때 — 매니페스트가 있는지와 product 꼴을 보고 product 값을 r_p 에 둔다(두 꼴 모두 · 줄의 모든 룰).
# $2 는 그 줄의 이름(멈출 때의 안내).
rule_seen() {
    local y="plugins/$1/plugin.yaml"
    [ -z "${r_p[$1]+set}" ] || return 0
    if [ -z "$1" ] || [ ! -f "$y" ]; then
        echo "::error::위협 표 '$2' 줄의 룰 매니페스트가 없다: $y" >&2
        exit 1
    fi
    product_of "$y"
    r_p[$1]=$REPLY
}

# 묶음 꼴 — 룰 하나를 그 열쇠의 줄과 묶음(c)의 셈에 더한다(build 의 g_* · c_* 에 · grouped_out 이 폴더 이름순으로 부른다).
# $1 폴더 · $2 묶음 c · $3 방식 · $4 칸(W · L — 두 OS 의 룰은 칸마다 한 번씩 온다). 열쇠는 product 가 있으면 (product 소문자,
# 방식) · 없으면 (c, 방식). 줄은 그 열쇠로 처음 온 룰(폴더 이름순 처음)이 세우고, 표시 이름은 그 룰의 product 그대로(종류 줄은 c 의
# 짧은 이름)다.
group_add() {
    local p=${r_p[$1]} key i
    local -n g_short=short_$lang
    if [ -n "$p" ]; then key="p|${p,,}|$3"; else key="c|$2|$3"; fi
    if [ -z "${g_at[$key]+set}" ]; then
        g_at[$key]=${#g_name[@]}
        if [ -n "$p" ]; then
            g_name+=("$p") g_sort+=("1"$'\t'"${p,,}")
        else
            g_name+=("${g_short[$2]}") g_sort+=("0"$'\t'"$2")
        fi
        g_job+=("$3") g_w+=(0) g_l+=(0)
    fi
    i=${g_at[$key]}
    if [ "$4" = W ]; then
        g_w[i]=$((g_w[i] + 1)) c_w[$2]=$((c_w[$2] + 1))
    else
        g_l[i]=$((g_l[i] + 1)) c_l[$2]=$((c_l[$2] + 1))
    fi
}

# 묶음 꼴의 표 · 묶음(build 의 table · summary 를 바꾼다) — $1 은 말(ko · en). build 가 모은 룰(g_ent — 폴더 · c · 방식 · 칸)을
# 폴더 이름의 바이트 차례로 group_add 에 넣어 센다(xtask 가 룰을 폴더 이름순으로 읽는 것과 같은 차례 — 표시 이름과 '처음 나온
# 차례' 가 그 차례다). 표는 전체 목록 쪽으로 가는 링크 한 줄 · 빈 줄 · 묶음 표다. 링크는 main 의 docs/threats*.md 절대 주소 — 그
# 쪽은 cargo xtask views 가 늘 짓지만 공개 뒤에 갈아 끼워 태그 나무의 것은 한 출시 늦다(main 의 쪽은 지우지 않아 지난 본문의
# 링크도 열린다). 줄 차례는 종류 줄(c 차례) 먼저,
# 그다음 제품 줄을 표시 이름의 소문자 차례로 — 바이트 차례(LC_ALL=C · UTF-8 의 바이트 차례는 코드 포인트 차례다)이고 같으면 처음
# 나온 차례(sort -s). 줄이 LIMIT 을 넘으면 룰 수 합(두 OS)이 큰 LIMIT - 1 줄(같으면 앞 차례)을 그 차례대로 두고 나머지를 '그 밖
# N개'(영어 'N more') 한 줄로 접는다 — xtask/src/threats.rs 의 grouped_table · fold 와 같은 규칙. 칸의 0 은 '—'. 묶음은 c 마다
# 한 줄(룰 이름을 잇지 않는다).
grouped_out() {
    local lang=$1 i j c w l s got rf rc rj side more=0 mw=0 ml=0 unit=''
    local -n g_titles=titles_$lang
    local -a order=() kept=()
    got=$(printf '%s\n' "${g_ent[@]}" | LC_ALL=C sort -s -t $'\t' -k1,1)
    while IFS=$'\t' read -r rf rc rj side; do group_add "$rf" "$rc" "$rj" "$side"; done <<<"$got"
    got=$(for ((i = 0; i < ${#g_name[@]}; i++)); do printf '%s\t%s\n' "${g_sort[i]}" "$i"; done |
        LC_ALL=C sort -s -t $'\t' -k1,1 -k2,2 | cut -f3)
    mapfile -t order <<<"$got"
    if [ "${#order[@]}" != "${#g_name[@]}" ]; then
        echo "::error::묶음 표($lang)의 줄 차례를 짓지 못했다 — 묶음 ${#g_name[@]}개 · 차례 ${#order[@]}개" >&2
        exit 1
    fi
    if [ "${#order[@]}" -gt "$LIMIT" ]; then
        got=$(for ((i = 0; i < ${#order[@]}; i++)); do
            j=${order[i]}
            printf '%s\t%s\n' "$((g_w[j] + g_l[j]))" "$i"
        done | LC_ALL=C sort -t $'\t' -k1,1nr -k2,2n | sed -n "1,$((LIMIT - 1))p" | cut -f2)
        while IFS= read -r i; do kept[i]=1; done <<<"$got"
    else
        for ((i = 0; i < ${#order[@]}; i++)); do kept[i]=1; done
    fi
    if [ "$lang" = en ]; then
        table="Each rule's version and reference link are in the [full list]($repo_url/blob/main/docs/threats.md)."
    else
        table="룰마다 버전과 참고 링크는 [전체 목록]($repo_url/blob/main/docs/threats.ko.md)에 있습니다."
        unit='개'
    fi
    table+=$'\n\n'"${word[$lang.head]}"$'\n''| :--- | :--- | :--- | :--- |'
    for ((i = 0; i < ${#order[@]}; i++)); do
        j=${order[i]}
        if [ -n "${kept[i]-}" ]; then
            w=${g_w[j]} l=${g_l[j]}
            [ "$w" != 0 ] || w='—'
            [ "$l" != 0 ] || l='—'
            table+=$'\n'"| ${g_name[j]} | ${g_job[j]} | $w | $l |"
        else
            more=$((more + 1)) mw=$((mw + g_w[j])) ml=$((ml + g_l[j]))
        fi
    done
    if [ "$more" -gt 0 ]; then
        [ "$mw" != 0 ] || mw='—'
        [ "$ml" != 0 ] || ml='—'
        if [ "$lang" = en ]; then s="$more more"; else s="그 밖 ${more}개"; fi
        table+=$'\n'"| $s | — | $mw | $ml |"
    fi
    summary=""
    for c in 1 2 3 4 5 6; do
        s=''
        [ "${c_w[c]}" = 0 ] || s="Windows ${c_w[c]}$unit"
        [ "${c_l[c]}" = 0 ] || s="${s:+$s · }Linux ${c_l[c]}$unit"
        [ -z "$s" ] || summary+="* ${g_titles[$c]} — $s"$'\n'
    done
    summary=${summary%$'\n'}
}

# 위협 표 하나를 본문의 표(table)와 묶음(summary)으로 — $1 은 말(ko · en), $2 는 그 말의 표(`cargo xtask threats --print
# [--lang en]` 의 꼴). 줄마다의 룰 id 는 ids_ko 에 두고, 영어 표는 그 차례와 견준다(같은 함수가 짓는 두 표라 줄 · 차례가 같다 —
# 다르면 두 말의 3절이 다른 룰을 말한다).
build() {
    local lang=$1 rows line n=0 h_name h_win h_lin h_ref name job win lin ref job2 jobb id y c os k shown side s rf
    local -n titles=titles_$lang
    local -A items=()
    # 묶음 꼴(grouped=1)의 셈 — 줄의 룰마다 g_ent 에 모으고(폴더 · c · 방식 · 칸 W · L), grouped_out 이 group_add 로 센다.
    # 열쇠마다의 차례(g_at) · 표시 이름 · 차례 열쇠 · 방식 · OS 별 룰 수, 묶음(c = 1 ~ 6)마다의 OS 별 룰 수.
    local -A g_at=()
    local -a g_ent=() g_name=() g_sort=() g_job=() g_w=() g_l=() c_w=(0 0 0 0 0 0 0) c_l=(0 0 0 0 0 0 0)
    rows=$(sed '/^[[:space:]]*$/d' <<<"$2")
    if [ -z "$rows" ]; then
        if [ "$lang" = en ]; then
            echo "::error::영어 위협 표를 짓지 못했다 — cargo xtask threats --print --lang en" >&2
        else
            echo "::error::위협 표를 짓지 못했다 — cargo xtask threats --print" >&2
        fi
        exit 1
    fi
    table=""
    while IFS= read -r line; do
        n=$((n + 1))
        if [ "$n" = 1 ]; then
            # 칸은 자리로 읽는다(아래 read · OS 묶음) — 셋째 · 넷째 칸이 Windows · Linux 가 아니면 묶음을 엉뚱한 OS 로 짓지
            # 않고 멈춘다. 둘째 칸('하는 일')은 머리를 '방식' 으로 바꿔 쓰고 값은 job_name 이 본다. 그 밖의 칸 이름은 그대로 옮긴다.
            IFS='|' read -r _ h_name _ h_win h_lin h_ref _ <<<"$line"
            if [ "$(trim "$h_win")" != Windows ] || [ "$(trim "$h_lin")" != Linux ]; then
                echo "::error::README 위협 표의 머리가 '$line' 이다 — ci/release-notes.sh 는 셋째 · 넷째 칸을 Windows · Linux 로 읽는다" >&2
                exit 1
            fi
            table+="| $(trim "$h_name") | ${word[$lang.type]} | Windows | Linux | $(trim "$h_ref") |"$'\n'
            continue
        fi
        if [ "$n" = 2 ]; then table+='| :--- | :--- | :--- | :--- | :--- |'$'\n'; continue; fi
        IFS='|' read -r _ name job win lin ref _ <<<"$line"
        name=$(trim "$name")
        job=$(trim "$job")
        win=$(trim "$win")
        lin=$(trim "$lin")
        ref=$(trim "$ref")
        if ! job2=$(job_name "$lang" "$job"); then
            echo "::error::README 위협 표($lang)의 '하는 일' 이 모르는 문구다: '$job' — ci/release-notes.sh 의 job_name 에 본문 표의 '방식' 이름을 더한다" >&2
            exit 1
        fi
        jobb=$job2
        # 그 줄의 룰 — 두 OS 칸 가운데 먼저 적힌 것. 두 OS 의 룰은 하는 일이 같다.
        id=$(printf '%s %s' "$win" "$lin" | sed -n 's/^[^`]*`\([^`]*\)`.*/\1/p')
        if [ "$lang" = ko ]; then
            ids_ko+=("$id")
        elif [ "$id" != "${ids_ko[n-3]-}" ]; then
            echo "::error::영어 위협 표의 $((n - 2))째 줄의 룰($id)이 한국어 표(${ids_ko[n-3]-없음})와 다르다 — 두 표는 같은 룰에서 같은 차례로 짓는다" >&2
            exit 1
        fi
        y="plugins/$id/plugin.yaml"
        if [ -z "$id" ] || [ ! -f "$y" ]; then
            echo "::error::위협 표 '$name' 줄의 룰 매니페스트가 없다: $y" >&2
            exit 1
        fi
        # 룰마다의 표 · 묶음은 줄의 묶음과 방식을 그 줄의 룰(먼저 적힌 것)로 가른다(아래 class_of — 서버 키 교환은 방식도).
        class_of "$id" "$name"
        c=$REPLY
        [ "$c" != 6 ] || job2=${word[$lang.kex]}
        table+="| $name | $job2 | $win | $lin | $ref |"$'\n'
        if [ "$win" != "—" ] && [ "$lin" != "—" ]; then os='Windows · Linux'
        elif [ "$win" != "—" ]; then os=Windows
        else os=Linux
        fi
        k="$c|$os"
        items["$k"]="${items["$k"]:+${items["$k"]} · }$name"
        # 줄에 선 룰마다(두 칸의 백틱 폴더 — 두 OS 의 룰은 칸마다 한 번) — 매니페스트와 product 꼴은 두 꼴 모두 보고, 묶음 꼴이면
        # 그 룰의 묶음 c · 방식(서버 키 교환이면 그 방식)으로 모은다.
        for side in W L; do
            if [ "$side" = W ]; then s=$win; else s=$lin; fi
            while [[ $s == *'`'*'`'* ]]; do
                s=${s#*'`'}
                rf=${s%%'`'*}
                s=${s#*'`'}
                rule_seen "$rf" "$name"
                [ "$grouped" = 1 ] || continue
                class_of "$rf" "$name"
                if [ "$REPLY" = 6 ]; then
                    g_ent+=("$rf"$'\t'"$REPLY"$'\t'"${word[$lang.kex]}"$'\t'"$side")
                else
                    g_ent+=("$rf"$'\t'"$REPLY"$'\t'"$jobb"$'\t'"$side")
                fi
            done
        done
    done <<<"$rows"
    table=${table%$'\n'}
    if [ "$lang" = en ] && [ "$((n - 2))" != "${#ids_ko[@]}" ]; then
        echo "::error::영어 위협 표의 줄이 $((n - 2))개 · 한국어 표는 ${#ids_ko[@]}개다 — 두 표는 같은 룰에서 같은 차례로 짓는다" >&2
        exit 1
    fi
    summary=""
    for c in 1 2 3 4 5 6; do
        shown=
        for os in 'Windows · Linux' Windows Linux; do
            k="$c|$os"
            [ -n "${items["$k"]:-}" ] || continue
            if [ -z "$shown" ]; then summary+="* ${titles[$c]}"$'\n'; shown=1; fi
            summary+="  * **$os:** ${items["$k"]}"$'\n'
        done
    done
    summary=${summary%$'\n'}
    if [ "$grouped" = 1 ]; then grouped_out "$lang"; fi
}

if [ -n "$table_file" ]; then
    table_src=$(tr -d '\r' <"$table_file")
    table_en_src=$(tr -d '\r' <"$table_en_file")
else
    table_src=$(cargo xtask threats --print 2>/dev/null | tr -d '\r') || table_src=""
    table_en_src=$(cargo xtask threats --print --lang en 2>/dev/null | tr -d '\r') || table_en_src=""
fi
# 묶음 꼴인가 — 한국어 표의 몸 줄(빈 줄 · 머리 두 줄 빼고)이 LIMIT 을 넘는가. 영어 표도 같은 꼴로 짓는다(두 표의 줄 수가 다르면
# build 가 멈춘다).
grouped=0
[ $(($(sed '/^[[:space:]]*$/d' <<<"$table_src" | wc -l) - 2)) -le "$LIMIT" ] || grouped=1
ids_ko=()
build ko "$table_src"
table_ko=$table summary_ko=$summary
build en "$table_en_src"
table_en=$table summary_en=$summary

# ── 틀 채우기 ────────────────────────────────────────────────────────────────────────────────────
# repo_url 은 위(위협 표 앞 — 묶음 꼴의 링크가 쓴다).
# 지난 버전의 변경 내용 — 릴리스 목록(늘 최신이다). 업데이트 내역 파일은 하루 한 번 갈아 끼워 하루 늦을 수 있다.
history_url="$repo_url/releases"
# 3절 접기의 제목 — 틀의 그 줄(두 말 · 틀 그대로)과 묶음 꼴의 제목. 묶음 꼴의 표는 룰마다의 버전 · 참고 링크가 아니라 제품 ·
# 종류마다의 룰 수라 묶음 꼴일 때만 fill 이 그 줄을 바꿔 넣는다(LIMIT 이하는 그 전과 바이트까지 같다). 틀의 그 줄이 바뀌어 찾지
# 못하면 멈춘다 — 틀을 고치면 여기도 같은 PR 에서.
FOLD_TITLE_KO='<summary><b>운영체제별 룰 버전과 참고 링크</b></summary>'
FOLD_TITLE_EN='<summary><b>Rule versions and reference links by operating system</b></summary>'
FOLD_GROUPED_KO='<summary><b>제품 · 종류별 룰 수</b></summary>'
FOLD_GROUPED_EN='<summary><b>Rule counts by product · kind</b></summary>'
# 틀 하나($1)를 그 말의 값(바뀐 내용 · 묶음 · 표 · 버전 줄 — $2 ~ $5)으로 채워 filled 에 둔다. $6 · $7 을 주면 틀에서 꼭 한 번
# 나오는 줄 $6 을 $7 로 바꾼다(묶음 꼴의 3절 접기 제목).
fill() {
    local tpl=$1 changes=$2 summary=$3 table=$4 since=$5 from=${6-} to=${7-} hits=0 line first=1 skip=0
    filled=""
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%$'\r'}
        # 틀 머리의 안내 덩어리(<!-- … -->)는 본문에 넣지 않는다.
        if [ "$first" = 1 ]; then
            first=0
            [[ "$line" == '<!--'* ]] && skip=1
        fi
        if [ "$skip" = 1 ]; then
            [[ "$line" == *'-->'* ]] && skip=0
            continue
        fi
        if [ -n "$from" ] && [ "$line" = "$from" ]; then
            filled+="$to"$'\n'
            hits=$((hits + 1))
            continue
        fi
        case "$line" in
            '{{CHANGES}}') filled+="$changes"$'\n'; continue ;;
            '{{SUMMARY}}') filled+="$summary"$'\n'; continue ;;
            '{{TABLE}}') filled+="$table"$'\n'; continue ;;
        esac
        line=${line//'{{SINCE}}'/"$since"}
        line=${line//'{{REPO_URL}}'/"$repo_url"}
        line=${line//'{{HISTORY_URL}}'/"$history_url"}
        filled+="$line"$'\n'
    done <"$tpl"
    if [ -n "$from" ] && [ "$hits" != 1 ]; then
        echo "::error::$tpl 에서 묶음 꼴의 3절 접기 제목으로 바꿀 줄 '$from' 이 ${hits}번 나온다 — 한 번이어야 한다(틀의 그 줄을 고쳤으면 ci/release-notes.sh 의 FOLD_TITLE_* 도)" >&2
        exit 1
    fi
}
fold_en=() fold_ko=()
if [ "$grouped" = 1 ]; then
    fold_en=("$FOLD_TITLE_EN" "$FOLD_GROUPED_EN")
    fold_ko=("$FOLD_TITLE_KO" "$FOLD_GROUPED_KO")
fi
fill "$tpl_en" "$changes_en" "$summary_en" "$table_en" "$since_en" "${fold_en[@]}"
out_en=$filled
fill "$tpl" "$changes" "$summary_ko" "$table_ko" "$since" "${fold_ko[@]}"
out_ko=$filled
# 영어 본문 · 가름줄 · 접어 둔 한국어 본문(그 전의 본문 그대로). 접기의 여는 줄은 시험이 한국어 본문을 떼어 내는 표지다.
KO_FOLD='<details><summary><b>한국어</b></summary>'
out="$out_en"$'\n---\n\n'"$KO_FOLD"$'\n\n'"$out_ko"$'\n</details>\n'

# ── 꼴 확인 ─────────────────────────────────────────────────────────────────────────────────────
left=$(grep -o '{{[A-Z_]*}}' <<<"$out" | sort -u | tr '\n' ' ' || true)
if [ -n "$left" ]; then
    echo "::error::채우지 못한 자리가 남았다: $left" >&2
    exit 1
fi
# 코드 블록 · 접기의 짝은 말마다 센다 — 합쳐 세면 두 말의 어긋남이 서로 지워진다(한국어 쪽이 어긋나면 '한국어' 접기의
# 닫는 줄이 안쪽 접기를 닫아 바깥 접기가 열린 채 남는다).
for lang in en ko; do
    if [ "$lang" = en ]; then part=$out_en; else part=$out_ko; fi
    fences=$(grep -c '^[[:space:]]*```' <<<"$part" || true)
    if [ $((fences % 2)) != 0 ]; then
        echo "::error::$lang 본문에 닫히지 않은 코드 블록이 있다(\`\`\` 줄 $fences 개)" >&2
        exit 1
    fi
    open=$(grep -c '<details>' <<<"$part" || true)
    close=$(grep -c '</details>' <<<"$part" || true)
    if [ "$open" != "$close" ]; then
        echo "::error::$lang 본문의 <details> $open 개 · </details> $close 개 — 짝이 맞지 않는다" >&2
        exit 1
    fi
done
# 릴리스 본문에서는 상대 링크가 열리지 않는다 — 2026-11-18 의 본문 하나를 공개 전에 손으로 절대 주소로 고쳤다.
rel=$(grep -oE '\]\([^)]*\)' <<<"$out" | grep -vE '^\]\((https?://|#)' | sort -u | tr '\n' ' ' || true)
if [ -n "$rel" ]; then
    echo "::error::상대 링크는 릴리스 본문에서 열리지 않는다: $rel — https:// 절대 주소로 적는다" >&2
    exit 1
fi
printf '%s' "$out"
