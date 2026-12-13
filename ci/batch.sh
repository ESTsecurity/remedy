#!/bin/bash
# 룰만 바뀐 출시를 묶어 낸다 — 명령 하나와 승인 한 번(2026-11-21 · 목표 remedy_하루30건_대응체계 차례 2 · docs/긴급-대응.md).
#
#   bash ci/batch.sh [--rc] [--local]    main 의 머리를 묶어 낸다 — 룰 버전 → 태그 → 초안 → 필수 점검 → 승인 → 공개
#   bash ci/batch.sh status              지금 Latest · 진행 중인 출시 · 다음 묶음에 들 조각 · 멈춤 이슈 · 생성물이 낡았는가 ·
#                                        러너의 리눅스 rc 묶음(통과 · 남았다와 부를 명령 · 실패 · 도는 중 — 두 OS 의 콘솔
#                                        재캡처와 Windows rc 묶음은 재지 못한다) · 러너의 정상 설치 표(매일 미룬 검증의 그
#                                        걸음 — 통과 · 남았다 · 실패 · 도는 중)
#   bash ci/batch.sh publish <태그> [--local]  이미 올라온 초안을 이어 낸다 — 필수 점검 → 승인 → 공개
#   bash ci/batch.sh approve <태그>      승인 대기(종료 3)에서 잇는다 — 점검한 그 파일로 공개(카드로 받은 승인 뒤 · 어느 PC 든)
#   bash ci/batch.sh clean <태그>        실패한 초안을 지운다(태그는 남는다 — 다음 묶음은 다음 룰 버전을 쓴다)
#   bash ci/batch.sh views               생성물(README 두 표 · 전체 목록 쪽 · 업데이트 내역 두 쪽 · 하네스 표 · 화면)을 PR 하나로
#                                        갈아 끼운다 — 공개한 셸이 공개 뒤에 스스로 부른다(아래 *공개 뒤 생성물*) · 그 걸음이
#                                        실패했을 때 손으로
#   bash ci/batch.sh engine-tag <v태그>  엔진 출시의 주석 태그(메시지 'Program <엔진> · Rules <룰 버전>')를 짓고 민다
#   bash ci/batch.sh harnesses <지난 공개본 | all> <커밋> <linux | windows>
#                                        바뀐 룰의 하네스(필수 점검 ①) — 점검 잡(checks.yml)이 스스로 셈한다
#   bash ci/batch.sh pr-harnesses <바탕> <머리> <linux | windows>
#                                        PR 의 하네스(바뀐 룰 · 고친 하네스) — PR CI(ci.yml)가 러너에서 돈다
#   bash ci/batch.sh pr-rules <바탕> <머리> <linux | windows>
#                                        PR 의 정상 설치 게이트 룰(바뀐 룰 · 기대값 표의 줄을 바꾼 룰) — PR CI 가 러너에서 잰다
#   bash ci/batch.sh rule-dirs <리비전> <linux | windows>
#                                        그 트리에서 그 OS 를 보는 룰 폴더(배포 잡의 threats --dirs 와 같다) — 필수 점검 ② ·
#                                        최종 확인이 꾸러미 · 서명 확인한 폴더와 견줄 기대 목록
#   bash ci/batch.sh selftest            다음 룰 버전 · 시험판 번호 · 자산 목록 · 하네스 찾기 · 게이트 룰 찾기 · 룰 폴더 목록 · 요약 덩이 · status 의
#                                        세 줄과 멈추는 자리(G9 대조 · 도구 최신 · 멈춤 이슈) · 공개 뒤 생성물 걸음의 갈래를 망 없이
#                                        시험한다(CI)
#
# 누가 · 어디서 — 조직 Owner 가 저장소 루트에서. git · gh(로그인) · bash · cargo 가 있으면 어느 PC 든 묶음 · 태그 · 필수 점검 ·
# 공개까지 간다(차례 3 · 2026-11-22). 필수 점검 ①②③ 은 GitHub 호스팅 러너가 돈다 — `.github/workflows/checks.yml` 을 그 태그와
# 자산 셋의 해시로 부르고 끝까지 본다(리눅스 잡 · Windows 잡 — Windows 러너는 자기 자신을 랩으로 쓴다). 공개 워크플로가 그
# 실행의 성공을 다시 본다(확인 i — 그 태그 커밋 · 그 자산 셋 · 잡 둘). `--local` 은 지금까지의 PC 점검이다 — 리눅스 몫이
# docker(Windows 면 WSL), Windows 몫이 랩 VM 이 있는 PC 에서 돈다(러너가 막힌 날 · 둘을 견줄 때 · 공개 확인은 i 대신 d 의 묶기).
# ④ G9 는 어느 쪽이든 이 명령이 기록(G9_DONE)과 초안의 .yar 바이트를 견준다.
#
# 사람이 하는 것은 이 명령과 마지막의 승인(y) 하나다(결정 D — 출시마다 사람 한 번). 작업자가 터미널 없이 돌리면 점검까지 하고
# 승인 대기(종료 3)로 멈춘다 — 사람이 결과를 보고 승인하면(카드) 작업자가 `approve <태그>` 로 잇는다. 공개 자체는 GitHub 의
# `.github/workflows/publish.yml` 이 한 번에 하나씩 한다 — 최종 확인(자산 = 점검한 파일 · Latest 가 조상 · 엔진 역행 없음) ·
# 공개 · 180초 뒤 익명 확인 · 룰마다 보인 시간(PR 을 연 때 → 공개 · 60분을 넘으면 '모아 내기 멈춤' 이슈). 공개가 끝나면 같은
# 셸이 생성물 PR 을 짓고 CI 를 기다려 병합한다(약 20분 — README 화면 받기 포함 · 2026-12-02 — 실패해도 종료 코드는 공개의 결과다).
#
# 묶음 = 그때의 origin/main 머리다. 바뀐 내용은 지금 Latest 의 트리에 없고 그 커밋에 있는 업데이트 내역 조각이고, 룰 버전은
# 한국 날짜(같은 날 둘째부터 꼬리 .N)다. 셋이 같은 이름을 노려도 태그 만들기가 원자적이라 하나만 서고, 진 쪽은 다음 이름으로
# 다시 민다. 한 번에 한 묶음만 간다 — 초안이 남아 있으면 시작하지 않는다(엔진 출시의 초안이면 룰 공개를 멈춘다 · 결정 R2).
set -euo pipefail

die() { echo "batch: $*" >&2; exit 1; }
say() { echo "batch: $*"; }

RULES_RE='[0-9]{4}\.(0[1-9]|1[0-2])\.(0[1-9]|[12][0-9]|3[01])(\.([2-9]|[1-9][0-9]+))?'

# ── 판단(망 없이 — selftest 가 시험한다) ───────────────────────────────────────────────────────────

# b 가 a 보다 높은가(점으로 가른 수).
higher() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$2" ]; }

# 다음 룰 버전 — next_rules_version <Latest 의 룰 버전> <오늘 YYYY.MM.DD> <이미 쓴 룰 버전…>
# 오늘(Latest 의 날이 더 늦으면 그날)의 맨 이름부터 꼬리 .2 · .3 … 으로, 이미 쓴 것(태그 · 시험판 · 엔진 출시의 메시지)과
# Latest 이하를 건너뛴 첫 것. 꼬리는 세 자리까지(remedy_sdk::rules_version).
next_rules_version() {
    local latest=$1 today=$2 day c n
    shift 2
    day=$today
    higher "${latest:0:10}" "$today" || [ "${latest:0:10}" = "$today" ] || day=${latest:0:10}
    for n in 1 $(seq 2 999); do
        if [ "$n" = 1 ]; then c=$day; else c="$day.$n"; fi
        higher "$latest" "$c" || continue
        printf '%s\n' "$@" | grep -qxF -- "$c" && continue
        echo "$c"
        return 0
    done
    return 1
}

# 시험판 번호 — next_rc <태그> <이미 있는 태그…> : 그 태그의 -rc.N 가운데 다음 N.
next_rc() {
    local tag=$1 n=1
    shift
    while printf '%s\n' "$@" | grep -qxF -- "$tag-rc.$n"; do n=$((n + 1)); done
    echo "$tag-rc.$n"
}

# 태그 이름들에서 쓴 룰 버전 — rules-<V>[-rc.N] 의 V.
rules_of_tags() { sed -nE "s/^rules-($RULES_RE)(-rc\.[0-9]+)?\$/\\1/p"; }

# Release 이름 · v 태그 메시지의 첫 줄(표준 입력의 줄마다)에서 칸 하나 — title_part <1 엔진 | 2 룰> <룰 칸의 정규식>.
# 꼴은 'Program <엔진> · Rules <룰>'(2026-12-06 부터 짓는 꼴)과 그 전의 '프로그램 <엔진> · 룰 <룰>' 둘 다다 — 지난 Release
# 이름 · v 태그 메시지는 옛 꼴이고 태그 메시지는 바꿀 수 없다. 꼴이 아니거나 두 꼴을 섞은 줄은 아무것도 내지 않는다.
title_part() {
    sed -nE -e "s/^Program ([0-9]+\.[0-9]+\.[0-9]+) · Rules ($2)\$/\\$1/p" \
        -e "s/^프로그램 ([0-9]+\.[0-9]+\.[0-9]+) · 룰 ($2)\$/\\$1/p"
}

# 이 사본의 태그가 이미 쓴 룰 버전 — rules-* 태그 · 시험판의 이름과 엔진 출시(v*)의 메시지 첫 줄(next_rules_version 이 건너뛴다).
used_rules() {
    { git tag -l 'rules-*' | rules_of_tags; git for-each-ref --format='%(contents:subject)' 'refs/tags/v*' | title_part 2 "$RULES_RE"; } |
        sort -u
}

# 자산 목록 — 'name:sha256 …'(publish.yml 의 입력 · 점검한 그 파일).
assets_arg() {
    local d=$1 out="" a
    for a in remedy-linux-x64.tar.gz remedy-windows-x64.zip SHA256SUMS; do
        [ -f "$d/$a" ] || return 1
        # 표준 입력으로 센다 — 이름으로 주면 GNU sha256sum 은 역슬래시가 든 경로(Git Bash 의 D:\a\…)에서 줄 앞에 '\' 를 붙인다.
        out+="$a:$(sha256sum <"$d/$a" | cut -d' ' -f1) "
    done
    echo "${out% }"
}

# 자산 목록의 열쇠 — 점검 실행의 제목('점검 <태그> <KEY>')과 공개 확인 i 가 같은 값을 쓴다(줄바꿈 없이 sha256).
assets_key() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }

# 하네스 자리 — 리눅스는 testbed/harness/linux/*.sh · Windows 는 testbed/harness/host/*.ps1(selftest 가 HARNESS_ROOT 로 바꾼다).
harness_files() {
    local root=${HARNESS_ROOT:-testbed/harness} f
    case "$1" in
        linux) for f in "$root"/linux/*.sh; do [ -f "$f" ] && echo "$f"; done ;;
        windows) for f in "$root"/host/*.ps1; do [ -f "$f" ] && echo "$f"; done ;;
    esac
    return 0
}

# 그 룰의 하네스 — 머리 10줄 안의 `# 룰: <id>[, <id>…] — …` 줄이 그 룰을 적은 것. 목록의 첫 자리도 찾는다(2026-11-22 전의
# 꼴 `^# 룰: .*(^|[ ,])<id>` 는 첫 자리 앞의 빈칸을 머리가 먹어 첫 룰을 찾지 못했다 — 둘째 자리만 찾았다).
harness_of() {
    local id=$1 os=$2 f
    for f in $(harness_files "$os"); do
        if sed -n '1,10p' "$f" | grep -qE "^# 룰: (.*[ ,])?$id([ ,—]|$)"; then
            echo "$f"
            return 0
        fi
    done
    return 1
}

# 점검 실행 기록의 요약 덩이 — 잡이 '<<<summary <os>' 와 '>>>summary <os>' 사이에 찍은 줄(표지는 ASCII — Windows 잡의
# PowerShell 걸음도 찍을 수 있게). 입력은 `gh run view <id> --log` 꼴(잡 · 걸음 · '<시각> <줄>' 이 탭으로). 걸음 머리에 보이는
# 스크립트 줄은 색 부호로 시작해 표지와 맞지 않는다.
summary_blocks() {
    cut -f3- | sed -E 's/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z ?//' | tr -d '\r' |
        awk '/^<<<summary (linux|windows)$/ { f = 1; print "── " $2; next } /^>>>summary (linux|windows)$/ { f = 0; next } f'
}

selftest() {
    local pass=0 bad=0
    t() { if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "통과  $1"; else bad=$((bad + 1)); echo "실패  $1 — '$2'(기대 '$3')"; fi; }
    t "오늘의 첫 룰 버전" "$(next_rules_version 2026.11.21 2026.11.22)" 2026.11.22
    t "같은 날 둘째" "$(next_rules_version 2026.11.22 2026.11.22)" 2026.11.22.2
    t "이미 쓴 이름(시험판 · 버린 태그)은 건너뛴다" "$(next_rules_version 2026.11.22 2026.11.22 2026.11.22.2 2026.11.22.3)" 2026.11.22.4
    t "Latest 가 오늘보다 늦으면 그날의 다음" "$(next_rules_version 2026.11.23.2 2026.11.22)" 2026.11.23.3
    t "열째 꼬리" "$(next_rules_version 2026.11.22.9 2026.11.22)" 2026.11.22.10
    t "태그에서 룰 버전" "$(printf '%s\n' rules-2026.11.22 rules-2026.11.22.2-rc.1 v1.25.3 rules-x | rules_of_tags | tr '\n' ' ')" "2026.11.22 2026.11.22.2 "
    t "첫 시험판" "$(next_rc rules-2026.11.22)" rules-2026.11.22-rc.1
    t "다음 시험판" "$(next_rc rules-2026.11.22 rules-2026.11.22-rc.1 rules-2026.11.22-rc.2)" rules-2026.11.22-rc.3
    # Release 이름 · v 태그 메시지 — 새 꼴 'Program … · Rules …'(2026-12-06 부터)과 옛 꼴 '프로그램 … · 룰 …' 을 함께 읽는다.
    t "이름의 엔진 — 새 꼴" "$(title_part 1 '.*' <<<'Program 1.34.0 · Rules 2026.12.06')" 1.34.0
    t "이름의 룰 — 새 꼴" "$(title_part 2 "$RULES_RE" <<<'Program 1.34.0 · Rules 2026.12.06.2')" 2026.12.06.2
    t "이름의 엔진 — 옛 꼴" "$(title_part 1 '.*' <<<'프로그램 1.34.0 · 룰 2026.12.06')" 1.34.0
    t "이름의 룰 — 옛 꼴" "$(title_part 2 "$RULES_RE" <<<'프로그램 1.34.0 · 룰 2026.12.06')" 2026.12.06
    t "이름 — 한 칸뿐 · 빈 이름 · 두 꼴을 섞은 이름 · 소문자는 아무것도 내지 않는다" \
        "$(printf '%s\n' 'Program 1.34' 'Program 1.34.0' 'Rules 2026.12.06' '' 'Program 1.34.0 · 룰 2026.12.06' \
            '프로그램 1.34.0 · Rules 2026.12.06' 'program 1.34.0 · rules 2026.12.06' | title_part 1 '.*' | tr '\n' ' ')" ""
    local d
    # 이미 쓴 룰 버전 — 엔진 출시의 메시지는 두 꼴 다 센다(새 꼴을 못 읽으면 다음 룰 버전이 그 엔진 출시의 것과 겹친다) · 두
    # 꼴을 섞은 메시지와 가벼운 태그는 세지 않는다.
    d=$(mktemp -d)
    (
        cd "$d"
        g() { git -c user.email=t@t -c user.name=t -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }
        g -c init.defaultBranch=main init -q .
        g commit -q --allow-empty -m base
        g tag rules-2026.12.01
        g tag rules-2026.12.02-rc.1
        g tag -a v1.0.0 -m '프로그램 1.0.0 · 룰 2026.12.03'
        g tag -a v1.1.0 -m 'Program 1.1.0 · Rules 2026.12.04'
        g tag -a v1.2.0 -m 'Program 1.2.0 · 룰 2026.12.05'
        g tag v1.3.0
    )
    t "이미 쓴 룰 버전 — 태그 · 시험판 · 엔진 출시 메시지의 두 꼴" "$(cd "$d" && used_rules | tr '\n' ' ')" \
        "2026.12.01 2026.12.02 2026.12.03 2026.12.04 "
    t "새 꼴 메시지의 룰 버전과 겹치지 않는다" "$(cd "$d" && next_rules_version 2026.12.03 2026.12.04 $(used_rules))" 2026.12.04.2
    rm -rf "$d"
    d=$(mktemp -d)
    printf a >"$d/remedy-linux-x64.tar.gz"
    printf b >"$d/remedy-windows-x64.zip"
    t "자산이 모자라면 목록을 짓지 않는다" "$(assets_arg "$d" || echo 없음)" 없음
    printf c >"$d/SHA256SUMS"
    t "자산 목록" "$(assets_arg "$d" | tr ' ' '\n' | cut -d: -f1 | tr '\n' ' ')" "remedy-linux-x64.tar.gz remedy-windows-x64.zip SHA256SUMS "
    # 열쇠는 줄바꿈 없는 목록의 sha256 — checks.yml 의 제목 · publish-check.sh 의 i 가 같은 꼴로 짓는다.
    t "자산 목록의 열쇠" "$(assets_key 'remedy-linux-x64.tar.gz:aa remedy-windows-x64.zip:bb SHA256SUMS:cc')" \
        4d89ca839f16741dcefc2e924af5be8314d76cc6dc1124b434b9dee6e88030d1
    rm -rf "$d"
    # 하네스 찾기 — 목록의 첫 자리 · 둘째 자리 · 앞부분만 같은 id(맞지 않아야 한다) · OS 마다 다른 자리.
    d=$(mktemp -d)
    mkdir -p "$d/linux" "$d/host"
    printf '#!/bin/bash\n# 룰: alpha-check, beta-clean — 설명\n' >"$d/linux/ab-verify.sh"
    printf '#!/bin/bash\n# 룰: gamma-check-linux — 설명\n' >"$d/linux/g-verify.sh"
    printf '#!/bin/bash\n# 쓰는 법만 있다\n' >"$d/linux/tool.sh"
    printf '#Requires -Version 5.1\n# 룰: gamma-check-windows — 설명\n# 입력: -X a.zip - https://example.invalid/a.zip\n' >"$d/host/Invoke-GVerify.ps1"
    t "하네스 — 목록의 첫 자리" "$(HARNESS_ROOT=$d harness_of alpha-check linux)" "$d/linux/ab-verify.sh"
    t "하네스 — 목록의 둘째 자리" "$(HARNESS_ROOT=$d harness_of beta-clean linux)" "$d/linux/ab-verify.sh"
    t "하네스 — 한 자리 줄" "$(HARNESS_ROOT=$d harness_of gamma-check-linux linux)" "$d/linux/g-verify.sh"
    t "하네스 — 앞부분만 같은 id 는 아니다" "$(HARNESS_ROOT=$d harness_of gamma-check linux || echo 없음)" 없음
    t "하네스 — Windows 자리" "$(HARNESS_ROOT=$d harness_of gamma-check-windows windows)" "$d/host/Invoke-GVerify.ps1"
    t "하네스 — 다른 OS 의 자리는 보지 않는다" "$(HARNESS_ROOT=$d harness_of gamma-check-windows linux || echo 없음)" 없음
    t "하네스 — all 은 '# 룰:' 줄을 단 것만" "$(HARNESS_ROOT=$d cmd_harnesses all HEAD linux | tr '\n' ' ')" \
        "$d/linux/ab-verify.sh $d/linux/g-verify.sh "
    rm -rf "$d"
    # PR 의 하네스 — 바뀐 룰의 하네스(r2) · 고친 하네스(r3) · 둘 다 바뀌면 한 번(r1) · 고친 도구(tool)와 그대로인 하네스(r4)는
    # 빠진다 · 그 OS 의 하네스가 없는 바뀐 룰(r2 의 Windows)이 있으면 멈춘다 · 데이터 룰(r5 · kind: data)은 하네스 없이 지난다.
    d=$(mktemp -d)
    (
        cd "$d"
        git -c init.defaultBranch=main init -q .
        mkdir -p plugins/r1 plugins/r2 plugins/r3 plugins/r4 plugins/r5 testbed/harness/linux testbed/harness/host
        for r in r1 r3 r4; do printf 'platforms: [linux]\n' >"plugins/$r/plugin.yaml"; done
        printf 'platforms: [linux, windows]\n' >plugins/r2/plugin.yaml
        printf 'platforms: [windows, linux]\nkind: data\n' >plugins/r5/plugin.yaml
        for r in r1 r2 r3 r4; do printf '#!/bin/bash\n# 룰: %s — 시험\n' "$r" >"testbed/harness/linux/$r-verify.sh"; done
        printf '#!/bin/bash\n# 도구\n' >testbed/harness/linux/tool.sh
        git add -A && git -c user.email=t@t -c user.name=t commit -qm base
        printf 'platforms: [linux]\nx: 1\n' >plugins/r1/plugin.yaml
        printf 'platforms: [linux, windows]\nx: 1\n' >plugins/r2/plugin.yaml
        printf 'platforms: [windows, linux]\nkind: data\nx: 1\n' >plugins/r5/plugin.yaml
        printf '#!/bin/bash\n# 룰: r1 — 시험 2\n' >testbed/harness/linux/r1-verify.sh
        printf '#!/bin/bash\n# 룰: r3 — 시험 2\n' >testbed/harness/linux/r3-verify.sh
        printf '#!/bin/bash\n# 도구 2\n' >testbed/harness/linux/tool.sh
        mkdir -p testbed/harness/baseline
        printf '# 주석\nrule\timage\texit\twhy\nr4\tdebian12\t6\t까닭\n' >testbed/harness/baseline/clean-install.tsv
        git add -A && git -c user.email=t@t -c user.name=t commit -qm head
    ) >/dev/null 2>&1
    t "PR 의 하네스 — 바뀐 룰 · 고친 하네스 · 둘 다면 한 번" "$(cd "$d" && cmd_pr_harnesses HEAD^ HEAD linux 2>/dev/null | sort | tr '\n' ' ')" \
        "testbed/harness/linux/r1-verify.sh testbed/harness/linux/r2-verify.sh testbed/harness/linux/r3-verify.sh "
    t "PR 의 하네스 — 그 OS 의 하네스가 없는 바뀐 룰이 있으면 멈춘다" \
        "$( (cd "$d" && cmd_pr_harnesses HEAD^ HEAD windows) >/dev/null 2>&1; echo $?)" 1
    t "PR 의 하네스 — 멈출 때 그 룰과 OS 를 적는다" \
        "$( (cd "$d" && cmd_pr_harnesses HEAD^ HEAD windows) 2>&1 >/dev/null | grep -c '하네스가 없다: r2(windows)')" 1
    t "PR 의 하네스 — 데이터 룰은 하네스 없이 지난다(알림)" \
        "$( (cd "$d" && cmd_pr_harnesses HEAD^ HEAD linux) 2>&1 >/dev/null | grep -c 'r5 는 데이터 룰이다')" 1
    t "출시 ① 도 같다 — 하네스 없는 바뀐 룰에서 멈춘다" "$( (cd "$d" && cmd_harnesses HEAD^ HEAD windows) >/dev/null 2>&1; echo $?)" 1
    # 정상 설치 게이트 룰 — 바뀐 룰(r1 · r2)에 기대값 표의 줄을 바꾼 룰(r4 — 룰 폴더는 그대로)을 더하고, 고친 하네스만 있는
    # 룰(r3)은 빠진다 · Windows 는 그 OS 를 보는 룰만(r2) · 데이터 룰(r5)은 '제외'.
    t "게이트 룰 — 바뀐 룰 · 표의 줄을 바꾼 룰(리눅스)" "$(cd "$d" && cmd_pr_rules HEAD^ HEAD linux 2>/dev/null | tr '\n' ' ')" "r1 r2 r4 "
    t "게이트 룰 — Windows 는 그 OS 를 보는 룰만" "$(cd "$d" && cmd_pr_rules HEAD^ HEAD windows 2>/dev/null | tr '\n' ' ')" "r2 "
    t "게이트 룰 — 데이터 룰은 '제외' 로 적는다" \
        "$( (cd "$d" && cmd_pr_rules HEAD^ HEAD windows) 2>&1 >/dev/null | grep -c 'r5 는 제외')" 1
    # 룰 폴더 목록(rule-dirs) — 그 OS 를 보는 룰 전부(데이터 룰도 · 이름순) · 없는 리비전 · 빈 목록 · 한 줄 흐름꼴이 아닌
    # platforms 는 멈춘다(빈 목록으로 지나가면 필수 점검 ② 의 대조가 빈다).
    t "룰 폴더 — 리눅스는 그 OS 를 보는 룰 전부(데이터 룰도)" "$(cd "$d" && cmd_rule_dirs HEAD linux 2>/dev/null | tr '\n' ' ')" \
        "r1 r2 r3 r4 r5 "
    t "룰 폴더 — Windows 는 그 OS 를 보는 룰만" "$(cd "$d" && cmd_rule_dirs HEAD windows 2>/dev/null | tr '\n' ' ')" "r2 r5 "
    t "룰 폴더 — 없는 리비전은 멈춘다" "$( (cd "$d" && cmd_rule_dirs no-such-rev linux) >/dev/null 2>&1; echo $?)" 1
    rm -rf "$d"
    # 원격 점검 룰(network:) — 그 OS 의 하네스가 없어도 그 룰이 보는 다른 OS 에 '# 룰:' 하네스가 있으면 알림만 하고 지난다(n1).
    # 두 OS 모두 없거나(n2) · 하네스가 있는 OS 를 그 룰이 보지 않으면(n3 — 그 OS 의 ① 이 그 룰을 건너뛴다) 지금처럼 멈춘다.
    # HEAD~1 은 n1 만, HEAD 는 n2 · n3 만 고친다.
    d=$(mktemp -d)
    (
        cd "$d"
        git -c init.defaultBranch=main init -q .
        mkdir -p plugins/n1 plugins/n2 plugins/n3 testbed/harness/linux testbed/harness/host
        printf 'platforms: [windows, linux]\nnetwork: kex\n' >plugins/n1/plugin.yaml
        printf 'platforms: [windows, linux]\nnetwork: url\n' >plugins/n2/plugin.yaml
        printf 'platforms: [windows]\nnetwork: url\n' >plugins/n3/plugin.yaml
        for r in n1 n3; do printf '#!/bin/bash\n# 룰: %s — 시험\n' "$r" >"testbed/harness/linux/$r-verify.sh"; done
        git add -A && git -c user.email=t@t -c user.name=t commit -qm base
        printf 'platforms: [windows, linux]\nnetwork: kex\nx: 1\n' >plugins/n1/plugin.yaml
        git add -A && git -c user.email=t@t -c user.name=t commit -qm remote
        printf 'platforms: [windows, linux]\nnetwork: url\nx: 1\n' >plugins/n2/plugin.yaml
        printf 'platforms: [windows]\nnetwork: url\nx: 1\n' >plugins/n3/plugin.yaml
        git add -A && git -c user.email=t@t -c user.name=t commit -qm bare
    ) >/dev/null 2>&1
    t "원격 점검 룰 — 다른 OS 의 하네스가 보면 알림만 하고 지난다(목록 없음 · 종료 0)" \
        "$( { (cd "$d" && cmd_pr_harnesses HEAD~2 HEAD~1 windows) 2>&1; echo "종료 $?"; } | tr '\n' ' ')" \
        "① n1 는 원격 점검 룰이다 — 판정은 remedy-net 이 하고 linux 하네스가 본다 종료 0 "
    t "원격 점검 룰 — 두 OS 모두 하네스가 없거나 하네스의 OS 를 그 룰이 보지 않으면 멈춘다" \
        "$( (cd "$d" && cmd_pr_harnesses HEAD~1 HEAD windows) >/dev/null 2>&1; echo $?)" 1
    t "원격 점검 룰 — 멈출 때 그 룰과 OS 를 적는다" \
        "$( (cd "$d" && cmd_pr_harnesses HEAD~1 HEAD windows) 2>&1 >/dev/null | grep -c '하네스가 없다: n2(windows) n3(windows) —')" 1
    rm -rf "$d"
    d=$(mktemp -d)
    (
        cd "$d"
        git -c init.defaultBranch=main init -q .
        mkdir -p plugins/b1 plugins/b2
        printf 'platforms: [linux]\n' >plugins/b1/plugin.yaml
        git add -A && git -c user.email=t@t -c user.name=t commit -qm one
        printf 'platforms:\n  - linux\n' >plugins/b2/plugin.yaml
        git add -A && git -c user.email=t@t -c user.name=t commit -qm block
    ) >/dev/null 2>&1
    t "룰 폴더 — 그 OS 를 보는 룰이 없으면 멈춘다" \
        "$( (cd "$d" && cmd_rule_dirs HEAD^ windows) 2>&1 >/dev/null | grep -c 'windows 를 보는 룰이 없다')" 1
    t "룰 폴더 — 한 줄 흐름꼴이 아닌 platforms 는 멈춘다" \
        "$( (cd "$d" && cmd_rule_dirs HEAD linux) 2>&1 >/dev/null | grep -c 'b2 의 platforms 를 읽지 못했다')" 1
    t "룰 폴더 — 멈출 때 종료 1" "$( (cd "$d" && cmd_rule_dirs HEAD linux) >/dev/null 2>&1; echo $?)" 1
    rm -rf "$d"
    # ④ G9 대조 — 기록 없음 · 기록의 sha256 이 다름 · 초안에 .yar 없음은 멈추고, 맞는 sha256 · YARA 가 그대로인 바뀐 룰은 지난다
    # (2026-11-22 f2e6d14 의 손 시험 네 경우 + 맞는 기록 · 임시 저장소와 가짜 초안 폴더). y2 는 plugin.yaml 만, y1 은 .yar 를 고친다.
    d=$(mktemp -d)
    (
        cd "$d"
        git -c init.defaultBranch=main init -q .
        mkdir -p plugins/y1/rules plugins/y2/rules
        printf 'platforms: [linux]\n' | tee plugins/y1/plugin.yaml >plugins/y2/plugin.yaml
        printf 'rule a { condition: true }\n' >plugins/y1/rules/a.yar
        printf 'rule b { condition: true }\n' >plugins/y2/rules/b.yar
        git add -A && git -c user.email=t@t -c user.name=t commit -qm base && git tag base
        printf 'platforms: [linux]\nx: 1\n' >plugins/y2/plugin.yaml
        git add -A && git -c user.email=t@t -c user.name=t commit -qm meta && git tag meta
        printf 'rule a { condition: false }\n' >plugins/y1/rules/a.yar
        git add -A && git -c user.email=t@t -c user.name=t commit -qm yar && git tag yar
        mkdir -p draft/linux/remedy-linux-x64/plugins/y1/rules
        cp plugins/y1/rules/a.yar draft/linux/remedy-linux-x64/plugins/y1/rules/a.yar
        sha256sum <plugins/y1/rules/a.yar | cut -d' ' -f1 >g9-right.txt
        printf '%064d\n' 0 >g9-wrong.txt
    ) >/dev/null 2>&1
    g9() { (cd "$d" && LATEST=base G9_DONE=${2:-} g9_check "$1" "${3:-draft}" resume) >/dev/null 2>&1; echo $?; }
    t "G9 — YARA 가 그대로인 바뀐 룰은 기록 없이 지난다" "$(g9 meta)" 0
    t "G9 — YARA 가 바뀌었는데 기록이 없으면 멈춘다" "$(g9 yar)" 1
    t "G9 — 기록에 초안 .yar 의 sha256 이 있으면 지난다" "$(g9 yar g9-right.txt)" 0
    t "G9 — 기록의 sha256 이 초안의 .yar 와 다르면 멈춘다" "$(g9 yar g9-wrong.txt)" 1
    t "G9 — 초안 꾸러미에 바뀐 .yar 가 없으면 멈춘다" "$(g9 yar g9-right.txt no-draft)" 1
    rm -rf "$d"
    # 도구 최신(fresh_tools · 기준 5 (나)) — origin/main 과 같은 사본은 지나고, origin/main 이 앞서 나간 낡은 사본은 멈춘다(맨 저장소).
    d=$(mktemp -d)
    (
        git -c init.defaultBranch=main init -q --bare "$d/origin.git"
        git clone -q "$d/origin.git" "$d/a"
        cd "$d/a"
        mkdir -p ci && printf 'x\n' >ci/tool.sh
        git add -A && git -c user.email=t@t -c user.name=t commit -qm one && git push -q origin HEAD:main
        git clone -q "$d/origin.git" "$d/b"
    ) >/dev/null 2>&1
    t "도구 — origin/main 과 같은 사본은 지난다" "$( (cd "$d/b" && fresh_tools) >/dev/null 2>&1; echo $?)" 0
    (
        cd "$d/a"
        printf 'y\n' >>ci/tool.sh
        git -c user.email=t@t -c user.name=t commit -qam two && git push -q origin HEAD:main
    ) >/dev/null 2>&1
    t "도구 — origin/main 이 앞선 낡은 사본은 멈춘다" "$( (cd "$d/b" && fresh_tools) >/dev/null 2>&1; echo $?)" 1
    rm -rf "$d"
    # 멈춤 이슈 — 열린 '모아 내기 멈춤' 이슈가 있으면 묶음을 시작하지 않는다(gh 를 그 셸 안에서만 함수로 덮는다 · 망 없음).
    t "멈춤 이슈가 열려 있으면 묶음을 시작하지 않는다" \
        "$( (gh() { echo '#9 모아 내기 멈춤 — rules-2026.11.22'; }; stop_if_held) >/dev/null 2>&1; echo $?)" 1
    t "멈춤 이슈가 없으면 지난다" "$( (gh() { :; }; stop_if_held) >/dev/null 2>&1; echo $?)" 0
    # 요약 덩이 — 표지 사이만 · 걸음 머리의 스크립트 줄(색 부호)은 표지가 아니다 · CR 을 뗀다.
    d=$(mktemp)
    printf '%s\t%s\t%s\n' \
        linux summary "2026-11-22T01:02:03.1234567Z $(printf '\033[36;1m')echo '<<<summary linux'$(printf '\033[0m')" \
        linux summary '2026-11-22T01:02:03.2Z 앞 줄' \
        linux summary '2026-11-22T01:02:03.3Z <<<summary linux' \
        linux summary '2026-11-22T01:02:03.4Z package  통과' \
        linux summary '2026-11-22T01:02:03.5Z >>>summary linux' \
        windows summary "$(printf '2026-11-22T01:02:04.1Z <<<summary windows\r')" \
        windows summary "$(printf '2026-11-22T01:02:04.2Z demo  통과\r')" \
        windows summary "$(printf '2026-11-22T01:02:04.3Z >>>summary windows\r')" \
        windows summary '2026-11-22T01:02:04.4Z 뒤 줄' >"$d"
    t "요약 덩이" "$(summary_blocks <"$d" | tr '\n' '|')" "── linux|package  통과|── windows|demo  통과|"
    rm -f "$d"
    # status 의 생성물 줄 — views_check(cargo xtask views)를 그 셸 안에서만 덮는다. origin/main 이 아닌 사본은 부르지도 않는다.
    # 출시 목록의 이름은 새 꼴(2026-12-06 부터)과 옛 꼴이 섞인다 — 이 셸은 이름 칸을 읽지 않고 views 로 넘긴다.
    d=$(mktemp -d)
    printf '%s\t%s\t%s\n' rules-B 'Program 1.0.0 · Rules B' 2026-11-28T23:18:34Z v-A 'Program 1.0.0 · Rules A' 2026-11-28T21:00:15Z \
        rules-Z '프로그램 0.9.0 · 룰 Z' 2026-11-26T15:38:27Z rules-Y '프로그램 0.9.0 · 룰 Y' 2026-11-26T10:00:00Z \
        v-Q '프로그램 0.9.0 · 룰 X' 2026-11-25T00:00:00Z >"$d/rels.tsv"
    : >"$d/none.tsv"
    t "생성물 — origin/main 이 아닌 사본은 재지 않는다" "$( (views_check() { echo 불렀다; }; views_line aa bb "$d/rels.tsv" '') )" \
        "생성물: 이 작업 사본이 origin/main 이 아니라 재지 않았다 — main 에서 git pull --ff-only 뒤 다시(생성물 PR 은 bash ci/batch.sh views 가 origin/main 에서 짓는다)"
    t "생성물 — 고친 파일이 있는 사본은 재지 않는다" "$( (views_check() { echo 불렀다; }; views_line aa aa "$d/rels.tsv" ' M README.md') )" \
        "생성물: 재지 않았다 — 작업 트리에 커밋하지 않은 변경이 있다(git status)"
    t "생성물 — 최신" "$( (views_check() { echo 'views OK'; }; views_line aa aa "$d/rels.tsv") )" "생성물: 최신"
    t "생성물 — 낡음" "$( (views_check() { echo '실패: 생성물이 낡았다: README.md — bash ci/batch.sh views 가 갈아 끼운다' >&2; return 1; }
        views_line aa aa "$d/rels.tsv") )" "생성물: 낡음 — bash ci/batch.sh views 로 생성물 PR 을 짓는다"
    t "생성물 — 업데이트 내역이 낡았으면 가장 새 공개 뒤 지난 시간을 붙인다" "$( (views_check() {
        echo '실패: 생성물이 낡았다: README.md · docs/업데이트-내역.md — bash ci/batch.sh views 가 갈아 끼운다' >&2; return 1; }
        views_line aa aa "$d/rels.tsv" '' "$(date -u -d 2026-11-29T02:30:34Z +%s)") )" \
        "생성물: 낡음 — 업데이트 내역이 공개 목록과 다르다(가장 새 공개 rules-B 뒤 3시간 12분 · 공개 → 생성물 병합은 24시간 안) — bash ci/batch.sh views 로 생성물 PR 을 짓는다"
    t "생성물 — 그 밖의 실패는 xtask 의 '실패:' 줄을 까닭으로 적고 끝까지 간다" "$( (views_check() {
        printf "Running xtask\n실패: README.md: 없다\nerror: process didn't exit successfully\n" >&2; return 1; }
        views_line aa aa "$d/rels.tsv"; echo 다음) | tr '\n' '|')" "생성물: 재지 못했다 — README.md: 없다|다음|"
    t "생성물 — '실패:' 줄이 없으면(빌드 실패) 출력의 끝 줄" "$( (views_check() { printf 'Compiling xtask\nerror: could not compile\n\n' >&2; return 101; }
        views_line aa aa "$d/rels.tsv") )" "생성물: 재지 못했다 — error: could not compile"
    t "생성물 — 출시 목록이 비면 재지 못한다" "$( (views_check() { echo 불렀다; }; views_line aa aa "$d/none.tsv") )" \
        "생성물: 재지 못했다 — gh release list 가 공개본을 내지 않았다"
    # status 의 리눅스 rc 묶음 줄 — gh 대역: 실행 목록은 RUNS('<번호>\t<시작>\t<상태>\t<결론>' 줄 · 새것부터 · --branch main 일
    # 때만), rc 묶음 걸음의 결론은 RC('<번호>=<결론>' · 없으면 success), pick 걸음이 찍은 A · B 는 AB('<번호>=<A>,<B>' · 없으면
    # 기록에 그 줄이 없다), VIEWFAIL 의 번호는 gh run view 가 실패한다. 공개는 v-Q(11-25) → Y → Z(11-26) → v-A(11-28 21:00) →
    # B(Latest · 23:18) — v 는 엔진 출시. 실행 1(11-25 01:00 · A 와 B 가 같아 묶음을 건너뜀)이 목록의 끝, 실행 5 가 Y · Z 를 덮는다.
    local RUNS RC AB VIEWFAIL base='5\t2026-11-26T16:00:00Z\tcompleted\tsuccess\n1\t2026-11-25T01:00:00Z\tcompleted\tsuccess\n'
    pick() { tr ' ' '\n' <<<"$2" | sed -n "s/^$1=//p"; }
    deferred() {
        local out
        out=$( (gh() {
            case "$1 $2" in
            "run list") case " $* " in *" --branch main "*) printf '%b' "$RUNS" ;; *) return 1 ;; esac ;;
            "run view")
                case " $VIEWFAIL " in *" $3 "*) return 1 ;; esac
                if [ "$4" = --log ]; then
                    printf 'linux\tpick A and B\t2026-01-01T00:00:00.0Z \033[36;1mecho "A=$prev · B=$new · 24시간 전=$cut"\033[0m\n'
                    pick "$3" "$AB" | sed 's/^\(.*\),\(.*\)$/linux\tpick A and B\t2026-01-01T00:00:01.0Z A=\1 · B=\2 · 24시간 전=x/'
                else
                    local v
                    v=$(pick "$3" "$RC")
                    echo "${v:-success}"
                fi
                ;;
            esac
        }
            deferred_line "$1" "${2:-$d/rels.tsv}"))
        printf '%s\n' "${out//" · $DEFERRED_TAIL"/" · W"}"
    }
    local H="리눅스 rc 묶음(러너)" FIX="잡 요약의 다름 · 실패 칸을 판정한다(의도하지 않은 다름 · 실패면 모아 내기 멈춤 이슈 · 망 · TLS 준비 실패면 같은 A · B 로 다시)"
    RUNS="12\t2026-11-29T03:11:58Z\tcompleted\tsuccess\n11\t2026-11-28T23:23:43Z\tcompleted\tsuccess\n$base" RC='12=skipped 1=skipped'
    AB='12=rules-B,rules-B 11=v-A,rules-B 5=v-Q,rules-Z 1=v-Q,v-Q' VIEWFAIL=
    t "rc 묶음 — 묶음까지 돈 성공 실행의 A · B 가 Latest 를 덮으면 통과(묶음을 건너뛴 실행은 세지 않는다)" "$(deferred rules-B)" \
        "$H: 통과 — 실행 11(2026-11-29 08:23 KST · A=v-A · B=rules-B) · W"
    t "rc 묶음 — 이름이 빈 출시가 있어도 공개 시각 칸을 읽는다" \
        "$(awk -F'\t' -v OFS='\t' '{ $2 = ""; print }' "$d/rels.tsv" >"$d/noname.tsv"; deferred rules-B "$d/noname.tsv")" \
        "$H: 통과 — 실행 11(2026-11-29 08:23 KST · A=v-A · B=rules-B) · W"
    t "rc 묶음 — 공개 시각이 RFC3339 가 아니면 재지 못한다" \
        "$(sed '1s/2026-11-28T23:18:34Z/yesterday/' "$d/rels.tsv" >"$d/badtime.tsv"; deferred rules-B "$d/badtime.tsv")" \
        "$H: 재지 못했다 — 공개 시각을 읽지 못했다(rules-B) · W"
    RUNS="12\t2026-11-29T03:11:58Z\tcompleted\tsuccess\n10\t2026-11-28T22:00:00Z\tcompleted\tsuccess\n$base" AB="$AB 10=rules-Z,v-A"
    t "rc 묶음 — 공개 뒤 실행이 묶음을 건너뛰었을 뿐이면 남았다(A 는 엔진 출시 — 그 너머로 가지 않는다)" "$(deferred rules-B)" \
        "$H: 남았다(rules-B 부터) — gh workflow run deferred-linux.yml -f prev=v-A -f new=rules-B · W"
    RUNS="16\t2026-11-29T01:00:00Z\tcompleted\tsuccess\n17\t2026-11-29T00:30:00Z\tcompleted\tsuccess\n$base" AB="$AB 16=rules-Z,rules-B 17=rules-Y,rules-Z"
    t "rc 묶음 — 엔진 출시를 가로지른 실행 · 옛 B 로 가른 실행은 Latest 를 덮지 않는다" "$(deferred rules-B)" \
        "$H: 남았다(rules-B 부터) — gh workflow run deferred-linux.yml -f prev=v-A -f new=rules-B · W"
    { printf 'rules-C\tProgram 1.0.0 · Rules C\t2026-11-29T05:00:00Z\n'; cat "$d/rels.tsv"; } >"$d/rels-c.tsv"
    RUNS="21\t2026-11-29T06:00:00Z\tcompleted\tsuccess\n$base" AB="$AB 21=rules-B,rules-C"
    t "rc 묶음 — 실행의 A 가 검증되지 않은 공개보다 새면 그 공개가 남았다" "$(deferred rules-C "$d/rels-c.tsv")" \
        "$H: 남았다(rules-B 부터) — gh workflow run deferred-linux.yml -f prev=v-A -f new=rules-B · W"
    RUNS="22\t2026-11-29T06:30:00Z\tcompleted\tsuccess\n23\t2026-11-29T05:30:00Z\tcompleted\tfailure\n$base" RC="$RC 23=failure"
    AB="$AB 22=rules-B,rules-C 23=v-A,rules-C"
    t "rc 묶음 — 다름을 갈라 뒤 절반만 통과했으면 앞 절반이 남았다" "$(deferred rules-C "$d/rels-c.tsv")" \
        "$H: 남았다(rules-B 부터) — gh workflow run deferred-linux.yml -f prev=v-A -f new=rules-B · W"
    RUNS="13\t2026-11-29T03:11:58Z\tcompleted\tfailure\n11\t2026-11-28T23:23:43Z\tcompleted\tsuccess\n$base" RC="$RC 13=failure"
    AB="$AB 13=v-A,rules-B"
    t "rc 묶음 — 통과 뒤에 실패한 실행이 있으면 실패(판정이 남았다)" "$(deferred rules-B)" \
        "$H: 실패 — 실행 13(2026-11-29 12:11 KST · A=v-A · B=rules-B) · $FIX · W"
    RUNS="24\t2026-11-29T03:11:58Z\tcompleted\tfailure\n11\t2026-11-28T23:23:43Z\tcompleted\tsuccess\n$base" RC="$RC 24=failure"
    AB="$AB 24=rules-Z,rules-B"
    t "rc 묶음 — 엔진 출시를 가로지른 실행의 실패는 세지 않는다(일정 실행의 비운 A)" "$(deferred rules-B)" \
        "$H: 통과 — 실행 11(2026-11-29 08:23 KST · A=v-A · B=rules-B) · W"
    RUNS="25\t2026-11-29T03:30:00Z\tcompleted\tsuccess\n13\t2026-11-29T03:11:58Z\tcompleted\tfailure\n$base" AB="$AB 25=rules-Z,rules-B"
    t "rc 묶음 — 엔진 출시를 가로지른 성공은 그 앞의 실패를 덮지 않는다" "$(deferred rules-B)" \
        "$H: 실패 — 실행 13(2026-11-29 12:11 KST · A=v-A · B=rules-B) · $FIX · W"
    RUNS="14\t2026-11-29T03:20:00Z\tcompleted\tfailure\n$base" RC="$RC 14=failure" AB="$AB 14=v-A,rules-B"
    t "rc 묶음 — 공개 뒤 유일한 실행이 실패면 실패(다시 부르라고 하지 않는다)" "$(deferred rules-B)" \
        "$H: 실패 — 실행 14(2026-11-29 12:20 KST · A=v-A · B=rules-B) · $FIX · W"
    RUNS="15\t2026-11-28T23:18:34Z\tcompleted\tfailure\n$base" RC="$RC 15=failure" AB="$AB 15=v-A,rules-B"
    t "rc 묶음 — 공개와 같은 초에 선 실행은 그 공개 뒤의 실행이다" "$(deferred rules-B)" \
        "$H: 실패 — 실행 15(2026-11-29 08:18 KST · A=v-A · B=rules-B) · $FIX · W"
    RUNS="18\t2026-11-29T04:00:00Z\tqueued\t\n11\t2026-11-28T23:23:43Z\tcompleted\tsuccess\n$base"
    t "rc 묶음 — 도는 · 기다리는 실행이 있으면 다시 부르라고 하지 않는다" "$(deferred rules-B)" \
        "$H: 도는 중 — 실행 18(2026-11-29 13:00 KST) · 끝나면 다시 status(그 사이 또 부르면 기다리던 실행이 취소된다) · W"
    tail -n +2 "$d/rels.tsv" >"$d/rels-e.tsv"
    RUNS="$base"
    t "rc 묶음 — Latest 가 엔진 출시면 해당 없음" "$(deferred v-A "$d/rels-e.tsv")" \
        "$H: 해당 없음 — 엔진 출시 v-A 의 rc 묶음은 공개 전에 돈다 · W"
    RUNS='1\t2026-11-25T01:00:00Z\tcompleted\tsuccess\n'
    t "rc 묶음 — 엔진 출시 앞에 남은 룰 출시는 그 구간을 따로" "$(deferred v-A "$d/rels-e.tsv" | tr '\n' '|')" \
        "$H: 해당 없음 — 엔진 출시 v-A 의 rc 묶음은 공개 전에 돈다|$H: 남았다(rules-Y 부터) — gh workflow run deferred-linux.yml -f prev=v-Q -f new=rules-Z · W|"
    RUNS='11\t2026-11-28T23:23:43Z\tcompleted\tsuccess\n1\t2026-11-25T01:00:00Z\tcompleted\tsuccess\n'
    t "rc 묶음 — 엔진 출시 앞의 구간도 본다(Latest 는 통과해도)" "$(deferred rules-B | tr '\n' '|')" \
        "$H: 남았다(rules-Y 부터) — gh workflow run deferred-linux.yml -f prev=v-Q -f new=rules-Z · W|"
    RUNS='11\t2026-11-28T23:23:43Z\tcompleted\tsuccess\n6\t2026-11-26T12:00:00Z\tcompleted\tsuccess\n' RC="$RC 6=skipped"
    t "rc 묶음 — 목록의 가장 옛 실행보다 먼저 공개된 출시는 재지 않는다(러너 전 · 목록 밖)" "$(deferred rules-B)" \
        "$H: 남았다(rules-Z 부터) — gh workflow run deferred-linux.yml -f prev=rules-Y -f new=rules-Z · W"
    RUNS="11\t2026-11-28T23:23:43Z\tcompleted\tsuccess\n$base" VIEWFAIL=11
    t "rc 묶음 — gh run view 가 실패하면 재지 못했다" "$(deferred rules-B)" "$H: 재지 못했다 — gh run view 가 실패했다(실행 11) · W"
    VIEWFAIL= AB='5=v-Q,rules-Z 1=v-Q,v-Q'
    t "rc 묶음 — 기록에 A · B 줄이 없으면 재지 못했다" "$(deferred rules-B)" "$H: 재지 못했다 — 실행 11 의 기록에 A · B 줄이 없다 · W"
    RUNS=''
    t "rc 묶음 — main 의 실행이 하나도 없으면 재지 못했다" "$(deferred rules-B)" \
        "$H: 재지 못했다 — main 의 deferred-linux.yml 실행이 목록에 없다 · W"
    t "rc 묶음 — gh 가 실패해도 끝까지 간다" "$( (gh() { return 1; }; deferred_line rules-B "$d/rels.tsv"; echo 다음) | sed 's/ · 콘솔 재캡처.*$//' | tr '\n' '|')" \
        "$H: 재지 못했다 — gh run list 가 실패했다|다음|"
    t "rc 묶음 — 출시 목록이 비면 재지 못한다" "$(deferred x "$d/none.tsv")" \
        "$H: 재지 못했다 — gh release list 가 공개본을 내지 않았다 · W"
    t "rc 묶음 — 공개본 목록에 Latest 가 없으면 재지 못한다" "$(deferred rules-X)" \
        "$H: 재지 못했다 — 공개본 목록에 rules-X 가 없다 · W"
    # status 가 읽는 워크플로의 두 자리 — 걸음 이름과 pick 걸음이 찍는 줄의 꼴(바꾸면 이 줄이 늘 '남았다' · '재지 못했다' 가 된다).
    t "rc 묶음 — deferred-linux.yml 에 그 걸음 이름이 있다" "$(grep -c '^      - name: rc bundle$' .github/workflows/deferred-linux.yml)" 1
    t "rc 묶음 — deferred-linux.yml 의 pick 걸음이 그 꼴로 A · B 를 찍는다" \
        "$(grep -cF 'echo "A=$prev · B=$new · 24시간 전=$cut"' .github/workflows/deferred-linux.yml)" 1
    # status 의 정상 설치 줄 — gh 대역: 실행 목록은 CRUNS(위 RUNS 와 같은 꼴 · --branch main 일 때만), 'clean install' 걸음의
    # 결론은 CSTEP('<번호>=<결론>' · 없으면 그 걸음이 없다), 기록의 B 는 CB('<번호>=<태그>' · 없으면 그 줄이 없다 — 명령 메아리
    # 줄만 있다), CFAIL 의 번호는 gh run view 가 실패한다.
    local CRUNS CSTEP CB CFAIL='' C="정상 설치 표(러너)"
    cl() {
        (gh() {
            case "$1 $2" in
            "run list") case " $* " in *" --branch main "*) printf '%b' "$CRUNS" ;; *) return 1 ;; esac ;;
            "run view")
                case " $CFAIL " in *" $3 "*) return 1 ;; esac
                if [ "$4" = --log ]; then
                    printf 'linux\tclean install\t2026-01-01T00:00:00.0Z \033[36;1mecho "정상 설치 · B=$NEW · 종료 $rc"\033[0m\n'
                    pick "$3" "$CB" | sed 's/^\(.*\)$/linux\tclean install\t2026-01-01T00:00:01.0Z 정상 설치 · B=\1 · 종료 0/'
                else
                    pick "$3" "$CSTEP"
                fi
                ;;
            esac
        }
            clean_line "$1")
    }
    CRUNS='31\t2026-11-30T00:00:00Z\tin_progress\t\n30\t2026-11-29T22:00:00Z\tcompleted\tsuccess\n' CSTEP='30=success' CB='30=rules-B'
    t "정상 설치 — 도는 실행이 있으면 도는 중" "$(cl rules-B)" "$C: 도는 중 — 실행 31(2026-11-30 09:00 KST) · 끝나면 다시 status"
    CRUNS='30\t2026-11-29T22:00:00Z\tcompleted\tsuccess\n'
    t "정상 설치 — 걸음이 B=Latest 로 성공했으면 통과" "$(cl rules-B)" "$C: 통과 — 실행 30(2026-11-30 07:00 KST · B=rules-B)"
    t "정상 설치 — 마지막 걸음의 B 가 Latest 가 아니면 남았다" "$(cl rules-C)" \
        "$C: 남았다 — Latest rules-C 를 아직 재지 않았다(마지막 실행 30 · B=rules-B) — gh workflow run deferred-linux.yml"
    CSTEP='30=failure'
    t "정상 설치 — 걸음이 실패했으면 실패" "$(cl rules-B | sed 's/ · 기록의 .*//')" "$C: 실패 — 실행 30(2026-11-30 07:00 KST · B=rules-B)"
    CRUNS='33\t2026-11-30T03:00:00Z\tcompleted\tcancelled\n32\t2026-11-30T02:00:00Z\tcompleted\tsuccess\n30\t2026-11-29T22:00:00Z\tcompleted\tsuccess\n'
    CSTEP='32=skipped 30=success'
    t "정상 설치 — 취소된 실행 · 걸음을 건너뛴 실행은 넘어간다" "$(cl rules-B)" "$C: 통과 — 실행 30(2026-11-30 07:00 KST · B=rules-B)"
    CSTEP='33=failure 32=skipped 30=success' CB='33=rules-B 30=rules-B'
    t "정상 설치 — 그 걸음이 끝난 뒤 취소된 실행(잡 시한)도 그 걸음의 결론을 센다" "$(cl rules-B | sed 's/ · 기록의 .*//')" \
        "$C: 실패 — 실행 33(2026-11-30 12:00 KST · B=rules-B)"
    CSTEP='' CB='30=rules-B'
    t "정상 설치 — 그 걸음이 든 실행이 없으면 재지 못했다" "$(cl rules-B)" "$C: 재지 못했다 — 그 걸음이 든 main 실행이 아직 없다"
    CSTEP='30=success' CB=''
    t "정상 설치 — 기록에 B 줄이 없으면(명령 메아리 줄만) 재지 못했다" "$(cl rules-B)" \
        "$C: 재지 못했다 — 실행 30 의 기록에 '정상 설치 · B=' 줄이 없다"
    CB='30=rules-B' CFAIL=30
    t "정상 설치 — gh run view 가 실패하면 재지 못했다" "$(cl rules-B)" "$C: 재지 못했다 — gh run view 가 실패했다(실행 30)"
    t "정상 설치 — gh 가 실패해도 끝까지 간다" "$( (gh() { return 1; }; clean_line rules-B; echo 다음) | tr '\n' '|')" \
        "$C: 재지 못했다 — gh run list 가 실패했다|다음|"
    t "정상 설치 — deferred-linux.yml 에 그 걸음 이름이 있다" "$(grep -c '^      - name: clean install$' .github/workflows/deferred-linux.yml)" 1
    t "정상 설치 — 그 걸음이 그 꼴로 B 를 찍는다" \
        "$(grep -cF 'echo "정상 설치 · B=$NEW · 종료 $rc"' .github/workflows/deferred-linux.yml)" 1
    t "한국 시각" "$(kst 2026-11-28T22:37:00Z)" "2026-11-29 07:37 KST"
    rm -rf "$d"
    selftest_views
    echo "--- 통과 $pass · 실패 $bad"
    [ "$bad" = 0 ]
}

# 공개 뒤 생성물 걸음의 갈래(2026-12-02) — selftest 가 부른다(t · pass · bad 를 함께 쓴다). 맨 origin 과 그 사본(가지 work)에서
# cmd_views · approve_and_publish 를 gh · views_write · sleep 대역으로 돈다. 대역 gh 는 부른 명령을 calls 에 적는다. VW 는 생성기의
# 갈래(ok — 내역을 고치고 조각을 지운다 · same — 그대로 · bad — README 를 고치다 실패 · outside — 생성물 자리 밖도 고친다), CI 는
# 생성물 PR 의 검사(CHK 는 붙은 검사 수 — 비면 붙지 않음), CREATE · MERGE 는 PR 열기 · 병합, PUB 는 공개 실행의 결과, DRAFT 는 그
# 뒤 Release 가 초안인가, OPEN 은 열린 생성물 PR 줄이다. 대역 셸은 errexit 를 켠다 — 명령 치환 안의 하위 셸은 errexit 가 꺼진다.
selftest_views() {
    local v VW=ok CI=ok CHK=2 CREATE=ok MERGE=ok PUB=ok DRAFT=true OPEN='' SCR=off ADV=off out rc br sha
    # 화면 받기 실행 고르기 — 제목이 '화면 <태그>' 이고 띄우기 전 시각 뒤에 만든 첫 줄(새것부터).
    t "화면 — 그 태그로 띄운 뒤의 첫 실행을 고른다" "$( (screens_runs() {
        printf '3\t화면 rules-b\t2026-12-02T07:00:00Z\n2\t화면 rules-a\t2026-12-02T06:59:00Z\n1\t화면 rules-a\t2026-12-02T05:00:00Z\n'
    }; screens_pick rules-a 2026-12-02T06:58:00Z) )" 2
    t "화면 — 띄우기 전의 실행 · 다른 태그는 고르지 않는다" "$( (screens_runs() {
        printf '3\t화면 rules-b\t2026-12-02T07:00:00Z\n1\t화면 rules-a\t2026-12-02T05:00:00Z\n'
    }; screens_pick rules-a 2026-12-02T06:58:00Z || echo 없음) )" 없음
    v=$(mktemp -d)
    (
        git -c init.defaultBranch=main init -q --bare "$v/origin.git"
        git clone -q "$v/origin.git" "$v/w"
        cd "$v/w"
        mkdir -p ci docs/changes testbed/harness
        printf 'x\n' >ci/tool.sh
        printf '표\n' >README.md
        printf '내역\n' >docs/history.md
        printf '조각\n' >docs/changes/r-0.1.0.md
        printf '하네스\n' >testbed/harness/README.md
        git add -A && git -c user.email=t@t -c user.name=t commit -qm one && git push -q origin HEAD:main
        git switch -q -c work
    ) >/dev/null 2>&1
    mkdir -p "$v/assets"
    printf a >"$v/assets/remedy-linux-x64.tar.gz"
    printf b >"$v/assets/remedy-windows-x64.zip"
    printf c >"$v/assets/SHA256SUMS"
    # 실행 상태를 묻는 대역(gh api …/runs/<id>)의 답 — 한 줄씩 차례로 내고 마지막 줄은 되풀이한다. ERR 은 묻지 못함(종료 1).
    printf 'completed failure\n' >"$v/api"
    vw() {
        (
            set -e
            cd "$v/w"
            export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t
            # ADV=on 이면 잔 만큼 SECONDS 를 늘린다(감시의 시한 갈래). timeout 은 시한 없이 그대로 부른다(대역 gh 는 함수다).
            sleep() {
                [ "$ADV" != on ] || SECONDS=$((SECONDS + $1))
                return 0
            }
            timeout() {
                shift
                "$@"
            }
            gh() {
                local r
                echo "gh $*" >>"$v/calls"
                case "$1 $2" in
                "run list") case " $* " in *" --event "*) echo 77 ;; esac ;;
                "run watch") [ "$PUB" = ok ] ;;
                "api "*)
                    r=$(head -1 "$v/api")
                    [ "$(wc -l <"$v/api")" -le 1 ] || sed -i 1d "$v/api"
                    [ "$r" != ERR ] || return 1
                    echo "$r"
                    ;;
                "run view") echo success ;;
                "release view") echo "$DRAFT" ;;
                "release list") printf 'rules-B\tProgram 1.0.0 · Rules B\t2026-12-02T01:00:00Z\n' ;;
                "pr list") printf '%b' "$OPEN" ;;
                "pr create") [ "$CREATE" = ok ] && echo https://example.invalid/pull/9 ;;
                "pr checks") case " $* " in *" --json "*) [ -n "$CHK" ] && echo "$CHK" ;; *) [ "$CI" = ok ] ;; esac ;;
                "pr merge") [ "$MERGE" = ok ] ;;
                esac
            }
            # 화면 걸음 — 끄면(off) 띄우지 못한 것이고, 켜면 실행 55 를 띄우고 ok 면 그림 하나를 그린다(bad 는 받지 못함).
            screens_start() { [ "$SCR" != off ] && echo 55; }
            screens_finish() { [ "$SCR" = ok ] && mkdir -p docs/images/screens/ko && echo svg >docs/images/screens/ko/menu.svg; }
            views_write() {
                case "$VW" in
                same) ;;
                bad) echo 반쯤 >>README.md && return 1 ;;
                outside) echo 'rules-B 칸' >>docs/history.md && echo 밖 >>ci/tool.sh ;;
                *) echo 'rules-B 칸' >>docs/history.md && rm docs/changes/r-0.1.0.md ;;
                esac
            }
            "$@"
        )
    }
    # 결과를 묻는 자리(`out=$(…) || rc=$?`)에 두지 않는다 — 그러면 bash 가 그 안의 errexit 를 꺼 실제 부르는 자리와 달라진다.
    vrun() {
        : >"$v/calls"
        set +e
        out=$(vw "$@" 2>&1)
        rc=$?
        set -e
    }
    # 부른 gh 의 차례 — '<명령> <갈래>' 를 | 로 잇는다(pr checks 의 --watch 는 (watch) · pr close 는 번호를 붙인다).
    vcalls() { awk '{ w = $2 " " $3; if ($0 ~ / --watch /) w = w "(watch)"; if ($3 == "close") w = w " " $4; printf "%s|", w }' "$v/calls"; }
    # 사본의 자리 — 지금 가지 | 이 사본의 views/ 가지 | 커밋하지 않은 변경(늘 'work||' 여야 한다 — 처음 자리로 돌아왔다).
    vstate() { (cd "$v/w" && printf '%s|%s|%s' "$(git symbolic-ref --short HEAD)" \
        "$(git for-each-ref --format='%(refname:short)' refs/heads/views | tr '\n' ' ')" "$(git status --porcelain | tr '\n' ' ')"); }

    OPEN='7\tviews/20261201-1701\n'
    (cd "$v/w" && git push -q origin work:refs/heads/views/20261201-1701) >/dev/null 2>&1
    vrun cmd_views rules-B
    t "생성물 — 성공: 종료 0 · 병합" "$rc|$(grep -c '생성물 PR 을 병합했다 — https://example.invalid/pull/9' <<<"$out")" "0|1"
    t "생성물 — 성공: 짓기 → PR → 더 옛 생성물 PR 닫기 → CI → 병합의 차례" "$(vcalls)" \
        "release list|pr create|pr list|pr close 7|pr checks|pr checks(watch)|pr merge|"
    t "생성물 — 성공: 닫은 생성물 PR 의 가지를 origin 에서 지운다" \
        "$(grep -c '더 옛 생성물 PR #7(views/20261201-1701)을 닫고 그 가지를 지웠다' <<<"$out")|$(git -C "$v/origin.git" rev-parse -q --verify refs/heads/views/20261201-1701 || echo 없음)" \
        "1|없음"
    t "생성물 — 열린 생성물 PR 은 이 저장소의 가지만 고른다(포크 PR 을 닫지 않는다)" \
        "$(grep -c '^gh pr list .*select(.isCrossRepository | not)' "$v/calls")" 1
    t "생성물 — 짓기 전에 강제 종료 뒤 되돌리는 명령(처음 가지 · 지은 가지)을 찍는다" \
        "$(grep -c '생성물 가지 views/[0-9-]* 에서 짓는다 — .*git switch --discard-changes work · git branch -D views/[0-9-]* 뒤 bash ci/batch.sh views' <<<"$out")" 1
    br=$(sed -n 's/^gh pr merge \([^ ]*\) .*/\1/p' "$v/calls")
    sha=$(sed -n 's/^gh pr merge .*--match-head-commit \([0-9a-f]*\).*/\1/p' "$v/calls")
    t "생성물 — 성공: 민 가지의 머리로 고정해 병합한다" "$(git -C "$v/origin.git" rev-parse "refs/heads/$br" 2>/dev/null)" "$sha"
    t "생성물 — 성공: 민 커밋이 생성기의 출력(고친 내역 · 지운 조각)이다" \
        "$(git -C "$v/origin.git" show "$br:docs/history.md" | tail -1)|$(git -C "$v/origin.git" cat-file -e "$br:docs/changes/r-0.1.0.md" 2>/dev/null && echo 있음 || echo 없음)" \
        "rules-B 칸|없음"
    t "생성물 — 성공: PR 제목에 공개한 태그" "$(grep -cF '· rules-B 공개 뒤 --body' "$v/calls")" 1
    t "생성물 — 성공: 처음 가지로 돌아오고 지은 가지를 지운다" "$(vstate)" "work||"
    OPEN='' SCR=ok
    vrun cmd_views rules-B
    br=$(sed -n 's/^gh pr merge \([^ ]*\) .*/\1/p' "$v/calls")
    t "생성물 — 화면: 띄운 실행의 그림을 같은 PR 에 싣는다" \
        "$rc|$(grep -c '화면 — 실행 55 의 화면을 그렸다' <<<"$out")|$(git -C "$v/origin.git" show "${br:-없음}:docs/images/screens/ko/menu.svg" 2>/dev/null)" "0|1|svg"
    SCR=bad
    vrun cmd_views rules-B
    t "생성물 — 화면을 받지 못해도 표 · 내역의 PR 은 병합한다" \
        "$rc|$(grep -c '실행 55 의 화면을 싣지 못했다' <<<"$out")|$(grep -c '^gh pr merge' "$v/calls")|$(vstate)" "0|1|1|work||"
    SCR=off CI=fail
    vrun cmd_views rules-B
    t "생성물 — CI 실패: 종료 1 · PR 주소를 남기고 병합하지 않는다" \
        "$rc|$(grep -c '생성물 PR 의 CI 가 실패했거나 붙지 않았다 — https://example.invalid/pull/9' <<<"$out")|$(grep -c '^gh pr merge' "$v/calls")" "1|1|0"
    t "생성물 — CI 실패: 처음 가지로 돌아온다" "$(vstate)" "work||"
    CI=ok VW=same
    vrun cmd_views rules-B
    t "생성물 — 바뀐 것 없음: PR 없이 종료 0(빈 커밋을 짓지 않는다)" "$rc|$(grep -c '생성물이 이미 같다 — PR 없음' <<<"$out")|$(vcalls)" \
        "0|1|release list|"
    t "생성물 — 바뀐 것 없음: 처음 가지로 돌아온다" "$(vstate)" "work||"
    VW=bad
    vrun cmd_views rules-B
    t "생성물 — 생성기 실패: 종료 1 · PR 없음 · 반쯤 쓴 파일을 버린다" "$rc|$(grep -c '^gh pr create' "$v/calls")|$(vstate)" "1|0|work||"
    VW=outside
    vrun cmd_views rules-B
    t "생성물 — 생성물 자리 밖이 바뀌면 커밋 · PR 없이 종료 1 · 그 변경을 버린다" \
        "$rc|$(grep -c '생성물 자리 밖이 바뀌었다 — .*M ci/tool.sh' <<<"$out")|$(vcalls)|$(vstate)" "1|1|release list||work||"
    VW=ok CREATE=fail
    vrun cmd_views rules-B
    br=$(sed -n 's/.*생성물 PR 을 열지 못했다(가지 \(views\/[0-9-]*\) 는 origin 에서 지웠다.*/\1/p' <<<"$out")
    t "생성물 — PR 을 열지 못하면 종료 1 · 민 가지를 origin 에서 지운다" \
        "$rc|${br:+가지}|$(git -C "$v/origin.git" rev-parse -q --verify "refs/heads/${br:-없는}" || echo 없음)|$(vcalls)|$(vstate)" \
        "1|가지|없음|release list|pr create||work||"
    CREATE=ok CHK='' CI=fail
    vrun cmd_views rules-B
    t "생성물 — 검사가 끝내 붙지 않으면 18번 묻고 종료 1 · 병합하지 않는다" \
        "$rc|$(grep -c '^gh pr checks .*--json' "$v/calls")|$(grep -c '^gh pr merge' "$v/calls")|$(grep -c '생성물 PR 의 CI 가 실패했거나 붙지 않았다' <<<"$out")|$(vstate)" \
        "1|18|0|1|work||"
    CHK=2 CI=ok MERGE=fail
    vrun cmd_views rules-B
    t "생성물 — 병합이 실패하면 종료 1 · PR 주소를 남기고 처음 가지로" \
        "$rc|$(grep -c '생성물 PR 을 병합하지 못했다 — https://example.invalid/pull/9' <<<"$out")|$(vstate)" "1|1|work||"
    MERGE=ok
    sha=$(git -C "$v/w" rev-parse work)
    git -C "$v/w" switch -q --detach work
    vrun cmd_views rules-B
    t "생성물 — 떨어진 머리에서 부르면 같은 커밋의 떨어진 머리로 돌아온다 · 되돌리는 명령도 --detach" \
        "$rc|$(git -C "$v/w" symbolic-ref -q HEAD || echo 떨어짐)|$(git -C "$v/w" rev-parse HEAD)|$(git -C "$v/w" for-each-ref refs/heads/views | wc -l | tr -d ' ')|$(grep -c "git switch --discard-changes --detach $sha · git branch -D" <<<"$out")" \
        "0|떨어짐|$sha|0|1"
    git -C "$v/w" switch -q work
    # 강제 종료(덫이 돌지 않음)로 views/ 가지에 남은 사본 — 그 자리에서 부르면 아무것도 하지 않고 되돌리는 명령으로 멈춘다.
    git -C "$v/w" switch -q -c views/20261202-0000
    vrun cmd_views rules-B
    t "생성물 — 남은 views/ 가지에서 부르면 gh · 짓기 없이 종료 1 · 되돌리는 명령" \
        "$rc|$(grep -c '지금 가지 views/20261202-0000 는 끊긴 생성물 걸음이 남긴 가지다 — .*git branch -D views/20261202-0000 뒤 다시 부른다' <<<"$out")|$(vcalls)" "1|1|"
    git -C "$v/w" switch -q work
    git -C "$v/w" branch -q -D views/20261202-0000
    # 공개 뒤 걸음 — approve_and_publish 의 끝. 생성물 걸음이 실패해도 종료는 공개의 결과(0)이고, 공개가 실패하거나 시험판이면
    # 생성물 걸음으로 가지 않는다.
    VW=ok
    vrun approve_and_publish rules-B "$v/assets" false runner approved
    t "공개 뒤 — 공개 → 생성물 PR 병합의 차례 · 종료 0" "$rc|$(vcalls)" \
        "0|run list|workflow run|run list|run watch|run view|release list|pr create|pr list|pr checks|pr checks(watch)|pr merge|"
    CI=fail
    vrun approve_and_publish rules-B "$v/assets" false runner approved
    t "공개 뒤 — 생성물 PR 의 CI 가 실패해도 종료는 공개의 결과(0) · 다시 부를 명령을 남긴다" \
        "$rc|$(grep -c '생성물 PR 을 끝내지 못했다(종료 1 — 까닭은 위 줄) — rules-B 의 공개는 끝났다.*bash ci/batch.sh views 를 다시 부른다' <<<"$out")|$(vstate)" \
        "0|1|work||"
    # 민 가지를 origin 이 거부하면(git push 실패) 그 자리에서 멈추고 PR 을 열지 않는다 — 종료는 공개의 결과다.
    CI=ok
    printf '#!/bin/sh\nexit 1\n' >"$v/origin.git/hooks/pre-receive"
    chmod +x "$v/origin.git/hooks/pre-receive"
    vrun approve_and_publish rules-B "$v/assets" false runner approved
    t "공개 뒤 — git push 가 실패하면 PR 을 열지 않고 멈춘다 · 종료는 공개의 결과(0)" \
        "$rc|$(grep -c '^gh pr create' "$v/calls")|$(grep -c '생성물 PR 을 끝내지 못했다' <<<"$out")|$(vstate)" "0|0|1|work||"
    # 결과를 묻는 자리에서 불러도(bash 가 그 안의 errexit 를 끈다) 같은 자리에서 멈춘다 — cmd_views 는 errexit 에 기대지 않는다.
    : >"$v/calls"
    rc=0
    out=$(vw cmd_views rules-B 2>&1) || rc=$?
    t "생성물 — 결과를 묻는 자리(errexit 꺼짐)에서도 git push 실패에서 멈춘다" \
        "$rc|$(grep -c '^gh pr create' "$v/calls")|$(grep -c '생성물 가지 views/.* 를 밀지 못했다(PR 은 열지 않았다)' <<<"$out")|$(vstate)" "1|0|1|work||"
    rm -f "$v/origin.git/hooks/pre-receive"
    PUB=fail
    vrun approve_and_publish rules-B "$v/assets" false runner approved
    t "공개 뒤 — 공개가 실패하면 종료 1 · 생성물 걸음으로 가지 않는다" "$rc|$(vcalls)|$(grep -c '이미 초안이 아니다' <<<"$out")" \
        "1|run list|workflow run|run list|run watch|api repos/{owner}/{repo}/actions/runs/77|release view||0"
    # 공개 걸음 뒤(익명 확인 · 노출)에서 실패하면 Release 는 이미 초안이 아니다 — 종료는 그대로 1 이고 할 일을 한 줄 남긴다.
    DRAFT=false
    vrun approve_and_publish rules-B "$v/assets" false runner approved
    t "공개 뒤 — 공개 실행이 공개 걸음 뒤에서 실패하면 종료 1 · 초안이 아님과 할 일(⑤ · views)을 남긴다" \
        "$rc|$(grep -c 'rules-B 는 이미 초안이 아니다 — 공개 걸음 뒤에서 실패했다.*출시 전 필수 점검 ⑤.*bash ci/batch.sh views' <<<"$out")|$(grep -c '^gh pr create' "$v/calls")" \
        "1|1|0"
    PUB=ok DRAFT=true
    vrun approve_and_publish rules-B "$v/assets" true runner approved
    t "공개 뒤 — 시험판(공개하지 않음)은 생성물 걸음으로 가지 않는다" "$rc|$(vcalls)" "0|run list|workflow run|run list|run watch|run view|"
    # 감시가 끊긴 실행(2026-12-04 — gh run watch 가 API 502 에 1)을 실패로 읽지 않는다 — 상태를 다시 묻고 끝까지 본다.
    PUB=fail
    printf 'in_progress -\ncompleted success\n' >"$v/api"
    vrun approve_and_publish rules-B "$v/assets" false runner approved
    t "감시 — API 오류로 끊겨도 실행이 성공으로 끝나면 공개 뒤 걸음까지 간다 · 종료 0" \
        "$rc|$(grep -c '^gh api repos/{owner}/{repo}/actions/runs/77 ' "$v/calls")|$(grep -c '^gh run watch' "$v/calls")|$(grep -c '^gh pr merge' "$v/calls")|$(grep -c '감시가 끊겼다(GitHub API 오류일 수 있다) — 실행은 in_progress · 다시 지켜본다' <<<"$out")" \
        "0|2|2|1|1"
    printf 'completed failure\n' >"$v/api"
    vrun watch_run 77 15
    t "감시 — 실행이 실패로 끝났으면 1(상태를 한 번 묻는다)" "$rc|$(vcalls)" "1|run watch|api repos/{owner}/{repo}/actions/runs/77|"
    printf 'ERR\n' >"$v/api"
    vrun watch_run 77 15
    t "감시 — 상태를 잇따라 20번 묻지 못하면 2 · 실패라고 하지 않는다" \
        "$rc|$(grep -c '^gh api ' "$v/calls")|$(grep -c '20번 묻지 못했다 — 실행이 실패했다는 뜻은 아니다' <<<"$out")" "2|20|1"
    printf 'in_progress -\n' >"$v/api"
    ADV=on
    vrun watch_run 77 30 60
    t "감시 — 시한(60초)을 넘기면 2" "$rc|$(grep -c '^gh run watch' "$v/calls")|$(grep -c '60초 안에 끝까지 보지 못했다' <<<"$out")" "2|2|1"
    ADV=off
    printf 'ERR\n' >"$v/api"
    vrun wait_release_run rules-B
    t "배포 감시 — 끝을 확인하지 못하면 초안을 치우라고 하지 않고 publish 로 잇게 한다" \
        "$rc|$(grep -c '배포 실행 77 의 끝을 확인하지 못했다 — 초안을 치우지 않는다.*bash ci/batch.sh publish rules-B' <<<"$out")|$(grep -c 'clean rules-B' <<<"$out")" \
        "1|1|0"
    printf 'completed failure\n' >"$v/api"
    vrun wait_release_run rules-B
    t "배포 감시 — 실행이 실패로 끝났으면 지금처럼 clean 으로 치우라고 한다" \
        "$rc|$(grep -c '배포 실행 77 가 실패했다 — .*clean rules-B 로 초안을 치우고 다시' <<<"$out")" "1|1"
    PUB=ok
    # 이미 있는 가지 · 열린 생성물 PR — 같은 이름이 이 사본이나 origin 에 있으면 꼬리를 붙이고, 방금 연 PR 의 가지는 닫지 않는다.
    OPEN='8\tviews/x\n7\tviews/old\n6\tviews/gone\n'
    (cd "$v/w" && git push -q origin work:refs/heads/views/x work:refs/heads/views/old) >/dev/null 2>&1
    vrun views_close_older views/x https://example.invalid/pull/9
    t "열린 생성물 PR — 더 옛 것만 닫는다(방금 연 PR 의 가지는 두고)" "$(vcalls)" "pr list|pr close 7|pr close 6|"
    t "열린 생성물 PR — 닫은 것의 가지만 origin 에서 지운다 · 없는 가지는 알리고 이어 간다" \
        "$(git -C "$v/origin.git" for-each-ref --format='%(refname:short)' refs/heads/views/x refs/heads/views/old refs/heads/views/gone | tr '\n' ' ')|$(grep -c '#6(views/gone)을 닫았다 — .*가지는 지우지 못했다 — git push origin --delete views/gone' <<<"$out")" \
        "views/x |1"
    (cd "$v/w" && git branch -q views/20261202-1530 && git push -q origin work:refs/heads/views/20261202-1530-2) >/dev/null 2>&1
    t "생성물 가지 — 이 사본 · origin 에 있는 이름은 꼬리를 붙여 건너뛴다" "$(cd "$v/w" && views_branch 20261202-1530)" views/20261202-1530-3
    t "생성물 가지 — 없는 이름은 그대로" "$(cd "$v/w" && views_branch 20261202-1531)" views/20261202-1531
    rm -rf "$v"
}

# ── GitHub · 저장소 ───────────────────────────────────────────────────────────────────────────────

repo() { gh repo view --json nameWithOwner --jq .nameWithOwner; }

# 지금 Latest — LATEST · LATEST_ENGINE · LATEST_RULES
load_latest() {
    local got
    got=$(gh release view --json tagName,name --jq '.tagName + "\t" + .name') || die "지금 Latest 를 읽지 못했다(gh 로그인을 볼 것)"
    LATEST=${got%%$'\t'*}
    local name=${got#*$'\t'}
    LATEST_ENGINE=$(title_part 1 '.*' <<<"$name")
    LATEST_RULES=$(title_part 2 '.*' <<<"$name")
    [ -n "$LATEST_ENGINE" ] && [ -n "$LATEST_RULES" ] ||
        die "Latest $LATEST 의 이름 '$name' 이 'Program <엔진> · Rules <룰>'(옛 꼴 '프로그램 <엔진> · 룰 <룰>') 꼴이 아니다"
}

# 도구가 최신인가(기준 5(나)) — 이 사본의 도구가 origin/main 과 같아야 한다. 낡은 하네스 · 스크립트로 재고 내지 않는다.
fresh_tools() {
    git fetch -q --tags origin main || die "git fetch 가 안 된다"
    if ! git diff --quiet origin/main -- ci testbed/harness .github xtask; then
        die "이 사본의 도구(ci · testbed/harness · .github · xtask)가 origin/main 과 다르다 — git switch main && git pull --ff-only 뒤 다시"
    fi
}

hold_issue() {
    gh issue list --state open --search '"모아 내기 멈춤" in:title' --json number,title --jq '.[] | "#\(.number) \(.title)"'
}

# 열린 '모아 내기 멈춤' 이슈가 있으면 묶음을 시작하지 않는다 — 공개 확인 j 가 공개 앞에서 다시 본다(selftest 가 gh 를 덮어 시험한다).
stop_if_held() {
    local hold
    hold=$(hold_issue)
    [ -z "$hold" ] || die "모아 내기가 멈춰 있다: $hold — 까닭을 적고 닫은 뒤 다시(AGENTS.md · 60분 상한)"
}

drafts() { gh release list --limit 30 --json tagName,isDraft --jq '.[] | select(.isDraft) | .tagName'; }

# 공개한 정식 출시 전부 — 새것부터 '<태그>\t<이름>\t<공개 시각>'(views 의 --releases 꼴 · status 의 두 줄도 이것을 읽는다).
releases_tsv() {
    gh release list --limit 2000 --json tagName,name,publishedAt,isDraft,isPrerelease \
        --jq '[.[] | select(.isDraft | not) | select(.isPrerelease | not)] | sort_by(.publishedAt) | reverse | .[] | [.tagName, .name, .publishedAt] | @tsv'
}

# 생성물이 그 출시 목록으로 지은 것과 같은가 — cargo xtask views 의 종료 코드와 출력 그대로(selftest 가 덮는다).
views_check() { cargo xtask views --check --releases "$1"; }

# status 의 생성물 줄 — 이 사본이 고친 파일 없는 origin/main 일 때만 잰다(생성물 PR 은 origin/main 에서 짓는다 · 다른 가지나
# 고친 파일로 재면 그 차이를 낡음으로 읽는다 · 넷째 인자는 `git status --porcelain`). 낡음은 views 의 '생성물이 낡았다' 로 가리고,
# 그 밖의 실패는 xtask 의 '실패:' 줄(없으면 — 빌드 실패 — 출력의 끝 줄)을 까닭으로 적는다. cargo 가 끝에 붙이는 'process didn't
# exit successfully' 는 까닭이 아니다. 어느 쪽이든 status 는 끝까지 간다. 낡은 것에 업데이트 내역이 들면 공개가 아직 생성물에
# 들지 않은 것이라 가장 새 공개 뒤 지난 시간을 붙인다(공개 → 생성물 병합 24시간 안 · 다섯째 인자는 지금 시각의 초 — selftest 용).
views_line() {
    local head=$1 main=$2 rels=$3 dirty=${4:-} now=${5:-$(date -u +%s)} out why tag name at s late=""
    if [ "$head" != "$main" ]; then
        echo "생성물: 이 작업 사본이 origin/main 이 아니라 재지 않았다 — main 에서 git pull --ff-only 뒤 다시(생성물 PR 은 bash ci/batch.sh views 가 origin/main 에서 짓는다)"
    elif [ -n "$dirty" ]; then
        echo "생성물: 재지 않았다 — 작업 트리에 커밋하지 않은 변경이 있다(git status)"
    elif [ ! -s "$rels" ]; then
        echo "생성물: 재지 못했다 — gh release list 가 공개본을 내지 않았다"
    elif out=$(views_check "$rels" 2>&1); then
        echo "생성물: 최신"
    elif grep -q '생성물이 낡았다' <<<"$out"; then
        if grep -q '생성물이 낡았다:.*docs/업데이트-내역\.md' <<<"$out"; then
            IFS=$'\t' read -r tag name at <"$rels" || true
            if [ -n "$at" ] && s=$(date -u -d "$at" +%s 2>/dev/null); then
                late=" — 업데이트 내역이 공개 목록과 다르다(가장 새 공개 $tag 뒤 $(((now - s) / 3600))시간 $(((now - s) % 3600 / 60))분 · 공개 → 생성물 병합은 24시간 안)"
            fi
        fi
        echo "생성물: 낡음$late — bash ci/batch.sh views 로 생성물 PR 을 짓는다"
    else
        why=$(sed -n 's/^실패: //p' <<<"$out" | head -1)
        [ -n "$why" ] || why=$(sed '/^[[:space:]]*$/d' <<<"$out" | tail -1)
        echo "생성물: 재지 못했다 — $why"
    fi
}

# RFC3339 UTC 시각을 한국 시각으로 — Git Bash 의 TZ 는 UTC 시각에 이름만 붙이므로 초에 9시간을 더한다.
kst() { local s; s=$(date -u -d "$1" +%s 2>/dev/null) && date -u -d "@$((s + 32400))" '+%Y-%m-%d %H:%M KST' || echo "$1"; }

# RFC3339 UTC 시각(소수 초는 버린다)을 견줄 수 YYYYMMDDHHMMSS 로 — 이름 $1 에 넣는다. 꼴이 아니면 실패.
to_num() {
    [[ $2 =~ ^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?Z$ ]] || return 1
    printf -v "$1" '%s' "${BASH_REMATCH[1]}${BASH_REMATCH[2]}${BASH_REMATCH[3]}${BASH_REMATCH[4]}${BASH_REMATCH[5]}${BASH_REMATCH[6]}"
}

# ── status 의 리눅스 rc 묶음 줄(deferred_line) ────────────────────────────────────────────────────────
# 러너의 deferred-linux.yml 실행이 견준 범위로 잰다 — 실행 하나는 공개 차례로 (A, B] 를 덮는다. A · B 는 pick 걸음이 기록에 찍은
# 'A=<태그> · B=<태그> · 24시간 전=…' 줄에서, 돌았는가는 'rc bundle' 걸음의 결론에서 읽는다(A 와 B 가 같으면 그 걸음을 건너뛰고도
# 실행은 성공이다). 검증할 것은 룰만 바뀐 출시(rules-*)뿐이다 — 엔진 출시(v*)는 공개 전에 rc 묶음을 돌았고, 범위 안에 엔진 출시가
# 든 실행은 덮은 것으로 세지 않는다(docs/긴급-대응.md *미룬 검증이 겹치면*). 판정을 마친 다름은 이 줄이 알지 못한다 — 실패는
# Latest 공개 뒤의 실행만 보이고, 덮이지 않은 공개는 남았다로 보인다.
DEFERRED_HEAD="리눅스 rc 묶음(러너)"
DEFERRED_TAIL="콘솔 재캡처(두 OS)와 Windows rc 묶음은 이 줄이 재지 못한다 — 기준선 후속 PR 이 그 기록이다(docs/긴급-대응.md *하루 한 번의 차례*)"

# 공개본 목록(새것부터 · Latest 부터)을 tags · ats · atn · eng · pos 에 — 이름 칸이 비어도 공개 시각 칸을 읽는다.
deferred_rels() {
    local latest=$1 rels=$2 tag at n
    [ -s "$rels" ] || { err="gh release list 가 공개본을 내지 않았다"; return 1; }
    while IFS=$'\t' read -r tag at; do
        [ ${#tags[@]} -gt 0 ] || [ "$tag" = "$latest" ] || continue
        to_num n "$at" || { err="공개 시각을 읽지 못했다($tag)"; return 1; }
        pos[$tag]=${#tags[@]}
        tags+=("$tag") ats+=("$at") atn+=("$n")
        case $tag in v*) eng+=(1) ;; *) eng+=(0) ;; esac
    done < <(awk -F'\t' '{ print $1 "\t" $3 }' "$rels")
    [ ${#tags[@]} -gt 0 ] || { err="공개본 목록에 $latest 가 없다"; return 1; }
}

# main 의 실행 목록(새것부터 · 최근 100)을 r_* 에 — 목록의 가장 옛 실행보다 먼저 공개된 출시(러너 전 · 목록 밖)는 재지 않는다.
deferred_runs() {
    local runs id at st co n
    runs=$(gh run list --workflow deferred-linux.yml --branch main --limit 100 --json databaseId,createdAt,status,conclusion \
        --jq '.[] | [.databaseId, .createdAt, .status, .conclusion] | @tsv' </dev/null) || { err="gh run list 가 실패했다"; return 1; }
    while IFS=$'\t' read -r id at st co; do
        [ -n "$id" ] || continue
        to_num n "$at" || { err="실행 $id 의 시작 시각을 읽지 못했다"; return 1; }
        r_id+=("$id") r_at+=("$at") r_atn+=("$n") r_st+=("$st") r_co+=("$co")
    done <<<"$runs"
    [ ${#r_id[@]} -gt 0 ] || { err="main 의 deferred-linux.yml 실행이 목록에 없다"; return 1; }
    horizon=${r_atn[${#r_id[@]} - 1]}
}

# 시각 $1(수) 뒤(같은 초 포함)에 선 실행의 rc 묶음 결론 · A · B 를 읽어 둔다(앞에서 읽은 것은 다시 읽지 않는다).
deferred_fetch() {
    local id rc log re='[[:space:]]A=([^ $]+) · B=([^ $]+) · 24시간 전='
    while [ "$nf" -lt "${#r_id[@]}" ] && [ "${r_atn[nf]}" -ge "$1" ]; do
        id=${r_id[nf]} rc=""
        if [ "${r_co[nf]}" = success ] || [ "${r_co[nf]}" = failure ]; then
            rc=$(gh run view "$id" --json jobs --jq '.jobs[].steps[] | select(.name == "rc bundle") | .conclusion' </dev/null) ||
                { err="gh run view 가 실패했다(실행 $id)"; return 1; }
        fi
        r_rc[nf]=$rc r_a[nf]="" r_b[nf]=""
        if [ "$rc" = success ] || [ "$rc" = failure ]; then
            log=$(gh run view "$id" --log </dev/null) || { err="gh run view 가 실패했다(실행 $id)"; return 1; }
            [[ $log =~ $re ]] || { err="실행 $id 의 기록에 A · B 줄이 없다"; return 1; }
            r_a[nf]=${BASH_REMATCH[1]} r_b[nf]=${BASH_REMATCH[2]}
        fi
        nf=$((nf + 1))
    done
}

# 실행 j 의 범위 — lo = B 의 자리 · hi = A 의 자리(목록 밖의 A 는 끝 너머). 공개 c 를 덮으면 lo <= c < hi. B 가 목록에 없으면 실패.
deferred_span() {
    [ -n "${pos[${r_b[$1]}]+x}" ] || return 1
    lo=${pos[${r_b[$1]}]} hi=${pos[${r_a[$1]}]-${#tags[@]}}
}

# 실행 j 의 범위(lo · hi 를 둔다)에 엔진 출시가 없는가 — 엔진 출시를 가로지른 실행은 덮은 것으로도 · 실패로도 세지 않는다(그
# 다름 · 실패는 엔진에서 올 수 있고, 엔진 출시는 공개 전에 rc 묶음을 돌았다). B 가 목록에 없어도 실패.
deferred_clean() {
    local k
    deferred_span "$1" || return 1
    for ((k = lo; k < hi && k < ${#tags[@]}; k++)); do [ "${eng[k]}" = 0 ] || return 1; done
}

# 공개 c 를 덮는 가장 새 성공 실행의 자리.
deferred_cover() {
    local c=$1 j lo hi
    for ((j = 0; j < nf; j++)); do
        [ "${r_rc[j]}" = success ] && deferred_clean "$j" && [ "$lo" -le "$c" ] && [ "$c" -lt "$hi" ] || continue
        echo "$j"
        return 0
    done
    return 1
}

# 공개 c 부터 옛 쪽으로 걷는다 — 덮인 공개는 그 실행의 A 로 건너뛰고(follow 가 1 일 때 · 0 이면 멈춘다), 덮이지 않은 룰 출시는
# 남은 것(가장 새 자리 np · 가장 옛 자리 op)으로 센다. Latest 뒤의 실패한 실행(fj)이 덮는 공개는 판정을 기다리므로 세지 않는다.
# 엔진 출시 · 목록의 가장 옛 실행보다 먼저 공개된 출시에서 멈추고, 멈춘 자리를 at 에 둔다.
deferred_walk() {
    local c=$1 follow=$2 j lo hi
    np="" op=""
    while [ "$c" -lt "${#tags[@]}" ] && [ "${eng[c]}" = 0 ] && [ "${atn[c]}" -ge "$horizon" ]; do
        deferred_fetch "${atn[c]}" || return 1
        if j=$(deferred_cover "$c"); then
            [ "$follow" = 1 ] || break
            deferred_span "$j"
            c=$hi
            continue
        fi
        if ! { [ -n "$fj" ] && deferred_span "$fj" && [ "$lo" -le "$c" ] && [ "$c" -lt "$hi" ]; }; then
            np=${np:-$c} op=$c
        fi
        c=$((c + 1))
    done
    at=$c
}

# 남은 것을 부를 명령 — A 는 가장 옛 남은 공개의 바로 앞 공개본, B 는 가장 새 남은 공개(한 번이 그 사이를 모두 덮는다).
deferred_left() {
    local prev="<A 태그>"
    [ "$((op + 1))" -ge "${#tags[@]}" ] || prev=${tags[op + 1]}
    out+=("남았다(${tags[op]} 부터) — gh workflow run deferred-linux.yml -f prev=$prev -f new=${tags[np]}")
}

# 판정 — 도는 실행이 있으면 그것만. 아니면 Latest 공개 뒤의 실패 · Latest 의 구간에서 남은 것 · 그 구간이 멈춘 엔진 출시 바로
# 앞 구간에서 남은 것을 out 에 모은다. 셋 다 없으면 통과(Latest 가 엔진 출시면 해당 없음).
deferred_judge() {
    local latest=$1 j c lo hi
    for ((j = 0; j < ${#r_id[@]}; j++)); do
        [ "${r_st[j]}" != completed ] || continue
        out=("도는 중 — 실행 ${r_id[j]}($(kst "${r_at[j]}")) · 끝나면 다시 status(그 사이 또 부르면 기다리던 실행이 취소된다)")
        return 0
    done
    deferred_fetch "${atn[0]}" || return 1
    for ((j = 0; j < nf; j++)); do
        [ "${r_rc[j]}" = success ] || [ "${r_rc[j]}" = failure ] || continue
        deferred_clean "$j" || continue
        [ "${r_rc[j]}" = failure ] || break
        fj=$j
        out+=("실패 — 실행 ${r_id[j]}($(kst "${r_at[j]}") · A=${r_a[j]} · B=${r_b[j]}) · 잡 요약의 다름 · 실패 칸을 판정한다(의도하지 않은 다름 · 실패면 모아 내기 멈춤 이슈 · 망 · TLS 준비 실패면 같은 A · B 로 다시)")
        break
    done
    deferred_walk 0 1 || return 1
    [ -z "$np" ] || deferred_left
    if [ "$at" -lt "${#tags[@]}" ] && [ "${eng[at]}" = 1 ]; then
        c=$at
        while [ "$c" -lt "${#tags[@]}" ] && [ "${eng[c]}" = 1 ]; do c=$((c + 1)); done
        deferred_walk "$c" 0 || return 1
        [ -z "$np" ] || deferred_left
    fi
    if [ "${eng[0]}" = 1 ]; then
        out=("해당 없음 — 엔진 출시 $latest 의 rc 묶음은 공개 전에 돈다" ${out[@]+"${out[@]}"})
    elif [ ${#out[@]} = 0 ]; then
        j=$(deferred_cover 0) || { err="$latest 가 실행 목록(main · 최근 100)의 가장 옛 실행보다 먼저 공개됐다"; return 1; }
        out=("통과 — 실행 ${r_id[j]}($(kst "${r_at[j]}") · A=${r_a[j]} · B=${r_b[j]})")
    fi
}

# status 의 리눅스 rc 묶음 줄 — 판정마다 한 줄(머리 '리눅스 rc 묶음(러너):'), 끝 줄에 이 줄이 재지 못하는 것을 붙인다. gh 가
# 실패해도 status 는 끝까지 간다.
deferred_line() {
    local latest=$1 rels=$2 tags=() ats=() atn=() eng=() r_id=() r_at=() r_atn=() r_st=() r_co=() r_rc=() r_a=() r_b=() out=()
    local -A pos=()
    local nf=0 err="" fj="" horizon="" np="" op="" at=0 i
    if ! deferred_rels "$latest" "$rels" || ! deferred_runs || ! deferred_judge "$latest"; then
        out=("재지 못했다 — $err")
    fi
    for i in "${!out[@]}"; do
        if [ "$i" -lt "$((${#out[@]} - 1))" ]; then
            echo "$DEFERRED_HEAD: ${out[i]}"
        else
            echo "$DEFERRED_HEAD: ${out[i]} · $DEFERRED_TAIL"
        fi
    done
}

# ── status 의 정상 설치 줄(clean_line) ──────────────────────────────────────────────────────────────────
# 매일 미룬 검증(deferred-linux.yml)의 'clean install' 걸음 — B(그 실행이 받은 공개본)의 리눅스 룰 전부 × 정상 설치 이미지 7 을
# B 태그의 기대값 표(태그에 표가 없으면 main 의 표)로 strict 판정한다. 그 걸음은 A 와 B 가 같은 날에도 · 엔진 출시를 가로지른
# 날에도 돌므로, rc 묶음 줄과 따로 가장 새 결론 하나를 읽는다: 도는 실행이 있으면 도는 중 · 그 걸음이 끝난(성공 · 실패) 가장 새
# main 실행의 그 걸음 결론과 그 기록의 '정상 설치 · B=<태그> · 종료' 줄. 실행 전체의 결론은 보지 않는다 — 그 걸음이 끝난 뒤
# rc 묶음이 잡 시한에 걸려 실행이 취소돼도 그 걸음의 결론은 남는다. 실패를 막는 것은 사람이다 — 까닭을 갈라 룰 결함 · 2 면 멈춤
# 이슈를 열고(그러면 묶음 · 공개 확인 j 가 막는다) · 표가 낡았으면 표 PR · 이미지 짓기 실패(망)면 다시 부른다. 표 PR 은 다음
# 출시(rules-* 나 v*)의 태그부터 매일 걸음에 든다(그 걸음은 B 태그의 표를 꺼낸다) — 그때까지 그 짝의 실패는 남으니 병합한 표 PR 과
# 실패 줄을 대조해 새 실패만 가른다. gh 가 실패해도 status 는 끝까지 간다.
CLEAN_HEAD="정상 설치 표(러너)"
clean_line() {
    local latest=$1 runs id at st co c log re='정상 설치 · B=([^ $]+) · 종료'
    if ! runs=$(gh run list --workflow deferred-linux.yml --branch main --limit 20 --json databaseId,createdAt,status,conclusion \
        --jq '.[] | [.databaseId, .createdAt, .status, .conclusion] | @tsv' </dev/null); then
        echo "$CLEAN_HEAD: 재지 못했다 — gh run list 가 실패했다"
        return 0
    fi
    while IFS=$'\t' read -r id at st co; do
        [ -n "$id" ] && [ "$st" != completed ] || continue
        echo "$CLEAN_HEAD: 도는 중 — 실행 $id($(kst "$at")) · 끝나면 다시 status"
        return 0
    done <<<"$runs"
    while IFS=$'\t' read -r id at st co; do
        [ -n "$id" ] || continue
        if ! c=$(gh run view "$id" --json jobs --jq '.jobs[].steps[] | select(.name == "clean install") | .conclusion' </dev/null); then
            echo "$CLEAN_HEAD: 재지 못했다 — gh run view 가 실패했다(실행 $id)"
            return 0
        fi
        [ "$c" = success ] || [ "$c" = failure ] || continue
        if ! log=$(gh run view "$id" --log </dev/null); then
            echo "$CLEAN_HEAD: 재지 못했다 — gh run view 가 실패했다(실행 $id)"
            return 0
        fi
        if ! [[ $log =~ $re ]]; then
            echo "$CLEAN_HEAD: 재지 못했다 — 실행 $id 의 기록에 '정상 설치 · B=' 줄이 없다"
            return 0
        fi
        if [ "$c" = failure ]; then
            echo "$CLEAN_HEAD: 실패 — 실행 $id($(kst "$at") · B=${BASH_REMATCH[1]}) · 기록의 '  실패' 줄을 가른다(룰 결함 · 2 면 모아 내기 멈춤 이슈 — 2 는 docs/긴급-대응.md *공개한 룰을 거둘 때* · 표가 낡았으면 표 PR — 다음 출시(rules-* 나 v*)의 태그부터 듣는다 · 그때까지는 병합한 표 PR 과 실패 줄을 대조해 새 실패만 가른다 · 이미지 짓기 실패(망)면 다시 부른다)"
        elif [ "${BASH_REMATCH[1]}" != "$latest" ]; then
            echo "$CLEAN_HEAD: 남았다 — Latest $latest 를 아직 재지 않았다(마지막 실행 $id · B=${BASH_REMATCH[1]}) — gh workflow run deferred-linux.yml"
        else
            echo "$CLEAN_HEAD: 통과 — 실행 $id($(kst "$at") · B=${BASH_REMATCH[1]})"
        fi
        return 0
    done <<<"$runs"
    echo "$CLEAN_HEAD: 재지 못했다 — 그 걸음이 든 main 실행이 아직 없다"
}

# 실행 하나를 끝까지 본다 — 0 은 성공으로 끝남, 1 은 성공이 아닌 결론으로 끝남, 2 는 끝을 확인하지 못함(시한 · 상태를 잇따라
# 묻지 못함)이다(2026-12-05). `gh run watch --exit-status` 는 GitHub API 오류에도 실행 실패와 같은 종료 1 을 낸다(cli/cli #14948 —
# 2026-12-04 rules-2026.12.04.4 의 배포 감시가 'failed to get jobs: HTTP 502' 로 멈췄고 실행은 2분 뒤 성공했다). 그래서 감시가 0 이
# 아니면 그 실행의 상태 · 결론을 작업 목록 없는 질의로 다시 묻고, 아직 돌면 다시 지켜본다. 감시가 0 이면 묻지 않는다(정상 흐름은
# 그대로다). 시한은 초(0 이면 없음)다. 알림은 표준 오류로 쓴다 — 부르는 자리가 표준 출력을 버린다.
watch_run() {
    local id=$1 every=$2 limit=${3:-0} start=$SECONDS left st fails=0
    while :; do
        if [ "$limit" -gt 0 ]; then
            left=$((limit - (SECONDS - start)))
            if [ "$left" -le 0 ]; then
                echo "batch: 실행 $id 를 ${limit}초 안에 끝까지 보지 못했다" >&2
                return 2
            fi
            timeout "$left" gh run watch "$id" --exit-status --interval "$every" >/dev/null && return 0
        else
            gh run watch "$id" --exit-status --interval "$every" >/dev/null && return 0
        fi
        st=$(gh api "repos/{owner}/{repo}/actions/runs/$id" --jq '.status + " " + (.conclusion // "-")' 2>/dev/null) || st=""
        case "$st" in
        "completed success") return 0 ;;
        "completed "*) return 1 ;;
        "queued "* | "in_progress "* | "waiting "* | "requested "* | "pending "*)
            fails=0
            echo "batch: 실행 $id 의 감시가 끊겼다(GitHub API 오류일 수 있다) — 실행은 ${st% *} · 다시 지켜본다" >&2
            ;;
        *)
            fails=$((fails + 1))
            if [ "$fails" -ge 20 ]; then
                echo "batch: 실행 $id 의 상태를 잇따라 20번 묻지 못했다 — 실행이 실패했다는 뜻은 아니다(gh api repos/{owner}/{repo}/actions/runs/$id 로 본다)" >&2
                return 2
            fi
            ;;
        esac
        sleep "$every"
    done
}

# 그 태그의 release.yml push 실행을 끝까지 본다. 끝을 확인하지 못했으면(2) 초안을 치우라고 하지 않는다 — 실행이 성공했으면 초안
# 그대로 publish 로 잇는다.
wait_release_run() {
    local tag=$1 id="" i rc=0
    for i in $(seq 1 30); do
        id=$(gh run list --workflow release.yml --event push --limit 20 --json databaseId,headBranch \
            --jq ".[] | select(.headBranch == \"$tag\") | .databaseId" | head -1)
        [ -n "$id" ] && break
        sleep 5
    done
    [ -n "$id" ] || die "$tag 의 배포 실행을 찾지 못했다"
    say "배포 실행 $id 를 기다린다(태그 → 자산 셋 약 4 ~ 5분)"
    watch_run "$id" 15 || rc=$?
    if [ "$rc" = 2 ]; then
        die "배포 실행 $id 의 끝을 확인하지 못했다 — 초안을 치우지 않는다. gh run view $id 로 보고 성공이면 bash ci/batch.sh publish $tag 로 잇는다"
    fi
    [ "$rc" = 0 ] || die "배포 실행 $id 가 실패했다 — gh run view $id --log-failed · 고친 뒤 bash ci/batch.sh clean $tag 로 초안을 치우고 다시"
}

# 초안의 자산을 받아 잰다 — <폴더>/{자산 셋} · win/ · linux/ 에 푼다.
fetch_draft() {
    local tag=$1 d=$2
    rm -rf "$d"
    mkdir -p "$d/win" "$d/linux"
    gh release download "$tag" --dir "$d" >/dev/null
    (cd "$d" && sha256sum -c SHA256SUMS) || die "$tag 초안의 체크섬이 맞지 않는다"
    unzip -q "$d/remedy-windows-x64.zip" -d "$d/win"
    tar -xzf "$d/remedy-linux-x64.tar.gz" -C "$d/linux"
}

# ── 필수 점검(docs/긴급-대응.md ①~⑤) ─────────────────────────────────────────────────────────────

on_windows() { case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) return 0 ;; *) return 1 ;; esac; }
# Git Bash 의 경로를 WSL 의 경로로(드라이브 글자 → WSL 의 /mnt/<드라이브> 자리 · 소문자). wslpath 는 쓰지 않는다 — Docker
# Desktop 이 저장소 폴더를 묶어 둔 기계에서는 그 묶음 자리(/mnt/wsl/docker-desktop-bind-mounts/…)를 돌려준다(2026-11-21 에 쟀다).
to_wsl() { local p; p=$(cd "$1" && pwd -W); echo "/mnt/${p:0:1}${p:2}" | sed 's|^/mnt/\(.\)|/mnt/\L\1|'; }

# 묶음에서 판정이 바뀔 수 있는 룰 폴더(지금 Latest 대비) — 서명 파일과 출시 기록(RELEASE.md)만 바뀐 룰은 빼고 따로 센다
# (잠금 검사 `plugin-lock` 과 같은 잣대 — 판정을 정하는 것은 plugin.yaml · rules/ · 데이터 룰의 데이터 파일이다).
changed_rules() {
    git diff --name-only "$LATEST" "$1" -- plugins ':!plugins/*/MANIFEST' ':!plugins/*/MANIFEST.minisig' \
        ':!plugins/*/RELEASE.md' | awk -F/ 'NF >= 3 { print $2 }' | sort -u
}
records_only() {
    comm -23 <(git diff --name-only "$LATEST" "$1" -- 'plugins/*/RELEASE.md' | awk -F/ '{ print $2 }' | sort -u) \
        <(changed_rules "$1")
}

# 바뀐 룰의 하네스 — 점검 잡(checks.yml)이 스스로 셈한다(R2 — 입력으로 받지 않아 뺄 수 없다). stdout 에 하네스 경로를 한
# 줄씩 낸다. 판정 파일을 고친 룰에 그 OS 의 하네스(머리의 `# 룰:` 줄)가 없으면 멈춘다 — 2026-11-22 까지는 알림만 하고 지나가
# 그 룰은 어떤 하네스도 돌지 않았다. 데이터 룰(`kind: data` — 판정 기준)은 하네스가 아니라
# `cargo xtask net-criteria` 가 본다. 원격 점검 룰(`network:`)은 한 OS 의 하네스로 족하다 — 판정은 룰 파일이 아니라
# remedy-net 이 하므로, 그 룰이 보는 다른 OS 에 `# 룰:` 하네스가 있으면 알림만 하고 지난다(2026-12-05). 첫 인자가 all 이면
# 그 OS 의 `# 룰:` 줄을 단 하네스 전부다(견주기).
cmd_harnesses() {
    local base=${1:?지난 공개본 태그 | all} commit=${2:?커밋} os=${3:?linux | windows} id plat h other list=" " missing=()
    case "$os" in linux) other=windows ;; windows) other=linux ;; *) die "harnesses 의 OS 는 linux | windows 다: $os" ;; esac
    if [ "$base" = all ]; then
        for h in $(harness_files "$os"); do
            if sed -n '1,10p' "$h" | grep -q '^# 룰: '; then echo "$h"; fi
        done
        return 0
    fi
    # 두 커밋이 이 사본에 있어야 한다 — 없으면 아래 견주기가 프로세스 치환 안에서 조용히 실패해 목록이 빈다(① 이 빠진다).
    git rev-parse -q --verify "$base^{commit}" >/dev/null || die "지난 공개본 $base 가 이 사본에 없다(git fetch --tags)"
    git rev-parse -q --verify "$commit^{commit}" >/dev/null || die "커밋 $commit 이 이 사본에 없다"
    LATEST=$base
    while IFS= read -r id; do
        # 묶음의 커밋에 있는 룰만 — 지운 룰은 그 커밋에 없다(없는 자리를 git show 하면 set -e 아래에서 그대로 멈춘다).
        [ -n "$id" ] && git cat-file -e "$commit:plugins/$id/plugin.yaml" 2>/dev/null || continue
        plat=$(git show "$commit:plugins/$id/plugin.yaml" | sed -n 's/^platforms: *\[\(.*\)\].*/\1/p')
        # 한 줄 흐름꼴('platforms: [linux, windows]')만 읽는다 — 읽지 못하면 조용히 빠지지 않고 멈춘다(① 이 빠진다).
        [ -n "$plat" ] || die "① $id 의 platforms 를 읽지 못했다 — 'platforms: [linux, windows]' 처럼 한 줄로 적는다"
        [[ "$plat" == *"$os"* ]] || continue
        if h=$(harness_of "$id" "$os"); then
            case "$list" in *" $h "*) ;; *) list+="$h "; echo "$h" ;; esac
        elif git show "$commit:plugins/$id/plugin.yaml" | grep -q '^kind: data'; then
            echo "① $id 는 데이터 룰이다 — 하네스 대신 cargo xtask net-criteria 가 본다" >&2
        elif grep -q '^network:' < <(git show "$commit:plugins/$id/plugin.yaml") && [[ "$plat" == *"$other"* ]] &&
            harness_of "$id" "$other" >/dev/null; then
            echo "① $id 는 원격 점검 룰이다 — 판정은 remedy-net 이 하고 $other 하네스가 본다" >&2
        else
            missing+=("$id($os)")
        fi
    done < <(changed_rules "$commit")
    [ ${#missing[@]} = 0 ] || die "판정 파일을 고친 룰에 그 OS 의 하네스가 없다: ${missing[*]} — 하네스(머리 10줄 안에 '# 룰: <룰 id>')를 같은 PR 에 더한다(docs/개발-안내.md '새 룰을 더할 때' 3)"
    return 0
}

# PR 의 하네스 — PR CI 가 러너에서 돈다(2026-11-22 · 올리기 전에 작업자의 PC 가 돌던 것). 바뀐 룰의 하네스(위 — 바탕은 PR 의
# 바탕)에, PR 이 고친 그 OS 의 하네스(머리 10줄 안의 '# 룰:' 줄을 단 것)를 더한다. 머리는 이 사본의 지금 트리여야 한다(하네스
# 자리를 트리에서 읽는다). 출시의 ① 은 바뀐 룰의 하네스만 돈다 — 고친 하네스까지 돌면, 그 룰을 고치지 않은 묶음이 이미
# 알려진 상류 변화(리눅스 Apache · Java4Shell 하네스 — 배포사가 고친 판을 냈다)에 멈춘다. 그 하네스를 고치는 PR 은 여기서
# 그 변화를 맞춰야 지난다.
cmd_pr_harnesses() {
    local base=${1:?PR 의 바탕} head=${2:?PR 의 머리} os=${3:?linux | windows} f list
    [ "$base" != all ] || die "pr-harnesses 의 바탕은 커밋이다(PR 의 바탕 — CI 에서는 HEAD^1)"
    list=$(cmd_harnesses "$base" "$head" "$os") || exit 1
    for f in $(harness_files "$os"); do
        sed -n '1,10p' "$f" | grep -q '^# 룰: ' || continue
        git diff --quiet "$base" "$head" -- "$f" && continue
        case $'\n'"$list"$'\n' in *$'\n'"$f"$'\n'*) ;; *) list+=$'\n'"$f" ;; esac
    done
    printf '%s\n' "$list" | sed '/^$/d'
}

# PR 의 정상 설치 게이트 룰 — PR CI(ci.yml 의 clean install 걸음)가 그 OS 의 정상 설치 이미지(리눅스) · 러너 자신(Windows)에서
# 잰다. 바뀐 룰(changed_rules — 바탕은 PR 의 바탕 · 서명 파일과 RELEASE.md 만 바뀐 룰은 빠진다)에, 기대값 표의 줄을 바꾼 룰을
# 더한다(표만 고친 PR 도 그 룰을 잰다). 머리에 없는 룰(지운 룰) · 그 OS 를 보지 않는 룰은 빠지고, network: · kind: data 룰은
# 빠지며 stderr 에 '제외' 로 적는다. stdout 에 id 를 한 줄씩(정렬 · 겹침 없음).
CLEAN_TABLE=testbed/harness/baseline/clean-install.tsv
cmd_pr_rules() {
    local base=${1:?PR 의 바탕} head=${2:?PR 의 머리} os=${3:?linux | windows} ids id plat y chg tbl
    case "$os" in linux | windows) ;; *) die "pr-rules 의 OS 는 linux | windows 다: $os" ;; esac
    git rev-parse -q --verify "$base^{commit}" >/dev/null || die "바탕 $base 가 이 사본에 없다"
    git rev-parse -q --verify "$head^{commit}" >/dev/null || die "머리 $head 가 이 사본에 없다"
    LATEST=$base
    # 두 목록을 따로 받는다 — 한 명령 치환에 묶으면 묶음의 종료 코드가 마지막 명령의 것이라 앞 목록의 실패를 삼킨다.
    chg=$(changed_rules "$head") || die "정상 설치 게이트 — 바뀐 룰을 셈하지 못했다($base..$head)"
    tbl=$(git diff -U0 "$base" "$head" -- "$CLEAN_TABLE" | awk '/^[+-][^+-]/ {
            l = substr($0, 2); if (l ~ /^#/ || l ~ /^rule\t/ || l ~ /^[[:space:]]*$/) next
            sub(/\t.*/, "", l); print l }') || die "정상 설치 게이트 — 기대값 표의 바뀐 줄을 읽지 못했다($base..$head)"
    ids=$(printf '%s\n%s\n' "$chg" "$tbl" | sed '/^$/d' | LC_ALL=C sort -u)
    while IFS= read -r id; do
        [ -n "$id" ] && git cat-file -e "$head:plugins/$id/plugin.yaml" 2>/dev/null || continue
        y=$(git show "$head:plugins/$id/plugin.yaml")
        plat=$(sed -n 's/^platforms: *\[\(.*\)\].*/\1/p' <<<"$y")
        [ -n "$plat" ] || die "정상 설치 게이트 — $id 의 platforms 를 읽지 못했다 — 'platforms: [linux, windows]' 처럼 한 줄로 적는다"
        [[ "$plat" == *"$os"* ]] || continue
        if grep -qE '^(network:|kind: data)' <<<"$y"; then
            echo "정상 설치 게이트 — $id 는 제외(network: · kind: data — 이 기계를 scan 하지 않는다)" >&2
            continue
        fi
        echo "$id"
    done <<<"$ids"
}

# 그 트리에서 그 OS 를 보는 룰 폴더 — 배포 잡의 `cargo xtask threats --dirs <os>` 와 같은 고르기(plugin.yaml 이 있는 폴더 ·
# platforms 에 그 OS · 데이터 룰과 원격 룰도 든다)를 git 만으로 한다(점검 잡은 cargo 를 짓지 않는다). 필수 점검 ② 와 최종
# 확인이 꾸러미의 룰 폴더 · 서명을 확인한 폴더와 견주는 기대 목록이다. stdout 에 id 를 한 줄씩(이름순). 목록을 다 모은 뒤 비면
# 멈춘다 — 프로세스 치환이 조용히 실패해 빈 목록으로 지나가면 대조가 빈다.
cmd_rule_dirs() {
    local rev=${1:?리비전} os=${2:?linux | windows} paths y id plat list=""
    case "$os" in linux | windows) ;; *) die "rule-dirs 의 OS 는 linux | windows 다: $os" ;; esac
    git rev-parse -q --verify "$rev^{commit}" >/dev/null || die "리비전 $rev 가 이 사본에 없다(git fetch --tags)"
    paths=$(git ls-tree -r --name-only "$rev" -- plugins) || die "rule-dirs — $rev 의 plugins/ 를 읽지 못했다"
    while IFS= read -r y; do
        [ -n "$y" ] || continue
        id=${y#plugins/}
        id=${id%/plugin.yaml}
        plat=$(git show "$rev:$y" | sed -n 's/^platforms: *\[\(.*\)\].*/\1/p')
        [ -n "$plat" ] || die "rule-dirs — $id 의 platforms 를 읽지 못했다 — 'platforms: [linux, windows]' 처럼 한 줄로 적는다"
        [[ "$plat" == *"$os"* ]] || continue
        list+="$id"$'\n'
    done < <(grep -E '^plugins/[^/]+/plugin\.yaml$' <<<"$paths" || true)
    [ -n "$list" ] || die "rule-dirs — $rev 에 $os 를 보는 룰이 없다"
    printf '%s' "$list" | LC_ALL=C sort
}

# ④ G9 — YARA 가 바뀐 룰(지금 Latest 와 견준다)이 있으면 코퍼스를 잰 기록(G9_DONE)이 있어야 하고, 그 기록에 초안 꾸러미의
# 그 .yar 의 sha256 이 적혀 있어야 한다 — 잰 .yar 와 공개할 .yar 가 같은 바이트인지 견준다(docs/긴급-대응.md ④). 묶음의 점검과
# 점검 기록이 없는 PC 의 승인(approve)이 이 함수를 함께 쓴다 — 승인이 러너 점검만 찾고 G9 를 건너뛰지 않게(2026-11-22 · 공개
# 확인에는 G9 가 없다). 이 명령은 잰 결과를 대신 만들지 않는다. 지나면 한 줄을 내고, 못 지나면 멈춘다 — 셋째 인자는 기록을
# 갖춘 뒤 다시 부를 명령이다.
g9_check() {
    local commit=$1 d=$2 resume=$3 id y a b p base hy yar_changed=()
    while IFS= read -r id; do
        [ -n "$id" ] && git cat-file -e "$commit:plugins/$id/plugin.yaml" 2>/dev/null || continue
        for y in $(git -c core.quotePath=false ls-tree -r --name-only "$commit" -- "plugins/$id/rules" | grep '\.yar$' || true); do
            b=""
            a=$(git show "$commit:$y" | sha256sum | cut -d' ' -f1)
            # Latest 에 없는 .yar(새 룰 · 더한 규칙)는 b 가 비어 바뀐 것으로 센다 — 없는 자리를 git show 하면 128 이라 먼저
            # 묻는다(전에는 set -e 아래 그 대입에서 메시지 없이 멈춰 YARA 가 든 새 룰의 묶음을 낼 수 없었다 · 반박 검토).
            if git cat-file -e "$LATEST:$y" 2>/dev/null; then b=$(git show "$LATEST:$y" | sha256sum | cut -d' ' -f1); fi
            [ "$a" = "$b" ] || yar_changed+=("$y")
        done
    done < <(changed_rules "$commit")
    if [ ${#yar_changed[@]} -eq 0 ]; then
        echo "④ G9 — 바뀐 룰의 YARA 가 지금 Latest 와 같은 바이트다(또는 YARA 가 없다)"
        return 0
    fi
    [ -n "${G9_DONE:-}" ] && [ -f "$G9_DONE" ] ||
        die "④ G9 — YARA 가 바뀐 룰이 있다: ${yar_changed[*]} — cargo xtask yara 로 정상 파일 코퍼스를 재고, 잰 .yar 의 sha256(sha256sum plugins/<룰>/rules/*.yar)을 그 기록에 적은 뒤 G9_DONE=<기록 파일> $resume"
    for y in "${yar_changed[@]}"; do
        p=""
        for base in "$d/linux/remedy-linux-x64" "$d/win/remedy-windows-x64"; do
            if [ -f "$base/$y" ]; then p="$base/$y"; break; fi
        done
        [ -n "$p" ] || die "④ G9 — 초안 꾸러미에 $y 가 없다"
        hy=$(sha256sum <"$p" | cut -d' ' -f1)
        grep -qi -- "$hy" "$G9_DONE" || die "④ G9 — 기록 $G9_DONE 에 초안의 $y(sha256 $hy)가 없다 — G9 를 잰 .yar 와 다를 수 있다"
    done
    echo "④ G9 — YARA 가 바뀐 룰 ${#yar_changed[@]}개 · 초안의 .yar 가 기록 $G9_DONE 의 sha256 과 같다"
}

checks() {
    local tag=$1 commit=$2 d=$3 rec g9
    # G9 는 점검을 부르기 전에 본다 — 못 지나면 러너를 부르지 않고 멈춘다(바깥 셸이 멈추게 `|| exit 1`).
    g9=$(g9_check "$commit" "$d" "bash ci/batch.sh publish $tag") || exit 1
    rec=$(records_only "$commit" | tr '\n' ' ')
    if [ "$MODE" = local ]; then checks_local "$tag" "$commit" "$d"; else checks_runner "$tag" "$d"; fi
    [ -z "$rec" ] || echo "① 출시 기록(RELEASE.md)만 바뀐 룰 — 판정이 그대로라 하네스를 돌리지 않았다: $rec"
    echo "$g9"
}

# 러너 점검 — checks.yml 을 그 태그 · 자산 셋 · 열쇠로 부르고 끝까지 본다. 잡이 바뀐 룰의 하네스를 스스로 셈하고(R2) 지난
# 공개본을 익명으로 받는다. 결과는 두 잡이 기록에 찍은 요약 덩이다. 성공하면 CHECK_RUN 에 실행 번호를 둔다.
checks_runner() {
    local tag=$1 d=$2 assets key before id="" i x ok=true
    assets=$(assets_arg "$d") || die "초안의 자산 셋이 없다($d)"
    key=$(assets_key "$assets")
    # 부르기 전에 있던 실행을 적어 둔다 — 같은 태그 · 같은 자산으로 전에 부른 실행을 이 실행으로 잘못 집지 않게.
    before=" $(gh run list --workflow checks.yml --limit 50 --json databaseId --jq '.[].databaseId' | tr '\n' ' ') "
    say "필수 점검 — 러너(checks.yml · 리눅스 잡 · Windows 잡 · 자산 열쇠 ${key:0:12})"
    gh workflow run checks.yml --ref "$tag" -f tag="$tag" -f assets="$assets" -f key="$key" >/dev/null ||
        die "점검 워크플로를 부르지 못했다(gh workflow run checks.yml --ref $tag)"
    for i in $(seq 1 30); do
        sleep 4
        for x in $(gh run list --workflow checks.yml --event workflow_dispatch --limit 20 --json databaseId,displayTitle \
            --jq ".[] | select(.displayTitle == \"점검 $tag $key\") | .databaseId"); do
            case "$before" in *" $x "*) ;; *) id=$x; break ;; esac
        done
        [ -n "$id" ] && break
    done
    [ -n "$id" ] || die "점검 실행을 찾지 못했다 — gh run list --workflow checks.yml"
    say "점검 실행 $id 를 기다린다(두 잡)"
    watch_run "$id" 15 || ok=false
    echo
    echo "── 필수 점검 결과(러너 · 실행 $id) ─────────────────────────"
    local log
    log=$(mktemp)
    if gh run view "$id" --log >"$log" 2>/dev/null; then summary_blocks <"$log"; else echo "(실행 $id 의 기록을 받지 못했다 — gh run view $id --log)"; fi
    rm -f "$log"
    [ "$ok" = true ] || die "점검 실행 $id 가 실패했다 — 위 요약 · gh run view $id --log-failed · 고친 뒤 bash ci/batch.sh publish $tag"
    CHECK_RUN=$id
}

# PC 점검(--local) — 차례 3 전의 길. 리눅스 몫은 docker(Windows 면 WSL), Windows 몫은 이 PC 의 랩 VM 이다. Windows 룰 하네스(①)는
# 돌리지 않는다(러너 점검만 돈다) — 그 룰의 PR 전 하네스 기록을 승인 전에 본다.
checks_local() {
    local tag=$1 commit=$2 d=$3 harness=() h
    say "필수 점검 — 지난 공개본 $LATEST 의 꾸러미를 받는다"
    fetch_draft "$LATEST" "$d/prev"
    # 목록은 파일로 받고 종료 코드를 본다 — 프로세스 치환 안에서 멈추면 목록이 빈 채 ① 이 소리 없이 빠진다.
    (cmd_harnesses "$LATEST" "$commit" linux) >"$d/harnesses-linux.txt" 2>"$d/harness-notes.txt" ||
        { cat "$d/harness-notes.txt"; die "리눅스 하네스 목록을 셈하지 못했다"; }
    (cmd_harnesses "$LATEST" "$commit" windows) >"$d/harnesses-windows.txt" 2>>"$d/harness-notes.txt" ||
        { cat "$d/harness-notes.txt"; die "Windows 하네스 목록을 셈하지 못했다"; }
    while IFS= read -r h; do harness+=("$h"); done <"$d/harnesses-linux.txt"
    while IFS= read -r h; do
        echo "① $h — Windows 룰 하네스는 --local 에서 돌리지 않는다(러너 점검만 돈다) — 그 룰의 PR 전 하네스 기록을 승인 전에 본다" \
            >>"$d/harness-notes.txt"
    done <"$d/harnesses-windows.txt"
    # ② 의 기대 룰 폴더 — 그 커밋 트리에서 그 OS 를 보는 룰(배포 잡이 서명 · 꾸린 목록과 같은 고르기).
    (cmd_rule_dirs "$commit" linux) >"$d/rule-dirs-linux.txt" || die "리눅스 기대 룰 폴더 목록을 셈하지 못했다"
    (cmd_rule_dirs "$commit" windows) >"$d/rule-dirs-windows.txt" || die "Windows 기대 룰 폴더 목록을 셈하지 못했다"

    # ①②③ 리눅스 — docker(Windows 면 WSL).
    local hargs=()
    if [ ${#harness[@]} -eq 0 ]; then hargs=(--harness none); else for h in "${harness[@]}"; do hargs+=(--harness "$h"); done; fi
    say "필수 점검 — 리눅스(하네스 ${#harness[@]}개 · 정식 파일 · 기존 동작)"
    local rel_new rel_prev rel_out rel_dirs
    rel_new=${d#"$PWD"/}/remedy-linux-x64.tar.gz
    rel_prev=${d#"$PWD"/}/prev/remedy-linux-x64.tar.gz
    rel_out=${d#"$PWD"/}/linux-checks
    rel_dirs=${d#"$PWD"/}/rule-dirs-linux.txt
    if on_windows; then
        command -v wsl.exe >/dev/null || die "리눅스 필수 점검에 WSL(docker)이 필요하다"
        MSYS_NO_PATHCONV=1 wsl.exe --cd "$(to_wsl "$PWD")" -e bash testbed/harness/linux/emergency-checks.sh \
            --new "$rel_new" --prev "$rel_prev" --out "$rel_out" --rule-dirs "$rel_dirs" "${hargs[@]}" ||
            die "리눅스 필수 점검이 실패했다 — $rel_out/summary.txt"
        # 무거운 WSL 일 뒤에는 다음 일을 띄우기 전에 캐시를 비운다(랩과 겹치면 메모리가 모자랐다).
        wsl.exe -u root -e sh -c 'echo 3 > /proc/sys/vm/drop_caches' || true
    else
        bash testbed/harness/linux/emergency-checks.sh --new "$rel_new" --prev "$rel_prev" --out "$rel_out" \
            --rule-dirs "$rel_dirs" "${hargs[@]}" || die "리눅스 필수 점검이 실패했다 — $rel_out/summary.txt"
    fi

    # ②③ Windows — 랩 VM(차례 3 전까지 이 PC).
    if on_windows && [ -f .cargo/windows_lab.yml ]; then
        say "필수 점검 — Windows(정식 파일 · 시연 게이트 · 메뉴 하네스 · 되돌리기 · 약 7분)"
        powershell.exe -NoProfile -ExecutionPolicy Bypass -File testbed/harness/host/Invoke-EmergencyChecks.ps1 \
            -Package "$(cd "$d/win/remedy-windows-x64" && pwd -W)" -Prev "$(cd "$d/prev/win/remedy-windows-x64" && pwd -W)" \
            -RuleDirs "$(cd "$d" && pwd -W)/rule-dirs-windows.txt" -LogDir "$(mkdir -p "$d/windows-checks" && cd "$d/windows-checks" && pwd -W)" >"$d/windows-checks.log" 2>&1 ||
            die "Windows 필수 점검이 실패했다 — ${d#"$PWD"/}/windows-checks/summary.txt"
    else
        die "Windows 필수 점검을 돌릴 랩이 이 PC 에 없다(.cargo/windows_lab.yml) — 러너 점검(--local 없이) 이나 랩이 있는 PC 에서 bash ci/batch.sh publish $tag --local"
    fi

    echo
    echo "── 필수 점검 결과(이 PC) ──────────────────────────────────"
    cat "$d/linux-checks/summary.txt"
    tr -d '\r' <"$d/windows-checks/summary.txt"
    local f
    for f in "$d"/linux-checks/scan-all/*.diff; do
        [ -s "$f" ] || continue
        echo "③ 화면 차이 $(basename "$f") — 새 룰의 줄 · 룰 버전 줄뿐인지 본다:"
        sed -n '1,40p' "$f"
    done
    cat "$d/harness-notes.txt"
}

# 점검을 마친 표지 — 승인 걸음(approve)이 이것으로 '점검한 그 파일' 인지 본다. 점검이 모두 지난 뒤에만 쓴다.
# 줄 셋: 태그 · 자산 셋 · 점검 자리(`runner <실행 번호>` | `local`).
mark_checked() { { echo "$1"; assets_arg "$2"; echo "$3"; } >"$2/checked.txt"; }

# 승인 한 번(결정 D). 터미널이면 y/N 을 묻는다. 터미널이 아니면(작업자가 돌린 셸) 승인을 기다리며 종료 3 으로 멈춘다 —
# 사람이 결과를 보고 승인하면(카드) 작업자가 `bash ci/batch.sh approve <태그>` 로 잇는다. 그 뒤 공개 워크플로를 부르고 끝까지 본다.
# 점검 자리(runner | local)를 함께 넘긴다 — runner 면 공개 확인 i 가 그 자산 셋으로 돈 러너 점검의 성공을 다시 본다. 공개했으면
# (시험판이 아니면) 같은 셸이 생성물 걸음으로 간다 — 룰 묶음 · 엔진 출시(publish v*)의 y 와 approve 가 모두 이 함수로 공개한다.
approve_and_publish() {
    local tag=$1 d=$2 dry=$3 mode=$4 approved=${5:-} assets ans id i x
    assets=$(assets_arg "$d") || die "점검한 자산 셋이 없다($d)"
    if [ "$dry" = false ] && [ "$approved" != approved ]; then
        if [ ! -t 0 ]; then
            say "승인을 기다린다 — $tag 는 초안 그대로다. 위 필수 점검 결과 · 화면 차이를 사람이 보고 승인하면:"
            say "  bash ci/batch.sh approve $tag      (공개하지 않으려면 bash ci/batch.sh clean $tag)"
            exit 3
        fi
        echo
        read -r -p "$tag 를 공개할까요? 필수 점검 결과 · 화면 차이를 봤다면 y (y/N) " ans
        [ "$ans" = y ] || die "공개하지 않았다 — 초안은 그대로다(bash ci/batch.sh approve $tag 로 다시 · clean $tag 로 치운다)"
    fi
    # 부르기 전에 있던 실행을 적어 둔다 — 같은 태그를 전에 부른 실행(시험판의 거듭된 시험 등)을 이 실행으로 잘못 집지 않게.
    local before
    before=" $(gh run list --workflow publish.yml --limit 30 --json databaseId --jq '.[].databaseId' | tr '\n' ' ') "
    gh workflow run publish.yml -f tag="$tag" -f assets="$assets" -f dry_run="$dry" -f checks="$mode" >/dev/null
    id=""
    for i in $(seq 1 30); do
        sleep 4
        for x in $(gh run list --workflow publish.yml --event workflow_dispatch --limit 10 --json databaseId,displayTitle \
            --jq ".[] | select(.displayTitle | contains(\"$tag\")) | .databaseId"); do
            case "$before" in *" $x "*) ;; *) id=$x; break ;; esac
        done
        [ -n "$id" ] && break
    done
    [ -n "$id" ] || die "공개 실행을 찾지 못했다 — gh run list --workflow publish.yml"
    say "공개 실행 $id 를 기다린다($( [ "$dry" = true ] && echo '시험 — 공개하지 않는다' || echo '공개 · 180초 뒤 익명 확인'))"
    watch_run "$id" 15 || publish_failed "$tag" "$id" "$dry"
    say "공개 실행 $id 끝 — $(gh run view "$id" --json conclusion --jq .conclusion)"
    if [ "$dry" != true ]; then views_after_publish "$tag"; fi
}

# 공개 실행이 실패했다 — 종료는 늘 1 이다. 시험판이 아니고 그 Release 가 이미 초안이 아니면 공개 걸음 뒤(익명 확인 · 노출 · 기다리기)
# 에서 실패한 것이라 할 일을 한 줄 남긴다. 생성물 걸음은 스스로 돌지 않는다 — 익명 확인이 실패했으면(Latest 를 지난 판으로
# 되돌렸다) 그 출시를 업데이트 내역에 넣을지부터 사람이 정한다.
publish_failed() {
    local tag=$1 id=$2 dry=$3
    if [ "$dry" != true ] && [ "$(gh release view "$tag" --json isDraft --jq .isDraft 2>/dev/null || true)" = false ]; then
        say "$tag 는 이미 초안이 아니다 — 공개 걸음 뒤에서 실패했다(어느 걸음인지는 gh run view $id). 익명 확인이면 Latest 는 지난 판으로 돌아갔다 — docs/긴급-대응.md 의 출시 전 필수 점검 ⑤ 대로 보고한다. 그 밖이면 공개는 그대로다 — 공개 뒤 24시간 안에 bash ci/batch.sh views 로 생성물을 낸다"
    fi
    die "공개 실행 $id 가 실패했다 — gh run view $id --log"
}

# ── 명령 ──────────────────────────────────────────────────────────────────────────────────────────

cmd_status() {
    load_latest
    git fetch -q --tags origin main
    echo "지금 Latest: $LATEST (프로그램 $LATEST_ENGINE · 룰 $LATEST_RULES)"
    echo "초안: $(drafts | tr '\n' ' ')"
    echo "멈춤 이슈: $(hold_issue | tr '\n' ' ')"
    echo "origin/main: $(git rev-parse --short origin/main) · Latest 가 조상인가: $(git merge-base --is-ancestor "$LATEST" origin/main && echo 예 || echo 아니오)"
    local rels
    rels=$(mktemp)
    releases_tsv >"$rels" 2>/dev/null || : >"$rels"
    views_line "$(git rev-parse HEAD)" "$(git rev-parse origin/main)" "$rels" "$(git status --porcelain)"
    deferred_line "$LATEST" "$rels"
    clean_line "$LATEST"
    rm -f "$rels"
    echo "── 다음 묶음에 들 것(Latest 뒤에 든 조각)"
    cargo xtask changes --since "$LATEST" --head origin/main 2>/dev/null || echo "(없다)"
}

cmd_batch() {
    local rc=$1
    [ -f Cargo.toml ] && [ -f ci/version-check.sh ] || die "저장소 루트에서 부를 것"
    fresh_tools
    load_latest
    stop_if_held
    local pending
    pending=$(drafts)
    if [ -n "$pending" ]; then
        if grep -q '^v' <<<"$pending"; then die "엔진 출시가 진행 중이다($pending) — 그 공개까지 룰 공개를 멈춘다(결정 R2)"; fi
        die "진행 중인 출시가 있다($pending) — 끝내거나(bash ci/batch.sh publish <태그>) 치운다(bash ci/batch.sh clean <태그>)"
    fi
    local commit
    commit=$(git rev-parse origin/main)
    git merge-base --is-ancestor "$LATEST" "$commit" || die "지금 Latest($LATEST)가 origin/main 의 조상이 아니다"
    echo "── 이번 묶음 — origin/main ${commit:0:12} · 지금 Latest $LATEST 뒤에 든 조각:"
    cargo xtask changes --since "$LATEST" --head "$commit" || die "묶을 것이 없다"
    # 릴리스 본문의 영어 2절 — 영어 칸이 빠진 조각이 main 에 들었으면(그 PR 의 CI 가 영어 칸을 요구하기 전에 끝났을 때) 태그를
    # 밀기 전에 멈춘다. 밀고 나서 배포 잡에서 멈추면 지울 초안이 남는다.
    cargo xtask changes --since "$LATEST" --head "$commit" --lang en >/dev/null ||
        die "릴리스 본문의 영어 칸을 모으지 못했다 — 위 까닭의 조각에 영어 칸을 더하는 PR 을 먼저 병합한다(docs/changes/README.md)"
    echo
    # 다음 룰 버전 — 이미 쓴 이름(태그 · 시험판 · 엔진 출시의 메시지)을 피한다.
    local used today v tag
    used=$(used_rules)
    today=$(date -u -d '+9 hours' +%Y.%m.%d)
    v=$(next_rules_version "$LATEST_RULES" "$today" $used) || die "다음 룰 버전을 정하지 못했다"
    tag="rules-$v"
    if [ "$rc" = 1 ]; then tag=$(next_rc "$tag" $(git tag -l "rules-$v-rc.*")); fi
    bash ci/version-check.sh "$tag" --ref "$commit" --prev "$LATEST" --prev-name "Program $LATEST_ENGINE · Rules $LATEST_RULES"
    git tag "$tag" "$commit"
    if ! git push -q origin "refs/tags/$tag"; then
        git tag -d "$tag" >/dev/null
        die "태그 $tag 를 밀지 못했다(동료가 같은 이름을 먼저 밀었을 수 있다) — git fetch --tags 뒤 다시"
    fi
    say "태그 $tag → ${commit:0:12} 를 밀었다 $(date '+%H:%M:%S')"
    wait_release_run "$tag"
    publish_tail "$tag" "$commit" "$rc"
}

publish_tail() {
    local tag=$1 commit=$2 rc=$3 d where
    d="testbed/harness/results/batch/$tag"
    say "초안을 받아 잰다 → $d"
    fetch_draft "$tag" "$d"
    CHECK_RUN=""
    if [[ "$tag" == v* ]]; then
        # 엔진 출시는 평소 경로다 — 공개 전 검증은 rc 의 두 OS rc 묶음과 정식의 최종 확인(docs/개발-안내.md "출시 검증"
        # 4 · 6)이다. 여기서는 그 검증을 다시 돌리지 않고, 승인 뒤 공개 워크플로가 기계 확인 · 공개 · 익명 확인을 한다.
        say "엔진 출시 $tag — 필수 점검 대신 '출시 검증' 4(rc 묶음)를 마쳤고 6(최종 확인)을 이 폴더의 파일($d)로 돌린 뒤 승인한다"
    else
        checks "$tag" "$commit" "$d"
    fi
    where=$MODE
    [ -z "$CHECK_RUN" ] || where="runner $CHECK_RUN"
    mark_checked "$tag" "$d" "$where"
    if [ "$rc" = 1 ]; then
        approve_and_publish "$tag" "$d" true "$MODE"
        say "시험판 $tag 의 공개 걸음을 시험했다(공개하지 않았다) — 초안은 bash ci/batch.sh clean $tag 로 치운다"
    else
        approve_and_publish "$tag" "$d" false "$MODE"
    fi
}

cmd_publish() {
    local tag=${1:?태그}
    fresh_tools
    load_latest
    local commit rc=0
    commit=$(git rev-parse "$tag^{commit}") || die "태그 $tag 가 없다"
    [[ "$tag" == *-rc.* ]] && rc=1
    [ "$(gh release view "$tag" --json isDraft --jq .isDraft)" = true ] || die "$tag 는 초안이 아니다"
    publish_tail "$tag" "$commit" "$rc"
}

# 승인 대기(종료 3)에서 잇는다 — 점검을 다시 돌리지 않는다. 이 PC 에 점검 기록(checked.txt)이 있으면 점검한 그 파일이 지금도
# 그 폴더에 있는지 본다. 없으면(다른 PC · R6) 초안을 다시 받아 같은 자산 셋으로 돈 러너 점검의 성공 실행을 찾는다 — PC 점검
# (--local)은 그 PC 에서만 잇는다. 공개 워크플로가 초안의 자산이 그 해시와 같은지(d) · 그 러너 점검이 성공했는지(i) 다시 본다.
cmd_approve() {
    local tag=${1:?태그} d dry=false mode run g9
    d="testbed/harness/results/batch/$tag"
    fresh_tools
    load_latest
    [ "$(gh release view "$tag" --json isDraft --jq .isDraft)" = true ] || die "$tag 는 초안이 아니다"
    [[ "$tag" == *-rc.* ]] && dry=true
    if [ -f "$d/checked.txt" ]; then
        [ "$(sed -n 1p "$d/checked.txt")" = "$tag" ] && [ "$(sed -n 2p "$d/checked.txt")" = "$(assets_arg "$d")" ] ||
            die "점검한 파일이 그 폴더에 그대로가 아니다 — bash ci/batch.sh publish $tag 로 다시 잰다"
        mode=$(sed -n 3p "$d/checked.txt" | cut -d' ' -f1)
        case "$mode" in runner | local) ;; *) die "점검 기록의 셋째 줄(점검 자리)이 없다 — bash ci/batch.sh publish $tag 로 다시 잰다" ;; esac
    elif [[ "$tag" == rules-* ]]; then
        say "이 PC 에 점검 기록이 없다 — 초안을 다시 받아 G9 를 보고, 같은 자산 셋으로 돈 러너 점검을 찾는다"
        fetch_draft "$tag" "$d"
        # ④ G9 — 묶음의 점검과 같은 함수(러너 점검은 G9 를 보지 않는다 · 손으로 부른 점검 실행만 있어도 G9 를 건너뛰지 않게).
        g9=$(g9_check "$(git rev-parse "$tag^{commit}")" "$d" "bash ci/batch.sh approve $tag") || exit 1
        echo "$g9"
        run=$(bash ci/publish-check.sh --checks-run "$tag" "$(assets_arg "$d")") ||
            die "$tag 의 이 자산 셋으로 성공한 러너 점검이 없다 — bash ci/batch.sh publish $tag"
        say "러너 점검 실행 $run — 그 태그 커밋 · 이 자산 셋 · 잡 둘 성공"
        mark_checked "$tag" "$d" "runner $run"
        mode=runner
    else
        die "$tag 의 점검 기록이 없다($d/checked.txt) — bash ci/batch.sh publish $tag"
    fi
    approve_and_publish "$tag" "$d" "$dry" "$mode" approved
}

cmd_clean() {
    local tag=${1:?태그}
    [ "$(gh release view "$tag" --json isDraft --jq .isDraft 2>/dev/null)" = true ] || die "$tag 는 초안이 아니다 — 공개한 Release 는 지우지 않는다"
    gh release delete "$tag" --yes
    say "초안 $tag 를 지웠다(태그는 남는다 — 다음 묶음은 다음 룰 버전을 쓴다)"
}

# ── 생성물(views) ────────────────────────────────────────────────────────────────────────────────────
# README 두 표 · 전체 목록 쪽(docs/threats*.md) · 업데이트 내역의 생성 구간 · 지난 쪽(12개월이 지난 칸을 옮긴다) · 하네스 표를
# origin/main 과 공개한 출시 목록으로 다시 지어 PR 하나로 병합한다(`cargo xtask views --write` · 룰 폴더를 건드리지 않아 CI 는
# 가벼운 길). 2026-11-21 부터 하루 한 번 손으로 불렀는데 공개 → 그 공개가 든
# 생성물 병합이 v1.29.0 에서 7시간 54분 걸려, 2026-12-02 부터 공개한 셸이 공개 뒤에 스스로 부른다(아래 views_after_publish — 사람의
# gh 로그인으로 연 PR 이라 CI 가 돌고 조직 설정을 바꾸지 않는다). 손으로는 그 걸음이 실패했을 때 부른다. views/ 가지는 이 명령만 짓는다.

# 생성물을 지금 자료와 출시 목록으로 다시 쓴다 — cargo xtask views 의 종료 코드와 출력 그대로(selftest 가 덮는다).
views_write() { cargo xtask views --write --releases "$1"; }

# README 화면(2026-12-02 · 목표 remedy_첫인상 F4) — 화면 받기 워크플로(.github/workflows/screens.yml — 러너가 그 공개본으로 화면
# 넷을 두 언어로 받는다)를 태그로 띄우고, 끝나면 산출물을 받아 cargo xtask shots 로 docs/images/screens/ 에 그린다. 실행은 러너에서
# 수십 분이라 걸음 첫머리에 띄우고 표 · 내역을 짓는 동안 돌게 둔다. 띄운 실행은 제목 '화면 <태그>' 와 띄우기 1분 전 뒤에 만든
# 것으로 찾는다(시계 어긋남). 실패하면 생성물 걸음은 화면만 빼고 이어 간다.
screens_runs() {
    gh run list --workflow screens.yml --event workflow_dispatch --limit 20 \
        --json databaseId,displayTitle,createdAt --jq '.[] | "\(.databaseId)\t\(.displayTitle)\t\(.createdAt)"'
}

# 그 태그로 since(UTC · RFC3339) 뒤에 띄운 실행 — screens_runs 의 줄(새것부터)에서 처음 맞는 것.
screens_pick() {
    local tag=$1 since=$2 id title at
    while IFS=$'\t' read -r id title at; do
        if [ "$title" = "화면 $tag" ] && [[ ! "$at" < "$since" ]]; then
            echo "$id"
            return 0
        fi
    done < <(screens_runs)
    return 1
}

# 태그가 없으면(손으로 부른 views) 지금 Latest 의 화면이다.
screens_start() {
    local tag=${1:-} since id i
    [ -n "$tag" ] || tag=$(gh release view --json tagName --jq .tagName 2>/dev/null) || return 1
    [ -n "$tag" ] || return 1
    since=$(date -u -d '-60 seconds' +%Y-%m-%dT%H:%M:%SZ)
    gh workflow run screens.yml --ref main -f tag="$tag" >/dev/null || return 1
    for i in $(seq 1 24); do
        sleep 5
        if id=$(screens_pick "$tag" "$since"); then
            echo "$id"
            return 0
        fi
    done
    return 1
}

# 실행이 성공으로 끝나면 산출물을 받아 그린다(넷 가운데 하나라도 없으면 shots 가 아무것도 쓰지 않는다).
screens_finish() {
    local id=$1 dir rc=0
    watch_run "$id" 30 5400 || return 1
    dir=$(mktemp -d)
    gh run download "$id" -n screens -D "$dir" >/dev/null && cargo xtask shots --from "$dir" || rc=1
    rm -rf "$dir"
    return "$rc"
}

# 열린 생성물 PR — 이 저장소의 가지 가운데 views/ 로 시작하는 것을 '<번호>\t<가지>' 줄로. 포크의 PR 은 가지 이름이 같아도
# 고르지 않는다(공개 저장소 — 남의 PR 을 닫지 않는다).
views_open_prs() {
    gh pr list --state open --limit 100 --json number,headRefName,isCrossRepository \
        --jq '.[] | select(.isCrossRepository | not) | select(.headRefName | startswith("views/")) | "\(.number)\t\(.headRefName)"'
}

# 생성물 가지의 이름 — views/<한국 시각 YYYYMMDD-HHMM>. 같은 이름의 가지가 이 사본이나 origin 에 있으면(같은 분에 다시 부름 ·
# 앞 걸음이 가지를 민 채 멈춤) 꼬리 -2 · -3 … 을 붙인다.
views_branch() {
    local base="views/$1" br remote n=1
    remote=$(git ls-remote --heads origin 'refs/heads/views/*' | cut -f2) || die "origin 의 views/ 가지를 읽지 못했다(git ls-remote)"
    br=$base
    while git show-ref -q --verify "refs/heads/$br" || grep -qxF "refs/heads/$br" <<<"$remote"; do
        n=$((n + 1))
        br="$base-$n"
    done
    echo "$br"
}

# 생성물 가지를 떠난다 — 처음 가지(떨어진 머리면 그 커밋)로 돌아오고 지은 가지를 이 사본에서 지운다. 그 가지의 변경은 생성기의
# 출력뿐이라(깨끗한 트리에서 origin/main 으로 새로 땄다) 커밋하지 않은 것은 버린다. 민 가지 · 연 PR 은 원격에 남는다 — 다음 생성물
# PR 이 갈음해 닫고 그 가지를 지운다. 걸음이 중간에 멈추면(실패 · 셸이 받은 TERM 같은 신호) EXIT 덫이 부른다. 강제 종료(셸 시한 ·
# taskkill /F)는 덫이 돌지 않아 사본이 views/ 가지에 남는다 — cmd_views 가 짓기 전에 되돌리는 명령을 찍고, 그 가지에서 다시 부르면 멈춘다.
VIEWS_BR="" VIEWS_BACK=""
views_leave() {
    [ -n "$VIEWS_BR" ] || return 0
    if [ "$(git symbolic-ref -q --short HEAD || true)" = "$VIEWS_BR" ]; then
        git switch -q --discard-changes "$VIEWS_BACK" 2>/dev/null || git switch -q --discard-changes --detach "$VIEWS_BACK" || return 0
    fi
    git branch -q -D "$VIEWS_BR" >/dev/null 2>&1 || true
    VIEWS_BR=""
}

# 생성물 PR 의 CI 를 끝까지 본다 — 검사가 붙기 전에 보면 gh 가 '검사 없음' 으로 실패하므로 붙을 때까지(10초씩 3분) 기다린다.
views_wait_ci() {
    local pr=$1 i n
    for i in $(seq 1 18); do
        sleep 10
        n=$(gh pr checks "$pr" --json name --jq length 2>/dev/null || true)
        [[ $n =~ ^[1-9][0-9]*$ ]] && break
    done
    gh pr checks "$pr" --watch --interval 30 >/dev/null
}

# 더 옛 열린 생성물 PR 을 닫고 그 가지를 origin 에서 지운다 — 방금 연 PR(가지 · 주소)이 더 새 main 과 출시 목록으로 같은 자리를
# 지었다(열린 생성물 PR 은 늘 가장 새것 하나 — 둘을 차례로 병합하면 뒤의 것이 충돌한다 · 닫은 PR 의 가지는 병합 때처럼 저절로
# 지워지지 않는다). 닫거나 지우지 못해도 걸음은 이어 간다.
views_close_older() {
    local br=$1 url=$2 prs n b
    prs=$(views_open_prs) || { say "열린 생성물 PR 을 읽지 못했다(gh pr list) — 더 옛 것이 있으면 손으로 닫는다"; return 0; }
    while IFS=$'\t' read -r n b; do
        [ -n "$n" ] && [ "$b" != "$br" ] || continue
        if gh pr close "$n" --comment "생성물 PR $url 이 더 새 main 과 출시 목록으로 같은 자리를 지어 이 PR 을 갈음한다(bash ci/batch.sh views)." >/dev/null; then
            if git push -q origin --delete "$b" 2>/dev/null; then
                say "더 옛 생성물 PR #$n($b)을 닫고 그 가지를 지웠다 — $url 이 갈음한다"
            else
                say "더 옛 생성물 PR #$n($b)을 닫았다 — $url 이 갈음한다(가지는 지우지 못했다 — git push origin --delete $b)"
            fi
        else
            say "더 옛 생성물 PR #$n($b)을 닫지 못했다 — gh pr close $n"
        fi
    done <<<"$prs"
}

# 생성물 PR 을 짓고 CI 를 본 뒤 머리를 고정해 병합한다. 인자는 방금 공개한 태그(공개 뒤 걸음 — PR 제목 · 본문에 적는다 · 없으면
# 손으로 부른 것). 바뀐 것이 없으면 PR 없이 끝난다. 실패하거나 셸이 신호로 끝나면 처음 가지로 돌아온다(views_leave — EXIT 덫).
# 강제 종료(셸 시한 · taskkill /F)는 덫이 돌지 않아 views/ 가지에 남는다 — 짓기 전에 되돌리는 명령을 찍고, 그 가지에서 다시 부르면
# 처음에 멈춘다(남은 가지에서 다음 가지를 따면 생성물 커밋이 따라간다). 걸음마다 실패를 스스로 보고 멈춘다 — errexit 에 기대지
# 않는다(결과를 묻는 자리 — if · || — 에서 부르면 bash 가 그 안의 errexit 를 끈다 · selftest 가 잰다).
cmd_views() {
    local tag=${1:-} br tsv left head url cur back gone shots_run=""
    cur=$(git symbolic-ref -q --short HEAD || true)
    case "$cur" in
    views/*) die "지금 가지 $cur 는 끊긴 생성물 걸음이 남긴 가지다 — 그 걸음이 찍은 줄대로 git switch --discard-changes <처음 가지> · git branch -D $cur 뒤 다시 부른다(민 가지 · 연 PR 은 다음 생성물 PR 이 갈음한다)" ;;
    esac
    [ -z "$(git status --porcelain)" ] || die "작업 트리가 깨끗해야 한다(생성물 PR 을 짓는다)"
    fresh_tools
    if shots_run=$(screens_start "$tag"); then
        say "화면 — ${tag:-지금 Latest} 의 화면 받기 실행 $shots_run 을 띄웠다(러너 · 표 · 내역을 짓는 동안 돈다)"
    else
        shots_run=""
        say "화면 — 화면 받기를 띄우지 못했다(gh workflow run screens.yml) · 이번 생성물에는 화면을 싣지 않는다"
    fi
    br=$(views_branch "$(date -u -d '+9 hours' +%Y%m%d-%H%M)") || exit 1
    VIEWS_BACK=${cur:-$(git rev-parse HEAD)}
    back="git switch --discard-changes $VIEWS_BACK"
    [ -n "$cur" ] || back="git switch --discard-changes --detach $VIEWS_BACK"
    git switch -q -c "$br" origin/main || die "생성물 가지 $br 를 origin/main 에서 따지 못했다"
    VIEWS_BR=$br
    trap views_leave EXIT
    say "생성물 가지 $br 에서 짓는다 — 셸이 강제로 끝나면(시한 · taskkill /F) 이 사본이 그 가지에 남는다: $back · git branch -D $br 뒤 bash ci/batch.sh views"
    tsv=$(mktemp)
    # 공개한 출시 전부를 준다 — 생성 구간은 조각을 쓴 출시마다 그 앞 출시와 견줘 짓는다. 목록이 조각을 쓴 첫 출시보다 앞까지
    # 닿지 않으면 views 가 멈춘다(잘린 목록의 가장 옛 칸이 조용히 빠지지 않게).
    if ! releases_tsv >"$tsv" || ! views_write "$tsv"; then
        rm -f "$tsv"
        die "생성물을 짓지 못했다(위 줄 — gh release list · cargo xtask views --write)"
    fi
    rm -f "$tsv"
    if [ -n "$shots_run" ]; then
        if screens_finish "$shots_run"; then
            say "화면 — 실행 $shots_run 의 화면을 그렸다(docs/images/screens/)"
        else
            say "화면 — 실행 $shots_run 의 화면을 싣지 못했다(gh run view $shots_run) · 이번 생성물에는 화면을 싣지 않는다"
        fi
    fi
    if [ -z "$(git status --porcelain)" ]; then
        views_leave
        trap - EXIT
        say "생성물이 이미 같다 — PR 없음"
        return 0
    fi
    git add -A README*.md docs testbed/harness/README.md || die "생성물을 스테이징하지 못했다"
    # 생성기가 쓰는 자리는 그 셋(README 는 네 언어)뿐이다 — 밖이 바뀌었으면 PR 에 싣지 않고 멈춘다(가지를 떠나며 버린다).
    left=$(git status --porcelain | grep -v '^[MADRC] ' || true)
    [ -z "$left" ] || die "생성물 자리 밖이 바뀌었다 — $(tr '\n' ' ' <<<"$left")"
    git commit -q -m "생성물을 갈아 끼운다 — README 두 표 · 전체 목록 쪽 · 업데이트 내역 두 쪽 · 하네스 표 · 화면(cargo xtask views --write · shots)${tag:+ · $tag 공개 뒤}" ||
        die "생성물을 커밋하지 못했다"
    head=$(git rev-parse HEAD) || die "생성물 커밋을 읽지 못했다"
    git push -q origin "$br" || die "생성물 가지 $br 를 밀지 못했다(PR 은 열지 않았다)"
    if ! url=$(gh pr create --base main --head "$br" --title "생성물 — $(date -u -d '+9 hours' +%Y-%m-%d)${tag:+ · $tag 공개 뒤}" \
        --body "cargo xtask views --write 가 지은 생성물이다(README 두 표 · 전체 목록 쪽 docs/threats*.md · 업데이트 내역의 생성 구간 · 12개월이 지난 칸을 옮긴 지난 쪽 · 하네스 표). README 화면은 그 공개본으로 러너가 받은 화면을 cargo xtask shots 가 그렸다(받지 못했으면 지난 그림 그대로). 공개한 조각은 업데이트 내역에 옮겨 지웠다.${tag:+ $tag 를 공개한 셸이 공개 뒤에 지었다(bash ci/batch.sh).}"); then
        # PR 없는 가지는 갈음할 PR 이 없어 다음 생성물 걸음이 지우지 않는다 — 그 자리에서 지운다.
        gone="origin 에 남았다 — git push origin --delete $br"
        if git push -q origin --delete "$br" 2>/dev/null; then gone="origin 에서 지웠다"; fi
        die "생성물 PR 을 열지 못했다(가지 $br 는 $gone · 다음 bash ci/batch.sh views 가 다시 짓는다)"
    fi
    say "생성물 PR $url — CI 를 기다려 머리를 고정해 병합한다(약 10분)"
    views_close_older "$br" "$url"
    views_wait_ci "$br" || die "생성물 PR 의 CI 가 실패했거나 붙지 않았다 — $url(PR 은 열어 둔다 · 다음 bash ci/batch.sh views 가 새 PR 로 갈음한다)"
    gh pr merge "$br" --merge --match-head-commit "$head" >/dev/null || die "생성물 PR 을 병합하지 못했다 — $url"
    views_leave
    trap - EXIT
    say "생성물 PR 을 병합했다 — $url"
}

# 공개 뒤 생성물 — 공개한 셸이 곧바로 생성물 PR 을 짓고 CI 를 본 뒤 병합한다(약 20분 — README 화면 받기 실행 약 7분이 앞에 붙는다 · 지난 생성물 PR 넷의 연 때 → 병합 7분 36초 ~
# 9분 36초에 짓기 · push 가 붙는다). 공개는 이미 끝났으므로 이 걸음은 종료 코드를 바꾸지 않는다 — 실패하면 까닭과 다시 부를 명령을
# 남긴다(status 의 '생성물:' 줄이 낡음과 지난 시간을 보인다). 하위 셸에서 부른다 — 그 안의 die 는 하위 셸만 끝내 공개의 종료
# 코드를 지킨다. 결과는 `( … ) || …` 로 묻지 않고 errexit 를 잠시 꺼 받는다 — 결과를 묻는 자리에 두면 bash 가 그 안의 errexit
# 를 끈다(cmd_views 는 걸음마다 스스로 멈추지만 그 밖의 실패도 하위 셸을 멈추게).
views_after_publish() {
    local tag=$1 rc
    say "생성물 — $tag 의 공개를 README 표 · 업데이트 내역 · 화면에 넣는 PR 을 짓고 CI 를 기다려 병합한다(약 20분 · 공개는 끝났다 — 이 걸음이 실패하거나 끊어도 공개는 그대로다)"
    set +e
    (
        set -e
        cmd_views "$tag"
    )
    rc=$?
    set -e
    [ "$rc" = 0 ] || say "생성물 PR 을 끝내지 못했다(종료 $rc — 까닭은 위 줄) — $tag 의 공개는 끝났다. 공개 뒤 24시간 안에 bash ci/batch.sh views 를 다시 부른다(그동안 bash ci/batch.sh status 의 '생성물:' 줄이 낡음으로 보인다)"
    return 0
}

cmd_engine_tag() {
    local tag=${1:?v<엔진 버전>[-rc.N]} engine v base_tag
    [[ "$tag" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)(-rc\.[0-9]+)?$ ]] || die "엔진 태그는 v<X.Y.Z>[-rc.N] 이다"
    engine=${BASH_REMATCH[1]}
    fresh_tools
    load_latest
    # 정식 태그는 그 시험판과 같은 룰 버전을 쓴다(같은 커밋).
    base_tag=$(git tag -l "v$engine-rc.*" | sort -V | tail -1)
    if [ "${tag%-rc.*}" = "$tag" ] && [ -n "$base_tag" ]; then
        v=$(git for-each-ref --format='%(contents:subject)' "refs/tags/$base_tag" | title_part 2 "$RULES_RE")
    fi
    if [ -z "${v:-}" ]; then
        if git diff --quiet "$LATEST" origin/main -- plugins/ ':!plugins/RULES-VERSION' ':!plugins/versions.lock.json' \
            ':!plugins/*/MANIFEST' ':!plugins/*/MANIFEST.minisig'; then
            v=$LATEST_RULES
        else
            local used
            used=$(used_rules)
            v=$(next_rules_version "$LATEST_RULES" "$(date -u -d '+9 hours' +%Y.%m.%d)" $used) || die "다음 룰 버전을 정하지 못했다"
        fi
    fi
    # 정식 태그는 그 시험판의 커밋에 단다 — rc 묶음 · 최종 확인(rc 와 바이트 대조)이 잰 그 커밋이다. 시험판은 main 머리에.
    local commit=${ENGINE_TAG_REF:-}
    if [ -z "$commit" ] && [ "${tag%-rc.*}" = "$tag" ] && [ -n "$base_tag" ]; then commit=$(git rev-parse "$base_tag^{commit}"); fi
    [ -n "$commit" ] || commit=$(git rev-parse origin/main)
    git tag -a "$tag" -m "Program $engine · Rules $v" "$commit"
    bash ci/version-check.sh "$tag" --ref "$commit" --prev "$LATEST" --prev-name "Program $LATEST_ENGINE · Rules $LATEST_RULES" ||
        { git tag -d "$tag" >/dev/null; die "버전 검사가 멈췄다"; }
    git push -q origin "refs/tags/$tag" || { git tag -d "$tag" >/dev/null; die "태그 $tag 를 밀지 못했다"; }
    say "엔진 태그 $tag(프로그램 $engine · 룰 $v) → ${commit:0:12} — 코드서명 걸음: testbed/harness/host/Invoke-ReleaseCodeSign.ps1 -Tag $tag"
}

# 점검 자리 — 기본은 러너(checks.yml). `--local` 은 묶음 · publish 에만 받는다(이 PC 의 WSL · 랩 · 어느 자리에 두어도).
MODE=runner
args=()
for a in "$@"; do
    if [ "$a" = --local ]; then MODE=local; else args+=("$a"); fi
done
set -- "${args[@]+"${args[@]}"}"
if [ "$MODE" = local ]; then
    case "${1:-}" in "" | --rc | publish) ;; *) echo "batch: --local 은 묶음 · publish 에만 받는다" >&2; exit 2 ;; esac
fi

case "${1:-}" in
    selftest) selftest ;;
    status) cmd_status ;;
    publish) cmd_publish "${2:-}" ;;
    approve) cmd_approve "${2:-}" ;;
    clean) cmd_clean "${2:-}" ;;
    views) cmd_views ;;
    engine-tag) cmd_engine_tag "${2:-}" ;;
    harnesses) cmd_harnesses "${2:-}" "${3:-}" "${4:-}" ;;
    pr-harnesses) cmd_pr_harnesses "${2:-}" "${3:-}" "${4:-}" ;;
    pr-rules) cmd_pr_rules "${2:-}" "${3:-}" "${4:-}" ;;
    rule-dirs) cmd_rule_dirs "${2:-}" "${3:-}" ;;
    --rc) cmd_batch 1 ;;
    "") cmd_batch 0 ;;
    *) echo "쓰는 법: bash ci/batch.sh [--rc] [--local] | status | publish <태그> [--local] | approve <태그> | clean <태그> | views | engine-tag <v태그> | harnesses <지난 공개본 | all> <커밋> <linux | windows> | pr-harnesses <바탕> <머리> <linux | windows> | pr-rules <바탕> <머리> <linux | windows> | rule-dirs <리비전> <linux | windows> | selftest" >&2; exit 2 ;;
esac
