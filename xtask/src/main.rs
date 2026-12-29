//! xtask — 저장소 규칙을 강제하는 검사기.
//!
//! P0에서 코드보다 먼저 존재한다. 안전 불변식이 사람의 기억이 아니라 빌드에 걸려
//! 있어야 하기 때문이다 (설계-09 P0).
#![forbid(unsafe_code)]
// 개발자가 주는 인자다 — 제품의 `std::env::args` 금지(clippy.toml)는 여기에 걸지 않는다.
#![allow(clippy::disallowed_methods)]

mod arch;
mod codesign;
mod console;
mod console_en;
mod console_pairs;
mod contract;
mod corpus;
mod docs;
mod exam;
mod examapply;
mod fixture;
mod fragments;
mod fuzz;
mod g1;
mod gitbase;
mod guide;
mod leaks;
mod lifecycle;
mod metrics;
mod netcriteria;
mod package;
mod peflags;
mod pluginlock;
mod procdocs;
mod products;
mod ps1vars;
mod rulerecords;
mod schema;
mod screens;
mod shots;
mod sign;
mod snapshots;
mod staticlink;
mod threats;
mod trace;
mod views;
mod yara;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn workspace_root() -> PathBuf {
    // <root>/xtask/Cargo.toml -> <root>
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask 의 상위 디렉터리가 워크스페이스 루트다")
        .to_path_buf()
}

fn main() -> ExitCode {
    let root = workspace_root();
    let task = std::env::args().nth(1);

    let write = std::env::args().any(|a| a == "--write");

    let result = match task.as_deref() {
        Some("arch") => arch::run(&root).and_then(|()| arch::forbid_unsafe(&root)),
        Some("trace") => trace::run(&root),
        Some("schema") => schema::run(&root, write),
        // 연동 계약(docs/연동-계약.md) — 문서가 코드와 맞고, 바탕과 견줘 깨는 변경이면 엔진 메이저를 올렸는가(2026-12-13 ·
        // `all` 에도 있다).
        Some("contract") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            contract::run(&root, &args)
        }
        // `static` 은 `all` 에 넣지 않는다. 빌드 산출물이 있어야 하는데, 없을 때
        // 조용히 넘어가게 만들면 "검사했다" 와 "검사할 것이 없었다" 가 같아진다.
        Some("static") => {
            let paths: Vec<String> = std::env::args()
                .skip(2)
                .filter(|a| a != "--write")
                .collect();
            staticlink::run(&root, &paths)
        }
        // 실행 파일이 시작할 때 싣는 DLL 을 System32 에서만 찾도록 선언했는가(로드 구성의 DependentLoadFlags).
        // `static` 처럼 지은 산출물이 있어야 해 `all` 에 넣지 않는다.
        Some("pe-flags") => {
            let paths: Vec<String> = std::env::args().skip(2).collect();
            peflags::run(&paths)
        }
        // 자립률. **출시를 막는 게이트가 아니라 추세 지표**라 `all` 에
        // 넣지 않는다 — 값이 낮다고 빌드를 멈추면 지표가 아니라 게이트다
        // (설계-03 §7).
        Some("metrics") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            metrics::run(&root, &args)
        }
        Some("guide") => guide::run(&root),
        Some("snapshots") => snapshots::run(&root),
        // AI 합격 시험 (설계-09 P11). **`all` 에 넣지 않는다** — 채점 대상이
        // 사람이 방금 생성한 룰이고, 없을 때 조용히 넘어가면 "시험했다" 와
        // "시험할 것이 없었다" 가 같아진다.
        Some("exam") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            exam::run(&root, &args)
        }
        // 채점 5(실기기 치료)의 **오프라인 짝**. 실기기에서 돌리는 것은 여기서
        // 못 하지만, 재었다는 증거가 지금 자료와 맞는지는 여기서 본다.
        Some("exam-apply") => examapply::run(&root),
        // 룰의 생애 — 이름 넷 · 제품 이름 목록 · 고아 짝 자리 · 묘비(docs/거둔-룰.md) · 나이 알림(2026-12-13 · `all` 에도 있다).
        Some("lifecycle") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            lifecycle::run(&root, &args)
        }
        // **룰을 고치면 플러그인 버전을 올린다** (2026-09-06). 린트는 한 파일만
        // 보므로 "전과 달라졌는가" 는 저장소 게이트가 본다 — 견주는 상대는 git 의 바탕이다(2026-11-21).
        Some("plugin-lock") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            pluginlock::run(&root, &args)
        }
        // 업데이트 내역 조각(docs/changes/)의 꼴 · 버전을 올린 룰마다 조각이 있는가(2026-11-21 · `all` 에도 있다).
        Some("fragments") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            fragments::check(&root, &args)
        }
        // 두 커밋 · 태그 사이에 더한 조각으로 지은 업데이트 내역 칸의 본문 — 배포 잡의 릴리스 본문 2절(`--lang en` 은 영어 칸).
        Some("changes") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            fragments::changes(&root, &args)
        }
        // 공개 뒤 갈아 끼우는 생성물(README 두 표 · 전체 목록 쪽 · 업데이트 내역 두 쪽 · 하네스 표). `all` 에 넣지 않는다 —
        // 생성물은 하루 늦을 수 있는 것이 설계다(출시는 태그 나무와 git 만 읽는다).
        Some("views") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            views::run(&root, &args)
        }
        // README 화면 그림 — 러너가 공개본으로 받은 가상 콘솔의 바이트를 SVG 로(공개 뒤 생성물 걸음이 부른다).
        Some("shots") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            shots::run(&root, &args)
        }
        // 동반 프로그램의 판정 기준(데이터 룰)이 읽히고 본체의 점검 룰과 같은 값인가 (코어 1.12.0).
        Some("net-criteria") => netcriteria::run(&root),
        // 하네스 `.ps1` 의 `"$n개"` — PowerShell 이 한글까지 변수 이름으로 읽어 빈 값으로 편다.
        Some("ps1-vars") => ps1vars::run(&root),
        // 절차 문서(긴급 대응 · 개발 안내 · 이슈 처리 · 전체 그림 · 하네스 README · AGENTS · README)의 경로 · 링크 · 명령 인자 ·
        // 지금 값이 저장소와 맞는가 — 도구를 바꾼 커밋이 그 문서를 함께 고치지 않으면 여기서 걸린다(2026-11-22).
        Some("procdocs") => procdocs::run(&root),
        // 저장소의 룰 전부를 청정 코퍼스에 — 판정 0 · 파괴 동작 0(G1 · 2026-11-22 · 승인자의 아홉 가지 7). 손으로 적는 목록 밖의
        // 룰도 돈다. **`all` 에 넣지 않는다** — 디버그 빌드로 룰 20 × 스냅샷 29 가 수 분이라 CI 의 리눅스 잡 걸음 하나로 둔다.
        Some("g1") => g1::run(&root),
        // 룰 출시 기록 맨 앞의 두 표 — 점검 룰의 0 을 내는 갈래(근거 · 하네스 칸) · 린트 경고의 까닭(2026-11-22).
        Some("rule-records") => rulerecords::run(&root),
        // 같은 제품 룰의 찾는 조건 — 룰의 울타리 사이가 제품 원본(`products/`)과 같은가 · `--write` 로 채운다(2026-11-23).
        Some("products") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            products::run(&root, &args)
        }
        // 공개 전 누출 검사. **`all` 에 넣지 않는다** — 옛 사본은 로컬 전용 파일을
        // 추적하고 있어 실패가 맞는 상태다. 공개 저장소에서는 CI 의 따로 선 잡이다.
        Some("leaks") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            leaks::run(&root, &args)
        }
        Some("all") => arch::run(&root)
            .and_then(|()| arch::forbid_unsafe(&root))
            .and_then(|()| trace::run(&root))
            .and_then(|()| schema::run(&root, false))
            // 연동 계약 — 외부 엔진이 기대는 종료 코드 · 결과 파일 · 룰 목록 · 스키마. schema 뒤라 낡은 생성물은 그 단계가
            // 먼저 알린다.
            .and_then(|()| contract::run(&root, &[]))
            .and_then(|()| guide::run(&root))
            // 문서가 인용한 화면이 기준선에 실제로 있는가. 커밋된 파일 둘을
            // 읽을 뿐이라 아무 데서나 돈다 — **캡처**만 실기기가 필요하다.
            .and_then(|()| console::doc(&root, &[]))
            // 영어 기준선 둘에 제품이 낸 한글이 남았는가(L5 a). 하네스가 스스로 찍는 줄 · 일부러 한국어인 절은 표로 가르고
            // 그 셈을 묶는다. 커밋된 파일 둘만 읽어 아무 데서나 돈다.
            .and_then(|()| console_en::run(&root, &[]))
            // 기준선이 부르지 않는 화면까지 — 제품 소스에 영어 짝 없는 한글 리터럴이 새로 들어왔는가(L5 b). 화면에 닿지 않는
            // 자리는 함수 단위 허용 표(`xtask/console-pairs.txt`)에 셈과 함께 둔다. 커밋된 소스와 표만 읽어 아무 데서나 돈다.
            .and_then(|()| console_pairs::run(&root, &[]))
            // **다른 것을 잡는다.** `console-doc` 과 `console-diff` 는 *"전과
            // 달라졌는가"* 를 보고, 이것은 *"처음부터 틀린 말이 들어왔는가"* 를
            // 본다 — 2026-10-28 에 사람이 읽고 짚은 `--help-all` 의 한 줄이
            // 그 빈 자리였다. 커밋된 소스만 읽으므로 아무 데서나 돈다.
            .and_then(|()| screens::run(&root))
            .and_then(|()| snapshots::run(&root))
            // 같은 제품 룰의 찾는 조건이 원본과 같은가 — 울타리 사이를 손으로 고치면 여기서 걸린다(plugin-lock 보다 먼저 —
            // 원본을 고치고 채우지 않은 것을 버전 올림 요구보다 먼저 말한다 · lifecycle 보다 먼저 — 울타리 이름 꼴의 오류를
            // 그 까닭으로 알린다. lifecycle 은 꼴이 틀린 울타리를 세지 않아 '쓰는 룰이 없는 칸' 으로만 보인다).
            .and_then(|()| products::run(&root, &[]))
            // 룰의 생애 — 이름 넷 · 제품 이름 목록 · 고아 짝 자리 · 묘비. exam-apply 앞이라 지운 룰이 다른 단계의 경로
            // 오류보다 이 단계의 '거둘 때의 절차' 문구로 먼저 걸린다. 나이(added 뒤 24개월)는 알림만 한다.
            .and_then(|()| lifecycle::run(&root, &[]))
            .and_then(|()| examapply::run(&root))
            .and_then(|()| pluginlock::run(&root, &[]))
            // 룰 매니페스트로 *다루는 위협* 표를 지을 수 있는가 — README 의 표는 하루 한 번 views 가 갈아 끼운다.
            .and_then(|()| threats::run(&root, &[]))
            // 업데이트 내역 조각의 꼴 · 버전을 올린 룰마다 조각 · 지운 파일이 되살아나지 않았는가.
            .and_then(|()| fragments::check(&root, &[]))
            // 동반 프로그램의 기준과 본체의 점검 룰이 같은 공지의 같은 값인가 — 한쪽만 고치면 여기서 걸린다.
            .and_then(|()| netcriteria::run(&root))
            // 하네스의 판정 문구가 빈 값으로 펴지는 자리 — 2026-11-16 메뉴 하네스에서 한 칸을 실패시키고 한 칸을 공허하게 만든 것.
            .and_then(|()| ps1vars::run(&root))
            // 절차 문서가 도구와 맞는가 — 처음 보는 사람이 그 문서대로 친다.
            .and_then(|()| procdocs::run(&root))
            // 출시 기록의 두 표 — 승인자의 아홉 가지 가운데 8(린트 경고의 까닭)과 점검 룰의 0 갈래(빈틈은 늘지 못한다) ·
            // 악성코드 룰의 두 자리(이 룰이 보지 않는 것 · 위협별 안내의 못 보는 것) · 메뉴 줄 80칸 이상 경고(실패 아님).
            .and_then(|()| rulerecords::run(&root)),
        // VM 검증용 격리 컨테이너. 격리물을 **만드는** 것은 P6 의 몫이라
        // 제품 CLI 에 넣지 않고 개발 도구 쪽에 둔다.
        Some("fixture") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            fixture::run(&args)
        }
        // 파서 퍼징. **시드가 인자인 이유는 재현 때문이다** — 실패 보고에
        // 시드가 없으면 다시 만들어 낼 수 없고, 그런 보고는 쓸모가 없다.
        Some("fuzz") => {
            let arg = |name: &str, default: u64| -> u64 {
                std::env::args()
                    .skip_while(|a| a != name)
                    .nth(1)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(default)
            };
            fuzz::run(&root, arg("--seed", 0x5EED), arg("--millis", 2_000))
        }
        // 룰 실측 (G9). **`all` 에 넣지 않는다** — 검체는 저장소 밖에 있고,
        // 없을 때 조용히 넘어가게 만들면 "재 봤다" 와 "잴 것이 없었다" 가
        // 같아진다. 사람이 검체 경로를 대고 릴리스 전에 돌리는 게이트다.
        Some("yara") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            yara::run(&args)
        }
        // 청정 코퍼스 스냅샷 만들기. **`all` 에 넣지 않는다** — 실기기에서
        // 뜬 파일이 있어야 하고, 없을 때 조용히 넘어가면 "코퍼스를 늘렸다" 와
        // "늘릴 것이 없었다" 가 같아진다.
        Some("corpus") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            corpus::run(&args)
        }
        // 플러그인 서명. **`all` 에 넣지 않는다** — 개인키가 있어야 하고,
        // 없을 때 조용히 넘어가면 "서명했다" 와 "서명할 수 없었다" 가 같아진다.
        // 배포 꾸러미. **`all` 에 넣지 않는다** — 서명된 플러그인과 빌드된
        // 바이너리가 있어야 하고, 없을 때 조용히 넘어가면 "꾸러미를 만들었다" 와
        // "만들 것이 없었다" 가 같아진다.
        Some("package") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            package::run(&root, &args)
        }
        Some("threats") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            threats::run(&root, &args)
        }
        Some("sign") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            sign::run(&args)
        }
        // 코드서명한 실행 파일이 지은 그 파일에 서명만 더한 것인가. `static` 처럼 산출물이 있어야 해 `all` 에 넣지
        // 않는다 — 배포 잡의 둘째 걸음이 부른다.
        Some("codesign") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            codesign::run(&args)
        }
        // 콘솔 화면의 정규화 diff. 화면을 바꾸는 회차의 안전망이라 `all` 에 넣지
        // 않는다 — 캡처는 실기기·컨테이너에서 받는 것이고 빌드 게이트가 아니다.
        Some("console-diff") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            console::diff(&root, &args)
        }
        Some("console-normalize") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            console::normalize_cmd(&args)
        }
        // `all` 에도 들어 있다. 여기 따로 두는 것은 다른 문서를 대 볼 수 있게.
        Some("screens") => screens::run(&root),
        Some("console-doc") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            console::doc(&root, &args)
        }
        // `all` 에도 들어 있다. 여기 따로 두는 것은 올리기 전의 영어 재캡처를 대 보고(`<캡처>…`) 줄마다 갈래와
        // 항목의 셈을 보려고(`--list` — 재캡처 뒤 표의 기대 셈을 고칠 때).
        Some("console-en") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            console_en::run(&root, &args)
        }
        // `all` 에도 들어 있다. 여기 따로 두는 것은 허용 표를 고칠 때 항목마다 셈과 리터럴을 보려고(`--list`).
        Some("console-pairs") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            console_pairs::run(&root, &args)
        }
        Some(other) => Err(format!("알 수 없는 작업: {other}")),
        // 하위 명령을 모두 적는다 — 1.21.1 까지는 `threats` 와 `sign` 의 `companion` · `allowlist` 가 빠졌고,
        // 줄 잇기(`\`)가 빠진 줄은 소스의 들여쓰기가 그대로 찍혔다.
        None => Err(
            "사용법: cargo xtask <arch|trace|schema|guide|snapshots|exam-apply|net-criteria|\
             ps1-vars|threats|all> [--write]\n  \
             cargo xtask threats [--check | --write | --print [--lang ko|en] | --dirs <windows|linux>]\n  \
             cargo xtask contract [--base <ref>]\n  \
             cargo xtask plugin-lock [--base <ref>]\n  \
             cargo xtask lifecycle [--base <ref>]\n  \
             cargo xtask fragments [--base <ref>]\n  \
             cargo xtask changes --since <ref> [--head <ref>] [--lang ko|en]\n  \
             cargo xtask views <--check|--write> [--releases <파일>]\n  \
             cargo xtask metrics [--state-dir <디렉터리>] [--lang ko|en]\n  \
             cargo xtask static <바이너리 경로>...\n  \
             cargo xtask pe-flags <실행 파일>...\n  \
             cargo xtask codesign <서명 전 실행 파일> <서명본>\n  \
             cargo xtask exam --dir <플러그인 디렉터리>\n  \
             cargo xtask corpus --in <collect 결과> --label <이름> --out corpus/clean\n  \
             cargo xtask fuzz [--seed <수>] [--millis <대상마다 ms>]\n  \
             cargo xtask fixture --out <파일> --dest-prefix <VM 경로> [--passphrase-out <파일>] \
             [--org-secret-out <파일>] [--journal-out <파일>]\n  \
             cargo xtask yara --rules <룰 디렉터리> --scan <디렉터리>... --expect <match|clean> \
             [--rule <이름>] [--ext js] [--max-bytes <수>] [--list <수>]\n  \
             cargo xtask console-diff <이번 캡처>...\n  \
             cargo xtask console-normalize <캡처>...\n  \
             cargo xtask console-doc [<문서>]\n  \
             cargo xtask console-en [--list] [<영어 캡처>...]\n  \
             cargo xtask console-pairs [--list]\n  \
             cargo xtask screens\n  \
             cargo xtask shots --from <받은 폴더> [--out <폴더>]\n  \
             cargo xtask leaks [--preview] [--list]\n  \
             cargo xtask package --plugin <플러그인 디렉터리> [--plugin <또 하나> …] --bin <실행 파일> \
             --out <꾸러미 폴더> --public-key <공개키>\n  \
             cargo xtask sign <keygen|plugin|companion|revocations|allowlist> … (cargo xtask sign 이 자세히)"
                .to_string(),
        ),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("실패: {msg}");
            ExitCode::FAILURE
        }
    }
}
