//! 창을 닫기 전 기다림 · 버전 · 사용법 · 모든 명령과 옵션 · 자체 점검(2026-11-17 에 main.rs 에서 옮겼다).

use super::*;

pub(super) fn wait_before_closing() {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return;
    }
    let lang = ui().lang;
    // stdout 은 화면의 결과이고 이 줄은 화면을 붙잡는 장치다 — stderr 로 낸다.
    // 그래야 `remedy > 화면.txt` 로 갈무리한 파일에 프롬프트가 섞이지 않는다.
    screen_errln!();
    // 리눅스(SSH · 콘솔)에는 닫힐 창이 없다 — 끝낸다고 말한다.
    screen_err!(
        "{}",
        if cfg!(windows) {
            lang.t(
                "이 창을 닫으려면 Enter 를 누르십시오. ",
                "Press Enter to close this window. ",
            )
        } else {
            lang.t("끝내려면 Enter 를 누르십시오. ", "Press Enter to exit. ")
        }
    );
    use std::io::Write;
    std::io::stderr().flush().ok();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

/// `--version` — 첫 줄은 `<제품> <엔진 버전> (remedy)` 그대로이고, 꾸러미에 룰 버전이 있으면 그 아래 줄에
/// 적는다(`menu::version_rules_line`).
pub(super) fn print_version() {
    let lang = ui().lang;
    outln!(
        "{} {} (remedy)",
        remedy_core::report::brand::product(lang),
        env!("CARGO_PKG_VERSION")
    );
    if let Some(line) = menu::version_rules_line(lang) {
        outln!("{line}");
    }
}

/// 사용법 화면.
///
/// # 왜 스트림이 인자인가
///
/// **일부러 부른 사용법은 결과이고, 오류에 딸려 나온 사용법은 오류다.**
/// `--help` 를 친 사람이 `remedy --help > 화면.txt` 로 갈무리하려 하면 stderr 로
/// 나가는 화면은 빈 파일을 남긴다 — 지원 담당자가 가장 먼저 시키는 동작이
/// 실패한다. 반대로 `알 수 없는 명령` 뒤의 사용법까지 stdout 으로 보내면
/// 무인 배포의 파이프에 오류 본문이 섞인다.
///
/// 그래서 부르는 자리가 정한다.
pub(super) fn usage(stderr: bool) {
    // 본문은 `say!` 하나로만 쓴다 — 스트림은 이 매크로가 정한다.
    macro_rules! say {
        () => {
            $crate::tee::emit(stderr, String::new())
        };
        ($($arg:tt)*) => {
            $crate::tee::emit(stderr, format!($($arg)*))
        };
    }
    let lang = ui().lang;
    let d = remedy_sdk::i18n::deco();
    say!(
        "{} {}",
        remedy_core::report::brand::product(lang),
        env!("CARGO_PKG_VERSION")
    );
    say!("{}", d.rule());
    say!();
    match lang {
        remedy_sdk::i18n::Lang::Ko => {
            say!("사용법");
            say!("  remedy run --plugin <plugin.yaml> [--yes]       검사하고 치료합니다");
            say!("  remedy run --plugin <plugin.yaml> --dry-run     검사만 하고 아무것도 바꾸지 않습니다");
            say!("  remedy restore --list                            되돌릴 수 있는 회차를 보여 줍니다");
            say!("  remedy restore --run <run_id> [--yes]           치료를 되돌립니다");
            say!("  remedy --help-all                               모든 명령과 옵션");
            say!();
            if cfg!(windows) {
                say!("  관리자 권한으로 실행해야 합니다. 없으면 시작하지 않고 종료 코드 5 를 냅니다.");
            } else {
                say!(
                    "  root 권한으로 실행해야 합니다. 없으면 시작하지 않고 종료 코드 5 를 냅니다."
                );
            }
            say!("  --yes 없이 실행하면 계획을 보여 주고 승인을 기다립니다.");
            say!();
            say!("옵션");
            say!("  --lang ko|en   출력 언어 (PC 가 한국어면 한국어, 아니면 영어 · REMEDY_LANG 으로도)");
            say!("  --ascii        장식 문자를 ASCII 로 (한글을 못 그리는 터미널)");
            say!("  --verbose      자세한 진단 출력");
        }
        remedy_sdk::i18n::Lang::En => {
            say!("Usage");
            say!("  remedy run --plugin <plugin.yaml> [--yes]       scan and treat");
            say!("  remedy run --plugin <plugin.yaml> --dry-run     scan only, change nothing");
            say!("  remedy restore --list                            list the runs that can be undone");
            say!("  remedy restore --run <run_id> [--yes]           undo a treatment");
            say!("  remedy --help-all                               every command and option");
            say!();
            if cfg!(windows) {
                say!("  Run as Administrator. Without it nothing starts and the exit code is 5.");
            } else {
                say!("  Run as root. Without it nothing starts and the exit code is 5.");
            }
            say!("  Without --yes the plan is shown and approval is awaited.");
            say!();
            say!("Options");
            say!("  --lang ko|en   output language (Korean on a Korean PC, else English; REMEDY_LANG also works)");
            say!("  --ascii        ASCII-only decorations (terminals without Unicode fonts)");
            say!("  --verbose      detailed diagnostics");
        }
    }
    // ── 종료 코드는 여기 없다 ────────────────────────────────────
    //
    // **이 표의 독자는 무인 배포를 짜는 사람이다.** 첫 화면 34줄 중 9줄이 그
    // 표였고, 받아서 더블클릭한 사람에게 `6  관측 불완전 — '위협 없음' 을 말할
    // 수 없다` 는 읽을 수 없는 문장이다.
    //
    // **숨기지 않고 어디 있는지 말한다.** 조용히 빼면 그 표를 알던 사람이
    // 없어졌다고 생각한다.
    say!();
    say!(
        "{}",
        lang.t(
            "종료 코드 여덟 가지는 `remedy --help-all` 에 있습니다 (무인 배포용).",
            "The eight exit codes are in `remedy --help-all` (for unattended deployment)."
        )
    );
    say!();
    say!("{}", remedy_core::report::brand::copyright());
}

/// 전체 사용법. 개발자·운영자용 명령까지 — 플러그인 작성자와 운영자가 보는 자리이고, 고객 화면이 아니다.
///
/// **두 언어로 나온다**(목표 remedy_언어통일_콘솔안내 D6 · 2026-12-07). 전에는 *"이 화면의 설명은 한국어다"*
/// 라고 두어 영어로 띄워도 67줄이 한국어로 나왔다 — 영어 모드에서 제품 줄의 한글을 0 으로 하려면(L4) 개발자
/// 글도 영어 짝이 있어야 한다. **한국어 화면은 한 바이트도 바꾸지 않았다** — 시험이 두 OS 한국어 기준선의 A9
/// 절과 줄마다 견준다(제품 이름 · 버전 줄은 꼴만 · 리눅스는 기준선처럼 ASCII 로 접은 뒤 · 접기가 가리는 장식은
/// 두 OS 갈래가 권한 줄 하나만 다르다는 단정으로). 한국어 쪽 머리의 *"(설명은 한국어)"* 도 그대로다(한국어로 띄우면 여전히 참이다). 영어
/// 쪽은 그 괄호를 두지 않는다.
pub(super) fn usage_all() {
    // `--help-all` 은 언제나 일부러 부르는 것이라 갈래가 없다. 스트림 규칙은
    // `usage` 의 문서에.
    for line in usage_all_lines(ui().lang, cfg!(windows)) {
        tee::emit(false, line);
    }
}

/// `--help-all` 의 줄을 짓기만 한다 — 내는 것은 [`usage_all`]. 운영체제 갈래를 인자로 받아 시험이 두 OS 의
/// 화면을 한 기계에서 잰다.
pub(super) fn usage_all_lines(lang: remedy_sdk::i18n::Lang, windows: bool) -> Vec<String> {
    let mut lines = Vec::new();
    macro_rules! say {
        () => {
            lines.push(String::new())
        };
        ($($arg:tt)*) => {
            lines.push(format!($($arg)*))
        };
    }
    say!(
        "{} {} (remedy)",
        remedy_core::report::brand::product(lang),
        env!("CARGO_PKG_VERSION")
    );
    say!();
    match lang {
        remedy_sdk::i18n::Lang::Ko => {
            if windows {
                say!("  시스템을 변경하는 명령(collect·scan·run·apply·resume·restore·verify)은");
                say!("  관리자 권한을 요구한다. 없으면 시작하지 않고 종료 코드 5 를 낸다.");
            } else {
                say!("  시스템을 변경하는 명령(collect·scan·run·apply·resume·restore·verify)은");
                say!("  root 권한을 요구한다. 없으면 시작하지 않고 종료 코드 5 를 낸다.");
            }
            say!();
            say!("  run      --plugin <plugin.yaml> [--out-dir <디렉터리>] [apply 와 같은 옵션]");
            say!("           수집부터 치료까지 한 번에.");
            say!("  restore  --list");
            say!("           되돌릴 수 있는 회차를 보여 준다. 키 없이 헤더만 읽는다.");
            say!("  restore  (--run <run_id> | --container <파일>) [--entry <id>]... [--yes]");
            say!("           [--extract-to <디렉터리>] [--passphrase-file <파일>]");
            say!("           [--org-key-file <파일>] [--state-dir <디렉터리>] [--events <파일>]");
            say!("           --yes 없이는 계획만 보인다. 복원할 수 없는 항목을");
            say!("           복원 전에 목록으로 고지한다.");
            say!("           --extract-to 는 원래 경로가 아니라 지정한 폴더로 내보낸다.");
            say!("           제자리 복원은 원래 머신에서만 보장된다.");
            say!("  scan     --plugin <plugin.yaml> --out-dir <디렉터리> [--config <설정.yaml>]");
            say!("  scan     --plugin <네트워크 점검 룰> --out-dir <디렉터리> --url <주소>...");
            say!("           [--consent y|n] [--cacert <파일>]");
            say!("           바깥의 서버를 본다(network: url · kex). remedy 는 통신하지 않는다 — 서명을");
            say!(
                "           확인한 remedy-net 을 띄워 맡기고 종료 코드만 받는다. 권한이 필요 없다."
            );
            say!("           kex 의 주소는 https://호스트[:포트] · 호스트[:포트](TLS) · ssh://호스트[:포트](SSH) ·");
            say!("           사설 대역(예: 10.0.0.0/24 · ssh://10.0.0.0/24) · '@목록파일' 이고");
            say!("           --cacert 는 url 만 받는다.");
            say!("  apply    --plan <파일> [--yes] [--dry-run] [--events <파일|->]");
            say!(
                "           [--state-dir <디렉터리>] [--passphrase-file <파일>] [--org-public-file <파일>]"
            );
            say!("           [--config <설정.yaml>]");
            say!("           실제로 파일을 바꾸는 명령은 이것뿐이다. --yes 없이");
            say!("           터미널이 아니면 거절한다 — 승인할 사람이 없기 때문이다.");
            say!("           수행 전에 이 기계의 보호 목록과 상한(--config, 없으면 기본값)으로");
            say!("           계획을 다시 검사한다. 걸리면 아무것도 바꾸지 않는다.");
            say!("  verify   --plugin <plugin.yaml> [--run <run_id>] [--state-dir <디렉터리>]");
            say!("           [--out <파일>]");
            say!("           재수집 + 재평가. 경로가 비었는지가 아니라 판정이");
            say!("           다시 나오는지 확인한다.");
            say!("  resume   [--run <run_id>] [--state-dir <디렉터리>] [--yes]");
            say!("           [--plugin <plugin.yaml>] [--config <설정.yaml>]");
            say!("           저장된 계획을 이어 실행한다. 절대 재스캔하지 않는다 —");
            say!("           사용자가 승인한 것과 다른 일이 벌어지면 안 되기 때문이다.");
            say!("           계획이 재부팅 뒤 재평가를 원하면 --plugin 이 있어야 그것을 건다.");
            say!("           계획을 --config 로 만들었다면 같은 --config 를 준다 — apply 와 같은");
            say!("           다시 검사가 그 상한을 쓴다.");
            say!("  support-bundle --run <run_id> [--state-dir <디렉터리>] [--out <디렉터리>]");
            say!("           신고에 붙일 파일을 한 폴더로 모은다. 담은 항목과");
            say!("           '일부러 담지 않은 것' 절을 함께 표시한다. 제출은 사람이 한다.");
            say!();
            say!("  개발자·플러그인 작성자용 (설명은 한국어)");
            say!("  collect  --out <파일> [--root <경로>]... [--plugin <plugin.yaml>]");
            say!("           플러그인 없이 --root 만 주면 진단 모드다.");
            say!("  evaluate --artifacts <파일> --plugin <plugin.yaml> --out <파일>");
            say!("  plan     --scan <파일> --plugin <plugin.yaml> --out <파일> [--config <설정.yaml>]");
            say!("           --plugin 이 없으면 가드만 돌고 Action 은 도출되지 않는다.");
            say!("  plugin lint <plugin.yaml>...");
            say!("           배포 전에 작성자가 직접 돌린다. 참조·정규식·범위·방향 제약.");
            say!(
                "  plugin verify --dir <플러그인 디렉터리> [--public-key <파일>] [--state-dir <디렉터리>]"
            );
            say!("  revocation verify --file <목록> [--public-key <파일>]");
            say!(
                "  revocation import --file <목록> [--state-dir <디렉터리>] [--public-key <파일>]"
            );
            say!("  allowlist  verify --file <목록> [--public-key <파일>]");
            say!(
                "  allowlist  import --file <목록> [--state-dir <디렉터리>] [--public-key <파일>]"
            );
            say!("  selftest | --version");
            say!();
            // **위 사용법에 열 번 넘게 나오는데 설명이 한 줄도 없었다** (2026-10-28 까지).
            // 처음 받은 사람이 `--out-dir` 과 `--state-dir` 을 가르지 못한다 — 하나는
            // 이번 회차의 결과이고 하나는 **격리한 파일 원본과 복원 기록이 있는 폴더**라,
            // 섞어 쓰면 지우고 나서 복원할 수 없다. 공통 옵션 네 개를 여기서 말한다.
            //
            // **처음 쓴 설명은 *"되돌리기가 사는 곳이다"* 였다** (2026-10-28 에 고쳤다).
            // 폴더를 의인화하고(비유), 동작을 주어로 세우고(명사화), `저널` 이라는 엔진
            // 낱말을 썼다 — 업계 화면은 *"무엇이 있는 폴더"* 라고 쓴다. 사용자가 읽고
            // 짚었다: 주어는 **격리된 파일과 복원 기록**이다.
            say!("  자주 쓰는 옵션");
            say!("  --plugin <파일>     무엇을 찾을지 적은 룰 파일. 이 파일이 없으면");
            say!("                      아무것도 탐지하지 않는다 — 탐지 내용은 전부 룰에 있다.");
            say!("  --out-dir <폴더>    이번 회차의 결과를 쓸 폴더. 지워도 된다.");
            say!("  --state-dir <폴더>  격리한 파일 원본과 복원 기록이 있는 폴더. 지우면");
            say!("                      restore 로 복원할 수 없다. 회차마다 바꾸지 말고");
            say!("                      기계마다 한 곳을 정해 쓴다.");
            say!("  --run <회차 번호>   어느 회차를 가리키는지. 치료가 끝나면 화면에");
            say!("                      표시되고, restore --list 로 다시 찾을 수 있다.");
            say!();
            say!("  --lang ko|en   사람이 읽는 출력의 언어. 없으면 REMEDY_LANG, 그것도 없으면");
            say!("                 로케일, 그것도 아니면 영어. 파일 출력은 언제나 UTF-8 이다.");
            say!("  --ascii        장식 문자를 ASCII 로. UTF-8 이 아닌 로케일에서는 자동이다.");
            say!("  --verbose      룰 진단·산출 파일 경로 같은 자세한 출력.");
            say!("  --status-file <파일>");
            say!("                 이 호출의 끝(종료 코드 · 원인 · 실행 번호)을 JSON 한 줄로");
            say!("                 쓴다. 상태 폴더 안 · 다른 옵션의 파일은 받지 않는다.");
            say!();
            say!("종료 코드:");
        }
        // 같은 정보를 같은 차례로. 낱말은 README · `usage` 의 영어 갈래 · 메뉴(*Collect what to attach to a
        // report*) · `restore` 화면 · SECURITY.md 의 영어를 따른다. 자리 표시는 영어로(`<디렉터리>` →
        // `<dir>` · `<폴더>` → `<folder>` · `<회차 번호>` → `<run_id>`).
        remedy_sdk::i18n::Lang::En => {
            say!(
                "  Commands that change the system (collect·scan·run·apply·resume·restore·verify)"
            );
            if windows {
                say!("  must be run as Administrator. Without it nothing starts and the exit code is 5.");
            } else {
                say!("  must be run as root. Without it nothing starts and the exit code is 5.");
            }
            say!();
            say!("  run      --plugin <plugin.yaml> [--out-dir <dir>] [same options as apply]");
            say!("           From collection to treatment in one go.");
            say!("  restore  --list");
            say!("           Lists the runs that can be undone. Reads only the headers; no key is needed.");
            say!("  restore  (--run <run_id> | --container <file>) [--entry <id>]... [--yes]");
            say!("           [--extract-to <dir>] [--passphrase-file <file>]");
            say!("           [--org-key-file <file>] [--state-dir <dir>] [--events <file>]");
            say!("           Without --yes it only shows the plan. Items that cannot be restored");
            say!("           are listed before anything is restored.");
            say!(
                "           --extract-to writes to the given folder instead of the original paths."
            );
            say!("           In-place restore is only guaranteed on the original machine.");
            say!("  scan     --plugin <plugin.yaml> --out-dir <dir> [--config <config.yaml>]");
            say!("  scan     --plugin <remote check rule> --out-dir <dir> --url <address>...");
            say!("           [--consent y|n] [--cacert <file>]");
            say!("           Checks servers outside this machine (network: url · kex). remedy does not");
            say!("           communicate — it starts the signature-checked remedy-net to do it and gets");
            say!("           back only the exit code. It needs no Administrator or root rights.");
            say!("           kex takes https://host[:port] · host[:port] (TLS) · ssh://host[:port] (SSH) ·");
            say!(
                "           private ranges (e.g. 10.0.0.0/24 · ssh://10.0.0.0/24) · '@<list file>';"
            );
            say!("           --cacert applies to url only.");
            say!("  apply    --plan <file> [--yes] [--dry-run] [--events <file|->]");
            say!("           [--state-dir <dir>] [--passphrase-file <file>] [--org-public-file <file>]");
            say!("           [--config <config.yaml>]");
            say!("           This is the only command that actually changes files. Without --yes");
            say!("           it refuses when not run in a terminal — there is no one to approve.");
            say!("           Before acting it re-checks the plan against this machine's protected");
            say!("           list and limits (--config, or the defaults). If the plan fails the check,");
            say!("           nothing is changed.");
            say!("  verify   --plugin <plugin.yaml> [--run <run_id>] [--state-dir <dir>]");
            say!("           [--out <file>]");
            say!("           Collects and evaluates again. Checks whether the verdict comes up again,");
            say!("           not whether the paths are empty.");
            say!("  resume   [--run <run_id>] [--state-dir <dir>] [--yes]");
            say!("           [--plugin <plugin.yaml>] [--config <config.yaml>]");
            say!("           Continues a saved plan. It never scans again — nothing other");
            say!("           than what the user approved may happen.");
            say!("           If the plan asks for a re-evaluation after reboot, it is scheduled");
            say!("           only when --plugin is given.");
            say!(
                "           If the plan was made with --config, give the same --config — the same"
            );
            say!("           re-check as in apply uses those limits.");
            say!("  support-bundle --run <run_id> [--state-dir <dir>] [--out <dir>]");
            say!("           Collects what to attach to a report into one folder. Shows the items");
            say!(
                "           included together with a 'Deliberately left out' section. remedy does"
            );
            say!("           not submit it; you do.");
            say!();
            say!("  For developers and rule authors");
            say!("  collect  --out <file> [--root <path>]... [--plugin <plugin.yaml>]");
            say!("           With only --root and no plugin, it runs in diagnostic mode.");
            say!("  evaluate --artifacts <file> --plugin <plugin.yaml> --out <file>");
            say!("  plan     --scan <file> --plugin <plugin.yaml> --out <file> [--config <config.yaml>]");
            say!("           Without --plugin only the guards run and no Action is derived.");
            say!("  plugin lint <plugin.yaml>...");
            say!(
                "           Authors run it themselves before publishing. Checks references, regexes,"
            );
            say!("           ranges and direction constraints.");
            say!("  plugin verify --dir <plugin dir> [--public-key <file>] [--state-dir <dir>]");
            say!("  revocation verify --file <list> [--public-key <file>]");
            say!("  revocation import --file <list> [--state-dir <dir>] [--public-key <file>]");
            say!("  allowlist  verify --file <list> [--public-key <file>]");
            say!("  allowlist  import --file <list> [--state-dir <dir>] [--public-key <file>]");
            say!("  selftest | --version");
            say!();
            say!("  Common options");
            say!("  --plugin <file>       The rule file that says what to look for. Without it,");
            say!("                        nothing is detected — what to detect is defined");
            say!("                        entirely by the rule.");
            say!("  --out-dir <folder>    Folder for this run's results. Safe to delete.");
            say!("  --state-dir <folder>  Folder holding the originals of quarantined files and");
            say!("                        the treatment records. If it is deleted, restore cannot");
            say!("                        bring the files back. Do not change it per run — pick");
            say!("                        one per machine.");
            say!(
                "  --run <run_id>        Which run it refers to. Shown on screen when a treatment"
            );
            say!("                        ends, and can be found again with restore --list.");
            say!();
            say!("  --lang ko|en   Language of the output people read. If absent, REMEDY_LANG;");
            say!("                 if that is absent too, the locale; otherwise English.");
            say!("                 File output is always UTF-8.");
            say!(
                "  --ascii        ASCII-only decorations. Automatic in a locale that is not UTF-8."
            );
            say!(
                "  --verbose      Detailed output such as rule diagnostics and output file paths."
            );
            say!("  --status-file <file>");
            say!("                 Writes how this call ended (exit code, reason, run) as one");
            say!("                 line of JSON. Refuses a path inside the state folder or");
            say!("                 another option's file.");
            say!();
            say!("Exit codes:");
        }
    }
    for e in remedy_sdk::artifact::ExitCode::ALL {
        say!("  {}  {}", e.code(), e.meaning_in(lang));
    }
    lines
}

pub(super) fn selftest() -> End {
    let t = remedy_core::self_test();
    let report = selftest_lines(
        &t.linked,
        t.yara.compiled,
        t.yara.matched,
        t.target,
        ui().lang,
    );
    for line in report {
        outln!("{line}");
    }

    // 계약 밖 명령이다 — 실패는 지금처럼 3 이고, 상태 파일에는 그 번호의 원인과 이 명령의 낱말을 싣는다.
    if t.ok() {
        outln!("selftest OK");
        End::new(Reason::Done, None)
    } else {
        errln!("selftest FAILED");
        End::new(Reason::Partial, Some("selftest"))
    }
}

/// `selftest` 의 보고 줄 — 링크된 크레이트 · YARA 스파이크 · 빌드 타깃. 끝의 `selftest OK` · `FAILED` 는 두
/// 언어가 같아 [`selftest`] 가 낸다. 값을 인자로 받아 시험이 기준선의 J 절과 견준다.
pub(super) fn selftest_lines(
    linked: &[&str],
    compiled: bool,
    matched: bool,
    target: &str,
    lang: remedy_sdk::i18n::Lang,
) -> Vec<String> {
    let mut lines = Vec::with_capacity(linked.len() + 3);
    match lang {
        remedy_sdk::i18n::Lang::Ko => lines.push(format!("링크된 크레이트 {}종", linked.len())),
        remedy_sdk::i18n::Lang::En => lines.push(format!("Linked crates: {}", linked.len())),
    }
    lines.extend(linked.iter().map(|name| format!("  {name}")));
    match lang {
        remedy_sdk::i18n::Lang::Ko => {
            lines.push(format!(
                "YARA 스파이크: compiled={compiled} matched={matched}"
            ));
            lines.push(format!("빌드 타깃: {target}"));
        }
        remedy_sdk::i18n::Lang::En => {
            lines.push(format!("YARA spike: compiled={compiled} matched={matched}"));
            lines.push(format!("Build target: {target}"));
        }
    }
    lines
}

// ─────────────────────────────────────────────────────── 인자
