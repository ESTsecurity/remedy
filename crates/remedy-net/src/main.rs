//! `remedy-net` — ESTsecurity 전용백신의 동반 모듈. 네트워크가 필요한 점검을 맡는 별도 바이너리다.
//!
//! # 왜 본체와 따로인가
//!
//! 본체 `remedy` 는 관리자 권한으로 지우고 되돌리는 바이너리라, **통신하지 못한다는 것을 남이 확인할 수
//! 있게** 해 두었다 — 배포본의 임포트를 `cargo xtask static` 이 전수 검사한다(설계-01 D9). 원격 확인 ·
//! 이미지 · 컨테이너처럼 네트워크가 필요한 점검은 그 성질을 건드리지 않도록 이 바이너리에 둔다. 본체는
//! 이 크레이트를 **링크하지 않는다.** 그 선은 설계-04 §1 의 금지 표를 `cargo xtask arch` 가 지킨다 —
//! 본체 → 이 크레이트 · 이 크레이트 → 파괴 경로 · 본체 → 네트워크 크레이트.
//!
//! # 누가 띄우는가 (2026-11-10)
//!
//! 사용자는 `remedy` 하나만 실행한다. 고른 룰이 네트워크 점검이면(`network: url` · `kex`) 본체가 **서명을 확인한 뒤**
//! 이 프로그램을 띄우고, 네트워크를 쓴다는 것을 먼저 알린다. 이 프로그램은 약관을 보이고 동의를 받고,
//! 주소를 묻고(`--ask`), 점검하고, 결과를 화면과 파일에 남긴다. 본체는 종료 코드만 받는다 — 여기서 나온
//! 것으로 본체가 무엇을 바꾸는 길은 없다. 이 프로그램을 따로 띄워도 같은 일을 한다.
//!
//! # 결과 계약
//!
//! 종료 코드는 **본체의 표**(`docs/operator.md` §3 · [`ExitCode`])를 그대로 쓴다 — 본체가 그 코드를 자기
//! 것으로 돌려주고, 무인 배포 스크립트가 두 바이너리를 같은 코드로 읽는다. 판정 어휘는 *양호 · 취약 ·
//! 확인 필요* 이고 [`Outcome`] 이 그 대응이다.
//!
//! 점검 명령은 넷이다 — `url`(웹서버 응답 헤더) · `kex`(서버의 TLS · SSH 키 교환 · 1.33.0) · `image`(이미지 파일) ·
//! `container`(이 기계의 컨테이너 엔진). 본체가 띄우는 것은 `url` · `kex` 이고, `image` · `container` 는 이 프로그램을
//! 직접 실행한다. 명령의 코드는 라이브러리 쪽(`src/lib.rs`)에 있다.
//!
//! [`ExitCode`]: remedy_sdk::artifact::ExitCode
#![forbid(unsafe_code)]

use remedy_net::text::ascii_safe;
use remedy_net::Outcome;
use remedy_report::brand;
use remedy_sdk::i18n::{self, Lang};

/// 명령줄 어디에 와도 되는 것 — 본체(`remedy`)와 같은 규칙이다.
struct Global {
    rest: Vec<String>,
    lang: Option<String>,
    ascii: Option<bool>,
}

fn split_global(args: Vec<String>) -> Global {
    let mut rest = Vec::with_capacity(args.len());
    let mut lang = None;
    let mut ascii = None;
    let mut it = args.into_iter().peekable();
    while let Some(a) = it.next() {
        match a.as_str() {
            // 뒤가 옵션이면 값이 빠진 것이다 — 그 옵션을 언어로 먹지 않고 남겨 명령의 해석이 거절하게 한다(본체와
            // 같은 규칙 · `cmdline::tokens`).
            "--lang" if it.peek().is_some_and(|n| n.starts_with("--")) => rest.push(a),
            "--lang" => lang = it.next(),
            "--ascii" => ascii = Some(true),
            _ => rest.push(a),
        }
    }
    Global { rest, lang, ascii }
}

fn main() {
    // 실행 중에 싣는 DLL 은 System32 에서만 찾는다 — 무엇보다 먼저(시작할 때 싣는 DLL 은 `build.rs` 가 링크 때
    // 선언한다). 실패해도 계속한다 — 이 프로그램에는 회차 로그 · `--verbose` 가 없다.
    #[cfg(windows)]
    let _ = remedy_winmods::restrict_dll_search_to_system32();
    // UTF-8 이 아닌 인자는 사용법 오류다 — 본체와 같다(`remedy_sdk::cmdline::utf8_args` 의 주석).
    let raw = match remedy_sdk::cmdline::utf8_args() {
        Ok(raw) => raw,
        Err(bad) => {
            remedy_net::errln!("{}", remedy_sdk::cmdline::not_utf8_message(&bad));
            std::process::exit(i32::from(Outcome::BadInput.exit().code()));
        }
    };
    let g = split_global(raw);
    // 언어 · 장식은 본체와 같은 한 벌이 정한다. 모르는 `--lang` 값은 무시하되 **말한다**.
    let (lang, unknown_lang) =
        i18n::init_from(g.lang.as_deref(), g.ascii, user_locale().as_deref());
    if let Some(v) = unknown_lang {
        remedy_net::errln!(
            "--lang '{v}': 모르는 언어라 무시했습니다 (ko | en) / unknown language, ignored (ko | en)"
        );
    }
    let outcome = run(&g.rest, lang);
    std::process::exit(i32::from(outcome.exit().code()));
}

/// 명령 하나를 돈다. 화면은 여기서 쓰고, 끝난 모양을 돌려준다.
fn run(args: &[String], lang: Lang) -> Outcome {
    match args.first().map(String::as_str) {
        None | Some("--help" | "-h" | "help") => {
            remedy_net::out!("{}", ascii_safe(help(lang)));
            Outcome::Clear
        }
        Some("--version" | "-V" | "version") => {
            remedy_net::outln!("{}", ascii_safe(version_line(lang)));
            Outcome::Clear
        }
        Some("url") => remedy_net::url::run(&args[1..], lang),
        Some("image") => remedy_net::image::run(&args[1..], lang),
        Some("container") => remedy_net::container::run(&args[1..], lang),
        Some("kex") => remedy_net::kex::run(&args[1..], lang),
        Some(other) => {
            let why = lang.pick(
                format!(
                    "알 수 없는 명령입니다: {other} — 쓰는 법은 'remedy-net --help' 로 보십시오."
                ),
                format!("unknown command: {other} — see 'remedy-net --help'."),
            );
            remedy_net::errln!("{}", ascii_safe(why));
            Outcome::BadInput
        }
    }
}

fn version_line(lang: Lang) -> String {
    format!(
        "{} {} (remedy-net)",
        brand::product(lang),
        env!("CARGO_PKG_VERSION")
    )
}

/// 도움말. 명령 설명은 본체의 도움말처럼 해라체다.
fn help(lang: Lang) -> String {
    let ver = env!("CARGO_PKG_VERSION");
    let mut s = String::new();
    s.push_str(&lang.pick(
        format!("{} — 동반 모듈 remedy-net {ver}\n\n", brand::product(lang)),
        format!(
            "{} — companion module remedy-net {ver}\n\n",
            brand::product(lang)
        ),
    ));
    s.push_str(lang.t(
        "본체 remedy 가 하지 않는 점검을 맡는 프로그램이다 — 웹서버 원격 확인 · 서버 키 교환 · 이미지 파일 ·\n\
         컨테이너. 본체는 통신하지 않는다 — 네트워크 점검 항목을 고르면 remedy 가 이 프로그램을 실행해 맡기고,\n\
         종료 코드만 받는다. image · container 는 이 프로그램을 직접 실행한다.\n\n",
        "Runs the checks the main program (remedy) does not do — remote web server checks, server key exchanges,\n\
         image files and containers. remedy does not communicate — when a network check is picked, remedy\n\
         starts this program and takes only its exit code. image and container are run directly with this\n\
         program.\n\n",
    ));
    s.push_str(lang.t("쓰는 법:\n", "Usage:\n"));
    s.push_str(lang.t(
        "  remedy-net url URL ...         웹서버 응답 헤더의 PHP 버전을 PHP2Shell 수정 버전과 견준다\n\
         \x20 remedy-net kex 주소 ...        서버의 TLS · SSH 키 교환이 양자 내성 암호(PQC)를 쓰는지 잰다\n\
         \x20 remedy-net image 파일 ...      이미지 파일의 PHP · Node.js · Apache 를 수정 버전 · 공식 빌드와 견준다\n\
         \x20 remedy-net container ID ...    실행 중인 컨테이너의 PHP · Node.js · Apache 를 같은 기준과 견준다\n\
         \x20 remedy-net <명령> --help       그 명령의 옵션\n\
         \x20 remedy-net --help              이 도움말\n\
         \x20 remedy-net --version           버전\n\
         \x20 --lang ko|en                   출력 언어 (REMEDY_LANG 으로도)\n\
         \x20 --ascii                        기호를 ASCII 로\n\n",
        "  remedy-net url URL ...         compare the PHP version in a web server's response headers with\n\
         \x20                                the PHP2Shell fixed versions\n\
         \x20 remedy-net kex ADDRESS ...     check whether a server's TLS · SSH key exchange uses\n\
         \x20                                post-quantum cryptography\n\
         \x20 remedy-net image FILE ...      compare PHP, Node.js and Apache in image files with the fixed\n\
         \x20                                versions and official builds\n\
         \x20 remedy-net container ID ...    compare PHP, Node.js and Apache in running containers with the\n\
         \x20                                same criteria\n\
         \x20 remedy-net <command> --help    options of that command\n\
         \x20 remedy-net --help              this help\n\
         \x20 remedy-net --version           version\n\
         \x20 --lang ko|en                   output language (REMEDY_LANG also works)\n\
         \x20 --ascii                        ASCII symbols only\n\n",
    ));
    s.push_str(lang.t(
        "종료 코드 (본체 remedy 와 같은 표):\n",
        "Exit codes (the same table as remedy):\n",
    ));
    for o in Outcome::ALL {
        s.push_str(&format!("  {}  {}\n", o.exit().code(), o.meaning(lang)));
    }
    s.push_str(lang.t(
        "  (kex 는 0 을 적용, 2 를 미적용으로 읽는다)\n",
        "  (for kex, 0 reads as applied and 2 as not applied)\n",
    ));
    s
}

/// 사용자 로케일 이름 — `HKCU\Control Panel\International\LocaleName`, 예: `ko-KR`. 본체가
/// `remedy-platform` 으로 읽는 것과 같은 값이다. 동반 모듈은 그 크레이트를 링크하지 않으므로(설계-04 §1)
/// 여기서 같은 자리를 읽기만 한다. 그 밖의 OS 는 `None` — 거기서는 `LANG` 이 같은 말을 한다.
fn user_locale() -> Option<String> {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        let key = winreg::RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(r"Control Panel\International")
            .ok()?;
        let v: String = key.get_value("LocaleName").ok()?;
        let v = v.trim().to_string();
        (!v.is_empty()).then_some(v)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcomes_sit_on_the_remedy_exit_code_table() {
        // 결과 계약 — 양호 0 · 취약 2 · 확인 필요 6 · 입력 오류와 동의 안 함 4 · 처리 실패 7.
        let codes: Vec<(Outcome, u8)> =
            Outcome::ALL.iter().map(|o| (*o, o.exit().code())).collect();
        assert_eq!(
            codes,
            vec![
                (Outcome::Clear, 0),
                (Outcome::Vulnerable, 2),
                (Outcome::Review, 6),
                (Outcome::BadInput, 4),
                (Outcome::Failed, 7),
            ]
        );
    }

    #[test]
    fn global_flags_may_stand_anywhere() {
        let g = split_global(
            ["version", "--lang", "en", "--ascii"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        );
        assert_eq!(g.rest, vec!["version".to_string()]);
        assert_eq!(g.lang.as_deref(), Some("en"));
        assert_eq!(g.ascii, Some(true));
    }

    #[test]
    fn a_lang_without_its_value_does_not_swallow_the_next_option() {
        // 뒤가 옵션이면 `--lang` 을 남긴다 — 명령의 해석(`cmdline::tokens`)이 값 없음으로 거절한다. 전에는
        // `--out-dir` 같은 옵션을 언어로 먹고 그 값을 주소로 읽었다.
        let words = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let g = split_global(words(&[
            "url",
            "--lang",
            "--out-dir",
            "o",
            "http://a.example/",
        ]));
        assert_eq!(g.lang, None);
        assert_eq!(
            g.rest,
            words(&["url", "--lang", "--out-dir", "o", "http://a.example/"])
        );
        assert_eq!(run(&g.rest, Lang::En), Outcome::BadInput);
    }

    #[test]
    fn help_lists_every_exit_code_in_both_languages() {
        for lang in [Lang::Ko, Lang::En] {
            let h = help(lang);
            for o in Outcome::ALL {
                let line = format!("  {}  {}\n", o.exit().code(), o.meaning(lang));
                assert!(h.contains(&line), "{lang:?} 도움말에 '{line}' 가 없다");
            }
        }
    }

    /// 도움말은 약관을 내지 않는다 — 약관은 점검을 시작할 때 한 번이다(스캐너 시험 bare-help · explicit-help).
    #[test]
    fn help_never_shows_the_terms() {
        for lang in [Lang::Ko, Lang::En] {
            let h = help(lang);
            assert!(!h.contains("약관") && !h.contains("이용 조건") && !h.contains("Terms"));
        }
    }
}
