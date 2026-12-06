//! 점검할 주소를 **물어서** 받는다(`--ask`) — 본체(`remedy`)의 메뉴가 이 프로그램을 띄울 때의 길이다.
//!
//! 본체는 주소를 다루지 않는다: 무엇을 점검할지 묻는 것부터 결과까지 이 프로그램이 한다. 한 줄에
//! 하나씩 받고 빈 줄이 끝이다. 잘못된 주소는 까닭을 말하고 같은 번호를 다시 묻는다 — 거절 문장은
//! 적은 주소를 되풀이하지 않는다([`super::input`]).

use super::input::Input;
use super::policy::MAX_URLS;
use crate::ask::{lines, Prompt};
use remedy_sdk::i18n::Lang;
use std::borrow::Cow;
use std::io::{BufRead, Write};

/// 주소를 받는다. 하나도 받지 못했으면 빈 목록 — 부르는 쪽이 점검하지 않고 끝낸다.
pub(crate) fn urls(lang: Lang, input: &mut dyn BufRead, out: &mut dyn Write) -> Vec<String> {
    let prompt = Prompt {
        intro: lang.t(
            "점검할 주소(URL)를 한 줄에 하나씩 적으십시오. 다 적었으면 빈 줄에서 Enter 를 누릅니다 (50개까지).",
            "Type the addresses (URLs) to check, one per line. Press Enter on an empty line when done (up to 50).",
        ),
        example: lang.t(
            "  http:// 또는 https:// 로 시작하게 적습니다 — 예: https://www.example.com/",
            "  Start each with http:// or https:// — e.g. https://www.example.com/",
        ),
        label: lang.t("주소", "URL"),
    };
    let check = |s: &str| {
        Input::parse(s)
            .map(|_| ())
            .map_err(|e| Cow::Borrowed(e.message(lang)))
    };
    lines(lang, &prompt, MAX_URLS, &check, input, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(typed: &str) -> (Vec<String>, String) {
        let mut out = Vec::new();
        let got = urls(Lang::Ko, &mut typed.as_bytes(), &mut out);
        (got, String::from_utf8(out).unwrap())
    }

    #[test]
    fn one_address_per_line_until_an_empty_line() {
        let (got, out) =
            ask("https://a.example/\n  http://b.example:8080/x  \n\nhttps://ignored.example/\n");
        assert_eq!(got, vec!["https://a.example/", "http://b.example:8080/x"]);
        assert!(
            out.contains("주소 1: ") && out.contains("주소 3: "),
            "{out}"
        );
        assert!(!out.contains("주소 4: "));
    }

    #[test]
    fn a_bad_address_is_explained_and_asked_again() {
        let (got, out) = ask("example.com\nfile:///etc/passwd\nhttps://ok.example/\n\n");
        assert_eq!(got, vec!["https://ok.example/"]);
        // 같은 번호를 다시 묻는다 — 잘못 적은 줄이 번호를 먹지 않는다.
        assert_eq!(out.matches("주소 1: ").count(), 3, "{out}");
        assert!(out.contains("http 또는 https"), "{out}");
    }

    /// 거절 줄은 그 주소의 거절 문장 그대로다 — 공용 고리의 거절 꼴이 `Cow` 로 바뀌어도(코어 1.34.0) 화면은 같다.
    #[test]
    fn a_refusal_line_is_the_parse_message_as_is() {
        for typed in ["example.com", "file:///etc/passwd", "https://a.example/#x"] {
            let (got, out) = ask(&format!("{typed}\n\n"));
            assert!(got.is_empty());
            let why = Input::parse(typed).unwrap_err().message(Lang::Ko);
            assert!(out.contains(&format!("주소 1:   {why}\n")), "{out}");
        }
    }

    #[test]
    fn refusals_do_not_echo_what_was_typed() {
        let (got, out) = ask("http://user:MOCK_PASSWORD@a.example/\n\n");
        assert!(got.is_empty());
        assert!(!out.contains("MOCK_PASSWORD"), "{out}");
    }

    #[test]
    fn a_closed_input_ends_the_list() {
        assert_eq!(ask("").0, Vec::<String>::new());
        assert_eq!(ask("https://a.example/").0, vec!["https://a.example/"]);
    }

    #[test]
    fn an_overlong_line_is_dropped_whole() {
        let long = format!(
            "https://a.example/{}\nhttps://b.example/\n\n",
            "x".repeat(5000)
        );
        let (got, out) = ask(&long);
        assert_eq!(got, vec!["https://b.example/"]);
        assert!(out.contains("너무 깁니다"), "{out}");
    }

    #[test]
    fn at_most_fifty_are_taken() {
        let typed: String = (0..60)
            .map(|i| format!("https://a.example/{i}\n"))
            .collect();
        let (got, out) = ask(&typed);
        assert_eq!(got.len(), 50);
        assert!(out.contains("50개를 다 받았습니다"), "{out}");
    }
}
