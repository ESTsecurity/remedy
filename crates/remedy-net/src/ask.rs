//! 점검할 대상을 **물어서** 받는 고리(`--ask`) — 본체(`remedy`)의 메뉴가 이 프로그램을 띄울 때의 길이다.
//!
//! 한 줄에 하나씩 받고 빈 줄이 끝이다. 잘못된 줄은 까닭을 말하고 같은 번호를 다시 묻는다 — 거절 문장은
//! 적은 값을 되풀이하지 않는다(문장은 부르는 쪽의 `check` 가 고른다). 명령마다 묻는 글과 검사만 다르다
//! (`url::ask` · `kex::input`).
//!
//! 이 고리가 내는 줄은 모두 [`ascii_safe`] 를 지난다 — ASCII 모드(`--ascii` · `REMEDY_ASCII`)면 문장에 박힌
//! `—` · `·` 를 `-` · `|` 로 접는다(약관 · 결과 화면과 같다). 1.34.0 까지는 이 고리만 접지 않아 묻는 화면에서
//! 그 기호가 UTF-8 바이트 그대로 나갔다.

use crate::text::ascii_safe;
use remedy_sdk::i18n::Lang;
use std::borrow::Cow;
use std::io::{BufRead, Read, Write};

/// 한 줄의 상한 — 넘는 줄은 주소가 아니다.
const MAX_LINE: u64 = 2048;

/// 묻는 글 — 언어를 고른 뒤의 문장이다.
pub(crate) struct Prompt<'a> {
    /// 첫 줄 — 무엇을 어떻게 적는지.
    pub(crate) intro: &'a str,
    /// 둘째 줄 — 적는 꼴의 예.
    pub(crate) example: &'a str,
    /// 묻는 줄의 이름표 — '주소 1: ' 의 '주소'.
    pub(crate) label: &'a str,
}

/// 줄을 받는다. 하나도 받지 못했으면 빈 목록 — 부르는 쪽이 점검하지 않고 끝낸다. `max` 개까지 받는다.
/// `check` 의 거절 문장은 고정 문장이거나, 줄 번호처럼 지어 낸 문장이다(kex 의 목록 파일 · 코어 1.34.0).
pub(crate) fn lines(
    lang: Lang,
    prompt: &Prompt,
    max: usize,
    check: &dyn Fn(&str) -> Result<(), Cow<'static, str>>,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Vec<String> {
    let _ = writeln!(out, "{}", ascii_safe(prompt.intro.to_string()));
    let _ = writeln!(out, "{}", ascii_safe(prompt.example.to_string()));
    let mut got: Vec<String> = Vec::new();
    while got.len() < max {
        let ask = format!("{} {}: ", prompt.label, got.len() + 1);
        let _ = write!(out, "{}", ascii_safe(ask));
        let _ = out.flush();
        match next_line(lang, input, out) {
            Line::End => break,
            Line::Skipped => {}
            Line::Typed(typed) => match check(&typed) {
                Ok(()) => got.push(typed),
                Err(why) => {
                    let _ = writeln!(out, "  {}", ascii_safe(why.into_owned()));
                }
            },
        }
    }
    if got.len() == max {
        let _ = writeln!(
            out,
            "{}",
            ascii_safe(lang.pick(
                format!("{max}개를 다 받았습니다 — 여기까지 점검합니다."),
                format!("{max} addresses received — checking these.")
            ))
        );
    }
    got
}

enum Line {
    /// 입력이 닫혔거나 빈 줄 — 받기를 끝낸다.
    End,
    /// 너무 긴 줄을 버렸다 — 같은 번호를 다시 묻는다.
    Skipped,
    Typed(String),
}

fn next_line(lang: Lang, input: &mut dyn BufRead, out: &mut dyn Write) -> Line {
    let mut line = String::new();
    let n = (&mut *input)
        .take(MAX_LINE + 1)
        .read_line(&mut line)
        .unwrap_or(0);
    if n == 0 {
        // 입력이 닫혔다 — 끝난 것으로 본다.
        let _ = writeln!(out);
        return Line::End;
    }
    if n as u64 > MAX_LINE && !line.ends_with('\n') {
        discard_line(input);
        let _ = writeln!(
            out,
            "  {}",
            ascii_safe(
                lang.t(
                    "너무 깁니다 — 주소 하나를 한 줄에 적으십시오.",
                    "Too long — type one address per line."
                )
                .to_string()
            )
        );
        return Line::Skipped;
    }
    let typed = line.trim();
    if typed.is_empty() {
        return Line::End;
    }
    Line::Typed(typed.to_string())
}

/// 상한을 넘은 줄의 나머지를 버린다 — 다음 물음이 그 꼬리를 답으로 읽지 않게.
fn discard_line(input: &mut dyn BufRead) {
    loop {
        let mut rest = String::new();
        let n = (&mut *input)
            .take(MAX_LINE)
            .read_line(&mut rest)
            .unwrap_or(0);
        if n == 0 || rest.ends_with('\n') {
            return;
        }
    }
}
