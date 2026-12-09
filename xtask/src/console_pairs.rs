//! `cargo xtask console-pairs` — **화면 문자열에 영어 짝이 빠졌는가**(언어 통일 목표의 L5 b).
//!
//! # 무엇을 막는가
//!
//! `console-en`(L5 a)은 커밋된 영어 기준선 둘만 본다 — 캡처가 부르지 않는 화면(거절 사유 · 쓰기 실패 · 드문 갈래)에 새
//! 한국어 문구가 들어와도 울지 않는다. 2026-12-09 에 제품 소스의 한글 리터럴을 다 훑어 보니 기준선 밖에서 영어 화면에 닿는
//! 한국어가 91자리(재고 9 · 82)였다. 이 검사는 *"제품 소스에 영어 짝 없는 한글 리터럴이 새로 들어왔는가"* 를 본다. 커밋된
//! 소스와 표만 읽어 아무 데서나 돈다(`all` 에도 있다).
//!
//! # 리터럴을 네 갈래로 가른다
//!
//! 제품 크레이트(`crates/*/src` — `third_party` · `remedy-testkit` 빼고)의 시험 아닌 코드(`*tests.rs` 파일 · `#[cfg(test)]` ·
//! `#[cfg(all(test, …))]` 의 `mod` 블록 · 부모가 `#[cfg(test)] mod tests;` 로 들이는 `tests/` 폴더 빼고)에서 한글이 든 문자열
//! 리터럴을 찾아, 감싼 호출 사슬로 가른다.
//!
//! | 갈래 | 무엇 |
//! |---|---|
//! | 짝 | 사슬에 [`PAIR`] 호출(`t` · `pick` · `Text::new` · `ko_en`)의 첫 인자가 있다 — 한국어 칸 |
//! | 짝(형식) | 같은 깊이의 다음 인자 · 감싼 호출의 둘째 인자가 한글 없는 문자열이다 · `ko:` 칸이다 |
//! | 내부 | 사슬에 [`INTERNAL`] 호출(`expect` · `panic!` · `assert!` …)이 있다 — 개발자에게만 나간다 |
//! | 그 밖 | 나머지 — **허용 표에 있어야 한다** |
//!
//! 갈래를 가르는 규칙은 2026-12-09 의 훑기(재고를 찾은 것 · 파이썬)를 그대로 옮겼다 — 같은 소스에서 '그 밖' 601 개가 줄 ·
//! 글 그대로 같음을 옮길 때 견줬다. 그 훑기는 `tests/` 폴더 · `cfg(all(test, …))` 블록(둘 다 시험)을 빼지 않았다 — 여기서는 뺀다.
//!
//! # 허용 표 — 함수 단위 · 셈을 묶는다
//!
//! '그 밖' 이 다 빈틈은 아니다 — 기록 파일에만 쓰이는 글 · 대조 열쇠 · `match lang` 으로 고르는 다른 꼴의 짝이 있다. 그런
//! 자리는 [`TABLE`] 에 *파일 · 항목(감싼 `impl` 타입 · `fn` 이름 · `const` 이름) · 리터럴 수 · 갈래 · 까닭* 으로 적는다. 줄 번호를
//! 적지 않으므로 그 함수 밖을 고쳐도 표는 그대로다. 대신 **수가 다르면 실패한다** — 표에 있는 함수에 한국어 리터럴이 하나 늘어도,
//! 짝으로 바뀌어 하나 줄어도 운다(늘었으면 짝을 달고, 줄었으면 표를 줄인다). 표에 없는 함수의 '그 밖' 은 그대로 실패다.
//!
//! 갈래 [`KINDS`]: `짝`(훑기가 못 보는 꼴의 짝 — `match lang` · `if lang == Ko` · `let (ko, en)` …) · `기록`(파일 · 기록에만 —
//! 결과 파일 · 저널 · 생성 문서) · `출력아님`(대조 열쇠 · 입력 낱말 · 조사) · `내부`(화면에 나가지 않는 진단 · 개발 도구 쪽 글) ·
//! `예외`(언어를 정하기 전의 두 말 한 줄).
//!
//! # 실패하면
//!
//! - 새 한국어 문구가 화면에 닿는다 → 영어 짝을 단다(`Lang::pick` · `lang.t` · `Text`) — 한국어 출력은 바이트 그대로.
//! - 화면에 닿지 않는다 → 표에 한 줄을 더한다(까닭과 함께). `cargo xtask console-pairs --list` 가 표 꼴의 줄을 낸다(새 항목은
//!   갈래 · 까닭이 `?` — 채워 넣는다).
//! - 표의 수가 다르다 → 그 함수의 리터럴을 보고 위 둘 중 하나.
//!
//! # 쓰는 법
//!
//! ```text
//! cargo xtask console-pairs          표와 견준다
//! cargo xtask console-pairs --list   '그 밖' 을 항목마다 표 꼴로(판정 없이 끝난다) · 줄마다 자리와 글
//! ```

use crate::console_en::has_hangul;
use std::collections::BTreeMap;
use std::path::Path;

const USAGE: &str = "사용법: cargo xtask console-pairs [--list]";
/// 허용 표 — 저장소 뿌리에서.
pub const TABLE: &str = "xtask/console-pairs.txt";
/// 훑지 않는 크레이트 — 남의 코드 · 시험 도우미.
const SKIP_CRATES: [&str; 2] = ["third_party", "remedy-testkit"];
/// 첫 인자가 한국어 칸인 짝 호출. 이름만 보므로 같은 이름의 다른 함수(`t` 같은 지역 이름)도 짝으로 본다 — 알려진 한계다.
const PAIR: [&str; 4] = ["t", "pick", "Text::new", "ko_en"];
/// 개발자에게만 나가는 호출 — 그 안의 글은 화면 문구가 아니다.
const INTERNAL: [&str; 11] = [
    "expect",
    "panic!",
    "unreachable!",
    "assert!",
    "assert_eq!",
    "assert_ne!",
    "debug_assert!",
    "debug_assert_eq!",
    "todo!",
    "unimplemented!",
    "expect_err",
];
/// 허용 표의 갈래.
const KINDS: [&str; 5] = ["짝", "기록", "출력아님", "내부", "예외"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Str,
    Ident,
    Punct,
}

#[derive(Debug)]
struct Tok {
    kind: Kind,
    text: String,
    /// 글자(char) 위치.
    pos: usize,
}

impl Tok {
    /// 문자열이 아닌 토큰의 글이 `w` 인가 — 문자열 `"{"` 는 괄호가 아니다.
    fn is(&self, w: &str) -> bool {
        self.kind != Kind::Str && self.text == w
    }
}

fn starts(src: &[char], i: usize, s: &str) -> bool {
    s.chars()
        .enumerate()
        .all(|(k, c)| src.get(i + k) == Some(&c))
}

fn ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// `b?r#*"` — 원시 문자열의 여는 자리면 (`#` 수, 글이 시작하는 자리).
fn raw_open(src: &[char], i: usize) -> Option<(usize, usize)> {
    let mut j = match (src.get(i), src.get(i + 1)) {
        (Some('b'), Some('r')) => i + 2,
        (Some('r'), _) => i + 1,
        _ => return None,
    };
    let hashes = src[j..].iter().take_while(|c| **c == '#').count();
    j += hashes;
    (src.get(j) == Some(&'"')).then_some((hashes, j + 1))
}

/// 문자 리터럴(`'a'` · `'\n'` · `'\u{AC00}'`)의 길이.
fn char_lit(src: &[char], i: usize) -> Option<usize> {
    match src.get(i + 1)? {
        '\\' => {
            if src.get(i + 2).is_some_and(|c| *c != '\n') && src.get(i + 3) == Some(&'\'') {
                return Some(4);
            }
            if src.get(i + 2) == Some(&'u') && src.get(i + 3) == Some(&'{') {
                let hex = src[i + 4..]
                    .iter()
                    .take_while(|c| c.is_ascii_hexdigit())
                    .count();
                let close = i + 4 + hex;
                if hex > 0 && src.get(close) == Some(&'}') && src.get(close + 1) == Some(&'\'') {
                    return Some(close + 2 - i);
                }
            }
            None
        }
        '\'' => None,
        _ => (src.get(i + 2) == Some(&'\'')).then_some(3),
    }
}

/// `이름(::이름)*!?` 의 길이 — ASCII 낱말만.
fn ident_len(src: &[char], i: usize) -> Option<usize> {
    if !src.get(i).copied().is_some_and(ident_start) {
        return None;
    }
    let mut j = i + 1;
    loop {
        while src.get(j).copied().is_some_and(ident_char) {
            j += 1;
        }
        if starts(src, j, "::") && src.get(j + 2).copied().is_some_and(ident_start) {
            j += 3;
            continue;
        }
        break;
    }
    if src.get(j) == Some(&'!') {
        j += 1;
    }
    Some(j - i)
}

/// 토큰 — 문자열 · 낱말 · 구두점(한 글자). 주석은 버린다.
fn lex(src: &[char]) -> Vec<Tok> {
    let n = src.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        let c = src[i];
        if starts(src, i, "//") {
            i = src[i..]
                .iter()
                .position(|c| *c == '\n')
                .map_or(n, |p| i + p);
            continue;
        }
        if starts(src, i, "/*") {
            let mut depth = 1;
            i += 2;
            while i < n && depth > 0 {
                if starts(src, i, "/*") {
                    depth += 1;
                    i += 2;
                } else if starts(src, i, "*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if let Some((hashes, start)) = raw_open(src, i) {
            let close: Vec<char> = std::iter::once('"')
                .chain(std::iter::repeat_n('#', hashes))
                .collect();
            let end = (start..n)
                .find(|j| src[*j..].starts_with(&close))
                .unwrap_or(n);
            out.push(Tok {
                kind: Kind::Str,
                text: src[start..end].iter().collect(),
                pos: i,
            });
            i = end + 1 + hashes;
            continue;
        }
        if c == '"' || (c == 'b' && src.get(i + 1) == Some(&'"')) {
            let mut j = i + if c == 'b' { 2 } else { 1 };
            let mut text = String::new();
            while j < n && src[j] != '"' {
                if src[j] == '\\' {
                    text.extend(src[j..(j + 2).min(n)].iter());
                    j += 2;
                } else {
                    text.push(src[j]);
                    j += 1;
                }
            }
            out.push(Tok {
                kind: Kind::Str,
                text,
                pos: i,
            });
            i = j + 1;
            continue;
        }
        if c == '\'' {
            if let Some(len) = char_lit(src, i) {
                i += len;
                continue;
            }
            // 수명(`'a`) — 아니면 한 글자.
            i += match src.get(i + 1) {
                Some(d) if ident_start(*d) => {
                    1 + src[i + 1..].iter().take_while(|c| ident_char(**c)).count()
                }
                _ => 1,
            };
            continue;
        }
        if let Some(len) = ident_len(src, i) {
            out.push(Tok {
                kind: Kind::Ident,
                text: src[i..i + len].iter().collect(),
                pos: i,
            });
            i += len;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        out.push(Tok {
            kind: Kind::Punct,
            text: c.to_string(),
            pos: i,
        });
        i += 1;
    }
    out
}

/// `j` 의 `#[…]` 속성 뒤 자리.
fn after_attr(t: &[Tok], j: usize) -> Option<usize> {
    if !(t.get(j)?.is("#") && t.get(j + 1)?.is("[")) {
        return None;
    }
    let mut depth = 0usize;
    for (i, x) in t.iter().enumerate().skip(j + 1) {
        if x.is("[") {
            depth += 1;
        } else if x.is("]") {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
    }
    None
}

/// `k` 에서 `#[cfg(test)]` · `#[cfg(all(test, …))]` 가 붙은 `mod 이름` 이 선언되면 그 이름의 자리. 속성과 `mod` 사이에는 다른
/// 속성 · 가시성(`pub` · `pub(…)`)만 올 수 있다 — 다른 항목에 붙은 `cfg(test)` 가 뒤의 제품 `mod` 를 삼키지 않게.
/// `any(test, …)` 는 시험 밖에서도 지어지므로 시험이 아니다.
fn test_mod_at(t: &[Tok], k: usize) -> Option<usize> {
    const HEAD: [&str; 6] = ["#", "[", "cfg", "(", "test", ")"];
    const ALL: [&str; 7] = ["#", "[", "cfg", "(", "all", "(", "test"];
    let at = |k: usize, w: &str| t.get(k).is_some_and(|x| x.is(w));
    let head = (0..6).all(|d| at(k + d, HEAD[d]))
        || ((0..7).all(|d| at(k + d, ALL[d])) && (at(k + 7, ",") || at(k + 7, ")")));
    if !head {
        return None;
    }
    let mut j = after_attr(t, k)?;
    loop {
        if at(j, "#") {
            j = after_attr(t, j)?;
        } else if at(j, "pub") {
            j += 1;
            if at(j, "(") {
                j += t[j..].iter().position(|x| x.is(")"))? + 1;
            }
        } else {
            break;
        }
    }
    (at(j, "mod") && t.get(j + 1).is_some_and(|x| x.kind == Kind::Ident)).then_some(j + 1)
}

/// 시험 `mod` 블록 — (시작 위치, 끝 위치).
fn test_spans(t: &[Tok]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for k in 0..t.len() {
        let Some(name) = test_mod_at(t, k) else {
            continue;
        };
        let mut j = name + 1;
        if !t.get(j).is_some_and(|x| x.is("{")) {
            continue;
        }
        let (mut depth, start) = (0usize, t[j].pos);
        while j < t.len() {
            if t[j].is("{") {
                depth += 1;
            } else if t[j].is("}") {
                depth -= 1;
                if depth == 0 {
                    spans.push((start, t[j].pos));
                    break;
                }
            }
            j += 1;
        }
    }
    spans
}

/// 리터럴 원문의 `\u{…}` 만 푼다 — 한글을 이스케이프로 적어도 한글로 센다(`\\` 는 그대로 둔다).
fn unicode_escapes(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '\\' && c.get(i + 1) == Some(&'u') && c.get(i + 2) == Some(&'{') {
            let hex: String = c[i + 3..]
                .iter()
                .take_while(|d| d.is_ascii_hexdigit())
                .collect();
            let close = i + 3 + hex.chars().count();
            if let Some(ch) = (c.get(close) == Some(&'}'))
                .then(|| u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32))
                .flatten()
            {
                out.push(ch);
                i = close + 1;
                continue;
            }
        }
        if c[i] == '\\' && i + 1 < c.len() {
            out.push(c[i]);
            out.push(c[i + 1]);
            i += 2;
            continue;
        }
        out.push(c[i]);
        i += 1;
    }
    out
}

fn last_seg(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// `from` 에서 연 자리의 다음 인자(같은 깊이의 `,` 뒤) 머리가 한글 없는 문자열인가 — 짝의 영어 칸.
fn next_arg_english(t: &[Tok], from: usize, skip: &[&str]) -> bool {
    let mut depth = 0usize;
    let mut j = from + 1;
    while j < t.len() {
        let x = &t[j];
        if x.kind == Kind::Punct && "([{".contains(x.text.as_str()) {
            depth += 1;
        } else if x.kind == Kind::Punct && ")]}".contains(x.text.as_str()) {
            if depth == 0 {
                return false;
            }
            depth -= 1;
        } else if x.is(",") && depth == 0 {
            break;
        }
        j += 1;
    }
    j += 1;
    for _ in 0..4 {
        let Some(x) = t.get(j) else {
            return false;
        };
        if x.kind == Kind::Str {
            return !has_hangul(&x.text);
        }
        if skip.iter().any(|w| x.is(w)) {
            j += 1;
            continue;
        }
        return false;
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    Pair,
    PairForm,
    Internal,
    Other,
}

struct Frame {
    name: String,
    arg: usize,
    at: usize,
}

/// 한글 든 리터럴마다 (토큰 자리, 갈래). 시험 블록 안은 뺀다.
fn classify(t: &[Tok], spans: &[(usize, usize)]) -> Vec<(usize, Class)> {
    let mut stack: Vec<Frame> = Vec::new();
    let mut out = Vec::new();
    for (k, x) in t.iter().enumerate() {
        match x.kind {
            Kind::Punct if "([{".contains(x.text.as_str()) => {
                let mut name = String::new();
                if x.text == "(" && k > 0 && t[k - 1].kind == Kind::Ident {
                    let p = &t[k - 1].text;
                    name = if p.starts_with("self") || p.starts_with("lang") {
                        last_seg(p).to_string()
                    } else {
                        p.clone()
                    };
                }
                stack.push(Frame {
                    name,
                    arg: 0,
                    at: k,
                });
            }
            Kind::Punct if ")]}".contains(x.text.as_str()) => {
                stack.pop();
            }
            Kind::Punct if x.text == "," => {
                if let Some(f) = stack.last_mut() {
                    f.arg += 1;
                }
            }
            Kind::Str if has_hangul(&x.text) || has_hangul(&unicode_escapes(&x.text)) => {
                if spans.iter().any(|(a, b)| *a <= x.pos && x.pos <= *b) {
                    continue;
                }
                let internal = stack.iter().any(|f| {
                    INTERNAL.contains(&f.name.as_str()) || INTERNAL.contains(&last_seg(&f.name))
                });
                let pair = stack.iter().any(|f| {
                    f.arg == 0
                        && (PAIR.contains(&f.name.as_str())
                            || PAIR.contains(&last_seg(&f.name))
                            || f.name.ends_with("Text::new"))
                });
                const SIBLING: [&str; 7] = [
                    "format!",
                    "concat!",
                    "(",
                    "&",
                    "String::from",
                    "to_string",
                    "into",
                ];
                const SECOND: [&str; 5] = ["format!", "concat!", "(", "&", "String::from"];
                let form = next_arg_english(t, k, &SIBLING)
                    || (k >= 2 && t[k - 1].is(":") && t[k - 2].is("ko"))
                    || stack
                        .iter()
                        .any(|f| f.arg == 0 && next_arg_english(t, f.at, &SECOND));
                let class = if internal {
                    Class::Internal
                } else if pair {
                    Class::Pair
                } else if form {
                    Class::PairForm
                } else {
                    Class::Other
                };
                out.push((k, class));
            }
            _ => {}
        }
    }
    out
}

/// `impl` 머리에서 타입 이름 — `impl<T> Trait for Type<T>` 면 `Type`, 아니면 `impl` 뒤의 첫 타입.
fn impl_name(t: &[Tok], k: usize) -> String {
    let mut end = k + 1;
    while end < t.len() && !t[end].is("{") && !t[end].is(";") {
        end += 1;
    }
    let head = &t[k + 1..end.min(t.len())];
    // `impl<…>` 의 제네릭을 건너뛴다 — 그 안의 `->`(`F: Fn() -> T`)의 `>` 는 닫는 꺾쇠가 아니다.
    let mut start = 0;
    if head.first().is_some_and(|x| x.is("<")) {
        let mut depth = 0i32;
        for (p, x) in head.iter().enumerate() {
            if x.is("<") {
                depth += 1;
            } else if x.is(">") && !(p > 0 && head[p - 1].is("-")) {
                depth -= 1;
                if depth == 0 {
                    start = p + 1;
                    break;
                }
            }
        }
    }
    // `Trait for Type` 의 `for` — `where` 뒤(`for<'a>` 같은 HRTB)는 보지 않는다.
    let body = &head[start.min(head.len())..];
    let body = &body[..body
        .iter()
        .position(|x| x.is("where"))
        .unwrap_or(body.len())];
    let from = body.iter().position(|x| x.is("for")).map_or(0, |p| p + 1);
    body[from..]
        .iter()
        .find(|x| x.kind == Kind::Ident && !["dyn", "mut"].contains(&x.text.as_str()))
        .map_or_else(|| "impl".to_string(), |x| last_seg(&x.text).to_string())
}

/// `k` 의 `const` · `static` 이 항목(`const 이름:` · `static mut 이름:`)이면 그 이름 — `*const T` 같은 타입 · `const fn` ·
/// 제네릭 `<const N: usize>` 는 아니다.
fn const_item(t: &[Tok], k: usize) -> Option<String> {
    let prev = k.checked_sub(1).map(|p| &t[p]);
    if prev.is_some_and(|p| p.is("<") || p.is(",") || p.is("*") || p.is("&")) {
        return None;
    }
    let mut n = k + 1;
    if t.get(n).is_some_and(|y| y.is("mut")) {
        n += 1;
    }
    let name = t.get(n).filter(|y| y.kind == Kind::Ident)?;
    t.get(n + 1)
        .is_some_and(|y| y.is(":"))
        .then(|| format!("{} {}", t[k].text, name.text))
}

/// 토큰마다 감싼 항목의 이름 사슬 — `Refusal::message` · `const USAGE` · 파일 최상위는 `-`.
fn item_paths(t: &[Tok]) -> Vec<String> {
    let mut braces: Vec<Option<String>> = Vec::new();
    // (이름, fn 인가, 세운 때의 `(` · `[` 수) — fn 머리 안 `[u8; 4]` 의 `;` 에서 지워지지 않게.
    let mut pending: Option<(String, bool, usize)> = None;
    // (이름, 연 `{` 수, 연 `(` · `[` 수) — `static A: [&str; 1] = …;` 의 타입 안 `;` 에서 끝나지 않게 둘 다 본다.
    let mut konst: Option<(String, usize, usize)> = None;
    let mut groups = 0usize;
    let mut out = Vec::with_capacity(t.len());
    for (k, x) in t.iter().enumerate() {
        let next_ident = t.get(k + 1).filter(|y| y.kind == Kind::Ident);
        match x.kind {
            Kind::Ident => match x.text.as_str() {
                "fn" => {
                    if let Some(name) = next_ident {
                        pending = Some((name.text.clone(), true, groups));
                    }
                }
                // fn 머리 안의 `impl Trait`(인자 · 돌려주는 타입)는 항목이 아니다.
                "impl" if !pending.as_ref().is_some_and(|p| p.1) => {
                    pending = Some((impl_name(t, k), false, groups));
                }
                "mod" | "trait" => {
                    if let Some(name) = next_ident {
                        pending = Some((name.text.clone(), false, groups));
                    }
                }
                "macro_rules!" => {
                    if let Some(name) = next_ident {
                        pending = Some((format!("macro {}", name.text), false, groups));
                    }
                }
                "const" | "static" if konst.is_none() => {
                    if let Some(name) = const_item(t, k) {
                        konst = Some((name, braces.len(), groups));
                    }
                }
                _ => {}
            },
            Kind::Punct if x.text == "{" => braces.push(pending.take().map(|p| p.0)),
            Kind::Punct if x.text == "}" => {
                braces.pop();
                // 안전망 — 상수가 연 자리보다 바깥으로 나왔으면 그 상수는 끝났다.
                if konst.as_ref().is_some_and(|c| braces.len() < c.1) {
                    konst = None;
                }
            }
            Kind::Punct if x.text == "(" || x.text == "[" => groups += 1,
            Kind::Punct if x.text == ")" || x.text == "]" => groups = groups.saturating_sub(1),
            Kind::Punct if x.text == ";" => {
                if pending.as_ref().is_some_and(|p| p.2 == groups) {
                    pending = None;
                }
                if konst
                    .as_ref()
                    .is_some_and(|c| c.1 == braces.len() && c.2 == groups)
                {
                    konst = None;
                }
            }
            _ => {}
        }
        let mut names: Vec<&str> = braces.iter().flatten().map(String::as_str).collect();
        if let Some(c) = &konst {
            names.push(&c.0);
        }
        out.push(if names.is_empty() {
            "-".to_string()
        } else {
            names.join("::")
        });
    }
    out
}

/// '그 밖' 리터럴 하나.
#[derive(Debug, Clone)]
pub struct Hit {
    pub file: String,
    pub item: String,
    pub line: usize,
    pub text: String,
}

/// 파일 하나의 셈.
#[derive(Default, Debug)]
struct Counts {
    pair: usize,
    form: usize,
    internal: usize,
}

fn scan_file(rel: &str, src: &str, counts: &mut Counts, hits: &mut Vec<Hit>) {
    let chars: Vec<char> = src.chars().collect();
    let t = lex(&chars);
    let spans = test_spans(&t);
    let paths = item_paths(&t);
    for (k, class) in classify(&t, &spans) {
        match class {
            Class::Pair => counts.pair += 1,
            Class::PairForm => counts.form += 1,
            Class::Internal => counts.internal += 1,
            Class::Other => {
                let line = chars[..t[k].pos].iter().filter(|c| **c == '\n').count() + 1;
                hits.push(Hit {
                    file: rel.to_string(),
                    item: paths[k].clone(),
                    line,
                    text: t[k].text.clone(),
                });
            }
        }
    }
}

/// 허용 표의 한 줄.
#[derive(Debug)]
struct Row {
    file: String,
    item: String,
    count: usize,
    kind: String,
    why: String,
}

fn parse_table(text: &str) -> Result<Vec<Row>, String> {
    let mut rows: Vec<Row> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let bad = |why: &str| format!("{TABLE}:{}: {why} — '{line}'", n + 1);
        if f.len() != 5 {
            return Err(bad("칸이 다섯(파일 · 항목 · 수 · 갈래 · 까닭)이 아니다"));
        }
        let count: usize = f[2].parse().map_err(|_| bad("수가 숫자가 아니다"))?;
        if count == 0 {
            return Err(bad("수가 0 이다 — 줄을 지운다"));
        }
        if !KINDS.contains(&f[3]) {
            return Err(bad(&format!("갈래는 {} 가운데 하나다", KINDS.join(" · "))));
        }
        if f[4].trim().is_empty() {
            return Err(bad("까닭이 비었다"));
        }
        if rows.iter().any(|r| r.file == f[0] && r.item == f[1]) {
            return Err(bad("같은 파일 · 항목이 두 번 나온다"));
        }
        rows.push(Row {
            file: f[0].to_string(),
            item: f[1].to_string(),
            count,
            kind: f[3].to_string(),
            why: f[4].to_string(),
        });
    }
    Ok(rows)
}

/// 리터럴의 앞 `max` 글자를 한 줄로 — 줄잇기(`\` + 줄바꿈)가 든 글이 목록 줄을 쪼개지 않게 줄바꿈을 `\n` 두 글자로.
fn one_line(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .collect::<String>()
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

fn show(h: &Hit) -> String {
    let text = one_line(&h.text, 80);
    format!("{}:{} ({}) \"{text}\"", h.file, h.line, h.item)
}

/// 소스 묶음과 표를 견준다 — 맞으면 요약 한 줄, 다르면 실패 줄 모두.
fn check(files: &[(String, String)], table: &str) -> Result<String, String> {
    let rows = parse_table(table)?;
    let mut counts = Counts::default();
    let mut hits = Vec::new();
    for (rel, src) in files {
        scan_file(rel, src, &mut counts, &mut hits);
    }
    let mut groups: BTreeMap<(&str, &str), Vec<&Hit>> = BTreeMap::new();
    for h in &hits {
        groups
            .entry((h.file.as_str(), h.item.as_str()))
            .or_default()
            .push(h);
    }
    let mut errs = Vec::new();
    for r in &rows {
        let now = groups.get(&(r.file.as_str(), r.item.as_str()));
        let n = now.map_or(0, Vec::len);
        if n != r.count {
            let mut e = format!(
                "표가 낡았다: {} ({}) — 표 {} · 지금 {}",
                r.file, r.item, r.count, n
            );
            for h in now.into_iter().flatten() {
                e.push_str(&format!("\n    {}", show(h)));
            }
            errs.push(e);
        }
    }
    for ((file, item), hs) in &groups {
        if rows.iter().any(|r| r.file == *file && r.item == *item) {
            continue;
        }
        for h in hs {
            errs.push(format!("영어 짝이 없는 한국어: {}", show(h)));
        }
    }
    if !errs.is_empty() {
        return Err(format!(
            "console-pairs — {} 건\n  {}\n\
             화면에 닿는 글이면 영어 짝을 단다(Lang::pick · lang.t · Text — 한국어 출력은 바이트 그대로). 닿지 않으면 \
             {TABLE} 에 '파일 · 항목 · 수 · 갈래 · 까닭' 한 줄을 더하거나 수를 고친다(cargo xtask console-pairs --list).",
            errs.len(),
            errs.join("\n  ")
        ));
    }
    let mut by_kind: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &rows {
        *by_kind.entry(r.kind.as_str()).or_default() += r.count;
    }
    let kinds: Vec<String> = KINDS
        .iter()
        .map(|k| format!("{k} {}", by_kind.get(k).copied().unwrap_or(0)))
        .collect();
    Ok(format!(
        "console-pairs OK — 제품 소스의 한글 리터럴 {}: 짝 {} · 짝(형식) {} · 내부 {} · 표 {}(항목 {} — 줄의 갈래로 {})",
        counts.pair + counts.form + counts.internal + hits.len(),
        counts.pair,
        counts.form,
        counts.internal,
        hits.len(),
        rows.len(),
        kinds.join(" · ")
    ))
}

/// 모듈 글이 `#[cfg(test)]` 바로 뒤에 `mod tests;` 를 선언하는가 — 그 옆의 `tests/` 폴더는 시험 모듈이다.
fn declares_test_module(src: &str, name: &str) -> bool {
    let chars: Vec<char> = src.chars().collect();
    let t = lex(&chars);
    (0..t.len()).any(|k| {
        test_mod_at(&t, k)
            .is_some_and(|n| t[n].text == name && t.get(n + 1).is_some_and(|x| x.is(";")))
    })
}

/// `dir` 안의 모듈 `name`(파일 `name.rs` · 폴더 `name/`)을 부모 모듈이 `#[cfg(test)] mod name;` 으로 들이는가 — 부모는
/// `dir/mod.rs` · `dir.rs` · 크레이트 뿌리면 `lib.rs` · `main.rs`.
fn declared_as_test(dir: &Path, src_root: &Path, name: &str) -> bool {
    let mut parents = vec![dir.join("mod.rs"), dir.with_extension("rs")];
    if dir == src_root {
        parents.extend([dir.join("lib.rs"), dir.join("main.rs")]);
    }
    parents
        .iter()
        .filter_map(|m| std::fs::read_to_string(m).ok())
        .any(|s| declares_test_module(&s, name))
}

/// 제품 크레이트의 시험 아닌 `.rs` — (저장소 기준 상대 경로 · 글). 부모 모듈이 `#[cfg(test)] mod 이름;` 으로 들이는
/// `*tests.rs` 파일과 `tests/` 폴더는 뺀다. 선언 없는 `*tests.rs` 는 제품으로 훑고, 선언 없는 `tests/` 폴더는 실패한다 —
/// 이름만 보고 제품 코드를 조용히 건너뛰지 않는다.
fn product_sources(root: &Path) -> Result<Vec<(String, String)>, String> {
    fn walk(dir: &Path, src_root: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
        let rd = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for e in rd {
            let p = e.map_err(|e| format!("{}: {e}", dir.display()))?.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if p.is_dir() && name == "tests" {
                if !declared_as_test(dir, src_root, "tests") {
                    return Err(format!(
                        "{}: src 안의 tests 폴더인데 부모 모듈이 #[cfg(test)] mod tests; 로 들이지 않는다 — \
                         시험이면 그렇게 선언하고, 제품 코드면 폴더 이름을 바꾼다",
                        p.display()
                    ));
                }
            } else if p.is_dir() {
                walk(&p, src_root, out)?;
            } else if let Some(stem) = name.strip_suffix(".rs") {
                if !(stem.ends_with("tests") && declared_as_test(dir, src_root, stem)) {
                    out.push(p);
                }
            }
        }
        Ok(())
    }
    let crates = root.join("crates");
    let mut paths = Vec::new();
    let rd = std::fs::read_dir(&crates).map_err(|e| format!("{}: {e}", crates.display()))?;
    for e in rd {
        let c = e.map_err(|e| format!("{}: {e}", crates.display()))?.path();
        let name = c.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if SKIP_CRATES.contains(&name) || !c.join("src").is_dir() {
            continue;
        }
        let src = c.join("src");
        walk(&src, &src, &mut paths)?;
    }
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            std::fs::read_to_string(&p)
                .map(|s| (rel, s))
                .map_err(|e| format!("{}: {e}", p.display()))
        })
        .collect()
}

pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let list = match args {
        [] => false,
        [a] if a == "--list" => true,
        _ => return Err(USAGE.to_string()),
    };
    let files = product_sources(root)?;
    let table_path = root.join(TABLE);
    let table = std::fs::read_to_string(&table_path)
        .map_err(|e| format!("{}: {e}", table_path.display()))?;
    if list {
        let rows = parse_table(&table)?;
        let mut counts = Counts::default();
        let mut hits = Vec::new();
        for (rel, src) in &files {
            scan_file(rel, src, &mut counts, &mut hits);
        }
        let mut groups: BTreeMap<(String, String), Vec<&Hit>> = BTreeMap::new();
        for h in &hits {
            groups
                .entry((h.file.clone(), h.item.clone()))
                .or_default()
                .push(h);
        }
        for ((file, item), hs) in &groups {
            let row = rows.iter().find(|r| &r.file == file && &r.item == item);
            // 표 꼴 그대로 — 새 항목은 갈래 · 까닭이 `?` 라 그대로 옮기면 표 읽기가 거부한다(채워 넣을 자리).
            let (kind, why) = row.map_or(("?", "?"), |r| (r.kind.as_str(), r.why.as_str()));
            println!("{file}\t{item}\t{}\t{kind}\t{why}", hs.len());
            for h in hs {
                println!("    {}:{} \"{}\"", h.file, h.line, one_line(&h.text, 90));
            }
        }
        println!("항목 {} · 리터럴 {}", groups.len(), hits.len());
        return Ok(());
    }
    let summary = check(&files, &table)?;
    println!("{summary}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(rel: &str, src: &str) -> Vec<(String, String)> {
        vec![(rel.to_string(), src.to_string())]
    }

    fn hits(src: &str) -> Vec<Hit> {
        let mut counts = Counts::default();
        let mut out = Vec::new();
        scan_file("crates/x/src/lib.rs", src, &mut counts, &mut out);
        out
    }

    #[test]
    fn pairs_internal_and_test_modules_are_not_listed() {
        let src = r#"
fn shown(lang: Lang) -> String {
    let a = lang.t("가", "a");
    let b = lang.pick(format!("나 {x}"), format!("b {x}"));
    let c = Text::new("다", "c");
    let d = remedy_sdk::i18n::t("라", "d");
    let e = guard::ko_en("마".into(), "e".into());
    let f = something("바", "f");
    let g = Text { ko: "사", en: "g" };
    let h = v.expect("아");
    panic!("자");
    String::new()
}
#[cfg(test)]
mod tests {
    fn t() { let _ = "차"; }
}
#[cfg(all(test, windows))]
mod win_tests {
    fn t() { let _ = "카"; }
}
"#;
        assert!(hits(src).is_empty(), "{:?}", hits(src));
    }

    #[test]
    fn a_literal_without_an_english_twin_is_listed_with_its_item() {
        let src = r#"
impl Refusal {
    fn message(&self) -> String {
        format!("가 {x}")
    }
}
impl<T: Display> fmt::Display for Wrap<T> {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result { write!(f, "나") }
}
fn takes(x: impl Display) -> impl Iterator<Item = u8> {
    let _ = "다";
    std::iter::empty()
}
const USAGE: &str = "라";
static mut BUF: [&str; 1] = ["마"];
fn outer() {
    fn inner() { let _ = "바"; }
}
const fn unhex<const N: usize>(s: &str) -> u8 { let _ = "사"; 0 }
#[cfg(any(test, feature = "x"))]
mod both { fn f() { let _ = "아"; } }
"#;
        let got: Vec<(String, String)> = hits(src).into_iter().map(|h| (h.item, h.text)).collect();
        let want = [
            ("Refusal::message", "가 {x}"),
            ("Wrap::fmt", "나"),
            ("takes", "다"),
            ("const USAGE", "라"),
            ("static BUF", "마"),
            ("outer::inner", "바"),
            ("unhex", "사"),
            ("both::f", "아"),
        ];
        assert_eq!(
            got,
            want.map(|(a, b)| (a.to_string(), b.to_string())).to_vec()
        );
    }

    /// 문자열 `"{"` · `"("` 는 괄호가 아니다 — 2026-12-09 의 훑기는 `Op::Raw("{")` 를 괄호로 세어 시험 모듈의 끝을
    /// 찾지 못했다.
    #[test]
    fn braces_inside_strings_do_not_move_the_test_module_end() {
        let src = r##"
#[cfg(test)]
mod tests {
    fn a() { let _ = ("{", '{', r#"{"#, b'{'); }
}
fn after() { let _ = "가"; }
"##;
        let got = hits(src);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(
            (got[0].item.as_str(), got[0].text.as_str()),
            ("after", "가")
        );
    }

    #[test]
    fn comments_and_chars_are_skipped() {
        let src =
            "// 가\n/* 나 /* 다 */ */\nfn f() { let _ = ('\"', '\\'', '\\u{AC00}', \"라\"); }\n";
        let got = hits(src);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].text, "라");
        assert_eq!(got[0].line, 3);
    }

    const SRC: &str = "fn shown(lang: Lang) -> String {\n    lang.t(\"가\", \"a\").into()\n}\nfn file() -> String {\n    \"나\".into()\n}\n";
    const TABLE_OK: &str = "# 머리\ncrates/x/src/lib.rs\tfile\t1\t기록\t파일에만 쓴다\n";

    #[test]
    fn the_table_passes_when_every_other_literal_is_listed() {
        let s = check(&one("crates/x/src/lib.rs", SRC), TABLE_OK).expect("통과");
        assert!(s.contains("짝 1") && s.contains("표 1(항목 1"), "{s}");
    }

    /// 음성 대조 — 짝을 뺀 사본(영어 칸을 지운 꼴)은 실패한다.
    #[test]
    fn a_pair_with_its_english_removed_fails() {
        let broken = SRC.replace("lang.t(\"가\", \"a\").into()", "\"가\".to_string()");
        let e = check(&one("crates/x/src/lib.rs", &broken), TABLE_OK).expect_err("실패");
        assert!(
            e.contains("영어 짝이 없는 한국어: crates/x/src/lib.rs:2 (shown) \"가\""),
            "{e}"
        );
    }

    /// 음성 대조 — 표에 있는 함수에 한국어가 하나 늘거나(늘어난 셈) 짝으로 바뀌어 줄면(낡은 표) 실패한다.
    #[test]
    fn a_table_count_that_no_longer_matches_fails() {
        let more = SRC.replace("\"나\".into()", "format!(\"나{}\", \"다\")");
        let e = check(&one("crates/x/src/lib.rs", &more), TABLE_OK).expect_err("늘어남");
        assert!(
            e.contains("표가 낡았다: crates/x/src/lib.rs (file) — 표 1 · 지금 2"),
            "{e}"
        );
        let fewer = SRC.replace("\"나\".into()", "lang.t(\"나\", \"b\").into()");
        let e = check(&one("crates/x/src/lib.rs", &fewer), TABLE_OK).expect_err("줄어듦");
        assert!(e.contains("표 1 · 지금 0"), "{e}");
    }

    /// `src` 안의 `tests/` 폴더는 부모가 `#[cfg(test)] mod tests;` 로 들일 때만 시험이다.
    #[test]
    fn a_tests_folder_counts_as_tests_only_when_declared_so() {
        assert!(declares_test_module(
            "#[cfg(test)]\npub(crate) mod tests;\n",
            "tests"
        ));
        assert!(declares_test_module("#[cfg(test)]\nmod tests;\n", "tests"));
        assert!(declares_test_module(
            "#[cfg(test)]\n#[path = \"x.rs\"]\nmod two_language_tests;\n",
            "two_language_tests"
        ));
        assert!(!declares_test_module("mod tests;\n", "tests"));
        assert!(!declares_test_module(
            "#[cfg(test)]\nmod tests {\n}\n",
            "tests"
        ));
        assert!(!declares_test_module(
            "#[cfg(test)]\nmod fixtures;\nmod tests;\n",
            "tests"
        ));
        assert!(!declares_test_module("#[cfg(test)]\nmod other;\n", "tests"));
    }

    /// 다른 항목에 붙은 `cfg(test)` 가 뒤의 제품 `mod` 를 시험으로 삼키지 않는다(검토 2026-12-09).
    #[test]
    fn a_cfg_test_on_another_item_does_not_hide_a_product_mod() {
        let src =
            "#[cfg(test)]\npub(crate) static FIXTURE: u8 = 0;\n\npub(crate) mod words {\n    \
                   pub(crate) const REFUSED: &str = \"거절했습니다\";\n}\n";
        let got = hits(src);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].item, "words::const REFUSED");
    }

    /// 항목 이름이 원시 포인터 · fn 머리의 배열 · impl 제네릭의 `->` · `where for<'a>` 에 흔들리지 않는다(검토 2026-12-09).
    #[test]
    fn item_names_survive_pointers_arrays_and_generics() {
        let src = r#"
unsafe fn a(p: *const u8) {}
fn later() -> &'static str { "가" }
const LATER: &str = "나";
fn arr(x: [u8; 4]) -> [u8; 2] { let _ = "다"; [0; 2] }
impl<F: Fn() -> u8> Wrap<F> { fn m() { let _ = "라"; } }
impl<T> Show for T where for<'a> &'a T: Display { fn s() { let _ = "마"; } }
const unsafe fn x() { let _ = "바"; }
"#;
        let got: Vec<(String, String)> = hits(src).into_iter().map(|h| (h.item, h.text)).collect();
        let want = [
            ("later", "가"),
            ("const LATER", "나"),
            ("arr", "다"),
            ("Wrap::m", "라"),
            ("T::s", "마"),
            ("x", "바"),
        ];
        assert_eq!(
            got,
            want.map(|(a, b)| (a.to_string(), b.to_string())).to_vec()
        );
    }

    /// `\u{…}` 로 적은 한글도 한글이다(검토 2026-12-09).
    #[test]
    fn escaped_hangul_is_still_hangul() {
        let got = hits(r#"fn u() -> &'static str { "\u{AC00} \\u{AC00}" }"#);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].item, "u");
        assert!(!has_hangul(&unicode_escapes(r"\\u{AC00}")));
    }

    #[test]
    fn a_malformed_table_is_refused() {
        let src = one("crates/x/src/lib.rs", SRC);
        for (table, want) in [
            ("a\tb\t1\t기록\n", "칸이 다섯"),
            ("a\tb\tx\t기록\t까닭\n", "숫자가 아니다"),
            ("a\tb\t0\t기록\t까닭\n", "0 이다"),
            ("a\tb\t1\t몰라\t까닭\n", "갈래는"),
            ("a\tb\t1\t기록\t \n", "까닭이 비었다"),
            ("a\tb\t1\t기록\tx\na\tb\t1\t기록\ty\n", "두 번"),
        ] {
            let e = check(&src, table).expect_err(table);
            assert!(e.contains(want), "{table}: {e}");
        }
    }
}
