//! Rust 원문의 낱말 읽기 — 세 크레이트의 정적 시험이 함께 쓴다(2026-12-07 · 2026-12-08). `remedy-sdk` 의 lint
//! 시험(`lint/tests.rs` 의 `two_language_tests`)은 `#[cfg(test)]` 모듈로, `remedy-detect` 의 `tests/eval.rs`
//! (`korean_only_texts`)와 `remedy-trust` 의 `src/two_language_tests.rs`(`korean_only_texts`)는 `#[path]` 모듈로
//! 같은 파일을 읽는다. 그래서 `std` 만 쓴다.
//!
//! 원문을 글자로 찾지 않고 **낱말(토큰)로 읽는다** — 주석은 버리고, 문자열 리터럴은 이스케이프를 푼 글로 보고,
//! `#[cfg(test)]` 항목은 그 자리만 뺀다. 읽는 규칙 밖의 꼴을 만나면 지나치지 않고 멈춘다(닫힌 쪽). 크레이트마다
//! 다른 판정(어느 자리를 두 말로 보는지 · 기대하는 수)은 각 시험에 둔다.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};

/// Rust 원문의 낱말 — 두 크레이트의 정적 시험이 쓰는 만큼만 가른다. 주석은 버리고, 문자열 리터럴(원시 · 바이트 포함)은
/// 이스케이프를 푼 글로 둔다(원시 문자열은 그대로). 문자 리터럴은 버리고, 수명은 따옴표 하나로 둔다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Tok {
    Ident(String),
    Str(String),
    Punct(char),
}

pub(super) fn id(s: &str) -> Tok {
    Tok::Ident(s.to_string())
}

pub(super) fn p(c: char) -> Tok {
    Tok::Punct(c)
}

/// `"` 뒤에서 시작해 닫는 `"` 까지 — (이스케이프를 원문 그대로 둔 본문, 닫는 따옴표 다음 자리).
fn quoted(c: &[char], mut i: usize) -> (String, usize) {
    let mut s = String::new();
    while i < c.len() && c[i] != '"' {
        if c[i] == '\\' {
            s.push('\\');
            i += 1;
        }
        if let Some(&x) = c.get(i) {
            s.push(x);
        }
        i += 1;
    }
    (s, i + 1)
}

/// 일반 문자열 리터럴의 이스케이프를 푼다 — `\n` · `\r` · `\t` · `\0` · `\\` · `\'` · `\"` · `\xNN` · `\u{…}` 와
/// 줄 잇기(`\` 뒤 줄바꿈과 그 뒤 빈칸). `"\u{AC00}"` 처럼 적은 한글도 한글로 본다.
fn unescape(raw: &str) -> String {
    let c: Vec<char> = raw.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] != '\\' || i + 1 == c.len() {
            out.push(c[i]);
            i += 1;
            continue;
        }
        let e = c[i + 1];
        i += 2;
        match e {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            '\\' | '\'' | '"' => out.push(e),
            'x' => {
                let hex: String = c[i..(i + 2).min(c.len())].iter().collect();
                out.extend(u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32));
                i += 2;
            }
            'u' => {
                let close = (i..c.len()).find(|&j| c[j] == '}').unwrap_or(c.len());
                let hex: String = c[(i + 1).min(close)..close]
                    .iter()
                    .filter(|&&x| x != '_')
                    .collect();
                out.extend(u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32));
                i = close + 1;
            }
            '\n' | '\r' => {
                while i < c.len() && c[i].is_whitespace() {
                    i += 1;
                }
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

/// 원시 문자열의 닫는 `"` 자리 — `#` 가 `hashes` 개 따라야 닫힌다.
fn raw_close(c: &[char], from: usize, hashes: usize) -> usize {
    (from..c.len())
        .find(|&j| c[j] == '"' && (1..=hashes).all(|k| c.get(j + k) == Some(&'#')))
        .unwrap_or(c.len())
}

pub(super) fn lex(src: &str) -> Vec<Tok> {
    let c: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let (ch, next) = (c[i], c.get(i + 1).copied());
        if ch.is_whitespace() {
            i += 1;
        } else if ch == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && next == Some('*') {
            let mut depth = 0usize;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if ch == '"' {
            let (s, end) = quoted(&c, i + 1);
            out.push(Tok::Str(unescape(&s)));
            i = end;
        } else if ch == '\'' && next == Some('\\') {
            // '\n' · '\'' · '\u{AC00}'
            i += 3;
            while i < c.len() && c[i] != '\'' {
                i += 1;
            }
            i += 1;
        } else if ch == '\'' && c.get(i + 2) == Some(&'\'') {
            i += 3;
        } else if ch.is_alphanumeric() || ch == '_' {
            let start = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            let word: String = c[start..i].iter().collect();
            let hashes = c[i..].iter().take_while(|&&x| x == '#').count();
            if matches!(word.as_str(), "r" | "br") && c.get(i + hashes) == Some(&'"') {
                let close = raw_close(&c, i + hashes + 1, hashes);
                out.push(Tok::Str(c[i + hashes + 1..close].iter().collect()));
                i = close + 1 + hashes;
            } else if word == "b" && c.get(i) == Some(&'"') {
                let (s, end) = quoted(&c, i + 1);
                out.push(Tok::Str(unescape(&s)));
                i = end;
            } else {
                out.push(Tok::Ident(word));
            }
        } else {
            out.push(Tok::Punct(ch));
            i += 1;
        }
    }
    out
}

/// 여는 괄호(`(` · `[` · `{`) 자리에서 그 짝이 닫힌 다음 자리.
pub(super) fn after_group(t: &[Tok], open: usize) -> usize {
    let mut depth = 0usize;
    for (k, tok) in t.iter().enumerate().skip(open) {
        match tok {
            Tok::Punct('(' | '[' | '{') => depth += 1,
            Tok::Punct(')' | ']' | '}') => {
                depth -= 1;
                if depth == 0 {
                    return k + 1;
                }
            }
            _ => {}
        }
    }
    t.len()
}

/// 범위를 최상위 쉼표로 가른다. `angles` 면 `<…>` 안의 쉼표도 넘긴다(타입 자리 — 식에서는 `<` 가 비교일 수 있다).
pub(super) fn split_top(t: &[Tok], inner: Range<usize>, angles: bool) -> Vec<Range<usize>> {
    let (mut out, mut depth, mut start) = (Vec::new(), 0i32, inner.start);
    for k in inner.clone() {
        match &t[k] {
            Tok::Punct('(' | '[' | '{') => depth += 1,
            Tok::Punct(')' | ']' | '}') => depth -= 1,
            Tok::Punct('<') if angles => depth += 1,
            Tok::Punct('>') if angles && !matches!(&t[k - 1], Tok::Punct('-' | '=')) => depth -= 1,
            Tok::Punct(',') if depth == 0 => {
                out.push(start..k);
                start = k + 1;
            }
            _ => {}
        }
    }
    if start < inner.end {
        out.push(start..inner.end);
    }
    out
}

/// 여는 괄호 자리에서 최상위 인자마다의 자리.
pub(super) fn arg_ranges(t: &[Tok], open: usize) -> Vec<Range<usize>> {
    split_top(t, open + 1..after_group(t, open) - 1, false)
}

/// `#[cfg(test)]` 뒤(다른 속성 다음)에 올 수 있는 항목의 머리 — `pub` 은 `pub(…)` 까지 건너 이 가운데 하나가
/// 와야 한다. 이 밖(필드 · 변형 · 갈래 · 문장)이면 그 자리의 끝을 낱말로 가를 수 없어 뒤의 운영 코드까지 지울 수
/// 있으므로 멈춘다.
const ITEM_HEADS: [&str; 11] = [
    "mod",
    "fn",
    "use",
    "impl",
    "const",
    "static",
    "struct",
    "enum",
    "type",
    "trait",
    "macro_rules",
];

/// `#[cfg(test)]` 이 붙은 항목(시험 모듈 · 시험용 함수 · `mod tests;`)을 뺀 낱말과, 그 꼴로 선언한 파일
/// 모듈의 이름(`mod tests;` 의 `tests`). 항목이 아닌 자리에 붙은 `#[cfg(test)]` 은 멈춘다.
pub(super) fn without_tests(t: Vec<Tok>) -> (Vec<Tok>, Vec<String>) {
    let attr = [
        p('#'),
        p('['),
        id("cfg"),
        p('('),
        id("test"),
        p(')'),
        p(']'),
    ];
    let (mut out, mut test_mods) = (Vec::new(), Vec::new());
    let mut i = 0;
    while i < t.len() {
        if !t[i..].starts_with(&attr) {
            out.push(t[i].clone());
            i += 1;
            continue;
        }
        let at = i;
        i += attr.len();
        while t.get(i) == Some(&p('#')) {
            i = after_group(&t, i + 1);
        }
        let start = i;
        let mut head = i;
        if t.get(head) == Some(&id("pub")) {
            head += 1;
            if t.get(head) == Some(&p('(')) {
                head = after_group(&t, head);
            }
        }
        let near = &t[at..(at + 24).min(t.len())];
        assert!(
            matches!(t.get(head), Some(Tok::Ident(h)) if ITEM_HEADS.contains(&h.as_str())),
            "#[cfg(test)] 이 항목이 아닌 자리(필드 · 변형 · 갈래 · 문장)에 붙었다 — 이 시험은 그 끝을 가르지 \
             못해 뒤의 운영 코드까지 뺄 수 있다. 시험용 값은 시험 모듈 안에 둔다: {near:?}"
        );
        let mut depth = 0i32;
        let end = loop {
            match t.get(i) {
                None => break i,
                Some(Tok::Punct('(' | '[')) => depth += 1,
                Some(Tok::Punct(')' | ']')) => depth -= 1,
                Some(Tok::Punct(';')) if depth == 0 => break i + 1,
                Some(Tok::Punct('{')) if depth == 0 => break after_group(&t, i),
                Some(Tok::Punct('}')) if depth == 0 => depth = -1,
                _ => {}
            }
            assert!(
                depth >= 0,
                "#[cfg(test)] 항목의 끝을 찾기 전에 감싼 괄호가 닫혔다: {near:?}"
            );
            i += 1;
        };
        if let [.., Tok::Ident(m), Tok::Ident(name), Tok::Punct(';')] = &t[start..end] {
            if m == "mod" {
                test_mods.push(name.clone());
            }
        }
        i = end;
    }
    (out, test_mods)
}

/// 이 파일이 선언한 하위 모듈의 폴더 — `lib.rs` · `mod.rs` 는 같은 폴더, `x.rs` 는 `x/`.
pub(super) fn module_dir(rel: &str) -> String {
    match rel.rsplit_once('/') {
        _ if rel == "lib.rs" => String::new(),
        Some((d, "mod.rs")) => format!("{d}/"),
        _ => format!("{}/", rel.trim_end_matches(".rs")),
    }
}

/// 한 크레이트의 원문 — `src` 아래 `.rs` 마다 시험 항목을 뺀 낱말. 이름은 `src` 에서의 상대 경로(`lint.rs`).
/// `#[cfg(test)] mod 이름;` 으로 선언된 파일 모듈(`lint/tests.rs`)과 그 아래는 빼고, 뺀 모듈을 함께 준다.
pub(super) fn crate_sources(src: &Path) -> (BTreeMap<String, Vec<Tok>>, BTreeSet<String>) {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).expect("src 폴더").flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    walk(src, &mut files);
    let (mut kept, mut test_mods) = (BTreeMap::new(), BTreeSet::new());
    for f in files {
        let rel: Vec<String> = f
            .strip_prefix(src)
            .expect("src 아래")
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        let rel = rel.join("/");
        let dir = module_dir(&rel);
        let (toks, mods) = without_tests(lex(&std::fs::read_to_string(&f).expect("원문")));
        test_mods.extend(mods.into_iter().map(|m| format!("{dir}{m}")));
        kept.insert(rel, toks);
    }
    kept.retain(|rel: &String, _| {
        !test_mods
            .iter()
            .any(|m| *rel == format!("{m}.rs") || rel.starts_with(&format!("{m}/")))
    });
    (kept, test_mods)
}

/// `경로(` 로 부르는 자리마다 여는 괄호의 자리. 경로는 `::` 로 잇는 이름들(`["Text", "new"]`)이고, 메서드
/// (`.err(`) · 정의(`fn err(`)는 뺀다.
pub(super) fn call_sites(t: &[Tok], path: &[&str]) -> Vec<usize> {
    let mut want: Vec<Tok> = Vec::new();
    for (n, seg) in path.iter().enumerate() {
        if n > 0 {
            want.extend([p(':'), p(':')]);
        }
        want.push(id(seg));
    }
    want.push(p('('));
    (0..t.len())
        .filter(|&k| t[k..].starts_with(&want))
        .filter(|&k| k == 0 || (t[k - 1] != p('.') && t[k - 1] != id("fn")))
        .map(|k| k + want.len() - 1)
        .collect()
}
