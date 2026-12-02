//! 메뉴 첫 화면의 배너 — 로고의 R 모노그램과 이름 · 버전(목표 remedy_첫인상_README_메뉴_배너 E5 · F2).
//!
//! - **그리는 자리에서 세션마다 한 번** — [`crate::term::fancy`] 가 참일 때(표준 입력 · 출력이 터미널 · 색을 끄지
//!   않음)만, 첫 고르는 화면(Windows 권한 묻기 · 룰 고르기 · 작업 메뉴) 위에 낸다. 그 화면은 머리말 첫 줄(제품 ·
//!   버전 · 룰 버전 — `menu::title_line`)을 빼고, 그 줄은 회차 로그에만 남긴다. 그리지 않는 자리(파이프 ·
//!   `NO_COLOR` · 무인 실행)는 지금 그대로 머리말 줄이다 — 화면 기준선과 결과 파일의 바이트가 바뀌지 않는다.
//! - **60칸 이상은 시안 A**(모노그램 + 세 줄 · 5줄), 그보다 좁으면 **시안 B**(한 줄), 그것도 넘치면 내지 않는다.
//! - **ASCII 와 배경색을 칠한 공백만** — 블록 문자(`█`)와 가운뎃점은 폭이 모호해 한국어 콘솔이 두 칸으로 그린다.
//! - **256색** — 24비트 색을 모르는 터미널에서도 같은 색으로 보인다. 로고 바탕을 판으로 깔아 밝은 터미널에서도
//!   같게 보인다.

use std::sync::atomic::{AtomicBool, Ordering};

use remedy_sdk::i18n::Lang;

/// 256색 — 로고의 바탕 · 흰색 · 빨강 · ESTsecurity 회청색 · 설명 회색에 가장 가까운 칸.
const PANEL: u8 = 234;
const WHITE: u8 = 231;
const RED: u8 = 160;
const STEEL: u8 = 103;
const GREY: u8 = 247;

/// 시안 A 를 쓰는 가장 좁은 창.
const WIDE: usize = 60;

/// R 모노그램 — `W` 흰 칸 · `R` 빨간 칸 · `.` 판. 칸은 세로가 가로의 두 배라 가로로 늘려 그렸다.
const MONO: [&str; 5] = [
    "WWWWWWWWWW..",
    "WWW....WWWW.",
    "WWWWWWWWWW..",
    "WWW...RRR...",
    "WWW....RRRR.",
];

static SHOWN: AtomicBool = AtomicBool::new(false);

/// 첫 화면이면 배너를 내고 `true` — 부르는 쪽은 그 화면의 머리말 첫 줄을 빼다. 이미 냈거나 그리지 않는 자리면
/// 아무것도 하지 않고 `false`.
pub fn show_once(lang: Lang) -> bool {
    if !crate::term::fancy() || SHOWN.swap(true, Ordering::SeqCst) {
        return false;
    }
    let Some(cols) = crate::term::cols() else {
        return false;
    };
    let rules = crate::discover::rules_version_here();
    let version = env!("CARGO_PKG_VERSION");
    let lines = if cols >= WIDE {
        panel(lang, version, rules.as_deref())
    } else {
        vec![one_line(lang, version, rules.as_deref())]
    };
    if lines.iter().any(|l| crate::term::width(l) >= cols) {
        return false;
    }
    let mut screen = String::new();
    for l in &lines {
        screen.push_str(l);
        screen.push('\n');
    }
    crate::tee::write_screen(false, &screen);
    // 회차 로그에는 지금처럼 머리말 첫 줄 글자만 — 로그 · 신고 묶음의 바이트를 바꾸지 않는다.
    let title = crate::menu::title_line(lang);
    crate::tee::log_only(|| outln!("{title}"));
    true
}

fn bg(c: u8) -> String {
    format!("\x1b[48;5;{c}m")
}

fn fg(c: u8, bold: bool) -> String {
    let b = if bold { "\x1b[1m" } else { "" };
    format!("{b}\x1b[38;5;{c}m")
}

const RESET: &str = "\x1b[0m";

/// 버전 줄 — 룰 버전이 있으면 함께. 가운뎃점 대신 두 칸 띄움(폭이 모호한 글자를 쓰지 않는다).
fn version_text(lang: Lang, version: &str, rules: Option<&str>) -> String {
    let head = lang.pick(format!("버전 {version}"), format!("version {version}"));
    match rules {
        Some(r) => format!("{head}  {} {r}", lang.pick("룰", "rules")),
        None => head,
    }
}

/// 모노그램 한 줄 — 같은 칸이 이어지면 색을 한 번만 바꾼다.
fn mono_row(row: &str) -> String {
    let mut s = String::new();
    let mut last = None;
    for c in row.chars() {
        let color = match c {
            'W' => WHITE,
            'R' => RED,
            _ => PANEL,
        };
        if last != Some(color) {
            s.push_str(&bg(color));
            last = Some(color);
        }
        s.push(' ');
    }
    s.push_str(&bg(PANEL));
    s
}

/// 시안 A — 판 위의 모노그램과 세 줄(ESTsecurity · remedy 전용백신 · 버전).
fn panel(lang: Lang, version: &str, rules: Option<&str>) -> Vec<String> {
    let texts: [(String, u8, bool); 5] = [
        (String::new(), GREY, false),
        ("ESTsecurity".to_string(), STEEL, true),
        ("remedy".to_string(), WHITE, true),
        (version_text(lang, version, rules), GREY, false),
        (String::new(), GREY, false),
    ];
    let tag = lang.t("   전용백신", "");
    let body = 2 + MONO[0].len() + 3;
    let text_w = texts
        .iter()
        .map(|(t, ..)| crate::term::width(t))
        .max()
        .unwrap_or(0)
        .max(crate::term::width("remedy") + crate::term::width(tag));
    let total = body + text_w + 2;
    MONO.iter()
        .zip(texts.iter())
        .map(|(m, (t, color, bold))| {
            let mut line = format!("{}  {}   ", bg(PANEL), mono_row(m));
            line.push_str(&fg(*color, *bold));
            line.push_str(t);
            let mut used = body + crate::term::width(t);
            if t == "remedy" && !tag.is_empty() {
                line.push_str(RESET);
                line.push_str(&bg(PANEL));
                line.push_str(&fg(GREY, false));
                line.push_str(tag);
                used += crate::term::width(tag);
            }
            line.push_str(&" ".repeat(total.saturating_sub(used)));
            line.push_str(RESET);
            line
        })
        .collect()
}

/// 시안 B — 좁은 창의 한 줄(` R> remedy 버전 …`).
fn one_line(lang: Lang, version: &str, rules: Option<&str>) -> String {
    format!(
        "{p}{w} R{r}>{RESET}{p} {w}remedy{RESET}{p}  {g}{} {RESET}",
        version_text(lang, version, rules),
        p = bg(PANEL),
        w = fg(WHITE, true),
        r = fg(RED, true),
        g = fg(GREY, false),
    )
}

#[cfg(test)]
mod tests {
    use super::{one_line, panel, MONO};
    use remedy_sdk::i18n::Lang;

    /// 시안 A 는 다섯 줄 · 모든 줄이 같은 폭 · 60칸 안이고, 글자는 ASCII 와 한글뿐이다(폭이 모호한 글자가 없다).
    #[test]
    fn the_panel_is_five_even_rows_inside_sixty_columns() {
        for lang in [Lang::Ko, Lang::En] {
            let rows = panel(lang, "1.30.0", Some("2026.12.02.2"));
            assert_eq!(rows.len(), MONO.len());
            let widths: Vec<usize> = rows.iter().map(|r| crate::term::width(r)).collect();
            assert!(
                widths.iter().all(|w| *w == widths[0] && *w < 60),
                "{widths:?}"
            );
            for r in &rows {
                let plain = strip(r);
                assert!(
                    plain
                        .chars()
                        .all(|c| c.is_ascii() || ('\u{AC00}'..='\u{D7A3}').contains(&c)),
                    "{plain:?}"
                );
            }
        }
    }

    /// 시안 B 는 한 줄이고 룰 버전이 없어도 선다.
    #[test]
    fn the_one_liner_carries_the_versions() {
        let l = strip(&one_line(Lang::Ko, "1.30.0", Some("2026.12.02.2")));
        assert_eq!(l, " R> remedy  버전 1.30.0  룰 2026.12.02.2 ");
        let l = strip(&one_line(Lang::En, "1.30.0", None));
        assert_eq!(l, " R> remedy  version 1.30.0 ");
    }

    fn strip(s: &str) -> String {
        let mut out = String::new();
        let mut it = s.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\x1b' {
                for d in it.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
                continue;
            }
            out.push(c);
        }
        out
    }
}
