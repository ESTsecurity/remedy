//! 메뉴 첫 화면의 배너 — 로고의 R 모노그램과 이름 · 버전(목표 remedy_첫인상_README_메뉴_배너 E5 · F2).
//!
//! - **그리는 자리에서 세션마다 한 번** — [`crate::term::fancy`] 가 참일 때(표준 입력 · 출력이 터미널 · 색을 끄지
//!   않음)만, 첫 고르는 화면(Windows 권한 묻기 · 룰 고르기 · 작업 메뉴) 위에 낸다. 그 화면은 머리말 첫 줄(제품 ·
//!   버전 · 룰 버전 — `menu::title_line`)을 빼고, 그 줄은 회차 로그에만 남긴다. 그리지 않는 자리(파이프 ·
//!   `NO_COLOR` · 무인 실행)는 지금 그대로 머리말 줄이다 — 화면 기준선과 결과 파일의 바이트가 바뀌지 않는다.
//! - **배너는 그 화면을 그리기 바로 앞에 낸다**(1.35.1) — [`show_once`] 는 차례로만 두고, [`crate::term::choose`] 가
//!   그 화면의 줄 수를 안 뒤 [`emit`] 으로 꼴을 고르고 낸 줄 수만큼 다시 그릴 줄(창 높이 − 2)에서 뺀다. 1.35.0 까지는
//!   그 셈에 배너가 없어 배너 + 메뉴가 창보다 높으면 배너 윗줄이 위로 밀려 올라갔다(리눅스 80x24 · 80x30 은 4줄 —
//!   `menu-keys-verify.sh` · Windows 관리자 실행의 룰 고르기는 기본 콘솔 120x30 에서 2줄 · 80x24 에서 4줄 — 랩 VM 의
//!   관리자 세션 가상 콘솔로 잼 · 2026-12-10).
//! - **시안 A**(모노그램 + 세 줄 · 5줄)는 창이 60칸 이상이고 **판 + 그 화면이 창 높이 − 2 안에 다 들 때만**이다. 아니면
//!   **시안 B**(한 줄) — 판 때문에 목록을 넘겨 보이게 하지 않는다. 시안 B 는 한 줄을 쓴다 — 목록이 창에 꼭 맞던
//!   높이에서는 넘겨 보이게 된다(배너가 들기 전 머리말 줄과 같은 몫이다). 시안 B 도 창 폭을 넘치면 내지 않는다.
//! - **ASCII 와 배경색을 칠한 공백만** — 블록 문자(`█`)와 가운뎃점은 폭이 모호해 한국어 콘솔이 두 칸으로 그린다.
//! - **256색** — 24비트 색을 모르는 터미널에서도 같은 색으로 보인다. 로고 바탕을 판으로 깔아 밝은 터미널에서도
//!   같게 보인다.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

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

/// 낼 차례인 배너 — [`show_once`] 가 두고 [`emit`] 이 꺼내 낸다.
static PENDING: Mutex<Option<Ready>> = Mutex::new(None);

/// 창 폭에 드는 꼴들. 시안 A 는 창이 60칸보다 좁거나 그 줄이 창 폭을 넘치면 없다.
struct Ready {
    panel: Option<Vec<String>>,
    line: String,
}

/// 배너의 꼴.
#[derive(Debug, PartialEq, Eq)]
enum Form {
    Panel,
    Line,
}

/// 꼴 고르기 — 시안 A 는 창 폭에 들고(`panel_fits`) **판 + 그 화면(`frame` 줄)이 다시 그릴 수 있는 줄(창 높이 − 2)에
/// 다 들 때만**이다. 아니면 시안 B(한 줄)다 — 판 때문에 목록을 넘겨 보이게 하지 않는다. 창 높이를 모르면 전처럼 시안 A.
fn form(panel_fits: bool, height: Option<usize>, frame: usize) -> Form {
    let tall = height.is_none_or(|h| MONO.len() + frame <= h.saturating_sub(2));
    if panel_fits && tall {
        Form::Panel
    } else {
        Form::Line
    }
}

/// 첫 화면이면 배너를 낼 차례로 두고 `true` — 부르는 쪽은 그 화면의 머리말 첫 줄을 빼다. 배너는 그 화면을 그리기 바로
/// 앞에 [`crate::term::choose`] 가 [`emit`] 으로 낸다. 이미 냈거나 그리지 않는 자리면(시안 B 도 창 폭을 넘치면)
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
    let line = one_line(lang, version, rules.as_deref());
    if crate::term::width(&line) >= cols {
        return false;
    }
    let panel = Some(panel(lang, version, rules.as_deref()))
        .filter(|p| cols >= WIDE && p.iter().all(|l| crate::term::width(l) < cols));
    *PENDING.lock().unwrap_or_else(|e| e.into_inner()) = Some(Ready { panel, line });
    // 회차 로그에는 지금처럼 머리말 첫 줄 글자만 — 로그 · 신고 묶음의 바이트를 바꾸지 않는다.
    let title = crate::menu::title_line(lang);
    crate::tee::log_only(|| outln!("{title}"));
    true
}

/// 차례로 둔 배너를 낸다 — 그 화면이 다시 그릴 줄 수(`frame` · 넘기지 않은 꼴)를 알아 꼴을 고른다([`form`]). 낸 줄 수를
/// 돌려준다(차례가 없으면 0) — 부르는 쪽은 그만큼 다시 그릴 수 있는 줄에서 뺀다.
pub(crate) fn emit(frame: usize) -> usize {
    let Some(ready) = PENDING.lock().unwrap_or_else(|e| e.into_inner()).take() else {
        return 0;
    };
    let lines = match form(ready.panel.is_some(), crate::term::rows(), frame) {
        Form::Panel => ready.panel.unwrap_or_default(),
        Form::Line => vec![ready.line],
    };
    let mut screen = String::new();
    for l in &lines {
        screen.push_str(l);
        screen.push('\n');
    }
    crate::tee::write_screen(false, &screen);
    lines.len()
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

/// 시안 B — 좁거나 판과 그 화면이 함께 들지 않는 창의 한 줄(` R> remedy 버전 …`).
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
    use super::{form, one_line, panel, Form, MONO};
    use remedy_sdk::i18n::Lang;

    /// 시안 A 는 판 + 화면이 창 높이 − 2 에 다 들 때만 — 아니면 한 줄이다(2026-12-10 · 1.35.0 은 배너 윗줄이 밀렸다).
    /// 잰 화면: Windows 관리자의 룰 고르기 26줄(룰 13 · 기본 콘솔 120x30) · 리눅스 룰 고르기는 넘겨 보여 창 높이 − 2.
    #[test]
    fn the_panel_only_when_it_and_the_screen_fit_the_window() {
        assert_eq!(form(true, Some(30), 26), Form::Line, "Windows 120x30");
        assert_eq!(form(true, Some(33), 26), Form::Panel, "5 + 26 = 33 − 2");
        assert_eq!(form(true, Some(32), 26), Form::Line, "한 줄 모자란다");
        assert_eq!(form(true, Some(24), 22), Form::Line, "넘겨 보이는 목록");
        assert_eq!(form(true, Some(50), 26), Form::Panel, "README 화면 받기 창");
        assert_eq!(form(true, None, 99), Form::Panel, "높이를 모르면 전처럼");
        assert_eq!(
            form(false, Some(80), 5),
            Form::Line,
            "판이 창 폭에 들지 않는다"
        );
    }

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
