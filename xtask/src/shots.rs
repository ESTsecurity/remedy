//! README 화면 그림 — 러너가 공개본으로 받은 **가상 콘솔의 출력 바이트**를 화면 격자로 되살려 SVG 로 그린다
//! (2026-12-02 · 목표 remedy_첫인상 E2 · E8 · 완료 기준 F4).
//!
//! # 왜 그림이 아니라 글자에서 그리는가
//!
//! README 의 화면 그림은 랩에서 사람이 찍던 PNG 라 출시마다 낡았다(2026-11-17 판이 12월에도 걸려 있었다). 러너는
//! 데스크톱이 없어 창을 찍을 수 없지만, 가상 콘솔(ConPTY)이 내보내는 바이트에는 화면이 그대로 있다 — 글자 · 색 ·
//! 커서 이동. 그것을 콘솔 호스트처럼 칸에 다시 놓고(아래 [`Term`]) 칸마다 글자를 SVG 의 `<text>` 로 적는다. 글자로
//! 남으므로 `cargo xtask leaks` 가 그림 속 글자(경로 · 호스트명)도 본다.
//!
//! ```text
//! cargo xtask shots --from <받은 폴더> [--out <폴더>]     (기본 --out docs/images/screens)
//! ```
//!
//! 받은 폴더는 `testbed/harness/host/Invoke-ReadmeScreens.ps1` 이 짓는다(`.github/workflows/screens.yml` 의 산출물):
//!
//! | 파일 | 무엇 |
//! |---|---|
//! | `meta.txt` | `cols=<칸>` · `rows=<줄>` · `tag=<태그>` 한 줄에 하나 |
//! | `<말>.raw` | 한 언어(`ko` · `en`)의 한 회차 — 가상 콘솔이 내보낸 바이트 그대로 |
//! | `<말>.marks` | 찍은 자리 — 줄마다 `<이름> <바이트 위치>`. 이름은 [`SHOTS`] 넷 |
//!
//! 쓰는 곳은 `<--out>/<말>/<이름>.svg` 다. 넷 가운데 하나라도 없으면 아무것도 쓰지 않고 멈춘다(반쯤 바뀐 README 를
//! 내지 않는다).
//!
//! # 자르기(2026-12-10)
//!
//! 그림은 창 전체가 아니라 그 화면의 줄만 담는다([`frame`]) — 첫 화면은 맨 윗줄(배너)부터, 나머지 셋은 그 화면의 첫 줄
//! (빠른 검사 요약 머리 · 찾은 것 모두 치료하기의 첫 줄 · 복원한 줄)부터, 끝은 마지막 글자 줄까지다. 창에 남은 지난
//! 출력(앞 항목의 진행 줄 · 메뉴의 남은 줄 · 복원 계획 줄)은 싣지 않는다. 첫 화면의 배너가 창 위로 밀려 올라갔거나
//! 첫 줄 표지가 화면에 없으면 그리지 않고 멈춘다 — 잘리거나 엉뚱한 그림을 README 에 내지 않는다(생성물 걸음은 그때
//! 지난 그림을 그대로 둔다).
//!
//! # 칸 폭
//!
//! 콘솔 호스트처럼 **동아시아 넓은 글자(W · F)만 두 칸**이다 — 폭이 모호한 `·` `—` `─` 는 한 칸이다(러너는 영어
//! Windows 라 콘솔 호스트가 한 칸으로 놓는다). 엔진의 `term::width` 가 비 ASCII 를 모두 두 칸으로 세는 것은 그리는
//! 쪽의 여유이고(모자라게 세면 줄이 꺾인다), 여기는 콘솔이 실제로 놓은 자리를 따라간다.

use std::collections::BTreeMap;
use std::path::Path;

/// README 에 싣는 화면 넷 — 목표 remedy_첫인상 E8(2026-12-02 카드).
pub const SHOTS: [&str; 4] = ["menu", "scan", "treat", "restore"];

/// 칸 하나의 가로 · 세로(px)와 글자 크기 — 정수로 두어 SVG 가 같은 입력에 같은 바이트가 되게 한다.
const CELL_W: usize = 9;
const LINE_H: usize = 20;
const FONT_PX: usize = 15;
const BASELINE: usize = 15;
const PAD: usize = 16;

/// Windows Terminal 의 기본 색(Campbell) — 랩 화면 그림 · 리눅스 xterm 그림과 같은 바탕이다.
const DEFAULT_FG: Rgb = Rgb(0xCC, 0xCC, 0xCC);
const DEFAULT_BG: Rgb = Rgb(0x0C, 0x0C, 0x0C);
const PALETTE: [Rgb; 16] = [
    Rgb(0x0C, 0x0C, 0x0C),
    Rgb(0xC5, 0x0F, 0x1F),
    Rgb(0x13, 0xA1, 0x0E),
    Rgb(0xC1, 0x9C, 0x00),
    Rgb(0x00, 0x37, 0xDA),
    Rgb(0x88, 0x17, 0x98),
    Rgb(0x3A, 0x96, 0xDD),
    Rgb(0xCC, 0xCC, 0xCC),
    Rgb(0x76, 0x76, 0x76),
    Rgb(0xE7, 0x48, 0x56),
    Rgb(0x16, 0xC6, 0x0C),
    Rgb(0xF9, 0xF1, 0xA5),
    Rgb(0x3B, 0x78, 0xFF),
    Rgb(0xB4, 0x00, 0x9E),
    Rgb(0x61, 0xD6, 0xD6),
    Rgb(0xF2, 0xF2, 0xF2),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rgb(u8, u8, u8);

/// 256색 표의 한 칸.
fn xterm256(n: u16) -> Rgb {
    match n {
        0..=15 => PALETTE[usize::from(n)],
        16..=231 => {
            let i = n - 16;
            let level = |v: u16| -> u8 {
                const L: [u8; 6] = [0, 95, 135, 175, 215, 255];
                L[usize::from(v)]
            };
            Rgb(level(i / 36), level((i / 6) % 6), level(i % 6))
        }
        _ => {
            let g = u8::try_from(8 + 10 * (n.min(255) - 232)).unwrap_or(238);
            Rgb(g, g, g)
        }
    }
}

/// 글자를 칠하는 붓 — 색이 `None` 이면 기본색이다.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Pen {
    fg: Option<Rgb>,
    bg: Option<Rgb>,
    bold: bool,
    underline: bool,
    inverse: bool,
}

impl Pen {
    /// 실제로 칠하는 글자색 · 바탕색(뒤집기를 푼다).
    fn colors(self) -> (Rgb, Rgb) {
        let fg = self.fg.unwrap_or(DEFAULT_FG);
        let bg = self.bg.unwrap_or(DEFAULT_BG);
        if self.inverse {
            (bg, fg)
        } else {
            (fg, bg)
        }
    }
}

/// 칸 하나 — 넓은 글자는 앞 칸(`Lead`)에 글자, 뒤 칸(`Tail`)은 비운 짝이다.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Span {
    One,
    Lead,
    Tail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cell {
    ch: char,
    span: Span,
    pen: Pen,
}

impl Cell {
    fn blank(pen: Pen) -> Self {
        // 지운 칸은 지금 붓의 바탕색만 받는다(바탕색 지우기 — xterm 과 같다).
        Cell {
            ch: ' ',
            span: Span::One,
            pen: Pen {
                bg: pen.bg,
                inverse: pen.inverse,
                ..Pen::default()
            },
        }
    }
}

/// 동아시아 넓은 글자(W · F)인가 — 콘솔 호스트가 두 칸에 놓는 글자.
fn wide(c: char) -> bool {
    const RANGES: [(u32, u32); 21] = [
        (0x1100, 0x115F),
        (0x231A, 0x231B),
        (0x2329, 0x232A),
        (0x23E9, 0x23EC),
        (0x2E80, 0x303E),
        (0x3041, 0x33FF),
        (0x3400, 0x4DBF),
        (0x4E00, 0x9FFF),
        (0xA000, 0xA4CF),
        (0xA960, 0xA97F),
        (0xAC00, 0xD7A3),
        (0xF900, 0xFAFF),
        (0xFE10, 0xFE19),
        (0xFE30, 0xFE6F),
        (0xFF00, 0xFF60),
        (0xFFE0, 0xFFE6),
        (0x1F300, 0x1F64F),
        (0x1F900, 0x1F9FF),
        (0x20000, 0x2FFFD),
        (0x30000, 0x3FFFD),
        (0x2614, 0x2615),
    ];
    let u = u32::from(c);
    RANGES.iter().any(|&(a, b)| (a..=b).contains(&u))
}

/// 파서의 자리.
#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Ground,
    Esc,
    /// 문자 집합 고르기(`ESC ( B` 꼴) — 다음 글자 하나를 먹는다.
    Charset,
    Csi(String),
    Osc,
    /// OSC 안에서 ESC 를 받았다 — 다음이 `\` 면 끝이다.
    OscEsc,
}

/// 화면 — 콘솔 호스트가 가상 콘솔로 내보낸 것을 칸에 다시 놓는다.
pub(crate) struct Term {
    cols: usize,
    rows: usize,
    grid: Vec<Vec<Cell>>,
    x: usize,
    y: usize,
    pen: Pen,
    /// 마지막 칸에 쓴 뒤 — 다음 글자가 오면 그때 줄을 바꾼다(콘솔 · xterm 의 늦은 줄바꿈).
    wrap: bool,
    saved: (usize, usize, Pen),
    top: usize,
    bottom: usize,
    state: State,
    /// 맨 윗줄이 화면 밖으로 밀려 올라간 줄 수 — 첫 화면은 0 이어야 배너가 온전하다([`frame`]).
    lost: usize,
}

impl Term {
    pub(crate) fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.max(1);
        let rows = rows.max(1);
        Term {
            cols,
            rows,
            grid: vec![vec![Cell::blank(Pen::default()); cols]; rows],
            x: 0,
            y: 0,
            pen: Pen::default(),
            wrap: false,
            saved: (0, 0, Pen::default()),
            top: 0,
            bottom: rows - 1,
            state: State::Ground,
            lost: 0,
        }
    }

    pub(crate) fn feed(&mut self, text: &str) {
        for c in text.chars() {
            self.step(c);
        }
    }

    fn step(&mut self, c: char) {
        match std::mem::replace(&mut self.state, State::Ground) {
            State::Ground => self.ground(c),
            State::Esc => self.escape(c),
            State::Charset => {}
            State::Csi(mut buf) => {
                if ('\u{40}'..='\u{7e}').contains(&c) {
                    self.csi(&buf, c);
                } else if c == '\u{1b}' {
                    self.state = State::Esc;
                } else {
                    buf.push(c);
                    self.state = State::Csi(buf);
                }
            }
            State::Osc => {
                self.state = match c {
                    '\u{07}' => State::Ground,
                    '\u{1b}' => State::OscEsc,
                    _ => State::Osc,
                }
            }
            State::OscEsc => {
                if c != '\\' {
                    self.state = State::Osc;
                }
            }
        }
    }

    fn ground(&mut self, c: char) {
        match c {
            '\u{1b}' => self.state = State::Esc,
            '\r' => {
                self.x = 0;
                self.wrap = false;
            }
            '\n' | '\u{0b}' | '\u{0c}' => {
                self.wrap = false;
                self.line_feed();
            }
            '\u{08}' => {
                self.wrap = false;
                self.x = self.x.saturating_sub(1);
            }
            '\t' => {
                self.wrap = false;
                self.x = ((self.x / 8 + 1) * 8).min(self.cols - 1);
            }
            c if (c as u32) < 0x20 || c == '\u{7f}' => {}
            c => self.print(c),
        }
    }

    fn escape(&mut self, c: char) {
        match c {
            '[' => self.state = State::Csi(String::new()),
            ']' => self.state = State::Osc,
            '(' | ')' | '*' | '+' => self.state = State::Charset,
            '7' => self.saved = (self.x, self.y, self.pen),
            '8' => {
                (self.x, self.y, self.pen) = self.saved;
                self.wrap = false;
            }
            'D' => self.line_feed(),
            'E' => {
                self.x = 0;
                self.line_feed();
            }
            'M' => {
                if self.y == self.top {
                    self.scroll_down(1);
                } else {
                    self.y = self.y.saturating_sub(1);
                }
            }
            'c' => *self = Term::new(self.cols, self.rows),
            _ => {}
        }
    }

    fn print(&mut self, c: char) {
        let w = if wide(c) { 2 } else { 1 };
        if self.wrap {
            self.x = 0;
            self.line_feed();
            self.wrap = false;
        }
        if w == 2 && self.x + 1 >= self.cols {
            // 넓은 글자가 마지막 칸에 들지 않는다 — 그 칸을 비우고 다음 줄에 놓는다.
            self.put(self.x, Cell::blank(self.pen));
            self.x = 0;
            self.line_feed();
        }
        let pen = self.pen;
        if w == 2 {
            self.put(
                self.x,
                Cell {
                    ch: c,
                    span: Span::Lead,
                    pen,
                },
            );
            self.put(
                self.x + 1,
                Cell {
                    ch: ' ',
                    span: Span::Tail,
                    pen,
                },
            );
        } else {
            self.put(
                self.x,
                Cell {
                    ch: c,
                    span: Span::One,
                    pen,
                },
            );
        }
        self.x += w;
        if self.x >= self.cols {
            self.x = self.cols - 1;
            self.wrap = true;
        }
    }

    /// 칸 하나를 쓴다 — 넓은 글자의 반쪽을 덮으면 남은 반쪽을 비운다.
    fn put(&mut self, x: usize, cell: Cell) {
        if x >= self.cols {
            return;
        }
        let row = &mut self.grid[self.y];
        match row[x].span {
            Span::Lead if x + 1 < self.cols && cell.span != Span::Lead => {
                row[x + 1] = Cell::blank(row[x + 1].pen)
            }
            Span::Tail if x > 0 && cell.span != Span::Tail => {
                row[x - 1] = Cell::blank(row[x - 1].pen)
            }
            _ => {}
        }
        row[x] = cell;
    }

    fn line_feed(&mut self) {
        if self.y == self.bottom {
            self.scroll_up(1);
        } else if self.y + 1 < self.rows {
            self.y += 1;
        }
    }

    fn scroll_up(&mut self, n: usize) {
        let n = n.min(self.bottom + 1 - self.top);
        if self.top == 0 {
            self.lost += n;
        }
        for _ in 0..n {
            self.grid.remove(self.top);
            self.grid
                .insert(self.bottom, vec![Cell::blank(self.pen); self.cols]);
        }
    }

    fn scroll_down(&mut self, n: usize) {
        for _ in 0..n.min(self.bottom + 1 - self.top) {
            self.grid.remove(self.bottom);
            self.grid
                .insert(self.top, vec![Cell::blank(self.pen); self.cols]);
        }
    }

    fn erase(&mut self, y: usize, from: usize, to: usize) {
        let blank = Cell::blank(self.pen);
        for x in from..to.min(self.cols) {
            self.grid[y][x] = blank;
        }
    }

    fn csi(&mut self, buf: &str, fin: char) {
        let private = buf.starts_with(['?', '>', '=', '<']);
        let body: String = buf
            .chars()
            .filter(|c| c.is_ascii_digit() || *c == ';' || *c == ':')
            .collect();
        let params: Vec<usize> = if body.is_empty() {
            Vec::new()
        } else {
            body.split([';', ':'])
                .map(|p| p.parse().unwrap_or(0))
                .collect()
        };
        if private {
            return; // 모드(커서 보이기 · 마우스 · 대체 화면)는 화면의 글자를 바꾸지 않는다.
        }
        let p = |i: usize, d: usize| params.get(i).copied().filter(|&v| v != 0).unwrap_or(d);
        let raw = |i: usize| params.get(i).copied().unwrap_or(0);
        let (cols, rows) = (self.cols, self.rows);
        match fin {
            'A' => self.y = self.y.saturating_sub(p(0, 1)),
            'B' | 'e' => self.y = (self.y + p(0, 1)).min(rows - 1),
            'C' | 'a' => self.x = (self.x + p(0, 1)).min(cols - 1),
            'D' => self.x = self.x.saturating_sub(p(0, 1)),
            'E' => {
                self.y = (self.y + p(0, 1)).min(rows - 1);
                self.x = 0;
            }
            'F' => {
                self.y = self.y.saturating_sub(p(0, 1));
                self.x = 0;
            }
            'G' | '`' => self.x = (p(0, 1) - 1).min(cols - 1),
            'd' => self.y = (p(0, 1) - 1).min(rows - 1),
            'H' | 'f' => {
                self.y = (p(0, 1) - 1).min(rows - 1);
                self.x = (p(1, 1) - 1).min(cols - 1);
            }
            'J' => {
                let (x, y) = (self.x, self.y);
                match raw(0) {
                    0 => {
                        self.erase(y, x, cols);
                        for r in y + 1..rows {
                            self.erase(r, 0, cols);
                        }
                    }
                    1 => {
                        for r in 0..y {
                            self.erase(r, 0, cols);
                        }
                        self.erase(y, 0, x + 1);
                    }
                    _ => {
                        for r in 0..rows {
                            self.erase(r, 0, cols);
                        }
                    }
                }
            }
            'K' => {
                let (x, y) = (self.x, self.y);
                match raw(0) {
                    0 => self.erase(y, x, cols),
                    1 => self.erase(y, 0, x + 1),
                    _ => self.erase(y, 0, cols),
                }
            }
            'X' => {
                let (x, y) = (self.x, self.y);
                self.erase(y, x, x + p(0, 1));
            }
            'P' => {
                let (x, y, n) = (self.x, self.y, p(0, 1));
                let blank = Cell::blank(self.pen);
                let row = &mut self.grid[y];
                for _ in 0..n.min(cols - x) {
                    row.remove(x);
                    row.push(blank);
                }
            }
            '@' => {
                let (x, y, n) = (self.x, self.y, p(0, 1));
                let blank = Cell::blank(self.pen);
                let row = &mut self.grid[y];
                for _ in 0..n.min(cols - x) {
                    row.insert(x, blank);
                    row.pop();
                }
            }
            'L' | 'M' if (self.top..=self.bottom).contains(&self.y) => {
                let (top, n) = (self.top, p(0, 1));
                self.top = self.y;
                if fin == 'L' {
                    self.scroll_down(n);
                } else {
                    self.scroll_up(n);
                }
                self.top = top;
                self.x = 0;
            }
            'S' => self.scroll_up(p(0, 1)),
            'T' => self.scroll_down(p(0, 1)),
            'r' => {
                let top = p(0, 1) - 1;
                let bottom = p(1, rows) - 1;
                if top < bottom && bottom < rows {
                    self.top = top;
                    self.bottom = bottom;
                    self.x = 0;
                    self.y = 0;
                }
            }
            's' => self.saved = (self.x, self.y, self.pen),
            'u' => (self.x, self.y, self.pen) = self.saved,
            'm' => self.sgr(&params),
            _ => {}
        }
        self.wrap = false;
    }

    fn sgr(&mut self, params: &[usize]) {
        if params.is_empty() {
            self.pen = Pen::default();
            return;
        }
        let mut i = 0;
        while i < params.len() {
            let v = params[i];
            match v {
                0 => self.pen = Pen::default(),
                1 => self.pen.bold = true,
                22 => self.pen.bold = false,
                4 => self.pen.underline = true,
                24 => self.pen.underline = false,
                7 => self.pen.inverse = true,
                27 => self.pen.inverse = false,
                30..=37 => self.pen.fg = Some(PALETTE[v - 30]),
                90..=97 => self.pen.fg = Some(PALETTE[v - 90 + 8]),
                39 => self.pen.fg = None,
                40..=47 => self.pen.bg = Some(PALETTE[v - 40]),
                100..=107 => self.pen.bg = Some(PALETTE[v - 100 + 8]),
                49 => self.pen.bg = None,
                38 | 48 => {
                    let color = match params.get(i + 1) {
                        Some(5) => {
                            let c = params.get(i + 2).map(|&n| xterm256(n.min(255) as u16));
                            i += 2;
                            c
                        }
                        Some(2) => {
                            let ch = |k: usize| {
                                u8::try_from(params.get(i + k).copied().unwrap_or(0).min(255))
                                    .unwrap_or(255)
                            };
                            let c = Some(Rgb(ch(2), ch(3), ch(4)));
                            i += 4;
                            c
                        }
                        _ => None,
                    };
                    if v == 38 {
                        self.pen.fg = color;
                    } else {
                        self.pen.bg = color;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    /// 한 줄의 글자(넓은 글자의 뒤 칸은 빼고 · 끝 빈칸은 걷고).
    fn line(&self, y: usize) -> String {
        let s: String = self.grid[y]
            .iter()
            .filter(|c| c.span != Span::Tail)
            .map(|c| c.ch)
            .collect();
        s.trim_end().to_string()
    }

    /// 빈 줄인가 — 글자도 칠한 바탕도 없다.
    fn blank_row(&self, y: usize) -> bool {
        self.grid[y]
            .iter()
            .all(|c| c.ch == ' ' && c.pen.colors().1 == DEFAULT_BG)
    }
}

/// 그림의 첫 줄 표지 — 그 화면 앞에 남은 지난 출력(앞 항목의 진행 줄 · 메뉴의 남은 줄 · 복원 계획 줄)을 걷는다.
/// 줄 앞 빈칸을 걷은 글자가 이 말로 시작하는 첫 줄부터 그린다. 엔진의 문구다 — `crates/remedy-cli/src/all.rs` 의
/// 빠른 검사 요약 머리 · 찾은 것 모두 치료하기의 첫 줄, `restore_cmd.rs` 의 복원한 줄. 첫 화면(`menu`)은 표지 없이
/// 맨 윗줄부터다(배너가 그 줄이다).
fn top_mark(lang: &str, shot: &str) -> Option<&'static str> {
    let ko = lang == "ko";
    match shot {
        "scan" => Some(if ko {
            "빠른 검사 결과"
        } else {
            "Quick scan results"
        }),
        "treat" => Some(if ko {
            "찾은 것 모두 치료하기 —"
        } else {
            "Treat everything found —"
        }),
        "restore" => Some(if ko { "복원 [" } else { "restored [" }),
        _ => None,
    }
}

/// 그릴 줄 — 첫 줄부터 마지막 빈 줄 아닌 줄까지(양 끝 포함).
///
/// - 첫 화면은 **맨 윗줄이 밀려 올라가지 않았어야** 한다. 메뉴는 창 높이 안에서만 넘겨 보이고 배너 다섯 줄은 그 밖이라,
///   창이 낮으면 배너 윗줄이 잘린 채 그려진다(2026-12-10 · 30줄 창의 메뉴 32줄). 그러면 그리지 않고 멈춘다 — 화면 받기
///   (`Invoke-ReadmeScreens.ps1`)가 창 높이를 꾸러미의 룰 수에 맞춰 정한다.
/// - 나머지 셋은 [`top_mark`] 의 줄부터다. 그 줄이 화면에 없으면 멈춘다(엔진 문구가 바뀌었다 — 표지를 고친다).
fn frame(term: &Term, lang: &str, shot: &str) -> Result<(usize, usize), String> {
    let top = match top_mark(lang, shot) {
        None if term.lost > 0 => {
            return Err(format!(
                "{lang} {shot} — 화면이 창({}줄)보다 길어 맨 윗줄 {}줄이 밀려 올라갔다(배너가 잘린다) — 화면 받기의 창 높이를 늘린다",
                term.rows, term.lost
            ))
        }
        None => 0,
        Some(mark) => (0..term.rows)
            .find(|&y| term.line(y).trim_start().starts_with(mark))
            .ok_or_else(|| {
                format!("{lang} {shot} — 첫 줄 표지 '{mark}' 가 화면에 없다(엔진 문구가 바뀌었으면 shots.rs 의 top_mark 를 고친다)")
            })?,
    };
    let bottom = (top..term.rows)
        .rev()
        .find(|&y| !term.blank_row(y))
        .unwrap_or(top);
    Ok((top, bottom))
}

fn hex(c: Rgb) -> String {
    format!("#{:02X}{:02X}{:02X}", c.0, c.1, c.2)
}

fn xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// 한 줄의 조각 — 같은 색 · 굵기 · 칸 폭(한 칸 · 두 칸)의 이어진 칸.
struct Run {
    col: usize,
    cells: usize,
    text: String,
    fg: Rgb,
    bg: Rgb,
    bold: bool,
    underline: bool,
}

// 바탕 상자는 `svg` 가 칸에서 따로 묶는다 — 조각의 `bg` 는 조각을 가르는 데만 쓴다.

fn runs(row: &[Cell]) -> Vec<Run> {
    let mut out: Vec<Run> = Vec::new();
    let mut x = 0;
    while x < row.len() {
        let c = row[x];
        if c.span == Span::Tail {
            x += 1;
            continue;
        }
        let (fg, bg) = c.pen.colors();
        let two = c.span == Span::Lead;
        let w = if two { 2 } else { 1 };
        let same = out.last().is_some_and(|r| {
            r.col + r.cells == x
                && r.fg == fg
                && r.bg == bg
                && r.bold == c.pen.bold
                && r.underline == c.pen.underline
                && (r.cells == r.text.chars().count() * 2) == two
        });
        if same {
            let r = out.last_mut().expect("방금 본 조각");
            r.cells += w;
            r.text.push(c.ch);
        } else {
            out.push(Run {
                col: x,
                cells: w,
                text: c.ch.to_string(),
                fg,
                bg,
                bold: c.pen.bold,
                underline: c.pen.underline,
            });
        }
        x += w;
    }
    out
}

/// 화면의 `rows`(첫 줄 · 끝 줄 — 양 끝 포함 · [`frame`])를 SVG 로 — 같은 화면이면 같은 바이트다.
pub(crate) fn svg(term: &Term, title: &str, rows: (usize, usize)) -> String {
    let (first, last) = (rows.0, rows.1.min(term.rows - 1));
    let width = term.cols * CELL_W + 2 * PAD;
    let height = (last + 1 - first.min(last)) * LINE_H + 2 * PAD;
    let mut rects = String::new();
    let mut texts = String::new();
    for (i, row) in term.grid[first.min(last)..=last].iter().enumerate() {
        let top = PAD + i * LINE_H;
        // 바탕은 같은 색이 이어진 칸끼리 한 상자다(글자 폭 · 굵기와 상관없이).
        let mut x0 = 0;
        while x0 < row.len() {
            let bg = row[x0].pen.colors().1;
            let mut x1 = x0 + 1;
            while x1 < row.len() && row[x1].pen.colors().1 == bg {
                x1 += 1;
            }
            if bg != DEFAULT_BG {
                rects.push_str(&format!(
                    "<rect x=\"{}\" y=\"{top}\" width=\"{}\" height=\"{LINE_H}\" fill=\"{}\"/>\n",
                    PAD + x0 * CELL_W,
                    (x1 - x0) * CELL_W,
                    hex(bg)
                ));
            }
            x0 = x1;
        }
        for r in runs(row) {
            let x = PAD + r.col * CELL_W;
            // 글자 조각은 앞뒤 빈칸을 걷고 그 자리에서 시작한다 — 한 칸 글자의 칸 수는 글자 수와 같다.
            let lead = r.text.chars().take_while(|c| *c == ' ').count();
            let body = r.text.trim();
            if body.is_empty() {
                continue;
            }
            let per = if r.cells == r.text.chars().count() * 2 {
                2
            } else {
                1
            };
            let cells = body.chars().count() * per;
            let mut attrs = format!(
                "x=\"{}\" y=\"{}\" textLength=\"{}\"",
                x + lead * per * CELL_W,
                top + BASELINE,
                cells * CELL_W
            );
            if r.fg != DEFAULT_FG {
                attrs.push_str(&format!(" fill=\"{}\"", hex(r.fg)));
            }
            if r.bold {
                attrs.push_str(" font-weight=\"bold\"");
            }
            if r.underline {
                attrs.push_str(" text-decoration=\"underline\"");
            }
            texts.push_str(&format!("<text {attrs}>{}</text>\n", xml(body)));
        }
    }
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" \
         viewBox=\"0 0 {width} {height}\" role=\"img\">\n\
         <title>{}</title>\n\
         <rect width=\"{width}\" height=\"{height}\" rx=\"8\" fill=\"{}\"/>\n\
         {rects}\
         <g font-family=\"'Cascadia Mono', Consolas, 'D2Coding', 'Noto Sans Mono CJK KR', 'Malgun Gothic', monospace\" \
         font-size=\"{FONT_PX}\" fill=\"{}\" xml:space=\"preserve\">\n\
         {texts}</g>\n</svg>\n",
        xml(title),
        hex(DEFAULT_BG),
        hex(DEFAULT_FG)
    )
}

/// 바이트의 앞 `upto` 를 화면에 놓는다 — 자리가 UTF-8 글자 가운데면 그 글자 앞까지.
pub(crate) fn screen_at(raw: &[u8], upto: usize, cols: usize, rows: usize) -> Term {
    let mut end = upto.min(raw.len());
    while end > 0 && end < raw.len() && (raw[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    let mut t = Term::new(cols, rows);
    t.feed(&String::from_utf8_lossy(&raw[..end]));
    t
}

/// `<이름> <바이트 위치>` 줄들.
fn marks(text: &str) -> Result<BTreeMap<String, usize>, String> {
    let mut out = BTreeMap::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (name, at) = line
            .split_once(' ')
            .ok_or_else(|| format!("찍은 자리 줄 '{line}' — '<이름> <바이트 위치>' 꼴이다"))?;
        let at: usize = at
            .trim()
            .parse()
            .map_err(|_| format!("찍은 자리 줄 '{line}' 의 위치가 수가 아니다"))?;
        out.insert(name.to_string(), at);
    }
    Ok(out)
}

fn meta(text: &str) -> Result<(usize, usize, String), String> {
    let mut kv = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let num = |k: &str| -> Result<usize, String> {
        kv.get(k)
            .and_then(|v| v.parse().ok())
            .filter(|&n: &usize| {
                (20..=400).contains(&n) || (k == "rows" && (10..=200).contains(&n))
            })
            .ok_or_else(|| format!("meta.txt 의 {k} 가 없거나 수가 아니다"))
    };
    Ok((
        num("cols")?,
        num("rows")?,
        kv.get("tag").cloned().unwrap_or_default(),
    ))
}

/// 화면 이름의 설명 — SVG 의 `<title>`(그림을 읽지 못하는 사람 · 검색).
fn title_of(lang: &str, shot: &str, tag: &str) -> String {
    let ko = lang == "ko";
    let what = match (shot, ko) {
        ("menu", true) => "검사할 항목을 고르는 첫 화면",
        ("menu", false) => "The first screen, where you choose what to scan",
        ("scan", true) => "빠른 검사 결과와 다음 할 일",
        ("scan", false) => "Quick scan results and next steps",
        ("treat", true) => "치료 — 바꿀 것을 모두 보여 드린 뒤 승인을 묻는 화면",
        ("treat", false) => "Treatment — everything that will change, shown before you approve",
        ("restore", true) => "치료 전으로 복원한 결과",
        (_, false) => "The result of undoing a treatment",
        _ => "",
    };
    if tag.is_empty() {
        format!("remedy — {what}")
    } else {
        format!("remedy {tag} — {what}")
    }
}

pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let arg = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let from = arg("--from").ok_or("cargo xtask shots --from <받은 폴더> [--out <폴더>]")?;
    let from = Path::new(&from);
    let out = arg("--out")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| root.join("docs/images/screens"));
    let read = |p: &Path| std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()));
    let (cols, rows, tag) = meta(&read(&from.join("meta.txt"))?)?;

    let mut langs: Vec<String> = std::fs::read_dir(from)
        .map_err(|e| format!("{}: {e}", from.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter_map(|n| n.strip_suffix(".raw").map(str::to_string))
        .collect();
    langs.sort();
    if langs.is_empty() {
        return Err(format!("{} 에 <말>.raw 가 없다", from.display()));
    }
    // 다 지은 뒤에 쓴다 — 하나라도 모자라면 아무것도 바꾸지 않는다.
    let mut files = Vec::new();
    for lang in &langs {
        let raw = std::fs::read(from.join(format!("{lang}.raw")))
            .map_err(|e| format!("{lang}.raw: {e}"))?;
        let marks = marks(&read(&from.join(format!("{lang}.marks")))?)?;
        for shot in SHOTS {
            let at = *marks.get(shot).ok_or_else(|| {
                format!("{lang}.marks 에 '{shot}' 이 없다 — 그 화면을 받지 못했다")
            })?;
            let term = screen_at(&raw, at, cols, rows);
            let lines = frame(&term, lang, shot)?;
            files.push((
                out.join(lang).join(format!("{shot}.svg")),
                svg(&term, &title_of(lang, shot, &tag), lines),
            ));
        }
    }
    for (path, body) in &files {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::write(path, body).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    println!(
        "shots — {} 화면 {}장을 그렸다({}칸 × {}줄{}) → {}",
        langs.join(" · "),
        files.len(),
        cols,
        rows,
        if tag.is_empty() {
            String::new()
        } else {
            format!(" · {tag}")
        },
        out.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn screen(cols: usize, rows: usize, s: &str) -> Term {
        let mut t = Term::new(cols, rows);
        t.feed(s);
        t
    }

    #[test]
    fn text_lands_where_the_console_put_it() {
        let t = screen(20, 4, "ab\r\ncd\x1b[3;5Hxy\x1b[1;2HZ");
        assert_eq!(t.line(0), "aZ");
        assert_eq!(t.line(1), "cd");
        assert_eq!(t.line(2), "    xy");
    }

    #[test]
    fn erase_clears_the_line_and_the_screen() {
        let t = screen(10, 3, "hello\x1b[1;3H\x1b[K\r\nworld\x1b[2J");
        assert_eq!((t.line(0), t.line(1)), (String::new(), String::new()));
        let t = screen(10, 3, "hello\x1b[1;3H\x1b[1K");
        assert_eq!(t.line(0), "   lo");
        let t = screen(10, 3, "hello\x1b[1;2H\x1b[2X");
        assert_eq!(t.line(0), "h  lo");
    }

    /// 넓은 글자는 두 칸 — 그 뒤 글자는 두 칸 뒤에 선다. 반쪽을 덮으면 남은 반쪽이 빈다.
    #[test]
    fn hangul_takes_two_cells() {
        let t = screen(10, 2, "가a\x1b[1;2Hb");
        assert_eq!(t.line(0), " ba");
        let t = screen(10, 2, "한글·x");
        assert_eq!(t.line(0), "한글·x");
        assert_eq!(
            t.grid[0][5].ch, 'x',
            "가운뎃점은 한 칸이다(콘솔 호스트와 같다)"
        );
    }

    #[test]
    fn the_last_row_scrolls_and_lines_wrap_late() {
        let t = screen(5, 2, "1\r\n2\r\n3");
        assert_eq!((t.line(0), t.line(1)), ("2".to_string(), "3".to_string()));
        let t = screen(3, 3, "abc");
        assert_eq!((t.line(0), t.line(1)), ("abc".to_string(), String::new()));
        let t = screen(3, 3, "abcd");
        assert_eq!((t.line(0), t.line(1)), ("abc".to_string(), "d".to_string()));
    }

    #[test]
    fn colors_follow_sgr() {
        let t = screen(
            10,
            1,
            "\x1b[32ma\x1b[38;5;160mb\x1b[48;2;1;2;3mc\x1b[0;7md\x1b[1;97me",
        );
        let g = &t.grid[0];
        assert_eq!(g[0].pen.fg, Some(PALETTE[2]));
        assert_eq!(g[1].pen.fg, Some(Rgb(215, 0, 0)));
        assert_eq!(g[2].pen.bg, Some(Rgb(1, 2, 3)));
        assert_eq!(g[3].pen.colors(), (DEFAULT_BG, DEFAULT_FG), "뒤집기");
        assert!(g[4].pen.bold && g[4].pen.fg == Some(PALETTE[15]));
    }

    #[test]
    fn titles_and_modes_do_not_draw() {
        let t = screen(
            30,
            1,
            "\x1b]0;C:\\remedy\\remedy.exe\x07\x1b[?25l\x1b[?9001hok\x1b]0;t\x1b\\!",
        );
        assert_eq!(t.line(0), "ok!");
    }

    /// 글자는 한 조각으로 남는다 — 누출 검사가 그림 속 경로를 그대로 읽는다. 색 칠한 빈칸은 바탕 상자다.
    #[test]
    fn the_svg_keeps_text_whole_and_paints_colored_blanks() {
        let t = screen(
            60,
            2,
            "C:\\Users\\test\\AppData <&>\r\n\x1b[48;5;234m  \x1b[0m한글",
        );
        let s = svg(&t, "제목 & 화면", (0, 1));
        assert!(
            s.contains(">C:\\Users\\test\\AppData &lt;&amp;&gt;</text>"),
            "{s}"
        );
        assert!(s.contains("<title>제목 &amp; 화면</title>"), "{s}");
        assert!(s.contains("fill=\"#1C1C1C\"/>"), "바탕 상자: {s}");
        // 한글 두 글자는 네 칸 — x 는 둘째 칸 뒤(16 + 2 × 9).
        assert!(
            s.contains("x=\"34\" y=\"51\" textLength=\"36\">한글</text>"),
            "{s}"
        );
        assert_eq!(s, svg(&t, "제목 & 화면", (0, 1)), "같은 화면은 같은 바이트");
    }

    /// 그림은 [`frame`] 의 줄만 — 높이는 그 줄 수이고 첫 줄이 맨 위에 선다.
    #[test]
    fn the_svg_draws_only_the_framed_rows() {
        let t = screen(20, 5, "old\r\nQuick scan results\r\nok");
        let s = svg(&t, "t", (1, 2));
        assert!(s.contains("height=\"72\""), "두 줄 · {s}");
        assert!(
            s.contains("y=\"31\" textLength=\"162\">Quick scan results</text>"),
            "{s}"
        );
        assert!(!s.contains(">old<"), "{s}");
    }

    /// 나머지 셋은 표지 줄부터 마지막 글자 줄까지 — 앞의 지난 출력과 아래 빈 줄을 걷는다. 표지가 없으면 멈춘다.
    #[test]
    fn a_shot_starts_at_its_mark_and_drops_the_blank_tail() {
        let t = screen(
            40,
            8,
            "[10/10] x\r\n\r\nQuick scan results — 3 items\r\n  found 1\r\n\r\nNext",
        );
        assert_eq!(frame(&t, "en", "scan"), Ok((2, 5)));
        // 한국어 복원 화면은 표지 줄 앞에 '복원' 으로 시작하는 계획 줄이 있다(실제 화면) — 표지의 ' [' 가 그 줄을 거른다.
        let t = screen(
            40,
            6,
            "        복원 불가  ctime: x\r\n복원할 항목 6건\r\n  [e0] a\r\n\r\n  복원 [e0] a\r\n  복원 [e1] b",
        );
        assert_eq!(frame(&t, "ko", "restore"), Ok((4, 5)));
        let t = screen(30, 4, "> 16. Treat everything found (1)\r\n");
        assert!(frame(&t, "en", "treat").is_err(), "메뉴 줄은 표지가 아니다");
    }

    /// 첫 화면은 맨 윗줄이 밀려 올라가면 그리지 않는다 — 배너가 잘린 그림을 내지 않는다(2026-12-10 · 30줄 창).
    #[test]
    fn the_first_screen_refuses_a_banner_pushed_off_the_top() {
        let t = screen(10, 3, "\x1b[48;5;234m  \x1b[0m\r\nb\r\nc");
        assert_eq!(frame(&t, "en", "menu"), Ok((0, 2)));
        let t = screen(10, 3, "\x1b[48;5;234m  \x1b[0m\r\nb\r\nc\r\nd");
        let e = frame(&t, "ko", "menu").expect_err("한 줄이 밀려 올라갔다");
        assert!(e.contains("1줄이 밀려 올라갔다"), "{e}");
    }

    #[test]
    fn a_mark_inside_a_character_stops_before_it() {
        let raw = "가나".as_bytes();
        let t = screen_at(raw, 4, 10, 1);
        assert_eq!(t.line(0), "가");
    }

    #[test]
    fn marks_and_meta_are_read_strictly() {
        let m = marks("menu 10\nscan 20\n").expect("자리");
        assert_eq!(m.get("scan"), Some(&20));
        assert!(marks("menu ten").is_err());
        assert_eq!(
            meta("cols=124\nrows=30\ntag=rules-x\n").expect("meta"),
            (124, 30, "rules-x".to_string())
        );
        assert!(meta("cols=5\nrows=30").is_err());
    }
}
