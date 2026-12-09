//! `cargo xtask console-en` — **영어 콘솔 기준선에 제품이 낸 한글이 남았는가**(언어 통일 목표의 L5 a).
//!
//! # 무엇을 막는가
//!
//! 영어로 받은 캡처(`console-{win,linux}-en.txt`)에 한글 줄이 남으면 그 자리가 영어 짝이 빠진 제품 문구다.
//! `console-diff` 는 *"전과 달라졌는가"* 만 보므로 한글 줄이 기준선에 한 번 들어가면 그 뒤로는 아무것도 울지
//! 않는다 — 2026-12-07 에 영어 기준선 둘을 줄마다 갈라 보니 영어 짝이 빠진 제품 줄이 158 이었다. 이 검사는
//! *"영어 화면에 제품 한글이 있는가"* 를 본다. 커밋된 영어 기준선 둘만 읽어 아무 데서나 돈다(`all` 에도 있다).
//! 한국어 기준선은 보지 않는다.
//!
//! # 한글 줄을 네 갈래로 가른다
//!
//! 영어 캡처의 한글이 다 제품 탓은 아니다. 하네스가 스스로 찍는 줄은 한국어로 두기로 했고(2026-12-07 결정), 두 말을
//! 나란히 보이려고 일부러 한국어로 받는 절이 있다. 절은 `########## <id>. ` 머리로 가르고, 갈래는 이 차례로 정한다 —
//! 앞에서 맞은 갈래가 이긴다.
//!
//! | 갈래 | 무엇 | 표 |
//! |---|---|---|
//! | 하네스 | 절 머리 · 꼴(`--- … ---` · `=== … ===` · 줄 전체가 대괄호 · `(영어)`) · 절마다 정한 앞머리 | [`SHAPES`] · [`PREFIXES`] |
//! | 일부러 한국어 | 절 통째 · 절 안의 토막(시작 줄 → 끝 줄) | [`WHOLE`] · [`BLOCKS`] |
//! | 예외 | OS 가 지역화한 `…: <문구> (os error N)` 을 지우면 한글이 없는 줄 · 제품이 일부러 두 말로 내는 `--lang` 알림 | [`EXCEPTS`] |
//! | 제품 | 나머지 — **0 이어야 한다** | |
//!
//! 입력 되풀이(하네스가 넘긴 `없는것` · pty 가 되비친 `아니오`)는 예외로 두지 않는다 — 영어 캡처는 입력을 ASCII 로
//! 넘긴다(차례 5 ⑥ 의 하네스 고침).
//!
//! # 셈을 묶는다 — 넓은 꼴이 제품 줄을 삼키지 못하게
//!
//! 꼴 · 앞머리 · 예외는 줄을 *읽지 않고* 넘기는 자리다. `[…]` 꼴은 대괄호로 감싼 한국어 제품 줄도 삼킨다. 그래서 항목마다
//! OS 별로 맞은 줄 수를 표에 적고 **다르면 실패한다**. 일부러 한국어 항목은 수를 묶지 않는다 — 그 절의 화면이 바뀌는
//! 것은 이 검사가 볼 일이 아니다. 다만 **한 줄도 맞지 않으면 낡은 항목**으로 실패하고, 토막이 끝 줄을 찾지 못한 채 절이
//! 끝나도 실패한다(끝 줄이 사라지면 토막이 영어 갈래까지 삼킨다).
//!
//! # 기대 셈은 커밋된 기준선의 값이다 — 재캡처 뒤 고칠 자리
//!
//! 표의 수는 2026-12-08 에 받은 영어 기준선 둘(Windows 한글 줄 142 · 리눅스 125 — 제품 0)에서 셌다. 그 앞의 2026-12-06
//! 기준선에는 제품 한글이 Windows 166 · 리눅스 89 줄 있었다 — 그 가운데 158 은 PR #264 ~ #271 이 제품 문구에 영어 짝을 달아
//! 닫았고, 97 은 하네스가 언어를 박았거나(Windows `M` · `C3`) 입력을 되울린 줄이라 차례 5 ⑥ 의 하네스 고침으로 사라졌다.
//! **재캡처 뒤에는 `cargo xtask console-en --list <받은 영어 둘>` 로 다시 세어** `# 셈` 줄의 지금 값이 하네스 줄이 바뀐
//! 만큼인지 보고 이 표를 고친다. 하네스의 한국어 줄을 더하거나 고친 회차도 같다 — 하네스가 새로 찍은 줄은 '제품' 으로 짚히므로
//! [`PREFIXES`] 에 항목을 더한다(룰 · 엔진 문구를 고칠 자리는 제품이 낸 줄뿐이다).
//!
//! # 쓰는 법
//!
//! ```text
//! cargo xtask console-en                          커밋된 영어 기준선 둘
//! cargo xtask console-en <영어 캡처>...            올리기 전의 재캡처(이름을 `-` 로 쪼갠 토막에 en 과 win · linux)
//! cargo xtask console-en --list [<영어 캡처>...]   줄마다 갈래 · 항목마다 셈(판정 없이 끝난다)
//! ```

use std::path::{Path, PathBuf};

const USAGE: &str = "사용법: cargo xtask console-en [--list] [<영어 캡처>...]";

/// 인자가 없을 때 읽는 영어 기준선 — 한국어 기준선은 보지 않는다.
const BASELINES_EN: [(Os, &str); 2] = [
    (
        Os::Win,
        "testbed/harness/baseline/console/console-win-en.txt",
    ),
    (
        Os::Linux,
        "testbed/harness/baseline/console/console-linux-en.txt",
    ),
];

/// 절 머리 — 하네스가 절마다 찍는다(`Sep` · `sep`). 절을 가르는 자리이고, 머리 줄 자체는 하네스다.
const HEAD: &str = "########## ";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Os {
    Win,
    Linux,
}

impl Os {
    fn name(self) -> &'static str {
        match self {
            Os::Win => "win",
            Os::Linux => "linux",
        }
    }

    fn idx(self) -> usize {
        match self {
            Os::Win => 0,
            Os::Linux => 1,
        }
    }
}

/// 하네스 꼴 — 절과 상관없이 줄의 모양으로 가린다. `expect` 는 `[win, linux]` 의 맞은 줄 수.
#[derive(Clone, Copy)]
struct Shape {
    name: &'static str,
    hit: fn(&str) -> bool,
    expect: [usize; 2],
    why: &'static str,
}

const SHAPES: &[Shape] = &[
    Shape {
        name: "절 머리",
        hit: is_head,
        expect: [35, 46],
        why: "절 이름 — Windows 는 끝에 경과 `[N초]` 가 붙어 절마다 한글이다",
    },
    Shape {
        name: "--- … ---",
        hit: is_dash_rule,
        expect: [7, 11],
        why: "소제목 — A7 의 두 갈래 · K 의 로그 발췌 · 조직 키 절의 꺼내기 등",
    },
    Shape {
        name: "=== … ===",
        hit: is_equals_rule,
        expect: [5, 0],
        why: "메뉴 하네스(guest/Verify-Menu.ps1)의 전사 머리 — A10 의 첫 화면 · 더 보기, A11 의 모두 검사 · 탐지만 메뉴, B1 의 감염 뒤 모두 검사",
    },
    Shape {
        name: "[…]",
        hit: is_bracketed,
        expect: [5, 2],
        why: "하네스가 붙이는 설명 · 잴 수 없었다는 표지(제품의 `[exit=` · `[1/7]` 은 뒤에 글이 와 꼴이 다르다). 리눅스 A5 는 검사가 1초 안에 끝나 심장박동을 받지 못한 기계에서만 이 꼴의 줄을 하나 더 찍는다(2026-12-08 캡처는 받았다)",
    },
    Shape {
        name: "(영어)",
        hit: is_english_mark,
        expect: [0, 1],
        why: "리눅스 A5 가 영어 갈래 앞에 찍는 표지",
    },
];

/// 하네스 줄 앞머리 — 그 절 안에서 이 앞머리로 시작하는 줄. `expect` 는 그 OS 의 맞은 줄 수.
#[derive(Clone, Copy)]
struct Prefix {
    os: Os,
    sec: &'static str,
    head: &'static str,
    expect: usize,
    why: &'static str,
}

const fn at(
    os: Os,
    sec: &'static str,
    head: &'static str,
    expect: usize,
    why: &'static str,
) -> Prefix {
    Prefix {
        os,
        sec,
        head,
        expect,
        why,
    }
}

const A0_WIN: &str = "A0 판정 표 — 진짜 콘솔에서 받은 결과 JSON 을 하네스가 표로 옮긴다";
const A0_LINUX: &str = "A0 판정 표 — 파이프 · pty 갈래를 하네스가 잰 결과";
const A4: &str = "A4 줄 수 표 — 스트림마다 센 사용법 줄 수";
const FLAGS: &str = "플래그마다 무엇을 견주는지 적은 소제목";
const ABSENT: &str = "문 앞에서 섰는가의 답(결과 폴더가 없다)";

const PREFIXES: &[Prefix] = &[
    // ── Windows — host/Capture-Console.ps1
    at(
        Os::Win,
        "0",
        "보안 제품 예외 : ",
        1,
        "랩 경로를 보안 제품 예외로 고정한 결과",
    ),
    at(
        Os::Win,
        "0",
        "배포·정리 완료 · ",
        1,
        "바이너리를 랩에 놓고 잔재를 지운 결과",
    ),
    at(Os::Win, "A6", "꾸러미: ", 1, "조립한 꾸러미의 설명"),
    at(Os::Win, "A0", "인자 없이 (더블클릭과 같은 조건)", 1, A0_WIN),
    at(Os::Win, "A0", "  Enter 전에 기다렸는가", 1, A0_WIN),
    at(Os::Win, "A0", "  프롬프트가 나왔는가", 2, A0_WIN),
    at(Os::Win, "A0", "  Enter 뒤 끝났는가", 1, A0_WIN),
    at(
        Os::Win,
        "A0",
        "인자가 있을 때 (RunOnce 의 재부팅 회차가 이 조건이다)",
        1,
        A0_WIN,
    ),
    at(Os::Win, "A0", "  입력 없이 끝났는가", 1, A0_WIN),
    at(Os::Win, "A0", "판정: ", 1, A0_WIN),
    at(Os::Win, "A7", "  없다", 1, ABSENT),
    at(Os::Win, "A8", "꾸러미: ", 1, "조립한 꾸러미의 설명"),
    at(Os::Win, "A4", "일부러 부른 사용법 — ", 1, A4),
    at(Os::Win, "A4", "  --help          stdout ", 1, A4),
    at(Os::Win, "A4", "  인자 없음        stdout ", 1, A4),
    at(Os::Win, "A4", "  --help-all      stdout ", 1, A4),
    at(Os::Win, "A4", "오류에 딸려 나온 사용법 — ", 1, A4),
    at(Os::Win, "A4", "  없는 명령        stdout ", 1, A4),
    at(Os::Win, "A4", "  없는 명령        stderr ", 1, A4),
    at(Os::Win, "B", "감염 완료 · ", 1, "감염 픽스처를 세운 결과"),
    at(Os::Win, "C3", "--ascii — ", 1, FLAGS),
    at(Os::Win, "C3", "--verbose — ", 1, FLAGS),
    at(Os::Win, "C3", "--lang — ", 1, FLAGS),
    at(Os::Win, "M", "org 키쌍 생성 OK — ", 1, "조직 키 절의 준비"),
    at(
        Os::Win,
        "M",
        "검체 2개 · 룰 생성 완료",
        1,
        "조직 키 절의 준비",
    ),
    at(Os::Win, "L", "예외 복원 완료", 1, "정리 결과"),
    at(Os::Win, "L", "정리 완료", 1, "정리 결과"),
    // ── 리눅스 — linux/capture-console.sh · linux/new-threat-fixtures.sh
    at(Os::Linux, "0", "릴리스 빌드 OK", 1, "빌드 결과"),
    at(Os::Linux, "0", "개발 빌드 OK", 1, "빌드 결과"),
    at(
        Os::Linux,
        "A0",
        "터미널이 아닐 때 (이 캡처가 받는 방식) — ",
        1,
        A0_LINUX,
    ),
    at(Os::Linux, "A0", "  파이프         ", 1, A0_LINUX),
    at(Os::Linux, "A0", "터미널일 때 — ", 1, A0_LINUX),
    at(Os::Linux, "A0", "  인자 없이       ", 1, A0_LINUX),
    at(Os::Linux, "A0", "  프롬프트        ", 1, A0_LINUX),
    at(Os::Linux, "A0", "  인자가 있을 때   ", 1, A0_LINUX),
    at(Os::Linux, "A7", "  없다", 1, ABSENT),
    at(Os::Linux, "A6", "꾸러미: ", 1, "조립한 꾸러미의 설명"),
    at(Os::Linux, "A4", "일부러 부른 사용법 — ", 1, A4),
    at(Os::Linux, "A4", "  --help          stdout ", 1, A4),
    at(Os::Linux, "A4", "  인자 없음        stdout ", 1, A4),
    at(Os::Linux, "A4", "  --help-all      stdout ", 1, A4),
    at(Os::Linux, "A4", "오류에 딸려 나온 사용법 — ", 1, A4),
    at(Os::Linux, "A4", "  없는 명령        stdout ", 1, A4),
    at(Os::Linux, "A4", "  없는 명령        stderr ", 1, A4),
    at(
        Os::Linux,
        "A5",
        "만든 것: ",
        1,
        "심장박동을 잴 루트를 만든 결과",
    ),
    at(
        Os::Linux,
        "B",
        "픽스처를 세웠다 — ",
        1,
        "감염 픽스처를 세운 결과",
    ),
    at(Os::Linux, "C4", "--ascii — ", 1, FLAGS),
    at(Os::Linux, "C4", "--verbose — ", 1, FLAGS),
    at(Os::Linux, "C4", "--lang — ", 1, FLAGS),
    at(
        Os::Linux,
        "Q0",
        "픽스처를 세웠다 — ",
        1,
        "감염 픽스처를 세운 결과",
    ),
    at(
        Os::Linux,
        "Q2",
        "  있음  ",
        3,
        "치료 뒤 남아야 하는 파일의 확인",
    ),
    at(
        Os::Linux,
        "Q2",
        "  없음  ",
        3,
        "치료 뒤 없어야 하는 파일의 확인",
    ),
    at(
        Os::Linux,
        "R",
        "org 키쌍 생성 OK — ",
        1,
        "조직 키 절의 준비",
    ),
    at(Os::Linux, "A12", "  없다", 1, ABSENT),
];

/// 일부러 한국어 — 절 통째(머리 줄은 하네스 꼴이 먼저 가져간다).
#[derive(Clone, Copy)]
struct Whole {
    os: Os,
    sec: &'static str,
    why: &'static str,
}

const WHOLE: &[Whole] = &[
    Whole {
        os: Os::Win,
        sec: "A1",
        why: "사용법 — 기본 언어. 랩 VM 의 로케일이 한국어라 PC 로케일을 따르면 한국어다",
    },
    Whole {
        os: Os::Win,
        sec: "A2",
        why: "사용법 — 한국어를 일부러 준다",
    },
    Whole {
        os: Os::Win,
        sec: "C1",
        why: "scan — 한국어. C2(영어)와 나란히 보인다",
    },
    Whole {
        os: Os::Linux,
        sec: "A2",
        why: "사용법 — 한국어를 일부러 준다",
    },
    Whole {
        os: Os::Linux,
        sec: "E1",
        why: "verify — 한국어. E2(영어)와 나란히 보인다",
    },
];

/// 토막이 열리는 자리.
#[derive(Clone, Copy)]
enum Open {
    /// 절 머리에서 연다.
    Head,
    /// 이 줄과 같은 줄 **다음부터**.
    Line(&'static str),
}

/// 토막이 닫히는 자리 — 못 찾고 절이 끝나면 실패다.
#[derive(Clone, Copy)]
enum Close {
    /// 이 줄과 같은 줄 **앞까지**(그 줄은 토막 밖).
    Before(&'static str),
    /// 이 앞머리로 시작하는 첫 줄**까지**.
    Through(&'static str),
}

impl Close {
    fn marker(self) -> &'static str {
        match self {
            Close::Before(m) | Close::Through(m) => m,
        }
    }
}

/// 일부러 한국어 — 절 안의 토막.
#[derive(Clone, Copy)]
struct Block {
    os: Os,
    sec: &'static str,
    open: Open,
    close: Close,
    why: &'static str,
}

const BLOCKS: &[Block] = &[
    Block {
        os: Os::Win,
        sec: "A7",
        open: Open::Line("--- 한국어 ---"),
        close: Close::Before("--- 영어 ---"),
        why: "권한 안내를 두 말로 나란히 — 한국어 갈래",
    },
    Block {
        os: Os::Linux,
        sec: "A7",
        open: Open::Line("--- 한국어 ---"),
        close: Close::Before("--- 영어 ---"),
        why: "권한 안내를 두 말로 나란히 — 한국어 갈래",
    },
    Block {
        os: Os::Linux,
        sec: "H1",
        open: Open::Head,
        close: Close::Through("[exit="),
        why: "인자 빠짐 오류를 두 말로 나란히 — REMEDY_LANG=ko 로 부른 첫 갈래",
    },
];

/// 예외 — 한글이 있어도 제품이 영어 짝을 빠뜨린 것이 아닌 줄. `expect` 는 `[win, linux]` 의 맞은 줄 수.
#[derive(Clone, Copy)]
struct Except {
    name: &'static str,
    hit: fn(&str) -> bool,
    expect: [usize; 2],
    why: &'static str,
}

const EXCEPTS: &[Except] = &[
    Except {
        name: "os error",
        hit: is_os_error_only,
        expect: [0, 0],
        why: "OS 가 지역화한 오류 문구(`…: <문구> (os error N)`) — 한국어 VM 이면 한국어로 온다",
    },
    Except {
        name: "두 말 줄",
        hit: is_dual_lang_note,
        expect: [0, 1],
        why: "언어를 정하기 전의 `--lang` 알림 — 제품이 두 말을 한 줄에 낸다(remedy-cli · remedy-net main.rs)",
    },
];

/// 제품이 두 말로 내는 줄의 앞뒤 — 가운데는 사람이 준 `--lang` 값이다.
const DUAL_HEAD: &str = "--lang '";
const DUAL_TAIL: &str =
    "': 모르는 언어라 무시했습니다 (ko | en) / unknown language, ignored (ko | en)";

fn is_head(l: &str) -> bool {
    l.starts_with(HEAD)
}

fn between(l: &str, open: &str, close: &str) -> bool {
    l.len() > open.len() + close.len() && l.starts_with(open) && l.ends_with(close)
}

fn is_dash_rule(l: &str) -> bool {
    between(l, "--- ", " ---")
}

fn is_equals_rule(l: &str) -> bool {
    between(l, "=== ", " ===")
}

fn is_bracketed(l: &str) -> bool {
    between(l, "[", "]")
}

fn is_english_mark(l: &str) -> bool {
    l == "(영어)"
}

fn is_dual_lang_note(l: &str) -> bool {
    l.strip_prefix(DUAL_HEAD)
        .and_then(|r| r.strip_suffix(DUAL_TAIL))
        .is_some_and(|v| !has_hangul(v))
}

fn is_os_error_only(l: &str) -> bool {
    let rest = strip_os_errors(l);
    rest.len() != l.len() && !has_hangul(&rest)
}

/// `…: <문구> (os error N)` 의 `: <문구> (os error N)` 을 지운다 — 문구는 앞의 마지막 `: ` 뒤다. 꼴이 덜 찬 것은
/// 그대로 둔다(그러면 한글이 남아 제품으로 걸린다 — 넘기는 쪽으로 틀리지 않는다).
fn strip_os_errors(line: &str) -> String {
    const MARK: &str = "(os error ";
    let mut out = line.to_string();
    let mut from = 0;
    while let Some(rel) = out[from..].find(MARK) {
        let at = from + rel;
        let after = &out[at + MARK.len()..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        let end = at + MARK.len() + digits + 1;
        let closed = digits > 0 && after[digits..].starts_with(')');
        match out[..at].rfind(": ") {
            Some(start) if closed => {
                out.replace_range(start..end, "");
                from = start;
            }
            _ => from = at + MARK.len(),
        }
    }
    out
}

/// 한글 — 음절 · 자모 · 호환 자모 · 확장 자모.
pub(crate) fn has_hangul(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(c,
            '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
            | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
    })
}

/// 절 머리 뒤의 첫 토막에서 끝의 `.` 을 뗀 것 — `0. 빌드` → `0` · `끝   [431초]` → `끝`.
fn section_id(rest: &str) -> String {
    rest.split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_string()
}

#[derive(Clone)]
struct Table {
    shapes: Vec<Shape>,
    prefixes: Vec<Prefix>,
    whole: Vec<Whole>,
    blocks: Vec<Block>,
    excepts: Vec<Except>,
}

impl Table {
    fn committed() -> Self {
        Self {
            shapes: SHAPES.to_vec(),
            prefixes: PREFIXES.to_vec(),
            whole: WHOLE.to_vec(),
            blocks: BLOCKS.to_vec(),
            excepts: EXCEPTS.to_vec(),
        }
    }

    /// 한글 줄 하나의 갈래 — 머리말의 차례 그대로.
    fn class_of(&self, os: Os, sec: &str, line: &str, block: Option<usize>) -> Class {
        if let Some(i) = self.shapes.iter().position(|s| (s.hit)(line)) {
            return Class::Shape(i);
        }
        let prefix = |p: &Prefix| p.os == os && p.sec == sec && line.starts_with(p.head);
        if let Some(i) = self.prefixes.iter().position(prefix) {
            return Class::Prefix(i);
        }
        if let Some(i) = self.whole.iter().position(|w| w.os == os && w.sec == sec) {
            return Class::Whole(i);
        }
        if let Some(b) = block {
            return Class::Block(b);
        }
        if let Some(i) = self.excepts.iter().position(|e| (e.hit)(line)) {
            return Class::Except(i);
        }
        Class::Product
    }

    fn label(&self, c: Class) -> String {
        match c {
            Class::Shape(i) => format!("꼴 {}", self.shapes[i].name),
            Class::Prefix(i) => format!("앞머리 '{}'", self.prefixes[i].head),
            Class::Whole(i) => format!("절 {}", self.whole[i].sec),
            Class::Block(i) => format!("토막 {}", self.blocks[i].sec),
            Class::Except(i) => self.excepts[i].name.to_string(),
            Class::Product => "-".to_string(),
        }
    }

    fn opens_at_head(&self, os: Os, sec: &str) -> Option<usize> {
        self.blocks
            .iter()
            .position(|b| b.os == os && b.sec == sec && matches!(b.open, Open::Head))
    }

    fn opens_at_line(&self, os: Os, sec: &str, line: &str) -> Option<usize> {
        self.blocks.iter().position(|b| {
            b.os == os && b.sec == sec && matches!(b.open, Open::Line(m) if m == line)
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    Shape(usize),
    Prefix(usize),
    Whole(usize),
    Block(usize),
    Except(usize),
    Product,
}

/// 갈래 — 셈을 모으는 네 칸.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Group {
    Harness,
    Intended,
    Excepted,
    Product,
}

const GROUPS: [Group; 4] = [
    Group::Harness,
    Group::Intended,
    Group::Excepted,
    Group::Product,
];

impl Group {
    fn name(self) -> &'static str {
        match self {
            Group::Harness => "하네스",
            Group::Intended => "일부러 한국어",
            Group::Excepted => "예외",
            Group::Product => "제품",
        }
    }
}

impl Class {
    fn group(self) -> Group {
        match self {
            Class::Shape(_) | Class::Prefix(_) => Group::Harness,
            Class::Whole(_) | Class::Block(_) => Group::Intended,
            Class::Except(_) => Group::Excepted,
            Class::Product => Group::Product,
        }
    }
}

/// 한글 줄 하나.
struct Row {
    line: usize,
    sec: String,
    class: Class,
    text: String,
}

/// 캡처 하나를 가른 것 — 한글 줄만 담는다.
struct Scan {
    os: Os,
    rows: Vec<Row>,
    /// 끝 줄을 찾지 못한 채 절(또는 파일)이 끝난 토막 — (토막, 연 줄).
    unclosed: Vec<(usize, usize)>,
}

impl Scan {
    fn count(&self, c: Class) -> usize {
        self.rows.iter().filter(|r| r.class == c).count()
    }

    fn group_count(&self, g: Group) -> usize {
        self.rows.iter().filter(|r| r.class.group() == g).count()
    }
}

/// 캡처 하나를 줄마다 가른다. 토막의 열고 닫기는 한글이 없는 줄(`[exit=4]` 등)에서도 본다.
fn scan(t: &Table, os: Os, text: &str) -> Scan {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut sec = String::new();
    let mut open: Option<(usize, usize)> = None;
    let mut rows = Vec::new();
    let mut unclosed = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let no = i + 1;
        if let Some(rest) = line.strip_prefix(HEAD) {
            unclosed.extend(open.take());
            sec = section_id(rest);
            open = t.opens_at_head(os, &sec).map(|b| (b, no));
        } else if let Some((b, _)) = open {
            if matches!(t.blocks[b].close, Close::Before(m) if m == line) {
                open = None;
            }
        }
        if has_hangul(line) {
            let class = t.class_of(os, &sec, line, open.map(|(b, _)| b));
            rows.push(Row {
                line: no,
                sec: sec.clone(),
                class,
                text: line.to_string(),
            });
        }
        open = match open {
            Some((b, _)) if matches!(t.blocks[b].close, Close::Through(m) if line.starts_with(m)) => {
                None
            }
            Some(o) => Some(o),
            None => t.opens_at_line(os, &sec, line).map(|b| (b, no)),
        };
    }
    unclosed.extend(open);
    Scan { os, rows, unclosed }
}

fn sec_or_dash(sec: &str) -> &str {
    if sec.is_empty() {
        "-"
    } else {
        sec
    }
}

/// 꼴 · 앞머리 · 예외의 셈 — (OS, 갈래, 항목, 지금, 표, 까닭). 표에 OS 가 박힌 앞머리는 그 OS 의 캡처에서만.
fn tallies(t: &Table, s: &Scan) -> Vec<(Group, String, usize, usize, &'static str)> {
    let i = s.os.idx();
    let mut out = Vec::new();
    for (n, sh) in t.shapes.iter().enumerate() {
        let label = t.label(Class::Shape(n));
        out.push((
            Group::Harness,
            label,
            s.count(Class::Shape(n)),
            sh.expect[i],
            sh.why,
        ));
    }
    for (n, p) in t.prefixes.iter().enumerate().filter(|(_, p)| p.os == s.os) {
        let label = format!("{} {}", p.sec, t.label(Class::Prefix(n)));
        out.push((
            Group::Harness,
            label,
            s.count(Class::Prefix(n)),
            p.expect,
            p.why,
        ));
    }
    for (n, e) in t.excepts.iter().enumerate() {
        let label = t.label(Class::Except(n));
        out.push((
            Group::Excepted,
            label,
            s.count(Class::Except(n)),
            e.expect[i],
            e.why,
        ));
    }
    out
}

/// 일부러 한국어 항목 — (항목, 맞은 줄 수, 까닭). 수는 묶지 않고 0 이면 낡은 항목이다.
fn intended(t: &Table, s: &Scan) -> Vec<(String, usize, &'static str)> {
    let mut out = Vec::new();
    for (n, w) in t.whole.iter().enumerate().filter(|(_, w)| w.os == s.os) {
        out.push((t.label(Class::Whole(n)), s.count(Class::Whole(n)), w.why));
    }
    for (n, b) in t.blocks.iter().enumerate().filter(|(_, b)| b.os == s.os) {
        out.push((t.label(Class::Block(n)), s.count(Class::Block(n)), b.why));
    }
    out
}

/// `--list` — 줄마다 갈래(탭으로 가른 열 · 분류표와 견주기 좋게), 그 뒤에 `#` 로 시작하는 셈 줄. 판정은 하지 않는다.
fn print_list(t: &Table, scans: &[Scan]) {
    println!("# os\t줄\t절\t갈래\t항목\t원문");
    for s in scans {
        for r in &s.rows {
            println!(
                "{}\t{}\t{}\t{}\t{}\t{}",
                s.os.name(),
                r.line,
                sec_or_dash(&r.sec),
                r.class.group().name(),
                t.label(r.class),
                r.text
            );
        }
    }
    for s in scans {
        let os = s.os.name();
        for (g, label, got, want, why) in tallies(t, s) {
            println!(
                "# 셈\t{os}\t{}\t{label}\t지금 {got}\t표 {want}\t{why}",
                g.name()
            );
        }
        for (label, got, why) in intended(t, s) {
            println!(
                "# 줄\t{os}\t일부러 한국어\t{label}\t지금 {got}\t묶지 않음(0 이면 낡음)\t{why}"
            );
        }
        let sums: Vec<String> = GROUPS
            .iter()
            .map(|g| format!("{} {}", g.name(), s.group_count(*g)))
            .collect();
        println!("# 합\t{os}\t한글 줄 {}\t{}", s.rows.len(), sums.join(" · "));
    }
}

/// 판정 — 통과면 한 줄 요약, 아니면 걸린 것을 모두(첫 문제에서 멈추지 않는다 — 한 번에 다 보여야 셈을 고칠 수 있다).
fn judge(t: &Table, scans: &[Scan]) -> Result<String, String> {
    let mut product = Vec::new();
    let mut counts = Vec::new();
    let mut stale = Vec::new();
    for s in scans {
        let os = s.os.name();
        for r in s.rows.iter().filter(|r| r.class == Class::Product) {
            product.push(format!(
                "  {os}:{} {}  {}",
                r.line,
                sec_or_dash(&r.sec),
                r.text
            ));
        }
        for (g, label, got, want, why) in tallies(t, s) {
            if got != want {
                counts.push(format!(
                    "  {os} {} {label}: 표 {want} · 지금 {got} — {why}",
                    g.name()
                ));
            }
        }
        for (label, got, why) in intended(t, s) {
            if got == 0 {
                stale.push(format!("  {os} {label}: 맞는 한글 줄이 없다 — {why}"));
            }
        }
        for &(b, opened) in &s.unclosed {
            let blk = &t.blocks[b];
            stale.push(format!(
                "  {os} 토막 {}: {opened}줄에서 열었는데 끝 줄 '{}' 을 찾지 못하고 절이 끝났다",
                blk.sec,
                blk.close.marker()
            ));
        }
    }
    let per_os: Vec<String> = scans
        .iter()
        .map(|s| format!("{} {}", s.os.name(), s.rows.len()))
        .collect();
    let total: usize = scans.iter().map(|s| s.rows.len()).sum();
    let sum = |g: Group| -> usize { scans.iter().map(|s| s.group_count(g)).sum() };
    if product.is_empty() && counts.is_empty() && stale.is_empty() {
        return Ok(format!(
            "console-en OK — 한글 줄 {total}({}): 하네스 {} · 일부러 한국어 {} · 예외 {} · 제품 0",
            per_os.join(" · "),
            sum(Group::Harness),
            sum(Group::Intended),
            sum(Group::Excepted)
        ));
    }
    let mut msg = format!(
        "console-en — 한글 줄 {total}({}): 하네스 {} · 일부러 한국어 {} · 예외 {} · 제품 {}",
        per_os.join(" · "),
        sum(Group::Harness),
        sum(Group::Intended),
        sum(Group::Excepted),
        product.len()
    );
    if !product.is_empty() {
        msg.push_str(&format!(
            "\n영어 화면에 제품 한글 {}줄 — 영어 짝이 빠진 자리다(os:줄 절 원문 · 하네스가 찍은 줄이면 PREFIXES 에 항목을 더한다):\n{}",
            product.len(),
            product.join("\n")
        ));
    }
    if !counts.is_empty() {
        msg.push_str(&format!(
            "\n하네스 · 예외의 셈이 표와 다르다 — 넓은 꼴이 제품 줄을 삼켰거나 하네스 줄이 바뀌었다 \
             (`cargo xtask console-en --list` 로 줄을 보고 xtask/src/console_en.rs 의 표를 고친다):\n{}",
            counts.join("\n")
        ));
    }
    if !stale.is_empty() {
        msg.push_str(&format!(
            "\n낡은 항목 — 일부러 한국어 표가 지금 캡처와 맞지 않는다:\n{}",
            stale.join("\n")
        ));
    }
    Err(msg)
}

/// 캡처 이름에서 OS 를 고른다 — 이름을 `-` 로 쪼갠 토막으로 언어(`en`)와 OS(`win` · `linux`)를 본다. `console-diff` 는
/// OS 를 이름 안의 글자로 고르니 이쪽이 더 엄격하다. 영어 캡처만 받는다.
fn os_of(path: &Path) -> Result<Os, String> {
    let stem = path
        .file_stem()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let toks: Vec<&str> = stem.split('-').collect();
    if !toks.contains(&"en") {
        return Err(format!(
            "{} 은 영어 캡처의 이름이 아니다 — `-` 로 쪼갠 토막에 `en` 이 있어야 한다\
             (`console-<스탬프>-en-win.txt`). 한국어 캡처는 이 검사가 보지 않는다",
            path.display()
        ));
    }
    match (toks.contains(&"win"), toks.contains(&"linux")) {
        (true, false) => Ok(Os::Win),
        (false, true) => Ok(Os::Linux),
        _ => Err(format!(
            "{} 이 어느 쪽 캡처인지 이름이 말하지 않는다 — 토막에 `win` 이나 `linux` 하나",
            path.display()
        )),
    }
}

/// `cargo xtask console-en [--list] [<영어 캡처>...]`.
pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let mut list = false;
    let mut files: Vec<PathBuf> = Vec::new();
    for a in args {
        match a.as_str() {
            "--list" => list = true,
            f if f.starts_with('-') => return Err(format!("모르는 인자: {f}\n  {USAGE}")),
            f => files.push(PathBuf::from(f)),
        }
    }
    let inputs: Vec<(Os, PathBuf)> = if files.is_empty() {
        BASELINES_EN
            .iter()
            .map(|(os, rel)| (*os, root.join(rel)))
            .collect()
    } else {
        files
            .into_iter()
            .map(|f| os_of(&f).map(|os| (os, f)))
            .collect::<Result<_, _>>()?
    };
    for (n, (os, path)) in inputs.iter().enumerate() {
        if inputs[..n].iter().any(|(o, _)| o == os) {
            return Err(format!(
                "{} — {} 캡처가 둘이다. OS 마다 하나씩 준다",
                path.display(),
                os.name()
            ));
        }
    }
    let t = Table::committed();
    let mut scans = Vec::new();
    for (os, path) in &inputs {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("{}: 읽지 못했다 — {e}", path.display()))?;
        scans.push(scan(&t, *os, &text));
    }
    if list {
        print_list(&t, &scans);
        return Ok(());
    }
    println!("{}", judge(&t, &scans)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        has_hangul, judge, os_of, scan, strip_os_errors, Block, Class, Close, Open, Os, Scan,
        Table, Whole,
    };
    use std::path::Path;

    /// Windows 영어 캡처의 조각 — 갈래마다 한 줄 이상. 경로 · 호스트 같은 운영 값은 넣지 않는다.
    const WIN: &str = "\
########## 0. 배포   [1초]

보안 제품 예외 : 랩 경로 2건으로 고정
########## A1. 사용법 — 기본 언어   [2초]
사용법
  검사하고 치료합니다
########## A7. 권한이 없을 때   [3초]

--- 한국어 ---
실패: 관리자 권한이 필요합니다
[exit=5]
--- 영어 ---
Error: Administrator rights are required
[exit=5]
--- 문 앞에서 섰는가 ---
  없다
########## D1. run   [4초]
Scan complete : 2 traces · 1 threat
[도구 칸을 받지 못했다]
  FAILED [1/1] Quarantine file  a.evil: 액세스가 거부되었습니다. (os error 5)
--lang 'kr': 모르는 언어라 무시했습니다 (ko | en) / unknown language, ignored (ko | en)
";

    /// 리눅스 영어 캡처의 조각 — 절 머리에서 열어 첫 `[exit=` 에서 닫는 토막.
    const LINUX: &str = "\
########## H1. 오류 — 인자 빠짐 (한/영)
실패: --plan 옵션이 필요합니다
  (종료 코드 4: 사용법·입력 오류)
[exit=4]
Error: --plan is required
[exit=4]
########## H2. 오류 — 모르는 하위 명령
unknown subcommand: plugin nosuch
";

    /// 시험의 표 — 꼴 · 앞머리 · 예외는 저장소의 것, 일부러 한국어는 조각에 있는 절만.
    fn table() -> Table {
        let mut t = Table::committed();
        t.whole = vec![Whole {
            os: Os::Win,
            sec: "A1",
            why: "시험",
        }];
        t.blocks = vec![
            Block {
                os: Os::Win,
                sec: "A7",
                open: Open::Line("--- 한국어 ---"),
                close: Close::Before("--- 영어 ---"),
                why: "시험",
            },
            Block {
                os: Os::Linux,
                sec: "H1",
                open: Open::Head,
                close: Close::Through("[exit="),
                why: "시험",
            },
        ];
        t
    }

    /// 표의 기대 셈을 지금 캡처의 셈으로 맞춘다 — 재캡처 뒤 사람이 `--list` 로 하는 일과 같다.
    fn fitted(texts: &[(Os, &str)]) -> Table {
        let mut t = table();
        for &(os, text) in texts {
            let s = scan(&t, os, text);
            let i = os.idx();
            for (n, sh) in t.shapes.iter_mut().enumerate() {
                sh.expect[i] = s.count(Class::Shape(n));
            }
            for (n, e) in t.excepts.iter_mut().enumerate() {
                e.expect[i] = s.count(Class::Except(n));
            }
            for (n, p) in t.prefixes.iter_mut().enumerate() {
                if p.os == os {
                    p.expect = s.count(Class::Prefix(n));
                }
            }
        }
        t
    }

    fn scans(t: &Table, texts: &[(Os, &str)]) -> Vec<Scan> {
        texts.iter().map(|&(os, x)| scan(t, os, x)).collect()
    }

    /// 줄 번호 → 갈래 이름 · 항목.
    fn classes(t: &Table, s: &Scan) -> Vec<(usize, &'static str, String)> {
        s.rows
            .iter()
            .map(|r| (r.line, r.class.group().name(), t.label(r.class)))
            .collect()
    }

    #[test]
    fn each_kind_lands_in_its_group() {
        let t = table();
        let s = scan(&t, Os::Win, WIN);
        let got = classes(&t, &s);
        let want: Vec<(usize, &str, &str)> = vec![
            (1, "하네스", "꼴 절 머리"),
            (3, "하네스", "앞머리 '보안 제품 예외 : '"),
            (4, "하네스", "꼴 절 머리"),
            (5, "일부러 한국어", "절 A1"),
            (6, "일부러 한국어", "절 A1"),
            (7, "하네스", "꼴 절 머리"),
            (9, "하네스", "꼴 --- … ---"),
            (10, "일부러 한국어", "토막 A7"),
            (12, "하네스", "꼴 --- … ---"),
            (15, "하네스", "꼴 --- … ---"),
            (16, "하네스", "앞머리 '  없다'"),
            (17, "하네스", "꼴 절 머리"),
            (19, "하네스", "꼴 […]"),
            (20, "예외", "os error"),
            (21, "예외", "두 말 줄"),
        ];
        let want: Vec<(usize, &str, String)> = want
            .into_iter()
            .map(|(n, g, l)| (n, g, l.to_string()))
            .collect();
        assert_eq!(got, want);
        assert!(s.unclosed.is_empty());
    }

    /// 절 머리에서 연 토막은 첫 `[exit=` 까지다 — 그 뒤의 한국어는 제품이다.
    #[test]
    fn head_block_closes_at_first_exit() {
        let t = table();
        let text = format!("{LINUX}실패: 남은 한국어\n");
        let s = scan(&t, Os::Linux, &text);
        let got = classes(&t, &s);
        assert_eq!(got[1], (2, "일부러 한국어", "토막 H1".to_string()));
        assert_eq!(got[2], (3, "일부러 한국어", "토막 H1".to_string()));
        assert_eq!(got.last().unwrap(), &(9, "제품", "-".to_string()));
        assert!(s.unclosed.is_empty());
    }

    #[test]
    fn fitted_table_passes_with_summary() {
        let texts = [(Os::Win, WIN), (Os::Linux, LINUX)];
        let t = fitted(&texts);
        let ok = judge(&t, &scans(&t, &texts)).unwrap();
        assert_eq!(
            ok,
            "console-en OK — 한글 줄 19(win 15 · linux 4): 하네스 12 · 일부러 한국어 5 · 예외 2 · 제품 0"
        );
    }

    /// 영어 절의 제품 줄이 한국어로 돌아오면 그 줄을 `os:줄 절 원문` 으로 짚는다.
    #[test]
    fn product_hangul_fails_with_the_line() {
        let t = fitted(&[(Os::Win, WIN)]);
        let bad = WIN.replace(
            "Scan complete : 2 traces · 1 threat",
            "검사 완료 : 흔적 2건 · 위협 1건",
        );
        let err = judge(&t, &scans(&t, &[(Os::Win, &bad)])).unwrap_err();
        assert!(err.contains("제품 한글 1줄"), "{err}");
        assert!(
            err.contains("  win:18 D1  검사 완료 : 흔적 2건 · 위협 1건"),
            "{err}"
        );
    }

    /// 입력 되풀이는 예외가 아니다 — 영어 캡처는 입력을 ASCII 로 넘긴다.
    #[test]
    fn echoed_korean_input_is_product() {
        let t = fitted(&[(Os::Linux, LINUX)]);
        let bad = LINUX.replace("plugin nosuch", "plugin 없는것");
        let err = judge(&t, &scans(&t, &[(Os::Linux, &bad)])).unwrap_err();
        assert!(
            err.contains("  linux:8 H2  unknown subcommand: plugin 없는것"),
            "{err}"
        );
    }

    /// 일부러 한국어인 절 · 토막에 한국어 줄이 늘어도 통과한다 — 그 안의 수는 묶지 않는다.
    #[test]
    fn more_korean_inside_intended_parts_passes() {
        let t = fitted(&[(Os::Win, WIN)]);
        let more = WIN
            .replace("사용법\n", "사용법\n옵션\n")
            .replace("[exit=5]\n--- 영어", "  (종료 코드 5)\n[exit=5]\n--- 영어");
        assert!(judge(&t, &scans(&t, &[(Os::Win, &more)])).is_ok());
    }

    /// 꼴이 대괄호로 감싼 한국어 제품 줄을 삼키면 셈이 늘어 실패한다.
    #[test]
    fn swallowed_line_breaks_the_count() {
        let t = fitted(&[(Os::Win, WIN)]);
        let bad = WIN.replace(
            "Scan complete : 2 traces · 1 threat\n",
            "Scan complete : 2 traces · 1 threat\n[위협 발견, 치료하지 않았습니다]\n",
        );
        let err = judge(&t, &scans(&t, &[(Os::Win, &bad)])).unwrap_err();
        assert!(err.contains("win 하네스 꼴 […]: 표 1 · 지금 2"), "{err}");
        assert!(!err.contains("제품 한글"), "{err}");
    }

    /// 하네스 줄이 사라져도 셈이 어긋난다 — 앞머리 항목이 낡은 것을 수가 말한다.
    #[test]
    fn missing_harness_line_breaks_the_count() {
        let t = fitted(&[(Os::Win, WIN)]);
        let bad = WIN.replace("보안 제품 예외 : 랩 경로 2건으로 고정\n", "");
        let err = judge(&t, &scans(&t, &[(Os::Win, &bad)])).unwrap_err();
        assert!(
            err.contains("앞머리 '보안 제품 예외 : ': 표 1 · 지금 0"),
            "{err}"
        );
    }

    /// 일부러 한국어 절이 영어가 되면 낡은 항목이다.
    #[test]
    fn stale_intended_section_fails() {
        let t = fitted(&[(Os::Win, WIN)]);
        let gone = WIN
            .replace("사용법\n", "Usage\n")
            .replace("  검사하고 치료합니다\n", "  scan and treat\n");
        let err = judge(&t, &scans(&t, &[(Os::Win, &gone)])).unwrap_err();
        assert!(err.contains("낡은 항목"), "{err}");
        assert!(err.contains("win 절 A1: 맞는 한글 줄이 없다"), "{err}");
    }

    /// 토막의 끝 줄이 사라지면 영어 갈래까지 삼키므로 실패한다 — 셈이 맞아도.
    #[test]
    fn unclosed_block_fails() {
        let t = fitted(&[(Os::Win, WIN)]);
        let open = WIN.replace("--- 영어 ---\n", "");
        let err = judge(&t, &scans(&t, &[(Os::Win, &open)])).unwrap_err();
        assert!(
            err.contains("토막 A7: 9줄에서 열었는데 끝 줄 '--- 영어 ---'"),
            "{err}"
        );
    }

    /// 토막의 시작 줄이 사라지면 맞는 줄이 0 이라 낡은 항목이다(그 안의 줄은 제품으로 걸린다).
    #[test]
    fn stale_block_fails() {
        let t = fitted(&[(Os::Win, WIN)]);
        let bad = WIN.replace("--- 한국어 ---\n", "");
        let err = judge(&t, &scans(&t, &[(Os::Win, &bad)])).unwrap_err();
        assert!(err.contains("win 토막 A7: 맞는 한글 줄이 없다"), "{err}");
        assert!(
            err.contains("  win:9 A7  실패: 관리자 권한이 필요합니다"),
            "{err}"
        );
    }

    #[test]
    fn os_error_text_is_cut_from_the_last_colon() {
        assert_eq!(
            strip_os_errors("  FAILED  C:\\a.evil: 지정된 파일을 찾을 수 없습니다. (os error 2)"),
            "  FAILED  C:\\a.evil"
        );
        assert_eq!(
            strip_os_errors("a: 거부 (os error 5) · b: 없음 (os error 2)"),
            "a · b"
        );
        // 꼴이 덜 찬 것은 그대로 — 한글이 남아 제품으로 걸린다.
        assert_eq!(
            strip_os_errors("a: 거부 (os error x)"),
            "a: 거부 (os error x)"
        );
        // 오류 문구 밖의 한글은 남는다 — 예외가 아니라 제품이다.
        assert!(has_hangul(&strip_os_errors("격리 실패: 거부 (os error 5)")));
        let t = table();
        let s = scan(
            &t,
            Os::Win,
            "########## D1. run\n격리 실패: 거부 (os error 5)\n",
        );
        assert_eq!(s.rows.len(), 1);
        assert_eq!(s.rows[0].class, Class::Product);
    }

    /// 두 말 줄은 제품이 내는 꼴 그대로일 때만이다 — 값에 한글이 들거나 한쪽 말만이면 제품이다.
    #[test]
    fn dual_line_must_be_exact() {
        let t = table();
        let text = "\
########## H3. lang
--lang 'kr': 모르는 언어라 무시했습니다 (ko | en) / unknown language, ignored (ko | en)
--lang '한': 모르는 언어라 무시했습니다 (ko | en) / unknown language, ignored (ko | en)
--lang 'kr': 모르는 언어라 무시했습니다 (ko | en)
";
        let s = scan(&t, Os::Linux, text);
        let got: Vec<Class> = s.rows.iter().map(|r| r.class).collect();
        assert_eq!(got, vec![Class::Except(1), Class::Product, Class::Product]);
    }

    #[test]
    fn os_comes_from_name_tokens() {
        assert_eq!(os_of(Path::new("x/console-win-en.txt")), Ok(Os::Win));
        assert_eq!(
            os_of(Path::new("console-20261208-120000-en-linux.txt")),
            Ok(Os::Linux)
        );
        // 한국어 캡처 · OS 가 없는 이름 · 정규화본은 받지 않는다.
        assert!(os_of(Path::new("console-win.txt")).is_err());
        assert!(os_of(Path::new("console-en.txt")).is_err());
        assert!(os_of(Path::new("console-win-en.norm.txt")).is_err());
        // `en` 이 다른 낱말 안에 든 것은 영어가 아니다.
        assert!(os_of(Path::new("console-green-win.txt")).is_err());
    }
}
