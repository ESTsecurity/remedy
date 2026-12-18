//! 연동 계약 — 외부 엔진이 remedy 를 '대응 레이어' 로 부르는 약속(`docs/연동-계약.md`)이 코드와 맞고, 바탕과 견줘
//! 깨지지 않았는가(2026-12-13).
//!
//! `cargo xtask contract [--base <ref>]`(`all` 에도 있다 — `schema` 바로 뒤라 스키마 생성물이 낡은 것은 그 단계가 먼저
//! 알린다). 바탕은 `plugin-lock` · `lifecycle` 과 같은 길이다(`crate::gitbase` — PR 은 받는 가지의 끝, main 의 push 는
//! `REMEDY_BASE`(지금 Latest), 출시는 배포 잡이 `--base` 로 지금 Latest 를 준다).
//!
//! 계약 문서의 기계 판독 블록은 `<!-- contract:<이름>:begin -->` 줄과 `<!-- contract:<이름>:end -->` 줄 사이의 표
//! 하나다(머리줄 + 구분줄 + 몸 줄 · 칸은 `|` 로 가른다 · 한 칸의 여러 값은 ` · ` 로 가르고 값마다 백틱).
//!
//! | 블록 | 열쇠 | 견주는 칸 |
//! |---|---|---|
//! | `exit-codes` | 번호(숫자 그대로) | 이름(`ExitCode` 의 serde 이름) |
//! | `reasons` | 종료 원인(`Reason` 의 serde 이름 · 상태 파일의 `reason`) | 번호(숫자 그대로) |
//! | `commands` | 명령 | 사람 없이(`바꾸지 않음` · `--yes 로 바꿈` 둘 중 하나 · 백틱 없이) |
//! | `options` | 옵션 | 꼴(값 · 스위치 · 값 여럿) · 받는 명령(백틱 값 여럿) |
//! | `events` | `종류.칸` — 줄마다 칸 하나(칸 끝 `?` 는 떼고 '없을 수 있음' 으로 · 종류 `*` 는 모든 줄에 실리는 태그 칸) | 형(수 · 문자열 · 참거짓 · 문자열 또는 null) |
//! | `files` | `--out-dir` 의 파일 | 봉투의 kind · 쓰는 명령(백틱 값 여럿) |
//! | `index` | `plugins/INDEX.json` 의 칸 경로 | 형 |
//! | `schemas` | 스키마 파일 | — |
//! | `tests` | 둘째 칸의 시험 이름 | — (바탕과 견주지 않는다) |
//!
//! 보는 것:
//!
//! | # | 검사 | 어긋나면 |
//! |---|---|---|
//! | 1 | 문서 ↔ 코드(늘) — exit-codes = `ExitCode::ALL`(양방향 · 그리고 `ALL` 의 이름 집합 = `ExitCode` 스키마(schemars)의 변형 이름 집합 — `ALL` 에 넣지 않은 변형을 잡는다) · reasons = `Reason::ALL` 의 (원인, 번호)(양방향 · 그리고 `ALL` 의 이름 집합 = 상태 파일 스키마 `status.schema.json` 의 `reason` 열거 — 생성기의 글로 본다) · reasons 의 번호는 모두 exit-codes 블록의 번호이고 exit-codes 의 번호마다 원인이 하나 이상 있다 · files 의 kind ⊆ `ArtifactKind::ALL` · index = `package::index_samples` 를 직렬화한 칸과 그 값의 종류에서 뽑은 형(양방향 — 칸은 두 견본 모두에 있어야 하고 · 형은 두 견본 값 종류의 합이라 '문자열 또는 null' 은 견본에 문자열과 null 이 함께 나와야 한다) · schemas ⊆ `cargo xtask schema` 의 생성물 · tests = `crates/remedy-cli/tests/contract.rs` 의 `#[test]` 이름(양방향 · `cfg` 로 가린 것도 센다 · 주석 · 문자열 안은 세지 않는다 · `ignore` · `should_panic` 이 붙은 시험은 실패 · 안쪽 `#![cfg(…)]` 와, 계약 시험 · 모듈에 붙은 `#[cfg(…)]` 의 조건이 `windows` · `unix` · `target_os = "…"` · `not(…)` 으로만 되지 않은 것 · `cfg_attr` 속 `cfg` 도 실패) · 계약 시험 파일에 나오는 `REMEDY_` 이름(주석 · 문자열까지) ⊆ 문서 §8 의 글(2026-12-18). options · events 는 xtask 가 볼 수 없어 cargo 시험이 대조한다 | 실패 |
//! | 2 | 바탕과 견줌 — index 블록 밖의 깨는 변경이 있는데 엔진 메이저(`Cargo.toml` `[workspace.package]` `version` 의 첫 자리)가 바탕과 같다 | 실패(올렸으면 알림) |
//! | 3 | 바탕과 견줌 — index 블록의 깨는 변경이 있는데 `INDEX_VERSION`(`xtask/src/package.rs` — 바탕은 그 파일을 git 에서 읽는다)이 바탕보다 크지 않다. INDEX.json 꼴의 판은 엔진 메이저가 아니라 이것이다(룰만 바뀐 출시는 옛 엔진을 실어 나간다) · 바탕에 그 줄이 없으면 첫 판이라 건너뛴다 | 실패(올렸으면 알림) |
//!
//! 깨는 변경 — 결과 파일 · 이벤트는 remedy 가 쓰고 남이 읽으므로 **읽는 쪽**을 깨는 것이다:
//!
//! - 블록(tests 빼고): 바탕의 열쇠가 없어짐. exit-codes 는 새 번호도(받는 쪽이 모르는 번호를 받는다) · 이름 바꿈.
//!   reasons 의 번호 바꿈(새 원인은 더하기 — 받는 쪽은 모르는 원인을 번호로 읽는다). options 의 꼴 바꿈(`값` → `값 여럿` 은 받는 쪽이 넓어지는 것이라 마이너) · 받는 명령이 좁아짐. files 의 kind 바꿈 ·
//!   쓰는 명령이 좁아짐. commands 의 사람 없이 바꿈. events 의 형 바꿈 · `?` 가 새로 붙음. index 의 형 바꿈.
//!   새 열쇠(새 이벤트 종류 포함 — 받는 쪽은 모르는 종류를 건너뛴다) · 넓어진 명령 집합 · `?` 가 떨어짐은 더하기(마이너)다.
//! - 스키마(지금 schemas 블록의 파일 — 바탕 판과 지금 판): `$ref` 를 풀고 `allOf` 를 겹 수와 상관없이 펼쳐 합친 구조로 —
//!   속성이 없어짐 · `required` 에서 빠짐(지금 그 속성에 `default` 가 있으면 늘 실리므로 깸이 아니다 — `#[serde(default)]`
//!   만 더한 경우) · required 가 아닌 속성의 `default` 가 사라짐(늘 실리던 칸이 없을 수 있게 됨 — `skip_serializing_if` 를
//!   붙이면 schemars 가 default 를 뺀다) · type 집합이 바탕의 부분집합이 아님 · 꼴이 있던 자리(속성 · 배열 원소 · 맵 값)가
//!   `true` · `{}` 가 됨. `anyOf` · `oneOf` 는 바탕의 갈래(null 만인 갈래 빼고)마다 깸 없이 맞는 지금 갈래가 하나라도 있어야
//!   한다 — 이름 · 차례 · 갈래 수로 짝짓지 않으므로 정의 이름만 바뀐 것 · 갈래를 더한 것은 깸이 아니다. 다만 두 갈래가 모두
//!   꼬리표(값이 하나뿐인 `enum` 또는 `const` 를 가진 속성 — 이름 · 값 쌍)를 가졌으면 같은 이름의 꼬리표 값이 같은 것끼리만
//!   짝이 된다(다른 꼬리표의 새 갈래가 빠진 칸을 덮지 못한다). 바탕에 갈래가 있는 자리는 그 자리(와 `allOf` 로 합친 조각)의
//!   바깥 속성 · `required` 도 견준다. 갈래가 모두 type 만 있는 단순 형(+ null)이면 갈래가 아니라 type 합집합(`type: [...]`
//!   꼴과 같다)으로 본다. enum 값을 더하거나 뺀 것 · `additionalProperties` 의 참거짓도 깸이 아니다(받는 쪽은 모르는 값을
//!   '모름' 으로 다룬다). 같은 (바탕, 지금) 자리 짝은 한 번만 견주고, 견주는 중인 짝을 다시 만나면(순환) 맞는 것으로 둔다.
//!   바탕에 없던 스키마 파일은 견주지 않는다.
//! - 바탕에 계약 문서가 없으면 블록 견줌은 건너뛴다(첫 계약) — 스키마는 견준다.
//!
//! 알려진 한계 — PR 의 바탕은 받는 가지(main)다. 메이저를 올린 PR 이 main 에 들어간 뒤 출시 전의 다음 깨는 PR 은 바탕의
//! 메이저가 이미 올라 있어 한 번 더 올려야 한다. 출시 전의 깨는 변경은 한 가지에 모아 낸다(docs/연동-계약.md 7절).

use crate::{gitbase, package, schema};
use remedy_sdk::artifact::{ArtifactKind, ExitCode, Reason};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// 계약 문서.
const DOC: &str = "docs/연동-계약.md";
/// 상태 파일(`--status-file`)의 스키마 — `reason` 의 열거가 `Reason::ALL` 과 같아야 한다.
const STATUS_SCHEMA: &str = "docs/plugin-guide/machine/status.schema.json";
/// 약속마다 실제 바이너리로 시나리오를 도는 cargo 시험.
const TESTS_RS: &str = "crates/remedy-cli/tests/contract.rs";
/// `INDEX_VERSION` 이 있는 소스 — 바탕의 값은 이 파일을 git 에서 읽어 찾는다.
const PACKAGE_RS: &str = "xtask/src/package.rs";
/// 깨는 변경을 낸 사람이 할 일.
const HOW: &str = "엔진 메이저를 올리거나 바꾸지 않는다(docs/연동-계약.md 7절)";
/// INDEX.json 꼴을 깨는 변경을 낸 사람이 할 일.
const HOW_INDEX: &str =
    "xtask/src/package.rs 의 INDEX_VERSION 을 올리거나 바꾸지 않는다(docs/연동-계약.md 7절)";
/// options 의 꼴.
const FORMS: [&str; 3] = ["값", "스위치", "값 여럿"];
/// commands 의 '사람 없이' — 이 기계를 바꾸지 않고 묻지 않는다 · `--yes` 가 없으면 터미널이 아닐 때 2 이고 아무것도
/// 바꾸지 않는다.
const UNATTENDED: [&str; 2] = ["바꾸지 않음", "--yes 로 바꿈"];
/// index 의 형.
const INDEX_TYPES: [&str; 6] = [
    "수",
    "문자열",
    "문자열 또는 null",
    "참거짓",
    "문자열 목록",
    "객체(말 → 문자열)",
];
/// events 의 형.
const EVENT_TYPES: [&str; 4] = ["수", "문자열", "참거짓", "문자열 또는 null"];
/// 스키마 걸음의 깊이 상한 — 같은 자리 짝은 한 번만 견주므로 닿지 않는 안전띠다.
const MAX_DEPTH: usize = 64;

/// 표 몸 줄 하나 — (문서의 줄 번호, 칸).
type Row = (usize, Vec<String>);
/// 열쇠 → 견주는 칸의 값([`Spec::cols`] 차례 · 값 여럿은 정렬해 ` · ` 로 이은 꼴).
type Keyed = BTreeMap<String, Vec<String>>;
/// 열쇠 → 값 하나 — 코드 쪽과 견주는 꼴.
type Names = BTreeMap<String, String>;
/// 이벤트 `종류.칸` → (형, 없을 수 있는가).
type Events = BTreeMap<String, (String, bool)>;

static EMPTY: Keyed = BTreeMap::new();

// ─────────────────────────────────────────────────────────── 블록 읽기

/// 칸의 꼴.
#[derive(Clone, Copy)]
enum Form {
    /// 백틱으로 감싼 값.
    Code,
    /// 빈칸 아닌 글.
    Text,
    /// 숫자 그대로.
    Number,
    /// 백틱 값 여럿(` · ` 로 가른다 · 하나 이상).
    Codes,
}

/// 바탕과 값이 다를 때.
#[derive(Clone, Copy)]
enum Change {
    /// 바뀌면 깸.
    Breaks,
    /// 값 여럿 — 바탕의 값이 빠지면 깸, 늘면 더하기.
    Grows,
    /// options 의 꼴 — `값` → `값 여럿` 은 더하기(받는 쪽이 넓어진다), 그 밖의 바꿈은 깸.
    OptionForm,
}

/// 견주는 칸 하나.
struct Col {
    at: usize,
    form: Form,
    /// 정한 값(비면 아무 값).
    allowed: &'static [&'static str],
    /// 칸의 이름 — 알림 글에 쓴다.
    what: &'static str,
    change: Change,
}

/// 열쇠 하나 · 견주는 칸 여럿인 블록의 읽는 법.
struct Spec {
    name: &'static str,
    /// 열쇠 칸과 그 꼴.
    key: (usize, Form),
    cols: &'static [Col],
    /// 새 열쇠도 깸인가(종료 코드 — 받는 쪽이 모르는 번호를 받는다).
    new_key_breaks: bool,
}

const SPECS: [Spec; 8] = [
    Spec {
        name: "exit-codes",
        key: (0, Form::Number),
        cols: &[Col {
            at: 1,
            form: Form::Code,
            allowed: &[],
            what: "이름",
            change: Change::Breaks,
        }],
        new_key_breaks: true,
    },
    // 원인은 번호 하나에만 걸린다 — 두 줄이면 '열쇠가 두 줄' 로 꼴이 깨진다. 새 원인은 더하기다(받는 쪽은 모르는 원인을
    // 번호로 읽는다 · docs/연동-계약.md 4절).
    Spec {
        name: "reasons",
        key: (0, Form::Code),
        cols: &[Col {
            at: 1,
            form: Form::Number,
            allowed: &[],
            what: "번호",
            change: Change::Breaks,
        }],
        new_key_breaks: false,
    },
    Spec {
        name: "commands",
        key: (0, Form::Code),
        cols: &[Col {
            at: 2,
            form: Form::Text,
            allowed: &UNATTENDED,
            what: "사람 없이",
            change: Change::Breaks,
        }],
        new_key_breaks: false,
    },
    Spec {
        name: "options",
        key: (0, Form::Code),
        cols: &[
            Col {
                at: 1,
                form: Form::Text,
                allowed: &FORMS,
                what: "꼴",
                change: Change::OptionForm,
            },
            Col {
                at: 2,
                form: Form::Codes,
                allowed: &[],
                what: "받는 명령",
                change: Change::Grows,
            },
        ],
        new_key_breaks: false,
    },
    Spec {
        name: "files",
        key: (0, Form::Code),
        cols: &[
            Col {
                at: 1,
                form: Form::Code,
                allowed: &[],
                what: "kind",
                change: Change::Breaks,
            },
            Col {
                at: 2,
                form: Form::Codes,
                allowed: &[],
                what: "쓰는 명령",
                change: Change::Grows,
            },
        ],
        new_key_breaks: false,
    },
    Spec {
        name: "index",
        key: (0, Form::Code),
        cols: &[Col {
            at: 1,
            form: Form::Text,
            allowed: &INDEX_TYPES,
            what: "형",
            change: Change::Breaks,
        }],
        new_key_breaks: false,
    },
    Spec {
        name: "schemas",
        key: (0, Form::Code),
        cols: &[],
        new_key_breaks: false,
    },
    Spec {
        name: "tests",
        key: (1, Form::Code),
        cols: &[],
        new_key_breaks: false,
    },
];

/// 계약 문서에서 읽은 블록.
#[derive(Debug, Default)]
struct Contract {
    keyed: BTreeMap<&'static str, Keyed>,
    events: Events,
}

impl Contract {
    fn block(&self, name: &str) -> &Keyed {
        self.keyed.get(name).unwrap_or(&EMPTY)
    }

    /// 블록의 열쇠 → 첫 견주는 칸(없으면 빈 글).
    fn names(&self, name: &str) -> Names {
        self.block(name)
            .iter()
            .map(|(k, v)| (k.clone(), v.first().cloned().unwrap_or_default()))
            .collect()
    }
}

/// 표 줄의 칸 — `|` 로 가른다(백틱 안 · `\|` 는 가르지 않는다). 앞뒤의 `|` 는 뗀다.
fn split_cells(line: &str) -> Vec<String> {
    let t = line.trim();
    let t = t.strip_prefix('|').unwrap_or(t);
    let t = t.strip_suffix('|').unwrap_or(t);
    let (mut cells, mut cur, mut code, mut prev) = (Vec::new(), String::new(), false, '\0');
    for c in t.chars() {
        if c == '|' && !code && prev != '\\' {
            cells.push(cur.trim().to_string());
            cur.clear();
        } else {
            code ^= c == '`';
            cur.push(c);
        }
        prev = c;
    }
    cells.push(cur.trim().to_string());
    cells
}

/// 구분 줄인가 — 칸마다 `-` 가 있고 `-` 와 `:` 만.
fn is_separator(cells: &[String]) -> bool {
    cells
        .iter()
        .all(|c| c.contains('-') && c.chars().all(|ch| ch == '-' || ch == ':'))
}

/// 블록 `name` 의 (칸 수, 몸 줄). 블록이 없으면 `Ok(None)`.
fn block_rows(text: &str, name: &str) -> Result<Option<(usize, Vec<Row>)>, String> {
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    let at = |mark: String| -> Vec<usize> {
        let found = lines.iter().enumerate().filter(|(_, l)| l.trim() == mark);
        found.map(|(i, _)| i).collect()
    };
    let begin = at(format!("<!-- contract:{name}:begin -->"));
    let end = at(format!("<!-- contract:{name}:end -->"));
    match (begin.as_slice(), end.as_slice()) {
        ([], []) => Ok(None),
        ([b], [e]) if b < e => table(&lines, b + 1, *e, name).map(Some),
        _ => Err(format!(
            "{DOC}: 블록 '{name}' 의 begin · end 줄이 차례대로 한 쌍이 아니다(begin {}개 · end {}개)",
            begin.len(),
            end.len()
        )),
    }
}

/// begin · end 사이(`from..to`)의 표 — 빈 줄은 건너뛴다. 표 밖의 글 · 구분줄 없음 · 칸 수가 다른 줄은 꼴이 깨진 것이다.
fn table(lines: &[&str], from: usize, to: usize, name: &str) -> Result<(usize, Vec<Row>), String> {
    let mut rows = Vec::new();
    for (i, l) in lines.iter().enumerate().take(to).skip(from) {
        if l.trim().is_empty() {
            continue;
        }
        if !l.trim_start().starts_with('|') {
            return Err(format!(
                "{DOC}:{}: 블록 '{name}' 안에 표 밖의 글이 있다 — begin · end 사이에는 표 하나만 둔다",
                i + 1
            ));
        }
        rows.push((i + 1, split_cells(l)));
    }
    let [(_, head), (n, sep), body @ ..] = rows.as_slice() else {
        return Err(format!(
            "{DOC}: 블록 '{name}' 에 표(머리줄 + 구분줄)가 없다"
        ));
    };
    if sep.len() != head.len() || !is_separator(sep) {
        return Err(format!(
            "{DOC}:{n}: 블록 '{name}' 의 머리줄 아래에 구분줄(|---|---|)이 없다"
        ));
    }
    if let Some((n, c)) = body.iter().find(|(_, c)| c.len() != head.len()) {
        return Err(format!(
            "{DOC}:{n}: 블록 '{name}' 의 줄 칸이 {}개다 — 머리줄은 {}개",
            c.len(),
            head.len()
        ));
    }
    Ok((head.len(), body.to_vec()))
}

/// 백틱 한 쌍으로 감싼 값.
fn code(cell: &str) -> Option<&str> {
    let v = cell.strip_prefix('`')?.strip_suffix('`')?;
    (!v.is_empty() && !v.contains('`')).then_some(v)
}

/// 백틱 값 여럿(` · ` 로 가른다) — 정렬해 겹친 것을 지우고 ` · ` 로 이은 꼴. 하나도 없거나 백틱이 아닌 조각이 있으면 `None`.
fn codes(cell: &str) -> Option<String> {
    let mut set = BTreeSet::new();
    for part in cell.split(" · ") {
        set.insert(code(part.trim())?);
    }
    Some(set.into_iter().collect::<Vec<_>>().join(" · "))
}

/// [`codes`] 가 이은 값의 집합.
fn set_of(v: &str) -> BTreeSet<&str> {
    v.split(" · ").filter(|x| !x.is_empty()).collect()
}

/// 칸의 값 — 꼴대로 읽고, 정한 값이 있으면 그 안이어야 한다.
fn cell_value(cell: &str, form: Form, allowed: &[&str]) -> Option<String> {
    let v = match form {
        Form::Code => code(cell)?.to_string(),
        Form::Text => cell.to_string(),
        Form::Codes => codes(cell)?,
        Form::Number if cell.bytes().all(|b| b.is_ascii_digit()) => {
            cell.parse::<u32>().ok()?.to_string()
        }
        Form::Number => return None,
    };
    (!v.is_empty() && (allowed.is_empty() || allowed.contains(&v.as_str()))).then_some(v)
}

/// 꼴 · 정한 값을 사람 말로.
fn expect_text(form: Form, allowed: &[&str]) -> String {
    if !allowed.is_empty() {
        return format!("정한 값({}) 가운데 하나", allowed.join(" · "));
    }
    match form {
        Form::Code => "백틱으로 감싼 값".into(),
        Form::Text => "빈칸 아닌 글".into(),
        Form::Number => "숫자".into(),
        Form::Codes => "백틱 값을 ' · ' 로 이은 꼴(하나 이상)".into(),
    }
}

/// 한 줄의 견주는 칸 값 — 꼴이 틀린 칸이 있으면 그 까닭.
fn row_values(spec: &Spec, key: &str, c: &[String]) -> Result<Vec<String>, String> {
    spec.cols
        .iter()
        .map(|col| {
            cell_value(&c[col.at], col.form, col.allowed).ok_or_else(|| {
                format!(
                    "`{key}` 의 {} 칸 '{}' 를 읽지 못했다 — {}",
                    col.what,
                    c[col.at],
                    expect_text(col.form, col.allowed)
                )
            })
        })
        .collect()
}

/// 열쇠 하나 · 견주는 칸 여럿인 블록을 읽는다 — 꼴이 틀린 칸 · 겹친 열쇠는 그 줄과 함께 `errs` 에.
fn read_keyed(spec: &Spec, cols: usize, rows: &[Row], errs: &mut Vec<String>) -> Keyed {
    let need = spec.cols.iter().map(|c| c.at).fold(spec.key.0, usize::max) + 1;
    if cols < need {
        errs.push(format!(
            "{DOC}: 블록 '{}' 의 칸이 {cols}개다 — {need}개 이상",
            spec.name
        ));
        return Keyed::new();
    }
    let mut out = Keyed::new();
    for (n, c) in rows {
        let at = format!("{DOC}:{n}: 블록 '{}'", spec.name);
        let (ki, kf) = spec.key;
        let Some(key) = cell_value(&c[ki], kf, &[]) else {
            let want = expect_text(kf, &[]);
            errs.push(format!("{at}: 열쇠 칸 '{}' 를 읽지 못했다 — {want}", c[ki]));
            continue;
        };
        match row_values(spec, &key, c) {
            Err(e) => errs.push(format!("{at}: {e}")),
            Ok(v) => {
                if out.insert(key.clone(), v).is_some() {
                    errs.push(format!("{at}: 열쇠 `{key}` 가 두 줄이다"));
                }
            }
        }
    }
    out
}

/// events 의 칸 이름 — 백틱 값 하나 · 끝의 `?`(백틱 안이나 밖)는 없을 수 있는 칸. 꼴이 틀리면 `None`.
fn event_field(cell: &str) -> Option<(String, bool)> {
    let (cell, outer) = cell
        .strip_suffix('?')
        .map_or((cell, false), |p| (p.trim_end(), true));
    let v = code(cell)?;
    let (name, inner) = v.strip_suffix('?').map_or((v, false), |p| (p, true));
    (!name.is_empty() && !name.contains(char::is_whitespace))
        .then(|| (name.to_string(), outer || inner))
}

/// events 의 한 줄 — (`종류.칸`, (형, 없을 수 있는가)).
fn event_row(c: &[String]) -> Result<(String, (String, bool)), String> {
    let kind = code(&c[0])
        .filter(|k| !k.contains(char::is_whitespace) && !k.contains('.'))
        .ok_or_else(|| {
            format!(
                "종류 칸 '{}' 를 읽지 못했다 — 백틱으로 감싼 값(모든 줄에 실리는 칸은 `*`)",
                c[0]
            )
        })?;
    let (field, optional) = event_field(&c[1]).ok_or_else(|| {
        format!(
            "`{kind}` 의 칸 '{}' 를 읽지 못했다 — 백틱 값 하나(없을 수 있으면 끝에 ?)",
            c[1]
        )
    })?;
    let ty = cell_value(&c[2], Form::Text, &EVENT_TYPES).ok_or_else(|| {
        format!(
            "`{kind}.{field}` 의 형 칸 '{}' 를 읽지 못했다 — {}",
            c[2],
            expect_text(Form::Text, &EVENT_TYPES)
        )
    })?;
    Ok((format!("{kind}.{field}"), (ty, optional)))
}

/// events 블록 — | 종류 | 칸 | 형 | (칸마다 한 줄).
fn read_events(cols: usize, rows: &[Row], errs: &mut Vec<String>) -> Events {
    if cols < 3 {
        errs.push(format!(
            "{DOC}: 블록 'events' 의 칸이 {cols}개다 — 3개 이상(종류 · 칸 · 형)"
        ));
        return Events::new();
    }
    let mut out = Events::new();
    for (n, c) in rows {
        let at = format!("{DOC}:{n}: 블록 'events'");
        match event_row(c) {
            Err(e) => errs.push(format!("{at}: {e}")),
            Ok((key, v)) => {
                if out.insert(key.clone(), v).is_some() {
                    errs.push(format!("{at}: `{key}` 가 두 줄이다"));
                }
            }
        }
    }
    out
}

/// 블록 하나의 표 — 없으면 `strict` 일 때만 꼴이 깨진 것이다.
fn rows_of(
    text: &str,
    name: &str,
    strict: bool,
    errs: &mut Vec<String>,
) -> Option<(usize, Vec<Row>)> {
    match block_rows(text, name) {
        Ok(Some(r)) => Some(r),
        Ok(None) => {
            if strict {
                errs.push(format!(
                    "{DOC}: 블록 '{name}' 이 없다 — <!-- contract:{name}:begin --> 와 <!-- contract:{name}:end --> 줄 \
                     사이에 표 하나"
                ));
            }
            None
        }
        Err(e) => {
            errs.push(e);
            None
        }
    }
}

/// 계약 문서를 읽는다. `strict` 면(지금 문서) 블록이 없는 것도 꼴이 깨진 것이다 — 아니면(바탕) 빈 블록이다.
fn parse_contract(text: &str, strict: bool) -> Result<Contract, Vec<String>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut errs = Vec::new();
    let mut c = Contract::default();
    for spec in &SPECS {
        let keyed = match rows_of(text, spec.name, strict, &mut errs) {
            Some((cols, rows)) => read_keyed(spec, cols, &rows, &mut errs),
            None => Keyed::new(),
        };
        c.keyed.insert(spec.name, keyed);
    }
    if let Some((cols, rows)) = rows_of(text, "events", strict, &mut errs) {
        c.events = read_events(cols, &rows, &mut errs);
    }
    if errs.is_empty() {
        Ok(c)
    } else {
        Err(errs)
    }
}

// ─────────────────────────────────────────────────────────── 블록 견줌

/// 바탕과 지금의 차이 — 깨는 변경과 더하기(마이너).
#[derive(Debug, Default)]
struct Diff {
    /// 깨는 변경 — 엔진 메이저가 판이다.
    breaks: Vec<String>,
    /// index 블록의 깨는 변경 — `INDEX_VERSION` 이 판이다.
    index_breaks: Vec<String>,
    adds: Vec<String>,
}

impl Diff {
    /// 블록의 깸이 들어갈 자리.
    fn breaks_of(&mut self, block: &str) -> &mut Vec<String> {
        if block == "index" {
            &mut self.index_breaks
        } else {
            &mut self.breaks
        }
    }
}

/// 값들을 백틱으로 감싸 ` · ` 로 잇는다.
fn ticks(v: &[&str]) -> String {
    let t: Vec<String> = v.iter().map(|x| format!("`{x}`")).collect();
    t.join(" · ")
}

/// 열쇠 하나의 칸 하나 — 그 칸의 [`Change`] 대로.
fn compare_cell(block: &str, k: &str, col: &Col, b: &str, n: &str, d: &mut Diff) {
    if b == n {
        return;
    }
    let what = col.what;
    match col.change {
        Change::OptionForm if b == "값" && n == "값 여럿" => d.adds.push(format!(
            "{block}: `{k}` 의 {what} 칸이 넓어졌다('{b}' → '{n}')"
        )),
        Change::Breaks | Change::OptionForm => d.breaks_of(block).push(format!(
            "{block}: `{k}` 의 {what} 칸이 바뀌었다('{b}' → '{n}')"
        )),
        Change::Grows => {
            let (bs, ns) = (set_of(b), set_of(n));
            let gone: Vec<&str> = bs.difference(&ns).copied().collect();
            let new: Vec<&str> = ns.difference(&bs).copied().collect();
            if !gone.is_empty() {
                d.breaks_of(block).push(format!(
                    "{block}: `{k}` 의 {what} 칸에서 {} 가 빠졌다",
                    ticks(&gone)
                ));
            }
            if !new.is_empty() {
                d.adds.push(format!(
                    "{block}: `{k}` 의 {what} 칸에 {} 를 더했다",
                    ticks(&new)
                ));
            }
        }
    }
}

/// 블록 하나 — 바탕의 열쇠가 없어지면 깸, 칸은 [`compare_cell`], 새 열쇠는 더하기(종료 코드는 깸).
fn compare_keyed(spec: &Spec, base: &Keyed, now: &Keyed, d: &mut Diff) {
    let name = spec.name;
    for (k, b) in base {
        let Some(n) = now.get(k) else {
            d.breaks_of(name).push(format!("{name}: `{k}` 가 없어졌다"));
            continue;
        };
        for ((col, bv), nv) in spec.cols.iter().zip(b).zip(n) {
            compare_cell(name, k, col, bv, nv, d);
        }
    }
    for k in now.keys().filter(|k| !base.contains_key(*k)) {
        if spec.new_key_breaks {
            d.breaks_of(name).push(format!(
                "{name}: `{k}` 가 새로 생겼다 — 받는 쪽이 모르는 값을 받는다"
            ));
        } else {
            d.adds.push(format!("{name}: `{k}` 를 더했다"));
        }
    }
}

/// events — `종류.칸` 이 없어지거나 · 형이 바뀌거나 · `?` 가 새로 붙으면 깸, 새 열쇠 · `?` 가 떨어짐은 더하기.
fn compare_events(base: &Events, now: &Events, d: &mut Diff) {
    for (k, (bt, was_optional)) in base {
        let Some((nt, optional)) = now.get(k) else {
            d.breaks.push(format!("events: `{k}` 가 없어졌다"));
            continue;
        };
        if nt != bt {
            d.breaks
                .push(format!("events: `{k}` 의 형이 바뀌었다('{bt}' → '{nt}')"));
        }
        match (*was_optional, *optional) {
            (false, true) => d.breaks.push(format!(
                "events: `{k}` 에 '?' 가 붙었다 — 늘 실리던 칸이 빠질 수 있게 됐다"
            )),
            (true, false) => d.adds.push(format!("events: `{k}` 의 '?' 가 떨어졌다")),
            _ => {}
        }
    }
    for k in now.keys().filter(|k| !base.contains_key(*k)) {
        d.adds.push(format!("events: `{k}` 를 더했다"));
    }
}

/// 블록을 바탕과 견준다 — tests 블록은 추적만 하고 견주지 않는다.
fn compare_blocks(base: &Contract, now: &Contract) -> Diff {
    let mut d = Diff::default();
    for spec in SPECS.iter().filter(|s| s.name != "tests") {
        compare_keyed(spec, base.block(spec.name), now.block(spec.name), &mut d);
    }
    compare_events(&base.events, &now.events, &mut d);
    d
}

/// 바탕의 계약 문서(없으면 `None`)와 지금을 견준 차이와 첫 계약인가.
fn block_diff(base_doc: Option<&str>, now: &Contract) -> Result<(Diff, bool), String> {
    let Some(text) = base_doc else {
        return Ok((Diff::default(), true));
    };
    let before = parse_contract(text, false)
        .map_err(|e| format!("바탕의 {DOC} 를 읽지 못했다:\n  {}", e.join("\n  ")))?;
    Ok((compare_blocks(&before, now), false))
}

// ─────────────────────────────────────────────────────────── 스키마 견줌

/// 아무 값이나 받는 자리에 있어도 되는 낱말 — 주석과 잇는 낱말(`$ref` · `allOf` 의 대상은 따로 펼쳐 본다).
const GLUE: [&str; 14] = [
    "title",
    "description",
    "default",
    "examples",
    "$comment",
    "deprecated",
    "readOnly",
    "writeOnly",
    "$schema",
    "$id",
    "definitions",
    "$defs",
    "$ref",
    "allOf",
];

/// 꼴을 바꾸지 않는 주석 낱말 — type 만 있는 단순 형 갈래([`is_simple_type`])에 함께 있어도 된다.
const NOTES: [&str; 7] = [
    "title",
    "description",
    "$comment",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
];

/// 배열 원소 · 맵 값의 스키마가 없는 자리 — 아무 값이나.
static ANY: Value = Value::Bool(true);

/// 갈래의 꼬리표 — 속성 이름 → 그 속성의 하나뿐인 값.
type Tags<'a> = BTreeMap<&'a str, &'a Value>;

/// 값의 JSON 형 이름.
fn json_type(v: &Value) -> String {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
    .to_string()
}

fn arr<'a>(v: &'a Value, key: &str) -> Option<&'a Vec<Value>> {
    v.get(key).and_then(Value::as_array)
}

/// `required` 의 이름.
fn required(v: &Value) -> BTreeSet<&str> {
    arr(v, "required")
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// `#/definitions/<이름>` · `#/$defs/<이름>` 의 이름.
fn ref_name(v: &Value) -> Option<&str> {
    let r = v.get("$ref")?.as_str()?;
    r.strip_prefix("#/definitions/")
        .or_else(|| r.strip_prefix("#/$defs/"))
}

/// 펼친 조각이 모두 아무 값이나 받는가 — `true` 이거나 [`GLUE`] 낱말만 있는 객체(`{}` 포함).
fn is_any(parts: &[&Value]) -> bool {
    parts.iter().all(|p| match p {
        Value::Bool(b) => *b,
        Value::Object(o) => o.keys().all(|k| GLUE.contains(&k.as_str())),
        _ => false,
    })
}

/// type 만 있는 단순 형인가 — `type`(낱말 하나 또는 낱말 목록)과 [`NOTES`] 낱말만 있는 객체.
fn is_simple_type(v: &Value) -> bool {
    let Some(o) = v.as_object() else {
        return false;
    };
    let typed = match o.get("type") {
        Some(Value::String(_)) => true,
        Some(Value::Array(a)) => a.iter().all(Value::is_string),
        _ => false,
    };
    typed && o.keys().all(|k| k == "type" || NOTES.contains(&k.as_str()))
}

/// 두 갈래가 짝이 될 수 있는가 — 둘 다 꼬리표가 있으면 같은 이름의 꼬리표가 하나 이상이고 그 값이 모두 같아야 한다. 어느
/// 한쪽이라도 꼬리표가 없으면 짝을 가리지 않는다.
fn same_tags(b: &Tags, n: &Tags) -> bool {
    if b.is_empty() || n.is_empty() {
        return true;
    }
    let common: Vec<bool> = b
        .iter()
        .filter_map(|(k, v)| n.get(k).map(|w| v == w))
        .collect();
    !common.is_empty() && common.into_iter().all(|same| same)
}

/// 꼬리표를 사람 말로 — `kind = "a"` 를 ` · ` 로 잇는다.
fn show_tags(tags: &Tags) -> String {
    let t: Vec<String> = tags.iter().map(|(k, v)| format!("{k} = {v}")).collect();
    t.join(" · ")
}

/// 펼친 조각의 속성을 합친 것 — 같은 이름은 앞 조각의 것.
fn props<'a>(parts: &[&'a Value]) -> BTreeMap<&'a str, &'a Value> {
    let mut out = BTreeMap::new();
    for p in parts {
        let own = p.get("properties").and_then(Value::as_object);
        for (k, v) in own.into_iter().flatten() {
            out.entry(k.as_str()).or_insert(v);
        }
    }
    out
}

/// 펼친 조각의 `required` 를 합친 것.
fn required_all<'a>(parts: &[&'a Value]) -> BTreeSet<&'a str> {
    parts.iter().flat_map(|p| required(p)).collect()
}

/// 펼친 조각 가운데 처음으로 `kw` 가 있는 것의 값.
fn first_kw<'a>(parts: &[&'a Value], kw: &str) -> Option<&'a Value> {
    parts.iter().find_map(|p| p.get(kw))
}

/// 스키마 뿌리 하나의 정의(`definitions` · `$defs`) — `$ref` 를 여기서 푼다.
#[derive(Clone, Copy)]
struct Defs<'a>(Option<&'a Map<String, Value>>);

impl<'a> Defs<'a> {
    fn of(root: &'a Value) -> Self {
        let defs = root.get("definitions").or_else(|| root.get("$defs"));
        Defs(defs.and_then(Value::as_object))
    }

    /// `$ref` 와 한 겹짜리 `allOf`(속성 · type 없는 감싸개)를 따라간 자리 — 자리 짝의 이름이다. 풀 수 없는 `$ref` 는
    /// 그 자리 그대로다.
    fn resolve(self, mut v: &'a Value) -> &'a Value {
        for _ in 0..MAX_DEPTH {
            if v.get("$ref").is_some() {
                match ref_name(v).and_then(|n| self.0?.get(n)) {
                    Some(t) => v = t,
                    None => return v,
                }
                continue;
            }
            match arr(v, "allOf") {
                Some(a)
                    if a.len() == 1 && v.get("properties").is_none() && v.get("type").is_none() =>
                {
                    v = &a[0];
                }
                _ => return v,
            }
        }
        v
    }

    /// 한 자리를 펼친 조각 — 자기, `$ref` 의 대상, `allOf` 의 원소(겹 수와 상관없이) 차례로. 같은 조각은 한 번만.
    fn parts(self, v: &'a Value) -> Vec<&'a Value> {
        let mut out = Vec::new();
        self.unfold(v, &mut out);
        out
    }

    fn unfold(self, v: &'a Value, out: &mut Vec<&'a Value>) {
        if out.len() > MAX_DEPTH || out.iter().any(|p| std::ptr::eq(*p, v)) {
            return;
        }
        out.push(v);
        if let Some(t) = ref_name(v).and_then(|n| self.0?.get(n)) {
            self.unfold(t, out);
        }
        for e in arr(v, "allOf").into_iter().flatten() {
            self.unfold(e, out);
        }
    }

    /// `anyOf` · `oneOf` 의 갈래 가운데 null 만이 아닌 것 — 갈래가 없는 자리는 `None`. null 은 type 집합이 본다. 갈래가
    /// 모두 type 만 있는 단순 형(+ null)이면 `type: [...]` 꼴과 같으므로 갈래로 보지 않는다(`None` — type 합집합은
    /// [`Defs::types`] 가 견준다).
    fn branches(self, parts: &[&'a Value]) -> Option<Vec<&'a Value>> {
        let a = parts
            .iter()
            .find_map(|p| arr(p, "anyOf").or_else(|| arr(p, "oneOf")))?;
        if a.iter().all(is_simple_type) {
            return None;
        }
        Some(a.iter().filter(|b| !self.is_null(b)).collect())
    }

    /// 갈래의 꼬리표 — 펼친 조각의 속성 가운데 값이 하나뿐인 `enum` 또는 `const` 를 가진 것의 (이름, 값).
    fn tags(self, branch: &'a Value) -> Tags<'a> {
        let parts = self.parts(branch);
        props(&parts)
            .into_iter()
            .filter_map(|(name, s)| Some((name, self.single_value(s)?)))
            .collect()
    }

    /// 속성 스키마의 하나뿐인 값 — 펼친 조각 가운데 처음 나온 `const`, 또는 값이 하나인 `enum`.
    fn single_value(self, s: &'a Value) -> Option<&'a Value> {
        self.parts(s).into_iter().find_map(|p| {
            p.get("const").or_else(|| match arr(p, "enum") {
                Some(a) if a.len() == 1 => a.first(),
                _ => None,
            })
        })
    }

    /// 펼친 조각 어디에 `default` 가 있는가 — schemars 는 늘 직렬화하는 `#[serde(default)]` 칸에만 단다.
    fn has_default(self, v: &'a Value) -> bool {
        self.parts(v).iter().any(|p| p.get("default").is_some())
    }

    /// type 집합 — `None` 은 무엇이든. `anyOf` · `oneOf` 는 갈래의 합, `allOf` 는 교집합, `enum` 은 값의 형.
    fn types(self, v: &'a Value, depth: usize) -> Option<BTreeSet<String>> {
        let v = self.resolve(v);
        if depth > MAX_DEPTH {
            return None;
        }
        match v.get("type") {
            Some(Value::String(s)) => return Some([s.clone()].into()),
            Some(Value::Array(a)) => {
                return Some(
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect(),
                )
            }
            _ => {}
        }
        for kw in ["anyOf", "oneOf"] {
            if let Some(a) = arr(v, kw) {
                let mut all = BTreeSet::new();
                for b in a {
                    all.extend(self.types(b, depth + 1)?);
                }
                return Some(all);
            }
        }
        if let Some(a) = arr(v, "allOf") {
            let sets = a.iter().filter_map(|b| self.types(b, depth + 1));
            return sets.reduce(|x, y| &x & &y);
        }
        arr(v, "enum").map(|a| a.iter().map(json_type).collect())
    }

    fn is_null(self, v: &'a Value) -> bool {
        self.types(v, 0)
            .is_some_and(|t| t.len() == 1 && t.contains("null"))
    }
}

/// `now` 가 `base` 의 부분집합인가 — `integer` 는 `number` 안이다.
fn narrower(now: &BTreeSet<String>, base: &BTreeSet<String>) -> bool {
    now.iter()
        .all(|t| base.contains(t) || (t == "integer" && base.contains("number")))
}

fn show(set: &BTreeSet<String>) -> String {
    set.iter().cloned().collect::<Vec<_>>().join(" | ")
}

fn addr(v: &Value) -> usize {
    std::ptr::from_ref(v) as usize
}

/// (바탕 자리, 지금 자리) — 주소로 센다.
type Pair = (usize, usize);
/// 짝을 견준 답 — 깸과, 기댄 '견주는 중' 짝의 가장 얕은 자리(기댄 것이 없으면 `usize::MAX`).
type Found = (Vec<String>, usize);

/// 스키마 하나를 바탕과 견주는 걸음 — 깨는 변경을 모은다.
struct Walk<'a> {
    file: String,
    base: Defs<'a>,
    now: Defs<'a>,
    /// 끝난 짝의 깸 — 깸은 늘, 통과는 견주는 중인 바깥 짝에 기대지 않은 것만 적어 둔다(기댄 통과는 그 짝이 틀리면 거짓이다).
    done: BTreeMap<Pair, Vec<String>>,
    /// 견주는 중인 짝 → 쌓인 자리. 다시 만나면(순환) 맞는 것으로 둔다.
    open: BTreeMap<Pair, usize>,
}

impl<'a> Walk<'a> {
    /// 짝 하나 — 끝난 짝은 적어 둔 답, 견주는 중인 짝은 맞는 것으로, 처음 보는 짝은 [`Walk::fresh`].
    fn pair(&mut self, b: &'a Value, n: &'a Value, at: &str, depth: usize) -> Found {
        let key = (addr(self.base.resolve(b)), addr(self.now.resolve(n)));
        if let Some(found) = self.done.get(&key) {
            return (found.clone(), usize::MAX);
        }
        if let Some(&level) = self.open.get(&key) {
            return (Vec::new(), level);
        }
        if depth > MAX_DEPTH {
            return (Vec::new(), usize::MAX);
        }
        let level = self.open.len();
        self.open.insert(key, level);
        let (breaks, low) = self.fresh(b, n, at, depth);
        self.open.remove(&key);
        let settled = low >= level;
        if settled || !breaks.is_empty() {
            self.done.insert(key, breaks.clone());
        }
        (breaks, if settled { usize::MAX } else { low })
    }

    /// 처음 보는 짝 — 아무 값으로 넓어짐 · type · 그리고 갈래가 있으면 갈래, 없으면 속성 · 원소 · 맵 값. 바탕에 갈래가
    /// 있는 자리는 그 자리(와 `allOf` 로 합친 조각)의 바깥 속성도 견준다 — 갈래의 조각은 [`Defs::parts`] 에 들지 않으므로
    /// 바깥만이다. 지금에만 갈래가 있는 자리는 바깥을 따로 견주지 않는다(바탕의 속성은 지금 갈래마다 견준다 — 구조체를
    /// `Option` 으로 감싼 자리는 바깥에 속성이 없다).
    fn fresh(&mut self, b: &'a Value, n: &'a Value, at: &str, depth: usize) -> Found {
        let (bp, np) = (self.base.parts(b), self.now.parts(n));
        if !is_any(&bp) && is_any(&np) {
            let line = format!(
                "{}: {at} — 아무 값이나 받게 넓어졌다(바탕은 꼴이 있는 스키마 · 지금은 true 또는 {{}})",
                self.file
            );
            return (vec![line], usize::MAX);
        }
        let mut f = (self.types(b, n, at), usize::MAX);
        let (bb, nb) = (self.base.branches(&bp), self.now.branches(&np));
        if bb.is_some() || nb.is_none() {
            self.properties(&bp, &np, at, depth, &mut f);
        }
        match (bb, nb) {
            (None, None) => self.children(&bp, &np, at, depth, &mut f),
            (bb, nb) => {
                let bl = bb.unwrap_or_else(|| vec![b]);
                let nl = nb.unwrap_or_else(|| vec![n]);
                self.match_branches(&bl, &nl, at, depth, &mut f);
            }
        }
        f
    }

    /// type 집합이 넓어지거나 달라졌는가(지금 ⊆ 바탕 이 아니면 깸).
    fn types(&self, b: &'a Value, n: &'a Value, at: &str) -> Vec<String> {
        let Some(bt) = self.base.types(b, 0) else {
            return Vec::new();
        };
        let file = &self.file;
        match self.now.types(n, 0) {
            None => vec![format!(
                "{file}: {at} — type 이 정해지지 않게 넓어졌다(바탕 {})",
                show(&bt)
            )],
            Some(nt) if !narrower(&nt, &bt) => vec![format!(
                "{file}: {at} — type 이 넓어지거나 달라졌다({} → {})",
                show(&bt),
                show(&nt)
            )],
            Some(_) => Vec::new(),
        }
    }

    /// 한 겹 들어가 견준 답을 `f` 에 더한다.
    fn descend(&mut self, b: &'a Value, n: &'a Value, at: &str, depth: usize, f: &mut Found) {
        let (x, low) = self.pair(b, n, at, depth + 1);
        f.0.extend(x);
        f.1 = f.1.min(low);
    }

    /// 바탕의 속성마다 — 없어지면 깸, `required` 에서 빠지면 깸(지금 그 속성에 `default` 가 있으면 늘 실리므로 아니다),
    /// 선택 칸의 `default` 가 사라지면 깸, 있으면 들어가 견준다.
    fn properties(
        &mut self,
        bp: &[&'a Value],
        np: &[&'a Value],
        at: &str,
        depth: usize,
        f: &mut Found,
    ) {
        let now_props = props(np);
        let (br, nr) = (required_all(bp), required_all(np));
        for (name, bs) in props(bp) {
            let p = format!("{at}.{name}");
            let Some(&ns) = now_props.get(name) else {
                f.0.push(format!("{}: {p} — 속성이 없어졌다", self.file));
                continue;
            };
            let (was_required, is_required) = (br.contains(name), nr.contains(name));
            if was_required && !is_required && !self.now.has_default(ns) {
                f.0.push(format!(
                    "{}: {p} — 필수에서 선택으로 바뀌었다(required 에서 빠졌다)",
                    self.file
                ));
            }
            let lost_default = self.base.has_default(bs) && !self.now.has_default(ns);
            if !was_required && !is_required && lost_default {
                f.0.push(format!(
                    "{}: {p} — 늘 실리던 칸이 없을 수 있게 됐다(바탕에 있던 default 가 지금 없다)",
                    self.file
                ));
            }
            self.descend(bs, ns, &p, depth, f);
        }
    }

    /// 배열 원소 · 맵 값의 스키마 — 지금 쪽에 없으면 아무 값이나다(`false` 는 좁힌 것이라 견주지 않는다).
    fn children(
        &mut self,
        bp: &[&'a Value],
        np: &[&'a Value],
        at: &str,
        depth: usize,
        f: &mut Found,
    ) {
        for (kw, mark) in [("items", "[]"), ("additionalProperties", "{}")] {
            let Some(bi) = first_kw(bp, kw).filter(|x| x.is_object()) else {
                continue;
            };
            let ni = match first_kw(np, kw) {
                Some(Value::Bool(false)) => continue,
                Some(x) => x,
                None => &ANY,
            };
            self.descend(bi, ni, &format!("{at}{mark}"), depth, f);
        }
    }

    /// 바탕 갈래 하나에 깸 없이 맞는 지금 갈래가 있으면 `None`, 없으면 그 까닭 — 가장 가까운(깸이 가장 적은) 갈래의 첫
    /// 깸, 또는 짝이 될 갈래가 없음. 두 갈래가 모두 꼬리표를 가졌으면 같은 꼬리표끼리만 짝이 된다([`same_tags`]).
    fn unmatched(
        &mut self,
        bb: &'a Value,
        nl: &[&'a Value],
        at: &str,
        depth: usize,
        f: &mut Found,
    ) -> Option<String> {
        let tags = self.base.tags(bb);
        let mut best: Option<Vec<String>> = None;
        for nb in nl {
            if !same_tags(&tags, &self.now.tags(nb)) {
                continue;
            }
            let (x, low) = self.pair(bb, nb, at, depth + 1);
            f.1 = f.1.min(low);
            if x.is_empty() {
                return None;
            }
            if best.as_ref().is_none_or(|b| x.len() < b.len()) {
                best = Some(x);
            }
        }
        let prefix = format!("{}: ", self.file);
        Some(match best.as_ref().and_then(|b| b.first()) {
            Some(h) => format!(
                "가장 가까운 갈래의 첫 깸: {}",
                h.strip_prefix(&prefix).unwrap_or(h)
            ),
            None if !tags.is_empty() => {
                format!("꼬리표 {} 가 같은 지금 갈래가 없다", show_tags(&tags))
            }
            None => "지금 갈래가 없다".to_string(),
        })
    }

    /// 바탕의 갈래마다 깸 없이 맞는 지금 갈래가 하나라도 있는가 — 없으면 깸 한 줄(가장 가까운 갈래의 첫 깸을 붙인다).
    /// 갈래가 없는 쪽은 자기 하나가 갈래다.
    fn match_branches(
        &mut self,
        bl: &[&'a Value],
        nl: &[&'a Value],
        at: &str,
        depth: usize,
        f: &mut Found,
    ) {
        for (i, bb) in bl.iter().enumerate() {
            let p = format!("{at}(갈래 {i})");
            let Some(hint) = self.unmatched(bb, nl, &p, depth, f) else {
                continue;
            };
            f.0.push(format!(
                "{}: {p} — 바탕의 갈래에 깸 없이 맞는 지금 갈래가 없다({hint})",
                self.file
            ));
        }
    }
}

/// 뿌리가 스키마인가 — 아니면 이름 → 스키마의 묶음이다(`artifact.schema.json` — 봉투 넷).
fn is_schema(v: &Value) -> bool {
    ["$schema", "type", "properties", "$ref"]
        .iter()
        .any(|k| v.get(k).is_some())
}

fn walk_root(file: String, b: &Value, n: &Value) -> Vec<String> {
    let mut w = Walk {
        file,
        base: Defs::of(b),
        now: Defs::of(n),
        done: BTreeMap::new(),
        open: BTreeMap::new(),
    };
    let (breaks, _) = w.pair(b, n, "$", 0);
    let mut seen = BTreeSet::new();
    breaks
        .into_iter()
        .filter(|l| seen.insert(l.clone()))
        .collect()
}

/// 스키마 파일 하나의 깨는 변경 — 뿌리가 스키마면 하나, 묶음이면 이름마다(바탕의 이름이 없어지면 깸).
fn schema_breaks(file: &str, base: &Value, now: &Value) -> Vec<String> {
    if is_schema(base) {
        return walk_root(file.to_string(), base, now);
    }
    let mut out = Vec::new();
    for (name, b) in base.as_object().into_iter().flatten() {
        match now.get(name) {
            None => out.push(format!("{file}: 스키마 `{name}` 이 없어졌다")),
            Some(n) => out.extend(walk_root(format!("{file}#{name}"), b, n)),
        }
    }
    out
}

// ─────────────────────────────────────────────────────────── 문서 ↔ 코드

/// `ExitCode::ALL` — 번호 → serde 이름.
fn code_exits() -> Names {
    ExitCode::ALL
        .iter()
        .map(|c| {
            let name = serde_json::to_value(c).ok();
            let name = name.as_ref().and_then(Value::as_str).unwrap_or_default();
            (c.code().to_string(), name.to_string())
        })
        .collect()
}

/// 스키마의 `enum` 값 · `const` 값(문자열)을 재귀로 모두 — 변형에 문서 주석이 있으면 schemars 는 `enum` 하나 대신
/// `oneOf` 갈래(값 하나짜리 `enum` · `const`)로 가른다.
fn enum_names(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                match (k.as_str(), x) {
                    ("enum", Value::Array(a)) => {
                        out.extend(a.iter().filter_map(Value::as_str).map(str::to_string));
                    }
                    ("const", Value::String(s)) => {
                        out.insert(s.clone());
                    }
                    _ => enum_names(x, out),
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| enum_names(x, out)),
        _ => {}
    }
}

/// `ExitCode` 의 변형 이름 — 타입의 스키마(schemars)에서. 손 목록 `ExitCode::ALL` 과 따로 센다.
fn exit_variants() -> BTreeSet<String> {
    let schema = serde_json::to_value(schemars::schema_for!(ExitCode)).unwrap_or_default();
    let mut out = BTreeSet::new();
    enum_names(&schema, &mut out);
    out
}

/// 변형 이름 집합(스키마) ↔ `ExitCode::ALL` 의 serde 이름 집합 — 같아야 한다. `ALL` 에 넣지 않은 변형은 문서 ↔ `ALL`
/// 대조를 지나간다(둘 다 모른다).
fn exit_variant_problems(variants: &BTreeSet<String>, all: &BTreeSet<String>) -> Vec<String> {
    if variants.is_empty() {
        return vec!["exit-codes: ExitCode 의 스키마에서 변형을 하나도 읽지 못했다".into()];
    }
    let mut out: Vec<String> = variants
        .difference(all)
        .map(|v| {
            format!(
                "exit-codes: 종료 코드 변형 `{v}` 가 ExitCode::ALL 에 없다 — crates/remedy-sdk/src/artifact.rs 의 ALL 에 더하고 \
                 문서의 exit-codes 블록에 적는다"
            )
        })
        .collect();
    out.extend(
        all.difference(variants).map(|v| {
            format!("exit-codes: ExitCode::ALL 의 `{v}` 가 ExitCode 의 스키마 변형에 없다")
        }),
    );
    out
}

/// 원인의 serde 이름 — 상태 파일의 `reason` 값.
fn reason_name(r: Reason) -> String {
    let v = serde_json::to_value(r).ok();
    v.as_ref()
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// `Reason::ALL` — 원인 → 번호.
fn code_reasons() -> Names {
    Reason::ALL
        .iter()
        .map(|r| (reason_name(*r), r.code().code().to_string()))
        .collect()
}

/// 상태 파일 스키마의 `reason` 칸이 받는 값 — 그 칸의 열거와, 그 칸(과 `allOf` 원소)이 `$ref` 로 가리키는 정의의 열거.
fn status_reason_values(schema: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(field) = schema.pointer("/properties/reason") else {
        return out;
    };
    enum_names(field, &mut out);
    let defs = schema.get("definitions").or_else(|| schema.get("$defs"));
    let refs = std::iter::once(field).chain(arr(field, "allOf").into_iter().flatten());
    for name in refs.filter_map(ref_name) {
        if let Some(d) = defs.and_then(|d| d.get(name)) {
            enum_names(d, &mut out);
        }
    }
    out
}

/// 상태 파일 스키마의 `reason` 열거 ↔ `Reason::ALL` 의 이름 집합 — 같아야 한다. `ALL` 에 넣지 않은 변형은 문서 ↔ `ALL`
/// 대조를 지나간다(둘 다 모른다).
fn reason_variant_problems(values: &BTreeSet<String>, all: &BTreeSet<String>) -> Vec<String> {
    if values.is_empty() {
        return vec![format!(
            "reasons: {STATUS_SCHEMA} 의 reason 칸에서 열거를 하나도 읽지 못했다"
        )];
    }
    let mut out: Vec<String> = values
        .difference(all)
        .map(|v| {
            format!(
                "reasons: {STATUS_SCHEMA} 의 reason 값 `{v}` 가 Reason::ALL 에 없다 — crates/remedy-sdk/src/artifact.rs 의 \
                 ALL 에 더하고 문서의 reasons 블록에 적는다"
            )
        })
        .collect();
    out.extend(all.difference(values).map(|v| {
        format!("reasons: Reason::ALL 의 `{v}` 가 {STATUS_SCHEMA} 의 reason 열거에 없다")
    }));
    out
}

/// 생성기가 짓는 상태 파일 스키마의 `reason` 열거 ↔ `Reason::ALL`. 파일이 생성기와 같은지는 `cargo xtask schema` 가 본다.
fn status_schema_problems(all: &BTreeSet<String>) -> Vec<String> {
    let made = schema::items()
        .into_iter()
        .find(|(p, _)| p == STATUS_SCHEMA);
    let Some((_, text)) = made else {
        return vec![format!(
            "reasons: {STATUS_SCHEMA} 가 cargo xtask schema 의 생성물에 없다"
        )];
    };
    match serde_json::from_str::<Value>(&text) {
        Ok(v) => reason_variant_problems(&status_reason_values(&v), all),
        Err(e) => vec![format!("reasons: {STATUS_SCHEMA}: {e}")],
    }
}

/// reasons 의 번호 ↔ exit-codes 블록 — 원인마다 그 번호가 exit-codes 에 있고, exit-codes 의 번호마다 원인이 하나 이상
/// 있다(상태 파일이 그 끝을 적을 원인이 있어야 한다).
fn reason_code_problems(reasons: &Names, exits: &Names) -> Vec<String> {
    let mut out: Vec<String> = reasons
        .iter()
        .filter(|(_, n)| !exits.contains_key(*n))
        .map(|(r, n)| format!("reasons: `{r}` 의 번호 {n} 이 exit-codes 블록에 없다"))
        .collect();
    let used: BTreeSet<&String> = reasons.values().collect();
    for (n, name) in exits.iter().filter(|(n, _)| !used.contains(n)) {
        out.push(format!(
            "reasons: 종료 코드 {n}(`{name}`)에 걸린 원인이 하나도 없다 — 상태 파일이 그 끝을 적을 원인이 있어야 한다"
        ));
    }
    out
}

/// 문서 블록과 코드 쪽이 양방향으로 같은가 — 값도 견준다.
fn same_both_ways(block: &str, what: &str, doc: &Names, code: &Names, source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in code {
        match doc.get(k) {
            None => out.push(format!("{block}: `{k}` 가 문서에 없다 — {source} 에 있다")),
            Some(d) if d != v => out.push(format!(
                "{block}: `{k}` 의 {what} 칸이 문서 '{d}' · {source} '{v}' 로 다르다"
            )),
            Some(_) => {}
        }
    }
    for k in doc.keys().filter(|k| !code.contains_key(*k)) {
        out.push(format!("{block}: 문서의 `{k}` 가 {source} 에 없다"));
    }
    out
}

/// files 의 kind 가 모두 봉투의 kind 인가.
fn files_problems(files: &Names) -> Vec<String> {
    let kinds: Vec<&str> = ArtifactKind::ALL.iter().map(|k| k.id()).collect();
    files
        .iter()
        .filter(|(_, k)| !kinds.contains(&k.as_str()))
        .map(|(f, k)| {
            format!(
                "files: `{f}` 의 kind `{k}` 는 봉투의 kind 가 아니다 — {}",
                kinds.join(" · ")
            )
        })
        .collect()
}

/// 견본에서 읽은 잎 칸.
#[derive(Default)]
struct Leaves<'v> {
    /// (경로, 그 칸이 든 객체의 앞 경로, 값).
    leaves: Vec<(String, String, &'v Value)>,
    /// 앞 경로 → 그 자리의 객체 수(뿌리 `""` 는 견본 수) — 칸이 그만큼 나와야 늘 실리는 칸이다.
    objects: BTreeMap<String, usize>,
}

/// 견본의 잎 칸 — 객체의 배열은 `이름[].칸` 으로 들어가고, 그 밖의 값(객체 · 목록 포함)은 잎이다.
fn leaves_into<'v>(v: &'v Value, prefix: &str, out: &mut Leaves<'v>) {
    *out.objects.entry(prefix.to_string()).or_default() += 1;
    for (k, x) in v.as_object().into_iter().flatten() {
        let p = format!("{prefix}{k}");
        match x.as_array() {
            Some(a) if !a.is_empty() && a.iter().all(Value::is_object) => {
                for e in a {
                    leaves_into(e, &format!("{p}[]."), out);
                }
            }
            _ => out.leaves.push((p, prefix.to_string(), x)),
        }
    }
}

/// 견본의 값 하나의 종류.
fn value_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "참거짓",
        Value::Number(_) => "수",
        Value::String(_) => "문자열",
        Value::Array(a) if a.is_empty() => "빈 목록",
        Value::Array(a) if a.iter().all(Value::is_string) => "문자열 목록",
        Value::Object(o) if o.is_empty() => "빈 객체",
        Value::Object(o) if o.values().all(Value::is_string) => "객체(말 → 문자열)",
        _ => "그 밖",
    }
}

/// 견본에 나온 값 종류로 정한 index 의 형 — `문자열 또는 null` 은 견본에 문자열과 null 이 함께 나와야 한다. 빈 목록 ·
/// 빈 객체는 채운 견본과 함께일 때만 그 형이다. 못 정하면 `None`.
fn index_type(kinds: &BTreeSet<&'static str>) -> Option<&'static str> {
    let mut k = kinds.clone();
    if k.contains("문자열 목록") {
        k.remove("빈 목록");
    }
    if k.contains("객체(말 → 문자열)") {
        k.remove("빈 객체");
    }
    match k.into_iter().collect::<Vec<_>>().as_slice() {
        ["null", "문자열"] => Some("문자열 또는 null"),
        [one] => INDEX_TYPES.into_iter().find(|t| t == one),
        _ => None,
    }
}

/// 코드 쪽 index — 견본을 직렬화한 칸 → 형(두 견본 값 종류의 합). 형을 정하지 못한 칸 · 어느 견본에서 빠진 칸은
/// `problems` 에.
fn code_index(samples: &[Value], problems: &mut Vec<String>) -> Names {
    let mut all = Leaves::default();
    for s in samples {
        leaves_into(s, "", &mut all);
    }
    let mut kinds: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
    let mut seen: BTreeMap<String, (&str, usize)> = BTreeMap::new();
    for (path, prefix, v) in &all.leaves {
        kinds.entry(path.clone()).or_default().insert(value_kind(v));
        seen.entry(path.clone()).or_insert((prefix, 0)).1 += 1;
    }
    for (path, (prefix, n)) in &seen {
        let places = all.objects.get(*prefix).copied().unwrap_or_default();
        if *n < places {
            problems.push(format!(
                "index: INDEX.json 견본의 칸 `{path}` 가 실릴 자리 {places}곳 가운데 {n}곳에만 있다 — 칸이 빠질 수 \
                 있다(값으로 빼는 skip_serializing_if 같은 것 · 문서의 칸은 늘 실린다)"
            ));
        }
    }
    let mut out = Names::new();
    for (path, k) in kinds {
        match index_type(&k) {
            Some(t) => {
                out.insert(path, t.to_string());
            }
            None => problems.push(format!(
                "index: INDEX.json 견본의 칸 `{path}` 의 형을 정하지 못했다(값 종류 {}) — xtask/src/package.rs 의 \
                 index_samples 가 그 칸이 가질 수 있는 값을 모두 내게 한다",
                k.into_iter().collect::<Vec<_>>().join(" · ")
            )),
        }
    }
    out
}

/// index 블록 — 견본을 직렬화한 칸 · 형과 양방향으로 같은가.
fn index_problems(doc: &Names, samples: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    let code = code_index(samples, &mut out);
    let source = "INDEX.json 견본(xtask/src/package.rs 의 index_samples)";
    out.extend(same_both_ways("index", "형", doc, &code, source));
    out
}

/// schemas 의 파일이 모두 `cargo xtask schema` 의 생성물인가.
fn schema_list_problems(doc: &Keyed) -> Vec<String> {
    let made: BTreeSet<String> = schema::items().into_iter().map(|(p, _)| p).collect();
    doc.keys()
        .filter(|p| !made.contains(*p))
        .map(|p| format!("schemas: `{p}` 는 cargo xtask schema 의 생성물이 아니다"))
        .collect()
}

fn is_ident(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// 겹친 블록 주석(`/* /* */ */`)이 끝난 다음 자리.
fn block_comment_end(c: &[char], mut i: usize) -> usize {
    let mut depth = 0usize;
    while i < c.len() {
        match (c[i], c.get(i + 1)) {
            ('/', Some('*')) => {
                depth += 1;
                i += 2;
            }
            ('*', Some('/')) => {
                depth = depth.saturating_sub(1);
                i += 2;
                if depth == 0 {
                    return i;
                }
            }
            _ => i += 1,
        }
    }
    c.len()
}

/// `quote` 로 닫는 리터럴(역슬래시 이스케이프)이 끝난 다음 자리 — `i` 는 여는 따옴표 다음.
fn quoted_end(c: &[char], mut i: usize, quote: char) -> usize {
    while i < c.len() {
        match c[i] {
            '\\' => i += 2,
            ch if ch == quote => return i + 1,
            _ => i += 1,
        }
    }
    c.len()
}

/// 문자 리터럴(`'a'` · `'\''` · `'"'`)이 끝난 다음 자리 — 수명(`'a`)이면 `None`.
fn char_end(c: &[char], i: usize) -> Option<usize> {
    match (c.get(i + 1), c.get(i + 2)) {
        (Some('\\'), _) => Some(quoted_end(c, i + 1, '\'')),
        (Some(_), Some('\'')) => Some(i + 3),
        _ => None,
    }
}

/// 날 문자열(`r"…"` · `r#"…"#` · `br"…"`)이 끝난 다음 자리 — 아니면 `None`.
fn raw_string_end(c: &[char], i: usize) -> Option<usize> {
    let mut j = if c[i] == 'r' { i } else { i + 1 };
    if c.get(j) != Some(&'r') {
        return None;
    }
    j += 1;
    let hashes = c[j..].iter().take_while(|&&ch| ch == '#').count();
    j += hashes;
    if c.get(j) != Some(&'"') {
        return None;
    }
    j += 1;
    while j < c.len() {
        let closes = c
            .get(j + 1..j + 1 + hashes)
            .is_some_and(|s| s.iter().all(|&ch| ch == '#'));
        if c[j] == '"' && closes {
            return Some(j + 1 + hashes);
        }
        j += 1;
    }
    Some(c.len())
}

/// `i` 에서 시작하는 주석 · 리터럴이 끝난 다음 자리 — 여기서 시작하지 않으면 `None`.
fn literal_end(c: &[char], i: usize) -> Option<usize> {
    let next = c.get(i + 1).copied();
    match c[i] {
        '/' if next == Some('/') => Some(
            c[i..]
                .iter()
                .position(|&ch| ch == '\n')
                .map_or(c.len(), |p| i + p),
        ),
        '/' if next == Some('*') => Some(block_comment_end(c, i)),
        '"' => Some(quoted_end(c, i + 1, '"')),
        '\'' => char_end(c, i),
        'r' | 'b' | 'c' if i == 0 || !is_ident(c[i - 1]) => raw_string_end(c, i),
        _ => None,
    }
}

/// 소스에서 주석(겹친 블록 주석 포함)과 문자열 · 문자 리터럴을 빈칸으로 지운 글 — 줄바꿈은 남긴다. 그 안의 `#[test]` 는
/// 시험이 아니고, 문자열 속 `/*`(`plugins/*/…`)는 주석이 아니다.
fn code_only(src: &str) -> String {
    let c: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < c.len() {
        match literal_end(&c, i) {
            Some(end) => {
                out.extend(
                    c[i..end]
                        .iter()
                        .map(|&ch| if ch == '\n' { '\n' } else { ' ' }),
                );
                i = end;
            }
            None => {
                out.push(c[i]);
                i += 1;
            }
        }
    }
    out
}

/// `open` 자리의 `[` · `(` · `{` 와 짝인 닫는 괄호 다음 자리(같은 괄호의 겹을 센다).
fn group_end(c: &[char], open: usize) -> usize {
    let close = match c[open] {
        '[' => ']',
        '{' => '}',
        _ => ')',
    };
    let mut depth = 0usize;
    for (i, &ch) in c.iter().enumerate().skip(open) {
        if ch == c[open] {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
    }
    c.len()
}

/// 속성 하나 — 몸은 주석 · 리터럴을 지운 글([`code_only`] — 문자열은 빈칸)이고, `shown` 은 알림에 쓰는 원래 글이다.
struct Attr {
    /// 안쪽 속성(`#![…]`)인가.
    inner: bool,
    body: String,
    shown: String,
}

/// `i` 의 속성 — (끝난 다음 자리, 속성). 속성이 아니면 `None`. `orig` 는 지우기 전의 글자다([`code_only`] 는 글자마다
/// 한 글자를 내므로 자리가 같다).
fn attribute(c: &[char], orig: &[char], i: usize) -> Option<(usize, Attr)> {
    if c[i] != '#' {
        return None;
    }
    let inner = c.get(i + 1) == Some(&'!');
    let open = i + 1 + usize::from(inner);
    if c.get(open) != Some(&'[') {
        return None;
    }
    let end = group_end(c, open);
    let range = open + 1..end.saturating_sub(1).max(open + 1);
    let attr = Attr {
        inner,
        body: c[range.clone()].iter().collect(),
        shown: orig[range].iter().collect(),
    };
    Some((end, attr))
}

/// 글의 낱말(식별자).
fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|ch: char| !is_ident(ch)).filter(|w| !w.is_empty())
}

/// 속성이 시험을 끄거나 실패를 기대하게 하는가(`cfg_attr` 속도).
fn disables(attr: &str) -> bool {
    words(attr).any(|w| w == "ignore" || w == "should_panic")
}

/// 계약 시험을 돌리는 CI 의 두 대상 — 시험에 걸린 cfg 조건을 이 둘에 대어 본다(`ci.yml` 의 windows · linux 잡).
const CI_TARGETS: [&str; 2] = ["windows", "linux"];

/// `cfg(…)` 속성의 조건(원래 글) — `cfg` 가 아니면(`cfg_attr` 포함) `None`.
fn cfg_pred(a: &Attr) -> Option<&str> {
    let rest = a.shown.trim().strip_prefix("cfg")?;
    if rest.starts_with(is_ident) {
        return None;
    }
    let inner = rest.trim_start().strip_prefix('(')?.trim_end();
    inner.strip_suffix(')').map(str::trim)
}

/// cfg 조건이 CI 대상 `target`(`windows` · `linux`)에서 참인가. 받는 꼴은 `windows` · `unix` · `target_os = "windows"` ·
/// `target_os = "linux"` · `not(…)` 뿐이고, 그 밖(`any()` · `all(…)` · `feature = …` · `test` · 다른 OS 이름)이면 `None` —
/// 그런 조건은 시험을 모든 CI 에서 끌 수 있다(`target_os = "haiku"` 로도 껐다).
fn cfg_holds(pred: &str, target: &str) -> Option<bool> {
    let p = pred.trim();
    let negated = p
        .strip_prefix("not")
        .map(str::trim_start)
        .and_then(|r| r.strip_prefix('('))
        .and_then(|r| r.trim_end().strip_suffix(')'));
    if let Some(inner) = negated {
        return cfg_holds(inner, target).map(|v| !v);
    }
    match p {
        "windows" => return Some(target == "windows"),
        "unix" => return Some(target == "linux"),
        _ => {}
    }
    let value = p
        .strip_prefix("target_os")?
        .trim_start()
        .strip_prefix('=')?;
    let os = value.trim().strip_prefix('"')?.strip_suffix('"')?;
    matches!(os, "windows" | "linux").then(|| os == target)
}

/// 바깥 속성이 시험을 cfg 로 끌 수 있는가 — `cfg(…)` 의 조건이 [`cfg_holds`] 가 받는 꼴이 아니거나, `cfg_attr` 안에
/// `cfg` 가 있다.
fn cfg_switches_off(a: &Attr) -> bool {
    let t = a.body.trim();
    let first: String = t.chars().take_while(|&ch| is_ident(ch)).collect();
    match first.as_str() {
        "cfg" => cfg_pred(a).is_none_or(|p| cfg_holds(p, CI_TARGETS[0]).is_none()),
        "cfg_attr" => words(t).any(|w| w == "cfg"),
        _ => false,
    }
}

/// 감싼 모듈과 시험 자신의 cfg 조건을 모두 합쳐, CI 대상 가운데 하나에서라도 그 시험이 컴파일되는가. 받지 않는 꼴의
/// 조건은 따로 알리므로 여기서는 참으로 둔다.
fn runs_somewhere(preds: &[&str]) -> bool {
    CI_TARGETS
        .iter()
        .any(|t| preds.iter().all(|p| cfg_holds(p, t).unwrap_or(true)))
}

/// `이름!` 의 `!` 자리에서 — 매크로 몸(괄호 묶음)이 끝난 다음 자리와 그 몸. `macro_rules! 이름 { … }` 의 이름도 지난다.
/// 몸이 없으면 `!` 다음 자리와 빈 글.
fn macro_group(c: &[char], bang: usize) -> (usize, String) {
    let skip_ws = |j: usize| j + c[j..].iter().take_while(|ch| ch.is_whitespace()).count();
    let mut j = skip_ws(bang + 1);
    j += c[j..].iter().take_while(|&&ch| is_ident(ch)).count();
    j = skip_ws(j);
    match c.get(j) {
        Some('(' | '[' | '{') => {
            let end = group_end(c, j);
            (end, c[j..end].iter().collect())
        }
        _ => (bang + 1, String::new()),
    }
}

/// 계약 시험 소스에서 읽은 것.
#[derive(Debug, Default)]
struct TestScan {
    /// 시험 이름 → 끄는 속성(`ignore` · `should_panic`)이 붙었는가.
    fns: BTreeMap<String, bool>,
    /// 시험을 cfg 로 끌 수 있는 자리 — 알림 글.
    cfg: Vec<String>,
}

/// cfg 로 시험을 끌 수 있다는 알림의 꼬리.
const CFG_OFF: &str = "계약 시험을 cfg 로 끌 수 없다(조건은 windows · unix · target_os = \"windows\" · \
                       target_os = \"linux\" · not(…) 만, 합쳐서 windows · linux 가운데 하나에서는 돌아야 한다)";

/// `pub(crate)` 같은 앞말의 괄호를 지난 자리.
fn skip_group(c: &[char], i: usize) -> usize {
    let j = i + c[i..].iter().take_while(|ch| ch.is_whitespace()).count();
    if c.get(j) == Some(&'(') {
        group_end(c, j)
    } else {
        i
    }
}

/// 다음 식별자(빈칸을 지나서).
fn next_ident(c: &[char], i: usize) -> String {
    let rest = c[i..].iter().skip_while(|ch| ch.is_whitespace());
    rest.take_while(|&&ch| is_ident(ch)).collect()
}

/// 시험 함수와 cfg 로 끌 수 있는 자리. 속성은 `fn` · `mod` 까지 쌓이고(`pub` · `async` 같은 앞말은 지난다) 다른 낱말이나
/// 기호를 만나면 버린다. 주석 · 문자열 안은 보지 않는다. 알리는 것:
/// - 안쪽 속성 `#![…]` 에 `cfg` 가 있다(파일 · 모듈을 통째로 끈다 — 운영체제 조건이어도).
/// - `#[test]` 함수나 모듈에 붙은 바깥 속성이 [`cfg_switches_off`] 다.
/// - 감싼 모듈들과 시험 자신의 cfg 를 합치면 어느 CI 대상에서도 컴파일되지 않는다([`runs_somewhere`] —
///   `#[cfg(windows)] #[cfg(unix)]` 처럼 하나하나는 받는 꼴이어도).
/// - 매크로 호출의 몸 안에 `#[test]` 가 있다(펼친 뒤에야 시험인지 알 수 있어 세지 않는다).
fn scan_tests(src: &str) -> TestScan {
    let orig: Vec<char> = src.chars().collect();
    let c: Vec<char> = code_only(src).chars().collect();
    let (mut out, mut attrs, mut i) = (TestScan::default(), Vec::<Attr>::new(), 0);
    // 열린 모듈 — (그 모듈의 `{` 가 연 깊이, 그 모듈의 cfg 조건). `pending` 은 `mod 이름` 을 읽고 `{` 를 기다리는 것.
    let (mut depth, mut scopes) = (0usize, Vec::<(usize, Vec<String>)>::new());
    let mut pending: Option<Vec<String>> = None;
    while i < c.len() {
        if c[i].is_whitespace() {
            i += 1;
            continue;
        }
        match c[i] {
            '{' => {
                depth += 1;
                if let Some(p) = pending.take() {
                    scopes.push((depth, p));
                }
            }
            '}' => {
                scopes.retain(|(d, _)| *d < depth);
                depth = depth.saturating_sub(1);
            }
            ';' => pending = None,
            _ => {}
        }
        if matches!(c[i], '{' | '}' | ';') {
            attrs.clear();
            i += 1;
            continue;
        }
        if let Some((end, attr)) = attribute(&c, &orig, i) {
            if !attr.inner {
                attrs.push(attr);
            } else {
                if words(&attr.body).any(|w| w == "cfg") {
                    let shown = &attr.shown;
                    out.cfg.push(format!(
                        "tests: 안쪽 속성 `#![{shown}]` 가 있다 — {CFG_OFF}"
                    ));
                }
                attrs.clear();
            }
            i = end;
            continue;
        }
        let word: String = c[i..].iter().take_while(|&&ch| is_ident(ch)).collect();
        i += word.chars().count().max(1);
        if !word.is_empty() && c.get(i) == Some(&'!') && c.get(i + 1) != Some(&'=') {
            let (end, body) = macro_group(&c, i);
            let flat: String = body.chars().filter(|ch| !ch.is_whitespace()).collect();
            if flat.contains("#[test]") {
                out.cfg.push(format!(
                    "tests: 매크로 `{word}!` 안에 #[test] 가 있다 — 계약 시험은 매크로로 짓지 않는다(펼친 뒤에야 \
                     시험인지 알 수 있어 세지 않는다)"
                ));
            }
            attrs.clear();
            i = end;
            continue;
        }
        match word.as_str() {
            "fn" | "mod" => {
                let name = next_ident(&c, i);
                let is_test = word == "fn" && attrs.iter().any(|a| a.body.trim() == "test");
                if is_test {
                    out.fns
                        .insert(name.clone(), attrs.iter().any(|a| disables(&a.body)));
                }
                if is_test || word == "mod" {
                    let what = if is_test { "" } else { "모듈 " };
                    for a in attrs.iter().filter(|a| cfg_switches_off(a)) {
                        let shown = &a.shown;
                        out.cfg.push(format!(
                            "tests: {what}`{name}` 에 `#[{shown}]` 가 붙었다 — {CFG_OFF}"
                        ));
                    }
                }
                let own: Vec<String> = attrs
                    .iter()
                    .filter_map(|a| cfg_pred(a).map(str::to_string))
                    .collect();
                if word == "mod" {
                    pending = Some(own);
                } else if is_test {
                    let all: Vec<&str> = scopes
                        .iter()
                        .flat_map(|(_, p)| p.iter())
                        .chain(own.iter())
                        .map(String::as_str)
                        .collect();
                    if !runs_somewhere(&all) {
                        out.cfg.push(format!(
                            "tests: `{name}` 은 감싼 모듈과 그 시험의 cfg 를 합치면 어느 CI(windows · linux)에서도 \
                             컴파일되지 않는다 — {CFG_OFF}"
                        ));
                    }
                }
                attrs.clear();
            }
            "pub" | "async" | "unsafe" | "const" | "extern" => i = skip_group(&c, i),
            _ => attrs.clear(),
        }
    }
    out
}

/// tests 블록 ↔ 시험 소스 — 이름은 양방향으로 같고, 끈 시험이 없다(속성 · cfg).
fn tests_problems(doc: &Names, src: &str) -> Vec<String> {
    let scan = scan_tests(src);
    let names: Names = scan
        .fns
        .keys()
        .map(|k| (k.clone(), String::new()))
        .collect();
    let mut out = same_both_ways("tests", "", doc, &names, TESTS_RS);
    for name in scan.fns.iter().filter(|(_, off)| **off).map(|(n, _)| n) {
        out.push(format!(
            "tests: `{name}` 에 ignore 또는 should_panic 이 붙었다 — 계약 시험을 끄거나 실패를 기대하게 할 수 없다"
        ));
    }
    out.extend(scan.cfg);
    out
}

/// 글에 나오는 `REMEDY_` 환경 변수 이름 — 앞 글자가 식별자 글자가 아닌 자리에서 시작하는 `REMEDY_[A-Z0-9_]+`(주석 ·
/// 문자열을 가리지 않는다).
fn env_names(text: &str) -> BTreeSet<String> {
    const HEAD: &str = "REMEDY_";
    let b = text.as_bytes();
    let mut out = BTreeSet::new();
    let mut from = 0;
    while let Some(p) = text[from..].find(HEAD) {
        let start = from + p;
        let mut end = start + HEAD.len();
        while end < b.len()
            && (b[end].is_ascii_uppercase() || b[end].is_ascii_digit() || b[end] == b'_')
        {
            end += 1;
        }
        let tail_of_other =
            start > 0 && (b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'_');
        if !tail_of_other && end > start + HEAD.len() {
            out.insert(text[start..end].to_string());
        }
        from = end;
    }
    out
}

/// 계약 문서의 §8 — `## 8.` 로 여는 줄부터 다음 `## ` 줄 앞까지.
fn section_8(doc: &str) -> Option<&str> {
    let start = doc
        .match_indices("## 8.")
        .map(|(i, _)| i)
        .find(|&i| i == 0 || doc.as_bytes()[i - 1] == b'\n')?;
    let body = &doc[start..];
    let end = body.find("\n## ").map_or(body.len(), |i| i + 1);
    Some(&body[..end])
}

/// 계약 시험이 쓰는 환경 변수는 §8 이 모두 밝힌다(2026-12-18) — 이름이 §8 에 없으면 계약 시험이 무엇을 바꿔 잰 것인지
/// 문서에 남지 않는다(1.39.0 까지 `REMEDY_ELEVATION` 이 그랬다 — 계약 시험이 실제 권한 판정을 거치지 않는다는 사실이
/// 숨었다). 이름이 §8 의 글 어디에든 있으면 지난다 — 시험 자리 목록의 항목을 지켜 주지는 않는다(그 이름이 절의 다른
/// 글에도 있으면 항목을 지워도 지난다).
fn env_problems(doc: &str, tests_src: &str) -> Vec<String> {
    let Some(s8) = section_8(doc) else {
        return vec![
            "§8(`## 8.` 로 여는 절)이 없다 — 계약 시험이 쓰는 환경 변수를 그 절에 밝힌다".into(),
        ];
    };
    let told = env_names(s8);
    env_names(tests_src)
        .into_iter()
        .filter(|n| !told.contains(n))
        .map(|n| {
            format!(
                "§8: 계약 시험({TESTS_RS})이 쓰는 `{n}` 을 §8 이 밝히지 않는다 — 개발 빌드 전용 시험 자리 목록이나 그 절의 글에 적는다"
            )
        })
        .collect()
}

/// 문서 ↔ 코드 — 바탕과 견주지 않고 늘 본다. `tests_src` 는 [`TESTS_RS`] 의 글(없으면 `None`).
fn code_problems(c: &Contract, tests_src: Option<&str>) -> Result<Vec<String>, String> {
    let exits = code_exits();
    let mut out = same_both_ways(
        "exit-codes",
        "이름",
        &c.names("exit-codes"),
        &exits,
        "ExitCode::ALL",
    );
    let all: BTreeSet<String> = exits.into_values().collect();
    out.extend(exit_variant_problems(&exit_variants(), &all));
    let reasons = code_reasons();
    out.extend(same_both_ways(
        "reasons",
        "번호",
        &c.names("reasons"),
        &reasons,
        "Reason::ALL",
    ));
    out.extend(status_schema_problems(&reasons.into_keys().collect()));
    out.extend(reason_code_problems(
        &c.names("reasons"),
        &c.names("exit-codes"),
    ));
    out.extend(files_problems(&c.names("files")));
    out.extend(index_problems(
        &c.names("index"),
        &package::index_samples()?,
    ));
    out.extend(schema_list_problems(c.block("schemas")));
    match tests_src {
        Some(src) => out.extend(tests_problems(&c.names("tests"), src)),
        None => out.push(format!(
            "{TESTS_RS} 가 없다 — 약속마다 실제 바이너리로 시나리오를 도는 시험이 있어야 한다"
        )),
    }
    Ok(out)
}

// ─────────────────────────────────────────────────────────── 판정

/// `Cargo.toml` 의 `[workspace.package]` `version`.
fn engine_version(toml: &str) -> Option<String> {
    let mut inside = false;
    for l in toml.lines() {
        let t = l.trim();
        if t.starts_with('[') {
            inside = t == "[workspace.package]";
            continue;
        }
        let rest = t.strip_prefix("version").map(str::trim_start);
        if let (true, Some(v)) = (inside, rest.and_then(|r| r.strip_prefix('='))) {
            return v.split('"').nth(1).map(str::to_string);
        }
    }
    None
}

fn major(v: &str) -> Option<u64> {
    v.split('.').next()?.parse().ok()
}

/// 소스의 `const INDEX_VERSION: u32 = N;` 줄(앞에 `pub(crate)` · `pub`, 뒤에 `//` 주석이 붙어도 된다)의 N. 그 const 가
/// 없으면 `Ok(None)`(첫 판), **있는데 값을 읽지 못하면 실패**다 — 읽지 못한 것을 '없음' 으로 보면 index 관문이 조용히
/// 꺼진다(줄 끝에 주석 하나만 붙여도 그랬다).
fn index_version_in(src: &str) -> Result<Option<u32>, String> {
    for line in src.lines() {
        let code = line.split("//").next().unwrap_or(line).trim();
        let t = code
            .strip_prefix("pub(crate) ")
            .or_else(|| code.strip_prefix("pub "))
            .unwrap_or(code);
        let Some(rest) = t.strip_prefix("const INDEX_VERSION") else {
            continue;
        };
        if rest.starts_with(is_ident) {
            continue;
        }
        let value = rest
            .trim_start()
            .strip_prefix(':')
            .and_then(|r| r.trim_start().strip_prefix("u32"))
            .and_then(|r| r.trim_start().strip_prefix('='))
            .and_then(|r| r.trim().strip_suffix(';'))
            .and_then(|r| r.trim().parse().ok());
        return value.map(Some).ok_or_else(|| {
            format!(
                "`{}` 에서 INDEX_VERSION 값을 읽지 못했다 — 'const INDEX_VERSION: u32 = N;' 꼴로 둔다",
                line.trim()
            )
        });
    }
    Ok(None)
}

/// 깨는 변경과 두 엔진 버전의 판정 — 깸이 없으면 `Ok(false)`, 메이저를 올렸으면 `Ok(true)`(알림), 깸이 있는데 메이저가
/// 그대로면 실패 글.
fn verdict(breaks: &[String], base: &str, now: &str) -> Result<bool, String> {
    if breaks.is_empty() {
        return Ok(false);
    }
    match (major(base), major(now)) {
        (Some(b), Some(n)) if n > b => Ok(true),
        _ => Err(format!(
            "깨는 변경 {}건 — 엔진 {base} → {now} 은 메이저가 그대로다:\n    {}\n    {HOW}",
            breaks.len(),
            breaks.join("\n    ")
        )),
    }
}

/// index 블록의 깨는 변경과 두 `INDEX_VERSION` 의 판정 — 깸이 없으면 `Ok(None)`, 지나면 알림의 까닭, 바탕보다 크지 않으면
/// 실패 글. 바탕에 그 줄이 없으면 첫 판이라 지난다.
fn index_verdict(breaks: &[String], base: Option<u32>, now: u32) -> Result<Option<String>, String> {
    if breaks.is_empty() {
        return Ok(None);
    }
    match base {
        None => Ok(Some(format!(
            "바탕에 INDEX_VERSION 이 없다 — 첫 판 {now}"
        ))),
        Some(b) if now > b => Ok(Some(format!("INDEX_VERSION {b} → {now} 을 올렸다"))),
        Some(b) => Err(format!(
            "INDEX.json 꼴을 깨는 변경 {}건 — INDEX_VERSION {b} → {now} 이 오르지 않았다(INDEX.json 꼴의 판은 엔진 메이저가 \
             아니라 이것이다):\n    {}\n    {HOW_INDEX}",
            breaks.len(),
            breaks.join("\n    ")
        )),
    }
}

/// 판정 — 지나면 알릴 줄, 아니면 실패 글. `engine` 은 (바탕, 지금) 엔진 버전, `index` 는 (바탕, 지금) `INDEX_VERSION`.
fn judge(
    d: &Diff,
    engine: (&str, &str),
    index: (Option<u32>, u32),
) -> Result<Vec<String>, Vec<String>> {
    let (mut notes, mut fails) = (Vec::new(), Vec::new());
    match verdict(&d.breaks, engine.0, engine.1) {
        Ok(true) => notes.extend(d.breaks.iter().map(|x| {
            format!(
                "깨는 변경(엔진 {} → {} 메이저를 올렸다) — {x}",
                engine.0, engine.1
            )
        })),
        Ok(false) => {}
        Err(e) => fails.push(e),
    }
    match index_verdict(&d.index_breaks, index.0, index.1) {
        Ok(Some(why)) => notes.extend(
            d.index_breaks
                .iter()
                .map(|x| format!("INDEX.json 꼴을 깨는 변경({why}) — {x}")),
        ),
        Ok(None) => {}
        Err(e) => fails.push(e),
    }
    if fails.is_empty() {
        Ok(notes)
    } else {
        Err(fails)
    }
}

// ─────────────────────────────────────────────────────────── 저장소에서 읽기

fn read(root: &Path, rel: &str) -> Result<String, String> {
    std::fs::read_to_string(root.join(rel)).map_err(|e| format!("{rel}: {e}"))
}

/// 바탕과 견준 차이 — 블록(바탕에 문서가 있을 때)과 지금 schemas 블록의 스키마(바탕에 그 파일이 있을 때) · 첫 계약인가.
fn against_base(root: &Path, base: &str, now: &Contract) -> Result<(Diff, bool), String> {
    let doc = gitbase::show(root, base, DOC)?.map(|b| String::from_utf8_lossy(&b).into_owned());
    let (mut d, first) = block_diff(doc.as_deref(), now).map_err(|e| format!("{base}: {e}"))?;
    for file in now.block("schemas").keys() {
        let Some(bytes) = gitbase::show(root, base, file)? else {
            continue;
        };
        let b: Value = serde_json::from_slice(&bytes).map_err(|e| format!("{base}:{file}: {e}"))?;
        let n: Value =
            serde_json::from_str(&read(root, file)?).map_err(|e| format!("{file}: {e}"))?;
        d.breaks.extend(schema_breaks(file, &b, &n));
    }
    Ok((d, first))
}

/// 바탕 · 지금의 엔진 버전.
fn versions(root: &Path, base: &str) -> Result<(String, String), String> {
    let at_base = gitbase::show(root, base, "Cargo.toml")?
        .and_then(|b| engine_version(&String::from_utf8_lossy(&b)))
        .ok_or_else(|| {
            format!("바탕 {base} 의 Cargo.toml 에서 [workspace.package] version 을 읽지 못했다")
        })?;
    let now = engine_version(&read(root, "Cargo.toml")?)
        .ok_or("Cargo.toml 에서 [workspace.package] version 을 읽지 못했다")?;
    Ok((at_base, now))
}

/// 바탕의 `INDEX_VERSION` — 바탕 커밋의 [`PACKAGE_RS`] 에 그 줄이 없으면 `None`(첫 판).
fn base_index_version(root: &Path, base: &str) -> Result<Option<u32>, String> {
    let Some(src) = gitbase::show(root, base, PACKAGE_RS)? else {
        return Ok(None);
    };
    index_version_in(&String::from_utf8_lossy(&src)).map_err(|e| format!("바탕 {base}: {e}"))
}

/// 통과 — 알림 줄과 셈.
fn report(c: &Contract, base: &str, first: bool, d: &Diff, notes: &[String]) {
    if first {
        println!("contract: 바탕 {base} 에 계약 문서가 없다 — 첫 계약(블록 견줌은 건너뛰고 스키마만 견줬다)");
    }
    for a in &d.adds {
        println!("contract: 더하기(마이너) — {a}");
    }
    for n in notes {
        println!("contract: {n}");
    }
    let n = |name: &str| c.block(name).len();
    println!(
        "contract OK — 종료 코드 {} · 원인 {} · 명령 {} · 옵션 {} · 이벤트 칸 {} · 결과 파일 {} · 목록 칸 {} · 스키마 {} · \
         시험 {} · 바탕 {base}: 깨는 변경 {}",
        n("exit-codes"),
        n("reasons"),
        n("commands"),
        n("options"),
        c.events.len(),
        n("files"),
        n("index"),
        n("schemas"),
        n("tests"),
        d.breaks.len() + d.index_breaks.len()
    );
}

pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    if !(args.is_empty() || (args.len() == 2 && args[0] == "--base")) {
        return Err("사용법: cargo xtask contract [--base <ref>]".into());
    }
    let base = gitbase::resolve(root, args)?;
    let text = read(root, DOC).map_err(|e| format!("{e} — 연동 계약 문서가 있어야 한다"))?;
    let now = parse_contract(&text, true)
        .map_err(|e| format!("계약 문서의 꼴 {}건:\n  {}", e.len(), e.join("\n  ")))?;
    let tests_src = std::fs::read_to_string(root.join(TESTS_RS)).ok();
    let mut problems = code_problems(&now, tests_src.as_deref())?;
    // 시험 파일이 없으면 위 `code_problems` 가 이미 알린다.
    if let Some(src) = tests_src.as_deref() {
        problems.extend(env_problems(&text, src));
    }
    let (diff, first) = against_base(root, &base, &now)?;
    let (base_ver, now_ver) = versions(root, &base)?;
    let index = (base_index_version(root, &base)?, package::INDEX_VERSION);
    let notes = match judge(&diff, (&base_ver, &now_ver), index) {
        Ok(notes) => notes,
        Err(e) => {
            problems.extend(e);
            Vec::new()
        }
    };
    if !problems.is_empty() {
        return Err(format!(
            "연동 계약 {}건 문제(바탕 {base}):\n  {}",
            problems.len(),
            problems.join("\n  ")
        ));
    }
    report(&now, &base, first, &diff, &notes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::LazyLock;

    /// 문서 ↔ 코드 대조를 지나는 합성 문서 — [`DOC_HEAD`] 의 블록 여덟에 reasons 블록을 `Reason::ALL` 로 지어 붙인다
    /// (원인을 더할 때마다 이 문서를 손질하지 않게). 줄은 `| `<원인>` | <번호> | 원인 |` 꼴이다.
    static DOC_OK: LazyLock<String> = LazyLock::new(|| {
        let rows: String = Reason::ALL
            .iter()
            .map(|r| format!("| `{}` | {} | 원인 |\n", reason_name(*r), r.code().code()))
            .collect();
        format!(
            "{DOC_HEAD}\n<!-- contract:reasons:begin -->\n| 원인 | 번호 | 뜻 |\n|---|---|---|\n{rows}\
             <!-- contract:reasons:end -->\n"
        )
    });

    /// [`DOC_OK`] 의 reasons 블록 밖.
    const DOC_HEAD: &str = r#"# 연동 계약

## 종료 코드

<!-- contract:exit-codes:begin -->
| 번호 | 이름 | 뜻 |
|---|---|---|
| 0 | `no_threat` | 위협 없음 |
| 1 | `remediated` | 치료함 |
| 2 | `found_not_remediated` | 찾고 치료하지 않음 |
| 3 | `partial_failure` | 일부 실패 |
| 4 | `usage_error` | 사용법 오류 |
| 5 | `guard_stop` | 가드 중단 |
| 6 | `incomplete_observation` | 관측 불완전 |
| 7 | `internal_error` | 내부 오류 |
<!-- contract:exit-codes:end -->

<!-- contract:commands:begin -->
| 명령 | 하는 일 | 사람 없이 |
|---|---|---|
| `scan` | 찾기만 한다 | 바꾸지 않음 |
| `run` | 찾고 치료한다 | --yes 로 바꿈 |
<!-- contract:commands:end -->

<!-- contract:options:begin -->
| 옵션 | 꼴 | 받는 명령 |
|---|---|---|
| `--plugin` | 값 | `scan` · `run` |
| `--yes` | 스위치 | `run` |
| `--target` | 값 여럿 | `scan` |
<!-- contract:options:end -->

이벤트 줄의 종류는 `event` 칸이 가른다.

<!-- contract:events:begin -->
| 종류 | 칸 | 형 |
|---|---|---|
| `*` | `event` | 문자열 |
| `start` | `run_id` | 문자열 |
| `start` | `actions` | 수 |
| `backed_up` | `container` | 문자열 또는 null |
| `action` | `seq` | 수 |
| `action` | `error?` | 문자열 |
| `finished` | `reboot_required?` | 참거짓 |
<!-- contract:events:end -->

<!-- contract:files:begin -->
| 파일 | kind | 쓰는 명령 |
|---|---|---|
| `scan.json` | `remedy.scan` | `scan` · `run` |
| `plan.json` | `remedy.plan` | `run` |
| `result.json` | `remedy.result` | `run` |
<!-- contract:files:end -->

<!-- contract:index:begin -->
| 칸 | 형 | 뜻 |
|---|---|---|
| `index_version` | 수 | 꼴 번호 |
| `rules_version` | 문자열 또는 null | 룰 버전 |
| `rules[].id` | 문자열 | id |
| `rules[].version` | 문자열 | 버전 |
| `rules[].path` | 문자열 | 경로 |
| `rules[].name` | 객체(말 → 문자열) | 이름 |
| `rules[].platforms` | 문자열 목록 | OS |
| `rules[].kind` | 문자열 또는 null | 종류 |
| `rules[].network` | 문자열 또는 null | 원격 |
| `rules[].remediates` | 참거짓 | 치료 |
| `rules[].min_core` | 문자열 | 최소 엔진 |
| `rules[].references` | 문자열 목록 | 근거 |
<!-- contract:index:end -->

<!-- contract:schemas:begin -->
| 스키마 | 무엇 |
|---|---|
| `docs/plugin-guide/machine/artifact.schema.json` | 결과 봉투 |
| `docs/remedy-net/scan-report.schema.json` | 원격 점검 |
<!-- contract:schemas:end -->

<!-- contract:tests:begin -->
| 약속 | 시험 |
|---|---|
| 버전 줄에 엔진 버전 | `version_line_carries_engine_version` |
| 모르는 옵션은 4 | `unknown_option_is_usage_error` |
<!-- contract:tests:end -->
"#;

    /// [`DOC_OK`] 의 tests 블록과 같은 시험 소스 — 하나는 `cfg` 로 가렸다(그래도 센다).
    const TESTS_SRC: &str = r#"
use std::process::Command;

#[test]
fn version_line_carries_engine_version() {}

/// 모르는 옵션
#[test]
#[cfg(windows)]
fn unknown_option_is_usage_error() {}

fn helper_is_not_a_test() {}
"#;

    fn parsed(text: &str) -> Contract {
        parse_contract(text, true).unwrap_or_else(|e| panic!("{e:?}"))
    }

    /// `DOC_OK` 를 바탕으로, `from` 을 `to` 로 바꾼 것을 지금으로 견준다.
    fn diff_after(from: &str, to: &str) -> Diff {
        assert!(DOC_OK.contains(from), "{from}");
        compare_blocks(&parsed(&DOC_OK), &parsed(&DOC_OK.replace(from, to)))
    }

    fn has(lines: &[String], want: &str) -> bool {
        lines.iter().any(|l| l.contains(want))
    }

    // ── 블록 견줌: 깸

    #[test]
    fn a_removed_command_or_option_breaks() {
        let d = diff_after("| `--yes` | 스위치 | `run` |\n", "");
        assert!(has(&d.breaks, "options: `--yes` 가 없어졌다"), "{d:?}");
        let d = diff_after("| `scan` | 찾기만 한다 | 바꾸지 않음 |\n", "");
        assert!(has(&d.breaks, "commands: `scan` 가 없어졌다"), "{d:?}");
    }

    #[test]
    fn a_renamed_exit_code_breaks() {
        let d = diff_after("| 4 | `usage_error` |", "| 4 | `bad_usage` |");
        assert!(
            has(
                &d.breaks,
                "exit-codes: `4` 의 이름 칸이 바뀌었다('usage_error' → 'bad_usage')"
            ),
            "{d:?}"
        );
    }

    /// 새 종료 번호도 깸이다 — 받는 쪽이 모르는 번호를 받는다.
    #[test]
    fn a_new_exit_code_breaks() {
        let d = diff_after(
            "| 7 | `internal_error` | 내부 오류 |",
            "| 7 | `internal_error` | 내부 오류 |\n| 8 | `timed_out` | 시한 |",
        );
        assert!(
            has(
                &d.breaks,
                "exit-codes: `8` 가 새로 생겼다 — 받는 쪽이 모르는 값을 받는다"
            ),
            "{d:?}"
        );
        assert!(d.adds.is_empty(), "{d:?}");
    }

    /// 꼴 `값` → `값 여럿` 은 받는 쪽이 넓어지는 것이라 마이너, 그 밖의 꼴 바꿈은 깸이다.
    #[test]
    fn an_option_taking_more_values_is_minor_but_other_form_changes_break() {
        let d = diff_after("| `--plugin` | 값 |", "| `--plugin` | 값 여럿 |");
        assert!(d.breaks.is_empty(), "{d:?}");
        assert!(
            has(
                &d.adds,
                "options: `--plugin` 의 꼴 칸이 넓어졌다('값' → '값 여럿')"
            ),
            "{d:?}"
        );
        let d = diff_after("| `--target` | 값 여럿 |", "| `--target` | 값 |");
        assert!(
            has(
                &d.breaks,
                "options: `--target` 의 꼴 칸이 바뀌었다('값 여럿' → '값')"
            ),
            "{d:?}"
        );
        let d = diff_after("| `--yes` | 스위치 |", "| `--yes` | 값 |");
        assert!(
            has(
                &d.breaks,
                "options: `--yes` 의 꼴 칸이 바뀌었다('스위치' → '값')"
            ),
            "{d:?}"
        );
    }

    /// 옵션의 받는 명령 · 결과 파일의 쓰는 명령은 집합이다 — 좁아지면 깸, 넓어지면 더하기.
    #[test]
    fn narrowing_the_commands_of_an_option_or_a_file_breaks() {
        let d = diff_after(
            "| `--plugin` | 값 | `scan` · `run` |",
            "| `--plugin` | 값 | `run` |",
        );
        assert!(
            has(
                &d.breaks,
                "options: `--plugin` 의 받는 명령 칸에서 `scan` 가 빠졌다"
            ),
            "{d:?}"
        );
        let d = diff_after(
            "| `scan.json` | `remedy.scan` | `scan` · `run` |",
            "| `scan.json` | `remedy.scan` | `scan` |",
        );
        assert!(
            has(
                &d.breaks,
                "files: `scan.json` 의 쓰는 명령 칸에서 `run` 가 빠졌다"
            ),
            "{d:?}"
        );
        let d = diff_after(
            "| `--yes` | 스위치 | `run` |",
            "| `--yes` | 스위치 | `scan` · `run` |",
        );
        assert!(d.breaks.is_empty(), "{d:?}");
        assert!(
            has(
                &d.adds,
                "options: `--yes` 의 받는 명령 칸에 `scan` 를 더했다"
            ),
            "{d:?}"
        );
        // 차례만 바뀐 것은 같은 집합이다.
        let d = diff_after(
            "| `--plugin` | 값 | `scan` · `run` |",
            "| `--plugin` | 값 | `run` · `scan` |",
        );
        assert!(d.breaks.is_empty() && d.adds.is_empty(), "{d:?}");
    }

    /// commands 의 '사람 없이' 가 바뀌면 깸이다 — '하는 일' 칸은 견주지 않는다.
    #[test]
    fn a_changed_unattended_cell_breaks() {
        let d = diff_after(
            "| `scan` | 찾기만 한다 | 바꾸지 않음 |",
            "| `scan` | 찾기만 한다 | --yes 로 바꿈 |",
        );
        assert!(
            has(
                &d.breaks,
                "commands: `scan` 의 사람 없이 칸이 바뀌었다('바꾸지 않음' → '--yes 로 바꿈')"
            ),
            "{d:?}"
        );
        let d = diff_after("| `scan` | 찾기만 한다 |", "| `scan` | 검사만 한다 |");
        assert!(d.breaks.is_empty() && d.adds.is_empty(), "{d:?}");
    }

    #[test]
    fn a_removed_event_field_breaks() {
        let d = diff_after("| `start` | `actions` | 수 |\n", "");
        assert!(
            has(&d.breaks, "events: `start.actions` 가 없어졌다"),
            "{d:?}"
        );
    }

    #[test]
    fn a_changed_event_type_breaks() {
        let d = diff_after(
            "| `start` | `actions` | 수 |",
            "| `start` | `actions` | 문자열 |",
        );
        assert!(
            has(
                &d.breaks,
                "events: `start.actions` 의 형이 바뀌었다('수' → '문자열')"
            ),
            "{d:?}"
        );
        // '문자열 또는 null' → '문자열' 도 형 바꿈이다(블록이 형을 그대로 견준다).
        let d = diff_after(
            "| `backed_up` | `container` | 문자열 또는 null |",
            "| `backed_up` | `container` | 문자열 |",
        );
        assert!(
            has(&d.breaks, "events: `backed_up.container` 의 형이 바뀌었다"),
            "{d:?}"
        );
    }

    /// 모든 줄에 실리는 태그 칸(`*`.`event`)도 열쇠다 — 지우면 깸.
    #[test]
    fn removing_the_event_tag_row_breaks() {
        let d = diff_after("| `*` | `event` | 문자열 |\n", "");
        assert!(has(&d.breaks, "events: `*.event` 가 없어졌다"), "{d:?}");
    }

    #[test]
    fn an_event_field_turning_optional_breaks() {
        let d = diff_after("| `start` | `run_id` |", "| `start` | `run_id?` |");
        assert!(
            has(
                &d.breaks,
                "events: `start.run_id` 에 '?' 가 붙었다 — 늘 실리던 칸이 빠질 수 있게 됐다"
            ),
            "{d:?}"
        );
        // 백틱 밖의 '?' 도 같은 뜻이다.
        let d = diff_after("| `start` | `run_id` |", "| `start` | `run_id`? |");
        assert!(has(&d.breaks, "`start.run_id` 에 '?' 가 붙었다"), "{d:?}");
    }

    #[test]
    fn a_changed_file_kind_breaks() {
        let d = diff_after(
            "| `plan.json` | `remedy.plan` |",
            "| `plan.json` | `remedy.scan` |",
        );
        assert!(
            has(&d.breaks, "files: `plan.json` 의 kind 칸이 바뀌었다"),
            "{d:?}"
        );
    }

    /// 원인이 없어지거나 번호가 바뀌면 깸이다 — 그 원인으로 끝을 가르던 받는 쪽이 모르는 값을 받거나 다른 번호와 짝짓는다.
    #[test]
    fn a_removed_or_renumbered_reason_breaks() {
        let d = diff_after("| `dry_run` | 2 | 원인 |\n", "");
        assert!(has(&d.breaks, "reasons: `dry_run` 가 없어졌다"), "{d:?}");
        let d = diff_after("| `dry_run` | 2 |", "| `dry_run` | 4 |");
        assert!(
            has(
                &d.breaks,
                "reasons: `dry_run` 의 번호 칸이 바뀌었다('2' → '4')"
            ),
            "{d:?}"
        );
        assert!(d.index_breaks.is_empty(), "{d:?}");
    }

    /// 새 원인은 더하기다 — 받는 쪽은 모르는 원인을 번호로 읽는다(새 종료 번호와 다르다).
    #[test]
    fn a_new_reason_is_minor() {
        let d = diff_after(
            "| `crashed` | 7 | 원인 |\n",
            "| `crashed` | 7 | 원인 |\n| `timed_out` | 7 | 원인 |\n",
        );
        assert!(d.breaks.is_empty() && d.index_breaks.is_empty(), "{d:?}");
        assert!(has(&d.adds, "reasons: `timed_out` 를 더했다"), "{d:?}");
    }

    /// 원인 하나는 번호 하나에만 걸린다 — 같은 원인을 두 줄에 적으면 꼴이 깨진다.
    #[test]
    fn a_reason_on_two_rows_is_a_broken_document() {
        let text = DOC_OK.replace(
            "| `crashed` | 7 | 원인 |\n",
            "| `crashed` | 7 | 원인 |\n| `crashed` | 5 | 원인 |\n",
        );
        let e = parse_contract(&text, true).expect_err("두 줄");
        assert!(
            has(&e, "블록 'reasons': 열쇠 `crashed` 가 두 줄이다"),
            "{e:?}"
        );
    }

    /// index 블록의 깸은 따로 모인다 — 판은 엔진 메이저가 아니라 `INDEX_VERSION` 이다.
    #[test]
    fn a_changed_index_type_is_an_index_break() {
        let d = diff_after(
            "| `rules_version` | 문자열 또는 null |",
            "| `rules_version` | 문자열 |",
        );
        assert!(
            has(
                &d.index_breaks,
                "index: `rules_version` 의 형 칸이 바뀌었다"
            ),
            "{d:?}"
        );
        assert!(d.breaks.is_empty(), "{d:?}");
        let d = diff_after("| `rules[].path` | 문자열 | 경로 |\n", "");
        assert!(
            has(&d.index_breaks, "index: `rules[].path` 가 없어졌다"),
            "{d:?}"
        );
    }

    // ── 블록 견줌: 깸 아님

    #[test]
    fn new_keys_new_kinds_and_dropped_optional_marks_are_minor() {
        let now = DOC_OK
            .replace(
                "| `--yes` | 스위치 | `run` |",
                "| `--yes` | 스위치 | `run` |\n| `--json` | 스위치 | `scan` |",
            )
            .replace("| `action` | `error?` |", "| `action` | `error` |")
            .replace(
                "| `finished` | `reboot_required?` | 참거짓 |",
                "| `finished` | `reboot_required?` | 참거짓 |\n| `finished` | `note?` | 문자열 |\n| `progress` | `done` | 수 |",
            );
        let d = compare_blocks(&parsed(&DOC_OK), &parsed(&now));
        assert!(d.breaks.is_empty() && d.index_breaks.is_empty(), "{d:?}");
        for want in [
            "options: `--json` 를 더했다",
            "events: `action.error` 의 '?' 가 떨어졌다",
            "events: `finished.note` 를 더했다",
            "events: `progress.done` 를 더했다",
        ] {
            assert!(has(&d.adds, want), "{want} — {d:?}");
        }
    }

    /// tests 블록은 추적만 한다 — 시험을 빼거나 이름을 바꿔도 바탕과의 깸이 아니다(cargo 시험 · 문서 ↔ 코드가 본다).
    #[test]
    fn the_tests_block_is_not_compared_with_the_base() {
        let d = diff_after(
            "| 모르는 옵션은 4 | `unknown_option_is_usage_error` |\n",
            "",
        );
        assert!(d.breaks.is_empty() && d.adds.is_empty(), "{d:?}");
    }

    /// 바탕에 계약 문서가 없으면 블록 견줌을 건너뛴다(첫 계약) · 바탕에 아직 없던 블록은 빈 블록이다(모두 더하기).
    #[test]
    fn a_base_without_the_document_skips_block_comparison() {
        let now = parsed(&DOC_OK);
        let (d, first) = block_diff(None, &now).expect("첫 계약");
        assert!(first && d.breaks.is_empty() && d.adds.is_empty(), "{d:?}");
        let older = DOC_OK
            .replace("<!-- contract:index:begin -->", "")
            .replace("<!-- contract:index:end -->", "");
        let (d, first) = block_diff(Some(&older), &now).expect("옛 바탕");
        assert!(!first && d.breaks.is_empty(), "{d:?}");
        assert!(has(&d.adds, "index: `rules[].id` 를 더했다"), "{d:?}");
    }

    // ── 판정

    #[test]
    fn breaks_fail_unless_the_engine_major_goes_up() {
        let breaks = vec!["options: `--yes` 가 없어졌다".to_string()];
        assert_eq!(verdict(&[], "1.35.1", "1.35.1"), Ok(false));
        assert_eq!(verdict(&breaks, "1.35.1", "2.0.0"), Ok(true));
        for now in ["1.35.1", "1.36.0"] {
            let e = verdict(&breaks, "1.35.1", now).expect_err(now);
            assert!(e.contains("`--yes` 가 없어졌다") && e.contains(HOW), "{e}");
        }
    }

    /// INDEX.json 꼴을 깨면 `INDEX_VERSION` 을 올려야 한다 — 엔진 메이저만 올린 것은 실패, `INDEX_VERSION` 을 올리면
    /// 엔진 메이저가 그대로여도 통과. 바탕에 `INDEX_VERSION` 이 없으면 첫 판이라 지난다. 그 밖의 깸은 여전히 엔진 메이저다.
    #[test]
    fn index_breaks_are_judged_by_the_index_version_not_the_engine_major() {
        let d = diff_after(
            "| `rules[].kind` | 문자열 또는 null |",
            "| `rules[].kind` | 문자열 |",
        );
        let e = judge(&d, ("1.35.1", "2.0.0"), (Some(1), 1)).expect_err("INDEX_VERSION 그대로");
        assert!(
            has(&e, "INDEX_VERSION 1 → 1 이 오르지 않았다") && has(&e, HOW_INDEX),
            "{e:?}"
        );
        assert!(
            has(&e, "index: `rules[].kind` 의 형 칸이 바뀌었다"),
            "{e:?}"
        );
        let notes = judge(&d, ("1.35.1", "1.35.1"), (Some(1), 2)).expect("INDEX_VERSION 올림");
        assert!(
            has(
                &notes,
                "INDEX.json 꼴을 깨는 변경(INDEX_VERSION 1 → 2 을 올렸다)"
            ),
            "{notes:?}"
        );
        let notes = judge(&d, ("1.35.1", "1.35.1"), (None, 1)).expect("첫 판");
        assert!(has(&notes, "첫 판 1"), "{notes:?}");
        let d = diff_after("| `--yes` | 스위치 | `run` |\n", "");
        let e = judge(&d, ("1.35.1", "1.35.1"), (Some(1), 2)).expect_err("엔진 메이저 그대로");
        assert!(has(&e, "`--yes` 가 없어졌다") && has(&e, HOW), "{e:?}");
    }

    #[test]
    fn the_index_version_is_read_from_the_package_source() {
        let v = |s: &str| index_version_in(s).expect(s);
        assert_eq!(
            v("/// 꼴 번호\npub(crate) const INDEX_VERSION: u32 = 3;\n"),
            Some(3)
        );
        assert_eq!(v("const INDEX_VERSION: u32 = 1;"), Some(1));
        // 줄 끝 주석 — 전에는 읽지 못해 '첫 판' 으로 지나 index 관문이 꺼졌다.
        assert_eq!(
            v("pub(crate) const INDEX_VERSION: u32 = 2; // 꼴 2"),
            Some(2)
        );
        assert_eq!(v("const INDEX_FILE: &str = \"INDEX.json\";\n"), None);
        assert_eq!(v("const INDEX_VERSION_OLD: u32 = 9;\n"), None);
        // const 는 있는데 값을 읽지 못하면 '없음' 이 아니라 실패다.
        for bad in [
            "pub(crate) const INDEX_VERSION: u32 = ONE;",
            "pub(crate) const INDEX_VERSION: u32 =\n    1;",
            "const INDEX_VERSION: u64 = 1;",
        ] {
            assert!(index_version_in(bad).is_err(), "{bad}");
        }
        // 지금 소스의 줄을 이 꼴로 읽는다 — 줄의 꼴을 바꾸면 바탕 읽기가 조용히 '첫 판' 이 되지 않게 여기서 걸린다.
        let src = read(&crate::workspace_root(), PACKAGE_RS).expect(PACKAGE_RS);
        assert_eq!(v(&src), Some(package::INDEX_VERSION));
    }

    #[test]
    fn the_engine_version_is_read_from_workspace_package_only() {
        let toml = "[package]\nversion = \"9.9.9\"\n\n[workspace.package]\n# 주석\nversion = \"1.35.1\" # 끝 주석\n\n[dependencies]\nversion = \"0.1\"\n";
        assert_eq!(engine_version(toml).as_deref(), Some("1.35.1"));
        assert_eq!(engine_version("[package]\nversion = \"1.0.0\"\n"), None);
        assert_eq!(major("1.35.1"), Some(1));
    }

    // ── 스키마 견줌

    fn base_schema() -> Value {
        json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "required": ["a", "b"],
            "properties": {
                "a": { "type": "string" },
                "b": { "$ref": "#/definitions/B" },
                "c": { "type": "string", "enum": ["x", "y"] },
                "e": { "type": ["string", "null"] },
                "list": { "type": "array", "items": { "$ref": "#/definitions/B" } }
            },
            "definitions": {
                "B": {
                    "type": "object",
                    "required": ["x"],
                    "properties": { "x": { "type": "integer" }, "next": { "anyOf": [{ "$ref": "#/definitions/B" }, { "type": "null" }] } }
                }
            }
        })
    }

    /// 바탕 스키마의 JSON 포인터 자리를 바꾼 지금 판의 깸.
    fn schema_after(edit: impl FnOnce(&mut Value)) -> Vec<String> {
        let mut now = base_schema();
        edit(&mut now);
        schema_breaks("s.json", &base_schema(), &now)
    }

    fn remove(v: &mut Value, pointer: &str, key: &str) {
        v.pointer_mut(pointer)
            .and_then(Value::as_object_mut)
            .expect(pointer)
            .remove(key);
    }

    #[test]
    fn a_removed_schema_property_breaks() {
        let b = schema_after(|v| remove(v, "/properties", "a"));
        assert!(has(&b, "s.json: $.a — 속성이 없어졌다"), "{b:?}");
    }

    #[test]
    fn a_required_property_turning_optional_breaks() {
        let b = schema_after(|v| v["required"] = json!(["b"]));
        assert_eq!(
            b,
            ["s.json: $.a — 필수에서 선택으로 바뀌었다(required 에서 빠졌다)"]
        );
    }

    #[test]
    fn a_widened_type_breaks() {
        let b = schema_after(|v| v["properties"]["a"]["type"] = json!(["string", "null"]));
        assert_eq!(
            b,
            ["s.json: $.a — type 이 넓어지거나 달라졌다(string → null | string)"]
        );
        // 좁히는 것은 읽는 쪽을 깨지 않는다.
        let b = schema_after(|v| v["properties"]["e"]["type"] = json!("string"));
        assert!(b.is_empty(), "{b:?}");
    }

    /// 구조체를 없어도 되게(`Option`) 바꾸면 type 한 줄로 걸린다 — 그 안의 속성이 없어졌다는 거짓 줄은 나오지 않는다.
    #[test]
    fn making_a_struct_nullable_breaks_on_type_only() {
        let b = schema_after(|v| {
            v["properties"]["b"] =
                json!({ "anyOf": [{ "$ref": "#/definitions/B" }, { "type": "null" }] })
        });
        assert_eq!(
            b,
            ["s.json: $.b — type 이 넓어지거나 달라졌다(object → null | object)"]
        );
        // 거꾸로(없어도 되던 것을 늘 있게)는 좁힌 것이다.
        let b = schema_after(|v| {
            v["definitions"]["B"]["properties"]["next"] = json!({ "$ref": "#/definitions/B" })
        });
        assert!(b.is_empty(), "{b:?}");
    }

    #[test]
    fn a_property_removed_inside_a_ref_definition_breaks() {
        // B 는 `$.b` · `$.list[]` · `B.next` 세 자리가 가리키지만 같은 짝이라 한 줄이다.
        let b = schema_after(|v| remove(v, "/definitions/B/properties", "x"));
        assert_eq!(b, ["s.json: $.b.x — 속성이 없어졌다"]);
    }

    #[test]
    fn added_properties_enum_values_and_renamed_definitions_do_not_break() {
        let b = schema_after(|v| v["properties"]["d"] = json!({ "type": "boolean" }));
        assert!(b.is_empty(), "속성 더함: {b:?}");
        let b = schema_after(|v| v["properties"]["c"]["enum"] = json!(["x", "y", "z"]));
        assert!(b.is_empty(), "enum 값 더함: {b:?}");
        let b = schema_after(|v| v["properties"]["c"]["enum"] = json!(["x"]));
        assert!(b.is_empty(), "enum 값 뺌: {b:?}");
        let renamed = base_schema()
            .to_string()
            .replace("definitions/B", "definitions/Bee");
        let mut now: Value = serde_json::from_str(&renamed).expect("JSON");
        let def = remove_def(&mut now, "B");
        now["definitions"]["Bee"] = def;
        assert!(
            schema_breaks("s.json", &base_schema(), &now).is_empty(),
            "정의 이름만 바뀜"
        );
    }

    fn remove_def(v: &mut Value, name: &str) -> Value {
        v["definitions"]
            .as_object_mut()
            .and_then(|m| m.remove(name))
            .expect(name)
    }

    /// 자기를 가리키는 정의(`B.next → B`)도 끝난다 — 같은 자리 짝은 한 번만 견준다.
    #[test]
    fn self_referencing_definitions_terminate() {
        let b = schema_after(|v| remove(v, "/definitions/B/properties", "x"));
        assert!(!b.is_empty());
        assert!(schema_breaks("s.json", &base_schema(), &base_schema()).is_empty());
    }

    /// 이름 → 스키마 묶음(`artifact.schema.json`)은 이름마다 견주고, 바탕의 이름이 없어지면 깸이다.
    #[test]
    fn a_bundle_of_schemas_is_compared_by_name() {
        let bundle = json!({ "scan": base_schema(), "plan": base_schema() });
        let mut now = bundle.clone();
        remove(&mut now, "", "plan");
        remove(&mut now, "/scan/properties", "a");
        let b = schema_breaks("artifact.schema.json", &bundle, &now);
        assert!(
            has(&b, "artifact.schema.json: 스키마 `plan` 이 없어졌다"),
            "{b:?}"
        );
        assert!(
            has(&b, "artifact.schema.json#scan: $.a — 속성이 없어졌다"),
            "{b:?}"
        );
    }

    /// 갈래 · allOf · 맵 · default 시험의 바탕 — `u` 는 정의 둘의 갈래, `t` 는 꼬리표(kind)로 가르는 갈래 둘, `w` 는 바깥
    /// 필수 칸 `o` 와 갈래 둘(`#[serde(flatten)]` 한 열거형의 꼴), `m` 은 맵, `d` 는 default 가 있는 선택 칸, `deep` 은
    /// allOf 두 겹 속의 필수 칸이다. `E` 는 갈래를 더할 때 쓰는 정의.
    fn branchy() -> Value {
        json!({
            "type": "object",
            "required": ["u", "t"],
            "properties": {
                "u": { "anyOf": [{ "$ref": "#/definitions/A" }, { "$ref": "#/definitions/C" }] },
                "t": { "oneOf": [
                    { "type": "object", "required": ["kind", "a"],
                      "properties": { "kind": { "type": "string", "enum": ["x"] }, "a": { "type": "string" } } },
                    { "type": "object", "required": ["kind", "b"],
                      "properties": { "kind": { "type": "string", "enum": ["y"] }, "b": { "type": "integer" } } }
                ] },
                "w": { "type": "object", "required": ["o"], "properties": { "o": { "type": "string" } },
                       "oneOf": [
                           { "required": ["p"], "properties": { "p": { "type": "string" } } },
                           { "required": ["q"], "properties": { "q": { "type": "integer" } } }
                       ] },
                "m": { "type": "object", "additionalProperties": { "$ref": "#/definitions/C" } },
                "d": { "default": [], "type": "array", "items": { "type": "string" } }
            },
            "allOf": [{ "allOf": [{ "required": ["deep"], "properties": { "deep": { "type": "string" } } }] }],
            "definitions": {
                "A": { "type": "object", "required": ["a1", "a2"],
                       "properties": { "a1": { "type": "string" }, "a2": { "type": "string" } } },
                "C": { "type": "object", "required": ["c1"], "properties": { "c1": { "type": "integer" } } },
                "E": { "type": "object", "required": ["e1"], "properties": { "e1": { "type": "boolean" } } }
            }
        })
    }

    fn branchy_after(edit: impl FnOnce(&mut Value)) -> Vec<String> {
        let mut now = branchy();
        edit(&mut now);
        schema_breaks("s.json", &branchy(), &now)
    }

    /// 정의 `A` 의 이름을 `A2` 로 바꾼 지금 판.
    fn rename_a(v: &mut Value) {
        let text = v
            .to_string()
            .replace("\"#/definitions/A\"", "\"#/definitions/A2\"");
        *v = serde_json::from_str(&text).expect("JSON");
        let def = remove_def(v, "A");
        v["definitions"]["A2"] = def;
    }

    fn push(v: &mut Value, pointer: &str, item: Value) {
        v.pointer_mut(pointer)
            .and_then(Value::as_array_mut)
            .expect(pointer)
            .push(item);
    }

    /// allOf 는 겹 수와 상관없이 모든 원소의 properties · required 를 합쳐 견준다.
    #[test]
    fn a_property_removed_two_allof_layers_deep_breaks() {
        let b = branchy_after(|v| remove(v, "/allOf/0/allOf/0/properties", "deep"));
        assert_eq!(b, ["s.json: $.deep — 속성이 없어졌다"]);
        let b = branchy_after(|v| v["allOf"][0]["allOf"][0]["required"] = json!([]));
        assert_eq!(
            b,
            ["s.json: $.deep — 필수에서 선택으로 바뀌었다(required 에서 빠졌다)"]
        );
    }

    /// 정의 이름을 바꾸고 갈래를 더한 채 그 정의의 속성을 지워도 걸린다 — 갈래를 이름 · 수로 짝짓지 않는다.
    #[test]
    fn a_renamed_definition_plus_a_new_branch_cannot_hide_a_removed_property() {
        let b = branchy_after(|v| {
            rename_a(v);
            remove(v, "/definitions/A2/properties", "a2");
            push(
                v,
                "/properties/u/anyOf",
                json!({ "$ref": "#/definitions/E" }),
            );
        });
        assert_eq!(b.len(), 1, "{b:?}");
        assert!(
            has(
                &b,
                "s.json: $.u(갈래 0) — 바탕의 갈래에 깸 없이 맞는 지금 갈래가 없다(가장 가까운 갈래의 첫 깸: \
                 $.u(갈래 0).a2 — 속성이 없어졌다)"
            ),
            "{b:?}"
        );
    }

    /// 꼬리표로 가르는 갈래의 필수 칸을 빼고 새 갈래를 더해도 걸린다.
    #[test]
    fn a_tagged_branch_losing_a_required_field_plus_a_new_branch_breaks() {
        let b = branchy_after(|v| {
            v["properties"]["t"]["oneOf"][0]["required"] = json!(["kind"]);
            push(
                v,
                "/properties/t/oneOf",
                json!({ "type": "object", "required": ["kind", "c"],
                        "properties": { "kind": { "type": "string", "enum": ["z"] }, "c": { "type": "string" } } }),
            );
        });
        assert_eq!(b.len(), 1, "{b:?}");
        assert!(
            has(
                &b,
                "s.json: $.t(갈래 0) — 바탕의 갈래에 깸 없이 맞는 지금 갈래가 없다"
            ),
            "{b:?}"
        );
    }

    /// 꼴이 있던 배열 원소 · 맵 값 · 속성이 `true` · `{}` 가 되면(없어져도) 아무 값으로 넓어진 깸이다. `false` 는 좁힌 것.
    #[test]
    fn items_or_map_values_widened_to_anything_break() {
        let b = branchy_after(|v| v["properties"]["d"]["items"] = json!(true));
        assert_eq!(
            b,
            ["s.json: $.d[] — 아무 값이나 받게 넓어졌다(바탕은 꼴이 있는 스키마 · 지금은 true 또는 {})"]
        );
        let b = branchy_after(|v| remove(v, "/properties/d", "items"));
        assert!(
            has(&b, "s.json: $.d[] — 아무 값이나 받게 넓어졌다"),
            "{b:?}"
        );
        let b = branchy_after(|v| v["properties"]["m"]["additionalProperties"] = json!(true));
        assert!(
            has(&b, "s.json: $.m{} — 아무 값이나 받게 넓어졌다"),
            "{b:?}"
        );
        let b = branchy_after(|v| v["properties"]["m"]["additionalProperties"] = json!({}));
        assert!(
            has(&b, "s.json: $.m{} — 아무 값이나 받게 넓어졌다"),
            "{b:?}"
        );
        let b = branchy_after(|v| v["properties"]["u"] = json!({ "description": "아무거나" }));
        assert_eq!(b.len(), 1, "{b:?}");
        assert!(has(&b, "s.json: $.u — 아무 값이나 받게 넓어졌다"), "{b:?}");
        let b = branchy_after(|v| v["properties"]["m"]["additionalProperties"] = json!(false));
        assert!(b.is_empty(), "{b:?}");
    }

    /// required 가 아닌 칸의 default 가 사라지면 늘 실리던 칸이 없을 수 있게 된 것이다 — 필수가 됐으면 늘 실린다.
    #[test]
    fn a_default_that_disappears_breaks() {
        let b = branchy_after(|v| remove(v, "/properties/d", "default"));
        assert_eq!(
            b,
            ["s.json: $.d — 늘 실리던 칸이 없을 수 있게 됐다(바탕에 있던 default 가 지금 없다)"]
        );
        let b = branchy_after(|v| {
            remove(v, "/properties/d", "default");
            v["required"] = json!(["u", "t", "d"]);
        });
        assert!(b.is_empty(), "{b:?}");
        // 감싸개 속(`allOf` 한 겹 · schemars 가 설명을 달 때의 꼴)의 default 도 본다.
        let b = branchy_after(|v| {
            v["properties"]["d"] =
                json!({ "allOf": [{ "type": "array", "items": { "type": "string" } }] })
        });
        assert!(
            has(&b, "s.json: $.d — 늘 실리던 칸이 없을 수 있게 됐다"),
            "{b:?}"
        );
    }

    /// 갈래를 더하거나(바탕 갈래가 다 맞으면) 정의 이름만 바꾼 것은 깸이 아니다.
    #[test]
    fn a_new_branch_or_a_renamed_definition_alone_does_not_break() {
        let b = branchy_after(|v| {
            push(
                v,
                "/properties/u/anyOf",
                json!({ "$ref": "#/definitions/E" }),
            )
        });
        assert!(b.is_empty(), "갈래 더함: {b:?}");
        let b = branchy_after(|v| {
            push(
                v,
                "/properties/t/oneOf",
                json!({ "type": "object", "required": ["kind"], "properties": { "kind": { "type": "string", "enum": ["z"] } } }),
            )
        });
        assert!(b.is_empty(), "꼬리표 갈래 더함: {b:?}");
        let b = branchy_after(rename_a);
        assert!(b.is_empty(), "정의 이름만 바뀜: {b:?}");
        assert!(schema_breaks("s.json", &branchy(), &branchy()).is_empty());
    }

    /// 갈래가 있는 자리도 바깥(그 자리와 allOf 로 합친 조각)의 속성 · required 를 견준다 — 갈래 안의 속성은 갈래 짝짓기가
    /// 본다.
    #[test]
    fn outer_properties_beside_branches_are_compared() {
        let b = branchy_after(|v| remove(v, "/properties/w/properties", "o"));
        assert_eq!(b, ["s.json: $.w.o — 속성이 없어졌다"]);
        let b = branchy_after(|v| v["properties"]["w"]["required"] = json!([]));
        assert_eq!(
            b,
            ["s.json: $.w.o — 필수에서 선택으로 바뀌었다(required 에서 빠졌다)"]
        );
        let b = branchy_after(|v| {
            let w = v["properties"]["w"].take();
            v["properties"]["w"] = json!({
                "allOf": [{ "type": "object", "required": [], "properties": w["properties"].clone() }],
                "oneOf": w["oneOf"].clone()
            });
        });
        assert_eq!(
            b,
            ["s.json: $.w.o — 필수에서 선택으로 바뀌었다(required 에서 빠졌다)"],
            "allOf 로 합친 조각"
        );
        let b = branchy_after(|v| remove(v, "/properties/w/oneOf/0/properties", "p"));
        assert_eq!(b.len(), 1, "{b:?}");
        assert!(
            has(
                &b,
                "s.json: $.w(갈래 0) — 바탕의 갈래에 깸 없이 맞는 지금 갈래가 없다"
            ),
            "{b:?}"
        );
    }

    /// 두 갈래가 모두 꼬리표를 가졌으면 같은 꼬리표끼리만 짝이 된다 — 꼬리표 x 갈래의 필수 칸을 빼고 그 칸을 가진 꼬리표 z
    /// 갈래를 더해도 걸린다. 꼬리표 갈래를 통째로 빼면 짝이 될 갈래가 없다.
    #[test]
    fn a_new_branch_with_another_tag_cannot_cover_a_tagged_branch() {
        let b = branchy_after(|v| {
            v["properties"]["t"]["oneOf"][0]["required"] = json!(["kind"]);
            push(
                v,
                "/properties/t/oneOf",
                json!({ "type": "object", "required": ["kind", "a"],
                        "properties": { "kind": { "type": "string", "enum": ["z"] }, "a": { "type": "string" } } }),
            );
        });
        assert_eq!(
            b,
            ["s.json: $.t(갈래 0) — 바탕의 갈래에 깸 없이 맞는 지금 갈래가 없다(가장 가까운 갈래의 첫 깸: $.t(갈래 0).a — \
              필수에서 선택으로 바뀌었다(required 에서 빠졌다))"]
        );
        let b = branchy_after(|v| {
            let t = v["properties"]["t"]["oneOf"].as_array_mut().expect("oneOf");
            t.remove(1);
        });
        assert_eq!(
            b,
            ["s.json: $.t(갈래 1) — 바탕의 갈래에 깸 없이 맞는 지금 갈래가 없다(꼬리표 kind = \"y\" 가 같은 지금 갈래가 \
              없다)"]
        );
        // const 도 꼬리표다.
        let mut base = branchy();
        for (i, tag) in ["x", "y"].into_iter().enumerate() {
            base["properties"]["t"]["oneOf"][i]["properties"]["kind"] =
                json!({ "type": "string", "const": tag });
        }
        let mut now = base.clone();
        now["properties"]["t"]["oneOf"][0]["required"] = json!(["kind"]);
        push(
            &mut now,
            "/properties/t/oneOf",
            json!({ "type": "object", "required": ["kind", "a"],
                    "properties": { "kind": { "type": "string", "const": "z" }, "a": { "type": "string" } } }),
        );
        assert!(schema_breaks("s.json", &base, &base).is_empty());
        let b = schema_breaks("s.json", &base, &now);
        assert_eq!(b.len(), 1, "{b:?}");
        assert!(
            has(
                &b,
                "s.json: $.t(갈래 0) — 바탕의 갈래에 깸 없이 맞는 지금 갈래가 없다"
            ),
            "{b:?}"
        );
    }

    /// 필수 칸이 required 에서 빠져도 지금 그 칸에 default 가 있으면 늘 실리므로 깸이 아니다(`#[serde(default)]` 만 더함) —
    /// 참조 칸은 schemars 가 allOf 감싸개에 default 를 단다.
    #[test]
    fn a_required_property_that_gains_a_default_does_not_break() {
        let b = schema_after(|v| {
            v["required"] = json!(["b"]);
            v["properties"]["a"]["default"] = json!("");
        });
        assert!(b.is_empty(), "{b:?}");
        let b = schema_after(|v| {
            v["required"] = json!(["a"]);
            v["properties"]["b"] =
                json!({ "default": { "x": 0 }, "allOf": [{ "$ref": "#/definitions/B" }] });
        });
        assert!(b.is_empty(), "{b:?}");
    }

    /// 갈래가 모두 type 만 있는 단순 형(+ null)이면 type 합집합으로 본다 — `anyOf[string, null]` 과
    /// `type: [string, null]` 은 같고(설명이 붙은 갈래도), 합집합이 넓어지면 깸이다.
    #[test]
    fn simple_type_branches_are_a_type_union() {
        let base = json!({ "type": "object",
                           "properties": { "s": { "anyOf": [{ "type": "string" }, { "type": "null" }] } } });
        let mut now = base.clone();
        now["properties"]["s"] = json!({ "type": ["string", "null"] });
        assert!(
            schema_breaks("s.json", &base, &now).is_empty(),
            "anyOf → type 목록"
        );
        assert!(
            schema_breaks("s.json", &now, &base).is_empty(),
            "type 목록 → anyOf"
        );
        let described =
            json!({ "anyOf": [{ "description": "글", "type": "string" }, { "type": "null" }] });
        let mut other = base.clone();
        other["properties"]["s"] = described;
        assert!(
            schema_breaks("s.json", &other, &now).is_empty(),
            "설명 붙은 갈래"
        );
        now["properties"]["s"] = json!({ "type": ["string", "number", "null"] });
        assert_eq!(
            schema_breaks("s.json", &base, &now),
            ["s.json: $.s — type 이 넓어지거나 달라졌다(null | string → null | number | string)"]
        );
    }

    /// 지금 저장소의 계약 스키마 넷은 자기 자신과 견주면 깸이 없다(걸음이 생성물의 꼴을 다 다룬다).
    #[test]
    fn the_shipped_schemas_have_no_breaks_against_themselves() {
        let root = crate::workspace_root();
        for file in [
            "docs/plugin-guide/machine/artifact.schema.json",
            "docs/remedy-net/scan-report.schema.json",
            "docs/remedy-net/url-report.schema.json",
            "docs/remedy-net/kex-report.schema.json",
        ] {
            let text = read(&root, file).expect(file);
            let (a, b): (Value, Value) = (
                serde_json::from_str(&text).expect(file),
                serde_json::from_str(&text).expect(file),
            );
            assert!(schema_breaks(file, &a, &b).is_empty(), "{file}");
        }
    }

    /// 바탕 쪽은 git 에서 읽는다 — 한글 경로도 커밋된 바이트 그대로다(작업 트리에서 고치지 않은 문서와 같다 · 줄 끝만
    /// 맞춘다). 없는 경로는 `None`.
    #[test]
    fn the_base_side_is_read_from_git() {
        let root = crate::workspace_root();
        let clean = [
            "docs/개발-안내.md",
            "docs/긴급-대응.md",
            "docs/이슈-처리.md",
            "docs/거둔-룰.md",
        ]
        .into_iter()
        .find(|p| {
            let unchanged = std::process::Command::new("git")
                .args(["diff", "--quiet", "HEAD", "--", p])
                .current_dir(&root)
                .status()
                .is_ok_and(|s| s.success());
            unchanged && root.join(p).is_file()
        })
        .expect("작업 트리에서 고치지 않은 한글 경로 문서가 하나는 있다");
        let committed = gitbase::show(&root, "HEAD", clean)
            .expect("git")
            .expect("HEAD 에 있다");
        let disk = std::fs::read(root.join(clean)).expect("작업 트리");
        let lf = |b: &[u8]| String::from_utf8_lossy(b).replace("\r\n", "\n");
        assert!(!committed.is_empty(), "{clean}");
        assert_eq!(lf(&committed), lf(&disk), "{clean}");
        assert_eq!(
            gitbase::show(&root, "HEAD", "docs/없는-문서.md").expect("git"),
            None
        );
        let (at_base, now) = versions(&root, "HEAD").expect("버전");
        assert!(
            major(&at_base).is_some() && major(&now).is_some(),
            "{at_base} · {now}"
        );
    }

    // ── 문서 ↔ 코드

    #[test]
    fn the_synthetic_document_matches_the_code() {
        let p = code_problems(&parsed(&DOC_OK), Some(TESTS_SRC)).expect("대조");
        assert!(p.is_empty(), "{p:?}");
    }

    #[test]
    fn an_exit_code_row_missing_or_misnamed_fails() {
        let c = parsed(&DOC_OK.replace("| 6 | `incomplete_observation` | 관측 불완전 |\n", ""));
        let p = code_problems(&c, Some(TESTS_SRC)).expect("대조");
        assert!(has(&p, "exit-codes: `6` 가 문서에 없다"), "{p:?}");
        let c = parsed(&DOC_OK.replace("`guard_stop`", "`guard_stopped`"));
        let p = code_problems(&c, Some(TESTS_SRC)).expect("대조");
        let want = "exit-codes: `5` 의 이름 칸이 문서 'guard_stopped' · ExitCode::ALL 'guard_stop' 로 다르다";
        assert!(has(&p, want), "{p:?}");
        let c = parsed(&DOC_OK.replace(
            "| 7 | `internal_error` | 내부 오류 |",
            "| 7 | `internal_error` | 내부 오류 |\n| 8 | `other` | 다른 것 |",
        ));
        let p = code_problems(&c, Some(TESTS_SRC)).expect("대조");
        assert!(
            has(&p, "exit-codes: 문서의 `8` 가 ExitCode::ALL 에 없다"),
            "{p:?}"
        );
    }

    /// 종료 코드 변형의 이름은 `ExitCode` 의 스키마에서 센다 — `ALL` 에 넣지 않은 변형은 실패. `enum` 하나 꼴과, 문서
    /// 주석이 붙은 변형을 가르는 `oneOf` 갈래(값 하나 `enum` · `const`) 꼴을 모두 읽는다.
    #[test]
    fn an_exit_code_variant_missing_from_all_fails() {
        let all: BTreeSet<String> = code_exits().into_values().collect();
        assert_eq!(exit_variants(), all, "지금 ExitCode 의 변형과 ALL");
        assert!(exit_variant_problems(&exit_variants(), &all).is_empty());
        let schema = json!({
            "title": "ExitCode",
            "description": "종료 코드",
            "oneOf": [
                { "type": "string", "enum": ["no_threat", "remediated"] },
                { "description": "시한에 걸렸다", "type": "string", "enum": ["timed_out"] },
                { "description": "다른 것", "type": "string", "const": "other" }
            ]
        });
        let mut variants = BTreeSet::new();
        enum_names(&schema, &mut variants);
        let all: BTreeSet<String> = ["no_threat", "remediated"].map(String::from).into();
        let p = exit_variant_problems(&variants, &all);
        assert_eq!(p.len(), 2, "{p:?}");
        for v in ["timed_out", "other"] {
            let want = format!("exit-codes: 종료 코드 변형 `{v}` 가 ExitCode::ALL 에 없다");
            assert!(has(&p, &want), "{p:?}");
        }
        let p = exit_variant_problems(&BTreeSet::new(), &all);
        assert!(has(&p, "변형을 하나도 읽지 못했다"), "{p:?}");
    }

    /// reasons 블록 = `Reason::ALL` 의 (원인, 번호) — 빠진 원인 · 다른 번호 · 코드에 없는 원인은 실패다.
    #[test]
    fn the_reasons_block_must_match_reason_all_both_ways() {
        let c = parsed(&DOC_OK.replace("| `dry_run` | 2 | 원인 |\n", ""));
        let p = code_problems(&c, Some(TESTS_SRC)).expect("대조");
        assert!(
            has(
                &p,
                "reasons: `dry_run` 가 문서에 없다 — Reason::ALL 에 있다"
            ),
            "{p:?}"
        );
        let c = parsed(&DOC_OK.replace("| `dry_run` | 2 |", "| `dry_run` | 4 |"));
        let p = code_problems(&c, Some(TESTS_SRC)).expect("대조");
        let want = "reasons: `dry_run` 의 번호 칸이 문서 '4' · Reason::ALL '2' 로 다르다";
        assert!(has(&p, want), "{p:?}");
        let c = parsed(&DOC_OK.replace(
            "| `crashed` | 7 | 원인 |\n",
            "| `crashed` | 7 | 원인 |\n| `timed_out` | 7 | 원인 |\n",
        ));
        let p = code_problems(&c, Some(TESTS_SRC)).expect("대조");
        assert!(
            has(&p, "reasons: 문서의 `timed_out` 가 Reason::ALL 에 없다"),
            "{p:?}"
        );
    }

    /// reasons 의 번호는 exit-codes 블록 안이고, exit-codes 의 번호마다 원인이 하나 이상 있다.
    #[test]
    fn reason_numbers_stay_inside_the_exit_codes_and_cover_each() {
        let exits = parsed(&DOC_OK).names("exit-codes");
        let reasons = parsed(&DOC_OK).names("reasons");
        assert!(reason_code_problems(&reasons, &exits).is_empty());
        let mut over = reasons.clone();
        over.insert("timed_out".into(), "8".into());
        assert_eq!(
            reason_code_problems(&over, &exits),
            ["reasons: `timed_out` 의 번호 8 이 exit-codes 블록에 없다"]
        );
        let mut bare = reasons.clone();
        bare.retain(|_, n| n != "6");
        assert_eq!(
            reason_code_problems(&bare, &exits),
            ["reasons: 종료 코드 6(`incomplete_observation`)에 걸린 원인이 하나도 없다 — 상태 파일이 그 끝을 적을 \
              원인이 있어야 한다"]
        );
        // 문서 전체로도 — 6 의 원인 줄을 모두 빼면 실패다.
        let text = DOC_OK
            .replace("| `not_all_seen` | 6 | 원인 |\n", "")
            .replace("| `needs_review` | 6 | 원인 |\n", "");
        let p = code_problems(&parsed(&text), Some(TESTS_SRC)).expect("대조");
        assert!(
            has(
                &p,
                "reasons: 종료 코드 6(`incomplete_observation`)에 걸린 원인이 하나도 없다"
            ),
            "{p:?}"
        );
    }

    /// 상태 파일 스키마의 `reason` 열거 = `Reason::ALL` — `$ref` · `allOf` 를 따라 정의의 열거를 읽는다. `ALL` 에 넣지
    /// 않은 변형 · 스키마에 없는 원인은 실패다.
    #[test]
    fn the_status_schema_reason_enum_must_be_reason_all() {
        let all: BTreeSet<String> = code_reasons().into_keys().collect();
        assert_eq!(all.len(), Reason::ALL.len(), "원인 이름이 겹친다");
        assert!(status_schema_problems(&all).is_empty());
        let schema = json!({
            "properties": {
                "reason": { "allOf": [{ "$ref": "#/definitions/Reason" }], "description": "원인" }
            },
            "definitions": {
                "Reason": { "oneOf": [
                    { "description": "끝", "type": "string", "enum": ["done"] },
                    { "description": "시한", "type": "string", "const": "timed_out" }
                ]}
            }
        });
        let values = status_reason_values(&schema);
        let want: BTreeSet<String> = ["done", "timed_out"].map(String::from).into();
        assert_eq!(values, want);
        let all: BTreeSet<String> = ["done", "crashed"].map(String::from).into();
        let p = reason_variant_problems(&values, &all);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(
            has(&p, "reason 값 `timed_out` 가 Reason::ALL 에 없다"),
            "{p:?}"
        );
        assert!(
            has(&p, "Reason::ALL 의 `crashed` 가 docs/plugin-guide/machine/status.schema.json 의 reason 열거에 없다"),
            "{p:?}"
        );
        let p = reason_variant_problems(&status_reason_values(&json!({})), &all);
        assert!(has(&p, "열거를 하나도 읽지 못했다"), "{p:?}");
    }

    #[test]
    fn the_tests_block_and_contract_rs_must_match_both_ways() {
        let c = parsed(&DOC_OK);
        let src = TESTS_SRC.replace(
            "fn unknown_option_is_usage_error",
            "fn unknown_option_exits_four",
        );
        let p = code_problems(&c, Some(&src)).expect("대조");
        assert!(
            has(&p, "tests: `unknown_option_exits_four` 가 문서에 없다"),
            "{p:?}"
        );
        assert!(has(&p, "tests: 문서의 `unknown_option_is_usage_error` 가 crates/remedy-cli/tests/contract.rs 에 없다"), "{p:?}");
        let p = code_problems(&c, None).expect("대조");
        assert!(
            has(&p, "crates/remedy-cli/tests/contract.rs 가 없다"),
            "{p:?}"
        );
    }

    #[test]
    fn test_names_follow_the_test_attribute_only() {
        let names: Vec<String> = scan_tests(TESTS_SRC).fns.into_keys().collect();
        assert_eq!(
            names,
            [
                "unknown_option_is_usage_error",
                "version_line_carries_engine_version"
            ]
        );
        let one_line = "#[test] fn inline_test() {}\n// #[test]\n// fn commented_out() {}\n";
        assert_eq!(
            scan_tests(one_line).fns.into_keys().collect::<Vec<_>>(),
            ["inline_test"]
        );
        let qualified = "#[test]\npub(crate) async fn qualified() {}\n#[test]\nstruct NotAFn;\nfn after_struct() {}\n";
        assert_eq!(
            scan_tests(qualified).fns.into_keys().collect::<Vec<_>>(),
            ["qualified"]
        );
    }

    /// 블록 주석(겹친 것도) · 문자열 · 날 문자열 안의 `#[test]` 는 세지 않는다 — 문자열 속 `/*` 는 주석을 열지 않는다.
    #[test]
    fn tests_inside_comments_or_strings_are_not_counted() {
        const HIDDEN: &str = r##"
/* 끈 시험
#[test]
fn hidden_in_block_comment() {}
/* 겹친 주석 */ #[test] fn still_hidden() {}
*/
const S: &str = "#[test] fn in_a_string() {}";
const R: &str = r#"
#[test]
fn in_a_raw_string() {}
"#;
const G: &str = "plugins/*/plugin.yaml";
const Q: char = '"';
fn lifetime<'a>(x: &'a str) -> &'a str { x }
#[test]
fn after_a_glob_in_a_string() {}
"##;
        assert_eq!(
            scan_tests(HIDDEN).fns.into_keys().collect::<Vec<_>>(),
            ["after_a_glob_in_a_string"]
        );
    }

    /// `ignore` · `should_panic` 이 붙은 계약 시험은 실패다 — `cfg_attr` 속도.
    #[test]
    fn a_disabled_contract_test_fails() {
        let c = parsed(&DOC_OK);
        for attr in [
            "#[ignore]",
            "#[ignore = \"느리다\"]",
            "#[should_panic(expected = \"4\")]",
            "#[cfg_attr(windows, ignore)]",
        ] {
            let src = TESTS_SRC.replace("#[cfg(windows)]", &format!("#[cfg(windows)]\n{attr}"));
            let p = code_problems(&c, Some(&src)).expect("대조");
            let want = "tests: `unknown_option_is_usage_error` 에 ignore 또는 should_panic 이 붙었다 — 계약 시험을 \
                        끄거나 실패를 기대하게 할 수 없다";
            assert!(has(&p, want), "{attr}: {p:?}");
            assert_eq!(p.len(), 1, "{attr}: {p:?}");
        }
    }

    /// 계약 시험을 cfg 로 끌 수 없다 — 안쪽 `#![cfg(…)]` 는 늘 실패, 시험 · 모듈에 붙은 `#[cfg(…)]` 는 조건이 windows ·
    /// unix · target_os = "…" · not(…) 만일 때만 지난다(`cfg_attr` 속 `cfg` 도 실패).
    #[test]
    fn a_contract_test_switched_off_by_cfg_fails() {
        let c = parsed(&DOC_OK);
        let src = format!("#![cfg(any())]\n{TESTS_SRC}");
        let p = code_problems(&c, Some(&src)).expect("대조");
        assert_eq!(
            p,
            [format!(
                "tests: 안쪽 속성 `#![cfg(any())]` 가 있다 — {CFG_OFF}"
            )]
        );
        for attr in [
            "#[cfg(any())]",
            "#[cfg(feature = \"slow\")]",
            "#[cfg(test)]",
            "#[cfg(not(test))]",
            "#[cfg(all(windows))]",
            "#[cfg(any(windows, unix))]",
            "#[cfg_attr(unix, cfg(any()))]",
            // CI 두 대상 밖의 OS — 하나하나는 '운영체제 조건' 이지만 어느 CI 에서도 돌지 않는다.
            "#[cfg(target_os = \"haiku\")]",
            "#[cfg(not(target_os = \"macos\"))]",
        ] {
            let src = TESTS_SRC.replace("#[cfg(windows)]", attr);
            let p = code_problems(&c, Some(&src)).expect("대조");
            let want =
                format!("tests: `unknown_option_is_usage_error` 에 `{attr}` 가 붙었다 — {CFG_OFF}");
            assert_eq!(p, [want], "{attr}");
        }
        for attr in [
            "#[cfg(unix)]",
            "#[cfg(target_os = \"linux\")]",
            "#[cfg(not(windows))]",
            "#[cfg( not ( target_os = \"windows\" ) )]",
            "#[cfg_attr(windows, allow(unused))]",
        ] {
            let src = TESTS_SRC.replace("#[cfg(windows)]", attr);
            let p = code_problems(&c, Some(&src)).expect("대조");
            assert!(p.is_empty(), "{attr}: {p:?}");
        }
        let src = format!("{TESTS_SRC}\n#[cfg(any())]\nmod off {{\n    fn helper() {{}}\n}}\n");
        let p = code_problems(&c, Some(&src)).expect("대조");
        assert_eq!(
            p,
            [format!(
                "tests: 모듈 `off` 에 `#[cfg(any())]` 가 붙었다 — {CFG_OFF}"
            )]
        );
    }

    #[test]
    fn a_contract_test_no_ci_compiles_or_hidden_in_a_macro_fails() {
        let c = parsed(&DOC_OK);
        let off = "어느 CI(windows · linux)에서도 컴파일되지 않는다";
        // 하나하나는 받는 꼴이어도 합치면 어디서도 서지 않는다.
        let both = TESTS_SRC.replace("#[cfg(windows)]", "#[cfg(windows)]\n#[cfg(unix)]");
        let p = code_problems(&c, Some(&both)).expect("대조");
        assert!(
            has(&p, "`unknown_option_is_usage_error` 은") && has(&p, off),
            "{p:?}"
        );
        // 감싼 모듈의 cfg 와 시험의 cfg 가 엇갈린다 — 모듈 안 시험은 모듈 cfg 까지 합쳐 본다.
        let nested = TESTS_SRC.replace(
            "#[test]\n#[cfg(windows)]\nfn unknown_option_is_usage_error() {}",
            "#[cfg(windows)]\nmod on_windows {\n    #[test]\n    #[cfg(not(windows))]\n    \
             fn unknown_option_is_usage_error() {}\n}",
        );
        let p = code_problems(&c, Some(&nested)).expect("대조");
        assert!(
            has(&p, "`unknown_option_is_usage_error` 은") && has(&p, off),
            "{p:?}"
        );
        // 모듈을 닫은 뒤의 시험은 그 모듈의 cfg 를 받지 않는다.
        let closed = TESTS_SRC.replace(
            "#[test]\n#[cfg(windows)]\nfn unknown_option_is_usage_error() {}",
            "#[cfg(windows)]\nmod on_windows {\n    fn helper() {}\n}\n\n#[test]\n#[cfg(unix)]\n\
             fn unknown_option_is_usage_error() {}",
        );
        assert_eq!(
            code_problems(&c, Some(&closed)).expect("대조"),
            Vec::<String>::new()
        );
        // 매크로 몸 안의 #[test] 는 세지 않고 알린다(아무것도 내지 않는 매크로로 시험을 지울 수 있다).
        let hidden = format!("{TESTS_SRC}\nnoop! {{\n    #[test]\n    fn hidden() {{}}\n}}\n");
        let p = code_problems(&c, Some(&hidden)).expect("대조");
        assert!(has(&p, "매크로 `noop!` 안에 #[test] 가 있다"), "{p:?}");
        assert!(
            !has(&p, "`hidden`"),
            "매크로 안의 이름을 시험으로 셌다: {p:?}"
        );
        // 시험 몸의 보통 매크로(assert! · format!)와 `!=` 는 그대로 지난다.
        let plain = TESTS_SRC.replace(
            "fn version_line_carries_engine_version() {}",
            "fn version_line_carries_engine_version() {\n    let a = 1;\n    assert!(a != 2, \"{}\", format!(\"x\"));\n}",
        );
        assert_eq!(
            code_problems(&c, Some(&plain)).expect("대조"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_index_block_must_match_the_serialized_samples() {
        let row = "| `rules[].references` | 문자열 목록 | 근거 |\n";
        let p = code_problems(&parsed(&DOC_OK.replace(row, "")), Some(TESTS_SRC)).expect("대조");
        assert!(
            has(&p, "index: `rules[].references` 가 문서에 없다"),
            "{p:?}"
        );
        let c = parsed(&DOC_OK.replace(
            "| `rules[].remediates` | 참거짓 |",
            "| `rules[].remediates` | 문자열 |",
        ));
        let p = code_problems(&c, Some(TESTS_SRC)).expect("대조");
        assert!(
            has(&p, "index: `rules[].remediates` 의 형 칸이 문서 '문자열'"),
            "{p:?}"
        );
        let c = parsed(&DOC_OK.replace(
            row,
            &format!("{row}| `rules[].product` | 문자열 | 제품 |\n"),
        ));
        let p = code_problems(&c, Some(TESTS_SRC)).expect("대조");
        assert!(
            has(&p, "index: 문서의 `rules[].product` 가 INDEX.json 견본"),
            "{p:?}"
        );
    }

    /// index 의 형은 견본 값의 종류에서 뽑는다 — '문자열 또는 null' 은 견본에 문자열과 null 이 함께 나와야 하고, 정하지
    /// 못한 칸은 문제다.
    #[test]
    fn the_index_types_come_from_the_serialized_samples() {
        let samples = package::index_samples().expect("견본");
        let doc = parsed(&DOC_OK).names("index");
        assert!(index_problems(&doc, &samples).is_empty());
        // 채운 견본 하나뿐이면 null 을 볼 수 없어 '문자열' 로 읽힌다 — 문서의 '문자열 또는 null' 과 어긋난다.
        let p = index_problems(&doc, &samples[..1]);
        assert!(
            has(
                &p,
                "index: `rules[].kind` 의 형 칸이 문서 '문자열 또는 null' · INDEX.json 견본"
            ),
            "{p:?}"
        );
        // 비운 견본 하나뿐이면 빈 목록 · null 만이라 형을 정하지 못한다.
        let p = index_problems(&doc, &samples[1..]);
        assert!(
            has(
                &p,
                "index: INDEX.json 견본의 칸 `rules[].references` 의 형을 정하지 못했다"
            ),
            "{p:?}"
        );
        let odd = json!({ "index_version": 1, "rules_version": [1, 2] });
        let p = index_problems(&doc, &[odd]);
        assert!(
            has(
                &p,
                "칸 `rules_version` 의 형을 정하지 못했다(값 종류 그 밖)"
            ),
            "{p:?}"
        );
    }

    /// 문서의 칸은 두 견본 모두에 있어야 한다 — 비운 견본에서 빠지는 칸(`skip_serializing_if` 를 흉내 냄)은 실패, 비운
    /// 견본이 null 을 내는 칸(`Option` 으로 넓힘을 흉내 냄)은 '문자열 또는 null' 이 되어 문서의 형과 어긋난다.
    #[test]
    fn an_index_field_that_can_vanish_or_turn_null_fails() {
        let doc = parsed(&DOC_OK).names("index");
        let samples = package::index_samples().expect("견본");
        let mut skipped = samples.clone();
        remove(&mut skipped[1], "/rules/0", "references");
        let p = index_problems(&doc, &skipped);
        assert_eq!(
            p,
            ["index: INDEX.json 견본의 칸 `rules[].references` 가 실릴 자리 2곳 가운데 1곳에만 있다 — 칸이 빠질 수 \
              있다(값으로 빼는 skip_serializing_if 같은 것 · 문서의 칸은 늘 실린다)"]
        );
        let mut skipped = samples.clone();
        remove(&mut skipped[0], "", "rules_version");
        let p = index_problems(&doc, &skipped);
        assert!(
            has(
                &p,
                "칸 `rules_version` 가 실릴 자리 2곳 가운데 1곳에만 있다"
            ),
            "{p:?}"
        );
        let mut nullable = samples;
        nullable[1]["rules"][0]["min_core"] = Value::Null;
        let p = index_problems(&doc, &nullable);
        assert_eq!(
            p,
            ["index: `rules[].min_core` 의 형 칸이 문서 '문자열' · INDEX.json 견본(xtask/src/package.rs 의 \
              index_samples) '문자열 또는 null' 로 다르다"]
        );
    }

    #[test]
    fn files_and_schemas_must_name_what_the_code_makes() {
        let c = parsed(&DOC_OK.replace(
            "| `plan.json` | `remedy.plan` |",
            "| `plan.json` | `remedy.plans` |",
        ));
        let p = code_problems(&c, Some(TESTS_SRC)).expect("대조");
        assert!(
            has(
                &p,
                "files: `plan.json` 의 kind `remedy.plans` 는 봉투의 kind 가 아니다"
            ),
            "{p:?}"
        );
        let c = parsed(&DOC_OK.replace("scan-report.schema.json", "scan.schema.json"));
        let p = code_problems(&c, Some(TESTS_SRC)).expect("대조");
        assert!(has(&p, "schemas: `docs/remedy-net/scan.schema.json` 는 cargo xtask schema 의 생성물이 아니다"), "{p:?}");
    }

    // ── 문서의 꼴

    fn broken(text: &str) -> Vec<String> {
        parse_contract(text, true).expect_err("꼴이 깨졌다")
    }

    #[test]
    fn a_missing_block_fails_now_but_is_empty_in_the_base() {
        let text = DOC_OK
            .replace("<!-- contract:files:begin -->", "")
            .replace("<!-- contract:files:end -->", "");
        assert!(has(&broken(&text), "블록 'files' 이 없다"));
        let base = parse_contract(&text, false).expect("바탕은 빈 블록");
        assert!(base.block("files").is_empty());
        let text = DOC_OK.replace("<!-- contract:files:end -->", "");
        assert!(has(
            &broken(&text),
            "블록 'files' 의 begin · end 줄이 차례대로 한 쌍이 아니다"
        ));
    }

    #[test]
    fn a_broken_table_fails_with_its_line() {
        let text = DOC_OK.replace("| `--yes` | 스위치 | `run` |", "| `--yes` | 스위치 |");
        assert!(has(
            &broken(&text),
            "블록 'options' 의 줄 칸이 2개다 — 머리줄은 3개"
        ));
        let text = DOC_OK.replace(
            "| 명령 | 하는 일 | 사람 없이 |\n|---|---|---|",
            "| 명령 | 하는 일 | 사람 없이 |",
        );
        assert!(has(
            &broken(&text),
            "블록 'commands' 의 머리줄 아래에 구분줄"
        ));
        let text = DOC_OK.replace(
            "| `scan` | 찾기만 한다 | 바꾸지 않음 |",
            "| `scan` | 찾기만 한다 | 바꾸지 않음 |\n설명 한 줄",
        );
        assert!(has(
            &broken(&text),
            "블록 'commands' 안에 표 밖의 글이 있다"
        ));
        let text = DOC_OK.replace("| `--yes` | 스위치 |", "| --yes | 스위치 |");
        assert!(has(
            &broken(&text),
            "열쇠 칸 '--yes' 를 읽지 못했다 — 백틱으로 감싼 값"
        ));
        let text = DOC_OK.replace("| `--yes` | 스위치 |", "| `--yes` | 켬 |");
        let want =
            "`--yes` 의 꼴 칸 '켬' 를 읽지 못했다 — 정한 값(값 · 스위치 · 값 여럿) 가운데 하나";
        assert!(has(&broken(&text), want));
        let text = DOC_OK.replace("| `--yes` | 스위치 |", "| `--plugin` | 스위치 |");
        assert!(has(&broken(&text), "열쇠 `--plugin` 가 두 줄이다"));
        let text = DOC_OK.replace("| 0 | `no_threat` |", "| 영 | `no_threat` |");
        assert!(has(&broken(&text), "열쇠 칸 '영' 를 읽지 못했다 — 숫자"));
    }

    /// 새 칸의 꼴 — 사람 없이는 두 낱말(백틱 없이), 명령 집합은 백틱 값, 이벤트는 줄마다 칸 하나와 정한 형.
    #[test]
    fn the_new_cells_have_fixed_forms() {
        let text = DOC_OK.replace(
            "| 찾기만 한다 | 바꾸지 않음 |",
            "| 찾기만 한다 | 묻지 않는다 |",
        );
        let want = "`scan` 의 사람 없이 칸 '묻지 않는다' 를 읽지 못했다 — 정한 값(바꾸지 않음 · --yes 로 바꿈) 가운데 하나";
        assert!(has(&broken(&text), want));
        let text = DOC_OK.replace(
            "| 찾고 치료한다 | --yes 로 바꿈 |",
            "| 찾고 치료한다 | `--yes` 로 바꿈 |",
        );
        assert!(has(&broken(&text), "`run` 의 사람 없이 칸"));
        let text = DOC_OK.replace(
            "| `--plugin` | 값 | `scan` · `run` |",
            "| `--plugin` | 값 | scan, run |",
        );
        assert!(has(
            &broken(&text),
            "`--plugin` 의 받는 명령 칸 'scan, run' 를 읽지 못했다 — 백틱 값을 ' · ' 로 이은 꼴(하나 이상)"
        ));
        let text = DOC_OK.replace(
            "| `action` | `seq` | 수 |",
            "| `action` | `seq` · `op` | 수 |",
        );
        assert!(has(
            &broken(&text),
            "`action` 의 칸 '`seq` · `op`' 를 읽지 못했다"
        ));
        let text = DOC_OK.replace("| `action` | `seq` | 수 |", "| `action` | `seq` | 정수 |");
        assert!(has(
            &broken(&text),
            "`action.seq` 의 형 칸 '정수' 를 읽지 못했다 — 정한 값(수 · 문자열 · 참거짓 · 문자열 또는 null) 가운데 하나"
        ));
        let text = DOC_OK.replace(
            "| `action` | `seq` | 수 |",
            "| `action` | `seq` | 수 |\n| `action` | `seq?` | 수 |",
        );
        assert!(has(&broken(&text), "`action.seq` 가 두 줄이다"));
        let text = DOC_OK.replace(
            "| 종류 | 칸 | 형 |\n|---|---|---|",
            "| 종류 | 칸 |\n|---|---|",
        );
        assert!(has(&broken(&text), "블록 'events' 의"));
    }

    #[test]
    fn cells_split_on_bars_outside_code_only() {
        assert_eq!(
            split_cells("| `a|b` | c \\| d | e |"),
            ["`a|b`", "c \\| d", "e"]
        );
        assert_eq!(split_cells("|---|:--:|"), ["---", ":--:"]);
        assert_eq!(event_field("`a`"), Some(("a".into(), false)));
        assert_eq!(event_field("`b?`"), Some(("b".into(), true)));
        assert_eq!(event_field("`c`?"), Some(("c".into(), true)));
        assert_eq!(event_field("—"), None);
        assert_eq!(event_field("`a` · `b`"), None);
        assert_eq!(
            codes("`run` · `scan` · `run`").as_deref(),
            Some("run · scan")
        );
        assert_eq!(codes(""), None);
    }

    #[test]
    fn env_names_take_whole_names_only() {
        let src = r#"remedy_env(&[("REMEDY_ELEVATION", "yes")]) // REMEDY_LANG · XREMEDY_NOT · REMEDY_ alone · REMEDY_A2_B"#;
        assert_eq!(
            env_names(src).into_iter().collect::<Vec<_>>(),
            ["REMEDY_A2_B", "REMEDY_ELEVATION", "REMEDY_LANG"]
        );
    }

    /// §8 만 본다 — 다른 절에 적은 이름은 세지 않는다.
    const ENV_DOC: &str = "# 계약\n\n## 7. 버전\n\n`REMEDY_LANG` 은 여기 있다.\n\n## 8. 계약 시험\n\n\
                           - `REMEDY_ELEVATION=yes|no` — 권한.\n\n### 더\n\n`REMEDY_PANIC_TEST` 도.\n\n## 9. 끝\n\n`REMEDY_X`\n";

    #[test]
    fn every_env_name_the_contract_tests_use_must_be_in_section_8() {
        assert_eq!(
            section_8(ENV_DOC).map(|s| s.lines().next()),
            Some(Some("## 8. 계약 시험"))
        );
        assert!(!section_8(ENV_DOC).unwrap().contains("## 9."));
        // §8 에 있는 이름만 쓰면 문제가 없다(하위 절 `###` 도 §8 이다).
        assert!(env_problems(ENV_DOC, r#""REMEDY_ELEVATION" "REMEDY_PANIC_TEST""#).is_empty());
        // §7 · §9 에만 있는 이름은 빠진 것이다.
        let p = env_problems(ENV_DOC, r#""REMEDY_LANG" "REMEDY_X" "REMEDY_ELEVATION""#);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(
            p[0].contains("`REMEDY_LANG`") && p[1].contains("`REMEDY_X`"),
            "{p:?}"
        );
        // §8 이 없으면 그것을 알린다.
        assert_eq!(
            env_problems("# 계약\n\n## 7. 버전\n", "REMEDY_LANG").len(),
            1
        );
    }
}
