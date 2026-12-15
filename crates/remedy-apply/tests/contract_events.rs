//! `--events` 흐름(NDJSON)의 꼴이 연동 계약(`docs/연동-계약.md` 의 `contract:events` 블록)과 같은가.
//!
//! 블록은 칸마다 한 줄 — `| 종류 | 칸 | 형 |` 이고 열쇠는 '종류.칸' 이다(칸 끝의 `?` 는 '없을 수 있음'). 첫 줄
//! `` | `*` | `event` | 문자열 | `` 은 모든 줄에 실리는 태그 칸이다. 변형마다 견본 둘을 **직렬화한 값에서** 재어 문서와
//! 양방향으로 댄다 — 열쇠 · `?` · 형까지.
//!
//! - **찬 견본**(`Option` = `Some` · `bool` = 참 · 수 = 1 · 문자열 = `x`)과 **빈 견본**(`None` · 거짓 · 0 · 빈 문자열).
//!   `?` 없는 칸은 둘 다에 있어야 한다 — 값으로 빼는 `skip_serializing_if` 를 붙이면 빈 견본에서 걸린다. `?` 칸은 찬
//!   견본에 있고 빈 견본에서 빠져야 한다(늘 실리는 칸에 `?` 를 붙여 두면 문서가 틀린다).
//! - 형은 JSON 값의 종류로 견준다 — `문자열 또는 null` 은 빈 견본에서 null 이어야 하고(빈 문자열 `""` 는 받지 않는다 —
//!   칸이 `String` 으로 좁혀져 null 을 더는 내지 않는 것을 잡는다), 찬 견본에서는 문자열이어야 한다.
//! - 문서나 블록이 없거나 블록이 비면 실패한다(건너뛰지 않는다).

use remedy_apply::Event;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// 종류를 가르는 태그 칸(`#[serde(tag = "event")]`) — 블록 첫 줄의 `*` 종류다.
const TAG: &str = "event";

/// 모든 줄에 실리는 칸의 종류 표시.
const ANY: &str = "*";

/// 블록의 형 낱말.
const TYPES: &[&str] = &["수", "문자열", "참거짓", "문자열 또는 null"];

/// 변형마다 견본 하나 — `full` 이면 찬 것, 아니면 빈 것. 칸을 더하면 여기 생성자가 컴파일을 멈춘다.
fn samples(full: bool) -> Vec<Event<'static>> {
    let n = usize::from(full);
    let s = if full { "x" } else { "" };
    let some = full.then_some("x");
    vec![
        Event::Started {
            run_id: s,
            actions: n,
        },
        Event::Resumed {
            already: n,
            remaining: n,
            redo_backup: full,
        },
        Event::BackedUp {
            entries: n,
            container: some.map(str::to_string),
        },
        Event::Action {
            seq: u32::from(full),
            op: s,
            target: s,
            outcome: s,
            error: some,
            entry: some,
        },
        Event::Finished {
            done: n,
            failed: n,
            reboot_required: full,
        },
        Event::Stopped { reason: s },
        Event::Note { text: s },
        Event::RestoreStarted {
            run_id: s,
            items: n,
        },
        Event::RestoreEntry {
            id: s,
            dest: s,
            outcome: s,
            error: some,
        },
        Event::RestoreFinished { done: n, failed: n },
    ]
}

/// 변형의 종류 이름 — 태그 칸에 실릴 값이다. 변형을 더하면 여기서 컴파일이 멈춘다 — [`samples`] 에 그 변형을 더하고
/// 문서 블록에 그 칸을 적으라는 자리다.
fn kind(e: &Event) -> &'static str {
    match e {
        Event::Started { .. } => "started",
        Event::Resumed { .. } => "resumed",
        Event::BackedUp { .. } => "backed_up",
        Event::Action { .. } => "action",
        Event::Finished { .. } => "finished",
        Event::Stopped { .. } => "stopped",
        Event::Note { .. } => "note",
        Event::RestoreStarted { .. } => "restore_started",
        Event::RestoreEntry { .. } => "restore_entry",
        Event::RestoreFinished { .. } => "restore_finished",
    }
}

/// [`kind`] 의 갈래 수 — 견본이 모든 변형을 덮는지 센다(손 셈). **변형을 더하면 이 수를 올리고 [`samples`] 에도 그
/// 변형을 더한다** — [`kind`] 의 match 는 컴파일이 멈춰 알려 주지만 [`samples`] 는 알려 주지 않는다. 이 수만 올리고
/// [`samples`] 에 더하지 않으면 시험이 실패하고, 이 수를 올리지 않으면 새 변형이 견본에서 빠진 채 지나간다.
const VARIANTS: usize = 10;

/// 문서의 한 칸 — 없을 수 있는가와 형.
#[derive(Debug)]
struct Field {
    optional: bool,
    ty: String,
}

/// 계약 문서의 `contract:<이름>` 블록 — 표의 몸 줄을 칸으로 나눈다(머리줄 · 구분줄은 뺀다).
fn contract_rows(name: &str) -> Vec<Vec<String>> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/연동-계약.md");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let (begin, end) = (
        format!("<!-- contract:{name}:begin -->"),
        format!("<!-- contract:{name}:end -->"),
    );
    let body = text
        .split_once(begin.as_str())
        .and_then(|(_, rest)| rest.split_once(end.as_str()))
        .map(|(body, _)| body)
        .unwrap_or_else(|| panic!("계약 문서에 {name} 블록이 없다"));
    body.lines()
        .map(str::trim)
        .filter(|l| l.starts_with('|'))
        .skip(2)
        .map(|l| {
            l.trim_matches('|')
                .split(" | ")
                .map(|c| c.trim().to_string())
                .collect()
        })
        .collect()
}

/// 백틱 하나로 감싼 값.
fn ticked(cell: &str) -> Option<&str> {
    cell.strip_prefix('`')?.strip_suffix('`')
}

/// 문서의 events 블록 — (종류, 칸) → 칸. 첫 줄은 `*` 의 태그 칸이어야 하고, 열쇠가 겹치면 실패한다.
fn documented() -> BTreeMap<(String, String), Field> {
    let rows = contract_rows("events");
    assert!(!rows.is_empty(), "events 블록에 몸 줄이 없다");
    let mut doc = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        let [kind, field, ty] = row.as_slice() else {
            panic!("events 줄은 칸 셋(종류 · 칸 · 형)이다: {row:?}");
        };
        let (Some(kind), Some(field)) = (ticked(kind), ticked(field)) else {
            panic!("종류 · 칸은 백틱 값 하나다: {row:?}");
        };
        assert!(
            TYPES.contains(&ty.as_str()),
            "형 '{ty}' 은 {TYPES:?} 가운데 하나가 아니다: {row:?}"
        );
        let (name, optional) = match field.strip_suffix('?') {
            Some(name) => (name, true),
            None => (field, false),
        };
        if i == 0 {
            assert!(
                kind == ANY && name == TAG && !optional && ty == "문자열",
                "첫 줄은 `*` · `{TAG}` · 문자열(모든 줄의 태그 칸)이어야 한다: {row:?}"
            );
        } else {
            assert_ne!(kind, ANY, "`*` 줄은 첫 줄 하나뿐이다: {row:?}");
        }
        let old = doc.insert(
            (kind.to_string(), name.to_string()),
            Field {
                optional,
                ty: ty.clone(),
            },
        );
        assert!(old.is_none(), "열쇠 '{kind}.{name}' 이 두 번 적혔다");
    }
    doc
}

/// 값이 그 형인가. `문자열 또는 null` 은 빈 견본에서 null 이어야 하고(빈 문자열은 받지 않는다 — `String` 으로 좁혀진
/// 칸은 빈 견본에서 `""` 를 낸다), 찬 견본에서 문자열이어야 한다.
fn has_type(ty: &str, v: &Value, full: bool) -> bool {
    match ty {
        "수" => v.is_u64(),
        "문자열" => v.is_string(),
        "참거짓" => v.is_boolean(),
        "문자열 또는 null" if full => v.is_string(),
        "문자열 또는 null" => v.is_null(),
        other => panic!("모르는 형 '{other}'"),
    }
}

/// `문자열 또는 null` 칸 — 찬 견본은 문자열만, 빈 견본은 null 만 받는다(빈 문자열을 받으면 `String` 으로 좁힌 것이
/// 지나간다).
#[test]
fn a_string_or_null_field_must_be_null_when_empty() {
    let ty = "문자열 또는 null";
    assert!(has_type(ty, &Value::from("x"), true));
    assert!(!has_type(ty, &Value::Null, true));
    assert!(has_type(ty, &Value::Null, false));
    assert!(!has_type(ty, &Value::from(""), false));
}

/// 견본 하나를 직렬화해 문서와 견준다. 어긋남을 `bad` 에 모은다.
fn check(e: &Event, full: bool, doc: &BTreeMap<(String, String), Field>, bad: &mut Vec<String>) {
    let which = if full { "찬 견본" } else { "빈 견본" };
    let name = kind(e);
    let Value::Object(m) = serde_json::to_value(e).expect("직렬화") else {
        panic!("이벤트가 객체가 아니다: {e:?}");
    };
    match m.get(TAG) {
        Some(Value::String(k)) if k == name => {}
        other => bad.push(format!(
            "{which} {name}: 태그 칸 {TAG} 이 '{name}' 이 아니다: {other:?}"
        )),
    }
    for (k, v) in m.iter().filter(|(k, _)| *k != TAG) {
        match doc.get(&(name.to_string(), k.clone())) {
            None => bad.push(format!("{which}: '{name}.{k}' 이 문서에 없다")),
            Some(f) if !has_type(&f.ty, v, full) => bad.push(format!(
                "{which}: '{name}.{k}' 의 값 {v} 이 형 '{}' 이 아니다",
                f.ty
            )),
            Some(_) => {}
        }
    }
    for ((_, field), f) in doc.iter().filter(|((k, _), _)| k == name) {
        let present = m.contains_key(field);
        let want = full || !f.optional;
        if present != want {
            bad.push(format!(
                "{which}: '{name}.{field}{}' 이 {} — 문서는 {}",
                if f.optional { "?" } else { "" },
                if present { "실렸다" } else { "빠졌다" },
                if f.optional {
                    "찬 견본에만 실린다고 적었다"
                } else {
                    "늘 실린다고 적었다"
                }
            ));
        }
    }
}

#[test]
fn contract_events_match_document() {
    let doc = documented();
    let mut bad = Vec::new();
    let mut seen = BTreeSet::new();
    for full in [true, false] {
        let list = samples(full);
        let kinds: BTreeSet<&str> = list.iter().map(kind).collect();
        assert_eq!(
            kinds.len(),
            VARIANTS,
            "견본이 모든 변형을 덮지 않는다: {kinds:?}"
        );
        for e in &list {
            check(e, full, &doc, &mut bad);
        }
        seen.extend(kinds);
    }
    let documented_kinds: BTreeSet<&str> = doc
        .keys()
        .map(|(k, _)| k.as_str())
        .filter(|k| *k != ANY)
        .collect();
    if documented_kinds != seen {
        bad.push(format!(
            "문서의 종류 {documented_kinds:?} 와 코드의 종류 {seen:?} 가 다르다"
        ));
    }
    assert!(
        bad.is_empty(),
        "문서의 events 블록과 직렬화한 이벤트가 다르다 — 열쇠 · '?' · 형을 맞춘다:\n  {}",
        bad.join("\n  ")
    );
}
