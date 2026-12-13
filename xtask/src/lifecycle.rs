//! 룰의 생애 — 더하기 · 같은 제품 묶음 · 합치기 · 거두기(2026-12-13 · 목표 S6 · 결정 E5).
//!
//! 룰은 나이로 거두지 않는다. 정한 까닭 여섯(대체됨 · 합쳐짐 · 중복 · 오탐 · 고장 · 관련 없음) 가운데 하나가 있을 때만
//! 사람이 정해 거두고, 거둔 룰은 꾸러미에서 빼고(룰 폴더를 지운다 — `plugins/` 아래 보관 자리는 없다) 공개 문서
//! `docs/거둔-룰.md` 의 묘비 표에 한 줄을 더하고 업데이트 내역 조각으로 알린다. 절차는 `docs/개발-안내.md` 의 *새 룰을 더할
//! 때* · *룰을 거둘 때*, 같은 제품 룰의 더하기 · 합치기는 `docs/plugin-guide/24-check-plugins.md` 의 생애 표다.
//!
//! `cargo xtask lifecycle [--base <ref>]`(`all` 에도 있다 — `products` 바로 뒤라 울타리 이름 꼴의 오류는 `products` 가 먼저
//! 알리고, `exam-apply` 바로 앞이라 지운 룰이 다른 단계의 경로 오류보다 이 단계의 '거둘 때의 절차' 문구로 먼저 걸린다)가 보는
//! 것:
//!
//! | # | 검사 | 어긋나면 |
//! |---|---|---|
//! | 1 | 이름 넷 — 폴더 이름 = `id` · `id` 꼴(`^[a-z0-9]+(-[a-z0-9]+)*$`) · `-linux` · `-windows` 꼬리면 `platforms` 가 그 OS 하나 · 바탕에 없는 새 룰(데이터 룰 빼고)은 `added` | 실패 |
//! | 2 | 제품 이름 목록 `products/names.txt`(첫 줄의 BOM 은 뗀다) — 이름 줄에 앞뒤 빈칸 없음 · 룰의 `product` 는 목록에 바이트까지 같은 줄 · 목록의 줄은 어느 룰이 쓴다 · 소문자로 낮추고 글자 · 숫자만 남긴 꼴이 같은 두 줄 없음 | 실패 |
//! | 3 | 고아 짝 자리 — 하네스 머리의 `# 룰:` 줄의 id 가 `plugins/` 에 있다 · `products/*.yaml` 의 칸마다 그것을 울타리로 쓰는 룰이 있다 | 실패 |
//! | 4 | 묘비 `docs/거둔-룰.md` — 표 줄의 꼴 · 바탕에 있던 룰이 사라지면 묘비(마지막 버전은 지우기 바로 앞의 그 룰 version — 그 `plugin.yaml` 을 지운 커밋의 첫 부모의 것 · 그 커밋을 못 찾으면 바탕의 것) · 묘비 id 는 다시 쓰지 않는다 · 대체됨 · 합쳐짐 · 중복은 대신할 룰이 닿는다(새 줄은 지금 `plugins/` 에 · 바탕의 줄은 지금 있거나 묘비 표의 사슬로 — '—' 로 거둔 룰에서 끝나도 된다) · 바탕의 묘비 줄은 그대로 · 같은 id 두 줄 없음 · 새 묘비마다 바탕 뒤에 새로 더한 조각이 본문(HTML 주석 · 링크 주소 밖)에 그 id 를 적었다 | 실패 |
//! | 5 | 나이 — 표에 서는 룰의 `added`(없으면 그 `plugin.yaml` 이 저장소에 처음 들어온 커밋 날) 뒤 24개월이 기준 날(HEAD 커밋의 날) 이하면 *검토 후보* | 알림만 |
//!
//! 바탕은 `plugin-lock` 과 같은 길이다(`crate::gitbase` — PR 은 받는 가지의 끝, 출시 · main 은 지금 Latest 의 태그,
//! `--base` 로 줄 수 있다). 바탕을 정하지 못하면 `plugin-lock` 처럼 멈춘다. 검사마다 파일 내용 · 목록을 받는 함수로 떼어
//! 시험이 임시 파일 없이 돈다 — `run` 이 저장소에서 읽어 넘긴다.

use crate::{fragments, gitbase, products, threats};
use remedy_sdk::manifest::PluginManifest;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// 묘비 표가 든 공개 문서.
const TOMBSTONES: &str = "docs/거둔-룰.md";
/// 제품 이름 목록.
const NAMES: &str = "products/names.txt";
/// 하네스 머리를 읽는 폴더 — `ci/batch.sh` · `ci/rule-scope.sh` 가 `# 룰:` 줄을 찾는 자리.
const HARNESS_DIRS: [&str; 2] = ["testbed/harness/linux", "testbed/harness/host"];
/// 하네스 머리의 몇 줄까지 보는가(`sed -n '1,10p'`).
const HEAD_LINES: usize = 10;
/// 룰을 적는 머리 줄의 앞.
const RULE_LINE: &str = "# 룰: ";
/// 묘비 표의 머리.
const TABLE_HEAD: [&str; 5] = ["id", "마지막 버전", "거둔 날", "까닭", "대신할 룰"];
/// 거두는 까닭 — 이 밖의 까닭은 없다(나이는 까닭이 아니다).
const REASONS: [&str; 6] = ["대체됨", "합쳐짐", "중복", "오탐", "고장", "관련 없음"];
/// 대신할 룰을 적어야 하는 까닭.
const NEEDS_SUCCESSOR: [&str; 3] = ["대체됨", "합쳐짐", "중복"];
/// 대신할 룰이 없을 때 적는 칸.
const NO_SUCCESSOR: &str = "—";
/// 검토 후보로 찍는 나이(달).
const REVIEW_MONTHS: i64 = 24;
/// 고치는 법이 적힌 자리.
const HOW_ADD: &str = "docs/개발-안내.md '새 룰을 더할 때'";
const HOW_RETIRE: &str = "docs/개발-안내.md '룰을 거둘 때'";

/// 검사가 보는 룰 하나 — 폴더 이름과 매니페스트에서 읽은 것.
#[derive(Debug, Clone)]
pub(crate) struct Rule {
    folder: String,
    id: String,
    /// 데이터 룰(`kind: data`) — 표에 서지 않는다(`threats::listed`).
    data: bool,
    platforms: Vec<String>,
    product: Option<String>,
    added: Option<String>,
    /// `plugin.yaml` 의 글 — 울타리를 읽는다.
    text: String,
}

fn rule_of(folder: &str, text: String) -> Result<Rule, String> {
    let m: PluginManifest =
        serde_yaml_ng::from_str(&text).map_err(|e| format!("plugins/{folder}/plugin.yaml: {e}"))?;
    Ok(Rule {
        folder: folder.to_string(),
        id: m.id.clone(),
        data: !threats::listed(&m),
        platforms: m.platforms.iter().map(|p| p.id().to_string()).collect(),
        product: m.product.clone(),
        added: m.added.clone(),
        text,
    })
}

// ─────────────────────────────────────────────────────────── 1 이름 넷

/// `^[a-z0-9]+(-[a-z0-9]+)*$`.
fn id_form_ok(id: &str) -> bool {
    !id.is_empty()
        && id.split('-').all(|p| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

/// OS 꼬리(`-linux` · `-windows`)가 말하는 platforms 와 다르면 그 까닭.
fn suffix_problem(r: &Rule) -> Option<String> {
    let os = ["linux", "windows"]
        .into_iter()
        .find(|os| r.id.ends_with(&format!("-{os}")))?;
    (r.platforms != [os]).then(|| {
        format!(
            "{}: id 가 -{os} 로 끝나는데 platforms 가 [{}] 다 — 꼬리는 그 OS 하나만 보는 룰의 것이다. platforms: [{os}] 로 \
             고치거나, 두 OS 를 보면 꼬리 없는 새 id 로 더할 것({HOW_ADD})",
            r.id,
            r.platforms.join(", ")
        )
    })
}

/// 이름 넷 — 데이터 룰도 본다(단 `added` 요구는 데이터 룰 빼고). `base` 는 바탕의 `plugins/` 폴더 이름.
fn names(rules: &[Rule], base: &BTreeSet<String>) -> Vec<String> {
    let mut out = Vec::new();
    for r in rules {
        if r.folder != r.id {
            out.push(format!(
                "plugins/{}: 폴더 이름과 id '{}' 가 다르다 — 도구는 plugins/<id>/ 로 찾는다. 폴더 이름을 id 로 맞출 것({HOW_ADD})",
                r.folder, r.id
            ));
        }
        if !id_form_ok(&r.id) {
            out.push(format!(
                "{}: id 는 영문 소문자 · 숫자를 '-' 하나로 이은 꼴이다(^[a-z0-9]+(-[a-z0-9]+)*$ — 대문자 · 밑줄 · 끝 하이픈 \
                 없음). 새 룰이면 id 를 고칠 것({HOW_ADD})",
                r.id
            ));
        }
        out.extend(suffix_problem(r));
        if !r.data && r.added.is_none() && !base.contains(&r.folder) {
            out.push(format!(
                "{}: 바탕에 없는 새 룰인데 added 가 없다 — plugin.yaml 에 added: \"YYYY-MM-DD\"(더한 한국 날짜)를 적을 것 \
                 (나이 알림이 그날로 잰다 · {HOW_ADD})",
                r.id
            ));
        }
    }
    out
}

// ─────────────────────────────────────────────────────────── 2 제품 이름 목록

/// 소문자로 낮추고 글자 · 숫자만 남긴 꼴 — 'Node.js' 와 'NodeJS' 가 같다.
fn fold_name(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// 목록의 이름 줄 — (줄 번호, 앞뒤 빈칸을 뗀 이름, 뗀 빈칸이 있었는가). 첫 줄의 BOM 은 뗀다. `#` 로 시작하는 줄 · 빈 줄은
/// 주석이다.
fn list_lines(list: &str) -> Vec<(usize, &str, bool)> {
    list.strip_prefix('\u{feff}')
        .unwrap_or(list)
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim_end_matches('\r')))
        .filter(|(_, l)| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|(n, l)| (n, l.trim(), l.trim() != l))
        .collect()
}

/// 제품 이름 목록 — 어긋난 것과 목록의 이름 수. 앞뒤 빈칸이 있는 줄은 그 까닭으로 따로 알리고, 나머지 견줌은 뗀 이름으로
/// 한다(같은 줄이 '없다' · '쓰는 룰이 없다' 로 겹쳐 걸리지 않게).
fn product_names(rules: &[Rule], list: &str) -> (Vec<String>, usize) {
    let lines = list_lines(list);
    let mut out = Vec::new();
    for &(n, l, padded) in &lines {
        if padded {
            out.push(format!(
                "{NAMES}:{n}: 이름 '{l}' 의 앞뒤 빈칸 — 줄 앞뒤의 빈칸을 지울 것(룰의 product 와 바이트까지 견준다)"
            ));
        }
    }
    for r in rules {
        if let Some(p) = &r.product {
            if !lines.iter().any(|(_, l, _)| l == p) {
                out.push(format!(
                    "{}: product '{p}' 가 {NAMES} 에 없다 — 같은 제품이면 목록의 이름을 바이트까지 그대로 쓰고, 새 \
                     제품이면 목록에 한 줄을 더할 것({HOW_ADD})",
                    r.id
                ));
            }
        }
    }
    let mut seen: BTreeMap<String, (usize, &str)> = BTreeMap::new();
    for &(n, l, _) in &lines {
        if !rules.iter().any(|r| r.product.as_deref() == Some(l)) {
            out.push(format!(
                "{NAMES}:{n}: '{l}' 를 쓰는 룰이 없다 — 그 줄을 지울 것(그 제품의 마지막 룰을 거두면 함께 · {HOW_RETIRE})"
            ));
        }
        let key = fold_name(l);
        if let Some((m, first)) = seen.get(&key) {
            out.push(format!(
                "{NAMES}:{m} · {n}: '{first}' 와 '{l}' 는 같은 제품으로 읽힌다(소문자 · 글자 · 숫자만 남기면 '{key}') — 한 \
                 이름으로 합치고 그 룰들의 product 를 그 이름으로 맞출 것"
            ));
        } else {
            seen.insert(key, (n, l));
        }
    }
    (out, lines.len())
}

// ─────────────────────────────────────────────────────────── 3 고아 짝 자리

/// 하네스 머리 10줄의 `# 룰: <id>[, <id>…] — …` 줄이 적은 룰 id — `ci/batch.sh` 의 `harness_of` 처럼 쉼표 · 빈칸으로 가르고
/// `—` 에서 끝난다.
fn rule_line_ids(head: &str) -> Vec<String> {
    head.trim_start_matches('\u{feff}')
        .lines()
        .take(HEAD_LINES)
        .filter_map(|l| l.trim_end_matches('\r').strip_prefix(RULE_LINE))
        .flat_map(|rest| {
            rest.split('—')
                .next()
                .unwrap_or("")
                .split([',', ' '])
                .filter(|w| !w.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// 하네스가 `# 룰:` 줄로 가리키는 룰이 `plugins/` 에 없는 자리. `heads` 는 (경로, 머리 글).
fn harness_orphans(heads: &[(String, String)], ids: &BTreeSet<String>) -> Vec<String> {
    let mut out = Vec::new();
    for (path, head) in heads {
        for id in rule_line_ids(head) {
            if !ids.contains(&id) {
                out.push(format!(
                    "{path}: '# 룰:' 줄의 '{id}' 가 plugins/ 에 없다 — 그 룰을 거뒀으면 이 하네스를 지우거나(그 룰만 보면) \
                     그 줄에서 id 를 뺄 것({HOW_RETIRE})"
                ));
            }
        }
    }
    out
}

/// 쓰는 룰이 없는 제품 원본의 칸. `blocks` 는 원본의 (제품, 칸), `used` 는 룰의 울타리가 받는 (제품, 칸).
fn block_orphans(blocks: &[(String, String)], used: &BTreeSet<(String, String)>) -> Vec<String> {
    blocks
        .iter()
        .filter(|k| !used.contains(*k))
        .map(|(p, b)| {
            format!(
                "products/{p}.yaml 의 칸 '{b}' 를 울타리로 쓰는 룰이 없다 — 그 칸을 지울 것(칸이 모두 비면 파일째 · \
                 {HOW_RETIRE})"
            )
        })
        .collect()
}

// ─────────────────────────────────────────────────────────── 4 묘비

/// 표 줄의 칸 — `|` 로 시작하지 않으면 빈 것.
fn cells(line: &str) -> Vec<String> {
    let t = line.trim();
    if !t.starts_with('|') {
        return Vec::new();
    }
    let inner = t.trim_start_matches('|');
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    inner.split('|').map(|c| c.trim().to_string()).collect()
}

/// 칸을 감싼 백틱 한 쌍을 뗀다(`` `id` `` 꼴도 받는다).
fn bare(c: &str) -> &str {
    c.strip_prefix('`')
        .and_then(|x| x.strip_suffix('`'))
        .unwrap_or(c)
}

/// 묘비 표의 줄 — (줄 번호, 칸). 표 머리 · 구분 줄이 없으면 그 까닭.
fn table_rows(text: &str) -> Result<Vec<(usize, Vec<String>)>, String> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| cells(l).iter().map(String::as_str).eq(TABLE_HEAD))
        .ok_or_else(|| {
            format!(
                "{TOMBSTONES}: 묘비 표 머리('| {} |')가 없다 — 표 머리는 지우지 않는다",
                TABLE_HEAD.join(" | ")
            )
        })?;
    let sep = lines.get(start + 1).map(|l| cells(l)).unwrap_or_default();
    if sep.len() != TABLE_HEAD.len()
        || !sep
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':'))
    {
        return Err(format!(
            "{TOMBSTONES}:{}: 표 머리 아래에 구분 줄('|---|---|---|---|---|')이 없다",
            start + 2
        ));
    }
    Ok(lines
        .iter()
        .enumerate()
        .skip(start + 2)
        .take_while(|(_, l)| l.trim_start().starts_with('|'))
        .map(|(i, l)| (i + 1, cells(l)))
        .collect())
}

/// 묘비 줄 하나의 꼴 — 칸 다섯 · id · 버전 · 날 · 까닭 · 대신할 룰.
fn row_problems(n: usize, c: &[String], ids: &BTreeSet<String>) -> Vec<String> {
    let at = format!("{TOMBSTONES}:{n}");
    if c.len() != TABLE_HEAD.len() {
        return vec![format!(
            "{at}: 칸이 {}개다 — 다섯(| id | 마지막 버전 | 거둔 날 | 까닭 | 대신할 룰 |)",
            c.len()
        )];
    }
    let (id, version, day, why, next) = (bare(&c[0]), &c[1], &c[2], &c[3], bare(&c[4]));
    let mut out = Vec::new();
    if !id_form_ok(id) {
        out.push(format!("{at}: id '{id}' 가 룰 id 꼴이 아니다"));
    }
    if crate::pluginlock::semver3(version).is_none() {
        out.push(format!(
            "{at}: 마지막 버전 '{version}' 가 X.Y.Z 꼴이 아니다 — 거둔 그 룰의 plugin.yaml version"
        ));
    }
    if remedy_sdk::utc::day_number(day).is_none() {
        out.push(format!(
            "{at}: 거둔 날 '{day}' 가 YYYY-MM-DD(한국 날짜)가 아니다"
        ));
    }
    if !REASONS.contains(&why.as_str()) {
        out.push(format!(
            "{at}: 까닭 '{why}' 는 정한 여섯 밖이다 — {} 가운데 하나(나이는 까닭이 아니다 · {HOW_RETIRE})",
            REASONS.join(" · ")
        ));
    } else if NEEDS_SUCCESSOR.contains(&why.as_str()) {
        // 닿는가(지금 있는가 · 사슬)는 바탕의 줄인지 알아야 해 [`successor_problems`] 가 본다 — 여기는 꼴만.
        if next == NO_SUCCESSOR || !id_form_ok(next) {
            out.push(format!(
                "{at}: 까닭 '{why}' 에는 대신할 룰이 있어야 하는데 '{next}' 다 — 그 일을 맡는 지금 있는 룰의 id 를 적을 것"
            ));
        }
    } else if next != NO_SUCCESSOR {
        out.push(format!(
            "{at}: 까닭 '{why}' 에는 대신할 룰을 '{NO_SUCCESSOR}' 로 적는다({}만 룰 id 를 적는다)",
            NEEDS_SUCCESSOR.join(" · ")
        ));
    }
    if ids.contains(id) {
        out.push(format!(
            "{at}: 거둔 id '{id}' 가 plugins/ 에 다시 있다 — 거둔 id 는 다시 쓰지 않는다. 새 룰은 새 id 로 더할 것"
        ));
    }
    out
}

/// 글이 그 id 를 낱말로 담았는가 — 앞뒤가 id 의 글자(영문 소문자 · 숫자 · `-`)가 아니다(`log4j-check-linux` 는
/// `log4j-check` 를 담지 않는다).
fn mentions(text: &str, id: &str) -> bool {
    let word = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    text.match_indices(id).any(|(i, _)| {
        !text[..i].chars().next_back().is_some_and(word)
            && !text[i + id.len()..].chars().next().is_some_and(word)
    })
}

/// 조각 글에서 받는 사람이 읽는 본문만 — HTML 주석(`<!-- … -->` · 닫히지 않으면 끝까지)과 링크 주소(`](…)` 의 괄호 안)를
/// 뺀다. 뺀 자리는 빈칸 하나다(양쪽 글이 붙어 없던 낱말이 되지 않게).
fn prose(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let comment = rest.find("<!--");
        let link = rest.find("](");
        let at = match (comment, link) {
            (None, None) => break,
            (Some(c), Some(l)) => c.min(l),
            (Some(x), None) | (None, Some(x)) => x,
        };
        out.push_str(&rest[..at]);
        out.push(' ');
        rest = if comment == Some(at) {
            rest[at + 4..]
                .find("-->")
                .map_or("", |e| &rest[at + 4 + e + 3..])
        } else {
            skip_link_target(&rest[at + 2..])
        };
    }
    out.push_str(rest);
    out
}

/// 링크 주소(`](` 뒤)를 건너뛴 나머지 — 짝 맞는 `)` 뒤(주소 안의 괄호 짝도 센다). 그 줄 안에서 닫히지 않으면 줄 끝에서.
fn skip_link_target(s: &str) -> &str {
    let mut depth = 1usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &s[i + 1..];
                }
            }
            '\n' => return &s[i..],
            _ => {}
        }
    }
    ""
}

/// 바탕에 있다 사라진 룰의 버전 — 묘비가 적을 마지막 버전은 [`last_version`] 이 고른다.
#[derive(Debug, Clone)]
struct Gone {
    /// 바탕의 `version`.
    base: String,
    /// 그 `plugin.yaml` 을 지운 커밋(HEAD 에서 닿는 가장 최근의 것)과 그 첫 부모의 `version`. 못 찾으면(아직 커밋하지 않은
    /// 지우기 · 얕은 받기) `None`.
    deleted: Option<(String, String)>,
}

/// 묘비의 마지막 버전과 그 출처 — 지우기 바로 앞의 그 룰 version(저장소에서의 마지막 버전 — 공개하지 않은 버전일 수
/// 있다). 지운 커밋을 못 찾으면 바탕의 version.
fn last_version(g: &Gone) -> (&str, String) {
    match &g.deleted {
        Some((commit, v)) => (
            v,
            format!("지운 커밋 {} 바로 앞", commit.get(..7).unwrap_or(commit)),
        ),
        None => (&g.base, "지운 커밋을 못 찾아 바탕".to_string()),
    }
}

/// 묘비가 볼 것 — 지금 · 바탕의 문서, 바탕에 있다 사라진 룰(id → 버전), 지금 룰, 바탕 뒤에 새로 더한 조각(경로, 글).
struct Graves<'a> {
    now: &'a str,
    base: Option<&'a str>,
    gone: &'a BTreeMap<String, Gone>,
    ids: &'a BTreeSet<String>,
    frags: &'a [(String, String)],
}

/// 묘비 — 어긋난 것과 지금 묘비 줄 수.
fn tombstones(g: &Graves) -> (Vec<String>, usize) {
    let rows = match table_rows(g.now) {
        Ok(rows) => rows,
        Err(e) => return (vec![e], 0),
    };
    let mut out = Vec::new();
    let mut now: BTreeMap<&str, &[String]> = BTreeMap::new();
    let mut at: BTreeMap<&str, usize> = BTreeMap::new();
    for (n, c) in &rows {
        out.extend(row_problems(*n, c, g.ids));
        let Some(id) = c.first().map(|x| bare(x)) else {
            continue;
        };
        // 같은 id 의 둘째 줄부터는 견주지 않는다 — 앞의 줄이 그 룰의 묘비다.
        if now.contains_key(id) {
            out.push(format!(
                "{TOMBSTONES}:{n}: '{id}' 의 묘비가 둘이다 — 한 룰에 한 줄"
            ));
        } else {
            now.insert(id, c.as_slice());
            at.insert(id, *n);
        }
    }
    let before = base_rows(g.base);
    out.extend(base_changes(&before, &now));
    out.extend(successor_problems(&now, &at, &before, g.ids));
    out.extend(gone_without_grave(g.gone, &now));
    let frags: Vec<String> = g.frags.iter().map(|(_, text)| prose(text)).collect();
    for id in now.keys().filter(|id| !before.contains_key(**id)) {
        if !frags.iter().any(|text| mentions(text, id)) {
            out.push(format!(
                "{id}: 새 묘비 줄을 알리는 업데이트 내역 조각이 바탕 뒤에 없다 — docs/changes/ 에 그 id 를 본문에 적은 조각을 \
                 새로 더할 것(HTML 주석 · 링크 주소 안은 세지 않는다 · section: 그 밖 · 합쳐짐 · 대체됨 · 중복이면 남는 룰의 \
                 조각도 된다 · {HOW_RETIRE})"
            ));
        }
    }
    (out, rows.len())
}

/// 묘비 줄의 대신할 룰 — 칸 다섯이고 까닭이 대신할 룰을 적는 것이며 룰 id 꼴일 때만('—' · 꼴이 틀린 칸은
/// [`row_problems`] 가 알린다).
fn successor(c: &[String]) -> Option<&str> {
    let next = bare(c.get(4)?);
    (c.len() == TABLE_HEAD.len() && NEEDS_SUCCESSOR.contains(&c[3].as_str()) && id_form_ok(next))
        .then_some(next)
}

/// `id` 의 대신할 룰 사슬이 지금 `plugins/` 의 룰에 닿는가 — 닿지 않으면 (id 부터의 사슬, 까닭).
fn chain<'a>(
    id: &'a str,
    now: &BTreeMap<&'a str, &'a [String]>,
    ids: &BTreeSet<String>,
) -> Result<(), (Vec<&'a str>, &'static str)> {
    let mut path = vec![id];
    let mut cur = id;
    loop {
        let Some(next) = now.get(cur).copied().and_then(successor) else {
            // 사슬이 대신할 룰 없는('—') 거둔 룰에서 끝난다 — 그 일을 맡던 룰을 오탐 · 고장 · 관련 없음으로 거둔 것이라
            // 받는다. 막으면 해로운 룰을 빼는 PR 이 묘비 장부에 막힌다.
            return if cur == id {
                Err((path, "끊긴다"))
            } else {
                Ok(())
            };
        };
        let looped = path.contains(&next);
        path.push(next);
        if ids.contains(next) {
            return Ok(());
        }
        if looped {
            return Err((path, "고리다"));
        }
        if !now.contains_key(next) {
            return Err((path, "plugins/ 에도 묘비 표에도 없는 id 에서 끊긴다"));
        }
        cur = next;
    }
}

/// 대신할 룰이 닿지 않는 자리 — 바탕에 없던 새 줄은 대신할 룰이 지금 `plugins/` 에 있어야 하고, 바탕에 있던 줄은 지금 있거나
/// 묘비 표의 다른 id 로 이어져(사슬) `plugins/` 의 룰에 닿거나 대신할 룰 없는('—') 거둔 룰에서 끝나야 한다(바탕의 줄은
/// 고치지 않으므로, 대신할 룰을 뒤에 거두면 그 거두는 줄이 사슬을 잇는다 · 오탐 · 고장으로 거둔 룰에서 끝나는 것을 막으면 해로운
/// 룰을 빼는 PR 이 막힌다).
fn successor_problems(
    now: &BTreeMap<&str, &[String]>,
    at: &BTreeMap<&str, usize>,
    before: &BTreeMap<String, Vec<String>>,
    ids: &BTreeSet<String>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (&id, c) in now {
        let Some(next) = successor(c) else {
            continue;
        };
        let n = at.get(id).copied().unwrap_or(0);
        if !before.contains_key(id) {
            if !ids.contains(next) {
                out.push(format!(
                    "{TOMBSTONES}:{n}: 대신할 룰 '{next}' 가 plugins/ 에 없다 — 새 묘비 줄에는 지금 있는 룰의 id 를 적을 것"
                ));
            }
        } else if let Err((path, why)) = chain(id, now, ids) {
            out.push(format!(
                "{TOMBSTONES}:{n}: 바탕에 있던 '{id}' 의 대신할 룰 사슬({})이 plugins/ 의 룰에 닿지 않고 {why} — 사슬 안의 룰을 \
                 거둘 때는 묘비 줄을 더한다(까닭이 {} 이면 지금 있는 룰을 · 그 밖이면 '—' · 바탕의 줄은 고치지 않는다 · \
                 {HOW_RETIRE})",
                path.join(" → "),
                NEEDS_SUCCESSOR.join(" · ")
            ));
        }
    }
    out
}

/// 바탕의 묘비 줄 — id → 칸. 바탕에 문서 · 표가 없으면 빈 것.
fn base_rows(base: Option<&str>) -> BTreeMap<String, Vec<String>> {
    base.and_then(|t| table_rows(t).ok())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(_, c)| Some((bare(c.first()?).to_string(), c)))
        .collect()
}

/// 바탕의 묘비 줄을 고치거나 지운 자리 — 묘비는 덧붙이기만 한다.
fn base_changes(
    before: &BTreeMap<String, Vec<String>>,
    now: &BTreeMap<&str, &[String]>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (id, c) in before {
        match now.get(id.as_str()) {
            None => out.push(format!(
                "{TOMBSTONES}: 바탕에 있던 '{id}' 의 묘비 줄이 없다 — 묘비는 지우지 않는다(덧붙이기만)"
            )),
            Some(n) if *n != c.as_slice() => out.push(format!(
                "{TOMBSTONES}: 바탕에 있던 '{id}' 의 묘비 줄이 바뀌었다('| {} |' → '| {} |') — 묘비는 고치지 않는다(덧붙이기만)",
                c.join(" | "),
                n.join(" | ")
            )),
            Some(_) => {}
        }
    }
    out
}

/// 바탕에 있던 룰이 묘비 없이 사라졌거나 묘비의 버전이 지우기 바로 앞의 버전([`last_version`])과 다른 자리.
fn gone_without_grave(
    gone: &BTreeMap<String, Gone>,
    now: &BTreeMap<&str, &[String]>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (id, g) in gone {
        let (version, from) = last_version(g);
        match now.get(id.as_str()) {
            None => out.push(format!(
                "{id}: 바탕의 plugins/ 에 있던 룰이 묘비 없이 사라졌다 — 까닭(여섯)이 있어 거두는 것이면 {TOMBSTONES} 의 표에 \
                 '| {id} | {version} | <거둔 날> | <까닭> | <대신할 룰 또는 —> |' 를 더할 것({version} 은 {from}의 version). \
                 이름만 바꾼 것이면 거둔 것이다 — id 는 영구다({HOW_RETIRE})"
            )),
            Some(c) if c.get(1).map(String::as_str) != Some(version) => out.push(format!(
                "{id}: 묘비의 마지막 버전 '{}' 가 지우기 바로 앞의 그 룰 version {version}({from}) 과 다르다 — 저장소에서의 \
                 마지막 버전(공개하지 않은 버전일 수 있다)을 적을 것",
                c.get(1).map(String::as_str).unwrap_or("")
            )),
            Some(_) => {}
        }
    }
    out
}

// ─────────────────────────────────────────────────────────── 5 나이 알림

/// 나이를 재는 날.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Since {
    /// 매니페스트의 `added`.
    Added(String),
    /// `added` 가 없어 그 `plugin.yaml` 이 저장소에 처음 들어온 커밋 날(`%cs`).
    FirstSeen(String),
    /// 얕은 받기라 처음 들어온 날을 믿을 수 없다.
    Shallow,
    /// 그 `plugin.yaml` 을 더한 커밋이 없다(추적하지 않는 새 폴더 등).
    NoHistory,
}

/// `git log --diff-filter=A --format=%cs -- <plugin.yaml>` 의 출력에서 처음 들어온 날 — 가장 이른 커밋 날. 줄이 없으면
/// 이력 없음.
fn first_seen(log: &str) -> Since {
    log.lines()
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .min()
        .map_or(Since::NoHistory, |d| Since::FirstSeen(d.to_string()))
}

/// `since` 뒤 [`REVIEW_MONTHS`] 달이 `today` 이하인가 — 그날도 후보다. 그달에 없는 날(2월 29일 등)은 다음 달 1일로 친다.
/// 날 꼴이 틀리면 `None`. 시계를 쓰지 않는다.
fn review_due(since: &str, today: &str) -> Option<bool> {
    remedy_sdk::utc::day_number(since)?;
    remedy_sdk::utc::day_number(today)?;
    let (y, m): (i64, i64) = (since[..4].parse().ok()?, since[5..7].parse().ok()?);
    let n = y * 12 + (m - 1) + REVIEW_MONTHS;
    let due = format!("{:04}-{:02}{}", n / 12, n % 12 + 1, &since[7..]);
    Some(due.as_str() <= today)
}

/// 나이 알림 — 찍을 줄 · 검토 후보 수 · 날을 모르는 룰 수. 실패시키지 않는다. 날을 모르는 룰은 까닭(얕은 받기 · 이력
/// 없음)마다 한 줄이다.
fn review(ages: &[(String, Since)], today: &str) -> (Vec<String>, usize, usize) {
    let mut lines = Vec::new();
    let (mut shallow, mut untracked) = (Vec::new(), Vec::new());
    for (id, since) in ages {
        let (day, what) = match since {
            Since::Added(d) => (d, "added"),
            Since::FirstSeen(d) => (d, "저장소에 처음 들어온 커밋 날"),
            Since::Shallow => {
                shallow.push(id.as_str());
                continue;
            }
            Since::NoHistory => {
                untracked.push(id.as_str());
                continue;
            }
        };
        if review_due(day, today) == Some(true) {
            lines.push(format!(
                "lifecycle: 검토 후보(더한 지 {REVIEW_MONTHS}개월) — {id} ({what} {day})"
            ));
        }
    }
    let due = lines.len();
    let unknown = [
        (
            &shallow,
            "added 가 없고 얕은 받기라 처음 들어온 날을 믿을 수 없다",
        ),
        (
            &untracked,
            "added 가 없고 그 plugin.yaml 을 더한 커밋이 없다 — 추적하지 않는 새 폴더 등",
        ),
    ];
    for (ids, why) in unknown {
        if !ids.is_empty() {
            lines.push(format!(
                "lifecycle: 날을 모름 {}개 — {} ({why})",
                ids.len(),
                ids.join(" · ")
            ));
        }
    }
    (lines, due, shallow.len() + untracked.len())
}

// ─────────────────────────────────────────────────────────── 저장소에서 읽기

fn read_rules(root: &Path) -> Result<Vec<Rule>, String> {
    let dir = root.join("plugins");
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("plugin.yaml").is_file())
        .collect();
    paths.sort();
    paths
        .iter()
        .map(|p| {
            let folder = p.file_name().unwrap_or_default().to_string_lossy();
            let text = std::fs::read_to_string(p.join("plugin.yaml"))
                .map_err(|e| format!("plugins/{folder}/plugin.yaml: {e}"))?;
            rule_of(&folder, text)
        })
        .collect()
}

/// 바탕의 `plugins/<폴더>/plugin.yaml` 폴더 이름.
fn base_folders(root: &Path, base: &str) -> Result<BTreeSet<String>, String> {
    Ok(gitbase::ls(root, base, "plugins")?
        .into_iter()
        .filter_map(|p| {
            let parts: Vec<&str> = p.split('/').collect();
            (parts.len() == 3 && parts[2] == "plugin.yaml").then(|| parts[1].to_string())
        })
        .collect())
}

/// `rev` 의 `path` 매니페스트의 `version` — 그 자리에 파일이 없으면 `None`.
fn version_at(root: &Path, rev: &str, path: &str) -> Result<Option<String>, String> {
    let Some(bytes) = gitbase::show(root, rev, path)? else {
        return Ok(None);
    };
    let m: PluginManifest = serde_yaml_ng::from_str(&String::from_utf8_lossy(&bytes))
        .map_err(|e| format!("{rev}:{path}: {e}"))?;
    Ok(Some(m.version))
}

/// `path` 를 지운 커밋 — HEAD 에서 닿는 가장 최근의 것(`git log -1 --diff-filter=D`)으로 첫 부모가 받혀 있을 때만. HEAD 의
/// 트리에 아직 그 파일이 있으면(커밋하지 않은 지우기) 앞에 찾은 지운 커밋은 옛 생애의 것이라 `None`. 얕은 받기의 경계 커밋은
/// 첫 부모가 없어 `None`.
fn deleting_commit(root: &Path, path: &str) -> Result<Option<String>, String> {
    if gitbase::ls(root, "HEAD", path)?.iter().any(|n| n == path) {
        return Ok(None);
    }
    let c = gitbase::git_text(
        root,
        &[
            "log",
            "-1",
            "--no-renames",
            "--diff-filter=D",
            "--format=%H",
            "--",
            path,
        ],
    )?;
    Ok((!c.is_empty() && gitbase::exists(root, &format!("{c}^1"))).then_some(c))
}

/// 바탕에 있고 지금 없는 룰 — 폴더 이름 → 바탕의 `version` 과 지우기 바로 앞의 `version`.
fn gone_rules(
    root: &Path,
    base: &str,
    before: &BTreeSet<String>,
    ids: &BTreeSet<String>,
) -> Result<BTreeMap<String, Gone>, String> {
    let mut out = BTreeMap::new();
    for f in before.difference(ids) {
        let path = format!("plugins/{f}/plugin.yaml");
        let Some(base_version) = version_at(root, base, &path)? else {
            continue;
        };
        let deleted = match deleting_commit(root, &path)? {
            Some(c) => version_at(root, &format!("{c}^1"), &path)?.map(|v| (c, v)),
            None => None,
        };
        out.insert(
            f.clone(),
            Gone {
                base: base_version,
                deleted,
            },
        );
    }
    Ok(out)
}

/// 하네스 머리 — `testbed/harness/{linux,host}/` 바로 아래 파일마다 (경로, 글). 머리 10줄만 [`rule_line_ids`] 가 본다.
fn harness_heads(root: &Path) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for dir in HARNESS_DIRS {
        let mut paths: Vec<PathBuf> = std::fs::read_dir(root.join(dir))
            .map_err(|e| format!("{dir}: {e}"))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        paths.sort();
        for p in paths {
            let bytes = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            out.push((
                format!("{dir}/{name}"),
                String::from_utf8_lossy(&bytes).into_owned(),
            ));
        }
    }
    Ok(out)
}

/// 바탕 뒤에 새로 더한 조각(이름이 바탕의 트리에 없는 것 — 이미 있는 조각을 고쳐 적은 것은 세지 않는다) — (경로, 한국어 칸 +
/// 영어 칸). 꼴이 틀린 조각은 `fragments` 가 막으므로 여기서는 읽은 것만 쓴다.
fn new_fragments(root: &Path, base: &str) -> Result<Vec<(String, String)>, String> {
    let all = fragments::working_fragments(root, &mut Vec::new())?;
    Ok(fragments::after_base(root, base, &all)?
        .into_iter()
        .map(|f| {
            let text = format!("{}\n{}", f.body, f.body_en.as_deref().unwrap_or(""));
            (f.path.clone(), text)
        })
        .collect())
}

/// 표에 서는 룰마다 나이를 재는 날. 기준 날은 HEAD 커밋의 날(`%cs`)이라 처음 들어온 날도 커밋 날로 잰다. 얕은 받기면
/// `added` 없는 룰은 날을 모른다.
fn ages(root: &Path, rules: &[Rule], shallow: bool) -> Result<Vec<(String, Since)>, String> {
    let mut out = Vec::new();
    for r in rules.iter().filter(|r| !r.data) {
        let since = match (&r.added, shallow) {
            (Some(a), _) => Since::Added(a.clone()),
            (None, true) => Since::Shallow,
            (None, false) => {
                let path = format!("plugins/{}/plugin.yaml", r.folder);
                first_seen(&gitbase::git_text(
                    root,
                    &["log", "--diff-filter=A", "--format=%cs", "--", &path],
                )?)
            }
        };
        out.push((r.id.clone(), since));
    }
    Ok(out)
}

fn read_file(root: &Path, rel: &str) -> Result<String, String> {
    std::fs::read_to_string(root.join(rel)).map_err(|e| format!("{rel}: {e}"))
}

/// 실패시키는 검사 넷(1 ~ 4)을 저장소에서 읽어 돈다 — 어긋난 것 · 제품 이름 수 · 묘비 줄 수.
fn checks(root: &Path, base: &str, rules: &[Rule]) -> Result<(Vec<String>, usize, usize), String> {
    let ids: BTreeSet<String> = rules.iter().map(|r| r.folder.clone()).collect();
    let before = base_folders(root, base)?;
    let mut errors = names(rules, &before);
    let (errs, products) = product_names(rules, &read_file(root, NAMES)?);
    errors.extend(errs);
    errors.extend(harness_orphans(&harness_heads(root)?, &ids));
    let blocks: Vec<(String, String)> = products::load_sources(root)?.0.into_keys().collect();
    let used: BTreeSet<(String, String)> = rules
        .iter()
        .flat_map(|r| products::fences(&r.text))
        .collect();
    errors.extend(block_orphans(&blocks, &used));
    let now = read_file(root, TOMBSTONES)?;
    let base_text =
        gitbase::show(root, base, TOMBSTONES)?.map(|b| String::from_utf8_lossy(&b).into_owned());
    let (errs, graves) = tombstones(&Graves {
        now: &now,
        base: base_text.as_deref(),
        gone: &gone_rules(root, base, &before, &ids)?,
        ids: &ids,
        frags: &new_fragments(root, base)?,
    });
    errors.extend(errs);
    Ok((errors, products, graves))
}

pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    if !(args.is_empty() || (args.len() == 2 && args[0] == "--base")) {
        return Err("사용법: cargo xtask lifecycle [--base <ref>]".into());
    }
    let base = gitbase::resolve(root, args)?;
    let rules = read_rules(root)?;
    let (errors, products, graves) = checks(root, &base, &rules)?;

    let today = gitbase::git_text(root, &["log", "-1", "--format=%cs"])?;
    let shallow = gitbase::git_text(root, &["rev-parse", "--is-shallow-repository"])? == "true";
    let (lines, due, unknown) = review(&ages(root, &rules, shallow)?, &today);
    for l in &lines {
        println!("{l}");
    }
    if !errors.is_empty() {
        return Err(format!(
            "룰 생애 {}건 문제(바탕 {base}):\n  {}",
            errors.len(),
            errors.join("\n  ")
        ));
    }
    let unknown = if unknown > 0 {
        format!(" · 날을 모름 {unknown}개(까닭은 위 줄)")
    } else {
        String::new()
    };
    println!(
        "lifecycle OK — 룰 {}개 · 이름 넷 · 제품 {products}가지 · 고아 0 · 거둔 룰 {graves}개 · 검토 후보 {due}개(added 뒤 \
         {REVIEW_MONTHS}개월 · 기준 날 {today}){unknown}",
        rules.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(folder: &str, platforms: &[&str]) -> Rule {
        Rule {
            folder: folder.into(),
            id: folder.into(),
            data: false,
            platforms: platforms.iter().map(|p| p.to_string()).collect(),
            product: None,
            added: Some("2026-12-01".into()),
            text: String::new(),
        }
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn has(errors: &[String], want: &str) -> bool {
        errors.iter().any(|e| e.contains(want))
    }

    // ── 1 이름 넷

    #[test]
    fn a_folder_that_is_not_the_id_is_refused() {
        let mut r = rule("a-check", &["linux"]);
        r.id = "b-check".into();
        let e = names(&[r], &set(&["a-check"]));
        assert!(
            has(&e, "plugins/a-check: 폴더 이름과 id 'b-check'"),
            "{e:?}"
        );
    }

    #[test]
    fn an_id_out_of_form_is_refused() {
        for bad in ["A-check", "a_check", "a-check-", "-a", "a--b", ""] {
            assert!(!id_form_ok(bad), "{bad}");
            let mut r = rule(bad, &["linux"]);
            r.folder = bad.into();
            assert!(
                has(&names(&[r], &set(&[bad])), "id 는 영문 소문자"),
                "{bad}"
            );
        }
        for good in ["a", "log4j-check", "php-2026-11-check-linux"] {
            assert!(id_form_ok(good), "{good}");
        }
    }

    #[test]
    fn an_os_suffix_must_match_the_one_platform() {
        let cases = [
            ("a-check-linux", vec!["windows"]),
            ("a-check-linux", vec!["linux", "windows"]),
            ("a-check-windows", vec!["linux"]),
            ("a-check-windows", vec!["windows", "linux"]),
        ];
        for (id, p) in cases {
            let e = names(&[rule(id, &p)], &set(&[id]));
            assert!(has(&e, "로 끝나는데 platforms 가"), "{id} {p:?} → {e:?}");
        }
        assert!(names(
            &[rule("a-check-linux", &["linux"])],
            &set(&["a-check-linux"])
        )
        .is_empty());
        assert!(names(
            &[rule("a-check", &["linux", "windows"])],
            &set(&["a-check"])
        )
        .is_empty());
    }

    #[test]
    fn a_new_rule_needs_added_but_a_data_rule_does_not() {
        let mut r = rule("new-check", &["linux"]);
        r.added = None;
        assert!(has(&names(&[r.clone()], &set(&[])), "added 가 없다"));
        // 바탕에 있던 룰은 added 없이도 지난다(그 날은 git 이 안다).
        assert!(names(&[r.clone()], &set(&["new-check"])).is_empty());
        r.data = true;
        assert!(
            names(&[r], &set(&[])).is_empty(),
            "데이터 룰은 added 를 요구하지 않는다"
        );
    }

    // ── 2 제품 이름 목록

    const LIST: &str = "# 제품 이름 — 머리 주석\n\nPHP\nNode.js\n";

    fn with_product(id: &str, p: &str) -> Rule {
        let mut r = rule(id, &["linux"]);
        r.product = Some(p.into());
        r
    }

    #[test]
    fn a_product_must_be_on_the_list_byte_for_byte() {
        let rules = [with_product("a", "PHP"), with_product("b", "Node.js")];
        let (e, n) = product_names(&rules, LIST);
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(n, 2);
        let rules = [with_product("a", "php"), with_product("b", "Node.js")];
        let (e, _) = product_names(&rules, LIST);
        assert!(
            has(&e, "a: product 'php' 가 products/names.txt 에 없다"),
            "{e:?}"
        );
    }

    /// 첫 줄의 BOM 은 떼고(BOM 뒤의 주석 · 이름이 그대로 읽힌다), 이름 줄의 앞뒤 빈칸은 그 줄 번호와 함께 따로 알린다 —
    /// '없다' · '쓰는 룰이 없다' 로 겹쳐 걸리지 않는다.
    #[test]
    fn a_bom_is_dropped_and_padded_names_are_named() {
        let rules = [with_product("a", "PHP"), with_product("b", "Node.js")];
        let (e, n) = product_names(&rules, "\u{feff}# 머리\r\nPHP\r\nNode.js\r\n");
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(n, 2);
        let (e, _) = product_names(&rules, "\u{feff}PHP\nNode.js\n");
        assert!(e.is_empty(), "BOM 이 첫 이름에 붙지 않는다: {e:?}");
        let (e, n) = product_names(&rules, "# 머리\n PHP\nNode.js\t\n");
        assert_eq!(n, 2);
        assert_eq!(
            e,
            [
                "products/names.txt:2: 이름 'PHP' 의 앞뒤 빈칸 — 줄 앞뒤의 빈칸을 지울 것(룰의 product 와 바이트까지 견준다)",
                "products/names.txt:3: 이름 'Node.js' 의 앞뒤 빈칸 — 줄 앞뒤의 빈칸을 지울 것(룰의 product 와 바이트까지 견준다)",
            ]
        );
    }

    #[test]
    fn an_unused_list_line_is_refused() {
        let (e, _) = product_names(&[with_product("a", "PHP")], LIST);
        assert!(
            has(&e, "products/names.txt:4: 'Node.js' 를 쓰는 룰이 없다"),
            "{e:?}"
        );
    }

    #[test]
    fn two_lines_that_fold_to_one_name_are_refused() {
        let list = "Node.js\nNodeJS\nOpenSSH\nOpenSSL · OpenSSH\n";
        let rules = [
            with_product("a", "Node.js"),
            with_product("b", "NodeJS"),
            with_product("c", "OpenSSH"),
            with_product("d", "OpenSSL · OpenSSH"),
        ];
        let (e, _) = product_names(&rules, list);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(has(&e, "'Node.js' 와 'NodeJS' 는 같은 제품"), "{e:?}");
    }

    // ── 3 고아 짝 자리

    #[test]
    fn a_harness_naming_a_missing_rule_is_refused() {
        let heads = vec![
            (
                "testbed/harness/linux/ab-verify.sh".to_string(),
                "#!/bin/bash\n# 룰: a-check, gone-clean — 설명 b-check\n".to_string(),
            ),
            (
                "testbed/harness/host/Invoke-A.ps1".to_string(),
                "\u{feff}#Requires -Version 5.1\r\n# 룰: a-check — 설명\r\n".to_string(),
            ),
        ];
        let e = harness_orphans(&heads, &set(&["a-check"]));
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(has(&e, "ab-verify.sh: '# 룰:' 줄의 'gone-clean'"), "{e:?}");
        // 머리 10줄 밖의 줄은 머리가 아니다.
        let late = format!("{}# 룰: gone-clean — 설명\n", "#\n".repeat(10));
        assert!(harness_orphans(&[("x.sh".into(), late)], &set(&[])).is_empty());
    }

    #[test]
    fn a_product_block_no_rule_takes_is_refused() {
        let blocks = vec![
            ("php-linux".to_string(), "detect".to_string()),
            ("php-linux".to_string(), "roots".to_string()),
        ];
        let used =
            products::fences("x:\n  # >>> 제품 php-linux detect\n  # <<< 제품 php-linux detect\n")
                .into_iter()
                .collect();
        let e = block_orphans(&blocks, &used);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(has(&e, "products/php-linux.yaml 의 칸 'roots'"), "{e:?}");
    }

    // ── 4 묘비

    const HEAD: &str = "# 거둔 룰\n\n<!-- 주석 -->\n\n| id | 마지막 버전 | 거둔 날 | 까닭 | 대신할 룰 |\n|---|---|---|---|---|\n";

    fn doc(rows: &[&str]) -> String {
        format!(
            "{HEAD}{}",
            rows.iter().map(|r| format!("{r}\n")).collect::<String>()
        )
    }

    /// `gone` 은 (id, 바탕의 version, 지운 커밋 바로 앞의 version — 그 커밋을 못 찾았으면 `None`).
    fn graves(
        now: &str,
        base: Option<&str>,
        gone: &[(&str, &str, Option<&str>)],
        ids: &[&str],
        frags: &[&str],
    ) -> (Vec<String>, usize) {
        let gone: BTreeMap<String, Gone> = gone
            .iter()
            .map(|(id, b, d)| {
                let deleted = d.map(|v| ("0123456789abcdef".to_string(), v.to_string()));
                (
                    id.to_string(),
                    Gone {
                        base: b.to_string(),
                        deleted,
                    },
                )
            })
            .collect();
        let frags: Vec<(String, String)> = frags
            .iter()
            .enumerate()
            .map(|(i, t)| (format!("docs/changes/f{i}.md"), t.to_string()))
            .collect();
        tombstones(&Graves {
            now,
            base,
            gone: &gone,
            ids: &set(ids),
            frags: &frags,
        })
    }

    const OLD: &str = "| old-check | 0.3.1 | 2027-01-05 | 합쳐짐 | `new-check` |";

    #[test]
    fn a_proper_retirement_passes() {
        let (e, n) = graves(
            &doc(&[OLD]),
            Some(&doc(&[])),
            &[("old-check", "0.3.1", Some("0.3.1"))],
            &["new-check"],
            &["* **`old-check` 를 `new-check` 에 합쳤습니다**"],
        );
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(n, 1);
        // 표 머리뿐인 지금 저장소의 꼴.
        assert_eq!(graves(&doc(&[]), None, &[], &["a"], &[]), (vec![], 0));
    }

    #[test]
    fn a_rule_gone_without_a_grave_is_refused() {
        let (e, _) = graves(
            &doc(&[]),
            Some(&doc(&[])),
            &[("old-check", "0.3.1", Some("0.3.2"))],
            &[],
            &[],
        );
        assert!(
            has(
                &e,
                "old-check: 바탕의 plugins/ 에 있던 룰이 묘비 없이 사라졌다"
            ),
            "{e:?}"
        );
        // 더할 줄의 버전은 지우기 바로 앞의 것이다.
        assert!(has(&e, "'| old-check | 0.3.2 | <거둔 날>"), "{e:?}");
    }

    /// 묘비의 마지막 버전 = 지운 커밋 바로 앞의 version(바탕 뒤에 버전을 올리고 거둔 룰은 바탕과 다르다 — 출시 때 바탕이
    /// 지금 Latest 의 태그여도 PR 때와 같은 답) · 지운 커밋을 못 찾으면 바탕의 version.
    #[test]
    fn the_last_version_is_the_one_just_before_the_delete() {
        let row = |v: &str| format!("| openssh-musl-check | {v} | 2026-12-13 | 오탐 | — |");
        let frag = ["* **`openssh-musl-check` 를 거뒀습니다**"];
        // (a) 바탕 0.1.2 · 지운 커밋 앞 0.1.3 · 묘비 0.1.3 → 지난다.
        let gone = [("openssh-musl-check", "0.1.2", Some("0.1.3"))];
        let (e, _) = graves(&doc(&[&row("0.1.3")]), None, &gone, &[], &frag);
        assert!(e.is_empty(), "{e:?}");
        // (b) 묘비 0.1.2(바탕의 것) → 실패.
        let (e, _) = graves(&doc(&[&row("0.1.2")]), None, &gone, &[], &frag);
        assert!(
            has(
                &e,
                "openssh-musl-check: 묘비의 마지막 버전 '0.1.2' 가 지우기 바로 앞의 그 룰 version 0.1.3(지운 커밋 0123456 바로 앞) 과 다르다"
            ),
            "{e:?}"
        );
        // (c) 지운 커밋을 못 찾으면(커밋하지 않은 지우기 · 얕은 받기) 바탕의 version.
        let gone = [("openssh-musl-check", "0.1.2", None)];
        let (e, _) = graves(&doc(&[&row("0.1.2")]), None, &gone, &[], &frag);
        assert!(e.is_empty(), "{e:?}");
        let (e, _) = graves(&doc(&[&row("0.1.3")]), None, &gone, &[], &frag);
        assert!(
            has(
                &e,
                "묘비의 마지막 버전 '0.1.3' 가 지우기 바로 앞의 그 룰 version 0.1.2(지운 커밋을 못 찾아 바탕) 과 다르다"
            ),
            "{e:?}"
        );
    }

    #[test]
    fn a_grave_id_back_in_plugins_is_refused() {
        let (e, _) = graves(
            &doc(&[OLD]),
            None,
            &[],
            &["old-check", "new-check"],
            &["old-check"],
        );
        assert!(
            has(&e, "거둔 id 'old-check' 가 plugins/ 에 다시 있다"),
            "{e:?}"
        );
    }

    #[test]
    fn a_missing_successor_is_refused() {
        let (e, _) = graves(&doc(&[OLD]), None, &[], &[], &["old-check"]);
        assert!(has(&e, "'new-check' 가 plugins/ 에 없다"), "{e:?}");
        let dash = "| old-check | 0.3.1 | 2027-01-05 | 대체됨 | — |";
        let (e, _) = graves(&doc(&[dash]), None, &[], &[], &["old-check"]);
        assert!(
            has(&e, "까닭 '대체됨' 에는 대신할 룰이 있어야 하는데 '—'"),
            "{e:?}"
        );
        let named = "| old-check | 0.3.1 | 2027-01-05 | 오탐 | new-check |";
        let (e, _) = graves(&doc(&[named]), None, &[], &["new-check"], &["old-check"]);
        assert!(
            has(&e, "까닭 '오탐' 에는 대신할 룰을 '—' 로 적는다"),
            "{e:?}"
        );
        // 중복도 대신할 룰을 적는다.
        let dup = "| old-check | 0.3.1 | 2027-01-05 | 중복 | — |";
        let (e, _) = graves(&doc(&[dup]), None, &[], &["new-check"], &["old-check"]);
        assert!(
            has(&e, "까닭 '중복' 에는 대신할 룰이 있어야 하는데 '—'"),
            "{e:?}"
        );
        let dup = "| old-check | 0.3.1 | 2027-01-05 | 중복 | new-check |";
        let (e, _) = graves(&doc(&[dup]), None, &[], &["new-check"], &["old-check"]);
        assert!(e.is_empty(), "{e:?}");
    }

    /// 바탕의 줄은 고치지 않으므로, 대신할 룰을 뒤에 거두면 그 거두는 줄이 사슬을 잇는다 — 사슬이 지금 있는 룰에 닿으면
    /// 지나고, 끊기거나 고리면 실패다. 새 줄은 사슬을 받지 않는다(지금 있는 룰을 적는다).
    #[test]
    fn a_base_grave_may_reach_a_rule_through_a_chain() {
        let a = "| a-check | 0.1.0 | 2027-01-05 | 합쳐짐 | b-check |";
        let base = doc(&[a]);
        // A 합쳐짐 → B(바탕에 있다) · B 를 대체됨 → C 로 거둔다 → 지난다.
        let b = "| b-check | 0.2.0 | 2027-03-01 | 대체됨 | c-check |";
        let gone = [("b-check", "0.2.0", Some("0.2.0"))];
        let (e, n) = graves(
            &doc(&[a, b]),
            Some(&base),
            &gone,
            &["c-check"],
            &["b-check"],
        );
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(n, 2);
        // B 를 오탐(—)으로 거두면 A 의 사슬은 거둔 룰 B 에서 끝난다 — 받는다(해로운 룰을 빼는 PR 을 막지 않는다).
        let b_dash = "| b-check | 0.2.0 | 2027-03-01 | 오탐 | — |";
        let (e, _) = graves(
            &doc(&[a, b_dash]),
            Some(&base),
            &gone,
            &["c-check"],
            &["b-check"],
        );
        assert!(e.is_empty(), "{e:?}");
        // 바탕 줄의 대신할 룰이 plugins/ 에도 묘비 표에도 없으면 끊긴다.
        let (e, _) = graves(&base, Some(&base), &[], &["c-check"], &[]);
        assert!(
            has(
                &e,
                "바탕에 있던 'a-check' 의 대신할 룰 사슬(a-check → b-check)이 plugins/ 의 룰에 닿지 않고 plugins/ 에도 묘비 표에도 없는 id 에서 끊긴다"
            ),
            "{e:?}"
        );
        // 새 줄이 거둔 룰을 가리키면 사슬로 받지 않는다.
        let d = "| d-check | 0.1.0 | 2027-03-01 | 합쳐짐 | a-check |";
        let (e, _) = graves(&doc(&[a, d]), Some(&base), &[], &["b-check"], &["d-check"]);
        assert!(has(&e, "대신할 룰 'a-check' 가 plugins/ 에 없다"), "{e:?}");
        // 바탕의 두 줄이 서로를 가리키는 고리.
        let x = "| x-check | 0.1.0 | 2027-01-05 | 대체됨 | y-check |";
        let y = "| y-check | 0.1.0 | 2027-01-06 | 중복 | x-check |";
        let both = doc(&[x, y]);
        let (e, _) = graves(&both, Some(&both), &[], &["c-check"], &[]);
        assert!(
            has(
                &e,
                "'x-check' 의 대신할 룰 사슬(x-check → y-check → x-check)이 plugins/ 의 룰에 닿지 않고 고리다"
            ),
            "{e:?}"
        );
    }

    #[test]
    fn a_reason_out_of_the_six_and_bad_cells_are_refused() {
        let rows = [
            (
                "| old-check | 0.3.1 | 2027-01-05 | 오래됨 | — |",
                "정한 여섯 밖",
            ),
            (
                "| old-check | 0.3 | 2027-01-05 | 오탐 | — |",
                "X.Y.Z 꼴이 아니다",
            ),
            (
                "| old-check | 0.3.1 | 2027-02-30 | 오탐 | — |",
                "YYYY-MM-DD",
            ),
            (
                "| Old_check | 0.3.1 | 2027-01-05 | 오탐 | — |",
                "룰 id 꼴이 아니다",
            ),
            ("| old-check | 0.3.1 | 2027-01-05 | 오탐 |", "칸이 4개다"),
        ];
        for (row, want) in rows {
            let (e, _) = graves(&doc(&[row]), None, &[], &[], &["old-check Old_check"]);
            assert!(has(&e, want), "{row} → {e:?}");
        }
        let (e, _) = graves("# 거둔 룰\n", None, &[], &[], &[]);
        assert!(has(&e, "묘비 표 머리"), "{e:?}");
    }

    #[test]
    fn a_base_grave_changed_or_removed_is_refused() {
        let base = doc(&[OLD]);
        let edited = "| old-check | 0.3.1 | 2027-01-06 | 합쳐짐 | new-check |";
        let (e, _) = graves(&doc(&[edited]), Some(&base), &[], &["new-check"], &[]);
        assert!(has(&e, "'old-check' 의 묘비 줄이 바뀌었다"), "{e:?}");
        let (e, _) = graves(&doc(&[]), Some(&base), &[], &["new-check"], &[]);
        assert!(has(&e, "'old-check' 의 묘비 줄이 없다"), "{e:?}");
        // 그대로 두고 덧붙이면 지난다(새 줄은 조각이 알린다).
        let more = "| dup-check | 1.0.0 | 2027-02-01 | 중복 | new-check |";
        let (e, n) = graves(
            &doc(&[OLD, more]),
            Some(&base),
            &[],
            &["new-check"],
            &["dup-check"],
        );
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(n, 2);
    }

    #[test]
    fn two_graves_for_one_id_are_refused() {
        let again = "| old-check | 0.3.1 | 2027-01-07 | 오탐 | — |";
        let (e, _) = graves(
            &doc(&[OLD, again]),
            None,
            &[],
            &["new-check"],
            &["old-check"],
        );
        assert!(has(&e, "'old-check' 의 묘비가 둘이다"), "{e:?}");
    }

    #[test]
    fn a_new_grave_needs_a_fragment_naming_it() {
        let (e, _) = graves(&doc(&[OLD]), None, &[], &["new-check"], &[]);
        assert!(
            has(
                &e,
                "old-check: 새 묘비 줄을 알리는 업데이트 내역 조각이 바탕 뒤에 없다"
            ),
            "{e:?}"
        );
        // 긴 id 의 앞머리는 그 id 를 담은 것이 아니다.
        let (e, _) = graves(
            &doc(&[OLD]),
            None,
            &[],
            &["new-check"],
            &["old-check-linux 를 고쳤습니다"],
        );
        assert!(has(&e, "조각이 바탕 뒤에 없다"), "{e:?}");
        // HTML 주석 안 · 링크 주소 안의 id 는 받는 사람이 읽는 본문이 아니다.
        for hidden in [
            "* 룰 하나를 거뒀습니다 <!-- old-check -->",
            "* 룰 하나를 거뒀습니다 <!-- 닫히지 않은 주석 old-check",
            "* [거둔 룰](../거둔-룰.md#old-check) 을 보십시오",
            "* [거둔 룰](https://example.invalid/a_(old-check)) 을 보십시오",
        ] {
            let (e, _) = graves(&doc(&[OLD]), None, &[], &["new-check"], &[hidden]);
            assert!(has(&e, "조각이 바탕 뒤에 없다"), "{hidden} → {e:?}");
        }
        // 링크 글 · 주석 뒤의 본문은 센다.
        for shown in [
            "* [`old-check` 를 거뒀습니다](../거둔-룰.md)",
            "* <!-- 메모 -->`old-check` 를 거뒀습니다",
            "* [거둔 룰](../거둔-룰.md) — old-check",
        ] {
            let (e, _) = graves(&doc(&[OLD]), None, &[], &["new-check"], &[shown]);
            assert!(e.is_empty(), "{shown} → {e:?}");
        }
        // 바탕에 이미 있던 묘비는 조각을 다시 요구하지 않는다.
        let (e, _) = graves(&doc(&[OLD]), Some(&doc(&[OLD])), &[], &["new-check"], &[]);
        assert!(e.is_empty(), "{e:?}");
    }

    // ── 5 나이 알림

    #[test]
    fn the_review_is_due_on_the_day_twenty_four_months_on() {
        assert_eq!(review_due("2026-12-13", "2028-12-12"), Some(false));
        assert_eq!(
            review_due("2026-12-13", "2028-12-13"),
            Some(true),
            "그날은 후보"
        );
        assert_eq!(review_due("2026-12-13", "2029-01-01"), Some(true));
        assert_eq!(review_due("2026-01-31", "2028-01-31"), Some(true));
        assert_eq!(review_due("2026-01-31", "2028-01-30"), Some(false));
        // 2월 29일 뒤 24개월은 다음 달 1일로 친다.
        assert_eq!(review_due("2028-02-29", "2030-02-28"), Some(false));
        assert_eq!(review_due("2028-02-29", "2030-03-01"), Some(true));
        assert_eq!(review_due("2026-13-01", "2030-01-01"), None);
    }

    #[test]
    fn the_review_names_candidates_and_unknowns_without_failing() {
        let ages = vec![
            ("old-check".to_string(), Since::Added("2024-12-13".into())),
            ("young-check".to_string(), Since::Added("2025-01-01".into())),
            (
                "seen-check".to_string(),
                Since::FirstSeen("2024-11-30".into()),
            ),
            ("shallow-check".to_string(), Since::Shallow),
            ("new-check".to_string(), Since::NoHistory),
            ("other-check".to_string(), Since::NoHistory),
        ];
        let (lines, due, unknown) = review(&ages, "2026-12-13");
        assert_eq!((due, unknown), (2, 3));
        assert_eq!(
            lines,
            [
                "lifecycle: 검토 후보(더한 지 24개월) — old-check (added 2024-12-13)",
                "lifecycle: 검토 후보(더한 지 24개월) — seen-check (저장소에 처음 들어온 커밋 날 2024-11-30)",
                "lifecycle: 날을 모름 1개 — shallow-check (added 가 없고 얕은 받기라 처음 들어온 날을 믿을 수 없다)",
                "lifecycle: 날을 모름 2개 — new-check · other-check (added 가 없고 그 plugin.yaml 을 더한 커밋이 없다 — 추적하지 않는 새 폴더 등)",
            ]
        );
    }

    /// 처음 들어온 날은 더한 커밋들(`%cs`) 가운데 가장 이른 날이고, 더한 커밋이 없으면 이력 없음이다(얕은 받기와 다른 까닭).
    #[test]
    fn the_first_seen_day_is_the_earliest_commit_day() {
        assert_eq!(
            first_seen("2026-03-02\n2025-11-30\n\n"),
            Since::FirstSeen("2025-11-30".into())
        );
        assert_eq!(first_seen(""), Since::NoHistory);
        assert_eq!(first_seen("\n  \n"), Since::NoHistory);
    }

    // ── 지금 저장소

    /// 지금 저장소 그대로 — 룰 · 목록 · 하네스 · 원본 · 묘비가 모두 지난다(바탕과 견주는 4 의 일부와 나이는 `cargo xtask
    /// lifecycle` 실행이 본다).
    #[test]
    fn the_repository_as_it_is_passes_the_pure_checks() {
        let root = crate::workspace_root();
        let rules = read_rules(&root).expect("룰");
        let ids: BTreeSet<String> = rules.iter().map(|r| r.folder.clone()).collect();
        assert!(names(&rules, &ids).is_empty());
        let (e, n) = product_names(&rules, &read_file(&root, NAMES).expect("목록"));
        assert!(e.is_empty(), "{e:?}");
        assert!(n >= 1);
        let heads = harness_heads(&root).expect("하네스");
        assert!(harness_orphans(&heads, &ids).is_empty());
        let blocks: Vec<(String, String)> = products::load_sources(&root)
            .expect("원본")
            .0
            .into_keys()
            .collect();
        let used = rules
            .iter()
            .flat_map(|r| products::fences(&r.text))
            .collect();
        assert!(block_orphans(&blocks, &used).is_empty());
        let now = read_file(&root, TOMBSTONES).expect("묘비");
        assert!(table_rows(&now).is_ok());
    }
}
