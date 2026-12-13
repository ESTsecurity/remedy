//! 업데이트 내역 조각 — `docs/changes/<이름>.md` (2026-11-21 · 목표 remedy_하루30건_대응체계 차례 2).
//!
//! 룰 PR 은 업데이트 내역 파일(`docs/업데이트-내역.md`)을 고치지 않고 **조각 하나를 더한다**. 셋이 같은 main 에서 함께
//! 지으면 그 파일 맨 위 칸에서 늘 부딪혔기 때문이다. 출시 때 배포 잡이 *지금 Latest 의 트리에 없고 이 태그의 트리에
//! 있는 조각* 을 모아 릴리스 본문 2절을 짓고(`cargo xtask changes`), 업데이트 내역 파일은 하루 한 번
//! `cargo xtask views --write` 가 공개한 출시마다 같은 함수로 지어 갈아 끼운다. 어느 출시에 실리는지를 git 이
//! 정하므로 출시 뒤 조각을 지우지 않아도 되고, 버린 묶음의 조각은 다음 묶음에 저절로 실린다.
//!
//! 조각의 꼴:
//!
//! ```text
//! ---
//! section: rules            # rules · 프로그램 · 그 밖
//! rules: [php-2026-11-check-linux, php-2026-11-check-windows]
//! ---
//! * **바뀐 것** (Linux)\
//!   설명 …
//! <!-- en -->
//! * **What changed** (Linux)\
//!   Description …
//! ```
//!
//! - **영어 칸**(2026-12-06 · 릴리스 본문이 영어 본문 + 접어 둔 한국어 본문이다) — 한국어 본문 뒤에 정확히 `<!-- en -->`
//!   한 줄, 그 아래 같은 꼴의 영어 본문. 영어 칸은 꼭대기 항목(`* ` 줄)의 수 · 차례가 한국어 칸과 같고, 알아 둘 점 접기는
//!   여는 줄이 `<details><summary><b>Notes and details</b></summary>`(한국어 짝의 자리 그대로)이며, 한글이 없다.
//!   업데이트 내역 파일은 한국어 칸만 싣는다(`render` · `cargo xtask views`) — 영어 칸은 릴리스 본문의 영어 2절에만(`render_in`
//!   · `cargo xtask changes --lang en`).
//! - `rules` 는 `section: rules` 일 때만 — 이 조각이 말하는 룰(매니페스트의 `id`). 데이터 룰은 그 기준을 쓰는 위협
//!   룰과 함께 적는다. 한 조각의 위협 룰은 한 위협(룰마다 위협 표의 한 줄 — README 가 25줄 이하일 때의 표 · 넘으면
//!   `docs/threats.ko.md` 의 표)이다.
//! - 본문은 업데이트 내역 머리 주석의 꼴이다(합쇼체 · `* **바뀐 것** (OS)\` 와 두 칸 들인 설명 · 알아 둘 점은
//!   `<details>`). `#` 로 여는 제목 줄은 쓰지 않는다 — 모으는 쪽이 짓는다: 위협 소제목은 그 줄 이름에서 끝의
//!   ' (…)' 한 덩이를 뺀 것이고, 차례는 위협 표의 차례 → 프로그램 → 그 밖이다. 같은 위협의 조각 여럿은 파일
//!   이름순으로 한 소제목에 모인다.
//! - 파일 이름은 겹치지 않게 — 룰 하나면 `<룰 id>-<새 버전>.md`, 그 밖은 `<주제>-<날>.md`.
//!
//! `cargo xtask fragments [--base <ref>]` 가 보는 것(`all` 에 들어 있다):
//! - 조각마다 꼴 — 머리 칸 · 있는 룰인가 · 한 조각의 룰은 한 위협 · 본문의 제목 줄 · 상대 링크 · `<details>` 짝 ·
//!   코드 블록 짝 · `{{` · 영어 칸(있는가 · 비지 않았는가 · 같은 꼴 · 한국어 칸과 짝 · 한글 없음)
//! - 바탕(`crate::gitbase`)보다 `version` 이 바뀐 룰(새 룰 포함)마다 **바탕 뒤에 더한 조각**이 그 룰을 적었는가
//! - 지운 파일이 되살아나지 않았는가 — 룰 버전 파일 · 잠금 · 룰 폴더의 개발 키 서명(`MANIFEST` · `MANIFEST.minisig`)

use crate::gitbase;
use crate::threats;
use crate::threats::Lang;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub(crate) const DIR: &str = "docs/changes";

/// 조각의 영어 칸을 여는 줄 — 그 위가 한국어 본문, 아래가 영어 본문이다(2026-12-06).
pub(crate) const EN_MARK: &str = "<!-- en -->";

/// 알아 둘 점 접기의 summary 줄 — 한국어 · 영어. `ci/release-notes.sh` 의 `NOTE_SUMMARY` · `NOTE_SUMMARY_EN` 과 바이트까지
/// 같다(그 스크립트의 '바뀐 내용의 짧은 꼴(brief)' 블록이 이 줄로 접기를 알아본다).
const NOTE_SUMMARY: &str = "<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>";
const NOTE_SUMMARY_EN: &str = "<summary><b>Notes and details</b></summary>";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Section {
    Rules,
    Program,
    Other,
}

#[derive(Debug, Clone)]
pub(crate) struct Fragment {
    pub path: String,
    pub section: Section,
    pub rules: Vec<String>,
    /// 한국어 본문(업데이트 내역 파일 · 릴리스 본문의 한국어 2절).
    pub body: String,
    /// 영어 본문 — `<!-- en -->` 아래. 2026-12-06 전에 공개한 조각에는 없다(지난 출시의 업데이트 내역 칸은 한국어 칸만 쓴다).
    pub body_en: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    section: String,
    #[serde(default)]
    rules: Vec<String>,
}

/// 조각 파일인가 — `docs/changes/` 바로 아래의 `.md`(그 폴더의 안내 `README.md` 는 빼고).
pub(crate) fn is_fragment(path: &str) -> bool {
    let Some(name) = path.strip_prefix(&format!("{DIR}/")) else {
        return false;
    };
    !name.contains('/') && name.ends_with(".md") && name != "README.md"
}

/// 조각 하나를 읽는다 — 머리(`---` 사이의 YAML)와 본문.
pub(crate) fn parse(path: &str, text: &str) -> Result<Fragment, String> {
    let text = text.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    let rest = text.strip_prefix("---\n").ok_or_else(|| {
        format!("{path}: 첫 줄이 '---' 가 아니다 — 머리(section · rules)를 먼저 쓴다")
    })?;
    let end = rest
        .find("\n---\n")
        .or_else(|| rest.ends_with("\n---").then(|| rest.len() - 4))
        .ok_or_else(|| format!("{path}: 머리를 닫는 '---' 가 없다"))?;
    let head: Head =
        serde_yaml_ng::from_str(&rest[..end]).map_err(|e| format!("{path}: 머리 — {e}"))?;
    let body = rest[(end + 4).min(rest.len())..].trim().to_string();
    let section = match head.section.as_str() {
        "rules" => Section::Rules,
        "프로그램" => Section::Program,
        "그 밖" => Section::Other,
        other => {
            return Err(format!(
                "{path}: section '{other}' — rules · 프로그램 · 그 밖 가운데 하나다"
            ))
        }
    };
    if section == Section::Rules && head.rules.is_empty() {
        return Err(format!("{path}: section 이 rules 인데 rules 가 비었다"));
    }
    // 한 줄 꼴만 — 공개 걸음(ci/publish-check.sh 의 보인 시간)이 셸로 그 줄을 읽는다. 블록 꼴(`rules:` 아래 `- id`)은 이
    // 파서가 받아도 거기서는 빈 값이 되어 60분 상한을 조용히 건너뛰었다(2026-11-21 반박 검토).
    if section == Section::Rules
        && !rest[..end].lines().any(|l| {
            let t = l.trim_end();
            t.starts_with("rules:") && t.contains('[') && t.ends_with(']')
        })
    {
        return Err(format!(
            "{path}: rules 는 한 줄로 적는다 — 'rules: [id, id]'(공개 걸음이 그 줄을 읽는다)"
        ));
    }
    if section != Section::Rules && !head.rules.is_empty() {
        return Err(format!("{path}: rules 는 section 이 rules 일 때만 쓴다"));
    }
    let (body, body_en) = split_en(path, &body)?;
    body_problems(&body).map_or(Ok(()), |why| Err(format!("{path}: {why}")))?;
    if let Some(en) = &body_en {
        body_problems(en)
            .or_else(|| en_problems(&body, en))
            .map_or(Ok(()), |why| Err(format!("{path}: 영어 칸 — {why}")))?;
    }
    Ok(Fragment {
        path: path.to_string(),
        section,
        rules: head.rules,
        body,
        body_en,
    })
}

/// 본문을 한국어 칸과 영어 칸으로 — `<!-- en -->` 줄이 없으면 영어 칸이 없다(지난 조각 · 그 빠짐은 `check` 가 막는다).
fn split_en(path: &str, body: &str) -> Result<(String, Option<String>), String> {
    let lines: Vec<&str> = body.lines().collect();
    let marks: Vec<usize> = (0..lines.len()).filter(|&i| lines[i] == EN_MARK).collect();
    match marks.as_slice() {
        [] => Ok((body.to_string(), None)),
        [i] => {
            let en = lines[i + 1..].join("\n").trim().to_string();
            if en.is_empty() {
                return Err(format!(
                    "{path}: 영어 칸('{EN_MARK}' 아래)이 비었다 — 한국어 본문과 같은 꼴의 영어 본문을 둔다"
                ));
            }
            Ok((lines[..*i].join("\n").trim().to_string(), Some(en)))
        }
        _ => Err(format!(
            "{path}: '{EN_MARK}' 줄이 {}개다 — 한 줄만 둔다(그 위 한국어 · 아래 영어)",
            marks.len()
        )),
    }
}

/// 조각의 영어 칸 — 없으면 그 까닭(작업 트리의 조각 · 릴리스 본문의 영어 2절은 영어 칸이 있어야 한다).
fn english(f: &Fragment) -> Result<&str, String> {
    f.body_en.as_deref().ok_or_else(|| {
        format!(
            "{}: 영어 칸이 없다 — 한국어 본문 뒤에 '{EN_MARK}' 한 줄과 같은 꼴의 영어 본문을 둔다(docs/changes/README.md)",
            f.path
        )
    })
}

fn is_hangul(c: char) -> bool {
    matches!(c,
        '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
        | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
}

/// 꼭대기 줄의 뼈대 — `<details>` 밖 · 코드 블록 밖의 줄 가운데 `ci/release-notes.sh` 의 brief 가 첫 화면을 정할 때 보는
/// 것. 깊이 · 코드 블록은 brief 와 같게 센다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    /// 들이지 않은 '* ' 항목.
    Item,
    /// 항목을 세는 구간을 끊는 글 줄 — 들이지 않았고 '* ' 도 접기 줄도 아닌 줄(문단 · 코드 블록을 여는 줄 등 · brief 의
    /// list_ends). 잇단 것은 하나로 센다.
    Break,
    /// 알아 둘 점 접기 — 여는 줄이 `<details>` 와 summary 두 줄이거나 그 둘을 이은 한 줄. `movable` 은 brief 가 첫 화면으로
    /// 옮길 수 있는 꼴인가(그 접기만 닫는 줄로 닫히고 안쪽이 비지 않았다 — brief 의 note_closes_alone · note_add).
    Note { movable: bool },
}

fn skeleton(body: &str, summary: &str) -> Vec<Mark> {
    let lines: Vec<&str> = body.lines().collect();
    let mut out = Vec::new();
    let (mut depth, mut fence) = (0usize, false);
    for (i, l) in lines.iter().enumerate() {
        if !fence && depth == 0 {
            let inner = if *l == "<details>" && lines.get(i + 1) == Some(&summary) {
                Some(i + 2)
            } else if l.strip_prefix("<details>") == Some(summary) {
                Some(i + 1)
            } else {
                None
            };
            if l.starts_with("* ") {
                out.push(Mark::Item);
            } else if let Some(from) = inner {
                out.push(Mark::Note {
                    movable: note_movable(&lines, from),
                });
            } else if !l.is_empty()
                && !l.starts_with([' ', '\t'])
                && !l.contains("<details>")
                && !l.contains("</details>")
                && out.last() != Some(&Mark::Break)
            {
                out.push(Mark::Break);
            }
        }
        if !fence {
            depth += l.matches("<details>").count();
            depth = depth.saturating_sub(l.matches("</details>").count());
        }
        if l.trim_start().starts_with("```") {
            fence = !fence;
        }
    }
    out
}

/// 정한 꼴의 알아 둘 점 접기(안쪽 첫 줄 lines[from])를 brief 가 옮기는가 — `ci/release-notes.sh` 의 note_closes_alone 과
/// 같게 센다(깊이는 1 에서 · 줄 끝의 순 증감 · 코드 블록 안은 세지 않음). 지금 깊이만큼 닫고 그 뒤에 다시 여는 줄을 만나거나,
/// 닫는 줄에 다른 글이 있거나, 닫히지 않거나, 안쪽이 빈 줄뿐이면(note_add) 옮기지 않는다.
fn note_movable(lines: &[&str], from: usize) -> bool {
    let (mut depth, mut fence) = (1isize, false);
    for (k, l) in lines.iter().enumerate().skip(from) {
        if !fence {
            let closes = l.matches("</details>").count() as isize;
            let reopens = l
                .find("</details>")
                .is_some_and(|p| l[p..].contains("<details>"));
            if closes >= depth && reopens {
                return false;
            }
            depth += l.matches("<details>").count() as isize - closes;
            if depth <= 0 {
                return l.trim() == "</details>" && lines[from..k].iter().any(|x| !x.is_empty());
            }
        }
        if l.trim_start().starts_with("```") {
            fence = !fence;
        }
    }
    false
}

/// 영어 칸이 한국어 칸의 짝인가 — 한글이 없고, 꼭대기 항목 · 문단 줄 · 알아 둘 점 접기(와 옮길 수 있는 꼴인지)의 차례가
/// 같은가. 릴리스 본문의 영어 2절은 한국어 2절과 같은 규칙(brief)으로 짧은 꼴을 지으므로, 짝이 어긋나면 두 말의 첫 화면이
/// 다른 것을 말한다. brief 의 규칙 가운데 옮긴 접기 바로 뒤에 다음 접기를 잇는 것(b_cont — 사이에 빈 줄뿐인가)은 견주지
/// 않는다 — 두 접기 사이에 들인 글 줄을 한쪽에만 두는 조각이면 갈릴 수 있다.
fn en_problems(ko: &str, en: &str) -> Option<String> {
    if let Some(l) = en.lines().find(|l| l.chars().any(is_hangul)) {
        let short: String = l.chars().take(60).collect();
        return Some(format!(
            "한글이 있다('{short}') — 영어 칸은 영어로만 적는다"
        ));
    }
    let (k, e) = (skeleton(ko, NOTE_SUMMARY), skeleton(en, NOTE_SUMMARY_EN));
    if k == e {
        return None;
    }
    let show = |v: &[Mark]| {
        if v.is_empty() {
            return "없음".to_string();
        }
        v.iter()
            .map(|m| match m {
                Mark::Item => "항목",
                Mark::Break => "문단",
                Mark::Note { movable: true } => "알아 둘 점 접기",
                Mark::Note { movable: false } => "옮기지 못하는 알아 둘 점 접기",
            })
            .collect::<Vec<_>>()
            .join(" · ")
    };
    Some(format!(
        "꼭대기 항목 · 문단 · 알아 둘 점 접기가 한국어 칸과 짝이 아니다(한국어: {} / 영어: {}) — 꼭대기 '* ' 항목과 들이지 \
         않은 문단의 수 · 차례를 같게 두고, 알아 둘 점 접기는 영어 칸에서 '<details>{NOTE_SUMMARY_EN}' 로 같은 자리에 두어 \
         '</details>' 만 둔 줄로 닫는다",
        show(&k),
        show(&e)
    ))
}

/// 본문의 꼴 — 릴리스 본문에 그대로 실리므로 `ci/release-notes.sh` 의 멈춤 장치와 같은 것을 PR 에서 먼저 본다.
fn body_problems(body: &str) -> Option<String> {
    if body.is_empty() {
        return Some("본문이 비었다".into());
    }
    if let Some(l) = body.lines().find(|l| l.trim_start().starts_with('#')) {
        return Some(format!(
            "본문에 제목 줄이 있다('{l}') — 위협 소제목 · 칸 머리는 모으는 쪽이 짓는다"
        ));
    }
    if body.contains("{{") {
        return Some("본문에 '{{' 가 있다 — 틀의 자리 표시로 읽힌다".into());
    }
    let fences = body
        .lines()
        .filter(|l| l.trim_start().starts_with("```"))
        .count();
    if fences % 2 != 0 {
        return Some(format!("닫히지 않은 코드 블록이 있다(``` 줄 {fences}개)"));
    }
    let open = body.matches("<details>").count();
    let close = body.matches("</details>").count();
    if open != close {
        return Some(format!(
            "<details> {open}개 · </details> {close}개 — 짝이 맞지 않는다"
        ));
    }
    let mut rel = BTreeSet::new();
    for (i, _) in body.match_indices("](") {
        let after = &body[i + 2..];
        if !(after.starts_with("https://")
            || after.starts_with("http://")
            || after.starts_with('#'))
        {
            rel.insert(after.split(')').next().unwrap_or("").to_string());
        }
    }
    if !rel.is_empty() {
        return Some(format!(
            "상대 링크는 릴리스 본문에서 열리지 않는다: {} — https:// 절대 주소로 적는다",
            rel.into_iter().collect::<Vec<_>>().join(" ")
        ));
    }
    None
}

/// 위협 소제목 — 줄 이름에서 끝의 ' (…)' 한 덩이를 뺀 것(업데이트 내역 머리 주석의 ①).
pub(crate) fn heading(row_name: &str) -> String {
    let t = row_name.trim_end();
    if t.ends_with(')') {
        if let Some(i) = t.rfind(" (") {
            return t[..i].to_string();
        }
    }
    t.to_string()
}

/// 위협 표의 줄 — (차례, 한국어 이름, 영어 이름).
type ThreatRow = (usize, String, String);

/// 룰 id → 그 위협 표의 줄. 데이터 룰은 표에 서지 않아 없다.
fn rows_by_id(
    plugins: &[(std::path::PathBuf, remedy_sdk::manifest::PluginManifest)],
) -> BTreeMap<String, ThreatRow> {
    let mut out = BTreeMap::new();
    for (i, row) in threats::order(plugins).into_iter().enumerate() {
        for id in row.ids {
            out.insert(id, (i, row.name.clone(), row.name_en.clone()));
        }
    }
    out
}

/// 조각이 말하는 위협 — 그 표의 줄. 데이터 룰만 적었거나 없는 룰이거나 위협이 둘이면 그 까닭.
fn threat_of(
    f: &Fragment,
    rows: &BTreeMap<String, ThreatRow>,
    data: &BTreeSet<String>,
) -> Result<ThreatRow, String> {
    let mut found: Option<ThreatRow> = None;
    for id in &f.rules {
        if data.contains(id) {
            continue;
        }
        let Some(r) = rows.get(id) else {
            return Err(format!("{}: 룰 '{id}' 가 plugins/ 에 없다", f.path));
        };
        match &found {
            None => found = Some(r.clone()),
            Some(prev) if prev.1 != r.1 => {
                return Err(format!(
                    "{}: 한 조각이 위협 둘('{}' · '{}')을 말한다 — 위협마다 조각을 나눈다",
                    f.path, prev.1, r.1
                ))
            }
            Some(_) => {}
        }
    }
    found.ok_or_else(|| {
        format!(
            "{}: 데이터 룰만 적었다 — 그 기준을 쓰는 위협 룰을 함께 적는다",
            f.path
        )
    })
}

/// 같은 소제목 안에서 조각 본문을 잇는다 — 목록끼리는 줄 하나로(한 목록), `<details>` 뒤나 목록이 아닌 것은 빈 줄로.
fn join_bodies(bodies: &[&str]) -> String {
    let mut out = String::new();
    for b in bodies {
        if !out.is_empty() {
            out.push_str(if out.contains("</details>") || !b.starts_with("* ") {
                "\n\n"
            } else {
                "\n"
            });
        }
        out.push_str(b);
    }
    out
}

/// 조각을 모아 업데이트 내역 한 칸의 본문(`### …` 묶음들)을 짓는다 — 한국어 칸만(업데이트 내역 파일 · `cargo xtask views`).
pub(crate) fn render(
    frags: &[Fragment],
    plugins: &[(std::path::PathBuf, remedy_sdk::manifest::PluginManifest)],
) -> Result<String, String> {
    render_in(frags, plugins, Lang::Ko)
}

/// 조각을 모아 한 칸의 본문을 그 말로 짓는다 — 한국어는 한국어 칸 · 소제목 `### <위협 표 한국어 이름>` · `### 프로그램` ·
/// `### 그 밖`, 영어는 영어 칸 · `### <영어 이름>` · `### Program` · `### Other`(릴리스 본문의 영어 2절). 위협의 이름 · 차례는
/// 그 조각을 실은 트리의 매니페스트로. 영어로 짓는데 영어 칸이 없는 조각이 있으면 멈춘다.
pub(crate) fn render_in(
    frags: &[Fragment],
    plugins: &[(std::path::PathBuf, remedy_sdk::manifest::PluginManifest)],
    lang: Lang,
) -> Result<String, String> {
    let en = match lang {
        Lang::Ko => false,
        Lang::En => true,
        other => return Err(format!("조각은 한국어 · 영어 칸만 있다({other:?})")),
    };
    let rows = rows_by_id(plugins);
    let data: BTreeSet<String> = plugins
        .iter()
        .filter(|(_, m)| !threats::listed(m))
        .map(|(_, m)| m.id.clone())
        .collect();
    let mut sorted: Vec<&Fragment> = frags.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut by_threat: BTreeMap<ThreatRow, Vec<&str>> = BTreeMap::new();
    let mut program = Vec::new();
    let mut other = Vec::new();
    for f in sorted {
        let body = if en { english(f)? } else { f.body.as_str() };
        match f.section {
            Section::Rules => {
                let k = threat_of(f, &rows, &data)?;
                by_threat.entry(k).or_default().push(body);
            }
            Section::Program => program.push(body),
            Section::Other => other.push(body),
        }
    }
    let (program_head, other_head) = if en {
        ("Program", "Other")
    } else {
        ("프로그램", "그 밖")
    };
    let mut parts = Vec::new();
    for ((_, name, name_en), bodies) in &by_threat {
        let name = if en { name_en } else { name };
        parts.push(format!("### {}\n\n{}", heading(name), join_bodies(bodies)));
    }
    if !program.is_empty() {
        parts.push(format!("### {program_head}\n\n{}", join_bodies(&program)));
    }
    if !other.is_empty() {
        parts.push(format!("### {other_head}\n\n{}", join_bodies(&other)));
    }
    Ok(parts.join("\n\n"))
}

/// `head` 의 트리에 있고 `since` 의 트리에 없는 조각.
pub(crate) fn added_between(root: &Path, since: &str, head: &str) -> Result<Vec<Fragment>, String> {
    let before: BTreeSet<String> = gitbase::ls(root, since, DIR)?.into_iter().collect();
    let mut out = Vec::new();
    for path in gitbase::ls(root, head, DIR)? {
        if !is_fragment(&path) || before.contains(&path) {
            continue;
        }
        let Some(bytes) = gitbase::show(root, head, &path)? else {
            continue;
        };
        out.push(parse(&path, &String::from_utf8_lossy(&bytes))?);
    }
    Ok(out)
}

/// `cargo xtask changes --since <ref> [--head <ref>] [--lang ko|en]` — 그 사이에 더한 조각으로 지은 칸의 본문을 낸다(릴리스
/// 본문 2절 — 한국어(기본)는 한국어 칸, 영어는 영어 칸).
pub fn changes(root: &Path, args: &[String]) -> Result<(), String> {
    let get = |name: &str| -> Option<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let usage = "cargo xtask changes --since <ref> [--head <ref>] [--lang ko|en]";
    let since = get("--since").ok_or(usage)?;
    let head = get("--head").unwrap_or_else(|| "HEAD".into());
    let lang = match get("--lang").as_deref() {
        None | Some("ko") => Lang::Ko,
        Some("en") => Lang::En,
        Some(other) => return Err(format!("--lang {other} — ko · en 가운데 하나다 ({usage})")),
    };
    if args.iter().any(|a| a == "--lang") && get("--lang").is_none() {
        return Err(usage.into());
    }
    for r in [&since, &head] {
        if !gitbase::exists(root, r) {
            return Err(format!(
                "'{r}' 가 이 저장소에 없다 — git fetch --tags origin 뒤 다시"
            ));
        }
    }
    let frags = added_between(root, &since, &head)?;
    if frags.is_empty() {
        return Err(format!(
            "{since} 뒤에 더한 업데이트 내역 조각이 없다 — 이 출시에서 바뀐 것을 docs/changes/ 에 먼저 적는다"
        ));
    }
    let plugins = threats::plugins_at(root, &head)?;
    print!("{}", render_in(&frags, &plugins, lang)?);
    Ok(())
}

/// `cargo xtask fragments [--base <ref>]` — 첫머리의 셋.
/// 2026-11-21 에 지운 파일 — 룰 버전 파일 · 잠금 · 룰 폴더의 개발 키 서명. 다시 들어오면 막고(아래 3), 절차 문서가 '전에는
/// 이 파일로 했다' 고 적는 것은 절차 문서 검사(`procdocs`)가 어긋남으로 세지 않는다.
pub(crate) const REMOVED: &[&str] = &[
    "plugins/RULES-VERSION",
    "plugins/versions.lock.json",
    "plugins/*/MANIFEST",
    "plugins/*/MANIFEST.minisig",
];

/// 작업 트리의 조각 전부 — 읽은 조각을 돌려주고, 꼴이 틀리거나 영어 칸이 없는 조각의 까닭은 `errors` 에 더한다.
pub(crate) fn working_fragments(
    root: &Path,
    errors: &mut Vec<String>,
) -> Result<Vec<Fragment>, String> {
    let dir = root.join(DIR);
    let mut frags = Vec::new();
    if !dir.is_dir() {
        return Ok(frags);
    }
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    for name in names {
        let path = format!("{DIR}/{name}");
        if !is_fragment(&path) {
            continue;
        }
        let text = std::fs::read_to_string(root.join(&path)).map_err(|e| format!("{path}: {e}"))?;
        match parse(&path, &text) {
            Ok(f) => {
                // 영어 칸 — 2026-12-06 부터 릴리스 본문의 영어 2절이 이 칸으로 짓는다(지난 출시의 조각은 공개 뒤
                // 생성물 걸음이 지우므로 작업 트리에는 새 조각만 남는다).
                if let Err(e) = english(&f) {
                    errors.push(e);
                }
                frags.push(f)
            }
            Err(e) => errors.push(e),
        }
    }
    Ok(frags)
}

/// 바탕 뒤에 더한 조각 — `frags` 가운데 이름이 바탕(`base`)의 트리에 없는 것(아래 `check` 의 2 · `crate::lifecycle` 의 묘비
/// 알림이 함께 쓴다).
pub(crate) fn after_base<'a>(
    root: &Path,
    base: &str,
    frags: &'a [Fragment],
) -> Result<Vec<&'a Fragment>, String> {
    let before: BTreeSet<String> = gitbase::ls(root, base, DIR)?.into_iter().collect();
    Ok(frags.iter().filter(|f| !before.contains(&f.path)).collect())
}

pub fn check(root: &Path, args: &[String]) -> Result<(), String> {
    let base = gitbase::resolve(root, args)?;
    let mut errors = Vec::new();

    // 1 조각마다 꼴 — 작업 트리의 조각 전부.
    let frags = working_fragments(root, &mut errors)?;
    let plugins = threats::plugins(root)?;
    let rows = rows_by_id(&plugins);
    let data: BTreeSet<String> = plugins
        .iter()
        .filter(|(_, m)| !threats::listed(m))
        .map(|(_, m)| m.id.clone())
        .collect();
    for f in frags.iter().filter(|f| f.section == Section::Rules) {
        for id in &f.rules {
            if !rows.contains_key(id) && !data.contains(id) {
                errors.push(format!("{}: 룰 '{id}' 가 plugins/ 에 없다", f.path));
            }
        }
        if let Err(e) = threat_of(f, &rows, &data) {
            if !errors.contains(&e) {
                errors.push(e);
            }
        }
    }

    // 2 바탕보다 version 이 바뀐 룰마다 바탕 뒤에 더한 조각이 그 룰을 적었는가.
    let covered: BTreeSet<&str> = after_base(root, &base, &frags)?
        .into_iter()
        .flat_map(|f| f.rules.iter().map(String::as_str))
        .collect();
    let mut bumped = 0;
    for (dir, m) in &plugins {
        let folder = dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let at_base = gitbase::show(root, &base, &format!("plugins/{folder}/plugin.yaml"))?;
        let old = match at_base {
            None => None,
            Some(b) => Some(
                serde_yaml_ng::from_str::<remedy_sdk::manifest::PluginManifest>(
                    &String::from_utf8_lossy(&b),
                )
                .map_err(|e| format!("{base}:plugins/{folder}/plugin.yaml: {e}"))?
                .version,
            ),
        };
        if old.as_deref() == Some(m.version.as_str()) {
            continue;
        }
        bumped += 1;
        if !covered.contains(m.id.as_str()) {
            let what = match &old {
                None => "새 룰".to_string(),
                Some(o) => format!("{o} → {}", m.version),
            };
            errors.push(format!(
                "{} ({what}): 이 버전에서 바뀐 것을 적은 조각이 바탕 뒤에 없다 — {DIR}/{}-{}.md 를 더할 것(꼴은 \
                 xtask/src/fragments.rs 첫머리)",
                m.id, m.id, m.version
            ));
        }
    }

    // 3 지운 파일이 되살아나지 않았는가.
    let back = gitbase::tracked(root, REMOVED)?;
    if !back.is_empty() {
        errors.push(format!(
            "지운 파일이 다시 들어왔다: {} — 룰 버전은 출시 때 정하고(ci/batch.sh), 잠금은 git 바탕과 견주며(plugin-lock), \
             룰 서명은 배포 잡이 배포 키로 한다. 저장소에 커밋하지 않는다",
            back.join(" ")
        ));
    }

    if !errors.is_empty() {
        return Err(format!(
            "업데이트 내역 조각 {}건 문제(바탕 {base}):\n  {}",
            errors.len(),
            errors.join("\n  ")
        ));
    }
    println!(
        "fragments OK — 조각 {}개 · 바탕 {base} 뒤 버전이 바뀐 룰 {bumped}개가 모두 조각에 있다",
        frags.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frag(path: &str, head: &str, body: &str) -> Result<Fragment, String> {
        parse(path, &format!("---\n{head}\n---\n{body}\n"))
    }

    #[test]
    fn a_fragment_has_a_head_and_a_body() {
        let f = frag(
            "docs/changes/a-0.1.1.md",
            "section: rules\nrules: [a-check-linux]",
            "* **바뀐 것** (Linux)\\\n  설명입니다.",
        )
        .expect("조각");
        assert_eq!(f.section, Section::Rules);
        assert_eq!(f.rules, vec!["a-check-linux"]);
        assert!(f.body.starts_with("* **바뀐 것**"));
        let p = frag(
            "docs/changes/p.md",
            "section: 프로그램",
            "* **엔진**\\\n  설명.",
        )
        .expect("프로그램");
        assert_eq!(p.section, Section::Program);
        assert_eq!(
            frag("docs/changes/o.md", "section: 그 밖", "* x")
                .expect("그 밖")
                .section,
            Section::Other
        );
    }

    #[test]
    fn a_bad_fragment_is_refused() {
        let bad = [
            ("section: rules", "* x", "rules 가 비었다"),
            ("section: 그 밖\nrules: [a]", "* x", "rules 는"),
            ("section: 기타", "* x", "section '기타'"),
            ("section: rules\nrules: [a]\nwhat: 1", "* x", "머리"),
            ("section: rules\nrules: [a]", "### 소제목\n* x", "제목 줄"),
            (
                "section: rules\nrules: [a]",
                "* [링크](docs/x.md)",
                "상대 링크",
            ),
            ("section: rules\nrules: [a]", "* x\n<details>\n열기", "짝이"),
            ("section: rules\nrules: [a]", "* x\n```\n코드", "코드 블록"),
            ("section: rules\nrules: [a]", "* {{CHANGES}}", "'{{'"),
            ("section: rules\nrules: [a]", "", "본문이 비었다"),
            // 블록 꼴은 YAML 로는 맞지만 공개 걸음의 셸이 읽지 못한다 — 한 줄로만 받는다.
            ("section: rules\nrules:\n  - a", "* x", "한 줄로"),
        ];
        for (head, body, want) in bad {
            let e = frag("docs/changes/x.md", head, body).expect_err(head);
            assert!(e.contains(want), "{head} / {body} → {e}");
        }
        assert!(
            parse("docs/changes/x.md", "section: rules\n").is_err(),
            "머리 없음"
        );
        assert!(frag(
            "docs/changes/x.md",
            "section: rules\nrules: [a]",
            "* [주소](https://x.example/a) · [위](#b)"
        )
        .is_ok());
    }

    #[test]
    fn the_heading_drops_one_trailing_parenthesis() {
        assert_eq!(
            heading("Apache HTTP/2 점검 (CVE-2026-119618)"),
            "Apache HTTP/2 점검"
        );
        assert_eq!(heading("Log4j 점검 (CVE-2021-44228 등)"), "Log4j 점검");
        assert_eq!(heading("CWPdoor 제거"), "CWPdoor 제거");
        assert_eq!(
            heading("PHP2Shell · Apache HTTP/2 원격 점검 (웹서버 응답 헤더)"),
            "PHP2Shell · Apache HTTP/2 원격 점검"
        );
    }

    fn plugin(
        folder: &str,
        name: &str,
        platforms: &str,
        kind: &str,
    ) -> (std::path::PathBuf, remedy_sdk::manifest::PluginManifest) {
        let yaml = format!(
            "schema_version: 1\nid: {folder}\nversion: 0.2.0\nmin_core: \"1.12.0\"\n{kind}\
             platforms: [{platforms}]\nname: {{ ko: \"{name}\", en: \"x\" }}\n\
             references: [\"https://www.php.net/archive/2026.php\"]\n\
             scan_roots: [\"/opt\"]\nsubjects: [file]\ndetect:\n  - id: r\n    subject: file\n\
             \x20   where:\n      - {{ field: path, op: equals, value: \"/opt/x\" }}\n\
             verdict:\n  require: \"r\"\n"
        );
        let m = serde_yaml_ng::from_str(&yaml).expect("시험 매니페스트");
        (std::path::PathBuf::from("plugins").join(folder), m)
    }

    /// 위협 표 차례로 소제목을 세우고, 같은 위협의 OS 조각은 한 소제목에 · 프로그램 · 그 밖은 끝에.
    #[test]
    fn fragments_render_as_one_section_in_table_order() {
        let plugins = vec![
            plugin("a-check-linux", "가 점검 (CVE-1)", "linux", ""),
            plugin("a-check-windows", "가 점검 (CVE-1)", "windows", ""),
            plugin("b-check-linux", "나 점검", "linux", ""),
        ];
        let frags = vec![
            frag(
                "docs/changes/z-other.md",
                "section: 그 밖",
                "* **배포**\\\n  설명.",
            )
            .unwrap(),
            frag(
                "docs/changes/b-0.2.0.md",
                "section: rules\nrules: [b-check-linux]",
                "* **나**\\\n  설명.",
            )
            .unwrap(),
            frag(
                "docs/changes/a2.md",
                "section: rules\nrules: [a-check-windows]",
                "* **가 W** (Windows)\\\n  설명.",
            )
            .unwrap(),
            frag(
                "docs/changes/a1.md",
                "section: rules\nrules: [a-check-linux]",
                "* **가 L** (Linux)\\\n  설명.",
            )
            .unwrap(),
            frag(
                "docs/changes/p.md",
                "section: 프로그램",
                "* **엔진**\\\n  설명.",
            )
            .unwrap(),
        ];
        let out = render(&frags, &plugins).expect("모음");
        let want = "### 가 점검\n\n* **가 L** (Linux)\\\n  설명.\n* **가 W** (Windows)\\\n  설명.\n\n\
                    ### 나 점검\n\n* **나**\\\n  설명.\n\n### 프로그램\n\n* **엔진**\\\n  설명.\n\n### 그 밖\n\n* **배포**\\\n  설명.";
        assert_eq!(out, want, "\n{out}");
        // 병합 차례(넘긴 차례)가 달라도 같은 바이트다.
        let mut rev = frags.clone();
        rev.reverse();
        assert_eq!(render(&rev, &plugins).unwrap(), out);
    }

    #[test]
    fn a_fragment_names_one_threat_and_not_only_data() {
        let plugins = vec![
            plugin("a-check-linux", "가 점검", "linux", ""),
            plugin("b-check-linux", "나 점검", "linux", ""),
            plugin("c-data", "기준", "linux, windows", "kind: data\n"),
        ];
        let two = frag(
            "docs/changes/x.md",
            "section: rules\nrules: [a-check-linux, b-check-linux]",
            "* x",
        )
        .unwrap();
        assert!(render(&[two], &plugins).unwrap_err().contains("위협 둘"));
        let only = frag(
            "docs/changes/y.md",
            "section: rules\nrules: [c-data]",
            "* x",
        )
        .unwrap();
        assert!(render(&[only], &plugins)
            .unwrap_err()
            .contains("데이터 룰만"));
        let with = frag(
            "docs/changes/z.md",
            "section: rules\nrules: [a-check-linux, c-data]",
            "* x",
        )
        .unwrap();
        assert!(render(&[with], &plugins)
            .unwrap()
            .starts_with("### 가 점검"));
        let none = frag(
            "docs/changes/n.md",
            "section: rules\nrules: [no-such]",
            "* x",
        )
        .unwrap();
        assert!(render(&[none], &plugins).unwrap_err().contains("없다"));
    }

    const KO_NOTE: &str = "<details><summary><b>알아두실 점 및 자세한 내용 보기</b></summary>";
    const EN_NOTE: &str = "<details><summary><b>Notes and details</b></summary>";

    /// 한국어 본문 · `<!-- en -->` · 영어 본문.
    fn two(ko: &str, en: &str) -> String {
        format!("{ko}\n{EN_MARK}\n{en}")
    }

    /// 영어 칸 — `<!-- en -->` 아래를 떼어 두고, 한국어 칸은 그 위만이다. 알아 둘 점 접기는 한 줄 · 두 줄 꼴 모두 짝이다.
    #[test]
    fn the_english_side_is_split_from_the_korean_side() {
        let ko =
            format!("* **바뀐 것** (Linux)\\\n  설명입니다.\n\n{KO_NOTE}\n\n* 알 점\n\n</details>");
        let en = format!(
            "* **What changed** (Linux)\\\n  Description.\n\n{EN_NOTE}\n\n* A note\n\n</details>"
        );
        let f = frag(
            "docs/changes/a-0.1.1.md",
            "section: rules\nrules: [a]",
            &two(&ko, &en),
        )
        .expect("영어 칸");
        assert_eq!(f.body, ko);
        assert_eq!(f.body_en.as_deref(), Some(en.as_str()));
        assert_eq!(english(&f).expect("있다"), en);
        // 두 줄 꼴(`<details>` · summary)도 같은 자리면 짝이다.
        let ko2 = "* **가**\n\n<details>\n<summary><b>알아두실 점 및 자세한 내용 보기</b></summary>\n\n* 알\n\n</details>";
        let en2 = "* **A**\n\n<details>\n<summary><b>Notes and details</b></summary>\n\n* Note\n\n</details>";
        assert!(frag("docs/changes/b.md", "section: 그 밖", &two(ko2, en2)).is_ok());
        // 영어 칸이 없는 조각(2026-12-06 전의 꼴)도 읽힌다 — 지난 출시의 업데이트 내역 칸을 다시 짓는다. 빠짐은 check 가 막는다.
        let old = frag("docs/changes/c.md", "section: 그 밖", "* **가**").expect("옛 꼴");
        assert!(old.body_en.is_none());
        assert!(english(&old).unwrap_err().contains("영어 칸이 없다"));
    }

    /// 영어 칸이 비었거나 · 표지 줄이 둘이거나 · 한글이 있거나 · 꼭대기 항목 · 알아 둘 점 접기의 짝이 다르면 막는다.
    #[test]
    fn a_bad_english_side_is_refused() {
        let ko = format!("* **가**\\\n  설명.\n\n{KO_NOTE}\n\n* 알\n\n</details>\n\n* **나**");
        let ok_en = format!("* **A**\\\n  Text.\n\n{EN_NOTE}\n\n* Note\n\n</details>\n\n* **B**");
        assert!(frag("docs/changes/x.md", "section: 그 밖", &two(&ko, &ok_en)).is_ok());
        let bad = [
            ("".to_string(), "비었다"),
            (format!("{ok_en}\n{EN_MARK}\n* **C**"), "줄이 2개다"),
            (ok_en.replace("Text.", "설명 그대로."), "한글이 있다"),
            // 항목 하나가 빠졌다.
            (
                format!("* **A**\\\n  Text.\n\n{EN_NOTE}\n\n* Note\n\n</details>"),
                "짝이 아니다",
            ),
            // 알아 둘 점 접기의 여는 줄이 정한 꼴이 아니다(첫 화면의 Notes 접기로 옮겨지지 않는다).
            (
                ok_en.replace(EN_NOTE, "<details><summary><b>Notes</b></summary>"),
                "짝이 아니다",
            ),
            // 접기가 다른 항목 뒤에 있다.
            (
                format!("* **A**\\\n  Text.\n\n* **B**\n\n{EN_NOTE}\n\n* Note\n\n</details>"),
                "짝이 아니다",
            ),
            // 알아 둘 점 접기를 글과 같은 줄에서 닫았다 · 안쪽이 비었다(brief 가 옮기지 않아 첫 화면이 갈린다).
            (
                ok_en.replace("* Note\n\n</details>", "* Note</details>"),
                "옮기지 못하는",
            ),
            (ok_en.replace("* Note\n\n", ""), "옮기지 못하는"),
            (format!("{ok_en}\n\n<details>"), "짝이 맞지 않는다"),
            (format!("{ok_en}\n\n### Heading"), "제목 줄"),
            (format!("{ok_en}\n\n* [guide](docs/a.md)"), "상대 링크"),
        ];
        for (en, want) in bad {
            let e = frag("docs/changes/x.md", "section: 그 밖", &two(&ko, &en)).expect_err(&en);
            assert!(e.contains(want), "{en} → {e}");
        }
        // 들이지 않은 문단은 항목을 세는 구간을 끊는다(brief 의 list_ends) — 한쪽에만 있으면 알아 둘 점이 한 말에서만 항목
        // 아래로 간다. 두 칸에 같은 자리로 두면 줄 수가 달라도 짝이다.
        let ko_p = format!("* **가**\\\n  설명.\n\n설명 문단입니다.\n이어지는 줄.\n\n{KO_NOTE}\n\n* 알\n\n</details>");
        let en_p =
            format!("* **A**\\\n  Text.\n\nA paragraph.\n\n{EN_NOTE}\n\n* Note\n\n</details>");
        assert!(frag("docs/changes/p.md", "section: 그 밖", &two(&ko_p, &en_p)).is_ok());
        let en_no_p = format!("* **A**\\\n  Text.\n\n{EN_NOTE}\n\n* Note\n\n</details>");
        let e = frag("docs/changes/p.md", "section: 그 밖", &two(&ko_p, &en_no_p)).unwrap_err();
        assert!(
            e.contains("한국어: 항목 · 문단 · 알아 둘 점 접기 / 영어: 항목 · 알아 둘 점 접기"),
            "{e}"
        );
    }

    fn plugin_named(
        folder: &str,
        ko: &str,
        en: &str,
    ) -> (std::path::PathBuf, remedy_sdk::manifest::PluginManifest) {
        let (dir, mut m) = plugin(folder, ko, "linux", "");
        m.name.insert("en".into(), en.into());
        (dir, m)
    }

    /// 영어 2절 — 영어 칸 · 영어 이름(끝의 ' (…)' 한 덩이를 뺀 것) · `### Program` · `### Other`, 차례는 한국어와 같다.
    #[test]
    fn the_english_render_uses_the_english_side_and_names() {
        let plugins = vec![
            plugin_named("a-check-linux", "가 점검 (CVE-1)", "A check (CVE-1)"),
            plugin_named("b-check-linux", "나 점검", "B check"),
        ];
        let frags = vec![
            frag(
                "docs/changes/z.md",
                "section: 그 밖",
                &two("* **배포**", "* **Release**"),
            )
            .unwrap(),
            frag(
                "docs/changes/p.md",
                "section: 프로그램",
                &two("* **엔진**", "* **Engine**"),
            )
            .unwrap(),
            frag(
                "docs/changes/b.md",
                "section: rules\nrules: [b-check-linux]",
                &two("* **나**", "* **B**"),
            )
            .unwrap(),
            frag(
                "docs/changes/a.md",
                "section: rules\nrules: [a-check-linux]",
                &two("* **가**", "* **A**"),
            )
            .unwrap(),
        ];
        assert_eq!(
            render_in(&frags, &plugins, Lang::En).expect("영어"),
            "### A check\n\n* **A**\n\n### B check\n\n* **B**\n\n### Program\n\n* **Engine**\n\n### Other\n\n* **Release**"
        );
        assert_eq!(
            render_in(&frags, &plugins, Lang::Ko).expect("한국어"),
            "### 가 점검\n\n* **가**\n\n### 나 점검\n\n* **나**\n\n### 프로그램\n\n* **엔진**\n\n### 그 밖\n\n* **배포**"
        );
        // 영어 칸이 없는 조각이 하나라도 있으면 영어 2절을 짓지 않는다.
        let mut with_old = frags.clone();
        with_old.push(frag("docs/changes/o.md", "section: 그 밖", "* **옛**").unwrap());
        assert!(render_in(&with_old, &plugins, Lang::En)
            .unwrap_err()
            .contains("o.md: 영어 칸이 없다"));
    }

    /// 작업 트리의 조각은 영어 칸이 있어야 한다(`cargo xtask fragments` 의 1번 검사) — 없는 조각은 까닭을 남기고, 있는
    /// 조각은 지나간다. README 는 조각이 아니다.
    #[test]
    fn a_working_tree_fragment_without_an_english_side_is_refused() {
        let root = std::env::temp_dir().join(format!("xtask-fragments-en-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join(DIR);
        std::fs::create_dir_all(&dir).expect("폴더");
        std::fs::write(dir.join("README.md"), "# 안내\n").expect("README");
        std::fs::write(dir.join("a.md"), "---\nsection: 그 밖\n---\n* **가**\n").expect("a");
        std::fs::write(
            dir.join("b.md"),
            format!("---\nsection: 그 밖\n---\n{}\n", two("* **나**", "* **B**")),
        )
        .expect("b");
        let mut errors = Vec::new();
        let frags = working_fragments(&root, &mut errors).expect("읽기");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            frags.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(),
            [format!("{DIR}/a.md"), format!("{DIR}/b.md")]
        );
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].starts_with(&format!("{DIR}/a.md: 영어 칸이 없다")),
            "{errors:?}"
        );
    }

    /// 업데이트 내역 파일(`cargo xtask views`)은 한국어 칸만 싣는다 — 영어 칸의 글은 한 줄도 들지 않는다.
    #[test]
    fn views_and_the_update_history_carry_only_the_korean_side() {
        let plugins = vec![plugin_named("a-check-linux", "가 점검", "A check")];
        let f = frag(
            "docs/changes/a.md",
            "section: rules\nrules: [a-check-linux]",
            &two(
                &format!("* **가**\\\n  설명.\n\n{KO_NOTE}\n\n* 알\n\n</details>"),
                &format!("* **A**\\\n  Text.\n\n{EN_NOTE}\n\n* Note\n\n</details>"),
            ),
        )
        .unwrap();
        let ko = render(&[f], &plugins).expect("한국어");
        assert!(ko.starts_with("### 가 점검\n\n* **가**"), "{ko}");
        for word in [
            "A check",
            "**A**",
            "Text.",
            "Notes and details",
            "Note",
            EN_MARK,
        ] {
            assert!(
                !ko.contains(word),
                "'{word}' 가 업데이트 내역에 들었다:\n{ko}"
            );
        }
    }

    #[test]
    fn details_and_non_lists_get_a_blank_line() {
        assert_eq!(join_bodies(&["* a", "* b"]), "* a\n* b");
        assert_eq!(
            join_bodies(&[
                "* a\n\n<details>\n<summary>x</summary>\n\ny\n\n</details>",
                "* b"
            ]),
            "* a\n\n<details>\n<summary>x</summary>\n\ny\n\n</details>\n\n* b"
        );
        assert_eq!(join_bodies(&["* a", "설명 문단"]), "* a\n\n설명 문단");
    }
}
