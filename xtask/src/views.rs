//! 하루 한 번 갈아 끼우는 생성물 (2026-11-21 · 목표 remedy_하루30건_대응체계 차례 2 · 칸 ② '출시마다 넣지 않는다').
//!
//! 출시는 태그 나무와 git 만 읽는다 — 그래서 사람이 읽는 아래 여섯 자리는 출시마다 main 에 넣지 않고, 하루 한 번 이 명령이
//! 지어 생성물 PR 하나로 갈아 끼운다(`bash ci/batch.sh views` — 룰 폴더를 건드리지 않아 CI 는 가벼운 길이다).
//!
//! | 자리 | 무엇에서 짓나 |
//! |---|---|
//! | README 네 벌의 *다루는 위협* 표 | 룰 매니페스트(`cargo xtask threats --write` 와 같은 함수) |
//! | README 네 벌의 *위협별 안내* 표 | `docs/위협별-안내.md` 의 절마다 고정 주소 아래 `<!-- 안내 표: <위협> \| <OS> \| <링크 글> [\| <영어 이름>] -->` 줄 |
//! | `docs/업데이트-내역.md` 의 생성 구간 | 공개한 출시마다 그 출시가 새로 실은 조각(`crate::fragments` — 릴리스 본문 2절과 같은 함수) |
//! | `docs/업데이트-내역-지난.md` 의 구간 | 업데이트 내역 본 쪽에서 12개월이 지난 칸(바이트 그대로 옮긴다) |
//! | `docs/threats*.md` 네 벌(전체 목록) | 룰 매니페스트 · 안내 표 줄 — 늘 짓는다(묶음 꼴의 README · 릴리스 본문이 가리키고, 본문의 링크는 main 의 절대 주소라 쪽이 없으면 404 다) |
//! | 하네스 README 의 *머리 줄 하네스* 표 | `testbed/harness/{linux,host}/` 하네스 머리의 `# 하네스 표: <실행 위치> \| <역할>` 줄 |
//!
//! README 의 두 표는 머리 두 줄 빼고 [`threats::LIMIT`] 줄 이하다(목표 S5) — 넘으면 묶은 표와 전체 목록 쪽으로 가는 링크를
//! 넣는다. 업데이트 내역 본 쪽은 최근 12개월이다 — 기준 날은 다시 지은 본 쪽의 가장 새 칸의 날이고(시스템 시계를 쓰지 않는다),
//! 그 1년 전 같은 월-일(자름 날) 이하인 칸은 지난 쪽 맨 위로 옮긴다. 자름 날 이하 출시의 조각은 다시 읽지 않는다.
//!
//! ```text
//! cargo xtask views --check  [--releases <파일>]   생성물이 지금 자료와 같은가(아니면 실패)
//! cargo xtask views --write  [--releases <파일>]   다시 쓴다 — 공개한 조각은 업데이트 내역에 옮겼으니 지운다
//! ```
//!
//! `--releases` 는 공개된 정식 Release 를 **새것부터** 한 줄에 하나 — `<태그>\t<이름>\t<공개 시각 RFC3339>`
//! (`ci/batch.sh views` 가 gh 로 짓는다). 없으면 업데이트 내역 구간은 건너뛰고 그렇게 적는다. 주었는데 출시가 둘 미만이면(빈
//! 파일 포함) 멈춘다 — 칸은 앞 출시와 견줘 지어 그 목록으로는 칸이 하나도 서지 않고, 생성 구간을 통째로 지운 쪽이 검사를 지난다.

use crate::threats::Lang;
use crate::{fragments, gitbase, threats};
use std::path::Path;

pub(crate) const GUIDE: &str = "docs/위협별-안내.md";
/// 전체 목록 쪽(`docs/` 안)에서 안내 문서로 가는 길.
const GUIDE_FROM_DOCS: &str = "위협별-안내.md";
const HISTORY: &str = "docs/업데이트-내역.md";
const HISTORY_OLD: &str = "docs/업데이트-내역-지난.md";
const HARNESS: &str = "testbed/harness/README.md";

const GUIDE_BEGIN: &str = "<!-- guide:begin — `cargo xtask views --write` 가 docs/위협별-안내.md 의 '안내 표' 줄에서 만든다. 손으로 고치지 않는다 -->";
const GUIDE_END: &str = "<!-- guide:end -->";
const CHANGES_BEGIN: &str = "<!-- changes:begin — `cargo xtask views --write` 가 공개한 출시마다 docs/changes/ 의 조각으로 짓는다. 손으로 고치지 않는다 -->";
const CHANGES_END: &str = "<!-- changes:end -->";
const HARNESS_BEGIN: &str = "<!-- harness:begin — `cargo xtask views --write` 가 하네스 머리의 '# 하네스 표:' 줄에서 만든다. 손으로 고치지 않는다 -->";
const HARNESS_END: &str = "<!-- harness:end -->";
const OLD_BEGIN: &str = "<!-- history-old:begin — `cargo xtask views --write` 가 업데이트 내역 본 쪽에서 12개월이 지난 칸을 바이트 그대로 옮겨 맨 위에 넣는다. 손으로 고치지 않는다 -->";
const OLD_END: &str = "<!-- history-old:end -->";
const FULL_NOTE: &str = "<!-- `cargo xtask views --write` 가 룰 매니페스트 · docs/위협별-안내.md 의 '안내 표' 줄에서 짓는다. 손으로 고치지 않는다 -->";

/// 표지 둘 사이(앞 표지의 끝 · 뒤 표지의 시작).
fn between(text: &str, begin: &str, end: &str, file: &str) -> Result<(usize, usize), String> {
    let b = text
        .find(begin)
        .ok_or_else(|| format!("{file} 에 표지가 없다: {begin}"))?;
    let e = text[b..]
        .find(end)
        .map(|i| b + i)
        .ok_or_else(|| format!("{file} 에 끝 표지가 없다: {end}"))?;
    Ok((b + begin.len(), e))
}

/// 안내 문서의 '안내 표' 줄 하나 — 고정 주소 · 위협 이름(한국어) · OS · 링크 글 · 영어 이름(넷째 칸 · 없으면 첫 칸).
struct Marker<'a> {
    id: String,
    name: &'a str,
    os: &'a str,
    text: &'a str,
    name_en: &'a str,
}

/// 벌마다 표지마다의 안내 표 머리와 링크 글(한국어 벌은 표지의 셋째 칸이라 비어 있다).
fn guide_head(lang: Lang) -> (&'static str, &'static str) {
    match lang {
        Lang::Ko => ("| 위협 | OS | 안내 |", ""),
        Lang::En => ("| Threat | OS | Guide |", "Guide (Korean)"),
        Lang::ZhCn => ("| 威胁 | OS | 指南 |", "指南（韩语）"),
        Lang::Ja => ("| 脅威 | OS | ガイド |", "ガイド（韓国語）"),
    }
}

/// 안내 문서의 '안내 표' 줄(절의 고정 주소 바로 아래) — 문서의 차례로.
fn markers(guide: &str) -> Result<Vec<Marker<'_>>, String> {
    let mut anchor: Option<String> = None;
    let mut out = Vec::new();
    for line in guide.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("<a id=\"") {
            anchor = rest.split('"').next().map(str::to_string);
            continue;
        }
        let Some(inner) = t
            .strip_prefix("<!-- 안내 표:")
            .and_then(|r| r.strip_suffix("-->"))
        else {
            continue;
        };
        let cells: Vec<&str> = inner.split('|').map(str::trim).collect();
        if !(3..=4).contains(&cells.len()) || cells.iter().any(|c| c.is_empty()) {
            return Err(format!(
                "{GUIDE} 의 안내 표 줄 '{t}' — '<!-- 안내 표: <위협> | <OS> | <링크 글> [| <영어 이름>] -->' 꼴이다"
            ));
        }
        let id = anchor.take().ok_or_else(|| {
            format!("{GUIDE} 의 안내 표 줄 '{t}' 위에 고정 주소(<a id=…>)가 없다")
        })?;
        out.push(Marker {
            id,
            name: cells[0],
            os: cells[1],
            text: cells[2],
            name_en: cells.get(3).copied().unwrap_or(cells[0]),
        });
    }
    if out.is_empty() {
        return Err(format!("{GUIDE} 에 안내 표 줄이 없다"));
    }
    Ok(out)
}

/// 표지마다 한 줄인 안내 표 — `path` 는 그 표가 선 자리에서 안내 문서로 가는 길(README 는 [`GUIDE`] · 전체 목록 쪽은
/// [`GUIDE_FROM_DOCS`]).
///
/// 안내 문서는 한국어 하나다(번역은 목표 remedy_첫인상 범위 밖). 그래서 영어 · 중국어 · 일본어 벌은 링크 글을 '안내(한국어)'
/// 로 고정하고, 위협 이름은 줄의 넷째 칸(영어 이름)을 쓴다 — 넷째 칸이 없으면 첫 칸 그대로다(첫 칸이 이미 영어인 줄은 적지
/// 않는다).
fn guide_rows(ms: &[Marker], lang: Lang, path: &str) -> String {
    let (head, label) = guide_head(lang);
    let rows: Vec<String> = ms
        .iter()
        .map(|m| {
            let (name, text) = if lang == Lang::Ko {
                (m.name, m.text)
            } else {
                (m.name_en, label)
            };
            format!("| {name} | {} | [{text}]({path}#{}) |", m.os, m.id)
        })
        .collect();
    format!("{head}\n|---|---|---|\n{}\n", rows.join("\n"))
}

/// 묶음 안내 표의 줄 이름 — 한국어 벌은 링크 글(표지의 셋째 칸) 그대로, 다른 벌은 아는 글의 번역이고 모르는 글은 그 벌의
/// 링크 글(한 줄로 합쳐진다).
fn guide_kind(text: &str, lang: Lang) -> &str {
    let known = match text {
        "치료 뒤 할 일" => Some(["After treatment", "清除后要做的事", "駆除後にすること"]),
        "찾았을 때 할 일" => Some([
            "When it is found",
            "发现时要做的事",
            "見つかったときにすること",
        ]),
        "점검 결과 읽기" => {
            Some(["Reading check results", "阅读检查结果", "確認結果の読み方"])
        }
        "쓰는 법 · 한계" => Some(["How to use · limits", "用法 · 限制", "使い方 · 制限"]),
        "쓰는 법" => Some(["How to use", "用法", "使い方"]),
        _ => None,
    };
    let at = match lang {
        Lang::Ko => return text,
        Lang::En => 0,
        Lang::ZhCn => 1,
        Lang::Ja => 2,
    };
    known.map_or(guide_head(lang).1, |k| k[at])
}

/// 링크 글 종류로 묶은 안내 표 — 칸은 그 글을 쓴 표지(위협) 수 · 차례는 처음 나온 차례. 줄이 [`threats::LIMIT`] 를 넘으면 접는다.
fn guide_groups(ms: &[Marker], lang: Lang) -> String {
    let mut groups: Vec<(String, usize)> = Vec::new();
    for m in ms {
        let name = guide_kind(m.text, lang);
        match groups.iter_mut().find(|(n, _)| n == name) {
            Some(g) => g.1 += 1,
            None => groups.push((name.to_string(), 1)),
        }
    }
    let (mut kept, rest) = threats::fold(groups, |g| g.1);
    if !rest.is_empty() {
        kept.push((
            threats::more_label(rest.len(), lang),
            rest.iter().map(|g| g.1).sum(),
        ));
    }
    let head = match lang {
        Lang::Ko => "| 안내 | 위협 수 |",
        Lang::En => "| Guide | Threats |",
        Lang::ZhCn => "| 指南 | 威胁数 |",
        Lang::Ja => "| ガイド | 脅威の数 |",
    };
    let rows: Vec<String> = kept
        .iter()
        .map(|(name, n)| format!("| {name} | {n} |"))
        .collect();
    format!("{head}\n|---|---|\n{}\n", rows.join("\n"))
}

/// README 한 벌의 *위협별 안내* 표 — 안내 문서의 '안내 표' 줄에서. 표지가 [`threats::LIMIT`] 개 이하면 표지마다 한 줄,
/// 넘으면 링크 글 종류로 묶은 표와 전체 목록 쪽의 안내 절로 가는 링크 한 줄.
pub(crate) fn guide_table(guide: &str, lang: Lang) -> Result<String, String> {
    let ms = markers(guide)?;
    if ms.len() <= threats::LIMIT {
        return Ok(format!("\n{}", guide_rows(&ms, lang, GUIDE)));
    }
    let link = match lang {
        Lang::Ko => "위협마다의 안내: [전체 목록]",
        Lang::En => "Guide for each threat: [full list]",
        Lang::ZhCn => "各威胁的指南：[完整列表]",
        Lang::Ja => "脅威ごとのガイド：[全一覧]",
    };
    Ok(format!(
        "\n{}\n{link}({}#guide)\n",
        guide_groups(&ms, lang),
        threats::full_list(lang)
    ))
}

/// 전체 목록 쪽 한 벌 — 룰마다의 위협 표 전부와 표지마다의 안내 표 전부(이 쪽은 `docs/` 안이라 안내 문서로 가는 길이 짧다).
fn full_list_page(
    plugins: &[(std::path::PathBuf, remedy_sdk::manifest::PluginManifest)],
    ms: &[Marker],
    lang: Lang,
) -> String {
    let (title, threats_title, guide_title) = match lang {
        Lang::Ko => ("다루는 위협 — 전체 목록", "다루는 위협", "위협별 안내"),
        Lang::En => (
            "Threats covered — full list",
            "Threats covered",
            "Per-threat guidance",
        ),
        Lang::ZhCn => ("涵盖的威胁 — 完整列表", "涵盖的威胁", "各威胁指南"),
        Lang::Ja => ("対応する脅威 — 全一覧", "対応する脅威", "脅威別ガイド"),
    };
    format!(
        "# {title}\n\n{FULL_NOTE}\n\n<a id=\"threats\"></a>\n\n## {threats_title}\n\n{}\n<a id=\"guide\"></a>\n\n\
         ## {guide_title}\n\n{}",
        threats::table_in(plugins, lang),
        guide_rows(ms, lang, GUIDE_FROM_DOCS)
    )
}

/// 하네스 README 의 *머리 줄 하네스* 표.
fn harness_table(root: &Path) -> Result<String, String> {
    let mut rows = Vec::new();
    for (sub, ext) in [("linux", "sh"), ("host", "ps1")] {
        let dir = root.join("testbed/harness").join(sub);
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(&format!(".{ext}")))
            .collect();
        names.sort();
        for name in names {
            let text = std::fs::read_to_string(dir.join(&name)).unwrap_or_default();
            for line in text.lines().take(60) {
                let Some(rest) = line
                    .trim_start_matches('\u{feff}')
                    .strip_prefix("# 하네스 표:")
                else {
                    continue;
                };
                let cells: Vec<&str> = rest.split('|').map(str::trim).collect();
                if cells.len() != 2 || cells.iter().any(|c| c.is_empty()) {
                    return Err(format!(
                        "testbed/harness/{sub}/{name} 의 '# 하네스 표:' 줄 — '# 하네스 표: <실행 위치> | <역할>' 꼴이다"
                    ));
                }
                rows.push(format!("| `{sub}/{name}` | {} | {} |", cells[0], cells[1]));
                break;
            }
        }
    }
    if rows.is_empty() {
        return Ok("\n아직 없다 — 머리에 `# 하네스 표: <실행 위치> | <역할>` 줄을 단 하네스가 여기 선다.\n".into());
    }
    Ok(format!(
        "\n| 파일 | 실행 위치 | 역할 |\n|---|---|---|\n{}\n",
        rows.join("\n")
    ))
}

/// 공개된 출시 한 줄.
struct Release {
    tag: String,
    engine: String,
    rules: String,
    date: String,
}

/// RFC3339(UTC · `Z`)의 한국 날짜 `YYYY-MM-DD`.
fn kst_date(rfc: &str) -> Option<String> {
    let day = remedy_sdk::utc::day_number(rfc.get(..10)?)?;
    let hh: i64 = rfc.get(11..13)?.parse().ok()?;
    let mm: i64 = rfc.get(14..16)?.parse().ok()?;
    let ss: i64 = rfc.get(17..19)?.parse().ok()?;
    let secs = day * 86_400 + hh * 3600 + mm * 60 + ss + 9 * 3600;
    let (y, m, d, ..) = remedy_sdk::utc::civil(u64::try_from(secs).ok()?);
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

/// Release 이름의 (엔진, 룰). 꼴은 `Program <엔진> · Rules <룰>`(release.yml 의 draft 잡 · 2026-12-06 부터)과 그 전의
/// `프로그램 <엔진> · 룰 <룰>` 둘 다다(두 말을 섞은 이름은 받지 않는다). 룰 버전을 따로 매기기 전의 공개본(1.19.1 까지)은
/// `Program <엔진>` · `프로그램 <엔진>` 뿐이라 둘 다 비워 둔다 — 그 출시는 조각을 쓰지 않아 칸을 짓지 않는다(짓게 되면
/// history_section 이 멈춘다). 그 밖의 꼴은 None — 조용히 비우면 칸이 서야 할 출시에서 머리를 잃는다.
fn release_name(name: &str) -> Option<(String, String)> {
    // 점으로 가른 수가 그 칸 수만큼(엔진 X.Y.Z · 룰 YYYY.MM.DD[.N]).
    let dotted = |s: &str, n: std::ops::RangeInclusive<usize>| {
        let parts: Vec<&str> = s.split('.').collect();
        n.contains(&parts.len())
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    };
    for (program, rules) in [("Program ", " · Rules "), ("프로그램 ", " · 룰 ")] {
        let Some(rest) = name.strip_prefix(program) else {
            continue;
        };
        return match rest.split_once(rules) {
            Some((e, r)) if dotted(e, 3..=3) && dotted(r, 3..=4) => {
                Some((e.to_string(), r.to_string()))
            }
            None if dotted(rest, 3..=3) => Some(Default::default()),
            _ => None,
        };
    }
    None
}

fn releases(text: &str) -> Result<Vec<Release>, String> {
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let cells: Vec<&str> = line.split('\t').collect();
        if cells.len() != 3 {
            return Err(format!(
                "--releases 의 줄 '{line}' — '<태그>\\t<이름>\\t<공개 시각>' 이다"
            ));
        }
        let name = cells[1].trim();
        let (engine, rules) = release_name(name).ok_or_else(|| {
            format!(
                "{} 의 Release 이름 '{name}' 이 'Program <엔진> · Rules <룰>'(옛 꼴 '프로그램 <엔진> · 룰 <룰>') 꼴이 아니다",
                cells[0].trim()
            )
        })?;
        out.push(Release {
            tag: cells[0].trim().to_string(),
            engine,
            rules,
            date: kst_date(cells[2].trim())
                .ok_or_else(|| format!("공개 시각 '{}' 을 읽지 못했다", cells[2]))?,
        });
    }
    Ok(out)
}

/// `--releases` 의 목록 — [`releases`] 에 더해 출시가 둘 이상이어야 한다. 칸은 앞 출시와 견줘 지으므로(`rels.windows(2)`) 빈
/// 목록 · 하나뿐인 목록으로는 칸이 하나도 서지 않아, 그대로 두면 생성 구간을 통째로 지운 쪽을 짓고 그 PR 이 검사를 지나 병합된다.
fn release_list(text: &str) -> Result<Vec<Release>, String> {
    let rels = releases(text)?;
    if rels.len() < 2 {
        return Err(format!(
            "--releases 가 비었거나 하나뿐이다({}줄) — gh release list 를 본다",
            rels.len()
        ));
    }
    Ok(rels)
}

/// 출시 칸의 머리 줄 — 엔진이 바뀐 출시 `## <엔진> · 룰 <룰> — <날>`, 룰만 바뀐 출시 `## 룰 <룰> · 프로그램 <엔진> — <날>`.
/// 룰 버전이 없는 이름(1.19.1 까지)은 None 이다.
fn head_of(rel: &Release) -> Option<String> {
    if rel.engine.is_empty() || rel.rules.is_empty() {
        return None;
    }
    Some(if rel.tag.starts_with("rules-") {
        format!(
            "## 룰 {} · 프로그램 {} — {}",
            rel.rules, rel.engine, rel.date
        )
    } else {
        format!("## {} · 룰 {} — {}", rel.engine, rel.rules, rel.date)
    })
}

/// 출시 하나의 칸 — 그 출시(`new`)가 앞 출시(`old`) 뒤에 새로 실은 조각으로. 조각이 없으면 None.
fn release_entry(root: &Path, new: &Release, old: &Release) -> Result<Option<String>, String> {
    for r in [&new.tag, &old.tag] {
        if !gitbase::exists(root, r) {
            return Err(format!(
                "태그 {r} 가 이 저장소에 없다 — git fetch --tags origin 뒤 다시"
            ));
        }
    }
    if gitbase::ls(root, &new.tag, fragments::DIR)?.is_empty() {
        return Ok(None); // 조각을 쓰기 전의 출시 — 손으로 쓴 칸(얼린 아래쪽)에 있다.
    }
    let frags = fragments::added_between(root, &old.tag, &new.tag)?;
    if frags.is_empty() {
        return Ok(None);
    }
    let head = head_of(new).ok_or_else(|| {
        format!(
            "{} 의 Release 이름에 룰 버전이 없다('Program <엔진> · Rules <룰>' 이 아니다) — 업데이트 내역 칸의 머리를 짓지 못한다",
            new.tag
        )
    })?;
    let plugins = threats::plugins_at(root, &new.tag)?;
    Ok(Some(format!(
        "{head}\n\n{}\n",
        fragments::render(&frags, &plugins)?
    )))
}

/// 공개 목록으로 지은 칸들.
struct Built {
    /// 본 쪽 생성 구간(표지 둘 사이) — 자름 날보다 새 칸만.
    section: String,
    /// 자름 날 이하인데 지난 쪽에 머리 줄이 아직 없는 칸(새것부터) — 지난 쪽 맨 위로 간다.
    aged: Vec<String>,
    /// 기준 날 — 칸이 서는 가장 새 출시의 날(칸이 하나도 없으면 None).
    base: Option<String>,
}

/// 업데이트 내역의 칸 — 조각을 쓴 출시마다(새것부터) 그 출시가 새로 실은 조각으로. 기준 날은 처음 칸이 서는 출시의 날이고,
/// 자름 날 이하 출시 가운데 지난 쪽(`old_page`)에 머리 줄이 있는 것은 조각을 읽지 않고 건너뛴다(짓는 값이 12개월로 묶인다).
fn history_build(root: &Path, rels: &[Release], old_page: &str) -> Result<Built, String> {
    // 목록은 조각을 쓴 첫 출시보다 앞까지 닿아야 한다 — 칸은 앞 출시와 견줘 지으므로 가장 옛 줄에는 칸이 서지 않는다. 그 줄이
    // 조각을 실은 출시면 목록이 잘린 것이고, 그 출시의 칸이 조용히 빠진다(2026-11-21 반박 검토 · 하루 20 ~ 30 출시).
    if let Some(oldest) = rels.last() {
        if gitbase::exists(root, &oldest.tag)
            && gitbase::ls(root, &oldest.tag, fragments::DIR)?
                .iter()
                .any(|p| fragments::is_fragment(p))
        {
            return Err(format!(
                "--releases 의 가장 옛 출시 {} 가 조각을 실었다 — 목록이 잘렸다(조각을 쓰기 전의 출시까지 준다)",
                oldest.tag
            ));
        }
    }
    history_plan(rels, old_page, |new, old| release_entry(root, new, old))
}

/// [`history_build`] 의 판정 — git 없이 시험하도록 칸 짓기를 `entry_of`(출시 `new` 가 앞 출시 `old` 뒤에 새로 실은 칸 · 없으면
/// None · [`release_entry`])로 받는다. 기준 날은 칸이 서는 가장 새 출시의 날이고, 자름 날(그 1년 전 같은 월-일) **이하**인
/// 칸은 본 쪽이 아니라 지난 쪽으로 간다 — 지난 쪽(`old_page`)에 머리 줄이 이미 있으면 짓지 않고 건너뛴다(멱등).
fn history_plan(
    rels: &[Release],
    old_page: &str,
    mut entry_of: impl FnMut(&Release, &Release) -> Result<Option<String>, String>,
) -> Result<Built, String> {
    let moved: std::collections::BTreeSet<&str> =
        entries(old_page).into_iter().map(|(h, _)| h).collect();
    let (mut parts, mut aged) = (Vec::new(), Vec::new());
    let (mut base, mut cut): (Option<String>, Option<String>) = (None, None);
    for pair in rels.windows(2) {
        let (new, old) = (&pair[0], &pair[1]);
        let is_aged = cut.as_deref().is_some_and(|c| new.date.as_str() <= c);
        if is_aged && head_of(new).is_some_and(|h| moved.contains(h.as_str())) {
            continue; // 이미 지난 쪽에 있다.
        }
        let Some(entry) = entry_of(new, old)? else {
            continue;
        };
        if base.is_none() {
            cut = minus_year(&new.date);
            base = Some(new.date.clone());
        }
        if is_aged {
            aged.push(entry);
        } else {
            parts.push(entry);
        }
    }
    Ok(Built {
        section: if parts.is_empty() {
            "\n".into()
        } else {
            format!("\n{}", parts.join("\n"))
        },
        aged,
        base,
    })
}

/// 칸 머리 줄(`## … — YYYY-MM-DD`)의 날.
fn entry_date(line: &str) -> Option<&str> {
    let (_, d) = line.strip_prefix("## ")?.rsplit_once(" — ")?;
    let b = d.as_bytes();
    let ok = b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        });
    ok.then_some(d)
}

/// 글의 칸 머리 줄과 그 날 — 글의 차례로.
fn entries(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .map(str::trim_end)
        .filter_map(|l| entry_date(l).map(|d| (l, d)))
        .collect()
}

/// 자름 날 — 기준 날(`YYYY-MM-DD`)의 1년 전 같은 월-일(연도만 1 뺀다 · 2월 29일은 없는 날이 되지만 문자열로 견주므로 그대로 쓴다).
fn minus_year(date: &str) -> Option<String> {
    let y: u32 = date.get(..4)?.parse().ok()?;
    Some(format!("{:04}{}", y.checked_sub(1)?, date.get(4..)?))
}

/// 칸이 늘어선 글을 (첫 칸 앞의 글, [(날, 칸)]) 으로 가른다 — 칸은 머리 줄부터 다음 머리 줄 앞까지 그대로다.
fn split_entries(text: &str) -> (&str, Vec<(&str, &str)>) {
    let mut starts: Vec<(usize, &str)> = Vec::new();
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if let Some(d) = entry_date(line.trim_end()) {
            starts.push((at, d));
        }
        at += line.len();
    }
    let first = starts.first().map_or(text.len(), |s| s.0);
    let chunks = starts
        .iter()
        .enumerate()
        .map(|(i, &(s, d))| (d, &text[s..starts.get(i + 1).map_or(text.len(), |n| n.0)]))
        .collect();
    (&text[..first], chunks)
}

/// 얼린 칸(`changes:end` 아래) 가운데 자름 날 이하인 것을 뗀다 — (남은 글, 뗀 칸들(원래 차례)). 뗀 칸은 머리 줄부터 본문 끝
/// 까지 바이트 그대로이고 줄바꿈 하나로 끝난다(칸 사이의 빈 줄은 붙이는 쪽이 둔다). 뗀 것이 있으면 남은 글은 줄바꿈 하나로 끝난다.
fn take_aged(region: &str, cut: &str) -> (String, Vec<String>) {
    let (prefix, chunks) = split_entries(region);
    let mut kept = prefix.to_string();
    let mut moved = Vec::new();
    for (date, chunk) in chunks {
        if date <= cut {
            moved.push(format!("{}\n", chunk.trim_end_matches('\n')));
        } else {
            kept.push_str(chunk);
        }
    }
    if !moved.is_empty() {
        kept = format!("{}\n", kept.trim_end_matches('\n'));
    }
    (kept, moved)
}

/// 지난 쪽 구간 맨 위에 칸들(새것부터)을 넣는다 — 칸 사이는 빈 줄 하나(본 쪽 생성 구간과 같은 꼴). 넣을 것이 없으면 그대로다.
fn prepend_old(page: &str, moved: &[String]) -> Result<String, String> {
    if moved.is_empty() {
        return Ok(page.to_string());
    }
    let (s, e) = between(page, OLD_BEGIN, OLD_END, HISTORY_OLD)?;
    let now = &page[s..e];
    let body = now.strip_prefix('\n').unwrap_or(now);
    let mut inner = format!("\n{}", moved.join("\n"));
    if !body.is_empty() {
        inner.push('\n');
        inner.push_str(body);
    }
    Ok(format!("{}{inner}{}", &page[..s], &page[e..]))
}

/// 본 쪽 · 지난 쪽을 다시 짓는다 — 본 쪽 생성 구간을 갈고, 12개월이 지난 칸(지난 쪽에 없던 생성 칸 묶음 뒤에 얼린 칸, 원래
/// 차례)을 본 쪽에서 떼어 지난 쪽 맨 위에 넣는다. 기준 날은 생성 칸의 가장 새 날 · 없으면 얼린 칸의 가장 새 날 · 그것도 없으면
/// 옮기지 않는다.
fn history_pages(main: &str, old_page: &str, built: Built) -> Result<(String, String), String> {
    let main = replace(main, CHANGES_BEGIN, CHANGES_END, HISTORY, &built.section)?;
    let (_, e) = between(&main, CHANGES_BEGIN, CHANGES_END, HISTORY)?;
    let (head, frozen) = main.split_at(e + CHANGES_END.len());
    let base = built
        .base
        .or_else(|| split_entries(frozen).1.first().map(|c| c.0.to_string()));
    let Some(cut) = base.as_deref().and_then(minus_year) else {
        return Ok((main.clone(), prepend_old(old_page, &built.aged)?));
    };
    let (kept, frozen_aged) = take_aged(frozen, &cut);
    let new_main = if frozen_aged.is_empty() {
        main.clone()
    } else {
        format!("{head}{kept}")
    };
    let mut moved = built.aged;
    moved.extend(frozen_aged);
    Ok((new_main, prepend_old(old_page, &moved)?))
}

/// 커밋된 업데이트 내역 두 쪽이 12개월로 갈렸는가 — 본 쪽 칸은 모두 자름 날(본 쪽 가장 새 칸 날의 1년 전)보다 새것 · 지난
/// 쪽 칸은 모두 그 이하 · 본 쪽 다음 지난 쪽을 이으면 날이 새것부터(같은 날 허용) · 머리 줄이 겹치지 않음(두 쪽 사이도 · 한 쪽
/// 안도) · 두 쪽의 표지가 있음(`cargo xtask all` 이 `threats` 에서 부른다).
pub(crate) fn check_history(main: &str, old_page: &str) -> Result<(), String> {
    let fail = |why: String| {
        Err(format!(
            "업데이트 내역이 12개월로 갈리지 않았다 — {why} — bash ci/batch.sh views 가 다시 짓는다"
        ))
    };
    between(main, CHANGES_BEGIN, CHANGES_END, HISTORY)?;
    between(old_page, OLD_BEGIN, OLD_END, HISTORY_OLD)?;
    let (m, o) = (entries(main), entries(old_page));
    // 겹침을 먼저 — 같은 머리 줄은 같은 날이라 뒤의 날 검사가 먼저 잡으면 까닭이 흐려진다. 한 쪽 안의 겹침도 본다(같은 칸을
    // 두 번 옮기거나 지으면 두 쪽 사이가 아니라 한 쪽 안에 겹친다).
    let mut seen: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for (file, list) in [(HISTORY, &m), (HISTORY_OLD, &o)] {
        for &(h, _) in list.iter() {
            if let Some(first) = seen.insert(h, file) {
                return fail(if first == file {
                    format!("머리 줄 '{h}' 가 {file} 에 두 번 있다")
                } else {
                    format!("머리 줄 '{h}' 가 두 쪽에 다 있다")
                });
            }
        }
    }
    if let Some(newest) = m.iter().map(|e| e.1).max() {
        let cut = minus_year(newest)
            .ok_or_else(|| format!("{HISTORY} 의 날 '{newest}' 을 읽지 못했다"))?;
        if let Some((h, _)) = m.iter().find(|e| e.1 <= cut.as_str()) {
            return fail(format!(
                "{HISTORY} 의 '{h}' 가 12개월이 지났다(가장 새 칸 {newest} · 자름 날 {cut})"
            ));
        }
        if let Some((h, _)) = o.iter().find(|e| e.1 > cut.as_str()) {
            return fail(format!("{HISTORY_OLD} 의 '{h}' 가 자름 날 {cut} 보다 새다"));
        }
    }
    let all: Vec<&(&str, &str)> = m.iter().chain(o.iter()).collect();
    if let Some(w) = all.windows(2).find(|w| w[0].1 < w[1].1) {
        return fail(format!(
            "'{}' 다음에 더 새 칸 '{}' 이 있다(본 쪽 다음 지난 쪽이 새것부터여야 한다)",
            w[0].0, w[1].0
        ));
    }
    Ok(())
}

/// 저장소의 업데이트 내역 두 쪽을 [`check_history`] 로 본다.
pub(crate) fn history_check(root: &Path) -> Result<(), String> {
    let read = |f: &str| std::fs::read_to_string(root.join(f)).map_err(|e| format!("{f}: {e}"));
    check_history(&read(HISTORY)?, &read(HISTORY_OLD)?)
}

/// 고칠 파일 하나 — 지금 내용(None 은 파일이 없음 — 전체 목록 쪽을 처음 지을 때)과 지은 내용.
struct View {
    file: &'static str,
    now: Option<String>,
    want: String,
}

impl View {
    /// 이미 있는 파일.
    fn new(file: &'static str, now: String, want: String) -> View {
        View {
            file,
            now: Some(now),
            want,
        }
    }

    fn stale(&self) -> bool {
        self.now.as_deref() != Some(self.want.as_str())
    }

    /// 낡음 목록의 이름 — 파일이 없으면 그 까닭을 붙인다.
    fn label(&self) -> String {
        match self.now {
            None => format!("{}(있어야 하는데 없다)", self.file),
            Some(_) => self.file.to_string(),
        }
    }
}

fn replace(text: &str, begin: &str, end: &str, file: &str, inner: &str) -> Result<String, String> {
    let (s, e) = between(text, begin, end, file)?;
    Ok(format!("{}{inner}{}", &text[..s], &text[e..]))
}

pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let write = args.iter().any(|a| a == "--write");
    let check = args.iter().any(|a| a == "--check");
    if write == check {
        return Err("cargo xtask views --check | --write [--releases <파일>]".into());
    }
    let rels = match args.iter().position(|a| a == "--releases") {
        Some(i) => {
            let p = args.get(i + 1).ok_or("--releases <파일>")?;
            Some(release_list(
                &std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?,
            )?)
        }
        None => None,
    };

    let read = |f: &str| std::fs::read_to_string(root.join(f)).map_err(|e| format!("{f}: {e}"));
    let plugins = threats::plugins(root)?;

    // README 네 벌 — 벌마다 두 표를 한 번에.
    let guide = read(GUIDE)?;
    let mut views = Vec::new();
    for &(file, lang) in threats::READMES {
        let readme = read(file)?;
        let want = threats::replace(&readme, file, &threats::readme_table(&plugins, lang))?;
        let want = replace(
            &want,
            GUIDE_BEGIN,
            GUIDE_END,
            file,
            &guide_table(&guide, lang)?,
        )?;
        views.push(View::new(file, readme, want));
    }

    // 전체 목록 쪽 네 벌 — README 의 표를 묶지 않을 때도 늘 짓는다. 묶음 꼴의 릴리스 본문이 main 의 이 쪽을 절대 주소로
    // 가리켜, 쪽이 없으면(지우거나 · 처음 넘는 출시 때 아직 없으면) 공개된 본문의 링크가 404 가 된다.
    let ms = markers(&guide)?;
    for &(_, lang) in threats::READMES {
        let file = threats::full_list(lang);
        views.push(View {
            file,
            now: if root.join(file).exists() {
                Some(read(file)?)
            } else {
                None
            },
            want: full_list_page(&plugins, &ms, lang),
        });
    }

    let harness = read(HARNESS)?;
    let harness_want = replace(
        &harness,
        HARNESS_BEGIN,
        HARNESS_END,
        HARNESS,
        &harness_table(root)?,
    )?;
    views.push(View::new(HARNESS, harness, harness_want));

    match &rels {
        Some(rels) => {
            let history = read(HISTORY)?;
            let old_page = read(HISTORY_OLD)?;
            let built = history_build(root, rels, &old_page)?;
            let (main_want, old_want) = history_pages(&history, &old_page, built)?;
            views.push(View::new(HISTORY, history, main_want));
            views.push(View::new(HISTORY_OLD, old_page, old_want));
        }
        None => println!(
            "views: --releases 가 없어 업데이트 내역 구간은 건너뛰었다(ci/batch.sh views 가 준다)"
        ),
    }

    let made = views.len();
    let stale: Vec<&View> = views.iter().filter(|v| v.stale()).collect();
    if check {
        if stale.is_empty() {
            println!("views OK — 생성물 {made}곳이 지금 자료와 같다");
            return Ok(());
        }
        return Err(format!(
            "생성물이 낡았다: {} — bash ci/batch.sh views 가 갈아 끼운다",
            stale
                .iter()
                .map(|v| v.label())
                .collect::<Vec<_>>()
                .join(" · ")
        ));
    }
    for v in &stale {
        std::fs::write(root.join(v.file), &v.want).map_err(|e| format!("{}: {e}", v.file))?;
        println!("views 갱신 — {}", v.file);
    }

    // 공개한 조각은 업데이트 내역에 옮겼다 — 지금 Latest 의 트리에 있는 조각을 지운다. 다음 출시는 'Latest 의 트리에
    // 없고 그 태그에 있는 조각' 을 고르므로 지운 것은 다시 실리지 않는다(지난 출시의 칸은 그 태그의 트리에서 다시 짓는다).
    if let Some(latest) = rels.as_ref().and_then(|r| r.first()) {
        let mut gone = 0;
        for path in gitbase::ls(root, &latest.tag, fragments::DIR)? {
            if path.ends_with(".md") && !path.ends_with("/README.md") && root.join(&path).is_file()
            {
                std::fs::remove_file(root.join(&path)).map_err(|e| format!("{path}: {e}"))?;
                gone += 1;
            }
        }
        if gone > 0 {
            println!(
                "views: {} 에 실린 조각 {gone}개를 지웠다(업데이트 내역에 옮겼다)",
                latest.tag
            );
        }
    }
    if stale.is_empty() {
        println!("views OK — 생성물 {made}곳이 이미 같다");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_guide_table_comes_from_the_marker_lines() {
        let g = "# 안내\n\n<a id=\"cwpdoor\"></a>\n<!-- 안내 표: CWPdoor (Control Web Panel) | Linux | 치료 뒤 할 일 -->\n\n## CWPdoor\n\n\
                 <a id=\"log4j\"></a>\n<!-- 안내 표: Log4j | Windows · Linux | 점검 결과 읽기 -->\n";
        let t = guide_table(g, Lang::Ko).expect("표");
        assert_eq!(
            t,
            "\n| 위협 | OS | 안내 |\n|---|---|---|\n\
             | CWPdoor (Control Web Panel) | Linux | [치료 뒤 할 일](docs/위협별-안내.md#cwpdoor) |\n\
             | Log4j | Windows · Linux | [점검 결과 읽기](docs/위협별-안내.md#log4j) |\n"
        );
        assert!(guide_table("<!-- 안내 표: x | y | z -->", Lang::Ko)
            .unwrap_err()
            .contains("고정 주소"));
        assert!(
            guide_table("<a id=\"a\"></a>\n<!-- 안내 표: x | y -->", Lang::En)
                .unwrap_err()
                .contains("꼴")
        );
        assert!(guide_table(
            "<a id=\"a\"></a>\n<!-- 안내 표: x | y | z | w | v -->",
            Lang::En
        )
        .unwrap_err()
        .contains("꼴"));
    }

    /// 영어 · 중국어 · 일본어 벌 — 이름은 넷째 칸(없으면 첫 칸) · 링크 글은 '안내(한국어)' · 주소는 같은 고정 주소.
    #[test]
    fn other_languages_use_the_english_name_and_a_korean_guide_label() {
        let g = "<a id=\"nfs2root\"></a>\n\
                 <!-- 안내 표: Linux 커널 NFS 서버 — NFS2ROOT | Linux | 점검 결과 읽기 | Linux kernel NFS server — NFS2ROOT -->\n\
                 <a id=\"log4j\"></a>\n<!-- 안내 표: Log4j | Windows · Linux | 점검 결과 읽기 -->\n";
        assert_eq!(
            guide_table(g, Lang::En).expect("영어"),
            "\n| Threat | OS | Guide |\n|---|---|---|\n\
             | Linux kernel NFS server — NFS2ROOT | Linux | [Guide (Korean)](docs/위협별-안내.md#nfs2root) |\n\
             | Log4j | Windows · Linux | [Guide (Korean)](docs/위협별-안내.md#log4j) |\n"
        );
        assert!(guide_table(g, Lang::ZhCn)
            .expect("중국어")
            .contains("| Linux kernel NFS server — NFS2ROOT | Linux | [指南（韩语）](docs/위협별-안내.md#nfs2root) |"));
        assert!(guide_table(g, Lang::Ja).expect("일본어").contains(
            "| Log4j | Windows · Linux | [ガイド（韓国語）](docs/위협별-안내.md#log4j) |"
        ));
        // 한국어 벌은 넷째 칸을 쓰지 않는다.
        assert!(guide_table(g, Lang::Ko)
            .expect("한국어")
            .contains("| Linux 커널 NFS 서버 — NFS2ROOT | Linux | [점검 결과 읽기]"));
    }

    /// 시험용 안내 문서 — 표지 `n` 개, 링크 글은 `text(i)`.
    fn guide_of(n: usize, text: impl Fn(usize) -> String) -> String {
        (0..n)
            .map(|i| {
                format!(
                    "<a id=\"t{i:02}\"></a>\n<!-- 안내 표: 위협 {i:02} | Linux | {} | Threat {i:02} -->\n\n## 위협 {i:02}\n\n",
                    text(i)
                )
            })
            .collect()
    }

    /// 표의 몸 줄마다 칸들.
    fn body(t: &str) -> Vec<Vec<String>> {
        t.lines()
            .filter(|l| l.starts_with('|'))
            .skip(2)
            .map(|l| {
                l.trim_matches('|')
                    .split('|')
                    .map(|c| c.trim().to_string())
                    .collect()
            })
            .collect()
    }

    /// 표지가 25개 이하면 표지마다 한 줄(지금 꼴 그대로) — 26개부터 링크 글 종류로 묶는다.
    #[test]
    fn the_guide_table_groups_from_26_markers() {
        let known = [
            "치료 뒤 할 일",
            "찾았을 때 할 일",
            "점검 결과 읽기",
            "쓰는 법 · 한계",
            "쓰는 법",
            "모르는 글",
        ];
        let text = |i: usize| known[i % known.len()].to_string();
        let fits = guide_of(threats::LIMIT, text);
        for lang in [Lang::Ko, Lang::En, Lang::ZhCn, Lang::Ja] {
            let ms = markers(&fits).expect("표지");
            assert_eq!(
                guide_table(&fits, lang).expect("표"),
                format!("\n{}", guide_rows(&ms, lang, GUIDE))
            );
            assert_eq!(
                threats::body_lines(&guide_table(&fits, lang).expect("표")),
                25
            );
        }

        let over = guide_of(threats::LIMIT + 1, text);
        let ko = guide_table(&over, Lang::Ko).expect("한국어");
        assert!(ko.starts_with("\n| 안내 | 위협 수 |\n|---|---|\n"), "{ko}");
        // 26 = 6 × 4 + 2 — 앞 두 글이 하나씩 더 있다.
        assert_eq!(
            body(&ko),
            [
                ["치료 뒤 할 일", "5"],
                ["찾았을 때 할 일", "5"],
                ["점검 결과 읽기", "4"],
                ["쓰는 법 · 한계", "4"],
                ["쓰는 법", "4"],
                ["모르는 글", "4"],
            ]
        );
        assert!(
            ko.ends_with("|\n\n위협마다의 안내: [전체 목록](docs/threats.ko.md#guide)\n"),
            "{ko}"
        );
        // 다른 벌은 번역 — 모르는 글은 그 벌의 링크 글 한 줄로 합친다.
        let en = guide_table(&over, Lang::En).expect("영어");
        assert!(en.starts_with("\n| Guide | Threats |\n|---|---|\n"), "{en}");
        assert_eq!(
            body(&en),
            [
                ["After treatment", "5"],
                ["When it is found", "5"],
                ["Reading check results", "4"],
                ["How to use · limits", "4"],
                ["How to use", "4"],
                ["Guide (Korean)", "4"],
            ]
        );
        assert!(en.ends_with("\n\nGuide for each threat: [full list](docs/threats.md#guide)\n"));
        let zh = guide_table(&over, Lang::ZhCn).expect("중국어");
        assert_eq!(body(&zh)[0], ["清除后要做的事", "5"]);
        assert_eq!(body(&zh)[3], ["用法 · 限制", "4"]);
        assert!(zh.ends_with("\n\n各威胁的指南：[完整列表](docs/threats.zh-CN.md#guide)\n"));
        let ja = guide_table(&over, Lang::Ja).expect("일본어");
        assert_eq!(body(&ja)[1], ["見つかったときにすること", "5"]);
        assert_eq!(body(&ja)[5], ["ガイド（韓国語）", "4"]);
        assert!(ja.ends_with("\n\n脅威ごとのガイド：[全一覧](docs/threats.ja.md#guide)\n"));

        // 모르는 글이 여럿이면 다른 벌에서는 한 줄이다 — 한국어 벌은 글마다 한 줄.
        let mixed = guide_of(30, |i| {
            if i < 26 {
                "점검 결과 읽기".into()
            } else {
                format!("새 글 {i}")
            }
        });
        assert_eq!(
            body(&guide_table(&mixed, Lang::Ko).expect("한국어")).len(),
            5
        );
        assert_eq!(
            body(&guide_table(&mixed, Lang::En).expect("영어")),
            [["Reading check results", "26"], ["Guide (Korean)", "4"]]
        );
    }

    /// 링크 글 종류가 25를 넘으면 접는다 — 위협 수가 큰 24줄(같으면 앞 차례) + '그 밖 N개'.
    #[test]
    fn the_guide_table_folds_over_25_kinds() {
        // 40개 · 글 30가지 — 글 0 ~ 9 는 둘씩, 10 ~ 29 는 하나씩.
        let g = guide_of(40, |i| format!("글 {:02}", i % 30));
        let t = guide_table(&g, Lang::Ko).expect("표");
        let rows = body(&t);
        assert_eq!(rows.len(), threats::LIMIT, "{t}");
        let names: Vec<String> = (0..24).map(|k| format!("글 {k:02}")).collect();
        assert_eq!(
            rows[..24].iter().map(|r| r[0].clone()).collect::<Vec<_>>(),
            names
        );
        assert_eq!(rows[24], ["그 밖 6개", "6"]);
        assert_eq!(
            rows.iter()
                .map(|r| r[1].parse::<usize>().expect("수"))
                .sum::<usize>(),
            40
        );
        // 영어 벌은 모두 모르는 글이라 한 줄이다(접지 않는다).
        assert_eq!(
            body(&guide_table(&g, Lang::En).expect("영어")),
            [["Guide (Korean)", "40"]]
        );
    }

    /// 전체 목록 쪽은 `docs/` 안이라 안내 문서로 가는 길이 `위협별-안내.md#…` 다 — 두 절의 고정 주소가 README 의 링크를 받는다.
    #[test]
    fn the_full_list_page_links_the_guide_from_docs() {
        let g = "<a id=\"cwpdoor\"></a>\n<!-- 안내 표: CWPdoor | Linux | 치료 뒤 할 일 -->\n";
        let ms = markers(g).expect("표지");
        let ko = full_list_page(&[], &ms, Lang::Ko);
        assert!(
            ko.starts_with(&format!(
                "# 다루는 위협 — 전체 목록\n\n{FULL_NOTE}\n\n<a id=\"threats\"></a>\n\n## 다루는 위협\n\n| 룰 | 하는 일 |"
            )),
            "{ko}"
        );
        assert!(
            ko.ends_with(
                "|---|---|---|---|---|\n\n<a id=\"guide\"></a>\n\n## 위협별 안내\n\n| 위협 | OS | 안내 |\n|---|---|---|\n\
                 | CWPdoor | Linux | [치료 뒤 할 일](위협별-안내.md#cwpdoor) |\n"
            ),
            "{ko}"
        );
        assert!(!ko.contains("](docs/위협별-안내.md#"), "{ko}");
        for (lang, title, link) in [
            (
                Lang::En,
                "# Threats covered — full list\n",
                "[Guide (Korean)](위협별-안내.md#cwpdoor)",
            ),
            (
                Lang::ZhCn,
                "# 涵盖的威胁 — 完整列表\n",
                "[指南（韩语）](위협별-안내.md#cwpdoor)",
            ),
            (
                Lang::Ja,
                "# 対応する脅威 — 全一覧\n",
                "[ガイド（韓国語）](위협별-안내.md#cwpdoor)",
            ),
        ] {
            let p = full_list_page(&[], &ms, lang);
            assert!(p.starts_with(title), "{p}");
            assert!(p.contains(link), "{p}");
            assert!(p.contains("<a id=\"threats\"></a>") && p.contains("<a id=\"guide\"></a>"));
        }
    }

    #[test]
    fn the_cut_day_is_one_year_back_by_string() {
        assert_eq!(minus_year("2026-12-10").as_deref(), Some("2025-12-10"));
        assert_eq!(minus_year("2027-01-01").as_deref(), Some("2026-01-01"));
        // 윤일 — 연도만 뺀 없는 날이지만 문자열로 견주어 2월 28일까지가 지났고 3월 1일부터가 남는다.
        let leap = minus_year("2028-02-29").expect("윤일");
        assert_eq!(leap, "2027-02-29");
        assert!("2027-02-28" <= leap.as_str() && "2027-03-01" > leap.as_str());
        assert_eq!(minus_year("x"), None);
        assert_eq!(entry_date("## 1.0.0 — 2026-11-06"), Some("2026-11-06"));
        assert_eq!(
            entry_date("## 룰 2026.12.10.2 · 프로그램 1.35.0 — 2026-12-10"),
            Some("2026-12-10")
        );
        for no in [
            "### 프로그램",
            "## 1.0.0 — 2026-11-6",
            "# 업데이트 내역",
            "## 1.0.0 - 2026-11-06",
        ] {
            assert_eq!(entry_date(no), None, "{no}");
        }
    }

    const FROZEN: &str = "\n## C — 2026-11-21\n\nc 본문\n\n### 소제목\n\n- c\n\n## B — 2026-11-10\n\nb 본문\n\n## A — 2026-11-06\n\n- a\n";

    #[test]
    fn aged_frozen_entries_are_taken_byte_for_byte() {
        let (prefix, chunks) = split_entries(FROZEN);
        assert_eq!(prefix, "\n");
        assert_eq!(
            chunks.iter().map(|c| c.0).collect::<Vec<_>>(),
            ["2026-11-21", "2026-11-10", "2026-11-06"]
        );
        let (kept, moved) = take_aged(FROZEN, "2026-11-10");
        assert_eq!(kept, "\n## C — 2026-11-21\n\nc 본문\n\n### 소제목\n\n- c\n");
        assert_eq!(
            moved,
            [
                "## B — 2026-11-10\n\nb 본문\n",
                "## A — 2026-11-06\n\n- a\n"
            ]
        );
        // 자름 날보다 새것뿐이면 그대로다.
        let (same, none) = take_aged(FROZEN, "2026-11-05");
        assert_eq!(same, FROZEN);
        assert!(none.is_empty());
        // 모두 지났으면 표지 뒤에 줄바꿈 하나만 남는다.
        let (empty, all) = take_aged(FROZEN, "2026-12-31");
        assert_eq!(empty, "\n");
        assert_eq!(all.len(), 3);
    }

    fn old_page(inner: &str) -> String {
        format!("# 지난 업데이트 내역\n\n안내.\n\n{OLD_BEGIN}{inner}{OLD_END}\n")
    }

    #[test]
    fn moved_entries_go_on_top_of_the_old_page() {
        let empty = old_page("\n");
        assert_eq!(prepend_old(&empty, &[]).expect("그대로"), empty);
        let once = prepend_old(
            &empty,
            &[
                "## B — 2026-11-10\n\nb\n".into(),
                "## A — 2026-11-06\n\na\n".into(),
            ],
        )
        .expect("처음");
        assert_eq!(
            once,
            old_page("\n## B — 2026-11-10\n\nb\n\n## A — 2026-11-06\n\na\n")
        );
        let twice = prepend_old(&once, &["## C — 2026-11-21\n\nc\n".into()]).expect("다음");
        assert_eq!(
            twice,
            old_page(
                "\n## C — 2026-11-21\n\nc\n\n## B — 2026-11-10\n\nb\n\n## A — 2026-11-06\n\na\n"
            )
        );
        assert!(prepend_old("표지 없음", &["## C — 2026-11-21\n".into()])
            .unwrap_err()
            .contains("표지가 없다"));
    }

    fn main_page(section: &str, frozen: &str) -> String {
        format!("# 업데이트 내역\n\n머리.\n\n{CHANGES_BEGIN}{section}{CHANGES_END}{frozen}")
    }

    /// 다시 지은 본 쪽에서 기준 날을 잡아 12개월이 지난 칸(지난 쪽에 없던 생성 칸 묶음 → 얼린 칸)을 지난 쪽 맨 위로 옮긴다.
    #[test]
    fn the_pages_split_at_twelve_months() {
        let main = main_page("\n옛 구간\n", FROZEN);
        // 기준 날 2027-11-15 → 자름 날 2026-11-15: 얼린 B · A 가 옮겨 가고 C 는 남는다.
        let built = Built {
            section: "\n## E — 2027-11-15\n\ne\n".into(),
            aged: vec!["## D — 2026-11-14\n\nd\n".into()],
            base: Some("2027-11-15".into()),
        };
        let (m, o) = history_pages(&main, &old_page("\n"), built).expect("두 쪽");
        assert_eq!(
            m,
            main_page(
                "\n## E — 2027-11-15\n\ne\n",
                "\n## C — 2026-11-21\n\nc 본문\n\n### 소제목\n\n- c\n"
            )
        );
        assert_eq!(
            o,
            old_page("\n## D — 2026-11-14\n\nd\n\n## B — 2026-11-10\n\nb 본문\n\n## A — 2026-11-06\n\n- a\n")
        );
        check_history(&m, &o).expect("옮긴 뒤 검사가 지난다");

        // 생성 칸이 없으면 얼린 칸의 가장 새 날이 기준 — 12개월 안이면 본 쪽은 바이트까지 그대로다.
        let still = Built {
            section: "\n옛 구간\n".into(),
            aged: Vec::new(),
            base: None,
        };
        let (m, o) = history_pages(&main, &old_page("\n"), still).expect("그대로");
        assert_eq!(m, main);
        assert_eq!(o, old_page("\n"));
        // 칸이 하나도 없으면 옮기지 않는다.
        let bare = main_page("\n", "\n");
        let none = Built {
            section: "\n".into(),
            aged: Vec::new(),
            base: None,
        };
        assert_eq!(
            history_pages(&bare, &old_page("\n"), none).expect("빈 쪽"),
            (bare.clone(), old_page("\n"))
        );
    }

    #[test]
    fn the_history_check_catches_a_bad_split() {
        let good_main = main_page(
            "\n## 2 — 2027-12-01\n\nx\n\n## 1 — 2027-12-01\n\nx\n",
            "\n## 0 — 2026-12-02\n\nx\n",
        );
        let good_old = old_page("\n## -1 — 2026-12-01\n\nx\n\n## -2 — 2026-12-01\n\nx\n");
        check_history(&good_main, &good_old).expect("같은 날은 이어도 된다");
        check_history(&good_main, &old_page("\n")).expect("지난 쪽이 비어도 된다");

        let fails = |main: &str, old: &str, why: &str| {
            let e = check_history(main, old).expect_err(why);
            assert!(e.contains(why), "{e}");
            assert!(e.contains("bash ci/batch.sh views"), "{e}");
        };
        // 12개월이 지난 칸이 본 쪽에 남았다.
        fails(
            &main_page("\n## 2 — 2027-12-01\n\nx\n", "\n## 0 — 2026-12-01\n\nx\n"),
            &old_page("\n"),
            "12개월이 지났다",
        );
        // 지난 쪽에 자름 날보다 새 칸.
        fails(
            &good_main,
            &old_page("\n## -1 — 2026-12-05\n\nx\n"),
            "보다 새다",
        );
        // 머리 줄이 두 쪽에 다 있다.
        fails(
            &good_main,
            &old_page("\n## 0 — 2026-12-02\n\nx\n"),
            "두 쪽에 다 있다",
        );
        // 한 쪽 안에서 겹친다 — 같은 날이라 차례 검사는 지나던 것.
        fails(
            &main_page(
                "\n## 2 — 2027-12-01\n\nx\n\n## 2 — 2027-12-01\n\ny\n",
                "\n## 0 — 2026-12-02\n\nx\n",
            ),
            &good_old,
            &format!("'## 2 — 2027-12-01' 가 {HISTORY} 에 두 번 있다"),
        );
        fails(
            &good_main,
            &old_page("\n## -1 — 2026-12-01\n\nx\n\n## -1 — 2026-12-01\n\ny\n"),
            &format!("'## -1 — 2026-12-01' 가 {HISTORY_OLD} 에 두 번 있다"),
        );
        // 차례가 어긋났다 — 본 쪽 안 · 두 쪽 사이.
        fails(
            &main_page("\n## 1 — 2027-11-01\n\nx\n\n## 2 — 2027-12-01\n\nx\n", "\n"),
            &old_page("\n"),
            "새것부터",
        );
        fails(
            &good_main,
            &old_page("\n## -2 — 2026-11-01\n\nx\n\n## -1 — 2026-11-30\n\nx\n"),
            "새것부터",
        );
        // 표지가 없다.
        assert!(check_history(&good_main, "# 지난 업데이트 내역\n")
            .unwrap_err()
            .contains("표지가 없다"));
        assert!(check_history("# 업데이트 내역\n", &good_old)
            .unwrap_err()
            .contains("표지가 없다"));
    }

    /// 시험용 출시 — 룰만 바뀐 출시(`rules-<룰>`)의 이름 · 날.
    fn rel(rules: &str, date: &str) -> Release {
        Release {
            tag: format!("rules-{rules}"),
            engine: "1.35.0".into(),
            rules: rules.into(),
            date: date.into(),
        }
    }

    /// 시험용 칸 짓기 — `with` 에 든 태그의 출시만 칸이 선다(머리 줄 + 그 태그 한 줄).
    fn entry_if(with: &[&str], new: &Release) -> Option<String> {
        with.contains(&new.tag.as_str())
            .then(|| format!("{}\n\n- {}\n", head_of(new).expect("머리"), new.tag))
    }

    /// 첫 실행은 자름 날 이하 생성 칸(본 쪽에 한 번도 실리지 않은 칸 포함)을 지난 쪽으로 보내고, 그 결과의 지난 쪽으로 다시 돌면
    /// 옮길 것이 없고 본 쪽 구간 · 두 쪽이 그대로다(멱등). 가장 새 출시에 칸이 없으면 기준 날은 칸이 서는 출시의 날이다.
    #[test]
    fn the_history_plan_moves_aged_entries_once() {
        let rels = [
            rel("2027.11.20", "2027-11-20"),   // 0 — 칸 없음(기준 날이 아니다)
            rel("2027.11.15", "2027-11-15"),   // 1 — 기준 날 · 자름 날 2026-11-15
            rel("2027.01.10", "2027-01-10"),   // 2 — 본 쪽
            rel("2026.11.16", "2026-11-16"),   // 3 — 자름 날 다음 날: 본 쪽
            rel("2026.11.15.2", "2026-11-15"), // 4 — 자름 날: 지난 쪽
            rel("2026.11.15", "2026-11-15"),   // 5 — 같은 날 두 번째 칸: 지난 쪽
            rel("2026.10.01", "2026-10-01"),   // 6 — 본 쪽에 실린 적 없는 칸: 지난 쪽
            Release {
                tag: "v1.19.1".into(),
                engine: String::new(),
                rules: String::new(),
                date: "2026-09-15".into(),
            }, // 7 — 조각을 쓰기 전의 출시(칸은 얼린 쪽에 있다)
        ];
        let with: Vec<&str> = rels[1..7].iter().map(|r| r.tag.as_str()).collect();
        let e = |i: usize| entry_if(&with, &rels[i]).expect("칸");
        let frozen = "\n## 1.19.1 — 2026-09-15\n\n- 얼린 칸\n";
        let main0 = main_page("\n옛 구간\n", frozen);
        assert!(!main0.contains(&e(6)), "본 쪽에 실린 적 없는 칸이어야 한다");
        let old0 = old_page("\n");

        let mut calls = Vec::new();
        let built = history_plan(&rels, &old0, |new, _| {
            calls.push(new.tag.clone());
            Ok(entry_if(&with, new))
        })
        .expect("첫 실행");
        assert_eq!(calls.len(), 7, "{calls:?}");
        assert_eq!(built.base.as_deref(), Some("2027-11-15"));
        let section = format!("\n{}\n{}\n{}", e(1), e(2), e(3));
        assert_eq!(built.section, section);
        assert_eq!(built.aged, [e(4), e(5), e(6)]);
        let (main1, old1) = history_pages(&main0, &old0, built).expect("첫 두 쪽");
        assert_eq!(main1, main_page(&section, "\n"));
        assert_eq!(
            old1,
            old_page(&format!(
                "\n{}\n{}\n{}\n{}",
                e(4),
                e(5),
                e(6),
                frozen.trim_start_matches('\n')
            ))
        );
        check_history(&main1, &old1).expect("옮긴 뒤 검사가 지난다");

        let mut again = Vec::new();
        let built = history_plan(&rels, &old1, |new, _| {
            again.push(new.tag.clone());
            Ok(entry_if(&with, new))
        })
        .expect("두 번째 실행");
        assert!(built.aged.is_empty(), "옮길 것이 남았다: {:?}", built.aged);
        assert_eq!(built.section, section);
        // 지난 쪽에 이미 있는 셋은 짓지 않는다(조각을 다시 읽지 않는다).
        assert_eq!(
            again,
            [
                "rules-2027.11.20",
                "rules-2027.11.15",
                "rules-2027.01.10",
                "rules-2026.11.16"
            ]
        );
        assert_eq!(
            history_pages(&main1, &old1, built).expect("두 번째 두 쪽"),
            (main1.clone(), old1.clone())
        );
    }

    /// 자름 날 그날의 칸은 지난 쪽이고 하루 뒤는 본 쪽이다 — 판정의 `<=` 를 `<` 로 바꾸면 이 시험이 깨진다.
    #[test]
    fn an_entry_on_the_cut_day_is_aged() {
        let rels = [
            rel("2027.11.15", "2027-11-15"),
            rel("2026.11.16", "2026-11-16"),
            rel("2026.11.15", "2026-11-15"),
            rel("2026.11.14", "2026-11-14"),
        ];
        let all: Vec<&str> = rels.iter().map(|r| r.tag.as_str()).collect();
        let e = |i: usize| entry_if(&all, &rels[i]).expect("칸");
        let built =
            history_plan(&rels, &old_page("\n"), |new, _| Ok(entry_if(&all, new))).expect("판정");
        assert_eq!(built.base.as_deref(), Some("2027-11-15"));
        assert_eq!(built.section, format!("\n{}\n{}", e(0), e(1)));
        assert_eq!(built.aged, [e(2)]);
    }

    /// `--releases` 가 비었거나 하나뿐이면 멈춘다 — 칸이 하나도 서지 않아 생성 구간을 통째로 지우는 길을 막는다.
    #[test]
    fn fewer_than_two_releases_stop() {
        let one = "rules-2026.12.07\tProgram 1.34.0 · Rules 2026.12.07\t2026-12-07T01:00:00Z\n";
        for text in ["", "\n\n", one] {
            let e = release_list(text)
                .err()
                .unwrap_or_else(|| panic!("'{text}' 를 받았다"));
            assert!(e.contains("--releases 가 비었거나 하나뿐이다"), "{e}");
            assert!(e.contains("gh release list"), "{e}");
        }
        let two =
            format!("{one}v1.34.0\tProgram 1.34.0 · Rules 2026.12.06.2\t2026-12-06T10:00:00Z\n");
        assert_eq!(release_list(&two).expect("둘").len(), 2);
    }

    #[test]
    fn a_release_line_reads_name_and_kst_date() {
        let r = releases(
            "rules-2026.11.21\t프로그램 1.25.3 · 룰 2026.11.21\t2026-11-21T05:58:18Z\n\
                          v1.25.3\t프로그램 1.25.3 · 룰 2026.11.20.4\t2026-11-20T18:04:01Z\n",
        )
        .expect("줄");
        assert_eq!(r[0].engine, "1.25.3");
        assert_eq!(r[0].rules, "2026.11.21");
        assert_eq!(r[0].date, "2026-11-21");
        // 18:04 UTC 는 한국의 다음 날 03:04 다.
        assert_eq!(r[1].date, "2026-11-21");
        // 룰 버전을 따로 매기기 전의 이름은 비워 둔다(그 출시는 칸을 짓지 않는다).
        let old = releases("v1.19.1\t프로그램 1.19.1\t2026-11-13T00:00:00Z").expect("옛 이름");
        assert!(old[0].engine.is_empty() && old[0].rules.is_empty());
        assert!(releases("x\t룰 2026.11.21").is_err(), "칸이 셋이 아니다");
    }

    #[test]
    fn a_release_name_reads_the_english_and_the_old_korean_form() {
        // 2026-12-06 부터 짓는 꼴과 그 전의 꼴 — 둘이 한 목록에 섞여도 같은 값이다(지난 제목을 고치는 동안).
        let r = releases(
            "rules-2026.12.07\tProgram 1.34.0 · Rules 2026.12.07\t2026-12-07T01:00:00Z\n\
             v1.34.0\tProgram 1.34.0 · Rules 2026.12.06.2\t2026-12-06T10:00:00Z\n\
             rules-2026.12.06\t프로그램 1.33.0 · 룰 2026.12.06\t2026-12-06T01:00:00Z\n",
        )
        .expect("두 꼴");
        let got: Vec<(&str, &str)> = r
            .iter()
            .map(|x| (x.engine.as_str(), x.rules.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("1.34.0", "2026.12.07"),
                ("1.34.0", "2026.12.06.2"),
                ("1.33.0", "2026.12.06")
            ]
        );
        // 룰 버전이 없던 공개본(1.19.1 까지)의 새 꼴도 비워 둔다.
        let old = releases("v1.19.1\tProgram 1.19.1\t2026-11-13T00:00:00Z").expect("엔진만");
        assert!(old[0].engine.is_empty() && old[0].rules.is_empty());
        // 그 밖의 꼴은 조용히 비우지 않고 멈춘다 — 한 칸뿐 · 짧은 버전 · 빈 이름 · 두 말을 섞은 이름 · 소문자.
        for bad in [
            "Program 1.2",
            "Rules 2026.12.06",
            "",
            "Program 1.34.0 · 룰 2026.12.06",
            "프로그램 1.34.0 · Rules 2026.12.06",
            "Program 1.34 · Rules 2026.12.06",
            "Program 1.34.0 · Rules 2026",
            "program 1.34.0 · rules 2026.12.06",
        ] {
            let e = releases(&format!("v9.9.9\t{bad}\t2026-12-06T00:00:00Z"))
                .err()
                .unwrap_or_else(|| panic!("'{bad}' 를 받았다"));
            assert!(e.contains("꼴이 아니다"), "{bad}: {e}");
        }
    }
}
