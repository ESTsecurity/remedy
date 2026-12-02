//! `cargo xtask rule-records` — 룰의 출시 기록(`plugins/<id>/RELEASE.md`)에 두 표가 있고 지금 룰과 맞는가(2026-11-22).
//!
//! - **0 을 내는 갈래**(점검 룰 — `kind: check`) — 0(취약한 곳을 찾지 못했습니다 · 해당 없음)을 내는 갈래마다 근거와 그 갈래를
//!   재는 하네스 칸. 공개한 점검 룰 넷이 '취약한데 0' 갈래를 실은 채 나갔고 게이트가 아니라 독립 검토가 찾았다 — 0 의 길을 이름 ·
//!   근거 · 시험으로 적게 한다. 기계가 보는 것은 칸이 찼는지 · 칸 id 가 그 룰의 하네스(머리 10줄의 `# 룰:` — 그 하네스가 쓰는
//!   픽스처 폴더 포함)에 있는지까지다. 근거가 맞는지는 사람이 본다. 보지 않는 자리(기록의 *보지 않는 것*)는 갈래가 아니라
//!   넣지 않는다.
//! - **빈틈은 늘지 못한다** — 근거가 `근거 없음 — …` 이거나 하네스 칸이 `없음` 인 줄이 빈틈이다. 2026-11-22 에 지금 룰 17개의
//!   표를 채우며 드러난 빈틈은 그대로 보이게 두고, git 바탕(`gitbase`)보다 빈틈이 는 룰 · 바탕에 없던 새 룰의 빈틈을 막는다.
//!   바탕의 기록에 아직 이 절이 없으면(옮겨 가는 동안) 견주지 않는다.
//! - **린트 경고**(모든 룰) — `plugin lint` 가 낸 경고의 자리(`scan_roots[0]` · `verdict.require` …)마다 까닭 한 줄. 지금 경고가
//!   아닌 자리의 줄도 실패다 — 표가 지금 룰을 말하게 한다.
//! - **악성코드 룰(`kind` 없음)의 두 자리** — 흔적으로 두어 0 을 내는 꼴을 적는 자리 둘(`docs/긴급-대응.md` 의 *흔적만 남은
//!   기계*): 기록의 `## 이 룰이 보지 않는 것…` 절(`###` 도 받는다 — 버전 절 안에 둔 기록)과 위협별 안내 그 위협 절의
//!   `- **못 보는 것**` 줄. 그 절은 룰 id 와 같거나 id 가 `<주소>-` 로 시작하는 고정 주소 `<a id="<주소>"></a>` 가운데 가장 긴
//!   것이다. 점검 룰(`kind: check`)이 짝지어진 주소면 실패다 — 그 절의 *못 보는 것* 은 점검 범위의 글이다. 기계는 두 자리가
//!   있고 비지 않았는지(주석 · 하위 머리 · 꾸밈표만 있으면 빈 것)만 본다 — 꼴마다 이름으로 적었는지는 사람이 본다(0 갈래 표와
//!   같은 분업).
//! - **메뉴 줄 폭 경고**(데이터 룰 밖 · 실패 아님) — 고르는 화면의 룰 줄(`  10. <이름>` · 원격 룰은 네트워크 꼬리표 · 새로
//!   추가된 항목은 더한 날의 꼬리표)이 80칸 이상이면 80칸 창의 고르는 화면에서 끝이 잘려 보인다(2026-12-02 고침 — 그 전
//!   엔진은 그 화면을 다시 그리지 못하고 줄 입력으로 물러난다). 엔진의 폭 셈(ASCII 1 · 그 밖 2)과 꼬리표 · 새 항목 가리기를
//!   옮겨 적었다 — 메뉴 줄 꼴을 바꾸면 이 셈도 고친다.
//!
//! 두 표는 기록의 맨 앞(버전 절보다 위)에 두는 살아 있는 절이다 — 머리 `## 0 을 내는 갈래` · `## 린트 경고` 와 표 머리
//! `| 갈래 | 근거 | 하네스 칸 |` · `| 자리 | 까닭 |` 를 그대로 쓴다.

use std::path::{Path, PathBuf};

use remedy_sdk::catalog::Platform;
use remedy_sdk::lint::Severity;
use remedy_sdk::manifest::{is_recent, LocalizedText, PluginKind, PluginManifest};

const ZERO: &str = "## 0 을 내는 갈래";
const ZERO_HEAD: [&str; 3] = ["갈래", "근거", "하네스 칸"];
const LINT: &str = "## 린트 경고";
const LINT_HEAD: [&str; 2] = ["자리", "까닭"];
/// 악성코드 룰 기록의 절 머리(`## ` · `### ` 뒤 글의 앞부분 — 꼬리는 자유).
const UNSEEN: &str = "이 룰이 보지 않는 것";
const GUIDE: &str = "docs/위협별-안내.md";
/// 위협별 안내 그 위협 절의 줄 머리.
const CANNOT: &str = "- **못 보는 것**";
/// 고르는 화면의 룰 줄 앞(`  {n}. ` — 번호는 두 자리로 센다: 한 화면을 넘는 룰 수가 20).
const MENU_INDENT: &str = "  10. ";
/// 이 폭 이상이면 80칸 창이 그 줄을 담지 못한다(엔진은 줄 폭이 창 폭보다 작아야 다시 그린다).
const MENU_COLS: usize = 80;
/// 원격 룰 이름 뒤의 꼬리표(엔진의 고르는 화면과 같다).
const NETWORK_TAG: [(&str, &str); 2] = [("ko", " [네트워크 사용]"), ("en", " [uses the network]")];

pub fn run(root: &Path) -> Result<(), String> {
    let harnesses = harness_texts(root)?;
    let base = crate::gitbase::resolve(root, &[]).map_err(|e| format!("rule-records: {e}"))?;
    let guide = std::fs::read_to_string(root.join(GUIDE))
        .map_err(|e| format!("rule-records: {GUIDE}: {e}"))?;
    let marks = anchors(&guide);
    let mut bad = Vec::new();
    let mut menu = Vec::new();
    // 고정 주소에 짝지어진 룰 — (룰 id · 주소) · 악성코드 룰과 점검 룰을 따로 모아 끝에 견준다.
    let (mut malware_marks, mut check_marks) = (Vec::new(), Vec::new());
    let (mut checks, mut zero_rows, mut gaps, mut warnings, mut malware) = (0, 0, 0, 0, 0);
    for dir in rule_dirs(root)? {
        let id = dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(dir.join("plugin.yaml"))
            .map_err(|e| format!("rule-records: {id}: {e}"))?;
        let manifest: PluginManifest = serde_yaml_ng::from_str(&text)
            .map_err(|e| format!("rule-records: {id}: 매니페스트 파싱 {e}"))?;
        let record = std::fs::read_to_string(dir.join("RELEASE.md")).unwrap_or_default();
        let mine: Vec<&str> = harnesses
            .iter()
            .filter(|(_, ids, _)| ids.iter().any(|i| i == &id))
            .map(|(_, _, t)| t.as_str())
            .collect();
        let at: Vec<String> = remedy_sdk::lint::lint(&manifest)
            .into_iter()
            .filter(|i| i.severity == Severity::Warning)
            .map(|i| i.at)
            .collect();
        warnings += at.len();
        for p in check_lint(&record, &at) {
            bad.push(format!("{id}: {p}"));
        }
        if manifest.kind == Some(PluginKind::Check) {
            checks += 1;
            let z = check_zero(&record, &mine);
            zero_rows += z.rows;
            gaps += z.gaps;
            bad.extend(z.problems.into_iter().map(|p| format!("{id}: {p}")));
            let at_base = crate::gitbase::show(root, &base, &format!("plugins/{id}/RELEASE.md"))?
                .map(|b| String::from_utf8_lossy(&b).into_owned());
            if let Some(p) = ratchet(z.gaps, base_gaps(at_base.as_deref())) {
                bad.push(format!("{id}: {p}"));
            }
            check_marks.extend(anchor_for(&id, &marks).map(|m| (id.clone(), m)));
        }
        let (is_malware, in_menu) = new_checks(manifest.kind.as_ref());
        if is_malware {
            malware += 1;
            let problems = check_malware(&id, &record, &guide, &marks);
            bad.extend(problems.into_iter().map(|p| format!("{id}: {p}")));
            malware_marks.extend(anchor_for(&id, &marks).map(|m| (id.clone(), m)));
        }
        if in_menu {
            menu.push(MenuRule {
                network: manifest.network.is_some(),
                added: manifest.added_day(),
                platforms: manifest.platforms,
                name: manifest.name,
                id,
            });
        }
    }
    bad.extend(shared_marks(&malware_marks, &check_marks));
    let wide = menu_warnings(&menu);
    // 경고는 실패 갈래에서도 찍는다 — 실패를 고치는 사람이 함께 본다.
    print_wide(&wide);
    if !bad.is_empty() {
        let mut msg = format!(
            "rule-records: 출시 기록의 표가 지금 룰과 맞지 않는다 — {}건(바탕 {base})\n",
            bad.len()
        );
        for b in &bad {
            msg.push_str(&format!("  {b}\n"));
        }
        msg.push_str("  꼴: 기록 맨 앞의 '## 0 을 내는 갈래'(| 갈래 | 근거 | 하네스 칸 |) · '## 린트 경고'(| 자리 | 까닭 |)\n");
        msg.push_str("  악성코드 룰: 기록의 '## 이 룰이 보지 않는 것…'(### 도) · 위협별 안내 그 위협 절의 '- **못 보는 것** …'\n");
        return Err(msg);
    }
    println!(
        "rule-records OK — 점검 룰 {checks}개의 0 을 내는 갈래 {zero_rows}줄(빈틈 {gaps} — 바탕보다 늘지 않았다) · 린트 경고 {warnings}개에 까닭이 있다 · 악성코드 룰 {malware}개의 두 자리(이 룰이 보지 않는 것 · 못 보는 것)가 있다 · 메뉴 줄 80칸 이상 {}줄(경고)",
        wide.len()
    );
    Ok(())
}

/// 메뉴 줄 폭 경고 — 줄마다 하나, 있으면 끝에 뜻 한 줄.
fn print_wide(wide: &[(String, &'static str, usize)]) {
    for (id, lang, w) in wide {
        println!("rule-records 경고 · 메뉴 줄 {MENU_COLS}칸 이상 · {id} {lang} {w}칸");
    }
    if !wide.is_empty() {
        println!(
            "rule-records 경고 — 위 줄은 {MENU_COLS}칸 창의 고르는 화면에서 끝이 잘려 보인다(2026-12-02 고침 전 엔진은 줄 입력으로 물러난다 · 실패 아님 · 이름은 'CVE 를 모두 넣는다' 규칙대로 둔다)"
        );
    }
}

/// 점검 룰 하나의 0 갈래 표 — 줄 수 · 빈틈 줄 수 · 꼴의 문제(빈틈은 문제가 아니다 — 수는 래칫이 본다).
struct Zero {
    rows: usize,
    gaps: usize,
    problems: Vec<String>,
}

/// 빈틈 줄인가 — 근거를 대지 못했거나(`근거 없음 — …`) 그 갈래를 재는 하네스 칸이 없다(`없음`).
fn is_gap(why: &str, cells: &str) -> bool {
    why.starts_with("근거 없음") || cells == "없음"
}

fn check_zero(record: &str, harnesses: &[&str]) -> Zero {
    let mut bad = Vec::new();
    let Some(rows) = table(record, ZERO, &ZERO_HEAD) else {
        return Zero {
            rows: 0,
            gaps: 0,
            problems: vec![format!(
                "'{ZERO}' 절(표 머리 | 갈래 | 근거 | 하네스 칸 |)이 없다"
            )],
        };
    };
    if rows.is_empty() {
        bad.push(format!("'{ZERO}' 표에 줄이 없다"));
    }
    let mut gaps = 0;
    for r in &rows {
        let (what, why, cells) = (&r[0], &r[1], &r[2]);
        if what.is_empty() {
            bad.push("0 갈래의 '갈래' 칸이 비었다".into());
        }
        if why.is_empty() {
            bad.push(format!(
                "'{what}' — 근거 칸이 비었다(댈 수 없으면 '근거 없음 — <무엇이 없는지>')"
            ));
        }
        if is_gap(why, cells) {
            gaps += 1;
        }
        if cells == "없음" {
            continue;
        }
        let ids = backticked(cells);
        if ids.is_empty() {
            bad.push(format!(
                "'{what}' — 하네스 칸은 `칸 id` 들이거나 '없음' 이다"
            ));
        } else if harnesses.is_empty() {
            bad.push(format!(
                "'{what}' — 이 룰에는 '# 룰:' 하네스가 없다 — 하네스 칸은 '없음'"
            ));
        } else {
            for i in ids
                .iter()
                .filter(|i| !harnesses.iter().any(|t| has_token(t, i)))
            {
                bad.push(format!(
                    "'{what}' — 하네스 칸 '{i}' 이 그 룰의 하네스에 없다"
                ));
            }
        }
    }
    Zero {
        rows: rows.len(),
        gaps,
        problems: bad,
    }
}

/// 바탕 기록의 빈틈 줄 수 — 바탕에 그 룰이 없으면 0(새 룰은 빈틈 없이 든다) · 기록에 이 절이 아직 없으면 `None`(견주지 않는다).
fn base_gaps(record: Option<&str>) -> Option<usize> {
    let Some(r) = record else {
        return Some(0);
    };
    let rows = table(r, ZERO, &ZERO_HEAD)?;
    Some(rows.iter().filter(|c| is_gap(&c[1], &c[2])).count())
}

/// 빈틈이 바탕보다 늘었으면 그 문제.
fn ratchet(head: usize, base: Option<usize>) -> Option<String> {
    let b = base?;
    (head > b).then(|| {
        format!(
            "0 갈래의 빈틈(근거 없음 · 하네스 칸 없음)이 바탕의 {b}줄보다 늘어 {head}줄이다 — 새 갈래는 근거와 그 갈래를 재는 하네스 칸을 함께 적는다"
        )
    })
}

/// 린트 경고 표 — 지금 경고의 자리마다 까닭이 있고, 표의 자리가 모두 지금 경고다.
fn check_lint(record: &str, at: &[String]) -> Vec<String> {
    let rows = table(record, LINT, &LINT_HEAD);
    let mut bad = Vec::new();
    let Some(rows) = rows else {
        if !at.is_empty() {
            bad.push(format!(
                "린트 경고 {}개({})의 까닭 — '{LINT}' 절(| 자리 | 까닭 |)이 없다",
                at.len(),
                at.join(" · ")
            ));
        }
        return bad;
    };
    let listed: Vec<(String, &str)> = rows
        .iter()
        .map(|r| {
            (
                backticked(&r[0]).first().cloned().unwrap_or_default(),
                r[1].as_str(),
            )
        })
        .collect();
    for a in at {
        match listed.iter().find(|(p, _)| p == a) {
            None => bad.push(format!("린트 경고 '{a}' 의 까닭이 '{LINT}' 표에 없다")),
            Some((_, why)) if why.is_empty() || why.starts_with("까닭 없음") => {
                bad.push(format!("린트 경고 '{a}' 의 까닭 칸이 비었다"))
            }
            Some(_) => {}
        }
    }
    for (p, _) in listed.iter().filter(|(p, _)| !at.contains(p)) {
        bad.push(format!(
            "'{LINT}' 표의 '{p}' 는 지금 린트 경고가 아니다 — 그 줄을 지운다"
        ));
    }
    bad
}

/// 이 룰이 받는 검사 둘 — (악성코드 룰의 두 자리 · 메뉴 줄 폭). 악성코드 룰은 `kind` 가 없는 룰이고(점검 룰은 0 갈래 표가
/// 본다), 데이터 룰은 메뉴에 서지 않는다.
fn new_checks(kind: Option<&PluginKind>) -> (bool, bool) {
    (kind.is_none(), kind != Some(&PluginKind::Data))
}

/// 악성코드 룰 하나의 두 자리 — 기록의 *이 룰이 보지 않는 것* 절과 위협별 안내 그 위협 절의 *못 보는 것* 줄.
fn check_malware(id: &str, record: &str, guide: &str, marks: &[String]) -> Vec<String> {
    let mut bad = Vec::new();
    match unseen_section(record) {
        None => bad.push(format!(
            "'## {UNSEEN}' 절(### 도 받는다)이 없다 — 악성코드 룰은 흔적으로 두어 0 을 내는 꼴을 이 절과 위협별 안내의 '못 보는 것' 두 자리에 적는다(docs/긴급-대응.md *흔적만 남은 기계*)"
        )),
        Some(false) => bad.push(format!("'{UNSEEN}' 절이 비었다")),
        Some(true) => {}
    }
    let Some(mark) = anchor_for(id, marks) else {
        bad.push(format!(
            "{GUIDE} 에 이 룰의 절이 없다 — 룰 id 와 같거나 id 가 '<주소>-' 로 시작하는 <a id=\"<주소>\"></a>(보기 winwyvern-1-check → #winwyvern)"
        ));
        return bad;
    };
    if cannot_line(guide_section(guide, mark)) != Some(true) {
        bad.push(format!(
            "{GUIDE} 의 #{mark} 절에 '{CANNOT}' 줄이 없다(또는 비었다) — 흔적으로 두어 0 을 내는 꼴을 고객 글로"
        ));
    }
    bad
}

/// 점검 룰의 절에 짝지어진 악성코드 룰 — 그 절의 *못 보는 것* 은 점검 범위의 글이라 이 위협의 흔적 0 을 말하지 않는다(보기
/// `nginx2root-miner-clean` 이 `#nginx2root` 로 지나가지 않게).
fn shared_marks(malware: &[(String, &str)], checks: &[(String, &str)]) -> Vec<String> {
    malware
        .iter()
        .filter_map(|(id, mark)| {
            let with: Vec<&str> = checks
                .iter()
                .filter(|(_, m)| m == mark)
                .map(|(c, _)| c.as_str())
                .collect();
            (!with.is_empty()).then(|| {
                format!(
                    "{id}: {GUIDE} 의 #{mark} 는 점검 룰({})의 절이기도 하다 — 악성코드 룰의 '못 보는 것' 은 그 위협의 고정 주소(<a id=\"{mark}-…\"></a> 처럼 더 긴 주소)를 따로 두고 그 절에 적는다",
                    with.join(" · ")
                )
            })
        })
        .collect()
}

/// 글이 있는가 — 한 줄 안의 HTML 주석(`<!-- … -->`)을 뗀 뒤 글자나 숫자가 하나라도 있어야 한다(줄표 · 쌍점 같은 꾸밈만 있거나
/// 자리 채우기 주석만 있으면 빈 것).
fn says_something(line: &str) -> bool {
    let (mut kept, mut rest) = (String::new(), line);
    while let Some(i) = rest.find("<!--") {
        kept.push_str(&rest[..i]);
        // 닫히지 않은 주석이면 그 뒤는 모두 주석이다.
        rest = rest[i..].find("-->").map_or("", |j| &rest[i + j + 3..]);
    }
    kept.push_str(rest);
    kept.chars().any(char::is_alphanumeric)
}

/// 머리 줄의 급(`#` 수) — 머리가 아니면 `None`.
fn heading_level(line: &str) -> Option<usize> {
    let n = line.chars().take_while(|&c| c == '#').count();
    ((1..=6).contains(&n) && line[n..].starts_with(' ')).then_some(n)
}

/// 기록의 *이 룰이 보지 않는 것* 절 — 없으면 `None` · 글이 있는 줄([`says_something`] — 더 깊은 머리 줄은 세지 않는다)이
/// 있으면 `Some(true)`. 울타리(```) 밖의 `## ` · `### ` 머리만 받고(울타리 안의 `# ` 줄은 셸 주석이다), 절은 같은 급 이상의
/// 다음 머리 전까지다.
fn unseen_section(md: &str) -> Option<bool> {
    let (mut fenced, mut level, mut filled) = (false, None, false);
    for l in md.lines() {
        let t = l.trim_end();
        let head = if fenced { None } else { heading_level(t) };
        if t.trim_start().starts_with("```") {
            fenced = !fenced;
        }
        match (level, head) {
            (None, Some(n)) if (2..=3).contains(&n) && t[n + 1..].starts_with(UNSEEN) => {
                level = Some(n)
            }
            (Some(lv), Some(n)) if n <= lv => return Some(filled),
            (Some(_), None) if says_something(t) => filled = true,
            _ => {}
        }
    }
    level.map(|_| filled)
}

/// 위협별 안내의 고정 주소들(`<a id="…"></a>` 줄의 `…`).
fn anchors(guide: &str) -> Vec<String> {
    guide
        .lines()
        .filter_map(|l| l.trim().strip_prefix("<a id=\"")?.split('"').next())
        .filter(|a| !a.is_empty())
        .map(str::to_string)
        .collect()
}

/// 그 룰의 절 주소 — 룰 id 와 같거나 id 가 `<주소>-` 로 시작하는 주소 가운데 가장 긴 것.
fn anchor_for<'a>(id: &str, marks: &'a [String]) -> Option<&'a str> {
    marks
        .iter()
        .filter(|a| {
            id == a.as_str()
                || id
                    .strip_prefix(a.as_str())
                    .is_some_and(|r| r.starts_with('-'))
        })
        .max_by_key(|a| a.len())
        .map(String::as_str)
}

/// 그 고정 주소 줄부터 다음 고정 주소 전까지(없으면 빈 글).
fn guide_section<'a>(guide: &'a str, mark: &str) -> &'a str {
    let open = format!("<a id=\"{mark}\"");
    let Some(start) = guide.find(&open) else {
        return "";
    };
    let body = &guide[start + open.len()..];
    &body[..body.find("<a id=").unwrap_or(body.len())]
}

/// 절 안의 `- **못 보는 것**` 줄 — 없으면 `None`. 그 줄의 남은 글이나 바로 다음 들여쓴 줄에 글이 있으면([`says_something`]
/// — 줄표 · 쌍점만 있으면 없다) `Some(true)`.
fn cannot_line(section: &str) -> Option<bool> {
    let mut lines = section.lines();
    while let Some(l) = lines.next() {
        let Some(rest) = l.trim().strip_prefix(CANNOT) else {
            continue;
        };
        let next = lines.next().unwrap_or("");
        let more = next.starts_with(char::is_whitespace) && says_something(next);
        return Some(says_something(rest) || more);
    }
    None
}

/// 화면 폭 — 엔진의 셈과 같다(ASCII 1 · 그 밖 2 — `·` `—` 도 두 칸).
fn cols(s: &str) -> usize {
    s.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum()
}

/// 고르는 화면에 서는 룰 하나(데이터 룰 밖) — 폭 경고가 쓰는 것만.
struct MenuRule {
    id: String,
    name: LocalizedText,
    network: bool,
    platforms: Vec<Platform>,
    /// 더한 날(`added` — 1970-01-01 부터 센 날 수).
    added: Option<i64>,
}

/// 메뉴 줄 폭 경고 전부. 새로 추가된 항목인지는 엔진처럼 그 OS 꾸러미(그 OS 를 보는 메뉴 룰)의 가장 새 날로 가리고
/// ([`is_recent`]), 어느 한 OS 에서라도 새 항목이면 더한 날의 꼬리표까지 센다 — 새 룰은 자기 PR 에서 늘 가장 새 날이라
/// 경고가 그때 선다.
fn menu_warnings(rules: &[MenuRule]) -> Vec<(String, &'static str, usize)> {
    let newest = |p: &Platform| {
        rules
            .iter()
            .filter(|r| r.platforms.contains(p))
            .filter_map(|r| r.added)
            .max()
    };
    rules
        .iter()
        .flat_map(|r| {
            let recent = r.platforms.iter().any(|p| is_recent(r.added, newest(p)));
            menu_overflow(&r.id, &r.name, r.network, r.added.filter(|_| recent))
        })
        .collect()
}

/// 새로 추가된 항목의 꼬리표(엔진의 고르는 화면과 같다) — ` [11월 19일 추가]` · ` [added Nov 19]`.
fn added_tag(lang: &str, day: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (m, d) = remedy_sdk::utc::month_day(day);
    if lang == "ko" {
        return format!(" [{m}월 {d}일 추가]");
    }
    let mon = (m as usize).checked_sub(1).and_then(|i| MONTHS.get(i));
    format!(" [added {} {d}]", mon.copied().unwrap_or(""))
}

/// 고르는 화면의 그 룰 줄이 80칸 이상인 언어마다 (id · 언어 · 폭). 이름은 그 언어 → en → 첫 값 → 룰 id 차례로 고르고
/// (엔진과 같다), 원격 룰은 그 언어의 네트워크 꼬리표를, 새로 추가된 항목(`added` — 새 항목일 때만 받는다)은 더한 날의
/// 꼬리표를 그 뒤에 붙인다.
fn menu_overflow(
    id: &str,
    name: &LocalizedText,
    network: bool,
    added: Option<i64>,
) -> Vec<(String, &'static str, usize)> {
    NETWORK_TAG
        .iter()
        .filter_map(|&(lang, tag)| {
            let label = name
                .get(lang)
                .or_else(|| name.get("en"))
                .or_else(|| name.values().next())
                .map_or(id, String::as_str);
            let w = cols(MENU_INDENT)
                + cols(label)
                + if network { cols(tag) } else { 0 }
                + added.map_or(0, |d| cols(&added_tag(lang, d)));
            (w >= MENU_COLS).then(|| (id.to_string(), lang, w))
        })
        .collect()
}

/// 머리 줄 `heading` 아래 첫 표의 줄들(칸은 다듬은 글). 머리가 없으면 `None`. 표 머리의 칸 이름이 `head` 와 다르면 `None` 이다 —
/// 칸을 바꾼 표를 조용히 다른 뜻으로 읽지 않는다.
fn table(md: &str, heading: &str, head: &[&str]) -> Option<Vec<Vec<String>>> {
    let mut lines = md.lines().skip_while(|l| l.trim_end() != heading).skip(1);
    let mut rows = Vec::new();
    let mut seen_head = false;
    for l in lines.by_ref() {
        let t = l.trim();
        if !seen_head {
            if t.is_empty() {
                continue;
            }
            if t.starts_with("## ") {
                return None;
            }
            if !t.starts_with('|') {
                continue;
            }
            if cells(t) != head {
                return None;
            }
            seen_head = true;
            continue;
        }
        if !t.starts_with('|') {
            break;
        }
        let c = cells(t);
        if c.iter().all(|x| x.chars().all(|ch| ch == '-' || ch == ':')) {
            continue;
        }
        if c.len() != head.len() {
            return None;
        }
        rows.push(c);
    }
    seen_head.then_some(rows)
}

fn cells(row: &str) -> Vec<String> {
    let inner = row.trim().trim_start_matches('|').trim_end_matches('|');
    inner.split('|').map(|c| c.trim().to_string()).collect()
}

/// 칸 안의 `` `…` `` 들.
fn backticked(cell: &str) -> Vec<String> {
    cell.split('`')
        .skip(1)
        .step_by(2)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// 글 안에 그 낱말이 앞뒤로 영숫자 없이 서는가(`b06` 은 `b06-nginxorg-1319` 에 선다 · `b061` 에는 서지 않는다).
fn has_token(text: &str, word: &str) -> bool {
    let bytes = text.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    text.match_indices(word).any(|(i, _)| {
        let before = i == 0 || !is_word(bytes[i - 1]);
        let j = i + word.len();
        let after = j >= bytes.len() || !is_word(bytes[j]);
        before && after
    })
}

fn rule_dirs(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root.join("plugins"))
        .map_err(|e| format!("rule-records: plugins/: {e}"))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("plugin.yaml").is_file())
        .collect();
    dirs.sort();
    Ok(dirs)
}

/// 룰 하네스 — `testbed/harness/{linux,host}/` 바로 아래 파일 가운데 머리 10줄에 `# 룰: <id>[, <id>…] — …` 줄이 있는 것.
/// (경로 · 그 줄이 적은 룰 id · 본문)
fn harness_texts(root: &Path) -> Result<Vec<(PathBuf, Vec<String>, String)>, String> {
    let mut out = Vec::new();
    for sub in ["testbed/harness/linux", "testbed/harness/host"] {
        let Ok(rd) = std::fs::read_dir(root.join(sub)) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_file() {
                continue;
            }
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            let mut text = String::from_utf8_lossy(&bytes).into_owned();
            let ids = rule_ids(&text);
            if !ids.is_empty() {
                // 경우를 픽스처가 짓는 하네스(log4j — `fixtures/log4j/build-cases.py` · `official.txt`)는 그 칸 id 가 본문에 없다 —
                // 하네스가 가리키는 픽스처 폴더의 파일도 함께 찾는 글로 둔다.
                for name in fixture_dirs(&text) {
                    text.push('\n');
                    text.push_str(&read_tree(&root.join(sub).join("fixtures").join(name)));
                }
                out.push((p, ids, text));
            }
        }
    }
    Ok(out)
}

/// 하네스 본문이 가리키는 픽스처 폴더 이름들 — `fixtures/<이름>` 의 `<이름>`(영숫자 · `-` · `_` · `.`).
fn fixture_dirs(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .match_indices("fixtures/")
        .map(|(i, m)| {
            text[i + m.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .collect::<String>()
        })
        .filter(|n| !n.is_empty() && n != "." && n != "..")
        .collect();
    out.sort();
    out.dedup();
    out
}

/// 폴더 아래 파일 전부의 글(읽지 못한 파일은 건너뛴다 · 없는 폴더는 빈 글).
fn read_tree(dir: &Path) -> String {
    let mut out = String::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            out.push_str(&read_tree(&p));
        } else if let Ok(bytes) = std::fs::read(&p) {
            out.push_str(&String::from_utf8_lossy(&bytes));
            out.push('\n');
        }
    }
    out
}

/// 머리 10줄의 `# 룰: a, b — 설명` 이 적은 id 들(`ci/batch.sh` 의 하네스 찾기와 같은 줄).
fn rule_ids(text: &str) -> Vec<String> {
    for l in text.lines().take(10) {
        let l = l.trim_start_matches('\u{feff}').trim_end_matches('\r');
        if let Some(rest) = l.strip_prefix("# 룰: ") {
            let list = rest.split(" —").next().unwrap_or(rest);
            return list
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HARNESS: &str = "#!/bin/bash\n# 룰: demo-check-linux — 시험\nrun_case b06-fixed debian12 0 \":\" \"고친 판\"\n";

    fn record(zero: &str, lint: &str) -> String {
        format!("# demo — 릴리스 기록\n\n{zero}\n{lint}\n## 0.1.0 — 1차\n\n본문\n")
    }

    const ZERO_OK: &str = "## 0 을 내는 갈래\n\n| 갈래 | 근거 | 하네스 칸 |\n|---|---|---|\n| 1.31.9 이상 | 공지 — 고친 판 1.31.9 | `b06` |\n";

    #[test]
    fn a_full_zero_table_passes() {
        let z = check_zero(&record(ZERO_OK, ""), &[HARNESS]);
        assert_eq!((z.rows, z.gaps, z.problems), (1, 0, Vec::<String>::new()));
    }

    #[test]
    fn a_missing_zero_table_fails() {
        let z = check_zero(&record("", ""), &[HARNESS]);
        assert!(z.problems[0].contains("절"), "{:?}", z.problems);
    }

    #[test]
    fn a_cell_id_missing_from_the_harness_fails() {
        let t = ZERO_OK.replace("`b06`", "`b07`");
        let z = check_zero(&record(&t, ""), &[HARNESS]);
        assert!(
            z.problems.iter().any(|b| b.contains("'b07'")),
            "{:?}",
            z.problems
        );
    }

    #[test]
    fn a_prefix_of_an_id_is_not_the_id() {
        // `b0` 은 `b06-fixed` 의 앞부분일 뿐이다.
        let t = ZERO_OK.replace("`b06`", "`b0`");
        let z = check_zero(&record(&t, ""), &[HARNESS]);
        assert!(
            z.problems.iter().any(|b| b.contains("'b0'")),
            "{:?}",
            z.problems
        );
    }

    #[test]
    fn gaps_are_counted_not_refused() {
        // 근거 없음 · 하네스 칸 없음은 빈틈이다 — 꼴의 문제가 아니라 래칫이 수를 본다.
        let t = ZERO_OK.replace("공지 — 고친 판 1.31.9", "근거 없음 — 공지가 없다");
        let z = check_zero(&record(&t, ""), &[HARNESS]);
        assert_eq!((z.gaps, z.problems.len()), (1, 0), "{:?}", z.problems);
        let none = ZERO_OK.replace("`b06`", "없음");
        let z = check_zero(&record(&none, ""), &[HARNESS]);
        assert_eq!((z.gaps, z.problems.len()), (1, 0), "{:?}", z.problems);
        // 하네스가 없는 룰도 '없음' 은 빈틈이다(그 갈래를 재는 칸이 없다).
        assert_eq!(check_zero(&record(&none, ""), &[]).gaps, 1);
    }

    #[test]
    fn cell_form_and_harness_presence_are_refused() {
        assert!(
            !check_zero(&record(ZERO_OK, ""), &[]).problems.is_empty(),
            "하네스 없는 룰에 칸 id 를 적었다"
        );
        let bare = ZERO_OK.replace("`b06`", "b06");
        assert!(
            !check_zero(&record(&bare, ""), &[HARNESS])
                .problems
                .is_empty(),
            "백틱 없는 칸"
        );
        let empty = ZERO_OK.replace("공지 — 고친 판 1.31.9", "");
        assert!(
            !check_zero(&record(&empty, ""), &[HARNESS])
                .problems
                .is_empty(),
            "빈 근거 칸"
        );
    }

    #[test]
    fn the_ratchet_refuses_more_gaps_than_the_base() {
        assert!(ratchet(3, Some(2)).is_some());
        assert!(ratchet(2, Some(2)).is_none());
        assert!(ratchet(1, Some(2)).is_none());
        assert!(
            ratchet(5, None).is_none(),
            "바탕에 아직 절이 없으면 견주지 않는다"
        );
        // 바탕에 없던 새 룰은 빈틈 없이 든다.
        assert_eq!(base_gaps(None), Some(0));
        assert!(ratchet(1, base_gaps(None)).is_some());
        // 바탕의 기록에 절이 없으면 None · 있으면 그 빈틈 수.
        assert_eq!(base_gaps(Some("# demo\n\n## 0.1.0\n")), None);
        let gap = ZERO_OK.replace("`b06`", "없음");
        assert_eq!(base_gaps(Some(&record(&gap, ""))), Some(1));
    }

    #[test]
    fn harness_fixture_dirs_are_read_as_part_of_the_harness() {
        let t = "FX=\"$HERE/fixtures/log4j\"\n# 꼴은 `fixtures/log4j/build-cases.py` · fixtures/ 만 쓴 줄\n";
        assert_eq!(fixture_dirs(t), vec!["log4j".to_string()]);
    }

    #[test]
    fn a_renamed_column_is_not_read_as_the_table() {
        let t = ZERO_OK.replace("| 갈래 | 근거 | 하네스 칸 |", "| 갈래 | 출처 | 하네스 칸 |");
        let z = check_zero(&record(&t, ""), &[HARNESS]);
        assert!(z.problems[0].contains("절"), "{:?}", z.problems);
    }

    #[test]
    fn lint_reasons_follow_the_current_warnings() {
        let lint = "## 린트 경고\n\n| 자리 | 까닭 |\n|---|---|\n| `scan_roots[0]` | 설치 폴더가 배포사마다 다르다 |\n";
        let at = vec!["scan_roots[0]".to_string()];
        assert!(check_lint(&record("", lint), &at).is_empty());
        let more = vec!["scan_roots[0]".to_string(), "verdict.require".to_string()];
        assert!(check_lint(&record("", lint), &more)
            .iter()
            .any(|b| b.contains("'verdict.require'")));
        assert!(check_lint(&record("", lint), &[])
            .iter()
            .any(|b| b.contains("지금 린트 경고가 아니다")));
        assert!(check_lint(&record("", ""), &at)[0].contains("절"));
        assert!(
            check_lint(&record("", ""), &[]).is_empty(),
            "경고가 없는 룰은 절이 없어도 된다"
        );
    }

    const GUIDE_OK: &str = "# 위협별 안내\n\n<a id=\"demo\"></a>\n<!-- 안내 표 -->\n\n## 데모\n\n- **치료하면** 지운다.\n- **못 보는 것** 페이로드만 남은 PC\n  (흔적으로만 적습니다).\n\n<a id=\"demo-x\"></a>\n\n## 데모 X\n\n- **치료하면** 지운다.\n";
    const UNSEEN_OK: &str = "# demo — 릴리스 기록\n\n## 이 룰이 보지 않는 것 — 종료 0 이 뜻하는 것\n\n- 페이로드만 남은 PC → 흔적 · 0\n\n## 0.1.0 — 1차\n\n본문\n";

    fn malware(id: &str, record: &str, guide: &str) -> Vec<String> {
        check_malware(id, record, guide, &anchors(guide))
    }

    #[test]
    fn a_malware_rule_with_both_places_passes() {
        assert_eq!(
            malware("demo-1-check", UNSEEN_OK, GUIDE_OK),
            Vec::<String>::new()
        );
        assert_eq!(malware("demo", UNSEEN_OK, GUIDE_OK), Vec::<String>::new());
    }

    #[test]
    fn the_record_section_must_be_there_and_filled() {
        let none = UNSEEN_OK.replace("## 이 룰이 보지 않는 것", "## 결과 읽기");
        assert!(malware("demo", &none, GUIDE_OK)[0].contains("절(### 도 받는다)이 없다"));
        let empty = "# demo\n\n## 이 룰이 보지 않는 것\n\n\n## 0.1.0\n\n본문\n";
        assert!(malware("demo", empty, GUIDE_OK)[0].contains("절이 비었다"));
        // 끝에 둔 빈 절도 빈 절이다.
        assert_eq!(
            unseen_section("# d\n\n## 이 룰이 보지 않는 것\n\n"),
            Some(false)
        );
        // `#` 한 개 · `####` 머리는 받지 않는다.
        assert_eq!(unseen_section("# 이 룰이 보지 않는 것\n\n글\n"), None);
        assert_eq!(unseen_section("#### 이 룰이 보지 않는 것\n\n글\n"), None);
    }

    #[test]
    fn a_section_inside_a_version_section_is_taken() {
        // 버전 절(##) 안의 ### 절 — 더 깊은 머리는 그 절 안이고, 같은 급(###) 머리에서 끝난다.
        let t = "# d\n\n## 0.1.0 — 1차\n\n### 이 룰이 보지 않는 것 — 종료 0\n\n#### 꼴 하나\n\n글\n\n### 게이트\n";
        assert_eq!(unseen_section(t), Some(true));
        let only_next = "# d\n\n## 0.1.0\n\n### 이 룰이 보지 않는 것\n\n### 게이트\n\n글\n";
        assert_eq!(unseen_section(only_next), Some(false));
    }

    #[test]
    fn a_placeholder_does_not_fill_the_record_section() {
        // 더 깊은 머리만 · 자리 채우기 주석만 · 꾸밈표만 있는 절은 빈 절이다.
        let heads = "# d\n\n### 이 룰이 보지 않는 것\n\n#### 꼴 하나\n\n### 게이트\n";
        assert_eq!(unseen_section(heads), Some(false));
        let comment = "# d\n\n## 이 룰이 보지 않는 것\n\n<!-- 채울 것 -->\n\n## 0.1.0\n";
        assert_eq!(unseen_section(comment), Some(false));
        assert_eq!(
            unseen_section("# d\n\n## 이 룰이 보지 않는 것\n\n- —\n"),
            Some(false)
        );
        // 주석 옆에 글이 있으면 찼다.
        let both = "# d\n\n## 이 룰이 보지 않는 것\n\n<!-- 근거 -->페이로드만 남은 PC\n";
        assert_eq!(unseen_section(both), Some(true));
        assert!(!says_something("<!-- 열린 주석"));
        assert!(says_something("글 <!-- 열린 주석"));
    }

    #[test]
    fn a_hash_line_inside_a_fence_is_not_a_heading() {
        // 울타리 안의 `# …` 는 셸 주석이다 — 절을 끝내지도 열지도 않는다.
        let t = "# d\n\n## 이 룰이 보지 않는 것\n\n```sh\n# 주석\n## 이 룰이 보지 않는 것\n```\n\n## 다음\n";
        assert_eq!(unseen_section(t), Some(true));
        let fenced_only = "# d\n\n```\n## 이 룰이 보지 않는 것\n글\n```\n";
        assert_eq!(unseen_section(fenced_only), None);
    }

    #[test]
    fn the_guide_section_is_found_by_the_longest_anchor() {
        let marks = anchors(GUIDE_OK);
        assert_eq!(marks, vec!["demo".to_string(), "demo-x".to_string()]);
        assert_eq!(anchor_for("demo-x-check", &marks), Some("demo-x"));
        assert_eq!(anchor_for("demo-1-check", &marks), Some("demo"));
        assert_eq!(anchor_for("demo", &marks), Some("demo"));
        // 앞부분이 낱말 경계에서 끊기지 않으면 그 절이 아니다.
        assert_eq!(anchor_for("demox-check", &marks), None);
        // demo-x 절에는 못 보는 것 줄이 없다 — 더 짧은 demo 절로 지나가지 않는다.
        let p = malware("demo-x-check", UNSEEN_OK, GUIDE_OK);
        assert!(p[0].contains("#demo-x 절에"), "{p:?}");
        let p = malware("other-check", UNSEEN_OK, GUIDE_OK);
        assert!(p[0].contains("이 룰의 절이 없다"), "{p:?}");
    }

    #[test]
    fn the_cannot_line_must_be_there_and_filled() {
        assert_eq!(cannot_line("- **못 보는 것** 글"), Some(true));
        assert_eq!(cannot_line("- **못 보는 것** — 글"), Some(true));
        // 남은 글이 없어도 바로 다음 들여쓴 줄이 있으면 찼다.
        assert_eq!(cannot_line("- **못 보는 것** —\n  글\n"), Some(true));
        assert_eq!(
            cannot_line("- **못 보는 것** —\n\n- **꼭 할 일**\n"),
            Some(false)
        );
        assert_eq!(
            cannot_line("- **못 보는 것**\n- **꼭 할 일** 글\n"),
            Some(false)
        );
        assert_eq!(cannot_line("- **꼭 할 일** 글\n"), None);
        // 쌍점 · 가운뎃점 · 주석만 남은 줄은 빈 줄이다.
        assert_eq!(cannot_line("- **못 보는 것** :\n"), Some(false));
        assert_eq!(cannot_line("- **못 보는 것** ·\n"), Some(false));
        assert_eq!(
            cannot_line("- **못 보는 것** <!-- 채울 것 -->\n"),
            Some(false)
        );
        assert_eq!(
            cannot_line("- **못 보는 것** :\n  <!-- 채울 것 -->\n"),
            Some(false)
        );
        let gone = GUIDE_OK.replace(
            "- **못 보는 것** 페이로드만 남은 PC\n  (흔적으로만 적습니다).\n",
            "",
        );
        assert!(malware("demo", UNSEEN_OK, &gone)[0].contains("'- **못 보는 것**' 줄이 없다"));
    }

    #[test]
    fn a_malware_rule_on_a_check_rule_section_fails() {
        // 점검 위협 이름으로 시작하는 악성코드 룰 — 그 점검 절의 '못 보는 것' 으로 지나가지 않는다.
        let m = vec![("demo-miner-clean".to_string(), "demo")];
        let c = vec![
            ("demo-check".to_string(), "demo"),
            ("demo-check-linux".to_string(), "demo"),
        ];
        let p = shared_marks(&m, &c);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(
            p[0].starts_with("demo-miner-clean: ")
                && p[0].contains("demo-check · demo-check-linux"),
            "{p:?}"
        );
        // 더 긴 주소를 따로 두면 지난다.
        let own = vec![("demo-miner-clean".to_string(), "demo-miner")];
        assert!(shared_marks(&own, &c).is_empty());
        assert!(shared_marks(&m, &[]).is_empty());
    }

    #[test]
    fn check_and_data_rules_are_outside_the_malware_check() {
        assert_eq!(new_checks(None), (true, true));
        assert_eq!(new_checks(Some(&PluginKind::Check)), (false, true));
        assert_eq!(new_checks(Some(&PluginKind::Data)), (false, false));
    }

    fn names(ko: Option<&str>, en: &str) -> LocalizedText {
        let mut n = LocalizedText::new();
        if let Some(k) = ko {
            n.insert("ko".into(), k.into());
        }
        n.insert("en".into(), en.into());
        n
    }

    #[test]
    fn columns_count_ascii_one_and_the_rest_two() {
        assert_eq!(cols("abc"), 3);
        assert_eq!(cols("점검"), 4);
        assert_eq!(cols("·—"), 4);
        assert_eq!(cols(MENU_INDENT), 6);
    }

    #[test]
    fn menu_lines_of_80_columns_or_more_are_warned() {
        // 6(`  10. `) + 73 = 79 — 경고 아님 · 74 면 80 — 경고.
        let n79 = "a".repeat(73);
        assert!(menu_overflow("r", &names(None, &n79), false, None).is_empty());
        let n80 = "a".repeat(74);
        assert_eq!(
            menu_overflow("r", &names(None, &n80), false, None),
            vec![("r".to_string(), "ko", 80), ("r".to_string(), "en", 80)]
        );
    }

    fn day(s: &str) -> i64 {
        remedy_sdk::utc::day_number(s).unwrap()
    }

    #[test]
    fn the_added_tag_is_counted_like_the_engine() {
        assert_eq!(added_tag("ko", day("2026-12-02")), " [12월 2일 추가]");
        assert_eq!(added_tag("en", day("2026-12-02")), " [added Dec 2]");
        assert_eq!(cols(&added_tag("ko", day("2026-12-31"))), 17);
        assert_eq!(cols(&added_tag("en", day("2026-12-31"))), 15);
        // 64칸 이름 — 꼬리표 없이 70 · 새 항목이면 ko 70 + 16 = 86 · en 70 + 14 = 84.
        let n = names(Some(&"a".repeat(64)), &"a".repeat(64));
        assert!(menu_overflow("r", &n, false, None).is_empty());
        assert_eq!(
            menu_overflow("r", &n, false, Some(day("2026-12-02"))),
            vec![("r".to_string(), "ko", 86), ("r".to_string(), "en", 84)]
        );
    }

    fn menu_rule(id: &str, cols_of_name: usize, os: &[Platform], added: Option<&str>) -> MenuRule {
        MenuRule {
            id: id.into(),
            name: names(None, &"a".repeat(cols_of_name)),
            network: false,
            platforms: os.to_vec(),
            added: added.map(day),
        }
    }

    #[test]
    fn only_recent_rules_of_each_package_get_the_added_tag() {
        // 새 룰(70칸 줄)은 자기 꾸러미의 가장 새 날이라 꼬리표까지 80칸을 넘는다. 사흘보다 오래된 룰 · 날이 없는 룰은
        // 꼬리표가 없다. 다른 OS 의 더 새 룰은 그 꾸러미의 날을 바꾸지 않는다.
        let rules = vec![
            menu_rule("new", 64, &[Platform::Linux], Some("2026-12-02")),
            menu_rule("old", 64, &[Platform::Linux], Some("2026-11-29")),
            menu_rule("none", 64, &[Platform::Linux], None),
            menu_rule("win", 64, &[Platform::Windows], Some("2026-11-20")),
            menu_rule("win-newer", 10, &[Platform::Windows], Some("2026-11-21")),
            menu_rule("lin-newest", 10, &[Platform::Linux], Some("2026-12-03")),
        ];
        let got: Vec<String> = menu_warnings(&rules)
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        assert_eq!(got, vec!["new", "new", "win", "win"], "{got:?}");
        // 두 OS 에 서는 룰은 어느 한 꾸러미에서라도 새 항목이면 센다.
        let both = vec![
            menu_rule(
                "both",
                64,
                &[Platform::Linux, Platform::Windows],
                Some("2026-11-20"),
            ),
            menu_rule("lin", 10, &[Platform::Linux], Some("2026-12-02")),
        ];
        assert_eq!(menu_warnings(&both).len(), 2);
    }

    #[test]
    fn menu_widths_match_the_published_names() {
        let nginx = names(
            Some("nginx2root 점검 (CVE-2026-123007 · CVE-2026-123634 · CVE-2026-123633 · CVE-2026-121810 · CVE-2026-113425)"),
            "nginx2root check (CVE-2026-123007, CVE-2026-123634, CVE-2026-123633, CVE-2026-121810, CVE-2026-113425)",
        );
        assert_eq!(
            menu_overflow("n", &nginx, false, None),
            vec![("n".to_string(), "ko", 115), ("n".to_string(), "en", 108)]
        );
        // 원격 룰은 꼬리표까지 — en 85 는 경고 · ko 77 은 아니다.
        let url = names(
            Some("PHP2Shell · Apache HTTP/2 원격 점검 (웹서버 응답 헤더)"),
            "PHP2Shell · Apache HTTP/2 remote check (web server headers)",
        );
        assert_eq!(
            menu_overflow("u", &url, true, None),
            vec![("u".to_string(), "en", 85)]
        );
        assert!(menu_overflow("u", &url, false, None).is_empty());
    }

    #[test]
    fn a_missing_korean_name_falls_back_to_english() {
        let n = names(None, &"a".repeat(74));
        let w = menu_overflow("r", &n, false, None);
        assert_eq!(w[0], ("r".to_string(), "ko", 80));
    }

    #[test]
    fn rule_line_names_every_rule_in_the_list() {
        let t = "\u{feff}#Requires -Version 5.1\r\n# 룰: a-check, b-clean — 설명\r\n";
        assert_eq!(
            rule_ids(t),
            vec!["a-check".to_string(), "b-clean".to_string()]
        );
        assert!(rule_ids("#!/bin/bash\n# 도구\n").is_empty());
    }
}
