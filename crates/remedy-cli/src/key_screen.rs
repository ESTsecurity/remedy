//! **'API 키가 저장되는 위치' 화면** (코어 1.40.0) — 정보를 훔치는 악성코드를 찾은 메뉴 작업 뒤에만 나온다.
//!
//! 켜는 것은 룰의 칸 하나(`key_places`)이고 위치 표는 [`remedy_core::key_places`] 에 있다. 여기는 **언제 나오는가**와
//! **어떻게 그리는가**만 정한다.
//!
//! # 언제 나오는가 — 종료 코드가 아니라 '켠 룰이 이 작업에서 위협을 찾았는가'
//!
//! 치료가 일부 실패 · 입력 오류 · 가드 중단 · 내부 오류로 끝나도 키는 이미 빠져나갔을 수 있다. 그래서 검사가 판정을 낸
//! 자리마다 표지를 세우고([`found`]), 작업이 시작할 때 지운다([`begin`]).
//!
//! # 어디에도 남기지 않는다
//!
//! 회차 로그를 닫은 뒤의 메뉴 화면에서만 부른다([`crate::after_task::back_to_menu`]). 결과 파일 · 로그 · 신고 묶음 ·
//! 명령줄 출력에는 없다. 값은 애초에 읽지 않는다.

use super::*;
use remedy_core::key_places::{self, KeyPlaces, Kind};
use remedy_sdk::i18n::Lang;
use std::sync::atomic::{AtomicBool, Ordering};

/// 켠 룰이 이 작업에서 위협을 찾았다.
static FOUND: AtomicBool = AtomicBool::new(false);
/// 이 작업에서 치료를 시작했다(승인을 받고 실행기에 넘겼다).
static TREATED: AtomicBool = AtomicBool::new(false);

/// 작업을 시작한다 — 앞 작업의 표지를 지운다. *모두 검사* · *찾은 것 모두 치료하기* 는 룰이 여럿이어도 작업 하나다.
pub(super) fn begin() {
    FOUND.store(false, Ordering::SeqCst);
    TREATED.store(false, Ordering::SeqCst);
}

/// 이 룰이 위협을 찾았다 — 켠 룰만 센다. 판정이 섰을 때만 부른다.
pub(super) fn found(m: &PluginManifest) {
    if m.key_places {
        FOUND.store(true, Ordering::SeqCst);
    }
}

/// 이 세션의 검사가 이미 찾아 둔 룰들 — *찾은 것 모두 치료하기* 를 고르면 부른다. 찾기만 하는 룰은 이 작업에서 다시
/// 검사하지 않고, 치료하는 룰도 그 사이에 위협이 사라졌을 수 있다.
pub(super) fn found_by_paths<'a>(rules: impl Iterator<Item = &'a guided::Named>) {
    for m in rules.filter_map(|(_, path)| discover::peek(path)) {
        found(&m);
    }
}

/// 저장된 계획을 수행한다(`apply` · `resume`) — 그 계획을 지은 룰을 실행 파일 옆에서 찾아 본다. 메뉴 세션에서만 본다:
/// 명령줄에는 이 화면이 없다.
pub(super) fn found_by_plan(plan: &remedy_sdk::artifact::PlanEnvelope) {
    if !term::in_session() || plan.body.verdicts.is_empty() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    for m in discover::beside(&exe)
        .iter()
        .filter_map(|f| discover::peek(&f.path))
        .filter(|m| plan.plugins.iter().any(|p| p.id == m.id))
    {
        found(&m);
    }
}

/// 치료를 시작했다.
pub(super) fn treated() {
    TREATED.store(true, Ordering::SeqCst);
}

/// 이 작업 뒤에 볼 수 있는가.
pub(super) fn on() -> bool {
    FOUND.load(Ordering::SeqCst)
}

/// 고르지 않아도 나오는가 — 치료를 시작했거나, 치료하려다 멈췄다(4 · 5 · 7). 검사만 했거나 승인하지 않았으면 사람이
/// 골라서 본다.
pub(super) fn by_itself(flow: Flow, code: Code) -> bool {
    shows_by_itself(on(), TREATED.load(Ordering::SeqCst), flow, code)
}

fn shows_by_itself(found: bool, treated: bool, flow: Flow, code: Code) -> bool {
    let stopped = matches!(
        code,
        Code::UsageError | Code::GuardStop | Code::InternalError
    );
    found && matches!(flow, Flow::Treat | Flow::TreatAll) && (treated || stopped)
}

/// 다음 할 일 끝의 줄 — 묶음 제목과 고를 줄 하나.
pub(super) fn rows(lang: Lang) -> [term::Row; 2] {
    [
        term::Row::Group(
            lang.t("API 키 · 토큰 · SSH 키", "API keys, tokens and SSH keys")
                .to_string(),
        ),
        term::Row::Item(
            lang.t("저장되는 위치 보기", "See where they are stored")
                .to_string(),
        ),
    ]
}

/// 치료 결과를 다 읽은 뒤에 넘어가게 멈추는 줄 — 곧바로 이어 그리면 30줄 창에서 결과가 밀려난다.
pub(super) fn before(lang: Lang) -> &'static str {
    lang.t(
        "Enter 를 누르면 API 키 · 토큰 · SSH 키가 저장되는 위치를 보여 드립니다. ",
        "Press Enter to see where API keys, tokens and SSH keys are stored. ",
    )
}

/// 찾아서 보인다. 창보다 길면 한 창씩 멈춘다 — 앞줄이 밀려나면 사진으로 찍을 수 없다.
pub(super) fn show() {
    let lang = ui().lang;
    let Some(found) = key_places::find() else {
        return;
    };
    let lines = lines(&found, lang);
    let pages = pages(
        &lines,
        term::rows().unwrap_or(usize::MAX),
        term::cols().unwrap_or(COLS),
    );
    outln!();
    for (i, page) in pages.iter().enumerate() {
        for l in *page {
            outln!("{l}");
        }
        term::enter(if i + 1 < pages.len() {
            lang.t(
                "Enter 를 누르면 이어서 보여 드립니다. ",
                "Press Enter for more. ",
            )
        } else {
            lang.t(
                "Enter 를 누르면 다음 할 일로 넘어갑니다. ",
                "Press Enter to go to what to do next. ",
            )
        });
    }
}

/// 줄을 나누는 폭 — 넘는 경로는 다음 줄에 통째로 적는다.
const COLS: usize = 80;

fn kind_name(k: Kind, lang: Lang) -> &'static str {
    match k {
        Kind::Ai => lang.t("AI 서비스", "AI services"),
        Kind::Source => lang.t("소스 저장소", "Source hosting"),
        Kind::Cloud => lang.t("클라우드", "Cloud"),
        Kind::Package => lang.t("패키지 저장소", "Package registries"),
        Kind::Docker => "Docker",
        Kind::Ssh => lang.t("SSH 키", "SSH keys"),
    }
}

/// 화면의 줄 전부. **빠져나갔다고도, 키가 있다고도 말하지 않는다** — 파일이 있다는 것만 안다. 종류는 적어도 한 번씩
/// 나온다: 어느 묶음에서도 찾지 못한 종류는 *못 찾음* 이고, 없다는 뜻이 아니므로 할 일을 함께 적는다.
pub(super) fn lines(p: &KeyPlaces, lang: Lang) -> Vec<String> {
    let mut out = vec![lang
        .t("API 키 · 토큰 · SSH 키:", "API keys, tokens and SSH keys:")
        .to_string()];
    if p.is_empty() {
        out.push(
            lang.t(
                "저장된 위치를 찾지 못했습니다. 키가 없다는 뜻은 아닙니다.",
                "No stored location was found. This does not mean there are no keys.",
            )
            .to_string(),
        );
        out.push(
            lang.t(
                "쓰던 것은 모두 바꾸십시오.",
                "Replace every one you have used.",
            )
            .to_string(),
        );
    } else {
        out.push(
            lang.t(
                "아래에 없는 것도, 쓰던 것은 모두 바꾸십시오.",
                "Replace every one you have used, even if it is not listed here.",
            )
            .to_string(),
        );
    }
    let none = lang.t(
        "못 찾음. 쓴 적이 있으면 바꾸십시오.",
        "Not found. Replace it if you ever used one.",
    );
    let group = |map: &std::collections::BTreeMap<Kind, Vec<String>>, stores: bool| {
        let rows: Vec<(&str, Vec<&str>)> = Kind::ALL
            .into_iter()
            .filter_map(|k| {
                let name = kind_name(k, lang);
                if let Some(v) = map.get(&k) {
                    return Some((name, v.iter().map(String::as_str).collect()));
                }
                let elsewhere = p.stores.contains_key(&k) || p.settings.contains_key(&k);
                (!elsewhere && k.has_store() == stores).then(|| (name, vec![none]))
            })
            .collect();
        table(&rows)
    };
    for (title, body) in [
        (
            lang.t("키가 저장되는 파일", "Files that store keys"),
            group(&p.stores, true),
        ),
        (
            lang.t(
                "키를 적어 두었을 수 있는 설정 파일",
                "Settings files that may contain keys",
            ),
            group(&p.settings, false),
        ),
        (
            lang.t("환경 변수(이름만)", "Environment variables (names only)"),
            env_lines(p, lang),
        ),
        (
            lang.t(
                "열지 못한 위치 (직접 확인하십시오)",
                "Could not be opened (check these yourself)",
            ),
            p.unopened
                .iter()
                .map(|u| format!("  {}", remedy_sdk::i18n::plain(u, usize::MAX)))
                .collect(),
        ),
    ] {
        if !body.is_empty() {
            out.push(String::new());
            out.push(title.to_string());
            out.extend(body);
        }
    }
    out.push(String::new());
    out.push(
        lang.t(
            "보지 않은 곳: 작업 폴더의 .env · WSL",
            "Not checked: .env files in project folders, WSL",
        )
        .to_string(),
    );
    out.push(
        lang.t(
            "다시 시작하면 나오지 않습니다. 사진으로 찍어 두십시오.",
            "This list is not shown after a restart. Take a photo of it.",
        )
        .to_string(),
    );
    out
}

/// 환경 변수 — 누구의 것인지를 앞에 적는다. 하나도 없으면 *못 찾음* 한 줄이다.
fn env_lines(p: &KeyPlaces, lang: Lang) -> Vec<String> {
    if p.env.is_empty() {
        return vec![format!("  {}", lang.t("못 찾음", "Not found"))];
    }
    let rows: Vec<(&str, Vec<&str>)> = p
        .env
        .iter()
        .map(|e| {
            let who = e.owner.as_deref().unwrap_or(lang.t("(시스템)", "(system)"));
            (who, e.names.iter().map(String::as_str).collect())
        })
        .collect();
    table(&rows)
}

/// `이름  값` 표 — 둘째 값부터는 첫 값에 맞춰 든다. 폭을 넘는 값은 자르지 않고 다음 줄에 4칸 들여 통째로 적는다. 값은
/// 디스크 · 레지스트리의 글자라 제어 문자를 바꿔 적는다(이름은 자르지 않는다).
fn table(rows: &[(&str, Vec<&str>)]) -> Vec<String> {
    let shown = |s: &str| remedy_sdk::i18n::plain(s, usize::MAX);
    let col = rows
        .iter()
        .map(|(name, _)| term::width(&shown(name)))
        .max()
        .unwrap_or_default();
    let mut out = Vec::new();
    for (name, values) in rows {
        let name = shown(name);
        let mut head = format!("  {name}{}  ", " ".repeat(col - term::width(&name)));
        for v in values {
            let v = shown(v);
            if term::width(&head) + term::width(&v) <= COLS {
                out.push(format!("{head}{v}"));
            } else {
                if !head.trim().is_empty() {
                    out.push(head.trim_end().to_string());
                }
                out.push(format!("    {v}"));
            }
            head = " ".repeat(col + 4);
        }
    }
    out
}

/// 창 높이로 나눈다 — 쪽마다 기다리는 줄 하나를 남긴다. 폭을 넘어 꺾이는 줄은 그만큼 센다.
fn pages(lines: &[String], rows: usize, cols: usize) -> Vec<&[String]> {
    let max = rows.saturating_sub(1).max(1);
    let tall = |l: &String| term::width(l).div_ceil(cols.max(1)).max(1);
    let mut out = Vec::new();
    let (mut start, mut used) = (0, 0);
    for (i, l) in lines.iter().enumerate() {
        if used + tall(l) > max && i > start {
            out.push(&lines[start..i]);
            (start, used) = (i, 0);
        }
        used += tall(l);
    }
    out.push(&lines[start..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use remedy_core::key_places::EnvNames;

    fn owned(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn sample() -> KeyPlaces {
        KeyPlaces {
            stores: [
                (
                    Kind::Ai,
                    owned(&[
                        r"C:\Users\alice\.claude\.credentials.json",
                        r"C:\Users\alice\.codex\auth.json",
                    ]),
                ),
                (Kind::Ssh, owned(&[r"C:\Users\alice\.ssh\id_ed25519"])),
            ]
            .into(),
            settings: [
                (Kind::Package, owned(&[r"C:\Users\alice\.npmrc"])),
                (
                    Kind::Docker,
                    owned(&[r"C:\Users\alice\.docker\config.json"]),
                ),
            ]
            .into(),
            env: vec![EnvNames {
                owner: Some("alice".into()),
                names: owned(&["OPENAI_API_KEY"]),
            }],
            unopened: Vec::new(),
        }
    }

    #[test]
    fn the_korean_screen_reads_as_agreed() {
        assert_eq!(
            lines(&sample(), Lang::Ko),
            [
                "API 키 · 토큰 · SSH 키:",
                "아래에 없는 것도, 쓰던 것은 모두 바꾸십시오.",
                "",
                "키가 저장되는 파일",
                r"  AI 서비스    C:\Users\alice\.claude\.credentials.json",
                r"               C:\Users\alice\.codex\auth.json",
                "  소스 저장소  못 찾음. 쓴 적이 있으면 바꾸십시오.",
                "  클라우드     못 찾음. 쓴 적이 있으면 바꾸십시오.",
                r"  SSH 키       C:\Users\alice\.ssh\id_ed25519",
                "",
                "키를 적어 두었을 수 있는 설정 파일",
                r"  패키지 저장소  C:\Users\alice\.npmrc",
                r"  Docker         C:\Users\alice\.docker\config.json",
                "",
                "환경 변수(이름만)",
                "  alice  OPENAI_API_KEY",
                "",
                "보지 않은 곳: 작업 폴더의 .env · WSL",
                "다시 시작하면 나오지 않습니다. 사진으로 찍어 두십시오.",
            ]
        );
    }

    /// 종류마다 적어도 한 번 — 설정 파일로만 찾은 종류를 저장 묶음에서 *못 찾음* 이라고 하지 않는다.
    #[test]
    fn every_kind_appears_and_none_contradicts_itself() {
        for lang in [Lang::Ko, Lang::En] {
            let mut p = sample();
            p.stores.remove(&Kind::Ai);
            p.settings
                .insert(Kind::Ai, owned(&[r"C:\Users\alice\.claude.json"]));
            for p in [KeyPlaces::default(), sample(), p] {
                let l = lines(&p, lang);
                for k in Kind::ALL {
                    let head = format!("  {} ", kind_name(k, lang));
                    assert_eq!(
                        l.iter().filter(|x| x.starts_with(&head)).count(),
                        1,
                        "{l:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn nothing_found_does_not_say_there_are_no_keys() {
        let ko = lines(&KeyPlaces::default(), Lang::Ko).join("\n");
        assert!(ko.contains("키가 없다는 뜻은 아닙니다"), "{ko}");
        assert!(ko.contains("환경 변수(이름만)\n  못 찾음"), "{ko}");
        // 적힌 것이 없으면 '아래에 없는 것도' 라고 하지 않는다. 할 일은 그대로 적는다.
        assert!(ko.contains("\n쓰던 것은 모두 바꾸십시오.\n"), "{ko}");
        assert!(!ko.contains("아래에 없는 것도"), "{ko}");
        let en = lines(&KeyPlaces::default(), Lang::En).join("\n");
        assert!(en.contains("does not mean there are no keys"), "{en}");
        // 찾은 것이 있으면 그 줄이 없다.
        assert!(!lines(&sample(), Lang::Ko)
            .join("\n")
            .contains("뜻은 아닙니다"));
    }

    /// 정한 말만 쓴다 — 빠져나갔는지 · 키가 들었는지는 모른다.
    #[test]
    fn the_screen_does_not_claim_what_it_does_not_know() {
        for p in [sample(), KeyPlaces::default()] {
            let ko = lines(&p, Lang::Ko).join("\n");
            for bad in ["유출", "바꿀 키가 없", "키가 있습니다", "바꿀 키"] {
                assert!(!ko.contains(bad), "{bad}: {ko}");
            }
            let en = lines(&p, Lang::En).join("\n").to_lowercase();
            for bad in ["leaked", "stolen", "no keys to", "keys found"] {
                assert!(!en.contains(bad), "{bad}: {en}");
            }
        }
    }

    /// 긴 경로는 자르지 않고 다음 줄에 통째로 적는다. 그 밖의 줄은 두 언어 모두 80칸 안이다.
    #[test]
    fn long_paths_are_kept_whole_and_other_lines_fit_80_columns() {
        let long = format!(
            r"C:\Users\{}\AppData\Roaming\gcloud\application_default_credentials.json",
            "a".repeat(20)
        );
        let mut p = sample();
        p.stores.insert(Kind::Cloud, vec![long.clone()]);
        for lang in [Lang::Ko, Lang::En] {
            let l = lines(&p, lang);
            let at = l.iter().position(|x| *x == format!("    {long}"));
            let at = at.unwrap_or_else(|| panic!("{l:#?}"));
            assert_eq!(l[at - 1].trim(), kind_name(Kind::Cloud, lang));
            for x in l.iter().filter(|x| !x.contains(&long)) {
                assert!(term::width(x) <= 80, "{}칸: {x}", term::width(x));
            }
            for r in rows(lang) {
                let (term::Row::Group(t) | term::Row::Item(t)) = r else {
                    panic!("묶음 제목과 줄 하나다")
                };
                assert!(term::width(&t) + 6 <= 80);
            }
            assert!(term::width(before(lang)) <= 80);
        }
    }

    /// 이름은 레지스트리의 글자다 — 터미널 제어열이 화면을 바꾸지 못한다.
    #[test]
    fn control_characters_in_a_name_are_not_printed() {
        let mut p = sample();
        p.env[0].names = owned(&["\u{1b}[2JX_TOKEN"]);
        p.unopened = owned(&["C:\\Users\\\u{7}bob"]);
        for l in lines(&p, Lang::Ko) {
            assert!(!l.chars().any(char::is_control), "{l:?}");
        }
    }

    #[test]
    fn what_could_not_be_opened_is_listed_and_the_section_is_absent_otherwise() {
        let mut p = sample();
        assert!(!lines(&p, Lang::Ko).join("\n").contains("열지 못한 위치"));
        p.unopened = owned(&[r"C:\Users\bob\.ssh", r"D:\homes\u65"]);
        let ko = lines(&p, Lang::Ko).join("\n");
        assert!(
            ko.contains(
                "열지 못한 위치 (직접 확인하십시오)\n  C:\\Users\\bob\\.ssh\n  D:\\homes\\u65\n"
            ),
            "{ko}"
        );
    }

    /// 창보다 길면 쪽으로 나뉘고, 이어 붙이면 원래 줄 그대로다. 쪽마다 기다리는 줄 하나가 남는다.
    #[test]
    fn a_long_screen_is_split_to_the_window_without_losing_a_line() {
        let mut p = sample();
        p.stores.insert(
            Kind::Cloud,
            (0..40)
                .map(|i| format!(r"C:\Users\u{i}\.aws\credentials"))
                .collect(),
        );
        let l = lines(&p, Lang::Ko);
        let pages = pages(&l, 30, 80);
        assert!(pages.len() >= 2);
        assert!(pages.iter().all(|p| !p.is_empty() && p.len() <= 29));
        assert_eq!(pages.concat(), l);
        // 창 높이를 모르면(그리는 자리가 아니면) 나누지 않는다.
        assert_eq!(super::pages(&l, usize::MAX, 80).len(), 1);
        // 꺾이는 줄은 두 줄로 센다.
        let wide = vec!["a".repeat(100); 20];
        assert!(super::pages(&wide, 30, 80).iter().all(|p| p.len() <= 14));
    }

    /// 켠 룰이 찾은 작업에서만. 치료를 시작했거나 치료하려다 멈춘 때는 저절로, 그 밖에는 골라서 본다.
    #[test]
    fn it_appears_by_itself_only_after_a_treatment_that_found_something() {
        use Code as C;
        let all = [
            C::NoThreat,
            C::Remediated,
            C::FoundNotRemediated,
            C::PartialFailure,
            C::UsageError,
            C::GuardStop,
            C::IncompleteObservation,
            C::InternalError,
        ];
        for flow in [Flow::Treat, Flow::TreatAll] {
            for code in all {
                assert!(!shows_by_itself(false, true, flow, code), "찾은 것이 없다");
                assert!(shows_by_itself(true, true, flow, code), "{code:?}");
                let stopped = matches!(code, C::UsageError | C::GuardStop | C::InternalError);
                assert_eq!(
                    shows_by_itself(true, false, flow, code),
                    stopped,
                    "{code:?}"
                );
            }
        }
        for flow in [Flow::Scan, Flow::ScanAll, Flow::Verify] {
            for code in all {
                assert!(!shows_by_itself(true, true, flow, code), "{code:?}");
            }
        }
    }
}
