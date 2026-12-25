//! 스키마 검증 — 형태는 serde 가 보고, **의미**는 여기서 본다.
//!
//! P1 이 책임지는 것은 두 가지다.
//!
//! 1. 스키마에 없는 필드를 쓴 `plugin.yaml` 거부 → `deny_unknown_fields` 가 처리한다
//! 2. 아직 구현되지 않은 항목을 쓴 룰이 **예정 Phase 를 포함한 오류**를 받는다
//!
//! 2번이 여기 있는 이유: "지금은 안 된다" 와 "영원히 안 된다" 는 작성자에게
//! 완전히 다른 정보다. 앞의 것은 기다리면 되고 뒤의 것은 설계를 바꿔야 한다.
//! 구분해 주지 않으면 작성자가 우회로를 만들기 시작한다.

use crate::catalog::{Phase, Platform, Subject};
use crate::i18n::{Lang, Text};
use crate::manifest::PluginManifest;
use crate::{IMPLEMENTED_THROUGH, SCHEMA_VERSION};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaIssue {
    /// 문제가 있는 위치. 예: `detect[1].subject`
    pub at: String,
    pub message: Text,
    /// 기다리면 해결되는 문제라면 그 Phase.
    pub available_in: Option<Phase>,
    /// 무엇을 쓸 수 있는지. **유효값을 전수로 준다** (설계-09 P3).
    ///
    /// 알려 주지 않으면 작성자는 문서를 뒤지거나 추측한다. 추측이 한 번 통과하면
    /// 그 추측이 다음 룰에도 쓰인다. 이 검증은 코어가 매니페스트를 로드할 때마다
    /// 도는 쪽이라, 여기서 답을 주지 않으면 실기기에서 막힌 사람이 답을 얻을
    /// 곳이 없다.
    pub valid: Option<Text>,
    /// 근거 문서 앵커. 예: `설계-02 §2` — 영어 화면은 [`crate::lint::doc_anchor`] 로 옮겨 낸다.
    pub doc: Option<&'static str>,
}

impl SchemaIssue {
    fn new(at: impl Into<String>, message: Text, doc: &'static str) -> Self {
        Self {
            at: at.into(),
            message,
            available_in: None,
            valid: None,
            doc: Some(doc),
        }
    }

    fn with_valid(mut self, valid: Text) -> Self {
        self.valid = Some(valid);
        self
    }

    fn available(mut self, p: Phase) -> Self {
        self.available_in = Some(p);
        self
    }

    /// 화면에 내는 글 — `<위치>: <문구>` 와 그 아래 *쓸 수 있는 것* · *근거* 줄. 룰을 싣는 단계가 부른다.
    pub fn render(&self, lang: Lang) -> String {
        let mut s = format!("{}: {}", self.at, self.message.get(lang));
        if let Some(p) = self.available_in {
            s.push_str(&lang.pick(
                format!(" ({} 에서 사용 가능해진다)", p.as_str()),
                format!(" (available from {})", p.as_str()),
            ));
        }
        push_tail(&mut s, self.valid.as_ref(), self.doc, lang);
        s
    }
}

/// 한국어 화면의 글 — [`SchemaIssue::render`] 의 한국어와 같다.
impl std::fmt::Display for SchemaIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.render(Lang::Ko))
    }
}

/// 문제 줄 아래의 *쓸 수 있는 것* · *근거* 줄 — lint 와 validate 의 문제가 같은 꼴로 낸다.
pub(crate) fn push_tail(s: &mut String, valid: Option<&Text>, doc: Option<&str>, lang: Lang) {
    if let Some(v) = valid {
        s.push_str("\n      ");
        s.push_str(lang.t("쓸 수 있는 것", "Options"));
        s.push_str(": ");
        s.push_str(v.get(lang));
    }
    if let Some(d) = doc {
        s.push_str("\n      ");
        s.push_str(lang.t("근거", "Reference"));
        s.push_str(": ");
        s.push_str(&crate::lint::doc_anchor(d, lang));
    }
}

/// 동반 프로그램의 이름 — 본체가 띄우는 폴더이자 그 서명 주석의 이름이다. 룰의 `id` 로는 쓰지 못한다.
pub const COMPANION_ID: &str = "remedy-net";

/// 매니페스트의 의미 검증. 형태 검증은 역직렬화가 이미 끝냈다.
///
/// 여기서 보는 것은 P1 범위에 한정된다. 참조 무결성·정규식 유효성·범위 검사는
/// `plugin lint`(P3) 가 맡는다.
pub fn validate(m: &PluginManifest) -> Vec<SchemaIssue> {
    let mut issues = Vec::new();

    if m.schema_version != SCHEMA_VERSION {
        issues.push(
            SchemaIssue::new(
                "schema_version",
                Text::new(
                    format!(
                        "이 코어는 schema_version {SCHEMA_VERSION} 만 이해한다 (선언: {})",
                        m.schema_version
                    ),
                    format!(
                        "This core understands only schema_version {SCHEMA_VERSION} (declared: {})",
                        m.schema_version
                    ),
                ),
                "설계-02 §8",
            )
            .with_valid(Text::same(SCHEMA_VERSION.to_string())),
        );
    }

    check_min_core(m, &mut issues);
    // 데이터 · 네트워크 룰의 갈래보다 먼저 본다 — 그 갈래는 아래에서 일찍 끝난다.
    check_product(m, &mut issues);
    check_added(m, &mut issues);
    check_terms(m, &mut issues);
    // 꼭 할 일은 룰의 종류와 무관한 최상위 칸이다 — 데이터 · 네트워크 룰의 갈래가 일찍 끝나도 줄 · 폭 · 요구 판을 본다.
    check_must_do(m, &mut issues);
    check_key_places(m, &mut issues);

    // 동반 프로그램의 이름은 룰이 쓰지 못한다 — 본체는 그 이름으로 서명된 폴더의 실행 파일을 띄운다
    // (설계-04 §1 *동반 모듈*). 룰에 그 이름의 서명이 생기는 길을 문법에서 닫는다.
    if m.id == COMPANION_ID {
        issues.push(SchemaIssue::new(
            "id",
            Text::new(
                format!("'{COMPANION_ID}' 은 동반 프로그램의 이름이다 — 룰의 id 로 쓸 수 없다"),
                format!(
                    "'{COMPANION_ID}' is the name of the companion program — it cannot be used as \
                     this rule's id"
                ),
            ),
            "설계-04 §1",
        ));
    }

    // **데이터 룰은 아무것도 보지 않는다** — 동반 프로그램이 읽는 기준을 담을 뿐이다(코어 1.12.0).
    // 네트워크 점검 룰처럼 아래의 "비어 있다" 검사가 뒤집힌다. `network` 를 함께 적은 것도 여기서 막는다.
    if m.kind == Some(crate::manifest::PluginKind::Data) {
        check_data(m, &mut issues);
        return issues;
    }

    // **네트워크 점검 룰은 이 기계를 보지 않는다** — 아래의 "비어 있다" 검사가 전부 뒤집힌다
    // (있어야 할 것이 없어야 할 것이 된다). 그 룰의 검사는 따로 하고 여기서 끝낸다.
    if m.network.is_some() {
        check_network(m, &mut issues);
        return issues;
    }

    if m.verdict.require.trim().is_empty() {
        issues.push(
            SchemaIssue::new(
                "verdict.require",
                Text::new(
                    "비어 있다. 무엇이 서야 판정이 서는지 적어야 한다",
                    "It is empty. Write what must hold for the verdict to stand",
                ),
                "설계-02 §5",
            )
            .with_valid(rule_ids(m)),
        );
    }

    if m.scan_roots.is_empty() {
        issues.push(SchemaIssue::new(
            "scan_roots",
            Text::new(
                "비어 있다. scan_roots 는 읽기 권한 상한이므로 최소 하나가 있어야 한다",
                "It is empty. scan_roots is the upper bound of read access, so it needs at least \
                 one entry",
            ),
            "설계-02 §2",
        ));
    }

    // **점검이라고 선언했으면 바꾸지 않는다.** 둘을 함께 적으면 코어는 점검
    // 어휘로 보고하면서 파괴를 계획한다 — 고객은 *취약* 이라고 읽고 기계는
    // 지워진다. 경고가 아니라 오류다: 사람이 판단할 재료가 아니라 모순이다.
    if m.kind == Some(crate::manifest::PluginKind::Check) && m.remediate.is_some() {
        issues.push(
            SchemaIssue::new(
                "remediate",
                Text::new(
                    "kind: check 는 바꾸지 않는다고 선언한 것인데 remediate 가 있다",
                    "kind: check declares that the rule changes nothing, but remediate is present",
                ),
                "설계-02 §2",
            )
            .with_valid(Text::new(
                "remediate 를 빼거나 kind 를 빼라",
                "Remove remediate or remove kind",
            )),
        );
    }

    check_unconfirmed(m, &mut issues);
    check_hash_large(m, &mut issues);
    check_glob_tokens(m, &mut issues);
    check_labels(m, &mut issues);

    if m.detect.is_empty() {
        issues.push(SchemaIssue::new(
            "detect",
            Text::new("규칙이 하나도 없다", "There are no detect rules"),
            "설계-02 §4",
        ));
    }

    // subjects 선언과 실제 사용의 일치. "선언한 것만 볼 수 있다" (설계-02 §4).
    for (i, rule) in m.detect.iter().enumerate() {
        if !m.subjects.contains(&rule.subject) {
            issues.push(
                SchemaIssue::new(
                    format!("detect[{i}].subject"),
                    Text::new(
                        format!(
                            "'{}' 를 쓰려면 최상위 subjects 에 선언해야 한다",
                            rule.subject.id()
                        ),
                        format!(
                            "To use '{}', declare it in the top-level subjects",
                            rule.subject.id()
                        ),
                    ),
                    "설계-02 §4",
                )
                .with_valid(if m.subjects.is_empty() {
                    Text::new("(subjects 가 비어 있다)", "(subjects is empty)")
                } else {
                    Text::same(
                        m.subjects
                            .iter()
                            .map(|s| s.id())
                            .collect::<Vec<_>>()
                            .join(" · "),
                    )
                }),
            );
        }
    }

    // 아직 구현되지 않은 subject. 예정 Phase 를 반드시 함께 알려 준다.
    for (i, subject) in m.subjects.iter().enumerate() {
        if let Some(phase) = pending(*subject) {
            issues.push(
                SchemaIssue::new(
                    format!("subjects[{i}]"),
                    Text::new(
                        format!(
                            "'{}' 의 수집기는 아직 없다 (현재 코어: {})",
                            subject.id(),
                            IMPLEMENTED_THROUGH.as_str()
                        ),
                        format!(
                            "There is no collector for '{}' yet (current core: {})",
                            subject.id(),
                            IMPLEMENTED_THROUGH.as_str()
                        ),
                    ),
                    "설계-09 §3.3",
                )
                .with_valid(Text::same(implemented_subjects()))
                .available(phase),
            );
        }
    }

    // 재귀 삭제는 guard 없이 계획에 들어갈 수 없다 (설계-03 §4).
    // 문법 수준에서 막는 편이 계획기까지 가서 거부되는 것보다 낫다.
    if let Some(rem) = &m.remediate {
        for (i, t) in rem.remove.iter().enumerate() {
            if let crate::manifest::RemoveTarget::Path(p) = t {
                if p.recursive && p.guard.is_none() {
                    issues.push(
                        SchemaIssue::new(
                            format!("remediate.remove[{i}]"),
                            Text::new(
                                "recursive: true 는 guard 를 요구한다. guard 는 그 디렉터리 안에서 악성으로 판정된 파일 증거를 가리켜야 한다",
                                "recursive: true requires guard. guard must point to file \
                                 evidence judged malicious inside that directory",
                            ),
                            "설계-03 §4",
                        )
                        .with_valid(rule_ids(m)),
                    );
                }
            }
        }
    }

    // 서명된 악성코드 예외는 주체를 특정해야 한다. 빈 항목은 포괄적 무시가 된다.
    for (i, sm) in m.signed_malware.iter().enumerate() {
        if sm.subject.is_none() && sm.thumbprint.is_none() {
            issues.push(
                SchemaIssue::new(
                    format!("signed_malware[{i}]"),
                    Text::new(
                        "subject 또는 thumbprint 중 하나는 있어야 한다. 둘 다 없으면 포괄적 무시가 된다",
                        "Either subject or thumbprint is required. If neither is given, the \
                         entry becomes a blanket exception",
                    ),
                    "설계-03 §3 2층",
                )
                .with_valid(Text::new(
                    "subject: '<서명 주체>' 또는 thumbprint: '<지문>'",
                    "subject: '<signer>' or thumbprint: '<thumbprint>'",
                )),
            );
        }
    }

    issues
}

/// `verdict.unconfirmed` 를 쓸 수 있는 룰인가 (2026-11-09 · 코어 1.3.0).
///
/// - **점검(`kind: check`)만 쓴다.** 치료 룰의 6 은 *"다 보지 못했다"* 하나이고, 치료 룰이 *"찾았지만
///   모른다"* 를 말하면 계획은 서지 않는데 판정 화면은 위협을 말한다 — 둘 중 하나는 거짓이다.
/// - **까닭은 두 언어로.** 사유 줄이 결론의 유일한 설명이다 — 한쪽이 비면 그 언어로 돌린 무인
///   배포는 6 의 까닭을 읽지 못한다(2026-09-14 의 영어 화면과 같은 결함).
/// - **`min_core` 는 1.3.0 이상.** 낮은 코어는 이 칸을 모른다 — 매니페스트를 읽다 멈추거나(모르는 칸
///   거부) 그보다 낮으면 칸을 버리고 *확인 필요* 를 0 으로 낸다. 요구 판을 적어야 로드 단계가 그 차이를
///   말한다([`check_min_core`]).
fn check_unconfirmed(m: &PluginManifest, issues: &mut Vec<SchemaIssue>) {
    if m.verdict.unconfirmed.is_empty() {
        return;
    }
    if m.kind != Some(crate::manifest::PluginKind::Check) {
        issues.push(
            SchemaIssue::new(
                "verdict.unconfirmed",
                Text::new(
                    "점검 룰(kind: check)만 쓸 수 있다 — 치료 룰의 6 은 '다 보지 못했다' 하나다",
                    "Only check rules (kind: check) can use it — for a treatment rule, exit code 6 \
                     means only 'not everything could be seen'",
                ),
                "docs/plugin-guide/24-check-plugins.md",
            )
            .with_valid(Text::new(
                "kind: check 를 적거나 verdict.unconfirmed 를 빼라",
                "Write kind: check or remove verdict.unconfirmed",
            )),
        );
    }
    for (i, u) in m.verdict.unconfirmed.iter().enumerate() {
        for lang in ["ko", "en"] {
            if u.why.get(lang).is_none_or(|t| t.trim().is_empty()) {
                issues.push(
                    SchemaIssue::new(
                        format!("verdict.unconfirmed[{i}].why"),
                        Text::new(
                            format!("'{lang}' 까닭이 없다 — 사유 줄이 6 의 유일한 설명이다"),
                            format!(
                                "The '{lang}' reason is missing — the reason line is the only \
                                 explanation of exit code 6"
                            ),
                        ),
                        "docs/plugin-guide/24-check-plugins.md",
                    )
                    .with_valid(Text::same("why: { ko: '…', en: '…' }")),
                );
            }
        }
    }
    const SINCE: (u64, u64, u64) = (1, 3, 0);
    if semver3(&m.min_core).is_some_and(|v| v < SINCE) {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!(
                        "verdict.unconfirmed 는 코어 1.3.0 부터 있다 — min_core '{}' 로는 낮은 코어가 이 룰을 \
                         받아 확인 필요를 내지 못한다",
                        m.min_core
                    ),
                    format!(
                        "verdict.unconfirmed is available from core 1.3.0 — with min_core '{}', an \
                         older core accepts this rule but cannot report 'needs review'",
                        m.min_core
                    ),
                ),
                "설계-02 §10",
            )
            .with_valid(min_core_at_least("1.3.0")),
        );
    }
}

/// `min_core` 를 그 판 이상으로 올리라는 *쓸 수 있는 것* 줄.
fn min_core_at_least(v: &str) -> Text {
    Text::new(
        format!("min_core: \"{v}\" 이상"),
        format!("min_core: \"{v}\" or later"),
    )
}

/// 제품 이름의 글자 상한 — 화면의 한 줄(*"PHP 를 … 이상으로 올리면"*)에 이름 그대로 적힌다.
const PRODUCT_MAX_CHARS: usize = 40;

/// `product` — 같은 제품의 점검 룰을 묶는 열쇠 (2026-11-16 · 코어 1.21.0 · 목표 remedy_기본검사_룰관리 결정 ④).
///
/// - **점검 룰(`kind: check`)에만.** 묶음은 점검의 발견을 모아 '어디까지 올리면 모두 해결되는가' 를 적는 자리다 —
///   다른 룰에 적으면 아무 데도 쓰이지 않는데 쓰인 줄 안다.
/// - **한 줄 · 40자 안 · 앞뒤 빈칸 없이.** 화면에 이름 그대로 적힌다.
/// - **`min_core` 는 1.21.0 이상.** 낮은 코어는 이 칸을 모른다(매니페스트를 읽다 멈춘다).
fn check_product(m: &PluginManifest, issues: &mut Vec<SchemaIssue>) {
    const GUIDE: &str = "docs/plugin-guide/24-check-plugins.md";
    let Some(p) = &m.product else {
        return;
    };
    if m.kind != Some(crate::manifest::PluginKind::Check) {
        issues.push(SchemaIssue::new(
            "product",
            Text::new(
                "점검 룰(kind: check)에만 적는다 — 다른 룰에서는 묶음에 쓰이지 않는다",
                "Write it only on check rules (kind: check) — on other rules it is not used for \
                 grouping",
            ),
            GUIDE,
        ));
    }
    let problem = if p.trim().is_empty() {
        Some(Text::new(
            "비어 있다 — 제품 이름을 적는다",
            "It is empty — write the product name",
        ))
    } else if p.trim() != p {
        Some(Text::new(
            "앞뒤에 빈칸이 있다 — 화면에 이름 그대로 적힌다",
            "It has leading or trailing spaces — the name appears on screen as written",
        ))
    } else if p.chars().any(char::is_control) {
        Some(Text::new(
            "줄바꿈 · 제어 문자가 있다 — 화면의 한 줄에 적힌다",
            "It has a line break · control character — it appears on one line of the screen",
        ))
    } else if p.chars().count() > PRODUCT_MAX_CHARS {
        Some(Text::new(
            format!("{PRODUCT_MAX_CHARS}자를 넘는다 — 제품 이름만 적는다"),
            format!(
                "It is longer than {PRODUCT_MAX_CHARS} characters — write only the product name"
            ),
        ))
    } else {
        None
    };
    if let Some(why) = problem {
        issues.push(
            SchemaIssue::new("product", why, GUIDE).with_valid(Text::new(
                "product: PHP — 제품 이름 한 줄",
                "product: PHP — the product name on one line",
            )),
        );
    }
    const SINCE: (u64, u64, u64) = (1, 21, 0);
    if semver3(&m.min_core).is_some_and(|v| v < SINCE) {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!(
                        "product 는 코어 1.21.0 부터 있다 — min_core '{}' 로는 낮은 코어가 이 룰을 읽다 멈춘다",
                        m.min_core
                    ),
                    format!(
                        "product is available from core 1.21.0 — with min_core '{}', an older core \
                         stops while reading this rule",
                        m.min_core
                    ),
                ),
                "설계-02 §10",
            )
            .with_valid(min_core_at_least("1.21.0")),
        );
    }
}

/// `added` — 이 룰이 맡은 위협을 꾸러미에 더한 날 (2026-11-19 · 코어 1.25.0).
///
/// - **`YYYY-MM-DD` 로, 있는 날만.** 고르는 화면이 그 날로 *새로 추가된 항목* 을 가르고 날짜를 붙인다 — 꼴이 틀리면
///   새 룰이 맨 위에서 조용히 빠진다.
/// - **데이터 룰에는 적지 않는다.** 고르는 화면에 서지 않는 룰이라 아무 데도 쓰이지 않는데 쓰인 줄 안다.
/// - **`min_core` 는 1.25.0 이상.** 낮은 코어는 이 칸을 모른다(매니페스트를 읽다 멈춘다).
fn check_added(m: &PluginManifest, issues: &mut Vec<SchemaIssue>) {
    const GUIDE: &str = "docs/plugin-guide/10-manifest.md";
    let Some(date) = &m.added else {
        return;
    };
    if m.kind == Some(crate::manifest::PluginKind::Data) {
        issues.push(SchemaIssue::new(
            "added",
            Text::new(
                "데이터 룰에는 적지 않는다 — 고르는 화면에 서지 않는다",
                "Do not write it on data rules — they do not appear on the selection screen",
            ),
            GUIDE,
        ));
    }
    if crate::utc::day_number(date).is_none() {
        issues.push(
            SchemaIssue::new(
                "added",
                Text::new(
                    format!("'{date}' 을 날짜로 읽지 못했다 — YYYY-MM-DD 의 있는 날이어야 한다"),
                    format!(
                        "'{date}' could not be read as a date — it must be a real day in YYYY-MM-DD"
                    ),
                ),
                GUIDE,
            )
            .with_valid(Text::new(
                "added: \"2026-11-19\" — 이 위협을 더한 한국 날짜",
                "added: \"2026-11-19\" — the date (Korea time) this threat was added",
            )),
        );
    }
    const SINCE: (u64, u64, u64) = (1, 25, 0);
    if semver3(&m.min_core).is_some_and(|v| v < SINCE) {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!(
                        "added 는 코어 1.25.0 부터 있다 — min_core '{}' 로는 낮은 코어가 이 룰을 읽다 멈춘다",
                        m.min_core
                    ),
                    format!(
                        "added is available from core 1.25.0 — with min_core '{}', an older core \
                         stops while reading this rule",
                        m.min_core
                    ),
                ),
                "설계-02 §10",
            )
            .with_valid(min_core_at_least("1.25.0")),
        );
    }
}

/// `terms` — 화면이 판정을 말하는 낱말 묶음 (2026-12-04 · 코어 1.32.0).
///
/// - **점검 룰(`kind: check`)에만.** 치료 룰 · 데이터 룰의 화면은 이 칸을 읽지 않는다 — 적으면 아무 데도 쓰이지 않는데
///   쓰인 줄 안다.
/// - **네트워크 점검 룰은 그 화면이 하는 말을 적는다.** 화면은 동반 프로그램(`remedy-net`)이 짓는다 — `network: kex`
///   는 *적용 · 미적용* 으로 말하므로 `adoption`, `network: url` 은 *취약* 으로 말하므로 적지 않는다(1.33.0).
/// - **`min_core` 는 1.32.0 이상.** 낮은 코어는 이 칸을 모른다(매니페스트를 읽다 멈춘다).
fn check_terms(m: &PluginManifest, issues: &mut Vec<SchemaIssue>) {
    const GUIDE: &str = "docs/plugin-guide/24-check-plugins.md";
    if m.terms.is_none() {
        return;
    }
    if m.kind != Some(crate::manifest::PluginKind::Check) {
        issues.push(
            SchemaIssue::new(
                "terms",
                Text::new(
                    "점검 룰(kind: check)만 쓸 수 있다 — 치료 룰 · 데이터 룰의 화면은 이 칸을 읽지 않는다",
                    "Only check rules (kind: check) can use it — the screens of treatment rules · \
                     data rules do not read this field",
                ),
                GUIDE,
            )
            .with_valid(Text::new(
                "kind: check 를 적거나 terms 를 빼라",
                "Write kind: check or remove terms",
            )),
        );
    }
    if let Some(n) = m.network {
        if n.terms() != m.terms {
            issues.push(
                SchemaIssue::new(
                    "terms",
                    Text::new(
                        format!(
                            "network: {} 의 화면(remedy-net {})은 이 낱말 묶음으로 말하지 않는다",
                            n.id(),
                            n.id()
                        ),
                        format!(
                            "The screen of network: {} (remedy-net {}) does not use this set of \
                             words",
                            n.id(),
                            n.id()
                        ),
                    ),
                    GUIDE,
                )
                .with_valid(match n.terms() {
                    Some(_) => Text::same("terms: adoption"),
                    None => Text::new("terms 를 빼라", "Remove terms"),
                }),
            );
        }
    }
    const SINCE: (u64, u64, u64) = (1, 32, 0);
    if semver3(&m.min_core).is_some_and(|v| v < SINCE) {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!(
                        "terms 는 코어 1.32.0 부터 있다 — min_core '{}' 로는 낮은 코어가 이 룰을 읽다 멈춘다",
                        m.min_core
                    ),
                    format!(
                        "terms is available from core 1.32.0 — with min_core '{}', an older core \
                         stops while reading this rule",
                        m.min_core
                    ),
                ),
                "설계-02 §10",
            )
            .with_valid(min_core_at_least("1.32.0")),
        );
    }
}

/// `detect[].label` — 찾은 줄 아래의 문구 (2026-11-13 · 코어 1.13.0).
///
/// - **두 언어로.** 화면이 찾은 줄 아래에 그 언어의 것을 적는다 — 한쪽이 비면 그 언어의 화면과
///   무인 배포가 찾은 것의 뜻을 읽지 못한다.
/// - **한 줄로.** 번호 줄 바로 아래 한 줄에 적힌다 — 줄바꿈이 있으면 다음 번호 줄과 섞인다.
/// - **`min_core` 는 1.13.0 이상.** 낮은 코어는 이 칸을 모른다(매니페스트를 읽다 멈춘다).
fn check_labels(m: &PluginManifest, issues: &mut Vec<SchemaIssue>) {
    let mut any = false;
    for (i, rule) in m.detect.iter().enumerate() {
        let Some(label) = &rule.label else {
            continue;
        };
        any = true;
        for lang in ["ko", "en"] {
            let text = label.get(lang).map(|t| t.trim()).unwrap_or_default();
            let problem = if text.is_empty() {
                Text::new(
                    format!("'{lang}' 문구가 없다 — 그 언어의 화면에 찾은 것의 뜻이 빠진다"),
                    format!(
                        "The '{lang}' text is missing — the screen in that language loses what the \
                         finding means"
                    ),
                )
            } else if text.contains(['\n', '\r']) {
                Text::new(
                    format!("'{lang}' 문구에 줄바꿈이 있다 — 찾은 줄 아래 한 줄로 적힌다"),
                    format!(
                        "The '{lang}' text has a line break — it appears as one line under the \
                         finding line"
                    ),
                )
            } else {
                continue;
            };
            issues.push(
                SchemaIssue::new(
                    format!("detect[{i}].label"),
                    problem,
                    "docs/plugin-guide/20-detect-recipes.md",
                )
                .with_valid(Text::new(
                    "label: { ko: '…', en: '…' } — 한 줄씩",
                    "label: { ko: '…', en: '…' } — one line each",
                )),
            );
        }
    }
    const SINCE: (u64, u64, u64) = (1, 13, 0);
    if any && semver3(&m.min_core).is_some_and(|v| v < SINCE) {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!(
                        "detect[].label 은 코어 1.13.0 부터 있다 — min_core '{}' 로는 낮은 코어가 이 룰을 읽다 멈춘다",
                        m.min_core
                    ),
                    format!(
                        "detect[].label is available from core 1.13.0 — with min_core '{}', an \
                         older core stops while reading this rule",
                        m.min_core
                    ),
                ),
                "설계-02 §10",
            )
            .with_valid(min_core_at_least("1.13.0")),
        );
    }
}

/// 꼭 할 일의 줄 수 상한 — 찾은 항목마다 붙으므로 길면 한 화면에 항목이 몇 개 들지 않는다.
const MUST_DO_MAX_LINES: usize = 3;

/// 꼭 할 일 한 줄의 폭 상한(칸) — 화면이 찾은 항목 아래에 4칸 들이고 머리(`꼭 할 일: ` 10칸 · `Must do: ` 9칸)를 붙여
/// 적는다. 4 + 10 + 66 = 80칸 콘솔에서 넘치지 않는 폭이다. 메뉴 화면의 시험(`remedy-cli`)이 이 수로 조립된 줄을 잰다.
pub const MUST_DO_MAX_WIDTH: usize = 66;

/// `must_do` — 찾았거나 치료한 뒤 사람이 할 일 (2026-12-09 · 코어 1.35.0).
///
/// - **두 언어로.** 화면이 찾은 항목 아래에 그 언어의 것을 적는다 — 한쪽이 비면 그 언어의 화면에서 할 일이 빠진다.
///   `ko` · `en` 밖의 키는 보지 않는다(`detect[].label` 과 같다).
/// - **줄마다 한 줄 · 66칸 안.** 항목 아래 4칸 들임과 머리 뒤에 적힌다 — 줄바꿈 · 제어 문자가 있거나 넓으면 80칸 콘솔에서 줄이
///   꺾여 다음 항목과 섞인다. 폭은 화면과 같게 센다([`screen_width`]).
/// - **1 ~ 3줄.** 빈 목록은 칸을 쓰지 않은 것과 같다 — 화면이 그 줄을 내지 않는다.
/// - **`min_core` 는 1.35.0 이상.** 낮은 코어는 이 칸을 모른다(매니페스트를 읽다 멈춘다).
fn check_must_do(m: &PluginManifest, issues: &mut Vec<SchemaIssue>) {
    const GUIDE: &str = "docs/plugin-guide/10-manifest.md";
    if m.must_do.is_empty() {
        return;
    }
    let n = m.must_do.len();
    if n > MUST_DO_MAX_LINES {
        issues.push(
            SchemaIssue::new(
                "must_do",
                Text::new(
                    format!(
                        "{n}줄이다 — {MUST_DO_MAX_LINES}줄까지 적는다. 찾은 항목마다 붙어 길면 한 화면에 \
                         항목이 몇 개 들지 않는다"
                    ),
                    format!(
                        "It has {n} lines — write up to {MUST_DO_MAX_LINES}. It appears under every \
                         finding, so longer text leaves room for only a few findings on one screen"
                    ),
                ),
                GUIDE,
            )
            .with_valid(must_do_shape()),
        );
    }
    for (i, line) in m.must_do.iter().enumerate() {
        for lang in ["ko", "en"] {
            let text = line.get(lang).map(String::as_str).unwrap_or_default();
            let width = screen_width(text);
            let problem = if text.trim().is_empty() {
                Text::new(
                    format!("'{lang}' 줄이 없다 — 그 언어의 화면에서 할 일이 빠진다"),
                    format!(
                        "The '{lang}' line is missing — the screen in that language loses what to do"
                    ),
                )
            } else if text.chars().any(char::is_control) {
                Text::new(
                    format!("'{lang}' 줄에 줄바꿈 · 제어 문자가 있다 — 찾은 항목 아래 한 줄로 적힌다"),
                    format!(
                        "The '{lang}' line has a line break · control character — it appears as one \
                         line under the finding"
                    ),
                )
            } else if width > MUST_DO_MAX_WIDTH {
                Text::new(
                    format!(
                        "'{lang}' 줄이 {width}칸이다 — {MUST_DO_MAX_WIDTH}칸까지 적는다(ASCII 밖의 글자는 \
                         2칸). 항목 아래 4칸 들임과 머리 '꼭 할 일:' 뒤에 적혀 넘으면 80칸 화면에서 줄이 꺾인다"
                    ),
                    format!(
                        "The '{lang}' line is {width} columns wide — keep it within \
                         {MUST_DO_MAX_WIDTH} (characters outside ASCII count as 2). It follows a 4-column \
                         indent and the 'Must do:' label under the finding, so a wider line wraps on an \
                         80-column screen"
                    ),
                )
            } else {
                continue;
            };
            issues.push(
                SchemaIssue::new(format!("must_do[{i}]"), problem, GUIDE)
                    .with_valid(must_do_shape()),
            );
        }
    }
    const SINCE: (u64, u64, u64) = (1, 35, 0);
    if semver3(&m.min_core).is_some_and(|v| v < SINCE) {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!(
                        "must_do 는 코어 1.35.0 부터 있다 — min_core '{}' 로는 낮은 코어가 이 룰을 읽다 멈춘다",
                        m.min_core
                    ),
                    format!(
                        "must_do is available from core 1.35.0 — with min_core '{}', an older core \
                         stops while reading this rule",
                        m.min_core
                    ),
                ),
                "설계-02 §10",
            )
            .with_valid(min_core_at_least("1.35.0")),
        );
    }
}

/// 꼭 할 일을 고칠 때 적는 *쓸 수 있는 것* 줄.
fn must_do_shape() -> Text {
    Text::new(
        format!(
            "must_do: [{{ ko: '…', en: '…' }}] — 1 ~ {MUST_DO_MAX_LINES}줄 · 줄마다 {MUST_DO_MAX_WIDTH}칸 안"
        ),
        format!(
            "must_do: [{{ ko: '…', en: '…' }}] — 1 to {MUST_DO_MAX_LINES} lines · each within \
             {MUST_DO_MAX_WIDTH} columns"
        ),
    )
}

/// `key_places` — 키가 저장되는 위치를 보여 준다 (코어 1.40.0).
///
/// - **위협을 찾는 룰에만.** 점검 룰(`kind: check`)이 찾는 것은 취약한 상태라 키가 빠져나갔다는 근거가 아니고, 데이터 ·
///   네트워크 룰은 이 PC 에서 찾는 것이 없다. 켜 두면 켠 줄 알지만 나오지 않는다.
/// - **Windows 룰에만.** 위치 표가 Windows 의 자리뿐이다.
/// - **`min_core` 는 1.40.0 이상.** 낮은 코어는 이 칸을 모른다(매니페스트를 읽다 멈춘다).
fn check_key_places(m: &PluginManifest, issues: &mut Vec<SchemaIssue>) {
    const GUIDE: &str = "docs/plugin-guide/10-manifest.md";
    if !m.key_places {
        return;
    }
    if m.kind.is_some() || m.network.is_some() {
        issues.push(SchemaIssue::new(
            "key_places",
            Text::new(
                "위협을 찾는 룰에만 켠다 — 점검 · 데이터 · 네트워크 룰은 키를 훔친 악성코드를 찾는 룰이 아니라 \
                 화면이 나오지 않는다",
                "Turn this on only in a rule that finds a threat — a check, data or network rule does not find \
                 malware that steals keys, so the screen never appears",
            ),
            GUIDE,
        ));
    }
    if m.platforms != [Platform::Windows] {
        issues.push(
            SchemaIssue::new(
                "key_places",
                Text::new(
                    "Windows 룰에만 켠다 — 엔진의 위치 표가 Windows 의 자리뿐이다",
                    "Turn this on only in a Windows rule — the engine's list of places covers Windows only",
                ),
                GUIDE,
            )
            .with_valid(Text::same("platforms: [windows]")),
        );
    }
    const SINCE: (u64, u64, u64) = (1, 40, 0);
    if semver3(&m.min_core).is_some_and(|v| v < SINCE) {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!(
                        "key_places 는 코어 1.40.0 부터 있다 — min_core '{}' 로는 낮은 코어가 이 룰을 읽다 멈춘다",
                        m.min_core
                    ),
                    format!(
                        "key_places is available from core 1.40.0 — with min_core '{}', an older core \
                         stops while reading this rule",
                        m.min_core
                    ),
                ),
                "설계-02 §10",
            )
            .with_valid(min_core_at_least("1.40.0")),
        );
    }
}

/// 화면 폭(칸) — **ASCII 는 1칸, 그 밖은 2칸**으로 센다. 메뉴 화면이 줄을 재는 셈(`remedy-cli` 의 `term::width`)과
/// 같다: 한글은 2칸이고, 폭이 모호한 기호(`·` `—`)를 한국어 콘솔 호스트가 2칸으로 그린다. SDK 는 `remedy-cli` 에
/// 기대지 못해 여기 따로 둔다. 이스케이프는 세지 않는 쪽이 화면의 셈이지만, 꼭 할 일은 제어 문자를 받지 않으므로
/// 여기 오는 글에는 없다.
fn screen_width(s: &str) -> usize {
    s.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum()
}

/// 네트워크 점검 룰(`network`)의 모양 (2026-11-10 · 코어 1.4.0).
///
/// - **점검(`kind: check`)이다.** 본체는 `remedy-net` 의 종료 코드만 받고, 그것으로 아무것도 바꾸지
///   않는다 — 치료 경로에 네트워크가 없다는 것(설계-01 D9)이 이 줄에서 지켜진다.
/// - **이 기계를 읽는 칸은 전부 비어 있다.** 채워 두면 서명된 룰이 *"이 자리를 읽는다"* 고 적어 놓고
///   실제로는 읽지 않는다 — 받는 사람이 룰을 읽어 아는 것과 도구가 하는 것이 갈린다.
/// - **`min_core` 는 값마다 생긴 코어 이상**(url 1.4.0 · kex 1.33.0). 낮은 코어는 이 칸을 모른다(매니페스트를 읽다
///   멈춘다).
/// - **화면이 적용 · 미적용으로 말하는 값(kex)은 `terms: adoption` 을 적는다** — 화면과 매니페스트가 같은 말을 하게.
fn check_network(m: &PluginManifest, issues: &mut Vec<SchemaIssue>) {
    const DOC: &str = "docs/plugin-guide/24-check-plugins.md";
    if m.kind != Some(crate::manifest::PluginKind::Check) {
        issues.push(
            SchemaIssue::new(
                "network",
                Text::new(
                    "네트워크 점검은 kind: check 여야 한다 — 본체는 그 결과로 아무것도 바꾸지 않는다",
                    "A network check must be kind: check — the main program changes nothing based \
                     on its result",
                ),
                DOC,
            )
            .with_valid(Text::same("kind: check")),
        );
    }
    for at in local_fields(m) {
        issues.push(
            SchemaIssue::new(
                at,
                Text::new(
                    "네트워크 점검 룰은 이 기계를 보지 않는다 — 이 칸은 비워야 한다",
                    "A network check rule does not look at this machine — this field must be empty",
                ),
                DOC,
            )
            .with_valid(empty_them()),
        );
    }
    // remediate 는 위 `kind: check` 와 함께면 모순이고, kind 가 빠졌으면 여기서 따로 말한다.
    if m.remediate.is_some() {
        issues.push(SchemaIssue::new(
            "remediate",
            Text::new(
                "네트워크 점검 룰은 치료하지 않는다 — remediate 를 뺄 것",
                "A network check rule does not treat anything — remove remediate",
            ),
            DOC,
        ));
    }
    let Some(n) = m.network else {
        return;
    };
    let (a, b, c) = n.since();
    if semver3(&m.min_core).is_some_and(|v| v < (a, b, c)) {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!(
                        "network: {} 는 코어 {a}.{b}.{c} 부터 있다 — min_core '{}' 로는 낮은 코어가 이 룰을 읽다 멈춘다",
                        n.id(),
                        m.min_core
                    ),
                    format!(
                        "network: {} is available from core {a}.{b}.{c} — with min_core '{}', an \
                         older core stops while reading this rule",
                        n.id(),
                        m.min_core
                    ),
                ),
                "설계-02 §10",
            )
            .with_valid(min_core_at_least(&format!("{a}.{b}.{c}"))),
        );
    }
    if n.terms().is_some() && m.terms.is_none() {
        issues.push(
            SchemaIssue::new(
                "terms",
                Text::new(
                    format!(
                        "network: {} 의 화면(remedy-net {})은 적용 · 미적용으로 말한다 — terms: adoption 을 적어라",
                        n.id(),
                        n.id()
                    ),
                    format!(
                        "The screen of network: {} (remedy-net {}) speaks in applied · not applied \
                         — write terms: adoption",
                        n.id(),
                        n.id()
                    ),
                ),
                DOC,
            )
            .with_valid(Text::same("terms: adoption")),
        );
    }
}

/// 이 기계를 읽는 칸을 비우라고 할 때 적는 고칠 길.
fn empty_them() -> Text {
    Text::new(
        "비우거나 지울 것 (scan_roots · subjects · detect 는 [] 로 적는다)",
        "Empty it or delete it (write scan_roots · subjects · detect as [])",
    )
}

/// 이 기계를 읽는 칸 가운데 채워진 것 — 네트워크 점검 룰과 데이터 룰은 이것이 비어야 한다.
fn local_fields(m: &PluginManifest) -> Vec<&'static str> {
    let filled: [(&'static str, bool); 13] = [
        ("scan_roots", !m.scan_roots.is_empty()),
        ("subjects", !m.subjects.is_empty()),
        ("subject_roots", !m.subject_roots.is_empty()),
        ("text_config_dirs", !m.text_config_dirs.is_empty()),
        ("hash_large", !m.hash_large.is_empty()),
        ("file_names", !m.file_names.is_empty()),
        ("archive_members", !m.archive_members.is_empty()),
        ("allow_removable", m.allow_removable),
        ("signed_malware", !m.signed_malware.is_empty()),
        ("detect", !m.detect.is_empty()),
        (
            "verdict",
            !m.verdict.require.trim().is_empty() || !m.verdict.unconfirmed.is_empty(),
        ),
        ("collect_extra", !m.collect_extra.is_empty()),
        ("submit_hint", m.submit_hint.is_some()),
    ];
    filled
        .iter()
        .filter(|(_, on)| *on)
        .map(|(at, _)| *at)
        .collect()
}

/// 데이터 룰(`kind: data`)의 모양 (2026-11-13 · 코어 1.12.0).
///
/// - **아무것도 보지 않는다.** 동반 프로그램이 읽는 기준 파일을 담을 뿐이라, 이 기계를 읽는 칸 · 판정 ·
///   치료 · 네트워크 점검이 전부 비어 있다. 채워 두면 서명된 룰이 *"이 자리를 읽는다"* 고 적어 놓고 아무도
///   읽지 않는다.
/// - **`min_core` 는 1.12.0 이상.** 낮은 코어는 이 종류를 모른다(매니페스트를 읽다 멈춘다).
fn check_data(m: &PluginManifest, issues: &mut Vec<SchemaIssue>) {
    const DOC: &str = "docs/plugin-guide/10-manifest.md";
    let mut filled = local_fields(m);
    if m.network.is_some() {
        filled.push("network");
    }
    if m.remediate.is_some() {
        filled.push("remediate");
    }
    for at in filled {
        issues.push(
            SchemaIssue::new(
                at,
                Text::new(
                    "데이터 룰은 이 기계를 보지 않는다 — 기준 파일만 담는다. 이 칸은 비워야 한다",
                    "A data rule does not look at this machine — it only holds reference files. This \
                     field must be empty",
                ),
                DOC,
            )
            .with_valid(empty_them()),
        );
    }
    const SINCE: (u64, u64, u64) = (1, 12, 0);
    if semver3(&m.min_core).is_some_and(|v| v < SINCE) {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!(
                        "kind: data 는 코어 1.12.0 부터 있다 — min_core '{}' 로는 낮은 코어가 이 룰을 읽다 멈춘다",
                        m.min_core
                    ),
                    format!(
                        "kind: data is available from core 1.12.0 — with min_core '{}', an older \
                         core stops while reading this rule",
                        m.min_core
                    ),
                ),
                "설계-02 §10",
            )
            .with_valid(min_core_at_least("1.12.0")),
        );
    }
}

/// `hash_large` 를 쓸 수 있는 룰인가 (2026-11-09 · 코어 1.3.0).
///
/// - **파일 이름 하나의 꼴**이다 — 경로 구분자가 있으면 경로로 적은 것이다. 읽는 자리는 `scan_roots`
///   가 정하고, 이 키는 그 안에서 해시를 넓힐 뿐이다.
/// - **글자 · 숫자가 하나도 없는 꼴(`*` · `*.*`)은 받지 않는다** — 상한을 넘는 파일을 전부 흘려 읽게
///   되고, 그것은 해시 상한을 통째로 올리는 것과 같다.
/// - **`min_core` 는 1.3.0 이상** — 낮은 코어는 이 키를 모른다(매니페스트를 읽다 멈춘다). 요구 판을
///   적어야 로드 단계가 그 차이를 말한다([`check_min_core`]).
fn check_hash_large(m: &PluginManifest, issues: &mut Vec<SchemaIssue>) {
    if m.hash_large.is_empty() {
        return;
    }
    for (i, p) in m.hash_large.iter().enumerate() {
        let name = p.trim();
        if name.is_empty() || name.contains(['/', '\\']) {
            issues.push(
                SchemaIssue::new(
                    format!("hash_large[{i}]"),
                    Text::new(
                        format!(
                            "'{p}' 은 파일 이름 하나의 꼴이 아니다 — 읽는 자리는 scan_roots 가 정한다"
                        ),
                        format!(
                            "'{p}' is not a single file-name pattern — scan_roots decides where to \
                             read"
                        ),
                    ),
                    "docs/plugin-guide/10-manifest.md",
                )
                .with_valid(Text::new(
                    "node.exe · php*.dll 처럼 이름만",
                    "Names only, like node.exe · php*.dll",
                )),
            );
        } else if !name.chars().any(char::is_alphanumeric) {
            issues.push(
                SchemaIssue::new(
                    format!("hash_large[{i}]"),
                    Text::new(
                        format!(
                            "'{p}' 은 어느 이름에나 맞는다 — 상한을 넘는 파일을 전부 흘려 읽는다"
                        ),
                        format!(
                            "'{p}' matches any name — every file over the limit would be read in \
                             full"
                        ),
                    ),
                    "docs/plugin-guide/10-manifest.md",
                )
                .with_valid(Text::new(
                    "이름에 글자를 하나 이상 적을 것 (예: node.exe)",
                    "Write at least one letter in the name (e.g. node.exe)",
                )),
            );
        }
    }
    const SINCE: (u64, u64, u64) = (1, 3, 0);
    if semver3(&m.min_core).is_some_and(|v| v < SINCE) {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!(
                        "hash_large 는 코어 1.3.0 부터 있다 — min_core '{}' 로는 낮은 코어가 이 룰을 읽다 멈춘다",
                        m.min_core
                    ),
                    format!(
                        "hash_large is available from core 1.3.0 — with min_core '{}', an older \
                         core stops while reading this rule",
                        m.min_core
                    ),
                ),
                "설계-02 §10",
            )
            .with_valid(min_core_at_least("1.3.0")),
        );
    }
}

/// `collect_extra` 글롭의 **폴더 칸에 쓴 토큰**(`%ALLUSERPROFILES%` · `%ProgramData%` …) — 코어 1.27.0 부터 편다.
///
/// - **`min_core` 는 1.27.0 이상.** 낮은 코어는 이 칸을 읽으므로 로드에서 멈추지 않는다 — 폴더를 펴지 않고 원문
///   그대로 상한과 견줘 *scan_roots 밖* 으로 보고하고, 그 본문에 걸린 규칙은 미평가로 남아 판정이 6 이 된다. 린트는
///   같은 토큰이면 덮는다고 보므로(`root_covers`) 작성 시점에 그 차이가 보이지 않는다. 룰만 바뀐 출시가 낮은 코어에
///   그 룰을 실으면 그 기계들이 말없이 6 을 낸다 — 요구 판을 적어야 로드 단계가 그 차이를 말한다([`check_min_core`]).
/// - 이름 칸은 보지 않는다 — 펴는 것은 폴더 칸뿐이다.
fn check_glob_tokens(m: &PluginManifest, issues: &mut Vec<SchemaIssue>) {
    let Some(i) = m.collect_extra.iter().position(
        |c| matches!(c, crate::manifest::CollectExtra::Glob(g) if glob_folder_has_token(&g.glob)),
    ) else {
        return;
    };
    const SINCE: (u64, u64, u64) = (1, 27, 0);
    if semver3(&m.min_core).is_some_and(|v| v < SINCE) {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!(
                        "collect_extra[{i}].glob 의 폴더 칸 토큰은 코어 1.27.0 부터 편다 — min_core '{}' 로는 낮은 \
                         코어가 그 폴더를 scan_roots 밖으로 보고 본문을 담지 못한다",
                        m.min_core
                    ),
                    format!(
                        "Tokens in the folder part of collect_extra[{i}].glob are expanded from \
                         core 1.27.0 — with min_core '{}', an older core sees that folder as \
                         outside scan_roots and cannot collect the content",
                        m.min_core
                    ),
                ),
                "설계-02 §10",
            )
            .with_valid(min_core_at_least("1.27.0")),
        );
    }
}

/// 글롭의 폴더 칸(마지막 `/` · `\` 앞)에 `%이름%` 꼴이 있는가.
fn glob_folder_has_token(glob: &str) -> bool {
    let dir = glob.rfind(['/', '\\']).map_or("", |cut| &glob[..cut]);
    dir.find('%')
        .and_then(|open| dir[open + 1..].find('%'))
        .is_some_and(|len| len > 0)
}

/// 이 코어가 플러그인이 요구하는 버전을 만족하는가 (설계-02 §10 — `schema_version`
/// 과 `min_core` 둘 다 만족해야 로드된다).
///
/// # 무엇이 조용히 깨지는가
///
/// 미래 코어를 요구하는 플러그인이 낡은 코어에서 **그냥 돈다.** 그 플러그인이
/// 기대하는 Op·필드·캡처가 없으면 탐지가 0건이 되고, 작성자도 운영자도 룰이 도는
/// 줄 안다 — [`Subject::NOT_POPULATED_YET`](crate::catalog::Subject::NOT_POPULATED_YET)
/// 이 막으려는 실패 방식과 같은 모양이다.
///
/// # 왜 여기 있는가
///
/// 2026-08-28 에 `min_core: "99.0.0"` 이 린트도 실행도 통과하는 것을 실측하고
/// **린트에만** 이 검사를 더했다. 검사·치료가 룰을 읽는 이 자리에는 빠졌다 —
/// 2026-11-08 에 공개된 1.1.3 이 `min_core: "1.2.0"` 인 룰을 거절하지 않고 평가하는
/// 것을 실측했다. 형제 필드인 `schema_version` 처럼 **로드할 때마다** 본다.
/// 린트는 `validate` 의 결과를 그대로 담으므로 작성자도 같은 오류를 본다.
///
/// # 세 자리 수만 본다
///
/// SemVer 전체를 구현하지 않는다. 사전 배포 태그(`-rc.1`)나 빌드 메타(`+abc`)를
/// 다루기 시작하면 비교 규칙이 이 파일의 주제와 무관하게 커진다. **파싱되지 않는
/// 값은 오류다** — 조용히 통과시키면 오타 하나가 검사를 통째로 끈다.
fn check_min_core(m: &PluginManifest, issues: &mut Vec<SchemaIssue>) {
    let core = env!("CARGO_PKG_VERSION");
    let Some(want) = semver3(&m.min_core) else {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!("'{}' 을 버전으로 읽지 못했다", m.min_core),
                    format!("'{}' could not be read as a version", m.min_core),
                ),
                "설계-02 §10",
            )
            .with_valid(Text::new(
                "`주.부.수` 세 자리 수 — 예: 1.0.0",
                "Three numbers `major.minor.patch` — e.g. 1.0.0",
            )),
        );
        return;
    };
    // 코어 버전은 우리가 짓는 값이다. 여기서 파싱이 실패하면 그것은 플러그인의
    // 문제가 아니라 이 저장소의 문제이므로 검사를 건너뛰지 않고 드러낸다.
    let have = semver3(core).unwrap_or_else(|| {
        panic!(
            "{}",
            crate::i18n::t(
                "코어 버전이 세 자리 수가 아니다",
                "the core version is not three numbers",
            )
        )
    });
    if want > have {
        issues.push(
            SchemaIssue::new(
                "min_core",
                Text::new(
                    format!(
                        "이 룰은 코어 {} 이상을 요구하는데 이 코어는 {core} 다. 낮은 코어에서 \
                         돌리면 모르는 Op·필드를 쓴 룰이 조용히 0건을 보고한다",
                        m.min_core
                    ),
                    format!(
                        "This rule requires core {} or later, but this core is {core}. On an older \
                         core, a rule that uses unknown Ops · fields silently reports 0 records",
                        m.min_core
                    ),
                ),
                "설계-02 §10",
            )
            .with_valid(Text::new(
                format!(
                    "이 코어가 만족하는 min_core: {core} 이하 — 받은 룰이면 같은 릴리스의 \
                     remedy 로 돌린다"
                ),
                format!(
                    "min_core this core satisfies: {core} or earlier — if you received this \
                     rule, run it with remedy from the same release"
                ),
            )),
        );
    }
}

/// `주.부.수` 세 자리. 그 밖의 모양은 `None`.
fn semver3(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.split('.');
    let a = it.next()?.parse().ok()?;
    let b = it.next()?.parse().ok()?;
    let c = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((a, b, c))
}

/// 지금 코어가 실제로 수집할 수 있는 subject.
fn implemented_subjects() -> String {
    Subject::ALL
        .iter()
        .filter(|s| s.info().implemented_in <= IMPLEMENTED_THROUGH)
        .map(|s| s.id())
        .collect::<Vec<_>>()
        .join(" · ")
}

fn rule_ids(m: &PluginManifest) -> Text {
    if m.detect.is_empty() {
        return Text::new("(규칙이 없다)", "(no detect rules)");
    }
    Text::same(
        m.detect
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>()
            .join(" · "),
    )
}

/// 아직 구현되지 않았다면 예정 Phase 를 돌려준다.
fn pending(s: Subject) -> Option<Phase> {
    let p = s.info().implemented_in;
    if p > IMPLEMENTED_THROUGH {
        Some(p)
    } else {
        None
    }
}

#[cfg(test)]
mod min_core_tests {
    use super::*;

    fn min_core_issues(v: &str) -> Vec<SchemaIssue> {
        let y = format!(
            "schema_version: 1\nid: x\nversion: 0.1.0\nmin_core: '{v}'\nplatforms: [linux]\n\
             name: {{ ko: 'x', en: 'x' }}\nscan_roots: ['/opt/x']\nsubjects: [file]\n\
             detect:\n  - id: a\n    subject: file\n    where:\n      \
             - {{ field: path, op: ends_with, value: 'x' }}\nverdict: {{ require: 'a' }}\n"
        );
        let m: PluginManifest = serde_yaml_ng::from_str(&y).expect("시험 매니페스트");
        validate(&m)
            .into_iter()
            .filter(|i| i.at == "min_core")
            .collect()
    }

    /// 이 자리가 **검사·치료가 룰을 읽는 자리**다 — 막는 문제(`available_in` 없음)여야
    /// `load_manifest` 가 시작 전에 멈춘다.
    #[test]
    fn a_rule_that_needs_a_newer_core_does_not_load() {
        let (a, b, c) = semver3(env!("CARGO_PKG_VERSION")).expect("코어 버전");
        for newer in [
            format!("{a}.{b}.{}", c + 1),
            format!("{a}.{}.0", b + 1),
            format!("{}.0.0", a + 1),
        ] {
            let found = min_core_issues(&newer);
            assert_eq!(found.len(), 1, "{newer}: {found:?}");
            assert!(
                found[0].available_in.is_none(),
                "기다리면 풀리는 문제가 아니라 막는 문제다"
            );
        }
    }

    #[test]
    fn this_core_or_an_older_one_loads() {
        for v in [env!("CARGO_PKG_VERSION"), "1.0.0", "0.1.0"] {
            assert!(min_core_issues(v).is_empty(), "{v}");
        }
    }

    #[test]
    fn a_version_that_does_not_parse_is_an_error_not_a_pass() {
        for v in ["P10", "1.2", "1.2.0-rc.1", "1.2.0.0", ""] {
            assert_eq!(min_core_issues(v).len(), 1, "{v}");
        }
    }
}
