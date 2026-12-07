//! [`YaraError`] 의 두 말 (2026-12-07 · 목표 remedy_언어통일_콘솔안내 L4).
//!
//! 갈래마다 **한국어는 바뀌기 전 글**(손으로 적은 기대 — 새 구현에서 짓지 않는다)이고 `Display` 도 그 글이다
//! (`cargo xtask yara` 가 글로 찍는다). **영어에는 한글이 없다** — 입력 값(파일 · 룰 이름)은 모두 ASCII 로 준다.
//! 엔진이 화면에 가는 길(`remedy-detect` 의 사유 줄)은 그 크레이트의 시험이 잰다.

use super::*;

fn has_hangul(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(c,
            '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
            | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
    })
}

/// 한국어 = 기대 글 · `Display` = 한국어 · 영어 = 기대 글 · 영어에 한글 없음.
fn assert_both(e: &YaraError, ko: &str, en: &str) {
    assert_eq!(e.ko, ko);
    assert_eq!(e.to_string(), ko, "Display 는 한국어다");
    assert_eq!(e.en, en);
    assert!(!has_hangul(&e.en), "영어에 한글: {}", e.en);
}

const A: &str = "rule marker { strings: $m = \"REMEDY-MARKER\" ascii condition: $m }";

#[test]
fn a_reference_of_the_wrong_shape_speaks_both_languages() {
    // 콜론이 없는 갈래와, 파일이나 룰 이름이 빈 갈래 — 같은 글을 두 자리에서 짓는다.
    for s in ["rules/a.yar", "rules/a.yar:"] {
        let e = RuleRef::parse(s).unwrap_err();
        assert_both(
            &e,
            &format!("'{s}' 는 'rules/<파일>.yar:<룰 이름>' 형태가 아닙니다"),
            &format!("'{s}' is not of the form 'rules/<file>.yar:<rule name>'"),
        );
    }
}

#[test]
fn a_scan_failure_speaks_both_languages() {
    // 메모리의 바이트를 훑는 이 크레이트에서는 엔진이 실패를 내는 길이 없다(타임아웃을 두지 않는다) — 글을
    // 짓는 자리를 직접 잰다. 엔진의 까닭은 두 언어에 그대로다.
    let r = RuleRef::parse("rules/a.yar:marker").unwrap();
    assert_both(
        &YaraError::scan_failed(&r, "engine said no"),
        "rules/a.yar:marker 스캔 실패: engine said no",
        "rules/a.yar:marker scan failed: engine said no",
    );
}

#[test]
fn a_broken_file_speaks_both_languages_with_the_engines_reason() {
    let rs = RuleSet::compile(&[("rules/bad.yar".into(), "rule x { condition".into())]);
    let why = rs.failed.get("rules/bad.yar").expect("컴파일 실패").clone();
    assert!(!has_hangul(&why), "엔진의 까닭에 한글: {why}");
    let e = rs
        .check(&RuleRef::parse("rules/bad.yar:x").unwrap())
        .unwrap_err();
    assert_both(
        &e,
        &format!("rules/bad.yar 를 컴파일하지 못했습니다: {why}"),
        &format!("rules/bad.yar could not be compiled: {why}"),
    );
}

#[test]
fn a_missing_file_speaks_both_languages_with_and_without_files() {
    let rs = RuleSet::compile(&[
        ("rules/a.yar".into(), A.into()),
        ("rules/b.yar".into(), A.into()),
    ]);
    let nope = RuleRef::parse("rules/nope.yar:marker").unwrap();
    assert_both(
        &rs.check(&nope).unwrap_err(),
        "rules/nope.yar 이 플러그인에 없습니다 (있는 파일: rules/a.yar · rules/b.yar)",
        "rules/nope.yar is not in this rule folder (files present: rules/a.yar · rules/b.yar)",
    );
    // 컴파일된 파일이 하나도 없다 — 실은 것이 없거나 모두 깨졌다.
    for rs in [
        RuleSet::compile(&[]),
        RuleSet::compile(&[("rules/bad.yar".into(), "rule x { condition".into())]),
    ] {
        assert_both(
            &rs.check(&nope).unwrap_err(),
            "rules/nope.yar 이 플러그인에 없습니다 (있는 파일: 없음)",
            "rules/nope.yar is not in this rule folder (files present: none)",
        );
    }
}

#[test]
fn a_missing_or_private_rule_speaks_both_languages() {
    let rs = RuleSet::compile(&[
        ("rules/a.yar".into(), A.into()),
        (
            "rules/p.yar".into(),
            "private rule hidden { condition: true } rule shown { condition: hidden }".into(),
        ),
    ]);
    assert_both(
        &rs.check(&RuleRef::parse("rules/a.yar:nope").unwrap())
            .unwrap_err(),
        "rules/a.yar 에 'nope' 라는 룰이 없습니다",
        "rules/a.yar has no rule named 'nope'",
    );
    assert_both(
        &rs.check(&RuleRef::parse("rules/p.yar:hidden").unwrap())
            .unwrap_err(),
        "rules/p.yar 의 'hidden' 는 private 룰이라 결과에 나오지 않습니다 — 공개 룰을 가리켜야 합니다",
        "'hidden' in rules/p.yar is a private rule, so it never appears in the results — the \
         reference must point at a public rule",
    );
}
