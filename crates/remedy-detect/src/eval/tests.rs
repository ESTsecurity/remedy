//! 평가로는 닿지 않는 사유의 두 말 (2026-12-07 · 목표 remedy_언어통일_콘솔안내 L4).
//!
//! 지금 카탈로그의 연산자는 모두 구현 단계 안이고(`IMPLEMENTED_THROUGH`), 필드 비교 밖의 연산자(`exists` · `in` ·
//! `yara`)는 앞에서 답한다 — 두 사유는 평가를 돌려서는 나오지 않는다. 글을 짓는 자리를 직접 잰다: 한국어는
//! 바뀌기 전 글(손으로 적은 기대), 영어에는 한글이 없다.

use super::*;
use remedy_sdk::catalog::Phase;

fn has_hangul(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(c,
            '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
            | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
    })
}

#[test]
fn an_operator_of_a_later_phase_speaks_both_languages() {
    let t = operator_not_yet(Operator::Matches, Phase::P13);
    assert_eq!(
        t.ko(),
        "연산자 'matches' 는 아직 없습니다 (P13 에서 사용 가능해집니다)"
    );
    assert_eq!(
        t.en(),
        "Operator 'matches' is not available yet (it arrives in P13)"
    );
    assert!(!has_hangul(t.en()));
}

#[test]
fn an_operator_out_of_place_speaks_both_languages() {
    for op in [Operator::Exists, Operator::In, Operator::Yara] {
        let t = operator_not_here(op);
        assert_eq!(
            t.ko(),
            format!("연산자 '{}' 를 여기서 평가할 수 없습니다", op.id())
        );
        assert_eq!(
            t.en(),
            format!("Operator '{}' cannot be evaluated here", op.id())
        );
        assert!(!has_hangul(t.en()));
    }
}
