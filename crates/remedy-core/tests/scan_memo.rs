//! 검사 동안의 걷기 기억(`ScanMemo`) — 기억을 쥔 동안만 옛 장면을 보고, 기억 없는 길(치료 뒤 다시 검사 `verify` ·
//! `None` 을 넘긴 검사)은 바뀐 파일 시스템을 본다.
//!
//! 메뉴의 빠른 · 정밀 검사 고리는 기억 하나를 룰마다 빌려 주고, 치료 · 치료 뒤 다시 검사는 기억을 받지 않는다. 기억이
//! 치료 뒤까지 살아 있으면 지운 위협이 그대로 보여 '다시 나옴' 으로 틀리게 판정한다.
//!
//! **이 파일이 재는 것과 재지 않는 것.** 기억이 실제로 서고(대조), 기억이 없는 길이 새로 읽는다는 것을 잰다. `verify`
//! 는 서명에 기억이 없어 기억을 받을 수 없다 — 그러니 '치료 쪽 함수가 기억을 받지 않는다' 는 이 시험이 아니라 서명이
//! 지킨다. CLI 에서 기억을 만드는 자리는 `scan_all` 의 지역 값 하나이고 치료 · 치료 뒤 다시 검사는 `None` 을 넘긴다
//! (`remedy-cli` 의 `all.rs` · `main.rs`).
//!
//! 단정마다 **대조**를 둔다 — 기억을 쥔 채 다시 읽으면 바뀐 파일 시스템이 보이지 않아야 한다. 그 대조가 없으면 기억이
//! 서지 않아도(늘 새로 읽어도) 아래 단정이 통과해 시험이 공허해진다.

use remedy_core::pipeline::{scan_with_rules, verify, VerifyOutcome};
use remedy_core::{RunMeta, ScanMemo};
use remedy_sdk::manifest::PluginManifest;
use std::path::PathBuf;

fn lab(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("remedy-scan-memo-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("임시 폴더");
    d
}

/// `.evil` 로 끝나는 파일이 있으면 판정하는 점검 룰 — 두 OS 에서 같은 뜻이다.
fn manifest(root: &str) -> PluginManifest {
    serde_json::from_value(serde_json::json!({
        "schema_version": 1, "id": "scan-memo-x", "version": "0.1.0", "min_core": "1.0.0",
        "platforms": ["windows", "linux"], "name": {"en": "scan memo"}, "kind": "check",
        "scan_roots": [root], "subjects": ["file"],
        "detect": [{"id": "a", "subject": "file",
                    "where": [{"field": "path", "op": "matches", "value": "\\.evil$"}]}],
        "verdict": {"require": "a"}
    }))
    .expect("매니페스트")
}

#[test]
fn a_finding_removed_after_the_scan_is_seen_gone_by_reads_without_the_memo() {
    let d = lab("removed");
    let evil = d.join("a.evil");
    std::fs::write(&evil, b"x").unwrap();
    std::fs::write(d.join("b.txt"), b"y").unwrap();
    let m = manifest(&d.to_string_lossy());
    let meta = RunMeta::now();

    let memo = ScanMemo::new();
    let (_, first, _) = scan_with_rules(&m, &meta, &[], Some(&memo)).expect("첫 검사");
    assert!(
        !first.body.verdicts.is_empty(),
        "심어 둔 파일을 찾지 못했다 — 시험의 전제가 깨졌다"
    );
    let baseline: Vec<String> = first.body.evidence.iter().map(|e| e.id.clone()).collect();

    // 치료 — 찾은 파일을 지운다.
    std::fs::remove_file(&evil).unwrap();

    // 대조: 기억을 쥔 채 다시 읽으면 지운 파일이 그대로 보인다(기억이 실제로 섰다).
    let (_, stale, _) = scan_with_rules(&m, &meta, &[], Some(&memo)).expect("기억 안 다시 검사");
    assert!(
        !stale.body.verdicts.is_empty(),
        "기억이 서지 않았다 — 아래 단정이 공허하다"
    );

    // 치료 뒤 다시 검사는 기억 없이 새로 읽는다 — 기억을 쥔 채여도 받을 자리가 없다(서명). 고리가 끝난 차례대로
    // 버린 뒤에 부른다.
    drop(memo);
    let (_, _, _, outcome) = verify(&m, &meta, &[], &baseline).expect("치료 뒤 다시 검사");
    assert_eq!(
        outcome,
        VerifyOutcome::Clean,
        "치료 뒤 다시 검사가 지운 위협을 봤다"
    );
    // 기억 없이 도는 검사도 같다.
    let (_, fresh, _) = scan_with_rules(&m, &meta, &[], None).expect("기억 없는 검사");
    assert!(
        fresh.body.verdicts.is_empty(),
        "기억 없는 검사가 지운 위협을 봤다"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_new_scan_sees_a_file_that_appeared_after_the_last_one() {
    // 치료 뒤 다른 이름으로 다시 생긴 위협(재감염)은 다음 검사 고리가 본다.
    let d = lab("appeared");
    std::fs::write(d.join("b.txt"), b"y").unwrap();
    let m = manifest(&d.to_string_lossy());
    let meta = RunMeta::now();

    let memo = ScanMemo::new();
    let (_, before, _) = scan_with_rules(&m, &meta, &[], Some(&memo)).expect("첫 검사");
    assert!(
        before.body.verdicts.is_empty(),
        "아무것도 심지 않았는데 판정했다"
    );

    std::fs::write(d.join("c.evil"), b"x").unwrap();

    // 대조: 같은 고리 안에서는 새 파일이 보이지 않는다.
    let (_, stale, _) = scan_with_rules(&m, &meta, &[], Some(&memo)).expect("기억 안 다시 검사");
    assert!(
        stale.body.verdicts.is_empty(),
        "기억이 서지 않았다 — 아래 단정이 공허하다"
    );

    drop(memo);
    let next = ScanMemo::new();
    let (_, after, _) = scan_with_rules(&m, &meta, &[], Some(&next)).expect("다음 검사");
    assert!(
        !after.body.verdicts.is_empty(),
        "다음 검사 고리가 새로 생긴 위협을 못 봤다"
    );
    let (_, _, _, outcome) = verify(&m, &meta, &[], &[]).expect("다시 검사");
    assert_eq!(
        outcome,
        VerifyOutcome::Recurred,
        "다시 검사가 새로 생긴 위협을 못 봤다"
    );
    let _ = std::fs::remove_dir_all(&d);
}
