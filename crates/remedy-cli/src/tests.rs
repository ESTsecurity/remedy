//! 본체 실행 파일의 단위 시험 — 2026-11-17 에 main.rs 에서 떼어 냈다. 내용은 그대로다.

use super::*;

fn args(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// **메뉴의 기본 폴더는 전부 실행 파일 옆이다** (목표 `remedy_cli` 기준 3).
///
/// 2026-10-29 재검토에서 그 규칙이 **한 메뉴 안에서 갈려 있었다** — `scan` 은
/// `beside_exe("out")` 을 주는데 `support-bundle` 은 아무것도 주지 않아
/// 기본값 `.`(현재 폴더)로 갔다. 더블클릭으로 띄운 경로에서 그 자리는 사람이
/// 짐작할 수 없다. 두 자리가 **같은 함수**를 지나는지 여기서 잠근다.
#[test]
fn the_menu_puts_its_folders_beside_the_exe() {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(std::path::Path::to_path_buf))
        .expect("시험 바이너리의 자리는 있다");
    for name in ["out", "report"] {
        let got = beside_exe(name);
        assert_eq!(
            got.parent(),
            Some(exe_dir.as_path()),
            "{name} 이 실행 파일 옆이 아니다: {}",
            got.display()
        );
        assert_eq!(got.file_name().and_then(|s| s.to_str()), Some(name));
    }
}

/// 결정 3(2026-10-30) — 메뉴의 복원 정보 폴더는 **실행 파일 옆**이고, 회차를
/// 찾을 때는 **두 자리를 다 본다.** 하나로 줄이면 그 기계에 전부터 쌓인
/// 격리물이 메뉴에서 사라진다(멈출 조건 5).
#[test]
fn the_menu_reads_both_restore_folders_and_its_own_comes_first() {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(std::path::Path::to_path_buf))
        .expect("시험 바이너리의 자리는 있다");
    let dirs = menu_state_dirs();
    assert_eq!(dirs.len(), 2, "{dirs:?}");
    // **쓰는 자리가 먼저다** — 방금 치료한 회차가 목록 위에 와야 한다.
    assert_eq!(dirs[0], exe_dir.join("state"), "{dirs:?}");
    assert_eq!(
        dirs[1],
        remedy_core::restore::default_state_dir(),
        "{dirs:?}"
    );
    // 기계 공용 자리를 **실행 파일 옆으로 바꾸지 않았다**(불변식 I1).
    assert_ne!(dirs[0], dirs[1], "{dirs:?}");
}

/// 결정 4(2026-10-30) — 결과는 `<exe>\out\<스탬프>\` 로 간다. 한 작업 안에서는
/// **같은 폴더**여야 한다: 검사가 낸 셋(artifacts · scan · plan)이 흩어지면 사람이
/// 자기 결과를 모은 자리를 잃는다.
#[test]
fn the_menu_output_is_one_folder_per_run_under_out() {
    let a = menu_out();
    let b = menu_out();
    assert_eq!(a, b, "한 작업에 두 폴더가 생겼다");
    assert_eq!(a.parent(), Some(beside_exe("out").as_path()), "{a:?}");
    let stamp = a
        .file_name()
        .and_then(|s| s.to_str())
        .expect("스탬프")
        .to_string();
    // 경로에 쓸 수 없는 글자가 남으면 Windows 에서 폴더를 만들지 못한다.
    for bad in [':', '*', '?', '"', '<', '>', '|'] {
        assert!(!stamp.contains(bad), "스탬프에 '{bad}' 가 있다: {stamp}");
    }
    // `20261030T113100Z` 꼴 — 이름순이 곧 시간순이라야 후보 차례가 뜻을 갖는다.
    assert!(stamp.len() >= 16, "{stamp}");
    assert!(stamp.ends_with('Z'), "{stamp}");
}

/// 기준 6(d) — 치료 뒤에는 되돌리기 · 유지 확인 · 신고를, 검사가 찾았으면 치료 · 계획
/// 수행을 권한다. 고를 것이 없는 결과에는 아무것도 권하지 않는다.
#[test]
fn next_steps_follow_the_result() {
    let lines = |f, c| {
        next_steps(remedy_sdk::i18n::Lang::Ko, f, c, true)
            .into_iter()
            .map(|(_, l)| l)
            .collect::<Vec<_>>()
    };
    use menu::Line as L;
    assert_eq!(
        lines(Flow::Treat, Code::Remediated),
        [L::Verify, L::Undo, L::Report]
    );
    assert_eq!(lines(Flow::Scan, Code::FoundNotRemediated), [L::Treat]);
    // 모두 검사 뒤의 줄은 메뉴 줄이 아니라 그 자리에서 고르는 화면의 줄이다(`scan_all_block`).
    assert!(lines(Flow::ScanAll, Code::FoundNotRemediated).is_empty());
    // 되돌린 사람은 오탐이라고 본 사람이다 — 신고가 먼저다.
    assert_eq!(lines(Flow::Restore, Code::NoThreat), [L::Report, L::Treat]);
    assert!(lines(Flow::Scan, Code::NoThreat).is_empty());
    assert!(lines(Flow::Other, Code::PartialFailure).is_empty());
    // 일부 실패한 회차도 끝난 회차라 이어서 하기는 거절된다 — 다시 검사해 치료한다.
    assert_eq!(
        lines(Flow::Treat, Code::PartialFailure),
        [L::Treat, L::Report]
    );
    assert_eq!(lines(Flow::Restore, Code::PartialFailure), [L::Report]);
    // 찾은 것 모두 치료하기의 다음 할 일은 룰마다 `treat_all` 이 앞줄로 짓는다 — 메뉴 줄은 없다.
    assert!(lines(Flow::TreatAll, Code::Remediated).is_empty());
}

/// 기준 5 · L6 (c) — 모두 검사 뒤 한 화면. **치료하는 룰이 찾았을 때만** *찾은 것 모두 치료하기* 가 해야 할 일이고, 그런 룰이
/// 둘 이상이면 룰마다 하나씩 치료하는 줄이 필요하면의 일로 선다(하나면 두 줄이 같은 일이다). 빠른 검사가 디스크 전체 룰을
/// 뺐으면 정밀 검사가 끝줄이다. 고르면 그 길로 곧바로 간다(`guided::Next`).
#[test]
fn scan_all_offers_treat_everything_only_when_a_treating_rule_found_something() {
    use remedy_sdk::i18n::Lang;
    let one = vec![(
        "CWPdoor 제거".to_string(),
        std::path::PathBuf::from("plugins/cwpdoor-2-clean/plugin.yaml"),
    )];
    let b = scan_all_block(Lang::Ko, &one, false);
    assert_eq!(b.steps.len(), 1);
    assert!(b.steps[0].must);
    assert_eq!(b.steps[0].label, "찾은 것 모두 치료하기 (항목 1개)");
    assert_eq!(b.steps[0].go, guided::Next::TreatAll);
    let mut two = one.clone();
    two.push((
        "EvilAI(Locust) 제거".to_string(),
        std::path::PathBuf::from("plugins/evilai-locust/plugin.yaml"),
    ));
    let b = scan_all_block(Lang::Ko, &two, true);
    let got: Vec<(bool, &str)> = b.steps.iter().map(|s| (s.must, s.label.as_str())).collect();
    assert_eq!(
        got,
        [
            (true, "찾은 것 모두 치료하기 (항목 2개)"),
            (false, "CWPdoor 제거 하나만 치료하기"),
            (false, "EvilAI(Locust) 제거 하나만 치료하기"),
            (false, "정밀 검사 (디스크 전체까지 · 오래 걸릴 수 있습니다)"),
        ]
    );
    assert_eq!(
        b.steps[1].go,
        guided::Next::Line(Some(two[0].1.clone()), menu::Line::Treat)
    );
    assert_eq!(b.steps[3].go, guided::Next::FullScan);
    // 치료하는 룰이 찾은 것이 없다 — 고를 것이 없다(빠른 검사가 뺀 것이 있으면 정밀 검사 하나 · 필요하면의 일).
    assert!(scan_all_block(Lang::Ko, &[], false).steps.is_empty());
    let only = scan_all_block(Lang::Ko, &[], true);
    assert_eq!(only.steps.len(), 1);
    assert!(!only.steps[0].must);
    let en: Vec<(String, std::path::PathBuf)> = two
        .iter()
        .map(|(_, p)| ("Removal".to_string(), p.clone()))
        .collect();
    for s in scan_all_block(Lang::En, &en, true).steps {
        assert!(!has_hangul(&s.label), "{}", s.label);
    }
}

/// L6 (a) — 모두 검사 요약의 제목에 **결과별 수**가 서고 80칸 안이다(룰 1,000개 · 찾음 100 · 확인 필요 100 에서도). 끝의 수
/// 줄은 위에 줄로 선 룰이 없으면 *나머지* 가 아니라 *항목* 이다.
#[test]
fn the_scan_all_title_counts_each_result_within_80_columns() {
    use remedy_sdk::i18n::Lang;
    assert_eq!(
        summary_title(guided::ScanKind::Quick, 31, 1, 2, Lang::Ko),
        "빠른 검사 결과 — 항목 31개 · 찾음 1 · 확인 필요 2 · 바꾼 것 없음"
    );
    assert_eq!(
        summary_title(guided::ScanKind::All, 31, 0, 0, Lang::En),
        "Results for all 31 items · found 0 · needs review 0 · no changes"
    );
    for kind in [
        guided::ScanKind::All,
        guided::ScanKind::Quick,
        guided::ScanKind::Full,
    ] {
        for lang in [Lang::Ko, Lang::En] {
            let t = summary_title(kind, 1000, 100, 100, lang);
            assert!(term::width(&t) <= 80, "{}칸: {t}", term::width(&t));
            assert_eq!(has_hangul(&t), matches!(lang, Lang::Ko), "{t}");
        }
    }
    assert_eq!(
        rest_line(false, 27, 1, Lang::Ko),
        "나머지 28개 — 찾은 것 없음 27 · 해당 없음 1"
    );
    assert_eq!(
        rest_line(true, 30, 1, Lang::Ko),
        "항목 31개 — 찾은 것 없음 30 · 해당 없음 1"
    );
    for alone in [true, false] {
        assert!(!has_hangul(&rest_line(alone, 30, 1, Lang::En)));
    }
}

/// S4 — 룰이 많을 때 남긴 결과 폴더는 요약 끝에 위 폴더 한 줄이다(항목마다 한 줄이면 요약이 줄로 선 항목 수의 두
/// 배였다). 그 줄은 줄로 선 항목의 꼴(`이름 — 결과`)이 아니어야 시험대 하네스가 항목으로 세지 않는다.
#[test]
fn the_output_root_is_one_line_that_is_not_an_item() {
    use remedy_sdk::i18n::Lang;
    let root = std::path::Path::new("C:\\remedy\\out");
    assert_eq!(
        out_root_line(root, Lang::Ko),
        "  결과 폴더 : C:\\remedy\\out (항목마다 시각 이름의 하위 폴더)"
    );
    assert_eq!(
        out_root_line(root, Lang::En),
        "  Output    : C:\\remedy\\out (one timestamped subfolder per item)"
    );
    for lang in [Lang::Ko, Lang::En] {
        let l = out_root_line(root, lang);
        assert!(!l.contains(" — ") && !l.contains(" - "), "{l}");
        assert_eq!(has_hangul(&l), matches!(lang, Lang::Ko), "{l}");
    }
}

/// 기준 5 — *찾은 것 모두 치료하기* 의 끝 코드는 **새 코드를 만들지 않는다**(불변식 I3). 마치지
/// 못한 룰(4 · 5 · 7 중 큰 것)이 먼저, 그다음 일부 실패 · 치료하지 않은 발견 · 치료 · 다 보지 못함.
#[test]
fn treat_all_ends_with_the_weightiest_existing_code() {
    use Code as C;
    assert_eq!(
        treat_all_code(&[C::Remediated, C::Remediated]),
        C::Remediated
    );
    assert_eq!(
        treat_all_code(&[C::Remediated, C::PartialFailure]),
        C::PartialFailure
    );
    // 승인을 거절했다 — 찾은 것이 그대로 남았다.
    assert_eq!(
        treat_all_code(&[C::FoundNotRemediated, C::FoundNotRemediated]),
        C::FoundNotRemediated
    );
    // 하나는 치료했고 하나는 바꿀 것이 없어 찾은 것이 남았다.
    assert_eq!(
        treat_all_code(&[C::Remediated, C::FoundNotRemediated]),
        C::FoundNotRemediated
    );
    assert_eq!(
        treat_all_code(&[C::PartialFailure, C::GuardStop]),
        C::GuardStop
    );
    assert_eq!(
        treat_all_code(&[C::GuardStop, C::InternalError]),
        C::InternalError
    );
    assert_eq!(
        treat_all_code(&[C::NoThreat, C::IncompleteObservation]),
        C::IncompleteObservation
    );
    assert_eq!(treat_all_code(&[C::NoThreat]), C::NoThreat);
    assert_eq!(treat_all_code(&[]), C::NoThreat);
}

/// 되돌리기 · 신고 안내의 `--state-dir` — 기본 자리면 붙이지 않고(무인 배포 출력 그대로),
/// 셸이 둘로 가를 글자가 든 경로는 따옴표로 감싼다(2026-11-07 결정 ①).
#[test]
fn state_hint_names_only_a_non_default_dir_and_quotes_what_a_shell_would_split() {
    assert_eq!(state_hint(&remedy_core::restore::default_state_dir()), None);
    assert_eq!(
        state_hint(std::path::Path::new("/opt/remedy-linux-x64/state")).as_deref(),
        Some("/opt/remedy-linux-x64/state")
    );
    for odd in [
        r"C:\Users\Kim Lee\remedy\state",
        r"D:\R&D\remedy\state",
        "/home/a;b/state",
    ] {
        assert_eq!(
            state_hint(std::path::Path::new(odd)).as_deref(),
            Some(format!("\"{odd}\"").as_str()),
            "{odd}"
        );
    }
}

/// 기준 4 — **찾기만 하는 룰이 찾았으면 치료를 권하지 않는다.** 메뉴도 그 줄을 꺼 둔다. 화면은 바꾸지 않았다는 것만
/// 말하고 다른 곳으로 읽으러 보내지 않는다(L6 — 위협마다 할 일은 룰의 꼭 할 일이 말한다).
#[test]
fn a_detect_only_find_suggests_no_treatment_and_says_nothing_changed() {
    use remedy_sdk::i18n::Lang;
    for f in [Flow::Scan, Flow::ScanAll] {
        for lang in [Lang::Ko, Lang::En] {
            assert!(next_steps(lang, f, Code::FoundNotRemediated, false).is_empty());
            assert_eq!(
                guidance_in(lang, f, Code::FoundNotRemediated, false).as_deref(),
                Some(lang.t(CHECKER_FOUND.0, CHECKER_FOUND.1))
            );
            assert!(guidance_in(lang, f, Code::FoundNotRemediated, true).is_none());
        }
    }
    // 리눅스 콘솔은 흔히 80칸이다 — 결과의 뜻은 2칸 들여 선다. 폭은 화면의 셈(`term::width` — ASCII 밖 2칸)이다.
    for l in [
        CHECKER_FOUND.0,
        CHECKER_FOUND.1,
        SIGNED_OK.0,
        SIGNED_OK.1,
        NO_REVOCATION_YET.0,
        NO_REVOCATION_YET.1,
        CLEAN_SCOPE.0,
        CLEAN_SCOPE.1,
    ] {
        assert!(2 + term::width(l) <= 80, "{} 칸: {l}", 2 + term::width(l));
    }
}

/// 깨끗하게 끝난 결과도 **범위를 밝힌다** — 룰은 공개 보도가 밝힌 꼴을 찾고, 같은 위협의 다른 설치 방법은 이름 그대로
/// 찾지 못한다(2026-11-08 실측). 종료 코드와 결과 줄은 그대로고 뜻 한 줄을 더한다. 관측 불완전(6) · 복원 뒤에는 내지
/// 않는다 — 그쪽은 *주의* 줄 · 다음 할 일이 말한다.
#[test]
fn a_clean_result_still_says_what_it_covered() {
    use remedy_sdk::i18n::Lang;
    for f in [Flow::Scan, Flow::ScanAll, Flow::Treat, Flow::TreatAll] {
        for treats in [true, false] {
            for lang in [Lang::Ko, Lang::En] {
                assert_eq!(
                    guidance_in(lang, f, Code::NoThreat, treats).as_deref(),
                    Some(lang.t(CLEAN_SCOPE.0, CLEAN_SCOPE.1))
                );
            }
        }
    }
    assert!(guidance(Flow::Scan, Code::IncompleteObservation, true).is_none());
    assert!(guidance(Flow::Restore, Code::NoThreat, true).is_none());
}

/// 신고 묶음을 만든 뒤 **보낼 곳**을 적는다 — 묶음에는 경로 · 호스트명 · 사용자명이 그대로 있어 공개 이슈에
/// 붙이면 안 되는데, 1.21.1 의 화면은 어디로 보내는지 말하지 않았다(목표 remedy_시연전_안정화 흐름 표).
/// 만들지 못했으면 실패 줄이 할 말을 한다. 줄마다 80칸 안이고 두 언어의 줄 수가 같다.
#[test]
fn a_support_bundle_says_where_to_send_it() {
    let g = guidance(Flow::Report, Code::NoThreat, true).unwrap();
    // 주소는 `SEND_TO` 한 자리에만 둔다(누출 검사의 예외가 그 파일 하나다) — 두 언어 모두 GitHub 갈래를 적는다.
    assert!(g == SEND_TO.0 || g == SEND_TO.1, "{g}");
    assert!(SEND_TO.0.contains("GitHub") && SEND_TO.1.contains("GitHub"));
    for l in [SEND_TO.0, SEND_TO.1].iter().flat_map(|s| s.lines()) {
        let w: usize = format!("  {l}")
            .chars()
            .map(|c| if c.is_ascii() { 1 } else { 2 })
            .sum();
        assert!(w <= 80, "{w}칸: {l}");
    }
    assert_eq!(SEND_TO.0.lines().count(), SEND_TO.1.lines().count());
    assert!(guidance(Flow::Report, Code::UsageError, true).is_none());
}

/// 이어서 한 치료는 치료다 — 끝나면 유지 확인 · 복원 · 신고를 가리킨다(1.21.1 까지는 다음 할 일이 비었다).
#[test]
fn a_resumed_treatment_gets_the_treatment_next_steps() {
    let run = menu::Run {
        id: "run-1".into(),
        state: std::path::PathBuf::from("state"),
    };
    let resumed = guided::Outcome::WithRun(menu::WithRun::Resume(run.clone()));
    assert!(matches!(flow_of(&resumed), Flow::Treat));
    let bundle = guided::Outcome::WithRun(menu::WithRun::Support(run));
    assert!(matches!(flow_of(&bundle), Flow::Report));
}

/// 룰 서명 확인이 **성공했을 때만** 끝줄을 풀이한다 — 실패(5)에는 화면의 거부 줄이 할 말을 한다.
///
/// 풀이는 화면 언어의 폐기 줄 낱말을 부른다 — 한국어는 `폐기  목록 없음` 의 `폐기 목록 없음`, 영어는
/// `Revocation  no list` 의 `no list` 와 `Revocation`(`trust_cmd::cmd_plugin_verify`). 시험 실행 파일의 `ui().lang`
/// 은 늘 영어라 전의 단언(`guidance`)은 영어 출력에서 한국어 낱말을 보고 있었다 — 언어를 받는 `guidance_in` 으로
/// 두 언어를 다 본다.
#[test]
fn a_good_signature_check_explains_the_revocation_line() {
    use remedy_sdk::i18n::Lang;
    let ko = guidance_in(Lang::Ko, Flow::Signature, Code::NoThreat, true).unwrap();
    assert!(ko.contains("'폐기 목록 없음'"), "{ko}");
    let en = guidance_in(Lang::En, Flow::Signature, Code::NoThreat, true).unwrap();
    assert!(
        en.contains("'no list' on the Revocation line"),
        "영어 풀이가 영어 폐기 줄의 낱말을 부르지 않는다: {en}"
    );
    assert!(
        !en.chars().any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c)),
        "영어 풀이에 한글: {en}"
    );
    for lang in [Lang::Ko, Lang::En] {
        assert!(guidance_in(lang, Flow::Signature, Code::GuardStop, true).is_none());
    }
}

/// **화면은 웹 문서 · 받은 폴더의 기록으로 읽으러 보내지 않는다**(목표 remedy_언어통일_콘솔안내 L6). 전에는 치료 뒤 · 찾기만
/// 하는 룰이 찾았을 때 · 깨끗할 때 README 의 위협별 안내 주소와 `RELEASE.md` 경로를 적었다. 위협마다 할 일은 룰의 꼭 할
/// 일(`must_do`)이 말한다. 모든 흐름 · 결과 · 두 언어에서 주소 · 기록 경로가 없고, 영어 화면에 한글이 없다.
#[test]
fn the_screen_sends_no_one_to_a_web_page_or_release_notes() {
    use remedy_sdk::i18n::Lang;
    let flows = [
        Flow::Scan,
        Flow::ScanAll,
        Flow::Treat,
        Flow::TreatAll,
        Flow::Restore,
        Flow::Verify,
        Flow::Signature,
        Flow::Report,
        Flow::Other,
    ];
    let codes = [
        Code::NoThreat,
        Code::Remediated,
        Code::FoundNotRemediated,
        Code::PartialFailure,
        Code::UsageError,
        Code::GuardStop,
        Code::IncompleteObservation,
        Code::InternalError,
    ];
    for f in flows {
        for c in codes {
            for treats in [true, false] {
                for lang in [Lang::Ko, Lang::En] {
                    let Some(g) = guidance_in(lang, f, c, treats) else {
                        continue;
                    };
                    for gone in ["RELEASE.md", "://", "README"] {
                        assert!(!g.contains(gone), "{gone}: {g}");
                    }
                    if matches!(lang, Lang::En) {
                        assert!(!has_hangul(&g), "영어 화면에 한글: {g}");
                    }
                }
            }
        }
    }
    // 치료가 끝나면 결과의 뜻은 따로 적지 않는다 — 할 일은 고를 줄과 룰의 꼭 할 일이다. 일부 실패 · 유지 확인도 같다.
    for (f, c) in [
        (Flow::Treat, Code::Remediated),
        (Flow::TreatAll, Code::Remediated),
        (Flow::Treat, Code::PartialFailure),
        (Flow::Verify, Code::NoThreat),
    ] {
        assert!(guidance_in(Lang::Ko, f, c, true).is_none());
    }
}

/// 모두 검사가 빼 둔 룰의 요약 줄 — 영어 낱말은 메뉴 묶음(*Remote checks*) · README 와 같은 remote check 다.
/// 한국어는 바뀌기 전 글 그대로다.
#[test]
fn a_skipped_rule_note_says_remote_check_in_english() {
    use remedy_sdk::i18n::Lang;
    assert_eq!(
        skip_note(guided::Skip::Network, Lang::Ko),
        "돌리지 않았습니다 (네트워크 점검은 그 항목을 골라 주소를 적어야 합니다)"
    );
    assert_eq!(
        skip_note(guided::Skip::FullDisk, Lang::Ko),
        "정밀 검사에서만 합니다 (디스크 전체를 봅니다)"
    );
    for why in [guided::Skip::Network, guided::Skip::FullDisk] {
        let en = skip_note(why, Lang::En);
        assert!(!has_hangul(en), "{en}");
    }
    let net = skip_note(guided::Skip::Network, Lang::En);
    assert!(
        net.contains("a remote check") && !net.contains("network check"),
        "{net}"
    );
    // 한국어 짝처럼 일반 규칙을 말하는 평서문이다 — 그 항목을 고르고 주소를 적어야 돈다.
    assert_eq!(
        net,
        "not run (a remote check runs only when you pick that item and enter the addresses)"
    );
}

/// 네트워크 점검 룰이 아닌 룰을 그 길로 넘기면 입력 오류(4)다 — 영어는 remote check, 한국어는 바뀌기 전 글 그대로.
#[test]
fn a_rule_that_is_not_a_remote_check_is_refused_in_the_screen_language() {
    assert_eq!(NOT_A_REMOTE_CHECK.0, "이 룰은 네트워크 점검 룰이 아닙니다");
    assert!(!has_hangul(NOT_A_REMOTE_CHECK.1));
    assert!(NOT_A_REMOTE_CHECK.1.contains("remote check"));
    // 시험 실행 파일의 화면은 기본값(영어)이다 — 영어 줄로 거절한다.
    let e = net_kind(&gate_manifest("not-net", "1.0.0")).expect_err("네트워크 점검 룰이 아니다");
    assert_eq!(e.message, NOT_A_REMOTE_CHECK.1);
    assert_eq!(e.code(), Code::UsageError);
}

/// 치료하고 돌아온 메뉴 — 룰 있음 · 되돌릴 회차 있음(유지 확인 3 · 복원 4 · 신고 5 가 선다).
fn after_offer() -> menu::Offer {
    menu::Offer {
        plugin: Some(std::path::PathBuf::from("p.yaml")),
        detect_only: false,
        network: false,
        companion_missing: false,
        name: None,
        runs: vec![menu::Run {
            id: "run-1".into(),
            state: std::path::PathBuf::from("state"),
        }],
        unfinished: Vec::new(),
        runs_locked: false,
        files: std::collections::BTreeMap::new(),
        back: false,
    }
}

/// 줄 입력 화면이 그리는 그대로(`term::choose_line`) — 번호 줄은 `  N. 이름`, 끝에 `  0. 돌아가기`.
fn rendered(rows: &[term::Row], zero: &str) -> Vec<String> {
    let mut i = 0;
    let mut out: Vec<String> = rows
        .iter()
        .filter_map(|r| match r {
            term::Row::Blank => Some(String::new()),
            term::Row::Text(t) | term::Row::Group(t) => Some(t.clone()),
            term::Row::Item(l) => {
                i += 1;
                Some(format!("  {i}. {l}"))
            }
            term::Row::Off(..) => None,
        })
        .collect();
    out.push(format!("  0. {zero}"));
    out
}

/// 꼭 할 일을 적은 시험 룰 — 매니페스트는 읽히기만 하면 된다(`discover::peek`).
const MUST_DO_RULE: &str = r#"schema_version: 1
id: must-do-test
version: '1.0.0'
min_core: '1.35.0'
platforms: [windows, linux]
name: { ko: '시험 제거', en: 'Test removal' }
scan_roots: ['/nowhere']
subjects: [file]
detect:
  - id: r
    subject: file
    where:
      - { field: path, op: ends_with, value: '.x' }
verdict: { require: 'r' }
must_do:
  - { ko: '관리자 비밀번호를 바꾸십시오.', en: 'Change the administrator password.' }
"#;

/// L6 (b) — 작업 뒤 다음 할 일은 **그 자리에서 고르는 번호**다. 첫 줄이 *해야 할 일*(메뉴 이름 그대로)이고 나머지는
/// *필요하면*(까닭을 괄호로)이다 — 되돌리기가 첫 줄이면 할 일 목록으로 읽혀 악성코드를 되살릴 수 있다(v1.1.0 적대적 검토).
/// 고르면 그 룰의 그 메뉴 줄로 곧바로 간다. 일부 실패 뒤에는 해야 할 일이 없다 — 다시 검사에 조건이 붙는다.
#[test]
fn next_steps_are_picked_in_place_must_first_then_if_needed() {
    use remedy_sdk::i18n::Lang;
    let rule = std::path::Path::new("plugins/cwpdoor-2-clean/plugin.yaml");
    let after = after_offer();
    let b = rule_block_in(
        Lang::Ko,
        &after,
        Flow::Treat,
        Code::Remediated,
        true,
        Some(rule),
    );
    let got: Vec<(bool, &str)> = b.steps.iter().map(|s| (s.must, s.label.as_str())).collect();
    assert_eq!(
        got,
        [
            (true, "치료가 유지됐는지 다시 보기"),
            (false, "치료 전으로 복원하기 (오탐이라면)"),
            (false, "신고에 붙일 것 모으기 (오탐을 신고하려면)"),
        ]
    );
    assert_eq!(
        b.steps[0].go,
        guided::Next::Line(Some(rule.to_path_buf()), menu::Line::Verify)
    );
    let b = rule_block_in(
        Lang::Ko,
        &after,
        Flow::Treat,
        Code::PartialFailure,
        true,
        Some(rule),
    );
    assert!(b.steps.iter().all(|s| !s.must));
    assert_eq!(
        b.steps[0].label,
        "검사하고 치료하기 (까닭을 해결한 뒤 다시 검사하려면)"
    );
    // 룰 없는 메뉴(회차만 있는 기계)에서는 메뉴 줄만 넘긴다.
    let b = rule_block_in(Lang::Ko, &after, Flow::Restore, Code::NoThreat, true, None);
    assert_eq!(b.steps[0].go, guided::Next::Line(None, menu::Line::Report));
    assert!(b.title.is_none());
}

/// 룰의 **꼭 할 일**은 그 룰이 무언가를 찾았거나 바꾼 뒤에만 선다 — 깨끗한 결과 · 복원 뒤에는 없다. 화면 언어의 줄이고,
/// 다음 할 일 머리에 그 룰의 이름이 선다. 둘째 줄부터는 첫 줄의 글 머리에 맞춰 든다. 룰을 읽지 못하면 그 줄이 없다.
#[test]
fn a_rule_says_what_must_be_done_only_after_it_found_or_changed_something() {
    use remedy_sdk::i18n::Lang;
    let dir = std::env::temp_dir().join(format!("remedy-must-do-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let rule = dir.join("plugin.yaml");
    std::fs::write(&rule, MUST_DO_RULE).unwrap();
    let after = after_offer();
    for (flow, code, shown) in [
        (Flow::Scan, Code::FoundNotRemediated, true),
        (Flow::Treat, Code::Remediated, true),
        (Flow::Treat, Code::PartialFailure, true),
        (Flow::Scan, Code::NoThreat, false),
        (Flow::Treat, Code::NoThreat, false),
        (Flow::Restore, Code::NoThreat, false),
    ] {
        let b = rule_block_in(Lang::Ko, &after, flow, code, true, Some(&rule));
        assert_eq!(b.must_do.is_empty(), !shown);
    }
    let ko = rule_block_in(
        Lang::Ko,
        &after,
        Flow::Treat,
        Code::Remediated,
        true,
        Some(&rule),
    );
    assert_eq!(ko.must_do, ["관리자 비밀번호를 바꾸십시오."]);
    let dash = remedy_sdk::i18n::deco().dash();
    assert_eq!(
        rendered(
            &screen_rows(None, &[&ko], Lang::Ko),
            "메뉴로 돌아가기 (Enter)"
        ),
        [
            format!("다음 할 일{dash}시험 제거"),
            "  꼭 할 일: 관리자 비밀번호를 바꾸십시오.".to_string(),
            "해야 할 일".to_string(),
            "  1. 치료가 유지됐는지 다시 보기".to_string(),
            "필요하면".to_string(),
            "  2. 치료 전으로 복원하기 (오탐이라면)".to_string(),
            "  3. 신고에 붙일 것 모으기 (오탐을 신고하려면)".to_string(),
            "  0. 메뉴로 돌아가기 (Enter)".to_string(),
        ]
    );
    let en = rule_block_in(
        Lang::En,
        &after,
        Flow::Treat,
        Code::Remediated,
        true,
        Some(&rule),
    );
    assert_eq!(en.title.as_deref(), Some("Test removal"));
    assert_eq!(
        must_do_lines(&en.must_do, 2, Lang::En),
        ["  Must do: Change the administrator password."]
    );
    let two = ["가".to_string(), "나".to_string()];
    assert_eq!(
        must_do_lines(&two, 4, Lang::Ko),
        ["    꼭 할 일: 가", "              나"]
    );
    assert!(must_do_in(Lang::Ko, &dir.join("none.yaml")).is_empty());
    // 회차를 고른 작업 뒤에는 메뉴를 연 룰의 이름 · 꼭 할 일을 싣지 않는다 — 그 회차는 다른 룰의 것일 수 있다. 고를 줄은 그대로다.
    let steps_before: Vec<String> = ko.steps.iter().map(|s| s.label.clone()).collect();
    let run = for_a_run(ko);
    assert!(run.title.is_none() && run.must_do.is_empty());
    assert_eq!(
        run.steps
            .iter()
            .map(|s| s.label.clone())
            .collect::<Vec<_>>(),
        steps_before
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// 작업 뒤 화면의 **조립된 줄이 80칸 안이다** — 리눅스 콘솔은 흔히 80칸이다. 줄 입력 화면이 그리는 그대로 화면의
/// 셈(`term::width` — ASCII 밖 2칸)으로 잰다. 꼭 할 일은 매니페스트 검증의 상한 폭 그대로 세 줄을 싣고(다음 할 일 2칸 ·
/// 모두 검사 요약 4칸 들임), 룰 이름은 치료하는 룰에서 가장 긴 것이다.
#[test]
fn the_after_task_screen_fits_80_columns_in_both_languages() {
    use remedy_sdk::i18n::Lang;
    let max = remedy_sdk::validate::MUST_DO_MAX_WIDTH;
    for lang in [Lang::Ko, Lang::En] {
        let widest = lang.pick("가".repeat(max / 2), "a".repeat(max));
        let name = lang
            .t(
                "WinWyvern 제거 (CVE-2025-45737)",
                "WinWyvern Removal (CVE-2025-45737)",
            )
            .to_string();
        let after = after_offer();
        let mut blocks: Vec<Block> = [
            (Flow::Scan, Code::FoundNotRemediated),
            (Flow::Treat, Code::Remediated),
            (Flow::Treat, Code::FoundNotRemediated),
            (Flow::Verify, Code::FoundNotRemediated),
            (Flow::Restore, Code::NoThreat),
            (Flow::Treat, Code::PartialFailure),
            (Flow::Restore, Code::PartialFailure),
        ]
        .into_iter()
        .map(|(flow, code)| {
            let mut b = rule_block_in(lang, &after, flow, code, true, None);
            b.title = Some(name.clone());
            b.must_do = vec![widest.clone(); 3];
            b
        })
        .collect();
        let treat = vec![
            (name.clone(), std::path::PathBuf::from("a/plugin.yaml")),
            (name.clone(), std::path::PathBuf::from("b/plugin.yaml")),
        ];
        blocks.push(scan_all_block(lang, &treat, true));
        let zero = lang.t("메뉴로 돌아가기 (Enter)", "Back to the menu (Enter)");
        let read = Some(lang.t(CLEAN_SCOPE.0, CLEAN_SCOPE.1));
        let mut screens: Vec<Vec<&Block>> = blocks.iter().map(|b| vec![b]).collect();
        screens.push(blocks.iter().collect());
        for shown in screens {
            for l in rendered(&screen_rows(read, &shown, lang), zero) {
                assert!(term::width(&l) <= 80, "{}칸: {l}", term::width(&l));
            }
        }
        for l in must_do_lines(std::slice::from_ref(&widest), 4, lang) {
            assert!(term::width(&l) <= 80, "{}칸: {l}", term::width(&l));
        }
    }
}

/// 기준 3 — 모두 검사만의 종료 코드. 찾은 것이 가장 앞서고, 검사를 마치지 못한 것이
/// 다 보지 못한 것보다 앞선다. 새 코드는 없다(불변식 I3).
#[test]
fn scanning_with_every_rule_keeps_the_eight_codes() {
    use Code as C;
    assert_eq!(all_scans_code(&[C::NoThreat, C::NoThreat]), C::NoThreat);
    assert_eq!(
        all_scans_code(&[C::NoThreat, C::IncompleteObservation]),
        C::IncompleteObservation
    );
    assert_eq!(
        all_scans_code(&[C::IncompleteObservation, C::FoundNotRemediated]),
        C::FoundNotRemediated
    );
    assert_eq!(
        all_scans_code(&[C::GuardStop, C::IncompleteObservation]),
        C::GuardStop
    );
    assert_eq!(
        all_scans_code(&[C::UsageError, C::GuardStop, C::NoThreat]),
        C::GuardStop
    );
    assert_eq!(
        all_scans_code(&[C::GuardStop, C::FoundNotRemediated]),
        C::FoundNotRemediated
    );
    assert_eq!(all_scans_code(&[]), C::NoThreat);
}

/// *모두 검사만* 의 요약 줄이 룰의 낱말 묶음을 잇는다(코어 1.32.0) — 찾은 줄 · 확인 필요 줄 · 깨끗한 줄. 해당 없음은
/// 묶음과 상관없다.
#[test]
fn the_all_scan_line_carries_the_rules_voice() {
    let lang = ui().lang;
    let a = remedy_core::report::ADOPTION;
    for (code, review, want) in [
        (Code::FoundNotRemediated, false, a.found),
        (Code::IncompleteObservation, true, a.review),
        (Code::IncompleteObservation, false, a.incomplete),
        (Code::NoThreat, false, a.clean),
    ] {
        assert_eq!(
            scan_all_result(code, Voice::Adoption, false, review),
            lang.t(want.0, want.1),
            "{code:?}"
        );
    }
    let v = remedy_core::report::VULNERABILITY;
    assert_eq!(
        scan_all_result(Code::FoundNotRemediated, Voice::Vulnerability, false, false),
        lang.t(v.found.0, v.found.1)
    );
    assert_eq!(
        scan_all_result(Code::IncompleteObservation, Voice::Adoption, true, false),
        scan_all_result(Code::IncompleteObservation, Voice::Threat, true, false)
    );
}

/// 선언한 자리가 전부 없으면 **그 아래를 가리킨** `collect_extra` 줄은 말하지 않는다 — 까닭은
/// 검사 끝의 *주의* 줄이 한 번 말한다. 경계가 아닌 접두 · 없는 차례 · 자리를 알 수 없는
/// 것 · 루트가 있을 때는 말한다.
#[test]
fn a_declaration_under_a_missing_root_is_not_said_twice() {
    let m: PluginManifest = serde_yaml_ng::from_str(
        r#"schema_version: 1
id: cwp-probe
version: 1.0.0
min_core: '1.0.2'
platforms: [linux]
name: { en: 'cwp probe' }
scan_roots: ['/usr/local/cwpsrv/bin']
subjects: [file]
detect:
  - id: r
    subject: file
    where:
      - { field: path, op: ends_with, value: '/cwpsrv' }
verdict: { require: 'r' }
collect_extra:
  - { path: '/usr/local/cwpsrv/bin/cwpsrv', max_size: 64MB }
  - { path: '/usr/local/cwpsrv/bin2/cwpsrv' }
  - { glob: '/usr/local/cwpsrv/bin/lib*' }
"#,
    )
    .expect("매니페스트");
    let u = |at: &str| remedy_core::Unresolved {
        at: at.into(),
        reason: String::new(),
    };
    let missing = vec!["/usr/local/cwpsrv/bin".to_string()];
    assert!(under_missing_root(&m, &u("collect_extra[0]"), &missing));
    assert!(
        !under_missing_root(&m, &u("collect_extra[1]"), &missing),
        "경계가 아닌 접두"
    );
    assert!(
        under_missing_root(&m, &u("collect_extra[2]"), &missing),
        "glob 형"
    );
    assert!(
        !under_missing_root(&m, &u("collect_extra[9]"), &missing),
        "없는 차례"
    );
    assert!(
        !under_missing_root(&m, &u("scan_roots"), &missing),
        "자리를 알 수 없는 것"
    );
    assert!(
        !under_missing_root(&m, &u("collect_extra[0]"), &[]),
        "루트가 있으면 말한다"
    );
}

/// 같은 초에 앞 작업의 폴더가 이미 있으면 번호를 붙인다 — 덮어쓰지 않는다. 붙인
/// 이름도 이름순이 곧 시간순이다(`…Z` < `…Z-2` < 다음 초).
#[test]
fn a_second_task_in_the_same_second_gets_its_own_folder() {
    let base = std::env::temp_dir().join(format!("remedy-fresh-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let a = fresh_dir(&base, "20261106T010203Z");
    std::fs::create_dir_all(&a).expect("첫 폴더");
    let b = fresh_dir(&base, "20261106T010203Z");
    let _ = std::fs::remove_dir_all(&base);
    assert_ne!(a, b);
    assert!(b.ends_with("20261106T010203Z-2"), "{b:?}");
    let names = ["20261106T010203Z", "20261106T010203Z-2", "20261106T010204Z"];
    assert!(names.windows(2).all(|w| w[0] < w[1]), "{names:?}");
}

#[test]
fn the_windows_scheduling_line_is_the_one_the_screen_baseline_holds() {
    // 위치가 호출자에 박혀 있다가 백엔드 질의로 옮겨 왔다 (P12). **Windows
    // 화면은 한 글자도 바뀌면 안 된다** — 실제 Windows 회차가 남긴 기준선에 그
    // 줄이 그대로 있는지를 잰다. 백엔드가 이 위치를 내는지는 `remedy-platform`
    // 의 `windows.rs` 시험이 잰다.
    use remedy_core::report::Lang;
    use remedy_core::restart::{RemovedBy, VerifySite};
    let site = VerifySite {
        location: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\remedy-verify".into(),
        removed_by: RemovedBy::Os,
    };
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testbed/harness/baseline/console");
    for (lang, file) in [
        (Lang::Ko, "console-win.txt"),
        (Lang::En, "console-win-en.txt"),
    ] {
        let text = std::fs::read_to_string(base.join(file)).expect("화면 기준선");
        let line = scheduled_line(Some(&site), lang);
        assert!(
            text.lines().any(|l| l == line),
            "{file} 에 없는 줄이다 — Windows 화면이 바뀌었다:\n{line}"
        );
    }
}

#[test]
fn the_not_scheduled_note_is_the_one_the_screen_baseline_holds() {
    // 예약이 CLI 에서 실행기로 옮겨 갔다 (P12 P3). **화면은 그대로여야 한다**
    // — 실제 Windows 회차가 남긴 정규화 기준선(run id -> `run-X`)에
    // `apply --plan` 의 그 안내가 글자 그대로 있는지를 잰다.
    use remedy_core::report::Lang;
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testbed/harness/baseline/console");
    for (lang, file) in [
        (Lang::Ko, "console-win.norm.txt"),
        (Lang::En, "console-win-en.norm.txt"),
    ] {
        let text = std::fs::read_to_string(base.join(file)).expect("화면 기준선");
        let line = not_scheduled_line(no_plugin_reason(lang), "run-X", None, lang);
        assert!(
            text.lines().any(|l| l == line),
            "{file} 에 없는 줄이다 — 화면이 바뀌었다:\n{line}"
        );
    }
}

#[test]
fn the_linux_scheduling_line_names_the_unit_and_does_not_credit_the_os() {
    // 리눅스는 OS 가 지우지 않는다 — 유닛이 실행 직전에 스스로 지운다.
    use remedy_core::report::Lang;
    use remedy_core::restart::{RemovedBy, VerifySite};
    let site = VerifySite {
        location: "/etc/systemd/system/remedy-verify.service".into(),
        removed_by: RemovedBy::Itself,
    };
    let ko = scheduled_line(Some(&site), Lang::Ko);
    assert!(
        ko.contains("/etc/systemd/system/remedy-verify.service")
            && ko.contains("스스로 지웁니다")
            && !ko.contains("OS"),
        "{ko}"
    );
    let en = scheduled_line(Some(&site), Lang::En);
    assert!(
        en.contains("removes itself") && !en.contains("the OS"),
        "{en}"
    );
    // 자리를 모르면 지어내지 않는다.
    assert_eq!(
        scheduled_line(None, Lang::Ko),
        "재부팅 후 재평가를 예약했습니다"
    );
}

#[test]
fn the_reboot_check_is_registered_with_absolute_paths() {
    // README 의 명령줄 예시는 상대 경로로 부른다. 재부팅 회차는 다른 현재
    // 폴더에서 돌므로 받은 값을 그대로 실으면 룰을 찾지 못한다.
    let sep = std::path::MAIN_SEPARATOR;
    let rel = format!(".{sep}plugins{sep}x{sep}plugin.yaml");
    let a = parse_args(&args(&["--plugin", &rel, "--state-dir", "st"])).unwrap();
    let r = verify_request(&a).unwrap();
    let here = std::env::current_dir().unwrap();
    assert!(r.plugin.is_absolute(), "{}", r.plugin.display());
    assert_eq!(r.plugin, here.join("plugins").join("x").join("plugin.yaml"));
    assert_eq!(r.state_dir, Some(here.join("st")));
    // 이미 절대 경로인 값(메뉴 · 운영자 예시)은 한 글자도 바뀌지 않는다.
    let abs = here.join("p.yaml");
    let b = parse_args(&args(&["--plugin", abs.to_str().unwrap()])).unwrap();
    let rb = verify_request(&b).unwrap();
    assert_eq!(rb.plugin.as_os_str(), abs.as_os_str());
    assert_eq!(rb.state_dir, None, "주지 않은 자리를 지어내지 않는다");
}

#[test]
fn list_option_keeps_every_value_beside_a_single_value_option() {
    // `--root` 는 여러 번 올 수 있고, `--out` 은 하나다. 한 파서가 둘 다
    // 답해야 하므로 두 시각을 모두 유지한다.
    let a = parse_args(&args(&["--root", "a", "--root", "b", "--out", "o"])).unwrap();
    assert_eq!(a.list("root"), vec!["a", "b"]);
    assert_eq!(a.need("out").unwrap(), "o");
    assert_eq!(a.list("url"), Vec::<String>::new(), "주지 않은 목록 옵션");
}

/// **값 옵션은 한 번만**(종료 4) — 1.36.0 의 `--plugin` 규칙을 넓혔다. 1.37.0 까지는 하나만 읽는 자리에 마지막 값이
/// 조용히 갔다(`--state-dir a --state-dir b` 가 b 에 썼다). 같은 값을 두 번 줘도 거절한다. 옵션 목록에서 지어 돌므로
/// 값 옵션을 더하면 그 옵션도 여기 든다 — 목록으로 읽을 옵션이면 `REPEATABLE` 에 넣는다.
#[test]
fn parse_args_refuses_a_second_value_option() {
    let values: Vec<&str> = KNOWN_OPTIONS
        .iter()
        .copied()
        .filter(|k| !SWITCHES.contains(k) && !REPEATABLE.contains(k))
        .collect();
    for must in [
        "plugin",
        "state-dir",
        "out-dir",
        "run",
        "plan",
        "events",
        "config",
    ] {
        assert!(values.contains(&must), "값 옵션 목록에 --{must} 이 없다");
    }
    for k in values {
        let flag = format!("--{k}");
        for words in [
            [flag.as_str(), "a", flag.as_str(), "b"],
            [flag.as_str(), "a", flag.as_str(), "a"],
        ] {
            let e = parse_args(&args(&words))
                .err()
                .unwrap_or_else(|| panic!("{words:?} 를 받았다"));
            assert!(e.message.contains(&flag), "{words:?}: {e}");
        }
        // 다른 옵션 사이에 끼어도 거절한다.
        let e = parse_args(&args(&[&flag, "a", "--yes", "--root", "r", &flag, "b"]));
        assert!(e.is_err(), "{flag} 가 사이를 두고 두 번 지나갔다");
    }
    // 목록 옵션은 여러 번 · 스위치는 두 번도 받는다.
    for k in REPEATABLE {
        let flag = format!("--{k}");
        let a = parse_args(&args(&[&flag, "a", &flag, "b", &flag, "a"]))
            .unwrap_or_else(|e| panic!("{flag} 셋: {e}"));
        assert_eq!(a.list(k), vec!["a", "b", "a"]);
    }
    for k in SWITCHES {
        let flag = format!("--{k}");
        let a = parse_args(&args(&[&flag, &flag])).unwrap_or_else(|e| panic!("{flag} 둘: {e}"));
        assert!(a.has(k));
    }
}

/// **`--plugin` 은 한 번만**(종료 4) — 전에는 마지막 룰 하나만 조용히 돌아, 부른 쪽은 둘 다 돌았다고 읽었다(연동 계약 ·
/// 2026-12-13). 같은 값을 두 번 줘도 거절한다.
#[test]
fn parse_args_refuses_a_second_plugin() {
    for words in [
        &["--plugin", "a", "--plugin", "b"][..],
        &["--plugin", "a", "--out-dir", "o", "--plugin", "a"][..],
    ] {
        let e = parse_args(&args(words))
            .err()
            .unwrap_or_else(|| panic!("{words:?} 를 받았다"));
        assert!(e.message.contains("--plugin"), "{words:?}: {e}");
    }
    assert!(parse_args(&args(&["--plugin", "a", "--out-dir", "o"])).is_ok());
}

/// 목록으로 받는 옵션(`--root` · `--url` · `--entry`)은 `--plugin` 의 거절과 상관없이 두 번 주면 둘 다 받는다.
#[test]
fn parse_args_keeps_repeated_list_options() {
    let a = parse_args(&args(&[
        "--root", "a", "--root", "b", "--url", "u1", "--url", "u2", "--entry", "e1", "--entry",
        "e2",
    ]))
    .unwrap();
    assert_eq!(a.list("root"), vec!["a", "b"]);
    assert_eq!(a.list("url"), vec!["u1", "u2"]);
    assert_eq!(a.list("entry"), vec!["e1", "e2"]);
}

/// 갈림길은 `--plugin` 이 둘이면 어느 룰인지 고르지 않고 사용법 오류(4)로 거절한다 — 관리자 문(5)보다 앞이라 권한이
/// 모자란 호출도 4 다. 하나일 때 네트워크 점검으로 가는 것을 먼저 보여, 둘일 때의 거절이 룰을 못 읽어서가 아님을 잰다.
#[test]
fn route_is_refused_when_plugin_is_given_twice() {
    const NETWORK_RULE: &str =
        "schema_version: 1\nid: demo-net\nversion: 1.0.0\nmin_core: '1.4.0'\n\
        platforms: [windows, linux]\nname: { ko: '원격 점검', en: 'remote check' }\n\
        kind: check\nnetwork: url\nscan_roots: []\nsubjects: []\ndetect: []\n";
    let dir = std::env::temp_dir().join("remedy-cli-route-twice");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("작업 디렉터리");
    let rule = dir.join("plugin.yaml");
    std::fs::write(&rule, NETWORK_RULE).expect("plugin.yaml");
    let p = rule.to_string_lossy().to_string();
    let one = discover::route(&args(&["--plugin", &p, "--url", "u"]), None);
    let two = discover::route(&args(&["--plugin", &p, "--plugin", &p]), None);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        matches!(one, Route::Net),
        "하나뿐인 네트워크 점검 룰이 Net 으로 가지 않았다"
    );
    match two {
        Route::Refused(f) => {
            assert_eq!(f.code(), Code::UsageError, "--plugin 둘의 종료 코드");
            assert_eq!(
                f.message,
                parse_args(&args(&["--plugin", &p, "--plugin", &p]))
                    .err()
                    .expect("해석이 --plugin 둘을 받았다")
                    .message,
                "갈림길과 해석의 문장이 다르다"
            );
        }
        Route::Net => panic!("--plugin 둘이 Net 으로 갔다"),
        Route::Local => panic!("--plugin 둘이 Local 로 갔다 — 권한 문(5)이 4 를 가린다"),
    }
}

/// **`restore` 는 `--dry-run` 을 받지 않는다**(종료 4) — 전에는 읽지 않고 지나가 `restore --run X --dry-run --yes` 가
/// 실제로 복원했다(연동 계약 · 2026-12-13). 목록과 함께여도 거절하고, 무엇을 읽기 전에 거절한다.
#[test]
fn restore_refuses_dry_run_before_reading_anything() {
    let state = std::env::temp_dir().join("remedy-cli-restore-dry-run-absent");
    let state = state.to_string_lossy().to_string();
    for words in [
        &["--run", "20261213-000000-abcd", "--dry-run", "--yes"][..],
        &["--list", "--dry-run"][..],
    ] {
        let mut words = args(words);
        words.extend(["--state-dir".to_string(), state.clone()]);
        match cmd_restore(&words) {
            Err(f) => {
                assert_eq!(f.code(), Code::UsageError, "{words:?}");
                assert!(f.message.contains("--dry-run"), "{words:?}: {}", f.message);
            }
            Ok(c) => panic!("{words:?} 가 {c:?} 로 끝났다"),
        }
    }
}

/// 계약 문서(`docs/연동-계약.md`)의 `contract:<이름>` 블록 — 표의 몸 줄을 칸으로 나눈다(머리줄 · 구분줄은 뺀다).
/// 문서나 블록이 없으면 시험이 실패한다 — 건너뛰지 않는다.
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

/// 계약 문서의 `options` 블록이 해석기와 같은가 — (a) 적힌 옵션을 해석기가 안다(`KNOWN_OPTIONS`, 또는 해석 전에
/// 떼는 전역 값 옵션 `GLOBAL_VALUE_OPTIONS` — 그 꼴은 '값') (b) 꼴이 '스위치' 인 것과 `SWITCHES` 가 같다 (c) '값
/// 여럿' 인 것과 목록으로 읽는 옵션(`REPEATABLE`)이 같다. 전역 값 옵션 목록은 떼는 자리의 이름(`status::OPTION`)과 같다.
#[test]
fn contract_options_match_known_options() {
    let taken: Vec<String> = GLOBAL_VALUE_OPTIONS
        .iter()
        .map(|k| format!("--{k}"))
        .collect();
    assert_eq!(
        taken,
        [status::OPTION],
        "전역 값 옵션 목록이 떼는 자리와 다르다"
    );
    let rows = contract_rows("options");
    assert!(!rows.is_empty(), "options 블록에 몸 줄이 없다");
    for row in &rows {
        let name = row
            .first()
            .and_then(|c| c.strip_prefix("`--"))
            .and_then(|c| c.strip_suffix('`'))
            .unwrap_or_else(|| panic!("옵션 칸이 `--이름` 꼴이 아니다: {row:?}"));
        let form = row.get(1).map(String::as_str).unwrap_or_default();
        assert!(
            ["값", "스위치", "값 여럿"].contains(&form),
            "--{name} 의 꼴 '{form}' 은 값 · 스위치 · 값 여럿 가운데 하나가 아니다"
        );
        if GLOBAL_VALUE_OPTIONS.contains(&name) {
            assert_eq!(form, "값", "전역 값 옵션 --{name} 의 꼴은 '값' 이다");
            assert!(
                !KNOWN_OPTIONS.contains(&name),
                "--{name} 이 전역 값 옵션이면서 하위 명령의 옵션이다"
            );
            continue;
        }
        assert!(
            KNOWN_OPTIONS.contains(&name),
            "문서의 --{name} 을 해석기가 모른다"
        );
        assert_eq!(
            form == "스위치",
            SWITCHES.contains(&name),
            "--{name} 의 꼴 '{form}' 이 SWITCHES 와 다르다"
        );
        assert_eq!(
            form == "값 여럿",
            REPEATABLE.contains(&name),
            "--{name} 의 꼴 '{form}' 이 REPEATABLE 과 다르다"
        );
    }
}

#[test]
fn missing_value_and_bare_word_are_rejected() {
    // 조용히 넘어가면 `--out` 없이 부른 실행이 어디에 썼는지 모르게 된다.
    //
    // 스위치는 해석기가 안다(`SWITCHES`) — 그 밖의 옵션은 **해석 단계에서** 값이 없으면 거절한다. 전에는 값이
    // 없어도 통과시키고 `need` 가 걸렀는데, `need` 를 부르지 않는 자리(`get` 으로 읽는 선택 옵션)에서는 빠진
    // 값이 '주지 않음' 으로 읽혔다(`--state-dir --yes` 가 기본 자리로 갔다).
    let e = parse_args(&args(&["--out"]))
        .err()
        .expect("값이 없는데 --out 이 받아들여졌다");
    assert!(e.message.contains("--out"), "{e}");
    assert!(parse_args(&args(&["out", "x"])).is_err(), "'--' 가 없다");
    assert!(parse_args(&args(&[])).unwrap().need("out").is_err());
}

/// **모르는 옵션은 거절한다** — `--dryrun` 오타가 조용히 받아들여지면 `--yes` 와 함께 진짜 치료가 된다
/// (목표 remedy_시연전_안정화 · 기술부채 검토 1-6). `--help-all` 이 적은 옵션은 그대로 받는다.
#[test]
fn an_unknown_option_is_refused_instead_of_ignored() {
    let e = parse_args(&args(&["--plugin", "p", "--dryrun", "--yes"]))
        .err()
        .expect("오타 옵션이 받아들여졌다");
    assert!(e.message.contains("--dryrun"), "{e}");
    assert!(parse_args(&args(&["--plugin", "p", "--dry-run", "--yes"])).is_ok());
    for k in KNOWN_OPTIONS {
        let flag = format!("--{k}");
        // 스위치는 홀로, 그 밖의 옵션은 값 하나와 함께 받는다.
        let words: Vec<&str> = if SWITCHES.contains(k) {
            vec![flag.as_str()]
        } else {
            vec![flag.as_str(), "v"]
        };
        assert!(parse_args(&args(&words)).is_ok(), "{flag}");
    }
}

#[test]
fn switches_are_recognized_without_eating_the_next_argument() {
    // `--yes --out o` 에서 `--yes` 가 `--out` 을 값으로 먹으면, 산출 경로가
    // 사라진 채로 실행이 시작된다.
    let a = parse_args(&args(&["--yes", "--out", "o"])).unwrap();
    assert!(a.has("yes"));
    assert_eq!(a.need("out").unwrap(), "o");
    assert!(!a.has("없는스위치"));

    // 마지막에 온 스위치도 마찬가지다.
    let b = parse_args(&args(&["--out", "o", "--yes"])).unwrap();
    assert!(b.has("yes"));
    assert_eq!(b.need("out").unwrap(), "o");
    // 스위치는 값이 아니므로 `get` 이 주지 않는다.
    assert_eq!(b.get("yes"), None);
}

// ── 명령줄 규칙 하나(기술부채 2-5) — 같은 입력에 같은 답, 오타는 실행이 아니라 종료 4 ──────────────────

#[test]
fn a_switch_never_takes_the_next_word() {
    // 전에는 다음 낱말이 `--` 로 시작하지 않으면 값으로 먹었다 — `--yes false` 가 자동 승인이었다.
    for words in [
        &["--plugin", "p", "--yes", "false"][..],
        &["--list", "foo"][..],
        &["--dry-run", "x"][..],
    ] {
        assert!(parse_args(&args(words)).is_err(), "{words:?}");
    }
}

#[test]
fn a_value_option_needs_a_real_value() {
    // 값 자리에 다음 옵션이 오면 값이 빠진 것이다 — 전에는 `--extract-to --yes` 가 제자리 복원,
    // `--passphrase-file --yes` 가 암호 없는 진행, `--state-dir --yes` 가 기본 자리였다.
    for words in [
        &["--run", "r", "--extract-to", "--yes"][..],
        &["--passphrase-file", "--yes"][..],
        &["--state-dir", "--yes"][..],
        &["--file", "l", "--state-dir", "--public-key", "k"][..],
        &["--out", ""][..],
        &["--out", "   "][..],
        &["--extract-to"][..],
    ] {
        let e = parse_args(&args(words))
            .err()
            .unwrap_or_else(|| panic!("{words:?} 를 받았다"));
        assert!(
            e.message.contains("값이 없습니다") || e.message.contains("has no value"),
            "{words:?}: {e}"
        );
    }
    // 값 자리의 한 글자 `-` 와 `-` 로 시작하는 값(한 개)은 값이다.
    assert_eq!(
        parse_args(&args(&["--out", "-"]))
            .unwrap()
            .need("out")
            .unwrap(),
        "-"
    );
    assert_eq!(
        parse_args(&args(&["--key", "-x"]))
            .unwrap()
            .need("key")
            .unwrap(),
        "-x"
    );
}

#[test]
fn a_lang_without_its_value_is_refused_not_swallowing_the_next_option() {
    // `run … --lang --dry-run --yes` 는 `--dry-run` 을 언어로 먹어 진짜 치료가 됐다. 이제 `--lang` 이 남아 해석이
    // 값 없음으로 거절한다.
    let (rest, lang, _, _) = split_global(args(&[
        "run",
        "--plugin",
        "p",
        "--lang",
        "--dry-run",
        "--yes",
    ]));
    assert_eq!(lang, None);
    assert_eq!(
        rest,
        args(&["run", "--plugin", "p", "--lang", "--dry-run", "--yes"])
    );
    let e = parse_args(&rest[1..]).err().expect("남은 --lang 을 받았다");
    assert!(e.message.contains("--lang"), "{e}");

    // 값이 있으면 전처럼 걷는다 — 맨 끝의 `--lang` 도 전처럼 조용히 지나간다(화면 말만 정하는 옵션).
    let (rest, lang, _, _) = split_global(args(&["scan", "--lang", "ko", "--out-dir", "o"]));
    assert_eq!(lang.as_deref(), Some("ko"));
    assert_eq!(rest, args(&["scan", "--out-dir", "o"]));
    let (rest, lang, _, _) = split_global(args(&["scan", "--lang"]));
    assert_eq!((rest, lang), (args(&["scan"]), None));
}

#[test]
fn refused_words_are_repeated_without_values_or_control_characters() {
    // 되풀이하는 낱말은 `=` 뒤(값 · 비밀이 든 주소)를 줄이고, 제어 문자를 `?` 로 바꾸고, 40자에서 자른다.
    let e = parse_args(&args(&["--url=http://user:secret@h/"]))
        .err()
        .unwrap();
    assert!(
        e.message.contains("--url=…") && !e.message.contains("secret"),
        "{e}"
    );
    let e = parse_args(&args(&["bare\u{1b}[2Jword"])).err().unwrap();
    assert!(
        e.message.contains("bare?[2Jword") && !e.message.contains('\u{1b}'),
        "{e}"
    );
    let long = format!("--{}", "x".repeat(60));
    let e = parse_args(&args(&[long.as_str()])).err().unwrap();
    assert!(
        e.message.contains('…') && !e.message.contains(&"x".repeat(41)),
        "{e}"
    );
}

#[test]
fn the_list_and_trust_commands_refuse_what_the_others_refuse() {
    // `plugin verify` · `revocation` · `allowlist` · `support-bundle` 은 전에 자리만 찾고 나머지를 버려,
    // `revocation import --file l --dryrun` 이 실제로 반입했다. 이제 같은 해석기를 지난다.
    for words in [
        &["--file", "l", "--dryrun"][..],
        &["--file", "l", "extra"][..],
        &["--file=l"][..],
        &["--dir", "--x"][..],
    ] {
        assert!(simple_arg(&args(words)).is_err(), "{words:?}");
    }
    let arg = simple_arg(&args(&["--file", "l", "--state-dir", "s"]))
        .ok()
        .unwrap();
    assert_eq!(arg("--file").as_deref(), Some("l"));
    assert_eq!(arg("--state-dir").as_deref(), Some("s"));
    assert_eq!(arg("--public-key"), None);
}

#[test]
fn every_argument_shape_the_program_builds_itself_still_parses() {
    // 메뉴 · 재부팅 재평가 · 문서의 예가 만드는 꼴은 새 규칙에서도 한 글자도 다르지 않게 읽힌다.
    let shapes: &[&[&str]] = &[
        // 메뉴 — 검사 · 치료 · 유지 확인 · 모두 검사의 룰 하나(`menu_rule_args`)
        &[
            "--plugin",
            "C:\\r\\plugins\\x\\plugin.yaml",
            "--out-dir",
            "C:\\r\\out\\1",
            "--state-dir",
            "C:\\r\\state",
        ],
        &[
            "--plugin",
            "/opt/r/plugins/x/plugin.yaml",
            "--state-dir",
            "/opt/r/state",
        ],
        // 메뉴 — 복원 목록 · 목록 반입(`file_arg` · `imported`) · 룰 서명 확인
        &["--list", "--state-dir", "C:\\r\\state"],
        &[
            "--file",
            "D:\\lists\\rev.sig",
            "--state-dir",
            "C:\\r\\state",
        ],
        &["--dir", "C:\\r\\plugins\\x"],
        // 재부팅 재평가(`scheduled_verify_command` — `--lang` 은 `split_global` 이 걷는다)
        &[
            "--run",
            "20261118-000000-abcd",
            "--plugin",
            "C:\\r\\p.yaml",
            "--state-dir",
            "C:\\r\\state",
        ],
        // README · 운영자 문서의 예
        &[
            "--plugin",
            "plugins\\evilai-locust\\plugin.yaml",
            "--out-dir",
            "out",
            "--yes",
        ],
        &[
            "--plugin",
            "./plugins/x/plugin.yaml",
            "--out-dir",
            "out",
            "--dry-run",
        ],
        &["--run", "r", "--extract-to", "D:\\restored"],
        &["--root", "a", "--root", "b", "--out", "o"],
    ];
    for words in shapes {
        let a = parse_args(&args(words)).unwrap_or_else(|e| panic!("{words:?}: {e}"));
        let mut i = 0;
        while i < words.len() {
            let k = words[i].trim_start_matches("--");
            if SWITCHES.contains(&k) {
                assert!(a.has(k), "{words:?}: {k}");
                i += 1;
            } else if REPEATABLE.contains(&k) {
                assert!(
                    a.list(k).contains(&words[i + 1].to_string()),
                    "{words:?}: {k}"
                );
                i += 2;
            } else {
                assert_eq!(a.get(k), Some(words[i + 1]), "{words:?}: {k}");
                i += 2;
            }
        }
    }
    // 재부팅 재평가의 명령 줄은 `--lang <언어>` 를 하위 명령 뒤에 싣는다.
    let (rest, lang, _, _) = split_global(args(&[
        "verify",
        "--run",
        "r",
        "--plugin",
        "C:\\r\\p.yaml",
        "--lang",
        "ko",
        "--state-dir",
        "C:\\r\\state",
    ]));
    assert_eq!(lang.as_deref(), Some("ko"));
    assert!(parse_args(&rest[1..]).is_ok());
}

#[test]
fn outcome_lets_a_finding_beat_incompleteness() {
    let incomplete = Observation {
        denied_dirs: 1,
        ..Default::default()
    };
    let complete = Observation::default();

    assert_eq!(outcome(&[], &complete, None), Code::NoThreat);
    assert_eq!(outcome(&[], &incomplete, None), Code::IncompleteObservation);

    // **찾았으면 관측이 불완전해도 2 다.** 불완전성은 "없다" 를 뒤집을 뿐
    // "있다" 를 뒤집지 못한다 — 여기가 뒤집히면 무인 배포가 실제 감염을
    // "관측 불완전" 으로 흘려보낸다.
    let found = vec!["g0".to_string()];
    assert_eq!(outcome(&found, &complete, None), Code::FoundNotRemediated);
    assert_eq!(outcome(&found, &incomplete, None), Code::FoundNotRemediated);
}

/// 선언한 루트 `n` 개가 전부 없는 관측.
fn all_missing(n: usize) -> Observation {
    Observation {
        declared_roots: n,
        missing_roots: (0..n).map(|i| format!("/opt/none-{i}")).collect(),
        ..Default::default()
    }
}

#[test]
fn a_check_plugin_reads_all_roots_missing_as_not_applicable() {
    // B-6. **점검에서만** 루트 전부 없음이 "해당 없음" 이다.
    let gone = all_missing(2);
    let check = Some(PluginKind::Check);

    // 치료는 그대로 6 이다 — 아무 곳도 열어 보지 못한 스캔이 "위협 없음" 을
    // 내는 구멍(관측 01 D2)의 회귀 방지가 거기 걸려 있다.
    assert_eq!(outcome(&[], &gone, None), Code::IncompleteObservation);
    // 점검은 0 이다 — 미설치 기계가 가장 흔한 경우인데 6 으로 나갔다.
    assert_eq!(outcome(&[], &gone, check), Code::NoThreat);

    // **다른 사유가 섞이면 점검도 6 이다.** 면제는 `all_roots_missing`
    // 하나뿐이고, 나머지 여섯은 그대로 남는다. 갈래가 늘면 이 목록도
    // 늘린다 — 여기 없는 갈래는 점검에서 조용히 0 이 될 수 있다.
    for mixed in [
        Observation {
            truncated: true,
            ..all_missing(2)
        },
        Observation {
            denied_dirs: 1,
            ..all_missing(2)
        },
        Observation {
            unevaluated_rules: vec!["rules/a.yar:r".into()],
            ..all_missing(2)
        },
        Observation {
            uncollected_subjects: vec![remedy_sdk::catalog::Subject::Process],
            ..all_missing(2)
        },
        Observation {
            unreadable_versions: vec!["C:\\p\\php.exe".into()],
            ..all_missing(2)
        },
        Observation {
            unreadable_roots: vec!["\\\\host\\share".into()],
            ..all_missing(2)
        },
    ] {
        assert_eq!(
            outcome(&[], &mixed, check),
            Code::IncompleteObservation,
            "다른 사유가 섞였는데 0 이 나왔다: {mixed:?}"
        );
    }

    // **찾았으면 2 다** — 종류와 무관하다.
    let found = vec!["g0".to_string()];
    assert_eq!(outcome(&found, &gone, check), Code::FoundNotRemediated);

    // 루트가 하나만 없는 것은 애초에 불완전이 아니다 — 종류와 무관하게 0.
    let partial = Observation {
        declared_roots: 2,
        missing_roots: vec!["/opt/none-0".into()],
        ..Default::default()
    };
    assert_eq!(outcome(&[], &partial, None), Code::NoThreat);
    assert_eq!(outcome(&[], &partial, check), Code::NoThreat);
}

/// 거부 경로 `n` 개를 가진 관측 하나.
fn denied(dirs: usize, sample: usize) -> Observation {
    Observation {
        denied_dirs: dirs,
        denied_paths: (0..sample).map(|i| format!("C:\\d{i}")).collect(),
        ..Default::default()
    }
}

#[test]
fn the_screen_names_where_it_was_blocked() {
    use remedy_core::report::Lang;

    // **거부가 없으면 절이 통째로 나오지 않는다.** 빈 머리말은 "아무 데도
    // 안 막혔다" 로 잘못 읽힌다.
    assert!(denied_lines(&Observation::default(), Lang::Ko).is_empty());
    // 낡은 산출물에는 개수만 있고 경로가 없다 — 그때도 머리말만 띄우지 않는다.
    assert!(denied_lines(&denied(2, 0), Lang::Ko).is_empty());

    // 한 곳이면 그 한 줄이 전부다. **"외 0곳" 을 적지 않는다.**
    let one = denied_lines(&denied(1, 1), Lang::Ko);
    assert_eq!(one.len(), 2, "{one:?}");
    assert!(one[0].contains("거부된 자리"), "{one:?}");
    assert!(one[1].contains("C:\\d0"), "{one:?}");
}

/// 거부된 자리 표본은 **거부 사유 바로 아래**에 선다 — 사유가 여럿이어도(2026-11-12 · 리눅스
/// 컨테이너: 접근 거부 다음에 룰의 확인 필요 사유가 섰고, 목록이 그 밑에 붙어 그 사유의 경로로
/// 읽혔다). 잘림 사유가 앞에 있으면 그 다음 자리다.
#[test]
fn the_denied_sample_follows_the_denial_reason() {
    use remedy_core::report::Lang;
    use remedy_sdk::artifact::UnconfirmedNote;

    let note = UnconfirmedNote {
        why: [("ko".to_string(), "룰의 사유".to_string())].into(),
        groups: vec!["g0".into()],
        rules: vec!["r".into()],
    };
    for truncated in [false, true] {
        let obs = Observation {
            truncated,
            unconfirmed: vec![note.clone()],
            ..denied(1, 1)
        };
        let lines = reason_lines(&obs, Lang::Ko, false);
        let at = |needle: &str| {
            lines
                .iter()
                .position(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("'{needle}' 이 없다: {lines:?}"))
        };
        let denial = at("접근이 거부된");
        assert_eq!(at("거부된 자리:"), denial + 1, "{lines:?}");
        assert_eq!(at("C:\\d0"), denial + 2, "{lines:?}");
        assert!(at("룰의 사유") > denial + 2, "{lines:?}");
    }
}

#[test]
fn the_screen_says_the_sample_is_not_the_whole() {
    use remedy_core::report::Lang;

    // 다섯 곳에서 막혔으면 **세 줄과 "외 2곳"** 이다. 보인 것이 전부로
    // 읽히면 사람은 남은 두 곳을 영영 찾지 않는다.
    let five = denied_lines(&denied(5, 5), Lang::Ko);
    assert_eq!(five.len(), 1 + DENIED_SHOWN + 1, "{five:?}");
    assert!(five[3].contains("C:\\d2"), "{five:?}");
    assert!(five[4].contains("외 2곳"), "{five:?}");

    // **표본 자체가 잘린 경우.** `denied_paths` 는 상한(32)에 걸려 32개고
    // 실제로는 40곳에서 막혔다 — 남은 수는 40-3 이지 32-3 이 아니다.
    let many = denied_lines(&denied(40, 32), Lang::Ko);
    assert!(many[4].contains("외 37곳"), "{many:?}");

    // 영어도 같은 사실을 말한다.
    let en = denied_lines(&denied(5, 5), Lang::En);
    assert!(en[0].contains("denied at"), "{en:?}");
    assert!(en[4].contains("and 2 more"), "{en:?}");
}

/// 시험이 만든 폴더 하나 — 건너뛰는 갈래는 **지금 폴더로 보이고 다시 열어도 권한 거부인 Windows 로컬 경로**만이라(K2)
/// 가짜 글자로는 서지 않는다. 끝에 지운다.
struct TempFolder(std::path::PathBuf);
impl TempFolder {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("remedy-k2-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempFolder(p)
    }
    fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
    /// 모든 사람(관리자도)에게 이 폴더의 목록 읽기를 막는다 — 관리자로도 열리지 않는 폴더의 꼴이다. 속성은 그대로
    /// 읽혀 폴더로 보인다.
    #[cfg(windows)]
    fn deny_listing(self) -> Self {
        let ok = std::process::Command::new("icacls")
            .arg(&self.0)
            .args(["/deny", "*S-1-1-0:(RD)"])
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        assert!(
            ok,
            "icacls 로 목록 읽기를 막지 못했다: {}",
            self.0.display()
        );
        assert!(
            std::fs::read_dir(&self.0).is_err(),
            "막았는데 목록이 읽힌다"
        );
        self
    }
}
impl Drop for TempFolder {
    fn drop(&mut self) {
        // 막아 둔 것을 풀어야 지울 수 있다.
        #[cfg(windows)]
        let _ = std::process::Command::new("icacls")
            .arg(&self.0)
            .args(["/remove:d", "*S-1-1-0"])
            .stdout(std::process::Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 거부 하나 — 그 자리가 `path` 다.
fn denied_at(path: &str) -> Observation {
    Observation {
        denied_dirs: 1,
        denied_paths: vec![path.to_string()],
        ..Default::default()
    }
}

/// **관리자로도 열리지 않는 폴더는 점검을 6 으로 떨어뜨리지 않는다**(결정 K2 · 2026-11-18). 실측: 관리자 실행에서
/// Defender for Endpoint 의 폴더 하나가 Java 점검을 *"다 보지 못해"* 로 끝냈다. 건너뛰고 그 자리를 알린다.
/// 치료는 그대로 6 이다. 건너뛰지 않는 거부는 아래 시험이 잰다.
#[cfg(windows)]
#[test]
fn a_check_skips_folders_even_an_administrator_cannot_open() {
    use remedy_core::report::Lang;
    use remedy_sdk::artifact::UnconfirmedNote;
    let check = Some(PluginKind::Check);

    let dir = TempFolder::new("skip").deny_listing();
    let at = dir.path();
    let locked = denied_at(&at);
    assert_eq!(outcome(&[], &locked, check), Code::NoThreat);
    assert_eq!(
        outcome(&[], &locked, None),
        Code::IncompleteObservation,
        "치료가 바뀌었다"
    );
    let found = vec!["g0".to_string()];
    assert_eq!(outcome(&found, &locked, check), Code::FoundNotRemediated);

    // 알림 — 판정과 무관하게 선다. 건너뛴 자리를 그 아래에 적는다.
    let note = skipped_denied_lines(&locked, Lang::Ko);
    assert!(
        note[0].contains("안내:") && note[0].contains("폴더 1곳을 빼고 모두 확인했습니다"),
        "{note:?}"
    );
    assert!(note.iter().any(|l| l.contains(at.as_str())), "{note:?}");
    assert!(skipped_denied_lines(&locked, Lang::En)[0].contains("all but 1 folder,"));
    // 사유 줄에는 그 거부가 없다 — 다른 사유만 남는다.
    let review = UnconfirmedNote {
        why: [("ko".to_string(), "룰의 사유".to_string())].into(),
        groups: vec!["g0".into()],
        rules: vec!["r".into()],
    };
    let both = Observation {
        unconfirmed: vec![review],
        ..denied_at(&at)
    };
    assert_eq!(outcome(&[], &both, check), Code::IncompleteObservation);
    assert!(
        both.only_unconfirmed(),
        "확인 필요만 남은 점검의 결과 줄이 '다 보지 못해' 로 갔다"
    );
    let lines = reason_lines(&both, Lang::Ko, true);
    assert!(
        lines
            .iter()
            .all(|l| !l.contains("접근이 거부된") && !l.contains(at.as_str())),
        "{lines:?}"
    );
    assert!(lines.iter().any(|l| l.contains("룰의 사유")), "{lines:?}");
    // 치료 쪽 사유 줄은 전과 같다.
    assert!(reason_lines(&both, Lang::Ko, false)
        .iter()
        .any(|l| l.contains("접근이 거부된")));
    // **다른 까닭이 남았으면 '모두 확인했습니다' 라고 하지 않는다** — 결과 줄이 '다 보지 못해' 인데 stdout 이 어긋난다.
    let truncated = Observation {
        truncated: true,
        ..denied_at(&at)
    };
    assert_eq!(outcome(&[], &truncated, check), Code::IncompleteObservation);
    let note = skipped_denied_lines(&truncated, Lang::Ko);
    assert!(
        note[0].contains("폴더 1곳은 건너뛰었습니다") && !note[0].contains("모두 확인"),
        "{note:?}"
    );
    // **폴더 수로 센다** — 같은 뿌리를 subject 마다 걸어 한 폴더가 두 번 세어져도 '1곳' · 경로 한 줄이다.
    let twice = Observation {
        denied_dirs: 2,
        denied_paths: vec![at.clone(), at.clone()],
        ..Default::default()
    };
    assert_eq!(outcome(&[], &twice, check), Code::NoThreat);
    let note = skipped_denied_lines(&twice, Lang::Ko);
    assert!(note[0].contains("폴더 1곳을 빼고"), "{note:?}");
    assert_eq!(
        note.iter().filter(|l| l.contains(at.as_str())).count(),
        1,
        "{note:?}"
    );

    // 재검사도 같은 규칙이다 — scan 0 · verify 6 으로 갈리지 않는다(2026-11-18 독립 검토).
    use remedy_core::pipeline::VerifyOutcome;
    assert_eq!(
        recheck::rebind_for_kind(VerifyOutcome::Incomplete, &locked, check),
        VerifyOutcome::Clean
    );
    assert_eq!(
        recheck::rebind_for_kind(VerifyOutcome::Incomplete, &locked, None),
        VerifyOutcome::Incomplete,
        "치료가 바뀌었다"
    );
}

/// **점검이 건너뛰지 않는 거부** — 알림도 서지 않고 사유 줄이 전처럼 말하며 6 이다(K2 는 Windows 의 로컬 폴더만).
///
/// 읽지 못한 파일(설정 · 패키지 기록)은 그것 하나가 판정의 유일한 근거일 수 있고, 리눅스의 거부는 컨테이너가 뗀
/// 권한이라 사람이 고칠 수 있다(2026-11-18 독립 검토). 모든 OS 에서 돈다.
#[test]
fn a_check_never_skips_files_keys_processes_or_linux_denials() {
    use remedy_core::report::Lang;
    let check = Some(PluginKind::Check);

    let dir = TempFolder::new("kept");
    let file = dir.0.join("httpd.conf");
    std::fs::write(&file, "x").unwrap();
    let file = file.to_string_lossy().into_owned();
    let mut kept = vec![
        denied_at(&file),
        denied_at("HKLM\\SOFTWARE\\Vendor\\Locked"),
        denied_at("pid 4"),
        denied_at("/proc/10/maps"),
        denied_at("/lib/apk/db/installed"),
        denied_at("/opt/app"),
        denied_at("C:\\no-such-remedy-k2-folder"),
        // 표본이 전수가 아니다 — 보이지 않는 몫이 무엇인지 모른다.
        Observation {
            denied_dirs: 40,
            ..denied_at(&dir.path())
        },
    ];
    // 지금 읽히는 폴더 — 수집 때 한 번 실패했어도 다시 돌리면 읽힌다(공유 위반 등). 리눅스에서는 진짜 폴더도 건너뛰지
    // 않는다.
    kept.push(denied_at(&dir.path()));
    for obs in &kept {
        assert_eq!(
            outcome(&[], obs, check),
            Code::IncompleteObservation,
            "{obs:?}"
        );
        assert!(skipped_denied_lines(obs, Lang::Ko).is_empty(), "{obs:?}");
        // Windows 의 프로세스(`pid N`)는 폴더가 아니라 *실행 파일을 알아내지 못한 프로세스* 로 말한다(1.25.0).
        let says = if obs.denied_paths.iter().all(|p| p.starts_with("pid ")) {
            "실행 파일을 알아내지 못한 프로세스"
        } else {
            "접근이 거부된"
        };
        assert!(
            reason_lines(obs, Lang::Ko, true)
                .iter()
                .any(|l| l.contains(says)),
            "{obs:?}"
        );
    }
    // 거부가 없으면 알림도 없다.
    assert!(skipped_denied_lines(&Observation::default(), Lang::Ko).is_empty());

    // 재검사의 다시 묶기 — '루트 전부 없음' 은 점검에서 그대로 면제다(B-6) · 치료는 6.
    use remedy_core::pipeline::VerifyOutcome;
    let gone = all_missing(2);
    assert_eq!(
        recheck::rebind_for_kind(VerifyOutcome::Incomplete, &gone, check),
        VerifyOutcome::Clean
    );
    assert_eq!(
        recheck::rebind_for_kind(VerifyOutcome::Incomplete, &gone, None),
        VerifyOutcome::Incomplete
    );
    assert_eq!(
        recheck::rebind_for_kind(VerifyOutcome::Incomplete, &kept[0], check),
        VerifyOutcome::Incomplete
    );
    assert_eq!(
        recheck::rebind_for_kind(VerifyOutcome::Recurred, &gone, check),
        VerifyOutcome::Recurred
    );
}

// ── 폐기 목록 · 내장 최소 버전의 문(`revocation_gate` · 설계-03 §6) ──────────────────────────

/// 상태 폴더 하나와 공개키 파일. `entries` 가 있으면 시험이 스스로 만든 키쌍으로 폐기 목록에 서명해 그 폴더에
/// 둔다(remedy-trust 시험과 같은 꼴 — 개인키를 저장소에 두지 않고 실제 서명으로 잰다).
fn gate_lab(
    name: &str,
    serial: u64,
    entries: Option<&[remedy_trust::revocation::Entry]>,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let d = std::env::temp_dir()
        .join("remedy-cli-revocation-gate")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    let state = d.join("state");
    std::fs::create_dir_all(&state).expect("상태 폴더");
    let kp = minisign::KeyPair::generate_unencrypted_keypair().expect("키쌍");
    if let Some(entries) = entries {
        let body = remedy_trust::revocation::render_body(entries).expect("본문");
        let comment = remedy_trust::revocation::render_comment(serial, "2026-11-17T00:00:00Z");
        let sig = minisign::sign(
            Some(&kp.pk),
            &kp.sk,
            body.as_bytes(),
            Some(&comment),
            Some("remedy revocation list"),
        )
        .expect("서명");
        let mut text = sig.to_string();
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push('\n');
        text.push_str(&body);
        std::fs::write(state.join(remedy_trust::revocation::LIST_FILE), text).expect("목록");
    }
    let pk = d.join("pub.key");
    std::fs::write(&pk, kp.pk.to_box().expect("공개키 상자").to_string()).expect("공개키");
    (state, pk)
}

fn revoke(plugin: &str, exact: &str, reason: &str) -> remedy_trust::revocation::Entry {
    remedy_trust::revocation::Entry {
        plugin: plugin.into(),
        below: None,
        exact: Some(exact.into()),
        reason: reason.into(),
    }
}

/// 판정에 쓰는 것은 id · version 뿐이다 — 나머지는 읽히기만 하면 된다.
fn gate_manifest(id: &str, version: &str) -> PluginManifest {
    serde_yaml_ng::from_str(&format!(
        "schema_version: 1\nid: {id}\nversion: '{version}'\nmin_core: '1.0.0'\n\
         platforms: [windows, linux]\nname: {{ en: 'gate' }}\nscan_roots: ['/nowhere']\n\
         subjects: [file]\ndetect:\n  - id: r\n    subject: file\n    where:\n\
         \x20     - {{ field: path, op: ends_with, value: '.x' }}\nverdict: {{ require: 'r' }}\n"
    ))
    .expect("매니페스트")
}

/// 'API 키가 저장되는 위치' 화면은 **그 칸을 켠 룰**이 찾은 작업에서만 선다(코어 1.40.0). 새 작업을 시작하면 앞 작업의
/// 표지는 지워진다.
#[test]
fn only_a_rule_that_turned_key_places_on_brings_the_screen() {
    let mut m = gate_manifest("keys", "1.0.0");
    key_screen::begin();
    key_screen::found(&m);
    assert!(!key_screen::on(), "켜지 않은 룰이 찾은 것은 세지 않는다");
    m.key_places = true;
    key_screen::found(&m);
    assert!(key_screen::on());
    key_screen::begin();
    assert!(!key_screen::on(), "앞 작업의 표지가 남지 않는다");
}

fn gate_args(state: &std::path::Path, pk: Option<&std::path::Path>) -> Args {
    let mut v = vec!["--state-dir".to_string(), state.display().to_string()];
    if let Some(pk) = pk {
        v.push("--public-key".to_string());
        v.push(pk.display().to_string());
    }
    parse_args(&v).unwrap()
}

#[test]
fn the_built_in_minimum_table_parses() {
    // 문은 이 표를 맨 앞에서 읽는다 — 꼴이 틀린 값이 들어가면 모든 검사 · 치료가 4 로 멈춘다.
    assert!(remedy_trust::revocation::MinVersions::from_pairs(MIN_PLUGIN_VERSIONS).is_ok());
}

#[test]
fn without_a_list_the_gate_reads_nothing() {
    // 목록이 없으면 앵커도 상태 파일도 버전도 보지 않는다 — 깨진 상태 파일 · 공개키 없음 · 읽을 수 없는 버전이
    // 함께 있어도 통과한다. 오늘의 모든 실행이 지나는 길이다.
    let (state, _) = gate_lab("no-list", 1, None);
    std::fs::write(state.join(remedy_trust::revocation::STATE_FILE), "{").expect("상태");
    let r = revocation_gate(&gate_args(&state, None), &gate_manifest("gate-demo", "v1"));
    assert!(
        r.is_ok(),
        "{}",
        r.err().map(|f| f.message).unwrap_or_default()
    );
}

#[test]
fn a_list_naming_the_rule_stops_it_with_five() {
    let (state, pk) = gate_lab(
        "named",
        1,
        Some(&[revoke("gate-demo", "1.0.0", "lab reason")]),
    );
    let a = gate_args(&state, Some(&pk));
    let f = revocation_gate(&a, &gate_manifest("gate-demo", "1.0.0")).unwrap_err();
    assert_eq!(f.code(), Code::GuardStop, "{}", f.message);
    assert!(
        f.message.contains("gate-demo") && f.message.contains("lab reason"),
        "{}",
        f.message
    );
    // 고친 판은 지난다 — 목록은 1.0.0 만 겨눴다.
    assert!(revocation_gate(&a, &gate_manifest("gate-demo", "1.0.1")).is_ok());
}

#[test]
fn a_list_naming_other_rules_does_not_judge_this_one() {
    // 판정하면 `x.y.z` 가 아닌 버전을 쓰는 이 룰까지 5 로 멈춘다 — 겨눈 룰만 판정한다.
    let (state, pk) = gate_lab("other", 1, Some(&[revoke("other-rule", "1.0.0", "x")]));
    let r = revocation_gate(
        &gate_args(&state, Some(&pk)),
        &gate_manifest("gate-demo", "v1"),
    );
    assert!(
        r.is_ok(),
        "{}",
        r.err().map(|f| f.message).unwrap_or_default()
    );
}

#[test]
fn a_list_signed_by_another_key_stops_with_five() {
    // 목록 자체는 겨누는 룰이 없어도 확인한다 — 바꿔치기된 목록을 조용히 넘기지 않는다.
    let (state, pk) = gate_lab("other-key", 1, Some(&[revoke("other-rule", "1.0.0", "x")]));
    let (_, wrong) = gate_lab("other-key-pk", 1, None);
    std::fs::copy(&wrong, &pk).expect("다른 공개키");
    let f = revocation_gate(
        &gate_args(&state, Some(&pk)),
        &gate_manifest("gate-demo", "1.0.0"),
    )
    .unwrap_err();
    assert_eq!(f.code(), Code::GuardStop, "{}", f.message);
}

#[test]
fn an_older_list_than_already_seen_stops_with_five() {
    // 반입 때 막는 옛 목록 되밀기를 파일을 직접 바꿔 넣는 길에서도 막는다(`load_allowed` 와 같다).
    let (state, pk) = gate_lab("stale", 3, Some(&[revoke("other-rule", "1.0.0", "x")]));
    std::fs::write(
        state.join(remedy_trust::revocation::STATE_FILE),
        r#"{"revocation_serial":9}"#,
    )
    .expect("상태");
    let f = revocation_gate(
        &gate_args(&state, Some(&pk)),
        &gate_manifest("gate-demo", "1.0.0"),
    )
    .unwrap_err();
    assert_eq!(f.code(), Code::GuardStop, "{}", f.message);
}

#[test]
fn the_menu_folder_reads_both_places() {
    // 메뉴는 실행 파일 옆 `state` 를 넘긴다 — 문서가 안내하는 명령줄 반입(기본 자리)도 메뉴에 걸리게 두 자리를
    // 다 읽는다. 다른 폴더는 그 하나다(시험 · 하네스가 기계 공용 자리를 건드리지 않는다).
    assert_eq!(trust_dirs(&beside_exe("state")), menu_state_dirs());
    let given = std::path::Path::new("given-state");
    assert_eq!(trust_dirs(given), vec![given.to_path_buf()]);
}

// ── `--help-all` · `selftest` 의 두 언어 (목표 remedy_언어통일_콘솔안내 D6 · L4 · 2026-12-07) ──

/// 실제 회차가 남긴 화면 기준선 하나.
fn console_baseline(file: &str) -> String {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testbed/harness/baseline/console");
    std::fs::read_to_string(base.join(file)).expect("화면 기준선")
}

/// 기준선 한 절의 줄 — `########## <id>. …` 머리 다음부터 다음 머리 앞까지. 시작 검사가 stderr 로 덧붙인
/// 코드서명 `알림:` 줄과 하네스의 `[exit=N]` 줄, 앞뒤 빈 줄은 뺀다.
fn baseline_section(text: &str, id: &str) -> Vec<String> {
    let head = format!("########## {id}. ");
    let starts: Vec<usize> = text
        .lines()
        .enumerate()
        .filter(|(_, l)| l.starts_with(&head))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        starts.len(),
        1,
        "절 {id} 의 머리가 하나여야 한다: {starts:?}"
    );
    let mut body: Vec<String> = text
        .lines()
        .skip(starts[0] + 1)
        .take_while(|l| !l.starts_with("##########"))
        .filter(|l| !l.starts_with("알림: ") && !l.starts_with("[exit="))
        .map(str::to_string)
        .collect();
    while body.first().is_some_and(|l| l.is_empty()) {
        body.remove(0);
    }
    while body.last().is_some_and(|l| l.is_empty()) {
        body.pop();
    }
    body
}

/// 줄마다 같은가 — 다르면 첫 차이의 자리와 두 줄을 보인다.
fn assert_same_lines(what: &str, got: &[String], want: &[String]) {
    if let Some(i) = (0..got.len().max(want.len())).find(|&i| got.get(i) != want.get(i)) {
        panic!(
            "{what}: {}째 줄이 다르다 (지은 줄 {} · 기준선 {})\n  지은 줄: {:?}\n  기준선: {:?}",
            i + 1,
            got.len(),
            want.len(),
            got.get(i),
            want.get(i)
        );
    }
}

/// 한글(음절 · 자모)이 있는가. 장식(`·` · `—`)은 언어가 아니라 영어 화면에도 나오므로 `is_ascii` 로 재지 않는다.
fn has_hangul(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(c,
            '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{A960}'..='\u{A97F}'
            | '\u{AC00}'..='\u{D7A3}' | '\u{D7B0}'..='\u{D7FF}')
    })
}

/// **한국어 `--help-all` 은 한 바이트도 바뀌지 않았다** — 두 OS 한국어 기준선의 A9 절(실제 회차의 화면)과 줄마다
/// 같다. 첫 줄(제품 이름 · 버전)은 버전을 올리면 바뀌므로 꼴만 보고 뺀다. 리눅스 캡처는 UTF-8 이 아닌 로케일이라
/// 내보낼 때 장식을 ASCII 로 접었다 — 두 쪽 모두 같은 접기(`ascii_fold`)를 거친 뒤 견준다. 접기가 가리는 리눅스
/// 갈래의 장식은 접기 전의 두 갈래가 권한 줄 하나만 다르다는 단정으로 Windows 쪽(접지 않고 견준다)에 묶는다.
#[test]
fn help_all_in_korean_is_the_screen_both_baselines_hold() {
    use remedy_core::report::Lang;
    let product_line = |l: &str| {
        l.starts_with(remedy_core::report::brand::product(Lang::Ko)) && l.ends_with(" (remedy)")
    };
    let fold = |l: &str| remedy_sdk::i18n::ascii_fold(l).into_owned();
    for (file, windows) in [("console-win.txt", true), ("console-linux.txt", false)] {
        let mut want = baseline_section(&console_baseline(file), "A9");
        let product = want.remove(0);
        assert!(
            product_line(&product),
            "{file} A9 의 첫 줄이 제품 이름 줄이 아니다: {product}"
        );
        let mut got = usage_all_lines(Lang::Ko, windows);
        let first = got.remove(0);
        assert!(
            product_line(&first),
            "지은 첫 줄이 제품 이름 줄이 아니다: {first}"
        );
        if !windows {
            want = want.iter().map(|l| fold(l)).collect();
            got = got.iter().map(|l| fold(l)).collect();
        }
        assert_same_lines(&format!("{file} A9"), &got, &want);
    }
    let (win, linux) = (
        usage_all_lines(Lang::Ko, true),
        usage_all_lines(Lang::Ko, false),
    );
    let differ: Vec<usize> = (0..win.len().max(linux.len()))
        .filter(|&i| win.get(i) != linux.get(i))
        .collect();
    assert_eq!(win.len(), linux.len(), "두 OS 갈래의 줄 수가 다르다");
    assert_eq!(
        differ.len(),
        1,
        "두 OS 갈래는 권한 줄 하나만 달라야 한다: {differ:?}"
    );
    let i = differ[0];
    assert!(
        win[i].contains("관리자 권한") && linux[i].contains("root 권한"),
        "다른 줄이 권한 줄이 아니다:\n  {}\n  {}",
        win[i],
        linux[i]
    );
}

/// 명령 줄의 첫 낱말과 `--옵션` 의 차례 — 두 언어가 같은 정보를 같은 차례로 담는지 견주는 뼈대.
fn help_all_skeleton(lines: &[String]) -> (Vec<String>, Vec<String>) {
    const COMMANDS: [&str; 14] = [
        "run",
        "restore",
        "scan",
        "apply",
        "verify",
        "resume",
        "support-bundle",
        "collect",
        "evaluate",
        "plan",
        "plugin",
        "revocation",
        "allowlist",
        "selftest",
    ];
    let commands = lines
        .iter()
        .filter_map(|l| l.strip_prefix("  "))
        .filter_map(|l| l.split(' ').next())
        .filter(|w| COMMANDS.contains(w))
        .map(str::to_string)
        .collect();
    let mut options = Vec::new();
    for l in lines {
        let mut rest = l.as_str();
        while let Some(at) = rest.find("--") {
            let tail = &rest[at + 2..];
            let end = tail
                .find(|c: char| !(c.is_ascii_lowercase() || c == '-'))
                .unwrap_or(tail.len());
            options.push(tail[..end].to_string());
            rest = &tail[end..];
        }
    }
    (commands, options)
}

/// **영어 `--help-all` · `selftest` 에 한글이 없다**(L4). 판정이 공허하지 않은지 한국어 쪽에 한글이 있는 것도
/// 함께 보고, 영어가 같은 명령 · 옵션을 같은 차례로 담는지(빼거나 더하지 않았는지) 뼈대를 견준다.
#[test]
fn help_all_and_selftest_in_english_have_no_hangul() {
    use remedy_core::report::Lang;
    for windows in [true, false] {
        let ko = usage_all_lines(Lang::Ko, windows);
        let en = usage_all_lines(Lang::En, windows);
        assert!(
            ko.iter().any(|l| has_hangul(l)),
            "한국어 화면에서 한글을 못 찾았다 — 판정이 공허하다"
        );
        if let Some(l) = en.iter().find(|l| has_hangul(l)) {
            panic!("영어 --help-all(windows={windows})에 한글이 있다: {l}");
        }
        let (ko_cmds, ko_opts) = help_all_skeleton(&ko);
        let (en_cmds, en_opts) = help_all_skeleton(&en);
        assert!(
            ko_cmds.len() >= 14 && ko_opts.len() >= 40,
            "{ko_cmds:?} {ko_opts:?}"
        );
        assert_eq!(en_cmds, ko_cmds, "명령 줄의 차례가 두 언어에서 다르다");
        assert_eq!(en_opts, ko_opts, "옵션의 차례가 두 언어에서 다르다");
        assert_eq!(
            en.last(),
            Some(&format!(
                "  7  {}",
                Code::InternalError.meaning_in(Lang::En)
            ))
        );
    }
    let ko = selftest_lines(
        &["remedy-sdk"],
        true,
        false,
        "x86_64-unknown-linux-gnu",
        Lang::Ko,
    );
    let en = selftest_lines(
        &["remedy-sdk"],
        true,
        false,
        "x86_64-unknown-linux-gnu",
        Lang::En,
    );
    assert!(ko.iter().any(|l| has_hangul(l)), "{ko:?}");
    assert_eq!(en.len(), ko.len(), "{en:?}");
    if let Some(l) = en.iter().find(|l| has_hangul(l)) {
        panic!("영어 selftest 에 한글이 있다: {l}");
    }
}

/// **한국어 `selftest` 의 보고 줄은 기준선 J 절의 꼴 그대로다** — 값(크레이트 · 엔진 결과 · 타깃)은 이 시험이
/// 기준선 회차의 것으로 준다. 끝의 `selftest OK` 는 [`selftest`] 가 따로 낸다.
#[test]
fn selftest_in_korean_is_the_shape_the_baselines_hold() {
    use remedy_core::report::Lang;
    const LINKED: [&str; 12] = [
        "remedy-sdk",
        "remedy-artifacts",
        "remedy-collect",
        "remedy-detect",
        "remedy-plan",
        "remedy-apply",
        "remedy-quarantine",
        "remedy-journal",
        "remedy-platform",
        "remedy-trust",
        "remedy-report",
        "remedy-yara",
    ];
    for (file, target) in [
        ("console-win.txt", "x86_64-pc-windows-msvc"),
        ("console-linux.txt", "x86_64-unknown-linux-gnu"),
    ] {
        let mut want = baseline_section(&console_baseline(file), "J");
        assert_eq!(want.pop().as_deref(), Some("selftest OK"), "{file} J");
        let got = selftest_lines(&LINKED, true, true, target, Lang::Ko);
        assert_same_lines(&format!("{file} J"), &got, &want);
    }
}

// ── `plugin lint` 의 두 언어 (목표 remedy_언어통일_콘솔안내 D6 · L4 · 2026-12-07) ──
//
// 명령이 실제로 내는 화면(경로 줄 · 빈 줄 · 합계 줄 · 읽지 못한 파일까지)은 통합 시험 `tests/plugin_lint_screen.rs`
// 가 실행 파일을 띄워 리눅스 기준선과 견준다. 여기서는 그 틀의 글을 값으로 묶는다.

/// **한국어 `plugin lint` 의 틀은 바탕의 글 그대로다** — 통과 줄 · 문제 줄 · 파일별 집계 · 합계 줄 · 읽지 못한 파일
/// 꼬리 · 형태가 깨진 매니페스트의 유효값 목록을 값으로 견준다. 영어 틀은 같은 줄 수에 한글이 없다.
#[test]
fn plugin_lint_frame_holds_the_korean_text() {
    use remedy_sdk::catalog::{Op, Operator, Subject};
    use remedy_sdk::i18n::{Lang, Text};
    use remedy_sdk::{LintIssue, Severity};
    let issue = |severity| LintIssue {
        severity,
        at: "detect[0]".into(),
        message: Text::new("문구", "message"),
        valid: None,
        doc: None,
    };
    let two = [issue(Severity::Error), issue(Severity::Warning)];
    assert_eq!(
        lint_result_lines(&[], Lang::Ko),
        ["  통과 — 오류 0 · 경고 0"]
    );
    assert_eq!(
        lint_result_lines(&two, Lang::Ko),
        [
            "  오류 detect[0]: 문구",
            "  경고 detect[0]: 문구",
            "  오류 1 · 경고 1"
        ]
    );
    assert_eq!(lint_total_line(1, 2, 0, Lang::Ko), "합계: 오류 1 · 경고 2");
    assert_eq!(
        lint_total_line(1, 2, 3, Lang::Ko),
        "합계: 오류 1 · 경고 2 · 읽지 못한 파일 3"
    );
    let ids = |v: Vec<&str>| v.join(" · ");
    let subjects = ids(Subject::ALL.iter().map(|s| s.id()).collect());
    let ops = ids(Op::ALL.iter().map(|o| o.id()).collect());
    let operators = ids(Operator::ALL.iter().map(|o| o.id()).collect());
    let valid = remedy_sdk::lint::valid_values(Lang::Ko);
    assert_eq!(
        valid.lines().next(),
        Some(format!("subject {}종: {subjects}", Subject::ALL.len()).as_str())
    );
    assert_eq!(
        valid,
        format!(
            "subject {}종: {subjects}\nOp {}종: {ops}\n연산자 {}종: {operators}",
            Subject::ALL.len(),
            Op::ALL.len(),
            Operator::ALL.len()
        )
    );

    let frame = [
        lint_result_lines(&[], Lang::En).concat(),
        lint_result_lines(&two, Lang::En).concat(),
        lint_total_line(1, 2, 3, Lang::En),
        remedy_sdk::lint::valid_values(Lang::En),
    ];
    for l in &frame {
        assert!(!has_hangul(l), "영어 plugin lint 의 틀에 한글이 있다: {l}");
    }
    assert_eq!(lint_result_lines(&two, Lang::En).len(), 3);
    assert_eq!(
        remedy_sdk::lint::valid_values(Lang::En).lines().count(),
        valid.lines().count()
    );
}

/// 손으로 지은 계획 하나 — 무인 승인(`approved` 의 `--yes` 갈래)을 잰다. 대상은 손으로 적은 글일 뿐 열지 않는다.
fn hand_plan(actions: serde_json::Value) -> remedy_sdk::artifact::PlanEnvelope {
    serde_json::from_value(serde_json::json!({
        "schema_version": 1, "kind": "remedy.plan", "run_id": "run-approve",
        "created": "2026-12-14T00:00:00Z",
        "host": { "hostname": "h", "os": "linux", "version": "1", "arch": "amd64" },
        "core": { "version": "0", "build": "d" }, "plugins": [],
        "actions": actions, "verdicts": ["g0"]
    }))
    .expect("손 계획")
}

/// **결과 파일을 다 쓰지 못하면 남기지 않는다** — 만든 뒤 본문 쓰기가 실패한 파일(디스크 가득)이 남으면 읽는 쪽이
/// '없음' 대신 깨진 JSON 을 받는다(연동 계약 §3 읽는 규칙 — *1 · 3 이어도 없을 수 있다*). 리눅스의 `/dev/full` 은 쓰기마다 ENOSPC 를 내므로
/// 그 자리를 가리키는 링크로 '만들기는 되고 쓰기는 실패' 를 만든다.
#[cfg(target_os = "linux")]
#[test]
fn result_file_that_could_not_be_written_is_not_left_behind() {
    let d = std::env::temp_dir().join(format!(
        "remedy-cli-unit-result-full-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("폴더");
    let path = d.join(RESULT_FILE);
    std::os::unix::fs::symlink("/dev/full", &path).expect("링크");
    let body = remedy_sdk::artifact::ResultBody {
        results: Vec::new(),
        quarantine: None,
        reboot_required: false,
        exit_code: remedy_sdk::artifact::ExitCode::Remediated,
    };
    write_result_file(
        &d.to_string_lossy(),
        &hand_plan(serde_json::json!([])),
        body,
    );
    let left = std::fs::symlink_metadata(&path).is_ok();
    let _ = std::fs::remove_dir_all(&d);
    assert!(!left, "쓰지 못한 결과 파일이 남았다");
}

/// 무인 승인이 거절한 까닭 — 승인되면 실패다. 시험은 화면 언어를 정하지 않아 영어로 돈다(`ui` 의 기본값).
fn refused_unattended(plan: &remedy_sdk::artifact::PlanEnvelope) -> Failure {
    let yes = parse_args(&args(&["--yes"])).expect("--yes");
    match approved(&yes, plan) {
        Ok(go) => panic!("무인 승인이 거절하지 않았다(승인 {go:?})"),
        Err(f) => f,
    }
}

/// 신뢰 루트 인증서 제거(`cert_store.remove`)가 든 계획은 `--yes` 로 승인되지 않는다 — 5. 기준은 Op 이라 사람이 볼
/// 메모(`user_impact`)가 없는 고친 계획도 걸린다. 그 동작이 없는 계획은 무인 승인을 그대로 지난다.
#[test]
fn unattended_approved_refuses_a_certificate_removal_by_op() {
    let cert = hand_plan(serde_json::json!([
        { "seq": 1, "op": "file.quarantine_only", "target": "/opt/x/evil",
          "because": ["junk#0"], "reversible": true, "risk": "low" },
        { "seq": 2, "op": "cert_store.remove", "target": "/usr/local/share/ca-certificates/lab-ca.crt",
          "because": ["cert#0"], "reversible": true, "risk": "high" }
    ]));
    let f = refused_unattended(&cert);
    assert_eq!(f.code(), Code::GuardStop);
    assert_eq!(
        f.message,
        "Removing a trusted root certificate cannot be approved in unattended mode"
    );
    assert_eq!(
        needs_a_human_in(&cert),
        ["seq 2 cert_store.remove /usr/local/share/ca-certificates/lab-ca.crt"]
    );

    let plain = hand_plan(serde_json::json!([
        { "seq": 1, "op": "file.quarantine_only", "target": "/opt/x/evil",
          "because": ["junk#0"], "reversible": true, "risk": "low" }
    ]));
    let yes = parse_args(&args(&["--yes"])).expect("--yes");
    assert!(
        matches!(approved(&yes, &plain), Ok(Approval::Given)),
        "인증서 · 이동식 매체가 없는 계획을 무인 승인이 막았다"
    );
}

/// 이동식 매체 대상과 인증서 제거가 **함께** 있으면 한 번에 둘 다 말한다 — 하나만 말하면 무인 운영자가 하나를 고친 뒤
/// 다른 하나에 또 멈춘다. 이동식 매체만 있으면 거절 글은 전과 같다(`tests/apply.rs` 가 그 글을 본다).
#[test]
fn unattended_approved_names_removable_media_and_certificates_together() {
    let usb = serde_json::json!({
        "seq": 1, "op": "file.quarantine_only", "target": "E:\\on-usb.exe",
        "because": ["payload#0"], "reversible": true, "risk": "low",
        "user_impact": { "kind": "removable_media" }
    });
    let cert = serde_json::json!({
        "seq": 2, "op": "cert_store.remove", "target": "/usr/local/share/ca-certificates/lab-ca.crt",
        "because": ["cert#0"], "reversible": true, "risk": "high"
    });
    let both = refused_unattended(&hand_plan(serde_json::json!([usb.clone(), cert])));
    assert_eq!(both.code(), Code::GuardStop);
    assert_eq!(
        both.message,
        "Targets on removable media and removing a trusted root certificate cannot be approved in \
         unattended mode"
    );
    assert!(!has_hangul(&both.message), "{}", both.message);

    let only_usb = refused_unattended(&hand_plan(serde_json::json!([usb])));
    assert_eq!(only_usb.code(), Code::GuardStop);
    assert_eq!(
        only_usb.message,
        "Targets on removable media cannot be approved in unattended mode"
    );
}

/// **권한을 재지 못한 멈춤 글도 화면 언어다**(목표 remedy_언어통일_콘솔안내 L4 · 2026-12-09) — 한국어는 바뀌기 전 글
/// 그대로(두 줄 · 둘째 줄 들여쓰기 두 칸)이고 영어에는 한글이 없으며 같은 꼴(두 줄 · 들여쓰기)이다.
#[test]
fn the_privilege_check_failure_speaks_the_screen_language() {
    use remedy_sdk::i18n::Lang;
    let ko = privilege_unknown(Lang::Ko);
    let en = privilege_unknown(Lang::En);
    assert_eq!(
        ko,
        "권한을 확인하지 못했습니다 — 모르는 것을 '괜찮다' 로 접지 않습니다.\n  이 기계에서 무엇이 막고 있는지 \
         확인하십시오."
    );
    assert!(!has_hangul(en), "영어 화면에 한글이 있다: {en}");
    assert_eq!(en.lines().count(), ko.lines().count(), "{en}");
    assert!(
        en.lines()
            .nth(1)
            .is_some_and(|l| l.starts_with("  ") && !l.starts_with("   ")),
        "{en}"
    );
}

/// **`evaluate` 는 결과 머리의 룰 신원을 연 룰로 갈아 끼운다** — 스냅샷이 단 신원(다른 룰로 모은 것일 수 있다)을
/// 옮기면 빈 값이 틀린 값이 된다. `collect` 는 신원을 싣지 않는다(평가하지 않은 스냅샷 — 빈 배열). 개발 빌드의
/// digest 는 읽은 룰 파일의 **부른 이름**(기본 `plugin.yaml` 이 아닌 이름도 그대로)으로 지은 목록의 해시다 — 기대 글은 여기서 직접 짓는다.
#[test]
fn evaluate_names_the_rule_it_opened_and_collect_names_none() {
    let d = std::env::temp_dir()
        .join("remedy-cli-unit")
        .join("evaluate-identity");
    let _ = std::fs::remove_dir_all(&d);
    let tree = d.join("tree");
    std::fs::create_dir_all(&tree).expect("트리");
    std::fs::write(tree.join("readme.txt"), b"nothing to see\n").expect("파일");
    let yaml = format!(
        "schema_version: 1\nid: other-rule\nversion: 2.0.0\nmin_core: '1.0.0'\nplatforms: [windows, linux]\n\
         name: {{ ko: 'x', en: 'x' }}\nscan_roots: ['{}']\nsubjects: [file]\ndetect:\n  - id: j\n    subject: file\n    \
         where:\n      - {{ field: path, op: ends_with, value: '.evil' }}\nverdict:\n  require: 'j'\n",
        tree.to_string_lossy().replace('\'', "''")
    );
    let rule = d.join("other.yaml");
    std::fs::write(&rule, &yaml).expect("룰");
    let s = |p: &std::path::Path| p.to_string_lossy().to_string();
    let (rule, snap, out) = (s(&rule), s(&d.join("snap.json")), s(&d.join("scan.json")));
    let read = |p: &str| -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(p).expect("읽기")).expect("JSON")
    };

    let done = |what: &str, r: Result<End, Failure>| {
        if let Err(f) = r {
            panic!("{what}: {}", f.message);
        }
    };
    done(
        "collect",
        cmd_collect(&args(&["--plugin", &rule, "--out", &snap])),
    );
    let mut snapshot = read(&snap);
    assert_eq!(
        snapshot["plugins"],
        serde_json::json!([]),
        "collect 가 룰 신원을 실었다"
    );
    snapshot["plugins"] = serde_json::json!([
        { "id": "collected-by", "version": "9.9.9", "digest": "sha256:00", "signer": "0123456789ABCDEF" }
    ]);
    std::fs::write(&snap, serde_json::to_string(&snapshot).expect("직렬화")).expect("쓰기");

    done(
        "evaluate",
        cmd_evaluate(&args(&[
            "--artifacts",
            &snap,
            "--plugin",
            &rule,
            "--out",
            &out,
        ])),
    );
    let list = format!(
        "# remedy plugin manifest v1\n{}  other.yaml\n",
        remedy_trust::sha256_hex(yaml.as_bytes())
    );
    assert_eq!(
        read(&out)["plugins"],
        serde_json::json!([{
            "id": "other-rule",
            "version": "2.0.0",
            "digest": format!("sha256:{}", remedy_trust::sha256_hex(list.as_bytes())),
        }])
    );
    let _ = std::fs::remove_dir_all(&d);
}

// ───────────────────────────────────────────── 상태 파일(`--status-file`)

/// 실행 파일 이름을 앞에 둔 명령줄 — `status::take` 는 `args_os` 를 그대로 받는다.
fn os_words(v: &[&str]) -> Vec<std::ffi::OsString> {
    std::iter::once("remedy")
        .chain(v.iter().copied())
        .map(std::ffi::OsString::from)
        .collect()
}

fn taken(v: &[&str]) -> Result<(Vec<String>, Option<String>), status::Refusal> {
    status::take(os_words(v)).map(|(rest, path)| {
        (
            rest.into_iter()
                .map(|w| w.into_string().expect("UTF-8"))
                .collect(),
            path.map(|p| p.into_string().expect("UTF-8")),
        )
    })
}

/// **떼면 나머지는 그대로다** — 옵션은 명령줄 어디에 와도 되고(전역), 떼고 남은 낱말의 차례는 바뀌지 않는다. 옵션이
/// 없으면 받은 그대로다(`--status-file` 없는 호출은 바뀌지 않는다).
#[test]
fn the_status_file_option_is_taken_out_and_the_rest_is_kept() {
    let want = |path: &str| {
        Ok((
            args(&["scan", "--plugin", "p/plugin.yaml", "--out-dir", "out"]),
            Some(path.to_string()),
        ))
    };
    assert_eq!(
        taken(&[
            "--status-file",
            "st.json",
            "scan",
            "--plugin",
            "p/plugin.yaml",
            "--out-dir",
            "out"
        ]),
        want("st.json")
    );
    assert_eq!(
        taken(&[
            "scan",
            "--plugin",
            "p/plugin.yaml",
            "--status-file",
            "st.json",
            "--out-dir",
            "out"
        ]),
        want("st.json")
    );
    assert_eq!(
        taken(&[
            "scan",
            "--plugin",
            "p/plugin.yaml",
            "--out-dir",
            "out",
            "--status-file",
            "st.json"
        ]),
        want("st.json")
    );
    // 옵션이 없으면 받은 그대로다.
    let plain = ["run", "--plugin", "p/plugin.yaml", "--yes", "--lang", "en"];
    assert_eq!(taken(&plain), Ok((args(&plain), None)));
    assert_eq!(taken(&[]), Ok((Vec::new(), None)));
}

/// 값이 없거나 · 옵션처럼 보이거나 · 비었거나 · `-` 거나 · 두 번이면 받지 않는다(4 · 아무 파일도 건드리지 않는다).
#[test]
fn a_status_file_option_without_a_usable_path_is_refused() {
    use status::Refusal;
    assert_eq!(taken(&["run", "--status-file"]), Err(Refusal::NoValue));
    assert_eq!(
        taken(&["run", "--status-file", "--yes"]),
        Err(Refusal::LooksLikeOption("--yes".into()))
    );
    assert_eq!(taken(&["--status-file", "", "run"]), Err(Refusal::Empty));
    assert_eq!(taken(&["--status-file", "-", "run"]), Err(Refusal::Stdout));
    assert_eq!(
        taken(&["--status-file", "a.json", "run", "--status-file", "b.json"]),
        Err(Refusal::Twice)
    );
    assert_eq!(
        taken(&["--status-file", "a.json", "run", "--status-file", "a.json"]),
        Err(Refusal::Twice)
    );
    assert_eq!(
        taken(&["run", "--status-file", "--status-file", "a.json"]),
        Err(Refusal::Twice)
    );
    // 거절 줄은 언어를 정하기 전이라 두 말이다.
    for r in [
        Refusal::NoValue,
        Refusal::LooksLikeOption("--yes".into()),
        Refusal::Empty,
        Refusal::Stdout,
        Refusal::Twice,
        Refusal::SameAs("ev.ndjson".into()),
    ] {
        let line = r.line();
        assert!(line.contains(" / "), "{line}");
        assert!(has_hangul(&line), "{line}");
        assert!(line.contains("--status-file"), "{line}");
    }
}

/// **명령줄의 다른 낱말과 같은 파일이면 받지 않는다** — 시작에 지우고 끝에 덮어쓰므로 `--plan` 을 지우거나 `--events`
/// 를 덮어쓴다. 글이 달라도(`./` · 대소문자(Windows)) 같은 파일이면 같다. 실행 파일 자신도 같다.
#[test]
fn a_status_file_that_is_another_word_on_the_command_line_is_refused() {
    use status::Refusal;
    assert_eq!(
        taken(&["run", "--events", "ev.ndjson", "--status-file", "ev.ndjson"]),
        Err(Refusal::SameAs("ev.ndjson".into()))
    );
    assert_eq!(
        taken(&[
            "--status-file",
            "./plan.json",
            "apply",
            "--plan",
            "plan.json"
        ]),
        Err(Refusal::SameAs("plan.json".into()))
    );
    #[cfg(windows)]
    assert_eq!(
        taken(&[
            "--status-file",
            "OUT\\PLAN.JSON",
            "apply",
            "--plan",
            "out/plan.json"
        ]),
        Err(Refusal::SameAs("out/plan.json".into()))
    );
    let exe = std::env::current_exe().expect("시험 실행 파일");
    assert!(matches!(
        status::take(vec![
            "remedy".into(),
            "--status-file".into(),
            exe.clone().into_os_string(),
            "run".into(),
        ]),
        Err(Refusal::SameAs(_))
    ));
    // 다른 파일이면 받는다 — 같은 폴더여도.
    assert_eq!(
        taken(&[
            "run",
            "--events",
            "out/ev.ndjson",
            "--status-file",
            "out/st.json"
        ]),
        Ok((
            args(&["run", "--events", "out/ev.ndjson"]),
            Some("out/st.json".into())
        ))
    );
}

/// `--out-dir` 폴더 바로 안의 상태 파일은 받지 않는다(4 · 아무 파일도 건드리지 않는다) — 그 폴더에 결과 파일을 쓰므로
/// 끝의 이름 바꾸기가 `result.json` 을 덮는다. 아직 없는 결과 폴더도 같다. 하위 폴더 · 다른 폴더는 받는다.
#[test]
fn a_status_file_inside_the_out_dir_is_refused() {
    use status::Refusal;
    let run = |status: &str| taken(&["run", "--out-dir", "out", "--status-file", status]);
    assert_eq!(run("out/result.json"), Err(Refusal::InOutDir("out".into())));
    assert_eq!(run("./out/st.json"), Err(Refusal::InOutDir("out".into())));
    assert_eq!(
        taken(&[
            "--status-file",
            "out/./st.json",
            "scan",
            "--out-dir",
            "out/"
        ]),
        Err(Refusal::InOutDir("out/".into()))
    );
    #[cfg(windows)]
    assert_eq!(run("OUT\\ST.JSON"), Err(Refusal::InOutDir("out".into())));
    // 하위 폴더 · 다른 폴더 · `--out-dir` 이 없는 호출은 받는다.
    for ok in ["out/sub/st.json", "st.json", "other/st.json"] {
        assert_eq!(
            run(ok),
            Ok((args(&["run", "--out-dir", "out"]), Some(ok.to_string()))),
            "{ok}"
        );
    }
    assert_eq!(
        taken(&[
            "run",
            "--events",
            "e.ndjson",
            "--status-file",
            "out/st.json"
        ]),
        Ok((
            args(&["run", "--events", "e.ndjson"]),
            Some("out/st.json".into())
        ))
    );
}

/// UTF-8 이 아닌 경로도 상태 파일로 받는다 — 떼기는 UTF-8 로 읽기 전이다.
#[test]
fn a_status_file_path_need_not_be_utf8() {
    #[cfg(windows)]
    let odd: std::ffi::OsString = {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(&[0x73, 0xD800, 0x2E, 0x6A])
    };
    #[cfg(unix)]
    let odd: std::ffi::OsString = {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(vec![b's', 0xff, b'.', b'j'])
    };
    let (rest, path) = status::take(vec![
        "remedy".into(),
        "--status-file".into(),
        odd.clone(),
        "scan".into(),
    ])
    .expect("받는다");
    assert_eq!(rest, vec![std::ffi::OsString::from("scan")]);
    assert_eq!(path, Some(odd));
}

fn status_lab(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("remedy-cli-status").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("시험 폴더");
    d
}

fn names_in(d: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d)
        .expect("폴더")
        .map(|e| e.expect("항목").file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// **시작에 지난 상태 파일을 지우고, 같은 폴더에 쓸 수 있는지 본다** — 남은 지난 파일을 이번 끝으로 읽지 않게. 확인에
/// 쓴 임시 파일은 남기지 않는다. 쓸 수 없는 자리(없는 폴더 · 폴더인 경로)는 실패이고 아무것도 만들지 않는다.
#[test]
fn starting_removes_the_old_status_file_and_checks_the_folder() {
    let d = status_lab("begin");
    let st = d.join("st.json");
    std::fs::write(&st, b"{\"code\":0}").expect("지난 파일");
    status::prepare(&st).expect("시작");
    assert!(!st.exists(), "지난 상태 파일이 남았다");
    assert!(
        names_in(&d).is_empty(),
        "확인 파일이 남았다: {:?}",
        names_in(&d)
    );
    // 없으면 괜찮다.
    status::prepare(&st).expect("없는 지난 파일");

    let missing = d.join("no-such-folder").join("st.json");
    assert!(status::prepare(&missing).is_err(), "없는 폴더를 받았다");
    assert!(!d.join("no-such-folder").exists(), "폴더를 만들었다");

    let folder = d.join("a-folder");
    std::fs::create_dir(&folder).expect("폴더");
    assert!(status::prepare(&folder).is_err(), "폴더인 경로를 받았다");
    assert!(folder.is_dir(), "폴더를 지웠다");
    let _ = std::fs::remove_dir_all(&d);
}

/// **보통 파일의 자리가 아니면 아무것도 지우지 않고 받지 않는다** — 링크 · 장치 · 소켓 같은 것을 시작에 지우고 끝에 보통
/// 파일로 바꿔 놓으면 안 된다(root 로 부른 리눅스의 `/dev/null`). 파일 이름으로 끝나지 않는 경로(구분자 · `.` · `..`)도
/// 받지 않는다 — 리눅스에서는 끝의 이름 바꾸기가 늘 실패한다.
#[test]
fn starting_refuses_a_place_that_is_not_a_plain_file() {
    let d = status_lab("not-plain");
    let target = d.join("target.txt");
    std::fs::write(&target, b"keep").expect("링크가 가리킬 파일");

    // 파일 이름으로 끝나지 않는 경로 — 경로 해석이 끝의 구분자 · `.` 을 지워 다른 자리를 보게 된다.
    let st = d.join("st.json").display().to_string();
    let sub = d.join("sub").display().to_string();
    for odd in [format!("{st}/"), format!("{st}/."), format!("{sub}/..")] {
        assert!(
            status::prepare(std::path::Path::new(&odd)).is_err(),
            "파일 이름으로 끝나지 않는 경로를 받았다: {odd}"
        );
    }
    assert_eq!(names_in(&d), ["target.txt"], "무언가를 만들었다");

    #[cfg(unix)]
    {
        let link = d.join("link.json");
        std::os::unix::fs::symlink(&target, &link).expect("링크");
        assert!(status::prepare(&link).is_err(), "링크를 받았다");
        assert!(
            std::fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink()),
            "링크를 지웠다"
        );
        let sock = d.join("sock.json");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).expect("소켓 파일");
        assert!(status::prepare(&sock).is_err(), "소켓 파일을 받았다");
        assert!(
            std::fs::symlink_metadata(&sock).is_ok(),
            "소켓 파일을 지웠다"
        );
    }
    #[cfg(windows)]
    {
        // 파일 링크는 개발자 모드나 관리자에서만 만들 수 있다 — 못 만들면 이 갈래는 건너뛴다.
        let link = d.join("link.json");
        if std::os::windows::fs::symlink_file(&target, &link).is_ok() {
            assert!(status::prepare(&link).is_err(), "링크를 받았다");
            assert!(
                std::fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink()),
                "링크를 지웠다"
            );
        }
    }
    assert_eq!(
        std::fs::read(&target).ok().as_deref(),
        Some(&b"keep"[..]),
        "링크가 가리킨 파일이 바뀌었다"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// **끝은 한 줄 JSON 을 이름 바꾸기로 쓴다** — 지난 파일을 덮어쓰고, 임시 파일을 남기지 않는다. 폴더가 없으면 실패하고
/// 아무것도 만들지 않는다.
#[test]
fn the_status_file_is_written_whole_with_no_temp_left() {
    let d = status_lab("write");
    let st = d.join("st.json");
    std::fs::write(&st, b"old").expect("지난 파일");
    let s =
        remedy_sdk::artifact::StatusFile::new(Reason::RunLocked, Some("busy"), Some("run-1-a-b"));
    status::write_to(&st, &s).expect("쓰기");
    assert_eq!(
        std::fs::read_to_string(&st).expect("읽기"),
        "{\"code\":5,\"name\":\"guard_stop\",\"reason\":\"run_locked\",\"detail\":\"busy\",\"run_id\":\"run-1-a-b\"}\n"
    );
    assert_eq!(names_in(&d), ["st.json"]);
    let gone = d.join("no-such-folder").join("st.json");
    assert!(status::write_to(&gone, &s).is_err());
    assert!(!d.join("no-such-folder").exists());
    let _ = std::fs::remove_dir_all(&d);
}

// ───────────────────────────────────────────── 원인(`reason` · `detail`)

/// **글만 든 실패는 원인을 달아야 `Failure` 가 된다**(`Because`) — 번호는 원인에서 오고 글은 그대로다.
#[test]
fn a_plain_message_failure_gets_its_reason_attached() {
    let r: Result<(), String> = Err("out: denied".into());
    let f = r
        .because(Reason::OutputUnwritable, "out_dir")
        .expect_err("실패");
    assert_eq!(
        (f.reason, f.detail, f.message.as_str(), f.code()),
        (
            Reason::OutputUnwritable,
            Some("out_dir"),
            "out: denied",
            Code::UsageError
        )
    );
    assert_eq!(f.to_string(), "out: denied");
}

/// 명령줄 해석의 거절은 모두 `bad_arguments` 이고 갈래가 그 까닭이다 — 받는 쪽은 명령줄을 고친다.
#[test]
fn argument_refusals_are_bad_arguments_with_their_detail() {
    for (words, detail) in [
        (&["bare"][..], "not_option"),
        (&["--dryrun"][..], "unknown_option"),
        (&["--out"][..], "no_value"),
        (&["--lang", "--yes"][..], "no_value"),
        (&["--out", "a", "--out", "b"][..], "option_twice"),
        (&["--plugin", "a", "--plugin", "b"][..], "plugin_twice"),
    ] {
        let Err(f) = parse_args(&args(words)) else {
            panic!("해석이 받았다: {words:?}");
        };
        assert_eq!(
            (f.reason, f.detail),
            (Reason::BadArguments, Some(detail)),
            "{words:?}: {f}"
        );
    }
    let none = parse_args(&args(&["--yes"])).expect("스위치");
    assert_eq!(
        none.need("out").expect_err("없다").detail,
        Some("missing_option")
    );
    assert_eq!(
        none.need("yes").expect_err("값이 없다").detail,
        Some("no_value")
    );
    let odd = parse_args(&args(&["--run", "../x"])).expect("해석");
    let f = run_shape(&odd).expect_err("꼴 밖의 --run");
    assert_eq!(
        (f.reason, f.detail),
        (Reason::BadArguments, Some("run_id_shape"))
    );
    // `--plugin` 둘은 갈림길(scan · run)과 권한 문 앞(verify · resume · apply)도 같은 원인이다.
    let twice = discover::plugin_once(&args(&["--plugin", "a", "--plugin", "b"])).expect_err("둘");
    assert_eq!(
        (twice.reason, twice.detail),
        (Reason::BadArguments, Some("plugin_twice"))
    );
}

fn review_note() -> remedy_sdk::artifact::UnconfirmedNote {
    remedy_sdk::artifact::UnconfirmedNote {
        why: [("ko".to_string(), "룰의 사유".to_string())].into(),
        groups: vec!["g0".into()],
        rules: vec!["r".into()],
    }
}

/// **검사 · 확인의 끝** — 찾았으면 `found`, 다 봤고 없으면 `done`, 다 보지 못했으면 6 이고 갈래는 다 보지 못한 **첫** 까닭의
/// 칸 이름이다(사유 줄의 차례). 그 까닭이 룰이 선언한 확인 필요뿐이면 `needs_review` 다. 종류의 면제(점검 룰의 '선언한
/// 자리 전부 없음')는 번호와 같게 따른다.
#[test]
fn the_end_of_a_scan_names_the_first_field_not_seen() {
    let check = Some(PluginKind::Check);
    let found = vec!["g0".to_string()];
    let clean = Observation::default();
    assert_eq!(
        outcome_end(&found, &clean, None),
        End::new(Reason::Found, None)
    );
    assert_eq!(outcome_end(&[], &clean, None), End::new(Reason::Done, None));

    let one = |obs: Observation, want: &'static str| {
        let end = outcome_end(&[], &obs, None);
        assert_eq!(end, End::new(Reason::NotAllSeen, Some(want)));
        assert_eq!(end.code(), Code::IncompleteObservation);
        assert!(remedy_sdk::artifact::is_detail_word(want), "{want}");
    };
    one(
        Observation {
            truncated: true,
            ..Default::default()
        },
        "truncated",
    );
    one(
        Observation {
            unreadable_records: vec!["/var/lib/rpm".into()],
            ..Default::default()
        },
        "unreadable_records",
    );
    one(
        Observation {
            denied_dirs: 1,
            ..Default::default()
        },
        "denied_dirs",
    );
    one(
        Observation {
            uncollected_subjects: vec![remedy_sdk::catalog::Subject::File],
            ..Default::default()
        },
        "uncollected_subjects",
    );
    let gone = Observation {
        declared_roots: 1,
        missing_roots: vec!["/opt/none-0".into()],
        ..Default::default()
    };
    one(gone.clone(), "missing_roots");
    one(
        Observation {
            unreadable_roots: vec!["\\\\host\\share".into()],
            ..Default::default()
        },
        "unreadable_roots",
    );
    one(
        Observation {
            unseen_accounts: vec![r"D:\homes\u65".into()],
            ..Default::default()
        },
        "unseen_accounts",
    );
    one(
        Observation {
            unevaluated_rules: vec!["rules/a.yar:r".into()],
            ..Default::default()
        },
        "unevaluated_rules",
    );
    one(
        Observation {
            unreadable_versions: vec!["8.2.29-1ubuntu1".into()],
            ..Default::default()
        },
        "unreadable_versions",
    );
    // 차례 — 잘림이 거부보다 앞이다(사유 줄과 같다).
    let both = Observation {
        truncated: true,
        denied_dirs: 3,
        ..Default::default()
    };
    assert_eq!(outcome_end(&[], &both, None).detail, Some("truncated"));
    // 점검 룰은 선언한 자리 전부 없음을 세지 않는다 — 해당 없음(0)이다. 다른 까닭과 섞여 6 이어도 갈래는 번호를 낸
    // 그 까닭이다(치료 룰은 선언한 자리 전부 없음이 앞이다).
    assert_eq!(outcome_end(&[], &gone, check), End::new(Reason::Done, None));
    let gone_unread = Observation {
        unevaluated_rules: vec!["rules/a.yar:r".into()],
        ..gone.clone()
    };
    assert_eq!(
        outcome_end(&[], &gone_unread, check),
        End::new(Reason::NotAllSeen, Some("unevaluated_rules"))
    );
    assert_eq!(
        outcome_end(&[], &gone_unread, None).detail,
        Some("missing_roots")
    );

    // 룰이 선언한 확인 필요뿐이면 사람이 본다 — 다른 까닭이 섞이면 다 보지 못한 것이다.
    let review = Observation {
        unconfirmed: vec![review_note()],
        ..Default::default()
    };
    assert_eq!(
        outcome_end(&[], &review, check),
        End::new(Reason::NeedsReview, Some("unconfirmed"))
    );
    let mixed = Observation {
        unevaluated_rules: vec!["rules/a.yar:r".into()],
        unconfirmed: vec![review_note()],
        ..Default::default()
    };
    assert_eq!(
        outcome_end(&[], &mixed, check),
        End::new(Reason::NotAllSeen, Some("unevaluated_rules"))
    );
}

/// **바꿀 것이 없는 계획의 2 는 그 까닭을 단다** — 점검 룰(`check`) · 무인 실행에서 모두 미뤄짐(`deferred`) · 그 밖
/// (`nothing_to_change`). 판정이 없으면 검사의 끝과 같다.
#[test]
fn a_plan_with_nothing_to_do_says_why() {
    let found = hand_plan(serde_json::json!([]));
    assert_eq!(
        nothing_to_do(&found, Some(PluginKind::Check)),
        End::new(Reason::Found, Some("check"))
    );
    assert_eq!(
        nothing_to_do(&found, None),
        End::new(Reason::Found, Some("nothing_to_change"))
    );
    let mut deferred = found.clone();
    deferred.body.deferred.push(
        serde_json::from_value(serde_json::json!({
            "at": "remediate[0]", "op": "file.quarantine_only", "arrives_in": "x", "reason": "unattended"
        }))
        .expect("미룬 항목"),
    );
    assert_eq!(
        nothing_to_do(&deferred, None),
        End::new(Reason::Found, Some("deferred"))
    );
    let mut clean = found;
    clean.body.verdicts.clear();
    assert_eq!(nothing_to_do(&clean, None), End::new(Reason::Done, None));
}

/// **수행을 마친 끝** — 번호는 실행기의 것(1 · 3)이고 갈래는 다시 시작해야 끝나는가가 먼저, 그다음 결과 파일을 쓰지
/// 못했는가다.
#[test]
fn a_finished_treatment_names_restart_then_an_unwritten_result() {
    assert_eq!(
        treated(Code::Remediated, false, true),
        End::new(Reason::Treated, None)
    );
    assert_eq!(
        treated(Code::Remediated, true, false),
        End::new(Reason::Treated, Some("reboot_required"))
    );
    assert_eq!(
        treated(Code::Remediated, false, false),
        End::new(Reason::Treated, Some("result_file_unwritten"))
    );
    assert_eq!(
        treated(Code::PartialFailure, false, true),
        End::new(Reason::Partial, None)
    );
    assert_eq!(
        treated(Code::PartialFailure, false, true).code(),
        Code::PartialFailure
    );
}

/// **E4** — 실행기의 진행을 늘 감싸(`Watch`), `backed_up` · `resumed` 를 본 뒤의 상태 폴더 실패는
/// `treatment_interrupted`(바꿨을 수 있다), 그 앞은 `state_dir_error` 다. 이벤트는 그대로 넘기고, `--events` 가 없어도
/// 감싼다. 백업 뒤 저널이 실패해야 닿는 원인이라 개발 빌드를 띄워 잴 수 없다 — 이 시험이 계약 시험을 갈음한다.
#[test]
fn a_state_failure_after_backup_is_an_interrupted_treatment() {
    use remedy_core::apply::{ApplyError, Event, Progress};
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Count(AtomicUsize);
    impl Progress for Count {
        fn emit(&self, _: &Event<'_>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let journal = || ApplyError::Journal(std::io::Error::other("disk"));
    let seen = Count(AtomicUsize::new(0));
    let w = Watch::new(Some(&seen));
    w.emit(&Event::Started {
        run_id: "r",
        actions: 1,
    });
    assert!(!w.changed(), "시작만으로 바꿨다고 읽었다");
    assert_eq!(
        apply_failure(&journal(), w.changed()).reason,
        Reason::StateDirError
    );
    w.emit(&Event::BackedUp {
        entries: 1,
        container: None,
    });
    assert!(w.changed(), "백업 뒤를 보지 못했다");
    let f = apply_failure(&journal(), w.changed());
    assert_eq!(
        (f.reason, f.detail, f.code()),
        (
            Reason::TreatmentInterrupted,
            Some("journal_write"),
            Code::UsageError
        )
    );
    assert_eq!(seen.0.load(Ordering::SeqCst), 2, "이벤트를 넘기지 않았다");

    let bare = Watch::new(None);
    bare.emit(&Event::Resumed {
        already: 1,
        remaining: 1,
        redo_backup: true,
    });
    assert!(bare.changed(), "이어받기를 보지 못했다");
    // 막은 것(5)은 진행과 상관없다.
    assert_eq!(
        apply_failure(&ApplyError::AlreadyApplied("r".into()), true).reason,
        Reason::AlreadyApplied
    );
}

/// **신뢰할 수 없는 실행 파일은 `binary_untrusted`(5)다** — 개발 빌드는 서명이 없어 늘 지나므로(`Unsigned` → 전부) 실행
/// 파일 끝에서 잴 수 없다. 이 시험이 계약 시험을 갈음한다.
#[test]
fn an_untrusted_binary_stops_with_its_own_reason() {
    use remedy_core::integrity::SelfIntegrity;
    let f = integrity_gate(&SelfIntegrity::Untrusted { subject: None })
        .expect_err("신뢰할 수 없는 서명이 지나갔다");
    assert_eq!(
        (f.reason, f.detail, f.code()),
        (Reason::BinaryUntrusted, None, Code::GuardStop)
    );
    assert!(integrity_gate(&SelfIntegrity::Unsigned).is_ok());
}

/// 무인 승인의 거절과 대화형 승인을 받지 못한 까닭 — `unattended_refused` 의 갈래는 앞에 적은 것(이동식 매체)이다.
#[test]
fn unattended_refusals_name_what_needs_a_person() {
    let usb = serde_json::json!({
        "seq": 1, "op": "file.quarantine_only", "target": "E:\\on-usb.exe",
        "because": ["payload#0"], "reversible": true, "risk": "low",
        "user_impact": { "kind": "removable_media" }
    });
    let cert = serde_json::json!({
        "seq": 2, "op": "cert_store.remove", "target": "/usr/local/share/ca-certificates/lab-ca.crt",
        "because": ["cert#0"], "reversible": true, "risk": "high"
    });
    for (plan, detail) in [
        (serde_json::json!([usb.clone()]), "removable_media"),
        (serde_json::json!([cert.clone()]), "root_certificate"),
        (serde_json::json!([usb, cert]), "removable_media"),
    ] {
        let f = refused_unattended(&hand_plan(plan));
        assert_eq!(
            (f.reason, f.detail),
            (Reason::UnattendedRefused, Some(detail))
        );
    }
}

/// `restore` 의 `--events` 가 되돌릴 **폴더 항목 안**이면 받지 않는다(2026-12-15) — 폴더를 되돌리면 그 안을 쓰므로, 그
/// 자리의 이벤트 파일은 되돌린 파일과 부딪힌다. 폴더 항목의 격리물은 계약 시험에서 짓기 어려워 여기서 계획을 직접 세운다.
/// 폴더 밖 · 파일 항목 안 같은 자리는 받는다.
#[test]
fn restore_events_inside_a_folder_being_restored_is_refused() {
    use remedy_core::restore::{Item, Plan};
    let root = std::env::temp_dir().join("remedy-cli-events-in-restored-folder");
    let folder = root.join("folder");
    std::fs::create_dir_all(&folder).unwrap();
    let item = |kind, dest: &std::path::Path| Item {
        id: "e0".into(),
        kind,
        dest: dest.to_string_lossy().to_string(),
        size: 0,
        sha256: String::new(),
        report: Default::default(),
        blocked: None,
        restart_first: false,
        by_link: false,
    };
    let plan_of = |i: Item| Plan {
        run_id: "r".into(),
        plugin_id: String::new(),
        threat: None,
        items: vec![i],
        extract_to: None,
        space: vec![],
    };
    let a = parse_args(&args(&["--run", "r"])).unwrap();
    let state = root.join("state");
    let container = state.join("quarantine").join("r.rq");
    let inside = folder.join("ev.ndjson");
    let beside = root.join("ev.ndjson");
    let refused = |spec: &std::path::Path, p: &Plan| {
        restore_cmd::events_place_refused(&spec.to_string_lossy(), &container, &state, p, &[], &a)
            .err()
            .map(|f| f.detail)
    };
    let dir_plan = plan_of(item(remedy_sdk::EntryKind::Directory, &folder));
    assert_eq!(refused(&inside, &dir_plan), Some(Some("events_same_file")));
    assert_eq!(refused(&beside, &dir_plan), None);
    let file_plan = plan_of(item(remedy_sdk::EntryKind::File, &folder));
    assert_eq!(refused(&inside, &file_plan), None);

    // `-` 는 표준 출력이라 아무 파일도 비우지 않는다 — 지금 폴더가 상태 폴더여도 받는다.
    let here = std::env::current_dir().unwrap();
    assert!(
        restore_cmd::events_place_refused("-", &container, &here, &file_plan, &[], &a).is_ok(),
        "표준 출력을 상태 폴더 안의 경로로 읽었다"
    );

    // 이름이 `quarantine` 인 폴더라도 그 위가 상태 폴더의 꼴(machine.key · journal)이 아니면 상태 폴더가 아니다.
    let handed = root.join("desk").join("quarantine").join("h.rq");
    std::fs::create_dir_all(handed.parent().unwrap()).unwrap();
    std::fs::write(&handed, b"RQ").unwrap();
    let beside = root.join("desk").join("ev.ndjson");
    let by_home = |p: &Plan| {
        restore_cmd::events_place_refused(&beside.to_string_lossy(), &handed, &state, p, &[], &a)
            .err()
            .map(|f| f.detail)
    };
    assert_eq!(by_home(&file_plan), None);
    std::fs::write(root.join("desk").join("machine.key"), [0u8; 32]).unwrap();
    assert_eq!(by_home(&file_plan), Some(Some("events_in_state_dir")));
    std::fs::remove_dir_all(&root).ok();
}

/// **같은 자리의 다른 이름 — 하드 링크**(2026-12-17). 글자는 달라도 디스크의 신원이 같아 같은 자리다 — 이벤트 파일처럼
/// 열 때 비우는 자리는 받지 않는다. 같은 항목은 아니다 — 상태 파일처럼 그 이름을 지우고 이름 바꾸기로 덮는 자리는 다른
/// 이름의 바이트가 남아 받는다(결정 D7).
#[test]
fn a_hard_link_is_the_same_place_but_not_the_same_entry() {
    let d = status_lab("a_hard_link_is_the_same_place_but_not_the_same_entry");
    let a = d.join("a.txt");
    std::fs::write(&a, b"keep").unwrap();
    let h = d.join("h.txt");
    std::fs::hard_link(&a, &h).expect("하드 링크");
    let b = d.join("b.txt");
    std::fs::write(&b, b"keep").unwrap();
    let (a, h, b) = (a.as_os_str(), h.as_os_str(), b.as_os_str());
    assert!(
        !status::same_file(a, h),
        "글자 판정이 하드 링크를 같은 파일로 읽었다"
    );
    assert!(
        status::same_place(a, h),
        "하드 링크를 같은 자리로 읽지 못했다"
    );
    assert!(
        !status::same_entry(a, h),
        "하드 링크를 같은 항목으로 읽었다"
    );
    assert!(
        !status::same_place(a, b),
        "바이트가 같은 다른 파일을 같은 자리로 읽었다"
    );
    // 상태 파일은 하드 링크를 받는다 — `apply --plan a.txt --status-file h.txt`.
    let (a, h) = (a.to_string_lossy(), h.to_string_lossy());
    assert_eq!(
        taken(&["--status-file", &h, "apply", "--plan", &a]),
        Ok((args(&["apply", "--plan", &a]), Some(h.to_string())))
    );
    std::fs::remove_dir_all(&d).ok();
}

/// **이벤트 파일은 보통 파일 자리만 연다**(2026-12-17). 새 파일은 만들고 있는 보통 파일은 비운다. 폴더 · 다른 이름(하드
/// 링크)도 가진 파일 · 장치(리눅스 `/dev/null` · Windows `NUL` · `CON`) · 링크 · FIFO 는 열지 않고 그 바이트를 그대로 둔다.
/// FIFO 는 읽는 쪽이 없어도 기다리지 않고 거절한다 — 고침이 빠졌을 때 시험이 멈추지 않게 읽는 쪽을 비차단으로 먼저 연다.
#[test]
fn the_events_file_opens_only_a_plain_file_place() {
    let d = status_lab("the_events_file_opens_only_a_plain_file_place");
    let new = d.join("new.ndjson");
    drop(status::open_events_file(&new, remedy_sdk::i18n::Lang::Ko).expect("새 파일"));
    assert!(new.is_file(), "새 파일을 만들지 않았다");
    let old = d.join("old.ndjson");
    std::fs::write(&old, b"stale\n").unwrap();
    drop(status::open_events_file(&old, remedy_sdk::i18n::Lang::Ko).expect("있는 보통 파일"));
    assert_eq!(
        std::fs::read(&old).unwrap(),
        b"",
        "있는 파일을 비우지 않았다"
    );

    assert!(
        status::open_events_file(&d, remedy_sdk::i18n::Lang::Ko).is_err(),
        "폴더를 열었다"
    );
    let key = d.join("machine.key");
    std::fs::write(&key, b"secret").unwrap();
    let alias = d.join("alias.ndjson");
    std::fs::hard_link(&key, &alias).expect("하드 링크");
    assert!(
        status::open_events_file(&alias, remedy_sdk::i18n::Lang::Ko).is_err(),
        "다른 이름도 가진 파일을 열었다"
    );
    assert_eq!(
        std::fs::read(&key).unwrap(),
        b"secret",
        "하드 링크로 키를 비웠다"
    );

    #[cfg(windows)]
    for dev in ["NUL", "CON", r"\\.\NUL"] {
        assert!(
            status::open_events_file(std::path::Path::new(dev), remedy_sdk::i18n::Lang::Ko)
                .is_err(),
            "장치 {dev} 를 열었다"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        assert!(
            status::open_events_file(
                std::path::Path::new("/dev/null"),
                remedy_sdk::i18n::Lang::Ko
            )
            .is_err(),
            "/dev/null 을 열었다"
        );
        let target = d.join("target.txt");
        std::fs::write(&target, b"keep").unwrap();
        let link = d.join("link.ndjson");
        std::os::unix::fs::symlink(&target, &link).expect("링크");
        assert!(
            status::open_events_file(&link, remedy_sdk::i18n::Lang::Ko).is_err(),
            "링크 자리를 열었다"
        );
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"keep",
            "링크를 따라가 비웠다"
        );
        let fifo = d.join("fifo.ndjson");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(made.success(), "FIFO 를 만들지 못했다");
        let _reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .expect("FIFO 의 읽는 쪽");
        assert!(
            status::open_events_file(&fifo, remedy_sdk::i18n::Lang::Ko).is_err(),
            "FIFO 를 열었다"
        );
        // 매달린 링크 — 가리키는 파일이 없어도 링크 자리는 받지 않는다(받으면 그 대상 자리에 파일을 만든다).
        let dangling = d.join("dangling.ndjson");
        std::os::unix::fs::symlink(d.join("absent-target"), &dangling).expect("매달린 링크");
        assert!(
            status::open_events_file(&dangling, remedy_sdk::i18n::Lang::Ko).is_err(),
            "매달린 링크 자리를 열었다"
        );
        assert!(
            !d.join("absent-target").exists(),
            "매달린 링크를 따라가 대상 자리에 파일을 만들었다"
        );
        // 열기 전 판정 — 장치 · 링크 · FIFO 는 열지도 않는다(연 뒤 판정과 따로 잰다).
        for p in [std::path::Path::new("/dev/null"), &link, &fifo, &dangling] {
            assert!(
                status::plain_place(p, remedy_sdk::i18n::Lang::Ko).is_err(),
                "열기 전에 {} 를 받았다",
                p.display()
            );
        }
    }
    // 열기 전 판정 — 빈 자리 · 보통 파일은 받고 폴더 · 장치는 받지 않는다.
    assert!(
        status::plain_place(&d.join("absent.ndjson"), remedy_sdk::i18n::Lang::Ko).is_ok(),
        "빈 자리를 받지 않았다"
    );
    assert!(
        status::plain_place(&old, remedy_sdk::i18n::Lang::Ko).is_ok(),
        "보통 파일을 받지 않았다"
    );
    assert!(
        status::plain_place(&d, remedy_sdk::i18n::Lang::Ko).is_err(),
        "열기 전에 폴더를 받았다"
    );
    #[cfg(windows)]
    for dev in ["NUL", "CON", r"\\.\NUL"] {
        assert!(
            status::plain_place(std::path::Path::new(dev), remedy_sdk::i18n::Lang::Ko).is_err(),
            "열기 전에 장치 {dev} 를 받았다"
        );
    }
    std::fs::remove_dir_all(&d).ok();
}

/// **같은 자리의 다른 이름 — Windows 공유 경로 루프백**(2026-12-17). `\\localhost\C$\…` 는 `canonicalize` 가 `\\?\UNC\…` 로
/// 펴 글자가 달라도, 디스크의 신원이 같아 같은 파일 · 같은 항목 · 같은 폴더다. 이벤트 파일의 받지 않는 자리 · 상태 파일의
/// 다른 값과 같은 파일 · 결과 폴더 바로 안 · 상태 폴더 안 판정이 모두 잡는다. 관리 공유(`C$`)를 열 수 없는 기계에서는 재지
/// 않는다(표준 오류에 그 줄).
#[cfg(windows)]
#[test]
fn a_loopback_share_name_is_the_same_place_entry_and_folder() {
    use status::Refusal;
    let d = status_lab("a_loopback_share_name_is_the_same_place_entry_and_folder");
    let plan = d.join("plan.json");
    std::fs::write(&plan, b"keep").unwrap();
    let abs = std::path::absolute(&d).unwrap();
    let s = abs.to_string_lossy().into_owned();
    let Some((drive, rest)) = s.split_once(":\\") else {
        eprintln!("드라이브 글자로 시작하지 않는 시험 폴더라 재지 않았다: {s}");
        return;
    };
    let share = format!(r"\\localhost\{drive}$\{rest}");
    if std::fs::metadata(&share).is_err() {
        eprintln!("공유 경로 루프백을 열 수 없어 재지 않았다: {share}");
        return;
    }
    let share_plan = format!(r"{share}\plan.json");
    let (p, sp) = (plan.as_os_str(), std::ffi::OsStr::new(&share_plan));
    assert!(
        !status::same_file(p, sp),
        "글자 판정이 공유 경로를 같은 파일로 읽었다"
    );
    assert!(
        status::same_place(p, sp),
        "공유 경로를 같은 자리로 읽지 못했다"
    );
    assert!(
        status::same_entry(p, sp),
        "공유 경로를 같은 항목으로 읽지 못했다"
    );
    assert!(
        status::inside(std::ffi::OsStr::new(&format!(r"{share}\new.ndjson")), &d),
        "공유 경로로 가리킨 폴더 안을 그 폴더 안으로 읽지 못했다"
    );
    let p = plan.to_string_lossy();
    assert_eq!(
        taken(&["--status-file", &share_plan, "apply", "--plan", &p]),
        Err(Refusal::SameAs(p.to_string()))
    );
    // 8.3 짧은 이름을 공유 경로로 적어도 같은 항목이다 — 이름은 편 긴 이름으로 견준다. 짧은 이름이 없는 볼륨(8.3 꺼짐)에서는
    // 이 칸을 재지 않는다.
    let long = d.join("remediation-plan.json");
    std::fs::write(&long, b"keep").unwrap();
    // cmd 는 따옴표를 `\"` 로 받지 못한다 — 명령줄을 그대로 넘긴다.
    use std::os::windows::process::CommandExt as _;
    let short = std::process::Command::new("cmd")
        .raw_arg(format!(
            "/d /c for %I in (\"{}\") do @echo %~nxsI",
            long.display()
        ))
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    if !short.is_empty() && !short.eq_ignore_ascii_case("remediation-plan.json") {
        let l = long.to_string_lossy();
        assert_eq!(
            taken(&[
                "--status-file",
                &format!(r"{share}\{short}"),
                "apply",
                "--plan",
                &l
            ]),
            Err(Refusal::SameAs(l.to_string())),
            "짧은 이름 {short} 을 공유 경로로 적은 같은 항목을 놓쳤다"
        );
    } else {
        eprintln!("8.3 짧은 이름이 없어 그 칸을 재지 않았다");
    }
    let d_s = d.to_string_lossy();
    assert_eq!(
        taken(&[
            "run",
            "--out-dir",
            &d_s,
            "--status-file",
            &format!(r"{share}\st.json")
        ]),
        Err(Refusal::InOutDir(d_s.to_string()))
    );
    let state = d.join("state");
    std::fs::create_dir_all(&state).unwrap();
    assert_eq!(
        taken(&[
            "run",
            "--state-dir",
            &state.to_string_lossy(),
            "--status-file",
            &format!(r"{share}\state\st.json")
        ]),
        Err(Refusal::InStateDir(state.display().to_string()))
    );
    assert_eq!(
        events_place_problem(&share_plan, &[], &[plan.as_os_str()], &[]),
        Some("events_same_file")
    );
    assert_eq!(
        events_place_problem(
            &format!(r"{share}\state\e.ndjson"),
            std::slice::from_ref(&state),
            &[],
            &[]
        ),
        Some("events_in_state_dir")
    );
    std::fs::remove_dir_all(&d).ok();
}

/// **같은 자리의 다른 이름 — 리눅스 bind mount**(2026-12-17). 같은 폴더를 다른 자리에 bind mount 하면 글자가 달라도 장치 ·
/// inode 가 같아 같은 파일 · 같은 항목 · 같은 폴더다. root 이고 mount 가 되는 자리(특권 컨테이너)에서만 잰다(그 밖에서는 표준
/// 오류에 그 줄).
#[cfg(target_os = "linux")]
#[test]
fn a_bind_mount_name_is_the_same_place_entry_and_folder() {
    use status::Refusal;
    let root = std::process::Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false);
    if !root {
        eprintln!("root 가 아니라 bind mount 를 재지 않았다");
        return;
    }
    let d = status_lab("a_bind_mount_name_is_the_same_place_entry_and_folder");
    let real = d.join("real");
    let alias = d.join("alias");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::create_dir_all(&alias).unwrap();
    let mounted = std::process::Command::new("mount")
        .arg("--bind")
        .arg(&real)
        .arg(&alias)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !mounted {
        eprintln!("mount --bind 가 되지 않아 재지 않았다(특권 없는 컨테이너)");
        std::fs::remove_dir_all(&d).ok();
        return;
    }
    struct Unmount(std::path::PathBuf);
    impl Drop for Unmount {
        fn drop(&mut self) {
            let _ = std::process::Command::new("umount").arg(&self.0).status();
        }
    }
    let guard = Unmount(alias.clone());
    std::fs::write(real.join("plan.json"), b"keep").unwrap();
    let (rp, ap) = (real.join("plan.json"), alias.join("plan.json"));
    assert!(
        !status::same_file(rp.as_os_str(), ap.as_os_str()),
        "글자 판정이 bind mount 를 같은 파일로 읽었다"
    );
    assert!(
        status::same_place(rp.as_os_str(), ap.as_os_str()),
        "bind mount 를 같은 자리로 읽지 못했다"
    );
    assert!(
        status::same_entry(rp.as_os_str(), ap.as_os_str()),
        "bind mount 를 같은 항목으로 읽지 못했다"
    );
    assert!(
        status::inside(alias.join("new.ndjson").as_os_str(), &real),
        "bind mount 로 가리킨 폴더 안을 그 폴더 안으로 읽지 못했다"
    );
    let r = real.to_string_lossy();
    assert_eq!(
        taken(&[
            "run",
            "--state-dir",
            &r,
            "--status-file",
            &alias.join("st.json").to_string_lossy()
        ]),
        Err(Refusal::InStateDir(real.display().to_string()))
    );
    // 결과 폴더 바로 안 — bind mount 로 가리킨 같은 폴더는 이름으로는 갈려 신원 갈래(`directly_in` 의 `same_identity`)만
    // 잡는다(2026-12-19 · 리눅스에서 그 갈래를 재는 시험이 이것뿐이다 — 폴더 신원은 bind mount 로만 선다).
    assert_eq!(
        taken(&[
            "run",
            "--out-dir",
            &r,
            "--status-file",
            &alias.join("st.json").to_string_lossy()
        ]),
        Err(Refusal::InOutDir(r.to_string()))
    );
    drop(guard);
    std::fs::remove_dir_all(&d).ok();
}

/// **`..` 로 폴더를 빠져나오는 경로는 그 폴더 안이 아니다**(2026-12-17 검토). 리눅스의 `absolute` 는 `..` 를 남겨, 글자
/// 경로의 조상을 올라가던 신원 판정이 `<상태 폴더>/../x` 를 상태 폴더 안으로 읽어 1.38.1 이 받던 호출을 4 로 만들었다 —
/// 조상은 커널이 편 자리에서 올라간다. Windows 는 `absolute` 가 `..` 를 접어 처음부터 맞다(두 OS 에서 잰다).
#[test]
fn a_path_that_leaves_a_folder_by_dot_dot_is_not_inside_it() {
    use status::Refusal;
    let d = status_lab("a_path_that_leaves_a_folder_by_dot_dot_is_not_inside_it");
    let state = d.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let sep = std::path::MAIN_SEPARATOR;
    let out = format!("{}{sep}..{sep}e.ndjson", state.display());
    assert!(
        !status::inside(std::ffi::OsStr::new(&out), &state),
        "{out} 를 상태 폴더 안으로 읽었다"
    );
    let st = format!("{}{sep}..{sep}st.json", state.display());
    let s = state.to_string_lossy();
    assert_eq!(
        taken(&["run", "--state-dir", &s, "--status-file", &st]),
        Ok((args(&["run", "--state-dir", &s]), Some(st.clone())))
    );
    // 그 안으로 들어가는 경로는 그대로 안이다.
    let back = format!("{}{sep}..{sep}state{sep}st.json", state.display());
    assert_eq!(
        taken(&["run", "--state-dir", &s, "--status-file", &back]),
        Err(Refusal::InStateDir(state.display().to_string()))
    );
    std::fs::remove_dir_all(&d).ok();
}

type Shared<T> = std::sync::Arc<std::sync::Mutex<T>>;

/// 이벤트 싱크 시험의 쓰는 곳 — 받은 바이트를 모으고 쓰기 호출마다 그 길이를 적는다. `room` 바이트가 차면 그 뒤 쓰기는
/// 실패한다(가득 찬 디스크처럼 — 넘치는 쓰기는 들어갈 만큼만 쓴다).
struct FullAfter {
    got: Shared<Vec<u8>>,
    calls: Shared<Vec<usize>>,
    room: usize,
}

impl std::io::Write for FullAfter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.calls.lock().unwrap().push(b.len());
        let mut got = self.got.lock().unwrap();
        let left = self.room.saturating_sub(got.len());
        if left == 0 {
            return Err(std::io::Error::other("가득 참"));
        }
        let n = left.min(b.len());
        got.extend_from_slice(&b[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl EventsOut for FullAfter {
    fn keep_only(&mut self, len: u64) -> std::io::Result<()> {
        self.got.lock().unwrap().truncate(len as usize);
        Ok(())
    }
}

/// 주의 줄을 모으는 싱크 — 파일 이름은 `ev.ndjson` 이다.
fn sink_into(out: Box<dyn EventsOut>) -> (NdjsonSink, Shared<Vec<String>>) {
    let warned: Shared<Vec<String>> = Shared::default();
    let w = warned.clone();
    let sink = NdjsonSink::new(
        "ev.ndjson",
        out,
        remedy_sdk::i18n::Lang::Ko,
        Box::new(move |line| w.lock().unwrap().push(line)),
    );
    (sink, warned)
}

/// `note` 이벤트 한 줄(개행 포함) — 싱크가 써야 할 바이트.
fn note_line(text: &str) -> String {
    let line = serde_json::to_string(&remedy_core::apply::Event::Note { text }).unwrap();
    format!("{line}\n")
}

fn emit_note(sink: &NdjsonSink, text: &str) {
    remedy_core::apply::Progress::emit(sink, &remedy_core::apply::Event::Note { text });
}

#[test]
fn an_events_line_goes_out_whole_in_one_write() {
    let (got, calls) = (Shared::default(), Shared::default());
    let (sink, warned) = sink_into(Box::new(FullAfter {
        got: got.clone(),
        calls: calls.clone(),
        room: usize::MAX,
    }));
    emit_note(&sink, "하나");
    emit_note(&sink, "둘");
    let lines = [note_line("하나"), note_line("둘")];
    assert_eq!(*got.lock().unwrap(), lines.concat().into_bytes());
    assert_eq!(
        *calls.lock().unwrap(),
        vec![lines[0].len(), lines[1].len()],
        "한 줄(본문과 개행)을 한 번에 쓰지 않았다"
    );
    assert!(
        warned.lock().unwrap().is_empty(),
        "쓰기가 됐는데 주의 줄을 냈다"
    );
}

#[test]
fn after_the_first_failed_events_write_no_more_lines_are_written() {
    // 온전한 줄 둘 뒤에 셋째 줄이 5 바이트만 들어가고 실패한다 — 쓴 바이트를 줄마다 쌓아야 앞의 두 줄이 남는다.
    let first = note_line("하나") + &note_line("둘");
    let (got, calls) = (Shared::default(), Shared::default());
    let (sink, warned) = sink_into(Box::new(FullAfter {
        got: got.clone(),
        calls: calls.clone(),
        room: first.len() + 5,
    }));
    emit_note(&sink, "하나");
    emit_note(&sink, "둘");
    emit_note(&sink, "셋");
    assert_eq!(
        *got.lock().unwrap(),
        first.clone().into_bytes(),
        "반쯤 쓴 셋째 줄이 남았거나 앞의 온전한 줄을 잃었다 — 앞의 온전한 줄만 남아야 한다"
    );
    {
        let warned = warned.lock().unwrap();
        assert_eq!(warned.len(), 1, "첫 실패에 주의 한 줄: {warned:?}");
        assert!(warned[0].starts_with("주의 "), "{}", warned[0]);
        assert!(warned[0].contains("ev.ndjson"), "{}", warned[0]);
        assert!(warned[0].contains("가득 참"), "{}", warned[0]);
    }
    let tried = calls.lock().unwrap().len();
    emit_note(&sink, "넷");
    emit_note(&sink, "다섯");
    assert_eq!(calls.lock().unwrap().len(), tried, "첫 실패 뒤에도 썼다");
    assert_eq!(*got.lock().unwrap(), first.into_bytes());
    assert_eq!(warned.lock().unwrap().len(), 1, "주의 줄을 두 번 이상 냈다");
}

#[test]
fn a_plain_events_file_gets_whole_lines_and_can_drop_a_half_line() {
    use std::io::{Seek as _, Write as _};
    let d = status_lab("a_plain_events_file_gets_whole_lines_and_can_drop_a_half_line");
    let p = d.join("ev.ndjson");
    let f = status::open_events_file(&p, remedy_sdk::i18n::Lang::Ko).expect("이벤트 파일");
    let (sink, warned) = sink_into(Box::new(f));
    emit_note(&sink, "하나");
    emit_note(&sink, "둘");
    drop(sink);
    let whole = note_line("하나") + &note_line("둘");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), whole);
    assert!(
        warned.lock().unwrap().is_empty(),
        "{:?}",
        warned.lock().unwrap()
    );
    // 파일은 반쯤 쓴 줄을 지운다 — 앞에서 온전히 쓴 줄만 남긴다. 싱크처럼 쓰기로 연다(Windows 의 덧붙이기 전용 핸들은
    // 줄이지 못한다).
    let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
    f.seek(std::io::SeekFrom::End(0)).unwrap();
    f.write_all(br#"{"kind":"no"#).unwrap();
    EventsOut::keep_only(&mut f, whole.len() as u64).expect("줄이기");
    drop(f);
    assert_eq!(std::fs::read_to_string(&p).unwrap(), whole);
    std::fs::remove_dir_all(&d).ok();
}

/// 진짜 실패하는 파일 — 리눅스 `/dev/full` 은 쓰기마다 `ENOSPC` 다(이벤트 파일 자리로는 받지 않으므로 싱크에 바로 준다).
#[cfg(target_os = "linux")]
#[test]
fn a_full_device_stops_the_events_lines_with_one_note() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full");
    let (sink, warned) = sink_into(Box::new(full));
    emit_note(&sink, "하나");
    emit_note(&sink, "둘");
    emit_note(&sink, "셋");
    let warned = warned.lock().unwrap();
    assert_eq!(warned.len(), 1, "첫 실패 뒤에도 쓰려 했다: {warned:?}");
    assert!(warned[0].contains("ev.ndjson"), "{}", warned[0]);
}

#[test]
fn the_events_write_note_names_the_file_and_keeps_the_exit_code() {
    let e = std::io::Error::other("disk full");
    let ko = events_unwritten("out/ev.ndjson", &e, remedy_sdk::i18n::Lang::Ko);
    assert!(ko.starts_with("주의 "), "{ko}");
    for part in ["out/ev.ndjson", "disk full", "종료 코드는 그대로"] {
        assert!(ko.contains(part), "{part} 가 없다: {ko}");
    }
    let en = events_unwritten("out/ev.ndjson", &e, remedy_sdk::i18n::Lang::En);
    assert!(en.starts_with("Note "), "{en}");
    assert!(en.contains("exit code stands"), "{en}");
    assert!(!has_hangul(&en), "{en}");
}
