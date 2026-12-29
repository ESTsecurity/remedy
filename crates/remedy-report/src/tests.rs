//! 렌더러와 자립률.
//!
//! 재는 것의 대부분은 **순서와 존재**다 — 부작용이 목록보다 앞인가, 미룸이
//! 사라지지 않는가, 재지 않은 것을 0으로 접지 않는가.

use super::*;
use remedy_sdk::artifact::{
    Action, ActionResult, ArtifactKind, CoreInfo, Envelope, HostInfo, Observation, PlanBody,
    UserImpact, UserImpactKind,
};
use remedy_sdk::catalog::{Op, Risk};

fn action(seq: u32, op: Op, target: &str) -> Action {
    Action {
        seq,
        op,
        target: Some(target.into()),
        r#match: None,
        max_targets: None,
        max_children: None,
        max_depth: None,
        max_retries: None,
        include_descendants: None,
        sha256: None,
        size: None,
        strip: None,
        because: vec!["e#0".into()],
        backup: None,
        reversible: true,
        risk: Risk::Low,
        user_impact: None,
    }
}

fn plan(actions: Vec<Action>, deferred: Vec<DeferredItem>) -> PlanEnvelope {
    Envelope {
        schema_version: 1,
        kind: ArtifactKind::Plan,
        run_id: "r".into(),
        created: "2026-08-23T00:00:00Z".into(),
        host: HostInfo {
            hostname: "h".into(),
            os: "windows".into(),
            version: "10".into(),
            arch: "amd64".into(),
        },
        core: CoreInfo {
            version: "0".into(),
            build: "t".into(),
        },
        plugins: Vec::new(),
        body: PlanBody {
            actions,
            verdicts: vec!["g0".into()],
            observation: Observation::default(),
            deferred,
            verify_after_reboot: false,
            submit_hint: None,
            scan_roots: Vec::new(),
        },
    }
}

/// **아직 오지 않은 Op.** 게이트보다 뒤 Phase 를 가리킨다.
fn defer(op: Op, at: &str) -> DeferredItem {
    DeferredItem {
        at: at.into(),
        op,
        arrives_in: "P15".into(),
        because: Vec::new(),
        reason: "이 Op 은 아직 이 코어에 없다".into(),
    }
}

/// **있는데 하지 않은 것.** 게이트 안의 Phase 를 가리킨다.
///
/// 2층(신뢰 서명)·5층(허용 목록)·이동식 매체가 이 모양이다. 앞엣것과 같은
/// 목록에 섞이면 운영자가 무엇을 할지 모른다 — 하나는 코어를 올리는 일이고
/// 다른 하나는 서명·목록·매체를 다루는 일이다.
fn held(op: Op, at: &str, reason: &str) -> DeferredItem {
    DeferredItem {
        at: at.into(),
        op,
        arrives_in: "P6".into(),
        because: Vec::new(),
        reason: reason.into(),
    }
}

// ───────────────────────────────────────────────────── 계획 렌더러

#[test]
fn the_side_effect_comes_before_the_deletion_list() {
    // **설계-01 D5 의 요구다.** 삭제 목록만 보여 주고 부작용을 말하지 않으면
    // 승인은 정보에 근거한 것이 아니다. 목록을 먼저 보여 주면 읽는 사람은
    // 그것만 보고 승인한다.
    let mut a = action(1, Op::BrowserExtRemove, r"C:\ext");
    a.user_impact = Some(UserImpact {
        kind: UserImpactKind::AppTerminate,
        app: Some("Google Chrome".into()),
        note: None,
    });
    let text = render_plan(
        &plan(vec![a], Vec::new()),
        Lang::Ko,
        AfterReboot::Schedulable,
    );

    let impact = text.find("Google Chrome").expect("부작용이 없다");
    let list = text.find("브라우저 확장 제거").expect("목록이 없다");
    assert!(impact < list, "부작용이 목록보다 뒤에 있다\n{text}");
    assert!(text.contains("저장하지 않은 작업"), "{text}");
}

#[test]
fn a_plan_without_side_effects_does_not_invent_one() {
    // 위 시험이 "언제나 한 줄 낸다" 로 통과하면 안 된다.
    let text = render_plan(
        &plan(vec![action(1, Op::FileDelete, r"C:\a")], Vec::new()),
        Lang::Ko,
        AfterReboot::Schedulable,
    );
    assert!(!text.contains("부작용"), "{text}");
}

#[test]
fn deferred_items_are_never_dropped_from_the_render() {
    // **조용히 빠지면 이 계획이 치료의 전부인 것처럼 읽힌다** (설계-03 §2).
    let text = render_plan(
        &plan(
            vec![action(1, Op::FileDelete, r"C:\a")],
            vec![defer(Op::DirDeleteRecursive, "remediate.remove[1]")],
        ),
        Lang::Ko,
        AfterReboot::Schedulable,
    );
    assert!(text.contains("치료의 전부가 아닙니다"), "{text}");
    // 항목은 사람 말(`op_label`)로 나오고 카탈로그 ID 는 화면에 없다 — 매니페스트
    // 자리는 작성자가 찾을 수 있게 괄호 안에 남는다 (2026-09-30).
    assert!(text.contains("폴더 삭제"), "{text}");
    assert!(!text.contains("dir.delete_recursive"), "{text}");
    assert!(text.contains("remediate.remove[1]"), "{text}");
}

/// **위협이 없으면 미룬 것 · 재시작 안내를 말하지 않는다** (2026-11-07 결정 ②). 깨끗한
/// Windows 를 검사할 때마다 *"하지 않기로 했습니다 — 폴더 삭제 (remediate.remove[4]) —
/// capture 가 해소되지 않아"* 와 재시작 안내가 떴다(v1.1.0 기준선 A8). 계획 JSON 은 그대로다.
#[test]
fn a_plan_without_verdicts_says_nothing_about_deferred_or_reboot() {
    let mut p = plan(
        Vec::new(),
        vec![
            defer(Op::DirDeleteRecursive, "remediate.remove[1]"),
            held(
                Op::DirDeleteRecursive,
                "remediate.remove[4]",
                "capture 가 해소되지 않아 대상이 정해지지 않았습니다",
            ),
        ],
    );
    p.body.verdicts.clear();
    p.body.verify_after_reboot = true;
    let text = render_plan(&p, Lang::Ko, AfterReboot::Schedulable);
    for gone in [
        "치료의 전부가 아닙니다",
        "하지 않기로",
        "remediate.remove",
        "재시작",
    ] {
        assert!(!text.contains(gone), "'{gone}' 이 남았다:\n{text}");
    }
    // 같은 계획에 판정이 있으면 셋 다 보인다 — 치료할 때는 조용히 빠지지 않는다.
    p.body.verdicts.push("g0".into());
    let text = render_plan(&p, Lang::Ko, AfterReboot::Schedulable);
    for kept in ["치료의 전부가 아닙니다", "하지 않기로", "재시작"] {
        assert!(text.contains(kept), "'{kept}' 이 없다:\n{text}");
    }
}

/// **그 OS 에 없는 동작은 빠진 치료가 아니다** (2026-11-07 결정 ③). 리눅스에는 서비스 복구
/// 설정이 없다 — CWPdoor 제거의 계획이 그것을 *"이 계획은 치료의 전부가 아닙니다"* 로 알렸다.
/// 그 갈래만 빠지고, 정말 기다리는 것은 그대로 보인다.
#[test]
fn an_op_this_os_does_not_have_is_not_a_missing_treatment() {
    let na = DeferredItem {
        at: "remediate.remove[0]".into(),
        op: Op::ServiceClearRecovery,
        arrives_in: "linux 에는 개념이 없습니다".into(),
        because: Vec::new(),
        reason: "subject 'service' 를 제거하는 데 필요한데 이 코어에 없습니다".into(),
    };
    let only_na = render_plan(
        &plan(
            vec![action(1, Op::FileQuarantineOnly, "/usr/local/x")],
            vec![na.clone()],
        ),
        Lang::Ko,
        AfterReboot::Schedulable,
    );
    assert!(!only_na.contains("치료의 전부가 아닙니다"), "{only_na}");
    assert!(!only_na.contains("서비스 복구 설정 해제"), "{only_na}");
    let mixed = render_plan(
        &plan(
            vec![action(1, Op::FileQuarantineOnly, "/usr/local/x")],
            vec![na, defer(Op::DirDeleteRecursive, "remediate.remove[1]")],
        ),
        Lang::Ko,
        AfterReboot::Schedulable,
    );
    assert!(mixed.contains("1건은 아직 지원하지 않는 동작"), "{mixed}");
    assert!(!mixed.contains("서비스 복구 설정 해제"), "{mixed}");
    // 개념은 있는데 닫아 둔 것(재귀 삭제 — 가드가 없다)은 같은 꼴로 미뤄도 숨기지 않는다.
    // 숨기면 덜 된 치료가 완전한 계획처럼 보인다(설계-03 §2).
    let closed = render_plan(
        &plan(
            vec![action(1, Op::FileQuarantineOnly, "/usr/local/x")],
            vec![DeferredItem {
                at: "remediate.remove[1]".into(),
                op: Op::DirDeleteRecursive,
                arrives_in: "linux 에는 개념이 없습니다".into(),
                because: Vec::new(),
                reason: "이 Op 은 지금 수행할 수 없습니다".into(),
            }],
        ),
        Lang::Ko,
        AfterReboot::Schedulable,
    );
    assert!(closed.contains("치료의 전부가 아닙니다"), "{closed}");
    assert!(closed.contains("폴더 삭제"), "{closed}");
}

#[test]
fn 기다리는_것과_하지_않기로_한_것이_섞이지_않는다() {
    // **운영자가 할 일이 다르다.** 앞은 코어를 올리는 일이고, 뒤는 서명·허용
    // 목록·매체를 다루는 일이다.
    //
    // 한동안 섞여 있었다 — 2층(신뢰 서명)이 선 뒤로 그 항목들이 *"아직 이
    // 코어에 없는 Op 을 요구한다"* 로 보고됐는데 그 Op 은 있었다. 5층(허용
    // 목록)이 오며 같은 자리가 다시 드러났다 (2026-08-29).
    let text = render_plan(
        &plan(
            vec![action(1, Op::FileDelete, r"C:\a")],
            vec![
                defer(Op::DirDeleteRecursive, "remediate.remove[1]"),
                held(
                    Op::FileQuarantineOnly,
                    "remediate.remove[2]",
                    "설계-03 §3 5층 — 조직 허용 목록에 있어 삭제하지 않는다: 사내 빌드 도구",
                ),
            ],
        ),
        Lang::Ko,
        AfterReboot::Schedulable,
    );

    assert!(text.contains("치료의 전부가 아닙니다"), "{text}");
    assert!(text.contains("하지 않기로"), "{text}");
    // 각 항목이 **제 갈래에** 있어야 한다.
    let (waiting, rest) = text.split_once("하지 않기로").expect("두 갈래");
    assert!(
        waiting.contains("폴더 삭제") && !waiting.contains("파일 격리"),
        "기다리는 쪽에 엉뚱한 것이 있다:\n{text}"
    );
    assert!(
        rest.contains("파일 격리") && rest.contains("사내 빌드 도구"),
        "하지 않기로 한 쪽에 사유가 없다:\n{text}"
    );
}

#[test]
fn 하지_않기로_한_것만_있으면_없는_op_문구가_나오지_않는다() {
    // **없는 것을 없다고 말하지 않는다.** 허용 목록만으로 빠진 계획에
    // "이 코어에 없는 Op" 이 붙으면 운영자가 코어를 올리러 간다.
    let text = render_plan(
        &plan(
            Vec::new(),
            vec![held(
                Op::FileQuarantineOnly,
                "remediate.remove[0]",
                "설계-03 §3 5층 — 조직 허용 목록에 있어 삭제하지 않는다: 사내 빌드 도구",
            )],
        ),
        Lang::Ko,
        AfterReboot::Schedulable,
    );
    assert!(!text.contains("없는 Op"), "{text}");
    assert!(text.contains("하지 않기로"), "{text}");
}

#[test]
fn both_languages_render_and_neither_leaks_the_other() {
    // **한국어·영어 출력이 모두 나온다** (설계-09 P9). 한쪽만 고치는 사고를
    // 막으려면 둘 다 실제로 돌려 봐야 한다.
    let mut a = action(1, Op::BrowserExtRemove, r"C:\ext");
    a.user_impact = Some(UserImpact {
        kind: UserImpactKind::AppTerminate,
        app: Some("Chrome".into()),
        note: None,
    });
    let p = plan(
        vec![a],
        vec![
            defer(Op::DirDeleteRecursive, "x"),
            held(Op::FileQuarantineOnly, "y", "조직 허용 목록"),
        ],
    );

    let ko = render_plan(&p, Lang::Ko, AfterReboot::Schedulable);
    let en = render_plan(&p, Lang::En, AfterReboot::Schedulable);
    assert!(
        ko.contains("부작용") && ko.contains("치료의 전부가 아닙니다"),
        "{ko}"
    );
    assert!(
        en.contains("Side effects") && en.contains("not the whole treatment"),
        "{en}"
    );

    // **렌더러가 만든 문장은 전부 번역된다.** 산출물이 실어 온 진단문
    // (`DeferredItem.reason` 등)은 그대로 지난다 — 아래 시험이 그 경계를
    // 따로 잰다.
    let frame: String = en
        .lines()
        .filter(|l| !l.contains(" — "))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !frame.chars().any(|c| ('가'..='힣').contains(&c)),
        "렌더러가 만든 문장에 한글이 남았다:\n{frame}"
    );
}

#[test]
fn the_after_reboot_check_is_promised_only_where_it_can_be_kept() {
    // **지킬 수 없는 약속을 하지 않는다** (P12 D4). `hexcfg-r1` 채점 5 에서 리눅스
    // 컨테이너의 계획 화면이 약속하고, 실행 뒤에 "예약하지 못했다" 로 바로잡았다 —
    // 승인하는 순간에는 거짓이었다.
    let mut p = plan(vec![action(1, Op::FileDelete, r"C:\a")], Vec::new());
    p.body.verify_after_reboot = true;

    // 걸 수 있으면 약속한다 — **Windows 화면 그대로다** (화면 기준선의 네 자리). Windows 의 예약은 HKLM
    // RunOnce 라 관리자 로그온이 조건이고(2026-11-12), 그 조건을 함께 적는다.
    let ko = render_plan(&p, Lang::Ko, AfterReboot::Schedulable);
    assert!(
        ko.contains(
            "\n  * 치료를 마친 뒤 이 PC 를 재시작하면 자동으로 한 번 더 검사합니다(관리자 계정으로 로그온했을 때).\n"
        ),
        "{ko}"
    );
    let en = render_plan(&p, Lang::En, AfterReboot::Schedulable);
    assert!(
        en.contains(
            "\n  * After you restart this PC, one more check runs automatically (when an administrator signs in).\n"
        ),
        "{en}"
    );
    // 리눅스(systemd 유닛)는 로그온과 무관하다 — 조건을 붙이지 않는다.
    let mut linux = p.clone();
    linux.host.os = "linux".into();
    let ko = render_plan(&linux, Lang::Ko, AfterReboot::Schedulable);
    assert!(
        ko.contains("\n  * 치료를 마친 뒤 이 PC 를 재시작하면 자동으로 한 번 더 검사합니다.\n"),
        "{ko}"
    );
    assert!(!ko.contains("로그온"), "{ko}");

    // 걸 수 없으면 약속하지 않고 이유와 할 일을 말한다. **문구는 이유를 가리지
    // 않는다** — 기계의 사실(systemd)일 수도, 부른 명령이 플러그인 경로를 몰라
    // 요청을 만들 수 없다는 사실일 수도 있다 (결정 자료 나1). "이 기계에서는"
    // 이라고 하면 뒤의 경우에 거짓이 된다.
    let why = "systemd 가 이 기계의 init 이 아니다";
    let ko = render_plan(&p, Lang::Ko, AfterReboot::Unavailable(why));
    assert!(
        !ko.contains("자동으로 한 번 더 검사합니다"),
        "걸 수 없는데 약속했다:\n{ko}"
    );
    assert!(
        ko.contains(&format!(
            "\n  * 재시작 뒤 자동 재검사를 걸 수 없습니다 ({why}).\n"
        )),
        "이유를 말하지 않았다:\n{ko}"
    );
    assert!(
        ko.contains("직접 부를 명령을 알려 드립니다"),
        "사람이 할 일을 말하지 않았다:\n{ko}"
    );

    let why = "systemd is not this machine's init";
    let en = render_plan(&p, Lang::En, AfterReboot::Unavailable(why));
    assert!(!en.contains("runs automatically"), "{en}");
    assert!(
        en.contains(&format!(
            "\n  * The automatic check after a restart cannot be scheduled ({why}).\n"
        )),
        "{en}"
    );
    assert!(
        !en.chars().any(|c| ('가'..='힣').contains(&c)),
        "영어 화면에 한글이 있다:\n{en}"
    );
}

#[test]
fn a_plan_that_does_not_ask_says_nothing_about_the_restart_check() {
    // 묻지 않은 것을 말하지 않는다 — 걸 수 없는 기계라도 계획이 원하지 않으면 조용하다.
    let p = plan(vec![action(1, Op::FileDelete, r"C:\a")], Vec::new());
    let ko = render_plan(&p, Lang::Ko, AfterReboot::Unavailable("x"));
    assert!(
        !ko.contains("재검사") && !ko.contains("한 번 더 검사"),
        "{ko}"
    );
}

#[test]
fn text_carried_by_the_artifact_passes_through_untranslated() {
    // **경계를 시험으로 못 박는다.** 렌더러는 제가 만든 문장만 번역한다.
    // `DeferredItem.reason` · `ActionResult.error` 는 계획기·실행기가
    // **쓴 그대로**의 자료이고, 임의 문자열을 번역할 방법은 없다.
    // (`ScanBody.issues` 는 평가기가 영어 짝 `lines_en` 을 함께 지어 화면에만
    // 낸다 — 이 렌더러 밖이다.)
    //
    // 이것은 알려진 한계이고 감추지 않는다 — 진단문 전체를 구조화된 코드로
    // 바꾸는 것은 SDK 전반의 결정이라 P9 의 크기가 아니다 (설계-09 P9).
    let p = plan(Vec::new(), vec![defer(Op::DirDeleteRecursive, "x")]);
    let en = render_plan(&p, Lang::En, AfterReboot::Schedulable);
    assert!(
        en.contains("이 Op 은 아직 이 코어에 없다"),
        "산출물의 사유가 사라졌다 — 지나가되 버리지는 않는다:\n{en}"
    );

    let r = ResultBody {
        results: vec![ActionResult {
            seq: 1,
            op: Op::FileDelete,
            outcome: ActionOutcome::Failed,
            error: Some("잠겨 있다".into()),
            sha256: None,
        }],
        quarantine: None,
        reboot_required: false,
        exit_code: remedy_sdk::artifact::ExitCode::PartialFailure,
    };
    assert!(render_result(&r, Lang::En).contains("잠겨 있다"));
}

#[test]
fn every_impact_kind_has_a_sentence_in_both_languages() {
    // 새 종류가 늘면 여기서 막힌다. 문구가 없으면 사용자는 부작용을 못 본다.
    for k in UserImpactKind::ALL {
        for lang in [Lang::Ko, Lang::En] {
            let s = impact_line(
                &UserImpact {
                    kind: k,
                    app: None,
                    note: None,
                },
                lang,
            );
            assert!(s.len() > 5, "{:?}/{:?}: 문구가 비었다", k, lang.id());
        }
    }
}

#[test]
fn an_unknown_language_falls_back_instead_of_failing() {
    // 알 수 없는 로캘에 오류를 내면 로캘이 다른 기계에서 도구가 아예 안 뜬다.
    assert_eq!(Lang::parse("en-US"), Lang::En);
    assert_eq!(Lang::parse("ko_KR"), Lang::Ko);
    // 기본은 영어다 (2026-09-06 결정) — 모르는 로캘은 영어로 간다.
    assert_eq!(Lang::parse("fr"), Lang::En);
    assert_eq!(Lang::parse(""), Lang::En);
}

// ───────────────────────────────────────────────────── 결과 리포트

#[test]
fn a_failure_reason_survives_into_the_result() {
    // **왜 안 했는지가 왜 했는지보다 중요할 때가 있다** (설계-03 §7).
    let r = ResultBody {
        results: vec![ActionResult {
            seq: 1,
            op: Op::FileDelete,
            outcome: ActionOutcome::Failed,
            error: Some("잠겨 있다".into()),
            sha256: None,
        }],
        quarantine: None,
        reboot_required: false,
        exit_code: remedy_sdk::artifact::ExitCode::PartialFailure,
    };
    let text = render_result(&r, Lang::Ko);
    assert!(text.contains("잠겨 있다"), "{text}");
    assert!(text.contains("실패 1"), "{text}");
}

#[test]
fn a_scheduled_deletion_says_the_file_is_still_there() {
    // **예약은 파괴가 아니다.** 말하지 않으면 사용자는 치료가 끝났다고 읽는다.
    let r = ResultBody {
        results: Vec::new(),
        quarantine: None,
        reboot_required: true,
        exit_code: remedy_sdk::artifact::ExitCode::Remediated,
    };
    assert!(render_result(&r, Lang::Ko).contains("아직 그 자리에 있습니다"));
    assert!(render_result(&r, Lang::En).contains("still there"));
}

// ───────────────────────────────────────────────────── 자립률

#[test]
fn a_plan_with_no_deferrals_counts_as_self_sufficient() {
    let clean = plan(vec![action(1, Op::FileDelete, r"C:\a")], Vec::new());
    let blocked = plan(
        vec![action(1, Op::FileDelete, r"C:\a")],
        vec![defer(Op::DirDeleteRecursive, "x")],
    );
    let s = self_sufficiency([&clean, &blocked]);
    assert_eq!((s.plans, s.self_sufficient), (2, 1));
    assert_eq!(s.rate(), Some(0.5));
}

#[test]
fn nothing_measured_is_not_zero_percent() {
    // **재지 않은 것과 0인 것은 다르다** (설계-00 §5-1). 0% 로 접으면 표본이
    // 없는 실행이 "자립률 바닥" 으로 읽힌다.
    let s = self_sufficiency(std::iter::empty());
    assert_eq!(s.rate(), None);
    assert!(render_self_sufficiency(&s, Lang::Ko).contains("잰 것이 없습니다"));
}

#[test]
fn the_blocking_ops_are_ranked_so_the_next_thing_to_build_is_obvious() {
    // **다음에 무엇을 코어에 넣을지가 여기서 나온다** (설계-01 D10).
    //
    // **개수 순과 이름 순이 어긋나게 둔다.** 처음엔 많이 막은 쪽이 알파벳도
    // 앞이라 이름 순으로 정렬해도 같은 답이 나왔고, 역검증에서 그렇게 샜다 —
    // 시험이 아무것도 재지 않고 있었다.
    //
    // `dir.delete_recursive` < `file.delete_stream` 이므로, 뒤엣것을 더 많이
    // 막게 하면 두 정렬이 갈린다.
    let a = plan(Vec::new(), vec![defer(Op::FileDeleteStream, "x")]);
    let b = plan(Vec::new(), vec![defer(Op::FileDeleteStream, "y")]);
    let c = plan(Vec::new(), vec![defer(Op::DirDeleteRecursive, "z")]);
    let s = self_sufficiency([&a, &b, &c]);
    assert_eq!(
        s.blocking_ops,
        vec![
            ("file.delete_stream".to_string(), 2),
            ("dir.delete_recursive".to_string(), 1),
        ],
        "많이 막은 것이 앞이어야 한다 (이름 순이 아니라)"
    );
    assert_eq!(s.by_shortfall, vec![(Shortfall::NoOp, 3)]);
}

#[test]
fn the_render_names_the_categories_in_both_languages() {
    let p = plan(Vec::new(), vec![defer(Op::DirDeleteRecursive, "x")]);
    let s = self_sufficiency([&p]);
    let ko = render_self_sufficiency(&s, Lang::Ko);
    let en = render_self_sufficiency(&s, Lang::En);
    assert!(ko.contains("삭제·변경 동작이 없습니다"), "{ko}");
    assert!(en.contains("no removal or change action"), "{en}");
    assert!(
        !en.chars().any(|c| ('가'..='힣').contains(&c)),
        "영어 출력에 한글이 남았다:\n{en}"
    );
}

#[test]
fn every_shortfall_has_a_label_in_both_languages() {
    for k in Shortfall::ALL {
        for lang in [Lang::Ko, Lang::En] {
            assert!(k.label(lang).len() > 3, "{:?}/{}", k, lang.id());
        }
    }
}

// ─────────────────────────────────────────── 고객 화면 (2026-09-06)

#[test]
fn every_op_has_a_label_in_both_languages() {
    for op in Op::ALL {
        for lang in [Lang::Ko, Lang::En] {
            let l = op_label(op, lang);
            assert!(!l.trim().is_empty(), "{}: {lang:?}", op.id());
            assert!(
                !l.contains('.'),
                "{}: 카탈로그 ID 가 새어 나왔다: {l}",
                op.id()
            );
        }
    }
}

#[test]
fn result_line_keeps_the_phrase_the_harness_reads() {
    use remedy_sdk::artifact::ExitCode as C;
    assert!(result_line(C::Remediated, 6, Lang::Ko, Voice::Threat).contains("6건 수행 완료"));
    assert!(result_line(C::NoThreat, 0, Lang::En, Voice::Threat).contains("No threat"));
}

/// 확인 필요만 남은 점검(`verdict.unconfirmed` · 2026-11-09)은 *"다 보지 못해"* 가 아니라 *"확인이
/// 필요합니다"* 다. 그 밖의 조합은 [`result_line`] 과 **한 글자도 같다**.
#[test]
fn a_review_only_check_says_review_needed_and_nothing_else_changes() {
    use remedy_sdk::artifact::ExitCode as C;
    let check = Voice::Vulnerability;
    for lang in [Lang::Ko, Lang::En] {
        let review = result_line_for(C::IncompleteObservation, 0, lang, check, true);
        assert_eq!(review, review_line(lang));
        assert!(!review.contains("다 보지 못해"), "{review}");
        // 거짓이면 전과 같다.
        assert_eq!(
            result_line_for(C::IncompleteObservation, 0, lang, check, false),
            result_line(C::IncompleteObservation, 0, lang, check)
        );
        // 점검이 아니거나 6 이 아니면 `review` 를 보지 않는다.
        for (code, voice) in [
            (C::IncompleteObservation, Voice::Threat),
            (C::FoundNotRemediated, check),
            (C::NoThreat, check),
        ] {
            assert_eq!(
                result_line_for(code, 0, lang, voice, true),
                result_line(code, 0, lang, voice),
                "{code:?} {voice:?}"
            );
        }
    }
    assert!(review_line(Lang::Ko).starts_with("확인이 필요합니다"));
    assert!(!review_line(Lang::En)
        .chars()
        .any(|c| ('가'..='힣').contains(&c)));
}

/// 확인 필요 항목은 **사유가 짚은 그룹의 증거**만 적고, 짚은 증거가 없으면 아무것도 적지 않는다 —
/// 판정 쪽처럼 흔적 전부로 대신하면 확인할 것과 상관없는 줄이 섞인다.
#[test]
fn unconfirmed_items_list_only_the_noted_groups() {
    use remedy_sdk::artifact::{Evidence, EvidenceGroup, UnconfirmedNote};
    let ev = |id: &str, path: &str| Evidence {
        id: id.into(),
        rule: "present".into(),
        subject: remedy_sdk::catalog::Subject::File,
        score: None,
        target: serde_json::json!({ "path": path }),
        captures: Default::default(),
        matched: Vec::new(),
        label: None,
    };
    let group = |id: &str, evidence: &[&str]| EvidenceGroup {
        id: id.into(),
        evidence: evidence.iter().map(|s| s.to_string()).collect(),
        captures: Default::default(),
        verdict: false,
        excluded_reason: None,
    };
    let evidence = vec![ev("e0", "/usr/bin/php"), ev("e1", "/opt/other/php")];
    let groups = vec![group("g0", &["e0"]), group("g1", &["e1"])];
    let note = UnconfirmedNote {
        why: [("ko".to_string(), "까닭".to_string())].into(),
        groups: vec!["g0".to_string()],
        rules: Vec::new(),
    };
    let lines = unconfirmed_findings(&evidence, &groups, &[note], Lang::Ko, 10);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("/usr/bin/php"), "{lines:?}");
    // 짚은 그룹이 없으면 빈 목록이다 — 흔적 전부로 대신하지 않는다.
    let none = UnconfirmedNote {
        why: Default::default(),
        groups: vec!["g9".to_string()],
        rules: Vec::new(),
    };
    assert!(unconfirmed_findings(&evidence, &groups, &[none], Lang::Ko, 10).is_empty());
}

/// 내용 해시로 판정한 항목은 **경로만** 적는다 — 64자리 값은 사람에게 뜻이 없다(2026-11-09).
#[test]
fn a_hash_that_decided_a_finding_is_not_printed() {
    use remedy_sdk::artifact::{Evidence, EvidenceGroup, MatchedPredicate};
    let e = Evidence {
        id: "e0".into(),
        rule: "official".into(),
        subject: remedy_sdk::catalog::Subject::File,
        score: None,
        target: serde_json::json!({ "path": "/usr/local/bin/php", "sha256": "ab".repeat(32) }),
        captures: Default::default(),
        matched: vec![
            MatchedPredicate {
                field: "path".into(),
                op: "matches".into(),
                value: Some(serde_json::json!("^/usr/local/bin/php$")),
            },
            MatchedPredicate {
                field: "sha256".into(),
                op: "in".into(),
                value: Some(serde_json::json!(["ab".repeat(32)])),
            },
        ],
        label: None,
    };
    let g = EvidenceGroup {
        id: "g0".into(),
        evidence: vec!["e0".into()],
        captures: Default::default(),
        verdict: true,
        excluded_reason: None,
    };
    let lines = check_findings(&[e], &[g], &[], Lang::Ko, 10);
    assert_eq!(lines, vec!["   1. /usr/local/bin/php".to_string()]);
}

/// 설정에서 찾은 항목은 **그 자리의 값**을 적는다 — `key_path` 는 엔진이 지은 경로라 사람이 그
/// 파일에서 찾아갈 수 없다(2026-11-11 · Windows 랩: IIS 가 선언 밖의 PHP 를 쓰는 기계).
#[test]
fn a_config_finding_shows_the_value_not_the_key_path() {
    use remedy_sdk::artifact::{Evidence, EvidenceGroup, MatchedPredicate, UnconfirmedNote};
    let key = "configuration[0]/system.webServer[0]/fastCgi[0]/application[0]/@fullPath";
    let pred = |field: &str| MatchedPredicate {
        field: field.into(),
        op: "matches".into(),
        value: Some(serde_json::json!("x")),
    };
    let e = Evidence {
        id: "e0".into(),
        rule: "iis_php".into(),
        subject: remedy_sdk::catalog::Subject::StructuredConfig,
        score: None,
        target: serde_json::json!({
            "path": "C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config",
            "key_path": key,
            "value": "C:\\inetpub\\php83\\php-cgi.exe",
        }),
        captures: Default::default(),
        // 룰이 적은 차례 그대로 — 자리(`key_path`)가 먼저다.
        matched: vec![pred("key_path"), pred("value")],
        label: None,
    };
    let g = EvidenceGroup {
        id: "g0".into(),
        evidence: vec!["e0".into()],
        captures: Default::default(),
        verdict: false,
        excluded_reason: None,
    };
    let note = UnconfirmedNote {
        why: [("ko".to_string(), "까닭".to_string())].into(),
        groups: vec!["g0".to_string()],
        rules: vec!["iis_php".to_string()],
    };
    let lines = unconfirmed_findings(&[e], &[g], &[note], Lang::Ko, 10);
    assert_eq!(
        lines,
        vec![
            "   1. C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config  \
             (값 C:\\inetpub\\php83\\php-cgi.exe)"
                .to_string()
        ]
    );
    assert!(!lines[0].contains(key), "{lines:?}");
}

/// 패키지 항목은 **판정식이 버전을 보지 않았어도 버전을** 적고, 엔진 칸 이름(`manager`)은 적지 않는다
/// (2026-11-12 · 시연 전 검토: *"기준 없는 PHP 패키지"* 줄이 `php-cli  (manager dpkg)` 로 섰다). RPM 이면
/// 공급사도 — 같은 버전 문자열을 여러 공급사가 낸다.
#[test]
fn a_package_line_shows_its_version_not_the_manager() {
    use remedy_sdk::artifact::{Evidence, EvidenceGroup, MatchedPredicate, UnconfirmedNote};
    let pred = |field: &str| MatchedPredicate {
        field: field.into(),
        op: "matches".into(),
        value: Some(serde_json::json!("x")),
    };
    let pkg = |id: &str, target: serde_json::Value| Evidence {
        id: id.into(),
        rule: "pkg_unknown".into(),
        subject: remedy_sdk::catalog::Subject::Package,
        score: None,
        target,
        captures: Default::default(),
        matched: vec![pred("manager"), pred("name")],
        label: None,
    };
    let evidence = [
        pkg(
            "e0",
            serde_json::json!({ "name": "php83", "version": "8.3.27-r0", "manager": "apk" }),
        ),
        pkg(
            "e1",
            serde_json::json!({
                "name": "php-cli", "version": "8.0.30-1.el9_2", "manager": "rpm",
                "vendor": "Rocky Enterprise Software Foundation",
            }),
        ),
    ];
    let g = EvidenceGroup {
        id: "g0".into(),
        evidence: vec!["e0".into(), "e1".into()],
        captures: Default::default(),
        verdict: false,
        excluded_reason: None,
    };
    let note = UnconfirmedNote {
        why: [("ko".to_string(), "까닭".to_string())].into(),
        groups: vec!["g0".to_string()],
        rules: vec!["pkg_unknown".to_string()],
    };
    let lines = unconfirmed_findings(&evidence, &[g], &[note], Lang::Ko, 10);
    assert_eq!(
        lines,
        vec![
            "   1. php83  (버전 8.3.27-r0)".to_string(),
            "   2. php-cli  (버전 8.0.30-1.el9_2 · 공급사 Rocky Enterprise Software Foundation)"
                .to_string(),
        ]
    );
    assert!(lines.iter().all(|l| !l.contains("manager")), "{lines:?}");
}

/// 실린 모듈로 선 프로세스 항목은 **프로세스 경로만** 적는다 — `modules` 는 그 프로세스가 실은 파일 전부의
/// 목록이라 적으면 한 줄이 JSON 목록이 된다(2026-11-12 · 다시 시작하지 않은 PHP 규칙 · 아파치 모듈 72개 실측).
#[test]
fn a_process_line_shows_only_the_matching_modules() {
    // 목록의 첫 칸은 실제처럼 실행 파일 자신이다 — 그 칸이 이름과 같다는 까닭으로 모듈 조건을 통째로
    // 빼던 길을 이 시험이 막는다.
    let lines = module_line(
        "/usr/sbin/apache2",
        &[
            "/usr/sbin/apache2",
            "/usr/lib/apache2/modules/libphp.so (deleted)",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
        ],
        r#"/libphp[0-9.]*\.so \(deleted\)""#,
    );
    assert_eq!(
        lines,
        vec![
            "   1. /usr/sbin/apache2  (모듈 /usr/lib/apache2/modules/libphp.so (deleted))"
                .to_string()
        ]
    );
}

/// Windows 의 경로는 JSON 글자에서 `\\` 다 — 룰의 정규식이 그 꼴로 적히므로, 원소를 JSON 글자로 바꿔
/// 대야 평가기가 고른 원소와 같다(Apache 에 실린 선언 밖의 PHP).
#[test]
fn a_windows_module_is_matched_in_its_json_form() {
    let lines = module_line(
        r"C:\Apache24\bin\httpd.exe",
        &[
            r"C:\Apache24\bin\httpd.exe",
            r"C:\Windows\SYSTEM32\ntdll.dll",
            r"C:\Apache24\php\php8apache2_4.dll",
            r"C:\Apache24\php\php8ts.dll",
        ],
        r#"(?i)\\\\php[578](ts)?\.dll""#,
    );
    assert_eq!(
        lines,
        vec![r"   1. C:\Apache24\bin\httpd.exe  (모듈 C:\Apache24\php\php8ts.dll)".to_string()]
    );
}

/// 확인 필요 목록의 한 줄 — `modules` 조건 하나로 선 프로세스 증거.
fn module_line(image: &str, modules: &[&str], pattern: &str) -> Vec<String> {
    use remedy_sdk::artifact::{Evidence, EvidenceGroup, MatchedPredicate, UnconfirmedNote};
    let e = Evidence {
        id: "e0".into(),
        rule: "stale_php".into(),
        subject: remedy_sdk::catalog::Subject::Process,
        score: None,
        target: serde_json::json!({
            "pid": 7,
            "image_path": image,
            "modules": modules,
        }),
        captures: Default::default(),
        matched: vec![MatchedPredicate {
            field: "modules".into(),
            op: "matches".into(),
            value: Some(serde_json::json!(pattern)),
        }],
        label: None,
    };
    let g = EvidenceGroup {
        id: "g0".into(),
        evidence: vec!["e0".into()],
        captures: Default::default(),
        verdict: false,
        excluded_reason: None,
    };
    let note = UnconfirmedNote {
        why: [("ko".to_string(), "까닭".to_string())].into(),
        groups: vec!["g0".to_string()],
        rules: vec!["stale_php".to_string()],
    };
    unconfirmed_findings(&[e], &[g], &[note], Lang::Ko, 10)
}

/// 줄 단위 설정에서 찾은 줄은 엔진 칸 이름(`line`)이 아니라 받는 사람의 낱말로 적는다 — Windows 랩에서
/// Apache 설정 줄이 `(line LoadModule …)` 로 섰다(2026-11-12).
#[test]
fn a_configuration_line_is_named_in_the_readers_words() {
    use remedy_sdk::artifact::{Evidence, EvidenceGroup, MatchedPredicate, UnconfirmedNote};
    let line = r#"LoadModule php_module "C:/inetpub/php83/php8apache2_4.dll""#;
    let e = Evidence {
        id: "e0".into(),
        rule: "apache_php".into(),
        subject: remedy_sdk::catalog::Subject::TextConfig,
        score: None,
        target: serde_json::json!({
            "path": r"C:\Apache24\conf\httpd.conf",
            "line_no": 2,
            "line": line,
        }),
        captures: Default::default(),
        matched: vec![MatchedPredicate {
            field: "line".into(),
            op: "matches".into(),
            value: Some(serde_json::json!(r"(?i)^\s*LoadModule\s+php\d*_module\s")),
        }],
        label: None,
    };
    let g = EvidenceGroup {
        id: "g0".into(),
        evidence: vec!["e0".into()],
        captures: Default::default(),
        verdict: false,
        excluded_reason: None,
    };
    let note = UnconfirmedNote {
        why: [("ko".to_string(), "까닭".to_string())].into(),
        groups: vec!["g0".to_string()],
        rules: vec!["apache_php".to_string()],
    };
    let lines = unconfirmed_findings(&[e], &[g], &[note], Lang::Ko, 10);
    assert_eq!(
        lines,
        vec![format!(r"   1. C:\Apache24\conf\httpd.conf:2  (줄 {line})")]
    );
}

/// 한 그룹에 **기계 전체를 보는 규칙**의 증거가 함께 들면, 판정 목록은 판정식이 짚는 규칙의 증거만,
/// 확인 필요 목록은 사유의 식이 짚는 규칙의 증거만 적는다 (2026-11-11 · Windows 랩: 선언한 자리의
/// 취약한 `node.exe` 와 함께 IIS 가 쓰는 선언 밖의 PHP 줄 둘이 `취약 1건` 아래에 섰다).
#[test]
fn each_list_shows_only_the_rules_its_expression_names() {
    use remedy_sdk::artifact::{Evidence, EvidenceGroup, MatchedPredicate, UnconfirmedNote};
    let pred = |field: &str| MatchedPredicate {
        field: field.into(),
        op: "matches".into(),
        value: Some(serde_json::json!("x")),
    };
    let ev = |id: &str, rule: &str, subject, target, field: &str| Evidence {
        id: id.into(),
        rule: rule.into(),
        subject,
        score: None,
        target,
        captures: Default::default(),
        matched: vec![pred(field)],
        label: None,
    };
    use remedy_sdk::catalog::Subject;
    let node = "C:\\Program Files\\nodejs\\node.exe";
    let evidence = vec![
        ev(
            "e0",
            "node_vuln",
            Subject::File,
            serde_json::json!({ "path": node }),
            "path",
        ),
        ev(
            "e1",
            "running_php",
            Subject::Process,
            serde_json::json!({ "image_path": "C:\\inetpub\\php83\\php-cgi.exe", "pid": 7 }),
            "image_path",
        ),
    ];
    let g = vec![EvidenceGroup {
        id: "g0".into(),
        evidence: vec!["e0".into(), "e1".into()],
        captures: Default::default(),
        verdict: true,
        excluded_reason: None,
    }];

    // 판정 목록 — 판정식이 짚는 `node_vuln` 의 증거만.
    let rules = vec!["node_vuln".to_string(), "brotli_vuln".to_string()];
    let vuln = check_findings(&evidence, &g, &rules, Lang::Ko, 10);
    assert_eq!(vuln, vec![format!("   1. {node}")], "{vuln:?}");
    // 규칙을 모르는 낡은 산출물은 전처럼 다 적는다.
    assert_eq!(check_findings(&evidence, &g, &[], Lang::Ko, 10).len(), 2);

    // 확인 필요 목록 — 사유의 식이 짚는 `running_php` 의 증거만. **이름에 쓴 값은 다시 적지 않는다** —
    // 프로세스의 이름이 `image_path` 다.
    let note = UnconfirmedNote {
        why: [("ko".to_string(), "까닭".to_string())].into(),
        groups: vec!["g0".to_string()],
        rules: vec!["iis_php".to_string(), "running_php".to_string()],
    };
    let review = unconfirmed_findings(&evidence, &g, &[note], Lang::Ko, 10);
    assert_eq!(
        review,
        vec!["   1. C:\\inetpub\\php83\\php-cgi.exe".to_string()],
        "{review:?}"
    );
}

#[test]
fn a_check_plugin_says_vulnerable_not_threat() {
    use remedy_sdk::artifact::ExitCode as C;
    let check = Voice::Vulnerability;

    // B-2. 점검에서 2 는 *"감염됐다"* 가 아니라 *"취약하다"* 다.
    for (code, ko_has, ko_hasnt) in [
        (C::NoThreat, "취약한 곳을 찾지 못했습니다", "위협"),
        (C::FoundNotRemediated, "취약합니다", "치료"),
        (C::IncompleteObservation, "'취약하지 않다'", "위협 없음"),
    ] {
        let ko = result_line(code, 0, Lang::Ko, check);
        assert!(ko.contains(ko_has), "{code:?}: {ko}");
        assert!(
            !ko.contains(ko_hasnt),
            "{code:?} 에 치료 어휘가 남았다: {ko}"
        );
        let en = result_line(code, 0, Lang::En, check);
        assert!(
            en.to_lowercase().contains("vulnerab"),
            "{code:?} 영어가 점검 어휘가 아니다: {en}"
        );
        assert!(
            !en.contains("threat"),
            "{code:?} 영어에 threat 가 남았다: {en}"
        );
    }

    // **치료의 문구는 한 글자도 바뀌지 않는다** — 기준선 4벌과 하네스가 그 꼴이다.
    for code in [
        C::NoThreat,
        C::Remediated,
        C::FoundNotRemediated,
        C::PartialFailure,
        C::UsageError,
        C::GuardStop,
        C::IncompleteObservation,
        C::InternalError,
    ] {
        for lang in [Lang::Ko, Lang::En] {
            assert_eq!(
                result_line(code, 3, lang, Voice::Threat),
                result_line_before_b2(code, 3, lang),
                "{code:?} {lang:?} 의 치료 문구가 바뀌었다"
            );
        }
    }

    // 점검이 쓰지 않는 코드는 치료와 같은 문자열이다 — 갈래가 셋뿐임을 고정한다.
    for code in [
        C::Remediated,
        C::PartialFailure,
        C::UsageError,
        C::GuardStop,
        C::InternalError,
    ] {
        for lang in [Lang::Ko, Lang::En] {
            assert_eq!(
                result_line(code, 3, lang, check),
                result_line(code, 3, lang, Voice::Threat),
                "{code:?} {lang:?} 가 점검에서 갈라졌다"
            );
        }
    }
}

/// 하나도 못 한 부분 실패는 '일부' 가 아니다 — 리눅스 기준선 M 이 *"일부 실패 (0건 수행 완료)"* 였다
/// (목표 remedy_시연전_안정화 A5). 종료 코드는 그대로 3 이다.
#[test]
fn a_failure_that_changed_nothing_does_not_say_partial() {
    use remedy_sdk::artifact::ExitCode as C;
    assert_eq!(
        result_line(C::PartialFailure, 0, Lang::Ko, Voice::Threat),
        "치료하지 못했습니다 (바꾼 것 없음)"
    );
    assert_eq!(
        result_line(C::PartialFailure, 1, Lang::Ko, Voice::Threat),
        "일부 실패 (1건 수행 완료)"
    );
}

/// B-2 **전**의 문자열. 치료 경로가 바뀌지 않았음을 재는 고정 사본이다 —
/// 같은 함수를 자기 자신과 견주면 아무것도 재지 못한다.
fn result_line_before_b2(code: remedy_sdk::artifact::ExitCode, done: usize, lang: Lang) -> String {
    use remedy_sdk::artifact::ExitCode as C;
    match (code, lang) {
        (C::NoThreat, Lang::Ko) => "위협이 발견되지 않았습니다.".to_string(),
        (C::NoThreat, Lang::En) => "No threat was found.".to_string(),
        (C::Remediated, Lang::Ko) => format!("위협 발견, 치료 완료 ({done}건 수행 완료)"),
        (C::Remediated, Lang::En) => format!("Threat found, treated ({done} action(s) done)"),
        (C::FoundNotRemediated, Lang::Ko) => "위협 발견, 치료하지 않았습니다.".to_string(),
        (C::FoundNotRemediated, Lang::En) => "Threat found, not treated.".to_string(),
        (C::PartialFailure, Lang::Ko) => format!("일부 실패 ({done}건 수행 완료)"),
        (C::PartialFailure, Lang::En) => format!("Partial failure ({done} action(s) done)"),
        (C::UsageError, Lang::Ko) => "입력 오류".to_string(),
        (C::UsageError, Lang::En) => "Usage error".to_string(),
        (C::GuardStop, Lang::Ko) => "안전 가드가 중단했습니다.".to_string(),
        (C::GuardStop, Lang::En) => "Stopped by a safety guard.".to_string(),
        (C::IncompleteObservation, Lang::Ko) => {
            "관측이 불완전해 '위협 없음' 을 말할 수 없습니다.".to_string()
        }
        (C::IncompleteObservation, Lang::En) => {
            "Observation incomplete: cannot declare 'no threat'.".to_string()
        }
        (C::InternalError, Lang::Ko) => "내부 오류로 멈췄습니다.".to_string(),
        (C::InternalError, Lang::En) => "Stopped by an internal error.".to_string(),
    }
}

#[test]
fn pretty_time_is_the_alyac_shape() {
    assert_eq!(
        pretty_time("2026-09-06T08:16:06Z"),
        "2026-09-06 08:16:06 UTC"
    );
    assert_eq!(pretty_time("garbage"), "garbage");
}

#[test]
fn banner_names_the_product_and_the_plugin() {
    let b = Banner {
        core_version: "1.0.0",
        plugin_name: Some("EvilAI(Locust) 제거"),
        plugin_id: Some("evilai-locust"),
        plugin_version: Some("0.1.0"),
        started_at: "2026-09-06T08:16:06Z",
        hostname: "PC-1",
        os: "windows",
    };
    let ko = render_banner(&b, Lang::Ko);
    assert!(
        ko.contains(brand::PRODUCT_KO) && ko.contains("evilai-locust 0.1.0"),
        "{ko}"
    );
    let en = render_banner(&b, Lang::En);
    assert!(
        en.contains(brand::PRODUCT_EN) && en.contains("Machine"),
        "{en}"
    );
    assert!(!en.contains("시작"), "{en}");
}

#[test]
fn closing_carries_undo_and_copyright() {
    let c = Closing {
        code: remedy_sdk::artifact::ExitCode::Remediated,
        done: 3,
        elapsed_secs: 75,
        run_id: Some("run-1"),
        quarantine: Some("q.rq"),
        journal: None,
        voice: Voice::Threat,
        state_dir: None,
        review: false,
    };
    let ko = render_closing(&c, Lang::Ko);
    assert!(ko.contains("remedy restore --run run-1"), "{ko}");
    assert!(
        ko.contains("1분 15초") && ko.contains("ESTsecurity Corp."),
        "{ko}"
    );
    // 기본 자리면 상태 폴더를 붙이지 않는다 — 무인 배포 출력이 전과 같다(I1).
    assert!(!ko.contains("--state-dir"), "{ko}");
}

/// 기본이 아닌 상태 폴더(메뉴의 `<받은 폴더>/state` · `--state-dir`)면 두 안내가 그 폴더를
/// 함께 적는다 — 빼면 그 줄을 그대로 친 사람이 종료 4 로 끝난다(2026-11-07 실측).
#[test]
fn closing_names_a_non_default_state_dir_on_both_hints() {
    let c = Closing {
        code: remedy_sdk::artifact::ExitCode::Remediated,
        done: 1,
        elapsed_secs: 1,
        run_id: Some("run-1"),
        quarantine: Some("q.rq"),
        journal: None,
        voice: Voice::Threat,
        state_dir: Some("\"C:\\remedy x\\state\""),
        review: false,
    };
    let ko = render_closing(&c, Lang::Ko);
    assert!(
        ko.contains("remedy restore --run run-1 --state-dir \"C:\\remedy x\\state\""),
        "{ko}"
    );
    assert!(
        ko.contains("remedy support-bundle --run run-1 --state-dir \"C:\\remedy x\\state\""),
        "{ko}"
    );
}

/// 되돌릴 것은 격리소에만 있다 — 프로세스 종료 · 서비스 중지만 한 회차에 `remedy restore --run` 을
/// 적으면 그 줄을 그대로 친 사람이 종료 4 로 끝난다(이슈 #166 ④ · 1.25.3). 신고 안내는 그대로 낸다.
#[test]
fn closing_offers_undo_only_when_something_was_quarantined() {
    let mut c = Closing {
        code: remedy_sdk::artifact::ExitCode::Remediated,
        done: 1,
        elapsed_secs: 1,
        run_id: Some("run-1"),
        quarantine: None,
        journal: Some("j.jsonl"),
        voice: Voice::Threat,
        state_dir: None,
        review: false,
    };
    for lang in [Lang::Ko, Lang::En] {
        let text = render_closing(&c, lang);
        assert!(!text.contains("remedy restore"), "{lang:?}\n{text}");
        assert!(
            text.contains("remedy support-bundle --run run-1"),
            "{lang:?}\n{text}"
        );
    }
    c.quarantine = Some("q.rq");
    for lang in [Lang::Ko, Lang::En] {
        let text = render_closing(&c, lang);
        assert!(
            text.contains("remedy restore --run run-1"),
            "{lang:?}\n{text}"
        );
    }
}

#[test]
fn labels_align_by_display_width_in_both_languages() {
    // 한글은 두 칸이다. 콜론이 같은 열에 오지 않으면 표가 아니다.
    let c = Closing {
        code: remedy_sdk::artifact::ExitCode::Remediated,
        done: 1,
        elapsed_secs: 1,
        run_id: Some("r"),
        quarantine: Some("q"),
        journal: Some("j"),
        voice: Voice::Threat,
        state_dir: None,
        review: false,
    };
    for lang in [Lang::Ko, Lang::En] {
        let text = render_closing(&c, lang);
        let cols: std::collections::BTreeSet<usize> = text
            .lines()
            .filter(|l| l.contains(" : "))
            .map(|l| {
                let head = &l[..l.find(" : ").unwrap()];
                super::display_width(head)
            })
            .collect();
        assert_eq!(cols.len(), 1, "{lang:?}: 콜론 열이 갈린다\n{text}");
    }
}

#[test]
fn sub_second_runs_do_not_say_zero() {
    let c = Closing {
        code: remedy_sdk::artifact::ExitCode::NoThreat,
        done: 0,
        elapsed_secs: 0,
        run_id: None,
        quarantine: None,
        journal: None,
        voice: Voice::Threat,
        state_dir: None,
        review: false,
    };
    assert!(render_closing(&c, Lang::Ko).contains("1초 미만"));
    assert!(render_closing(&c, Lang::En).contains("under 1s"));
}

// ───────────────────────────────────────── 점검 결과 항목 (2026-10-28)
//
// 점검 화면이 `취약 N건` 이라는 **수만** 내고 끝나던 자리다. 재는 것은 둘 —
// **subject 24종이 전부 이름을 낸다**(빈 줄이 나가면 사용자가 아무것도 못 한다)
// 와 **잘리는 갈래가 실제로 돈다**(안 재면 죽은 코드다).

use remedy_sdk::artifact::{Evidence, EvidenceGroup, MatchedPredicate};
use remedy_sdk::catalog::Subject;

fn ev(id: &str, subject: Subject, target: serde_json::Value) -> Evidence {
    Evidence {
        id: id.to_string(),
        rule: "r".to_string(),
        subject,
        score: None,
        target,
        captures: Default::default(),
        matched: Vec::new(),
        label: None,
    }
}

/// **규칙의 문구는 찾은 줄 바로 아래에** 한 줄로 적힌다(`detect[].label` · 2026-11-13 · 코어 1.13.0) — 화면 언어의
/// 것을. 같은 줄을 짚은 규칙들의 문구는 그 줄 아래에 함께, 같은 문구는 한 번. 문구가 없는 줄은 전과 같다.
#[test]
fn a_rule_label_is_written_under_the_line_it_found() {
    let label = |ko: &str, en: &str| -> Option<remedy_sdk::manifest::LocalizedText> {
        Some(
            [("ko", ko), ("en", en)]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    };
    let jar = serde_json::json!({"path": "/opt/app/lib/log4j-core-2.14.1.jar"});
    let mut by_name = ev("e0", Subject::File, jar.clone());
    by_name.label = label(
        "log4j-core 2.x — CVE-2021-44228",
        "log4j-core 2.x - CVE-2021-44228",
    );
    let mut by_hash = ev("e1", Subject::File, jar.clone());
    by_hash.label = by_name.label.clone();
    let mut other = ev("e2", Subject::File, jar);
    other.label = label("다른 뜻", "another meaning");
    let plain = ev(
        "e3",
        Subject::File,
        serde_json::json!({"path": "/opt/app/lib/plain.jar"}),
    );
    let evidence = [by_name, by_hash, other, plain];
    let g = [group("g0", &["e0", "e1", "e2", "e3"], true)];

    assert_eq!(
        check_findings(&evidence, &g, &[], Lang::Ko, 10),
        vec![
            "   1. /opt/app/lib/log4j-core-2.14.1.jar".to_string(),
            "      log4j-core 2.x — CVE-2021-44228".to_string(),
            "      다른 뜻".to_string(),
            "   2. /opt/app/lib/plain.jar".to_string(),
        ]
    );
    let en = check_findings(&evidence, &g, &[], Lang::En, 10);
    assert_eq!(en[1], "      log4j-core 2.x - CVE-2021-44228");
    // 접는 수는 찾은 줄의 수다 — 문구 줄은 세지 않는다.
    let cut = check_findings(&evidence, &g, &[], Lang::Ko, 1);
    assert_eq!(cut.len(), 4, "{cut:?}");
    assert!(cut[3].contains("그 외 1건"), "{cut:?}");
}

fn group(id: &str, evidence: &[&str], verdict: bool) -> EvidenceGroup {
    EvidenceGroup {
        id: id.to_string(),
        evidence: evidence.iter().map(|s| s.to_string()).collect(),
        captures: Default::default(),
        verdict,
        excluded_reason: None,
    }
}

/// **22종 전부가 이름을 낸다.** 카탈로그가 적은 식별 필드를 주면 그것이 나오고,
/// 모르는 모양을 주어도 subject 의 id 로 떨어진다 — 빈 줄은 없다.
#[test]
fn every_subject_names_its_target() {
    let cases: &[(Subject, serde_json::Value, &str)] = &[
        (
            Subject::File,
            serde_json::json!({"path": "C:\\a.exe"}),
            "C:\\a.exe",
        ),
        (
            Subject::Shortcut,
            serde_json::json!({"path": "/s.lnk"}),
            "/s.lnk",
        ),
        (
            Subject::StructuredConfig,
            serde_json::json!({"path": "/c.json"}),
            "/c.json",
        ),
        (
            Subject::TextConfig,
            serde_json::json!({"path": "/etc/x.conf", "line_no": 4}),
            "/etc/x.conf:4",
        ),
        (
            Subject::Package,
            serde_json::json!({"name": "php8.1-cli"}),
            "php8.1-cli",
        ),
        (Subject::Service, serde_json::json!({"name": "svc"}), "svc"),
        (
            Subject::FirewallRule,
            serde_json::json!({"name": "fw"}),
            "fw",
        ),
        (
            Subject::Persistence,
            serde_json::json!({"name": "Locust"}),
            "Locust",
        ),
        (
            Subject::Autorun,
            serde_json::json!({"name": "Updater"}),
            "Updater",
        ),
        (
            Subject::Process,
            serde_json::json!({"image_path": "/usr/bin/x"}),
            "/usr/bin/x",
        ),
        (
            Subject::Indicator,
            serde_json::json!({"value": "abc"}),
            "abc",
        ),
        (
            Subject::AvExclusion,
            serde_json::json!({"value": "C:\\lab"}),
            "C:\\lab",
        ),
        (
            Subject::RegistryValue,
            serde_json::json!({"hive": "HKCU", "key": "Software\\R", "name": "V"}),
            "HKCU\\Software\\R\\V",
        ),
        (
            Subject::RegistryKey,
            serde_json::json!({"hive": "HKLM", "key": "Software\\K"}),
            "HKLM\\Software\\K",
        ),
        (
            Subject::BootConfig,
            serde_json::json!({"entry": "{current}"}),
            "{current}",
        ),
        (
            Subject::HostsEntry,
            serde_json::json!({"hostnames": ["evil.test"]}),
            "evil.test",
        ),
        (
            Subject::CertStore,
            serde_json::json!({"subject": "CN=X"}),
            "CN=X",
        ),
        (
            Subject::ProxyConfig,
            serde_json::json!({"server": "1.2.3.4:8080"}),
            "1.2.3.4:8080",
        ),
        (
            Subject::BrowserExtension,
            serde_json::json!({"name": "Ext"}),
            "Ext",
        ),
        (
            Subject::UnixSocket,
            serde_json::json!({"name": "@/run/systemd/log", "inode": 7}),
            "@/run/systemd/log",
        ),
        // 디스크의 파일과 안쪽 경로를 `!/` 로 잇는다 — 둘 다 있어야 찾아간다.
        (
            Subject::ArchiveEntry,
            serde_json::json!({"archive": "/opt/app.war", "path": "WEB-INF/lib/log4j-core-2.14.1.jar"}),
            "/opt/app.war!/WEB-INF/lib/log4j-core-2.14.1.jar",
        ),
        // 지금 도는 커널은 `uname -r` 과 같은 값이 곧 찾아갈 단서다 — 그 판의 패키지를 찾는다.
        (
            Subject::Kernel,
            serde_json::json!({"release": "6.1.0-53-amd64", "build": "#1 SMP PREEMPT_DYNAMIC Debian 6.1.187-1 (2026-09-07)"}),
            "6.1.0-53-amd64",
        ),
        // 남은 폴더는 그 경로가 찾아갈 단서다(이슈 #204).
        (
            Subject::Dir,
            serde_json::json!({"path": "/opt/leftover"}),
            "/opt/leftover",
        ),
        // 펌웨어는 보드가 찾아갈 단서다 — 제조사의 고친 판 표가 보드마다인 곳이 있다(코어 1.31.0).
        (
            Subject::Firmware,
            serde_json::json!({"vendor": "American Megatrends International, LLC.", "version": "3.1a",
                "board_vendor": "Supermicro", "board_name": "X13DEi-T", "system_vendor": "Supermicro",
                "product_name": "SYS-221H-TNR"}),
            "Supermicro X13DEi-T",
        ),
    ];
    // 카탈로그의 subject 가 하나도 빠지지 않았는가 — 새 subject 를 더하고 여기를
    // 잊으면 그 subject 의 화면 이름은 아무도 재지 않는다.
    assert_eq!(cases.len(), Subject::ALL.len(), "모든 subject 를 재야 한다");
    for (s, t, want) in cases {
        assert_eq!(&evidence_label(*s, t), want, "{s:?} 의 이름이 틀렸다");
    }
    // **모르는 모양이 와도 빈 줄은 없다.** 화면의 계약이 가드와 다른 자리다.
    for (s, _, _) in cases {
        let empty = evidence_label(*s, &serde_json::json!({}));
        assert!(!empty.is_empty(), "{s:?} 가 빈 이름을 냈다");
    }
}

/// 아카이브 안의 항목은 `파일!/안쪽 경로` 로, `text` 를 맞춘 줄은 **맞은 글자만** 적는다(코어 1.11.0) — 항목
/// 내용을 통째로 적으면 `pom.properties` 넷째 줄 · `MANIFEST.MF` 수십 줄이 한 줄에 선다. 아카이브 자체를 못 읽은
/// 레코드는 안쪽 경로가 비어 파일만 이름이 되고, 못 본 까닭을 적는다.
#[test]
fn an_archive_member_shows_its_place_and_only_the_line_that_matched() {
    let pom = "#Created by Maven\r\ngroupId=org.apache.logging.log4j\r\nartifactId=log4j-core\r\nversion=2.14.1\r\n";
    let path = "WEB-INF/lib/logging.jar!/META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties";
    let mut e = ev(
        "e0",
        Subject::ArchiveEntry,
        serde_json::json!({
            "archive": "/opt/app/app.war", "path": path, "name": "pom.properties",
            "depth": 2, "size": 90, "text": pom,
        }),
    );
    e.matched = vec![
        MatchedPredicate {
            field: "path".into(),
            op: "ends_with".into(),
            value: Some(serde_json::json!("log4j-core/pom.properties")),
        },
        MatchedPredicate {
            field: "text".into(),
            op: "matches".into(),
            value: Some(serde_json::json!(
                r"(?m)^version=2\.(1[0-6]|[0-9])(\.[0-9]+)?\r?$"
            )),
        },
    ];
    let lines = check_findings(&[e], &[group("g0", &["e0"], true)], &[], Lang::Ko, 10);
    assert_eq!(
        lines,
        vec![format!(
            "   1. /opt/app/app.war!/{path}  (내용 version=2.14.1)"
        )]
    );

    let mut bad = ev(
        "e1",
        Subject::ArchiveEntry,
        serde_json::json!({"archive": "/opt/app/bad.jar", "path": "", "depth": 0, "error": "broken: directory"}),
    );
    bad.matched = vec![MatchedPredicate {
        field: "error".into(),
        op: "exists".into(),
        value: None,
    }];
    let lines = check_findings(&[bad], &[group("g1", &["e1"], true)], &[], Lang::Ko, 10);
    assert_eq!(
        lines,
        vec!["   1. /opt/app/bad.jar  (못 본 까닭 broken: directory)".to_string()]
    );
}

/// 판정이 선 그룹의 증거만 적는다 — 제외된 그룹은 화면에 올리지 않는다.
#[test]
fn only_evidence_behind_a_verdict_is_listed() {
    let e = vec![
        ev(
            "e0",
            Subject::File,
            serde_json::json!({"path": "C:\\php\\php.exe"}),
        ),
        ev(
            "e1",
            Subject::File,
            serde_json::json!({"path": "C:\\other.exe"}),
        ),
    ];
    let g = vec![group("g0", &["e0"], true), group("g1", &["e1"], false)];
    let out = check_findings(&e, &g, &[], Lang::Ko, FINDINGS_SHOWN);
    assert_eq!(out.len(), 1);
    assert!(out[0].contains("C:\\php\\php.exe"));
    assert!(!out[0].contains("other.exe"));
}

/// **찾기만 하는 위협 룰은 이름(경로)만** 적는다 — 판정을 가른 값이 내용 해시라 사람에게 뜻이
/// 없다(2026-11-08 리눅스 실측: `(sha256 4458…)`). 고르는 증거 · 중복 걸러내기는 점검과 같고,
/// 점검의 줄은 그대로다.
#[test]
fn a_threat_finding_names_only_the_thing() {
    let mut x = ev(
        "e0",
        Subject::File,
        serde_json::json!({"path": "/usr/lib64/libkeyutils.so.1.5.2", "sha256": "445810c9"}),
    );
    x.matched = vec![MatchedPredicate {
        field: "sha256".into(),
        op: "eq".into(),
        value: None,
    }];
    // 같은 레코드를 두 규칙이 짚은 모양 — 화면에는 한 번이다.
    let mut twin = ev("e1", Subject::File, x.target.clone());
    twin.matched = x.matched.clone();
    let other = ev(
        "e2",
        Subject::File,
        serde_json::json!({"path": "/usr/lib64/elsewhere.so"}),
    );
    let e = vec![x, twin, other];
    let g = vec![
        group("g0", &["e0", "e1"], true),
        group("g1", &["e2"], false),
    ];
    assert_eq!(
        threat_findings(&e, &g, Lang::Ko, FINDINGS_SHOWN),
        vec!["   1. /usr/lib64/libkeyutils.so.1.5.2".to_string()]
    );
    // **점검도 해시는 적지 않는다**(2026-11-09) — 공식 빌드 해시로 판정하는 점검 룰에서 64자리 값이
    // 경로 뒤에 찍혔다. 판처럼 사람이 읽는 값은 그대로 적는다(`the_value_that_decided_it_is_shown`).
    assert_eq!(
        check_findings(&e, &g, &[], Lang::Ko, FINDINGS_SHOWN),
        vec!["   1. /usr/lib64/libkeyutils.so.1.5.2".to_string()]
    );
}

/// **판정을 가른 값을 함께 적는다** — 이름만으로는 "왜" 가 없다.
#[test]
fn the_value_that_decided_it_is_shown() {
    let mut x = ev(
        "e0",
        Subject::File,
        serde_json::json!({"path": "C:\\php\\php.exe", "version": "8.2.35"}),
    );
    x.matched = vec![
        MatchedPredicate {
            field: "path".into(),
            op: "ends_with".into(),
            value: None,
        },
        MatchedPredicate {
            field: "version".into(),
            op: "version_lt".into(),
            value: None,
        },
    ];
    let out = check_findings(
        &[x],
        &[group("g0", &["e0"], true)],
        &[],
        Lang::Ko,
        FINDINGS_SHOWN,
    );
    assert!(
        out[0].contains("버전 8.2.35"),
        "관측된 판이 없다: {}",
        out[0]
    );
    // 이름에 이미 쓴 `path` 는 괄호 안에 되풀이하지 않는다.
    assert_eq!(out[0].matches("C:\\php\\php.exe").count(), 1);
    // **엔진 필드 이름을 늘어놓지 않는다** — 판이 맞았으면 판 하나다.
    assert!(
        !out[0].contains("version_lt"),
        "엔진 낱말이 샜다: {}",
        out[0]
    );
    assert!(!out[0].contains("path"), "필드 이름이 샜다: {}", out[0]);
}

/// 지금 도는 커널의 줄은 판 대조에 쓴 칸을 **받는 사람의 낱말로** 적는다(코어 1.28.0) — 칸 이름 그대로면
/// `6.1.0-53-amd64  (build #1 SMP …)` 로 선다(가이드 예제를 지어낸 관측에 돌린 evaluate). 영어 화면은 칸
/// 이름 그대로다. `release` 는 이름과 같아 괄호에 되풀이하지 않는다.
#[test]
fn a_running_kernel_line_names_its_field_in_the_readers_words() {
    let kernel = |id: &str, field: &str, release: &str, noarch: &str, build: &str, sig: &str| {
        let mut e = ev(
            id,
            Subject::Kernel,
            serde_json::json!({
                "release": release, "build": build, "release_noarch": noarch, "signature": sig,
            }),
        );
        e.matched = vec![MatchedPredicate {
            field: field.into(),
            op: "contains".into(),
            value: None,
        }];
        e
    };
    let deb = "#1 SMP PREEMPT_DYNAMIC Debian 6.1.187-1 (2026-09-07)";
    let ub = "#49-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov  4 02:06:24 UTC 2024";
    let sig = "Ubuntu 6.8.0-49.49-generic 6.8.12";
    let el = "5.14.0-503.23.1.el9_5";
    let e = vec![
        kernel("e0", "build", "6.1.0-53-amd64", "6.1.0-53-amd64", deb, ""),
        kernel(
            "e1",
            "signature",
            "6.8.0-49-generic",
            "6.8.0-49-generic",
            ub,
            sig,
        ),
        kernel(
            "e2",
            "release_noarch",
            &format!("{el}.x86_64"),
            el,
            "#1 SMP",
            "",
        ),
        kernel(
            "e3",
            "release",
            "6.12.48+deb13-amd64",
            "6.12.48+deb13-amd64",
            "#1",
            "",
        ),
    ];
    let g = [group("g0", &["e0", "e1", "e2", "e3"], true)];
    assert_eq!(
        check_findings(&e, &g, &[], Lang::Ko, FINDINGS_SHOWN),
        vec![
            format!("   1. 6.1.0-53-amd64  (빌드 {deb})"),
            format!("   2. 6.8.0-49-generic  (Ubuntu 버전 표시 {sig})"),
            format!("   3. {el}.x86_64  (커널 버전 {el})"),
            "   4. 6.12.48+deb13-amd64".to_string(),
        ]
    );
    assert_eq!(
        check_findings(&e, &g, &[], Lang::En, FINDINGS_SHOWN),
        vec![
            format!("   1. 6.1.0-53-amd64  (build {deb})"),
            format!("   2. 6.8.0-49-generic  (signature {sig})"),
            format!("   3. {el}.x86_64  (release_noarch {el})"),
            "   4. 6.12.48+deb13-amd64".to_string(),
        ]
    );
}

/// 펌웨어의 줄은 **판정에 쓴 칸이 무엇이든** 펌웨어 · 버전 · 날짜 · 네트워크 부팅을 적는다(코어 1.31.0) — 확인 필요를
/// 받은 사람은 그 보드 · 그 판으로 제조사 공지를 찾고, 쓰지 않는 네트워크 부팅을 끈다. 보드를 내지 않는 OVMF 는 시스템
/// 이름이 이름이고, 빈 칸은 괄호에서 빠진다.
#[test]
fn a_firmware_line_shows_version_date_and_network_boot() {
    let fw = |id: &str, field: &str, t: serde_json::Value| {
        let mut e = ev(id, Subject::Firmware, t);
        e.matched = vec![MatchedPredicate {
            field: field.into(),
            op: "equals".into(),
            value: None,
        }];
        e
    };
    let e = vec![
        fw(
            "e0",
            "board_vendor",
            serde_json::json!({"vendor": "American Megatrends International, LLC.", "version": "3.1a",
                "date": "05/14/2026", "board_vendor": "Supermicro", "board_name": "X13DEi-T",
                "system_vendor": "Supermicro", "product_name": "SYS-221H-TNR", "boot_mode": "uefi",
                "network_boot": "yes"}),
        ),
        fw(
            "e1",
            "vendor",
            serde_json::json!({"vendor": "EFI Development Kit II / OVMF", "version": "0.0.0",
                "date": "02/06/2015", "board_vendor": "", "board_name": "", "system_vendor": "QEMU",
                "product_name": "Standard PC (Q35 + ICH9, 2009)", "boot_mode": "uefi", "network_boot": "no"}),
        ),
        fw(
            "e2",
            "vendor",
            serde_json::json!({"vendor": "Phoenix Technologies LTD", "version": "6.00", "date": "",
                "board_vendor": "Intel Corporation", "board_name": "440BX Desktop Reference Platform",
                "boot_mode": "bios", "network_boot": "unknown"}),
        ),
        // 보드 공급사만 있고 보드 이름이 비었다 — 공급사 이름 하나로 끝내지 않고 시스템 모델로 이름 짓는다.
        fw(
            "e3",
            "vendor",
            serde_json::json!({"vendor": "Dell Inc.", "version": "2.3.5", "date": "",
                "board_vendor": "Dell Inc.", "board_name": "", "system_vendor": "Dell Inc.",
                "product_name": "PowerEdge R760", "boot_mode": "uefi", "network_boot": "no"}),
        ),
        // 시스템 모델이 보드와 같다(일반 보드에서 흔하다) — 괄호에 두 번 적지 않는다.
        fw(
            "e4",
            "vendor",
            serde_json::json!({"vendor": "American Megatrends Inc.", "version": "F65", "date": "",
                "board_vendor": "Gigabyte Technology Co., Ltd.", "board_name": "B450M DS3H",
                "system_vendor": "Gigabyte Technology Co., Ltd.", "product_name": "B450M DS3H",
                "boot_mode": "uefi", "network_boot": "no"}),
        ),
    ];
    let g = [group("g0", &["e0", "e1", "e2", "e3", "e4"], true)];
    assert_eq!(
        check_findings(&e, &g, &[], Lang::Ko, FINDINGS_SHOWN),
        vec![
            "   1. Supermicro X13DEi-T  (시스템 Supermicro SYS-221H-TNR · 펌웨어 American Megatrends International, LLC. 3.1a · 날짜 05/14/2026 · 네트워크 부팅 있음)",
            "   2. QEMU Standard PC (Q35 + ICH9, 2009)  (펌웨어 EFI Development Kit II / OVMF 0.0.0 · 날짜 02/06/2015 · 네트워크 부팅 없음)",
            "   3. Intel Corporation 440BX Desktop Reference Platform  (펌웨어 Phoenix Technologies LTD 6.00 · 네트워크 부팅 확인 못 함)",
            "   4. Dell Inc. PowerEdge R760  (펌웨어 Dell Inc. 2.3.5 · 네트워크 부팅 없음)",
            "   5. Gigabyte Technology Co., Ltd. B450M DS3H  (펌웨어 American Megatrends Inc. F65 · 네트워크 부팅 없음)",
        ]
    );
    assert_eq!(
        check_findings(&e, &g, &[], Lang::En, FINDINGS_SHOWN)[0],
        "   1. Supermicro X13DEi-T  (system Supermicro SYS-221H-TNR · firmware American Megatrends International, LLC. 3.1a · date 05/14/2026 · network boot yes)"
    );
}

/// **잘리는 갈래가 실제로 돈다.** 재지 않으면 죽은 코드다.
#[test]
fn the_overflow_line_appears_and_verbose_shows_all() {
    let n = FINDINGS_SHOWN + 3;
    let e: Vec<Evidence> = (0..n)
        .map(|i| {
            ev(
                &format!("e{i}"),
                Subject::File,
                serde_json::json!({"path": format!("/f{i}")}),
            )
        })
        .collect();
    let ids: Vec<String> = (0..n).map(|i| format!("e{i}")).collect();
    let g = vec![EvidenceGroup {
        id: "g0".into(),
        evidence: ids,
        captures: Default::default(),
        verdict: true,
        excluded_reason: None,
    }];
    let cut = check_findings(&e, &g, &[], Lang::Ko, FINDINGS_SHOWN);
    assert_eq!(cut.len(), FINDINGS_SHOWN + 1, "접은 줄이 없다");
    assert!(cut.last().unwrap().contains("그 외 3건"));
    assert!(cut.last().unwrap().contains("--verbose"));

    let all = check_findings(&e, &g, &[], Lang::Ko, usize::MAX);
    assert_eq!(all.len(), n, "--verbose 가 전부 보이지 않는다");
    assert!(!all.last().unwrap().contains("그 외"));

    let en = check_findings(&e, &g, &[], Lang::En, FINDINGS_SHOWN);
    assert!(en.last().unwrap().contains("and 3 more"));
}

/// **룰 둘이 같은 것을 짚으면 한 번만 적는다** (2026-10-28 리눅스 실측).
///
/// 같은 패키지 넷이 화면에 **두 번** 늘어섰다. 사용자가 볼 것은 *"무엇이
/// 취약한가"* 이지 *"룰이 몇 개 맞았는가"* 가 아니다 — 뒤의 수는 윗줄의
/// `흔적 N건` 이 이미 말한다. 다만 **적히는 값이 다르면 다른 줄로 남는다.**
#[test]
fn the_same_finding_is_listed_once() {
    let same = |id: &str| ev("x", Subject::Package, serde_json::json!({"name": id}));
    let mut a = same("php8.1-cli");
    a.id = "e0".into();
    let mut b = same("php8.1-cli");
    b.id = "e1".into();
    let mut c = ev(
        "e2",
        Subject::Package,
        serde_json::json!({"name": "php8.1-common"}),
    );
    c.id = "e2".into();
    let g = vec![group("g0", &["e0", "e1", "e2"], true)];
    let out = check_findings(&[a, b, c], &g, &[], Lang::Ko, FINDINGS_SHOWN);
    assert_eq!(out.len(), 2, "중복이 남았다: {out:?}");
    assert!(out[0].contains("php8.1-cli"));
    assert!(out[1].contains("php8.1-common"));

    // 값이 다르면 남는다 — 같은 파일의 다른 판은 다른 사실이다.
    let mut v1 = ev(
        "e0",
        Subject::File,
        serde_json::json!({"path": "/x", "version": "1.0"}),
    );
    v1.matched = vec![MatchedPredicate {
        field: "version".into(),
        op: "version_lt".into(),
        value: None,
    }];
    let mut v2 = ev(
        "e1",
        Subject::File,
        serde_json::json!({"path": "/x", "version": "2.0"}),
    );
    v2.matched = v1.matched.clone();
    let out2 = check_findings(
        &[v1, v2],
        &[group("g0", &["e0", "e1"], true)],
        &[],
        Lang::Ko,
        FINDINGS_SHOWN,
    );
    assert_eq!(out2.len(), 2, "다른 값을 접었다: {out2:?}");
}

/// 그룹이 비어 있는 플러그인도 있다 — 그때는 흔적을 그대로 쓴다.
#[test]
fn no_groups_falls_back_to_evidence() {
    let e = vec![ev(
        "e0",
        Subject::Package,
        serde_json::json!({"name": "php8.1-cli"}),
    )];
    let out = check_findings(&e, &[], &[], Lang::Ko, FINDINGS_SHOWN);
    assert_eq!(out.len(), 1);
    assert!(out[0].contains("php8.1-cli"));
}

/// 결론 줄이 **JSON 을 가리키지 않는다** (기준 3) — 점검의 묶음마다.
#[test]
fn the_check_verdict_line_no_longer_sends_people_to_json() {
    for voice in [Voice::Vulnerability, Voice::Adoption] {
        for lang in [Lang::Ko, Lang::En] {
            let s = result_line(
                remedy_sdk::artifact::ExitCode::FoundNotRemediated,
                0,
                lang,
                voice,
            );
            assert!(!s.contains("scan.json"), "아직 JSON 을 가리킨다: {s}");
        }
    }
}

// ───────────────────────────────────────── 판정 낱말 묶음 (`terms` · 코어 1.32.0)
//
// 재는 것은 셋 — **칸이 없는 점검 룰의 화면이 한 글자도 바뀌지 않았다**(옛 판의 리터럴 사본과 견준다), **adoption
// 의 문장이 정한 그대로다**, **묶음이 판정 낱말 밖의 줄을 건드리지 않는다**.

/// 1.31.0 의 점검 문장 열 짝(ko, en) — `git show v1.31.0:` 의 세 파일에서 **글자 그대로 옮긴 고정 사본**이다:
/// 결과 줄 셋 · 확인 필요 줄(`crates/remedy-report/src/lib.rs`), `주의` 머리(`crates/remedy-cli/src/main.rs`),
/// `verify` 다섯(`crates/remedy-cli/src/recheck.rs`). 표를 표 자신과 견주면 아무것도 재지 못한다 —
/// [`result_line_before_b2`] 와 같은 까닭이다. 차례는 [`CheckWords`] 의 칸 차례(판정 칸 낱말은 [`tally_before_terms`]).
const CHECK_WORDS_BEFORE_TERMS: [(&str, &str); 10] = [
    ("취약한 곳을 찾지 못했습니다.", "No vulnerability was found."),
    (
        "취약합니다. 위에 적은 항목을 확인하십시오.",
        "Vulnerable. Review the items listed above.",
    ),
    (
        "다 보지 못해 '취약하지 않다' 를 말할 수 없습니다.",
        "Observation incomplete: cannot declare 'not vulnerable'.",
    ),
    (
        "확인이 필요합니다. 위에 적은 항목은 '취약하지 않다' 를 가릴 근거가 없습니다.",
        "Review needed: there is no basis to call the items listed above not vulnerable.",
    ),
    (
        "아래 까닭으로 '취약하지 않다' 고 판단할 수 없습니다:",
        "'not vulnerable' cannot be concluded, for these reasons:",
    ),
    (
        "다시 점검했습니다. 취약한 곳을 찾지 못했습니다.",
        "Re-checked: no vulnerability was found.",
    ),
    (
        "취약 판정은 서지 않으나 원래 근거의 일부가 남아 있습니다.",
        "No vulnerability verdict stands, but some of the original evidence remains.",
    ),
    (
        "여전히 취약합니다. 같은 룰이 다시 판정했습니다.",
        "Still vulnerable. The same rule reports it again.",
    ),
    (
        "다시 점검했습니다. 판정은 서지 않았지만 위에 적은 항목은 '취약하지 않다' 를 가릴 근거가 없습니다.",
        "Re-checked: no verdict stands, but there is no basis to call the items listed above not vulnerable.",
    ),
    (
        "점검을 마치지 못했습니다. 판정은 서지 않았지만 다 보지 못해 '취약하지 않다' 를 말할 수 없습니다.",
        "The check could not be completed. No verdict stands, but not everything could be seen, so 'not vulnerable' cannot be declared.",
    ),
];

/// 1.31.0 의 요약 줄 판정 칸(`crates/remedy-cli/src/main.rs` 의 `report_scan`) — 옮긴 고정 사본.
fn tally_before_terms(n: usize, lang: Lang) -> String {
    match lang {
        Lang::Ko => format!("취약 {}건", n),
        Lang::En => format!("{} vulnerable", n),
    }
}

#[test]
fn vulnerability_words_did_not_move() {
    use remedy_sdk::artifact::ExitCode as C;
    let w = &VULNERABILITY;
    let now = [
        w.clean,
        w.found,
        w.incomplete,
        w.review,
        w.cannot_conclude,
        w.verify_clean,
        w.verify_partial,
        w.verify_recurred,
        w.verify_review,
        w.verify_incomplete,
    ];
    for (i, (got, want)) in now.iter().zip(CHECK_WORDS_BEFORE_TERMS).enumerate() {
        assert_eq!(*got, want, "{i}번째 칸의 글자가 바뀌었다");
    }
    for n in [0, 1, 12] {
        for lang in [Lang::Ko, Lang::En] {
            assert_eq!(
                w.count(n, lang),
                tally_before_terms(n, lang),
                "{n} {lang:?}"
            );
        }
    }
    // 결과 줄 함수가 칸 없는 점검 룰에 내는 줄도 옛 문장 그대로다 — 종류만 가진 자리(`From`)도 같은 칸에 닿는다.
    let [clean, found, incomplete, review, ..] = CHECK_WORDS_BEFORE_TERMS;
    for voice in [
        Voice::Vulnerability,
        Voice::from(Some(remedy_sdk::manifest::PluginKind::Check)),
    ] {
        for lang in [Lang::Ko, Lang::En] {
            for (code, want) in [
                (C::NoThreat, clean),
                (C::FoundNotRemediated, found),
                (C::IncompleteObservation, incomplete),
            ] {
                assert_eq!(result_line(code, 0, lang, voice), lang.t(want.0, want.1));
            }
            assert_eq!(
                result_line_for(C::IncompleteObservation, 0, lang, voice, true),
                lang.t(review.0, review.1)
            );
            assert_eq!(review_line(lang), lang.t(review.0, review.1));
        }
    }
}

/// adoption 묶음의 열 짝(ko, en) — 확정한 문장(2026-12-04)을 **글자 그대로 옮긴 고정 사본**이다. 표를 표 자신과
/// 견주면 아무것도 재지 못한다([`CHECK_WORDS_BEFORE_TERMS`] 와 같은 까닭). 차례도 그 표와 같다(판정 칸 낱말은
/// `count` 로 따로 견준다).
const ADOPTION_WORDS_FIXED: [(&str, &str); 10] = [
    ("미적용 항목을 찾지 못했습니다.", "No unapplied item was found."),
    (
        "미적용 항목이 있습니다. 위에 적은 항목을 확인하십시오.",
        "Some items are not applied. Review the items listed above.",
    ),
    (
        "다 보지 못해 '미적용 항목이 없다' 를 말할 수 없습니다.",
        "Observation incomplete: cannot declare 'no unapplied item'.",
    ),
    (
        "확인이 필요합니다. 위에 적은 항목은 적용 여부를 가릴 근거가 없습니다.",
        "Review needed: there is no basis to tell whether the items listed above are applied.",
    ),
    (
        "아래 까닭으로 '미적용 항목이 없다' 고 판단할 수 없습니다:",
        "'no unapplied item' cannot be concluded, for these reasons:",
    ),
    (
        "다시 점검했습니다. 미적용 항목을 찾지 못했습니다.",
        "Re-checked: no unapplied item was found.",
    ),
    (
        "미적용 판정은 서지 않으나 원래 근거의 일부가 남아 있습니다.",
        "No 'not applied' verdict stands, but some of the original evidence remains.",
    ),
    (
        "여전히 미적용 항목이 있습니다. 같은 룰이 다시 판정했습니다.",
        "Some items are still not applied. The same rule reports it again.",
    ),
    (
        "다시 점검했습니다. 판정은 서지 않았지만 위에 적은 항목은 적용 여부를 가릴 근거가 없습니다.",
        "Re-checked: no verdict stands, but there is no basis to tell whether the items listed above are applied.",
    ),
    (
        "점검을 마치지 못했습니다. 판정은 서지 않았지만 다 보지 못해 '미적용 항목이 없다' 를 말할 수 없습니다.",
        "The check could not be completed. No verdict stands, but not everything could be seen, so 'no unapplied item' cannot be declared.",
    ),
];

#[test]
fn adoption_words_are_fixed() {
    use remedy_sdk::artifact::ExitCode as C;
    let w = &ADOPTION;
    let now = [
        w.clean,
        w.found,
        w.incomplete,
        w.review,
        w.cannot_conclude,
        w.verify_clean,
        w.verify_partial,
        w.verify_recurred,
        w.verify_review,
        w.verify_incomplete,
    ];
    for (i, (got, want)) in now.iter().zip(ADOPTION_WORDS_FIXED).enumerate() {
        assert_eq!(*got, want, "{i}번째 칸의 글자가 정한 문장과 다르다");
    }
    // 결과 줄 함수도 그 칸에 닿는다.
    let a = Voice::Adoption;
    let [clean, found, incomplete, review, ..] = ADOPTION_WORDS_FIXED;
    for (code, is_review, (ko, en)) in [
        (C::NoThreat, false, clean),
        (C::FoundNotRemediated, false, found),
        (C::IncompleteObservation, false, incomplete),
        (C::IncompleteObservation, true, review),
    ] {
        assert_eq!(result_line_for(code, 0, Lang::Ko, a, is_review), ko);
        assert_eq!(result_line_for(code, 0, Lang::En, a, is_review), en);
    }
    assert_eq!(ADOPTION.count(1, Lang::Ko), "미적용 1건");
    assert_eq!(ADOPTION.count(1, Lang::En), "1 not applied");
    // 묶음의 어느 칸에도 기본 묶음 · 치료의 낱말이 남지 않는다.
    for (ko, en) in [
        w.clean,
        w.found,
        w.incomplete,
        w.review,
        w.tally,
        w.cannot_conclude,
        w.verify_clean,
        w.verify_partial,
        w.verify_recurred,
        w.verify_review,
        w.verify_incomplete,
    ] {
        for s in [ko, en] {
            let low = s.to_lowercase();
            for bad in ["취약", "vulnerab", "위협", "threat"] {
                assert!(!low.contains(bad), "{bad} 가 남았다: {s}");
            }
        }
        assert!(ko.chars().any(|c| ('가'..='힣').contains(&c)), "{ko}");
        assert!(!en.chars().any(|c| ('가'..='힣').contains(&c)), "{en}");
    }
}

#[test]
fn adoption_does_not_touch_other_codes() {
    use remedy_sdk::artifact::ExitCode as C;
    for code in [
        C::Remediated,
        C::PartialFailure,
        C::UsageError,
        C::GuardStop,
        C::InternalError,
    ] {
        for done in [0, 3] {
            for lang in [Lang::Ko, Lang::En] {
                let threat = result_line(code, done, lang, Voice::Threat);
                for voice in [Voice::Vulnerability, Voice::Adoption] {
                    assert_eq!(
                        result_line(code, done, lang, voice),
                        threat,
                        "{code:?} {voice:?}"
                    );
                    assert_eq!(
                        result_line_for(code, done, lang, voice, true),
                        threat,
                        "{code:?} {voice:?}"
                    );
                }
            }
        }
    }
    // 치료의 6 은 `review` 를 보지 않는다 — 묶음이 없는 자리다.
    for lang in [Lang::Ko, Lang::En] {
        assert_eq!(
            result_line_for(C::IncompleteObservation, 0, lang, Voice::Threat, true),
            result_line_before_b2(C::IncompleteObservation, 0, lang)
        );
    }
}

#[test]
fn voice_of() {
    use remedy_sdk::manifest::{PluginKind, PluginManifest};
    let manifest = |extra: serde_json::Value| -> PluginManifest {
        let mut m = serde_json::json!({
            "schema_version": 1, "id": "t", "version": "1.0.0", "min_core": "1.32.0",
            "platforms": ["linux"], "name": { "en": "t" },
            "scan_roots": [], "subjects": [], "detect": []
        });
        for (k, v) in extra.as_object().expect("객체") {
            m[k] = v.clone();
        }
        serde_json::from_value(m).expect("매니페스트")
    };
    for (extra, want) in [
        (serde_json::json!({}), Voice::Threat),
        (serde_json::json!({ "kind": "check" }), Voice::Vulnerability),
        (
            serde_json::json!({ "kind": "check", "terms": "adoption" }),
            Voice::Adoption,
        ),
        (serde_json::json!({ "kind": "data" }), Voice::Threat),
    ] {
        assert_eq!(Voice::of(&manifest(extra.clone())), want, "{extra}");
    }
    // 판정 규칙이 보는 종류는 묶음과 상관없이 점검이다.
    assert_eq!(Voice::Threat.kind(), None);
    assert_eq!(Voice::Vulnerability.kind(), Some(PluginKind::Check));
    assert_eq!(Voice::Adoption.kind(), Some(PluginKind::Check));
    assert_eq!(Voice::from(None), Voice::Threat);
    assert_eq!(Voice::from(Some(PluginKind::Data)), Voice::Threat);
    assert_eq!(Voice::from(Some(PluginKind::Check)), Voice::Vulnerability);
    // 점검 묶음은 전부 `CHECK_WORDS` 에 있다 — 화면의 역할 색이 그 목록을 돈다.
    assert!(Voice::Threat.check().is_none());
    for v in [Voice::Vulnerability, Voice::Adoption] {
        let w = v.check().expect("점검 묶음");
        assert!(CHECK_WORDS.iter().any(|c| **c == *w), "{v:?}");
    }
    assert_ne!(VULNERABILITY, ADOPTION);
}

#[test]
fn closing_uses_the_voice() {
    use remedy_sdk::artifact::ExitCode as C;
    for (code, review, ko, en) in [
        (C::NoThreat, false, ADOPTION.clean.0, ADOPTION.clean.1),
        (
            C::FoundNotRemediated,
            false,
            ADOPTION.found.0,
            ADOPTION.found.1,
        ),
        (
            C::IncompleteObservation,
            true,
            ADOPTION.review.0,
            ADOPTION.review.1,
        ),
        (
            C::IncompleteObservation,
            false,
            ADOPTION.incomplete.0,
            ADOPTION.incomplete.1,
        ),
    ] {
        let c = Closing {
            code,
            done: 0,
            elapsed_secs: 1,
            run_id: None,
            quarantine: None,
            journal: None,
            voice: Voice::Adoption,
            state_dir: None,
            review,
        };
        for (lang, want) in [(Lang::Ko, ko), (Lang::En, en)] {
            for text in [render_closing(&c, lang), render_closing_brief(&c, lang)] {
                assert!(text.contains(want), "{code:?} {lang:?}\n{text}");
                assert!(!text.contains("취약"), "{text}");
                assert!(!text.to_lowercase().contains("vulnerab"), "{text}");
            }
        }
        // 메뉴의 결과 한 줄은 `결과` 로 시작한다 — 화면의 역할 색이 그 머리로 줄을 고른다.
        assert!(render_closing_brief(&c, Lang::Ko).starts_with("결과"));
    }
}

#[test]
fn every_bundle_keeps_warn_markers() {
    // 다 보지 못한 6 의 결과 줄은 화면의 역할 색이 `다 보지 못해` · `incomplete` 로 주의를 칠한다 — 묶음이 그
    // 낱말을 빠뜨리면 6 이 색 없이 나간다.
    for w in CHECK_WORDS {
        assert!(
            w.incomplete.0.contains("다 보지 못해"),
            "{}",
            w.incomplete.0
        );
        assert!(w.incomplete.1.contains("incomplete"), "{}", w.incomplete.1);
        assert!(
            w.verify_incomplete.0.contains("다 보지 못해"),
            "{}",
            w.verify_incomplete.0
        );
    }
}

/// **기록의 이진 값 표기는 영어 화면에서 꼬리만 영어로** 옮긴다(목표 remedy_언어통일_콘솔안내 L4 · 2026-12-09) —
/// 수집기는 상한을 넘은 레지스트리 이진 값의 바이트 대신 `<binary N bytes, 상한 초과>` 를 적고, 결과 줄은 판정을
/// 가른 값을 함께 적는다. 한국어 줄과 기록은 그대로다.
#[test]
fn an_over_cap_binary_value_is_shown_in_the_screen_language() {
    let over_cap = remedy_sdk::artifact::binary_placeholder(307_200, true);
    let mut e = ev(
        "e0",
        Subject::RegistryValue,
        serde_json::json!({
            "hive": "HKLM", "key": "SOFTWARE\\App", "name": "Blob", "type": "REG_BINARY", "data": over_cap,
        }),
    );
    e.matched = vec![MatchedPredicate {
        field: "data".into(),
        op: "matches".into(),
        value: Some(serde_json::json!("binary")),
    }];
    let g = EvidenceGroup {
        id: "g0".into(),
        evidence: vec!["e0".into()],
        captures: Default::default(),
        verdict: true,
        excluded_reason: None,
    };
    let ko = check_findings(
        std::slice::from_ref(&e),
        std::slice::from_ref(&g),
        &[],
        Lang::Ko,
        10,
    );
    let en = check_findings(&[e], &[g], &[], Lang::En, 10);
    assert_eq!(ko.len(), 1, "{ko:?}");
    assert!(
        ko[0].ends_with("(값 <binary 307200 bytes, 상한 초과>)"),
        "{ko:?}"
    );
    assert_eq!(en.len(), 1, "{en:?}");
    assert!(
        en[0].ends_with("(value <binary 307200 bytes, over the cap>)"),
        "{en:?}"
    );
    assert!(
        !en[0]
            .chars()
            .any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c)),
        "영어 화면에 한글이 있다: {en:?}"
    );
}
