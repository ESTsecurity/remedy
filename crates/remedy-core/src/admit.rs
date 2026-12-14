//! 실행 전 다시 검사 — 계획을 **누가 만들었든** 이 기계의 보호 목록과 상한을 다시 댄다.
//!
//! 실행기는 계획 파일을 받는다(`apply --plan` · `resume` · 메뉴의 두 길). 실행하는 쪽은 계획을
//! 누가 만들었든 **계획 파일과 이 기계만으로 확인되는 것**을 파괴 전에 다시 댄다. 다시 대는
//! 것은 셋이다:
//!
//! 1. 봉투 — 종류가 계획인가, `run_id` 가 계획기가 만드는 이름 꼴(영문자 · 숫자 · `-` · `_`)인가,
//!    `seq` 가 1 부터 n 까지 한 번씩인가(저널 이어받기의 열쇠다), `resume` 이면 이어받을 회차와
//!    같은 계획인가.
//! 2. 상한의 부등식(`Limits::check`).
//! 3. 동작마다 계획 단계와 **같은 검사**(`remedy_plan::guard::recheck`) — 보호 목록은 계획에 적힌
//!    기계가 아니라 **이 기계**의 것이다.
//!
//! 걸리면 계획 전체를 받지 않는다. 부르는 쪽은 잠금 · 저널 · 계획 저장 · 격리소 · 복원 지점 ·
//! 자동실행 예약보다 **앞에서** 부른다 — 아무것도 쓰지 않고 멈춘다.

use crate::pipeline::PipelineError;
use remedy_plan::guard::{self, Recheck};
use remedy_plan::{Limits, Violation};
use remedy_sdk::artifact::{ArtifactKind, PlanEnvelope};

/// `run_id` 의 길이 상한. 계획기의 꼴(`run-<초>-<hex>-<hex>`)은 서른 자 안쪽이다.
pub const RUN_ID_MAX: usize = 64;

/// 이 `run_id` 를 이름으로 쓸 수 없으면 그 까닭(두 언어 · 합쇼체).
///
/// **영문자 · 숫자 · `-` · `_` 만, 1 자 이상 [`RUN_ID_MAX`] 자 이하.** 계획기가 만드는 값
/// (`RunMeta::now`)은 늘 이 안이다 — 이 꼴 밖의 `run_id` 는 계획기가 만든 계획이 아니다.
/// `--run` 을 받는 명령(`restore` · `verify` · `resume` · `support-bundle`)도 같은 함수로 본다.
pub fn run_id_problem(run_id: &str) -> Option<String> {
    let lang = remedy_sdk::i18n::current();
    let n = run_id.chars().count();
    if n > RUN_ID_MAX {
        return Some(lang.pick(
            format!("run_id 가 {n}자입니다 — {RUN_ID_MAX}자 이하여야 합니다"),
            format!("run_id is {n} characters long — it must be at most {RUN_ID_MAX}"),
        ));
    }
    let fine = !run_id.is_empty()
        && run_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if fine {
        return None;
    }
    Some(lang.pick(
        format!(
            "run_id {run_id:?} 는 이름으로 쓸 수 없는 모양입니다 — 영문자 · 숫자 · '-' · '_' 로 된 \
             1~{RUN_ID_MAX}자여야 합니다"
        ),
        format!(
            "run_id {run_id:?} cannot be used as a name — it must be 1 to {RUN_ID_MAX} letters, \
             digits, '-' or '_'"
        ),
    ))
}

/// 실행 전 다시 검사가 받는 것.
pub struct Admission<'a> {
    /// 이 실행의 상한 — 같은 실행이 계획을 만들었으면 그때의 값, 아니면 `--config` 나 기본값.
    pub limits: &'a Limits,
    /// 읽기 상한 — 부르는 쪽이 고른 자리(같은 실행의 검사 · `--plugin` 룰 · 계획에 실린 값)의 값이다. `None` 이나
    /// 빈 목록이면 **알 수 없는 것**이고, 상한을 대야 하는 동작([`guard::needs_read_ceiling`])마다 G6 로 막는다.
    pub scan_roots: Option<&'a [String]>,
    /// `resume` 이 이어받을 회차 이름. 저장된 계획의 `run_id` 가 이것과 같아야 한다.
    pub expect_run: Option<&'a str>,
}

/// 이 계획을 이 기계에서 수행해도 되는가. 받지 않으면 까닭을 **모두** 모아 돌려준다.
///
/// 봉투 모양이 틀리면 [`PipelineError::Envelope`](종료 4 — 입력 오류), 이 기계의 보호 목록 ·
/// 상한에 걸리거나 이어받을 회차와 다른 계획이면 [`PipelineError::Admit`](종료 5)이다.
pub fn admit(plan: &PlanEnvelope, a: &Admission) -> Result<(), PipelineError> {
    let shape = envelope_problems(plan);
    if !shape.is_empty() {
        return Err(PipelineError::Envelope(shape));
    }
    a.limits
        .check()
        .map_err(|e| PipelineError::Plan(remedy_plan::PlanError::LimitConfig(e)))?;

    let mut v = Vec::new();
    if let Some(expect) = a.expect_run {
        if expect != plan.run_id {
            v.push(Violation {
                gate: "G3",
                seq: None,
                message: remedy_sdk::i18n::current().pick(
                    format!(
                        "이어받을 실행은 {expect:?} 인데 저장된 계획의 run_id 는 {:?} 입니다",
                        plan.run_id
                    ),
                    format!(
                        "the run to resume is {expect:?} but the saved plan's run_id is {:?}",
                        plan.run_id
                    ),
                ),
            });
        }
    }
    let protected = crate::restore::default_protected();
    let platform = remedy_plan::host_platform();
    v.extend(guard::recheck(
        &plan.body.actions,
        &Recheck {
            limits: a.limits,
            protected: &protected,
            platform,
            scan_roots: a.scan_roots,
        },
    ));
    if v.is_empty() {
        return Ok(());
    }
    // 읽기 상한을 세우지 못해 막혔으면 할 일이 길마다 다르다 — 이어받기는 다시 검사해도 그 회차가 남는다.
    let unknown = a.scan_roots.is_none_or(<[String]>::is_empty)
        && plan
            .body
            .actions
            .iter()
            .any(|x| guard::needs_read_ceiling(x, platform));
    let next = match (unknown, a.expect_run) {
        (false, _) => NextStep::Rescan,
        (true, None) => NextStep::RuleOrRescan,
        (true, Some(run)) => NextStep::RestoreOrResumeWithRule(run.to_string()),
    };
    Err(PipelineError::Admit {
        violations: v,
        next,
    })
}

/// 실행 전 다시 검사가 계획을 받지 않았을 때 할 일 — 거절 글의 끝 줄이다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextStep {
    /// 이 기계에서 다시 검사해 계획을 새로 만든다.
    Rescan,
    /// 읽기 상한을 세우지 못한 `apply --plan` — 그 계획을 만든 룰을 `--plugin` 으로 주거나, 이 엔진으로 다시
    /// 검사해 상한이 실린 계획을 새로 만든다.
    RuleOrRescan,
    /// 읽기 상한을 세우지 못한 이어받기(`resume` · 메뉴 '이어서 하기') — 다시 검사해도 그 회차는 남으므로, 치료
    /// 전으로 복원하거나 그 회차를 `--plugin` 과 함께 잇는다. 값은 이어받을 회차 이름이다.
    RestoreOrResumeWithRule(String),
}

/// 봉투의 모양 — 종류 · `run_id` · `seq`.
fn envelope_problems(plan: &PlanEnvelope) -> Vec<String> {
    let lang = remedy_sdk::i18n::current();
    let mut out = Vec::new();
    if plan.kind != ArtifactKind::Plan {
        out.push(lang.pick(
            format!("계획 봉투가 아닙니다: {}", plan.kind.id()),
            format!("not a plan envelope: {}", plan.kind.id()),
        ));
    }
    out.extend(run_id_problem(&plan.run_id));
    out.extend(seq_problem(plan));
    out
}

/// `seq` 는 1 부터 n 까지 한 번씩이어야 한다 — 계획기가 그렇게 매기고, 저널 이어받기가 그 번호를
/// 열쇠로 쓴다.
fn seq_problem(plan: &PlanEnvelope) -> Option<String> {
    let n = plan.body.actions.len();
    let mut seen = std::collections::BTreeSet::new();
    let mut bad = std::collections::BTreeSet::new();
    for a in &plan.body.actions {
        let in_range = a.seq >= 1 && (a.seq as usize) <= n;
        if !in_range || !seen.insert(a.seq) {
            bad.insert(a.seq);
        }
    }
    if bad.is_empty() {
        return None;
    }
    const SHOWN: usize = 10;
    let mut list = bad
        .iter()
        .take(SHOWN)
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    if bad.len() > SHOWN {
        list.push_str(", …");
    }
    Some(remedy_sdk::i18n::current().pick(
        format!("Action 번호(seq)가 1 부터 {n} 까지 한 번씩이 아닙니다 — 겹치거나 범위 밖인 번호: {list}"),
        format!("action numbers (seq) are not 1 to {n}, each once — repeated or out of range: {list}"),
    ))
}

/// 받지 않은 까닭을 화면 한 덩이로 — 머리 · 까닭마다 한 줄 · 할 일.
pub(crate) fn refused_text(reasons: &[String], next: &NextStep) -> String {
    let lang = remedy_sdk::i18n::current();
    let mut s = lang
        .t(
            "실행 전 다시 검사에서 이 계획을 받지 않았습니다. 아무것도 바꾸지 않았습니다.",
            "The check before running refused this plan. Nothing was changed.",
        )
        .to_string();
    for r in reasons {
        s.push_str("\n  ");
        s.push_str(r);
    }
    s.push('\n');
    s.push_str(&match next {
        NextStep::Rescan => lang
            .t(
                "이 기계에서 다시 검사해 계획을 새로 만드십시오.",
                "Scan this machine again and make a new plan.",
            )
            .to_string(),
        NextStep::RuleOrRescan => lang
            .t(
                "이 계획을 만든 룰을 --plugin 으로 함께 주거나, 이 엔진으로 다시 검사해 계획을 새로 만드십시오.",
                "Give the rule that made this plan with --plugin, or scan again with this engine and make a new plan.",
            )
            .to_string(),
        NextStep::RestoreOrResumeWithRule(run) => lang.pick(
            format!("치료 전으로 복원하거나, remedy resume --run {run} --plugin <룰> 로 이으십시오."),
            format!(
                "Restore to how it was before treatment, or continue with remedy resume --run {run} --plugin <rule>."
            ),
        ),
    });
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use remedy_sdk::artifact::ExitCode;

    fn plan(run_id: &str, actions: serde_json::Value, os: &str) -> PlanEnvelope {
        serde_json::from_value(serde_json::json!({
            "schema_version": 1, "kind": "remedy.plan", "run_id": run_id,
            "created": "2026-11-30T00:00:00Z",
            "host": { "hostname": "h", "os": os, "version": "10", "arch": "amd64" },
            "core": { "version": "0", "build": "d" }, "plugins": [],
            "actions": actions, "verdicts": ["g0"]
        }))
        .expect("계획")
    }

    fn quarantine(seq: u32, target: &str) -> serde_json::Value {
        serde_json::json!({
            "seq": seq, "op": "file.quarantine_only", "target": target,
            "because": ["payload#0"], "reversible": true, "risk": "low"
        })
    }

    /// 이 기계의 평범한 파일 자리 — 보호 목록 밖이다.
    fn ordinary(name: &str) -> String {
        std::env::temp_dir()
            .join("remedy-core-admit")
            .join(name)
            .to_string_lossy()
            .to_string()
    }

    /// 이 시험들의 읽기 상한 — 평범한 파일 자리와 보호 디렉터리 하나를 품는다. 각 시험이 **자기 관심사 하나만**
    /// 보도록 넉넉히 연다 — 상한 자체는 따로 시험한다.
    fn ceiling() -> Vec<String> {
        vec![
            std::env::temp_dir()
                .join("remedy-core-admit")
                .to_string_lossy()
                .to_string(),
            protected_here(),
        ]
    }

    /// 이 기계의 보호 디렉터리 하나.
    fn protected_here() -> String {
        if cfg!(windows) {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            format!(r"{root}\System32")
        } else {
            "/etc".into()
        }
    }

    fn admit_default(p: &PlanEnvelope) -> Result<(), PipelineError> {
        let roots = ceiling();
        admit(
            p,
            &Admission {
                limits: &Limits::default(),
                scan_roots: Some(&roots),
                expect_run: None,
            },
        )
    }

    fn reasons(e: &PipelineError) -> String {
        e.to_string()
    }

    #[test]
    fn an_ordinary_plan_is_admitted() {
        let p = plan(
            "run-1795913649-01b6-131732bd",
            serde_json::json!([quarantine(1, &ordinary("evil.exe"))]),
            std::env::consts::OS,
        );
        admit_default(&p).expect("받아야 한다");
    }

    #[test]
    fn the_protected_list_is_this_machines_not_the_one_written_on_the_plan() {
        // 계획에 적힌 기계가 다른 OS 여도 이 기계의 보호 디렉터리는 막힌다.
        let elsewhere = if cfg!(windows) { "linux" } else { "windows" };
        let p = plan(
            "run-x",
            serde_json::json!([quarantine(1, &protected_here())]),
            elsewhere,
        );
        let e = admit_default(&p).expect_err("받으면 안 된다");
        assert_eq!(e.exit_code(), ExitCode::GuardStop, "{e}");
        match &e {
            PipelineError::Admit { violations, next } => {
                assert!(violations.iter().any(|x| x.gate == "G6"), "{violations:?}");
                // 상한을 알았던 거절은 지금처럼 다시 검사하라고 한다.
                assert_eq!(next, &NextStep::Rescan);
            }
            other => panic!("{other}"),
        }
        assert!(
            reasons(&e).ends_with("Scan this machine again and make a new plan."),
            "{e}"
        );
    }

    #[test]
    fn run_id_takes_only_a_name_shape() {
        for bad in ["", "a/b", r"a\b", "..", "C:x", "a b", "a\"b", "a\nb", "가"] {
            assert!(run_id_problem(bad).is_some(), "받았다: {bad:?}");
        }
        assert!(run_id_problem(&"r".repeat(RUN_ID_MAX + 1)).is_some());
        for good in [
            crate::RunMeta::now().run_id.as_str(),
            "r",
            "run-cli-test",
            "p8-kill-0123abcd",
            "run_menu_resume_4",
            "01JTEST0000000000000000A",
        ] {
            assert_eq!(run_id_problem(good), None, "{good}");
        }
        assert_eq!(run_id_problem(&"r".repeat(RUN_ID_MAX)), None);
    }

    #[test]
    fn envelope_shape_problems_are_input_errors_and_all_reported() {
        let mut p = plan(
            "../x",
            serde_json::json!([
                quarantine(1, &ordinary("a")),
                quarantine(1, &ordinary("b")),
                quarantine(7, &ordinary("c"))
            ]),
            std::env::consts::OS,
        );
        p.kind = ArtifactKind::Scan;
        let e = admit_default(&p).expect_err("받으면 안 된다");
        assert_eq!(e.exit_code(), ExitCode::UsageError, "{e}");
        let text = reasons(&e);
        assert!(text.contains("remedy.scan"), "{text}");
        assert!(text.contains(r#""../x""#), "{text}");
        assert!(text.contains("1, 7"), "{text}");
        assert!(text.contains("Nothing was changed"), "{text}");
    }

    #[test]
    fn a_saved_plan_under_another_runs_name_is_refused() {
        let p = plan(
            "run-b",
            serde_json::json!([quarantine(1, &ordinary("a"))]),
            std::env::consts::OS,
        );
        let roots = ceiling();
        let a = Admission {
            limits: &Limits::default(),
            scan_roots: Some(&roots),
            expect_run: Some("run-a"),
        };
        let e = admit(&p, &a).expect_err("받으면 안 된다");
        assert_eq!(e.exit_code(), ExitCode::GuardStop, "{e}");
        let same = Admission {
            expect_run: Some("run-b"),
            ..a
        };
        admit(&p, &same).expect("같은 회차는 받는다");
    }

    #[test]
    fn the_limits_given_decide_and_the_defaults_apply_otherwise() {
        let acts: Vec<serde_json::Value> = (1..=3)
            .map(|i| quarantine(i, &ordinary(&format!("f{i}"))))
            .collect();
        let p = plan(
            "run-x",
            serde_json::Value::Array(acts),
            std::env::consts::OS,
        );
        admit_default(&p).expect("기본 상한은 받는다");

        let tight = Limits {
            total_files: 2,
            recursive_children: 2,
            ..Limits::default()
        };
        let roots = ceiling();
        let e = admit(
            &p,
            &Admission {
                limits: &tight,
                scan_roots: Some(&roots),
                expect_run: None,
            },
        )
        .expect_err("줄인 상한은 막는다");
        assert_eq!(e.exit_code(), ExitCode::GuardStop, "{e}");
        assert!(reasons(&e).contains("3 distinct files"), "{e}");
    }

    #[test]
    fn a_known_read_ceiling_is_measured() {
        let inside = ordinary("in");
        let p = plan(
            "run-x",
            serde_json::json!([quarantine(
                1,
                &format!("{inside}{}x.exe", std::path::MAIN_SEPARATOR)
            )]),
            std::env::consts::OS,
        );
        let roots = vec![inside.clone()];
        let a = Admission {
            limits: &Limits::default(),
            scan_roots: Some(&roots),
            expect_run: None,
        };
        admit(&p, &a).expect("상한 안은 받는다");

        let other = vec![ordinary("elsewhere")];
        let e = admit(
            &p,
            &Admission {
                scan_roots: Some(&other),
                ..a
            },
        )
        .expect_err("상한 밖은 막는다");
        assert!(reasons(&e).contains("outside the read ceiling"), "{e}");
    }

    #[test]
    fn an_unknown_read_ceiling_refuses_what_needs_it_and_says_what_to_do_per_path() {
        // 상한을 세우지 못한 실행(`None`)과 빈 상한은 같다 — 1.36.0 까지는 `None` 이면 상한 대조를 건너뛰어 받았다.
        let p = plan(
            "run-x",
            serde_json::json!([quarantine(1, &ordinary("evil.exe"))]),
            std::env::consts::OS,
        );
        let empty: Vec<String> = Vec::new();
        for unknown in [None, Some(empty.as_slice())] {
            let apply = Admission {
                limits: &Limits::default(),
                scan_roots: unknown,
                expect_run: None,
            };
            let e = admit(&p, &apply).expect_err("상한을 모르면 막는다");
            assert_eq!(e.exit_code(), ExitCode::GuardStop, "{e}");
            let text = reasons(&e);
            assert!(
                text.contains("read ceiling (scan_roots) is unknown"),
                "{text}"
            );
            // `apply --plan` 은 룰을 주거나 이 엔진으로 다시 검사하면 상한이 선다.
            assert!(
                text.ends_with(
                    "Give the rule that made this plan with --plugin, or scan again with this engine and make a new plan."
                ),
                "{text}"
            );

            // 이어받기는 다시 검사해도 그 회차가 남는다 — 복원하거나 룰과 함께 잇는다.
            let resume = Admission {
                expect_run: Some("run-x"),
                ..apply
            };
            let text = reasons(&admit(&p, &resume).expect_err("이어받기도 막는다"));
            assert!(
                text.ends_with(
                    "Restore to how it was before treatment, or continue with remedy resume --run run-x --plugin <rule>."
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn an_unknown_read_ceiling_does_not_refuse_what_does_not_need_it() {
        // 대상 없는 동작(술어로 정하는 종료)은 상한을 쓰지 않는다 — 상한을 세우지 못해도 받는다(동작 단위 거절).
        let kill = serde_json::json!({
            "seq": 1, "op": "process.kill",
            "match": { "image_path": ordinary("ghost.exe") },
            "max_targets": Limits::default().kill_targets,
            "because": ["g0"], "reversible": false, "risk": "medium"
        });
        let p = plan("run-x", serde_json::json!([kill]), std::env::consts::OS);
        for expect_run in [None, Some("run-x")] {
            admit(
                &p,
                &Admission {
                    limits: &Limits::default(),
                    scan_roots: None,
                    expect_run,
                },
            )
            .expect("상한을 쓰지 않는 동작은 받는다");
        }
    }
}
